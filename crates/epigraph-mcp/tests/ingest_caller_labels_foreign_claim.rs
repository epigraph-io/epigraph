//! Caller `labels` on a hierarchical ingest that CONVERGES onto an existing
//! claim are merged by the claim's OWNER GROUP, never its author (ownership
//! P1, backlog 2e2c3ec3: teams own, writers get credit).
//!
//! # The rule
//!
//! An atom is content-addressed: `ClaimRepository::create_conn` resolves to any
//! existing row with the same `content_hash`, whoever wrote it, and the walk
//! then merges the document's label set onto that row
//! (`ingest_walk::labels_for_resolved_claim`). The caller's own labels ride
//! along only when the ingesting agent is a live writer of the row's owning
//! group: the same question `update_labels` asks (a writer may add any label,
//! `resolved` included). Otherwise only the document's `doi:<key>` label is
//! merged, and the withheld labels are disclosed in the response.
//!
//! Before P1 the rule was author equality: a colleague's claim owned by a team
//! both write got only `doi:`, and the claim's author got its labels merged
//! even after it stopped writing the owning group.
//!
//! # Both deployment shapes
//!
//! The colleague case runs on the APPLICATION ROLE (both server pools
//! downgraded to `epigraph_app`, row security live, as in production) and on
//! the `#[sqlx::test]` SUPERUSER harness. The ex-writer author case is
//! decisive on the harness: row security admits every write there, so the gate
//! is the only thing between the caller's labels and the row; on the
//! application role the database refuses even the `doi:` label, and that arm
//! pins only that nothing of the caller's lands. Seeding runs on the superuser
//! pool. Deliberately does NOT use `tests/common`: that helper DROPs
//! `uq_claims_content_hash_agent`.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_crypto::{AgentSigner, ContentHasher};
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::embed::McpEmbedder;
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::ingestion::do_ingest_document;
use sqlx::PgPool;
use uuid::Uuid;

const ATOM: &str = "A colleague's backlog item, restated verbatim as an atom.";
const THESIS: &str = "Paper B thesis on a colleague's backlog item.";
const DOI_B: &str = "10.9999/u035-foreign-b";

/// An ingesting server whose plain and scoped pools both run as `epigraph_app`.
async fn app_role_server(pool: &PgPool) -> EpiGraphMcpFull {
    // Migration 365: a public ingest needs a licence that permits retention.
    fixture::papers_default_to_an_open_licence(pool).await;
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every arm here is vacuous"
    );
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let embedder = McpEmbedder::new(plain.clone(), None).with_scoped_pool(scoped.clone());
    EpiGraphMcpFull::new(plain, AgentSigner::generate(), embedder, false).with_scoped_pool(scoped)
}

/// An ingesting server on the harness SUPERUSER, built from a stamping
/// `ScopedPool` so the walk runs the production `begin_author_stamped_tx` path.
async fn harness_server(pool: &PgPool) -> EpiGraphMcpFull {
    fixture::papers_default_to_an_open_licence(pool).await;
    let scoped = fixture::scoped_pool(pool).await;
    let embedder = McpEmbedder::new(pool.clone(), None).with_scoped_pool(scoped.clone());
    EpiGraphMcpFull::new(pool.clone(), AgentSigner::generate(), embedder, false)
        .with_scoped_pool(scoped)
}

async fn team_with_writers(pool: &PgPool, writers: &[Uuid]) -> Uuid {
    let team: Uuid = sqlx::query_scalar(
        "INSERT INTO groups (display_name, did_key, public_key, kind) \
         VALUES ('u035 team', 'did:test:team:' || gen_random_uuid(), \
                 decode(repeat('cd', 32), 'hex'), 'team') RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("team group");
    for agent in writers {
        sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             VALUES ($1, $2, ''::bytea, 0, 'writer')",
        )
        .bind(team)
        .bind(agent)
        .execute(pool)
        .await
        .expect("team writer membership");
    }
    team
}

/// Agent A's backlog claim, owned by the team, public, with the hash
/// `create_conn`'s dedup lookup queries (`ContentHasher::hash(content)`).
async fn colleague_backlog_claim(pool: &PgPool, author: Uuid, team: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, labels) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5, ARRAY['backlog'])",
    )
    .bind(id)
    .bind(ATOM)
    .bind(ContentHasher::hash(ATOM.as_bytes()).as_slice())
    .bind(author)
    .bind(team)
    .execute(pool)
    .await
    .expect("seed colleague claim");
    id
}

async fn labels_of(pool: &PgPool, id: Uuid) -> Vec<String> {
    sqlx::query_scalar("SELECT COALESCE(labels, ARRAY[]::text[]) FROM claims WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read labels")
}

fn doc_b(labels: &[&str]) -> epigraph_ingest::document::schema::DocumentExtraction {
    serde_json::from_value(serde_json::json!({
        "source": {"title": "U035 Paper B", "doi": DOI_B, "source_type": "Paper", "authors": []},
        "thesis": THESIS,
        "thesis_derivation": "TopDown",
        "sections": [{"title": "B section", "paragraphs": [{
            "text": "Paper B paragraph restating the colleague's item.",
            "atoms": [ATOM],
            "generality": [3], "confidence": 0.8
        }]}],
        "relationships": [],
        "labels": labels
    }))
    .expect("extraction")
}

fn response_json(result: &rmcp::model::CallToolResult) -> serde_json::Value {
    let text = &result
        .content
        .first()
        .expect("content")
        .as_text()
        .expect("text")
        .text;
    serde_json::from_str(text).expect("JSON response")
}

async fn the_only_row_with_the_atom(pool: &PgPool) -> Vec<Uuid> {
    sqlx::query_scalar("SELECT id FROM claims WHERE content = $1")
        .bind(ATOM)
        .fetch_all(pool)
        .await
        .expect("rows with the atom's content")
}

/// The ingesting agent B and a colleague A both write the team; A wrote the
/// claim. B's ingest converges onto it and merges B's caller labels: B
/// controls the claim through the team, whoever wrote it.
async fn caller_labels_reach_a_team_claim_a_colleague_wrote(
    pool: PgPool,
    server: EpiGraphMcpFull,
    shape: &str,
) {
    let agent_b = server.server_agent_id().await.expect("server agent");
    let (agent_a, _personal_a) = fixture::seed_agent_with_group(&pool, "u035-colleague").await;
    let team = team_with_writers(&pool, &[agent_a, agent_b]).await;
    let colleague = colleague_backlog_claim(&pool, agent_a, team).await;
    let viewer = fixture::public_viewer(&pool).await;

    let result = do_ingest_document(
        &server,
        &viewer,
        &doc_b(&["resolved", "stage:b"]),
        None,
        epigraph_core::VisibilityChoice::Public,
    )
    .await
    .expect("paper B ingests");
    assert_eq!(
        the_only_row_with_the_atom(&pool).await,
        vec![colleague],
        "{shape}: B must resolve to A's claim"
    );

    let labels = labels_of(&pool, colleague).await;
    let doi = format!("doi:{DOI_B}");
    for want in ["resolved", "stage:b", "backlog", doi.as_str()] {
        assert!(
            labels.iter().any(|l| l == want),
            "{shape}: a team writer's ingest must merge {want:?} onto the team's claim: {labels:?}"
        );
    }
    let json = response_json(&result);
    assert_eq!(
        json["converged_claims_caller_labels_withheld"], 0,
        "{shape}: nothing was withheld: {json}"
    );
    assert_eq!(json["converged_claims_unlabelled"], 0, "{shape}: {json}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn caller_labels_reach_a_team_claim_a_colleague_wrote_on_the_app_role(pool: PgPool) {
    let server = app_role_server(&pool).await;
    caller_labels_reach_a_team_claim_a_colleague_wrote(pool, server, "app-role").await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn caller_labels_reach_a_team_claim_a_colleague_wrote_on_the_harness(pool: PgPool) {
    let server = harness_server(&pool).await;
    caller_labels_reach_a_team_claim_a_colleague_wrote(pool, server, "harness").await;
}

/// B WROTE the team's claim, then stopped writing the team (demoted to
/// `reader`). Its ingest converges onto its own claim, and its caller labels
/// are withheld: authorship confers no control.
async fn an_ex_writer_authors_caller_labels_are_withheld(
    pool: PgPool,
    server: EpiGraphMcpFull,
    shape: &str,
) -> (Vec<String>, serde_json::Value) {
    let agent_b = server.server_agent_id().await.expect("server agent");
    let team = team_with_writers(&pool, &[agent_b]).await;
    let own = colleague_backlog_claim(&pool, agent_b, team).await;
    sqlx::query(
        "UPDATE group_memberships SET role = 'reader' WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(team)
    .bind(agent_b)
    .execute(&pool)
    .await
    .expect("demote the author");
    let viewer = fixture::public_viewer(&pool).await;

    let result = do_ingest_document(
        &server,
        &viewer,
        &doc_b(&["resolved", "stage:b"]),
        None,
        epigraph_core::VisibilityChoice::Public,
    )
    .await
    .expect("paper B ingests");
    assert_eq!(
        the_only_row_with_the_atom(&pool).await,
        vec![own],
        "{shape}: B must resolve to its own claim"
    );
    let labels = labels_of(&pool, own).await;
    for refused in ["resolved", "stage:b"] {
        assert!(
            !labels.iter().any(|l| l == refused),
            "{shape}: caller label {refused:?} reached a claim whose owning group the \
             ingesting author no longer writes: {labels:?}"
        );
    }
    (labels, response_json(&result))
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_ex_writer_authors_caller_labels_are_withheld_on_the_harness(pool: PgPool) {
    let server = harness_server(&pool).await;
    let (labels, json) =
        an_ex_writer_authors_caller_labels_are_withheld(pool, server, "harness").await;
    // Row security admits every write here, so the doi: label lands: the
    // resolved branch ran, and only the gate kept the caller's labels off.
    assert!(
        labels.contains(&format!("doi:{DOI_B}")),
        "calibration: the document's doi: label lands: {labels:?}"
    );
    assert_eq!(
        json["converged_claims_caller_labels_withheld"], 1,
        "the withheld caller labels must be disclosed, not swallowed: {json}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_ex_writer_authors_caller_labels_are_withheld_on_the_app_role(pool: PgPool) {
    let server = app_role_server(&pool).await;
    // The database refuses the ex-writer every label on the team's row, doi:
    // included; the shared body asserts none of the caller's landed.
    let (_labels, json) =
        an_ex_writer_authors_caller_labels_are_withheld(pool, server, "app-role").await;
    assert_eq!(
        json["converged_claims_unlabelled"], 1,
        "the refused label write is disclosed: {json}"
    );
}
