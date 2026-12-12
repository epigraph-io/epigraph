//! The document walks record the ingesting agent's authorship of every claim
//! they CREATE as an `AUTHORED` edge (backlog 261a3bba), measured on the
//! APPLICATION ROLE.
//!
//! Before it, a hierarchical ingest (`ingest_document`,
//! `ingest_document_inline` in either mode, `ingest_document_spine`) wrote the
//! claim, the paper's `asserts` and its `ingested_claim` record, and no
//! `agent -AUTHORED-> claim` edge. The ingester was named only inside the
//! record's properties (`ingested_by`), so every reader that credits an agent
//! through its authorship edge (the convention `submit_claim`, the REST
//! `POST /claims` and the workflow ingests already follow) missed nearly every
//! ingested claim.
//!
//! The rule these tests pin, on a server whose pools are `epigraph_app`
//! (row security enforced, so the edge must pass the edges policy on the
//! ingest's own stamped transaction):
//!
//! * one `AUTHORED` edge per claim the walk CREATED, from the caller principal
//!   (never the server's own agent), with `{tool, was_created: true}`;
//! * the edge's targets are exactly the claims the walk's `ingested_claim`
//!   records mark `created_claim: true`;
//! * a dedup hit (a re-ingest, or another caller converging on the same
//!   document's rows) writes none, so a claim carries at most one.

#[path = "viewer_fixture.rs"]
mod fixture;

use std::collections::BTreeSet;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_core::VisibilityChoice;
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_ingest::document::schema::DocumentExtraction;
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::ingestion::{
    do_ingest_document, do_ingest_document_spine, ingest_document_inline,
};
use epigraph_mcp::types::IngestDocumentInlineParams;
use rmcp::model::{CallToolResult, ContentBlock};
use sqlx::PgPool;
use uuid::Uuid;

async fn app_role_server(pool: &PgPool) -> EpiGraphMcpFull {
    // Migration 365: a public ingest needs a licence that permits retention.
    fixture::papers_default_to_an_open_licence(pool).await;
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let signer = epigraph_crypto::AgentSigner::from_bytes(&[0x61; 32]).expect("signer");
    let embedder = epigraph_mcp::embed::McpEmbedder::new(plain.clone(), None)
        .with_scoped_pool(scoped.clone())
        .with_generator(std::sync::Arc::new(|_text: &str| Ok(vec![0.01_f32; 1536])));
    EpiGraphMcpFull::new(plain, signer, embedder, /* read_only */ false).with_scoped_pool(scoped)
}

fn caller_token(agent: Uuid) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(Uuid::new_v4()),
        client_type: ClientType::Agent,
        scopes: vec!["claims:write".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

/// Thesis, one section, one paragraph, two atoms: five claims. No authors, so
/// no author agent or `asserts` edge from one is in play.
fn extraction(doi: &str) -> DocumentExtraction {
    serde_json::from_value(serde_json::json!({
        "source": {"title": format!("Authored edges ({doi})"), "doi": doi,
                   "source_type": "Paper", "authors": []},
        "thesis": format!("Authored edge thesis ({doi})"),
        "thesis_derivation": "TopDown",
        "sections": [{"title": format!("Results ({doi})"), "paragraphs": [{
            "text": format!("Authored edge paragraph ({doi})."),
            "atoms": [format!("Authored edge atom one ({doi})."),
                      format!("Authored edge atom two ({doi}).")],
            "generality": [1, 2], "confidence": 0.8
        }]}],
        "relationships": []
    }))
    .expect("extraction")
}

fn json_of(result: &CallToolResult) -> serde_json::Value {
    match result.content.first().expect("content") {
        ContentBlock::Text(t) => serde_json::from_str(&t.text).expect("json"),
        other => panic!("expected text, got {other:?}"),
    }
}

async fn settle(server: &EpiGraphMcpFull) {
    assert!(
        server
            .background_tasks()
            .wait_idle(std::time::Duration::from_secs(60))
            .await,
        "the ingest's background work did not finish"
    );
}

/// `do_ingest_document` as `agent`; the response body.
async fn ingest(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    agent: Uuid,
    doi: &str,
    choice: VisibilityChoice,
) -> serde_json::Value {
    let viewer = Viewer::resolve(pool, agent).await.expect("viewer");
    let out = json_of(
        &do_ingest_document(
            server,
            &viewer,
            &extraction(doi),
            Some(&caller_token(agent)),
            choice,
        )
        .await
        .map_err(|e| e.message.to_string())
        .expect("ingest"),
    );
    settle(server).await;
    out
}

fn paper_of(resp: &serde_json::Value) -> Uuid {
    Uuid::parse_str(resp["paper_id"].as_str().expect("paper_id")).expect("paper uuid")
}

/// The claims `paper` asserts.
async fn asserted(pool: &PgPool, paper: Uuid) -> BTreeSet<Uuid> {
    sqlx::query_scalar(
        "SELECT target_id FROM edges WHERE source_id = $1 AND source_type = 'paper' \
            AND target_type = 'claim' AND relationship = 'asserts'",
    )
    .bind(paper)
    .fetch_all(pool)
    .await
    .expect("asserted claims")
    .into_iter()
    .collect()
}

/// The claims `paper`'s `ingested_claim` records say `by`'s ingest created
/// (`created == true`) or converged on (`created == false`).
async fn recorded(pool: &PgPool, paper: Uuid, by: Uuid, created: bool) -> BTreeSet<Uuid> {
    sqlx::query_scalar(
        "SELECT target_id FROM edges WHERE source_id = $1 AND relationship = 'ingested_claim' \
            AND properties->>'ingested_by' = $2::text \
            AND (properties->>'created_claim')::boolean = $3",
    )
    .bind(paper)
    .bind(by)
    .bind(created)
    .fetch_all(pool)
    .await
    .expect("ingest records")
    .into_iter()
    .collect()
}

/// Every `agent -AUTHORED-> claim` edge onto one of `claims`:
/// `(source agent, target claim, properties)`.
async fn authored_onto(
    pool: &PgPool,
    claims: &BTreeSet<Uuid>,
) -> Vec<(Uuid, Uuid, serde_json::Value)> {
    let ids: Vec<Uuid> = claims.iter().copied().collect();
    sqlx::query_as(
        "SELECT source_id, target_id, properties FROM edges \
          WHERE source_type = 'agent' AND target_type = 'claim' \
            AND relationship = 'AUTHORED' AND target_id = ANY($1) \
          ORDER BY target_id, source_id",
    )
    .bind(&ids)
    .fetch_all(pool)
    .await
    .expect("AUTHORED edges")
}

/// The walk by `caller` that created `created` wrote exactly one `AUTHORED`
/// edge onto each of them, from `caller`, marked with `tool`, and none onto
/// any other claim of `all`.
async fn assert_authored_exactly(
    pool: &PgPool,
    all: &BTreeSet<Uuid>,
    caller: Uuid,
    created: &BTreeSet<Uuid>,
    tool: &str,
    what: &str,
) {
    let from_caller: Vec<_> = authored_onto(pool, all)
        .await
        .into_iter()
        .filter(|(src, _, _)| *src == caller)
        .collect();
    let targets: Vec<Uuid> = from_caller.iter().map(|(_, t, _)| *t).collect();
    let unique: BTreeSet<Uuid> = targets.iter().copied().collect();
    assert_eq!(
        targets.len(),
        unique.len(),
        "{what}: a claim carries more than one AUTHORED edge from the caller: {from_caller:?}"
    );
    assert_eq!(
        &unique, created,
        "{what}: the caller's AUTHORED targets must be exactly the claims its ingest created"
    );
    for (_, target, props) in &from_caller {
        assert_eq!(
            props,
            &serde_json::json!({"tool": tool, "was_created": true}),
            "{what}: properties of the AUTHORED edge onto {target}"
        );
    }
}

/// (a) `ingest_document` creating N claims writes N `AUTHORED` edges, from
/// the caller (not the server's agent), onto exactly the claims it created,
/// under row security on a private ingest.
#[sqlx::test(migrations = "../../migrations")]
async fn ingest_document_authors_every_claim_it_creates(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let server_agent = server.server_agent_id().await.expect("server agent");
    let (caller, group) = fixture::seed_agent_with_group(&pool, "authored-a").await;
    assert_ne!(
        caller, server_agent,
        "CALIBRATION: caller is not the server"
    );
    let doi = "10.9999/authored-edges-a";

    let resp = ingest(&pool, &server, caller, doi, VisibilityChoice::Private).await;
    assert_eq!(resp["claims_ingested"], 5, "{resp}");
    let paper = paper_of(&resp);
    let all = asserted(&pool, paper).await;
    let created = recorded(&pool, paper, caller, true).await;
    assert_eq!(all.len(), 5, "the paper asserts every claim: {all:?}");
    assert_eq!(created, all, "the ingest created every claim it asserts");

    assert_authored_exactly(&pool, &all, caller, &created, "ingest_document", "(a)").await;
    let every = authored_onto(&pool, &all).await;
    assert_eq!(
        every.len(),
        5,
        "one AUTHORED per created claim, from no one else: {every:?}"
    );
    assert!(
        every.iter().all(|(src, _, _)| *src != server_agent),
        "the server's own agent must not be credited: {every:?}"
    );

    // Tenancy: an AUTHORED edge onto a private claim is scoped to that
    // claim's group (the caller's), never world-readable, so the edge does
    // not leak the private claim's existence to a stranger.
    let ids: Vec<Uuid> = all.iter().copied().collect();
    let scopes: Vec<(Uuid, String, Uuid, Uuid)> = sqlx::query_as(
        "SELECT e.target_id, e.visibility::text, e.owner_group_id, c.owner_group_id \
           FROM edges e JOIN claims c ON c.id = e.target_id \
          WHERE e.source_type = 'agent' AND e.target_type = 'claim' \
            AND e.relationship = 'AUTHORED' AND e.target_id = ANY($1)",
    )
    .bind(&ids)
    .fetch_all(&pool)
    .await
    .expect("AUTHORED edge scopes");
    assert_eq!(scopes.len(), 5, "{scopes:?}");
    for (target, visibility, edge_group, claim_group) in &scopes {
        assert_eq!(
            *claim_group, group,
            "CALIBRATION: the private claim {target} is the caller's group's"
        );
        assert_eq!(
            visibility, "group",
            "the AUTHORED edge onto private claim {target} must not be public"
        );
        assert_eq!(
            edge_group, claim_group,
            "the AUTHORED edge onto {target} must carry the claim's group"
        );
    }
}

/// (b) `ingest_document_inline` in wait mode (the handler, not the core),
/// as an authenticated caller: the same N edges.
#[sqlx::test(migrations = "../../migrations")]
async fn ingest_document_inline_wait_authors_every_claim_it_creates(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (caller, _group) = fixture::seed_agent_with_group(&pool, "authored-b").await;
    let doi = "10.9999/authored-edges-b";
    let viewer = Viewer::resolve(&pool, caller).await.expect("viewer");

    let out = ingest_document_inline(
        &server,
        &viewer,
        IngestDocumentInlineParams {
            extraction: extraction(doi),
            wait: Some(true),
            visibility: Some("private".to_string()),
            group_id: None,
            workflow_id: None,
            refuse_other_scope_copy: None,
        },
        Some(&caller_token(caller)),
    )
    .await
    .map_err(|e| e.message.to_string())
    .expect("inline ingest");
    settle(&server).await;
    let resp = json_of(&out);
    assert_eq!(resp["claims_ingested"], 5, "{resp}");
    let paper = paper_of(&resp);
    let all = asserted(&pool, paper).await;
    let created = recorded(&pool, paper, caller, true).await;
    assert_eq!(created.len(), 5, "{created:?}");

    assert_authored_exactly(&pool, &all, caller, &created, "ingest_document", "(b)").await;
}

/// The spine walk authors the three structural claims it creates; the full
/// walk that follows authors only the two atoms IT creates, and leaves the
/// converged spine nodes' edges alone.
#[sqlx::test(migrations = "../../migrations")]
async fn spine_then_full_ingest_authors_each_claim_once(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (caller, _group) = fixture::seed_agent_with_group(&pool, "authored-s").await;
    let doi = "10.9999/authored-edges-spine";
    let viewer = Viewer::resolve(&pool, caller).await.expect("viewer");

    let spine = json_of(
        &do_ingest_document_spine(
            &server,
            &viewer,
            &extraction(doi),
            Some(&caller_token(caller)),
            VisibilityChoice::Private,
        )
        .await
        .map_err(|e| e.message.to_string())
        .expect("spine ingest"),
    );
    settle(&server).await;
    let paper = paper_of(&spine);
    let spine_claims = asserted(&pool, paper).await;
    assert_eq!(spine_claims.len(), 3, "thesis, section, paragraph");
    assert_authored_exactly(
        &pool,
        &spine_claims,
        caller,
        &spine_claims,
        "ingest_document_spine",
        "spine",
    )
    .await;

    let full = ingest(&pool, &server, caller, doi, VisibilityChoice::Private).await;
    assert_eq!(full["claims_ingested"], 2, "the two atoms: {full}");
    assert_eq!(full["claims_skipped_dedup"], 3, "the spine nodes: {full}");
    let all = asserted(&pool, paper).await;
    let atoms: BTreeSet<Uuid> = all.difference(&spine_claims).copied().collect();
    assert_eq!(atoms.len(), 2, "{all:?}");
    let every = authored_onto(&pool, &all).await;
    assert_eq!(every.len(), 5, "one AUTHORED per claim: {every:?}");
    for (src, target, props) in &every {
        assert_eq!(*src, caller);
        let tool = if atoms.contains(target) {
            "ingest_document"
        } else {
            "ingest_document_spine"
        };
        assert_eq!(
            props,
            &serde_json::json!({"tool": tool, "was_created": true}),
            "the edge onto {target} is the creating walk's"
        );
    }
}

/// (c) Re-ingesting the same document writes no `AUTHORED` edge; (d) another
/// caller's ingest converging on the same document's rows writes none onto
/// the rows it converged on, so a paper's AUTHORED edges grow by at most one
/// per claim CREATED. The second caller is what makes the arm discriminate:
/// the edge writer dedups on its triple, so a wrongful write on the dedup
/// branch by the SAME agent would leave no trace.
#[sqlx::test(migrations = "../../migrations")]
async fn a_dedup_hit_writes_no_authored_edge(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (a, _ga) = fixture::seed_agent_with_group(&pool, "authored-c").await;
    let (b, _gb) = fixture::seed_agent_with_group(&pool, "authored-d").await;
    let doi = "10.9999/authored-edges-dedup";

    let first = ingest(&pool, &server, a, doi, VisibilityChoice::Public).await;
    assert_eq!(first["claims_ingested"], 5, "{first}");
    let paper = paper_of(&first);
    let all = asserted(&pool, paper).await;
    let a_created = recorded(&pool, paper, a, true).await;
    // Non-vacuity: the first ingest did write its five.
    assert_authored_exactly(&pool, &all, a, &a_created, "ingest_document", "first").await;
    assert_eq!(authored_onto(&pool, &all).await.len(), 5);

    // (c) the same caller again: everything converges, nothing is authored.
    let again = ingest(&pool, &server, a, doi, VisibilityChoice::Public).await;
    assert_eq!(again["claims_ingested"], 0, "{again}");
    assert_eq!(again["claims_skipped_dedup"], 5, "{again}");
    assert_eq!(
        authored_onto(&pool, &all).await.len(),
        5,
        "a re-ingest wrote an AUTHORED edge"
    );

    // (d) another caller converging on the public document's rows.
    let second = ingest(&pool, &server, b, doi, VisibilityChoice::Public).await;
    assert_eq!(
        paper_of(&second),
        paper,
        "CALIBRATION: one public paper row"
    );
    let b_converged = recorded(&pool, paper, b, false).await;
    let b_created = recorded(&pool, paper, b, true).await;
    assert!(
        !b_converged.is_empty(),
        "CALIBRATION: B's ingest must converge on A's rows: {second}"
    );
    assert_eq!(
        second["claims_skipped_dedup"].as_u64(),
        Some(b_converged.len() as u64),
        "{second}"
    );
    let all = asserted(&pool, paper).await;
    assert_authored_exactly(&pool, &all, b, &b_created, "ingest_document", "B").await;
    let every = authored_onto(&pool, &all).await;
    assert!(
        every
            .iter()
            .all(|(src, t, _)| !(*src == b && b_converged.contains(t))),
        "B was credited with a claim it converged on: {every:?}"
    );
    assert_eq!(
        every.len(),
        a_created.len() + b_created.len(),
        "the paper's AUTHORED edges are one per claim created, over both ingests: {every:?}"
    );
    let per_claim: BTreeSet<Uuid> = every.iter().map(|(_, t, _)| *t).collect();
    assert_eq!(
        per_claim.len(),
        every.len(),
        "a claim carries two: {every:?}"
    );
}
