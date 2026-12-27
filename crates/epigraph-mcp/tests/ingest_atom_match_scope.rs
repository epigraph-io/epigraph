//! Which existing claim a document's atom resolves to when its text is already
//! stored (`ClaimRepository::create_signed_reporting_conn`):
//!
//! * a public document resolves to a public claim only. Beside a private claim
//!   with the same text it writes a public atom of its own, and the private
//!   claim is left as it was, whoever's it is;
//! * a re-ingest keeps the claims its document already asserts;
//! * a current claim comes before a retired one;
//! * when the only match is retired it is still the atom, and the response
//!   counts it (`converged_atoms_retired`).
//!
//! The private cases run on the application role (row security enforced).

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_core::{TenancyDecl, TruthValue};
use epigraph_crypto::{AgentSigner, ContentHasher};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ClaimRepository, ScopedPool, SessionGucMode};
use epigraph_ingest::document::schema::DocumentExtraction;
use epigraph_mcp::embed::McpEmbedder;
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::ingestion::do_ingest_document;
use sqlx::PgPool;
use uuid::Uuid;

const SHARED: &str = "Atom match scope: the shared sentence.";
const OTHER: &str = "Atom match scope: another sentence.";

fn document(n: u32) -> DocumentExtraction {
    serde_json::from_value(serde_json::json!({
        "source": {
            "title": format!("Atom match scope {n}"),
            "doi": format!("10.9999/atom-match-scope-{n}"),
            "source_type": "Paper",
            "authors": [{"name": "Alice Author", "affiliations": [], "roles": ["author"]}]
        },
        "thesis": format!("Atom match scope thesis {n}."),
        "thesis_derivation": "TopDown",
        "sections": [{
            "title": "Results",
            "paragraphs": [{
                "text": format!("Atom match scope paragraph {n}."),
                "atoms": [SHARED, OTHER],
                "generality": [1, 1],
                "confidence": 0.8,
                "evidence_type": "empirical"
            }]
        }],
        "relationships": [{
            "source_path": "sections/0/paragraphs/0/atoms/0",
            "target_path": "sections/0/paragraphs/0/atoms/1",
            "relationship": "supports",
            "rationale": "stated in the text",
            "strength": 0.8
        }]
    }))
    .expect("fixture parses")
}

async fn app_role_server(pool: &PgPool) -> EpiGraphMcpFull {
    fixture::papers_default_to_an_open_licence(pool).await;
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let embedder = McpEmbedder::new(plain.clone(), None).with_scoped_pool(scoped.clone());
    EpiGraphMcpFull::new(plain, AgentSigner::generate(), embedder, false).with_scoped_pool(scoped)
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

async fn ingest_public(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    agent: Uuid,
    doc: &DocumentExtraction,
) -> serde_json::Value {
    let viewer = Viewer::resolve(pool, agent).await.expect("viewer");
    let out = do_ingest_document(
        server,
        &viewer,
        doc,
        Some(&caller_token(agent)),
        epigraph_core::VisibilityChoice::Public,
    )
    .await
    .unwrap_or_else(|e| panic!("public ingest: {e:?}"));
    common::first_text(&out)
}

/// A claim holding `SHARED`, filed on its own under `id`.
async fn file_shared(pool: &PgPool, id: Uuid, agent: Uuid, decl: TenancyDecl) {
    let mut conn = pool.acquire().await.expect("conn");
    let new = ClaimRepository::create_with_id_if_absent_conn(
        &mut conn,
        id,
        SHARED,
        &ContentHasher::hash(SHARED.as_bytes()),
        agent,
        TruthValue::clamped(0.5),
        &[],
        decl,
    )
    .await
    .expect("file the claim");
    assert!(new, "fixture: the claim is new");
}

async fn retire(pool: &PgPool, id: Uuid) {
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .expect("retire");
}

/// The claims with the shared text that the document's paper asserts.
async fn asserted(pool: &PgPool, response: &serde_json::Value) -> Vec<Uuid> {
    let paper: Uuid = response["paper_id"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .expect("paper_id");
    sqlx::query_scalar(
        "SELECT DISTINCT c.id FROM edges e JOIN claims c ON c.id = e.target_id \
          WHERE e.source_id = $1 AND e.relationship = 'asserts' AND c.content = $2",
    )
    .bind(paper)
    .bind(SHARED)
    .fetch_all(pool)
    .await
    .expect("asserted atoms")
}

/// All that is stored on or about a claim, for an unchanged-row comparison.
async fn everything_about(pool: &PgPool, id: Uuid) -> serde_json::Value {
    sqlx::query_scalar(
        "SELECT jsonb_build_object( \
           'row', (SELECT to_jsonb(c) FROM claims c WHERE c.id = $1), \
           'edges', (SELECT count(*) FROM edges WHERE source_id = $1 OR target_id = $1), \
           'evidence', (SELECT count(*) FROM evidence WHERE claim_id = $1), \
           'traces', (SELECT count(*) FROM reasoning_traces WHERE claim_id = $1), \
           'bbas', (SELECT count(*) FROM mass_functions WHERE claim_id = $1))",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("read the claim")
}

/// `foreign`: the private claim is another agent's, in a group the ingesting
/// agent is not in and cannot read.
async fn a_public_document_beside_a_private_claim(pool: &PgPool, private_id: Uuid, foreign: bool) {
    let (agent, own_group) = fixture::seed_agent_with_group(pool, "atom-match-scope").await;
    let (holder, group) = if foreign {
        fixture::seed_agent_with_group(pool, "atom-match-holder").await
    } else {
        (agent, own_group)
    };
    file_shared(pool, private_id, holder, TenancyDecl::group(group)).await;
    let before = everything_about(pool, private_id).await;
    let server = app_role_server(pool).await;

    let first = ingest_public(pool, &server, agent, &document(1)).await;
    let atoms = asserted(pool, &first).await;
    assert_eq!(atoms.len(), 1, "one atom with the shared text: {first}");
    let atom = atoms[0];
    assert_ne!(
        atom, private_id,
        "the private claim is not the atom: {first}"
    );
    assert_eq!(
        everything_about(pool, private_id).await,
        before,
        "the private claim and all that hangs on it are unchanged"
    );

    // The new atom is a whole one: its provenance hangs on it, not on the
    // private claim with the same text.
    let stored: (String, bool, Option<String>, bool) = sqlx::query_as(
        "SELECT visibility::text, is_current, properties->>'level', \
                EXISTS (SELECT 1 FROM reasoning_traces t \
                         WHERE t.id = c.trace_id AND t.claim_id = c.id) \
           FROM claims c WHERE id = $1",
    )
    .bind(atom)
    .fetch_one(pool)
    .await
    .expect("the atom");
    assert_eq!(
        stored,
        ("public".to_string(), true, Some("3".to_string()), true),
        "visibility, currency, level, own trace"
    );
    for (what, sql) in [
        (
            "evidence",
            "SELECT count(*) FROM evidence WHERE claim_id = $1",
        ),
        (
            "BBA",
            "SELECT count(*) FROM mass_functions WHERE claim_id = $1",
        ),
        (
            "authorship",
            "SELECT count(*) FROM edges WHERE target_id = $1 AND relationship = 'AUTHORED'",
        ),
        (
            "creation event",
            "SELECT count(*) FROM events \
              WHERE event_type = 'claim.created' AND payload->>'claim_id' = $1::text",
        ),
    ] {
        let n: i64 = sqlx::query_scalar(sql)
            .bind(atom)
            .fetch_one(pool)
            .await
            .expect(what);
        assert_eq!(n, 1, "the atom has its own {what}");
    }
    assert_eq!(first["claims_ingested"], 5, "every claim is new: {first}");
    assert_eq!(first["claims_missing_bba"], 0, "{first}");

    // A re-ingest, and another document with the sentence, find that atom.
    let again = ingest_public(pool, &server, agent, &document(1)).await;
    assert_eq!(again["already_ingested"], true, "{again}");
    assert_eq!(asserted(pool, &again).await, [atom], "{again}");
    let second = ingest_public(pool, &server, agent, &document(2)).await;
    assert_eq!(asserted(pool, &second).await, [atom], "{second}");

    // No answer names the private claim or its group.
    for answer in [&first, &again, &second] {
        for hidden in [private_id, group] {
            assert!(
                !answer.to_string().contains(&hidden.to_string()),
                "{answer}"
            );
        }
    }
}

/// The atom's id as an ingest derives it from the text.
fn derived_id() -> Uuid {
    epigraph_ingest::common::ids::atom_id(&ContentHasher::hash(SHARED.as_bytes()))
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_public_document_never_takes_a_private_claim(pool: PgPool) {
    a_public_document_beside_a_private_claim(&pool, Uuid::new_v4(), false).await;
}

/// The private claim holds the id a public atom with this text is given (it
/// was public once, or an older ingest wrote it), so the new atom needs
/// another.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_claim_under_the_atoms_own_id_does_not_stop_the_document(pool: PgPool) {
    a_public_document_beside_a_private_claim(&pool, derived_id(), false).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn another_groups_private_claim_does_not_stop_the_document(pool: PgPool) {
    a_public_document_beside_a_private_claim(&pool, derived_id(), true).await;
}

/// Every BBA and every cached belief in the database.
async fn beliefs(pool: &PgPool) -> serde_json::Value {
    sqlx::query_scalar(
        "SELECT jsonb_build_object( \
           'bbas', (SELECT jsonb_agg(jsonb_build_object('id', m.id, 'claim', m.claim_id, \
                      'slot', m.slot_id, 'masses', m.masses) ORDER BY m.id) \
                      FROM mass_functions m), \
           'beliefs', (SELECT jsonb_agg(jsonb_build_object('id', c.id, 'belief', c.belief, \
                      'pignistic', c.pignistic_prob) ORDER BY c.id) FROM claims c))",
    )
    .fetch_one(pool)
    .await
    .expect("read the beliefs")
}

/// A private claim with the text is published after the document was ingested.
/// The document keeps its own atom: its re-ingest writes nothing and moves no
/// belief, though the published claim is the older. A document that asserts
/// neither takes the claim under the derived id.
async fn a_re_ingest_after_a_publish(pool: &PgPool, private_id: Uuid) {
    let (agent, group) = fixture::seed_agent_with_group(pool, "atom-match-publish").await;
    file_shared(pool, private_id, agent, TenancyDecl::group(group)).await;
    let server = app_role_server(pool).await;
    let first = ingest_public(pool, &server, agent, &document(5)).await;
    let atoms = asserted(pool, &first).await;
    assert_eq!(atoms.len(), 1, "{first}");
    assert_ne!(atoms[0], private_id, "{first}");
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL epigraph.allow_declassify = 'yes'")
        .execute(&mut *tx)
        .await
        .expect("as the publishing act does");
    sqlx::query("UPDATE claims SET visibility = 'public' WHERE id = $1")
        .bind(private_id)
        .execute(&mut *tx)
        .await
        .expect("publish");
    tx.commit().await.expect("commit");
    let before = beliefs(pool).await;

    let again = ingest_public(pool, &server, agent, &document(5)).await;
    assert_eq!(asserted(pool, &again).await, atoms, "{again}");
    assert_eq!(again["relationships_created"], 0, "{again}");
    assert_eq!(again["already_ingested"], true, "{again}");
    assert_eq!(beliefs(pool).await, before, "no belief moved");

    let other = ingest_public(pool, &server, agent, &document(6)).await;
    assert_eq!(asserted(pool, &other).await, [derived_id()], "{other}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_re_ingest_keeps_its_atom_beside_an_older_published_claim(pool: PgPool) {
    a_re_ingest_after_a_publish(&pool, Uuid::new_v4()).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_re_ingest_keeps_its_atom_beside_a_published_claim_under_the_derived_id(pool: PgPool) {
    a_re_ingest_after_a_publish(&pool, derived_id()).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_current_claim_is_taken_before_an_older_retired_one(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "atom-match-current").await;
    let (retired, current) = (Uuid::new_v4(), Uuid::new_v4());
    file_shared(&pool, retired, agent, TenancyDecl::public(group)).await;
    retire(&pool, retired).await;
    file_shared(&pool, current, agent, TenancyDecl::public(group)).await;
    let server = app_role_server(&pool).await;

    let first = ingest_public(&pool, &server, agent, &document(3)).await;
    assert_eq!(asserted(&pool, &first).await, [current], "{first}");
    assert_eq!(first["converged_atoms_retired"], 0, "{first}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_retired_only_match_is_kept_and_counted(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "atom-match-retired").await;
    let retired = Uuid::new_v4();
    file_shared(&pool, retired, agent, TenancyDecl::public(group)).await;
    retire(&pool, retired).await;
    let server = app_role_server(&pool).await;

    let first = ingest_public(&pool, &server, agent, &document(4)).await;
    assert_eq!(asserted(&pool, &first).await, [retired], "{first}");
    assert_eq!(first["converged_atoms_retired"], 1, "{first}");
}
