//! Backlog 411124c3: a document ingest writes its atoms' BBAs after the walk
//! commits, on a second, best-effort transaction. When that half is lost (the
//! connection drops between the two, or its commit fails) the atoms are
//! stored with no BBA. A retry of the same ingest converges on every atom, so
//! it used to create nothing, wire nothing, and leave them without a BBA for
//! good.
//!
//! The contract pinned here: a re-ingest gives a converged atom of its own
//! agent that has no BBA its BBA, idempotently (a third run adds no second
//! row), and reports it (`atom_bbas_backfilled`, `claims_missing_bba`). An
//! atom another agent authored is left as it is.
//!
//! The lost DS half is simulated by deleting the atoms' BBAs after the first
//! ingest, which leaves the database exactly as a lost second transaction
//! does: claims, edges and evidence committed, no `mass_functions` row.
//!
//! Public ingests converge on atoms by content hash, which reports the row's
//! author; a private or team ingest writes its atoms by their scope-derived
//! id, which does not. Both arms are covered, the second on the application
//! role (row security enforced).

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_crypto::AgentSigner;
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_ingest::document::schema::DocumentExtraction;
use epigraph_mcp::embed::McpEmbedder;
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::ingestion::do_ingest_document;
use sqlx::PgPool;
use uuid::Uuid;

async fn make_server(pool: &PgPool) -> EpiGraphMcpFull {
    // Migration 365: a public ingest needs a licence that permits retention.
    fixture::papers_default_to_an_open_licence(pool).await;
    let scoped = fixture::scoped_pool(pool).await;
    let signer = AgentSigner::generate();
    let embedder = McpEmbedder::new(pool.clone(), None).with_scoped_pool(scoped.clone());
    EpiGraphMcpFull::new(pool.clone(), signer, embedder, false).with_scoped_pool(scoped)
}

const ATOMS: [&str; 3] = [
    "411124c3 atom one: the measured gap was 4.2 eV.",
    "411124c3 atom two: the gap closes under strain.",
    "411124c3 atom three: strain was applied uniaxially.",
];

/// Chunk 2 of a chunked document, with three atoms.
fn chunk(title: &str, doi: &str) -> DocumentExtraction {
    serde_json::from_value(serde_json::json!({
        "source": {
            "title": title,
            "doi": doi,
            "source_type": "Paper",
            "authors": [{"name": "Alice Author", "affiliations": [], "roles": ["author"]}],
            "metadata": {"chapter_index": 2}
        },
        "thesis": format!("{title}: the thesis."),
        "thesis_derivation": "TopDown",
        "sections": [{
            "title": "Results",
            "paragraphs": [{
                "text": format!("{title}: the measured gap was 4.2 eV, and it closes under uniaxial strain."),
                "atoms": ATOMS,
                "generality": [1, 1, 1],
                "confidence": 0.8,
                "evidence_type": "empirical"
            }]
        }],
        "relationships": []
    }))
    .expect("fixture parses")
}

async fn atom_ids(pool: &PgPool) -> Vec<Uuid> {
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM claims WHERE content = ANY($1) AND properties->>'level' = '3' ORDER BY id",
    )
    .bind(ATOMS.map(str::to_string).to_vec())
    .fetch_all(pool)
    .await
    .expect("atom ids");
    assert_eq!(ids.len(), ATOMS.len(), "one row per atom");
    ids
}

/// The atom's own BBAs: no perspective, no slot (an edge factor on the atom
/// is slot-keyed and is not one).
async fn own_bbas(pool: &PgPool, atom: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM mass_functions \
         WHERE claim_id = $1 AND perspective_id IS NULL AND slot_kind IS NULL \
           AND combination_method = 'auto_wire'",
    )
    .bind(atom)
    .fetch_one(pool)
    .await
    .expect("count BBAs")
}

/// Lose the DS half: the atoms keep their rows, edges and evidence, and no BBA.
async fn lose_the_ds_half(pool: &PgPool, atoms: &[Uuid]) {
    sqlx::query("DELETE FROM mass_functions WHERE claim_id = ANY($1)")
        .bind(atoms)
        .execute(pool)
        .await
        .expect("delete the atoms' BBAs");
    for &a in atoms {
        assert_eq!(own_bbas(pool, a).await, 0, "the DS half is lost for {a}");
    }
}

async fn ingest(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    extraction: &DocumentExtraction,
) -> serde_json::Value {
    let result = do_ingest_document(
        server,
        viewer,
        extraction,
        None,
        epigraph_core::VisibilityChoice::Public,
    )
    .await
    .expect("ingest");
    common::first_text(&result)
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_reingest_backfills_the_bbas_a_lost_ds_half_left_missing(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = make_server(&pool).await;
    let doc = chunk("411124c3 chunked paper", "10.9999/411124c3-backfill");

    let first = ingest(&server, &viewer, &doc).await;
    let atoms = atom_ids(&pool).await;
    for &a in &atoms {
        assert_eq!(
            own_bbas(&pool, a).await,
            1,
            "first ingest wires {a}: {first}"
        );
    }

    lose_the_ds_half(&pool, &atoms).await;

    let retry = ingest(&server, &viewer, &doc).await;
    assert_eq!(
        retry["already_ingested"], true,
        "the retry converges: {retry}"
    );
    for &a in &atoms {
        assert_eq!(
            own_bbas(&pool, a).await,
            1,
            "the retry gives {a} its BBA back: {retry}"
        );
    }
    assert_eq!(retry["atom_bbas_backfilled"], 3, "{retry}");
    assert_eq!(retry["claims_missing_bba"], 0, "{retry}");

    // Idempotent: a third run finds every atom wired and adds nothing.
    let third = ingest(&server, &viewer, &doc).await;
    for &a in &atoms {
        assert_eq!(own_bbas(&pool, a).await, 1, "no second BBA on {a}: {third}");
    }
    assert_eq!(third["atom_bbas_backfilled"], 0, "{third}");
    assert_eq!(third["claims_missing_bba"], 0, "{third}");
    assert_eq!(first["claims_missing_bba"], 0, "{first}");
    assert_eq!(first["atom_bbas_backfilled"], 0, "{first}");
}

/// The backfill repairs this agent's own lost write. It does not add a BBA to
/// an atom another agent authored, which a document converging onto it has
/// never done.
#[sqlx::test(migrations = "../../migrations")]
async fn an_atom_another_agent_authored_is_left_alone(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let first_agent = make_server(&pool).await;
    let second_agent = make_server(&pool).await;

    ingest(
        &first_agent,
        &viewer,
        &chunk("411124c3 first paper", "10.9999/411124c3-first"),
    )
    .await;
    let atoms = atom_ids(&pool).await;
    lose_the_ds_half(&pool, &atoms).await;

    // Another agent's document with the same atoms converges onto them.
    let other = ingest(
        &second_agent,
        &viewer,
        &chunk("411124c3 second paper", "10.9999/411124c3-second"),
    )
    .await;
    assert_eq!(
        atom_ids(&pool).await,
        atoms,
        "the second document converges on the same atoms: {other}"
    );
    for &a in &atoms {
        assert_eq!(
            own_bbas(&pool, a).await,
            0,
            "{a} is not this agent's: {other}"
        );
    }
    assert_eq!(other["atom_bbas_backfilled"], 0, "{other}");

    // CONTROL: the authoring agent's own re-ingest does repair them.
    let repaired = ingest(
        &first_agent,
        &viewer,
        &chunk("411124c3 first paper", "10.9999/411124c3-first"),
    )
    .await;
    for &a in &atoms {
        assert_eq!(own_bbas(&pool, a).await, 1, "CONTROL {a}: {repaired}");
    }
}

async fn app_role_server(pool: &PgPool) -> EpiGraphMcpFull {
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

async fn private_ingest(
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
        epigraph_core::VisibilityChoice::Private,
    )
    .await
    .unwrap_or_else(|e| panic!("private ingest: {e:?}"));
    common::first_text(&out)
}

/// A PRIVATE ingest writes its atoms by their scope-derived id, so the walk
/// does not learn who wrote a row it converges on. Its own lost BBAs are
/// repaired all the same, on the application role.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_reingest_backfills_its_scoped_atoms_on_the_app_role(pool: PgPool) {
    let (agent, _group) = fixture::seed_agent_with_group(&pool, "411124c3-private").await;
    let server = app_role_server(&pool).await;
    let doc = chunk("411124c3 private paper", "10.9999/411124c3-private");
    let first = private_ingest(&pool, &server, agent, &doc).await;
    let atoms = atom_ids(&pool).await;
    for &a in &atoms {
        assert_eq!(
            own_bbas(&pool, a).await,
            1,
            "first ingest wires {a}: {first}"
        );
    }

    lose_the_ds_half(&pool, &atoms).await;

    let retry = private_ingest(&pool, &server, agent, &doc).await;
    assert_eq!(
        atom_ids(&pool).await,
        atoms,
        "the retry converges on the scoped atoms: {retry}"
    );
    for &a in &atoms {
        assert_eq!(
            own_bbas(&pool, a).await,
            1,
            "the private retry gives {a} its BBA back: {retry}"
        );
    }
    assert_eq!(retry["atom_bbas_backfilled"], 3, "{retry}");
    assert_eq!(retry["claims_missing_bba"], 0, "{retry}");
}
