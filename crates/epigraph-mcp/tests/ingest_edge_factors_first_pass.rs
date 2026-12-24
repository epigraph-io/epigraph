//! A document's own relationships (`supports`, `contradicts`, ...) move belief
//! on the FIRST ingest. The walk gives every atom its belief row before it
//! wires an edge from that atom, and wires a claim's incoming edges before its
//! outgoing ones, so each edge factor is a snapshot of its source's settled
//! belief. A re-ingest of the same document therefore finds the same rows and
//! masses, and adds none. An edge left without a factor is reported
//! (`edges_missing_factor`).

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use epigraph_crypto::AgentSigner;
use epigraph_ingest::document::schema::DocumentExtraction;
use epigraph_mcp::embed::McpEmbedder;
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::ingestion::do_ingest_document;
use sqlx::PgPool;
use std::time::Duration;
use uuid::Uuid;

/// The share of the source's belief a `supports` edge transmits.
const SUPPORTS: f64 = 0.8;

async fn make_server(pool: &PgPool) -> EpiGraphMcpFull {
    fixture::papers_default_to_an_open_licence(pool).await;
    let scoped = fixture::scoped_pool(pool).await;
    let embedder = McpEmbedder::new(pool.clone(), None).with_scoped_pool(scoped.clone());
    EpiGraphMcpFull::new(pool.clone(), AgentSigner::generate(), embedder, false)
        .with_scoped_pool(scoped)
}

fn atom(tag: &str, letter: char) -> String {
    format!("Edge factor atom {letter} of the {tag} document.")
}

/// The path of the `letter`-th atom of the only paragraph.
fn atom_path(letter: char) -> String {
    let index = u32::from(letter) - u32::from('A');
    format!("sections/0/paragraphs/0/atoms/{index}")
}

/// One paragraph with atoms A, B, C, D and `supports` relationships between
/// the given paths, in the given order.
fn document(tag: &str, supports: &[(String, String)]) -> DocumentExtraction {
    let relationships: Vec<serde_json::Value> = supports
        .iter()
        .map(|(source, target)| {
            serde_json::json!({
                "source_path": source,
                "target_path": target,
                "relationship": "supports",
                "rationale": "stated in the text",
                "strength": 0.8
            })
        })
        .collect();
    let atoms = ['A', 'B', 'C', 'D'].map(|l| atom(tag, l));
    serde_json::from_value(serde_json::json!({
        "source": {
            "title": format!("Edge factors: {tag}"),
            "doi": format!("10.9999/edge-factors-{tag}"),
            "source_type": "Paper",
            "authors": [{"name": "Alice Author", "affiliations": [], "roles": ["author"]}]
        },
        "thesis": format!("The thesis of the {tag} document."),
        "thesis_derivation": "TopDown",
        "sections": [{
            "title": "Results",
            "paragraphs": [{
                "text": format!("The paragraph of the {tag} document."),
                "atoms": atoms,
                "generality": [1, 1, 1, 1],
                "confidence": 0.8,
                "evidence_type": "empirical",
                "methodology": "extraction"
            }]
        }],
        "relationships": relationships
    }))
    .expect("fixture parses")
}

fn between_atoms(pairs: &[(char, char)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|&(s, t)| (atom_path(s), atom_path(t)))
        .collect()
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

async fn id_of(pool: &PgPool, content: &str) -> Uuid {
    sqlx::query_scalar("SELECT id FROM claims WHERE content = $1")
        .bind(content)
        .fetch_one(pool)
        .await
        .expect("the atom's id")
}

async fn belief(pool: &PgPool, claim: Uuid) -> f64 {
    sqlx::query_scalar("SELECT belief FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("belief")
}

/// The mass the factor of the edge `source -> target` puts on TRUE, or `None`
/// when the edge has no factor.
async fn factor_mass(pool: &PgPool, source: Uuid, target: Uuid) -> Option<f64> {
    sqlx::query_scalar(
        "SELECT (m.masses->>'0')::float8 FROM edges e \
           JOIN mass_functions m ON m.slot_kind = 'edge' AND m.slot_id = e.id \
                                AND m.claim_id = e.target_id \
          WHERE e.source_id = $1 AND e.target_id = $2 AND e.relationship = 'supports'",
    )
    .bind(source)
    .bind(target)
    .fetch_optional(pool)
    .await
    .expect("read the factor")
}

/// Every BBA and every cached belief in the database, ids included.
async fn ds_state(pool: &PgPool) -> serde_json::Value {
    sqlx::query_scalar(
        "SELECT jsonb_build_object( \
           'bbas', (SELECT jsonb_agg(jsonb_build_object( \
                      'id', m.id, 'claim', m.claim_id, 'slot', m.slot_id, \
                      'strength', m.source_strength, 'masses', m.masses) \
                      ORDER BY m.claim_id, m.slot_id NULLS FIRST) \
                      FROM mass_functions m), \
           'beliefs', (SELECT jsonb_agg(jsonb_build_object( \
                      'id', c.id, 'belief', c.belief, 'plausibility', c.plausibility, \
                      'pignistic', c.pignistic_prob) ORDER BY c.id) FROM claims c))",
    )
    .fetch_one(pool)
    .await
    .expect("read the DS state")
}

fn assert_close(actual: Option<f64>, expected: f64, what: &str) {
    let actual = actual.unwrap_or_else(|| panic!("{what}: the edge has no factor"));
    assert!(
        (actual - expected).abs() < 1e-9,
        "{what}: the factor carries {actual}, the settled source gives {expected}"
    );
}

/// A -> B -> C -> D, listed last edge first. Every factor carries its source's
/// belief after that source's own incoming edge was folded in.
#[sqlx::test(migrations = "../../migrations")]
async fn a_chain_listed_backwards_is_wired_from_its_start(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = make_server(&pool).await;
    let doc = document(
        "chain",
        &between_atoms(&[('C', 'D'), ('B', 'C'), ('A', 'B')]),
    );

    let first = ingest(&server, &viewer, &doc).await;
    let mut ids = Vec::new();
    for l in ['A', 'B', 'C', 'D'] {
        ids.push(id_of(&pool, &atom("chain", l)).await);
    }
    for w in ids.windows(2) {
        let settled = belief(&pool, w[0]).await;
        assert_close(
            factor_mass(&pool, w[0], w[1]).await,
            SUPPORTS * settled,
            "a chain link",
        );
    }
    assert!(
        belief(&pool, ids[1]).await > belief(&pool, ids[0]).await,
        "a supported atom is believed more than the atom that supports it"
    );
    assert_eq!(first["edges_missing_factor"], 0, "{first}");

    let before = ds_state(&pool).await;
    let again = ingest(&server, &viewer, &doc).await;
    assert_eq!(again["already_ingested"], true, "{again}");
    assert_eq!(
        ds_state(&pool).await,
        before,
        "a re-ingest changes no row and no mass"
    );
    assert_eq!(again["edges_missing_factor"], 0, "{again}");
}

/// Two atoms that support each other have no first one. The edge that leaves
/// the pair still waits for both, and a re-ingest changes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_out_of_a_cycle_waits_for_the_cycle(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = make_server(&pool).await;
    let doc = document(
        "cycle",
        &between_atoms(&[('B', 'C'), ('A', 'B'), ('B', 'A')]),
    );

    let first = ingest(&server, &viewer, &doc).await;
    let (b, c) = (
        id_of(&pool, &atom("cycle", 'B')).await,
        id_of(&pool, &atom("cycle", 'C')).await,
    );
    assert_close(
        factor_mass(&pool, b, c).await,
        SUPPORTS * belief(&pool, b).await,
        "the edge out of the cycle",
    );
    assert_eq!(first["edges_missing_factor"], 0, "{first}");

    let before = ds_state(&pool).await;
    ingest(&server, &viewer, &doc).await;
    assert_eq!(ds_state(&pool).await, before, "a re-ingest changes nothing");
}

/// When the DS half of the first ingest was lost, one retry stores what it
/// would have stored: the atoms' BBAs first, then the factors in order.
#[sqlx::test(migrations = "../../migrations")]
async fn a_retry_after_a_lost_ds_half_stores_the_first_masses(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = make_server(&pool).await;
    let doc = document("lost", &between_atoms(&[('B', 'C'), ('A', 'B')]));
    ingest(&server, &viewer, &doc).await;
    let without_row_ids = |mut state: serde_json::Value| {
        for bba in state["bbas"].as_array_mut().expect("bbas") {
            bba.as_object_mut().expect("a bba").remove("id");
        }
        state
    };
    let first = without_row_ids(ds_state(&pool).await);
    for sql in [
        "DELETE FROM mass_functions",
        "DELETE FROM claim_frames",
        "UPDATE claims SET belief = NULL, plausibility = NULL, pignistic_prob = NULL, \
                belief_frame_id = NULL",
    ] {
        sqlx::query(sql)
            .execute(&pool)
            .await
            .expect("lose the half");
    }

    let retry = ingest(&server, &viewer, &doc).await;
    assert_eq!(retry["atom_bbas_backfilled"], 4, "{retry}");
    assert_eq!(retry["claims_missing_bba"], 0, "{retry}");
    assert_eq!(retry["edges_missing_factor"], 0, "{retry}");
    assert_eq!(without_row_ids(ds_state(&pool).await), first, "{retry}");
}

/// A paragraph holds no belief of its own, so its `supports` edge gets no
/// factor. The response says so, on the first ingest and on a re-ingest.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_from_a_claim_without_belief_is_reported(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = make_server(&pool).await;
    let doc = document(
        "paragraph",
        &[
            ("sections/0/paragraphs/0".to_string(), atom_path('A')),
            (atom_path('A'), atom_path('B')),
        ],
    );

    let first = ingest(&server, &viewer, &doc).await;
    assert_eq!(first["edges_missing_factor"], 1, "{first}");
    let again = ingest(&server, &viewer, &doc).await;
    assert_eq!(again["edges_missing_factor"], 1, "{again}");
}

/// The wiring locks every claim it will write before it writes the first row
/// of any of them. Its writes follow the document's relationships, which are
/// in no id order, so taking each claim's lock only when its turn came could
/// deadlock against another writer of the same claims.
#[sqlx::test(migrations = "../../migrations")]
async fn every_claim_is_locked_before_the_first_belief_row(pool: PgPool) {
    const GATE: i64 = 149_149;
    let viewer = fixture::public_viewer(&pool).await;
    let server = make_server(&pool).await;
    let doc = document("locks", &between_atoms(&[('B', 'C'), ('A', 'B')]));
    // Every belief row first files its claim on a frame: hold the first one.
    for ddl in [
        format!(
            "CREATE FUNCTION test_hold_wiring() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN PERFORM pg_advisory_xact_lock({GATE}); RETURN NEW; END $$"
        ),
        "CREATE TRIGGER test_hold_wiring BEFORE INSERT ON claim_frames \
         FOR EACH ROW EXECUTE FUNCTION test_hold_wiring()"
            .to_string(),
    ] {
        sqlx::query(&ddl).execute(&pool).await.expect("test gate");
    }
    let mut gate = pool.begin().await.expect("gate tx");
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(GATE)
        .execute(&mut *gate)
        .await
        .expect("close the gate");

    let task = tokio::spawn(async move { ingest(&server, &viewer, &doc).await });
    let mut waiting = false;
    for _ in 0..600 {
        waiting = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_locks \
              WHERE locktype = 'advisory' AND NOT granted AND objid = $1::bigint::oid \
                AND database = (SELECT oid FROM pg_database WHERE datname = current_database()))",
        )
        .bind(GATE)
        .fetch_one(&pool)
        .await
        .expect("read pg_locks");
        if waiting || task.is_finished() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(waiting, "the wiring reached its first belief row");

    let free: Vec<String> = sqlx::query_scalar(
        "SELECT content FROM claims WHERE content = ANY($1) FOR NO KEY UPDATE SKIP LOCKED",
    )
    .bind(['A', 'B', 'C', 'D'].map(|l| atom("locks", l)).to_vec())
    .fetch_all(&pool)
    .await
    .expect("probe the row locks");
    gate.rollback().await.expect("open the gate");
    let response = task.await.expect("the ingest finishes");
    assert_eq!(free, Vec::<String>::new(), "claims not locked yet");
    assert_eq!(response["edges_missing_factor"], 0, "{response}");
}
