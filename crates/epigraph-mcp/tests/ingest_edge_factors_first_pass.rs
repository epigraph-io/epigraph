//! A document's own relationships (`supports`, `contradicts`, ...) move belief
//! on the FIRST ingest. The walk gives every atom its belief row before it
//! wires an edge from that atom, and wires a claim's incoming edges before its
//! outgoing ones, so each edge factor is a snapshot of its source's settled
//! belief. A re-ingest of the same document therefore finds the same rows and
//! masses, and adds none. An edge still waiting for its factor is reported
//! (`edges_missing_factor`), and a re-ingest wires it.
//!
//! An atom or edge whose write fails is named (`belief_write_failures`), and no
//! factor is taken from a claim that lacks its part; a write that loses a lock
//! conflict is repeated instead. A claim that waits for review and is committed
//! while a walk links it is wired once.
//!
//! The wiring runs in short transactions, each locking the claims it writes
//! before its first write and releasing them when it commits.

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
    parsed(document_json(tag, supports))
}

fn parsed(document: serde_json::Value) -> DocumentExtraction {
    serde_json::from_value(document).expect("fixture parses")
}

fn document_json(tag: &str, supports: &[(String, String)]) -> serde_json::Value {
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
    serde_json::json!({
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
    })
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

/// The path of paragraph `index` of the only section.
fn paragraph_path(index: usize) -> String {
    format!("sections/0/paragraphs/{index}")
}

fn paragraph(tag: &str, index: usize) -> String {
    format!("Paragraph {index} of the {tag} document, without atoms.")
}

/// [`document`] with two more paragraphs that have no atoms: a claim the
/// ingest gives no mass of its own, but which can hold a supporter's.
fn document_with_bare_paragraphs(tag: &str, supports: &[(String, String)]) -> DocumentExtraction {
    let mut json = document_json(tag, supports);
    let paragraphs = json["sections"][0]["paragraphs"]
        .as_array_mut()
        .expect("paragraphs");
    for index in [1, 2] {
        paragraphs.push(serde_json::json!({
            "text": paragraph(tag, index),
            "atoms": [],
            "generality": [],
            "confidence": 0.8
        }));
    }
    parsed(json)
}

/// Two paragraphs without atoms support each other, and an atom supports one
/// of them. The edge from the other is listed first, before its source has a
/// belief: it is wired once the step has given it one.
#[sqlx::test(migrations = "../../migrations")]
async fn a_cycle_of_paragraphs_is_wired_once_a_belief_reaches_it(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = make_server(&pool).await;
    let doc = document_with_bare_paragraphs(
        "bare",
        &[
            (paragraph_path(2), paragraph_path(1)),
            (paragraph_path(1), paragraph_path(2)),
            (atom_path('A'), paragraph_path(1)),
        ],
    );

    let first = ingest(&server, &viewer, &doc).await;
    let (one, two) = (
        id_of(&pool, &paragraph("bare", 1)).await,
        id_of(&pool, &paragraph("bare", 2)).await,
    );
    assert_close(
        factor_mass(&pool, two, one).await,
        SUPPORTS * belief(&pool, two).await,
        "the edge listed before its source had a belief",
    );
    assert_eq!(first["edges_missing_factor"], 0, "{first}");

    let before = ds_state(&pool).await;
    ingest(&server, &viewer, &doc).await;
    assert_eq!(ds_state(&pool).await, before, "a re-ingest changes nothing");
}

/// A paragraph holds no belief of its own, and here nothing supports it, so
/// its `supports` edge can have no factor and is not reported as missing one.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_whose_source_never_holds_a_belief_is_not_reported(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = make_server(&pool).await;
    let doc = document_with_bare_paragraphs(
        "paragraph",
        &[
            (paragraph_path(1), atom_path('A')),
            (atom_path('A'), atom_path('B')),
        ],
    );

    for _ in 0..2 {
        let response = ingest(&server, &viewer, &doc).await;
        assert_eq!(response["edges_missing_factor"], 0, "{response}");
    }
    let (p, a) = (
        id_of(&pool, &paragraph("paragraph", 1)).await,
        id_of(&pool, &atom("paragraph", 'A')).await,
    );
    assert_eq!(factor_mass(&pool, p, a).await, None);
}

/// Refuse, at `when`, every belief row an edge gives to a claim whose content
/// is `target`.
async fn refuse_factors_onto(pool: &PgPool, when: &str, target: &str) {
    let (kind, timing) = match when {
        "commit" => ("CONSTRAINT TRIGGER", "DEFERRABLE INITIALLY DEFERRED"),
        _ => ("TRIGGER", ""),
    };
    for ddl in [
        format!(
            "CREATE FUNCTION test_refuse_factor() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
               IF NEW.slot_kind = 'edge' AND EXISTS (SELECT 1 FROM claims \
                    WHERE id = NEW.claim_id AND content = '{target}') THEN \
                 RAISE EXCEPTION 'test: factor refused'; \
               END IF; RETURN NEW; END $$"
        ),
        format!(
            "CREATE {kind} test_refuse_factor AFTER INSERT ON mass_functions {timing} \
             FOR EACH ROW EXECUTE FUNCTION test_refuse_factor()"
        ),
    ] {
        sqlx::query(&ddl).execute(pool).await.expect("test trigger");
    }
}

/// The wiring commits step by step. When it stops between two steps, what is
/// committed stays, the response counts every edge left, and a re-ingest wires
/// those from the same beliefs a complete first ingest would have used.
#[sqlx::test(migrations = "../../migrations")]
async fn a_half_stopped_between_steps_is_completed_by_a_re_ingest(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = make_server(&pool).await;
    // The cycle A, B is a step of its own, before the edges that leave it.
    let doc = document(
        "stopped",
        &between_atoms(&[('C', 'D'), ('B', 'C'), ('A', 'B'), ('B', 'A')]),
    );
    refuse_factors_onto(&pool, "commit", &atom("stopped", 'C')).await;

    let first = ingest(&server, &viewer, &doc).await;
    assert_eq!(first["claims_missing_bba"], 0, "{first}");
    assert_eq!(first["edges_missing_factor"], 2, "{first}");
    let mut ids = Vec::new();
    for l in ['A', 'B', 'C', 'D'] {
        ids.push(id_of(&pool, &atom("stopped", l)).await);
    }
    let committed = (
        factor_mass(&pool, ids[0], ids[1]).await,
        factor_mass(&pool, ids[1], ids[0]).await,
    );
    assert!(
        committed.0.is_some() && committed.1.is_some(),
        "the step before the stop is stored: {committed:?}"
    );
    for w in ids[1..].windows(2) {
        assert_eq!(factor_mass(&pool, w[0], w[1]).await, None, "{first}");
    }

    sqlx::query("DROP TRIGGER test_refuse_factor ON mass_functions")
        .execute(&pool)
        .await
        .expect("allow the factors");
    let again = ingest(&server, &viewer, &doc).await;
    assert_eq!(again["edges_missing_factor"], 0, "{again}");
    for w in ids[1..].windows(2) {
        assert_close(
            factor_mass(&pool, w[0], w[1]).await,
            SUPPORTS * belief(&pool, w[0]).await,
            "an edge wired by the re-ingest",
        );
    }
    let before = ds_state(&pool).await;
    ingest(&server, &viewer, &doc).await;
    assert_eq!(ds_state(&pool).await, before, "nothing is left to wire");
}

/// Two relationships of the document may name one edge; it lacks one factor.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_named_twice_is_counted_once(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = make_server(&pool).await;
    let doc = document("twice", &between_atoms(&[('A', 'B'), ('A', 'B')]));
    refuse_factors_onto(&pool, "insert", &atom("twice", 'B')).await;

    for _ in 0..2 {
        let response = ingest(&server, &viewer, &doc).await;
        assert_eq!(response["edges_missing_factor"], 1, "{response}");
    }
}

/// End every belief row that `condition` admits (over `NEW`) with `sqlstate`
/// and `message`: each time, or only the first `times`. Counted in a sequence,
/// which a rollback does not undo.
async fn fail_belief_rows(
    pool: &PgPool,
    condition: &str,
    (sqlstate, message): (&str, &str),
    times: Option<i64>,
) {
    let times = times.unwrap_or(i64::MAX);
    sqlx::raw_sql(&format!(
        "CREATE SEQUENCE test_failures; GRANT ALL ON SEQUENCE test_failures TO PUBLIC; \
         CREATE FUNCTION test_fail_belief_row() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
           IF {condition} THEN IF nextval('test_failures') <= {times} THEN \
             RAISE EXCEPTION USING ERRCODE = '{sqlstate}', MESSAGE = '{message}'; \
           END IF; END IF; RETURN NEW; END $$; \
         CREATE TRIGGER test_fail_belief_row AFTER INSERT ON mass_functions \
           FOR EACH ROW EXECUTE FUNCTION test_fail_belief_row()"
    ))
    .execute(pool)
    .await
    .expect("test trigger");
}

/// How often [`fail_belief_rows`]' condition held.
async fn attempts(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT last_value FROM test_failures")
        .fetch_one(pool)
        .await
        .expect("read the attempts")
}

async fn allow_belief_rows(pool: &PgPool) {
    sqlx::query("DROP TRIGGER test_fail_belief_row ON mass_functions")
        .execute(pool)
        .await
        .expect("allow the rows");
}

/// Condition of [`fail_belief_rows`]: a row of `slot` (`edge`, or an atom's
/// own) on the claim with this text.
fn row_on(slot: &str, content: &str) -> String {
    let slot = match slot {
        "edge" => "NEW.slot_kind = 'edge'",
        _ => "NEW.slot_kind IS NULL",
    };
    format!(
        "{slot} AND EXISTS (SELECT 1 FROM claims \
                             WHERE id = NEW.claim_id AND content = '{content}')"
    )
}

async fn edge_between(pool: &PgPool, source: Uuid, target: Uuid) -> Uuid {
    sqlx::query_scalar(
        "SELECT id FROM edges WHERE source_id = $1 AND target_id = $2 \
                                AND relationship = 'supports'",
    )
    .bind(source)
    .bind(target)
    .fetch_one(pool)
    .await
    .expect("the edge")
}

async fn ids_of(pool: &PgPool, tag: &str) -> [Uuid; 4] {
    [
        id_of(pool, &atom(tag, 'A')).await,
        id_of(pool, &atom(tag, 'B')).await,
        id_of(pool, &atom(tag, 'C')).await,
        id_of(pool, &atom(tag, 'D')).await,
    ]
}

const REFUSED: (&str, &str) = ("P0001", "test: row refused");
const DEADLOCK: (&str, &str) = ("40P01", "deadlock detected");
const LOCK_TIMEOUT: (&str, &str) = ("55P03", "canceling statement due to lock timeout");

/// A failed edge is named in the answer, and no factor is taken from a claim it
/// was to move, or from one behind it; the rest of the document is wired. A
/// re-ingest reports the same until the edge can be wired, then stores what an
/// ingest without the failure stores.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_edge_holds_back_the_edges_behind_it(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = make_server(&pool).await;
    let doc = document(
        "edgefail",
        &between_atoms(&[('A', 'B'), ('B', 'C'), ('C', 'D'), ('A', 'D')]),
    );
    fail_belief_rows(
        &pool,
        &row_on("edge", &atom("edgefail", 'B')),
        REFUSED,
        None,
    )
    .await;

    for _ in 0..2 {
        let response = ingest(&server, &viewer, &doc).await;
        let [a, b, c, d] = ids_of(&pool, "edgefail").await;
        assert_eq!(
            response["belief_write_failures"],
            serde_json::json!([{"kind": "edge", "id": edge_between(&pool, a, b).await}]),
            "{response}"
        );
        assert_eq!(response["claims_missing_bba"], 0, "{response}");
        assert_eq!(response["edges_missing_factor"], 3, "{response}");
        assert_eq!(factor_mass(&pool, b, c).await, None, "from B, incomplete");
        assert_eq!(factor_mass(&pool, c, d).await, None, "from C, behind B");
        assert_close(
            factor_mass(&pool, a, d).await,
            SUPPORTS * belief(&pool, a).await,
            "an edge the failure does not touch",
        );
    }

    allow_belief_rows(&pool).await;
    let again = ingest(&server, &viewer, &doc).await;
    assert_eq!(again["edges_missing_factor"], 0, "{again}");
    assert!(again.get("belief_write_failures").is_none(), "{again}");
    assert!(again.get("edges_outdated_factor").is_none(), "{again}");
    let [a, b, c, d] = ids_of(&pool, "edgefail").await;
    for (source, target) in [(a, b), (b, c), (c, d)] {
        assert_close(
            factor_mass(&pool, source, target).await,
            SUPPORTS * belief(&pool, source).await,
            "an edge wired by the re-ingest",
        );
    }
}

/// The same for an atom whose own mass function fails.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_atom_holds_back_the_edges_behind_it(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = make_server(&pool).await;
    // B is supported by D as well, so it holds a belief without A's part.
    let doc = document(
        "atomfail",
        &between_atoms(&[('A', 'B'), ('D', 'B'), ('B', 'C')]),
    );
    fail_belief_rows(&pool, &row_on("own", &atom("atomfail", 'A')), REFUSED, None).await;

    for _ in 0..2 {
        let response = ingest(&server, &viewer, &doc).await;
        let [a, b, c, d] = ids_of(&pool, "atomfail").await;
        assert_eq!(
            response["belief_write_failures"],
            serde_json::json!([{"kind": "claim", "id": a}]),
            "{response}"
        );
        assert_eq!(response["claims_missing_bba"], 1, "{response}");
        assert_eq!(response["edges_missing_factor"], 2, "{response}");
        assert_eq!(factor_mass(&pool, a, b).await, None);
        assert_eq!(factor_mass(&pool, b, c).await, None, "from B, incomplete");
        assert!(factor_mass(&pool, d, b).await.is_some(), "D is complete");
    }

    allow_belief_rows(&pool).await;
    let again = ingest(&server, &viewer, &doc).await;
    assert_eq!(again["claims_missing_bba"], 0, "{again}");
    assert_eq!(again["edges_missing_factor"], 0, "{again}");
    assert!(again.get("belief_write_failures").is_none(), "{again}");
    let [a, b, c, _] = ids_of(&pool, "atomfail").await;
    for (source, target) in [(a, b), (b, c)] {
        assert_close(
            factor_mass(&pool, source, target).await,
            SUPPORTS * belief(&pool, source).await,
            "an edge wired by the re-ingest",
        );
    }
}

/// A mass function a person retracted is refused when the ingest writes its key
/// again. That is reported, but the belief without it is the intended one: the
/// edges behind it are wired.
#[sqlx::test(migrations = "../../migrations")]
async fn a_retracted_mass_function_holds_nothing_back(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = make_server(&pool).await;
    let first = document("withdrawn", &between_atoms(&[('A', 'B')]));
    ingest(&server, &viewer, &first).await;
    let [a, b, c, d] = ids_of(&pool, "withdrawn").await;
    let edge = edge_between(&pool, a, b).await;
    for (claim, slot) in [(a, None), (b, Some(edge))] {
        let row: Uuid = sqlx::query_scalar(
            "SELECT id FROM mass_functions WHERE claim_id = $1 AND slot_id IS NOT DISTINCT FROM $2",
        )
        .bind(claim)
        .bind(slot)
        .fetch_one(&pool)
        .await
        .expect("the mass function");
        let retraction = epigraph_mcp::tools::bba_retract::RetractBbaParams {
            mass_function_id: row.to_string(),
            reason: "withdrawn for the test".to_string(),
        };
        epigraph_mcp::tools::bba_retract::retract_bba(&server, &viewer, retraction, None)
            .await
            .expect("retract");
    }

    let second = document(
        "withdrawn",
        &between_atoms(&[('A', 'B'), ('B', 'C'), ('C', 'D')]),
    );
    let response = ingest(&server, &viewer, &second).await;
    assert_eq!(response["claims_missing_bba"], 1, "{response}");
    assert_eq!(
        response["belief_write_failures"][0],
        serde_json::json!({"kind": "claim", "id": a}),
        "{response}"
    );
    for (source, target) in [(b, c), (c, d)] {
        assert_close(
            factor_mass(&pool, source, target).await,
            SUPPORTS * belief(&pool, source).await,
            "an edge behind the retracted row",
        );
    }
}

/// A write that loses a lock conflict is not a failed atom or edge: its
/// transaction gives way and is repeated, and the ingest ends complete.
#[sqlx::test(migrations = "../../migrations")]
async fn a_lost_lock_conflict_is_repeated(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = make_server(&pool).await;
    for (n, (slot, conflict)) in [
        ("own", DEADLOCK),
        ("own", LOCK_TIMEOUT),
        ("edge", DEADLOCK),
        ("edge", LOCK_TIMEOUT),
    ]
    .into_iter()
    .enumerate()
    {
        let tag = format!("conflict{n}");
        let doc = document(&tag, &between_atoms(&[('A', 'B'), ('B', 'C')]));
        fail_belief_rows(&pool, &row_on(slot, &atom(&tag, 'B')), conflict, Some(2)).await;
        let response = ingest(&server, &viewer, &doc).await;
        assert_eq!(attempts(&pool).await, 3, "{slot} {conflict:?}");
        assert_eq!(response["claims_ds_wired"], 4, "{response}");
        assert_eq!(response["claims_missing_bba"], 0, "{response}");
        assert_eq!(response["edges_missing_factor"], 0, "{response}");
        assert!(
            response.get("belief_write_failures").is_none(),
            "{response}"
        );
        let [a, b, c, _] = ids_of(&pool, &tag).await;
        for (source, target) in [(a, b), (b, c)] {
            assert_close(
                factor_mass(&pool, source, target).await,
                SUPPORTS * belief(&pool, source).await,
                "an edge of the repeated wiring",
            );
        }
        allow_belief_rows(&pool).await;
        sqlx::raw_sql("DROP FUNCTION test_fail_belief_row(); DROP SEQUENCE test_failures")
            .execute(&pool)
            .await
            .expect("drop the test trigger's parts");
    }
}

/// A conflict that does not end stops the wiring after a bounded number of
/// tries: nothing is wired past it, and the answer counts what is left.
#[sqlx::test(migrations = "../../migrations")]
async fn a_lock_conflict_that_does_not_end_stops_the_wiring(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = make_server(&pool).await;
    let doc = document("endless", &between_atoms(&[('A', 'B'), ('B', 'C')]));
    fail_belief_rows(
        &pool,
        &row_on("edge", &atom("endless", 'B')),
        DEADLOCK,
        None,
    )
    .await;

    let response = ingest(&server, &viewer, &doc).await;
    assert_eq!(attempts(&pool).await, 5);
    assert_eq!(response["claims_missing_bba"], 0, "{response}");
    assert_eq!(response["edges_missing_factor"], 2, "{response}");
    assert_eq!(
        response["belief_wiring_stopped"], "lock_conflict",
        "{response}"
    );
    let [_, b, c, _] = ids_of(&pool, "endless").await;
    assert_eq!(factor_mass(&pool, b, c).await, None);

    allow_belief_rows(&pool).await;
    let again = ingest(&server, &viewer, &doc).await;
    assert_eq!(again["edges_missing_factor"], 0, "{again}");
    assert!(again.get("belief_wiring_stopped").is_none(), "{again}");
}

/// The edges are wired in several transactions; one that fails in the first
/// holds back an edge behind it in the next.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_edge_holds_back_a_later_transactions_edges(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = make_server(&pool).await;
    // A -> B -> ... -> L: eleven edges, one more than a transaction wires.
    let letters: Vec<char> = ('A'..='L').collect();
    let chain: Vec<(char, char)> = letters.windows(2).map(|w| (w[0], w[1])).collect();
    let mut json = document_json("long", &between_atoms(&chain));
    let paragraph = &mut json["sections"][0]["paragraphs"][0];
    paragraph["atoms"] = letters.iter().map(|l| atom("long", *l)).collect();
    paragraph["generality"] = letters.iter().map(|_| 1).collect();
    let doc = parsed(json);
    fail_belief_rows(&pool, &row_on("edge", &atom("long", 'B')), REFUSED, None).await;

    let response = ingest(&server, &viewer, &doc).await;
    assert_eq!(response["claims_missing_bba"], 0, "{response}");
    assert_eq!(response["edges_missing_factor"], 11, "{response}");
    let (k, l) = (
        id_of(&pool, &atom("long", 'K')).await,
        id_of(&pool, &atom("long", 'L')).await,
    );
    assert_eq!(factor_mass(&pool, k, l).await, None, "from K, behind B");
}

/// `document(tag)` as another paper: its atoms are the same claims.
fn twin(tag: &str, n: u32, supports: &[(String, String)]) -> DocumentExtraction {
    let mut json = document_json(tag, supports);
    json["source"]["title"] = format!("Twin {n} of {tag}").into();
    json["source"]["doi"] = format!("10.9999/twin-{n}-{tag}").into();
    json["thesis"] = format!("The thesis of twin {n} of {tag}.").into();
    json["sections"][0]["paragraphs"][0]["text"] =
        format!("The paragraph of twin {n} of {tag}.").into();
    parsed(json)
}

/// Two documents that state the same links between stored atoms, in opposite
/// orders, ingested at the same time: each link is stored and counted once, and
/// neither ingest fails. The second waits before it writes any of them. No lock
/// is taken for a link of a new atom, nor for one that is stored already.
#[sqlx::test(migrations = "../../migrations")]
async fn two_documents_that_state_one_link_store_it_once(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = make_server(&pool).await;
    ingest(&server, &viewer, &document("shared", &[])).await;
    sqlx::raw_sql(
        "CREATE FUNCTION test_gate() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN PERFORM pg_advisory_xact_lock_shared(777); RETURN NEW; END $$; \
         CREATE TRIGGER zz_test_gate AFTER INSERT ON edges FOR EACH ROW \
         WHEN (NEW.relationship = 'supports' AND NEW.source_type = 'claim') \
         EXECUTE FUNCTION test_gate()",
    )
    .execute(&pool)
    .await
    .expect("create the gate");
    // Sessions that wait for a lock, and links' own locks that are held.
    let waits = || async {
        sqlx::query_as::<_, (i64, i64)>(
            "SELECT (SELECT count(*) FROM pg_stat_activity \
                      WHERE datname = current_database() AND wait_event_type = 'Lock'), \
                    (SELECT count(*) FROM pg_locks \
                      WHERE granted AND locktype = 'advisory' AND objsubid = 2 \
                        AND database = (SELECT oid FROM pg_database \
                                         WHERE datname = current_database()) \
                        AND classid::int8 = \
                            (hashtext('epigraph.link_fact')::int8 & 4294967295))",
        )
        .fetch_one(&pool)
        .await
        .expect("read the locks")
    };
    let pairs = [('A', 'B'), ('B', 'C'), ('C', 'D')];
    let reversed = [('C', 'D'), ('B', 'C'), ('A', 'B')];
    let new = document("unshared", &between_atoms(&pairs));
    let twins = [
        twin("shared", 1, &between_atoms(&pairs)),
        twin("shared", 2, &between_atoms(&reversed)),
    ];
    let mut grown = pairs.to_vec();
    grown.push(('A', 'D'));
    let grown = document("unshared", &between_atoms(&grown));
    for (docs, locks) in [(&[new][..], 0), (&[grown][..], 1), (&twins[..], 3)] {
        let mut gate = pool.begin().await.expect("begin");
        sqlx::query("SELECT pg_advisory_xact_lock(777)")
            .execute(&mut *gate)
            .await
            .expect("close the gate");
        let all = futures::future::join_all(docs.iter().map(|d| ingest(&server, &viewer, d)));
        tokio::pin!(all);
        let parked = async {
            loop {
                let (waiting, held) = waits().await;
                if waiting == i64::try_from(docs.len()).expect("few") {
                    return held;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        let held = tokio::select! {
            _ = &mut all => panic!("no ingest met the gate"),
            held = parked => held,
        };
        assert_eq!(held, locks, "the links' locks held");
        gate.rollback().await.expect("open the gate");
        for response in all.await {
            assert_eq!(response["edges_missing_factor"], 0, "{response}");
        }
    }
    let [a, b, c, d] = ids_of(&pool, "shared").await;
    for (source, target) in [(a, b), (b, c), (c, d)] {
        // (`edge_between` expects one row)
        let links: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM edges \
              WHERE source_id = $1 AND target_id = $2 AND relationship = 'supports'",
        )
        .bind(source)
        .bind(target)
        .fetch_one(&pool)
        .await
        .expect("count the links");
        assert_eq!(links, 1);
        assert_eq!(wired_once(&pool, source, target).await, (1, 1));
    }
}

/// A factor is taken once. When a re-ingest completes a belief that factors
/// were already taken from, it says how many: those behind the atom or the
/// edge it wired, and no other.
#[sqlx::test(migrations = "../../migrations")]
async fn a_re_ingest_counts_the_factors_its_own_writes_outdate(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = make_server(&pool).await;
    let doc = document(
        "outdated",
        &between_atoms(&[('A', 'B'), ('B', 'C'), ('D', 'C')]),
    );
    let first = ingest(&server, &viewer, &doc).await;
    assert!(first.get("edges_outdated_factor").is_none(), "{first}");
    let [a, b, _, _] = ids_of(&pool, "outdated").await;
    let edge = edge_between(&pool, a, b).await;

    // (the row an earlier ingest had left out, factors taken without it)
    for (claim, slot, outdated) in [(a, None, 2), (b, Some(edge), 1)] {
        let lost = sqlx::query(
            "DELETE FROM mass_functions WHERE claim_id = $1 AND slot_id IS NOT DISTINCT FROM $2",
        )
        .bind(claim)
        .bind(slot)
        .execute(&pool)
        .await
        .expect("lose the row");
        assert_eq!(lost.rows_affected(), 1);
        let again = ingest(&server, &viewer, &doc).await;
        assert_eq!(again["edges_missing_factor"], 0, "{again}");
        assert_eq!(again["edges_outdated_factor"], outdated, "{again}");
        let third = ingest(&server, &viewer, &doc).await;
        assert!(third.get("edges_outdated_factor").is_none(), "{third}");
    }
}

/// The edge from the atom `source` to `target`: its edge-slot BBAs and its
/// factors.
async fn wired_once(pool: &PgPool, source: Uuid, target: Uuid) -> (i64, i64) {
    let edge = edge_between(pool, source, target).await;
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM mass_functions \
                  WHERE slot_kind = 'edge' AND slot_id = $1 AND claim_id = $2), \
                (SELECT count(*) FROM factors WHERE properties->>'source_edge_id' = $1::text)",
    )
    .bind(edge)
    .bind(target)
    .fetch_one(pool)
    .await
    .expect("read the wiring")
}

/// Wait until a session of this database waits for a lock, or fail when
/// `other` ends first.
async fn until_blocked<T>(pool: &PgPool, other: &tokio::task::JoinHandle<T>, case: &str) {
    for _ in 0..600 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
              WHERE datname = current_database() AND wait_event_type = 'Lock')",
        )
        .fetch_one(pool)
        .await
        .expect("read the waits");
        if waiting {
            return;
        }
        assert!(!other.is_finished(), "{case}: it did not wait");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{case}: nothing waits");
}

/// A document repeats a claim that waits for review, and the claim is committed
/// while the document's walk is open: whichever comes first, the document's
/// link has its factor and its mass function once.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_of_a_claim_committed_during_the_ingest_is_wired_once(pool: PgPool) {
    const GATE: i64 = 243_243;
    let server = make_server(&pool).await;
    let public = fixture::public_viewer(&pool).await;
    sqlx::raw_sql(&format!(
        "CREATE FUNCTION test_hold_walk() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN PERFORM pg_advisory_xact_lock({GATE}); RETURN NEW; END $$; \
         CREATE TRIGGER test_hold_walk AFTER INSERT ON edges \
         FOR EACH ROW WHEN (NEW.relationship = 'supports') EXECUTE FUNCTION test_hold_walk()"
    ))
    .execute(&pool)
    .await
    .expect("test gate");

    for (waits, walk_first) in [('A', true), ('A', false), ('B', true), ('B', false)] {
        let case = format!("atom {waits} waits, walk first: {walk_first}");
        let tag = format!("commit{waits}{walk_first}");
        ingest(&server, &public, &document(&tag, &[])).await;
        let [a, b, _, _] = ids_of(&pool, &tag).await;
        let waiting = if waits == 'A' { a } else { b };
        // The state machine only goes the other way (417).
        sqlx::raw_sql(&format!(
            "BEGIN; SET LOCAL session_replication_role = replica; \
             UPDATE claims SET candidate_state = 'candidate' WHERE id = '{waiting}'; COMMIT"
        ))
        .execute(&pool)
        .await
        .expect("stage the claim");
        let author: Uuid = sqlx::query_scalar("SELECT agent_id FROM claims WHERE id = $1")
            .bind(waiting)
            .fetch_one(&pool)
            .await
            .expect("the author");
        let reviewer = epigraph_db::visibility::Viewer::resolve(&pool, author)
            .await
            .expect("reviewer");
        let doc = document(&tag, &between_atoms(&[('A', 'B')]));
        let walk = {
            let (server, pool) = (server.clone(), pool.clone());
            async move {
                let viewer = fixture::public_viewer(&pool).await;
                ingest(&server, &viewer, &doc).await
            }
        };
        let scoped = fixture::scoped_pool(&pool).await;
        let mut review = scoped.begin_as(&reviewer).await.expect("begin");

        if walk_first {
            let mut gate = pool.begin().await.expect("gate tx");
            sqlx::query("SELECT pg_advisory_xact_lock($1)")
                .bind(GATE)
                .execute(&mut *gate)
                .await
                .expect("close the gate");
            let walk = tokio::spawn(walk);
            until_blocked(&pool, &walk, &case).await;
            {
                let commit = epigraph_engine::candidate_review::commit_claims(
                    &mut review,
                    &reviewer,
                    std::slice::from_ref(&waiting),
                    None,
                );
                tokio::pin!(commit);
                tokio::select! {
                    _ = &mut commit => panic!("{case}: the commit did not wait for the walk"),
                    () = tokio::time::sleep(Duration::from_secs(1)) => {}
                }
                gate.rollback().await.expect("open the gate");
                assert_eq!(commit.await.expect("commit").decided, [waiting], "{case}");
            }
            review.commit().await.expect("commit the review");
            walk.await.expect("the walk");
        } else {
            let done = epigraph_engine::candidate_review::commit_claims(
                &mut review,
                &reviewer,
                &[waiting],
                None,
            )
            .await
            .expect("commit");
            assert_eq!(done.decided, [waiting], "{case}");
            let walk = tokio::spawn(walk);
            until_blocked(&pool, &walk, &case).await;
            review.commit().await.expect("commit the review");
            let response = walk.await.expect("the walk");
            assert!(response.get("waiting_candidates").is_none(), "{response}");
            assert_eq!(response["edges_missing_factor"], 0, "{response}");
        }
        assert_eq!(wired_once(&pool, a, b).await, (1, 1), "{case}");
    }
}

/// Ingest `doc` with the first `INSERT` into `table` that `condition` admits
/// held by a gate, and return which atoms of `tag` another session finds locked
/// meanwhile. The ingest then finishes, with no edge left without a factor.
async fn locked_while_waiting(
    pool: &PgPool,
    tag: &str,
    doc: DocumentExtraction,
    (table, condition): (&str, &str),
) -> Vec<char> {
    const GATE: i64 = 149_149;
    let viewer = fixture::public_viewer(pool).await;
    let server = make_server(pool).await;
    for ddl in [
        format!(
            "CREATE FUNCTION test_hold_wiring() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN PERFORM pg_advisory_xact_lock({GATE}); RETURN NEW; END $$"
        ),
        format!(
            "CREATE TRIGGER test_hold_wiring BEFORE INSERT ON {table} \
             FOR EACH ROW WHEN ({condition}) EXECUTE FUNCTION test_hold_wiring()"
        ),
    ] {
        sqlx::query(&ddl).execute(pool).await.expect("test gate");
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
        .fetch_one(pool)
        .await
        .expect("read pg_locks");
        if waiting || task.is_finished() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(waiting, "the wiring reached the gate");

    let letters = ['A', 'B', 'C', 'D'];
    let free: Vec<String> = sqlx::query_scalar(
        "SELECT content FROM claims WHERE content = ANY($1) FOR NO KEY UPDATE SKIP LOCKED",
    )
    .bind(letters.map(|l| atom(tag, l)).to_vec())
    .fetch_all(pool)
    .await
    .expect("probe the row locks");
    gate.rollback().await.expect("open the gate");
    let response = task.await.expect("the ingest finishes");
    assert_eq!(response["edges_missing_factor"], 0, "{response}");
    letters
        .into_iter()
        .filter(|l| !free.contains(&atom(tag, *l)))
        .collect()
}

/// The wiring locks every claim a transaction will write before it writes the
/// first row of any of them. Its writes follow the document's relationships,
/// which are in no id order, so taking each claim's lock only when its turn
/// came could deadlock against another writer of the same claims.
#[sqlx::test(migrations = "../../migrations")]
async fn every_atom_is_locked_before_the_first_belief_row(pool: PgPool) {
    let doc = document("locks", &between_atoms(&[('B', 'C'), ('A', 'B')]));
    // Every belief row first files its claim on a frame.
    let locked = locked_while_waiting(&pool, "locks", doc, ("claim_frames", "true")).await;
    assert_eq!(locked, ['A', 'B', 'C', 'D']);
}

/// The same for the factors: all targets of the transaction, and no claim
/// besides. The atoms' own transaction has let go of the others.
#[sqlx::test(migrations = "../../migrations")]
async fn only_the_targets_are_locked_while_the_factors_are_written(pool: PgPool) {
    let doc = document("targets", &between_atoms(&[('B', 'C'), ('A', 'B')]));
    let gate = ("mass_functions", "NEW.slot_kind = 'edge'");
    let locked = locked_while_waiting(&pool, "targets", doc, gate).await;
    assert_eq!(locked, ['B', 'C']);
}

/// A document's link that is stored twice has one factor. Whichever copy holds
/// it, a re-ingest adds none to the other and reports none missing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_stored_twice_keeps_one_factor(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = make_server(&pool).await;
    let doc = document("twice", &between_atoms(&[('A', 'B')]));
    let first = ingest(&server, &viewer, &doc).await;
    assert_eq!(first["edges_missing_factor"], 0, "{first}");
    let source = id_of(&pool, &atom("twice", 'A')).await;
    let target = id_of(&pool, &atom("twice", 'B')).await;
    let link: Uuid = sqlx::query_scalar(
        "SELECT id FROM edges WHERE source_id = $1 AND target_id = $2 \
                                AND relationship = 'supports'",
    )
    .bind(source)
    .bind(target)
    .fetch_one(&pool)
    .await
    .expect("the document's link");
    let copy: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'supports') RETURNING id",
    )
    .bind(source)
    .bind(target)
    .fetch_one(&pool)
    .await
    .expect("store the link again");
    for (holder, other) in [(link, copy), (copy, link)] {
        sqlx::query(
            "UPDATE mass_functions SET slot_id = $1 WHERE slot_kind = 'edge' AND slot_id = $2",
        )
        .bind(holder)
        .bind(other)
        .execute(&pool)
        .await
        .expect("move the factor");
        let before = ds_state(&pool).await;
        let again = ingest(&server, &viewer, &doc).await;
        assert_eq!(again["edges_missing_factor"], 0, "{again}");
        assert_eq!(ds_state(&pool).await, before, "{again}");
    }
}

/// The factors of a document's symmetric links are written under the pair's
/// lock, taken before any target's row: while the ingest waits for a pair, the
/// other writer of that fact can lock every claim of the document.
#[sqlx::test(migrations = "../../migrations")]
async fn a_symmetric_pair_is_locked_before_any_target(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = make_server(&pool).await;
    let mut value = document_json("pair", &between_atoms(&[('A', 'B')]));
    value["relationships"][0]["relationship"] = "contradicts".into();
    let doc: DocumentExtraction = parsed(value);
    let first = ingest(&server, &viewer, &doc).await;
    assert_eq!(first["edges_missing_factor"], 0, "{first}");
    let source = id_of(&pool, &atom("pair", 'A')).await;
    let target = id_of(&pool, &atom("pair", 'B')).await;
    // The same fact the other way round, and neither copy counted.
    for sql in [
        "DELETE FROM mass_functions WHERE slot_kind = 'edge' AND claim_id IN ($1, $2)",
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'contradicts')",
    ] {
        sqlx::query(sql)
            .bind(target)
            .bind(source)
            .execute(&pool)
            .await
            .expect("store the copy, drop the factor");
    }
    let mut held = pool.begin().await.expect("begin");
    epigraph_db::EdgeRepository::lock_symmetric_pairs_conn(
        &mut held,
        &[(target, source, "contradicts")],
    )
    .await
    .expect("hold the pair");
    let task = tokio::spawn(async move { ingest(&server, &viewer, &doc).await });
    let mut waiting = false;
    for _ in 0..600 {
        waiting = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                             WHERE datname = current_database() AND wait_event = 'advisory')",
        )
        .fetch_one(&pool)
        .await
        .expect("read the waits");
        if waiting || task.is_finished() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(waiting, "the ingest waits for the pair");
    sqlx::query("SELECT 1 FROM claims WHERE id = ANY($1) FOR UPDATE NOWAIT")
        .bind([source, target])
        .execute(&mut *held)
        .await
        .expect("the waiting ingest holds neither claim");
    held.commit().await.expect("release");
    let again = task.await.expect("the ingest finishes");
    assert_eq!(again["edges_missing_factor"], 0, "{again}");
    let stored: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mass_functions WHERE slot_kind = 'edge' AND claim_id IN ($1, $2)",
    )
    .bind(source)
    .bind(target)
    .fetch_one(&pool)
    .await
    .expect("count the factors");
    assert_eq!(stored, 1);
}
