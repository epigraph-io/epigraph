//! Revoking one paper from an atom two papers assert (backlog 610068df): the
//! procedure of `docs/conventions/revoke-a-source.md`, over the real
//! `ingest_document`, `update_with_evidence` and `retract_bba` tools.
//!
//! Two documents that state the same sentence converge on ONE atom. The
//! convergence records that the second paper asserts the atom (its `asserts`
//! edge and its ingest record) but writes no evidence row and no BBA for it,
//! so the only BBA is the first paper's:
//!
//! * retracting that BBA alone keeps the atom current but leaves its belief
//!   vacuous although the second paper still states it
//!   (`a_converged_ingest_leaves_no_support_behind_when_the_first_paper_is_revoked`,
//!   which pins the gap as it is today);
//! * recording the second paper's own evidence first keeps exactly that
//!   paper's support (`recording_the_other_papers_evidence_first_keeps_its_support`).
//!
//! The novelty-gate convergence, which does write the second source's BBA, is
//! `novelty_gate_corroboration_app_role.rs`'s
//! `revoking_the_first_source_keeps_the_claim_and_the_second_sources_support`.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_crypto::AgentSigner;
use epigraph_ingest::document::schema::DocumentExtraction;
use epigraph_mcp::embed::McpEmbedder;
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::bba_retract::{retract_bba, RetractBbaParams};
use epigraph_mcp::tools::claims::update_with_evidence;
use epigraph_mcp::tools::ingestion::do_ingest_document;
use epigraph_mcp::types::UpdateWithEvidenceParams;
use sqlx::PgPool;
use uuid::Uuid;

const EPS: f64 = 1e-9;
const ATOM: &str = "610068df shared atom: the measured gap was 4.2 eV.";
const DOI_A: &str = "10.9999/610068df-paper-a";
const DOI_B: &str = "10.9999/610068df-paper-b";
/// Bel, Pl and BetP of a claim with no live BBA (ruling R-80).
const VACUOUS: (f64, f64, f64) = (0.0, 1.0, 0.5);

async fn make_server(pool: &PgPool) -> EpiGraphMcpFull {
    // Migration 365: a public ingest needs a licence that permits retention.
    fixture::papers_default_to_an_open_licence(pool).await;
    let scoped = fixture::scoped_pool(pool).await;
    let embedder = McpEmbedder::new(pool.clone(), None).with_scoped_pool(scoped.clone());
    EpiGraphMcpFull::new(pool.clone(), AgentSigner::generate(), embedder, false)
        .with_scoped_pool(scoped)
}

/// Ingest a one-paragraph paper that states [`ATOM`]; the tool's response.
async fn ingest_paper(
    pool: &PgPool,
    server: &EpiGraphMcpFull,
    doi: &str,
    title: &str,
) -> serde_json::Value {
    let extraction: DocumentExtraction = serde_json::from_value(serde_json::json!({
        "source": {
            "title": title,
            "doi": doi,
            "source_type": "Paper",
            "authors": [{"name": "Alice Author", "affiliations": [], "roles": ["author"]}]
        },
        "thesis": format!("{title}: the thesis."),
        "thesis_derivation": "TopDown",
        "sections": [{
            "title": "Results",
            "paragraphs": [{
                "text": format!("{title} reports the gap. {ATOM}"),
                "atoms": [ATOM],
                "generality": [1],
                "confidence": 0.8,
                "evidence_type": "empirical"
            }]
        }],
        "relationships": []
    }))
    .expect("fixture parses");
    let viewer = fixture::public_viewer(pool).await;
    let out = do_ingest_document(
        server,
        &viewer,
        &extraction,
        None,
        epigraph_core::VisibilityChoice::Public,
    )
    .await
    .expect("ingest");
    first_text(&out)
}

/// The one claim row [`ATOM`] resolves to.
async fn the_atom(pool: &PgPool) -> Uuid {
    let ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM claims WHERE content = $1")
        .bind(ATOM)
        .fetch_all(pool)
        .await
        .expect("atom rows");
    assert_eq!(ids.len(), 1, "both papers converge on one atom: {ids:?}");
    ids[0]
}

/// The DOIs of the papers with an in-force `asserts` edge onto `claim`.
async fn asserting_papers(pool: &PgPool, claim: Uuid) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT p.doi FROM edges e JOIN papers p ON p.id = e.source_id \
          WHERE e.target_id = $1 AND e.source_type = 'paper' AND e.relationship = 'asserts' \
            AND (e.valid_to IS NULL OR e.valid_to > now()) \
          ORDER BY p.doi",
    )
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("asserting papers")
}

/// The ids of `claim`'s live BBAs, oldest first.
async fn live_bbas(pool: &PgPool, claim: Uuid) -> Vec<Uuid> {
    sqlx::query_scalar(
        "SELECT id FROM mass_functions WHERE claim_id = $1 AND retracted_at IS NULL \
          ORDER BY created_at, id",
    )
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("live BBAs")
}

async fn evidence_rows(pool: &PgPool, claim: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM evidence WHERE claim_id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("evidence count")
}

async fn cached(pool: &PgPool, claim: Uuid) -> (f64, f64, f64) {
    let (bel, pl, betp): (Option<f64>, Option<f64>, Option<f64>) =
        sqlx::query_as("SELECT belief, plausibility, pignistic_prob FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(pool)
            .await
            .expect("cached belief");
    (
        bel.expect("belief"),
        pl.expect("plausibility"),
        betp.expect("pignistic"),
    )
}

fn close(a: (f64, f64, f64), b: (f64, f64, f64)) -> bool {
    (a.0 - b.0).abs() < EPS && (a.1 - b.1).abs() < EPS && (a.2 - b.2).abs() < EPS
}

/// The claim is current and carries no retirement record.
async fn assert_in_force(pool: &PgPool, claim: Uuid) {
    let (current, retired): (bool, Option<String>) =
        sqlx::query_as("SELECT is_current, retired_kind::text FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(pool)
            .await
            .expect("claim row");
    assert!(
        current && retired.is_none(),
        "revoking a source must not retire the claim: is_current={current}, \
         retired_kind={retired:?}"
    );
}

/// Paper B's own evidence on `claim`; the id of its BBA.
async fn attach_paper_b(pool: &PgPool, server: &EpiGraphMcpFull, claim: Uuid) -> Uuid {
    let viewer = fixture::public_viewer(pool).await;
    let out = update_with_evidence(
        server,
        &viewer,
        UpdateWithEvidenceParams {
            submission_id: None,
            canonical_name: None,
            step_index: None,
            claim_id: claim.to_string(),
            evidence_type: "empirical".into(),
            evidence_data: format!("Paper B states it in its Results: {ATOM}"),
            source_url: Some(format!("https://doi.org/{DOI_B}")),
            supports: true,
            strength: 0.8,
            labels: vec![],
        },
        None,
    )
    .await
    .expect("update_with_evidence");
    parse_uuid_field(&first_text(&out), "mass_function_id")
}

async fn retract(pool: &PgPool, server: &EpiGraphMcpFull, bba: Uuid) -> serde_json::Value {
    let viewer = fixture::public_viewer(pool).await;
    let out = retract_bba(
        server,
        &viewer,
        RetractBbaParams {
            mass_function_id: bba.to_string(),
            reason: "the paper this BBA came from was withdrawn".to_string(),
        },
        None,
    )
    .await
    .expect("retract_bba");
    first_text(&out)
}

/// THE GAP, pinned as it is today, not as it should be. When a converging
/// ingest learns to record its own support, this test must change with it, and
/// so must step 2 of `docs/conventions/revoke-a-source.md`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_converged_ingest_leaves_no_support_behind_when_the_first_paper_is_revoked(pool: PgPool) {
    let server = make_server(&pool).await;
    ingest_paper(&pool, &server, DOI_A, "Paper A").await;
    let atom = the_atom(&pool).await;
    let bbas_of_a = live_bbas(&pool, atom).await;
    assert_eq!(bbas_of_a.len(), 1, "paper A wires one BBA");

    ingest_paper(&pool, &server, DOI_B, "Paper B").await;
    assert_eq!(the_atom(&pool).await, atom);
    assert_eq!(
        asserting_papers(&pool, atom).await,
        [DOI_A, DOI_B],
        "both papers are on record as asserting the atom"
    );
    assert_eq!(
        (
            live_bbas(&pool, atom).await,
            evidence_rows(&pool, atom).await
        ),
        (bbas_of_a.clone(), 1),
        "the converging ingest adds neither a BBA nor an evidence row"
    );

    let out = retract(&pool, &server, bbas_of_a[0]).await;
    assert_eq!(out["belief_vacated"], true, "{out}");
    assert_in_force(&pool, atom).await;
    assert_eq!(
        asserting_papers(&pool, atom).await,
        [DOI_A, DOI_B],
        "the `asserts` edges are the ingest's record, not support: a BBA retraction leaves them"
    );
    assert!(close(cached(&pool, atom).await, VACUOUS));

    // Ingesting paper B again does not give its support back: the retracted
    // row holds the ingesting agent's key on the atom, so a new BBA there is
    // refused (RT07) and the ingest reports the atom as still without one.
    let again = ingest_paper(&pool, &server, DOI_B, "Paper B").await;
    assert_eq!(
        (&again["claims_ds_wired"], &again["claims_missing_bba"]),
        (&0.into(), &1.into()),
        "{again}"
    );
    assert!(live_bbas(&pool, atom).await.is_empty());
    assert!(close(cached(&pool, atom).await, VACUOUS));
}

/// The documented order: record the surviving paper's evidence, then retract
/// the revoked paper's BBA. What is left is exactly the surviving paper's
/// support, measured on a claim that only ever had that evidence.
#[sqlx::test(migrations = "../../migrations")]
async fn recording_the_other_papers_evidence_first_keeps_its_support(pool: PgPool) {
    let server = make_server(&pool).await;
    ingest_paper(&pool, &server, DOI_A, "Paper A").await;
    ingest_paper(&pool, &server, DOI_B, "Paper B").await;
    let atom = the_atom(&pool).await;
    let bba_a = live_bbas(&pool, atom).await[0];

    let bba_b = attach_paper_b(&pool, &server, atom).await;
    assert_eq!(live_bbas(&pool, atom).await, [bba_a, bba_b]);
    let with_both = cached(&pool, atom).await;

    let out = retract(&pool, &server, bba_a).await;
    assert_eq!(
        (&out["belief_recomputed"], &out["belief_vacated"]),
        (&true.into(), &false.into()),
        "{out}"
    );
    assert_in_force(&pool, atom).await;
    assert_eq!(
        live_bbas(&pool, atom).await,
        [bba_b],
        "paper B's BBA is intact"
    );
    assert_eq!(
        evidence_rows(&pool, atom).await,
        2,
        "both evidence rows are kept for audit"
    );

    // The oracle: a claim that never had paper A.
    let control = seed_claim(&pool, "610068df control: only paper B states this.", 0.5).await;
    attach_paper_b(&pool, &server, control).await;
    let only_b = cached(&pool, control).await;
    let left = cached(&pool, atom).await;
    assert!(
        close(left, only_b),
        "left {left:?}, paper B alone {only_b:?}"
    );
    assert!(
        only_b.0 > 0.0 && with_both.0 > only_b.0 + EPS,
        "CALIBRATION: each paper moves the belief (both {with_both:?}, B {only_b:?})"
    );

    // Revoking the last source empties the belief and still keeps the claim.
    let out = retract(&pool, &server, bba_b).await;
    assert_eq!(out["belief_vacated"], true, "{out}");
    assert!(close(cached(&pool, atom).await, VACUOUS));
    assert_in_force(&pool, atom).await;
}
