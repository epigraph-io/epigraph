//! PROTOTYPE (perspectival demo · option ii): ingest a practitioner interview through
//! the REAL claim-write path (`update_with_evidence` → `ds_auto` → frame function)
//! by mapping the demo's source-PROVENANCE types onto the kernel's canonical
//! `evidence_type` vocabulary, instead of the bespoke repo-tier write the
//! `perspectival_interview_merge` harness (`crates/epigraph-engine/examples/`) uses.
//!
//! Provenance → canonical mapping (kept 4-way distinct, no collapse):
//!   source_practitioner → testimonial
//!   source_clinical     → empirical
//!   source_survey       → statistical
//!   source_tradition    → regulatory   (tradition canon as authoritative source)
//!
//! WHAT THIS PROVED before backlog 331f7e57 (see below; the part that held up):
//!   - canonical evidence_type survives ingestion (no normalize-drop), and
//!   - the per-perspective frame function discounts each BBA by the asking
//!     lens's reliability for that canonical type — so the tradition_observer (high
//!     testimonial) moves a lot while the skeptic (≈0 testimonial) stays put,
//!     exactly the demo's behaviour — all through the real API tool.
//!
//! BACKLOG 331f7e57 MOVED THE DEMO. `update_with_evidence`'s `strength` is the
//! caller's own number, so it is now stored as an `agent_assessment` BBA,
//! whatever `evidence_type` the call declares (the declared type stays on the
//! evidence row). A lens therefore no longer tells a declared-`testimonial`
//! update from a declared-`empirical` one on that path: the declared type was
//! the agent choosing the weight of its own number, which the item removes. Its
//! stated replacement is per-agent reliability through perspective
//! `source_reliability`, a later step. So this file now pins two things:
//!   - `declared_type_no_longer_steers_a_lens_on_update_with_evidence`: the new
//!     contract, every lens moves both claims by the same amount;
//!   - `canonical_typed_bba_preserves_per_lens_discount`: the per-lens discount
//!     itself, on the path that still stores the declared canonical type
//!     (`submit_ds_evidence` with `evidence_type`, not routed by 331f7e57).
//!
//! WHAT THIS EXPOSES (the part that flattens — see eprintln + the doc on C2):
//!   `update_with_evidence`/`ds_auto` write a ONE-SIDED simple-support BBA on a
//!   SHARED BINARY {TRUE,FALSE} frame (`build_binary_bba`: m({TRUE|FALSE}) =
//!   conf, m(Θ) = rest). The demo's TWO-SIDED, TYPED-frame BBAs
//!   ({efficacious,no_effect}, {safe,harmful}) cannot ride this path: e.g.
//!   treatment-d safety {safe 0.20, harmful 0.55, θ 0.25} can only be expressed as
//!   `supports=false, strength≈0.55`, losing the explicit 0.20 safe mass and
//!   the typed frame. Faithful typed-frame full-BBA ingestion still needs the
//!   repo tier (today) or a kernel feature (the filed request).

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use std::collections::HashMap;

use epigraph_db::PerspectiveRepository;
use epigraph_engine::belief_query::get_perspective_belief;
use epigraph_mcp::tools::claims::update_with_evidence;
use epigraph_mcp::tools::ds_auto::ensure_binary_frame;
use epigraph_mcp::types::{SubmitDsEvidenceParams, UpdateWithEvidenceParams};
use uuid::Uuid;

async fn add_evidence(
    server: &epigraph_mcp::EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    claim: Uuid,
    evidence_type: &str,
    supports: bool,
    strength: f64,
    note: &str,
) {
    update_with_evidence(
        server,
        viewer,
        UpdateWithEvidenceParams {
            submission_id: None,
            canonical_name: None,
            step_index: None,
            claim_id: claim.to_string(),
            evidence_type: evidence_type.to_string(),
            evidence_data: note.to_string(),
            source_url: None,
            supports,
            strength,
            labels: vec![],
        },
        None,
    )
    .await
    .expect("update_with_evidence");
}

/// The four observer lenses, reliability keyed on the CANONICAL vocabulary.
fn lenses() -> [(&'static str, HashMap<String, f64>); 4] {
    [
        (
            "tradition_observer",
            HashMap::from([
                ("testimonial".into(), 0.85),
                ("regulatory".into(), 0.70),
                ("empirical".into(), 0.30),
                ("statistical".into(), 0.25),
            ]),
        ),
        (
            "clinical_observer",
            HashMap::from([
                ("empirical".into(), 0.90),
                ("statistical".into(), 0.85),
                ("testimonial".into(), 0.10),
                ("regulatory".into(), 0.20),
            ]),
        ),
        (
            "regulatory_observer",
            HashMap::from([
                ("regulatory".into(), 0.80),
                ("statistical".into(), 0.60),
                ("empirical".into(), 0.50),
                ("testimonial".into(), 0.35),
            ]),
        ),
        (
            "skeptic_observer",
            HashMap::from([
                ("statistical".into(), 0.40),
                ("empirical".into(), 0.30),
                ("regulatory".into(), 0.05),
                ("testimonial".into(), 0.02),
            ]),
        ),
    ]
}

async fn create_lenses(pool: &sqlx::PgPool) -> Vec<(String, Uuid)> {
    let mut persp: Vec<(String, Uuid)> = Vec::new();
    for (name, rel) in &lenses() {
        let row = PerspectiveRepository::create(
            pool,
            name,
            None,
            None,
            Some("observer"),
            &[],
            None,
            None,
        )
        .await
        .expect("create perspective");
        PerspectiveRepository::set_source_reliability(pool, row.id, rel)
            .await
            .expect("set reliability");
        persp.push(((*name).to_string(), row.id));
    }
    persp
}

/// Each lens's BetP for `claim` on `frame`. An `async fn` rather than a
/// closure: `epigraph_db::Viewer` is not `Clone`, and taking every input by
/// reference avoids duplicating read authority per call.
async fn read(
    pool: &sqlx::PgPool,
    viewer: &epigraph_db::visibility::Viewer,
    persp: &[(String, Uuid)],
    claim: Uuid,
    frame: Uuid,
) -> Vec<(String, f64)> {
    let mut out: Vec<(String, f64)> = Vec::new();
    for (k, id) in persp {
        let b = get_perspective_belief(pool, viewer, claim, frame, *id)
            .await
            .expect("belief");
        out.push((k.clone(), b.pignistic_prob));
    }
    out
}

fn lens_value(rows: &[(String, f64)], lens: &str) -> f64 {
    rows.iter().find(|(k, _)| k == lens).expect("lens row").1
}

/// Backlog 331f7e57: through `update_with_evidence`, the same strength
/// declared `testimonial` on one claim and `empirical` on another reads the
/// same for EVERY lens, because both are stored as the caller's
/// `agent_assessment`. Before the fix the tradition lens (testimonial 0.85,
/// empirical 0.30) and the clinical lens (testimonial 0.10, empirical 0.90)
/// moved the two claims in opposite directions.
#[sqlx::test(migrations = "../../migrations")]
async fn declared_type_no_longer_steers_a_lens_on_update_with_evidence(pool: sqlx::PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    // Scoped: `update_with_evidence` writes on author-stamped transactions.
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let persp = create_lenses(&pool).await;
    let frame = ensure_binary_frame(&mut pool.acquire().await.expect("acquire"), &viewer)
        .await
        .expect("binary frame");

    let c_testimony = seed_claim(&pool, "treatment-e is efficacious for symptom-5.", 0.5).await;
    let c_trial = seed_claim(&pool, "treatment-a is efficacious for symptom-6.", 0.5).await;
    add_evidence(
        &server,
        &viewer,
        c_testimony,
        "testimonial",
        true,
        0.8,
        "practitioner: foremost treatment, strong in symptom-5",
    )
    .await;
    add_evidence(
        &server,
        &viewer,
        c_trial,
        "empirical",
        true,
        0.8,
        "source_clinical: RCT signal",
    )
    .await;

    let testimony = read(&pool, &viewer, &persp, c_testimony, frame).await;
    let trial = read(&pool, &viewer, &persp, c_trial, frame).await;
    for (lens, _) in &persp {
        let (t, e) = (lens_value(&testimony, lens), lens_value(&trial, lens));
        eprintln!("  {lens:24} declared testimonial {t:.3} | declared empirical {e:.3}");
        assert!(
            (t - e).abs() < 1e-9,
            "{lens}: the declared type must not steer the lens on an agent number \
             (testimonial {t} vs empirical {e})"
        );
    }
    // Non-vacuity: the evidence moved belief off the indifferent 0.5.
    assert!(
        lens_value(&testimony, "tradition_observer") > 0.5 + 1e-6,
        "the update must register for the lens: {testimony:?}"
    );
}

fn typed_bba(claim: Uuid, frame: Uuid, evidence_type: &str) -> SubmitDsEvidenceParams {
    SubmitDsEvidenceParams {
        claim_id: claim.to_string(),
        frame_id: frame.to_string(),
        hypothesis_index: 0,
        masses: serde_json::json!({"0": 0.8, "~": 0.2}),
        reliability: None,
        combination_method: None,
        gamma: None,
        perspective_id: None,
        evidence_type: Some(evidence_type.to_string()),
        locality_tag: None,
    }
}

/// The per-lens discount itself survives the canonical mapping, on a BBA that
/// still carries its declared canonical type (`submit_ds_evidence` with
/// `evidence_type`): the testimony-trusting lens reads the `testimonial` BBA
/// above the `empirical` one, and the trial-trusting lens the reverse.
#[sqlx::test(migrations = "../../migrations")]
async fn canonical_typed_bba_preserves_per_lens_discount(pool: sqlx::PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let persp = create_lenses(&pool).await;
    let frame = ensure_binary_frame(&mut pool.acquire().await.expect("acquire"), &viewer)
        .await
        .expect("binary frame");

    let c_testimony = seed_claim(&pool, "treatment-e is efficacious for symptom-5.", 0.5).await;
    let c_trial = seed_claim(&pool, "treatment-a is efficacious for symptom-6.", 0.5).await;
    epigraph_mcp::tools::ds::submit_ds_evidence(
        &server,
        &viewer,
        typed_bba(c_testimony, frame, "testimonial"),
        None,
    )
    .await
    .expect("submit_ds_evidence testimonial");
    epigraph_mcp::tools::ds::submit_ds_evidence(
        &server,
        &viewer,
        typed_bba(c_trial, frame, "empirical"),
        None,
    )
    .await
    .expect("submit_ds_evidence empirical");

    let testimony = read(&pool, &viewer, &persp, c_testimony, frame).await;
    let trial = read(&pool, &viewer, &persp, c_trial, frame).await;
    for (lens, _) in &persp {
        eprintln!(
            "  {lens:24} testimonial BBA {:.3} | empirical BBA {:.3}",
            lens_value(&testimony, lens),
            lens_value(&trial, lens)
        );
    }
    let tradition =
        lens_value(&testimony, "tradition_observer") - lens_value(&trial, "tradition_observer");
    let clinical =
        lens_value(&testimony, "clinical_observer") - lens_value(&trial, "clinical_observer");
    assert!(
        tradition > 0.10,
        "the testimony-trusting lens must read the testimonial BBA higher: {tradition:+.3}"
    );
    assert!(
        clinical < -0.10,
        "the trial-trusting lens must read the empirical BBA higher: {clinical:+.3}"
    );
}
