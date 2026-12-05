//! A number an agent supplies is discounted ONCE (backlog 331f7e57, part 2).
//!
//! The `ds_auto` writers built the stored BBA as `m({TRUE}) = c x w` and
//! stored `source_strength = w` with the evidence type, and the fold
//! (`effective_source_strength_profiled`) then resolved the same evidence-type
//! weight `w` as Shafer's reliability discount. A single BBA therefore read
//! `Bel = c x w^2`: a claim submitted at confidence 0.85 as testimony
//! (w = 0.6) read Bel 0.306 instead of 0.51. Hidden at w = 1.0.
//!
//! These tests drive the real writers on a fresh database and check the
//! cached belief, then check that the recompute (the fold every later reader
//! trusts) reproduces it. Each tagged case uses a calibrated type whose weight
//! is below 1, so a second application of the weight is visible.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_engine::calibration::CalibrationConfig;
use epigraph_engine::edge_factor::recompute_claim_belief_on_frame;
use epigraph_mcp::tools::ds_auto::{
    auto_wire_ds_for_claim, auto_wire_ds_update, ensure_binary_frame, DsAutoInput,
};

const CONFIDENCE: f64 = 0.85;

async fn cached_belief(pool: &sqlx::PgPool, claim_id: uuid::Uuid) -> f64 {
    sqlx::query_scalar::<_, Option<f64>>("SELECT belief FROM claims WHERE id = $1")
        .bind(claim_id)
        .fetch_one(pool)
        .await
        .expect("query belief")
        .expect("belief populated by the DS writer")
}

/// The served testimonial weight, read from the calibration the writers use,
/// so the test states the arithmetic rather than a constant that a retune
/// would silently break. It must be below 1 or the test proves nothing.
fn testimonial_weight() -> f64 {
    let w = CalibrationConfig::cached().get_evidence_type_weight("testimonial");
    assert!(
        w < 0.99,
        "testimonial weight {w} hides a double discount; pick a type below 1"
    );
    w
}

/// After the writer cached `bel`, the recompute over the same stored row must
/// leave the cache where the writer put it.
async fn assert_recompute_agrees(
    pool: &sqlx::PgPool,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: uuid::Uuid,
    written: f64,
) {
    let mut conn = pool.acquire().await.expect("acquire");
    let frame_id = ensure_binary_frame(&mut conn, viewer)
        .await
        .expect("binary_truth frame");
    assert!(
        recompute_claim_belief_on_frame(&mut conn, viewer, claim_id, frame_id)
            .await
            .expect("recompute"),
        "the recompute wrote the cache"
    );
    drop(conn);
    let recomputed = cached_belief(pool, claim_id).await;
    assert!(
        (recomputed - written).abs() < 1e-9,
        "writer cached Bel {written}, recompute rewrote it to {recomputed}"
    );
}

/// `submit_claim` / `memorize`'s creation writer.
#[sqlx::test(migrations = "../../migrations")]
async fn creation_bba_reads_c_times_w_not_c_times_w_squared(pool: sqlx::PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let claim_id = seed_claim(&pool, "331f7e57 creation single discount", 0.5).await;
    let agent = seed_agent(&pool).await;
    let w = testimonial_weight();

    let mut conn = pool.acquire().await.expect("acquire");
    let res = auto_wire_ds_for_claim(
        &mut conn,
        &viewer,
        claim_id,
        agent,
        DsAutoInput {
            confidence: CONFIDENCE,
            weight: w,
            supports: true,
            evidence_type: Some("testimonial"),
            evidence_id: None,
        },
    )
    .await
    .expect("auto_wire_ds_for_claim");
    drop(conn);

    let expected = CONFIDENCE * w;
    assert!(
        (res.belief - expected).abs() < 1e-9,
        "one testimonial BBA at c = {CONFIDENCE} must read Bel = c x w = {expected}; got {} \
         (c x w^2 = {} is the double discount)",
        res.belief,
        CONFIDENCE * w * w
    );
    let written = cached_belief(&pool, claim_id).await;
    assert!((written - expected).abs() < 1e-9, "cached Bel {written}");
    assert_recompute_agrees(&pool, &viewer, claim_id, written).await;
}

/// `update_with_evidence`'s writer, on a claim with no other BBA (no seed),
/// so the fold is this one row.
#[sqlx::test(migrations = "../../migrations")]
async fn evidence_bba_reads_c_times_w_not_c_times_w_squared(pool: sqlx::PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let claim_id = seed_claim(&pool, "331f7e57 update single discount", 0.5).await;
    let agent = seed_agent(&pool).await;
    let w = testimonial_weight();

    let mut conn = pool.acquire().await.expect("acquire");
    let res = auto_wire_ds_update(
        &mut conn,
        &viewer,
        claim_id,
        agent,
        CONFIDENCE,
        w,
        true,
        Some("testimonial"),
        None,
        false, // no truth_value seed: the fold is this one BBA
    )
    .await
    .expect("auto_wire_ds_update");
    drop(conn);

    let expected = CONFIDENCE * w;
    assert!(
        (res.belief - expected).abs() < 1e-9,
        "one testimonial BBA at c = {CONFIDENCE} must read Bel = c x w = {expected}; got {}",
        res.belief
    );
    assert_recompute_agrees(&pool, &viewer, claim_id, res.belief).await;
}

/// An untyped BBA: the fold falls back to the stored `source_strength` (the
/// same `w`) as the discount, so it too must be applied once.
#[sqlx::test(migrations = "../../migrations")]
async fn untyped_bba_is_discounted_once_by_its_stored_source_strength(pool: sqlx::PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let claim_id = seed_claim(&pool, "331f7e57 untyped single discount", 0.5).await;
    let agent = seed_agent(&pool).await;
    let w = 0.6;

    let mut conn = pool.acquire().await.expect("acquire");
    let res = auto_wire_ds_update(
        &mut conn, &viewer, claim_id, agent, CONFIDENCE, w, true, None, None, false,
    )
    .await
    .expect("auto_wire_ds_update");
    drop(conn);

    let expected = CONFIDENCE * w;
    assert!(
        (res.belief - expected).abs() < 1e-9,
        "an untyped BBA with source_strength {w} must read Bel = c x w = {expected}; got {}",
        res.belief
    );
    assert_recompute_agrees(&pool, &viewer, claim_id, res.belief).await;
}
