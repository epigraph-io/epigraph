//! A belief cascade repairs a HYPOTHESIS target on the frame its BBAs sit on
//! (backlog 4146768d, review of the one-fold change).
//!
//! An edge into a hypothesis files its BBA on the hypothesis's status frame
//! (`hypothesis_assessment` until promotion), not on `binary_truth`. The
//! cascade entry points (`cascade_after_edge_withdrawal`, reached from the
//! admin cascade after `DELETE /edges/:id`, and the retraction, supersede,
//! dedup and sweep cascades) hand their repair the `binary_truth` frame. Before
//! this fix the repair refolded only that frame: for a hypothesis with no
//! `binary_truth` row the refold wrote nothing, the target was reported
//! `unchanged`, and its cache kept the withdrawn edge's support while its
//! status folded without it, so `get_belief` and the status split again.
//!
//! Pinned here:
//! * a hypothesis whose inputs sit on `hypothesis_assessment` is RECOMPUTED
//!   there, and its cache equals that frame's fold;
//! * a hypothesis whose only inputs are legacy `binary_truth` rows is still
//!   recomputed on `binary_truth` (the fallback), as before the change.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::{FrameRepository, MassFunctionRepository, PgPool};
use epigraph_engine::edge_factor::{ensure_binary_frame, preview_claim_belief_on_frame};
use epigraph_engine::retraction_cascade::cascade_after_edge_withdrawal;
use uuid::Uuid;

/// A claim's cache: belief, plausibility, the frame it records.
type Cache = (Option<f64>, Option<f64>, Option<Uuid>);

async fn cache(pool: &PgPool, id: Uuid) -> Cache {
    sqlx::query_as("SELECT belief, plausibility, belief_frame_id FROM claims WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read the cache")
}

/// A stale cache recorded on `frame`, standing for a fold that still counted
/// an edge BBA the withdrawal has since retracted.
async fn plant_stale(pool: &PgPool, id: Uuid, frame: Uuid) {
    sqlx::query(
        "UPDATE claims SET belief = 0.93, plausibility = 0.99, pignistic_prob = 0.96, \
                           belief_frame_id = $2 \
          WHERE id = $1",
    )
    .bind(id)
    .bind(frame)
    .execute(pool)
    .await
    .expect("plant a stale cache");
}

async fn make_hypothesis(pool: &PgPool, id: Uuid) {
    sqlx::query(
        "UPDATE claims SET properties = COALESCE(properties, '{}'::jsonb) || \
         '{\"hypothesis_status\": \"active\"}' WHERE id = $1",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("mark the claim a hypothesis");
}

async fn hypothesis_frame(pool: &PgPool) -> Uuid {
    let public = fixture::public_viewer(pool).await;
    if let Some(f) = FrameRepository::get_by_name(pool, &public, "hypothesis_assessment")
        .await
        .expect("frame lookup")
    {
        return f.id;
    }
    FrameRepository::create(
        pool,
        "hypothesis_assessment",
        None,
        &["supported".to_string(), "unsupported".to_string()],
    )
    .await
    .expect("hypothesis_assessment frame")
    .id
}

async fn bind(pool: &PgPool, claim: Uuid, frame: Uuid) {
    sqlx::query(
        "INSERT INTO claim_frames (claim_id, frame_id, hypothesis_index) VALUES ($1, $2, 0) \
         ON CONFLICT DO NOTHING",
    )
    .bind(claim)
    .bind(frame)
    .execute(pool)
    .await
    .expect("bind the claim to the frame");
}

async fn store(pool: &PgPool, claim: Uuid, frame: Uuid, agent: Uuid) {
    bind(pool, claim, frame).await;
    MassFunctionRepository::store_with_perspective(
        pool,
        claim,
        frame,
        Some(agent),
        None,
        &serde_json::json!({"0": 0.6, "0,1": 0.4}),
        None,
        None,
        Some(1.0),
        None,
        "unknown",
        None,
    )
    .await
    .expect("store a BBA");
}

/// The hypothesis's surviving inputs sit on `hypothesis_assessment`: the
/// repair refolds that frame, writes the cache, and reports the target
/// recomputed. On the old repair (only `binary_truth` refolded) the target
/// was `unchanged` and kept the planted stale cache.
#[sqlx::test(migrations = "../../migrations")]
async fn a_withdrawal_repairs_a_hypothesis_on_its_status_frame(pool: PgPool) {
    let (_scoped, bypass) = fixture::bypass(&pool).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "cascade-hypothesis").await;
    let ha = hypothesis_frame(&pool).await;

    let h = fixture::seed_public_claim(&pool, agent, "a hypothesis under test").await;
    make_hypothesis(&pool, h).await;
    store(&pool, h, ha, agent).await;
    plant_stale(&pool, h, ha).await;

    let mut conn = pool.acquire().await.expect("acquire");
    let fold = preview_claim_belief_on_frame(&mut conn, &bypass, h, ha)
        .await
        .expect("preview the status fold")
        .expect("the status frame folds an input");
    assert!(
        (fold.belief - 0.93).abs() > 1e-6,
        "PREMISE: the planted cache is not the status fold ({})",
        fold.belief
    );

    let report = cascade_after_edge_withdrawal(&mut conn, &bypass, &[h], 1).await;
    drop(conn);

    assert!(report.errors.is_empty(), "{report:?}");
    assert_eq!(
        report.recomputed,
        vec![h],
        "the hypothesis is refolded on its status frame, not left unchanged: {report:?}"
    );
    assert!(report.unchanged.is_empty(), "{report:?}");

    let (belief, plausibility, frame) = cache(&pool, h).await;
    assert_eq!(frame, Some(ha), "the cache records the status frame");
    let belief = belief.expect("a cached belief");
    let plausibility = plausibility.expect("a cached plausibility");
    assert!(
        (belief - fold.belief).abs() < 1e-9 && (plausibility - fold.plausibility).abs() < 1e-9,
        "the cache equals the status fold (Bel {} Pl {}), got Bel {belief} Pl {plausibility}",
        fold.belief,
        fold.plausibility
    );
}

/// A hypothesis whose only inputs are legacy `binary_truth` rows (wired before
/// the status-frame routing) is still repaired on `binary_truth`: the status
/// frame folds nothing, so the repair falls back to the frame it was handed.
#[sqlx::test(migrations = "../../migrations")]
async fn a_legacy_binary_truth_hypothesis_is_still_repaired_on_binary_truth(pool: PgPool) {
    let (_scoped, bypass) = fixture::bypass(&pool).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "cascade-hypothesis-legacy").await;
    let _ha = hypothesis_frame(&pool).await;
    let binary = {
        let public = fixture::public_viewer(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire");
        ensure_binary_frame(&mut conn, &public)
            .await
            .expect("binary frame")
    };

    let h = fixture::seed_public_claim(&pool, agent, "a legacy-wired hypothesis").await;
    make_hypothesis(&pool, h).await;
    store(&pool, h, binary, agent).await;
    plant_stale(&pool, h, binary).await;

    let mut conn = pool.acquire().await.expect("acquire");
    let fold = preview_claim_belief_on_frame(&mut conn, &bypass, h, binary)
        .await
        .expect("preview the binary fold")
        .expect("binary_truth folds an input");
    let report = cascade_after_edge_withdrawal(&mut conn, &bypass, &[h], 1).await;
    drop(conn);

    assert!(report.errors.is_empty(), "{report:?}");
    assert_eq!(
        report.recomputed,
        vec![h],
        "the legacy hypothesis is refolded on binary_truth: {report:?}"
    );
    let (belief, _, frame) = cache(&pool, h).await;
    assert_eq!(frame, Some(binary), "the cache stays on binary_truth");
    let belief = belief.expect("a cached belief");
    assert!(
        (belief - fold.belief).abs() < 1e-9,
        "the cache equals the binary fold ({}), got {belief}",
        fold.belief
    );
}
