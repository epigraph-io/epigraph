//! A privatization plan over a supporter, and its revert, through the real jobs:
//! what the claims around it count.
//!
//! The supporter believes 0.6. `supports` passes on 0.56 of that, so a claim
//! with no evidence of its own that it supports shows 1 - (1 - 0.336) / 2 =
//! 0.668. Two claims stand beside it:
//!
//! * the successor of a claim it supported. The support moved to the successor
//!   and counts there: 0.668, where the old rule gave it no number;
//! * a claim that only derives from it. `derives_from` carries no belief, so
//!   that claim shows its own evidence, 1 - 0.4 / 2 = 0.8, whatever the
//!   supporter's readers.
//!
//! Restricting, regrouping and their reversal give the same numbers in
//! `epigraph-cli/tests/operator_move_beliefs.rs`.

#[path = "privatization_fixture.rs"]
mod fx;

use epigraph_db::{ClaimRepository, MassFunctionRepository, SupersedeActor, SupersedeTool};
use epigraph_engine::edge_factor::{
    auto_wire_ds_for_edge, ensure_binary_frame, recompute_claim_cached_belief, EdgeFactorOutcome,
};
use fx::viewer_fixture;
use sqlx::PgPool;
use uuid::Uuid;

const SUPPORTED: f64 = 0.668;
const ALONE: f64 = 0.8;

async fn expect(pool: &PgPool, claim: Uuid, want: f64, what: &str) {
    let got: Option<f64> = sqlx::query_scalar("SELECT pignistic_prob FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read the pignistic probability");
    assert!(
        got.is_some_and(|g| (g - want).abs() < 1e-9),
        "{what}: expected {want}, got {got:?}"
    );
}

/// A public claim with evidence of mass 0.6 for it.
async fn believed(pool: &PgPool, agent: Uuid, content: &str) -> Uuid {
    let id = viewer_fixture::seed_public_claim(pool, agent, content).await;
    let (_scoped, bypass) = viewer_fixture::bypass(pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let frame = ensure_binary_frame(&mut conn, &bypass)
        .await
        .expect("binary_truth");
    let ev = viewer_fixture::seed_evidence(pool, id, "testimony").await;
    MassFunctionRepository::store_for_evidence(
        pool,
        id,
        frame,
        Some(agent),
        Some(ev),
        &serde_json::json!({"0": 0.6, "0,1": 0.4}),
        None,
        Some("auto_wire"),
        Some(1.0),
        None,
        "unknown",
        Some(ev),
    )
    .await
    .expect("store a BBA");
    recompute_claim_cached_belief(&mut conn, &bypass, id)
        .await
        .expect("fold");
    id
}

/// Write a link and give it to the edge wire.
async fn link(pool: &PgPool, agent: Uuid, from: Uuid, to: Uuid, rel: &str) -> EdgeFactorOutcome {
    let edge: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', $3) RETURNING id",
    )
    .bind(from)
    .bind(to)
    .bind(rel)
    .fetch_one(pool)
    .await
    .expect("insert a link");
    let (_scoped, bypass) = viewer_fixture::bypass(pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    auto_wire_ds_for_edge(&mut conn, &bypass, edge, agent, from, to, rel)
        .await
        .expect("wire")
}

async fn replay(pool: &PgPool) {
    let (_scoped, bypass) = viewer_fixture::bypass(pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let report =
        epigraph_engine::admin_cascade::replay_deferred(&mut conn, &bypass, "test", 1_000, 5)
            .await
            .expect("replay");
    assert_eq!(
        (report.failed, report.unreadable, report.stuck.len()),
        (0, 0, 0),
        "{report:?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_plan_over_a_supporter_and_its_revert(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    let world = fx::World::seed(&pool).await;
    let agent = world.actor;
    let supporter = believed(&pool, agent, "the supporter").await;
    let derived = believed(&pool, agent, "derives from the supporter").await;
    let old = viewer_fixture::seed_public_claim(&pool, agent, "superseded").await;
    assert_eq!(
        link(&pool, agent, supporter, old, "supports").await,
        EdgeFactorOutcome::Wired
    );
    assert_eq!(
        link(&pool, agent, supporter, derived, "derives_from").await,
        EdgeFactorOutcome::NonEpistemic
    );
    let (new, _) = ClaimRepository::supersede(
        &pool,
        epigraph_core::ClaimId::from_uuid(old),
        "superseded, restated",
        epigraph_core::TruthValue::clamped(0.5),
        "restated",
        SupersedeActor::new(agent, SupersedeTool::SupersedeClaim),
    )
    .await
    .expect("supersede");
    let (_held, bypass) = viewer_fixture::bypass(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let report =
        epigraph_engine::retraction_cascade::cascade_after_supersede(&mut conn, &bypass, old, new)
            .await;
    drop(conn);
    assert!(report.errors.is_empty(), "{report:?}");
    expect(&pool, new, SUPPORTED, "superseded").await;
    expect(&pool, derived, ALONE, "beside its source").await;

    let (plan, _) = fx::create_plan(&pool, &world, &[supporter]).await;
    fx::run_plan(&pool, &world, &scoped, plan, "applying").await;
    assert_eq!(fx::tenancy(&pool, supporter).await.0, "group", "PREMISE");
    replay(&pool).await;
    expect(&pool, derived, ALONE, "the plan holds its source").await;

    let correlation = fx::dispatch(&pool, &world, plan, "reverting").await;
    fx::run_revert(
        &scoped,
        &fx::revert_job(plan, world.actor, &correlation),
        100,
    )
    .await
    .expect("revert");
    assert_eq!(fx::tenancy(&pool, supporter).await.0, "public", "PREMISE");
    for when in ["after the revert", "after the replay"] {
        expect(&pool, new, SUPPORTED, when).await;
        expect(&pool, derived, ALONE, when).await;
        replay(&pool).await;
    }
}

/// A plan over the successor itself, which stands between its supporter and a
/// claim it supports. Private, it still counts its public supporter (0.668). The
/// claim it supports shows 1 - (1 - 0.56 * 0.336) / 2 = 0.59408 before the plan
/// and after the revert.
#[sqlx::test(migrations = "../../migrations")]
async fn a_plan_over_a_successor_and_its_revert(pool: PgPool) {
    const PASSED_ON: f64 = 0.594_08;
    let scoped = fx::scoped(&pool).await;
    let world = fx::World::seed(&pool).await;
    let agent = world.actor;
    let supporter = believed(&pool, agent, "the supporter").await;
    let old = viewer_fixture::seed_public_claim(&pool, agent, "superseded").await;
    let next = viewer_fixture::seed_public_claim(&pool, agent, "supported by it").await;
    for (from, to) in [(supporter, old), (old, next)] {
        assert_eq!(
            link(&pool, agent, from, to, "supports").await,
            EdgeFactorOutcome::Wired
        );
    }
    let (new, _) = ClaimRepository::supersede(
        &pool,
        epigraph_core::ClaimId::from_uuid(old),
        "superseded, restated",
        epigraph_core::TruthValue::clamped(0.5),
        "restated",
        SupersedeActor::new(agent, SupersedeTool::SupersedeClaim),
    )
    .await
    .expect("supersede");
    let (_held, bypass) = viewer_fixture::bypass(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let report =
        epigraph_engine::retraction_cascade::cascade_after_supersede(&mut conn, &bypass, old, new)
            .await;
    drop(conn);
    assert!(report.errors.is_empty(), "{report:?}");
    expect(&pool, new, SUPPORTED, "superseded").await;
    expect(&pool, next, PASSED_ON, "superseded").await;

    let (plan, _) = fx::create_plan(&pool, &world, &[new]).await;
    fx::run_plan(&pool, &world, &scoped, plan, "applying").await;
    assert_eq!(fx::tenancy(&pool, new).await.0, "group", "PREMISE");
    for when in ["private", "private, after the replay"] {
        expect(&pool, new, SUPPORTED, when).await;
        replay(&pool).await;
    }

    let correlation = fx::dispatch(&pool, &world, plan, "reverting").await;
    fx::run_revert(
        &scoped,
        &fx::revert_job(plan, world.actor, &correlation),
        100,
    )
    .await
    .expect("revert");
    for when in ["after the revert", "after the replay"] {
        expect(&pool, new, SUPPORTED, when).await;
        expect(&pool, next, PASSED_ON, when).await;
        replay(&pool).await;
    }
}
