//! Backlog d36606ef: an identical resubmission of a stored BBA writes nothing.
//!
//! Every BBA writer shares one upsert (`MassFunctionRepository::store_keyed`,
//! keyed on `mass_functions_unique_per_key`). Its `DO UPDATE` used to rewrite
//! the row whatever it held, `created_at = NOW()` included. `created_at` is
//! what elects a claim's cache-owner frame when no owner is recorded
//! (`cache_owner_frame_for_claim`'s last key), so re-sending the SAME BBA
//! moved the claim's cache to another frame, and every resubmission left a
//! new row version. The upsert now updates only when a written column
//! differs; an unchanged write keeps the row exactly as stored and still
//! returns its id.

#[path = "viewer_fixture.rs"]
mod fixture;

use chrono::{DateTime, Utc};
use epigraph_db::repos::mass_function::{BbaSlot, MassFunctionRepository};
use sqlx::PgPool;
use uuid::Uuid;

async fn seed_frame(pool: &PgPool, tag: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['h0','h1']::text[]) RETURNING id",
    )
    .bind(format!("d36606ef-{tag}-{}", Uuid::new_v4()))
    .fetch_one(pool)
    .await
    .expect("seed frame")
}

/// `(created_at, xmin)` of one row: `xmin` changes with every row version, so
/// it tells "written again with the same values" from "not written".
async fn version(pool: &PgPool, id: Uuid) -> (DateTime<Utc>, String) {
    sqlx::query_as("SELECT created_at, xmin::text FROM mass_functions WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read the row's version")
}

async fn owner(
    pool: &PgPool,
    viewer: &epigraph_db::visibility::Viewer,
    claim: Uuid,
) -> Option<Uuid> {
    MassFunctionRepository::cache_owner_frame_for_claim(pool, viewer, claim)
        .await
        .expect("cache owner")
}

async fn store(
    pool: &PgPool,
    claim: Uuid,
    frame: Uuid,
    agent: Uuid,
    masses: &serde_json::Value,
) -> Uuid {
    MassFunctionRepository::store_with_perspective(
        pool,
        claim,
        frame,
        Some(agent),
        None,
        masses,
        None,
        Some("discount"),
        Some(1.0),
        Some("empirical"),
        "unknown",
        None,
    )
    .await
    .expect("store the BBA")
}

/// An identical resubmission keeps the id, `created_at` and the row version,
/// so the claim's cache-owner frame stays where the first write put it; a
/// changed mass still rewrites the row and moves `created_at`.
#[sqlx::test(migrations = "../../migrations")]
async fn an_identical_resubmission_writes_nothing_and_keeps_the_cache_owner(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "d36606ef").await;
    let claim = fixture::seed_public_claim(&pool, agent, "d36606ef identical resubmission").await;
    let frame_a = seed_frame(&pool, "a").await;
    let frame_b = seed_frame(&pool, "b").await;
    let viewer = fixture::public_viewer(&pool).await;
    let masses = serde_json::json!({"0": 0.7, "0,1": 0.3});

    let on_a = store(&pool, claim, frame_a, agent, &masses).await;
    let before = version(&pool, on_a).await;
    let on_b = store(&pool, claim, frame_b, agent, &masses).await;
    assert_ne!(on_a, on_b);
    assert_eq!(
        owner(&pool, &viewer, claim).await,
        Some(frame_a),
        "CALIBRATION: with no recorded owner the older row's frame owns the cache"
    );

    let again = store(&pool, claim, frame_a, agent, &masses).await;
    assert_eq!(again, on_a, "the resubmission returns the stored row's id");
    assert_eq!(
        version(&pool, on_a).await,
        before,
        "an identical resubmission must not rewrite the row (created_at, row version)"
    );
    assert_eq!(
        owner(&pool, &viewer, claim).await,
        Some(frame_a),
        "an identical resubmission must not move the cache owner"
    );

    let changed = store(
        &pool,
        claim,
        frame_a,
        agent,
        &serde_json::json!({"0": 0.6, "0,1": 0.4}),
    )
    .await;
    assert_eq!(changed, on_a, "a replacement keeps the row's id");
    let after = version(&pool, on_a).await;
    assert!(
        after.0 > before.0,
        "a changed mass still resets created_at: {before:?} -> {after:?}"
    );
    assert_eq!(
        owner(&pool, &viewer, claim).await,
        Some(frame_b),
        "the replaced row is now the newer one, as before the guard"
    );
}

/// The unchanged arm finds the row by the whole key, slot included: an
/// identical resubmission onto a SLOT returns that slot's row, not the
/// agent's unslotted row on the same (claim, frame).
#[sqlx::test(migrations = "../../migrations")]
async fn an_identical_slot_resubmission_returns_the_slot_row(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "d36606ef-slot").await;
    let claim = fixture::seed_public_claim(&pool, agent, "d36606ef slot resubmission").await;
    let frame = seed_frame(&pool, "slot").await;
    let masses = serde_json::json!({"1": 0.4, "0,1": 0.6});
    let unslotted = store(&pool, claim, frame, agent, &masses).await;
    let slot = BbaSlot::Evidence(Uuid::new_v4());
    let put = |pool: PgPool| {
        let masses = masses.clone();
        async move {
            MassFunctionRepository::store_in_slot(
                &pool,
                claim,
                frame,
                Some(agent),
                slot,
                &masses,
                None,
                Some("discount"),
                Some(1.0),
                Some("empirical"),
                "unknown",
                None,
            )
            .await
            .expect("store in the slot")
        }
    };
    let first = put(pool.clone()).await;
    assert_ne!(first, unslotted);
    let before = version(&pool, first).await;
    let again = put(pool.clone()).await;
    assert_eq!(again, first, "the slot's own row comes back");
    assert_eq!(
        version(&pool, first).await,
        before,
        "and it is not rewritten"
    );
}

/// A RETRACTED row holds its key (migration 184): a write to that key is
/// refused, an identical one included. The guard must not turn the
/// identical case into a silent success that returns the retracted row.
#[sqlx::test(migrations = "../../migrations")]
async fn an_identical_resubmission_onto_a_retracted_row_is_still_refused(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "d36606ef-retracted").await;
    let claim = fixture::seed_public_claim(&pool, agent, "d36606ef retracted key").await;
    let frame = seed_frame(&pool, "retracted").await;
    let masses = serde_json::json!({"0": 0.7, "0,1": 0.3});
    let id = store(&pool, claim, frame, agent, &masses).await;
    sqlx::query(
        "UPDATE mass_functions \
            SET retracted_at = now(), retracted_by = $2, retract_reason = 'fixture' \
          WHERE id = $1",
    )
    .bind(id)
    .bind(agent)
    .execute(&pool)
    .await
    .expect("mark retracted on the harness connection");
    let before = version(&pool, id).await;

    let err = MassFunctionRepository::store_with_perspective(
        &pool,
        claim,
        frame,
        Some(agent),
        None,
        &masses,
        None,
        Some("discount"),
        Some(1.0),
        Some("empirical"),
        "unknown",
        None,
    )
    .await
    .expect_err("an identical write to a retracted row's key is refused");
    assert!(
        matches!(err, epigraph_db::DbError::Refused { .. }),
        "refused as RT07, not stored: {err:?}"
    );
    assert_eq!(
        version(&pool, id).await,
        before,
        "the retracted row is untouched"
    );
}
