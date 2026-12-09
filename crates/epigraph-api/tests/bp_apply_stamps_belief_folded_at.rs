#![cfg(feature = "db")]
//! A cache BP apply writes carries the fold provenance marker (migration 415,
//! backlog d96bf019).
//!
//! Ruling R-80 vacates a claim's cache only when the cache could have folded
//! an input it now finds inadmissible: when `claims.belief_folded_at` is not
//! earlier than that input's `mass_functions.first_stored_at`. A writer that
//! changed the cache without moving the marker would leave the cache dated by
//! an older write, so an input stored between the two writes would read as
//! "stored after the fold" and the cache that did fold it would escape the
//! vacate. BP apply (`apply_bp_updates`) writes the cache with its own
//! statements, outside the repository writers; in scalar mode it writes
//! `pignistic_prob` alone. Both of its UPDATEs are covered by the row trigger
//! on the cache columns, which this pins for the scalar one: a write that
//! moves the value moves the marker. (That a write of the same value leaves
//! the marker is the trigger's, whoever writes; it is pinned with a plain
//! UPDATE in `epigraph-engine/tests/belief_fold_marker_migration_415.rs`.
//! Here a claim BP wrote back unchanged is only checked for consistency.)

mod viewer_fixture;

use axum::extract::State;
use axum::Json;
use epigraph_api::middleware::bearer::ViewerExtractor;
use epigraph_api::routes::computation::{propagate_beliefs, PropagateRequest};
use epigraph_api::state::{ApiConfig, AppState, BpApply};
use epigraph_db::visibility::Viewer;
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{scoped_pool, seed_agent_with_group, seed_public_claim};

async fn set_betp(pool: &PgPool, claim: Uuid, p: f64) {
    sqlx::query("UPDATE claims SET pignistic_prob = $2 WHERE id = $1")
        .bind(claim)
        .bind(p)
        .execute(pool)
        .await
        .expect("seed BetP");
}

/// (BetP, belief_folded_at).
async fn cache(pool: &PgPool, claim: Uuid) -> (Option<f64>, Option<chrono::DateTime<chrono::Utc>>) {
    sqlx::query_as("SELECT pignistic_prob, belief_folded_at FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read the cache")
}

/// The readable edge a factor row is keyed to (the BP loader loads no factor
/// that names no edge).
async fn factor(pool: &PgPool, frame: Uuid, a: Uuid, b: Uuid) {
    let edge: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'elaborates') RETURNING id",
    )
    .bind(a)
    .bind(b)
    .fetch_one(pool)
    .await
    .expect("seed the edge a factor is keyed to");
    sqlx::query(
        "INSERT INTO factors (id, factor_type, variable_ids, potential, frame_id, properties) \
         VALUES ($1, 'evidential_support', $2, $3, $4, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(vec![a, b])
    .bind(serde_json::json!({"strength": 0.8}))
    .bind(frame)
    .bind(serde_json::json!({"source_edge_id": edge}))
    .execute(pool)
    .await
    .expect("seed factor");
}

fn bearer(
    agent: Uuid,
    scopes: &[&str],
) -> axum::Extension<epigraph_api::middleware::bearer::AuthContext> {
    axum::Extension(epigraph_api::middleware::bearer::AuthContext {
        client_id: agent,
        agent_id: Some(agent),
        owner_id: Some(agent),
        client_type: epigraph_api::middleware::ClientType::Service,
        scopes: scopes.iter().map(|s| s.to_string()).collect(),
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    })
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_bp_applied_cache_moves_the_fold_marker(pool: PgPool) {
    let (member, _group) = seed_agent_with_group(&pool, "r80-bp-member").await;
    let frame = epigraph_db::FrameRepository::create(
        &pool,
        "r80_bp_marker_frame",
        None,
        &["supported".to_string(), "unsupported".to_string()],
    )
    .await
    .expect("frame")
    .id;
    let left = seed_public_claim(&pool, member, "r80 bp marker left").await;
    let right = seed_public_claim(&pool, member, "r80 bp marker right").await;
    set_betp(&pool, left, 0.9).await;
    set_betp(&pool, right, 0.3).await;
    factor(&pool, frame, left, right).await;
    let seeded = [cache(&pool, left).await, cache(&pool, right).await];
    assert!(
        seeded.iter().all(|(_, at)| at.is_some()),
        "PREMISE: the seeded caches carry a marker: {seeded:?}"
    );

    let mut state = AppState::with_db(pool.clone(), ApiConfig::default());
    state.scoped = Some(scoped_pool(&pool).await);
    state.bp_apply = BpApply::On;
    let viewer = Viewer::resolve(&pool, member).await.expect("member viewer");
    let request: PropagateRequest = serde_json::from_value(serde_json::json!({
        "frame_id": frame,
        "apply_updates": true,
        "mode": "scalar",
        "max_iterations": 10,
    }))
    .expect("request");
    let Json(body) = propagate_beliefs(
        ViewerExtractor(viewer),
        bearer(member, &["claims:write"]),
        State(state),
        Json(request),
    )
    .await
    .unwrap_or_else(|e| panic!("propagate_beliefs failed: {e:?}"));
    assert_eq!(
        body["applied_count"].as_u64(),
        Some(2),
        "PREMISE: BP applied both claims: {body}"
    );

    // The scalar UPDATE names `pignistic_prob` alone. A claim whose value it
    // moved is a new fold and its marker moves; one it wrote back unchanged is
    // no new fold and keeps its marker.
    let mut moved = 0;
    for (claim, (before_p, before_at)) in [left, right].into_iter().zip(seeded) {
        let (after_p, after_at) = cache(&pool, claim).await;
        if after_p == before_p {
            assert_eq!(
                after_at, before_at,
                "BP wrote {claim}'s value back unchanged; its marker must stay: {body}"
            );
        } else {
            moved += 1;
            assert!(
                after_at > before_at,
                "a BP write that moved {claim}'s cache must move its fold marker \
                 ({before_at:?} -> {after_at:?}): {body}"
            );
        }
    }
    assert!(moved > 0, "PREMISE: BP moved at least one cache: {body}");
}
