//! `GET /api/v1/claims/:id/neighborhood` and `GET /api/v1/graph/snapshot/:version`
//! answer a graph larger than their cap with a bounded page that says it was
//! cut (backlog 8ec97b71). Before, both loaded everything and cut (or, for the
//! snapshot, filtered) the result in the process, without telling the caller.

mod viewer_fixture;

use axum::extract::{Path, Query, State};
use epigraph_api::middleware::bearer::ViewerExtractor;
use epigraph_api::routes::edges::{
    claim_neighborhood, NeighborhoodParams, NeighborhoodResponse, MAX_NEIGHBORHOOD_EDGES,
};
use epigraph_api::routes::events::{graph_snapshot, SnapshotResponse, MAX_SNAPSHOT_EVENTS};
use epigraph_api::state::{ApiConfig, AppState};
use sqlx::PgPool;
use std::collections::HashSet;
use uuid::Uuid;
use viewer_fixture::{public_viewer, scoped_pool, seed_agent_with_group, seed_public_claim};

async fn state(pool: &PgPool) -> AppState {
    let mut state = AppState::with_db(pool.clone(), ApiConfig::default());
    state.scoped = Some(scoped_pool(pool).await);
    state
}

async fn neighborhood(pool: &PgPool, claim: Uuid, depth: Option<u32>) -> NeighborhoodResponse {
    claim_neighborhood(
        ViewerExtractor(public_viewer(pool).await),
        State(state(pool).await),
        Path(claim),
        Query(NeighborhoodParams {
            depth,
            include_retired: None,
            agent_id: None,
        }),
    )
    .await
    .expect("neighborhood")
    .0
}

async fn snapshot(pool: &PgPool, version: i64) -> SnapshotResponse {
    graph_snapshot(
        State(state(pool).await),
        ViewerExtractor(public_viewer(pool).await),
        Path(version),
    )
    .await
    .expect("snapshot")
    .0
}

/// `n` public claims `hub` supports.
async fn fan_out(pool: &PgPool, agent: Uuid, hub: Uuid, n: usize) {
    sqlx::query(
        "WITH leaf AS ( \
             INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current) \
             SELECT 'leaf ' || g || $1::text, sha256(('leaf ' || g || $1::text)::bytea), 0.5, \
                    $3, true \
             FROM generate_series(1, $2) g RETURNING id) \
         INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         SELECT $1, 'claim', id, 'claim', 'supports' FROM leaf",
    )
    .bind(hub)
    .bind(n as i32)
    .bind(agent)
    .execute(pool)
    .await
    .expect("seed fan");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_hub_neighborhood_is_capped_and_flagged(pool: PgPool) {
    let (agent, _) = seed_agent_with_group(&pool, "bounded-hub").await;
    let hub = seed_public_claim(&pool, agent, "bounded: hub").await;
    fan_out(&pool, agent, hub, MAX_NEIGHBORHOOD_EDGES + 25).await;

    let cut = neighborhood(&pool, hub, None).await;
    assert_eq!(cut.edges.len(), MAX_NEIGHBORHOOD_EDGES);
    assert!(cut.truncated);
    let reached: HashSet<Uuid> = cut.edges.iter().map(|e| e.target_id).collect();
    let connected: HashSet<Uuid> = cut.connected_entity_ids.iter().copied().collect();
    assert_eq!(
        connected, reached,
        "the connected ids are the returned edges' endpoints, no more"
    );
}

/// The cap counts distinct edges: at depth 2 every edge of a star is read
/// again from its leaf, and a star of exactly the cap is a complete answer.
#[sqlx::test(migrations = "../../migrations")]
async fn a_neighborhood_of_exactly_the_cap_is_complete(pool: PgPool) {
    let (agent, _) = seed_agent_with_group(&pool, "bounded-exact").await;
    let hub = seed_public_claim(&pool, agent, "bounded: exact hub").await;
    fan_out(&pool, agent, hub, MAX_NEIGHBORHOOD_EDGES).await;

    let whole = neighborhood(&pool, hub, Some(2)).await;
    let distinct: HashSet<Uuid> = whole.edges.iter().map(|e| e.id).collect();
    assert_eq!(distinct.len(), MAX_NEIGHBORHOOD_EDGES);
    assert_eq!(whole.edges.len(), MAX_NEIGHBORHOOD_EDGES);
    assert!(!whole.truncated);
}

/// The depth still bounds the walk: 1 hop, the default 2, and at most 3
/// whatever is asked.
#[sqlx::test(migrations = "../../migrations")]
async fn the_depth_is_honoured_and_clamped(pool: PgPool) {
    let (agent, _) = seed_agent_with_group(&pool, "bounded-depth").await;
    let mut chain = Vec::new();
    for i in 0..6 {
        chain.push(seed_public_claim(&pool, agent, &format!("bounded: chain {i}")).await);
    }
    for pair in chain.windows(2) {
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, 'claim', $2, 'claim', 'supports')",
        )
        .bind(pair[0])
        .bind(pair[1])
        .execute(&pool)
        .await
        .expect("edge");
    }
    for (depth, edges) in [(Some(1), 1), (None, 2), (Some(3), 3), (Some(u32::MAX), 3)] {
        let n = neighborhood(&pool, chain[0], depth).await;
        assert_eq!(n.edges.len(), edges, "depth {depth:?}");
        assert!(!n.truncated, "depth {depth:?}");
    }
}

/// `n` events of increasing `graph_version`; returns the versions in order.
/// `created_at` runs the OTHER way, so a page cut by time is not the page cut
/// by version.
async fn seed_events(pool: &PgPool, n: i32) -> Vec<i64> {
    let mut versions: Vec<i64> = sqlx::query_scalar(
        "INSERT INTO events (id, event_type, payload, graph_version, created_at) \
         SELECT gen_random_uuid(), 'test.bounded', '{}'::jsonb, \
                nextval('events_graph_version_seq'), now() - make_interval(secs => g) \
         FROM generate_series(1, $1) g RETURNING graph_version",
    )
    .bind(n)
    .fetch_all(pool)
    .await
    .expect("seed events");
    versions.sort_unstable();
    versions
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_long_snapshot_is_cut_flagged_and_can_be_continued(pool: PgPool) {
    let versions = seed_events(&pool, MAX_SNAPSHOT_EVENTS as i32 + 40).await;
    // Ten newer events than the version asked for.
    let asked = versions[versions.len() - 11];

    let first = snapshot(&pool, asked).await;
    assert_eq!(first.events.len(), MAX_SNAPSHOT_EVENTS);
    assert_eq!(first.event_count, MAX_SNAPSHOT_EVENTS);
    assert!(first.truncated);
    assert_eq!(
        first.events[0].graph_version, asked,
        "the page starts at the version asked for, whatever came after it"
    );

    let last = first.events.last().expect("events").graph_version;
    let rest = snapshot(&pool, last - 1).await;
    assert!(!rest.truncated);
    let mut got: Vec<i64> = first
        .events
        .iter()
        .chain(&rest.events)
        .map(|e| e.graph_version)
        .collect();
    got.sort_unstable();
    assert_eq!(
        got,
        versions[..versions.len() - 10],
        "two pages hold every event at or below the version, once"
    );
}
