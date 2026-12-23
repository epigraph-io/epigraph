//! `backfill_factors::EDGE_QUERY` selects only edges in force: a retracted
//! edge carries no belief, so the edge phase has nothing to wire for it.
#![cfg(feature = "db")]

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_cli::backfill_factors::EDGE_QUERY;
use sqlx::PgPool;
use uuid::Uuid;

/// A `supports` edge onto a factorless target of its own, closing at
/// `valid_to` (an SQL expression).
async fn seed(pool: &PgPool, agent: Uuid, tag: &str, valid_to: &str) -> Uuid {
    let source = fixture::seed_public_claim(pool, agent, &format!("source {tag}")).await;
    let target = fixture::seed_public_claim(pool, agent, &format!("target {tag}")).await;
    sqlx::query_scalar(&format!(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            valid_to) \
         VALUES ($1, 'claim', $2, 'claim', 'supports', {valid_to}) RETURNING id"
    ))
    .bind(source)
    .bind(target)
    .fetch_one(pool)
    .await
    .expect("seed edge")
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_edge_phase_selects_only_edges_in_force(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "edge-window").await;
    let open = seed(&pool, agent, "open", "NULL").await;
    let closing = seed(&pool, agent, "closing", "now() + interval '1 hour'").await;
    let retracted = seed(&pool, agent, "retracted", "now() - interval '1 minute'").await;

    let rows: Vec<(Uuid, Uuid, Uuid, Uuid, String)> = sqlx::query_as(EDGE_QUERY)
        .bind(i64::MAX)
        .bind(0_i64)
        .fetch_all(&pool)
        .await
        .expect("EDGE_QUERY");
    let ids: Vec<Uuid> = rows.iter().map(|r| r.0).collect();
    assert!(ids.contains(&open), "an open edge is selected: {ids:?}");
    assert!(ids.contains(&closing), "so is one closing later: {ids:?}");
    assert!(
        !ids.contains(&retracted),
        "a retracted edge is not selected: {ids:?}"
    );
}
