//! `get_neighborhood` and `traverse` answer a hub with a bounded, flagged page
//! (backlog 8ec97b71), and `traverse` propagates a failed read instead of
//! serving a partial walk as a complete one (backlog d6d73a05).
//!
//! A read is made to fail by renaming one column only that statement uses, on
//! this test's own database.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_db::{EdgeEnd, EdgeRepository, IncidentEdges};
use epigraph_mcp::tools::graph;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

async fn neighborhood(pool: &PgPool, params: Value) -> Value {
    let viewer = fixture::public_viewer(pool).await;
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(pool).await);
    first_text(
        &graph::get_neighborhood(&server, &viewer, serde_json::from_value(params).unwrap())
            .await
            .expect("get_neighborhood"),
    )
}

async fn traverse(pool: &PgPool, params: Value) -> Result<Value, String> {
    let viewer = fixture::public_viewer(pool).await;
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(pool).await);
    graph::traverse(&server, &viewer, serde_json::from_value(params).unwrap())
        .await
        .map(|r| first_text(&r))
        .map_err(|e| e.message.to_string())
}

/// `n` public claims, each the target of one `relationship` edge from `hub`
/// (or its source, when `incoming`), created `age` ago.
async fn fan(pool: &PgPool, hub: Uuid, n: i32, relationship: &str, incoming: bool, age: &str) {
    let agent = seed_agent(pool).await;
    sqlx::query(
        "WITH leaf AS ( \
             INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current) \
             SELECT 'fan ' || $3 || g || $1::text, \
                    sha256(('fan ' || $3 || g || $1::text)::bytea), 0.5, $4, true \
             FROM generate_series(1, $2) g RETURNING id) \
         INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            created_at) \
         SELECT CASE WHEN $5 THEN id ELSE $1 END, 'claim', \
                CASE WHEN $5 THEN $1 ELSE id END, 'claim', $3, now() - $6::interval \
         FROM leaf",
    )
    .bind(hub)
    .bind(n)
    .bind(relationship)
    .bind(agent)
    .bind(incoming)
    .bind(age)
    .execute(pool)
    .await
    .expect("seed fan");
}

fn len(v: &Value, key: &str) -> usize {
    v[key]
        .as_array()
        .unwrap_or_else(|| panic!("{key}: {v}"))
        .len()
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_hub_neighborhood_is_cut_at_the_limit_and_flagged(pool: PgPool) {
    let hub = seed_claim(&pool, "hub claim", 0.5).await;
    fan(&pool, hub, 12, "supports", false, "1 hour").await;
    fan(&pool, hub, 3, "qualifies", true, "2 hours").await;
    sqlx::query(
        "UPDATE edges SET valid_to = now() - interval '1 minute' WHERE id IN \
         (SELECT id FROM edges WHERE source_id = $1 LIMIT 2)",
    )
    .bind(hub)
    .execute(&pool)
    .await
    .expect("retire two");
    let ask = |limit: i64, extra: Value| {
        let mut p = json!({ "node_id": hub.to_string(), "limit": limit });
        p.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        neighborhood(&pool, p)
    };

    let cut = ask(5, json!({})).await;
    assert_eq!(len(&cut, "edges"), 5, "{cut}");
    assert_eq!(cut["edge_count"], 5, "{cut}");
    assert_eq!(cut["truncated"], true, "{cut}");
    assert_eq!(
        cut["retired_omitted"], 2,
        "the count covers every matching edge, not the page: {cut}"
    );

    // Cut on the incoming half only: ten live outgoing, three incoming.
    let across = ask(11, json!({})).await;
    assert_eq!(len(&across, "edges"), 11, "{across}");
    assert_eq!(across["truncated"], true, "{across}");

    // Exactly as many edges as the limit is a complete answer.
    let whole = ask(13, json!({})).await;
    assert_eq!(len(&whole, "edges"), 13, "{whole}");
    assert_eq!(whole["truncated"], false, "{whole}");

    // The filter runs before the cut: the older `qualifies` edges are found
    // under a limit the `supports` edges alone would fill.
    let filtered = ask(3, json!({ "relationship": "qualifies" })).await;
    assert_eq!(len(&filtered, "edges"), 3, "{filtered}");
    assert_eq!(filtered["truncated"], false, "{filtered}");
    assert_eq!(filtered["retired_omitted"], 0, "{filtered}");
}

/// The bound is the SQL's: the read the graph tools share returns no more rows
/// than it was asked for, and its retired count is what the page leaves out.
#[sqlx::test(migrations = "../../migrations")]
async fn the_incident_page_returns_at_most_its_limit(pool: PgPool) {
    let hub = seed_claim(&pool, "hub claim", 0.5).await;
    fan(&pool, hub, 8, "SUPPORTS", false, "1 hour").await;
    fan(&pool, hub, 4, "refines", false, "2 hours").await;
    sqlx::query("UPDATE edges SET valid_to = now() WHERE relationship = 'refines'")
        .execute(&pool)
        .await
        .expect("retire");
    let viewer = fixture::public_viewer(&pool).await;
    let now = EdgeRepository::db_now(&pool).await.expect("now");
    let of = |relationship| IncidentEdges {
        node_id: hub,
        node_type: "claim",
        end: EdgeEnd::Source,
        relationship,
    };
    for (relationship, in_force_at, limit, want) in [
        (None, None, 5, 5),
        (None, None, 100, 12),
        (None, Some(now), 100, 8),
        // Either spelling of a case-folded relationship finds the other.
        (Some("supports"), None, 100, 8),
        (Some("refines"), None, 100, 4),
        (Some("refines"), Some(now), 100, 0),
        (Some("REFINES"), None, 100, 0),
    ] {
        let mut conn = pool.acquire().await.expect("acquire");
        let page = EdgeRepository::incident_page(
            &mut conn,
            &viewer,
            &of(relationship),
            in_force_at,
            limit,
        )
        .await
        .expect("page");
        assert_eq!(page.len(), want, "{relationship:?} {in_force_at:?} {limit}");
    }
    let retired = EdgeRepository::count_retired_incident(&pool, &viewer, &of(None), now)
        .await
        .expect("count");
    assert_eq!(retired, 4);
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_hub_walk_follows_a_bounded_fan_out_and_is_flagged(pool: PgPool) {
    let hub = seed_claim(&pool, "hub claim", 0.5).await;
    fan(&pool, hub, 230, "supports", false, "1 hour").await;

    let walk = traverse(&pool, json!({ "start_id": hub.to_string(), "limit": 3 }))
        .await
        .expect("traverse");
    assert_eq!(len(&walk, "nodes"), 3, "{walk}");
    assert_eq!(walk["truncated"], true, "{walk}");
    let followed = len(&walk, "edges") as u64 + walk["edges_omitted"].as_u64().unwrap();
    assert_eq!(
        followed as i64,
        graph::TRAVERSE_MAX_EDGES_PER_NODE,
        "the walk reads no more than the cap from one node"
    );
}

/// `truncated` for each cause alone, and not on a complete walk.
#[sqlx::test(migrations = "../../migrations")]
async fn a_walk_is_flagged_for_the_node_limit_and_only_when_cut(pool: PgPool) {
    let start = seed_claim(&pool, "start claim", 0.5).await;
    fan(&pool, start, 3, "supports", false, "1 hour").await;
    let ask = |limit: i64| {
        traverse(
            &pool,
            json!({ "start_id": start.to_string(), "limit": limit }),
        )
    };
    let cut = ask(2).await.expect("traverse");
    assert_eq!(len(&cut, "nodes"), 2, "{cut}");
    assert_eq!(cut["truncated"], true, "{cut}");
    let whole = ask(4).await.expect("traverse");
    assert_eq!(len(&whole, "nodes"), 4, "{whole}");
    assert_eq!(whole["truncated"], false, "{whole}");

    // The per-node cap alone: `min_truth` drops every leaf, so the node limit
    // is never reached.
    let hub = seed_claim(&pool, "hub claim", 0.9).await;
    fan(&pool, hub, 201, "refines", false, "1 hour").await;
    let capped = traverse(
        &pool,
        json!({ "start_id": hub.to_string(), "limit": 50, "min_truth": 0.8 }),
    )
    .await
    .expect("traverse");
    assert_eq!(len(&capped, "nodes"), 1, "{capped}");
    assert_eq!(capped["truncated"], true, "{capped}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_huge_max_depth_is_clamped(pool: PgPool) {
    let mut chain = Vec::new();
    for i in 0..7 {
        chain.push(seed_claim(&pool, &format!("chain {i}"), 0.5).await);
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
    let walk = traverse(
        &pool,
        json!({ "start_id": chain[0].to_string(), "max_depth": 1_000_000_000u32 }),
    )
    .await
    .expect("traverse");
    assert_eq!(walk["depth_reached"], 4, "{walk}");
    assert_eq!(len(&walk, "nodes"), 5, "{walk}");
}

/// Each read of the walk, failed alone, fails the call.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_read_fails_the_walk(pool: PgPool) {
    let start = seed_claim(&pool, "start claim", 0.5).await;
    fan(&pool, start, 2, "supports", false, "1 hour").await;
    let mut swallowed = Vec::new();
    for (read, table, column, min_truth) in [
        ("endpoint types", "edges", "source_type", 0.0),
        ("claim", "claims", "content", 0.0),
        ("gating belief", "claims", "pignistic_prob", 0.1),
        ("reported belief", "claims", "pignistic_prob", 0.0),
        ("expansion", "edges", "relationship", 0.0),
    ] {
        let ask = || {
            traverse(
                &pool,
                json!({ "start_id": start.to_string(), "min_truth": min_truth }),
            )
        };
        let healthy = ask().await.expect("healthy walk");
        assert_eq!(len(&healthy, "nodes"), 3, "{read}: {healthy}");

        rename(&pool, table, column, "broken_by_test").await;
        let broken = ask().await;
        rename(&pool, table, "broken_by_test", column).await;
        match broken {
            Ok(_) => swallowed.push(read),
            Err(message) => assert!(
                !message.contains("broken_by_test") && !message.contains(column),
                "{read}: the database error reached the caller: {message}"
            ),
        }
    }
    assert!(
        swallowed.is_empty(),
        "a failed read must fail the call: {swallowed:?} did not"
    );
}

async fn rename(pool: &PgPool, table: &str, from: &str, to: &str) {
    sqlx::query(&format!("ALTER TABLE {table} RENAME COLUMN {from} TO {to}"))
        .execute(pool)
        .await
        .expect("rename column");
}
