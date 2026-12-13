//! `get_neighborhood` and retired edges (backlog c7b9d39f, read half).
//!
//! The tool returned every edge of the node regardless of `valid_to`, with no
//! field saying which were retired, so a reader auditing a claim's support
//! counted retracted support as current. It now leaves retired edges out by
//! default (`retired_omitted` counts them), returns them on
//! `include_retired: true`, and marks every edge with `valid_to` and
//! `retired`. A `valid_to` in the future is a scheduled retirement: the edge
//! is still in force.
//!
//! The edges are written on the harness with their windows set directly, so
//! the test reads the tool against known `valid_to` values.
//!
//! Verified to fail on the previous `graph.rs` / `types.rs` (every edge
//! returned, no `retired`, `valid_to` or `retired_omitted` key).

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_mcp::tools;
use sqlx::PgPool;
use uuid::Uuid;

/// A claim-to-claim edge whose window closes at `now() + valid_to_offset`
/// (`None`: open).
async fn edge(
    pool: &PgPool,
    source: Uuid,
    target: Uuid,
    relationship: &str,
    valid_to_offset: Option<&str>,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            valid_to) \
         VALUES ($1, 'claim', $2, 'claim', $3, now() + $4::interval) RETURNING id",
    )
    .bind(source)
    .bind(target)
    .bind(relationship)
    .bind(valid_to_offset)
    .fetch_one(pool)
    .await
    .expect("seed edge")
}

async fn neighborhood(
    server: &epigraph_mcp::EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: serde_json::Value,
) -> serde_json::Value {
    first_text(
        &tools::graph::get_neighborhood(server, viewer, serde_json::from_value(params).unwrap())
            .await
            .expect("get_neighborhood"),
    )
}

/// `(edge_id, retired as JSON text, valid_to is set)` for each returned edge,
/// sorted. A missing `retired` key reads `"null"`.
fn marks(n: &serde_json::Value) -> Vec<(String, String, bool)> {
    let mut out: Vec<_> = n["edges"]
        .as_array()
        .unwrap_or_else(|| panic!("edges: {n}"))
        .iter()
        .map(|e| {
            (
                e["edge_id"].as_str().expect("edge_id").to_string(),
                e["retired"].to_string(),
                e["valid_to"].is_string(),
            )
        })
        .collect();
    out.sort();
    out
}

fn sorted(mut v: Vec<(String, String, bool)>) -> Vec<(String, String, bool)> {
    v.sort();
    v
}

struct Seeded {
    claim: Uuid,
    live: Uuid,
    retired: Uuid,
    scheduled: Uuid,
}

/// `claim` has a live incoming `supports`, a RETIRED incoming `supports`
/// (closed an hour ago, written last so it is the newest edge), and an
/// outgoing `qualifies` whose retirement is scheduled for tomorrow.
async fn seed(pool: &PgPool) -> Seeded {
    let claim = seed_claim(pool, "c7b9 claim under audit", 0.5).await;
    let supporter = seed_claim(pool, "c7b9 live supporter", 0.5).await;
    let withdrawn = seed_claim(pool, "c7b9 withdrawn supporter", 0.5).await;
    let scope = seed_claim(pool, "c7b9 scoped claim", 0.5).await;
    let live = edge(pool, supporter, claim, "supports", None).await;
    let scheduled = edge(pool, claim, scope, "qualifies", Some("1 day")).await;
    let retired = edge(pool, withdrawn, claim, "supports", Some("-1 hour")).await;
    Seeded {
        claim,
        live,
        retired,
        scheduled,
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn retired_edges_are_left_out_by_default_and_counted(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let s = seed(&pool).await;

    let n = neighborhood(
        &server,
        &viewer,
        serde_json::json!({ "node_id": s.claim.to_string(), "limit": 200 }),
    )
    .await;

    assert_eq!(
        marks(&n),
        sorted(vec![
            (s.live.to_string(), "false".into(), false),
            (s.scheduled.to_string(), "false".into(), true),
        ]),
        "only the edges in force, each marked; a scheduled valid_to is not retired: {n}"
    );
    assert_eq!(n["retired_omitted"], 1, "{n}");
    assert_eq!(n["edge_count"], 2, "{n}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn include_retired_returns_them_marked(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let s = seed(&pool).await;

    let n = neighborhood(
        &server,
        &viewer,
        serde_json::json!({
            "node_id": s.claim.to_string(),
            "limit": 200,
            "include_retired": true,
        }),
    )
    .await;

    assert_eq!(
        marks(&n),
        sorted(vec![
            (s.live.to_string(), "false".into(), false),
            (s.scheduled.to_string(), "false".into(), true),
            (s.retired.to_string(), "true".into(), true),
        ]),
        "the retired edge comes back, marked retired with its valid_to: {n}"
    );
    assert_eq!(n["retired_omitted"], 0, "{n}");
}

/// The retired edge is the newest, so it sorts first; the filter runs before
/// the cut to `limit`, so it cannot take the only slot from the live edge.
#[sqlx::test(migrations = "../../migrations")]
async fn a_retired_edge_does_not_crowd_a_live_one_off_the_page(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let s = seed(&pool).await;

    let n = neighborhood(
        &server,
        &viewer,
        serde_json::json!({
            "node_id": s.claim.to_string(),
            "direction": "incoming",
            "relationship": "SUPPORTS",
            "limit": 1,
        }),
    )
    .await;

    assert_eq!(
        marks(&n),
        vec![(s.live.to_string(), "false".into(), false)],
        "{n}"
    );
}
