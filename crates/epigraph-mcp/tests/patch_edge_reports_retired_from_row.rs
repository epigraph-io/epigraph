//! `patch_edge` reports `retired` from the edge row (backlog 74c48eb9).
//!
//! The response computed `retired` as "this call set `valid_to`", so it
//! described the request, not the edge:
//!
//! * a properties-only patch of an edge retired earlier answered
//!   `retired: false` for an edge that is out of force, and an agent reading
//!   it back concluded the retirement had not persisted;
//! * a `valid_to` in the future answered `retired: true` for an edge still in
//!   force (the BBA withdrawal, which reads the row, already left its BBAs
//!   alone).
//!
//! `retired` is now the row's `valid_to <= now()` on the database clock.
//!
//! Verified to fail on the previous `edge_mutation.rs`
//! (`retired: valid_to.is_some()`): the read-back and future cases.

mod common;
#[path = "viewer_fixture.rs"]
mod fixture;

use common::seed_claim;
use epigraph_mcp::tools::edge_mutation::do_patch_edge;
use epigraph_mcp::types::PatchEdgeParams;
use sqlx::PgPool;
use uuid::Uuid;

async fn seed_edge(pool: &PgPool) -> Uuid {
    let source = seed_claim(pool, "74c4 source claim", 0.5).await;
    let target = seed_claim(pool, "74c4 target claim", 0.5).await;
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'supports') RETURNING id",
    )
    .bind(source)
    .bind(target)
    .fetch_one(pool)
    .await
    .expect("seed edge")
}

/// One `patch_edge` call; returns the response JSON.
async fn patch(
    pool: &PgPool,
    edge_id: Uuid,
    valid_to: Option<String>,
    properties: Option<serde_json::Value>,
) -> serde_json::Value {
    let server = common::build_scoped_test_server(pool.clone(), fixture::scoped_pool(pool).await);
    let result = do_patch_edge(
        &server,
        &fixture::public_viewer(pool).await,
        PatchEdgeParams {
            edge_id: edge_id.to_string(),
            valid_to,
            properties,
        },
        None,
    )
    .await
    .expect("patch_edge");
    common::first_text(&result)
}

/// Whether the row is in force on the database clock.
async fn in_force(pool: &PgPool, edge_id: Uuid) -> bool {
    sqlx::query_scalar("SELECT valid_to IS NULL OR valid_to > now() FROM edges WHERE id = $1")
        .bind(edge_id)
        .fetch_one(pool)
        .await
        .expect("read edge")
}

/// The item's read-back: retire with `"now"`, then patch the properties. The
/// second answer must still say retired, as the row does.
#[sqlx::test(migrations = "../../migrations")]
async fn a_properties_only_patch_of_a_retired_edge_reports_it_retired(pool: PgPool) {
    let edge_id = seed_edge(&pool).await;

    let retire = patch(&pool, edge_id, Some("now".into()), None).await;
    assert_eq!(retire["retired"], true, "{retire}");
    assert!(
        !in_force(&pool, edge_id).await,
        "fixture: the row is retired"
    );

    let read_back = patch(
        &pool,
        edge_id,
        None,
        Some(serde_json::json!({ "note": "retired: mislabeled" })),
    )
    .await;
    assert_eq!(
        read_back["retired"], true,
        "the row is out of force, whatever this call set: {read_back}"
    );
    assert_eq!(read_back["valid_to"], retire["valid_to"], "{read_back}");
}

/// A `valid_to` tomorrow schedules the retirement: the edge is in force, and
/// the response says so.
#[sqlx::test(migrations = "../../migrations")]
async fn a_future_valid_to_reports_not_retired(pool: PgPool) {
    let edge_id = seed_edge(&pool).await;
    let tomorrow = (chrono::Utc::now() + chrono::Duration::days(1)).to_rfc3339();

    let scheduled = patch(&pool, edge_id, Some(tomorrow), None).await;

    assert!(
        in_force(&pool, edge_id).await,
        "fixture: the row is in force"
    );
    assert_eq!(
        scheduled["retired"], false,
        "a scheduled retirement is not a retirement yet: {scheduled}"
    );
    assert!(scheduled["valid_to"].is_string(), "{scheduled}");
}

/// The cases the old answer already got right stay right: a past `valid_to`
/// retires, and a properties-only patch of a live edge does not.
#[sqlx::test(migrations = "../../migrations")]
async fn a_past_valid_to_reports_retired_and_a_live_edge_does_not(pool: PgPool) {
    let live = seed_edge(&pool).await;
    let untouched = patch(&pool, live, None, Some(serde_json::json!({ "k": 1 }))).await;
    assert_eq!(untouched["retired"], false, "{untouched}");

    let edge_id = seed_edge(&pool).await;
    let yesterday = (chrono::Utc::now() - chrono::Duration::days(1)).to_rfc3339();
    let retired = patch(&pool, edge_id, Some(yesterday), None).await;
    assert!(
        !in_force(&pool, edge_id).await,
        "fixture: the row is retired"
    );
    assert_eq!(retired["retired"], true, "{retired}");
}

/// `"now"` is the database's now, the transaction's: the stored `valid_to`
/// equals the `created_at` of the `edge.retired` event written in the same
/// transaction (both `now()`). Resolved from the application clock before the
/// transaction began, it was an earlier instant than every other timestamp
/// the call wrote, and on a host whose clock runs ahead of the database's it
/// could land after the database's now, so the edge read as in force while
/// the call reported it retired.
#[sqlx::test(migrations = "../../migrations")]
async fn valid_to_now_is_the_transactions_database_now(pool: PgPool) {
    let edge_id = seed_edge(&pool).await;

    let retire = patch(&pool, edge_id, Some("now".into()), None).await;
    assert_eq!(retire["retired"], true, "{retire}");

    let (stored, event_at): (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>) =
        sqlx::query_as(
            "SELECT e.valid_to, ev.created_at FROM edges e \
             JOIN events ev ON ev.event_type = 'edge.retired' \
                           AND ev.payload->>'edge_id' = e.id::text \
             WHERE e.id = $1",
        )
        .bind(edge_id)
        .fetch_one(&pool)
        .await
        .expect("the retired edge and its edge.retired event");
    assert_eq!(
        stored, event_at,
        "valid_to \"now\" must be the transaction's now(), the instant its event carries"
    );
}
