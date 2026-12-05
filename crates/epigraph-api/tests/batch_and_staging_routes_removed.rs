#![cfg(feature = "db")]
//! `POST /api/v1/claims/batch` and `POST /api/v1/edges-staging/promote` are
//! gone from the router (backlog b8f4cb10; the promote route was the HTTP leg
//! of 69c78f9a).
//!
//! * `POST /api/v1/claims/batch` (`routes/batch.rs::batch_create_claims`) ran
//!   each item through `create_claim_core`, the body of `POST /api/v1/claims`.
//!   Nothing in the workspace called it; a client that wants many claims calls
//!   `POST /api/v1/claims` once per claim, or the MCP `batch_submit_claims`
//!   tool.
//! * `POST /api/v1/edges-staging/promote` (`routes/crud.rs::promote_staged_edges`)
//!   copied rows of `edges_staging` into `edges`. No code in the workspace
//!   writes `edges_staging`; it was fed by an external staging script that is
//!   gone, and the copy carried each staged row's `properties` into a real edge,
//!   which is why it needed its own reserved-key and provenance refusals.
//!   Migration 394 drops the table (`epigraph-db/tests/edges_staging_dropped_394.rs`).
//!
//! The token holds `claims:read`, `claims:write` and `claims:admin`, every
//! scope either handler checked, and is bound to a real agent. The control,
//! `POST /api/v1/claims` with the same token and a valid body, answers 2xx: the
//! refusals below are the router's, not an auth or scope refusal. On the old
//! router both removed routes answered 200 to these exact bodies (a one-item
//! batch, and a promote of every approved staged row, of which there were
//! none).
//!
//! The answers differ by path. `/api/v1/edges-staging/promote` matches no
//! route at all: 404. `/api/v1/claims/batch` still matches the
//! `/api/v1/claims/:id` route, which serves GET, PUT and PATCH but no POST:
//! 405. Either way no handler runs.

mod common;
mod viewer_fixture;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use tower::ServiceExt;

const SCOPES: &[&str] = &["claims:read", "claims:write", "claims:admin"];

async fn post(
    router: &axum::Router,
    token: &str,
    uri: &str,
    body: serde_json::Value,
) -> StatusCode {
    let req = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .expect("request");
    router.clone().oneshot(req).await.expect("router").status()
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_batch_and_staged_edge_promote_routes_are_not_routed(pool: sqlx::PgPool) {
    let url = viewer_fixture::database_url_for(&pool).await;
    let router = epigraph_api::build_app_for_tests(&url)
        .await
        .expect("app builds for tests");
    let (agent, _) = viewer_fixture::seed_agent_with_group(&pool, "batch-staging-removed").await;
    let token = common::mint_token_with_agent(SCOPES, agent);

    // Control: the single-claim route, which the batch route wrapped, serves
    // this token.
    let control = post(
        &router,
        &token,
        "/api/v1/claims",
        serde_json::json!({
            "content": format!("routes-removed control {}", uuid::Uuid::new_v4()),
            "agent_id": agent,
            "initial_truth": 0.6
        }),
    )
    .await;
    assert!(
        control.is_success(),
        "CONTROL: POST /api/v1/claims answers this token with 2xx, got {control}; \
         a refusal below must be the router's, not an auth or scope refusal"
    );

    let batch = post(
        &router,
        &token,
        "/api/v1/claims/batch",
        serde_json::json!({ "claims": [{
            "content": format!("routes-removed batch item {}", uuid::Uuid::new_v4()),
            "truth_value": 0.6
        }] }),
    )
    .await;
    assert_eq!(
        batch,
        StatusCode::METHOD_NOT_ALLOWED,
        "POST /api/v1/claims/batch is removed: the path now falls to \
         /api/v1/claims/:id, which has no POST"
    );

    let promote = post(
        &router,
        &token,
        "/api/v1/edges-staging/promote",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(
        promote,
        StatusCode::NOT_FOUND,
        "POST /api/v1/edges-staging/promote is removed and matches no route"
    );

    // Nothing the batch item named reached `claims`.
    let leaked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM claims WHERE content LIKE 'routes-removed batch item %'",
    )
    .fetch_one(&pool)
    .await
    .expect("count batch items");
    assert_eq!(leaked, 0, "no batch item may be written");
}
