#![cfg(feature = "db")]
//! The legacy agent-framework routes are gone from both routers (backlog
//! a9ef44ac): tasks, agent spans, gaps, voids, structural features, network
//! policies and policy challenges. Conventions, skills and
//! `/api/v1/analyze/unconstrained` stay.
//!
//! Two arms:
//!
//! * **Behaviour, db router.** Each path is probed with `PATCH`, a method none
//!   of them ever registered, on a valid token. A registered path answers
//!   `405` whatever it serves; an unregistered one answers `404`. Probing with
//!   the old method would prove less: several
//!   of the old handlers answered `404` themselves for an unknown id.
//!   The control is a kept path answering `405` to the same probe, so a `404`
//!   is the router's answer, not an auth refusal.
//! * **Source, both routers.** The `not(feature = "db")` build is check-only
//!   (`server_bin_requires_db.rs`), so its router is never served and cannot be
//!   probed here. The scan reads `routes/mod.rs`, which holds both `create_router`
//!   variants, and is calibrated on a kept path that must appear in both.

mod common;
mod viewer_fixture;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use tower::ServiceExt;

/// Every path pattern the deleted modules registered, as `routes/mod.rs` spelled it.
const REMOVED: &[&str] = &[
    "/api/v1/tasks",
    "/api/v1/tasks/:id",
    "/api/v1/tasks/:id/assign",
    "/api/v1/tasks/:id/complete",
    "/api/v1/tasks/:id/fail",
    "/api/v1/spans",
    "/api/v1/spans/:id/close",
    "/api/v1/gaps/surface",
    "/api/v1/gaps/analysis",
    "/api/v1/voids/detect",
    "/api/v1/voids/density",
    "/api/v1/structural-features/:owner_id",
    "/api/v1/policies/network",
    "/api/v1/policy-challenges",
    "/api/v1/policy-challenges/:id",
];

/// A path both router variants keep.
const KEPT: &str = "/api/v1/activities/:id/complete";

/// The status a `PATCH` to `pattern` answers, with every `:param` filled by a
/// real UUID.
async fn probe(router: &axum::Router, token: &str, pattern: &str) -> StatusCode {
    let uri = pattern
        .split('/')
        .map(|seg| {
            if seg.starts_with(':') {
                uuid::Uuid::new_v4().to_string()
            } else {
                seg.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("/");
    router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(uri)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("router")
        .status()
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_legacy_agent_routes_are_not_routed(pool: sqlx::PgPool) {
    let url = viewer_fixture::database_url_for(&pool).await;
    let router = epigraph_api::build_app_for_tests(&url)
        .await
        .expect("app builds for tests");
    let (agent, _) = viewer_fixture::seed_agent_with_group(&pool, "legacy-removed").await;
    let token = common::mint_token_with_agent(&["claims:read", "claims:write"], agent);

    assert_eq!(
        probe(&router, &token, KEPT).await,
        StatusCode::METHOD_NOT_ALLOWED,
        "CONTROL: a registered path answers 405 to PATCH on this token"
    );

    let mut routed = Vec::new();
    for path in REMOVED {
        let status = probe(&router, &token, path).await;
        if status != StatusCode::NOT_FOUND {
            routed.push(format!("{path} -> {status}"));
        }
    }
    assert!(
        routed.is_empty(),
        "these routes are removed and must answer 404; still routed: {routed:#?}"
    );
}

#[test]
fn neither_router_variant_registers_a_legacy_agent_route() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/routes/mod.rs");
    let src = std::fs::read_to_string(path).expect("read routes/mod.rs");
    let count = |p: &str| src.matches(&format!("\"{p}\"")).count();

    assert_eq!(
        count(KEPT),
        2,
        "CALIBRATION: {KEPT} is registered once in each router variant"
    );
    let left: Vec<_> = REMOVED.iter().filter(|p| count(p) > 0).collect();
    assert!(
        left.is_empty(),
        "still registered in a router variant: {left:#?}"
    );
}
