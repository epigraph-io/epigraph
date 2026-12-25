#![cfg(feature = "db")]
//! `POST /api/v1/ingest/paper` and `POST /api/v1/ingest/paper-url` are gone
//! from the router (backlog 43dcc20e).
//!
//! Both named one handler, which downloaded an arXiv PDF with `curl` and ran
//! `python3` extraction scripts on the API host. A client now extracts the
//! document itself and submits it with the MCP `ingest_document_inline` (or
//! `ingest_document`) tool.
//!
//! The request arm sends a `claims:admin` token, the scope the old handler
//! checked, with bodies the old handler refused 400 before it downloaded
//! anything, so running this against the old router starts no process. Its
//! control is a kept route under the same `/api/v1/ingest/` prefix.
//!
//! `build_app_for_tests` builds the `db` router only. The `not(db)` router
//! registered the same two paths, so the source arm reads `routes/mod.rs` and
//! covers both.

mod common;
mod lint_text;
mod viewer_fixture;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use tower::ServiceExt;

const ADMIN: &[&str] = &["claims:read", "claims:write", "claims:admin"];
const REMOVED: [&str; 2] = ["/api/v1/ingest/paper", "/api/v1/ingest/paper-url"];

async fn send(
    router: &axum::Router,
    token: &str,
    method: Method,
    uri: &str,
    body: Option<serde_json::Value>,
) -> StatusCode {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    let body = match body {
        Some(v) => {
            req = req.header(header::CONTENT_TYPE, "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    router
        .clone()
        .oneshot(req.body(body).expect("request"))
        .await
        .expect("router")
        .status()
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_paper_ingest_routes_are_not_routed(pool: sqlx::PgPool) {
    let url = viewer_fixture::database_url_for(&pool).await;
    let router = epigraph_api::build_app_for_tests(&url)
        .await
        .expect("app builds for tests");
    let (agent, _) = viewer_fixture::seed_agent_with_group(&pool, "ingest-paper-removed").await;
    let token = common::mint_token_with_agent(ADMIN, agent);

    let kept = send(
        &router,
        &token,
        Method::GET,
        "/api/v1/ingest/already-ingested?doi=10.5555/ingest-paper-removed",
        None,
    )
    .await;
    assert_eq!(
        kept,
        StatusCode::OK,
        "CONTROL: a kept /api/v1/ingest/ route serves this token, so a 404 below is the \
         router's answer, not an auth refusal"
    );

    let mut routed = Vec::new();
    for uri in REMOVED {
        let body = serde_json::json!({ "source": "not-an-arxiv-id" });
        let status = send(&router, &token, Method::POST, uri, Some(body)).await;
        if status != StatusCode::NOT_FOUND {
            routed.push(format!("POST {uri} -> {status}"));
        }
    }
    assert!(
        routed.is_empty(),
        "the paper ingest routes are removed and must answer 404; still routed: {routed:#?}"
    );
}

#[test]
fn neither_router_registers_the_paper_ingest_routes() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/routes/mod.rs");
    let src = lint_text::strip_comments(&std::fs::read_to_string(path).expect("read mod.rs"));

    // The scan sees both routers: a path each of them mounts is found twice.
    assert!(
        src.matches("\"/api/v1/staging/ingest/json\"").count() >= 2,
        "CALIBRATION: the scan must see the db and the not(db) router's registrations"
    );
    for uri in REMOVED {
        assert_eq!(
            src.matches(&format!("\"{uri}\"")).count(),
            0,
            "{uri} is removed and must not be registered in either router"
        );
    }
}
