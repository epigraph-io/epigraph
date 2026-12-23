#![cfg(feature = "db")]
//! The canonical service-client names (`epigraph-admin`, `epigraph-ro`,
//! `epigraph-wo`) belong to `bootstrap_clients`: `POST /oauth/register` stores
//! no client under one, whatever client type is asked for.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use epigraph_api::{create_router, ApiConfig, AppState};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;

async fn register(pool: &PgPool, body: Value) -> (StatusCode, String) {
    let resp = create_router(AppState::with_db(pool.clone(), ApiConfig::default()))
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth/register")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// One registration body per client type (`None` = RFC 7591 dynamic).
fn bodies(name: &str) -> Vec<Value> {
    vec![
        json!({ "client_name": name, "redirect_uris": ["http://127.0.0.1/callback"] }),
        json!({ "client_name": name, "client_type": "human" }),
        json!({
            "client_name": name, "client_type": "service",
            "legal_entity_name": "Example", "legal_contact_email": "ops@example.test",
        }),
        json!({
            "client_name": name, "client_type": "agent",
            "client_id": hex::encode(blake3::hash(name.as_bytes()).as_bytes()),
        }),
    ]
}

#[sqlx::test(migrations = "../../migrations")]
async fn registration_refuses_a_canonical_client_name(pool: PgPool) {
    for name in ["epigraph-admin", "epigraph-ro", " Epigraph-WO "] {
        for body in bodies(name) {
            let (status, text) = register(&pool, body.clone()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {text}");
            assert!(text.contains("reserved"), "{body}: {text}");
        }
    }
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM oauth_clients")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, 0, "nothing was registered");

    // CALIBRATION: the same bodies under a name that only contains a canonical
    // one are accepted, so the refusal above is about the name.
    for body in bodies("epigraph-admin-console") {
        let (status, text) = register(&pool, body.clone()).await;
        assert_eq!(status, StatusCode::CREATED, "{body}: {text}");
    }
}
