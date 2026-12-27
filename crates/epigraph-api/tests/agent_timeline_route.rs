//! `GET /api/v1/agents/:id/timeline` is for the agent itself and for an
//! administrator, with the `audit:read` scope (backlog 02b9337d).
//!
//! Both pools of the `AppState` are `epigraph_app`, as in
//! `audit_security_route_viewer.rs`. `activities` has no row security, so its
//! half is limited by the route's own check; `security_events` is limited by
//! its policy, which admits nothing on an unstamped connection: the owner
//! reading its OWN security event is what proves the read is stamped.
#![cfg(feature = "db")]

#[allow(dead_code)]
mod common;

mod viewer_fixture;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
use viewer_fixture::{database_url_for, downgraded_pool, make_custodian, seed_agent_with_group};

async fn router(pool: &PgPool) -> axum::Router {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(!bypassrls, "epigraph_app holds BYPASSRLS: vacuous");
    let url = database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let raw = downgraded_pool(pool, "epigraph_app").await;
    let mut state = AppState::with_db(raw, ApiConfig::default()).with_dev_jwt_fallback();
    state.scoped = Some(scoped);
    epigraph_api::routes::create_router(state)
}

async fn timeline(
    router: &axum::Router,
    caller: Uuid,
    scopes: &[&str],
    agent: Uuid,
) -> (StatusCode, serde_json::Value) {
    let token = common::mint_token_with_agent(scopes, caller);
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/agents/{agent}/timeline"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

/// The ids of the served entries of `entry_type`, in the order served.
fn ids(body: &serde_json::Value, entry_type: &str) -> Vec<Uuid> {
    body.as_array()
        .unwrap_or_else(|| panic!("a list of entries: {body}"))
        .iter()
        .filter(|e| e["entry_type"] == entry_type)
        .map(|e| {
            e["details"]["id"]
                .as_str()
                .and_then(|s| s.parse().ok())
                .expect("entry id")
        })
        .collect()
}

async fn seed_activity(pool: &PgPool, agent: Uuid, minutes_ago: i32) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO activities (activity_type, started_at, agent_id, description) \
         VALUES ('ingestion', now() - make_interval(mins => $2), $1, 'timeline probe') \
         RETURNING id",
    )
    .bind(agent)
    .bind(minutes_ago)
    .fetch_one(pool)
    .await
    .expect("seed activity")
}

async fn seed_event(pool: &PgPool, agent: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO security_events (event_type, agent_id, success, details) \
         VALUES ('test.timeline_route', $1, true, '{}'::jsonb) RETURNING id",
    )
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("seed security event")
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_timeline_is_for_its_agent_and_for_administrators(pool: PgPool) {
    const AUDIT: &[&str] = &["claims:read", "audit:read"];
    let router = router(&pool).await;
    let (owner, _) = seed_agent_with_group(&pool, "timeline-owner").await;
    let (outsider, _) = seed_agent_with_group(&pool, "timeline-outsider").await;
    let (custodian, _) = seed_agent_with_group(&pool, "timeline-custodian").await;
    make_custodian(&pool, custodian).await;
    let event = seed_event(&pool, owner).await;
    // Oldest last: the served order is newest first, and only the newest 50.
    let mut activities = Vec::new();
    for minutes_ago in 1..=52 {
        activities.push(seed_activity(&pool, owner, minutes_ago).await);
    }

    for (reader, who) in [(owner, "the agent"), (custodian, "a custodian")] {
        let (status, body) = timeline(&router, reader, AUDIT, owner).await;
        assert_eq!(status, StatusCode::OK, "{who}: {body}");
        assert_eq!(ids(&body, "security_event"), vec![event], "{who}");
        assert_eq!(
            ids(&body, "activity"),
            activities[..50].to_vec(),
            "{who}: the newest 50, newest first"
        );
    }

    // An outsider: the same refusal for an agent that exists and one that does
    // not.
    let (status, refused) = timeline(&router, outsider, AUDIT, owner).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "an outsider: {refused}");
    let missing = timeline(&router, outsider, AUDIT, Uuid::new_v4()).await;
    assert_eq!(
        missing,
        (status, refused),
        "the refusal does not say whether the agent exists"
    );

    // The scope the audit route asks for these events holds here too.
    let (status, body) = timeline(&router, owner, &["claims:read"], owner).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "no audit:read: {body}");
}
