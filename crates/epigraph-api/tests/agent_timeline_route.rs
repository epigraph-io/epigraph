//! `GET /api/v1/agents/:id/timeline` is for the agent itself and for an
//! administrator, with the `audit:read` scope (backlog 02b9337d).
//!
//! Both pools of the `AppState` are `epigraph_app`, as in
//! `audit_security_route_viewer.rs`. `activities` has no row security, so its
//! half is limited by the route's own check; `security_events` is limited by
//! its policy, which admits nothing on an unstamped connection: the owner
//! reading its OWN security event is what proves the read is stamped.
//!
//! What a reopened claim's audit row answers is checked here on both routes
//! that serve it, this one and `GET /api/v1/audit/security`.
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
    get(
        router,
        caller,
        scopes,
        &format!("/api/v1/agents/{agent}/timeline"),
    )
    .await
}

async fn get(
    router: &axum::Router,
    caller: Uuid,
    scopes: &[&str],
    uri: &str,
) -> (StatusCode, serde_json::Value) {
    let token = common::mint_token_with_agent(scopes, caller);
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(uri)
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

/// A claim's reopen is audited under the agent that reopened it. That agent and
/// an administrator read the row over HTTP from both routes, with the record
/// that ended but not who had retired the claim, for whom, or its successor.
/// The table keeps all three.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reopen_answers_the_ended_record_without_its_agents_or_successor(pool: PgPool) {
    const AUDIT: &[&str] = &["claims:read", "audit:read"];
    let router = router(&pool).await;
    let (operator, group) = viewer_fixture::seed_human_operator(&pool, "reopen-human").await;
    let (retirer, own) = seed_agent_with_group(&pool, "reopen-retirer").await;
    let (reopener, _) = seed_agent_with_group(&pool, "reopen-reopener").await;
    let (custodian, _) = seed_agent_with_group(&pool, "reopen-custodian").await;
    make_custodian(&pool, custodian).await;
    sqlx::query(
        "INSERT INTO operator_links (agent_id, operator_id, operator_group_id) VALUES ($1, $2, $3)",
    )
    .bind(retirer)
    .bind(operator)
    .bind(group)
    .execute(&pool)
    .await
    .expect("link the retirer");
    for agent in [retirer, reopener] {
        sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             VALUES ($1, $2, ''::bytea, 0, 'writer')",
        )
        .bind(group)
        .bind(agent)
        .execute(&pool)
        .await
        .expect("a writer of the group");
    }
    let claim = viewer_fixture::seed_group_claim(&pool, retirer, group, "reopen: x").await;
    // In the retirer's own group, which neither reader belongs to.
    let successor = viewer_fixture::seed_group_claim(&pool, retirer, own, "reopen: y").await;
    let retire = format!(
        "is_current = false, embedding = NULL, embedding_3072 = NULL, \
         retired_kind = 'revision', retired_cause = 'update', retired_into = '{successor}'"
    );
    for (principal, groups, set) in [
        (retirer, format!("{group},{own}"), retire.as_str()),
        (reopener, group.to_string(), "is_current = true"),
    ] {
        let mut tx = pool.begin().await.expect("begin");
        sqlx::raw_sql(&format!(
            "SET LOCAL SESSION AUTHORIZATION epigraph_app; \
             SET LOCAL epigraph.principal_id = '{principal}'; \
             SET LOCAL epigraph.group_ids = '{groups}'; \
             SET LOCAL epigraph.writable_group_ids = '{groups}'; \
             UPDATE claims SET {set} WHERE id = '{claim}'"
        ))
        .execute(&mut *tx)
        .await
        .unwrap_or_else(|e| panic!("{set}: {e}"));
        tx.commit().await.expect("commit");
    }
    let (event, prior): (Uuid, serde_json::Value) = sqlx::query_as(
        "SELECT id, details -> 'prior' FROM security_events \
          WHERE event_type = 'claim.reopen.transitional' AND agent_id = $1",
    )
    .bind(reopener)
    .fetch_one(&pool)
    .await
    .expect("the audit row");
    assert_eq!(
        [
            &prior["retired_by"],
            &prior["retired_on_behalf_of"],
            &prior["retired_into"]
        ],
        [retirer, operator, successor]
            .map(|id| serde_json::json!(id))
            .each_ref(),
        "the table keeps all three"
    );
    let mut answered = prior;
    let fields = answered.as_object_mut().expect("an object");
    fields.remove("retired_by");
    fields.remove("retired_on_behalf_of");
    fields.remove("retired_into");
    assert_eq!(answered["retired_cause"], "update", "CALIBRATION");

    for (reader, who) in [(reopener, "the reopener"), (custodian, "a custodian")] {
        let (status, audit) = get(
            &router,
            reader,
            AUDIT,
            "/api/v1/audit/security?event_type=claim.reopen.transitional",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{who}: {audit}");
        let (status, entries) = timeline(&router, reader, AUDIT, reopener).await;
        assert_eq!(status, StatusCode::OK, "{who}: {entries}");
        assert_eq!(ids(&entries, "security_event"), vec![event], "{who}");
        assert_eq!(audit.as_array().map(Vec::len), Some(1), "{who}: {audit}");
        assert_eq!(audit[0]["id"], serde_json::json!(event), "{who}");
        for (route, details, body) in [
            ("the audit read", &audit[0]["details"], &audit),
            ("the timeline", &entries[0]["details"]["details"], &entries),
        ] {
            assert_eq!(
                details["claim_id"],
                serde_json::json!(claim),
                "{who}, {route}"
            );
            assert_eq!(details["prior"], answered, "{who}, {route}");
            let text = body.to_string();
            for id in [retirer, operator, successor] {
                assert!(
                    !text.contains(&id.to_string()),
                    "{who}, {route} names {id}: {text}"
                );
            }
        }
    }
}
