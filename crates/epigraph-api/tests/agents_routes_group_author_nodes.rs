#![cfg(feature = "db")]
//! The agents routes honour the viewer for a group author node (migration
//! 405, backlog 34864fb5): `GET /api/v1/agents` (its label and unfiltered
//! arms, rows and `total`) and `GET /api/v1/agents/:id` show a team or
//! private ingest's author node to its group's members and to nobody else,
//! over the full router with both pools of the `AppState` on the APPLICATION
//! ROLE. All names are invented.
//!
//! Before this the list's label and unfiltered arms read the raw pool, which
//! names no principal: under 405's `agents_identity` that hid the node from
//! its own group's members too.

mod common;
mod viewer_fixture;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use epigraph_api::create_router;
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
use viewer_fixture::{database_url_for, downgraded_pool};

const LABEL: &str = "tenancy-405-fixture";

async fn app_role_state(pool: &PgPool) -> AppState {
    let url = database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let raw = downgraded_pool(pool, "epigraph_app").await;
    let mut state = AppState::with_db(raw, ApiConfig::default()).with_dev_jwt_fallback();
    state.scoped = Some(scoped);
    state
}

async fn get(state: &AppState, caller: Uuid, uri: &str) -> (StatusCode, Value) {
    let token = common::mint_token_with_agent(&["claims:read"], caller);
    let req = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .expect("request");
    let resp = create_router(state.clone())
        .oneshot(req)
        .await
        .expect("response");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

fn ids(body: &Value) -> Vec<String> {
    body["items"]
        .as_array()
        .unwrap_or_else(|| panic!("items array: {body}"))
        .iter()
        .map(|i| i["id"].as_str().expect("id").to_string())
        .collect()
}

/// A group author node of `group`, written as the ingest walk writes one,
/// carrying `LABEL` so the label arm can find it.
async fn group_author_node(pool: &PgPool, group: Uuid, name: &str) -> Uuid {
    let key = epigraph_crypto::did_key::did_key_for_author(None, name).1;
    sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, labels, key_kind, scope_group_id, \
                             scoped_name_key) \
         VALUES ($1, $2, ARRAY[$3], 'seed-derived', $4, $5) RETURNING id",
    )
    .bind(
        epigraph_crypto::AgentSigner::generate()
            .public_key()
            .as_slice(),
    )
    .bind(name)
    .bind(LABEL)
    .bind(group)
    .bind(key.as_slice())
    .fetch_one(pool)
    .await
    .expect("group author node")
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_agents_routes_show_a_group_author_node_to_its_group_only(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (member, g) = viewer_fixture::seed_agent_with_group(&pool, "routes405-member").await;
    let (stranger, _) = viewer_fixture::seed_agent_with_group(&pool, "routes405-stranger").await;
    let node = group_author_node(&pool, g, "Briallen Osterwick").await;
    let node_s = node.to_string();

    // The label arm: rows and total.
    let uri = format!("/api/v1/agents?label={LABEL}");
    let (status, body) = get(&state, member, &uri).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        ids(&body),
        vec![node_s.clone()],
        "a member lists its group's author node: {body}"
    );
    assert_eq!(body["total"], 1, "{body}");
    let (status, body) = get(&state, stranger, &uri).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(ids(&body).is_empty(), "a stranger must not list it: {body}");
    assert_eq!(body["total"], 0, "nor count it: {body}");

    // The unfiltered arm (few agents, so one page holds them all).
    let (_, body) = get(&state, member, "/api/v1/agents?limit=100").await;
    assert!(ids(&body).contains(&node_s), "{body}");
    let (_, body) = get(&state, stranger, "/api/v1/agents?limit=100").await;
    assert!(!ids(&body).contains(&node_s), "{body}");

    // By id: the stranger's answer is an unknown id's.
    let (status, body) = get(&state, member, &format!("/api/v1/agents/{node}")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = get(&state, stranger, &format!("/api/v1/agents/{node}")).await;
    let (unknown, _) = get(
        &state,
        stranger,
        &format!("/api/v1/agents/{}", Uuid::new_v4()),
    )
    .await;
    assert_eq!(
        status, unknown,
        "a stranger is answered as for an unknown id"
    );
}

/// Migration 476: the id of a merged author record answers the record it was
/// merged into, to a caller who may read both, and to nobody else.
#[sqlx::test(migrations = "../../migrations")]
async fn a_merged_authors_id_answers_the_record_it_became(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (member, g) = viewer_fixture::seed_agent_with_group(&pool, "routes476-member").await;
    let (stranger, _) = viewer_fixture::seed_agent_with_group(&pool, "routes476-stranger").await;
    let merged = group_author_node(&pool, g, "Briallen Osterwick").await;
    let canonical: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, key_kind) \
         VALUES ($1, 'B. Osterwick', 'seed-derived') RETURNING id",
    )
    .bind(
        epigraph_crypto::AgentSigner::generate()
            .public_key()
            .as_slice(),
    )
    .fetch_one(&pool)
    .await
    .expect("public author node");
    let uri = format!("/api/v1/agents/{merged}");
    let (_, before) = get(&state, member, &uri).await;
    assert_eq!(before["id"], merged.to_string(), "{before}");

    sqlx::query("SELECT public.epigraph_merge_authors($1, $2, 'author_confirmed')")
        .bind(canonical)
        .bind(merged)
        .execute(&pool)
        .await
        .expect("a person merges the two records");

    let (status, body) = get(&state, member, &uri).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["id"], canonical.to_string(), "{body}");
    let (status, body) = get(&state, stranger, &uri).await;
    let unknown = format!("/api/v1/agents/{}", Uuid::new_v4());
    let (unknown, _) = get(&state, stranger, &unknown).await;
    assert_eq!(status, unknown, "{body}");
    assert!(!body.to_string().contains(&canonical.to_string()), "{body}");
}
