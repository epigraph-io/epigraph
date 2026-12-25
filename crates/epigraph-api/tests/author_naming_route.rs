#![cfg(feature = "db")]
//! `GET /api/v1/agents/author-naming` (backlog 95e46610): whether the bearer
//! may name an agent as a packet's author, asked before anything is written,
//! through the full router on the APPLICATION ROLE. The client that asks is
//! `ingest_git --pr-ingest`, whose own tests run the whole ingest against it.

mod common;
mod viewer_fixture;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use epigraph_api::create_router;
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
use viewer_fixture::{database_url_for, downgraded_pool};

async fn app_role_state(pool: &PgPool) -> AppState {
    let url = database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let raw = downgraded_pool(pool, "epigraph_app").await;
    let mut state = AppState::with_db(raw, ApiConfig::default());
    state.scoped = Some(scoped);
    state
}

async fn ask(
    state: &AppState,
    caller: Option<(Uuid, &[&str])>,
    query: &str,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(Method::GET)
        .uri(format!("/api/v1/agents/author-naming?{query}"));
    if let Some((agent, scopes)) = caller {
        let token = common::mint_token_with_agent(scopes, agent);
        req = req.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let resp = create_router(state.clone())
        .oneshot(req.body(Body::empty()).expect("request"))
        .await
        .expect("response");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

const WRITE: &[&str] = &["claims:write"];

async fn verdict(state: &AppState, caller: Uuid, query: &str) -> Value {
    let (status, body) = ask(state, Some((caller, WRITE)), query).await;
    assert_eq!(status, StatusCode::OK, "{query}: {body}");
    body
}

async fn agent(pool: &PgPool, label: &str) -> Uuid {
    viewer_fixture::seed_agent_with_group(pool, label).await.0
}

async fn linked(pool: &PgPool, label: &str, human: Uuid) -> Uuid {
    let id = agent(pool, label).await;
    sqlx::query("SELECT * FROM epigraph_link_operator($1, $2)")
        .bind(id)
        .bind(human)
        .execute(pool)
        .await
        .expect("link");
    id
}

async fn arm(pool: &PgPool) {
    sqlx::query("SELECT * FROM epigraph_arm_operator_binding()")
        .execute(pool)
        .await
        .expect("arm");
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_armed_server_answers_as_the_submit_would(pool: PgPool) {
    let (human, _) = viewer_fixture::seed_human_operator(&pool, "human").await;
    let (other, _) = viewer_fixture::seed_human_operator(&pool, "other").await;
    let ours = linked(&pool, "ours", human).await;
    let theirs = linked(&pool, "theirs", other).await;
    let loose = agent(&pool, "loose").await;
    arm(&pool).await;
    let state = app_role_state(&pool).await;

    for (author, expected) in [
        (human, "admitted"),
        (ours, "admitted"),
        (theirs, "other_human"),
        (loose, "unbound"),
    ] {
        assert_eq!(
            verdict(&state, human, &format!("agent_id={author}")).await,
            json!({"agent_id": author, "verdict": expected, "caller_bound": true})
        );
    }

    // By key: the same agent, and one nobody holds, which stays unregistered.
    let key: Vec<u8> = sqlx::query_scalar("SELECT public_key FROM agents WHERE id = $1")
        .bind(ours)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        verdict(&state, human, &format!("public_key={}", hex::encode(key))).await,
        json!({"agent_id": ours, "verdict": "admitted", "caller_bound": true})
    );
    let agents = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM agents")
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    let before = agents().await;
    assert_eq!(
        verdict(&state, human, &format!("public_key={}", "c7".repeat(32))).await,
        json!({"agent_id": null, "verdict": "unbound", "caller_bound": true})
    );
    assert_eq!(agents().await, before, "the check registers nobody");

    // An unbound caller names nobody, itself included.
    for author in [ours, loose] {
        assert_eq!(
            verdict(&state, loose, &format!("agent_id={author}")).await,
            json!({"agent_id": author, "verdict": "unbound", "caller_bound": false})
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_unarmed_server_admits_every_author(pool: PgPool) {
    let caller = agent(&pool, "caller").await;
    let loose = agent(&pool, "loose").await;
    let state = app_role_state(&pool).await;
    assert_eq!(
        verdict(&state, caller, &format!("agent_id={loose}")).await,
        json!({"agent_id": loose, "verdict": "admitted", "caller_bound": false})
    );
    assert_eq!(
        verdict(&state, caller, &format!("public_key={}", "c7".repeat(32))).await,
        json!({"agent_id": null, "verdict": "admitted", "caller_bound": false})
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_check_needs_the_submit_scope_and_one_author(pool: PgPool) {
    let caller = agent(&pool, "caller").await;
    let state = app_role_state(&pool).await;
    let one = format!("agent_id={caller}");

    let (status, _) = ask(&state, None, &one).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = ask(&state, Some((caller, &["claims:read"])), &one).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let both = format!("{one}&public_key={}", "c7".repeat(32));
    for query in ["", "public_key=c7", both.as_str()] {
        let (status, body) = ask(&state, Some((caller, WRITE)), query).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
    }
    verdict(&state, caller, &one).await;
}
