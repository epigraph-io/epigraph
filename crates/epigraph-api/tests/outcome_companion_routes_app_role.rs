#![cfg(feature = "db")]
//! `index_outcome` on the two HTTP outcome routes (backlog c276b834), on the
//! APPLICATION ROLE: `POST /api/v1/workflows/:id/outcome` (a legacy flat
//! workflow claim; the twin of MCP `report_workflow_outcome`'s flat branch) and
//! `POST /api/v1/workflows/hierarchical/:id/outcome`, which takes the same
//! body. Each writes the caller's companion claim in the report's own
//! transaction and answers its id; without the flag neither writes one nor
//! answers the field.
//!
//! # Verified to fail
//!
//! With `write_outcome_companion_in` answering `Ok(None)` for every draft,
//! both routes' arms fail on their `outcome_claim_id`.

mod viewer_fixture;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use epigraph_api::middleware::bearer::AuthContext;
use epigraph_api::middleware::ClientType;
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
use viewer_fixture::{database_url_for, downgraded_pool, seed_agent_with_group, seed_group_claim};

async fn app_role_state(pool: &PgPool) -> AppState {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every arm is vacuous"
    );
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

fn token(agent: Uuid) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(agent),
        client_type: ClientType::Agent,
        scopes: vec!["claims:read".to_string(), "claims:write".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

async fn post(
    state: &AppState,
    hierarchical: bool,
    workflow_id: Uuid,
    agent: Uuid,
    payload: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let app = if hierarchical {
        axum::Router::new().route(
            "/api/v1/workflows/hierarchical/:id/outcome",
            axum::routing::post(epigraph_api::routes::workflows::report_hierarchical_outcome),
        )
    } else {
        axum::Router::new().route(
            "/api/v1/workflows/:id/outcome",
            axum::routing::post(epigraph_api::routes::workflows::report_outcome),
        )
    }
    .with_state(state.clone());
    let uri = if hierarchical {
        format!("/api/v1/workflows/hierarchical/{workflow_id}/outcome")
    } else {
        format!("/api/v1/workflows/{workflow_id}/outcome")
    };
    let req = Request::builder()
        .uri(uri)
        .method("POST")
        .header("content-type", "application/json")
        .extension(token(agent))
        .body(Body::from(payload.to_string()))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let json = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| serde_json::json!({"raw": String::from_utf8_lossy(&bytes)}));
    (status, json)
}

fn payload(details: &str, key: Option<&str>, index_outcome: Option<bool>) -> serde_json::Value {
    let mut p = serde_json::json!({
        "success": false,
        "outcome_details": details,
        "quality": 0.4,
        "goal_text": "the plan's own goal text",
        "step_executions": [{
            "step_index": 0,
            "planned": "the plan's own step text",
            "actual": "the reporter's account",
            "deviated": false
        }],
    });
    if let Some(k) = key {
        p["idempotency_key"] = serde_json::json!(k);
    }
    if let Some(i) = index_outcome {
        p["index_outcome"] = serde_json::json!(i);
    }
    p
}

fn companion_of(body: &serde_json::Value) -> Uuid {
    body["outcome_claim_id"]
        .as_str()
        .and_then(|s| Uuid::parse_str(s).ok())
        .unwrap_or_else(|| panic!("an outcome_claim_id: {body}"))
}

/// `(content, labels, owner_group_id, agent_id)` of `id`, on the harness.
async fn companion(pool: &PgPool, id: Uuid) -> (String, Vec<String>, Uuid, Uuid) {
    sqlx::query_as("SELECT content, labels, owner_group_id, agent_id FROM claims WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("the companion")
}

async fn companions_by(pool: &PgPool, agent: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM claims WHERE agent_id = $1 AND 'workflow-outcome' = ANY(labels)",
    )
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("count")
}

/// A public flat workflow claim owned by `group` (the reporter's, so the
/// route's truth update is its own write).
async fn flat_workflow(pool: &PgPool, agent: Uuid, group: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, labels) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5, ARRAY['workflow'])",
    )
    .bind(id)
    .bind(r#"{"goal": "the plan's own goal text", "steps": ["the plan's own step text"]}"#)
    .bind(id.as_bytes().repeat(2))
    .bind(agent)
    .bind(group)
    .execute(pool)
    .await
    .expect("flat workflow claim");
    id
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_flat_route_writes_the_callers_companion_and_cites_the_claim(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (agent, home) = seed_agent_with_group(&pool, "rest-flat").await;
    let wf = flat_workflow(&pool, agent, home).await;

    let (status, body) = post(&state, false, wf, agent, payload("plain run", None, None)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.get("outcome_claim_id").is_none(), "{body}");
    assert_eq!(companions_by(&pool, agent).await, 0);

    let (status, body) = post(
        &state,
        false,
        wf,
        agent,
        payload("flat indexed run", None, Some(true)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let c = companion_of(&body);
    let (content, labels, owner, author) = companion(&pool, c).await;
    assert!(
        content.starts_with("Workflow outcome (failure, ")
            && content.contains("flat indexed run")
            && content.contains("Step 0: the reporter's account"),
        "{content}"
    );
    assert!(!content.contains("the plan's own"), "{content}");
    assert!(labels.contains(&format!("workflow:{wf}")), "{labels:?}");
    assert_eq!((owner, author), (home, agent));
    let cites: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_id = $1 AND target_id = $2 \
           AND relationship = 'cites'",
    )
    .bind(c)
    .bind(wf)
    .fetch_one(&pool)
    .await
    .expect("cites");
    assert_eq!(cites, 1);
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_hierarchical_route_writes_one_companion_per_key(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (member, group) = seed_agent_with_group(&pool, "rest-h-member").await;
    let wf = Uuid::new_v4();
    epigraph_db::WorkflowRepository::insert_root(
        &pool,
        wf,
        "rest-companion-plan",
        0,
        "the plan's own goal text",
        None,
        serde_json::json!({}),
        epigraph_core::TenancyDecl::inherited(),
    )
    .await
    .expect("workflow root");
    let step = seed_group_claim(&pool, member, group, "the plan's own step text").await;
    sqlx::query("UPDATE claims SET properties = jsonb_build_object('level', 2) WHERE id = $1")
        .bind(step)
        .execute(&pool)
        .await
        .expect("level 2");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'workflow', $2, 'claim', 'executes', jsonb_build_object('plan_index', 0))",
    )
    .bind(wf)
    .bind(step)
    .execute(&pool)
    .await
    .expect("executes edge");

    let (status, first) = post(
        &state,
        true,
        wf,
        member,
        payload("hierarchical indexed run", Some("run-7"), Some(true)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let c = companion_of(&first);
    let (status, again) = post(
        &state,
        true,
        wf,
        member,
        payload("hierarchical indexed run", Some("run-7"), Some(true)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["idempotent_replay"], true, "{again}");
    assert_eq!(companion_of(&again), c);
    assert_eq!(companions_by(&pool, member).await, 1);
    let (content, _labels, owner, author) = companion(&pool, c).await;
    assert!(content.contains("hierarchical indexed run"), "{content}");
    assert!(!content.contains("the plan's own"), "{content}");
    assert_eq!((owner, author), (group, member));

    let (status, plain) = post(&state, true, wf, member, payload("plain", None, None)).await;
    assert_eq!(status, StatusCode::OK, "{plain}");
    assert!(plain.get("outcome_claim_id").is_none(), "{plain}");
    assert_eq!(companions_by(&pool, member).await, 1);
}
