#![cfg(feature = "db")]
//! A caller without the scope is refused before its request is parsed
//! (backlog 8dce2cfd).
//!
//! The handlers below used to check their scope inline, as the first statement
//! of the body. Axum runs every extractor before that, so a wrong-scope caller
//! whose path or body was malformed was answered 400 or 422, never told about
//! the scope, and could probe the request shape of a route it may not use
//! (issue #128). Each now takes a `RequireScope*` extractor placed before its
//! `Path`, `Query` and `Json`.
//!
//! Each arm sends a request its handler cannot parse, three ways:
//!
//! * with every canonical scope EXCEPT the route's own: 403, naming the scope.
//!   On the inline form this is a 400 or 422, so every arm fails there. Holding
//!   all the others also proves no other scope, `claims:admin` included,
//!   stands in for it;
//! * with ONLY the route's scope: 400 or 422. The control: the scope admits,
//!   and the request really is malformed;
//! * with no `AuthContext` at all: 401.
//!
//! The router carries no bearer layer, so the refusal is the handler's own.

mod viewer_fixture;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::routing::{delete, get, post};
use axum::{Extension, Router};
use epigraph_api::middleware::bearer::AuthContext;
use epigraph_api::middleware::ClientType;
use epigraph_api::routes::{agent_keys, bba_retract, countersign, tasks, versioning};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_core::canonical_scopes::{CLAIMS_ADMIN, READ_SCOPES, WRITE_SCOPES};
use http_body_util::BodyExt;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
use viewer_fixture::seed_agent_with_group;

fn token(agent: Uuid, scopes: Vec<String>) -> AuthContext {
    AuthContext {
        client_id: agent,
        agent_id: Some(agent),
        owner_id: Some(agent),
        client_type: ClientType::Service,
        scopes,
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

fn router(state: AppState) -> Router {
    Router::new()
        .route("/tasks", post(tasks::create_task).get(tasks::list_tasks))
        .route("/tasks/:id", get(tasks::get_task))
        .route("/tasks/:id/assign", post(tasks::assign_task))
        .route("/tasks/:id/complete", post(tasks::complete_task))
        .route("/tasks/:id/fail", post(tasks::fail_task))
        .route("/agents/:id/keys", get(agent_keys::list_agent_keys))
        .route(
            "/agents/:id/keys/rotate",
            post(agent_keys::rotate_agent_key),
        )
        .route(
            "/agents/:id/keys/:key_id",
            delete(agent_keys::revoke_agent_key),
        )
        .route("/claims/:id/supersede", post(versioning::supersede_claim))
        .route("/claims/:id/dedup", post(versioning::mark_duplicate))
        .route("/claims/:id/undedup", post(versioning::unmark_duplicate))
        .route("/bbas/:id/retract", post(bba_retract::retract_bba))
        .route("/bbas/:id/unretract", post(bba_retract::unretract_bba))
        .route(
            "/papers/:id/countersign",
            post(countersign::countersign_authorship),
        )
        .with_state(state)
}

/// Method, URI and scope of each converted handler, every one malformed: a
/// body that is a JSON array where an object is expected (sent on every
/// request, ignored by a handler with no body), or, for a handler that takes
/// no body, a path or query value that does not parse.
fn arms(id: Uuid) -> Vec<(Method, String, &'static str)> {
    vec![
        (Method::POST, "/tasks".into(), "tasks:write"),
        (Method::POST, format!("/tasks/{id}/assign"), "tasks:write"),
        (Method::POST, format!("/tasks/{id}/complete"), "tasks:write"),
        (Method::POST, format!("/tasks/{id}/fail"), "tasks:write"),
        (Method::GET, "/tasks?limit=many".into(), "tasks:read"),
        (Method::GET, "/tasks/not-a-uuid".into(), "tasks:read"),
        (Method::GET, "/agents/not-a-uuid/keys".into(), "agents:read"),
        (
            Method::POST,
            format!("/agents/{id}/keys/rotate"),
            "agents:write",
        ),
        (
            Method::DELETE,
            format!("/agents/{id}/keys/{id}"),
            "agents:write",
        ),
        (
            Method::POST,
            format!("/claims/{id}/supersede"),
            "claims:write",
        ),
        (Method::POST, format!("/claims/{id}/dedup"), "claims:write"),
        (
            Method::POST,
            "/claims/not-a-uuid/undedup".into(),
            "claims:write",
        ),
        (Method::POST, format!("/bbas/{id}/retract"), "claims:write"),
        (
            Method::POST,
            format!("/bbas/{id}/unretract"),
            "claims:write",
        ),
        (
            Method::POST,
            format!("/papers/{id}/countersign"),
            "claims:write",
        ),
    ]
}

async fn send(
    app: &Router,
    method: &Method,
    uri: &str,
    auth: Option<AuthContext>,
) -> (StatusCode, String) {
    let app = match auth {
        Some(ctx) => app.clone().layer(Extension(ctx)),
        None => app.clone(),
    };
    let request = Request::builder()
        .method(method.clone())
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from("[]"))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_wrong_scope_caller_is_403_before_its_malformed_request_is_parsed(pool: PgPool) {
    let (agent, _group) = seed_agent_with_group(&pool, "scope-order").await;
    let app = router(AppState::with_db(pool, ApiConfig::default()));

    let mut wrong = Vec::new();
    for (method, uri, scope) in arms(Uuid::new_v4()) {
        let others: Vec<String> = READ_SCOPES
            .iter()
            .chain(WRITE_SCOPES)
            .chain([&CLAIMS_ADMIN])
            .filter(|s| **s != scope)
            .map(|s| (*s).to_string())
            .collect();
        let (status, body) = send(&app, &method, &uri, Some(token(agent, others))).await;
        if status != StatusCode::FORBIDDEN
            || !body.contains(&format!("Missing required scope: {scope}"))
        {
            wrong.push(format!("{method} {uri} without {scope}: {status} {body}"));
        }

        let only = vec![scope.to_string()];
        let (status, body) = send(&app, &method, &uri, Some(token(agent, only))).await;
        if !matches!(
            status,
            StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY
        ) {
            wrong.push(format!("{method} {uri} with only {scope}: {status} {body}"));
        }

        let (status, body) = send(&app, &method, &uri, None).await;
        if status != StatusCode::UNAUTHORIZED {
            wrong.push(format!("{method} {uri} with no context: {status} {body}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
