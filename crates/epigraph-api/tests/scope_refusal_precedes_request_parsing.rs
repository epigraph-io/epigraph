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
//! Each arm sends a request its handler cannot parse, four ways:
//!
//! * with every canonical scope EXCEPT the route's own: 403, naming the scope.
//!   On the inline form this is a 400 or 422, so every arm fails there. Holding
//!   all the others also proves no other scope, `claims:admin` included,
//!   stands in for it;
//! * the same, with a token that names no agent: 401 on the eight handlers that
//!   also take a `ViewerExtractor`, which runs before the scope, so a token
//!   that must be re-minted is told so rather than told it lacks a scope; 403
//!   on the seven that take none;
//! * with ONLY the route's scope: 400 or 422. The control: the scope admits,
//!   and the request really is malformed;
//! * with no `AuthContext` at all: 401.
//!
//! The router uses the real methods and paths but carries no bearer layer, so
//! the refusal is the handler's own.

mod viewer_fixture;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::routing::{get, post};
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

fn token(agent: Option<Uuid>, scopes: Vec<String>) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: agent,
        owner_id: agent,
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

/// The handlers under the methods and paths `routes/mod.rs` mounts them at.
fn router(state: AppState) -> Router {
    Router::new()
        .route(
            "/api/v1/tasks",
            post(tasks::create_task).get(tasks::list_tasks),
        )
        .route("/api/v1/tasks/:id", get(tasks::get_task))
        .route("/api/v1/tasks/:id/assign", post(tasks::assign_task))
        .route("/api/v1/tasks/:id/complete", post(tasks::complete_task))
        .route("/api/v1/tasks/:id/fail", post(tasks::fail_task))
        .route("/api/v1/agents/:id/keys", get(agent_keys::list_agent_keys))
        .route(
            "/api/v1/agents/:id/keys/rotate",
            post(agent_keys::rotate_agent_key),
        )
        .route(
            "/api/v1/agents/:id/keys/:key_id/revoke",
            post(agent_keys::revoke_agent_key),
        )
        .route(
            "/api/v1/claims/:id/supersede",
            post(versioning::supersede_claim),
        )
        .route("/api/v1/claims/:id/dedup", post(versioning::mark_duplicate))
        .route(
            "/api/v1/claims/:id/undedup",
            post(versioning::unmark_duplicate),
        )
        .route(
            "/api/v1/mass-functions/:id/retract",
            post(bba_retract::retract_bba),
        )
        .route(
            "/api/v1/mass-functions/:id/unretract",
            post(bba_retract::unretract_bba),
        )
        .route(
            "/api/v1/papers/:id/authors/countersign",
            post(countersign::countersign_authorship),
        )
        .with_state(state)
}

struct Arm {
    method: Method,
    uri: String,
    scope: &'static str,
    /// The handler also takes a `ViewerExtractor`, ahead of its scope.
    viewer: bool,
}

/// One arm per converted handler, every request malformed: a body that is a
/// JSON array where an object is expected (sent on every request, ignored by a
/// handler with no body), or, for a handler that takes no body, a path or
/// query value that does not parse.
fn arms(id: Uuid) -> Vec<Arm> {
    let arm = |method: Method, path: String, scope: &'static str, viewer: bool| Arm {
        method,
        uri: format!("/api/v1{path}"),
        scope,
        viewer,
    };
    let get = |path: String, scope| arm(Method::GET, path, scope, false);
    let task = |path: String| arm(Method::POST, path, "tasks:write", false);
    let act = |path: String, scope| arm(Method::POST, path, scope, true);
    vec![
        task("/tasks".into()),
        task(format!("/tasks/{id}/assign")),
        task(format!("/tasks/{id}/complete")),
        task(format!("/tasks/{id}/fail")),
        get("/tasks?limit=many".into(), "tasks:read"),
        get("/tasks/not-a-uuid".into(), "tasks:read"),
        get("/agents/not-a-uuid/keys".into(), "agents:read"),
        act(format!("/agents/{id}/keys/rotate"), "agents:write"),
        act(format!("/agents/{id}/keys/{id}/revoke"), "agents:write"),
        act(format!("/claims/{id}/supersede"), "claims:write"),
        act(format!("/claims/{id}/dedup"), "claims:write"),
        act("/claims/not-a-uuid/undedup".into(), "claims:write"),
        act(format!("/mass-functions/{id}/retract"), "claims:write"),
        act(format!("/mass-functions/{id}/unretract"), "claims:write"),
        act(format!("/papers/{id}/authors/countersign"), "claims:write"),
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

    let arms = arms(Uuid::new_v4());
    assert_eq!(arms.len(), 15);
    assert_eq!(arms.iter().filter(|a| a.viewer).count(), 8);
    let mut wrong = Vec::new();
    for Arm {
        method,
        uri,
        scope,
        viewer,
    } in arms
    {
        let others: Vec<String> = READ_SCOPES
            .iter()
            .chain(WRITE_SCOPES)
            .chain([&CLAIMS_ADMIN])
            .filter(|s| **s != scope)
            .map(|s| (*s).to_string())
            .collect();
        let (status, body) = send(
            &app,
            &method,
            &uri,
            Some(token(Some(agent), others.clone())),
        )
        .await;
        if status != StatusCode::FORBIDDEN
            || !body.contains(&format!("Missing required scope: {scope}"))
        {
            wrong.push(format!("{method} {uri} without {scope}: {status} {body}"));
        }

        let (status, body) = send(&app, &method, &uri, Some(token(None, others))).await;
        let want = if viewer {
            (StatusCode::UNAUTHORIZED, "token carries no agent_id")
        } else {
            (StatusCode::FORBIDDEN, "Missing required scope")
        };
        if status != want.0 || !body.contains(want.1) {
            wrong.push(format!(
                "{method} {uri} agentless, without {scope}: {status} {body}"
            ));
        }

        let only = vec![scope.to_string()];
        let (status, body) = send(&app, &method, &uri, Some(token(Some(agent), only))).await;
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
