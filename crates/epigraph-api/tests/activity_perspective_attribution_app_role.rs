//! `POST /api/v1/activities`, `PUT /api/v1/activities/:id/complete` and
//! `POST /api/v1/perspectives` record their caller, on the APPLICATION ROLE.
//!
//! * An activity is the caller's, or an agent's the caller speaks for
//!   (`AgentRepository::speaks_for`); naming any other agent is 403 and writes
//!   nothing.
//! * Only the same callers may complete it.
//! * A perspective is owned by its caller; naming another owner is 403 and
//!   writes neither the perspective nor its edge.
//!
//! Both pools of the `AppState` are `epigraph_app` (no BYPASSRLS, FORCEd
//! tenancy policies).
#![cfg(feature = "db")]

mod viewer_fixture;

use axum::extract::{Path, State};
use axum::Json;
use epigraph_api::errors::ApiError;
use epigraph_api::middleware::bearer::{AuthContext, RequireScopeWrite, ViewerExtractor};
use epigraph_api::middleware::ClientType;
use epigraph_api::routes::activities::{complete_activity, create_activity};
use epigraph_api::routes::perspective::create_perspective;
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_db::{AgentRepository, ScopedPool, SessionGucMode};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{
    database_url_for, downgraded_pool, seed_agent_with_group, seed_human_operator,
};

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
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    state
}

async fn viewer(pool: &PgPool, agent: Uuid) -> ViewerExtractor {
    ViewerExtractor(Viewer::resolve(pool, agent).await.expect("resolve"))
}

fn write_scope(agent: Uuid) -> RequireScopeWrite {
    RequireScopeWrite(AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(agent),
        client_type: ClientType::Service,
        scopes: vec!["claims:write".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    })
}

fn body<T: serde::de::DeserializeOwned>(v: serde_json::Value) -> Json<T> {
    Json(serde_json::from_value(v).expect("request body"))
}

/// Create an activity as `caller`; the answer is the new row's id and agent.
async fn activity(
    pool: &PgPool,
    state: &AppState,
    caller: Uuid,
    named: Option<Uuid>,
) -> Result<(Uuid, Option<Uuid>), ApiError> {
    create_activity(
        write_scope(caller),
        viewer(pool, caller).await,
        State(state.clone()),
        body(serde_json::json!({
            "activity_type": "reasoning", "agent_id": named, "properties": {}
        })),
    )
    .await
    .map(|(_, Json(a))| (a.id, a.agent_id))
}

async fn complete(pool: &PgPool, state: &AppState, caller: Uuid, id: Uuid) -> Result<(), ApiError> {
    complete_activity(
        write_scope(caller),
        viewer(pool, caller).await,
        State(state.clone()),
        Path(id),
        body(serde_json::json!({"properties": {"by": caller}})),
    )
    .await
    .map(|_| ())
}

/// `(agent_id, completed, properties)` of an activity, read as the superuser.
async fn stored(pool: &PgPool, id: Uuid) -> (Option<Uuid>, bool, serde_json::Value) {
    sqlx::query_as("SELECT agent_id, ended_at IS NOT NULL, properties FROM activities WHERE id=$1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("activity")
}

async fn count(pool: &PgPool, sql: &str, id: Uuid) -> i64 {
    sqlx::query_scalar(sql)
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("count")
}

fn assert_forbidden<T: std::fmt::Debug>(r: Result<T, ApiError>, what: &str) {
    assert!(
        matches!(r, Err(ApiError::Forbidden { .. })),
        "{what}: expected 403, got {r:?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_activity_records_its_caller_and_no_other_agent(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (caller, _) = seed_agent_with_group(&pool, "activity-caller").await;
    let (other, _) = seed_agent_with_group(&pool, "activity-other").await;

    let r = activity(&pool, &state, caller, Some(other)).await;
    assert_forbidden(r, "naming another agent");
    let sql = "SELECT count(*) FROM activities WHERE agent_id = $1";
    assert_eq!(count(&pool, sql, other).await, 0, "nothing written");

    for named in [None, Some(caller)] {
        let (id, agent) = activity(&pool, &state, caller, named)
            .await
            .unwrap_or_else(|e| panic!("own activity ({named:?}): {e:?}"));
        assert_eq!(agent, Some(caller), "the response names the stored agent");
        assert_eq!(stored(&pool, id).await.0, Some(caller));
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn only_an_activitys_agent_or_its_operator_completes_it(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (human, _) = seed_human_operator(&pool, "activity-operator").await;
    let (agent, _) = seed_agent_with_group(&pool, "activity-operated").await;
    let (other, _) = seed_agent_with_group(&pool, "activity-stranger").await;
    let mut conn = pool.acquire().await.expect("acquire");
    AgentRepository::link_operator(&mut conn, agent, human)
        .await
        .expect("live link");
    drop(conn);

    // The operator may record, and complete, its agent's activity.
    let (id, _) = activity(&pool, &state, human, Some(agent))
        .await
        .expect("the operator records for its agent");
    let r = complete(&pool, &state, other, id).await;
    assert_forbidden(r, "a stranger completing it");
    assert_eq!(
        stored(&pool, id).await,
        (Some(agent), false, serde_json::json!({})),
        "a refused completion changes nothing"
    );
    complete(&pool, &state, human, id)
        .await
        .expect("the operator completes it");
    let (_, done, props) = stored(&pool, id).await;
    assert!(done);
    assert_eq!(props["by"], serde_json::json!(human));

    // The link does not run the other way.
    let (id, _) = activity(&pool, &state, human, None).await.expect("own");
    let r = complete(&pool, &state, agent, id).await;
    assert_forbidden(r, "an agent completing its operator's activity");

    // An activity with no agent is nobody's to complete; a missing one is 404.
    let orphan: Uuid = sqlx::query_scalar(
        "INSERT INTO activities (activity_type, started_at) \
         VALUES ('reasoning', now()) RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("orphan");
    let r = complete(&pool, &state, other, orphan).await;
    assert_forbidden(r, "an activity with no agent");
    let r = complete(&pool, &state, other, Uuid::new_v4()).await;
    assert!(matches!(r, Err(ApiError::NotFound { .. })), "got {r:?}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_perspective_is_owned_by_its_caller(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (caller, group) = seed_agent_with_group(&pool, "perspective-caller").await;
    let (other, _) = seed_agent_with_group(&pool, "perspective-other").await;
    let create = |named: Option<Uuid>, v: ViewerExtractor| {
        create_perspective(
            write_scope(caller),
            v,
            State(state.clone()),
            body(serde_json::json!({"name": "a lens", "owner_agent_id": named})),
        )
    };
    let owned = "SELECT count(*) FROM perspectives WHERE owner_agent_id = $1";
    let edges = "SELECT count(*) FROM edges \
                 WHERE target_id = $1 AND relationship = 'PERSPECTIVE_OF'";

    let r = create(Some(other), viewer(&pool, caller).await).await;
    assert_forbidden(r, "naming another owner");
    assert_eq!(count(&pool, owned, other).await, 0, "no perspective");
    assert_eq!(count(&pool, edges, other).await, 0, "no edge");

    for named in [None, Some(caller)] {
        let (status, Json(row)) = create(named, viewer(&pool, caller).await)
            .await
            .unwrap_or_else(|e| panic!("own perspective ({named:?}): {e:?}"));
        assert_eq!(status.as_u16(), 201);
        assert_eq!(row.owner_agent_id, Some(caller));
        let edge: (Uuid, Option<Uuid>) = sqlx::query_as(
            "SELECT target_id, writer_group_id FROM edges \
             WHERE source_id = $1 AND relationship = 'PERSPECTIVE_OF'",
        )
        .bind(row.id)
        .fetch_one(&pool)
        .await
        .expect("the PERSPECTIVE_OF edge");
        assert_eq!(edge, (caller, Some(group)), "written on the caller's stamp");
    }
}
