//! `POST /api/v1/events` binds its attribution to the caller (backlog
//! 1dea9589), on the APPLICATION ROLE.
//!
//! The handler stored the body's `actor_id` as given, so any `claims:write`
//! holder could credit another agent with activity it never performed. Now:
//!
//! * a body naming an agent the caller does not speak for is `403` with
//!   nothing written;
//! * an omitted (or self-naming) agent is the caller;
//! * a human naming the agent it operates through a live binding is admitted
//!   (the `AgentRepository::speaks_for` rule `POST /api/v1/edges` applies),
//!   but not once that link is retired, and never the other way round (an
//!   agent does not speak for its human).
//!
//! `POST /api/v1/spans` shared the rule until the span routes were deleted
//! (backlog a9ef44ac).
//!
//! Both pools of the `AppState` are `epigraph_app` (no BYPASSRLS, FORCEd
//! tenancy policies).
#![cfg(feature = "db")]

mod viewer_fixture;

use axum::extract::State;
use axum::Json;
use epigraph_api::errors::ApiError;
use epigraph_api::middleware::bearer::{AuthContext, RequireScopeWrite, ViewerExtractor};
use epigraph_api::middleware::ClientType;
use epigraph_api::routes::events::{create_event, CreateEventRequest};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_db::{AgentRepository, ScopedPool, SessionGucMode};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{
    as_role, database_url_for, downgraded_pool, seed_agent_with_group, seed_human_operator,
};

async fn app_role_state(pool: &PgPool) -> AppState {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every arm here is vacuous"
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

fn event_request(event_type: &str, actor: Option<Uuid>) -> Json<CreateEventRequest> {
    Json(
        serde_json::from_value(serde_json::json!({
            "event_type": event_type,
            "actor_id": actor,
            "payload": {"probe": "1dea9589"},
        }))
        .expect("event request"),
    )
}

/// `actor_id` of every event of `event_type`, read as the superuser.
async fn actors_of(pool: &PgPool, event_type: &str) -> Vec<Option<Uuid>> {
    sqlx::query_scalar("SELECT actor_id FROM events WHERE event_type = $1")
        .bind(event_type)
        .fetch_all(pool)
        .await
        .expect("events")
}

fn assert_not_spoken_for<T: std::fmt::Debug>(res: Result<T, ApiError>, what: &str) {
    match res {
        Err(ApiError::Forbidden { reason }) => assert!(
            reason.contains("does not speak for"),
            "{what}: the 403 is the attribution rule's: {reason}"
        ),
        other => panic!("{what}: naming another agent must be 403, got {other:?}"),
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_operator_may_attribute_an_event_to_the_agent_it_operates(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (human, _) = seed_human_operator(&pool, "event-operator").await;
    let (agent, _) = seed_agent_with_group(&pool, "event-operated").await;
    let mut conn = pool.acquire().await.expect("acquire");
    AgentRepository::link_operator(&mut conn, agent, human)
        .await
        .expect("live link");
    drop(conn);
    let event_type = format!("test.operated_{}", Uuid::new_v4().simple());
    let Json(event) = create_event(
        write_scope(human),
        viewer(&pool, human).await,
        State(state),
        event_request(&event_type, Some(agent)),
    )
    .await
    .unwrap_or_else(|e| panic!("the operator's event for its agent: {e:?}"));
    assert_eq!(event.actor_id, Some(agent));
    assert_eq!(actors_of(&pool, &event_type).await, vec![Some(agent)]);
}

/// Retire `agent`'s operator link as the maintenance role, as an operator does.
async fn retire_link(pool: &PgPool, agent: Uuid) {
    let outcome: String = as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let r: String = sqlx::query_scalar(
            "SELECT outcome FROM public.epigraph_retire_operator_link($1, 'event test', true)",
        )
        .bind(agent)
        .fetch_one(&mut *conn)
        .await
        .expect("retire the link");
        (conn, r)
    })
    .await;
    assert_eq!(outcome, "retired", "CALIBRATION: the link was live");
}

/// The binding speaks one way and only while it is in force: an agent naming
/// its own human is refused, and so is the human once the link is retired.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reversed_or_retired_operator_link_speaks_for_no_one(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (human, _) = seed_human_operator(&pool, "event-reverse-human").await;
    let (agent, _) = seed_agent_with_group(&pool, "event-reverse-agent").await;
    let mut conn = pool.acquire().await.expect("acquire");
    AgentRepository::link_operator(&mut conn, agent, human)
        .await
        .expect("live link");
    drop(conn);

    // The agent naming its human: the binding does not run that way.
    let event_type = format!("test.reversed_{}", Uuid::new_v4().simple());
    let res = create_event(
        write_scope(agent),
        viewer(&pool, agent).await,
        State(state.clone()),
        event_request(&event_type, Some(human)),
    )
    .await;
    assert_not_spoken_for(res, "an agent's event naming its own human");
    assert!(
        actors_of(&pool, &event_type).await.is_empty(),
        "nothing written"
    );

    // CALIBRATION: while the link is live the human speaks for the agent.
    let live = format!("test.live_{}", Uuid::new_v4().simple());
    let Json(event) = create_event(
        write_scope(human),
        viewer(&pool, human).await,
        State(state.clone()),
        event_request(&live, Some(agent)),
    )
    .await
    .unwrap_or_else(|e| panic!("CALIBRATION: the live link admits: {e:?}"));
    assert_eq!(
        event.actor_id,
        Some(agent),
        "CALIBRATION: the live link admits"
    );

    retire_link(&pool, agent).await;
    let event_type = format!("test.retired_{}", Uuid::new_v4().simple());
    let res = create_event(
        write_scope(human),
        viewer(&pool, human).await,
        State(state),
        event_request(&event_type, Some(agent)),
    )
    .await;
    assert_not_spoken_for(res, "an event naming an agent whose link is retired");
    assert!(
        actors_of(&pool, &event_type).await.is_empty(),
        "nothing written"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_event_actor_is_the_caller_unless_it_speaks_for_another(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (caller, _) = seed_agent_with_group(&pool, "event-caller").await;
    let (other, _) = seed_agent_with_group(&pool, "event-other").await;

    let forged = format!("test.forged_{}", Uuid::new_v4().simple());
    let res = create_event(
        write_scope(caller),
        viewer(&pool, caller).await,
        State(state.clone()),
        event_request(&forged, Some(other)),
    )
    .await;
    assert_not_spoken_for(res, "event");
    assert!(
        actors_of(&pool, &forged).await.is_empty(),
        "nothing written"
    );

    let omitted = format!("test.omitted_{}", Uuid::new_v4().simple());
    let Json(event) = create_event(
        write_scope(caller),
        viewer(&pool, caller).await,
        State(state.clone()),
        event_request(&omitted, None),
    )
    .await
    .unwrap_or_else(|e| panic!("the caller's event: {e:?}"));
    assert_eq!(event.actor_id, Some(caller));
    assert_eq!(actors_of(&pool, &omitted).await, vec![Some(caller)]);

    let named = format!("test.self_{}", Uuid::new_v4().simple());
    let Json(event) = create_event(
        write_scope(caller),
        viewer(&pool, caller).await,
        State(state),
        event_request(&named, Some(caller)),
    )
    .await
    .unwrap_or_else(|e| panic!("naming itself: {e:?}"));
    assert_eq!(event.actor_id, Some(caller));
}

/// `belief.updated` is the evidence route's record of a moved cache, so a
/// caller may not publish one, in any padding or case; a type that only
/// contains the name still publishes.
#[sqlx::test(migrations = "../../migrations")]
async fn a_caller_may_not_publish_belief_updated(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (caller, _) = seed_agent_with_group(&pool, "event-reserved").await;
    let post = |event_type: &'static str| {
        let (pool, state) = (pool.clone(), state.clone());
        async move {
            create_event(
                write_scope(caller),
                viewer(&pool, caller).await,
                State(state),
                event_request(event_type, None),
            )
            .await
        }
    };
    for spelling in ["belief.updated", "  Belief.Updated\t"] {
        let res = post(spelling).await;
        assert!(
            matches!(&res, Err(ApiError::ValidationError { field, reason })
                if field == "event_type" && reason.contains("is reserved")),
            "{spelling:?}: {res:?}"
        );
    }
    let filed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE event_type ILIKE '%belief.updated%'")
            .fetch_one(&pool)
            .await
            .expect("count");
    assert_eq!(filed, 0, "nothing written");
    let Json(_) = post("belief.updated.note")
        .await
        .unwrap_or_else(|e| panic!("another type still publishes: {e:?}"));
}
