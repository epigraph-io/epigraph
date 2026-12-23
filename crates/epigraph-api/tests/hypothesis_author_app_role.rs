//! A hypothesis is authored by its caller (backlog 2e64b8a2), on the
//! APPLICATION ROLE.
//!
//! `POST /api/v1/hypothesis` takes `agent_id` by the rule spans, events and
//! `POST /api/v1/edges` apply (`AgentRepository::speaks_for`):
//!
//! * omitted, or the caller itself: the caller is the author;
//! * an agent the caller operates through a live binding: that agent is the
//!   author, and the caller's group owns the row;
//! * any other agent, the caller's own operator and an agent whose link is
//!   retired included: `403`, and nothing is written.
//!
//! The experiment routes of the same loop admit the caller only
//! (`experiment_author_binding.rs`), and a promotion records no author.
//!
//! Both pools of the `AppState` are `epigraph_app` (no BYPASSRLS, FORCEd
//! tenancy policies), and the database is not armed for operator binding
//! unless a test arms it, so the route's own rule is what refuses.
#![cfg(feature = "db")]

mod viewer_fixture;

use axum::extract::State;
use axum::Json;
use epigraph_api::errors::ApiError;
use epigraph_api::middleware::bearer::{AuthContext, RequireScopeWrite, ViewerExtractor};
use epigraph_api::middleware::ClientType;
use epigraph_api::routes::hypothesis::create_hypothesis;
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_db::{AgentRepository, ScopedPool, SessionGucMode};
use epigraph_embeddings::{EmbeddingConfig, EmbeddingService, MockProvider};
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

/// The orphan permissive policy, then arming as the maintenance role would
/// (`claim_routes_bind_the_caller.rs`).
async fn install_orphan_policy_and_arm(pool: &PgPool) {
    sqlx::query("CREATE POLICY claims_privacy ON claims FOR ALL USING (true)")
        .execute(pool)
        .await
        .expect("the orphan permissive policy");
    let armed: bool = as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let armed: bool =
            sqlx::query_scalar("SELECT armed_now FROM public.epigraph_arm_operator_binding()")
                .fetch_one(&mut *conn)
                .await
                .expect("arm");
        (conn, armed)
    })
    .await;
    assert!(armed, "the database arms");
}

/// The application state with an embedder, and the frame no migration seeds.
async fn hypothesis_state(pool: &PgPool) -> AppState {
    sqlx::query(
        "INSERT INTO frames (name, hypotheses) \
         VALUES ('hypothesis_assessment', ARRAY['true','false']::text[]) ON CONFLICT DO NOTHING",
    )
    .execute(pool)
    .await
    .expect("seed the hypothesis_assessment frame");
    let embedder: std::sync::Arc<dyn EmbeddingService> =
        std::sync::Arc::new(MockProvider::new(EmbeddingConfig::openai(1536)));
    app_role_state(pool).await.with_embedding_service(embedder)
}

async fn link_live(pool: &PgPool, agent: Uuid, operator: Uuid) {
    let mut conn = pool.acquire().await.expect("acquire");
    AgentRepository::link_operator(&mut conn, agent, operator)
        .await
        .expect("live link");
}

/// Create a hypothesis as `caller`, naming `named` when given, and return the
/// answer with every `(author, owner group, prior's source agent)` stored for
/// its statement.
async fn create(
    pool: &PgPool,
    state: &AppState,
    caller: Uuid,
    named: Option<Uuid>,
) -> (Result<(), ApiError>, Vec<(Uuid, Uuid, Option<Uuid>)>) {
    let statement = format!("2e64b8a2 author probe {}", Uuid::new_v4());
    let mut body = serde_json::json!({ "statement": statement });
    if let Some(named) = named {
        body["agent_id"] = serde_json::json!(named);
    }
    let answer = create_hypothesis(
        write_scope(caller),
        ViewerExtractor(Viewer::resolve(pool, caller).await.expect("resolve")),
        State(state.clone()),
        Json(serde_json::from_value(body).expect("request")),
    )
    .await
    .map(|_| ());
    let stored = sqlx::query_as(
        "SELECT c.agent_id, c.owner_group_id, m.source_agent_id FROM claims c \
           LEFT JOIN mass_functions m ON m.claim_id = c.id WHERE c.content = $1",
    )
    .bind(&statement)
    .fetch_all(pool)
    .await
    .expect("read the hypothesis");
    (answer, stored)
}

async fn assert_refused(pool: &PgPool, state: &AppState, caller: Uuid, named: Uuid, what: &str) {
    let (answer, stored) = create(pool, state, caller, Some(named)).await;
    match answer {
        Err(ApiError::Forbidden { reason }) => assert!(
            reason.contains("does not speak for"),
            "{what}: refused for the author, not something else: {reason}"
        ),
        other => panic!("{what}: expected 403, got {other:?}"),
    }
    assert!(stored.is_empty(), "{what}: nothing is written: {stored:?}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_hypothesis_is_authored_by_its_caller(pool: PgPool) {
    let state = hypothesis_state(&pool).await;
    let (caller, group) = seed_agent_with_group(&pool, "hyp-author-caller").await;
    for named in [None, Some(caller)] {
        let (answer, stored) = create(&pool, &state, caller, named).await;
        answer.unwrap_or_else(|e| panic!("named {named:?}: {e:?}"));
        assert_eq!(
            stored,
            vec![(caller, group, Some(caller))],
            "named {named:?}: the caller authors the claim and its prior"
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_hypothesis_naming_an_unrelated_agent_is_refused(pool: PgPool) {
    let state = hypothesis_state(&pool).await;
    let (caller, _) = seed_agent_with_group(&pool, "hyp-author-stranger").await;
    let (other, _) = seed_agent_with_group(&pool, "hyp-author-unrelated").await;
    assert_refused(&pool, &state, caller, other, "an unrelated agent").await;
    // An operator speaks for its own agents, not for anyone's.
    let (human, _) = seed_human_operator(&pool, "hyp-author-human").await;
    assert_refused(&pool, &state, human, other, "a human naming a stranger").await;
    assert_refused(&pool, &state, caller, Uuid::new_v4(), "no such agent").await;
}

/// The one delegation the rule admits, on the unarmed database and again once
/// it is armed, where the claims trigger (migration 122) decides too.
#[sqlx::test(migrations = "../../migrations")]
async fn an_operator_may_record_the_hypothesis_of_an_agent_it_operates(pool: PgPool) {
    let state = hypothesis_state(&pool).await;
    let (human, human_group) = seed_human_operator(&pool, "hyp-author-operator").await;
    let (agent, _) = seed_agent_with_group(&pool, "hyp-author-operated").await;
    link_live(&pool, agent, human).await;
    for armed in [false, true] {
        if armed {
            install_orphan_policy_and_arm(&pool).await;
        }
        let (answer, stored) = create(&pool, &state, human, Some(agent)).await;
        answer.unwrap_or_else(|e| panic!("armed {armed}: {e:?}"));
        assert_eq!(
            stored,
            vec![(agent, human_group, Some(agent))],
            "armed {armed}: the agent is the author, the operator's group the owner"
        );
    }
}

/// The binding speaks one way and only while it is in force.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reversed_or_retired_link_authors_no_hypothesis(pool: PgPool) {
    let state = hypothesis_state(&pool).await;
    let (human, _) = seed_human_operator(&pool, "hyp-author-reverse-human").await;
    let (agent, _) = seed_agent_with_group(&pool, "hyp-author-reverse-agent").await;
    link_live(&pool, agent, human).await;
    assert_refused(&pool, &state, agent, human, "an agent naming its operator").await;

    let outcome: String = as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        let r: String = sqlx::query_scalar(
            "SELECT outcome FROM public.epigraph_retire_operator_link($1, 'author test', true)",
        )
        .bind(agent)
        .fetch_one(&mut *conn)
        .await
        .expect("retire the link");
        (conn, r)
    })
    .await;
    assert_eq!(outcome, "retired", "CALIBRATION: the link was live");
    assert_refused(&pool, &state, human, agent, "a retired link").await;
}

/// Creating a hypothesis reads its frame's id alone, so a frame row whose
/// nullable `is_refinable` is unset takes one.
#[sqlx::test(migrations = "../../migrations")]
async fn a_frame_with_a_null_is_refinable_takes_a_hypothesis(pool: PgPool) {
    let state = hypothesis_state(&pool).await;
    sqlx::query("UPDATE frames SET is_refinable = NULL WHERE name = 'hypothesis_assessment'")
        .execute(&pool)
        .await
        .expect("unset is_refinable");
    let (caller, group) = seed_agent_with_group(&pool, "hyp-null-frame").await;
    let (answer, stored) = create(&pool, &state, caller, None).await;
    answer.expect("create");
    assert_eq!(stored, vec![(caller, group, Some(caller))]);
}
