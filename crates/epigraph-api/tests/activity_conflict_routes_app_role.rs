//! The activity and conflict routes run on the caller's stamped connection, on
//! the APPLICATION ROLE (backlog 30c84267).
//!
//! `activities`, `learning_events` and `counterfactual_scenarios` have no
//! tenancy columns, so a row count cannot show which connection a statement
//! used. Every test here therefore runs on a state whose `db_pool` is CLOSED: a
//! statement still on the raw pool fails, whatever table it touches.
//!
//! What the stamp decides is pinned on top of that:
//!
//! * `resolve_conflict` files and accepts the challenge as the caller, for a
//!   writer of the losing claim's owning group only;
//! * counterfactuals and learning events, free text about claims, reach only a
//!   caller that can read those claims.
#![cfg(feature = "db")]

#[allow(dead_code)]
mod common;
mod viewer_fixture;

use axum::extract::{Path, Query, State};
use axum::{Extension, Json};
use epigraph_api::errors::ApiError;
use epigraph_api::middleware::bearer::{AuthContext, RequireScopeWrite, ViewerExtractor};
use epigraph_api::middleware::ClientType;
use epigraph_api::routes::{activities, conflicts};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{
    database_url_for, downgraded_pool, seed_agent_with_group, seed_group_claim, seed_public_claim,
};

/// Both pools on `epigraph_app` (no BYPASSRLS).
async fn app_role_state(pool: &PgPool) -> AppState {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "CALIBRATION: epigraph_app is under row security"
    );
    let url = database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let raw = downgraded_pool(pool, "epigraph_app").await;
    let mut state = AppState::with_db(raw, ApiConfig::default()).with_dev_jwt_fallback();
    state.scoped = Some(scoped);
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    state
}

/// [`app_role_state`] with the raw pool closed.
async fn state_without_a_raw_pool(pool: &PgPool) -> AppState {
    let state = app_role_state(pool).await;
    state.db_pool.close().await;
    assert!(
        sqlx::query("SELECT 1")
            .execute(&state.db_pool)
            .await
            .is_err(),
        "CALIBRATION: the raw pool answers nothing"
    );
    state
}

async fn viewer(pool: &PgPool, agent: Uuid) -> ViewerExtractor {
    ViewerExtractor(Viewer::resolve(pool, agent).await.expect("resolve viewer"))
}

fn auth(agent: Uuid, scopes: &[&str]) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(agent),
        client_type: ClientType::Service,
        scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

fn write_scope(agent: Uuid) -> RequireScopeWrite {
    RequireScopeWrite(auth(agent, &["claims:write"]))
}

fn body<T: DeserializeOwned>(value: Value) -> Json<T> {
    Json(serde_json::from_value(value).expect("request body"))
}

fn query<T: DeserializeOwned>(value: Value) -> Query<T> {
    Query(serde_json::from_value(value).expect("query"))
}

async fn count(pool: &PgPool, sql: &str, id: Uuid) -> i64 {
    sqlx::query_scalar(sql)
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("count")
}

// -- activities --

#[sqlx::test(migrations = "../../migrations")]
async fn an_activity_runs_its_lifecycle_without_the_raw_pool(pool: PgPool) {
    let state = state_without_a_raw_pool(&pool).await;
    let (agent, _) = seed_agent_with_group(&pool, "activity-agent").await;

    let (_, Json(created)) = activities::create_activity(
        write_scope(agent),
        viewer(&pool, agent).await,
        State(state.clone()),
        body(json!({"activity_type": "ingestion", "agent_id": agent, "properties": {}})),
    )
    .await
    .expect("create");
    let _ = activities::complete_activity(
        write_scope(agent),
        viewer(&pool, agent).await,
        State(state.clone()),
        Path(created.id),
        body(json!({"properties": {"n": 1}})),
    )
    .await
    .expect("complete");
    let Json(got) =
        activities::get_activity(viewer(&pool, agent).await, State(state), Path(created.id))
            .await
            .expect("get");
    assert!(got.ended_at.is_some(), "the completion committed");
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM activities WHERE id = $1 AND ended_at IS NOT NULL",
            created.id
        )
        .await,
        1
    );
}

// -- conflicts --

async fn resolve(
    pool: &PgPool,
    state: &AppState,
    caller: Uuid,
    (winner, loser): (Uuid, Uuid),
) -> Result<Json<Value>, ApiError> {
    let lesson = "prefer direct measurements";
    resolve_pair(pool, state, caller, (winner, loser), winner, lesson).await
}

async fn resolve_pair(
    pool: &PgPool,
    state: &AppState,
    caller: Uuid,
    pair: (Uuid, Uuid),
    winner: Uuid,
    lesson: &str,
) -> Result<Json<Value>, ApiError> {
    conflicts::resolve_conflict(
        viewer(pool, caller).await,
        State(state.clone()),
        Some(Extension(auth(caller, &["claims:admin"]))),
        Path(pair),
        body(json!({
            "winner_id": winner,
            "resolution": "the winner was measured directly",
            "lesson": lesson,
        })),
    )
    .await
}

/// A public claim owned by `group`: anyone reads it, its writers settle it.
async fn public_claim_in(pool: &PgPool, agent: Uuid, group: Uuid, content: &str) -> Uuid {
    let id = seed_public_claim(pool, agent, content).await;
    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
        .bind(id)
        .bind(group)
        .execute(pool)
        .await
        .expect("own the public claim");
    id
}

/// Every challenge in the database, whatever claim it is on.
async fn challenges(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM challenges")
        .fetch_one(pool)
        .await
        .expect("count challenges")
}

const CHALLENGES_ON: &str = "SELECT count(*) FROM challenges WHERE claim_id = $1";
const LESSONS_ON: &str = "SELECT count(*) FROM learning_events WHERE conflict_claim_b = $1";

#[sqlx::test(migrations = "../../migrations")]
async fn the_losing_claims_writer_resolves_a_conflict_as_itself(pool: PgPool) {
    let state = state_without_a_raw_pool(&pool).await;
    let (owner, group) = seed_agent_with_group(&pool, "resolve-owner").await;
    let winner = seed_group_claim(&pool, owner, group, "winner").await;
    let loser = seed_group_claim(&pool, owner, group, "loser").await;

    let Json(out) = resolve(&pool, &state, owner, (winner, loser))
        .await
        .expect("the owner resolves");
    let challenge: Uuid = out["challenge_id"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .expect("challenge_id");

    let row: (Uuid, String, Option<Uuid>, Option<Uuid>) = sqlx::query_as(
        "SELECT claim_id, state, challenger_id, resolved_by FROM challenges WHERE id = $1",
    )
    .bind(challenge)
    .fetch_one(&pool)
    .await
    .expect("the challenge");
    assert_eq!(
        row,
        (loser, "accepted".to_string(), Some(owner), Some(owner))
    );
    assert_eq!(count(&pool, LESSONS_ON, loser).await, 1, "the lesson");
    assert_eq!(out["state"], "accepted", "{out}");
    let first = out["resolution_claim_id"].clone();
    let text: String = sqlx::query_scalar("SELECT content FROM claims WHERE id = $1::text::uuid")
        .bind(first.as_str().expect("a resolution claim"))
        .fetch_one(&pool)
        .await
        .expect("the resolution claim");
    assert!(text.contains("the winner was measured directly"), "{text}");
    let actors: Vec<Option<Uuid>> =
        sqlx::query_scalar("SELECT actor_id FROM events WHERE event_type = 'conflict.resolved'")
            .fetch_all(&pool)
            .await
            .expect("events");
    assert_eq!(actors, vec![Some(owner)], "one event, by the resolver");

    // The other way round, naming the pair in the other order: a second claim
    // that challenges the first, and an open challenge on the claim it decided
    // against; the first losing claim's challenge is untouched.
    let Json(again) = resolve(&pool, &state, owner, (loser, winner))
        .await
        .expect("resolved again");
    assert_eq!(again["state"], "pending", "{again}");
    assert_ne!(again["challenge_id"], challenge.to_string(), "{again}");
    assert_eq!(
        again["challenges_resolution_ids"],
        serde_json::json!([first]),
        "{again}"
    );
    assert_ne!(again["resolution_claim_id"], first, "{again}");
    assert_eq!(count(&pool, CHALLENGES_ON, loser).await, 1);
    assert_eq!(count(&pool, CHALLENGES_ON, winner).await, 1);
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_caller_who_may_not_settle_the_losing_claim_writes_nothing(pool: PgPool) {
    let state = state_without_a_raw_pool(&pool).await;
    let (owner, group) = seed_agent_with_group(&pool, "refuse-owner").await;
    let (stranger, _) = seed_agent_with_group(&pool, "refuse-stranger").await;
    let open = seed_public_claim(&pool, owner, "public winner").await;
    let public_loser = seed_public_claim(&pool, owner, "public loser").await;
    // Public, but owned by the owner's group: readable by the stranger, not
    // theirs to settle.
    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = ANY($1)")
        .bind(vec![open, public_loser])
        .bind(group)
        .execute(&pool)
        .await
        .expect("own the public claims");
    let private = seed_group_claim(&pool, owner, group, "private loser").await;

    let refused = resolve(&pool, &state, stranger, (open, public_loser)).await;
    assert!(
        matches!(refused, Err(ApiError::Forbidden { .. })),
        "claims:admin does not replace the claim's writer: {refused:?}"
    );
    // Unreadable as the loser, and as the winner: the same 404.
    for pair in [(open, private), (private, public_loser)] {
        let hidden = resolve(&pool, &state, stranger, pair).await;
        assert!(
            matches!(&hidden, Err(ApiError::NotFound { id, .. }) if *id == private.to_string()),
            "an unreadable claim answers as a missing one: {hidden:?}"
        );
    }
    for claim in [public_loser, private] {
        assert_eq!(count(&pool, CHALLENGES_ON, claim).await, 0);
        assert_eq!(count(&pool, LESSONS_ON, claim).await, 0);
    }
    // CONTROL: the same pair resolves for the claim's writer.
    let _ = resolve(&pool, &state, owner, (open, public_loser))
        .await
        .expect("CONTROL: the owner resolves the pair the stranger was refused");
}

/// PostgreSQL text refuses a NUL byte, so this lesson's INSERT fails after the
/// challenge was filed and accepted.
#[sqlx::test(migrations = "../../migrations")]
async fn a_lesson_that_cannot_be_stored_rolls_the_resolution_back(pool: PgPool) {
    let state = state_without_a_raw_pool(&pool).await;
    let (owner, group) = seed_agent_with_group(&pool, "rollback-owner").await;
    let winner = seed_group_claim(&pool, owner, group, "winner").await;
    let loser = seed_group_claim(&pool, owner, group, "loser").await;

    let failed = resolve_pair(&pool, &state, owner, (winner, loser), winner, "nul\0").await;
    assert!(
        matches!(failed, Err(ApiError::InternalError { .. })),
        "{failed:?}"
    );
    assert_eq!(challenges(&pool).await, 0, "the challenge rolled back");
    let events: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE event_type = 'conflict.resolved'")
            .fetch_one(&pool)
            .await
            .expect("events");
    assert_eq!(events, 0, "no event for a resolution that did not commit");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_winner_that_is_neither_claim_is_a_400(pool: PgPool) {
    let state = state_without_a_raw_pool(&pool).await;
    let (owner, group) = seed_agent_with_group(&pool, "winner-owner").await;
    let a = seed_group_claim(&pool, owner, group, "claim a").await;
    let b = seed_group_claim(&pool, owner, group, "claim b").await;

    let refused = resolve_pair(&pool, &state, owner, (a, b), Uuid::new_v4(), "lesson").await;
    assert!(
        matches!(&refused, Err(ApiError::ValidationError { field, .. }) if field == "winner_id"),
        "{refused:?}"
    );
    assert_eq!(challenges(&pool).await, 0, "no challenge");

    // CONTROL: the second claim of the path may win, and the first then loses.
    let _ = resolve_pair(&pool, &state, owner, (a, b), b, "lesson")
        .await
        .expect("CONTROL: claim b wins");
    assert_eq!(count(&pool, CHALLENGES_ON, a).await, 1);
    assert_eq!(challenges(&pool).await, 1);
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_paired_with_itself_is_a_400(pool: PgPool) {
    let state = state_without_a_raw_pool(&pool).await;
    let (owner, group) = seed_agent_with_group(&pool, "itself-owner").await;
    let claim = seed_group_claim(&pool, owner, group, "one claim").await;

    let refused = resolve(&pool, &state, owner, (claim, claim)).await;
    assert!(
        matches!(&refused, Err(ApiError::ValidationError { field, .. }) if field == "claim_b_id"),
        "{refused:?}"
    );
    assert_eq!(challenges(&pool).await, 0, "no challenge");
}

async fn learning_events(
    pool: &PgPool,
    state: &AppState,
    caller: Uuid,
    params: Value,
) -> Vec<Value> {
    let Json(out) = conflicts::list_learning_events(
        viewer(pool, caller).await,
        State(state.clone()),
        query(params),
    )
    .await
    .expect("learning events");
    out["learning_events"]
        .as_array()
        .unwrap_or_else(|| panic!("an event list: {out}"))
        .clone()
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_lesson_reaches_only_a_reader_of_its_claims(pool: PgPool) {
    let state = state_without_a_raw_pool(&pool).await;
    let (owner, group) = seed_agent_with_group(&pool, "lesson-owner").await;
    let (stranger, _) = seed_agent_with_group(&pool, "lesson-stranger").await;
    // The challenged claim is public; only the winner is private, so the
    // conflict-claim arm alone hides the first lesson.
    let private = seed_group_claim(&pool, owner, group, "private winner").await;
    let loser = seed_public_claim(&pool, owner, "public loser").await;
    let open = seed_public_claim(&pool, owner, "public winner").await;
    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = ANY($1)")
        .bind(vec![loser, open])
        .bind(group)
        .execute(&pool)
        .await
        .expect("own the public claims");
    let _ = resolve(&pool, &state, owner, (private, loser))
        .await
        .expect("resolve over the private claim");
    // `challenges.visibility` follows its claim, so this one is public.
    let _ = resolve(&pool, &state, owner, (open, loser))
        .await
        .expect("resolve over public claims");

    for params in [
        json!({}),
        json!({"claim_id": loser}),
        json!({"search": "direct measurements"}),
    ] {
        assert_eq!(
            learning_events(&pool, &state, owner, params.clone())
                .await
                .len(),
            2,
            "the owner reads both: {params}"
        );
        let seen = learning_events(&pool, &state, stranger, params.clone()).await;
        assert_eq!(seen.len(), 1, "{params}: {seen:?}");
        assert_eq!(
            seen[0]["conflict_claim_a"],
            json!(open),
            "the stranger reads only the lesson over public claims: {params}"
        );
    }
    assert!(
        learning_events(&pool, &state, stranger, json!({"claim_id": private}))
            .await
            .is_empty()
    );
    // On the test's privileged pool no row security helps: the predicate alone.
    let ViewerExtractor(outsider) = viewer(&pool, stranger).await;
    let alone = epigraph_db::LearningEventRepository::list(&pool, &outsider, None, None, None, 10)
        .await
        .expect("list");
    assert_eq!(alone.len(), 1, "the predicate hides the lesson by itself");
}

#[sqlx::test(migrations = "../../migrations")]
async fn counterfactuals_are_gated_on_both_claims(pool: PgPool) {
    let state = state_without_a_raw_pool(&pool).await;
    let (owner, group) = seed_agent_with_group(&pool, "cf-owner").await;
    let (stranger, _) = seed_agent_with_group(&pool, "cf-stranger").await;
    let private = seed_group_claim(&pool, owner, group, "private").await;
    let open = seed_public_claim(&pool, owner, "public").await;
    let store = |caller: Uuid, pair: (Uuid, Uuid)| {
        let (pool, state) = (pool.clone(), state.clone());
        async move {
            conflicts::store_counterfactuals(
                write_scope(caller),
                viewer(&pool, caller).await,
                State(state),
                Path(pair),
                body(json!({"scenario_a": {"t": "a"}, "scenario_b": {"t": "b"}})),
            )
            .await
        }
    };
    let read = |caller: Uuid| {
        let (pool, state) = (pool.clone(), state.clone());
        async move {
            let Json(out) = conflicts::get_counterfactuals(
                viewer(&pool, caller).await,
                State(state),
                Path((private, open)),
            )
            .await
            .expect("get");
            out["counterfactuals"]
                .as_array()
                .unwrap_or_else(|| panic!("a list: {out}"))
                .len()
        }
    };

    let refused = store(stranger, (open, private)).await;
    assert!(
        matches!(&refused, Err(ApiError::NotFound { id, .. }) if *id == private.to_string()),
        "{refused:?}"
    );
    assert_eq!(read(owner).await, 0, "the refused store wrote nothing");
    let _ = store(owner, (open, private))
        .await
        .expect("the owner stores");
    assert_eq!(read(owner).await, 1, "either order finds the pair");
    assert_eq!(read(stranger).await, 0, "one unreadable claim hides it");
    // On the test's privileged pool no row security helps: the predicate alone.
    let ViewerExtractor(outsider) = viewer(&pool, stranger).await;
    let alone =
        epigraph_db::CounterfactualRepository::get_for_claims(&pool, &outsider, private, open)
            .await
            .expect("get_for_claims");
    assert!(alone.is_empty(), "the predicate hides the pair by itself");
}

/// Migration 166's ROL01: an agent attached to a role nobody holds may not
/// write once armed. Called directly, as `experiment_loop_app_role.rs` does: the
/// bearer layer refuses an operated agent's token first, and what is under test
/// is how each handler maps the database's refusal.
///
/// CONTROL: once the human holds the role, both requests land.
#[sqlx::test(migrations = "../../migrations")]
async fn a_role_agent_without_its_holder_gets_the_coded_403(pool: PgPool) {
    const ROLE: &str = "role:test-conflicts-rol01";
    let (human, group) = viewer_fixture::seed_human_operator(&pool, "rol01-human").await;
    let (agent, _) = seed_agent_with_group(&pool, "rol01-agent").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_operator(&mut conn, agent, human)
            .await
            .expect("live link");
    }
    let winner = public_claim_in(&pool, human, group, "winner").await;
    let loser = public_claim_in(&pool, human, group, "loser").await;
    seed_unheld_role(&pool, ROLE, agent).await;
    sqlx::query("INSERT INTO operator_binding_arming DEFAULT VALUES")
        .execute(&pool)
        .await
        .expect("arm (the harness stands in for the maintenance role)");
    let state = state_without_a_raw_pool(&pool).await;
    let store = || async {
        conflicts::store_counterfactuals(
            write_scope(agent),
            viewer(&pool, agent).await,
            State(state.clone()),
            Path((winner, loser)),
            body(json!({"scenario_a": {}, "scenario_b": {}})),
        )
        .await
    };

    let resolved = resolve(&pool, &state, agent, (winner, loser)).await;
    let stored = store().await;
    for (handler, refused) in [("resolve", resolved), ("store", stored)] {
        match refused {
            Err(ApiError::Forbidden { reason }) => {
                assert!(reason.starts_with("ROL01"), "{handler}: {reason}");
                assert!(!reason.contains(&agent.to_string()), "{handler}: {reason}");
            }
            other => panic!("{handler}: a coded 403, not {other:?}"),
        }
    }
    assert_eq!(challenges(&pool).await, 0, "no challenge");
    assert_eq!(count(&pool, SCENARIOS_ON, winner).await, 0, "no scenario");

    let _: Uuid = sqlx::query_scalar(
        "SELECT public.epigraph_grant_role($1, $2, now() - interval '5 seconds', NULL, NULL, \
                'test grant')",
    )
    .bind(ROLE)
    .bind(human)
    .fetch_one(&pool)
    .await
    .expect("grant role");
    let _ = resolve(&pool, &state, agent, (winner, loser))
        .await
        .expect("CONTROL: resolves under a holder");
    let _ = store().await.expect("CONTROL: stores under a holder");
    assert_eq!(challenges(&pool).await, 1);
    assert_eq!(count(&pool, SCENARIOS_ON, winner).await, 1);
}

const SCENARIOS_ON: &str = "SELECT count(*) FROM counterfactual_scenarios WHERE claim_a_id = $1";

/// A platform role nobody holds, with `agent` attached to it.
async fn seed_unheld_role(pool: &PgPool, key: &'static str, agent: Uuid) {
    let node = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO agents (id, public_key, display_name, agent_type, role, labels) \
         VALUES ($1, uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid()), $2, 'role', \
                 'custom', ARRAY['role'])",
    )
    .bind(node)
    .bind(key)
    .execute(pool)
    .await
    .expect("role node");
    sqlx::query(
        "INSERT INTO platform_roles (key, elevates, reads_audit, role_node_id, description) \
         VALUES ($1, false, false, $2, 'test role')",
    )
    .bind(key)
    .bind(node)
    .execute(pool)
    .await
    .expect("platform role");
    viewer_fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let _: Uuid = sqlx::query_scalar(
            "SELECT public.epigraph_attach_agent_to_role($1, $2, now() - interval '5 seconds', \
                                                         NULL, 'test attach')",
        )
        .bind(key)
        .bind(agent)
        .fetch_one(&mut *conn)
        .await
        .expect("the maintenance role attaches");
        (conn, ())
    })
    .await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn silence_check_reads_without_the_raw_pool(pool: PgPool) {
    let state = state_without_a_raw_pool(&pool).await;
    let (agent, _) = seed_agent_with_group(&pool, "silence-agent").await;
    let _ = conflicts::silence_check(viewer(&pool, agent).await, State(state))
        .await
        .expect("silence check");
}

// -- every read-predicate leg, and the router --

/// One hidden row per leg, read on the test's privileged pool, where row
/// security hides nothing and only the predicate can.
#[sqlx::test(migrations = "../../migrations")]
async fn each_leg_of_the_read_predicates_hides_its_row(pool: PgPool) {
    use epigraph_db::{ChallengeRepository, CounterfactualRepository, LearningEventRepository};
    let (owner, group) = seed_agent_with_group(&pool, "legs-owner").await;
    let (stranger, _) = seed_agent_with_group(&pool, "legs-stranger").await;
    let open = public_claim_in(&pool, owner, group, "open").await;
    let private = seed_group_claim(&pool, owner, group, "private").await;
    let ViewerExtractor(insider) = viewer(&pool, owner).await;
    let ViewerExtractor(outsider) = viewer(&pool, stranger).await;

    // (leg, challenged claim, the challenge's own visibility, claim a, claim b)
    let rows = [
        ("none", open, "public", Some(open), Some(open)),
        ("a", open, "public", Some(private), Some(open)),
        ("b", open, "public", Some(open), Some(private)),
        ("challenged claim", private, "public", None, None),
        ("challenge", open, "group", None, None),
    ];
    for (leg, challenged, visibility, a, b) in rows {
        let challenge =
            ChallengeRepository::create(&pool, challenged, Some(owner), "factual_error", "why")
                .await
                .expect("challenge");
        // The triggers keep a challenge's tenancy equal to its claim's; off for
        // this one statement, so each leg is the only thing hiding its row.
        for sql in [
            "ALTER TABLE challenges DISABLE TRIGGER USER".to_string(),
            format!(
                "UPDATE challenges SET visibility = '{visibility}', owner_group_id = '{group}' \
                 WHERE id = '{challenge}'"
            ),
            "ALTER TABLE challenges ENABLE TRIGGER USER".to_string(),
        ] {
            sqlx::query(&sql).execute(&pool).await.expect("tenancy");
        }
        LearningEventRepository::insert(&pool, challenge, a, b, "r", leg, None)
            .await
            .expect("lesson");
    }
    let all = LearningEventRepository::list(&pool, &insider, None, None, None, 10)
        .await
        .expect("list");
    assert_eq!(all.len(), 5, "CONTROL: the owner reads every row");
    let seen = LearningEventRepository::list(&pool, &outsider, None, None, None, 10)
        .await
        .expect("list");
    let seen: Vec<&str> = seen.iter().map(|row| row.lesson.as_str()).collect();
    assert_eq!(seen, ["none"], "each hidden leg hides its row");

    for (leg, (a, b)) in [("a", (private, open)), ("b", (open, private))] {
        let scenario = json!({});
        CounterfactualRepository::store(&pool, None, a, b, &scenario, &scenario, None)
            .await
            .expect("store");
        for (who, total) in [(&insider, 1), (&outsider, 0)] {
            let rows = CounterfactualRepository::get_for_claims(&pool, who, a, b)
                .await
                .expect("get");
            assert_eq!(rows.len(), total, "leg {leg}");
        }
        sqlx::query("DELETE FROM counterfactual_scenarios")
            .execute(&pool)
            .await
            .expect("one leg at a time");
    }
}

/// The same flows through `create_router`, with bearer tokens.
#[sqlx::test(migrations = "../../migrations")]
async fn the_routes_answer_the_same_through_the_router(pool: PgPool) {
    use reqwest::Method;
    const WRITE: &[&str] = &["claims:read", "claims:write"];
    const ADMIN: &[&str] = &["claims:read", "claims:admin"];
    let app = epigraph_api::routes::create_router(app_role_state(&pool).await);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let base = format!("http://{}/api/v1", listener.local_addr().expect("addr"));
    tokio::spawn(async move { axum::serve(listener, app).await });
    let send = |agent: Uuid, scopes: &[&str], method: Method, path: String, payload: Value| {
        let request = reqwest::Client::new()
            .request(method, format!("{base}{path}"))
            .bearer_auth(common::mint_token_with_agent(scopes, agent))
            .json(&payload);
        async move {
            let answer = request.send().await.expect("send");
            let status = answer.status().as_u16();
            (status, answer.json::<Value>().await.unwrap_or(Value::Null))
        }
    };
    let (owner, group) = seed_agent_with_group(&pool, "router-owner").await;
    let (stranger, _) = seed_agent_with_group(&pool, "router-stranger").await;
    let private = seed_group_claim(&pool, owner, group, "private winner").await;
    let open = public_claim_in(&pool, owner, group, "winner").await;
    let loser = public_claim_in(&pool, owner, group, "loser").await;

    let resolve = |agent, scopes, winner: Uuid| {
        let path = format!("/conflicts/{winner}/{loser}/resolve");
        let payload = json!({"winner_id": winner, "resolution": "r", "lesson": "l"});
        send(agent, scopes, Method::POST, path, payload)
    };
    assert_eq!(resolve(owner, WRITE, open).await.0, 403, "no claims:admin");
    assert_eq!(resolve(stranger, ADMIN, open).await.0, 403, "not a writer");
    assert_eq!(resolve(stranger, ADMIN, private).await.0, 404, "unreadable");
    assert_eq!(challenges(&pool).await, 0);
    for winner in [open, private] {
        let (status, out) = resolve(owner, ADMIN, winner).await;
        assert_eq!(status, 200, "{out}");
    }
    for (agent, lessons) in [(owner, 2), (stranger, 1)] {
        let path = "/learning-events".to_string();
        let (status, out) = send(agent, WRITE, Method::GET, path, json!({})).await;
        assert_eq!((status, &out["total"]), (200, &json!(lessons)), "{out}");
    }

    let pair = format!("/conflicts/{open}/{private}/counterfactuals");
    let scenarios = json!({"scenario_a": {}, "scenario_b": {}});
    for (agent, stored, total) in [(stranger, 404, 0), (owner, 200, 1), (stranger, 404, 0)] {
        let (status, out) = send(agent, WRITE, Method::POST, pair.clone(), scenarios.clone()).await;
        assert_eq!(status, stored, "{out}");
        let (status, out) = send(agent, WRITE, Method::GET, pair.clone(), json!({})).await;
        assert_eq!((status, &out["total"]), (200, &json!(total)), "{out}");
    }

    let new = json!({"activity_type": "ingestion", "agent_id": owner, "properties": {}});
    let (status, out) = send(owner, WRITE, Method::POST, "/activities".into(), new).await;
    assert_eq!(status, 201, "{out}");
    let activity = format!("/activities/{}", out["id"].as_str().expect("id"));
    let done = format!("{activity}/complete");
    let (status, out) = send(owner, WRITE, Method::PUT, done, json!({"properties": {}})).await;
    assert_eq!(status, 200, "{out}");
    let (status, out) = send(owner, WRITE, Method::GET, activity, json!({})).await;
    assert_eq!(status, 200, "{out}");
    assert!(!out["ended_at"].is_null(), "{out}");
}
