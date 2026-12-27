//! Five write routes succeed on the APPLICATION ROLE for the caller the row
//! belongs to, and write nothing for one it does not:
//!
//! * `PUT /api/v1/evidence/:id`
//! * `PUT /api/v1/agents/:id`
//! * `POST /api/v1/communities`
//! * `POST /api/v1/clusters`
//! * `POST /api/v1/frames/:id/assign-claim`
//!
//! and `POST /api/v1/match_candidates/:id/decide` rejects a candidate only for
//! a caller that can read both of its claims, and promotes one only for a writer
//! of the group that owns the pair's edge.
//!
//! The routes whose rows an unstamped session could also write (`POST
//! /api/v1/agents`, `/frames`, `/frames/:id/refine`, `/contexts`, `/workflows`)
//! are driven with the raw pool CLOSED ([`stamped_only_state`]): they answer
//! only if every statement runs on the caller's stamped transaction.
//!
//! Both pools of the `AppState` are `epigraph_app` (no BYPASSRLS, FORCEd
//! tenancy policies), so a statement on an unstamped connection is refused
//! here as it is in production.
#![cfg(feature = "db")]

mod viewer_fixture;

use axum::extract::{Extension, Path, State};
use axum::Json;
use epigraph_api::errors::ApiError;
use epigraph_api::middleware::bearer::{
    AuthContext, RequireScopeAdmin, RequireScopeGroupsAdmin, RequireScopeGroupsWrite,
    RequireScopeWrite, ViewerExtractor,
};
use epigraph_api::middleware::ClientType;
use epigraph_api::routes::agents::{create_agent, update_agent};
use epigraph_api::routes::belief::{create_frame, refine_frame};
use epigraph_api::routes::claims::create_claim;
use epigraph_api::routes::community::{add_member, create_community};
use epigraph_api::routes::context::create_context;
use epigraph_api::routes::cross_source::decide_candidate;
use epigraph_api::routes::crud::{assign_claim_to_frame, update_evidence, upsert_cluster};
use epigraph_api::routes::workflows::{deprecate_workflow, store_workflow};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{
    database_url_for, downgraded_pool, seed_agent_with_group, seed_group_claim, seed_public_claim,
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

/// [`app_role_state`] with its raw pool closed: a handler that still reaches
/// `state.db_pool` fails here, whatever row security would have said.
async fn stamped_only_state(pool: &PgPool) -> AppState {
    let state = app_role_state(pool).await;
    state.db_pool.close().await;
    state
}

async fn viewer(pool: &PgPool, agent: Uuid) -> ViewerExtractor {
    ViewerExtractor(Viewer::resolve(pool, agent).await.expect("resolve"))
}

fn auth(agent: Uuid, scopes: &[&str]) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(agent),
        client_type: ClientType::Service,
        scopes: scopes.iter().map(ToString::to_string).collect(),
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

fn body<T: serde::de::DeserializeOwned>(v: serde_json::Value) -> Json<T> {
    Json(serde_json::from_value(v).expect("request body"))
}

/// Make `agent` a plain reader of `group`.
async fn seed_reader(pool: &PgPool, group: Uuid, agent: Uuid) {
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'reader')",
    )
    .bind(group)
    .bind(agent)
    .execute(pool)
    .await
    .expect("reader membership");
}

async fn seed_frame(pool: &PgPool, name: &str) -> Uuid {
    epigraph_db::FrameRepository::create(pool, name, None, &["yes".into(), "no".into()])
        .await
        .expect("frame")
        .id
}

/// The claim's stored `(frame, hypothesis_index)` bindings.
async fn bindings(pool: &PgPool, claim: Uuid) -> Vec<(Uuid, Option<i32>)> {
    sqlx::query_as("SELECT frame_id, hypothesis_index FROM claim_frames WHERE claim_id = $1")
        .bind(claim)
        .fetch_all(pool)
        .await
        .expect("claim_frames")
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_groups_writer_backfills_its_evidence_and_a_reader_cannot(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (owner, group) = seed_agent_with_group(&pool, "evidence-owner").await;
    let (reader, _) = seed_agent_with_group(&pool, "evidence-reader").await;
    seed_reader(&pool, group, reader).await;
    let claim = seed_group_claim(&pool, owner, group, "a claim with evidence").await;
    let evidence: Uuid = sqlx::query_scalar(
        "INSERT INTO evidence (content_hash, evidence_type, claim_id) \
         VALUES (sha256('old'), 'document', $1) RETURNING id",
    )
    .bind(claim)
    .fetch_one(&pool)
    .await
    .expect("evidence");
    let put = |agent: Uuid, v: ViewerExtractor| {
        update_evidence(
            State(state.clone()),
            v,
            Some(Extension(auth(agent, &["evidence:write"]))),
            Path(evidence),
            body(serde_json::json!({"raw_content": "the backfilled text"})),
        )
    };
    let content = "SELECT raw_content FROM evidence WHERE id = $1";

    let r = put(reader, viewer(&pool, reader).await).await;
    assert!(matches!(r, Err(ApiError::NotFound { .. })), "got {r:?}");
    let stored: Option<String> = sqlx::query_scalar(content)
        .bind(evidence)
        .fetch_one(&pool)
        .await
        .expect("content");
    assert_eq!(stored, None, "a reader writes nothing");

    let _ok = put(owner, viewer(&pool, owner).await)
        .await
        .unwrap_or_else(|e| panic!("the owner's backfill: {e:?}"));
    let stored: Option<String> = sqlx::query_scalar(content)
        .bind(evidence)
        .fetch_one(&pool)
        .await
        .expect("content");
    assert_eq!(stored.as_deref(), Some("the backfilled text"));
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_agent_edits_its_own_record_and_an_admin_is_told_it_cannot(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (agent, _) = seed_agent_with_group(&pool, "agent-self").await;
    let (admin, _) = seed_agent_with_group(&pool, "agent-admin").await;
    let put = |caller: Uuid, scopes: &[&str], v: ViewerExtractor, name: &str| {
        update_agent(
            State(state.clone()),
            v,
            Some(Extension(auth(caller, scopes))),
            Path(agent),
            body(serde_json::json!({"display_name": name})),
        )
    };
    let name = "SELECT display_name FROM agents WHERE id = $1";

    put(agent, &["agents:write"], viewer(&pool, agent).await, "mine")
        .await
        .map(|_| ())
        .unwrap_or_else(|e| panic!("the agent's own edit: {e:?}"));
    let stored: Option<String> = sqlx::query_scalar(name)
        .bind(agent)
        .fetch_one(&pool)
        .await
        .expect("name");
    assert_eq!(stored.as_deref(), Some("mine"));

    // Row security admits only the agent itself, so the admin gets a 403 that
    // says so, not a 404 for an agent that exists.
    let r = put(
        admin,
        &["agents:write", "claims:admin"],
        viewer(&pool, admin).await,
        "theirs",
    )
    .await
    .map(|_| ());
    assert!(matches!(r, Err(ApiError::Forbidden { .. })), "got {r:?}");
    let stored: Option<String> = sqlx::query_scalar(name)
        .bind(agent)
        .fetch_one(&pool)
        .await
        .expect("name");
    assert_eq!(stored.as_deref(), Some("mine"), "nothing written");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_community_is_created_with_its_group_and_its_creator_as_admin(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (caller, _) = seed_agent_with_group(&pool, "community-founder").await;
    let (status, Json(row)) = create_community(
        RequireScopeGroupsWrite(auth(caller, &["groups:write"])),
        viewer(&pool, caller).await,
        State(state),
        body(serde_json::json!({"name": "founders"})),
    )
    .await
    .unwrap_or_else(|e| panic!("create a community: {e:?}"));
    assert_eq!(status.as_u16(), 201);
    let admins: Vec<Uuid> = sqlx::query_scalar(
        "SELECT m.agent_id FROM group_memberships m JOIN groups g ON g.id = m.group_id \
         WHERE g.id = $1 AND g.kind = 'community' AND m.role = 'admin'",
    )
    .bind(row.id)
    .fetch_all(&pool)
    .await
    .expect("admins");
    assert_eq!(admins, vec![caller]);
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM events WHERE event_type = 'community.formed' \
           AND payload->>'community_id' = $1::text",
    )
    .bind(row.id.to_string())
    .fetch_one(&pool)
    .await
    .expect("events");
    assert_eq!(events, 1);
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_claims_frame_is_bound_by_its_groups_writer_only(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (owner, group) = seed_agent_with_group(&pool, "frame-owner").await;
    let (reader, _) = seed_agent_with_group(&pool, "frame-reader").await;
    seed_reader(&pool, group, reader).await;
    let claim = seed_group_claim(&pool, owner, group, "a claim to frame").await;
    let frame = seed_frame(&pool, "write-routes frame").await;
    let admin = |a: Uuid| Some(Extension(auth(a, &["claims:admin"])));
    let assign = |a: Uuid, v: ViewerExtractor| {
        assign_claim_to_frame(
            v,
            State(state.clone()),
            admin(a),
            Path(frame),
            body(serde_json::json!({"claim_id": claim, "hypothesis_index": 1})),
        )
    };
    let cluster = |a: Uuid, v: ViewerExtractor| {
        upsert_cluster(
            v,
            State(state.clone()),
            admin(a),
            body(serde_json::json!({"claim_id": claim, "cluster_label": "optics"})),
        )
    };
    let cluster_frame = "SELECT id FROM frames WHERE name = 'cluster:optics'";

    let r = assign(reader, viewer(&pool, reader).await).await;
    assert!(matches!(r, Err(ApiError::Forbidden { .. })), "got {r:?}");
    let r = cluster(reader, viewer(&pool, reader).await).await;
    assert!(matches!(r, Err(ApiError::Forbidden { .. })), "got {r:?}");
    assert!(bindings(&pool, claim).await.is_empty(), "no binding");
    let left: Option<Uuid> = sqlx::query_scalar(cluster_frame)
        .fetch_optional(&pool)
        .await
        .expect("frame");
    assert_eq!(left, None, "a refused binding leaves no new frame behind");

    let _ok = assign(owner, viewer(&pool, owner).await)
        .await
        .unwrap_or_else(|e| panic!("the owner's assignment: {e:?}"));
    assert_eq!(bindings(&pool, claim).await, vec![(frame, Some(1))]);
    let _ok = cluster(owner, viewer(&pool, owner).await)
        .await
        .unwrap_or_else(|e| panic!("the owner's cluster: {e:?}"));
    let made: Uuid = sqlx::query_scalar(cluster_frame)
        .fetch_one(&pool)
        .await
        .expect("the cluster's frame");
    assert!(bindings(&pool, claim).await.contains(&(made, Some(0))));
}

/// An assignment that names no index leaves the stored one alone, for the
/// claim's own writer and for a non-owner of a public claim; the answer carries
/// the index that is stored, not the one that was sent.
#[sqlx::test(migrations = "../../migrations")]
async fn an_omitted_hypothesis_index_keeps_the_stored_one(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (owner, group) = seed_agent_with_group(&pool, "index-owner").await;
    let (other, _) = seed_agent_with_group(&pool, "index-other").await;
    let owned = seed_group_claim(&pool, owner, group, "a claim with an index").await;
    let public = seed_public_claim(&pool, owner, "a public claim with an index").await;
    let frame = seed_frame(&pool, "index frame").await;
    epigraph_db::FrameRepository::assign_claim(&pool, public, frame, Some(1))
        .await
        .expect("the public claim's assignment");

    let omitted = |claim: Uuid| serde_json::json!({"claim_id": claim});
    let null = |claim: Uuid| serde_json::json!({"claim_id": claim, "hypothesis_index": null});
    let at = |claim: Uuid, i: i32| serde_json::json!({"claim_id": claim, "hypothesis_index": i});
    // (caller, claim, request, the index stored and answered after it)
    let steps = [
        (owner, owned, omitted(owned), None),
        (owner, owned, at(owned, 1), Some(1)),
        (owner, owned, omitted(owned), Some(1)),
        (owner, owned, null(owned), Some(1)),
        (owner, owned, at(owned, 0), Some(0)),
        (owner, owned, omitted(owned), Some(0)),
        (other, public, omitted(public), Some(1)),
        (other, public, at(public, 0), Some(1)),
    ];
    for (n, (caller, claim, request, want)) in steps.into_iter().enumerate() {
        let (_, Json(answer)) = assign_claim_to_frame(
            viewer(&pool, caller).await,
            State(state.clone()),
            Some(Extension(auth(caller, &["claims:admin"]))),
            Path(frame),
            body(request.clone()),
        )
        .await
        .unwrap_or_else(|e| panic!("step {n} {request}: {e:?}"));
        assert_eq!(
            bindings(&pool, claim).await,
            vec![(frame, want)],
            "step {n}: stored after {request}"
        );
        assert_eq!(
            answer["hypothesis_index"],
            serde_json::json!(want),
            "step {n}: answered to {request}"
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_candidate_is_rejected_only_by_a_reader_of_both_claims(pool: PgPool) {
    // `match_candidates` has no row security: only a closed raw pool shows the
    // connection the reject runs on.
    let state = stamped_only_state(&pool).await;
    let (member, group) = seed_agent_with_group(&pool, "candidate-member").await;
    let (stranger, _) = seed_agent_with_group(&pool, "candidate-stranger").await;
    let private = seed_group_claim(&pool, member, group, "a private endpoint").await;
    let public = seed_public_claim(&pool, stranger, "a public endpoint").await;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO match_candidates (claim_a, claim_b, score, features, status) \
         VALUES (LEAST($1, $2), GREATEST($1, $2), 0.9, '{}'::jsonb, 'pending') RETURNING id",
    )
    .bind(private)
    .bind(public)
    .fetch_one(&pool)
    .await
    .expect("candidate");
    let decide = |a: Uuid, v: ViewerExtractor, id: Uuid, verdict: &str| {
        decide_candidate(
            v,
            State(state.clone()),
            Some(Extension(auth(a, &["claims:write"]))),
            Path(id),
            body(serde_json::json!({"verdict": verdict})),
        )
    };
    let status = "SELECT status, decided_by FROM match_candidates WHERE id = $1";

    // Unreadable and missing candidates answer alike.
    for verdict in ["reject", "promote"] {
        for target in [id, Uuid::new_v4()] {
            let r = decide(stranger, viewer(&pool, stranger).await, target, verdict).await;
            assert!(
                matches!(&r, Err(ApiError::NotFound { entity, .. }) if entity == "match_candidate"),
                "{verdict}: got {r:?}"
            );
        }
    }
    let row: (String, Option<Uuid>) = sqlx::query_as(status)
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("candidate");
    assert_eq!(row, ("pending".to_string(), None), "nothing decided");

    let _ok = decide(member, viewer(&pool, member).await, id, "reject")
        .await
        .unwrap_or_else(|e| panic!("the member's reject: {e:?}"));
    let row: (String, Option<Uuid>) = sqlx::query_as(status)
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("candidate");
    assert_eq!(row, ("rejected".to_string(), Some(member)));
}

/// A pending candidate the verifier found to be the same claim.
async fn seed_candidate(pool: &PgPool, a: Uuid, b: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO match_candidates (claim_a, claim_b, score, features, status, \
                                       verifier_verdict) \
         VALUES (LEAST($1, $2), GREATEST($1, $2), 0.9, '{}'::jsonb, 'pending', 'same') \
         RETURNING id",
    )
    .bind(a)
    .bind(b)
    .fetch_one(pool)
    .await
    .expect("candidate")
}

/// The matcher edges a promotion of `candidate` wrote: `(owner_group_id)`.
async fn matcher_edges(pool: &PgPool, candidate: Uuid) -> Vec<Option<Uuid>> {
    sqlx::query_scalar("SELECT owner_group_id FROM edges WHERE properties->>'candidate_id' = $1")
        .bind(candidate.to_string())
        .fetch_all(pool)
        .await
        .expect("matcher edges")
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_private_pair_is_promoted_by_its_groups_writer_only(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (member, group) = seed_agent_with_group(&pool, "promote-member").await;
    let (reader, _) = seed_agent_with_group(&pool, "promote-reader").await;
    seed_reader(&pool, group, reader).await;
    let private = seed_group_claim(&pool, member, group, "a private endpoint").await;
    let public = seed_public_claim(&pool, reader, "a public endpoint").await;
    let id = seed_candidate(&pool, private, public).await;
    let promote = |a: Uuid, v: ViewerExtractor| {
        decide_candidate(
            v,
            State(state.clone()),
            Some(Extension(auth(a, &["claims:write"]))),
            Path(id),
            body(serde_json::json!({"verdict": "promote"})),
        )
    };
    let status = "SELECT status FROM match_candidates WHERE id = $1";

    // A reader of both claims writes for neither owner of the edge.
    let r = promote(reader, viewer(&pool, reader).await).await;
    assert!(matches!(r, Err(ApiError::Forbidden { .. })), "got {r:?}");
    let stored: String = sqlx::query_scalar(status)
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("status");
    assert_eq!(stored, "pending", "a refused promote decides nothing");
    assert!(matcher_edges(&pool, id).await.is_empty());

    let Json(answer) = promote(member, viewer(&pool, member).await)
        .await
        .unwrap_or_else(|e| panic!("the member's promote: {e:?}"));
    assert_eq!(answer["status"], "promoted");
    let stored: String = sqlx::query_scalar(status)
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("status");
    assert_eq!(stored, "promoted", "the decision is committed");
    assert_eq!(matcher_edges(&pool, id).await, vec![Some(group)]);
}

fn agent_request(key: [u8; 32], login: bool) -> serde_json::Value {
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    serde_json::json!({"public_key": hex, "display_name": "registered", "login": login})
}

/// `(agents, clients linked to them)` holding `key`.
async fn registered(pool: &PgPool, key: [u8; 32]) -> (i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM agents WHERE public_key = $1), \
                (SELECT count(*) FROM oauth_clients c JOIN agents a ON a.id = c.agent_id \
                  WHERE a.public_key = $1)",
    )
    .bind(key.to_vec())
    .fetch_one(pool)
    .await
    .expect("registered")
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_agent_and_its_login_are_registered_on_the_callers_stamp(pool: PgPool) {
    let state = stamped_only_state(&pool).await;
    let (caller, _) = seed_agent_with_group(&pool, "registrar").await;
    let register = |v: ViewerExtractor, client: Uuid, request: serde_json::Value| {
        let mut ctx = auth(caller, &["agents:write"]);
        ctx.client_id = client;
        create_agent(State(state.clone()), Some(Extension(ctx)), v, body(request))
    };
    // `oauth_clients.owner_id` references the creating client's row.
    let client: Uuid = sqlx::query_scalar(
        "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, agent_id, legal_entity_name, \
                                    legal_contact_email) \
         VALUES ('registrar', 'registrar', 'service', '{}', '{}', 'active', $1, 'Registrar', \
                 'registrar@example.org') RETURNING id",
    )
    .bind(caller)
    .fetch_one(&pool)
    .await
    .expect("the caller's client");

    let key = [0x41; 32];
    let Json(made) = register(
        viewer(&pool, caller).await,
        client,
        agent_request(key, true),
    )
    .await
    .unwrap_or_else(|e| panic!("register: {e:?}"));
    assert_eq!(registered(&pool, key).await, (1, 1), "agent and login");
    let Json(again) = register(
        viewer(&pool, caller).await,
        client,
        agent_request(key, true),
    )
    .await
    .unwrap_or_else(|e| panic!("register again: {e:?}"));
    assert_eq!(again.id, made.id, "a find-hit returns the stored agent");
    assert_eq!(registered(&pool, key).await, (1, 1));

    // A login the database refuses (its client_id is taken) is logged, and the
    // agent is registered all the same.
    let key = [0x42; 32];
    let taken: String = key.iter().map(|b| format!("{b:02x}")).collect();
    sqlx::query("UPDATE oauth_clients SET client_id = $1 WHERE id = $2")
        .bind(&taken)
        .bind(client)
        .execute(&pool)
        .await
        .expect("take the client_id");
    let _ok = register(
        viewer(&pool, caller).await,
        client,
        agent_request(key, true),
    )
    .await
    .unwrap_or_else(|e| panic!("register with a taken client_id: {e:?}"));
    assert_eq!(registered(&pool, key).await, (1, 0), "the agent, no login");
}

/// A registration that waits on a concurrent one of the same key answers with
/// the winner's agent: the refused INSERT is undone to its savepoint, so the
/// transaction can still read.
#[sqlx::test(migrations = "../../migrations")]
async fn a_lost_registration_race_answers_the_winners_agent(pool: PgPool) {
    let state = stamped_only_state(&pool).await;
    let (caller, _) = seed_agent_with_group(&pool, "race-registrar").await;
    let key = [0x43; 32];
    let mut winner = pool.begin().await.expect("begin");
    let won: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name) VALUES ($1, 'winner') RETURNING id",
    )
    .bind(key.to_vec())
    .fetch_one(&mut *winner)
    .await
    .expect("the winner's insert");
    let loser = tokio::spawn(create_agent(
        State(state),
        Some(Extension(auth(caller, &["agents:write"]))),
        viewer(&pool, caller).await,
        body(agent_request(key, false)),
    ));
    let mut blocked = false;
    for _ in 0..200 {
        blocked = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
              WHERE datname = current_database() AND wait_event_type = 'Lock')",
        )
        .fetch_one(&pool)
        .await
        .expect("activity");
        if blocked {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(
        blocked,
        "PREMISE: the second registration waits on the first"
    );
    winner.commit().await.expect("commit");
    let Json(answer) = loser
        .await
        .expect("join")
        .unwrap_or_else(|e| panic!("the loser: {e:?}"));
    assert_eq!(answer.id, won);
    assert_eq!(registered(&pool, key).await, (1, 0));
}

#[sqlx::test(migrations = "../../migrations")]
async fn frames_and_contexts_are_created_on_the_callers_stamp(pool: PgPool) {
    let state = stamped_only_state(&pool).await;
    let (caller, _) = seed_agent_with_group(&pool, "frame-maker").await;
    let scope = || RequireScopeWrite(auth(caller, &["claims:write"]));
    let (_, Json(frame)) = create_frame(
        scope(),
        viewer(&pool, caller).await,
        State(state.clone()),
        body(serde_json::json!({"name": "stamped frame", "hypotheses": ["a", "b"]})),
    )
    .await
    .unwrap_or_else(|e| panic!("create a frame: {e:?}"));
    let (_, Json(child)) = refine_frame(
        scope(),
        viewer(&pool, caller).await,
        State(state.clone()),
        Path(frame.id),
        body(serde_json::json!({"name": "stamped child", "hypotheses": ["a1", "a2"]})),
    )
    .await
    .unwrap_or_else(|e| panic!("refine a frame: {e:?}"));
    // Creating a context is a `claims:admin` act (`routes/context.rs`); it is
    // still written on the caller's own stamp.
    let (_, Json(context)) = create_context(
        RequireScopeAdmin(auth(caller, &["claims:admin"])),
        State(state),
        viewer(&pool, caller).await,
        body(serde_json::json!({
            "name": "stamped context", "context_type": "domain",
            "modifier_type": "filter", "parameters": {"keep_indices": [0]},
        })),
    )
    .await
    .unwrap_or_else(|e| panic!("create a context: {e:?}"));

    let stored: (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM frames \
                  WHERE id = $1 OR (id = $2 AND parent_frame_id = $1)), \
                (SELECT count(*) FROM contexts WHERE id = $3), \
                (SELECT count(*) FROM events WHERE event_type = 'frame.created' \
                    AND payload->>'frame_id' = $1::text)",
    )
    .bind(frame.id)
    .bind(child.id)
    .bind(context.id)
    .fetch_one(&pool)
    .await
    .expect("stored");
    assert_eq!(stored, (2, 1, 1), "frames, context, frame.created");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_public_workflows_events_ride_its_own_transaction(pool: PgPool) {
    let state = stamped_only_state(&pool).await;
    let (caller, group) = seed_agent_with_group(&pool, "workflow-maker").await;
    let ctx = || Some(Extension(auth(caller, &["claims:write"])));
    let Json(made) = store_workflow(
        viewer(&pool, caller).await,
        State(state.clone()),
        ctx(),
        body(serde_json::json!({
            "goal": "announce a public workflow", "steps": ["one step"],
            "tenancy": {"visibility": "public", "owner_group_id": group},
        })),
    )
    .await
    .unwrap_or_else(|e| panic!("store a workflow: {e:?}"));
    let id: Uuid = made["workflow_id"]
        .as_str()
        .expect("workflow_id")
        .parse()
        .expect("uuid");
    // The deprecate route retires a flat workflow: a claim with the label.
    let flat: Uuid = sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, labels) \
         VALUES ('a flat workflow', $1, 0.8, $2, true, 'public', $3, ARRAY['workflow']) \
         RETURNING id",
    )
    .bind(vec![0x44_u8; 32])
    .bind(caller)
    .bind(group)
    .fetch_one(&pool)
    .await
    .expect("seed the flat workflow");
    let _ok = deprecate_workflow(
        viewer(&pool, caller).await,
        State(state),
        ctx(),
        Path(flat),
        axum::extract::Query(
            serde_json::from_value(serde_json::json!({"reason": "done"})).expect("query"),
        ),
    )
    .await
    .unwrap_or_else(|e| panic!("deprecate it: {e:?}"));
    let events: Vec<(String, String)> = sqlx::query_as(
        "SELECT event_type, payload->>'workflow_id' FROM events \
          WHERE event_type IN ('workflow.created', 'workflow.deprecated') \
          ORDER BY graph_version",
    )
    .fetch_all(&pool)
    .await
    .expect("events");
    assert_eq!(
        events,
        [
            ("workflow.created".to_string(), id.to_string()),
            ("workflow.deprecated".to_string(), flat.to_string()),
        ]
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_members_private_perspective_joins_its_community(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (caller, group) = seed_agent_with_group(&pool, "community-admin").await;
    let (_, Json(community)) = create_community(
        RequireScopeGroupsWrite(auth(caller, &["groups:write"])),
        viewer(&pool, caller).await,
        State(state.clone()),
        body(serde_json::json!({"name": "private lenses"})),
    )
    .await
    .unwrap_or_else(|e| panic!("create a community: {e:?}"));
    let perspective: Uuid = sqlx::query_scalar(
        "INSERT INTO perspectives (name, owner_agent_id, visibility, owner_group_id) \
         VALUES ('a private lens', $1, 'group', $2) RETURNING id",
    )
    .bind(caller)
    .bind(group)
    .fetch_one(&pool)
    .await
    .expect("perspective");

    add_member(
        RequireScopeGroupsAdmin(auth(caller, &["groups:admin"])),
        viewer(&pool, caller).await,
        State(state),
        Path(community.id),
        body(serde_json::json!({"perspective_id": perspective})),
    )
    .await
    .unwrap_or_else(|e| panic!("add the member: {e:?}"));
    let stored: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM community_members \
                  WHERE community_id = $1 AND perspective_id = $2), \
                (SELECT count(*) FROM edges WHERE source_id = $2 AND target_id = $1 \
                    AND relationship = 'MEMBER_OF')",
    )
    .bind(community.id)
    .bind(perspective)
    .fetch_one(&pool)
    .await
    .expect("stored");
    assert_eq!(stored, (1, 1), "the membership and its edge");
}

/// A public claim's structural edges are written as its writer: one to an
/// evidence row only the writer's group reads is not lost, and the claim ->
/// evidence edge is the writer's group's (migration 120), not the instance's.
#[sqlx::test(migrations = "../../migrations")]
async fn a_public_claims_edges_are_written_as_its_writer(pool: PgPool) {
    let state = app_role_state(&pool).await;
    let (caller, group) = seed_agent_with_group(&pool, "claim-writer").await;
    let private = seed_group_claim(&pool, caller, group, "a private source").await;
    let public = seed_public_claim(&pool, caller, "a public source").await;
    for (source, what) in [(private, "private"), (public, "public")] {
        let evidence: Uuid = sqlx::query_scalar(
            "INSERT INTO evidence (content_hash, evidence_type, claim_id) \
             VALUES (sha256($2::bytea), 'document', $1) RETURNING id",
        )
        .bind(source)
        .bind(what.as_bytes())
        .fetch_one(&pool)
        .await
        .expect("evidence");
        let Json(claim) = create_claim(
            viewer(&pool, caller).await,
            State(state.clone()),
            Some(Extension(auth(caller, &["claims:write"]))),
            body(serde_json::json!({
                "content": format!("a public claim from {what} evidence"),
                "agent_id": caller, "visibility": "public", "evidence_id": evidence,
            })),
        )
        .await
        .unwrap_or_else(|e| panic!("{what}: create the claim: {e:?}"));
        let edges: Vec<(String, Uuid)> = sqlx::query_as(
            "SELECT relationship, owner_group_id FROM edges \
              WHERE (source_id = $1 AND target_id = $2) \
                 OR (source_id = $3 AND target_id = $1) ORDER BY relationship",
        )
        .bind(claim.id)
        .bind(evidence)
        .bind(caller)
        .fetch_all(&pool)
        .await
        .expect("edges");
        let names: Vec<&str> = edges.iter().map(|(r, _)| r.as_str()).collect();
        assert_eq!(names, ["AUTHORED", "DERIVED_FROM"], "{what} evidence");
        assert_eq!(edges[1].1, group, "{what} evidence: the edge's owner");
    }
}
