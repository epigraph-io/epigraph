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
//! a caller that can read both of its claims.
//!
//! Both pools of the `AppState` are `epigraph_app` (no BYPASSRLS, FORCEd
//! tenancy policies), so a statement on an unstamped connection is refused
//! here as it is in production.
#![cfg(feature = "db")]

mod viewer_fixture;

use axum::extract::{Extension, Path, State};
use axum::Json;
use epigraph_api::errors::ApiError;
use epigraph_api::middleware::bearer::{AuthContext, RequireScopeGroupsWrite, ViewerExtractor};
use epigraph_api::middleware::ClientType;
use epigraph_api::routes::agents::update_agent;
use epigraph_api::routes::community::create_community;
use epigraph_api::routes::cross_source::decide_candidate;
use epigraph_api::routes::crud::{assign_claim_to_frame, update_evidence, upsert_cluster};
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

#[sqlx::test(migrations = "../../migrations")]
async fn a_candidate_is_rejected_only_by_a_reader_of_both_claims(pool: PgPool) {
    let state = app_role_state(&pool).await;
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
