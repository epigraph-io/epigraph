#![cfg(feature = "db")]
//! Migration 122 through the claim-writing HTTP handlers, on the APPLICATION
//! ROLE, in the shape a long-lived deployment may carry: `POST /api/v1/submit/packet`,
//! `POST /api/v1/claims`, `POST /api/v1/hypothesis`,
//! `POST /api/v1/workflows/steps/:id/evolve` and `POST /api/v1/policy-challenges`
//! write a claim whose author comes from the request (the body's `agent_id`),
//! is the caller, or is the shared system agent. The
//! claims trigger binds the session PRINCIPAL whenever it differs from the
//! author, so these handlers must write on a transaction stamped with the
//! caller's viewer; on the raw pool the trigger saw no principal and checked
//! only the author the request named.
//!
//! Every arm runs with the orphan permissive `claims_privacy` policy installed
//! (`FOR ALL USING (true)`, no `WITH CHECK`), standing in for the one a
//! long-lived deployment may carry and no migration creates: with it, row
//! security admits any claim INSERT, so what refuses a write here is the
//! trigger and nothing else.
//!
//! Handlers are invoked directly with the caller's `ViewerExtractor`, as
//! `own_claim_authority_http.rs` does; both pools of the `AppState` are the
//! application role.
//!
//! # Verified to fail
//!
//! 1. `submit.rs::persist_packet` and `policies.rs::create_challenge` reverted
//!    to a transaction on `state.db_pool` (the pre-fix handlers), the
//!    database's no-principal rule kept -> the LEGITIMATE controls fail: the
//!    human's own packet and challenge are refused OPL01 (an unstamped write),
//!    so the stamping is load-bearing.
//! 2. The same, with the no-principal rule also removed from migration 122 ->
//!    the unbound caller's challenge is written into A's group under the
//!    system identity; the unbound caller's packet claim passes the trigger as
//!    human A, and the request then fails only because this test schema has
//!    no orphan policy on `reasoning_traces` (the unstamped trace insert is
//!    refused by row security, rolling the claim back).
//! 3. (Round 2) Each of `claims.rs::create_claim`,
//!    `hypothesis.rs::create_hypothesis` and `workflows.rs::evolve_step`
//!    alone put back on a raw `state.db_pool` transaction -> its own test's
//!    LEGITIMATE control fails (human A's own write refused OPL01), so each
//!    handler's stamping is pinned separately.
//! 4. (Round 3 DIS-R3-3) `create_hypothesis`'s frame bind and prior put back
//!    on `state.db_pool` after the commit -> its control fails: 500 "Failed
//!    to bind claim to frame" (row security refuses the unstamped
//!    `claim_frames` INSERT on a schema without an orphan policy there).

mod viewer_fixture;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::{Extension, Json};
use epigraph_api::middleware::bearer::{AuthContext, ViewerExtractor};
use epigraph_api::middleware::ClientType;
use epigraph_api::routes::policies::{create_challenge, CreateChallengeRequest};
use epigraph_api::routes::submit::{submit_packet, EpistemicPacket};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_db::{AgentRepository, ScopedPool, SessionGucMode};
use http_body_util::BodyExt;
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{
    as_role, database_url_for, downgraded_pool, seed_agent_with_group, seed_group_claim,
    seed_human_operator, seed_public_claim, set_claim_embedding,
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

/// That deployment shape: the orphan permissive policy, then arming as the
/// maintenance role would.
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

async fn link_live(pool: &PgPool, agent: Uuid, operator: Uuid) {
    let mut conn = pool.acquire().await.expect("acquire");
    AgentRepository::link_operator(&mut conn, agent, operator)
        .await
        .expect("live link");
}

fn token(agent: Uuid, client_type: ClientType) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(agent),
        client_type,
        scopes: vec!["claims:write".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

fn packet(author: Uuid, content: &str) -> EpistemicPacket {
    let evidence = format!("evidence for {content}");
    let evidence_hash = epigraph_crypto::ContentHasher::to_hex(
        &epigraph_crypto::ContentHasher::hash(evidence.as_bytes()),
    );
    serde_json::from_value(serde_json::json!({
        "claim": { "content": content, "initial_truth": 0.7, "agent_id": author },
        "evidence": [{
            "content_hash": evidence_hash,
            "evidence_type": {
                "type": "observation",
                "observed_at": chrono::Utc::now(),
                "method": "test",
                "location": null
            },
            "raw_content": evidence,
            "signature": null
        }],
        "reasoning_trace": {
            "methodology": "deductive",
            "inputs": [{"type": "evidence", "index": 0}],
            "confidence": 0.7,
            "explanation": "test",
            "signature": null
        },
        "signature": "0".repeat(128)
    }))
    .expect("a well-formed packet")
}

async fn body_text(resp: axum::response::Response) -> (StatusCode, String) {
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

async fn post_packet(
    state: &AppState,
    viewer: Viewer,
    author: Uuid,
    content: &str,
) -> (StatusCode, String) {
    let resp = submit_packet(
        write_scope(),
        ViewerExtractor(viewer),
        State(state.clone()),
        Ok(Json(packet(author, content))),
    )
    .await;
    body_text(resp).await
}

async fn claims_with_content(pool: &PgPool, content: &str) -> Vec<(Uuid, Uuid)> {
    let hash = epigraph_crypto::ContentHasher::hash(content.as_bytes());
    sqlx::query_as("SELECT agent_id, owner_group_id FROM claims WHERE content_hash = $1")
        .bind(hash.as_slice())
        .fetch_all(pool)
        .await
        .expect("read back")
}

/// Delta review SEC-D1 / DIS-D1: a packet is written as its caller, not as the
/// author its body names. An unbound caller and another human's caller naming
/// registered human A are refused (403) and write nothing; A itself, and A
/// naming its own live agent, succeed.
#[sqlx::test(migrations = "../../migrations")]
async fn submit_packet_binds_the_authenticated_caller(pool: PgPool) {
    let (a, a_group) = seed_human_operator(&pool, "human-a").await;
    let (b, _) = seed_human_operator(&pool, "human-b").await;
    let (x, _) = seed_agent_with_group(&pool, "a-agent-x").await;
    let (u, _) = seed_agent_with_group(&pool, "unbound-u").await;
    link_live(&pool, x, a).await;
    install_orphan_policy_and_arm(&pool).await;
    let state = app_role_state(&pool).await;

    for (caller, what) in [(u, "an unbound caller"), (b, "another human")] {
        let content = format!("packet by {what} naming human A {}", Uuid::new_v4());
        let viewer = Viewer::resolve(&pool, caller).await.expect("viewer");
        let (status, body) = post_packet(&state, viewer, a, &content).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{what} naming human A must be refused: {body}"
        );
        assert!(
            body.contains("OPL0"),
            "{what}: the refusal names its code: {body}"
        );
        assert!(
            claims_with_content(&pool, &content).await.is_empty(),
            "{what}: nothing may be written"
        );
    }

    // Controls: the human as itself, and naming its own live agent.
    for (author, what) in [(a, "A as itself"), (x, "A naming its agent X")] {
        let content = format!("packet by {what} {}", Uuid::new_v4());
        let viewer = Viewer::resolve(&pool, a).await.expect("viewer");
        let (status, body) = post_packet(&state, viewer, author, &content).await;
        assert_eq!(status, StatusCode::CREATED, "{what}: {body}");
        assert_eq!(
            claims_with_content(&pool, &content).await,
            vec![(author, a_group)],
            "{what}: one claim, attributed as named, owned by A's group"
        );
    }
}

/// Delta review DIS-D2: a policy challenge is authored by the shared system
/// agent; once that agent is live-linked to human A, an unbound caller must not
/// be able to put its text into A's group under the system identity. A itself
/// can.
#[sqlx::test(migrations = "../../migrations")]
async fn create_challenge_binds_the_authenticated_caller(pool: PgPool) {
    let (a, a_group) = seed_human_operator(&pool, "human-a").await;
    let (u, _) = seed_agent_with_group(&pool, "unbound-u").await;
    let system = {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_ingest_executor::get_or_create_system_agent(&mut conn)
            .await
            .expect("the system agent")
    };
    // Migration 148: registered before arming, as the deploy order does.
    assert!(viewer_fixture::register_system_agent(&pool, system).await);
    link_live(&pool, system, a).await;
    install_orphan_policy_and_arm(&pool).await;
    let state = app_role_state(&pool).await;

    let challenge = |caller: Uuid, client_type: ClientType, host: String| {
        let pool = pool.clone();
        let state = state.clone();
        async move {
            let viewer = Viewer::resolve(&pool, caller).await.expect("viewer");
            let req: CreateChallengeRequest = serde_json::from_value(serde_json::json!({
                "host": host, "port": 443, "protocol": "https"
            }))
            .expect("request");
            let resp = create_challenge(
                ViewerExtractor(viewer),
                State(state),
                Some(Extension(token(caller, client_type))),
                Json(req),
            )
            .await
            .into_response();
            body_text(resp).await
        }
    };
    let rows = |host: String| {
        let pool = pool.clone();
        async move {
            let content = format!("Network access challenge: {host}:443 (https)");
            claims_with_content(&pool, &content).await
        }
    };

    let host = format!("unbound-{}.example", Uuid::new_v4());
    let (status, body) = challenge(u, ClientType::Service, host.clone()).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "an unbound caller must not write through the system identity: {body}"
    );
    assert!(rows(host).await.is_empty(), "nothing may be written");

    let host = format!("human-{}.example", Uuid::new_v4());
    let (status, body) = challenge(a, ClientType::Human, host.clone()).await;
    assert_eq!(status, StatusCode::OK, "the linked human: {body}");
    assert_eq!(
        rows(host).await,
        vec![(system, a_group)],
        "the challenge is the system agent's, in A's group"
    );
}

/// Delta review round 2 DIS-R2-4: `POST /api/v1/claims` names its author in
/// the body. An unbound caller and another human's caller naming human A are
/// refused (403) and write nothing; A as itself writes, into its own group.
/// The positive control is what pins the stamping: on the raw pool the
/// database's no-principal rule refuses A's own claim (OPL01) once armed.
#[sqlx::test(migrations = "../../migrations")]
async fn create_claim_binds_the_authenticated_caller(pool: PgPool) {
    let (a, a_group) = seed_human_operator(&pool, "human-a").await;
    let (b, _) = seed_human_operator(&pool, "human-b").await;
    let (u, _) = seed_agent_with_group(&pool, "unbound-u").await;
    install_orphan_policy_and_arm(&pool).await;
    let state = app_role_state(&pool).await;

    let post = |caller: Uuid, client_type: ClientType, author: Uuid, content: String| {
        let pool = pool.clone();
        let state = state.clone();
        async move {
            let viewer = Viewer::resolve(&pool, caller).await.expect("viewer");
            let req: epigraph_api::routes::claims::CreateClaimRequest =
                serde_json::from_value(serde_json::json!({
                    "content": content, "agent_id": author, "initial_truth": 0.6
                }))
                .expect("request");
            let resp = epigraph_api::routes::claims::create_claim(
                ViewerExtractor(viewer),
                State(state),
                Some(Extension(token(caller, client_type))),
                Json(req),
            )
            .await
            .into_response();
            body_text(resp).await
        }
    };

    for (caller, client_type, what) in [
        (u, ClientType::Service, "an unbound caller"),
        (b, ClientType::Human, "another human"),
    ] {
        let content = format!("claim by {what} naming human A {}", Uuid::new_v4());
        let (status, body) = post(caller, client_type, a, content.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {body}");
        assert!(body.contains("OPL0"), "{what}: {body}");
        assert!(
            claims_with_content(&pool, &content).await.is_empty(),
            "{what}: nothing may be written"
        );
    }
    let content = format!("claim by A as itself {}", Uuid::new_v4());
    let (status, body) = post(a, ClientType::Human, a, content.clone()).await;
    assert!(status.is_success(), "A as itself: {status} {body}");
    assert_eq!(
        claims_with_content(&pool, &content).await,
        vec![(a, a_group)],
        "A's claim, in A's group"
    );
}

/// Delta review round 2 DIS-R2-4: `POST /api/v1/hypothesis` names its author
/// in the body too. An unbound caller (naming human A, or itself) is refused
/// and writes nothing; A as itself writes.
#[sqlx::test(migrations = "../../migrations")]
async fn create_hypothesis_binds_the_authenticated_caller(pool: PgPool) {
    use epigraph_embeddings::{EmbeddingConfig, EmbeddingService, MockProvider};
    let (a, a_group) = seed_human_operator(&pool, "human-a").await;
    let (u, _) = seed_agent_with_group(&pool, "unbound-u").await;
    // The handler binds the new claim to this frame, which no migration seeds.
    sqlx::query(
        "INSERT INTO frames (name, hypotheses, visibility, owner_group_id) \
         VALUES ('hypothesis_assessment', ARRAY['true','false'], 'public', \
                 '00000000-0000-0000-0000-000000000000'::uuid) \
         ON CONFLICT (name) DO NOTHING",
    )
    .execute(&pool)
    .await
    .expect("seed the hypothesis_assessment frame");
    install_orphan_policy_and_arm(&pool).await;
    let embedder: std::sync::Arc<dyn EmbeddingService> =
        std::sync::Arc::new(MockProvider::new(EmbeddingConfig::openai(1536)));
    let state = app_role_state(&pool).await.with_embedding_service(embedder);

    let post = |caller: Uuid, author: Uuid, statement: String| {
        let pool = pool.clone();
        let state = state.clone();
        async move {
            let viewer = Viewer::resolve(&pool, caller).await.expect("viewer");
            let req: epigraph_api::routes::hypothesis::CreateHypothesisRequest =
                serde_json::from_value(serde_json::json!({
                    "statement": statement, "agent_id": author
                }))
                .expect("request");
            let resp = epigraph_api::routes::hypothesis::create_hypothesis(
                write_scope(),
                ViewerExtractor(viewer),
                State(state),
                Json(req),
            )
            .await
            .into_response();
            body_text(resp).await
        }
    };

    for (author, what) in [(a, "U naming human A"), (u, "U as itself")] {
        let statement = format!("hypothesis: {what} {}", Uuid::new_v4());
        let (status, body) = post(u, author, statement.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {body}");
        assert!(
            claims_with_content(&pool, &statement).await.is_empty(),
            "{what}: nothing may be written"
        );
    }
    // The control asserts the response status AND the frame bind and prior:
    // this schema has no orphan policy on `claim_frames` / `mass_functions`,
    // so they land only on the claim's stamped transaction (round 3 DIS-R3-3;
    // on the unstamped pool the route answered 500 after the claim committed).
    let statement = format!("hypothesis: A as itself {}", Uuid::new_v4());
    let (status, body) = post(a, a, statement.clone()).await;
    assert_eq!(status, StatusCode::OK, "A as itself: {body}");
    assert_eq!(
        claims_with_content(&pool, &statement).await,
        vec![(a, a_group)],
        "A's hypothesis claim, in A's group: {status} {body}"
    );
    let (framed, priors): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM claim_frames cf JOIN frames f ON f.id = cf.frame_id \
                  WHERE cf.claim_id = c.id AND f.name = 'hypothesis_assessment'), \
                (SELECT count(*) FROM mass_functions m \
                  WHERE m.claim_id = c.id AND m.combination_method = 'prior') \
           FROM claims c WHERE c.content = $1",
    )
    .bind(&statement)
    .fetch_one(&pool)
    .await
    .expect("frame bind and prior");
    assert_eq!(
        (framed, priors),
        (1, 1),
        "the hypothesis is bound to its frame with its prior"
    );
}

/// Delta review round 4 COR-R4-3: `create_hypothesis` caches its VOI score in
/// the claim's `properties` on the claim's own stamped transaction. On a schema
/// WITHOUT the orphan permissive `claims_privacy` policy (the repository's own
/// clean schema, and production after its removal), the unstamped
/// `.execute(&state.db_pool).ok()` UPDATE was refused by row security and the
/// error discarded: the route answered 200 with a score it never stored.
///
/// Verified to fail: the unstamped `.ok()` UPDATE restored (after the commit,
/// on `state.db_pool`) -> `properties.voi_score` is absent.
#[sqlx::test(migrations = "../../migrations")]
async fn create_hypothesis_persists_voi_without_the_orphan_policy(pool: PgPool) {
    use epigraph_embeddings::{EmbeddingConfig, EmbeddingService, MockProvider};
    let (a, _) = seed_human_operator(&pool, "human-a").await;
    sqlx::query(
        "INSERT INTO frames (name, hypotheses, visibility, owner_group_id) \
         VALUES ('hypothesis_assessment', ARRAY['true','false'], 'public', \
                 '00000000-0000-0000-0000-000000000000'::uuid) \
         ON CONFLICT (name) DO NOTHING",
    )
    .execute(&pool)
    .await
    .expect("seed the hypothesis_assessment frame");
    let orphans: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_policy WHERE polrelid = 'public.claims'::regclass \
            AND polname = 'claims_privacy'",
    )
    .fetch_one(&pool)
    .await
    .expect("policies");
    assert_eq!(
        orphans, 0,
        "CALIBRATION: the clean schema has no orphan policy"
    );
    let embedder: std::sync::Arc<dyn EmbeddingService> =
        std::sync::Arc::new(MockProvider::new(EmbeddingConfig::openai(1536)));
    let state = app_role_state(&pool).await.with_embedding_service(embedder);

    let statement = format!("hypothesis: voi cache {}", Uuid::new_v4());
    let viewer = Viewer::resolve(&pool, a).await.expect("viewer");
    let req: epigraph_api::routes::hypothesis::CreateHypothesisRequest =
        serde_json::from_value(serde_json::json!({ "statement": statement, "agent_id": a }))
            .expect("request");
    let resp = epigraph_api::routes::hypothesis::create_hypothesis(
        write_scope(),
        ViewerExtractor(viewer),
        State(state),
        Json(req),
    )
    .await
    .into_response();
    let (status, body) = body_text(resp).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let body: serde_json::Value = serde_json::from_str(&body).expect("json body");
    let answered = body["voi"]["score"]
        .as_f64()
        .expect("voi.score in the body");
    let stored: Option<f64> = sqlx::query_scalar(
        "SELECT (properties->>'voi_score')::float8 FROM claims WHERE content = $1",
    )
    .bind(&statement)
    .fetch_one(&pool)
    .await
    .expect("the claim");
    assert_eq!(
        stored,
        Some(answered),
        "properties.voi_score is stored and equals the answered score"
    );
}

/// The VOI score is stored on a PUBLIC hypothesis, so it is computed from
/// public neighbours only: the caller's own group claims, which the caller may
/// read and the hypothesis's other readers may not, do not move it (backlog
/// 2e64b8a2). On the application role, with a public neighbour beside the
/// private one as the calibration that the read is not simply empty.
///
/// The orphan policy is installed so that row security does not hide the
/// private claim by itself, and the grounding edges are public: the read's own
/// predicate decides.
///
/// Verified to fail: the read filtered by the caller's viewer alone counts 2.
#[sqlx::test(migrations = "../../migrations")]
async fn a_public_hypothesis_voi_does_not_count_the_callers_private_neighbours(pool: PgPool) {
    use epigraph_embeddings::{EmbeddingConfig, EmbeddingService, MockProvider};
    let (a, a_group) = seed_human_operator(&pool, "human-a").await;
    install_orphan_policy_and_arm(&pool).await;
    sqlx::query(
        "INSERT INTO frames (name, hypotheses, visibility, owner_group_id) \
         VALUES ('hypothesis_assessment', ARRAY['true','false'], 'public', \
                 '00000000-0000-0000-0000-000000000000'::uuid) \
         ON CONFLICT (name) DO NOTHING",
    )
    .execute(&pool)
    .await
    .expect("seed the hypothesis_assessment frame");

    let provider = MockProvider::new(EmbeddingConfig::openai(1536));
    let statement = format!("hypothesis: voi audience {}", Uuid::new_v4());
    let vector =
        epigraph_db::pgvector_literal(&provider.generate(&statement).await.expect("mock embed"));
    let public = seed_public_claim(&pool, a, &format!("{statement} public neighbour")).await;
    let private =
        seed_group_claim(&pool, a, a_group, &format!("{statement} private neighbour")).await;
    for claim in [public, private] {
        set_claim_embedding(&pool, claim, &vector).await;
        let edge: Uuid = sqlx::query_scalar(
            "WITH p AS (INSERT INTO papers (id, doi, title) \
                        VALUES (gen_random_uuid(), '10.voi/' || gen_random_uuid()::text, 'voi') \
                        RETURNING id) \
             INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             SELECT p.id, 'paper', $1, 'claim', 'asserts' FROM p RETURNING id",
        )
        .bind(claim)
        .fetch_one(&pool)
        .await
        .expect("ground the neighbour");
        sqlx::query(
            "UPDATE edges SET visibility = 'public', \
                    owner_group_id = '00000000-0000-0000-0000-000000000000' WHERE id = $1",
        )
        .bind(edge)
        .execute(&pool)
        .await
        .expect("force the grounding edge public");
    }

    let embedder: std::sync::Arc<dyn EmbeddingService> = std::sync::Arc::new(provider);
    let state = app_role_state(&pool).await.with_embedding_service(embedder);
    let viewer = Viewer::resolve(&pool, a).await.expect("viewer");
    let req: epigraph_api::routes::hypothesis::CreateHypothesisRequest = serde_json::from_value(
        serde_json::json!({ "statement": statement, "agent_id": a, "search_radius": 0.99 }),
    )
    .expect("request");
    let resp = epigraph_api::routes::hypothesis::create_hypothesis(
        write_scope(),
        ViewerExtractor(viewer),
        State(state),
        Json(req),
    )
    .await
    .into_response();
    let (status, body) = body_text(resp).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let body: serde_json::Value = serde_json::from_str(&body).expect("json body");
    assert_eq!(
        (
            body["neighborhood_size"].as_u64(),
            body["voi"]["neighbor_count"].as_u64()
        ),
        (Some(1), Some(1)),
        "only the public neighbour counts: {body}"
    );
}

/// Delta review round 2 SEC-R2-3 / DIS-R2-3 / DIS-R2-4:
/// `POST /api/v1/workflows/steps/:id/evolve` authors the step as the
/// authenticated PRINCIPAL. The token is in the shape `/oauth/token` mints:
/// `client_id` (the `sub`) is an OAuth client row id, never an agent, and a
/// human client carries no `owner_id`. Once armed, A's evolve lands, authored
/// by A in A's group; an unbound caller's does not.
#[sqlx::test(migrations = "../../migrations")]
async fn evolve_step_binds_the_authenticated_caller(pool: PgPool) {
    let (a, a_group) = seed_human_operator(&pool, "human-a").await;
    let (u, _) = seed_agent_with_group(&pool, "unbound-u").await;
    let parent: Uuid = sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, visibility, \
                             owner_group_id, labels) \
         VALUES ($1, sha256($1::bytea), 0.5, $2, 'public', $3, ARRAY['workflow_step']) \
         RETURNING id",
    )
    .bind(format!("parent step {}", Uuid::new_v4()))
    .bind(a)
    .bind(a_group)
    .fetch_one(&pool)
    .await
    .expect("A's step");
    install_orphan_policy_and_arm(&pool).await;
    let state = app_role_state(&pool).await;

    let evolve = |caller: Uuid, client_type: ClientType, content: String| {
        let pool = pool.clone();
        let state = state.clone();
        async move {
            let viewer = Viewer::resolve(&pool, caller).await.expect("viewer");
            let auth = AuthContext {
                client_id: Uuid::new_v4(),
                agent_id: Some(caller),
                owner_id: None,
                client_type,
                scopes: vec!["claims:write".to_string()],
                jti: Uuid::new_v4(),
                family_id: None,
                elevation_claim: None,
                elevation: None,
                admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
                delegated_by: None,
            };
            let req: epigraph_api::routes::workflows::EvolveStepRequest =
                serde_json::from_value(serde_json::json!({
                    "parent_id": parent, "content": content, "edge_type": "revises"
                }))
                .expect("request");
            let resp = epigraph_api::routes::workflows::evolve_step(
                ViewerExtractor(viewer),
                State(state),
                Some(Extension(auth)),
                axum::extract::Path(parent),
                Json(req),
            )
            .await
            .into_response();
            body_text(resp).await
        }
    };

    let content = format!("evolved by an unbound caller {}", Uuid::new_v4());
    let (status, body) = evolve(u, ClientType::Service, content.clone()).await;
    assert!(!status.is_success(), "an unbound caller: {status} {body}");
    assert!(claims_with_content(&pool, &content).await.is_empty());

    let content = format!("evolved by A {}", Uuid::new_v4());
    let (status, body) = evolve(a, ClientType::Human, content.clone()).await;
    assert_eq!(status, StatusCode::OK, "A evolves its own step: {body}");
    assert_eq!(
        claims_with_content(&pool, &content).await,
        vec![(a, a_group)],
        "the step is A's, in A's group"
    );
}

/// Final branch review, item 3 (`POST /api/v1/claims`, `create_claim_core`):
/// an `if_not_exists` dedup hit must not write edges or a "create" provenance
/// row onto the claim it found. (Written against `POST /api/v1/claims/batch`,
/// which ran each item through the same `create_claim_core`; that route is
/// gone, backlog b8f4cb10, so the two slots are two single-route calls.)
///
/// `create_or_get` matches on `(content_hash, agent_id)` with `agent_id` taken
/// from the request BODY, so human A can name human B's public claim by
/// sending its text with `agent_id: B`. The match returns B's row with
/// `was_created = false` and no claims INSERT happens, so migration 122's
/// trigger never fires. Before the fix the post-commit edge writes still ran,
/// on the raw unstamped pool, and hung a duplicate `AUTHORED`, a `HAS_TRACE`
/// and a `DERIVED_FROM` off B's claim — world-owned, so neither A nor B could
/// retract them.
///
/// Slot 1 is the positive control that keeps the slot-0 assertions from being
/// vacuous: A's own NEW claim with the same `evidence_id` and `trace_id` gets
/// its `DERIVED_FROM` and `HAS_TRACE` edges and a "create" provenance row in
/// this same setup (application role, armed binding). A's token carries A's
/// real `oauth_clients` id as both `client_id` and `owner_id`, because
/// `provenance_log` keys both on `oauth_clients` and a random id would make
/// every provenance write fail silently.
#[sqlx::test(migrations = "../../migrations")]
async fn a_dedup_hit_on_another_humans_claim_writes_no_edges_or_provenance(pool: PgPool) {
    let (a, _) = seed_human_operator(&pool, "human-a").await;
    let (b, _) = seed_human_operator(&pool, "human-b").await;
    // A's evidence and trace, hung off a public claim of A's, seeded before
    // arming so the fixture writes are not what this test measures.
    let a_parent = viewer_fixture::seed_public_claim(
        &pool,
        a,
        &format!("A's evidence parent {}", Uuid::new_v4()),
    )
    .await;
    let a_evidence = viewer_fixture::seed_evidence(&pool, a_parent, "document").await;
    let a_trace = viewer_fixture::seed_reasoning_trace(&pool, a_parent, "deductive").await;
    install_orphan_policy_and_arm(&pool).await;
    let state = app_role_state(&pool).await;

    // B's public claim, written by B as itself through the single route.
    let b_content = format!("B's public claim {}", Uuid::new_v4());
    let b_req: epigraph_api::routes::claims::CreateClaimRequest =
        serde_json::from_value(serde_json::json!({
            "content": b_content, "agent_id": b, "initial_truth": 0.6,
            // Explicit since the visibility controls: a write that names no
            // visibility now lands in B's team, else private
            // (docs/tenancy/claim-visibility-controls.md).
            "visibility": "public"
        }))
        .expect("request");
    let resp = epigraph_api::routes::claims::create_claim(
        ViewerExtractor(Viewer::resolve(&pool, b).await.expect("viewer")),
        State(state.clone()),
        Some(Extension(token(b, ClientType::Human))),
        Json(b_req),
    )
    .await
    .into_response();
    let (status, body) = body_text(resp).await;
    assert!(status.is_success(), "B as itself: {status} {body}");
    let b_claim: Uuid = serde_json::from_str::<serde_json::Value>(&body).expect("json")["id"]
        .as_str()
        .expect("B's claim id")
        .parse()
        .unwrap();

    let edges_on = |claim: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, (Uuid, String)>(
                "SELECT id, relationship FROM edges \
                 WHERE source_id = $1 OR target_id = $1 ORDER BY id",
            )
            .bind(claim)
            .fetch_all(&pool)
            .await
            .expect("edges")
        }
    };
    let provenance_on = |claim: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM provenance_log WHERE record_id = $1 AND action = 'create'",
            )
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("provenance")
        }
    };
    let edges_before = edges_on(b_claim).await;
    let provenance_before = provenance_on(b_claim).await;

    let a_client: Uuid = sqlx::query_scalar("SELECT id FROM oauth_clients WHERE agent_id = $1")
        .bind(a)
        .fetch_one(&pool)
        .await
        .expect("A's oauth client");
    let mut a_token = token(a, ClientType::Human);
    a_token.client_id = a_client;
    a_token.owner_id = Some(a_client);

    let a_own = format!("A's own claim with evidence {}", Uuid::new_v4());
    let post_as_a = |item: serde_json::Value| {
        let pool = pool.clone();
        let state = state.clone();
        let a_token = a_token.clone();
        async move {
            let req: epigraph_api::routes::claims::CreateClaimRequest =
                serde_json::from_value(item).expect("request");
            let resp = epigraph_api::routes::claims::create_claim(
                ViewerExtractor(Viewer::resolve(&pool, a).await.expect("viewer")),
                State(state),
                Some(Extension(a_token)),
                Json(req),
            )
            .await
            .into_response();
            let (status, body) = body_text(resp).await;
            assert!(status.is_success(), "{status} {body}");
            let v: serde_json::Value = serde_json::from_str(&body).expect("json body");
            (v, body)
        }
    };
    let (hit, hit_body) = post_as_a(serde_json::json!({
        "content": b_content, "agent_id": b, "if_not_exists": true,
        "evidence_id": a_evidence, "trace_id": a_trace
    }))
    .await;

    // Slot 0 really was a dedup hit on B's row; otherwise "no new edges"
    // below would pass for a call that simply failed.
    assert_eq!(hit["id"], b_claim.to_string(), "{hit_body}");
    assert!(
        hit.get("was_created").is_none(),
        "a dedup hit answers was_created false (omitted): {hit_body}"
    );

    assert_eq!(
        edges_on(b_claim).await,
        edges_before,
        "a dedup hit must not write any edge onto the claim it found"
    );
    assert_eq!(
        provenance_on(b_claim).await,
        provenance_before,
        "a dedup hit must not record a 'create' for a claim it did not create"
    );

    // Positive control: the same writes land for a row this call created.
    let (own, own_body) = post_as_a(serde_json::json!({
        "content": a_own, "agent_id": a, "if_not_exists": true,
        "evidence_id": a_evidence, "trace_id": a_trace
    }))
    .await;
    let a_claim: Uuid = own["id"].as_str().expect("slot 1 created").parse().unwrap();
    assert_eq!(own["was_created"], true, "{own_body}");
    let rels: Vec<String> = edges_on(a_claim)
        .await
        .into_iter()
        .map(|(_, r)| r)
        .collect();
    for want in ["AUTHORED", "HAS_TRACE", "DERIVED_FROM"] {
        assert!(
            rels.iter().any(|r| r == want),
            "control: A's new claim gets its {want} edge: {rels:?}"
        );
    }
    assert_eq!(
        provenance_on(a_claim).await,
        1,
        "control: A's new claim gets one 'create' provenance row"
    );
}

/// Backlog 4952d77a on the APPLICATION ROLE, with no orphan policy (row
/// security alone decides), as ownership spec P4 restates it: an
/// `if_not_exists` resubmit by the matched claim's author re-asserts the
/// claim, so it adds one `CORROBORATED` edge (`was_created: false`) and no
/// second `AUTHORED` edge. It does so even when the matched claim is PRIVATE
/// while the resubmit asks for PUBLIC (the group arm: such a row is
/// invisible to the unstamped pool, so the edge lands only because the dedup
/// arm writes on the caller's stamp), and on a PUBLIC claim resubmitted
/// public (the public arm).
///
/// Verified to fail: with the pre-P4 handler (the resubmit wrote `AUTHORED`)
/// the AUTHORED count after each resubmit is 2 and no CORROBORATED edge
/// exists; with the pre-4952d77a handler (edges only on create) and with the
/// dedup arm left on the unstamped pool (`group_visible` not forced for it),
/// no CORROBORATED edge is written on the private claim.
#[sqlx::test(migrations = "../../migrations")]
async fn an_authors_resubmit_adds_corroborated_not_authored_on_the_app_role(pool: PgPool) {
    let (a, _) = seed_human_operator(&pool, "human-a").await;
    let state = app_role_state(&pool).await;
    let post = |content: String, visibility: &'static str| {
        let pool = pool.clone();
        let state = state.clone();
        async move {
            let req: epigraph_api::routes::claims::CreateClaimRequest =
                serde_json::from_value(serde_json::json!({
                    "content": content, "agent_id": a, "if_not_exists": true,
                    "visibility": visibility,
                }))
                .expect("request");
            let resp = epigraph_api::routes::claims::create_claim(
                ViewerExtractor(Viewer::resolve(&pool, a).await.expect("viewer")),
                State(state),
                Some(Extension(token(a, ClientType::Human))),
                Json(req),
            )
            .await
            .into_response();
            let (status, body) = body_text(resp).await;
            assert!(status.is_success(), "{visibility}: {status} {body}");
            let v: serde_json::Value = serde_json::from_str(&body).expect("json");
            let id: Uuid = v["id"].as_str().expect("id").parse().expect("uuid");
            (id, v.get("was_created").is_some())
        }
    };
    // `(relationship, properties.was_created, properties.tool)` of every
    // verb-edge A -> claim.
    let verb_edges = |claim: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, (String, Option<String>, Option<String>)>(
                "SELECT relationship, properties->>'was_created', properties->>'tool' \
                   FROM edges WHERE source_id = $1 AND target_id = $2 \
                    AND relationship IN ('AUTHORED', 'CORROBORATED') \
                  ORDER BY relationship",
            )
            .bind(a)
            .bind(claim)
            .fetch_all(&pool)
            .await
            .expect("verb edges")
        }
    };

    for (arm, first, second) in [
        ("group", "private", "public"),
        ("public", "public", "public"),
    ] {
        let content = format!("P4 {arm} arm: A resubmits its own claim {}", Uuid::new_v4());
        let (claim, created) = post(content.clone(), first).await;
        assert!(created, "{arm}: CALIBRATION: the first write creates");
        let edges = verb_edges(claim).await;
        assert_eq!(
            edges.iter().map(|e| e.0.as_str()).collect::<Vec<_>>(),
            vec!["AUTHORED"],
            "{arm}: CALIBRATION: the create's AUTHORED edge: {edges:?}"
        );
        let (again, created) = post(content, second).await;
        assert_eq!(again, claim, "{arm}: the resubmit matched A's claim");
        assert!(!created, "{arm}: a dedup hit");
        let edges = verb_edges(claim).await;
        assert_eq!(
            edges.iter().filter(|e| e.0 == "AUTHORED").count(),
            1,
            "{arm}: a resubmit is not authorship and adds no AUTHORED edge: {edges:?}"
        );
        let corroborated: Vec<_> = edges.iter().filter(|e| e.0 == "CORROBORATED").collect();
        assert_eq!(
            corroborated.len(),
            1,
            "{arm}: A's resubmit adds exactly one CORROBORATED edge, on A's stamp: {edges:?}"
        );
        assert_eq!(
            (corroborated[0].1.as_deref(), corroborated[0].2.as_deref()),
            (Some("false"), Some("POST /api/v1/claims")),
            "{arm}: the edge records the dedup hit and its route: {edges:?}"
        );
    }
}

/// Backlog 5fb527c4: migration 391's `AUTHORED` source guard admits the
/// REST act paths' own edges on the APPLICATION ROLE.
///
/// * `POST /api/v1/claims` for a PUBLIC claim writes its `AUTHORED` edge after
///   the commit on the unstamped pool, where the session carries no principal:
///   the guard admits it because its source is the claim's own recorded
///   author. That write is best-effort (`let _`), so a refusal would only
///   show as a missing edge, which is what this counts.
/// * `POST /api/v1/submit/packet` naming another author (here the caller's
///   own live agent, then a sibling agent of the caller's human) writes the
///   edge from the packet's author on the caller's stamp, inside the
///   submit's transaction.
///
/// Verified to fail with the guard's principal, operator and claim-author
/// arms removed together: the public claim gets no `AUTHORED` edge (with no
/// principal on that session, only the claim-author arm can admit it). The
/// sibling packet fails (500, AUT02 in the log) when the claim-author arm
/// cannot admit its edge: neither the principal nor the operator arm admits
/// a sibling.
#[sqlx::test(migrations = "../../migrations")]
async fn the_rest_act_paths_authored_edges_land_on_the_app_role(pool: PgPool) {
    let (a, _) = seed_human_operator(&pool, "human-a").await;
    let (x, _) = seed_agent_with_group(&pool, "a-agent-x").await;
    link_live(&pool, x, a).await;
    let state = app_role_state(&pool).await;
    let authored = |source: Uuid, claim: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM edges WHERE source_id = $1 AND target_id = $2 \
                    AND relationship = 'AUTHORED' AND source_type = 'agent'",
            )
            .bind(source)
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("count")
        }
    };

    let content = format!("5fb527c4: A's public claim {}", Uuid::new_v4());
    let req: epigraph_api::routes::claims::CreateClaimRequest =
        serde_json::from_value(serde_json::json!({
            "content": content, "agent_id": a, "initial_truth": 0.6,
            "visibility": "public",
        }))
        .expect("request");
    let resp = epigraph_api::routes::claims::create_claim(
        ViewerExtractor(Viewer::resolve(&pool, a).await.expect("viewer")),
        State(state.clone()),
        Some(Extension(token(a, ClientType::Human))),
        Json(req),
    )
    .await
    .into_response();
    let (status, body) = body_text(resp).await;
    assert!(status.is_success(), "public create: {status} {body}");
    let v: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(v["visibility"], "public", "PREMISE: a public claim: {body}");
    let claim: Uuid = v["id"].as_str().expect("id").parse().expect("uuid");
    assert_eq!(
        authored(a, claim).await,
        1,
        "the public claim's AUTHORED edge, written with no principal"
    );

    let content = format!("5fb527c4: A's packet naming X {}", Uuid::new_v4());
    let viewer = Viewer::resolve(&pool, a).await.expect("viewer");
    let (status, body) = post_packet(&state, viewer, x, &content).await;
    assert_eq!(status, StatusCode::CREATED, "packet: {body}");
    let written = claims_with_content(&pool, &content).await;
    assert_eq!(written.len(), 1, "one packet claim: {written:?}");
    let packet_claim: Uuid = sqlx::query_scalar("SELECT id FROM claims WHERE content = $1")
        .bind(&content)
        .fetch_one(&pool)
        .await
        .expect("packet claim");
    assert_eq!(
        authored(x, packet_claim).await,
        1,
        "the packet's AUTHORED edge, from its author on the caller's stamp"
    );

    // A SIBLING: X's caller stamp naming Y, another live agent of the same
    // human. Neither the principal arm (Y is not X) nor the operator arm (Y's
    // human is A, not X) admits Y's edge on X's stamp; only the claim-author
    // arm does, and only because the packet writes it in the transaction that
    // creates the claim.
    let (y, _) = seed_agent_with_group(&pool, "a-agent-y").await;
    link_live(&pool, y, a).await;
    let content = format!(
        "5fb527c4: X's packet naming its sibling Y {}",
        Uuid::new_v4()
    );
    let viewer = Viewer::resolve(&pool, x).await.expect("viewer");
    let (status, body) = post_packet(&state, viewer, y, &content).await;
    assert_eq!(status, StatusCode::CREATED, "sibling packet: {body}");
    let sibling_claim: Uuid = sqlx::query_scalar("SELECT id FROM claims WHERE content = $1")
        .bind(&content)
        .fetch_one(&pool)
        .await
        .expect("sibling packet claim");
    let named: Uuid = sqlx::query_scalar("SELECT agent_id FROM claims WHERE id = $1")
        .bind(sibling_claim)
        .fetch_one(&pool)
        .await
        .expect("author");
    assert_eq!(
        named, y,
        "PREMISE: the claim records the sibling as its author"
    );
    assert_eq!(
        authored(y, sibling_claim).await,
        1,
        "the sibling packet's AUTHORED edge, from its author on the caller's stamp"
    );
}

/// The `claims:write` scope the write handlers now take as their first
/// extractor (backlog f00d75ab). A direct handler call stands in for the
/// bearer middleware, so it supplies the scope the route checks.
fn write_scope() -> epigraph_api::middleware::bearer::RequireScopeWrite {
    let principal = uuid::Uuid::new_v4();
    epigraph_api::middleware::bearer::RequireScopeWrite(
        epigraph_api::middleware::bearer::AuthContext {
            client_id: principal,
            agent_id: Some(principal),
            owner_id: Some(principal),
            client_type: epigraph_api::middleware::ClientType::Service,
            scopes: vec!["claims:write".to_string()],
            jti: uuid::Uuid::new_v4(),
            family_id: None,
            elevation_claim: None,
            elevation: None,
            admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
            delegated_by: None,
        },
    )
}
