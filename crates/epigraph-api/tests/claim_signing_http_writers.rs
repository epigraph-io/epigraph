#![cfg(feature = "db")]
//! The HTTP claim writers beside `POST /api/v1/claims` attest the claim they
//! INSERT with the API's own signing key (backlog 953d5707): the server signs
//! every new claim it records on both transports, and the API had left these
//! rows unsigned:
//!
//! * `POST /api/v1/hypothesis` (`create_hypothesis`);
//! * `POST /api/v1/conventions` (`learn_convention`).
//!
//! `POST /api/v1/submit/packet` is pinned in `edge_signing_http_writers.rs`,
//! beside the packet's edges.
//!
//! Each test reads the row back and verifies the stored signature under the
//! API key over the digest the row stores, as `verify_claim` does; the signer
//! is the API's agent, never the claim's author. The other arm runs the same
//! handler with no key: the claim is written unsigned (no fail-closed boot).
//!
//! Handlers are invoked directly, on the application role as production
//! serves; the first-call test also runs on pools that bypass row security.

mod viewer_fixture;

use std::sync::Arc;

use axum::extract::State;
use axum::{Extension, Json};
use epigraph_api::edge_signer::{self, ApiEdgeSigner};
use epigraph_api::middleware::bearer::{AuthContext, RequireScopeWrite, ViewerExtractor};
use epigraph_api::middleware::ClientType;
use epigraph_api::routes::conventions::{learn_convention, LearnConventionRequest};
use epigraph_api::routes::hypothesis::{create_hypothesis, CreateHypothesisRequest};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_crypto::{
    AgentSigner, ContentHasher, SignatureScheme, SignatureVerifier, SignedEntity,
};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_embeddings::{EmbeddingConfig, MockProvider};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{database_url_for, downgraded_pool, scoped_pool, seed_agent_with_group};

/// The API key of a test: its public half and the agent it signs for.
struct Key {
    public_key: [u8; 32],
    signer_id: Uuid,
}

/// `state` holding a fresh API key, resolved to its signer agent as
/// `bin/server.rs` does.
async fn with_key(pool: &PgPool, state: AppState) -> (AppState, Key) {
    let signer = AgentSigner::generate();
    let public_key = signer.public_key();
    let signer_id = edge_signer::resolve_signer_agent(pool, &signer)
        .await
        .expect("resolve the API signer agent");
    let state = state.with_edge_signer(Some(Arc::new(ApiEdgeSigner::new(signer, signer_id))));
    (
        state,
        Key {
            public_key,
            signer_id,
        },
    )
}

fn state_on(raw: PgPool, scoped: ScopedPool) -> AppState {
    let mut state = AppState::with_db(raw, ApiConfig::default());
    state.scoped = Some(scoped);
    state.with_embedding_service(Arc::new(MockProvider::new(EmbeddingConfig::openai(1536))))
}

/// Both pools on the application role, as production serves.
async fn app_role_state(pool: &PgPool) -> AppState {
    let url = database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    state_on(downgraded_pool(pool, "epigraph_app").await, scoped)
}

/// Both pools on a role that bypasses row security, so only the statements'
/// own predicates decide.
async fn bypassing_state(pool: &PgPool) -> AppState {
    state_on(pool.clone(), scoped_pool(pool).await)
}

fn auth(agent: Uuid, scope: &str) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(agent),
        client_type: ClientType::Service,
        scopes: vec![scope.to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

async fn viewer(pool: &PgPool, agent: Uuid) -> ViewerExtractor {
    ViewerExtractor(Viewer::resolve(pool, agent).await.expect("viewer"))
}

#[derive(sqlx::FromRow)]
struct Row {
    content: String,
    content_hash: Vec<u8>,
    agent_id: Uuid,
    signature: Option<Vec<u8>>,
    signer_id: Option<Uuid>,
}

/// The claim row, read as the harness superuser.
async fn row(pool: &PgPool, claim: Uuid) -> Row {
    sqlx::query_as(
        "SELECT content, content_hash, agent_id, signature, signer_id FROM claims WHERE id = $1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("the claim row")
}

/// With `key`, the claim carries a v1 claim signature by it over the digest
/// the row stores, recorded under the API's agent and not the author; with
/// none, it carries neither a signature nor a signer.
async fn assert_signed_by(pool: &PgPool, claim: Uuid, key: Option<&Key>, what: &str) {
    let r = row(pool, claim).await;
    let digest = ContentHasher::hash(r.content.as_bytes());
    assert_eq!(r.content_hash, digest, "{what}: the stored digest");
    let Some(key) = key else {
        assert_eq!((r.signature, r.signer_id), (None, None), "{what}: no key");
        return;
    };
    assert_eq!(r.signer_id, Some(key.signer_id), "{what}: the signer");
    assert_ne!(r.agent_id, key.signer_id, "{what}: the signer is no author");
    let signature: [u8; 64] = r
        .signature
        .unwrap_or_else(|| panic!("{what}: unsigned"))
        .try_into()
        .expect("64 bytes");
    let scheme =
        SignatureVerifier::verify_entity(&key.public_key, SignedEntity::Claim, &digest, &signature)
            .expect("a well-formed key and signature");
    assert_eq!(scheme, Some(SignatureScheme::V1), "{what}: the signature");
}

/// `caller` creates a hypothesis whose author is `author`.
async fn hypothesis(
    pool: &PgPool,
    state: AppState,
    caller: Uuid,
    author: Uuid,
    statement: &str,
) -> Uuid {
    let Json(out) = create_hypothesis(
        RequireScopeWrite(auth(caller, "claims:write")),
        viewer(pool, caller).await,
        State(state),
        Json(CreateHypothesisRequest {
            statement: statement.to_string(),
            research_question: Some("does the server sign it".to_string()),
            search_radius: None,
            agent_id: Some(author),
        }),
    )
    .await
    .expect("the hypothesis is created");
    out["hypothesis_id"]
        .as_str()
        .expect("hypothesis_id")
        .parse()
        .expect("uuid")
}

async fn seed_frame(pool: &PgPool) {
    sqlx::query(
        "INSERT INTO frames (name, hypotheses, visibility, owner_group_id) \
         VALUES ('hypothesis_assessment', ARRAY['true','false'], 'public', $1) \
         ON CONFLICT (name) DO NOTHING",
    )
    .bind(Uuid::nil())
    .execute(pool)
    .await
    .expect("seed the frame");
}

#[sqlx::test(migrations = "../../migrations")]
async fn create_hypothesis_attests_its_claim(pool: PgPool) {
    seed_frame(&pool).await;
    let (author, _) = seed_agent_with_group(&pool, "hypothesis-author").await;

    let (state, key) = with_key(&pool, app_role_state(&pool).await).await;
    let signed = hypothesis(
        &pool,
        state,
        author,
        author,
        "a hypothesis the server records",
    )
    .await;
    assert_signed_by(&pool, signed, Some(&key), "hypothesis").await;
    // The insert moved into the repo layer unchanged: the row still carries
    // the lifecycle fields and the cached score every later step reads.
    let (labels, properties): (Vec<String>, serde_json::Value) =
        sqlx::query_as("SELECT labels, properties FROM claims WHERE id = $1")
            .bind(signed)
            .fetch_one(&pool)
            .await
            .expect("lifecycle fields");
    assert_eq!(labels, ["hypothesis"]);
    assert_eq!(properties["hypothesis_status"], "active");
    assert_eq!(properties["research_question"], "does the server sign it");
    assert_eq!(properties["search_radius"], 0.3);
    assert!(properties["voi_score"].is_number(), "{properties}");

    let state = app_role_state(&pool).await;
    let unsigned = hypothesis(&pool, state, author, author, "a hypothesis with no key").await;
    assert_signed_by(&pool, unsigned, None, "hypothesis").await;
}

/// A hypothesis is signed when its author is the caller; with another author
/// it is stored with that author and no signature.
#[sqlx::test(migrations = "../../migrations")]
async fn a_hypothesis_with_another_author_is_not_attested(pool: PgPool) {
    seed_frame(&pool).await;
    let (caller, _) = viewer_fixture::seed_human_operator(&pool, "hypothesis-caller").await;
    let (author, _) = seed_agent_with_group(&pool, "hypothesis-other").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_operator(&mut conn, author, caller)
            .await
            .expect("live link");
    }
    let (state, key) = with_key(&pool, app_role_state(&pool).await).await;
    let own = hypothesis(&pool, state.clone(), caller, caller, "the caller's own").await;
    assert_signed_by(&pool, own, Some(&key), "CALIBRATION: the caller's own").await;
    let other = hypothesis(&pool, state, caller, author, "another author's").await;
    assert_eq!(row(&pool, other).await.agent_id, author);
    assert_signed_by(&pool, other, None, "another author's").await;
}

/// A caller with no personal group yet gets its first hypothesis on the first
/// call, on the application role and on pools that bypass row security: the
/// group the call creates is part of the viewer the writes run as.
#[sqlx::test(migrations = "../../migrations")]
async fn a_callers_first_hypothesis_is_written_on_both_roles(pool: PgPool) {
    seed_frame(&pool).await;
    for (role, state) in [
        ("application role", app_role_state(&pool).await),
        ("bypassing role", bypassing_state(&pool).await),
    ] {
        let caller = Uuid::new_v4();
        sqlx::query("INSERT INTO agents (id, public_key, agent_type) VALUES ($1, $2, 'system')")
            .bind(caller)
            .bind([caller.as_bytes().as_slice(), caller.as_bytes()].concat())
            .execute(&pool)
            .await
            .expect("seed an agent with no group");
        assert!(
            viewer(&pool, caller).await.0.writable_groups().is_empty(),
            "CALIBRATION, {role}: the caller has no group yet"
        );
        let id = hypothesis(&pool, state, caller, caller, &format!("first call, {role}")).await;
        let (score, group): (Option<f64>, Uuid) = sqlx::query_as(
            "SELECT (properties->>'voi_score')::float8, owner_group_id FROM claims WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("the claim row");
        assert!(score.is_some(), "{role}: the score is cached");
        assert!(
            viewer(&pool, caller)
                .await
                .0
                .writable_groups()
                .contains(&group),
            "{role}: the caller's own group owns the claim"
        );
    }
}

/// The frame is found by name whatever its nullable columns hold.
#[sqlx::test(migrations = "../../migrations")]
async fn a_frame_with_a_null_is_refinable_still_takes_a_hypothesis(pool: PgPool) {
    seed_frame(&pool).await;
    sqlx::query("UPDATE frames SET is_refinable = NULL WHERE name = 'hypothesis_assessment'")
        .execute(&pool)
        .await
        .expect("null is_refinable");
    let (author, _) = seed_agent_with_group(&pool, "null-refinable").await;
    let state = app_role_state(&pool).await;
    let id = hypothesis(&pool, state, author, author, "on a null is_refinable").await;
    assert_eq!(row(&pool, id).await.agent_id, author);
}

async fn convention(pool: &PgPool, state: AppState, admin: Uuid, content: &str) -> Uuid {
    let request: LearnConventionRequest = serde_json::from_value(serde_json::json!({
        "content": content,
        "evidence": "three reviews asked for it",
    }))
    .expect("request");
    let (_, Json(out)) = learn_convention(
        viewer(pool, admin).await,
        State(state),
        Some(Extension(auth(admin, "claims:admin"))),
        Json(request),
    )
    .await
    .expect("the convention is learned");
    out.claim_id
}

#[sqlx::test(migrations = "../../migrations")]
async fn learn_convention_attests_its_claim(pool: PgPool) {
    let (admin, _) = seed_agent_with_group(&pool, "convention-admin").await;
    let (state, key) = with_key(&pool, app_role_state(&pool).await).await;
    let signed = convention(&pool, state, admin, "a convention the server records").await;
    assert_signed_by(&pool, signed, Some(&key), "convention").await;

    let state = app_role_state(&pool).await;
    let unsigned = convention(&pool, state, admin, "a convention with no key").await;
    assert_signed_by(&pool, unsigned, None, "convention").await;
}
