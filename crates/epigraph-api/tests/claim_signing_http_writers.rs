#![cfg(feature = "db")]
//! The HTTP claim writers beside `POST /api/v1/claims` attest the claim they
//! INSERT with the API's own signing key (backlog 953d5707): the server signs
//! every new claim it records on both transports, and the API had left these
//! rows unsigned:
//!
//! * `POST /api/v1/hypothesis` (`create_hypothesis`);
//! * `POST /api/v1/conventions` (`learn_convention`);
//! * `POST /api/v1/skills/share` (`share_skill`).
//!
//! `POST /api/v1/submit/packet` is pinned in `edge_signing_http_writers.rs`,
//! beside the packet's edges.
//!
//! Each test reads the row back and verifies the stored signature under the
//! API key over the digest the row stores, as `verify_claim` does; the signer
//! is the API's agent, never the claim's author. The other arm runs the same
//! handler with no key: the claim is written unsigned (no fail-closed boot).
//!
//! Handlers are invoked directly, in the shapes `conventions_policies_embed.rs`
//! documents: `share_skill` writes on the raw pool, so its state's raw pool is
//! the harness superuser; the other two run on the application role.

mod viewer_fixture;

use std::sync::Arc;

use axum::extract::State;
use axum::{Extension, Json};
use epigraph_api::edge_signer::{self, ApiEdgeSigner};
use epigraph_api::middleware::bearer::{AuthContext, RequireScopeWrite, ViewerExtractor};
use epigraph_api::middleware::ClientType;
use epigraph_api::routes::conventions::{
    learn_convention, share_skill, LearnConventionRequest, ShareSkillRequest,
};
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
use viewer_fixture::{database_url_for, downgraded_pool, seed_agent_with_group, seed_public_claim};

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

async fn state_on(pool: &PgPool, raw: PgPool) -> AppState {
    let url = database_url_for(pool).await;
    let mut state = AppState::with_db(raw, ApiConfig::default());
    state.scoped = Some(
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool"),
    );
    state.with_embedding_service(Arc::new(MockProvider::new(EmbeddingConfig::openai(1536))))
}

/// Both pools on the application role, as production serves.
async fn app_role_state(pool: &PgPool) -> AppState {
    state_on(pool, downgraded_pool(pool, "epigraph_app").await).await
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

async fn hypothesis(pool: &PgPool, state: AppState, author: Uuid, statement: &str) -> Uuid {
    let Json(out) = create_hypothesis(
        RequireScopeWrite(auth(author, "claims:write")),
        viewer(pool, author).await,
        State(state),
        Json(CreateHypothesisRequest {
            statement: statement.to_string(),
            research_question: Some("does the server sign it".to_string()),
            search_radius: None,
            agent_id: author,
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

#[sqlx::test(migrations = "../../migrations")]
async fn create_hypothesis_attests_its_claim(pool: PgPool) {
    sqlx::query(
        "INSERT INTO frames (name, hypotheses, visibility, owner_group_id) \
         VALUES ('hypothesis_assessment', ARRAY['true','false'], 'public', $1) \
         ON CONFLICT (name) DO NOTHING",
    )
    .bind(Uuid::nil())
    .execute(&pool)
    .await
    .expect("seed the frame");
    let (author, _) = seed_agent_with_group(&pool, "hypothesis-author").await;

    let (state, key) = with_key(&pool, app_role_state(&pool).await).await;
    let signed = hypothesis(&pool, state, author, "a hypothesis the server records").await;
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
    let unsigned = hypothesis(&pool, state, author, "a hypothesis with no key").await;
    assert_signed_by(&pool, unsigned, None, "hypothesis").await;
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

async fn share(pool: &PgPool, state: AppState, sharer: Uuid, workflow: Uuid) -> Uuid {
    let (_, Json(out)) = share_skill(
        RequireScopeWrite(auth(sharer, "claims:write")),
        viewer(pool, sharer).await,
        State(state),
        Json(ShareSkillRequest {
            workflow_id: workflow,
        }),
    )
    .await
    .expect("the workflow is shared");
    out.shared_claim_id
}

#[sqlx::test(migrations = "../../migrations")]
async fn share_skill_attests_the_shared_copy(pool: PgPool) {
    let (author, _) = seed_agent_with_group(&pool, "workflow-author").await;
    let (sharer, _) = seed_agent_with_group(&pool, "sharer").await;
    let first = seed_public_claim(&pool, author, "a workflow the server copies").await;
    let second = seed_public_claim(&pool, author, "a workflow copied with no key").await;

    let (state, key) = with_key(&pool, state_on(&pool, pool.clone()).await).await;
    let signed = share(&pool, state, sharer, first).await;
    assert_signed_by(&pool, signed, Some(&key), "shared copy").await;
    // The source claim is another write's: sharing it signs only the copy.
    let source = row(&pool, first).await;
    assert_eq!((source.signature, source.signer_id), (None, None));

    let state = state_on(&pool, pool.clone()).await;
    let unsigned = share(&pool, state, sharer, second).await;
    assert_signed_by(&pool, unsigned, None, "shared copy").await;
}
