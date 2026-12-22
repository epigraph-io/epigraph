#![cfg(feature = "db")]
//! The claim-inserting routes of `routes/conventions.rs` embed what they
//! insert (CLAUDE.md, "Embedding policy": every current, non-telemetry claim carries a vector, and a path that
//! inserts one embeds it post-commit, best-effort).
//!
//! `POST /api/v1/conventions` and `POST /api/v1/skills/share` each insert a current claim and used to
//! make no embedding call at all, so the row stayed `embedding IS NULL`:
//! invisible to dense recall and counted in the `live_missing` audit.
//!
//! Handlers are invoked directly, as `writer_owned_edges_http.rs` and
//! `claim_routes_bind_the_caller.rs` do, in the deployment shape each one
//! works in:
//!
//! * `share_skill` writes on the raw `db_pool` and embeds through
//!   `conventions.rs::embed_created_claim` on it, so its state's raw pool is
//!   the harness superuser (a deployment on a privileged DSN);
//! * `learn_convention` writes on a transaction stamped with its caller and
//!   embeds after the commit through `AppState::embed_claim_as` on the
//!   caller's stamp (backlog 1c822492). It runs on both shapes: on the
//!   application role the vector must land through the stamped pool alone.
//!
//! # Verified to fail
//!
//! With the `embed_*` calls removed from the handlers, each test fails on its
//! "carries a vector" assertion and nothing else.

mod viewer_fixture;

use axum::extract::State;
use axum::http::StatusCode;
use axum::{Extension, Json};
use epigraph_api::middleware::bearer::{AuthContext, ViewerExtractor};
use epigraph_api::middleware::ClientType;
use epigraph_api::routes::conventions::{
    learn_convention, share_skill, LearnConventionRequest, ShareSkillRequest,
};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_embeddings::{EmbeddingConfig, EmbeddingService, MockProvider};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{database_url_for, downgraded_pool, seed_agent_with_group, seed_public_claim};

fn mock_embedder() -> std::sync::Arc<dyn EmbeddingService> {
    std::sync::Arc::new(MockProvider::new(EmbeddingConfig::openai(1536)))
}

async fn app_role_scoped(pool: &PgPool) -> ScopedPool {
    let url = database_url_for(pool).await;
    ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
        .await
        .expect("app-role ScopedPool")
}

/// A deployment on a privileged DSN: the raw `db_pool` is the harness
/// superuser, the stamped `ScopedPool` is the application role.
async fn privileged_raw_state(pool: &PgPool) -> AppState {
    let mut state = AppState::with_db(pool.clone(), ApiConfig::default());
    state.scoped = Some(app_role_scoped(pool).await);
    state.with_embedding_service(mock_embedder())
}

fn token(agent: Uuid, client_type: ClientType, scope: &str) -> Option<Extension<AuthContext>> {
    Some(Extension(AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(agent),
        client_type,
        scopes: vec![scope.to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }))
}

/// `(is_current, embedding IS NOT NULL)` for one claim, read as the superuser.
async fn current_and_embedded(pool: &PgPool, claim: Uuid) -> (bool, bool) {
    sqlx::query_as("SELECT is_current, embedding IS NOT NULL FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read the claim")
}

/// Both pools on the application role, as production serves.
async fn app_role_state(pool: &PgPool) -> AppState {
    let raw = downgraded_pool(pool, "epigraph_app").await;
    let mut state = AppState::with_db(raw, ApiConfig::default());
    state.scoped = Some(app_role_scoped(pool).await);
    state.with_embedding_service(mock_embedder())
}

#[sqlx::test(migrations = "../../migrations")]
async fn learn_convention_embeds_the_convention_claim(pool: PgPool) {
    let state = privileged_raw_state(&pool).await;
    assert_learn_convention_embeds(pool, state).await;
}

/// On the application role nothing privileged can store the vector: it lands
/// only if the post-commit embed runs on the caller's stamp and the caller may
/// write the claim it just created.
#[sqlx::test(migrations = "../../migrations")]
async fn learn_convention_on_the_app_role_embeds_the_convention_claim(pool: PgPool) {
    let state = app_role_state(&pool).await;
    assert_learn_convention_embeds(pool, state).await;
}

async fn assert_learn_convention_embeds(pool: PgPool, state: AppState) {
    let (admin, _) = seed_agent_with_group(&pool, "convention-admin").await;
    let request: LearnConventionRequest = serde_json::from_value(serde_json::json!({
        "content": "Prefer explicit lifetimes in public signatures",
        "evidence": "three reviews asked for them",
    }))
    .expect("request");

    let (status, Json(created)) = learn_convention(
        ViewerExtractor(Viewer::resolve(&pool, admin).await.expect("resolve")),
        State(state),
        token(admin, ClientType::Service, "claims:admin"),
        Json(request),
    )
    .await
    .expect("the convention is learned");
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        current_and_embedded(&pool, created.claim_id).await,
        (true, true),
        "the convention claim is current and carries a vector"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn share_skill_embeds_the_shared_copy(pool: PgPool) {
    let state = privileged_raw_state(&pool).await;
    let (author, _) = seed_agent_with_group(&pool, "workflow-author").await;
    let (sharer, _) = seed_agent_with_group(&pool, "sharer").await;
    let workflow = seed_public_claim(&pool, author, "a workflow worth sharing").await;

    let Some(Extension(write)) = token(sharer, ClientType::Service, "claims:write") else {
        unreachable!("token always returns a context")
    };
    let (status, Json(shared)) = share_skill(
        // `share_skill` takes `claims:write` as its first extractor (backlog
        // f00d75ab); a direct call stands in for the bearer middleware.
        epigraph_api::middleware::bearer::RequireScopeWrite(write),
        ViewerExtractor(Viewer::resolve(&pool, sharer).await.expect("viewer")),
        State(state),
        Json(ShareSkillRequest {
            workflow_id: workflow,
        }),
    )
    .await
    .expect("the workflow is shared");
    assert_eq!(status, StatusCode::CREATED);
    assert_ne!(shared.shared_claim_id, workflow, "a new claim");
    assert_eq!(
        current_and_embedded(&pool, shared.shared_claim_id).await,
        (true, true),
        "the shared copy is current and carries a vector"
    );
}

/// `share_skill` stores the shared copy's vector only from the provider that
/// owns `claims.embedding` (backlog 211bd623): over the SAME mock service, a
/// state declared `Mock` creates the copy with `embedding IS NULL`, and one
/// declared `OpenAi` stores it. The second arm is the calibration that the
/// route reached its embed, so a NULL in the first is the gate.
#[sqlx::test(migrations = "../../migrations")]
async fn share_skill_stores_a_vector_only_from_the_owning_provider(pool: PgPool) {
    use epigraph_api::embedding_restore::EmbeddingProviderKind;
    let (author, _) = seed_agent_with_group(&pool, "gate-workflow-author").await;
    let (sharer, _) = seed_agent_with_group(&pool, "gate-sharer").await;
    for (provider, stores) in [
        (EmbeddingProviderKind::Mock, false),
        (EmbeddingProviderKind::Jina, false),
        (EmbeddingProviderKind::OpenAi, true),
    ] {
        let state = privileged_raw_state(&pool)
            .await
            .with_embedding_provider(provider);
        let workflow = seed_public_claim(
            &pool,
            author,
            &format!("a workflow shared under {provider:?}"),
        )
        .await;
        let Some(Extension(write)) = token(sharer, ClientType::Service, "claims:write") else {
            unreachable!("token always returns a context")
        };
        let (status, Json(shared)) = share_skill(
            epigraph_api::middleware::bearer::RequireScopeWrite(write),
            ViewerExtractor(Viewer::resolve(&pool, sharer).await.expect("viewer")),
            State(state),
            Json(ShareSkillRequest {
                workflow_id: workflow,
            }),
        )
        .await
        .expect("the workflow is shared");
        assert_eq!(status, StatusCode::CREATED, "{provider:?}");
        assert_eq!(
            current_and_embedded(&pool, shared.shared_claim_id).await,
            (true, stores),
            "{provider:?}: the shared copy is current, and carries a vector only from \
             the provider that owns claims.embedding"
        );
    }
}
