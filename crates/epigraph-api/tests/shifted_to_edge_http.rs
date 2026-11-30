//! `POST /api/v1/edges` accepts `shifted_to`, the BELIEF-NEUTRAL
//! temporal-succession relation between two claims (backlog 3e52ecff).
//!
//! `A shifted_to B` says B's value replaced A's. A later value is not evidence
//! that the earlier one was false, so the edge moves no belief on either end:
//! no mass function, no legacy BP factor, both endpoints' cached intervals
//! unchanged. The `refutes` edge on a parallel pair is the control that this
//! fixture can move belief at all. The pair is anti-symmetric (migration 358):
//! the reversal answers 409 with the designed refusal and writes nothing.
//!
//! The HTTP twin of MCP `recall_temporal_shift.rs::shifted_to_moves_no_belief`.
//! The route writes it through the same signed writer as every other
//! relationship (`create_if_not_exists_signed_conn`, pinned by
//! `epigraph-db/tests/edge_writer_signing_ratchet.rs`); this fixture's state
//! carries no signing key, so the row itself is unsigned here.

mod viewer_fixture;

use axum::extract::State;
use axum::http::StatusCode;
use axum::Extension;
use axum::Json;
use epigraph_api::errors::ApiError;
use epigraph_api::middleware::bearer::{AuthContext, ViewerExtractor};
use epigraph_api::middleware::ClientType;
use epigraph_api::routes::edges::{create_edge, CreateEdgeRequest, CreateEdgeResponse};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{database_url_for, seed_agent_with_group, seed_public_claim};

/// A session-stamped `ScopedPool`, as `qualifies_edge_http.rs` builds it, so
/// the post-commit DS recomputation lands.
async fn state(pool: &PgPool) -> AppState {
    let url = database_url_for(pool).await;
    let scoped = ScopedPool::connect(&url, SessionGucMode::Session)
        .await
        .expect("connect a scoped pool");
    let state = AppState::with_scoped_pool(scoped, ApiConfig::default());
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    state
}

fn auth(agent: Uuid) -> Option<Extension<AuthContext>> {
    Some(Extension(AuthContext {
        client_id: agent,
        agent_id: Some(agent),
        owner_id: Some(agent),
        client_type: ClientType::Service,
        scopes: vec!["edges:write".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }))
}

fn claim_edge(source: Uuid, target: Uuid, relationship: &str) -> CreateEdgeRequest {
    CreateEdgeRequest {
        source_id: source,
        target_id: target,
        source_type: "claim".to_string(),
        target_type: "claim".to_string(),
        relationship: relationship.to_string(),
        properties: None,
        labels: None,
        valid_from: None,
        valid_to: None,
        if_not_exists: true,
    }
}

async fn try_post(
    pool: &PgPool,
    state: &AppState,
    agent: Uuid,
    req: CreateEdgeRequest,
) -> Result<(StatusCode, CreateEdgeResponse), ApiError> {
    let viewer = Viewer::resolve(pool, agent).await.expect("resolve viewer");
    create_edge(
        ViewerExtractor(viewer),
        State(state.clone()),
        auth(agent),
        Json(req),
    )
    .await
    .map(|(status, Json(body))| (status, body))
}

async fn interval(pool: &PgPool, claim: Uuid) -> (Option<f64>, Option<f64>, Option<f64>) {
    sqlx::query_as("SELECT belief, plausibility, pignistic_prob FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read belief interval")
}

async fn bbas_on(pool: &PgPool, edge: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM mass_functions WHERE slot_kind = 'edge' AND slot_id = $1",
    )
    .bind(edge)
    .fetch_one(pool)
    .await
    .expect("count edge BBAs")
}

async fn factors_over(pool: &PgPool, a: Uuid, b: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM factors WHERE variable_ids @> ARRAY[$1, $2]::uuid[]")
        .bind(a)
        .bind(b)
        .fetch_one(pool)
        .await
        .expect("count factors over the pair")
}

async fn give_belief(pool: &PgPool, claims: &[Uuid]) {
    sqlx::query(
        "UPDATE claims SET belief = 0.9, plausibility = 0.9, pignistic_prob = 0.9 \
         WHERE id = ANY($1)",
    )
    .bind(claims.to_vec())
    .execute(pool)
    .await
    .expect("give the claims a belief interval");
}

#[sqlx::test(migrations = "../../migrations")]
async fn shifted_to_edge_is_accepted_and_moves_no_belief(pool: PgPool) {
    let state = state(&pool).await;
    let (agent, _) = seed_agent_with_group(&pool, "shifted-to-http").await;
    let prior = seed_public_claim(&pool, agent, "the ceiling is 400 per second").await;
    let successor = seed_public_claim(&pool, agent, "the ceiling is 900 per second").await;
    let refuter = seed_public_claim(&pool, agent, "control: a refuting claim").await;
    let refuted = seed_public_claim(&pool, agent, "control: the refuted claim").await;
    give_belief(&pool, &[prior, successor, refuter, refuted]).await;

    let (control_status, _) = try_post(
        &pool,
        &state,
        agent,
        claim_edge(refuter, refuted, "refutes"),
    )
    .await
    .expect("control refutes edge");
    assert_eq!(control_status, StatusCode::CREATED);
    let (_, _, refuted_betp) = interval(&pool, refuted).await;
    assert!(
        refuted_betp.expect("betp") < 0.9 - 1e-6,
        "control: a refutes edge from a 0.9 source lowers its target"
    );

    let prior_before = interval(&pool, prior).await;
    let successor_before = interval(&pool, successor).await;
    let (status, created) = try_post(
        &pool,
        &state,
        agent,
        claim_edge(prior, successor, "shifted_to"),
    )
    .await
    .unwrap_or_else(|e| panic!("POST /api/v1/edges must accept 'shifted_to', got {e:?}"));
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created.edge.relationship, "shifted_to");
    assert_eq!(
        created.edge.source_id, prior,
        "directional: prior -> successor"
    );
    assert_eq!(created.edge.target_id, successor);

    assert_eq!(
        interval(&pool, prior).await,
        prior_before,
        "the prior value keeps its belief"
    );
    assert_eq!(
        interval(&pool, successor).await,
        successor_before,
        "the successor's belief is not moved either"
    );
    assert_eq!(bbas_on(&pool, created.edge.id).await, 0, "no mass function");
    assert_eq!(
        factors_over(&pool, prior, successor).await,
        0,
        "no BP factor"
    );

    let reversed = try_post(
        &pool,
        &state,
        agent,
        claim_edge(successor, prior, "shifted_to"),
    )
    .await;
    match reversed {
        Err(ApiError::Conflict { reason }) => {
            assert_eq!(reason, epigraph_db::SHIFTED_TO_PAIR_REFUSAL);
        }
        other => panic!("the reversal must be refused with 409, got {other:?}"),
    }
    let rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM edges WHERE relationship = 'shifted_to' \
           AND ((source_id = $1 AND target_id = $2) OR (source_id = $2 AND target_id = $1))",
    )
    .bind(prior)
    .bind(successor)
    .fetch_one(&pool)
    .await
    .expect("count shifted_to rows");
    assert_eq!(rows, 1, "one shifted_to row over the pair");
}
