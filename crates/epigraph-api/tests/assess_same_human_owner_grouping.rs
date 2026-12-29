#![cfg(feature = "db")]
//! Ruling R-36 (backlog fe3ec493) on `POST /api/v1/claims/:id/assess`'s own
//! fold: the independence analysis groups BBAs by the OWNER of their source
//! agent, so a sibling's row written through another route folds cautiously
//! with the owner's assessment slot.
//!
//! # What was wrong, measured at origin/main before this file
//!
//! `routes/independence.rs::analyze_independence` grouped rows by raw
//! `source_agent_id` and called `get_lca` with `mass_functions` row ids as if
//! they were claim ids. Lineage never relates two BBA rows, so every agent
//! folded as independent: the owner's slot (keyed by the human) and a sibling
//! agent's `/frames/:id/evidence` row on the same frame were multiplied.
//!
//! # The oracle
//!
//! The sibling's row carries EXACTLY the slot's masses. A control claim holds
//! the same two rows from independent owners (a stranger's identical row),
//! which must reinforce; the siblings' fold must stay strictly below it. Since
//! backlog 735df6d7 the response is the engine's fold, the claim's cache (it
//! used to be a fold of its own, which reduced the two identical raw rows to
//! the single-call value); the engine discounts the untyped slot row and the
//! frames row differently, so the siblings' value is not the single-call one,
//! only below the independent one.

mod viewer_fixture;

use axum::extract::{Path, State};
use axum::Json;
use epigraph_api::middleware::bearer::ViewerExtractor;
use epigraph_api::routes::assess::{assess_claim, AssessClaimRequest, AssessClaimResponse};
use epigraph_api::routes::belief::{submit_evidence, SubmitEvidenceRequest};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{scoped_pool, seed_agent_with_group, seed_human_operator, seed_public_claim};

async fn state(pool: &PgPool) -> AppState {
    let mut state = AppState::with_db(pool.clone(), ApiConfig::default());
    state.scoped = Some(scoped_pool(pool).await);
    state
}

fn request() -> AssessClaimRequest {
    serde_json::from_value(serde_json::json!({
        "evidence_type": "empirical",
        "methodology": "instrumental",
        "confidence": 0.9,
        "supports": true,
    }))
    .expect("AssessClaimRequest deserializes")
}

async fn assess(state: &AppState, pool: &PgPool, caller: Uuid, claim: Uuid) -> AssessClaimResponse {
    let viewer = Viewer::resolve(pool, caller).await.expect("resolve caller");
    let Json(resp) = assess_claim(
        write_scope(),
        ViewerExtractor(viewer),
        State(state.clone()),
        Path(claim),
        Json(request()),
    )
    .await
    .unwrap_or_else(|e| panic!("assess_claim failed: {e:?}"));
    resp
}

/// `caller`'s `/frames/:id/evidence` row on (claim, frame) with `masses`.
async fn frames_row(
    state: &AppState,
    pool: &PgPool,
    caller: Uuid,
    claim: Uuid,
    frame: Uuid,
    masses: &serde_json::Value,
) {
    let viewer = Viewer::resolve(pool, caller).await.expect("resolve caller");
    let request: SubmitEvidenceRequest = serde_json::from_value(serde_json::json!({
        "claim_id": claim,
        "reliability": 1.0,
        "masses": masses,
    }))
    .expect("request");
    let _created = submit_evidence(
        evidence_scope(),
        ViewerExtractor(viewer),
        State(state.clone()),
        Path(frame),
        Json(request),
    )
    .await
    .unwrap_or_else(|e| panic!("submit_evidence failed: {e:?}"));
}

async fn slot_masses(pool: &PgPool, row: Uuid) -> serde_json::Value {
    sqlx::query_scalar("SELECT masses FROM mass_functions WHERE id = $1")
        .bind(row)
        .fetch_one(pool)
        .await
        .expect("the assessment slot row")
}

async fn cached_betp(pool: &PgPool, claim: Uuid) -> f64 {
    sqlx::query_scalar::<_, Option<f64>>("SELECT pignistic_prob FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("cache")
        .expect("assess filled the cache")
}

async fn link(pool: &PgPool, agent: Uuid, human: Uuid) {
    let mut conn = pool.acquire().await.expect("acquire");
    let out = epigraph_db::AgentRepository::link_operator(&mut conn, agent, human)
        .await
        .expect("link the agent to its human");
    assert!(out.link_live, "{out:?}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_siblings_row_folds_cautiously_with_the_owners_assessment(pool: PgPool) {
    let state = state(&pool).await;
    let (author, _) = seed_agent_with_group(&pool, "assess-owner-author").await;
    let (human, _) = seed_human_operator(&pool, "assess-owner-human").await;
    let (one, _) = seed_agent_with_group(&pool, "assess-owner-one").await;
    let (two, _) = seed_agent_with_group(&pool, "assess-owner-two").await;
    link(&pool, one, human).await;
    link(&pool, two, human).await;
    let (stranger, _) = seed_agent_with_group(&pool, "assess-owner-stranger").await;

    let claim = seed_public_claim(&pool, author, "assess owner grouping: siblings").await;
    let first = assess(&state, &pool, one, claim).await;
    let single = first.pignistic_prob.expect("single-call BetP");
    let cache_single = cached_betp(&pool, claim).await;
    let masses = slot_masses(&pool, first.mass_function_id).await;

    // The sibling restates the owner's assessment through another route.
    frames_row(&state, &pool, two, claim, first.frame_id, &masses).await;
    let again = assess(&state, &pool, one, claim).await;
    let folded = again.pignistic_prob.expect("BetP");
    // The claim's cache is the engine's recompute (checked against the
    // control below, which holds the same two rows from independent owners),
    // and the response is that cache (backlog 735df6d7).
    let cache_again = cached_betp(&pool, claim).await;
    assert!(
        (folded - cache_again).abs() < 1e-9,
        "the response must be the cached value: {folded} vs {cache_again}"
    );
    assert!(
        (single - cache_single).abs() < 1e-9,
        "the single-call response must be the cached value: {single} vs {cache_single}"
    );
    // The stored global scoped belief is this response's fold. Since
    // migration 308 the table's (frame, claim, scope_type, scope_id) key is
    // NULLS NOT DISTINCT, so the global scope holds one row per (frame,
    // claim) and each write replaces it: this claim was assessed more than
    // once, and exactly one global row must be left.
    let globals: Vec<Option<f64>> = sqlx::query_scalar(
        "SELECT pignistic_prob FROM ds_combined_beliefs \
          WHERE claim_id = $1 AND frame_id = $2 AND scope_type = 'global'",
    )
    .bind(claim)
    .bind(again.frame_id)
    .fetch_all(&pool)
    .await
    .expect("global scoped belief");
    assert_eq!(
        globals.len(),
        1,
        "one global scoped belief per (frame, claim): {globals:?}"
    );
    let global = globals[0];
    assert!(
        global.is_some_and(|g| (g - folded).abs() < 1e-9),
        "the stored global scoped belief must hold the response's fold: {global:?} vs {folded}"
    );

    // Control: the same identical row by an agent of no human reinforces.
    let control = seed_public_claim(&pool, author, "assess owner grouping: control").await;
    let c_first = assess(&state, &pool, one, control).await;
    let c_cache_single = cached_betp(&pool, control).await;
    let c_masses = slot_masses(&pool, c_first.mass_function_id).await;
    frames_row(
        &state,
        &pool,
        stranger,
        control,
        c_first.frame_id,
        &c_masses,
    )
    .await;
    let c_again = assess(&state, &pool, one, control).await;
    let independent = c_again.pignistic_prob.expect("BetP");
    assert!(
        independent > single + 1e-3,
        "an independent owner's identical row must still reinforce: {independent} vs {single}"
    );
    assert!(
        folded < independent - 1e-3,
        "the response aggregated the sibling's row like an independent owner's: siblings \
         {folded} vs independent {independent}"
    );
    // The cache path: the engine discounts each row by its own evidence type
    // (the untyped slot more than the frames row), so the siblings' rows are
    // not equal there and the cautious rule need not return either one; it
    // must stay strictly below the independent fold of the SAME two rows.
    let c_cache = cached_betp(&pool, control).await;
    assert!(
        c_cache > c_cache_single + 1e-3,
        "PREMISE: an independent owner's row reinforces the cache: {c_cache} vs \
         {c_cache_single}"
    );
    assert!(
        (cache_single - c_cache_single).abs() < 1e-9,
        "PREMISE: the two claims' slot-only caches are equal"
    );
    assert!(
        cache_again < c_cache - 1e-3,
        "the cache aggregated the sibling's row like an independent owner's: siblings \
         {cache_again} vs independent {c_cache}"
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

/// The `evidence:write` scope of `submit_evidence`, likewise.
fn evidence_scope() -> epigraph_api::middleware::bearer::RequireScopeEvidenceWrite {
    let principal = uuid::Uuid::new_v4();
    epigraph_api::middleware::bearer::RequireScopeEvidenceWrite(
        epigraph_api::middleware::bearer::AuthContext {
            client_id: principal,
            agent_id: Some(principal),
            owner_id: Some(principal),
            client_type: epigraph_api::middleware::ClientType::Service,
            scopes: vec!["evidence:write".to_string()],
            jti: uuid::Uuid::new_v4(),
            family_id: None,
            elevation_claim: None,
            elevation: None,
            admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
            delegated_by: None,
        },
    )
}
