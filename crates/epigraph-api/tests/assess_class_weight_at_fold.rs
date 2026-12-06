#![cfg(feature = "db")]
//! The evidence-class weight of an assessment is applied by the fold, once,
//! and a lens can change it; a row whose masses already carry the weight
//! (flagged `class_weight_baked`, migration 412) is never weighted by the fold
//! (backlog 71d09b8d, the AD-2 slice, shadow-first).
//!
//! # What was wrong
//!
//! `build_bba_directed` multiplied the class weight into the stored masses and
//! assess stored the row untyped, so the fold discounted it by the unknown-type
//! weight instead, and no calibration or lens change of the class weight could
//! ever reach it.
//!
//! # The test the ruling names
//!
//! A lens change of a class weight (here a frame's `evidence_type_weights`)
//! moves a NEW assessment's cached belief and leaves a FLAGGED row's cached
//! belief exactly where it was. The flagged row is typed with the same class,
//! so its half fails if the fold weighted a flagged row by its type.

mod viewer_fixture;

use axum::extract::{Path, State};
use axum::Json;
use epigraph_api::middleware::bearer::ViewerExtractor;
use epigraph_api::routes::assess::{assess_claim, AssessClaimRequest, AssessClaimResponse};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_engine::belief_profile::BeliefProfile;
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture::{scoped_pool, seed_agent_with_group, seed_public_claim};

const CLASS: &str = "testimonial";
/// The frame's lens weight for `CLASS`; differs from the served one.
const LENS_WEIGHT: f64 = 0.2;
const EPS: f64 = 1e-9;

async fn state(pool: &PgPool) -> AppState {
    let mut state = AppState::with_db(pool.clone(), ApiConfig::default());
    state.scoped = Some(scoped_pool(pool).await);
    state
}

async fn assess(state: &AppState, pool: &PgPool, caller: Uuid, claim: Uuid) -> AssessClaimResponse {
    let viewer = Viewer::resolve(pool, caller).await.expect("resolve caller");
    let request: AssessClaimRequest = serde_json::from_value(serde_json::json!({
        "evidence_type": CLASS,
        "methodology": "instrumental",
        "confidence": 0.9,
        "supports": true,
    }))
    .expect("AssessClaimRequest deserializes");
    let Json(resp) = assess_claim(
        write_scope(),
        ViewerExtractor(viewer),
        State(state.clone()),
        Path(claim),
        Json(request),
    )
    .await
    .unwrap_or_else(|e| panic!("assess_claim failed: {e:?}"));
    resp
}

/// The cached belief after a no-new-evidence recompute on a fresh connection.
async fn recomputed_belief(pool: &PgPool, viewer_of: Uuid, claim: Uuid) -> f64 {
    let viewer = Viewer::resolve(pool, viewer_of).await.expect("resolve");
    let mut conn = pool.acquire().await.expect("acquire");
    epigraph_engine::edge_factor::recompute_claim_cached_belief(&mut conn, &viewer, claim)
        .await
        .expect("recompute");
    drop(conn);
    sqlx::query_scalar::<_, Option<f64>>("SELECT belief FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read the cache")
        .expect("the recompute cached a belief")
}

/// The stored mass on {supported} (key `0`) of the claim's one BBA row.
async fn stored_supported_mass(pool: &PgPool, claim: Uuid) -> f64 {
    let masses: serde_json::Value =
        sqlx::query_scalar("SELECT masses FROM mass_functions WHERE claim_id = $1")
            .bind(claim)
            .fetch_one(pool)
            .await
            .expect("the claim's one BBA row");
    masses["0"]
        .as_f64()
        .unwrap_or_else(|| panic!("a mass on {{supported}} in {masses}"))
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_lens_change_of_a_class_weight_moves_a_new_assessment_and_not_a_baked_row(pool: PgPool) {
    let state = state(&pool).await;
    let (author, _) = seed_agent_with_group(&pool, "71d09b8d-author").await;
    let (caller, _) = seed_agent_with_group(&pool, "71d09b8d-caller").await;
    let new_claim = seed_public_claim(&pool, author, "71d09b8d new assessment").await;
    let baked_claim = seed_public_claim(&pool, author, "71d09b8d baked assessment").await;

    let served = BeliefProfile::served();
    let class_weight = served.evidence_type_weight(CLASS);
    let cross = served.reliability.cross_locality_factor;
    assert!(
        class_weight < 0.99 && (class_weight - LENS_WEIGHT).abs() > 1e-6,
        "PREMISE: the served {CLASS} weight {class_weight} is below 1 and not the lens's"
    );

    let new_resp = assess(&state, &pool, caller, new_claim).await;
    let baked_resp = assess(&state, &pool, caller, baked_claim).await;
    assert_eq!(
        new_resp.frame_id, baked_resp.frame_id,
        "PREMISE: both assessments sit on the one canonical frame"
    );
    let frame = new_resp.frame_id;

    // Served lens. The new row's masses carry no class weight and the fold
    // applies it once: Bel = w x m({supported}) (one BBA, so no combination;
    // a discount scales every non-Theta mass by the reliability).
    let new_mass = stored_supported_mass(&pool, new_claim).await;
    let new_before = recomputed_belief(&pool, caller, new_claim).await;
    assert!(
        (new_before - class_weight * cross * new_mass).abs() < EPS,
        "a new assessment reads Bel = w x m once: want {} (w {class_weight}, m {new_mass}), \
         got {new_before}",
        class_weight * cross * new_mass
    );

    // The baked row: a row whose masses carry its class weight, as migration
    // 412 flags it, typed with the same class (as a later backfill could
    // type it), so only the flag keeps the fold from weighting it.
    let flagged = sqlx::query(
        "UPDATE mass_functions SET class_weight_baked = true WHERE claim_id = $1 \
           AND evidence_type = $2",
    )
    .bind(baked_claim)
    .bind(CLASS)
    .execute(&pool)
    .await
    .expect("flag the baked row")
    .rows_affected();
    assert_eq!(
        flagged, 1,
        "PREMISE: the baked claim's one row, typed {CLASS}"
    );

    let baked_before = recomputed_belief(&pool, caller, baked_claim).await;

    // The lens changes the class weight on the assessed frame.
    epigraph_db::FrameRepository::set_evidence_type_weight(&pool, frame, CLASS, LENS_WEIGHT)
        .await
        .expect("set the frame's class weight");

    let new_after = recomputed_belief(&pool, caller, new_claim).await;
    assert!(
        (new_after - new_before).abs() > 1e-6,
        "the lens change must move the new assessment (before {new_before}, after {new_after})"
    );
    assert!(
        (new_after - LENS_WEIGHT * cross * new_mass).abs() < EPS,
        "the new assessment reads the lens's class weight once: want {}, got {new_after}",
        LENS_WEIGHT * cross * new_mass
    );
    let baked_after = recomputed_belief(&pool, caller, baked_claim).await;
    assert_eq!(
        baked_after.to_bits(),
        baked_before.to_bits(),
        "the lens change must leave the baked row unchanged (before {baked_before}, after \
         {baked_after})"
    );
}

/// The `claims:write` scope the write handlers take as their first extractor
/// (backlog f00d75ab). A direct handler call stands in for the bearer
/// middleware, so it supplies the scope the route checks.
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
