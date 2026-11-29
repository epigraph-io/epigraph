//! Batch claim import endpoints
//!
//! POST /api/v1/claims/batch - Import multiple claims in a single request (protected)
//!
//! Batch import enables efficient bulk creation of claims. Each item in the
//! batch is validated independently: valid claims are created even if other
//! items in the batch fail validation. This partial-success model provides
//! per-item error reporting so the caller knows exactly which items failed
//! and why.

use axum::{extract::State, Json};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::errors::ApiError;
use crate::state::AppState;
#[cfg(not(feature = "db"))]
use epigraph_core::{AgentId, Claim, TruthValue};

// =============================================================================
// SECURITY CONSTANTS
// =============================================================================

/// Maximum number of claims in a single batch request.
/// Prevents memory exhaustion and excessive lock hold times.
const MAX_BATCH_SIZE: usize = 100;

/// Maximum length of claim content in bytes.
/// Matches the limit used in submit.rs and versioning.rs (64KB).
const MAX_CLAIM_CONTENT_LENGTH: usize = 65_536;

/// Default truth value for claims that omit the field.
/// 0.5 represents maximum uncertainty: neither true nor false.
#[cfg(not(feature = "db"))]
const DEFAULT_TRUTH_VALUE: f64 = 0.5;

// =============================================================================
// REQUEST / RESPONSE TYPES
// =============================================================================

/// Request body for batch claim creation
#[cfg(not(feature = "db"))]
#[derive(Debug, Deserialize)]
pub struct BatchClaimRequest {
    /// Array of claim items to create
    pub claims: Vec<BatchClaimItem>,
}

/// A single claim item within a batch request
#[cfg(not(feature = "db"))]
#[derive(Debug, Deserialize)]
pub struct BatchClaimItem {
    /// The statement content of the claim
    pub content: String,
    /// Truth value in [0.0, 1.0]; defaults to 0.5 if omitted
    pub truth_value: Option<f64>,
}

/// Response for a batch claim creation request
#[derive(Debug, Serialize, Deserialize)]
pub struct BatchClaimResponse {
    /// Number of items that inserted a new claim
    pub created: usize,
    /// Number of `if_not_exists` items that matched an existing claim
    #[serde(default)]
    pub existing: usize,
    /// Number of items that failed
    pub failed: usize,
    /// Per-item results in the same order as the request
    pub results: Vec<BatchClaimResult>,
}

/// Result for a single item in a batch
#[derive(Debug, Serialize, Deserialize)]
pub struct BatchClaimResult {
    /// Index of this item in the original request array
    pub index: usize,
    /// The claim id, when the item succeeded
    pub claim_id: Option<Uuid>,
    /// Whether this item inserted a row (false on an `if_not_exists` match)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub was_created: Option<bool>,
    /// The HTTP status the single-claim route would have answered, when the item failed
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Error message, when the item failed
    pub error: Option<String>,
}

/// Turn one batch item into the request `POST /api/v1/claims` takes.
///
/// A batch item IS a `CreateClaimRequest` with two conveniences, so a field
/// added to that type later reaches batch with no change here:
///
/// * `agent_id` defaults to the caller's own agent when the item omits it.
///   An item that names one keeps it, with exactly the single route's
///   semantics (recorded as the author; the key and the owning group still
///   come from the token).
/// * `truth_value`, this route's original key, is accepted as
///   `initial_truth`. Giving both is refused rather than guessed.
///
/// # Errors
/// A human-readable reason, reported in the item's result slot.
pub fn batch_item_to_create_request(
    mut item: serde_json::Value,
    caller_agent_id: uuid::Uuid,
) -> Result<crate::routes::claims::CreateClaimRequest, String> {
    let obj = item
        .as_object_mut()
        .ok_or_else(|| "each batch item must be a JSON object".to_string())?;
    if let Some(truth) = obj.remove("truth_value") {
        if obj.contains_key("initial_truth") {
            return Err("give either truth_value or initial_truth, not both".to_string());
        }
        obj.insert("initial_truth".to_string(), truth);
    }
    obj.entry("agent_id")
        .or_insert_with(|| serde_json::Value::String(caller_agent_id.to_string()));
    serde_json::from_value(item).map_err(|e| format!("invalid batch item: {e}"))
}

// =============================================================================
// HANDLERS
// =============================================================================

/// Request body for `POST /api/v1/claims/batch` (db build). Each item is
/// decoded by [`batch_item_to_create_request`], so it takes every field
/// `POST /api/v1/claims` takes.
#[cfg(feature = "db")]
#[derive(Debug, Deserialize)]
pub struct BatchClaimRequest {
    pub claims: Vec<serde_json::Value>,
}

/// Create up to [`MAX_BATCH_SIZE`] claims, each through the exact path
/// `POST /api/v1/claims` takes (`create_claim_core`), on its own transaction.
///
/// * An item that omits `agent_id` is authored by the caller.
/// * `if_not_exists: true` makes a re-run return the existing ids
///   (`was_created: false`, counted in `existing`).
/// * A failing item reports the single route's status and message in its
///   slot; the other items are unaffected.
/// * No event is published, the same as `POST /api/v1/claims`.
///
/// # Errors
/// Whole-request: 401 with no authenticated agent, 403 without
/// `claims:write`, 400 above [`MAX_BATCH_SIZE`] items.
#[cfg(feature = "db")]
pub async fn batch_create_claims(
    crate::middleware::bearer::ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Json(request): Json<BatchClaimRequest>,
) -> Result<Json<BatchClaimResponse>, ApiError> {
    use axum::response::IntoResponse;

    let Some(axum::Extension(auth)) = auth_ctx.as_ref() else {
        return Err(ApiError::Unauthorized {
            reason: "authentication required to create claims".to_string(),
        });
    };
    crate::middleware::scopes::check_scopes(auth, &["claims:write"])?;
    let Some(caller_agent_id) = auth.agent_id else {
        return Err(ApiError::Unauthorized {
            reason:
                "token carries no agent_id; re-authenticate to obtain a token bound to a principal"
                    .to_string(),
        });
    };
    if request.claims.len() > MAX_BATCH_SIZE {
        return Err(ApiError::BadRequest {
            message: format!(
                "Batch size {} exceeds maximum of {}",
                request.claims.len(),
                MAX_BATCH_SIZE
            ),
        });
    }

    let (mut created, mut existing, mut failed) = (0usize, 0usize, 0usize);
    let mut results = Vec::with_capacity(request.claims.len());
    for (index, item) in request.claims.into_iter().enumerate() {
        let outcome = match batch_item_to_create_request(item, caller_agent_id) {
            Err(reason) => Err(ApiError::ValidationError {
                field: format!("claims[{index}]"),
                reason,
            }),
            Ok(req) if req.content.len() > MAX_CLAIM_CONTENT_LENGTH => {
                Err(ApiError::ValidationError {
                    field: format!("claims[{index}].content"),
                    reason: format!(
                        "Content too long: {} bytes, maximum is {} bytes",
                        req.content.len(),
                        MAX_CLAIM_CONTENT_LENGTH
                    ),
                })
            }
            Ok(req) => {
                crate::routes::claims::create_claim_core(&state, &viewer, Some(auth), req).await
            }
        };
        match outcome {
            Ok(resp) => {
                if resp.was_created {
                    created += 1;
                } else {
                    existing += 1;
                }
                results.push(BatchClaimResult {
                    index,
                    claim_id: Some(resp.id),
                    was_created: Some(resp.was_created),
                    status: None,
                    error: None,
                });
            }
            Err(e) => {
                failed += 1;
                // The CALLER's text, never `to_string()`: this slot is in a
                // 200 body, so the server-side detail an `InternalError` /
                // `DatabaseError` carries (a driver error, interpolated by
                // `create_claim_core`) would bypass the 500-body redaction
                // (backlog f9acb220). `into_response` logs that detail.
                let message = e.caller_message();
                let status = e.into_response().status().as_u16();
                results.push(BatchClaimResult {
                    index,
                    claim_id: None,
                    was_created: None,
                    status: Some(status),
                    error: Some(message),
                });
            }
        }
    }
    Ok(Json(BatchClaimResponse {
        created,
        existing,
        failed,
        results,
    }))
}

/// Import multiple claims in a single batch request
///
/// POST /api/v1/claims/batch
///
/// Accepts a JSON body with an array of claim items. Each item is validated
/// independently: valid claims are stored even if other items fail. Returns
/// per-item results so the caller knows exactly which succeeded and which failed.
///
/// # Validation (per item)
///
/// - content must be non-empty (after trimming whitespace)
/// - content length must not exceed MAX_CLAIM_CONTENT_LENGTH (65,536 bytes)
/// - truth_value, if provided, must be finite and in [0.0, 1.0]
///
/// # Batch-level validation
///
/// - The batch must not exceed MAX_BATCH_SIZE (100) claims
///
/// # Events — none, deliberately
///
/// **No event is published.** This handler's only persistence is an insert into
/// `AppState::claim_store`, an in-memory map that nothing drains into `claims`,
/// and `validate_batch_item` mints a fresh claim uuid per item — so every
/// `ClaimSubmitted` it used to publish carried an id naming no row. The webhook
/// fan-out cannot make a tenancy decision about such an id (see
/// `routes/webhooks.rs`'s "What this filter does NOT decide"), so those payloads
/// reached every active external subscription unfiltered. The publish is gone
/// rather than filtered; the reasoning, and why "make this handler persist"
/// is a different PR, is at step 4 of the body.
///
/// # Errors
///
/// - 400 Bad Request: Batch exceeds MAX_BATCH_SIZE
/// - 200 OK: Batch processed (check per-item results for individual errors)
#[cfg(not(feature = "db"))]
pub async fn batch_create_claims(
    State(state): State<AppState>,
    Json(request): Json<BatchClaimRequest>,
) -> Result<Json<BatchClaimResponse>, ApiError> {
    // 1. Validate batch size
    if request.claims.len() > MAX_BATCH_SIZE {
        return Err(ApiError::BadRequest {
            message: format!(
                "Batch size {} exceeds maximum of {}",
                request.claims.len(),
                MAX_BATCH_SIZE
            ),
        });
    }

    // 2. Process each item independently, collecting results
    let mut results = Vec::with_capacity(request.claims.len());
    let mut created_count: usize = 0;
    let mut failed_count: usize = 0;

    // Collect successfully validated claims before acquiring the write lock
    // to minimize lock hold time.
    let mut valid_claims: Vec<(usize, Claim)> = Vec::new();

    for (index, item) in request.claims.iter().enumerate() {
        match validate_batch_item(item) {
            Ok(claim) => {
                valid_claims.push((index, claim));
            }
            Err(error_msg) => {
                results.push(BatchClaimResult {
                    index,
                    claim_id: None,
                    was_created: None,
                    status: Some(400),
                    error: Some(error_msg),
                });
                failed_count += 1;
            }
        }
    }

    // 3. Acquire write lock once and insert all valid claims
    {
        let mut store = state.claim_store.write().await;
        for (index, claim) in &valid_claims {
            let claim_uuid: Uuid = claim.id.into();
            store.insert(claim_uuid, claim.clone());
            results.push(BatchClaimResult {
                index: *index,
                claim_id: Some(claim_uuid),
                was_created: Some(true),
                status: None,
                error: None,
            });
            created_count += 1;
        }
    }

    // 4. NO EVENT IS PUBLISHED, AND THAT IS THE FIX.
    //
    // This handler used to publish one `EpiGraphEvent::ClaimSubmitted` per
    // created claim. Step 3 above is the whole of its persistence: an insert
    // into `AppState::claim_store`, an in-memory `HashMap` that
    // `state.rs` documents as supplementing rather than replacing the database
    // and that nothing ever drains. `validate_batch_item` mints a fresh claim
    // uuid and a fresh `AgentId` per item. So every id in every event this
    // handler published named no `claims` row and no `agents` row, ever.
    //
    // The webhook fan-out (`routes/webhooks.rs::retain_visible_subscriptions`)
    // decides visibility by asking `ClaimRepository::hidden_claim_ids` which of
    // the payload's uuids name claims that exist and are invisible. An id naming
    // no row contributes nothing — its documented contract, and correct for its
    // other caller. The consequence here was that a claim id, a synthetic agent
    // id and a truth value went to every active external subscription with no
    // tenancy decision made, on every batch import.
    //
    // Two fixes were available and the second is the one taken. Making this
    // handler persist would make it a writer of `claims`, which needs SQL in the
    // repo layer, an ownership decision at INSERT (migration 074's
    // `_require_tenancy` guards RAISE without one), and an auth extractor this
    // handler still does not have — three unrelated decisions, i.e. its own PR.
    // Not publishing costs nothing that existed: no in-process logic keys on
    // `ClaimSubmitted` (grep across the workspace finds producers, the webhook
    // fan-out, and the `EventBus` history ring), so the observable effect is
    // exactly that batch-imported ids stop being POSTed to external endpoints
    // and stop occupying the event-bus history — which is the correct effect for
    // rows that do not exist.
    //
    // A claim created through `POST /api/v1/claims/batch` is therefore not
    // announced. If that becomes unacceptable, the answer is to make this
    // handler persist, not to restore the publish.

    // 5. Sort results by index so they match the original request order
    results.sort_by_key(|r| r.index);

    Ok(Json(BatchClaimResponse {
        created: created_count,
        existing: 0,
        failed: failed_count,
        results,
    }))
}

// =============================================================================
// VALIDATION HELPERS
// =============================================================================

/// Validate a single batch claim item and construct a Claim if valid.
///
/// Returns Ok(Claim) on success, or Err(String) with a human-readable
/// error message on validation failure.
#[cfg(not(feature = "db"))]
fn validate_batch_item(item: &BatchClaimItem) -> Result<Claim, String> {
    // 1. Content must not be empty
    if item.content.trim().is_empty() {
        return Err("Content cannot be empty".to_string());
    }

    // 2. Content must not exceed length limit
    if item.content.len() > MAX_CLAIM_CONTENT_LENGTH {
        return Err(format!(
            "Content too long: {} bytes, maximum is {} bytes",
            item.content.len(),
            MAX_CLAIM_CONTENT_LENGTH
        ));
    }

    // 3. Validate truth value if provided
    let truth_raw = item.truth_value.unwrap_or(DEFAULT_TRUTH_VALUE);

    if !truth_raw.is_finite() {
        return Err("Truth value must be a finite number (not NaN or infinity)".to_string());
    }

    if !(0.0..=1.0).contains(&truth_raw) {
        return Err(format!(
            "Truth value {} out of bounds, must be in [0.0, 1.0]",
            truth_raw
        ));
    }

    let truth_value = TruthValue::new(truth_raw)
        .map_err(|_| "Truth value must be between 0.0 and 1.0".to_string())?;

    // 4. Construct the claim
    //
    // Batch-imported claims use a synthetic agent ID and zero public key
    // because they arrive through a protected route (signature already
    // verified at the middleware layer). The trace is generated per-claim
    // to maintain the "no naked assertions" invariant.
    let claim = Claim::new(item.content.clone(), AgentId::new(), [0u8; 32], truth_value);

    Ok(claim)
}

// =============================================================================
// TESTS
// =============================================================================

// not(db) arm only. CI builds AND runs these: `lint-features`, step
// "No-db lib-test build check" (`cargo test -p epigraph-api
// --no-default-features --lib`). A bare test router has no bearer
// middleware; the not(db) `batch_create_claims` reads no `AuthContext`, so
// its router carries none. The tests asserting a 401 go through
// `create_router` with no credential.
#[cfg(all(test, not(feature = "db")))]
mod tests {
    use super::*;
    use crate::state::{ApiConfig, AppState};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::post;
    use axum::Router;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    /// Helper to parse JSON response body
    async fn parse_body<T: serde::de::DeserializeOwned>(response: axum::http::Response<Body>) -> T {
        let body = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&body).unwrap()
    }

    /// Create a test router with the batch endpoint (no auth middleware)
    fn test_router(state: AppState) -> Router {
        Router::new()
            .route("/api/v1/claims/batch", post(batch_create_claims))
            .with_state(state)
    }

    /// Create a default test state
    fn test_state() -> AppState {
        AppState::new(ApiConfig {
            require_packet_signatures: false,
            ..ApiConfig::default()
        })
    }

    /// Helper to build a POST request with JSON body
    fn batch_request(body: serde_json::Value) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri("/api/v1/claims/batch")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_string(&body).unwrap()))
            .unwrap()
    }

    // ==================================================================
    // TEST 1: Empty batch returns 200 with created=0
    // ==================================================================

    #[tokio::test]
    async fn test_empty_batch_returns_200_with_zero_created() {
        let state = test_state();
        let router = test_router(state);

        let body = serde_json::json!({ "claims": [] });
        let response = router.oneshot(batch_request(body)).await.unwrap();

        assert_eq!(response.status(), StatusCode::OK);

        let resp: BatchClaimResponse = parse_body(response).await;
        assert_eq!(resp.created, 0);
        assert_eq!(resp.failed, 0);
        assert!(resp.results.is_empty());
    }

    // ==================================================================
    // TEST 2: Single valid claim creates successfully
    // ==================================================================

    #[tokio::test]
    async fn test_single_valid_claim_creates_successfully() {
        let state = test_state();
        let router = test_router(state.clone());

        let body = serde_json::json!({
            "claims": [
                { "content": "The Earth orbits the Sun", "truth_value": 0.95 }
            ]
        });

        let response = router.oneshot(batch_request(body)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let resp: BatchClaimResponse = parse_body(response).await;
        assert_eq!(resp.created, 1);
        assert_eq!(resp.failed, 0);
        assert_eq!(resp.results.len(), 1);
        assert!(resp.results[0].claim_id.is_some());
        assert!(resp.results[0].error.is_none());
        assert_eq!(resp.results[0].index, 0);

        // Verify claim is in the store
        let store = state.claim_store.read().await;
        let claim_id = resp.results[0].claim_id.unwrap();
        assert!(store.contains_key(&claim_id));
        let stored = store.get(&claim_id).unwrap();
        assert_eq!(stored.content, "The Earth orbits the Sun");
        assert!((stored.truth_value.value() - 0.95).abs() < f64::EPSILON);
    }

    // ==================================================================
    // TEST 3: Multiple valid claims all succeed
    // ==================================================================

    #[tokio::test]
    async fn test_multiple_valid_claims_all_succeed() {
        let state = test_state();
        let router = test_router(state.clone());

        let body = serde_json::json!({
            "claims": [
                { "content": "Claim A", "truth_value": 0.6 },
                { "content": "Claim B", "truth_value": 0.7 },
                { "content": "Claim C" }
            ]
        });

        let response = router.oneshot(batch_request(body)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let resp: BatchClaimResponse = parse_body(response).await;
        assert_eq!(resp.created, 3);
        assert_eq!(resp.failed, 0);
        assert_eq!(resp.results.len(), 3);

        // All should have claim_ids and no errors
        for (i, result) in resp.results.iter().enumerate() {
            assert_eq!(result.index, i);
            assert!(result.claim_id.is_some(), "Item {} should have claim_id", i);
            assert!(result.error.is_none(), "Item {} should have no error", i);
        }

        // The third claim (no truth_value) should default to 0.5
        let store = state.claim_store.read().await;
        let third_id = resp.results[2].claim_id.unwrap();
        let third_claim = store.get(&third_id).unwrap();
        assert!(
            (third_claim.truth_value.value() - 0.5).abs() < f64::EPSILON,
            "Missing truth_value should default to 0.5"
        );

        // Verify all three are in the store
        assert_eq!(store.len(), 3);
    }

    // ==================================================================
    // TEST 4: Batch exceeding MAX_BATCH_SIZE returns 400
    // ==================================================================

    #[tokio::test]
    async fn test_batch_exceeding_max_size_returns_400() {
        let state = test_state();
        let router = test_router(state);

        // Create 101 claims (exceeds MAX_BATCH_SIZE of 100)
        let claims: Vec<serde_json::Value> = (0..101)
            .map(|i| {
                serde_json::json!({
                    "content": format!("Claim number {}", i),
                    "truth_value": 0.5
                })
            })
            .collect();

        let body = serde_json::json!({ "claims": claims });
        let response = router.oneshot(batch_request(body)).await.unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    // ==================================================================
    // TEST 5: Invalid truth value (> 1.0) reported as per-item error
    // ==================================================================

    #[tokio::test]
    async fn test_invalid_truth_value_reported_as_per_item_error() {
        let state = test_state();
        let router = test_router(state);

        let body = serde_json::json!({
            "claims": [
                { "content": "Invalid claim", "truth_value": 1.5 }
            ]
        });

        let response = router.oneshot(batch_request(body)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let resp: BatchClaimResponse = parse_body(response).await;
        assert_eq!(resp.created, 0);
        assert_eq!(resp.failed, 1);
        assert_eq!(resp.results.len(), 1);
        assert!(resp.results[0].claim_id.is_none());
        assert!(resp.results[0].error.is_some());
        assert!(
            resp.results[0]
                .error
                .as_ref()
                .unwrap()
                .contains("out of bounds"),
            "Error should mention out of bounds, got: {}",
            resp.results[0].error.as_ref().unwrap()
        );
    }

    // ==================================================================
    // TEST 6: Empty content string reported as per-item error
    // ==================================================================

    #[tokio::test]
    async fn test_empty_content_reported_as_per_item_error() {
        let state = test_state();
        let router = test_router(state);

        let body = serde_json::json!({
            "claims": [
                { "content": "", "truth_value": 0.5 }
            ]
        });

        let response = router.oneshot(batch_request(body)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let resp: BatchClaimResponse = parse_body(response).await;
        assert_eq!(resp.created, 0);
        assert_eq!(resp.failed, 1);
        assert!(resp.results[0].claim_id.is_none());
        assert!(resp.results[0].error.is_some());
        assert!(
            resp.results[0].error.as_ref().unwrap().contains("empty"),
            "Error should mention empty content, got: {}",
            resp.results[0].error.as_ref().unwrap()
        );
    }

    // ==================================================================
    // TEST 7: Content exceeding length limit reported as per-item error
    // ==================================================================

    #[tokio::test]
    async fn test_content_exceeding_length_limit_reported_as_per_item_error() {
        let state = test_state();
        let router = test_router(state);

        let oversized_content = "x".repeat(MAX_CLAIM_CONTENT_LENGTH + 1);
        let body = serde_json::json!({
            "claims": [
                { "content": oversized_content, "truth_value": 0.5 }
            ]
        });

        let response = router.oneshot(batch_request(body)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let resp: BatchClaimResponse = parse_body(response).await;
        assert_eq!(resp.created, 0);
        assert_eq!(resp.failed, 1);
        assert!(resp.results[0].claim_id.is_none());
        assert!(resp.results[0].error.is_some());
        assert!(
            resp.results[0].error.as_ref().unwrap().contains("too long"),
            "Error should mention content too long, got: {}",
            resp.results[0].error.as_ref().unwrap()
        );
    }

    // ==================================================================
    // TEST 8: Mixed valid/invalid items: valid ones succeed, invalid get errors
    // ==================================================================

    #[tokio::test]
    async fn test_mixed_valid_invalid_items_partial_success() {
        let state = test_state();
        let router = test_router(state.clone());

        let body = serde_json::json!({
            "claims": [
                { "content": "Valid claim one", "truth_value": 0.8 },
                { "content": "", "truth_value": 0.5 },
                { "content": "Valid claim two", "truth_value": 0.3 },
                { "content": "Bad truth", "truth_value": -0.1 },
                { "content": "Valid claim three" }
            ]
        });

        let response = router.oneshot(batch_request(body)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let resp: BatchClaimResponse = parse_body(response).await;
        assert_eq!(resp.created, 3);
        assert_eq!(resp.failed, 2);
        assert_eq!(resp.results.len(), 5);

        // Results should be in original index order
        for (i, result) in resp.results.iter().enumerate() {
            assert_eq!(result.index, i, "Result index should match position");
        }

        // Index 0: valid
        assert!(resp.results[0].claim_id.is_some());
        assert!(resp.results[0].error.is_none());

        // Index 1: invalid (empty content)
        assert!(resp.results[1].claim_id.is_none());
        assert!(resp.results[1].error.is_some());

        // Index 2: valid
        assert!(resp.results[2].claim_id.is_some());
        assert!(resp.results[2].error.is_none());

        // Index 3: invalid (negative truth value)
        assert!(resp.results[3].claim_id.is_none());
        assert!(resp.results[3].error.is_some());

        // Index 4: valid (default truth value)
        assert!(resp.results[4].claim_id.is_some());
        assert!(resp.results[4].error.is_none());

        // Verify only valid claims are in the store
        let store = state.claim_store.read().await;
        assert_eq!(store.len(), 3);
    }

    // ==================================================================
    // ADDITIONAL EDGE CASE TESTS
    // ==================================================================

    #[tokio::test]
    async fn test_nan_truth_value_rejected() {
        // NaN cannot be represented in JSON, so we test the validation function directly
        let item = BatchClaimItem {
            content: "Test claim".to_string(),
            truth_value: Some(f64::NAN),
        };
        let result = validate_batch_item(&item);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("finite"));
    }

    #[tokio::test]
    async fn test_infinity_truth_value_rejected() {
        let item = BatchClaimItem {
            content: "Test claim".to_string(),
            truth_value: Some(f64::INFINITY),
        };
        let result = validate_batch_item(&item);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("finite"));
    }

    #[tokio::test]
    async fn test_whitespace_only_content_rejected() {
        let state = test_state();
        let router = test_router(state);

        let body = serde_json::json!({
            "claims": [
                { "content": "   \n\t  ", "truth_value": 0.5 }
            ]
        });

        let response = router.oneshot(batch_request(body)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let resp: BatchClaimResponse = parse_body(response).await;
        assert_eq!(resp.created, 0);
        assert_eq!(resp.failed, 1);
        assert!(resp.results[0].error.as_ref().unwrap().contains("empty"));
    }

    #[tokio::test]
    async fn test_exact_max_batch_size_succeeds() {
        let state = test_state();
        let router = test_router(state);

        // Exactly 100 claims should succeed (boundary test)
        let claims: Vec<serde_json::Value> = (0..100)
            .map(|i| {
                serde_json::json!({
                    "content": format!("Claim {}", i),
                    "truth_value": 0.5
                })
            })
            .collect();

        let body = serde_json::json!({ "claims": claims });
        let response = router.oneshot(batch_request(body)).await.unwrap();

        assert_eq!(response.status(), StatusCode::OK);

        let resp: BatchClaimResponse = parse_body(response).await;
        assert_eq!(resp.created, 100);
        assert_eq!(resp.failed, 0);
    }

    #[tokio::test]
    async fn test_truth_value_boundary_zero_succeeds() {
        let item = BatchClaimItem {
            content: "Boundary test".to_string(),
            truth_value: Some(0.0),
        };
        assert!(validate_batch_item(&item).is_ok());
    }

    #[tokio::test]
    async fn test_truth_value_boundary_one_succeeds() {
        let item = BatchClaimItem {
            content: "Boundary test".to_string(),
            truth_value: Some(1.0),
        };
        assert!(validate_batch_item(&item).is_ok());
    }

    // ==================================================================
    // AUTH / MIDDLEWARE INTEGRATION TESTS
    // ==================================================================

    /// Test that POST /api/v1/claims/batch without signature headers
    /// returns 401 when routed through the full production middleware stack.
    ///
    /// The batch endpoint is a protected (write) route. `bearer_auth_middleware`
    /// middleware rejects requests that lack the X-Signature, X-Public-Key,
    /// and X-Timestamp headers before the handler is ever invoked.
    #[tokio::test]
    async fn test_batch_without_signature_returns_401() {
        let state = test_state();
        // Use the full production router (includes bearer_auth_middleware)
        let router = crate::routes::create_router(state);

        let body = serde_json::json!({
            "claims": [
                { "content": "A claim", "truth_value": 0.6 }
            ]
        });

        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/claims/batch")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_string(&body).unwrap()))
            .unwrap();

        let response = router.oneshot(request).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "Batch create without signature headers must return 401"
        );
    }

    // ==================================================================
    // EVENT PUBLISHING TESTS
    // ==================================================================

    /// INVERTED. This test asserted that two `ClaimSubmitted` events were
    /// published for two valid items. They were, and every one of them named a
    /// claim id that no `claims` row ever carried, because this handler's only
    /// persistence is `AppState::claim_store`. The handler no longer publishes;
    /// see step 4 of its body. The creation half of the assertion is kept
    /// unchanged and is the point: the fix must stop the announcement without
    /// stopping the import.
    ///
    /// This module is not compiled (see the header above), so the live assertion
    /// of the same property is `tests/batch_publish_test.rs`.
    #[tokio::test]
    async fn test_batch_publishes_no_events_because_it_persists_no_claims() {
        let state = test_state();
        let router = test_router(state.clone());

        // 2 valid + 1 invalid = 2 created, 0 events
        let body = serde_json::json!({
            "claims": [
                { "content": "Valid claim A", "truth_value": 0.6 },
                { "content": "", "truth_value": 0.5 },
                { "content": "Valid claim B", "truth_value": 0.8 }
            ]
        });

        let response = router.oneshot(batch_request(body)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let resp: BatchClaimResponse = parse_body(response).await;
        assert_eq!(resp.created, 2);
        assert_eq!(resp.failed, 1);

        // The import succeeded and announced nothing.
        assert_eq!(
            state.event_bus.history_size(),
            0,
            "a batch-imported claim has no `claims` row, so announcing it sends an \
             id the fan-out cannot make a tenancy decision about"
        );
    }

    /// Test that no events are published when all items in the batch fail validation.
    #[tokio::test]
    async fn test_batch_no_events_when_all_fail() {
        let state = test_state();
        let router = test_router(state.clone());

        let body = serde_json::json!({
            "claims": [
                { "content": "", "truth_value": 0.5 },
                { "content": "ok", "truth_value": 2.0 }
            ]
        });

        let response = router.oneshot(batch_request(body)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let resp: BatchClaimResponse = parse_body(response).await;
        assert_eq!(resp.created, 0);
        assert_eq!(resp.failed, 2);

        assert_eq!(
            state.event_bus.history_size(),
            0,
            "No events should be published when all batch items fail"
        );
    }

    // ==================================================================
    // ADDITIONAL INTEGRATION EDGE CASES
    // ==================================================================

    /// Test that a request with a malformed JSON body (missing "claims" field)
    /// returns a 422 Unprocessable Entity, since Axum cannot deserialize
    /// the body into BatchClaimRequest.
    #[tokio::test]
    async fn test_batch_malformed_body_missing_claims_field() {
        let state = test_state();
        let router = test_router(state);

        // JSON body without the required "claims" field
        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/claims/batch")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"not_claims": []}"#))
            .unwrap();

        let response = router.oneshot(request).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "Missing 'claims' field should fail deserialization with 422"
        );
    }

    /// Test that a request with a non-JSON body returns a 415 or 422 error.
    #[tokio::test]
    async fn test_batch_non_json_body_rejected() {
        let state = test_state();
        let router = test_router(state);

        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/claims/batch")
            .header("content-type", "text/plain")
            .body(Body::from("this is not json"))
            .unwrap();

        let response = router.oneshot(request).await.unwrap();
        // Axum rejects non-JSON content types for Json<T> extractors
        let status = response.status();
        assert!(
            status == StatusCode::UNSUPPORTED_MEDIA_TYPE
                || status == StatusCode::UNPROCESSABLE_ENTITY
                || status == StatusCode::BAD_REQUEST,
            "Non-JSON body should be rejected, got {}",
            status
        );
    }

    /// Test that all created claims in a batch are independently stored
    /// with unique IDs and correct content.
    #[tokio::test]
    async fn test_batch_claims_stored_with_correct_content() {
        let state = test_state();
        let router = test_router(state.clone());

        let body = serde_json::json!({
            "claims": [
                { "content": "Alpha claim", "truth_value": 0.1 },
                { "content": "Beta claim", "truth_value": 0.9 }
            ]
        });

        let response = router.oneshot(batch_request(body)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let resp: BatchClaimResponse = parse_body(response).await;
        assert_eq!(resp.created, 2);

        let store = state.claim_store.read().await;

        // Verify each claim's content matches what was submitted
        let alpha_id = resp.results[0].claim_id.unwrap();
        let beta_id = resp.results[1].claim_id.unwrap();

        assert_ne!(alpha_id, beta_id, "Each batch claim must get a unique ID");

        let alpha = store.get(&alpha_id).unwrap();
        assert_eq!(alpha.content, "Alpha claim");
        assert!((alpha.truth_value.value() - 0.1).abs() < f64::EPSILON);

        let beta = store.get(&beta_id).unwrap();
        assert_eq!(beta.content, "Beta claim");
        assert!((beta.truth_value.value() - 0.9).abs() < f64::EPSILON);
    }

    /// Test that the oversized batch rejection happens BEFORE any claims
    /// are stored, preventing partial writes from an invalid request.
    #[tokio::test]
    async fn test_oversized_batch_stores_nothing() {
        let state = test_state();
        let router = test_router(state.clone());

        let claims: Vec<serde_json::Value> = (0..101)
            .map(|i| {
                serde_json::json!({
                    "content": format!("Claim {}", i),
                    "truth_value": 0.5
                })
            })
            .collect();

        let body = serde_json::json!({ "claims": claims });
        let response = router.oneshot(batch_request(body)).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        // Verify that no claims leaked into the store
        let store = state.claim_store.read().await;
        assert_eq!(
            store.len(),
            0,
            "Oversized batch rejection must not store any claims"
        );
    }
}

#[cfg(test)]
mod item_decoding_tests {
    use super::batch_item_to_create_request;
    use serde_json::json;
    use uuid::Uuid;

    #[test]
    fn a_legacy_item_gets_the_callers_agent_and_its_truth_value() {
        let caller = Uuid::new_v4();
        let req = batch_item_to_create_request(json!({"content": "c", "truth_value": 0.6}), caller)
            .expect("legacy shape decodes");
        assert_eq!(req.agent_id, caller);
        assert_eq!(req.initial_truth, Some(0.6));
        assert_eq!(req.content, "c");
        assert!(!req.if_not_exists);
    }

    #[test]
    fn an_explicit_agent_and_every_single_claim_field_pass_through() {
        let caller = Uuid::new_v4();
        let named = Uuid::new_v4();
        let trace = Uuid::new_v4();
        let evidence = Uuid::new_v4();
        let group = Uuid::new_v4();
        let parent = Uuid::new_v4();
        let content_hash = "a".repeat(64);
        let req = batch_item_to_create_request(
            json!({
                "content": "c", "agent_id": named, "initial_truth": 0.7, "trace_id": trace,
                "content_hash": content_hash,
                "properties": {"source_uri": "doi:10.1/x", "page": 3},
                "evidence_id": evidence,
                "privacy_tier": "fully_private",
                "group_id": group,
                "encrypted_content": "ciphertext-base64",
                "encryption_epoch": 2,
                "labels": ["a", "b"], "if_not_exists": true,
                "derived_from": {"claim_id": parent, "method": "decompose_claims"},
                "visibility": "public"
            }),
            caller,
        )
        .expect("full shape decodes");
        // Destructuring with no `..` makes this exhaustive at compile time: a
        // field added to `CreateClaimRequest` later fails to compile here
        // until this test is updated to cover it, so "every single claim
        // field" can't quietly go false again.
        let crate::routes::claims::CreateClaimRequest {
            content,
            agent_id,
            trace_id,
            initial_truth,
            content_hash: got_content_hash,
            properties,
            evidence_id,
            privacy_tier,
            group_id,
            encrypted_content,
            encryption_epoch,
            labels,
            if_not_exists,
            derived_from,
            visibility,
        } = req;
        // docs/tenancy/claim-visibility-controls.md: a batch item carries its
        // visibility to `create_claim_core` too.
        assert_eq!(visibility.as_deref(), Some("public"));
        assert_eq!(content, "c");
        assert_eq!(agent_id, named, "an item that names an author keeps it");
        assert_eq!(initial_truth, Some(0.7));
        assert_eq!(trace_id, Some(trace));
        assert_eq!(got_content_hash, Some(content_hash));
        assert_eq!(
            properties,
            Some(json!({"source_uri": "doi:10.1/x", "page": 3}))
        );
        assert_eq!(evidence_id, Some(evidence));
        // The retired tier still DECODES and reaches `create_claim_core`, which
        // refuses that item (backlog 900c2cb0): dropping it here would turn a
        // sealed-create request into a plaintext claim.
        assert_eq!(privacy_tier, Some("fully_private".to_string()));
        assert_eq!(group_id, Some(group));
        assert_eq!(encrypted_content, Some("ciphertext-base64".to_string()));
        assert_eq!(encryption_epoch, Some(2));
        assert_eq!(labels, vec!["a".to_string(), "b".to_string()]);
        assert!(if_not_exists);
        // #561 (U041) added `derived_from`; a batch item carries it to
        // `create_claim_core` like every other single-claim field.
        let derived_from = derived_from.expect("derived_from passes through");
        assert_eq!(derived_from.claim_id, parent);
        assert_eq!(derived_from.method, "decompose_claims");
    }

    #[test]
    fn both_truth_keys_is_refused() {
        let err = batch_item_to_create_request(
            json!({"content": "c", "truth_value": 0.6, "initial_truth": 0.6}),
            Uuid::new_v4(),
        )
        .err()
        .expect("ambiguous truth is an error");
        assert!(
            err.contains("truth_value") && err.contains("initial_truth"),
            "{err}"
        );
    }

    #[test]
    fn a_non_object_item_is_refused() {
        let err = batch_item_to_create_request(json!("just a string"), Uuid::new_v4())
            .err()
            .expect("non-object is an error");
        assert!(err.contains("JSON object"), "{err}");
    }

    #[test]
    fn a_missing_content_is_refused_by_the_shared_request_type() {
        let err = batch_item_to_create_request(json!({"truth_value": 0.5}), Uuid::new_v4())
            .err()
            .expect("content is required by CreateClaimRequest");
        assert!(err.contains("content"), "{err}");
    }

    #[test]
    fn a_malformed_agent_id_is_refused_not_replaced() {
        let caller = Uuid::new_v4();
        let err = batch_item_to_create_request(json!({"content": "c", "agent_id": "nope"}), caller)
            .err()
            .expect("a present-but-invalid agent_id must not fall back to the caller");
        assert!(err.contains("invalid batch item"), "{err}");
    }
}
