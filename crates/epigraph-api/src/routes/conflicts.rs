//! Conflict resolution pipeline endpoints (ported from MCP tools).
//!
//! ## Endpoints
//!
//! - `GET  /api/v1/conflicts/scan`               - Scan for high-conflict claim pairs
//! - `POST /api/v1/conflicts/classify`            - Classify a conflict between two claims
//! - `POST /api/v1/conflicts/:a/:b/resolve`       - Resolve a conflict between two claims
//! - `GET  /api/v1/conflicts/silence-check`       - Check for suspiciously silent frames
//! - `POST /api/v1/conflicts/:a/:b/counterfactuals` - Generate counterfactual scenarios
//! - `GET  /api/v1/conflicts/:a/:b/counterfactuals` - Read stored counterfactuals
//! - `GET  /api/v1/learning-events`               - List learning events from resolutions

#[cfg(feature = "db")]
use axum::{
    extract::{Path, Query, State},
    Json,
};
#[cfg(feature = "db")]
use serde::{Deserialize, Serialize};
#[cfg(feature = "db")]
use uuid::Uuid;

#[cfg(feature = "db")]
use crate::errors::ApiError;
use crate::middleware::bearer::ViewerExtractor;
#[cfg(feature = "db")]
use crate::state::AppState;

// ── Request / Response types ──

#[cfg(feature = "db")]
#[derive(Debug, Deserialize)]
pub struct ScanConflictsQuery {
    pub min_k: Option<f64>,
    pub frame_id: Option<Uuid>,
    pub limit: Option<i64>,
}

#[cfg(feature = "db")]
#[derive(Debug, Serialize)]
pub struct ConflictScanResponse {
    pub high_conflict: Vec<serde_json::Value>,
    pub silence_alarms: Vec<serde_json::Value>,
}

#[cfg(feature = "db")]
#[derive(Debug, Deserialize)]
pub struct ClassifyConflictRequest {
    pub claim_a_id: Uuid,
    pub claim_b_id: Uuid,
}

#[cfg(feature = "db")]
#[derive(Debug, Deserialize)]
pub struct ResolveConflictRequest {
    pub winner_id: Uuid,
    /// The decision and its reasons, in words: the text and the reasoning of
    /// the resolution claim.
    pub resolution: String,
    /// What the resolver relied on, kept as the claim's evidence. Absent: the
    /// words of `resolution`.
    #[serde(default)]
    pub evidence: Option<String>,
    pub lesson: Option<String>,
}

#[cfg(feature = "db")]
#[derive(Debug, Deserialize)]
pub struct GenerateCounterfactualsRequest {
    pub scenario_a: serde_json::Value,
    pub scenario_b: serde_json::Value,
    pub discriminating_tests: Option<serde_json::Value>,
}

#[cfg(feature = "db")]
#[derive(Debug, Deserialize)]
pub struct LearningEventsQuery {
    pub challenge_id: Option<Uuid>,
    pub claim_id: Option<Uuid>,
    pub search: Option<String>,
    pub limit: Option<i64>,
}

// ── Handlers ──

/// Frames the two silence scans read (`scan_conflicts`, `silence_check`), in
/// frame-id order. Was an unordered `FROM frames f LIMIT 100`.
#[cfg(feature = "db")]
const SILENCE_SCAN_FRAME_LIMIT: i64 = 100;

/// GET /api/v1/conflicts/scan - Scan for high-conflict claim pairs.
///
/// Read as the caller, on one viewer-stamped connection. `high_conflict` lists
/// only claims, and counts only BBAs, that the caller may read. The frame
/// densities behind `silence_alarms` are read on the same connection, so row
/// security scopes their counts to the same caller.
#[cfg(feature = "db")]
pub async fn scan_conflicts(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Query(params): Query<ScanConflictsQuery>,
) -> Result<Json<ConflictScanResponse>, ApiError> {
    let min_k = params.min_k.unwrap_or(0.3);
    let limit = params.limit.unwrap_or(20).clamp(1, 100);

    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "scan_conflicts",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    // Scan for high-conflict claims via mass_functions
    let high_conflict: Vec<serde_json::Value> =
        epigraph_db::ConflictDensityRepository::high_conflict_claims(
            &mut *read, &viewer, min_k, limit,
        )
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("Failed to scan conflicts: {e}"),
        })?
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "claim_id": r.claim_id,
                "frame_id": r.frame_id,
                "max_k": r.max_k,
                "bba_count": r.bba_count,
                "content": r.content,
            })
        })
        .collect();

    // Scan for silence alarms. `contradicts_edges` counts distinct claim pairs
    // joined by a live contradicts/refutes edge (see `ConflictDensityRepository`).
    let frame_densities: Vec<epigraph_db::FrameConflictDensity> =
        epigraph_db::ConflictDensityRepository::scan(&mut *read, SILENCE_SCAN_FRAME_LIMIT)
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("Failed to scan frame densities: {e}"),
            })?;

    let silence_alarms: Vec<serde_json::Value> = frame_densities
        .iter()
        .filter(|fd| fd.total_claims >= 20 && fd.distinct_sources >= 2)
        .filter(|fd| {
            let rate = if fd.total_claims > 0 {
                fd.contradicts_edges as f64 / fd.total_claims as f64
            } else {
                0.0
            };
            rate < 0.02
        })
        .map(|fd| {
            serde_json::json!({
                "frame_id": fd.frame_id,
                "frame_name": fd.frame_name,
                "total_claims": fd.total_claims,
                "contradicts_edges": fd.contradicts_edges,
                "distinct_sources": fd.distinct_sources,
            })
        })
        .collect();

    Ok(Json(ConflictScanResponse {
        high_conflict,
        silence_alarms,
    }))
}

/// POST /api/v1/conflicts/classify - Classify the conflict between two claims.
#[cfg(feature = "db")]
pub async fn classify_conflict(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Json(request): Json<ClassifyConflictRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // A connection stamped with THIS viewer's tenancy context, rather than a
    // checkout from the raw pool. Both reads below then run on it, so the
    // in-query `$V` predicate and the session GUCs migration 077's policies
    // read are populated from the same `Viewer` value — which is the property
    // that stops rows disappearing from their own owners once step 11d points
    // DATABASE_URL at `epigraph_app`.
    //
    // `read_as` and not `acquire_as`: the latter hard-refuses
    // `EPIGRAPH_SESSION_GUC_MODE=transaction`, the pooler fallback
    // `bin/server.rs` already advertises to operators.
    //
    // THE ERROR SHAPE IS PART OF THE TEMPLATE. `read_as`'s refusal reason is a
    // paragraph of internal design prose aimed at whoever mis-built the
    // `AppState` — correct for an operator's log line, wrong for a response
    // body, which `errors.rs` serialises verbatim into `{"message": …}`. It is
    // logged in full and answered with an opaque message. Every converted site
    // should copy this shape rather than `format!`-ing the DbError into the
    // response.
    let mut conn = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "classify_conflict",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    // Fetch both claims
    let claim_a =
        epigraph_db::ClaimRepository::get_by_id_conn(&mut conn, &viewer, request.claim_a_id.into())
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("Failed to fetch claim A: {e}"),
            })?
            .ok_or(ApiError::NotFound {
                entity: "claim".into(),
                id: request.claim_a_id.to_string(),
            })?;

    let claim_b =
        epigraph_db::ClaimRepository::get_by_id_conn(&mut conn, &viewer, request.claim_b_id.into())
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("Failed to fetch claim B: {e}"),
            })?
            .ok_or(ApiError::NotFound {
                entity: "claim".into(),
                id: request.claim_b_id.to_string(),
            })?;

    // Read-only, so an un-committed transaction arm would merely roll back —
    // but finishing explicitly returns the connection without a wasted round
    // trip under `SessionGucMode::Transaction`.
    // The commit arm gets the SAME shape as the acquire arm above. It used to
    // `format!` the `DbError` into the response body — the one thing the
    // comment 30 lines up tells every converted site not to do — and emitted no
    // log line at all, so an operator got nothing and the client got the driver
    // text. Corrected in PR-26 alongside the copy in `routes/lineage.rs`,
    // because two copies of a template that disagree is itself the finding.
    conn.commit().await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "classify_conflict",
            "could not finish a viewer-stamped read"
        );
        ApiError::InternalError {
            message: "Failed to finish the scoped read".to_string(),
        }
    })?;

    // Basic classification based on truth values and content
    let truth_diff = (claim_a.truth_value.value() - claim_b.truth_value.value()).abs();
    let conflict_type = if truth_diff > 0.5 {
        "strong_contradiction"
    } else if truth_diff > 0.2 {
        "moderate_disagreement"
    } else {
        "minor_tension"
    };

    Ok(Json(serde_json::json!({
        "claim_a": {
            "id": request.claim_a_id,
            "content": claim_a.content,
            "truth_value": claim_a.truth_value.value(),
        },
        "claim_b": {
            "id": request.claim_b_id,
            "content": claim_b.content,
            "truth_value": claim_b.truth_value.value(),
        },
        "conflict_type": conflict_type,
        "truth_difference": truth_diff,
    })))
}

/// `404` unless `viewer` can read every claim of `ids`: an unreadable claim
/// answers exactly as a missing one (ruling R-CH1b).
#[cfg(feature = "db")]
async fn require_readable_claims(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::Viewer,
    ids: [Uuid; 2],
) -> Result<(), ApiError> {
    let readable = epigraph_db::ClaimRepository::visible_claim_ids(&mut *conn, viewer, &ids)
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("Failed to read the conflicting claims: {e}"),
        })?;
    match ids.into_iter().find(|id| !readable.contains(id)) {
        None => Ok(()),
        Some(hidden) => Err(ApiError::NotFound {
            entity: "claim".to_string(),
            id: hidden.to_string(),
        }),
    }
}

/// The refusal for a caller that may not settle a challenge on the losing claim.
#[cfg(feature = "db")]
const RESOLVE_NOT_CLAIM_WRITER: &str = "resolving a conflict accepts a challenge on the losing \
     claim, which only a writer of that claim's owning group may do; nothing was written";

/// POST /api/v1/conflicts/:a/:b/resolve - Resolve a conflict.
///
/// Writes a resolution CLAIM, authored by the caller, that says the decision
/// (`docs/architecture/resolutions-are-claims.md`). The first resolution of a
/// pair, in either order, also files a `contradicting_evidence` challenge on
/// the losing claim and accepts it. A later one leaves the first alone and
/// files a pending challenge on its claim, and on every other resolution of the
/// pair that is still undecided; the answer's `state` is then `pending`, and
/// `challenges_resolution_ids` names the claims challenged. The
/// lesson, when one is given, and `conflict.resolved` go with it, on
/// ONE transaction stamped with the caller's viewer. The caller is the
/// challenger and the resolver (migration 170 fixes both to the session
/// principal), and the acceptance goes through `epigraph_resolve_challenge`,
/// which admits only a writer of the losing claim's owning group (ruling R-3).
/// `claims:admin` is required as well and does not replace that authority.
///
/// The claim, the challenge and the lesson commit together or not at all;
/// the event is best-effort under a savepoint.
///
/// # Errors
/// - 400: a claim paired with itself, or a `winner_id` that is neither claim
/// - 403: no `claims:admin`, an elevated (read-only) request, or a caller that
///   does not write the losing claim's owning group; a resolution kept where
///   the other claim may be unreadable whose words give that claim's id
/// - 404: a claim that does not exist or that the caller cannot read
#[cfg(feature = "db")]
pub async fn resolve_conflict(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Path((claim_a_id, claim_b_id)): Path<(Uuid, Uuid)>,
    Json(request): Json<ResolveConflictRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    use epigraph_db::repos::challenge::ChallengeAdmission;

    let auth = auth_ctx
        .ok_or(ApiError::Unauthorized {
            reason: "resolve_conflict requires authentication".into(),
        })?
        .0;
    crate::middleware::scopes::check_scopes(&auth, &["claims:admin"])?;
    let Some(caller) = viewer.principal() else {
        return Err(ApiError::Forbidden {
            reason: "resolving a conflict needs an authenticated resolver".to_string(),
        });
    };
    if claim_a_id == claim_b_id {
        return Err(ApiError::ValidationError {
            field: "claim_b_id".to_string(),
            reason: "a conflict is between two different claims".to_string(),
        });
    }
    let loser_id = if request.winner_id == claim_a_id {
        claim_b_id
    } else if request.winner_id == claim_b_id {
        claim_a_id
    } else {
        return Err(ApiError::ValidationError {
            field: "winner_id".to_string(),
            reason: "winner_id must be one of the two conflicting claims".to_string(),
        });
    };

    let mut tx = state.write_as(&viewer, "resolve_conflict").await?;
    require_readable_claims(&mut tx, &viewer, [claim_a_id, claim_b_id]).await?;
    let admission = epigraph_db::ChallengeRepository::admission_of(&mut *tx, &viewer, loser_id)
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("Failed to read the losing claim: {e}"),
        })?;
    if admission != Some(ChallengeAdmission::Insider) {
        return Err(ApiError::Forbidden {
            reason: RESOLVE_NOT_CLAIM_WRITER.to_string(),
        });
    }
    // The resolution files a challenge on the losing claim, which on a sealed
    // claim is for someone who can open it.
    epigraph_db::refuse_challenge_of_unopened_conn(&mut tx, loser_id, caller).await?;

    // The database decides again (077's WITH CHECK, 168's CR03): a membership
    // that ended since the read above is the same 403. A coded refusal of the
    // writer keeps its own 403 (`DbError::is_write_authority_refusal`).
    let write_failed = |what: &'static str| {
        move |e: epigraph_db::DbError| {
            if e.is_write_authority_refusal() || matches!(e, epigraph_db::DbError::Refused { .. }) {
                ApiError::from(e)
            } else if e.is_deadlock() {
                ApiError::Conflict {
                    reason: epigraph_db::DEADLOCK_RETRY.to_string(),
                }
            } else if crate::errors::db_is_insufficient_privilege(&e) {
                tracing::warn!(
                    target: "tenancy.scoped_write",
                    handler = "resolve_conflict",
                    claim = %loser_id,
                    error = %e,
                    "the database refused the resolution after the admission read admitted it"
                );
                ApiError::Forbidden {
                    reason: RESOLVE_NOT_CLAIM_WRITER.to_string(),
                }
            } else {
                ApiError::InternalError {
                    message: format!("Failed to {what}: {e}"),
                }
            }
        }
    };

    // One claim that says the decision, and, when this pair was resolved
    // before, one challenge on that earlier resolution's claim (backlog
    // 915dc064). The first resolution of a pair also files, and accepts, the
    // challenge on the losing claim.
    let resolved = epigraph_service::resolutions::resolve(
        &mut tx,
        &viewer,
        state.edge_signing_key(),
        caller,
        epigraph_db::ResolutionSubject::Conflict {
            a: claim_a_id,
            b: claim_b_id,
            winner: request.winner_id,
        },
        epigraph_service::resolutions::Decision {
            verdict: "accepted",
            reasoning: Some(&request.resolution),
            evidence: request.evidence.as_deref(),
            details: None,
        },
    )
    .await
    .map_err(write_failed("resolve the conflict"))?;
    let challenge_id = resolved.decided_challenge_id;

    if let Some(ref lesson) = request.lesson {
        epigraph_db::LearningEventRepository::insert(
            &mut *tx,
            challenge_id,
            Some(claim_a_id),
            Some(claim_b_id),
            &request.resolution,
            lesson,
            None,
        )
        .await
        .map_err(write_failed("record the lesson"))?;
    }

    epigraph_db::EventRepository::publish_or_log_conn(
        &mut tx,
        "conflict.resolved",
        Some(caller),
        &serde_json::json!({
            "claim_a_id": claim_a_id,
            "claim_b_id": claim_b_id,
            "winner_id": request.winner_id,
            "challenge_id": challenge_id,
            "resolution_claim_id": resolved.resolution_claim_id,
            "challenges_resolution_ids": resolved.challenges_resolution_ids,
        }),
    )
    .await;

    tx.commit().await.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit the resolution: {e}"),
    })?;

    Ok(Json(serde_json::json!({
        "challenge_id": challenge_id,
        "claim_a_id": claim_a_id,
        "claim_b_id": claim_b_id,
        "winner_id": request.winner_id,
        // A later resolution takes effect only if its challenge on the one in
        // force is accepted.
        "state": if resolved.challenges_resolution_ids.is_empty() { "accepted" } else { "pending" },
        "resolution_claim_id": resolved.resolution_claim_id,
        "challenges_resolution_ids": resolved.challenges_resolution_ids,
        "filed_challenge_ids": resolved.filed_challenge_ids,
    })))
}

/// GET /api/v1/conflicts/silence-check - Check for suspiciously silent frames.
///
/// Read on the caller's viewer-stamped connection, so row security scopes the
/// counts to the caller, as [`scan_conflicts`]'s `silence_alarms`.
#[cfg(feature = "db")]
pub async fn silence_check(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mut read = super::agents::scoped_read(&state, &viewer, "silence_check").await?;
    let frame_densities: Vec<epigraph_db::FrameConflictDensity> =
        epigraph_db::ConflictDensityRepository::scan(&mut *read, SILENCE_SCAN_FRAME_LIMIT)
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("Failed to scan frame densities: {e}"),
            })?;

    let alarms: Vec<serde_json::Value> = frame_densities
        .iter()
        .filter(|fd| fd.total_claims >= 20 && fd.distinct_sources >= 2)
        .filter(|fd| {
            let rate = if fd.total_claims > 0 {
                fd.contradicts_edges as f64 / fd.total_claims as f64
            } else {
                0.0
            };
            rate < 0.02
        })
        .map(|fd| {
            let rate = if fd.total_claims > 0 {
                fd.contradicts_edges as f64 / fd.total_claims as f64
            } else {
                0.0
            };
            serde_json::json!({
                "frame_id": fd.frame_id,
                "frame_name": fd.frame_name,
                "total_claims": fd.total_claims,
                "contradicts_edges": fd.contradicts_edges,
                "distinct_sources": fd.distinct_sources,
                "conflict_rate": rate,
                "alarm": "suspicious_silence",
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "alarms": alarms,
        "total": alarms.len(),
    })))
}

/// POST /api/v1/conflicts/:a/:b/counterfactuals - Store counterfactual scenarios.
///
/// Both claims must be readable by the caller; an unreadable one is the same
/// 404 as a missing one.
#[cfg(feature = "db")]
pub async fn store_counterfactuals(
    // `claims:write`, checked before the body is parsed (backlog f00d75ab).
    _scope: crate::middleware::bearer::RequireScopeWrite,
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Path((claim_a_id, claim_b_id)): Path<(Uuid, Uuid)>,
    Json(request): Json<GenerateCounterfactualsRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mut tx = state.write_as(&viewer, "store_counterfactuals").await?;
    require_readable_claims(&mut tx, &viewer, [claim_a_id, claim_b_id]).await?;
    let id = epigraph_db::CounterfactualRepository::store(
        &mut *tx,
        None,
        claim_a_id,
        claim_b_id,
        &request.scenario_a,
        &request.scenario_b,
        request.discriminating_tests.as_ref(),
    )
    .await
    .map_err(|e| {
        if e.is_write_authority_refusal() {
            ApiError::from(e)
        } else {
            ApiError::InternalError {
                message: format!("Failed to store counterfactuals: {e}"),
            }
        }
    })?;
    tx.commit().await.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit the counterfactuals: {e}"),
    })?;

    Ok(Json(serde_json::json!({
        "counterfactual_id": id,
        "claim_a_id": claim_a_id,
        "claim_b_id": claim_b_id,
    })))
}

/// GET /api/v1/conflicts/:a/:b/counterfactuals - Read stored counterfactuals.
///
/// Empty for a pair of which the caller cannot read both claims, as for a pair
/// with none stored.
#[cfg(feature = "db")]
pub async fn get_counterfactuals(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Path((claim_a_id, claim_b_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mut read = super::agents::scoped_read(&state, &viewer, "get_counterfactuals").await?;
    let rows = epigraph_db::CounterfactualRepository::get_for_claims(
        &mut *read, &viewer, claim_a_id, claim_b_id,
    )
    .await
    .map_err(|e| ApiError::InternalError {
        message: format!("Failed to fetch counterfactuals: {e}"),
    })?;

    Ok(Json(serde_json::json!({
        "counterfactuals": rows,
        "total": rows.len(),
    })))
}

/// GET /api/v1/learning-events - List learning events from resolutions.
///
/// Only events whose challenge and claims the caller can read.
#[cfg(feature = "db")]
pub async fn list_learning_events(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Query(params): Query<LearningEventsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let limit = params.limit.unwrap_or(50).clamp(1, 500);

    let mut read = super::agents::scoped_read(&state, &viewer, "list_learning_events").await?;
    let events = epigraph_db::LearningEventRepository::list(
        &mut *read,
        &viewer,
        params.challenge_id,
        params.claim_id,
        params.search.as_deref(),
        limit,
    )
    .await
    .map_err(|e| ApiError::InternalError {
        message: format!("Failed to list learning events: {e}"),
    })?;

    Ok(Json(serde_json::json!({
        "learning_events": events,
        "total": events.len(),
    })))
}
