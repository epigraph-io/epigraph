//! Perspective endpoints
//!
//! Public (GET):
//! - `GET /api/v1/perspectives` — list perspectives
//! - `GET /api/v1/perspectives/:id` — get perspective detail
//! - `GET /api/v1/agents/:id/perspectives` — list perspectives for an agent
//!
//! # Tenancy
//!
//! `list_perspectives`, `get_perspective` and `agent_perspectives` each read
//! through one viewer-stamped connection from [`AppState::read_as`].
//! `create_perspective` and `set_source_reliability` each write on one
//! caller-stamped transaction from [`AppState::write_as`].
//!
//! [`AppState::read_as`]: crate::AppState::read_as
//! [`AppState::write_as`]: crate::AppState::write_as
//!
//! Protected (POST):
//! - `POST /api/v1/perspectives` — create a perspective

use crate::errors::ApiError;
use crate::middleware::bearer::ViewerExtractor;
#[cfg(feature = "db")]
use crate::state::AppState;
#[cfg(feature = "db")]
use axum::extract::State;
use axum::{
    extract::{Path, Query},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

// =============================================================================
// REQUEST / RESPONSE TYPES
// =============================================================================

/// Request to create a new perspective
#[derive(Debug, Deserialize)]
pub struct CreatePerspectiveRequest {
    pub name: String,
    pub description: Option<String>,
    pub owner_agent_id: Option<Uuid>,
    #[serde(default = "default_perspective_type")]
    pub perspective_type: String,
    #[serde(default)]
    pub frame_ids: Vec<Uuid>,
    #[serde(default = "default_extraction_method")]
    pub extraction_method: String,
    #[serde(default = "default_confidence_calibration")]
    pub confidence_calibration: f64,
}

fn default_perspective_type() -> String {
    "analytical".to_string()
}

fn default_extraction_method() -> String {
    "ai_generated".to_string()
}

fn default_confidence_calibration() -> f64 {
    0.5
}

/// Request to set a perspective's source-reliability map — the frame-function lens:
/// evidence-type tag → α ∈ [0,1]. An empty map clears the override. Read at query
/// time by `epigraph_engine::belief_query::get_perspective_belief`.
#[derive(Debug, Deserialize)]
pub struct SetSourceReliabilityRequest {
    pub source_reliability: std::collections::HashMap<String, f64>,
}

/// Reject any reliability weight outside [0, 1] (or NaN) before it reaches the DB.
fn validate_reliability(map: &std::collections::HashMap<String, f64>) -> Result<(), ApiError> {
    for (tag, &alpha) in map {
        if alpha.is_nan() || !(0.0..=1.0).contains(&alpha) {
            return Err(ApiError::ValidationError {
                field: format!("source_reliability.{tag}"),
                reason: "reliability weight must be in [0, 1]".to_string(),
            });
        }
    }
    Ok(())
}

/// Response for a perspective
#[derive(Debug, Serialize)]
pub struct PerspectiveResponse {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub owner_agent_id: Option<Uuid>,
    pub perspective_type: Option<String>,
    pub frame_ids: Option<Vec<Uuid>>,
    pub extraction_method: Option<String>,
    pub confidence_calibration: Option<f64>,
    pub created_at: String,
}

/// Query parameters for listing perspectives
#[derive(Debug, Deserialize)]
pub struct ListPerspectivesQuery {
    #[serde(default = "default_limit")]
    pub limit: i64,
    #[serde(default)]
    pub offset: i64,
}

fn default_limit() -> i64 {
    50
}

// =============================================================================
// HANDLERS (db feature)
// =============================================================================

/// Create a new perspective
///
/// `POST /api/v1/perspectives`
///
/// The caller owns the perspective. The row and its best-effort PERSPECTIVE_OF
/// edge are written on one transaction stamped with the caller's viewer.
///
/// # Errors
/// 400 for a field outside its range or a reserved `perspective_type`; 403,
/// with nothing written, for an `owner_agent_id` that is not the caller.
#[cfg(feature = "db")]
pub async fn create_perspective(
    // `claims:write`, checked before the body is parsed (backlog f00d75ab).
    _scope: crate::middleware::bearer::RequireScopeWrite,
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Json(request): Json<CreatePerspectiveRequest>,
) -> Result<(StatusCode, Json<PerspectiveResponse>), ApiError> {
    if request.name.is_empty() || request.name.len() > 200 {
        return Err(ApiError::ValidationError {
            field: "name".to_string(),
            reason: "Name must be between 1 and 200 characters".to_string(),
        });
    }

    if !(0.0..=1.0).contains(&request.confidence_calibration) {
        return Err(ApiError::ValidationError {
            field: "confidence_calibration".to_string(),
            reason: "Must be in [0, 1]".to_string(),
        });
    }
    if let Some(reason) =
        epigraph_db::repos::perspective::reserved_perspective_type(&request.perspective_type)
    {
        return Err(ApiError::ValidationError {
            field: "perspective_type".to_string(),
            reason,
        });
    }

    let Some(owner) = viewer.principal() else {
        return Err(ApiError::Forbidden {
            reason: "a perspective needs an authenticated caller to own it".to_string(),
        });
    };
    if request.owner_agent_id.is_some_and(|named| named != owner) {
        return Err(ApiError::Forbidden {
            reason: "owner_agent_id is not the calling agent; a perspective is owned by its \
                     caller. Nothing was written"
                .to_string(),
        });
    }

    let mut tx = state.write_as(&viewer, "create_perspective").await?;
    let row = epigraph_db::PerspectiveRepository::create(
        &mut *tx,
        &request.name,
        request.description.as_deref(),
        Some(owner),
        Some(&request.perspective_type),
        &request.frame_ids,
        Some(&request.extraction_method),
        Some(request.confidence_calibration),
    )
    .await?;

    // The PERSPECTIVE_OF edge (perspective -> agent), best-effort.
    crate::routes::belief::create_edge_under_savepoint(
        &mut tx,
        state.edge_signing_key(),
        row.id,
        "perspective",
        owner,
        "agent",
        "PERSPECTIVE_OF",
        None,
    )
    .await?;
    tx.commit().await.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit the perspective: {e}"),
    })?;

    Ok((StatusCode::CREATED, Json(perspective_to_response(row))))
}

/// Set a perspective's source-reliability map (the frame-function lens). Merges into
/// `properties.source_reliability`; an empty map clears the override.
///
/// `PUT /api/v1/perspectives/:id/source-reliability`
///
/// Needs `claims:write` (the scope MCP `set_source_reliability` is mapped to)
/// and runs on a transaction stamped with the CALLER, so `perspectives`' row
/// security (migration 117's owner-scoped UPDATE) decides with the caller's
/// write authority (backlog 0f2f9ddb). It used to run on the unstamped
/// `db_pool` with no scope check: any authenticated token reached the UPDATE,
/// and on the application role that UPDATE has no writable set, so the route
/// could not succeed for the perspective's own owner either.
///
/// # Errors
/// 403 without `claims:write`, or for a perspective the caller can read but
/// not update; 404 for one that does not exist or that the caller cannot see.
/// Nothing is written on any of them.
#[cfg(feature = "db")]
pub async fn set_source_reliability(
    // `claims:write`, checked by the extractor BEFORE the body is parsed, so a
    // token without it is 403 even when its body would not deserialize (an
    // in-body check answered 422 there; issue #128, backlog f00d75ab).
    _scope: crate::middleware::bearer::RequireScopeWrite,
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(request): Json<SetSourceReliabilityRequest>,
) -> Result<StatusCode, ApiError> {
    validate_reliability(&request.source_reliability)?;

    let mut tx = state.write_as(&viewer, "set_source_reliability").await?;
    // Read the target through the VIEWER first, as MCP `set_source_reliability`
    // does: a perspective the caller cannot read is 404 by the viewer's own
    // predicate, whatever role the connection has.
    epigraph_db::PerspectiveRepository::get_by_id(&mut *tx, &viewer, id)
        .await?
        .ok_or_else(|| ApiError::NotFound {
            entity: "Perspective".to_string(),
            id: id.to_string(),
        })?;
    // `NotFound` (404) and `WriteRefused` (403) come back as errors; a count of
    // zero cannot, but it is refused rather than answered 204 if it ever does.
    let changed = epigraph_db::PerspectiveRepository::set_source_reliability_conn(
        &mut tx,
        id,
        &request.source_reliability,
    )
    .await?;
    if changed == 0 {
        return Err(ApiError::Forbidden {
            reason: format!(
                "perspective {id} is not writable by the caller: the update changed no row"
            ),
        });
    }
    tx.commit().await.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit the source-reliability update: {e}"),
    })?;
    Ok(StatusCode::NO_CONTENT)
}

/// List all perspectives
///
/// `GET /api/v1/perspectives`
#[cfg(feature = "db")]
pub async fn list_perspectives(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Query(params): Query<ListPerspectivesQuery>,
) -> Result<Json<Vec<PerspectiveResponse>>, ApiError> {
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "list_perspectives",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;
    let rows =
        epigraph_db::PerspectiveRepository::list(&mut *read, &viewer, params.limit, params.offset)
            .await?;

    Ok(Json(
        rows.into_iter().map(perspective_to_response).collect(),
    ))
}

/// Get a perspective by ID
///
/// `GET /api/v1/perspectives/:id`
#[cfg(feature = "db")]
pub async fn get_perspective(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<PerspectiveResponse>, ApiError> {
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "get_perspective",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;
    let row = epigraph_db::PerspectiveRepository::get_by_id(&mut *read, &viewer, id)
        .await?
        .ok_or(ApiError::NotFound {
            entity: "perspective".to_string(),
            id: id.to_string(),
        })?;

    Ok(Json(perspective_to_response(row)))
}

/// List perspectives for an agent
///
/// `GET /api/v1/agents/:id/perspectives`
#[cfg(feature = "db")]
pub async fn agent_perspectives(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(agent_id): Path<Uuid>,
    Query(params): Query<ListPerspectivesQuery>,
) -> Result<Json<Vec<PerspectiveResponse>>, ApiError> {
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "agent_perspectives",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;
    let rows = epigraph_db::PerspectiveRepository::list_by_agent(
        &mut *read,
        &viewer,
        agent_id,
        params.limit,
        params.offset,
    )
    .await?;

    Ok(Json(
        rows.into_iter().map(perspective_to_response).collect(),
    ))
}

#[cfg(feature = "db")]
fn perspective_to_response(row: epigraph_db::PerspectiveRow) -> PerspectiveResponse {
    PerspectiveResponse {
        id: row.id,
        name: row.name,
        description: row.description,
        owner_agent_id: row.owner_agent_id,
        perspective_type: row.perspective_type,
        frame_ids: row.frame_ids,
        extraction_method: row.extraction_method,
        confidence_calibration: row.confidence_calibration,
        created_at: row.created_at.to_rfc3339(),
    }
}

// =============================================================================
// HANDLERS (non-db stubs)
// =============================================================================

#[cfg(not(feature = "db"))]
pub async fn create_perspective(
    Json(request): Json<CreatePerspectiveRequest>,
) -> Result<(StatusCode, Json<PerspectiveResponse>), ApiError> {
    if request.name.is_empty() || request.name.len() > 200 {
        return Err(ApiError::ValidationError {
            field: "name".to_string(),
            reason: "Name must be between 1 and 200 characters".to_string(),
        });
    }

    Ok((
        StatusCode::CREATED,
        Json(PerspectiveResponse {
            id: Uuid::new_v4(),
            name: request.name,
            description: request.description,
            owner_agent_id: request.owner_agent_id,
            perspective_type: Some(request.perspective_type),
            frame_ids: Some(request.frame_ids),
            extraction_method: Some(request.extraction_method),
            confidence_calibration: Some(request.confidence_calibration),
            created_at: chrono::Utc::now().to_rfc3339(),
        }),
    ))
}

#[cfg(not(feature = "db"))]
pub async fn set_source_reliability(
    Path(_id): Path<Uuid>,
    Json(request): Json<SetSourceReliabilityRequest>,
) -> Result<StatusCode, ApiError> {
    validate_reliability(&request.source_reliability)?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(not(feature = "db"))]
pub async fn list_perspectives(
    Query(_params): Query<ListPerspectivesQuery>,
) -> Result<Json<Vec<PerspectiveResponse>>, ApiError> {
    Ok(Json(Vec::new()))
}

#[cfg(not(feature = "db"))]
pub async fn get_perspective(Path(id): Path<Uuid>) -> Result<Json<PerspectiveResponse>, ApiError> {
    Err(ApiError::NotFound {
        entity: "perspective".to_string(),
        id: id.to_string(),
    })
}

#[cfg(not(feature = "db"))]
pub async fn agent_perspectives(
    Path(_agent_id): Path<Uuid>,
    Query(_params): Query<ListPerspectivesQuery>,
) -> Result<Json<Vec<PerspectiveResponse>>, ApiError> {
    Ok(Json(Vec::new()))
}

// =============================================================================
// TESTS
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_perspective_request_defaults() {
        let req: CreatePerspectiveRequest = serde_json::from_str(r#"{"name":"test"}"#).unwrap();
        assert_eq!(req.name, "test");
        assert_eq!(req.perspective_type, "analytical");
        assert_eq!(req.extraction_method, "ai_generated");
        assert!((req.confidence_calibration - 0.5).abs() < f64::EPSILON);
        assert!(req.frame_ids.is_empty());
    }

    #[test]
    fn list_perspectives_query_defaults() {
        let q: ListPerspectivesQuery = serde_json::from_str("{}").unwrap();
        assert_eq!(q.limit, 50);
        assert_eq!(q.offset, 0);
    }

    #[test]
    fn set_source_reliability_request_parses() {
        let req: SetSourceReliabilityRequest = serde_json::from_str(
            r#"{"source_reliability":{"western_clinical":0.9,"ayurvedic_classical":0.15}}"#,
        )
        .unwrap();
        assert_eq!(req.source_reliability.len(), 2);
        assert!((req.source_reliability["western_clinical"] - 0.9).abs() < f64::EPSILON);
    }

    #[test]
    fn validate_reliability_rejects_out_of_range() {
        let bad = std::collections::HashMap::from([("western_clinical".to_string(), 1.5)]);
        match validate_reliability(&bad) {
            Err(ApiError::ValidationError { field, .. }) => {
                assert_eq!(field, "source_reliability.western_clinical");
            }
            other => panic!("expected ValidationError, got {other:?}"),
        }
    }

    #[test]
    fn validate_reliability_accepts_in_range_and_empty() {
        // Empty map is valid — it clears the override.
        assert!(validate_reliability(&std::collections::HashMap::new()).is_ok());
        let ok = std::collections::HashMap::from([
            ("a".to_string(), 0.0),
            ("b".to_string(), 1.0),
            ("c".to_string(), 0.42),
        ]);
        assert!(validate_reliability(&ok).is_ok());
    }
}
