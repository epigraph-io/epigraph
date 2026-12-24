//! Entity and triple REST endpoints for NER/RDF knowledge graph operations
//!
//! Every endpoint below is on the `protected` router and requires a Bearer
//! token. The reads were anonymous until PR-03's router inversion.
//!
//! ## Write endpoints
//! - `POST /api/v1/entities` — Create a named entity (an existing canonical one is returned untouched)
//! - `POST /api/v1/entity-mentions/batch` — Batch insert entity mentions
//! - `POST /api/v1/triples/batch` — Batch insert RDF-style triples
//!
//! ## Read endpoints
//! - `POST /api/v1/triples/query` — Query triples with optional filters
//! - `GET /api/v1/entities/:id/neighborhood` — Get all triples for an entity
//!
//! Both return `{count, index_populated, triples}`. No pipeline populates the
//! triple index today; `index_populated` (whether any triple is visible to the
//! caller) is what tells an empty index apart from a query that matched nothing.
//!
//! # Tenancy: all 8 of this file's raw-pool sites are converted
//!
//! Conversion shard 7, and the largest single-file drop in it.
//! `entity_neighborhood` (2 sites) and `query_triples` (3) each resolve their
//! entity ids and read their assertions on ONE viewer-stamped connection from
//! [`AppState::read_as`].
//!
//! **`query_triples` was classified as unconvertible and is not.** PR #460's
//! tail-RLS classification computes its blocked category from the HANDLER —
//! `write verb OR no Viewer OR unrouted` — and the verb is a property of the
//! route table rather than of the statement. Measured against this tree:
//! `query_triples` is registered POST, holds a `ViewerExtractor`, runs three
//! SELECTs, opens no transaction and writes nothing. It is the same "true of the
//! rule, false of the reachability" shape shard 6 found in
//! `edges.rs::evidence_by_relationship`, and converting it is that
//! classification's own conclusion applied rather than scope invented.
//!
//! **Where the suppression comes from.** `EntityRepository::get` and
//! `::find_by_name_and_type` read `entities`, which carries no tenancy columns
//! and no RLS at migration head 92 — they are name-and-type resolution over a
//! dictionary and have nothing to filter; their viewer-less signatures are
//! recorded in `visibility_lint.rs::EXECUTOR_WITHOUT_VIEWER`. The assertions
//! those ids are spent on are read through `TripleRepository::{query,
//! entity_neighborhood}`, which splice the viewer over `triples` (RLS and FORCE,
//! with a narrowing policy). So the filtering is real and it is entirely on the
//! triple side.
//!
//! This file also carries the open entry `F-PR28-route-arm-extractor-parity`,
//! whose disposition is unchanged by this shard. Nothing further about it is
//! recorded here — see `docs/tenancy/progress.json`.
//!
//! # The writes are authorized against their target claim (backlog 850dcc61)
//!
//! `create_entity`, `batch_create_mentions` and `batch_create_triples` are the
//! other 3 sites. Each mention or triple write is authorized against the claim
//! it attaches to, through the caller's viewer, and every one of the three runs
//! on ONE [`AppState::write_as`] transaction stamped with that viewer:
//!
//! * The two batch writes first resolve EVERY distinct `claim_id` in the batch
//!   through the caller's viewer (`ClaimRepository::write_target_of`, the read
//!   `supersede_claim` decides on). A claim the caller cannot read is `404`,
//!   answered exactly like one that does not exist. A readable claim whose
//!   owning group is not in the caller's writable set (`admin` / `writer`
//!   membership) is `403 not_owner`, rule `not_claim_writer`. That is the same
//!   test as the derived-row `*_tenancy` policy's `WITH CHECK` (migration 077):
//!   a `triples` / `entity_mentions` row inherits its claim's owner group
//!   (migrations 070/074), and unlike `evidence` it is never writer-owned
//!   (migration 114). There is deliberately no `claims:admin` arm, because the
//!   stamped insert would be refused anyway. Every check precedes the first
//!   insert, and a refusal drops the transaction, so a batch is all or nothing.
//! * `create_entity` has no target claim: `entities` is an instance-wide
//!   dictionary with no tenancy columns and no row security. It stays at
//!   `claims:write` and writes on the stamped transaction (so `write_as`'s
//!   `ElevatedReadOnly` refusal applies to it as to every stamped write). Who
//!   may add to the dictionary, or change an existing entry through the upsert's
//!   conflict arm (`canonical_name`, merged `properties`, `embedding`), beyond
//!   `claims:write` is an open operator decision, tracked as a backlog
//!   follow-up; this change does not settle it.
//!
//! The MCP server has no entity / mention / triple WRITE tool (its three RDF
//! tools, `query_triples`, `entity_neighborhood` and `search_triples`, read), so
//! these three handlers are the only writers of those tables outside the repo
//! layer's own tests.
//!
//! [`AppState::read_as`]: crate::AppState::read_as
//! [`AppState::write_as`]: crate::AppState::write_as

use axum::{extract::State, Json};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{errors::ApiError, state::AppState};

use crate::middleware::bearer::ViewerExtractor;
#[cfg(feature = "db")]
use axum::extract::Path;
#[cfg(feature = "db")]
use epigraph_db::{ClaimRepository, EntityRepository, TripleRepository};

// =============================================================================
// Request / Response types
// =============================================================================

/// Request to upsert a named entity
#[derive(Deserialize)]
pub struct CreateEntityRequest {
    pub canonical_name: String,
    pub type_top: String,
    pub type_sub: Option<String>,
    pub properties: Option<serde_json::Value>,
}

/// An entity mention to insert as part of a batch
#[derive(Deserialize)]
pub struct BatchMentionItem {
    pub entity_id: Uuid,
    pub claim_id: Uuid,
    pub surface_form: String,
    pub mention_role: String,
    pub confidence: f64,
    pub extractor: String,
    pub span_start: Option<i32>,
    pub span_end: Option<i32>,
}

/// Request to batch-insert entity mentions
#[derive(Deserialize)]
pub struct BatchMentionsRequest {
    pub mentions: Vec<BatchMentionItem>,
}

/// An RDF-style triple to insert as part of a batch
#[derive(Deserialize)]
pub struct BatchTripleItem {
    pub claim_id: Uuid,
    pub subject_id: Uuid,
    pub predicate: String,
    pub object_id: Option<Uuid>,
    pub object_literal: Option<String>,
    pub confidence: f64,
    pub extractor: String,
    pub properties: Option<serde_json::Value>,
}

/// Request to batch-insert triples
#[derive(Deserialize)]
pub struct BatchTriplesRequest {
    pub triples: Vec<BatchTripleItem>,
}

/// Query parameters for filtering triples
#[derive(Deserialize)]
pub struct QueryTriplesRequest {
    pub subject_name: Option<String>,
    pub subject_type: Option<String>,
    pub predicate: Option<String>,
    pub object_name: Option<String>,
    pub object_type: Option<String>,
    pub min_confidence: Option<f64>,
    pub limit: Option<i64>,
}

/// Response for a single entity
#[derive(Serialize)]
pub struct EntityResponse {
    pub id: Uuid,
    pub canonical_name: String,
    pub type_top: String,
    pub type_sub: Option<String>,
    pub is_canonical: bool,
    pub created_at: String,
}

/// Response for `POST /api/v1/triples/query`.
///
/// `index_populated` says whether any triple is visible to the caller. No
/// pipeline populates the triple index today, so `false` means an empty
/// `triples` list is not evidence that the corpus lacks the fact.
///
/// `unresolved` names each of `"subject"` / `"object"` whose name matched no
/// entity. When it is non-empty, `triples` is empty: a filter on a name that
/// does not exist matches nothing.
#[cfg(feature = "db")]
#[derive(Serialize)]
pub struct QueryTriplesResponse {
    pub count: usize,
    pub index_populated: bool,
    pub unresolved: Vec<&'static str>,
    pub triples: Vec<epigraph_db::TripleRow>,
}

/// Response for `GET /api/v1/entities/:id/neighborhood`. `index_populated` as
/// on [`QueryTriplesResponse`].
#[cfg(feature = "db")]
#[derive(Serialize)]
pub struct EntityNeighborhoodResponse {
    pub count: usize,
    pub index_populated: bool,
    pub triples: Vec<epigraph_db::TripleRow>,
}

/// Response carrying a list of inserted UUIDs
#[derive(Serialize)]
pub struct BatchIdsResponse {
    pub ids: Vec<Uuid>,
    pub count: usize,
}

// =============================================================================
// Write handlers
// =============================================================================

/// POST /api/v1/entities — create an entity, or return the existing one
///
/// `claims:write`, on a transaction stamped with the caller's viewer. See the
/// module doc for why there is no per-claim check here.
///
/// Insert-only (backlog 093289b5): when a canonical entity with the same
/// name (case-insensitive) and `type_top` exists, it is returned as it is
/// stored, and this request's `canonical_name` spelling, `type_sub` and
/// `properties` are ignored. A later writer never rewrites an existing
/// canonical entry ([`EntityRepository::upsert`]).
#[cfg(feature = "db")]
pub async fn create_entity(
    State(state): State<AppState>,
    _scope: crate::middleware::bearer::RequireScopeWrite,
    ViewerExtractor(viewer): ViewerExtractor,
    Json(req): Json<CreateEntityRequest>,
) -> Result<Json<EntityResponse>, ApiError> {
    let properties = req
        .properties
        .unwrap_or(serde_json::Value::Object(Default::default()));
    let mut tx = state.write_as(&viewer, "create_entity").await?;
    let row = EntityRepository::upsert(
        &mut *tx,
        &req.canonical_name,
        &req.type_top,
        req.type_sub.as_deref(),
        None, // no embedding at creation time via REST
        properties,
    )
    .await?;
    tx.commit().await.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit the entity: {e}"),
    })?;

    Ok(Json(EntityResponse {
        id: row.id,
        canonical_name: row.canonical_name,
        type_top: row.type_top,
        type_sub: row.type_sub,
        is_canonical: row.is_canonical,
        created_at: row.created_at.to_rfc3339(),
    }))
}

/// The most items one `entity-mentions/batch` or `triples/batch` request may
/// carry (backlog 591b2f6f). A larger batch is `400`; split it.
pub const MAX_BATCH_ITEMS: usize = 1000;

/// Refuse (`400`) a batch over [`MAX_BATCH_ITEMS`] or any item whose
/// confidence is not a finite number in `[0.0, 1.0]` (backlog 591b2f6f).
///
/// Neither `triples` nor `entity_mentions` has a CHECK on `confidence`, so
/// this is the only bound: without it `1.5`, `-0.1` and NaN were stored as
/// given. Runs before the handler opens its transaction, so a refused batch
/// costs no connection and writes nothing. The first bad item decides the
/// message, by its index in the request.
#[cfg(feature = "db")]
fn validate_batch(
    kind: &'static str,
    confidences: impl ExactSizeIterator<Item = f64>,
) -> Result<(), ApiError> {
    let len = confidences.len();
    if len > MAX_BATCH_ITEMS {
        return Err(ApiError::BadRequest {
            message: format!(
                "a batch carries at most {MAX_BATCH_ITEMS} {kind}; this one carries {len}. \
                 Split it; nothing was written"
            ),
        });
    }
    for (index, confidence) in confidences.enumerate() {
        if !(confidence.is_finite() && (0.0..=1.0).contains(&confidence)) {
            return Err(ApiError::BadRequest {
                message: format!(
                    "{kind}[{index}].confidence must be a finite number in [0.0, 1.0], \
                     got {confidence}; nothing was written"
                ),
            });
        }
    }
    Ok(())
}

/// Refuse the batch unless the caller may write EVERY claim it attaches to.
///
/// Runs on the batch's own stamped transaction, before its first insert. Each
/// distinct claim id is resolved through the caller's viewer, in request
/// order: one the caller cannot read is `404` (indistinguishable from a
/// missing id); one whose owning group is not in the caller's writable set is
/// `403 not_claim_writer`. The first refused item decides the answer.
#[cfg(feature = "db")]
async fn require_writable_targets(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_ids: &[Uuid],
    action: &'static str,
) -> Result<(), ApiError> {
    let mut seen = std::collections::HashSet::new();
    for &claim_id in claim_ids {
        if !seen.insert(claim_id) {
            continue;
        }
        let (_author, owner_group) = ClaimRepository::write_target_of(&mut *conn, viewer, claim_id)
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("DB error: {e}"),
            })?
            .ok_or_else(|| ApiError::NotFound {
                entity: "Claim".to_string(),
                id: claim_id.to_string(),
            })?;
        if !viewer.writable_groups().contains(&owner_group) {
            return Err(ApiError::ClaimNotWritable {
                claim_id,
                message: format!(
                    "cannot {action} claim {claim_id}: the caller holds no admin or writer \
                     membership in the group that owns it; nothing in this batch was written"
                ),
            });
        }
    }
    Ok(())
}

#[cfg(not(feature = "db"))]
pub async fn create_entity(
    State(_state): State<AppState>,
    Json(_req): Json<CreateEntityRequest>,
) -> axum::http::StatusCode {
    axum::http::StatusCode::NOT_IMPLEMENTED
}

/// POST /api/v1/entity-mentions/batch — batch insert entity mentions
///
/// All or nothing: at most [`MAX_BATCH_ITEMS`] mentions, each with a
/// confidence in `[0.0, 1.0]` (else `400`), every mention's claim one the
/// caller can write (module doc), and the rows inserted on one stamped
/// transaction.
#[cfg(feature = "db")]
pub async fn batch_create_mentions(
    State(state): State<AppState>,
    _scope: crate::middleware::bearer::RequireScopeWrite,
    ViewerExtractor(viewer): ViewerExtractor,
    Json(req): Json<BatchMentionsRequest>,
) -> Result<Json<BatchIdsResponse>, ApiError> {
    validate_batch("mentions", req.mentions.iter().map(|m| m.confidence))?;
    let mut tx = state.write_as(&viewer, "batch_create_mentions").await?;
    require_writable_targets(
        &mut tx,
        &viewer,
        &req.mentions.iter().map(|m| m.claim_id).collect::<Vec<_>>(),
        "attach an entity mention to",
    )
    .await?;

    let data = req
        .mentions
        .into_iter()
        .map(|m| {
            (
                m.entity_id,
                m.claim_id,
                m.surface_form,
                m.mention_role,
                m.confidence,
                m.extractor,
                m.span_start,
                m.span_end,
            )
        })
        .collect();

    let ids = TripleRepository::batch_create_mentions(&mut tx, data).await?;
    tx.commit().await.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit the mentions: {e}"),
    })?;
    let count = ids.len();
    Ok(Json(BatchIdsResponse { ids, count }))
}

#[cfg(not(feature = "db"))]
pub async fn batch_create_mentions(
    State(_state): State<AppState>,
    Json(_req): Json<BatchMentionsRequest>,
) -> axum::http::StatusCode {
    axum::http::StatusCode::NOT_IMPLEMENTED
}

/// POST /api/v1/triples/batch — batch insert RDF-style triples
///
/// All or nothing: at most [`MAX_BATCH_ITEMS`] triples, each with a
/// confidence in `[0.0, 1.0]` (else `400`), every triple's claim one the
/// caller can write (module doc), and the rows inserted on one stamped
/// transaction.
#[cfg(feature = "db")]
pub async fn batch_create_triples(
    State(state): State<AppState>,
    _scope: crate::middleware::bearer::RequireScopeWrite,
    ViewerExtractor(viewer): ViewerExtractor,
    Json(req): Json<BatchTriplesRequest>,
) -> Result<Json<BatchIdsResponse>, ApiError> {
    validate_batch("triples", req.triples.iter().map(|t| t.confidence))?;
    let mut tx = state.write_as(&viewer, "batch_create_triples").await?;
    require_writable_targets(
        &mut tx,
        &viewer,
        &req.triples.iter().map(|t| t.claim_id).collect::<Vec<_>>(),
        "attach a triple to",
    )
    .await?;

    let data = req
        .triples
        .into_iter()
        .map(|t| {
            (
                t.claim_id,
                t.subject_id,
                t.predicate,
                t.object_id,
                t.object_literal,
                t.confidence,
                t.extractor,
                t.properties
                    .unwrap_or(serde_json::Value::Object(Default::default())),
            )
        })
        .collect();

    let ids = TripleRepository::batch_create_triples(&mut tx, data).await?;
    tx.commit().await.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit the triples: {e}"),
    })?;
    let count = ids.len();
    Ok(Json(BatchIdsResponse { ids, count }))
}

#[cfg(not(feature = "db"))]
pub async fn batch_create_triples(
    State(_state): State<AppState>,
    Json(_req): Json<BatchTriplesRequest>,
) -> axum::http::StatusCode {
    axum::http::StatusCode::NOT_IMPLEMENTED
}

// =============================================================================
// Read handlers
// =============================================================================

/// POST /api/v1/triples/query — query triples with optional filters
///
/// Entity names are resolved to UUIDs server-side via `EntityRepository::find_by_name_and_type`.
/// A name needs its type (`subject_type` / `object_type`); a name without one is a 400.
/// When a named entity does not exist the response is empty and names the side in
/// `unresolved` (rather than an error), so that callers can distinguish "no entity found"
/// from "entity found but no triples". It never drops the filter and matches everything.
/// A `min_confidence` outside `[0.0, 1.0]` is a 400 (backlog 98e15bc3).
#[cfg(feature = "db")]
pub async fn query_triples(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Json(req): Json<QueryTriplesRequest>,
) -> Result<Json<QueryTriplesResponse>, ApiError> {
    let min_confidence =
        epigraph_core::validate_unit_interval("min_confidence", req.min_confidence.unwrap_or(0.0))?;

    // Entities are keyed by `(canonical_name, type_top)`. A name without a type
    // was silently dropped from the filter, which matched everything.
    if req.subject_name.is_some() && req.subject_type.is_none() {
        return Err(ApiError::BadRequest {
            message: "subject_type is required when subject_name is given".to_string(),
        });
    }
    if req.object_name.is_some() && req.object_type.is_none() {
        return Err(ApiError::BadRequest {
            message: "object_type is required when object_name is given".to_string(),
        });
    }

    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "query_triples",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    let index_populated = TripleRepository::index_populated(&mut *read, &viewer).await?;

    // A name that resolves to no entity means no triple can match. It must not
    // become a `None` filter, which the repo reads as "any subject/object".
    let mut unresolved: Vec<&'static str> = Vec::new();

    // Resolve optional subject name → UUID
    let subject_id = if let (Some(name), Some(type_top)) =
        (req.subject_name.as_deref(), req.subject_type.as_deref())
    {
        let id = EntityRepository::find_by_name_and_type(&mut *read, name, type_top)
            .await?
            .map(|e| e.id);
        if id.is_none() {
            unresolved.push("subject");
        }
        id
    } else {
        None
    };

    // Resolve optional object name → UUID
    let object_id = if let (Some(name), Some(type_top)) =
        (req.object_name.as_deref(), req.object_type.as_deref())
    {
        let id = EntityRepository::find_by_name_and_type(&mut *read, name, type_top)
            .await?
            .map(|e| e.id);
        if id.is_none() {
            unresolved.push("object");
        }
        id
    } else {
        None
    };

    if !unresolved.is_empty() {
        return Ok(Json(QueryTriplesResponse {
            count: 0,
            index_populated,
            unresolved,
            triples: Vec::new(),
        }));
    }

    let limit = req.limit.unwrap_or(50).min(500);

    let rows = TripleRepository::query(
        &mut *read,
        &viewer,
        subject_id,
        req.predicate.as_deref(),
        object_id,
        min_confidence,
        limit,
    )
    .await?;

    Ok(Json(QueryTriplesResponse {
        count: rows.len(),
        index_populated,
        unresolved,
        triples: rows,
    }))
}

#[cfg(not(feature = "db"))]
pub async fn query_triples(
    State(_state): State<AppState>,
    Json(_req): Json<QueryTriplesRequest>,
) -> axum::http::StatusCode {
    axum::http::StatusCode::NOT_IMPLEMENTED
}

/// GET /api/v1/entities/:id/neighborhood — all triples for an entity
///
/// Follows the canonical chain: if the entity at `id` has been merged into
/// another entity, this endpoint returns the neighborhood of the survivor.
#[cfg(feature = "db")]
pub async fn entity_neighborhood(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(entity_id): Path<Uuid>,
) -> Result<Json<EntityNeighborhoodResponse>, ApiError> {
    // Resolve to canonical entity (follow merged_into chain one hop)
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "entity_neighborhood",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    let entity = EntityRepository::get(&mut *read, entity_id)
        .await?
        .ok_or_else(|| ApiError::NotFound {
            entity: "Entity".to_string(),
            id: entity_id.to_string(),
        })?;

    // If this entity has been merged into another, use the survivor's ID
    let canonical_id = entity.merged_into.unwrap_or(entity.id);

    let rows =
        TripleRepository::entity_neighborhood(&mut *read, &viewer, canonical_id, 200).await?;
    let index_populated = TripleRepository::index_populated(&mut *read, &viewer).await?;
    Ok(Json(EntityNeighborhoodResponse {
        count: rows.len(),
        index_populated,
        triples: rows,
    }))
}

#[cfg(not(feature = "db"))]
pub async fn entity_neighborhood(
    State(_state): State<AppState>,
    Path(_entity_id): Path<Uuid>,
) -> axum::http::StatusCode {
    axum::http::StatusCode::NOT_IMPLEMENTED
}
