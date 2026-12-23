//! Hypothesis lifecycle endpoints.
//!
//! - POST /api/v1/hypothesis — Create hypothesis claim with VOI
//! - GET  /api/v1/hypothesis/:id/status — Belief, evidence chains, promotion readiness
//! - POST /api/v1/hypothesis/:id/promote — Promote to research_validity
//!
//! Each handler is the authority gate, the transaction and the answer. What the
//! loop reads and writes is `epigraph_engine::hypothesis_loop`, which the
//! `hypothesis` command runs too (backlog 2e64b8a2).
//!
//! # Tenancy
//!
//! `create_hypothesis` writes on one transaction from
//! [`AppState::begin_claim_write`], `promote_hypothesis` on one from
//! [`AppState::write_as`] (backlog b9c4e809), and `hypothesis_status` reads on
//! one viewer-stamped connection from [`AppState::read_as`]. That makes a
//! verdict assembled from several reads one tenancy stamp; it does not make it
//! one snapshot. The one raw-pool site is the lookup of the caller's personal
//! group in `create_hypothesis`, which mints the group when it is missing.
//!
//! [`AppState::read_as`]: crate::AppState::read_as
//! [`AppState::write_as`]: crate::AppState::write_as
//! [`AppState::begin_claim_write`]: crate::AppState::begin_claim_write

#[cfg(feature = "db")]
use axum::{
    extract::{Path, State},
    Json,
};
#[cfg(feature = "db")]
use serde::Deserialize;
#[cfg(feature = "db")]
use uuid::Uuid;

#[cfg(feature = "db")]
use crate::errors::ApiError;
use crate::middleware::bearer::ViewerExtractor;
#[cfg(feature = "db")]
use crate::state::AppState;
#[cfg(feature = "db")]
use epigraph_engine::hypothesis_loop::{self, LoopError, Step};

#[cfg(feature = "db")]
#[derive(Debug, Deserialize)]
pub struct CreateHypothesisRequest {
    pub statement: String,
    pub research_question: Option<String>,
    pub search_radius: Option<f64>,
    /// The hypothesis's author: the caller when omitted; otherwise the caller
    /// itself, or an agent it operates.
    pub agent_id: Option<Uuid>,
}

/// POST /api/v1/hypothesis — Create a hypothesis claim with VOI assessment.
#[cfg(feature = "db")]
pub async fn create_hypothesis(
    // `claims:write`, checked before the body is parsed (backlog f00d75ab).
    _scope: crate::middleware::bearer::RequireScopeWrite,
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Json(request): Json<CreateHypothesisRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // ONE EXTRACTOR, NOT TWO, AND IT IS THE VIEWER.
    //
    // The first revision of this change took `RequirePrincipal`, arguing that
    // "the derivation needs a principal id, not a visibility predicate". That
    // is inverted for this handler: step 4 below is a corpus-wide read whose
    // aggregates go into the response, so it needs the predicate too — and
    // `RequirePrincipal` would have guaranteed no lint ever noticed, because
    // the registers key on which extractor a handler holds. `ViewerExtractor`
    // supplies BOTH: `viewer.principal()` is the same uuid, and the viewer is
    // spent on the neighborhood read rather than left unspent.
    //
    // Identical 401 posture either way — both extractors refuse a missing
    // `AuthContext` and a token whose `agent_id` is `None`, in that order.
    //
    // `None` here is a bypass viewer, which `ViewerExtractor` never produces;
    // it is refused rather than defaulted, because the alternative is deriving
    // a row's owner from nothing.
    let principal = viewer.principal().ok_or_else(|| ApiError::Unauthorized {
        reason: "a hypothesis must be owned by a principal".into(),
    })?;

    // A hypothesis is authored by its caller, or by an agent the caller
    // operates (`attributed_agent`, the rule events and
    // `POST /api/v1/edges` share). Any other `agent_id` is a 403 here, before
    // the statement is embedded and before anything is written. The caller
    // itself needs no binding read.
    let author = match request.agent_id {
        Some(named) if named != principal => {
            let mut read = state.read_as(&viewer).await?;
            crate::routes::events::attributed_agent(&mut read, &viewer, Some(named)).await?
        }
        _ => principal,
    };

    // 1. Embed the hypothesis
    let embedder = state.embedding_service().ok_or(ApiError::InternalError {
        message: "Embedding service not configured".into(),
    })?;
    let embedding =
        embedder
            .generate(&request.statement)
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("Failed to embed hypothesis: {e}"),
            })?;

    // 2. Create claim with hypothesis labels and properties
    //
    // Tenancy declaration. This statement binds no parent, so migration 074 has
    // nothing to inherit from and the write must name both columns.
    //
    // THE OWNER COMES FROM THE AUTHENTICATED PRINCIPAL, not from the body.
    // `routes/claims.rs::create_claim` made this move already and this handler
    // could not, for a stated reason that no longer holds: it had no principal
    // at all. `ViewerExtractor` supplies one, so the divergence closes. The
    // argument is the same one recorded there: `owner_group_id` decides whose
    // group a later privatization acts on, and deriving it from an
    // unauthenticated body field lets a caller place rows into a group it is
    // not a member of.
    //
    // The author may differ from the principal (an operator recording its
    // agent's hypothesis); the owner is the principal's group either way.
    //
    // THE CLAIM IS WRITTEN ON A TRANSACTION STAMPED WITH THE VIEWER, so that
    // migration 122's claims trigger binds the authenticated caller when the
    // author is an agent it operates (the caller must be bound, and may name
    // only an author of its own human). The frame bind, the prior and
    // the VOI score go on the SAME transaction: row security admits each only
    // for an owner group in the session's writable set.
    //
    // The VOI score is computed there too, from the claims every reader of
    // this public hypothesis may read (`docs/deploy.md`).
    //
    // Declaring the tenancy creates the caller's personal group on its first
    // call, so a viewer resolved before that is resolved again here: the writes
    // run as a viewer that holds the owner group.
    let mut conn = state
        .db_pool
        .acquire()
        .await
        .map_err(epigraph_db::DbError::from)?;
    let decl = epigraph_db::ClaimRepository::default_decl_for_author(&mut conn, principal).await?;
    let viewer = if !viewer.is_elevated()
        && decl
            .owner_group_bind()
            .is_some_and(|g| !viewer.writable_groups().contains(&g))
    {
        epigraph_db::Viewer::resolve_conn(&mut conn, principal).await?
    } else {
        viewer
    };
    drop(conn);
    let mut tx = state
        .begin_claim_write(&viewer, "create_hypothesis")
        .await?;
    let created = hypothesis_loop::create_hypothesis(
        &mut tx,
        &viewer,
        &hypothesis_loop::NewHypothesis {
            statement: &request.statement,
            research_question: request.research_question.as_deref(),
            search_radius: request.search_radius.unwrap_or(0.3),
            agent_id: author,
            decl,
            vector: &epigraph_db::pgvector_literal(&embedding),
            // Stored only from the provider that owns `claims.embedding`
            // (backlog 211bd623); any provider may rank the neighbourhood.
            store_vector: state.may_store_embeddings(),
            // This process attests only the caller's own statement.
            key: state.edge_signing_key().filter(|_| author == principal),
        },
    )
    .await
    .map_err(crate::routes::experiment_loop::loop_failed)?;
    tx.commit().await.map_err(|e| ApiError::InternalError {
        message: format!("Failed to commit hypothesis claim: {e}"),
    })?;

    Ok(Json(serde_json::json!({
        "hypothesis_id": created.id,
        "frame_id": created.frame_id,
        "voi": {
            "score": created.voi.score,
            "neighbor_count": created.voi.neighbor_count,
            "avg_belief_gap": created.voi.avg_belief_gap,
        },
        "neighborhood_size": created.voi.neighbor_count,
    })))
}

/// GET /api/v1/hypothesis/:id/status — Hypothesis status with promotion readiness.
///
/// A hypothesis the caller cannot read is the same 404 as a missing one.
#[cfg(feature = "db")]
pub async fn hypothesis_status(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "hypothesis_status",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;
    let status = hypothesis_loop::hypothesis_status(&mut read, &viewer, id)
        .await
        .map_err(crate::routes::experiment_loop::loop_failed)?;

    Ok(Json(serde_json::json!({
        "hypothesis_id": id,
        "content": status.content,
        "status": status.status,
        "belief": {
            "supported": status.bel_supported,
            "unsupported": status.bel_unsupported,
        },
        "experiments": status.experiments,
        "completed_with_analysis": status.completed_with_analysis,
        "promotion": {
            "ready": status.promotion.ready,
            "failures": status.promotion.failures.iter().map(|f| format!("{f:?}")).collect::<Vec<_>>(),
        },
    })))
}

/// POST /api/v1/hypothesis/:id/promote — Promote hypothesis to research_validity.
#[cfg(feature = "db")]
pub async fn promote_hypothesis(
    // `claims:write`, checked before the body is parsed (backlog f00d75ab).
    _scope: crate::middleware::bearer::RequireScopeWrite,
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let refused = |e| promotion_failed(id, e);
    // Authority before readiness (backlog b9c4e809): a hypothesis the caller
    // cannot read is 404, one it may read but not write is 403, and only then
    // is "already promoted" a 409. Decided again on the promotion's own
    // stamped transaction; this first answer keeps a caller without write
    // authority from being told about readiness.
    let status = {
        let mut read = state.read_as(&viewer).await?;
        hypothesis_loop::require_promotable(&mut read, &viewer, id)
            .await
            .map_err(refused)?;
        hypothesis_loop::hypothesis_status(&mut read, &viewer, id)
            .await
            .map_err(refused)?
    };

    // ONE transaction stamped with the caller's viewer, all-or-nothing, so row
    // security decides each read and write by the caller's own groups.
    let mut tx = state.write_as(&viewer, "promote_hypothesis").await?;
    let frame_id = hypothesis_loop::promote(&mut tx, &viewer, &status)
        .await
        .map_err(refused)?;
    tx.commit().await.map_err(|e| ApiError::InternalError {
        message: format!("Promotion transaction failed: {e}"),
    })?;

    Ok(Json(serde_json::json!({
        "hypothesis_id": id,
        "promoted": true,
        "research_validity_frame_id": frame_id,
    })))
}

/// The answer to a promotion that did not happen. A write row security refused
/// this caller is the `403` of an unwritable hypothesis, whichever statement it
/// stopped; the rest is
/// [`loop_failed`](crate::routes::experiment_loop::loop_failed)'s.
#[cfg(feature = "db")]
fn promotion_failed(id: Uuid, e: LoopError) -> ApiError {
    match e {
        LoopError::Db {
            what,
            step: Step::Write,
            source,
        } if crate::routes::experiment_loop::row_security_refused(what, &source) => {
            status_write_refused(id)
        }
        e => crate::routes::experiment_loop::loop_failed(e),
    }
}

/// The `403` for a status write the database refused this caller although the
/// standing read it writable. The same `not_owner` / `not_claim_writer` shape
/// as an unwritable hypothesis's answer, so a client keyed on the rule reads
/// both refusals alike.
#[cfg(feature = "db")]
pub(crate) fn status_write_refused(id: Uuid) -> ApiError {
    ApiError::ClaimNotWritable {
        claim_id: id,
        message: format!(
            "cannot promote: the database refused this caller's status write on \
             hypothesis {id}; nothing was written"
        ),
    }
}
