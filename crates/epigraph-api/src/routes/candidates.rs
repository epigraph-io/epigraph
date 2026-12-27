//! The review queue of candidate claims and edges (migration 417, backlog
//! d24e7189): rows stored for review, which move no belief until a writer of
//! the group that owns them commits them.
//!
//! * `GET /api/v1/candidates` lists the candidates the caller can read;
//! * `POST /api/v1/candidates/claims/decide` and
//!   `POST /api/v1/candidates/edges/decide` commit or reject up to
//!   [`REVIEW_BATCH_MAX`](epigraph_engine::candidate_review::REVIEW_BATCH_MAX)
//!   of them in one transaction;
//! * `POST /api/v1/candidates/claims` and `POST /api/v1/candidates/edges`
//!   stage one. They are `claims::stage_candidate_claim` and
//!   `edges::stage_candidate_edge`, beside the live writes they share a body
//!   with.
//!
//! One route per kind, because a claim's decision takes `claims:write` and an
//! edge's `edges:write`. The rules are
//! `epigraph_engine::candidate_review`'s, shared with the MCP tools
//! (`epigraph-mcp`'s `tools/candidates.rs`).

use axum::{
    extract::{Query, State},
    Json,
};
use epigraph_db::{CandidateKind, CandidateStateRepository};
use epigraph_engine::candidate_review::{ReviewError, ReviewRequest};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::errors::ApiError;
use crate::middleware::bearer::{
    RequireScopeEdgesWrite, RequireScopeRead, RequireScopeWrite, ViewerExtractor,
};
use crate::routes::pagination::{Page, PageParams};
use crate::state::AppState;

/// The page size when a request names none; `limit` is clamped to `MAX_PAGE`
/// (`docs/conventions/api-pagination.md`).
const DEFAULT_PAGE: i64 = 50;
/// The largest page.
const MAX_PAGE: i64 = 500;

/// `GET /api/v1/candidates`.
#[derive(Debug, Deserialize)]
pub struct ListCandidatesQuery {
    /// `claim` or `edge`; both when omitted.
    pub kind: Option<String>,
    /// `limit` (default 50, clamped to 1..=500) and `after`.
    #[serde(flatten)]
    pub paging: PageParams,
}

/// One candidate.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct CandidateItem {
    /// `claim` or `edge`.
    pub kind: String,
    pub id: Uuid,
    /// Claims only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// Claims only: the author.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<Uuid>,
    /// Edges only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relationship: Option<String>,
    /// Edges only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_id: Option<Uuid>,
    /// Edges only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_id: Option<Uuid>,
    pub owner_group_id: Option<Uuid>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// Whether the caller may commit or reject it: it writes for the owning
    /// group.
    pub can_decide: bool,
}

/// `POST /api/v1/candidates/{claims,edges}/decide`.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DecideCandidatesRequest {
    /// 1 to 500 candidate ids of the route's kind.
    pub ids: Vec<Uuid>,
    /// `commit` or `reject`.
    pub decision: String,
    /// Required to reject; stored with the row.
    #[serde(default)]
    pub reason: Option<String>,
}

/// What a decision did.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct DecideCandidatesResponse {
    /// `commit` or `reject`.
    pub decision: String,
    pub decided: Vec<Uuid>,
    /// The requested ids left as they were: not a candidate of this kind, not
    /// the caller's to decide, or not there.
    pub not_decided: Vec<Uuid>,
    /// The edges a commit gave their evidence to.
    pub wired_edges: Vec<Uuid>,
    /// The claims whose cached belief was refolded for it.
    pub refolded_targets: Vec<Uuid>,
    /// The committed rows that repeat one already live.
    pub live_twins: Vec<LiveTwinItem>,
}

/// A row a commit made live, and the oldest other live row the caller can read
/// that says the same (the same text, or the same link). Both stand.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct LiveTwinItem {
    pub id: Uuid,
    pub live_id: Uuid,
}

fn invalid((field, reason): (&'static str, String)) -> ApiError {
    ApiError::ValidationError {
        field: field.to_string(),
        reason,
    }
}

/// `GET /api/v1/candidates`: the candidate claims and edges the caller can
/// read, oldest first.
///
/// # Errors
/// 400 for a `kind` or `after` this route does not take; 403 without
/// `claims:read`.
pub async fn list_queue(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    _scope: RequireScopeRead,
    Query(query): Query<ListCandidatesQuery>,
) -> Result<Json<Page<CandidateItem>>, ApiError> {
    let kind = query
        .kind
        .as_deref()
        .map(|raw| {
            CandidateKind::parse(raw)
                .ok_or_else(|| invalid(("kind", "must be 'claim' or 'edge'".to_string())))
        })
        .transpose()?;
    let limit = query.paging.limit(DEFAULT_PAGE, MAX_PAGE);
    let after = query.paging.position()?;

    let mut read = crate::routes::open_scoped_read(&state, &viewer, "list_queue").await?;
    let rows =
        CandidateStateRepository::list_queue(&mut read, &viewer, kind, after, limit + 1).await?;
    crate::routes::finish_scoped_read(read, "list_queue").await?;

    // One row past the page says whether there is another.
    let page = Page::from_overfetch(rows, limit as usize, |r| r.cursor().encode());
    Ok(Json(Page {
        next_cursor: page.next_cursor,
        items: page
            .items
            .into_iter()
            .map(|r| CandidateItem {
                can_decide: r.can_decide,
                kind: r.kind,
                id: r.id,
                content: r.content,
                agent_id: r.agent_id,
                relationship: r.relationship,
                source_id: r.source_id,
                target_id: r.target_id,
                owner_group_id: r.owner_group_id,
                created_at: r.created_at,
            })
            .collect(),
    }))
}

/// `POST /api/v1/candidates/claims/decide`: commit or reject candidate
/// claims. A commit also gives the committed edges out of each claim the
/// evidence they were waiting for.
///
/// # Errors
/// 400 for a malformed request; 403 without `claims:write`. Nothing is
/// decided on an error.
pub async fn decide_claims(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    RequireScopeWrite(auth): RequireScopeWrite,
    Json(body): Json<DecideCandidatesRequest>,
) -> Result<Json<DecideCandidatesResponse>, ApiError> {
    // As every claim and edge write route does (backlog 49efaec1).
    crate::middleware::provenance::record_write_call(&state, &viewer, &auth, "decide_claims").await;
    decide(&state, &viewer, CandidateKind::Claim, body).await
}

/// `POST /api/v1/candidates/edges/decide`: commit or reject candidate edges.
/// A commit gives each edge its evidence and refolds the targets.
///
/// # Errors
/// As [`decide_claims`], for `edges:write`.
pub async fn decide_edges(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    RequireScopeEdgesWrite(auth): RequireScopeEdgesWrite,
    Json(body): Json<DecideCandidatesRequest>,
) -> Result<Json<DecideCandidatesResponse>, ApiError> {
    crate::middleware::provenance::record_write_call(&state, &viewer, &auth, "decide_edges").await;
    decide(&state, &viewer, CandidateKind::Edge, body).await
}

async fn decide(
    state: &AppState,
    viewer: &epigraph_db::visibility::Viewer,
    kind: CandidateKind,
    body: DecideCandidatesRequest,
) -> Result<Json<DecideCandidatesResponse>, ApiError> {
    let request = ReviewRequest::new(kind, &body.decision, &body.ids, body.reason.as_deref())
        .map_err(invalid)?;
    let mut tx = state.write_as(viewer, "decide_candidates").await?;
    let report = request.apply(&mut tx, viewer).await.map_err(|e| match e {
        ReviewError::Db(e) => ApiError::from(e),
        ReviewError::Wire { edge, cause } => ApiError::LinkNotWired { link: edge, cause },
        ReviewError::Refold(message) => ApiError::InternalError { message },
    })?;
    tx.commit().await.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit the decision: {e}"),
    })?;
    Ok(Json(DecideCandidatesResponse {
        decision: body.decision,
        decided: report.outcome.decided,
        not_decided: report.not_decided,
        wired_edges: report.outcome.wired_edges,
        refolded_targets: report.outcome.refolded_targets,
        live_twins: report
            .live_twins
            .into_iter()
            .map(|t| LiveTwinItem {
                id: t.id,
                live_id: t.live_id,
            })
            .collect(),
    }))
}
