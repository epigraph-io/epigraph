//! The alternative-set suggestions the MCP tool `suggest_alternative_sets` and
//! its HTTP twin (`GET /api/v1/alternative-sets/suggestions`, in
//! `epigraph-api`'s `routes::mcp_twins`) both run, with their parameter and
//! response types (backlog 36c354e5). They moved here from the MCP crate's
//! `tools::alternative_sets`, which re-exports them, so the two surfaces share
//! one implementation and the API reaches it without the MCP crate.
//!
//! Candidate `alternative_of` pairs are found by `contradicts` edges between
//! supporters of a shared target, through
//! `epigraph_db::AlternativeSetRepository::scan_candidates`, viewer-scoped on
//! all three claims of a candidate. Pure suggestion: the operator promotes a
//! pair by submitting an explicit `alternative_of` edge.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::errors::{db_fault, ServiceError};

fn default_min_strength() -> f64 {
    0.5
}

fn default_exclude_settled() -> bool {
    true
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct SuggestAlternativeSetsParams {
    /// Restrict suggestions to candidate pairs that both support this target.
    /// Omit to scan the whole graph.
    pub target_claim_id: Option<String>,

    /// Minimum `min(BetP_a, BetP_b)` to surface a candidate. Default `0.5`.
    #[serde(default = "default_min_strength")]
    pub min_pair_strength: f64,

    /// Drop candidate pairs whose members are already labelled alt-chosen or
    /// alt-rejected (settled). Default true — settled pairs are not useful
    /// suggestions. Set false to surface everything (pre-PR behavior).
    #[serde(default = "default_exclude_settled")]
    pub exclude_settled: bool,

    /// Surface pairs where one member is alt-rejected and the rival has BetP
    /// higher by at least `min_pair_strength`. Useful for reconsidering
    /// previously-rejected pathways when a stronger alternative appears.
    /// Default false — opt-in only.
    #[serde(default)]
    pub surface_reconsiderations: bool,
}

#[derive(Debug, Serialize)]
pub struct SuggestedAlternativePair {
    pub claim_a: Uuid,
    pub claim_b: Uuid,
    pub target_claim: Uuid,
    pub score: f64,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct SuggestAlternativeSetsResponse {
    pub candidates: Vec<SuggestedAlternativePair>,
}

/// The candidates `suggest_alternative_sets` answers with, read on `conn`, the
/// caller's viewer-stamped read: the ONE implementation the MCP tool and its
/// HTTP twin (`GET /api/v1/alternative-sets/suggestions`, in `epigraph-api`'s
/// `routes::mcp_twins`) both run, so the two cannot drift. The caller commits.
///
/// # Errors
/// [`ServiceError::InvalidParams`] for a malformed `target_claim_id` or a
/// `min_pair_strength` outside `[0.0, 1.0]`;
/// [`ServiceError::Fault`] when the scan fails (the MCP tool answers it as its
/// redacted internal error).
pub async fn suggest_alternative_sets_on(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    params: &SuggestAlternativeSetsParams,
) -> Result<SuggestAlternativeSetsResponse, ServiceError> {
    let target_filter = parse_target(params)?;
    scan_suggestions(conn, viewer, target_filter, params).await
}

/// `target_claim_id`, parsed: `None` scans the whole graph.
///
/// # Errors
/// [`ServiceError::InvalidParams`] (`invalid UUID: ..`) for a malformed id.
pub fn parse_target(params: &SuggestAlternativeSetsParams) -> Result<Option<Uuid>, ServiceError> {
    params
        .target_claim_id
        .as_deref()
        .map(crate::errors::parse_uuid)
        .transpose()
}

/// The scan behind [`suggest_alternative_sets_on`], for a caller that parsed
/// the target already (the MCP tool parses it before it takes a connection).
/// The caller commits.
///
/// # Errors
/// [`ServiceError::InvalidParams`] for a `min_pair_strength` outside
/// `[0.0, 1.0]`; [`ServiceError::Fault`] when the scan fails.
pub async fn scan_suggestions(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    target_filter: Option<Uuid>,
    params: &SuggestAlternativeSetsParams,
) -> Result<SuggestAlternativeSetsResponse, ServiceError> {
    // Refused, not clamped (backlog 41cd11dd): the MCP tool and its HTTP twin
    // answer the same INVALID_PARAMS text naming the field.
    let min_strength =
        epigraph_core::validate_unit_interval("min_pair_strength", params.min_pair_strength)
            .map_err(|e| ServiceError::InvalidParams(e.to_string()))?;
    let candidates = epigraph_db::AlternativeSetRepository::scan_candidates(
        &mut *conn,
        viewer,
        target_filter,
        min_strength,
        params.exclude_settled,
        params.surface_reconsiderations,
    )
    .await
    .map_err(db_fault)?
    .into_iter()
    .map(|r| SuggestedAlternativePair {
        claim_a: r.claim_a,
        claim_b: r.claim_b,
        target_claim: r.target_claim,
        score: r.score,
        reason: r.reason,
    })
    .collect();

    Ok(SuggestAlternativeSetsResponse { candidates })
}
