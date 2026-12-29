//! The derivation-chain walk (backlog 3216b086 / design F2), served as
//! `get_provenance` with `shape="chain"` and, until
//! [`GET_PROVENANCE_CHAIN_REFUSES_FROM`], as the deprecated
//! `get_provenance_chain` alias (backlog 20e616ce).
//!
//! Distinct from `get_provenance`'s default bundle shape, which emits a
//! PROV-O style JSON-LD document over `LineageRepository`. The chain answers
//! the narrower compositional-reasoning question — "what derivation supports
//! this conclusion, in order" — in a single call, so an agent no longer has to
//! run `recall` → `get_neighborhood` per node → `get_claim` per neighbour to
//! reconstruct a chain.

use chrono::NaiveDate;
use rmcp::model::{CallToolResult, ContentBlock};
use serde::Serialize;

use crate::errors::{internal_error, parse_uuid, McpError};
use crate::server::EpiGraphMcpFull;
use crate::types::GetProvenanceChainParams;

use epigraph_db::ProvenanceChainRepository;

#[derive(Debug, Serialize)]
struct ChainNode {
    id: String,
    content: String,
    truth_value: f64,
    labels: Vec<String>,
    is_current: bool,
    depth: i32,
    /// `candidate` (waiting for review) or `rejected` (migration 417); absent
    /// on a committed claim.
    #[serde(skip_serializing_if = "Option::is_none")]
    candidate_state: Option<String>,
}

#[derive(Debug, Serialize)]
struct ChainEdge {
    source: String,
    target: String,
    relationship: String,
    /// A retired link; only with `include_retired`, and absent on a live one.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    retired: bool,
}

#[derive(Debug, Serialize)]
struct ChainResponse {
    root: String,
    /// Topologically ordered: evidence first, the conclusion last.
    nodes: Vec<ChainNode>,
    edges: Vec<ChainEdge>,
    /// `true` when the depth bound or the 500-node cap cut the walk short.
    truncated: bool,
    /// Cycles encountered, as node paths. Reported rather than errored — a
    /// cyclic derivation is a data-quality signal the caller should see.
    cycles: Vec<Vec<String>>,
    /// Set only on the deprecated `get_provenance_chain` alias. Last, so the
    /// fields before it serialize exactly as `get_provenance` shape=chain's.
    #[serde(skip_serializing_if = "Option::is_none")]
    deprecated: Option<Deprecation>,
}

/// The notice the deprecated alias adds to its response.
#[derive(Debug, Serialize)]
struct Deprecation {
    #[serde(rename = "use")]
    use_instead: &'static str,
    refuses_from: String,
}

/// The first day (UTC) on which `get_provenance_chain` refuses instead of
/// forwarding to `get_provenance` shape=chain.
pub const GET_PROVENANCE_CHAIN_REFUSES_FROM: NaiveDate = match NaiveDate::from_ymd_opt(2027, 1, 31)
{
    Some(d) => d,
    None => panic!("2027-01-31 is a valid date"),
};

/// What the deprecated `get_provenance_chain` alias does on a given day.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AliasVerdict {
    /// Serve the chain, with a `deprecated` notice.
    Forward,
    /// Refuse with the retired error ([`retired_refusal`]).
    Refuse,
}

/// The alias's verdict for `today` (a UTC date): it forwards up to the day
/// before [`GET_PROVENANCE_CHAIN_REFUSES_FROM`] and refuses from that day on.
#[must_use]
pub fn chain_alias_verdict(today: NaiveDate) -> AliasVerdict {
    if today >= GET_PROVENANCE_CHAIN_REFUSES_FROM {
        AliasVerdict::Refuse
    } else {
        AliasVerdict::Forward
    }
}

/// The alias's replacement, as the deprecation notice names it.
const ALIAS_USE_INSTEAD: &str = "get_provenance with shape=\"chain\"";

/// The refusal `get_provenance_chain` returns once retired: JSON-RPC
/// `INVALID_REQUEST` (-32600, a caller error, not retried), nothing written,
/// with `data` = `{"status":"retired","surface":"get_provenance_chain",
/// "replacement":"get_provenance shape=chain","retryable":false}`.
#[must_use]
pub fn retired_refusal() -> McpError {
    McpError::invalid_request(
        format!(
            "get_provenance_chain was retired on {}: call {ALIAS_USE_INSTEAD} (same \
             parameters, same response). Nothing was written; do not retry.",
            GET_PROVENANCE_CHAIN_REFUSES_FROM.format("%Y-%m-%d")
        ),
        Some(serde_json::json!({
            "status": "retired",
            "surface": "get_provenance_chain",
            "replacement": "get_provenance shape=chain",
            "retryable": false,
        })),
    )
}

/// The chain response: `{root, nodes, edges, truncated, cycles}`.
///
/// `get_provenance` calls this for `shape="chain"`, after it has validated
/// the shape and clamped `max_depth`.
///
/// # Errors
/// `invalid_params` for a malformed `claim_id`; an internal error when the
/// walk fails.
pub async fn chain_response(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: GetProvenanceChainParams,
) -> Result<CallToolResult, McpError> {
    chain_result(server, viewer, params, "get_provenance", None).await
}

/// The deprecated `get_provenance_chain` alias while it still forwards: the
/// chain response plus `deprecated: {use, refuses_from}`. The caller decides
/// with [`chain_alias_verdict`] first, and refuses with [`retired_refusal`]
/// instead from [`GET_PROVENANCE_CHAIN_REFUSES_FROM`] on.
///
/// # Errors
/// As [`chain_response`].
pub async fn chain_alias_forward(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: GetProvenanceChainParams,
) -> Result<CallToolResult, McpError> {
    let notice = Deprecation {
        use_instead: ALIAS_USE_INSTEAD,
        refuses_from: GET_PROVENANCE_CHAIN_REFUSES_FROM
            .format("%Y-%m-%d")
            .to_string(),
    };
    chain_result(server, viewer, params, "get_provenance_chain", Some(notice)).await
}

/// The served `get_provenance_chain` tool, with the day (UTC) injected so the
/// dated contract is testable: from [`GET_PROVENANCE_CHAIN_REFUSES_FROM`] it
/// returns [`retired_refusal`] BEFORE the caller is resolved, so a retired
/// call reads and writes nothing; until then it resolves the caller and
/// answers with [`chain_alias_forward`].
///
/// `resolve_caller` is the `#[tool]` body's `request_viewer(self, auth)`
/// future, not yet polled: viewer acquisition stays in `server.rs` (the
/// `tool_viewer_coverage` lint), and a future does nothing until it is
/// awaited, so a retired call never resolves the caller.
///
/// # Errors
/// [`retired_refusal`] from the retirement date; otherwise a caller that
/// does not resolve, or as [`chain_response`].
pub async fn get_provenance_chain_alias<R>(
    server: &EpiGraphMcpFull,
    today: NaiveDate,
    resolve_caller: R,
    params: GetProvenanceChainParams,
) -> Result<CallToolResult, McpError>
where
    R: std::future::Future<Output = Result<epigraph_db::visibility::Viewer, McpError>>,
{
    if chain_alias_verdict(today) == AliasVerdict::Refuse {
        return Err(retired_refusal());
    }
    let viewer = resolve_caller.await?;
    chain_alias_forward(server, &viewer, params).await
}

async fn chain_result(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: GetProvenanceChainParams,
    tool: &'static str,
    deprecated: Option<Deprecation>,
) -> Result<CallToolResult, McpError> {
    let claim_id = parse_uuid(&params.claim_id)?;
    let max_depth = params.max_depth.unwrap_or(4);

    let mut read = server.read_as(viewer, tool).await?;
    let chain = ProvenanceChainRepository::chain_marked_conn(
        &mut read,
        viewer,
        claim_id,
        max_depth,
        params.relationships.as_deref(),
        params.include_retired.unwrap_or(false),
    )
    .await
    .map_err(internal_error)?;

    let ids: Vec<uuid::Uuid> = chain.nodes.iter().map(|n| n.id).collect();
    let uncommitted =
        epigraph_db::CandidateStateRepository::uncommitted_among(&mut read, viewer, &ids, &[])
            .await
            .map_err(internal_error)?;

    let response = ChainResponse {
        root: chain.root.to_string(),
        nodes: chain
            .nodes
            .into_iter()
            .map(|n| ChainNode {
                id: n.id.to_string(),
                content: n.content,
                truth_value: n.truth_value,
                labels: n.labels,
                is_current: n.is_current,
                depth: n.depth,
                candidate_state: uncommitted.state_of(n.id),
            })
            .collect(),
        edges: chain
            .edges
            .into_iter()
            .map(|e| ChainEdge {
                source: e.source.to_string(),
                target: e.target.to_string(),
                relationship: e.relationship,
                retired: e.retired,
            })
            .collect(),
        truncated: chain.truncated,
        cycles: chain
            .cycles
            .into_iter()
            .map(|c| c.into_iter().map(|id| id.to_string()).collect())
            .collect(),
        deprecated,
    };

    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(&response).map_err(internal_error)?,
    )]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn day(y: i32, m: u32, d: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(y, m, d).unwrap()
    }

    #[test]
    fn the_alias_forwards_until_the_day_before_and_refuses_from_the_date() {
        assert_eq!(chain_alias_verdict(day(2026, 12, 5)), AliasVerdict::Forward);
        assert_eq!(chain_alias_verdict(day(2027, 1, 30)), AliasVerdict::Forward);
        assert_eq!(chain_alias_verdict(day(2027, 1, 31)), AliasVerdict::Refuse);
        assert_eq!(chain_alias_verdict(day(2030, 1, 1)), AliasVerdict::Refuse);
    }
}
