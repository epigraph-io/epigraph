//! `sweep_semantic_duplicates` MCP tool (backlog e3732d16 / design F4).
//!
//! The sweep itself lives in the service crate,
//! [`epigraph_service::dedup_sweep`], whose module doc carries the design (dry
//! run by default, the maintenance connection under operator decision D9, the
//! audited act-then-cascade per pair). It moved there with backlog ac09c8d7 so
//! the operator CLI of the same name runs it without depending on this crate.
//! This module keeps the MCP tool body and a [`sweep`] that takes the tool's
//! parameters, converting them into the service's
//! [`SweepInput`](epigraph_service::dedup_sweep::SweepInput).

use epigraph_db::repos::claim::KeysetPosition;
use rmcp::model::{CallToolResult, ContentBlock};
use uuid::Uuid;

use crate::errors::{internal_error, invalid_params, McpError};
use crate::types::SweepSemanticDuplicatesParams;

pub use epigraph_service::dedup_sweep::{
    collapse_pair_act, ClusterOut, SweepInput, SweepResponse, SWEEP_DEFERRAL_REASON,
    SWEEP_REPLAYED_BY,
};

const BAD_CURSOR: &str = "after is not a cursor; pass a previous page's next_cursor";

/// The service input for the tool's parameters.
///
/// # Errors
/// `DbError::InvalidData` naming the first `agent_scope` entry that is not a
/// UUID, or an `after` that is not a cursor.
fn sweep_input(params: &SweepSemanticDuplicatesParams) -> Result<SweepInput, epigraph_db::DbError> {
    let agent_scope = params
        .agent_scope
        .as_ref()
        .map(|v| {
            v.iter()
                .map(|s| {
                    s.parse::<Uuid>()
                        .map_err(|e| epigraph_db::DbError::InvalidData {
                            reason: format!("agent_scope entry {s:?} is not a UUID: {e}"),
                        })
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?;
    let after = params
        .after
        .as_deref()
        .map(|token| {
            KeysetPosition::decode(token).ok_or_else(|| epigraph_db::DbError::InvalidData {
                reason: BAD_CURSOR.to_string(),
            })
        })
        .transpose()?;
    Ok(SweepInput {
        similarity_threshold: params.similarity_threshold,
        agent_scope,
        labels_scope: params.labels_scope.clone(),
        dry_run: params.dry_run,
        limit: params.limit,
        after,
        offset: params.offset,
    })
}

/// [`epigraph_service::dedup_sweep::sweep`] on the tool's parameters, on
/// `session`'s connection, attributed to `acting_agent`.
///
/// # Errors
/// A malformed `agent_scope` entry or cursor (`sweep_input`), or the sweep's
/// own.
pub async fn sweep(
    session: &mut epigraph_db::MaintenanceSession<'_>,
    params: &SweepSemanticDuplicatesParams,
    acting_agent: Uuid,
) -> Result<SweepResponse, epigraph_db::DbError> {
    let input = sweep_input(params)?;
    epigraph_service::dedup_sweep::sweep(session, &input, acting_agent).await
}

/// The MCP tool body: [`sweep`], attributed to `acting_agent` (the server's
/// own agent), as a tool result. Reached only on a server with a maintenance
/// pool attached, which under D9 is a test harness; a real server answers
/// MOVED before this (`maintenance::maintenance_tool_session`).
///
/// # Errors
/// An MCP internal error on a read failure.
pub async fn sweep_semantic_duplicates(
    session: &mut epigraph_db::MaintenanceSession<'_>,
    params: SweepSemanticDuplicatesParams,
    acting_agent: Uuid,
) -> Result<CallToolResult, McpError> {
    // A malformed scope or cursor is the caller's error, answered as such (not as an
    // internal error) before anything runs.
    for s in params.agent_scope.iter().flatten() {
        crate::errors::parse_uuid(s)?;
    }
    if let Some(token) = params.after.as_deref() {
        if KeysetPosition::decode(token).is_none() {
            return Err(invalid_params(BAD_CURSOR));
        }
        if params.offset.unwrap_or(0) > 0 {
            return Err(invalid_params("pass either after or offset, not both"));
        }
    }
    let response = sweep(session, &params, acting_agent)
        .await
        .map_err(internal_error)?;
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(&response).map_err(internal_error)?,
    )]))
}
