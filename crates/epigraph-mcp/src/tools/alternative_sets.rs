//! `mcp__epigraph__suggest_alternative_sets` — surface candidate
//! `alternative_of` pairs by finding `contradicts` edges between supporters of
//! a shared target.
//!
//! Pure suggestion: the operator promotes a pair by submitting an explicit
//! `alternative_of` edge. Auto-promotion would risk false positives (two
//! claims that contradict each other on a different axis may still both be
//! valid independent supporters of T).
//!
//! PR-09 moved the candidate-finder SQL to
//! `epigraph_db::AlternativeSetRepository::scan_candidates`. The previous note
//! here said it would move "if a second caller ever appears"; the actual rule
//! (CLAUDE.md) has no such condition, and the statement was reading
//! `pignistic_prob`, `labels` and claim ids corpus-wide with no `Viewer` in
//! scope. It is now viewer-scoped on all three claims in a candidate.

use rmcp::model::{CallToolResult, ContentBlock};

use crate::errors::{from_service, internal_error, McpError};
use crate::server::EpiGraphMcpFull;

fn success_json(value: &impl serde::Serialize) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(value).map_err(internal_error)?,
    )]))
}

// The suggestions' parameters, answer and core (backlog 36c354e5): defined in
// the service crate with the core both this tool and its HTTP twin run,
// re-exported here under their old paths.
use epigraph_service::alternative_sets::{parse_target, scan_suggestions};
pub use epigraph_service::alternative_sets::{
    suggest_alternative_sets_on, SuggestAlternativeSetsParams, SuggestAlternativeSetsResponse,
    SuggestedAlternativePair,
};

pub async fn suggest_alternative_sets(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: SuggestAlternativeSetsParams,
) -> Result<CallToolResult, McpError> {
    // Parsed before a connection is taken, as it always was.
    let target_filter = parse_target(&params).map_err(from_service)?;
    let mut read = server.read_as(viewer, "suggest_alternative_sets").await?;
    let answer = scan_suggestions(&mut read, viewer, target_filter, &params)
        .await
        .map_err(from_service)?;
    read.commit().await.map_err(internal_error)?;
    success_json(&answer)
}
