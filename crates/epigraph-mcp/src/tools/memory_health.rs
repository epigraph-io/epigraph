//! `memory_health_stats` MCP tool (backlog c9e81bb0): write-path
//! operation-classification telemetry for one agent over a window.
//!
//! How often does an agent create a claim while a near-identical one is
//! already in the graph? The novelty gate (`tools::novelty_gate`) decides
//! every `submit_claim` / `memorize` submission, and each submission writes
//! exactly one verb-edge, which records the gate's band and the nearest
//! distance (`novelty_gate::GateTelemetry`): `AUTHORED` for an insertion,
//! `CORROBORATED` for a corroboration or an exact resubmit (ownership spec
//! P4; rows written before P4 carry `AUTHORED` for those too and are counted
//! alike). This tool counts those edges, so the telemetry needs no table of
//! its own.
//!
//! The band and distance are measured against the nearest claim the
//! submission's own audience can read (`GateTelemetry::of_verdict`), never a
//! narrower claim the author alone could see, because the edge carrying them
//! is read by that audience.
//!
//! Read-only, on the caller's stamped read: a submission is counted only when
//! the caller can read its verb-edge and the claim it names.

use rmcp::model::{CallToolResult, ContentBlock};
use serde::Serialize;

use crate::errors::{internal_error, invalid_params, McpError};
use crate::server::EpiGraphMcpFull;
use crate::tools::novelty_gate::DEFAULT_NOVELTY_THRESHOLD;
use crate::types::MemoryHealthStatsParams;

/// The window when the caller names none.
pub const DEFAULT_WINDOW_DAYS: u32 = 7;

/// The longest window accepted.
pub const MAX_WINDOW_DAYS: u32 = 365;

/// The upper bound (exclusive) of the false-create band. Its lower bound is
/// the gate's default threshold ([`DEFAULT_NOVELTY_THRESHOLD`]): below it a
/// submission is deduplicated by default, so an insertion there is counted as
/// `duplicate_inserted`, not as a false create.
pub const FALSE_CREATE_MAX_DISTANCE: f64 = 0.30;

#[derive(Debug, Serialize)]
struct Band {
    min: f64,
    max: f64,
}

#[derive(Debug, Serialize)]
struct Deduplicated {
    /// The agent's own claim found by exact content: nothing inserted.
    content_hash: i64,
    /// A semantic duplicate corroborated instead of inserted.
    corroborated: i64,
}

#[derive(Debug, Serialize)]
struct Distribution {
    fresh: i64,
    near_duplicate: i64,
    duplicate_inserted: i64,
    corroborated: i64,
    exact_resubmit: i64,
    skipped: i64,
    /// Submissions written before the band was recorded.
    unrecorded: i64,
}

#[derive(Debug, Serialize)]
struct MemoryHealthStats {
    agent_id: String,
    window_days: u32,
    since: String,
    submissions: i64,
    insertions: i64,
    deduplicated: Deduplicated,
    /// `(deduplicated.content_hash + deduplicated.corroborated) / submissions`.
    dedup_rate: Option<f64>,
    operation_distribution: Distribution,
    /// Insertions the gate ran on: the denominator of the two rates below.
    gated_insertions: i64,
    /// `operation_distribution.near_duplicate / gated_insertions`.
    near_duplicate_rate: Option<f64>,
    false_creates: i64,
    /// `false_creates / gated_insertions`.
    false_create_rate: Option<f64>,
    false_create_band: Band,
    /// Insertions whose claim carries the `near-duplicate` label, including
    /// ones written before the band was recorded (a caller may set the label
    /// too).
    near_duplicate_labelled: i64,
}

/// `numerator / denominator`, `None` when the denominator is zero.
#[allow(clippy::cast_precision_loss)]
fn rate(numerator: i64, denominator: i64) -> Option<f64> {
    (denominator > 0).then_some(numerator as f64 / denominator as f64)
}

/// The window the caller asked for, refused outside `1..=MAX_WINDOW_DAYS`.
fn window_days(raw: Option<u32>) -> Result<u32, McpError> {
    match raw.unwrap_or(DEFAULT_WINDOW_DAYS) {
        d @ 1..=MAX_WINDOW_DAYS => Ok(d),
        d => Err(invalid_params(format!(
            "window_days must be 1..={MAX_WINDOW_DAYS}; got {d}"
        ))),
    }
}

/// See the module docs.
///
/// # Errors
/// `invalid_params` for a malformed `agent_id`, a window outside
/// `1..=MAX_WINDOW_DAYS`, or no `agent_id` from a caller with no principal;
/// an internal error when the read fails.
pub async fn memory_health_stats(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: MemoryHealthStatsParams,
) -> Result<CallToolResult, McpError> {
    let window_days = window_days(params.window_days)?;
    let agent = match params.agent_id.as_deref().map(str::trim) {
        Some(s) if !s.is_empty() => uuid::Uuid::parse_str(s)
            .map_err(|e| invalid_params(format!("invalid agent_id {s:?}: {e}")))?,
        _ => viewer.principal().ok_or_else(|| {
            invalid_params("agent_id is required: this caller has no agent of its own")
        })?,
    };
    let since = chrono::Utc::now() - chrono::Duration::days(i64::from(window_days));

    let mut read = server.read_as(viewer, "memory_health_stats").await?;
    let t = epigraph_db::EdgeRepository::authored_write_telemetry(
        &mut *read,
        viewer,
        agent,
        since,
        DEFAULT_NOVELTY_THRESHOLD,
        FALSE_CREATE_MAX_DISTANCE,
    )
    .await
    .map_err(internal_error)?;
    read.commit().await.map_err(internal_error)?;

    let out = MemoryHealthStats {
        agent_id: agent.to_string(),
        window_days,
        since: since.to_rfc3339(),
        submissions: t.submissions,
        insertions: t.insertions,
        deduplicated: Deduplicated {
            content_hash: t.content_hash_dedups,
            corroborated: t.corroborated,
        },
        dedup_rate: rate(t.content_hash_dedups + t.corroborated, t.submissions),
        operation_distribution: Distribution {
            fresh: t.fresh,
            near_duplicate: t.near_duplicate,
            duplicate_inserted: t.duplicate_inserted,
            corroborated: t.corroborated,
            exact_resubmit: t.exact_resubmit,
            skipped: t.skipped,
            unrecorded: t.submissions - t.with_band,
        },
        gated_insertions: t.gated_insertions,
        near_duplicate_rate: rate(t.near_duplicate, t.gated_insertions),
        false_creates: t.false_creates,
        false_create_rate: rate(t.false_creates, t.gated_insertions),
        false_create_band: Band {
            min: DEFAULT_NOVELTY_THRESHOLD,
            max: FALSE_CREATE_MAX_DISTANCE,
        },
        near_duplicate_labelled: t.near_duplicate_labelled,
    };
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(&out).map_err(internal_error)?,
    )]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_window_defaults_to_seven_days_and_is_bounded() {
        assert_eq!(window_days(None).unwrap(), DEFAULT_WINDOW_DAYS);
        assert_eq!(window_days(Some(1)).unwrap(), 1);
        assert_eq!(window_days(Some(MAX_WINDOW_DAYS)).unwrap(), MAX_WINDOW_DAYS);
        assert!(window_days(Some(0)).is_err());
        assert!(window_days(Some(MAX_WINDOW_DAYS + 1)).is_err());
    }

    #[test]
    fn a_rate_over_nothing_is_none() {
        assert_eq!(rate(0, 0), None);
        assert_eq!(rate(1, 4), Some(0.25));
    }
}
