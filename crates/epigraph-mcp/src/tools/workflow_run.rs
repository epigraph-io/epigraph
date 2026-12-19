//! `start_workflow_run`: lock one generation of a hierarchical workflow for a
//! run and hand back its frozen plan (migration 425, backlog e85a6d5f).
//!
//! A harness outside the host that pins generations otherwise chains
//! `find_workflow_hierarchical` and `get_workflow_plan` and reports with
//! nothing tying the report to the plan it read. This tool resolves the
//! generation, reads the plan exactly as `get_workflow_plan` does
//! (`epigraph_ingest_executor::workflow_plan::frozen_plan`) and records the run
//! on ONE transaction stamped with the caller; `report_hierarchical_outcome`
//! with the returned `run_id` is then refused unless it reports that
//! generation.

use rmcp::model::{CallToolResult, ContentBlock};
use uuid::Uuid;

use crate::errors::{internal_error, invalid_params, parse_uuid, McpError};
use crate::server::EpiGraphMcpFull;
use crate::types::StartWorkflowRunParams;

/// Which generation a run locks: an exact `workflows` row, or the live head of
/// a lineage.
enum RunTarget<'a> {
    Id(Uuid),
    LiveHead(&'a str),
}

fn run_target(params: &StartWorkflowRunParams) -> Result<RunTarget<'_>, McpError> {
    let id = params
        .workflow_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let name = params
        .canonical_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match (id, name) {
        (Some(id), None) => Ok(RunTarget::Id(parse_uuid(id)?)),
        (None, Some(name)) => Ok(RunTarget::LiveHead(name)),
        _ => Err(invalid_params(
            "give exactly one of workflow_id (that generation) or canonical_name (its live head)",
        )),
    }
}

/// Start a run: resolve the generation, read its frozen plan and record the
/// run, all on one transaction stamped with `viewer`, so the plan returned is
/// the plan of the generation the run row locks. Nothing is written when any
/// step refuses.
///
/// # Errors
/// `invalid_params` for a malformed or ambiguous target, a malformed
/// portability filter or a generation it does not admit, a caller with no
/// principal (a run belongs to its starter), a lineage with no live
/// generation the caller reads, and a plan that is not found (exactly
/// `get_workflow_plan`'s answer); `internal_error` for a server with no
/// tenancy-aware pool and for a database fault.
pub async fn start_workflow_run(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: StartWorkflowRunParams,
) -> Result<CallToolResult, McpError> {
    let target = run_target(&params)?;
    let portability =
        crate::tools::workflow_hierarchical::parse_portability(params.portability.as_deref())?;
    let principal = viewer.principal().ok_or_else(|| {
        invalid_params(
            "start_workflow_run needs an authenticated caller: a run belongs to the principal \
             that started it",
        )
    })?;
    let scoped = server.scoped.as_ref().ok_or_else(|| {
        crate::errors::internal_error_text(
            "start_workflow_run needs a tenancy-aware pool; this server has none",
        )
    })?;
    let mut tx = scoped
        .begin_as(viewer)
        .await
        .map_err(crate::errors::db_caller_error)?;

    let workflow_id = match target {
        RunTarget::Id(id) => id,
        RunTarget::LiveHead(name) => {
            epigraph_db::WorkflowRunRepository::live_head(&mut tx, viewer, name)
                .await
                .map_err(internal_error)?
                .ok_or_else(|| {
                    invalid_params(format!(
                        "workflow {name:?}: no generation you can read that is not retired"
                    ))
                })?
        }
    };
    let not_found = || invalid_params(format!("workflow plan {workflow_id} not found"));
    let stored = epigraph_db::WorkflowRepository::stored_portability(&mut *tx, workflow_id)
        .await
        .map_err(internal_error)?
        .ok_or_else(not_found)?;
    let plan = epigraph_ingest_executor::workflow_plan::frozen_plan(&mut tx, viewer, workflow_id)
        .await
        .map_err(internal_error)?
        .ok_or_else(not_found)?;
    // The portability filter (backlog 893cb6d6) tests the generation the run
    // would lock, on the run's own transaction; a live head that fails it is
    // refused, never swapped for an older generation that passes. The marker
    // counts only for the plan it was set on: while the `wfd1` stored with it
    // equals this plan's digest. A plan edited in place since (add_step,
    // delete_step, a re-pointing cascade) is unmarked until marked again.
    let digest = plan.digest_echo.as_deref();
    let effective = stored.effective(digest);
    if let Some(filter) = portability.as_ref() {
        if !filter.admits_stored(effective) {
            let marked = if stored.is_stale(digest) {
                format!(
                    "unmarked (host-bound): its {:?} marker does not match the plan you would \
                     lock (the plan was edited after it was marked, is not wholly readable to \
                     you, or the marker was stored without a plan digest; this plan's wfd1: \
                     {}), so the owning team must mark it again",
                    stored.marker.as_deref().unwrap_or_default(),
                    digest.unwrap_or("absent")
                )
            } else {
                epigraph_db::PortabilityMarker::of_stored(effective)
                    .map_or_else(|| "unmarked (host-bound)".to_string(), |m| m.as_stored())
            };
            return Err(invalid_params(format!(
                "workflow {workflow_id} is {marked}, which the portability filter {:?} does not \
                 admit; no run was started",
                filter.as_sql_arg()
            )));
        }
    }
    let run = epigraph_db::WorkflowRunRepository::start(
        &mut tx,
        viewer,
        principal,
        workflow_id,
        plan.digest_echo.as_deref(),
    )
    .await
    .map_err(internal_error)?
    .ok_or_else(not_found)?;
    tx.commit().await.map_err(internal_error)?;

    let response = serde_json::json!({
        "run_id": run.id,
        "workflow_id": run.workflow_id,
        "canonical_name": run.canonical_name,
        "generation": run.generation,
        "wfd1": run.wfd1,
        "portability": epigraph_db::PortabilityMarker::of_stored(effective)
            .map(|m| m.as_stored()),
        "plan": plan,
    });
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(&response).map_err(internal_error)?,
    )]))
}
