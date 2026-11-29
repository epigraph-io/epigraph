//! What an outcome report says about the step rows it could not attribute to
//! a step, shared by both transports of `report_hierarchical_outcome` (the
//! MCP tool and the HTTP route) so they say, and log, the same thing.
//!
//! Moved from `epigraph-mcp`'s `tools::workflow_hierarchical`, which
//! re-exports both items, so the HTTP route reaches them without depending on
//! the MCP crate (backlog c30363a8).

/// The disclosure a report carries when some of its rows could not be
/// attributed to a step: which `step_index` values were recorded with a NULL
/// `step_claim_id`, and a warning saying why. `None` when every row resolved.
///
/// The warning names all THREE causes and never says which applied, and never
/// how many steps the plan has: telling "out of range" apart from "not visible
/// to you", or from a readable step whose plan position the caller cannot
/// prove (`WorkflowRepository::plan_step_claim_ids` returns only the provable
/// prefix; backlog 0f35c13b), would disclose that a step the caller cannot
/// read exists. Shared with
/// the HTTP route (`epigraph-api` `routes/workflows.rs`) so both transports
/// say the same thing.
#[must_use]
pub fn unresolved_steps_warning(unresolved: &[usize]) -> Option<String> {
    if unresolved.is_empty() {
        return None;
    }
    Some(format!(
        "{} step row(s) were recorded with a null step_claim_id: step_index {:?} did not match \
         a step of this workflow that you can read (the index is out of range, the step is not \
         visible to you, or its position in the plan cannot be established from the steps you \
         can read). The run and its counters were recorded.",
        unresolved.len(),
        unresolved
    ))
}

/// The message both transports log (`tracing::warn!`) when an outcome report
/// recorded step rows with a NULL `step_claim_id`. Like
/// [`unresolved_steps_warning`] it lists every cause and never says which
/// applied. Shared with the HTTP route (`epigraph-api` `routes/workflows.rs`).
pub const UNRESOLVED_STEPS_LOG: &str =
    "outcome report: behavioral_executions rows recorded with a NULL step_claim_id \
     (step_index out of range, the step is not visible to the reporter, or its position in the \
     plan cannot be established from the steps the reporter can read)";
