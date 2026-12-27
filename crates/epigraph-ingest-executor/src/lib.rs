//! Persistence-layer executor for hierarchical workflow ingest plans.
//!
//! This crate consolidates the workflow-ingest execution logic that was
//! previously duplicated between `epigraph-mcp::tools::workflow_ingest` and
//! `epigraph-api::routes::workflows`. Both call sites now reduce to a thin
//! wrapper that builds an [`epigraph_ingest::common::plan::IngestPlan`] and calls
//! [`execute_workflow_ingest_plan`].
//!
//! # Plan ownership (backlog 854d6d78)
//!
//! `epigraph-ingest` builds an `IngestPlan` for documents and for workflows.
//! Which crate EXECUTES a plan depends on its kind:
//!
//! * **Workflow plans: this crate.** It owns their persistence: the workflow's
//!   claims, edges and steps ([`execute_workflow_ingest_plan`],
//!   [`execute_workflow_ingest_plan_in_group`], [`add_step`], [`delete_step`]).
//!   A front end that ingests a workflow builds the plan and calls this crate;
//!   it does not write a workflow's rows itself.
//! * **Document plans: not this crate.** The document walk (full and spine
//!   levels) lives in `epigraph-service` (`epigraph_service::ingest`, backlog
//!   15f37caf), on a `Ctx`, next to the DS auto-wiring
//!   (`epigraph_service::ds_auto`) every document ingest runs. The MCP
//!   ingest tools and the operator CLI are thin callers of it, so do not move
//!   it here.
//! * **Other shared logic: `epigraph-service`.** An operation more than one
//!   front end needs, that is not workflow-plan persistence, goes into the
//!   service crate, never into a front end and not into this crate
//!   (`docs/architecture/crate-layering.md`; ruling d50fa04d).

pub mod authorship;
pub mod error;
mod goal_tokens;
pub mod owner;
pub mod system_agent;
pub mod workflow;
pub mod workflow_match;
pub mod workflow_plan;
pub mod workflow_steps;

pub use authorship::record_caller_authorship;
pub use error::IngestExecutorError;
pub use goal_tokens::MAX_GOAL_BYTES;
pub use owner::{caller_writes_group_now, resolve_caller_owner, CallerOwner, OwnerSource};
pub use system_agent::{
    get_or_create_system_agent, require_caller_write_authority, system_agent_write_authority,
    SystemAgentAuthority,
};
pub use workflow::{
    execute_workflow_ingest_plan, execute_workflow_ingest_plan_in_group,
    refuse_malformed_workflow_plan, require_caller_writes_group, InsertedPlanEdge, ReusedClaim,
    WorkflowIngestExecutionResult,
};
pub use workflow_match::{
    lineage_name_taken_conn, matching_workflow_conn, WorkflowGoalMatch, WorkflowGoalQuery,
    MAX_CANDIDATES, STORE_WORKFLOW_MATCH_THRESHOLD,
};
pub use workflow_steps::{
    add_step, add_step_as, delete_step, AddStepResult, DeleteStepResult, StepOpError,
};
