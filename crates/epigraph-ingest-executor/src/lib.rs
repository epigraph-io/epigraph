//! Persistence-layer executor for hierarchical workflow ingest plans.
//!
//! This crate consolidates the workflow-ingest execution logic that was
//! previously duplicated between `epigraph-mcp::tools::workflow_ingest` and
//! `epigraph-api::routes::workflows`. Both call sites now reduce to a thin
//! wrapper that builds an [`epigraph_ingest::workflow::IngestPlan`] and calls
//! [`execute_workflow_ingest_plan`].

pub mod authorship;
pub mod error;
pub mod owner;
pub mod system_agent;
pub mod workflow;
pub mod workflow_match;
pub mod workflow_plan;
pub mod workflow_steps;

pub use authorship::record_caller_authorship;
pub use error::IngestExecutorError;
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
    lineage_name_taken_conn, matching_workflow_conn, WorkflowGoalMatch,
    STORE_WORKFLOW_MATCH_THRESHOLD,
};
pub use workflow_steps::{add_step, delete_step, AddStepResult, DeleteStepResult, StepOpError};
