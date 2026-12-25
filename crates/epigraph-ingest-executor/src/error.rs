//! Error type for the ingest executor.

use thiserror::Error;

/// Errors that can be raised while executing a workflow ingest plan.
///
/// Callers (MCP and API handlers) map this into their own error type
/// (`McpError`, `ApiError`, etc.) at the wrapper boundary.
#[derive(Error, Debug)]
pub enum IngestExecutorError {
    /// Raw `sqlx` error from inline queries (UPDATE / SELECT COUNT(*)).
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    /// Repository-layer error from `epigraph_db`.
    #[error("repository error: {0}")]
    Repository(#[from] epigraph_db::DbError),

    /// Failed to look up or create an agent (system or author).
    #[error("agent creation failed: {0}")]
    AgentCreation(String),

    /// The system role has no row in migration 148's `system_agents` and the
    /// database is ARMED (migration 122), so the resolver refuses rather than
    /// derive the identity from its public-constant key: once armed, the
    /// system agent is exactly the registered one. Raised before anything is
    /// written.
    #[error(
        "the {role} system agent is not registered in system_agents and this database is armed \
         (migration 122): workflow ingest is refused until a maintenance session registers it \
         (epigraph-operator register-system-agent --role {role} --agent <id> --reason <text> \
         --apply). Nothing was written"
    )]
    SystemAgentUnregistered { role: &'static str },

    /// A declared-tenancy ingest names a group the CALLING agent itself does
    /// not write: it holds no live `writer` / `admin` membership of it. The
    /// caller's human writing the group does not count (an agent writes only
    /// where it is itself a member). Raised before anything is written.
    #[error(
        "the calling agent {caller} holds no live writer or admin membership of group {group}, \
         so it may not declare that group as the tenancy of a workflow ingest (its own \
         membership is required; its operator's does not count). Nothing was written"
    )]
    CallerNotGroupWriter {
        caller: uuid::Uuid,
        group: uuid::Uuid,
    },

    /// A NEW generation of a group lineage inherits its predecessor's group
    /// (ruling R-98 Q6(a)), and the calling agent itself holds no live
    /// `writer` / `admin` membership of that group, so it may not extend the
    /// lineage. Raised before anything is written.
    #[error(
        "the new generation inherits group {group} from the lineage it extends (a generation \
         of a group-private lineage stays in that group), and the calling agent {caller} holds \
         no live writer or admin membership of it. Nothing was written"
    )]
    InheritedGroupNotWritable {
        caller: uuid::Uuid,
        group: uuid::Uuid,
    },

    /// A declared PUBLIC tenancy on a new generation of a group-private
    /// lineage: it would publish the lineage. Raised before anything is
    /// written; the generation inherits the lineage's group when it declares
    /// none, or moves to another group the caller writes when it declares
    /// that group.
    #[error(
        "canonical_name '{canonical_name}' is a lineage private to group {group}; a new \
         generation of it cannot be declared public. Omit tenancy (the generation stays in the \
         lineage's group) or declare a group you write. Nothing was written"
    )]
    DeclaredPublicOverGroupLineage {
        canonical_name: String,
        group: uuid::Uuid,
    },

    /// A caller-authored workflow write was handed a viewer with no
    /// principal: there is no agent to author the rows as.
    #[error(
        "a workflow write needs an authenticated agent principal to write as; this request \
         names none. Nothing was written"
    )]
    CallerUnidentified,

    /// A declared-tenancy ingest's plan names a claim that already exists and
    /// that is private to a group the CALLING agent reads but does not write.
    /// The ingest would write
    /// `executes` / `decomposes_to` edges to it, which row security assigns to
    /// that group, on the system agent's stamp: a write into a group the caller
    /// holds no membership of. Raised on the stamped transaction before any
    /// edge is written, so the whole ingest rolls back. The message names the
    /// claim (its id is derived from the plan's own text) and never its group.
    #[error(
        "the plan reuses claim {claim_id}, which already exists and is private to a group the \
         calling agent does not write, so a declared-tenancy ingest may not link it. Nothing \
         was written"
    )]
    ReusedClaimOutsideCallerGroups { claim_id: uuid::Uuid },

    /// Failed to insert the workflow row.
    #[error("workflow row insert failed: {0}")]
    WorkflowInsert(String),

    /// The plan's `(canonical_name, generation)` is already held by a
    /// `workflows` row this ingest's stamp cannot read (migration 183: the row
    /// carries its plan's tenancy). Writing this plan's claims and `executes`
    /// edges under that row would extend a plan the ingest has no view of, so
    /// nothing is written. Raised before any claim or edge; the message never
    /// names the row's id or group. A caller's payload conflict, not a fault:
    /// retrying the same payload is refused again.
    #[error(
        "workflow {canonical_name:?} generation {generation} already exists and is not readable \
         by this ingest. Nothing was written"
    )]
    WorkflowOutsideView {
        canonical_name: String,
        generation: i32,
    },

    /// A caller-authored ingest's row insert did nothing: a row with the
    /// plan's `(canonical_name, generation)` already exists (read before the
    /// walk, or committed by another caller while the insert waited on the
    /// unique index), the ingest's stamp reads it, and it shows no plan. The
    /// walk would attach the caller's claims and edges to a row it did not
    /// create, so it stops here, before writing anything under the row, and
    /// rolls back to where it began. The entry point must check its lineage
    /// authority over `workflow_id` on the same transaction and, when it is
    /// admitted, run the walk again with that row admitted. Never shown to a
    /// caller as is: an entry point that does not handle it maps it to a
    /// refusal that does not name the row.
    #[error(
        "workflow {canonical_name:?} generation {generation} already exists; writing under it \
         needs authority over it. Nothing was written"
    )]
    ExistingWorkflowNeedsAuthority {
        workflow_id: uuid::Uuid,
        canonical_name: String,
        generation: i32,
    },

    /// Plan structure violated an executor invariant.
    /// A caller-authored workflow write names a lineage (its own
    /// `canonical_name`, or the `parent_canonical_name` it extends) that has
    /// rows the caller cannot read (migration 202). Extending it would mint a
    /// generation every member would then resolve as the lineage's head.
    #[error(
        "workflow lineage {canonical_name:?} has generations this caller cannot read, so it may \
         not write to it. Nothing was written"
    )]
    LineageOutsideView { canonical_name: String },

    #[error("plan inconsistency: {0}")]
    PlanInconsistency(String),

    /// A planned claim has blank content, which would violate the DB
    /// `claims_content_not_empty` constraint. The embedded `path` names the
    /// extraction field responsible (e.g. `"phases[2].summary"`).
    #[error("blank claim content at {path}: claim content must not be empty or whitespace-only")]
    InvalidContent { path: String },

    /// A planned claim's confidence (a step's, which its operations inherit)
    /// is outside `[0.0, 1.0]`, NaN and infinities included. The error names
    /// the extraction path (e.g. `"phases[0].steps[1].confidence"`). Raised
    /// before anything is written; it used to be clamped (backlog 41cd11dd).
    #[error("{0}")]
    ConfidenceOutOfRange(epigraph_core::UnitIntervalError),

    /// A planned edge would join a claim to itself, which `edges` does not
    /// store. Equal texts at the thesis, phase and step levels of one workflow
    /// are one claim, so this is a step or phase repeated in a row, an item
    /// with its parent's text, or a relationship between two such items.
    /// `items` names the extraction paths of that claim. Refused rather than
    /// skipped: a plan holds a claim once, so a skipped repeat would leave a
    /// gap in `plan_index` and move every later step's index. Raised before
    /// anything is written.
    #[error(
        "the plan's {relationship} edge would join a claim to itself: {items}. Items of one \
         workflow with the same text are one claim: give each its own text or drop the repeat. \
         Nothing was written"
    )]
    RepeatedItem { relationship: String, items: String },

    /// The plan would write a content-less workflow generation: it plans no
    /// claims at all (any generation), or it is a NEW generation (> 0) that
    /// plans no level-2 step claims. Raised before anything is written.
    ///
    /// Generation 0 with a thesis and no steps stays legal: that is the
    /// `store_workflow` / `POST /workflows` `steps: []` scaffold that
    /// `add_step` fills in place.
    #[error(
        "empty workflow generation: {canonical_name} generation {generation} plans {level2} \
         step claims and {claims} claims in total; a workflow generation above 0 needs at least \
         one step, and every ingest needs at least one claim (steps under an unrecognised key \
         are ignored). Nothing was written; retrying the same payload will be refused again"
    )]
    EmptyGeneration {
        canonical_name: String,
        generation: i32,
        level2: usize,
        claims: usize,
    },

    /// A generation-0 ingest that names a `parent_canonical_name` (backlog
    /// 26a436c6). The parent is linked at `generation - 1`, which does not
    /// exist for generation 0, so the named parent used to link NOTHING: the
    /// row was stored parentless and inherited no parent link, tenancy or
    /// submitter from the workflow it named. Raised before anything is
    /// written. A re-ingest of an existing generation-0 row is still answered
    /// as already ingested (it writes nothing either way).
    #[error(
        "{canonical_name} generation 0 names parent_canonical_name '{parent_canonical_name}', \
         but generation 0 starts a lineage and links no parent (the parent is linked at \
         generation - 1). Omit parent_canonical_name, or ingest the variant at generation 1 \
         or above. Nothing was written"
    )]
    GenerationZeroNamesParent {
        canonical_name: String,
        parent_canonical_name: String,
    },

    /// A walk over an EXISTING public plan in a group the caller does not
    /// write (a planless row the walk refills): the plan's `executes` edges
    /// are the plan group's (migration 413), so they go through migration
    /// 414's definer, which re-checks the caller's live workflow authority in
    /// the database and refused it (`WFO07`, or `WFO01` / `WFO09`, all 42501);
    /// or 482's definer did, for a link from a reused plan claim. The entry
    /// point's gate admitted the caller over the row, so this is the gate and
    /// the database disagreeing (a link or grant that ended between
    /// the two, or a defect). Nothing was written.
    #[error(
        "workflow {canonical_name:?} generation {generation}: the database found no live \
         workflow authority of the calling agent {caller} over it, so its plan's edges \
         were not written. Nothing was written"
    )]
    PlanMemberRefused {
        canonical_name: String,
        generation: i32,
        caller: uuid::Uuid,
    },
}

impl IngestExecutorError {
    /// Whether this is one of the declared-tenancy refusals
    /// ([`Self::CallerNotGroupWriter`], [`Self::InheritedGroupNotWritable`],
    /// [`Self::DeclaredPublicOverGroupLineage`],
    /// [`Self::ReusedClaimOutsideCallerGroups`], [`Self::CallerUnidentified`],
    /// [`Self::PlanMemberRefused`]):
    /// a denial the caller can act
    /// on (403 / `INVALID_REQUEST`), not a fault.
    #[must_use]
    pub const fn is_declared_tenancy_refusal(&self) -> bool {
        matches!(
            self,
            Self::CallerNotGroupWriter { .. }
                | Self::InheritedGroupNotWritable { .. }
                | Self::DeclaredPublicOverGroupLineage { .. }
                | Self::ReusedClaimOutsideCallerGroups { .. }
                | Self::CallerUnidentified
                | Self::PlanMemberRefused { .. }
        )
    }
}
