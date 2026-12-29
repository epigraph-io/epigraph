//! Workflow management endpoints.
//!
//! Workflows are epistemic claims with the "workflow" label, containing
//! structured goal/steps/prerequisites content.
//!
//! ## Endpoints
//!
//! - `POST   /api/v1/workflows`              - Store a new workflow
//! - `GET    /api/v1/workflows/search`        - Search workflows by goal
//! - `GET    /api/v1/workflows`               - List workflows
//! - `POST   /api/v1/workflows/:id/outcome`   - Report execution outcome
//! - `DELETE /api/v1/workflows/:id`            - Deprecate workflow
//! - `POST   /api/v1/workflows/:id/behavioral-executions` - Record behavioral execution
//!
//! # Tenancy: 10 of this file's 40 raw-pool sites are converted
//!
//! Conversion shard 7 — the last read shard. `search_workflows` (6 sites),
//! `find_workflow_hierarchical` (3) and `list_workflows` (1) each assemble their
//! whole answer on ONE viewer-stamped connection from [`AppState::read_as`].
//! The repository statements already spliced the viewer where they had one to
//! spend; what changed is which connection carries the session GUCs migration
//! 077's `claims` and `edges` policies read.
//!
//! **`find_workflow_hierarchical`'s suppression is CONDITIONAL, and saying so
//! is the point.** `resolve_to_latest` is `#[serde(default)] bool`, i.e. false
//! unless the caller opts in. On that default path the handler runs only
//! `find_hierarchical_by_embedding` and/or `search_hierarchical_by_text`, both
//! widened WITHOUT a `&Viewer`, and both read `workflows` alone — a table which
//! at migration head 92 has neither `relrowsecurity` nor a `visibility` or
//! `owner_group_id` column. So on a default request the stamp selects no policy
//! and the viewer filters no row: THE VISIBLE ROW SET IS UNCHANGED BY THE
//! CONVERSION. The ONE statement in the handler that narrows is
//! `resolve_steps_to_heads_batched`, and it is inside `if resolve_to_latest`.
//! The table-level gap is already recorded, with its owner, under
//! `D-PR16-per-id-claim-oracles-write-half`; nothing further is recorded here —
//! see `docs/tenancy/progress.json`.
//!
//! **Both search handlers take the connection AFTER their embedding call, not at
//! the handler head.** `embedder.generate` leaves the process, and holding one of
//! the request pool's connections across a round trip to a third party buys
//! nothing.
//!
//! **THE COST THIS BUYS THE SINGLE-STAMP PROPERTY WITH, STATED RATHER THAN
//! DISCOVERED IN PRODUCTION.** `limit` clamps to `[1, 50]`, and the per-result
//! reads are sequential inside the borrow, so `search_workflows` holds ONE
//! `ScopedRead` across up to ~102 round trips on the embedding branch and ~51 on
//! the text branch; `find_workflow_hierarchical` holds one across its ANN read,
//! ILIKE fallback and `resolve_steps_to_heads_batched`. Before the conversion
//! each statement drew from the pool independently. Under
//! `SessionGucMode::Transaction` a `ScopedRead` IS a transaction, so on a
//! pooler deployment that is one open transaction and one pinned pool slot per
//! in-flight search. This is the class `F-PR26-lineage-holds-one-connection-for-n-round-trips`
//! described (`routes/lineage.rs::get_lineage`). That entry is now closed by the
//! lineage walk's own projection, which does not touch this handler: its
//! footprint above is unchanged. `rolling_success_rate` and `find_lineage_root` are
//! both batchable over `r.claim_id`, which would collapse the ~100 to 2, but
//! that is a separable change with its own acceptance.
//!
//! **Errors that were previously swallowed now propagate**, and that is a
//! consequence of the conversion rather than an unrelated tidy-up: once every
//! statement shares one connection, a failure is evidence about the connection
//! the rest of the handler is about to reuse, not an isolated per-statement
//! miss. Four defaults were removed —
//! `behavioral_affinity_lineage`'s empty-map fallback, `find_lineage_root`'s
//! substitution of the row's own id, and `rolling_success_rate`'s two
//! `if let Ok(..)` arms — plus `find_hierarchical_by_embedding`'s
//! `.unwrap_or_default()`, which turned a database failure into "the ANN search
//! matched nothing" and fell through to the ILIKE path with a 200. An ABSENT
//! embedder is still not an error and still falls through.
//!
//! **That propagation is a POLICY choice, not one the conversion forces, and
//! the distinction is measured rather than assumed.** `SessionGucMode::from_env`
//! selects `Session` for everything except the exact string `transaction`, so
//! `Session` is the DEFAULT deployment. Only under `Transaction` does a failed
//! statement abort the surrounding transaction and make every later statement on
//! the same `ScopedRead` fail anyway; under `Session` the connection stays
//! usable and the old degrade-gracefully behaviour would still have worked. It
//! was dropped because a silently truncated answer is a worse failure than a
//! 500 — not because the borrow made it impossible. The five newly-propagating
//! sites log through `tracing::error!` and return a FIXED message, matching what
//! the `read_as` acquisition sites in this file do; the pre-existing
//! `find_by_embedding` / `find_by_text` / `search_hierarchical_by_text` sites
//! still interpolate their `DbError` and are left alone, because that class
//! belongs to `F-route-error-text-remainder` and not to a read shard.
//!
//! The other 30 sites are NOT converted. 28 sit in WRITE handlers
//! (`store_workflow`, `report_outcome`, `deprecate_workflow`,
//! `report_hierarchical_outcome`, `ingest_workflow`,
//! `record_behavioral_execution`, `evolve_step`, `add_step`, `delete_step`):
//! [`AppState::read_as`] is documented read-only, and a write routed through a
//! `ScopedRead` is rolled back on drop under `SessionGucMode::Transaction` while
//! still type-checking. Their owner is `ScopedPool::begin_as` plus
//! `Viewer::splice_write`. The remaining 2 were `get_workflow`'s. Since ruling
//! R-74 (migration 183: a `workflows` row carries its plan's tenancy) that
//! routed GET takes a `ViewerExtractor` and reads both its statements on the
//! caller's stamped connection: the row through
//! `WorkflowRepository::row_as_viewer`, the legacy flat claim inline with the
//! viewer predicate (`F-inline-claim-content-reads` still owns moving that
//! one). `no_unscoped_pool.rs` lowers this file's register accordingly.
//!
//! `deprecate_workflow`'s existence gate (`F-write-authz-reads-unfiltered`) is
//! now viewer-filtered on a stamped connection (batch H6): a caller cannot
//! deprecate a workflow claim it cannot read. Its writes are still among the
//! unconverted sites above.
//!
//! `viewer_route_table_lint.rs::UNCOMPENSATED_INLINE_READS` still carries
//! `("workflows.rs", 4)` and `ROUTE_LAYER_WRITES` still carries
//! `("workflows.rs", 4)`; all eight sit in unconverted handlers and no inline
//! statement was relocated.
//!
//! [`AppState::read_as`]: crate::AppState::read_as

#[cfg(feature = "db")]
use axum::{
    extract::{Path, Query, State},
    Json,
};
#[cfg(feature = "db")]
use serde::Deserialize;
#[cfg(feature = "db")]
use uuid::Uuid;

#[cfg(feature = "db")]
use crate::errors::ApiError;
use crate::middleware::bearer::ViewerExtractor;
#[cfg(feature = "db")]
use crate::state::AppState;

// ── Request types ──

#[cfg(feature = "db")]
#[derive(Debug, Deserialize)]
pub struct StoreWorkflowRequest {
    pub goal: String,
    pub steps: Vec<String>,
    pub prerequisites: Option<Vec<String>>,
    pub expected_outcome: Option<String>,
    pub confidence: Option<f64>,
    /// Stored on the workflows row as `metadata.tags` (trimmed, empties
    /// dropped, de-duplicated) on the first store only: a re-store of the
    /// same goal is a no-op that keeps the original tags. Not added as claim
    /// labels.
    pub tags: Option<Vec<String>>,
    /// Optional declared tenancy, as for `POST /api/v1/workflows/ingest`
    /// ([`IngestWorkflowRequest::tenancy`]): `{"visibility": "group" |
    /// "public", "owner_group_id": G}`. Absent: private to the caller's owner
    /// group.
    #[serde(default)]
    pub tenancy: Option<epigraph_ingest::workflow::WorkflowTenancy>,
    /// Mint a new generation-0 lineage even when an existing hierarchical
    /// workflow has a near-identical goal (default false). Without it, a goal
    /// whose embedding is at least 0.90 cosine-similar to a live workflow's
    /// goal, with the same dates, numbers, versions and ids, under a DIFFERENT
    /// canonical_name, in exactly the tenancy this store would use, stores
    /// nothing and answers with the head of that workflow's lineage,
    /// `matched_existing: true`, its `similarity` and a `hint` (backlog
    /// 51d599a9; the rule MCP `store_workflow` applies).
    #[serde(default)]
    pub force_new: Option<bool>,
}

#[cfg(feature = "db")]
#[derive(Debug, Deserialize)]
pub struct SearchWorkflowsQuery {
    pub goal: String,
    pub min_truth: Option<f64>,
    pub limit: Option<i64>,
}

#[cfg(feature = "db")]
#[derive(Debug, Deserialize)]
pub struct ListWorkflowsQuery {
    pub limit: Option<i64>,
    pub min_truth: Option<f64>,
}

#[cfg(feature = "db")]
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct ReportOutcomeRequest {
    /// `true` only if the workflow's goal or expected outcome was achieved:
    /// every gate and check passed. A run that ran every step but a gate or
    /// check failed is `success=false`; record what the steps did in
    /// `outcome_details` / `step_executions` instead.
    pub success: bool,
    /// Stored on the report's row by the hierarchical route (at most 65536
    /// bytes). Readable by every reader of the workflow when the caller has
    /// authority over it, else only by the caller's own group (migration
    /// 363).
    pub outcome_details: String,
    pub quality: Option<f64>,
    pub step_executions: Option<Vec<StepExecution>>,
    pub goal_text: Option<String>,
    /// Hierarchical route only (1-200 characters, e.g. a UUID generated once
    /// per run): a retry with the same key, from the same caller, on the same
    /// workflow, writes nothing and is answered with the first report's result
    /// and `idempotent_replay: true`. The flat route refuses it (400).
    #[serde(default)]
    pub idempotency_key: Option<String>,
    /// Hierarchical route only: optional per-run numeric metrics, a flat
    /// object of at most 16 non-negative finite numbers (at most 1e12) keyed
    /// by `^[a-z][a-z0-9_]{0,47}$`, e.g. `{"weighted_tokens": 81234,
    /// "wall_s": 412.5}`. Stored on the report's row with its tenancy
    /// (migration 418); `{}` is stored as no metrics. The flat route refuses
    /// it (400).
    #[serde(default)]
    pub metrics: Option<std::collections::BTreeMap<String, f64>>,
    /// Default `false`. `true` also writes, in the report's own transaction, a
    /// companion claim `recall` can find (backlog c276b834): `Workflow outcome
    /// (<success|failure>, <date>): <outcome_details>` plus each step's
    /// `actual` text and deviation, at most 2048 bytes, quoting nothing of the
    /// plan (nor `planned` or `goal_text`). It is the caller's: authored by
    /// it, owned and visible at its default visibility (its default team, else
    /// private; never public), embedded, labelled `status` and
    /// `workflow-outcome` (plus `workflow:<id>` only for a public plan), with a
    /// `cites` edge to the workflow's claim when one with that id is readable
    /// to the caller. Belief-neutral. Answered as `outcome_claim_id`; a
    /// replayed idempotency key answers the first report's id. Refused (400),
    /// with nothing written, when the caller's default team is one it writes
    /// only through its operator.
    #[serde(default)]
    pub index_outcome: bool,
}

/// `index_outcome`'s companion text and its vector, built BEFORE the report's
/// transaction (embedder latency stays out of the row lock); `None` when the
/// caller did not ask. The vector comes from `storing_embedding_service`, as
/// every vector this process stores does.
#[cfg(feature = "db")]
async fn outcome_companion_draft(
    state: &AppState,
    request: &ReportOutcomeRequest,
) -> Option<(String, Option<String>)> {
    use epigraph_service::workflow_outcome as wo;
    if !request.index_outcome {
        return None;
    }
    let steps: Vec<wo::CompanionStep<'_>> = request
        .step_executions
        .iter()
        .flatten()
        .map(|s| wo::CompanionStep {
            step_index: s.step_index,
            actual: &s.actual,
            deviated: s.deviated,
            deviation_reason: s.deviation_reason.as_deref(),
        })
        .collect();
    let content = wo::companion_content(
        request.success,
        chrono::Utc::now().date_naive(),
        &request.outcome_details,
        &steps,
    );
    let embedding = match state.storing_embedding_service() {
        Some(embedder) => match embedder.generate(&content).await {
            Ok(v) => Some(epigraph_db::pgvector_literal(&v)),
            Err(e) => {
                tracing::warn!("outcome companion embedding failed (stored unembedded): {e}");
                None
            }
        },
        None => None,
    };
    Some((content, embedding))
}

/// Take the lock `draft`'s companion claim is inserted under, before the report
/// updates any row on `tx` (`wo::lock_outcome_companion` says why).
#[cfg(feature = "db")]
async fn lock_outcome_companion_in(
    tx: &mut sqlx::PgConnection,
    viewer: &epigraph_db::Viewer,
    draft: Option<&(String, Option<String>)>,
) -> Result<(), ApiError> {
    // Without a principal the write below is refused before it takes the lock.
    let (Some((content, _)), Some(author)) = (draft, viewer.principal()) else {
        return Ok(());
    };
    epigraph_service::workflow_outcome::lock_outcome_companion(tx, author, content)
        .await
        .map_err(outcome_companion_err)
}

/// Write `draft` as the caller's companion claim on `tx`, the report's own
/// stamped transaction, and return its id (backlog c276b834). Owner and
/// visibility are the caller's default, resolved on `tx` by
/// `wo::write_outcome_companion` (`ClaimRepository::resolve_write_decl`, the
/// resolver MCP `submit_claim` uses); the claim is signed by this API's key
/// when it attests, as `POST /api/v1/claims` signs. A refusal fails the
/// report (the caller drops `tx`) with its caller class: the operator-grant
/// refusal is a 400 and a refused write keeps `DbError`'s class.
#[cfg(feature = "db")]
async fn write_outcome_companion_in(
    tx: &mut sqlx::PgConnection,
    state: &AppState,
    viewer: &epigraph_db::Viewer,
    draft: Option<&(String, Option<String>)>,
    workflow_id: Uuid,
    tool: &'static str,
) -> Result<Option<Uuid>, ApiError> {
    use epigraph_service::workflow_outcome as wo;
    let Some((content, embedding)) = draft else {
        return Ok(None);
    };
    let author = viewer.principal().ok_or_else(|| ApiError::Unauthorized {
        reason: "index_outcome needs an authenticated agent".into(),
    })?;
    let key = state.edge_signing_key();
    let author_key = match key {
        Some(k) => k.signer.public_key(),
        None => {
            epigraph_db::AgentRepository::get_by_id(
                &mut *tx,
                epigraph_core::AgentId::from_uuid(author),
            )
            .await?
            .ok_or_else(|| ApiError::Unauthorized {
                reason: format!("token names agent {author}, which does not exist"),
            })?
            .public_key
        }
    };
    let companion = wo::OutcomeCompanion {
        claim: wo::companion_claim(content.clone(), author, author_key, key.map(|k| k.signer)),
        signer_id: key.map(|k| k.signer_id),
        embedding: embedding.clone(),
    };
    wo::write_outcome_companion(tx, viewer, &companion, workflow_id, key, tool)
        .await
        .map(Some)
        .map_err(outcome_companion_err)
}

/// A companion that was not written, by the class of its cause.
#[cfg(feature = "db")]
fn outcome_companion_err(e: epigraph_service::errors::ServiceError) -> ApiError {
    use epigraph_service::errors::ServiceError;
    match e {
        ServiceError::InvalidParams(message) => ApiError::BadRequest { message },
        ServiceError::Denied(reason) => ApiError::Forbidden { reason },
        ServiceError::Repository(db) => ApiError::from(db),
        other => ApiError::InternalError {
            message: format!("the outcome claim write failed: {other}"),
        },
    }
}

#[cfg(feature = "db")]
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct StepExecution {
    pub step_index: usize,
    pub planned: String,
    pub actual: String,
    pub deviated: bool,
    pub deviation_reason: Option<String>,
}

#[cfg(feature = "db")]
#[derive(Debug, Deserialize)]
pub struct DeprecateQuery {
    pub reason: String,
    pub cascade: Option<bool>,
}

#[cfg(feature = "db")]
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct HierarchicalSearchQuery {
    pub q: String,
    pub limit: Option<i64>,
    #[serde(default)]
    pub resolve_to_latest: bool,
    /// Minimum `truth_value` (belief) to surface. Defaults to 0.3. A row
    /// `deprecate_workflow` retired (`retired_at` set) is returned only when
    /// `min_truth` is at or below 0.05
    /// (`WorkflowRepository::min_truth_includes_retired`). Exception: with
    /// `resolve_to_latest=true` the lineage head of each matched
    /// `canonical_name` is always returned, flagged `lineage_head_deprecated`
    /// when it is retired, whatever `min_truth` is.
    pub min_truth: Option<f64>,
}

#[cfg(feature = "db")]
#[derive(Debug, Deserialize)]
pub struct RecordBehavioralExecutionRequest {
    pub goal_text: String,
    /// `true` only if the run's goal or expected outcome was achieved: every
    /// gate and check passed. Running every step is not success.
    pub success: bool,
    pub step_beliefs: serde_json::Value,
    pub tool_pattern: Vec<String>,
    pub quality: Option<f64>,
    pub deviation_count: i32,
    pub total_steps: i32,
}

/// Response body for `GET /api/v1/workflows/hierarchical/search`.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct HierarchicalSearchResponse {
    pub workflows: Vec<HierarchicalWorkflowResult>,
    pub total: usize,
    pub resolve_to_latest: bool,
}

/// A single workflow entry within [`HierarchicalSearchResponse`].
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct HierarchicalWorkflowResult {
    pub workflow_id: uuid::Uuid,
    pub canonical_name: String,
    pub generation: i32,
    pub goal: String,
    pub parent_id: Option<uuid::Uuid>,
    /// The row's stored metadata. A `portability` key in it is the raw stored
    /// text, not checked against the plan (only MCP `start_workflow_run`
    /// checks it).
    pub metadata: serde_json::Value,
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// The row's belief. Not its lifecycle: see `retired_at`.
    pub truth_value: f64,
    /// When `deprecate_workflow` retired the row; absent while it is live
    /// (migration 364, backlog 99f6dd92).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retired_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_steps: Option<Vec<ResolvedStepResult>>,
    /// `resolve_to_latest` only: how much of the plan behind `resolved_steps`
    /// the caller is not shown. Absent when the caller sees none of the plan's
    /// `executes` edges.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan_gaps: Option<PlanGapsResult>,
    /// `resolve_to_latest` only: this row is its lineage's head, the highest
    /// `generation` of its `canonical_name` (what `improve_workflow_hierarchy`
    /// builds on). The head of every matched lineage is always returned.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_lineage_head: Option<bool>,
    /// `resolve_to_latest` only: the head's generation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lineage_head_generation: Option<i32>,
    /// `resolve_to_latest` only: the head is deprecated, its `retired_at` set
    /// by `deprecate_workflow`, whatever `min_truth` the caller passed and
    /// whatever its `truth_value`. It is returned anyway, so this says so.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lineage_head_deprecated: Option<bool>,
}

/// Counts within [`HierarchicalWorkflowResult`] of what `resolved_steps` may
/// lack, equal to the same-named counts of `GET /api/v1/workflows/:id/plan`.
/// All zero does not prove the list complete.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PlanGapsResult {
    /// Plan items whose claim the caller cannot read.
    pub hidden_count: u64,
    /// Indices missing from the plan's `plan_index` sequence, at any level. A
    /// removed step leaves one too: see `retracted_edges`.
    pub plan_index_gaps: u64,
    /// Plan items removed from the plan.
    pub retracted_edges: u64,
}

/// Per-step resolution result within [`HierarchicalWorkflowResult`].
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ResolvedStepResult {
    pub step_index: usize,
    pub frozen_claim_id: uuid::Uuid,
    pub step_lineage_id: Option<uuid::Uuid>,
    pub heads: Vec<LineageHeadResult>,
    pub pending_resolution: bool,
}

/// A lineage head within [`ResolvedStepResult`].
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct LineageHeadResult {
    pub id: uuid::Uuid,
    pub content: String,
    pub truth_value: f64,
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// `false` for a head retired without a `supersedes` edge: it is still the
    /// lineage's head, but `evolve_step` refuses to supersede it.
    pub is_current: bool,
}

// ── Handlers ──

/// Slugify a free-text goal into a `canonical_name`. Inlined here to avoid
/// pulling `epigraph-mcp` as a dep for one helper. Will collapse with the
/// migrate_flat::slugify duplicate when migrate_flat is deleted.
fn slugify_goal(s: &str) -> String {
    s.to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .split('-')
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("-")
}

/// POST /api/v1/workflows — store a hierarchical workflow.
///
/// Input shape stays simple (`goal` + `steps[]`); internally constructs a
/// `WorkflowExtraction` (single `"Body"` phase, thesis = goal) and runs
/// `execute_workflow_ingest_plan_in_group` AS THE CALLER (the request's
/// principal authors every claim). Without `tenancy` the workflow is private
/// to its owner group: where the caller's undeclared claims land (its default
/// team, else private to its home group, with a `visibility_note`);
/// `tenancy` declares a group or, explicitly, public (see
/// [`IngestWorkflowRequest`]). Each step becomes a first-class claim.
/// Idempotent on `(slugify(goal), generation=0)`: a re-store writes nothing,
/// and emits no event. A REWORDED goal that matches a live workflow in the
/// tenancy this store would use stores nothing either, and answers with that
/// workflow's lineage head and `matched_existing: true`, unless `force_new`
/// (backlog 51d599a9; the rule is MCP `store_workflow`'s,
/// `epigraph_ingest_executor::matching_workflow_conn`).
#[cfg(feature = "db")]
pub async fn store_workflow(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Json(request): Json<StoreWorkflowRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    use epigraph_ingest::common::schema::ThesisDerivation;
    use epigraph_ingest::workflow::schema::{Phase, Step, WorkflowSource};
    use epigraph_ingest::workflow::WorkflowExtraction;

    // `claims:write` first, before any read or write, as the MCP twin
    // (`scope_map.rs`) and the sibling write routes require (backlog 05eb8b4a).
    // A request with no `AuthContext` is 401, never a skipped check.
    let auth = auth_ctx
        .map(|axum::Extension(a)| a)
        .ok_or_else(|| ApiError::Unauthorized {
            reason: "store_workflow requires authentication".into(),
        })?;
    crate::middleware::scopes::check_scopes(&auth, &["claims:write"])?;
    // Refused (400), not clamped, before the goal is embedded or matched, as
    // the MCP twin refuses it (backlog f489f694).
    let confidence = request
        .confidence
        .map(|c| epigraph_core::validate_unit_interval("confidence", c))
        .transpose()?
        .unwrap_or(0.8);

    let canonical_name = slugify_goal(&request.goal);
    let declared = request.tenancy.map(|t| t.decl());
    if let Some(group) = declared.and_then(|d| d.owner_group_bind()) {
        let caller = viewer.principal().ok_or_else(|| ApiError::Forbidden {
            reason: "store_workflow: a declared tenancy needs an authenticated agent principal"
                .to_string(),
        })?;
        epigraph_ingest_executor::require_caller_writes_group(&viewer, caller, group)
            .map_err(workflow_ingest_error)?;
    }

    // Embed the goal ONCE, best-effort, with the STORING embedding service:
    // the match compares it with `workflows.goal_embedding`, which only that
    // service writes, so a provider that does not own the column (another
    // vector space, perhaps another dimension) matches nothing rather than
    // comparing across spaces. It decides whether this goal is a rewording of
    // a workflow already in the tenancy this store would use (backlog
    // 51d599a9, the rule MCP `store_workflow` applies:
    // `epigraph_ingest_executor::matching_workflow_conn`), and the same vector
    // is stored as a new row's goal embedding below. Without such a service,
    // or when it or the match read fails, nothing is matched and the store
    // goes on as before.
    let goal_vec = match state.storing_embedding_service() {
        Some(embedder) => match embedder.generate(&request.goal).await {
            Ok(v) => Some(v),
            Err(e) => {
                tracing::warn!(error = ?e, "store_workflow goal embedding failed; not matching");
                None
            }
        },
        None => None,
    };
    if !request.force_new.unwrap_or(false) {
        if let (Some(qvec), Some(caller)) = (goal_vec.as_deref(), viewer.principal()) {
            let mut tx = begin_caller_workflow_tx(&state, &viewer, "workflows").await?;
            let found = epigraph_ingest_executor::matching_workflow_conn(
                &mut tx,
                &viewer,
                caller,
                declared,
                epigraph_ingest_executor::WorkflowGoalQuery {
                    canonical_name: &canonical_name,
                    goal: &request.goal,
                    qvec,
                },
            )
            .await;
            // Read-only: roll back whatever the read left.
            if let Err(e) = tx.rollback().await {
                tracing::warn!(error = %e, "store_workflow: could not end the match read");
            }
            match found {
                Ok(Some(hit)) => {
                    // Nothing was stored, so nothing is announced: no event.
                    return Ok(Json(serde_json::json!({
                        "workflow_id": hit.id,
                        "canonical_name": hit.canonical_name,
                        "goal": hit.goal,
                        "generation": hit.generation,
                        "step_count": 0,
                        "claims_ingested": 0,
                        "already_ingested": false,
                        "matched_existing": true,
                        "similarity": hit.similarity,
                        "hint": hit.hint("POST /api/v1/workflows"),
                    })));
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "store_workflow: goal match failed; not matching");
                }
            }
        }
    }

    let prereqs = request.prerequisites.unwrap_or_default();
    let tags = request.tags.unwrap_or_default();

    let phases = if request.steps.is_empty() {
        vec![]
    } else {
        vec![Phase {
            title: "Body".to_string(),
            // Phase claim content = summary; DB enforces non-empty. Using
            // "Body" matches the migrate_flat convention and avoids a hash
            // collision with the thesis claim (which uses goal).
            summary: "Body".to_string(),
            steps: request
                .steps
                .iter()
                .map(|t| Step {
                    compound: t.clone(),
                    rationale: String::new(),
                    operations: vec![],
                    generality: vec![],
                    confidence,
                    // Flat steps have no operation atoms → no evidence_type source.
                    evidence_type: None,
                })
                .collect(),
        }]
    };

    let extraction = WorkflowExtraction {
        source: WorkflowSource {
            canonical_name: canonical_name.clone(),
            goal: request.goal.clone(),
            generation: 0,
            parent_canonical_name: None,
            authors: vec![],
            expected_outcome: request.expected_outcome.clone(),
            tags: tags.clone(),
            metadata: serde_json::json!({"prerequisites": prereqs}),
        },
        thesis: Some(request.goal.clone()),
        thesis_derivation: ThesisDerivation::default(),
        phases,
        relationships: vec![],
    };

    let plan = epigraph_ingest::workflow::builder::build_ingest_plan(&extraction);
    let mut tx = begin_caller_workflow_tx(&state, &viewer, "workflows").await?;
    // The request's token reaches the gate, as on `ingest_workflow` (backlog
    // 7d95803e): the provenance rows name it (client, token id, delegator)
    // and the audited admin arm is reachable, exactly as on every other
    // workflow write route.
    let auth = Some(&auth);
    let mut decision = workflow_ingest_submitter(&mut tx, auth, &viewer, &extraction).await?;
    let (mut tx, result) = execute_admitted_ingest(
        tx,
        state.edge_signing_key(),
        auth,
        &viewer,
        &plan,
        &extraction,
        declared,
        &mut decision,
    )
    .await?;
    let created: Vec<Uuid> = result.inserted.iter().map(|(id, _)| *id).collect();
    record_api_authorship(
        &mut tx,
        state.edge_signing_key(),
        viewer.principal(),
        &created,
        "workflow_ingest",
    )
    .await?;
    record_workflow_submitter(
        &mut tx,
        auth,
        &viewer,
        &extraction,
        result.workflow_id,
        &decision,
    )
    .await?;
    refuse_unreadable_reingest(&mut tx, &viewer, &extraction, &result).await?;
    let embed_opt_out = record_api_embed_opt_out(&mut tx, &result, false).await?;
    // Emit event, best-effort in a savepoint of the workflow's transaction.
    // The payload names a plan, not a claim, so neither `EventRepository::list`
    // nor the row policy of `events` (538) hides it from anyone. So the event announces only a workflow this call CREATED
    // as PUBLIC; a group-private plan's goal and id stay with its group.
    let created_public = result.row_created
        && result
            .decl
            .is_some_and(|d| d.visibility_bind() == Some("public"));
    if created_public {
        let _ = epigraph_db::EventRepository::publish_or_log_conn(
            &mut tx,
            "workflow.created",
            None,
            &serde_json::json!({
                "workflow_id": result.workflow_id,
                "canonical_name": result.canonical_name,
                "goal": request.goal,
                "step_count": request.steps.len(),
                "already_ingested": result.already_ingested,
            }),
        )
        .await;
    }
    tx.commit().await.map_err(|e| ApiError::InternalError {
        message: format!("workflow ingest: could not commit: {e}"),
    })?;

    // A short-circuited re-ingest wrote nothing, and nothing follows it: no
    // DS wiring, no embedding, above all no goal embedding on a row the caller
    // may have no authority over.
    if !result.already_ingested {
        auto_wire_inserted_edges(&state, &viewer, &result).await;
    }

    // Embed inline, best-effort. Satisfies the is_current=true → has-embedding
    // invariant (CLAUDE.md "Embedding policy"). Failures warn and continue.
    // A row that opted out of embedding (migration 382: a scaffold an
    // `embed: false` ingest filled earlier) gets no vector from this call.
    let embedder = if result.already_ingested || embed_opt_out {
        None
    } else {
        state.storing_embedding_service()
    };
    if let Some(embedder) = embedder {
        let wf_id = result.workflow_id;
        embed_inserted_workflow_claims(
            &state,
            &viewer,
            embedder.as_ref(),
            "workflows",
            &result.claims_to_embed(),
        )
        .await;
        // Also embed into workflows.goal_embedding for find_workflow_hierarchical,
        // only on a row this call's insert CREATED: an existing row (one the
        // walk was admitted under) keeps the goal embedding of its own goal.
        // The vector computed for the match above is this service's, so it
        // is reused; it is generated here only when that one failed.
        if result.row_created {
            let qvec = match goal_vec {
                Some(v) => Ok(v),
                None => embedder.generate(&request.goal).await,
            };
            match qvec {
                Ok(qvec) => {
                    store_workflow_goal_embedding(&state, &viewer, "workflows", wf_id, &qvec).await;
                }
                Err(e) => {
                    tracing::warn!(workflow_id=%wf_id, error=?e, "goal embedding generation failed for workflow goal");
                }
            }
        }
    }

    let mut body = serde_json::json!({
        "workflow_id": result.workflow_id,
        "canonical_name": result.canonical_name,
        "goal": request.goal,
        "generation": result.generation,
        "step_count": request.steps.len(),
        "claims_ingested": result.claims_ingested,
        "already_ingested": result.already_ingested,
        "matched_existing": false,
    });
    report_workflow_tenancy(&mut body, &result);

    Ok(Json(body))
}

/// Say in a workflow write's answer where what it created landed
/// (`visibility`, `owner_group_id`, in the `tenancy` parameter's words) and,
/// when nothing was declared and it fell back to private, why
/// (`visibility_note`). Nothing is added when nothing was created. Then the
/// links it wrote where a reviewer had rejected the same one
/// (`restores_rejected_links`), when there are any. The MCP twins return the
/// same fields.
#[cfg(feature = "db")]
fn report_workflow_tenancy(
    body: &mut serde_json::Value,
    result: &epigraph_ingest_executor::WorkflowIngestExecutionResult,
) {
    if let Some((visibility, owner_group_id)) = result.landed() {
        body["visibility"] = visibility.into();
        body["owner_group_id"] = owner_group_id.to_string().into();
    }
    if let Some(note) = &result.visibility_note {
        body["visibility_note"] = note.as_str().into();
    }
    if !result.restored_links.is_empty() {
        body["restores_rejected_links"] = serde_json::json!(result.restored_links);
    }
}

/// Record a workflow ingest's embed opt-out (migration 382, backlog 58b5433e)
/// on the ingest's own transaction, and answer whether the row has opted out.
/// The REST twin of `epigraph-mcp`'s `workflow_ingest::record_ingest_embed_opt_out`.
///
/// `requested` (`embed: false`) sets `workflows.embed_opt_out` when the walk
/// wrote the plan (`!already_ingested`): the row this call created, or the
/// existing row it was admitted to fill. A set that matches no row (the stamp
/// may not update it: 237's owner-scoped `workflows_update_owner`) is a 403
/// before the commit, so nothing is written, rather than a plan landing with
/// its opt-out lost. The answer is then the row's own flag, read on the same
/// transaction, so an opt-out inherited from a parent generation
/// (`WorkflowRepository::insert_root`) or already stored counts too.
#[cfg(feature = "db")]
async fn record_api_embed_opt_out(
    conn: &mut sqlx::PgConnection,
    result: &epigraph_ingest_executor::WorkflowIngestExecutionResult,
    requested: bool,
) -> Result<bool, ApiError> {
    if requested && !result.already_ingested {
        let set =
            epigraph_db::WorkflowRepository::set_embed_opt_out(&mut *conn, result.workflow_id)
                .await
                .map_err(|e| ApiError::InternalError {
                    message: format!("workflow ingest: could not record the embed opt-out: {e}"),
                })?;
        if set != 1 {
            return Err(ApiError::Forbidden {
                reason: "workflow ingest: embed:false could not be recorded on the workflow row \
                         (this caller does not write the row's owner group). Nothing was written."
                    .to_string(),
            });
        }
    }
    epigraph_db::WorkflowRepository::embed_opt_out_any(&mut *conn, &[result.workflow_id])
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("workflow ingest: could not read the embed opt-out: {e}"),
        })
}

/// Refuse a re-ingest that reports a row the caller cannot read (backlog
/// ea93e471). A fresh ingest created its row for the caller. A re-ingest
/// reports the EXISTING row, which the ingest's stamp found (a session whose
/// row security does not hide it) and the caller's viewer may not read: the
/// ingest is then REFUSED, before its commit, with the refusal the executor
/// gives a lineage with generations the caller cannot read (migration 202's
/// `LineageOutsideView`, 409), which is what the caller gets for this name
/// wherever row security hides the row. The answer used to leave only the id
/// out (backlog c831df4a) and still say `already_ingested` with a re-ingest's
/// counts, which a fresh name never does: an existence oracle for a hidden
/// workflow. As the MCP twin does (`tools/workflow_ingest.rs`). Read with
/// the caller's viewer on the ingest's own transaction.
#[cfg(feature = "db")]
async fn refuse_unreadable_reingest(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::Viewer,
    extraction: &epigraph_ingest::workflow::WorkflowExtraction,
    result: &epigraph_ingest_executor::WorkflowIngestExecutionResult,
) -> Result<(), ApiError> {
    if !result.already_ingested {
        return Ok(());
    }
    let readable =
        epigraph_db::WorkflowRepository::tenancy_as_viewer(conn, viewer, result.workflow_id)
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("workflow ingest: could not read the workflow as the caller: {e}"),
            })?
            .is_some();
    if readable {
        return Ok(());
    }
    Err(workflow_ingest_error(
        epigraph_ingest_executor::IngestExecutorError::LineageOutsideView {
            canonical_name: extraction.source.canonical_name.clone(),
        },
    ))
}

/// Extract behavioral metadata from a WorkflowRecallResult's properties JSONB.
#[cfg(feature = "db")]
fn workflow_recall_to_json(r: &epigraph_db::WorkflowRecallResult) -> serde_json::Value {
    serde_json::json!({
        "workflow_id": r.claim_id,
        "content": r.content,
        "truth_value": r.truth_value,
        "similarity": r.similarity,
        "hybrid_score": r.hybrid_score,
        "edge_count": r.edge_count,
        "use_count": r.properties.get("use_count").and_then(|v| v.as_i64()).unwrap_or(0),
        "success_count": r.properties.get("success_count").and_then(|v| v.as_i64()).unwrap_or(0),
        "failure_count": r.properties.get("failure_count").and_then(|v| v.as_i64()).unwrap_or(0),
        "generation": r.properties.get("generation").and_then(|v| v.as_i64()).unwrap_or(0),
    })
}

/// Give each flat workflow in `rows` that is not committed its
/// `candidate_state` (migration 417). A committed row gets no field.
#[cfg(feature = "db")]
async fn mark_uncommitted(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    rows: &mut [serde_json::Value],
) -> Result<(), ApiError> {
    let id_of = |row: &serde_json::Value| row["workflow_id"].as_str().and_then(|s| s.parse().ok());
    let ids: Vec<Uuid> = rows.iter().filter_map(id_of).collect();
    let uncommitted =
        epigraph_db::CandidateStateRepository::uncommitted_among(conn, viewer, &ids, &[]).await?;
    for row in rows {
        if let Some(state) = id_of(row).and_then(|id| uncommitted.state_of(id)) {
            row["candidate_state"] = state.into();
        }
    }
    Ok(())
}

/// GET /api/v1/workflows/search - Search workflows by semantic goal similarity.
///
/// Takes no portability filter, by design: see [`find_workflow_hierarchical`].
#[cfg(feature = "db")]
pub async fn search_workflows(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Query(params): Query<SearchWorkflowsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let min_truth = params.min_truth.unwrap_or(0.3);
    let limit = params.limit.unwrap_or(5).clamp(1, 50);

    // Try embedding search first
    if let Some(embedder) = state.embedding_service() {
        if let Ok(query_vec) = embedder.generate(&params.goal).await {
            // THE CONNECTION IS TAKEN HERE, NOT AT THE HANDLER HEAD.
            // `embedder.generate` above leaves the process; acquiring before it
            // would hold one of the request pool's connections across a network
            // round trip to a third party for no benefit. Everything below this
            // point — the ANN search, the affinity lookup, and the per-result
            // lineage-root and success-rate reads — runs on this ONE stamped
            // connection, so the whole answer is assembled under one tenancy
            // stamp.
            let mut read = state.read_as(&viewer).await.map_err(|e| {
                tracing::error!(
                    target: "tenancy.scoped_read",
                    error = %e,
                    handler = "search_workflows",
                    "could not acquire a viewer-stamped connection"
                );
                ApiError::InternalError {
                    message: "Failed to acquire a scoped connection".to_string(),
                }
            })?;

            let results = epigraph_db::WorkflowRepository::find_by_embedding(
                &mut *read, &viewer, &query_vec, min_truth, limit,
            )
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("Failed to search workflows: {e}"),
            })?;

            // Behavioral affinity lookup
            let pgvec = epigraph_db::pgvector_literal(&query_vec);
            //
            // PROPAGATE, do not default. This read now shares one connection
            // with every other statement in the handler, so a failure here is
            // no longer an isolated per-statement miss: it is evidence that the
            // stamped connection is unusable, and defaulting to an empty map
            // would answer 200 with silently degraded results computed on a
            // connection whose tenancy state is in doubt.
            let affinity_map: std::collections::HashMap<uuid::Uuid, (f64, i64)> =
                epigraph_db::BehavioralExecutionRepository::behavioral_affinity_lineage(
                    &mut *read, &viewer, &pgvec, 0.5, 1, 20,
                )
                .await
                .map_err(|e| {
                    tracing::error!(
                        target: "tenancy.scoped_read",
                        error = %e,
                        handler = "search_workflows",
                        statement = "behavioral_affinity_lineage",
                        "statement failed on the viewer-stamped connection"
                    );
                    ApiError::InternalError {
                        message: "Failed to search workflows".to_string(),
                    }
                })?
                .into_iter()
                .map(|(id, sim, count)| (id, (sim, count)))
                .collect();

            let mut workflows: Vec<serde_json::Value> = Vec::new();
            for r in &results {
                let mut json = workflow_recall_to_json(r);

                // PROPAGATE, do not substitute. Defaulting to `r.claim_id`
                // silently turned a failed lineage walk into "this workflow IS
                // its own lineage root", which is a different answer rather
                // than a missing one — and on a shared connection the failure
                // is a property of the connection, not of this row.
                let lineage_root = epigraph_db::WorkflowRepository::find_lineage_root(
                    &mut *read, &viewer, r.claim_id,
                )
                .await
                .map_err(|e| {
                    tracing::error!(
                        target: "tenancy.scoped_read",
                        error = %e,
                        handler = "search_workflows",
                        statement = "find_lineage_root",
                        "statement failed on the viewer-stamped connection"
                    );
                    ApiError::InternalError {
                        message: "Failed to search workflows".to_string(),
                    }
                })?;

                if let Some(&(affinity, count)) = affinity_map.get(&lineage_root) {
                    json["behavioral_affinity"] = serde_json::json!(affinity);
                    json["behavioral_execution_count"] = serde_json::json!(count);

                    let rate = epigraph_db::BehavioralExecutionRepository::rolling_success_rate(
                        &mut *read, r.claim_id, 20,
                    )
                    .await
                    .map_err(|e| {
                        tracing::error!(
                            target: "tenancy.scoped_read",
                            error = %e,
                            handler = "search_workflows",
                            statement = "rolling_success_rate",
                            "statement failed on the viewer-stamped connection"
                        );
                        ApiError::InternalError {
                            message: "Failed to search workflows".to_string(),
                        }
                    })?;
                    if rate > 0.0 {
                        json["behavioral_success_rate"] = serde_json::json!(rate);
                    }
                }

                workflows.push(json);
            }
            mark_uncommitted(&mut read, &viewer, &mut workflows).await?;

            return Ok(Json(serde_json::json!({
                "workflows": workflows,
                "total": workflows.len(),
            })));
        }
    }

    // Fallback: text search. A SECOND acquisition rather than one hoisted to
    // the handler head, for the same reason the embedding branch takes its own:
    // this path is reached when there is no embedder OR when `generate` failed,
    // i.e. after the same outbound call, and hoisting would hold a connection
    // across it.
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "search_workflows",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    let results = epigraph_db::WorkflowRepository::find_by_text(
        &mut *read,
        &viewer,
        &params.goal,
        min_truth,
        limit,
    )
    .await
    .map_err(|e| ApiError::InternalError {
        message: format!("Failed to search workflows: {e}"),
    })?;

    let mut workflows: Vec<serde_json::Value> = Vec::new();
    for r in &results {
        let mut json = workflow_recall_to_json(r);

        // PROPAGATE, do not default: see the embedding branch above.
        let rate = epigraph_db::BehavioralExecutionRepository::rolling_success_rate(
            &mut *read, r.claim_id, 20,
        )
        .await
        .map_err(|e| {
            tracing::error!(
                target: "tenancy.scoped_read",
                error = %e,
                handler = "search_workflows",
                statement = "rolling_success_rate",
                "statement failed on the viewer-stamped connection"
            );
            ApiError::InternalError {
                message: "Failed to search workflows".to_string(),
            }
        })?;
        if rate > 0.0 {
            json["behavioral_success_rate"] = serde_json::json!(rate);
        }

        workflows.push(json);
    }
    mark_uncommitted(&mut read, &viewer, &mut workflows).await?;

    Ok(Json(serde_json::json!({
        "workflows": workflows,
        "total": workflows.len(),
    })))
}

/// GET /api/v1/workflows - List workflows.
///
/// Takes no portability filter, by design: see [`find_workflow_hierarchical`].
#[cfg(feature = "db")]
pub async fn list_workflows(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Query(params): Query<ListWorkflowsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let limit = params.limit.unwrap_or(20).clamp(1, 100);
    let min_truth = params.min_truth.unwrap_or(0.0);

    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "list_workflows",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    let workflows =
        epigraph_db::WorkflowRepository::list(&mut *read, &viewer, min_truth, None, false, limit)
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("Failed to list workflows: {e}"),
            })?;

    // A flat workflow claim's properties carry the promotion gate's
    // `promotion.promotable` verdict; label its self-reported basis (backlog
    // 74eedb3a, `epigraph_engine::workflow_promotion`).
    let mut results: Vec<serde_json::Value> = workflows
        .iter()
        .map(|w| {
            let mut properties = w.properties.clone();
            epigraph_engine::workflow_promotion::label_promotion_basis(&mut properties);
            serde_json::json!({
                "workflow_id": w.id,
                "content": w.content,
                "truth_value": w.truth_value,
                "properties": properties,
            })
        })
        .collect();
    mark_uncommitted(&mut read, &viewer, &mut results).await?;

    Ok(Json(serde_json::json!({
        "workflows": results,
        "total": results.len(),
    })))
}

/// GET /api/v1/workflows/:id - Fetch a single workflow by ID.
///
/// Probes the `workflows` table (hierarchical) first; falls through to the
/// legacy flat-workflow claims path. Returns 404 when the id is absent from
/// both tables or the caller may not read it.
///
/// Read as the caller, on one viewer-stamped connection. Since migration 183
/// a `workflows` row carries its plan's tenancy (ruling R-74): a public row is
/// readable by every authenticated caller, a row declared into a group only
/// by that group's readers. Any other caller gets exactly the typed 404 an
/// unknown id gets (`{"error":"NotFound","details":{"entity":"workflow",..}}`),
/// the answer ruling A4 accepts for a non-member's read of a private plan.
///
/// Response fields common to both paths:
/// - `workflow_id`: the UUID
/// - `content`: goal text (hierarchical) or claim content (flat, may be JSON)
/// - `goal`: goal text (hierarchical) or `null` (flat)
/// - `truth_value`: workflow truth / claim truth_value
/// - `properties`: metadata JSONB (hierarchical) or claim properties (flat).
///   `properties.portability` is the raw stored marker, not a run guarantee:
///   the digest check is MCP `start_workflow_run`'s
/// - `canonical_name`: canonical_name (hierarchical) or `null` (flat)
///
/// A flat workflow that is not committed also has `candidate_state`.
#[cfg(feature = "db")]
pub async fn get_workflow(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(workflow_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "get_workflow",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    // ── 1. Try hierarchical workflows table ─────────────────────────────────
    let hier = epigraph_db::WorkflowRepository::row_as_viewer(&mut read, &viewer, workflow_id)
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("Failed to fetch hierarchical workflow: {e}"),
        })?;

    if let Some(row) = hier {
        return Ok(Json(serde_json::json!({
            "workflow_id": row.id,
            "content": row.goal,
            "goal": row.goal,
            "truth_value": row.truth_value,
            "properties": row.metadata,
            "canonical_name": row.canonical_name,
        })));
    }

    // ── 2. Fall through to legacy flat-workflow claims ───────────────────────
    let row = epigraph_db::WorkflowRepository::flat_workflow_claim(&mut read, &viewer, workflow_id)
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("Failed to fetch workflow claim: {e}"),
        })?
        .ok_or(ApiError::NotFound {
            entity: "workflow".to_string(),
            id: workflow_id.to_string(),
        })?;

    // The promotion verdict in a flat workflow's properties is labelled with
    // its self-reported basis, as on `list_workflows` (backlog 74eedb3a).
    let mut properties = row.properties;
    if let Some(p) = properties.as_mut() {
        epigraph_engine::workflow_promotion::label_promotion_basis(p);
    }
    let mut answer = [serde_json::json!({
        "workflow_id": row.id,
        "content": serde_json::from_str::<serde_json::Value>(&row.content)
            .unwrap_or(serde_json::Value::String(row.content)),
        "goal": serde_json::Value::Null,
        "truth_value": row.truth_value,
        "properties": properties,
        "canonical_name": serde_json::Value::Null,
    })];
    mark_uncommitted(&mut read, &viewer, &mut answer).await?;
    let [answer] = answer;
    Ok(Json(answer))
}

/// GET /api/v1/workflows/:id/plan - The frozen plan of one workflow
/// generation, read as the caller (`claims:read`).
///
/// Every `executes` target of THIS `workflow_id`, at every level, in the order
/// the edges' `plan_index` values give, with content, stored hash, the
/// seed-aware `content_hash_ok`, tenancy, truth, `is_current` and
/// `heads_diverged`; the `workflows` row's name, generation, goal, parent,
/// truth, recorded submitter and owner group (`owner_group_id`, outside the
/// digest; each item also carries its own); integrity counts (`hidden_count`,
/// `unindexed_edges`, `plan_index_gaps`, `duplicate_plan_indices`,
/// `retracted_edges`); and a `wfd1` `digest_echo` only when every count is
/// zero. Lineage heads are never read as content: an `evolve_step` shows as
/// `heads_diverged`, not as a different plan.
///
/// `plan_index` is a mutable edge property (a writer of the plan's group can
/// rewrite or retract an `executes` edge), so the read reports the order as
/// stored and never repairs it. A caller that pins a plan compares its own
/// digest; the echo is informational.
///
/// `chain_order` lists the plan's level-2 step ids in `step_follows` chain
/// order, the order `find_workflow`, `find_workflow_hierarchical` and the
/// outcome reports' `step_index` use (ruling R-81). It is outside the digest
/// and never orders `items`; `FrozenPlan::chain_order` says where it differs
/// from the items' step order and where there is no single chain.
///
/// When no visible `executes` edge carries a `plan_index` (and at least one
/// live target is readable), `items` is empty, there is no digest, and
/// `reconstructed` carries the order read from the plan's structure edges, or
/// the reasons there is none
/// (`epigraph_ingest::workflow::reconstructed_plan`). It is never digested and
/// can differ from `chain_order`.
///
/// 404 when the row does not exist and when the caller can see none of its
/// `executes` edges (a non-member of a group-private plan); see
/// `epigraph_ingest_executor::workflow_plan::frozen_plan` for why that is not a
/// 200 with a count.
///
/// The `workflows` row and every edge and claim are read on ONE connection
/// stamped with the caller's viewer, so the in-query predicates and the
/// session's tenancy GUCs agree under forced RLS.
#[cfg(feature = "db")]
pub async fn get_workflow_plan(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(workflow_id): Path<Uuid>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
) -> Result<Json<epigraph_ingest::workflow::frozen_plan::FrozenPlan>, ApiError> {
    // `else return Unauthorized`, not `if let Some(..)`: the conditional form
    // is a fail-open scope site (see `routes/crud.rs::list_evidence`).
    let Some(axum::Extension(ref auth)) = auth_ctx else {
        return Err(ApiError::Unauthorized {
            reason: "authentication required".to_string(),
        });
    };
    crate::middleware::scopes::check_scopes(auth, &["claims:read"])?;

    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "get_workflow_plan",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;
    let plan =
        epigraph_ingest_executor::workflow_plan::frozen_plan(&mut read, &viewer, workflow_id)
            .await
            .map_err(|e| {
                tracing::error!(
                    target: "tenancy.scoped_read",
                    error = %e,
                    handler = "get_workflow_plan",
                    "frozen plan read failed on the viewer-stamped connection"
                );
                ApiError::InternalError {
                    message: "Failed to read the workflow plan".to_string(),
                }
            })?;
    read.commit().await.map_err(|e| ApiError::InternalError {
        message: format!("Failed to close the scoped read: {e}"),
    })?;
    plan.map(Json).ok_or(ApiError::NotFound {
        entity: "workflow plan".to_string(),
        id: workflow_id.to_string(),
    })
}

/// POST /api/v1/workflows/:id/outcome - Report execution outcome.
///
/// The truth update, the usage counters and the behavioral-execution row are
/// written on ONE transaction stamped with the caller's viewer, and every error
/// propagates. They used to be three independent writes on the raw pool, the
/// two `claims` UPDATEs with their results discarded (`let _ =`): on a schema
/// without the orphan `*_privacy` policies `claims_tenancy` refused both, and
/// the route answered 200 with the new truth value while only the
/// behavioral-execution row landed (MEASURED, batch H-a review, owner reporting
/// on its own flat workflow claim).
#[cfg(feature = "db")]
pub async fn report_outcome(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Path(workflow_id): Path<Uuid>,
    Json(request): Json<ReportOutcomeRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // `claims:write` first, before any read or write, as the MCP twin
    // (`scope_map.rs`) and the sibling write routes require (backlog 05eb8b4a).
    // A request with no `AuthContext` is 401, never a skipped check.
    let auth = auth_ctx
        .map(|axum::Extension(a)| a)
        .ok_or_else(|| ApiError::Unauthorized {
            reason: "report_outcome requires authentication".into(),
        })?;
    crate::middleware::scopes::check_scopes(&auth, &["claims:write"])?;

    // A flat workflow claim has no report row to key a retry on; refuse a key
    // rather than accept it and still count the retry (backlog 9928b61f).
    if request.idempotency_key.is_some() {
        return Err(ApiError::BadRequest {
            message: "`idempotency_key` is supported on \
                      POST /api/v1/workflows/hierarchical/:id/outcome only"
                .into(),
        });
    }
    // Per-run metrics live on the hierarchical report row (migration 418);
    // the flat route writes no such row, so it refuses them rather than drop
    // them (backlog 4a338576).
    if request.metrics.is_some() {
        return Err(ApiError::BadRequest {
            message: "`metrics` is supported on \
                      POST /api/v1/workflows/hierarchical/:id/outcome only"
                .into(),
        });
    }

    // ── The target, read through the CALLER's viewer ──
    //
    // An unreadable workflow is 404, exactly like a missing one. The read also
    // yields the goal the behavioral row falls back to, so the embedding round
    // trip below can happen BEFORE the write transaction opens rather than
    // holding it across an external call.
    let (workflow_claim, labels) = {
        let mut read = state.read_as(&viewer).await.map_err(|e| {
            tracing::error!(
                target: "tenancy.scoped_read",
                error = %e,
                handler = "report_outcome",
                "could not acquire a viewer-stamped connection"
            );
            ApiError::InternalError {
                message: "Failed to acquire a scoped connection".to_string(),
            }
        })?;
        epigraph_db::ClaimRepository::get_by_id_with_labels(
            &mut *read,
            &viewer,
            epigraph_core::ClaimId::from_uuid(workflow_id),
        )
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("Failed to fetch workflow: {e}"),
        })?
        .ok_or(ApiError::NotFound {
            entity: "workflow".into(),
            id: workflow_id.to_string(),
        })?
    };
    if !labels.iter().any(|l| l == "workflow") {
        return Err(ApiError::NotFound {
            entity: "workflow".into(),
            id: workflow_id.to_string(),
        });
    }

    // Compute variance from step executions
    let variance = if let Some(ref steps) = request.step_executions {
        let deviated = steps.iter().filter(|s| s.deviated).count();
        if steps.is_empty() {
            0.0
        } else {
            deviated as f64 / steps.len() as f64
        }
    } else {
        0.0
    };

    let quality = request
        .quality
        .unwrap_or(if request.success { 1.0 } else { 0.0 });

    // ── Behavioral execution inputs, and the goal embedding, before BEGIN ──
    let parsed_goal: String = serde_json::from_str::<serde_json::Value>(&workflow_claim.content)
        .ok()
        .and_then(|v| v.get("goal").and_then(|g| g.as_str()).map(String::from))
        .unwrap_or_default();

    let behavioral_goal = request.goal_text.clone().unwrap_or(parsed_goal);

    let (deviation_count, total_steps, tool_pattern, step_beliefs) =
        if let Some(ref steps) = request.step_executions {
            let dev_count = steps.iter().filter(|s| s.deviated).count() as i32;
            let tot = steps.len() as i32;
            let pattern: Vec<String> = steps.iter().map(|s| s.planned.clone()).collect();
            let beliefs: serde_json::Value = steps
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    (
                        i.to_string(),
                        serde_json::json!({
                            "deviated": s.deviated,
                            "deviation_reason": s.deviation_reason,
                        }),
                    )
                })
                .collect::<serde_json::Map<String, serde_json::Value>>()
                .into();
            (dev_count, tot, pattern, beliefs)
        } else {
            (0, 0, vec![], serde_json::json!({}))
        };

    // Embed goal text for affinity matching. Best-effort: a missing vector is a
    // NULL column, not a failed report. STORED on the behavioral row, so only
    // the provider that owns the vector columns may produce it (backlog
    // 21b7319a): `storing_embedding_service`, not `embedding_service`.
    let goal_embedding_pgvec = if let Some(embedder) = state.storing_embedding_service() {
        match embedder.generate(&behavioral_goal).await {
            Ok(vec) => {
                let pgvec = epigraph_db::pgvector_literal(&vec);
                Some(pgvec)
            }
            Err(e) => {
                tracing::warn!("behavioral goal embedding failed: {e}");
                None
            }
        }
    } else {
        None
    };

    // ── ONE stamped transaction for the three writes ──
    let companion_draft = outcome_companion_draft(&state, &request).await;
    let mut tx = state.write_as(&viewer, "report_outcome").await?;
    lock_outcome_companion_in(&mut tx, &viewer, companion_draft.as_ref()).await?;
    let refused = |e: &epigraph_db::DbError| {
        tracing::warn!(
            target: "tenancy.scoped_write",
            handler = "report_outcome",
            workflow = %workflow_id,
            error = %e,
            "the database refused the outcome report"
        );
        crate::errors::write_refused("workflow claim")
    };

    // The counters are read on the transaction that writes them, through the
    // caller's viewer predicate as well as the transaction's row security.
    let workflow =
        epigraph_db::WorkflowRepository::flat_workflow_claim(&mut tx, &viewer, workflow_id)
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("Failed to fetch workflow: {e}"),
            })?
            .ok_or(ApiError::NotFound {
                entity: "workflow".into(),
                id: workflow_id.to_string(),
            })?;

    let before_truth = workflow.truth_value.unwrap_or(0.5);

    // Update truth via Bayesian update
    // TODO: migrate to CDST pignistic probability (BayesianUpdater is deprecated)
    #[allow(deprecated)]
    let updater = epigraph_engine::BayesianUpdater::new();
    let prior = epigraph_core::TruthValue::clamped(before_truth);
    let strength = quality * (1.0 - variance * 0.5); // Variance reduces update strength
    let after_truth = if request.success {
        updater
            .update_with_support(prior, strength)
            .unwrap_or(prior)
            .value()
    } else {
        updater
            .update_with_refutation(prior, strength)
            .unwrap_or(prior)
            .value()
    };

    // Update claim truth. `update_truth_value_conn` reports a row the UPDATE did
    // not reach as NotFound, so an UPDATE hidden by row security cannot read as
    // success either.
    epigraph_db::ClaimRepository::update_truth_value_conn(
        &mut tx,
        epigraph_core::ClaimId::from_uuid(workflow_id),
        epigraph_core::TruthValue::clamped(after_truth),
    )
    .await
    .map_err(|e| {
        if crate::errors::db_is_insufficient_privilege(&e) {
            return refused(&e);
        }
        ApiError::InternalError {
            message: format!("Failed to update the workflow's truth value: {e}"),
        }
    })?;

    // Update properties counters
    let mut props = workflow.properties.clone().unwrap_or(serde_json::json!({}));
    let use_count = props.get("use_count").and_then(|v| v.as_i64()).unwrap_or(0) + 1;
    let success_count = props
        .get("success_count")
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
        + if request.success { 1 } else { 0 };
    let failure_count = props
        .get("failure_count")
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
        + if request.success { 0 } else { 1 };
    let prev_avg_var = props
        .get("avg_variance")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    let avg_variance = if use_count > 0 {
        (prev_avg_var * (use_count - 1) as f64 + variance) / use_count as f64
    } else {
        variance
    };

    props["use_count"] = serde_json::json!(use_count);
    props["success_count"] = serde_json::json!(success_count);
    props["failure_count"] = serde_json::json!(failure_count);
    props["avg_variance"] = serde_json::json!(avg_variance);

    epigraph_db::ClaimRepository::set_properties_conn(
        &mut tx,
        epigraph_core::ClaimId::from_uuid(workflow_id),
        props,
    )
    .await
    .map_err(|e| {
        if crate::errors::db_is_insufficient_privilege(&e) {
            return refused(&e);
        }
        // A sealed claim is not edited in place: 409 `claim_sealed`.
        if matches!(e, epigraph_db::DbError::Refused { .. }) {
            return e.into();
        }
        ApiError::InternalError {
            message: format!("Failed to update the workflow's counters: {e}"),
        }
    })?;

    let behavioral_row = epigraph_db::BehavioralExecutionRow {
        id: Uuid::new_v4(),
        workflow_id,
        goal_text: behavioral_goal,
        success: request.success,
        step_beliefs,
        tool_pattern,
        quality: Some(quality),
        deviation_count,
        total_steps,
        created_at: chrono::Utc::now(),
        step_claim_id: None,
        run_label: None,
    };

    // No longer best-effort: it commits with the counters it is the record of,
    // or neither does.
    epigraph_db::BehavioralExecutionRepository::create(
        &mut *tx,
        behavioral_row,
        goal_embedding_pgvec.as_deref(),
    )
    .await
    .map_err(|e| ApiError::InternalError {
        message: format!("Failed to record the behavioral execution: {e}"),
    })?;

    // `index_outcome`'s companion (backlog c276b834), in this transaction.
    let outcome_claim_id = write_outcome_companion_in(
        &mut tx,
        &state,
        &viewer,
        companion_draft.as_ref(),
        workflow_id,
        "report_outcome",
    )
    .await?;

    tx.commit().await.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit the outcome report: {e}"),
    })?;

    let success_rate = if use_count > 0 {
        success_count as f64 / use_count as f64
    } else {
        0.0
    };

    let mut response = serde_json::json!({
        "workflow_id": workflow_id,
        "before_truth": before_truth,
        "after_truth": after_truth,
        "variance": variance,
        "total_uses": use_count,
        "success_rate": success_rate,
    });
    if let Some(id) = outcome_claim_id {
        response["outcome_claim_id"] = serde_json::json!(id);
    }
    Ok(Json(response))
}

/// GET /api/v1/workflows/hierarchical/search?q=...&limit=N - Search
/// hierarchical workflows by free-text query.
///
/// Returns workflows whose `goal` or `canonical_name` matches `q` (ILIKE),
/// ordered newest first. Limit defaults to 10, max 50.
///
/// With `resolve_to_latest=true` the lineage head (highest `generation`) of
/// every matched `canonical_name` is always returned, even when its goal does
/// not match `q`, it has no goal embedding, or its truth is below `min_truth`;
/// each entry carries `is_lineage_head`, `lineage_head_generation` and
/// `lineage_head_deprecated`. The result can then exceed `limit` by one head
/// per matched lineage. A live head leads its lineage group; a deprecated head
/// (`retired_at` set, whatever `min_truth` is) sorts after the live rows of
/// its group.
///
/// The portability filter and the check of a marker against the plan's digest
/// are features of the MCP tools (`find_workflow_hierarchical`,
/// `list_workflows`, `find_workflow`, `start_workflow_run`). This route takes
/// no portability filter, by design. The `metadata.portability` it returns is
/// the raw stored text, not a guarantee that the plan runs in any harness: the
/// plan may have changed since it was marked. MCP `start_workflow_run` is the
/// check that decides.
///
/// Use `GET /api/v1/workflows/search` for flat-JSON workflows.
#[cfg(feature = "db")]
#[utoipa::path(
    get,
    path = "/api/v1/workflows/hierarchical/search",
    params(HierarchicalSearchQuery),
    responses(
        (status = 200, body = HierarchicalSearchResponse),
        (status = 500),
    ),
    security(("ed25519_signature" = [])),
    tag = "workflows"
)]
pub async fn find_workflow_hierarchical(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Query(params): Query<HierarchicalSearchQuery>,
) -> Result<Json<HierarchicalSearchResponse>, ApiError> {
    let limit = params.limit.unwrap_or(10).clamp(1, 50);
    let min_truth = params.min_truth.unwrap_or(0.3);
    let similarity_threshold = 0.5_f64;

    // Embedding-first to tolerate paraphrasing; ILIKE fallback for short
    // queries, when embedder is unavailable, or when no embedded rows clear
    // the similarity floor.
    // The embedding attempt comes FIRST and the connection is taken after it:
    // `embedder.generate` leaves the process, and holding a pooled connection
    // across that round trip buys nothing. Every statement below this point —
    // the ANN read, the ILIKE fallback and `resolve_steps_to_heads_batched`'s
    // two round trips — then runs on the ONE stamped connection.
    let qvec = match state.embedding_service() {
        Some(embedder) => embedder.generate(&params.q).await.ok(),
        None => None,
    };

    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "find_workflow_hierarchical",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    // PROPAGATE, do not default. `.unwrap_or_default()` here turned a database
    // failure into an empty `rows`, which then fell through to the ILIKE path
    // and answered 200 — indistinguishable from "the ANN search matched
    // nothing". On a shared connection that is no longer a per-statement miss:
    // a failure is a property of the connection the rest of the handler is
    // about to reuse. An ABSENT embedder or an embedder that could not produce
    // a vector is still the fallback case, and still not an error; only a
    // failed READ propagates.
    let mut rows = match qvec {
        Some(qvec) => epigraph_db::WorkflowRepository::find_hierarchical_by_embedding(
            &mut *read,
            &qvec,
            similarity_threshold,
            min_truth,
            limit,
            params.resolve_to_latest,
            None,
        )
        .await
        .map_err(|e| {
            tracing::error!(
                target: "tenancy.scoped_read",
                error = %e,
                handler = "find_workflow_hierarchical",
                statement = "find_hierarchical_by_embedding",
                "statement failed on the viewer-stamped connection"
            );
            ApiError::InternalError {
                message: "hierarchical search failed".to_string(),
            }
        })?,
        None => Vec::new(),
    };

    if rows.is_empty() {
        rows = epigraph_db::WorkflowRepository::search_hierarchical_by_text(
            &mut *read,
            &params.q,
            limit,
            min_truth,
            params.resolve_to_latest,
            None,
        )
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("hierarchical search failed: {e}"),
        })?;
    }

    // With `resolve_to_latest` both searches add the head of every matched
    // canonical_name, so the highest generation per group in `rows` IS the
    // lineage head (`lineage_heads_in`).
    let heads = params
        .resolve_to_latest
        .then(|| epigraph_db::repos::workflow::lineage_heads_in(&rows));
    let mut workflows: Vec<HierarchicalWorkflowResult> = rows
        .into_iter()
        .map(|r| {
            let lineage = heads
                .as_ref()
                .and_then(|h| h.get(&r.canonical_name))
                .copied();
            HierarchicalWorkflowResult {
                is_lineage_head: lineage.map(|(id, _, _)| id == r.id),
                lineage_head_generation: lineage.map(|(_, generation, _)| generation),
                // `retired_at`, not `min_truth` or belief (backlogs e3a003db,
                // 99f6dd92): the same test the repo statement sorted on.
                lineage_head_deprecated: lineage.map(|(_, _, retired)| retired),
                workflow_id: r.id,
                canonical_name: r.canonical_name,
                generation: r.generation,
                goal: r.goal,
                parent_id: r.parent_id,
                metadata: r.metadata,
                created_at: r.created_at,
                truth_value: r.truth_value,
                retired_at: r.retired_at,
                resolved_steps: None,
                plan_gaps: None,
            }
        })
        .collect();

    if params.resolve_to_latest {
        let workflow_ids: Vec<uuid::Uuid> = workflows.iter().map(|w| w.workflow_id).collect();
        let mut resolved_by_workflow =
            epigraph_db::WorkflowRepository::resolve_steps_to_heads_batched(
                &mut read,
                &viewer,
                &workflow_ids,
            )
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("resolve_to_latest failed: {e}"),
            })?;
        let mut gaps_by_workflow =
            epigraph_ingest_executor::workflow_plan::plan_gaps(&mut read, &viewer, &workflow_ids)
                .await
                .map_err(|e| ApiError::InternalError {
                    message: format!("resolve_to_latest failed: {e}"),
                })?;
        for w in &mut workflows {
            w.plan_gaps = gaps_by_workflow
                .remove(&w.workflow_id)
                .map(|g| PlanGapsResult {
                    hidden_count: g.hidden_count,
                    plan_index_gaps: g.plan_index_gaps,
                    retracted_edges: g.retracted_edges,
                });
            let resolved = resolved_by_workflow
                .remove(&w.workflow_id)
                .unwrap_or_default();
            w.resolved_steps = Some(
                resolved
                    .into_iter()
                    .map(|s| ResolvedStepResult {
                        step_index: s.step_index,
                        frozen_claim_id: s.frozen_claim_id,
                        step_lineage_id: s.step_lineage_id,
                        heads: s
                            .heads
                            .into_iter()
                            .map(|h| LineageHeadResult {
                                id: h.id,
                                content: h.content,
                                truth_value: h.truth_value,
                                created_at: h.created_at,
                                is_current: h.is_current,
                            })
                            .collect(),
                        pending_resolution: s.pending_resolution,
                    })
                    .collect(),
            );
        }
    }

    let total = workflows.len();
    Ok(Json(HierarchicalSearchResponse {
        workflows,
        total,
        resolve_to_latest: params.resolve_to_latest,
    }))
}

/// POST /api/v1/workflows/hierarchical/:id/outcome - Report execution outcome
/// for a hierarchical workflow (one whose root lives in the `workflows` table).
///
/// Updates `workflows.metadata` counters (use_count, success_count, failure_count,
/// avg_variance) and writes per-step `behavioral_executions` rows with
/// `step_claim_id` populated for each step in `step_executions`, all on one
/// transaction: a refused step row is a 500 and nothing is written. An
/// out-of-range `quality` is a 400. A non-blank `goal_text` is embedded
/// (best-effort) onto every step row so the report feeds behavioral affinity.
/// NOT idempotent: a retried report counts twice.
///
/// Returns 404 if the id does not correspond to a `workflows` row, or if the
/// caller can read none of the workflow's `executes` edges (the two are not
/// told apart, and nothing is written). Use
/// `POST /api/v1/workflows/:id/outcome` for flat-JSON workflows.
///
/// # Authority
///
/// Requires `claims:write`, as the MCP twin does (`scope_map.rs`); a request
/// with no `AuthContext` is 401, never a skipped check. The route used to take
/// no `AuthContext` at all, so any authenticated bearer, a read-only client
/// included, could move a workflow's counters.
///
/// # Step attribution runs through the CALLER's viewer
///
/// The whole report runs on one transaction stamped with the caller's viewer
/// ([`AppState::write_as`]). It decides the reads of `claims` and `edges`,
/// and, since migration 183, of the `workflows` row itself, which carries the
/// plan's tenancy (ruling R-74). On the plain transaction this used to run on,
/// row security admitted only public rows, so a group's own member got every
/// row of a group-private workflow written with a NULL `step_claim_id`,
/// silently. A caller that does not read the PLAN (its `workflows` row, and
/// at least one STEP `executes` edge; a visible thesis, phase or shared
/// level-3 atom does not count, so a step-less plan is refused to every
/// caller: `WorkflowRepository::viewer_reads_plan_structure`) is refused with
/// the missing-id 404 before anything is written. A reader of the plan
/// resolves its steps, and any
/// `step_index` that does not resolve to a step is listed in
/// `unresolved_step_indices` with a `warning` (out of range, not visible, and
/// a readable step whose plan position cannot be established from the steps
/// the caller can read are deliberately not told apart). Shared with MCP:
/// `WorkflowRepository::plan_step_claim_ids` and
/// `epigraph_service::workflow_outcome::unresolved_steps_warning`.
#[cfg(feature = "db")]
#[utoipa::path(
    post,
    path = "/api/v1/workflows/hierarchical/{id}/outcome",
    params(("id" = uuid::Uuid, Path, description = "UUID of the hierarchical workflow")),
    request_body = serde_json::Value,
    responses(
        (status = 200, body = serde_json::Value),
        (status = 400, description = "quality outside [0, 1]"),
        (status = 401, description = "no authenticated caller"),
        (status = 403, description = "the token lacks claims:write"),
        (status = 404, description = "no such workflow, or the caller does not read its plan"),
        (status = 500),
    ),
    security(("ed25519_signature" = [])),
    tag = "workflows"
)]
pub async fn report_hierarchical_outcome(
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Path(workflow_id): Path<Uuid>,
    Json(request): Json<ReportOutcomeRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = auth_ctx
        .map(|axum::Extension(a)| a)
        .ok_or_else(|| ApiError::Unauthorized {
            reason: "report_hierarchical_outcome requires authentication".into(),
        })?;
    crate::middleware::scopes::check_scopes(&auth, &["claims:write"])?;

    // 0. Validate before touching the database (U033). `behavioral_executions`
    //    carries CHECK (quality BETWEEN 0 AND 1); an out-of-range value used to
    //    move the counters and then have every step row silently refused.
    if let Some(q) = request.quality {
        if !(q.is_finite() && (0.0..=1.0).contains(&q)) {
            return Err(ApiError::BadRequest {
                message: format!("`quality` must be a finite number in [0, 1]; got {q}"),
            });
        }
    }
    // Migration 221's limits on the report row (backlog 9928b61f).
    if let Some(key) = request.idempotency_key.as_deref() {
        epigraph_db::repos::validate_outcome_idempotency_key(key)
            .map_err(|message| ApiError::BadRequest { message })?;
    }
    // Migration 418's metrics, bounded exactly as the MCP tool bounds them
    // (backlog 4a338576).
    if let Some(metrics) = request.metrics.as_ref() {
        epigraph_db::repos::validate_outcome_metrics(metrics)
            .map_err(|message| ApiError::BadRequest { message })?;
    }
    if request.outcome_details.len() > epigraph_db::repos::workflow::OUTCOME_DETAILS_MAX_BYTES {
        return Err(ApiError::BadRequest {
            message: format!(
                "`outcome_details` is {} bytes; the limit is {}",
                request.outcome_details.len(),
                epigraph_db::repos::workflow::OUTCOME_DETAILS_MAX_BYTES
            ),
        });
    }

    // Embed the goal for affinity matching, best-effort and BEFORE the
    // transaction so embedder latency stays out of the row lock. Blank goals and
    // the "hierarchical" placeholder are not goals. Mirrors the MCP tool's
    // `do_report_hierarchical_outcome_with_embedder`. The vector is STORED on
    // every step row, so it comes from `storing_embedding_service` (backlog
    // 21b7319a): a non-owning provider's vector would put a second vector
    // space into `behavioral_executions.goal_embedding`.
    let goal_text = request
        .goal_text
        .clone()
        .unwrap_or_else(|| String::from("hierarchical"));
    let goal_to_embed = request
        .goal_text
        .as_deref()
        .map(str::trim)
        .filter(|g| !g.is_empty() && *g != "hierarchical");
    let goal_embedding_pgvec = match (goal_to_embed, state.storing_embedding_service()) {
        (Some(goal), Some(embedder)) => match embedder.generate(goal).await {
            Ok(vec) => Some(epigraph_db::pgvector_literal(&vec)),
            Err(e) => {
                tracing::warn!(workflow_id = %workflow_id, "hierarchical goal embedding failed: {e}");
                None
            }
        },
        _ => None,
    };

    // ONE transaction for the counters and every step row (U033): a refused row
    // fails the report and rolls the counters back. Stamped with the caller's
    // viewer so the step lookup (step 4) reads what the CALLER may read; the
    // two writes are to tables with no row security.
    let companion_draft = outcome_companion_draft(&state, &request).await;
    let mut tx = state
        .write_as(&viewer, "report_hierarchical_outcome")
        .await?;
    lock_outcome_companion_in(&mut tx, &viewer, companion_draft.as_ref()).await?;

    // 1-3. Lock the workflow row so two concurrent reports cannot both read
    //      `use_count = n` and write `n + 1`, answer a caller that does not
    //      read the PLAN (its `workflows` row, which carries the plan's tenancy
    //      since migration 183, and at least one STEP `executes` edge; a
    //      visible thesis, phase or shared atom does not count) 404 exactly
    //      like a missing id before any write, and move the counters. One
    //      repository function, shared with MCP (backlog c34a0643).
    let success = request.success;
    let variance = epigraph_db::repos::hierarchical_outcome_variance(
        request.step_executions.iter().flatten().map(|s| s.deviated),
    );
    //      A repeated idempotency key is answered with the first report's
    //      stored result, and nothing is written (backlog 9928b61f).
    let counters = match epigraph_db::WorkflowRepository::record_hierarchical_outcome(
        &mut tx,
        &viewer,
        workflow_id,
        success,
        variance,
        request.idempotency_key.as_deref(),
    )
    .await
    .map_err(|e| ApiError::InternalError {
        message: format!("workflow outcome counters failed: {e}"),
    })? {
        epigraph_db::HierarchicalOutcomeRecord::NotFound => {
            return Err(ApiError::NotFound {
                entity: "hierarchical workflow".into(),
                id: workflow_id.to_string(),
            })
        }
        // The REST route reports without a run (migration 425's run_id is an
        // MCP parameter), so the stored run is not part of its answer.
        epigraph_db::HierarchicalOutcomeRecord::Replayed {
            report_id, result, ..
        } => {
            tx.commit().await.map_err(|e| ApiError::InternalError {
                message: format!("outcome commit failed: {e}"),
            })?;
            return Ok(Json(hierarchical_outcome_response(
                workflow_id,
                report_id,
                &result,
                true,
            )));
        }
        epigraph_db::HierarchicalOutcomeRecord::Recorded(counters) => counters,
    };
    // 3b. What the reporter is to the workflow (migration 363, backlog
    //     1b2a760b), on this transaction: a reporter without authority over
    //     it writes rows owned by its own group that do not count toward
    //     promotion; the counters above aggregate every report. The MCP twin
    //     is `workflow_authority::ReporterAuthority`.
    let standing = api_reporter_standing(&mut tx, &auth, &viewer, workflow_id).await?;
    if standing.reporter_owned()
        && epigraph_db::WorkflowRepository::reporter_write_group(&mut *tx)
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("could not read the reporter's write group: {e}"),
            })?
            .is_none()
    {
        return Err(ApiError::Forbidden {
            reason: epigraph_db::ReporterStanding::OUTSIDER_WITHOUT_GROUP.to_string(),
        });
    }
    let quality = request.quality.unwrap_or(if success { 1.0 } else { 0.0 });

    // 4. Resolve step_index → step_claim_id via the workflow's executes edges,
    //    restricted to level=2 (steps), in PLAN order, through the caller's
    //    viewer on this stamped transaction. The order key (the `plan_index`
    //    ordinal; `e.created_at` only for edges that predate it) lives in the
    //    repository, shared with the MCP tool, so step N is one step on both
    //    transports.
    let step_claim_ids =
        epigraph_db::WorkflowRepository::plan_step_claim_ids(&mut tx, &viewer, workflow_id)
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("step lookup failed: {e}"),
            })?;

    // 5. Write per-step behavioral_executions rows on the same transaction; a
    //    refused row returns 500 and rolls back everything above. Capture the
    //    timestamp once so rows from a single outcome report group cleanly
    //    downstream (and count as ONE report in `behavioral_affinity_hierarchical`).
    let report_ts = chrono::Utc::now();
    let mut unresolved: Vec<usize> = Vec::new();
    if let Some(ref step_execs) = request.step_executions {
        for step_exec in step_execs {
            let step_claim_id = step_claim_ids.get(step_exec.step_index).copied();
            if step_claim_id.is_none() {
                unresolved.push(step_exec.step_index);
            }
            let step_beliefs = serde_json::json!({
                "deviated": step_exec.deviated,
                "deviation_reason": step_exec.deviation_reason,
            });
            let row = epigraph_db::BehavioralExecutionRow {
                id: Uuid::new_v4(),
                workflow_id,
                goal_text: goal_text.clone(),
                success,
                step_beliefs,
                tool_pattern: vec![step_exec.planned.clone()],
                quality: Some(quality),
                deviation_count: i32::from(step_exec.deviated),
                total_steps: 1,
                created_at: report_ts,
                step_claim_id,
                run_label: None,
            };
            epigraph_db::BehavioralExecutionRepository::create_reported(
                &mut *tx,
                row,
                goal_embedding_pgvec.as_deref(),
                standing,
                None,
            )
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("behavioral_executions write failed: {e}"),
            })?;
        }
    }

    // 6. The report's own row (migration 221): what it said and what it
    //    produced, so a retry with its key is answered from it. Same
    //    transaction: a refused row rolls back the counters and every step row.
    // 5b. `index_outcome`'s companion (backlog c276b834), on this
    //     transaction and before the report row, whose result keeps its id
    //     for a replay.
    let outcome_claim_id = write_outcome_companion_in(
        &mut tx,
        &state,
        &viewer,
        companion_draft.as_ref(),
        workflow_id,
        "report_hierarchical_outcome",
    )
    .await?;
    let result = epigraph_db::HierarchicalOutcomeResult {
        counters,
        variance,
        step_executions_written: request.step_executions.as_ref().map_or(0, Vec::len),
        unresolved_step_indices: unresolved,
        outcome_claim_id,
    };
    let report_id = epigraph_db::WorkflowRepository::insert_hierarchical_outcome_report(
        &mut tx,
        &viewer,
        epigraph_db::NewHierarchicalOutcomeReport {
            workflow_id,
            idempotency_key: request.idempotency_key.as_deref(),
            success,
            quality: Some(quality),
            run_label: None,
            outcome_details: &request.outcome_details,
            result: &result,
            standing,
            metrics: request.metrics.as_ref(),
            run_id: None,
        },
    )
    .await
    .map_err(|e| ApiError::InternalError {
        message: format!("outcome report write failed: {e}"),
    })?;

    tx.commit().await.map_err(|e| ApiError::InternalError {
        message: format!("outcome commit failed: {e}"),
    })?;

    let unresolved = &result.unresolved_step_indices;
    if !unresolved.is_empty() {
        // Every unattributed row is logged, the all-invisible case included;
        // the old guard (`!step_claim_ids.is_empty()`) kept that case silent.
        tracing::warn!(
            workflow_id = %workflow_id,
            principal = ?viewer.principal(),
            unresolved_step_indices = ?unresolved,
            "{}",
            epigraph_service::workflow_outcome::UNRESOLVED_STEPS_LOG
        );
    }

    Ok(Json(hierarchical_outcome_response(
        workflow_id,
        report_id,
        &result,
        false,
    )))
}

/// The hierarchical outcome route's answer, built from the report's
/// transport-neutral result: the same shape for a fresh report and for an
/// idempotent replay (`idempotent_replay: true`), so a retry that crosses
/// transports reads the same fields.
#[cfg(feature = "db")]
fn hierarchical_outcome_response(
    workflow_id: Uuid,
    report_id: Uuid,
    result: &epigraph_db::HierarchicalOutcomeResult,
    replayed: bool,
) -> serde_json::Value {
    let c = result.counters;
    let mut response = serde_json::json!({
        "workflow_id": workflow_id,
        "report_id": report_id,
        "idempotent_replay": replayed,
        "use_count": c.use_count,
        "success_count": c.success_count,
        "failure_count": c.failure_count,
        "avg_variance": c.avg_variance,
        "variance": result.variance,
        "step_executions_written": result.step_executions_written,
        // The rows written with a NULL step_claim_id, in request order.
        "unresolved_step_indices": result.unresolved_step_indices,
    });
    if let Some(w) = epigraph_service::workflow_outcome::unresolved_steps_warning(
        &result.unresolved_step_indices,
    ) {
        response["warning"] = serde_json::Value::String(w);
    }
    if let Some(id) = result.outcome_claim_id {
        response["outcome_claim_id"] = serde_json::Value::String(id.to_string());
    }
    response
}

/// POST /api/v1/workflows/steps/:id/evolve — atomically evolve a step claim.
#[derive(Debug, serde::Deserialize, serde::Serialize, utoipa::ToSchema)]
pub struct EvolveStepRequest {
    pub parent_id: uuid::Uuid,
    pub content: String,
    /// "supersedes" (linear; flips is_current) or "revises" (parallel branch).
    pub edge_type: String,
    pub reason: Option<String>,
    /// 2 (step) or 3 (operation). Default 2.
    pub level: Option<u32>,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct EvolveStepResponse {
    pub claim_id: uuid::Uuid,
    pub step_lineage_id: uuid::Uuid,
    pub edge_type: String,
    pub edge_id: uuid::Uuid,
    /// `supersedes` only: the Supersede admin cascade (migration 117) that
    /// carries the retired step's edges onto the new one, as
    /// `POST /api/v1/claims/:id/supersede` reports it (`applied`, `deferred`
    /// or `failed`, with its `security_events` row id). Absent for `revises`,
    /// which supersedes nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Object)]
    pub cascade: Option<epigraph_engine::admin_cascade::CascadeStatus>,
    /// `supersedes` only: what the downstream belief cascade repaired.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Object)]
    pub belief_cascade: Option<epigraph_engine::retraction_cascade::CascadeReport>,
    /// Whether this call stored the new step's embedding. `false` when a
    /// workflow executing the step's lineage opted out of embedding
    /// (migration 382), in which case no text was sent to the embedder; also
    /// `false` with no embedder configured or when the best-effort embed
    /// stored nothing.
    pub embedded: bool,
}

/// POST /api/v1/workflows/steps/{id}/evolve - Evolve a versioned step.
///
/// Creates a new claim in the step's lineage that `supersedes` (linear
/// refinement; the parent is retired) or `revises` (a concurrent branch; both
/// stay current) the parent. With `supersedes` the new claim records
/// `supersedes = parent` and the administrative Supersede cascade (as
/// `POST /api/v1/claims/{id}/supersede` runs it) carries the retired step's
/// edges onto it, reported in `cascade` (`applied`; `deferred` to the replay
/// timer when no maintenance connection is configured; or `failed`, and
/// replayable) and `belief_cascade`. The workflow's `executes` edge, its step
/// chain (`step_follows` / `phase_follows`), the lineage's `revises` history
/// and other agents' `asserts` / `AUTHORED` stay on the retired step.
/// `revises` retires nothing and runs no cascade.
///
/// Authority: when any workflow executes the parent's step lineage (the
/// parent or any claim sharing its `step_lineage_id`, retracted `executes`
/// edges included), the caller needs workflow authority over EVERY such
/// workflow, as `add_step` needs over its own: a live writer (or admin) of
/// its owner group, or the audited `claims:admin` path, whoever submitted it.
/// Anyone else is refused 403 with nothing written. Each admitted write records one
/// `workflows.caller_write` (or `workflows.admin_write`) row per workflow. A
/// claim no workflow executes is unaffected.
///
/// Refusals write nothing: 400 for a `level` other than 2 or 3, blank
/// `content` or an `edge_type` other than `supersedes` / `revises`; 404 for a
/// parent that does not exist or that the caller cannot see; 409 for
/// `supersedes` on a parent that is no longer current, is sealed (`SEAL01`),
/// waits for review or was rejected in review
/// (`revises` may still branch from any of them but a sealed one, which it
/// refuses with `claim_sealed`), and for a call that gave way to
/// another change of the same steps (the text says to retry); 403 for a
/// `supersedes` whose retire of the parent changed no row.
#[cfg(feature = "db")]
#[utoipa::path(
    post,
    path = "/api/v1/workflows/steps/{id}/evolve",
    params(("id" = uuid::Uuid, Path, description = "UUID of the parent step claim")),
    request_body = EvolveStepRequest,
    responses(
        (status = 200, body = EvolveStepResponse),
        (status = 400),
        (status = 401),
        (status = 403),
        (status = 404),
        (status = 409),
    ),
    security(("ed25519_signature" = [])),
    tag = "workflows"
)]
pub async fn evolve_step(
    crate::middleware::bearer::ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Path(parent_id): Path<Uuid>,
    Json(req): Json<EvolveStepRequest>,
) -> Result<Json<EvolveStepResponse>, ApiError> {
    let auth = match auth_ctx {
        Some(axum::Extension(ref a)) => a.clone(),
        None => {
            return Err(ApiError::Unauthorized {
                reason: "evolve_step requires authentication".into(),
            });
        }
    };
    crate::middleware::scopes::check_scopes(&auth, &["claims:write"])?;

    if req.parent_id != parent_id {
        return Err(ApiError::BadRequest {
            message: "parent_id in path and body must match".into(),
        });
    }
    // The request checks MCP `evolve_step` makes before any write, with its
    // wording (backlog 769989ae): without them a bad level was written as is
    // and blank content reached the claims CHECK as a 500.
    let level = req.level.unwrap_or(2);
    if level != 2 && level != 3 {
        return Err(ApiError::BadRequest {
            message: format!("level must be 2 or 3 (got {level})"),
        });
    }
    if req.content.trim().is_empty() {
        return Err(ApiError::BadRequest {
            message: "content must not be empty".into(),
        });
    }
    // The step claim is AUTHORED by, and written on a transaction STAMPED
    // with, the authenticated caller: the viewer's principal (the token's
    // `agent_id`). NOT `owner_id` / `client_id`: those are `oauth_clients.id`
    // values, never an agent, so authoring as one broke the agents foreign
    // key before migration 122 and is refused OPL01 once armed. Migration
    // 122's claims trigger then sees writer = author = the caller.
    let Some(agent) = viewer.principal() else {
        return Err(ApiError::Unauthorized {
            reason: "evolve_step requires an authenticated principal".into(),
        });
    };
    let mut tx = state.begin_claim_write(&viewer, "evolve_step").await?;
    // Workflow authority over every workflow executing the parent's
    // step lineage, checked for the SAME principal the step is authored as,
    // on the act's own transaction and before it, so a refusal writes nothing.
    //
    // AUTHORITY, THEN THE LOCKS, THEN AUTHORITY AGAIN (backlog bf2e9aa6), as
    // `deprecate_workflow` orders it. The first pass refuses a caller with no
    // authority before it takes or queues for any lock. The plan locks are the
    // ones `add_step` and `delete_step` take, and come first because those two
    // take them first (`lock_plans_for_evolve`). The lineage lock (the parent's
    // row, then its lineage's advisory lock, which every `executes` writer
    // takes in share mode) serializes the evolve against an `executes` edge
    // into the lineage that is in flight: the set read before it could miss
    // such an edge, and the evolve would then change what that workflow runs
    // without authority over it. Only the second pass's grants, decided with
    // the set re-read under the lock, admit the act and drive its records.
    let first = require_api_lineage_authority(&mut tx, &auth, &viewer, agent, parent_id).await?;
    let plans: Vec<Uuid> = first.iter().map(|(w, _)| *w).collect();
    // The new step's dedup locks come before the plan locks, as in `add_step`.
    epigraph_db::ClaimRepository::lock_claim_any_visibility(
        &mut tx,
        &epigraph_crypto::ContentHasher::hash(req.content.as_bytes()),
        agent,
    )
    .await
    .map_err(|e| step_write_err("evolve_step: could not lock the new step's content", e))?;
    epigraph_db::WorkflowRepository::lock_plans_for_evolve(&mut tx, &plans)
        .await
        .map_err(|e| step_write_err("evolve_step: could not lock the step's plans", e))?;
    epigraph_db::WorkflowRepository::lock_step_lineage_for_evolve(&mut tx, parent_id)
        .await
        .map_err(|e| step_write_err("evolve_step: could not lock the step's lineage", e))?;
    let grants = require_api_lineage_authority(&mut tx, &auth, &viewer, agent, parent_id).await?;
    let executing: Vec<Uuid> = grants.iter().map(|(w, _)| *w).collect();
    // A plan that attached since the first pass is locked too.
    epigraph_db::WorkflowRepository::lock_plans_for_evolve(&mut tx, &executing)
        .await
        .map_err(|e| step_write_err("evolve_step: could not lock the step's plans", e))?;
    // The embed opt-out (migration 382) of every workflow executing the
    // lineage, the set the locked pass above decided on: any one of them opted
    // out, or one this stamp cannot read, and the new step is not embedded.
    let embed_opt_out = epigraph_db::WorkflowRepository::embed_opt_out_any(&mut *tx, &executing)
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("evolve_step: could not read the embed opt-out: {e}"),
        })?;
    // The step edge is attested at INSERT with the API's own key (backlog
    // dae795f8), `None` when this API has none configured.
    let result = epigraph_db::ClaimRepository::evolve_step_conn(
        &mut tx,
        state.edge_signing_key(),
        epigraph_core::ClaimId::from_uuid(parent_id),
        &req.content,
        &req.edge_type,
        req.reason.as_deref(),
        level,
        agent,
    )
    .await
    .map_err(|e| match e {
        epigraph_db::DbError::NotFound { id, .. } => ApiError::NotFound {
            entity: "Claim".into(),
            id: id.to_string(),
        },
        // The repo's refusals are the caller's to act on (backlog 769989ae):
        // `InvalidData` (an edge_type outside the vocabulary) is a 400 and
        // `Conflict` (superseding a non-current step) a 409, as
        // `From<DbError>` maps them everywhere else. Its other
        // `InvalidData`, a parent whose stored visibility is outside the
        // vocabulary, is a data fault but also reads as a 400: the column is
        // NOT NULL with a CHECK, so it is unreachable unless that constraint
        // is dropped out of band.
        e @ (epigraph_db::DbError::InvalidData { .. } | epigraph_db::DbError::Conflict { .. }) => {
            ApiError::from(e)
        }
        // A sealed step (SEAL01, `claim_sealed`): a 409 with its reason.
        e @ epigraph_db::DbError::Refused { .. } => ApiError::from(e),
        // A `supersedes` parent whose retire changed no row (backlog
        // d34f5096): a denial, 403 as `From<DbError>` maps it, not a server
        // fault. Defensive: the claims tenancy policy refuses an unwritable
        // parent by raising at WITH CHECK, not with a zero-row retire.
        e @ epigraph_db::DbError::WriteRefused { .. } => ApiError::from(e),
        e if e.is_write_authority_refusal() => ApiError::from(e),
        // A parent the caller can READ but not write (backlog 50aa4027): the
        // claims tenancy policy refuses the retire or the successor INSERT at
        // its WITH CHECK (42501, the transaction aborted, nothing written). A
        // denial, 403, as `versioning.rs::supersede_claim` answers it.
        e if crate::errors::db_is_insufficient_privilege(&e) => {
            tracing::warn!(
                target: "tenancy.scoped_write",
                handler = "evolve_step",
                claim = %parent_id,
                error = %e,
                "the database refused the step evolution"
            );
            crate::errors::write_refused("step")
        }
        other => step_write_err("evolve_step", other),
    })?;
    record_api_lineage_writes(
        &mut tx,
        &auth,
        agent,
        &grants,
        serde_json::json!({
            "parent_claim_id": parent_id,
            "claim_id": result.new_claim_id,
            "step_lineage_id": result.step_lineage_id,
            "edge_type": result.edge_type,
            "level": level,
        }),
    )
    .await?;
    // A `supersedes` step is a supersession (`claims.supersedes` names the
    // parent), so it runs `versioning::supersede_claim`'s administrative
    // cascade (backlog 8d3b4527): the act above moved no edge, and the retired
    // step's decomposition, argument and support edges belong to other
    // writers. `migrate_superseded_edges`' step-lineage rule leaves the
    // workflow's `executes` and its `step_follows` / `phase_follows` chain,
    // the lineage's `revises` history and agents' authorship edges on the
    // retired step.
    // The maintenance session is acquired BEFORE the act commits; without one
    // the deferral commits with the act, under the caller's stamp.
    let supersession = if result.edge_type == "supersedes" {
        let trigger = epigraph_engine::admin_cascade::CascadeTrigger::new(
            epigraph_engine::admin_cascade::CascadeCause::Supersede,
            Some(agent),
            Some(epigraph_engine::admin_cascade::OauthPrincipal::from(&auth)),
            parent_id,
            Some(result.new_claim_id),
        );
        let (session, deferred) =
            crate::routes::versioning::admin_session_or_deferral(&state, &mut tx, &trigger).await?;
        Some((trigger, session, deferred))
    } else {
        None
    };
    tx.commit().await.map_err(|e| ApiError::InternalError {
        message: format!("evolve_step: commit failed: {e}"),
    })?;

    // Best-effort, as in `supersede_claim`: the act has committed, so a
    // cascade failure is reported in `cascade`, never as an error.
    let (cascade, belief_cascade) = match supersession {
        Some((trigger, Some(mut session), _)) => {
            let (conn, admin_viewer) = session.split();
            let (c, b) = epigraph_engine::admin_cascade::apply_after_supersede(
                conn,
                admin_viewer,
                &viewer,
                &trigger,
                parent_id,
                result.new_claim_id,
            )
            .await;
            (Some(c), Some(b))
        }
        Some((_, None, status)) => (Some(status), Some(Default::default())),
        None => (None, None),
    };

    // The new step is a current claim with no vector: embed it post-commit,
    // best-effort, on the caller's stamp, as the ingest routes above embed
    // theirs (CLAUDE.md "Embedding policy"; backlog 7628ab2c). A lineage a
    // workflow that opted out of embedding executes sends no text at all.
    // The STORING accessor: the vector lands in `claims.embedding`, so only
    // the provider that owns that column may produce it (backlog 211bd623).
    let mut embedded = false;
    if let (Some(embedder), false) = (state.storing_embedding_service(), embed_opt_out) {
        embedded = embed_inserted_workflow_claims(
            &state,
            &viewer,
            embedder.as_ref(),
            "workflows/steps/evolve",
            &[(result.new_claim_id, req.content.clone())],
        )
        .await
            > 0;
    }

    Ok(Json(EvolveStepResponse {
        claim_id: result.new_claim_id,
        step_lineage_id: result.step_lineage_id,
        edge_type: result.edge_type,
        edge_id: result.edge_id,
        cascade,
        belief_cascade,
        embedded,
    }))
}

/// DELETE /api/v1/workflows/:id - Deprecate a workflow.
#[cfg(feature = "db")]
#[utoipa::path(
    delete,
    path = "/api/v1/workflows/{id}",
    params(
        ("id" = uuid::Uuid, Path, description = "UUID of the workflow to deprecate"),
        ("reason" = String, Query, description = "Reason for deprecation"),
        ("cascade" = Option<bool>, Query, description = "Whether to cascade deprecation to descendants. A fork under another canonical_name that the caller cannot read belongs to its own group: the cascade neither deprecates it nor reports it."),
    ),
    responses(
        (status = 200, body = serde_json::Value),
        (status = 401, description = "no authenticated caller"),
        (status = 403, description = "the token lacks claims:write"),
        (status = 404),
        (status = 500),
    ),
    security(("ed25519_signature" = [])),
    tag = "workflows"
)]
pub async fn deprecate_workflow(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Path(workflow_id): Path<Uuid>,
    Query(params): Query<DeprecateQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // `claims:write` first, before any read or write, as the MCP twin
    // (`scope_map.rs`) and the sibling write routes require (backlog 05eb8b4a).
    // A request with no `AuthContext` is 401, never a skipped check.
    let auth = auth_ctx
        .map(|axum::Extension(a)| a)
        .ok_or_else(|| ApiError::Unauthorized {
            reason: "deprecate_workflow requires authentication".into(),
        })?;
    crate::middleware::scopes::check_scopes(&auth, &["claims:write"])?;

    let cascade = params.cascade.unwrap_or(false);

    // The existence gate, read through the CALLER's viewer on a viewer-stamped
    // connection. It was `SELECT id FROM claims WHERE id = $1 AND 'workflow' =
    // ANY(labels)` on the raw pool, unfiltered while the handler held a Viewer
    // (F-write-authz-reads-unfiltered, backlog 30c29c52), and it is this handler's
    // ONLY gate. A caller could therefore deprecate a workflow claim it cannot
    // read. An invisible workflow is now 404, exactly like a missing one. Read
    // authority, not `{WRITABLE:c}`, for the reason given at the same gate in
    // `versioning.rs::supersede_claim`: the writes below run on a transaction
    // stamped with the caller's viewer, so the DATABASE decides write authority
    // (a claim whose owner group the caller cannot write is refused, 403,
    // nothing written). Who may deprecate is the owner-group ADMIN check
    // below (ownership P1), not this read's.
    {
        let mut read = state.read_as(&viewer).await.map_err(|e| {
            tracing::error!(
                target: "tenancy.scoped_read",
                error = %e,
                handler = "deprecate_workflow",
                "could not acquire a viewer-stamped connection"
            );
            ApiError::InternalError {
                message: "Failed to acquire a scoped connection".to_string(),
            }
        })?;
        let found = epigraph_db::ClaimRepository::get_by_id_with_labels(
            &mut *read,
            &viewer,
            epigraph_core::ClaimId::from_uuid(workflow_id),
        )
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("Failed to check workflow: {e}"),
        })?;
        match found {
            Some((_, labels)) if labels.iter().any(|l| l == "workflow") => {}
            _ => {
                return Err(ApiError::NotFound {
                    entity: "workflow".into(),
                    id: workflow_id.to_string(),
                })
            }
        }
    }

    // ONE transaction, stamped with the CALLER's viewer, for the descendant read
    // and every write.
    //
    // The writes used to be `let _ = deprecate_claim(&state.db_pool, ..)` and
    // `let _ = set_truth_value(&state.db_pool, ..)`: unstamped, and their
    // results discarded. On a schema without the orphan `*_privacy` policies
    // (config A) `claims_tenancy` refused the UPDATE, the error was dropped, and
    // the route answered 200 with `deprecated_ids` while `is_current` stayed
    // true (MEASURED, batch H-a review, owner deprecating its own flat workflow
    // claim). Now every error propagates, a claim UPDATE that touches no row is
    // a failure, and nothing commits unless every id was deprecated.
    let mut tx = state.write_as(&viewer, "deprecate_workflow").await?;

    // Collect IDs to deprecate. A failed read is an error now, not an empty
    // cascade: swallowed inside the transaction it would abort it silently.
    let mut ids_to_deprecate = vec![workflow_id];
    if cascade {
        let descendants =
            epigraph_db::WorkflowRepository::find_descendants(&mut *tx, &viewer, workflow_id)
                .await
                .map_err(|e| ApiError::InternalError {
                    message: format!("Failed to read the workflow's descendants: {e}"),
                })?;
        ids_to_deprecate.extend(descendants);
    }

    // AUTHORITY (ownership P1): deprecation is a retirement, so the caller
    // must be a live ADMIN of the owner group of EVERY claim it deprecates,
    // root and cascaded descendants, checked on this transaction before any
    // write (`owner_group_control_conn` at `ControlVerb::Content`). The same
    // holds for the live hierarchical `workflows` row each id mirrors onto
    // (`retire_if_live` below): a row in another group than its claim is
    // retired only by an admin of THAT group too, never on the strength of
    // the claim's group. One claim or row it does not administer refuses the
    // whole request, nothing written. A `claims:admin` token is no arm of a
    // retirement (operator ruling 99bf36ee).
    let caller = viewer.principal().ok_or_else(|| ApiError::Unauthorized {
        reason: "deprecate_workflow requires a caller principal".into(),
    })?;
    // The ids whose claim is public and whose hierarchical row, when there is
    // one, is public too: what the event below may speak of.
    let mut public_ids: Vec<Uuid> = Vec::new();
    for id in &ids_to_deprecate {
        let claim_tenancy = epigraph_db::ClaimRepository::tenancy_of_conn(&mut tx, &viewer, &[*id])
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("Failed to read workflow claim {id}'s owner group: {e}"),
            })?
            .into_iter()
            .next();
        let claim_public = claim_tenancy
            .as_ref()
            .is_some_and(|(_, v, _)| v == "public");
        let group = claim_tenancy.map(|(_, _, owner)| owner);
        if !caller_admins(&mut tx, caller, group).await? {
            return Err(ApiError::Forbidden {
                reason: format!(
                    "workflow claim {id}: the caller is no live admin of its owner group. \
                     Deprecating a workflow is a retirement and requires a live admin of the \
                     owner group of every claim it deprecates. Nothing was written."
                ),
            });
        }
        // The hierarchical row sharing the id, as this transaction's stamp
        // reaches it (the same reach `retire_if_live` has), when it is live
        // and owned by another group than the claim.
        let row_tenancy = epigraph_db::WorkflowRepository::tenancy_of(&mut *tx, *id)
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("Failed to read workflow {id}'s owner group: {e}"),
            })?;
        if claim_public && row_tenancy.as_ref().is_none_or(|(v, _)| v == "public") {
            public_ids.push(*id);
        }
        let row_group = row_tenancy
            .map(|(_, owner)| owner)
            .filter(|owner| Some(*owner) != group);
        if let Some(row_group) = row_group {
            let live = matches!(
                epigraph_db::WorkflowRepository::retired_at_of(&mut *tx, *id)
                    .await
                    .map_err(|e| ApiError::InternalError {
                        message: format!("Failed to read workflow {id}'s lifecycle: {e}"),
                    })?,
                Some(None)
            );
            if live && !caller_admins(&mut tx, caller, Some(row_group)).await? {
                return Err(ApiError::Forbidden {
                    reason: format!(
                        "workflow {id}: the caller is no live admin of its hierarchical row's \
                         owner group. Deprecating a workflow retires the row that shares its \
                         id, which requires a live admin of that row's owner group. Nothing \
                         was written."
                    ),
                });
            }
        }
    }

    // Set truth to near-zero AND mark not-current for all.
    //
    // `is_current = false` is required so the deprecated workflow disappears
    // from `WorkflowRepository::list` regardless of the caller's `min_truth`
    // parameter. Before this fix, callers passing `min_truth = 0.0` (the
    // common default) still saw deprecated workflows because 0.05 > 0.0.
    // See epigraph-io/epigraph#36.
    for id in &ids_to_deprecate {
        // deprecate_claim also nulls the embedding (CLAUDE.md "Embedding
        // policy → Cleanup paths"); the prior bare UPDATE left a non-NULL
        // embedding on an is_current=false row, inflating `stale_present`.
        // (It additionally sets `updated_at = NOW()`, which the prior bare
        // UPDATE here omitted — a benign, more-correct side effect of
        // unifying on the repo method.)
        let touched = epigraph_db::ClaimRepository::deprecate_claim(
            &mut *tx,
            epigraph_core::ClaimId::from_uuid(*id),
        )
        .await
        .map_err(|e| {
            if crate::errors::db_is_insufficient_privilege(&e) {
                tracing::warn!(
                    target: "tenancy.scoped_write",
                    handler = "deprecate_workflow",
                    claim = %id,
                    error = %e,
                    "the database refused the deprecation"
                );
                crate::errors::write_refused("workflow claim")
            } else {
                ApiError::InternalError {
                    message: format!("Failed to deprecate workflow claim {id}: {e}"),
                }
            }
        })?;
        // Zero rows means the row is not there for this caller to write: gone,
        // or (for a cascaded descendant, which the read gate above did not
        // check) invisible to it. Reporting it in `deprecated_ids` would be the
        // success-over-nothing this conversion removes.
        if touched != 1 {
            return Err(ApiError::Conflict {
                reason: format!(
                    "workflow claim {id} could not be deprecated (no row updated); nothing was \
                     written"
                ),
            });
        }
        // Mirror onto the hierarchical `workflows` row when one exists
        // (no-op for flat-only workflows). Without this, deprecated
        // hierarchical workflows keep surfacing in
        // `GET /api/v1/workflows/hierarchical/search`. Zero rows is the normal
        // answer for a flat workflow. But since migration 237 a `workflows`
        // UPDATE reaches only a row whose owner group the caller WRITES, and a
        // filtered row raises nothing: a row this caller READS that matched
        // nothing and is not already deprecated refuses the whole request
        // (nothing committed), rather than commit the claim's half alone. A
        // row it cannot read was never written on this stamp, before 237
        // either.
        //
        // The row's lifecycle is `retired_at` (migration 364, backlog
        // 99f6dd92); its `truth_value` is belief and is not written. Zero rows
        // changed is also the answer for a row already retired.
        let mirrored = epigraph_db::WorkflowRepository::retire_if_live(&mut *tx, *id)
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("Failed to mirror the deprecation onto workflow {id}: {e}"),
            })?;
        if mirrored == 0 {
            let lifecycle = epigraph_db::WorkflowRepository::retired_at_of(&mut *tx, *id)
                .await
                .map_err(|e| ApiError::InternalError {
                    message: format!("Failed to read back workflow {id}: {e}"),
                })?;
            // `Some(None)`: a row this caller reads, still live.
            if matches!(lifecycle, Some(None)) {
                tracing::warn!(
                    target: "tenancy.scoped_write",
                    handler = "deprecate_workflow",
                    workflow = %id,
                    "the database filtered the hierarchical row's deprecation out"
                );
                return Err(crate::errors::write_refused("hierarchical workflows row"));
            }
        }
    }

    // As for `workflow.created`, the event announces only a PUBLIC workflow, and
    // counts only the public ones a cascade retired; a group's own retirement,
    // its id and its reason stay with the group.
    if public_ids.contains(&workflow_id) {
        let _ = epigraph_db::EventRepository::publish_or_log_conn(
            &mut tx,
            "workflow.deprecated",
            None,
            &serde_json::json!({
                "workflow_id": workflow_id,
                "reason": params.reason,
                "cascade": cascade,
                "deprecated_count": public_ids.len(),
            }),
        )
        .await;
    }
    tx.commit().await.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit the deprecation: {e}"),
    })?;

    Ok(Json(serde_json::json!({
        "deprecated_ids": ids_to_deprecate,
        "reason": params.reason,
    })))
}

/// Whether `caller` is a live ADMIN of `group` on `conn`
/// (`owner_group_control_conn` at `ControlVerb::Content`); false for no group.
async fn caller_admins(
    conn: &mut sqlx::PgConnection,
    caller: Uuid,
    group: Option<Uuid>,
) -> Result<bool, ApiError> {
    let Some(group) = group else {
        return Ok(false);
    };
    let held = epigraph_db::GroupMembershipRepository::owner_group_control_conn(
        conn,
        caller,
        group,
        epigraph_db::ControlVerb::Content,
    )
    .await
    .map_err(|e| ApiError::InternalError {
        message: format!("Failed to check the caller's owner-group control: {e}"),
    })?;
    Ok(epigraph_db::Control::Admin.admits(held))
}

/// POST /api/v1/workflows/:id/behavioral-executions - Record a behavioral execution.
///
/// Stores a per-execution record with an optional goal embedding so downstream
/// agents can answer "which workflow works best for goals like THIS one?"
#[cfg(feature = "db")]
pub async fn record_behavioral_execution(
    crate::middleware::bearer::ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    Path(workflow_id): Path<Uuid>,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Json(body): Json<RecordBehavioralExecutionRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // `claims:write` first, before any read or write, as the MCP twin
    // (`scope_map.rs`) and the sibling write routes require (backlog 05eb8b4a).
    // A request with no `AuthContext` is 401, never a skipped check.
    let auth = auth_ctx
        .map(|axum::Extension(a)| a)
        .ok_or_else(|| ApiError::Unauthorized {
            reason: "record_behavioral_execution requires authentication".into(),
        })?;
    crate::middleware::scopes::check_scopes(&auth, &["claims:write"])?;

    // The referenced workflow must be one the CALLER can read (backlog
    // 08061583). This was `SELECT id FROM claims WHERE id = $1 AND 'workflow'
    // = ANY(labels)` on the raw pool: on the application role an unstamped
    // session reads public rows only, so a member's own group-private
    // workflow answered 404, and on a session that bypasses row security a
    // hidden workflow answered differently from a missing one. Now it is
    // `deprecate_workflow`'s read: the caller's viewer-stamped connection, a
    // workflow-labelled claim, and the SAME 404 for a hidden, unlabelled or
    // missing id.
    {
        let mut read = state.read_as(&viewer).await.map_err(|e| {
            tracing::error!(
                target: "tenancy.scoped_read",
                error = %e,
                handler = "record_behavioral_execution",
                "could not acquire a viewer-stamped connection"
            );
            ApiError::InternalError {
                message: "Failed to acquire a scoped connection".to_string(),
            }
        })?;
        let found = epigraph_db::ClaimRepository::get_by_id_with_labels(
            &mut *read,
            &viewer,
            epigraph_core::ClaimId::from_uuid(workflow_id),
        )
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("Failed to check workflow: {e}"),
        })?;
        match found {
            Some((_, labels)) if labels.iter().any(|l| l == "workflow") => {}
            _ => {
                return Err(ApiError::NotFound {
                    entity: "workflow".into(),
                    id: workflow_id.to_string(),
                })
            }
        }
    }

    // Attempt to generate a goal embedding if an embedder that owns the stored
    // vector columns is available (backlog 21b7319a).
    let mut embedding_pgvec: Option<String> = None;
    let mut embedded = false;
    if let Some(embedder) = state.storing_embedding_service() {
        if let Ok(vec) = embedder.generate(&body.goal_text).await {
            embedding_pgvec = Some(epigraph_db::pgvector_literal(&vec));
            embedded = true;
        }
    }

    // Build the row — id and created_at are DB-assigned but we supply them
    // so the struct round-trips cleanly through RETURNING.
    let row = epigraph_db::BehavioralExecutionRow {
        id: Uuid::new_v4(),
        workflow_id,
        goal_text: body.goal_text.clone(),
        success: body.success,
        step_beliefs: body.step_beliefs,
        tool_pattern: body.tool_pattern,
        quality: body.quality,
        deviation_count: body.deviation_count,
        total_steps: body.total_steps,
        created_at: chrono::Utc::now(),
        step_claim_id: None,
        run_label: None,
    };

    // On the CALLER's stamped transaction (migration 240): the row takes its
    // workflow's tenancy, and its INSERT policy admits it only for a session
    // that reads that workflow. On the raw pool (an unstamped session, which
    // reads public rows only) a member's run of its own group-private
    // workflow was refused, a 500.
    let mut tx = state
        .write_as(&viewer, "record_behavioral_execution")
        .await?;
    let created = epigraph_db::BehavioralExecutionRepository::create(
        &mut *tx,
        row,
        embedding_pgvec.as_deref(),
    )
    .await
    .map_err(|e| ApiError::InternalError {
        message: format!("Failed to record behavioral execution: {e}"),
    })?;
    tx.commit().await.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit the behavioral execution: {e}"),
    })?;

    Ok(Json(serde_json::json!({
        "execution_id": created.id,
        "workflow_id": workflow_id,
        "success": created.success,
        "embedded": embedded,
    })))
}

/// The body of `POST /api/v1/workflows/ingest`: a `WorkflowExtraction`, with
/// two optional keys beside its own.
///
/// * `tenancy`: `{"visibility": "group", "owner_group_id": G}` declares
///   `('group', G)` for the `workflows` row and every claim the ingest
///   creates; `{"visibility": "public", "owner_group_id": G}` declares
///   `('public', G)`, the only way to publish a new workflow. The caller must
///   write G either way. Absent: a new workflow is private to the caller's
///   owner group (the team its undeclared claims default to, else its home
///   group, with a `visibility_note` in the answer), and a new generation
///   keeps its lineage's visibility.
/// * `embed`: `false` embeds nothing (default `true`). It is stored on the
///   workflow row (`embed_opt_out`, migration 382): a new generation inherits
///   it, and `add_step` / `evolve_step` on the workflow embed nothing either.
///   When it cannot be recorded on the row the ingest is refused (403) with
///   nothing written. `false` also skips the goal match below, which needs
///   the goal's embedding.
/// * `force_new`: mint a new lineage even when an existing hierarchical
///   workflow has a near-identical goal (default `false`). Without it, an
///   ingest that would start a new lineage (no `parent_canonical_name`, and a
///   `canonical_name` that names no workflow yet) whose goal embedding is at
///   least 0.90 cosine-similar to a live workflow's goal, with the same
///   dates, numbers, versions and ids, under a DIFFERENT canonical_name, in
///   exactly the tenancy this ingest would use, stores nothing and answers
///   with the head of that workflow's lineage, `matched_existing: true`, its
///   `similarity` and a `hint` (backlog 1e56802f; the rule `POST /api/v1/workflows` and MCP `store_workflow` /
///   `ingest_workflow` apply).
#[cfg(feature = "db")]
#[derive(Debug, Deserialize)]
pub struct IngestWorkflowRequest {
    #[serde(flatten)]
    pub extraction: epigraph_ingest::workflow::WorkflowExtraction,
    #[serde(default)]
    pub tenancy: Option<epigraph_ingest::workflow::WorkflowTenancy>,
    #[serde(default)]
    pub embed: Option<bool>,
    #[serde(default)]
    pub force_new: Option<bool>,
}

/// The existing lineage a `POST /api/v1/workflows/ingest` that would start a
/// NEW lineage should land on instead (backlog 1e56802f), and the goal vector
/// computed to decide it (reused as the new row's goal embedding when nothing
/// matched). The REST twin of MCP `workflow_ingest::ingest_goal_match`; the
/// rule is [`epigraph_ingest_executor::matching_workflow_conn`], as
/// [`store_workflow`] applies it.
///
/// Nothing is matched, and NO goal text reaches the embedder, when
/// `force_new` is set, `embed` is false, the extraction names a
/// `parent_canonical_name`, or `canonical_name` already names a workflow,
/// readable or not ([`epigraph_ingest_executor::lineage_name_taken_conn`]): a
/// re-ingest or a new generation is the ingest's own business, and a row that
/// has opted out of embedding (migration 382) must get no embedder call from
/// a re-ingest that passed no `embed: false`. The goal is embedded with the
/// STORING embedding service only, for the reason [`store_workflow`] gives. A
/// failed read or embedding matches nothing, and the ingest goes on as it
/// would without matching. Called after the request's own refusals (a
/// `supersedes` relationship, an author `agent_id`, a declared group the
/// caller does not write), and it runs the walk's payload pre-flight (blank
/// claim content, a content-less plan,
/// [`epigraph_ingest_executor::refuse_malformed_workflow_plan`]) before it
/// embeds, so a payload the ingest refuses is never answered with a match.
#[cfg(feature = "db")]
async fn ingest_goal_match(
    state: &AppState,
    viewer: &epigraph_db::Viewer,
    extraction: &epigraph_ingest::workflow::WorkflowExtraction,
    plan: &epigraph_ingest::common::plan::IngestPlan,
    declared: Option<epigraph_core::TenancyDecl>,
    embed: bool,
    force_new: bool,
) -> Result<
    (
        Option<epigraph_ingest_executor::WorkflowGoalMatch>,
        Option<Vec<f32>>,
    ),
    ApiError,
> {
    if force_new || !embed || extraction.source.parent_canonical_name.is_some() {
        return Ok((None, None));
    }
    let (Some(caller), Some(embedder)) = (viewer.principal(), state.storing_embedding_service())
    else {
        return Ok((None, None));
    };
    let canonical_name = &extraction.source.canonical_name;
    let mut tx = begin_caller_workflow_tx(state, viewer, "workflows/ingest").await?;
    let taken = epigraph_ingest_executor::lineage_name_taken_conn(&mut tx, canonical_name).await;
    // Read-only: roll back whatever the read left, before branching on it.
    if let Err(e) = tx.rollback().await {
        tracing::warn!(error = %e, "workflow ingest: could not end the name read");
    }
    match taken {
        Ok(false) => {}
        Ok(true) => return Ok((None, None)),
        Err(e) => {
            tracing::warn!(error = %e, "workflow ingest: name read failed; not matching");
            return Ok((None, None));
        }
    }
    // The walk's own payload pre-flight, before the goal is embedded, with
    // the walk's error. For a new name with no parent none of the walk's
    // earlier refusals (a hidden name or parent, an inherited group) applies,
    // so the request is refused exactly as the walk would refuse it.
    epigraph_ingest_executor::refuse_malformed_workflow_plan(plan, extraction)
        .map_err(workflow_ingest_error)?;
    let qvec = match embedder.generate(&extraction.source.goal).await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = ?e, "workflow ingest goal embedding failed; not matching");
            return Ok((None, None));
        }
    };
    let mut tx = begin_caller_workflow_tx(state, viewer, "workflows/ingest").await?;
    let found = epigraph_ingest_executor::matching_workflow_conn(
        &mut tx,
        viewer,
        caller,
        declared,
        epigraph_ingest_executor::WorkflowGoalQuery {
            canonical_name,
            goal: &extraction.source.goal,
            qvec: &qvec,
        },
    )
    .await;
    // Read-only: roll back whatever the read left.
    if let Err(e) = tx.rollback().await {
        tracing::warn!(error = %e, "workflow ingest: could not end the match read");
    }
    match found {
        Ok(hit) => Ok((hit, Some(qvec))),
        Err(e) => {
            tracing::warn!(error = %e, "workflow ingest: goal match failed; not matching");
            Ok((None, Some(qvec)))
        }
    }
}

/// POST /api/v1/workflows/ingest - Ingest a hierarchical `WorkflowExtraction`.
///
/// Parses a `WorkflowExtraction` JSON body, persists the claim hierarchy
/// (thesis → phases → steps → operation atoms), writes `workflow —executes→ claim`
/// edges, resolves author-placeholder edges, and returns a summary. Idempotent:
/// if the workflow row already has `executes` edges, returns `already_ingested: true`
/// without touching the DB further. `executes_edges` then counts only the
/// existing plan's edges the caller can read.
///
/// # A declared tenancy
///
/// With `tenancy` (see [`IngestWorkflowRequest`]) every claim the ingest
/// creates takes the declared `(visibility, G)`; declaring public on a new
/// generation of a group-private lineage is refused (403), since it would
/// publish the lineage. The REQUEST's principal itself must hold a live
/// writer or admin membership of G (checked on its own viewer before any
/// transaction, so a refusal writes nothing; its operator's membership does
/// not count), and the executor re-checks it LIVE on the caller-stamped
/// transaction. Both refusals are 403. The response
/// then carries `reused_items`: every planned claim the call did not create
/// whose tenancy is not the declared one, with its tenancy (`null` when the
/// caller cannot read it, which only a re-ingest can report). Nothing
/// re-tenants a reused claim, and a plan that reuses a claim private to a group
/// the caller does not write is refused (403) before any edge is written.
///
/// The `workflows` row takes the same tenancy as its plan (migration 183).
/// A re-ingest of an existing `(canonical_name, generation)` writes nothing,
/// not even the goal embedding.
///
/// # Written as the caller
///
/// Every claim, edge and the `workflows` row are authored by the request's
/// principal and stamped from its viewer. Without `tenancy` the tenancy is
/// `epigraph_ingest_executor::owner`'s order: a new generation of a public
/// lineage stays public (in the lineage's group when the caller writes it,
/// else in the caller's own); a new workflow lands where the caller's
/// undeclared claims do (its default team, else private with a note).
#[cfg(feature = "db")]
#[utoipa::path(
    post,
    path = "/api/v1/workflows/ingest",
    request_body = serde_json::Value,
    responses(
        (status = 200, body = serde_json::Value),
        (status = 400, description = "EmptyGeneration: a step-less generation > 0 or a claim-less plan; GenerationZeroNamesParent: generation 0 with a parent_canonical_name (generation 0 links no parent); InvalidContent: blank thesis, phase, step or operation content; ConfidenceOutOfRange: a step confidence outside 0.0-1.0; RepeatedItem: two items with the same text where an edge would join them (a step or phase repeated in a row, a step with its phase's text); or a source.authors[].agent_id: the shared AuthorEntry schema lists it for document ingest, but workflow authors are resolved by name only and an agent_id is refused"),
        (status = 401, description = "no authenticated caller"),
        (status = 403, description = "the token lacks claims:write, or a declared or inherited group the caller does not write, or no principal to write as"),
        (status = 500),
    ),
    security(("ed25519_signature" = [])),
    tag = "workflows"
)]
pub async fn ingest_workflow(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Json(request): Json<IngestWorkflowRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // `claims:write` first, before any read or write, as the sibling step
    // routes and the MCP twin (`scope_map.rs`) require (backlog 05eb8b4a). A
    // request with no `AuthContext` is 401, never a skipped check.
    let Some(axum::Extension(auth)) = auth_ctx.as_ref() else {
        return Err(ApiError::Unauthorized {
            reason: "ingest_workflow requires authentication".into(),
        });
    };
    crate::middleware::scopes::check_scopes(auth, &["claims:write"])?;
    let IngestWorkflowRequest {
        mut extraction,
        tenancy,
        embed,
        force_new,
    } = request;
    // Supersede SPEC K12a: a `supersedes` relationship is the act's alone.
    epigraph_ingest::common::schema::refuse_lineage_relationships(&extraction.relationships)
        .map_err(|reason| ApiError::ValidationError {
            field: "relationships".to_string(),
            reason,
        })?;
    // Ownership spec P4: a `CORROBORATED` relationship is the re-assertion
    // acts' alone.
    epigraph_ingest::common::schema::refuse_corroborated_relationships(&extraction.relationships)
        .map_err(|reason| ApiError::ValidationError {
        field: "relationships".to_string(),
        reason,
    })?;
    // A relation the registry enforces between other types cannot join two
    // claims (backlog 0bd0d926).
    epigraph_ingest::common::schema::refuse_wrong_typed_relationships(&extraction.relationships)
        .map_err(|reason| ApiError::ValidationError {
            field: "relationships".to_string(),
            reason,
        })?;
    // A relationship path that names no phase, step or operation would be
    // skipped by the plan builder without a word (backlog cb063a98).
    epigraph_ingest::common::paths::refuse_unresolved_relationship_paths(
        &epigraph_ingest::workflow::builder::unresolved_relationship_paths(&extraction),
    )
    .map_err(|reason| ApiError::ValidationError {
        field: "relationships".to_string(),
        reason,
    })?;
    // Workflow authors are name-derived only: an `agent_id` (a document-ingest
    // field on the shared `AuthorEntry`, backlog 94cc12db) is refused rather
    // than silently ignored.
    epigraph_ingest::common::schema::refuse_author_agent_ids(&extraction.source.authors).map_err(
        |reason| ApiError::ValidationError {
            field: "source.authors".to_string(),
            reason,
        },
    )?;
    let declared = tenancy.map(|t| t.decl());
    // The caller's OWN membership of a declared group, before anything is
    // begun (`require_caller_writes_group`). A viewer with no principal names
    // no caller and is refused.
    if let Some(group) = declared.and_then(|d| d.owner_group_bind()) {
        let caller = viewer.principal().ok_or_else(|| ApiError::Forbidden {
            reason: "workflow ingest: a declared tenancy needs an authenticated agent principal"
                .to_string(),
        })?;
        epigraph_ingest_executor::require_caller_writes_group(&viewer, caller, group)
            .map_err(workflow_ingest_error)?;
    }
    // H3 (batch H-b): the submitter key is this route's to write, never the
    // caller's; see `workflow_ingest_submitter`.
    if let Some(obj) = extraction.source.metadata.as_object_mut() {
        obj.remove(epigraph_db::WorkflowRepository::SUBMITTER_KEY);
    }
    let plan = epigraph_ingest::workflow::builder::build_ingest_plan(&extraction);
    // A reworded goal for a workflow already in the tenancy this ingest would
    // use lands on that workflow instead of minting a lineage (backlog
    // 1e56802f), unless `force_new`. After the refusals above, and the match
    // runs the walk's payload pre-flight itself: a payload the ingest refuses
    // is refused, never answered with a match.
    let (hit, goal_vec) = ingest_goal_match(
        &state,
        &viewer,
        &extraction,
        &plan,
        declared,
        embed.unwrap_or(true),
        force_new.unwrap_or(false),
    )
    .await?;
    if let Some(hit) = hit {
        // Nothing was stored, so nothing follows: no embedding, no event.
        return Ok(Json(serde_json::json!({
            "workflow_id": hit.id,
            "canonical_name": hit.canonical_name,
            "goal": hit.goal,
            "generation": hit.generation,
            "claims_ingested": 0,
            "claims_skipped_dedup": 0,
            "executes_edges": 0,
            "relationships_created": 0,
            "already_ingested": false,
            "matched_existing": true,
            "similarity": hit.similarity,
            "hint": hit.hint("POST /api/v1/workflows/ingest"),
        })));
    }
    let mut tx = begin_caller_workflow_tx(&state, &viewer, "workflows/ingest").await?;
    let auth = Some(auth);
    let mut decision = workflow_ingest_submitter(&mut tx, auth, &viewer, &extraction).await?;
    let (mut tx, result) = execute_admitted_ingest(
        tx,
        state.edge_signing_key(),
        auth,
        &viewer,
        &plan,
        &extraction,
        declared,
        &mut decision,
    )
    .await?;
    let created: Vec<Uuid> = result.inserted.iter().map(|(id, _)| *id).collect();
    record_api_authorship(
        &mut tx,
        state.edge_signing_key(),
        viewer.principal(),
        &created,
        "workflow_ingest",
    )
    .await?;
    record_workflow_submitter(
        &mut tx,
        auth,
        &viewer,
        &extraction,
        result.workflow_id,
        &decision,
    )
    .await?;
    refuse_unreadable_reingest(&mut tx, &viewer, &extraction, &result).await?;
    // `embed: false` is recorded on the row with the plan (migration 382), so
    // `add_step` and `evolve_step` honour it; the answer is the row's flag,
    // which a new generation inherits from its parent.
    let embed_opt_out = record_api_embed_opt_out(&mut tx, &result, embed == Some(false)).await?;
    tx.commit().await.map_err(|e| ApiError::InternalError {
        message: format!("workflow ingest: could not commit: {e}"),
    })?;

    // A short-circuited re-ingest wrote nothing, and nothing follows it: no
    // DS wiring, no embedding, above all no goal embedding on a row the caller
    // may have no authority over.
    if !result.already_ingested {
        auto_wire_inserted_edges(&state, &viewer, &result).await;
    }

    // Embed inline, best-effort. Satisfies the is_current=true → has-embedding
    // invariant (CLAUDE.md "Embedding policy"). Failures warn and continue.
    // `embed: false` (OD-6), or a row that has opted out (inherited from its
    // parent generation, or stored earlier), sends no text to the embedder.
    let embedder = if embed.unwrap_or(true) && !embed_opt_out && !result.already_ingested {
        state.storing_embedding_service()
    } else {
        None
    };
    if let Some(embedder) = embedder {
        let wf_id = result.workflow_id;
        embed_inserted_workflow_claims(
            &state,
            &viewer,
            embedder.as_ref(),
            "workflows/ingest",
            &result.claims_to_embed(),
        )
        .await;
        // Also embed into workflows.goal_embedding for find_workflow_hierarchical,
        // only on a row this call's insert CREATED: an existing row (one the
        // walk was admitted under) keeps the goal embedding of its own goal.
        // The vector the match computed is this service's, so it is reused.
        if result.row_created {
            let qvec = match goal_vec {
                Some(v) => Ok(v),
                None => embedder.generate(&extraction.source.goal).await,
            };
            match qvec {
                Ok(qvec) => {
                    store_workflow_goal_embedding(
                        &state,
                        &viewer,
                        "workflows/ingest",
                        wf_id,
                        &qvec,
                    )
                    .await;
                }
                Err(e) => {
                    tracing::warn!(workflow_id=%wf_id, error=?e, "goal embedding generation failed for workflow goal");
                }
            }
        }
    }

    let mut body = serde_json::json!({
        "workflow_id": result.workflow_id,
        "canonical_name": result.canonical_name,
        "generation": result.generation,
        "claims_ingested": result.claims_ingested,
        "claims_skipped_dedup": result.claims_skipped_dedup,
        "executes_edges": result.executes_edges_created,
        "relationships_created": result.relationship_edges_created,
        "already_ingested": result.already_ingested,
        "matched_existing": false,
    });
    report_workflow_tenancy(&mut body, &result);
    if declared.is_some() {
        body["reused_items"] = result
            .reused_items
            .iter()
            .map(|r| {
                serde_json::json!({
                    "claim_id": r.claim_id,
                    "visibility": r.visibility,
                    "owner_group_id": r.owner_group_id,
                })
            })
            .collect();
    }
    Ok(Json(body))
}

// ── Internal helpers ──

/// Begin the ONE transaction a WORKFLOW write runs in (`POST /workflows`,
/// `/workflows/ingest`, `/workflows/steps`, `/workflows/steps/delete`, and the
/// post-commit DS wiring and embeds of an ingest), stamped from the CALLER's
/// own viewer: the request's.
///
/// The HTTP twin of `epigraph-mcp`'s `claim_helper::begin_caller_workflow_tx`.
/// These writes used to be authored by, and stamped from, ONE shared
/// workflow-ingest system agent, with the caller bound to that agent's human
/// (`epigraph_ingest_executor::require_caller_write_authority`): once the
/// system agent was live-linked to one human operator, every other human was
/// refused `OPL02` here, however fully it was onboarded into a team. Now the
/// executor authors every row as the caller and owns it in a group the caller
/// writes (`epigraph_ingest_executor::owner`), so the stamp is the caller's,
/// row security and migration 122's claims trigger see the real writer, and no
/// caller writes into a group it does not write through any of these routes.
///
/// The authority over an EXISTING workflow (a live writer of its owner group
/// for an edit, or the audited admin arm; a live admin of it for a retirement,
/// which has no other arm; [`workflow_authority`]) is checked by every route on this
/// transaction, before the write.
///
/// # Errors
/// 403 for a viewer with no principal (no agent to write as) or with no live
/// writable group (every row would be refused); `ApiError::InternalError` if
/// the process was not built through `AppState::with_scoped_pool` or the stamp
/// fails; the elevated-read-only refusal for an elevated viewer. Never a
/// fallback to `state.db_pool`.
#[cfg(feature = "db")]
pub(crate) async fn begin_caller_workflow_tx<'s>(
    state: &'s AppState,
    viewer: &epigraph_db::Viewer,
    route: &'static str,
) -> Result<epigraph_db::ScopedTx<'s>, ApiError> {
    if viewer.principal().is_none() {
        return Err(ApiError::Forbidden {
            reason: format!(
                "{route}: a workflow write is made as the caller, and this request names no \
                 agent principal to write as. Nothing was written."
            ),
        });
    }
    if viewer.writable_groups().is_empty() {
        return Err(ApiError::Forbidden {
            reason: format!(
                "{route}: the caller holds no live writable group membership, so no row of \
                 this workflow write could be owned by a group it writes. Nothing was written."
            ),
        });
    }
    state.write_as(viewer, route).await
}

/// The workflow-ingest system agent, for `routes/policies.rs::create_challenge`.
///
/// Delegates to [`epigraph_ingest_executor::get_or_create_system_agent`], the
/// ONE resolver (migration 148: the registered agent, a refusal on an armed
/// database with no registration, the public-constant key only on an unarmed
/// unregistered one). A second copy of the key lookup here would keep policy
/// challenges on the pre-148 rule while workflow ingest moved, and after a key
/// rotation it would try to re-create the public-constant identity
/// (`system_agent_single_resolver.rs` pins that this body holds no such copy).
#[cfg(feature = "db")]
pub(crate) async fn get_or_create_system_agent(pool: &sqlx::PgPool) -> Result<Uuid, ApiError> {
    let mut conn = pool.acquire().await.map_err(|e| ApiError::InternalError {
        message: e.to_string(),
    })?;
    epigraph_ingest_executor::get_or_create_system_agent(&mut conn)
        .await
        .map_err(|e| match e {
            epigraph_ingest_executor::IngestExecutorError::SystemAgentUnregistered { role } => {
                system_agent_unregistered(role)
            }
            other => ApiError::InternalError {
                message: other.to_string(),
            },
        })
}

/// The armed-and-unregistered refusal (migration 148), as a 500 the CALLER
/// can read: its text is the operator's remedy, not a driver error, so it is
/// [`ApiError::InternalErrorStatic`] and survives the 500 body redaction that
/// every other `InternalError` gets. One literal per
/// [`epigraph_db::SystemAgentRole`]; `role` is that enum's `as_str()`.
#[cfg(feature = "db")]
pub(crate) fn system_agent_unregistered(role: &'static str) -> ApiError {
    ApiError::InternalErrorStatic {
        message: if role == epigraph_db::SystemAgentRole::WorkflowIngest.as_str() {
            "the workflow-ingest system agent is not registered in system_agents and this \
             database is armed (migration 122): workflow ingest is refused until a maintenance \
             session registers it (epigraph-operator register-system-agent --role \
             workflow-ingest --agent <id> --reason <text> --apply). Nothing was written"
        } else {
            "a system agent is not registered in system_agents and this database is armed \
             (migration 122): the request is refused until a maintenance session registers it \
             (epigraph-operator register-system-agent). Nothing was written"
        },
    }
}

/// Embed the claims a workflow ingest just committed. This runs post-commit and
/// best-effort, on a transaction stamped from the CALLER's viewer: the same
/// authority [`begin_caller_workflow_tx`] wrote the claims with (they are the
/// caller's, in a group it writes).
///
/// # Why not `state.db_pool`
///
/// An `UPDATE claims SET embedding` on the unstamped pool carries no viewer,
/// so row security on `claims` refuses it. Before this helper existed, both
/// `store_workflow` and `ingest_workflow` did exactly that and only
/// WARN-logged the refusal. The route answered 200 and every claim it had
/// written was left without a vector (backlog 5ce88457), invisible to dense
/// recall against CLAUDE.md's "Embedding policy".
///
/// No caller re-binding is needed. Migration 122's claims trigger fires on
/// `UPDATE OF agent_id, supersedes, is_current`, not on `embedding`.
///
/// # Shape
///
/// * Every vector is generated FIRST, with no connection held, so a provider
///   round trip never holds a transaction open. This is the rule
///   `epigraph-mcp`'s `claim_helper::embed_claim_author_stamped` states.
/// * Then ONE stamped transaction stores them all through
///   [`epigraph_db::ClaimRepository::store_embedding_if_unsealed`]. That call
///   takes the row lock, re-checks seal and `is_current`, and runs in its own
///   savepoint, so one refused row does not abort the rest.
/// * Every failure is logged and swallowed. The claims are already committed,
///   and the embedding policy forbids a failed embed from unwinding them. A
///   missing `ScopedPool` or system authority is logged at ERROR on
///   `tenancy.scoped_write`. There is never a fallback to `state.db_pool`.
///
/// Returns how many vectors it stored and committed (`add_step` and
/// `evolve_step` report `embedded` from it).
#[cfg(feature = "db")]
async fn embed_inserted_workflow_claims(
    state: &AppState,
    viewer: &epigraph_db::Viewer,
    embedder: &dyn epigraph_embeddings::EmbeddingService,
    route: &'static str,
    inserted: &[(Uuid, String)],
) -> usize {
    if inserted.is_empty() {
        return 0;
    }
    // Backstop behind the callers' `storing_embedding_service()`: the
    // embedder arrives as an argument, so the provider rule (backlog
    // 211bd623) is re-checked here rather than trusted to every caller.
    if !state.may_store_embeddings() {
        tracing::debug!(
            route = route,
            "this process's embedding provider does not own claims.embedding; \
             workflow claims not embedded"
        );
        return 0;
    }

    let mut vectors: Vec<(Uuid, String)> = Vec::with_capacity(inserted.len());
    for (claim_id, content) in inserted {
        match embedder.generate(content).await {
            Ok(embedding) => vectors.push((*claim_id, epigraph_db::pgvector_literal(&embedding))),
            Err(e) => {
                tracing::warn!(claim_id = %claim_id, route = route, error = %e, "Failed to generate embedding for ingested workflow claim");
            }
        }
    }
    if vectors.is_empty() {
        return 0;
    }

    let mut tx = match begin_caller_workflow_tx(state, viewer, route).await {
        Ok(tx) => tx,
        Err(e) => {
            tracing::error!(
                target: "tenancy.scoped_write",
                route = route,
                claims = vectors.len(),
                error = %e,
                "workflow claim embeddings not stored: could not begin a caller-stamped \
                 transaction. The claims are stored but carry no vector."
            );
            return 0;
        }
    };

    let mut stored = 0usize;
    for (claim_id, pgvec) in &vectors {
        match epigraph_db::ClaimRepository::store_embedding_if_unsealed(
            &mut tx, viewer, *claim_id, pgvec,
        )
        .await
        {
            Ok(true) => stored += 1,
            Ok(false) => {
                tracing::warn!(claim_id = %claim_id, route = route, "workflow claim embedding matched no row (claim missing, sealed, superseded, or not writable by the caller)");
            }
            Err(e) => {
                tracing::warn!(claim_id = %claim_id, route = route, error = %e, "Failed to store embedding for ingested workflow claim");
            }
        }
    }
    if let Err(e) = tx.commit().await {
        tracing::warn!(route = route, claims = stored, error = %e, "workflow claim embeddings could not commit; the claims are stored but carry no vector");
        return 0;
    }
    stored
}

/// Store a workflow's goal embedding on a transaction stamped from the
/// CALLER, as [`embed_inserted_workflow_claims`] stores the claims'. Since
/// migration 183 a `workflows` row carries its plan's tenancy, so an unstamped
/// session cannot see (and so cannot update) a row declared into a group; the
/// caller wrote the row, in a group it writes. Best-effort: a failure is
/// logged and the row stays findable by text.
#[cfg(feature = "db")]
async fn store_workflow_goal_embedding(
    state: &AppState,
    viewer: &epigraph_db::Viewer,
    route: &'static str,
    workflow_id: Uuid,
    embedding: &[f32],
) {
    let mut tx = match begin_caller_workflow_tx(state, viewer, route).await {
        Ok(tx) => tx,
        Err(e) => {
            tracing::error!(
                target: "tenancy.scoped_write",
                route = route,
                workflow_id = %workflow_id,
                error = %e,
                "workflow goal embedding not stored: could not begin a caller-stamped transaction"
            );
            return;
        }
    };
    match epigraph_db::WorkflowRepository::set_goal_embedding(&mut *tx, workflow_id, embedding)
        .await
    {
        Ok(1) => {}
        Ok(n) => {
            tracing::warn!(route = route, workflow_id = %workflow_id, rows = n, "workflow goal embedding matched no readable row");
        }
        Err(e) => {
            tracing::warn!(route = route, workflow_id = %workflow_id, error = ?e, "set_goal_embedding failed");
            return;
        }
    }
    if let Err(e) = tx.commit().await {
        tracing::warn!(route = route, workflow_id = %workflow_id, error = %e, "workflow goal embedding could not commit");
    }
}

/// Fire `auto_wire_edge_if_epistemic` for each plan edge the executor newly
/// inserted. Best-effort (the helper logs and swallows individual failures).
/// Source-claim agent attribution is handled by the engine helper via
/// `author_id` from the executor result (the caller).
/// Stamped from the caller's viewer, like the plan walk it follows: the
/// `claim_frames` / `mass_functions` / cached-belief rows it writes are
/// claim-derived, so migrations 074/070 fill their tenancy from the ingest's
/// own claims and the `WITH CHECK` asks about the caller's group.
/// On the unstamped pool these were refused on BOTH schema configurations —
/// `claim_frames` carries no orphan `*_privacy` policy.
///
/// Its own transaction rather than the ingest's, because this half is
/// best-effort: a DS failure must not roll back a workflow that landed. Inside
/// it, `auto_wire_edge_if_epistemic` SAVEPOINT-wraps each edge, so one failure
/// does not abort the rest.
async fn auto_wire_inserted_edges(
    state: &AppState,
    viewer: &epigraph_db::visibility::Viewer,
    result: &epigraph_ingest_executor::WorkflowIngestExecutionResult,
) {
    let Some(agent_id) = result.author_id else {
        return;
    };
    let mut tx = match begin_caller_workflow_tx(state, viewer, "workflows/ingest:ds").await {
        Ok(tx) => tx,
        Err(e) => {
            tracing::warn!(
                workflow_id = %result.workflow_id,
                "workflow ds wiring skipped: {e}. The ingest is stored and intact"
            );
            return;
        }
    };
    for e in &result.inserted_edges {
        epigraph_engine::edge_factor::auto_wire_edge_if_epistemic(
            &mut tx,
            viewer,
            true, // executor only emits InsertedPlanEdge when was_created=true
            e.edge_id,
            e.source_id,
            &e.source_type,
            e.target_id,
            &e.target_type,
            &e.relationship,
            agent_id,
        )
        .await;
    }
    if let Err(e) = tx.commit().await {
        tracing::warn!(
            workflow_id = %result.workflow_id,
            "workflow ds wiring could not commit: {e}. The ingest is stored; its claims carry \
             no edge-factor BBA until a recompute reaches them"
        );
    }
}

// ── add_step / delete_step ──────────────────────────────────────────────────

#[cfg(feature = "db")]
#[derive(Debug, Deserialize)]
pub struct AddStepRequest {
    pub canonical_name: String,
    pub step_text: String,
    #[serde(default)]
    pub position: Option<u32>,
}

#[cfg(feature = "db")]
#[derive(Debug, Deserialize)]
pub struct DeleteStepRequest {
    pub canonical_name: String,
    pub step_lineage_id: Uuid,
}

/// Map a workflow-ingest executor error. Migration 105's personal-group
/// refusals (`DbError::is_personal_group_refusal`), carried as
/// `IngestExecutorError::Repository`, go through `From<DbError>`: 403 with the
/// detail logged and kept out of the body. A content-less generation
/// (`EmptyGeneration`, U032), blank claim content (`InvalidContent`), a step
/// confidence outside 0.0-1.0 (`ConfidenceOutOfRange`) and a generation-0
/// payload naming a parent (`GenerationZeroNamesParent`) are the caller's
/// payload errors: 400, and so is a cross-reference the plan definers do not
/// write (`WFO08`, whose text names the accepted relationships). An
/// `alternative_of` or `shifted_to` that a pair index refuses is a 409.
/// Everything else stays a 500.
///
/// These routes write as the caller: the personal-group refusals are the
/// caller's own default declaration's (its personal group, or its
/// operator's).
#[cfg(feature = "db")]
fn workflow_ingest_error(e: epigraph_ingest_executor::IngestExecutorError) -> ApiError {
    match e {
        epigraph_ingest_executor::IngestExecutorError::Repository(db)
            if db.is_write_authority_refusal()
                || db.is_agent_scope_refusal()
                || db.is_source_claim_link_refusal()
                || db.is_lock_conflict_refusal()
                || db.is_plan_shape_refusal()
                || db.is_pair_link_refusal() =>
        {
            ApiError::from(db)
        }
        // U032: a content-less generation is the caller's payload error: 400,
        // not a 500 that invites the retry loop that minted the stubs.
        e @ epigraph_ingest_executor::IngestExecutorError::EmptyGeneration { .. } => {
            ApiError::BadRequest {
                message: format!("workflow ingest: {e}"),
            }
        }
        // Blank claim content in the payload (thesis, phase, step or
        // operation), refused by the executor's pre-flight: 400 naming the
        // field.
        e @ epigraph_ingest_executor::IngestExecutorError::InvalidContent { .. } => {
            ApiError::BadRequest {
                message: format!("workflow ingest: {e}"),
            }
        }
        // A step confidence outside [0.0, 1.0], refused by the pre-flight:
        // 400 naming the field (backlog f489f694).
        e @ epigraph_ingest_executor::IngestExecutorError::ConfidenceOutOfRange(_) => {
            ApiError::BadRequest {
                message: format!("workflow ingest: {e}"),
            }
        }
        // Two items with the same text where an edge would join them.
        e @ epigraph_ingest_executor::IngestExecutorError::RepeatedItem { .. } => {
            ApiError::BadRequest {
                message: format!("workflow ingest: {e}"),
            }
        }
        // A generation-0 payload that names a parent it could never link
        // (backlog 26a436c6): the caller's payload error, 400.
        e @ epigraph_ingest_executor::IngestExecutorError::GenerationZeroNamesParent { .. } => {
            ApiError::BadRequest {
                message: format!("workflow ingest: {e}"),
            }
        }
        // A declared or inherited group the caller does not write, or no
        // principal to write as.
        e if e.is_declared_tenancy_refusal() => ApiError::Forbidden {
            reason: format!("workflow ingest: {e}"),
        },
        // The plan's (canonical_name, generation) is held by a `workflows` row
        // the ingest cannot read (migration 183), or the lineage it writes has
        // generations the caller cannot read (migration 202): the payload
        // conflicts with rows outside the caller's view. 409, not a 500 that
        // reads as transient and invites a retry.
        //
        // A walk stopped at an existing row it was not admitted over
        // (`ExistingWorkflowNeedsAuthority`): `execute_admitted_ingest`
        // checks the authority and retries, so it reaches here only
        // unhandled. Its text names the workflow by name and generation only.
        e @ (epigraph_ingest_executor::IngestExecutorError::WorkflowOutsideView { .. }
        | epigraph_ingest_executor::IngestExecutorError::LineageOutsideView { .. }
        | epigraph_ingest_executor::IngestExecutorError::ExistingWorkflowNeedsAuthority {
            ..
        }) => ApiError::Conflict {
            reason: format!("workflow ingest: {e}"),
        },
        epigraph_ingest_executor::IngestExecutorError::SystemAgentUnregistered { role } => {
            system_agent_unregistered(role)
        }
        other => ApiError::InternalError {
            message: format!("workflow ingest: {other}"),
        },
    }
}

/// The answer for a step write the database did not complete. One that
/// PostgreSQL ended because it and another transaction waited for each other
/// wrote nothing and can be sent again: 409 with
/// [`epigraph_db::DEADLOCK_RETRY`], as `routes/challenge.rs` answers it, naming
/// neither the plan nor the claims. So is one that waited too long for a lock.
/// Anything else is a 500 that opens with `context`.
#[cfg(feature = "db")]
fn step_write_err(context: &str, e: epigraph_db::DbError) -> ApiError {
    if e.is_deadlock() {
        return ApiError::Conflict {
            reason: epigraph_db::DEADLOCK_RETRY.to_string(),
        };
    }
    if e.is_lock_conflict_refusal() {
        return ApiError::from(e);
    }
    ApiError::InternalError {
        message: format!("{context}: {e}"),
    }
}

/// Map executor's StepOpError to ApiError. WorkflowNotFound + StepNotFound
/// are 404; Invalid is 400; migration 105's personal-group refusal is 403;
/// Db/Repo/Executor are otherwise [`step_write_err`]'s: a retryable 409 for a
/// deadlock, else 500.
#[cfg(feature = "db")]
fn map_step_err(e: epigraph_ingest_executor::StepOpError) -> ApiError {
    use epigraph_ingest_executor::StepOpError as E;
    match e {
        E::WorkflowNotFound(name) => ApiError::NotFound {
            entity: "workflow".into(),
            id: name,
        },
        E::StepNotFound { lineage, .. } => ApiError::NotFound {
            entity: "step".into(),
            id: lineage.to_string(),
        },
        E::PhaseMissing => ApiError::InternalError {
            message: "workflow has no level-1 phase claim".into(),
        },
        E::Invalid(msg) => ApiError::BadRequest { message: msg },
        e @ (E::ChainRewireRefused { .. }
        | E::StepNotWritable { .. }
        | E::GroupNotWritable { .. }
        | E::PlanMemberRefused { .. }) => ApiError::Forbidden {
            reason: e.to_string(),
        },
        E::Repo(db)
            if db.is_write_authority_refusal()
                || db.is_agent_scope_refusal()
                || db.is_source_claim_link_refusal()
                || db.is_plan_shape_refusal() =>
        {
            ApiError::from(db)
        }
        E::Executor(epigraph_ingest_executor::IngestExecutorError::Repository(db))
            if db.is_write_authority_refusal()
                || db.is_agent_scope_refusal()
                || db.is_source_claim_link_refusal()
                || db.is_plan_shape_refusal() =>
        {
            ApiError::from(db)
        }
        E::Executor(epigraph_ingest_executor::IngestExecutorError::SystemAgentUnregistered {
            role,
        }) => system_agent_unregistered(role),
        E::Db(e) => step_write_err("db", e.into()),
        E::Repo(e) => step_write_err("repo", e),
        E::Executor(epigraph_ingest_executor::IngestExecutorError::Database(e)) => {
            step_write_err("executor: database error", e.into())
        }
        E::Executor(epigraph_ingest_executor::IngestExecutorError::Repository(e)) => {
            step_write_err("executor: repository error", e)
        }
        E::Executor(e) => ApiError::InternalError {
            message: format!("executor: {e}"),
        },
    }
}

/// Which arm of [`workflow_authority`] admitted the caller (the MCP twin's
/// `WorkflowArm`, without its stdio arm: every route here is authenticated or
/// names its caller through the viewer).
#[cfg(feature = "db")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ApiWorkflowArm {
    /// The caller holds `1` over the workflow's owner group `0`, live (at
    /// least the level the route asked for).
    OwnerGroup(Uuid, epigraph_db::Control),
    /// The AUDITED admin arm.
    Admin,
}

/// What [`workflow_authority`] admitted (batch H-b, H3).
#[cfg(feature = "db")]
#[derive(Clone, Copy, Debug)]
struct ApiWorkflowGrant {
    /// The recorded submitter, if any: a recorded, inherited value that
    /// grants nothing.
    owner: Option<Uuid>,
    /// The arm that admitted the caller. The admin arm's write must record
    /// [`audit_api_admin_workflow_write`] on its own transaction; every other
    /// arm's write records [`record_api_caller_workflow_write`].
    arm: ApiWorkflowArm,
}

#[cfg(feature = "db")]
impl ApiWorkflowGrant {
    fn is_admin(&self) -> bool {
        matches!(self.arm, ApiWorkflowArm::Admin)
    }
}

/// The control `delete_step` needs: it retires plan memberships, a
/// retirement, so an ADMIN of the plan's owner group (operator ruling
/// 2026-12-20; the MCP twin's `DELETE_STEP_NEEDS`). Migration 435's
/// `epigraph_retire_plan_members` re-checks the same level in the database.
#[cfg(feature = "db")]
const DELETE_STEP_NEEDS: epigraph_db::Control = epigraph_db::Control::Admin;

/// The words a refusal uses for the control a route needs.
#[cfg(feature = "db")]
fn api_needs_text(need: epigraph_db::Control) -> &'static str {
    match need {
        epigraph_db::Control::Writer => "a live writer (or admin) of the workflow's owner group",
        epigraph_db::Control::Admin => "a live admin of the workflow's owner group",
    }
}

/// H3 (batch H-b; the MCP twin is `epigraph-mcp/src/tools/workflow_authority.rs`,
/// whose module doc records the rule). Refuse unless the caller holds `need`
/// over workflow `workflow_id`'s OWNER GROUP (ownership P1, "teams own";
/// backlog ee290133): a WRITER for an edit (`add_step`, `evolve_step`, a new
/// generation), which the AUDITED admin arm also admits (`claims:admin` in the
/// token AND a live grant on the token's client record, migration 111's
/// predicate, never the scope alone); an ADMIN for a retirement (`delete_step`
/// through [`DELETE_STEP_NEEDS`]), which has no admin arm: only a live admin of
/// the owner group retires a workflow (operator ruling 99bf36ee).
///
/// The owner-group arm: the caller reads the row and
/// `GroupMembershipRepository::owner_group_control_conn` at
/// `ControlVerb::Content`, on `conn` (the write's own caller-stamped
/// transaction), answers at least `need`: a live membership of the caller
/// (direct or through a role binding) AND a stamp that writes the group.
/// Content, never Label: migration 392's operator-team grant admits no
/// workflow write. The recorded submitter, its operator and their delegates
/// are no arm (they were, by identity, before ownership P1); an author binding
/// or an operator link is no membership.
///
/// Every REFUSAL to a caller whose `viewer` cannot READ the row is
/// `not_found()`, the call site's answer for a workflow that does not exist,
/// never text naming the row (backlog c831df4a, ruling R-100). The caller's
/// own VIEW decides what it is told; it does not decide the admin arm.
#[cfg(feature = "db")]
async fn workflow_authority(
    conn: &mut sqlx::PgConnection,
    auth: Option<&crate::middleware::bearer::AuthContext>,
    viewer: &epigraph_db::Viewer,
    caller: Option<Uuid>,
    workflow_id: Uuid,
    need: epigraph_db::Control,
    not_found: &(dyn Fn() -> ApiError + Send + Sync),
) -> Result<ApiWorkflowGrant, ApiError> {
    let view = epigraph_db::WorkflowRepository::tenancy_as_viewer(&mut *conn, viewer, workflow_id)
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("could not read the workflow as the caller: {e}"),
        })?;
    let readable = view.is_some();
    let refuse = |reason: String| {
        if readable {
            ApiError::Forbidden { reason }
        } else {
            not_found()
        }
    };
    let owner = epigraph_db::WorkflowRepository::submitter_of(&mut *conn, workflow_id)
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("could not read the workflow's submitter: {e}"),
        })?;
    if let Some((group, control)) = api_owner_group_arm(conn, caller, view.as_ref(), need).await? {
        return Ok(ApiWorkflowGrant {
            owner,
            arm: ApiWorkflowArm::OwnerGroup(group, control),
        });
    }
    let (holds, admin) = match need {
        epigraph_db::Control::Writer => {
            let subject = format!("workflow {workflow_id}");
            if api_admin_arm(conn, auth, caller, &subject, &refuse).await? {
                return Ok(ApiWorkflowGrant {
                    owner,
                    arm: ApiWorkflowArm::Admin,
                });
            }
            (
                " and holds no live claims:admin",
                ", or the audited claims:admin path",
            )
        }
        // A retirement: the token's scope is not consulted, and the refusal
        // offers no admin path (ruling 99bf36ee).
        epigraph_db::Control::Admin => ("", ""),
    };
    let group = view
        .as_ref()
        .map_or_else(String::new, |(_, g)| format!(" (owner group {g})"));
    Err(refuse(format!(
        "workflow {workflow_id}{group}: the caller is not {} on this session{holds}. This route \
         requires {}, whoever submitted the workflow{admin}. Nothing was written.",
        api_needs_text(need),
        api_needs_text(need),
    )))
}

/// A hierarchical outcome reporter's standing over the workflow (migration
/// 363, backlog 1b2a760b; the MCP twin is `ReporterAuthority` in the MCP
/// crate's `tools/workflow_authority.rs`), decided by [`workflow_authority`]
/// at `Control::Writer` on the report's own transaction and NEVER refusing:
/// a caller it would refuse is an
/// [`epigraph_db::ReporterStanding::Outsider`], whose report is private to its
/// own group and does not count toward promotion. A writer (or admin) of the
/// plan's owner group, and the audited admin arm, count. Reporting stays open
/// to every reader of the plan.
#[cfg(feature = "db")]
async fn api_reporter_standing(
    conn: &mut sqlx::PgConnection,
    auth: &crate::middleware::bearer::AuthContext,
    viewer: &epigraph_db::Viewer,
    workflow_id: Uuid,
) -> Result<epigraph_db::ReporterStanding, ApiError> {
    let not_found = || ApiError::NotFound {
        entity: "hierarchical workflow".into(),
        id: workflow_id.to_string(),
    };
    match workflow_authority(
        conn,
        Some(auth),
        viewer,
        auth.agent_id,
        workflow_id,
        epigraph_db::Control::Writer,
        &not_found,
    )
    .await
    {
        Ok(grant) => {
            // The admin arm moves the promotion sample of a workflow it does
            // not own: audited on this transaction, as every admin workflow
            // write is (the MCP twin does the same). Reached only by a
            // recorded report (a replay returns before the standing is read).
            if let (true, Some(admin)) = (grant.is_admin(), auth.agent_id) {
                audit_api_admin_workflow_write(
                    conn,
                    auth,
                    admin,
                    "report_hierarchical_outcome",
                    workflow_id,
                    grant.owner,
                    serde_json::json!({ "counts_for_promotion": true }),
                )
                .await?;
            }
            Ok(match grant.arm {
                ApiWorkflowArm::OwnerGroup(..) | ApiWorkflowArm::Admin => {
                    epigraph_db::ReporterStanding::Promoting
                }
            })
        }
        // A failed read is a failed report; a refusal is a reader without
        // authority (the refusal paths write nothing).
        Err(e @ (ApiError::InternalError { .. } | ApiError::DatabaseError { .. })) => Err(e),
        Err(_) => Ok(epigraph_db::ReporterStanding::Outsider),
    }
}

/// The owner-group arm of [`workflow_authority`]: `Some((group, control))`
/// when the caller reads the row (`view`) and holds `need` or more over its
/// owner group NOW, on `conn` (`owner_group_control_conn` at
/// `ControlVerb::Content`).
#[cfg(feature = "db")]
async fn api_owner_group_arm(
    conn: &mut sqlx::PgConnection,
    caller: Option<Uuid>,
    view: Option<&(String, Uuid)>,
    need: epigraph_db::Control,
) -> Result<Option<(Uuid, epigraph_db::Control)>, ApiError> {
    let (Some(caller), Some((_, group))) = (caller, view) else {
        return Ok(None);
    };
    let held = epigraph_db::GroupMembershipRepository::owner_group_control_conn(
        conn,
        caller,
        *group,
        epigraph_db::ControlVerb::Content,
    )
    .await
    .map_err(|e| ApiError::InternalError {
        message: format!("could not check the caller's owner-group membership: {e}"),
    })?;
    Ok(match held {
        Some(control) if need.admits(Some(control)) => Some((*group, control)),
        _ => None,
    })
}

/// The PROVENANCE of a write admitted through the owner-group arm (the MCP
/// twin's `record_caller_workflow_write`, the same
/// `workflows.caller_write` row and fields), on the write's own transaction.
/// A no-op for an admin grant, which records [`audit_api_admin_workflow_write`].
/// Every row states `"transport": "http"` and the request's token: its
/// client, its id and, for a delegated run token, its delegator
/// (`delegated_by`). Every workflow write route passes its token; the token
/// fields are null only for a call without one.
#[cfg(feature = "db")]
#[allow(clippy::too_many_arguments)]
async fn record_api_caller_workflow_write(
    conn: &mut sqlx::PgConnection,
    auth: Option<&crate::middleware::bearer::AuthContext>,
    acting: Uuid,
    action: &str,
    workflow_id: Uuid,
    grant: ApiWorkflowGrant,
    details: serde_json::Value,
) -> Result<(), ApiError> {
    let (arm, control, owner_group) = match grant.arm {
        ApiWorkflowArm::Admin => return Ok(()),
        // The label of the writer arm this replaces, as the MCP twin records;
        // `control` says whether the caller held the group's admin.
        ApiWorkflowArm::OwnerGroup(group, control) => {
            ("owner_group_writer", control.as_str(), group)
        }
    };
    let record = serde_json::json!({
        "action": action,
        "workflow_id": workflow_id,
        "submitter": grant.owner,
        "arm": arm,
        "control": control,
        "acting_agent": acting,
        // No arm acts for anyone since the identity arms went (ownership
        // P1): kept, null, so the row's shape is the one earlier rows have.
        "operator": serde_json::Value::Null,
        "owner_group": owner_group,
        // Every row states its transport, as the MCP twin's rows do (backlog
        // 26a436c6): a reader never infers "http" from an absent field.
        "transport": "http",
        "client_id": auth.map(|a| a.client_id),
        "token_jti": auth.map(|a| a.jti),
        // A delegated run token's delegator (`dlg`), the credential whose
        // authority a delegate exercised (backlog 7d95803e); null otherwise.
        "delegated_by": auth.and_then(|a| a.delegated_by),
        "write": details,
    });
    epigraph_db::SecurityEventRepository::workflow_caller_write(&mut *conn, &record)
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!(
                "{action}: could not record the write's provenance: {e}. Nothing was written."
            ),
        })
}

/// The AUDITED admin arm of [`workflow_authority`] for an EDIT, after the
/// owner-group arm on every row (a legacy platform row's only arm):
/// `claims:admin` in the token AND a live grant on the token's client record
/// (migration 111's predicate), never the scope alone. `Ok(true)`:
/// admitted. `Ok(false)`: no token, no principal, or no `claims:admin` scope.
/// A `claims:admin` token whose client record grants none is refused ADM02,
/// through `refuse`, with `subject` naming the workflow (masked by `refuse`
/// for a caller that cannot read the row).
#[cfg(feature = "db")]
async fn api_admin_arm(
    conn: &mut sqlx::PgConnection,
    auth: Option<&crate::middleware::bearer::AuthContext>,
    caller: Option<Uuid>,
    subject: &str,
    refuse: &(dyn Fn(String) -> ApiError + Send + Sync),
) -> Result<bool, ApiError> {
    match live_admin_grant(conn, auth, caller).await? {
        None => return Ok(false),
        Some(true) => return Ok(true),
        Some(false) => {}
    }
    Err(refuse(format!(
        "{subject}; the token carries claims:admin, but its client record grants no live \
         claims:admin to this principal, so the audited admin path refused it (ADM02). Nothing \
         was written."
    )))
}

/// What the audited admin arm asks of a token (the MCP twin's
/// `live_admin_grant`): `None` when the request holds no `claims:admin`
/// authority (no token, no principal, no scope, or an unelevated request while
/// the admin-scope switch is armed), else whether the token's client record
/// still grants it to `caller`.
#[cfg(feature = "db")]
async fn live_admin_grant(
    conn: &mut sqlx::PgConnection,
    auth: Option<&crate::middleware::bearer::AuthContext>,
    caller: Option<Uuid>,
) -> Result<Option<bool>, ApiError> {
    let (Some(a), Some(caller)) = (auth, caller) else {
        return Ok(None);
    };
    if !a.has_scope("claims:admin") {
        return Ok(None);
    }
    epigraph_db::SecurityEventRepository::admin_grant_is_live(
        &mut *conn,
        a.client_id,
        caller,
        a.admin_scopes == epigraph_auth::AdminScopePosture::Armed,
    )
    .await
    .map(Some)
    .map_err(|e| ApiError::InternalError {
        message: format!("could not re-check the admin grant: {e}"),
    })
}

/// Record a cross-owner workflow write admitted through the audited admin arm
/// (`workflows.admin_write`, the MCP twin's event type) on the write's own
/// transaction, so the two commit together or not at all.
#[cfg(feature = "db")]
async fn audit_api_admin_workflow_write(
    conn: &mut sqlx::PgConnection,
    auth: &crate::middleware::bearer::AuthContext,
    admin: Uuid,
    action: &str,
    workflow_id: Uuid,
    submitter: Option<Uuid>,
    details: serde_json::Value,
) -> Result<(), ApiError> {
    let record = serde_json::json!({
        "action": action,
        "workflow_id": workflow_id,
        "submitter": submitter,
        "transport": "http",
        "delegated_by": auth.delegated_by,
        "write": details,
    });
    // Migration 112's definer: this transaction is stamped from the system
    // agent, whose session `security_events_append` would refuse an admin row.
    epigraph_db::SecurityEventRepository::admin_audit_write(
        &mut *conn,
        auth.client_id,
        auth.jti,
        admin,
        "workflows.admin_write",
        &record,
    )
    .await
    .map_err(|e| ApiError::InternalError {
        message: format!(
            "{action}: could not write the admin audit row: {e}. Nothing was written."
        ),
    })
}

/// [`workflow_authority`] at `need` over the head of `canonical_name`, for the
/// step routes (a writer for `add_step`, [`DELETE_STEP_NEEDS`] for
/// `delete_step`).
/// An unknown name is left to the executor, which reports it as not found.
/// Returns the head and the grant, for the admin audit row.
#[cfg(feature = "db")]
async fn require_api_workflow_authority(
    conn: &mut sqlx::PgConnection,
    auth: &crate::middleware::bearer::AuthContext,
    viewer: &epigraph_db::Viewer,
    canonical_name: &str,
    need: epigraph_db::Control,
) -> Result<Option<(Uuid, ApiWorkflowGrant)>, ApiError> {
    let head = epigraph_db::WorkflowRepository::head_by_canonical(&mut *conn, canonical_name)
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("could not resolve the workflow: {e}"),
        })?;
    let Some(head) = head else {
        return Ok(None);
    };
    // A head the caller cannot read is answered as the executor answers an
    // unknown name (backlog c831df4a).
    let not_found = || {
        map_step_err(epigraph_ingest_executor::StepOpError::WorkflowNotFound(
            canonical_name.to_string(),
        ))
    };
    let grant = workflow_authority(
        conn,
        Some(auth),
        viewer,
        auth.agent_id,
        head,
        need,
        &not_found,
    )
    .await?;
    Ok(Some((head, grant)))
}

/// Lineage-wide authority (the MCP twin is
/// `tools/evolve_step.rs::require_lineage_authority`):
/// [`workflow_authority`] for `caller` over EVERY workflow that executes the
/// step lineage of `parent`
/// (`WorkflowRepository::workflows_executing_step_lineage`: the parent and
/// every claim sharing its `step_lineage_id`, retracted `executes` edges
/// included). A step two workflows execute needs authority over both; the
/// head an earlier evolve left unexecuted is still gated through its lineage;
/// a lineage no workflow executes returns no grant and is unaffected.
///
/// `caller` must be the principal the step is authored as (the viewer's), so
/// the identity checked is the identity that writes. Run on the act's own
/// transaction, before the act, and AGAIN after
/// `WorkflowRepository::lock_step_lineage_for_evolve` (backlog bf2e9aa6): only
/// that second read sees every `executes` edge into the lineage, because each
/// writer of one holds the lineage lock in share mode until it commits.
/// Returns each workflow with its grant, for [`record_api_lineage_writes`].
///
/// # A workflow the caller cannot see
///
/// The workflow set is read on the caller's RLS-bound transaction, so it holds
/// only the workflows whose `executes` edge (and lineage member) the caller
/// can see. Since migration 219 an `executes` edge also takes its PLAN's
/// tenancy, so a group plan reusing a public step is invisible to a
/// non-member, edge and all; a lineage whose members were split across
/// tenancies hid a plan the same way before. The gate therefore also reads
/// `WorkflowRepository::step_lineage_executors` (219's definer: the same set,
/// read unfiltered, for the server only) and runs [`workflow_authority`] on
/// every workflow the caller's own read did not find, exactly as on the rest:
/// its arms are unchanged (a row the caller cannot read gives the caller no
/// owner-group control on its stamp, so only the audited admin arm can admit
/// there). Any refusal over such a workflow is the missing-parent answer,
/// even over a row the caller can read, so no answer names it. The MCP twin
/// (`tools/evolve_step.rs::require_lineage_authority`) does the same.
#[cfg(feature = "db")]
async fn require_api_lineage_authority(
    conn: &mut sqlx::PgConnection,
    auth: &crate::middleware::bearer::AuthContext,
    viewer: &epigraph_db::Viewer,
    caller: Uuid,
    parent: Uuid,
) -> Result<Vec<(Uuid, ApiWorkflowGrant)>, ApiError> {
    let workflows =
        epigraph_db::WorkflowRepository::workflows_executing_step_lineage(&mut *conn, parent)
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!(
                    "evolve_step: could not read the workflows executing the step's lineage: {e}"
                ),
            })?;
    // A workflow the caller cannot read that executes the lineage (a group
    // plan reusing a public step) is answered as an unknown parent, the act's
    // own `NotFound` answer, never by its id (backlog c831df4a).
    let not_found = || ApiError::NotFound {
        entity: "Claim".into(),
        id: parent.to_string(),
    };
    // Since migration 219 such a workflow's `executes` edge is hidden from the
    // caller too, so `workflows` above does not hold it: the definer returns
    // the whole set, unfiltered, to the server.
    let every = epigraph_db::WorkflowRepository::step_lineage_executors(&mut *conn, parent)
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!(
                "evolve_step: could not read every workflow executing the step's lineage: {e}"
            ),
        })?;
    let hidden: Vec<Uuid> = every
        .into_iter()
        .filter(|w| !workflows.contains(w))
        .collect();
    let mut grants = Vec::with_capacity(workflows.len() + hidden.len());
    for workflow in workflows {
        let grant = workflow_authority(
            &mut *conn,
            Some(auth),
            viewer,
            Some(caller),
            workflow,
            epigraph_db::Control::Writer,
            &not_found,
        )
        .await?;
        grants.push((workflow, grant));
    }
    // A workflow the caller did not find: the same arms, but EVERY refusal is
    // the missing-parent answer, even over a row the caller can read (a
    // public plan whose edge onto a hidden lineage member is hidden), so the
    // answer never names it.
    for workflow in hidden {
        let grant = workflow_authority(
            &mut *conn,
            Some(auth),
            viewer,
            Some(caller),
            workflow,
            epigraph_db::Control::Writer,
            &not_found,
        )
        .await
        .map_err(|e| match e {
            e @ ApiError::InternalError { .. } => e,
            _ => not_found(),
        })?;
        grants.push((workflow, grant));
    }
    Ok(grants)
}

/// Record an admitted `evolve_step` once per workflow
/// [`require_api_lineage_authority`] checked, on the act's own transaction:
/// [`audit_api_admin_workflow_write`] for the audited admin arm,
/// [`record_api_caller_workflow_write`] for the owner-group arm.
/// The rows are attributed to the session principal, here the caller itself,
/// whose stamp the step claim is written on.
#[cfg(feature = "db")]
async fn record_api_lineage_writes(
    conn: &mut sqlx::PgConnection,
    auth: &crate::middleware::bearer::AuthContext,
    caller: Uuid,
    grants: &[(Uuid, ApiWorkflowGrant)],
    details: serde_json::Value,
) -> Result<(), ApiError> {
    for (workflow, grant) in grants {
        if grant.is_admin() {
            audit_api_admin_workflow_write(
                &mut *conn,
                auth,
                caller,
                "evolve_step",
                *workflow,
                grant.owner,
                details.clone(),
            )
            .await?;
        } else {
            record_api_caller_workflow_write(
                &mut *conn,
                Some(auth),
                caller,
                "evolve_step",
                *workflow,
                *grant,
                details.clone(),
            )
            .await?;
        }
    }
    Ok(())
}

/// AUTHORSHIP (operator rulings, 2026-10-13; the MCP twin's
/// `epigraph_ingest_executor::record_caller_authorship` call): one `AUTHORED`
/// edge from the acting principal to each claim this request CREATED, on its
/// own (caller-stamped) transaction; the claims are the caller's too. A
/// request with no principal records nothing (it names no agent). Each edge
/// is attested at INSERT by `key`, the API's own signing key, when one is
/// configured.
#[cfg(feature = "db")]
async fn record_api_authorship(
    conn: &mut sqlx::PgConnection,
    key: Option<epigraph_db::repos::EdgeSigningKey<'_>>,
    acting: Option<Uuid>,
    created: &[Uuid],
    route: &str,
) -> Result<(), ApiError> {
    let Some(acting) = acting else {
        return Ok(());
    };
    epigraph_ingest_executor::record_caller_authorship(conn, key, acting, created, route)
        .await
        .map(|_| ())
        .map_err(|e| ApiError::InternalError {
            message: format!("{route}: could not record authorship: {e}. Nothing was written."),
        })
}

/// What an ingest records, decided BEFORE the plan walk on the same
/// transaction (see [`workflow_ingest_submitter`]).
#[cfg(feature = "db")]
struct ApiIngestDecision {
    /// Whether this call created the row (only then is a submitter
    /// recorded). Set from the row insert's own answer by
    /// [`execute_admitted_ingest`]; before the walk it is only what the
    /// pre-walk read saw.
    creating: bool,
    /// The submitter to record when creating, if any.
    submitter: Option<Uuid>,
    /// Admitted through the audited admin arm over an existing lineage.
    admin: bool,
    /// Every anchor checked and the grant that admitted the caller over it,
    /// for the provenance rows.
    grants: Vec<(Uuid, ApiWorkflowGrant)>,
    /// The anchors checked, for the audit row.
    anchors: epigraph_db::repos::workflow::IngestAnchors,
}

/// The submitter an ingest should record, and the authority it needs, decided
/// BEFORE the plan walk on the same transaction. The rule is the MCP twin's
/// (`execute_workflow_ingest_with_inserted`): a re-ingest of an existing row
/// records nothing and needs nothing here (the executor writes nothing, or
/// stops before writing under a row with no plan, which
/// [`execute_admitted_ingest`] then gates); a NEW
/// generation of a canonical name that already has rows needs authority over
/// that lineage's head and inherits its submitter, parent or no parent (the
/// review's takeover: `generation + 1` with no parent recorded the attacker);
/// a variant also needs authority over exactly the row the executor links as
/// `parent_id`; a brand-new lineage records the caller, the viewer's principal.
#[cfg(feature = "db")]
async fn workflow_ingest_submitter(
    conn: &mut sqlx::PgConnection,
    auth: Option<&crate::middleware::bearer::AuthContext>,
    viewer: &epigraph_db::Viewer,
    extraction: &epigraph_ingest::workflow::WorkflowExtraction,
) -> Result<ApiIngestDecision, ApiError> {
    let caller = viewer.principal();
    let anchors = epigraph_db::WorkflowRepository::ingest_anchors(
        &mut *conn,
        &extraction.source.canonical_name,
        extraction.source.generation as i32,
        extraction.source.parent_canonical_name.as_deref(),
    )
    .await
    .map_err(|e| ApiError::InternalError {
        message: format!("workflow ingest: {e}"),
    })?;
    let creating = anchors.existing.is_none();
    let mut inherited: Option<Option<Uuid>> = None;
    let mut admin = false;
    let mut grants = Vec::with_capacity(2);
    // An anchor the caller cannot read (a lineage head or linked parent in a
    // group it is not in) is refused without naming it (backlog c831df4a), in
    // the MCP twin's words.
    let not_found = || ApiError::Forbidden {
        reason: format!(
            "workflow_ingest: canonical_name '{}' (generation {}) extends a workflow lineage \
             this caller cannot read. Nothing was written.",
            extraction.source.canonical_name, extraction.source.generation
        ),
    };
    if creating {
        let mut checked: Vec<Uuid> = Vec::with_capacity(2);
        for anchor in [anchors.lineage_head, anchors.linked_parent]
            .into_iter()
            .flatten()
        {
            if checked.contains(&anchor) {
                continue;
            }
            checked.push(anchor);
            let grant = workflow_authority(
                conn,
                auth,
                viewer,
                caller,
                anchor,
                epigraph_db::Control::Writer,
                &not_found,
            )
            .await?;
            admin |= grant.is_admin();
            inherited.get_or_insert(grant.owner);
            grants.push((anchor, grant));
        }
    }
    Ok(ApiIngestDecision {
        creating,
        submitter: inherited.unwrap_or(caller),
        admin,
        grants,
        anchors,
    })
}

/// Run the plan walk AS THE CALLER, checking its lineage authority over any
/// row the walk would write under that this call did not create.
///
/// The executor decides whether the row is new from its row insert's own
/// answer. A row that already exists and shows the caller no plan (one the
/// pre-walk read saw, e.g. a row the pre-transaction ingest left behind, or
/// one ANOTHER caller committed while this call's insert waited on it, which
/// no read made before the walk can see) stops the walk before anything is
/// written under it (`ExistingWorkflowNeedsAuthority`). The caller must then
/// pass the same gate as any other write to an existing workflow, on the same
/// transaction; only if it is admitted does the walk run again with that row
/// admitted. The grant joins `decision`, whose provenance rows record it, and
/// `decision.creating` becomes the insert's answer.
///
/// Takes the route's caller-stamped transaction and hands it back, so the
/// walk and the check run on it and the route goes on to record and commit.
/// `key` (the API's own signing key) attests every edge the walk inserts.
#[cfg(feature = "db")]
#[allow(clippy::too_many_arguments)]
async fn execute_admitted_ingest<'s>(
    mut tx: epigraph_db::ScopedTx<'s>,
    key: Option<epigraph_db::repos::EdgeSigningKey<'_>>,
    auth: Option<&crate::middleware::bearer::AuthContext>,
    viewer: &epigraph_db::Viewer,
    plan: &epigraph_ingest::common::plan::IngestPlan,
    extraction: &epigraph_ingest::workflow::WorkflowExtraction,
    declared: Option<epigraph_core::TenancyDecl>,
    decision: &mut ApiIngestDecision,
) -> Result<
    (
        epigraph_db::ScopedTx<'s>,
        epigraph_ingest_executor::WorkflowIngestExecutionResult,
    ),
    ApiError,
> {
    let mut admitted: Option<Uuid> = None;
    // The audited admin act, for a row of the plan no writer arm admits: a
    // generation the caller's own group owns may link out of a reused claim
    // another team owns. Its own check, never implied by the gate's arm. The
    // plan definers re-check it and audit such a row as `admin`; without it the
    // row meets their own refusal.
    let admin_act = match (
        auth,
        live_admin_grant(&mut tx, auth, viewer.principal()).await?,
    ) {
        (Some(a), Some(true)) => Some(epigraph_db::repos::PlanMemberAdminAct {
            client_id: a.client_id,
            token_jti: a.jti,
        }),
        _ => None,
    };
    let result = loop {
        match epigraph_ingest_executor::execute_workflow_ingest_plan_in_group(
            &mut tx, key, plan, extraction, viewer, declared, admitted, admin_act,
        )
        .await
        {
            Err(
                epigraph_ingest_executor::IngestExecutorError::ExistingWorkflowNeedsAuthority {
                    workflow_id: existing,
                    ..
                },
            ) if admitted.is_none() => {
                if !decision.grants.iter().any(|(a, _)| *a == existing) {
                    let not_found = || ApiError::Forbidden {
                        reason: format!(
                            "workflow_ingest: canonical_name '{}' (generation {}) names a \
                             workflow this caller cannot read. Nothing was written.",
                            extraction.source.canonical_name, extraction.source.generation
                        ),
                    };
                    let grant = workflow_authority(
                        &mut tx,
                        auth,
                        viewer,
                        viewer.principal(),
                        existing,
                        epigraph_db::Control::Writer,
                        &not_found,
                    )
                    .await?;
                    decision.admin |= grant.is_admin();
                    decision.grants.push((existing, grant));
                }
                admitted = Some(existing);
            }
            other => break other.map_err(workflow_ingest_error)?,
        }
    };
    decision.creating = result.row_created;
    // For a row this call did NOT create, the submitter the audit trail
    // names is the row's own (the grant over the admitted row read it), never
    // the caller's: no provenance row may read as if the caller created it.
    if !result.row_created {
        decision.submitter = admitted
            .and_then(|row| decision.grants.iter().find(|(a, _)| *a == row))
            .and_then(|(_, grant)| grant.owner);
    }
    Ok((tx, result))
}

/// Record the submitter [`workflow_ingest_submitter`] decided, once, and the
/// admin audit row when the ingest was admitted through the admin arm.
#[cfg(feature = "db")]
async fn record_workflow_submitter(
    conn: &mut sqlx::PgConnection,
    auth: Option<&crate::middleware::bearer::AuthContext>,
    viewer: &epigraph_db::Viewer,
    extraction: &epigraph_ingest::workflow::WorkflowExtraction,
    workflow_id: Uuid,
    decision: &ApiIngestDecision,
) -> Result<(), ApiError> {
    if decision.creating {
        if let Some(agent) = decision.submitter {
            epigraph_db::WorkflowRepository::record_submitter(&mut *conn, workflow_id, agent)
                .await
                .map_err(|e| ApiError::InternalError {
                    message: format!("workflow ingest: could not record the submitter: {e}"),
                })?;
        }
    }
    // The provenance of the authority exercised over each existing anchor
    // through a non-admin arm (the MCP twin's per-anchor rows).
    if let Some(acting) = viewer.principal() {
        for (anchor, grant) in &decision.grants {
            record_api_caller_workflow_write(
                conn,
                auth,
                acting,
                "workflow_ingest",
                *anchor,
                *grant,
                serde_json::json!({
                    "created_workflow_id": workflow_id,
                    "canonical_name": extraction.source.canonical_name,
                    "generation": extraction.source.generation,
                    "parent_canonical_name": extraction.source.parent_canonical_name,
                    "lineage_head_before": decision.anchors.lineage_head,
                    "linked_parent": decision.anchors.linked_parent,
                    "recorded_submitter": if decision.creating {
                        decision.submitter
                    } else {
                        None
                    },
                }),
            )
            .await?;
        }
    }
    if decision.admin {
        if let (Some(auth), Some(admin)) = (auth, viewer.principal()) {
            audit_api_admin_workflow_write(
                conn,
                auth,
                admin,
                "workflow_ingest",
                workflow_id,
                decision.submitter,
                serde_json::json!({
                    "canonical_name": extraction.source.canonical_name,
                    "generation": extraction.source.generation,
                    "parent_canonical_name": extraction.source.parent_canonical_name,
                    "lineage_head_before": decision.anchors.lineage_head,
                    "linked_parent": decision.anchors.linked_parent,
                }),
            )
            .await?;
        }
    }
    Ok(())
}

/// POST /api/v1/workflows/steps - add a step to a hierarchical workflow.
/// The ONE principal a step route checks and writes as: the workflow
/// authority gate reads the token's `agent_id`, and the write is stamped from
/// (and the step authored by) the request viewer's principal. They are the
/// same agent for every ordinary token; a request where they differ is
/// refused rather than letting the gate admit one agent while another writes.
#[cfg(feature = "db")]
fn same_step_principal(
    auth: &crate::middleware::bearer::AuthContext,
    viewer: &epigraph_db::Viewer,
    route: &'static str,
) -> Result<Uuid, ApiError> {
    match (auth.agent_id, viewer.principal()) {
        (Some(token), Some(principal)) if token == principal => Ok(principal),
        _ => Err(ApiError::Forbidden {
            reason: format!(
                "{route}: the token's agent and the request's principal must be one agent to \
                 write a workflow step. Nothing was written."
            ),
        }),
    }
}

#[cfg(feature = "db")]
pub async fn add_step(
    crate::middleware::bearer::ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Json(req): Json<AddStepRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = auth_ctx.ok_or_else(|| ApiError::Unauthorized {
        reason: "add_step requires authentication".into(),
    })?;
    crate::middleware::scopes::check_scopes(&auth, &["claims:write"])?;

    let author = same_step_principal(&auth, &viewer, "add_step")?;
    let mut tx = begin_caller_workflow_tx(&state, &viewer, "workflows/steps").await?;
    let authority = require_api_workflow_authority(
        &mut tx,
        &auth,
        &viewer,
        &req.canonical_name,
        epigraph_db::Control::Writer,
    )
    .await?;
    // The audited admin arm's act, which migration 414's plan membership
    // definer re-checks when the step's `executes` edge goes through it (a
    // public plan in a group the caller does not write).
    let admin_act = authority.filter(|(_, grant)| grant.is_admin()).map(|_| {
        epigraph_db::repos::PlanMemberAdminAct {
            client_id: auth.client_id,
            token_jti: auth.jti,
        }
    });
    let r = epigraph_ingest_executor::add_step_as(
        &mut tx,
        state.edge_signing_key(),
        author,
        admin_act,
        &req.canonical_name,
        &req.step_text,
        req.position,
    )
    .await
    .map_err(map_step_err)?;
    // The embed opt-out (migration 382), read on the act's own transaction,
    // before anything can reach the embedder, of the workflow the step was
    // added to AND of every workflow executing the step claim's lineage. A
    // step claim is content-addressed per canonical name, so an earlier
    // generation of the name may already execute the claim this call reused;
    // when that generation opted out, the claim is not embedded either, even
    // if this head did not inherit the flag. The executors come from 219's
    // definer (the unfiltered set); one this stamp cannot read fails closed.
    let mut executing =
        epigraph_db::WorkflowRepository::step_lineage_executors(&mut tx, r.step_claim_id)
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("add_step: could not read the step's executing workflows: {e}"),
            })?;
    executing.push(r.workflow_id);
    let embed_opt_out = epigraph_db::WorkflowRepository::embed_opt_out_any(&mut *tx, &executing)
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("add_step: could not read the workflow's embed opt-out: {e}"),
        })?;
    if r.claim_created {
        record_api_authorship(
            &mut tx,
            state.edge_signing_key(),
            auth.agent_id,
            &[r.step_claim_id],
            "add_step",
        )
        .await?;
    }
    if let (Some((head, grant)), Some(acting)) = (authority, auth.agent_id) {
        let details = serde_json::json!({
            "canonical_name": req.canonical_name,
            "step_claim_id": r.step_claim_id,
            "step_lineage_id": r.step_lineage_id,
            "step_index": r.step_index,
            "already_present": r.already_present,
        });
        if grant.is_admin() {
            audit_api_admin_workflow_write(
                &mut tx,
                &auth,
                acting,
                "add_step",
                head,
                grant.owner,
                details,
            )
            .await?;
        } else {
            record_api_caller_workflow_write(
                &mut tx,
                Some(&auth),
                acting,
                "add_step",
                head,
                grant,
                details,
            )
            .await?;
        }
    }
    tx.commit().await.map_err(|e| ApiError::InternalError {
        message: format!("add_step: could not commit: {e}"),
    })?;

    // Post-commit, best-effort, on the caller's stamp (CLAUDE.md "Embedding
    // policy"), as the MCP twin does: the step this call put into the plan,
    // new or revived from a workflow deprecation (backlog 1767f2ae), is a
    // current claim with no vector. A workflow that opted out of embedding
    // (migration 382) sends no text at all.
    let mut embedded = false;
    if let (Some(content), Some(embedder), false) = (
        r.inserted_content.clone(),
        state.storing_embedding_service(),
        embed_opt_out,
    ) {
        embedded = embed_inserted_workflow_claims(
            &state,
            &viewer,
            embedder.as_ref(),
            "workflows/steps",
            &[(r.step_claim_id, content)],
        )
        .await
            > 0;
    }

    Ok(Json(serde_json::json!({
        "workflow_id": r.workflow_id,
        "step_claim_id": r.step_claim_id,
        "step_index": r.step_index,
        "plan_index": r.plan_index,
        "step_lineage_id": r.step_lineage_id,
        "already_present": r.already_present,
        "embedded": embedded,
    })))
}

/// POST /api/v1/workflows/steps/delete - take a step lineage out of the head
/// workflow's plan (its `executes` membership edge is retired; the step claim
/// is not written, backlog 99f6dd92).
#[cfg(feature = "db")]
pub async fn delete_step(
    crate::middleware::bearer::ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Json(req): Json<DeleteStepRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = auth_ctx.ok_or_else(|| ApiError::Unauthorized {
        reason: "delete_step requires authentication".into(),
    })?;
    crate::middleware::scopes::check_scopes(&auth, &["claims:write"])?;

    same_step_principal(&auth, &viewer, "delete_step")?;
    let mut tx = begin_caller_workflow_tx(&state, &viewer, "workflows/steps/delete").await?;
    let authority = require_api_workflow_authority(
        &mut tx,
        &auth,
        &viewer,
        &req.canonical_name,
        DELETE_STEP_NEEDS,
    )
    .await?;
    let r = epigraph_ingest_executor::delete_step(
        &mut tx,
        state.edge_signing_key(),
        &req.canonical_name,
        req.step_lineage_id,
    )
    .await
    .map_err(map_step_err)?;
    if let (Some((head, grant)), Some(acting)) = (authority, auth.agent_id) {
        let details = serde_json::json!({
            "canonical_name": req.canonical_name,
            "step_claim_id": r.step_claim_id,
            "step_lineage_id": r.step_lineage_id,
            "retired_edge_ids": r.retired_edge_ids,
            "gap_left_open": r.gap_left_open,
        });
        // Never the admin arm: a retirement has none (ruling 99bf36ee).
        record_api_caller_workflow_write(
            &mut tx,
            Some(&auth),
            acting,
            "delete_step",
            head,
            grant,
            details,
        )
        .await?;
    }
    tx.commit().await.map_err(|e| ApiError::InternalError {
        message: format!("delete_step: could not commit: {e}"),
    })?;

    Ok(Json(serde_json::json!({
        "workflow_id": r.workflow_id,
        "step_claim_id": r.step_claim_id,
        "step_lineage_id": r.step_lineage_id,
        "retired_edge_ids": r.retired_edge_ids,
        "gap_left_open": r.gap_left_open,
    })))
}

#[cfg(all(test, feature = "db"))]
mod tests {
    use super::*;
    use crate::state::{ApiConfig, AppState};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::get;
    use axum::Router;
    use http_body_util::BodyExt;
    use sqlx::PgPool;
    use tower::ServiceExt;

    /// Backlog 563165f2 (HTTP twin of the MCP `success` definition): the
    /// OpenAPI schema of the outcome body both outcome routes take must say
    /// that `success` means the goal was achieved, not that the steps ran.
    #[test]
    fn report_outcome_success_is_defined_as_goal_achieved() {
        let schema =
            serde_json::to_value(<ReportOutcomeRequest as utoipa::PartialSchema>::schema())
                .expect("schema serializes");
        let d = schema["properties"]["success"]["description"]
            .as_str()
            .unwrap_or_else(|| panic!("`success` carries a description: {schema}"));
        for needle in [
            "goal or expected outcome was achieved",
            "every gate and check passed",
            "ran every step but a gate or",
        ] {
            assert!(
                d.contains(needle),
                "`success` must say {needle:?}; got: {d}"
            );
        }
    }

    /// U032: a step-less new generation (or an empty plan) is the caller's
    /// payload error — 400 with the executor's reason, not a 500 that invites
    /// a retry (the retry loop is what minted the empty generations).
    #[test]
    fn an_empty_generation_is_a_bad_request() {
        let e = workflow_ingest_error(
            epigraph_ingest_executor::IngestExecutorError::EmptyGeneration {
                canonical_name: "weekly-capability-audit".to_string(),
                generation: 3,
                level2: 0,
                claims: 1,
            },
        );
        match e {
            ApiError::BadRequest { message } => assert!(
                message.contains("empty workflow generation")
                    && message.contains("weekly-capability-audit"),
                "{message}"
            ),
            other => panic!("expected BadRequest, got {other:?}"),
        }
    }

    /// Backlog 26a436c6: a generation-0 payload naming a parent is the
    /// caller's payload error, 400 with the executor's reason, not a 500.
    #[test]
    fn a_generation_zero_parent_is_a_bad_request() {
        let e = workflow_ingest_error(
            epigraph_ingest_executor::IngestExecutorError::GenerationZeroNamesParent {
                canonical_name: "weekly-capability-audit-fork".to_string(),
                parent_canonical_name: "weekly-capability-audit".to_string(),
            },
        );
        match e {
            ApiError::BadRequest { message } => assert!(
                message.contains("generation 0 starts a lineage")
                    && message.contains("weekly-capability-audit-fork"),
                "{message}"
            ),
            other => panic!("expected BadRequest, got {other:?}"),
        }
    }

    /// The executor's pre-flight refusal of blank claim content in the
    /// caller's payload is a 400 carrying the field path, not a 500 that
    /// invites a retry of a payload that can never succeed.
    #[test]
    fn blank_claim_content_is_a_bad_request() {
        let e = workflow_ingest_error(
            epigraph_ingest_executor::IngestExecutorError::InvalidContent {
                path: "phases[0].steps[0].operations[0]".to_string(),
            },
        );
        match e {
            ApiError::BadRequest { message } => assert!(
                message.starts_with("workflow ingest: ")
                    && message.contains("blank claim content at phases[0].steps[0].operations[0]"),
                "{message}"
            ),
            other => panic!("expected BadRequest, got {other:?}"),
        }
    }

    /// Render an `ApiError` the way a route answers it: status and JSON body.
    async fn rendered(e: ApiError) -> (StatusCode, serde_json::Value) {
        let response = axum::response::IntoResponse::into_response(e);
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("an in-memory body")
            .to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).expect("a JSON error body"),
        )
    }

    /// The armed-and-unregistered refusal (migration 148) is the operator's
    /// remedy, so it is answered verbatim through the 500 redaction on both
    /// executor mapping sites, while any other executor 500 keeps its detail
    /// out of the body.
    #[tokio::test]
    async fn the_unregistered_system_agent_remedy_survives_the_500_redaction() {
        let role = epigraph_db::SystemAgentRole::WorkflowIngest.as_str();
        let unregistered =
            || epigraph_ingest_executor::IngestExecutorError::SystemAgentUnregistered { role };
        for (site, e) in [
            (
                "workflow_ingest_error",
                workflow_ingest_error(unregistered()),
            ),
            (
                "map_step_err",
                map_step_err(epigraph_ingest_executor::StepOpError::Executor(
                    unregistered(),
                )),
            ),
        ] {
            let (status, body) = rendered(e).await;
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{site}: {body}");
            assert_eq!(body["error"], "InternalError", "{site}: {body}");
            let text = body.to_string();
            assert!(
                text.contains("not registered in system_agents")
                    && text.contains("register-system-agent --role workflow-ingest"),
                "{site}: the remedy reaches the caller: {body}"
            );
        }

        for (site, e) in [
            (
                "workflow_ingest_error",
                workflow_ingest_error(
                    epigraph_ingest_executor::IngestExecutorError::AgentCreation(
                        "secret-detail-3e91".to_string(),
                    ),
                ),
            ),
            (
                "map_step_err",
                map_step_err(epigraph_ingest_executor::StepOpError::Executor(
                    epigraph_ingest_executor::IngestExecutorError::AgentCreation(
                        "secret-detail-3e91".to_string(),
                    ),
                )),
            ),
        ] {
            let (status, body) = rendered(e).await;
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{site}: {body}");
            assert!(
                !body.to_string().contains("secret-detail-3e91"),
                "{site}: any other executor 500 is redacted: {body}"
            );
        }
    }

    /// `system_agent_unregistered` hand-copies the executor's `Display` text
    /// (the variant needs a `&'static str`). Pin the copy to the source for
    /// every registered role, so an edit to the executor's remedy (CLI flags,
    /// migration number), or a new role landing on the generic fallback,
    /// fails here instead of drifting from what HTTP callers read.
    #[test]
    fn the_unregistered_system_agent_literal_matches_the_executor_text() {
        for role in epigraph_db::SystemAgentRole::ALL {
            let role = role.as_str();
            let ApiError::InternalErrorStatic { message } = system_agent_unregistered(role) else {
                panic!("{role}: expected InternalErrorStatic");
            };
            assert_eq!(
                message,
                epigraph_ingest_executor::IngestExecutorError::SystemAgentUnregistered { role }
                    .to_string(),
                "{role}: the HTTP literal drifted from the executor's error text"
            );
        }
    }

    // ── Test scaffolding (modern style: #[sqlx::test]) ──

    /// Build a router exposing just the workflow GET-by-id route under test.
    /// The route reads as its caller since migration 183 (ruling R-74), so it
    /// carries a caller (`test_auth`, whose viewer reads public rows) and needs
    /// a state built from a `ScopedPool` ([`scoped_test_state`]).
    fn workflow_router(state: AppState) -> Router {
        Router::new()
            .route("/api/v1/workflows/:id", get(get_workflow))
            .layer(axum::Extension(test_auth()))
            .with_state(state)
    }

    /// Find or insert an agent holding the all-zero key, straight into `agents`,
    /// to stand in as a system author for these unit tests. It is NOT the
    /// registered workflow-ingest agent and never goes through
    /// `get_or_create_system_agent` (migration 148's registry).
    async fn ensure_system_agent(pool: &PgPool) -> Uuid {
        let pub_key = vec![0u8; 32];
        // Try existing first
        if let Some(id) =
            sqlx::query_scalar::<_, Uuid>("SELECT id FROM agents WHERE public_key = $1")
                .bind(&pub_key)
                .fetch_optional(pool)
                .await
                .unwrap()
        {
            return id;
        }
        sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO agents (public_key, display_name) VALUES ($1, $2) RETURNING id",
        )
        .bind(&pub_key)
        .bind("api-system-test")
        .fetch_one(pool)
        .await
        .unwrap()
    }

    /// Insert a workflow-labeled claim with the given goal and steps.
    /// Mirrors the canonical `store_workflow` SQL at workflows.rs:135.
    async fn seed_test_workflow(pool: &PgPool, goal: &str, steps: &[&str]) -> Uuid {
        let agent_id = ensure_system_agent(pool).await;
        let empty: Vec<&str> = vec![];
        let content = serde_json::json!({
            "goal": goal,
            "steps": steps,
            "prerequisites": empty,
            "expected_outcome": serde_json::Value::Null,
            "tags": empty,
        });
        let content_str = content.to_string();
        let content_hash = epigraph_crypto::ContentHasher::hash(content_str.as_bytes());
        sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO claims (content, content_hash, agent_id, truth_value, labels, properties) \
             VALUES ($1, $2, $3, $4, ARRAY['workflow'], $5) RETURNING id",
        )
        .bind(&content_str)
        .bind(content_hash.as_slice())
        .bind(agent_id)
        .bind(0.5_f64)
        .bind(serde_json::json!({
            "generation": 0,
            "use_count": 0,
            "success_count": 0,
            "failure_count": 0,
            "avg_variance": 0.0,
        }))
        .fetch_one(pool)
        .await
        .unwrap()
    }

    /// Insert a plain (non-workflow-labeled) claim and return its id.
    async fn seed_plain_claim(pool: &PgPool, content: &str) -> Uuid {
        let agent_id = ensure_system_agent(pool).await;
        let content_hash = epigraph_crypto::ContentHasher::hash(content.as_bytes());
        sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO claims (content, content_hash, agent_id, truth_value) \
             VALUES ($1, $2, $3, $4) RETURNING id",
        )
        .bind(content)
        .bind(content_hash.as_slice())
        .bind(agent_id)
        .bind(0.5_f64)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    async fn parse_body(response: axum::response::Response) -> serde_json::Value {
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn parse_body_bytes(bytes: &[u8]) -> serde_json::Value {
        serde_json::from_slice(bytes).unwrap_or_else(
            |_| serde_json::json!({"error": String::from_utf8_lossy(bytes).to_string()}),
        )
    }

    /// PR-06: `ViewerExtractor` requires an `AuthContext` on the request, which
    /// the bearer middleware installs in production. Test routers built from a
    /// bare `Router::new()` carry none, so they 401 before reaching the handler.
    /// The admin scope the audited-arm tests add to a token: one spelling,
    /// so the admin-only literal ratchet (`tests/admin_scope_literals.rs`)
    /// counts test data once.
    const CLAIMS_ADMIN: &str = "claims:admin";

    fn test_auth() -> crate::middleware::bearer::AuthContext {
        let id = uuid::Uuid::new_v4();
        crate::middleware::bearer::AuthContext {
            client_id: id,
            agent_id: Some(id),
            owner_id: Some(id),
            client_type: crate::middleware::bearer::ClientType::Service,
            scopes: vec![
                "claims:read".to_string(),
                "claims:write".to_string(),
                "edges:read".to_string(),
                "edges:write".to_string(),
                "workflows:read".to_string(),
                "workflows:write".to_string(),
            ],
            jti: uuid::Uuid::new_v4(),
            family_id: None,
            elevation_claim: None,
            elevation: None,
            admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
            delegated_by: None,
        }
    }

    /// [`test_auth`] whose principal is a registered `agents` row, for a caller
    /// whose write succeeds: the `AUTHORED` edge it gets from every claim it
    /// creates is refused by `edges_validate_refs` for an agent that does not
    /// exist (in production a token's agent always does).
    async fn registered_auth(pool: &PgPool) -> crate::middleware::bearer::AuthContext {
        let auth = test_auth();
        sqlx::query(
            "INSERT INTO agents (id, public_key, display_name) \
             VALUES ($1, decode(md5(random()::text) || md5(random()::text), 'hex'), 'test caller')",
        )
        .bind(auth.agent_id)
        .execute(pool)
        .await
        .unwrap();
        provision_personal_group(pool, auth.agent_id.expect("a principal")).await;
        auth
    }

    /// Provision `agent`'s personal group through the real definer, as every
    /// production agent has one (the MCP server's own agent at boot, an OAuth
    /// agent at provisioning). Workflow writes are made as the caller, and a
    /// caller with no live writable group is refused before anything is
    /// written, so a fixture writer needs one.
    async fn provision_personal_group(pool: &PgPool, agent: Uuid) {
        let mut conn = pool.acquire().await.unwrap();
        epigraph_db::AgentRepository::ensure_personal_group(&mut conn, agent)
            .await
            .expect("provision the fixture agent's personal group");
    }

    /// `POST /api/v1/workflows/ingest` now REFUSES rather than falling back to
    /// `state.db_pool`: the rows the executor writes are the CALLER's, owned by
    /// a group it writes, and a connection that cannot be stamped with the
    /// caller's write authority is not one this handler will write on. So the router needs a state carrying a
    /// `ScopedPool`; `AppState::with_db` leaves `scoped: None` and the handler
    /// answers 500 with "this server was not built from a ScopedPool", which is
    /// the conversion working rather than an inconvenience to route around.
    ///
    /// Same caveat as [`scoped_test_state`]: this is NOT a conversion control.
    /// `with_scoped_pool` sets `db_pool = scoped.inner().clone()`, and
    /// `#[sqlx::test]` connects as a BYPASSRLS superuser, so the stamp is inert
    /// here. `scripts/e2e/probe-workflow.sh` is the instrument that observes it.
    async fn test_router(pool: sqlx::PgPool) -> axum::Router {
        use axum::routing::post;
        let state = scoped_test_state(&pool).await;
        let auth = registered_auth(&pool).await;
        axum::Router::new()
            .route("/api/v1/workflows/ingest", post(ingest_workflow))
            .layer(axum::Extension(auth))
            .with_state(state)
    }

    /// [`ingest_payload`] with the explicit PUBLIC tenancy, owned by `agent`'s
    /// personal group: an undeclared ingest is private to its owner group,
    /// and these fixtures are read by other callers.
    async fn public_payload(pool: &PgPool, agent: Uuid, canonical_name: &str) -> serde_json::Value {
        provision_personal_group(pool, agent).await;
        let group: Uuid = sqlx::query_scalar(
            "SELECT id FROM groups WHERE did_key = 'did:epigraph:personal:' || $1::text",
        )
        .bind(agent)
        .fetch_one(pool)
        .await
        .expect("the fixture agent's personal group");
        let mut body = ingest_payload(canonical_name);
        body["tenancy"] = serde_json::json!({"visibility": "public", "owner_group_id": group});
        body
    }

    fn ingest_payload(canonical_name: &str) -> serde_json::Value {
        serde_json::json!({
            "source": {
                "canonical_name": canonical_name,
                "goal": "HTTP ingest test workflow",
                "generation": 0,
                "authors": []
            },
            "thesis": "Test that the HTTP endpoint persists claims correctly",
            "thesis_derivation": "TopDown",
            "phases": [{
                "title": "Phase One",
                "summary": "Single test phase",
                "steps": [{
                    "compound": "Execute the HTTP ingest handler",
                    "rationale": "Verify end-to-end",
                    "operations": ["POST /api/v1/workflows/ingest"],
                    "generality": [1],
                    "confidence": 0.85
                }]
            }],
            "relationships": []
        })
    }

    // ── Tests ──

    #[sqlx::test(migrations = "../../migrations")]
    async fn get_workflow_returns_single_workflow(pool: PgPool) {
        let state = scoped_test_state(&pool).await;
        let workflow_id = seed_test_workflow(&pool, "deploy-canary", &["step1", "step2"]).await;

        let router = workflow_router(state);
        let response = router
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/workflows/{workflow_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: serde_json::Value = parse_body(response).await;
        assert_eq!(body["workflow_id"], workflow_id.to_string());
        assert!(body["content"].is_string() || body["content"].is_object());
        assert!(body["truth_value"].is_number());
        assert!(body["properties"].is_object());
    }

    /// Backlog 74eedb3a: a flat workflow's claim properties carry the
    /// promotion gate's `promotion.promotable` verdict, which rests on outcome
    /// reports the callers submit themselves. Both REST reads that return
    /// those properties label it `promotion_basis: "self_reported"`; a
    /// workflow never evaluated carries no `promotion` at all. Fails on the
    /// tree before the label (the verdict came back unlabelled).
    #[sqlx::test(migrations = "../../migrations")]
    async fn workflow_reads_label_the_promotion_basis(pool: PgPool) {
        let state = scoped_test_state(&pool).await;
        let promoted = seed_test_workflow(&pool, "promotion-basis-rest", &["s1", "s2"]).await;
        let plain = seed_test_workflow(&pool, "promotion-basis-rest-plain", &["s1"]).await;
        // Through the repo layer: a raw UPDATE on `claims` here would count as
        // a route-layer write of a tenancy-scoped table
        // (`viewer_route_table_lint`).
        epigraph_db::ClaimRepository::set_properties(
            &pool,
            epigraph_core::ClaimId::from_uuid(promoted),
            serde_json::json!({
                "generation": 0,
                "promotion": {"promotable": true, "lower_bound": 0.72},
            }),
        )
        .await
        .unwrap();

        let router = Router::new()
            .route("/api/v1/workflows", get(list_workflows))
            .route("/api/v1/workflows/:id", get(get_workflow))
            .layer(axum::Extension(test_auth()))
            .with_state(state);

        let one = |id: Uuid| {
            Request::builder()
                .uri(format!("/api/v1/workflows/{id}"))
                .body(Body::empty())
                .unwrap()
        };
        let body = parse_body(router.clone().oneshot(one(promoted)).await.unwrap()).await;
        assert_eq!(
            body["properties"]["promotion"]["promotable"], true,
            "CALIBRATION: {body}"
        );
        assert_eq!(
            body["properties"]["promotion"]["promotion_basis"], "self_reported",
            "get_workflow: {body}"
        );
        let body = parse_body(router.clone().oneshot(one(plain)).await.unwrap()).await;
        assert!(
            body["properties"].get("promotion").is_none(),
            "an unevaluated workflow gains no promotion block: {body}"
        );

        let list = parse_body(
            router
                .oneshot(
                    Request::builder()
                        .uri("/api/v1/workflows?limit=100")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        let entry = list["workflows"]
            .as_array()
            .expect("workflows array")
            .iter()
            .find(|w| w["workflow_id"] == promoted.to_string())
            .unwrap_or_else(|| panic!("the promoted workflow is listed: {list}"))
            .clone();
        assert_eq!(
            entry["properties"]["promotion"]["promotion_basis"], "self_reported",
            "list_workflows: {entry}"
        );
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn get_workflow_returns_404_for_non_workflow_claim(pool: PgPool) {
        let state = scoped_test_state(&pool).await;
        let claim_id = seed_plain_claim(&pool, "not a workflow").await;

        let router = workflow_router(state);
        let response = router
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/workflows/{claim_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn get_workflow_returns_hierarchical_workflow_by_id(pool: PgPool) {
        // Seed a row directly into the `workflows` table (same table that
        // `ingest_workflow`/`store_workflow` write to). The id is the
        // deterministic UUID that epiclaw-host's `workflow_id` field holds.
        let wf_id = uuid::Uuid::new_v4();
        sqlx::query(
            "INSERT INTO workflows (id, canonical_name, generation, goal, metadata) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(wf_id)
        .bind("test-hier-workflow")
        .bind(0_i32)
        .bind("Synthesise recent nanofabrication findings.")
        .bind(serde_json::json!({"use_count": 0, "success_count": 0, "failure_count": 0}))
        .execute(&pool)
        .await
        .unwrap();

        let state = scoped_test_state(&pool).await;
        let router = workflow_router(state);
        let response = router
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/workflows/{wf_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: serde_json::Value = parse_body(response).await;
        assert_eq!(body["workflow_id"], wf_id.to_string());
        assert_eq!(
            body["goal"].as_str(),
            Some("Synthesise recent nanofabrication findings."),
            "goal must be the workflows.goal text"
        );
        assert_eq!(
            body["content"].as_str(),
            Some("Synthesise recent nanofabrication findings."),
            "content must equal goal for hierarchical workflows"
        );
        assert!(body["canonical_name"].as_str().is_some());
    }

    /// Through the route: a payload whose only step has a blank `compound` is
    /// answered 400 naming the field, and no `workflows` row is written.
    /// Positive control: the same payload with its content intact is a 200.
    #[sqlx::test(migrations = "../../migrations")]
    async fn ingest_workflow_http_refuses_blank_step_content_as_400(pool: PgPool) {
        let post = |app: axum::Router, payload: serde_json::Value| async move {
            let resp = app
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/workflows/ingest")
                        .header("Content-Type", "application/json")
                        .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap();
            (status, String::from_utf8_lossy(&bytes).into_owned())
        };
        let count = |pool: PgPool, name: &'static str| async move {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM workflows WHERE canonical_name = $1")
                .bind(name)
                .fetch_one(&pool)
                .await
                .unwrap()
        };
        let app = test_router(pool.clone()).await;

        let mut blank = ingest_payload("http-blank-step-content");
        blank["phases"][0]["steps"][0]["compound"] = serde_json::json!("   ");
        let (status, text) = post(app.clone(), blank).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
        assert!(
            text.contains("blank claim content at phases[0].steps[0]"),
            "the 400 names the field: {text}"
        );
        assert_eq!(count(pool.clone(), "http-blank-step-content").await, 0);

        let (status, text) = post(app, ingest_payload("http-intact-step-content")).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        assert_eq!(count(pool, "http-intact-step-content").await, 1);
    }

    /// POST `uri` with a JSON body through `app`: the status and the body text.
    async fn post_json(
        app: axum::Router,
        uri: &str,
        payload: &serde_json::Value,
    ) -> (StatusCode, String) {
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("Content-Type", "application/json")
                    .body(Body::from(serde_json::to_vec(payload).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    /// A step `confidence` outside `[0.0, 1.0]` in an ingest payload is a 400
    /// naming the step, and no `workflows` row is written; it used to be
    /// clamped and stored (backlog f489f694). Both ends are accepted. (JSON
    /// cannot carry NaN; the MCP `confidence_unit_interval` test drives it.)
    #[sqlx::test(migrations = "../../migrations")]
    async fn ingest_workflow_http_refuses_a_step_confidence_outside_the_unit_interval(
        pool: PgPool,
    ) {
        let app = test_router(pool.clone()).await;
        let rows = |pool: PgPool, name: String| async move {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM workflows WHERE canonical_name = $1")
                .bind(name)
                .fetch_one(&pool)
                .await
                .unwrap()
        };
        for (i, v) in [1.5, -0.1, 0.0, 1.0].into_iter().enumerate() {
            let name = format!("http-step-confidence-{i}");
            let mut payload = ingest_payload(&name);
            payload["phases"][0]["steps"][0]["confidence"] = serde_json::json!(v);
            let (status, text) = post_json(app.clone(), "/api/v1/workflows/ingest", &payload).await;
            if (0.0..=1.0).contains(&v) {
                assert_eq!(status, StatusCode::OK, "confidence {v}: {text}");
                assert_eq!(rows(pool.clone(), name).await, 1, "{v}");
            } else {
                assert_eq!(status, StatusCode::BAD_REQUEST, "confidence {v}: {text}");
                assert!(
                    text.contains("phases[0].steps[0]") && text.contains("0.0 to 1.0"),
                    "the 400 names the step and the range: {text}"
                );
                assert_eq!(rows(pool.clone(), name).await, 0, "{v}");
            }
        }
    }

    /// `POST /api/v1/workflows` refuses a `confidence` outside `[0.0, 1.0]`
    /// with a 400 naming the field and writes no workflow, as its MCP twin
    /// `store_workflow` does; it used to clamp (backlog f489f694).
    #[sqlx::test(migrations = "../../migrations")]
    async fn store_workflow_http_refuses_a_confidence_outside_the_unit_interval(pool: PgPool) {
        use axum::routing::post;
        let state = scoped_test_state(&pool).await;
        let auth = registered_auth(&pool).await;
        let app = axum::Router::new()
            .route("/api/v1/workflows", post(store_workflow))
            .layer(axum::Extension(auth))
            .with_state(state);
        for (i, v) in [1.5, -0.1, 0.0, 1.0].into_iter().enumerate() {
            let goal = format!("http store confidence {i} {}", Uuid::new_v4());
            let payload = serde_json::json!({
                "goal": goal,
                "steps": ["gather the inputs", "run the transform"],
                "confidence": v,
            });
            let (status, text) = post_json(app.clone(), "/api/v1/workflows", &payload).await;
            let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM workflows WHERE goal = $1")
                .bind(&goal)
                .fetch_one(&pool)
                .await
                .unwrap();
            if (0.0..=1.0).contains(&v) {
                assert_eq!(status, StatusCode::OK, "confidence {v}: {text}");
                assert_eq!(rows, 1, "{v}");
            } else {
                assert_eq!(status, StatusCode::BAD_REQUEST, "confidence {v}: {text}");
                assert!(
                    text.contains("confidence"),
                    "the 400 names the field: {text}"
                );
                assert_eq!(rows, 0, "{v}");
            }
        }
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn ingest_workflow_http_returns_workflow_id(pool: PgPool) {
        let app = test_router(pool).await;

        let body = serde_json::to_vec(&ingest_payload("http-test-ingest-workflow")).unwrap();
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/workflows/ingest")
            .header("Content-Type", "application/json")
            .body(Body::from(body))
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json = parse_body_bytes(&bytes);

        assert_eq!(status, StatusCode::OK, "response: {json}");
        assert!(
            json.get("workflow_id").is_some(),
            "must return workflow_id; got: {json}"
        );
        assert_eq!(
            json["already_ingested"].as_bool(),
            Some(false),
            "first ingest must not be a no-op"
        );
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn report_hierarchical_outcome_updates_workflow_metadata(pool: PgPool) {
        // Seed a hierarchical workflow directly via the DB layer so we don't depend on
        // the full HTTP ingest flow inside this test.
        let workflow_id = uuid::Uuid::new_v4();
        epigraph_db::WorkflowRepository::insert_root(
            &pool,
            workflow_id,
            "outcome-test",
            0,
            "Test workflow for outcome reporting.",
            None,
            serde_json::json!({"use_count": 0, "success_count": 0, "failure_count": 0, "avg_variance": 0.0}),
            epigraph_core::TenancyDecl::inherited(),
        )
        .await
        .unwrap();
        attach_public_step(&pool, workflow_id).await;
        seed_outcome_reporters(&pool).await;

        // Build a minimal axum app with just the outcome route, on a state
        // that can stamp the report's transaction (the route refuses to run
        // unstamped).
        let state = scoped_test_state(&pool).await;
        let app = axum::Router::new()
            .route(
                "/api/v1/workflows/hierarchical/:id/outcome",
                axum::routing::post(report_hierarchical_outcome),
            )
            .with_state(state);

        let body = serde_json::json!({
            "success": true,
            "outcome_details": "ok",
            "step_executions": []
        });

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/v1/workflows/hierarchical/{workflow_id}/outcome"
                    ))
                    .method("POST")
                    .header("content-type", "application/json")
                    .extension(outcome_reporter())
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let metadata: serde_json::Value =
            sqlx::query_scalar("SELECT metadata FROM workflows WHERE id = $1")
                .bind(workflow_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(metadata["use_count"], 1);
        assert_eq!(metadata["success_count"], 1);
    }

    /// Give a bare test root the one thing the outcome route requires of a
    /// workflow besides its row: a STEP the reporter can read. One public
    /// level-2 claim at `plan_index` 0. These tests pin counters, atomicity
    /// and embedding, so they assert row counts, never step attribution.
    ///
    /// It used to attach a level-0 thesis; backlog c0ab097a (2) made a
    /// visible thesis no longer admit a reporter (only a step does), so a
    /// thesis-only root is now refused 404 to everyone.
    async fn attach_public_step(pool: &PgPool, workflow_id: uuid::Uuid) {
        // Inserted with its level rather than updated afterwards: the
        // route-layer write ratchet (`tests/viewer_route_table_lint.rs`) counts
        // an `UPDATE` of `claims` anywhere in this file.
        let content = format!("outcome test step {workflow_id}");
        let content_hash = epigraph_crypto::ContentHasher::hash(content.as_bytes());
        let step = sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO claims (content, content_hash, agent_id, truth_value, properties) \
             VALUES ($1, $2, $3, 0.5, jsonb_build_object('level', 2)) RETURNING id",
        )
        .bind(&content)
        .bind(content_hash.as_slice())
        .bind(ensure_system_agent(pool).await)
        .fetch_one(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, properties) \
             VALUES ($1, 'workflow', $2, 'claim', 'executes', jsonb_build_object('plan_index', 0))",
        )
        .bind(workflow_id)
        .bind(step)
        .execute(pool)
        .await
        .unwrap();
    }

    /// The agent every outcome-route test reports as ([`outcome_reporter`])
    /// and a second one ([`OUTCOME_REPORTER_OTHER`]), each with a personal
    /// group ([`seed_outcome_reporters`]): a reporter without authority over
    /// the workflow writes rows owned by its own group (migration 363), and one
    /// with no such group is refused.
    const OUTCOME_REPORTER: uuid::Uuid =
        uuid::Uuid::from_u128(0x0363_0000_0000_4000_8000_0000_0000_0001);
    const OUTCOME_REPORTER_OTHER: uuid::Uuid =
        uuid::Uuid::from_u128(0x0363_0000_0000_4000_8000_0000_0000_0002);

    /// Seed [`OUTCOME_REPORTER`] and [`OUTCOME_REPORTER_OTHER`] as agents with
    /// a personal group each (the shape `ensure_personal_group` writes), so
    /// `epigraph_writer_group()` names one for their stamped sessions.
    /// Idempotent. Returns their personal groups.
    async fn seed_outcome_reporters(pool: &PgPool) -> (uuid::Uuid, uuid::Uuid) {
        let mut groups = Vec::new();
        for agent in [OUTCOME_REPORTER, OUTCOME_REPORTER_OTHER] {
            let pk: Vec<u8> = agent.as_bytes().iter().copied().cycle().take(32).collect();
            sqlx::query(
                "INSERT INTO agents (id, public_key, agent_type) VALUES ($1, $2, 'system') \
                 ON CONFLICT (id) DO NOTHING",
            )
            .bind(agent)
            .bind(&pk)
            .execute(pool)
            .await
            .unwrap();
            let group: uuid::Uuid = sqlx::query_scalar(
                "INSERT INTO groups (display_name, did_key, public_key, kind, created_by_agent_id) \
                 VALUES ($1, 'did:epigraph:personal:' || $2::text, ''::bytea, 'personal', $2) \
                 ON CONFLICT (did_key) DO UPDATE SET updated_at = now() RETURNING id",
            )
            .bind(format!("outcome-reporter:{agent}"))
            .bind(agent)
            .fetch_one(pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
                 SELECT $1, $2, ''::bytea, 0, 'admin' WHERE NOT EXISTS ( \
                     SELECT 1 FROM group_memberships WHERE group_id = $1 AND agent_id = $2)",
            )
            .bind(group)
            .bind(agent)
            .execute(pool)
            .await
            .unwrap();
            groups.push(group);
        }
        (groups[0], groups[1])
    }

    /// The caller every outcome-route test reports as: [`OUTCOME_REPORTER`]'s
    /// token holding `claims:write`, the scope the route requires. It has no
    /// authority over the fixtures' workflows, so its rows are its own
    /// group's; the superuser test pool filters nothing, so these tests pin
    /// the counters / atomicity / embedding contract, not visibility (that is
    /// `tests/hierarchical_outcome_route_authority.rs`, on the app role).
    fn outcome_reporter() -> crate::middleware::bearer::AuthContext {
        outcome_reporter_as(OUTCOME_REPORTER)
    }

    fn outcome_reporter_as(agent: uuid::Uuid) -> crate::middleware::bearer::AuthContext {
        crate::middleware::bearer::AuthContext {
            client_id: uuid::Uuid::new_v4(),
            agent_id: Some(agent),
            owner_id: Some(agent),
            client_type: crate::middleware::ClientType::Agent,
            scopes: vec!["claims:write".to_string()],
            jti: uuid::Uuid::new_v4(),
            family_id: None,
            elevation_claim: None,
            elevation: None,
            admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
            delegated_by: None,
        }
    }

    /// A bare hierarchical root plus the outcome route alone (U033 fixtures).
    async fn outcome_fixture(pool: &PgPool, canonical_name: &str) -> (axum::Router, uuid::Uuid) {
        let workflow_id = uuid::Uuid::new_v4();
        epigraph_db::WorkflowRepository::insert_root(
            pool,
            workflow_id,
            canonical_name,
            0,
            "Test workflow for outcome atomicity.",
            None,
            serde_json::json!({}),
            epigraph_core::TenancyDecl::inherited(),
        )
        .await
        .unwrap();
        attach_public_step(pool, workflow_id).await;
        seed_outcome_reporters(pool).await;
        let state = scoped_test_state(pool).await;
        let app = axum::Router::new()
            .route(
                "/api/v1/workflows/hierarchical/:id/outcome",
                axum::routing::post(report_hierarchical_outcome),
            )
            .with_state(state);
        (app, workflow_id)
    }

    async fn post_outcome(
        app: axum::Router,
        workflow_id: uuid::Uuid,
        body: serde_json::Value,
    ) -> StatusCode {
        app.oneshot(
            Request::builder()
                .uri(format!(
                    "/api/v1/workflows/hierarchical/{workflow_id}/outcome"
                ))
                .method("POST")
                .header("content-type", "application/json")
                .extension(outcome_reporter())
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
    }

    fn two_step_body(quality: Option<f64>) -> serde_json::Value {
        serde_json::json!({
            "success": true,
            "outcome_details": "ok",
            "quality": quality,
            "step_executions": [
                {"step_index": 0, "planned": "Step A", "actual": "done", "deviated": false},
                {"step_index": 1, "planned": "Step B", "actual": "done", "deviated": false}
            ]
        })
    }

    async fn outcome_counters_and_rows(
        pool: &PgPool,
        workflow_id: uuid::Uuid,
    ) -> (serde_json::Value, i64) {
        let metadata: serde_json::Value =
            sqlx::query_scalar("SELECT metadata FROM workflows WHERE id = $1")
                .bind(workflow_id)
                .fetch_one(pool)
                .await
                .unwrap();
        let rows: i64 =
            sqlx::query_scalar("SELECT count(*) FROM behavioral_executions WHERE workflow_id = $1")
                .bind(workflow_id)
                .fetch_one(pool)
                .await
                .unwrap();
        (metadata, rows)
    }

    /// POST `body` as `auth`, answering the status and the JSON body.
    async fn post_outcome_as(
        app: axum::Router,
        workflow_id: uuid::Uuid,
        body: serde_json::Value,
        auth: crate::middleware::bearer::AuthContext,
    ) -> (StatusCode, serde_json::Value) {
        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/v1/workflows/hierarchical/{workflow_id}/outcome"
                    ))
                    .method("POST")
                    .header("content-type", "application/json")
                    .extension(auth)
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    /// Backlog 9928b61f, HTTP twin: a retry with the same `idempotency_key`
    /// from the same caller counts the run once and is answered with the
    /// first report (`idempotent_replay: true`, same `report_id`); the same
    /// key from ANOTHER caller is that caller's own report. `outcome_details`
    /// is stored. On the old code the retry moved `use_count` to 2.
    #[sqlx::test(migrations = "../../migrations")]
    async fn report_hierarchical_outcome_replays_a_retried_idempotency_key(pool: PgPool) {
        let (app, workflow_id) = outcome_fixture(&pool, "outcome-idempotent-http").await;
        let reporter = outcome_reporter();
        let mut body = two_step_body(None);
        body["idempotency_key"] = serde_json::json!("http-run-1");
        body["outcome_details"] = serde_json::json!("all gates green");

        let (status, first) =
            post_outcome_as(app.clone(), workflow_id, body.clone(), reporter.clone()).await;
        assert_eq!(status, StatusCode::OK, "{first}");
        assert_eq!(first["idempotent_replay"], serde_json::json!(false));
        let (status, retry) =
            post_outcome_as(app.clone(), workflow_id, body.clone(), reporter.clone()).await;
        assert_eq!(status, StatusCode::OK, "{retry}");
        assert_eq!(
            retry["idempotent_replay"],
            serde_json::json!(true),
            "{retry}"
        );
        assert_eq!(retry["report_id"], first["report_id"]);
        assert_eq!(retry["use_count"], serde_json::json!(1));
        let (metadata, rows) = outcome_counters_and_rows(&pool, workflow_id).await;
        assert_eq!(metadata["use_count"], 1, "{metadata}");
        assert_eq!(rows, 2, "the retry must write no step row");

        let (status, other) = post_outcome_as(
            app,
            workflow_id,
            body,
            outcome_reporter_as(OUTCOME_REPORTER_OTHER),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{other}");
        assert_eq!(
            other["idempotent_replay"],
            serde_json::json!(false),
            "another caller's key is its own report: {other}"
        );
        let (metadata, rows) = outcome_counters_and_rows(&pool, workflow_id).await;
        assert_eq!(metadata["use_count"], 2, "{metadata}");
        assert_eq!(rows, 4);

        let details: Vec<String> = sqlx::query_scalar(
            "SELECT outcome_details FROM workflow_outcome_reports WHERE workflow_id = $1",
        )
        .bind(workflow_id)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(details, vec!["all gates green", "all gates green"]);
    }

    /// Backlog 1b2a760b, HTTP twin (migration 363): the route decides the
    /// reporter's standing with the workflow-authority rule on the report's
    /// own transaction. A reader with no authority writes its report and step
    /// rows into its own group, not counted for promotion, and the recorded
    /// submitter is such a reader while it does not write the plan's owner
    /// group; seated as a writer of it, its rows keep the plan's pair and
    /// count. A reader with no group of its own is refused 403 with nothing
    /// written. The counters count every report.
    #[sqlx::test(migrations = "../../migrations")]
    async fn report_hierarchical_outcome_stamps_each_reporters_rows_by_its_standing(pool: PgPool) {
        let (app, workflow_id) = outcome_fixture(&pool, "outcome-standing-http").await;
        let (outsider_group, submitter_group) = seed_outcome_reporters(&pool).await;
        sqlx::query(
            "UPDATE workflows SET metadata = jsonb_build_object('epigraph_submitted_by', $2::text) \
             WHERE id = $1",
        )
        .bind(workflow_id)
        .bind(OUTCOME_REPORTER_OTHER)
        .execute(&pool)
        .await
        .unwrap();
        let (plan_owner, plan_visibility): (uuid::Uuid, String) =
            sqlx::query_as("SELECT owner_group_id, visibility::text FROM workflows WHERE id = $1")
                .bind(workflow_id)
                .fetch_one(&pool)
                .await
                .unwrap();

        let stamps = |details: &'static str| {
            let pool = pool.clone();
            async move {
                let rows: Vec<(uuid::Uuid, String, bool, bool)> = sqlx::query_as(
                    "SELECT r.owner_group_id, r.visibility::text, r.reporter_owned, \
                            r.counts_for_promotion \
                       FROM workflow_outcome_reports r WHERE r.outcome_details = $1 \
                     UNION ALL \
                     SELECT be.owner_group_id, be.visibility::text, be.reporter_owned, \
                            be.counts_for_promotion \
                       FROM behavioral_executions be WHERE be.goal_text = $1",
                )
                .bind(details)
                .fetch_all(&pool)
                .await
                .unwrap();
                rows
            }
        };

        let mut body = two_step_body(None);
        body["outcome_details"] = serde_json::json!("outsider run");
        body["goal_text"] = serde_json::json!("outsider run");
        let (status, json) =
            post_outcome_as(app.clone(), workflow_id, body, outcome_reporter()).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let outsider = (outsider_group, "group".to_string(), true, false);
        assert_eq!(
            stamps("outsider run").await,
            vec![outsider.clone(), outsider.clone(), outsider],
            "the report row and both step rows are the outsider's own group's"
        );

        // The recorded submitter, not a writer of the plan's owner group, is
        // an outsider: its rows are its own group's and do not count.
        let mut body = two_step_body(None);
        body["outcome_details"] = serde_json::json!("submitter run");
        body["goal_text"] = serde_json::json!("submitter run");
        let (status, json) = post_outcome_as(
            app.clone(),
            workflow_id,
            body,
            outcome_reporter_as(OUTCOME_REPORTER_OTHER),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let own = (submitter_group, "group".to_string(), true, false);
        assert_eq!(
            stamps("submitter run").await,
            vec![own.clone(), own.clone(), own],
            "the recorded submitter alone is no standing: its rows are its own and do not count"
        );

        // Seated as a writer of the plan's owner group, the same agent's
        // rows keep the plan's pair and count toward promotion.
        sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             VALUES ($1, $2, ''::bytea, 0, 'writer')",
        )
        .bind(plan_owner)
        .bind(OUTCOME_REPORTER_OTHER)
        .execute(&pool)
        .await
        .unwrap();
        let mut body = two_step_body(None);
        body["outcome_details"] = serde_json::json!("writer run");
        body["goal_text"] = serde_json::json!("writer run");
        let (status, json) = post_outcome_as(
            app.clone(),
            workflow_id,
            body,
            outcome_reporter_as(OUTCOME_REPORTER_OTHER),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let plan = (plan_owner, plan_visibility, false, true);
        assert_eq!(
            stamps("writer run").await,
            vec![plan.clone(), plan.clone(), plan],
            "an owner-group writer's rows keep the plan's pair and count toward promotion"
        );

        // A reader with no group of its own: refused before any row.
        let (status, json) = post_outcome_as(
            app,
            workflow_id,
            two_step_body(None),
            outcome_reporter_as(uuid::Uuid::new_v4()),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
        let (metadata, rows) = outcome_counters_and_rows(&pool, workflow_id).await;
        assert_eq!(metadata["use_count"], 3, "every report counted: {metadata}");
        assert_eq!(rows, 6, "the refused report wrote no step row");
    }

    /// Migration 363, the two arms the submitter / outsider test does not
    /// reach. A writer of the workflow's owner group (not its submitter)
    /// keeps the plan's pair and counts toward promotion. A live
    /// `claims:admin` grant keeps the plan's pair, counts, and writes exactly
    /// one `workflows.admin_write` audit row on the report's transaction; a
    /// replay of its key writes no second one.
    #[sqlx::test(migrations = "../../migrations")]
    async fn report_hierarchical_outcome_maps_the_writer_and_admin_arms(pool: PgPool) {
        let (app, workflow_id) = outcome_fixture(&pool, "outcome-arms-http").await;
        let (writer_group, _) = seed_outcome_reporters(&pool).await;
        // Submitted by OTHER and owned by REPORTER's group: REPORTER is
        // admitted through the owner-group writer arm.
        sqlx::query(
            "UPDATE workflows SET owner_group_id = $3, \
                    metadata = jsonb_build_object('epigraph_submitted_by', $2::text) \
             WHERE id = $1",
        )
        .bind(workflow_id)
        .bind(OUTCOME_REPORTER_OTHER)
        .bind(writer_group)
        .execute(&pool)
        .await
        .unwrap();
        let stamps = |details: &'static str| {
            let pool = pool.clone();
            async move {
                let rows: Vec<(uuid::Uuid, String, bool, bool)> = sqlx::query_as(
                    "SELECT r.owner_group_id, r.visibility::text, r.reporter_owned, \
                            r.counts_for_promotion \
                       FROM workflow_outcome_reports r WHERE r.outcome_details = $1 \
                     UNION ALL \
                     SELECT be.owner_group_id, be.visibility::text, be.reporter_owned, \
                            be.counts_for_promotion \
                       FROM behavioral_executions be WHERE be.goal_text = $1",
                )
                .bind(details)
                .fetch_all(&pool)
                .await
                .unwrap();
                rows
            }
        };

        let mut body = two_step_body(None);
        body["outcome_details"] = serde_json::json!("writer run");
        body["goal_text"] = serde_json::json!("writer run");
        let (status, json) =
            post_outcome_as(app.clone(), workflow_id, body, outcome_reporter()).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let plan = (writer_group, "public".to_string(), false, true);
        assert_eq!(
            stamps("writer run").await,
            vec![plan.clone(), plan.clone(), plan],
            "an owner-group writer keeps the plan's pair and counts"
        );

        let admin_agent = uuid::Uuid::new_v4();
        let mut admin = outcome_reporter_as(admin_agent);
        admin.scopes.push(CLAIMS_ADMIN.to_string());
        sqlx::query(
            "INSERT INTO agents (id, public_key, display_name) \
             VALUES ($1, decode(md5(random()::text) || md5(random()::text), 'hex'), \
                     'outcome admin')",
        )
        .bind(admin_agent)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                        granted_scopes, status, agent_id) \
             VALUES ($1, $2, 'outcome admin', 'human', ARRAY['claims:admin'], \
                     ARRAY['claims:admin'], 'active', $3)",
        )
        .bind(admin.client_id)
        .bind(format!("outcome-admin-{}", admin.client_id))
        .bind(admin_agent)
        .execute(&pool)
        .await
        .unwrap();
        let audits = || {
            let pool = pool.clone();
            async move {
                let n: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM security_events \
                      WHERE event_type = 'workflows.admin_write' AND agent_id = $1 \
                        AND details->>'action' = 'report_hierarchical_outcome'",
                )
                .bind(admin_agent)
                .fetch_one(&pool)
                .await
                .unwrap();
                n
            }
        };
        let mut body = two_step_body(None);
        body["outcome_details"] = serde_json::json!("admin run");
        body["goal_text"] = serde_json::json!("admin run");
        body["idempotency_key"] = serde_json::json!("admin-run-1");
        let (status, json) =
            post_outcome_as(app.clone(), workflow_id, body.clone(), admin.clone()).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let counted = (writer_group, "public".to_string(), false, true);
        assert_eq!(
            stamps("admin run").await,
            vec![counted.clone(), counted.clone(), counted],
            "the audited admin arm keeps the plan's pair and counts"
        );
        assert_eq!(audits().await, 1, "the admin's counting report is audited");
        let (status, json) = post_outcome_as(app, workflow_id, body, admin).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["idempotent_replay"], serde_json::json!(true), "{json}");
        assert_eq!(audits().await, 1, "a replay writes no second audit row");
    }

    /// Backlog 4a338576, HTTP twin: a report's `metrics` are stored on its
    /// row (migration 418); a metrics object the shared bounds refuse is 400
    /// before anything is written. On the old code the field was ignored:
    /// the row read NULL and the refused shapes counted a run.
    #[sqlx::test(migrations = "../../migrations")]
    async fn report_hierarchical_outcome_stores_metrics_and_refuses_malformed_ones(pool: PgPool) {
        let (app, workflow_id) = outcome_fixture(&pool, "outcome-metrics-http").await;
        for bad in [
            serde_json::json!({ "Bad-Key": 1 }),
            serde_json::json!({ "tokens": -1 }),
            serde_json::json!({ "tokens": 2e12 }),
        ] {
            let mut body = two_step_body(None);
            body["metrics"] = bad.clone();
            assert_eq!(
                post_outcome(app.clone(), workflow_id, body).await,
                StatusCode::BAD_REQUEST,
                "{bad}"
            );
        }
        let (metadata, rows) = outcome_counters_and_rows(&pool, workflow_id).await;
        assert!(metadata.get("use_count").is_none(), "{metadata}");
        assert_eq!(rows, 0);

        let mut body = two_step_body(None);
        body["metrics"] = serde_json::json!({ "weighted_tokens": 81234, "wall_s": 412.5 });
        assert_eq!(post_outcome(app, workflow_id, body).await, StatusCode::OK);
        let stored: Vec<Option<serde_json::Value>> = sqlx::query_scalar(
            "SELECT metrics FROM workflow_outcome_reports WHERE workflow_id = $1",
        )
        .bind(workflow_id)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(stored.len(), 1, "{stored:?}");
        let m = stored[0]
            .as_ref()
            .and_then(|m| m.as_object())
            .expect("stored");
        assert_eq!(m["weighted_tokens"].as_f64(), Some(81_234.0), "{m:?}");
        assert_eq!(m["wall_s"].as_f64(), Some(412.5), "{m:?}");
    }

    /// A blank key is refused 400 before anything is written.
    #[sqlx::test(migrations = "../../migrations")]
    async fn report_hierarchical_outcome_refuses_a_blank_idempotency_key(pool: PgPool) {
        let (app, workflow_id) = outcome_fixture(&pool, "outcome-blank-key-http").await;
        let mut body = two_step_body(None);
        body["idempotency_key"] = serde_json::json!("  ");
        assert_eq!(
            post_outcome(app, workflow_id, body).await,
            StatusCode::BAD_REQUEST
        );
        let (metadata, rows) = outcome_counters_and_rows(&pool, workflow_id).await;
        assert!(metadata.get("use_count").is_none(), "{metadata}");
        assert_eq!(rows, 0);
    }

    /// U033 / I229, HTTP twin: a step row the database refuses fails the
    /// whole report (5xx) and moves nothing. Real DB failure injection: a
    /// BEFORE INSERT trigger refusing only the second step. Before U033 the
    /// counters autocommitted first, step A landed, step B was logged and
    /// skipped, and the handler answered 200.
    #[sqlx::test(migrations = "../../migrations")]
    async fn report_hierarchical_outcome_is_all_or_nothing_when_a_step_row_fails(pool: PgPool) {
        let (app, workflow_id) = outcome_fixture(&pool, "outcome-atomic-http").await;
        // A SEQUENCE counts the step-row INSERTs the trigger saw: `nextval` is
        // not transactional, so the count survives the rollback and ties the
        // 500 to step B's refusal (the 500 body is redacted, so the error
        // text can no longer do that).
        sqlx::query("CREATE SEQUENCE u033_http_attempts")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "CREATE FUNCTION u033_http_fail() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN PERFORM nextval('u033_http_attempts'); \
             IF NEW.tool_pattern[1] = 'Step B' THEN RAISE EXCEPTION 'u033 injected'; END IF; \
             RETURN NEW; END $$",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "CREATE TRIGGER u033_http_fail BEFORE INSERT ON behavioral_executions \
             FOR EACH ROW EXECUTE FUNCTION u033_http_fail()",
        )
        .execute(&pool)
        .await
        .unwrap();

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/v1/workflows/hierarchical/{workflow_id}/outcome"
                    ))
                    .method("POST")
                    .header("content-type", "application/json")
                    .extension(outcome_reporter())
                    .body(Body::from(two_step_body(None).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        // Tie the 500 to the injected refusal of step B, so an unrelated
        // early error (begin, lookup) cannot satisfy this test: the trigger
        // saw BOTH step rows, and step B's always raises.
        let attempts: i64 = sqlx::query_scalar("SELECT last_value FROM u033_http_attempts")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            attempts, 2,
            "the 500 must come from step B's refused row, after step A's INSERT ran"
        );
        // And the 500 body does not carry the database's error text
        // (F-route-error-text-remainder).
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8_lossy(&body);
        assert!(
            !body.contains("u033 injected"),
            "the 500 body must not carry the database's error text: {body}"
        );
        let (metadata, rows) = outcome_counters_and_rows(&pool, workflow_id).await;
        assert!(
            metadata.get("use_count").is_none(),
            "counters must not move when a step row fails: {metadata}"
        );
        assert_eq!(rows, 0, "step A must roll back with step B");
    }

    /// U033 / I229, HTTP twin: an out-of-range `quality` is a 400 with no side
    /// effects, not a 200 whose step rows the CHECK silently refused.
    #[sqlx::test(migrations = "../../migrations")]
    async fn report_hierarchical_outcome_rejects_out_of_range_quality(pool: PgPool) {
        let (app, workflow_id) = outcome_fixture(&pool, "outcome-quality-http").await;
        for bad in [1.5_f64, -0.1] {
            let status = post_outcome(app.clone(), workflow_id, two_step_body(Some(bad))).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "quality {bad}");
        }
        let (metadata, rows) = outcome_counters_and_rows(&pool, workflow_id).await;
        assert!(
            metadata.get("use_count").is_none(),
            "a refused report must not move counters: {metadata}"
        );
        assert_eq!(rows, 0, "a refused report must write no step rows");

        // Positive control: the boundary value lands, both rows included.
        let status = post_outcome(app, workflow_id, two_step_body(Some(1.0))).await;
        assert_eq!(status, StatusCode::OK);
        let (metadata, rows) = outcome_counters_and_rows(&pool, workflow_id).await;
        assert_eq!(metadata["use_count"], 1);
        assert_eq!(rows, 2);
    }

    /// U033 / I229, HTTP twin of the MCP row-lock test: the route's counter
    /// read takes `FOR UPDATE`, so a report arriving while another
    /// transaction holds the `workflows` row waits and then increments the
    /// committed value. The holder writes `use_count = 5` and keeps its lock
    /// until the report is observed blocked in `pg_stat_activity`. Without
    /// the lock the route reads the stale row, blocks only at its UPDATE, and
    /// then overwrites the 5 with 1.
    #[sqlx::test(migrations = "../../migrations")]
    async fn report_hierarchical_outcome_waits_for_a_held_counter_row(pool: PgPool) {
        let (app, workflow_id) = outcome_fixture(&pool, "outcome-row-lock-http").await;
        let mut holder = pool.begin().await.unwrap();
        sqlx::query("SELECT metadata FROM workflows WHERE id = $1 FOR UPDATE")
            .bind(workflow_id)
            .execute(&mut *holder)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE workflows \
             SET metadata = jsonb_set(COALESCE(metadata, '{}'::jsonb), '{use_count}', '5') \
             WHERE id = $1",
        )
        .bind(workflow_id)
        .execute(&mut *holder)
        .await
        .unwrap();

        let report = tokio::spawn(post_outcome(app, workflow_id, two_step_body(None)));

        // Sync point: the report is blocked on the held row. Bounded by
        // iterations, not wall time.
        let mut blocked = false;
        for _ in 0..1000 {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity \
                 WHERE datname = current_database() AND wait_event_type = 'Lock'",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            if waiting > 0 {
                blocked = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            blocked,
            "the report never blocked on the held workflows row"
        );

        holder.commit().await.unwrap();
        assert_eq!(report.await.expect("join"), StatusCode::OK);
        let (metadata, rows) = outcome_counters_and_rows(&pool, workflow_id).await;
        assert_eq!(
            metadata["use_count"], 6,
            "the report must increment the committed 5, not overwrite it: {metadata}"
        );
        assert_eq!(rows, 2);
    }

    /// `outcome_fixture` with a deterministic `MockProvider` as the embedding
    /// service: the OpenAI boundary is the only thing stood in for.
    async fn embedding_outcome_fixture(
        pool: &PgPool,
        canonical_name: &str,
    ) -> (axum::Router, uuid::Uuid) {
        use epigraph_embeddings::{EmbeddingConfig, MockProvider};
        let workflow_id = uuid::Uuid::new_v4();
        epigraph_db::WorkflowRepository::insert_root(
            pool,
            workflow_id,
            canonical_name,
            0,
            "Test workflow for outcome goal embedding.",
            None,
            serde_json::json!({}),
            epigraph_core::TenancyDecl::inherited(),
        )
        .await
        .unwrap();
        attach_public_step(pool, workflow_id).await;
        seed_outcome_reporters(pool).await;
        let state = scoped_test_state(pool)
            .await
            .with_embedding_service(std::sync::Arc::new(MockProvider::new(
                EmbeddingConfig::openai(1536),
            )));
        let app = axum::Router::new()
            .route(
                "/api/v1/workflows/hierarchical/:id/outcome",
                axum::routing::post(report_hierarchical_outcome),
            )
            .with_state(state);
        (app, workflow_id)
    }

    async fn embedded_rows(pool: &PgPool, workflow_id: uuid::Uuid) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM behavioral_executions \
             WHERE workflow_id = $1 AND goal_embedding IS NOT NULL",
        )
        .bind(workflow_id)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    /// U033 / I229 part (4), HTTP twin: a real `goal_text` is embedded once
    /// and written on every step row, so the report feeds
    /// `behavioral_affinity_hierarchical`. Before U033 the route passed `None`
    /// and every row's `goal_embedding` was NULL.
    #[sqlx::test(migrations = "../../migrations")]
    async fn report_hierarchical_outcome_embeds_a_real_goal_on_every_step_row(pool: PgPool) {
        let (app, workflow_id) = embedding_outcome_fixture(&pool, "outcome-embed-http").await;
        let mut body = two_step_body(None);
        body["goal_text"] = serde_json::json!("Deploy with zero downtime");
        let status = post_outcome(app, workflow_id, body).await;
        assert_eq!(status, StatusCode::OK);
        let (_, rows) = outcome_counters_and_rows(&pool, workflow_id).await;
        assert_eq!(rows, 2, "both step rows land");
        assert_eq!(
            embedded_rows(&pool, workflow_id).await,
            2,
            "every step row carries the goal embedding"
        );
    }

    /// The other half of the route's goal filter: the `"hierarchical"`
    /// placeholder, blank text and an absent goal are not goals, and embedding
    /// them would make every such report "similar" to every other. The
    /// embedding service is configured, so a 0 here is the filter and nothing
    /// else (the positive twin above shows the same fixture does embed).
    #[sqlx::test(migrations = "../../migrations")]
    async fn report_hierarchical_outcome_does_not_embed_a_placeholder_or_blank_goal(pool: PgPool) {
        let (app, workflow_id) = embedding_outcome_fixture(&pool, "outcome-no-embed-http").await;
        for goal in [
            Some(serde_json::json!("hierarchical")),
            Some(serde_json::json!("   ")),
            None,
        ] {
            let mut body = two_step_body(None);
            if let Some(g) = goal {
                body["goal_text"] = g;
            }
            let status = post_outcome(app.clone(), workflow_id, body).await;
            assert_eq!(status, StatusCode::OK);
        }
        let (metadata, rows) = outcome_counters_and_rows(&pool, workflow_id).await;
        assert_eq!(metadata["use_count"], 3, "all three reports landed");
        assert_eq!(rows, 6);
        assert_eq!(
            embedded_rows(&pool, workflow_id).await,
            0,
            "no placeholder, blank or absent goal is embedded"
        );
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn report_hierarchical_outcome_404s_on_unknown_id(pool: PgPool) {
        let state = scoped_test_state(&pool).await;
        let app = axum::Router::new()
            .route(
                "/api/v1/workflows/hierarchical/:id/outcome",
                axum::routing::post(report_hierarchical_outcome),
            )
            .with_state(state);

        let body = serde_json::json!({"success": true, "outcome_details": "ok"});
        let unknown = uuid::Uuid::new_v4();

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/workflows/hierarchical/{unknown}/outcome"))
                    .method("POST")
                    .header("content-type", "application/json")
                    .extension(outcome_reporter())
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    /// Rebuild a connection URL for the database `pool` is connected to.
    ///
    /// `#[sqlx::test]` hands each arm a randomly-named private database but no
    /// URL, and [`scoped_test_state`] needs one to build its `ScopedPool`. Same
    /// move as `tests/viewer_fixture.rs::database_url_for` and
    /// `routes/edges.rs::tests::database_url_for`; duplicated because this is an
    /// in-crate `#[cfg(test)]` module and cannot reach the integration-test
    /// fixture. Without it the arm would seed the private database and the
    /// handler would read the SHARED one — a silent vacuous pass.
    async fn database_url_for(pool: &PgPool) -> String {
        let db: String = sqlx::query_scalar("SELECT current_database()")
            .fetch_one(pool)
            .await
            .expect("current_database()");
        let base = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
        // Strip the query string before touching the path, or `?sslmode=require`
        // would be mistaken for part of the database name.
        let (authority, query) = match base.split_once('?') {
            Some((a, q)) => (a, Some(q)),
            None => (base.as_str(), None),
        };
        let prefix = authority
            .trim_end_matches('/')
            .rsplit_once('/')
            .expect("DATABASE_URL must carry a database path")
            .0;
        match query {
            Some(q) => format!("{prefix}/{db}?{q}"),
            None => format!("{prefix}/{db}"),
        }
    }

    /// An `AppState` whose `scoped` pool is populated.
    ///
    /// Conversion shard 7 moved `find_workflow_hierarchical` onto
    /// [`AppState::read_as`], which HARD-REFUSES a state whose `scoped` is
    /// `None` — that refusal is the fail-closed behaviour the conversion exists
    /// to establish, not an inconvenience to route around. [`test_state`] above
    /// calls `AppState::with_db`, which leaves `scoped: None`, so the arm below
    /// would have started answering 500.
    ///
    /// THIS IS NOT A CONVERSION CONTROL. `with_scoped_pool` sets
    /// `db_pool = scoped.inner().clone()`, so the converted and the unconverted
    /// spellings read the SAME pool here and reverting the handler to
    /// `&state.db_pool` changes not one observable row in the arm below. The
    /// instrument that DOES observe it is
    /// `crates/epigraph-api/tests/split_state/mod.rs::split_state`,
    /// which gives `db_pool` a separate downgraded pool.
    ///
    /// `DATABASE_URL` is read again rather than taken from `state.db_pool` on
    /// purpose: `no_unscoped_pool.rs`'s scanner does not cut `#[cfg(test)]` and
    /// its `SCAN_ROOT` is `crates/epigraph-api/src`, so a `state.db_pool`
    /// written in this helper would count as an unconverted site and silently
    /// re-raise the row this shard just lowered.
    ///
    /// [`AppState::read_as`]: crate::AppState::read_as
    async fn scoped_test_state(pool: &PgPool) -> AppState {
        let url = database_url_for(pool).await;
        let scoped = epigraph_db::ScopedPool::connect(&url, epigraph_db::SessionGucMode::Session)
            .await
            .expect("connect a scoped pool");
        AppState::with_scoped_pool(scoped, ApiConfig::default()).with_dev_jwt_fallback()
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn find_workflow_hierarchical_returns_match(pool: PgPool) {
        // Seed a hierarchical workflow.
        let workflow_id = uuid::Uuid::new_v4();
        let canonical = "search-e2e-test";
        epigraph_db::WorkflowRepository::insert_root(
            &pool,
            workflow_id,
            canonical,
            0,
            "A workflow for end-to-end search testing.",
            None,
            serde_json::json!({}),
            epigraph_core::TenancyDecl::inherited(),
        )
        .await
        .unwrap();

        let state = scoped_test_state(&pool).await;
        let app = axum::Router::new()
            .route(
                "/api/v1/workflows/hierarchical/search",
                axum::routing::get(find_workflow_hierarchical),
            )
            .layer(axum::Extension(test_auth()))
            .with_state(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/v1/workflows/hierarchical/search?q={canonical}"
                    ))
                    .method("GET")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();

        assert!(body["total"].as_u64().unwrap_or(0) >= 1);
        let found = body["workflows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["canonical_name"].as_str() == Some(canonical));
        assert!(
            found,
            "expected to find the seeded canonical_name in results"
        );
    }

    /// Migration 105's personal-group refusal, wrapped by the executor, is a
    /// 403 on the workflow-ingest and step routes; every other executor failure
    /// stays a 500 (batch F review).
    #[test]
    fn a_personal_group_refusal_from_the_executor_is_a_403() {
        use epigraph_ingest_executor::{IngestExecutorError as X, StepOpError as S};
        let revoked = || epigraph_db::DbError::MembershipRevoked {
            message: "agent a holds only REVOKED membership(s) of its personal group g".into(),
        };
        assert!(matches!(
            workflow_ingest_error(X::Repository(revoked())),
            ApiError::Forbidden { .. }
        ));
        assert!(matches!(
            workflow_ingest_error(X::AgentCreation("preflight".into())),
            ApiError::InternalError { .. }
        ));
        assert!(matches!(
            workflow_ingest_error(X::Repository(epigraph_db::bulk_claims_refusal())),
            ApiError::Conflict { reason } if reason == epigraph_db::BULK_CLAIMS_RETRY
        ));
        assert!(matches!(
            map_step_err(S::Repo(revoked())),
            ApiError::Forbidden { .. }
        ));
        assert!(matches!(
            map_step_err(S::Executor(X::Repository(revoked()))),
            ApiError::Forbidden { .. }
        ));
        assert!(matches!(
            map_step_err(S::Executor(X::AgentCreation("preflight".into()))),
            ApiError::InternalError { .. }
        ));
    }

    /// A plan definer's refusal of what the payload asks for (`WFO08`) is a 400
    /// with the refusal's own text at both step mapping sites, repo and
    /// executor.
    #[tokio::test]
    async fn a_plan_shape_refusal_of_a_step_is_a_400_with_its_text() {
        use epigraph_ingest_executor::{IngestExecutorError as X, StepOpError as S};
        let refused = |message: &str| epigraph_db::DbError::Refused {
            kind: epigraph_db::RefusalKind::Input,
            message: message.to_string(),
        };
        let shape = "WFO08: the relationship is not one a workflow edit writes; use supports";
        for (site, e) in [
            ("repo", S::Repo(refused(shape))),
            ("executor", S::Executor(X::Repository(refused(shape)))),
        ] {
            let (status, body) = rendered(map_step_err(e)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{site}: {body}");
            assert!(body.to_string().contains(shape), "{site}: {body}");
        }
    }

    /// Over HTTP the ingest records its caller as submitter (provenance), and
    /// `POST /api/v1/workflows/steps` then refuses a caller that does not
    /// write the workflow's owner group (403, nothing written). The MCP twin
    /// is `epigraph-mcp/tests/workflow_caller_authority.rs`. Load-bearing:
    /// with `require_api_workflow_authority` a no-op the stranger's step
    /// lands and the 403 assertion fails.
    #[sqlx::test(migrations = "../../migrations")]
    async fn workflow_steps_refuse_a_caller_outside_the_owner_group(pool: PgPool) {
        use axum::routing::post;
        let state = scoped_test_state(&pool).await;
        let owner = registered_auth(&pool).await;
        let stranger = test_auth();
        let router_as = |auth: crate::middleware::bearer::AuthContext| {
            axum::Router::new()
                .route("/api/v1/workflows/ingest", post(ingest_workflow))
                .route("/api/v1/workflows/steps", post(add_step))
                .layer(axum::Extension(auth))
                .with_state(state.clone())
        };
        let post_json = |uri: &str, body: serde_json::Value| {
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("Content-Type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap()
        };

        let resp = router_as(owner.clone())
            .oneshot(post_json(
                "/api/v1/workflows/ingest",
                ingest_payload("h3-http-owned"),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let recorded: Option<String> = sqlx::query_scalar(
            "SELECT metadata->>'epigraph_submitted_by' FROM workflows \
              WHERE canonical_name = 'h3-http-owned'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(recorded, owner.agent_id.map(|a| a.to_string()));

        // Counted through the workflow's `executes` edges, not a `claims`
        // content read: the route layer may not select claim content inline
        // (`viewer_route_table_lint`), its test module included.
        let executes_sql = "SELECT count(*) FROM edges e JOIN workflows w ON w.id = e.source_id \
                            WHERE w.canonical_name = 'h3-http-owned' AND e.relationship = 'executes'";
        let before: i64 = sqlx::query_scalar(executes_sql)
            .fetch_one(&pool)
            .await
            .unwrap();
        let step = serde_json::json!({
            "canonical_name": "h3-http-owned",
            "step_text": "a stranger's step",
        });
        let resp = router_as(stranger)
            .oneshot(post_json("/api/v1/workflows/steps", step.clone()))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let after: i64 = sqlx::query_scalar(executes_sql)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(after, before, "nothing written");

        let resp = router_as(owner)
            .oneshot(post_json(
                "/api/v1/workflows/steps",
                serde_json::json!({"canonical_name": "h3-http-owned", "step_text": "the owner's step"}),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "the submitter adds a step");
    }

    /// Batch H-b review, the HTTP twin of the MCP lineage-takeover and
    /// admin-arm findings: a stranger's `generation + 1` ingest with NO parent
    /// is refused (it used to record the stranger as submitter), a
    /// `claims:admin` token whose client record grants nothing is refused on
    /// the step route (it used to pass on the scope alone), and a live grant is
    /// admitted with one `workflows.admin_write` audit row.
    #[sqlx::test(migrations = "../../migrations")]
    async fn workflow_lineage_and_admin_arm_are_checked_over_http(pool: PgPool) {
        use axum::routing::post;
        let state = scoped_test_state(&pool).await;
        let owner = registered_auth(&pool).await;
        let stranger = test_auth();
        let router_as = |auth: crate::middleware::bearer::AuthContext| {
            axum::Router::new()
                .route("/api/v1/workflows/ingest", post(ingest_workflow))
                .route("/api/v1/workflows/steps", post(add_step))
                .layer(axum::Extension(auth))
                .with_state(state.clone())
        };
        let post_json = |uri: &str, body: serde_json::Value| {
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("Content-Type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap()
        };
        let resp = router_as(owner.clone())
            .oneshot(post_json(
                "/api/v1/workflows/ingest",
                public_payload(&pool, owner.agent_id.unwrap(), "h3-http-lineage").await,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let mut hijack = ingest_payload("h3-http-lineage");
        hijack["source"]["generation"] = serde_json::json!(1);
        hijack["phases"][0]["summary"] = serde_json::json!("the stranger's generation");
        let resp = router_as(stranger)
            .oneshot(post_json("/api/v1/workflows/ingest", hijack))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "a parentless new generation of another caller's lineage"
        );
        let generations: Vec<(i32, Option<String>)> = sqlx::query_as(
            "SELECT generation, metadata->>'epigraph_submitted_by' FROM workflows \
              WHERE canonical_name = 'h3-http-lineage' ORDER BY generation",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            generations,
            vec![(0, owner.agent_id.map(|a| a.to_string()))],
            "nothing written"
        );

        let executes_sql = "SELECT count(*) FROM edges e JOIN workflows w ON w.id = e.source_id \
                            WHERE w.canonical_name = 'h3-http-lineage' AND e.relationship = 'executes'";
        let audits_sql = "SELECT count(*) FROM security_events \
                          WHERE event_type = 'workflows.admin_write' AND agent_id = $1";
        let before: i64 = sqlx::query_scalar(executes_sql)
            .fetch_one(&pool)
            .await
            .unwrap();
        let mut admin = test_auth();
        admin.scopes.push(CLAIMS_ADMIN.to_string());
        let admin_agent = admin.agent_id.unwrap();
        let resp = router_as(admin.clone())
            .oneshot(post_json(
                "/api/v1/workflows/steps",
                serde_json::json!({"canonical_name": "h3-http-lineage", "step_text": "a grantless admin's step"}),
            ))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "claims:admin in the token alone is not the audited admin path"
        );
        let after: i64 = sqlx::query_scalar(executes_sql)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(after, before, "nothing written");

        // The same token once its client record grants claims:admin.
        sqlx::query(
            "INSERT INTO agents (id, public_key, display_name) \
             VALUES ($1, decode(md5(random()::text) || md5(random()::text), 'hex'), 'h3 http admin')",
        )
        .bind(admin_agent)
        .execute(&pool)
        .await
        .unwrap();
        provision_personal_group(&pool, admin_agent).await;
        sqlx::query(
            "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                        granted_scopes, status, agent_id) \
             VALUES ($1, $2, 'h3 http admin', 'human', ARRAY['claims:admin'], \
                     ARRAY['claims:admin'], 'active', $3)",
        )
        .bind(admin.client_id)
        .bind(format!("h3-http-admin-{}", admin.client_id))
        .bind(admin_agent)
        .execute(&pool)
        .await
        .unwrap();
        let resp = router_as(admin)
            .oneshot(post_json(
                "/api/v1/workflows/steps",
                serde_json::json!({"canonical_name": "h3-http-lineage", "step_text": "an audited admin's step"}),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "a live grant is admitted");
        let audits: i64 = sqlx::query_scalar(audits_sql)
            .bind(admin_agent)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(audits, 1, "and the admin write is audited");
    }

    /// U005 (backlog 84b2a98d), the HTTP twin of
    /// `epigraph-mcp/tests/workflow_caller_authority.rs`: a workflow with no
    /// recorded submitter (every workflow written before batch H-b) is gated
    /// like every other row. A `claims:write` stranger, which does not write the
    /// row's owner group, is refused on the step routes and on a new
    /// generation (403, nothing written); a live `claims:admin` grant is
    /// admitted and audited with `"submitter": null`; the agent that ingested
    /// it, which writes the row's owner group, is admitted through the
    /// owner-group writer arm. Before U005 the stranger's step and generation
    /// landed behind a WARN.
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_legacy_workflow_is_refused_to_a_stranger_over_http(pool: PgPool) {
        use axum::routing::post;
        let state = scoped_test_state(&pool).await;
        let ingester = registered_auth(&pool).await;
        // A registered agent with its own group: the step routes write as the
        // caller, so a principal with no writable group at all is refused
        // before the gate; this one reaches the gate, which is what is pinned.
        let stranger = registered_auth(&pool).await;
        let router_as = |auth: crate::middleware::bearer::AuthContext| {
            axum::Router::new()
                .route("/api/v1/workflows/ingest", post(ingest_workflow))
                .route("/api/v1/workflows/steps", post(add_step))
                .route("/api/v1/workflows/steps/delete", post(delete_step))
                .layer(axum::Extension(auth))
                .with_state(state.clone())
        };
        let post_json = |uri: &str, body: serde_json::Value| {
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("Content-Type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap()
        };
        let resp = router_as(ingester.clone())
            .oneshot(post_json(
                "/api/v1/workflows/ingest",
                public_payload(&pool, ingester.agent_id.unwrap(), "h3-http-legacy").await,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        // The shape of every workflow written before batch H-b.
        sqlx::query(
            "UPDATE workflows SET metadata = metadata - 'epigraph_submitted_by' \
              WHERE canonical_name = 'h3-http-legacy'",
        )
        .execute(&pool)
        .await
        .unwrap();

        let executes_sql = "SELECT count(*) FROM edges e JOIN workflows w ON w.id = e.source_id \
                            WHERE w.canonical_name = 'h3-http-legacy' AND e.relationship = 'executes'";
        let before: i64 = sqlx::query_scalar(executes_sql)
            .fetch_one(&pool)
            .await
            .unwrap();
        for (who, auth) in [("a stranger", stranger.clone())] {
            let resp = router_as(auth)
                .oneshot(post_json(
                    "/api/v1/workflows/steps",
                    serde_json::json!({"canonical_name": "h3-http-legacy", "step_text": format!("{who}'s step")}),
                ))
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "{who}: a legacy workflow is platform corpus"
            );
            let body =
                String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes())
                    .to_string();
            assert!(
                body.contains("of the workflow's owner group"),
                "{who}: {body}"
            );
            let after: i64 = sqlx::query_scalar(executes_sql)
                .fetch_one(&pool)
                .await
                .unwrap();
            assert_eq!(after, before, "{who}: nothing written");
        }

        // The delete route: refused for the same reason, the step's truth
        // untouched (main drove it to 0.05 behind the WARN).
        let lineage: Uuid = sqlx::query_scalar(
            "SELECT c.step_lineage_id FROM claims c JOIN edges e ON e.target_id = c.id \
               JOIN workflows w ON w.id = e.source_id \
              WHERE w.canonical_name = 'h3-http-legacy' AND c.step_lineage_id IS NOT NULL \
              LIMIT 1",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let truths_sql = "SELECT truth_value FROM claims WHERE step_lineage_id = $1 ORDER BY id";
        let truths: Vec<f64> = sqlx::query_scalar(truths_sql)
            .bind(lineage)
            .fetch_all(&pool)
            .await
            .unwrap();
        let resp = router_as(stranger.clone())
            .oneshot(post_json(
                "/api/v1/workflows/steps/delete",
                serde_json::json!({"canonical_name": "h3-http-legacy", "step_lineage_id": lineage}),
            ))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "a stranger's delete on a legacy workflow"
        );
        let body = String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes())
            .to_string();
        assert!(
            body.contains("a live admin of the workflow's owner group"),
            "delete: {body}"
        );
        let truths_after: Vec<f64> = sqlx::query_scalar(truths_sql)
            .bind(lineage)
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(
            truths_after, truths,
            "delete: the step's truth is untouched"
        );

        let mut next = ingest_payload("h3-http-legacy");
        next["source"]["generation"] = serde_json::json!(1);
        next["phases"][0]["summary"] = serde_json::json!("a stranger's generation");
        let resp = router_as(stranger)
            .oneshot(post_json("/api/v1/workflows/ingest", next))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "a new generation of a legacy lineage"
        );
        let body = String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes())
            .to_string();
        assert!(
            body.contains("of the workflow's owner group"),
            "generation 1 is refused by the workflow gate, not another 403: {body}"
        );
        let generations: Vec<(i32, Option<String>)> = sqlx::query_as(
            "SELECT generation, metadata->>'epigraph_submitted_by' FROM workflows \
              WHERE canonical_name = 'h3-http-legacy' ORDER BY generation",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(generations, vec![(0, None)], "nothing written");

        // CALIBRATION: the audited admin arm admits, and records no submitter.
        let mut admin = test_auth();
        admin.scopes.push(CLAIMS_ADMIN.to_string());
        let admin_agent = admin.agent_id.unwrap();
        // A registered agent with its own group from the start, so the
        // grantless call below reaches the gate (the step routes write as the
        // caller and refuse a principal with no writable group first).
        sqlx::query(
            "INSERT INTO agents (id, public_key, display_name) \
             VALUES ($1, decode(md5(random()::text) || md5(random()::text), 'hex'), 'u005 http admin')",
        )
        .bind(admin_agent)
        .execute(&pool)
        .await
        .unwrap();
        provision_personal_group(&pool, admin_agent).await;
        let audits_sql = "SELECT count(*) FROM security_events \
                          WHERE event_type = 'workflows.admin_write' AND agent_id = $1";

        // claims:admin in the token alone, before its client record grants it:
        // the audited admin arm refuses it ADM02 (not a silent "no admin"),
        // naming the legacy workflow, and nothing is written or audited.
        let resp = router_as(admin.clone())
            .oneshot(post_json(
                "/api/v1/workflows/steps",
                serde_json::json!({"canonical_name": "h3-http-legacy", "step_text": "a grantless admin's step"}),
            ))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "claims:admin in the token alone does not admit a legacy workflow"
        );
        let body = String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes())
            .to_string();
        assert!(body.contains("ADM02"), "grantless admin: {body}");
        let legacy_id: Uuid =
            sqlx::query_scalar("SELECT id FROM workflows WHERE canonical_name = 'h3-http-legacy'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(
            body.contains(&format!("workflow {legacy_id}")),
            "grantless admin: the refusal names the workflow: {body}"
        );
        let after: i64 = sqlx::query_scalar(executes_sql)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(after, before, "grantless admin: nothing written");
        let audits: i64 = sqlx::query_scalar(audits_sql)
            .bind(admin_agent)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(audits, 0, "grantless admin: nothing audited");

        sqlx::query(
            "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                        granted_scopes, status, agent_id) \
             VALUES ($1, $2, 'u005 http admin', 'human', ARRAY['claims:admin'], \
                     ARRAY['claims:admin'], 'active', $3)",
        )
        .bind(admin.client_id)
        .bind(format!("u005-http-admin-{}", admin.client_id))
        .bind(admin_agent)
        .execute(&pool)
        .await
        .unwrap();
        let resp = router_as(admin)
            .oneshot(post_json(
                "/api/v1/workflows/steps",
                serde_json::json!({"canonical_name": "h3-http-legacy", "step_text": "an audited admin's step"}),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "a live grant is admitted");
        let after: i64 = sqlx::query_scalar(executes_sql)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(after, before + 1);
        let submitter_kinds: Vec<(Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT jsonb_typeof(details->'submitter'), details->>'transport' \
               FROM security_events \
              WHERE event_type = 'workflows.admin_write' AND agent_id = $1",
        )
        .bind(admin_agent)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            submitter_kinds,
            vec![(Some("null".to_string()), Some("http".to_string()))],
            "one audit row, \"submitter\": null, stating its transport"
        );

        // The ingester writes the row's owner group: admitted through the
        // owner-group writer arm, recorded as such.
        let resp = router_as(ingester)
            .oneshot(post_json(
                "/api/v1/workflows/steps",
                serde_json::json!({"canonical_name": "h3-http-legacy", "step_text": "the ingester's step"}),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "a writer of the owner group");
        let arm: Option<String> = sqlx::query_scalar(
            "SELECT details->>'arm' FROM security_events \
              WHERE event_type = 'workflows.caller_write' AND details->>'action' = 'add_step'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(arm.as_deref(), Some("owner_group_writer"));
    }

    /// An agent row, and (when `client_type` is given) an ACTIVE OAuth client
    /// of that type for it; returns `(agent, client)`.
    async fn seed_bound_agent(pool: &PgPool, label: &str, client_type: &str) -> (Uuid, Uuid) {
        let agent: Uuid = sqlx::query_scalar(
            "INSERT INTO agents (public_key, display_name) \
             VALUES (decode(md5(random()::text) || md5(random()::text), 'hex'), $1) RETURNING id",
        )
        .bind(label)
        .fetch_one(pool)
        .await
        .unwrap();
        let client: Uuid = sqlx::query_scalar(
            "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, \
                                        status, agent_id, legal_entity_name, legal_contact_email) \
             VALUES ($1, $2, $3, ARRAY['claims:write'], 'active', $4, \
                     'Fixture Org', 'fixture@example.invalid') RETURNING id",
        )
        .bind(format!("{label}-{agent}"))
        .bind(label)
        .bind(client_type)
        .bind(agent)
        .fetch_one(pool)
        .await
        .unwrap();
        provision_personal_group(pool, agent).await;
        (agent, client)
    }

    /// A registered human operator (migration 122 section 1c).
    async fn seed_human_operator(pool: &PgPool, label: &str) -> (Uuid, Uuid) {
        let (agent, client) = seed_bound_agent(pool, label, "human").await;
        sqlx::query(
            "INSERT INTO human_operators (agent_id, client_id, reason) VALUES ($1, $2, 'test')",
        )
        .bind(agent)
        .bind(client)
        .execute(pool)
        .await
        .unwrap();
        (agent, client)
    }

    /// The agent of a service client ALLOWLISTED for `operator` (migration
    /// 149, arm (c)), through the real maintenance definer.
    async fn seed_allowlisted_agent(pool: &PgPool, operator: Uuid, label: &str) -> (Uuid, Uuid) {
        use sqlx::Executor;
        let (agent, client) = seed_bound_agent(pool, label, "service").await;
        let mut conn = pool.acquire().await.unwrap();
        conn.execute("SET SESSION AUTHORIZATION epigraph_maintenance")
            .await
            .unwrap();
        let binding: Option<String> = sqlx::query_scalar(
            "SELECT effective_binding \
               FROM public.epigraph_allow_author_binding_client($1, $2, 'test')",
        )
        .bind(client)
        .bind(operator)
        .fetch_one(&mut *conn)
        .await
        .unwrap();
        conn.execute("RESET SESSION AUTHORIZATION").await.unwrap();
        assert_eq!(
            binding.as_deref(),
            Some(epigraph_db::CLIENT_ALLOWLIST_BINDING),
            "calibration: {label} is allowlisted"
        );
        (agent, client)
    }

    /// Over HTTP (the MCP twin is
    /// `epigraph-mcp/tests/workflow_write_provenance.rs`): on a workflow whose
    /// recorded submitter is the human H, an agent bound to H (an allowlisted
    /// client of H, the shape a host's shared credential takes) is REFUSED 403
    /// with nothing written and no provenance row, and so is H while it does
    /// not write the workflow's owner group. Seated as a writer of that group,
    /// H is admitted through the owner-group arm with one
    /// `workflows.caller_write` row naming it.
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_bound_agent_and_the_submitting_human_need_a_writer_of_the_owner_group_over_http(
        pool: PgPool,
    ) {
        use axum::routing::post;
        let state = scoped_test_state(&pool).await;
        let router_as = |auth: crate::middleware::bearer::AuthContext| {
            axum::Router::new()
                .route("/api/v1/workflows/ingest", post(ingest_workflow))
                .route("/api/v1/workflows/steps", post(add_step))
                .layer(axum::Extension(auth))
                .with_state(state.clone())
        };
        let post_json = |uri: &str, body: serde_json::Value| {
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("Content-Type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap()
        };
        let as_agent = |agent: Uuid, client: Uuid| {
            let mut a = test_auth();
            a.client_id = client;
            a.owner_id = Some(client);
            a.agent_id = Some(agent);
            a
        };
        let (h, h_client) = seed_human_operator(&pool, "h3-la-human").await;
        let (agent, client) = seed_allowlisted_agent(&pool, h, "h3-la-agent").await;
        let authored_sql = "SELECT source_id FROM edges \
                            WHERE relationship = 'AUTHORED' AND source_type = 'agent' \
                              AND target_type = 'claim' AND target_id = $1";
        let authored_total = "SELECT count(*) FROM edges WHERE relationship = 'AUTHORED'";

        let ingester = registered_auth(&pool).await;
        let resp = router_as(ingester.clone())
            .oneshot(post_json(
                "/api/v1/workflows/ingest",
                public_payload(&pool, ingester.agent_id.unwrap(), "h3-http-linked").await,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let wf: Uuid = sqlx::query_scalar(
            "UPDATE workflows \
                SET metadata = jsonb_set(metadata, '{epigraph_submitted_by}', to_jsonb($1::text)) \
              WHERE canonical_name = 'h3-http-linked' RETURNING id",
        )
        .bind(h)
        .fetch_one(&pool)
        .await
        .unwrap();
        // Authorship of what the ingest created: one AUTHORED edge from the
        // ingesting principal per executed claim (all new in this database).
        let executed: Vec<Uuid> = sqlx::query_scalar(
            "SELECT target_id FROM edges WHERE source_id = $1 AND relationship = 'executes'",
        )
        .bind(wf)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert!(!executed.is_empty());
        for c in &executed {
            let sources: Vec<Uuid> = sqlx::query_scalar(authored_sql)
                .bind(c)
                .fetch_all(&pool)
                .await
                .unwrap();
            assert_eq!(sources, vec![ingester.agent_id.unwrap()], "claim {c}");
        }
        let authored_before: i64 = sqlx::query_scalar(authored_total)
            .fetch_one(&pool)
            .await
            .unwrap();
        let executes_sql = "SELECT count(*) FROM edges e JOIN workflows w ON w.id = e.source_id \
                            WHERE w.canonical_name = 'h3-http-linked' AND e.relationship = 'executes'";
        let provenance_sql = "SELECT agent_id, details FROM security_events \
                              WHERE event_type = 'workflows.caller_write' \
                                AND details->>'workflow_id' = $1::text";
        let before: i64 = sqlx::query_scalar(executes_sql)
            .fetch_one(&pool)
            .await
            .unwrap();

        let resp = router_as(as_agent(agent, client))
            .oneshot(post_json(
                "/api/v1/workflows/steps",
                serde_json::json!({"canonical_name": "h3-http-linked", "step_text": "H's agent's step"}),
            ))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "an agent bound to the submitting human is not admitted over HTTP"
        );
        let mid: i64 = sqlx::query_scalar(executes_sql)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(mid, before, "nothing written");
        let rows: Vec<(Option<Uuid>, serde_json::Value)> = sqlx::query_as(provenance_sql)
            .bind(wf)
            .fetch_all(&pool)
            .await
            .unwrap();
        assert!(rows.is_empty(), "no provenance for a refusal: {rows:?}");
        let authored_mid: i64 = sqlx::query_scalar(authored_total)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            authored_mid, authored_before,
            "no AUTHORED edge for a refusal"
        );

        // The recorded submitter alone is no authority.
        let auth = as_agent(h, h_client);
        let resp = router_as(auth.clone())
            .oneshot(post_json(
                "/api/v1/workflows/steps",
                serde_json::json!({"canonical_name": "h3-http-linked", "step_text": "H's refused step"}),
            ))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "the submitting human does not write the owner group"
        );
        let refused: i64 = sqlx::query_scalar(executes_sql)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(refused, before, "nothing written");

        // CALIBRATION: seated as a writer of the workflow's owner group, H is
        // admitted.
        sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             SELECT owner_group_id, $2, ''::bytea, 0, 'writer' FROM workflows WHERE id = $1",
        )
        .bind(wf)
        .bind(h)
        .execute(&pool)
        .await
        .unwrap();
        let resp = router_as(auth.clone())
            .oneshot(post_json(
                "/api/v1/workflows/steps",
                serde_json::json!({"canonical_name": "h3-http-linked", "step_text": "H's own step"}),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "a writer of the owner group");
        let step = parse_body(resp).await["step_claim_id"]
            .as_str()
            .unwrap()
            .to_string();
        let after: i64 = sqlx::query_scalar(executes_sql)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(after, before + 1);
        let stamp: Uuid = sqlx::query_scalar("SELECT agent_id FROM claims WHERE id = $1::uuid")
            .bind(&step)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            stamp, h,
            "the step is authored by the caller (workflow writes are made as the caller)"
        );
        let sources: Vec<Uuid> = sqlx::query_scalar(authored_sql)
            .bind(Uuid::parse_str(&step).unwrap())
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(
            sources,
            vec![h],
            "one AUTHORED edge from the acting principal"
        );
        let rows: Vec<(Option<Uuid>, serde_json::Value)> = sqlx::query_as(provenance_sql)
            .bind(wf)
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1, "{rows:?}");
        let (row_agent, d) = &rows[0];
        assert_eq!(
            *row_agent,
            Some(stamp),
            "attributed to the session's system stamp"
        );
        assert_eq!(d["action"], "add_step");
        assert_eq!(d["submitter"], h.to_string());
        assert_eq!(d["arm"], "owner_group_writer");
        assert_eq!(d["acting_agent"], h.to_string());
        assert_eq!(d["operator"], serde_json::Value::Null);
        assert_eq!(d["client_id"], h_client.to_string());
        assert_eq!(d["token_jti"], auth.jti.to_string());
        assert_eq!(d["transport"], "http", "the row states its transport");
        assert_eq!(d["write"]["step_claim_id"], step.as_str());
    }
}
