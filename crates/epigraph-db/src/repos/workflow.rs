//! Repository for workflow claim operations.
//!
//! Workflows are claims labeled with 'workflow' that represent
//! reusable research procedures with variant lineages.

use std::collections::{HashMap, HashSet};

use sqlx::PgPool;
use uuid::Uuid;

use crate::errors::DbError;
use crate::repos::claim::{ClaimRepository, LineageHead};
use crate::repos::embedding_space::StoredSpace;
use crate::repos::vector_scan::{
    begin_bounded_scan, begin_exact_vector_scan, begin_iterative_ivfflat, exact_retry_or_first_pass,
};
use crate::repos::workflow_portability::{
    self, portability_predicate, PortabilityFilter, StoredPortability,
};

/// Workflow recall result (semantic or text search).
#[derive(Debug, Clone, serde::Serialize)]
pub struct WorkflowRecallResult {
    pub claim_id: Uuid,
    pub content: String,
    pub truth_value: f64,
    pub similarity: f64,
    pub hybrid_score: f64,
    pub edge_count: i64,
    pub properties: serde_json::Value,
    pub parent_id: Option<String>,
}

#[derive(sqlx::FromRow)]
struct WorkflowRecallRow {
    id: Uuid,
    content: String,
    truth_value: f64,
    similarity: f64,
    hybrid_score: f64,
    edge_count: i64,
    properties: serde_json::Value,
    parent_id: Option<String>,
}

/// Row type for list_workflows query.
#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize)]
pub struct WorkflowListRow {
    pub id: Uuid,
    pub content: String,
    pub truth_value: f64,
    pub labels: Vec<String>,
    pub properties: serde_json::Value,
}

/// One hit from [`WorkflowRepository::search_by_goal_embedding`] — the ANN
/// leg `recall()` RRF-merges with its claims dense+lexical leg.
///
/// `similarity` is `1 - cosine_distance` in `[0, 1]`, matching the convention
/// used by `ClaimEmbeddingHit`/`HybridHit.dense_similarity`.
#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize)]
pub struct WorkflowGoalEmbeddingHit {
    pub workflow_id: Uuid,
    pub content: String,
    pub truth_value: f64,
    pub similarity: f64,
    /// The workflow's own `workflows.created_at`. Carried so `recall`'s
    /// merged results array can report a REAL creation time for a
    /// workflow-origin hit instead of inventing one: a workflow is not a
    /// claim, so it has no `claims.created_at`, and filling the gap with
    /// `Utc::now()` would make every workflow the newest thing in the corpus
    /// — fabricated provenance in a graph whose purpose is provenance.
    ///
    /// Compatibility note: this is an additive REQUIRED field on a public
    /// struct, which breaks any exhaustive struct literal or pattern match
    /// outside this workspace. Judged acceptable because the struct is a
    /// query RESULT row (`sqlx::FromRow`), never constructed by hand —
    /// `grep -rn "WorkflowGoalEmbeddingHit {"` finds only this definition —
    /// and there is no wrapper form for a field the way there is for a
    /// function arity. Recorded as a decision, not an oversight.
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// The row is retired (`workflows.retired_at` is set). `recall` applies
    /// [`WorkflowRepository::min_truth_includes_retired`] to it, as the
    /// hierarchical readers do.
    pub retired: bool,
}

/// Row type returned by `WorkflowRepository::search_hierarchical_by_text`.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct HierarchicalWorkflowRow {
    pub id: Uuid,
    pub canonical_name: String,
    pub generation: i32,
    pub goal: String,
    pub parent_id: Option<Uuid>,
    pub metadata: serde_json::Value,
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// The row's belief. Not a lifecycle signal: see [`Self::retired_at`].
    pub truth_value: f64,
    /// When `deprecate_workflow` retired the row; `None` while it is live
    /// (migration 364, backlog 99f6dd92).
    pub retired_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// One lineage of [`WorkflowRepository::list_hierarchical_lineage_heads`]:
/// its head row (highest generation the connection reads) and how many
/// generations of it the connection reads.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct HierarchicalLineageHeadRow {
    pub id: Uuid,
    pub canonical_name: String,
    pub generation: i32,
    pub goal: String,
    pub parent_id: Option<Uuid>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub truth_value: f64,
    /// The head's `retired_at`: `Some` when the head is deprecated.
    pub retired_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Generations of this `canonical_name` the connection reads.
    pub generations: i64,
    /// The highest generation the connection reads that is not retired (the
    /// head itself when the head is live); `None` when every generation it
    /// reads is retired.
    pub live_id: Option<Uuid>,
    /// [`Self::live_id`]'s generation.
    pub live_generation: Option<i32>,
    /// The stored `portability` marker text of the live generation (the head
    /// when none is live); `None` when unmarked (backlog 893cb6d6).
    pub portability: Option<String>,
}

/// One row of [`WorkflowRepository::list_flat_page`].
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct FlatWorkflowPageRow {
    pub id: Uuid,
    pub content: String,
    pub truth_value: f64,
    pub labels: Vec<String>,
    pub is_current: bool,
}

/// Per-step resolution result for `find_workflow_hierarchical(resolve_to_latest=true)`.
///
/// `frozen_claim_id` is the original step claim attached to the workflow via
/// the `executes` edge. `heads` lists the current head(s) of the step's
/// lineage (claims with `step_lineage_id = $lineage` and no incoming
/// `supersedes` edge); empty when the step has no `step_lineage_id` (legacy)
/// or when the lineage has been pruned. `pending_resolution` is true when
/// the lineage has more than one head — caller must reconcile before reuse.
#[derive(Debug, serde::Serialize)]
pub struct ResolvedStep {
    pub step_index: usize,
    pub frozen_claim_id: Uuid,
    pub step_lineage_id: Option<Uuid>,
    pub heads: Vec<LineageHead>,
    pub pending_resolution: bool,
}

/// A [`HierarchicalWorkflowRow`] carrying the cosine similarity that retrieved
/// it, so a caller can rank hierarchical hits against hits from another store
/// on one comparable scale.
///
/// Exists because the two existing embedding searches over
/// `workflows.goal_embedding` each drop half of what a cross-store ranker
/// needs: `find_hierarchical_by_embedding` returns the full row but discards
/// the distance column, and `search_by_goal_embedding` returns a similarity but
/// only `(id, goal, truth_value)`. Merging flat workflow CLAIMS with
/// hierarchical workflow ROWS in `find_workflow` needs both at once.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ScoredHierarchicalWorkflowRow {
    pub id: Uuid,
    pub canonical_name: String,
    pub generation: i32,
    pub goal: String,
    pub parent_id: Option<Uuid>,
    pub metadata: serde_json::Value,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub truth_value: f64,
    /// When the row was retired; `None` while it is live.
    pub retired_at: Option<chrono::DateTime<chrono::Utc>>,
    /// `1 - cosine_distance` against the query embedding.
    pub similarity: f64,
}

/// One row [`WorkflowRepository::goal_match_candidates`] returns.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct GoalMatchCandidate {
    pub canonical_name: String,
    pub goal: String,
    /// `1 - cosine_distance` against the query embedding.
    pub similarity: f64,
}

/// One workflow reference touching a workflow, as
/// [`WorkflowRepository::references_of_conn`] reads it: the structural,
/// belief-neutral `invokes`, `depends_on`, `related_to` (MCP
/// `link_hierarchical`) and `alternative_of` (MCP `link_alternative`),
/// backlog 41d7b27a.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct WorkflowReferenceRow {
    /// The workflow asked about.
    pub workflow_id: Uuid,
    /// The reference edge.
    pub edge_id: Uuid,
    /// `invokes`, `depends_on`, `related_to` or `alternative_of`.
    pub relationship: String,
    /// `outgoing` (the asked workflow, or one of its steps, is the source),
    /// `incoming` (it is the target), or `mutual` for the symmetric
    /// `related_to` and `alternative_of`.
    pub direction: String,
    /// The workflow at the other end: the target of an outgoing reference,
    /// the source of an incoming one, or (for a step-claim `invokes` into the
    /// asked workflow) a workflow executing that step.
    pub other_workflow_id: Uuid,
    pub other_canonical_name: String,
    pub other_generation: i32,
    pub other_goal: String,
    /// Set when the reference is a step claim's `invokes`: that step claim.
    pub via_step_claim_id: Option<Uuid>,
    /// `invokes` only: the edge's `properties.at_step`, when it is a
    /// non-negative integer.
    pub at_step: Option<i64>,
}

/// What [`WorkflowRepository::ingest_anchors`] found; see its doc.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IngestAnchors {
    /// The exact `(canonical_name, generation)` row, if it already exists.
    pub existing: Option<Uuid>,
    /// The latest generation already stored under `canonical_name`.
    pub lineage_head: Option<Uuid>,
    /// The row the executor will link as `parent_id`, if any.
    pub linked_parent: Option<Uuid>,
}

/// The `ORDER BY` key of a plan's `executes` edges (`e`) and their claims
/// (`c`): the one definition of plan order before the `step_follows` walk
/// ([`WorkflowRepository::order_by_step_follows`]).
///
/// The `plan_index` the ingest records on each edge, then the EDGE's age for an
/// edge that carries none (an `add_step` it did not index, or written before
/// the ordinal existed), then the claim id. Not the claim's age: a step that is
/// reused, or put back, is an old claim on a new edge. Migration 523's
/// `epigraph_plan_step_skeleton` sorts by the same key.
macro_rules! plan_order_key {
    () => {
        "CASE WHEN e.properties->>'plan_index' ~ '^[0-9]{1,9}$' \
              THEN (e.properties->>'plan_index')::int \
              ELSE 2147483647 END, \
         e.created_at ASC, c.id ASC"
    };
}

/// [`plan_order_key!`] for a reader outside this module.
pub const PLAN_ORDER_KEY: &str = plan_order_key!();

/// An `executes` edge's `plan_index` as a `bigint`, or NULL unless it is a
/// JSON integer of at most nine digits. A `CASE`, not a `WHERE` guard plus a
/// cast: PostgreSQL does not promise to evaluate a guard before the cast.
const PLAN_INDEX_INT: &str = "(CASE WHEN jsonb_typeof(properties->'plan_index') = 'number' \
                                    AND properties->>'plan_index' ~ '^[0-9]{1,9}$' \
                               THEN (properties->>'plan_index')::bigint END)";

/// The rolling counters a hierarchical outcome report keeps on
/// `workflows.metadata` (`use_count`, `success_count`, `failure_count`,
/// `avg_variance`), as [`WorkflowRepository::record_hierarchical_outcome`]
/// leaves them.
///
/// The WRITE is computed in SQL by migration 237's
/// `epigraph_workflow_record_outcome` (a reader may not UPDATE the row, so it
/// moves the counters through that definer); [`Self::after_report`] and
/// [`Self::write_into`] are the rule it follows, and
/// `epigraph-db/tests/workflows_update_owner_scope.rs` pins the two equal on
/// the stored shapes the rule treats specially (missing, non-integer,
/// negative and saturated counters, a non-numeric or out-of-range mean).
/// Change both together.
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct HierarchicalOutcomeCounters {
    pub use_count: i64,
    pub success_count: i64,
    pub failure_count: i64,
    /// Running mean of the per-report `variance`.
    pub avg_variance: f64,
}

impl HierarchicalOutcomeCounters {
    /// The counters after one more report on a row whose metadata is
    /// `metadata`. A counter that is missing, is not a JSON integer that fits
    /// an i64, or is negative counts as zero, and a counter saturates at
    /// `i64::MAX` instead of overflowing. A stored `avg_variance` that is not
    /// a JSON number in `[0, 1]` (every running mean of variances in `[0, 1]`
    /// is) counts as zero. So no stored shape makes a report fail, or makes
    /// every later report on the row fail.
    #[must_use]
    pub fn after_report(metadata: &serde_json::Value, success: bool, variance: f64) -> Self {
        let int = |k: &str| {
            metadata
                .get(k)
                .and_then(serde_json::Value::as_i64)
                .filter(|n| *n >= 0)
                .unwrap_or(0)
        };
        let use_count = int("use_count").saturating_add(1);
        let prev_avg_var = metadata
            .get("avg_variance")
            .and_then(serde_json::Value::as_f64)
            .filter(|v| (0.0..=1.0).contains(v))
            .unwrap_or(0.0);
        #[allow(clippy::cast_precision_loss)]
        let avg_variance = (prev_avg_var * (use_count - 1) as f64 + variance) / use_count as f64;
        Self {
            use_count,
            success_count: int("success_count").saturating_add(i64::from(success)),
            failure_count: int("failure_count").saturating_add(i64::from(!success)),
            avg_variance,
        }
    }

    /// Write these counters into `metadata`, leaving every other key alone.
    pub fn write_into(&self, metadata: &mut serde_json::Value) {
        if !metadata.is_object() {
            *metadata = serde_json::json!({});
        }
        metadata["use_count"] = serde_json::json!(self.use_count);
        metadata["success_count"] = serde_json::json!(self.success_count);
        metadata["failure_count"] = serde_json::json!(self.failure_count);
        metadata["avg_variance"] = serde_json::json!(self.avg_variance);
    }
}

/// A hierarchical outcome report's `variance`: the fraction of its step rows
/// marked `deviated`, `0.0` for a report with no step rows.
#[must_use]
pub fn hierarchical_outcome_variance(deviated: impl IntoIterator<Item = bool>) -> f64 {
    let (n, dev) = deviated
        .into_iter()
        .fold((0_usize, 0_usize), |(n, d), x| (n + 1, d + usize::from(x)));
    if n == 0 {
        0.0
    } else {
        #[allow(clippy::cast_precision_loss)]
        let v = dev as f64 / n as f64;
        v
    }
}

/// Longest `idempotency_key` a hierarchical outcome report accepts, in
/// characters (migration 221's CHECK counts the same way).
pub const OUTCOME_IDEMPOTENCY_KEY_MAX_CHARS: usize = 200;

/// Longest `outcome_details` a hierarchical outcome report stores, in bytes
/// (migration 221's CHECK).
pub const OUTCOME_DETAILS_MAX_BYTES: usize = 65_536;

/// Refuse an `idempotency_key` migration 221 would refuse: blank (empty or
/// only whitespace) or longer than [`OUTCOME_IDEMPOTENCY_KEY_MAX_CHARS`]. The
/// message names the rule, for both transports to hand back as a 400 /
/// invalid-params error before anything is written.
///
/// # Errors
/// The reason the key is refused.
pub fn validate_outcome_idempotency_key(key: &str) -> Result<(), String> {
    if key.trim().is_empty() {
        return Err("`idempotency_key` must not be blank".to_string());
    }
    let n = key.chars().count();
    if n > OUTCOME_IDEMPOTENCY_KEY_MAX_CHARS {
        return Err(format!(
            "`idempotency_key` is {n} characters; the limit is {OUTCOME_IDEMPOTENCY_KEY_MAX_CHARS}"
        ));
    }
    Ok(())
}

/// Most keys a report's `metrics` object may carry (backlog 4a338576).
pub const OUTCOME_METRICS_MAX_KEYS: usize = 16;

/// Largest value a report's metric may take (backlog 4a338576). Migration
/// 418's CHECK refuses negatives and non-numbers; this ceiling keeps a typo'd
/// exponent out of every mean a cohort comparison takes.
pub const OUTCOME_METRICS_MAX_VALUE: f64 = 1e12;

/// Longest metric name, in bytes.
pub const OUTCOME_METRIC_NAME_MAX_BYTES: usize = 48;

/// Is `name` a metric name a report may carry: `^[a-z][a-z0-9_]{0,47}$`.
#[must_use]
pub fn is_outcome_metric_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    matches!(bytes.next(), Some(b'a'..=b'z'))
        && name.len() <= OUTCOME_METRIC_NAME_MAX_BYTES
        && bytes.all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}

/// Refuse a `metrics` object the report row must not carry (backlog
/// 4a338576): more than [`OUTCOME_METRICS_MAX_KEYS`] keys, a key that is not
/// [`is_outcome_metric_name`], or a value that is not finite, is negative, or
/// exceeds [`OUTCOME_METRICS_MAX_VALUE`]. Both transports call it before
/// anything is written; migration 418's CHECK is the backstop for any other
/// writer. An empty object is accepted (the transports store it as NULL).
///
/// # Errors
/// The reason the object is refused.
pub fn validate_outcome_metrics(
    metrics: &std::collections::BTreeMap<String, f64>,
) -> Result<(), String> {
    if metrics.len() > OUTCOME_METRICS_MAX_KEYS {
        return Err(format!(
            "`metrics` has {} keys; the limit is {OUTCOME_METRICS_MAX_KEYS}",
            metrics.len()
        ));
    }
    for (k, v) in metrics {
        if !is_outcome_metric_name(k) {
            return Err(format!(
                "`metrics` key {k:?} must match ^[a-z][a-z0-9_]{{0,47}}$"
            ));
        }
        if !(v.is_finite() && (0.0..=OUTCOME_METRICS_MAX_VALUE).contains(v)) {
            return Err(format!(
                "`metrics.{k}` must be a finite number in [0, {OUTCOME_METRICS_MAX_VALUE:e}]; got {v}"
            ));
        }
    }
    Ok(())
}

/// What one hierarchical outcome report produced, transport-neutral: the
/// counters after it, its own variance, and what happened to its step rows.
/// Stored on the report's `workflow_outcome_reports` row (migration 221) so a
/// retry with the same idempotency key is answered with exactly this, on
/// either transport.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct HierarchicalOutcomeResult {
    #[serde(flatten)]
    pub counters: HierarchicalOutcomeCounters,
    /// The fraction of this report's step rows marked `deviated`.
    pub variance: f64,
    /// Step rows this report wrote (all of them: the report is all or nothing).
    pub step_executions_written: usize,
    /// The `step_index` values written with a NULL `step_claim_id`, in
    /// request order.
    pub unresolved_step_indices: Vec<usize>,
    /// The reporter-owned companion claim this report wrote when it was asked
    /// to index its outcome (`index_outcome`, backlog c276b834), so a replay
    /// of its idempotency key answers the same id and writes no second one.
    /// Omitted from the stored row and the response when no companion was
    /// asked for, so such a report is byte-identical to one before the field
    /// existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome_claim_id: Option<Uuid>,
}

/// What [`WorkflowRepository::record_hierarchical_outcome`] did.
#[derive(Debug, Clone, PartialEq)]
pub enum HierarchicalOutcomeRecord {
    /// No readable workflow row with this id, or the viewer reads none of the
    /// plan's steps. Nothing was written; answer as an unknown id.
    NotFound,
    /// This reporter already reported on this workflow under this
    /// idempotency key. Nothing was written; answer with the stored result.
    Replayed {
        report_id: Uuid,
        result: HierarchicalOutcomeResult,
        /// The run the stored report was recorded under (migration 425), or
        /// `None` for a report made without one. A transport answers THIS
        /// run, never the one the retry names, and refuses a retry that
        /// names a different run.
        run_id: Option<Uuid>,
    },
    /// The counters moved. The caller writes the step rows and then the
    /// report row ([`WorkflowRepository::insert_hierarchical_outcome_report`])
    /// on the same transaction.
    Recorded(HierarchicalOutcomeCounters),
}

/// What a hierarchical outcome reporter is to the workflow it reports on
/// (migration 363, backlog 1b2a760b). The transports decide it on the
/// report's own transaction from the workflow-authority rule every workflow
/// mutation uses; the database stamps the report row and the run rows from
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReporterStanding {
    /// A live writer (or admin) of the workflow's owner group, or an admin
    /// through the audited admin path: the rows keep the plan's tenancy and
    /// count toward promotion. Since ownership P1 the team the plan belongs
    /// to is who promotes it; the recorded submitter is no arm.
    Promoting,
    /// A caller with authority over the workflow whose reports keep the
    /// plan's tenancy and do NOT count toward promotion. Neither transport
    /// answers it since ownership P1 (every arm of the workflow-authority
    /// rule promotes); the database still stamps it as written.
    PlanTenant,
    /// A reader with no authority over the workflow: the rows are owned by
    /// the reporter's own default write group, `visibility = 'group'`, and do
    /// not count toward promotion. A reporter with no such group is refused
    /// (42501) by the database.
    Outsider,
}

impl ReporterStanding {
    /// The refusal both report transports answer an [`Self::Outsider`] that
    /// writes no default group, before any row is written. Kept here, below
    /// both front ends, so neither names the other's crate.
    pub const OUTSIDER_WITHOUT_GROUP: &'static str =
        "you have no authority over this workflow (a writer of its owner group, or an admin), so \
         your report and its step rows are owned by your own group and readable only there; you \
         write no such group (no live personal group). Nothing was written.";

    /// The rows are the reporter's, not the plan's (`reporter_owned`).
    #[must_use]
    pub const fn reporter_owned(self) -> bool {
        matches!(self, Self::Outsider)
    }

    /// The run rows count toward the promotion statistics
    /// (`counts_for_promotion`).
    #[must_use]
    pub const fn counts_for_promotion(self) -> bool {
        matches!(self, Self::Promoting)
    }
}

/// One `workflow_outcome_reports` row to write; see
/// [`WorkflowRepository::insert_hierarchical_outcome_report`].
#[derive(Debug, Clone, Copy)]
pub struct NewHierarchicalOutcomeReport<'a> {
    pub workflow_id: Uuid,
    pub idempotency_key: Option<&'a str>,
    pub success: bool,
    pub quality: Option<f64>,
    pub run_label: Option<&'a str>,
    pub outcome_details: &'a str,
    pub result: &'a HierarchicalOutcomeResult,
    /// Optional per-run numeric metrics (migration 418), already validated
    /// by [`validate_outcome_metrics`]. `None` (or an empty object) stores
    /// NULL.
    pub metrics: Option<&'a std::collections::BTreeMap<String, f64>>,
    /// Decides the row's tenancy and whether it counts toward promotion
    /// (migration 363).
    pub standing: ReporterStanding,
    /// The `workflow_runs` row the report was made under (migration 425), or
    /// `None`. The caller has read the run and checked that it locked
    /// `workflow_id`; the unique index `workflow_outcome_reports_run_once`
    /// refuses a second report under one run.
    pub run_id: Option<Uuid>,
}

/// The advisory-lock namespace of a step lineage (backlog bf2e9aa6): the first
/// key of `pg_advisory_xact_lock(hashtext(STEP_LINEAGE_LOCK),
/// hashtext(lineage::text))`. See
/// [`WorkflowRepository::lock_step_lineage_for_evolve`].
pub const STEP_LINEAGE_LOCK: &str = "epigraph.step_lineage";

/// How long [`WorkflowRepository::lock_step_lineage_for_evolve`] asks for its
/// two locks.
const EVOLVE_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// End each later statement of `turn`, a savepoint, at `until`, or by the
/// session's own `statement_timeout` when that is sooner. Returns the session's.
/// A statement that waits for one lock after another is ended by this and not
/// by a `lock_timeout`, which each wait starts again.
async fn bound_statements(
    turn: &mut sqlx::PgConnection,
    until: std::time::Instant,
) -> Result<String, sqlx::Error> {
    let left = until
        .saturating_duration_since(std::time::Instant::now())
        .as_millis()
        .max(1);
    let (own, own_ms): (String, i64) = sqlx::query_as(
        "SELECT current_setting('statement_timeout'), s.setting::bigint \
           FROM pg_catalog.pg_settings s WHERE s.name = 'statement_timeout'",
    )
    .fetch_one(&mut *turn)
    .await?;
    let left = i64::try_from(left).unwrap_or(i64::MAX);
    if own_ms == 0 || left < own_ms {
        sqlx::query("SELECT set_config('statement_timeout', $1, true)")
            .bind(format!("{left}ms"))
            .execute(&mut *turn)
            .await?;
    }
    Ok(own)
}

/// Whether the database ended the statement at its `statement_timeout`.
fn is_statement_timeout(e: &sqlx::Error) -> bool {
    e.as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .is_some_and(|code| code == "57014")
}

/// The advisory-lock namespace of a plan being edited: the first key of
/// `pg_advisory_xact_lock(hashtext(PLAN_EDIT_LOCK), hashtext(workflow::text))`.
/// See [`WorkflowRepository::lock_for_plan_edit`].
pub const PLAN_EDIT_LOCK: &str = "epigraph.workflow_plan_edit";

pub struct WorkflowRepository;

/// A legacy flat workflow: a `claims` row labelled `workflow`, as
/// [`WorkflowRepository::flat_workflow_claim`] returns it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct FlatWorkflowClaim {
    /// `claims.id`.
    pub id: Uuid,
    /// `claims.content` (often JSON text).
    pub content: String,
    /// `claims.truth_value`.
    pub truth_value: Option<f64>,
    /// `claims.properties` (the outcome counters live here).
    pub properties: Option<serde_json::Value>,
    /// `claims.is_current`: `false` once the workflow is retired or superseded.
    pub is_current: bool,
    /// `claims.visibility`.
    pub visibility: String,
    /// `claims.candidate_state` (migration 417): `committed`, unless the claim
    /// waits for review or was rejected.
    pub candidate_state: String,
}

impl WorkflowRepository {
    /// Insert a row into the `workflows` table (added in migration 020) with
    /// the tenancy `decl` names. Used by the workflow-ingest plan walk.
    /// Idempotent on `(canonical_name, generation)` UNIQUE — repeated inserts
    /// of the same identity are silently ignored.
    ///
    /// Returns whether THIS statement inserted the row (`RETURNING id`):
    /// `false` when a row with the same `(canonical_name, generation)` already
    /// existed, including one another transaction committed while this insert
    /// waited on the unique index. That answer, not a read made before the
    /// insert, is what tells a caller whether it created the row: a read made
    /// earlier cannot see a concurrent creation that was still uncommitted.
    ///
    /// Since migration 183 a row carries its plan's tenancy
    /// (`owner_group_id`, `visibility`), declared here and never defaulted
    /// (`workflows_require_tenancy`): a declared ingest passes
    /// `TenancyDecl::group(G)`, an undeclared one the public declaration its
    /// claims get. `TenancyDecl::inherited()` binds neither column, which only
    /// the seed role's escape hatch admits (test fixtures). The row-security
    /// `WITH CHECK` asks that the session WRITES the owner group. It takes an
    /// executor so the plan walk runs it on the SAME transaction as the tier-A
    /// `claims` and `edges` writes it is atomic with, which leaves no
    /// `workflows` row behind when the claim walk rolls back.
    ///
    /// A new generation INHERITS its parent's `embed_opt_out` (migration 382,
    /// backlog 58b5433e): the statement reads the `parent_id` row and copies
    /// its flag, so every path that creates a child generation (they all come
    /// through here) keeps a lineage's opt-out without a caller having to
    /// restate it. The parent read runs under the same stamp as the insert,
    /// which has just resolved that parent (`resolve_ingest_parent`); a row
    /// with no parent starts at `false`. Setting the flag on a row is
    /// [`Self::set_embed_opt_out`]'s.
    ///
    /// # Errors
    /// Returns `DbError` if the database query fails for reasons other
    /// than a duplicate-key conflict on the UNIQUE constraint.
    #[allow(clippy::too_many_arguments)]
    pub async fn insert_root<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        id: Uuid,
        canonical_name: &str,
        generation: i32,
        goal: &str,
        parent_id: Option<Uuid>,
        metadata: serde_json::Value,
        decl: epigraph_core::TenancyDecl,
    ) -> Result<bool, DbError> {
        let inserted: Option<Uuid> = sqlx::query_scalar(
            "INSERT INTO workflows \
                    (id, canonical_name, generation, goal, parent_id, metadata, \
                     visibility, owner_group_id, embed_opt_out) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, \
                     COALESCE((SELECT p.embed_opt_out FROM workflows p WHERE p.id = $5), \
                              false)) \
             ON CONFLICT (canonical_name, generation) DO NOTHING \
             RETURNING id",
        )
        .bind(id)
        .bind(canonical_name)
        .bind(generation)
        .bind(goal)
        .bind(parent_id)
        .bind(metadata)
        .bind(decl.visibility_bind())
        .bind(decl.owner_group_bind())
        .fetch_optional(executor)
        .await?;
        Ok(inserted.is_some())
    }

    /// Record that workflow `id` opted out of embedding (migration 382,
    /// backlog 58b5433e): an `ingest_workflow` with `embed: false` sets it on
    /// the row its plan walk wrote, on the ingest's own transaction, so the
    /// opt-out lands with the plan or not at all. Never cleared: no server path
    /// sets it back to `false`. Returns the rows it matched; `0` means the
    /// connection's stamp may not update the row (183's `workflows_update`,
    /// 237's owner-scoped `workflows_update_owner`) or no row has this id, and
    /// the caller must not commit the plan as if the opt-out were stored.
    ///
    /// # Errors
    /// Returns `sqlx::Error` if the statement fails.
    pub async fn set_embed_opt_out<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        id: Uuid,
    ) -> Result<u64, sqlx::Error> {
        let done = sqlx::query("UPDATE workflows SET embed_opt_out = true WHERE id = $1")
            .bind(id)
            .execute(executor)
            .await?;
        Ok(done.rows_affected())
    }

    /// The stored portability of workflow `id` (backlog 893cb6d6): its
    /// marker text and the `wfd1` digest of the plan it was set on. `None`
    /// when the connection's stamp reads no such row; a row that is unmarked
    /// reads a [`StoredPortability`] with both fields `None`. Viewer-less:
    /// `workflows` row security decides what the stamp reads, so run it on a
    /// viewer-stamped transaction.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn stored_portability<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        id: Uuid,
    ) -> Result<Option<StoredPortability>, DbError> {
        let row: Option<(Option<String>, Option<String>)> =
            sqlx::query_as("SELECT metadata->>$2, metadata->>$3 FROM workflows WHERE id = $1")
                .bind(id)
                .bind(workflow_portability::PORTABILITY_KEY)
                .bind(workflow_portability::PORTABILITY_DIGEST_KEY)
                .fetch_optional(executor)
                .await?;
        Ok(row.map(|(marker, digest)| StoredPortability { marker, digest }))
    }

    /// [`Self::stored_portability`] under a row lock (`FOR NO KEY UPDATE`, which
    /// no writer of a link to the row holds up: 544), for the setter to read the
    /// value its UPDATE replaces. Owner-scoped: a locking read must pass the
    /// table's UPDATE policy as well (237's
    /// `workflows_update_owner`), so a session that does not WRITE the row's
    /// owner group reads `None`, takes no lock, and must be refused.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn lock_stored_portability<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        id: Uuid,
    ) -> Result<Option<StoredPortability>, DbError> {
        let row: Option<(Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT metadata->>$2, metadata->>$3 FROM workflows WHERE id = $1 \
                FOR NO KEY UPDATE",
        )
        .bind(id)
        .bind(workflow_portability::PORTABILITY_KEY)
        .bind(workflow_portability::PORTABILITY_DIGEST_KEY)
        .fetch_optional(executor)
        .await?;
        Ok(row.map(|(marker, digest)| StoredPortability { marker, digest }))
    }

    /// Store (`Some((marker, wfd1))`) or clear (`None`) the portability marker
    /// of workflow `id` and the `wfd1` digest of the plan it marks (backlog
    /// 893cb6d6), touching no other `metadata` key. A `metadata` that is not a
    /// JSON object becomes `{}` first, as in [`Self::record_submitter`].
    ///
    /// Returns the rows it matched. An UPDATE of a `workflows` row is
    /// owner-scoped (237's `workflows_update_owner`): only a session that
    /// WRITES the row's owner group matches it, so `0` means the stamp is not
    /// a writer of the owning team (or no row has this id), and the caller
    /// must refuse rather than report a marker it did not store.
    ///
    /// # Errors
    /// Returns `DbError` if the statement fails.
    pub async fn set_portability<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        id: Uuid,
        marker: Option<(&crate::repos::workflow_portability::PortabilityMarker, &str)>,
    ) -> Result<u64, DbError> {
        let done = sqlx::query(
            "UPDATE workflows \
                SET metadata = CASE \
                        WHEN $3::text IS NULL THEN \
                            CASE WHEN jsonb_typeof(metadata) = 'object' THEN metadata - $2 - $4 \
                                 ELSE '{}'::jsonb END \
                        ELSE (CASE WHEN jsonb_typeof(metadata) = 'object' THEN metadata \
                                   ELSE '{}'::jsonb END) \
                             || jsonb_build_object($2, $3::text, $4, $5::text) \
                    END \
              WHERE id = $1",
        )
        .bind(id)
        .bind(workflow_portability::PORTABILITY_KEY)
        .bind(marker.map(|(m, _)| m.as_stored()))
        .bind(workflow_portability::PORTABILITY_DIGEST_KEY)
        .bind(marker.map(|(_, digest)| digest))
        .execute(executor)
        .await?;
        Ok(done.rows_affected())
    }

    /// Whether any of `ids` opted out of embedding (migration 382): `add_step`
    /// asks it of the workflow it extends plus every workflow executing the
    /// step claim's lineage (an earlier generation of the name may already run
    /// the claim it reused), `evolve_step` of every workflow executing the
    /// step's lineage, before either calls an embedder.
    ///
    /// FAIL CLOSED: a distinct id the connection's stamp cannot read (183's
    /// `workflows_read`), or that names no row, answers `true`, as an opted-out
    /// row does. Embedding is the act that cannot be taken back (the text has
    /// left for the provider), so a flag the caller cannot see is not read as
    /// "embed". An empty `ids` answers `false`: no workflow opted out.
    ///
    /// # Errors
    /// Returns `sqlx::Error` if the query fails.
    pub async fn embed_opt_out_any<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        ids: &[Uuid],
    ) -> Result<bool, sqlx::Error> {
        if ids.is_empty() {
            return Ok(false);
        }
        let (any, unseen): (bool, bool) = sqlx::query_as(
            "WITH asked AS (SELECT DISTINCT unnest($1::uuid[]) AS id) \
             SELECT COALESCE(bool_or(w.embed_opt_out), false), \
                    count(w.id) < (SELECT count(*) FROM asked) \
               FROM asked a LEFT JOIN workflows w ON w.id = a.id",
        )
        .bind(ids)
        .fetch_one(executor)
        .await?;
        Ok(any || unseen)
    }

    /// The `metadata` key a `workflows` row records its SUBMITTER under (batch
    /// H-b, H3): the agent whose write created the row. Namespaced so it cannot
    /// collide with a caller's own metadata, and stripped from caller-supplied
    /// metadata by every ingest entry point, so it can only be written by
    /// [`Self::record_submitter`].
    pub const SUBMITTER_KEY: &'static str = "epigraph_submitted_by";

    /// The recorded submitter of workflow `id`, if any.
    ///
    /// `None` for a row written before batch H-b (nothing recorded who created
    /// it) and for a variant of such a row, which inherits "no owner" rather
    /// than having one invented for it. Since migration 183 `workflows` has
    /// row security keyed on the plan's tenancy, so this reads only a row the
    /// connection's stamp may read; every caller runs it on the stamped
    /// transaction its authority check is made on.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn submitter_of<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        id: Uuid,
    ) -> Result<Option<Uuid>, DbError> {
        let row: Option<(Option<String>,)> = sqlx::query_as(
            "SELECT CASE WHEN jsonb_typeof(metadata) = 'object' THEN metadata->>$2 END \
                   FROM workflows WHERE id = $1",
        )
        .bind(id)
        .bind(Self::SUBMITTER_KEY)
        .fetch_optional(executor)
        .await?;
        Ok(row
            .and_then(|(v,)| v)
            .and_then(|v| Uuid::parse_str(&v).ok()))
    }

    /// Record `agent` as the submitter of workflow `id`, ONCE: a row that
    /// already records one keeps it (a re-ingest by another caller must never
    /// take a workflow over). Returns whether it wrote.
    ///
    /// # Errors
    /// Returns `DbError` if the statement fails.
    pub async fn record_submitter<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        id: Uuid,
        agent: Uuid,
    ) -> Result<bool, DbError> {
        let done = sqlx::query(
            // `metadata` may hold a JSON `null` (an extraction with no
            // metadata serializes that way), which `jsonb_set` refuses as a
            // scalar: normalise anything that is not an object to `{}`.
            "UPDATE workflows \
                SET metadata = jsonb_set( \
                        CASE WHEN jsonb_typeof(metadata) = 'object' THEN metadata \
                             ELSE '{}'::jsonb END, \
                        ARRAY[$2], to_jsonb($3::text)) \
              WHERE id = $1 \
                AND NOT (jsonb_typeof(metadata) = 'object' AND metadata ? $2)",
        )
        .bind(id)
        .bind(Self::SUBMITTER_KEY)
        .bind(agent.to_string())
        .execute(executor)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// The latest-generation workflow row for `canonical_name`.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn head_by_canonical<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        canonical_name: &str,
    ) -> Result<Option<Uuid>, DbError> {
        let row: Option<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM workflows WHERE canonical_name = $1 ORDER BY generation DESC LIMIT 1",
        )
        .bind(canonical_name)
        .fetch_optional(executor)
        .await?;
        Ok(row.map(|(id,)| id))
    }

    /// Lock one plan for the rest of the caller's transaction: its `workflows`
    /// row (`FOR UPDATE`), then its advisory lock ([`PLAN_EDIT_LOCK`]).
    /// `Ok(false)` when this session reads no row with this id; the advisory
    /// lock is held either way.
    ///
    /// `add_step` takes it before it reads the plan it is about to extend, so
    /// two concurrent `add_step`s on one workflow cannot both compute the same
    /// next `plan_index`; `delete_step` takes it for the same reason, before it
    /// reads the chain it bridges, and `evolve_step` takes it for every plan
    /// that executes the lineage ([`Self::lock_plans_for_evolve`]). It runs on
    /// the act's caller-stamped transaction, and the row lock reaches a row
    /// that stamp READS (183's `workflows_read`).
    ///
    /// The advisory lock covers the plan whatever the stamp reads: an
    /// `evolve_step` admitted by the audited admin arm may change a plan its
    /// caller does not read, and still runs one after the other with that
    /// plan's own edits. The row comes first, so every caller takes the two in
    /// one order and a session that holds the row for another act is waited
    /// for there. `false` goes to the server only; an entry point must not
    /// tell its caller that such a plan exists.
    ///
    /// Through migration 237's `epigraph_workflow_lock_readable`, not a
    /// `SELECT ... FOR UPDATE` on the stamp: since 237 a row lock on the stamp
    /// reaches only a row whose owner group the session WRITES, and the entry
    /// points admit callers that do not (the submitter, its operator, a
    /// delegate, the audited admin) to a public plan. On the stamp their lock
    /// would take nothing and two such appends could take the same index.
    ///
    /// Since migration 544 that lock is `FOR NO KEY UPDATE`: it excludes every
    /// other plan edit and every act on the plan, and not a writer of a link to
    /// or from the row, which holds it `FOR KEY SHARE`. Such a writer may already
    /// hold a key (a step's lineage) this edit waits for next.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn lock_for_plan_edit(
        conn: &mut sqlx::PgConnection,
        workflow_id: Uuid,
    ) -> Result<bool, DbError> {
        let row: bool = sqlx::query_scalar("SELECT public.epigraph_workflow_lock_readable($1)")
            .bind(workflow_id)
            .fetch_one(&mut *conn)
            .await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2::uuid::text))")
            .bind(PLAN_EDIT_LOCK)
            .bind(workflow_id)
            .execute(&mut *conn)
            .await?;
        Ok(row)
    }

    /// [`Self::lock_for_plan_edit`] on every plan an `evolve_step` changes, in
    /// id order, held to the end of the caller's transaction.
    ///
    /// # Order against the lineage lock
    ///
    /// `add_step` and `delete_step` lock their plan FIRST and touch the step
    /// (its row, its lineage's advisory lock) after. An evolve therefore calls
    /// this BEFORE [`Self::lock_step_lineage_for_evolve`]; the other order
    /// would hold the step while waiting for the plan and deadlock with them.
    /// Two evolves whose lineages share plans take them in the same order.
    ///
    /// A plan that attached to the lineage after the evolve first read the
    /// set is only seen once the lineage is locked, so the evolve calls this a
    /// second time then; the rows it already holds cost nothing. If that late
    /// plan is being edited at that moment by a call that waits for the
    /// lineage, PostgreSQL ends one of the two (`DbError::is_deadlock`): it
    /// writes nothing, and its caller is told to send the call again.
    ///
    /// # Errors
    /// Returns `DbError` if a query fails.
    pub async fn lock_plans_for_evolve(
        conn: &mut sqlx::PgConnection,
        workflow_ids: &[Uuid],
    ) -> Result<(), DbError> {
        let ordered: std::collections::BTreeSet<Uuid> = workflow_ids.iter().copied().collect();
        for id in ordered {
            Self::lock_for_plan_edit(&mut *conn, id).await?;
        }
        Ok(())
    }

    /// Every LIVE (`valid_to IS NULL`) `executes` edge of `workflow_id` this
    /// session can see, as `(target claim, plan_index, is public)`. The index
    /// is `None` unless the edge's `plan_index` is a JSON integer of at most
    /// nine digits (the bound every plan-order reader's `^[0-9]{1,9}$` uses),
    /// so a string `"3"` or a fraction is unindexed here as it is in the frozen
    /// plan read. A retracted edge is not a plan item for any reader, so it
    /// takes no part in where a new item goes.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn executes_plan_indices<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        workflow_id: Uuid,
    ) -> Result<Vec<(Uuid, Option<i64>, bool)>, DbError> {
        let sql = format!(
            "SELECT target_id, {PLAN_INDEX_INT}, COALESCE(visibility::text = 'public', false) FROM edges \
              WHERE source_id = $1 AND source_type = 'workflow' \
                AND relationship = 'executes' AND valid_to IS NULL"
        );
        sqlx::query_as(&sql)
            .bind(workflow_id)
            .fetch_all(executor)
            .await
            .map_err(DbError::from)
    }

    /// The `plan_index` of each public, retired `executes` edge of
    /// `workflow_id` into `step` this session can see, last retired first:
    /// the ordinals the step had in this plan.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn retired_plan_indices<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        workflow_id: Uuid,
        step: Uuid,
    ) -> Result<Vec<i64>, DbError> {
        let sql = format!(
            "SELECT {PLAN_INDEX_INT} FROM edges \
              WHERE source_id = $1 AND source_type = 'workflow' \
                AND target_id = $2 AND target_type = 'claim' \
                AND relationship = 'executes' AND valid_to IS NOT NULL \
                AND visibility::text = 'public' \
              ORDER BY valid_to DESC, id"
        );
        let had: Vec<Option<i64>> = sqlx::query_scalar(&sql)
            .bind(workflow_id)
            .bind(step)
            .fetch_all(executor)
            .await
            .map_err(DbError::from)?;
        Ok(had.into_iter().flatten().collect())
    }

    /// The existing rows an ingest of `(canonical_name, generation)` with
    /// `parent_canonical_name` would touch or link (batch H-b, H3 review):
    ///
    /// * `existing` — the exact `(canonical_name, generation)` row. When it is
    ///   present the ingest is a re-ingest: since the plan walk became one
    ///   transaction a recorded row always has its `executes` edges, so the
    ///   executor short-circuits and writes nothing.
    /// * `lineage_head` — the latest generation already stored under
    ///   `canonical_name`. A NEW generation of a name that already has rows is a
    ///   generation of THAT lineage, whether or not the caller names a parent;
    ///   without this, a caller could ingest `generation + 1` with no parent,
    ///   record itself as submitter and then pass every head-keyed authority
    ///   check (the takeover the review measured).
    /// * `linked_parent` — exactly the row the executor links as `parent_id`
    ///   ([`Self::resolve_ingest_parent`], the SAME function the executor
    ///   calls), so authority is checked against the row actually linked, not a
    ///   different generation of the parent's name.
    ///
    /// # Errors
    /// Returns `DbError` if a query fails.
    pub async fn ingest_anchors(
        conn: &mut sqlx::PgConnection,
        canonical_name: &str,
        generation: i32,
        parent_canonical_name: Option<&str>,
    ) -> Result<IngestAnchors, DbError> {
        let existing = Self::find_root_by_canonical(&mut *conn, canonical_name, generation).await?;
        let lineage_head = Self::head_by_canonical(&mut *conn, canonical_name).await?;
        let linked_parent = Self::resolve_ingest_parent(
            &mut *conn,
            canonical_name,
            generation,
            parent_canonical_name,
        )
        .await?;
        Ok(IngestAnchors {
            existing,
            lineage_head,
            linked_parent,
        })
    }

    /// The row an ingest of `(canonical_name, generation)` links as its
    /// `parent_id` (and `variant_of` target). The executor and
    /// [`Self::ingest_anchors`] both call this, so the row whose authority is
    /// checked is exactly the row that gets linked.
    ///
    /// 1. `parent_canonical_name = Some(p)`: `(p, generation - 1)` with the
    ///    same saturating arithmetic as before (issue #51 semantics, forks
    ///    included). At generation 0 that row cannot exist, so a named parent
    ///    links nothing here; the executor refuses such an ingest before it
    ///    writes anything (`GenerationZeroNamesParent`, backlog 26a436c6).
    /// 2. Otherwise — or when (1) finds nothing and `p` names this same
    ///    lineage — the PREDECESSOR: the highest generation of
    ///    `canonical_name` strictly BELOW `generation`. Not the lineage head:
    ///    for a gap-filling ingest (gen 2 while gen 5 exists) the head is above
    ///    the new row and must never become its parent (U032).
    /// 3. `None` when there is no predecessor (a lineage may legitimately
    ///    start above generation 0), or when a DIFFERENT lineage named in `p`
    ///    has no row at `generation - 1`: the named parent links nothing,
    ///    exactly as before, and there is no fallback to `canonical_name`'s own
    ///    predecessor. If `canonical_name` has no rows that ingest starts a new
    ///    lineage; if it already has lower generations, the row is stored
    ///    parentless even though [`Self::ingest_anchors`] treats it as a
    ///    generation of that lineage (authority over `lineage_head`, submitter
    ///    inherited). That residual is the current default pending operator
    ///    question Q2 (U032 scope §6), pinned by
    ///    `workflow_ingest::a_cross_lineage_parent_at_a_missing_generation_links_nothing_pending_q2`.
    ///
    /// Since migration 183 `workflows` has row security keyed on the plan's
    /// tenancy; both callers run this on the plan walk's caller-stamped
    /// transaction, so it reads what that stamp reads.
    ///
    /// # Errors
    /// Returns `DbError` if a query fails.
    pub async fn resolve_ingest_parent(
        conn: &mut sqlx::PgConnection,
        canonical_name: &str,
        generation: i32,
        parent_canonical_name: Option<&str>,
    ) -> Result<Option<Uuid>, DbError> {
        if let Some(pcn) = parent_canonical_name {
            let named =
                Self::find_root_by_canonical(&mut *conn, pcn, generation.saturating_sub(1)).await?;
            if named.is_some() || pcn != canonical_name {
                return Ok(named);
            }
        }
        let row: Option<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM workflows WHERE canonical_name = $1 AND generation < $2 \
             ORDER BY generation DESC LIMIT 1",
        )
        .bind(canonical_name)
        .bind(generation)
        .fetch_optional(&mut *conn)
        .await?;
        Ok(row.map(|(id,)| id))
    }

    /// The distinct `canonical_name`s of the workflows that EXECUTE `claim_id`
    /// (a visible `workflow —executes→ claim` edge).
    ///
    /// Exists for MCP `verify_claim`: a workflow level-0..2 row marked
    /// `content_hash_scope = "canonical_name"` stores
    /// `compound_content_hash(blake3(content), canonical_name)`, and its seed is
    /// the name of the workflow that wrote it, which links the row by this edge
    /// in the same transaction (the executor's `executes` loop, and
    /// `workflow_steps::add_step`). Returning every executing workflow rather
    /// than one keeps the caller's rule simple — a match against ANY of them is
    /// sound — and an empty result (no edge, or none visible to `viewer`) means
    /// the seed is unrecoverable, which the caller reports as undecided.
    ///
    /// Viewer-scoped on the edge like `resolve_steps_to_heads`, and on the
    /// joined `workflows` row, which carries its plan's tenancy since
    /// migration 183 (ruling R-74): run it on the caller's STAMPED connection
    /// so the in-query predicate and the row security agree. A step executed
    /// only by workflows the caller does not read has no recoverable seed for
    /// that caller (an empty result).
    ///
    /// RETRACTED edges are included ON PURPOSE — there is deliberately no
    /// `e.valid_to IS NULL` filter here, unlike the house-style edge read. The
    /// seed is a fact about who WROTE the row, and a soft retraction
    /// (`EdgeRepository::retract`, MCP `delete_edge`) does not change that.
    /// Filtering retracted edges would let anyone who can retract the
    /// `executes` edge downgrade a tampered row from `mismatch` to
    /// `not_applicable`. Including them is sound, because a match still needs a
    /// blake3 preimage of the stored digest. Pinned by
    /// `store_workflow_hash_scope::retracting_the_executes_edge_does_not_mask_tampering`.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    pub async fn executing_canonical_names<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        claim_id: Uuid,
    ) -> Result<Vec<String>, DbError> {
        let sql = viewer.splice(
            "SELECT DISTINCT w.canonical_name \
             FROM edges e \
             JOIN workflows w ON w.id = e.source_id \
             WHERE e.target_id = $1 AND e.relationship = 'executes' \
               AND e.source_type = 'workflow' AND e.target_type = 'claim' \
               /* {EDGE_VISIBILITY:e} */ \
               /* {VISIBILITY:w} */ \
             ORDER BY w.canonical_name",
            2,
        );
        let mut q = sqlx::query_scalar::<_, String>(&sql).bind(claim_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        q.fetch_all(executor).await.map_err(DbError::from)
    }

    /// The ids of every workflow that EXECUTES the step lineage of `claim_id`:
    /// a `workflow —executes→ claim` edge into `claim_id` itself or into any
    /// claim sharing its non-null `step_lineage_id`. Ascending by id.
    ///
    /// Exists for the `evolve_step` authority gate (MCP
    /// `tools/evolve_step.rs`, REST `routes/workflows.rs::evolve_step`), which
    /// requires workflow authority over EVERY workflow returned. The lineage is
    /// read, not just the parent's own edges, because `executes` stays on the
    /// frozen step when it is evolved (`migrate_superseded_edges`' step-lineage
    /// rule): the new head is executed by nothing directly, and a gate keyed on
    /// the parent's edges would admit anyone to the second evolve. A parent
    /// with no lineage yet (`evolve_step` mints one for it) is its own lineage.
    ///
    /// RETRACTED edges are included ON PURPOSE, as in
    /// [`Self::executing_canonical_names`]. Any principal that writes the
    /// owning group of a group-private `executes` edge can retract it
    /// (`EdgeRepository::retract_by_id`), so filtering on `valid_to` would let
    /// that writer lift the gate it is held to. Edge `properties` (e.g.
    /// `plan_index`, which the same writers can rewrite) play no part.
    ///
    /// NOT viewer-spliced, deliberately: this is an authority read, and an
    /// in-query viewer predicate could only remove workflows from the set the
    /// caller must hold authority over. It runs on the caller's own write
    /// transaction, so the one filter left is the row security that session is
    /// held to: a lineage member or `executes` edge that row security hides
    /// from the caller is not in the set. Since migration 219 an `executes`
    /// edge takes its PLAN's tenancy too, so a group plan's edge onto a public
    /// step is hidden from a non-member. The gates therefore also read
    /// [`Self::step_lineage_executors`], the same set read unfiltered, and
    /// check every workflow in it that this read did not return.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn workflows_executing_step_lineage(
        conn: &mut sqlx::PgConnection,
        claim_id: Uuid,
    ) -> Result<Vec<Uuid>, DbError> {
        // The workflow ids come from the edges alone, not from a join to
        // `workflows`: since migration 183 that table has row security keyed
        // on each plan's tenancy, and a join would drop a workflow whose row
        // the caller cannot read from the set it must hold authority over.
        // Such a workflow stays in the set, and its authority check (which
        // reads the row) then refuses.
        sqlx::query_scalar(
            "SELECT DISTINCT e.source_id \
             FROM edges e \
             WHERE e.relationship = 'executes' \
               AND e.source_type = 'workflow' AND e.target_type = 'claim' \
               AND (e.target_id = $1 \
                    OR e.target_id IN ( \
                        SELECT m.id FROM claims m \
                        JOIN claims p ON p.step_lineage_id = m.step_lineage_id \
                        WHERE p.id = $1)) \
             ORDER BY e.source_id",
        )
        .bind(claim_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(DbError::from)
    }

    /// Whether `claim_id` is shaped as a workflow STEP, as `viewer` reads it:
    /// a claim at plan level 2 (the non-throwing form of the level predicate
    /// the plan-order readers apply to `executes` targets) that carries a
    /// `step_lineage_id`. Only the workflow writers set that column (the
    /// ingest executor for level-2 and level-3 plan claims, `add_step`,
    /// `evolve_step`), so it tells a step from a level-2 document paragraph or
    /// a claim whose `properties.level` a caller set. It checks SHAPE, not
    /// provenance: `evolve_step` (`revises`, level 2) on a caller's own claim
    /// that no workflow executes needs no workflow authority and back-fills a
    /// lineage onto it, so a caller can make its own claim step-shaped. That
    /// grants nothing new: the `executes` adopter already needs authority over
    /// the workflow and could write the same step with `add_step`.
    ///
    /// Exists for MCP `link_hierarchical`'s `executes` gate (backlog
    /// 298317a7): outside the plan's own lineage it adopts only a step-shaped
    /// target, because the plan readers and the outcome reports take every
    /// level-2 `executes` target as a step, and `evolve_step` and a step-claim
    /// `invokes` gate on the workflows executing a step's lineage.
    ///
    /// Run it on the caller's STAMPED transaction (the spliced predicate and
    /// the row security then agree). A claim the viewer cannot read is not
    /// step-shaped to it.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn is_step_shaped(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        claim_id: Uuid,
    ) -> Result<bool, DbError> {
        let sql = viewer.splice(
            "SELECT EXISTS ( \
               SELECT 1 FROM claims c \
               WHERE c.id = $1 AND c.step_lineage_id IS NOT NULL \
                 AND btrim(c.properties->>'level') ~ '^[+]?0*2$' \
                 /* {VISIBILITY:c} */ \
             )",
            2,
        );
        let mut q = sqlx::query_scalar::<_, bool>(&sql).bind(claim_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_one(&mut *conn).await?)
    }

    /// Every workflow that executes the step lineage of `claim_id`, read
    /// UNFILTERED: the set [`Self::workflows_executing_step_lineage`] returns
    /// to a session that reads every row (same lineage, same edges, retracted
    /// ones included, no join to `workflows`), through migration 219's
    /// definer `epigraph_step_lineage_executors`.
    ///
    /// Exists for the `evolve_step` authority gates (REST
    /// `routes/workflows.rs::require_api_lineage_authority`, MCP
    /// `tools/evolve_step.rs::require_lineage_authority`), which need
    /// authority over every such workflow, including one whose `executes`
    /// edge, lineage member or row the caller cannot see. The ids are the
    /// SERVER's: a gate must answer any refusal over an id the caller's own
    /// read did not return exactly as a missing parent, and never hand the id
    /// to the caller.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn step_lineage_executors(
        conn: &mut sqlx::PgConnection,
        claim_id: Uuid,
    ) -> Result<Vec<Uuid>, DbError> {
        sqlx::query_scalar("SELECT w FROM public.epigraph_step_lineage_executors($1) AS w")
            .bind(claim_id)
            .fetch_all(&mut *conn)
            .await
            .map_err(DbError::from)
    }

    /// Serialize an `evolve_step` against every concurrent `executes` edge
    /// into the step lineage of `parent` (backlog bf2e9aa6), on the evolve's
    /// own transaction: lock the parent's row `FOR UPDATE`, then take the
    /// lineage's advisory lock EXCLUSIVELY ([`STEP_LINEAGE_LOCK`], keyed on
    /// the parent's `COALESCE(step_lineage_id, id)`), held to the end of the
    /// transaction. Returns `false`, having locked nothing, when the parent's
    /// row is not found on this session; the act's own `FOR UPDATE` read then
    /// answers it.
    ///
    /// # Why
    ///
    /// The `evolve_step` gates hold the caller to workflow authority over
    /// every workflow in [`Self::workflows_executing_step_lineage`] /
    /// [`Self::step_lineage_executors`]. Read before any lock, an `executes`
    /// edge committed between that read and the evolve's commit was not
    /// gated: the evolve changed what the newly attached workflow resolves to
    /// without authority over it. Locking the parent's row alone does not
    /// close that, because an edge onto another member of the lineage does not
    /// touch it. So every `executes` writer takes the same advisory key in
    /// SHARE mode before its INSERT ([`Self::lock_step_lineage_shared`], from
    /// `EdgeRepository`'s connection writers), and a gate that reads its set
    /// after this lock sees every such edge that committed, or waits for the
    /// writer that has one in flight. Writers do not block one another.
    ///
    /// The row lock comes first because it pins the key: a lineage id is only
    /// ever back-filled onto a parent under that row's `FOR UPDATE`
    /// (`ClaimRepository::evolve_step_conn`), so the key read here is the key
    /// until this transaction ends. A writer that read a NULL lineage before a
    /// concurrent back-fill keys on the claim id, which is the key the
    /// back-filling evolve holds, so it waits for that evolve. The back-fill
    /// gives the lineage a NEW id, so once that evolve commits the claim id is
    /// a stale key that the next evolve of the lineage no longer takes; the
    /// writer therefore re-reads the key after its lock is granted and also
    /// takes the new one ([`Self::lock_step_lineage_shared`]) before it
    /// inserts.
    ///
    /// It never waits for the key while it holds the row. A writer of an
    /// `executes` edge holds the key when its INSERT locks the edge's ends
    /// `FOR KEY SHARE` (migration 544), the parent's row among them, so the two
    /// would deadlock. When the key is taken, the row is given back, the key
    /// waited for and given back too, and both are asked for again.
    ///
    /// For at most [`EVOLVE_LOCK_WAIT`] in all: writers of links to the step can
    /// follow one another without a gap, and `FOR UPDATE` waits for each of them.
    /// Then the evolve is refused as a lost lock conflict, nothing written.
    ///
    /// # Errors
    /// [`crate::lock_conflict_refusal`] when the time is up; `DbError` if a query
    /// fails.
    pub async fn lock_step_lineage_for_evolve(
        conn: &mut sqlx::PgConnection,
        parent: Uuid,
    ) -> Result<bool, DbError> {
        use sqlx::Acquire;
        let until = std::time::Instant::now() + EVOLVE_LOCK_WAIT;
        loop {
            let mut turn = conn.begin().await?;
            let own = bound_statements(&mut turn, until).await?;
            let key: Result<Option<Uuid>, sqlx::Error> = sqlx::query_scalar(
                "-- VISIBILITY-EXEMPT: WRITE path. The evolve's own lock of the parent it is about to \
                 evolve, on the caller-stamped write transaction; returns the lineage key only.\n\
                 SELECT COALESCE(c.step_lineage_id, c.id) FROM claims c WHERE c.id = $1 FOR UPDATE",
            )
            .bind(parent)
            .fetch_optional(&mut *turn)
            .await;
            let key = match key {
                Err(e) if is_statement_timeout(&e) => {
                    turn.rollback().await?;
                    return Err(crate::lock_conflict_refusal());
                }
                key => key?,
            };
            let Some(key) = key else {
                turn.rollback().await?;
                return Ok(false);
            };
            let taken: bool = sqlx::query_scalar(
                "SELECT pg_try_advisory_xact_lock(hashtext($1), hashtext($2::uuid::text))",
            )
            .bind(STEP_LINEAGE_LOCK)
            .bind(key)
            .fetch_one(&mut *turn)
            .await?;
            if taken {
                sqlx::query("SELECT set_config('statement_timeout', $1, true)")
                    .bind(&own)
                    .execute(&mut *turn)
                    .await?;
                turn.commit().await?;
                return Ok(true);
            }
            turn.rollback().await?;
            let mut wait = conn.begin().await?;
            bound_statements(&mut wait, until).await?;
            let waited =
                sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2::uuid::text))")
                    .bind(STEP_LINEAGE_LOCK)
                    .bind(key)
                    .execute(&mut *wait)
                    .await;
            wait.rollback().await?;
            match waited {
                Err(e) if is_statement_timeout(&e) => return Err(crate::lock_conflict_refusal()),
                waited => waited?,
            };
        }
    }

    /// Take the advisory lock of the step lineage `claim_id` belongs to
    /// ([`STEP_LINEAGE_LOCK`], keyed on `COALESCE(step_lineage_id, id)`) in
    /// SHARE mode, held to the end of the transaction: what every writer of an
    /// `executes` edge onto `claim_id` takes before its INSERT, so that edge
    /// and an `evolve_step` of the same lineage
    /// ([`Self::lock_step_lineage_for_evolve`]) serialize (backlog bf2e9aa6).
    /// Called by `EdgeRepository`'s connection writers, so every workflow
    /// write path (`ingest`, `add_step`, `link_hierarchical`) takes it.
    ///
    /// The key is read under the writer's own row security, which returns a
    /// visible row's true `step_lineage_id`. A writer that cannot read
    /// `claim_id` is REFUSED (`DbError::NotFound`, the answer a missing claim
    /// gets, so a hidden one is not told apart), never keyed on the claim id:
    /// such a key would differ from the lineage key an evolve of that lineage
    /// holds, and the two would not serialize (security review of bf2e9aa6).
    /// No workflow path writes an `executes` edge onto a claim its stamp
    /// cannot read anyway: the ingest refuses such a reused claim by name
    /// (`ReusedClaimOutsideCallerGroups`) and `link_hierarchical` reads its
    /// target first, so the refusal costs no legitimate writer anything.
    ///
    /// The key is re-read after each lock is granted, and a changed key is
    /// locked too, until two reads agree. A writer that read a NULL lineage
    /// keys on the claim id and so queues behind an evolve back-filling that
    /// claim's lineage; but the back-fill writes a NEW lineage id, so once that
    /// evolve commits, the next evolve of the lineage keys on the new id and
    /// would not wait for a writer holding only the claim id (review of
    /// bf2e9aa6). The key only ever changes from NULL to a lineage id, once,
    /// under the back-filling evolve's exclusive lock on the old key, so the
    /// second read is final; the loop is bounded and refuses past the bound.
    ///
    /// # Errors
    /// `DbError::NotFound` when this session cannot read `claim_id` (on either
    /// read); `DbError::WriteRefused` if the key never settles; a database
    /// error if a query fails.
    pub async fn lock_step_lineage_shared(
        conn: &mut sqlx::PgConnection,
        claim_id: Uuid,
    ) -> Result<(), DbError> {
        // The key changes at most once (NULL to a lineage id), so the second
        // read settles it; one spare pass guards against a reading this
        // reasoning missed, and past it the write is refused, never let
        // through on a key the evolve may not hold.
        const MAX_LOCKS: usize = 3;
        let mut locked: Option<Uuid> = None;
        for _ in 0..MAX_LOCKS {
            let key: Option<Uuid> = sqlx::query_scalar(
                "-- VISIBILITY-EXEMPT: WRITE path. The lineage key of the claim an executes edge \
                 is about to target, for the writer's advisory lock; never returned to a \
                 caller.\n\
                 SELECT COALESCE(c.step_lineage_id, c.id) FROM claims c WHERE c.id = $1",
            )
            .bind(claim_id)
            .fetch_optional(&mut *conn)
            .await?;
            let Some(key) = key else {
                return Err(DbError::NotFound {
                    entity: "Claim".to_string(),
                    id: claim_id,
                });
            };
            if locked == Some(key) {
                return Ok(());
            }
            sqlx::query(
                "SELECT pg_advisory_xact_lock_shared(hashtext($1), hashtext($2::uuid::text))",
            )
            .bind(STEP_LINEAGE_LOCK)
            .bind(key)
            .execute(&mut *conn)
            .await?;
            locked = Some(key);
        }
        Err(DbError::WriteRefused {
            entity: "Claim".to_string(),
            id: claim_id,
            action: "executes edge: step lineage key did not settle".to_string(),
        })
    }

    /// Look up a workflow root by `(canonical_name, generation)`.
    pub async fn find_root_by_canonical<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        canonical_name: &str,
        generation: i32,
    ) -> Result<Option<Uuid>, DbError> {
        let row: Option<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM workflows WHERE canonical_name = $1 AND generation = $2",
        )
        .bind(canonical_name)
        .bind(generation)
        .fetch_optional(executor)
        .await?;
        Ok(row.map(|(id,)| id))
    }

    /// Return the highest existing `generation` for the given `canonical_name`,
    /// or `None` if no rows exist. Used by `improve_workflow_hierarchy` to
    /// pick the next generation for a variant.
    ///
    /// # Errors
    /// Returns `DbError` if the underlying query fails.
    pub async fn max_generation_by_canonical<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        canonical_name: &str,
    ) -> Result<Option<i32>, DbError> {
        // `SELECT MAX(...)` always returns exactly one row in PostgreSQL —
        // `NULL` when no source rows match. `fetch_one` matches that contract;
        // the inner `Option<i32>` carries the "no matching rows" signal.
        let (max_gen,): (Option<i32>,) =
            sqlx::query_as("SELECT MAX(generation) FROM workflows WHERE canonical_name = $1")
                .bind(canonical_name)
                .fetch_one(executor)
                .await?;
        Ok(max_gen)
    }

    /// Semantic search for workflows by embedding with hybrid scoring.
    pub async fn find_by_embedding<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        query_embedding: &[f32],
        min_truth: f64,
        limit: i64,
    ) -> Result<Vec<WorkflowRecallResult>, DbError> {
        let vec_str = crate::pgvector_literal(query_embedding);

        // `find_workflow`'s semantic path lands here. Workflow steps ARE
        // claims, so an unfiltered read returns another tenant's playbook text
        // verbatim. Four aliases across the CTE and the two correlated
        // subqueries; `e2` is a projection subquery, so its marker keeps a
        // parent id from leaking through an edge the viewer cannot read.
        let sql = viewer.splice(
            "WITH query_vec AS (SELECT $1::vector AS vec), \
             base AS ( \
                 SELECT c.id, c.content, c.truth_value, c.properties, \
                        1 - (c.embedding <=> q.vec) AS similarity, \
                        COALESCE(( \
                            SELECT COUNT(*) FROM edges e \
                            WHERE (e.source_id = c.id OR e.target_id = c.id) \
                              AND (e.valid_to IS NULL OR e.valid_to > now()) \
                              /* {EDGE_VISIBILITY:e} */ \
                        ), 0) AS edge_count \
                 FROM claims c, query_vec q \
                 WHERE c.embedding IS NOT NULL AND vector_norm(c.embedding) > 0 \
                   AND c.truth_value >= $2 \
                   AND (c.is_current IS NULL OR c.is_current = true) \
                   AND 'workflow' = ANY(c.labels) \
                   /* {VISIBILITY:c} */ \
             ) \
             SELECT b.id, b.content, b.truth_value, b.similarity, b.edge_count, b.properties, \
                    b.similarity * 0.6 + b.truth_value * 0.2 + LEAST(b.edge_count::float / 10.0, 1.0) * 0.2 AS hybrid_score, \
                    (SELECT e2.source_id::text FROM edges e2 \
                     WHERE e2.target_id = b.id AND e2.relationship IN ('variant_of', 'supersedes') \
                       AND (e2.valid_to IS NULL OR e2.valid_to > now()) \
                       /* {EDGE_VISIBILITY:e2} */ LIMIT 1) AS parent_id \
             FROM base b \
             ORDER BY hybrid_score DESC \
             LIMIT $3",
            4,
        );
        let mut q = sqlx::query_as::<_, WorkflowRecallRow>(&sql)
            .bind(&vec_str)
            .bind(min_truth)
            .bind(limit);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows: Vec<WorkflowRecallRow> = q.fetch_all(executor).await?;

        Ok(rows
            .into_iter()
            .map(|r| WorkflowRecallResult {
                claim_id: r.id,
                content: r.content,
                truth_value: r.truth_value,
                similarity: r.similarity,
                hybrid_score: r.hybrid_score,
                edge_count: r.edge_count,
                properties: r.properties,
                parent_id: r.parent_id,
            })
            .collect())
    }

    /// Text-based workflow search (fallback when embeddings unavailable).
    pub async fn find_by_text<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        query: &str,
        min_truth: f64,
        limit: i64,
    ) -> Result<Vec<WorkflowRecallResult>, DbError> {
        let pattern = format!("%{query}%");

        let sql = viewer.splice(
            "WITH base AS ( \
                 SELECT c.id, c.content, c.truth_value, c.properties, \
                        0.0::float8 AS similarity, \
                        COALESCE(( \
                            SELECT COUNT(*) FROM edges e \
                            WHERE (e.source_id = c.id OR e.target_id = c.id) \
                              AND (e.valid_to IS NULL OR e.valid_to > now()) \
                              /* {EDGE_VISIBILITY:e} */ \
                        ), 0) AS edge_count \
                 FROM claims c \
                 WHERE c.content ILIKE $1 AND c.truth_value >= $2 \
                   AND (c.is_current IS NULL OR c.is_current = true) \
                   AND 'workflow' = ANY(c.labels) \
                   /* {VISIBILITY:c} */ \
             ) \
             SELECT b.id, b.content, b.truth_value, b.similarity, b.edge_count, b.properties, \
                    b.truth_value * 0.5 + LEAST(b.edge_count::float / 10.0, 1.0) * 0.5 AS hybrid_score, \
                    (SELECT e2.source_id::text FROM edges e2 \
                     WHERE e2.target_id = b.id AND e2.relationship IN ('variant_of', 'supersedes') \
                       AND (e2.valid_to IS NULL OR e2.valid_to > now()) \
                       /* {EDGE_VISIBILITY:e2} */ LIMIT 1) AS parent_id \
             FROM base b \
             ORDER BY hybrid_score DESC \
             LIMIT $3",
            4,
        );
        let mut q = sqlx::query_as::<_, WorkflowRecallRow>(&sql)
            .bind(&pattern)
            .bind(min_truth)
            .bind(limit);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows: Vec<WorkflowRecallRow> = q.fetch_all(executor).await?;

        Ok(rows
            .into_iter()
            .map(|r| WorkflowRecallResult {
                claim_id: r.id,
                content: r.content,
                truth_value: r.truth_value,
                similarity: r.similarity,
                hybrid_score: r.hybrid_score,
                edge_count: r.edge_count,
                properties: r.properties,
                parent_id: r.parent_id,
            })
            .collect())
    }

    /// List workflow claims filtered by truth threshold and optional category label.
    ///
    /// `committed_only` leaves out, before the `LIMIT`, a workflow that waits for
    /// review or was rejected (migration 417). Without it they are returned, and
    /// the caller marks them.
    ///
    /// Generic over the executor so `routes/workflows.rs::list_workflows` and
    /// `routes/conventions.rs::list_skills` can each run it on the stamped
    /// connection [`crate::ScopedPool::read_as`] hands their handler. The two
    /// `fetch_all` calls below sit in MUTUALLY EXCLUSIVE branches, so a
    /// by-value `E` is consumed at most once and the bound does not have to be
    /// `&mut PgConnection`. The statement, its binds and its row shape are
    /// unchanged by the widening; it already took a `&Viewer` and already
    /// carried `/* {VISIBILITY:c} */`.
    pub async fn list<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        min_truth: f64,
        category: Option<&str>,
        committed_only: bool,
        limit: i64,
    ) -> Result<Vec<WorkflowListRow>, DbError> {
        if let Some(cat) = category {
            let sql = viewer.splice(
                "SELECT c.id, c.content, c.truth_value, c.labels, c.properties \
                 FROM claims c \
                 WHERE 'workflow' = ANY(c.labels) \
                   AND $1 = ANY(c.labels) \
                   AND c.truth_value >= $2 \
                   AND (c.is_current IS NULL OR c.is_current = true) \
                   AND (NOT $4 OR c.candidate_state = 'committed') \
                   /* {VISIBILITY:c} */ \
                 ORDER BY c.truth_value DESC \
                 LIMIT $3",
                5,
            );
            let mut q = sqlx::query_as::<_, WorkflowListRow>(&sql)
                .bind(cat)
                .bind(min_truth)
                .bind(limit)
                .bind(committed_only);
            if let Some(g) = viewer.group_bind() {
                q = q.bind(g);
            }
            q.fetch_all(executor).await.map_err(DbError::from)
        } else {
            let sql = viewer.splice(
                "SELECT c.id, c.content, c.truth_value, c.labels, c.properties \
                 FROM claims c \
                 WHERE 'workflow' = ANY(c.labels) \
                   AND c.truth_value >= $1 \
                   AND (c.is_current IS NULL OR c.is_current = true) \
                   AND (NOT $3 OR c.candidate_state = 'committed') \
                   /* {VISIBILITY:c} */ \
                 ORDER BY c.truth_value DESC \
                 LIMIT $2",
                4,
            );
            let mut q = sqlx::query_as::<_, WorkflowListRow>(&sql)
                .bind(min_truth)
                .bind(limit)
                .bind(committed_only);
            if let Some(g) = viewer.group_bind() {
                q = q.bind(g);
            }
            q.fetch_all(executor).await.map_err(DbError::from)
        }
    }

    /// Find all descendants of a workflow via `variant_of` or `supersedes` edges
    /// (for cascade deprecation). Only edges in force are walked
    /// ([`super::edge::EDGE_IN_FORCE`], spelled out per term here): a withdrawn
    /// link makes nothing a descendant, so it neither retires the claim behind
    /// it nor lets that claim refuse the cascade.
    pub async fn find_descendants<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        workflow_id: Uuid,
    ) -> Result<Vec<Uuid>, DbError> {
        // RECURSIVE: anchor AND recursive term both filtered.
        let sql = viewer.splice(
            "WITH RECURSIVE descendants AS ( \
                 SELECT source_id AS id FROM edges \
                 WHERE target_id = $1 AND relationship IN ('variant_of', 'supersedes') \
                   AND (valid_to IS NULL OR valid_to > now()) \
                   /* {EDGE_VISIBILITY:edges} */ \
                 UNION ALL \
                 SELECT e.source_id FROM edges e \
                 JOIN descendants d ON e.target_id = d.id \
                 WHERE e.relationship IN ('variant_of', 'supersedes') \
                   AND (e.valid_to IS NULL OR e.valid_to > now()) \
                   /* {EDGE_VISIBILITY:e} */ \
             ) \
             SELECT id FROM descendants",
            2,
        );
        let mut q = sqlx::query_as::<_, (Uuid,)>(&sql).bind(workflow_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows: Vec<(Uuid,)> = q.fetch_all(executor).await?;

        Ok(rows.into_iter().map(|(id,)| id).collect())
    }

    /// Walk up `variant_of` or `supersedes` edges to find the lineage root ancestor.
    ///
    /// Returns `workflow_id` itself if it has no parent (is already a root).
    /// The root is the ancestor with no outgoing `variant_of` or `supersedes`
    /// edge. A retired edge (`valid_to` reached) is no parent.
    pub async fn find_lineage_root<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        workflow_id: Uuid,
    ) -> Result<Uuid, DbError> {
        // Only the RECURSIVE term is marked. The `NOT EXISTS` is an EXCLUSION
        // test: filtering it would let an invisible parent edge stop excluding
        // its child, so a non-root would be reported as the root.
        let sql = viewer.splice(
            r#"
            WITH RECURSIVE ancestors AS (
                SELECT $1::uuid AS id
                UNION ALL
                SELECT e.target_id AS id
                FROM ancestors a
                JOIN edges e ON e.source_id = a.id
                    AND e.relationship IN ('variant_of', 'supersedes')
                    AND e.source_type = 'claim' AND e.target_type = 'claim'
                WHERE (e.valid_to IS NULL OR e.valid_to > now()) /* {EDGE_VISIBILITY:e} */
            )
            SELECT a.id FROM ancestors a
            WHERE NOT EXISTS (
                SELECT 1 FROM edges e
                WHERE e.source_id = a.id
                  AND e.relationship IN ('variant_of', 'supersedes')
                  AND e.source_type = 'claim' AND e.target_type = 'claim'
                  AND (e.valid_to IS NULL OR e.valid_to > now())
            )
            LIMIT 1
            "#,
            2,
        );
        let mut q = sqlx::query_as::<_, (Uuid,)>(&sql).bind(workflow_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let root: Option<(Uuid,)> = q.fetch_optional(executor).await?;

        Ok(root.map(|(id,)| id).unwrap_or(workflow_id))
    }

    /// The immediate parent of a workflow variant: the `target` of its outgoing
    /// `variant_of`/`supersedes` edge in force (the workflow this one was derived
    /// from). Returns `None` for a lineage root (no such outgoing edge). One hop only —
    /// unlike [`find_lineage_root`], which walks to the ancestral root. Matches
    /// that method's relationship set and claim→claim typing.
    ///
    /// The promotion gate compares a variant against its immediate parent; this
    /// resolves which workflow that is.
    pub async fn immediate_variant_parent<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        workflow_id: Uuid,
    ) -> Result<Option<Uuid>, DbError> {
        let sql = viewer.splice(
            r#"
            SELECT e.target_id
            FROM edges e
            WHERE e.source_id = $1
              AND e.relationship IN ('variant_of', 'supersedes')
              AND e.source_type = 'claim' AND e.target_type = 'claim'
              AND (e.valid_to IS NULL OR e.valid_to > now())
              /* {EDGE_VISIBILITY:e} */
            LIMIT 1
            "#,
            2,
        );
        let mut q = sqlx::query_as::<_, (Uuid,)>(&sql).bind(workflow_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let parent: Option<(Uuid,)> = q.fetch_optional(executor).await?;

        Ok(parent.map(|(id,)| id))
    }

    /// For each `executes`-edge from the workflow root, walk supersedes/revises
    /// edges to the latest head claim. Mirrors the resolution logic that
    /// previously lived in `epigraph-mcp::tools::workflow_hierarchical::build_resolved_steps`.
    ///
    /// # Errors
    /// Returns `DbError` if the database query fails.
    pub async fn resolve_steps_to_heads(
        pool: &PgPool,
        viewer: &crate::visibility::Viewer,
        workflow_id: Uuid,
    ) -> Result<Vec<ResolvedStep>, DbError> {
        // `ConnectionFailed`, as `LineageRepository::get_lineage` maps its
        // acquire: pool exhaustion is not a failing query.
        let mut conn = pool
            .acquire()
            .await
            .map_err(|source| DbError::ConnectionFailed { source })?;
        Self::resolve_steps_to_heads_conn(&mut conn, viewer, workflow_id).await
    }

    /// [`Self::resolve_steps_to_heads`] on a caller-supplied connection: the
    /// shape a request reaches through `ScopedPool::read_as`, so every read
    /// runs under the viewer's own session GUCs and row security agrees with
    /// the in-query predicates. The pool form delegates here, so the
    /// statements exist once. One connection serves one statement at a time,
    /// so the per-step head lookups run in sequence (the pool form used to
    /// run them concurrently on separate checkouts).
    ///
    /// # Errors
    /// As [`Self::resolve_steps_to_heads`].
    pub async fn resolve_steps_to_heads_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        workflow_id: Uuid,
    ) -> Result<Vec<ResolvedStep>, DbError> {
        // Pull all level=2 step claims under this workflow with their
        // step_lineage_id, in PLAN ORDER: the `plan_index` order below, then
        // reordered by the `step_follows` chain (`in_chain_order`, ruling R-38).
        //
        // The order key is the `plan_index` ordinal that
        // `epigraph_ingest_executor::execute_workflow_ingest_plan` records on the
        // `executes` edge, NOT `e.created_at`. Those edges are now written inside
        // ONE transaction, and `NOW()` is transaction-start time in PostgreSQL, so
        // they all share a `created_at` and the old `created_at, c.id` key returned
        // an arbitrary order. See that loop's comment for the measurement.
        // `created_at` remains the fallback so edges written before the ordinal
        // existed are ordered exactly as they were.
        let sql = viewer.splice(
            concat!(
            "SELECT c.id, c.step_lineage_id \
             FROM edges e \
             JOIN claims c ON c.id = e.target_id \
             WHERE e.source_id = $1 AND e.relationship = 'executes' AND (c.properties->>'level')::int = 2 \
               AND (e.valid_to IS NULL OR e.valid_to > now()) \
               /* {EDGE_VISIBILITY:e} */ /* {VISIBILITY:c} */ \
             ORDER BY ",
                plan_order_key!()
            ),
            2,
        );
        let mut sq = sqlx::query_as::<_, (Uuid, Option<Uuid>)>(&sql).bind(workflow_id);
        if let Some(g) = viewer.group_bind() {
            sq = sq.bind(g);
        }
        let step_rows: Vec<(Uuid, Option<Uuid>)> =
            sq.fetch_all(&mut *conn).await.map_err(DbError::from)?;
        // Plan order is the `step_follows` chain (ruling R-38): `add_step`
        // leaves a middle insert unindexed, so `plan_index` alone lists it last.
        let step_rows = in_chain_order(&mut *conn, viewer, step_rows, |r| r.0).await?;

        let mut heads_per_step: Vec<Vec<LineageHead>> = Vec::with_capacity(step_rows.len());
        for (_, step_lineage_id) in &step_rows {
            heads_per_step.push(match *step_lineage_id {
                Some(lineage_id) => {
                    ClaimRepository::latest_in_lineage(&mut *conn, viewer, lineage_id).await?
                }
                None => Vec::new(),
            });
        }

        let resolved = step_rows
            .into_iter()
            .enumerate()
            .zip(heads_per_step)
            .map(
                |((step_index, (frozen_claim_id, step_lineage_id)), heads)| {
                    let pending_resolution = heads.len() > 1;
                    ResolvedStep {
                        step_index,
                        frozen_claim_id,
                        step_lineage_id,
                        heads,
                        pending_resolution,
                    }
                },
            )
            .collect();
        Ok(resolved)
    }

    /// The workflow's level-2 step claims whose PLAN POSITION `viewer` can
    /// establish, in plan order: the lookup an outcome report maps each
    /// `step_index` through, shared by the MCP tool and the HTTP route so step
    /// N is one step on both transports. Element N is step N of the plan as a
    /// reader of EVERY row orders it AND the step `viewer` is shown at slot N;
    /// the list stops at the first slot where the two differ, or that `viewer`
    /// cannot read, or whose position the rule below cannot prove.
    ///
    /// Same order as [`Self::resolve_steps_to_heads`] (the `step_follows`
    /// chain, over the `plan_index` order, `created_at` only for edges that
    /// carry none: ruling R-38), and the same two predicates, on the edge and
    /// on the claim, for what `viewer` reads.
    ///
    /// # Run it on the caller's STAMPED transaction
    ///
    /// `conn` must be stamped with `viewer`. On an unstamped application
    /// session row security admits only public rows, so a group's own member
    /// would get none of its group-private steps back, without an error.
    ///
    /// # Only the common prefix of two orders is returned
    ///
    /// A step the viewer cannot read is absent from what it reads, so counting
    /// the visible steps would shift every visible step after a hidden one
    /// onto the hidden one's index, and an outcome row would be attributed to
    /// the WRONG step with no signal. What the viewer reads cannot always show
    /// that a step is missing: `add_step` leaves a middle insert's `executes`
    /// edge without a `plan_index` and rewires the chain around it, so a step
    /// another group owns inside a public plan's chain leaves no ordinal gap
    /// and no readable chain edge (backlog a1474e22). So the ORDER is computed
    /// over the whole plan, through migration 259's definer
    /// `epigraph_plan_step_skeleton`, which reads the plan's `executes` edges
    /// and `step_follows` pairs unfiltered and returns them with every claim
    /// the viewer did not read masked to an opaque token. No hidden claim id
    /// reaches the server or the caller.
    ///
    /// The definer masks CLAIMS, not edges: a hidden `step_follows` edge (or a
    /// hidden second `executes` edge) between steps the viewer reads comes
    /// back unmasked and can reorder the whole-plan chain, while the viewer is
    /// shown the order its OWN edges give (`resolve_steps_to_heads*`). So the
    /// caller's own order is computed too, exactly as those readers compute it
    /// (`viewer_plan_order`), and only the slots on which the two orders agree
    /// are listed (`common_plan_prefix`): every listed slot is both the true
    /// step and the step the caller sees there.
    ///
    /// On each order's edges (the whole plan's, and the viewer's), a step's
    /// position is provable when (`provable_plan_steps`):
    ///
    /// * The ingest executor numbers EVERY plan claim's `executes` edge
    ///   `0..n` (`plan_index`, phases included, so `plan_index` is not the step
    ///   index). A gap or repeat in the ordinals (an edge deleted from the
    ///   plan) means no later position holds; nothing from it on is listed.
    /// * Edges with no ordinal (written by `add_step`, or before the ordinal
    ///   existed) sort after every ordinal one. They are listed only when the
    ///   plan they follow is anchored: at least one ordinal edge, or (a plan
    ///   written before the ordinal) a level-1 phase edge.
    ///
    /// A step that is not listed is reported by the callers like an
    /// out-of-range index (NULL `step_claim_id`, disclosed as unresolved). The
    /// two are deliberately indistinguishable: the difference is the existence
    /// of a step the caller cannot see. A hidden PHASE moves no step, so it no
    /// longer cuts the list; a hidden step of ANOTHER plan (a step shared by
    /// two generations carries the other one's `step_follows` edges) is not a
    /// target of this plan and is ignored.
    ///
    /// # Errors
    /// Returns `DbError` if a query fails, including when migration 259 is
    /// not applied (the definer is missing: 42883).
    pub async fn plan_step_claim_ids(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        workflow_id: Uuid,
    ) -> Result<Vec<Uuid>, DbError> {
        // Every level, not only steps: the phases' ordinals are part of the
        // sequence a gap is detected in. The same two predicates, and the same
        // order key, as every plan-order reader.
        //
        // A step `delete_step` retired (its `executes` edge out of force) keeps
        // its ordinal as a non-step row (level NULL), so the hole does not cut
        // the positions after it. At most one row per ordinal: the retired row
        // is dropped when a live edge of this plan now holds that ordinal (an
        // append after deleting the last step reuses it) or an earlier retired
        // edge (by `(created_at, id)`) does (that append deleted in turn), or
        // it would read as a repeat and cut the plan there. Migration 364's
        // skeleton applies the same rules to the whole plan.
        let sql = viewer.splice(
            concat!(
            "SELECT c.id, CASE WHEN (e.valid_to IS NULL OR e.valid_to > now()) THEN c.properties->>'level' END, \
                    CASE WHEN e.properties->>'plan_index' ~ '^[0-9]{1,9}$' \
                         THEN (e.properties->>'plan_index')::int END \
             FROM edges e \
             JOIN claims c ON c.id = e.target_id \
             WHERE e.source_id = $1 AND e.relationship = 'executes' \
               AND ((e.valid_to IS NULL OR e.valid_to > now()) OR NOT EXISTS ( \
                    SELECT 1 FROM edges l \
                     WHERE l.source_id = e.source_id AND l.relationship = 'executes' \
                       AND l.id <> e.id \
                       AND ((l.valid_to IS NULL OR l.valid_to > now()) \
                            OR (l.created_at, l.id) < (e.created_at, e.id)) \
                       AND (CASE WHEN l.properties->>'plan_index' ~ '^[0-9]{1,9}$' \
                                 THEN (l.properties->>'plan_index')::int END) \
                         = (CASE WHEN e.properties->>'plan_index' ~ '^[0-9]{1,9}$' \
                                 THEN (e.properties->>'plan_index')::int END) \
                       /* {EDGE_VISIBILITY:l} */)) \
               /* {EDGE_VISIBILITY:e} */ /* {VISIBILITY:c} */ \
             ORDER BY ",
                plan_order_key!()
            ),
            2,
        );
        let mut q =
            sqlx::query_as::<_, (Uuid, Option<String>, Option<i32>)>(&sql).bind(workflow_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows: Vec<(Uuid, Option<String>, Option<i32>)> = q.fetch_all(&mut *conn).await?;
        let visible: Vec<Uuid> = rows
            .iter()
            .filter(|(_, lvl, _)| plan_level(lvl.as_deref()) == Some(2))
            .map(|(id, _, _)| *id)
            .collect();
        if visible.is_empty() {
            return Ok(Vec::new());
        }
        // The caller's own order: what `resolve_steps_to_heads*` shows it.
        let follows = step_follows_among(&mut *conn, viewer, &visible).await?;
        let shown = viewer_plan_order(&rows, &visible, &follows);
        // The whole plan's order, masked to the caller's steps.
        let skeleton = Self::plan_step_skeleton(&mut *conn, workflow_id, &visible).await?;
        let whole = visible_plan_prefix(&skeleton, &visible);
        Ok(common_plan_prefix(&whole, &shown))
    }

    /// Migration 259's `epigraph_plan_step_skeleton(workflow, visible)`: the
    /// plan's `executes` edges in plan-index order, read UNFILTERED, with each
    /// claim not in `visible` masked to its token. See
    /// [`Self::plan_step_claim_ids`].
    async fn plan_step_skeleton(
        conn: &mut sqlx::PgConnection,
        workflow_id: Uuid,
        visible: &[Uuid],
    ) -> Result<Vec<SkeletonRow>, DbError> {
        Ok(sqlx::query_as::<_, SkeletonRow>(
            "SELECT s.token, s.claim_id, s.level, s.plan_index, s.successors \
             FROM public.epigraph_plan_step_skeleton($1, $2) AS s \
             ORDER BY s.slot",
        )
        .bind(workflow_id)
        .bind(visible)
        .fetch_all(&mut *conn)
        .await?)
    }

    /// Whether `viewer` reads the plan `workflow_id`: its `workflows` row, and
    /// at least one of its STEPS (an `executes` edge into a level-2 claim,
    /// through the same edge and claim predicates as
    /// [`Self::plan_step_claim_ids`]).
    ///
    /// This is the outcome reports' authority predicate. Backlog c0ab097a (2),
    /// as ruled: a report is refused, with the same 404 as an unknown id,
    /// "when the caller can see no step of a workflow that has steps"; and
    /// ruling R-74: the decision is made PER PLAN. A step is not plan-specific
    /// (several workflow rows can execute the same step claim), so the row's
    /// own tenancy (migration 183, the plan's declared tenancy) is required
    /// too: a caller outside the group a plan was declared into is refused
    /// whatever steps it reads. It deliberately does NOT require a resolvable
    /// step prefix: a
    /// member whose first ordinal edge was re-owned still reads the rest of
    /// the plan and may report.
    ///
    /// # Only steps count
    ///
    /// A readable thesis (level 0), phase (level 1) or operation atom
    /// (level 3) `executes` edge does not admit a reporter: those claims can
    /// be public in a plan whose steps are group-private. (An operation atom
    /// is content-addressed in the namespace documents share, `atom_id`, and
    /// the executor links a public atom into a group-private plan.)
    ///
    /// # A step-less plan is refused to every caller
    ///
    /// A plan with no step at all (a generation-0 thesis scaffold before its
    /// first `add_step`, or a root with no `executes` edge) is answered 404 to
    /// every reporter, as before the row carried tenancy: reporting a run of a
    /// plan with no steps attributes nothing either way.
    ///
    /// The level match is the readers' (`(level)::int = 2`, whitespace and a
    /// leading `+` or zeros allowed) without the cast, so a non-numeric level
    /// on some other target cannot fail the check.
    ///
    /// Run it on the caller's STAMPED transaction, as
    /// [`Self::plan_step_claim_ids`] must be: the row's own row security and
    /// the in-query predicate then agree.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn viewer_reads_plan_structure(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        workflow_id: Uuid,
    ) -> Result<bool, DbError> {
        let sql = viewer.splice(
            "SELECT EXISTS ( \
               SELECT 1 FROM workflows w \
               WHERE w.id = $1 /* {VISIBILITY:w} */ \
             ) AND EXISTS ( \
               SELECT 1 FROM edges e \
               JOIN claims c ON c.id = e.target_id \
               WHERE e.source_id = $1 AND e.relationship = 'executes' \
                 AND (e.valid_to IS NULL OR e.valid_to > now()) \
                 AND btrim(c.properties->>'level') ~ '^[+]?0*2$' \
                 /* {EDGE_VISIBILITY:e} */ /* {VISIBILITY:c} */ \
             )",
            2,
        );
        let mut q = sqlx::query_scalar::<_, bool>(&sql).bind(workflow_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_one(&mut *conn).await?)
    }

    /// Record one hierarchical outcome report's COUNTERS on `workflows.metadata`:
    /// lock the row, check that `viewer` reads the plan, answer a repeated
    /// idempotency key with the stored result, else recompute the rolling
    /// counters and write them back. See [`HierarchicalOutcomeRecord`] for the
    /// three answers; only `Recorded` wrote anything.
    ///
    /// The one implementation of the counter half of `report_hierarchical_outcome`,
    /// shared by the MCP tool and the HTTP route (backlog c34a0643), which each
    /// used to carry their own copy of this SQL.
    ///
    /// # Serialized by the row lock
    ///
    /// The read takes `FOR UPDATE`, so two concurrent reports on one workflow
    /// serialize: the second waits for the first to commit and then reads ITS
    /// counters, instead of both reading `use_count = n` and writing `n + 1`.
    /// The lock is held until the caller's transaction ends, so a caller that
    /// writes the run's step rows on the same transaction keeps the report all
    /// or nothing.
    ///
    /// # Idempotency (backlog 9928b61f)
    ///
    /// With `idempotency_key`, the key lookup runs AFTER the lock, on a fresh
    /// statement: a retry that raced the original waits for it and then finds
    /// its committed report row, so it is answered `Replayed` and moves no
    /// counter. The key is scoped to (workflow, reporting principal); it runs
    /// after the plan check too, so a caller that cannot read the plan learns
    /// nothing about which keys exist. A key names ONE report: a reuse is
    /// answered with the first report's result whatever else it says.
    ///
    /// # Visibility
    ///
    /// Run it on the caller's STAMPED transaction. A reader of the plan may
    /// report, but since migration 237 only a writer of the row's owner group
    /// may UPDATE (or row-lock) a `workflows` row, so the lock and the counter
    /// write go through 237's two definers, which admit the row exactly when
    /// the session READS it (183's `workflows_read`, restated in the body).
    /// [`Self::viewer_reads_plan_structure`] then requires a readable STEP, on
    /// the stamp. The counter definer writes only the four counter keys, and
    /// the report rows are admitted by migration 221's policies only through
    /// that same row.
    ///
    /// # Errors
    /// Returns `DbError` if a query fails, and `DbError::InvalidData` for a
    /// stored result that does not decode.
    pub async fn record_hierarchical_outcome(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        workflow_id: Uuid,
        success: bool,
        variance: f64,
        idempotency_key: Option<&str>,
    ) -> Result<HierarchicalOutcomeRecord, DbError> {
        // Migration 237's lock definer (`lock_for_plan_edit`'s too): the UPDATE
        // policy admits only a writer of the row's owner group, and a row lock
        // is checked against it, so a reader's `FOR UPDATE` on the stamp would
        // see no row. The definer restates the READ predicate (183's
        // `workflows_read`).
        let locked: bool = sqlx::query_scalar("SELECT public.epigraph_workflow_lock_readable($1)")
            .bind(workflow_id)
            .fetch_one(&mut *conn)
            .await?;
        if !locked {
            return Ok(HierarchicalOutcomeRecord::NotFound);
        }
        if !Self::viewer_reads_plan_structure(conn, viewer, workflow_id).await? {
            return Ok(HierarchicalOutcomeRecord::NotFound);
        }

        if let Some(key) = idempotency_key {
            let sql = viewer.splice(
                "SELECT r.id, r.result, r.run_id FROM workflow_outcome_reports r \
                 JOIN workflows w ON w.id = r.workflow_id \
                 WHERE r.workflow_id = $1 \
                   AND r.reporter_id IS NOT DISTINCT FROM $2 \
                   AND r.idempotency_key = $3 \
                   /* {VISIBILITY:w} */",
                4,
            );
            let mut q = sqlx::query_as::<_, (Uuid, serde_json::Value, Option<Uuid>)>(&sql)
                .bind(workflow_id)
                .bind(viewer.principal())
                .bind(key);
            if let Some(g) = viewer.group_bind() {
                q = q.bind(g);
            }
            if let Some((report_id, stored, run_id)) = q.fetch_optional(&mut *conn).await? {
                let result: HierarchicalOutcomeResult =
                    serde_json::from_value(stored).map_err(|e| DbError::InvalidData {
                        reason: format!(
                            "workflow_outcome_reports {report_id}: stored result does not \
                             decode: {e}"
                        ),
                    })?;
                return Ok(HierarchicalOutcomeRecord::Replayed {
                    report_id,
                    result,
                    run_id,
                });
            }
        }

        // Migration 237's counter definer computes the four counters from the
        // stored ones (`HierarchicalOutcomeCounters::after_report`'s rules) and
        // writes only those keys, so a reader moves no other part of the row.
        let stored: serde_json::Value =
            sqlx::query_scalar("SELECT public.epigraph_workflow_record_outcome($1, $2, $3)")
                .bind(workflow_id)
                .bind(success)
                .bind(variance)
                .fetch_one(&mut *conn)
                .await?;
        let counters: HierarchicalOutcomeCounters = serde_json::from_value(stored.clone())
            .map_err(|e| DbError::InvalidData {
                reason: format!(
                    "workflow {workflow_id}: the recorded counters {stored} do not decode: {e}"
                ),
            })?;
        Ok(HierarchicalOutcomeRecord::Recorded(counters))
    }

    /// The group a reporter-owned outcome row of this session would be
    /// stamped with (migration 363): `epigraph_writer_group()`, the session
    /// principal's acting operator's personal group or its own personal group,
    /// when the session writes it; `None` for a session with neither (no
    /// principal included). A transport asks this before writing an
    /// [`ReporterStanding::Outsider`] report so it can refuse with a reason
    /// instead of the database's bare 42501.
    ///
    /// # Errors
    /// Returns `sqlx::Error` if the query fails.
    pub async fn reporter_write_group<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
    ) -> Result<Option<Uuid>, sqlx::Error> {
        sqlx::query_scalar("SELECT public.epigraph_writer_group()")
            .fetch_one(executor)
            .await
    }

    /// Write the `workflow_outcome_reports` row (migration 221) of a report
    /// [`Self::record_hierarchical_outcome`] answered `Recorded`, on the SAME
    /// transaction, after its step rows: what the report said (`success`,
    /// `quality`, `run_label`, `outcome_details`, its idempotency key) and its
    /// [`HierarchicalOutcomeResult`]. The reporter is `viewer`'s principal, the
    /// same one the key lookup matched on. Returns the row id.
    ///
    /// # Tenancy (migration 363)
    ///
    /// The row's pair is stamped by the database, never bound here: the
    /// plan's for [`ReporterStanding::Promoting`] and
    /// [`ReporterStanding::PlanTenant`] (and it then follows the plan), the
    /// reporter's own default write group, `'group'`, for
    /// [`ReporterStanding::Outsider`]. `reporter_owned` and
    /// `counts_for_promotion` are bound from the standing. The row's policy
    /// admits a plan-tenanted row exactly when the session reads the workflow,
    /// and a reporter-owned one when the session reads the workflow and writes
    /// the group the row is stamped with; the caller has just locked the
    /// workflow row through the same viewer.
    ///
    /// # Errors
    /// Returns `DbError` if the insert fails, including a duplicate key (which
    /// the row lock rules out for callers that hold it) and 42501 for
    /// an outsider that writes no default group.
    pub async fn insert_hierarchical_outcome_report(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        report: NewHierarchicalOutcomeReport<'_>,
    ) -> Result<Uuid, DbError> {
        let result = serde_json::to_value(report.result).map_err(|e| DbError::InvalidData {
            reason: format!("hierarchical outcome result does not encode: {e}"),
        })?;
        // The insert names the workflow by id; the row's own policy (migration
        // 363) requires the session to read it, and the in-query predicate
        // states the same rule so a reader of this function need not know it.
        let sql = viewer.splice(
            "INSERT INTO workflow_outcome_reports \
                 (workflow_id, reporter_id, idempotency_key, success, quality, run_label, \
                  outcome_details, result, reporter_owned, counts_for_promotion, metrics, \
                  run_id) \
             SELECT w.id, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12 FROM workflows w \
             WHERE w.id = $1 /* {VISIBILITY:w} */ \
             RETURNING id",
            13,
        );
        // An empty object says nothing: stored as NULL, like no object.
        let metrics = report
            .metrics
            .filter(|m| !m.is_empty())
            .map(serde_json::to_value)
            .transpose()
            .map_err(|e| DbError::InvalidData {
                reason: format!("hierarchical outcome metrics do not encode: {e}"),
            })?;
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql)
            .bind(report.workflow_id)
            .bind(viewer.principal())
            .bind(report.idempotency_key)
            .bind(report.success)
            .bind(report.quality)
            .bind(report.run_label)
            .bind(report.outcome_details)
            .bind(result)
            .bind(report.standing.reporter_owned())
            .bind(report.standing.counts_for_promotion())
            .bind(metrics)
            .bind(report.run_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        q.fetch_optional(&mut *conn)
            .await?
            .ok_or_else(|| DbError::InvalidData {
                reason: format!(
                    "workflow {} is not readable on this transaction; no outcome report written",
                    report.workflow_id
                ),
            })
    }

    /// Resolve `(canonical_name, step_index)` to a single step claim UUID for the
    /// name+index addressing mode of `evolve_step` / `update_with_evidence`
    /// (issue #352). Targets the **latest generation** of the named workflow and
    /// the same `executes`-edge ordering as [`resolve_steps_to_heads`], so the
    /// three step-facing tools address steps identically to
    /// `report_hierarchical_outcome`.
    ///
    /// With `prefer_head = true` returns the current head of the step's lineage
    /// (what `evolve_step` should branch from and where fresh evidence should
    /// land), falling back to the frozen original when the lineage is empty or
    /// legacy; with `prefer_head = false` returns the frozen original step claim.
    /// Returns `Ok(None)` when the workflow name is unknown or `step_index` is
    /// out of range.
    ///
    /// "Current head" means a head with `is_current` (newest first): a head
    /// is structural (no incoming `supersedes` edge), so a claim retired
    /// without one is still listed as a head, and superseding it is refused
    /// by `evolve_step_conn` with an opaque guard error (bridge 00132b1d).
    /// When the lineage has heads and NONE is current, this refuses with
    /// [`DbError::InvalidData`] naming the retired head, rather than handing
    /// back a claim the caller cannot evolve or should not attach evidence to.
    ///
    /// # The connection decides what this can see
    ///
    /// The step walk filters by `viewer` in the query, but on the application
    /// role row security ALSO filters by whatever tenancy context the
    /// connection carries. A raw pool connection carries none, so a
    /// group-private workflow's steps and `executes` edges are dropped by the
    /// session policy and this answers `Ok(None)` to the group's own members.
    /// A request path therefore calls [`Self::resolve_step_claim_conn`] on a
    /// connection stamped with the same viewer; this pool form only acquires
    /// and delegates, for callers that run on a role row security does not
    /// filter (tests, maintenance).
    ///
    /// # Errors
    /// Returns `DbError` if a database query fails, and
    /// `DbError::InvalidData` when every head of the step's lineage is retired.
    pub async fn resolve_step_claim(
        pool: &PgPool,
        viewer: &crate::visibility::Viewer,
        canonical_name: &str,
        step_index: usize,
        prefer_head: bool,
    ) -> Result<Option<Uuid>, DbError> {
        let mut conn = pool
            .acquire()
            .await
            .map_err(|source| DbError::ConnectionFailed { source })?;
        Self::resolve_step_claim_conn(&mut conn, viewer, canonical_name, step_index, prefer_head)
            .await
    }

    /// [`Self::resolve_step_claim`] on a caller-supplied connection: the
    /// primitive. All three statements (the latest generation, the root at
    /// that generation and the step walk) run on `conn`, so on a connection
    /// stamped with `viewer` they see exactly the rows that viewer may read.
    ///
    /// # Errors
    /// As [`Self::resolve_step_claim`].
    pub async fn resolve_step_claim_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        canonical_name: &str,
        step_index: usize,
        prefer_head: bool,
    ) -> Result<Option<Uuid>, DbError> {
        let Some(max_gen) = Self::max_generation_by_canonical(&mut *conn, canonical_name).await?
        else {
            return Ok(None);
        };
        let Some(workflow_id) =
            Self::find_root_by_canonical(&mut *conn, canonical_name, max_gen).await?
        else {
            return Ok(None);
        };
        let steps = Self::resolve_steps_to_heads_conn(conn, viewer, workflow_id).await?;
        let Some(step) = steps.into_iter().nth(step_index) else {
            return Ok(None);
        };
        let target = if prefer_head {
            let current = step.heads.iter().find(|h| h.is_current);
            if let (None, Some(retired)) = (current, step.heads.first()) {
                let reason = format!(
                    "step {step_index} of workflow '{canonical_name}': its lineage head {} is \
                     retired (is_current=false, with no supersedes edge), so it cannot be \
                     evolved or take evidence; revive or re-ingest the step first",
                    retired.id
                );
                return Err(DbError::InvalidData { reason });
            }
            current.map_or(step.frozen_claim_id, |h| h.id)
        } else {
            step.frozen_claim_id
        };
        Ok(Some(target))
    }

    /// Batched variant of [`resolve_steps_to_heads`] — resolves all workflows
    /// in a single pair of round-trips (one seed query + one head query)
    /// instead of O(N × M) calls.
    ///
    /// Returns a `HashMap` keyed by workflow_id. Each value is the same
    /// `Vec<ResolvedStep>` that `resolve_steps_to_heads` would return for
    /// that workflow. Workflows with no steps map to an empty Vec; workflows
    /// not in the input do not appear in the result.
    ///
    /// # Errors
    /// Returns `DbError` if either database query fails.
    ///
    /// # Why `&mut PgConnection` and not `E: PgExecutor`
    ///
    /// The two round-trips below are SEQUENTIAL, not exclusive branches: the
    /// second is built from the first's rows. A by-value `E: PgExecutor<'e>` is
    /// consumed by the first `fetch_all`, so that bound does not compile here —
    /// and reborrowing a connection is what lets both statements run under the
    /// ONE tenancy stamp `routes/workflows.rs::find_workflow_hierarchical`
    /// acquires. It already took a `&Viewer` and already spliced it into both
    /// statements; the SQL, the binds and the row shapes are unchanged.
    pub async fn resolve_steps_to_heads_batched(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        workflow_ids: &[Uuid],
    ) -> Result<HashMap<Uuid, Vec<ResolvedStep>>, DbError> {
        // Short-circuit: nothing to do.
        if workflow_ids.is_empty() {
            return Ok(HashMap::new());
        }

        // ── Round-trip 1: fetch all step seeds (level=2) for all workflow IDs. ──
        // Order matches the single-workflow function: the `plan_index` ordinal
        // first, `(e.created_at ASC, c.id ASC)` only as the fallback for edges
        // that predate it. This batched twin was left on the bare `created_at`
        // key when `resolve_steps_to_heads` was moved to `plan_index`, so once a
        // plan's edges were written in one transaction (one shared `NOW()`), the
        // `step_index` it assigns below followed `c.id` — a content-derived UUID
        // — while its single-workflow sibling followed the plan.
        #[derive(sqlx::FromRow)]
        struct StepSeedRow {
            workflow_id: Uuid,
            frozen_claim_id: Uuid,
            step_lineage_id: Option<Uuid>,
        }

        let seed_sql = viewer.splice(
            concat!(
                "SELECT \
               e.source_id AS workflow_id, \
               c.id        AS frozen_claim_id, \
               c.step_lineage_id \
             FROM edges e \
             JOIN claims c ON c.id = e.target_id \
             WHERE e.source_id = ANY($1) \
               AND e.relationship = 'executes' \
               AND (c.properties->>'level')::int = 2 \
               AND (e.valid_to IS NULL OR e.valid_to > now()) \
               /* {EDGE_VISIBILITY:e} */ /* {VISIBILITY:c} */ \
             ORDER BY e.source_id, \
                      ",
                plan_order_key!()
            ),
            2,
        );
        let mut sq = sqlx::query_as::<_, StepSeedRow>(&seed_sql).bind(workflow_ids);
        if let Some(g) = viewer.group_bind() {
            sq = sq.bind(g);
        }
        let seed_rows: Vec<StepSeedRow> = sq.fetch_all(&mut *conn).await.map_err(DbError::from)?;

        // Plan order is each workflow's `step_follows` chain (ruling R-38), as
        // in the single-workflow function: one more round trip for every
        // workflow's chain pairs, then a per-workflow reorder (a pair whose
        // ends are in different workflows' sets is ignored by the walk).
        let all_ids: Vec<Uuid> = seed_rows.iter().map(|r| r.frozen_claim_id).collect();
        let follows = step_follows_among(&mut *conn, viewer, &all_ids).await?;
        let mut workflow_order: Vec<Uuid> = Vec::new();
        let mut seeds_by_workflow: HashMap<Uuid, Vec<StepSeedRow>> = HashMap::new();
        for row in seed_rows {
            if !seeds_by_workflow.contains_key(&row.workflow_id) {
                workflow_order.push(row.workflow_id);
            }
            seeds_by_workflow
                .entry(row.workflow_id)
                .or_default()
                .push(row);
        }
        let seed_rows: Vec<StepSeedRow> = workflow_order
            .iter()
            .filter_map(|w| seeds_by_workflow.remove(w))
            .flat_map(|rows| {
                let ids: Vec<Uuid> = rows.iter().map(|r| r.frozen_claim_id).collect();
                reorder_rows(rows, &ids, &follows, |r| r.frozen_claim_id)
            })
            .collect();

        // Initialise the result map with an empty Vec for every requested workflow
        // so callers get a deterministic entry even for step-less workflows.
        let mut result: HashMap<Uuid, Vec<ResolvedStep>> =
            workflow_ids.iter().map(|id| (*id, Vec::new())).collect();

        if seed_rows.is_empty() {
            return Ok(result);
        }

        // Build per-workflow step lists and collect the set of lineage_ids to query.
        // Preserve ordering: seeds are already in (workflow_id, plan order) order.
        // We need per-workflow sequential step_index, so we track a counter per workflow.
        let mut step_index_counter: HashMap<Uuid, usize> = HashMap::new();

        // Intermediate structure before heads are filled in.
        struct PartialStep {
            step_index: usize,
            frozen_claim_id: Uuid,
            step_lineage_id: Option<Uuid>,
        }

        let mut partial_by_workflow: HashMap<Uuid, Vec<PartialStep>> = HashMap::new();
        let mut all_lineage_ids: Vec<Uuid> = Vec::new();

        for row in seed_rows {
            let idx = step_index_counter.entry(row.workflow_id).or_insert(0);
            let step_index = *idx;
            *idx += 1;

            if let Some(lid) = row.step_lineage_id {
                all_lineage_ids.push(lid);
            }

            partial_by_workflow
                .entry(row.workflow_id)
                .or_default()
                .push(PartialStep {
                    step_index,
                    frozen_claim_id: row.frozen_claim_id,
                    step_lineage_id: row.step_lineage_id,
                });
        }

        // ── Round-trip 2: fetch all heads for all non-null lineage_ids at once. ──
        // Mirrors `latest_in_lineage`: claims with step_lineage_id in the set
        // and no incoming `supersedes` edge.  ORDER BY c.created_at DESC (same
        // as the single-lineage function).
        let mut heads_by_lineage: HashMap<Uuid, Vec<LineageHead>> = HashMap::new();

        if !all_lineage_ids.is_empty() {
            #[derive(sqlx::FromRow)]
            struct HeadRow {
                lineage_id: Uuid,
                id: Uuid,
                content: String,
                truth_value: f64,
                created_at: chrono::DateTime<chrono::Utc>,
                is_current: bool,
            }

            // The `NOT EXISTS` over `edges` is an exclusion test, left
            // unfiltered for the same reason as `latest_in_lineage`'s.
            let head_sql = viewer.splice(
                "SELECT c.step_lineage_id AS lineage_id, c.id, c.content, c.truth_value, c.created_at, \
                        COALESCE(c.is_current, true) AS is_current \
                 FROM claims c \
                 WHERE c.step_lineage_id = ANY($1) \
                   AND NOT EXISTS ( \
                       SELECT 1 FROM edges e \
                       WHERE e.target_id = c.id \
                         AND e.relationship = 'supersedes' \
                   ) \
                   /* {VISIBILITY:c} */ \
                 ORDER BY c.step_lineage_id, c.created_at DESC",
                2,
            );
            let mut hq = sqlx::query_as::<_, HeadRow>(&head_sql).bind(&all_lineage_ids);
            if let Some(g) = viewer.group_bind() {
                hq = hq.bind(g);
            }
            let head_rows: Vec<HeadRow> = hq.fetch_all(&mut *conn).await.map_err(DbError::from)?;

            for row in head_rows {
                heads_by_lineage
                    .entry(row.lineage_id)
                    .or_default()
                    .push(LineageHead {
                        id: row.id,
                        content: row.content,
                        truth_value: row.truth_value,
                        created_at: row.created_at,
                        is_current: row.is_current,
                    });
            }
        }

        // ── Regroup into the final HashMap. ──
        for (workflow_id, partials) in partial_by_workflow {
            let steps: Vec<ResolvedStep> = partials
                .into_iter()
                .map(|p| {
                    let heads: Vec<LineageHead> = p
                        .step_lineage_id
                        .and_then(|lid| heads_by_lineage.get(&lid).cloned())
                        .unwrap_or_default();
                    let pending_resolution = heads.len() > 1;
                    ResolvedStep {
                        step_index: p.step_index,
                        frozen_claim_id: p.frozen_claim_id,
                        step_lineage_id: p.step_lineage_id,
                        heads,
                        pending_resolution,
                    }
                })
                .collect();
            result.insert(workflow_id, steps);
        }

        Ok(result)
    }

    /// Search hierarchical workflows by free-text query against `goal` and
    /// `canonical_name`. ILIKE pattern; canonical_name hyphens are normalized
    /// to spaces before matching so queries like "scan norcal rfps" still
    /// match the slug `scan-norcal-rfps` when a generation's `goal` text has
    /// diverged from the lineage's canonical phrase.
    ///
    /// Filters out rows with `truth_value < min_truth`, and RETIRED rows
    /// (`retired_at` set by `deprecate_workflow`) unless `min_truth` opts in
    /// to them ([`Self::min_truth_includes_retired`]).
    ///
    /// When `resolve_to_latest` is true, callers want the newest generation
    /// per `canonical_name`; ordering becomes `(canonical_name ASC,
    /// retired LAST, generation DESC, created_at DESC)`, where "retired" is
    /// `retired_at IS NOT NULL`, whatever `min_truth` the caller passed
    /// (backlog e3a003db; lifecycle, not belief, since backlog 99f6dd92). A
    /// live head therefore leads its canonical group, and a retired head sorts
    /// after the live rows of its group: still returned, never the first row a
    /// caller walking the group picks. With a `min_truth` that opts in to
    /// retired rows a retired non-head generation can match too; it sorts
    /// after the live rows the same way.
    ///
    /// **`resolve_to_latest` also guarantees the lineage head is present.** The
    /// ILIKE predicate matches each row's OWN goal text, and sibling
    /// generations carry different goals, so the head of a matched lineage
    /// could be filtered out before ordering ran (bridge 37d65fe0, backlog
    /// ed6a953e). So for every `canonical_name` among the matched rows, its
    /// highest-generation row (the head `max_generation_by_canonical` and
    /// `improve_workflow_hierarchy` use) is added when it was not matched,
    /// regardless of its goal, `truth_value` or `retired_at`: a retired head
    /// is still the head, and the caller sees its `retired_at`. The result can
    /// therefore hold up to `limit` matched rows plus one head per matched
    /// lineage, and the highest generation of each canonical group in it IS
    /// the lineage head ([`lineage_heads_in`]).
    ///
    /// Used by `GET /api/v1/workflows/hierarchical/search` and the MCP
    /// `find_workflow_hierarchical` tool.
    ///
    /// # Errors
    /// Returns `DbError` if the database query fails.
    ///
    /// `portability` (backlog 893cb6d6) narrows the MATCHED rows
    /// ([`workflow_portability::portability_predicate`]; `None` is no filter).
    /// The lineage heads `resolve_to_latest` adds are NOT narrowed: they are
    /// there so the caller can tell the true head, so a caller that filters
    /// drops the injected heads its filter does not admit
    /// ([`PortabilityFilter::admits`]) AFTER reading the heads.
    ///
    /// Generic over the executor so `find_workflow_hierarchical` can run it on
    /// the stamped connection it acquires. It takes NO `&Viewer`; the reason is
    /// recorded in `visibility_lint.rs::EXECUTOR_WITHOUT_VIEWER`.
    pub async fn search_hierarchical_by_text<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        query: &str,
        limit: i64,
        min_truth: f64,
        resolve_to_latest: bool,
        portability: Option<&PortabilityFilter>,
    ) -> Result<Vec<HierarchicalWorkflowRow>, DbError> {
        // Normalize hyphens to spaces on BOTH sides so `deploy-canary`
        // (slug form) and `deploy canary` (goal-text form) match each
        // other. Without this, callers that send a goal-shaped query
        // string (spaces) miss generations whose goals have diverged from
        // the lineage's canonical phrase — only the slug carries the
        // shared lineage signal. Likewise, a caller that sends the slug
        // verbatim should still match a goal that wrote out the words.
        let pattern = format!("%{}%", query.trim().replace('-', " "));
        let portable = portability_predicate("workflows", 5);
        let sql = if resolve_to_latest {
            // `matched` is the old statement, LIMIT included; `heads` adds the
            // highest generation of each matched canonical_name with no goal,
            // truth or lifecycle filter. Both read `workflows` alone. The union
            // is wrapped so the ORDER BY may sort on an expression: a retired
            // row trails the live rows of its group.
            format!(
                "WITH matched AS ( \
                 SELECT id, canonical_name, generation, goal, parent_id, metadata, created_at, \
                        truth_value, retired_at \
                 FROM workflows \
                 WHERE (replace(canonical_name, '-', ' ') || ' ' || replace(goal, '-', ' ')) ILIKE $1 \
                   AND truth_value >= $2 \
                   AND (retired_at IS NULL OR $4) \
                   AND {portable} \
                 ORDER BY canonical_name ASC, generation DESC, created_at DESC, id ASC \
                 LIMIT $3 \
             ), heads AS ( \
                 SELECT DISTINCT ON (w.canonical_name) \
                        w.id, w.canonical_name, w.generation, w.goal, w.parent_id, w.metadata, \
                        w.created_at, w.truth_value, w.retired_at \
                 FROM workflows w \
                 WHERE w.canonical_name IN (SELECT canonical_name FROM matched) \
                 ORDER BY w.canonical_name, w.generation DESC \
             ) \
             SELECT * FROM ( \
                 SELECT * FROM matched \
                 UNION ALL \
                 SELECT * FROM heads h WHERE h.id NOT IN (SELECT id FROM matched) \
             ) u \
             ORDER BY canonical_name ASC, (retired_at IS NOT NULL) ASC, generation DESC, \
                      created_at DESC, id ASC"
            )
        } else {
            format!(
                "SELECT id, canonical_name, generation, goal, parent_id, metadata, created_at, \
                    truth_value, retired_at \
             FROM workflows \
             WHERE (replace(canonical_name, '-', ' ') || ' ' || replace(goal, '-', ' ')) ILIKE $1 \
               AND truth_value >= $2 \
               AND (retired_at IS NULL OR $4) \
               AND {portable} \
             ORDER BY created_at DESC, id ASC \
             LIMIT $3"
            )
        };
        sqlx::query_as::<_, HierarchicalWorkflowRow>(&sql)
            .bind(&pattern)
            .bind(min_truth)
            .bind(limit)
            .bind(Self::min_truth_includes_retired(min_truth))
            .bind(workflow_portability::sql_arg(portability))
            .fetch_all(executor)
            .await
            .map_err(DbError::from)
    }

    /// One page of the hierarchical workflow LINEAGES the connection may read:
    /// one row per `canonical_name`, its lineage head (highest generation),
    /// with no text filter. Keyset-paginated on `canonical_name`: pass the
    /// last `canonical_name` of the previous page as `after` (exclusive), or
    /// `None` for the first page.
    ///
    /// This is the enumeration [`Self::search_hierarchical_by_text`] is not:
    /// that one is an ILIKE substring match, so a lineage whose goal and name
    /// lack the query text is never returned however many pages a caller
    /// walks (backlog 039ef40a).
    ///
    /// * **The head is the head.** It is picked over every row the connection
    ///   reads, before any lifecycle test, so a retired head is reported as the
    ///   head (its `retired_at` shows it), never replaced by an older live
    ///   generation posing as the head.
    /// * **A rolled-back lineage stays listed.** `live_id` / `live_generation`
    ///   name the highest generation that is not retired (`retired_at IS
    ///   NULL`; lifecycle, not belief, backlog 99f6dd92), picked in the head's
    ///   order, under the same row security. A lineage
    ///   whose head is deprecated but which still has a live generation is
    ///   returned (agents still find and run that generation through
    ///   `find_workflow*`, so an enumeration that dropped it would undercount
    ///   what is in use). Only a lineage with NO live generation is omitted,
    ///   unless `include_without_live` is set.
    /// * **Keyed on the lineage, not on time.** A lineage that gains a
    ///   generation while a caller pages keeps its `canonical_name`, so it is
    ///   returned exactly once; a `(created_at, id)` key would move it past the
    ///   cursor and return it again.
    /// * **`generations` counts only rows this connection reads.** The window
    ///   count runs under the same row security as the head pick; a generation
    ///   the caller cannot read is neither counted nor picked as head.
    ///
    /// * **`portability` tests the generation a run would lock** (backlog
    ///   893cb6d6): the live generation (`live_id`, what `start_workflow_run`
    ///   locks by canonical_name), or the head when no generation is live.
    ///   The row's `portability` is that generation's stored marker text.
    ///   The filter runs before the LIMIT, so a page is full and the cursor
    ///   stays the last listed `canonical_name`.
    ///
    /// Generic over the executor and viewer-less for the same reason as
    /// [`Self::search_hierarchical_by_text`] (recorded in
    /// `visibility_lint.rs::EXECUTOR_WITHOUT_VIEWER`): the statement reads
    /// `workflows` alone, whose row security returns exactly the rows the
    /// caller's stamp may read, so the caller MUST run it on a viewer-stamped
    /// read.
    ///
    /// # Errors
    /// Returns `DbError` if the database query fails.
    pub async fn list_hierarchical_lineage_heads<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        after: Option<&str>,
        include_without_live: bool,
        limit: i64,
        portability: Option<&PortabilityFilter>,
    ) -> Result<Vec<HierarchicalLineageHeadRow>, DbError> {
        let sql = format!(
            "WITH heads AS ( \
                 SELECT DISTINCT ON (canonical_name) \
                        id, canonical_name, generation, goal, parent_id, created_at, \
                        truth_value, retired_at, metadata, \
                        count(*) OVER (PARTITION BY canonical_name) AS generations \
                 FROM workflows \
                 WHERE ($1::text IS NULL OR canonical_name > $1::text) \
                 ORDER BY canonical_name, generation DESC, created_at DESC, id ASC \
             ) \
             SELECT h.id, h.canonical_name, h.generation, h.goal, h.parent_id, h.created_at, \
                    h.truth_value, h.retired_at, h.generations, \
                    live.id AS live_id, live.generation AS live_generation, \
                    t.metadata->>'{key}' AS portability \
             FROM heads h \
             LEFT JOIN LATERAL ( \
                 SELECT w.id, w.generation, w.metadata \
                 FROM workflows w \
                 WHERE w.canonical_name = h.canonical_name \
                   AND w.retired_at IS NULL \
                 ORDER BY w.generation DESC, w.created_at DESC, w.id ASC \
                 LIMIT 1 \
             ) live ON true \
             CROSS JOIN LATERAL ( \
                 SELECT CASE WHEN live.id IS NOT NULL THEN live.metadata ELSE h.metadata END \
                        AS metadata \
             ) t \
             WHERE ($2 OR live.id IS NOT NULL) \
               AND {portable} \
             ORDER BY h.canonical_name \
             LIMIT $3",
            key = workflow_portability::PORTABILITY_KEY,
            portable = portability_predicate("t", 4),
        );
        sqlx::query_as::<_, HierarchicalLineageHeadRow>(&sql)
            .bind(after)
            .bind(include_without_live)
            .bind(limit)
            .bind(workflow_portability::sql_arg(portability))
            .fetch_all(executor)
            .await
            .map_err(DbError::from)
    }

    /// One page of the FLAT workflow store: `workflow`-labelled claims the
    /// viewer may read, keyset-paginated on the claim id (pass the last id of
    /// the previous page as `after`, exclusive). No text filter and no truth
    /// filter: `include_retired = false` omits only the claims that are not
    /// current (`deprecate_workflow` sets `is_current = false`).
    ///
    /// The flat-store half of the MCP `list_workflows` enumeration; [`Self::list`]
    /// orders by truth and has no cursor, so it cannot enumerate past one page.
    ///
    /// # Errors
    /// Returns `DbError` if the database query fails.
    pub async fn list_flat_page<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        after: Option<Uuid>,
        include_retired: bool,
        limit: i64,
    ) -> Result<Vec<FlatWorkflowPageRow>, DbError> {
        let sql = viewer.splice(
            "SELECT c.id, c.content, c.truth_value, c.labels, \
                    COALESCE(c.is_current, true) AS is_current \
             FROM claims c \
             WHERE 'workflow' = ANY(c.labels) \
               AND ($1::uuid IS NULL OR c.id > $1::uuid) \
               AND ($2 OR c.is_current IS NULL OR c.is_current = true) \
               /* {VISIBILITY:c} */ \
             ORDER BY c.id \
             LIMIT $3",
            4,
        );
        let mut q = sqlx::query_as::<_, FlatWorkflowPageRow>(&sql)
            .bind(after)
            .bind(include_retired)
            .bind(limit);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        q.fetch_all(executor).await.map_err(DbError::from)
    }

    /// Cosine-similarity search over `workflows.goal_embedding`.
    ///
    /// Mirrors `find_by_embedding` (flat) but reads the hierarchical
    /// `workflows` table. Rows without an embedding are skipped — caller
    /// should fall back to `search_hierarchical_by_text` for those.
    ///
    /// `similarity_threshold` filters by `(1 - cosine_distance) >=
    /// threshold`. `min_truth` filters belief, and a retired row
    /// (`retired_at` set by `deprecate_workflow`) is returned only when
    /// `min_truth` opts in ([`Self::min_truth_includes_retired`]). Ordering is
    /// by distance; when
    /// `resolve_to_latest` is true a higher generation breaks ties, and
    /// otherwise `created_at DESC` does.
    ///
    /// With `resolve_to_latest`, as in [`Self::search_hierarchical_by_text`],
    /// the lineage head of every matched `canonical_name` is guaranteed
    /// present: a head with no `goal_embedding`, below the similarity floor,
    /// below `min_truth`, retired, or past the LIMIT is added. An added LIVE
    /// head sorts at its group's best match distance, ahead of that match; a
    /// RETIRED row (`retired_at` set, whatever the caller's `min_truth`;
    /// backlog e3a003db) sorts at its group's worst match distance, after that
    /// match, so it trails every live row of its group. The live matched rows
    /// keep their relative order.
    ///
    /// # An exact scan by construction (backlog b00aa40e)
    ///
    /// Row security, the truth floor and the similarity floor are filters the
    /// IVFFlat goal index (migration 040) does not encode. Had the index served
    /// this ORDER BY, a scan of the `ivfflat.probes` lists nearest the query
    /// would run before them and a caller whose workflows sit in other lists
    /// would get a short page (as [`Self::search_by_goal_embedding_since`]
    /// did). It cannot: both statements order by distance AND tiebreak
    /// columns, and the planner uses an ordering-operator index only for an
    /// ORDER BY it matches in full, so the plan is a sequential scan and sort.
    /// Keep the tiebreaks, or give the read the iterative scan and exact
    /// retry of [`Self::search_by_goal_embedding_since`];
    /// `recall_hidden_rows_side_channel.rs` pins both the plan and a
    /// rare-scope member's full page.
    ///
    /// # Errors
    /// Returns `DbError` if the database query fails.
    ///
    /// `portability` narrows the matched rows and not the injected heads,
    /// exactly as in [`Self::search_hierarchical_by_text`].
    ///
    /// Generic over the executor for the same reason as
    /// [`Self::search_hierarchical_by_text`], and viewer-less for the same
    /// reason, recorded in the same register.
    pub async fn find_hierarchical_by_embedding<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        query_embedding: &[f32],
        similarity_threshold: f64,
        min_truth: f64,
        limit: i64,
        resolve_to_latest: bool,
        portability: Option<&PortabilityFilter>,
    ) -> Result<Vec<HierarchicalWorkflowRow>, DbError> {
        let vec_str = crate::pgvector_literal(query_embedding);
        let portable = portability_predicate("w", 6);
        // For embedding-based search, semantic distance is the primary signal —
        // sorting by canonical_name first (as the ILIKE path does for heads-walk
        // dedup) would defeat that. Always sort by distance first; when
        // resolve_to_latest is requested, prefer higher generation as a
        // tiebreaker so newer variants of an equally-close lineage surface
        // first.
        if resolve_to_latest {
            // `matched` is the old statement, LIMIT included; `heads` adds the
            // highest generation of each matched canonical_name with no
            // embedding, similarity, truth or lifecycle filter. All three CTEs
            // read `workflows` alone. The final ORDER BY sits on the outermost
            // SELECT: an injected live head (no distance) takes its group's
            // best distance and sorts ahead of that row; a retired row
            // (`retired_at` set) takes the group's worst distance and sorts
            // after it. When `min_truth` opts in to retired rows ($5) a matched
            // row can be retired too.
            let sql = format!(
                "WITH q AS (SELECT $1::vector AS v), \
                 matched AS ( \
                     SELECT w.id, w.canonical_name, w.generation, w.goal, w.parent_id, w.metadata, \
                            w.created_at, w.truth_value, w.retired_at, \
                            (w.goal_embedding <=> q.v) AS distance \
                     FROM workflows w, q \
                     WHERE w.goal_embedding IS NOT NULL \
                       AND w.truth_value >= $3 \
                       AND (w.retired_at IS NULL OR $5) \
                       AND (1 - (w.goal_embedding <=> q.v)) >= $2 \
                       AND {portable} \
                     ORDER BY distance ASC, generation DESC, created_at DESC \
                     LIMIT $4 \
                 ), heads AS ( \
                     SELECT DISTINCT ON (w.canonical_name) \
                            w.id, w.canonical_name, w.generation, w.goal, w.parent_id, w.metadata, \
                            w.created_at, w.truth_value, w.retired_at, NULL::float8 AS distance \
                     FROM workflows w \
                     WHERE w.canonical_name IN (SELECT canonical_name FROM matched) \
                     ORDER BY w.canonical_name, w.generation DESC \
                 ), combined AS ( \
                     SELECT m.*, false AS injected FROM matched m \
                     UNION ALL \
                     SELECT h.*, true AS injected FROM heads h \
                     WHERE h.id NOT IN (SELECT id FROM matched) \
                 ), ranked AS ( \
                     SELECT c.*, (c.retired_at IS NOT NULL) AS deprecated, \
                            CASE WHEN c.retired_at IS NOT NULL \
                                 THEN MAX(c.distance) OVER (PARTITION BY c.canonical_name) \
                                 ELSE COALESCE(c.distance, \
                                      MIN(c.distance) OVER (PARTITION BY c.canonical_name)) \
                            END AS sort_distance \
                     FROM combined c \
                 ) \
                 SELECT id, canonical_name, generation, goal, parent_id, metadata, created_at, \
                        truth_value, retired_at \
                 FROM ranked \
                 ORDER BY sort_distance ASC, deprecated ASC, injected DESC, generation DESC, created_at DESC, id ASC"
            );
            return sqlx::query_as::<_, HierarchicalWorkflowRow>(&sql)
                .bind(&vec_str)
                .bind(similarity_threshold)
                .bind(min_truth)
                .bind(limit)
                .bind(Self::min_truth_includes_retired(min_truth))
                .bind(workflow_portability::sql_arg(portability))
                .fetch_all(executor)
                .await
                .map_err(DbError::from);
        }
        let order_clause = "ORDER BY distance ASC, created_at DESC, id ASC";
        let sql = format!(
            "WITH q AS (SELECT $1::vector AS v) \
             SELECT id, canonical_name, generation, goal, parent_id, metadata, created_at, truth_value, \
                    retired_at, (w.goal_embedding <=> q.v) AS distance \
             FROM workflows w, q \
             WHERE w.goal_embedding IS NOT NULL \
               AND w.truth_value >= $3 \
               AND (w.retired_at IS NULL OR $5) \
               AND (1 - (w.goal_embedding <=> q.v)) >= $2 \
               AND {portable} \
             {order_clause} \
             LIMIT $4"
        );
        // The SELECT adds a `distance` column for ordering but it's not part of
        // HierarchicalWorkflowRow — wrap in an outer SELECT that drops it.
        let outer_sql = format!(
            "SELECT id, canonical_name, generation, goal, parent_id, metadata, created_at, truth_value, \
                    retired_at \
             FROM ({sql}) inner_q"
        );
        sqlx::query_as::<_, HierarchicalWorkflowRow>(&outer_sql)
            .bind(&vec_str)
            .bind(similarity_threshold)
            .bind(min_truth)
            .bind(limit)
            .bind(Self::min_truth_includes_retired(min_truth))
            .bind(workflow_portability::sql_arg(portability))
            .fetch_all(executor)
            .await
            .map_err(DbError::from)
    }

    /// ANN search over `workflows.goal_embedding` shaped for `recall()`'s
    /// workflows leg: takes a pre-formatted pgvector literal (like
    /// `ClaimRepository::search_hybrid_scoped`/`search_by_embedding_scoped`,
    /// so callers reuse ONE query embedding across claims + workflows), and
    /// returns `similarity = 1 - cosine_distance` per row so `recall` can
    /// populate `RecallResult.similarity` the same way it does for claim
    /// hits.
    ///
    /// Distinct from `find_hierarchical_by_embedding`: that helper takes
    /// `&[f32]`, drops the distance/similarity column from its outer SELECT
    /// (only used for existence/ordering, not surfaced), and carries
    /// `resolve_to_latest`/threshold semantics recall doesn't need. This is
    /// a lighter sibling: no truth-value floor here (recall applies its own
    /// `min_truth` uniformly across claims + workflows after the merge, same
    /// as it already does for claim hits).
    ///
    /// Retained at its original three-argument arity as a delegating wrapper
    /// over [`Self::search_by_goal_embedding_since`]; `None` = no window =
    /// today's behaviour.
    ///
    /// # Errors
    /// Returns [`DbError::QueryFailed`] if the database query fails.
    pub async fn search_by_goal_embedding(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        query_embedding_pgvector: &str,
        limit: i64,
    ) -> Result<Vec<WorkflowGoalEmbeddingHit>, DbError> {
        Self::search_by_goal_embedding_since(conn, viewer, query_embedding_pgvector, limit, None)
            .await
    }

    /// [`Self::search_by_goal_embedding`] plus an optional
    /// `created_at >= since` window.
    ///
    /// The predicate is in the WHERE clause, above the `LIMIT`, so a pool
    /// filled with older workflows cannot crowd out a newer one.
    /// `workflows.created_at` is a real column, so this leg honours the
    /// window for real rather than taking the "omit the field and exclude the
    /// row" fallback.
    ///
    /// Viewer-scoped on the `workflows` row, which carries its plan's tenancy
    /// since migration 183 (ruling R-74): run it on the caller's STAMPED
    /// connection, so a member finds its group's workflows and nobody else
    /// does.
    ///
    /// # Iterative IVFFlat scan, then exact (backlog b00aa40e)
    ///
    /// `idx_workflows_goal_embedding` is an IVFFlat index (migration 040). A
    /// plain IVFFlat scan reads only the `ivfflat.probes` lists (pgvector
    /// default 1) whose centroids lie nearest the query, and the time window
    /// and the visibility splice run AFTER it, so a caller whose workflows sit
    /// in other lists than the rows it cannot read got a short page or none,
    /// and the shortfall told it that foreign workflows sit near its query.
    /// So the statement runs as an iterative scan
    /// ([`begin_iterative_ivfflat`]: probe further lists until `LIMIT`
    /// matching rows are found), retried as an exact scan when it still comes
    /// back short ([`exact_retry_or_first_pass`], as the claim kNN reads do;
    /// `vector_scan` module doc). An iterative IVFFlat scan only runs in
    /// relaxed order, so the page is taken in a MATERIALIZED CTE and
    /// re-ordered by distance outside it. Both passes run in transactions
    /// rolled back, so the settings never reach the caller's later reads.
    ///
    /// Takes a connection rather than an executor because the settings need
    /// a transaction (a savepoint on a caller's own transaction).
    ///
    /// # Errors
    /// Returns [`DbError::QueryFailed`] if the database query fails.
    pub async fn search_by_goal_embedding_since(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        query_embedding_pgvector: &str,
        limit: i64,
        since: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<Vec<WorkflowGoalEmbeddingHit>, DbError> {
        let sql = viewer.splice(
            "WITH page AS MATERIALIZED ( \
                 SELECT w.id AS workflow_id, w.goal AS content, w.truth_value, \
                        (w.goal_embedding <=> $1::vector)::float8 AS distance, \
                        w.created_at, (w.retired_at IS NOT NULL) AS retired \
                   FROM workflows w \
                  WHERE w.goal_embedding IS NOT NULL \
                    AND ($3::timestamptz IS NULL OR w.created_at >= $3::timestamptz) \
                    /* {VISIBILITY:w} */ \
                  ORDER BY w.goal_embedding <=> $1::vector \
                  LIMIT $2) \
             SELECT workflow_id, content, truth_value, \
                    (1 - distance)::float8 AS similarity, created_at, retired \
               FROM page \
              ORDER BY distance, workflow_id",
            4,
        );
        // A macro, not a closure: a closure returning a query that borrows its
        // captures, held across `.await`, makes the future not `Send`.
        macro_rules! build {
            () => {{
                let mut q = sqlx::query_as::<_, WorkflowGoalEmbeddingHit>(&sql)
                    .bind(query_embedding_pgvector)
                    .bind(limit)
                    .bind(since);
                if let Some(g) = viewer.group_bind() {
                    q = q.bind(g);
                }
                q
            }};
        }

        let mut tx = begin_iterative_ivfflat(&mut *conn).await?;
        let fetched = build!().fetch_all(&mut *tx).await;
        tx.rollback().await?;
        let rows = fetched?;
        if (rows.len() as i64) < limit {
            let mut tx = begin_exact_vector_scan(&mut *conn).await?;
            let retried = build!().fetch_all(&mut *tx).await;
            tx.rollback().await?;
            return exact_retry_or_first_pass(retried, rows, "search_by_goal_embedding_since");
        }
        Ok(rows)
    }

    /// Cosine-similarity search over `workflows.goal_embedding` that keeps BOTH
    /// the full row and its similarity score — see
    /// [`ScoredHierarchicalWorkflowRow`] for why neither existing sibling does.
    ///
    /// Takes a pre-formatted pgvector literal (like
    /// `ClaimRepository::search_by_embedding_scoped`) so a caller can reuse ONE
    /// query embedding across the claims and workflows stores. `min_truth`
    /// filters belief, and a retired row (`retired_at` set by
    /// `deprecate_workflow`) is returned only when `min_truth` opts in
    /// ([`Self::min_truth_includes_retired`]). No
    /// similarity floor: the caller ranks and truncates, so imposing one here
    /// would silently drop rows it may still want to consider.
    ///
    /// Viewer-scoped on the `workflows` row, which carries its plan's tenancy
    /// since migration 183 (ruling R-74): run it on the caller's STAMPED
    /// connection (MCP `find_workflow`), so the in-query predicate and the row
    /// security agree and a member finds its group's workflows.
    ///
    /// # Iterative IVFFlat scan, then exact (backlog b00aa40e)
    ///
    /// Run as [`Self::search_by_goal_embedding_since`] runs, for the same
    /// reason: the truth floor and the visibility splice filter AFTER the
    /// IVFFlat scan, so a plain scan of the lists nearest the query gave a
    /// caller whose workflows sit in other lists a short page or none (MCP
    /// `find_workflow`'s hierarchical leg came back empty, and the shortfall
    /// told the caller that foreign workflows sit near its query). Iterative
    /// scan ([`begin_iterative_ivfflat`]) re-ordered outside a MATERIALIZED
    /// CTE, then an exact retry when short ([`exact_retry_or_first_pass`]),
    /// each in a transaction rolled back. Takes a connection rather than an
    /// executor because the settings need a transaction.
    ///
    /// # Errors
    /// Returns [`DbError::QueryFailed`] if the database query fails.
    pub async fn search_hierarchical_by_embedding_scored(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        query_embedding_pgvector: &str,
        min_truth: f64,
        limit: i64,
        portability: Option<&PortabilityFilter>,
    ) -> Result<Vec<ScoredHierarchicalWorkflowRow>, DbError> {
        let sql = viewer.splice(
            &format!(
                "WITH page AS MATERIALIZED ( \
                 SELECT w.id, w.canonical_name, w.generation, w.goal, w.parent_id, w.metadata, \
                        w.created_at, w.truth_value, w.retired_at, \
                        (w.goal_embedding <=> $1::vector)::float8 AS distance \
                   FROM workflows w \
                  WHERE w.goal_embedding IS NOT NULL \
                    AND w.truth_value >= $2 \
                    AND (w.retired_at IS NULL OR $4) \
                    AND {portable} \
                    /* {{VISIBILITY:w}} */ \
                  ORDER BY w.goal_embedding <=> $1::vector \
                  LIMIT $3) \
             SELECT id, canonical_name, generation, goal, parent_id, metadata, created_at, \
                    truth_value, retired_at, (1 - distance)::float8 AS similarity \
               FROM page \
              ORDER BY distance, id",
                portable = portability_predicate("w", 5),
            ),
            6,
        );
        let portability = workflow_portability::sql_arg(portability);
        // A macro, not a closure: see `search_by_goal_embedding_since`.
        macro_rules! build {
            () => {{
                let mut q = sqlx::query_as::<_, ScoredHierarchicalWorkflowRow>(&sql)
                    .bind(query_embedding_pgvector)
                    .bind(min_truth)
                    .bind(limit)
                    .bind(Self::min_truth_includes_retired(min_truth))
                    .bind(portability.clone());
                if let Some(g) = viewer.group_bind() {
                    q = q.bind(g);
                }
                q
            }};
        }

        let mut tx = begin_iterative_ivfflat(&mut *conn).await?;
        let fetched = build!().fetch_all(&mut *tx).await;
        tx.rollback().await?;
        let rows = fetched?;
        if (rows.len() as i64) < limit {
            let mut tx = begin_exact_vector_scan(&mut *conn).await?;
            let retried = build!().fetch_all(&mut *tx).await;
            tx.rollback().await?;
            return exact_retry_or_first_pass(
                retried,
                rows,
                "search_hierarchical_by_embedding_scored",
            );
        }
        Ok(rows)
    }

    /// The live workflow rows whose goal is at least `min_similarity` cosine
    /// similar to the query, nearest first, at most `limit`: what the
    /// store-time goal match considers (backlog b8dfc935).
    ///
    /// `goal` is cut to its first `max_goal_chars` characters, so the page
    /// stays small whatever is stored.
    ///
    /// Exact at any table size. The distance of every readable row is computed
    /// in a MATERIALIZED CTE that neither orders nor limits, so the IVFFlat
    /// index on `goal_embedding` cannot serve it, whatever the planner's
    /// settings; an approximate scan leaves out rows whose list it did not
    /// read, and a missing row here is a missed match. The statement runs
    /// under the exact scan's timeout ([`begin_bounded_scan`]), in a
    /// transaction rolled back, so nothing is set on the caller's session. A
    /// timeout is an error: there is no first pass to fall back to.
    ///
    /// Viewer-scoped on the `workflows` row, as
    /// [`Self::search_hierarchical_by_embedding_scored`].
    ///
    /// # Errors
    /// Returns [`DbError::QueryFailed`] if the database query fails.
    pub async fn goal_match_candidates(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        query_embedding_pgvector: &str,
        min_truth: f64,
        min_similarity: f64,
        limit: i64,
        max_goal_chars: usize,
    ) -> Result<Vec<GoalMatchCandidate>, DbError> {
        // `distance < 'NaN'`: a zero vector has no direction, and NaN sorts
        // above every number.
        let sql = viewer.splice(
            "WITH scored AS MATERIALIZED ( \
             SELECT w.id, w.canonical_name, w.goal, \
                    (w.goal_embedding <=> $1::vector)::float8 AS distance \
               FROM workflows w \
              WHERE w.goal_embedding IS NOT NULL \
                AND w.truth_value >= $2 \
                AND w.retired_at IS NULL \
                /* {VISIBILITY:w} */ ) \
             SELECT canonical_name, left(goal, $5) AS goal, (1 - distance)::float8 AS similarity \
               FROM scored \
              WHERE distance < 'NaN'::float8 AND 1 - distance >= $3 \
              ORDER BY distance, id \
              LIMIT $4",
            6,
        );
        let mut q = sqlx::query_as::<_, GoalMatchCandidate>(&sql)
            .bind(query_embedding_pgvector)
            .bind(min_truth)
            .bind(min_similarity)
            .bind(limit)
            .bind(i32::try_from(max_goal_chars).unwrap_or(i32::MAX));
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let mut tx = begin_bounded_scan(&mut *conn).await?;
        let fetched = q.fetch_all(&mut *tx).await;
        tx.rollback().await?;
        Ok(fetched?)
    }

    /// [`Self::search_hierarchical_by_embedding_scored`] in `space`.
    ///
    /// `workflows.goal_embedding` holds the default space only, so in another
    /// space a workflow is ranked by the vector of its thesis claim: the
    /// level-0 claim its `executes` edge names, whose text is the goal unless
    /// the plan was ingested with a thesis of its own. A workflow whose thesis
    /// has no vector in `space` is not returned.
    ///
    /// The thesis is reached from the workflow, so no vector index can serve
    /// this: it computes one distance per readable workflow, under the exact
    /// scan's timeout ([`begin_bounded_scan`]). A timeout is an error here, as
    /// there is no first pass to fall back to.
    ///
    /// # Errors
    /// Returns [`DbError::QueryFailed`] if the database query fails.
    pub async fn search_hierarchical_by_thesis_in_space(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        space: &StoredSpace,
        query_embedding_pgvector: &str,
        min_truth: f64,
        limit: i64,
        portability: Option<&PortabilityFilter>,
    ) -> Result<Vec<ScoredHierarchicalWorkflowRow>, DbError> {
        let sql = viewer.splice(
            &format!(
                "SELECT w.id, w.canonical_name, w.generation, w.goal, w.parent_id, w.metadata, \
                        w.created_at, w.truth_value, w.retired_at, \
                        (1 - t.distance)::float8 AS similarity \
                   FROM workflows w \
                   JOIN LATERAL ( \
                        SELECT MIN({vector} <=> $1::vector) AS distance \
                          FROM edges e \
                          JOIN claims c ON c.id = e.target_id \
                          JOIN claim_embeddings sv ON sv.claim_id = c.id AND {rows} \
                         WHERE e.source_id = w.id \
                           AND e.source_type = 'workflow' AND e.target_type = 'claim' \
                           AND e.relationship = 'executes' \
                           AND (e.valid_to IS NULL OR e.valid_to > now()) \
                           AND c.is_current \
                           AND c.properties->>'kind' = 'workflow_thesis' \
                           /* {{VISIBILITY:c}} */ \
                   ) t ON t.distance IS NOT NULL \
                  WHERE w.truth_value >= $2 \
                    AND (w.retired_at IS NULL OR $4) \
                    AND {portable} \
                    /* {{VISIBILITY:w}} */ \
                  ORDER BY t.distance, w.id \
                  LIMIT $3",
                vector = space.vector_sql("sv"),
                rows = space.rows_sql("sv"),
                portable = portability_predicate("w", 5),
            ),
            6,
        );
        let mut q = sqlx::query_as::<_, ScoredHierarchicalWorkflowRow>(&sql)
            .bind(query_embedding_pgvector)
            .bind(min_truth)
            .bind(limit)
            .bind(Self::min_truth_includes_retired(min_truth))
            .bind(workflow_portability::sql_arg(portability));
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let mut tx = begin_bounded_scan(&mut *conn).await?;
        let fetched = q.fetch_all(&mut *tx).await;
        tx.rollback().await?;
        Ok(fetched?)
    }

    /// Step texts for hierarchical workflows, in plan order, keyed by workflow.
    ///
    /// A `workflows` row carries no inline steps — its steps are level-2 claims
    /// reached through `executes` edges. A caller that renders a hierarchical
    /// workflow into a steps-bearing shape MUST resolve them: handing back an
    /// empty `steps` array is the failure mode that caused the 2026-08-18
    /// incident, where an agent told to "follow the best-matching workflow
    /// steps" received `[]`, fell back to a bare `theme_cluster` with
    /// `wipe_first=true`, and destroyed 76 themes.
    ///
    /// Ordering is the steps' `step_follows` chain (ruling R-38) over the
    /// `executes` edge's `plan_index` ordinal, falling back to
    /// `(edge created_at ASC, claim id ASC)` for edges that predate it — the
    /// same plan order [`Self::resolve_steps_to_heads`],
    /// [`Self::resolve_steps_to_heads_batched`] and both
    /// `report_hierarchical_outcome` handlers (MCP and HTTP) use, so step N
    /// means the same step in all of them.
    ///
    /// Returns the FROZEN step claims attached to the workflow, not lineage
    /// heads. `find_workflow` advertises the workflow as stored; callers that
    /// need head resolution have `find_workflow_hierarchical(resolve_to_latest)`.
    /// Workflows with no steps are simply absent from the map.
    ///
    /// Run it on the caller's STAMPED connection (MCP `find_workflow`): the
    /// claim and edge predicates below only narrow what row security admits,
    /// and on an unstamped application session that is public rows only, so a
    /// group plan's own steps would be missing for the group's members.
    ///
    /// # Errors
    /// Returns `DbError` if the database query fails.
    pub async fn step_texts_for_hierarchical(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        workflow_ids: &[Uuid],
    ) -> Result<HashMap<Uuid, Vec<String>>, DbError> {
        if workflow_ids.is_empty() {
            return Ok(HashMap::new());
        }
        // This projects `c.content` — claim TEXT, not a scalar — so it is a
        // first-class claim read and carries the viewer predicate on `c`.
        // `$1` is the id array, so the viewer bind is `$2`. The `executes`
        // edge carries the edge predicate, in the WHERE of an inner join: a
        // step is in the answer only through an edge the viewer reads, as in
        // `resolve_steps_to_heads`.
        let sql = viewer.splice(
            concat!(
                "SELECT e.source_id, c.id, c.content \
             FROM edges e \
             JOIN claims c ON c.id = e.target_id \
             WHERE e.source_id = ANY($1) \
               AND e.relationship = 'executes' \
               AND (e.valid_to IS NULL OR e.valid_to > now()) \
               AND (c.properties->>'level')::int = 2 \
               /* {EDGE_VISIBILITY:e} */ /* {VISIBILITY:c} */ \
             ORDER BY e.source_id, \
                      ",
                plan_order_key!()
            ),
            2,
        );
        let mut q = sqlx::query_as(&sql).bind(workflow_ids);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows: Vec<(Uuid, Uuid, String)> = q.fetch_all(&mut *conn).await?;

        // Then each workflow's `step_follows` chain (ruling R-38), as in
        // `resolve_steps_to_heads`. The chain read carries the edge predicate
        // too.
        let all_ids: Vec<Uuid> = rows.iter().map(|(_, id, _)| *id).collect();
        let follows = step_follows_among(&mut *conn, viewer, &all_ids).await?;
        let mut by_workflow: HashMap<Uuid, Vec<(Uuid, String)>> = HashMap::new();
        for (workflow_id, id, content) in rows {
            by_workflow
                .entry(workflow_id)
                .or_default()
                .push((id, content));
        }
        Ok(by_workflow
            .into_iter()
            .map(|(workflow_id, steps)| {
                let ids: Vec<Uuid> = steps.iter().map(|(id, _)| *id).collect();
                let steps = reorder_rows(steps, &ids, &follows, |(id, _)| *id);
                (workflow_id, steps.into_iter().map(|(_, c)| c).collect())
            })
            .collect())
    }

    /// The in-force workflow references touching each of `workflow_ids`, as
    /// `viewer` reads them, keyed by the asked workflow (backlog 41d7b27a:
    /// the workflow readers surface them). Absent keys have none.
    ///
    /// Read, per asked workflow `W`:
    /// - every in-force `invokes` / `depends_on` / `related_to` /
    ///   `alternative_of` edge between two workflows with `W` at either end
    ///   (`outgoing`, `incoming`, or `mutual` for the symmetric two);
    /// - every in-force step-claim `invokes` from a claim of a step lineage
    ///   `W` executes (`outgoing`, `via_step_claim_id` = that claim), the
    ///   lineage rule `WorkflowRepository::workflows_executing_step_lineage`
    ///   applies (a step evolved after the plan was frozen still belongs to
    ///   it);
    /// - every in-force step-claim `invokes` INTO `W`, reported against each
    ///   workflow executing that step's lineage (`incoming`).
    ///
    /// Every edge leg (the reference and any `executes` it is reached
    /// through) carries the edge predicate, every claim leg the claim
    /// predicate, and the workflow at the other end the `workflows`
    /// predicate, on top of the row security of the STAMPED connection this
    /// runs on (`EpiGraphMcpFull::read_as`). So a reference, a step or a
    /// workflow the caller cannot read is not named: a group-private step's
    /// `invokes` into a public workflow is invisible to a non-member.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn references_of_conn(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        workflow_ids: &[Uuid],
    ) -> Result<HashMap<Uuid, Vec<WorkflowReferenceRow>>, DbError> {
        if workflow_ids.is_empty() {
            return Ok(HashMap::new());
        }
        // `$1` is the id array, so the viewer bind is `$2`.
        let sql = viewer.splice(
            "WITH refs AS ( \
                 SELECT s.id AS workflow_id, e.id AS edge_id, \
                        e.relationship::text AS relationship, \
                        CASE WHEN e.relationship IN ('related_to', 'alternative_of') \
                             THEN 'mutual' \
                             WHEN e.source_id = s.id THEN 'outgoing' \
                             ELSE 'incoming' END AS direction, \
                        CASE WHEN e.source_id = s.id THEN e.target_id \
                             ELSE e.source_id END AS other_id, \
                        NULL::uuid AS via_step_claim_id, e.properties \
                   FROM unnest($1::uuid[]) AS s(id) \
                   JOIN edges e ON (e.source_id = s.id OR e.target_id = s.id) \
                  WHERE e.relationship IN ('invokes', 'depends_on', 'related_to', \
                                           'alternative_of') \
                    AND e.source_type = 'workflow' AND e.target_type = 'workflow' \
                    AND e.source_id <> e.target_id \
                    AND (e.valid_to IS NULL OR e.valid_to > now()) \
                    /* {EDGE_VISIBILITY:e} */ \
                 UNION ALL \
                 SELECT x.source_id, e.id, 'invokes', 'outgoing', e.target_id, \
                        e.source_id, e.properties \
                   FROM edges x \
                   JOIN claims xs ON xs.id = x.target_id \
                   JOIN claims sc ON (sc.id = xs.id OR sc.step_lineage_id = xs.step_lineage_id) \
                   JOIN edges e ON e.source_id = sc.id \
                  WHERE x.source_id = ANY($1) \
                    AND x.relationship = 'executes' \
                    AND x.source_type = 'workflow' AND x.target_type = 'claim' \
                    AND (x.valid_to IS NULL OR x.valid_to > now()) \
                    AND e.relationship = 'invokes' \
                    AND e.source_type = 'claim' AND e.target_type = 'workflow' \
                    AND (e.valid_to IS NULL OR e.valid_to > now()) \
                    /* {EDGE_VISIBILITY:x} */ /* {EDGE_VISIBILITY:e} */ \
                    /* {VISIBILITY:xs} */ /* {VISIBILITY:sc} */ \
                 UNION ALL \
                 SELECT e.target_id, e.id, 'invokes', 'incoming', x.source_id, \
                        e.source_id, e.properties \
                   FROM edges e \
                   JOIN claims sc ON sc.id = e.source_id \
                   JOIN claims xs ON (xs.id = sc.id OR xs.step_lineage_id = sc.step_lineage_id) \
                   JOIN edges x ON x.target_id = xs.id \
                  WHERE e.target_id = ANY($1) \
                    AND e.relationship = 'invokes' \
                    AND e.source_type = 'claim' AND e.target_type = 'workflow' \
                    AND (e.valid_to IS NULL OR e.valid_to > now()) \
                    AND x.relationship = 'executes' \
                    AND x.source_type = 'workflow' AND x.target_type = 'claim' \
                    AND (x.valid_to IS NULL OR x.valid_to > now()) \
                    /* {EDGE_VISIBILITY:x} */ /* {EDGE_VISIBILITY:e} */ \
                    /* {VISIBILITY:xs} */ /* {VISIBILITY:sc} */ \
             ) \
             SELECT DISTINCT r.workflow_id, r.edge_id, r.relationship, r.direction, \
                    r.other_id AS other_workflow_id, \
                    o.canonical_name AS other_canonical_name, \
                    o.generation AS other_generation, o.goal AS other_goal, \
                    r.via_step_claim_id, \
                    CASE WHEN r.relationship = 'invokes' \
                          AND r.properties->>'at_step' ~ '^[0-9]{1,9}$' \
                         THEN (r.properties->>'at_step')::bigint END AS at_step \
               FROM refs r \
               JOIN workflows o ON o.id = r.other_id \
              WHERE r.other_id <> r.workflow_id /* {VISIBILITY:o} */ \
              ORDER BY r.workflow_id, r.relationship, r.direction, \
                       o.canonical_name, o.generation, r.edge_id",
            2,
        );
        let mut q = sqlx::query_as::<_, WorkflowReferenceRow>(&sql).bind(workflow_ids);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows = q.fetch_all(&mut *conn).await?;
        let mut by_workflow: HashMap<Uuid, Vec<WorkflowReferenceRow>> = HashMap::new();
        for row in rows {
            by_workflow.entry(row.workflow_id).or_default().push(row);
        }
        Ok(by_workflow)
    }

    /// Write the embedding vector for a hierarchical workflow's goal text.
    /// Idempotent: caller is expected to skip rows where `goal_embedding`
    /// is already set unless explicitly re-embedding.
    ///
    /// # Errors
    /// Returns `DbError` if the database query fails.
    pub async fn set_goal_embedding<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        workflow_id: Uuid,
        embedding: &[f32],
    ) -> Result<u64, DbError> {
        let vec_str = crate::pgvector_literal(embedding);
        let r = sqlx::query("UPDATE workflows SET goal_embedding = $1::vector WHERE id = $2")
            .bind(&vec_str)
            .bind(workflow_id)
            .execute(executor)
            .await?;
        Ok(r.rows_affected())
    }

    /// `(id, goal)` of hierarchical workflows whose `goal_embedding` is NULL,
    /// oldest first, at most `limit` rows. The recovery half of
    /// [`Self::set_goal_embedding`].
    ///
    /// Every write path embeds the goal best-effort and continues on an
    /// embedder failure, and the three embedding searches here
    /// (`find_hierarchical_by_embedding`, `search_by_goal_embedding_since`,
    /// `search_hierarchical_by_embedding_scored`) filter
    /// `goal_embedding IS NOT NULL`, so such a row stays invisible to them
    /// until the `embed_backfill` CLI embeds it from this list.
    ///
    /// A blank goal has nothing to embed and is excluded, or it would be
    /// reported (and fail) on every run.
    ///
    /// A workflow that opted out of embedding (`embed_opt_out`, migration 382)
    /// is excluded too: its goal is unembedded by request, and listing it
    /// would send the plan's goal to the provider anyway (backlog ef753ae9).
    ///
    /// No viewer: its caller is the `embed_backfill` CLI on its maintenance
    /// connection. `workflows` has row security since migration 183, so an
    /// application-role session would list public rows only.
    ///
    /// # Errors
    /// Returns `DbError` if the database query fails.
    pub async fn find_needing_goal_embedding(
        pool: &PgPool,
        limit: i64,
    ) -> Result<Vec<(Uuid, String)>, DbError> {
        sqlx::query_as::<_, (Uuid, String)>(
            "SELECT id, goal FROM workflows \
             WHERE goal_embedding IS NULL AND btrim(goal) <> '' AND NOT embed_opt_out \
             ORDER BY created_at ASC, id ASC \
             LIMIT $1",
        )
        .bind(limit)
        .fetch_all(pool)
        .await
        .map_err(DbError::from)
    }

    /// The goal of `workflow_id`, or `None` when it is not owed a
    /// `goal_embedding`: the condition of
    /// [`Self::find_needing_goal_embedding`] for one row, as of now. The
    /// backfill reads each goal here just before it sends it.
    ///
    /// # Errors
    /// Returns `DbError` if the database query fails.
    pub async fn goal_to_backfill<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        workflow_id: Uuid,
    ) -> Result<Option<String>, DbError> {
        Ok(sqlx::query_scalar(
            "SELECT goal FROM workflows \
             WHERE id = $1 AND goal_embedding IS NULL AND btrim(goal) <> '' AND NOT embed_opt_out",
        )
        .bind(workflow_id)
        .fetch_optional(executor)
        .await?)
    }

    /// Retire `workflows` row `workflow_id`: `retired_at = now()` where it is
    /// still NULL (migration 364, backlog 99f6dd92). Writes nothing else; the
    /// row's `truth_value` is belief and a deprecation leaves it alone.
    ///
    /// Used by `deprecate_workflow` (MCP and HTTP) to retire the hierarchical
    /// row with the claims of the same deprecation, so
    /// `find_workflow_hierarchical` stops returning it. Returns the rows
    /// CHANGED: 0 for a flat-only workflow with no `workflows` row, for a row
    /// already retired (a re-run reports nothing; U017, backlog fe874d2a), and
    /// for a row the database filtered out (below).
    ///
    /// # The executor is generic for COHESION, not because `workflows` is protected
    ///
    /// Since migration 183 `workflows` has row security keyed on the plan's
    /// tenancy, and since 237 an UPDATE reaches only a row whose owner group
    /// the session WRITES (any other row matches nothing), so the
    /// connection matters here as for the `claims` UPDATE this call cascades
    /// from. It is generic so that the two halves of one deprecation can share
    /// a transaction: a `claims` row flipped to `is_current = false` while its
    /// hierarchical `workflows` row stays live is exactly the split
    /// `deprecate_workflow`'s cascade exists to prevent, and
    /// `find_workflow_hierarchical` reads the half that was missed.
    ///
    /// # Errors
    /// Returns `DbError` if the statement fails.
    pub async fn retire_if_live<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        workflow_id: Uuid,
    ) -> Result<u64, DbError> {
        let result = sqlx::query(
            "UPDATE workflows SET retired_at = now() \
              WHERE id = $1 AND retired_at IS NULL",
        )
        .bind(workflow_id)
        .execute(executor)
        .await?;
        Ok(result.rows_affected())
    }

    /// The lifecycle of `workflows` row `id` as this connection reads it:
    /// `None` when it reads no such row (unknown, or hidden by row security),
    /// `Some(None)` for a live row, `Some(Some(t))` for a row retired at `t`.
    ///
    /// A deprecation asks it after a [`Self::retire_if_live`] that changed
    /// nothing, to tell "already retired" apart from "the database filtered
    /// the write out": since migration 237 an UPDATE reaches only a row whose
    /// owner group the session writes, so a caller the entry point admitted
    /// by another arm can match no row without any error.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn retired_at_of<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        id: Uuid,
    ) -> Result<Option<Option<chrono::DateTime<chrono::Utc>>>, DbError> {
        sqlx::query_scalar("SELECT retired_at FROM workflows WHERE id = $1")
            .bind(id)
            .fetch_optional(executor)
            .await
            .map_err(DbError::from)
    }

    /// The highest `min_truth` that also returns RETIRED `workflows` rows.
    ///
    /// Before migration 364 a deprecated row carried `truth_value = 0.05`, so
    /// a caller passing `min_truth` at or below 0.05 (the documented "pass 0.0
    /// to include deprecated workflows") got deprecated rows back, and a
    /// caller passing more did not. Lifecycle is `retired_at` now and a
    /// retired row keeps its belief; this keeps that request meaning the same
    /// thing (backlog 99f6dd92). It is an opt-in threshold on the PARAMETER,
    /// never a test of any row's truth.
    pub const RETIRED_OPT_IN_MAX_MIN_TRUTH: f64 = 0.05 + 1e-6;

    /// Whether a workflow read called with this `min_truth` also returns
    /// retired rows ([`Self::RETIRED_OPT_IN_MAX_MIN_TRUTH`]). Every
    /// hierarchical reader that takes a `min_truth`, and `recall`'s workflow
    /// leg, ask this one function.
    #[must_use]
    pub fn min_truth_includes_retired(min_truth: f64) -> bool {
        min_truth <= Self::RETIRED_OPT_IN_MAX_MIN_TRUTH
    }

    /// Retire the plan memberships `edges` of workflow `workflow_id` (each an
    /// in-force `executes` edge from it) through the definer
    /// `epigraph_retire_plan_members` (migration 364, re-bodied by 435):
    /// `valid_to = now()` on each, all or nothing, and nothing else written.
    /// Returns the edges retired.
    ///
    /// For `delete_step`, on the caller's stamped transaction, with edge ids it
    /// read on that stamp. A definer because edges are writer-owned since
    /// migration 120: the `executes` edges of a plan the shared system agent
    /// ingested belong to that agent's (or the world) group, so the plan
    /// owner group could not retire them on the stamp. Retiring a membership
    /// is a retirement: the definer admits a privileged session, or a live
    /// ADMIN of the `workflows` row's owner group on a stamp that writes it.
    ///
    /// # Errors
    /// Returns `sqlx::Error` carrying the definer's refusal: `42501` (`WFO05`
    /// the session is no admin of the owner group, `WFO01` an elevated session) or
    /// `22023` (`WFO06`, an id that is not an in-force `executes` edge of the
    /// workflow); nothing is written then.
    pub async fn retire_plan_members(
        conn: &mut sqlx::PgConnection,
        workflow_id: Uuid,
        edges: &[Uuid],
    ) -> Result<u64, sqlx::Error> {
        let changed: i64 = sqlx::query_scalar("SELECT public.epigraph_retire_plan_members($1, $2)")
            .bind(workflow_id)
            .bind(edges)
            .fetch_one(&mut *conn)
            .await?;
        Ok(u64::try_from(changed).unwrap_or(0))
    }

    /// Deprecate `workflows` row `id` (`retired_at` to now, where it is NULL)
    /// through migration 237's audited admin definer,
    /// `epigraph_admin_deprecate_workflow_row` (re-bodied by 364), on the
    /// caller's stamped transaction. Returns the rows CHANGED (0 for a row
    /// already retired).
    ///
    /// NO REQUEST PATH CALLS THIS. It served the workflow gate's admin arm of
    /// `deprecate_workflow`, which operator ruling 99bf36ee removed: only a live
    /// admin of the owner group retires a workflow. The binding stays while the
    /// definer is in the schema (dropping it needs a migration), for the tests
    /// that pin the definer's own checks. Do not wire it to a new caller.
    ///
    /// The definer re-checks the session principal's live `claims:admin` grant through
    /// `client_id` (111's predicate) and writes the `workflows.admin_write`
    /// audit row itself, with `details` under its own facts, on the same
    /// transaction. It writes `retired_at` only, and never clears it.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` carrying the definer's refusal as its
    /// `sqlx::Error::Database` source: `42501` (`ADM01`
    /// no principal, `ADM02` no live grant, `WFO01` an elevated session) or
    /// `P0002` (`ADM04`, no such row); nothing is written then.
    pub async fn admin_deprecate_row(
        conn: &mut sqlx::PgConnection,
        client_id: Uuid,
        token_jti: Uuid,
        id: Uuid,
        details: &serde_json::Value,
    ) -> Result<u64, DbError> {
        let changed: i64 = sqlx::query_scalar(
            "SELECT public.epigraph_admin_deprecate_workflow_row($1, $2, $3, $4)",
        )
        .bind(client_id)
        .bind(token_jti)
        .bind(id)
        .bind(details)
        .fetch_one(&mut *conn)
        .await?;
        Ok(u64::try_from(changed).unwrap_or(0))
    }

    /// Whether a hierarchical `workflows` row with this id is visible on this
    /// connection. Since migration 183 the row carries its plan's tenancy and
    /// row security: on a viewer-stamped connection a row declared into a
    /// group the viewer does not read is absent here, exactly like an unknown
    /// id; an unstamped application session sees public rows only.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn exists<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        id: Uuid,
    ) -> Result<bool, DbError> {
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM workflows WHERE id = $1)")
            .bind(id)
            .fetch_one(executor)
            .await
            .map_err(DbError::from)
    }

    /// The `workflows` row `id` as `viewer` reads it (ruling R-74, migration
    /// 183): public, or declared into a group `viewer` reads; `None` for any
    /// other row, exactly as for an unknown id. Run it on `viewer`'s STAMPED
    /// connection, so the in-query predicate and the row security agree.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn row_as_viewer(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        id: Uuid,
    ) -> Result<Option<FrozenPlanRow>, DbError> {
        let sql = viewer.splice(
            "SELECT w.id, w.canonical_name, w.generation, w.goal, w.parent_id, \
                    w.truth_value, w.retired_at, w.metadata, w.owner_group_id \
               FROM workflows w WHERE w.id = $1 /* {VISIBILITY:w} */",
            2,
        );
        let mut q = sqlx::query_as::<_, FrozenPlanRow>(&sql).bind(id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_optional(&mut *conn).await?)
    }

    /// The ids among `ids` of the `workflows` rows `viewer` reads (migration
    /// 183): public, or declared into a group `viewer` reads. An id of any
    /// other row, or of no row, is absent from the answer. Run it on
    /// `viewer`'s STAMPED connection, so the in-query predicate and the row
    /// security agree. A paper ingest names its recorded workflow only to a
    /// caller in this set (backlog b7354adc).
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn readable_ids(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        ids: &[Uuid],
    ) -> Result<std::collections::HashSet<Uuid>, DbError> {
        if ids.is_empty() {
            return Ok(std::collections::HashSet::new());
        }
        let sql = viewer.splice(
            "SELECT w.id FROM workflows w WHERE w.id = ANY($1) /* {VISIBILITY:w} */",
            2,
        );
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql).bind(ids);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(&mut *conn).await?.into_iter().collect())
    }

    /// The LEGACY flat workflow `id` — a `claims` row labelled `workflow` — as
    /// `viewer` reads it; `None` for a claim `viewer` may not read, exactly as
    /// for an unknown id or a claim without the label. Run it on `viewer`'s
    /// STAMPED connection (a `ScopedRead` or a `ScopedTx`), so the in-query
    /// predicate and the row security agree. A retired workflow and a private one
    /// `viewer` reads are both answered, and so is one that waits for review:
    /// `is_current`, `visibility` and `candidate_state` say so.
    ///
    /// Moved here from two inline statements in `epigraph-api`'s
    /// `routes/workflows.rs`: `get_workflow`'s flat fallback, which already
    /// spliced the same predicate in the route layer, and `report_outcome`'s
    /// counter read on its write transaction, which had no predicate of its own
    /// and relied on the handler's earlier viewer-filtered existence check plus
    /// the transaction's row security.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn flat_workflow_claim(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        id: Uuid,
    ) -> Result<Option<FlatWorkflowClaim>, DbError> {
        let sql = viewer.splice(
            "SELECT c.id, c.content, c.truth_value, c.properties, c.is_current, \
                    c.visibility::text AS visibility, c.candidate_state::text AS candidate_state \
             FROM claims c WHERE c.id = $1 AND 'workflow' = ANY(c.labels) /* {VISIBILITY:c} */",
            2,
        );
        let mut q = sqlx::query_as::<_, FlatWorkflowClaim>(&sql).bind(id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_optional(&mut *conn).await?)
    }

    /// Whether the plan `id` names is PUBLIC: its `workflows` row, or (a
    /// legacy flat workflow) its claim. An outcome companion claim
    /// (`index_outcome`, backlog c276b834) carries a `workflow:<id>` label
    /// only for a public plan: on a private plan the id would tell the
    /// companion's readers, who need not read the plan, that it exists.
    ///
    /// Reads only rows every session reads, so it takes no viewer.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the query fails.
    pub async fn plan_is_public(conn: &mut sqlx::PgConnection, id: Uuid) -> Result<bool, DbError> {
        // VISIBILITY-EXEMPT: the statement admits only public rows.
        Ok(sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM workflows w WHERE w.id = $1 AND w.visibility = 'public') \
                 OR EXISTS (SELECT 1 FROM claims c WHERE c.id = $1 AND c.visibility = 'public')",
        )
        .bind(id)
        .fetch_one(&mut *conn)
        .await?)
    }

    /// Whether `viewer` reads the `workflows` row `id` (ruling R-74,
    /// migration 183): public, or declared into a group `viewer` reads. Run
    /// it on `viewer`'s STAMPED connection, so the in-query predicate and the
    /// row security agree. An unreadable row answers `false`, exactly like an
    /// unknown id.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn viewer_reads_row(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        id: Uuid,
    ) -> Result<bool, DbError> {
        let sql = viewer.splice(
            "SELECT EXISTS (SELECT 1 FROM workflows w WHERE w.id = $1 /* {VISIBILITY:w} */)",
            2,
        );
        let mut q = sqlx::query_scalar::<_, bool>(&sql).bind(id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_one(&mut *conn).await?)
    }

    /// Whether some `workflows` row named `canonical_name` is one `conn`'s
    /// session cannot read (migration 202's
    /// `epigraph_workflow_name_has_hidden_rows`, a maintenance-owned definer:
    /// the session's own view cannot answer this, because row security hides
    /// exactly the rows asked about). One boolean, no row.
    ///
    /// Workflow writes run on the CALLER's stamp, so a lineage whose head is
    /// private to a group the caller is not in looks absent to it; without this
    /// check a non-member could mint the next generation of that lineage (a
    /// public row every member would then resolve as the head). Callers refuse
    /// a write to a name with hidden rows before anything is written.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails (`42883` before migration 202).
    pub async fn name_has_hidden_rows_conn(
        conn: &mut sqlx::PgConnection,
        canonical_name: &str,
    ) -> Result<bool, DbError> {
        Ok(
            sqlx::query_scalar("SELECT public.epigraph_workflow_name_has_hidden_rows($1)")
                .bind(canonical_name)
                .fetch_one(&mut *conn)
                .await?,
        )
    }

    /// The tenancy `(visibility, owner_group_id)` of the `workflows` row `id`,
    /// or `None` when the connection's stamp does not read it. The write paths
    /// that EXTEND a plan run it on the caller-stamped transaction that writes
    /// the extension, so the extension takes the row's tenancy (ruling R-98: a
    /// step added to a group plan, a new generation of a group lineage); a
    /// reader's view goes through [`Self::tenancy_as_viewer`].
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn tenancy_of<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        id: Uuid,
    ) -> Result<Option<(String, Uuid)>, DbError> {
        sqlx::query_as("SELECT visibility::text, owner_group_id FROM workflows WHERE id = $1")
            .bind(id)
            .fetch_optional(executor)
            .await
            .map_err(DbError::from)
    }

    /// The tenancy `(visibility, owner_group_id)` of the `workflows` row `id`
    /// as `viewer` reads it, or `None` when `viewer` cannot read the row,
    /// exactly as for an unknown id. The workflow authority gates run it with
    /// the CALLER's viewer before any answer names the row: the stdio arm
    /// decides on the caller's own view of the target row (backlog 222289f3),
    /// and the MCP `tools/workflow_authority.rs` / REST `routes/workflows.rs`
    /// gates run it on the act's own transaction to word refusals (backlog
    /// c831df4a), so the in-query predicate narrows whatever that transaction's
    /// stamp reads to what the caller reads. On `viewer`'s own STAMPED
    /// connection the in-query predicate and the row security agree.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn tenancy_as_viewer(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        id: Uuid,
    ) -> Result<Option<(String, Uuid)>, DbError> {
        let sql = viewer.splice(
            "SELECT w.visibility::text, w.owner_group_id \
               FROM workflows w WHERE w.id = $1 /* {VISIBILITY:w} */",
            2,
        );
        let mut q = sqlx::query_as::<_, (String, Uuid)>(&sql).bind(id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_optional(&mut *conn).await?)
    }

    /// Every `workflows` row descended from `id` through `workflows.parent_id`
    /// (later generations and variants), transitively, in walk order and
    /// without `id` itself.
    ///
    /// `parent_id` and the `workflow -variant_of-> workflow` edge are written
    /// by the ingest executor under the SAME condition (a linked parent), so
    /// this is the lineage the variant edges describe. It is read from
    /// `workflows` rather than from `edges`. Since migration 183 `workflows`
    /// has row security keyed on each row's plan tenancy, so the walk is
    /// bounded by the rows the connection's stamp reads: a descendant
    /// declared into a group outside it is not in the set. Cycle-guarded: a hand-edited
    /// `parent_id` loop terminates.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn lineage_descendants<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        id: Uuid,
    ) -> Result<Vec<Uuid>, DbError> {
        sqlx::query_scalar(
            "WITH RECURSIVE d(id, depth) AS ( \
                 SELECT w.id, 1 FROM workflows w WHERE w.parent_id = $1 AND w.id <> $1 \
                 UNION ALL \
                 SELECT w.id, d.depth + 1 FROM workflows w JOIN d ON w.parent_id = d.id \
                  WHERE w.id <> $1 \
             ) CYCLE id SET is_cycle USING path \
             SELECT id FROM d WHERE NOT is_cycle \
              GROUP BY id ORDER BY min(depth), id",
        )
        .bind(id)
        .fetch_all(executor)
        .await
        .map_err(DbError::from)
    }

    /// The distinct `canonical_name`s of the `workflows` rows `ids` that the
    /// connection's stamp reads, sorted. A cascade deprecation asks
    /// [`Self::name_has_hidden_rows_conn`] of each, so a generation of the
    /// lineage the caller cannot read refuses the cascade instead of being
    /// skipped by [`Self::lineage_descendants`].
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn canonical_names_of<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        ids: &[Uuid],
    ) -> Result<Vec<String>, DbError> {
        sqlx::query_scalar(
            "SELECT DISTINCT canonical_name FROM workflows WHERE id = ANY($1) \
              ORDER BY canonical_name",
        )
        .bind(ids)
        .fetch_all(executor)
        .await
        .map_err(DbError::from)
    }

    /// Lock, `FOR UPDATE` and in id order, every `workflows` row that shares a
    /// `canonical_name` with any of `ids` (U017; backlog fe874d2a).
    ///
    /// # Why
    ///
    /// [`Self::executed_structural_claims`] decides a claim is `shared` by
    /// reading OTHER workflows' `retired_at`. Under READ COMMITTED two
    /// concurrent deprecations of one lineage (say gen0 and gen1) would each
    /// read the other as live, because the other's `retired_at` is not yet
    /// committed, and each would keep the step they share. Both commit, and
    /// the step stays current with no live workflow executing it: the stranded
    /// state the deprecation exists to prevent (write skew).
    ///
    /// Every possible sharer of a level 0-2 claim carries the same
    /// `canonical_name`, because that claim's id is
    /// `compound_claim_id(hash(text), canonical_name)` in both the ingest
    /// builder and `add_step`. So locking the rows of those canonical names
    /// serializes every pair of deprecations that could share a claim. A
    /// second deprecation waits for the first to commit, and its next
    /// statement takes a fresh snapshot that sees the first one's `retired_at`. Taking
    /// the locks in id order means two such calls cannot deadlock each other.
    ///
    /// # Through the lock definer, one row at a time
    ///
    /// The rows are the ones the session READS (183's `workflows_read`), read
    /// on the stamp with no lock, and each is then locked through migration
    /// 237's `epigraph_workflow_lock_readable`, in id order from here (not
    /// from a sort inside one statement, whose call order is the planner's).
    /// A plain `SELECT ... FOR UPDATE` on the stamp would not do since 237: a
    /// row lock is checked against the owner-scoped UPDATE policy, so it would
    /// lock only the rows whose owner group the caller WRITES, and a PUBLIC
    /// lineage may hold generations in different owner groups (a new
    /// generation of a public lineage the caller does not write lands in the
    /// caller's own group). Two deprecations of such a lineage would then each
    /// lock only their own row, and the write skew above would be back.
    ///
    /// A share of a plan, and its undo, lock the same rows first
    /// ([`Self::lock_lineages_for_audience_change`]), and so does an
    /// ingest that extends a lineage (`epigraph_ingest_executor`, before it
    /// reads the group the new generation takes), so no step or generation
    /// joins the lineage while its claims and rows move.
    ///
    /// # Errors
    /// Returns `DbError` if a query fails.
    pub async fn lock_lineages_for_deprecation(
        conn: &mut sqlx::PgConnection,
        ids: &[Uuid],
    ) -> Result<(), DbError> {
        for row in Self::rows_of_lineages(&mut *conn, ids).await? {
            // `false` is a row deleted since the read: nothing left to lock.
            let _: bool = sqlx::query_scalar("SELECT public.epigraph_workflow_lock_readable($1)")
                .bind(row)
                .fetch_one(&mut *conn)
                .await?;
        }
        Ok(())
    }

    /// The rows of [`Self::lock_lineages_for_deprecation`], locked for an act that
    /// may change who reads them (`epigraph_engine::visibility_act`, migration
    /// 524): `FOR UPDATE`, against the links being written to them too, through
    /// migration 545's `epigraph_lock_workflows_for_audience_change`. In short
    /// turns: without all of them after 5 s, or the session's `lock_timeout` when
    /// that is shorter, the act is refused (`VIS04`, 40001).
    ///
    /// # Errors
    /// Returns `DbError` if a query fails.
    pub async fn lock_lineages_for_audience_change(
        conn: &mut sqlx::PgConnection,
        ids: &[Uuid],
    ) -> Result<(), DbError> {
        let rows = Self::rows_of_lineages(&mut *conn, ids).await?;
        Self::lock_rows_for_audience_change(&mut *conn, &rows).await
    }

    /// The locks of [`Self::lock_lineages_for_audience_change`] on exactly `rows`.
    pub(crate) async fn lock_rows_for_audience_change(
        conn: &mut sqlx::PgConnection,
        rows: &[Uuid],
    ) -> Result<(), DbError> {
        if !rows.is_empty() {
            sqlx::query("SELECT public.epigraph_lock_workflows_for_audience_change($1)")
                .bind(rows)
                .execute(&mut *conn)
                .await?;
        }
        Ok(())
    }

    /// Every generation this session reads of the lineages of `ids`, in id order.
    pub(crate) async fn rows_of_lineages(
        conn: &mut sqlx::PgConnection,
        ids: &[Uuid],
    ) -> Result<Vec<Uuid>, DbError> {
        Ok(sqlx::query_scalar(
            "SELECT w.id FROM workflows w \
              WHERE w.canonical_name IN ( \
                    SELECT t.canonical_name FROM workflows t WHERE t.id = ANY($1::uuid[])) \
              ORDER BY w.id",
        )
        .bind(ids)
        .fetch_all(&mut *conn)
        .await?)
    }

    /// The thesis, phase and step claims (levels 0-2) that hierarchical
    /// workflow `workflow_id` executes and that are still current, each with
    /// whether ANOTHER live workflow also executes it (U017; backlog
    /// fe874d2a).
    ///
    /// # Why "shared" exists
    ///
    /// A level 0-2 claim id is `compound_claim_id(hash(text), canonical_name)`:
    /// the generation is not in the seed, so every generation of a lineage
    /// that keeps a text executes the SAME claim row. Retiring it because one
    /// generation was deprecated would retire a step a live sibling still runs.
    /// A claim is `shared` when a workflow that is NOT in `deprecating` (the
    /// whole set being deprecated in this call) and is still live
    /// (`retired_at IS NULL`, migration 364) executes it through an `executes`
    /// edge that is in force ([`crate::repos::edge::EDGE_IN_FORCE`]): a
    /// sibling whose step `delete_step` removed no longer runs it.
    ///
    /// The target's own edges are read whether or not they are in force, so a
    /// step `delete_step` took out of this plan and no live sibling runs is
    /// retired with the rest of it.
    ///
    /// Level-3 operation atoms are excluded outright: their ids are content-only
    /// and global, so a document may share one.
    ///
    /// The read rides the deprecation's own caller-stamped transaction and is
    /// not filtered by a viewer on purpose: that stamp's row security already
    /// bounds it, and the authority decision is the workflow authority rule
    /// over the `workflows` row, not read visibility.
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn executed_structural_claims<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        workflow_id: Uuid,
        deprecating: &[Uuid],
    ) -> Result<Vec<ExecutedClaim>, DbError> {
        let rows: Vec<(Uuid, bool)> = sqlx::query_as(
            "-- VISIBILITY-EXEMPT: WRITE path. The deprecation this read plans is gated by the workflow authority rule over the workflows row; the read rides the deprecation's caller-stamped transaction, which row security bounds.
             SELECT DISTINCT c.id, \
                    EXISTS (SELECT 1 FROM edges e2 JOIN workflows w2 ON w2.id = e2.source_id \
                             WHERE e2.target_id = c.id AND e2.relationship = 'executes' \
                               AND e2.source_type = 'workflow' \
                               AND (e2.valid_to IS NULL OR e2.valid_to > now()) \
                               AND NOT (w2.id = ANY($2::uuid[])) \
                               AND w2.retired_at IS NULL) AS shared \
               FROM edges e JOIN claims c ON c.id = e.target_id \
              WHERE e.source_id = $1 AND e.source_type = 'workflow' \
                AND e.relationship = 'executes' \
                AND c.properties->>'level' IN ('0', '1', '2') \
                AND c.is_current \
              ORDER BY c.id",
        )
        .bind(workflow_id)
        .bind(deprecating)
        .fetch_all(executor)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(id, shared)| ExecutedClaim { id, shared })
            .collect())
    }

    /// The `workflows` row and every `executes` edge of `workflow_id` that
    /// `viewer` may see, each joined to its target claim when `viewer` may read
    /// it. The raw input of the frozen-plan read
    /// (`epigraph_ingest_executor::workflow_plan::frozen_plan`), which derives
    /// the order, the integrity counts and the digest echo from these rows.
    ///
    /// `Ok(None)` when no `workflows` row has this id.
    ///
    /// # What is and is not filtered
    ///
    /// * The edges carry `{EDGE_VISIBILITY:e}` and the target claim
    ///   `{VISIBILITY:c}`, so a target the viewer cannot read comes back as an
    ///   edge with `readable = false` and no claim column: the caller counts it
    ///   and never sees its id or content past this function. An edge the viewer
    ///   cannot see does not come back at all. That is most hidden items: an
    ///   `executes` edge takes its target's tenancy (migration 072's meet).
    /// * RETRACTED edges (`valid_to` set) are returned, flagged, not dropped:
    ///   a retraction changes the plan and the caller must be able to say so.
    /// * The row read carries no in-query predicate: it runs on the viewer's
    ///   stamped connection, and `workflows`' row security (migration 183)
    ///   hides a row declared into a group the viewer does not read, so the
    ///   whole plan then reads as absent (the route's typed 404).
    /// * `heads_diverged` asks whether the target's step lineage has a head
    ///   other than the target that the viewer may read (`{VISIBILITY:h}`). The
    ///   `supersedes` exclusion inside it carries no viewer predicate, as in
    ///   [`ClaimRepository::latest_in_lineage`], but on an RLS-bound
    ///   connection the policy still hides a `supersedes` edge in a group the
    ///   viewer is not in, so a head that edge retired can still count and
    ///   the flag can read `true` spuriously. It is informational (a resolver
    ///   warns on it and never refuses), so the over-report is accepted.
    /// * `chain_order` is a second read of the same plan, its level-2 steps in
    ///   the plan-order readers' `step_follows` order, under the same
    ///   predicates (`Self::plan_chain_order` says where it differs from the
    ///   edges above).
    ///
    /// Takes the ONE viewer-stamped connection of the request, so the in-query
    /// predicate and the session's tenancy GUCs agree under forced RLS.
    ///
    /// # Errors
    /// Returns `DbError` if a query fails.
    pub async fn frozen_plan(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        workflow_id: Uuid,
    ) -> Result<Option<FrozenPlanRead>, DbError> {
        let row: Option<FrozenPlanRow> = sqlx::query_as(
            "SELECT id, canonical_name, generation, goal, parent_id, truth_value, retired_at, \
                    metadata, owner_group_id \
               FROM workflows WHERE id = $1",
        )
        .bind(workflow_id)
        .fetch_optional(&mut *conn)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };

        let sql = viewer.splice(
            r#"
            SELECT e.properties AS edge_properties,
                   (e.valid_to IS NOT NULL) AS retracted,
                   e.target_id,
                   (t.id IS NOT NULL) AS readable,
                   t.content, t.content_hash, t.properties AS claim_properties,
                   t.visibility, t.owner_group_id, t.truth_value, t.is_current,
                   t.heads_diverged
              FROM edges e
              LEFT JOIN LATERAL (
                  SELECT c.id, c.content, c.content_hash, c.properties,
                         c.visibility::text AS visibility, c.owner_group_id,
                         c.truth_value, c.is_current,
                         (c.step_lineage_id IS NOT NULL AND EXISTS (
                              SELECT 1 FROM claims h
                               WHERE h.step_lineage_id = c.step_lineage_id
                                 AND h.id <> c.id
                                 AND NOT EXISTS (
                                     SELECT 1 FROM edges s
                                      WHERE s.target_id = h.id
                                        AND s.relationship = 'supersedes')
                                 /* {VISIBILITY:h} */
                         )) AS heads_diverged
                    FROM claims c
                   WHERE c.id = e.target_id AND e.target_type = 'claim'
                     /* {VISIBILITY:c} */
              ) t ON true
             WHERE e.source_id = $1 AND e.relationship = 'executes'
               /* {EDGE_VISIBILITY:e} */
            "#,
            2,
        );
        let mut q = sqlx::query_as::<_, FrozenPlanEdgeRow>(&sql).bind(workflow_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let edges = q.fetch_all(&mut *conn).await?;
        let chain_order = Self::plan_chain_order(&mut *conn, viewer, workflow_id).await?;
        Ok(Some(FrozenPlanRead {
            row,
            edges,
            chain_order,
        }))
    }

    /// The `executes` edges of each of `workflow_ids` that `viewer` may see,
    /// with only what the plan's gap counts need
    /// (`epigraph_ingest_executor::workflow_plan::plan_gaps`). The same edges,
    /// `retracted` flag and target predicate as [`Self::frozen_plan`], so the
    /// two count alike; no target id or content is projected.
    ///
    /// Run it on the caller's stamped connection, as [`Self::frozen_plan`].
    ///
    /// # Errors
    /// Returns `DbError` if the query fails.
    pub async fn plan_gap_edges(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        workflow_ids: &[Uuid],
    ) -> Result<Vec<PlanGapEdgeRow>, DbError> {
        if workflow_ids.is_empty() {
            return Ok(Vec::new());
        }
        let sql = viewer.splice(
            "SELECT e.source_id AS workflow_id, \
                    COALESCE(e.properties, 'null'::jsonb) AS edge_properties, \
                    (e.valid_to IS NOT NULL) AS retracted, \
                    EXISTS (SELECT 1 FROM claims c \
                             WHERE c.id = e.target_id AND e.target_type = 'claim' \
                               /* {VISIBILITY:c} */) AS readable \
               FROM edges e \
              WHERE e.source_id = ANY($1) AND e.relationship = 'executes' \
                /* {EDGE_VISIBILITY:e} */",
            2,
        );
        let mut q = sqlx::query_as::<_, PlanGapEdgeRow>(&sql).bind(workflow_ids);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(&mut *conn).await?)
    }

    /// The plan's level-2 steps in the order the plan-order readers list them
    /// (ruling R-81, backlog ca30e645): the `executes` targets the viewer can
    /// read whose claim `level` is 2, in `plan_index` order (an index that is
    /// not 1 to 9 digits sorts last, then `e.created_at`, then the id), walked
    /// by [`Self::order_by_step_follows`] over the `step_follows` pairs the
    /// viewer can see. The same step set, base order and walk as
    /// [`Self::plan_step_claim_ids`] and [`Self::resolve_steps_to_heads`], so
    /// slot `i` here is `find_workflow`'s step `i`.
    ///
    /// Like those readers it drops a step whose `executes` edge is out of force
    /// (`delete_step` retires the membership edge; backlog 99f6dd92) and walks
    /// the `step_follows` pairs in force. It is NOT cut at the first step whose
    /// position a hidden item leaves unproven, as the outcome reports'
    /// `step_index` resolution is: a hidden step splits the chain, and its
    /// pieces are concatenated in plan order.
    async fn plan_chain_order(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        workflow_id: Uuid,
    ) -> Result<Vec<Uuid>, DbError> {
        let sql = viewer.splice(
            concat!(
                "SELECT c.id, c.properties->>'level' \
             FROM edges e \
             JOIN claims c ON c.id = e.target_id \
             WHERE e.source_id = $1 AND e.relationship = 'executes' \
               AND (e.valid_to IS NULL OR e.valid_to > now()) \
               /* {EDGE_VISIBILITY:e} */ /* {VISIBILITY:c} */ \
             ORDER BY ",
                plan_order_key!()
            ),
            2,
        );
        let mut q = sqlx::query_as::<_, (Uuid, Option<String>)>(&sql).bind(workflow_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows: Vec<(Uuid, Option<String>)> = q.fetch_all(&mut *conn).await?;
        let steps: Vec<Uuid> = rows
            .into_iter()
            .filter(|(_, lvl)| lvl.as_deref().and_then(|v| v.trim().parse::<i64>().ok()) == Some(2))
            .map(|(id, _)| id)
            .collect();
        let follows = step_follows_among(&mut *conn, viewer, &steps).await?;
        Ok(Self::order_by_step_follows(&steps, &follows))
    }

    /// The `step_follows` and `phase_follows` edges between two of `members`
    /// and the `decomposes_to` edges between two of `members` and `retired`
    /// that `viewer` can see. `members` are the live targets of the plan's
    /// `executes` edges and `retired` those of its retracted ones (a claim in
    /// both is live), all readable by the viewer, so no unreadable claim's id
    /// goes in or comes out.
    ///
    /// This read ESTABLISHES an order for a plan with no stored one, so:
    /// * only committed edges count, not a candidate or a rejected one;
    /// * a `decomposes_to` edge counts only in force;
    /// * a chain edge out of force is returned with `retracted` set. It is a
    ///   withdrawn statement and must not order anything, but members are
    ///   shared with other generations, so the caller compares it with the
    ///   order it derives. The plan-order readers' walk leaves such a pair out
    ///   ([`step_follows_among`]).
    ///
    /// # An evolved step
    ///
    /// `evolve_step(supersedes)` leaves `executes` and the two chain
    /// relationships on the frozen step but moves its `decomposes_to` edges
    /// onto the new version (`STEP_LINEAGE_FROZEN_RELATIONSHIPS`). So a
    /// `decomposes_to` end on a claim that superseded a member in its step
    /// lineage is returned as that member; the viewer must be able to read
    /// every version up to that claim. A `revises` variant is not followed,
    /// since it took no edge over, and neither is a claim that follows two
    /// members: which one the edge belonged to is not recorded. A claim that
    /// follows a live and a retired member is the live one's. The chain
    /// relationships are read on members only.
    ///
    /// # Errors
    /// Returns `DbError` if a query fails.
    pub async fn plan_structure_edges(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        members: &[Uuid],
        retired: &[Uuid],
    ) -> Result<Vec<PlanStructureEdgeRow>, DbError> {
        let all = [members, retired].concat();
        let sql = viewer.splice(
            "WITH RECURSIVE later(id, member) AS ( \
               SELECT c.id, c.id FROM claims c \
                WHERE c.id = ANY($1) /* {VISIBILITY:c} */ \
               UNION \
               SELECT h.id, l.member FROM later l \
                 JOIN claims p ON p.id = l.id \
                 JOIN claims h ON h.supersedes = p.id \
                              AND h.step_lineage_id = p.step_lineage_id \
                WHERE true /* {VISIBILITY:p} */ /* {VISIBILITY:h} */) \
             SELECT id, member FROM later WHERE id <> member",
            2,
        );
        let mut q = sqlx::query_as::<_, (Uuid, Uuid)>(&sql).bind(&all);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let versions: Vec<(Uuid, Uuid)> = q.fetch_all(&mut *conn).await?;

        // The retired members and their versions, then the live members'
        // versions over them, then the live members, each always itself.
        let live: HashSet<Uuid> = members.iter().copied().collect();
        let mut member_of: HashMap<Uuid, Option<Uuid>> =
            retired.iter().map(|m| (*m, Some(*m))).collect();
        for of_live in [false, true] {
            let mut found: HashMap<Uuid, Option<Uuid>> = HashMap::new();
            for (version, member) in &versions {
                if live.contains(member) == of_live {
                    found
                        .entry(*version)
                        .and_modify(|m| *m = None)
                        .or_insert(Some(*member));
                }
            }
            member_of.extend(found);
        }
        member_of.extend(members.iter().map(|m| (*m, Some(*m))));
        let ends: Vec<Uuid> = member_of
            .iter()
            .filter_map(|(id, member)| member.map(|_| *id))
            .collect();

        let sql = viewer.splice(
            "SELECT e.source_id, e.target_id, e.relationship, \
                    COALESCE(e.valid_to <= now(), false) AS retracted \
             FROM edges e \
             WHERE e.source_type = 'claim' AND e.target_type = 'claim' \
               AND e.candidate_state = 'committed' \
               AND ((e.relationship = 'decomposes_to' \
                     AND (e.valid_to IS NULL OR e.valid_to > now()) \
                     AND e.source_id = ANY($1) AND e.target_id = ANY($1)) \
                 OR (e.relationship IN ('step_follows', 'phase_follows') \
                     AND e.source_id = ANY($2) AND e.target_id = ANY($2))) \
               /* {EDGE_VISIBILITY:e} */",
            3,
        );
        let mut q = sqlx::query_as::<_, PlanStructureEdgeRow>(&sql)
            .bind(&ends)
            .bind(members);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let member = |id: &Uuid| member_of.get(id).copied().flatten();
        Ok(q.fetch_all(&mut *conn)
            .await?
            .into_iter()
            .filter_map(|e| {
                Some(PlanStructureEdgeRow {
                    source_id: member(&e.source_id)?,
                    target_id: member(&e.target_id)?,
                    ..e
                })
            })
            .collect())
    }
}

/// The lineage head of each `canonical_name` in `rows`: its highest
/// generation, as `(id, generation, retired)`, where `retired` is the head's
/// `retired_at` being set (the `lineage_head_deprecated` flag on both
/// transports; lifecycle, not belief, backlog 99f6dd92).
///
/// Exact for the result of [`WorkflowRepository::search_hierarchical_by_text`]
/// or [`WorkflowRepository::find_hierarchical_by_embedding`] with
/// `resolve_to_latest = true`, which add each matched lineage's head, and
/// `UNIQUE (canonical_name, generation)` makes the highest generation a single
/// row. On any other row set it is only the highest generation PRESENT.
#[must_use]
pub fn lineage_heads_in(rows: &[HierarchicalWorkflowRow]) -> HashMap<String, (Uuid, i32, bool)> {
    let mut heads: HashMap<String, (Uuid, i32, bool)> = HashMap::new();
    for r in rows {
        let head = (r.id, r.generation, r.retired_at.is_some());
        let entry = heads.entry(r.canonical_name.clone()).or_insert(head);
        if r.generation > entry.1 {
            *entry = head;
        }
    }
    heads
}

/// One edge of [`WorkflowRepository::plan_structure_edges`], between members
/// of the plan.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct PlanStructureEdgeRow {
    pub source_id: Uuid,
    pub target_id: Uuid,
    /// `decomposes_to`, `step_follows` or `phase_follows`.
    pub relationship: String,
    /// Out of force. Never true of a `decomposes_to` edge.
    pub retracted: bool,
}

/// The `workflows` row of [`WorkflowRepository::frozen_plan`].
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct FrozenPlanRow {
    pub id: Uuid,
    pub canonical_name: String,
    pub generation: i32,
    pub goal: String,
    pub parent_id: Option<Uuid>,
    pub truth_value: f64,
    /// When the row was retired; `None` while it is live.
    pub retired_at: Option<chrono::DateTime<chrono::Utc>>,
    pub metadata: serde_json::Value,
    /// The row's owner group (migration 183: NOT NULL).
    pub owner_group_id: Uuid,
}

/// One visible `executes` edge of [`WorkflowRepository::frozen_plan`]. Every
/// claim column is `None` when `readable` is false.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct FrozenPlanEdgeRow {
    pub edge_properties: Option<serde_json::Value>,
    pub retracted: bool,
    pub target_id: Uuid,
    pub readable: bool,
    pub content: Option<String>,
    pub content_hash: Option<Vec<u8>>,
    pub claim_properties: Option<serde_json::Value>,
    pub visibility: Option<String>,
    pub owner_group_id: Option<Uuid>,
    pub truth_value: Option<f64>,
    pub is_current: Option<bool>,
    pub heads_diverged: Option<bool>,
}

/// One visible `executes` edge of [`WorkflowRepository::plan_gap_edges`].
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PlanGapEdgeRow {
    pub workflow_id: Uuid,
    pub edge_properties: serde_json::Value,
    pub retracted: bool,
    pub readable: bool,
}

/// What [`WorkflowRepository::frozen_plan`] read.
#[derive(Debug, Clone)]
pub struct FrozenPlanRead {
    pub row: FrozenPlanRow,
    pub edges: Vec<FrozenPlanEdgeRow>,
    /// The level-2 steps in `step_follows` chain order, as the plan-order
    /// readers list them (`WorkflowRepository::plan_chain_order`).
    pub chain_order: Vec<Uuid>,
}

/// One row of [`WorkflowRepository::executed_structural_claims`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutedClaim {
    /// The thesis, phase or step claim.
    pub id: Uuid,
    /// Another live workflow, outside the set being deprecated, executes it.
    pub shared: bool,
}

/// The level-2 steps of one plan whose position is provable from the
/// `executes` edges a viewer reads: `rows` are `(claim id, claim level text,
/// edge plan_index)` in plan order (ordinal edges first, ascending). See
/// [`WorkflowRepository::plan_step_claim_ids`] for the rule; element N of the
/// result is step N.
#[must_use]
fn provable_plan_steps(rows: &[(Uuid, Option<String>, Option<i32>)]) -> Vec<Uuid> {
    let level = |l: &Option<String>| l.as_deref().and_then(|v| v.trim().parse::<i64>().ok());
    let mut steps = Vec::new();
    let mut next_ordinal: i32 = 0;
    let mut unordered = Vec::new();
    for (id, lvl, plan_index) in rows {
        match plan_index {
            Some(pi) => {
                // A gap (or a repeat) means an ordinal edge this viewer cannot
                // read, or a plan it cannot number: no later position holds.
                if *pi != next_ordinal {
                    return steps;
                }
                next_ordinal += 1;
                if level(lvl) == Some(2) {
                    steps.push(*id);
                }
            }
            None => unordered.push((*id, level(lvl))),
        }
    }
    let anchored = next_ordinal > 0 || unordered.iter().any(|(_, l)| *l == Some(1));
    if anchored {
        steps.extend(
            unordered
                .into_iter()
                .filter(|(_, l)| *l == Some(2))
                .map(|(id, _)| id),
        );
    }
    steps
}

/// A claim's `properties->>'level'` as the plan-order readers parse it.
fn plan_level(level: Option<&str>) -> Option<i64> {
    level.and_then(|v| v.trim().parse::<i64>().ok())
}

/// A step of a plan with two `step_follows` links on one side
/// ([`WorkflowRepository::step_follows_fork`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepFork {
    pub step: Uuid,
    /// Whether the two links lead from `step`, else to it.
    pub after: bool,
    /// The steps at their other ends.
    pub links: [Uuid; 2],
}

/// One row of migration 259's `epigraph_plan_step_skeleton`: an `executes`
/// edge of the plan, in plan-index order. `token` names its claim within one
/// result (two edges onto one claim share it); `claim_id` is set only for a
/// claim the caller passed as visible.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
struct SkeletonRow {
    token: i32,
    claim_id: Option<Uuid>,
    level: Option<String>,
    plan_index: Option<i32>,
    /// Tokens this claim has a `step_follows` edge to.
    successors: Vec<i32>,
}

/// The steps of the WHOLE plan `skeleton` describes, in plan order
/// ([`provable_plan_steps`], then [`WorkflowRepository::order_by_step_follows`]
/// over every step), up to the first one that is not in `visible`.
///
/// The ordering runs on synthetic ids made from the tokens, so a masked claim
/// is a distinct member of the chain that can never be confused with a real
/// id; only a token that carries a visible claim id maps back.
#[must_use]
fn visible_plan_prefix(skeleton: &[SkeletonRow], visible: &[Uuid]) -> Vec<Uuid> {
    let synthetic = |token: i32| Uuid::from_u128(u128::from(token.unsigned_abs()));
    let rows: Vec<(Uuid, Option<String>, Option<i32>)> = skeleton
        .iter()
        .map(|r| (synthetic(r.token), r.level.clone(), r.plan_index))
        .collect();
    let provable: std::collections::HashSet<Uuid> =
        provable_plan_steps(&rows).into_iter().collect();
    let steps: Vec<Uuid> = skeleton
        .iter()
        .filter(|r| plan_level(r.level.as_deref()) == Some(2))
        .map(|r| synthetic(r.token))
        .collect();
    let follows: Vec<(Uuid, Uuid)> = skeleton
        .iter()
        .flat_map(|r| {
            r.successors
                .iter()
                .map(move |n| (synthetic(r.token), synthetic(*n)))
        })
        .collect();
    let mut claim_of: HashMap<Uuid, Uuid> = HashMap::new();
    for r in skeleton {
        if let Some(id) = r.claim_id {
            claim_of.insert(synthetic(r.token), id);
        }
    }
    let visible: std::collections::HashSet<Uuid> = visible.iter().copied().collect();
    WorkflowRepository::order_by_step_follows(&steps, &follows)
        .into_iter()
        .map_while(|t| {
            if !provable.contains(&t) {
                return None;
            }
            claim_of.get(&t).copied().filter(|id| visible.contains(id))
        })
        .collect()
}

/// The plan order `viewer` is shown, cut at the first step whose position
/// its own rows do not prove: `rows` are the `executes` targets it reads
/// (`(claim id, level text, plan_index)`, every level, in plan-index order),
/// `steps` their level-2 ids in that order, `follows` the `step_follows`
/// pairs among them it reads. The chain is
/// [`WorkflowRepository::order_by_step_follows`], as in
/// `resolve_steps_to_heads*`, so element N is the step shown at slot N.
#[must_use]
fn viewer_plan_order(
    rows: &[(Uuid, Option<String>, Option<i32>)],
    steps: &[Uuid],
    follows: &[(Uuid, Uuid)],
) -> Vec<Uuid> {
    let provable: std::collections::HashSet<Uuid> = provable_plan_steps(rows).into_iter().collect();
    WorkflowRepository::order_by_step_follows(steps, follows)
        .into_iter()
        .take_while(|id| provable.contains(id))
        .collect()
}

/// The longest common prefix of the whole plan's order (`whole`, from
/// [`visible_plan_prefix`]) and the order the caller is shown (`shown`, from
/// [`viewer_plan_order`]): the slots on which the true step and the shown step
/// are the same claim. See [`WorkflowRepository::plan_step_claim_ids`].
#[must_use]
fn common_plan_prefix(whole: &[Uuid], shown: &[Uuid]) -> Vec<Uuid> {
    whole
        .iter()
        .zip(shown)
        .take_while(|(w, v)| w == v)
        .map(|(w, _)| *w)
        .collect()
}

/// The `step_follows` pairs `(source, target)` with BOTH ends in `ids` that
/// `viewer` can see, committed and in force: the edge set
/// [`WorkflowRepository::order_by_step_follows`] walks. A withdrawn link
/// orders nothing, so withdrawing a wrong one gives the plan its order back.
/// `add_step` and migration 523's `epigraph_plan_step_skeleton` read the same.
async fn step_follows_among<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    viewer: &crate::visibility::Viewer,
    ids: &[Uuid],
) -> Result<Vec<(Uuid, Uuid)>, DbError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let sql = viewer.splice(
        "SELECT e.source_id, e.target_id FROM edges e \
         WHERE e.relationship = 'step_follows' \
           AND e.source_id = ANY($1) AND e.target_id = ANY($1) \
           AND (e.valid_to IS NULL OR e.valid_to > now()) \
           AND e.candidate_state = 'committed' \
           /* {EDGE_VISIBILITY:e} */",
        2,
    );
    let mut q = sqlx::query_as::<_, (Uuid, Uuid)>(&sql).bind(ids);
    if let Some(g) = viewer.group_bind() {
        q = q.bind(g);
    }
    q.fetch_all(executor).await.map_err(DbError::from)
}

/// `rows` (one workflow's steps, in `plan_index` order) reordered by their
/// `step_follows` chain as `viewer` reads it; see
/// [`WorkflowRepository::order_by_step_follows`].
async fn in_chain_order<'e, E: sqlx::PgExecutor<'e>, T>(
    executor: E,
    viewer: &crate::visibility::Viewer,
    rows: Vec<T>,
    id: impl Fn(&T) -> Uuid,
) -> Result<Vec<T>, DbError> {
    let ids: Vec<Uuid> = rows.iter().map(&id).collect();
    let follows = step_follows_among(executor, viewer, &ids).await?;
    Ok(reorder_rows(rows, &ids, &follows, id))
}

/// `rows` permuted into [`WorkflowRepository::order_by_step_follows`] order.
fn reorder_rows<T>(
    rows: Vec<T>,
    ids: &[Uuid],
    follows: &[(Uuid, Uuid)],
    id: impl Fn(&T) -> Uuid,
) -> Vec<T> {
    let order = WorkflowRepository::order_by_step_follows(ids, follows);
    if order.as_slice() == ids {
        return rows;
    }
    // `order` is a permutation of distinct `ids` (duplicates return `ids`).
    let mut by_id: HashMap<Uuid, T> = rows.into_iter().map(|r| (id(&r), r)).collect();
    order.iter().filter_map(|i| by_id.remove(i)).collect()
}

impl WorkflowRepository {
    /// Reorder a plan's steps by their `step_follows` chain (operator ruling
    /// R-38, backlog ca30e645).
    ///
    /// `plan_order` is the steps in `plan_index` order (the order every reader
    /// used to return); `follows` is the `(source, target)` `step_follows`
    /// pairs read for them. `add_step` places a step by rewiring the chain and
    /// leaves a middle insert's `executes` edge without a `plan_index`, so the
    /// chain, not the ordinal, is the plan order.
    ///
    /// * Pairs with an end outside `plan_order`, self-pairs and duplicates are
    ///   ignored.
    /// * The chain decomposes into paths (the ingest executor chains steps
    ///   within each phase; a hidden step splits a path in two). Each path is
    ///   walked from its head, and the paths are concatenated in the plan
    ///   order of their EARLIEST member, so a phase's chain stays in its
    ///   phase's place even when `add_step` put an unindexed step at its head.
    /// * A pair IMPLIED by a longer path over the set is dropped before the
    ///   walk: with `a -> x -> b` present, `a -> b` says nothing more. That is
    ///   the shape `add_step` leaves when it inserts `x` between `a` and `b`
    ///   while another generation of the same `canonical_name` still executes
    ///   both: the shared `a -> b` edge stays, because that generation's own
    ///   chain is `a -> b` (backlog 14335111). The reduction is computed only
    ///   on an acyclic pair set, where it is unique; it can change no answer
    ///   that was already a chain, because in disjoint simple paths every
    ///   step has at most one successor and no pair is implied by another
    ///   path.
    /// * When the remaining pairs do not describe disjoint simple paths over
    ///   the set (a step with two successors or two predecessors, or a
    ///   cycle), there is no single chain to follow, and `plan_order` is
    ///   returned unchanged. That is the shape two generations of one
    ///   `canonical_name` produce when they keep the same step texts in a
    ///   different order: their step claims, and so their `step_follows`
    ///   edges, are shared.
    #[must_use]
    pub fn order_by_step_follows(plan_order: &[Uuid], follows: &[(Uuid, Uuid)]) -> Vec<Uuid> {
        let rank: HashMap<Uuid, usize> = plan_order
            .iter()
            .enumerate()
            .map(|(i, id)| (*id, i))
            .collect();
        if rank.len() != plan_order.len() {
            // One claim on two `executes` edges: no single position to give it.
            return plan_order.to_vec();
        }
        let Some(follows) = Self::reduce_implied_follows(&rank, follows) else {
            // A cycle: no order to walk.
            return plan_order.to_vec();
        };
        let mut next: HashMap<Uuid, Uuid> = HashMap::new();
        let mut prev: HashMap<Uuid, Uuid> = HashMap::new();
        for (a, b) in &follows {
            match next.get(a) {
                Some(existing) if existing != b => return plan_order.to_vec(),
                _ => {}
            }
            match prev.get(b) {
                Some(existing) if existing != a => return plan_order.to_vec(),
                _ => {}
            }
            next.insert(*a, *b);
            prev.insert(*b, *a);
        }
        if next.is_empty() {
            return plan_order.to_vec();
        }

        let mut seen: std::collections::HashSet<Uuid> = std::collections::HashSet::new();
        let mut paths: Vec<(usize, Vec<Uuid>)> = Vec::new();
        for head in plan_order.iter().filter(|id| !prev.contains_key(*id)) {
            seen.insert(*head);
            let mut path = vec![*head];
            let mut cur = *head;
            while let Some(n) = next.get(&cur) {
                if !seen.insert(*n) {
                    return plan_order.to_vec();
                }
                path.push(*n);
                cur = *n;
            }
            let earliest = path.iter().map(|id| rank[id]).min().unwrap_or(usize::MAX);
            paths.push((earliest, path));
        }
        if plan_order.iter().any(|id| !seen.contains(id)) {
            // Unreached from every head: a cycle.
            return plan_order.to_vec();
        }
        paths.sort_by_key(|(earliest, _)| *earliest);
        paths.into_iter().flat_map(|(_, path)| path).collect()
    }

    /// Why [`Self::order_by_step_follows`] has no chain to follow over `steps`
    /// and falls back to plan order: a step with two links after it, or two
    /// before it. `None` where it follows one, and for a circle of links.
    #[must_use]
    pub fn step_follows_fork(steps: &[Uuid], follows: &[(Uuid, Uuid)]) -> Option<StepFork> {
        let rank: HashMap<Uuid, usize> = steps.iter().enumerate().map(|(i, id)| (*id, i)).collect();
        let mut follows = Self::reduce_implied_follows(&rank, follows)?;
        follows.sort_by_key(|(a, b)| (rank[a], rank[b]));
        let ends = |of: &dyn Fn(&(Uuid, Uuid)) -> Option<Uuid>| {
            let mut ends = follows.iter().filter_map(of);
            Some([ends.next()?, ends.next()?])
        };
        steps.iter().find_map(|step| {
            let after = ends(&|(a, b)| (a == step).then_some(*b));
            let before = ends(&|(a, b)| (b == step).then_some(*a));
            let (after, links) = match (after, before) {
                (Some(links), _) => (true, links),
                (None, Some(links)) => (false, links),
                (None, None) => return None,
            };
            Some(StepFork {
                step: *step,
                after,
                links,
            })
        })
    }

    /// The distinct `follows` pairs over `rank`'s members (self-pairs and
    /// pairs with an end outside the set dropped), minus every pair `a -> b`
    /// for which `b` is also reachable from another successor of `a`: the
    /// transitive reduction of the pair graph. `None` when the pairs contain a
    /// cycle, where no reduction is unique and the caller falls back to plan
    /// order anyway.
    fn reduce_implied_follows(
        rank: &HashMap<Uuid, usize>,
        follows: &[(Uuid, Uuid)],
    ) -> Option<Vec<(Uuid, Uuid)>> {
        let mut pairs: Vec<(Uuid, Uuid)> = Vec::new();
        let mut distinct: std::collections::HashSet<(Uuid, Uuid)> =
            std::collections::HashSet::new();
        let mut succ: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
        for (a, b) in follows {
            if a == b
                || !rank.contains_key(a)
                || !rank.contains_key(b)
                || !distinct.insert((*a, *b))
            {
                continue;
            }
            pairs.push((*a, *b));
            succ.entry(*a).or_default().push(*b);
        }

        // Kahn's algorithm: every node is removed exactly when the pairs are
        // acyclic.
        let mut indegree: HashMap<Uuid, usize> = rank.keys().map(|id| (*id, 0)).collect();
        for (_, b) in &pairs {
            *indegree.entry(*b).or_default() += 1;
        }
        let mut ready: Vec<Uuid> = indegree
            .iter()
            .filter(|(_, d)| **d == 0)
            .map(|(id, _)| *id)
            .collect();
        let mut removed = 0usize;
        while let Some(id) = ready.pop() {
            removed += 1;
            for n in succ.get(&id).map(Vec::as_slice).unwrap_or_default() {
                let d = indegree.get_mut(n).expect("every successor is a member");
                *d -= 1;
                if *d == 0 {
                    ready.push(*n);
                }
            }
        }
        if removed != rank.len() {
            return None;
        }

        // `b` reachable from `from` without using the direct pair `a -> b`.
        let reaches = |from: Uuid, target: Uuid| -> bool {
            let mut stack = vec![from];
            let mut seen: std::collections::HashSet<Uuid> = std::collections::HashSet::new();
            while let Some(cur) = stack.pop() {
                if cur == target {
                    return true;
                }
                if seen.insert(cur) {
                    stack.extend(succ.get(&cur).into_iter().flatten().copied());
                }
            }
            false
        };
        Some(
            pairs
                .iter()
                .copied()
                .filter(|(a, b)| {
                    !succ[a]
                        .iter()
                        .any(|other| other != b && reaches(*other, *b))
                })
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The counter arithmetic both transports used to carry inline (backlog
    /// c34a0643): a missing counter starts at zero, success and failure are
    /// mutually exclusive increments, `avg_variance` is the running mean, and
    /// every other metadata key survives the write.
    #[test]
    fn hierarchical_outcome_counters_accumulate_and_keep_other_keys() {
        let mut meta = serde_json::json!({"prerequisites": ["x"]});
        let first = HierarchicalOutcomeCounters::after_report(&meta, true, 0.5);
        assert_eq!(
            first,
            HierarchicalOutcomeCounters {
                use_count: 1,
                success_count: 1,
                failure_count: 0,
                avg_variance: 0.5,
            }
        );
        first.write_into(&mut meta);
        let second = HierarchicalOutcomeCounters::after_report(&meta, false, 0.0);
        assert_eq!(second.use_count, 2);
        assert_eq!(second.success_count, 1);
        assert_eq!(second.failure_count, 1);
        assert!((second.avg_variance - 0.25).abs() < 1e-12);
        second.write_into(&mut meta);
        assert_eq!(meta["prerequisites"], serde_json::json!(["x"]));
        assert_eq!(meta["use_count"], serde_json::json!(2));

        // A NULL metadata column counts from zero and becomes an object.
        let mut null = serde_json::Value::Null;
        let c = HierarchicalOutcomeCounters::after_report(&null, false, 1.0);
        c.write_into(&mut null);
        assert_eq!(null["failure_count"], serde_json::json!(1));
    }

    #[test]
    fn hierarchical_outcome_variance_is_the_deviated_fraction() {
        assert!(hierarchical_outcome_variance(std::iter::empty()).abs() < f64::EPSILON);
        assert!((hierarchical_outcome_variance([true, false, false, true]) - 0.5).abs() < 1e-12);
        assert!((hierarchical_outcome_variance([true]) - 1.0).abs() < 1e-12);
    }

    fn row(level: &str, plan_index: Option<i32>) -> (Uuid, Option<String>, Option<i32>) {
        (Uuid::new_v4(), Some(level.to_string()), plan_index)
    }

    /// A fully visible current-format plan (phase 0, steps 1..=2, phase 3,
    /// step 4) plus an appended unordered step: every step is listed, in
    /// order, and the phases' ordinals do not count as steps.
    #[test]
    fn a_complete_plan_lists_every_step_in_plan_order() {
        let rows = vec![
            row("1", Some(0)),
            row("2", Some(1)),
            row("2", Some(2)),
            row("1", Some(3)),
            row("2", Some(4)),
            row("2", None),
        ];
        let want: Vec<Uuid> = [1, 2, 4, 5].iter().map(|i| rows[*i].0).collect();
        assert_eq!(provable_plan_steps(&rows), want);
    }

    /// A hidden ordinal edge (here plan_index 2) stops the list: the step at
    /// plan_index 3 would otherwise be reported as step 1, and the appended
    /// step after it as step 2.
    #[test]
    fn a_gap_in_the_ordinals_stops_the_list() {
        let rows = vec![
            row("1", Some(0)),
            row("2", Some(1)),
            row("2", Some(3)),
            row("2", None),
        ];
        assert_eq!(provable_plan_steps(&rows), vec![rows[1].0]);

        // A plan whose first ordinal is hidden yields nothing at all.
        let rows = vec![row("2", Some(1)), row("2", Some(2))];
        assert!(provable_plan_steps(&rows).is_empty());
    }

    /// Unordered steps alone, with no ordinal edge and no phase visible, are
    /// the appended tail of a plan the viewer cannot read: their position is
    /// unknown, so none is listed. With a phase visible (a plan written before
    /// the ordinal existed) they are listed positionally, as before.
    #[test]
    fn unordered_steps_need_a_visible_plan_to_follow() {
        let appended = vec![row("2", None)];
        assert!(provable_plan_steps(&appended).is_empty());

        let legacy = vec![row("1", None), row("2", None), row("2", None)];
        assert_eq!(provable_plan_steps(&legacy), vec![legacy[1].0, legacy[2].0]);
    }

    fn ids(n: usize) -> Vec<Uuid> {
        (0..n).map(|_| Uuid::new_v4()).collect()
    }

    /// A skeleton row: `(token, visible claim, level, plan_index, successors)`.
    fn sk(
        token: i32,
        claim_id: Option<Uuid>,
        level: i64,
        plan_index: Option<i32>,
        successors: &[i32],
    ) -> SkeletonRow {
        SkeletonRow {
            token,
            claim_id,
            level: Some(level.to_string()),
            plan_index,
            successors: successors.to_vec(),
        }
    }

    /// Backlog a1474e22: `[a, b, c]` indexed and visible, `x` unindexed and
    /// masked, chained `a -> x -> b -> c`. Plan order is `[a, x, b, c]`, so
    /// the caller's list is `[a]`: `b` is NOT its step 1.
    #[test]
    fn a_masked_unindexed_chain_member_cuts_the_list() {
        let v = ids(3);
        let (a, b, c) = (v[0], v[1], v[2]);
        let skeleton = [
            sk(1, Some(a), 2, Some(0), &[4]),
            sk(2, Some(b), 2, Some(1), &[3]),
            sk(3, Some(c), 2, Some(2), &[]),
            sk(4, None, 2, None, &[2]),
        ];
        assert_eq!(visible_plan_prefix(&skeleton, &v), vec![a]);
        // A caller that reads `x` too gets the whole chain in plan order.
        let x = Uuid::new_v4();
        let mut all = skeleton.clone();
        all[3].claim_id = Some(x);
        assert_eq!(visible_plan_prefix(&all, &[a, b, c, x]), vec![a, x, b, c]);
    }

    /// A masked PHASE moves no step: the steps after it keep their slots.
    #[test]
    fn a_masked_phase_does_not_cut_the_list() {
        let v = ids(2);
        let skeleton = [
            sk(1, None, 1, Some(0), &[]),
            sk(2, Some(v[0]), 2, Some(1), &[3]),
            sk(3, Some(v[1]), 2, Some(2), &[]),
        ];
        assert_eq!(visible_plan_prefix(&skeleton, &v), v);
    }

    /// An ordinal gap on the WHOLE plan (an edge deleted from it) still stops
    /// the list, as it did when only the caller's rows were read.
    #[test]
    fn a_gap_in_the_whole_plans_ordinals_still_cuts() {
        let v = ids(2);
        let skeleton = [
            sk(1, Some(v[0]), 2, Some(0), &[]),
            sk(2, Some(v[1]), 2, Some(2), &[]),
        ];
        assert_eq!(visible_plan_prefix(&skeleton, &v), vec![v[0]]);
    }

    /// A token is only an id inside one result: a claim id the skeleton
    /// returns but the caller did not pass as visible is not listed.
    #[test]
    fn only_a_claim_the_caller_reads_is_listed() {
        let v = ids(2);
        let skeleton = [
            sk(1, Some(v[0]), 2, Some(0), &[]),
            sk(2, Some(v[1]), 2, Some(1), &[]),
        ];
        assert_eq!(visible_plan_prefix(&skeleton, &v[..1]), vec![v[0]]);
    }

    /// `(id, level, plan_index)` rows for [`viewer_plan_order`].
    fn vrow(id: Uuid, level: i64, plan_index: Option<i32>) -> (Uuid, Option<String>, Option<i32>) {
        (id, Some(level.to_string()), plan_index)
    }

    /// A hidden `step_follows` edge `c -> a` between steps the caller reads
    /// closes the whole plan's chain `a -> y -> b -> c` into a cycle, so the
    /// whole order falls back to plan-index order `a, b, c, y`; the caller is
    /// shown `a, y, b, c`. Only slot 0 agrees.
    #[test]
    fn a_hidden_cycle_edge_between_visible_steps_keeps_only_agreeing_slots() {
        let v = ids(4);
        let (a, b, c, y) = (v[0], v[1], v[2], v[3]);
        let skeleton = [
            sk(1, Some(a), 2, Some(0), &[4]),
            sk(2, Some(b), 2, Some(1), &[3]),
            sk(3, Some(c), 2, Some(2), &[1]),
            sk(4, Some(y), 2, None, &[2]),
        ];
        let whole = visible_plan_prefix(&skeleton, &v);
        assert_eq!(whole, vec![a, b, c, y]);
        let rows = [
            vrow(a, 2, Some(0)),
            vrow(b, 2, Some(1)),
            vrow(c, 2, Some(2)),
            vrow(y, 2, None),
        ];
        let shown = viewer_plan_order(&rows, &[a, b, c, y], &[(a, y), (y, b), (b, c)]);
        assert_eq!(shown, vec![a, y, b, c]);
        assert_eq!(common_plan_prefix(&whole, &shown), vec![a]);
    }

    /// A hidden edge `a -> c` that the visible chain `a -> y -> b -> c`
    /// already implies is not a fork: `order_by_step_follows` reduces the
    /// pairs transitively first (`reduce_implied_follows`, the generation-
    /// sharing fix), so the whole plan's order is the caller's chain and every
    /// slot agrees. (Written before that reduction, this test expected the
    /// edge to fork the whole order back to plan-index order.)
    #[test]
    fn a_hidden_edge_the_visible_chain_implies_changes_no_slot() {
        let v = ids(4);
        let (a, b, c, y) = (v[0], v[1], v[2], v[3]);
        let skeleton = [
            sk(1, Some(a), 2, Some(0), &[3, 4]),
            sk(2, Some(b), 2, Some(1), &[3]),
            sk(3, Some(c), 2, Some(2), &[]),
            sk(4, Some(y), 2, None, &[2]),
        ];
        let whole = visible_plan_prefix(&skeleton, &v);
        let rows = [
            vrow(a, 2, Some(0)),
            vrow(b, 2, Some(1)),
            vrow(c, 2, Some(2)),
            vrow(y, 2, None),
        ];
        let shown = viewer_plan_order(&rows, &[a, b, c, y], &[(a, y), (y, b), (b, c)]);
        assert_eq!(shown, vec![a, y, b, c]);
        assert_eq!(whole, vec![a, y, b, c], "the implied edge is reduced away");
        assert_eq!(common_plan_prefix(&whole, &shown), vec![a, y, b, c]);
    }

    /// A hidden second `executes` edge onto `b` (ordinal 3) makes the whole
    /// plan number `a, b, c, b`; the caller reads `a, b, c`. Its index 3 must
    /// not resolve.
    #[test]
    fn a_hidden_duplicate_executes_edge_adds_no_slot() {
        let v = ids(3);
        let (a, b, c) = (v[0], v[1], v[2]);
        let skeleton = [
            sk(1, Some(a), 2, Some(0), &[]),
            sk(2, Some(b), 2, Some(1), &[]),
            sk(3, Some(c), 2, Some(2), &[]),
            sk(2, Some(b), 2, Some(3), &[]),
        ];
        let whole = visible_plan_prefix(&skeleton, &v);
        assert_eq!(whole, vec![a, b, c, b]);
        let rows = [
            vrow(a, 2, Some(0)),
            vrow(b, 2, Some(1)),
            vrow(c, 2, Some(2)),
        ];
        let shown = viewer_plan_order(&rows, &v, &[]);
        assert_eq!(common_plan_prefix(&whole, &shown), vec![a, b, c]);
    }

    /// The caller's own order still stops at the first step its own rows do
    /// not prove (an ordinal gap), so the common prefix does too.
    #[test]
    fn the_callers_own_gap_still_cuts_the_common_prefix() {
        let v = ids(2);
        let rows = [vrow(v[0], 2, Some(0)), vrow(v[1], 2, Some(2))];
        assert_eq!(viewer_plan_order(&rows, &v, &[]), vec![v[0]]);
        assert_eq!(common_plan_prefix(&v, &[v[0]]), vec![v[0]]);
    }

    /// `add_step(position = 1)` into `[a, b, c]`: the insert `x` is unindexed,
    /// so plan_index order lists it last, and the chain puts it second.
    #[test]
    fn a_middle_insert_takes_its_chain_position() {
        let v = ids(4);
        let (a, b, c, x) = (v[0], v[1], v[2], v[3]);
        let got =
            WorkflowRepository::order_by_step_follows(&[a, b, c, x], &[(a, x), (x, b), (b, c)]);
        assert_eq!(got, vec![a, x, b, c]);
    }

    /// Two phases chain separately; an unindexed step inserted at the HEAD of
    /// the first phase's chain keeps that chain ahead of the second phase's.
    #[test]
    fn paths_are_ordered_by_their_earliest_member() {
        let v = ids(5);
        let (a, b, c, d, x) = (v[0], v[1], v[2], v[3], v[4]);
        let got =
            WorkflowRepository::order_by_step_follows(&[a, b, c, d, x], &[(x, a), (a, b), (c, d)]);
        assert_eq!(got, vec![x, a, b, c, d]);
    }

    /// No pairs at all (a plan written before `step_follows`): plan order.
    /// A step with no chain edge keeps its own plan position among the paths.
    #[test]
    fn steps_without_a_chain_keep_plan_order() {
        let v = ids(3);
        assert_eq!(WorkflowRepository::order_by_step_follows(&v, &[]), v);
        let got = WorkflowRepository::order_by_step_follows(&v, &[(v[1], v[2])]);
        assert_eq!(got, v);
    }

    /// A fork (two successors, or two predecessors) or a cycle is not a chain:
    /// plan order, unchanged. Two generations sharing reordered steps produce
    /// exactly such a cycle.
    #[test]
    fn a_fork_or_a_cycle_falls_back_to_plan_order() {
        let v = ids(3);
        let (a, b, c) = (v[0], v[1], v[2]);
        let plan = vec![a, b, c];
        for follows in [
            vec![(a, b), (a, c)],
            vec![(a, c), (b, c)],
            vec![(a, b), (b, c), (c, a)],
        ] {
            assert_eq!(
                WorkflowRepository::order_by_step_follows(&plan, &follows),
                plan,
                "{follows:?}"
            );
        }
    }

    /// `add_step` inserted `x` between `a` and `b` in one generation and kept
    /// `a -> b` because another generation still executes both: the pair is
    /// implied by `a -> x -> b` and the chain is `a, x, b, c`. A pair implied
    /// through a longer detour is dropped the same way. The other generation,
    /// which does not execute `x`, still reads `a -> b`.
    #[test]
    fn a_pair_implied_by_a_longer_path_does_not_fork_the_chain() {
        let v = ids(5);
        let (a, b, c, x, y) = (v[0], v[1], v[2], v[3], v[4]);
        let got = WorkflowRepository::order_by_step_follows(
            &[a, b, c, x],
            &[(a, b), (a, x), (x, b), (b, c)],
        );
        assert_eq!(got, vec![a, x, b, c]);
        let got = WorkflowRepository::order_by_step_follows(
            &[a, b, c, x, y],
            &[(a, b), (a, x), (x, y), (y, b), (b, c)],
        );
        assert_eq!(got, vec![a, x, y, b, c]);
        let got = WorkflowRepository::order_by_step_follows(
            &[c, b, a],
            &[(a, b), (a, x), (x, b), (b, c)],
        );
        assert_eq!(got, vec![a, b, c], "the generation without x");
    }

    /// The reduction drops only IMPLIED pairs: a fork whose branches never
    /// meet, or a cycle with an implied-looking chord, still falls back.
    #[test]
    fn the_reduction_does_not_resolve_a_real_fork_or_a_cycle() {
        let v = ids(4);
        let (a, b, c, d) = (v[0], v[1], v[2], v[3]);
        let plan = vec![a, b, c, d];
        for follows in [
            vec![(a, b), (a, c), (c, d)],
            vec![(a, b), (b, c), (a, c), (c, a)],
            vec![(a, b), (b, c), (c, d), (a, d), (d, b)],
        ] {
            assert_eq!(
                WorkflowRepository::order_by_step_follows(&plan, &follows),
                plan,
                "{follows:?}"
            );
        }
    }

    /// Pairs naming a step outside the set (a hidden step, another
    /// generation's) are ignored: the visible steps either side of a hidden
    /// one form two paths, still in plan order.
    #[test]
    fn pairs_outside_the_set_are_ignored() {
        let v = ids(4);
        let (a, b, hidden, d) = (v[0], v[1], v[2], v[3]);
        let got = WorkflowRepository::order_by_step_follows(
            &[a, b, d],
            &[(a, b), (b, hidden), (hidden, d)],
        );
        assert_eq!(got, vec![a, b, d]);
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn insert_root_creates_workflows_row(pool: sqlx::PgPool) {
        let id = uuid::Uuid::new_v4();
        let created = WorkflowRepository::insert_root(
            &pool,
            id,
            "deploy-canary",
            0,
            "Deploy a canary release safely.",
            None,
            serde_json::json!({"tags": ["deploy"]}),
            epigraph_core::TenancyDecl::inherited(),
        )
        .await
        .unwrap();
        assert!(created, "the first insert creates the row");
        // The same (canonical_name, generation) again, under another id: the
        // insert does nothing and SAYS so, which is how a caller knows it
        // did not create the row.
        let again = WorkflowRepository::insert_root(
            &pool,
            uuid::Uuid::new_v4(),
            "deploy-canary",
            0,
            "Another goal.",
            None,
            serde_json::json!({}),
            epigraph_core::TenancyDecl::inherited(),
        )
        .await
        .unwrap();
        assert!(
            !again,
            "a conflicting insert reports that it created nothing"
        );

        let row: (String, i32, String, serde_json::Value) = sqlx::query_as(
            "SELECT canonical_name, generation, goal, metadata FROM workflows WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(row.0, "deploy-canary");
        assert_eq!(row.1, 0);
        assert_eq!(row.2, "Deploy a canary release safely.");
        assert_eq!(row.3["tags"][0], "deploy");
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn immediate_variant_parent_returns_one_hop(pool: sqlx::PgPool) {
        let agent: uuid::Uuid = sqlx::query_scalar(
            "INSERT INTO agents (public_key, display_name) VALUES ($1, 'ivp') RETURNING id",
        )
        .bind(blake3::hash(b"ivp-agent").as_bytes().as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
        let mk_claim = |content: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, uuid::Uuid>(
                    "INSERT INTO claims (content, content_hash, agent_id, truth_value) \
                     VALUES ($1, sha256($1::bytea), $2, 0.5) RETURNING id",
                )
                .bind(content)
                .bind(agent)
                .fetch_one(&pool)
                .await
                .unwrap()
            }
        };
        let parent = mk_claim("ivp-parent").await;
        let variant = mk_claim("ivp-variant").await;
        sqlx::query(
            "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
             VALUES (gen_random_uuid(), $1, 'claim', $2, 'claim', 'variant_of')",
        )
        .bind(variant)
        .bind(parent)
        .execute(&pool)
        .await
        .unwrap();

        // The variant's one-hop parent is the variant_of target.
        assert_eq!(
            WorkflowRepository::immediate_variant_parent(
                &pool,
                &crate::visibility::Viewer::test_scoped(uuid::Uuid::nil(), vec![]),
                variant
            )
            .await
            .unwrap(),
            Some(parent)
        );
        // A lineage root has no outgoing variant_of/supersedes edge → None.
        assert_eq!(
            WorkflowRepository::immediate_variant_parent(
                &pool,
                &crate::visibility::Viewer::test_scoped(uuid::Uuid::nil(), vec![]),
                parent
            )
            .await
            .unwrap(),
            None
        );
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn insert_root_is_idempotent_on_canonical_generation(pool: sqlx::PgPool) {
        let id1 = uuid::Uuid::new_v4();
        WorkflowRepository::insert_root(
            &pool,
            id1,
            "idempo-test",
            0,
            "first goal",
            None,
            serde_json::json!({}),
            epigraph_core::TenancyDecl::inherited(),
        )
        .await
        .unwrap();

        // Second insert with a different id but same (canonical_name, generation) is a no-op.
        let id2 = uuid::Uuid::new_v4();
        WorkflowRepository::insert_root(
            &pool,
            id2,
            "idempo-test",
            0,
            "different goal text",
            None,
            serde_json::json!({"foo": "bar"}),
            epigraph_core::TenancyDecl::inherited(),
        )
        .await
        .unwrap();

        // Original row preserved; the second insert was silently dropped.
        let found = WorkflowRepository::find_root_by_canonical(&pool, "idempo-test", 0)
            .await
            .unwrap();
        assert_eq!(found, Some(id1));

        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM workflows WHERE canonical_name = 'idempo-test'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(count, 1);
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn max_generation_by_canonical_returns_highest(pool: sqlx::PgPool) {
        // Insert two generations of the same canonical_name.
        WorkflowRepository::insert_root(
            &pool,
            uuid::Uuid::new_v4(),
            "max-gen-test",
            1,
            "first",
            None,
            serde_json::json!({}),
            epigraph_core::TenancyDecl::inherited(),
        )
        .await
        .unwrap();
        WorkflowRepository::insert_root(
            &pool,
            uuid::Uuid::new_v4(),
            "max-gen-test",
            3,
            "third",
            None,
            serde_json::json!({}),
            epigraph_core::TenancyDecl::inherited(),
        )
        .await
        .unwrap();

        let max = WorkflowRepository::max_generation_by_canonical(&pool, "max-gen-test")
            .await
            .unwrap();
        assert_eq!(max, Some(3));

        // Missing canonical_name returns None.
        let missing =
            WorkflowRepository::max_generation_by_canonical(&pool, "does-not-exist-at-all")
                .await
                .unwrap();
        assert_eq!(missing, None);
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn search_hierarchical_by_text_returns_matches(pool: sqlx::PgPool) {
        WorkflowRepository::insert_root(
            &pool,
            uuid::Uuid::new_v4(),
            "data-pipeline-v1",
            0,
            "Process incoming sensor data and write to warehouse.",
            None,
            serde_json::json!({}),
            epigraph_core::TenancyDecl::inherited(),
        )
        .await
        .unwrap();
        WorkflowRepository::insert_root(
            &pool,
            uuid::Uuid::new_v4(),
            "deploy-canary",
            0,
            "Deploy a canary release safely.",
            None,
            serde_json::json!({}),
            epigraph_core::TenancyDecl::inherited(),
        )
        .await
        .unwrap();

        let hits =
            WorkflowRepository::search_hierarchical_by_text(&pool, "sensor", 10, 0.0, false, None)
                .await
                .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].canonical_name, "data-pipeline-v1");

        // canonical_name match also works
        let hits = WorkflowRepository::search_hierarchical_by_text(
            &pool,
            "deploy-canary",
            10,
            0.0,
            false,
            None,
        )
        .await
        .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].canonical_name, "deploy-canary");

        // limit respected
        let hits = WorkflowRepository::search_hierarchical_by_text(&pool, "%", 1, 0.0, false, None)
            .await
            .unwrap();
        assert_eq!(hits.len(), 1);
    }

    /// Regression test for the improve_workflow_hierarchy embedding gap:
    ///
    /// When a new generation is inserted but `set_goal_embedding` is not called,
    /// the row has NULL goal_embedding and is invisible to
    /// `find_hierarchical_by_embedding` (filtered by WHERE goal_embedding IS NOT
    /// NULL). Only after `set_goal_embedding` is called does the row become
    /// searchable via the embedding path.
    ///
    /// This test exercises the DB-level invariant; the code fix lives in
    /// `improve_workflow_hierarchy` (workflow_ingest.rs) which now calls
    /// `set_goal_embedding` for every new generation it creates.
    #[sqlx::test(migrations = "../../migrations")]
    async fn find_hierarchical_by_embedding_skips_null_goal_embedding(pool: sqlx::PgPool) {
        let gen0_id = uuid::Uuid::new_v4();
        let gen1_id = uuid::Uuid::new_v4();

        WorkflowRepository::insert_root(
            &pool,
            gen0_id,
            "embed-gap-test",
            0,
            "Send daily digest email",
            None,
            serde_json::json!({}),
            epigraph_core::TenancyDecl::inherited(),
        )
        .await
        .unwrap();
        WorkflowRepository::insert_root(
            &pool,
            gen1_id,
            "embed-gap-test",
            1,
            "Send daily digest email with retry",
            Some(gen0_id),
            serde_json::json!({}),
            epigraph_core::TenancyDecl::inherited(),
        )
        .await
        .unwrap();

        // Unit vector in 1536-d (matches workflows.goal_embedding vector(1536)).
        let mut qvec = vec![0.0f32; 1536];
        qvec[0] = 1.0;

        // Set embedding only on gen 0 — simulates the pre-fix state where
        // improve_workflow_hierarchy did not call set_goal_embedding.
        WorkflowRepository::set_goal_embedding(&pool, gen0_id, &qvec)
            .await
            .unwrap();

        // With only gen 0 embedded, the embedding search must return exactly one
        // row (gen 0). Gen 1 is invisible because its goal_embedding IS NULL.
        // Default mode: with `resolve_to_latest` the unembedded head is ADDED
        // as its lineage's head (see
        // `find_hierarchical_by_embedding_resolve_to_latest_includes_unembedded_head`),
        // so the ANN predicate itself is observed with it off.
        let hits = WorkflowRepository::find_hierarchical_by_embedding(
            &pool, &qvec, 0.0, 0.0, 10, false, None,
        )
        .await
        .unwrap();
        assert_eq!(
            hits.len(),
            1,
            "gen 1 must be invisible without goal_embedding"
        );
        assert_eq!(hits[0].generation, 0);

        // Now set embedding on gen 1 — what the fixed improve_workflow_hierarchy does.
        WorkflowRepository::set_goal_embedding(&pool, gen1_id, &qvec)
            .await
            .unwrap();

        // Both generations must now be visible, and with resolve_to_latest=true
        // (distance ASC then generation DESC) gen 1 surfaces first.
        let hits = WorkflowRepository::find_hierarchical_by_embedding(
            &pool, &qvec, 0.0, 0.0, 10, true, None,
        )
        .await
        .unwrap();
        assert_eq!(hits.len(), 2, "both gens visible after set_goal_embedding");
        assert_eq!(
            hits[0].generation, 1,
            "higher generation surfaces first with resolve_to_latest ordering"
        );
    }

    /// Bridge 37d65fe0 / backlog ed6a953e, embedding path: the ANN predicate
    /// (`goal_embedding IS NOT NULL`, similarity floor) runs BEFORE ordering,
    /// so a lineage head with no embedding, or one whose goal moved away from
    /// the query, never reached `generation DESC`. With `resolve_to_latest`
    /// the head of every matched `canonical_name` must be present and lead its
    /// group. Here the head (gen 2) has no embedding at all, and an unrelated
    /// lineage with a CLOSER match keeps its rank ahead of it.
    #[sqlx::test(migrations = "../../migrations")]
    async fn find_hierarchical_by_embedding_resolve_to_latest_includes_unembedded_head(
        pool: sqlx::PgPool,
    ) {
        let canonical = "embed-head-test";
        let mut ids = Vec::new();
        for g in 0..3 {
            let id = uuid::Uuid::new_v4();
            WorkflowRepository::insert_root(
                &pool,
                id,
                canonical,
                g,
                "Send daily digest email",
                None,
                serde_json::json!({}),
                epigraph_core::TenancyDecl::inherited(),
            )
            .await
            .unwrap();
            ids.push(id);
        }
        let other = uuid::Uuid::new_v4();
        WorkflowRepository::insert_root(
            &pool,
            other,
            "other-lineage",
            0,
            "Unrelated but closer",
            None,
            serde_json::json!({}),
            epigraph_core::TenancyDecl::inherited(),
        )
        .await
        .unwrap();

        let mut qvec = vec![0.0f32; 1536];
        qvec[0] = 1.0;
        let mut near = vec![0.0f32; 1536];
        near[0] = 0.8;
        near[1] = 0.6;
        // gens 0 and 1 embedded (similarity 0.8); gen 2 (the head) has none.
        for id in &ids[..2] {
            WorkflowRepository::set_goal_embedding(&pool, *id, &near)
                .await
                .unwrap();
        }
        WorkflowRepository::set_goal_embedding(&pool, other, &qvec)
            .await
            .unwrap();

        let hits = WorkflowRepository::find_hierarchical_by_embedding(
            &pool, &qvec, 0.5, 0.0, 10, true, None,
        )
        .await
        .unwrap();
        let order: Vec<(String, i32)> = hits
            .iter()
            .map(|h| (h.canonical_name.clone(), h.generation))
            .collect();
        assert_eq!(
            order,
            vec![
                ("other-lineage".to_string(), 0),
                (canonical.to_string(), 2),
                (canonical.to_string(), 1),
                (canonical.to_string(), 0),
            ],
            "the unembedded head must be injected ahead of its matched siblings, \
             and the closer lineage keeps its rank"
        );

        // Default mode is unchanged: the unembedded head stays invisible.
        let hits = WorkflowRepository::find_hierarchical_by_embedding(
            &pool, &qvec, 0.5, 0.0, 10, false, None,
        )
        .await
        .unwrap();
        assert!(hits.iter().all(|h| h.id != ids[2]));
    }

    /// Embedding path, the LIMIT drop: the head is embedded and above the
    /// similarity floor but farther than a sibling, so with `limit = 1` only
    /// the sibling survives the matched LIMIT. `resolve_to_latest` must still
    /// return the head, ahead of that sibling; default mode returns the
    /// sibling alone.
    #[sqlx::test(migrations = "../../migrations")]
    async fn find_hierarchical_by_embedding_resolve_to_latest_includes_head_past_the_limit(
        pool: sqlx::PgPool,
    ) {
        let canonical = "limit-head-test";
        let mut ids = Vec::new();
        for g in 0..2 {
            let id = uuid::Uuid::new_v4();
            WorkflowRepository::insert_root(
                &pool,
                id,
                canonical,
                g,
                "Rotate the signing keys",
                None,
                serde_json::json!({}),
                epigraph_core::TenancyDecl::inherited(),
            )
            .await
            .unwrap();
            ids.push(id);
        }
        let mut qvec = vec![0.0f32; 1536];
        qvec[0] = 1.0;
        let mut near = vec![0.0f32; 1536];
        near[0] = 0.8;
        near[1] = 0.6;
        // gen 0 is the exact match; the head (gen 1) is above the 0.5 floor
        // (similarity 0.8) but farther.
        WorkflowRepository::set_goal_embedding(&pool, ids[0], &qvec)
            .await
            .unwrap();
        WorkflowRepository::set_goal_embedding(&pool, ids[1], &near)
            .await
            .unwrap();

        let hits = WorkflowRepository::find_hierarchical_by_embedding(
            &pool, &qvec, 0.5, 0.0, 1, true, None,
        )
        .await
        .unwrap();
        let order: Vec<uuid::Uuid> = hits.iter().map(|h| h.id).collect();
        assert_eq!(
            order,
            vec![ids[1], ids[0]],
            "the head cut by the LIMIT must be added, leading its group"
        );

        let hits = WorkflowRepository::find_hierarchical_by_embedding(
            &pool, &qvec, 0.5, 0.0, 1, false, None,
        )
        .await
        .unwrap();
        let order: Vec<uuid::Uuid> = hits.iter().map(|h| h.id).collect();
        assert_eq!(order, vec![ids[0]], "default mode keeps the plain LIMIT");
    }

    /// Text path: the head of a matched `canonical_name` is returned even when
    /// its goal does not match and its truth is below `min_truth`.
    #[sqlx::test(migrations = "../../migrations")]
    async fn search_hierarchical_by_text_resolve_to_latest_includes_head(pool: sqlx::PgPool) {
        let canonical = "text-head-test";
        for g in 0..2 {
            WorkflowRepository::insert_root(
                &pool,
                uuid::Uuid::new_v4(),
                canonical,
                g,
                "consider all available tools",
                None,
                serde_json::json!({}),
                epigraph_core::TenancyDecl::inherited(),
            )
            .await
            .unwrap();
        }
        let head = uuid::Uuid::new_v4();
        WorkflowRepository::insert_root(
            &pool,
            head,
            canonical,
            2,
            "rewrite the plan",
            None,
            serde_json::json!({}),
            epigraph_core::TenancyDecl::inherited(),
        )
        .await
        .unwrap();
        WorkflowRepository::retire_if_live(&pool, head)
            .await
            .unwrap();

        let hits = WorkflowRepository::search_hierarchical_by_text(
            &pool,
            "available tools",
            10,
            0.3,
            true,
            None,
        )
        .await
        .unwrap();
        let gens: Vec<i32> = hits.iter().map(|h| h.generation).collect();
        assert_eq!(
            gens,
            vec![1, 0, 2],
            "the head (retired, so filtered at min_truth 0.3) is injected but, \
             being retired, trails the live rows of its group"
        );
        assert_eq!(hits[2].id, head);

        let hits = WorkflowRepository::search_hierarchical_by_text(
            &pool,
            "available tools",
            10,
            0.3,
            false,
            None,
        )
        .await
        .unwrap();
        assert_eq!(hits.len(), 2, "default mode unchanged");
    }

    /// A row's belief, written directly: no server path writes a
    /// `workflows.truth_value` other than the 1.0 default any more, and a
    /// test of the lifecycle/belief split needs one.
    async fn set_belief(pool: &sqlx::PgPool, id: uuid::Uuid, truth: f64) {
        sqlx::query("UPDATE workflows SET truth_value = $1 WHERE id = $2")
            .bind(truth)
            .bind(id)
            .execute(pool)
            .await
            .unwrap();
    }

    /// Bring a retired row back to live, which no server path does.
    async fn unretire(pool: &sqlx::PgPool, id: uuid::Uuid) {
        sqlx::query("UPDATE workflows SET retired_at = NULL WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await
            .unwrap();
    }

    /// Seeds `canonical` gens 0..=1 (live, truth 1.0 and 0.6, goal
    /// "consider all available tools") and a head at gen 2 with
    /// `head_truth` and a goal the text query misses. Gen 0 sits at cosine
    /// similarity 0.8 to the axis-0 query vector, gen 1 at 1.0, and the head
    /// has no embedding, so on both search paths the head is ADDED. Returns
    /// `(ids by generation, query vector)`.
    async fn seed_threshold_lineage(
        pool: &sqlx::PgPool,
        canonical: &str,
        head_truth: f64,
    ) -> (Vec<uuid::Uuid>, Vec<f32>) {
        let mut qvec = vec![0.0f32; 1536];
        qvec[0] = 1.0;
        let mut near = vec![0.0f32; 1536];
        near[0] = 0.8;
        near[1] = 0.6;
        let mut ids = Vec::new();
        for (g, goal, truth, emb) in [
            (0, "consider all available tools", 1.0, Some(&near)),
            (1, "consider all available tools", 0.6, Some(&qvec)),
            (2, "rewrite the plan", head_truth, None),
        ] {
            let id = uuid::Uuid::new_v4();
            WorkflowRepository::insert_root(
                pool,
                id,
                canonical,
                g,
                goal,
                None,
                serde_json::json!({}),
                epigraph_core::TenancyDecl::inherited(),
            )
            .await
            .unwrap();
            set_belief(pool, id, truth).await;
            if let Some(v) = emb {
                WorkflowRepository::set_goal_embedding(pool, id, v)
                    .await
                    .unwrap();
            }
            ids.push(id);
        }
        (ids, qvec)
    }

    /// `min_truth` opts in to retired rows at or below 0.05, as it did when a
    /// deprecated row carried 0.05 (backlog 99f6dd92); above that it does not.
    /// A test of the PARAMETER, never of a row's truth.
    #[test]
    fn min_truth_opts_in_to_retired_rows_at_or_below_0_05() {
        let opts_in = WorkflowRepository::min_truth_includes_retired;
        assert!(opts_in(0.0));
        assert!(opts_in(0.05));
        assert!(opts_in(0.05_f32 as f64), "0.05 through an f32 round trip");
        assert!(!opts_in(0.051));
        assert!(!opts_in(0.3));
        assert!(!opts_in(1.0));
    }

    /// Text path: "deprecated" is `retired_at`, whatever `min_truth` the
    /// caller passes and whatever the row's belief (backlogs e3a003db,
    /// 99f6dd92). A live 0.2 head LEADS at min_truth 0.3 and at 0.0; a retired
    /// head TRAILS at both; a LIVE head whose belief is 0.05 (the old
    /// sentinel) still LEADS, at both; a retired MATCHED generation (visible
    /// at min_truth 0.0) trails the live rows too.
    #[sqlx::test(migrations = "../../migrations")]
    async fn search_hierarchical_by_text_deprecation_is_retired_at(pool: sqlx::PgPool) {
        let (ids, _) = seed_threshold_lineage(&pool, "text-threshold-test", 0.2).await;
        let order = |hits: Vec<HierarchicalWorkflowRow>| -> Vec<uuid::Uuid> {
            hits.iter().map(|h| h.id).collect()
        };
        let leads = vec![ids[2], ids[1], ids[0]];
        let trails = vec![ids[1], ids[0], ids[2]];

        let p = &pool;
        let at = move |min_truth: f64| {
            WorkflowRepository::search_hierarchical_by_text(
                p,
                "available tools",
                10,
                min_truth,
                true,
                None,
            )
        };
        assert_eq!(
            order(at(0.3).await.unwrap()),
            leads,
            "0.2 head at min_truth 0.3 is live"
        );
        assert_eq!(
            order(at(0.0).await.unwrap()),
            leads,
            "0.2 head at min_truth 0.0 is live"
        );

        WorkflowRepository::retire_if_live(&pool, ids[2])
            .await
            .unwrap();
        assert_eq!(
            order(at(0.0).await.unwrap()),
            trails,
            "a retired head at min_truth 0.0 is deprecated"
        );
        assert_eq!(
            order(at(0.3).await.unwrap()),
            trails,
            "a retired head at min_truth 0.3 is deprecated"
        );

        // Belief is not lifecycle: a live head at the old sentinel value.
        unretire(&pool, ids[2]).await;
        set_belief(&pool, ids[2], 0.05).await;
        assert_eq!(
            order(at(0.0).await.unwrap()),
            leads,
            "a live head with truth 0.05 at min_truth 0.0 is not deprecated"
        );
        assert_eq!(
            order(at(0.3).await.unwrap()),
            leads,
            "a live head with truth 0.05 at min_truth 0.3 is not deprecated"
        );

        // A live head over a retired, matched gen 1.
        set_belief(&pool, ids[2], 1.0).await;
        WorkflowRepository::retire_if_live(&pool, ids[1])
            .await
            .unwrap();
        assert_eq!(
            order(at(0.0).await.unwrap()),
            vec![ids[2], ids[0], ids[1]],
            "a retired matched gen 1 trails live gen 0"
        );
        assert_eq!(
            order(at(0.3).await.unwrap()),
            vec![ids[2], ids[0]],
            "a retired non-head generation is filtered at min_truth 0.3"
        );
    }

    /// Embedding path, the same cases. A retired row takes its group's WORST
    /// distance, which here is gen 0's: the tie is decided by the `deprecated`
    /// tiebreak alone (`injected DESC` would put the head first). A live head
    /// takes the BEST distance, gen 1's. The statement spells the predicate
    /// twice (tiebreak column, distance CASE); each copy must read
    /// `retired_at`, not the row's truth, for every case to come out.
    #[sqlx::test(migrations = "../../migrations")]
    async fn find_hierarchical_by_embedding_deprecation_is_retired_at(pool: sqlx::PgPool) {
        let (ids, qvec) = seed_threshold_lineage(&pool, "embed-threshold-test", 0.2).await;
        let order = |hits: Vec<HierarchicalWorkflowRow>| -> Vec<uuid::Uuid> {
            hits.iter().map(|h| h.id).collect()
        };
        let leads = vec![ids[2], ids[1], ids[0]];
        let trails = vec![ids[1], ids[0], ids[2]];

        let (p, q) = (&pool, &qvec[..]);
        let at = move |min_truth: f64| {
            WorkflowRepository::find_hierarchical_by_embedding(p, q, 0.5, min_truth, 10, true, None)
        };
        assert_eq!(
            order(at(0.3).await.unwrap()),
            leads,
            "0.2 head at min_truth 0.3 is live"
        );
        assert_eq!(
            order(at(0.0).await.unwrap()),
            leads,
            "0.2 head at min_truth 0.0 is live"
        );

        WorkflowRepository::retire_if_live(&pool, ids[2])
            .await
            .unwrap();
        assert_eq!(
            order(at(0.0).await.unwrap()),
            trails,
            "a retired head at min_truth 0.0 is deprecated"
        );
        assert_eq!(
            order(at(0.3).await.unwrap()),
            trails,
            "a retired head at min_truth 0.3 is deprecated"
        );

        // Belief is not lifecycle: a live head at the old sentinel value.
        unretire(&pool, ids[2]).await;
        set_belief(&pool, ids[2], 0.05).await;
        assert_eq!(
            order(at(0.0).await.unwrap()),
            leads,
            "a live head with truth 0.05 at min_truth 0.0 is not deprecated"
        );
        assert_eq!(
            order(at(0.3).await.unwrap()),
            leads,
            "a live head with truth 0.05 at min_truth 0.3 is not deprecated"
        );

        // A live head over a retired, matched gen 1 (the best match): gen 1
        // takes gen 0's distance and trails it; the head keeps the best.
        set_belief(&pool, ids[2], 1.0).await;
        WorkflowRepository::retire_if_live(&pool, ids[1])
            .await
            .unwrap();
        assert_eq!(
            order(at(0.0).await.unwrap()),
            vec![ids[2], ids[0], ids[1]],
            "a retired matched gen 1 trails live gen 0"
        );
    }
}
