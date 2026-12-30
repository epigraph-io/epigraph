//! Repository for behavioral execution persistence.
//!
//! A behavioral execution records a single run of a workflow against a specific
//! goal, capturing success/failure, step beliefs, tool pattern, and optionally
//! a goal embedding. This data supports task-conditional scoring: the agent can
//! find which workflow works best for goals semantically similar to a new one.
//!
//! Distinct from `workflow_executions` (migration 080) which tracks orchestrator
//! state (task counts, lifecycle). This table focuses on behavioral signal.
//!
//! Uses runtime sqlx queries (not compile-time macros) for SQLX_OFFLINE compatibility.

use crate::errors::DbError;
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use tracing::instrument;
use uuid::Uuid;

/// A database row from the `behavioral_executions` table.
///
/// `goal_embedding` is stored as a `vector(1536)` column in PostgreSQL but is
/// not directly queryable through `sqlx::FromRow` without the pgvector crate.
/// Callers that need the raw embedding should use a custom projection query.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct BehavioralExecutionRow {
    pub id: Uuid,
    pub workflow_id: Uuid,
    pub goal_text: String,
    // goal_embedding is omitted: vector(1536) has no sqlx::Decode impl in this crate
    pub success: bool,
    pub step_beliefs: serde_json::Value,
    pub tool_pattern: Vec<String>,
    pub quality: Option<f64>,
    pub deviation_count: i32,
    pub total_steps: i32,
    pub created_at: DateTime<Utc>,
    pub step_claim_id: Option<uuid::Uuid>,
    /// Optional run/variant label distinguishing rows of a parameter sweep.
    pub run_label: Option<String>,
}

/// One row of [`BehavioralExecutionRepository::recent_executions`]: the
/// stored row plus the run it was reported under (migration 425).
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct RecentExecutionRow {
    #[sqlx(flatten)]
    pub row: BehavioralExecutionRow,
    /// The `workflow_runs` row the report was made under, or `None` for a
    /// report that named no run.
    pub run_id: Option<Uuid>,
    /// The generation the run locked, set only with `run_id`: the report path
    /// refuses a run whose locked generation is not this row's workflow, so it
    /// is the generation of the row's `workflows` row.
    pub run_generation: Option<i32>,
}

/// One recurring `deviation_reason` of one step lineage, as
/// [`BehavioralExecutionRepository::deviation_summary`] rolls it up.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow, serde::Serialize)]
pub struct DeviationReasonSummary {
    /// The step's `claims.step_lineage_id`, or the step claim's own id for a
    /// legacy step with no lineage (it is then its own lineage).
    pub step_lineage_id: Uuid,
    /// The step claim of the NEWEST run that gave this reason: the claim an
    /// `evolve_step` on this lineage would start from (or its head's
    /// predecessor, if the lineage moved on since).
    pub latest_step_claim_id: Uuid,
    /// The reason, trimmed. Reasons are grouped by exact trimmed text.
    pub deviation_reason: String,
    pub occurrences: i64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

/// Repository for `behavioral_executions` table operations.
///
/// All methods are static async and take a `&PgPool`. The goal embedding is
/// passed as a pgvector-formatted string (`"[0.1,0.2,...]"`) to avoid a
/// dependency on the pgvector crate in this crate; the cast `$N::vector` is
/// handled in-query.
pub struct BehavioralExecutionRepository;

impl BehavioralExecutionRepository {
    /// Insert a new behavioral execution row, returning the persisted row
    /// (without the `goal_embedding` column which cannot be decoded here).
    ///
    /// `goal_embedding_pgvec` is an optional pgvector string literal such as
    /// `"[0.1,0.2,...]"`. Pass `None` when no embedding is available.
    ///
    /// # Errors
    /// Returns `DbError::DuplicateKey` if an execution with the same ID exists.
    /// Returns `DbError::QueryFailed` for other database errors.
    ///
    /// Executor-generic so HTTP `report_outcome` can write the row inside the
    /// same stamped transaction as the counters it records; `&PgPool` callers
    /// compile unchanged.
    ///
    /// Declares no reporter standing: the row takes its workflow's tenancy
    /// (migration 240) and the database decides `counts_for_promotion`
    /// (migration 363: a flat workflow claim's run counts, a `workflows` row's
    /// run does not). A hierarchical outcome report writes its step rows
    /// through [`Self::create_reported`] instead.
    #[instrument(skip(executor, row, goal_embedding_pgvec))]
    pub async fn create<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        row: BehavioralExecutionRow,
        goal_embedding_pgvec: Option<&str>,
    ) -> Result<BehavioralExecutionRow, DbError> {
        Self::insert(executor, row, goal_embedding_pgvec, false, None, None).await
    }

    /// Insert one step row of a hierarchical outcome report with the
    /// reporter's `standing` (migration 363, backlog 8a6d11e3): an
    /// [`crate::ReporterStanding::Outsider`]'s row is `reporter_owned` (the
    /// database stamps it with the reporter's own default write group,
    /// `'group'`, and the workflow's follow trigger never re-stamps it); every
    /// other standing keeps the workflow's tenancy. `counts_for_promotion` is
    /// bound from the standing.
    ///
    /// `run_id` is the `workflow_runs` row the report was made under
    /// (migration 425), or `None`; the caller has already checked that the
    /// run locked this row's workflow.
    ///
    /// # Errors
    /// As [`Self::create`], plus 42501 for an outsider that writes no
    /// default group and 42501 for a reporter-owned row on a workflow the
    /// session does not read.
    #[instrument(skip(executor, row, goal_embedding_pgvec))]
    pub async fn create_reported<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        row: BehavioralExecutionRow,
        goal_embedding_pgvec: Option<&str>,
        standing: crate::ReporterStanding,
        run_id: Option<Uuid>,
    ) -> Result<BehavioralExecutionRow, DbError> {
        Self::insert(
            executor,
            row,
            goal_embedding_pgvec,
            standing.reporter_owned(),
            Some(standing.counts_for_promotion()),
            run_id,
        )
        .await
    }

    async fn insert<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        row: BehavioralExecutionRow,
        goal_embedding_pgvec: Option<&str>,
        reporter_owned: bool,
        counts_for_promotion: Option<bool>,
        run_id: Option<Uuid>,
    ) -> Result<BehavioralExecutionRow, DbError> {
        let result: BehavioralExecutionRow = if let Some(emb) = goal_embedding_pgvec {
            sqlx::query_as(
                r#"
                INSERT INTO behavioral_executions (
                    id, workflow_id, goal_text, goal_embedding,
                    success, step_beliefs, tool_pattern,
                    quality, deviation_count, total_steps, created_at,
                    step_claim_id, run_label, reporter_owned, counts_for_promotion,
                    run_id
                )
                VALUES (
                    $1, $2, $3, $4::vector,
                    $5, $6, $7,
                    $8, $9, $10, $11,
                    $12, $13, $14, $15,
                    $16
                )
                RETURNING id, workflow_id, goal_text,
                          success, step_beliefs, tool_pattern,
                          quality, deviation_count, total_steps, created_at,
                          step_claim_id, run_label
                "#,
            )
            .bind(row.id)
            .bind(row.workflow_id)
            .bind(&row.goal_text)
            .bind(emb)
            .bind(row.success)
            .bind(&row.step_beliefs)
            .bind(&row.tool_pattern)
            .bind(row.quality)
            .bind(row.deviation_count)
            .bind(row.total_steps)
            .bind(row.created_at)
            .bind(row.step_claim_id)
            .bind(&row.run_label)
            .bind(reporter_owned)
            .bind(counts_for_promotion)
            .bind(run_id)
            .fetch_one(executor)
            .await
        } else {
            sqlx::query_as(
                r#"
                INSERT INTO behavioral_executions (
                    id, workflow_id, goal_text,
                    success, step_beliefs, tool_pattern,
                    quality, deviation_count, total_steps, created_at,
                    step_claim_id, run_label, reporter_owned, counts_for_promotion,
                    run_id
                )
                VALUES (
                    $1, $2, $3,
                    $4, $5, $6,
                    $7, $8, $9, $10,
                    $11, $12, $13, $14,
                    $15
                )
                RETURNING id, workflow_id, goal_text,
                          success, step_beliefs, tool_pattern,
                          quality, deviation_count, total_steps, created_at,
                          step_claim_id, run_label
                "#,
            )
            .bind(row.id)
            .bind(row.workflow_id)
            .bind(&row.goal_text)
            .bind(row.success)
            .bind(&row.step_beliefs)
            .bind(&row.tool_pattern)
            .bind(row.quality)
            .bind(row.deviation_count)
            .bind(row.total_steps)
            .bind(row.created_at)
            .bind(row.step_claim_id)
            .bind(&row.run_label)
            .bind(reporter_owned)
            .bind(counts_for_promotion)
            .bind(run_id)
            .fetch_one(executor)
            .await
        }
        .map_err(|err| {
            if let sqlx::Error::Database(ref db_err) = err {
                if db_err.is_unique_violation() {
                    return DbError::DuplicateKey {
                        entity: "BehavioralExecution".to_string(),
                        constraint: db_err.constraint().map(str::to_owned),
                    };
                }
            }
            DbError::from(err)
        })?;

        Ok(result)
    }

    /// Compute the rolling success rate for a workflow over its last `window`
    /// executions.
    ///
    /// Returns the fraction of successful runs in `[0.0, 1.0]`, or `0.0` if
    /// there are no executions in the window.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    ///
    /// Generic over the executor so `routes/workflows.rs::search_workflows` can
    /// run it on the stamped connection it already holds for
    /// `find_by_embedding`/`find_by_text`. It takes NO `&Viewer`; the reason is
    /// recorded in `visibility_lint.rs::EXECUTOR_WITHOUT_VIEWER`.
    #[instrument(skip(executor))]
    pub async fn rolling_success_rate<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        workflow_id: Uuid,
        window: i64,
    ) -> Result<f64, DbError> {
        // Subquery selects the last `window` rows; outer query aggregates.
        let rate: Option<f64> = sqlx::query_scalar(
            r#"
            SELECT AVG(success::int)::float8
            FROM (
                SELECT success
                FROM behavioral_executions
                WHERE workflow_id = $1
                ORDER BY created_at DESC
                LIMIT $2
            ) AS recent
            "#,
        )
        .bind(workflow_id)
        .bind(window)
        .fetch_one(executor)
        .await?;

        Ok(rate.unwrap_or(0.0))
    }

    /// Fetch the most recent `limit` behavioral executions for a workflow,
    /// newest first (by `created_at`).
    ///
    /// Projects every column EXCEPT `goal_embedding` (which has no
    /// `sqlx::Decode` in this crate), matching [`BehavioralExecutionRow`]. This
    /// is the raw-row getter the workflow-evolution (GEPA) proposer reads to
    /// reflect on a workflow's recent runs — `step_beliefs` (per-step
    /// `deviation_reason`), `tool_pattern`, `quality`, `success` — before
    /// proposing a variant. The aggregate methods (`rolling_success_rate`,
    /// `behavioral_affinity`) summarise; this returns the rows themselves.
    ///
    /// # Tenancy
    ///
    /// Since migration 240 a `behavioral_executions` row carries its
    /// workflow's `(owner_group_id, visibility)` under FORCEd row security, so
    /// the table no longer discloses a group workflow's runs (`goal_text`,
    /// `step_beliefs`) to a non-member. The in-query filter stays as defense
    /// in depth: a row is returned only when its
    /// workflow is one `viewer` reads: the polymorphic `workflow_id`
    /// (migration 022) names either a `workflows` row (hierarchical; tenancy
    /// since migration 183) or a flat workflow claim, and the parent filter
    /// admits the row when EITHER parent is visible (both markers resolve to
    /// the same `$V` bind). A hidden workflow therefore answers exactly like
    /// an unknown id: no rows. Run it on `viewer`'s STAMPED connection, so the
    /// in-query predicate and the parents' row security agree.
    ///
    /// Each row carries its `run_id` (migration 425) and, for a row with one,
    /// `run_generation`: the generation of the row's own `workflows` row, which
    /// the report path held the run's lock to.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn recent_executions<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        workflow_id: Uuid,
        limit: i64,
    ) -> Result<Vec<RecentExecutionRow>, DbError> {
        let sql = viewer.splice(
            r#"
            SELECT be.id, be.workflow_id, be.goal_text,
                   be.success, be.step_beliefs, be.tool_pattern,
                   be.quality, be.deviation_count, be.total_steps, be.created_at,
                   be.step_claim_id, be.run_label, be.run_id,
                   (SELECT rw.generation FROM workflows rw
                     WHERE rw.id = be.workflow_id AND be.run_id IS NOT NULL
                       /* {VISIBILITY:rw} */) AS run_generation
            FROM behavioral_executions be
            WHERE be.workflow_id = $1
              AND (EXISTS (SELECT 1 FROM workflows w
                            WHERE w.id = $1 /* {VISIBILITY:w} */)
                   OR EXISTS (SELECT 1 FROM claims c
                               WHERE c.id = $1 /* {VISIBILITY:c} */))
            ORDER BY be.created_at DESC
            LIMIT $2
            "#,
            3,
        );
        let mut q = sqlx::query_as::<_, RecentExecutionRow>(&sql)
            .bind(workflow_id)
            .bind(limit);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// Roll up a hierarchical workflow's per-step `deviation_reason`
    /// telemetry by STEP LINEAGE over the last `window_days` days: each
    /// distinct (lineage, trimmed reason) with how often and when it was
    /// reported, most frequent first, at most `limit` groups (backlog
    /// 0a2ed32d). A reason that recurs on one lineage is an `evolve_step`
    /// candidate; this reads, and writes nothing.
    ///
    /// Counts only step rows a hierarchical report wrote (`step_claim_id` set)
    /// that are marked `deviated` with a non-blank reason. A flat workflow
    /// claim's rows carry no step claim, so they never appear.
    ///
    /// # Tenancy
    ///
    /// The same parent filter as [`Self::recent_executions`] (a hidden
    /// workflow answers like an unknown id: no groups), and the step claim
    /// itself must be one `viewer` reads, so a lineage whose step the caller
    /// cannot read is never named. Run it on `viewer`'s STAMPED connection.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn deviation_summary<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        workflow_id: Uuid,
        window_days: i32,
        limit: i64,
    ) -> Result<Vec<DeviationReasonSummary>, DbError> {
        let sql = viewer.splice(
            r#"
            SELECT COALESCE(c.step_lineage_id, c.id) AS step_lineage_id,
                   (array_agg(c.id ORDER BY be.created_at DESC, be.id DESC))[1]
                       AS latest_step_claim_id,
                   btrim(be.step_beliefs->>'deviation_reason') AS deviation_reason,
                   count(*) AS occurrences,
                   min(be.created_at) AS first_seen,
                   max(be.created_at) AS last_seen
            FROM behavioral_executions be
            JOIN claims c ON c.id = be.step_claim_id /* {VISIBILITY:c} */
            WHERE be.workflow_id = $1
              AND be.created_at >= now() - make_interval(days => $2)
              AND jsonb_typeof(be.step_beliefs->'deviated') = 'boolean'
              AND (be.step_beliefs->>'deviated')::boolean
              AND btrim(COALESCE(be.step_beliefs->>'deviation_reason', '')) <> ''
              AND EXISTS (SELECT 1 FROM workflows w
                           WHERE w.id = $1 /* {VISIBILITY:w} */)
            GROUP BY 1, 3
            ORDER BY occurrences DESC, last_seen DESC, 1, 3
            LIMIT $3
            "#,
            4,
        );
        let mut q = sqlx::query_as::<_, DeviationReasonSummary>(&sql)
            .bind(workflow_id)
            .bind(window_days)
            .bind(limit);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// Count `(successes, total)` over a workflow's last `window` executions.
    ///
    /// Unlike `rolling_success_rate` (which returns only the rate), this keeps
    /// the denominator — the Wilson promotion gate needs both the success count
    /// and the sample size to compute a lower bound.
    ///
    /// Counts only the runs of a workflow `viewer` reads, by the same parent
    /// filter as [`Self::recent_executions`]: a hidden
    /// workflow counts `(0, 0)`, exactly like an unknown id. Run it on
    /// `viewer`'s STAMPED connection.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn success_stats<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        workflow_id: Uuid,
        window: i64,
    ) -> Result<(i64, i64), DbError> {
        let sql = viewer.splice(
            r#"
            SELECT
                COUNT(*) FILTER (WHERE success)::bigint AS successes,
                COUNT(*)::bigint AS total
            FROM (
                SELECT be.success
                FROM behavioral_executions be
                WHERE be.workflow_id = $1
                  AND (EXISTS (SELECT 1 FROM workflows w
                                WHERE w.id = $1 /* {VISIBILITY:w} */)
                       OR EXISTS (SELECT 1 FROM claims c
                                   WHERE c.id = $1 /* {VISIBILITY:c} */))
                ORDER BY be.created_at DESC
                LIMIT $2
            ) AS recent
            "#,
            3,
        );
        let mut q = sqlx::query_as::<_, (i64, i64)>(&sql)
            .bind(workflow_id)
            .bind(window);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_one(executor).await?)
    }

    /// [`Self::success_stats`] over the runs that COUNT TOWARD PROMOTION only
    /// (migration 363, backlog cbfd49bf): a hierarchical run reported by the
    /// workflow's submitter, its operator or an admin, a flat workflow
    /// claim's run, and every run recorded before 363. The promotion gate
    /// (`evaluate_workflow_promotion`, `refresh_workflow_promotion`) reads
    /// this; the plan's counters and the run listings keep reading every run.
    /// The window is the last `window` COUNTED runs.
    ///
    /// A run is one outcome REPORT, not one row (backlog 2e84b19b). A
    /// hierarchical report (a `workflows` row) writes one row per step, each
    /// with the run's `success` and all sharing the report's single
    /// `created_at`, so its rows are collapsed on that timestamp, as
    /// [`Self::behavioral_affinity_hierarchical`] does; counting rows made one
    /// eighteen-step run eighteen trials and let it clear `min_executions`
    /// alone. A flat workflow claim's row is a whole run, so each one counts
    /// once (keyed on its own id: two flat runs at one instant stay two). The
    /// window is applied to runs, after the collapse. A run counts as a
    /// success only if all its rows do (they always agree as written).
    ///
    /// Same parent filter as [`Self::success_stats`]. Run it on `viewer`'s
    /// STAMPED connection. A counted run always carries its workflow's
    /// tenancy (a reporter-owned run never counts), so every reader of the
    /// workflow counts the same runs.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn promotion_stats<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        workflow_id: Uuid,
        window: i64,
    ) -> Result<(i64, i64), DbError> {
        let sql = viewer.splice(
            r#"
            WITH parent AS (
                SELECT EXISTS (SELECT 1 FROM workflows w
                                WHERE w.id = $1 /* {VISIBILITY:w} */) AS hierarchical,
                       EXISTS (SELECT 1 FROM claims c
                                WHERE c.id = $1 /* {VISIBILITY:c} */) AS flat
            ),
            runs AS (
                SELECT be.created_at,
                       CASE WHEN p.hierarchical THEN NULL ELSE be.id END AS flat_run,
                       be.success
                FROM behavioral_executions be
                CROSS JOIN parent p
                WHERE be.workflow_id = $1
                  AND be.counts_for_promotion
                  AND (p.hierarchical OR p.flat)
            )
            SELECT
                COUNT(*) FILTER (WHERE success)::bigint AS successes,
                COUNT(*)::bigint AS total
            FROM (
                SELECT bool_and(r.success) AS success
                FROM runs r
                GROUP BY r.created_at, r.flat_run
                ORDER BY r.created_at DESC, r.flat_run
                LIMIT $2
            ) AS recent
            "#,
            3,
        );
        let mut q = sqlx::query_as::<_, (i64, i64)>(&sql)
            .bind(workflow_id)
            .bind(window);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_one(executor).await?)
    }

    /// Find workflows with high behavioral success for goals similar to the
    /// supplied embedding.
    ///
    /// Returns up to `limit` rows of `(workflow_id, avg_similarity, execution_count)`,
    /// filtered to workflows that have at least `min_executions` executions and
    /// whose average cosine similarity to `goal_embedding_pgvec` meets or exceeds
    /// `min_similarity`.
    ///
    /// `goal_embedding_pgvec` is a pgvector string literal like `"[0.1,0.2,...]"`.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(pool, goal_embedding_pgvec))]
    pub async fn behavioral_affinity(
        pool: &PgPool,
        goal_embedding_pgvec: &str,
        min_similarity: f64,
        min_executions: i64,
        limit: i64,
    ) -> Result<Vec<(Uuid, f64, i64)>, DbError> {
        // Affinity query:
        //   For each workflow, compute average cosine similarity between stored
        //   goal embeddings and the query vector, then filter and rank.
        //   Only successful executions contribute to affinity scoring.
        #[derive(sqlx::FromRow)]
        struct AffinityRow {
            workflow_id: Uuid,
            avg_similarity: f64,
            execution_count: i64,
        }

        let rows: Vec<AffinityRow> = sqlx::query_as(
            r#"
            WITH query_vec AS (SELECT $1::vector AS vec)
            SELECT
                be.workflow_id,
                AVG(1.0 - (be.goal_embedding <=> q.vec))::float8 AS avg_similarity,
                COUNT(*)::bigint                                   AS execution_count
            FROM behavioral_executions be, query_vec q
            WHERE be.success = TRUE
              AND be.goal_embedding IS NOT NULL
            GROUP BY be.workflow_id
            HAVING AVG(1.0 - (be.goal_embedding <=> q.vec)) >= $2
               AND COUNT(*) >= $3
            ORDER BY avg_similarity DESC
            LIMIT $4
            "#,
        )
        .bind(goal_embedding_pgvec)
        .bind(min_similarity)
        .bind(min_executions)
        .bind(limit)
        .fetch_all(pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| (r.workflow_id, r.avg_similarity, r.execution_count))
            .collect())
    }

    /// Find workflows with high behavioral success for goals similar to the
    /// supplied embedding, aggregating across workflow lineages.
    ///
    /// Unlike `behavioral_affinity` which groups by individual `workflow_id`,
    /// this method walks the `variant_of` / `supersedes` edges in force to find each
    /// execution's lineage root and groups by root. The walk is computed once
    /// per workflow and stops at a cycle. This means a workflow variant inherits goal
    /// affinity from its parent/ancestors (but NOT success rate — that's
    /// per-workflow via `rolling_success_rate`).
    ///
    /// Deprecated workflows (truth_value <= 0.1) are excluded from lineage
    /// aggregation.
    ///
    /// Returns `(lineage_root, avg_similarity, execution_count)`.
    #[instrument(skip(executor, viewer, goal_embedding_pgvec))]
    #[allow(clippy::too_many_arguments)]
    pub async fn behavioral_affinity_lineage<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        goal_embedding_pgvec: &str,
        min_similarity: f64,
        min_executions: i64,
        limit: i64,
    ) -> Result<Vec<(Uuid, f64, i64)>, DbError> {
        #[derive(sqlx::FromRow)]
        struct AffinityRow {
            workflow_id: Uuid,
            avg_similarity: f64,
            execution_count: i64,
        }

        // RECURSIVE CTE. The `edges` predicate goes on the RECURSIVE term (the
        // walk-up arm), not only on a base term: an edge the viewer cannot read
        // must not be able to re-admit an ancestor into the lineage. The
        // `live_roots` join over `claims` is marked separately.
        //
        // The walk runs once per distinct WORKFLOW (`start_id`), not once per
        // execution: every execution of one workflow shares its lineage, so
        // walking it per execution repeated the same climb N times. The final
        // join fans each walked lineage back out to that workflow's
        // executions, so the multiset aggregated per root is unchanged,
        // including one row per PATH for a diamond-shaped lineage (UNION ALL,
        // no DISTINCT past the base term).
        //
        // `path` stops a `variant_of` / `supersedes` cycle from recursing
        // forever; on an acyclic lineage it removes nothing.
        let sql = viewer.splice(
            r#"
            WITH RECURSIVE lineage AS (
                -- Base: every workflow with a successful, embedded execution, once
                SELECT DISTINCT
                    be.workflow_id         AS start_id,
                    be.workflow_id         AS root_id,
                    ARRAY[be.workflow_id]  AS path
                FROM behavioral_executions be
                WHERE be.success = TRUE
                  AND be.goal_embedding IS NOT NULL
                UNION ALL
                -- Walk up: if current root has a variant_of or supersedes parent, adopt the parent
                SELECT l.start_id, e.target_id AS root_id, l.path || e.target_id
                FROM lineage l
                JOIN edges e ON e.source_id = l.root_id
                    AND e.relationship IN ('variant_of', 'supersedes')
                    AND e.source_type = 'claim' AND e.target_type = 'claim'
                WHERE NOT e.target_id = ANY(l.path)
                  AND (e.valid_to IS NULL OR e.valid_to > now()) /* {EDGE_VISIBILITY:e} */
            ),
            -- The true root per workflow: the ancestor with no outgoing variant_of or supersedes
            roots AS (
                SELECT l.start_id, l.root_id
                FROM lineage l
                WHERE NOT EXISTS (
                    SELECT 1 FROM edges e
                    WHERE e.source_id = l.root_id
                      AND e.relationship IN ('variant_of', 'supersedes')
                      AND e.source_type = 'claim' AND e.target_type = 'claim'
                      AND (e.valid_to IS NULL OR e.valid_to > now())
                      /* {EDGE_VISIBILITY:e} */
                )
            ),
            -- Filter out deprecated lineage roots
            live_roots AS (
                SELECT r.start_id, r.root_id
                FROM roots r
                JOIN claims c ON c.id = r.root_id
                WHERE c.truth_value > 0.1
                  /* {VISIBILITY:c} */
            ),
            query_vec AS (SELECT $1::vector AS vec)
            SELECT
                lr.root_id                                             AS workflow_id,
                AVG(1.0 - (be.goal_embedding <=> q.vec))::float8      AS avg_similarity,
                COUNT(*)::bigint                                       AS execution_count
            FROM live_roots lr
            JOIN behavioral_executions be
              ON be.workflow_id = lr.start_id
             AND be.success = TRUE
             AND be.goal_embedding IS NOT NULL
            CROSS JOIN query_vec q
            GROUP BY lr.root_id
            HAVING AVG(1.0 - (be.goal_embedding <=> q.vec)) >= $2
               AND COUNT(*) >= $3
            ORDER BY avg_similarity DESC
            LIMIT $4
            "#,
            5,
        );
        let mut q = sqlx::query_as::<_, AffinityRow>(&sql)
            .bind(goal_embedding_pgvec)
            .bind(min_similarity)
            .bind(min_executions)
            .bind(limit);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows: Vec<AffinityRow> = q.fetch_all(executor).await?;

        Ok(rows
            .into_iter()
            .map(|r| (r.workflow_id, r.avg_similarity, r.execution_count))
            .collect())
    }

    /// Behavioral affinity for HIERARCHICAL workflows (U033): executions whose
    /// `workflow_id` is a `workflows.id`, as `report_hierarchical_outcome`
    /// writes them. [`Self::behavioral_affinity_lineage`] cannot see these: its
    /// lineage roots must be claims, and a `workflows.id` never is.
    ///
    /// A SEPARATE query with its own `limit`, not a second arm of the lineage
    /// query: callers take the top `limit` roots BEFORE looking up the rows
    /// they hold, and HTTP `search_workflows` only ever looks up flat roots, so
    /// hierarchical roots in a shared ranking would push flat roots out of the
    /// budget and silently strip their affinity.
    ///
    /// Keyed on the `workflows` row itself: `WorkflowRepository::find_lineage_root`
    /// walks claim->claim edges only and returns a hierarchical id unchanged,
    /// which is the key `find_workflow`'s hierarchical leg looks up.
    ///
    /// Counted once per outcome REPORT, not per step row: a report writes one
    /// row per step, all sharing `created_at` and the goal embedding, so a
    /// per-row count would let one long report clear `min_executions` alone.
    ///
    /// Deprecated workflows (`retired_at` set by `deprecate_workflow`;
    /// lifecycle, not belief, backlog 99f6dd92) are excluded.
    /// `behavioral_executions` rows carry their workflow's tenancy under row
    /// security (migration 240); the joined `workflows` row carries its plan's tenancy under
    /// row security since migration 183 (ruling R-74), so run this on the
    /// caller's STAMPED connection: the join then keeps exactly the workflows
    /// the caller reads.
    ///
    /// Returns `(workflows.id, avg_similarity, report_count)`.
    #[instrument(skip(executor, goal_embedding_pgvec))]
    pub async fn behavioral_affinity_hierarchical<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        goal_embedding_pgvec: &str,
        min_similarity: f64,
        min_executions: i64,
        limit: i64,
    ) -> Result<Vec<(Uuid, f64, i64)>, DbError> {
        #[derive(sqlx::FromRow)]
        struct AffinityRow {
            workflow_id: Uuid,
            avg_similarity: f64,
            execution_count: i64,
        }

        let rows: Vec<AffinityRow> = sqlx::query_as(
            r#"
            WITH reports AS (
                SELECT DISTINCT ON (be.workflow_id, be.created_at)
                       be.workflow_id, be.goal_embedding
                FROM behavioral_executions be
                JOIN workflows w ON w.id = be.workflow_id
                WHERE be.success = TRUE
                  AND be.goal_embedding IS NOT NULL
                  AND w.retired_at IS NULL
                ORDER BY be.workflow_id, be.created_at, be.id
            ),
            query_vec AS (SELECT $1::vector AS vec)
            SELECT
                r.workflow_id                                          AS workflow_id,
                AVG(1.0 - (r.goal_embedding <=> q.vec))::float8       AS avg_similarity,
                COUNT(*)::bigint                                       AS execution_count
            FROM reports r
            CROSS JOIN query_vec q
            GROUP BY r.workflow_id
            HAVING AVG(1.0 - (r.goal_embedding <=> q.vec)) >= $2
               AND COUNT(*) >= $3
            ORDER BY avg_similarity DESC
            LIMIT $4
            "#,
        )
        .bind(goal_embedding_pgvec)
        .bind(min_similarity)
        .bind(min_executions)
        .bind(limit)
        .fetch_all(executor)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| (r.workflow_id, r.avg_similarity, r.execution_count))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[sqlx::test(migrations = "../../migrations")]
    async fn test_behavioral_execution_placeholder(_pool: sqlx::PgPool) {
        // Integration tests need workflow claim fixtures
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn behavioral_execution_persists_step_claim_id(pool: sqlx::PgPool) {
        // Seed an agent and a claim to reference.
        let agent_id: uuid::Uuid = sqlx::query_scalar(
            "INSERT INTO agents (public_key, display_name) VALUES ($1, $2) RETURNING id",
        )
        .bind(blake3::hash(b"test-agent").as_bytes().as_slice())
        .bind("test-agent")
        .fetch_one(&pool)
        .await
        .unwrap();

        let claim_id: uuid::Uuid = sqlx::query_scalar(
            "INSERT INTO claims (content, content_hash, agent_id, truth_value) \
             VALUES ($1, $2, $3, $4) RETURNING id",
        )
        .bind("test claim")
        .bind(blake3::hash(b"test claim").as_bytes().as_slice())
        .bind(agent_id)
        .bind(0.5_f64)
        .fetch_one(&pool)
        .await
        .unwrap();

        let workflow_root_id: uuid::Uuid = sqlx::query_scalar(
            "INSERT INTO claims (content, content_hash, agent_id, truth_value) \
             VALUES ($1, $2, $3, $4) RETURNING id",
        )
        .bind("workflow root")
        .bind(blake3::hash(b"workflow root").as_bytes().as_slice())
        .bind(agent_id)
        .bind(0.5_f64)
        .fetch_one(&pool)
        .await
        .unwrap();

        let row = BehavioralExecutionRow {
            id: uuid::Uuid::new_v4(),
            workflow_id: workflow_root_id,
            goal_text: "test".into(),
            success: true,
            step_beliefs: serde_json::json!({}),
            tool_pattern: vec!["t1".into()],
            quality: Some(0.9),
            deviation_count: 0,
            total_steps: 1,
            created_at: chrono::Utc::now(),
            step_claim_id: Some(claim_id),
            run_label: None,
        };
        BehavioralExecutionRepository::create(&pool, row, None)
            .await
            .unwrap();

        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM behavioral_executions WHERE step_claim_id IS NOT NULL",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(count >= 1);
    }

    /// `recent_executions` returns a workflow's rows newest-first, honours the
    /// limit, and is scoped to the requested workflow_id (the GEPA proposer
    /// reads exactly this to reflect on a workflow's recent runs).
    #[sqlx::test(migrations = "../../migrations")]
    async fn recent_executions_newest_first_scoped_and_limited(pool: sqlx::PgPool) {
        let agent_id: uuid::Uuid = sqlx::query_scalar(
            "INSERT INTO agents (public_key, display_name) VALUES ($1, $2) RETURNING id",
        )
        .bind(blake3::hash(b"re-agent").as_bytes().as_slice())
        .bind("re-agent")
        .fetch_one(&pool)
        .await
        .unwrap();

        let mk_wf = |content: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, uuid::Uuid>(
                    "INSERT INTO claims (content, content_hash, agent_id, truth_value) \
                     VALUES ($1, $2, $3, 0.5) RETURNING id",
                )
                .bind(content)
                .bind(blake3::hash(content.as_bytes()).as_bytes().as_slice())
                .bind(agent_id)
                .fetch_one(&pool)
                .await
                .unwrap()
            }
        };
        let wf = mk_wf("wf-target").await;
        let other = mk_wf("wf-other").await;

        let base = chrono::Utc::now();
        let mk_row = |wfid: uuid::Uuid, secs: i64, goal: &str| BehavioralExecutionRow {
            id: uuid::Uuid::new_v4(),
            workflow_id: wfid,
            goal_text: goal.to_string(),
            success: true,
            step_beliefs: serde_json::json!({}),
            tool_pattern: vec![],
            quality: None,
            deviation_count: 0,
            total_steps: 1,
            created_at: base + chrono::Duration::seconds(secs),
            step_claim_id: None,
            run_label: None,
        };
        for (wfid, secs, goal) in [
            (wf, 0, "oldest"),
            (wf, 1, "mid"),
            (wf, 2, "newest"),
            (other, 5, "other-wf"),
        ] {
            BehavioralExecutionRepository::create(&pool, mk_row(wfid, secs, goal), None)
                .await
                .unwrap();
        }

        // Public-only reader: the fixture workflows are public claims.
        let viewer = crate::visibility::Viewer::test_scoped(agent_id, vec![]);

        // Limit < count: newest two of the target workflow, DESC by created_at.
        let recent = BehavioralExecutionRepository::recent_executions(&pool, &viewer, wf, 2)
            .await
            .unwrap();
        assert_eq!(recent.len(), 2, "limit honoured");
        assert_eq!(recent[0].row.goal_text, "newest", "newest first");
        assert_eq!(recent[1].row.goal_text, "mid");
        assert!(
            recent.iter().all(|r| r.row.workflow_id == wf),
            "scoped to the requested workflow"
        );

        // Limit > count: all three target rows, never the other workflow's row.
        let all = BehavioralExecutionRepository::recent_executions(&pool, &viewer, wf, 100)
            .await
            .unwrap();
        assert_eq!(all.len(), 3);
        assert!(all.iter().all(|r| r.row.workflow_id == wf));
    }

    /// `success_stats` returns (successes, total) over the last `window`
    /// executions of one workflow — the raw counts the Wilson promotion gate
    /// needs (rolling_success_rate alone drops the denominator).
    #[sqlx::test(migrations = "../../migrations")]
    async fn success_stats_counts_successes_and_total_over_window(pool: sqlx::PgPool) {
        let agent_id: uuid::Uuid = sqlx::query_scalar(
            "INSERT INTO agents (public_key, display_name) VALUES ($1, $2) RETURNING id",
        )
        .bind(blake3::hash(b"ss-agent").as_bytes().as_slice())
        .bind("ss-agent")
        .fetch_one(&pool)
        .await
        .unwrap();
        let wf: uuid::Uuid = sqlx::query_scalar(
            "INSERT INTO claims (content, content_hash, agent_id, truth_value) \
             VALUES ('ss-wf', sha256('ss-wf'::bytea), $1, 0.5) RETURNING id",
        )
        .bind(agent_id)
        .fetch_one(&pool)
        .await
        .unwrap();

        let base = chrono::Utc::now();
        // 3 successes + 2 failures, staggered so the window cut is deterministic.
        for (i, succ) in [false, false, true, true, true].iter().enumerate() {
            BehavioralExecutionRepository::create(
                &pool,
                BehavioralExecutionRow {
                    id: uuid::Uuid::new_v4(),
                    workflow_id: wf,
                    goal_text: "g".into(),
                    success: *succ,
                    step_beliefs: serde_json::json!({}),
                    tool_pattern: vec![],
                    quality: None,
                    deviation_count: 0,
                    total_steps: 1,
                    created_at: base + chrono::Duration::seconds(i as i64),
                    step_claim_id: None,
                    run_label: None,
                },
                None,
            )
            .await
            .unwrap();
        }

        // Public-only reader: the fixture workflow is a public claim.
        let viewer = crate::visibility::Viewer::test_scoped(agent_id, vec![]);

        // Whole history: 3 successes of 5.
        let (succ, total) = BehavioralExecutionRepository::success_stats(&pool, &viewer, wf, 100)
            .await
            .unwrap();
        assert_eq!((succ, total), (3, 5));

        // Window of the newest 3 (all successes): 3 of 3.
        let (succ3, total3) = BehavioralExecutionRepository::success_stats(&pool, &viewer, wf, 3)
            .await
            .unwrap();
        assert_eq!((succ3, total3), (3, 3), "window restricts to newest N");

        // Unknown workflow: empty.
        let (z_s, z_t) =
            BehavioralExecutionRepository::success_stats(&pool, &viewer, uuid::Uuid::new_v4(), 100)
                .await
                .unwrap();
        assert_eq!((z_s, z_t), (0, 0));
    }

    /// Backlog 2e84b19b: `promotion_stats` collapses a HIERARCHICAL report's
    /// step rows (one shared `created_at`) into one run, but a flat workflow
    /// claim's row is a whole run on its own: two flat runs recorded at the
    /// same instant are still two trials, and the window counts them as two.
    #[sqlx::test(migrations = "../../migrations")]
    async fn promotion_stats_counts_each_flat_run_once_even_at_one_instant(pool: sqlx::PgPool) {
        let agent_id: uuid::Uuid = sqlx::query_scalar(
            "INSERT INTO agents (public_key, display_name) VALUES ($1, $2) RETURNING id",
        )
        .bind(blake3::hash(b"ps-agent").as_bytes().as_slice())
        .bind("ps-agent")
        .fetch_one(&pool)
        .await
        .unwrap();
        let wf: uuid::Uuid = sqlx::query_scalar(
            "INSERT INTO claims (content, content_hash, agent_id, truth_value) \
             VALUES ('ps-wf', sha256('ps-wf'::bytea), $1, 0.5) RETURNING id",
        )
        .bind(agent_id)
        .fetch_one(&pool)
        .await
        .unwrap();

        let base = chrono::Utc::now();
        // Oldest a failure at its own instant, then two successes at ONE instant.
        for (secs, succ) in [(0, false), (1, true), (1, true)] {
            BehavioralExecutionRepository::create(
                &pool,
                BehavioralExecutionRow {
                    id: uuid::Uuid::new_v4(),
                    workflow_id: wf,
                    goal_text: "g".into(),
                    success: succ,
                    step_beliefs: serde_json::json!({}),
                    tool_pattern: vec![],
                    quality: None,
                    deviation_count: 0,
                    total_steps: 3,
                    created_at: base + chrono::Duration::seconds(secs),
                    step_claim_id: None,
                    run_label: None,
                },
                None,
            )
            .await
            .unwrap();
        }
        let viewer = crate::visibility::Viewer::test_scoped(agent_id, vec![]);

        let all = BehavioralExecutionRepository::promotion_stats(&pool, &viewer, wf, 100)
            .await
            .unwrap();
        assert_eq!(all, (2, 3), "every flat row is one run");
        let newest = BehavioralExecutionRepository::promotion_stats(&pool, &viewer, wf, 2)
            .await
            .unwrap();
        assert_eq!(
            newest,
            (2, 2),
            "the window's two runs are the two successes"
        );
    }
}
