//! Workflow runs that lock one generation of a hierarchical workflow
//! (migration 425, backlog e85a6d5f).
//!
//! `start_workflow_run` resolves a generation, reads its frozen plan and
//! records a run on ONE caller-stamped transaction; an outcome report that
//! names the run is refused unless it reports that generation. Row security
//! admits a session only to the runs of its own stamped principal, so every
//! function here runs on the caller's stamped connection (a
//! `&mut PgConnection`, never a pool) and an unstamped application session
//! reads and writes nothing.

use sqlx::PgConnection;
use uuid::Uuid;

use crate::errors::DbError;
use crate::visibility::Viewer;

/// Migration 425's unique index on `workflow_outcome_reports (run_id)`: a run
/// has one outcome report.
pub const RUN_ONCE_INDEX: &str = "workflow_outcome_reports_run_once";

/// The refusal a second outcome report under one run id is answered with
/// (`DbError::Refused`, state). Nothing of the second report is written.
pub const RUN_ALREADY_REPORTED: &str = "this run already has an outcome report (a run has one); \
     nothing was written. Start a new run with start_workflow_run to report another.";

/// One `workflow_runs` row: the generation a run locked.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct WorkflowRunRow {
    pub id: Uuid,
    pub principal_id: Uuid,
    pub workflow_id: Uuid,
    pub canonical_name: String,
    pub generation: i32,
    pub wfd1: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// Reads and writes `public.workflow_runs`.
pub struct WorkflowRunRepository;

impl WorkflowRunRepository {
    /// The LIVE head of `canonical_name` as `viewer` reads it: the highest
    /// generation that is not retired, among the rows `viewer` may read
    /// (`list_hierarchical_lineage_heads`' `live` order). `None` when the
    /// viewer reads no live generation of that name.
    ///
    /// # Errors
    /// `DbError::QueryFailed` on a database error.
    pub async fn live_head(
        conn: &mut PgConnection,
        viewer: &Viewer,
        canonical_name: &str,
    ) -> Result<Option<Uuid>, DbError> {
        let sql = viewer.splice(
            "SELECT w.id FROM workflows w \
             WHERE w.canonical_name = $1 AND w.retired_at IS NULL \
               /* {VISIBILITY:w} */ \
             ORDER BY w.generation DESC, w.created_at DESC, w.id ASC \
             LIMIT 1",
            2,
        );
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql).bind(canonical_name);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_optional(&mut *conn).await?)
    }

    /// Record a run of `workflow_id` for `principal`, locking the row's
    /// generation (copied from the `workflows` row, never bound) and the
    /// digest the caller was shown. `None`, writing nothing, when `viewer`
    /// does not read that row.
    ///
    /// # Errors
    /// `DbError::QueryFailed` on a database error, including the row-security
    /// refusal (42501) of a `principal` that is not the session principal.
    pub async fn start(
        conn: &mut PgConnection,
        viewer: &Viewer,
        principal: Uuid,
        workflow_id: Uuid,
        wfd1: Option<&str>,
    ) -> Result<Option<WorkflowRunRow>, DbError> {
        let sql = viewer.splice(
            "INSERT INTO workflow_runs \
                 (principal_id, workflow_id, canonical_name, generation, wfd1) \
             SELECT $1, w.id, w.canonical_name, w.generation, $3 FROM workflows w \
             WHERE w.id = $2 /* {VISIBILITY:w} */ \
             RETURNING id, principal_id, workflow_id, canonical_name, generation, wfd1, \
                       created_at",
            4,
        );
        let mut q = sqlx::query_as::<_, WorkflowRunRow>(&sql)
            .bind(principal)
            .bind(workflow_id)
            .bind(wfd1);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_optional(&mut *conn).await?)
    }

    /// `principal`'s run `run_id`, or `None` when no run of that principal
    /// has the id. Row security admits only the session principal's own runs,
    /// so another principal's run reads as `None` too.
    ///
    /// # Errors
    /// `DbError::QueryFailed` on a database error.
    pub async fn find_own(
        conn: &mut PgConnection,
        principal: Uuid,
        run_id: Uuid,
    ) -> Result<Option<WorkflowRunRow>, DbError> {
        Ok(sqlx::query_as::<_, WorkflowRunRow>(
            "SELECT id, principal_id, workflow_id, canonical_name, generation, wfd1, created_at \
               FROM workflow_runs WHERE id = $1 AND principal_id = $2",
        )
        .bind(run_id)
        .bind(principal)
        .fetch_optional(&mut *conn)
        .await?)
    }
}
