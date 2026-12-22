//! `PostgreSQL`-backed job queue for persistent job storage.
//!
//! This module provides `PostgresJobQueue`, a production-ready implementation
//! of the [`JobQueue`] trait that persists jobs to `PostgreSQL`.
//!
//! # Features
//!
//! - **Persistence**: Jobs survive application restarts
//! - **Concurrent access**: Uses `FOR UPDATE SKIP LOCKED` for safe dequeuing
//! - **JSONB payloads**: Efficient storage and querying of job payloads
//! - **ACID guarantees**: Full transaction support from `PostgreSQL`
//!
//! # Example
//!
//! ```ignore
//! use epigraph_jobs::{PostgresJobQueue, Job, JobQueue};
//! use sqlx::PgPool;
//!
//! let pool = PgPool::connect("postgres://...").await?;
//! let queue = PostgresJobQueue::new(pool);
//!
//! // Enqueue a job
//! let job = Job::new("my_job", serde_json::json!({"key": "value"}));
//! queue.enqueue(job).await?;
//!
//! // Dequeue for processing (with row locking)
//! if let Some(job) = queue.dequeue().await {
//!     // Process job...
//! }
//! ```
//!
//! # Database Schema
//!
//! Requires the `jobs` table. See migration `008_create_jobs.sql`.
//!
//! # Where the SQL lives
//!
//! Every statement is in `epigraph_db::repos::job::JobRepository` (CLAUDE.md:
//! all SQL stays in `crates/epigraph-db/src/repos/`; backlog c6a964f8). This
//! module keeps the policy: the `Job` conversion and its state parsing, the
//! reaper's bounds and messages, the requeue clamp, and the error text.

use crate::{async_trait, Job, JobError, JobId, JobQueue, JobState};
use chrono::{DateTime, Utc};
use epigraph_db::repos::job::{JobRepository, JobRow, JobTxError};
use sqlx::PgPool;
use tracing::instrument;
use uuid::Uuid;

/// The `error_message` of a row the reaper failed: it was still `running`
/// past the stale bound on its last attempt.
pub const REAPED_SPENT_MESSAGE: &str = "reaped: still running past the stale bound on its last \
     attempt (the drain run was killed or died mid-job); no further attempt";

/// The `error_message` of a ONE-attempt row the reaper failed: it was still
/// `running` past the stale bound after [`MAX_CRASH_REDELIVERIES`] uncounted
/// re-deliveries, so its handler crashes or is killed on every run.
pub const REAPED_REDELIVERIES_SPENT_MESSAGE: &str = "reaped: a one-attempt job still running past \
     the stale bound after its last crash re-delivery (the drain run was killed or died mid-job \
     on every run); no further delivery";

/// How many times the reaper re-delivers a ONE-attempt row (`max_retries <=
/// 1`) that was still `running` past the stale bound, before it fails the row
/// with [`REAPED_REDELIVERIES_SPENT_MESSAGE`] (migration 220's
/// `jobs.redelivery_count`, backlog 1320b4e3). Three re-deliveries: four runs
/// that each died mid-job is a crash loop, not bad luck.
pub const MAX_CRASH_REDELIVERIES: i32 = 3;

/// One row [`PostgresJobQueue::reap_stale_jobs_counting_attempts`] touched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReapedJob {
    /// The job row.
    pub id: Uuid,
    /// Its type.
    pub job_type: String,
    /// `true`: the row is now `failed`, because the reap used its last
    /// attempt or (a one-attempt row) its last crash re-delivery. `false`: it
    /// is back to `pending`.
    pub failed: bool,
    /// `true`: a one-attempt row (`max_retries <= 1`), whose reap is bounded
    /// by `redelivery_count` instead of `retry_count`; a failed one carries
    /// [`REAPED_REDELIVERIES_SPENT_MESSAGE`], any other failed row
    /// [`REAPED_SPENT_MESSAGE`].
    pub one_attempt: bool,
}

/// A privatization plan left in a RUNNING state (`applying` or `reverting`)
/// with no `pending` or `running` apply or revert job naming it, found by
/// [`PostgresJobQueue::stranded_privatization_plans`] (backlog e8c8dd03).
///
/// Nothing will move such a plan: its job ended (failed by the reaper after
/// its crash re-deliveries, failed by its handler, or cancelled) without the
/// plan reaching `applied`, `reverted` or `failed`. Its claims may be partly
/// moved. Recovery is the operator's: abort the plan, then revert it, with
/// `epigraph-operator privatization abort|revert --plan <id>` on the
/// maintenance DSN (backlog bb682f72; see `docs/tenancy.md`, "A plan stranded
/// in `applying` or `reverting`").
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct StrandedPlan {
    /// The plan.
    pub plan_id: Uuid,
    /// `applying` or `reverting`.
    pub state: String,
    /// The newest apply or revert job naming the plan, if any.
    pub last_job_id: Option<Uuid>,
    /// That job's state (`failed`, `cancelled`, or `completed`).
    pub last_job_state: Option<String>,
    /// That job's `error_message`.
    pub last_job_error: Option<String>,
}

// ============================================================================
// PostgreSQL Job Queue
// ============================================================================

/// `PostgreSQL`-backed job queue.
///
/// This queue implementation provides persistent storage for jobs using
/// `PostgreSQL`. It's designed for production use where job persistence
/// across restarts is required.
///
/// # Concurrency
///
/// The `dequeue` method uses `FOR UPDATE SKIP LOCKED` to safely handle
/// concurrent workers. This ensures:
/// - Each job is only processed by one worker
/// - Workers don't block each other waiting for locks
/// - Jobs are processed in FIFO order (by `created_at`)
///
/// # Error Handling
///
/// Database errors are mapped to `JobError::ProcessingFailed` with
/// descriptive messages. Callers should implement retry logic for
/// transient failures.
#[derive(Clone)]
pub struct PostgresJobQueue {
    pool: PgPool,
}

impl PostgresJobQueue {
    /// Create a new `PostgreSQL` job queue with the given connection pool.
    ///
    /// # Arguments
    ///
    /// * `pool` - `PostgreSQL` connection pool (from sqlx)
    ///
    /// # Example
    ///
    /// ```ignore
    /// let pool = PgPool::connect("postgres://localhost/epigraph").await?;
    /// let queue = PostgresJobQueue::new(pool);
    /// ```
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Get a reference to the underlying connection pool.
    ///
    /// Useful for running custom queries or health checks.
    #[must_use]
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }
}

// ============================================================================
// Helper Functions
// ============================================================================

/// Convert a stored [`JobRow`] to a [`Job`].
///
/// The row carries the `state` TEXT column and the `INT4` counters as stored;
/// this is where the state is validated.
///
/// # Errors
///
/// Returns `JobError::ProcessingFailed` if the state string is invalid.
fn job_from_row(row: JobRow) -> Result<Job, JobError> {
    let state = match row.state.as_str() {
        "pending" => JobState::Pending,
        "running" => JobState::Running,
        "completed" => JobState::Completed,
        "failed" => JobState::Failed,
        "cancelled" => JobState::Cancelled,
        other => {
            return Err(JobError::ProcessingFailed {
                message: format!("Invalid job state in database: {other}"),
            })
        }
    };

    Ok(Job {
        id: JobId::from_uuid(row.id),
        job_type: row.job_type,
        payload: row.payload,
        state,
        retry_count: row.retry_count as u32,
        max_retries: row.max_retries as u32,
        created_at: row.created_at,
        updated_at: row.updated_at,
        started_at: row.started_at,
        completed_at: row.completed_at,
        error_message: row.error_message,
    })
}

/// The stored spelling of `job`, for the repository's writes.
fn job_row(job: &Job) -> JobRow {
    JobRow {
        id: job.id.into(),
        job_type: job.job_type.clone(),
        payload: job.payload.clone(),
        state: job_state_to_str(job.state).to_string(),
        retry_count: job.retry_count as i32,
        max_retries: job.max_retries as i32,
        created_at: job.created_at,
        updated_at: job.updated_at,
        started_at: job.started_at,
        completed_at: job.completed_at,
        error_message: job.error_message.clone(),
    }
}

/// Parse every row, logging and skipping one whose state is invalid (the
/// behaviour of the list reads before the move).
fn jobs_from_rows(rows: Vec<JobRow>) -> Vec<Job> {
    let mut jobs = Vec::with_capacity(rows.len());
    for row in rows {
        match job_from_row(row) {
            Ok(job) => jobs.push(job),
            Err(e) => {
                tracing::error!("Failed to parse job from row: {e}");
            }
        }
    }
    jobs
}

/// Convert `JobState` to its database string representation.
const fn job_state_to_str(state: JobState) -> &'static str {
    match state {
        JobState::Pending => "pending",
        JobState::Running => "running",
        JobState::Completed => "completed",
        JobState::Failed => "failed",
        JobState::Cancelled => "cancelled",
    }
}

// ============================================================================
// JobQueue Implementation
// ============================================================================

#[async_trait]
impl JobQueue for PostgresJobQueue {
    /// Enqueue a new job into the database.
    ///
    /// Inserts the job with `Pending` state. The job's existing state is
    /// preserved if it's being re-enqueued after a retry.
    ///
    /// # SQL
    ///
    /// Uses an INSERT with ON CONFLICT DO UPDATE to handle re-enqueuing
    /// of jobs that were previously processed but need retry.
    #[instrument(skip(self, job), fields(job_id = %job.id, job_type = %job.job_type))]
    async fn enqueue(&self, job: Job) -> Result<JobId, JobError> {
        JobRepository::upsert(&self.pool, &job_row(&job))
            .await
            .map_err(|e| JobError::ProcessingFailed {
                message: format!("Failed to enqueue job: {e}"),
            })?;

        tracing::debug!(job_id = %job.id, "Job enqueued successfully");
        Ok(job.id)
    }

    /// Dequeue the next pending job for processing.
    ///
    /// Uses `FOR UPDATE SKIP LOCKED` to safely handle concurrent workers:
    /// - `FOR UPDATE`: Locks the row to prevent other workers from claiming it
    /// - `SKIP LOCKED`: Skips rows locked by other workers instead of blocking
    ///
    /// The job's state is atomically updated to `Running` in the same transaction.
    ///
    /// A pending row whose `run_after` (migration 261) is still in the future
    /// is skipped: it is waiting out its handler's backoff
    /// ([`PostgresJobQueue::requeue_after`]).
    ///
    /// # Returns
    ///
    /// - `Some(Job)` if a pending job was found and claimed
    /// - `None` if no pending jobs are available
    #[instrument(skip(self))]
    async fn dequeue(&self) -> Option<Job> {
        // One statement claims and flips the row (see the repository).
        let result = JobRepository::claim_next_pending(&self.pool).await;

        match result {
            Ok(Some(row)) => match job_from_row(row) {
                Ok(job) => {
                    tracing::debug!(job_id = %job.id, job_type = %job.job_type, "Job dequeued");
                    Some(job)
                }
                Err(e) => {
                    tracing::error!("Failed to parse job from row: {e}");
                    None
                }
            },
            Ok(None) => None,
            Err(e) => {
                tracing::error!("Failed to dequeue job: {e}");
                None
            }
        }
    }

    /// Update the state of a job in the database.
    ///
    /// Updates all mutable fields of the job: state, `retry_count`, timestamps,
    /// and `error_message`.
    ///
    /// # Errors
    ///
    /// Returns `JobError::ProcessingFailed` if the database update fails.
    #[instrument(skip(self, job), fields(job_id = %job.id, new_state = %job.state))]
    async fn update(&self, job: &Job) -> Result<(), JobError> {
        let written = JobRepository::update(&self.pool, &job_row(job))
            .await
            .map_err(|e| JobError::ProcessingFailed {
                message: format!("Failed to update job: {e}"),
            })?;

        if written == 0 {
            tracing::warn!(job_id = %job.id, "Job not found for update");
        } else {
            tracing::debug!(job_id = %job.id, "Job updated successfully");
        }

        Ok(())
    }

    /// Get a job by its ID.
    ///
    /// # Returns
    ///
    /// - `Some(Job)` if the job exists
    /// - `None` if no job with that ID exists
    #[instrument(skip(self))]
    async fn get(&self, id: JobId) -> Option<Job> {
        let uuid: Uuid = id.into();

        let result = JobRepository::get(&self.pool, uuid).await;

        match result {
            Ok(Some(row)) => match job_from_row(row) {
                Ok(job) => Some(job),
                Err(e) => {
                    tracing::error!("Failed to parse job from row: {e}");
                    None
                }
            },
            Ok(None) => None,
            Err(e) => {
                tracing::error!("Failed to get job {id}: {e}");
                None
            }
        }
    }

    /// Get all pending jobs in FIFO order.
    ///
    /// Returns jobs ordered by `created_at` ascending (oldest first).
    /// This is useful for monitoring and debugging.
    ///
    /// # Note
    ///
    /// This does NOT lock the jobs. For processing, use `dequeue()` instead.
    #[instrument(skip(self))]
    async fn pending_jobs(&self) -> Vec<Job> {
        match JobRepository::by_state(&self.pool, job_state_to_str(JobState::Pending)).await {
            Ok(rows) => jobs_from_rows(rows),
            Err(e) => {
                tracing::error!("Failed to get pending jobs: {e}");
                Vec::new()
            }
        }
    }
}

// ============================================================================
// Additional PostgresJobQueue Methods
// ============================================================================

/// The advisory-lock class [`PostgresJobQueue::enqueue_unique_pending`]
/// serializes on: the lock is `pg_advisory_xact_lock(hashtext(this),
/// hashtext(job_type))`, one per job type. The two-int form never collides
/// with the bigint keys in `epigraph_db::repos::maintenance_lock`.
pub const ENQUEUE_UNIQUE_LOCK_CLASS: &str = "epigraph.jobs.enqueue_unique";

impl PostgresJobQueue {
    /// Enqueue `job` unless a job of the same `job_type` is already `pending`.
    /// Returns `Ok(Some(id))` when it enqueued, `Ok(None)` when a pending job
    /// of that type was found and nothing was written. A `running`,
    /// `completed`, `failed` or `cancelled` job of the type does not block it,
    /// and the payload is not compared: one pending job per type.
    ///
    /// The caller is the operator CLI `enqueue_job --unique`, which a timer
    /// runs so that a missed drain cannot stack a second job of the type.
    ///
    /// # Atomic among its callers
    ///
    /// One transaction: first `pg_advisory_xact_lock` on
    /// ([`ENQUEUE_UNIQUE_LOCK_CLASS`], `job_type`), as its OWN statement, then
    /// the guarded `INSERT ... SELECT ... WHERE NOT EXISTS`. Under READ
    /// COMMITTED each statement takes a fresh snapshot, so the INSERT's
    /// snapshot is taken after the lock wait and sees a row a concurrent
    /// caller committed while this one waited. (Folded into the INSERT, the
    /// lock would be taken inside a snapshot that predates the wait, and two
    /// callers could both insert.) A plain [`JobQueue::enqueue`] of the same
    /// type does not take the lock and is not serialized against this.
    ///
    /// The deleted predecessor of this method had the same guard without the
    /// lock (backlog cbf57f24). A unique partial index with `ON CONFLICT`
    /// would also close the race against plain enqueues; that needs a
    /// migration, and the only enqueuer of the scheduled types is this path.
    ///
    /// # Pool
    ///
    /// Run it on the maintenance pool, as `enqueue_job` does after asserting
    /// the connection satisfies `epigraph_bypass()`. On an application
    /// session row security would hide the pending rows from the guard and
    /// turn it into an unconditional insert, except that since migration 119
    /// `jobs_app` refuses an application session's INSERT into `jobs`
    /// outright, so there it fails closed with an error.
    ///
    /// # Errors
    /// `JobError::ProcessingFailed` if a statement fails.
    #[instrument(skip(self, job), fields(job_id = %job.id, job_type = %job.job_type))]
    pub async fn enqueue_unique_pending(&self, job: Job) -> Result<Option<JobId>, JobError> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| JobError::ProcessingFailed {
                message: format!("Failed to enqueue (unique pending): acquire: {e}"),
            })?;
        Self::enqueue_unique_pending_on(&mut conn, job).await
    }

    /// [`Self::enqueue_unique_pending`] on a maintenance connection the caller
    /// already holds, outside any transaction. The Atlas nightly enqueues a
    /// split's `ClusterGraph` this way, on the session it holds its lock on.
    ///
    /// # Errors
    /// As [`Self::enqueue_unique_pending`].
    pub async fn enqueue_unique_pending_on(
        conn: &mut sqlx::PgConnection,
        job: Job,
    ) -> Result<Option<JobId>, JobError> {
        let inserted = JobRepository::insert_unless_pending_of_type(
            conn,
            &job_row(&job),
            ENQUEUE_UNIQUE_LOCK_CLASS,
        )
        .await
        .map_err(|JobTxError { step, source }| JobError::ProcessingFailed {
            message: format!("Failed to enqueue (unique pending): {step}: {source}"),
        })?;

        if !inserted {
            tracing::debug!(
                job_type = %job.job_type,
                "enqueue_unique_pending: a pending job of this type already exists; skipped"
            );
            Ok(None)
        } else {
            tracing::debug!(job_id = %job.id, "enqueue_unique_pending: enqueued");
            Ok(Some(job.id))
        }
    }

    /// Get jobs by state.
    ///
    /// Useful for monitoring dashboards and administrative tasks.
    #[instrument(skip(self))]
    pub async fn jobs_by_state(&self, state: JobState) -> Vec<Job> {
        match JobRepository::by_state(&self.pool, job_state_to_str(state)).await {
            Ok(rows) => jobs_from_rows(rows),
            Err(e) => {
                tracing::error!("Failed to get jobs by state {state}: {e}");
                Vec::new()
            }
        }
    }

    /// Count jobs by state.
    ///
    /// More efficient than loading all jobs when you only need counts.
    #[instrument(skip(self))]
    pub async fn count_by_state(&self, state: JobState) -> Result<i64, JobError> {
        JobRepository::count_by_state(&self.pool, job_state_to_str(state))
            .await
            .map_err(|e| JobError::ProcessingFailed {
                message: format!("Failed to count jobs: {e}"),
            })
    }

    /// Delete completed and failed jobs older than the specified duration.
    ///
    /// Useful for cleaning up old jobs to prevent table bloat.
    ///
    /// # Arguments
    ///
    /// * `older_than` - Delete jobs with `completed_at` older than this duration ago
    ///
    /// # Returns
    ///
    /// The number of jobs deleted.
    #[instrument(skip(self))]
    pub async fn cleanup_old_jobs(&self, older_than: std::time::Duration) -> Result<u64, JobError> {
        let cutoff = Utc::now()
            - chrono::Duration::from_std(older_than).map_err(|e| JobError::ProcessingFailed {
                message: format!("Invalid duration: {e}"),
            })?;

        let deleted = JobRepository::delete_finished_before(&self.pool, cutoff)
            .await
            .map_err(|e| JobError::ProcessingFailed {
                message: format!("Failed to cleanup old jobs: {e}"),
            })?;
        tracing::info!(deleted_count = deleted, "Cleaned up old jobs");
        Ok(deleted)
    }

    /// Claim the oldest pending job whose type is in `job_types` and whose id
    /// is not in `exclude`, flipping it to `running` in the same statement
    /// (`FOR UPDATE SKIP LOCKED`, as [`JobQueue::dequeue`]).
    ///
    /// The drain timer (`drain_jobs`, operator decision D9) uses this instead
    /// of the trait's `dequeue` for two reasons, both about a run that must
    /// terminate:
    ///
    /// * a pending job of a type no handler is registered for (an
    ///   `embedding_generation` job on an instance whose embedding provider
    ///   may not write `claims.embedding`) would otherwise be dequeued at the
    ///   head of the queue on every iteration, and the run would never reach
    ///   the jobs behind it;
    /// * a job that failed and was put back to `pending` in this run is
    ///   excluded, so its retry waits for the next run instead of spinning.
    ///
    /// A pending row whose `run_after` (migration 261) is still in the future
    /// is not claimed either: it is waiting out its handler's backoff
    /// ([`Self::requeue_after`]). NULL is due now.
    ///
    /// # Errors
    /// `JobError::ProcessingFailed` on a database error, or when the claimed
    /// row cannot be parsed.
    #[instrument(skip(self))]
    pub async fn dequeue_of_types(
        &self,
        job_types: &[String],
        exclude: &[Uuid],
    ) -> Result<Option<Job>, JobError> {
        let row = JobRepository::claim_next_pending_of_types(&self.pool, job_types, exclude)
            .await
            .map_err(|e| JobError::ProcessingFailed {
                message: format!("Failed to dequeue job: {e}"),
            })?;
        row.map(job_from_row).transpose()
    }

    /// How many `pending` jobs have a type in `job_types`, an id not in
    /// `exclude`, and no `run_after` in the future: the work
    /// [`Self::dequeue_of_types`] would still hand out now. A row waiting out
    /// its backoff is not counted, so a run whose only leftover work is
    /// deferred retries has not run out of time.
    ///
    /// # Errors
    /// `JobError::ProcessingFailed` on a database error.
    #[instrument(skip(self))]
    pub async fn count_pending_of_types(
        &self,
        job_types: &[String],
        exclude: &[Uuid],
    ) -> Result<i64, JobError> {
        JobRepository::count_due_pending_of_types(&self.pool, job_types, exclude)
            .await
            .map_err(|e| JobError::ProcessingFailed {
                message: format!("Failed to count pending jobs: {e}"),
            })
    }

    /// The longest delay [`Self::requeue_after`] stores: 30 days. A handler's
    /// `backoff` is clamped to it, so an absurd custom value cannot overflow
    /// the database's interval arithmetic (which would abort the drain run
    /// with the job still `running`) and a job is never parked for ever.
    pub const MAX_REQUEUE_DELAY: std::time::Duration =
        std::time::Duration::from_secs(30 * 24 * 60 * 60);

    /// Put `job` back to `pending` after a retryable failure, not to be
    /// claimed before `delay` has passed: writes its `retry_count` and
    /// `error_message`, clears `started_at` and `completed_at`, and sets
    /// `run_after` (migration 261) to the database's `now() + delay`. Returns
    /// the stored `run_after`.
    ///
    /// The drain (`jobs_drain::drain` in `epigraph-api`) calls this with the
    /// handler's [`crate::JobHandler::backoff`], which the in-process worker
    /// loop honours by sleeping. The time is computed on the DATABASE clock
    /// because the claims compare it with the database's `now()`; a host
    /// clock ahead of or behind it would shorten or stretch the wait.
    /// `delay` is clamped to [`Self::MAX_REQUEUE_DELAY`].
    ///
    /// # Errors
    /// `JobError::ProcessingFailed` on a database error, or when no row has
    /// the job's id.
    #[instrument(skip(self, job), fields(job_id = %job.id, job_type = %job.job_type))]
    pub async fn requeue_after(
        &self,
        job: &Job,
        delay: std::time::Duration,
    ) -> Result<DateTime<Utc>, JobError> {
        let id: Uuid = job.id.into();
        let micros =
            i64::try_from(delay.min(Self::MAX_REQUEUE_DELAY).as_micros()).unwrap_or(i64::MAX);
        let run_after = JobRepository::requeue_after(
            &self.pool,
            id,
            job.retry_count as i32,
            job.error_message.as_deref(),
            micros,
        )
        .await
        .map_err(|e| JobError::ProcessingFailed {
            message: format!("Failed to requeue job: {e}"),
        })?;
        run_after.ok_or_else(|| JobError::ProcessingFailed {
            message: format!("Failed to requeue job {id}: no such row"),
        })
    }

    /// How many `pending` jobs there are of each type NOT in `job_types`: the
    /// work a drain registered for `job_types` will never claim (one
    /// `GROUP BY`). Types with no pending job are absent.
    ///
    /// # Errors
    /// `JobError::ProcessingFailed` on a database error.
    #[instrument(skip(self))]
    pub async fn count_pending_by_type_outside(
        &self,
        job_types: &[String],
    ) -> Result<std::collections::BTreeMap<String, i64>, JobError> {
        let rows = JobRepository::count_pending_by_type_outside(&self.pool, job_types)
            .await
            .map_err(|e| JobError::ProcessingFailed {
                message: format!("Failed to count pending jobs of unregistered types: {e}"),
            })?;
        Ok(rows.into_iter().collect())
    }

    /// Every privatization plan in `applying` or `reverting` that no `pending`
    /// or `running` apply or revert job names: a [`StrandedPlan`] (backlog
    /// e8c8dd03), ordered by plan id. One read; it writes nothing.
    ///
    /// The apply and revert jobs are one-attempt rows, so once the reaper
    /// fails one after [`MAX_CRASH_REDELIVERIES`] crash re-deliveries, or its
    /// handler fails on a fault that is not a refusal (a refusal sets the plan
    /// `failed` itself), the plan keeps its running state with nothing left to
    /// finish it. The dispatch writes the state flip and the job in one
    /// transaction, so a plan in a running state with no live job is never a
    /// dispatch in progress.
    ///
    /// A job names its plan in its payload (`EpiGraphJob`'s externally tagged
    /// `{"PrivatizationApply": {"plan_id": …}}` or `PrivatizationRevert`);
    /// the reseal job is keyed on a group and cannot strand a plan.
    ///
    /// # Errors
    /// `JobError::ProcessingFailed` on a database error.
    #[instrument(skip(self))]
    pub async fn stranded_privatization_plans(&self) -> Result<Vec<StrandedPlan>, JobError> {
        let rows = JobRepository::stranded_privatization_plans(
            &self.pool,
            crate::privatization::APPLY_JOB_TYPE,
            crate::privatization::REVERT_JOB_TYPE,
        )
        .await
        .map_err(|e| JobError::ProcessingFailed {
            message: format!("Failed to read stranded privatization plans: {e}"),
        })?;
        Ok(rows
            .into_iter()
            .map(|r| StrandedPlan {
                plan_id: r.plan_id,
                state: r.state,
                last_job_id: r.last_job_id,
                last_job_state: r.last_job_state,
                last_job_error: r.last_job_error,
            })
            .collect())
    }

    /// Set every `pending` job whose type is in `job_types` to `cancelled`,
    /// with `error_message = message`, and return how many of each type it
    /// cancelled (one `UPDATE`). Rows in any other state are untouched, so a
    /// job a run is executing, or one already finished, is never rewritten.
    ///
    /// The caller decides which types may be cancelled: `drain_jobs
    /// --cancel-pending` passes only types its run has NO handler for
    /// (`jobs_drain::drain_cancelling` refuses any other), so this never
    /// discards work the queue could still do.
    ///
    /// # Errors
    /// `JobError::ProcessingFailed` on a database error.
    #[instrument(skip(self, message))]
    pub async fn cancel_pending_of_types(
        &self,
        job_types: &[String],
        message: &str,
    ) -> Result<std::collections::BTreeMap<String, i64>, JobError> {
        let rows = JobRepository::cancel_pending_of_types(&self.pool, job_types, message)
            .await
            .map_err(|e| JobError::ProcessingFailed {
                message: format!("Failed to cancel pending jobs: {e}"),
            })?;
        Ok(rows.into_iter().collect())
    }

    /// The drain timer's reaper (`drain_jobs`, operator decision D9): reset
    /// every `running` row whose `started_at` is older than `stale_threshold`,
    /// COUNTING the reap as a used attempt, and fail the row outright once its
    /// attempts are used up.
    ///
    /// # Why a reap counts
    ///
    /// Under D9 the queue is drained by a oneshot unit that systemd kills after
    /// its start timeout. A job that needs longer than that is killed mid-run,
    /// left `running`, reset by a later run's reaper, re-run and killed again.
    /// [`Self::recover_stale_jobs`] resets without counting, so that loop never
    /// ends and starves the queue behind it on every cycle. Counting the reap
    /// bounds it by `max_retries`, like a handler error.
    ///
    /// The row that uses its last attempt here is set `failed` by the reaper
    /// itself, with an `error_message` that says why, rather than left `pending`
    /// for the runner's pre-check to fail without a word.
    ///
    /// # A one-attempt row (`max_retries <= 1`) is reset WITHOUT counting
    ///
    /// The row's own attempt budget decides, not a list of job types. A row
    /// enqueued with one attempt (`PrivatizationRepository::enqueue_job_conn`
    /// writes `max_retries = 1` for the privatization apply, revert and reseal
    /// jobs; the unseal's `embedding_generation` jobs get a retry budget since
    /// backlog 1320b4e3) is built around ONE attempt plus re-delivery: a worker
    /// that died mid-job is re-delivered, and the handler's own state check
    /// makes a re-delivery after its terminal write a no-op refusal. A counted
    /// reap would compute `0 + 1 >= 1` and fail such a job before its handler
    /// ever runs (a privatization plan left mid-flight). So those rows keep
    /// [`Self::recover_stale_jobs`]' behaviour.
    ///
    /// Deciding by the row means a new one-attempt enqueuer is covered without
    /// editing a list here.
    ///
    /// # A one-attempt row's re-deliveries are bounded by their own counter
    ///
    /// An uncounted reset bumps `jobs.redelivery_count` (migration 220) instead
    /// of `retry_count`, and the reap that would take it past
    /// [`MAX_CRASH_REDELIVERIES`] fails the row with
    /// [`REAPED_REDELIVERIES_SPENT_MESSAGE`]. Before that bound a one-attempt
    /// job killed on EVERY run was re-delivered on every run, for ever
    /// (backlog 1320b4e3). A privatization job failed this way leaves its plan
    /// in `applying` / `reverting`; the operator's recovery is the plan's abort.
    ///
    /// # A counted reset waits out its backoff
    ///
    /// A counted reap that puts the row back to `pending` is a retry like a
    /// handler error's, so the row gets the same not-before time the drain
    /// gives a failed attempt ([`Self::requeue_after`]): `run_after = now() +
    /// backoff(job_type, retry_count - 1)` on the database clock, clamped to
    /// [`Self::MAX_REQUEUE_DELAY`], in the reap's own transaction (backlog
    /// 000cca08). `backoff` is the caller's per-type lookup (the drain passes
    /// its runner's handler backoff, [`crate::default_backoff`] for a type it
    /// has no handler for). Before this the reset row was due at once, so the
    /// run that reaped a job killed mid-run handed it straight back out. An
    /// uncounted re-delivery of a one-attempt row and a row the reap fails get
    /// no not-before time: a re-delivery is not a retry, and a failed row is
    /// never claimed.
    ///
    /// # Errors
    /// `JobError::ProcessingFailed` on a database error or an invalid duration.
    #[instrument(skip(self, backoff))]
    pub async fn reap_stale_jobs_counting_attempts(
        &self,
        stale_threshold: std::time::Duration,
        backoff: &(dyn Fn(&str, u32) -> std::time::Duration + Send + Sync),
    ) -> Result<Vec<ReapedJob>, JobError> {
        let cutoff = Utc::now()
            - chrono::Duration::from_std(stale_threshold).map_err(|e| {
                JobError::ProcessingFailed {
                    message: format!("Invalid duration: {e}"),
                }
            })?;
        // The counted resets' not-before times: the retry this reap counted is
        // number `retry_count - 1` (0 = the first), as in the drain. An
        // uncounted re-delivery and a failed row get none.
        let run_after_micros = |r: &epigraph_db::repos::job::ReapedRow| {
            (r.state == "pending" && !r.one_attempt).then(|| {
                let attempt = u32::try_from(r.retry_count.saturating_sub(1)).unwrap_or(0);
                let delay = backoff(&r.job_type, attempt).min(Self::MAX_REQUEUE_DELAY);
                i64::try_from(delay.as_micros()).unwrap_or(i64::MAX)
            })
        };
        let rows = JobRepository::reap_stale_counting_attempts(
            &self.pool,
            cutoff,
            REAPED_SPENT_MESSAGE,
            MAX_CRASH_REDELIVERIES,
            REAPED_REDELIVERIES_SPENT_MESSAGE,
            &run_after_micros,
        )
        .await
        .map_err(|JobTxError { step, source }| JobError::ProcessingFailed {
            message: format!("Failed to reap stale jobs ({step}): {source}"),
        })?;

        let reaped: Vec<ReapedJob> = rows
            .into_iter()
            .map(|r| ReapedJob {
                id: r.id,
                job_type: r.job_type,
                failed: r.state == "failed",
                one_attempt: r.one_attempt,
            })
            .collect();
        if !reaped.is_empty() {
            tracing::warn!(
                reaped = reaped.len(),
                failed = reaped.iter().filter(|r| r.failed).count(),
                "Reaped stale running jobs"
            );
        }
        Ok(reaped)
    }

    /// Recover stale running jobs.
    ///
    /// Jobs that have been in `Running` state for too long may indicate
    /// crashed workers. This method resets them to `Pending` for retry.
    ///
    /// # Arguments
    ///
    /// * `stale_threshold` - Consider jobs running longer than this as stale
    ///
    /// # Returns
    ///
    /// The number of jobs recovered.
    #[instrument(skip(self))]
    pub async fn recover_stale_jobs(
        &self,
        stale_threshold: std::time::Duration,
    ) -> Result<u64, JobError> {
        let cutoff = Utc::now()
            - chrono::Duration::from_std(stale_threshold).map_err(|e| {
                JobError::ProcessingFailed {
                    message: format!("Invalid duration: {e}"),
                }
            })?;

        let recovered = JobRepository::recover_stale(&self.pool, cutoff)
            .await
            .map_err(|e| JobError::ProcessingFailed {
                message: format!("Failed to recover stale jobs: {e}"),
            })?;
        if recovered > 0 {
            tracing::warn!(recovered_count = recovered, "Recovered stale running jobs");
        }
        Ok(recovered)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ========================================================================
    // Unit Tests for Helper Functions
    // ========================================================================

    #[test]
    fn test_job_state_to_str() {
        assert_eq!(job_state_to_str(JobState::Pending), "pending");
        assert_eq!(job_state_to_str(JobState::Running), "running");
        assert_eq!(job_state_to_str(JobState::Completed), "completed");
        assert_eq!(job_state_to_str(JobState::Failed), "failed");
        assert_eq!(job_state_to_str(JobState::Cancelled), "cancelled");
    }

    #[test]
    fn test_job_state_round_trip() {
        // Verify that each state string maps back correctly
        for state in [
            JobState::Pending,
            JobState::Running,
            JobState::Completed,
            JobState::Failed,
            JobState::Cancelled,
        ] {
            let str_rep = job_state_to_str(state);
            let parsed = match str_rep {
                "pending" => JobState::Pending,
                "running" => JobState::Running,
                "completed" => JobState::Completed,
                "failed" => JobState::Failed,
                "cancelled" => JobState::Cancelled,
                _ => panic!("Unknown state string: {str_rep}"),
            };
            assert_eq!(state, parsed, "Round-trip failed for {state:?}");
        }
    }
}
