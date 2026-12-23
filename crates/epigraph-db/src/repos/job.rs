//! The SQL of the background job queue (`jobs`, migration 008), which
//! `epigraph_jobs::PostgresJobQueue` used to run inline (backlog c6a964f8).
//!
//! # What lives here and what does not
//!
//! Every statement the queue runs, verbatim: the enqueue upsert, the
//! `FOR UPDATE SKIP LOCKED` claims, the state reads and counts, the
//! unique-pending insert behind its advisory lock, the not-before requeue
//! (migration 261's `run_after`), the drain's cancel, the stranded
//! privatization plan read, and both stale-job reapers. The queue keeps the
//! POLICY: the `Job` type and its state parsing, the retry backoff, the reaper's
//! messages and bounds, and the error text a caller sees. Those are passed in as
//! parameters, so this module needs no type from `epigraph-jobs` (which depends
//! on this crate, not the other way round).
//!
//! # Pool and tenancy
//!
//! Every function takes the pool the queue was built on, or (the unique-pending
//! insert) a connection to the same place. Since operator
//! decision D9 that is the drain timer's maintenance pool, and migration 119's
//! `jobs_app` policy refuses an application session's INSERT into `jobs`.
//! `jobs` and `privatization_plans` carry no `visibility` or `owner_group_id`
//! column to filter on, so no function here takes a `Viewer`.
//!
//! # Errors
//!
//! Functions return the raw [`sqlx::Error`] (and the two multi-statement
//! transactions a [`JobTxError`] naming the step that failed), so the queue's
//! `"Failed to …: {e}"` messages are unchanged by the move.

use chrono::{DateTime, Utc};
use sqlx::{Connection, PgConnection, PgPool};
use uuid::Uuid;

/// One `jobs` row, in its stored spelling: `state` is the TEXT column
/// (`pending`, `running`, `completed`, `failed`, `cancelled`) and the counters
/// are `INT4`. The queue converts it to and from its `Job`.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct JobRow {
    pub id: Uuid,
    pub job_type: String,
    pub payload: serde_json::Value,
    pub state: String,
    pub retry_count: i32,
    pub max_retries: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
    pub error_message: Option<String>,
}

/// A failure inside one of the two multi-statement transactions
/// ([`JobRepository::insert_unless_pending_of_type`] and
/// [`JobRepository::reap_stale_counting_attempts`]): `step` names the
/// statement (`begin`, `lock`, `insert`, `reset`, `schedule the retries`,
/// `commit`).
#[derive(Debug)]
pub struct JobTxError {
    pub step: &'static str,
    pub source: sqlx::Error,
}

/// One privatization plan in a running state that no live apply or revert job
/// names: `(plan id, plan state, last job id, its state, its error)`. See
/// [`JobRepository::stranded_privatization_plans`].
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct StrandedPlanRow {
    pub plan_id: Uuid,
    pub state: String,
    pub last_job_id: Option<Uuid>,
    pub last_job_state: Option<String>,
    pub last_job_error: Option<String>,
}

/// One row the counting reaper touched: its id, type, NEW state
/// (`pending` or `failed`), whether it is a one-attempt row
/// (`max_retries <= 1`), and its NEW `retry_count`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReapedRow {
    pub id: Uuid,
    pub job_type: String,
    pub state: String,
    pub one_attempt: bool,
    pub retry_count: i32,
}

/// The `jobs` table's statements. See the module doc.
pub struct JobRepository;

/// The column list every row-returning statement selects, in [`JobRow`]'s
/// order.
macro_rules! job_columns {
    () => {
        "id, job_type, payload, state, retry_count, max_retries, \
         created_at, updated_at, started_at, completed_at, error_message"
    };
}

impl JobRepository {
    /// Insert `row`, or, when a row with its id exists, overwrite its state,
    /// `retry_count`, timestamps and `error_message` (a re-enqueue after a
    /// retry).
    ///
    /// # Errors
    /// The statement's error.
    pub async fn upsert(pool: &PgPool, row: &JobRow) -> Result<(), sqlx::Error> {
        sqlx::query(
            r"
            INSERT INTO jobs (
                id, job_type, payload, state, retry_count, max_retries,
                created_at, updated_at, started_at, completed_at, error_message
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
            ON CONFLICT (id) DO UPDATE SET
                state = EXCLUDED.state,
                retry_count = EXCLUDED.retry_count,
                updated_at = EXCLUDED.updated_at,
                started_at = EXCLUDED.started_at,
                completed_at = EXCLUDED.completed_at,
                error_message = EXCLUDED.error_message
            ",
        )
        .bind(row.id)
        .bind(&row.job_type)
        .bind(&row.payload)
        .bind(&row.state)
        .bind(row.retry_count)
        .bind(row.max_retries)
        .bind(row.created_at)
        .bind(row.updated_at)
        .bind(row.started_at)
        .bind(row.completed_at)
        .bind(&row.error_message)
        .execute(pool)
        .await?;
        Ok(())
    }

    /// Claim the oldest due `pending` row (`run_after` NULL or past) and flip
    /// it to `running` in the same statement, with `FOR UPDATE SKIP LOCKED`
    /// so concurrent workers never claim one row twice nor wait on each other.
    ///
    /// # Errors
    /// The statement's error.
    pub async fn claim_next_pending(pool: &PgPool) -> Result<Option<JobRow>, sqlx::Error> {
        sqlx::query_as::<_, JobRow>(
            r"
            WITH next_job AS (
                SELECT id
                FROM jobs
                WHERE state = 'pending'
                  AND (run_after IS NULL OR run_after <= now())
                ORDER BY created_at ASC
                LIMIT 1
                FOR UPDATE SKIP LOCKED
            )
            UPDATE jobs
            SET state = 'running',
                started_at = NOW(),
                updated_at = NOW()
            FROM next_job
            WHERE jobs.id = next_job.id
            RETURNING jobs.id, jobs.job_type, jobs.payload, jobs.state,
                      jobs.retry_count, jobs.max_retries, jobs.created_at,
                      jobs.updated_at, jobs.started_at, jobs.completed_at,
                      jobs.error_message
            ",
        )
        .fetch_optional(pool)
        .await
    }

    /// Overwrite the mutable fields of the row with `row.id`: state,
    /// `retry_count`, `updated_at`, `started_at`, `completed_at`,
    /// `error_message`. Returns the number of rows written (0 when no row has
    /// the id).
    ///
    /// # Errors
    /// The statement's error.
    pub async fn update(pool: &PgPool, row: &JobRow) -> Result<u64, sqlx::Error> {
        Ok(sqlx::query(
            r"
            UPDATE jobs
            SET state = $2,
                retry_count = $3,
                updated_at = $4,
                started_at = $5,
                completed_at = $6,
                error_message = $7
            WHERE id = $1
            ",
        )
        .bind(row.id)
        .bind(&row.state)
        .bind(row.retry_count)
        .bind(row.updated_at)
        .bind(row.started_at)
        .bind(row.completed_at)
        .bind(&row.error_message)
        .execute(pool)
        .await?
        .rows_affected())
    }

    /// The row with `id`, if any.
    ///
    /// # Errors
    /// The statement's error.
    pub async fn get(pool: &PgPool, id: Uuid) -> Result<Option<JobRow>, sqlx::Error> {
        sqlx::query_as::<_, JobRow>(concat!(
            "SELECT ",
            job_columns!(),
            " FROM jobs WHERE id = $1"
        ))
        .bind(id)
        .fetch_optional(pool)
        .await
    }

    /// Every row in `state`, oldest first. Does not lock.
    ///
    /// # Errors
    /// The statement's error.
    pub async fn by_state(pool: &PgPool, state: &str) -> Result<Vec<JobRow>, sqlx::Error> {
        sqlx::query_as::<_, JobRow>(concat!(
            "SELECT ",
            job_columns!(),
            " FROM jobs WHERE state = $1 ORDER BY created_at ASC"
        ))
        .bind(state)
        .fetch_all(pool)
        .await
    }

    /// How many rows are in `state`.
    ///
    /// # Errors
    /// The statement's error.
    pub async fn count_by_state(pool: &PgPool, state: &str) -> Result<i64, sqlx::Error> {
        sqlx::query_scalar("SELECT COUNT(*) as count FROM jobs WHERE state = $1")
            .bind(state)
            .fetch_one(pool)
            .await
    }

    /// Insert `row` unless a row of the same `job_type` is already `pending`,
    /// in ONE transaction that first takes
    /// `pg_advisory_xact_lock(hashtext(lock_class), hashtext(job_type))` as
    /// its own statement. Returns whether it inserted.
    ///
    /// The lock is a separate statement on purpose: under READ COMMITTED each
    /// statement takes a fresh snapshot, so the guarded INSERT's snapshot is
    /// taken after the lock wait and sees a row a concurrent caller committed
    /// while this one waited. Folded into the INSERT, the lock would be taken
    /// inside a snapshot that predates the wait and two callers could both
    /// insert. (`epigraph_jobs::PostgresJobQueue::enqueue_unique_pending`
    /// documents the rest of the contract.) `conn` must not be inside a
    /// transaction: the lock would then be held to the end of that one.
    ///
    /// # Errors
    /// A [`JobTxError`] naming the step (`begin`, `lock`, `insert`, `commit`).
    pub async fn insert_unless_pending_of_type(
        conn: &mut PgConnection,
        row: &JobRow,
        lock_class: &str,
    ) -> Result<bool, JobTxError> {
        let at = |step: &'static str| move |source: sqlx::Error| JobTxError { step, source };
        let mut tx = conn.begin().await.map_err(at("begin"))?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))")
            .bind(lock_class)
            .bind(&row.job_type)
            .execute(&mut *tx)
            .await
            .map_err(at("lock"))?;
        let inserted = sqlx::query(
            r"
            INSERT INTO jobs (
                id, job_type, payload, state, retry_count, max_retries,
                created_at, updated_at, started_at, completed_at, error_message
            )
            SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11
            WHERE NOT EXISTS (
                SELECT 1 FROM jobs WHERE job_type = $2 AND state = 'pending'
            )
            ",
        )
        .bind(row.id)
        .bind(&row.job_type)
        .bind(&row.payload)
        .bind(&row.state)
        .bind(row.retry_count)
        .bind(row.max_retries)
        .bind(row.created_at)
        .bind(row.updated_at)
        .bind(row.started_at)
        .bind(row.completed_at)
        .bind(&row.error_message)
        .execute(&mut *tx)
        .await
        .map_err(at("insert"))?
        .rows_affected();
        tx.commit().await.map_err(at("commit"))?;
        Ok(inserted > 0)
    }

    /// Delete every `completed` or `failed` row whose `completed_at` is before
    /// `cutoff`. Returns how many it deleted.
    ///
    /// # Errors
    /// The statement's error.
    pub async fn delete_finished_before(
        pool: &PgPool,
        cutoff: DateTime<Utc>,
    ) -> Result<u64, sqlx::Error> {
        Ok(sqlx::query(
            r"
            DELETE FROM jobs
            WHERE state IN ('completed', 'failed')
              AND completed_at < $1
            ",
        )
        .bind(cutoff)
        .execute(pool)
        .await?
        .rows_affected())
    }

    /// Claim the oldest due `pending` row whose type is in `job_types` and
    /// whose id is not in `exclude`, flipping it to `running` in the same
    /// statement (`FOR UPDATE SKIP LOCKED`, as [`Self::claim_next_pending`]).
    ///
    /// # Errors
    /// The statement's error.
    pub async fn claim_next_pending_of_types(
        pool: &PgPool,
        job_types: &[String],
        exclude: &[Uuid],
    ) -> Result<Option<JobRow>, sqlx::Error> {
        sqlx::query_as::<_, JobRow>(
            r"
            WITH next_job AS (
                SELECT id
                FROM jobs
                WHERE state = 'pending'
                  AND job_type = ANY($1)
                  AND NOT (id = ANY($2))
                  AND (run_after IS NULL OR run_after <= now())
                ORDER BY created_at ASC
                LIMIT 1
                FOR UPDATE SKIP LOCKED
            )
            UPDATE jobs
            SET state = 'running',
                started_at = NOW(),
                updated_at = NOW()
            FROM next_job
            WHERE jobs.id = next_job.id
            RETURNING jobs.id, jobs.job_type, jobs.payload, jobs.state,
                      jobs.retry_count, jobs.max_retries, jobs.created_at,
                      jobs.updated_at, jobs.started_at, jobs.completed_at,
                      jobs.error_message
            ",
        )
        .bind(job_types)
        .bind(exclude)
        .fetch_optional(pool)
        .await
    }

    /// How many due `pending` rows have a type in `job_types` and an id not in
    /// `exclude`: what [`Self::claim_next_pending_of_types`] would still hand
    /// out now. A row waiting out its `run_after` is not counted.
    ///
    /// # Errors
    /// The statement's error.
    pub async fn count_due_pending_of_types(
        pool: &PgPool,
        job_types: &[String],
        exclude: &[Uuid],
    ) -> Result<i64, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT count(*) FROM jobs \
              WHERE state = 'pending' AND job_type = ANY($1) AND NOT (id = ANY($2)) \
                AND (run_after IS NULL OR run_after <= now())",
        )
        .bind(job_types)
        .bind(exclude)
        .fetch_one(pool)
        .await
    }

    /// Put row `id` back to `pending` with `retry_count` and `error_message`,
    /// clear `started_at` and `completed_at`, and set `run_after` to the
    /// DATABASE clock's `now()` plus `delay_micros`. Returns the stored
    /// `run_after`, or `None` when no row has the id. The caller clamps the
    /// delay.
    ///
    /// # Errors
    /// The statement's error.
    pub async fn requeue_after(
        pool: &PgPool,
        id: Uuid,
        retry_count: i32,
        error_message: Option<&str>,
        delay_micros: i64,
    ) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
        sqlx::query_scalar(
            r"
            UPDATE jobs
               SET state = 'pending',
                   retry_count = $2,
                   error_message = $3,
                   started_at = NULL,
                   completed_at = NULL,
                   updated_at = now(),
                   run_after = now() + make_interval(secs => $4::double precision / 1000000)
             WHERE id = $1
            RETURNING run_after
            ",
        )
        .bind(id)
        .bind(retry_count)
        .bind(error_message)
        .bind(delay_micros)
        .fetch_optional(pool)
        .await
    }

    /// `(job_type, count)` of the `pending` rows of every type NOT in
    /// `job_types` (one `GROUP BY`). Types with no pending row are absent.
    ///
    /// # Errors
    /// The statement's error.
    pub async fn count_pending_by_type_outside(
        pool: &PgPool,
        job_types: &[String],
    ) -> Result<Vec<(String, i64)>, sqlx::Error> {
        sqlx::query_as(
            "SELECT job_type, count(*) FROM jobs \
              WHERE state = 'pending' AND NOT (job_type = ANY($1)) \
              GROUP BY job_type",
        )
        .bind(job_types)
        .fetch_all(pool)
        .await
    }

    /// Every privatization plan in `applying` or `reverting` that no `pending`
    /// or `running` job of type `apply_job_type` or `revert_job_type` names,
    /// with the newest such job naming it (if any), ordered by plan id. One
    /// read.
    ///
    /// A job names its plan in its payload: `EpiGraphJob`'s externally tagged
    /// `{"PrivatizationApply": {"plan_id": …}}` or `PrivatizationRevert`.
    ///
    /// # Errors
    /// The statement's error.
    pub async fn stranded_privatization_plans(
        pool: &PgPool,
        apply_job_type: &str,
        revert_job_type: &str,
    ) -> Result<Vec<StrandedPlanRow>, sqlx::Error> {
        sqlx::query_as::<_, StrandedPlanRow>(
            "WITH named AS ( \
                    SELECT j.id, j.state, j.error_message, j.created_at, \
                           COALESCE(j.payload -> 'PrivatizationApply' ->> 'plan_id', \
                                    j.payload -> 'PrivatizationRevert' ->> 'plan_id') AS plan_id \
                      FROM jobs j \
                     WHERE j.job_type IN ($1, $2) \
                 ) \
                 SELECT p.id AS plan_id, p.state::text AS state, last.id AS last_job_id, \
                        last.state AS last_job_state, last.error_message AS last_job_error \
                   FROM privatization_plans p \
                   LEFT JOIN LATERAL ( \
                        SELECT n.id, n.state, n.error_message FROM named n \
                         WHERE n.plan_id = p.id::text \
                         ORDER BY n.created_at DESC, n.id DESC LIMIT 1 \
                   ) last ON true \
                  WHERE p.state IN ('applying', 'reverting') \
                    AND NOT EXISTS (SELECT 1 FROM named n \
                                     WHERE n.plan_id = p.id::text \
                                       AND n.state IN ('pending', 'running')) \
                  ORDER BY p.id",
        )
        .bind(apply_job_type)
        .bind(revert_job_type)
        .fetch_all(pool)
        .await
    }

    /// Set every `pending` row whose type is in `job_types` to `cancelled`
    /// with `error_message = message`, and return `(job_type, count)` of what
    /// it cancelled (one `UPDATE`). Rows in any other state are untouched.
    ///
    /// # Errors
    /// The statement's error.
    pub async fn cancel_pending_of_types(
        pool: &PgPool,
        job_types: &[String],
        message: &str,
    ) -> Result<Vec<(String, i64)>, sqlx::Error> {
        sqlx::query_as(
            "WITH cancelled AS ( \
                UPDATE jobs \
                   SET state = 'cancelled', error_message = $2, \
                       updated_at = now(), completed_at = now() \
                 WHERE state = 'pending' AND job_type = ANY($1) \
                RETURNING job_type \
             ) \
             SELECT job_type, count(*) FROM cancelled GROUP BY job_type",
        )
        .bind(job_types)
        .bind(message)
        .fetch_all(pool)
        .await
    }

    /// The counting reaper's two statements, in ONE transaction. First every
    /// `running` row whose `started_at` is before `cutoff` is reset:
    ///
    /// * a counted row (`max_retries > 1`) gets `retry_count + 1`, and is
    ///   `failed` with `spent_message` once that reaches `max_retries`;
    /// * a one-attempt row gets `redelivery_count + 1` instead, and is
    ///   `failed` with `redeliveries_spent_message` once that would pass
    ///   `max_redeliveries`;
    /// * every other reset row goes back to `pending` with `started_at`
    ///   cleared.
    ///
    /// Then each reset row for which `run_after_micros` answers `Some(micros)`
    /// gets `run_after = now() + micros` on the database clock. The caller
    /// decides which rows are retries and their backoff.
    ///
    /// # Errors
    /// A [`JobTxError`] naming the step (`begin`, `reset`,
    /// `schedule the retries`, `commit`).
    pub async fn reap_stale_counting_attempts(
        pool: &PgPool,
        cutoff: DateTime<Utc>,
        spent_message: &str,
        max_redeliveries: i32,
        redeliveries_spent_message: &str,
        run_after_micros: &(dyn Fn(&ReapedRow) -> Option<i64> + Send + Sync),
    ) -> Result<Vec<ReapedRow>, JobTxError> {
        let at = |step: &'static str| move |source: sqlx::Error| JobTxError { step, source };
        let mut tx = pool.begin().await.map_err(at("begin"))?;
        let rows: Vec<(Uuid, String, String, bool, i32)> = sqlx::query_as(
            r"
            WITH stale AS (
                SELECT id,
                       max_retries > 1 AS counted,
                       CASE WHEN max_retries > 1 THEN retry_count + 1 >= max_retries
                            ELSE redelivery_count + 1 > $3 END AS spent
                  FROM jobs
                 WHERE state = 'running' AND started_at < $1
                 FOR UPDATE SKIP LOCKED
            )
            UPDATE jobs j
               SET retry_count      = CASE WHEN s.counted THEN j.retry_count + 1
                                           ELSE j.retry_count END,
                   redelivery_count = CASE WHEN s.counted OR s.spent THEN j.redelivery_count
                                           ELSE j.redelivery_count + 1 END,
                   state            = CASE WHEN s.spent THEN 'failed' ELSE 'pending' END,
                   started_at       = CASE WHEN s.spent THEN j.started_at ELSE NULL END,
                   completed_at     = CASE WHEN s.spent THEN NOW() ELSE j.completed_at END,
                   error_message    = CASE WHEN NOT s.spent THEN j.error_message
                                           WHEN s.counted THEN $2
                                           ELSE $4 END,
                   updated_at       = NOW()
              FROM stale s
             WHERE j.id = s.id
            RETURNING j.id, j.job_type, j.state, NOT s.counted, j.retry_count
            ",
        )
        .bind(cutoff)
        .bind(spent_message)
        .bind(max_redeliveries)
        .bind(redeliveries_spent_message)
        .fetch_all(&mut *tx)
        .await
        .map_err(at("reset"))?;
        let rows: Vec<ReapedRow> = rows
            .into_iter()
            .map(
                |(id, job_type, state, one_attempt, retry_count)| ReapedRow {
                    id,
                    job_type,
                    state,
                    one_attempt,
                    retry_count,
                },
            )
            .collect();

        let (due_ids, due_micros): (Vec<Uuid>, Vec<i64>) = rows
            .iter()
            .filter_map(|r| run_after_micros(r).map(|m| (r.id, m)))
            .unzip();
        if !due_ids.is_empty() {
            sqlx::query(
                r"
                UPDATE jobs j
                   SET run_after = now() + make_interval(secs => d.micros::double precision / 1000000)
                  FROM unnest($1::uuid[], $2::bigint[]) AS d(id, micros)
                 WHERE j.id = d.id
                ",
            )
            .bind(&due_ids)
            .bind(&due_micros)
            .execute(&mut *tx)
            .await
            .map_err(at("schedule the retries"))?;
        }
        tx.commit().await.map_err(at("commit"))?;
        Ok(rows)
    }

    /// The uncounted reaper: put every `running` row whose `started_at` is
    /// before `cutoff` back to `pending` with `started_at` cleared. Returns
    /// how many it reset.
    ///
    /// # Errors
    /// The statement's error.
    pub async fn recover_stale(pool: &PgPool, cutoff: DateTime<Utc>) -> Result<u64, sqlx::Error> {
        Ok(sqlx::query(
            r"
            UPDATE jobs
            SET state = 'pending',
                started_at = NULL,
                updated_at = NOW()
            WHERE state = 'running'
              AND started_at < $1
            ",
        )
        .bind(cutoff)
        .execute(pool)
        .await?
        .rows_affected())
    }
}
