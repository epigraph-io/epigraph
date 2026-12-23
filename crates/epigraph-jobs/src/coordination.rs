//! Coordination primitives that keep the heavy nightly job (`cluster_graph`)
//! from stacking and grinding the database. (`theme_cluster_rebuild`, the
//! other one, ran the retired k-means theme prototype and is gone: backlog
//! a0ed0180.)
//!
//! Background: the cron fires ~60 s after *every* `epigraph-api` boot, the
//! queue had no dedup, and the runner has multiple workers — so each restart
//! could stack another full clustering run on top of one already in flight,
//! pegging CPU and saturating Postgres (incident 2026-05-29). These helpers
//! serialize runs and bound runaway queries.
//!
//! Two complementary mechanisms:
//! - [`run_serialized`] — a DB-wide advisory lock so at most one run of a
//!   given kind executes at a time, across workers AND processes.
//! - [`apply_job_connection_settings`] — a per-connection `statement_timeout`
//!   so a runaway query (or a backend orphaned by a hard-killed process)
//!   self-aborts instead of running for hours.

use crate::JobError;
use epigraph_db::repos::maintenance_lock;
use epigraph_db::DbError;
use sqlx::{Connection, PgConnection, PgPool};
use std::future::Future;
use std::time::Duration;

/// DB-wide advisory-lock key serializing concurrent `cluster_graph` runs.
///
/// Advisory-lock keys must be globally unique within the database. Keep this
/// distinct from any future key, and do not reuse `770_011`: it was the
/// retired `theme_cluster_rebuild` job's, and a process still running an old
/// build would take it.
pub const CLUSTER_GRAPH_LOCK_KEY: i64 = 770_010;

/// Run `body` while holding the DB-wide advisory lock `lock_key`.
///
/// - If the lock is already held by another session (another run in
///   progress), this skips: `body` is NOT executed and `Ok(None)` is
///   returned (skip-on-contention — redundant runs become cheap no-ops).
/// - Otherwise `body` runs while the lock is held, and the lock is ALWAYS
///   released afterwards — even if `body` returns `Err` — so it can never
///   leak onto a pooled connection.
///
/// The lock is held on a dedicated connection checked out from `pool`; the
/// `body` may use `pool` for its own work on other connections.
///
/// # Deployment requirement (session pinning)
/// This uses a *session-scoped* advisory lock held on an idle connection for
/// the whole run, so `pool` MUST connect directly to Postgres — NOT through a
/// transaction-mode pooler (e.g. PgBouncer `pool_mode = transaction`), where
/// `pg_advisory_lock`/`pg_advisory_unlock` could land on different backends
/// and the lock would silently become a no-op. The lock connection also sits
/// idle while `body` runs, so the database's `idle_session_timeout` must be
/// `0` (disabled) or comfortably exceed the longest run, or Postgres may reap
/// the session and release the lock early. Verified for the deployment DB on
/// 2026-05-30 (no pooler; `idle_session_timeout = 0`).
///
/// # Errors
/// Returns `JobError::ProcessingFailed` if acquiring the connection or
/// taking the lock fails, or whatever error `body` returns.
pub async fn run_serialized<T, Fut>(
    pool: &PgPool,
    lock_key: i64,
    body: Fut,
) -> Result<Option<T>, JobError>
where
    Fut: Future<Output = Result<T, JobError>>,
{
    let mut lock_conn = pool
        .acquire()
        .await
        .map_err(|e| JobError::ProcessingFailed {
            message: format!("advisory lock: failed to acquire connection: {e}"),
        })?;

    let acquired = maintenance_lock::try_take(&mut lock_conn, lock_key)
        .await
        .map_err(|e| JobError::ProcessingFailed {
            message: format!(
                "advisory lock: pg_try_advisory_lock({lock_key}) failed: {}",
                statement_error(e)
            ),
        })?;

    if !acquired {
        tracing::info!(lock_key, "advisory lock contended; skipping serialized run");
        return Ok(None);
    }

    // Run the body holding the lock, then release unconditionally.
    let result = body.await;

    let unlocked = maintenance_lock::release(&mut lock_conn, lock_key).await;

    if let Err(e) = unlocked {
        // Releasing failed (e.g. the connection died). Detach it from the
        // pool and close it so the session ends and Postgres drops the lock,
        // rather than returning a lock-holding connection to the pool.
        tracing::error!(
            lock_key,
            error = %statement_error(e),
            "failed to release advisory lock; closing connection to force release"
        );
        let raw: PgConnection = lock_conn.detach();
        let _ = raw.close().await;
    }

    result.map(Some)
}

/// The database error inside a lock statement's [`DbError`], so a failure reads
/// as the error itself, without the repo layer's "Query failed" prefix.
fn statement_error(e: DbError) -> String {
    match e {
        DbError::QueryFailed { source } => source.to_string(),
        other => other.to_string(),
    }
}

/// Apply the standard per-connection settings for the background job pool.
///
/// Sets `statement_timeout` so any single statement a clustering run issues
/// is bounded; this also makes a backend orphaned by a hard-killed process
/// self-abort instead of grinding indefinitely. Intended for use in the job
/// pool's `after_connect` hook so every connection the jobs use is bounded.
///
/// # Errors
/// Returns `sqlx::Error` if the `SET` fails.
pub async fn apply_job_connection_settings(
    conn: &mut PgConnection,
    statement_timeout: Duration,
) -> Result<(), sqlx::Error> {
    // One definition of the statement, in `epigraph_db::apply_statement_timeout`,
    // so this hook and `ScopedPoolOptions::statement_timeout` (which PR-15 added
    // so the job pool could be built through `ScopedPool` and keep its scrub)
    // are provably issuing the same `SET`.
    epigraph_db::apply_statement_timeout(conn, statement_timeout).await
}
