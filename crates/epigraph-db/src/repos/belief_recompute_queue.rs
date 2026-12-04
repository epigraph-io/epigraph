//! The belief recompute queue (migration 386): the claims whose cached belief
//! is owed a recompute, queued by triggers on `mass_functions` and on
//! belief-moving `edges`, and dequeued by the maintenance drain
//! (`recompute_claim_belief --from-queue`).
//!
//! Every function here runs on a MAINTENANCE connection: the application role
//! holds no privilege on the queue (migration 386, section 4), so on an
//! application session each one fails with 42501. The drain's per-claim
//! transaction is, in order:
//!
//! 1. [`take_next`]: the oldest row queued at or before the run's start that
//!    no other transaction holds, locked `FOR UPDATE SKIP LOCKED`;
//! 2. [`lock_claim_nowait`]: the claim's row, `FOR UPDATE NOWAIT`;
//! 3. the recompute, on the same transaction;
//! 4. [`dequeue`]: delete the row, only while it is still queued at or before
//!    the run's start;
//! 5. commit.
//!
//! Why the claim lock never waits: a writer that inserts a BBA of the claim
//! holds a key-share lock on the claim's row (the foreign key) and then waits,
//! in its enqueue trigger, for the queue row the drain holds. A drain waiting
//! for the claim row would complete a deadlock. [`ClaimLock::Busy`] lets the
//! drain step aside instead: it rolls back, leaving the row queued for the
//! next run, and the writer proceeds.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::errors::DbError;

/// SQLSTATE `lock_not_available`: a `NOWAIT` lock (or a `lock_timeout`) found
/// the row held.
const LOCK_NOT_AVAILABLE: &str = "55P03";

/// Lock and return the queued claim with the oldest `enqueued_at` at or before
/// `run_start` that no other transaction holds and that is not in `skip`, or
/// `None` when there is none.
///
/// The row stays locked until the caller's transaction ends, so a writer that
/// re-queues the claim meanwhile waits for it (migration 386, section 3).
/// `skip` is the claims this run already found busy or failing, so a run does
/// not take them again.
///
/// # Errors
/// `DbError::QueryFailed` if the statement fails (42501 on a connection
/// without the maintenance grants).
pub async fn take_next(
    conn: &mut PgConnection,
    run_start: DateTime<Utc>,
    skip: &[Uuid],
) -> Result<Option<Uuid>, DbError> {
    sqlx::query_scalar(
        "SELECT claim_id FROM public.belief_recompute_queue \
          WHERE enqueued_at <= $1 AND claim_id <> ALL($2) \
          ORDER BY enqueued_at, claim_id \
          LIMIT 1 \
          FOR UPDATE SKIP LOCKED",
    )
    .bind(run_start)
    .bind(skip)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|source| DbError::QueryFailed { source })
}

/// What [`lock_claim_nowait`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimLock {
    /// The claim's row is locked by this transaction.
    Locked,
    /// No such claim (deleted since it was queued).
    Missing,
    /// Another transaction holds a lock on the row that conflicts with
    /// `FOR UPDATE`. The caller rolls back and leaves the claim queued.
    Busy,
}

/// Lock `claim_id`'s `claims` row `FOR UPDATE NOWAIT`.
///
/// A conflicting lock answers [`ClaimLock::Busy`] at once; the transaction is
/// then aborted (as any failed statement aborts it) and the caller must roll
/// it back.
///
/// # Errors
/// `DbError::QueryFailed` for any other failure.
pub async fn lock_claim_nowait(
    conn: &mut PgConnection,
    claim_id: Uuid,
) -> Result<ClaimLock, DbError> {
    let locked: Result<Option<Uuid>, sqlx::Error> =
        sqlx::query_scalar("SELECT id FROM public.claims WHERE id = $1 FOR UPDATE NOWAIT")
            .bind(claim_id)
            .fetch_optional(&mut *conn)
            .await;
    match locked {
        Ok(Some(_)) => Ok(ClaimLock::Locked),
        Ok(None) => Ok(ClaimLock::Missing),
        Err(e)
            if e.as_database_error().and_then(|d| d.code()).as_deref()
                == Some(LOCK_NOT_AVAILABLE) =>
        {
            Ok(ClaimLock::Busy)
        }
        Err(source) => Err(DbError::QueryFailed { source }),
    }
}

/// Delete `claim_id`'s queue row if it was last queued at or before
/// `run_start`. Returns whether a row was deleted: `false` when the claim was
/// re-queued after the run began, which leaves it for the next run.
///
/// # Errors
/// `DbError::QueryFailed` if the statement fails.
pub async fn dequeue(
    conn: &mut PgConnection,
    claim_id: Uuid,
    run_start: DateTime<Utc>,
) -> Result<bool, DbError> {
    let done = sqlx::query(
        "DELETE FROM public.belief_recompute_queue \
          WHERE claim_id = $1 AND enqueued_at <= $2",
    )
    .bind(claim_id)
    .bind(run_start)
    .execute(&mut *conn)
    .await
    .map_err(|source| DbError::QueryFailed { source })?;
    Ok(done.rows_affected() > 0)
}

/// The number of claims queued at or before `run_start` (locked or not): the
/// most a run started then could dequeue.
///
/// # Errors
/// `DbError::QueryFailed` if the statement fails.
pub async fn queued_at_or_before(
    conn: &mut PgConnection,
    run_start: DateTime<Utc>,
) -> Result<i64, DbError> {
    sqlx::query_scalar("SELECT count(*) FROM public.belief_recompute_queue WHERE enqueued_at <= $1")
        .bind(run_start)
        .fetch_one(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })
}
