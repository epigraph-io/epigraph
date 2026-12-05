//! The belief recompute queue (migration 386): the claims whose cached belief
//! is owed a recompute, one APPEND-ONLY row per enqueue, inserted by triggers
//! on `mass_functions` and on belief-moving `edges`, and deleted by the
//! maintenance drain (`recompute_claim_belief --from-queue`).
//!
//! Every function here runs on a MAINTENANCE connection: the application role
//! holds no privilege on the queue (migration 386, section 4), so on an
//! application session each one fails with 42501. The drain's per-claim
//! transaction is, in order:
//!
//! 1. [`take_next`]: the claim of the oldest row queued at or before the run's
//!    start that no other transaction holds, then every row of that claim this
//!    transaction can see, each locked `FOR UPDATE SKIP LOCKED`;
//! 2. [`lock_claim_nowait`]: the claim's row, `FOR UPDATE NOWAIT`;
//! 3. [`lock_claim_rows`]: every visible row of the claim again, `FOR UPDATE`,
//!    waiting this time;
//! 4. the recompute, on the same transaction;
//! 5. [`dequeue`]: delete EXACTLY the rows step 3 locked, by id;
//! 6. commit.
//!
//! Why step 3: two workers can take ONE claim at once in step 1, each with
//! the rows the other had not locked yet (`SKIP LOCKED`). Only one of them
//! gets the claim in step 2; the other steps aside and rolls back. Re-taking
//! the rows after step 2, waiting for that rollback, gives the winner every
//! row, so the claim does not stay queued on its sibling's rows. The wait is
//! short and cannot deadlock: a transaction holds a queue row without the
//! claim's lock only between steps 1 and 2, and step 2 never waits.
//!
//! Why by id (migration 386, section 3): every row step 3 saw belongs to a
//! writer that had committed, so the recompute (later statements, later
//! snapshots) folds its change. A writer that commits after step 1 has a row
//! step 1 did not see; deleting by `claim_id` would delete it although the
//! recompute may have read the claim before that commit, and the change would
//! never be folded. By id, it stays queued for the next run.
//!
//! Why the claim lock never waits: liveness, not correctness. The recompute
//! locks the claim row `FOR UPDATE`, which waits behind any writer holding a
//! key-share lock on it (a BBA insert, through its foreign key).
//! [`ClaimLock::Busy`] lets the worker step aside instead: it rolls back,
//! leaving the rows queued for the next run.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::errors::DbError;

/// SQLSTATE `lock_not_available`: a `NOWAIT` lock (or a `lock_timeout`) found
/// the row held.
const LOCK_NOT_AVAILABLE: &str = "55P03";

/// One claim [`take_next`] took: the claim and the ids of its queue rows this
/// transaction holds, which are what [`dequeue`] deletes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Taken {
    pub claim_id: Uuid,
    pub row_ids: Vec<i64>,
}

/// Take the claim of the queue row with the oldest `enqueued_at` at or before
/// `run_start` that no other transaction holds and whose claim is not in
/// `skip`, and lock every row of that claim this transaction can see and no
/// other transaction holds; `None` when there is no such row.
///
/// The locked rows include any of the claim's rows committed after
/// `run_start`: they are visible, so their writers' changes are too, and the
/// one recompute covers them. The rows stay locked until the caller's
/// transaction ends, so a second drain skips them; writers never wait for
/// them (each enqueue inserts a row of its own). `skip` is the claims this run
/// already found busy or failing, so a run does not take them again.
///
/// # Errors
/// `DbError::QueryFailed` if a statement fails (42501 on a connection without
/// the maintenance grants).
pub async fn take_next(
    conn: &mut PgConnection,
    run_start: DateTime<Utc>,
    skip: &[Uuid],
) -> Result<Option<Taken>, DbError> {
    let first: Option<(i64, Uuid)> = sqlx::query_as(
        "SELECT id, claim_id FROM public.belief_recompute_queue \
          WHERE enqueued_at <= $1 AND claim_id <> ALL($2) \
          ORDER BY enqueued_at, id \
          LIMIT 1 \
          FOR UPDATE SKIP LOCKED",
    )
    .bind(run_start)
    .bind(skip)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|source| DbError::QueryFailed { source })?;
    let Some((_, claim_id)) = first else {
        return Ok(None);
    };
    // The row above is this transaction's already, so it is in this set.
    let row_ids: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM public.belief_recompute_queue \
          WHERE claim_id = $1 \
          ORDER BY id \
          FOR UPDATE SKIP LOCKED",
    )
    .bind(claim_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|source| DbError::QueryFailed { source })?;
    Ok(Some(Taken { claim_id, row_ids }))
}

/// What [`lock_claim_nowait`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimLock {
    /// The claim's row is locked by this transaction.
    Locked,
    /// No such claim (deleted since it was queued).
    Missing,
    /// Another transaction holds a lock on the row that conflicts with
    /// `FOR UPDATE`. The caller rolls back and leaves the claim's rows queued.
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

/// Lock every queue row of `claim_id` this transaction can see, `FOR UPDATE`,
/// waiting for any other holder, and return their ids. Call it after
/// [`lock_claim_nowait`] answered [`ClaimLock::Locked`] and before the
/// recompute: a sibling worker that took some of the claim's rows in
/// [`take_next`] holds them only until its own claim lock fails, so this wait
/// ends at that worker's rollback (see the module doc).
///
/// # Errors
/// `DbError::QueryFailed` if the statement fails.
pub async fn lock_claim_rows(conn: &mut PgConnection, claim_id: Uuid) -> Result<Vec<i64>, DbError> {
    sqlx::query_scalar(
        "SELECT id FROM public.belief_recompute_queue \
          WHERE claim_id = $1 \
          ORDER BY id \
          FOR UPDATE",
    )
    .bind(claim_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|source| DbError::QueryFailed { source })
}

/// Delete exactly the queue rows `taken` holds (by id, never by claim: see the
/// module doc). Returns the number of rows deleted. A row of the same claim
/// that another transaction queued after [`take_next`] stays queued.
///
/// # Errors
/// `DbError::QueryFailed` if the statement fails.
pub async fn dequeue(conn: &mut PgConnection, taken: &Taken) -> Result<u64, DbError> {
    let done = sqlx::query("DELETE FROM public.belief_recompute_queue WHERE id = ANY($1)")
        .bind(&taken.row_ids)
        .execute(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
    Ok(done.rows_affected())
}

/// The number of distinct claims with a row queued at or before `run_start`
/// (locked or not): the most a run started then could take.
///
/// # Errors
/// `DbError::QueryFailed` if the statement fails.
pub async fn queued_at_or_before(
    conn: &mut PgConnection,
    run_start: DateTime<Utc>,
) -> Result<i64, DbError> {
    sqlx::query_scalar(
        "SELECT count(DISTINCT claim_id) FROM public.belief_recompute_queue \
          WHERE enqueued_at <= $1",
    )
    .bind(run_start)
    .fetch_one(&mut *conn)
    .await
    .map_err(|source| DbError::QueryFailed { source })
}
