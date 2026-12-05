//! The per-claim write behind the `recompute_claim_belief` binary, and the
//! wave-file record that makes a run of it reversible.
//!
//! With `--snapshot <wave file>` every claim whose cache the recompute changes
//! gets a [`WaveRecord`](crate::belief_cache::WaveRecord): the cache the run
//! found (`before`) and the cache it left (`written`). That is the file
//! `restore_belief_cache --from` reads, so the run can be rolled back by
//! compare-and-swap: a claim is put back only where it still holds exactly
//! what the run wrote (R-176: the calibration recompute is applied "sliced
//! with before/after snapshots").
//!
//! What the record covers: the seven `claims` cache columns
//! ([`CacheColumns`]), which are everything the owner-frame recompute writes
//! (`MassFunctionRepository::update_claim_belief` and
//! `update_claim_classification`; for a foreign public claim, the
//! `epigraph_foreign_belief_cache` definer writes the same columns, plus an
//! aggregate audit row a restore leaves in place). `claims.updated_at` is
//! bumped by the write and not put back. Edge-factor BBAs other claims wired
//! from a recomputed value are the follow-up re-wire's, as for every wave
//! (`restore_belief_cache`'s downstream list).
//!
//! [`drain_one`] is the same per-claim write for the binary's `--from-queue`
//! mode: one claim of the belief recompute queue (migration 386), its rows
//! taken, the claim recomputed and recorded, and exactly the taken rows
//! dequeued, in one transaction.

use sqlx::PgPool;
use uuid::Uuid;

use crate::belief_cache::{read_cache_columns, CacheColumns};
use crate::recompute_betp::{lock_cache, WaveLog};

/// What one claim's recompute did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClaimRecompute {
    /// The claim has an owner frame with input, so its cache was recomputed
    /// (the binary's `claims_recomputed`). `false`: no input, a compound, or
    /// template-only rows; the cache was left as it was unless `vacated`.
    pub recomputed: bool,
    /// The claim had no owner frame because its last cache-owning BBA was
    /// retracted, and its cache took the explicit vacuous value (ruling R-80,
    /// `epigraph_engine::bba_retract::vacate_if_last_owner_input_retracted`,
    /// backlog 8b3401d2). Never with `recomputed`; never for a cache that
    /// already held the vacuous value.
    pub vacated: bool,
    /// The cache columns differ from what the run found; with a wave log, the
    /// change was recorded before it committed.
    pub changed: bool,
}

/// Why one claim's recompute failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimRecomputeError {
    /// A database read, fold or write failed; nothing of this claim committed.
    Claim(String),
    /// The wave file could not be written. Nothing of this claim committed,
    /// and a later claim's record would most likely fail the same way, so a
    /// caller stops the run.
    Record(String),
}

impl std::fmt::Display for ClaimRecomputeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Claim(e) => f.write_str(e),
            Self::Record(e) => write!(f, "wave file not written, claim left unwritten: {e}"),
        }
    }
}

impl std::error::Error for ClaimRecomputeError {}

/// Recompute `claim_id`'s cached belief from its owner frame
/// (`edge_factor::recompute_claim_cached_belief`) in ONE transaction:
/// lock the claim's row, read its cache, recompute (or, for a claim with no
/// owner frame whose last cache-owning BBA was retracted, vacate:
/// [`ClaimRecompute::vacated`]), read the cache back and, when it changed and
/// `log` is given, append and sync the `{before, written}` record, then
/// commit.
///
/// The record names the value the write produced, so it is taken after the
/// `UPDATE` and before the `COMMIT`: a write whose record cannot be written is
/// rolled back ([`ClaimRecomputeError::Record`]), so every committed write has
/// a record. The row lock keeps `before` exact: no other writer can change the
/// cache between the read and the write. A commit that fails after its record
/// was written leaves a record of a write that never landed, which a restore
/// reports `already_restored` and does not touch.
///
/// # Errors
/// See [`ClaimRecomputeError`]; the transaction is rolled back in both cases.
pub async fn recompute_claim_recorded(
    pool: &PgPool,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
    log: Option<&WaveLog>,
) -> Result<ClaimRecompute, ClaimRecomputeError> {
    use ClaimRecomputeError::Claim;
    let mut tx = pool.begin().await.map_err(|e| Claim(e.to_string()))?;
    let outcome = recompute_claim_recorded_in(&mut tx, viewer, claim_id, log).await?;
    tx.commit()
        .await
        .map_err(|e| Claim(format!("commit: {e}")))?;
    Ok(outcome)
}

/// The body of [`recompute_claim_recorded`] on a transaction the caller owns
/// and commits: lock the claim's row (waiting for it), read its cache,
/// recompute, read the cache back and, when it changed and `log` is given,
/// append and sync the record. The caller commits only on `Ok`, so a write
/// whose record failed is never committed.
///
/// # Errors
/// See [`ClaimRecomputeError`]; the caller rolls the transaction back.
pub async fn recompute_claim_recorded_in(
    tx: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
    log: Option<&WaveLog>,
) -> Result<ClaimRecompute, ClaimRecomputeError> {
    use ClaimRecomputeError::{Claim, Record};
    let Some(before) = lock_cache(&mut *tx, claim_id).await.map_err(Claim)? else {
        return Ok(ClaimRecompute {
            recomputed: false,
            vacated: false,
            changed: false,
        });
    };
    let recomputed =
        epigraph_engine::edge_factor::recompute_claim_cached_belief(&mut *tx, viewer, claim_id)
            .await
            .map_err(Claim)?;
    // A claim left alone for want of an owner frame, because its last
    // cache-owning BBA was retracted, gets the R-80 vacate here: inside this
    // transaction and before the cache is read back, so the record below
    // carries it (`before` the retracted fold, `written` the vacuous value).
    let vacated = !recomputed
        && epigraph_engine::bba_retract::vacate_if_last_owner_input_retracted(
            &mut *tx, viewer, claim_id,
        )
        .await
        .map_err(Claim)?;
    let after: CacheColumns = read_cache_columns(&mut *tx, &[claim_id])
        .await
        .map_err(|e| Claim(format!("read cache: {e}")))?
        .remove(&claim_id)
        .ok_or_else(|| {
            Claim(format!(
                "claim {claim_id} vanished inside its own transaction"
            ))
        })?;
    let changed = after != before;
    if changed {
        if let Some(log) = log {
            log.record_claim(claim_id, before, after).map_err(Record)?;
        }
    }
    Ok(ClaimRecompute {
        recomputed,
        vacated,
        changed,
    })
}

/// What one [`drain_one`] step did with the queue (migration 386).
#[derive(Debug)]
pub enum DrainStep {
    /// No claim is queued at or before the run's start that this run may
    /// take: every such row is held by another transaction, or in `skip`.
    Empty,
    /// The claim was recomputed (as [`recompute_claim_recorded`]) and the
    /// `rows` queue rows taken for it deleted in the same transaction. A row
    /// of the claim queued by a writer that committed after they were taken
    /// stays queued for the next run.
    Recomputed {
        claim_id: Uuid,
        outcome: ClaimRecompute,
        rows: u64,
    },
    /// The claim no longer exists; the rows taken for it were deleted.
    Gone { claim_id: Uuid, rows: u64 },
    /// Another transaction holds a lock on the claim's row (a writer of one of
    /// its BBAs, typically). Nothing was written; the rows stay queued. The
    /// caller does not take the claim again in this run.
    Busy { claim_id: Uuid },
    /// The recompute failed; nothing of this claim was committed and its rows
    /// stay queued. The caller does not take it again in this run, and stops
    /// the run on [`ClaimRecomputeError::Record`].
    Failed {
        claim_id: Uuid,
        error: ClaimRecomputeError,
    },
}

/// Take one queued claim and recompute it, in ONE transaction: the claim of
/// the oldest row queued at or before `run_start` that no other transaction
/// holds and whose claim is not in `skip`, with every visible row of that
/// claim (`FOR UPDATE SKIP LOCKED`), the claim's row `FOR UPDATE NOWAIT`,
/// every visible row of the claim again (`FOR UPDATE`, waiting for a sibling
/// worker that took some of them to step aside), the recompute and its record
/// ([`recompute_claim_recorded_in`]), then the delete of exactly the rows
/// taken, by id, then commit
/// (`epigraph_db::repos::belief_recompute_queue` says why by id).
///
/// The claim lock never waits ([`DrainStep::Busy`]): a worker steps aside
/// from a claim a writer holds instead of waiting behind it.
///
/// # Errors
/// A string when the transaction cannot be opened, the queue cannot be read,
/// or the commit fails: a fault of the run, not of one claim.
pub async fn drain_one(
    pool: &PgPool,
    viewer: &epigraph_db::visibility::Viewer,
    run_start: chrono::DateTime<chrono::Utc>,
    skip: &[Uuid],
    log: Option<&WaveLog>,
) -> Result<DrainStep, String> {
    use epigraph_db::repos::belief_recompute_queue as queue;
    let mut tx = pool.begin().await.map_err(|e| format!("begin: {e}"))?;
    let Some(taken) = queue::take_next(&mut tx, run_start, skip)
        .await
        .map_err(|e| format!("take a queued claim: {e}"))?
    else {
        return Ok(DrainStep::Empty);
    };
    let claim_id = taken.claim_id;
    match queue::lock_claim_nowait(&mut tx, claim_id)
        .await
        .map_err(|e| format!("lock claim {claim_id}: {e}"))?
    {
        queue::ClaimLock::Busy => {
            tx.rollback().await.map_err(|e| format!("rollback: {e}"))?;
            return Ok(DrainStep::Busy { claim_id });
        }
        queue::ClaimLock::Missing => {
            let rows = queue::dequeue(&mut tx, &taken)
                .await
                .map_err(|e| format!("dequeue {claim_id}: {e}"))?;
            tx.commit().await.map_err(|e| format!("commit: {e}"))?;
            return Ok(DrainStep::Gone { claim_id, rows });
        }
        queue::ClaimLock::Locked => {}
    }
    let taken = queue::Taken {
        claim_id,
        row_ids: queue::lock_claim_rows(&mut tx, claim_id)
            .await
            .map_err(|e| format!("lock the queue rows of {claim_id}: {e}"))?,
    };
    let outcome = match recompute_claim_recorded_in(&mut tx, viewer, claim_id, log).await {
        Ok(outcome) => outcome,
        Err(error) => {
            tx.rollback().await.map_err(|e| format!("rollback: {e}"))?;
            return Ok(DrainStep::Failed { claim_id, error });
        }
    };
    let rows = queue::dequeue(&mut tx, &taken)
        .await
        .map_err(|e| format!("dequeue {claim_id}: {e}"))?;
    tx.commit().await.map_err(|e| format!("commit: {e}"))?;
    Ok(DrainStep::Recomputed {
        claim_id,
        outcome,
        rows,
    })
}
