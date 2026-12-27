//! The operator withdrawal record (migration 395, backlog 83f392fd).
//!
//! A WITHDRAWAL retires a claim with no successor and no `supersedes` link:
//! the claim should not have been asserted, and nothing replaces it.
//! `epigraph-operator withdraw-claims` performs it (the claim flip goes through
//! [`crate::ClaimRepository::deprecate_claim_if_current`]) and writes one
//! `public.claim_withdrawals` row per claim through [`ClaimWithdrawalRepository::record`];
//! `epigraph-operator withdraw-claims-reverse` revives a claim and ends its
//! row in one statement through [`ClaimWithdrawalRepository::revive`].
//!
//! The table is maintenance-only (no application privilege, no row
//! security), so every function here takes the caller's connection, which
//! the operator verbs open on the maintenance DSN; on an application session
//! each statement is refused `42501`. Each row carries
//! `retired_kind = 'withdrawal'`, the vocabulary the planned typed retirement
//! record on claims uses, so that work can adopt these rows as they are.

use sqlx::PgConnection;
use uuid::Uuid;

use crate::errors::DbError;

/// The only `retired_kind` migration 395 admits.
pub const WITHDRAWAL_KIND: &str = "withdrawal";

/// One withdrawal to record.
#[derive(Debug, Clone)]
pub struct NewClaimWithdrawal<'a> {
    pub claim_id: Uuid,
    /// The operator run (its manifest and audit row carry the same id).
    pub run_id: Uuid,
    /// The registered human operator the act is attributed to.
    pub retired_by: Uuid,
    pub reason: &'a str,
    pub ruling: &'a str,
    /// The claim's truth value before the act, which a reversal restores.
    pub prior_truth_value: Option<f64>,
}

/// What [`ClaimWithdrawalRepository::revive`] found for one claim. Only
/// [`ReviveOutcome::Revived`] wrote anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviveOutcome {
    /// The claim is current again with its prior truth value, and its record
    /// is stamped reverted.
    Revived,
    /// No claim has this id (deleted since the withdrawal).
    Missing,
    /// The claim has no LIVE record of this run: never withdrawn by it, or
    /// already revived.
    NotWithdrawnByRun,
    /// The claim is current already (put back by some other path); its
    /// record is left live, for the operator to read.
    AlreadyCurrent,
    /// A claim now names it in `supersedes`: reviving it would make two
    /// current claims of one lineage. Left retired.
    HasSuccessor,
}

impl ReviveOutcome {
    /// The outcome's spelling in reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Revived => "revived",
            Self::Missing => "missing",
            Self::NotWithdrawnByRun => "not_withdrawn_by_run",
            Self::AlreadyCurrent => "already_current",
            Self::HasSuccessor => "has_successor",
        }
    }
}

/// Revive one claim and end its live record of one run, in ONE statement, so
/// a claim is never current with a live record or revived without its record
/// ended. Only a claim that is not current and that no claim supersedes is
/// revived. The vectors were nulled at the withdrawal; the claim is current
/// with no embedding until the job migration 480 queues for it is drained, or
/// `embed_backfill` runs. The claim's typed retirement
/// record (`retired_*`) is cleared with the flip.
///
/// The recorded prior truth value is restored when there is one; with none
/// the claim keeps the value it has. That is two UPDATEs keyed on whether the
/// record holds a value (at most one row of `w`, so exactly one of them can
/// match), so neither reads the claim's own `truth_value`: the statement only
/// writes it.
const REVIVE_SQL: &str = "\
WITH w AS (
    SELECT id, prior_truth_value FROM public.claim_withdrawals
     WHERE claim_id = $1 AND run_id = $2 AND reverted_at IS NULL
),
revived_to_prior AS (
    UPDATE public.claims c
       SET is_current = true,
           truth_value = w.prior_truth_value,
           retired_kind = NULL, retired_into = NULL, retired_at = NULL, retired_by = NULL,
           updated_at = now()
      FROM w
     WHERE c.id = $1 AND NOT c.is_current AND w.prior_truth_value IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM public.claims s WHERE s.supersedes = c.id)
    RETURNING c.id
),
revived_as_is AS (
    UPDATE public.claims c
       SET is_current = true,
           retired_kind = NULL, retired_into = NULL, retired_at = NULL, retired_by = NULL,
           updated_at = now()
      FROM w
     WHERE c.id = $1 AND NOT c.is_current AND w.prior_truth_value IS NULL
       AND NOT EXISTS (SELECT 1 FROM public.claims s WHERE s.supersedes = c.id)
    RETURNING c.id
),
revived AS (
    SELECT id FROM revived_to_prior
    UNION ALL
    SELECT id FROM revived_as_is
),
ended AS (
    UPDATE public.claim_withdrawals r
       SET reverted_at = now(), reverted_by = $3, reverted_run_id = $4
      FROM w, revived
     WHERE r.id = w.id
    RETURNING r.id
)
SELECT count(*) FROM ended";

/// Why [`REVIVE_SQL`] wrote nothing: (the claim exists, it is current, a claim
/// supersedes it, it has a live record of this run).
const REVIVE_PROBE_SQL: &str = "\
SELECT EXISTS (SELECT 1 FROM public.claims WHERE id = $1),
       COALESCE((SELECT is_current FROM public.claims WHERE id = $1), false),
       EXISTS (SELECT 1 FROM public.claims s WHERE s.supersedes = $1),
       EXISTS (SELECT 1 FROM public.claim_withdrawals
                WHERE claim_id = $1 AND run_id = $2 AND reverted_at IS NULL)";

/// Reads and writes `public.claim_withdrawals`.
pub struct ClaimWithdrawalRepository;

impl ClaimWithdrawalRepository {
    /// Record one withdrawal. Returns the row's id.
    ///
    /// # Errors
    /// The INSERT fails: a live record of the claim already exists
    /// (`claim_withdrawals_one_live`, 23505), a blank reason or ruling (23514),
    /// an unknown claim or operator (23503), or no privilege (42501).
    pub async fn record(
        conn: &mut PgConnection,
        w: &NewClaimWithdrawal<'_>,
    ) -> Result<Uuid, DbError> {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO public.claim_withdrawals \
                 (claim_id, retired_kind, run_id, retired_by, reason, ruling, prior_truth_value) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
        )
        .bind(w.claim_id)
        .bind(WITHDRAWAL_KIND)
        .bind(w.run_id)
        .bind(w.retired_by)
        .bind(w.reason)
        .bind(w.ruling)
        .bind(w.prior_truth_value)
        .fetch_one(&mut *conn)
        .await?;
        Ok(id)
    }

    /// The claims among `ids` that carry a LIVE (unreverted) withdrawal
    /// record.
    ///
    /// # Errors
    /// The query fails.
    pub async fn live_among(conn: &mut PgConnection, ids: &[Uuid]) -> Result<Vec<Uuid>, DbError> {
        Ok(sqlx::query_scalar(
            "SELECT claim_id FROM public.claim_withdrawals \
              WHERE claim_id = ANY($1) AND reverted_at IS NULL ORDER BY claim_id",
        )
        .bind(ids)
        .fetch_all(&mut *conn)
        .await?)
    }

    /// Revive `claim_id` (current again, its prior truth value back) and stamp
    /// its live record of `run_id` reverted by `reverted_by` in the reversal
    /// run `reverted_run_id`, in one statement; or say why not.
    ///
    /// # Errors
    /// A statement fails (e.g. a claims guard refuses the re-open).
    pub async fn revive(
        conn: &mut PgConnection,
        claim_id: Uuid,
        run_id: Uuid,
        reverted_by: Uuid,
        reverted_run_id: Uuid,
    ) -> Result<ReviveOutcome, DbError> {
        let ended: i64 = sqlx::query_scalar(REVIVE_SQL)
            .bind(claim_id)
            .bind(run_id)
            .bind(reverted_by)
            .bind(reverted_run_id)
            .fetch_one(&mut *conn)
            .await?;
        if ended == 1 {
            return Ok(ReviveOutcome::Revived);
        }
        let (exists, current, superseded, live): (bool, bool, bool, bool) =
            sqlx::query_as(REVIVE_PROBE_SQL)
                .bind(claim_id)
                .bind(run_id)
                .fetch_one(&mut *conn)
                .await?;
        Ok(if !exists {
            ReviveOutcome::Missing
        } else if !live {
            ReviveOutcome::NotWithdrawnByRun
        } else if current {
            ReviveOutcome::AlreadyCurrent
        } else if superseded {
            ReviveOutcome::HasSuccessor
        } else {
            // The statement and the probe ran in one transaction on one
            // snapshot-ordered connection; nothing else can explain this.
            return Err(DbError::InvalidData {
                reason: format!(
                    "claim {claim_id} has a live withdrawal record of run {run_id}, is retired \
                     and has no successor, yet was not revived"
                ),
            });
        })
    }
}
