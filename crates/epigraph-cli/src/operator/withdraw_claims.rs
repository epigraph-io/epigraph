//! `withdraw-claims`: retire an explicit list of claims as WITHDRAWN (backlog
//! 83f392fd), with no successor and no `supersedes` link, and
//! `withdraw-claims-reverse`, which puts a run back from its manifest.
//!
//! # What a withdrawal does, per listed claim that is current
//!
//! 1. Retires it through the existing deprecation helper
//!    ([`epigraph_db::ClaimRepository::deprecate_claim_if_current`]):
//!    `is_current = false`, both vectors nulled in the same statement, and the
//!    helper's 0.05 truth sentinel. The prior truth value is recorded.
//! 2. Writes one `claim_withdrawals` row (migration 395,
//!    [`epigraph_db::ClaimWithdrawalRepository::record`]): `retired_kind =
//!    'withdrawal'`, the run id, the operator, the reason, the ruling and the
//!    prior truth value. The typed retirement record on claims can adopt it.
//! 3. Makes the claim INERT the way every retirement does: the live
//!    edge-keyed BBAs its outgoing edges froze onto CURRENT claims are deleted
//!    and each holder is re-derived from what remains, nothing re-wired from
//!    the withdrawn claim. This is the supersede cascade's stayed-edge arm
//!    (K10(2): a retired claim exerts no belief, so what its stayed edges
//!    froze onto current claims is invalidated, not re-derived) run over
//!    exactly the withdrawn claims:
//!    [`epigraph_engine::supersede_delta::retired_source_edge_bbas`] selects
//!    the rows, [`epigraph_engine::retraction_cascade::sweep_retired_source_bbas`]
//!    deletes them by id and repairs the holders. Retracted rows are kept.
//!
//! A listed claim that does not exist, is already retired, or already
//! carries a live withdrawal record is SKIPPED and named; nothing is done to
//! it.
//!
//! # The guards, in the order `--apply` meets them
//!
//! * The maintenance login ([`super::connect`]), and `--operator` a
//!   REGISTERED human operator (`epigraph_is_human_operator`): the act is
//!   attributed to that person in every record and the audit row. On the
//!   maintenance DSN the act needs no owner-group membership; the login IS the
//!   authority.
//! * `--apply` needs a non-blank `--reason` and `--ruling`, a NEW
//!   `--manifest-out` path, and `--confirm-count N` equal to the planned
//!   withdrawal count (the dry run prints it). The binary also checks that its
//!   belief modes match the API's before a writing run, and takes the cascade
//!   replay's lock (a holder re-fold must not race a replay).
//! * ONE `REPEATABLE READ` transaction, under `lock_timeout`: the listed
//!   claims are locked `FOR UPDATE` and classified, every write above runs,
//!   and the run is checked before it commits: every planned claim retired
//!   exactly once, the deleted BBA ids exactly the selected ones, the repair
//!   free of errors, and no live row from a withdrawn claim left on a current
//!   claim. Any failure rolls everything back.
//! * The DRY RUN (the default) runs the same transaction to the end and rolls
//!   it back, so its plan and its BBA counts are the apply's; it writes no
//!   manifest and no audit row.
//! * Under `--apply`: one `security_events` row (`operator.claims_withdrawn`),
//!   then the manifest is written and synced, then COMMIT. A manifest whose
//!   COMMIT failed describes a run that did not happen; its reversal finds no
//!   live record of the run and changes nothing.
//!
//! # The manifest (the undo record)
//!
//! One JSON document ([`Manifest`]): the run id, operator, reason, ruling, and
//! per withdrawn claim its record id, prior truth value and tenancy; every
//! deleted BBA row as stored (`to_jsonb(row)`, what a re-insert needs); and
//! each holder's cache before and after the repair (the belief-cache wave
//! records a compare-and-set restore reads). It names claim and row ids: keep
//! it in the operator's private results directory, never in a repository.
//!
//! # Reversal (`withdraw-claims-reverse --manifest F`)
//!
//! Dry run by default (every statement runs and is rolled back). Per claim
//! of the manifest, [`epigraph_db::ClaimWithdrawalRepository::revive`]: a
//! claim that is still retired, has a LIVE record of THIS run, and that no
//! claim supersedes is current again with its prior truth value, and its
//! record is stamped reverted, in one statement; any other claim is HELD and
//! named. Then the deleted BBA rows of revived claims (an edge whose source
//! is current again) are re-inserted from their images where their id and
//! key are still free and their edge was not retracted since the withdrawal
//! ([`crate::k10_retro::reinsert_rows`]). A holder that
//! got a row back but whose cache the compare-and-set below would not put
//! back is re-derived from its live rows in the same transaction, in its own
//! savepoint, the way the withdrawal's sweep derived it: a holder some of
//! whose rows stay out (a held claim's, a row taken since), and a holder whose
//! cache was written since the withdrawal. One
//! `operator.claims_withdrawal_reversed` audit row is written, and the
//! transaction commits; then each other holder whose every row came back gets
//! its cache back by compare-and-set ([`crate::belief_cache::restore_wave`]).
//! A holder that got a row back and that the compare-and-set still finds
//! written since (a write between the COMMIT and it) is named and makes the
//! exit status 3. The whole transaction runs under `lock_timeout`, so a claim
//! row another session holds is HELD and named rather than waited on. A
//! revived claim has no embedding (the withdrawal nulled it): the reversal
//! queues one embedding job for it (migration 480), which the next drain of
//! the job queue carries out; `embed_backfill` fills `claims.embedding` at
//! once (`reembed` does not). Running the reversal again changes nothing.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::Write;
use std::path::PathBuf;

use anyhow::{bail, Context};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{Acquire, PgConnection};
use uuid::Uuid;

use epigraph_db::{ClaimRepository, ClaimWithdrawalRepository, NewClaimWithdrawal, ReviveOutcome};
use epigraph_engine::edge_factor::recompute_claim_belief_binary;
use epigraph_engine::retraction_cascade::{sweep_retired_source_bbas, DeletedEdgeBba};
use epigraph_engine::supersede_delta::retired_source_edge_bbas;

use crate::belief_cache::{
    plan_restore, read_cache_columns, restore_wave, RestoreOptions, RestoreReport, WaveRecord,
};
use crate::k10_retro::{reinsert_rows, RowRestoreReport};

/// The `security_events.event_type` of an applied withdrawal.
pub const EVENT: &str = "operator.claims_withdrawn";
/// The `security_events.event_type` of an applied reversal.
pub const EVENT_REVERSED: &str = "operator.claims_withdrawal_reversed";
/// The manifest's `tool` field.
pub const TOOL: &str = "epigraph-operator withdraw-claims";
/// The manifest's format version.
pub const MANIFEST_FORMAT: u32 = 1;
/// The wave name the manifest's cache records carry.
pub const WAVE: &str = "withdraw-claims";

/// Everything `withdraw-claims` was told.
#[derive(Clone, Debug)]
pub struct Options {
    /// The registered human operator the act is attributed to.
    pub operator: Uuid,
    pub apply: bool,
    /// Under `--apply`, the planned withdrawal count, repeated back.
    pub confirm_count: Option<usize>,
    pub ruling: String,
    pub reason: String,
    /// Under `--apply`, where the manifest goes (must not exist).
    pub manifest_out: Option<PathBuf>,
    /// `lock_timeout` for the transaction (a PostgreSQL interval).
    pub lock_timeout: String,
}

/// Refuse an incomplete `--apply` before any connection is made.
///
/// # Errors
/// Under `--apply`: a blank `--ruling` or `--reason`, no `--confirm-count`, or
/// no `--manifest-out`.
pub fn validate(opts: &Options) -> anyhow::Result<()> {
    if opts.apply {
        if opts.ruling.trim().is_empty() {
            bail!("--apply requires a non-empty --ruling (recorded in every record and the audit row)");
        }
        if opts.reason.trim().is_empty() {
            bail!("--apply requires a non-empty --reason (recorded in every record and the audit row)");
        }
        if opts.confirm_count.is_none() {
            bail!(
                "--apply requires --confirm-count <N>: the dry run's withdrawal count, repeated back"
            );
        }
        if opts.manifest_out.is_none() {
            bail!("--apply requires --manifest-out <new path>: the undo record");
        }
    }
    Ok(())
}

/// Why a listed claim is not withdrawn.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Skip {
    /// No claim has this id.
    Missing,
    /// The claim is not current (retired by any path, this one included).
    AlreadyRetired,
    /// The claim carries a live withdrawal record although it is current
    /// (put back by another path); a second record would be refused.
    LiveRecord,
}

impl Skip {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::AlreadyRetired => "already_retired",
            Self::LiveRecord => "live_withdrawal_record",
        }
    }
}

/// One withdrawn claim, as the manifest records it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WithdrawnClaim {
    pub claim_id: Uuid,
    /// The `claim_withdrawals` row.
    pub record_id: Uuid,
    pub prior_truth_value: f64,
    pub owner_group_id: Option<Uuid>,
    pub visibility: Option<String>,
}

/// The undo record of one applied run (see the module doc).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Manifest {
    pub tool: String,
    pub format: u32,
    pub run_id: Uuid,
    pub operator: Uuid,
    pub reason: String,
    pub ruling: String,
    /// The database clock at the start of the run's writes.
    pub at: DateTime<Utc>,
    pub claims: Vec<WithdrawnClaim>,
    /// Listed claims the run did not touch, with why.
    pub skipped: Vec<(Uuid, Skip)>,
    /// Every edge-keyed BBA row the run deleted, as stored.
    pub deleted_bbas: Vec<DeletedEdgeBba>,
    /// Each holder's cache before and after the repair.
    pub caches: Vec<WaveRecord>,
    pub audit_event_id: Option<Uuid>,
}

/// Parse a manifest, refusing another tool's or another format's.
///
/// # Errors
/// Not JSON, not a manifest, or the wrong tool or format.
pub fn read_manifest(text: &str) -> anyhow::Result<Manifest> {
    let m: Manifest = serde_json::from_str(text).context("not a withdraw-claims manifest")?;
    if m.tool != TOOL || m.format != MANIFEST_FORMAT {
        bail!(
            "the manifest is {} format {}; this binary reads {TOOL} format {MANIFEST_FORMAT}",
            m.tool,
            m.format
        );
    }
    Ok(m)
}

/// What a run did (or, dry, would do).
#[derive(Clone, Debug, Default)]
pub struct Report {
    pub withdrawn: Vec<Uuid>,
    pub skipped: Vec<(Uuid, Skip)>,
    pub bbas_removed: usize,
    pub holders: Vec<Uuid>,
    pub recomputed: Vec<Uuid>,
    pub unbacked: Vec<Uuid>,
    pub unchanged: Vec<Uuid>,
    /// Set when the run committed.
    pub run_id: Option<Uuid>,
}

async fn refuse_non_human(conn: &mut PgConnection, operator: Uuid) -> anyhow::Result<()> {
    let human: bool = sqlx::query_scalar("SELECT public.epigraph_is_human_operator($1)")
        .bind(operator)
        .fetch_one(&mut *conn)
        .await
        .context("reading the human-operator registry")?;
    if !human {
        bail!(
            "--operator {operator} is not a registered human operator; refusing (the act is \
             attributed to a person). Nothing was done."
        );
    }
    Ok(())
}

async fn audit(
    conn: &mut PgConnection,
    event_type: &str,
    details: serde_json::Value,
) -> anyhow::Result<Uuid> {
    let id = Uuid::new_v4();
    let (client_addr, _) =
        epigraph_db::SecurityEventRepository::connection_origin_conn(&mut *conn).await?;
    // Agent-less (readable by privileged and admin sessions only): the row
    // names other owners' claims and rows; the operator is in `details`.
    epigraph_db::SecurityEventRepository::log_conn(
        &mut *conn,
        &epigraph_db::SecurityEventRow {
            id,
            event_type: event_type.to_string(),
            agent_id: None,
            success: Some(true),
            details,
            ip_address: client_addr,
            user_agent: None,
            correlation_id: None,
            created_at: Utc::now(),
        },
    )
    .await
    .context("writing the audit row")?;
    Ok(id)
}

type ClaimRow = (Uuid, bool, f64, Option<Uuid>, Option<String>);

/// Plan, act, check, and (under `--apply`) audit, persist and commit, as the
/// module doc describes. `ids` is the claims file in order. `persist` gets the
/// manifest before the COMMIT and must make it durable; its failure rolls the
/// run back. Plan lines go to `out`.
///
/// # Errors
/// A refused operator, a `--confirm-count` that is not the plan's, any failed
/// check, `persist`'s error, or a database error. Nothing is committed.
pub async fn run<W, F>(
    conn: &mut PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    opts: &Options,
    ids: &[Uuid],
    out: &mut W,
    persist: F,
) -> anyhow::Result<Report>
where
    W: Write,
    F: FnOnce(&Manifest) -> anyhow::Result<()>,
{
    refuse_non_human(&mut *conn, opts.operator).await?;
    let mut tx = sqlx::Connection::begin_with(
        &mut *conn,
        "BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ",
    )
    .await?;
    match act(&mut tx, viewer, opts, ids, out).await {
        Ok((report, manifest)) => {
            let Some(manifest) = manifest else {
                tx.rollback().await?;
                return Ok(report);
            };
            if let Err(e) = persist(&manifest) {
                let _ = tx.rollback().await;
                return Err(e.context("the manifest was not written; nothing was committed"));
            }
            tx.commit().await.map_err(|e| {
                anyhow::anyhow!(
                    "COMMIT failed ({e}): its outcome is unknown, and the manifest was kept. Run \
                     withdraw-claims-reverse --manifest <it> (a dry run) to see what is live"
                )
            })?;
            Ok(Report {
                run_id: Some(manifest.run_id),
                ..report
            })
        }
        Err(e) => {
            let _ = tx.rollback().await;
            Err(e)
        }
    }
}

/// The transaction's body. Returns the manifest only for an apply that has
/// something to commit.
async fn act<W: Write>(
    tx: &mut PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    opts: &Options,
    ids: &[Uuid],
    out: &mut W,
) -> anyhow::Result<(Report, Option<Manifest>)> {
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(&opts.lock_timeout)
        .execute(&mut *tx)
        .await
        .context("setting lock_timeout")?;
    let rows: Vec<ClaimRow> = sqlx::query_as(
        "SELECT id, is_current, truth_value, owner_group_id, visibility::text \
           FROM claims WHERE id = ANY($1) ORDER BY id FOR UPDATE",
    )
    .bind(ids)
    .fetch_all(&mut *tx)
    .await
    .context("locking the listed claims")?;
    let by_id: BTreeMap<Uuid, ClaimRow> = rows.into_iter().map(|r| (r.0, r)).collect();
    let live: HashSet<Uuid> = ClaimWithdrawalRepository::live_among(&mut *tx, ids)
        .await?
        .into_iter()
        .collect();

    let mut report = Report::default();
    let mut planned: Vec<&ClaimRow> = Vec::new();
    for id in ids {
        let skip = match by_id.get(id) {
            None => Some(Skip::Missing),
            Some(r) if !r.1 => Some(Skip::AlreadyRetired),
            Some(_) if live.contains(id) => Some(Skip::LiveRecord),
            Some(r) => {
                planned.push(r);
                None
            }
        };
        match skip {
            Some(s) => {
                writeln!(out, "SKIP\t{id}\t{}", s.as_str())?;
                report.skipped.push((*id, s));
            }
            None => writeln!(out, "WITHDRAW\t{id}")?,
        }
    }
    writeln!(
        out,
        "PLAN\twithdraw={}\tskip={}",
        planned.len(),
        report.skipped.len()
    )?;
    if opts.apply && opts.confirm_count != Some(planned.len()) {
        bail!(
            "--confirm-count {} is not the planned withdrawal count {}; nothing was written",
            opts.confirm_count
                .map_or_else(|| "-".to_string(), |n| n.to_string()),
            planned.len()
        );
    }
    if planned.is_empty() {
        writeln!(out, "NOTHING TO WITHDRAW: nothing was written.")?;
        return Ok((report, None));
    }

    let run_id = Uuid::new_v4();
    let at: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *tx)
        .await?;
    // A dry run may omit --reason and --ruling (an apply may not: `validate`);
    // its records are rolled back with everything else, so a placeholder
    // satisfies the record's non-blank CHECKs there and nowhere else.
    let placeholder = |v: &str| -> String {
        if v.trim().is_empty() && !opts.apply {
            "(dry run)".to_string()
        } else {
            v.to_string()
        }
    };
    let (reason, ruling) = (placeholder(&opts.reason), placeholder(&opts.ruling));
    let mut withdrawn = Vec::with_capacity(planned.len());
    for (id, _, truth, owner, visibility) in &planned {
        let n = ClaimRepository::deprecate_claim_if_current_by(
            &mut *tx,
            epigraph_core::ClaimId::from_uuid(*id),
            Some(opts.operator),
        )
        .await
        .with_context(|| format!("retiring {id}"))?;
        if n != 1 {
            bail!("retiring {id} changed {n} rows, not 1; nothing was written");
        }
        let record_id = ClaimWithdrawalRepository::record(
            &mut *tx,
            &NewClaimWithdrawal {
                claim_id: *id,
                run_id,
                retired_by: opts.operator,
                reason: &reason,
                ruling: &ruling,
                prior_truth_value: Some(*truth),
            },
        )
        .await
        .with_context(|| format!("recording the withdrawal of {id}"))?;
        withdrawn.push(WithdrawnClaim {
            claim_id: *id,
            record_id,
            prior_truth_value: *truth,
            owner_group_id: *owner,
            visibility: visibility.clone(),
        });
    }
    let ids_out: Vec<Uuid> = withdrawn.iter().map(|w| w.claim_id).collect();

    // Only now, with the claims retired: the selection names live rows keyed
    // on edges whose SOURCE is retired and whose holder is current.
    let selected = retired_source_edge_bbas(&mut *tx, Some(ids_out.as_slice()))
        .await
        .context("selecting the withdrawn claims' edge-keyed BBAs")?;
    let holders: Vec<Uuid> = selected
        .iter()
        .map(|r| r.holder_id)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let before = read_cache_columns(&mut *tx, &holders).await?;
    let sweep = sweep_retired_source_bbas(&mut *tx, viewer, &selected).await;
    if !sweep.report.errors.is_empty() {
        bail!(
            "the holders' repair reported {} error(s); nothing was written:\n  {}",
            sweep.report.errors.len(),
            sweep.report.errors.join("\n  ")
        );
    }
    let want: BTreeSet<Uuid> = selected.iter().map(|r| r.mass_function_id).collect();
    let got: BTreeSet<Uuid> = sweep.deleted.iter().map(|d| d.id).collect();
    if want != got || sweep.deleted.len() != want.len() {
        bail!(
            "the sweep deleted {} row(s), the selection named {}; nothing was written",
            sweep.deleted.len(),
            want.len()
        );
    }
    let left = retired_source_edge_bbas(&mut *tx, Some(ids_out.as_slice())).await?;
    if !left.is_empty() {
        bail!(
            "{} live row(s) from the withdrawn claims remain on current claims; nothing was \
             written",
            left.len()
        );
    }
    let after = read_cache_columns(&mut *tx, &holders).await?;
    let mut caches = Vec::with_capacity(holders.len());
    for id in &holders {
        let (Some(b), Some(w)) = (before.get(id), after.get(id)) else {
            bail!("holder {id} cannot be read; nothing was written");
        };
        caches.push(WaveRecord {
            claim_id: *id,
            before: b.clone(),
            written: w.clone(),
            wave: WAVE.to_string(),
            at,
        });
    }
    writeln!(
        out,
        "BBAS\tremoved={}\tholders={}\trecomputed={}\tunbacked={}\tunchanged={}\tretracted_kept={}",
        sweep.deleted.len(),
        holders.len(),
        sweep.report.recomputed.len(),
        sweep.report.unbacked.len(),
        sweep.report.unchanged.len(),
        sweep.report.retracted_key_kept
    )?;
    report.withdrawn.clone_from(&ids_out);
    report.bbas_removed = sweep.deleted.len();
    report.holders.clone_from(&holders);
    report.recomputed.clone_from(&sweep.report.recomputed);
    report.unbacked.clone_from(&sweep.report.unbacked);
    report.unchanged.clone_from(&sweep.report.unchanged);

    if !opts.apply {
        writeln!(
            out,
            "DRY RUN: the withdrawals, their records and the BBA repair were rolled back; \
             nothing was written. Re-run with --apply --confirm-count {} --manifest-out <new \
             path> --ruling <text> --reason <text>.",
            ids_out.len()
        )?;
        return Ok((report, None));
    }

    let audit_id = audit(
        &mut *tx,
        EVENT,
        json!({
            "tool": TOOL,
            "run_id": run_id,
            "operator": opts.operator,
            "reason": opts.reason,
            "ruling": opts.ruling,
            "retired_kind": epigraph_db::WITHDRAWAL_KIND,
            "claims": ids_out,
            "skipped": report.skipped.len(),
            "bbas_removed": sweep.deleted.len(),
            "mass_function_ids": want,
            "holders": holders,
            "recomputed": sweep.report.recomputed,
            "unbacked": sweep.report.unbacked,
        }),
    )
    .await?;
    let manifest = Manifest {
        tool: TOOL.to_string(),
        format: MANIFEST_FORMAT,
        run_id,
        operator: opts.operator,
        reason: opts.reason.clone(),
        ruling: opts.ruling.clone(),
        at,
        claims: withdrawn,
        skipped: report.skipped.clone(),
        deleted_bbas: sweep.deleted,
        caches,
        audit_event_id: Some(audit_id),
    };
    writeln!(
        out,
        "APPLIED\trun={run_id}\twithdrawn={}\taudit={audit_id}",
        ids_out.len()
    )?;
    Ok((report, Some(manifest)))
}

/// Everything `withdraw-claims-reverse` was told.
#[derive(Clone, Debug)]
pub struct ReverseOptions {
    /// The registered human operator the reversal is attributed to.
    pub operator: Uuid,
    pub reason: String,
    /// Without it every statement runs and is rolled back.
    pub apply: bool,
    /// `lock_timeout` for the transaction (a PostgreSQL interval).
    pub lock_timeout: String,
}

/// Refuse an incomplete reversal before any connection is made.
///
/// # Errors
/// Under `--apply`, a blank `--reason`.
pub fn validate_reverse(opts: &ReverseOptions) -> anyhow::Result<()> {
    if opts.apply && opts.reason.trim().is_empty() {
        bail!("--apply requires a non-empty --reason (recorded in the audit row)");
    }
    Ok(())
}

/// The holders a reversal re-derived from their live rows instead of putting
/// their cache back (see the module doc). Each holder is in exactly one list.
#[derive(Clone, Debug, Default)]
pub struct HolderRepair {
    /// The cache was rewritten from the holder's live rows.
    pub recomputed: Vec<Uuid>,
    /// The fold wrote nothing (no row on the binary frame, or a write the
    /// database declined), or the holder is a compound, whose cache a
    /// withdrawal and its reversal both keep: the cache is left as it was.
    pub unchanged: Vec<Uuid>,
    /// The recompute failed (rolled back to its savepoint), with the error.
    pub failed: Vec<(Uuid, String)>,
}

/// What a reversal did (or, dry, would do).
#[derive(Clone, Debug, Default)]
pub struct ReverseReport {
    pub revived: Vec<Uuid>,
    /// Claims not revived, with why (`not_withdrawn_by_run` is a claim this
    /// run's record no longer holds live: revived before, or never withdrawn).
    pub held: Vec<(Uuid, String)>,
    pub rows: RowRestoreReport,
    pub repair: HolderRepair,
    pub caches: RestoreReport,
    /// Holders that got a row back whose cache the compare-and-set found
    /// written since (or whose recorded frame is gone): their cache may not
    /// fold the row. Re-run the reversal, or recompute them.
    pub stale_caches: Vec<Uuid>,
    pub reversal_run_id: Uuid,
}

impl ReverseReport {
    /// Exit status: 0 when nothing was held for a reason that needs the
    /// operator (a claim already revived by this run counts as done), 3
    /// otherwise.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        let held = self
            .held
            .iter()
            .any(|(_, why)| why != ReviveOutcome::NotWithdrawnByRun.as_str());
        if held
            || !self.rows.failed.is_empty()
            || !self.repair.failed.is_empty()
            || !self.stale_caches.is_empty()
        {
            3
        } else {
            0
        }
    }
}

/// Re-derive each of `holders` from its live rows, each in its own
/// savepoint on `tx`, as the withdrawal's sweep derived it (the binary
/// frame's fold). A compound's cache is left alone, as the sweep leaves it
/// (backlog 34ce3bac).
async fn repair_holders(
    tx: &mut PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    holders: &[Uuid],
) -> anyhow::Result<HolderRepair> {
    let mut repair = HolderRepair::default();
    for id in holders {
        let mut sp = Acquire::begin(&mut *tx).await?;
        let wrote = match epigraph_engine::compound_write_guard::is_compound(&mut sp, *id).await {
            Ok(true) => Ok(false),
            Ok(false) => recompute_claim_belief_binary(&mut sp, viewer, *id).await,
            Err(e) => Err(format!("compound check: {e}")),
        };
        match wrote {
            Ok(wrote) => {
                sp.commit().await?;
                if wrote {
                    repair.recomputed.push(*id);
                } else {
                    repair.unchanged.push(*id);
                }
            }
            Err(e) => {
                sp.rollback().await?;
                repair.failed.push((*id, e));
            }
        }
    }
    Ok(repair)
}

/// Reverse one manifest (see the module doc). `conn` is the maintenance
/// session's connection and `viewer` its viewer; `pool` must have a
/// connection free for the cache step.
///
/// # Errors
/// A refused operator, or a database error outside a claim's, row's or
/// holder's savepoint; a failed cache step is returned after the rows
/// committed.
pub async fn reverse<W: Write>(
    conn: &mut PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    pool: &sqlx::PgPool,
    opts: &ReverseOptions,
    manifest: &Manifest,
    out: &mut W,
) -> anyhow::Result<ReverseReport> {
    refuse_non_human(&mut *conn, opts.operator).await?;
    let mut report = ReverseReport {
        reversal_run_id: Uuid::new_v4(),
        ..ReverseReport::default()
    };
    let mut tx = conn.begin().await?;
    // A claim or holder row another session holds fails its own savepoint
    // (the claim is HELD, the holder's repair failed) instead of stalling the
    // run while it holds the replay lock.
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(&opts.lock_timeout)
        .execute(&mut *tx)
        .await
        .context("setting lock_timeout")?;
    for c in &manifest.claims {
        let mut sp = Acquire::begin(&mut *tx).await?;
        match ClaimWithdrawalRepository::revive(
            &mut sp,
            c.claim_id,
            manifest.run_id,
            opts.operator,
            report.reversal_run_id,
        )
        .await
        {
            Ok(ReviveOutcome::Revived) => {
                sp.commit().await?;
                writeln!(out, "REVIVED\t{}", c.claim_id)?;
                report.revived.push(c.claim_id);
            }
            Ok(other) => {
                sp.rollback().await?;
                writeln!(out, "HELD\t{}\t{}", c.claim_id, other.as_str())?;
                report.held.push((c.claim_id, other.as_str().to_string()));
            }
            Err(e) => {
                sp.rollback().await?;
                writeln!(out, "HELD\t{}\tfailed: {e}", c.claim_id)?;
                report.held.push((c.claim_id, format!("failed: {e}")));
            }
        }
    }

    // Only the rows of a claim that is current again come back: a row keyed
    // on an edge of a claim that stays retired would be live mass from an
    // inert source.
    let manifest_claims: Vec<Uuid> = manifest.claims.iter().map(|c| c.claim_id).collect();
    let edges: Vec<Uuid> = manifest.deleted_bbas.iter().map(|d| d.edge_id).collect();
    let live_edges: HashSet<Uuid> = sqlx::query_scalar(
        "SELECT e.id FROM edges e JOIN claims c ON c.id = e.source_id \
          WHERE e.id = ANY($1) AND c.id = ANY($2) AND c.is_current",
    )
    .bind(&edges)
    .bind(&manifest_claims)
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .collect();
    let rows: Vec<DeletedEdgeBba> = manifest
        .deleted_bbas
        .iter()
        .filter(|d| live_edges.contains(&d.edge_id))
        .cloned()
        .collect();
    report.rows = reinsert_rows(&mut tx, &rows, manifest.at).await?;
    writeln!(
        out,
        "BBAS\trestored={}\talready_restored={}\tsuperseded_since={}\tmissing={}\tfailed={}\t\
         not_eligible={}\tedge_retracted_since={}",
        report.rows.restored.len(),
        report.rows.already_restored.len(),
        report.rows.superseded_since_sweep.len(),
        report.rows.missing.len(),
        report.rows.failed.len(),
        manifest.deleted_bbas.len() - rows.len(),
        report.rows.edge_retracted_since.len()
    )?;

    // The holders whose cache the compare-and-set will not put back although
    // a row of theirs came back in THIS run: re-derive them here, atomic with
    // the rows. Every row back -> `whole`; the compare-and-set restores a
    // whole holder only if its cache is still what the withdrawal wrote (or
    // already what it found).
    let whole = report.rows.holders_whole(&manifest.deleted_bbas);
    let restored_rows: HashSet<Uuid> = report.rows.restored.iter().copied().collect();
    let back: BTreeSet<Uuid> = manifest
        .deleted_bbas
        .iter()
        .filter(|d| restored_rows.contains(&d.id))
        .map(|d| d.holder_id)
        .collect();
    let back_ids: Vec<Uuid> = back.iter().copied().collect();
    let now = read_cache_columns(&mut *tx, &back_ids).await?;
    let recorded: BTreeMap<Uuid, &WaveRecord> =
        manifest.caches.iter().map(|r| (r.claim_id, r)).collect();
    let to_repair: Vec<Uuid> = back
        .iter()
        .filter(|h| {
            !whole.contains(h)
                || match (recorded.get(h), now.get(h)) {
                    (Some(r), Some(c)) => *c != r.written && *c != r.before,
                    _ => true,
                }
        })
        .copied()
        .collect();
    report.repair = repair_holders(&mut tx, viewer, &to_repair).await?;
    writeln!(
        out,
        "REPAIR	recomputed={}	unchanged={}	failed={}",
        report.repair.recomputed.len(),
        report.repair.unchanged.len(),
        report.repair.failed.len()
    )?;
    for (id, e) in &report.repair.failed {
        writeln!(out, "REPAIR FAILED	{id}	{e}")?;
    }
    if opts.apply {
        if !report.revived.is_empty() || !report.rows.restored.is_empty() {
            audit(
                &mut tx,
                EVENT_REVERSED,
                json!({
                    "tool": TOOL,
                    "run_id": manifest.run_id,
                    "reversal_run_id": report.reversal_run_id,
                    "undoes": manifest.audit_event_id,
                    "operator": opts.operator,
                    "reason": opts.reason,
                    "revived": report.revived,
                    "held": report.held.iter().map(|(id, _)| id).collect::<Vec<_>>(),
                    "rows_restored": report.rows.restored,
                    "rows_already_restored": report.rows.already_restored,
                    "rows_superseded_since": report.rows.superseded_since_sweep,
                    "rows_missing": report.rows.missing,
                    "rows_edge_retracted_since": report.rows.edge_retracted_since,
                    "holders_recomputed": report.repair.recomputed,
                    "holders_unchanged": report.repair.unchanged,
                    "holders_failed": report.repair.failed.iter().map(|(id, _)| id).collect::<Vec<_>>(),
                }),
            )
            .await?;
        }
        tx.commit().await?;
    } else {
        tx.rollback().await?;
    }

    // Caches: only for holders whose every deleted row is back (a row not
    // eligible above counts as not back) and that were not re-derived above.
    let repaired: HashSet<Uuid> = to_repair.iter().copied().collect();
    let cas: HashSet<Uuid> = whole.difference(&repaired).copied().collect();
    let plan = plan_restore(&manifest.caches, Some(&cas));
    report.caches = restore_wave(
        pool,
        &plan,
        &RestoreOptions {
            dry_run: !opts.apply,
            ..RestoreOptions::default()
        },
    )
    .await
    .context("restoring the holders' caches (the claims and rows are already committed)")?;
    let mut line = String::from("CACHES");
    for (name, ids) in report.caches.buckets() {
        line.push_str(&format!("\t{name}={}", ids.len()));
    }
    writeln!(out, "{line}")?;
    report.stale_caches = report
        .caches
        .superseded_since_wave
        .iter()
        .chain(&report.caches.frame_gone)
        .filter(|h| back.contains(h))
        .copied()
        .collect();
    for id in &report.stale_caches {
        writeln!(
            out,
            "STALE CACHE	{id}	a row came back but its cache was written since; recompute it"
        )?;
    }
    if !report.revived.is_empty() {
        writeln!(
            out,
            "REEMBED: {} revived claim(s) have no embedding (the withdrawal nulled it); an \
             embedding job is queued for each that is embeddable, and embed_backfill fills them \
             at once.",
            report.revived.len()
        )?;
    }
    if !opts.apply {
        writeln!(
            out,
            "DRY RUN: every statement was rolled back; nothing was written. Re-run with --apply \
             --reason <text>."
        )?;
    }
    Ok(report)
}
