//! `clear-belief-cache`: clear an explicit list of claims' cached belief to
//! NULL through `MassFunctionRepository::clear_claim_belief`, recorded in a
//! belief-cache wave file that `restore_belief_cache --from` undoes (backlog
//! b21671de).
//!
//! A cache repair that must leave a claim with NO cache (the never-cached
//! fallback) used to need a maintenance SQL kit that copied
//! `clear_claim_belief`'s SET list. The motivating case: a claim whose every
//! combine input is cache-inadmissible carries ruling R-80's vacuous cache,
//! and every claim-wide recompute re-vacates it; only NULL makes the vacate
//! gates (`claim_has_fold_cache`, `cache_could_have_folded`) false, so the
//! clear is the one repair that a later `recompute_claim_cached_belief`
//! leaves alone.
//!
//! # What one run does
//!
//! The run's `wave_at` is read from the database clock (`SELECT now()`, its
//! own statement) before the transaction opens. Then, in ONE transaction
//! (`lock_timeout` set locally), for each listed claim in file order:
//!
//! 1. lock the claim's row (`FOR UPDATE`) and read its seven cache columns:
//!    the before-image is exact, because no other writer can change the row
//!    until the commit;
//! 2. decide ([`Outcome`]): `missing`, `already_clear` (belief,
//!    plausibility, pignistic probability and classification all NULL: the
//!    same test `clear_claim_belief` guards its UPDATE with),
//!    `held_not_vacuous` (with `--expect-vacuous`, a cache that is not the
//!    explicit vacuous value; see [`is_vacuous`]), `held_open_world` (a
//!    non-zero `open_world_mass`, which the clear zeroes and no wave record
//!    carries, so a restore could not put it back; `--allow-open-world-loss`
//!    clears it anyway and prints the lost value), or `cleared`;
//! 3. for `cleared`: call `clear_claim_belief`, read the cache back, and
//!    check it is the cleared image (every column NULL except
//!    `belief_frame_id`, which the clear leaves as it was). A clear that
//!    declined (0 rows) or left anything else rolls the WHOLE run back.
//!
//! The read-back is the wave record's `written`, never a value built here:
//! `restore_wave` compares all seven columns, and a synthesized image that
//! differed in one column (the kept frame id) would make every restore report
//! `superseded_since_wave`.
//!
//! The dry run (default) runs exactly these statements and rolls back; it
//! writes no wave file. `--apply` needs `--confirm-count` (the dry run's
//! `cleared` count; any other count rolls back with nothing written) and
//! `--wave-out` (a path that must not exist, nor its `.scoped.jsonl`
//! sidecar). Every record is appended and synced before the COMMIT, so every
//! committed clear has a record; a record that cannot be written rolls the
//! run back.
//!
//! # Undo, and what it does not restore
//!
//! `restore_belief_cache --from <wave-out>` puts each claim's before-image
//! back by compare-and-swap, only where the row still holds the cleared image.
//! It restores the seven cache columns: not `open_world_mass` (hence the
//! `held_open_world` refusal, and the `open_world_lost <id> <value>` line
//! printed for each claim `--allow-open-world-loss` clears anyway: the one
//! record of that value), not `updated_at`. Migration 415's trigger
//! stamps `belief_folded_at` with the RESTORE time, so a restored value that
//! the derivation scope rule would vacate is vacated again by the next
//! claim-wide recompute.
//!
//! An applied run also writes one `security_events` row ([`EVENT`]) in the
//! same transaction: the wave name, `wave_at`, the cleared and held claims and
//! any `open_world_lost` values. The dry run writes none.

use anyhow::{anyhow, bail, Context};
use chrono::{DateTime, Utc};
use sqlx::{Connection, PgConnection};
use std::io::Write;
use std::path::PathBuf;
use uuid::Uuid;

use epigraph_db::{SecurityEventRepository, SecurityEventRow};
use serde_json::json;

use crate::belief_cache::{read_cache_columns, scoped_sidecar_path, CacheColumns};
use crate::recompute_betp::{lock_cache, WaveLog};

/// The audit row's event type.
pub const EVENT: &str = "operator.belief_cache_cleared";

/// The run's options.
#[derive(Debug, Clone)]
pub struct Options {
    /// The listed claims, in file order, duplicates dropped.
    pub claims: Vec<Uuid>,
    pub expect_vacuous: bool,
    /// Clear a claim with a non-zero `open_world_mass` instead of holding it.
    pub allow_open_world_loss: bool,
    pub apply: bool,
    pub confirm_count: Option<usize>,
    pub wave_out: Option<PathBuf>,
    /// The wave name every record carries.
    pub wave: String,
    /// `lock_timeout` for the transaction (a PostgreSQL interval).
    pub lock_timeout: String,
}

/// Refuse a bad option set before any connection.
///
/// # Errors
/// An empty claim list or wave name; under `--apply`, a missing
/// `--confirm-count` or `--wave-out`, or a `--wave-out` (or its sidecar) that
/// already exists.
pub fn validate(o: &Options) -> anyhow::Result<()> {
    if o.claims.is_empty() {
        bail!("clear-belief-cache: the --claims file lists no claim id");
    }
    if o.wave.trim().is_empty() {
        bail!("clear-belief-cache: --wave must not be blank");
    }
    if o.apply {
        if o.confirm_count.is_none() {
            bail!("clear-belief-cache --apply needs --confirm-count <the dry run's cleared count>");
        }
        let Some(path) = &o.wave_out else {
            bail!("clear-belief-cache --apply needs --wave-out <path> (the undo record)");
        };
        for p in [path.clone(), scoped_sidecar_path(path)] {
            if p.exists() {
                bail!(
                    "clear-belief-cache: {} already exists; one wave file holds one run",
                    p.display()
                );
            }
        }
    }
    Ok(())
}

/// What the run did (or, in a dry run, would do) with one listed claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The cache was cleared to NULL and recorded.
    Cleared,
    /// The claim holds no cache: nothing to clear.
    AlreadyClear,
    /// No such claim.
    Missing,
    /// `--expect-vacuous`, and the cache is not the explicit vacuous value.
    HeldNotVacuous,
    /// The claim's `open_world_mass` is not zero: the clear would zero it and
    /// a restore could not put it back (without `--allow-open-world-loss`).
    HeldOpenWorld,
}

impl Outcome {
    /// The label printed per claim and on the count lines.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Cleared => "cleared",
            Self::AlreadyClear => "already_clear",
            Self::Missing => "missing",
            Self::HeldNotVacuous => "held_not_vacuous",
            Self::HeldOpenWorld => "held_open_world",
        }
    }

    const ALL: [Self; 5] = [
        Self::Cleared,
        Self::AlreadyClear,
        Self::Missing,
        Self::HeldNotVacuous,
        Self::HeldOpenWorld,
    ];
}

/// What a run did.
#[derive(Debug, Clone, Default)]
pub struct Report {
    /// Every listed claim with its outcome, in file order.
    pub outcomes: Vec<(Uuid, Option<Outcome>)>,
    /// Cleared claims whose non-zero `open_world_mass` the clear zeroed
    /// (`--allow-open-world-loss`), with that value: a restore does not put
    /// it back.
    pub open_world_lost: Vec<(Uuid, f64)>,
    pub applied: bool,
}

impl Report {
    /// How many listed claims had `outcome`.
    #[must_use]
    pub fn count(&self, outcome: Outcome) -> usize {
        self.outcomes
            .iter()
            .filter(|(_, o)| *o == Some(outcome))
            .count()
    }

    /// The process exit code: 3 when a listed claim was held or missing (the
    /// list is not fully cleared), else 0.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        let unclean = self.count(Outcome::Missing)
            + self.count(Outcome::HeldNotVacuous)
            + self.count(Outcome::HeldOpenWorld);
        if unclean > 0 {
            3
        } else {
            0
        }
    }
}

/// Whether `c` is the explicit vacuous cache `edge_factor::write_vacuous_cache`
/// writes: Bel 0, Pl 1, BetP .5, no missing mass, each within 1e-9. The frame
/// and the classification are not compared. The same test as
/// `epigraph_engine::bba_retract::is_vacuous_cache` (which reads the engine's
/// atom-cache row, not these columns), so `--expect-vacuous` holds exactly the
/// caches the retraction path would not call vacuous.
#[must_use]
pub fn is_vacuous(c: &CacheColumns) -> bool {
    const EPS: f64 = 1e-9;
    let near = |v: Option<f64>, want: f64| v.is_some_and(|v| (v - want).abs() < EPS);
    near(c.belief, 0.0)
        && near(c.plausibility, 1.0)
        && near(c.pignistic_prob, 0.5)
        && near(c.mass_on_missing, 0.0)
}

/// Whether `c` holds no cache, by `clear_claim_belief`'s own guard.
fn holds_no_cache(c: &CacheColumns) -> bool {
    c.belief.is_none()
        && c.plausibility.is_none()
        && c.pignistic_prob.is_none()
        && c.classification.is_none()
}

/// The image `clear_claim_belief` leaves on a claim whose cache was `before`.
fn cleared_image(before: &CacheColumns) -> CacheColumns {
    CacheColumns {
        belief: None,
        plausibility: None,
        pignistic_prob: None,
        mass_on_empty: None,
        mass_on_missing: None,
        belief_frame_id: before.belief_frame_id,
        classification: None,
    }
}

/// One cleared claim's record, held until the run is confirmed.
struct Pending {
    claim_id: Uuid,
    before: CacheColumns,
    written: CacheColumns,
}

/// The dry run (every statement, rolled back) or the applied clear.
///
/// # Errors
/// A statement failing (a lock not granted within `lock_timeout` among them),
/// a clear that declined or left more than NULL, `--confirm-count` not the
/// cleared count, or a wave record that cannot be written. The transaction is
/// rolled back in every case but a failed commit, so the database is
/// unchanged. A failure after the wave file was opened (a wave record or the
/// audit row) can leave that file behind holding records of the uncommitted
/// run; the error names it (a restore from it reports `already_restored`),
/// and the next run needs a new `--wave-out`. A failed commit may or may not
/// have committed; its error says so, and a restore from the wave file is
/// correct in both cases.
pub async fn run(
    conn: &mut PgConnection,
    o: &Options,
    out: &mut impl Write,
) -> anyhow::Result<Report> {
    // `wave_at` (`belief_cache::WaveRecord::at`): one value for the whole
    // run, read from the database clock in its own statement before the
    // transaction opens, so it precedes every timestamp the run's writes
    // stamp and a restore can compare `edges.created_at` against it.
    let wave_at: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *conn)
        .await?;
    let mut tx = conn.begin().await?;
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(&o.lock_timeout)
        .execute(&mut *tx)
        .await?;

    let mut report = Report::default();
    let mut pending = Vec::new();
    for &id in &o.claims {
        let (outcome, lost) = clear_one(&mut tx, id, o, &mut pending).await?;
        writeln!(out, "{} {id}", outcome.label())?;
        if let Some(m) = lost {
            writeln!(out, "open_world_lost {id} {m:?}")?;
            report.open_world_lost.push((id, m));
        }
        report.outcomes.push((id, Some(outcome)));
    }
    for outcome in Outcome::ALL {
        writeln!(out, "{}: {}", outcome.label(), report.count(outcome))?;
    }
    writeln!(out, "open_world_lost: {}", report.open_world_lost.len())?;

    if !o.apply {
        tx.rollback().await?;
        writeln!(
            out,
            "DRY RUN: rolled back; nothing was written. Re-run with --apply --confirm-count {} \
             --wave-out <path>.",
            pending.len()
        )?;
        return Ok(report);
    }

    let confirm = o.confirm_count.ok_or_else(|| anyhow!("validated"))?;
    if confirm != pending.len() {
        tx.rollback().await?;
        bail!(
            "--confirm-count {confirm} but this run would clear {}; rolled back, nothing was \
             written",
            pending.len()
        );
    }
    let wave_out = o.wave_out.as_ref().ok_or_else(|| anyhow!("validated"))?;
    // Once records are appended the wave file is on disk, so a later failure
    // cannot say "nothing was written": only the database write rolls back.
    let left_behind = || {
        format!(
            "the database write was rolled back; the wave file {} (and its sidecar) may \
             hold records of this uncommitted run (a restore from it reports \
             already_restored); re-run with a new --wave-out",
            wave_out.display()
        )
    };
    let log = WaveLog::open(wave_out, &o.wave, wave_at)
        .map_err(|e| anyhow!("{e}; the database write was rolled back; use a new --wave-out"))?;
    let cleared: Vec<Uuid> = pending.iter().map(|p| p.claim_id).collect();
    for p in pending {
        log.record_claim(p.claim_id, p.before, p.written)
            .map_err(|e| anyhow!("wave record: {e}; {}", left_behind()))?;
    }
    let held: Vec<Uuid> = report
        .outcomes
        .iter()
        .filter(|(_, oc)| {
            matches!(
                oc,
                Some(Outcome::HeldNotVacuous | Outcome::HeldOpenWorld | Outcome::Missing)
            )
        })
        .map(|(id, _)| *id)
        .collect();
    let details = json!({
        "wave": o.wave,
        "wave_at": wave_at,
        "expect_vacuous": o.expect_vacuous,
        "listed": o.claims.len(),
        "cleared": cleared,
        "held_or_missing": held,
        "open_world_lost": report
            .open_world_lost
            .iter()
            .map(|(id, m)| json!({ "claim_id": id, "open_world_mass": m }))
            .collect::<Vec<_>>(),
    });
    let (client_addr, _) = SecurityEventRepository::connection_origin_conn(&mut tx).await?;
    SecurityEventRepository::log_conn(
        &mut tx,
        &SecurityEventRow {
            id: Uuid::new_v4(),
            event_type: EVENT.to_string(),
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
    .with_context(|| format!("writing the audit row; {}", left_behind()))?;
    // A failed COMMIT is not always a rollback: a connection lost after the
    // server committed reports an error too. The wave file is then the run's
    // record, and a restore from it is correct either way.
    tx.commit().await.with_context(|| {
        format!(
            "commit: the outcome is unknown if the connection dropped mid-commit; the wave \
             file {} holds this run's records: restore_belief_cache --from it undoes the run \
             if it committed and reports already_restored if it did not; re-run with a new \
             --wave-out",
            wave_out.display()
        )
    })?;
    report.applied = true;
    writeln!(
        out,
        "APPLIED: committed. Undo: restore_belief_cache --from {}",
        wave_out.display()
    )?;
    if !report.open_world_lost.is_empty() {
        writeln!(
            out,
            "NOTE: the restore does not put back open_world_mass; the {} open_world_lost \
             line(s) above are its only record.",
            report.open_world_lost.len()
        )?;
    }
    Ok(report)
}

/// Lock, judge and (for [`Outcome::Cleared`]) clear one claim on `tx`.
/// Returns the outcome and, for a cleared claim whose non-zero
/// `open_world_mass` the clear zeroed, that value.
async fn clear_one(
    tx: &mut PgConnection,
    id: Uuid,
    o: &Options,
    pending: &mut Vec<Pending>,
) -> anyhow::Result<(Outcome, Option<f64>)> {
    let Some(before) = lock_cache(&mut *tx, id).await.map_err(|e| anyhow!(e))? else {
        return Ok((Outcome::Missing, None));
    };
    if holds_no_cache(&before) {
        return Ok((Outcome::AlreadyClear, None));
    }
    if o.expect_vacuous && !is_vacuous(&before) {
        return Ok((Outcome::HeldNotVacuous, None));
    }
    let open_world: Option<f64> =
        sqlx::query_scalar("SELECT open_world_mass FROM claims WHERE id = $1")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
    let lost = open_world.filter(|&m| m != 0.0);
    if lost.is_some() && !o.allow_open_world_loss {
        return Ok((Outcome::HeldOpenWorld, None));
    }
    let n = epigraph_db::MassFunctionRepository::clear_claim_belief(&mut *tx, id).await?;
    if n != 1 {
        bail!("clear_claim_belief cleared {n} rows of claim {id} (expected 1); rolled back");
    }
    let written = read_cache_columns(&mut *tx, &[id])
        .await?
        .remove(&id)
        .ok_or_else(|| anyhow!("claim {id} vanished inside the transaction; rolled back"))?;
    if written != cleared_image(&before) {
        bail!(
            "claim {id} does not read as cleared after clear_claim_belief ({written:?}); \
             rolled back"
        );
    }
    pending.push(Pending {
        claim_id: id,
        before,
        written,
    });
    Ok((Outcome::Cleared, lost))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cache(b: f64, p: f64, bp: f64, mm: f64) -> CacheColumns {
        CacheColumns {
            belief: Some(b),
            plausibility: Some(p),
            pignistic_prob: Some(bp),
            mass_on_empty: Some(0.0),
            mass_on_missing: Some(mm),
            belief_frame_id: None,
            classification: Some("not_enough_info".into()),
        }
    }

    #[test]
    fn vacuous_is_bel0_pl1_betp_half_no_missing_mass() {
        assert!(is_vacuous(&cache(0.0, 1.0, 0.5, 0.0)));
        assert!(is_vacuous(&cache(1e-12, 1.0 - 1e-12, 0.5, 0.0)));
        assert!(!is_vacuous(&cache(0.01, 1.0, 0.5, 0.0)));
        assert!(!is_vacuous(&cache(0.0, 0.99, 0.5, 0.0)));
        assert!(!is_vacuous(&cache(0.0, 1.0, 0.6, 0.0)));
        assert!(!is_vacuous(&cache(0.0, 1.0, 0.5, 0.1)));
        let mut no_betp = cache(0.0, 1.0, 0.5, 0.0);
        no_betp.pignistic_prob = None;
        assert!(!is_vacuous(&no_betp), "a missing column is not vacuous");
    }

    #[test]
    fn apply_needs_a_count_and_a_fresh_wave_file() {
        let dir = std::env::temp_dir().join(format!("clear-belief-cache-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let base = Options {
            claims: vec![Uuid::new_v4()],
            expect_vacuous: false,
            allow_open_world_loss: false,
            apply: true,
            confirm_count: Some(1),
            wave_out: Some(dir.join("w.jsonl")),
            wave: "t".into(),
            lock_timeout: "5s".into(),
        };
        validate(&base).expect("a complete apply");
        validate(&Options {
            apply: false,
            confirm_count: None,
            wave_out: None,
            ..base.clone()
        })
        .expect("a dry run needs neither");
        assert!(validate(&Options {
            confirm_count: None,
            ..base.clone()
        })
        .is_err());
        assert!(validate(&Options {
            wave_out: None,
            ..base.clone()
        })
        .is_err());
        assert!(validate(&Options {
            claims: vec![],
            ..base.clone()
        })
        .is_err());
        std::fs::write(scoped_sidecar_path(&dir.join("w.jsonl")), "").unwrap();
        let err = validate(&base).unwrap_err().to_string();
        assert!(err.contains("already exists"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
