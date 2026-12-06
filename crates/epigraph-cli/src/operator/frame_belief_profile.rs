//! `frame-belief-profile set`: write a frame's `belief_profile` override
//! object (backlog 8773a687) through
//! `epigraph_engine::belief_profile::set_frame_overrides`, and refuse the
//! write unless it scheduled the recompute of every cached belief it moves
//! (ruling a2162099 on backlog 4d14e902).
//!
//! In ONE transaction:
//!
//! 1. the frame's row is locked (`FOR NO KEY UPDATE`: concurrent writers of
//!    the frame wait, BBA and cache writes that reference it do not) and its
//!    current object read; an object equal to the stored one is reported
//!    UNCHANGED and nothing is written (it would queue nothing and move no
//!    cache). Equal is jsonb equality, compared in the database, the same
//!    test 404's trigger uses to decide whether the tier changed (`1` and
//!    `1.0` are one value there; they are not as `serde_json::Value`s);
//! 2. the object is written with `set_frame_overrides` (the Rust check, then
//!    404's guard in the database);
//! 3. the claims the frame's tier folds into are counted: every claim with a
//!    BBA on the frame and every claim whose cache records it
//!    (`claims.belief_frame_id`), the set migration 404's enqueue trigger
//!    queues. Each must have a `frame_profile` queue row inserted by THIS
//!    transaction (its `xmin` is this transaction's id, so a row another
//!    session committed meanwhile for the same claim does not count), else
//!    the run is REFUSED and rolled back (nothing written, nothing queued).
//!    That is the
//!    ruling's "refuse an override write unless it schedules the affected
//!    frame's recompute", checked rather than assumed: a database without
//!    404's trigger (or with it disabled) refuses here;
//! 4. a dry run (the default) rolls back and prints what it would have done,
//!    including the count queued; `--apply` wants that count back as
//!    `--confirm-count` (a world frame queues nearly the corpus), writes one
//!    `security_events` row (`operator.frame_belief_profile_set`) with the old
//!    and new objects, and commits.
//!
//! The queued claims are refolded by the maintenance drain
//! (`recompute_claim_belief --from-queue`); this verb does not recompute.
//!
//! Maintenance-only, as every `epigraph-operator` verb is: it connects on
//! [`super::DSN_ENV`] alone and refuses a session user that is not a member
//! of `epigraph_maintenance`.

use anyhow::{bail, Context};
use epigraph_db::{SecurityEventRepository, SecurityEventRow};
use epigraph_engine::belief_profile::{
    set_frame_overrides, validate_overrides, OverrideWriteError,
};
use serde_json::{json, Value};
use sqlx::{Connection, PgConnection};
use std::io::Write;
use uuid::Uuid;

/// The audit row's event type.
pub const EVENT: &str = "operator.frame_belief_profile_set";

/// The queue reason migration 404's trigger writes.
pub const QUEUE_REASON: &str = "frame_profile";

/// The run's options.
#[derive(Debug, Clone)]
pub struct Options {
    pub frame: Uuid,
    /// The override object, stored verbatim.
    pub overrides: Value,
    pub reason: String,
    pub apply: bool,
    /// The count the dry run printed; required with `--apply`.
    pub confirm_count: Option<u64>,
}

/// Refuse a bad option set before any connection: a blank reason, an object
/// the read path would ignore, or `--apply` without `--confirm-count`.
///
/// # Errors
/// As above; nothing is connected to.
pub fn validate(o: &Options) -> anyhow::Result<()> {
    if o.reason.trim().is_empty() {
        bail!("frame-belief-profile set needs --reason (it is recorded in the audit row)");
    }
    validate_overrides(&o.overrides)
        .map_err(|e| anyhow::anyhow!("belief_profile override refused: {e}; nothing was done"))?;
    if o.apply && o.confirm_count.is_none() {
        bail!(
            "--apply needs --confirm-count N, the number of claims the dry run said it queues; \
             run without --apply first"
        );
    }
    Ok(())
}

/// What a run did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Report {
    /// The stored object already equals the new one; nothing written.
    Unchanged,
    /// The write and its queued recompute (rolled back in a dry run).
    Written { queued: u64, applied: bool },
}

/// Read an object from `--json TEXT` or `--file F` (exactly one).
///
/// # Errors
/// Neither or both given, an unreadable file, or text that is not JSON.
pub fn read_overrides(
    json_text: Option<&str>,
    file: Option<&std::path::Path>,
) -> anyhow::Result<Value> {
    let text = match (json_text, file) {
        (Some(t), None) => t.to_string(),
        (None, Some(p)) => {
            std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?
        }
        _ => bail!("frame-belief-profile set needs exactly one of --json / --file"),
    };
    serde_json::from_str(&text).context("the override is not JSON")
}

/// The dry run or the applied write. See the module docs.
///
/// # Errors
/// No such frame; the object refused (by the Rust check or 404's guard);
/// the write not scheduling the recompute of every claim it moves (REFUSED,
/// rolled back); `--confirm-count` differing from the count; a statement
/// failing. Nothing is committed on any error.
pub async fn run(
    conn: &mut PgConnection,
    o: &Options,
    out: &mut impl Write,
) -> anyhow::Result<Report> {
    let mut tx = conn.begin().await?;
    // `unchanged` is jsonb equality in the database, as 404's trigger WHEN
    // clause tests it: comparing `serde_json::Value`s instead would call
    // `{"x": 1}` and `{"x": 1.0}` different, write, queue nothing (the
    // trigger sees no change) and refuse with a message about a missing
    // trigger.
    let row: Option<(String, Option<Value>, bool)> = sqlx::query_as(
        "SELECT name, properties -> 'belief_profile', \
                (properties -> 'belief_profile') IS NOT DISTINCT FROM $2::jsonb \
           FROM public.frames WHERE id = $1 \
         FOR NO KEY UPDATE",
    )
    .bind(o.frame)
    .bind(&o.overrides)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((name, old, unchanged)) = row else {
        bail!("no frame {}; nothing was changed", o.frame);
    };
    writeln!(out, "frame {} ({name:?})", o.frame)?;
    writeln!(
        out,
        "belief_profile: {} -> {}",
        old.as_ref()
            .map_or_else(|| "absent".to_string(), Value::to_string),
        o.overrides
    )?;
    if unchanged {
        tx.rollback().await?;
        writeln!(
            out,
            "UNCHANGED: the frame already holds this object; nothing was written"
        )?;
        return Ok(Report::Unchanged);
    }

    let mark: i64 =
        sqlx::query_scalar("SELECT COALESCE(max(id), 0) FROM public.belief_recompute_queue")
            .fetch_one(&mut *tx)
            .await
            .context("reading the recompute queue")?;

    set_frame_overrides(&mut tx, o.frame, &o.overrides)
        .await
        .map_err(|e| match e {
            OverrideWriteError::Invalid(why) => {
                anyhow::anyhow!("belief_profile override refused: {why}; nothing was written")
            }
            OverrideWriteError::Db(db) => {
                anyhow::anyhow!("the write failed: {db}; nothing was written")
            }
        })?;

    // The claims the frame's tier folds into (migration 404's trigger set),
    // and how many of them have no `frame_profile` row this write added.
    // Counted in the database: a world frame's set is nearly the corpus. A
    // BBA committed on the frame since the write is counted unscheduled
    // (its row is 386's `mass_function`), which refuses: the safe side.
    // "This write added" is `q.xmin` = this transaction's id, not only
    // `id > mark`: under READ COMMITTED a `frame_profile` row another
    // session commits for the same claim after `mark` (a tier write on
    // another frame sharing the claim) would otherwise satisfy the check
    // even with this frame's trigger disabled. `run` opens a top-level
    // transaction and 404's trigger has no exception block, so the rows it
    // inserts carry the top-level id; were they ever in a subtransaction
    // the check would refuse, not pass.
    let (affected, unscheduled): (i64, i64) = sqlx::query_as(
        "WITH affected AS ( \
             SELECT mf.claim_id FROM public.mass_functions mf WHERE mf.frame_id = $1 \
             UNION \
             SELECT c.id FROM public.claims c WHERE c.belief_frame_id = $1) \
         SELECT count(*), \
                count(*) FILTER (WHERE NOT EXISTS ( \
                    SELECT 1 FROM public.belief_recompute_queue q \
                     WHERE q.claim_id = a.claim_id AND q.id > $2 AND q.reason = $3 \
                       AND q.xmin = pg_catalog.pg_current_xact_id()::xid)) \
           FROM affected a",
    )
    .bind(o.frame)
    .bind(mark)
    .bind(QUEUE_REASON)
    .fetch_one(&mut *tx)
    .await
    .context("reading back the queued recompute")?;
    if unscheduled > 0 {
        tx.rollback().await?;
        bail!(
            "REFUSED: the write did not schedule the recompute of {unscheduled} of the frame's \
             {affected} claim(s) (no `{QUEUE_REASON}` row in belief_recompute_queue): is migration 404's \
             trigger frames_enqueue_belief_recompute_profile installed and enabled? Rolled back; \
             nothing was written"
        );
    }
    let queued = u64::try_from(affected).unwrap_or(0);
    writeln!(
        out,
        "claims queued for recompute (reason {QUEUE_REASON}): {queued}"
    )?;

    if !o.apply {
        tx.rollback().await?;
        writeln!(
            out,
            "DRY RUN: written, queued and rolled back; nothing was written. --apply \
             --confirm-count {queued} commits it with its audit row."
        )?;
        return Ok(Report::Written {
            queued,
            applied: false,
        });
    }
    if o.confirm_count != Some(queued) {
        tx.rollback().await?;
        bail!(
            "--confirm-count {} does not match the {queued} claim(s) this write queues; rolled \
             back, nothing was written",
            o.confirm_count
                .map_or_else(|| "(none)".to_string(), |c| c.to_string())
        );
    }
    let details = json!({
        "tool": "epigraph-operator",
        "command": "frame-belief-profile set",
        "operator": super::restrict::operator_details(&mut tx).await?,
        "frame": { "id": o.frame, "name": name },
        "old": old,
        "new": o.overrides,
        "queued": queued,
        "queue_reason": QUEUE_REASON,
        "reason": o.reason,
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
            created_at: chrono::Utc::now(),
        },
    )
    .await
    .context("writing the audit row")?;
    tx.commit().await.context("committing")?;
    writeln!(
        out,
        "APPLIED: frame {} belief_profile set; {queued} claim(s) queued for recompute; audit row \
         {EVENT}",
        o.frame
    )?;
    Ok(Report::Written {
        queued,
        applied: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(overrides: Value, reason: &str, apply: bool, confirm: Option<u64>) -> Options {
        Options {
            frame: Uuid::nil(),
            overrides,
            reason: reason.to_string(),
            apply,
            confirm_count: confirm,
        }
    }

    #[test]
    fn options_are_refused_before_any_connection() {
        let ok = json!({ "testimonial_ceiling": 0.2 });
        assert!(validate(&opts(ok.clone(), "why", false, None)).is_ok());
        assert!(validate(&opts(ok.clone(), "why", true, Some(3))).is_ok());
        assert!(
            validate(&opts(ok.clone(), "  ", false, None)).is_err(),
            "blank reason"
        );
        assert!(
            validate(&opts(ok, "why", true, None)).is_err(),
            "apply unconfirmed"
        );
        let bad = json!({ "testimonial_ceiling": 1.5 });
        assert!(
            validate(&opts(bad, "why", false, None)).is_err(),
            "invalid object"
        );
    }

    #[test]
    fn the_object_comes_from_exactly_one_source() {
        assert_eq!(
            read_overrides(Some("{\"a\": 1}"), None).unwrap(),
            json!({ "a": 1 })
        );
        assert!(read_overrides(None, None).is_err());
        assert!(read_overrides(Some("{}"), Some(std::path::Path::new("x"))).is_err());
        assert!(read_overrides(Some("not json"), None).is_err());
    }
}
