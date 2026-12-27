//! `reconcile-hash-agent-duplicates`: collapse the CURRENT claims that share
//! one `(content_hash, agent_id)` into one survivor per group, through the
//! audited dedup act (backlog 5ff7a0c9).
//!
//! # Why
//!
//! Migration 150 dropped the full `UNIQUE (content_hash, agent_id)`
//! constraint; claim writers now serialize on a transaction-scoped
//! advisory lock (`ClaimRepository::lock_content_hash_agent`), and not every
//! writer looks for an existing row under it. The target (migrations/README.md) is a partial unique
//! index `(content_hash, agent_id) WHERE is_current`, which cannot be built
//! while live duplicate groups exist. This verb reconciles those groups; the
//! index migration is a follow-up, after it has run.
//!
//! # The groups, and which claim survives
//!
//! A group is every committed claim with `is_current` sharing one
//! `(content_hash, agent_id)`, when there are at least two ([`plan`]). A claim
//! that waits for review or was rejected (migration 417) is in no group. Its survivor is the
//! OLDEST member (`created_at`, then id), except that a member which itself
//! supersedes a claim cannot be marked a duplicate (the act refuses a claim
//! that already has a `supersedes`), so when exactly one member supersedes
//! something, that member survives. Every other member is collapsed into the
//! survivor.
//!
//! # Held
//!
//! Counted, never written:
//!
//! * `cross_group` groups: the members differ in owner group or visibility.
//!   A collapse moves the duplicate's derived rows into the survivor's
//!   tenancy, and which copy's readers keep it is not this verb's decision.
//!   Always on (`--hold-cross-group` is accepted and is the only behaviour).
//! * `successors` groups: two or more members supersede a claim, so no member
//!   can be the survivor of all the others.
//! * `unmarked` pairs: a retracted dedup identity edge joins the member and
//!   the survivor (an un-mark ruled them distinct, and an un-mark sticks).
//!
//! # Deploy order
//!
//! Run this AFTER `legacy-dedup-residue` (its strip, then its
//! `--convert-exact`). Nothing here enforces that: run first, a collapse can
//! retire the claim a legacy P1 row's `deduped_into` names, which turns that
//! row into a P3 the residue verb strips instead of converting, and the
//! duplicate signal it carried is lost.
//!
//! # Survivor, and an existing canonical
//!
//! The survivor rule does not ask whether a member is already the canonical
//! of retired duplicates. Collapsing such a member chains them onto a retired
//! canonical, and their un-mark is refused until this collapse is undone.
//! The semantic sweep's rule (highest truth value, then earliest) does not
//! ask either; preferring an existing canonical is a follow-up.
//!
//! # Run shape
//!
//! Maintenance DSN only (`operator::connect`), asserted able to bypass row
//! security (a filtered census would short the counts and miss a retracted
//! identity edge). The census reads every current committed
//! claim grouped by `(content_hash, agent_id)`, ONCE (it is heavy:
//! `--statement-timeout`); a dry run does it in a READ ONLY transaction and
//! prints the counts and a bounded sample of groups (ids only). `--apply`
//! needs `--confirm-count` (the dry run's `to_collapse`, capped by `--limit`),
//! `--manifest-out` (a new file), `--reason` and `--acting-agent` (an existing
//! agent, named in every audit row). It holds the semantic sweep's advisory
//! lock for the whole run (never beside `sweep_semantic_duplicates --apply`
//! or a `legacy-dedup-residue --convert-exact`). Each pair goes through
//! `dedup_sweep::collapse_pair`: the dedup act and its `cascade.deferred` row
//! in one transaction, which first takes both claims' `(content_hash,
//! agent_id)` dedup lock and re-checks the pair (both still current, same
//! hash, agent and tenancy, not un-marked; a changed pair is skipped and
//! counted), then the administrative cascade answering the deferral. Each
//! pair's outcome is a manifest line, and each batch of `--batch-size` pairs
//! ends with one `security_events` row. A re-run (a new manifest) picks up
//! what is left.
//!
//! # Reversal
//!
//! `unmark_duplicate` on each collapsed duplicate (the manifest names them);
//! the un-marked pair is then held by every later run.

use super::manifest;
use anyhow::{anyhow, bail, Context};
use epigraph_db::repos::claim::{DUPLICATE_IDENTITY_PROPERTY, DUPLICATE_IDENTITY_RELATIONSHIP};
use epigraph_db::repos::maintenance_lock;
use epigraph_service::dedup_sweep::{collapse_pair, CollapseSpec, PairGuard};
use serde_json::json;
use sqlx::{Connection, PgConnection};
use std::collections::HashSet;
use std::io::Write;
use std::path::PathBuf;
use uuid::Uuid;

/// The manifest's `manifest` key, and the identity edge's provenance `tool`.
pub const OPERATION: &str = "reconcile-hash-agent-duplicates";
/// The manifest format version this build writes.
pub const VERSION: i64 = 1;
/// `security_events.event_type` of an applied batch.
pub const EVENT_APPLY: &str = "claim.hash_agent_duplicates_reconciled";
/// The largest batch a run takes.
pub const MAX_BATCH: usize = 10_000;
/// How a collapse appears in its audit trail.
pub const SPEC: CollapseSpec<'static> = CollapseSpec {
    tool: OPERATION,
    deferral_reason: "recorded by epigraph-operator reconcile-hash-agent-duplicates with its \
                      act; the verb applies the administrative cascade next, and the \
                      maintenance replay applies it if the verb did not",
    replayed_by: OPERATION,
};

/// One member of a group, as the census reads it (members in `created_at`,
/// then id, order).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub id: Uuid,
    /// It supersedes a claim (`supersedes IS NOT NULL`).
    pub successor: bool,
}

/// One live `(content_hash, agent_id)` group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    /// Oldest first.
    pub members: Vec<Member>,
    /// The members differ in owner group or visibility.
    pub cross_group: bool,
}

/// The census, planned.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub groups: usize,
    /// Every member but one per group: what blocks the partial index.
    pub excess: usize,
    pub held_cross_group_groups: usize,
    pub held_cross_group_rows: usize,
    pub held_successor_groups: usize,
    pub held_successor_rows: usize,
    pub held_unmarked_pairs: usize,
    /// `(duplicate, survivor)`, in group order.
    pub collapse: Vec<(Uuid, Uuid)>,
    /// The first groups' survivor and duplicates, for the sample.
    pub sample: Vec<(Uuid, Vec<Uuid>)>,
}

/// Plan every group (module doc, "The groups" and "Held"). `unmarked` holds
/// each un-marked pair as `(least, greatest)`; `sample` caps the sample.
#[must_use]
pub fn plan(groups: &[Group], unmarked: &HashSet<(Uuid, Uuid)>, sample: usize) -> Plan {
    let mut p = Plan {
        groups: groups.len(),
        ..Plan::default()
    };
    for g in groups {
        let extra = g.members.len().saturating_sub(1);
        p.excess += extra;
        if g.cross_group {
            p.held_cross_group_groups += 1;
            p.held_cross_group_rows += extra;
            continue;
        }
        let successors: Vec<&Member> = g.members.iter().filter(|m| m.successor).collect();
        let survivor = match successors.as_slice() {
            [] => g.members[0].id,
            [one] => one.id,
            _ => {
                p.held_successor_groups += 1;
                p.held_successor_rows += extra;
                continue;
            }
        };
        let mut dups = Vec::new();
        for m in g.members.iter().filter(|m| m.id != survivor) {
            let key = if m.id < survivor {
                (m.id, survivor)
            } else {
                (survivor, m.id)
            };
            if unmarked.contains(&key) {
                p.held_unmarked_pairs += 1;
                continue;
            }
            p.collapse.push((m.id, survivor));
            dups.push(m.id);
        }
        if !dups.is_empty() && p.sample.len() < sample {
            p.sample.push((survivor, dups));
        }
    }
    p
}

/// The run's options.
#[derive(Debug, Clone)]
pub struct Options {
    pub apply: bool,
    pub confirm_count: Option<u64>,
    pub manifest_out: Option<PathBuf>,
    pub reason: String,
    pub acting_agent: Option<Uuid>,
    pub batch_size: usize,
    pub limit: Option<usize>,
    pub sample: usize,
    pub statement_timeout: String,
}

/// Refuse a bad option set before any connection.
///
/// # Errors
/// `--batch-size` out of range; `--limit 0`; under `--apply`, a missing
/// `--confirm-count`, `--manifest-out`, `--reason` or `--acting-agent`, or a
/// manifest path that exists.
pub fn validate(o: &Options) -> anyhow::Result<()> {
    if o.batch_size == 0 || o.batch_size > MAX_BATCH {
        bail!("--batch-size must be 1..={MAX_BATCH}");
    }
    if o.limit == Some(0) {
        bail!("--limit must be at least 1");
    }
    if o.apply {
        if o.confirm_count.is_none() {
            bail!("--apply needs --confirm-count <the dry run's to_collapse>");
        }
        let Some(path) = &o.manifest_out else {
            bail!("--apply needs --manifest-out <a new file>");
        };
        if path.exists() {
            bail!(
                "--manifest-out {} exists; a manifest is never overwritten, so a resumed run \
                 needs a new path",
                path.display()
            );
        }
        if o.reason.trim().is_empty() {
            bail!("--apply needs --reason <text>");
        }
        if o.acting_agent.is_none() {
            bail!(
                "--apply needs --acting-agent <agent uuid>: every collapse is attributed to it \
                 in its audit rows"
            );
        }
    }
    Ok(())
}

/// The pairs this run acts on: the plan's, capped by `--limit`.
#[must_use]
pub fn run_count(p: &Plan, o: &Options) -> usize {
    o.limit
        .map_or(p.collapse.len(), |l| p.collapse.len().min(l))
}

/// The dry run's report lines.
#[must_use]
pub fn describe(p: &Plan) -> Vec<String> {
    let mut out = vec![
        format!(
            "GROUPS: {} live (content_hash, agent_id) group(s) among current claims; excess \
             rows {}",
            p.groups, p.excess
        ),
        format!(
            "HELD cross_group: {} group(s), {} excess row(s)",
            p.held_cross_group_groups, p.held_cross_group_rows
        ),
        format!(
            "HELD successors: {} group(s), {} excess row(s)",
            p.held_successor_groups, p.held_successor_rows
        ),
        format!("HELD unmarked: {} pair(s)", p.held_unmarked_pairs),
        format!("to_collapse {}", p.collapse.len()),
    ];
    for (survivor, dups) in &p.sample {
        let dups: Vec<String> = dups.iter().map(ToString::to_string).collect();
        out.push(format!("SAMPLE survivor {survivor} <- {}", dups.join(", ")));
    }
    out
}

/// What a run did.
#[derive(Debug, Default, Clone)]
pub struct Report {
    pub plan: Plan,
    pub batches: usize,
    pub collapsed: u64,
    pub left_to_replay: u64,
    pub changed: u64,
    pub failures: Vec<String>,
}

type GroupRow = (Vec<Uuid>, Vec<bool>, bool);

async fn census(conn: &mut PgConnection, o: &Options) -> anyhow::Result<Plan> {
    let mut tx = conn.begin().await?;
    if !o.apply {
        sqlx::query("SET TRANSACTION READ ONLY")
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("SELECT set_config('statement_timeout', $1, true)")
        .bind(&o.statement_timeout)
        .execute(&mut *tx)
        .await?;
    let rows: Vec<GroupRow> = sqlx::query_as(
        "-- VISIBILITY-EXEMPT: the maintenance connection; the census is corpus-wide.
         SELECT array_agg(c.id ORDER BY c.created_at, c.id), \
                array_agg(c.supersedes IS NOT NULL ORDER BY c.created_at, c.id), \
                count(DISTINCT (c.owner_group_id, c.visibility::text)) > 1 \
           FROM claims c \
          WHERE c.is_current AND c.candidate_state = 'committed' \
          GROUP BY c.content_hash, c.agent_id \
         HAVING count(*) > 1 \
          ORDER BY min(c.created_at), min(c.id::text)",
    )
    .fetch_all(&mut *tx)
    .await
    .context("the reconcile-hash-agent-duplicates census")?;
    let groups: Vec<Group> = rows
        .into_iter()
        .map(|(ids, successors, cross_group)| Group {
            members: ids
                .into_iter()
                .zip(successors)
                .map(|(id, successor)| Member { id, successor })
                .collect(),
            cross_group,
        })
        .collect();
    let ids: Vec<Uuid> = groups
        .iter()
        .flat_map(|g| g.members.iter().map(|m| m.id))
        .collect();
    let unmarked: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "-- VISIBILITY-EXEMPT: the maintenance connection.
         SELECT DISTINCT LEAST(e.source_id, e.target_id), GREATEST(e.source_id, e.target_id) \
           FROM edges e \
          WHERE e.source_id = ANY($1) AND e.source_type = 'claim' \
            AND e.target_id = ANY($1) AND e.target_type = 'claim' \
            AND e.source_id <> e.target_id \
            AND e.relationship = $2 AND e.valid_to IS NOT NULL AND e.properties ? $3",
    )
    .bind(&ids)
    .bind(DUPLICATE_IDENTITY_RELATIONSHIP)
    .bind(DUPLICATE_IDENTITY_PROPERTY)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(plan(
        &groups,
        &unmarked.into_iter().collect::<HashSet<_>>(),
        o.sample,
    ))
}

/// The census, then (under `--apply`) the batches, on the maintenance session.
///
/// # Errors
/// The census fails; under `--apply`, the sweep's lock is held,
/// `--acting-agent` is not an agent, `--confirm-count` differs, or the
/// manifest cannot be written. A failed pair is in [`Report::failures`].
pub async fn run(
    session: &mut epigraph_db::MaintenanceSession<'_>,
    o: &Options,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<Report> {
    let (conn, viewer) = session.split();
    if !o.apply {
        let p = census(conn, o).await?;
        for line in describe(&p) {
            writeln!(out, "{line}")?;
        }
        writeln!(
            out,
            "DRY RUN: read-only; nothing was written. --apply --confirm-count {} \
             --acting-agent <uuid> --manifest-out <new file> --reason <text> collapses them{}.",
            run_count(&p, o),
            o.limit
                .map_or(String::new(), |l| format!(" (capped by --limit {l})")),
        )?;
        return Ok(Report {
            plan: p,
            ..Report::default()
        });
    }
    if !maintenance_lock::try_take(&mut *conn, maintenance_lock::SWEEP_LOCK_KEY).await? {
        bail!(
            "refusing --apply: the semantic sweep's lock is held (a sweep_semantic_duplicates \
             --apply or a legacy-dedup-residue --convert-exact is running); nothing was written"
        );
    }
    let result = apply(conn, viewer, o, session_user, out).await;
    let _ = maintenance_lock::release(&mut *conn, maintenance_lock::SWEEP_LOCK_KEY).await;
    result
}

async fn apply(
    conn: &mut PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    o: &Options,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<Report> {
    let p = census(conn, o).await?;
    for line in describe(&p) {
        writeln!(out, "{line}")?;
    }
    let count = run_count(&p, o);
    let confirm = o.confirm_count.ok_or_else(|| anyhow!("validated"))?;
    if confirm != count as u64 {
        bail!(
            "refusing --apply: --confirm-count {confirm} is not this run's to_collapse {count}; \
             re-run the dry run and repeat its count. Nothing was written"
        );
    }
    let agent = o.acting_agent.ok_or_else(|| anyhow!("validated"))?;
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM agents WHERE id = $1)")
        .bind(agent)
        .fetch_one(&mut *conn)
        .await?;
    if !exists {
        bail!(
            "--acting-agent {agent} is not an agent; every collapse is attributed to it in its \
             audit rows. Nothing was written"
        );
    }
    let path = o
        .manifest_out
        .as_ref()
        .ok_or_else(|| anyhow!("validated"))?;
    let mut manifest = manifest::Writer::create_new(
        path,
        &json!({
            "manifest": OPERATION,
            "version": VERSION,
            "created_at": chrono::Utc::now().to_rfc3339(),
            "session_user": session_user,
            "reason": o.reason,
            "acting_agent": agent,
            "confirm_count": confirm,
        }),
    )?;
    let mut report = Report {
        plan: p.clone(),
        ..Report::default()
    };
    let pairs: Vec<(Uuid, Uuid)> = p.collapse.iter().take(count).copied().collect();
    for (i, chunk) in pairs.chunks(o.batch_size).enumerate() {
        let batch = i + 1;
        let (mut collapsed, mut changed, mut failed) = (0u64, 0u64, 0u64);
        for (dup, survivor) in chunk {
            let r = collapse_pair(
                &mut *conn,
                viewer,
                agent,
                *dup,
                *survivor,
                &SPEC,
                Some(PairGuard { same_agent: true }),
            )
            .await;
            let outcome = if r.skipped.is_some() {
                changed += 1;
                "changed"
            } else if !r.acted {
                "failed"
            } else if r.left_to_replay {
                "left_to_replay"
            } else if r.applied_event.is_some() {
                "collapsed"
            } else {
                "collapsed_cascade_failed"
            };
            collapsed += u64::from(r.acted);
            report.left_to_replay += u64::from(r.left_to_replay);
            failed += u64::from(!r.failures.is_empty());
            manifest.append_values(&[json!({
                "batch": batch,
                "duplicate": dup,
                "survivor": survivor,
                "outcome": outcome,
                "deferral_event": r.deferral,
                "applied_event": r.applied_event,
                "skipped": r.skipped,
                "failures": r.failures,
            })])?;
            report.failures.extend(r.failures);
        }
        sqlx::query(
            "INSERT INTO public.security_events (event_type, agent_id, success, details) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(EVENT_APPLY)
        .bind(agent)
        .bind(failed == 0)
        .bind(json!({
            "reason": o.reason,
            "session_user": session_user,
            "batch": batch,
            "pairs": chunk.len(),
            "collapsed": collapsed,
            "changed": changed,
            "failed": failed,
            "confirm_count": confirm,
            "manifest": path.display().to_string(),
        }))
        .execute(&mut *conn)
        .await?;
        manifest.append_values(&[json!({ "committed_batch": batch })])?;
        report.batches += 1;
        report.collapsed += collapsed;
        report.changed += changed;
    }
    writeln!(
        out,
        "APPLIED: collapsed {} pair(s) in {} batch(es) ({} left to the replay timer, {} changed \
         since the census, {} failure(s)); manifest {}",
        report.collapsed,
        report.batches,
        report.left_to_replay,
        report.changed,
        report.failures.len(),
        path.display()
    )?;
    for f in &report.failures {
        writeln!(out, "  FAILED {f}")?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(id: Uuid, successor: bool) -> Member {
        Member { id, successor }
    }

    #[test]
    fn the_oldest_survives_unless_one_member_is_a_successor() {
        let (a, b, c) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let g = Group {
            members: vec![m(a, false), m(b, false), m(c, false)],
            cross_group: false,
        };
        let p = plan(std::slice::from_ref(&g), &HashSet::new(), 5);
        assert_eq!(p.collapse, vec![(b, a), (c, a)]);
        assert_eq!(p.excess, 2);

        let g = Group {
            members: vec![m(a, false), m(b, true), m(c, false)],
            cross_group: false,
        };
        let p = plan(&[g], &HashSet::new(), 5);
        assert_eq!(p.collapse, vec![(a, b), (c, b)]);

        let g = Group {
            members: vec![m(a, true), m(b, true), m(c, false)],
            cross_group: false,
        };
        let p = plan(&[g], &HashSet::new(), 5);
        assert!(p.collapse.is_empty());
        assert_eq!((p.held_successor_groups, p.held_successor_rows), (1, 2));
    }

    #[test]
    fn cross_group_groups_and_unmarked_pairs_are_held() {
        let (a, b, c) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let cross = Group {
            members: vec![m(a, false), m(b, false)],
            cross_group: true,
        };
        let p = plan(&[cross], &HashSet::new(), 5);
        assert!(p.collapse.is_empty());
        assert_eq!((p.held_cross_group_groups, p.held_cross_group_rows), (1, 1));

        let g = Group {
            members: vec![m(a, false), m(b, false), m(c, false)],
            cross_group: false,
        };
        let key = if a < c { (a, c) } else { (c, a) };
        let p = plan(&[g], &HashSet::from([key]), 5);
        assert_eq!(p.collapse, vec![(b, a)]);
        assert_eq!(p.held_unmarked_pairs, 1);
    }
}
