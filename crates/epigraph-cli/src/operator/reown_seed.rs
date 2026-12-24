//! `reown-seed`: re-home the rows migration 074's seed arm stamped onto the
//! memberless seed group (`00000000-0000-0000-0000-00000000dead`) before
//! migration 216 closed that arm to superusers (backlog 4785ff1b).
//!
//! 216 made the seed arm need an EXPLICIT grant of `epigraph_seed`, and said
//! what it left out: "It does not move the rows already stamped onto the seed
//! group (operator data work)". Those rows are public, so they stay readable,
//! but the seed group has no members by design: nobody can act as their owner
//! (share, restrict, regroup, supersede through the owner paths), group-scoped
//! views omit them, and their ownership still spreads by inheritance (a
//! successor, a new step or a new BBA of a seed claim is born seed-owned). No
//! earlier verb takes them: `reown-claims` holds a seed owner
//! (`owner_is_takeable`), and `regroup-claims` and `reown-workflows` refuse the
//! seed group as a source.
//!
//! The operator's rule, two acts:
//!
//! * `reown-seed claims`: every claim the seed group owns moves to its
//!   AUTHOR's own personal group (the creator test of
//!   [`super::authors_personal_group`]); visibility is kept. A claim whose
//!   author has no such group is HELD: it is never handed to the world, to the
//!   operator or to anyone else in its author's place.
//!
//!   `--carry-non-public-for <claims-file>` (backlog 6130955b) is the
//!   operator's audited per-claim opt-in for one more shape: a seed claim
//!   whose only rule-3 hold is NON-PUBLIC EDGES (an edge to a group-private
//!   claim is that group's, by the edges trigger's meet). For exactly the
//!   listed ids rule 3 is waived for edges, and those edges move with the
//!   claim UNCHANGED: a public-to-public owner change does not move a
//!   non-public edge's meet, so its readers are the same before and after
//!   (the batch refuses any change). Every unlisted claim keeps rule 3 and is
//!   HELD; a listed claim with a non-public row of any OTHER table (which the
//!   trigger would widen to public), or a public edge with a non-public
//!   endpoint (which it would narrow), is still HELD. The manifest records
//!   each carried edge's owner, visibility and co-owner like every row, its
//!   header and the audit row name the listed ids and the edges each
//!   carried, and `reown-reverse` restores them exactly.
//! * `reown-seed workflows --target-group G`: every workflow lineage with a
//!   seed-owned generation moves, as `reown-workflows --visibility keep` would
//!   move it, into a group the operator NAMES (an active team or community
//!   group the operator administers, or the operator's OWN personal group;
//!   never world, seed or another person's group). Only the seed generations
//!   move: when the target already owns the lineage's other generations
//!   (public or private to it), the seed ones join them and the target's are
//!   recorded as seen, never written (`reown_workflows::Act::reunites`). A
//!   lineage with a third group's generation is held whole. It refuses while
//!   any plan claim it would move is still seed-owned: run `claims` first
//!   (a seed plan claim `claims` HELD blocks it until that claim is ruled
//!   on).
//!
//! # Machinery reused, not re-implemented
//!
//! `claims` is `reown-claims` (`super::reown`) with [`Rule::Seed`] in place of
//! the operator-link rule, one target per author: the same guarded batches
//! (`FOR UPDATE` on the claims, `SHARE ROW EXCLUSIVE` on the cascade tables
//! with no key to `claims`, re-classification under the locks, the
//! per-table `pg_stat_xact_user_tables` census, the unstamped `epigraph_app`
//! readability check by key, Atlas epochs and `behavioral_executions` follows
//! accounted for), the same rule 3 (every row it carries is public before and
//! after, so nobody gains or loses a row; `--carry-non-public-for` waives it
//! for the listed claims' edges only), and derived rows follow the claim
//! through `epigraph_propagate_tenancy` (a writer-owned row keeps its writer's
//! group, an edge is not rewritten: migrations 114, 120, 168). `workflows` is
//! `reown-workflows` with its seed-source path (`reown_workflows::Options::
//! from_seed`).
//!
//! # Selection is the predicate
//!
//! Both acts select by `owner_group_id = seed`, not by an id list, so a row
//! that inherited seed ownership between the dry run and the apply is in the
//! plan. `--apply` needs `--confirm-count` (the dry run's eligible count,
//! repeated back): a population that grew since the dry run refuses rather
//! than moving rows nobody saw.
//!
//! # Authority, audit, undo
//!
//! The seed group has no admin to ask, so the act is a registered human
//! operator's (`--operator`), carrying `--ruling` and `--reason` into the
//! manifest and one `security_events` row per applied act
//! ([`EVENT_CLAIMS`]; the workflows act writes `reown-workflows`'
//! `operator.workflows_reowned` with `command = "reown-seed workflows"`). The
//! manifest is written and fsynced before the first write; `reown-reverse
//! --manifest` undoes either act exactly (a claims manifest carries no single
//! target: each claim goes back from the owner its POST record names).
//!
//! # No new definer
//!
//! Every write here is one `reown-claims` and `reown-workflows` already make,
//! on the same SUPERUSER DSN those verbs need (the readability check switches
//! `session_user`; the standing maintenance login stays non-superuser), so no
//! new definer or migration is involved. `behavioral_executions` follows its
//! workflow through 240's own definer triggers.
//!
//! # What it leaves, and says so
//!
//! Each act ends with a `RESIDUE` census of what the seed group still owns in
//! the tables it is about (`claims`; `workflows` and `behavioral_executions`):
//! a run of a held lineage keeps its workflow's seed tenancy. Neither act
//! moves a seed-owned edge between claims (120: an edge is not rewritten with
//! its claim) nor a writer-owned row whose writer group is the seed group.
//! The other tables (edges, other roots) are not counted here: on a large corpus each needs a
//! sequential scan (no index covers `owner_group_id` on public rows). Count
//! them with a read-only `count(*) ... WHERE owner_group_id = <seed>` per
//! table after the acts.

use super::declared;
use super::manifest::{Sink, Writer};
use super::reown::{self, Caches, Classified, Ctx, DerivedMode, Hold, Known, Rule};
use super::reown_workflows;
use super::restrict::{operator_details, sha256_hex, write_audit};
use super::tables::{self, fetch_claims, ClaimRow};
use super::{authors_personal_group, SEED};
use anyhow::{bail, Context};
use serde_json::json;
use sqlx::PgConnection;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use uuid::Uuid;

/// The claims manifest header's `target_rule`: each claim's target is its
/// author's own personal group. `reown-reverse` reads it in place of a single
/// `target_group_id`.
pub const TARGET_RULE: &str = "author-personal-group";
/// The claims manifest header's `manifest`.
pub const MANIFEST: &str = "epigraph-operator reown-seed claims";
/// `security_events.event_type` of an applied claims act.
pub const EVENT_CLAIMS: &str = "operator.seed_claims_reowned";

/// Everything `reown-seed claims` was told.
#[derive(Clone, Debug)]
pub struct ClaimsOptions {
    pub operator: Uuid,
    pub manifest_out: PathBuf,
    pub apply: bool,
    pub confirm_count: Option<usize>,
    pub ruling: String,
    pub reason: String,
    pub batch_size: usize,
    pub lock_timeout: String,
    /// `--carry-non-public-for`: the claim ids whose non-public edges move
    /// with them (see the module doc). Empty without the flag.
    pub carry: BTreeSet<Uuid>,
}

/// Refuse obviously bad options before connecting.
///
/// # Errors
/// A zero batch size; under `--apply`, no `--confirm-count`, or an empty
/// ruling or reason.
pub fn validate_claims(opts: &ClaimsOptions) -> anyhow::Result<()> {
    if opts.batch_size == 0 {
        bail!("--batch-size must be at least 1");
    }
    validate_apply(opts.apply, opts.confirm_count, &opts.ruling, &opts.reason)
}

/// The `--apply` requirements both acts share.
///
/// # Errors
/// Under `--apply`: no `--confirm-count`, or an empty ruling or reason.
pub fn validate_apply(
    apply: bool,
    confirm_count: Option<usize>,
    ruling: &str,
    reason: &str,
) -> anyhow::Result<()> {
    if !apply {
        return Ok(());
    }
    if confirm_count.is_none() {
        bail!("--apply requires --confirm-count <N>: the dry run's eligible count, repeated back");
    }
    if ruling.trim().is_empty() {
        bail!("--apply requires a non-empty --ruling (recorded in the manifest and audit row)");
    }
    if reason.trim().is_empty() {
        bail!("--apply requires a non-empty --reason (recorded in the manifest and audit row)");
    }
    Ok(())
}

/// Refuse an `--operator` that is not a registered human operator: the seed
/// group has no admin, so the act is a person's.
///
/// # Errors
/// The agent is not one, or the read fails.
pub async fn require_human(conn: &mut PgConnection, operator: Uuid) -> anyhow::Result<()> {
    let human: bool = sqlx::query_scalar("SELECT public.epigraph_is_human_operator($1)")
        .bind(operator)
        .fetch_one(&mut *conn)
        .await
        .context("reading the human-operator registry")?;
    if !human {
        bail!(
            "--operator {operator} is not a registered human operator; refusing (re-homing the \
             seed group's rows is a person's act)"
        );
    }
    Ok(())
}

/// Every claim the seed group owns, by author then id.
///
/// # Errors
/// The read fails.
pub async fn seed_claims(conn: &mut PgConnection) -> anyhow::Result<Vec<ClaimRow>> {
    let ids: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM claims WHERE owner_group_id = $1 ORDER BY agent_id, id")
            .bind(SEED)
            .fetch_all(&mut *conn)
            .await
            .context("selecting the seed group's claims")?;
    let mut rows = fetch_claims(conn, &ids, false).await?;
    rows.sort_by_key(|r| (r.origin_author, r.id));
    Ok(rows)
}

/// Every `workflows.canonical_name` with a generation the seed group owns.
///
/// # Errors
/// The read fails.
pub async fn seed_lineages(conn: &mut PgConnection) -> anyhow::Result<Vec<String>> {
    sqlx::query_scalar(
        "SELECT DISTINCT canonical_name FROM workflows WHERE owner_group_id = $1 ORDER BY 1",
    )
    .bind(SEED)
    .fetch_all(&mut *conn)
    .await
    .context("selecting the seed group's workflow lineages")
}

/// How many rows of each of `tables` the seed group owns. A table this
/// schema does not have, or whose rows carry no `owner_group_id`, is skipped.
///
/// # Errors
/// A read fails.
pub async fn residue(
    conn: &mut PgConnection,
    tables: &[&str],
) -> anyhow::Result<BTreeMap<String, i64>> {
    let mut out = BTreeMap::new();
    for t in tables {
        let has: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM information_schema.columns \
                             WHERE table_schema = 'public' AND table_name = $1 \
                               AND column_name = 'owner_group_id')",
        )
        .bind(t)
        .fetch_one(&mut *conn)
        .await?;
        if !has {
            continue;
        }
        let n: i64 = sqlx::query_scalar(&format!(
            "SELECT count(*) FROM public.{t} WHERE owner_group_id = $1"
        ))
        .bind(SEED)
        .fetch_one(&mut *conn)
        .await
        .with_context(|| format!("counting the seed group's {t} rows"))?;
        out.insert((*t).to_string(), n);
    }
    Ok(out)
}

/// Print a `RESIDUE` line per table.
///
/// # Errors
/// A write fails.
pub fn print_residue(
    out: &mut dyn std::io::Write,
    residue: &BTreeMap<String, i64>,
    when: &str,
) -> anyhow::Result<()> {
    for (t, n) in residue {
        writeln!(out, "RESIDUE\t{t}\t{n}\t{when}")?;
    }
    Ok(())
}

/// What `reown-seed claims` did.
#[derive(Default, Debug)]
pub struct ClaimsReport {
    /// Claims the seed group owned when the plan read them.
    pub selected: usize,
    pub plan_eligible: usize,
    pub plan_held: Vec<(Uuid, Hold)>,
    /// Author -> the personal group its claims go to.
    pub targets: BTreeMap<Uuid, Uuid>,
    pub run: reown::RunReport,
    pub audit_written: bool,
    /// Claims the seed group still owns at the end.
    pub seed_claims_left: i64,
    /// Eligible listed claims -> the non-public edges each carries.
    pub carried: BTreeMap<Uuid, usize>,
    /// Listed ids that carry nothing, with why.
    pub carry_not_used: Vec<(Uuid, &'static str)>,
}

/// The process exit code: 2 when a batch rolled back; under `--apply`, 3 when
/// any selected claim was held (in the plan or under the lock) or fewer
/// claims moved than confirmed (a shortfall leaves seed rows behind and must
/// not pass as success); else 0.
#[must_use]
pub fn claims_exit_code(r: &ClaimsReport, opts: &ClaimsOptions) -> i32 {
    if !r.run.batch_failures.is_empty() {
        2
    } else if opts.apply
        && (!r.plan_held.is_empty()
            || !r.run.held_under_lock.is_empty()
            || Some(r.run.claims_moved) != opts.confirm_count)
    {
        3
    } else {
        0
    }
}

/// Plan, then move every seed-owned claim to its author's own personal group.
///
/// # Errors
/// A failure outside a batch: the operator is not a registered human operator,
/// `--confirm-count` does not match the plan, the manifest, the connection.
#[allow(clippy::too_many_lines)]
pub async fn run_claims(
    conn: &mut PgConnection,
    opts: &ClaimsOptions,
    out: &mut dyn std::io::Write,
) -> anyhow::Result<ClaimsReport> {
    let mut report = ClaimsReport::default();
    require_human(conn, opts.operator).await?;
    let specs = tables::propagated_tables(conn).await?;
    let unkeyed = tables::unkeyed_tables(conn, &specs).await?;
    tables::probe_session_switch(conn).await?;
    let mut caches = Caches::default();

    // ---- plan (read-only): one classification per author ----
    let rows = seed_claims(conn).await?;
    report.selected = rows.len();
    let mut by_author: BTreeMap<Uuid, Vec<ClaimRow>> = BTreeMap::new();
    for r in rows {
        // By ORIGIN author (ownership P3): a successor goes to the personal
        // group of whoever's claim it restates, never of its writer.
        by_author.entry(r.origin_author).or_default().push(r);
    }
    let mut plan = Classified::default();
    let mut goes_to: BTreeMap<Uuid, super::resolutions::Pair> = BTreeMap::new();
    for (author, claims) in &by_author {
        let Some(group) = authors_personal_group(conn, *author).await? else {
            for c in claims {
                plan.held.push((
                    c.id,
                    Hold::NotAuthorsGroup {
                        author: *author,
                        personal: None,
                    },
                ));
            }
            continue;
        };
        caches.personal.insert(*author, Some(group));
        report.targets.insert(*author, group);
        for chunk in claims.chunks(opts.batch_size.max(1)) {
            let ids: Vec<Uuid> = chunk.iter().map(|c| c.id).collect();
            let c = reown::classify(
                conn,
                &specs,
                &ids,
                chunk,
                Rule::Seed,
                group,
                &opts.carry,
                &mut caches,
            )
            .await?;
            for row in &c.eligible {
                goes_to.insert(row.id, (group, "public".to_string()));
            }
            plan.eligible.extend(c.eligible);
            plan.held.extend(c.held);
            plan.already.extend(c.already);
            plan.attached.extend(c.attached);
            plan.carried.extend(c.carried);
        }
    }
    // A resolution (migration 471) belongs with the claim it settles, not in
    // its author's group, and this verb has one target per author: a claim
    // with a resolution, and the resolution, are held for reown-claims.
    plan.hold_for_resolutions(super::resolutions::held(conn, &goes_to).await?);
    report.plan_eligible = plan.eligible.len();
    report.plan_held.clone_from(&plan.held);
    report.carried.clone_from(&plan.carried);
    let selected: BTreeSet<Uuid> = by_author.values().flatten().map(|c| c.id).collect();
    let held: BTreeSet<Uuid> = plan.held.iter().map(|(id, _)| *id).collect();
    for id in &opts.carry {
        if report.carried.contains_key(id) {
            continue;
        }
        report.carry_not_used.push((
            *id,
            if !selected.contains(id) {
                "not a seed-owned claim; nothing to carry"
            } else if held.contains(id) {
                "HELD for another reason (its HELD line says why); nothing carried"
            } else {
                "carries no non-public edge; it moves under rule 3 as it is"
            },
        ));
    }

    writeln!(
        out,
        "reown-seed claims: operator={} source_group={SEED} target=each author's own personal \
         group mode={}",
        opts.operator,
        if opts.apply { "APPLY" } else { "DRY-RUN" }
    )?;
    writeln!(
        out,
        "PLAN: {} seed-owned claim(s), {} eligible, {} held",
        report.selected,
        plan.eligible.len(),
        plan.held.len()
    )?;
    writeln!(out, "ELIGIBLE-CLAIMS\t{}", plan.eligible.len())?;
    let mut per_target: BTreeMap<Uuid, usize> = BTreeMap::new();
    for c in &plan.eligible {
        *per_target
            .entry(report.targets[&c.origin_author])
            .or_default() += 1;
    }
    for (author, group) in &report.targets {
        writeln!(
            out,
            "TARGET\tauthor={author}\tgroup={group}\t{} claim(s)",
            plan.eligible
                .iter()
                .filter(|c| c.origin_author == *author)
                .count()
        )?;
    }
    for (id, h) in &plan.held {
        writeln!(out, "HELD\t{id}\t{h}")?;
    }
    for (id, n) in &report.carried {
        writeln!(
            out,
            "CARRY\t{id}\t{n} non-public edge(s) move with it unchanged (--carry-non-public-for; \
             their tenancy is recorded in the manifest)"
        )?;
    }
    for (id, why) in &report.carry_not_used {
        writeln!(out, "CARRY-NOT-USED\t{id}\t{why}")?;
    }
    let mut attached_by_table: BTreeMap<&str, usize> = BTreeMap::new();
    for (t, _) in plan.attached.keys() {
        *attached_by_table.entry(t.as_str()).or_default() += 1;
    }
    for (t, n) in &attached_by_table {
        writeln!(out, "PLAN-ROWS\t{t}\t{n}")?;
    }
    writeln!(
        out,
        "RULE: a seed-owned claim moves to its AUTHOR's own personal group and keeps its \
         visibility; every row it carries must be public (else HELD), except a non-public EDGE of \
         a claim listed in --carry-non-public-for, which moves with it unchanged; derived rows \
         follow the claim, a writer-owned row keeps its writer's group, and edges are not \
         rewritten (migrations 114, 120, 168); an author with no personal group of its own holds \
         its claims"
    )?;
    if opts.apply && opts.confirm_count != Some(plan.eligible.len()) {
        bail!(
            "--confirm-count {:?} does not match the plan's ELIGIBLE-CLAIMS {}; refusing. \
             Nothing was written.",
            opts.confirm_count,
            plan.eligible.len()
        );
    }
    if plan.eligible.is_empty() {
        writeln!(out, "RESULT\n  nothing to move; no manifest written")?;
        let left = residue(conn, &["claims"]).await?;
        report.seed_claims_left = left.get("claims").copied().unwrap_or(0);
        print_residue(out, &left, "seed-owned now")?;
        return Ok(report);
    }

    // ---- manifest ----
    let carried_json = report
        .carried
        .iter()
        .map(|(c, n)| (c.to_string(), json!(n)))
        .collect::<serde_json::Map<_, _>>();
    let mut header = json!({
        "manifest": MANIFEST,
        "version": super::manifest::VERSION,
        "operator": opts.operator,
        "source_group_id": SEED,
        "target_rule": TARGET_RULE,
        "targets": report
            .targets
            .iter()
            .map(|(a, g)| (a.to_string(), json!(g)))
            .collect::<serde_json::Map<_, _>>(),
        "derived": DerivedMode::FollowClaim.as_str(),
        "ruling": opts.ruling,
        "reason": opts.reason,
        "created_at": chrono::Utc::now().to_rfc3339(),
    });
    // Only a run given the flag says so, so every other manifest is
    // byte-for-byte what it was.
    if !opts.carry.is_empty() {
        header["carry_non_public_for"] = json!(opts.carry);
        header["carried_non_public_edges"] = json!(carried_json);
    }
    let header_sha256 = sha256_hex(serde_json::to_string(&header)?.as_bytes());
    let mut prior = reown::records_for(&plan.eligible, &plan.attached, &specs);
    declared::record_origins(conn, &mut prior).await?;
    let mut sink = if opts.apply {
        let mut w = Writer::create_new(&opts.manifest_out, &header)?;
        w.append(&prior)?;
        Sink::File(w)
    } else {
        let mut s = Sink::Memory(Default::default(), 0);
        s.record(&prior)?;
        s
    };
    writeln!(
        out,
        "MANIFEST\t{}\t{} row record(s){}",
        opts.manifest_out.display(),
        sink.len(),
        if opts.apply {
            " written and fsynced before any write"
        } else {
            " (dry run: not written)"
        }
    )?;
    let audit_details = json!({
        "tool": "epigraph-operator",
        "command": "reown-seed claims",
        "ruling": opts.ruling,
        "reason": opts.reason,
        "operator_person": opts.operator,
        "operator": operator_details(conn).await?,
        "source_group_id": SEED,
        "target_rule": TARGET_RULE,
        "targets": per_target
            .iter()
            .map(|(g, n)| (g.to_string(), json!(n)))
            .collect::<serde_json::Map<_, _>>(),
        "manifest_path": opts.manifest_out.display().to_string(),
        "manifest_header_sha256": header_sha256,
        "planned": {
            "selected": report.selected,
            "eligible": plan.eligible.len(),
            "held": plan.held.len(),
        },
        "batch_size": opts.batch_size,
        "carry_non_public_for": opts.carry,
        "carried_non_public_edges": carried_json,
    });

    // ---- batches: per author, so each batch has one target ----
    let mut known = Known::from_plan(&plan);
    let mut batches: Vec<(Uuid, Vec<Uuid>)> = Vec::new();
    for (author, group) in &report.targets {
        let ids: Vec<Uuid> = plan
            .eligible
            .iter()
            .filter(|c| c.origin_author == *author)
            .map(|c| c.id)
            .collect();
        for chunk in ids.chunks(opts.batch_size.max(1)) {
            batches.push((*group, chunk.to_vec()));
        }
    }
    let total = batches.len();
    for (i, (group, batch)) in batches.iter().enumerate() {
        let ctx = Ctx {
            specs: &specs,
            unkeyed: &unkeyed,
            rule: Rule::Seed,
            target: *group,
            mode: DerivedMode::FollowClaim,
            lock_timeout: &opts.lock_timeout,
            carry: &opts.carry,
        };
        let mut tx = sqlx::Connection::begin(&mut *conn).await?;
        // The audit row rides in the first batch that moves anything, written
        // before the batch's census starts (so the census does not count it)
        // and committed with that batch's writes.
        if opts.apply && !report.audit_written {
            write_audit(&mut tx, EVENT_CLAIMS, opts.operator, audit_details.clone()).await?;
        }
        let r = reown::run_batch(&mut tx, &ctx, batch, &mut sink, &mut caches, &known).await;
        let wrote = matches!(&r, Ok(b) if b.claims_moved > 0);
        if opts.apply && wrote {
            tx.commit().await?;
            report.audit_written = true;
        } else {
            tx.rollback().await?;
        }
        if let (true, Ok(b)) = (opts.apply && wrote, &r) {
            known.commit(b);
        }
        if !reown::tally(&mut report.run, out, i + 1, total, r, opts.apply)? {
            break;
        }
    }
    for (id, h) in &report.run.held_under_lock {
        writeln!(out, "HELD-UNDER-LOCK\t{id}\t{h}")?;
    }
    writeln!(out, "RESULT")?;
    writeln!(out, "  claims moved: {}", report.run.claims_moved)?;
    let tables: BTreeSet<&String> = report.run.moved_by_table.keys().collect();
    for t in tables {
        writeln!(
            out,
            "  {t}: rows moved: {}, all public before and after",
            report.run.moved_by_table[t]
        )?;
    }
    writeln!(
        out,
        "  invariants: {}",
        if report.run.batch_failures.is_empty() {
            "all held in every batch".to_string()
        } else {
            format!(
                "{} batch(es) violated and were rolled back",
                report.run.batch_failures.len()
            )
        }
    )?;
    let left = residue(conn, &["claims"]).await?;
    report.seed_claims_left = left.get("claims").copied().unwrap_or(0);
    print_residue(
        out,
        &left,
        if opts.apply {
            "seed-owned after this run"
        } else {
            "seed-owned now (dry run: every batch was rolled back)"
        },
    )?;
    if !opts.apply {
        writeln!(
            out,
            "DRY RUN: each batch above ran in its own transaction and was rolled back; \
             repeat ELIGIBLE-CLAIMS back as --confirm-count with --apply"
        )?;
    }
    Ok(report)
}

/// `behavioral_executions` rows the seed group owns whose workflow is NOT a
/// seed-owned `workflows` row nor a seed-owned claim: no act of this verb
/// re-stamps them (a run follows its own workflow only, migration 240).
///
/// # Errors
/// The read fails.
pub async fn orphaned_seed_runs(conn: &mut PgConnection) -> anyhow::Result<i64> {
    let tenanted: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.columns \
                         WHERE table_schema = 'public' AND table_name = 'behavioral_executions' \
                           AND column_name = 'owner_group_id')",
    )
    .fetch_one(&mut *conn)
    .await?;
    if !tenanted {
        return Ok(0);
    }
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM behavioral_executions be \
          WHERE be.owner_group_id = $1 \
            AND NOT EXISTS (SELECT 1 FROM workflows w \
                             WHERE w.id = be.workflow_id AND w.owner_group_id = $1) \
            AND NOT EXISTS (SELECT 1 FROM claims c \
                             WHERE c.id = be.workflow_id AND c.owner_group_id = $1)",
    )
    .bind(SEED)
    .fetch_one(&mut *conn)
    .await?)
}

/// The tables the workflows act reports on.
const WORKFLOW_RESIDUE: &[&str] = &["workflows", "behavioral_executions"];

/// What `reown-seed workflows` did.
#[derive(Default, Debug)]
pub struct WorkflowsReport {
    pub lineages: Vec<String>,
    pub run: reown_workflows::RunReport,
    pub residue: BTreeMap<String, i64>,
    /// Seed-owned runs no act here re-stamps ([`orphaned_seed_runs`]).
    pub orphaned_runs: i64,
}

/// The process exit code: `reown-workflows`' own, and under `--apply` 3 when
/// the seed group still owns a `workflows` row (a held lineage is a shortfall
/// of THIS act, whose whole job is to empty the seed group). Runs left behind
/// are reported, not an error: the operator's rule asks for the report.
#[must_use]
pub fn workflows_exit_code(r: &WorkflowsReport, opts: &reown_workflows::Options) -> i32 {
    let code = reown_workflows::exit_code(&r.run, opts);
    if code == 0 && opts.apply && r.residue.get("workflows").copied().unwrap_or(0) > 0 {
        3
    } else {
        code
    }
}

/// Select every lineage with a seed-owned generation and run `reown-workflows`'
/// public move on it from the seed group (`opts.from_seed` must be set), then
/// report what the seed group still owns among workflows and their runs.
///
/// # Errors
/// As `reown_workflows::run`, including its seed-source refusals (the operator
/// is not a registered human, the target is not one it may name, or a plan
/// claim it would move is still seed-owned).
pub async fn run_workflows(
    conn: &mut PgConnection,
    opts: &reown_workflows::Options,
    out: &mut dyn std::io::Write,
) -> anyhow::Result<WorkflowsReport> {
    if !opts.from_seed {
        bail!("internal: reown-seed workflows runs reown-workflows from the seed group only");
    }
    let mut report = WorkflowsReport {
        lineages: seed_lineages(conn).await?,
        ..Default::default()
    };
    writeln!(
        out,
        "reown-seed workflows: {} lineage(s) with a seed-owned generation",
        report.lineages.len()
    )?;
    for n in &report.lineages {
        writeln!(out, "SEED-LINEAGE\t{n}")?;
    }
    let runs_of_seed_workflows: i64 = if residue(conn, &["behavioral_executions"]).await?.is_empty()
    {
        0
    } else {
        // Since migration 363 a reporter-owned run is its reporter's group's
        // and never follows its generation, so it is not counted as moving.
        let reporter_owned: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM information_schema.columns \
                             WHERE table_schema = 'public' \
                               AND table_name = 'behavioral_executions' \
                               AND column_name = 'reporter_owned')",
        )
        .fetch_one(&mut *conn)
        .await?;
        sqlx::query_scalar(if reporter_owned {
            "SELECT count(*) FROM behavioral_executions be \
               JOIN workflows w ON w.id = be.workflow_id \
              WHERE w.owner_group_id = $1 AND NOT be.reporter_owned"
        } else {
            "SELECT count(*) FROM behavioral_executions be \
               JOIN workflows w ON w.id = be.workflow_id \
              WHERE w.owner_group_id = $1"
        })
        .bind(SEED)
        .fetch_one(&mut *conn)
        .await?
    };
    report.orphaned_runs = orphaned_seed_runs(conn).await?;
    if report.lineages.is_empty() {
        require_human(conn, opts.operator).await?;
        writeln!(out, "RESULT\n  nothing to move; no manifest written")?;
    } else {
        writeln!(
            out,
            "BEHAVIORAL-EXECUTIONS-OF-SEED-WORKFLOWS\t{runs_of_seed_workflows}\trun(s) of a \
             seed-owned generation: each follows its generation when its lineage moves \
             (migration 240); a HELD-LINEAGE's runs stay seed-owned"
        )?;
        report.run = reown_workflows::run(conn, opts, &report.lineages, out).await?;
    }
    report.residue = residue(conn, WORKFLOW_RESIDUE).await?;
    print_residue(
        out,
        &report.residue,
        if opts.apply {
            "seed-owned after this run"
        } else {
            "seed-owned now (dry run: nothing was written)"
        },
    )?;
    if report.orphaned_runs > 0 {
        writeln!(
            out,
            "BEHAVIORAL-EXECUTIONS-LEFT-BEHIND\t{}\tseed-owned run(s) whose workflow is neither \
             a seed-owned workflows row nor a seed-owned claim: a run follows its own workflow \
             only (migration 240), so no act of this verb re-stamps them",
            report.orphaned_runs
        )?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> ClaimsOptions {
        ClaimsOptions {
            operator: Uuid::new_v4(),
            manifest_out: PathBuf::from("m"),
            apply: true,
            confirm_count: Some(1),
            ruling: "r".into(),
            reason: "why".into(),
            batch_size: 10,
            lock_timeout: "5s".into(),
            carry: BTreeSet::new(),
        }
    }

    #[test]
    fn apply_needs_a_count_a_ruling_and_a_reason() {
        assert!(validate_claims(&opts()).is_ok());
        let mut o = opts();
        o.confirm_count = None;
        assert!(validate_claims(&o).is_err());
        let mut o = opts();
        o.ruling = " ".into();
        assert!(validate_claims(&o).is_err());
        let mut o = opts();
        o.reason = String::new();
        assert!(validate_claims(&o).is_err());
        let mut o = opts();
        o.batch_size = 0;
        assert!(validate_claims(&o).is_err());
        let mut o = opts();
        o.apply = false;
        o.confirm_count = None;
        o.ruling = String::new();
        assert!(validate_claims(&o).is_ok(), "a dry run needs none of them");
    }

    #[test]
    fn a_shortfall_under_apply_exits_3() {
        let o = opts();
        let mut r = ClaimsReport::default();
        r.run.claims_moved = 1;
        assert_eq!(claims_exit_code(&r, &o), 0);
        r.plan_held
            .push((Uuid::new_v4(), Hold::NotSeedOwned { owner: SEED }));
        assert_eq!(claims_exit_code(&r, &o), 3);
        let mut r = ClaimsReport::default();
        r.run.claims_moved = 0;
        assert_eq!(claims_exit_code(&r, &o), 3, "moved fewer than confirmed");
        r.run.batch_failures.push((1, "x".into()));
        assert_eq!(claims_exit_code(&r, &o), 2);
    }
}
