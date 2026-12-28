//! `legacy-dedup-residue`: classify the CURRENT claims that still carry the
//! legacy fuzzy-dedup residue, strip the stale residue, and convert the
//! genuine exact duplicates among them into real dedup marks; and
//! `reverse-legacy-dedup-residue`, the strip's exact reversal from its
//! manifest (backlog cfc7ee0a).
//!
//! # Why
//!
//! The legacy raw-SQL `fuzzy_dedup_claims` script wrote
//! `properties.deduped_by / deduped_into / deduped_at` (and the `deduped`
//! label) on claims it judged duplicates. On many of them the retirement that
//! should have followed never happened, so they are CURRENT, supersede
//! nothing, and are no retired claim's canonical, yet still say they were
//! deduplicated. A reader that trusts `deduped_into` or the label treats them
//! as duplicates when the graph says they are not.
//!
//! # The population and its classes
//!
//! The population is every claim with `properties.deduped_by =
//! 'fuzzy_dedup_claims'` that is current (`COALESCE(is_current, true)`), has
//! no `supersedes`, and is not the `supersedes` of any retired claim. Each is
//! classified by what its own `deduped_into` names, in this order ([`classify`]):
//!
//! * `P6_no_into`: no `deduped_into`;
//! * `P5_into_self`: it names the claim itself;
//! * `P4_into_missing`: it names no existing claim (or is not a UUID);
//! * `P3_into_retired`: it names a retired claim;
//! * `P1_into_current_same_hash`: a current claim with the same content hash
//!   (a genuine exact duplicate whose mark was never completed);
//! * `P2_into_current_other_hash`: a current claim with other text.
//!
//! # The rule per class
//!
//! * P2..P6: STRIP. The `deduped` label and every `deduped_*` property are
//!   removed, by the same expressions the un-mark of a backfilled legacy mark
//!   uses (`ClaimRepository::strip_legacy_dedup_residue_conn`), and each
//!   claim's removed values are written to the manifest. Metadata only: no
//!   belief, no edge.
//! * P1: CONVERT (`--convert-exact`). Each claim is collapsed into the claim
//!   it names through the audited act the semantic sweep uses
//!   (`dedup_sweep::collapse_pair`: the dedup act and its `cascade.deferred`
//!   row in one transaction, then the administrative cascade answering it),
//!   attributed to `--acting-agent`. A converted claim is retired with an
//!   identity edge, so `unmark_duplicate` can reverse it. Its legacy residue
//!   is kept: on a retired duplicate it is consistent with its state, and the
//!   legacy identity backfill never selects it (it has its edge).
//!
//! # Held rows
//!
//! Some rows are held: counted, never written.
//!
//! * `identity_edge`: a dedup identity edge (`same_as` carrying
//!   `properties.dedup`, in force or retracted) runs out of the claim. Either
//!   a dedup act already marked it, or an un-mark restored it; an un-mark
//!   sticks, so a converted claim that an operator un-marked is not converted
//!   again. A defect report, not a repair class.
//! * `cross_group` (P1 only): the claim and its survivor differ in owner group
//!   or visibility. A collapse moves the duplicate's derived rows into the
//!   survivor's tenancy, which this verb never decides.
//! * `chain_cycle` (P1 only): following `deduped_into` through other P1 claims
//!   comes back to a claim already visited.
//!
//! A P1 claim whose `deduped_into` names another P1 claim (A -> B -> C, all
//! current with one content hash) is converted into the END of that chain (C),
//! not into B: B is converted too, and a mark onto a claim that is about to be
//! retired would leave A pointing at a retired claim, which the next run would
//! class P3 and strip, losing a genuine duplicate. The dry run counts these
//! as `via_chain`.
//!
//! # Run shape
//!
//! Maintenance DSN only (`operator::connect`), asserted able to bypass row
//! security (a filtered census would short the counts). A dry run is a READ ONLY
//! transaction: the census, per-class counts and a bounded sample of ids (no
//! content), nothing written. `--sample-p1 N` prints N P1 pairs (duplicate ->
//! survivor) for the precision sample an operator reads before converting.
//!
//! `--apply` strips (P2..P6), or with `--convert-exact` converts (P1); one
//! mode per run. Both need `--confirm-count` (the dry run's count for that
//! mode, capped by `--limit`), `--manifest-out` (a new file) and `--reason`;
//! converting also needs `--acting-agent`, an existing agent. Each batch of
//! `--batch-size` rows re-reads its rows under their row locks and acts only on
//! those still in their class (the rest are counted as changed). A strip
//! batch's manifest lines are `fsync`ed BEFORE its COMMIT, with one
//! `security_events` row per batch in the batch's transaction; a conversion
//! commits per pair (the act), with a manifest line per pair and one
//! `security_events` row per batch after its pairs. An applied run holds the
//! session advisory lock [`LOCK_NAME`]; a conversion also holds the semantic
//! sweep's lock, so it never runs beside `sweep_semantic_duplicates --apply`.
//! A re-run (a new manifest) picks up what is left: the census is the
//! population as it is.
//!
//! # Reversal
//!
//! `reverse-legacy-dedup-residue --manifest <file>` puts back exactly what a
//! strip run removed: each claim's whole `labels` array as it was, and its
//! `deduped_*` properties with their values, and only while the row still
//! lacks every one of those keys and its labels are still what the strip left.
//! A claim changed since is HELD (counted, exit 3). A dry run rolls back. A
//! conversion is reversed by `unmark_duplicate` on each converted claim (the
//! manifest names them).

use super::manifest;
use anyhow::{anyhow, bail, Context};
use epigraph_db::repos::claim::{
    StrippedLegacyResidue, DUPLICATE_IDENTITY_PROPERTY, DUPLICATE_IDENTITY_RELATIONSHIP,
    LEGACY_FUZZY_DEDUP_TOOL,
};
use epigraph_db::repos::maintenance_lock;
use epigraph_db::ClaimRepository;
use epigraph_service::dedup_sweep::{collapse_pair, CollapseSpec, PairGuard};
use serde_json::{json, Value};
use sqlx::{Connection, PgConnection};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// The manifest's `manifest` key.
pub const OPERATION: &str = "legacy-dedup-residue";
/// The manifest format version this build writes and reads.
pub const VERSION: i64 = 1;
/// `security_events.event_type` of an applied strip batch.
pub const EVENT_STRIP: &str = "claim.legacy_dedup_stripped";
/// `security_events.event_type` of an applied conversion batch.
pub const EVENT_CONVERT: &str = "claim.legacy_dedup_converted";
/// `security_events.event_type` of an applied reversal.
pub const EVENT_REVERSE: &str = "claim.legacy_dedup_strip_reversed";
/// The largest batch a run takes.
pub const MAX_BATCH: usize = 10_000;
/// The session advisory lock (`pg_try_advisory_lock(hashtextextended(name, 0))`)
/// an applied run or reversal holds for its whole run.
pub const LOCK_NAME: &str = "epigraph-operator:legacy-dedup-residue";
/// How a conversion appears in its audit trail: the identity edge's
/// provenance `tool`, the deferral's reason, the applied row's `replayed_by`.
pub const CONVERT_SPEC: CollapseSpec<'static> = CollapseSpec {
    tool: OPERATION,
    deferral_reason: "recorded by epigraph-operator legacy-dedup-residue --convert-exact with \
                      its act; the verb applies the administrative cascade next, and the \
                      maintenance replay applies it if the verb did not",
    replayed_by: OPERATION,
};

/// The residue class of one population row (module doc, "The population and
/// its classes").
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    P1IntoCurrentSameHash,
    P2IntoCurrentOtherHash,
    P3IntoRetired,
    P4IntoMissing,
    P5IntoSelf,
    P6NoInto,
}

impl Class {
    /// Every class, in report order.
    pub const ALL: [Self; 6] = [
        Self::P1IntoCurrentSameHash,
        Self::P2IntoCurrentOtherHash,
        Self::P3IntoRetired,
        Self::P4IntoMissing,
        Self::P5IntoSelf,
        Self::P6NoInto,
    ];

    /// The class's report and manifest name.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::P1IntoCurrentSameHash => "P1_into_current_same_hash",
            Self::P2IntoCurrentOtherHash => "P2_into_current_other_hash",
            Self::P3IntoRetired => "P3_into_retired",
            Self::P4IntoMissing => "P4_into_missing",
            Self::P5IntoSelf => "P5_into_self",
            Self::P6NoInto => "P6_no_into",
        }
    }

    /// Whether the class is stripped (P2..P6); P1 is converted instead.
    #[must_use]
    pub const fn strips(self) -> bool {
        !matches!(self, Self::P1IntoCurrentSameHash)
    }
}

/// Why a population row is held (module doc, "Held rows").
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Hold {
    IdentityEdge,
    CrossGroup,
    ChainCycle,
}

impl Hold {
    /// The hold's report name.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::IdentityEdge => "identity_edge",
            Self::CrossGroup => "cross_group",
            Self::ChainCycle => "chain_cycle",
        }
    }
}

/// What the census reads for one population row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub id: Uuid,
    /// `(owner_group_id, visibility)`.
    pub tenancy: (Uuid, String),
    /// `properties->>'deduped_into'`.
    pub into_txt: Option<String>,
    /// The claim it names, when it names an existing one.
    pub into_id: Option<Uuid>,
    /// That claim is current.
    pub into_current: bool,
    /// That claim has the same content hash (`None`: no such claim, or a hash
    /// is NULL).
    pub same_hash: Option<bool>,
    /// That claim's `(owner_group_id, visibility)`.
    pub into_tenancy: Option<(Uuid, String)>,
    /// A dedup identity edge (any state) runs out of the row.
    pub identity_edge: bool,
}

/// The class of `r`, in the order of the module doc (the first that matches).
#[must_use]
pub fn classify(r: &Row) -> Class {
    let Some(into) = &r.into_txt else {
        return Class::P6NoInto;
    };
    if into.to_lowercase() == r.id.to_string() {
        return Class::P5IntoSelf;
    }
    if r.into_id.is_none() {
        return Class::P4IntoMissing;
    }
    if !r.into_current {
        return Class::P3IntoRetired;
    }
    if r.same_hash == Some(true) {
        Class::P1IntoCurrentSameHash
    } else {
        Class::P2IntoCurrentOtherHash
    }
}

/// The census, classified and planned.
#[derive(Debug, Clone, Default)]
pub struct Plan {
    /// Population rows.
    pub rows: usize,
    /// Rows per class.
    pub by_class: BTreeMap<Class, usize>,
    /// Held rows per class and hold.
    pub held: BTreeMap<(Class, Hold), usize>,
    /// The P2..P6 rows a strip acts on, in id order, with their class.
    pub strip: Vec<(Uuid, Class)>,
    /// The P1 pairs a conversion acts on, `(duplicate, survivor)`, in
    /// duplicate id order.
    pub convert: Vec<(Uuid, Uuid)>,
    /// How many of [`Self::convert`] reach their survivor through another P1
    /// claim.
    pub via_chain: usize,
}

/// Classify every row and plan both modes (module doc, "The rule per class"
/// and "Held rows").
#[must_use]
pub fn plan(rows: &[Row]) -> Plan {
    let mut p = Plan {
        rows: rows.len(),
        ..Plan::default()
    };
    let classes: Vec<Class> = rows.iter().map(classify).collect();
    // The P1 rows a chain may run through: unheld by an identity edge.
    let mut next: HashMap<Uuid, usize> = HashMap::new();
    for (i, (r, c)) in rows.iter().zip(&classes).enumerate() {
        if *c == Class::P1IntoCurrentSameHash && !r.identity_edge {
            next.insert(r.id, i);
        }
    }
    for (r, c) in rows.iter().zip(&classes) {
        *p.by_class.entry(*c).or_default() += 1;
        if r.identity_edge {
            *p.held.entry((*c, Hold::IdentityEdge)).or_default() += 1;
            continue;
        }
        if c.strips() {
            p.strip.push((r.id, *c));
            continue;
        }
        // P1: follow `deduped_into` through other P1 rows to the first claim
        // that is not one; `last` is the row whose target that claim is.
        let mut last = r;
        let mut seen: HashSet<Uuid> = HashSet::from([r.id]);
        let mut hops = 0usize;
        let mut cycle = false;
        while let Some(&j) = last.into_id.and_then(|t| next.get(&t)) {
            let n = &rows[j];
            if !seen.insert(n.id) {
                cycle = true;
                break;
            }
            last = n;
            hops += 1;
        }
        if cycle {
            *p.held.entry((*c, Hold::ChainCycle)).or_default() += 1;
            continue;
        }
        let Some(survivor) = last.into_id else {
            // Unreachable: a P1 row names an existing claim.
            continue;
        };
        if last.into_tenancy.as_ref() != Some(&r.tenancy) {
            *p.held.entry((*c, Hold::CrossGroup)).or_default() += 1;
            continue;
        }
        if hops > 0 {
            p.via_chain += 1;
        }
        p.convert.push((r.id, survivor));
    }
    p
}

/// The UUID shape guard: a `deduped_into` that is not a UUID names
/// nothing (and cannot abort the census).
const UUID_RE: &str = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$";

/// The census statement: every population row (or, with `$5`, only those
/// ids), joined to the claim its `deduped_into` names.
fn census_sql() -> String {
    format!(
        "-- VISIBILITY-EXEMPT: the maintenance connection; the census is corpus-wide.
         SELECT m.id, m.owner_group_id, m.visibility::text, m.into_txt, \
                k.id, COALESCE(k.is_current, true), k.content_hash = m.content_hash, \
                k.owner_group_id, k.visibility::text, \
                EXISTS (SELECT 1 FROM edges e \
                         WHERE e.source_id = m.id AND e.relationship = $2 \
                           AND e.properties ? $3) \
           FROM (SELECT c.id, c.content_hash, c.owner_group_id, c.visibility, \
                        c.properties->>'deduped_into' AS into_txt \
                   FROM claims c \
                  WHERE c.properties @> $1::jsonb \
                    AND COALESCE(c.is_current, true) AND c.supersedes IS NULL \
                    AND NOT EXISTS (SELECT 1 FROM claims d \
                                     WHERE d.supersedes = c.id \
                                       AND NOT COALESCE(d.is_current, true)) \
                    AND ($4::uuid[] IS NULL OR c.id = ANY($4))) m \
           LEFT JOIN claims k ON k.id = CASE WHEN m.into_txt ~* '{UUID_RE}' \
                                             THEN m.into_txt::uuid END \
          ORDER BY m.id"
    )
}

type CensusRow = (
    Uuid,
    Option<Uuid>,
    Option<String>,
    Option<String>,
    Option<Uuid>,
    bool,
    Option<bool>,
    Option<Uuid>,
    Option<String>,
    bool,
);

/// Read the population (or only `ids` of it).
async fn census_rows(conn: &mut PgConnection, ids: Option<&[Uuid]>) -> anyhow::Result<Vec<Row>> {
    let rows: Vec<CensusRow> = sqlx::query_as(&census_sql())
        .bind(json!({ "deduped_by": LEGACY_FUZZY_DEDUP_TOOL }))
        .bind(DUPLICATE_IDENTITY_RELATIONSHIP)
        .bind(DUPLICATE_IDENTITY_PROPERTY)
        .bind(ids)
        .fetch_all(&mut *conn)
        .await
        .context("the legacy-dedup-residue census")?;
    Ok(rows
        .into_iter()
        .map(
            |(id, owner, vis, into_txt, into_id, into_current, same_hash, k_owner, k_vis, edge)| {
                Row {
                    id,
                    tenancy: (owner.unwrap_or_default(), vis.unwrap_or_default()),
                    into_txt,
                    into_id,
                    into_current: into_id.is_some() && into_current,
                    same_hash,
                    into_tenancy: into_id
                        .map(|_| (k_owner.unwrap_or_default(), k_vis.unwrap_or_default())),
                    identity_edge: edge,
                }
            },
        )
        .collect())
}

/// The run's options.
#[derive(Debug, Clone)]
pub struct Options {
    pub apply: bool,
    pub convert_exact: bool,
    pub confirm_count: Option<u64>,
    pub manifest_out: Option<PathBuf>,
    pub reason: String,
    pub acting_agent: Option<Uuid>,
    pub batch_size: usize,
    pub limit: Option<usize>,
    pub sample: usize,
    pub sample_p1: Option<usize>,
    pub lock_timeout: String,
    pub statement_timeout: String,
}

/// Refuse a bad option set before any connection.
///
/// # Errors
/// `--batch-size` out of range; `--limit 0`; under `--apply`, a missing
/// `--confirm-count`, `--manifest-out` or `--reason`, a manifest path that
/// exists, or `--convert-exact` without `--acting-agent`.
pub fn validate(o: &Options) -> anyhow::Result<()> {
    if o.batch_size == 0 || o.batch_size > MAX_BATCH {
        bail!("--batch-size must be 1..={MAX_BATCH}");
    }
    if o.limit == Some(0) {
        bail!("--limit must be at least 1");
    }
    if o.apply {
        if o.confirm_count.is_none() {
            bail!("--apply needs --confirm-count <the dry run's count for this mode>");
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
        if o.convert_exact && o.acting_agent.is_none() {
            bail!(
                "--apply --convert-exact needs --acting-agent <agent uuid>: every conversion \
                 is attributed to it in its audit rows"
            );
        }
    }
    Ok(())
}

/// The number of rows this run's mode acts on: the plan's, capped by
/// `--limit`.
#[must_use]
pub fn mode_count(p: &Plan, o: &Options) -> usize {
    let n = if o.convert_exact {
        p.convert.len()
    } else {
        p.strip.len()
    };
    o.limit.map_or(n, |l| n.min(l))
}

/// The dry run's report lines.
#[must_use]
pub fn describe(p: &Plan, o: &Options) -> Vec<String> {
    let mut out = vec![format!(
        "POPULATION: {} current claim(s) carry deduped_by = {LEGACY_FUZZY_DEDUP_TOOL} with no \
         supersedes and are no retired claim's canonical",
        p.rows
    )];
    for c in Class::ALL {
        let n = p.by_class.get(&c).copied().unwrap_or(0);
        let held: Vec<String> = [Hold::IdentityEdge, Hold::CrossGroup, Hold::ChainCycle]
            .iter()
            .filter_map(|h| p.held.get(&(c, *h)).map(|k| format!("{} {k}", h.label())))
            .collect();
        let act = if c.strips() {
            format!(
                "to strip {}",
                p.strip.iter().filter(|(_, k)| *k == c).count()
            )
        } else {
            format!("to convert {} (via_chain {})", p.convert.len(), p.via_chain)
        };
        out.push(format!(
            "CLASS {}: {n}; held: {}; {act}",
            c.label(),
            if held.is_empty() {
                "none".to_string()
            } else {
                held.join(", ")
            }
        ));
    }
    out.push(format!("STRIP (P2..P6): to_strip {}", p.strip.len()));
    out.push(format!(
        "CONVERT (P1, --convert-exact): to_convert {}",
        p.convert.len()
    ));
    for c in Class::ALL.into_iter().filter(|c| c.strips()) {
        for (id, _) in p.strip.iter().filter(|(_, k)| *k == c).take(o.sample) {
            out.push(format!("SAMPLE {}: {id}", c.label()));
        }
    }
    for (dup, survivor) in p.convert.iter().take(o.sample_p1.unwrap_or(o.sample)) {
        out.push(format!("SAMPLE P1 pair: {dup} -> {survivor}"));
    }
    out
}

/// What a run did.
#[derive(Debug, Default, Clone)]
pub struct Report {
    pub plan: Plan,
    pub batches_committed: usize,
    /// Claims stripped (strip mode).
    pub stripped: u64,
    /// Pairs whose act committed (convert mode).
    pub converted: u64,
    /// Pairs left to the replay timer (their act stands).
    pub left_to_replay: u64,
    /// Rows a batch found changed since the census (not written).
    pub changed: u64,
    /// Per-pair failures (convert mode).
    pub failures: Vec<String>,
    /// A batch that failed (strip mode: rolled back; the run stops there).
    pub batch_failure: Option<String>,
}

/// Take [`LOCK_NAME`] on `conn`, or refuse.
async fn try_lock(conn: &mut PgConnection) -> anyhow::Result<()> {
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock(hashtextextended($1, 0))")
        .bind(LOCK_NAME)
        .fetch_one(&mut *conn)
        .await?;
    if !locked {
        bail!(
            "refusing: another applied legacy-dedup-residue or its reversal holds the advisory \
             lock `{LOCK_NAME}`; nothing was written"
        );
    }
    Ok(())
}

/// Release [`LOCK_NAME`] (best effort: the session's end releases it too).
async fn unlock(conn: &mut PgConnection) {
    let _ = sqlx::query("SELECT pg_advisory_unlock(hashtextextended($1, 0))")
        .bind(LOCK_NAME)
        .execute(&mut *conn)
        .await;
}

/// The census in its own transaction (READ ONLY on a dry run), then, under
/// `--apply`, the batches of this run's mode, on the maintenance session.
///
/// # Errors
/// The census fails; under `--apply`, a lock is held by another run,
/// `--acting-agent` is not an agent, `--confirm-count` differs from the
/// count, or the manifest cannot be written. A failed batch or pair is not
/// an error: it is in the [`Report`].
pub async fn run(
    session: &mut epigraph_db::MaintenanceSession<'_>,
    o: &Options,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<Report> {
    let (conn, viewer) = session.split();
    if !o.apply {
        return run_locked(conn, viewer, o, session_user, out).await;
    }
    try_lock(conn).await?;
    if o.convert_exact
        && !maintenance_lock::try_take(&mut *conn, maintenance_lock::SWEEP_LOCK_KEY).await?
    {
        unlock(conn).await;
        bail!(
            "refusing --convert-exact: the semantic sweep's lock is held (a \
             sweep_semantic_duplicates --apply or another conversion is running); nothing \
             was written"
        );
    }
    let result = run_locked(conn, viewer, o, session_user, out).await;
    if o.convert_exact {
        let _ = maintenance_lock::release(&mut *conn, maintenance_lock::SWEEP_LOCK_KEY).await;
    }
    unlock(conn).await;
    result
}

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
    let rows = census_rows(&mut tx, None).await?;
    tx.commit().await?;
    Ok(plan(&rows))
}

async fn run_locked(
    conn: &mut PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    o: &Options,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<Report> {
    let p = census(conn, o).await?;
    for line in describe(&p, o) {
        writeln!(out, "{line}")?;
    }
    let count = mode_count(&p, o);
    let mut report = Report {
        plan: p.clone(),
        ..Report::default()
    };
    if !o.apply {
        writeln!(
            out,
            "DRY RUN: read-only; nothing was written. Strip: --apply --confirm-count {} \
             --manifest-out <new file> --reason <text>. Convert: --convert-exact \
             --acting-agent <uuid> --apply --confirm-count {} --manifest-out <new file> \
             --reason <text>{}.",
            o.limit.map_or(p.strip.len(), |l| p.strip.len().min(l)),
            o.limit.map_or(p.convert.len(), |l| p.convert.len().min(l)),
            o.limit.map_or(String::new(), |l| format!(
                " (counts capped by --limit {l})"
            )),
        )?;
        return Ok(report);
    }
    let confirm = o.confirm_count.ok_or_else(|| anyhow!("validated"))?;
    if confirm != count as u64 {
        bail!(
            "refusing --apply: --confirm-count {confirm} is not this mode's count {count}; \
             re-run the dry run and repeat its count. Nothing was written"
        );
    }
    let acting_agent = if o.convert_exact {
        let agent = o.acting_agent.ok_or_else(|| anyhow!("validated"))?;
        let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM agents WHERE id = $1)")
            .bind(agent)
            .fetch_one(&mut *conn)
            .await?;
        if !exists {
            bail!(
                "--acting-agent {agent} is not an agent; every conversion is attributed to it \
                 in its audit rows. Nothing was written"
            );
        }
        Some(agent)
    } else {
        None
    };
    let path = o
        .manifest_out
        .as_ref()
        .ok_or_else(|| anyhow!("validated"))?;
    let mut manifest = manifest::Writer::create_new(
        path,
        &json!({
            "manifest": OPERATION,
            "version": VERSION,
            "mode": if o.convert_exact { "convert-exact" } else { "strip" },
            "created_at": chrono::Utc::now().to_rfc3339(),
            "session_user": session_user,
            "reason": o.reason,
            "acting_agent": acting_agent,
            "confirm_count": confirm,
        }),
    )?;
    if let Some(agent) = acting_agent {
        let pairs: Vec<(Uuid, Uuid)> = p.convert.iter().take(count).copied().collect();
        convert_batches(conn, viewer, o, agent, &pairs, &mut manifest, &mut report).await?;
        writeln!(
            out,
            "APPLIED: converted {} pair(s) in {} batch(es) ({} left to the replay timer, {} \
             changed since the census, {} failure(s)); manifest {}",
            report.converted,
            report.batches_committed,
            report.left_to_replay,
            report.changed,
            report.failures.len(),
            path.display()
        )?;
        for f in &report.failures {
            writeln!(out, "  FAILED {f}")?;
        }
    } else {
        let ids: Vec<Uuid> = p.strip.iter().take(count).map(|(id, _)| *id).collect();
        strip_batches(
            conn,
            viewer,
            o,
            session_user,
            &ids,
            &mut manifest,
            &mut report,
        )
        .await?;
        writeln!(
            out,
            "APPLIED: stripped {} claim(s) in {} committed batch(es) ({} changed since the \
             census); manifest {}",
            report.stripped,
            report.batches_committed,
            report.changed,
            path.display()
        )?;
        if let Some(f) = &report.batch_failure {
            writeln!(
                out,
                "STOPPED on a failed batch (rolled back; earlier batches stand): {f}"
            )?;
        }
    }
    Ok(report)
}

async fn strip_batches(
    conn: &mut PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    o: &Options,
    session_user: &str,
    ids: &[Uuid],
    manifest: &mut manifest::Writer,
    report: &mut Report,
) -> anyhow::Result<()> {
    for (i, chunk) in ids.chunks(o.batch_size).enumerate() {
        let batch = i + 1;
        let mut tx = conn.begin().await?;
        let outcome = strip_batch(&mut tx, viewer, o, session_user, batch, chunk).await;
        match outcome {
            Ok((lines, changed)) => {
                // The batch's lines are durable BEFORE its commit.
                manifest.append_values(&lines)?;
                tx.commit().await?;
                manifest.append_values(&[json!({ "committed_batch": batch })])?;
                report.batches_committed += 1;
                report.stripped += lines.len() as u64;
                report.changed += changed;
            }
            Err(e) => {
                let _ = tx.rollback().await;
                report.batch_failure = Some(format!("batch {batch}: {e:#}"));
                break;
            }
        }
    }
    Ok(())
}

/// One strip batch on `tx`: lock the rows, re-classify them, strip those
/// still in a strip class and unheld, and write the batch's audit row.
/// Returns the manifest lines and how many rows changed since the census.
async fn strip_batch(
    tx: &mut PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    o: &Options,
    session_user: &str,
    batch: usize,
    chunk: &[Uuid],
) -> anyhow::Result<(Vec<Value>, u64)> {
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(&o.lock_timeout)
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT id FROM claims WHERE id = ANY($1) ORDER BY id FOR UPDATE")
        .bind(chunk)
        .execute(&mut *tx)
        .await?;
    let fresh = census_rows(&mut *tx, Some(chunk)).await?;
    let classes: HashMap<Uuid, Class> = fresh
        .iter()
        .filter(|r| !r.identity_edge)
        .map(|r| (r.id, classify(r)))
        .filter(|(_, c)| c.strips())
        .collect();
    let eligible: Vec<Uuid> = chunk
        .iter()
        .copied()
        .filter(|id| classes.contains_key(id))
        .collect();
    let stripped: Vec<StrippedLegacyResidue> =
        ClaimRepository::strip_legacy_dedup_residue_conn(&mut *tx, viewer, &eligible).await?;
    sqlx::query(
        "INSERT INTO public.security_events (event_type, agent_id, success, details) \
         VALUES ($1, NULL, true, $2)",
    )
    .bind(EVENT_STRIP)
    .bind(json!({
        "reason": o.reason,
        "session_user": session_user,
        "batch": batch,
        "stripped": stripped.len(),
        "confirm_count": o.confirm_count,
        "manifest": o.manifest_out.as_ref().map(|p| p.display().to_string()),
    }))
    .execute(&mut *tx)
    .await?;
    let lines = stripped
        .iter()
        .map(|s| {
            json!({
                "batch": batch,
                "claim_id": s.claim,
                "class": classes.get(&s.claim).map(|c| c.label()),
                "labels_before": s.labels_before,
                "labels": s.labels,
                "properties": s.properties,
            })
        })
        .collect::<Vec<_>>();
    let changed = (chunk.len() - lines.len()) as u64;
    Ok((lines, changed))
}

async fn convert_batches(
    conn: &mut PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    o: &Options,
    acting_agent: Uuid,
    pairs: &[(Uuid, Uuid)],
    manifest: &mut manifest::Writer,
    report: &mut Report,
) -> anyhow::Result<()> {
    for (i, chunk) in pairs.chunks(o.batch_size).enumerate() {
        let batch = i + 1;
        let (mut converted, mut skipped, mut failed) = (0u64, 0u64, 0u64);
        for (dup, survivor) in chunk {
            let r = collapse_pair(
                &mut *conn,
                viewer,
                acting_agent,
                *dup,
                *survivor,
                &CONVERT_SPEC,
                Some(PairGuard { same_agent: false }),
            )
            .await;
            let outcome = if r.skipped.is_some() {
                skipped += 1;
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
            if r.acted {
                converted += 1;
                report.converted += 1;
            }
            if r.left_to_replay {
                report.left_to_replay += 1;
            }
            if !r.failures.is_empty() {
                failed += 1;
            }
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
            report.changed += u64::from(r.skipped.is_some());
            report.failures.extend(r.failures);
        }
        sqlx::query(
            "INSERT INTO public.security_events (event_type, agent_id, success, details) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(EVENT_CONVERT)
        .bind(acting_agent)
        .bind(failed == 0)
        .bind(json!({
            "reason": o.reason,
            "batch": batch,
            "pairs": chunk.len(),
            "converted": converted,
            "changed": skipped,
            "failed": failed,
            "confirm_count": o.confirm_count,
            "manifest": o.manifest_out.as_ref().map(|p| p.display().to_string()),
        }))
        .execute(&mut *conn)
        .await?;
        manifest.append_values(&[json!({ "committed_batch": batch })])?;
        report.batches_committed += 1;
    }
    Ok(())
}

/// One strip manifest line.
#[derive(Debug, Clone, PartialEq)]
struct StripLine {
    claim: Uuid,
    labels_before: Option<Vec<String>>,
    properties: serde_json::Map<String, Value>,
}

fn read_strip_manifest(path: &Path) -> anyhow::Result<Vec<StripLine>> {
    let file = std::fs::File::open(path).with_context(|| format!("reading {}", path.display()))?;
    let mut lines = BufReader::new(file).lines();
    let header: Value = serde_json::from_str(
        &lines
            .next()
            .ok_or_else(|| anyhow!("{}: empty manifest", path.display()))??,
    )
    .with_context(|| format!("{}: header", path.display()))?;
    if header["manifest"] != OPERATION || header["version"] != VERSION {
        bail!(
            "{}: not a {OPERATION} version {VERSION} manifest",
            path.display()
        );
    }
    if header["mode"] != "strip" {
        bail!(
            "{}: a {} manifest; only a strip is reversed here (a conversion is reversed by \
             unmark_duplicate on each converted claim)",
            path.display(),
            header["mode"]
        );
    }
    let mut out = Vec::new();
    for (n, line) in lines.enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(&line)
            .with_context(|| format!("{}:{}: not JSON", path.display(), n + 2))?;
        if v.get("committed_batch").is_some() {
            continue;
        }
        let claim: Uuid = serde_json::from_value(v["claim_id"].clone())
            .with_context(|| format!("{}:{}: claim_id", path.display(), n + 2))?;
        let labels_before: Option<Vec<String>> = serde_json::from_value(v["labels_before"].clone())
            .with_context(|| format!("{}:{}: labels_before", path.display(), n + 2))?;
        let properties = v["properties"]
            .as_object()
            .cloned()
            .ok_or_else(|| anyhow!("{}:{}: properties", path.display(), n + 2))?;
        // A strip removes only `deduped_*` keys, so a line naming any other
        // key is not one it wrote (hand-edited or corrupt): refuse the whole
        // manifest rather than add arbitrary keys to arbitrary claims.
        if let Some(k) = properties.keys().find(|k| !k.starts_with("deduped_")) {
            bail!(
                "{}:{}: property {k:?} is not a deduped_* key; a strip removes no other key, \
                 so this manifest was not written by one; nothing was restored",
                path.display(),
                n + 2
            );
        }
        out.push(StripLine {
            claim,
            labels_before,
            properties,
        });
    }
    Ok(out)
}

/// What a reversal did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReverseReport {
    pub lines: u64,
    pub restored: u64,
    /// Lines whose claim changed, or was sealed, since the strip (not restored).
    pub held: u64,
}

/// Put back what a strip run removed (module doc, "Reversal"). A dry run
/// rolls each batch back.
///
/// # Errors
/// The manifest is unreadable or not a strip manifest; under `apply`, the
/// lock is held; a statement fails (that batch rolls back).
pub async fn reverse(
    conn: &mut PgConnection,
    manifest_path: &Path,
    apply: bool,
    lock_timeout: &str,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<ReverseReport> {
    let lines = read_strip_manifest(manifest_path)?;
    if apply {
        try_lock(conn).await?;
    }
    let result = reverse_locked(
        conn,
        &lines,
        apply,
        lock_timeout,
        session_user,
        manifest_path,
    )
    .await;
    if apply {
        unlock(conn).await;
    }
    let r = result?;
    writeln!(
        out,
        "{}: {} line(s); restored {}; held {} (changed or sealed since the strip)",
        if apply {
            "REVERSED"
        } else {
            "DRY RUN (rolled back)"
        },
        r.lines,
        r.restored,
        r.held
    )?;
    Ok(r)
}

async fn reverse_locked(
    conn: &mut PgConnection,
    lines: &[StripLine],
    apply: bool,
    lock_timeout: &str,
    session_user: &str,
    manifest_path: &Path,
) -> anyhow::Result<ReverseReport> {
    let mut r = ReverseReport {
        lines: lines.len() as u64,
        ..ReverseReport::default()
    };
    for (i, chunk) in lines.chunks(1000).enumerate() {
        let mut tx = conn.begin().await?;
        sqlx::query("SELECT set_config('lock_timeout', $1, true)")
            .bind(lock_timeout)
            .execute(&mut *tx)
            .await?;
        let mut restored = 0u64;
        for l in chunk {
            let keys: Vec<String> = l.properties.keys().cloned().collect();
            // A sealed claim is not edited in place: its line is held.
            let done = sqlx::query(&format!(
                "-- VISIBILITY-EXEMPT: the maintenance connection; a compare-and-swap restore.
                 UPDATE claims AS c \
                    SET labels = $2::text[], \
                        properties = COALESCE(c.properties, '{{}}'::jsonb) || $3::jsonb \
                  WHERE c.id = $1 \
                    AND NOT (COALESCE(c.properties, '{{}}'::jsonb) ?| $4::text[]) \
                    AND c.labels IS NOT DISTINCT FROM array_remove($2::text[], 'deduped') \
                    AND {}",
                epigraph_db::repos::claim::not_sealed_sql("c")
            ))
            .bind(l.claim)
            .bind(&l.labels_before)
            .bind(Value::Object(l.properties.clone()))
            .bind(&keys)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            restored += done;
        }
        if apply {
            sqlx::query(
                "INSERT INTO public.security_events (event_type, agent_id, success, details) \
                 VALUES ($1, NULL, true, $2)",
            )
            .bind(EVENT_REVERSE)
            .bind(json!({
                "session_user": session_user,
                "manifest": manifest_path.display().to_string(),
                "batch": i + 1,
                "lines": chunk.len(),
                "restored": restored,
            }))
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
        } else {
            tx.rollback().await?;
        }
        r.restored += restored;
        r.held += chunk.len() as u64 - restored;
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tenancy() -> (Uuid, String) {
        (Uuid::nil(), "public".to_string())
    }

    fn row(id: Uuid, into: Option<Uuid>, current: bool, same_hash: bool) -> Row {
        Row {
            id,
            tenancy: tenancy(),
            into_txt: into.map(|u| u.to_string()),
            into_id: into,
            into_current: into.is_some() && current,
            same_hash: into.map(|_| same_hash),
            into_tenancy: into.map(|_| tenancy()),
            identity_edge: false,
        }
    }

    #[test]
    fn the_classes_follow_the_census_order() {
        let id = Uuid::new_v4();
        let other = Uuid::new_v4();
        assert_eq!(classify(&row(id, None, false, false)), Class::P6NoInto);
        let mut r = row(id, None, false, false);
        r.into_txt = Some(id.to_string().to_uppercase());
        assert_eq!(classify(&r), Class::P5IntoSelf);
        let mut r = row(id, None, false, false);
        r.into_txt = Some("not-a-uuid".into());
        assert_eq!(classify(&r), Class::P4IntoMissing);
        assert_eq!(
            classify(&row(id, Some(other), false, true)),
            Class::P3IntoRetired
        );
        assert_eq!(
            classify(&row(id, Some(other), true, true)),
            Class::P1IntoCurrentSameHash
        );
        assert_eq!(
            classify(&row(id, Some(other), true, false)),
            Class::P2IntoCurrentOtherHash
        );
    }

    #[test]
    fn a_p1_chain_converts_into_its_end_and_a_cycle_is_held() {
        let (a, b, c) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let p = plan(&[row(a, Some(b), true, true), row(b, Some(c), true, true)]);
        let mut got = p.convert.clone();
        got.sort();
        let mut want = vec![(a, c), (b, c)];
        want.sort();
        assert_eq!(got, want);
        assert_eq!(p.via_chain, 1);

        let p = plan(&[row(a, Some(b), true, true), row(b, Some(a), true, true)]);
        assert!(p.convert.is_empty());
        assert_eq!(
            p.held
                .get(&(Class::P1IntoCurrentSameHash, Hold::ChainCycle)),
            Some(&2)
        );
    }

    #[test]
    fn identity_edges_and_cross_group_pairs_are_held() {
        let (a, b, c) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let mut edged = row(a, Some(b), true, false);
        edged.identity_edge = true;
        let mut cross = row(c, Some(b), true, true);
        cross.into_tenancy = Some((Uuid::new_v4(), "group".into()));
        let p = plan(&[edged, cross]);
        assert!(p.strip.is_empty() && p.convert.is_empty());
        assert_eq!(
            p.held
                .get(&(Class::P2IntoCurrentOtherHash, Hold::IdentityEdge)),
            Some(&1)
        );
        assert_eq!(
            p.held
                .get(&(Class::P1IntoCurrentSameHash, Hold::CrossGroup)),
            Some(&1)
        );
    }
}
