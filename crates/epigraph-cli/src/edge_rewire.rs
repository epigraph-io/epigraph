//! The targeted edge-factor rewire (R-176(2), R-177(4): class E of the
//! calibration recompute): passes to a fixed point, the snapshot files a
//! rollback restores from, the compare-and-swap restore of the edge rows, and
//! the predicting dry run.
//!
//! A wave (the R-176(1) calibration recompute, `recompute_claim_belief
//! --snapshot`) moved some claims' caches. Every edge-factor row sourced at a
//! moved claim froze the claim's OLD interval when it was wired. This module
//! re-wires exactly those rows, through the guarded per-edge rewire in
//! [`crate::backfill_factors::rewire_edge_targeted`], and then the rows
//! sourced at the targets that moved, pass after pass, until a pass moves
//! nothing.
//!
//! * **Pass 1** takes the edges sourced at the wave's moved claims; **pass
//!   k+1** the edges sourced at targets pass k moved (bel or pl by more than
//!   `epsilon`). The run stops when a pass moves nothing, or at
//!   `max_passes`, when the edges it did not reach are reported
//!   ([`TargetedRunReport::unconverged_edges`]) and left alone.
//! * **Baseline.** A claim's stored edge rows were wired from the interval it
//!   held before it first moved: the wave's `before` for a wave claim, the
//!   first rewrite's `before` for a target. Row class `r173` is decided
//!   against it, or, for an edge this run already rewrote, against the row
//!   it wrote.
//! * **Snapshots.** Before each rewrite commits it appends a
//!   [`WaveRecord`] for the target (wave `<prefix>-pass-<k>`, `at` = the
//!   database clock before the run's first write, as the calibration wave
//!   stamps it) and an [`EdgeRowRecord`] for the row.
//! * **Rollback** is LIFO: [`restore_edge_rows`] puts the rows back by
//!   compare-and-swap, then `restore_belief_cache --from <the E wave file>`
//!   the target caches.
//! * **Wave-claim state.** The predict works from each wave claim's wave
//!   `written` value (it reads a claim still at its `before` as `written`,
//!   and refuses any other value). The apply has no overlay, so before its
//!   first write it requires every wave claim to hold exactly `written`
//!   ([`wave_claim_state`]): a claim rewritten since the predict
//!   (`l1_state_unknown`) or put back to its `before` (`l1_state_before`)
//!   refuses the whole run and nothing is written.
//! * **Predict** ([`predict_targeted_rewire`]): the same passes, the same
//!   per-edge decision ([`crate::backfill_factors::decide_targeted`]) and
//!   the same pure row builder, in ONE `REPEATABLE READ, READ ONLY`
//!   transaction, with an in-memory overlay standing in for each write. Both
//!   loops visit edges in the same order (Gauss-Seidel), so on an unchanged
//!   database the predict's fixed point is the apply's.
//!
//! The SQL lives here rather than in `epigraph-db/src/repos/` for the same
//! reason as `belief_cache`'s: an operator binary's maintenance statements on
//! the maintenance connection, with no request path.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, Write};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use crate::backfill_factors::{
    cache_of_fold, decide_targeted, rewire_edge_targeted, select_targeted_edges, selected_edge_row,
    unselectable_targeted_edges, HeldBucket, RewireCapture, RewireEdge, RewireOverlay,
    StoredEdgeRow, TargetedGuards, TargetedOutcome, TargetedVerdict,
};
use crate::belief_cache::{plan_restore, write_wave_record, CacheColumns, WaveRecord};

/// Default pass cap.
pub const DEFAULT_MAX_PASSES: usize = 10;

/// Default move threshold on belief and plausibility.
pub const DEFAULT_EPSILON: f64 = 1e-9;

/// Rows per restore transaction.
pub const EDGE_ROW_RESTORE_BATCH: usize = 1000;

/// What the wave files say: per wave claim, the cache before its first
/// recorded write and after its last (chained as `belief_cache::plan_restore`
/// chains them).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct WaveSeed {
    /// `(belief, plausibility)` before the claim first moved.
    pub baseline: HashMap<Uuid, (f64, f64)>,
    /// The claims whose cache moved: pass 1's sources.
    pub moved: BTreeSet<Uuid>,
    pub before: HashMap<Uuid, CacheColumns>,
    pub written: HashMap<Uuid, CacheColumns>,
}

/// Whether `a` and `b` differ by more than `eps` on belief or plausibility
/// (a NULL against a value always differs).
#[must_use]
pub fn cache_moved(a: &CacheColumns, b: &CacheColumns, eps: f64) -> bool {
    let diff = |x: Option<f64>, y: Option<f64>| match (x, y) {
        (Some(x), Some(y)) => (x - y).abs() > eps,
        (None, None) => false,
        _ => true,
    };
    diff(a.belief, b.belief) || diff(a.plausibility, b.plausibility)
}

/// Where a wave claim's stored cache stands against its wave records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaveClaimState {
    /// It holds the wave's `written` value: what the predict works from.
    Written,
    /// It holds the wave's `before` value (a restored pre-wave copy, or the
    /// wave was rolled back).
    Before,
    /// Neither, or it is missing: written since the wave.
    Unknown,
}

/// Classify wave claim `id`'s stored cache `now` against `seed`. A claim
/// whose `before` equals its `written` (it did not move) is `Written`.
#[must_use]
pub fn wave_claim_state(seed: &WaveSeed, id: &Uuid, now: Option<&CacheColumns>) -> WaveClaimState {
    let Some(now) = now else {
        return WaveClaimState::Unknown;
    };
    if seed.written.get(id) == Some(now) {
        WaveClaimState::Written
    } else if seed.before.get(id) == Some(now) {
        WaveClaimState::Before
    } else {
        WaveClaimState::Unknown
    }
}

/// The first few ids of a refusal list, sorted.
fn first_ids(ids: &mut [Uuid]) -> Vec<Uuid> {
    ids.sort_unstable();
    ids.iter().take(5).copied().collect()
}

/// The apply's state check (backlog ed2f99a8): every wave claim must hold
/// exactly its wave `written` value, the value the accepted predict worked
/// from, or the apply refuses before its first write. A claim rewritten since
/// (`l1_state_unknown`) would wire its edges from a value the operator never
/// reviewed; a claim back at its `before` (`l1_state_before`) would wire from
/// `before`, where the predict overlaid `written`.
///
/// # Errors
/// The read fails, or a wave claim does not hold its `written` value.
pub async fn require_wave_claims_written(pool: &PgPool, seed: &WaveSeed) -> anyhow::Result<()> {
    let ids: Vec<Uuid> = seed.written.keys().copied().collect();
    if ids.is_empty() {
        return Ok(());
    }
    let stored = crate::belief_cache::read_cache_columns(pool, &ids).await?;
    let mut unknown: Vec<Uuid> = Vec::new();
    let mut at_before: Vec<Uuid> = Vec::new();
    for id in &ids {
        match wave_claim_state(seed, id, stored.get(id)) {
            WaveClaimState::Written => {}
            WaveClaimState::Before => at_before.push(*id),
            WaveClaimState::Unknown => unknown.push(*id),
        }
    }
    let mut problems = Vec::new();
    if !unknown.is_empty() {
        problems.push(format!(
            "l1_state_unknown: {} wave claim(s) hold neither the wave's before nor its written \
             value (written since the wave or the predict), first {:?}",
            unknown.len(),
            first_ids(&mut unknown)
        ));
    }
    if !at_before.is_empty() {
        problems.push(format!(
            "l1_state_before: {} wave claim(s) hold the wave's before value (the wave was \
             restored since), first {:?}",
            at_before.len(),
            first_ids(&mut at_before)
        ));
    }
    if problems.is_empty() {
        return Ok(());
    }
    anyhow::bail!(
        "refusing the targeted rewire apply, nothing was written: {}. The accepted predict \
         worked from each wave claim's written value; re-run the predict on the current state",
        problems.join("; ")
    )
}

/// Read the wave records into a [`WaveSeed`].
#[must_use]
pub fn seed_from_waves(records: &[WaveRecord], epsilon: f64) -> WaveSeed {
    let plan = plan_restore(records, None);
    let mut seed = WaveSeed::default();
    for e in plan.entries {
        if let (Some(b), Some(p)) = (e.before.belief, e.before.plausibility) {
            seed.baseline.insert(e.claim_id, (b, p));
        }
        if cache_moved(&e.before, &e.written, epsilon) {
            seed.moved.insert(e.claim_id);
        }
        seed.before.insert(e.claim_id, e.before);
        seed.written.insert(e.claim_id, e.written);
    }
    seed
}

/// The switches of a targeted run (apply or predict).
#[derive(Debug, Clone)]
pub struct TargetedRunOptions {
    /// The accepted edge list: an edge outside it is never rewired, and is
    /// counted `chain_boundary_held` when a pass reaches it.
    pub edges: Option<BTreeSet<Uuid>>,
    pub max_passes: usize,
    pub epsilon: f64,
    /// Leave a row alone when a fresh wire equals it (on by default: a
    /// rewrite of an unchanged row bumps its `created_at` and refolds its
    /// target for nothing, and the fixed-point verify counts it as a
    /// rewrite).
    pub only_changed: bool,
    /// Wave name prefix; pass k's records are `<prefix>-pass-<k>`.
    pub wave_prefix: String,
}

impl Default for TargetedRunOptions {
    fn default() -> Self {
        Self {
            edges: None,
            max_passes: DEFAULT_MAX_PASSES,
            epsilon: DEFAULT_EPSILON,
            only_changed: true,
            wave_prefix: "r176e".to_string(),
        }
    }
}

/// One pass's counts.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PassSummary {
    pub pass: usize,
    /// Edges the pass's selection returned.
    pub selected: usize,
    pub rewired: usize,
    pub unchanged: usize,
    pub skipped_stale: usize,
    pub failed: usize,
    /// Selected, but not on the accepted list.
    pub chain_boundary_held: usize,
    /// Held, by [`HeldBucket::name`].
    pub held: BTreeMap<String, usize>,
    /// Targets whose cache moved: the next pass's sources.
    pub moved_targets: usize,
    /// Edges sourced at the pass's sources with a live edge-factor row that
    /// the selection skips (no longer in force, or an endpoint no longer
    /// current). A claim that is a source again in a later pass (a cycle, a
    /// diamond) counts its edges again here; the run's distinct count is
    /// [`TargetedRunReport::not_selectable`] / [`PredictTotals::not_selectable`].
    #[serde(default)]
    pub not_selectable: usize,
}

impl PassSummary {
    fn hold(&mut self, bucket: HeldBucket) {
        *self.held.entry(bucket.name().to_string()).or_default() += 1;
    }
}

/// What a targeted run did.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TargetedRunReport {
    pub passes: Vec<PassSummary>,
    /// A pass moved nothing before `max_passes`.
    pub converged: bool,
    /// When not converged: the edges the next pass would have taken, left
    /// alone (`cycle_unconverged` / `chain_boundary_held` at the pass cap).
    pub unconverged_edges: Vec<Uuid>,
    /// Distinct edges over all passes that [`PassSummary::not_selectable`]
    /// counted.
    #[serde(default)]
    pub not_selectable: usize,
}

impl TargetedRunReport {
    /// Rows rewritten over all passes.
    #[must_use]
    pub fn rewired(&self) -> usize {
        self.passes.iter().map(|p| p.rewired).sum()
    }

    /// Edges held under `bucket` over all passes.
    #[must_use]
    pub fn held(&self, bucket: HeldBucket) -> usize {
        self.passes
            .iter()
            .map(|p| p.held.get(bucket.name()).copied().unwrap_or(0))
            .sum()
    }

    /// Edges outside the accepted list a pass reached.
    #[must_use]
    pub fn chain_boundary_held(&self) -> usize {
        self.passes.iter().map(|p| p.chain_boundary_held).sum()
    }

    /// Per-edge failures over all passes.
    #[must_use]
    pub fn failed(&self) -> usize {
        self.passes.iter().map(|p| p.failed).sum()
    }
}

/// One line of an edge-rows file: a rewritten row's stored columns before and
/// after one targeted rewrite.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EdgeRowRecord {
    pub mf_id: Uuid,
    pub edge_id: Uuid,
    pub target_id: Uuid,
    pub frame_id: Uuid,
    pub agent_id: Uuid,
    pub before: StoredEdgeRow,
    pub written: StoredEdgeRow,
    pub wave: String,
    pub at: DateTime<Utc>,
}

/// Append one edge-row record as a JSON line.
///
/// # Errors
/// Serialization or I/O failure.
pub fn write_edge_row_record<W: Write>(out: &mut W, rec: &EdgeRowRecord) -> anyhow::Result<()> {
    serde_json::to_writer(&mut *out, rec)?;
    out.write_all(b"\n")?;
    Ok(())
}

/// Parse an edge-rows file.
///
/// # Errors
/// I/O failure or a malformed line.
pub fn read_edge_row_records<R: BufRead>(input: R) -> anyhow::Result<Vec<EdgeRowRecord>> {
    let mut out = Vec::new();
    for (i, line) in input.lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        out.push(serde_json::from_str(&line).map_err(|e| anyhow::anyhow!("line {}: {e}", i + 1))?);
    }
    Ok(out)
}

/// The sha256 (lower-case hex) of the executable this process runs: the
/// stamp a predict and the apply compared with it carry, so "the same binary
/// as the predict" is checked by comparing two strings, and the value matches
/// a deploy kit's `SHA256SUMS` entry for the file. On Linux it hashes
/// `/proc/self/exe`, which still reads the running image after the file on
/// disk was replaced; elsewhere [`std::env::current_exe`]. A failure is
/// returned as `unavailable: <reason>`, never as an empty string.
#[must_use]
pub fn running_binary_sha256() -> String {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    fn hash(path: &std::path::Path) -> std::io::Result<String> {
        let mut f = std::fs::File::open(path)?;
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 1 << 16];
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
        }
        Ok(hex::encode(h.finalize()))
    }
    let proc_exe = std::path::Path::new("/proc/self/exe");
    if proc_exe.exists() {
        if let Ok(h) = hash(proc_exe) {
            return h;
        }
    }
    std::env::current_exe()
        .and_then(|p| hash(&p))
        .unwrap_or_else(|e| format!("unavailable: {e}"))
}

/// Read the database clock (the run's `at`, before its first write).
async fn db_now(pool: &PgPool) -> anyhow::Result<DateTime<Utc>> {
    Ok(sqlx::query_scalar("SELECT now()").fetch_one(pool).await?)
}

/// Apply the targeted rewire: passes to a fixed point from `seed`'s moved
/// claims (see the module doc). Every rewrite appends its target's
/// [`WaveRecord`] to `wave_out` and its row's [`EdgeRowRecord`] to
/// `rows_out` before it commits.
///
/// Before anything else it requires every wave claim to hold its wave
/// `written` value ([`require_wave_claims_written`]), so an apply never runs
/// from a wave-claim state other than the one the accepted predict used. The
/// check is taken once, before the first write: a wave claim rewritten while
/// the run is in progress is not caught here (the post-apply verify predict
/// is).
///
/// # Errors
/// A wave claim does not hold its `written` value (nothing is written), or a
/// selection or the clock read fails. Per-edge failures roll that edge back
/// and are counted.
pub async fn run_targeted_rewire(
    pool: &PgPool,
    viewer: &epigraph_db::visibility::Viewer,
    seed: &WaveSeed,
    opts: &TargetedRunOptions,
    wave_out: &mut (dyn Write + Send),
    rows_out: &mut (dyn Write + Send),
) -> anyhow::Result<TargetedRunReport> {
    require_wave_claims_written(pool, seed).await?;
    let at = db_now(pool).await?;
    let mut baseline = seed.baseline.clone();
    let mut own_rows: HashMap<Uuid, StoredEdgeRow> = HashMap::new();
    let mut sources: BTreeSet<Uuid> = seed.moved.clone();
    let mut report = TargetedRunReport::default();
    let accepted: Option<Vec<Uuid>> = opts.edges.as_ref().map(|e| e.iter().copied().collect());
    let mut unselectable: BTreeSet<Uuid> = BTreeSet::new();

    for pass in 1..=opts.max_passes.max(1) {
        if sources.is_empty() {
            report.converged = true;
            break;
        }
        let src: Vec<Uuid> = sources.iter().copied().collect();
        let (edges, skipped) = {
            let mut conn = pool.acquire().await?;
            (
                select_targeted_edges(&mut conn, &src, None).await?,
                unselectable_targeted_edges(&mut conn, &src).await?,
            )
        };
        let mut summary = PassSummary {
            pass,
            selected: edges.len(),
            not_selectable: skipped.len(),
            ..PassSummary::default()
        };
        unselectable.extend(skipped);
        let mut next: BTreeSet<Uuid> = BTreeSet::new();
        let wave = format!("{}-pass-{pass}", opts.wave_prefix);
        for edge in &edges {
            if accepted
                .as_ref()
                .is_some_and(|a| a.binary_search(&edge.edge_id).is_err())
            {
                summary.chain_boundary_held += 1;
                continue;
            }
            let guards = TargetedGuards {
                baseline: &baseline,
                own_rows: &own_rows,
                only_changed: opts.only_changed,
            };
            let mut on_capture = |c: &RewireCapture| -> Result<(), String> {
                let mut w: &mut (dyn Write + Send) = &mut *wave_out;
                write_wave_record(
                    &mut w,
                    &WaveRecord {
                        claim_id: c.target_id,
                        before: c.target_before.clone(),
                        written: c.target_after.clone(),
                        wave: wave.clone(),
                        at,
                    },
                )
                .and_then(|()| Ok(w.flush()?))
                .map_err(|e| format!("wave record: {e}"))?;
                let mut r: &mut (dyn Write + Send) = &mut *rows_out;
                write_edge_row_record(
                    &mut r,
                    &EdgeRowRecord {
                        mf_id: c.row_after.mf_id,
                        edge_id: c.edge_id,
                        target_id: c.target_id,
                        frame_id: c.frame_id,
                        agent_id: c.agent_id,
                        before: c.row_before.clone(),
                        written: c.row_after.clone(),
                        wave: wave.clone(),
                        at,
                    },
                )
                .and_then(|()| Ok(r.flush()?))
                .map_err(|e| format!("edge-row record: {e}"))
            };
            match rewire_edge_targeted(pool, viewer, edge, &guards, &mut on_capture).await {
                Ok(TargetedOutcome::Rewired(c)) => {
                    summary.rewired += 1;
                    if cache_moved(&c.target_before, &c.target_after, opts.epsilon) {
                        next.insert(c.target_id);
                        if let (Some(b), Some(p)) =
                            (c.target_before.belief, c.target_before.plausibility)
                        {
                            baseline.entry(c.target_id).or_insert((b, p));
                        }
                    }
                    own_rows.insert(c.edge_id, c.row_after.clone());
                }
                Ok(TargetedOutcome::Unchanged) => summary.unchanged += 1,
                Ok(TargetedOutcome::Held(b)) => summary.hold(b),
                Ok(TargetedOutcome::SkippedStale) => summary.skipped_stale += 1,
                Err(e) => {
                    tracing::warn!(edge = %edge.edge_id, target = %edge.target_id,
                        "targeted rewire failed: {e}");
                    summary.failed += 1;
                }
            }
        }
        summary.moved_targets = next.len();
        report.passes.push(summary);
        sources = next;
    }
    report.not_selectable = unselectable.len();
    if sources.is_empty() {
        report.converged = true;
    } else {
        let src: Vec<Uuid> = sources.iter().copied().collect();
        let mut conn = pool.acquire().await?;
        report.unconverged_edges = select_targeted_edges(&mut conn, &src, accepted.as_deref())
            .await?
            .into_iter()
            .map(|e| e.edge_id)
            .collect();
    }
    Ok(report)
}

// ── Restore ────────────────────────────────────────────────────────────────

/// Per-row outcome of [`restore_edge_rows`]. Each row is in exactly one.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EdgeRowRestoreReport {
    pub restored: Vec<Uuid>,
    pub already_restored: Vec<Uuid>,
    /// Written since the rewire (no longer what the rewire wrote): left alone.
    pub superseded_since_rewire: Vec<Uuid>,
    /// Retracted since the rewire: left alone (migration 184 audit row).
    pub retracted_since_rewire: Vec<Uuid>,
    pub missing: Vec<Uuid>,
    /// Batches finished (committed, or rolled back on a dry run) when this
    /// report was taken, out of `batches_total`: a report written after each
    /// batch is complete when the two are equal.
    #[serde(default)]
    pub batches_done: usize,
    #[serde(default)]
    pub batches_total: usize,
}

impl EdgeRowRestoreReport {
    /// Every batch finished.
    #[must_use]
    pub fn complete(&self) -> bool {
        self.batches_done == self.batches_total
    }
}

/// One row a restore puts back: chained like `belief_cache::plan_restore`
/// (the earliest `before` of the run of records at the end whose each
/// `before` is the previous `written`), compared against the last `written`.
#[derive(Debug, Clone, PartialEq)]
struct EdgeRowRestore {
    mf_id: Uuid,
    before: StoredEdgeRow,
    written: StoredEdgeRow,
}

fn plan_edge_rows(records: &[EdgeRowRecord]) -> Vec<EdgeRowRestore> {
    let mut order: Vec<Uuid> = Vec::new();
    let mut groups: HashMap<Uuid, Vec<&EdgeRowRecord>> = HashMap::new();
    for r in records {
        groups
            .entry(r.mf_id)
            .or_insert_with(|| {
                order.push(r.mf_id);
                Vec::new()
            })
            .push(r);
    }
    // LIFO: the row whose last rewrite came last is restored first.
    let last_index = |id: &Uuid| records.iter().rposition(|r| r.mf_id == *id).unwrap_or(0);
    order.sort_by_key(|id| std::cmp::Reverse(last_index(id)));
    order
        .into_iter()
        .map(|id| {
            let group = &groups[&id];
            let mut start = group.len() - 1;
            while start > 0 && group[start - 1].written == group[start].before {
                start -= 1;
            }
            EdgeRowRestore {
                mf_id: id,
                before: group[start].before.clone(),
                written: group[group.len() - 1].written.clone(),
            }
        })
        .collect()
}

/// Put every rewritten edge-factor row back, compare-and-swap: a row is
/// written only where it is live (`retracted_at IS NULL`, so migration 184's
/// retracted-row guard is never reached) and still holds EXACTLY what the
/// rewire wrote (`masses`, `source_strength`, `evidence_type`,
/// `locality_tag` and `created_at`); `created_at` is restored too, since the
/// rewire's upsert stamped it. Anything else is reported and left alone. The
/// target caches are restored separately from the E wave file
/// (`restore_belief_cache --from`). `dry_run` runs the same statements and
/// rolls each batch back.
///
/// # Errors
/// Any database error; batches already committed stay committed.
pub async fn restore_edge_rows(
    pool: &PgPool,
    records: &[EdgeRowRecord],
    dry_run: bool,
) -> anyhow::Result<EdgeRowRestoreReport> {
    restore_edge_rows_batched(pool, records, dry_run, EDGE_ROW_RESTORE_BATCH, &mut |_| {
        Ok(())
    })
    .await
}

/// The report [`restore_edge_rows_batched`] starts from: nothing done, out
/// of the batches the same `records` and `batch_size` take (rows are
/// planned per `mf_id`, so this is not `records.len()` / `batch_size`). A
/// caller writes it before connecting, so a restore that fails before its
/// first batch commits still leaves a parseable, visibly unfinished report.
#[must_use]
pub fn edge_row_restore_start(
    records: &[EdgeRowRecord],
    batch_size: usize,
) -> EdgeRowRestoreReport {
    EdgeRowRestoreReport {
        batches_total: plan_edge_rows(records).len().div_ceil(batch_size.max(1)),
        ..EdgeRowRestoreReport::default()
    }
}

/// [`restore_edge_rows`] in transactions of `batch_size` rows, handing
/// `on_batch` the cumulative report after EACH batch commits (or rolls back,
/// on a dry run), so a caller can write its outcomes as it goes: a restore
/// that stops part-way (a database error, a killed process) leaves the
/// outcomes of every batch it committed on disk, not none. An `on_batch`
/// error stops the restore after that batch, which stays committed; a re-run
/// finds its rows `already_restored`.
///
/// # Errors
/// Any database error, or `on_batch`'s; batches already committed stay
/// committed.
pub async fn restore_edge_rows_batched(
    pool: &PgPool,
    records: &[EdgeRowRecord],
    dry_run: bool,
    batch_size: usize,
    on_batch: &mut (dyn FnMut(&EdgeRowRestoreReport) -> anyhow::Result<()> + Send),
) -> anyhow::Result<EdgeRowRestoreReport> {
    let plan = plan_edge_rows(records);
    let batch_size = batch_size.max(1);
    let mut report = edge_row_restore_start(records, batch_size);
    for chunk in plan.chunks(batch_size) {
        let mut tx = pool.begin().await?;
        for e in chunk {
            let restored: Option<Uuid> = sqlx::query_scalar(
                "UPDATE mass_functions \
                    SET masses = $2::jsonb, source_strength = $3, evidence_type = $4, \
                        locality_tag = $5, created_at = $6 \
                  WHERE id = $1 AND retracted_at IS NULL \
                    AND masses = $7::jsonb AND source_strength IS NOT DISTINCT FROM $8 \
                    AND evidence_type IS NOT DISTINCT FROM $9 AND locality_tag = $10 \
                    AND created_at = $11 \
                  RETURNING id",
            )
            .bind(e.mf_id)
            .bind(&e.before.masses)
            .bind(e.before.source_strength)
            .bind(&e.before.evidence_type)
            .bind(&e.before.locality_tag)
            .bind(e.before.created_at)
            .bind(&e.written.masses)
            .bind(e.written.source_strength)
            .bind(&e.written.evidence_type)
            .bind(&e.written.locality_tag)
            .bind(e.written.created_at)
            .fetch_optional(&mut *tx)
            .await?;
            if restored.is_some() {
                report.restored.push(e.mf_id);
                continue;
            }
            let state: Option<(bool, bool)> = sqlx::query_as(
                "SELECT retracted_at IS NOT NULL, \
                        masses = $2::jsonb AND source_strength IS NOT DISTINCT FROM $3 \
                        AND evidence_type IS NOT DISTINCT FROM $4 AND locality_tag = $5 \
                        AND created_at = $6 \
                   FROM mass_functions WHERE id = $1",
            )
            .bind(e.mf_id)
            .bind(&e.before.masses)
            .bind(e.before.source_strength)
            .bind(&e.before.evidence_type)
            .bind(&e.before.locality_tag)
            .bind(e.before.created_at)
            .fetch_optional(&mut *tx)
            .await?;
            match state {
                None => report.missing.push(e.mf_id),
                Some((true, _)) => report.retracted_since_rewire.push(e.mf_id),
                Some((false, true)) => report.already_restored.push(e.mf_id),
                Some((false, false)) => report.superseded_since_rewire.push(e.mf_id),
            }
        }
        if dry_run {
            tx.rollback().await?;
        } else {
            tx.commit().await?;
        }
        report.batches_done += 1;
        on_batch(&report)?;
    }
    Ok(report)
}

// ── Predict ────────────────────────────────────────────────────────────────

/// One edge the predict decided.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PredictedEdge {
    pub edge_id: Uuid,
    pub source_id: Uuid,
    pub target_id: Uuid,
    pub relationship: String,
    pub pass: usize,
    /// `rewire`, `unchanged`, `skipped_stale`, `chain_boundary_held`, or a
    /// [`HeldBucket::name`].
    pub outcome: String,
    /// The stored row's `masses` (database text).
    pub stored_masses: Option<String>,
    /// A wire from the source's baseline (pre-move) interval.
    pub p0_masses: Option<serde_json::Value>,
    /// A wire from the source's current (or predicted) interval.
    pub p1_masses: Option<serde_json::Value>,
    pub p1_source_strength: Option<f64>,
    pub p1_evidence_type: Option<String>,
    pub p1_locality_tag: Option<String>,
    /// The new row's locality differs from the stored row's (E-e).
    pub locality_changed: bool,
    /// The new row's evidence-type spelling differs from the stored one (E-f).
    pub respelled: bool,
    /// `P1 − P0`, the part of the rewrite the source's move explains: the
    /// largest absolute difference over the focal masses (an absent focal
    /// set is mass 0). `None` without a baseline wire.
    #[serde(default)]
    pub d_row_cal: Option<f64>,
    /// `P0 − M_s`, the stored row's staleness for any other reason, the same
    /// measure. 0 (within rounding) for a row of class `r173`.
    #[serde(default)]
    pub d_row_other: Option<f64>,
    /// The open-world mass the wire takes for the source
    /// (`epigraph_engine::edge_factor::edge_source_open_world`) exceeds the
    /// width of the interval `P1` was built from (by more than 1e-12), so the
    /// wire clamps it to that width (E-c). While edge restriction reads the
    /// stored `open_world_mass` closed-world
    /// (`edge_factor::EDGE_RESTRICTION_READS_OPEN_WORLD` is `false`) the wire
    /// takes 0 for it and this is never set: a CDST source's stored value
    /// exceeds `Pl − Bel` routinely (CDST Pl leaves complement mass out), so
    /// the raw column is no sign of a stale row.
    #[serde(default)]
    pub ow_clamped: bool,
    /// A row the diffs above read is not a JSON object of numeric masses
    /// (the stored `masses` does not parse, or a focal mass is not a
    /// number): its `d_row_*` is `None` although a baseline exists, so this
    /// flag, not a missing number, says why.
    #[serde(default)]
    pub mass_unreadable: bool,
}

/// One target the predict touched, binary frame.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PredictedTarget {
    /// The stored cache when the predict first reached the target.
    pub s: CacheColumns,
    /// BetP of the fold of its current rows then (no rewire).
    pub r_betp: Option<f64>,
    /// The predicted cache after the last rewire into it (`None`: none).
    pub w: Option<CacheColumns>,
    /// R − S on BetP: the target's own staleness.
    pub d_stale: Option<f64>,
    /// W − R on BetP: what the rewire moves it by.
    pub d_edge: Option<f64>,
    /// R's belief and plausibility.
    #[serde(default)]
    pub r_belief: Option<f64>,
    #[serde(default)]
    pub r_plausibility: Option<f64>,
    /// W − R on belief and on plausibility (`d_edge` is on BetP).
    #[serde(default)]
    pub d_edge_belief: Option<f64>,
    #[serde(default)]
    pub d_edge_plausibility: Option<f64>,
    pub fresh: bool,
    /// Thresholds crossed S → W on BetP: `up_0.50`, `down_0.75`, ...
    pub crossings: Vec<String>,
}

/// Totals over a predict.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PredictTotals {
    pub would_rewrite: usize,
    pub unchanged: usize,
    pub held: BTreeMap<String, usize>,
    pub chain_boundary_held: usize,
    pub would_remove: usize,
    pub would_vacate: usize,
    pub cycle_unconverged: usize,
    /// |d_edge| on BetP, K0 bins.
    pub d_edge_histogram: BTreeMap<String, usize>,
    pub max_abs_d_edge: f64,
    pub d_edge_over_0_10: usize,
    pub d_edge_over_0_20: usize,
    /// Crossings by name, summed over targets.
    pub crossings: BTreeMap<String, usize>,
    /// Distinct edges over all passes that [`PassSummary::not_selectable`]
    /// counted (the design's per-edge count, not a per-pass sum).
    #[serde(default)]
    pub not_selectable: usize,
    /// The [`TOP_MOVERS`] targets with the largest |d_edge|, largest first
    /// (ties by target id).
    #[serde(default)]
    pub top_movers: Vec<Mover>,
    /// Sizes of the strongly connected components (cycles) of the graph of
    /// the edges the passes selected, largest first; components of one
    /// claim without a self-edge are left out. A cycle is what keeps a
    /// finite-epsilon run from an exact fixed point.
    #[serde(default)]
    pub scc_sizes: Vec<usize>,
    /// Edges whose [`PredictedEdge::mass_unreadable`] is set.
    #[serde(default)]
    pub mass_unreadable: usize,
}

/// How many movers [`PredictTotals::top_movers`] lists.
pub const TOP_MOVERS: usize = 200;

/// One target in [`PredictTotals::top_movers`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Mover {
    pub target_id: Uuid,
    /// W − R on BetP.
    pub d_edge: f64,
}

/// The largest absolute difference between two edge rows' focal masses (an
/// absent focal set is mass 0). `None` when either side is not a JSON
/// object or a focal mass is not a finite number: an unreadable row has no
/// difference, and never reads as a clean 0.
#[must_use]
pub fn max_abs_mass_diff(a: &serde_json::Value, b: &serde_json::Value) -> Option<f64> {
    let (oa, ob) = (a.as_object()?, b.as_object()?);
    let mass = |o: &serde_json::Map<String, serde_json::Value>, k: &str| -> Option<f64> {
        match o.get(k) {
            None => Some(0.0),
            Some(m) => m.as_f64().filter(|x| x.is_finite()),
        }
    };
    let keys: BTreeSet<&String> = oa.keys().chain(ob.keys()).collect();
    keys.into_iter().try_fold(0.0_f64, |acc, k| {
        Some(acc.max((mass(oa, k)? - mass(ob, k)?).abs()))
    })
}

/// [`PredictTotals::top_movers`]: the `n` targets with the largest |d_edge|,
/// largest first, ties by target id (deterministic).
#[must_use]
pub fn top_movers(targets: &BTreeMap<Uuid, PredictedTarget>, n: usize) -> Vec<Mover> {
    let mut movers: Vec<Mover> = targets
        .iter()
        .filter_map(|(id, t)| {
            t.d_edge.map(|d| Mover {
                target_id: *id,
                d_edge: d,
            })
        })
        .collect();
    movers.sort_by(|x, y| {
        y.d_edge
            .abs()
            .total_cmp(&x.d_edge.abs())
            .then(x.target_id.cmp(&y.target_id))
    });
    movers.truncate(n);
    movers
}

/// Sizes of the strongly connected components (Tarjan, iterative) of the
/// directed graph `edges`, largest first, leaving out a single node without
/// a self-edge. Deterministic: nodes and successors are visited in id order.
#[must_use]
pub fn cycle_sizes(edges: &[(Uuid, Uuid)]) -> Vec<usize> {
    let mut adj: BTreeMap<Uuid, BTreeSet<Uuid>> = BTreeMap::new();
    for &(s, t) in edges {
        adj.entry(s).or_default().insert(t);
        adj.entry(t).or_default();
    }
    let nodes: Vec<Uuid> = adj.keys().copied().collect();
    let index_of: HashMap<Uuid, usize> = nodes.iter().enumerate().map(|(i, n)| (*n, i)).collect();
    let succ: Vec<Vec<usize>> = nodes
        .iter()
        .map(|n| adj[n].iter().map(|t| index_of[t]).collect())
        .collect();
    let n = nodes.len();
    let mut index = vec![usize::MAX; n];
    let mut low = vec![0usize; n];
    let mut on_stack = vec![false; n];
    let mut stack: Vec<usize> = Vec::new();
    let mut next = 0usize;
    let mut sizes = Vec::new();
    for root in 0..n {
        if index[root] != usize::MAX {
            continue;
        }
        // (node, position in its successor list)
        let mut work: Vec<(usize, usize)> = vec![(root, 0)];
        index[root] = next;
        low[root] = next;
        next += 1;
        stack.push(root);
        on_stack[root] = true;
        while let Some(&mut (v, ref mut pos)) = work.last_mut() {
            if let Some(&w) = succ[v].get(*pos) {
                *pos += 1;
                if index[w] == usize::MAX {
                    index[w] = next;
                    low[w] = next;
                    next += 1;
                    stack.push(w);
                    on_stack[w] = true;
                    work.push((w, 0));
                } else if on_stack[w] {
                    low[v] = low[v].min(index[w]);
                }
                continue;
            }
            work.pop();
            if let Some(&(parent, _)) = work.last() {
                low[parent] = low[parent].min(low[v]);
            }
            if low[v] == index[v] {
                let mut size = 0usize;
                loop {
                    let w = stack.pop().expect("v is on the stack");
                    on_stack[w] = false;
                    size += 1;
                    if w == v {
                        break;
                    }
                }
                if size > 1 || succ[v].contains(&v) {
                    sizes.push(size);
                }
            }
        }
    }
    sizes.sort_unstable_by(|a, b| b.cmp(a));
    sizes
}

/// The options and inputs a predict ran with. Predict-equals-apply holds only
/// for an apply with the SAME options (an `epsilon` decides which targets
/// count as moved), so acceptance compares the apply's flags with these.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PredictRun {
    pub epsilon: f64,
    pub max_passes: usize,
    pub only_changed: bool,
    /// Size of the accepted edge list, when one was given.
    pub accepted_edges: Option<usize>,
    /// Wave claims in the seed, and how many of them moved (pass 1's sources).
    pub wave_claims: usize,
    pub moved_sources: usize,
    /// The wave files the seed came from (filled in by the binary).
    pub wave_files: Vec<String>,
}

/// What a predict writes to `--predict-json`. Deterministic: no timestamp,
/// ordered maps, edges in visit order.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PredictReport {
    pub calibration_source: String,
    pub profile_hash: String,
    /// [`running_binary_sha256`] of the binary that predicted (filled in by
    /// the binary); the apply prints its own, which must equal it.
    #[serde(default)]
    pub binary_sha256: String,
    pub run: PredictRun,
    /// `db` (the database holds the wave's written values) or `seeded` (some
    /// wave claims still hold their `before`: the overlay was seeded with
    /// the wave's `written`, a restored pre-wave copy).
    pub seed_mode: String,
    pub passes: Vec<PassSummary>,
    pub converged: bool,
    pub unconverged_edges: Vec<Uuid>,
    pub edges: Vec<PredictedEdge>,
    pub targets: BTreeMap<Uuid, PredictedTarget>,
    pub totals: PredictTotals,
}

impl PredictReport {
    /// Edges the predict would rewrite.
    #[must_use]
    pub fn would_rewrite(&self) -> Vec<Uuid> {
        self.edges
            .iter()
            .filter(|e| e.outcome == "rewire")
            .map(|e| e.edge_id)
            .collect()
    }
}

/// Open the predict's transaction: `REPEATABLE READ, READ ONLY`, set as its
/// first statement, so every read sees one snapshot and any write fails
/// (SQLSTATE 25006).
///
/// # Errors
/// The begin or the `SET TRANSACTION` fails.
pub async fn begin_predict_tx(
    pool: &PgPool,
) -> anyhow::Result<sqlx::Transaction<'static, sqlx::Postgres>> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

const CROSSING_THRESHOLDS: [(f64, &str); 3] = [(0.30, "0.30"), (0.50, "0.50"), (0.75, "0.75")];

fn crossings(s: Option<f64>, w: Option<f64>) -> Vec<String> {
    let (Some(s), Some(w)) = (s, w) else {
        return Vec::new();
    };
    CROSSING_THRESHOLDS
        .iter()
        .filter_map(|&(t, name)| {
            if s < t && w >= t {
                Some(format!("up_{name}"))
            } else if s >= t && w < t {
                Some(format!("down_{name}"))
            } else {
                None
            }
        })
        .collect()
}

fn d_edge_bin(d: f64) -> &'static str {
    let d = d.abs();
    if d < 0.01 {
        "lt_0.01"
    } else if d < 0.05 {
        "lt_0.05"
    } else if d < 0.10 {
        "lt_0.10"
    } else if d < 0.20 {
        "lt_0.20"
    } else if d < 0.50 {
        "lt_0.50"
    } else {
        "ge_0.50"
    }
}

/// Predict the targeted rewire without writing: the passes, decisions and
/// rows [`run_targeted_rewire`] would produce on this snapshot (module doc).
///
/// Refuses when a wave claim's cache equals neither its wave `before` nor
/// its `written` (`l1_state_unknown`: someone wrote it since the wave).
///
/// The fixed-point VERIFY after an apply (design §1.5 (b)) must be handed the
/// L1 wave files AND the apply's `--snapshot` file: an L1 claim the rewire
/// refolded as a target now holds the rewire's value, which is neither its L1
/// `before` nor its L1 `written`, and the E records chain onto the L1 ones
/// (each E `before` is the previous `written`), so together they read as the
/// current state.
///
/// # Errors
/// A read fails, the binary frame is missing, or the state check refuses.
#[allow(clippy::too_many_lines)]
pub async fn predict_targeted_rewire(
    pool: &PgPool,
    viewer: &epigraph_db::visibility::Viewer,
    seed: &WaveSeed,
    opts: &TargetedRunOptions,
) -> anyhow::Result<PredictReport> {
    let mut tx = begin_predict_tx(pool).await?;
    let binary = epigraph_db::FrameRepository::get_by_name(&mut *tx, viewer, "binary_truth")
        .await?
        .ok_or_else(|| anyhow::anyhow!("binary_truth frame not found"))?
        .id;

    // Seed the overlay: a wave claim still at its `before` (a restored
    // pre-wave copy) is read at its `written`.
    let mut overlay = RewireOverlay::default();
    let ids: Vec<Uuid> = seed.written.keys().copied().collect();
    let stored = crate::belief_cache::read_cache_columns(&mut *tx, &ids).await?;
    let mut unknown: Vec<Uuid> = Vec::new();
    for id in &ids {
        match wave_claim_state(seed, id, stored.get(id)) {
            WaveClaimState::Written => {}
            WaveClaimState::Before => {
                if let Some(written) = seed.written.get(id) {
                    overlay.cache.insert(*id, written.clone());
                }
            }
            WaveClaimState::Unknown => unknown.push(*id),
        }
    }
    if !unknown.is_empty() {
        anyhow::bail!(
            "l1_state_unknown: {} wave claim(s) hold neither the wave's before nor its written \
             value (written since the wave), first {:?}",
            unknown.len(),
            first_ids(&mut unknown)
        );
    }
    let seed_mode = if overlay.cache.is_empty() {
        "db"
    } else {
        "seeded"
    };

    let mut baseline = seed.baseline.clone();
    let own_rows: HashMap<Uuid, StoredEdgeRow> = HashMap::new();
    let mut sources: BTreeSet<Uuid> = seed.moved.clone();
    let accepted: Option<Vec<Uuid>> = opts.edges.as_ref().map(|e| e.iter().copied().collect());
    let mut passes: Vec<PassSummary> = Vec::new();
    let mut edges_out: Vec<PredictedEdge> = Vec::new();
    let mut targets: BTreeMap<Uuid, PredictedTarget> = BTreeMap::new();
    let mut converged = false;
    let mut unselectable: BTreeSet<Uuid> = BTreeSet::new();

    for pass in 1..=opts.max_passes.max(1) {
        if sources.is_empty() {
            converged = true;
            break;
        }
        let src: Vec<Uuid> = sources.iter().copied().collect();
        let edges: Vec<RewireEdge> = select_targeted_edges(&mut tx, &src, None).await?;
        let skipped = unselectable_targeted_edges(&mut tx, &src).await?;
        let mut summary = PassSummary {
            pass,
            selected: edges.len(),
            not_selectable: skipped.len(),
            ..PassSummary::default()
        };
        unselectable.extend(skipped);
        let mut next: BTreeSet<Uuid> = BTreeSet::new();
        for edge in &edges {
            let mut out = PredictedEdge {
                edge_id: edge.edge_id,
                source_id: edge.source_id,
                target_id: edge.target_id,
                relationship: edge.relationship.clone(),
                pass,
                outcome: String::new(),
                stored_masses: None,
                p0_masses: None,
                p1_masses: None,
                p1_source_strength: None,
                p1_evidence_type: None,
                p1_locality_tag: None,
                locality_changed: false,
                respelled: false,
                d_row_cal: None,
                d_row_other: None,
                ow_clamped: false,
                mass_unreadable: false,
            };
            if accepted
                .as_ref()
                .is_some_and(|a| a.binary_search(&edge.edge_id).is_err())
            {
                summary.chain_boundary_held += 1;
                out.outcome = "chain_boundary_held".into();
                edges_out.push(out);
                continue;
            }
            if matches!(
                epigraph_engine::sheaf::restriction_kind_with_profile(
                    &edge.relationship,
                    &epigraph_engine::sheaf::RestrictionProfile::scientific()
                ),
                epigraph_engine::sheaf::RestrictionKind::Neutral
            ) {
                let bucket = HeldBucket::for_neutral(&edge.relationship);
                summary.hold(bucket);
                out.outcome = bucket.name().into();
                edges_out.push(out);
                continue;
            }
            let Some(selected_id) = selected_edge_row(&mut tx, edge)
                .await
                .map_err(anyhow::Error::msg)?
            else {
                summary.skipped_stale += 1;
                out.outcome = "skipped_stale".into();
                edges_out.push(out);
                continue;
            };
            let guards = TargetedGuards {
                baseline: &baseline,
                own_rows: &own_rows,
                only_changed: opts.only_changed,
            };
            let d = decide_targeted(
                &mut tx,
                viewer,
                edge,
                binary,
                selected_id,
                &guards,
                Some(&overlay),
            )
            .await
            .map_err(anyhow::Error::msg)?;
            out.stored_masses = d.stored.as_ref().map(|r| r.masses.clone());
            out.p0_masses = d.p0.as_ref().map(|b| b.masses_json.clone());
            out.ow_clamped = d.source.is_some_and(|(b, p, ow)| {
                epigraph_engine::edge_factor::edge_source_open_world(
                    b,
                    p,
                    ow,
                    epigraph_engine::belief_profile::BeliefProfile::served(),
                ) > (p - b).max(0.0) + 1e-12
            });
            if let Some(p0) = &d.p0 {
                if let Some(p1) = &d.p1 {
                    out.d_row_cal = max_abs_mass_diff(&p1.masses_json, &p0.masses_json);
                    out.mass_unreadable |= out.d_row_cal.is_none();
                }
                if let Some(st) = &d.stored {
                    out.d_row_other = serde_json::from_str::<serde_json::Value>(&st.masses)
                        .ok()
                        .and_then(|m_s| max_abs_mass_diff(&p0.masses_json, &m_s));
                    out.mass_unreadable |= out.d_row_other.is_none();
                }
            }
            if let Some(p1) = &d.p1 {
                out.p1_masses = Some(p1.masses_json.clone());
                out.p1_source_strength = Some(p1.source_strength);
                out.p1_evidence_type = Some(p1.evidence_type.clone());
                out.p1_locality_tag = Some(p1.locality_tag.to_string());
                if let Some(st) = &d.stored {
                    out.locality_changed = st.locality_tag != p1.locality_tag;
                    out.respelled = st.evidence_type.as_deref() != Some(p1.evidence_type.as_str());
                }
            }
            if let Some(s) = &d.s {
                targets
                    .entry(edge.target_id)
                    .or_insert_with(|| PredictedTarget {
                        s: s.clone(),
                        r_betp: d.r.as_ref().map(|r| r.pignistic_prob),
                        r_belief: d.r.as_ref().map(|r| r.belief),
                        r_plausibility: d.r.as_ref().map(|r| r.plausibility),
                        w: None,
                        d_stale: match (s.pignistic_prob, d.r.as_ref()) {
                            (Some(s), Some(r)) => Some(r.pignistic_prob - s),
                            _ => None,
                        },
                        d_edge: None,
                        d_edge_belief: None,
                        d_edge_plausibility: None,
                        // The S-vs-R comparison itself, not the verdict: a
                        // held `would_vacate` target has no fold to be fresh to.
                        fresh: d.r.as_ref().is_some_and(|r| {
                            crate::backfill_factors::cache_matches_fold(
                                s,
                                r,
                                binary,
                                crate::backfill_factors::FRESH_EPSILON,
                            )
                        }),
                        crossings: Vec::new(),
                    });
            }
            match d.verdict {
                TargetedVerdict::Hold(b) => {
                    summary.hold(b);
                    out.outcome = b.name().into();
                }
                TargetedVerdict::Unchanged => {
                    summary.unchanged += 1;
                    out.outcome = "unchanged".into();
                }
                TargetedVerdict::Proceed => {
                    let (Some(p1), Some(w), Some(s)) = (d.p1, d.w, d.s) else {
                        anyhow::bail!("predict: edge {} proceeded without its fold", edge.edge_id);
                    };
                    summary.rewired += 1;
                    out.outcome = "rewire".into();
                    overlay.rows.insert(selected_id, p1);
                    let new_cache = cache_of_fold(&w, binary, Some(&s));
                    if crate::edge_rewire::cache_moved(&s, &new_cache, opts.epsilon) {
                        next.insert(edge.target_id);
                        if let (Some(b), Some(p)) = (s.belief, s.plausibility) {
                            baseline.entry(edge.target_id).or_insert((b, p));
                        }
                    }
                    if let Some(t) = targets.get_mut(&edge.target_id) {
                        t.w = Some(new_cache.clone());
                    }
                    overlay.cache.insert(edge.target_id, new_cache);
                }
            }
            edges_out.push(out);
        }
        summary.moved_targets = next.len();
        passes.push(summary);
        sources = next;
    }
    let mut unconverged_edges = Vec::new();
    if sources.is_empty() {
        converged = true;
    } else {
        let src: Vec<Uuid> = sources.iter().copied().collect();
        unconverged_edges = select_targeted_edges(&mut tx, &src, accepted.as_deref())
            .await?
            .into_iter()
            .map(|e| e.edge_id)
            .collect();
    }
    // Nothing above writes; roll back regardless.
    tx.rollback().await?;

    let mut totals = PredictTotals {
        cycle_unconverged: unconverged_edges.len(),
        not_selectable: unselectable.len(),
        ..PredictTotals::default()
    };
    let reached: Vec<(Uuid, Uuid)> = edges_out
        .iter()
        .map(|e| (e.source_id, e.target_id))
        .collect();
    totals.scc_sizes = cycle_sizes(&reached);
    totals.mass_unreadable = edges_out.iter().filter(|e| e.mass_unreadable).count();
    for p in &passes {
        totals.would_rewrite += p.rewired;
        totals.unchanged += p.unchanged;
        totals.chain_boundary_held += p.chain_boundary_held;
        for (k, v) in &p.held {
            *totals.held.entry(k.clone()).or_default() += v;
        }
    }
    totals.would_remove = totals
        .held
        .get(HeldBucket::WouldRemove.name())
        .copied()
        .unwrap_or(0);
    totals.would_vacate = totals
        .held
        .get(HeldBucket::WouldVacate.name())
        .copied()
        .unwrap_or(0);
    for t in targets.values_mut() {
        let Some(w) = &t.w else { continue };
        let minus = |w: Option<f64>, r: Option<f64>| match (w, r) {
            (Some(w), Some(r)) => Some(w - r),
            _ => None,
        };
        t.d_edge = minus(w.pignistic_prob, t.r_betp);
        t.d_edge_belief = minus(w.belief, t.r_belief);
        t.d_edge_plausibility = minus(w.plausibility, t.r_plausibility);
        t.crossings = crossings(t.s.pignistic_prob, w.pignistic_prob);
        if let Some(d) = t.d_edge {
            *totals
                .d_edge_histogram
                .entry(d_edge_bin(d).to_string())
                .or_default() += 1;
            totals.max_abs_d_edge = totals.max_abs_d_edge.max(d.abs());
            if d.abs() > 0.10 {
                totals.d_edge_over_0_10 += 1;
            }
            if d.abs() > 0.20 {
                totals.d_edge_over_0_20 += 1;
            }
        }
        for c in &t.crossings {
            *totals.crossings.entry(c.clone()).or_default() += 1;
        }
    }
    totals.top_movers = top_movers(&targets, TOP_MOVERS);

    Ok(PredictReport {
        calibration_source: epigraph_engine::calibration::CalibrationConfig::cached_source()
            .to_string(),
        profile_hash: epigraph_engine::belief_profile::BeliefProfile::served().profile_hash(),
        binary_sha256: String::new(),
        run: PredictRun {
            epsilon: opts.epsilon,
            max_passes: opts.max_passes,
            only_changed: opts.only_changed,
            accepted_edges: opts.edges.as_ref().map(BTreeSet::len),
            wave_claims: seed.written.len(),
            moved_sources: seed.moved.len(),
            wave_files: Vec::new(),
        },
        seed_mode: seed_mode.to_string(),
        passes,
        converged,
        unconverged_edges,
        edges: edges_out,
        targets,
        totals,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    /// Components of one claim without a self-edge are not cycles; a
    /// 3-cycle, a 2-cycle and a self-edge are, whatever hangs off them.
    #[test]
    fn cycle_sizes_lists_each_cycle_largest_first() {
        let edges = [
            (id(1), id(2)),
            (id(2), id(3)),
            (id(3), id(1)),
            (id(3), id(7)),
            (id(4), id(5)),
            (id(5), id(4)),
            (id(6), id(6)),
            (id(7), id(8)),
            (id(8), id(9)),
        ];
        assert_eq!(cycle_sizes(&edges), vec![3, 2, 1]);
        assert!(cycle_sizes(&[(id(1), id(2)), (id(2), id(3))]).is_empty());
        assert!(cycle_sizes(&[]).is_empty());
    }

    /// Iterative, not recursive: a 200k-claim chain and a 200k-claim ring are
    /// walked without exhausting the stack.
    #[test]
    fn cycle_sizes_walks_a_deep_graph_without_recursion() {
        let n: u128 = 200_000;
        let chain: Vec<(Uuid, Uuid)> = (0..n).map(|i| (id(i), id(i + 1))).collect();
        assert!(cycle_sizes(&chain).is_empty());
        let mut ring = chain;
        ring.push((id(n), id(0)));
        assert_eq!(cycle_sizes(&ring), vec![200_001]);
    }

    #[test]
    fn max_abs_mass_diff_takes_an_absent_focal_set_as_zero() {
        let a = serde_json::json!({"0": 0.6, "1": 0.1, "0,1": 0.3});
        let b = serde_json::json!({"0": 0.5, "0,1": 0.5});
        assert!((max_abs_mass_diff(&a, &b).unwrap() - 0.2).abs() < 1e-12);
        assert!((max_abs_mass_diff(&b, &a).unwrap() - 0.2).abs() < 1e-12);
        assert_eq!(max_abs_mass_diff(&a, &a), Some(0.0));
    }

    /// A non-numeric mass (a string, a JSON null) or a side that is not an
    /// object has no difference: `None`, never a clean-looking 0 (an `f64`
    /// fold with `f64::max` drops a NaN and read 0.0 here).
    #[test]
    fn max_abs_mass_diff_has_no_difference_for_an_unreadable_row() {
        let good = serde_json::json!({"0": 0.5, "0,1": 0.5});
        for bad in [
            serde_json::json!({"0": "x", "0,1": 0.5}),
            serde_json::json!({"0": null, "0,1": 0.5}),
            serde_json::json!([0.5, 0.5]),
            serde_json::json!("0.5"),
        ] {
            assert_eq!(max_abs_mass_diff(&bad, &good), None, "{bad}");
            assert_eq!(max_abs_mass_diff(&good, &bad), None, "{bad}");
        }
    }

    fn target(d_edge: Option<f64>) -> PredictedTarget {
        PredictedTarget {
            s: CacheColumns {
                belief: None,
                plausibility: None,
                pignistic_prob: None,
                mass_on_empty: None,
                mass_on_missing: None,
                belief_frame_id: None,
                classification: None,
            },
            r_betp: None,
            r_belief: None,
            r_plausibility: None,
            w: None,
            d_stale: None,
            d_edge,
            d_edge_belief: None,
            d_edge_plausibility: None,
            fresh: true,
            crossings: Vec::new(),
        }
    }

    /// Ranked by |d_edge| (a large fall outranks a small rise), ties by id,
    /// truncated to `n`; a target the predict did not move is not a mover.
    #[test]
    fn top_movers_ranks_by_magnitude_then_id() {
        let targets: BTreeMap<Uuid, PredictedTarget> = [
            (id(1), target(Some(0.05))),
            (id(2), target(Some(-0.30))),
            (id(3), target(None)),
            (id(4), target(Some(0.05))),
            (id(5), target(Some(0.10))),
        ]
        .into_iter()
        .collect();
        let got: Vec<(Uuid, f64)> = top_movers(&targets, 3)
            .into_iter()
            .map(|m| (m.target_id, m.d_edge))
            .collect();
        assert_eq!(got, vec![(id(2), -0.30), (id(5), 0.10), (id(1), 0.05)]);
        assert_eq!(top_movers(&targets, 10).len(), 4);
    }
}
