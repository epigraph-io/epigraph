//! `reown-reverse`: restore every row a manifest's run moved to its recorded
//! prior owner.
//!
//! # A per-row compare-and-swap
//!
//! A manifest (version 2) carries each row's PRIOR record and, for every claim
//! a committed batch moved and every row that batch checked, a POST record: the
//! state that run left it in (see `manifest`). Reversal restores a row only
//! while it is in one of those two states:
//!
//! * a claim with NO post record was planned but never moved by this run (held
//!   under the lock, or never reached after a stopped run): it is NOT touched;
//! * a claim already at its prior state is already restored: skipped;
//! * a claim at its post state is reversed — unless one of its recorded rows is
//!   in neither its post nor its prior state, or a NEIGHBOUR claim sharing one
//!   of its recorded rows is no longer in the state recorded for it; then the
//!   claim is HELD;
//! * a claim in any other state is HELD.
//!
//! The neighbour test is the one that catches a NEWER re-own run that shared
//! rows with this one (an edge between their claims). Review
//! measured the failure it prevents: two manifests M1, M2 whose runs shared
//! rows, reversed oldest-first, left those rows on neither their original
//! owner nor anything the operator chose, and every run printed "invariants:
//! all held". The rows alone cannot show it — a public–public edge is
//! unchanged by either run (since migration 120 a re-own or a reversal never
//! rewrites a public edge; it keeps its writer's group, or the world), and the
//! shared fragment was already on the
//! target before M2 ran — but M2 moved a claim M1 recorded as a neighbour. So
//! M1 reversed on its own HOLDS and names the cause, and reversing M2 then M1
//! restores every row. Pass every manifest to ONE invocation and it applies
//! them newest-first by header `created_at` (a tie is refused), so the order
//! is the tool's, not the operator's memory.
//!
//! Two consequences, both deliberate. A neighbour with NO record (a row
//! linked after the run) is not compared. And a claim that shares
//! rows with a claim a newer, unreversed run moved can never be reversed on
//! its own: undoing M1 while keeping M2 applied is not offered, because the
//! shared rows have one state and no correct value serves both.
//!
//! # Order inside a batch
//!
//! 1. Lock the batch's claims `FOR UPDATE`, and the cascade tables with no key
//!    to `claims` (`tables::lock_unkeyed_tables`), as the re-own does.
//! 2. Classify each claim and its attached rows against the CAS above.
//! 3. Put each remaining claim back on its recorded owner. The tenancy trigger
//!    then copies that owner onto EVERY row derived from the claim.
//! 4. Put every recorded row back on ITS OWN recorded tenancy. This is the step
//!    that makes reversal exact: a derived row whose owner differed from its
//!    claim's before the re-own (a `keep-writer` row, or one that simply
//!    disagreed) gets its own owner back, never the claim's re-propagated one.
//!
//! A row the manifest does not name (a derived row written after the re-own)
//! is left where the trigger puts it, which is where it would have been had
//! the claim never moved — when it is public. A NON-public one, or an edge
//! with a non-public endpoint, would change visibility under the cascade, so
//! its claim is HELD in step 2 rather than failing the whole batch.
//! The one exception is an edge a `reown-seed claims --carry-non-public-for`
//! run carried (the header's `carry_non_public_for` names its claim, and its
//! record is non-public): its non-public endpoint is why it was carried, the
//! claim goes back public-to-public, so its meet does not move, and the
//! batch's invariants refuse it if it does.
//!
//! # Idempotent
//!
//! A claim already on its recorded prior state is not updated, and a row
//! already in its recorded state is not written, so a second run changes
//! nothing and its counter census is all zeros.

use super::declared;
use super::manifest::{self, Record};
use super::reown::{counter_delta, counter_violations, BatchError};
use super::tables::{
    self, app_readable, fetch_attached, fetch_claims, refetch_tenancy, write_tenancy,
    xact_counters, Kind, RowKey, Snapshot, TableSpec, Tenancy,
};
use anyhow::{anyhow, bail, Context};
use epigraph_db::visibility::Viewer;
use serde_json::json;
use sqlx::PgConnection;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// Everything `reown-reverse` was told.
#[derive(Clone, Debug)]
pub struct Options {
    /// One or more manifests; applied newest-first by header `created_at`.
    pub manifests: Vec<PathBuf>,
    pub apply: bool,
    pub batch_size: usize,
    pub lock_timeout: String,
    /// `--allow-truncated-tail`: read each manifest with
    /// [`manifest::read_tolerating_truncated_tail`], dropping one torn final
    /// line (a run that crashed mid-append) and printing a WARN for it.
    pub allow_truncated_tail: bool,
}

/// A manifest resolved against the live table specs.
pub struct Resolved {
    /// The header's one target group; `None` for a `reown-seed claims`
    /// manifest, whose claims each went to their own author's personal group
    /// (the header's [`super::reown_seed::TARGET_RULE`]). Each claim's own
    /// target is its POST record's owner either way, and that is what a
    /// reversal compares against.
    pub target: Option<Uuid>,
    /// Claim id → its PRIOR record, in manifest order.
    pub claims: Vec<(Uuid, Record)>,
    /// Claim id → its POST record (the last one).
    pub claim_posts: BTreeMap<Uuid, Record>,
    /// Every non-claim PRIOR record by row key.
    pub rows: BTreeMap<RowKey, Record>,
    /// Every non-claim POST record by row key (the last one).
    pub row_posts: BTreeMap<RowKey, Record>,
    /// NEIGHBOUR claim id → its recorded state (the last one).
    pub neighbours: BTreeMap<Uuid, Record>,
    /// The header's `carry_non_public_for` (a `reown-seed claims` run that
    /// carried listed claims' non-public edges); empty for every other
    /// manifest.
    pub carried: BTreeSet<Uuid>,
}

impl Resolved {
    /// The PRIOR record of a row, a claim's included.
    pub(super) fn prior_of(&self, k: &RowKey) -> Option<&Record> {
        if k.0 == "claims" {
            let id = Uuid::parse_str(&k.1).ok()?;
            self.claims.iter().find(|(i, _)| *i == id).map(|(_, r)| r)
        } else {
            self.rows.get(k)
        }
    }

    /// The header's one target group, for the verbs whose manifests always
    /// name one (`restrict-claims`, `regroup-claims`).
    ///
    /// # Errors
    /// A per-author (`reown-seed claims`) manifest names none.
    pub fn one_target(&self) -> anyhow::Result<Uuid> {
        self.target
            .ok_or_else(|| anyhow!("manifest header has no target_group_id"))
    }
}

/// # Errors
/// The header lacks a target group or is not version 2, or a record names a
/// table the live cascade does not know.
pub fn resolve(m: &manifest::Manifest, specs: &[TableSpec]) -> anyhow::Result<Resolved> {
    let version = m.header.get("version").and_then(serde_json::Value::as_i64);
    if version != Some(manifest::VERSION) {
        bail!(
            "manifest version is {version:?}; this build reverses version {} only, whose post-state \
             records make reversal a compare-and-swap. A manifest without them cannot tell a row \
             this run moved from one a later run moved, so it is refused rather than guessed at",
            manifest::VERSION
        );
    }
    let per_author = m.header.get("target_rule").and_then(|v| v.as_str())
        == Some(super::reown_seed::TARGET_RULE);
    let target = match m.header.get("target_group_id").and_then(|v| v.as_str()) {
        Some(s) => Some(Uuid::parse_str(s).context("target_group_id")?),
        None if per_author => None,
        None => bail!("manifest header has no target_group_id"),
    };
    let mut claims = Vec::new();
    let mut claim_posts = BTreeMap::new();
    let mut rows = BTreeMap::new();
    let mut row_posts = BTreeMap::new();
    let mut neighbours = BTreeMap::new();
    let mut carried = BTreeSet::new();
    if let Some(list) = m.header.get("carry_non_public_for") {
        let list = list
            .as_array()
            .ok_or_else(|| anyhow!("manifest header carry_non_public_for is not a list"))?;
        for v in list {
            let id = v
                .as_str()
                .ok_or_else(|| anyhow!("manifest header carry_non_public_for holds a non-id"))?;
            carried.insert(Uuid::parse_str(id).context("carry_non_public_for")?);
        }
    }
    for r in &m.records {
        let spec = tables::spec(specs, &r.table).ok_or_else(|| {
            anyhow!(
                "manifest names table {}, which the live epigraph_propagate_tenancy does not \
                 cascade to; refusing",
                r.table
            )
        })?;
        let pk = spec.pk_from_json(&r.id)?;
        if spec.kind == Kind::Claims {
            let id = Uuid::parse_str(&pk).context("claim id")?;
            if r.after && r.neighbour {
                neighbours.insert(id, r.clone());
            } else if r.after {
                claim_posts.insert(id, r.clone());
            } else {
                claims.push((id, r.clone()));
            }
        } else if r.after {
            row_posts.insert((r.table.clone(), pk), r.clone());
        } else {
            rows.entry((r.table.clone(), pk))
                .or_insert_with(|| r.clone());
        }
    }
    Ok(Resolved {
        target,
        claims,
        claim_posts,
        rows,
        row_posts,
        neighbours,
        carried,
    })
}

fn recorded_tenancy(r: &Record, current: &Tenancy) -> Tenancy {
    Tenancy {
        owner: r.owner_group_id,
        visibility: r.visibility.clone(),
        co_owner: match r.co_owner_group_id {
            Some(co) => co,
            None => current.co_owner,
        },
    }
}

fn show(t: &Tenancy) -> String {
    match t.co_owner {
        Some(co) => format!("({}, {}, co-owner {co})", t.owner, t.visibility),
        None => format!("({}, {})", t.owner, t.visibility),
    }
}

/// What one reversal batch did.
#[derive(Default, Debug)]
pub struct Outcome {
    pub claims_restored: usize,
    pub rows_restored: BTreeMap<String, usize>,
    pub held: Vec<(Uuid, String)>,
    /// Claims this manifest's run never moved (no post record): untouched.
    pub never_moved: usize,
    /// Claims already on their recorded prior state: untouched.
    pub already: usize,
    pub missing_rows: usize,
}

const NEWER_FIRST: &str =
    "if a NEWER re-own run moved it, reverse that manifest first (pass every \
                           manifest to one reown-reverse and it orders them newest-first)";

/// Run one reversal batch inside the caller's transaction. Does NOT commit.
///
/// # Errors
/// [`BatchError`], as for the re-own.
#[allow(clippy::too_many_lines)]
pub async fn run_batch(
    conn: &mut PgConnection,
    viewer: &Viewer,
    specs: &[TableSpec],
    unkeyed: &[String],
    res: &Resolved,
    batch: &[(Uuid, Record)],
    lock_timeout: &str,
) -> Result<Outcome, BatchError> {
    let mut out = Outcome::default();
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(lock_timeout)
        .execute(&mut *conn)
        .await?;
    let ids: Vec<Uuid> = batch.iter().map(|(id, _)| *id).collect();
    let locked = fetch_claims(conn, &ids, true).await?;
    tables::lock_unkeyed_tables(conn, unkeyed).await?;
    let now: BTreeMap<Uuid, _> = locked.iter().map(|c| (c.id, c)).collect();

    // ---- claims: the CAS ----
    let mut candidates: Vec<(Uuid, &Record)> = Vec::new();
    for (id, rec) in batch {
        let Some(post) = res.claim_posts.get(id) else {
            out.never_moved += 1;
            continue;
        };
        let Some(c) = now.get(id) else {
            out.held.push((*id, "claim no longer exists".into()));
            continue;
        };
        if c.owner == rec.owner_group_id && c.visibility == rec.visibility {
            out.already += 1;
            continue;
        }
        if c.owner != post.owner_group_id || c.visibility != post.visibility {
            out.held.push((
                *id,
                format!(
                    "claim is ({}, {}) now; this manifest's run left it ({}, {}) and recorded \
                     ({}, {}) before; something moved it since, not reversing; {NEWER_FIRST}",
                    c.owner,
                    c.visibility,
                    post.owner_group_id,
                    post.visibility,
                    rec.owner_group_id,
                    rec.visibility
                ),
            ));
            continue;
        }
        candidates.push((*id, rec));
    }
    if candidates.is_empty() {
        return Ok(out);
    }

    // ---- rows: the CAS, holding every claim a drifted row hangs off ----
    let cand_ids: BTreeSet<Uuid> = candidates.iter().map(|(id, _)| *id).collect();
    let cand_vec: Vec<Uuid> = cand_ids.iter().copied().collect();
    // The declared edges are locked before anything about them is read: one
    // narrowed, or moved with its other endpoint, meanwhile would otherwise be
    // written over from what it was. (`restrict-claims`, `regroup-claims` and
    // `reown-workflows` reversals lock the `edges` table, or every edge row.)
    epigraph_db::DeclaredEdge::lock_touching(conn, &cand_vec)
        .await
        .context("locking the declared edges")?;
    let attached = fetch_attached(conn, specs, &cand_vec).await?;
    // A declared edge goes back by its declaration (see `declared`).
    let decl = declared::Restore::read(conn, attached.keys(), |k| res.prior_of(k).cloned()).await?;
    let mut drift: BTreeMap<Uuid, String> = BTreeMap::new();
    for (k, a) in &attached {
        let Some(prior) = res.rows.get(k) else {
            continue;
        };
        if decl.contains(k) {
            if let Some(why) = decl.refusal(k) {
                for cl in a.claims.intersection(&cand_ids) {
                    drift.entry(*cl).or_insert_with(|| why.clone());
                }
            }
            continue;
        }
        let prior_t = recorded_tenancy(prior, &a.tenancy);
        let post_t = res
            .row_posts
            .get(k)
            .map(|p| recorded_tenancy(p, &a.tenancy));
        let ok = a.tenancy == prior_t || post_t.as_ref() == Some(&a.tenancy);
        if !ok {
            let why = format!(
                "{} {} is {} now; this manifest's run left it {} and recorded {} before; not \
                 reversing; {NEWER_FIRST}",
                k.0,
                k.1,
                show(&a.tenancy),
                post_t
                    .as_ref()
                    .map_or_else(|| "unchanged".to_string(), show),
                show(&prior_t)
            );
            for cl in a.claims.intersection(&cand_ids) {
                drift.entry(*cl).or_insert_with(|| why.clone());
            }
        }
    }
    // ---- neighbours: a claim sharing a recorded row that has MOVED since ----
    // A neighbour this manifest itself moved is governed by its own records,
    // and one with no record (e.g. provenance added after the run) is not
    // compared.
    let watched: BTreeSet<Uuid> = attached
        .iter()
        .filter(|(k, _)| res.rows.contains_key(*k))
        .flat_map(|(_, a)| a.neighbours.iter().copied())
        .filter(|n| !res.claim_posts.contains_key(n) && res.neighbours.contains_key(n))
        .collect();
    if !watched.is_empty() {
        let ids: Vec<Uuid> = watched.iter().copied().collect();
        let rows: Vec<(Uuid, Uuid, String)> = sqlx::query_as(
            "SELECT id, owner_group_id, visibility::text FROM claims \
              WHERE id = ANY($1) ORDER BY id FOR SHARE",
        )
        .bind(&ids)
        .fetch_all(&mut *conn)
        .await?;
        let now_n: BTreeMap<Uuid, (Uuid, String)> =
            rows.into_iter().map(|(i, o, v)| (i, (o, v))).collect();
        let mut moved_n: BTreeMap<Uuid, String> = BTreeMap::new();
        for n in &watched {
            let rec = &res.neighbours[n];
            let cur = now_n.get(n);
            if cur != Some(&(rec.owner_group_id, rec.visibility.clone())) {
                moved_n.insert(
                    *n,
                    format!(
                        "claim {n}, which shares a recorded row with it, is {} now and was ({}, \
                         {}) when this run moved it; not reversing; {NEWER_FIRST}",
                        cur.map_or_else(|| "gone".to_string(), |(o, v)| format!("({o}, {v})")),
                        rec.owner_group_id,
                        rec.visibility
                    ),
                );
            }
        }
        for (k, a) in &attached {
            if !res.rows.contains_key(k) {
                continue;
            }
            for n in &a.neighbours {
                if let Some(why) = moved_n.get(n) {
                    for cl in a.claims.intersection(&cand_ids) {
                        drift.entry(*cl).or_insert_with(|| why.clone());
                    }
                }
            }
        }
    }
    // ---- rows the cascade would widen: hold, don't fail the batch ----
    // Restoring a claim makes `epigraph_propagate_tenancy` copy the claim's
    // (owner, visibility) onto EVERY derived row, recorded or not, and
    // recompute every touching edge's meet. A row written AFTER the re-own
    // that is not public, or an edge with a non-public endpoint, would change
    // visibility; the batch's invariant would then roll the WHOLE batch back
    // and stop the run (review finding), so every other claim in the manifest
    // would stay moved. Holding the one claim is the per-claim answer.
    for (k, a) in &attached {
        // A non-public edge a `--carry-non-public-for` run carried with a
        // listed claim: recorded non-public, so its endpoint was non-public
        // when it was carried, and restoring the claim's public owner leaves
        // its meet as it is (the invariants below refuse any change).
        let carried_edge = res.rows.get(k).is_some_and(|r| r.visibility != "public")
            && a.claims.iter().any(|c| res.carried.contains(c));
        let why = if !res.rows.contains_key(k) && a.tenancy.visibility != "public" {
            Some(format!(
                "{} {} is {} and was written after the re-own; restoring the claim would copy \
                 the claim's public visibility onto it, so not reversing",
                k.0, k.1, a.tenancy.visibility
            ))
        } else if a.endpoints_public == Some(false) && !carried_edge {
            Some(format!(
                "edge {} has a non-public endpoint now, so the trigger's meet would change its \
                 visibility; not reversing",
                k.1
            ))
        } else {
            None
        };
        if let Some(why) = why {
            for cl in a.claims.intersection(&cand_ids) {
                drift.entry(*cl).or_insert_with(|| why.clone());
            }
        }
    }
    let work: Vec<(Uuid, &Record)> = candidates
        .into_iter()
        .filter(|(id, _)| !drift.contains_key(id))
        .collect();
    for (id, why) in drift {
        out.held.push((id, why));
    }
    // A resolution written since that would follow one of these claims holds
    // it (`resolutions`).
    let to: BTreeMap<Uuid, super::resolutions::Pair> = work
        .iter()
        .map(|(id, r)| (*id, (r.owner_group_id, r.visibility.clone())))
        .collect();
    let left_behind = super::resolutions::held(conn, &to).await?;
    let work: Vec<(Uuid, &Record)> = work
        .into_iter()
        .filter(|(id, _)| !left_behind.contains_key(id))
        .collect();
    out.held.extend(left_behind);
    if work.is_empty() {
        return Ok(out);
    }
    let claim_ids: Vec<Uuid> = work.iter().map(|(id, _)| *id).collect();
    let work_ids: BTreeSet<Uuid> = claim_ids.iter().copied().collect();
    let s0: Snapshot = attached
        .into_iter()
        .filter(|(_, a)| a.claims.iter().any(|c| work_ids.contains(c)))
        .collect();
    let keys: BTreeSet<RowKey> = s0.keys().cloned().collect();
    let readable_before = app_readable(conn, specs, &claim_ids, &keys).await?;
    let counters_before = xact_counters(conn).await?;
    // Migration 240: the recorded runs of a flat workflow claim this batch
    // re-tenants follow it, and the census accounts for them.
    let mut runs = tables::RunsFollow::before(conn, &claim_ids).await?;
    // The readable-set epochs (migration 452), as they stand before the first write.
    let mut map_epochs = tables::MapEpochs::before(conn).await?;
    let claims_prior = fetch_claims(conn, &claim_ids, false).await?;

    // Each claim is put back only while it is still on the owner its run left
    // it on (its POST record; the CAS above already checked that under the
    // row lock). That is the header's one target for a `reown-claims`
    // manifest, and the author's own group for a `reown-seed claims` one.
    let payload: Vec<serde_json::Value> = work
        .iter()
        .map(|(id, r)| {
            json!({
                "id": id,
                "o": r.owner_group_id,
                "p": res.claim_posts[id].owner_group_id,
            })
        })
        .collect();
    let claims_updated = sqlx::query(
        "UPDATE claims c SET owner_group_id = m.o \
           FROM jsonb_to_recordset($1::jsonb) AS m(id uuid, o uuid, p uuid) \
          WHERE c.id = m.id AND c.owner_group_id = m.p AND c.owner_group_id <> m.o",
    )
    .bind(serde_json::Value::Array(payload))
    .execute(&mut *conn)
    .await
    .context("UPDATE claims")?
    .rows_affected();
    tables::RunsFollow::step(&mut runs, conn).await?;

    let s1 = refetch_tenancy(conn, specs, &claim_ids, &keys).await?;
    let mut trigger_changed: BTreeMap<String, i64> = BTreeMap::new();
    for (k, a) in &s0 {
        if s1.get(k) != Some(&a.tenancy) {
            *trigger_changed.entry(k.0.clone()).or_default() += 1;
        }
    }
    let mut to_write: BTreeMap<String, Vec<(String, Tenancy)>> = BTreeMap::new();
    for k in keys.iter().filter(|k| !decl.contains(k)) {
        if let (Some(rec), Some(cur)) = (res.rows.get(k), s1.get(k)) {
            let want = recorded_tenancy(rec, cur);
            if *cur != want {
                to_write
                    .entry(k.0.clone())
                    .or_default()
                    .push((k.1.clone(), want));
            }
        }
    }
    let mut restored: BTreeMap<String, i64> = BTreeMap::new();
    for (t, rows) in &to_write {
        let spec = tables::spec(specs, t).expect("keys come from specs");
        let n = write_tenancy(conn, spec, &claim_ids, rows).await?;
        restored.insert(t.clone(), i64::try_from(n).unwrap_or(i64::MAX));
        tables::RunsFollow::step(&mut runs, conn).await?;
    }
    let n = decl.settle(conn, viewer, keys.iter()).await?;
    if n > 0 {
        *restored.entry("edges".into()).or_default() += n;
    }
    let decl_violations = decl.violations(conn, keys.iter()).await?;
    let s2 = refetch_tenancy(conn, specs, &claim_ids, &keys).await?;
    let after = fetch_claims(conn, &claim_ids, false).await?;
    let counters_after = xact_counters(conn).await?;
    let readable_after = app_readable(conn, specs, &claim_ids, &keys).await?;

    // ---- invariants ----
    let mut v = decl_violations;
    let recs: BTreeMap<Uuid, &Record> = work.iter().map(|(id, r)| (*id, *r)).collect();
    for c in &after {
        let r = recs[&c.id];
        if c.owner != r.owner_group_id {
            v.push(format!(
                "claim {} is owned by {}, the manifest records {}",
                c.id, c.owner, r.owner_group_id
            ));
        }
        if c.visibility != r.visibility {
            v.push(format!("claim {} visibility changed", c.id));
        }
    }
    for (k, a) in &s0 {
        let Some(got) = s2.get(k) else {
            v.push(format!("{} {} vanished during the batch", k.0, k.1));
            continue;
        };
        if got.visibility != a.tenancy.visibility {
            v.push(format!(
                "{} {} visibility changed {} -> {}",
                k.0, k.1, a.tenancy.visibility, got.visibility
            ));
        }
        // A declared edge's own check is `decl_violations`.
        if decl.contains(k) {
            continue;
        }
        if let Some(rec) = res.rows.get(k) {
            let want = recorded_tenancy(rec, got);
            if *got != want {
                v.push(format!(
                    "{} {} ended as {got:?}, the manifest records {want:?}",
                    k.0, k.1
                ));
            }
        }
    }
    let mut expect_counts: BTreeMap<String, (i64, i64, i64)> = BTreeMap::new();
    if claims_updated > 0 {
        expect_counts.insert(
            "claims".into(),
            (0, i64::try_from(claims_updated).unwrap_or(i64::MAX), 0),
        );
    }
    for (t, n) in trigger_changed.iter().chain(restored.iter()) {
        expect_counts.entry(t.clone()).or_default().1 += n;
    }
    expect_counts.retain(|_, d| *d != (0, 0, 0));
    // The readable-set epochs (migration 452): the claims statement, then each row as the
    // trigger left it and as the restore wrote it.
    if let Some(me) = map_epochs.as_mut() {
        let prior: BTreeMap<Uuid, &tables::ClaimRow> =
            claims_prior.iter().map(|c| (c.id, c)).collect();
        for c in &after {
            if let Some(b) = prior.get(&c.id) {
                me.claim((&b.visibility, b.owner), (&c.visibility, c.owner));
            }
        }
        for (k, a) in &s0 {
            let (Some(mid), Some(got)) = (s1.get(k), s2.get(k)) else {
                continue;
            };
            me.row(&k.0, &a.tenancy, mid);
            me.row(&k.0, mid, got);
        }
        me.expect_into(conn, &mut expect_counts).await?;
    }
    if let Some(r) = runs.as_ref() {
        v.extend(r.expect_into(conn, &mut expect_counts).await?);
    }
    v.extend(counter_violations(
        &counter_delta(&counters_before, &counters_after),
        &expect_counts,
    ));
    if readable_before != readable_after {
        v.push(format!(
            "the rows an unstamped epigraph_app session can read changed: lost {:?}, gained {:?}",
            readable_before
                .difference(&readable_after)
                .collect::<Vec<_>>(),
            readable_after
                .difference(&readable_before)
                .collect::<Vec<_>>()
        ));
    }
    if !v.is_empty() {
        return Err(BatchError::Invariant(v));
    }
    out.missing_rows = res
        .rows
        .iter()
        .filter(|(k, r)| work_ids.contains(&r.claim_id) && !keys.contains(*k))
        .count();
    out.claims_restored = usize::try_from(claims_updated).unwrap_or(usize::MAX);
    for (t, n) in restored {
        out.rows_restored
            .insert(t, usize::try_from(n).unwrap_or(usize::MAX));
    }
    Ok(out)
}

/// Totals for the caller.
#[derive(Default, Debug)]
pub struct Report {
    pub claims_restored: usize,
    pub rows_restored: BTreeMap<String, usize>,
    pub held: Vec<(Uuid, String)>,
    pub never_moved: usize,
    pub already: usize,
    pub missing_rows: usize,
    /// Restrict, regroup and reown-workflows manifests: clustering rows written
    /// since the act that followed their claim (`tables::CLUSTERING_TABLES`).
    pub clustering_followed: usize,
    /// Restrict and regroup manifests: claims whose belief follows the readers a
    /// claim has again, counted per batch.
    pub beliefs_refolded: usize,
    /// What of that the maintenance replay has to do.
    pub beliefs_left: super::BeliefsLeft,
    pub batch_failures: Vec<(usize, String)>,
    /// Hide manifests: rows unpinned and put back on their prior tenancy.
    pub evidence_unhidden: usize,
    /// Hide manifests: rows already on their prior tenancy, unpinned.
    pub evidence_already: usize,
    /// Restrict manifests: recorded edges left on their (narrow) meet because
    /// an endpoint the manifest moved is not restored yet (held, or in a later
    /// batch); the batch that restores it restores the edge.
    pub edges_deferred: usize,
    /// Restrict manifests: audit rows written (one per manifest reversed under
    /// `--apply` that changed anything).
    pub restrict_audit_rows: usize,
    /// Regroup manifests: audit rows written (one per manifest reversed under
    /// `--apply` that changed anything).
    pub regroup_audit_rows: usize,
    /// Regroup manifests: recorded edges left on the meet of their current
    /// endpoints because an endpoint the manifest moved is not restored.
    pub regroup_edges_deferred: usize,
}

fn tally(
    report: &mut Report,
    out: &mut dyn std::io::Write,
    n: usize,
    total: usize,
    result: Result<Outcome, BatchError>,
    apply: bool,
) -> anyhow::Result<bool> {
    match result {
        Ok(o) => {
            writeln!(
                out,
                "BATCH {n}/{total}\tOK\t{} claim(s) restored",
                o.claims_restored
            )?;
            report.claims_restored += o.claims_restored;
            for (t, k) in o.rows_restored {
                *report.rows_restored.entry(t).or_default() += k;
            }
            report.held.extend(o.held);
            report.never_moved += o.never_moved;
            report.already += o.already;
            report.missing_rows += o.missing_rows;
            Ok(true)
        }
        Err(e) => {
            writeln!(out, "BATCH {n}/{total}\tROLLED BACK\t{e}")?;
            report.batch_failures.push((n, e.to_string()));
            if apply {
                writeln!(out, "STOPPED: no further batch was attempted")?;
                return Ok(false);
            }
            Ok(true)
        }
    }
}

/// When the manifest was opened (header `created_at`): before its run moved a
/// claim.
///
/// # Errors
/// The header has no such time.
pub(super) fn created_at(
    m: &manifest::Manifest,
    path: &Path,
) -> anyhow::Result<chrono::DateTime<chrono::Utc>> {
    let at = m
        .header
        .get("created_at")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("{}: header has no created_at", path.display()))?;
    Ok(chrono::DateTime::parse_from_rfc3339(at)
        .with_context(|| format!("{}: created_at {at:?}", path.display()))?
        .with_timezone(&chrono::Utc))
}

/// The database's clock now, for a manifest's `database_time`.
///
/// # Errors
/// A failed query.
pub(super) async fn database_now(
    conn: &mut PgConnection,
) -> anyhow::Result<chrono::DateTime<chrono::Utc>> {
    Ok(sqlx::query_scalar("SELECT now()").fetch_one(conn).await?)
}

/// A moment before the manifest's run moved a claim, by the database's clock
/// (header `database_time`), which its fold times are compared with. A manifest
/// written before that was recorded has only this machine's ([`created_at`]).
///
/// # Errors
/// The header has no such time.
pub(super) fn database_time(
    m: &manifest::Manifest,
    path: &Path,
) -> anyhow::Result<chrono::DateTime<chrono::Utc>> {
    let Some(at) = m.header.get("database_time").and_then(|v| v.as_str()) else {
        return created_at(m, path);
    };
    Ok(chrono::DateTime::parse_from_rfc3339(at)
        .with_context(|| format!("{}: database_time {at:?}", path.display()))?
        .with_timezone(&chrono::Utc))
}

/// Read every manifest and order them newest-first by header `created_at`.
/// With `allow_truncated_tail`, each is read with
/// [`manifest::read_tolerating_truncated_tail`]; what it dropped is in each
/// manifest's `truncated_tail`.
///
/// # Errors
/// A manifest cannot be read, lacks `created_at`, or two share one.
pub fn read_ordered(
    paths: &[PathBuf],
    allow_truncated_tail: bool,
) -> anyhow::Result<Vec<(PathBuf, manifest::Manifest)>> {
    if paths.is_empty() {
        bail!("at least one --manifest is required");
    }
    let mut ms = Vec::with_capacity(paths.len());
    for p in paths {
        if super::workflow_submitter::is_manifest_file(p) {
            bail!(
                "{} is a set-workflow-submitter manifest; reverse it with \
                 `epigraph-operator set-workflow-submitter --reverse {} --operator <uuid>` (it \
                 records workflow submitters, not row tenancy)",
                p.display(),
                p.display()
            );
        }
        if super::workflow_edges::is_manifest_file(p) {
            bail!(
                "{} is a reown-workflow-edges manifest; reverse it with \
                 `epigraph-operator reverse-workflow-edges --manifest {} --operator <uuid>` (it \
                 records edge owners, not a reown run's row tenancy)",
                p.display(),
                p.display()
            );
        }
        let m = if allow_truncated_tail {
            manifest::read_tolerating_truncated_tail(p)?
        } else {
            manifest::read(p)?
        };
        let at = created_at(&m, p)?;
        ms.push((at, p.clone(), m));
    }
    ms.sort_by_key(|x| std::cmp::Reverse(x.0));
    for w in ms.windows(2) {
        if w[0].0 == w[1].0 {
            bail!(
                "{} and {} carry the same created_at; refusing to guess which is newer",
                w[0].1.display(),
                w[1].1.display()
            );
        }
    }
    Ok(ms.into_iter().map(|(_, p, m)| (p, m)).collect())
}

/// Read the manifests and restore them, newest first, batch by batch.
///
/// # Errors
/// A failure outside a batch.
pub async fn run(
    conn: &mut PgConnection,
    viewer: &Viewer,
    opts: &Options,
    out: &mut dyn std::io::Write,
) -> anyhow::Result<Report> {
    if opts.batch_size == 0 {
        bail!("--batch-size must be at least 1");
    }
    let ordered = read_ordered(&opts.manifests, opts.allow_truncated_tail)?;
    for (p, m) in &ordered {
        if let Some(t) = &m.truncated_tail {
            writeln!(
                out,
                "WARN\ttruncated-tail\t{}\tline {} ({} bytes, no newline) DROPPED: a record \
                 whose append never completed. Reverse with it only after proving from the \
                 database that the batch it belongs to rolled back.",
                p.display(),
                t.line,
                t.bytes
            )?;
        }
    }
    let specs = tables::propagated_tables(conn).await?;
    let unkeyed = tables::unkeyed_tables(conn, &specs).await?;
    tables::probe_session_switch(conn).await?;
    // A hide manifest (`hide-evidence --apply`) is reversed by
    // `hide::reverse_manifest`; every other manifest is a re-own. Both kinds
    // share one newest-first order, so a hide over re-owned claims is undone
    // before the re-own it followed.
    let mut resolved = Vec::with_capacity(ordered.len());
    for (p, m) in &ordered {
        if super::hide::is_hide_manifest(m)
            || super::restrict::is_restrict_manifest(m)
            || super::regroup::is_regroup_manifest(m)
            || super::reown_workflows::is_reown_workflows_manifest(m)
        {
            resolved.push((p, None, m));
        } else {
            resolved.push((p, Some(resolve(m, &specs)?), m));
        }
    }
    writeln!(
        out,
        "reown-reverse: {} manifest(s), newest first; mode={}",
        resolved.len(),
        if opts.apply { "APPLY" } else { "DRY-RUN" }
    )?;
    if ordered.iter().any(|(_, m)| {
        super::restrict::is_restrict_manifest(m) || super::regroup::is_regroup_manifest(m)
    }) {
        super::say_without_555(conn, out).await?;
    }
    let mut report = Report::default();
    'manifests: for (path, res, m) in &resolved {
        // A reown-workflows manifest is restored whole, in one transaction,
        // or refused whole (see `reown_workflows`'s module doc).
        if super::reown_workflows::is_reown_workflows_manifest(m) {
            if !super::reown_workflows::reverse_manifest(
                conn,
                viewer,
                path,
                m,
                &specs,
                &unkeyed,
                opts,
                &mut report,
                out,
            )
            .await?
            {
                break 'manifests;
            }
            continue;
        }
        // A regroup manifest (`regroup-claims --apply`) moves claims back to
        // their source group; its own batches (see `regroup`'s module doc).
        if super::regroup::is_regroup_manifest(m) {
            if !super::regroup::reverse_manifest(
                conn,
                viewer,
                path,
                m,
                &specs,
                &unkeyed,
                opts,
                &mut report,
                out,
            )
            .await?
            {
                break 'manifests;
            }
            continue;
        }
        // A restrict manifest (`restrict-claims --apply`) restores visibility
        // too; its own batches (see `restrict`'s module doc).
        if super::restrict::is_restrict_manifest(m) {
            if !super::restrict::reverse_manifest(
                conn,
                viewer,
                path,
                m,
                &specs,
                &unkeyed,
                opts,
                &mut report,
                out,
            )
            .await?
            {
                break 'manifests;
            }
            continue;
        }
        let Some(res) = res else {
            let mut tx = sqlx::Connection::begin(&mut *conn).await?;
            let r = super::hide::reverse_manifest(&mut tx, m, &opts.lock_timeout).await;
            let ok = r.is_ok();
            if opts.apply && ok {
                tx.commit().await?;
            } else {
                tx.rollback().await?;
            }
            match r {
                Ok(u) => {
                    writeln!(
                        out,
                        "HIDE-MANIFEST\t{}\tOK\t{} row(s) unhidden, {} already unhidden, {} held, \
                         {} no longer exist",
                        path.display(),
                        u.restored,
                        u.already,
                        u.held.len(),
                        u.missing
                    )?;
                    report.evidence_unhidden += u.restored;
                    report.evidence_already += u.already;
                    report.missing_rows += u.missing;
                    report.held.extend(u.held);
                }
                Err(e) => {
                    writeln!(out, "HIDE-MANIFEST\t{}\tROLLED BACK\t{e:#}", path.display())?;
                    report.batch_failures.push((0, format!("{e:#}")));
                    if opts.apply {
                        writeln!(out, "STOPPED: no further manifest was attempted")?;
                        break 'manifests;
                    }
                }
            }
            continue;
        };
        writeln!(
            out,
            "MANIFEST\t{}\ttarget_group={}\tclaims={}\tmoved={}\trows={}",
            path.display(),
            res.target.map_or_else(
                || "per-claim (each author's own personal group)".to_string(),
                |t| t.to_string()
            ),
            res.claims.len(),
            res.claim_posts.len(),
            res.rows.len()
        )?;
        let ids: Vec<Uuid> = res.claims.iter().map(|(id, _)| *id).collect();
        let links = super::resolutions::Links::load(conn, &ids).await?;
        let batches: Vec<Vec<(Uuid, Record)>> =
            links.batches(&res.claims, |(id, _)| *id, opts.batch_size);
        let total = batches.len();
        for (i, batch) in batches.iter().enumerate() {
            let mut tx = sqlx::Connection::begin(&mut *conn).await?;
            let r = run_batch(
                &mut tx,
                viewer,
                &specs,
                &unkeyed,
                res,
                batch,
                &opts.lock_timeout,
            )
            .await;
            if opts.apply && r.is_ok() {
                tx.commit().await?;
            } else {
                // A dry run rolls every batch back at once, so it holds a
                // batch's locks for that batch only (see `reown::run`).
                tx.rollback().await?;
            }
            if !tally(&mut report, out, i + 1, total, r, opts.apply)? {
                break 'manifests;
            }
        }
    }
    for (id, why) in &report.held {
        writeln!(out, "HELD\t{id}\t{why}")?;
    }
    writeln!(out, "RESULT")?;
    writeln!(out, "  claims restored: {}", report.claims_restored)?;
    writeln!(
        out,
        "  claims already on their recorded owner: {}",
        report.already
    )?;
    writeln!(
        out,
        "  claims planned but never moved by their run (untouched): {}",
        report.never_moved
    )?;
    writeln!(out, "  claims or hidden rows HELD: {}", report.held.len())?;
    if report.evidence_unhidden + report.evidence_already > 0 {
        writeln!(
            out,
            "  hidden evidence rows unhidden (unpinned, prior tenancy restored): {}",
            report.evidence_unhidden
        )?;
        writeln!(
            out,
            "  hidden evidence rows already on their prior state: {}",
            report.evidence_already
        )?;
    }
    for (t, n) in &report.rows_restored {
        writeln!(out, "  {t}: rows restored to their own recorded owner: {n}")?;
    }
    if report.edges_deferred > 0 {
        writeln!(
            out,
            "  restrict manifests: {} edge(s) left on their narrow meet because an endpoint the \
             manifest moved is not restored (held)",
            report.edges_deferred
        )?;
    }
    if report.restrict_audit_rows > 0 {
        writeln!(
            out,
            "  restrict manifests: {} audit row(s) written",
            report.restrict_audit_rows
        )?;
    }
    if report.regroup_edges_deferred > 0 {
        writeln!(
            out,
            "  regroup manifests: {} edge(s) left on the meet of their current endpoints because \
             an endpoint the manifest moved is not restored (held)",
            report.regroup_edges_deferred
        )?;
    }
    if report.regroup_audit_rows > 0 {
        writeln!(
            out,
            "  regroup manifests: {} audit row(s) written",
            report.regroup_audit_rows
        )?;
    }
    if report.beliefs_refolded > 0 {
        let what = if opts.apply { "refolded" } else { "to refold" };
        writeln!(out, "  beliefs {what}: {}", report.beliefs_refolded)?;
        report.beliefs_left.write(out)?;
    }
    if report.clustering_followed > 0 {
        writeln!(
            out,
            "  {} clustering row(s) written since followed their claim",
            report.clustering_followed
        )?;
    }
    if report.missing_rows > 0 {
        writeln!(
            out,
            "  {} recorded row(s) no longer exist and were skipped",
            report.missing_rows
        )?;
    }
    writeln!(
        out,
        "  invariants: {}",
        if report.batch_failures.is_empty() {
            "all held in every batch".to_string()
        } else {
            format!(
                "{} batch(es) violated and were rolled back",
                report.batch_failures.len()
            )
        }
    )?;
    if !opts.apply {
        writeln!(
            out,
            "DRY RUN: each batch above ran in its own transaction and was rolled back, so no \
             lock outlived its batch; a batch does not see an earlier batch's effects, so a row \
             shared across batches is checked against its current state."
        )?;
        if resolved.len() > 1 {
            writeln!(
                out,
                "DRY RUN with several manifests: a newer manifest's reversal was rolled back \
                 before the older one was checked, so an older manifest's claim that shares rows \
                 with a newer run shows as HELD here; --apply reverses the newer one first."
            )?;
        }
    }
    Ok(report)
}
