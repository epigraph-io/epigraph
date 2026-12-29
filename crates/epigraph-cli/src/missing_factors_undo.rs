//! The undo record of `backfill_factors --phase missing-factors --apply`, and
//! `--phase undo-missing-factors`, which takes such a run back.
//!
//! The record is one JSON file: the links the run took, and every row it wrote
//! with its values before and after, floats bit for bit. The values are read
//! back from the tables inside the run's own transaction:
//!
//! * `factors` and `mass_functions`: the rows the run added;
//! * `claim_frames`: a frame assignment it added, or whose index it changed;
//! * `claims`: the stored belief of each target that moved, which is the seven
//!   belief-cache columns and `open_world_mass`.
//!
//! The file is written and synced BEFORE the commit. So a file may exist for a
//! run that never committed; undoing that one finds nothing to undo.
//!
//! # The reversal
//!
//! It is a dry run unless told to apply, and works on one transaction under
//! the locks the run took. It puts the old values back only while every
//! recorded row is still exactly as the run left it. When one is not, somebody
//! wrote after the run, and nothing is undone: the report names the rows.
//!
//! What it does not take back: an empty `binary_truth` frame the run may have
//! been the first to need, the belief propagation messages of a factor it
//! removes (they go with the factor, and are derived), the times in
//! `claims.belief_folded_at` (stamped by the reversal) and `claims.updated_at`,
//! what another run derived from a target's new belief in the meantime
//! (`--phase rewire-edges` refreshes it), the targets' rows in
//! `belief_recompute_queue` (the reversal queues them again), and the write
//! log's row (`mass_function_masses_writes`) of an entry it removes, which
//! nothing reads once the entry is gone.
//!
//! A recorded row is compared whole. A migration that adds or removes a column
//! of these tables after the run therefore reads as a later write, and the
//! reversal refuses.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::io::Write as _;
use std::path::Path;

use anyhow::{bail, Context};
use epigraph_db::visibility::Viewer;
use epigraph_db::{EdgeRepository, MassFunctionRepository};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::Value;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::belief_cache::{
    exact_f64, read_cache_columns, restore_wave_with, CacheColumns, RestoreEntry, RestoreOptions,
    RestorePlan,
};
use crate::missing_factors::LOCK_TIMEOUT;

/// A listed link: its id, its two ends and its relationship.
pub(crate) type Listed = (Uuid, Uuid, Uuid, String);

const RECORD: &str = "missing-factors-undo";
const VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Table {
    Factors,
    MassFunctions,
    ClaimFrames,
}

impl Table {
    fn of(name: &str) -> anyhow::Result<Self> {
        Ok(match name {
            "factors" => Self::Factors,
            "mass_functions" => Self::MassFunctions,
            "claim_frames" => Self::ClaimFrames,
            other => bail!("unknown table {other}"),
        })
    }
}

/// One row the run wrote, as PostgreSQL prints it. `before` is absent for a row
/// it added.
#[derive(Debug, Serialize, Deserialize)]
struct Row {
    table: Table,
    key: String,
    before: Option<Box<RawValue>>,
    after: Box<RawValue>,
}

#[derive(Debug, Serialize, Deserialize)]
struct UndoRecord {
    record: String,
    version: u32,
    links: Vec<Listed>,
    rows: Vec<Row>,
    beliefs: Vec<Belief>,
}

/// The stored belief of a target that moved.
#[derive(Debug, Serialize, Deserialize)]
struct Belief {
    claim: Uuid,
    before: StoredBelief,
    after: StoredBelief,
}

/// Every `claims` column a refold writes, but its times.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredBelief {
    pub cache: CacheColumns,
    /// Not one of [`CacheColumns`], whose wave files predate it.
    #[serde(with = "exact_f64")]
    pub open_world_mass: Option<f64>,
}

/// Read the stored beliefs of `claims`. Absent claims are absent from the map.
///
/// # Errors
/// Any database error.
pub(crate) async fn read_stored_beliefs(
    conn: &mut PgConnection,
    claims: &[Uuid],
) -> anyhow::Result<HashMap<Uuid, StoredBelief>> {
    let mut caches = read_cache_columns(&mut *conn, claims).await?;
    let open: Vec<(Uuid, Option<f64>)> = sqlx::query_as(
        "-- VISIBILITY-EXEMPT: maintenance read of the targets of an operator's list.
         SELECT id, open_world_mass FROM claims WHERE id = ANY($1)",
    )
    .bind(claims)
    .fetch_all(&mut *conn)
    .await?;
    Ok(open
        .into_iter()
        .filter_map(|(id, open_world_mass)| {
            let cache = caches.remove(&id)?;
            Some((
                id,
                StoredBelief {
                    cache,
                    open_world_mass,
                },
            ))
        })
        .collect())
}

/// Every row a repair of some links could write but the targets' stored
/// beliefs, as PostgreSQL prints it.
#[derive(Debug, Default)]
pub(crate) struct Snapshot(BTreeMap<(Table, String), String>);

impl Snapshot {
    /// Read the factors on the links' pairs, and the belief entries and frame
    /// assignments of their targets.
    pub(crate) async fn read(conn: &mut PgConnection, links: &[Listed]) -> anyhow::Result<Self> {
        let sources: Vec<Uuid> = links.iter().map(|(_, source, ..)| *source).collect();
        let targets: Vec<Uuid> = links.iter().map(|(_, _, target, _)| *target).collect();
        let rows: Vec<(String, String, String)> = sqlx::query_as(
            "-- VISIBILITY-EXEMPT: maintenance read of the rows an operator's list touches.
             SELECT 'factors', f.id::text, to_jsonb(f)::text
               FROM (SELECT DISTINCT ARRAY[LEAST(s, t), GREATEST(s, t)] AS ids
                       FROM unnest($1::uuid[], $2::uuid[]) AS u(s, t)) p
               JOIN factors f ON f.variable_ids = p.ids
             UNION ALL
             SELECT 'mass_functions', m.id::text, to_jsonb(m)::text
               FROM mass_functions m WHERE m.claim_id = ANY($2)
             UNION ALL
             SELECT 'claim_frames', cf.claim_id || ' ' || cf.frame_id, to_jsonb(cf)::text
               FROM claim_frames cf WHERE cf.claim_id = ANY($2)",
        )
        .bind(&sources)
        .bind(&targets)
        .fetch_all(&mut *conn)
        .await
        .context("reading the rows for the undo record")?;
        rows.into_iter()
            .map(|(table, key, row)| Ok(((Table::of(&table)?, key), row)))
            .collect::<anyhow::Result<_>>()
            .map(Self)
    }
}

/// What the run wrote: the links whose factor and whose belief entry, and the
/// stored beliefs that moved, before and after.
pub(crate) struct Wrote {
    pub factors: BTreeSet<Uuid>,
    pub entries: BTreeSet<Uuid>,
    pub beliefs: Vec<(Uuid, StoredBelief, StoredBelief)>,
}

/// Write the undo record of a run to `path`, a new file only its owner reads,
/// and sync it. Call it on the run's transaction just before the commit.
///
/// Another writer may add an entry to a target or a factor to a pair during
/// the run, so the added rows are matched to the links the run wrote for. A run
/// whose writes are not all found is an error, not a shorter record.
///
/// # Errors
/// `path` exists or cannot be written, or the run wrote what the record does
/// not cover.
pub(crate) async fn write_record(
    conn: &mut PgConnection,
    path: &Path,
    links: &[Listed],
    before: &Snapshot,
    wrote: Wrote,
) -> anyhow::Result<()> {
    let after = Snapshot::read(conn, links).await?;
    let uuid_at = |v: &Value| v.as_str().and_then(|s| Uuid::parse_str(s).ok());
    let mut rows = Vec::new();
    let mut found = (0, 0);
    let mut frames = BTreeSet::new();
    // In table order, so the frames of the new entries are known before the
    // frame assignments.
    for ((table, key), new) in &after.0 {
        let old = before.0.get(&(*table, key.clone()));
        if old == Some(new) {
            continue;
        }
        let row: Value = serde_json::from_str(new)?;
        let ours = match table {
            Table::Factors => {
                let ours = old.is_none()
                    && uuid_at(&row["properties"]["source_edge_id"])
                        .is_some_and(|link| wrote.factors.contains(&link));
                found.0 += usize::from(ours);
                ours
            }
            Table::MassFunctions => {
                let ours = old.is_none()
                    && row["slot_kind"] == "edge"
                    && uuid_at(&row["slot_id"]).is_some_and(|link| wrote.entries.contains(&link));
                if ours {
                    found.1 += 1;
                    frames.insert((row["claim_id"].to_string(), row["frame_id"].to_string()));
                }
                ours
            }
            Table::ClaimFrames => {
                frames.contains(&(row["claim_id"].to_string(), row["frame_id"].to_string()))
            }
        };
        if ours {
            rows.push(Row {
                table: *table,
                key: key.clone(),
                before: old.cloned().map(RawValue::from_string).transpose()?,
                after: RawValue::from_string(new.clone())?,
            });
        }
    }
    let expected = (wrote.factors.len(), wrote.entries.len());
    if found != expected {
        bail!(
            "the run wrote {} factors and {} belief entries, but the undo record found {} and {}",
            expected.0,
            expected.1,
            found.0,
            found.1
        );
    }
    let record = UndoRecord {
        record: RECORD.into(),
        version: VERSION,
        links: links.to_vec(),
        rows,
        beliefs: wrote
            .beliefs
            .into_iter()
            .map(|(claim, before, after)| Belief {
                claim,
                before,
                after,
            })
            .collect(),
    };
    let mut file = crate::operator::create_private(path)
        .with_context(|| format!("creating the undo record {}", path.display()))?;
    serde_json::to_writer(&mut file, &record).context("writing the undo record")?;
    file.write_all(b"\n")?;
    file.sync_all().context("syncing the undo record")?;
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .with_context(|| format!("syncing {}", dir.display()))
}

fn read_record(path: &Path) -> anyhow::Result<UndoRecord> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading the undo record {}", path.display()))?;
    let record: UndoRecord = serde_json::from_str(&text)
        .with_context(|| format!("{} is no complete undo record", path.display()))?;
    if record.record != RECORD || record.version != VERSION {
        bail!(
            "{} is a {} record of version {}, not {RECORD} version {VERSION}",
            path.display(),
            record.record,
            record.version
        );
    }
    Ok(record)
}

/// What a reversal did (a dry run: would do).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct UndoReport {
    pub factors: u64,
    pub entries: u64,
    pub frames: u64,
    pub beliefs: u64,
    /// Belief propagation messages that go with the factors.
    pub messages: i64,
    pub applied: bool,
}

impl fmt::Display for UndoReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "undo-missing-factors phase{}: factors_removed={} belief_entries_removed={} \
             frame_assignments_restored={} beliefs_restored={} messages_removed={}{}",
            if self.applied {
                ""
            } else {
                " (DRY RUN, nothing written; --apply writes)"
            },
            self.factors,
            self.entries,
            self.frames,
            self.beliefs,
            self.messages,
            if self.factors + self.entries + self.frames + self.beliefs == 0 {
                "; nothing to undo: every recorded row is as it was before the run"
            } else {
                ""
            }
        )
    }
}

/// Take back the run recorded in `path`, on one transaction that is committed
/// only when `apply` is set. See the module documentation.
///
/// # Errors
/// The file is no undo record, a recorded row was written after the run, or a
/// database error. Nothing is undone then.
pub async fn undo_missing_factors(
    pool: &PgPool,
    viewer: &Viewer,
    path: &Path,
    apply: bool,
) -> anyhow::Result<UndoReport> {
    let record = read_record(path)?;
    let mut tx = pool.begin().await.context("begin")?;
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(LOCK_TIMEOUT)
        .execute(&mut *tx)
        .await?;
    // The run's own order: the symmetric pairs, then the targets by id.
    let ends: Vec<(Uuid, Uuid, &str)> = record
        .links
        .iter()
        .map(|(_, source, target, relationship)| (*source, *target, relationship.as_str()))
        .collect();
    EdgeRepository::lock_symmetric_pairs_conn(&mut tx, &ends)
        .await
        .context("locking the pairs of the symmetric links")?;
    let targets: BTreeSet<Uuid> = record
        .links
        .iter()
        .map(|(_, _, target, _)| *target)
        .collect();
    for target in &targets {
        MassFunctionRepository::lock_claim_for_refold(&mut tx, viewer, *target)
            .await
            .with_context(|| format!("locking claim {target}"))?;
    }

    let now = Snapshot::read(&mut tx, &record.links).await?;
    let (mut done, mut undone, mut other) = (0, 0, Vec::new());
    for row in &record.rows {
        let current = now.0.get(&(row.table, row.key.clone())).map(String::as_str);
        if current == Some(row.after.get()) {
            done += 1;
        } else if current == row.before.as_deref().map(RawValue::get) {
            undone += 1;
        } else {
            other.push(format!("{:?} {}", row.table, row.key));
        }
    }
    let ids: Vec<Uuid> = record.beliefs.iter().map(|b| b.claim).collect();
    let stored = read_stored_beliefs(&mut tx, &ids).await?;
    for b in &record.beliefs {
        match stored.get(&b.claim) {
            Some(now) if *now == b.after => done += 1,
            Some(now) if *now == b.before => undone += 1,
            _ => other.push(format!("belief of claim {}", b.claim)),
        }
    }
    let mut report = UndoReport {
        applied: apply,
        ..UndoReport::default()
    };
    if !other.is_empty() || (done > 0 && undone > 0) {
        bail!(
            "{} of {} recorded rows were written after the run and {undone} are already as before \
             it; nothing was undone{}{}",
            other.len(),
            record.rows.len() + record.beliefs.len(),
            if other.is_empty() { "" } else { ": " },
            other.join(", ")
        );
    }
    if done > 0 {
        for row in &record.rows {
            put_back(&mut tx, row, &mut report)
                .await
                .with_context(|| format!("{:?} {}; nothing was undone", row.table, row.key))?;
        }
        report.beliefs = put_beliefs_back(&mut tx, &record.beliefs).await?;
    }
    if apply {
        tx.commit()
            .await
            .context("commit: whether the run was undone is unknown; run it again")?;
    } else {
        tx.rollback().await.context("rollback")?;
    }
    Ok(report)
}

/// Put the stored beliefs back: the cache columns with the restore of a
/// belief-cache wave, then `open_world_mass`, which that restore does not know.
/// Both write only where the claim still holds what the run left.
async fn put_beliefs_back(conn: &mut PgConnection, beliefs: &[Belief]) -> anyhow::Result<u64> {
    let plan = RestorePlan {
        entries: beliefs
            .iter()
            .filter(|b| b.before.cache != b.after.cache)
            .map(|b| RestoreEntry {
                claim_id: b.claim,
                before: b.before.cache.clone(),
                written: b.after.cache.clone(),
                partial: false,
            })
            .collect(),
        ..RestorePlan::default()
    };
    let mut restored = 0;
    restore_wave_with(conn, &plan, &RestoreOptions::default(), |batch| {
        restored += batch.restored.len();
        Ok(())
    })
    .await?;
    if restored != plan.entries.len() {
        bail!(
            "{} of {} stored beliefs could not be put back (written since, or their frame is \
             gone); nothing was undone",
            plan.entries.len() - restored,
            plan.entries.len()
        );
    }
    for b in beliefs
        .iter()
        .filter(|b| b.before.open_world_mass != b.after.open_world_mass)
    {
        let hit = sqlx::query(
            "UPDATE claims SET open_world_mass = $2 \
              WHERE id = $1 AND open_world_mass IS NOT DISTINCT FROM $3",
        )
        .bind(b.claim)
        .bind(b.before.open_world_mass)
        .bind(b.after.open_world_mass)
        .execute(&mut *conn)
        .await?
        .rows_affected();
        if hit != 1 {
            bail!(
                "the open-world mass of claim {} was written since; nothing was undone",
                b.claim
            );
        }
    }
    Ok(beliefs.len() as u64)
}

/// Put one row back. Each statement matches the row's recorded state again, so
/// a write since the comparison is never overwritten. The rows come in table
/// order: the entries before the frame assignments that only they need.
async fn put_back(
    conn: &mut PgConnection,
    row: &Row,
    report: &mut UndoReport,
) -> anyhow::Result<()> {
    let (sql, count) = match (row.table, &row.before) {
        (Table::Factors, None) => {
            let messages: i64 =
                sqlx::query_scalar("SELECT count(*) FROM bp_messages WHERE factor_id = $1::uuid")
                    .bind(&row.key)
                    .fetch_one(&mut *conn)
                    .await?;
            report.messages += messages;
            (
                "DELETE FROM factors f \
                  WHERE f.id = ($1::jsonb->>'id')::uuid AND to_jsonb(f) = $1::jsonb"
                    .to_string(),
                &mut report.factors,
            )
        }
        (Table::MassFunctions, None) => (
            "DELETE FROM mass_functions m \
              WHERE m.id = ($1::jsonb->>'id')::uuid AND to_jsonb(m) = $1::jsonb \
                AND m.retracted_at IS NULL"
                .to_string(),
            &mut report.entries,
        ),
        // Another writer's entry in the frame needs the assignment.
        (Table::ClaimFrames, None) => (
            "DELETE FROM claim_frames cf \
              WHERE cf.claim_id = ($1::jsonb->>'claim_id')::uuid \
                AND cf.frame_id = ($1::jsonb->>'frame_id')::uuid \
                AND to_jsonb(cf) = $1::jsonb \
                AND NOT EXISTS (SELECT 1 FROM mass_functions m \
                                 WHERE m.claim_id = cf.claim_id AND m.frame_id = cf.frame_id)"
                .to_string(),
            &mut report.frames,
        ),
        (Table::ClaimFrames, Some(_)) => (
            "UPDATE claim_frames cf \
                SET hypothesis_index = ($2::jsonb->>'hypothesis_index')::integer \
              WHERE cf.claim_id = ($1::jsonb->>'claim_id')::uuid \
                AND cf.frame_id = ($1::jsonb->>'frame_id')::uuid \
                AND to_jsonb(cf) = $1::jsonb"
                .to_string(),
            &mut report.frames,
        ),
        (table, before) => bail!(
            "a {table:?} row {} is nothing the run writes",
            if before.is_some() { "changed" } else { "added" }
        ),
    };
    let mut query = sqlx::query(&sql).bind(row.after.get());
    if let Some(before) = &row.before {
        query = query.bind(before.get());
    }
    let hit = query.execute(&mut *conn).await?.rows_affected();
    if hit != 1 {
        bail!("written, or needed by another writer's entry, since the run");
    }
    *count += 1;
    Ok(())
}
