//! `wire-document-factors --apply`: store the factors a plan
//! ([`super::document_factors`]) found missing; and
//! `reverse-document-factors`, which retracts what a manifest's run stored.
//!
//! # The applied run
//!
//! Under the session advisory lock [`LOCK_NAME`] the plan is read again, and
//! the run refuses unless its [`digest`] is the approved one.
//! The factors are then stored in the plan's order, in batches of at most
//! [`DS_BATCH`] (the document walk's own), each batch one agent's and one
//! transaction: it is stamped as the ingesting agent exactly as that agent's
//! privileged ingest is ([`stamp_privileged_ingest`]), locks its targets in id
//! order, checks each edge and the agent's rights on its two claims again on
//! current rows, and stores it with
//! [`auto_wire_ds_for_edge`]. There is no second mass formula. A factor whose
//! row is not the planned one, or that gives its claim another belief than the
//! plan's (something it rests on has changed since), is taken back within the
//! transaction and the edge is left, so what stands is what was approved.
//!
//! # A batch that fails
//!
//! Any error (a deadlock with another writer, a lock timeout) undoes the whole
//! batch, which has then written nothing, so it is repeated, up to
//! [`ATTEMPTS`] times. A batch that still fails is taken apart and its edges
//! stored one by one. An edge that fails alone is counted and named, and so is
//! every edge behind it: none of them is stored from a belief that lacks it.
//! The next run takes them up.
//!
//! # Stopping and resuming
//!
//! Each batch stands once committed, and a plan leaves out every edge that has
//! a factor, so a stopped run is resumed by a new dry run and a new `--apply`
//! with its digest, and a second full run finds nothing to store.
//!
//! # The manifest, and undoing a run
//!
//! One JSON line per stored factor (the row's id, edge, claim, signer, and the
//! claim's cached belief before and after), `fsync`ed before its batch
//! commits, and a `committed_batch` line after. `reverse-document-factors`
//! reads it, newest first, and retracts each row as its signer through
//! `MassFunctionRepository::retract_conn` and refolds the claim, the retract
//! route's own two steps. The row stays, retracted, so no later run stores it
//! again. The refold is taken from the rows left, so a cache that was empty or
//! out of date before the run does not return to that value: such a claim is
//! counted, and its earlier values are in the manifest.
//!
//! A row of a sealed claim is retracted with the reason
//! [`SEALED_RETRACT_REASON`] and no other. The dry run counts such rows when it
//! is given another one, and `--apply` lists them as failed at the first try.
//!
//! A run that dies while it writes to the manifest leaves an incomplete last
//! line: a factor's, whose batch had not been committed, or a
//! `committed_batch` line, whose batch has all its factor lines before it. So
//! the reversal goes on without the line, names it, and asks the database what
//! it may have described: the header lists the planned edges, and a live factor
//! on one of them that no line records is reported and left (exit 3). A line
//! whose row does not exist, of a batch that was undone, is counted as never
//! stored.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::time::Duration;

use anyhow::{anyhow, bail, Context};
use chrono::Utc;
use epigraph_core::VisibilityChoice;
use epigraph_db::repos::claim::not_sealed_sql;
use epigraph_db::repos::mass_function::{BbaRetractError, SEALED_RETRACT_REASON};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ClaimRepository, MassFunctionRepository};
use epigraph_engine::bba_retract::{refresh_cache_after_retract, RetractCacheBefore};
use epigraph_engine::edge_factor::{auto_wire_ds_for_edge, find_binary_frame, EdgeFactorOutcome};
use epigraph_service::ingest::{stamp_privileged_ingest, DS_BATCH};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

use super::document_factors::{
    agent_groups, counts, digest, dry_run, files_elsewhere, AgentGroups, Cache, Options, Plan,
    PlannedRow, PlannedWire, OPERATION, VERSION,
};
use crate::belief_cache::{read_cache_columns, CacheColumns};

/// The session advisory lock an applied run or reversal holds throughout.
pub const LOCK_NAME: &str = "epigraph-operator:wire-document-factors";
/// `security_events.event_type` of an applied run.
pub const EVENT_APPLY: &str = "operator.document_factors_wired";
/// How often one batch is tried before it is taken apart, or its one edge
/// given up.
pub const ATTEMPTS: u32 = 5;
const TOOL: &str = "wire-document-factors";

/// What an applied run did.
#[derive(Debug, Default)]
pub struct Applied {
    pub batches_committed: usize,
    pub stored: u64,
    /// Batches undone and tried again.
    pub repeated: u64,
    /// Another writer stored the factor since the plan.
    pub stored_by_another: u64,
    /// The edge or one of its claims changed since the plan: left.
    pub changed: Vec<(Uuid, String)>,
    /// Failed alone, every time.
    pub failed: Vec<(Uuid, String)>,
    /// Behind an edge that was left or failed.
    pub behind: Vec<Uuid>,
    /// Stopped by `--max-batches`.
    pub stopped_early: bool,
    /// The run cannot go on (the manifest, or a commit of unknown outcome).
    pub fatal: Option<String>,
}

impl Applied {
    /// 0 every planned factor is stored, 2 stopped on a failure, 3 some left
    /// (a `--max-batches` stop included).
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        if self.fatal.is_some() {
            2
        } else if self.stopped_early
            || !(self.failed.is_empty() && self.changed.is_empty() && self.behind.is_empty())
        {
            3
        } else {
            0
        }
    }
}

/// One stored factor, as the manifest records it.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Stored {
    batch: usize,
    mass_function: Uuid,
    edge: Uuid,
    claim: Uuid,
    signer: Uuid,
    owner_group: Uuid,
    frame: Uuid,
    before: CacheColumns,
    after: CacheColumns,
}

struct Manifest(File);

impl Manifest {
    fn create(path: &Path, header: &Value) -> anyhow::Result<Self> {
        let file = super::create_private(path)
            .with_context(|| format!("creating manifest {}", path.display()))?;
        let mut manifest = Self(file);
        manifest.append(std::slice::from_ref(header))?;
        let dir = match path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };
        File::open(dir)
            .and_then(|d| d.sync_all())
            .with_context(|| format!("fsync of {}", dir.display()))?;
        Ok(manifest)
    }

    fn append<T: Serialize>(&mut self, lines: &[T]) -> anyhow::Result<()> {
        let mut text = String::new();
        for line in lines {
            text.push_str(&serde_json::to_string(line)?);
            text.push('\n');
        }
        self.0.write_all(text.as_bytes())?;
        self.0.sync_all().context("fsync of the manifest")
    }
}

async fn try_lock(conn: &mut PgConnection) -> anyhow::Result<()> {
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock(hashtextextended($1, 0))")
        .bind(LOCK_NAME)
        .fetch_one(&mut *conn)
        .await?;
    if !locked {
        bail!(
            "refusing: another applied wire-document-factors or reverse-document-factors holds \
             the advisory lock `{LOCK_NAME}`; nothing was written"
        );
    }
    Ok(())
}

async fn unlock(conn: &mut PgConnection) {
    let _ = sqlx::query("SELECT pg_advisory_unlock(hashtextextended($1, 0))")
        .bind(LOCK_NAME)
        .execute(&mut *conn)
        .await;
}

/// Plan again, check that it is the approved plan and store the factors.
///
/// # Errors
/// The lock is held, the plan cannot be read or is not the approved one, or the
/// manifest cannot be created: nothing was written. What
/// goes wrong afterwards is in [`Applied`].
pub async fn apply(
    conn: &mut PgConnection,
    viewer: &Viewer,
    o: &Options,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<Applied> {
    try_lock(&mut *conn).await?;
    let result = apply_locked(&mut *conn, viewer, o, session_user, out).await;
    unlock(&mut *conn).await;
    result
}

async fn apply_locked(
    conn: &mut PgConnection,
    viewer: &Viewer,
    o: &Options,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<Applied> {
    let plan = dry_run(&mut *conn, viewer, o, session_user, out).await?;
    let found = digest(&plan, o);
    let approved = o
        .confirm_plan
        .as_deref()
        .ok_or_else(|| anyhow!("--apply needs --confirm-plan"))?;
    if !approved.trim().eq_ignore_ascii_case(&found) {
        bail!(
            "refusing --apply: the plan is not the approved one (approved {approved}, found \
             {found}); run the dry run again and have its plan approved. Nothing was written"
        );
    }
    if plan.wires.is_empty() {
        writeln!(out, "APPLIED: nothing to store")?;
        return Ok(Applied::default());
    }
    let path = o
        .manifest_out
        .as_ref()
        .ok_or_else(|| anyhow!("--apply needs --manifest-out"))?;
    let mut manifest = Manifest::create(
        path,
        &json!({
            "manifest": OPERATION,
            "version": VERSION,
            "created_at": Utc::now().to_rfc3339(),
            "session_user": session_user,
            "reason": o.reason,
            "plan_digest": found,
            "calibration": o.calibration,
            "counts": counts(&plan),
            "edges": plan.wires.iter().map(|w| w.edge.id).collect::<Vec<_>>(),
        }),
    )?;
    let applied = store(&mut *conn, viewer, o, &plan, session_user, &mut manifest).await?;
    writeln!(
        out,
        "APPLIED: {} factor(s) stored in {} committed batch(es) ({} repeated); manifest {}",
        applied.stored,
        applied.batches_committed,
        applied.repeated,
        path.display()
    )?;
    writeln!(
        out,
        "stored by another writer since the plan: {}",
        applied.stored_by_another
    )?;
    for (title, edges) in [
        ("left, changed since the plan", &applied.changed),
        ("failed", &applied.failed),
    ] {
        writeln!(out, "{title}: {}", edges.len())?;
        for (edge, why) in edges {
            writeln!(out, "  {edge}: {why}")?;
        }
    }
    writeln!(out, "left, behind one of those: {}", applied.behind.len())?;
    if applied.stopped_early {
        writeln!(
            out,
            "STOPPED after --max-batches; run the dry run again to go on"
        )?;
    }
    if let Some(why) = &applied.fatal {
        writeln!(out, "STOPPED (earlier batches stand): {why}")?;
    }
    Ok(applied)
}

/// Consecutive wires of one signer, at most [`DS_BATCH`] together.
fn batches(wires: &[PlannedWire]) -> VecDeque<Vec<&PlannedWire>> {
    let mut out: VecDeque<Vec<&PlannedWire>> = VecDeque::new();
    for wire in wires {
        match out.back_mut() {
            Some(batch) if batch.len() < DS_BATCH && batch[0].signer == wire.signer => {
                batch.push(wire);
            }
            _ => out.push_back(vec![wire]),
        }
    }
    out
}

async fn store(
    conn: &mut PgConnection,
    viewer: &Viewer,
    o: &Options,
    plan: &Plan,
    session_user: &str,
    manifest: &mut Manifest,
) -> anyhow::Result<Applied> {
    let mut applied = Applied::default();
    // Claims an edge that was left or failed leads into: their belief lacks
    // it, so nothing is taken from them.
    let mut unsettled: HashSet<Uuid> = HashSet::new();
    let mut queue = batches(&plan.wires);
    while let Some(batch) = queue.pop_front() {
        if o.max_batches == Some(applied.batches_committed) {
            applied.stopped_early = true;
            break;
        }
        let number = applied.batches_committed + 1;
        let audit = (applied.batches_committed == 0).then_some(session_user);
        let mut attempt = 1;
        let done = loop {
            let e = match store_batch(
                &mut *conn, viewer, o, plan, &batch, number, audit, &unsettled,
            )
            .await
            {
                Ok(done) => break Some(done),
                Err(e) => e,
            };
            if conn.ping().await.is_err() {
                applied.fatal = Some(format!(
                    "batch {number} (undone): the connection was lost: {e:#}"
                ));
                break None;
            }
            if attempt < ATTEMPTS {
                tracing::warn!(batch = number, attempt, error = %format!("{e:#}"),
                    "a batch of edge factors was undone and is repeated");
                applied.repeated += 1;
                tokio::time::sleep(Duration::from_millis(100 << attempt)).await;
                attempt += 1;
                continue;
            }
            if let [only] = batch[..] {
                applied.failed.push((only.edge.id, format!("{e:#}")));
                unsettled.insert(only.edge.target_id);
            } else {
                applied.repeated += 1;
                for wire in batch.iter().rev() {
                    queue.push_front(vec![wire]);
                }
            }
            break None;
        };
        if applied.fatal.is_some() {
            break;
        }
        let Some(Batch { tx, outcomes }) = done else {
            continue;
        };
        let lines: Vec<&Stored> = outcomes
            .iter()
            .filter_map(|(_, o)| match o {
                Outcome::Stored(line) => Some(&**line),
                _ => None,
            })
            .collect();
        // Durable before the commit; an error here drops `tx`, which undoes it.
        if let Err(e) = manifest.append(&lines) {
            applied.fatal = Some(format!(
                "batch {number} (undone): its manifest lines: {e:#}"
            ));
            break;
        }
        let stored = lines.len() as u64;
        if let Err(e) = tx.commit().await {
            applied.fatal = Some(format!(
                "batch {number}: the commit failed, so whether it stands is unknown (its lines \
                 are in the manifest; a new dry run shows what is missing): {e}"
            ));
            break;
        }
        applied.batches_committed += 1;
        applied.stored += stored;
        for (wire, outcome) in outcomes {
            match outcome {
                Outcome::Stored(_) => {}
                Outcome::StoredByAnother => applied.stored_by_another += 1,
                Outcome::Changed(why) => {
                    unsettled.insert(wire.edge.target_id);
                    applied.changed.push((wire.edge.id, why));
                }
                Outcome::Behind => {
                    unsettled.insert(wire.edge.target_id);
                    applied.behind.push(wire.edge.id);
                }
            }
        }
        if let Err(e) = manifest.append(&[json!({ "committed_batch": number })]) {
            applied.fatal = Some(format!(
                "after batch {number} committed: its committed_batch line: {e:#}"
            ));
            break;
        }
    }
    Ok(applied)
}

enum Outcome {
    /// The manifest line.
    Stored(Box<Stored>),
    StoredByAnother,
    Changed(String),
    Behind,
}

struct Batch<'c, 'p> {
    tx: sqlx::Transaction<'c, sqlx::Postgres>,
    outcomes: Vec<(&'p PlannedWire, Outcome)>,
}

/// Begin a transaction stamped as `signer`, whose ingest it stands in for.
async fn begin_as<'c>(
    conn: &'c mut PgConnection,
    lock_timeout: &str,
    signer: Uuid,
) -> anyhow::Result<sqlx::Transaction<'c, sqlx::Postgres>> {
    let mut tx = conn.begin().await?;
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(lock_timeout)
        .execute(&mut *tx)
        .await?;
    stamp_privileged_ingest(&mut tx, signer, TOOL)
        .await
        .map_err(|e| anyhow!("{e}"))?;
    // The stamp leaves the transaction without a principal when it cannot
    // read the agent's groups; an ingest may go on without one, this may not.
    let principal: Option<Uuid> = sqlx::query_scalar("SELECT public.epigraph_principal_id()")
        .fetch_one(&mut *tx)
        .await?;
    if principal != Some(signer) {
        bail!("the transaction could not be stamped as agent {signer}");
    }
    Ok(tx)
}

#[allow(clippy::too_many_arguments)]
async fn store_batch<'c, 'p>(
    conn: &'c mut PgConnection,
    viewer: &Viewer,
    o: &Options,
    plan: &Plan,
    batch: &[&'p PlannedWire],
    number: usize,
    audit: Option<&str>,
    unsettled: &HashSet<Uuid>,
) -> anyhow::Result<Batch<'c, 'p>> {
    let signer = batch
        .first()
        .map(|w| w.signer)
        .ok_or_else(|| anyhow!("an empty batch"))?;
    let mut tx = begin_as(conn, &o.lock_timeout, signer).await?;
    if let Some(session_user) = audit {
        sqlx::query(
            "INSERT INTO public.security_events (event_type, agent_id, success, details) \
             VALUES ($1, NULL, true, $2)",
        )
        .bind(EVENT_APPLY)
        .bind(json!({
            "reason": o.reason,
            "session_user": session_user,
            "factors": plan.wires.len(),
            "claims": plan.moved.len(),
            "plan_digest": o.confirm_plan,
            "manifest": o.manifest_out.as_ref().map(|p| p.display().to_string()),
        }))
        .execute(&mut *tx)
        .await?;
    }
    let targets: Vec<Uuid> = batch.iter().map(|w| w.edge.target_id).collect();
    ClaimRepository::current_state_locked(&mut *tx, viewer, &targets).await?;
    let rights = agent_groups(&mut tx, signer).await?;
    let mut unsettled = unsettled.clone();
    let mut outcomes = Vec::with_capacity(batch.len());
    for &wire in batch {
        let outcome = if unsettled.contains(&wire.edge.source_id) {
            Outcome::Behind
        } else {
            store_one(&mut tx, viewer, &rights, wire, number)
                .await
                .with_context(|| format!("edge {}", wire.edge.id))?
        };
        if matches!(outcome, Outcome::Behind | Outcome::Changed(_)) {
            unsettled.insert(wire.edge.target_id);
        }
        outcomes.push((wire, outcome));
    }
    Ok(Batch { tx, outcomes })
}

/// Why a planned edge may no longer be wired as planned, read on current rows.
async fn changed_since(
    conn: &mut PgConnection,
    viewer: &Viewer,
    rights: &AgentGroups,
    wire: &PlannedWire,
) -> anyhow::Result<Option<String>> {
    let e = &wire.edge;
    let now: Option<(bool, bool, bool, Uuid, bool, Uuid)> = sqlx::query_as(
        "SELECT (e.valid_to IS NULL OR e.valid_to > now()) \
                  AND e.source_id = $2 AND e.target_id = $3 AND e.relationship::text = $4, \
                e.properties->>'moves_belief' IS DISTINCT FROM 'false', \
                COALESCE(s.is_current, true) AND COALESCE(t.is_current, true), \
                t.owner_group_id, s.visibility = 'public', s.owner_group_id \
           FROM public.edges e \
           JOIN public.claims s ON s.id = e.source_id \
           JOIN public.claims t ON t.id = e.target_id \
          WHERE e.id = $1",
    )
    .bind(e.id)
    .bind(e.source_id)
    .bind(e.target_id)
    .bind(&e.relationship)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((in_force, moves, current, target_group, public, source_group)) = now else {
        return Ok(Some("the edge or one of its claims is gone".to_string()));
    };
    let why = if !in_force {
        "the edge has ended or was changed"
    } else if !moves {
        "the edge no longer moves belief"
    } else if !current {
        "one of its claims was retired"
    } else if target_group != wire.owner_group {
        "the target belongs to another group"
    } else if let Some(hold) = rights.refuse(public, source_group, target_group) {
        hold.label()
    } else {
        let frame = find_binary_frame(&mut *conn, viewer)
            .await
            .map_err(|e| anyhow!(e))?
            .ok_or_else(|| anyhow!("the binary frame is gone"))?;
        if !files_elsewhere(&mut *conn, viewer, frame, e.target_id).await? {
            return Ok(None);
        }
        "the target's evidence is filed on another frame now"
    };
    Ok(Some(why.to_string()))
}

async fn cache_of(conn: &mut PgConnection, claim: Uuid) -> anyhow::Result<CacheColumns> {
    read_cache_columns(&mut *conn, &[claim])
        .await?
        .remove(&claim)
        .ok_or_else(|| anyhow!("claim {claim} is gone"))
}

fn comparable(c: &CacheColumns) -> Cache {
    Cache {
        belief: c.belief,
        plausibility: c.plausibility,
        pignistic_prob: c.pignistic_prob,
        open_world_mass: None,
        belief_frame_id: c.belief_frame_id,
    }
}

async fn store_one(
    conn: &mut PgConnection,
    viewer: &Viewer,
    rights: &AgentGroups,
    wire: &PlannedWire,
    batch: usize,
) -> anyhow::Result<Outcome> {
    let e = &wire.edge;
    if MassFunctionRepository::exists_for_edge(&mut *conn, viewer, e.id).await? {
        return Ok(Outcome::StoredByAnother);
    }
    if let Some(why) = changed_since(&mut *conn, viewer, rights, wire).await? {
        return Ok(Outcome::Changed(why));
    }
    let before = cache_of(&mut *conn, e.target_id).await?;
    let mut sp = conn.begin().await?;
    match auto_wire_ds_for_edge(
        &mut sp,
        viewer,
        e.id,
        wire.signer,
        e.source_id,
        e.target_id,
        &e.relationship,
    )
    .await
    .map_err(|e| anyhow!(e))?
    {
        EdgeFactorOutcome::Wired => {}
        other => {
            return Ok(Outcome::Changed(format!(
                "the wire stored nothing: {other:?}"
            )))
        }
    }
    let after = cache_of(&mut sp, e.target_id).await?;
    if !comparable(&after).same(&wire.cache_after) {
        sp.rollback().await?;
        return Ok(Outcome::Changed(format!(
            "it would not give claim {} the planned belief now",
            e.target_id
        )));
    }
    // The belief says nothing about a row that does not enter it.
    let row: PlannedRow = sqlx::query_as(
        "SELECT mf.masses, mf.source_strength, mf.evidence_type, mf.locality_tag \
           FROM public.mass_functions mf \
          WHERE mf.slot_kind = 'edge' AND mf.slot_id = $1 AND mf.claim_id = $2 \
            AND mf.retracted_at IS NULL",
    )
    .bind(e.id)
    .bind(e.target_id)
    .fetch_one(&mut *sp)
    .await?;
    if !row.same(&wire.row) {
        sp.rollback().await?;
        return Ok(Outcome::Changed(
            "it would not store the planned factor now".to_string(),
        ));
    }
    sp.commit().await?;
    let (mass_function, frame, owner_group): (Uuid, Uuid, Uuid) = sqlx::query_as(
        "SELECT mf.id, mf.frame_id, mf.owner_group_id FROM public.mass_functions mf \
          WHERE mf.slot_kind = 'edge' AND mf.slot_id = $1 AND mf.claim_id = $2 \
            AND mf.retracted_at IS NULL",
    )
    .bind(e.id)
    .bind(e.target_id)
    .fetch_one(&mut *conn)
    .await?;
    Ok(Outcome::Stored(Box::new(Stored {
        batch,
        mass_function,
        edge: e.id,
        claim: e.target_id,
        signer: wire.signer,
        owner_group,
        frame,
        before,
        after,
    })))
}

/// What a reversal did (or, in a dry run, what stands to be done).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Reversed {
    /// Rows retracted; in a dry run, rows still live.
    pub retracted: u64,
    pub already_retracted: u64,
    /// No such row: its batch never committed.
    pub absent: u64,
    /// Claims whose belief is not the one the manifest recorded before the
    /// run.
    pub claims_not_as_before: u64,
    /// Rows that could not be retracted, with the reason.
    pub failed: Vec<(Uuid, String)>,
    /// Where the manifest's last line is incomplete: live factors on the run's
    /// edges that no line records, as (row, edge). They are left.
    pub unrecorded: Vec<(Uuid, Uuid)>,
}

impl Reversed {
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        if self.failed.is_empty() && self.unrecorded.is_empty() {
            0
        } else {
            3
        }
    }
}

/// What a manifest records.
struct Recorded {
    /// The factors, in the order they were stored.
    stored: Vec<Stored>,
    /// The edges the run set out to give a factor.
    planned: Vec<Uuid>,
    /// The number and text of an incomplete last line.
    torn: Option<(usize, String)>,
}

/// Read a manifest. A last line that ends without a line break and is no JSON
/// is a write that was cut off; any other line that cannot be read is an error.
fn read_manifest(path: &Path) -> anyhow::Result<Recorded> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut lines = text.lines();
    let header: Value = serde_json::from_str(lines.next().unwrap_or_default())
        .with_context(|| format!("{}: its header", path.display()))?;
    if header["manifest"] != OPERATION || header["version"] != VERSION {
        bail!(
            "{} is not a version {VERSION} {OPERATION} manifest",
            path.display()
        );
    }
    let planned = serde_json::from_value(header["edges"].clone())
        .with_context(|| format!("{}: its header's edges", path.display()))?;
    let mut stored = Vec::new();
    let mut torn = None;
    let mut lines = lines.enumerate().peekable();
    while let Some((n, line)) = lines.next() {
        let value: Value = match serde_json::from_str(line) {
            Ok(value) => value,
            Err(_) if lines.peek().is_none() && !text.ends_with('\n') => {
                torn = Some((n + 2, line.to_string()));
                break;
            }
            Err(e) => {
                return Err(e).with_context(|| format!("{}:{}", path.display(), n + 2));
            }
        };
        if value.get("committed_batch").is_none() {
            stored.push(
                serde_json::from_str(line)
                    .with_context(|| format!("{}:{}", path.display(), n + 2))?,
            );
        }
    }
    Ok(Recorded {
        stored,
        planned,
        torn,
    })
}

/// The live factors on `edges` that `stored` does not record, as (row, edge).
async fn unrecorded(
    conn: &mut PgConnection,
    edges: &[Uuid],
    stored: &[Stored],
) -> anyhow::Result<Vec<(Uuid, Uuid)>> {
    let recorded: Vec<Uuid> = stored.iter().map(|s| s.mass_function).collect();
    Ok(sqlx::query_as(
        "SELECT mf.id, mf.slot_id FROM public.mass_functions mf \
          WHERE mf.slot_kind = 'edge' AND mf.slot_id = ANY($1) AND mf.id <> ALL($2) \
            AND mf.retracted_at IS NULL ORDER BY mf.slot_id, mf.id",
    )
    .bind(edges)
    .bind(&recorded)
    .fetch_all(&mut *conn)
    .await?)
}

/// Retract the factors `manifest`'s run stored, newest first, each in its own
/// transaction as its signer; without `apply`, only read what stands.
///
/// # Errors
/// The manifest cannot be read, the lock is held, or a read fails. A row that
/// cannot be retracted is in [`Reversed::failed`].
pub async fn reverse(
    conn: &mut PgConnection,
    viewer: &Viewer,
    manifest: &Path,
    apply: bool,
    reason: &str,
    lock_timeout: &str,
    out: &mut impl Write,
) -> anyhow::Result<Reversed> {
    if apply && reason.trim().is_empty() {
        bail!("--apply needs --reason <text>");
    }
    let Recorded {
        stored,
        planned,
        torn,
    } = read_manifest(manifest)?;
    let mut done = Reversed::default();
    if apply {
        try_lock(&mut *conn).await?;
        let result = reverse_locked(&mut *conn, viewer, &stored, reason, lock_timeout, &mut done);
        let result = result.await;
        unlock(&mut *conn).await;
        result?;
    } else {
        let ids: Vec<Uuid> = stored.iter().map(|s| s.mass_function).collect();
        let (live, retracted): (i64, i64) = sqlx::query_as(
            "SELECT count(*) FILTER (WHERE mf.retracted_at IS NULL), \
                    count(*) FILTER (WHERE mf.retracted_at IS NOT NULL) \
               FROM public.mass_functions mf WHERE mf.id = ANY($1)",
        )
        .bind(&ids)
        .fetch_one(&mut *conn)
        .await?;
        done.retracted = u64::try_from(live)?;
        done.already_retracted = u64::try_from(retracted)?;
        done.absent = (ids.len() as u64).saturating_sub(done.retracted + done.already_retracted);
        if reason.trim() != SEALED_RETRACT_REASON {
            let open = not_sealed_sql("c");
            let sealed: i64 = sqlx::query_scalar(&format!(
                "SELECT count(*) FROM public.mass_functions mf \
                   JOIN public.claims c ON c.id = mf.claim_id \
                  WHERE mf.id = ANY($1) AND mf.retracted_at IS NULL AND NOT {open}"
            ))
            .bind(&ids)
            .fetch_one(&mut *conn)
            .await?;
            if sealed > 0 {
                writeln!(
                    out,
                    "WARNING: {sealed} of them are on sealed claims, where a retraction keeps no \
                     text: --apply retracts those only with --reason {SEALED_RETRACT_REASON}"
                )?;
            }
        }
    }
    if let Some((n, line)) = &torn {
        done.unrecorded = unrecorded(&mut *conn, &planned, &stored).await?;
        writeln!(
            out,
            "{}:{n} is incomplete, cut off while it was written, and was not used: {line}\n\
             live factors on the run's edges that no line records: {} (left as they are)",
            manifest.display(),
            done.unrecorded.len()
        )?;
        for (row, edge) in &done.unrecorded {
            writeln!(out, "  {row} on edge {edge}")?;
        }
    }
    // The first line of a claim holds its belief before the run.
    let mut original: BTreeMap<Uuid, &CacheColumns> = BTreeMap::new();
    for s in &stored {
        original.entry(s.claim).or_insert(&s.before);
    }
    let claims: Vec<Uuid> = original.keys().copied().collect();
    let now = read_cache_columns(&mut *conn, &claims).await?;
    done.claims_not_as_before = original
        .iter()
        .filter(|(id, before)| {
            !now.get(*id)
                .is_some_and(|c| comparable(c).same(&comparable(before)))
        })
        .count() as u64;
    writeln!(
        out,
        "{}: {}; already retracted: {}; never stored: {}; failed: {}",
        if apply {
            "REVERSED, factors retracted"
        } else {
            "DRY RUN: nothing was written. Factors --apply would retract"
        },
        done.retracted,
        done.already_retracted,
        done.absent,
        done.failed.len()
    )?;
    for (row, why) in &done.failed {
        writeln!(out, "  {row}: {why}")?;
    }
    writeln!(
        out,
        "claims whose belief is not the one before the run: {} of {} (a refold never empties a \
         belief or puts an out-of-date one back; the earlier values are in the manifest)",
        done.claims_not_as_before,
        original.len()
    )?;
    Ok(done)
}

async fn reverse_locked(
    conn: &mut PgConnection,
    viewer: &Viewer,
    stored: &[Stored],
    reason: &str,
    lock_timeout: &str,
    done: &mut Reversed,
) -> anyhow::Result<()> {
    for line in stored.iter().rev() {
        let live: Option<bool> = sqlx::query_scalar(
            "SELECT mf.retracted_at IS NULL FROM public.mass_functions mf WHERE mf.id = $1",
        )
        .bind(line.mass_function)
        .fetch_optional(&mut *conn)
        .await?;
        match live {
            None => {
                done.absent += 1;
                continue;
            }
            Some(false) => {
                done.already_retracted += 1;
                continue;
            }
            Some(true) => {}
        }
        let mut attempt = 1;
        loop {
            match retract_one(&mut *conn, viewer, line, reason, lock_timeout).await {
                Ok(()) => {
                    done.retracted += 1;
                    break;
                }
                Err(e) if attempt == ATTEMPTS || is_final(&e) => {
                    done.failed.push((line.mass_function, format!("{e:#}")));
                    break;
                }
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(100 << attempt)).await;
                    attempt += 1;
                }
            }
        }
    }
    Ok(())
}

/// Whether a second try would be refused as the first was: the claim is sealed
/// and the run's one reason is not the one it takes.
fn is_final(e: &anyhow::Error) -> bool {
    matches!(
        e.downcast_ref::<BbaRetractError>(),
        Some(BbaRetractError::Sealed(_))
    )
}

async fn retract_one(
    conn: &mut PgConnection,
    viewer: &Viewer,
    line: &Stored,
    reason: &str,
    lock_timeout: &str,
) -> anyhow::Result<()> {
    let mut tx = begin_as(&mut *conn, lock_timeout, line.signer).await?;
    ClaimRepository::current_state_locked(&mut *tx, viewer, &[line.claim]).await?;
    let group: Uuid = sqlx::query_scalar(
        "SELECT mf.owner_group_id FROM public.mass_functions mf \
          WHERE mf.id = $1 AND mf.retracted_at IS NULL",
    )
    .bind(line.mass_function)
    .fetch_one(&mut *tx)
    .await?;
    // The retraction asks whether the principal writes the row's group. An
    // agent that writes a team only through its operator is stamped with that
    // team too, as its own writes to it are.
    let mut signer = {
        let mut sp = tx.begin().await?;
        let signer = Viewer::resolve_conn(&mut sp, line.signer).await;
        sp.rollback().await?;
        signer?
    };
    if !signer.writable_groups().contains(&group) {
        let resolution = ClaimRepository::resolve_visibility_choice(
            &mut tx,
            line.signer,
            VisibilityChoice::Team(Some(group)),
        )
        .await?;
        if let Some(widened) = resolution
            .grant()
            .and_then(|grant| signer.with_team_write_grant(grant))
        {
            signer = widened;
            epigraph_db::stamp_transaction_as(&mut tx, &signer).await?;
        }
    }
    let before = RetractCacheBefore::read(&mut tx, viewer, line.mass_function)
        .await
        .map_err(|e| anyhow!(e))?;
    MassFunctionRepository::retract_conn(&mut tx, line.mass_function, reason, None).await?;
    refresh_cache_after_retract(&mut tx, viewer, line.claim, before)
        .await
        .map_err(|e| anyhow!(e))?;
    tx.commit().await?;
    Ok(())
}
