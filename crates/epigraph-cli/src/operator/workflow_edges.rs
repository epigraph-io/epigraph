//! `reown-workflow-edges`: move the EXISTING world-owned edges with a
//! workflow end to the group of the workflow they belong to, as an audited
//! maintenance act; and `reverse-workflow-edges`, the exact reversal of such a
//! run from its manifest. Backlog 367c0615; the deploy-time step of migration
//! 413 (migrations/README.md, 413).
//!
//! # Why
//!
//! Before 413 an edge between two public endpoints with a WORKFLOW end (a
//! plan's `executes` edge onto a public step, a workflow reference, a step
//! claim's `invokes` of a workflow) was stamped `('public', world)`: an
//! administrative edge nobody but a maintenance session can patch or retract.
//! 413 changes who owns a NEW such edge and rewrites no row; this verb moves
//! the old ones, by 413's rule (operator ruling 2026-12-06, option 1): an
//! edge with a workflow end is owned by the owning group of its SOURCE end
//! (ownership belongs to the owning team, not the author). The rule is
//! [`TARGET_GROUP_SQL`], one expression:
//!
//! * a workflow SOURCE (`executes`; `invokes`, `depends_on`, `related_to`,
//!   `alternative_of`, `variant_of`, `supersedes` between workflows): the
//!   source workflow's owner group (a plan owns its membership; the referrer
//!   owns its reference);
//! * a claim SOURCE with a workflow target (a step claim's `invokes`): the
//!   step claim's owner group.
//!
//! `writer_group_id` is provenance only and is not read for the owner.
//!
//! # Population
//!
//! [`POPULATION_SQL`]: migration 413's measure query (public, world-owned,
//! the type pairs of 413's `epigraph_edge_source_owned`; `AUTHORED` and every
//! `agent`, `evidence` or `synthesis` end stays out). Each candidate is
//! classified (under a row lock in the apply's transaction only):
//!
//! * REOWN: both endpoints are public now, both references resolve, and the
//!   workflow's group is a `personal`, `team` or `community` group;
//! * HELD (left as it is, counted by reason): an endpoint is no longer public
//!   (the tenancy propagation owns that edge), an endpoint does not resolve
//!   (an UPDATE would fail `edges_validate_refs`), or the source end's group
//!   is missing, the world or the seed group (nothing to follow).
//!
//! # The run
//!
//! A dry run by default: it prints 413's measure (`MEASURE`, by relationship
//! and `writer_group_id IS NULL`), the eligible edges by relationship and
//! target group kind (`ELIGIBLE`, with `no_writer`), the held ones by reason
//! (`HELD`) and the totals (`ELIGIBLE-EDGES`, `HELD-EDGES`), and writes
//! nothing: a plain read in a READ ONLY transaction that locks no row.
//! `--apply` needs `--confirm-count` (the dry run's
//! `ELIGIBLE-EDGES`), `--ruling`, `--reason` and `--manifest-out`. The whole
//! act is ONE transaction: the candidates are read again `FOR UPDATE`, the
//! manifest (opened
//! `create_new`) gets its header and every edge's PRIOR tuple and POST owner,
//! `fsync`ed, BEFORE the UPDATE; then the UPDATE (compare-and-swapped on the
//! world owner), one `security_events` row ([`EVENT_APPLY`]) and the commit.
//! A failure anywhere rolls everything back, and the manifest then describes
//! a write that never happened, which the reversal treats as nothing to undo.
//! Visibility never changes: every edge is public before and after, so no
//! reader gains or loses a row.
//!
//! # Reversal
//!
//! `reverse-workflow-edges --manifest F --operator <uuid> [--apply --reason]`:
//! a compare-and-swap per recorded edge, in one transaction with one
//! [`EVENT_REVERSE`] row. An edge still at its recorded POST tuple goes back
//! to its recorded PRIOR tuple exactly; one already at its prior is counted
//! and left; one in any other state (moved since) is HELD and left (exit 3
//! under `--apply`). `reown-reverse` refuses this manifest and names this
//! verb.

use super::client_scope::Operator;
use super::manifest::Writer;
use anyhow::{anyhow, bail, Context};
use chrono::Utc;
use epigraph_db::{SecurityEventRepository, SecurityEventRow};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{Acquire, PgConnection};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// The `operation` this verb's manifest header carries.
pub const OPERATION: &str = "reown-workflow-edges";
/// The record format this build writes and reverses.
pub const RECORD_FORMAT: &str = "reown-workflow-edges/1";
/// `security_events.event_type` of an applied run.
pub const EVENT_APPLY: &str = "operator.workflow_edges_reowned";
/// `security_events.event_type` of an applied reversal.
pub const EVENT_REVERSE: &str = "operator.workflow_edges_reown_reversed";

const WORLD: Uuid = Uuid::nil();

/// Migration 413's measure: the world-owned public edges in the type pairs of
/// its `epigraph_edge_source_owned` (alias `e` = `edges`). Read through the
/// migration's own predicate, so the verb and the trigger name one scope.
pub const POPULATION_SQL: &str = "e.visibility = 'public' \
     AND e.owner_group_id = '00000000-0000-0000-0000-000000000000'::uuid \
     AND public.epigraph_edge_source_owned(e.source_type, e.target_type)";

/// THE RULE, in one place: the owning group of the edge's SOURCE end. `sw`
/// is the source `workflows` row, `sc` the source `claims` row (one of the
/// two is NULL).
pub const TARGET_GROUP_SQL: &str =
    "CASE WHEN e.source_type = 'workflow' THEN sw.owner_group_id ELSE sc.owner_group_id END";

/// A forward run's options.
#[derive(Debug, Clone)]
pub struct Options {
    pub operator: Uuid,
    pub apply: bool,
    pub confirm_count: Option<usize>,
    pub ruling: String,
    pub reason: String,
    pub manifest_out: Option<PathBuf>,
}

/// Refuse options that cannot describe a valid run, before connecting.
///
/// # Errors
/// Under `--apply`: a blank ruling or reason, or no `--confirm-count` or
/// `--manifest-out`.
pub fn validate(opts: &Options) -> anyhow::Result<()> {
    if opts.apply {
        if opts.ruling.trim().is_empty() {
            bail!("--apply requires a non-empty --ruling (recorded in the audit row)");
        }
        if opts.reason.trim().is_empty() {
            bail!("--apply requires a non-empty --reason (recorded in the audit row)");
        }
        if opts.confirm_count.is_none() {
            bail!(
                "--apply requires --confirm-count <N>: the dry run's ELIGIBLE-EDGES, repeated back"
            );
        }
        if opts.manifest_out.is_none() {
            bail!("--apply requires --manifest-out <path> (the undo record, written first)");
        }
    }
    Ok(())
}

/// One candidate edge as locked.
#[derive(Debug, Clone)]
struct Candidate {
    id: Uuid,
    relationship: String,
    no_writer: bool,
    owner: Uuid,
    visibility: String,
    co_owner: Option<Uuid>,
    target_group: Option<Uuid>,
    target_kind: Option<String>,
    endpoints_public: bool,
    refs_ok: bool,
}

/// Why a candidate is left as it is, or `None` to re-own it.
fn held_reason(c: &Candidate) -> Option<&'static str> {
    if !c.refs_ok {
        Some("dangling_endpoint")
    } else if !c.endpoints_public {
        Some("endpoint_not_public")
    } else {
        match (c.target_group, c.target_kind.as_deref()) {
            (None, _) | (Some(_), None) => Some("workflow_group_missing"),
            (Some(_), Some("personal" | "team" | "community")) => None,
            (Some(_), Some(_)) => Some("workflow_group_world_or_seed"),
        }
    }
}

type CandidateTuple = (
    Uuid,
    String,
    bool,
    Uuid,
    String,
    Option<Uuid>,
    Option<Uuid>,
    Option<String>,
    bool,
    bool,
);

/// The population, classified. `lock` takes each candidate `FOR UPDATE`: only
/// the apply's transaction asks for it; the dry run reads without a lock.
async fn read_candidates(conn: &mut PgConnection, lock: bool) -> anyhow::Result<Vec<Candidate>> {
    let lock_sql = if lock { " FOR UPDATE OF e" } else { "" };
    let sql = format!(
        "-- VISIBILITY-EXEMPT: maintenance connection (operator verb).\n\
         SELECT e.id, e.relationship, e.writer_group_id IS NULL, e.owner_group_id, \
                e.visibility::text, e.co_owner_group_id, \
                {TARGET_GROUP_SQL} AS target_group, g.kind::text, \
                (s.v = 'public' AND t.v = 'public'), \
                (public.validate_edge_reference(e.source_id, e.source_type) \
                 AND public.validate_edge_reference(e.target_id, e.target_type)) \
           FROM public.edges e \
           LEFT JOIN public.workflows sw ON e.source_type = 'workflow' AND sw.id = e.source_id \
           LEFT JOIN public.claims sc ON e.source_type = 'claim' AND sc.id = e.source_id \
           LEFT JOIN public.groups g ON g.id = ({TARGET_GROUP_SQL}) \
           CROSS JOIN LATERAL public.epigraph_node_tenancy(e.source_id, e.source_type) s \
           CROSS JOIN LATERAL public.epigraph_node_tenancy(e.target_id, e.target_type) t \
          WHERE {POPULATION_SQL} \
          ORDER BY e.id{lock_sql}"
    );
    let rows: Vec<CandidateTuple> = sqlx::query_as(&sql)
        .fetch_all(&mut *conn)
        .await
        .context("reading the world-owned edges with a workflow end")?;
    Ok(rows
        .into_iter()
        .map(
            |(
                id,
                relationship,
                no_writer,
                owner,
                visibility,
                co_owner,
                target_group,
                target_kind,
                endpoints_public,
                refs_ok,
            )| Candidate {
                id,
                relationship,
                no_writer,
                owner,
                visibility,
                co_owner,
                target_group,
                target_kind,
                endpoints_public,
                refs_ok,
            },
        )
        .collect())
}

async fn audit(
    conn: &mut PgConnection,
    event_type: &str,
    operator: Uuid,
    details: Value,
) -> anyhow::Result<Uuid> {
    let (client_addr, _) = SecurityEventRepository::connection_origin_conn(conn).await?;
    let id = Uuid::new_v4();
    let row = SecurityEventRow {
        id,
        event_type: event_type.to_string(),
        agent_id: Some(operator),
        success: Some(true),
        details,
        ip_address: client_addr,
        user_agent: None,
        correlation_id: None,
        created_at: Utc::now(),
    };
    SecurityEventRepository::log_conn(conn, &row)
        .await
        .context("writing the audit row")?;
    Ok(id)
}

fn operator_facts(who: &Operator, operator: Uuid) -> Value {
    json!({
        "agent_id": operator,
        "session_user": who.session_user,
        "os_user": who.os_user,
        "os_user_source": "environment (SUDO_USER, USER, LOGNAME): advisory, settable by \
                           the caller",
        "process_uid": who.process_uid,
        "process_user": who.process_user,
        "login_uid": who.login_uid,
        "login_user": who.login_user,
    })
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Refuse an `--operator` that is not a live registered human operator.
async fn require_live_operator(conn: &mut PgConnection, operator: Uuid) -> anyhow::Result<()> {
    let live: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM human_operators \
                         WHERE agent_id = $1 AND revoked_at IS NULL)",
    )
    .bind(operator)
    .fetch_one(&mut *conn)
    .await?;
    if !live {
        bail!(
            "--operator {operator} is not a live registered human operator; refusing. Nothing \
             was written."
        );
    }
    Ok(())
}

/// What a forward run found and did.
#[derive(Debug, Default)]
pub struct Report {
    pub eligible: usize,
    pub held: usize,
    pub written: u64,
    pub audit_event_id: Option<Uuid>,
}

/// The prior tuple of an edge, as the manifest records it.
fn tuple_json(owner: Uuid, visibility: &str, co_owner: Option<Uuid>) -> Value {
    json!({ "owner_group_id": owner, "visibility": visibility, "co_owner_group_id": co_owner })
}

/// Run the forward act.
///
/// # Errors
/// The operator is not a live registered human operator; under `--apply`, a
/// count other than `--confirm-count`, an existing manifest path, or a failed
/// statement. Nothing is committed then.
pub async fn run(
    conn: &mut PgConnection,
    opts: &Options,
    who: &Operator,
    out: &mut dyn std::io::Write,
) -> anyhow::Result<Report> {
    validate(opts)?;
    require_live_operator(conn, opts.operator).await?;

    let mut tx = conn.begin().await.context("beginning the transaction")?;
    if !opts.apply {
        sqlx::query("SET TRANSACTION READ ONLY")
            .execute(&mut *tx)
            .await
            .context("making the dry run read-only")?;
    }
    let candidates = read_candidates(&mut tx, opts.apply).await?;

    // 413's measure, as its header prints it.
    let mut measure: BTreeMap<(String, bool), usize> = BTreeMap::new();
    let mut eligible: BTreeMap<(String, String, bool), usize> = BTreeMap::new();
    let mut held: BTreeMap<(&'static str, String), usize> = BTreeMap::new();
    let mut to_write: Vec<&Candidate> = Vec::new();
    for c in &candidates {
        *measure
            .entry((c.relationship.clone(), c.no_writer))
            .or_default() += 1;
        match held_reason(c) {
            None => {
                *eligible
                    .entry((
                        c.relationship.clone(),
                        c.target_kind.clone().unwrap_or_default(),
                        c.no_writer,
                    ))
                    .or_default() += 1;
                to_write.push(c);
            }
            Some(reason) => *held.entry((reason, c.relationship.clone())).or_default() += 1,
        }
    }
    for ((rel, no_writer), n) in &measure {
        writeln!(
            out,
            "MEASURE\trelationship={rel}\tno_writer={no_writer}\tedges={n}"
        )?;
    }
    for ((rel, kind, no_writer), n) in &eligible {
        writeln!(
            out,
            "ELIGIBLE\trelationship={rel}\ttarget_kind={kind}\tno_writer={no_writer}\tedges={n}"
        )?;
    }
    for ((reason, rel), n) in &held {
        writeln!(out, "HELD\treason={reason}\trelationship={rel}\tedges={n}")?;
    }
    let report_held: usize = held.values().sum();
    let mut report = Report {
        eligible: to_write.len(),
        held: report_held,
        ..Report::default()
    };
    writeln!(
        out,
        "ELIGIBLE-EDGES\t{}\nHELD-EDGES\t{}",
        report.eligible, report.held
    )?;
    if !opts.apply {
        tx.rollback().await?;
        writeln!(out, "DRY RUN: nothing was written.")?;
        return Ok(report);
    }
    let confirm = opts.confirm_count.expect("validated");
    if confirm != report.eligible {
        tx.rollback().await?;
        bail!(
            "--confirm-count {confirm} is not this run's ELIGIBLE-EDGES {}; refusing. Nothing \
             was written.",
            report.eligible
        );
    }
    if to_write.is_empty() {
        tx.rollback().await?;
        writeln!(
            out,
            "NOTHING TO DO: no edge needs a write; no manifest or audit row."
        )?;
        return Ok(report);
    }

    let path = opts.manifest_out.as_ref().expect("validated");
    let header = json!({
        "manifest": OPERATION,
        "operation": OPERATION,
        "record_format": RECORD_FORMAT,
        "created_at": Utc::now().to_rfc3339(),
        "operator": opts.operator,
        "rule": TARGET_GROUP_SQL,
        "ruling": opts.ruling.trim(),
        "reason": opts.reason.trim(),
    });
    let mut w = Writer::create_new(path, &header)?;
    let records: Vec<Value> = to_write
        .iter()
        .map(|c| {
            let g = c.target_group.expect("eligible rows carry a group");
            json!({
                "edge_id": c.id,
                "relationship": c.relationship,
                "prior": tuple_json(c.owner, &c.visibility, c.co_owner),
                "post": tuple_json(g, &c.visibility, c.co_owner),
            })
        })
        .collect();
    w.append_values(&records)?;

    let ids: Vec<Uuid> = to_write.iter().map(|c| c.id).collect();
    let groups: Vec<Uuid> = to_write
        .iter()
        .map(|c| c.target_group.expect("eligible rows carry a group"))
        .collect();
    let written = sqlx::query(
        "-- VISIBILITY-EXEMPT: WRITE path, on the maintenance connection.\n\
         UPDATE public.edges e SET owner_group_id = u.g \
           FROM unnest($1::uuid[], $2::uuid[]) AS u(id, g) \
          WHERE e.id = u.id \
            AND e.owner_group_id = $3 \
            AND e.visibility = 'public'",
    )
    .bind(&ids)
    .bind(&groups)
    .bind(WORLD)
    .execute(&mut *tx)
    .await
    .context("UPDATE edges")?
    .rows_affected();
    if usize::try_from(written).ok() != Some(ids.len()) {
        bail!(
            "UPDATE edges wrote {written} row(s), {} were locked for it; rolled back",
            ids.len()
        );
    }
    report.written = written;
    let header_line = serde_json::to_string(&header)?;
    let by_relationship: BTreeMap<String, usize> =
        to_write.iter().fold(BTreeMap::new(), |mut m, c| {
            *m.entry(c.relationship.clone()).or_default() += 1;
            m
        });
    report.audit_event_id = Some(
        audit(
            &mut tx,
            EVENT_APPLY,
            opts.operator,
            json!({
                "tool": "epigraph-operator",
                "command": OPERATION,
                "operator": operator_facts(who, opts.operator),
                "ruling": opts.ruling.trim(),
                "reason": opts.reason.trim(),
                "rule": TARGET_GROUP_SQL,
                "counts": {
                    "written": written,
                    "held": report.held,
                    "by_relationship": by_relationship,
                },
                "manifest_path": path.display().to_string(),
                "manifest_header_sha256": sha256_hex(header_line.as_bytes()),
            }),
        )
        .await?,
    );
    tx.commit().await.context("committing")?;
    writeln!(
        out,
        "APPLIED\twritten={written}\tmanifest={}\taudit_row={}",
        path.display(),
        report.audit_event_id.expect("set above")
    )?;
    Ok(report)
}

/// `(owner, visibility, co-owner)` of an edge.
type Tuple = (Uuid, String, Option<Uuid>);

fn parse_tuple(v: &Value) -> anyhow::Result<Tuple> {
    let owner = v
        .get("owner_group_id")
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or_else(|| anyhow!("a tuple lacks owner_group_id: {v}"))?;
    let visibility = v
        .get("visibility")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("a tuple lacks visibility: {v}"))?
        .to_string();
    let co_owner = match v.get("co_owner_group_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(Uuid::parse_str(s).context("co_owner_group_id")?),
        Some(other) => bail!("co_owner_group_id is not a uuid or null: {other}"),
    };
    Ok((owner, visibility, co_owner))
}

/// A manifest of this verb, read back strictly.
pub struct EdgesManifest {
    pub header: Value,
    /// `(edge id, prior, post)`, in file order.
    pub records: Vec<(Uuid, Tuple, Tuple)>,
}

/// Whether the file at `path` is a `reown-workflow-edges` manifest (its first
/// line's `operation`). `false` for anything unreadable.
#[must_use]
pub fn is_manifest_file(path: &Path) -> bool {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|t| t.lines().next().map(str::to_string))
        .and_then(|l| serde_json::from_str::<Value>(&l).ok())
        .is_some_and(|v| v.get("operation").and_then(Value::as_str) == Some(OPERATION))
}

/// # Errors
/// The file cannot be read, a line is malformed, or it is not a current
/// `reown-workflow-edges` manifest.
pub fn read_manifest(path: &Path) -> anyhow::Result<EdgesManifest> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut header: Option<Value> = None;
    let mut records = Vec::new();
    let mut seen = BTreeSet::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let at = || format!("{}:{}", path.display(), n + 1);
        let v: Value = serde_json::from_str(line).with_context(|| format!("{}: not JSON", at()))?;
        if v.get("manifest").is_some() {
            if header.is_some() {
                bail!("{}: a second header", at());
            }
            header = Some(v);
            continue;
        }
        let id = v
            .get("edge_id")
            .and_then(Value::as_str)
            .and_then(|s| Uuid::parse_str(s).ok())
            .ok_or_else(|| anyhow!("{}: no edge_id", at()))?;
        if !seen.insert(id) {
            bail!("{}: edge {id} is recorded twice", at());
        }
        let prior = parse_tuple(
            v.get("prior")
                .ok_or_else(|| anyhow!("{}: no prior", at()))?,
        )
        .with_context(at)?;
        let post = parse_tuple(v.get("post").ok_or_else(|| anyhow!("{}: no post", at()))?)
            .with_context(at)?;
        records.push((id, prior, post));
    }
    let header = header.ok_or_else(|| anyhow!("{} has no header line", path.display()))?;
    if header.get("operation").and_then(Value::as_str) != Some(OPERATION)
        || header.get("record_format").and_then(Value::as_str) != Some(RECORD_FORMAT)
    {
        bail!(
            "{} is not a {RECORD_FORMAT} manifest; refusing",
            path.display()
        );
    }
    Ok(EdgesManifest { header, records })
}

/// What a reversal found and did.
#[derive(Debug, Default)]
pub struct ReverseReport {
    pub restored: usize,
    pub already: usize,
    pub held: usize,
    pub missing: usize,
    pub audit_event_id: Option<Uuid>,
}

/// Reverse one manifest (dry run unless `apply`).
///
/// # Errors
/// The manifest is not a current one, `operator` is not a live registered
/// human operator, a statement fails, or (under `--apply`) the reason is
/// blank. Nothing is committed then.
pub async fn reverse(
    conn: &mut PgConnection,
    path: &Path,
    operator: Uuid,
    apply: bool,
    reason: &str,
    who: &Operator,
    out: &mut dyn std::io::Write,
) -> anyhow::Result<ReverseReport> {
    if apply && reason.trim().is_empty() {
        bail!("reverse-workflow-edges --apply requires a non-empty --reason (recorded in the audit row)");
    }
    let m = read_manifest(path)?;
    let original_operator = m.header.get("operator").cloned().unwrap_or(Value::Null);
    require_live_operator(conn, operator).await?;
    let ids: Vec<Uuid> = m.records.iter().map(|r| r.0).collect();
    let mut tx = conn.begin().await.context("beginning the transaction")?;
    let current: BTreeMap<Uuid, Tuple> = sqlx::query_as::<_, (Uuid, Uuid, String, Option<Uuid>)>(
        "-- VISIBILITY-EXEMPT: maintenance connection (operator verb).\n\
         SELECT id, owner_group_id, visibility::text, co_owner_group_id FROM public.edges \
          WHERE id = ANY($1) ORDER BY id FOR UPDATE",
    )
    .bind(&ids)
    .fetch_all(&mut *tx)
    .await
    .context("locking the recorded edges")?
    .into_iter()
    .map(|(id, g, v, co)| (id, (g, v, co)))
    .collect();
    let mut report = ReverseReport::default();
    let mut writes: Vec<(Uuid, Tuple, Tuple)> = Vec::new();
    for (id, prior, post) in &m.records {
        let Some(cur) = current.get(id) else {
            writeln!(out, "MISSING\tedge={id}")?;
            report.missing += 1;
            continue;
        };
        if cur == post {
            writeln!(out, "RESTORE\tedge={id}")?;
            writes.push((*id, post.clone(), prior.clone()));
            report.restored += 1;
        } else if cur == prior {
            writeln!(out, "ALREADY\tedge={id}\t(at its recorded prior state)")?;
            report.already += 1;
        } else {
            writeln!(
                out,
                "HELD\tedge={id}\t(changed since the run: neither its recorded post nor its \
                 prior state)"
            )?;
            report.held += 1;
        }
    }
    for (id, post, prior) in &writes {
        let n = sqlx::query(
            "-- VISIBILITY-EXEMPT: WRITE path, on the maintenance connection.\n\
             UPDATE public.edges \
                SET owner_group_id = $5, visibility = $6, co_owner_group_id = $7 \
              WHERE id = $1 AND owner_group_id = $2 AND visibility::text = $3 \
                AND co_owner_group_id IS NOT DISTINCT FROM $4",
        )
        .bind(id)
        .bind(post.0)
        .bind(&post.1)
        .bind(post.2)
        .bind(prior.0)
        .bind(&prior.1)
        .bind(prior.2)
        .execute(&mut *tx)
        .await
        .with_context(|| format!("restoring edge {id}"))?
        .rows_affected();
        if n != 1 {
            bail!("restoring edge {id} wrote {n} rows; rolled back");
        }
    }
    writeln!(
        out,
        "RESTORE-COUNT\t{}\nALREADY-COUNT\t{}\nHELD-COUNT\t{}\nMISSING-COUNT\t{}",
        report.restored, report.already, report.held, report.missing
    )?;
    if !apply {
        tx.rollback().await?;
        writeln!(out, "DRY RUN: nothing was written.")?;
        return Ok(report);
    }
    if writes.is_empty() {
        tx.rollback().await?;
        writeln!(out, "NOTHING TO DO: no recorded edge is at its post state.")?;
        return Ok(report);
    }
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    report.audit_event_id = Some(
        audit(
            &mut tx,
            EVENT_REVERSE,
            operator,
            json!({
                "tool": "epigraph-operator",
                "command": "reverse-workflow-edges",
                "operator": operator_facts(who, operator),
                "original_operator": original_operator,
                "reason": reason.trim(),
                "manifest_path": path.display().to_string(),
                "manifest_sha256": sha256_hex(&bytes),
                "counts": {
                    "restored": report.restored,
                    "already": report.already,
                    "held": report.held,
                    "missing": report.missing,
                },
            }),
        )
        .await?,
    );
    tx.commit().await.context("committing")?;
    writeln!(
        out,
        "APPLIED\trestored={}\taudit_row={}",
        report.restored,
        report.audit_event_id.expect("set above")
    )?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cand(kind: Option<&str>, public: bool, refs: bool) -> Candidate {
        Candidate {
            id: Uuid::nil(),
            relationship: "executes".into(),
            no_writer: true,
            owner: WORLD,
            visibility: "public".into(),
            co_owner: None,
            target_group: kind.map(|_| Uuid::new_v4()),
            target_kind: kind.map(str::to_string),
            endpoints_public: public,
            refs_ok: refs,
        }
    }

    #[test]
    fn only_a_resolvable_both_public_edge_of_a_real_group_is_reowned() {
        for k in ["personal", "team", "community"] {
            assert_eq!(held_reason(&cand(Some(k), true, true)), None, "{k}");
        }
        assert_eq!(
            held_reason(&cand(Some("world"), true, true)),
            Some("workflow_group_world_or_seed")
        );
        assert_eq!(
            held_reason(&cand(Some("seed"), true, true)),
            Some("workflow_group_world_or_seed")
        );
        assert_eq!(
            held_reason(&cand(None, true, true)),
            Some("workflow_group_missing")
        );
        assert_eq!(
            held_reason(&cand(Some("team"), false, true)),
            Some("endpoint_not_public")
        );
        assert_eq!(
            held_reason(&cand(Some("team"), true, false)),
            Some("dangling_endpoint")
        );
    }

    #[test]
    fn a_tuple_round_trips_through_the_manifest_shape() {
        let g = Uuid::new_v4();
        let co = Uuid::new_v4();
        for t in [
            (g, "public".to_string(), None),
            (g, "group".to_string(), Some(co)),
        ] {
            let v = tuple_json(t.0, &t.1, t.2);
            assert_eq!(parse_tuple(&v).unwrap(), t);
        }
        assert!(parse_tuple(&json!({"visibility": "public"})).is_err());
    }
}
