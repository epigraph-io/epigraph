//! `scope-authors`: give a GROUP the public author nodes that only its own
//! rows name, and `reverse-scope-authors`, its reversal from the run's
//! manifest (backlog 34864fb5).
//!
//! Since migration 405 a team or private ingest writes its authors as nodes of
//! its group. Nodes that older ingests of such a document made are public.
//!
//! # Which nodes
//!
//! The candidates are the public, name-derived (`seed-derived`) nodes with an
//! `authored` edge onto a paper or a workflow of the group. Each is NARROWED,
//! or LEFT as it is with the reason printed:
//!
//! * it is a principal (`epigraph_agent_principal_reason`, migration 475), or
//!   an organization;
//! * something outside the group names it
//!   (`epigraph_agent_foreign_references`): a node that two groups use, or a
//!   public row, stays public. An operator decides about those one by one;
//! * the ingest recorded it as two authors (two ORCIDs, or two names), or it
//!   has no name;
//! * the ingest recorded nothing (an older one), and its key is not the one its
//!   name gives: it may be known by an ORCID, and a name must never find it;
//! * the group already has its own node for that author, or an earlier
//!   candidate of the run is that author.
//!
//! The first two are the rules of 475's guard (`AGN01`, `AGN02`), which reads
//! them again at the write.
//!
//! # What `--apply` does
//!
//! In ONE transaction, at most `--limit` nodes, holding the advisory lock
//! [`LOCK_NAME`], the ingest's own lock on each author, and `edges` against
//! writers (an edge written meanwhile would read the node as public). Under
//! those locks the chosen nodes are read again; a node that no longer
//! qualifies refuses the run. Each node then gets:
//!
//! * `scope_group_id`, the group;
//! * `scoped_name_key`, the key the group's next ingest of that author looks
//!   under (`epigraph_service::ingest::GroupAuthor`), so it finds the node;
//! * a random `public_key` in place of the one derived from its name, as a
//!   node the group's own ingest creates has. No secret is kept: the node
//!   stays `seed-derived`, an identifier and never a signer.
//!
//! 475's trigger re-meets the node's edges in the same statement.
//!
//! Run it while no ingest is in flight: an ingest that found a node public
//! before the run committed still credits it, and the edge it then writes is
//! met with the node's group (so it shows no more than it should, and an author
//! is missing from that document for everybody else).
//!
//! It suits a group whose workflows are ingested again only once the workflow
//! ingest looks under `scoped_name_key` too. One that looks authors up by
//! public key alone makes a new public node for a narrowed author, and a later
//! run leaves that one: the group has its node.
//!
//! The manifest is written and synced before the commit. It holds the
//! name-derived keys the nodes had, so it is PRIVATE to the group: it is
//! created readable by its owner only, and no display name is printed or
//! recorded anywhere.
//!
//! # The reversal
//!
//! `reverse-scope-authors` makes each recorded node public again under its old
//! key, only while it is as the run left it, and only while no other row holds
//! that key; any other node is KEPT and counted (exit 3). An edge the run
//! narrowed stays narrow: it lies on a row of the group, which is what its
//! tenancy now says. The manifest has its old tenancy.

use anyhow::{anyhow, bail, Context};
use chrono::Utc;
use epigraph_db::{
    IngestAuthorRepository, AUTHOR_NAME_FIELD, AUTHOR_ORCID_FIELD, INGEST_WRITTEN_PROPERTY,
};
use epigraph_service::ingest::GroupAuthor;
use serde_json::{json, Value};
use sqlx::{Connection, PgConnection, Row};
use std::collections::{BTreeMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// The manifest's `manifest` key.
pub const OPERATION: &str = "scope-authors";
/// The manifest format version this build writes and reads.
pub const VERSION: i64 = 1;
/// `security_events.event_type` of an applied run.
pub const EVENT_APPLY: &str = "author.scope";
/// `security_events.event_type` of an applied reversal.
pub const EVENT_REVERSE: &str = "author.scope_reverse";
/// The session advisory lock an applied run or reversal holds throughout.
pub const LOCK_NAME: &str = "epigraph-operator:scope-authors";

/// The run's options.
#[derive(Debug, Clone)]
pub struct Options {
    pub group: Uuid,
    /// The most nodes one run narrows (it holds `edges` against writers).
    pub limit: u32,
    pub apply: bool,
    pub confirm_count: Option<u64>,
    pub manifest_out: Option<PathBuf>,
    pub reason: String,
    pub lock_timeout: String,
}

/// Refuse a bad option set before any connection.
///
/// # Errors
/// `--limit 0`; under `--apply`, no `--confirm-count`, `--manifest-out` or
/// `--reason`, or a manifest path that exists.
pub fn validate(o: &Options) -> anyhow::Result<()> {
    if o.limit == 0 {
        bail!("--limit must be at least 1");
    }
    if o.apply {
        if o.confirm_count.is_none() {
            bail!("--apply needs --confirm-count <the dry run's to_narrow>");
        }
        let Some(path) = &o.manifest_out else {
            bail!("--apply needs --manifest-out <a new file>");
        };
        if path.exists() {
            bail!(
                "--manifest-out {} exists; a manifest is never overwritten",
                path.display()
            );
        }
        if o.reason.trim().is_empty() {
            bail!("--apply needs --reason <text>");
        }
    }
    Ok(())
}

/// A node the run narrows.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Ready {
    id: Uuid,
    author: GroupAuthor,
    public_key: Vec<u8>,
}

/// What a set of candidates comes to.
#[derive(Debug, Default)]
struct Plan {
    ready: Vec<Ready>,
    /// Left public, and why.
    left: Vec<(Uuid, String)>,
}

/// The public author nodes on `group`'s papers and workflows, by id.
async fn candidates(conn: &mut PgConnection, group: Uuid) -> anyhow::Result<Vec<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT DISTINCT a.id \
           FROM (SELECT p.id, 'paper' AS kind FROM public.papers p \
                  WHERE p.visibility = 'group' AND p.owner_group_id = $1 \
                 UNION ALL \
                 SELECT w.id, 'workflow' FROM public.workflows w \
                  WHERE w.visibility = 'group' AND w.owner_group_id = $1) own \
           JOIN public.edges e ON e.target_id = own.id AND e.target_type = own.kind \
                              AND e.source_type = 'agent' \
                              AND lower(e.relationship) = 'authored' \
           JOIN public.agents a ON a.id = e.source_id \
          WHERE a.scope_group_id IS NULL AND a.key_kind = 'seed-derived' \
          ORDER BY a.id",
    )
    .bind(group)
    .fetch_all(&mut *conn)
    .await?)
}

/// Decide each of `ids` for `group`, in id order.
async fn classify(conn: &mut PgConnection, group: Uuid, ids: &[Uuid]) -> anyhow::Result<Plan> {
    let recorded = |field: &str| {
        format!(
            "ARRAY(SELECT DISTINCT e.properties -> '{INGEST_WRITTEN_PROPERTY}' ->> '{field}' \
                     FROM public.edges e \
                    WHERE e.source_id = a.id AND e.source_type = 'agent' \
                      AND e.relationship = 'authored' \
                      AND e.properties -> '{INGEST_WRITTEN_PROPERTY}' ->> '{field}' IS NOT NULL)"
        )
    };
    let rows = sqlx::query(&format!(
        "SELECT a.id, a.display_name, a.public_key, a.scope_group_id, \
                (a.display_name LIKE 'org:%' \
                 OR COALESCE(a.labels @> ARRAY['organization']::text[], false)) \
                    IS TRUE AS organization, \
                public.epigraph_agent_principal_reason(a.id) AS principal, \
                public.epigraph_agent_foreign_references(a.id, $1) AS outside, \
                {} AS orcids, {} AS names \
           FROM public.agents a WHERE a.id = ANY($2) ORDER BY a.id",
        recorded(AUTHOR_ORCID_FIELD),
        recorded(AUTHOR_NAME_FIELD),
    ))
    .bind(group)
    .bind(ids)
    .fetch_all(&mut *conn)
    .await?;
    let mut plan = Plan::default();
    let mut taken = HashSet::new();
    for row in rows {
        let id: Uuid = row.try_get("id")?;
        let orcids: Vec<String> = row.try_get("orcids")?;
        let names: Vec<String> = row.try_get("names")?;
        let outside: i64 = row.try_get("outside")?;
        let display: Option<String> = row.try_get("display_name")?;
        let name = names.first().cloned().or(display).unwrap_or_default();
        let public_key: Vec<u8> = row.try_get("public_key")?;
        // Nothing says who the node is but its key.
        let unexplained = orcids.is_empty()
            && names.is_empty()
            && public_key != epigraph_crypto::did_key::did_key_for_author(None, &name).1;
        let author = GroupAuthor::new(&name, orcids.first().map(String::as_str));
        let why = if row.try_get::<Option<Uuid>, _>("scope_group_id")?.is_some() {
            Some("it is a group's node already".to_string())
        } else if let Some(p) = row.try_get::<Option<String>, _>("principal")? {
            Some(format!("it is a principal ({p})"))
        } else if row.try_get("organization")? {
            Some("it is an organization".to_string())
        } else if outside > 0 {
            Some(format!(
                "{outside} edge(s) or row(s) outside the group name it"
            ))
        } else if orcids.len() > 1 {
            Some(format!("it is recorded under {} ORCIDs", orcids.len()))
        } else if orcids.is_empty() && names.len() > 1 {
            Some(format!("it is recorded under {} names", names.len()))
        } else if orcids.is_empty() && name.trim().is_empty() {
            Some("it has no name".to_string())
        } else if unexplained {
            Some("its key is not its name's, and no record says who it is".to_string())
        } else if let Some(own) = author.node_in(conn, group).await? {
            Some(format!("the group already has node {own} for this author"))
        } else if !taken.insert(author.key()) {
            Some("an earlier node of this list is the same author".to_string())
        } else {
            None
        };
        match why {
            Some(why) => plan.left.push((id, why)),
            None => plan.ready.push(Ready {
                id,
                author,
                public_key,
            }),
        }
    }
    Ok(plan)
}

/// The group exists and is one that owns rows.
async fn check_group(conn: &mut PgConnection, group: Uuid) -> anyhow::Result<()> {
    let kind: Option<String> =
        sqlx::query_scalar("SELECT kind::text FROM public.groups WHERE id = $1")
            .bind(group)
            .fetch_optional(&mut *conn)
            .await?;
    match kind.as_deref() {
        None => bail!("no group {group} (--group); nothing was done"),
        Some(k @ ("world" | "seed")) => {
            bail!("group {group} is the {k} group, which keeps no authors; nothing was done")
        }
        Some(_) => Ok(()),
    }
}

/// What a run did.
#[derive(Debug, Default, Clone, Copy)]
pub struct Report {
    /// The nodes this run narrows: `--confirm-count`.
    pub to_narrow: u64,
    /// Nodes that qualify and wait for another run (`--limit`).
    pub waiting: u64,
    pub left: u64,
    pub narrowed: u64,
    pub edges_narrowed: u64,
}

fn describe(plan: &Plan, chosen: usize, out: &mut impl Write) -> anyhow::Result<Report> {
    for (id, why) in &plan.left {
        writeln!(out, "LEFT: node {id}: {why}")?;
    }
    for r in &plan.ready[..chosen] {
        writeln!(out, "narrow: node {}", r.id)?;
    }
    let r = Report {
        to_narrow: chosen as u64,
        waiting: (plan.ready.len() - chosen) as u64,
        left: plan.left.len() as u64,
        ..Report::default()
    };
    writeln!(
        out,
        "to_narrow: {} node(s); {} more qualify and wait for another run (--limit); {} left \
         public",
        r.to_narrow, r.waiting, r.left
    )?;
    Ok(r)
}

async fn try_lock(conn: &mut PgConnection) -> anyhow::Result<()> {
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock(hashtextextended($1, 0))")
        .bind(LOCK_NAME)
        .fetch_one(&mut *conn)
        .await?;
    if !locked {
        bail!("refusing: another scope-authors run holds `{LOCK_NAME}`; nothing was written");
    }
    Ok(())
}

async fn unlock(conn: &mut PgConnection) {
    let _ = sqlx::query("SELECT pg_advisory_unlock(hashtextextended($1, 0))")
        .bind(LOCK_NAME)
        .execute(&mut *conn)
        .await;
}

fn manifest_line(file: &mut File, v: &Value) -> anyhow::Result<()> {
    let mut s = serde_json::to_string(v)?;
    s.push('\n');
    file.write_all(s.as_bytes())?;
    Ok(())
}

/// Plan, and under `--apply` narrow (see the module doc).
///
/// # Errors
/// A refusal (nothing is written), or a statement that fails (the run's one
/// transaction rolls back).
pub async fn run(
    conn: &mut PgConnection,
    o: &Options,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<Report> {
    if !o.apply {
        let mut tx = conn.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await?;
        check_group(&mut tx, o.group).await?;
        let ids = candidates(&mut tx, o.group).await?;
        let plan = classify(&mut tx, o.group, &ids).await?;
        tx.rollback().await?;
        let r = describe(&plan, plan.ready.len().min(o.limit as usize), out)?;
        writeln!(
            out,
            "DRY RUN: read-only; nothing was written. --apply --confirm-count {} \
             --manifest-out <new file> --reason <text> narrows the nodes listed.",
            r.to_narrow
        )?;
        return Ok(r);
    }
    try_lock(conn).await?;
    let result = apply(conn, o, session_user, out).await;
    unlock(conn).await;
    result
}

type Tuple = (String, Uuid, Option<Uuid>);

/// The tenancy of every edge on `nodes`, by edge id.
async fn edge_tuples(
    conn: &mut PgConnection,
    nodes: &[Uuid],
) -> anyhow::Result<BTreeMap<Uuid, Tuple>> {
    let rows: Vec<(Uuid, String, Uuid, Option<Uuid>)> = sqlx::query_as(
        "SELECT e.id, e.visibility::text, e.owner_group_id, e.co_owner_group_id \
           FROM public.edges e WHERE e.source_type = 'agent' AND e.source_id = ANY($1) \
         UNION \
         SELECT e.id, e.visibility::text, e.owner_group_id, e.co_owner_group_id \
           FROM public.edges e WHERE e.target_type = 'agent' AND e.target_id = ANY($1)",
    )
    .bind(nodes)
    .fetch_all(&mut *conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, v, g, co)| (id, (v, g, co)))
        .collect())
}

async fn apply(
    conn: &mut PgConnection,
    o: &Options,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<Report> {
    let mut tx = conn.begin().await?;
    // Each statement below must see what committed before it got its lock.
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(&o.lock_timeout)
        .execute(&mut *tx)
        .await?;
    check_group(&mut tx, o.group).await?;
    let ids = candidates(&mut tx, o.group).await?;
    let mut plan = classify(&mut tx, o.group, &ids).await?;
    let chosen = plan.ready.len().min(o.limit as usize);
    let mut r = describe(&plan, chosen, out)?;
    let confirm = o.confirm_count.ok_or_else(|| anyhow!("validated"))?;
    if confirm != r.to_narrow {
        bail!(
            "refusing --apply: --confirm-count {confirm} is not the plan's to_narrow {}; re-run \
             the dry run. Nothing was written",
            r.to_narrow
        );
    }
    if chosen == 0 {
        bail!("refusing --apply: there is no node to narrow; nothing was written");
    }
    plan.ready.truncate(chosen);
    let ready = plan.ready;
    let ids: Vec<Uuid> = ready.iter().map(|n| n.id).collect();

    let locks: Vec<String> = ready.iter().flat_map(|n| n.author.locks(o.group)).collect();
    IngestAuthorRepository::lock_identities_conn(&mut tx, &locks).await?;
    sqlx::query("LOCK TABLE public.edges IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await
        .context("locking edges against writers; nothing was written")?;
    sqlx::query("SELECT 1 FROM public.agents WHERE id = ANY($1) ORDER BY id FOR UPDATE")
        .bind(&ids)
        .execute(&mut *tx)
        .await?;
    if classify(&mut tx, o.group, &ids).await?.ready != ready {
        bail!(
            "refusing --apply: a node changed while the run took its locks; re-run the dry run. \
             Nothing was written"
        );
    }

    let path = o
        .manifest_out
        .as_ref()
        .ok_or_else(|| anyhow!("validated"))?;
    sqlx::query(
        "INSERT INTO public.security_events (event_type, agent_id, success, details) \
         VALUES ($1, NULL, true, $2)",
    )
    .bind(EVENT_APPLY)
    .bind(json!({
        "reason": o.reason,
        "session_user": session_user,
        "group": o.group,
        "nodes": ids,
        "confirm_count": confirm,
        "manifest": path.display().to_string(),
    }))
    .execute(&mut *tx)
    .await?;

    let before = edge_tuples(&mut tx, &ids).await?;
    let mut lines = Vec::new();
    for n in &ready {
        let public_key = epigraph_crypto::AgentSigner::generate().public_key();
        let key = n.author.key();
        let done = sqlx::query(
            "UPDATE public.agents \
                SET scope_group_id = $2, scoped_name_key = $3, public_key = $4 \
              WHERE id = $1 AND scope_group_id IS NULL AND public_key = $5",
        )
        .bind(n.id)
        .bind(o.group)
        .bind(key.as_slice())
        .bind(public_key.as_slice())
        .bind(&n.public_key)
        .execute(&mut *tx)
        .await
        .with_context(|| format!("narrowing node {}", n.id))?
        .rows_affected();
        if done != 1 {
            bail!(
                "node {} was not narrowed ({done} rows); rolled back, nothing was written",
                n.id
            );
        }
        r.narrowed += 1;
        lines.push(json!({
            "node": n.id,
            "scoped_name_key": hex::encode(key),
            "public_key": hex::encode(public_key),
            "old_public_key": hex::encode(&n.public_key),
        }));
    }
    let tuple = |(v, g, co): &Tuple| json!({ "visibility": v, "owner": g, "co_owner": co });
    for (id, now) in edge_tuples(&mut tx, &ids).await? {
        let was = before
            .get(&id)
            .ok_or_else(|| anyhow!("edge {id} appeared under the lock; rolled back"))?;
        if *was != now {
            r.edges_narrowed += 1;
            lines.push(json!({ "edge": id, "was": tuple(was), "now": tuple(&now) }));
        }
    }

    // Created only now, after every refusal above (a refused run leaves no
    // manifest, so a retry may name the same path), and durable BEFORE the
    // commit. A failure here drops `tx`, which rolls the run back.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("creating manifest {}", path.display()))?;
    manifest_line(
        &mut file,
        &json!({
            "manifest": OPERATION,
            "version": VERSION,
            "created_at": Utc::now().to_rfc3339(),
            "session_user": session_user,
            "reason": o.reason,
            "group": o.group,
            "confirm_count": confirm,
        }),
    )?;
    for l in &lines {
        manifest_line(&mut file, l)?;
    }
    file.sync_all()?;
    tx.commit().await?;
    manifest_line(&mut file, &json!({ "committed": true }))?;
    file.sync_all()?;
    writeln!(
        out,
        "APPLIED: {} node(s) given to group {}; {} edge(s) narrowed with them; manifest {} \
         (private: keep it as the group's own data)",
        r.narrowed,
        o.group,
        r.edges_narrowed,
        path.display()
    )?;
    Ok(r)
}

/// What a reversal did.
#[derive(Debug, Default, Clone, Copy)]
pub struct ReverseReport {
    pub recorded: u64,
    pub restored: u64,
    /// Not as the run left it, or its old key is another row's now.
    pub kept: u64,
    /// Edges the run narrowed; no reversal widens them.
    pub edges_left_narrow: u64,
}

impl ReverseReport {
    /// 3 when a recorded node was kept, else 0. The edges do not count: no run
    /// widens them.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        if self.kept > 0 {
            3
        } else {
            0
        }
    }
}

#[derive(Debug)]
struct NodeLine {
    node: Uuid,
    scoped_name_key: Vec<u8>,
    public_key: Vec<u8>,
    old_public_key: Vec<u8>,
}

#[derive(Debug)]
struct Manifest {
    group: Uuid,
    nodes: Vec<NodeLine>,
    edges: u64,
}

fn read_manifest(path: &Path) -> anyhow::Result<Manifest> {
    let file = File::open(path).with_context(|| format!("reading {}", path.display()))?;
    let mut lines = BufReader::new(file).lines();
    let header: Value = serde_json::from_str(
        &lines
            .next()
            .ok_or_else(|| anyhow!("{} is empty", path.display()))??,
    )?;
    if header.get("manifest").and_then(Value::as_str) != Some(OPERATION)
        || header.get("version").and_then(Value::as_i64) != Some(VERSION)
    {
        bail!(
            "{} is not a version {VERSION} {OPERATION} manifest; nothing was done",
            path.display()
        );
    }
    let text = |v: &Value, k: &str| -> anyhow::Result<String> {
        Ok(v.get(k)
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("manifest line without {k}"))?
            .to_string())
    };
    let mut m = Manifest {
        group: text(&header, "group")?.parse()?,
        nodes: Vec::new(),
        edges: 0,
    };
    for line in lines {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(&line)?;
        if v.get("node").is_some() {
            m.nodes.push(NodeLine {
                node: text(&v, "node")?.parse()?,
                scoped_name_key: hex::decode(text(&v, "scoped_name_key")?)?,
                public_key: hex::decode(text(&v, "public_key")?)?,
                old_public_key: hex::decode(text(&v, "old_public_key")?)?,
            });
        } else if v.get("edge").is_some() {
            m.edges += 1;
        }
    }
    if m.nodes.is_empty() {
        bail!(
            "{} records no node; it is not a complete manifest",
            path.display()
        );
    }
    Ok(m)
}

/// Undo a run from its manifest (see the module doc).
///
/// # Errors
/// The manifest cannot be read or is not this operation's; the lock is held; a
/// statement fails (the reversal's one transaction rolls back).
pub async fn reverse(
    conn: &mut PgConnection,
    manifest: &Path,
    apply: bool,
    lock_timeout: &str,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<ReverseReport> {
    let m = read_manifest(manifest)?;
    if apply {
        try_lock(conn).await?;
    }
    let result = reverse_inner(conn, &m, manifest, apply, lock_timeout, session_user, out).await;
    if apply {
        unlock(conn).await;
    }
    result
}

async fn reverse_inner(
    conn: &mut PgConnection,
    m: &Manifest,
    manifest: &Path,
    apply: bool,
    lock_timeout: &str,
    session_user: &str,
    out: &mut impl Write,
) -> anyhow::Result<ReverseReport> {
    let mut r = ReverseReport {
        recorded: m.nodes.len() as u64,
        edges_left_narrow: m.edges,
        ..ReverseReport::default()
    };
    let mut tx = conn.begin().await?;
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(lock_timeout)
        .execute(&mut *tx)
        .await?;
    let mut restored = Vec::new();
    for n in &m.nodes {
        let done = sqlx::query(
            "UPDATE public.agents a \
                SET scope_group_id = NULL, scoped_name_key = NULL, public_key = $5 \
              WHERE a.id = $1 AND a.scope_group_id = $2 AND a.scoped_name_key = $3 \
                AND a.public_key = $4 \
                AND NOT EXISTS (SELECT 1 FROM public.agents k \
                                 WHERE k.public_key = $5 AND k.id <> a.id)",
        )
        .bind(n.node)
        .bind(m.group)
        .bind(&n.scoped_name_key)
        .bind(&n.public_key)
        .bind(&n.old_public_key)
        .execute(&mut *tx)
        .await
        .with_context(|| format!("restoring node {}", n.node))?
        .rows_affected();
        if done == 1 {
            r.restored += 1;
            restored.push(n.node);
        } else {
            r.kept += 1;
            writeln!(
                out,
                "KEPT: node {}: it changed since the run, or another node holds its old key",
                n.node
            )?;
        }
    }
    if apply {
        sqlx::query(
            "INSERT INTO public.security_events (event_type, agent_id, success, details) \
             VALUES ($1, NULL, true, $2)",
        )
        .bind(EVENT_REVERSE)
        .bind(json!({
            "session_user": session_user,
            "group": m.group,
            "nodes": restored,
            "kept": r.kept,
            "manifest": manifest.display().to_string(),
        }))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    } else {
        tx.rollback().await?;
    }
    writeln!(
        out,
        "{}: {} of {} recorded node(s) made public again; {} kept; {} edge(s) the run narrowed \
         stay narrow",
        if apply {
            "REVERSED"
        } else {
            "DRY RUN (rolled back)"
        },
        r.restored,
        r.recorded,
        r.kept,
        r.edges_left_narrow
    )?;
    Ok(r)
}
