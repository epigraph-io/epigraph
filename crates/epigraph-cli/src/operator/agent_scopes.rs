//! `agent-scopes list|grant|revoke|handover|seed|reverse`: the operator verbs over
//! migration 356's declared per-agent write scopes (backlog 4331effc, the
//! operator CLI step of the f8cde19f scope model).
//!
//! # What the record is
//!
//! `agent_scopes` holds one row per declared (agent, group, action class),
//! with a validity window, append-only; a revoke is recorded on the row and
//! is final. Only a maintenance session writes it, through the two definers
//! `epigraph_agent_scope_grant` / `epigraph_agent_scope_revoke`, and the
//! table's own AFTER trigger writes one `platform.agent_scope_granted` /
//! `platform.agent_scope_revoked` `security_events` row per grant and per
//! revoke. This module adds no rule of its own to the record: every write
//! goes through those definers, and their guard (AGS02) and the unique index
//! `agent_scopes_one_unrevoked` decide.
//!
//! # The verbs
//!
//! * `list --agent A` (read-only): the agent's declared rows side by side
//!   with its EFFECTIVE door grants today, its live memberships
//!   (`epigraph_live_memberships`, which a maintenance session may ask about
//!   any agent). Per group: the role, the classes that role implies
//!   ([`classes_for_role`]), the live declared classes, and what is missing
//!   or declared beyond the role.
//! * `grant --agent A --group G --class C...` and `revoke --scope S...`: one
//!   definer call per row.
//! * `handover --from-attachment A --to-attachment B`: move every un-revoked
//!   scope riding role attachment A to B, a live attachment of the same role
//!   held by another agent. Each is revoked and granted again on B (same
//!   group, class and window end, never back-dated); an ended one is only
//!   revoked. A key the new identity already holds live on B is PRESENT (the
//!   old row is only revoked); held any other way it is HELD, and nothing at
//!   all is written. Neither a detach nor a registration moves a scope: this
//!   verb is the explicit act, for a new role holder's identity and for the
//!   succession copy a re-registered identity receives alike.
//! * `seed --from-memberships`: declare, for every ELIGIBLE agent, exactly
//!   the classes its live memberships imply today, so arming the scope doors
//!   starts at today's effective grants and any narrowing is a later,
//!   reviewed step. Eligible means an agent with an ACTIVE OAuth client
//!   (`oauth_clients.status = 'active'`, any client type) or a LIVE operator
//!   link: an un-retired `operator_links` row whose operator is still a live
//!   human operator (`epigraph_is_human_operator`; the same "live link" 346's
//!   operator arm admits). An agent whose only clients are revoked,
//!   suspended or pending, and with no live link, is not seeded.
//!   A registered human operator is skipped and counted (`SKIPPED-HUMAN`):
//!   every version of the scope guard refuses it. Whether any OTHER agent is
//!   "a human or a role node" is the LIVE guard's call, not this module's:
//!   356 also reads `agents.agent_type` 'human' / 'role' (which 001 defaults
//!   to 'human'), and 370 reads only `human_operators` and
//!   `platform_roles.role_node_id`. So an agent either guard could treat that
//!   way (its `agent_type` is 'human' / 'role', or it is a catalogued role
//!   node) is PROBED: its first grant runs under a savepoint, and the guard's
//!   "is a human or a role node" refusal (AGS02, 55000) rolls back to it and
//!   skips the agent (`SKIPPED-GUARD`); any other refusal aborts the run.
//!   Every count the seed prints, confirms and records is of what the guard
//!   admitted, after the probes.
//!   Per (agent, group) the STRONGEST live role decides (a group can come
//!   back as a direct row and a role-derived row): `writer` ->
//!   [`WRITER_CLASSES`], `admin` -> [`ADMIN_CLASSES`], `reader` -> nothing.
//!   A key that already has an un-revoked row (live, not yet open, or
//!   EXPIRED: the unique index ignores the window) is skipped and counted.
//!   The report gives per-role and per-group-kind counts.
//! * `reverse --manifest F`: undo an applied run (see below).
//!
//! # Dry run, apply, manifest
//!
//! Every writing verb is a DRY RUN unless `--apply`: the same definer calls
//! run in one transaction that is rolled back (so a refusal surfaces), and no
//! manifest is written. `--apply` needs `--manifest-out F` (a new file),
//! which is written and fsynced BEFORE the commit; `seed --apply` also needs
//! `--confirm-count N`, the dry run's row count repeated back. A manifest is
//! a JSONL file: a header (`kind` = [`MANIFEST_KIND`]) and one [`Line`] per
//! row granted (`op` = `granted`) or revoked (`op` = `revoked`).
//!
//! `reverse --manifest F` inverts each line, last first: a `granted` line is
//! revoked (ALREADY when it is revoked already, MISSING when no such scope
//! exists: a manifest whose run did not commit); a `revoked` line is granted
//! again as a NEW row from now (a scope is never back-dated), with its window
//! end and role attachment, and HELD (exit 3) when its window has ended, its
//! key has an un-revoked row again, or its role attachment is no longer
//! live. An applied reverse writes its own manifest of the same shape, so it
//! can be reversed in turn.
//!
//! Each row's reason is readable by the scoped agent through its own audit
//! rows (356 section 2): write `--reason` as the agent may read it. `seed`
//! appends a class-level suffix naming the membership role it came from.

use super::client_scope::Operator;
use super::manifest::Writer;
use anyhow::{bail, Context};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{Acquire, PgConnection};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// 356's closed set of action classes (`agent_scopes_action_class_known`).
pub const CLASSES: [&str; 6] = [
    "claim_write",
    "evidence_write",
    "edge_write",
    "label_write",
    "share_publicize",
    "group_admin",
];

/// What a live `writer` membership admits today, as declared classes.
pub const WRITER_CLASSES: [&str; 4] =
    ["claim_write", "evidence_write", "edge_write", "label_write"];

/// What a live `admin` membership admits today: the writer set plus
/// publication and group administration.
pub const ADMIN_CLASSES: [&str; 6] = CLASSES;

/// The manifest header's `kind`, for every verb of this module.
pub const MANIFEST_KIND: &str = "agent-scopes";

/// The `lock_timeout` of each run's transaction.
pub const LOCK_TIMEOUT: &str = "5s";

/// The classes a live membership role implies today: `admin` ->
/// [`ADMIN_CLASSES`], `writer` -> [`WRITER_CLASSES`], anything else (a
/// `reader`) -> none. `list` and `seed` both use it, so they cannot disagree.
#[must_use]
pub fn classes_for_role(role: &str) -> &'static [&'static str] {
    match role {
        "admin" => &ADMIN_CLASSES,
        "writer" => &WRITER_CLASSES,
        _ => &[],
    }
}

/// A role's strength, for collapsing several live rows of one group.
#[must_use]
pub fn role_rank(role: &str) -> u8 {
    match role {
        "admin" => 3,
        "writer" => 2,
        "reader" => 1,
        _ => 0,
    }
}

/// Refuse a class outside [`CLASSES`].
///
/// # Errors
/// The class is not one of 356's six.
pub fn validate_class(class: &str) -> anyhow::Result<()> {
    if !CLASSES.contains(&class) {
        bail!(
            "--class {class:?} is not an action class; one of {}",
            CLASSES.join(", ")
        );
    }
    Ok(())
}

/// Refuse a blank reason.
///
/// # Errors
/// The reason is blank.
pub fn validate_reason(reason: &str) -> anyhow::Result<()> {
    if reason.trim().is_empty() {
        bail!("--reason must say why (it is recorded on every row and audit row); nothing was changed");
    }
    Ok(())
}

/// Under `--apply`, refuse a missing or existing `--manifest-out`.
///
/// # Errors
/// `apply` without a manifest path, or with a path that exists.
pub fn validate_manifest_out(apply: bool, manifest_out: Option<&Path>) -> anyhow::Result<()> {
    if !apply {
        return Ok(());
    }
    let Some(path) = manifest_out else {
        bail!("--apply needs --manifest-out FILE (the reversal manifest; it must not exist)");
    };
    if path.exists() {
        bail!(
            "manifest {} exists; a manifest is never overwritten (choose a new path)",
            path.display()
        );
    }
    Ok(())
}

async fn set_lock_timeout(conn: &mut PgConnection) -> anyhow::Result<()> {
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(LOCK_TIMEOUT)
        .execute(conn)
        .await
        .context("setting lock_timeout")?;
    Ok(())
}

/// What a manifest line records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    Granted,
    Revoked,
}

/// One row a run granted or revoked: enough to invert it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Line {
    pub op: Op,
    pub scope_id: Uuid,
    pub agent: Uuid,
    pub group: Uuid,
    pub action_class: String,
    pub valid_from: DateTime<Utc>,
    pub valid_to: Option<DateTime<Utc>>,
    pub role_attachment_id: Option<Uuid>,
    /// The row's grant reason (for a `revoked` line, the reason it was
    /// granted with).
    pub reason: String,
}

type ScopeRow = (
    Uuid,
    Uuid,
    Uuid,
    String,
    DateTime<Utc>,
    Option<DateTime<Utc>>,
    Option<Uuid>,
    String,
    Option<DateTime<Utc>>,
);

const SCOPE_COLUMNS: &str = "id, agent_id, group_id, action_class, valid_from, valid_to, \
                             role_attachment_id, reason, revoked_at";

fn line_of(op: Op, r: &ScopeRow) -> Line {
    Line {
        op,
        scope_id: r.0,
        agent: r.1,
        group: r.2,
        action_class: r.3.clone(),
        valid_from: r.4,
        valid_to: r.5,
        role_attachment_id: r.6,
        reason: r.7.clone(),
    }
}

async fn scope_row(
    conn: &mut PgConnection,
    id: Uuid,
    lock: bool,
) -> anyhow::Result<Option<ScopeRow>> {
    let sql = format!(
        "SELECT {SCOPE_COLUMNS} FROM public.agent_scopes WHERE id = $1{}",
        if lock { " FOR UPDATE" } else { "" }
    );
    sqlx::query_as(&sql)
        .bind(id)
        .fetch_optional(conn)
        .await
        .with_context(|| format!("reading agent scope {id} (is migration 356 applied?)"))
}

/// The un-revoked row of a key, if any (live, not yet open, or expired).
async fn unrevoked_of(
    conn: &mut PgConnection,
    agent: Uuid,
    group: Uuid,
    class: &str,
) -> anyhow::Result<Option<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM public.agent_scopes \
          WHERE agent_id = $1 AND group_id = $2 AND action_class = $3 AND revoked_at IS NULL",
    )
    .bind(agent)
    .bind(group)
    .bind(class)
    .fetch_optional(conn)
    .await?)
}

/// One row to grant.
struct NewScope<'a> {
    agent: Uuid,
    group: Uuid,
    class: &'a str,
    reason: &'a str,
    valid_from: Option<DateTime<Utc>>,
    valid_to: Option<DateTime<Utc>>,
    role_attachment: Option<Uuid>,
}

/// One grant definer call, with the database's own error.
async fn grant_id(conn: &mut PgConnection, n: &NewScope<'_>) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar("SELECT public.epigraph_agent_scope_grant($1, $2, $3, $4, $5, $6, $7)")
        .bind(n.agent)
        .bind(n.group)
        .bind(n.class)
        .bind(n.reason)
        .bind(n.valid_from)
        .bind(n.valid_to)
        .bind(n.role_attachment)
        .fetch_one(conn)
        .await
}

fn grant_refused(e: sqlx::Error, n: &NewScope<'_>) -> anyhow::Error {
    anyhow::Error::new(e).context(format!(
        "epigraph_agent_scope_grant({}, {}, {}) refused; nothing was committed",
        n.agent, n.group, n.class
    ))
}

/// One grant definer call; returns the new row.
async fn call_grant(conn: &mut PgConnection, n: &NewScope<'_>) -> anyhow::Result<ScopeRow> {
    let id = grant_id(conn, n).await.map_err(|e| grant_refused(e, n))?;
    scope_row(conn, id, false)
        .await?
        .context("the granted row is not readable")
}

/// The scope guard's refusal of a human or a role node (356 and 370 word it
/// alike: `AGS02: <agent> is a human or a role node; ...`, SQLSTATE 55000).
#[must_use]
pub fn is_human_or_role_refusal(code: Option<&str>, message: &str) -> bool {
    code == Some("55000")
        && epigraph_db::refusal_codes::lookup_message(message)
            .is_some_and(|c| c.code == epigraph_db::refusal_codes::AGENT_SCOPE_GUARD_REFUSED)
        && message.contains("is a human or a role node")
}

/// One grant definer call under a savepoint: `None` when the live guard
/// refuses the agent as a human or a role node (rolled back to the
/// savepoint); any other refusal is an error, and the run aborts.
async fn probe_grant(
    conn: &mut PgConnection,
    n: &NewScope<'_>,
) -> anyhow::Result<Option<ScopeRow>> {
    let mut sp = conn.begin().await.context("opening the probe savepoint")?;
    match grant_id(&mut sp, n).await {
        Ok(id) => {
            sp.commit().await.context("releasing the probe savepoint")?;
            Ok(Some(
                scope_row(conn, id, false)
                    .await?
                    .context("the granted row is not readable")?,
            ))
        }
        Err(sqlx::Error::Database(d))
            if is_human_or_role_refusal(d.code().as_deref(), d.message()) =>
        {
            sp.rollback()
                .await
                .context("rolling back to the probe savepoint")?;
            Ok(None)
        }
        Err(e) => Err(grant_refused(e, n)),
    }
}

/// One revoke definer call: whether it revoked the row now.
async fn call_revoke(conn: &mut PgConnection, scope: Uuid, reason: &str) -> anyhow::Result<bool> {
    sqlx::query_scalar("SELECT public.epigraph_agent_scope_revoke($1, $2)")
        .bind(scope)
        .bind(reason)
        .fetch_one(conn)
        .await
        .with_context(|| {
            format!("epigraph_agent_scope_revoke({scope}) refused; nothing was committed")
        })
}

/// Write the manifest (header and lines, fsynced) for an applied run.
fn write_manifest(
    path: &Path,
    verb: &str,
    reason: &str,
    operator: &Operator,
    lines: &[Line],
    extra: Value,
) -> anyhow::Result<()> {
    let mut w = Writer::create_new(
        path,
        &json!({
            "kind": MANIFEST_KIND,
            "version": 1,
            "verb": verb,
            "reason": reason,
            "session_user": operator.session_user,
            "os_user": operator.os_user,
            "process_uid": operator.process_uid,
            "login_uid": operator.login_uid,
            "lines": lines.len(),
            "created_at": Utc::now(),
            "extra": extra,
        }),
    )?;
    let vs = lines
        .iter()
        .map(serde_json::to_value)
        .collect::<Result<Vec<_>, _>>()?;
    w.append_values(&vs)?;
    Ok(())
}

/// Commit under `apply` after writing the manifest; roll back otherwise.
async fn finish(
    tx: sqlx::Transaction<'_, sqlx::Postgres>,
    apply: bool,
    manifest_out: Option<&Path>,
    write: impl FnOnce(&Path) -> anyhow::Result<()>,
) -> anyhow::Result<Option<PathBuf>> {
    if !apply {
        tx.rollback().await.context("rolling back the dry run")?;
        return Ok(None);
    }
    let path = manifest_out.context("--apply needs --manifest-out")?;
    write(path)?;
    tx.commit().await.context("committing")?;
    Ok(Some(path.to_path_buf()))
}

// ---------------------------------------------------------------------------
// list
// ---------------------------------------------------------------------------

type DeclaredRow = (
    Uuid,
    Uuid,
    String,
    DateTime<Utc>,
    Option<DateTime<Utc>>,
    String,
    String,
);

/// One declared row, with its state now.
#[derive(Debug, Clone)]
pub struct Declared {
    pub id: Uuid,
    pub group: Uuid,
    pub action_class: String,
    pub valid_from: DateTime<Utc>,
    pub valid_to: Option<DateTime<Utc>>,
    /// `live`, `pending` (opens later), `expired` or `revoked`.
    pub state: String,
    pub reason: String,
}

/// One live membership: an effective door grant today.
#[derive(Debug, Clone)]
pub struct Effective {
    pub group: Uuid,
    pub kind: String,
    /// The strongest live role in the group.
    pub role: String,
}

/// An agent's declared rows and effective grants.
#[derive(Debug, Clone)]
pub struct Listing {
    pub agent: Uuid,
    pub declared: Vec<Declared>,
    pub effective: Vec<Effective>,
    pub kinds: HashMap<Uuid, String>,
}

/// Collapse live membership rows to the strongest role per group.
#[must_use]
pub fn collapse(rows: &[(Uuid, String)]) -> BTreeMap<Uuid, String> {
    let mut out: BTreeMap<Uuid, String> = BTreeMap::new();
    for (g, role) in rows {
        match out.get(g) {
            Some(r) if role_rank(r) >= role_rank(role) => {}
            _ => {
                out.insert(*g, role.clone());
            }
        }
    }
    out
}

/// Read an agent's declared rows (revoked ones only with `include_revoked`)
/// and its live memberships.
///
/// # Errors
/// A statement fails (for instance, migration 356 is not applied).
pub async fn list(
    conn: &mut PgConnection,
    agent: Uuid,
    include_revoked: bool,
) -> anyhow::Result<Listing> {
    let rows: Vec<DeclaredRow> = sqlx::query_as(
        "SELECT s.id, s.group_id, s.action_class, s.valid_from, s.valid_to, \
                    CASE WHEN s.revoked_at IS NOT NULL THEN 'revoked' \
                         WHEN s.valid_from > now() THEN 'pending' \
                         WHEN s.valid_to IS NOT NULL AND s.valid_to <= now() THEN 'expired' \
                         ELSE 'live' END, \
                    s.reason \
               FROM public.agent_scopes s \
              WHERE s.agent_id = $1 AND ($2 OR s.revoked_at IS NULL) \
              ORDER BY s.group_id, s.action_class, s.created_at",
    )
    .bind(agent)
    .bind(include_revoked)
    .fetch_all(&mut *conn)
    .await
    .context("reading agent_scopes (is migration 356 applied?)")?;
    let declared = rows
        .into_iter()
        .map(|r| Declared {
            id: r.0,
            group: r.1,
            action_class: r.2,
            valid_from: r.3,
            valid_to: r.4,
            state: r.5,
            reason: r.6,
        })
        .collect::<Vec<_>>();
    let live: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT group_id, role FROM public.epigraph_live_memberships($1)")
            .bind(agent)
            .fetch_all(&mut *conn)
            .await
            .context("reading the agent's live memberships")?;
    let mut groups: BTreeSet<Uuid> = declared.iter().map(|d| d.group).collect();
    groups.extend(live.iter().map(|(g, _)| *g));
    let ids: Vec<Uuid> = groups.into_iter().collect();
    let kinds: HashMap<Uuid, String> = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT id, kind::text FROM public.groups WHERE id = ANY($1)",
    )
    .bind(&ids)
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .collect();
    let effective = collapse(&live)
        .into_iter()
        .map(|(group, role)| Effective {
            group,
            kind: kinds.get(&group).cloned().unwrap_or_default(),
            role,
        })
        .collect();
    Ok(Listing {
        agent,
        declared,
        effective,
        kinds,
    })
}

/// The listing's report lines: one `GROUP` line per group (the effective
/// role and the classes it implies beside the live declared classes), then
/// one `SCOPE` line per declared row.
#[must_use]
pub fn describe_list(l: &Listing) -> Vec<String> {
    let mut out = vec![format!(
        "agent {}: {} declared row(s), {} live membership group(s)",
        l.agent,
        l.declared.len(),
        l.effective.len()
    )];
    let mut groups: BTreeSet<Uuid> = l.effective.iter().map(|e| e.group).collect();
    groups.extend(l.declared.iter().map(|d| d.group));
    let join = |s: &BTreeSet<&str>| {
        if s.is_empty() {
            "-".to_string()
        } else {
            s.iter().copied().collect::<Vec<_>>().join(",")
        }
    };
    for g in groups {
        let role = l
            .effective
            .iter()
            .find(|e| e.group == g)
            .map_or("none", |e| e.role.as_str());
        let implied: BTreeSet<&str> = classes_for_role(role).iter().copied().collect();
        let declared: BTreeSet<&str> = l
            .declared
            .iter()
            .filter(|d| d.group == g && d.state == "live")
            .map(|d| d.action_class.as_str())
            .collect();
        let missing: BTreeSet<&str> = implied.difference(&declared).copied().collect();
        let beyond: BTreeSet<&str> = declared.difference(&implied).copied().collect();
        out.push(format!(
            "GROUP\t{g}\tkind={}\trole={role}\teffective={}\tdeclared={}\tundeclared={}\tbeyond_role={}",
            l.kinds.get(&g).map_or("?", String::as_str),
            join(&implied),
            join(&declared),
            join(&missing),
            join(&beyond),
        ));
    }
    for d in &l.declared {
        out.push(format!(
            "SCOPE\t{}\t{}\t{}\t{}\tfrom {}\tto {}\treason {:?}",
            d.state.to_uppercase(),
            d.id,
            d.group,
            d.action_class,
            d.valid_from.to_rfc3339(),
            d.valid_to
                .map_or_else(|| "open".to_string(), |t| t.to_rfc3339()),
            d.reason
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// grant / revoke
// ---------------------------------------------------------------------------

/// `grant`'s options.
#[derive(Debug, Clone)]
pub struct GrantOptions {
    pub agent: Uuid,
    pub group: Uuid,
    pub classes: Vec<String>,
    pub reason: String,
    pub valid_from: Option<DateTime<Utc>>,
    pub valid_to: Option<DateTime<Utc>>,
    pub role_attachment: Option<Uuid>,
    pub apply: bool,
    pub manifest_out: Option<PathBuf>,
}

/// Refuse incomplete `grant` options before any connection is made.
///
/// # Errors
/// No class, an unknown or repeated class, a blank reason, a window that
/// closes before it opens, or an `--apply` without a new `--manifest-out`.
pub fn validate_grant(o: &GrantOptions) -> anyhow::Result<()> {
    validate_reason(&o.reason)?;
    if o.classes.is_empty() {
        bail!("grant needs at least one --class");
    }
    let mut seen = BTreeSet::new();
    for c in &o.classes {
        validate_class(c)?;
        if !seen.insert(c.as_str()) {
            bail!("--class {c} is given twice");
        }
    }
    if let (Some(from), Some(to)) = (o.valid_from, o.valid_to) {
        if to <= from {
            bail!("--valid-to must be later than --valid-from");
        }
    }
    validate_manifest_out(o.apply, o.manifest_out.as_deref())
}

/// What a grant, revoke or seed run did (or would do).
#[derive(Debug, Clone)]
pub struct Outcome {
    pub lines: Vec<Line>,
    /// Rows the run found already in the wanted state (revoke: already
    /// revoked).
    pub already: Vec<Uuid>,
    pub applied: bool,
    pub manifest: Option<PathBuf>,
}

/// Grant each class of `o` to (agent, group): one definer call per class in
/// one transaction, committed only under `apply`, after the manifest.
///
/// # Errors
/// Invalid options; a key already has an un-revoked row (nothing is written:
/// revoke it first); the definer refuses (AGS02: a human or role node, a
/// back-dated window, a role attachment not the agent's); a statement fails.
pub async fn grant(
    conn: &mut PgConnection,
    o: &GrantOptions,
    operator: &Operator,
) -> anyhow::Result<Outcome> {
    validate_grant(o)?;
    let mut tx = conn.begin().await.context("beginning the transaction")?;
    set_lock_timeout(&mut tx).await?;
    let mut lines = Vec::with_capacity(o.classes.len());
    for class in &o.classes {
        if let Some(existing) = unrevoked_of(&mut tx, o.agent, o.group, class).await? {
            bail!(
                "agent {} already has an un-revoked {class} scope in group {} ({existing}); \
                 revoke it first (`agent-scopes revoke --scope {existing}`). Nothing was written.",
                o.agent,
                o.group
            );
        }
        let row = call_grant(
            &mut tx,
            &NewScope {
                agent: o.agent,
                group: o.group,
                class,
                reason: &o.reason,
                valid_from: o.valid_from,
                valid_to: o.valid_to,
                role_attachment: o.role_attachment,
            },
        )
        .await?;
        lines.push(line_of(Op::Granted, &row));
    }
    let manifest = finish(tx, o.apply, o.manifest_out.as_deref(), |p| {
        write_manifest(p, "grant", &o.reason, operator, &lines, json!({}))
    })
    .await?;
    Ok(Outcome {
        lines,
        already: Vec::new(),
        applied: o.apply,
        manifest,
    })
}

/// `revoke`'s options.
#[derive(Debug, Clone)]
pub struct RevokeOptions {
    pub scopes: Vec<Uuid>,
    pub reason: String,
    pub apply: bool,
    pub manifest_out: Option<PathBuf>,
}

/// Refuse incomplete `revoke` options before any connection is made.
///
/// # Errors
/// No scope, a blank reason, or an `--apply` without a new `--manifest-out`.
pub fn validate_revoke(o: &RevokeOptions) -> anyhow::Result<()> {
    validate_reason(&o.reason)?;
    if o.scopes.is_empty() {
        bail!("revoke needs at least one --scope");
    }
    validate_manifest_out(o.apply, o.manifest_out.as_deref())
}

/// Revoke each listed scope: one definer call per row in one transaction,
/// committed only under `apply`, after the manifest. A row already revoked is
/// reported and not written.
///
/// # Errors
/// Invalid options; a listed scope does not exist (nothing is written); a
/// statement fails.
pub async fn revoke(
    conn: &mut PgConnection,
    o: &RevokeOptions,
    operator: &Operator,
) -> anyhow::Result<Outcome> {
    validate_revoke(o)?;
    let mut tx = conn.begin().await.context("beginning the transaction")?;
    set_lock_timeout(&mut tx).await?;
    let mut lines = Vec::new();
    let mut already = Vec::new();
    let mut seen = BTreeSet::new();
    for &id in &o.scopes {
        if !seen.insert(id) {
            continue;
        }
        let Some(row) = scope_row(&mut tx, id, true).await? else {
            bail!("no agent scope {id}; nothing was written");
        };
        if row.8.is_some() || !call_revoke(&mut tx, id, &o.reason).await? {
            already.push(id);
            continue;
        }
        lines.push(line_of(Op::Revoked, &row));
    }
    let manifest = finish(tx, o.apply, o.manifest_out.as_deref(), |p| {
        write_manifest(p, "revoke", &o.reason, operator, &lines, json!({}))
    })
    .await?;
    Ok(Outcome {
        lines,
        already,
        applied: o.apply,
        manifest,
    })
}

/// A grant, revoke or seed run's per-row report lines and its footer.
#[must_use]
pub fn describe(verb: &str, o: &Outcome) -> Vec<String> {
    let mode = if o.applied { "APPLIED" } else { "DRY RUN" };
    let mut out = vec![format!(
        "{mode}: agent-scopes {verb}: {} row(s){}",
        o.lines.len(),
        if o.already.is_empty() {
            String::new()
        } else {
            format!(", {} already revoked", o.already.len())
        }
    )];
    for l in &o.lines {
        out.push(format!(
            "{}\t{}\tagent {}\tgroup {}\t{}\tto {}{}",
            match l.op {
                Op::Granted => "GRANTED",
                Op::Revoked => "REVOKED",
            },
            l.scope_id,
            l.agent,
            l.group,
            l.action_class,
            l.valid_to
                .map_or_else(|| "open".to_string(), |t| t.to_rfc3339()),
            if o.applied { "" } else { " (rolled back)" }
        ));
    }
    for id in &o.already {
        out.push(format!("ALREADY-REVOKED\t{id}"));
    }
    match &o.manifest {
        Some(m) => out.push(format!(
            "manifest {} (undo: agent-scopes reverse --manifest {} --reason TEXT --apply \
             --manifest-out FILE)",
            m.display(),
            m.display()
        )),
        None => out.push("re-run with --apply --manifest-out FILE to commit".to_string()),
    }
    out
}

// ---------------------------------------------------------------------------
// handover
// ---------------------------------------------------------------------------

/// `handover`'s options.
#[derive(Debug, Clone)]
pub struct HandoverOptions {
    /// The role attachment giving the scopes up (it may be detached already).
    pub from_attachment: Uuid,
    /// The live attachment, of the same role, taking them.
    pub to_attachment: Uuid,
    pub reason: String,
    pub apply: bool,
    pub manifest_out: Option<PathBuf>,
}

/// Refuse incomplete `handover` options before any connection is made.
///
/// # Errors
/// A blank reason, one attachment named twice, or an `--apply` without a new
/// `--manifest-out`.
pub fn validate_handover(o: &HandoverOptions) -> anyhow::Result<()> {
    validate_reason(&o.reason)?;
    if o.from_attachment == o.to_attachment {
        bail!("--from-attachment and --to-attachment are the same attachment");
    }
    validate_manifest_out(o.apply, o.manifest_out.as_deref())
}

/// What became of one scope riding the old attachment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carried {
    /// Revoked, and granted to the new identity as this scope.
    Moved(Uuid),
    /// Revoked only: the new identity already holds the key live on the new
    /// attachment, as this scope.
    Present(Uuid),
    /// Revoked only: its window had already ended.
    Ended,
}

/// What a handover did (or would do).
#[derive(Debug, Clone)]
pub struct HandoverOutcome {
    pub role: String,
    pub from_agent: Uuid,
    pub to_agent: Uuid,
    /// When the new attachment's own window ends.
    pub to_ends: Option<DateTime<Utc>>,
    /// Each scope that rode the old attachment, as it was, and its fate.
    pub carried: Vec<(Line, Carried)>,
    /// The rows written, in order.
    pub lines: Vec<Line>,
    pub applied: bool,
    pub manifest: Option<PathBuf>,
}

/// One `role_agents` row.
#[derive(Debug, Clone, sqlx::FromRow)]
struct Attachment {
    role: String,
    agent_id: Uuid,
    valid_from: DateTime<Utc>,
    valid_to: Option<DateTime<Utc>>,
    detached: bool,
}

async fn attachment(conn: &mut PgConnection, id: Uuid) -> anyhow::Result<Attachment> {
    sqlx::query_as(
        "SELECT role::text AS role, agent_id, valid_from, valid_to, \
                detached_at IS NOT NULL AS detached \
           FROM public.role_agents WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(conn)
    .await
    .with_context(|| format!("reading role attachment {id}"))?
    .with_context(|| format!("no role attachment {id}; nothing was written"))
}

/// Move every un-revoked scope riding one role attachment to the live
/// attachment, of the same role, of the identity taking the role: revoke the
/// old row, then grant its (group, class) to the new identity, riding the new
/// attachment, with the same window end. Nothing the old attachment did not
/// carry is granted. One transaction, committed only under `apply`, after the
/// manifest.
///
/// # Errors
/// Invalid options; an attachment does not exist; the two do not
/// qualify (another role, the same agent, the new one detached or outside
/// its window); the new identity holds a key in a row that is not live on the
/// new attachment (HELD: nothing is written, revoke that row first); a
/// definer refuses; a statement fails.
pub async fn handover(
    conn: &mut PgConnection,
    o: &HandoverOptions,
    operator: &Operator,
) -> anyhow::Result<HandoverOutcome> {
    validate_handover(o)?;
    let mut tx = conn.begin().await.context("beginning the transaction")?;
    set_lock_timeout(&mut tx).await?;
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *tx)
        .await?;
    let from = attachment(&mut tx, o.from_attachment).await?;
    let to = attachment(&mut tx, o.to_attachment).await?;
    check_attachments(o, &from, &to, now)?;

    let riding: Vec<ScopeRow> = sqlx::query_as(&format!(
        "SELECT {SCOPE_COLUMNS} FROM public.agent_scopes \
          WHERE role_attachment_id = $1 AND revoked_at IS NULL \
          ORDER BY group_id, action_class FOR UPDATE"
    ))
    .bind(o.from_attachment)
    .fetch_all(&mut *tx)
    .await
    .context("reading the scopes riding the old attachment (is migration 356 applied?)")?;

    // Decide every row before writing any, so a refusal names all of them.
    let mut plan = Vec::with_capacity(riding.len());
    let mut held = Vec::new();
    for old in riding {
        if old.5.is_some_and(|end| end <= now) {
            plan.push((old, Carried::Ended));
            continue;
        }
        match unrevoked_of(&mut tx, to.agent_id, old.2, &old.3).await? {
            None => plan.push((old, Carried::Moved(Uuid::nil()))),
            Some(id) => {
                let new = scope_row(&mut tx, id, true)
                    .await?
                    .with_context(|| format!("scope {id} is not readable"))?;
                let live = new.8.is_none() && new.4 <= now && new.5.is_none_or(|end| end > now);
                if live && new.6 == Some(o.to_attachment) {
                    plan.push((old, Carried::Present(id)));
                } else {
                    held.push(format!(
                        "HELD group {} {}: old scope {}, but the new identity's scope {id} is {}",
                        old.2,
                        old.3,
                        old.0,
                        if live {
                            "not on the new attachment"
                        } else {
                            "not live"
                        }
                    ));
                }
            }
        }
    }
    if !held.is_empty() {
        bail!(
            "{} scope(s) cannot move; revoke the new identity's row first (`agent-scopes revoke \
             --scope ...`). Nothing was written.\n{}",
            held.len(),
            held.join("\n")
        );
    }

    let mut carried = Vec::with_capacity(plan.len());
    let mut lines = Vec::new();
    for (old, fate) in plan {
        if !call_revoke(&mut tx, old.0, &o.reason).await? {
            bail!("scope {} was revoked meanwhile; nothing was written", old.0);
        }
        lines.push(line_of(Op::Revoked, &old));
        let fate = if matches!(fate, Carried::Moved(_)) {
            let row = call_grant(
                &mut tx,
                &NewScope {
                    agent: to.agent_id,
                    group: old.2,
                    class: &old.3,
                    reason: &o.reason,
                    // Never back-dated: one not yet open keeps its opening.
                    valid_from: (old.4 > now).then_some(old.4),
                    valid_to: old.5,
                    role_attachment: Some(o.to_attachment),
                },
            )
            .await?;
            lines.push(line_of(Op::Granted, &row));
            Carried::Moved(row.0)
        } else {
            fate
        };
        carried.push((line_of(Op::Revoked, &old), fate));
    }
    let manifest = finish(tx, o.apply, o.manifest_out.as_deref(), |p| {
        write_manifest(
            p,
            "handover",
            &o.reason,
            operator,
            &lines,
            json!({ "from_attachment": o.from_attachment, "to_attachment": o.to_attachment }),
        )
    })
    .await?;
    Ok(HandoverOutcome {
        role: to.role,
        from_agent: from.agent_id,
        to_agent: to.agent_id,
        to_ends: to.valid_to,
        carried,
        lines,
        applied: o.apply,
        manifest,
    })
}

/// Scopes move only between two agents' attachments of ONE role, and only
/// onto a live one. The grant guard checks the new attachment's agent and its
/// detach, not its window or its role.
fn check_attachments(
    o: &HandoverOptions,
    from: &Attachment,
    to: &Attachment,
    now: DateTime<Utc>,
) -> anyhow::Result<()> {
    if from.role != to.role {
        bail!(
            "attachment {} is of {} and {} of {}: scopes move only within one role. Nothing was \
             written.",
            o.from_attachment,
            from.role,
            o.to_attachment,
            to.role
        );
    }
    if from.agent_id == to.agent_id {
        bail!(
            "both attachments are agent {}'s: a handover moves scopes to another identity. \
             Nothing was written.",
            from.agent_id
        );
    }
    let why = if to.detached {
        "is detached"
    } else if to.valid_from > now {
        "has not opened yet"
    } else if to.valid_to.is_some_and(|end| end <= now) {
        "has ended"
    } else {
        return Ok(());
    };
    bail!(
        "attachment {} {why}: attach the new identity to the role first. Nothing was written.",
        o.to_attachment
    )
}

/// The handover's report lines.
#[must_use]
pub fn describe_handover(o: &HandoverOutcome) -> Vec<String> {
    let (mode, undone) = if o.applied {
        ("APPLIED", "")
    } else {
        ("DRY RUN", " (rolled back)")
    };
    let mut out = vec![format!(
        "{mode}: agent-scopes handover: {}, agent {} -> agent {}: {} scope(s) on the old \
         attachment",
        o.role,
        o.from_agent,
        o.to_agent,
        o.carried.len()
    )];
    for (l, fate) in &o.carried {
        let (state, detail) = match fate {
            Carried::Moved(id) => ("MOVED", format!("as {id}")),
            Carried::Present(id) => ("PRESENT", format!("new identity holds {id}")),
            Carried::Ended => ("ENDED", "revoked, not carried".to_string()),
        };
        out.push(format!(
            "{state}\t{}\tgroup {}\t{}\tto {}\t{detail}{undone}",
            l.scope_id,
            l.group,
            l.action_class,
            l.valid_to
                .map_or_else(|| "open".to_string(), |t| t.to_rfc3339()),
        ));
        if let (Carried::Moved(_), Some(end)) = (fate, o.to_ends) {
            if l.valid_to.is_none_or(|t| t > end) {
                out.push(format!(
                    "NOTICE\t{}\tthe moved scope outlasts the new attachment (ends {})",
                    l.scope_id,
                    end.to_rfc3339()
                ));
            }
        }
    }
    match &o.manifest {
        Some(m) => out.push(format!(
            "manifest {} (undo, while the old attachment is not detached: agent-scopes reverse \
             --manifest {} --reason TEXT --apply --manifest-out FILE)",
            m.display(),
            m.display()
        )),
        None => out.push("re-run with --apply --manifest-out FILE to commit".to_string()),
    }
    out
}

// ---------------------------------------------------------------------------
// seed --from-memberships
// ---------------------------------------------------------------------------

/// `seed`'s options.
#[derive(Debug, Clone)]
pub struct SeedOptions {
    pub reason: String,
    pub apply: bool,
    pub confirm_count: Option<usize>,
    pub manifest_out: Option<PathBuf>,
}

/// Refuse incomplete `seed` options before any connection is made.
///
/// # Errors
/// A blank reason; under `--apply`, no `--confirm-count`, or no new
/// `--manifest-out`.
pub fn validate_seed(o: &SeedOptions) -> anyhow::Result<()> {
    validate_reason(&o.reason)?;
    if o.apply && o.confirm_count.is_none() {
        bail!(
            "--apply needs --confirm-count N: the number of scope rows the dry run reported, \
             repeated back"
        );
    }
    validate_manifest_out(o.apply, o.manifest_out.as_deref())
}

/// One (agent, group) a seed declares scopes for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedMembership {
    pub agent: Uuid,
    pub group: Uuid,
    pub kind: String,
    pub role: String,
    /// The classes to grant: the role's, less the keys already declared.
    pub grant: Vec<&'static str>,
    /// The role's classes whose key already has an un-revoked row.
    pub already: Vec<&'static str>,
    /// Of `already`, the ones whose un-revoked row has expired (a new grant
    /// waits for a revoke).
    pub expired: Vec<&'static str>,
}

/// One agent the seed may declare scopes for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Eligible {
    pub agent: Uuid,
    /// A registered human operator: skipped without a probe (every guard
    /// version refuses it).
    pub human_operator: bool,
    /// A guard version could refuse it as a human or a role node: its first
    /// grant is probed under a savepoint.
    pub probe: bool,
}

/// Counts per role or per group kind.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tally {
    pub memberships: usize,
    pub rows: usize,
    pub already: usize,
}

/// What a seed found.
#[derive(Debug, Clone, Default)]
pub struct SeedPlan {
    pub eligible_agents: usize,
    /// Registered human operators, skipped without a probe.
    pub skipped_human: Vec<Uuid>,
    /// Agents whose first grant is probed (see [`Eligible::probe`]).
    pub probe: BTreeSet<Uuid>,
    /// Agents the live guard refused as a human or a role node.
    pub skipped_guard: Vec<Uuid>,
    /// The number of probes the run made.
    pub probes: usize,
    pub memberships: Vec<SeedMembership>,
    pub by_role: BTreeMap<String, Tally>,
    pub by_kind: BTreeMap<String, Tally>,
}

impl SeedPlan {
    /// The number of scope rows the seed grants.
    #[must_use]
    pub fn rows(&self) -> usize {
        self.memberships.iter().map(|m| m.grant.len()).sum()
    }

    /// Recount `by_role` and `by_kind` from `memberships`.
    fn retally(&mut self) {
        self.by_role.clear();
        self.by_kind.clear();
        for m in &self.memberships {
            for t in [
                self.by_role.entry(m.role.clone()).or_default(),
                self.by_kind.entry(m.kind.clone()).or_default(),
            ] {
                t.memberships += 1;
                t.rows += m.grant.len();
                t.already += m.already.len();
            }
        }
    }

    /// Drop the agents the live guard refused (their memberships leave the
    /// plan and every count), and record them as `skipped_guard`.
    pub fn skip_guarded(&mut self, refused: &BTreeSet<Uuid>) {
        if refused.is_empty() {
            return;
        }
        self.memberships.retain(|m| !refused.contains(&m.agent));
        self.skipped_guard.extend(refused.iter().copied());
        self.eligible_agents = self.eligible_agents.saturating_sub(refused.len());
        self.retally();
    }
}

/// Build the plan from the eligible agents' live memberships and the keys
/// already declared. Pure, so the mapping is testable without a database.
#[must_use]
pub fn plan(
    eligible: &[Eligible],
    live: &[(Uuid, Uuid, String, String)],
    unrevoked: &[(Uuid, Uuid, String, bool)],
) -> SeedPlan {
    let mut p = SeedPlan {
        eligible_agents: eligible.iter().filter(|e| !e.human_operator).count(),
        skipped_human: eligible
            .iter()
            .filter(|e| e.human_operator)
            .map(|e| e.agent)
            .collect(),
        probe: eligible
            .iter()
            .filter(|e| !e.human_operator && e.probe)
            .map(|e| e.agent)
            .collect(),
        ..SeedPlan::default()
    };
    let humans: BTreeSet<Uuid> = p.skipped_human.iter().copied().collect();
    let declared: HashMap<(Uuid, Uuid, &str), bool> = unrevoked
        .iter()
        .map(|(a, g, c, expired)| ((*a, *g, c.as_str()), *expired))
        .collect();
    // (agent, group) -> (kind, strongest role)
    let mut per: BTreeMap<(Uuid, Uuid), (String, String)> = BTreeMap::new();
    for (agent, group, kind, role) in live {
        if humans.contains(agent) {
            continue;
        }
        match per.get(&(*agent, *group)) {
            Some((_, r)) if role_rank(r) >= role_rank(role) => {}
            _ => {
                per.insert((*agent, *group), (kind.clone(), role.clone()));
            }
        }
    }
    for ((agent, group), (kind, role)) in per {
        let mut m = SeedMembership {
            agent,
            group,
            kind: kind.clone(),
            role: role.clone(),
            grant: Vec::new(),
            already: Vec::new(),
            expired: Vec::new(),
        };
        for &class in classes_for_role(&role) {
            match declared.get(&(agent, group, class)) {
                Some(expired) => {
                    m.already.push(class);
                    if *expired {
                        m.expired.push(class);
                    }
                }
                None => m.grant.push(class),
            }
        }
        p.memberships.push(m);
    }
    p.retally();
    p
}

/// Read the eligible agents, their live memberships and the declared keys.
async fn read_plan(conn: &mut PgConnection) -> anyhow::Result<SeedPlan> {
    // `probe`: 356's guard also refuses `agent_type` 'human' / 'role', 370's
    // a catalogued role node; the live guard decides (see `probe_grant`).
    let eligible: Vec<(Uuid, bool, bool)> = sqlx::query_as(
        "SELECT a.id, public.epigraph_is_human_operator(a.id), \
                (a.agent_type::text IN ('human', 'role') \
                 OR EXISTS (SELECT 1 FROM public.platform_roles r WHERE r.role_node_id = a.id)) \
           FROM public.agents a \
          WHERE EXISTS (SELECT 1 FROM public.oauth_clients c \
                         WHERE c.agent_id = a.id AND c.status::text = 'active') \
             OR EXISTS (SELECT 1 FROM public.operator_links l \
                         WHERE l.agent_id = a.id AND NOT l.retired \
                           AND public.epigraph_is_human_operator(l.operator_id)) \
          ORDER BY a.id",
    )
    .fetch_all(&mut *conn)
    .await
    .context("reading the eligible agents")?;
    let eligible: Vec<Eligible> = eligible
        .into_iter()
        .map(|(agent, human_operator, probe)| Eligible {
            agent,
            human_operator,
            probe,
        })
        .collect();
    let agents: Vec<Uuid> = eligible
        .iter()
        .filter(|e| !e.human_operator)
        .map(|e| e.agent)
        .collect();
    let live: Vec<(Uuid, Uuid, String, String)> = sqlx::query_as(
        "SELECT x.agent, m.group_id, g.kind::text, m.role \
           FROM unnest($1::uuid[]) AS x(agent) \
          CROSS JOIN LATERAL public.epigraph_live_memberships(x.agent) m \
           JOIN public.groups g ON g.id = m.group_id",
    )
    .bind(&agents)
    .fetch_all(&mut *conn)
    .await
    .context("reading the eligible agents' live memberships")?;
    let unrevoked: Vec<(Uuid, Uuid, String, bool)> = sqlx::query_as(
        "SELECT agent_id, group_id, action_class, \
                (valid_to IS NOT NULL AND valid_to <= now()) \
           FROM public.agent_scopes WHERE revoked_at IS NULL AND agent_id = ANY($1)",
    )
    .bind(&agents)
    .fetch_all(&mut *conn)
    .await
    .context("reading agent_scopes (is migration 356 applied?)")?;
    Ok(plan(&eligible, &live, &unrevoked))
}

/// What a seed run found and did.
#[derive(Debug, Clone)]
pub struct SeedOutcome {
    pub plan: SeedPlan,
    pub outcome: Outcome,
}

/// Seed declared scopes from live memberships: one grant definer call per
/// planned row in one transaction, committed only under `apply` with the
/// confirmed count, after the manifest.
///
/// # Errors
/// Invalid options; the count differs from `--confirm-count`; the definer
/// refuses a row; a statement fails. Nothing is committed then.
pub async fn seed(
    conn: &mut PgConnection,
    o: &SeedOptions,
    operator: &Operator,
) -> anyhow::Result<SeedOutcome> {
    validate_seed(o)?;
    let mut tx = conn.begin().await.context("beginning the transaction")?;
    set_lock_timeout(&mut tx).await?;
    // A concurrent grant of a planned key makes its definer call fail on
    // `agent_scopes_one_unrevoked` (23505), and the whole run rolls back.
    let mut plan = read_plan(&mut tx).await?;
    let mut lines = Vec::with_capacity(plan.rows());
    let mut probed: BTreeSet<Uuid> = BTreeSet::new();
    let mut refused: BTreeSet<Uuid> = BTreeSet::new();
    // `memberships` is ordered by (agent, group), so an agent's first grant
    // (the probed one) comes before any other grant of that agent.
    for m in &plan.memberships {
        if refused.contains(&m.agent) {
            continue;
        }
        let reason = format!("{} (seeded from a live {} membership)", o.reason, m.role);
        for class in &m.grant {
            let n = NewScope {
                agent: m.agent,
                group: m.group,
                class,
                reason: &reason,
                valid_from: None,
                valid_to: None,
                role_attachment: None,
            };
            let row = if plan.probe.contains(&m.agent) && probed.insert(m.agent) {
                match probe_grant(&mut tx, &n).await? {
                    Some(row) => row,
                    None => {
                        refused.insert(m.agent);
                        break;
                    }
                }
            } else {
                call_grant(&mut tx, &n).await?
            };
            lines.push(line_of(Op::Granted, &row));
        }
    }
    plan.probes = probed.len();
    plan.skip_guarded(&refused);
    if o.apply {
        let want = o.confirm_count.expect("validated");
        if lines.len() != want {
            tx.rollback().await.context("rolling back")?;
            bail!(
                "--confirm-count {want} does not match the {} scope row(s) this seed grants; \
                 nothing was written. Re-run the dry run and confirm its count.",
                lines.len()
            );
        }
    }
    let extra = json!({
        "eligible_agents": plan.eligible_agents,
        "skipped_human": plan.skipped_human.len(),
        "skipped_guard": plan.skipped_guard.len(),
        "probes": plan.probes,
        "by_role": plan.by_role.iter().map(|(k, t)| (k.clone(), json!({
            "memberships": t.memberships, "rows": t.rows, "already": t.already
        }))).collect::<serde_json::Map<_, _>>(),
        "by_kind": plan.by_kind.iter().map(|(k, t)| (k.clone(), json!({
            "memberships": t.memberships, "rows": t.rows, "already": t.already
        }))).collect::<serde_json::Map<_, _>>(),
    });
    let manifest = finish(tx, o.apply, o.manifest_out.as_deref(), |p| {
        write_manifest(p, "seed", &o.reason, operator, &lines, extra)
    })
    .await?;
    Ok(SeedOutcome {
        plan,
        outcome: Outcome {
            lines,
            already: Vec::new(),
            applied: o.apply,
            manifest,
        },
    })
}

/// The seed's report lines: the totals, per role, per group kind, and one
/// `MEMBERSHIP` line per (agent, group).
#[must_use]
pub fn describe_seed(s: &SeedOutcome) -> Vec<String> {
    let p = &s.plan;
    let mode = if s.outcome.applied {
        "APPLIED"
    } else {
        "DRY RUN"
    };
    let already: usize = p.memberships.iter().map(|m| m.already.len()).sum();
    let expired: usize = p.memberships.iter().map(|m| m.expired.len()).sum();
    let rows = s.outcome.lines.len();
    let mut out = vec![format!(
        "{mode}: agent-scopes seed --from-memberships: {} eligible agent(s) (an active OAuth \
         client or a live operator link), {} skipped as a registered human operator, {} \
         skipped by the scope guard as a human or role node ({} probed under a savepoint), \
         {} membership group(s), {rows} scope row(s) to grant, {already} already declared \
         ({expired} of them expired and un-revoked: revoke to re-grant)",
        p.eligible_agents,
        p.skipped_human.len(),
        p.skipped_guard.len(),
        p.probes,
        p.memberships.len(),
    )];
    for (role, t) in &p.by_role {
        out.push(format!(
            "ROLE\t{role}\tmemberships={}\trows={}\talready={}\tclasses={}",
            t.memberships,
            t.rows,
            t.already,
            classes_for_role(role).join(",")
        ));
    }
    for (kind, t) in &p.by_kind {
        out.push(format!(
            "KIND\t{kind}\tmemberships={}\trows={}\talready={}",
            t.memberships, t.rows, t.already
        ));
    }
    for m in &p.memberships {
        out.push(format!(
            "MEMBERSHIP\tagent {}\tgroup {}\tkind={}\trole={}\tgrant={}\talready={}",
            m.agent,
            m.group,
            m.kind,
            m.role,
            if m.grant.is_empty() {
                "-".to_string()
            } else {
                m.grant.join(",")
            },
            if m.already.is_empty() {
                "-".to_string()
            } else {
                m.already.join(",")
            },
        ));
    }
    for a in &p.skipped_human {
        out.push(format!("SKIPPED-HUMAN\t{a}"));
    }
    for a in &p.skipped_guard {
        out.push(format!("SKIPPED-GUARD\t{a}"));
    }
    match &s.outcome.manifest {
        Some(m) => out.push(format!(
            "manifest {} (undo: agent-scopes reverse --manifest {} --reason TEXT --apply \
             --manifest-out FILE)",
            m.display(),
            m.display()
        )),
        None => out.push(format!(
            "re-run with --apply --confirm-count {rows} --manifest-out FILE (rolled back: nothing \
             was written)"
        )),
    }
    out
}

// ---------------------------------------------------------------------------
// reverse
// ---------------------------------------------------------------------------

/// Read a manifest's lines, refusing anything that is not an agent-scopes
/// manifest.
///
/// # Errors
/// The file cannot be read, has no `agent-scopes` header, or a line is
/// malformed.
pub fn read_manifest(path: &Path) -> anyhow::Result<Vec<Line>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let header: Value = serde_json::from_str(lines.next().context("the manifest is empty")?)
        .context("the manifest header is not JSON")?;
    if header["kind"] != MANIFEST_KIND {
        bail!(
            "{} is not an {MANIFEST_KIND} manifest (header kind {})",
            path.display(),
            header["kind"]
        );
    }
    lines
        .enumerate()
        .map(|(n, l)| {
            serde_json::from_str(l).with_context(|| format!("manifest line {} is malformed", n + 2))
        })
        .collect()
}

/// One line's reverse result.
#[derive(Debug, Clone)]
pub struct ReversedLine {
    pub line: Line,
    /// `revoked`, `regranted`, `already`, `missing` or `held`.
    pub state: &'static str,
    pub detail: String,
}

/// What a reverse run did.
#[derive(Debug, Clone)]
pub struct ReverseOutcome {
    pub results: Vec<ReversedLine>,
    /// The lines this reverse wrote (its own manifest's).
    pub lines: Vec<Line>,
    pub applied: bool,
    pub manifest: Option<PathBuf>,
}

impl ReverseOutcome {
    /// Whether any line was left un-reversed (HELD or MISSING): exit 3.
    #[must_use]
    pub fn incomplete(&self) -> bool {
        self.results
            .iter()
            .any(|r| r.state == "held" || r.state == "missing")
    }
}

/// Reverse an applied run from its manifest, last line first, in one
/// transaction committed only under `apply`, after this run's own manifest.
///
/// # Errors
/// A blank reason; an `--apply` without a new `--manifest-out`; the manifest
/// cannot be read; a definer refuses; a statement fails.
pub async fn reverse(
    conn: &mut PgConnection,
    manifest: &Path,
    reason: &str,
    apply: bool,
    manifest_out: Option<&Path>,
    operator: &Operator,
) -> anyhow::Result<ReverseOutcome> {
    validate_reason(reason)?;
    validate_manifest_out(apply, manifest_out)?;
    let input = read_manifest(manifest)?;
    let mut tx = conn.begin().await.context("beginning the transaction")?;
    set_lock_timeout(&mut tx).await?;
    let mut results = Vec::with_capacity(input.len());
    let mut lines = Vec::new();
    for l in input.into_iter().rev() {
        let row = scope_row(&mut tx, l.scope_id, true).await?;
        let (state, detail) = match (l.op, row) {
            (_, None) => (
                "missing",
                "no such scope (did that run commit?)".to_string(),
            ),
            (_, Some(r))
                if (r.1, r.2, r.3.as_str()) != (l.agent, l.group, l.action_class.as_str()) =>
            {
                (
                    "held",
                    format!(
                        "the scope is (agent {}, group {}, {}), not the manifest's",
                        r.1, r.2, r.3
                    ),
                )
            }
            (Op::Granted, Some(r)) if r.8.is_some() => ("already", "already revoked".to_string()),
            (Op::Granted, Some(r)) => {
                if call_revoke(&mut tx, l.scope_id, reason).await? {
                    lines.push(line_of(Op::Revoked, &r));
                    ("revoked", String::new())
                } else {
                    ("already", "already revoked".to_string())
                }
            }
            (Op::Revoked, Some(r)) if r.8.is_none() => (
                "held",
                "the scope is not revoked (the manifest does not match the record)".to_string(),
            ),
            (Op::Revoked, Some(r)) => regrant(&mut tx, &r, reason, &mut lines).await?,
        };
        results.push(ReversedLine {
            line: l,
            state,
            detail,
        });
    }
    let manifest = finish(tx, apply, manifest_out, |p| {
        write_manifest(
            p,
            "reverse",
            reason,
            operator,
            &lines,
            json!({ "reverses": manifest.display().to_string() }),
        )
    })
    .await?;
    Ok(ReverseOutcome {
        results,
        lines,
        applied: apply,
        manifest,
    })
}

/// Grant a revoked row's key again from now, or say why it is held. Every
/// field comes from the locked, revoked ROW (its window and role
/// attachment), never from the manifest line, which only names it.
async fn regrant(
    conn: &mut PgConnection,
    r: &ScopeRow,
    reason: &str,
    lines: &mut Vec<Line>,
) -> anyhow::Result<(&'static str, String)> {
    let (agent, group, class, valid_from, valid_to, attachment) =
        (r.1, r.2, r.3.as_str(), r.4, r.5, r.6);
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *conn)
        .await?;
    if let Some(to) = valid_to {
        if to <= now {
            return Ok(("held", format!("its window ended at {}", to.to_rfc3339())));
        }
    }
    if let Some(existing) = unrevoked_of(conn, agent, group, class).await? {
        return Ok((
            "held",
            format!("the key has an un-revoked scope again ({existing})"),
        ));
    }
    if let Some(att) = attachment {
        let live: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM public.role_agents r \
                             WHERE r.id = $1 AND r.agent_id = $2 AND r.detached_at IS NULL)",
        )
        .bind(att)
        .bind(agent)
        .fetch_one(&mut *conn)
        .await?;
        if !live {
            return Ok((
                "held",
                format!("its role attachment {att} is no longer live"),
            ));
        }
    }
    // A scope is never back-dated: one that opened in the past opens again now.
    let from = (valid_from > now).then_some(valid_from);
    let row = call_grant(
        conn,
        &NewScope {
            agent,
            group,
            class,
            reason,
            valid_from: from,
            valid_to,
            role_attachment: attachment,
        },
    )
    .await?;
    let detail = format!("as {}", row.0);
    lines.push(line_of(Op::Granted, &row));
    Ok(("regranted", detail))
}

/// The reverse run's report lines.
#[must_use]
pub fn describe_reverse(o: &ReverseOutcome) -> Vec<String> {
    let mode = if o.applied { "APPLIED" } else { "DRY RUN" };
    let mut out = vec![format!(
        "{mode}: agent-scopes reverse: {} line(s), {} row(s) written",
        o.results.len(),
        o.lines.len()
    )];
    for r in &o.results {
        out.push(format!(
            "{}\t{}\tagent {}\tgroup {}\t{}\t{}{}",
            r.state.to_uppercase(),
            r.line.scope_id,
            r.line.agent,
            r.line.group,
            r.line.action_class,
            r.detail,
            if o.applied { "" } else { " (rolled back)" }
        ));
    }
    if o.incomplete() {
        out.push(
            "INCOMPLETE: at least one line was HELD (changed since the run) or MISSING".to_string(),
        );
    }
    if let Some(m) = &o.manifest {
        out.push(format!("manifest {}", m.display()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    #[test]
    fn writer_and_admin_map_to_the_stated_class_sets() {
        assert_eq!(
            classes_for_role("writer"),
            &["claim_write", "evidence_write", "edge_write", "label_write"]
        );
        assert_eq!(
            classes_for_role("admin"),
            &[
                "claim_write",
                "evidence_write",
                "edge_write",
                "label_write",
                "share_publicize",
                "group_admin"
            ]
        );
        assert!(classes_for_role("reader").is_empty());
        assert!(classes_for_role("owner").is_empty());
        for c in CLASSES {
            assert!(validate_class(c).is_ok());
        }
        assert!(validate_class("claims:write").is_err());
    }

    #[test]
    fn the_strongest_role_per_group_decides_and_humans_and_declared_keys_are_skipped() {
        let (a, h, g1, g2, g3) = (u(1), u(2), u(10), u(11), u(12));
        let e = |agent, human_operator| Eligible {
            agent,
            human_operator,
            probe: false,
        };
        let p = plan(
            &[e(a, false), e(h, true)],
            &[
                (a, g1, "team".into(), "writer".into()),
                (a, g1, "team".into(), "admin".into()),
                (a, g1, "team".into(), "reader".into()),
                (a, g2, "personal".into(), "writer".into()),
                (a, g3, "team".into(), "reader".into()),
                (h, g1, "team".into(), "admin".into()),
            ],
            &[
                (a, g2, "claim_write".into(), false),
                (a, g2, "edge_write".into(), true),
            ],
        );
        assert_eq!(p.eligible_agents, 1);
        assert_eq!(p.skipped_human, vec![h]);
        assert_eq!(p.memberships.len(), 3);
        let g1m = p.memberships.iter().find(|m| m.group == g1).expect("g1");
        assert_eq!(g1m.role, "admin");
        assert_eq!(g1m.grant, ADMIN_CLASSES.to_vec());
        let g2m = p.memberships.iter().find(|m| m.group == g2).expect("g2");
        assert_eq!(g2m.grant, vec!["evidence_write", "label_write"]);
        assert_eq!(g2m.already, vec!["claim_write", "edge_write"]);
        assert_eq!(g2m.expired, vec!["edge_write"]);
        assert_eq!(p.rows(), 8);
        assert_eq!(
            p.by_role.get("reader"),
            Some(&Tally {
                memberships: 1,
                rows: 0,
                already: 0
            })
        );
        assert_eq!(
            p.by_kind.get("team"),
            Some(&Tally {
                memberships: 2,
                rows: 6,
                already: 0
            })
        );
    }

    #[test]
    fn a_guard_refused_agent_leaves_the_plan_and_every_count() {
        let (a, b, g1, g2, g3) = (u(1), u(2), u(10), u(11), u(12));
        let mut p = plan(
            &[
                Eligible {
                    agent: a,
                    human_operator: false,
                    probe: true,
                },
                Eligible {
                    agent: b,
                    human_operator: false,
                    probe: false,
                },
            ],
            &[
                (a, g1, "personal".into(), "admin".into()),
                (a, g3, "team".into(), "writer".into()),
                (b, g2, "personal".into(), "admin".into()),
            ],
            &[],
        );
        assert_eq!(p.probe, BTreeSet::from([a]));
        assert_eq!((p.eligible_agents, p.rows()), (2, 16));
        p.skip_guarded(&BTreeSet::from([a]));
        assert_eq!(p.skipped_guard, vec![a]);
        assert_eq!((p.eligible_agents, p.rows()), (1, 6));
        assert!(p.memberships.iter().all(|m| m.agent == b));
        assert_eq!(
            p.by_kind.get("personal"),
            Some(&Tally {
                memberships: 1,
                rows: 6,
                already: 0
            })
        );
        assert_eq!(p.by_kind.get("team"), None);
        assert_eq!(p.by_role.get("writer"), None);
    }

    #[test]
    fn only_the_guards_human_or_role_refusal_is_a_skip() {
        let human = "AGS02: 0000 is a human or a role node; only an agent identity is given \
                     declared scopes";
        assert!(is_human_or_role_refusal(Some("55000"), human));
        assert!(!is_human_or_role_refusal(Some("23505"), human));
        assert!(!is_human_or_role_refusal(None, human));
        assert!(!is_human_or_role_refusal(
            Some("55000"),
            "AGS02: a scope is never back-dated (valid_from x is before now)"
        ));
        assert!(!is_human_or_role_refusal(
            Some("55000"),
            "AGS02: role attachment x is not a live attachment of agent y"
        ));
    }

    #[test]
    fn apply_needs_a_new_manifest_and_seed_a_count() {
        let fresh = std::env::temp_dir().join(format!("ags-{}.jsonl", Uuid::new_v4()));
        let s = |apply, count, out: Option<PathBuf>| SeedOptions {
            reason: "r".into(),
            apply,
            confirm_count: count,
            manifest_out: out,
        };
        assert!(validate_seed(&s(false, None, None)).is_ok());
        assert!(validate_seed(&s(true, None, Some(fresh.clone()))).is_err());
        assert!(validate_seed(&s(true, Some(1), None)).is_err());
        assert!(validate_seed(&s(true, Some(1), Some(fresh.clone()))).is_ok());
        assert!(validate_seed(&s(true, Some(1), Some(std::env::temp_dir()))).is_err());
        let g = GrantOptions {
            agent: u(1),
            group: u(2),
            classes: vec!["edge_write".into(), "edge_write".into()],
            reason: "r".into(),
            valid_from: None,
            valid_to: None,
            role_attachment: None,
            apply: false,
            manifest_out: None,
        };
        assert!(validate_grant(&g).is_err(), "a repeated class is refused");
        assert!(validate_grant(&GrantOptions {
            classes: vec!["edge_write".into()],
            ..g.clone()
        })
        .is_ok());
        assert!(validate_grant(&GrantOptions {
            classes: vec!["edge_write".into()],
            reason: " ".into(),
            ..g
        })
        .is_err());
    }

    #[test]
    fn a_manifest_line_round_trips() {
        let l = Line {
            op: Op::Revoked,
            scope_id: u(1),
            agent: u(2),
            group: u(3),
            action_class: "edge_write".into(),
            valid_from: Utc::now(),
            valid_to: None,
            role_attachment_id: Some(u(4)),
            reason: "why".into(),
        };
        let v = serde_json::to_value(&l).expect("ser");
        assert_eq!(v["op"], "revoked");
        let back: Line = serde_json::from_value(v).expect("de");
        assert_eq!(back, l);
    }
}
