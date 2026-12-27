//! `retype-agents`: store the right `agent_type` on listed agents that are
//! software and carry `'human'`, the column's default (backlog 9d4673a0).
//!
//! Creators now name the type at INSERT. The application role cannot change it
//! afterwards (migration 118), so this maintenance verb repairs a row written
//! before.
//!
//! # Rules
//!
//! * **An explicit list and an explicit type.** `--agents-file` names every
//!   agent and `--to` is `llm` or `software_agent`: the verb guesses neither.
//! * **Only a `'human'` row, and never a person's.** An agent typed anything
//!   else is refused, as is one that anything on record says is a person: a
//!   human-operator registration, a human OAuth client in any state (linked to
//!   the agent, or the one whose id the agent's key repeats, as
//!   `forget_convention` makes it), the principal label of a person's sign-in, an operator link that names it as
//!   the operator, an ORCID, authorship of a paper, or a merge of it into
//!   another author (which moves its papers there, migration 476), reverted or
//!   not. The absence of all of these proves nothing, so the dry run prints each row for the operator to
//!   read.
//! * **All or nothing.** One listed id that breaks a rule is printed as
//!   `REFUSED` and nothing is written, under `--apply` too (exit 3). An agent
//!   that already has the type is `UNCHANGED` and is not an error.
//! * **Dry run by default.** Without `--apply` the same statements, the audit
//!   row included, run in a transaction that is rolled back.
//! * **Confirmed.** `--apply` needs `--confirm-count N` and `--confirm-plan D`,
//!   the dry run's count and its digest of the ids, the type and the
//!   LEGACY-PARENT marks.
//! * **Audited.** One `agent.types_changed` row per run, listing every agent.
//! * **Reversible.** `--apply` needs `--manifest-out`, written and fsynced
//!   BEFORE the commit. `--reverse --manifest F` restores `'human'` on each
//!   agent the run left as it is now. One whose row has changed since (by a
//!   newer run or any other write), or that is attached to a role, is HELD
//!   with the reason and left alone (exit 3). A manifest whose run is not on
//!   record is refused.
//!
//! # What the type decides
//!
//! A registration accepts a parent typed `'human'` only when it is a legacy
//! fleet identity (migration 180), and any other parent only when its key is
//! derived or its properties name an `llm_model` (migration 459). A legacy
//! fleet identity with no `llm_model` would therefore stop being an accepted
//! parent, and is refused. One that has it stays accepted; what ends is
//! recording a legacy succession FROM it, which asks for the `'human'` default
//! itself. The dry run marks those agents `LEGACY-PARENT`: record their
//! successions first.
//!
//! An agent typed `'human'` is never attached to a role, and a retyped one can
//! be. An agent attached to a role holds that role's standing, and the
//! transactions that use it must be READ COMMITTED (migration 166).

use super::client_scope::Operator;
use super::manifest::Writer;
use super::reown_oauth_clients::{mode, plan_digest, validate_reason};
use super::write_scopes::{operator_json, LOCK_TIMEOUT};
use anyhow::{bail, Context};
use chrono::{DateTime, Utc};
use epigraph_db::{SecurityEventRepository, SecurityEventRow, SignerAgentType};
use serde_json::{json, Value};
use sqlx::{Acquire, PgConnection};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// The manifest header's `kind`.
pub const MANIFEST_KIND: &str = "retype-agents";
/// The audit row of an applied run.
pub const EVENT_APPLY: &str = "agent.types_changed";
/// The audit row of an applied reversal.
pub const EVENT_REVERSE: &str = "agent.types_restored";
/// The one type a forward run changes, and a reversal restores.
const HUMAN: &str = "human";

/// Parse `--to`.
///
/// # Errors
/// Anything but the two types software takes.
pub fn parse_type(s: &str) -> Result<SignerAgentType, String> {
    [SignerAgentType::Llm, SignerAgentType::SoftwareAgent]
        .into_iter()
        .find(|t| t.as_str() == s)
        .ok_or_else(|| "expected `llm` or `software_agent`".to_string())
}

/// The forward run's options.
#[derive(Debug, Clone)]
pub struct Options {
    pub agents: Vec<Uuid>,
    pub to: SignerAgentType,
    pub reason: String,
    pub apply: bool,
    pub confirm_count: Option<usize>,
    pub confirm_plan: Option<String>,
    pub manifest_out: Option<PathBuf>,
}

/// Refuse incomplete options before any connection is made.
///
/// # Errors
/// An empty list; a bad reason; under `--apply`, no `--confirm-count`, no
/// `--confirm-plan`, no `--manifest-out`, or a manifest path that already
/// exists.
pub fn validate(o: &Options) -> anyhow::Result<()> {
    validate_reason(&o.reason)?;
    if o.agents.is_empty() {
        bail!("--agents-file names no agent; nothing was changed");
    }
    if o.apply {
        if o.confirm_count.is_none() {
            bail!("--apply needs --confirm-count N: the dry run's agent count, repeated back");
        }
        if o.confirm_plan.is_none() {
            bail!("--apply needs --confirm-plan <the digest the dry run printed>");
        }
        let Some(path) = &o.manifest_out else {
            bail!("--apply needs --manifest-out FILE (the undo manifest; it must not exist)");
        };
        if path.exists() {
            bail!(
                "manifest {} exists; a manifest is never overwritten (choose a new path)",
                path.display()
            );
        }
    }
    Ok(())
}

/// One listed agent as the run found it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Agent {
    pub id: Uuid,
    pub display_name: Option<String>,
    pub agent_type: String,
    pub key_kind: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// The roles it is attached to and not detached from.
    pub roles: Option<String>,
    /// Migration 180's rule: a legacy succession may be recorded from it.
    pub legacy_parent: bool,
    /// `properties` names the model: what a registration asks of a parent that
    /// is not typed `'human'`.
    pub has_llm_model: bool,
    /// What on record says this is a person.
    pub person: Option<String>,
}

impl Agent {
    fn name(&self) -> &str {
        self.display_name.as_deref().unwrap_or("")
    }
}

const COLUMNS: &str = "a.id, a.display_name::text AS display_name, \
     a.agent_type::text AS agent_type, a.key_kind::text AS key_kind, a.created_at, \
     a.updated_at, \
     (SELECT string_agg(r.role, ', ' ORDER BY r.role) FROM public.role_agents r \
       WHERE r.agent_id = a.id AND r.detached_at IS NULL) AS roles, \
     public.epigraph_is_legacy_fleet_parent(a.id) AS legacy_parent, \
     COALESCE(a.properties ? 'llm_model', false) AS has_llm_model, \
     CASE \
       WHEN EXISTS (SELECT 1 FROM public.human_operators h WHERE h.agent_id = a.id) \
         THEN 'a registered human operator' \
       WHEN EXISTS (SELECT 1 FROM public.oauth_clients c \
                     WHERE c.agent_id = a.id AND c.client_type = 'human') \
         THEN 'a human OAuth client names it' \
       WHEN EXISTS (SELECT 1 FROM public.oauth_clients c \
                     WHERE c.client_type = 'human' \
                       AND a.public_key = uuid_send(c.id) || uuid_send(c.id)) \
         THEN 'it stands for a human OAuth client' \
       WHEN 'oauth-principal' = ANY (COALESCE(a.labels, '{}'::text[])) \
         THEN 'the principal of a person''s sign-in' \
       WHEN EXISTS (SELECT 1 FROM public.operator_links l WHERE l.operator_id = a.id) \
         THEN 'an operator link names it as the operator' \
       WHEN a.orcid IS NOT NULL THEN 'it has an ORCID' \
       WHEN EXISTS (SELECT 1 FROM public.edges e \
                     WHERE e.source_id = a.id AND e.source_type = 'agent' \
                       AND e.target_type = 'paper' AND lower(e.relationship) = 'authored') \
         THEN 'it is an author of a paper' \
       WHEN EXISTS (SELECT 1 FROM public.agent_merges m WHERE m.merged_agent_id = a.id) \
         THEN 'it was merged into another author' \
     END AS person";

async fn set_lock_timeout(conn: &mut PgConnection) -> anyhow::Result<()> {
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(LOCK_TIMEOUT)
        .execute(conn)
        .await
        .context("setting lock_timeout")?;
    Ok(())
}

/// Lock the listed agents in id order, then read them: the read is a second
/// statement, so it sees what a transaction the lock waited for committed.
async fn lock_agents(
    conn: &mut PgConnection,
    ids: &[Uuid],
) -> anyhow::Result<BTreeMap<Uuid, Agent>> {
    sqlx::query(
        "SELECT 1 FROM public.agents a WHERE a.id = ANY($1) ORDER BY a.id FOR NO KEY UPDATE OF a",
    )
    .bind(ids)
    .execute(&mut *conn)
    .await
    .with_context(|| {
        format!(
            "locking the listed agents (a wait over {LOCK_TIMEOUT} means another transaction \
             holds one: nothing was written, re-run)"
        )
    })?;
    let rows: Vec<Agent> = sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM public.agents a WHERE a.id = ANY($1)"
    ))
    .bind(ids)
    .fetch_all(conn)
    .await
    .context("reading the listed agents")?;
    Ok(rows.into_iter().map(|a| (a.id, a)).collect())
}

/// Set one agent's type, only while it is still `from`. Returns the row's new
/// `updated_at`, which any later change to the row moves (its trigger).
async fn swap_type(
    conn: &mut PgConnection,
    agent: Uuid,
    from: &str,
    to: &str,
) -> anyhow::Result<DateTime<Utc>> {
    let at: Option<DateTime<Utc>> = sqlx::query_scalar(
        "UPDATE public.agents SET agent_type = $3, updated_at = now() \
          WHERE id = $1 AND agent_type = $2 RETURNING updated_at",
    )
    .bind(agent)
    .bind(from)
    .bind(to)
    .fetch_optional(conn)
    .await
    .with_context(|| format!("setting the type of agent {agent}"))?;
    at.with_context(|| format!("agent {agent} changed under its row lock; nothing was written"))
}

/// The run's one audit row.
async fn audit(
    conn: &mut PgConnection,
    event_type: &str,
    operator: &Operator,
    reason: &str,
    agents: &[Value],
    reverses: Option<Uuid>,
) -> anyhow::Result<Uuid> {
    let (client_addr, application_name) = SecurityEventRepository::connection_origin_conn(conn)
        .await
        .context("reading the connection's origin")?;
    let mut who = operator_json(operator);
    who["session_user"] = json!(operator.session_user);
    who["client_addr"] = json!(client_addr);
    who["application_name"] = json!(application_name);
    let id = Uuid::new_v4();
    SecurityEventRepository::log_conn(
        conn,
        &SecurityEventRow {
            id,
            event_type: event_type.to_string(),
            agent_id: None,
            success: Some(true),
            details: json!({
                "tool": "epigraph-operator",
                "command": MANIFEST_KIND,
                "operator": who,
                "count": agents.len(),
                "agents": agents,
                "reverses": reverses,
                "reason": reason,
            }),
            ip_address: client_addr,
            user_agent: None,
            correlation_id: None,
            created_at: Utc::now(),
        },
    )
    .await
    .context("writing the audit row")?;
    Ok(id)
}

/// What a forward run found and did.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub to: SignerAgentType,
    /// Agents retyped (or that would be), as they were before.
    pub changed: Vec<Agent>,
    /// Agents that already had the type.
    pub unchanged: Vec<Uuid>,
    /// Listed ids that break a rule. Non-empty: nothing was written.
    pub refused: Vec<(Uuid, String)>,
    /// `None` when nothing changed.
    pub audit_event_id: Option<Uuid>,
    /// What `--confirm-plan` repeats back.
    pub digest: String,
    /// Whether `--apply` was given.
    pub apply: bool,
    /// Whether anything was committed.
    pub applied: bool,
    pub manifest: Option<PathBuf>,
}

impl Outcome {
    /// 3 when a listed id was refused, else 0.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        if self.refused.is_empty() {
            0
        } else {
            3
        }
    }
}

/// Retype every listed agent, in one transaction committed only under `apply`,
/// with no refused id, and when the count and the digest are the dry run's.
///
/// # Errors
/// Invalid options; the count or the digest differs; the manifest cannot be
/// written; a statement fails. Nothing is committed then.
pub async fn run(
    conn: &mut PgConnection,
    opts: &Options,
    operator: &Operator,
) -> anyhow::Result<Outcome> {
    validate(opts)?;
    let reason = opts.reason.trim();
    let to = opts.to.as_str();
    let mut tx = conn.begin().await.context("beginning the transaction")?;
    set_lock_timeout(&mut tx).await?;

    let mut found = lock_agents(&mut tx, &opts.agents).await?;
    let (mut changed, mut unchanged, mut refused) = (Vec::new(), Vec::new(), Vec::new());
    let mut seen = HashSet::new();
    for id in opts.agents.iter().filter(|id| seen.insert(**id)) {
        let Some(a) = found.remove(id) else {
            refused.push((*id, "no agent has this id".to_string()));
            continue;
        };
        if a.agent_type == to {
            unchanged.push(*id);
        } else if a.agent_type != HUMAN {
            refused.push((
                *id,
                format!("typed {:?}; only a \"human\" row is retyped", a.agent_type),
            ));
        } else if let Some(why) = &a.person {
            refused.push((*id, format!("{:?}\t{why}, so it stays \"human\"", a.name())));
        } else if a.legacy_parent && !a.has_llm_model {
            refused.push((
                *id,
                format!(
                    "{:?}\ta legacy fleet parent with no llm_model: once retyped, no \
                     registration could name it as its parent",
                    a.name()
                ),
            ));
        } else {
            changed.push(a);
        }
    }

    let digest = plan_digest(changed.iter().map(|a| {
        let mark = if a.legacy_parent {
            " LEGACY-PARENT"
        } else {
            ""
        };
        format!("{} {to}{mark}", a.id)
    }));
    let mut out = Outcome {
        to: opts.to,
        changed,
        unchanged,
        refused,
        audit_event_id: None,
        digest,
        apply: opts.apply,
        applied: false,
        manifest: None,
    };
    if !out.refused.is_empty() {
        tx.rollback().await.context("rolling back")?;
        return Ok(out);
    }
    if opts.apply && opts.confirm_count != Some(out.changed.len()) {
        tx.rollback().await.context("rolling back")?;
        bail!(
            "--confirm-count {} does not match the {} agent(s) this run would change; nothing \
             was written. Re-run the dry run and confirm its count.",
            opts.confirm_count.unwrap_or_default(),
            out.changed.len()
        );
    }
    if opts.apply && opts.confirm_plan.as_deref() != Some(out.digest.as_str()) {
        tx.rollback().await.context("rolling back")?;
        bail!(
            "--confirm-plan is not the digest of this run's agents, type and marks ({}). Nothing was \
             written. Re-run the dry run and read its AGENT lines.",
            out.digest
        );
    }
    if out.changed.is_empty() {
        tx.rollback().await.context("rolling back")?;
        return Ok(out);
    }

    let mut lines = Vec::with_capacity(out.changed.len());
    for a in &out.changed {
        let at = swap_type(&mut tx, a.id, HUMAN, to).await?;
        lines.push(json!({
            "agent": a.id, "type_before": HUMAN, "type_after": to, "updated_at": at,
        }));
    }
    out.audit_event_id = Some(audit(&mut tx, EVENT_APPLY, operator, reason, &lines, None).await?);

    if !opts.apply {
        tx.rollback().await.context("rolling back the dry run")?;
        return Ok(out);
    }
    let path = opts.manifest_out.as_ref().expect("validated");
    let mut w = Writer::create_new(
        path,
        &json!({
            "kind": MANIFEST_KIND,
            "version": 1,
            "type_after": to,
            "reason": reason,
            "session_user": operator.session_user,
            "audit_event_id": out.audit_event_id,
            "agents": lines.len(),
            "created_at": Utc::now(),
        }),
    )?;
    w.append_values(&lines)?;
    tx.commit().await.context("committing")?;
    out.applied = true;
    out.manifest = Some(path.clone());
    Ok(out)
}

/// The forward run's report lines. A display name is quoted, so it cannot
/// forge a line.
#[must_use]
pub fn describe(o: &Outcome) -> Vec<String> {
    let to = o.to.as_str();
    let legacy = o.changed.iter().filter(|a| a.legacy_parent).count();
    let mut out = vec![format!(
        "{}: retype-agents to {to}: {} agent(s) to change ({legacy} LEGACY-PARENT), {} \
         unchanged, {} refused",
        mode(o.apply, o.applied),
        o.changed.len(),
        o.unchanged.len(),
        o.refused.len()
    )];
    for a in &o.changed {
        out.push(format!(
            "AGENT\t{}\t{:?}\tkey_kind={}\tcreated={}\ttype {HUMAN} -> {to}{}",
            a.id,
            a.name(),
            a.key_kind,
            a.created_at.to_rfc3339(),
            if a.legacy_parent {
                "\tLEGACY-PARENT"
            } else {
                ""
            }
        ));
    }
    for id in &o.unchanged {
        out.push(format!("UNCHANGED\t{id}\talready {to}"));
    }
    for (id, why) in &o.refused {
        out.push(format!("REFUSED\t{id}\t{why}"));
    }
    if !o.refused.is_empty() {
        out.push("nothing was written: correct the list and run again".to_string());
        return out;
    }
    if o.changed.is_empty() {
        out.push("nothing to do".to_string());
        return out;
    }
    if legacy > 0 {
        out.push(
            "LEGACY-PARENT: no legacy succession can be recorded from these agents once they are \
             retyped; record it first"
                .to_string(),
        );
    }
    if let Some(id) = o.audit_event_id {
        out.push(format!(
            "AUDIT\t{id}{}",
            if o.applied { "" } else { " (rolled back)" }
        ));
    }
    out.push(match &o.manifest {
        Some(m) => format!(
            "manifest {} (reverse: retype-agents --reverse --manifest {} --reason TEXT --apply)",
            m.display(),
            m.display()
        ),
        None => format!(
            "re-run with --apply --confirm-count {} --confirm-plan {} --manifest-out FILE",
            o.changed.len(),
            o.digest
        ),
    });
    out
}

/// A forward run's manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub audit_event_id: Uuid,
    pub type_after: SignerAgentType,
    /// Each agent, and its row's `updated_at` as the run left it.
    pub agents: Vec<(Uuid, DateTime<Utc>)>,
}

/// Read a forward manifest.
///
/// # Errors
/// The file cannot be read, is not this verb's, names no audit row or type,
/// holds fewer or more lines than its header counts, or a line is malformed.
pub fn read_manifest(path: &Path) -> anyhow::Result<Manifest> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let header: Value = serde_json::from_str(lines.next().context("the manifest is empty")?)
        .context("the manifest header is not JSON")?;
    if header["kind"] != MANIFEST_KIND {
        bail!(
            "{} is not a {MANIFEST_KIND} manifest (header kind {})",
            path.display(),
            header["kind"]
        );
    }
    let audit_event_id = header["audit_event_id"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .context("the manifest header names no audit_event_id")?;
    let type_after = header["type_after"]
        .as_str()
        .and_then(|s| parse_type(s).ok())
        .context("the manifest header names no type_after")?;
    let mut agents = Vec::new();
    for (n, line) in lines.enumerate() {
        let v: Value = serde_json::from_str(line)
            .with_context(|| format!("manifest line {} is not JSON", n + 2))?;
        if v["type_before"] != HUMAN || v["type_after"] != type_after.as_str() {
            bail!("manifest line {}: not a change this verb makes", n + 2);
        }
        agents.push((
            v["agent"]
                .as_str()
                .and_then(|s| s.parse().ok())
                .with_context(|| format!("manifest line {}: agent is not a uuid", n + 2))?,
            v["updated_at"]
                .as_str()
                .and_then(|s| s.parse().ok())
                .with_context(|| format!("manifest line {}: updated_at is not a time", n + 2))?,
        ));
    }
    if header["agents"].as_u64() != u64::try_from(agents.len()).ok() {
        bail!(
            "{} counts {} agent(s) but holds {}; refusing a damaged manifest",
            path.display(),
            header["agents"],
            agents.len()
        );
    }
    Ok(Manifest {
        audit_event_id,
        type_after,
        agents,
    })
}

/// What a reversal does with one recorded agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reversed {
    Restored,
    /// It is already `'human'`.
    Already,
    Held(String),
}

/// What a reversal did.
#[derive(Debug, Clone)]
pub struct ReverseOutcome {
    /// The audit row of the run being reversed.
    pub reverses: Uuid,
    pub type_after: SignerAgentType,
    pub agents: Vec<(Uuid, Reversed)>,
    pub audit_event_id: Option<Uuid>,
    /// Whether `--apply` was given.
    pub apply: bool,
}

impl ReverseOutcome {
    /// 3 when an agent was held, else 0.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        if self
            .agents
            .iter()
            .any(|(_, r)| matches!(r, Reversed::Held(_)))
        {
            3
        } else {
            0
        }
    }
}

/// Restore `'human'` on each agent a manifest recorded and nothing has changed
/// since, in one transaction committed only under `apply`.
///
/// # Errors
/// A bad reason; the manifest cannot be read, or its run is not on record; a
/// statement fails.
pub async fn reverse(
    conn: &mut PgConnection,
    manifest: &Path,
    reason: &str,
    apply: bool,
    operator: &Operator,
) -> anyhow::Result<ReverseOutcome> {
    validate_reason(reason)?;
    let m = read_manifest(manifest)?;
    let after = m.type_after.as_str();
    let mut tx = conn.begin().await.context("beginning the transaction")?;
    set_lock_timeout(&mut tx).await?;
    // The run is on record: a manifest is written before the commit, so one can
    // outlive a run that never happened.
    let on_record: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM public.security_events WHERE id = $1 AND event_type = $2)",
    )
    .bind(m.audit_event_id)
    .bind(EVENT_APPLY)
    .fetch_one(&mut *tx)
    .await
    .context("looking up the run's audit row")?;
    if !on_record {
        bail!(
            "no run is on record with audit row {}: the manifest's run was not committed; \
             nothing was changed",
            m.audit_event_id
        );
    }
    // An attachment takes these two locks before it reads the agent's type
    // (migration 166), so none is made between the read below and the commit.
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtext('epigraph.operator_links')), \
                pg_advisory_xact_lock(hashtext('epigraph.role_agents'))",
    )
    .execute(&mut *tx)
    .await
    .context("waiting for role attachments in progress")?;
    let ids: Vec<Uuid> = m.agents.iter().map(|(id, _)| *id).collect();
    let now = lock_agents(&mut tx, &ids).await?;
    let mut agents = Vec::with_capacity(m.agents.len());
    let mut lines = Vec::new();
    for (id, left_at) in m.agents {
        let state = match now.get(&id) {
            None => Reversed::Held("the agent no longer exists".to_string()),
            Some(a) if a.agent_type == HUMAN => Reversed::Already,
            Some(a) if a.agent_type != after => {
                Reversed::Held(format!("retyped to {:?} since the run", a.agent_type))
            }
            Some(Agent {
                roles: Some(roles), ..
            }) => Reversed::Held(format!("attached to a role since the run ({roles})")),
            Some(a) if a.updated_at != left_at => Reversed::Held(format!(
                "changed since the run (at {})",
                a.updated_at.to_rfc3339()
            )),
            Some(_) => {
                swap_type(&mut tx, id, after, HUMAN).await?;
                lines.push(json!({"agent": id, "type_before": after, "type_after": HUMAN}));
                Reversed::Restored
            }
        };
        agents.push((id, state));
    }
    let audit_event_id = if lines.is_empty() {
        None
    } else {
        Some(
            audit(
                &mut tx,
                EVENT_REVERSE,
                operator,
                reason.trim(),
                &lines,
                Some(m.audit_event_id),
            )
            .await?,
        )
    };
    if apply {
        tx.commit().await.context("committing")?;
    } else {
        tx.rollback().await.context("rolling back the dry run")?;
    }
    Ok(ReverseOutcome {
        reverses: m.audit_event_id,
        type_after: m.type_after,
        agents,
        audit_event_id,
        apply,
    })
}

/// The reversal's report lines.
#[must_use]
pub fn describe_reverse(o: &ReverseOutcome) -> Vec<String> {
    let restored = o
        .agents
        .iter()
        .filter(|(_, r)| *r == Reversed::Restored)
        .count();
    let mut out = vec![
        format!(
            "{}: retype-agents --reverse: {restored} of {} agent(s) restored",
            mode(o.apply, o.apply && restored > 0),
            o.agents.len()
        ),
        format!("REVERSES\tthe run of audit row {}", o.reverses),
    ];
    for (id, state) in &o.agents {
        out.push(match state {
            Reversed::Restored => {
                format!("RESTORED\t{id}\ttype {} -> {HUMAN}", o.type_after.as_str())
            }
            Reversed::Already => format!("ALREADY\t{id}\ttype {HUMAN}"),
            Reversed::Held(why) => format!("HELD\t{id}\t{why}"),
        });
    }
    if let Some(id) = o.audit_event_id {
        out.push(format!(
            "AUDIT\t{id}{}",
            if o.apply { "" } else { " (rolled back)" }
        ));
    }
    out
}
