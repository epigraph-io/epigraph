//! `backfill-snapshot-groups`: record the tenancy group of listed agent prompt
//! snapshots that name none (backlog d5d04461).
//!
//! # Why this exists
//!
//! Since migration 388 a non-admin operator reads a prompt snapshot only when
//! it writes the snapshot's `group_id`, and a snapshot with no group is
//! readable by admins only. The host attestor names the group of a snapshot it
//! registers now; a snapshot of a PAST state gets one only from an operator.
//!
//! # The rules
//!
//! * **There is no reversal.** 388's guard refuses to change or clear a
//!   recorded group (55000), for every role. The dry run and the count are the
//!   only chance to catch a wrong line.
//! * **Maintenance DSN only**, through [`super::connect`], by the path 388
//!   leaves open: `UPDATE (group_id)` from NULL to a group.
//! * **An explicit list.** `--list` is a tab-separated file of
//!   `agent<TAB>folder<TAB>group` lines. Folder is the snapshot's
//!   `context_key`, matched exactly. A line covers every group-less snapshot
//!   of that agent in that folder. The verb never guesses a group.
//! * **A recorded group is reported (`ALREADY-SET`) and never touched.**
//! * **All or nothing.** A line that matches no snapshot, or names a group
//!   that is unknown, not active, or the world or seed group, is `REFUSED` and
//!   nothing is written, under `--apply` too (exit 3).
//! * **One folder, one group.** A line whose group differs from one already
//!   recorded for that folder, under any agent, or from one another line of the
//!   list gives it, is `REFUSED` unless `--allow-group-mismatch` is given: an
//!   agent identity changes with the model or the prompt, the folder's group
//!   does not. Each other group is printed (`OTHER-GROUP`), refused or not.
//! * **A line must give the snapshot a reader.** A line that would set a
//!   snapshot whose agent has no human operator, or one who does not write the
//!   group, is `REFUSED` unless `--allow-unreadable` is given. The group's kind
//!   is printed.
//! * **What stays admin-only is listed.** 388 has no place to record that a
//!   snapshot is admin-only on purpose, so every group-less snapshot the list
//!   does not cover is printed as `ADMIN-ONLY`.
//! * **Who will read it is printed.** Each line names the agent's human
//!   operator and whether that person writes the group, which is 388's test.
//! * **Dry run by default**, the real statements rolled back; `--apply` needs
//!   `--confirm-count N` (snapshots), `--confirm-plan D` (the dry run's digest
//!   of every snapshot, group, reader and other group) and `--manifest-out` (a record of
//!   what was set, fsynced before the commit).
//! * **Audited.** One `operator.snapshot_groups_recorded` row per run, naming
//!   the flags it ran with.

use super::client_scope::Operator;
use super::manifest::Writer;
use super::reown_oauth_clients::{mode, plan_digest, validate_reason};
use super::write_scopes::{operator_json, LOCK_TIMEOUT};
use super::{SEED, WORLD};
use anyhow::{bail, Context};
use chrono::{DateTime, Utc};
use epigraph_db::{SecurityEventRepository, SecurityEventRow};
use serde_json::{json, Value};
use sqlx::{Acquire, PgConnection};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// The manifest header's `kind`.
pub const MANIFEST_KIND: &str = "backfill-snapshot-groups";
/// The audit row of an applied run.
pub const EVENT: &str = "operator.snapshot_groups_recorded";

/// One line of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub agent: Uuid,
    pub folder: String,
    pub group: Uuid,
}

/// Parse the list: `agent<TAB>folder<TAB>group`, blank lines and `#` comments
/// ignored.
///
/// # Errors
/// A malformed line, an (agent, folder) pair listed twice, or an empty list.
pub fn parse_list(text: &str) -> anyhow::Result<Vec<Entry>> {
    let mut out: Vec<Entry> = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let [agent, folder, group] = fields[..] else {
            bail!(
                "line {}: expected agent<TAB>folder<TAB>group, found {} field(s)",
                n + 1,
                fields.len()
            );
        };
        let uuid = |what: &str, s: &str| {
            Uuid::parse_str(s.trim())
                .with_context(|| format!("line {}: {what} {s:?} is not a uuid", n + 1))
        };
        let e = Entry {
            agent: uuid("agent", agent)?,
            folder: folder.to_string(),
            group: uuid("group", group)?,
        };
        if out
            .iter()
            .any(|x| x.agent == e.agent && x.folder == e.folder)
        {
            bail!(
                "line {}: agent {} folder {:?} is listed twice",
                n + 1,
                e.agent,
                e.folder
            );
        }
        out.push(e);
    }
    if out.is_empty() {
        bail!("the list names no snapshot; nothing was changed");
    }
    Ok(out)
}

/// The run's options.
#[derive(Debug, Clone)]
pub struct Options {
    pub entries: Vec<Entry>,
    pub reason: String,
    pub apply: bool,
    pub confirm_count: Option<usize>,
    pub confirm_plan: Option<String>,
    pub manifest_out: Option<PathBuf>,
    /// Accept a line whose folder has another group, recorded or listed.
    pub allow_group_mismatch: bool,
    /// Accept a line whose snapshots no operator will read.
    pub allow_unreadable: bool,
}

impl Options {
    /// Refuse incomplete options, before any connection.
    ///
    /// # Errors
    /// A bad reason; under `--apply`, no `--confirm-count`, no
    /// `--confirm-plan`, no `--manifest-out`, or a manifest path that exists.
    pub fn validate(&self) -> anyhow::Result<()> {
        validate_reason(&self.reason)?;
        if !self.apply {
            return Ok(());
        }
        if self.confirm_count.is_none() {
            bail!(
                "--apply needs --confirm-count N: the number of snapshots the dry run would \
                 set, repeated back. A recorded group can never be changed or cleared"
            );
        }
        if self.confirm_plan.is_none() {
            bail!("--apply needs --confirm-plan <the digest the dry run printed>");
        }
        match &self.manifest_out {
            None => bail!("--apply needs --manifest-out FILE (the record of what was set)"),
            Some(p) if p.exists() => bail!(
                "manifest {} exists; a manifest is never overwritten (choose a new path)",
                p.display()
            ),
            Some(_) => Ok(()),
        }
    }
}

/// Read and parse the list file.
///
/// # Errors
/// The file cannot be read, or [`parse_list`] refuses it.
pub fn read_list(list: &Path) -> anyhow::Result<Vec<Entry>> {
    let text =
        std::fs::read_to_string(list).with_context(|| format!("reading {}", list.display()))?;
    parse_list(&text).with_context(|| list.display().to_string())
}

/// One snapshot row.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Snapshot {
    pub id: Uuid,
    pub agent_id: Uuid,
    pub context_key: String,
    pub group_id: Option<Uuid>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

/// Another group of a line's folder.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct OtherGroup {
    pub folder: String,
    pub group: Uuid,
    pub agent: Uuid,
    /// Recorded on a snapshot; else named by another line of the list.
    pub recorded: bool,
}

impl OtherGroup {
    fn describe(&self) -> String {
        let how = if self.recorded { "recorded" } else { "listed" };
        format!("{} {how} for agent {}", self.group, self.agent)
    }
}

/// What the run found for one line.
#[derive(Debug, Clone)]
pub struct Line {
    pub entry: Entry,
    pub group_name: String,
    pub group_kind: String,
    /// The agent's human operator, if it has one.
    pub operator: Option<Uuid>,
    /// Whether that person writes the group, so reads the snapshots.
    pub operator_reads: bool,
    pub set: Vec<Snapshot>,
    pub already: Vec<Snapshot>,
    /// The folder's other groups, under any agent.
    pub others: Vec<OtherGroup>,
}

/// What a run found and did.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub lines: Vec<Line>,
    /// Lines that cannot be applied. Non-empty: nothing was written.
    pub refused: Vec<(Entry, String)>,
    /// The other groups of each refused line's folder.
    pub refused_others: Vec<(Entry, OtherGroup)>,
    /// Group-less snapshots the list does not cover.
    pub admin_only: Vec<Snapshot>,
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
    /// How many snapshots get a group.
    #[must_use]
    pub fn count(&self) -> usize {
        self.lines.iter().map(|l| l.set.len()).sum()
    }

    /// 3 when a line was refused, else 0.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        if self.refused.is_empty() {
            0
        } else {
            3
        }
    }
}

/// Record the listed groups, in one transaction committed only under `apply`,
/// with no refused line, and when the snapshot count equals `confirm_count`.
///
/// # Errors
/// The count or the plan digest differs; the manifest cannot be written; a statement fails.
/// Nothing is committed then.
pub async fn run(
    conn: &mut PgConnection,
    opts: &Options,
    operator: &Operator,
) -> anyhow::Result<Outcome> {
    let reason = opts.reason.trim();
    let mut tx = conn.begin().await.context("beginning the transaction")?;
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(LOCK_TIMEOUT)
        .execute(&mut *tx)
        .await
        .context("setting lock_timeout")?;

    let group_ids: Vec<Uuid> = opts.entries.iter().map(|e| e.group).collect();
    let groups: BTreeMap<Uuid, (String, String, String)> =
        sqlx::query_as::<_, (Uuid, Option<String>, String, String)>(
            "SELECT g.id, g.display_name::text, g.status::text, g.kind::text FROM groups g \
              WHERE g.id = ANY($1) ORDER BY g.id FOR SHARE OF g",
        )
        .bind(&group_ids)
        .fetch_all(&mut *tx)
        .await
        .context("reading the groups")?
        .into_iter()
        .map(|(id, name, status, kind)| (id, (name.unwrap_or_default(), status, kind)))
        .collect();

    let agents: Vec<Uuid> = opts.entries.iter().map(|e| e.agent).collect();
    let snapshots: Vec<Snapshot> = sqlx::query_as(
        "SELECT s.id, s.agent_id, s.context_key, s.group_id, s.first_seen, s.last_seen \
           FROM agent_prompt_snapshots s WHERE s.agent_id = ANY($1) \
          ORDER BY s.id FOR UPDATE OF s",
    )
    .bind(&agents)
    .fetch_all(&mut *tx)
    .await
    .with_context(|| {
        format!(
            "locking the agents' snapshots (a wait over {LOCK_TIMEOUT} means another transaction \
             holds one: nothing was written, re-run)"
        )
    })?;

    // Read after the locks. A recorded group never changes (388).
    let folders: Vec<&str> = opts.entries.iter().map(|e| e.folder.as_str()).collect();
    let mut folder_groups: Vec<OtherGroup> = sqlx::query_as(
        "SELECT DISTINCT s.context_key AS folder, s.group_id AS \"group\", \
                s.agent_id AS agent, true AS recorded \
           FROM agent_prompt_snapshots s \
          WHERE s.group_id IS NOT NULL AND s.context_key = ANY($1) \
          ORDER BY 1, 2, 3",
    )
    .bind(&folders)
    .fetch_all(&mut *tx)
    .await
    .context("reading the groups recorded for the listed folders")?;
    folder_groups.extend(opts.entries.iter().map(|e| OtherGroup {
        folder: e.folder.clone(),
        group: e.group,
        agent: e.agent,
        recorded: false,
    }));

    let (mut lines, mut refused, mut refused_others) = (Vec::new(), Vec::new(), Vec::new());
    for e in &opts.entries {
        let (set, already): (Vec<Snapshot>, Vec<Snapshot>) = snapshots
            .iter()
            .filter(|s| s.agent_id == e.agent && s.context_key == e.folder)
            .cloned()
            .partition(|s| s.group_id.is_none());
        let why = if e.group == WORLD || e.group == SEED {
            Some("the world and seed groups own no prompt snapshot".to_string())
        } else {
            match groups.get(&e.group) {
                None => Some("no group has this id".to_string()),
                Some((_, s, _)) if s != "active" => Some(format!("the group is {s}, not active")),
                Some(_) if set.is_empty() && already.is_empty() => {
                    Some("no snapshot of this agent in this folder".to_string())
                }
                Some(_) => None,
            }
        };
        let others: Vec<OtherGroup> = folder_groups
            .iter()
            .filter(|o| o.folder == e.folder && o.group != e.group)
            .cloned()
            .collect();
        if let Some(why) = why {
            refused_others.extend(others.into_iter().map(|o| (e.clone(), o)));
            refused.push((e.clone(), why));
            continue;
        }
        // 388's own read test, for the person 161's gate admits.
        let (human, reads): (Option<Uuid>, bool) = sqlx::query_as(
            "SELECT h.id, COALESCE(public.epigraph_operator_writes_group(h.id, $2), false) \
               FROM (SELECT public.epigraph_human_of($1, false) AS id) h",
        )
        .bind(e.agent)
        .bind(e.group)
        .fetch_one(&mut *tx)
        .await
        .context("reading the agent's operator")?;
        let (group_name, _, group_kind) = groups[&e.group].clone();
        let line = Line {
            entry: e.clone(),
            group_name,
            group_kind,
            operator: human,
            operator_reads: reads,
            set,
            already,
            others,
        };
        let mut why = Vec::new();
        if !line.others.is_empty() && !opts.allow_group_mismatch {
            let others: Vec<String> = line.others.iter().map(OtherGroup::describe).collect();
            why.push(format!(
                "this folder has another group: {} (--allow-group-mismatch records the listed \
                 group all the same)",
                others.join(", ")
            ));
        }
        if !line.set.is_empty() && !line.operator_reads && !opts.allow_unreadable {
            why.push(format!(
                "{} the {} group, so only admins would read the snapshot (--allow-unreadable \
                 records it all the same)",
                line.operator.map_or_else(
                    || "the agent has no human operator to write".to_string(),
                    |o| format!("the agent's operator {o} does not write")
                ),
                line.group_kind
            ));
        }
        if why.is_empty() {
            lines.push(line);
        } else {
            refused_others.extend(line.others.into_iter().map(|o| (e.clone(), o)));
            refused.push((e.clone(), why.join("; ")));
        }
    }

    let covered: Vec<Uuid> = lines
        .iter()
        .flat_map(|l| l.set.iter().map(|s| s.id))
        .collect();
    let admin_only: Vec<Snapshot> = sqlx::query_as(
        "SELECT s.id, s.agent_id, s.context_key, s.group_id, s.first_seen, s.last_seen \
           FROM agent_prompt_snapshots s \
          WHERE s.group_id IS NULL AND s.id <> ALL($1) \
          ORDER BY s.agent_id, s.context_key, s.first_seen, s.id",
    )
    .bind(&covered)
    .fetch_all(&mut *tx)
    .await
    .context("listing the snapshots left with no group")?;

    let digest = plan_digest(lines.iter().flat_map(|l| {
        let others: Vec<String> = l.others.iter().map(OtherGroup::describe).collect();
        l.set.iter().map(move |s| {
            format!(
                "{} {} {} {} {}",
                s.id,
                l.entry.group,
                l.operator.map_or_else(String::new, |u| u.to_string()),
                l.operator_reads,
                others.join(",")
            )
        })
    }));
    let mut out = Outcome {
        digest,
        apply: opts.apply,
        lines,
        refused,
        refused_others,
        admin_only,
        audit_event_id: None,
        applied: false,
        manifest: None,
    };
    if !out.refused.is_empty() {
        tx.rollback().await.context("rolling back")?;
        return Ok(out);
    }
    if opts.apply && opts.confirm_count != Some(out.count()) {
        tx.rollback().await.context("rolling back")?;
        bail!(
            "--confirm-count {} does not match the {} snapshot(s) this run would set; nothing \
             was written. Re-run the dry run and confirm its count.",
            opts.confirm_count.unwrap_or_default(),
            out.count()
        );
    }
    if opts.apply && opts.confirm_plan.as_deref() != Some(out.digest.as_str()) {
        tx.rollback().await.context("rolling back")?;
        bail!(
            "--confirm-plan is not the digest of this run's snapshots, groups, readers and other \
             groups ({}): \
             they changed since the dry run. Nothing was written. Re-run the dry run and read \
             its LINE, SET and OTHER-GROUP lines.",
            out.digest
        );
    }
    if out.count() == 0 {
        tx.rollback().await.context("rolling back")?;
        return Ok(out);
    }

    // By id, not by folder: a folder name is shown only to those who may read
    // the snapshot.
    let mut records: Vec<Value> = Vec::new();
    for l in &out.lines {
        for s in &l.set {
            let n = sqlx::query(
                "UPDATE agent_prompt_snapshots SET group_id = $2 \
                  WHERE id = $1 AND group_id IS NULL",
            )
            .bind(s.id)
            .bind(l.entry.group)
            .execute(&mut *tx)
            .await
            .with_context(|| format!("recording the group of snapshot {}", s.id))?
            .rows_affected();
            if n != 1 {
                bail!(
                    "snapshot {} was not updated ({n} rows); nothing was written",
                    s.id
                );
            }
            records.push(json!({
                "snapshot": s.id,
                "agent": s.agent_id,
                "group": l.entry.group,
            }));
        }
    }

    let (client_addr, application_name) = SecurityEventRepository::connection_origin_conn(&mut tx)
        .await
        .context("reading the connection's origin")?;
    let mut who = operator_json(operator);
    who["session_user"] = json!(operator.session_user);
    who["client_addr"] = json!(client_addr);
    who["application_name"] = json!(application_name);
    let audit_event_id = Uuid::new_v4();
    SecurityEventRepository::log_conn(
        &mut tx,
        &SecurityEventRow {
            id: audit_event_id,
            event_type: EVENT.to_string(),
            agent_id: None,
            success: Some(true),
            details: json!({
                "tool": "epigraph-operator",
                "command": MANIFEST_KIND,
                "operator": who,
                "count": records.len(),
                "snapshots": records,
                "allow_group_mismatch": opts.allow_group_mismatch,
                "allow_unreadable": opts.allow_unreadable,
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
    out.audit_event_id = Some(audit_event_id);

    if !opts.apply {
        tx.rollback().await.context("rolling back the dry run")?;
        return Ok(out);
    }
    let path = opts
        .manifest_out
        .as_ref()
        .context("--apply needs --manifest-out FILE")?;
    let mut w = Writer::create_new(
        path,
        &json!({
            "kind": MANIFEST_KIND,
            "version": 1,
            "reversible": false,
            "allow_group_mismatch": opts.allow_group_mismatch,
            "allow_unreadable": opts.allow_unreadable,
            "reason": reason,
            "session_user": operator.session_user,
            "audit_event_id": audit_event_id,
            "snapshots": records.len(),
            "created_at": Utc::now(),
        }),
    )?;
    w.append_values(&records)?;
    tx.commit().await.context("committing")?;
    out.applied = true;
    out.manifest = Some(path.clone());
    Ok(out)
}

/// The report lines.
#[must_use]
pub fn describe(o: &Outcome) -> Vec<String> {
    let mode = mode(o.apply, o.applied);
    let other = |e: &Entry, g: &OtherGroup| {
        format!("  OTHER-GROUP\tfolder={:?}\t{}", e.folder, g.describe())
    };
    let already: usize = o.lines.iter().map(|l| l.already.len()).sum();
    let mut out = vec![format!(
        "{mode}: backfill-snapshot-groups: {} snapshot(s) to set, {already} already set, {} \
         line(s) refused, {} left admin-only",
        o.count(),
        o.refused.len(),
        o.admin_only.len()
    )];
    for l in &o.lines {
        let e = &l.entry;
        out.push(format!(
            "LINE\tagent={}\tfolder={:?}\tgroup={} {:?} kind={}\toperator={}\toperator_will_read={}",
            e.agent,
            e.folder,
            e.group,
            l.group_name,
            l.group_kind,
            l.operator
                .map_or_else(|| "-".to_string(), |u| u.to_string()),
            if l.operator_reads { "yes" } else { "no" }
        ));
        for s in &l.set {
            out.push(format!(
                "  SET\t{}\tfirst_seen={}\tlast_seen={}",
                s.id,
                s.first_seen.to_rfc3339(),
                s.last_seen.to_rfc3339()
            ));
        }
        for s in &l.already {
            let g = s.group_id.unwrap_or_default();
            out.push(format!(
                "  ALREADY-SET\t{}\tgroup={g}{}\tnot changed",
                s.id,
                if g == e.group {
                    ""
                } else {
                    " (NOT the listed group)"
                }
            ));
        }
        out.extend(l.others.iter().map(|g| other(e, g)));
    }
    for (e, why) in &o.refused {
        out.push(format!(
            "REFUSED\tagent={}\tfolder={:?}\tgroup={}\t{why}",
            e.agent, e.folder, e.group
        ));
        out.extend(
            o.refused_others
                .iter()
                .filter(|(x, _)| x == e)
                .map(|(_, g)| other(e, g)),
        );
    }
    for s in &o.admin_only {
        out.push(format!(
            "ADMIN-ONLY\t{}\tagent={}\tfolder={:?}\tnot covered by the list",
            s.id, s.agent_id, s.context_key
        ));
    }
    if !o.refused.is_empty() {
        out.push("nothing was written: correct the list and run again".to_string());
        return out;
    }
    if o.count() == 0 {
        out.push("nothing to do".to_string());
        return out;
    }
    if let Some(id) = o.audit_event_id {
        out.push(format!(
            "AUDIT\t{id}{}",
            if o.applied { "" } else { " (rolled back)" }
        ));
    }
    match &o.manifest {
        Some(m) => out.push(format!("record {} (this act has no reversal)", m.display())),
        None => {
            out.push(
                "IRREVERSIBLE\ta recorded group can never be changed or cleared: check every \
                 LINE above before the apply"
                    .to_string(),
            );
            out.push(format!(
                "re-run with --apply --confirm-count {} --confirm-plan {} --manifest-out FILE",
                o.count(),
                o.digest
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_is_tab_separated_and_names_a_pair_once() {
        let (a, g, h) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let got = parse_list(&format!("# agent folder group\n\n{a}\tmy folder\t{g}\n")).unwrap();
        assert_eq!(
            got,
            [Entry {
                agent: a,
                folder: "my folder".into(),
                group: g
            }]
        );
        for bad in [
            String::new(),
            format!("{a} my-folder {g}\n"),
            format!("{a}\tf\n"),
            format!("{a}\tf\tteam\n"),
            format!("{a}\tf\t{g}\n{a}\tf\t{h}\n"),
        ] {
            assert!(parse_list(&bad).is_err(), "{bad:?}");
        }
    }
}
