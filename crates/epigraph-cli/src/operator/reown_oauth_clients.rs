//! `reown-oauth-clients`: name another owner for listed ACTIVE agent OAuth
//! clients, with its exact reverse from a manifest (backlog be024524).
//!
//! # Why this exists
//!
//! An agent client's `owner_id` is the client that answers for it, and since
//! migration 348 an operator names it at approval. An agent client that was
//! active before 348 keeps the owner its registration recorded, and
//! `approve-client` takes pending clients only. This verb is how an operator
//! names the owner of such a client.
//!
//! # The rules
//!
//! * **Maintenance DSN only**, through [`super::connect`].
//! * **An explicit list.** `--clients-file` holds `oauth_clients.id`s, one per
//!   line. The verb never selects clients itself.
//! * **Active agent clients only.** A pending agent's owner is named by
//!   `approve-client`; a human or service client keeps the owner it was
//!   created with.
//! * **The owner rules of approval** (348's `epigraph_oauth_client_approve`):
//!   the owner is another, existing, `active` client. Its type is not
//!   restricted, as there. The owner row is locked `FOR SHARE`, so it cannot
//!   be suspended while the run commits.
//! * **All or nothing.** One listed id that breaks a rule is printed as
//!   `REFUSED` and nothing is written, under `--apply` too (exit 3). A client
//!   the owner already owns is `UNCHANGED` and is not an error.
//! * **Dry run by default.** Without `--apply` the same statements, the audit
//!   row included, run in a transaction that is rolled back.
//! * **Counted.** `--apply` needs `--confirm-count N`, the dry run's count of
//!   changed clients repeated back.
//! * **Audited.** One `oauth.client_owners_changed` row per run, listing every
//!   client with its owner before and after.
//! * **Reversible.** `--apply` needs `--manifest-out`, written and fsynced
//!   BEFORE the commit. `--reverse --manifest F` restores each recorded owner,
//!   compare-and-swap: a client whose owner changed again since, or whose
//!   recorded owner is no longer an active client, is HELD (exit 3).
//!
//! # Live tokens
//!
//! An access token carries the owner it was minted with, and the verb revokes
//! nothing. [`describe`] prints what that means for the listed clients.

use super::client_scope::Operator;
use super::client_status::{access_token_window, REASON_MAX_CHARS};
use super::manifest::Writer;
use super::write_scopes::{operator_json, LOCK_TIMEOUT};
use anyhow::{bail, Context};
use chrono::Utc;
use epigraph_db::{SecurityEventRepository, SecurityEventRow};
use serde_json::{json, Value};
use sqlx::{Acquire, PgConnection};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// The manifest header's `kind`.
pub const MANIFEST_KIND: &str = "reown-oauth-clients";
/// The audit row of an applied run.
pub const EVENT_APPLY: &str = "oauth.client_owners_changed";
/// The audit row of an applied reversal.
pub const EVENT_REVERSE: &str = "oauth.client_owners_restored";

/// The forward run's options.
#[derive(Debug, Clone)]
pub struct Options {
    pub clients: Vec<Uuid>,
    pub owner: Uuid,
    pub reason: String,
    pub apply: bool,
    pub confirm_count: Option<usize>,
    pub manifest_out: Option<PathBuf>,
}

/// Refuse a blank or over-long reason.
///
/// # Errors
/// As above.
pub fn validate_reason(reason: &str) -> anyhow::Result<()> {
    let chars = reason.trim().chars().count();
    if chars == 0 {
        bail!("--reason must say why (it is recorded in the audit row); nothing was changed");
    }
    if chars > REASON_MAX_CHARS {
        bail!(
            "--reason is {chars} characters; it is at most {REASON_MAX_CHARS}; nothing was changed"
        );
    }
    Ok(())
}

/// Refuse incomplete options before any connection is made.
///
/// # Errors
/// An empty list; a bad reason; under `--apply`, no `--confirm-count`, no
/// `--manifest-out`, or a manifest path that already exists.
pub fn validate(o: &Options) -> anyhow::Result<()> {
    validate_reason(&o.reason)?;
    if o.clients.is_empty() {
        bail!("--clients-file names no client; nothing was changed");
    }
    if o.apply {
        if o.confirm_count.is_none() {
            bail!(
                "--apply needs --confirm-count N: the number of clients the dry run would \
                 change, repeated back"
            );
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

/// One OAuth client as the run found it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Client {
    pub id: Uuid,
    pub client_id: String,
    pub client_name: String,
    pub client_type: String,
    pub status: String,
    pub owner_id: Option<Uuid>,
}

/// What a forward run found and did.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub owner: Client,
    /// Clients whose owner changed (or would change), as they were before.
    pub changed: Vec<Client>,
    /// Clients the owner already owned.
    pub unchanged: Vec<Client>,
    /// Listed ids that break a rule. Non-empty: nothing was written.
    pub refused: Vec<(Uuid, String)>,
    /// The previous owners' rows, by id.
    pub previous_owners: BTreeMap<Uuid, Client>,
    /// `None` when nothing changed.
    pub audit_event_id: Option<Uuid>,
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

const COLUMNS: &str = "c.id, c.client_id::text AS client_id, c.client_name::text AS client_name, \
                       c.client_type::text AS client_type, c.status::text AS status, c.owner_id";

async fn set_lock_timeout(conn: &mut PgConnection) -> anyhow::Result<()> {
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(LOCK_TIMEOUT)
        .execute(conn)
        .await
        .context("setting lock_timeout")?;
    Ok(())
}

/// Lock and read the listed clients, in id order. `FOR NO KEY UPDATE`: a
/// refresh-token rotation's foreign key does not wait on it.
async fn lock_clients(
    conn: &mut PgConnection,
    ids: &[Uuid],
) -> anyhow::Result<BTreeMap<Uuid, Client>> {
    let rows: Vec<Client> = sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM oauth_clients c WHERE c.id = ANY($1) \
          ORDER BY c.id FOR NO KEY UPDATE OF c"
    ))
    .bind(ids)
    .fetch_all(conn)
    .await
    .with_context(|| {
        format!(
            "locking the listed clients (a wait over {LOCK_TIMEOUT} means another transaction \
             holds one: nothing was written, re-run)"
        )
    })?;
    Ok(rows.into_iter().map(|c| (c.id, c)).collect())
}

/// Read clients `FOR SHARE`, by id: owners, whose status must not move before
/// the commit.
async fn share_clients(
    conn: &mut PgConnection,
    ids: &[Uuid],
) -> anyhow::Result<BTreeMap<Uuid, Client>> {
    let rows: Vec<Client> = sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM oauth_clients c WHERE c.id = ANY($1) ORDER BY c.id FOR SHARE OF c"
    ))
    .bind(ids)
    .fetch_all(conn)
    .await
    .context("reading the owner clients")?;
    Ok(rows.into_iter().map(|c| (c.id, c)).collect())
}

/// Set one client's owner, only while it is still `from`.
async fn swap_owner(
    conn: &mut PgConnection,
    client: Uuid,
    from: Option<Uuid>,
    to: Uuid,
) -> anyhow::Result<()> {
    let n = sqlx::query(
        "UPDATE oauth_clients SET owner_id = $3, updated_at = now() \
          WHERE id = $1 AND owner_id IS NOT DISTINCT FROM $2",
    )
    .bind(client)
    .bind(from)
    .bind(to)
    .execute(conn)
    .await
    .with_context(|| format!("setting the owner of client {client}"))?
    .rows_affected();
    if n != 1 {
        bail!("client {client} changed under its row lock (updated {n} rows); nothing was written");
    }
    Ok(())
}

/// The run's one audit row.
async fn audit(
    conn: &mut PgConnection,
    event_type: &str,
    operator: &Operator,
    reason: &str,
    clients: &[Value],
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
                "count": clients.len(),
                "clients": clients,
                "tokens_revoked": 0,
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

/// Name `opts.owner` as the owner of every listed client, in one transaction
/// committed only under `apply`, with no refused id, and when the changed
/// count equals `confirm_count`.
///
/// # Errors
/// Invalid options; the owner is unknown or not active; the count differs; the
/// manifest cannot be written; a statement fails. Nothing is committed then.
pub async fn run(
    conn: &mut PgConnection,
    opts: &Options,
    operator: &Operator,
) -> anyhow::Result<Outcome> {
    validate(opts)?;
    let reason = opts.reason.trim();
    let mut tx = conn.begin().await.context("beginning the transaction")?;
    set_lock_timeout(&mut tx).await?;

    let found = lock_clients(&mut tx, &opts.clients).await?;
    let Some(owner) = share_clients(&mut tx, &[opts.owner])
        .await?
        .remove(&opts.owner)
    else {
        bail!(
            "owner {} is not an OAuth client (oauth_clients.id); nothing was changed",
            opts.owner
        );
    };
    if owner.status != "active" {
        bail!(
            "owner {} is {}, not active; nothing was changed",
            owner.id,
            owner.status
        );
    }

    let (mut changed, mut unchanged, mut refused) = (Vec::new(), Vec::new(), Vec::new());
    let mut seen = HashSet::new();
    for id in opts.clients.iter().filter(|id| seen.insert(**id)) {
        let Some(c) = found.get(id) else {
            refused.push((*id, "no OAuth client has this id".to_string()));
            continue;
        };
        if c.id == owner.id {
            refused.push((*id, "a client cannot own itself".to_string()));
        } else if c.client_type != "agent" {
            refused.push((
                *id,
                format!("a {} client; only an agent's owner is named", c.client_type),
            ));
        } else if c.status != "active" {
            refused.push((
                *id,
                format!(
                    "{}, not active (approve-client names a pending agent's owner)",
                    c.status
                ),
            ));
        } else if c.owner_id == Some(owner.id) {
            unchanged.push(c.clone());
        } else {
            changed.push(c.clone());
        }
    }

    let mut previous: Vec<Uuid> = changed.iter().filter_map(|c| c.owner_id).collect();
    previous.sort_unstable();
    previous.dedup();
    let previous_owners: BTreeMap<Uuid, Client> = sqlx::query_as::<_, Client>(&format!(
        "SELECT {COLUMNS} FROM oauth_clients c WHERE c.id = ANY($1)"
    ))
    .bind(&previous)
    .fetch_all(&mut *tx)
    .await
    .context("reading the previous owners")?
    .into_iter()
    .map(|c| (c.id, c))
    .collect();

    let mut out = Outcome {
        owner,
        changed,
        unchanged,
        refused,
        previous_owners,
        audit_event_id: None,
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
            "--confirm-count {} does not match the {} client(s) this run would change; nothing \
             was written. Re-run the dry run and confirm its count.",
            opts.confirm_count.unwrap_or_default(),
            out.changed.len()
        );
    }
    if out.changed.is_empty() {
        tx.rollback().await.context("rolling back")?;
        return Ok(out);
    }

    for c in &out.changed {
        swap_owner(&mut tx, c.id, c.owner_id, out.owner.id).await?;
    }
    let lines: Vec<Value> = out
        .changed
        .iter()
        .map(|c| {
            json!({
                "client": c.id,
                "client_id": c.client_id,
                "owner_before": c.owner_id,
                "owner_after": out.owner.id,
            })
        })
        .collect();
    out.audit_event_id = Some(audit(&mut tx, EVENT_APPLY, operator, reason, &lines).await?);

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
            "owner": out.owner.id,
            "reason": reason,
            "session_user": operator.session_user,
            "audit_event_id": out.audit_event_id,
            "clients": lines.len(),
            "created_at": Utc::now(),
        }),
    )?;
    w.append_values(&lines)?;
    tx.commit().await.context("committing")?;
    out.applied = true;
    out.manifest = Some(path.clone());
    Ok(out)
}

/// What a changed owner does to tokens already minted, and what the operator
/// does about it.
#[must_use]
pub fn token_notes() -> Vec<String> {
    let w = access_token_window("agent");
    vec![
        format!(
            "TOKENS\tnothing is revoked: an access token minted before the apply keeps naming \
             the OLD owner until it expires (at most {w} for an agent client); every token \
             minted or refreshed after it names the new owner"
        ),
        format!(
            "TOKENS\tto do: wait {w} after the apply before relying on the new owner; to end one \
             token sooner, POST it to /oauth/revoke. suspend-client does not end an access \
             token already minted"
        ),
        "TOKENS\trecords already written keep the owner they were written with".to_string(),
    ]
}

/// The forward run's report lines.
#[must_use]
pub fn describe(o: &Outcome) -> Vec<String> {
    let mode = if o.applied { "APPLIED" } else { "DRY RUN" };
    let name = |c: &Client| format!("{} {:?} type={}", c.id, c.client_name, c.client_type);
    let mut out = vec![
        format!(
            "{mode}: reown-oauth-clients: {} client(s) to change, {} unchanged, {} refused",
            o.changed.len(),
            o.unchanged.len(),
            o.refused.len()
        ),
        format!("NEW-OWNER\t{} status={}", name(&o.owner), o.owner.status),
    ];
    for (id, c) in &o.previous_owners {
        let n = o.changed.iter().filter(|x| x.owner_id == Some(*id)).count();
        out.push(format!(
            "OLD-OWNER\t{} status={}\t{n} listed client(s)",
            name(c),
            c.status
        ));
    }
    for c in &o.changed {
        out.push(format!(
            "CLIENT\t{}\t{}\t{:?}\towner {} -> {}",
            c.id,
            c.client_id,
            c.client_name,
            c.owner_id
                .map_or_else(|| "-".to_string(), |u| u.to_string()),
            o.owner.id
        ));
    }
    for c in &o.unchanged {
        out.push(format!(
            "UNCHANGED\t{}\talready owned by {}",
            c.id, o.owner.id
        ));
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
    out.extend(token_notes());
    if let Some(id) = o.audit_event_id {
        out.push(format!(
            "AUDIT\t{id}{}",
            if o.applied { "" } else { " (rolled back)" }
        ));
    }
    out.push(match &o.manifest {
        Some(m) => format!(
            "manifest {} (reverse: reown-oauth-clients --reverse --manifest {} --reason TEXT \
             --apply)",
            m.display(),
            m.display()
        ),
        None => format!(
            "re-run with --apply --confirm-count {} --manifest-out FILE",
            o.changed.len()
        ),
    });
    out
}

/// One recorded change of a manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Recorded {
    pub client: Uuid,
    pub before: Uuid,
    pub after: Uuid,
}

/// Read a forward manifest.
///
/// # Errors
/// The file cannot be read, is not this verb's, holds fewer or more lines than
/// its header counts, or a line is malformed.
pub fn read_manifest(path: &Path) -> anyhow::Result<Vec<Recorded>> {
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
    let mut out = Vec::new();
    for (n, line) in lines.enumerate() {
        let v: Value = serde_json::from_str(line)
            .with_context(|| format!("manifest line {} is not JSON", n + 2))?;
        let uuid = |k: &str| -> anyhow::Result<Uuid> {
            v[k].as_str()
                .and_then(|s| s.parse().ok())
                .with_context(|| format!("manifest line {}: {k} is not a uuid", n + 2))
        };
        out.push(Recorded {
            client: uuid("client")?,
            before: uuid("owner_before")?,
            after: uuid("owner_after")?,
        });
    }
    if header["clients"].as_u64() != u64::try_from(out.len()).ok() {
        bail!(
            "{} counts {} client(s) but holds {}; refusing a damaged manifest",
            path.display(),
            header["clients"],
            out.len()
        );
    }
    Ok(out)
}

/// What a reversal does with one recorded client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reversed {
    Restored,
    /// Its owner is already the recorded previous one.
    Already,
    Held(String),
}

/// What a reversal did.
#[derive(Debug, Clone)]
pub struct ReverseOutcome {
    pub clients: Vec<(Recorded, Reversed)>,
    pub audit_event_id: Option<Uuid>,
    pub applied: bool,
}

impl ReverseOutcome {
    /// 3 when a client was held, else 0.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        if self
            .clients
            .iter()
            .any(|(_, r)| matches!(r, Reversed::Held(_)))
        {
            3
        } else {
            0
        }
    }
}

/// Restore each owner a manifest recorded, in one transaction committed only
/// under `apply`.
///
/// # Errors
/// A bad reason; the manifest cannot be read; a statement fails.
pub async fn reverse(
    conn: &mut PgConnection,
    manifest: &Path,
    reason: &str,
    apply: bool,
    operator: &Operator,
) -> anyhow::Result<ReverseOutcome> {
    validate_reason(reason)?;
    let recorded = read_manifest(manifest)?;
    let mut tx = conn.begin().await.context("beginning the transaction")?;
    set_lock_timeout(&mut tx).await?;
    let ids: Vec<Uuid> = recorded.iter().map(|r| r.client).collect();
    let now = lock_clients(&mut tx, &ids).await?;
    let mut before: Vec<Uuid> = recorded.iter().map(|r| r.before).collect();
    before.sort_unstable();
    before.dedup();
    let owners = share_clients(&mut tx, &before).await?;

    let mut clients = Vec::with_capacity(recorded.len());
    let mut lines = Vec::new();
    for r in recorded {
        let state = match now.get(&r.client).map(|c| c.owner_id) {
            None => Reversed::Held("the client no longer exists".to_string()),
            Some(o) if o == Some(r.before) => Reversed::Already,
            Some(o) if o != Some(r.after) => {
                Reversed::Held("its owner changed since the run".to_string())
            }
            Some(_) => match owners.get(&r.before).map(|c| c.status.as_str()) {
                Some("active") => {
                    swap_owner(&mut tx, r.client, Some(r.after), r.before).await?;
                    lines.push(json!({
                        "client": r.client,
                        "owner_before": r.after,
                        "owner_after": r.before,
                    }));
                    Reversed::Restored
                }
                s => Reversed::Held(format!(
                    "its recorded owner {} is {}, not active",
                    r.before,
                    s.unwrap_or("gone")
                )),
            },
        };
        clients.push((r, state));
    }
    let audit_event_id = if lines.is_empty() {
        None
    } else {
        Some(audit(&mut tx, EVENT_REVERSE, operator, reason.trim(), &lines).await?)
    };
    if apply {
        tx.commit().await.context("committing")?;
    } else {
        tx.rollback().await.context("rolling back the dry run")?;
    }
    Ok(ReverseOutcome {
        clients,
        audit_event_id,
        applied: apply,
    })
}

/// The reversal's report lines.
#[must_use]
pub fn describe_reverse(o: &ReverseOutcome) -> Vec<String> {
    let mode = if o.applied { "APPLIED" } else { "DRY RUN" };
    let restored = o
        .clients
        .iter()
        .filter(|(_, r)| *r == Reversed::Restored)
        .count();
    let mut out = vec![format!(
        "{mode}: reown-oauth-clients --reverse: {restored} of {} client(s) restored",
        o.clients.len()
    )];
    for (r, state) in &o.clients {
        out.push(match state {
            Reversed::Restored => {
                format!("RESTORED\t{}\towner {} -> {}", r.client, r.after, r.before)
            }
            Reversed::Already => format!("ALREADY\t{}\towner {}", r.client, r.before),
            Reversed::Held(why) => format!("HELD\t{}\t{why}", r.client),
        });
    }
    if restored > 0 {
        out.extend(token_notes());
    }
    if let Some(id) = o.audit_event_id {
        out.push(format!(
            "AUDIT\t{id}{}",
            if o.applied { "" } else { " (rolled back)" }
        ));
    }
    out
}
