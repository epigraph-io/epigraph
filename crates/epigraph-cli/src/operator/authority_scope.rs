//! `grant-authority-scope` / `revoke-authority-scope`: an operator adds or
//! removes EXACTLY `groups:authority` on one OAuth client, audited (backlog
//! b22dcead).
//!
//! # Why this exists
//!
//! The team-scoped authority read (migration 431, `GET /api/v1/groups/:id/
//! authority/:agent_id`) needs a token carrying `groups:authority`. The scope
//! is in no canonical role and not advertised, on purpose: it opens a
//! membership question. `approve-client` can set it, but on a PENDING client
//! only, and `grant-client-scope` takes admin-only scopes on human clients
//! only, so an ACTIVE service client (a host's resolver) or a team admin's own
//! client could gain it only by a new client or a raw `UPDATE`.
//!
//! # The rules
//!
//! * **One scope.** Anything but [`AUTHORITY_SCOPE`], to the byte, is refused
//!   by name before connecting. This verb is not a general scope editor.
//! * **`service` and `human` clients, for a grant.** An `agent` client answers
//!   through the client that owns it and is refused.
//! * **Active clients only, for a grant**, for the reason
//!   [`super::client_scope`] gives: any other client would carry the scope the
//!   moment it was reactivated or approved.
//! * **A revoke works on any client**, whatever its kind or status: it only
//!   takes authority away, and `approve-client` can have given the scope to an
//!   `agent` client.
//! * **Both arrays, one scope.** Added to (or removed from) `allowed_scopes`
//!   AND `granted_scopes`, every other element kept in order. Held in one
//!   array only is a change, not a repeat.
//! * **Audited per change.** One `security_events` row
//!   (`oauth.client_scope_granted` / `oauth.client_scope_revoked`, with this
//!   verb in `details.command`) in the transaction of the change. A repeat
//!   changes nothing and, unlike `grant-client-scope`, records nothing.
//! * **Dry run by default**: without `--apply` the same statements run and are
//!   rolled back, the audit row included.
//! * **Independent of the admin-scope switch** (migration 128):
//!   `groups:authority` is not an admin-only scope, so arming neither refuses
//!   the grant nor strips the mint.
//!
//! The scope is only the door. The database answers a registered reader
//! ([`super::team_authority_reader`]) or a live admin of the group asked about,
//! and refuses, and audits, everyone else.

use anyhow::{bail, Context};
use epigraph_core::canonical_scopes::CANONICAL_CLIENT_NAMES;
use epigraph_db::{OAuthClientRepository, SecurityEventRepository, SecurityEventRow};
use sqlx::{Acquire, PgConnection};
use uuid::Uuid;

use super::client_scope::{with_scope, Operator, ScopeOp};

/// The one scope these verbs handle: `epigraph_auth::GROUPS_AUTHORITY_SCOPE`,
/// spelled here because this crate links `epigraph-auth` in its tests only
/// (`tests/operator_authority_scope.rs` drives the verb with that constant).
pub const AUTHORITY_SCOPE: &str = "groups:authority";

/// What a run found and did.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub op: ScopeOp,
    pub client: Uuid,
    pub client_name: String,
    pub client_type: String,
    pub client_status: String,
    pub allowed_before: Vec<String>,
    pub granted_before: Vec<String>,
    pub allowed_after: Vec<String>,
    pub granted_after: Vec<String>,
    /// The audit row of the change (rolled back with it on a dry run), or
    /// `None` when neither array changed.
    pub audit_event_id: Option<Uuid>,
    /// `false` for a dry run: nothing was committed.
    pub applied: bool,
}

/// The subcommand's name.
const fn command(op: ScopeOp) -> &'static str {
    match op {
        ScopeOp::Grant => "grant-authority-scope",
        ScopeOp::Revoke => "revoke-authority-scope",
    }
}

/// Refuse what can be refused before connecting.
///
/// # Errors
/// `scope` is not exactly [`AUTHORITY_SCOPE`], or `reason` is blank.
pub fn validate(scope: &str, reason: &str) -> anyhow::Result<()> {
    if scope != AUTHORITY_SCOPE {
        bail!(
            "refusing scope {scope:?}: this command grants and revokes only {AUTHORITY_SCOPE}. \
             Admin-only scopes are grant-client-scope's; every other scope is set at \
             registration and approval (approve-client). Nothing was written."
        );
    }
    if reason.trim().is_empty() {
        bail!("--reason must not be blank: it is the audit record of the change");
    }
    Ok(())
}

/// Grant or revoke [`AUTHORITY_SCOPE`] on `client`, in one transaction on
/// `conn`: the locked read, the refusals, the UPDATE and its audit row.
/// Commits when `apply` is true and rolls back otherwise.
///
/// # Errors
/// [`validate`]'s refusals; an unknown client; a grant to a client that is
/// neither `service` nor `human`, or that is not `active`; or a failed
/// statement. Nothing is committed in any of these cases.
pub async fn run(
    conn: &mut PgConnection,
    op: ScopeOp,
    client: Uuid,
    scope: &str,
    reason: &str,
    apply: bool,
    operator: &Operator,
) -> anyhow::Result<Outcome> {
    validate(scope, reason)?;
    let mut tx = conn.begin().await.context("beginning the transaction")?;
    let Some(row) = OAuthClientRepository::lock_by_id_conn(&mut tx, client)
        .await
        .context("reading the client")?
    else {
        bail!("no OAuth client has id {client} (oauth_clients.id); nothing was written");
    };
    if op == ScopeOp::Grant && !matches!(row.client_type.as_str(), "service" | "human") {
        bail!(
            "refusing to grant {scope} to client {client} ({:?}): its type is {:?}, and this \
             command grants it to a service or a human client only. Nothing was written.",
            row.client_name,
            row.client_type
        );
    }
    if op == ScopeOp::Grant && row.status != "active" {
        bail!(
            "refusing to grant {scope} to client {client} ({:?}): its status is {:?}, not \
             \"active\", and it would carry the scope the moment it was approved or \
             reactivated. Nothing was written.",
            row.client_name,
            row.status
        );
    }

    let allowed_after = with_scope(&row.allowed_scopes, scope, op);
    let granted_after = with_scope(&row.granted_scopes, scope, op);
    let changed = allowed_after != row.allowed_scopes || granted_after != row.granted_scopes;
    let mut audit_event_id = None;
    if changed {
        OAuthClientRepository::set_scopes_conn(&mut tx, client, &allowed_after, &granted_after)
            .await
            .context("writing the client's scopes")?;
        let (client_addr, application_name) =
            SecurityEventRepository::connection_origin_conn(&mut tx)
                .await
                .context("reading the connection's origin")?;
        let id = Uuid::new_v4();
        let event = SecurityEventRow {
            id,
            event_type: op.event_type().to_string(),
            // The principal whose authority changed, as `client_scope` does.
            agent_id: row.agent_id,
            success: Some(true),
            details: serde_json::json!({
                "tool": "epigraph-operator",
                "command": command(op),
                "operator": operator.audit_json(client_addr.as_deref(), application_name.as_deref()),
                "client": {
                    "id": client,
                    "client_id": row.client_id,
                    "client_name": row.client_name,
                    "client_type": row.client_type,
                    "status": row.status,
                    "agent_id": row.agent_id,
                    "owner_id": row.owner_id,
                },
                "scope": scope,
                "changed": true,
                "before": {
                    "allowed_scopes": row.allowed_scopes,
                    "granted_scopes": row.granted_scopes,
                },
                "after": {
                    "allowed_scopes": allowed_after,
                    "granted_scopes": granted_after,
                },
                "reason": reason.trim(),
            }),
            ip_address: client_addr,
            user_agent: None,
            correlation_id: None,
            created_at: chrono::Utc::now(),
        };
        SecurityEventRepository::log_conn(&mut tx, &event)
            .await
            .context("writing the audit row")?;
        audit_event_id = Some(id);
    }

    if apply {
        tx.commit().await.context("committing")?;
    } else {
        tx.rollback().await.context("rolling back the dry run")?;
    }
    Ok(Outcome {
        op,
        client,
        client_name: row.client_name,
        client_type: row.client_type,
        client_status: row.status,
        allowed_before: row.allowed_scopes,
        granted_before: row.granted_scopes,
        allowed_after,
        granted_after,
        audit_event_id,
        applied: apply,
    })
}

/// The lines the binary prints.
#[must_use]
pub fn describe(o: &Outcome) -> Vec<String> {
    let subject = format!(
        "scope={AUTHORITY_SCOPE}\tclient={}\tname={:?}\ttype={}\tstatus={}",
        o.client, o.client_name, o.client_type, o.client_status
    );
    let Some(audit) = o.audit_event_id else {
        let held = match o.op {
            ScopeOp::Grant => "already held in both scope arrays",
            ScopeOp::Revoke => "held in neither scope array",
        };
        return vec![format!(
            "UNCHANGED\t{subject}\t{held}; nothing was written or recorded"
        )];
    };
    let mut out = vec![
        format!(
            "{}{}\t{subject}\taudit_row={audit}",
            if o.applied { "" } else { "WOULD BE " },
            match o.op {
                ScopeOp::Grant => "GRANTED",
                ScopeOp::Revoke => "REVOKED",
            },
        ),
        format!(
            "allowed_scopes\t{:?} -> {:?}",
            o.allowed_before, o.allowed_after
        ),
        format!(
            "granted_scopes\t{:?} -> {:?}",
            o.granted_before, o.granted_after
        ),
    ];
    if o.op == ScopeOp::Grant && CANONICAL_CLIENT_NAMES.contains(&o.client_name.as_str()) {
        out.push(format!(
            "WARN\t{:?} is a canonical client: the next bootstrap_clients run resets its scopes \
             to its role's and drops this one",
            o.client_name
        ));
    }
    if !o.applied {
        out.push("DRY RUN: the change and its audit row were rolled back.".to_string());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn granted_to(name: &str) -> Vec<String> {
        describe(&Outcome {
            op: ScopeOp::Grant,
            client: Uuid::nil(),
            client_name: name.to_string(),
            client_type: "service".to_string(),
            client_status: "active".to_string(),
            allowed_before: vec![],
            granted_before: vec![],
            allowed_after: vec![AUTHORITY_SCOPE.to_string()],
            granted_after: vec![AUTHORITY_SCOPE.to_string()],
            audit_event_id: Some(Uuid::nil()),
            applied: true,
        })
    }

    /// `bootstrap_clients` rewrites a canonical client's arrays by name, so a
    /// grant there is silently temporary unless the run says so.
    #[test]
    fn a_grant_to_a_canonical_client_warns_that_bootstrap_drops_it() {
        for name in CANONICAL_CLIENT_NAMES {
            assert!(
                granted_to(name).iter().any(|l| l.starts_with("WARN\t")),
                "{name}"
            );
        }
        assert!(!granted_to("a resolver")
            .iter()
            .any(|l| l.starts_with("WARN\t")));
    }
}
