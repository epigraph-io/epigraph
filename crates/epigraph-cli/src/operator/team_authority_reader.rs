//! `register-team-authority-reader` / `revoke-team-authority-reader`: the
//! team-authority reader registry (migration 431).
//!
//! A registration is a statement that THIS service OAuth client's AGENT may
//! ask the team-scoped authority read (`GET /api/v1/groups/:id/authority/
//! :agent_id`, `epigraph_team_authority`) about ANY group: whether one agent
//! is a live writer or admin of it, and who its live operator is. It is meant
//! for one principal, the host resolver that checks a workflow item's writer
//! against the owning team. The answer is per pair and every call is audited,
//! but a registered reader can still ask about any pair it can name, so
//! register only a service client whose holder is trusted with that.
//!
//! The registry is written through two maintenance-only, audited definers
//! (`epigraph_register_team_authority_reader`,
//! `epigraph_revoke_team_authority_reader`); this module calls them in one
//! transaction, committed under `--apply` and rolled back otherwise (the audit
//! row with it), so a dry run prints exactly what the definer did.
//!
//! * The client must be an ACTIVE `service` client that has minted at least
//!   once (its agent is pinned at registration), and its agent must be no
//!   human operator, hold no operator link either way, not be a system agent
//!   and have no other non-revoked client.
//! * The read re-checks every one of those at every call, so suspending the
//!   client, linking its agent or minting it a second client ends the answer
//!   at once without touching the registry row.
//! * Revoking is FINAL for that client: mint a new client to register again.
//! * The client also needs the `groups:authority` scope to reach the route at
//!   all: at approval (`approve-client`), or on an active client through
//!   `grant-authority-scope` (see [`super::authority_scope`]).

use anyhow::Context;
use sqlx::PgConnection;
use uuid::Uuid;

/// What [`register`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterOutcome {
    pub client: Uuid,
    pub client_name: String,
    /// This call added the row (`false`: it already existed, live).
    pub registered_now: bool,
    /// The agent the row pinned.
    pub agent: Uuid,
    pub added_at: String,
    pub added_by: String,
}

/// Register `client` (`oauth_clients.id`) as a team-authority reader.
///
/// # Errors
/// The client does not exist, the definer refused (not a `service` client,
/// not active, never minted, an agent that is a human operator, linked, an
/// operator of agents, a system agent or the agent of another non-revoked
/// client, a revoked registration, a blank reason), or a statement failed.
pub async fn register(
    conn: &mut PgConnection,
    client: Uuid,
    reason: &str,
    apply: bool,
) -> anyhow::Result<RegisterOutcome> {
    let mut tx = sqlx::Connection::begin(&mut *conn).await?;
    let client_name: String =
        sqlx::query_scalar("SELECT client_name::text FROM oauth_clients WHERE id = $1")
            .bind(client)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| {
                anyhow::anyhow!("no OAuth client has id {client}; nothing was changed")
            })?;
    let (registered_now, agent, added_at, added_by): (bool, Uuid, String, String) = sqlx::query_as(
        "SELECT registered_now, agent_id, added_at::text, added_by \
               FROM public.epigraph_register_team_authority_reader($1, $2)",
    )
    .bind(client)
    .bind(reason)
    .fetch_one(&mut *tx)
    .await
    .with_context(|| format!("registering OAuth client {client} as a team-authority reader"))?;
    if apply {
        tx.commit().await?;
    } else {
        tx.rollback().await?;
    }
    Ok(RegisterOutcome {
        client,
        client_name,
        registered_now,
        agent,
        added_at,
        added_by,
    })
}

/// The operator-facing line for a [`RegisterOutcome`].
#[must_use]
pub fn describe(o: &RegisterOutcome, apply: bool) -> String {
    format!(
        "{}{}\tclient={}\tname={}\tagent={}\tadded_at={}\tadded_by={}",
        if apply { "" } else { "WOULD BE " },
        if o.registered_now {
            "REGISTERED"
        } else {
            "ALREADY-REGISTERED"
        },
        o.client,
        o.client_name,
        o.agent,
        o.added_at,
        o.added_by
    )
}

/// What [`revoke`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevokeOutcome {
    /// This call revoked the live registration.
    RevokedNow,
    /// The registration was already revoked (final): when, and by which
    /// session user.
    AlreadyRevoked {
        revoked_at: String,
        revoked_by: String,
    },
    /// No registration names this client: nothing to revoke. Usually a
    /// mistyped id, so the binary exits non-zero.
    NotRegistered,
}

/// Revoke `client`'s registration. Final for that client. Tells "revoked
/// now" from "already revoked" from "never registered", read in the same
/// transaction as the revoke.
///
/// # Errors
/// A blank reason, or a statement failed.
pub async fn revoke(
    conn: &mut PgConnection,
    client: Uuid,
    reason: &str,
    apply: bool,
) -> anyhow::Result<RevokeOutcome> {
    let mut tx = sqlx::Connection::begin(&mut *conn).await?;
    let now: bool = sqlx::query_scalar(
        "SELECT revoked_now FROM public.epigraph_revoke_team_authority_reader($1, $2)",
    )
    .bind(client)
    .bind(reason)
    .fetch_one(&mut *tx)
    .await?;
    let outcome = if now {
        RevokeOutcome::RevokedNow
    } else {
        let row: Option<(Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT revoked_at::text, revoked_by FROM public.team_authority_readers \
              WHERE client_id = $1",
        )
        .bind(client)
        .fetch_optional(&mut *tx)
        .await
        .context("reading the client's registration row")?;
        match row {
            None => RevokeOutcome::NotRegistered,
            Some((revoked_at, revoked_by)) => RevokeOutcome::AlreadyRevoked {
                revoked_at: revoked_at.unwrap_or_else(|| "-".to_string()),
                revoked_by: revoked_by.unwrap_or_else(|| "-".to_string()),
            },
        }
    };
    if apply {
        tx.commit().await?;
    } else {
        tx.rollback().await?;
    }
    Ok(outcome)
}

/// The operator-facing line for a [`RevokeOutcome`].
#[must_use]
pub fn describe_revoke(client: Uuid, o: &RevokeOutcome, apply: bool) -> String {
    match o {
        RevokeOutcome::RevokedNow => format!(
            "{}REVOKED\tclient={client}",
            if apply { "" } else { "WOULD BE " }
        ),
        RevokeOutcome::AlreadyRevoked {
            revoked_at,
            revoked_by,
        } => format!(
            "ALREADY-REVOKED\tclient={client}\trevoked_at={revoked_at}\trevoked_by={revoked_by}"
        ),
        RevokeOutcome::NotRegistered => format!(
            "NOT-REGISTERED\tclient={client}\tno registration names this client, so nothing was \
             revoked; check the id (`oauth_clients.id`, not its `client_id`)"
        ),
    }
}
