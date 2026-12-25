//! Idempotent provisioning of canonical service clients.
//!
//! Used by the `bootstrap_clients` binary and exercised by integration tests.
//! See `bin/bootstrap_clients.rs` for the operator-facing entry point.

use anyhow::{bail, Context, Result};
use blake3::Hash;
use epigraph_core::canonical_scopes::{scopes_for, CANONICAL_CLIENT_NAMES};
use epigraph_db::repos::oauth_client::{OAuthClientRepository, OAuthClientRow};
use rand::Rng;
use sqlx::PgPool;

/// Outcome of provisioning a single client.
#[derive(Clone)]
pub enum ClientOutcome {
    /// The canonical service client of this name already existed, with this
    /// `status`.
    ///
    /// `scopes_reconciled` is true when the row's `allowed_scopes` /
    /// `granted_scopes` had drifted from `scopes_for(name)` and were rewritten
    /// by this run. That is the operator-facing repair for a release that adds a
    /// scope to a canonical role — see
    /// `OAuthClientRepository::reconcile_scopes_by_id_conn`. Always false for a
    /// `revoked` client, which is left as it is.
    Existing {
        name: &'static str,
        client_id: String,
        status: String,
        scopes_reconciled: bool,
    },
    /// New row created. `client_secret` is the plaintext to capture once.
    Created {
        name: &'static str,
        client_id: String,
        client_secret: String,
    },
}

impl std::fmt::Debug for ClientOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Existing {
                name,
                client_id,
                status,
                scopes_reconciled,
            } => f
                .debug_struct("Existing")
                .field("name", name)
                .field("client_id", client_id)
                .field("status", status)
                .field("scopes_reconciled", scopes_reconciled)
                .finish(),
            Self::Created {
                name, client_id, ..
            } => f
                .debug_struct("Created")
                .field("name", name)
                .field("client_id", client_id)
                .field("client_secret", &"<redacted>")
                .finish(),
        }
    }
}

/// The one row among `rows` (every client stored under `name`) that is the
/// canonical client, or `None` when the name is free and a client is to be
/// created.
///
/// `client_name` is neither unique nor proof of anything, so a row counts only
/// as what bootstrap itself writes: a `service` client that is `active`, or
/// one an operator has since `suspended` or `revoked`. Rows that are `revoked`
/// (final) make no name ambiguous; one of them is the canonical client only
/// when nothing else holds the name and it was granted scopes, i.e. it was a
/// working client an operator ended, which bootstrap does not undo by minting a
/// replacement.
///
/// # Errors
/// More than one unrevoked row, or an unrevoked one of another shape.
fn canonical_row<'a>(name: &str, rows: &'a [OAuthClientRow]) -> Result<Option<&'a OAuthClientRow>> {
    let was_working = |r: &OAuthClientRow| {
        r.client_type == "service"
            && (r.status == "active" || (r.status != "pending" && !r.granted_scopes.is_empty()))
    };
    let live: Vec<&OAuthClientRow> = rows.iter().filter(|r| r.status != "revoked").collect();
    match live.as_slice() {
        [] => Ok(rows.iter().find(|r| was_working(r))),
        [one] if was_working(one) => Ok(Some(one)),
        others => {
            let listed: Vec<String> = others
                .iter()
                .map(|r| {
                    format!(
                        "{} (client_id={} type={} status={} created={})",
                        r.id, r.client_id, r.client_type, r.status, r.created_at
                    )
                })
                .collect();
            bail!(
                "the client name {name} must lead to one approved service client, but it is held \
                 by: {}. Nothing was written for any canonical client. End each row that is not \
                 the canonical client with `epigraph-operator revoke-client`, then re-run",
                listed.join("; ")
            )
        }
    }
}

/// Idempotently create the three canonical service-type OAuth clients
/// (`epigraph-admin`, `epigraph-ro`, `epigraph-wo`).
///
/// Every name is resolved to its one canonical row ([`canonical_row`]) before
/// anything is written, so a refused name leaves all three as they were. An
/// existing client has its scope arrays RECONCILED, by its row id, onto
/// `scopes_for(name)` and is reported as `Existing` (a `revoked` one is
/// reported and not touched). For a free name this generates a fresh
/// `client_id` (`epigraph_<32 hex>`) and a 32-byte random secret (hex),
/// blake3-hashes the secret, and inserts a row with the role's scope set
/// granted+allowed and `status='active'`.
///
/// **Convergent, not merely idempotent (PR-02).** This used to `continue` on a
/// hit and never touch scopes. `epigraph_core::canonical_scopes` is the single
/// definition of what each canonical role holds, and when a release widens one —
/// PR-02 adds `groups:write` to the write roles and `groups:admin` to admin,
/// which `POST /api/v1/groups` and both member routes now REQUIRE — a
/// create-or-skip bootstrap leaves every already-bootstrapped instance 403ing on
/// those routes with nothing in the release able to fix it. Re-running this
/// binary is that fix, so it has to converge.
///
/// All three in ONE transaction: a secret exists only in the returned outcome,
/// so a client is stored only when this returns it. A failure on any of them
/// stores none, and the re-run creates them all.
///
/// Returns one `ClientOutcome` per canonical name in declaration order.
///
/// # Errors
/// A canonical name is held by more than one unrevoked client, or by one that
/// is not an approved service client (nothing is written then); or a statement
/// failed (nothing is written then either).
pub async fn bootstrap_canonical_clients(
    pool: &PgPool,
    legal_entity_name: &str,
    legal_contact_email: &str,
    owner_client_id: Option<uuid::Uuid>,
) -> Result<Vec<ClientOutcome>> {
    let mut tx = pool.begin().await.context("open a transaction")?;
    // `client_name` carries no unique constraint, so two runs on an empty
    // instance would each find the names free. One at a time.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('epigraph.bootstrap_clients'))")
        .execute(&mut *tx)
        .await
        .context("take the bootstrap lock")?;
    let mut existing = Vec::with_capacity(CANONICAL_CLIENT_NAMES.len());
    for name in CANONICAL_CLIENT_NAMES {
        let rows = OAuthClientRepository::lock_by_client_name_conn(&mut tx, name)
            .await
            .with_context(|| format!("query existing clients named {name}"))?;
        existing.push(canonical_row(name, &rows)?.cloned());
    }

    let mut outcomes = Vec::with_capacity(CANONICAL_CLIENT_NAMES.len());
    for (name, existing) in CANONICAL_CLIENT_NAMES.iter().zip(existing) {
        let scopes = scopes_for(name).expect("canonical name resolves");

        if let Some(row) = existing {
            let scopes_reconciled = row.status != "revoked"
                && OAuthClientRepository::reconcile_scopes_by_id_conn(&mut tx, row.id, &scopes)
                    .await
                    .with_context(|| format!("reconcile scopes for {name}"))?;
            outcomes.push(ClientOutcome::Existing {
                name,
                client_id: row.client_id,
                status: row.status,
                scopes_reconciled,
            });
            continue;
        }

        let mut rng = rand::thread_rng();
        let cid = format!("epigraph_{}", hex::encode(rng.gen::<[u8; 16]>()));
        let secret_bytes: [u8; 32] = rng.gen();
        let cs = hex::encode(secret_bytes);
        let hash: Hash = blake3::hash(&secret_bytes);

        OAuthClientRepository::create_conn(
            &mut tx,
            &cid,
            Some(hash.as_bytes() as &[u8]),
            name,
            "service",
            &scopes,
            &scopes,
            "active",
            None,
            owner_client_id,
            Some(legal_entity_name),
            Some(legal_contact_email),
            None, // redirect_uris: service clients use client_credentials, no redirect
        )
        .await
        .with_context(|| format!("create client {name}"))?;

        outcomes.push(ClientOutcome::Created {
            name,
            client_id: cid,
            client_secret: cs,
        });
    }

    tx.commit().await.context("commit the canonical clients")?;
    Ok(outcomes)
}

#[cfg(test)]
mod debug_tests {
    use super::ClientOutcome;

    #[test]
    fn debug_leaves_out_a_created_clients_secret() {
        let shown = format!(
            "{:?}",
            ClientOutcome::Created {
                name: "a-client",
                client_id: "client-1".into(),
                client_secret: "marker-value".into()
            }
        );
        assert!(shown.contains("client-1"), "{shown}");
        assert!(!shown.contains("marker-value"), "{shown}");
    }
}
