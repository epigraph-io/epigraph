//! The elevation ceremony's database half (migration 125): the definers the
//! application role may EXECUTE, nothing else.
//!
//! # Two kinds of connection
//!
//! * **Principal-bound** calls ([`ElevationCeremony::create_ticket`],
//!   [`ElevationCeremony::end`]) run on a connection STAMPED with the
//!   requester's viewer: the definer reads `epigraph_principal_id()` and never
//!   takes a person as an argument, so a caller cannot ask for someone else's
//!   ticket or end someone else's session.
//! * **Ticket-keyed** calls ([`ElevationCeremony::live_ticket`],
//!   [`ElevationCeremony::passkeys`], [`ElevationCeremony::store_challenge`],
//!   [`ElevationCeremony::confirm`]) run on an UNSTAMPED application
//!   connection: the ceremony page is unauthenticated by design (the ticket id
//!   in its URL and the authenticator are its credentials). So does
//!   [`ElevationCeremony::redeem`], the token endpoint's: the redeem secret is
//!   its credential.
//!
//! # Why the SQL lives here
//!
//! `locked_decisions.rs` bans `FROM elevation_*` and the two unbound readers on
//! the request-path crates; every call below is one app-callable definer, and
//! every rule (ELV02 who may elevate, ELV03 append-only, ELV05 the counter,
//! ELV06 a live ticket, one live session per family) is the tables' and holds
//! whatever this module passes. No function takes a `Viewer`: these are
//! authentication records about a principal, not corpus rows
//! (`visibility_lint.rs` registers each one).

use crate::errors::DbError;
use chrono::{DateTime, Utc};
use sqlx::FromRow;
use tracing::instrument;
use uuid::Uuid;

/// What the ceremony page may know of ONE live ticket (unasserted,
/// unexpired). No secret.
#[derive(Debug, Clone, FromRow)]
pub struct CeremonyTicket {
    /// The person the elevation would be for.
    pub person_agent_id: Uuid,
    /// The client the ticket was asked on.
    pub client_id: Uuid,
    /// That client's name.
    pub client_name: String,
    /// The refresh family the elevation would bind.
    pub family_id: Uuid,
    /// `grant` or `connector`.
    pub mode: String,
    /// Why it was asked for.
    pub reason: String,
    /// When it stops being live.
    pub expires_at: DateTime<Utc>,
    /// The WebAuthn library's state for the ceremony in flight, once started.
    pub challenge_state: Option<serde_json::Value>,
}

/// A live elevation session as `epigraph_elevation_live` answers for it: the
/// row `Viewer::resolve_elevated` builds an elevated viewer from.
#[derive(Debug, Clone, FromRow)]
pub struct LiveElevation {
    /// The session.
    pub session_id: Uuid,
    /// The live elevating assignment it stores.
    pub assignment_id: Uuid,
    /// Its refresh family.
    pub family_id: Uuid,
    /// `grant` or `connector`.
    pub mode: String,
    /// When it stops, at the latest.
    pub expires_at: DateTime<Utc>,
}

/// One live passkey of the ticket's person, as the ceremony needs it.
#[derive(Debug, Clone, FromRow)]
pub struct TicketPasskey {
    /// The passkey's row id.
    pub authenticator_id: Uuid,
    /// The credential id.
    pub credential_id: Vec<u8>,
    /// The library's serialized credential.
    pub passkey: serde_json::Value,
    /// The stored signature counter.
    pub sign_count: i64,
    /// Whether it was registered backup-eligible.
    pub backup_eligible: bool,
    /// Its attestation statement format.
    pub attestation_format: String,
    /// The passkey that ADMITTED it (migration 285): for a `none` passkey
    /// enrolled on the anchored path, the passkey that confirmed its
    /// enrollment's act; `None` for every other passkey.
    pub anchor_authenticator_id: Option<Uuid>,
}

/// Which ceremony a standing refusal was made in
/// ([`record_standing_refusal`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandingCeremony {
    /// An elevation ticket's (`/elevate/:ticket`).
    Elevation,
    /// An admin act's confirmation (`/elevate/act/:id`).
    AdminAct,
}

impl StandingCeremony {
    /// The definer's `p_ceremony`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Elevation => "elevation",
            Self::AdminAct => "admin_act",
        }
    }
}

/// Audit ONE refusal of an assertion on its passkey's attestation standing
/// (migration 285's `epigraph_record_passkey_standing_refusal`): a
/// `platform.passkey_standing_refused` row for the live ticket or act `id`,
/// naming `authenticator` (a live passkey of that ticket's person or act's
/// proposer), the refusal's `code` and, optionally, its `reason`. Returns the
/// audit row's id. Runs on the ceremony's unstamped application connection,
/// keyed by its id like every other ceremony call.
///
/// # Errors
/// `DbError::QueryFailed` carrying `ELV06` / `ELV08` (the ticket or act is
/// not live), `ELV02` (not a live passkey of its person), `22023` (an
/// unknown code) or `22001` (a reason over 2000 characters).
#[instrument(skip(conn, reason, id))]
pub async fn record_standing_refusal(
    conn: &mut sqlx::PgConnection,
    ceremony: StandingCeremony,
    id: Uuid,
    authenticator: Uuid,
    code: &str,
    reason: Option<&str>,
) -> Result<Uuid, DbError> {
    let event = sqlx::query_scalar::<_, Uuid>(
        "SELECT public.epigraph_record_passkey_standing_refusal($1, $2, $3, $4, $5)",
    )
    .bind(ceremony.as_str())
    .bind(id)
    .bind(authenticator)
    .bind(code)
    .bind(reason)
    .fetch_one(&mut *conn)
    .await?;
    Ok(event)
}

/// `epigraph_confirm_elevation`'s answer.
#[derive(Debug, Clone, FromRow, PartialEq, Eq)]
pub struct Confirmation {
    /// `confirmed` or `refused`.
    pub outcome: String,
    /// The session a confirmation opened.
    pub session_id: Option<Uuid>,
    /// When that session expires.
    pub expires_at: Option<DateTime<Utc>>,
    /// Why a refusal: `credential_unknown`, `person_mismatch`,
    /// `credential_revoked`, `counter_regressed`, `backup_eligibility_changed`,
    /// `no_live_assignment`, `family_revoked`.
    pub refusal: Option<String>,
    /// `ELV05` for a counter regression, else `ELV02`, on a refusal.
    pub code: Option<String>,
}

/// `epigraph_redeem_elevation_ticket`'s answer: `pending` (no ceremony yet),
/// `issued` (ONCE, with the session), or `invalid` (one answer for every
/// failure, so the token endpoint is no oracle).
#[derive(Debug, Clone, FromRow, PartialEq, Eq)]
pub struct Redemption {
    /// `pending`, `issued` or `invalid`.
    pub status: String,
    /// The session an issue names.
    pub session_id: Option<Uuid>,
    /// Its person.
    pub person_agent_id: Option<Uuid>,
    /// Its refresh family.
    pub family_id: Option<Uuid>,
    /// When it expires: the elevated token's expiry is at most this.
    pub expires_at: Option<DateTime<Utc>>,
}

/// An assertion the ceremony hands the confirm definer.
#[derive(Debug, Clone, Copy)]
pub struct AssertedCredential<'a> {
    /// The credential id the assertion named.
    pub credential_id: &'a [u8],
    /// The signature counter it asserted.
    pub counter: i64,
    /// The backup-eligible flag it asserted.
    pub backup_eligible: bool,
    /// The evidence to keep (challenge and client response, verbatim).
    pub evidence: &'a serde_json::Value,
}

/// How the elevation a ticket opens is reached afterwards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketMode {
    /// A CLI or console redeems the confirmed ticket ONCE at the token
    /// endpoint (`urn:epigraph:grant:elevate`) with the secret it was shown
    /// at creation; the database keeps only its SHA-256.
    Grant {
        /// SHA-256 of the redeem secret.
        redeem_hash: [u8; 32],
    },
    /// The family's own later requests resolve the elevation (MCP `sudo`).
    Connector,
}

impl TicketMode {
    fn sql(&self) -> &'static str {
        match self {
            Self::Grant { .. } => "grant",
            Self::Connector => "connector",
        }
    }

    fn redeem_hash(&self) -> Option<&[u8]> {
        match self {
            Self::Grant { redeem_hash } => Some(redeem_hash.as_slice()),
            Self::Connector => None,
        }
    }
}

/// Why a session is ended on request (migration 125's caller-allowed reasons;
/// the end triggers and the lazy expiry record their own).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndReason {
    /// MCP `unsudo`.
    Unsudo,
    /// `POST /api/v1/elevation/end`.
    Ended,
}

impl EndReason {
    fn sql(self) -> &'static str {
        match self {
            Self::Unsudo => "unsudo",
            Self::Ended => "ended",
        }
    }
}

/// The ceremony half of migration 125's definers.
pub struct ElevationCeremony;

impl ElevationCeremony {
    /// Open a ticket for the connection's STAMPED principal on `client` /
    /// `family`, live 5 minutes (`epigraph_create_elevation_ticket`). Returns
    /// the ticket id; the ceremony page is `/elevate/<id>`.
    ///
    /// # Errors
    /// `DbError::QueryFailed` carrying `ELV02` (the principal may not elevate:
    /// no live assignment of an elevating role, no live passkey, the family is
    /// not a live family of its own human client, or it is unstamped), `ELV06`
    /// (the family is already elevated) or `22004` (no reason).
    #[instrument(skip(conn, reason, mode))]
    pub async fn create_ticket(
        conn: &mut sqlx::PgConnection,
        client: Uuid,
        family: Uuid,
        reason: &str,
        mode: TicketMode,
    ) -> Result<Uuid, DbError> {
        let id: Uuid = sqlx::query_scalar(
            "SELECT public.epigraph_create_elevation_ticket($1, $2, $3, $4, $5)",
        )
        .bind(client)
        .bind(family)
        .bind(mode.sql())
        .bind(reason)
        .bind(mode.redeem_hash())
        .fetch_one(&mut *conn)
        .await?;
        Ok(id)
    }

    /// The live ticket `ticket` (`epigraph_ticket_for_ceremony`); `None` for an
    /// unknown, asserted or expired one. It enumerates nothing.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the call fails.
    #[instrument(skip(conn, ticket))]
    pub async fn live_ticket(
        conn: &mut sqlx::PgConnection,
        ticket: Uuid,
    ) -> Result<Option<CeremonyTicket>, DbError> {
        let row = sqlx::query_as::<_, CeremonyTicket>(
            "SELECT person_agent_id, client_id, client_name, family_id, mode, reason, \
                    expires_at, challenge_state \
               FROM public.epigraph_ticket_for_ceremony($1)",
        )
        .bind(ticket)
        .fetch_optional(&mut *conn)
        .await?;
        Ok(row)
    }

    /// The TICKET person's live passkeys while the ticket is live
    /// (`epigraph_passkeys_for_ticket`); never anyone else's.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the call fails.
    #[instrument(skip(conn, ticket))]
    pub async fn passkeys(
        conn: &mut sqlx::PgConnection,
        ticket: Uuid,
    ) -> Result<Vec<TicketPasskey>, DbError> {
        let rows = sqlx::query_as::<_, TicketPasskey>(
            "SELECT authenticator_id, credential_id, passkey, sign_count, backup_eligible, \
                    attestation_format, anchor_authenticator_id \
               FROM public.epigraph_passkeys_for_ticket($1)",
        )
        .bind(ticket)
        .fetch_all(&mut *conn)
        .await?;
        Ok(rows)
    }

    /// Store the library's authentication state on `ticket`
    /// (`epigraph_set_elevation_ticket_challenge`; a restarted ceremony
    /// overwrites it).
    ///
    /// # Errors
    /// `DbError::QueryFailed` carrying `ELV06` when the ticket is not live.
    #[instrument(skip(conn, state, ticket))]
    pub async fn store_challenge(
        conn: &mut sqlx::PgConnection,
        ticket: Uuid,
        state: &serde_json::Value,
    ) -> Result<(), DbError> {
        sqlx::query("SELECT public.epigraph_set_elevation_ticket_challenge($1, $2)")
            .bind(ticket)
            .bind(state)
            .execute(&mut *conn)
            .await?;
        Ok(())
    }

    /// Record an assertion over `ticket` (`epigraph_confirm_elevation`): a
    /// session and `platform.elevated`, or a RETURNED refusal with its
    /// `platform.` rows (the ticket is then burned).
    ///
    /// # Errors
    /// `DbError::QueryFailed` carrying `ELV06` when the ticket is not live and
    /// started, or its family is already elevated.
    #[instrument(skip(conn, asserted, ticket))]
    pub async fn confirm(
        conn: &mut sqlx::PgConnection,
        ticket: Uuid,
        asserted: AssertedCredential<'_>,
    ) -> Result<Confirmation, DbError> {
        let row = sqlx::query_as::<_, Confirmation>(
            "SELECT outcome, session_id, expires_at, refusal, code \
               FROM public.epigraph_confirm_elevation($1, $2, $3, $4, $5)",
        )
        .bind(ticket)
        .bind(asserted.credential_id)
        .bind(asserted.counter)
        .bind(asserted.backup_eligible)
        .bind(asserted.evidence)
        .fetch_one(&mut *conn)
        .await?;
        Ok(row)
    }

    /// Grant mode: redeem `ticket` for the token endpoint
    /// (`epigraph_redeem_elevation_ticket`), presenting the SHA-256 of its
    /// redeem secret and the requesting client's row id. `issued` marks it
    /// redeemed: it is answered once.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the call fails.
    #[instrument(skip(conn, secret_hash, ticket))]
    pub async fn redeem(
        conn: &mut sqlx::PgConnection,
        ticket: Uuid,
        secret_hash: &[u8; 32],
        client: Uuid,
    ) -> Result<Redemption, DbError> {
        let row = sqlx::query_as::<_, Redemption>(
            "SELECT status, session_id, person_agent_id, family_id, expires_at \
               FROM public.epigraph_redeem_elevation_ticket($1, $2, $3)",
        )
        .bind(ticket)
        .bind(secret_hash.as_slice())
        .bind(client)
        .fetch_one(&mut *conn)
        .await?;
        Ok(row)
    }

    /// The STAMPED principal's live session on `family`
    /// (`epigraph_elevation_live`): the one named `elv` (grant mode), or with
    /// `elv` `None` the family's connector-mode session. `None` when there is
    /// no such session, it is someone else's, ended, expired, or its elevating
    /// assignment is no longer the live one. Principal-bound: on an unstamped
    /// connection it answers `None`.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the call fails (for instance on a database
    /// without migration 125; the caller degrades that to "not elevated").
    #[instrument(skip(conn, elv))]
    pub async fn live(
        conn: &mut sqlx::PgConnection,
        elv: Option<Uuid>,
        family: Uuid,
    ) -> Result<Option<LiveElevation>, DbError> {
        let row = sqlx::query_as::<_, LiveElevation>(
            "SELECT session_id, assignment_id, family_id, mode, expires_at \
               FROM public.epigraph_elevation_live($1, $2)",
        )
        .bind(elv)
        .bind(family)
        .fetch_optional(&mut *conn)
        .await?;
        Ok(row)
    }

    /// End the stamped principal's session `session` now
    /// (`epigraph_end_elevation`). `false` when there was nothing to end
    /// (unknown, someone else's, or already ended): the answer is no oracle.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the call fails.
    #[instrument(skip(conn, session))]
    pub async fn end(
        conn: &mut sqlx::PgConnection,
        session: Uuid,
        reason: EndReason,
    ) -> Result<bool, DbError> {
        let ended: bool = sqlx::query_scalar("SELECT public.epigraph_end_elevation($1, $2)")
            .bind(session)
            .bind(reason.sql())
            .fetch_one(&mut *conn)
            .await?;
        Ok(ended)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repos::{AdminActCeremony, PasskeyCeremony};
    use sqlx::postgres::{PgConnectOptions, PgSslMode};
    use sqlx::ConnectOptions;
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};
    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};

    /// Every span created on this thread: its name, then its fields.
    #[derive(Clone, Default)]
    struct Spans(Arc<Mutex<Vec<String>>>);

    struct Fields<'a>(&'a mut String);

    impl Visit for Fields<'_> {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            self.0.push_str(&format!(" {field}={value:?}"));
        }
    }

    impl tracing::Subscriber for Spans {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, attrs: &Attributes<'_>) -> Id {
            let mut line = attrs.metadata().name().to_string();
            attrs.record(&mut Fields(&mut line));
            let mut spans = self.0.lock().unwrap();
            spans.push(line);
            Id::from_u64(spans.len() as u64)
        }
        fn record(&self, span: &Id, values: &Record<'_>) {
            let mut spans = self.0.lock().unwrap();
            values.record(&mut Fields(&mut spans[span.into_u64() as usize - 1]));
        }
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, _: &tracing::Event<'_>) {}
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }

    /// A connection to a listener that completes the PostgreSQL startup and
    /// then hangs up: enough to call a repository function, whose span is
    /// created before its statement fails. No database is involved.
    async fn hung_up_connection() -> sqlx::PgConnection {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.read(&mut [0; 1024]);
            // AuthenticationOk, then ReadyForQuery (idle).
            let _ = stream.write_all(b"R\0\0\0\x08\0\0\0\0Z\0\0\0\x05I");
            let _ = stream.read(&mut [0; 1024]);
        });
        PgConnectOptions::new_without_pgpass()
            .host("127.0.0.1")
            .port(port)
            .username("nobody")
            .ssl_mode(PgSslMode::Disable)
            .connect()
            .await
            .expect("the listener completes the startup")
    }

    /// A ceremony's id in its URL is one of its credentials (`serving.rs::
    /// loggable_path` masks it), so no ceremony span records it.
    #[tokio::test]
    async fn ceremony_spans_record_no_ceremony_id() {
        let mut conn = hung_up_connection().await;
        let conn = &mut conn;
        let id = Uuid::from_u128(0x5eed_5eed_5eed_5eed_5eed_5eed_5eed_5eed);
        let client = Uuid::from_u128(7);
        let state = serde_json::Value::Null;
        let asserted = AssertedCredential {
            credential_id: &[],
            counter: 0,
            backup_eligible: false,
            evidence: &state,
        };

        let spans = Spans::default();
        let guard = tracing::subscriber::set_default(spans.clone());
        let failed = [
            ElevationCeremony::live_ticket(conn, id).await.is_err(),
            ElevationCeremony::passkeys(conn, id).await.is_err(),
            ElevationCeremony::store_challenge(conn, id, &state)
                .await
                .is_err(),
            ElevationCeremony::confirm(conn, id, asserted)
                .await
                .is_err(),
            ElevationCeremony::redeem(conn, id, &[0; 32], client)
                .await
                .is_err(),
            record_standing_refusal(
                conn,
                StandingCeremony::Elevation,
                id,
                client,
                "marker-code",
                None,
            )
            .await
            .is_err(),
            PasskeyCeremony::live_enrollment(conn, id).await.is_err(),
            AdminActCeremony::live_act(conn, id).await.is_err(),
        ];
        drop(guard);
        assert_eq!(failed, [true; 8], "nothing answers a statement here");

        let spans = spans.0.lock().unwrap();
        for name in [
            "live_ticket",
            "passkeys",
            "store_challenge",
            "confirm",
            "redeem",
            "record_standing_refusal",
            "live_enrollment",
            "live_act",
        ] {
            assert!(
                spans.iter().any(|s| s.split(' ').next() == Some(name)),
                "no span {name}: {spans:?}"
            );
        }
        // The capture does see arguments.
        assert!(
            spans
                .iter()
                .any(|s| s.starts_with("redeem") && s.contains(&client.to_string())),
            "{spans:?}"
        );
        let recorded: Vec<_> = spans
            .iter()
            .filter(|s| s.contains(&id.to_string()))
            .collect();
        assert!(recorded.is_empty(), "{recorded:?}");
    }
}
