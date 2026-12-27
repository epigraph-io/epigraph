//! The passkey enrollment ceremony's database half (migration 124): the three
//! definers the application role may EXECUTE, each keyed by the enrollment id,
//! migration 200's reader of an enrollment's anchor (the act it was opened on
//! and the passkey that confirmed it), and migration 387's pending credential
//! of an ANCHORED enrollment (held pending at registration, admitted only
//! after the anchor's confirmation of that credential).
//!
//! # Why this is not `PasskeyRepository`
//!
//! `PasskeyRepository` is the MAINTENANCE half (open a ticket, revoke, list),
//! and `locked_decisions.rs` bans its call shapes and its reads from the
//! request-path crates. This type is the half the unauthenticated enrollment
//! page runs on the request DSN, and its names must not collide with those
//! banned needles (a substring match), so it is a separate type.
//!
//! # Connections
//!
//! An UNSTAMPED application connection: the enrollment page is
//! unauthenticated by design (the enrollment id and the authenticator are its
//! credentials), so there is no principal to stamp, and the definers need
//! none. Every rule (ELV01 a registered human that is no other human's agent,
//! ELV03 append-only, ELV04 a live, started enrollment, user verification) is
//! the tables' and holds whatever this module passes.
//!
//! # Why nothing here takes a `Viewer`
//!
//! Authentication records about a principal, not corpus rows: a viewer filter
//! has nothing to narrow (`visibility_lint.rs` registers each function).

use crate::errors::DbError;
use chrono::{DateTime, Utc};
use sqlx::FromRow;
use tracing::instrument;
use uuid::Uuid;

/// What the ceremony page may know of ONE live enrollment.
#[derive(Debug, Clone, FromRow)]
pub struct CeremonyEnrollment {
    /// The registered human the passkey will belong to.
    pub person_agent_id: Uuid,
    /// Why the operator opened it.
    pub reason: String,
    /// The name the passkey will carry.
    pub label: Option<String>,
    /// When it stops being live.
    pub expires_at: DateTime<Utc>,
    /// The WebAuthn library's state for the ceremony in flight, once started.
    pub challenge_state: Option<serde_json::Value>,
}

/// A passkey a verified ceremony registered: the completion definer's
/// arguments.
#[derive(Debug, Clone, Copy)]
pub struct VerifiedPasskey<'a> {
    /// The credential id.
    pub credential_id: &'a [u8],
    /// The library's serialized credential.
    pub passkey: &'a serde_json::Value,
    /// The attested authenticator model (nil for `none`).
    pub aaguid: Uuid,
    /// The attestation statement format.
    pub attestation_format: &'a str,
    /// Whether the authenticator verified its user.
    pub user_verified: bool,
    /// Whether the credential may be synced.
    pub backup_eligible: bool,
}

/// What migration 200's `epigraph_enrollment_anchor` returns for a live
/// enrollment opened on an admin act: the act and the passkey that confirmed
/// it, for the anchored path's check (`epigraph_passkey::Passkeys::check_anchor`,
/// which decides; this row decides nothing).
#[derive(Debug, Clone, FromRow)]
pub struct EnrollmentAnchor {
    /// The act the enrollment was opened on.
    pub act_id: Uuid,
    /// Its kind.
    pub act_kind: String,
    /// Its outcome (`confirmed` for any act an enrollment can be opened on).
    pub act_outcome: Option<String>,
    /// Its stored canonical args digest.
    pub args_digest: Vec<u8>,
    /// Its stored confirmation ceremony (`{"ceremony": ..., "nonce": ...}`).
    pub act_challenge_state: Option<serde_json::Value>,
    /// Its stored assertion evidence.
    pub assertion_evidence: Option<serde_json::Value>,
    /// The person the enrollment registers a passkey for.
    pub enrollment_person: Uuid,
    /// The passkey that confirmed the act.
    pub anchor_id: Uuid,
    /// Whose it is.
    pub anchor_person: Uuid,
    /// Its credential id.
    pub anchor_credential_id: Vec<u8>,
    /// Its stored credential.
    pub anchor_passkey: serde_json::Value,
    /// What its registration recorded: the AAGUID, ...
    pub anchor_aaguid: Uuid,
    /// ... the attestation format, ...
    pub anchor_attestation_format: String,
    /// ... and whether it may be synced.
    pub anchor_backup_eligible: bool,
    /// Whether it has been revoked since.
    pub anchor_revoked: bool,
    /// The passkeys that authorized it, nearest first, up to the person's
    /// maintenance-enrolled passkey: a JSON array of `{passkey_id, passkey,
    /// aaguid, attestation_format, backup_eligible, confirmed_at_unix}`, the
    /// last the `asserted_at` (whole Unix seconds) of the act the entry
    /// confirmed for its successor
    /// (`epigraph_passkey::LineagePasskey::list_from_json`).
    pub anchor_lineage: serde_json::Value,
    /// Whether the lineage reaches a maintenance-enrolled passkey (the reader
    /// walks at most 32 steps).
    pub anchor_lineage_complete: bool,
}

/// What migration 387's `epigraph_enrollment_pending` returns for a live
/// enrollment holding a PENDING credential: that credential (registered on
/// the new device, verified by the API, not a passkey yet), the anchor
/// ceremony's stored state, and the anchor's stored signature counter.
#[derive(Debug, Clone, FromRow)]
pub struct PendingEnrollment {
    /// The pending credential id.
    pub credential_id: Vec<u8>,
    /// The pending serialized credential.
    pub passkey: serde_json::Value,
    /// Its AAGUID (nil for `none`).
    pub aaguid: Uuid,
    /// Its attestation format.
    pub attestation_format: String,
    /// Whether it may be synced.
    pub backup_eligible: bool,
    /// When it was held pending.
    pub pending_at: DateTime<Utc>,
    /// The anchor ceremony's stored state, once started.
    pub anchor_challenge_state: Option<serde_json::Value>,
    /// The anchor's stored signature counter (`None` when the enrollment's
    /// act names no passkey, which an act enrollment never does).
    pub anchor_sign_count: Option<i64>,
}

/// The ceremony half of migration 124's definers.
pub struct PasskeyCeremony;

impl PasskeyCeremony {
    /// The live enrollment `enrollment` (unconsumed, unexpired), through
    /// `epigraph_enrollment_for_ceremony`; `None` for an unknown, expired or
    /// used one. It enumerates nothing.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the call fails.
    #[instrument(skip(conn, enrollment))]
    pub async fn live_enrollment(
        conn: &mut sqlx::PgConnection,
        enrollment: Uuid,
    ) -> Result<Option<CeremonyEnrollment>, DbError> {
        let row = sqlx::query_as::<_, CeremonyEnrollment>(
            "SELECT person_agent_id, reason, label, expires_at, challenge_state \
               FROM public.epigraph_enrollment_for_ceremony($1)",
        )
        .bind(enrollment)
        .fetch_optional(&mut *conn)
        .await?;
        Ok(row)
    }

    /// The anchor of the live enrollment `enrollment`, through migration
    /// 200's `epigraph_enrollment_anchor`: `None` unless it is live and was
    /// opened on an admin act whose confirming passkey exists (a first
    /// passkey's maintenance enrollment has none). It enumerates nothing.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the call fails (42883 before migration 200).
    #[instrument(skip(conn, enrollment))]
    pub async fn anchor(
        conn: &mut sqlx::PgConnection,
        enrollment: Uuid,
    ) -> Result<Option<EnrollmentAnchor>, DbError> {
        let row = sqlx::query_as::<_, EnrollmentAnchor>(
            "SELECT act_id, act_kind, act_outcome, args_digest, act_challenge_state, \
                    assertion_evidence, enrollment_person, anchor_id, anchor_person, \
                    anchor_credential_id, anchor_passkey, anchor_aaguid, \
                    anchor_attestation_format, anchor_backup_eligible, anchor_revoked, \
                    anchor_lineage, anchor_lineage_complete \
               FROM public.epigraph_enrollment_anchor($1)",
        )
        .bind(enrollment)
        .fetch_optional(&mut *conn)
        .await?;
        Ok(row)
    }

    /// Store the library's registration state on `enrollment`
    /// (`epigraph_set_passkey_enrollment_challenge`; a restarted ceremony
    /// overwrites it).
    ///
    /// # Errors
    /// `DbError::QueryFailed` carrying `ELV04` when the enrollment is not
    /// live.
    #[instrument(skip(conn, state, enrollment))]
    pub async fn store_challenge(
        conn: &mut sqlx::PgConnection,
        enrollment: Uuid,
        state: &serde_json::Value,
    ) -> Result<(), DbError> {
        sqlx::query("SELECT public.epigraph_set_passkey_enrollment_challenge($1, $2)")
            .bind(enrollment)
            .bind(state)
            .execute(&mut *conn)
            .await?;
        Ok(())
    }

    /// Record the passkey a verified ceremony registered, consuming
    /// `enrollment` (`epigraph_complete_passkey_enrollment`, which writes
    /// `platform.passkey_registered`). Returns the passkey's id.
    ///
    /// # Errors
    /// `DbError::QueryFailed` carrying `ELV04` (not live, or no ceremony
    /// started), `ELV01` (the subject is no longer eligible) or `ELV03`;
    /// `DbError::DuplicateKey` for a credential already registered.
    #[instrument(skip(conn, passkey, enrollment))]
    pub async fn complete(
        conn: &mut sqlx::PgConnection,
        enrollment: Uuid,
        passkey: VerifiedPasskey<'_>,
    ) -> Result<Uuid, DbError> {
        let id: Uuid = sqlx::query_scalar(
            "SELECT public.epigraph_complete_passkey_enrollment($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(enrollment)
        .bind(passkey.credential_id)
        .bind(passkey.passkey)
        .bind(passkey.aaguid)
        .bind(passkey.attestation_format)
        .bind(passkey.user_verified)
        .bind(passkey.backup_eligible)
        .fetch_one(&mut *conn)
        .await?;
        Ok(id)
    }

    /// The PENDING credential of the live enrollment `enrollment`, through
    /// migration 387's `epigraph_enrollment_pending`: `None` unless it is
    /// live and holds one. It enumerates nothing.
    ///
    /// # Errors
    /// `DbError::QueryFailed` if the call fails (42883 before migration 387).
    #[instrument(skip(conn, enrollment))]
    pub async fn pending(
        conn: &mut sqlx::PgConnection,
        enrollment: Uuid,
    ) -> Result<Option<PendingEnrollment>, DbError> {
        let row = sqlx::query_as::<_, PendingEnrollment>(
            "SELECT credential_id, passkey, aaguid, attestation_format, backup_eligible, \
                    pending_at, anchor_challenge_state, anchor_sign_count \
               FROM public.epigraph_enrollment_pending($1)",
        )
        .bind(enrollment)
        .fetch_optional(&mut *conn)
        .await?;
        Ok(row)
    }

    /// Hold the credential an anchored ceremony registered PENDING on
    /// `enrollment` (`epigraph_set_passkey_enrollment_pending`): once, over
    /// the stored registration challenge, on an act enrollment. It is not a
    /// passkey until [`Self::admit`].
    ///
    /// # Errors
    /// `DbError::QueryFailed` carrying `ELV04` (not live) or `ELV03` (a
    /// credential is already pending, no registration challenge, or not an
    /// act enrollment); `DbError::DuplicateKey` for a credential already
    /// registered.
    #[instrument(skip(conn, passkey, enrollment))]
    pub async fn store_pending(
        conn: &mut sqlx::PgConnection,
        enrollment: Uuid,
        passkey: VerifiedPasskey<'_>,
    ) -> Result<(), DbError> {
        sqlx::query(
            "SELECT public.epigraph_set_passkey_enrollment_pending($1, $2, $3, $4, $5, $6)",
        )
        .bind(enrollment)
        .bind(passkey.credential_id)
        .bind(passkey.passkey)
        .bind(passkey.aaguid)
        .bind(passkey.attestation_format)
        .bind(passkey.backup_eligible)
        .execute(&mut *conn)
        .await?;
        Ok(())
    }

    /// Store the anchor ceremony's state on `enrollment`
    /// (`epigraph_set_enrollment_anchor_challenge`; a restarted anchor
    /// ceremony overwrites it).
    ///
    /// # Errors
    /// `DbError::QueryFailed` carrying `ELV04` (not live, or nothing pending).
    #[instrument(skip(conn, state, enrollment))]
    pub async fn store_anchor_challenge(
        conn: &mut sqlx::PgConnection,
        enrollment: Uuid,
        state: &serde_json::Value,
    ) -> Result<(), DbError> {
        sqlx::query("SELECT public.epigraph_set_enrollment_anchor_challenge($1, $2)")
            .bind(enrollment)
            .bind(state)
            .execute(&mut *conn)
            .await?;
        Ok(())
    }

    /// Admit the PENDING credential of `enrollment` once its anchor confirmed
    /// it (`epigraph_admit_pending_passkey_enrollment`): the passkey is
    /// recorded from the pending columns, consuming the enrollment, the
    /// anchor's use and `anchor_counter` are recorded, and a
    /// `platform.passkey_anchor_confirmed` row keeps `evidence` (the anchor's
    /// assertion) and `anchor_state` (the anchor ceremony's state the
    /// assertion was verified against: its nonce, so the challenge can be
    /// recomputed later). Returns the passkey's id, or `None` when the
    /// anchor's counter did not advance past its stored one: that refusal is
    /// RETURNED (and audited, `platform.passkey_counter_regressed`, in the
    /// same transaction), not raised, so the audit row is kept; nothing else
    /// changes and the credential stays pending.
    ///
    /// # Errors
    /// `DbError::QueryFailed` carrying `ELV04` (not live, nothing pending, no
    /// anchor ceremony, or the anchor revoked), `ELV01` / `ELV03` (124's
    /// guards).
    #[instrument(skip(conn, evidence, anchor_state, enrollment))]
    pub async fn admit(
        conn: &mut sqlx::PgConnection,
        enrollment: Uuid,
        anchor_counter: i64,
        evidence: &serde_json::Value,
        anchor_state: &serde_json::Value,
    ) -> Result<Option<Uuid>, DbError> {
        let id: Option<Uuid> = sqlx::query_scalar(
            "SELECT public.epigraph_admit_pending_passkey_enrollment($1, $2, $3, $4)",
        )
        .bind(enrollment)
        .bind(anchor_counter)
        .bind(evidence)
        .bind(anchor_state)
        .fetch_one(&mut *conn)
        .await?;
        Ok(id)
    }
}
