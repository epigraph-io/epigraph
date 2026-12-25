//! Revoking a claim's signature: the one caller of migration 443's
//! `epigraph_revoke_claim_signature` (backlog 02962931).
//!
//! The act is the `claims:revoke-signature` scope's, not claim control: the
//! revoker need not write the claim's owning group, so the caller's own stamp
//! cannot carry the `UPDATE` under `claims_tenancy`. The definer re-checks
//! the grant on the token's client record, applies the session's read
//! control, and writes the audit row, the claim and a `security_events` row
//! together.

use chrono::{DateTime, Utc};
use serde::Deserialize;
use uuid::Uuid;

use crate::errors::DbError;
use crate::repos::claim::AdminToken;

/// The last recorded revocation of a claim that carries no signature.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PriorRevocation {
    pub revocation_id: Uuid,
    pub revoked_by: Uuid,
    pub revoked_at: DateTime<Utc>,
}

/// What one [`ClaimSignatureRevocationRepository::revoke_conn`] did. Every
/// variant but [`Self::Revoked`] wrote nothing.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SignatureRevocation {
    Revoked {
        revocation_id: Uuid,
        previous_signer_id: Option<Uuid>,
        revoked_at: DateTime<Utc>,
    },
    /// No claim the session reads has this id.
    NotFound,
    /// The claim carries no signature.
    NotSigned { prior: Option<PriorRevocation> },
    /// The current signature does not start with the expected prefix.
    PrefixMismatch,
    /// No claim the session reads has the `superseded_by` id.
    SupersededByNotFound,
}

/// What the revoker asks for.
#[derive(Debug, Clone, Copy)]
pub struct RevokeSignature<'a> {
    pub claim: Uuid,
    pub reason: &'a str,
    pub superseded_by: Option<Uuid>,
    /// The first bytes the revoker expects the signature to have.
    pub expected_prefix: Option<&'a [u8]>,
}

pub struct ClaimSignatureRevocationRepository;

impl ClaimSignatureRevocationRepository {
    /// Revoke `ask.claim`'s signature as the session's principal.
    ///
    /// `conn` must be a transaction stamped from the REVOKER's own viewer:
    /// the definer takes the revoker and what it may read from that stamp.
    /// `token` is the bearer token the scope was checked on.
    ///
    /// # Errors
    /// `DbError::QueryFailed` with SQLSTATE `42501`: `SGR01` (no principal, or
    /// an elevated session) or
    /// [`SGR02`](crate::refusal_codes::REVOKE_SIGNATURE_GRANT_REFUSED) (the
    /// token's client record holds no live grant). Nothing is written then.
    pub async fn revoke_conn(
        conn: &mut sqlx::PgConnection,
        token: AdminToken,
        ask: RevokeSignature<'_>,
    ) -> Result<SignatureRevocation, DbError> {
        let answer: serde_json::Value = sqlx::query_scalar(
            "SELECT public.epigraph_revoke_claim_signature($1, $2, $3, $4, $5, $6)",
        )
        .bind(token.client_id)
        .bind(token.jti)
        .bind(ask.claim)
        .bind(ask.reason)
        .bind(ask.superseded_by)
        .bind(ask.expected_prefix)
        .fetch_one(&mut *conn)
        .await?;
        serde_json::from_value(answer).map_err(|e| DbError::InvalidData {
            reason: format!("epigraph_revoke_claim_signature answered an unknown shape: {e}"),
        })
    }
}
