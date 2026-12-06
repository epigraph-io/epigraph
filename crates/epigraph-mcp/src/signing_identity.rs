//! The separate-signing-key mode (agent identity lineage design D1, D2): the
//! boot check, and the key binding `verify_claim` reports (defined in
//! `epigraph_service::key_binding` since backlog 36c354e5 and re-exported
//! here; its tests stay below).
//!
//! # The two keys
//!
//! * The IDENTITY key names the agent (`agents.public_key`). The host derives
//!   it from a secret it never shares, registers the agent under it, and gives
//!   the container only its PUBLIC half (`EPIGRAPH_AGENT_IDENTITY_PUBKEY`). It
//!   signs nothing.
//! * The SIGNING key is random. The host registers its public half for the
//!   agent in `agent_keys` (`key_type 'signing'`, through migration 161's
//!   attestor-only registration) and gives the container the private half
//!   (`EPIGRAPH_AGENT_SIGNING_KEY`, or the 0600 file
//!   `EPIGRAPH_AGENT_SIGNING_KEY_FILE` names). Every signature this process
//!   makes is by it.
//!
//! # Why the boot check
//!
//! A container cannot register a signing key itself (migration 161 section
//! 7a refuses an attested key type to the application role). A signing key the
//! host did not register would produce signatures that verify against nothing
//! the database knows, and `verify_claim` would report them unbound forever.
//! So [`check_signing_key`] refuses to start unless the signing key is an
//! ACTIVE `signing` key of the identity's agent whose validity window is open
//! now (the window `verify_claim` binds by). It only reads: a refused boot
//! leaves no agent row behind.

use chrono::{DateTime, Utc};
use epigraph_db::{AgentKeyRepository, AgentKeyRow, AgentRepository};
// The binder's tests below build attested rows.
#[cfg(test)]
use epigraph_db::AttestedKeyRow;
use sqlx::PgPool;
use uuid::Uuid;

// The key types and the claim-signature binder `verify_claim` reports
// (backlog 36c354e5): defined in the service crate with the core the tool and
// its HTTP twin run, re-exported here under their old paths.
pub use epigraph_service::key_binding::{
    bind_signature, KeyBinding, KEY_KIND_IDENTITY_LEGACY, KEY_KIND_SIGNING, KEY_KIND_UNATTESTED,
};

/// Refuse to serve unless `signing_public_key` is an ACTIVE `signing` key of
/// the agent whose identity key is `identity_public_key`. Returns that agent's
/// id. Read-only: nothing is created, so a refused boot leaves no row.
///
/// # Errors
///
/// The operator-facing refusal (it names public keys only; the private key is
/// never in scope here), or a failed read.
pub async fn check_signing_key(
    pool: &PgPool,
    identity_public_key: &[u8; 32],
    signing_public_key: &[u8; 32],
) -> Result<Uuid, String> {
    let identity_hex = hex::encode(identity_public_key);
    let agent = AgentRepository::get_by_public_key(pool, identity_public_key)
        .await
        .map_err(|e| format!("could not look up the identity public key {identity_hex}: {e}"))?
        .ok_or_else(|| {
            format!(
                "no agent has the identity public key {identity_hex} \
                 (EPIGRAPH_AGENT_IDENTITY_PUBKEY). The host registers an identity, with its \
                 signing key, before the container starts; refusing to start rather than create \
                 an unregistered identity."
            )
        })?
        .id
        .as_uuid();
    let rows = AgentKeyRepository::rows_with_public_key(pool, signing_public_key)
        .await
        .map_err(|e| format!("could not read the signing key's agent_keys rows: {e}"))?;
    // This process's clock, not the database's: it is the clock that stamps
    // `created_at` on every claim this process will sign, so the question is
    // exactly "would a claim signed now bind?".
    signing_key_verdict(agent, signing_public_key, &rows, Utc::now())?;
    Ok(agent)
}

/// The pure half of [`check_signing_key`]: admit iff some row of `rows` (all
/// of them carry the signing public key) is an active `signing` key of
/// `agent` whose window admits `at` ([`window_admits`], as `verify_claim`
/// binds); otherwise say what the rows show instead.
///
/// `rows` come from `AgentKeyRepository::rows_with_public_key`, which spells
/// `key_type` and `status` as migration 161's guard does (`lower(btrim(..))`),
/// so they are compared here as exact literals: normalising again in Rust
/// would be a second, different spelling.
fn signing_key_verdict(
    agent: Uuid,
    signing_public_key: &[u8; 32],
    rows: &[AgentKeyRow],
    at: DateTime<Utc>,
) -> Result<(), String> {
    if rows.iter().any(|r| {
        r.agent_id == agent
            && r.key_type == KEY_KIND_SIGNING
            && r.status == "active"
            && window_admits(&r.status, r.valid_from, r.valid_until, at)
    }) {
        return Ok(());
    }
    let signing_hex = hex::encode(signing_public_key);
    let found = if rows.is_empty() {
        "it is registered for no agent".to_string()
    } else {
        rows.iter()
            .map(|r| {
                let whose = if r.agent_id == agent {
                    "this agent".to_string()
                } else {
                    format!("agent {}", r.agent_id)
                };
                let until = r
                    .valid_until
                    .map_or_else(|| "open".to_string(), |u| u.to_rfc3339());
                format!(
                    "a {} key of {whose} with status {}, valid from {} until {until}",
                    r.key_type,
                    r.status,
                    r.valid_from.to_rfc3339()
                )
            })
            .collect::<Vec<_>>()
            .join("; ")
    };
    Err(format!(
        "the signing key {signing_hex} (public half of EPIGRAPH_AGENT_SIGNING_KEY, or of the \
         key in the file EPIGRAPH_AGENT_SIGNING_KEY_FILE names) is not an \
         active signing key of agent {agent}: {found}. The host registers the signing key \
         (epigraph_register_agent_identity) before the container starts; refusing to start."
    ))
}

/// The re-check interval of the running server's signing-key watch
/// ([`spawn_admission_watch`]): whole seconds, clamped to 1..=300, 30 when
/// unset or not a number (the operator-binding watch's mapping).
pub const ENV_RECHECK_SECS: &str = "EPIGRAPH_MCP_SIGNING_KEY_RECHECK_SECS";

/// The fixed part of the stop text when the running server's signing key is
/// no longer admitted ([`spawn_admission_watch`]).
pub const KEY_NO_LONGER_ADMITTED: &str = "is no longer admitted by the claim and edge verifiers \
     (revoked, rotated out, or past its validity window); stopping rather than sign rows they \
     refuse. Restart the server on an admitted key";

/// The key the running server signs with and how its watch is armed: what
/// `main` hands [`spawn_admission_watch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatchedKey {
    /// The agent the key is admitted for: the identity's agent in the
    /// separate-signing-key mode (found at boot), the agent whose
    /// `agents.public_key` is the signer's key otherwise (created lazily on
    /// the first tool call, so looked up on each check until it exists).
    pub signer: epigraph_db::signer_admission::WatchedSigner,
    /// The public half of the key every signature of this process is made by.
    pub public_key: [u8; 32],
    /// [`Arming::FromBoot`](epigraph_db::signer_admission::Arming::FromBoot)
    /// when the boot refused an inadmissible key (the separate-signing-key
    /// mode, [`check_signing_key`]),
    /// [`Arming::AfterFirstAdmission`](epigraph_db::signer_admission::Arming::AfterFirstAdmission)
    /// for the legacy key rungs, which have no boot check.
    pub arming: epigraph_db::signer_admission::Arming,
}

impl WatchedKey {
    /// The separate-signing-key mode: `agent` is what [`check_signing_key`]
    /// returned for `signing_public_key`.
    #[must_use]
    pub fn separate(agent: Uuid, signing_public_key: [u8; 32]) -> Self {
        Self {
            signer: epigraph_db::signer_admission::WatchedSigner::Agent(agent),
            public_key: signing_public_key,
            arming: epigraph_db::signer_admission::Arming::FromBoot,
        }
    }

    /// A legacy key rung: the signer's key is its agent's identity key.
    #[must_use]
    pub fn agent_key(public_key: [u8; 32]) -> Self {
        Self {
            signer: epigraph_db::signer_admission::WatchedSigner::IdentityKey(public_key),
            public_key,
            arming: epigraph_db::signer_admission::Arming::AfterFirstAdmission,
        }
    }
}

/// Watch `key`'s admission (backlog `ac52fcb0`, the API's watch of backlog
/// `07ed8d4d` on the shared [`epigraph_db::signer_admission`]) and return the
/// stop text once the verifiers no longer admit it.
pub async fn watch_admission(
    pool: PgPool,
    key: WatchedKey,
    interval: std::time::Duration,
) -> String {
    let stop = epigraph_db::signer_admission::watch_signer_admission(
        pool,
        key.signer,
        key.public_key,
        interval,
        "epigraph-mcp signing key",
        key.arming,
    )
    .await;
    let ends = stop.end.map_or(String::new(), |t| {
        format!(" (its admission ends at {})", t.to_rfc3339())
    });
    format!(
        "the MCP server's signing key ({}) of signer agent {} {KEY_NO_LONGER_ADMITTED}{ends}",
        hex::encode(key.public_key),
        stop.signer_id
    )
}

/// Spawn [`watch_admission`] at the interval [`ENV_RECHECK_SECS`] sets, and
/// EXIT the process (status 1, the stop text on stderr) when it returns, on
/// every transport. The exit is immediate, with no drain of detached work:
/// a queued walk or a request in flight would go on signing with the key the
/// verifiers just stopped admitting. A write in flight rolls back with its
/// transaction.
pub fn spawn_admission_watch(pool: PgPool, key: WatchedKey) {
    let interval = epigraph_db::operator_binding::recheck_interval_from_env_value(
        std::env::var(ENV_RECHECK_SECS).ok().as_deref(),
    );
    tokio::spawn(async move {
        let stop = watch_admission(pool, key, interval).await;
        eprintln!("ERROR: {stop}");
        std::process::exit(1);
    });
}

/// How far before a key's `valid_from` a claim may be dated and still bind:
/// the shared window rule's skew ([`epigraph_db::repos::agent_key::KEY_VALID_FROM_SKEW_SECS`]).
///
/// `claims.created_at` is stamped by the writer's clock (`Claim::new`) and
/// `valid_from` by the database's (`now()` at registration), so a writer a
/// little behind the database dates its first claims before the window
/// opens. This is clock skew, not a security boundary: `created_at` is set by
/// the writer and is not covered by the signature, so the lower bound never
/// stopped a determined backdater. Only the LOWER bound is relaxed; a window's
/// END (rotation, the legacy cut-over) stays exact.
pub const VALID_FROM_SKEW_SECS: i64 = epigraph_db::repos::agent_key::KEY_VALID_FROM_SKEW_SECS;

/// Whether a key row with this status and window admits `at`: inside
/// `[valid_from - VALID_FROM_SKEW_SECS, valid_until)`, and ACTIVE, or ROTATED
/// / EXPIRED with a recorded `valid_until` (a rotated key with an open window
/// records no end, so it admits nothing). A REVOKED or PENDING key admits
/// nothing: a revoked key is treated as compromised from the start. It IS the
/// repository's [`epigraph_db::repos::agent_key::key_window_admits`], which
/// the shared admission rule `verify_claim` and the edge verifier apply calls
/// too, so the boot check and both verifiers cannot disagree about a window.
fn window_admits(
    status: &str,
    valid_from: DateTime<Utc>,
    valid_until: Option<DateTime<Utc>>,
    at: DateTime<Utc>,
) -> bool {
    epigraph_db::repos::agent_key::key_window_admits(status, valid_from, valid_until, at)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use epigraph_crypto::AgentSigner;

    fn key_row(agent: Uuid, key_type: &str, status: &str) -> AgentKeyRow {
        let now = Utc::now();
        AgentKeyRow {
            id: Uuid::new_v4(),
            agent_id: agent,
            public_key: vec![7; 32],
            key_type: key_type.to_string(),
            status: status.to_string(),
            valid_from: now,
            valid_until: None,
            revocation_reason: None,
            revoked_by: None,
            created_at: now,
        }
    }

    /// Exactly an active signing row of the agent admits; every near miss
    /// (other agent, legacy type, rotated, revoked, no row) refuses.
    #[test]
    fn the_verdict_admits_only_an_active_signing_row_of_the_agent() {
        let agent = Uuid::new_v4();
        let other = Uuid::new_v4();
        let pk = [7u8; 32];
        assert!(signing_key_verdict(
            agent,
            &pk,
            &[key_row(agent, "signing", "active")],
            Utc::now()
        )
        .is_ok());
        for rows in [
            // Normalising is the read's job (SQL `lower(btrim(..))`), so a
            // spelling the read would not produce is not admitted here.
            vec![key_row(agent, "signing\t", "active")],
            vec![],
            vec![key_row(other, "signing", "active")],
            vec![key_row(agent, "identity-legacy", "active")],
            vec![key_row(agent, "signing", "rotated")],
            vec![key_row(agent, "signing", "revoked")],
            vec![key_row(agent, "encryption", "active")],
        ] {
            let err = signing_key_verdict(agent, &pk, &rows, Utc::now()).expect_err("refused");
            assert!(err.contains("is not an active signing key of"), "{err}");
        }
    }

    /// The verdict's window is `verify_claim`'s: an active signing row of the
    /// agent admits only while `[valid_from - skew, valid_until)` holds `at`.
    #[test]
    fn the_verdict_admits_only_inside_the_window() {
        let agent = Uuid::new_v4();
        let pk = [7u8; 32];
        let now = Utc::now();
        let with = |from: DateTime<Utc>, until: Option<DateTime<Utc>>| {
            let mut row = key_row(agent, "signing", "active");
            row.valid_from = from;
            row.valid_until = until;
            vec![row]
        };
        let ok = |rows: Vec<AgentKeyRow>| signing_key_verdict(agent, &pk, &rows, now).is_ok();
        assert!(ok(with(now - Duration::days(1), None)), "open window");
        assert!(ok(with(
            now - Duration::days(1),
            Some(now + Duration::days(1))
        )));
        assert!(
            ok(with(now + Duration::seconds(1), None)),
            "within the skew"
        );
        assert!(
            !ok(with(now - Duration::days(2), Some(now - Duration::days(1)))),
            "closed"
        );
        assert!(
            !ok(with(now - Duration::days(1), Some(now))),
            "ends exactly now"
        );
        assert!(!ok(with(now + Duration::days(1), None)), "not yet open");
    }

    fn attested(
        agent: Uuid,
        key: &AgentSigner,
        key_type: &str,
        status: &str,
        from: DateTime<Utc>,
        until: Option<DateTime<Utc>>,
    ) -> AttestedKeyRow {
        AttestedKeyRow {
            agent_id: agent,
            public_key: key.public_key().to_vec(),
            key_type: key_type.to_string(),
            status: status.to_string(),
            valid_from: from,
            valid_until: until,
        }
    }

    /// A rotated key binds only inside a recorded window; with an open
    /// window it binds nothing, because rotation records no time, and (the
    /// shared admission rule, backlog 06a50a30) it verifies nothing either.
    #[test]
    fn a_rotated_key_binds_only_inside_a_recorded_window() {
        let author = Uuid::new_v4();
        let key = AgentSigner::from_bytes(&[3; 32]).expect("key");
        let digest = [9u8; 32];
        let sig = key.sign(&digest);
        let t0 = Utc::now() - Duration::days(10);
        let at = t0 + Duration::days(2);
        let closed = attested(
            author,
            &key,
            "signing",
            "rotated",
            t0,
            Some(t0 + Duration::days(5)),
        );
        let open = attested(author, &key, "signing", "rotated", t0, None);
        let b = bind_signature(&digest, Some(&sig), None, author, at, &[closed]);
        assert!(b.signature_valid && b.key_bound, "{b:?}");
        let b = bind_signature(&digest, Some(&sig), None, author, at, &[open]);
        assert!(!b.signature_valid && !b.key_bound, "{b:?}");
    }

    /// `claims.created_at` is stamped by the WRITER's clock (`Claim::new`)
    /// and `valid_from` by the DATABASE's (`now()` at registration), so the
    /// first claims after registration can read a little earlier than the
    /// window opens. A small skew still binds; a claim dated well before the
    /// key existed does not.
    #[test]
    fn a_claim_a_moment_before_valid_from_still_binds() {
        let author = Uuid::new_v4();
        let key = AgentSigner::from_bytes(&[5; 32]).expect("key");
        let digest = [2u8; 32];
        let sig = key.sign(&digest);
        let from = Utc::now() - Duration::hours(1);
        let row = attested(author, &key, "signing", "active", from, None);
        for skew in [Duration::milliseconds(1), Duration::seconds(1)] {
            let b = bind_signature(
                &digest,
                Some(&sig),
                None,
                author,
                from - skew,
                std::slice::from_ref(&row),
            );
            assert!(b.key_bound, "{skew:?} before valid_from must bind: {b:?}");
        }
        let b = bind_signature(
            &digest,
            Some(&sig),
            None,
            author,
            from - Duration::minutes(10),
            std::slice::from_ref(&row),
        );
        assert!(
            !b.signature_valid && !b.key_bound,
            "ten minutes early is not skew, and the key is not admitted: {b:?}"
        );
    }

    /// The skew allowance's exact edge: `valid_from - VALID_FROM_SKEW_SECS`
    /// binds, one millisecond earlier does not.
    #[test]
    fn the_skew_allowance_ends_exactly_at_its_bound() {
        let author = Uuid::new_v4();
        let key = AgentSigner::from_bytes(&[6; 32]).expect("key");
        let digest = [3u8; 32];
        let sig = key.sign(&digest);
        let from = Utc::now() - Duration::hours(1);
        let row = attested(author, &key, "signing", "active", from, None);
        let edge = from - Duration::seconds(VALID_FROM_SKEW_SECS);
        let bound = |at| {
            bind_signature(
                &digest,
                Some(&sig),
                None,
                author,
                at,
                std::slice::from_ref(&row),
            )
            .key_bound
        };
        assert!(bound(edge), "the edge itself binds");
        assert!(
            !bound(edge - Duration::milliseconds(1)),
            "past the edge does not"
        );
    }

    /// A signature only the signer's `agents.public_key` verifies is valid,
    /// unbound and `unattested`; with no signature at all, nothing is.
    #[test]
    fn a_signature_under_the_bare_agent_key_is_unattested() {
        let author = Uuid::new_v4();
        let key = AgentSigner::from_bytes(&[4; 32]).expect("key");
        let digest = [1u8; 32];
        let sig = key.sign(&digest);
        let b = bind_signature(
            &digest,
            Some(&sig),
            Some(&key.public_key()),
            author,
            Utc::now(),
            &[],
        );
        assert_eq!(
            b,
            KeyBinding {
                signature_valid: true,
                key_bound: false,
                key_kind: Some(KEY_KIND_UNATTESTED),
                signature_scheme: Some(epigraph_crypto::SignatureScheme::Legacy),
            }
        );
        let b = bind_signature(
            &digest,
            None,
            Some(&key.public_key()),
            author,
            Utc::now(),
            &[],
        );
        assert_eq!(
            b,
            KeyBinding {
                signature_valid: false,
                key_bound: false,
                key_kind: None,
                signature_scheme: None,
            }
        );
    }
    /// Ruling R-34 at the claim verifier: a claim-tagged v1 signature verifies
    /// and says `v1`; the SAME key's evidence-tagged signature over the same
    /// digest is not a claim signature, under the bare agent key or an
    /// attested one.
    #[test]
    fn only_a_claim_tagged_or_legacy_signature_verifies_a_claim() {
        use epigraph_crypto::{SignatureScheme, SignedEntity};
        let author = Uuid::new_v4();
        let key = AgentSigner::from_bytes(&[8; 32]).expect("key");
        let digest = [4u8; 32];
        let row = attested(
            author,
            &key,
            "signing",
            "active",
            Utc::now() - Duration::hours(1),
            None,
        );

        let v1 = key.sign_entity(SignedEntity::Claim, &digest);
        let b = bind_signature(
            &digest,
            Some(&v1),
            Some(&key.public_key()),
            author,
            Utc::now(),
            std::slice::from_ref(&row),
        );
        assert!(b.signature_valid && b.key_bound, "{b:?}");
        assert_eq!(b.signature_scheme, Some(SignatureScheme::V1), "{b:?}");

        let as_evidence = key.sign_entity(SignedEntity::Evidence, &digest);
        for keys in [&[][..], std::slice::from_ref(&row)] {
            let b = bind_signature(
                &digest,
                Some(&as_evidence),
                Some(&key.public_key()),
                author,
                Utc::now(),
                keys,
            );
            assert_eq!(
                b,
                KeyBinding {
                    signature_valid: false,
                    key_bound: false,
                    key_kind: None,
                    signature_scheme: None,
                },
                "an evidence-tagged signature verified a claim"
            );
        }
    }
    /// Backlog 06a50a30: the bare agent key is admitted only when no attested
    /// row carries its bytes. With a REVOKED row carrying them, the same
    /// signature that verifies under the bare key alone verifies nothing.
    #[test]
    fn a_row_carrying_the_agent_key_governs_it() {
        let author = Uuid::new_v4();
        let key = AgentSigner::from_bytes(&[9; 32]).expect("key");
        let digest = [5u8; 32];
        let sig = key.sign(&digest);
        let at = Utc::now();
        let alone = bind_signature(
            &digest,
            Some(&sig),
            Some(&key.public_key()),
            author,
            at,
            &[],
        );
        assert!(alone.signature_valid, "calibration: {alone:?}");
        for status in ["revoked", "pending"] {
            let row = attested(
                author,
                &key,
                KEY_KIND_IDENTITY_LEGACY,
                status,
                at - Duration::days(1),
                None,
            );
            let b = bind_signature(
                &digest,
                Some(&sig),
                Some(&key.public_key()),
                author,
                at,
                std::slice::from_ref(&row),
            );
            assert_eq!(
                b,
                KeyBinding {
                    signature_valid: false,
                    key_bound: false,
                    key_kind: None,
                    signature_scheme: None,
                },
                "a {status} row did not govern the agent key"
            );
        }
    }
}
