//! The key binding `verify_claim` reports (agent identity lineage design D2):
//! which ADMITTED key verifies a claim's stored signature, and whether that
//! key is bound to the claim's author.
//!
//! Moved here from the MCP crate's `signing_identity` (backlog 36c354e5),
//! which re-exports it, with [`crate::claims_read::verify_claim_report`], the
//! one core the MCP tool `verify_claim` and its HTTP twin run. The boot check
//! of the separate-signing-key mode, which reads the same key types, stays
//! there.

use chrono::{DateTime, Utc};
use epigraph_db::AttestedKeyRow;
use uuid::Uuid;

/// The attested key type the separate-signing-key mode signs with.
pub const KEY_KIND_SIGNING: &str = "signing";
/// Migration 161's backfilled key type for an agent's pre-existing identity
/// key. Under the unkeyed scheme its private half is computable from public
/// inputs, so a signature under it is forgeable.
pub const KEY_KIND_IDENTITY_LEGACY: &str = "identity-legacy";
/// A signature that verifies only under the signer's `agents.public_key`,
/// which no attested `agent_keys` row carries.
pub const KEY_KIND_UNATTESTED: &str = "unattested";

/// What `verify_claim` reports about which key signed a claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyBinding {
    /// The stored signature verifies under a key ADMITTED for the claim's
    /// `created_at` (backlog `06a50a30`, the edge verifier's rule): an attested
    /// key (`signing` / `identity-legacy`) of the claim's signer or author
    /// whose status and window admit it, or the signer's `agents.public_key`
    /// when no attested row carries those bytes.
    pub signature_valid: bool,
    /// The verifying key is an attested key of the claim's AUTHOR that was
    /// valid when the claim was created.
    pub key_bound: bool,
    /// The kind of the verifying ADMITTED key: the bound key's kind when
    /// bound, else the kind of an admitted attested key that verifies, else
    /// [`KEY_KIND_UNATTESTED`] when only the signer's admitted
    /// `agents.public_key` verifies; `None` when nothing admitted verifies.
    pub key_kind: Option<&'static str>,
    /// The message the verifying key's signature was made over (ruling R-34):
    /// `v1` (claim-tagged) or `legacy` (the bare digest), for the same key
    /// `key_kind` names; `None` when nothing verifies.
    pub signature_scheme: Option<epigraph_crypto::SignatureScheme>,
}

/// Bind a claim's signature to a key (design D2).
///
/// `signer_key` is the signer agent's `agents.public_key` (what
/// `verify_claim` checked before D2), and `None` when that key is not a
/// signature verifier: no signer, or a signer whose `agents.key_kind` is not
/// `ed25519` (a `seed-derived` key's private half is computable from a public
/// seed, so a signature under it proves nothing; backlog 57943a39). `keys`
/// are the attested keys of the
/// claim's author and signer. In the separate-signing-key mode the signer's
/// `agents.public_key` is its identity key, which signs nothing, so the
/// signature verifies only under a `signing` row: that is why `keys` widen
/// `signature_valid`. Only attested types are ever passed in (see
/// `AgentKeyRepository::attested_keys_for_claim`), so no
/// application-insertable row can make a signature valid.
///
/// Every key is ADMITTED first, by the rule the edge verifier applies
/// ([`epigraph_db::repos::agent_key::admitted_signature_keys`], backlog
/// `06a50a30`): an attested key only when its status and window admit
/// `created_at`, and `signer_key` only when no row of `keys` carries those
/// bytes. A revoked, pending or out-of-window key therefore verifies nothing,
/// under its row or as the bare agent key. The message rule differs from the
/// edge verifier's (a claim accepts the v1 claim message, then the legacy bare
/// digest, ruling R-34), and so do the rows: `keys` are the attested rows of
/// the claim's author AND signer, so an author's attested row carrying the
/// signer's bare key governs it here, where the edge verifier reads the
/// signer's rows only.
#[must_use]
pub fn bind_signature(
    digest: &[u8; 32],
    signature: Option<&[u8; 64]>,
    signer_key: Option<&[u8; 32]>,
    author: Uuid,
    created_at: DateTime<Utc>,
    keys: &[AttestedKeyRow],
) -> KeyBinding {
    let unsigned = KeyBinding {
        signature_valid: false,
        key_bound: false,
        key_kind: None,
        signature_scheme: None,
    };
    let Some(signature) = signature else {
        return unsigned;
    };
    let lifecycle: Vec<epigraph_db::repos::agent_key::KeyLifecycle<'_>> = keys
        .iter()
        .map(|k| epigraph_db::repos::agent_key::KeyLifecycle {
            public_key: &k.public_key,
            key_type: &k.key_type,
            status: &k.status,
            valid_from: k.valid_from,
            valid_until: k.valid_until,
        })
        .collect();
    let admitted = epigraph_db::repos::agent_key::admitted_signature_keys(
        &lifecycle,
        signer_key.map(<[u8; 32]>::as_slice),
        created_at,
    );
    // Versioned (ruling R-34): the claim-tagged v1 message first, then the
    // legacy bare digest. A signature tagged for another kind verifies neither.
    let verifying: Vec<(&epigraph_db::repos::agent_key::AdmittedKey, _)> = admitted
        .iter()
        .filter_map(|a| {
            epigraph_crypto::SignatureVerifier::verify_entity(
                &a.key,
                epigraph_crypto::SignedEntity::Claim,
                digest,
                signature,
            )
            .ok()
            .flatten()
            .map(|scheme| (a, scheme))
        })
        .collect();
    if verifying.is_empty() {
        return unsigned;
    }
    // A `signing` key is preferred over a legacy one when both qualify, and an
    // attested key over the bare agent key.
    let pick = |author_only: bool| {
        let mut candidates = verifying.iter().filter(|(a, _)| {
            a.row
                .is_some_and(|i| !author_only || keys[i].agent_id == author)
        });
        let first = candidates.clone().next();
        candidates
            .find(|(a, _)| a.kind == KEY_KIND_SIGNING)
            .or(first)
            .copied()
    };
    let bound = pick(true);
    let named = bound
        .or_else(|| pick(false))
        .or_else(|| verifying.first().copied());
    KeyBinding {
        signature_valid: true,
        key_bound: bound.is_some(),
        key_kind: named.map(|(a, _)| a.kind),
        signature_scheme: named.map(|(_, scheme)| scheme),
    }
}
