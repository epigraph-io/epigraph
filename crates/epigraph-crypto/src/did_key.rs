//! W3C `did:key` identifiers for Ed25519 agents
//!
//! Implements deterministic `did:key` generation for human author agents and
//! LLM-driven agents. An ORCID, normalized author name, or model+prompt seed is
//! hashed with BLAKE3 to produce a deterministic Ed25519 keypair, then encoded
//! as a `did:key` URI.
//!
//! # did:key Format
//!
//! ```text
//! did:key:z<base58btc(0xed01 || public_key)>
//! ```
//!
//! - `0xed01` is the multicodec prefix for Ed25519 public keys
//! - The `z` prefix indicates base58btc multibase encoding
//!
//! # Deterministic Derivation
//!
//! ```text
//! BLAKE3("orcid:0000-0002-1825-0097") → 32-byte seed → Ed25519 keypair → did:key
//! BLAKE3("llm-agent:<model-id>:<prompt-hash>") → 32-byte seed → Ed25519 keypair → did:key
//! ```
//!
//! The same ORCID always produces the same `did:key`. For authors without an
//! ORCID, the normalized name hash serves as fallback.
//!
//! # These keys are identifiers, never signers
//!
//! Every unkeyed derivation here (`keypair_from_orcid`, `keypair_from_name`,
//! `keypair_from_llm_agent[_prehashed]`) uses `BLAKE3(seed)` as the Ed25519
//! SECRET key, and every seed is public (a name, an ORCID, a model id and the
//! hash of prompt files). Anyone who knows the seed holds the private key. Use
//! them to NAME an agent (its public key, its `did:key`); never sign with
//! them, and never treat a signature under one as proof of anything (backlog
//! bfc2eff8). An agent row created for such a key is stored with
//! `key_kind = 'seed-derived'`, which every signature verifier refuses
//! (`AgentRepository::public_key_if_signer`, `verify_claim` and the edge
//! verifier, through the bare key and through a 161 `identity-legacy` row,
//! and the OAuth assertion check; backlog 57943a39). A signer needs a
//! random key, or `keypair_from_llm_agent_keyed`, whose seed is keyed with a
//! secret the host keeps.

use crate::errors::CryptoError;
use crate::signer::AgentSigner;
use crate::PUBLIC_KEY_SIZE;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Ed25519 multicodec prefix: 0xed01
const ED25519_MULTICODEC: [u8; 2] = [0xed, 0x01];

/// A W3C `did:key` identifier wrapping an Ed25519 public key
///
/// The DID string encodes the public key directly — no external resolution needed.
/// Two agents with the same public key will always have the same `did:key`.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DidKey(String);

impl DidKey {
    /// Create a `did:key` from an Ed25519 public key
    ///
    /// Encodes as `did:key:z<base58btc(0xed01 || pubkey)>`
    #[must_use]
    pub fn from_public_key(public_key: &[u8; PUBLIC_KEY_SIZE]) -> Self {
        let mut prefixed = Vec::with_capacity(34);
        prefixed.extend_from_slice(&ED25519_MULTICODEC);
        prefixed.extend_from_slice(public_key);
        let encoded = bs58::encode(&prefixed).into_string();
        Self(format!("did:key:z{encoded}"))
    }

    /// Extract the Ed25519 public key bytes from this `did:key`
    ///
    /// # Errors
    /// Returns `CryptoError::InvalidPublicKey` if the DID is malformed.
    pub fn to_public_key(&self) -> Result<[u8; PUBLIC_KEY_SIZE], CryptoError> {
        let multibase =
            self.0
                .strip_prefix("did:key:z")
                .ok_or_else(|| CryptoError::InvalidPublicKey {
                    reason: "did:key must start with 'did:key:z'".into(),
                })?;

        let decoded =
            bs58::decode(multibase)
                .into_vec()
                .map_err(|e| CryptoError::InvalidPublicKey {
                    reason: format!("base58 decode failed: {e}"),
                })?;

        if decoded.len() != 34 {
            return Err(CryptoError::InvalidPublicKey {
                reason: format!(
                    "expected 34 bytes (2 prefix + 32 key), got {}",
                    decoded.len()
                ),
            });
        }

        if decoded[0] != ED25519_MULTICODEC[0] || decoded[1] != ED25519_MULTICODEC[1] {
            return Err(CryptoError::InvalidPublicKey {
                reason: "not an Ed25519 key (wrong multicodec prefix 0xed01)".into(),
            });
        }

        let mut key = [0u8; PUBLIC_KEY_SIZE];
        key.copy_from_slice(&decoded[2..]);
        Ok(key)
    }

    /// The raw DID string
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for DidKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.len() > 24 {
            write!(
                f,
                "DidKey({}...{})",
                &self.0[..16],
                &self.0[self.0.len() - 8..]
            )
        } else {
            write!(f, "DidKey({})", self.0)
        }
    }
}

impl fmt::Display for DidKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Derive a deterministic Ed25519 keypair from an ORCID identifier.
///
/// Uses BLAKE3 to hash the canonical string `"orcid:{ORCID}"` into a
/// 32-byte seed, which becomes the Ed25519 secret key.
///
/// The same ORCID always produces the same keypair and `did:key`.
#[must_use]
pub fn keypair_from_orcid(orcid: &str) -> AgentSigner {
    let seed_input = format!("orcid:{orcid}");
    keypair_from_seed(&seed_input)
}

/// Derive a deterministic Ed25519 keypair from an author name (fallback).
///
/// The name is normalized (lowercased, whitespace → underscore, non-alnum stripped)
/// then hashed as `"author:{normalized}"`.
#[must_use]
pub fn keypair_from_name(name: &str) -> AgentSigner {
    let normalized = normalize_author_name(name);
    let seed_input = format!("author:{normalized}");
    keypair_from_seed(&seed_input)
}

/// Derive a deterministic Ed25519 keypair for an LLM-driven agent.
///
/// The model identifier is trimmed but otherwise preserved because provider
/// model IDs are case- and punctuation-bearing external identifiers. The full
/// system prompt is not embedded directly in the seed string; its BLAKE3 hash
/// is used so very large prompts do not become seed material while still
/// changing the derived identity on any prompt change.
#[must_use]
pub fn keypair_from_llm_agent(model_id: &str, system_prompt: &str) -> AgentSigner {
    let prompt_hash = blake3::hash(system_prompt.as_bytes()).to_hex();
    keypair_from_llm_agent_prehashed(model_id, prompt_hash.as_str())
}

/// Derive a deterministic Ed25519 keypair for an LLM-driven agent from a
/// **pre-hashed** prompt.
///
/// This is the sibling of [`keypair_from_llm_agent`] for callers that already
/// hold the BLAKE3 lowercase-hex digest of the system prompt (e.g. the prompt
/// is never materialized in the process, only its hash is provided via
/// `EPIGRAPH_AGENT_SYSTEM_PROMPT_HASH`). The seed is
/// `"llm-agent:{model_id.trim()}:{prompt_hash_hex}"`, identical to what
/// [`keypair_from_llm_agent`] produces when given the raw prompt whose BLAKE3
/// lowercase-hex digest equals `prompt_hash_hex`.
///
/// # Silent-orphan trap
///
/// `prompt_hash_hex` MUST be the digest, not the raw prompt. Passing a raw
/// prompt here would embed the literal prompt text into the seed, yielding a
/// key that differs from the [`keypair_from_llm_agent`] path — a distinct,
/// silently-orphaned identity. Feed [`keypair_from_llm_agent`] the raw prompt;
/// feed this the precomputed hash.
#[must_use]
pub fn keypair_from_llm_agent_prehashed(model_id: &str, prompt_hash_hex: &str) -> AgentSigner {
    let model_id = model_id.trim();
    let seed_input = format!("llm-agent:{model_id}:{prompt_hash_hex}");
    keypair_from_seed(&seed_input)
}

/// Derive an LLM agent's IDENTITY keypair, keyed with a host-held secret
/// (agent identity lineage design D1).
///
/// The seed is `blake3::keyed_hash(secret, "llm-agent:{model_id.trim()}:{prompt_hash_hex}")`:
/// the same string [`keypair_from_llm_agent_prehashed`] hashes, but under a
/// 32-byte key. The unkeyed seed is built from public inputs (the model and
/// the hash of the prompt files), so anyone who can read those files can
/// recompute the agent's private key; the keyed one needs the secret as well.
///
/// The identity key this yields names the agent (`agents.public_key`) and
/// signs nothing: signatures come from a separate random signing key
/// registered in `agent_keys` (design D2). The host computes it and gives a
/// container only the PUBLIC key.
///
/// `prompt_hash_hex` is the BLAKE3 lowercase-hex digest of the prompt files,
/// with the same silent-orphan trap as [`keypair_from_llm_agent_prehashed`]:
/// pass the digest, never the raw text. The host's implementation must match
/// this seed byte for byte; `tests/keyed_llm_identity.rs` spells it out and
/// carries a literal vector computed outside this crate (secret 32 x `0x41`,
/// model `test-model-7`, prompt hash
/// `bf894787bd4ffd19eac89eb078b2e31fe03bb6c8a193812f6470745811153a91` gives
/// public key
/// `ec8e33c03e1a31e8bfd30adb6169d972facb953cd75c3891e17ebea89e5b4002`).
#[must_use]
pub fn keypair_from_llm_agent_keyed(
    secret: &[u8; 32],
    model_id: &str,
    prompt_hash_hex: &str,
) -> AgentSigner {
    use zeroize::Zeroize;

    let model_id = model_id.trim();
    let seed_input = format!("llm-agent:{model_id}:{prompt_hash_hex}");
    // `blake3::keyed_hash`, spelled out so the secret-bearing state can be
    // wiped (backlog 8bd859e5): the output IS the identity private key, and
    // the keyed hasher holds the secret's key words. The signer keeps its own
    // copy, which `ed25519_dalek::SigningKey` wipes on drop.
    let mut hasher = blake3::Hasher::new_keyed(secret);
    hasher.update(seed_input.as_bytes());
    let seed = zeroize::Zeroizing::new(hasher.finalize());
    hasher.zeroize();
    // Any 32 bytes are a valid Ed25519 secret key.
    AgentSigner::from_bytes(seed.as_bytes()).expect("BLAKE3 output is always 32 bytes")
}

/// Generate a `did:key` for an LLM-driven agent.
///
/// Same `(model_id, system_prompt)` inputs produce the same DID across
/// processes and hosts. Changing either input produces a different signer and
/// DID, which makes prompt revisions attribution-visible.
///
/// Returns `(did_key, public_key_bytes)`.
#[must_use]
pub fn did_key_for_llm_agent(
    model_id: &str,
    system_prompt: &str,
) -> (DidKey, [u8; PUBLIC_KEY_SIZE]) {
    let signer = keypair_from_llm_agent(model_id, system_prompt);
    let public_key = signer.public_key();
    let did = DidKey::from_public_key(&public_key);
    (did, public_key)
}

/// Generate a `did:key` for a human author agent.
///
/// If an ORCID is provided, uses deterministic derivation from the ORCID.
/// Otherwise falls back to name-based derivation.
///
/// Returns `(did_key, public_key_bytes)`.
#[must_use]
pub fn did_key_for_author(orcid: Option<&str>, name: &str) -> (DidKey, [u8; PUBLIC_KEY_SIZE]) {
    let signer = match orcid {
        Some(orcid) if !orcid.is_empty() => keypair_from_orcid(orcid),
        _ => keypair_from_name(name),
    };
    let public_key = signer.public_key();
    let did = DidKey::from_public_key(&public_key);
    (did, public_key)
}

/// Normalize an author name for deterministic hashing.
///
/// Matches the Python normalization in `ingest_papers_cdst.py`:
/// 1. Lowercase
/// 2. Strip leading/trailing whitespace
/// 3. Replace whitespace runs with underscore
/// 4. Remove characters that aren't `[a-z0-9_-]`
#[must_use]
pub fn normalize_author_name(name: &str) -> String {
    let lowered = name.to_lowercase();
    let trimmed = lowered.trim();

    // Replace whitespace runs with underscore
    let mut result = String::with_capacity(trimmed.len());
    let mut prev_was_ws = false;
    for ch in trimmed.chars() {
        if ch.is_whitespace() {
            if !prev_was_ws {
                result.push('_');
            }
            prev_was_ws = true;
        } else {
            prev_was_ws = false;
            result.push(ch);
        }
    }

    // Keep only [a-z0-9_-]
    result.retain(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
    result
}

/// The name an ingest author without an ORCID is known by: lower case,
/// whitespace runs as one `_`, ASCII punctuation dropped, and every other
/// character KEPT. For a name in plain ASCII it is
/// [`normalize_author_name`]; two names that differ in any other letter are
/// two identities.
#[must_use]
pub fn author_name_identity(name: &str) -> String {
    let lowered = name.to_lowercase();
    let mut out = String::with_capacity(lowered.len());
    let mut in_space = false;
    for c in lowered.trim().chars() {
        if c.is_whitespace() {
            if !in_space {
                out.push('_');
            }
            in_space = true;
            continue;
        }
        in_space = false;
        if !c.is_ascii() || c.is_ascii_alphanumeric() || c == '_' || c == '-' {
            out.push(c);
        }
    }
    // Nothing but punctuation: known by exactly what was written.
    if out.chars().any(char::is_alphanumeric) {
        out
    } else {
        lowered.trim().to_string()
    }
}

/// Whether the key [`did_key_for_author`] derives from `name` alone tells it
/// apart from every other [`author_name_identity`].
#[must_use]
pub fn author_name_key_is_exact(name: &str) -> bool {
    normalize_author_name(name) == author_name_identity(name)
}

/// The key a GROUP's own node for an ingest author is stored under
/// (`agents.scoped_name_key`, migration 405): the ORCID's derived key, or for
/// an author known by name only a hash of its [`author_name_identity`].
///
/// It is also the `public_key` of the PUBLIC node a workflow credits for a name.
/// Unlike [`did_key_for_author`]'s name key it tells every name apart, and it is
/// a hash that no private key is known for: nobody can prove or sign with it.
///
/// A group node may instead be stored under the key derived from the name
/// alone, when that key is exact ([`author_name_key_is_exact`]) and free in
/// the group; `epigraph_db`'s `IngestAuthorRepository` holds that rule.
/// Changing what this returns orphans the nodes already stored under it.
#[must_use]
pub fn group_author_key(orcid: Option<&str>, name: &str) -> [u8; 32] {
    match orcid {
        Some(orcid) if !orcid.is_empty() => did_key_for_author(Some(orcid), "").1,
        _ => {
            let identity = author_name_identity(name);
            *blake3::hash(format!("epigraph:author-name:{identity}").as_bytes()).as_bytes()
        }
    }
}

/// The key a GROUP's own node for an organization is stored under
/// (`agents.scoped_name_key`), by the [`author_name_identity`] of its name. In
/// a domain of its own: one group holds author and organization nodes under one
/// unique index. It is also the `public_key` of the organization's PUBLIC node;
/// one stored before that has [`keypair_from_name`]'s of `org:<name>`, which is
/// an author's key and drops every letter outside ASCII.
#[must_use]
pub fn group_organization_key(name: &str) -> [u8; 32] {
    let identity = author_name_identity(name);
    *blake3::hash(format!("epigraph:organization-name:{identity}").as_bytes()).as_bytes()
}

/// Internal: derive keypair from a seed string using BLAKE3
fn keypair_from_seed(seed_input: &str) -> AgentSigner {
    let hash = blake3::hash(seed_input.as_bytes());
    let seed_bytes: [u8; 32] = *hash.as_bytes();
    // Safety: from_bytes cannot fail — any 32 bytes are a valid Ed25519 secret key
    AgentSigner::from_bytes(&seed_bytes).expect("BLAKE3 output is always 32 bytes")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn did_key_roundtrip() {
        let signer = AgentSigner::generate();
        let did = DidKey::from_public_key(&signer.public_key());
        let recovered = did.to_public_key().unwrap();
        assert_eq!(recovered, signer.public_key());
    }

    #[test]
    fn did_key_starts_with_correct_prefix() {
        let signer = AgentSigner::generate();
        let did = DidKey::from_public_key(&signer.public_key());
        assert!(
            did.as_str().starts_with("did:key:z6Mk"),
            "Ed25519 did:key should start with z6Mk, got: {}",
            did.as_str()
        );
    }

    #[test]
    fn orcid_derivation_is_deterministic() {
        let orcid = "0000-0002-1825-0097";
        let signer1 = keypair_from_orcid(orcid);
        let signer2 = keypair_from_orcid(orcid);
        assert_eq!(signer1.public_key(), signer2.public_key());

        let did1 = DidKey::from_public_key(&signer1.public_key());
        let did2 = DidKey::from_public_key(&signer2.public_key());
        assert_eq!(did1, did2);
    }

    #[test]
    fn different_orcids_produce_different_keys() {
        let s1 = keypair_from_orcid("0000-0002-1825-0097");
        let s2 = keypair_from_orcid("0000-0001-5109-3700");
        assert_ne!(s1.public_key(), s2.public_key());
    }

    #[test]
    fn name_derivation_is_deterministic() {
        let signer1 = keypair_from_name("John Smith");
        let signer2 = keypair_from_name("John Smith");
        assert_eq!(signer1.public_key(), signer2.public_key());
    }

    #[test]
    fn name_normalization_is_case_insensitive() {
        let s1 = keypair_from_name("John Smith");
        let s2 = keypair_from_name("john smith");
        assert_eq!(s1.public_key(), s2.public_key());
    }

    #[test]
    fn name_normalization_handles_whitespace() {
        let s1 = keypair_from_name("John  Smith");
        let s2 = keypair_from_name("John Smith");
        assert_eq!(s1.public_key(), s2.public_key());
    }

    #[test]
    fn name_normalization_strips_special_chars() {
        let s1 = keypair_from_name("José García");
        let normalized = normalize_author_name("José García");
        assert_eq!(normalized, "jos_garca"); // accented chars stripped
        assert!(!normalized.is_empty());
        let _ = s1; // just ensure it doesn't panic
    }

    #[test]
    fn did_key_for_author_prefers_orcid() {
        let (did_orcid, _) = did_key_for_author(Some("0000-0002-1825-0097"), "John Smith");
        let (did_name, _) = did_key_for_author(None, "John Smith");
        // ORCID-derived and name-derived should differ
        assert_ne!(did_orcid, did_name);
    }

    #[test]
    fn did_key_for_author_falls_back_to_name() {
        let (did1, _) = did_key_for_author(None, "John Smith");
        let (did2, _) = did_key_for_author(Some(""), "John Smith");
        // Empty ORCID should fall back to name
        assert_eq!(did1, did2);
    }

    #[test]
    fn llm_agent_derivation_is_deterministic() {
        let (did1, pk1) = did_key_for_llm_agent("gpt-4.1", "You are a careful analyst.");
        let (did2, pk2) = did_key_for_llm_agent("gpt-4.1", "You are a careful analyst.");

        assert_eq!(did1, did2);
        assert_eq!(pk1, pk2);
    }

    #[test]
    fn llm_agent_derivation_changes_with_model_or_prompt() {
        let (base, _) = did_key_for_llm_agent("gpt-4.1", "You are a careful analyst.");
        let (model_changed, _) =
            did_key_for_llm_agent("gpt-4.1-mini", "You are a careful analyst.");
        let (prompt_changed, _) = did_key_for_llm_agent("gpt-4.1", "You are a terse analyst.");

        assert_ne!(base, model_changed);
        assert_ne!(base, prompt_changed);
    }

    #[test]
    fn prehashed_matches_raw_prompt_path() {
        // (a) round-trip guard: hashing the prompt then feeding the digest to
        // _prehashed must be byte-identical to the internal-hash path. If this
        // ever diverges, the _HASH env path silently forks the identity.
        let model = "gpt-4.1";
        let prompt = "You are a careful analyst.";
        let hash = blake3::hash(prompt.as_bytes()).to_hex();

        let raw = keypair_from_llm_agent(model, prompt);
        let prehashed = keypair_from_llm_agent_prehashed(model, hash.as_str());
        assert_eq!(
            raw.public_key(),
            prehashed.public_key(),
            "prehashed path must reproduce the raw-prompt key exactly"
        );
    }

    #[test]
    fn prehashed_derivation_is_deterministic() {
        // (b) two calls with the same (model, hash) yield the same key.
        let model = "claude-opus-4";
        let hash = blake3::hash(b"some system prompt").to_hex();
        let s1 = keypair_from_llm_agent_prehashed(model, hash.as_str());
        let s2 = keypair_from_llm_agent_prehashed(model, hash.as_str());
        assert_eq!(s1.public_key(), s2.public_key());
    }

    #[test]
    fn prehashed_different_prompt_hash_yields_different_key() {
        // (c) a different prompt (hence a different digest) must produce a
        // different identity.
        let model = "gpt-4.1";
        let h1 = blake3::hash(b"You are a careful analyst.").to_hex();
        let h2 = blake3::hash(b"You are a terse analyst.").to_hex();
        let s1 = keypair_from_llm_agent_prehashed(model, h1.as_str());
        let s2 = keypair_from_llm_agent_prehashed(model, h2.as_str());
        assert_ne!(s1.public_key(), s2.public_key());
    }

    #[test]
    fn prehashed_trims_model_id() {
        // (d) model.trim() is applied, so surrounding whitespace (e.g. from a
        // sloppily-set env var) collapses to one identity rather than forking.
        let hash = blake3::hash(b"prompt").to_hex();
        let padded = keypair_from_llm_agent_prehashed("  gpt-4.1  ", hash.as_str());
        let clean = keypair_from_llm_agent_prehashed("gpt-4.1", hash.as_str());
        assert_eq!(padded.public_key(), clean.public_key());
    }

    #[test]
    fn prehashed_raw_prompt_is_the_silent_orphan_trap() {
        // (e) NEGATIVE: misusing _prehashed by passing the RAW prompt instead
        // of its digest yields a DIFFERENT key than the correct hashed path.
        // This documents (and pins) the silent-orphan hazard the two-function
        // split exists to prevent — feeding a raw prompt to _prehashed embeds
        // literal prompt text into the seed instead of the 64-hex digest.
        let model = "gpt-4.1";
        let prompt = "You are a careful analyst.";

        let correct = keypair_from_llm_agent(model, prompt);
        let misused = keypair_from_llm_agent_prehashed(model, prompt);
        assert_ne!(
            correct.public_key(),
            misused.public_key(),
            "raw prompt fed to _prehashed must NOT collide with the hashed path"
        );
    }

    #[test]
    fn invalid_did_prefix_rejected() {
        let bad = DidKey("did:web:example.com".into());
        assert!(bad.to_public_key().is_err());
    }

    #[test]
    fn invalid_did_base58_rejected() {
        let bad = DidKey("did:key:z!!!invalid".into());
        assert!(bad.to_public_key().is_err());
    }

    #[test]
    fn invalid_did_wrong_length_rejected() {
        // Valid base58 but wrong length (too short)
        let bad = DidKey("did:key:z6Mk".into());
        assert!(bad.to_public_key().is_err());
    }

    #[test]
    fn normalize_author_name_matches_python() {
        // Must match Python: re.sub(r'[^a-z0-9_\-]', '', re.sub(r'\s+', '_', name.lower().strip()))
        assert_eq!(normalize_author_name("John Smith"), "john_smith");
        assert_eq!(normalize_author_name("  Jane  Doe  "), "jane_doe");
        assert_eq!(normalize_author_name("O'Brien"), "obrien");
        assert_eq!(normalize_author_name("van der Berg"), "van_der_berg");
    }

    #[test]
    fn did_key_serializes_as_string() {
        let (did, _) = did_key_for_author(Some("0000-0002-1825-0097"), "Test");
        let json = serde_json::to_string(&did).unwrap();
        assert!(json.starts_with("\"did:key:z"));
        let deserialized: DidKey = serde_json::from_str(&json).unwrap();
        assert_eq!(did, deserialized);
    }

    #[test]
    fn did_key_display_and_debug() {
        let (did, _) = did_key_for_author(Some("0000-0002-1825-0097"), "Test");
        let display = format!("{did}");
        let debug = format!("{did:?}");
        assert!(display.starts_with("did:key:z"));
        assert!(debug.contains("DidKey("));
    }

    #[test]
    fn cross_language_orcid_determinism() {
        // Must match Python: generate_did_key("orcid:0000-0002-1825-0097")
        let signer = keypair_from_orcid("0000-0002-1825-0097");
        let did = DidKey::from_public_key(&signer.public_key());
        assert_eq!(
            did.as_str(),
            "did:key:z6MkgnfY62EYiJb6kdRrkuviJYsGGoC2J3Zc9bem2TxnPVY1",
            "Rust ORCID did:key must match Python output"
        );
    }

    #[test]
    fn cross_language_name_determinism() {
        // Must match Python: generate_did_key("author:john_smith")
        let signer = keypair_from_name("John Smith");
        let did = DidKey::from_public_key(&signer.public_key());
        assert_eq!(
            did.as_str(),
            "did:key:z6MkkrdVVTbpsKkKx5j6PmXfwqXJuMf6ShTbQPoC2Y7GEz3q",
            "Rust name did:key must match Python output"
        );
    }

    /// One group's organization and author nodes share a unique index on their
    /// keys, so an organization's key is no author's key, and it is one key for
    /// one name however it is spaced or cased.
    #[test]
    fn a_groups_organization_key_is_no_authors_key() {
        let key = group_organization_key("Wexcombe Institute");
        assert_eq!(
            key.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "c2bcdfcecc4aeb7690225c3f1e30e5483d1aa60fe39f88106e7e50dc11fe2bda",
            "stored nodes are found by this key"
        );
        for name in ["Wexcombe Institute", "org:Wexcombe Institute"] {
            assert_ne!(key, group_author_key(None, name));
            assert_ne!(key, did_key_for_author(None, name).1);
        }
        assert_eq!(key, group_organization_key(" WEXCOMBE   institute "));
        assert_ne!(
            group_organization_key("Universit\u{e9} A"),
            group_organization_key("Universit A"),
            "letters outside ASCII count"
        );
    }

    /// The keys existing author nodes are stored under, as literals read off
    /// the code before it moved here.
    #[test]
    fn the_keys_of_existing_author_nodes_do_not_change() {
        let hex = |key: [u8; 32]| key.iter().map(|b| format!("{b:02x}")).collect::<String>();
        // (name, its identity, whether its key is exact, its name key, its group key)
        for (name, identity, exact, by_name, by_group) in [
            (
                "Ada Quill",
                "ada_quill",
                true,
                "59d97c946d26f2e637e64eef525d97891b324a9e15c8a0658c590b61c6d41648",
                "25cfc213fde8604a3d717946feaf9a5ce1538fa85120e4eb0a37cd838f25788c",
            ),
            (
                "  J. O'Neil-Ray  ",
                "j_oneil-ray",
                true,
                "ea412d88824f69b0ce7517ee2e1e37a0bf7138e50769ee1ebe75bf39b210cf48",
                "f7a40cdb3496f4bb5ebdacb43b2ee23e997632e20f7325870462973cf1d6e7b7",
            ),
            (
                "Eva M\u{fc}ller",
                "eva_m\u{fc}ller",
                false,
                "287b5a6b5cc4567774d590baa99e7e387eccc889c849f0846ebfc8912adcaf77",
                "f945f0375d3982bc84c1de0226a69b3d774d11ed28f538efbba45a90bdf82915",
            ),
            (
                "\u{738b}\u{4f1f}",
                "\u{738b}\u{4f1f}",
                false,
                "52b6f2f25debaf47b8dc9af216258572ed6966a8978b9725882ef243f16497b0",
                "0f203d0f2c1e9f0b8eceb2a3ff5353d39e251b94e4500072ccddb2c8b80a678c",
            ),
            (
                "!! ??",
                "!! ??",
                false,
                "6ff884f128b81eb23fd2bef6238d36b70444ac100947478c1b927feccf7a6fc5",
                "81518d360270498f964b6d2c58ba29180e0efe837870b215999467c43f71ce5d",
            ),
            (
                "a ! b",
                "a__b",
                true,
                "1ba23b242c9a9f2941dd7d75330be5ebeb59372451b3f2a7b56f040093942c10",
                "3a982ecd2782e2488ffabc5b4f295d69151904d6bbb7ba319dabb5404c9e70b0",
            ),
        ] {
            assert_eq!(author_name_identity(name), identity, "{name:?}");
            assert_eq!(author_name_key_is_exact(name), exact, "{name:?}");
            assert_eq!(hex(did_key_for_author(None, name).1), by_name, "{name:?}");
            assert_eq!(hex(group_author_key(None, name)), by_group, "{name:?}");
        }
        // Under an ORCID the name has no part in the group key.
        assert_eq!(
            hex(group_author_key(Some("0000-0002-1825-0097"), "Ada Quill")),
            "22aff88f5349c4b148fc932a85e7ec97e2121247ec9352e9b05e279e44c9fa96"
        );
        assert_eq!(
            group_author_key(Some(""), "Ada Quill"),
            group_author_key(None, "Ada Quill"),
            "an empty ORCID is none, as in did_key_for_author"
        );
    }
}
