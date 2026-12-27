//! The claim reads the MCP tools `query_undecomposed_claims` and
//! `verify_claim` and their HTTP twins (`GET /api/v1/claims/undecomposed` and
//! `GET /api/v1/claims/:id/verify`, in `epigraph-api`'s `routes::mcp_twins`)
//! both run, with their parameter and response types (backlog 36c354e5). They
//! moved here from the MCP crate's `tools::claims` and `types`, which
//! re-export them, so the two surfaces share one implementation and the API
//! reaches it without the MCP crate. [`ClaimResponse`], the claim row every
//! MCP claim read answers with, moved with them.

use epigraph_core::ClaimId;
use epigraph_crypto::ContentHasher;
use epigraph_db::ClaimRepository;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::errors::{db_fault, ServiceError};

#[derive(Debug, Serialize)]
pub struct ClaimResponse {
    pub id: String,
    pub content: String,
    pub truth_value: f64,
    pub agent_id: String,
    pub content_hash: String,
    pub created_at: String,
    pub labels: Vec<String>,
    pub is_current: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supersedes: Option<String>,
    /// The scalar a truth range was compared against (GitHub #395): the
    /// Dempster-Shafer pignistic probability when the claim carries a DS cache,
    /// else `truth_value` — the same score `recall`'s `min_truth` gates on.
    /// Set by `query_claims`, whose `min_truth`/`max_truth` filter on it;
    /// omitted by tools that apply no truth range. `belief_score !=
    /// truth_value` means epistemic evidence has moved the claim away from its
    /// authored value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub belief_score: Option<f64>,
    /// `candidate` (waiting for review) or `rejected` (migration 417); absent
    /// on a committed row.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_state: Option<String>,
}

// ────────────────────────────────────────────────────────────────────────────
// query_undecomposed_claims
// ────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, JsonSchema)]
pub struct QueryUndecomposedClaimsParams {
    #[schemars(
        description = "Maximum number of undecomposed claims to return (default 50, max 1000). Claims are ordered created_at ASC (oldest first), so paging with offset is stable. Atomic rows (looks_atomic=true) never leave this list, so the row count is not a progress measure."
    )]
    pub limit: Option<i64>,

    #[schemars(
        description = "Skip the first N matching claims (default 0). Combine with limit to page through the backlog."
    )]
    #[serde(default)]
    pub offset: Option<i64>,
}

/// A [`ClaimResponse`] row of `query_undecomposed_claims`, with whether the
/// claim is atomic and so terminal.
///
/// A flattened wrapper (as the MCP crate's `ClaimWithSources` is), so the
/// other tools' claim literals are untouched and the claim fields serialize as
/// before.
#[derive(Debug, Serialize)]
pub struct UndecomposedClaimResponse {
    #[serde(flatten)]
    pub claim: ClaimResponse,
    /// `epigraph_core::atomicity::looks_atomic(content)`: one sentence and at
    /// most 160 chars. `decompose_claims` skips these by default, and the
    /// operator ruled them terminal by policy (backlog `5e1debbc`): not a
    /// backlog and not a defect.
    pub looks_atomic: bool,
    /// The claim's conjunct count: `epigraph_core::atomicity::conjunct_screen
    /// (content).conjunct_count`, the one canonical count of independent
    /// assertions, the same number `screen_claim_atomicity` and
    /// `query_compound_claims` report as `conjunct_count` (backlog
    /// `74580d03`). The field keeps its old name for compatibility; it used
    /// to carry `conjunct_estimate(content).count`, a second counter with its
    /// own rules (backlog `72850d43`). Advisory. It does not change
    /// `looks_atomic` or what `decompose_claims` selects, and the two can
    /// disagree (`"X rose, but Y fell."` looks atomic and counts 2).
    pub conjunct_estimate: usize,
    /// DIAGNOSTIC ONLY: the rules of the retired second counter
    /// (`epigraph_core::atomicity::conjunct_estimate`) that fire on the text
    /// (`sentences`, `semicolon`, `coordination`, `enumeration`,
    /// `respectively`), empty when that counter reads at most 1. They do not
    /// explain [`Self::conjunct_estimate`], which is `conjunct_screen`'s
    /// count, and they may fire on a text that count reads as 1 (a
    /// finite-verb coordination without a comma, `"The test passed and the
    /// build failed."`).
    pub conjunct_signals: Vec<&'static str>,
}

/// The page `query_undecomposed_claims` answers with, read on `conn`, the
/// caller's viewer-stamped read: the ONE implementation the MCP tool and its
/// HTTP twin (`GET /api/v1/claims/undecomposed`, in `epigraph-api`'s
/// `routes::mcp_twins`) both run, so the two cannot drift. The caller commits.
///
/// # Errors
/// [`ServiceError::Fault`] when a read fails (the MCP tool answers it as its
/// redacted internal error).
pub async fn undecomposed_claims_page(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    params: QueryUndecomposedClaimsParams,
) -> Result<Vec<UndecomposedClaimResponse>, ServiceError> {
    let limit = params.limit.unwrap_or(50).clamp(1, 1000);
    let offset = params.offset.unwrap_or(0).max(0);

    let claims = ClaimRepository::list_undecomposed(&mut *conn, viewer, limit, offset)
        .await
        .map_err(db_fault)?;

    // `list_undecomposed` is spliced with `viewer`. This path once bypassed the
    // redaction layer entirely — a finding fixed by adding a second pass; the
    // durable fix is that the read itself filters, so there is no second pass
    // left to forget.
    //
    // Labels: one batched, viewer-spliced read over the page, as `query_claims`
    // does — not a hardcoded `[]` (drain unit U008, backlog `1e6efd2d`
    // residual).
    let ids: Vec<uuid::Uuid> = claims.iter().map(|c| c.id.as_uuid()).collect();
    let labels_map = ClaimRepository::labels_by_ids(&mut *conn, viewer, &ids)
        .await
        .map_err(db_fault)?;
    let uncommitted =
        epigraph_db::CandidateStateRepository::uncommitted_among(conn, viewer, &ids, &[])
            .await
            .map_err(db_fault)?;

    // `looks_atomic`: the same heuristic `decompose_claims` skips on, so an
    // agent can tell the terminal-by-policy rows (U073, backlog `5e1debbc`)
    // from the ones the CLI will actually decompose. Computed per row, not
    // filtered: dropping rows after the LIMIT would break offset paging.
    let results: Vec<UndecomposedClaimResponse> = claims
        .into_iter()
        .map(|c| {
            let id = c.id.as_uuid();
            let looks_atomic = epigraph_core::atomicity::looks_atomic(&c.content);
            // Advisory conjunct count (backlog `72850d43`): reported next to
            // `looks_atomic`, never used to filter or to override it. The
            // count is `conjunct_screen`'s, the one canonical count every
            // surface reports (backlog `74580d03`), so this row and
            // `screen_claim_atomicity` cannot disagree on the same text.
            // `conjunct_estimate`'s own rules ride along as diagnostic
            // signals only.
            let count = epigraph_core::atomicity::conjunct_screen(&c.content).conjunct_count;
            let signals = epigraph_core::atomicity::conjunct_estimate(&c.content).signals;
            let claim = ClaimResponse {
                id: id.to_string(),
                content: c.content.clone(),
                truth_value: c.truth_value.value(),
                agent_id: c.agent_id.as_uuid().to_string(),
                content_hash: ContentHasher::to_hex(&c.content_hash),
                created_at: c.created_at.to_rfc3339(),
                labels: labels_map.get(&id).cloned().unwrap_or_default(),
                // True by `list_undecomposed`'s `COALESCE(is_current, true) =
                // true` predicate — no superseded row reaches this map.
                is_current: true,
                // A current claim that replaced another DOES carry a link;
                // `list_undecomposed` projects and post-fixes it.
                supersedes: c.supersedes.map(|s| s.as_uuid().to_string()),
                belief_score: None,
                candidate_state: uncommitted.state_of(id),
            };
            UndecomposedClaimResponse {
                claim,
                looks_atomic,
                conjunct_estimate: count,
                conjunct_signals: signals,
            }
        })
        .collect();

    Ok(results)
}

// ────────────────────────────────────────────────────────────────────────────
// verify_claim
// ────────────────────────────────────────────────────────────────────────────

/// Outcome of the content-integrity half of MCP `verify_claim`.
///
/// Three states, not two, because `claims.content_hash` is NOT `blake3(content)`
/// for every row. The canonical Tier-1 document pipeline deliberately binds
/// `compound_content_hash(blake3(text), artifact_seed)` on every level-0/1/2
/// (thesis / section / paragraph) node —
/// `epigraph_ingest::common::plan::PlannedClaim::content_hash` states the
/// contract, and migration 013's `UNIQUE (content_hash, agent_id)` is why it
/// exists. Collapsing that class into a boolean forces a wrong answer whichever
/// way the boolean falls: `true` is the always-passing theatre backlog
/// `49c17386` was filed about, `false` is a confident tampering accusation
/// against every untampered structural row in the graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HashCheck {
    /// BLAKE3 over the body reproduces the stored digest. The body is intact
    /// *with respect to the digest* — who vouched for the digest is
    /// [`VerifyResponse::signature_valid`]'s question, not this one.
    Match,
    /// BLAKE3 over the body does NOT reproduce the stored digest, and this row's
    /// digest is supposed to be `blake3(content)`. **This is the tampering
    /// signal** — the body was mutated without rewriting the hash.
    Mismatch,
    /// The stored digest is not a function of the body alone, so comparing them
    /// decides nothing. Reported for document-scoped compound rows (detected
    /// via `epigraph_ingest::document::stored_content_hash_is_seed_scoped`),
    /// and for a canonical_name-scoped WORKFLOW row only when no executing
    /// workflow is visible to recover its seed from — a workflow row whose
    /// seed is recovered is re-derived and reported [`Self::Match`] or
    /// [`Self::Mismatch`].
    ///
    /// **Undecided, not clean.** Content-hash verification cannot rule tampering
    /// in *or* out here: the artifact seed that went into the stored digest is
    /// not carried on the claim, so the digest cannot be recomputed, and a
    /// guessed seed would manufacture false confidence. Treat this as "no
    /// integrity evidence available", and use the signature half plus the
    /// document's own provenance instead.
    NotApplicable,
}

/// Result of MCP `verify_claim`.
///
/// # A claim is attested only when `signed && signature_valid && hash_check == match`
///
/// The two checks are INDEPENDENT and neither implies the other. The signature
/// attests the digest; the digest attests the body. An attacker who mutates
/// `claims.content` while leaving `content_hash` and `signature` untouched
/// yields `{signed: true, signature_valid: true, hash_check: "mismatch"}` — the
/// signature is genuinely valid over a digest the body no longer matches, so a
/// caller reading `signature_valid` alone is still fooled. Conversely a
/// consistent body/digest pair says nothing about who wrote it.
///
/// `hash_check: "not_applicable"` is a third outcome and is NOT a failure
/// report: it means this row's digest is not derivable from its body by
/// construction (see [`HashCheck::NotApplicable`]), so the body-attests step is
/// simply unavailable. `{signed: true, signature_valid: true, hash_check:
/// "not_applicable"}` says a known key vouched for the stored digest and says
/// nothing at all about whether the body still matches it. Do not read that
/// combination as attestation of the content.
#[derive(Debug, Serialize)]
pub struct VerifyResponse {
    pub claim_id: String,
    /// Whether the stored Ed25519 signature verifies over the **stored**
    /// `content_hash`, under the signer's `agents.public_key` or under an
    /// attested `agent_keys` key (`signing`, `identity-legacy`) of the claim's
    /// signer or author. See [`Self::key_bound`] for whether that key vouches
    /// for the author.
    ///
    /// `false` covers two very different states — read it together with
    /// [`Self::signed`]: `signed = false` means the claim carries no signature
    /// at all (nothing to verify), `signed = true` with
    /// `signature_valid = false` means a signature is present and REJECTED.
    pub signature_valid: bool,
    /// Whether the claim was signed at all (`claims.signature IS NOT NULL`).
    ///
    /// Added with backlog `49c17386`: `signature_valid` alone conflated
    /// "unsigned" with "bad signature", and while `claim_from_row` hardcoded
    /// `signature = None` every claim looked like the latter.
    ///
    /// The signature belongs to the claim's SIGNER (`claims.signer_id`), which
    /// is not necessarily its author (`claims.agent_id`). Since batch H-b an MCP
    /// `submit_claim` / `memorize` / `batch_submit_claims` / resolution claim is
    /// authored by the calling agent and signed by the MCP server's key, and the
    /// server's agent is recorded as the signer, so such a claim reports
    /// `signed = true, signature_valid = true`. Claims written before that, and
    /// by paths that store no signature, report `signed = false`.
    pub signed: bool,
    /// Whether the key that verifies the signature is BOUND to the claim's
    /// AUTHOR (agent identity lineage design D2): an attested `agent_keys` key
    /// of `claims.agent_id` (`signing`, or migration 161's `identity-legacy`)
    /// whose window holds the claim's `created_at` (`[valid_from - 60 s,
    /// valid_until)`, the 60 s absorbing clock skew; active, or rotated /
    /// expired with a recorded `valid_until`; never revoked or pending).
    ///
    /// `false` with `signature_valid = true` is a real signature by a key that
    /// does not vouch for the author: a key no attested row carries, a key of
    /// the SIGNER that is not the author's (an HTTP claim authored by its
    /// caller and signed by the server), a revoked key, or a claim dated
    /// outside the key's window.
    ///
    /// What `true` does NOT prove:
    /// * that the author asserted THIS claim. The signature covers
    ///   `blake3(content)` only: no author and no `created_at`, and under
    ///   [`Self::signature_scheme`] `legacy` no claim / evidence distinction
    ///   either. Someone who can write the database directly can copy the
    ///   author's signature from any claim (or, legacy, evidence) row with the
    ///   same bytes onto a row naming that author, and it reports bound.
    /// * the date. `created_at` is set by the writer and is not signed, so the
    ///   window test trusts it: a backdated row passes it.
    /// * anything, under an `identity-legacy` key: its private half is
    ///   computable from public inputs, so such a signature, bound or not, is
    ///   never evidence of authorship.
    pub key_bound: bool,
    /// Which kind of key verified the signature: `"signing"` (a registered
    /// random signing key), `"identity-legacy"` (an agent's pre-existing
    /// identity key; under the unkeyed scheme its private half is computable
    /// from public inputs, so such a signature is forgeable), or
    /// `"unattested"` (only the signer's `agents.public_key` verifies it, and
    /// no attested row carries that key). `null` when no key verifies.
    pub key_kind: Option<&'static str>,
    /// Which message the verifying signature was made over (ruling R-34):
    /// `"v1"` (`epigraph-sig-v1:claim:` || digest, bound to the claim type) or
    /// `"legacy"` (the bare digest, written before v1: it binds no entity
    /// type, so an evidence row with the same bytes carries an equally valid
    /// one). `null` when nothing verifies. A v1 signature tagged for evidence
    /// or an edge never verifies a claim.
    pub signature_scheme: Option<epigraph_crypto::SignatureScheme>,
    /// The authoritative integrity verdict. See [`HashCheck`] — in particular,
    /// only [`HashCheck::Mismatch`] is evidence of tampering.
    pub hash_check: HashCheck,
    /// [`Self::hash_check`] as a boolean for callers that only branch two ways:
    /// `Some(true)` for `match`, `Some(false)` for `mismatch`, and `None` (JSON
    /// `null`) for `not_applicable`.
    ///
    /// Never `false` for the not-applicable class. That is the whole point: a
    /// `false` here is a positive claim that the body and its digest disagree,
    /// and emitting it for a row whose digest was never `blake3(content)` would
    /// libel every thesis/section/paragraph written by `ingest_document`. A
    /// consumer that treats `null` as untrustworthy fails safe; one that treats
    /// it as a mismatch is reading a verdict that was not given.
    pub hash_matches: Option<bool>,
    pub truth_value: f64,
}

/// The report `verify_claim` gives, read on `conn`, the caller's viewer-stamped
/// read: the ONE implementation the MCP tool and its HTTP twin
/// (`GET /api/v1/claims/:id/verify`, in `epigraph-api`'s `routes::mcp_twins`)
/// both run, so the two cannot drift. The caller commits.
///
/// `Ok(None)` when no claim `id` exists or the viewer may not read it: the
/// same answer for both, so it is no existence oracle. The MCP tool reports
/// it as `invalid_params` ("claim … not found"), the HTTP route as a 404.
///
/// # Errors
/// [`ServiceError::Fault`] when a read fails (the MCP tool answers it as its
/// redacted internal error).
pub async fn verify_claim_report(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    id: Uuid,
) -> Result<Option<VerifyClaimReport>, ServiceError> {
    let claim_id = ClaimId::from_uuid(id);
    let Some(claim) = ClaimRepository::get_by_id(&mut *conn, viewer, claim_id)
        .await
        .map_err(db_fault)?
    else {
        return Ok(None);
    };

    // A sealed row's digest is BLAKE3 of its ciphertext, never of its body
    // (the sentinel), so it is checked against the ciphertext or not at all.
    let seal = read_seal(&mut *conn, viewer, id, &claim.content).await?;

    // Integrity: BLAKE3 over the body vs. the digest STORED on the row.
    //
    // `ClaimRepository::get_by_id` projects `claims.content_hash` (backlog
    // `49c17386`). It used to inherit `claim_from_row`'s placeholder, which was
    // itself `ContentHasher::hash(content)` — so this comparison ran a value
    // against itself, the answer was unconditionally "matches", and a claim
    // whose body had been mutated without rewriting its digest verified clean.
    let computed_hash = ContentHasher::hash(claim.content.as_bytes());
    let hash_check = if let Some(seal) = &seal {
        match seal {
            Seal::Readable {
                ciphertext_digest, ..
            } if *ciphertext_digest == claim.content_hash => HashCheck::Match,
            // The ciphertext, or the digest beside it, was rewritten.
            Seal::Readable { .. } => HashCheck::Mismatch,
            // The ciphertext is not this caller's to read: nothing to compare.
            Seal::Unreadable => HashCheck::NotApplicable,
        }
    } else if computed_hash == claim.content_hash {
        HashCheck::Match
    } else {
        // The digest is not blake3(body). Two very different causes, and only
        // one of them is tampering. Classify by how the row was WRITTEN — the
        // predicate lives next to the writer that creates the class.
        //
        // Second query, on this branch only: the matching case needs no
        // `properties` read at all, so the common path is unchanged.
        let properties = ClaimRepository::get_properties(&mut *conn, viewer, claim_id)
            .await
            .map_err(db_fault)?
            .unwrap_or(serde_json::Value::Null);
        if epigraph_ingest::document::stored_content_hash_is_canonical_name_scoped(&properties) {
            // Workflow structural row: the seed is the canonical_name of the
            // workflow that executes it — recovered from the edge, not guessed.
            // On the caller's read: the executing `workflows` rows carry
            // their plan's tenancy (migration 183, ruling R-74).
            let names =
                epigraph_db::WorkflowRepository::executing_canonical_names(&mut *conn, viewer, id)
                    .await
                    .map_err(db_fault)?;
            match epigraph_ingest::workflow::builder::canonical_name_scoped_hash_matches(
                &claim.content,
                &claim.content_hash,
                names.iter().map(String::as_str),
            ) {
                Some(true) => HashCheck::Match,
                Some(false) => HashCheck::Mismatch,
                None => HashCheck::NotApplicable,
            }
        } else if epigraph_ingest::document::stored_content_hash_is_seed_scoped(&properties) {
            // A non-public document atom stores
            // `blake3(blake3(body) || owner_group)` (backlog 8f56a641):
            // re-derive it from the row's current owner, read through the
            // caller's viewer, so an honest row still reports `match`. A
            // disagreement stays `not_applicable`, never `mismatch`: sharing
            // a claim with a team moves its owner but not its digest.
            let owner = ClaimRepository::tenancy_of_conn(&mut *conn, viewer, &[id])
                .await
                .map_err(db_fault)?
                .first()
                .map(|(_, _, group)| *group);
            match owner.and_then(|group| {
                epigraph_ingest::document::scoped_atom_hash_matches(
                    &properties,
                    &claim.content,
                    &claim.content_hash,
                    group,
                )
            }) {
                Some(true) => HashCheck::Match,
                _ => HashCheck::NotApplicable,
            }
        } else {
            HashCheck::Mismatch
        }
    };

    // Authenticity: the stored Ed25519 signature over the stored digest,
    // checked against the SIGNER's public key (resolved by `get_by_id` through
    // `claims.signer_id -> agents.public_key`) and, since agent identity
    // lineage design D2, against the attested `agent_keys` rows (`signing`,
    // `identity-legacy`) of the claim's signer and author. In the
    // separate-signing-key mode the signer's `agents.public_key` is its
    // IDENTITY key, which signs nothing, so the signature verifies only under
    // its registered signing key. `key_bound` then asks whether that key is
    // the AUTHOR's and was valid at `created_at` (`bind_signature`).
    //
    // `signed` keeps "no signature to check" distinguishable from "signature
    // present and rejected" — both of which report `signature_valid = false`.
    //
    // The signer's bare `agents.public_key` is offered to the binder only when
    // it is a signature VERIFIER (`key_kind = 'ed25519'`, the rule
    // `AgentRepository::public_key_if_signer` applies by id). A `seed-derived`
    // key (migration 230: an ingested author's name / ORCID key, an org key,
    // the legacy system constant, the unkeyed LLM identity) has a private half
    // anyone can compute from its public seed, and the `derived` OAuth
    // placeholder has none at all; a signature under either proves nothing
    // (backlog 57943a39). The all-zero key of a claim with no signer is held
    // by no agent, so it is never offered.
    let signed = claim.signature.is_some();
    let (keys, signer_key_is_verifier) = if signed {
        let keys = epigraph_db::AgentKeyRepository::attested_keys_for_claim(&mut *conn, viewer, id)
            .await
            .map_err(db_fault)?;
        let kind = epigraph_db::AgentRepository::key_kind_of_public_key(
            &mut *conn,
            claim.public_key.as_slice(),
        )
        .await
        .map_err(db_fault)?;
        (keys, kind.as_deref() == Some("ed25519"))
    } else {
        (Vec::new(), false)
    };
    let binding = crate::key_binding::bind_signature(
        &claim.content_hash,
        claim.signature.as_ref(),
        signer_key_is_verifier.then_some(&claim.public_key),
        claim.agent_id.as_uuid(),
        claim.created_at,
        &keys,
    );
    let signature_valid = binding.signature_valid;

    let check = VerifyResponse {
        claim_id: id.to_string(),
        signature_valid,
        signed,
        key_bound: binding.key_bound,
        key_kind: binding.key_kind,
        signature_scheme: binding.signature_scheme,
        hash_check,
        hash_matches: match hash_check {
            HashCheck::Match => Some(true),
            HashCheck::Mismatch => Some(false),
            // `null`, never `false`: see `VerifyResponse::hash_matches`.
            HashCheck::NotApplicable => None,
        },
        truth_value: claim.truth_value.value(),
    };
    Ok(Some(VerifyClaimReport {
        check,
        sealed: seal.is_some(),
        candidate_state: epigraph_db::CandidateStateRepository::uncommitted_state(conn, viewer, id)
            .await
            .map_err(db_fault)?,
        pre_seal_signature_present: match seal {
            Some(Seal::Readable {
                pre_seal_signature_present,
                ..
            }) => Some(pre_seal_signature_present),
            Some(Seal::Unreadable) | None => None,
        },
    }))
}

/// What `verify_claim` and `GET /api/v1/claims/:id/verify` answer:
/// [`VerifyResponse`] (flattened, so every field it had keeps its name and
/// place) plus whether the row is SEALED (backlog 0a6ce179).
///
/// # A sealed row
///
/// The seal empties the body to an id sentinel, binds `content_hash` to
/// BLAKE3 of the ciphertext, and replaces the signature with the server's v1
/// signature over that digest, signed as the server's signer agent (backlog
/// aa366aa6). So on a sealed row:
///
/// * `signed` / `signature_valid` / `key_kind` are the SERVER's attestation
///   of the sealed form, checked exactly as on any row; `key_bound` is false
///   unless the server's key is the author's. The author's original signature
///   is not on the row.
/// * `hash_check`, for a member of the sealing group (a reader of the
///   `claim_encryption` row): `match` when BLAKE3 of the stored ciphertext is
///   the stored digest, `mismatch` when it is not (the ciphertext or the
///   digest was rewritten). For an elevated reader outside the sealing
///   group (the only other reader a sealed claim has): `not_applicable`,
///   because the ciphertext is not its to read.
///
/// `sealed` means the privatization SEAL: a sentinel body. A row whose body
/// is not the sentinel is compared as a plain row, whatever side row it has:
/// so a digest altered without a seal still reports `mismatch`, a sealed
/// row whose body was rewritten reports `mismatch`, and a `fully_private`
/// row the claims route created (`[private]` body, client ciphertext in
/// `claim_encryption`) reports `sealed: false` and `match` as before. A
/// sentinel body with no readable row is treated as sealed only for an
/// elevated reader of a non-public claim; for anyone else it is a rewritten
/// body (see `sentinel_without_row_is_a_seal`).
#[derive(Debug, Serialize)]
pub struct VerifyClaimReport {
    /// The crypto report; see [`VerifyResponse`].
    #[serde(flatten)]
    pub check: VerifyResponse,
    /// Whether the claim is sealed (above).
    pub sealed: bool,
    /// `candidate` or `rejected` while the claim is not committed (migration 417),
    /// absent once it is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_state: Option<String>,
    /// Present only to a member of the sealing group: whether the seal stashed
    /// an original signature (`claim_encryption.pre_seal_signature`, migration
    /// 357). Presence only. It is NOT verified: its digest is BLAKE3 of the
    /// plaintext, which the server does not hold.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pre_seal_signature_present: Option<bool>,
}

/// What [`verify_claim_report`] knows about a claim's seal.
enum Seal {
    /// The caller reads the claim's `claim_encryption` row.
    Readable {
        /// BLAKE3 over the stored ciphertext.
        ciphertext_digest: [u8; 32],
        pre_seal_signature_present: bool,
    },
    /// A sentinel body on a non-public claim, and an elevated caller that
    /// cannot read the row (see [`sentinel_without_row_is_a_seal`]).
    Unreadable,
}

/// The seal of claim `id` (body `content`) as the caller reads it on `conn`;
/// `None` for a claim that is not sealed. See [`VerifyClaimReport`].
///
/// The body is checked FIRST: the seal always writes the id sentinel, so a
/// body that is not the sentinel is no seal, whatever side row exists. That
/// keeps two rows on the plain comparison: a `fully_private` row the claims
/// route created (`[private]` body, digest over that body, a
/// `claim_encryption` row of client ciphertext), which is honest and
/// reports `match`; and a sealed row whose body was rewritten, which reports
/// `mismatch` (BLAKE3 of the new body is not the ciphertext digest).
async fn read_seal(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    id: Uuid,
    content: &str,
) -> Result<Option<Seal>, ServiceError> {
    if content != epigraph_db::repos::privatization::seal_content_sentinel(id) {
        return Ok(None);
    }
    if let Some((ciphertext, pre_seal_signature_present)) =
        epigraph_db::ClaimEncryptionRepository::sealed_form_conn(&mut *conn, viewer, id)
            .await
            .map_err(db_fault)?
    {
        return Ok(Some(Seal::Readable {
            ciphertext_digest: ContentHasher::hash(&ciphertext),
            pre_seal_signature_present,
        }));
    }
    let visibility = ClaimRepository::tenancy_of_conn(&mut *conn, viewer, &[id])
        .await
        .map_err(db_fault)?
        .into_iter()
        .next()
        .map(|(_, visibility, _)| visibility);
    Ok(
        sentinel_without_row_is_a_seal(visibility.as_deref(), viewer.group_bind())
            .then_some(Seal::Unreadable),
    )
}

/// Whether a claim whose body is the seal sentinel, but whose
/// `claim_encryption` row the caller does not read, counts as SEALED for this
/// caller. `visibility` is the claim's; `viewer_groups` is the viewer's
/// scoped group set (`None` for an elevated or bypass viewer, whose in-query
/// read predicate is always-true).
///
/// Only an elevated (or bypass) reader of a NON-public claim can honestly
/// miss the row of a real seal:
///
/// * a public claim is never sealed (trigger `claim_encryption_no_public_sealed`,
///   migration 081; a sealed claim is refused share and publicize), so a
///   sentinel body on one is a rewritten body, for every reader;
/// * a scoped viewer reads a non-public claim only as a member of its owner
///   group, and a seal's row is under that group (migration 232) and read by
///   its membership (077), so that viewer WOULD read the row;
/// * an elevated session gets no widened read of `claim_encryption`
///   (migration 126 adds write refusals only), so outside the sealing group
///   it reads the claim but not the row, and is told `sealed` with no
///   integrity verdict.
///
/// Everyone else compares the row as a plain one (and gets `mismatch`).
fn sentinel_without_row_is_a_seal(
    visibility: Option<&str>,
    viewer_groups: Option<&[Uuid]>,
) -> bool {
    viewer_groups.is_none() && visibility.is_some_and(|v| v != "public")
}

#[cfg(test)]
mod tests {
    mod sealed_sentinel_tests {
        //! Who is told `sealed` for a sentinel body whose `claim_encryption` row
        //! it does not read (backlog 0a6ce179). The reads around it are
        //! measured end-to-end in `epigraph-api/tests/mcp_twin_read_routes.rs`.
        use super::super::sentinel_without_row_is_a_seal;
        use uuid::Uuid;

        #[test]
        fn a_scoped_reader_is_never_told_sealed_without_the_row() {
            let groups = [Uuid::new_v4()];
            // A scoped reader of a non-public claim is in its owner group and
            // would read the row: a sentinel alone is a rewritten body.
            assert!(!sentinel_without_row_is_a_seal(
                Some("group"),
                Some(&groups)
            ));
            assert!(!sentinel_without_row_is_a_seal(
                Some("public"),
                Some(&groups)
            ));
            // The public viewer: a scoped viewer with no groups.
            assert!(!sentinel_without_row_is_a_seal(Some("public"), Some(&[])));
        }

        #[test]
        fn a_public_claim_is_never_taken_for_sealed() {
            // Even by an elevated viewer: a public claim cannot be sealed.
            assert!(!sentinel_without_row_is_a_seal(Some("public"), None));
            assert!(!sentinel_without_row_is_a_seal(None, None));
        }

        #[test]
        fn an_elevated_reader_of_a_non_public_claim_is_told_sealed() {
            assert!(sentinel_without_row_is_a_seal(Some("group"), None));
            assert!(sentinel_without_row_is_a_seal(Some("private"), None));
        }
    }
}
