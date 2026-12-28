//! Submit Packet endpoint for atomic claim submission
//!
//! POST /api/v1/submit/packet
//!
//! This endpoint accepts a complete "epistemic packet" containing:
//! - A Claim to be created
//! - Supporting Evidence (0 or more pieces)
//! - A ReasoningTrace connecting evidence to claim
//! - A signature over the entire packet
//!
//! # Epistemic Invariants
//!
//! 1. **No Naked Assertions**: Every claim requires a reasoning trace with explanation
//! 2. **Truth Bounds**: All truth values must be in [0.0, 1.0]
//! 3. **No Cycles**: Reasoning graph cannot have circular references
//! 4. **Hash Verification**: Evidence content_hash must match actual content
//! 5. **BAD ACTOR TEST**: High reputation NEVER inflates truth without evidence

use axum::{
    extract::{rejection::JsonRejection, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::errors::{ApiError, RefusalStatus};
use crate::services::SubmissionService;
use crate::state::AppState;
use epigraph_core::{AgentId, Claim, ClaimId, TraceId, TruthValue};
use epigraph_crypto::ContentHasher;
use epigraph_events::EpiGraphEvent;

// Database-related imports (only when db feature is enabled)
use crate::middleware::bearer::ViewerExtractor;
#[cfg(feature = "db")]
use epigraph_core::{EvidenceId, EvidenceType, TraceInput};
#[cfg(feature = "db")]
use epigraph_db::repos::SubmitIdempotencyRepository;
#[cfg(feature = "db")]
use epigraph_db::AgentRepository;

// =============================================================================
// SECURITY CONSTANTS
// =============================================================================

/// Maximum number of evidence items per submission packet.
/// Prevents DoS attacks via memory exhaustion from oversized payloads.
const MAX_EVIDENCE_PER_PACKET: usize = 100;

/// Maximum length of claim content in bytes.
/// Prevents memory exhaustion from excessively large claim submissions.
/// 64KB is sufficient for detailed scientific claims with citations.
const MAX_CLAIM_CONTENT_LENGTH: usize = 65_536;

/// Maximum length of reasoning trace explanation in bytes.
/// Prevents memory exhaustion from excessively large explanations.
const MAX_EXPLANATION_LENGTH: usize = 32_768;

/// Maximum length of idempotency key in bytes.
/// Prevents DoS via oversized keys; migration 380's CHECK on
/// `submit_idempotency_records.idempotency_key` holds the same bound.
const MAX_IDEMPOTENCY_KEY_LENGTH: usize = 256;

/// Maximum length of raw evidence content in bytes.
/// Prevents memory exhaustion from large evidence payloads.
/// 4MB accommodates base64-encoded figure images from scientific PDFs.
const MAX_RAW_CONTENT_LENGTH: usize = 4 * 1024 * 1024;

/// Maximum length of source URL in bytes.
/// Prevents excessively long URLs that could cause issues in storage/display.
const MAX_URL_LENGTH: usize = 2_048;

/// Maximum number of trace inputs per reasoning trace.
/// Prevents DoS from excessively complex reasoning graphs.
const MAX_TRACE_INPUTS: usize = 50;

// =============================================================================
// SUBMISSION TYPES
// =============================================================================

/// Wrapper for optional truth values that distinguishes null from absent
///
/// JSON null is interpreted as invalid (could represent NaN from other languages)
/// Absent field is valid (means "no initial truth specified")
#[derive(Debug, Clone, Default, Serialize)]
#[serde(transparent)]
pub struct OptionalTruth(pub Option<f64>);

impl OptionalTruth {
    /// Helper for `#[serde(skip_serializing_if = ...)]` on `ClaimSubmission`.
    ///
    /// When the wrapped value is `None`, the field is omitted entirely
    /// from JSON output. This keeps round-tripping (serialize then
    /// deserialize) symmetric with the deserializer, which rejects
    /// explicit `null` but treats absent as valid.
    #[must_use]
    pub const fn is_none(&self) -> bool {
        self.0.is_none()
    }
}

impl<'de> Deserialize<'de> for OptionalTruth {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error;

        // Deserialize as a generic Value to check for null
        let value: serde_json::Value = serde_json::Value::deserialize(deserializer)?;

        match value {
            serde_json::Value::Null => Err(D::Error::custom(
                "initial_truth cannot be null (could represent NaN - omit the field instead)",
            )),
            serde_json::Value::Number(n) => {
                if let Some(f) = n.as_f64() {
                    Ok(Self(Some(f)))
                } else {
                    Err(D::Error::custom("initial_truth must be a valid number"))
                }
            }
            _ => Err(D::Error::custom("initial_truth must be a number")),
        }
    }
}

/// Submission structure for a new claim
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ClaimSubmission {
    /// The statement content of this claim
    pub content: String,

    /// Requested initial truth value [0.0, 1.0]
    /// Note: This is only a suggestion - actual truth is calculated from evidence
    ///
    /// Uses custom wrapper to reject explicit `null` values
    /// (which could represent NaN from languages that serialize NaN as null).
    /// Serializes as absent (not `null`) when `None`, so re-deserializing
    /// the canonical bytes still parses cleanly.
    #[serde(default, skip_serializing_if = "OptionalTruth::is_none")]
    #[schema(value_type = Option<f64>)]
    pub initial_truth: OptionalTruth,

    /// The agent ID making this claim
    pub agent_id: Uuid,

    /// Optional idempotency key for duplicate detection
    pub idempotency_key: Option<String>,

    /// Optional JSONB properties for extensible metadata (e.g., files_changed, commit_date)
    #[serde(default)]
    pub properties: Option<serde_json::Value>,

    /// Optional labels to set on the claim at creation. Lets a multi-principal
    /// writer (e.g. the git ingester, which creates claims under system/author/
    /// orchestrator agents) label them atomically as the creator, instead of a
    /// separate ownership-gated `PATCH /claims/{id}/labels` that would require
    /// `claims:admin`. Applied only on the create path (mirrors `properties`).
    #[serde(default)]
    pub labels: Vec<String>,
}

/// Submission structure for evidence
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct EvidenceSubmission {
    /// BLAKE3 content hash (hex-encoded, 64 chars)
    pub content_hash: String,

    /// Evidence type and metadata
    pub evidence_type: EvidenceTypeSubmission,

    /// Raw content (for hash verification)
    pub raw_content: Option<String>,

    /// Ed25519 signature over evidence (hex-encoded, 128 chars)
    pub signature: Option<String>,
}

/// Evidence type variants for submission
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EvidenceTypeSubmission {
    Document {
        source_url: Option<String>,
        mime_type: String,
    },
    Observation {
        observed_at: DateTime<Utc>,
        method: String,
        location: Option<String>,
    },
    Testimony {
        source: String,
        testified_at: DateTime<Utc>,
    },
    Literature {
        doi: String,
        extraction_target: String,
    },
    Figure {
        doi: String,
        figure_id: Option<String>,
        caption: Option<String>,
        mime_type: String,
        page: Option<u32>,
    },
}

/// Reasoning methodology for submission
#[derive(Debug, Clone, Copy, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum MethodologySubmission {
    Deductive,
    Inductive,
    Abductive,
    Instrumental,
    Extraction,
    BayesianInference,
    VisualInspection,
    FormalProof,
    Heuristic,
}

impl MethodologySubmission {
    /// The domain methodology this wire value names: the one mapping, used
    /// for the stored trace and for [`Self::weight_modifier`].
    #[must_use]
    pub const fn as_domain(self) -> epigraph_core::Methodology {
        use epigraph_core::Methodology as M;
        match self {
            Self::Deductive => M::Deductive,
            Self::Inductive => M::Inductive,
            Self::Abductive => M::Abductive,
            Self::Instrumental => M::Instrumental,
            Self::Extraction => M::Extraction,
            Self::BayesianInference => M::BayesianInference,
            Self::VisualInspection => M::VisualInspection,
            Self::FormalProof => M::FormalProof,
            Self::Heuristic => M::Heuristic,
        }
    }

    /// Returns a weight modifier for truth calculation
    ///
    /// Formal proofs get bonuses (> 1.0), heuristics get penalties (< 1.0).
    /// Read from `epigraph_core::Methodology::weight_modifier`, the one
    /// methodology weight table (backlog 19e46f05); this route keeps no copy.
    #[must_use]
    pub const fn weight_modifier(self) -> f64 {
        self.as_domain().weight_modifier()
    }
}

/// Input reference in reasoning trace
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TraceInputSubmission {
    /// References an evidence item by its index in the evidence array
    Evidence { index: usize },
    /// References an existing claim by ID
    Claim { id: Uuid },
}

/// Reasoning trace submission
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ReasoningTraceSubmission {
    /// Methodology used for reasoning
    pub methodology: MethodologySubmission,

    /// Inputs to this reasoning (indices into evidence array, or claim IDs)
    pub inputs: Vec<TraceInputSubmission>,

    /// Agent's confidence in this reasoning [0.0, 1.0]
    pub confidence: f64,

    /// Human-readable explanation
    pub explanation: String,

    /// Ed25519 signature over trace (hex-encoded, 128 chars)
    pub signature: Option<String>,
}

/// Complete epistemic packet for atomic submission
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct EpistemicPacket {
    /// The claim being made
    pub claim: ClaimSubmission,

    /// Supporting evidence (can be empty for purely logical claims)
    pub evidence: Vec<EvidenceSubmission>,

    /// The reasoning trace connecting evidence to claim
    pub reasoning_trace: ReasoningTraceSubmission,

    /// Ed25519 signature over the entire packet (hex-encoded)
    pub signature: String,

    /// Who may read the claim: `"team"` (the default), `"private"` or
    /// `"public"` (docs/tenancy/claim-visibility-controls.md). Omitted: the
    /// author's default team, else its only team, else private, never public.
    /// A routing choice of the AUTHENTICATED caller, like the bearer token, and
    /// so NOT covered by `signature` (`signable_bytes` is unchanged, and so are
    /// existing clients' signatures).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,

    /// The team for `visibility = "team"` (naming it implies `"team"`).
    /// Refused beside `"private"` or `"public"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<Uuid>,
}

impl EpistemicPacket {
    /// Canonical byte representation of the packet *excluding* the signature
    /// field. This is what the agent signs over and what the server
    /// recomputes for verification.
    ///
    /// # Canonical Scheme
    ///
    /// The bytes are the canonical-JSON serialization of the tuple-like
    /// view `(claim, evidence, reasoning_trace)`. The packet's `signature`
    /// field is excluded so a client can sign these bytes and the server
    /// can recompute identical bytes from the received packet for
    /// verification.
    ///
    /// # Errors
    /// Returns `CryptoError::SerializationError` if canonical serialization fails.
    pub fn signable_bytes(&self) -> Result<Vec<u8>, epigraph_crypto::CryptoError> {
        #[derive(serde::Serialize)]
        struct PacketSignable<'a> {
            claim: &'a ClaimSubmission,
            evidence: &'a [EvidenceSubmission],
            reasoning_trace: &'a ReasoningTraceSubmission,
        }
        epigraph_crypto::to_canonical_bytes(&PacketSignable {
            claim: &self.claim,
            evidence: &self.evidence,
            reasoning_trace: &self.reasoning_trace,
        })
    }
}

/// Successful submission response
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SubmitPacketResponse {
    /// The created claim ID
    pub claim_id: Uuid,

    /// The calculated truth value (from evidence, NOT from reputation)
    pub truth_value: f64,

    /// The trace bound to the canonical claim. `Some` on the create path
    /// (a fresh reasoning trace was inserted) and on a dedup onto a claim that
    /// already carries a trace; `None` when the deduped claim has no trace
    /// (`trace_id IS NULL`). Never a fabricated id the caller would then try to
    /// operate on (B2 — no phantom trace).
    pub trace_id: Option<Uuid>,

    /// IDs of created evidence items
    pub evidence_ids: Vec<Uuid>,

    /// Whether this was a duplicate submission (idempotent return)
    pub was_duplicate: bool,

    /// Where the claim is: `team`, `private` or `public`. Absent on an
    /// idempotency replay: the claim may have moved since the first submit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,

    /// The claim's owner group. Absent on an idempotency replay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_group_id: Option<Uuid>,

    /// How a default visibility was resolved (D-V1), or that an existing claim
    /// of another visibility was returned unchanged (D-V4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility_note: Option<String>,
}

// A refused packet is an `ApiError` (backlog 23db186a). Its 4xx are
// `ApiError::Refused`, which renders this route's designed
// `{error, message, details}` body verbatim (the error keys and details are
// a client contract) and puts no bearer challenge on the payload-signature
// 401s. Its 5xx are `ApiError::InternalError` / `ApiError::DatabaseError`,
// whose detail is LOGGED (target `api.internal_error`, prefixed
// `submit/packet:`) and kept out of the body, as on every other route. The
// route used to keep its own `ErrorResponse` envelope and its own copy of
// that redaction.

/// The response for a refused evidence INSERT of packet item `index`.
///
/// A CHECK refusal (SQLSTATE 23514) is the caller's error: the row it sent is
/// not one the schema holds. Migration 349's `evidence_passage_licence` is
/// the case this exists for: a verbatim passage, figure image or caption for a
/// paper whose recorded licence does not permit retention (backlog b62ae3f2).
/// The body names the constraint only (a schema identifier, as
/// `ApiError::from(DbError::CheckViolation)` does); anything else stays a 500.
#[cfg(feature = "db")]
fn evidence_insert_error(index: usize, e: &sqlx::Error) -> ApiError {
    if let Some(db) = e.as_database_error() {
        if db.code().as_deref() == Some("23514") {
            let constraint = db.constraint().unwrap_or("<unnamed>").to_string();
            tracing::warn!(
                constraint = %constraint,
                detail = %db.message(),
                "packet evidence refused by a CHECK"
            );
            let message = if constraint == "evidence_passage_licence" {
                format!(
                    "evidence[{index}] carries a verbatim source passage, figure image or caption \
                     for a paper whose recorded licence does not permit retention; send the \
                     locator and BLAKE3 hash instead (constraint {constraint})"
                )
            } else {
                format!(
                    "evidence[{index}] violates a database constraint (constraint {constraint})"
                )
            };
            return ApiError::refused_with(
                RefusalStatus::BadRequest,
                "ValidationError",
                message,
                serde_json::json!({ "field": format!("evidence[{index}]"), "constraint": constraint }),
            );
        }
    }
    ApiError::DatabaseError {
        message: format!("submit/packet: Failed to insert evidence: {e}"),
    }
}

/// The refusal of a reasoning-trace input that names a claim the caller cannot
/// read. One text for a missing claim and a hidden one, so the answer never
/// says which.
fn unknown_cited_claim(id: Uuid) -> ApiError {
    ApiError::refused_with(
        RefusalStatus::BadRequest,
        "ValidationError",
        format!("Referenced claim {id} does not exist"),
        serde_json::json!({ "field": "reasoning_trace.inputs", "claim_id": id }),
    )
}

// =============================================================================
// VALIDATION
// =============================================================================

/// Validate the epistemic packet and return any errors
async fn validate_packet(packet: &EpistemicPacket, state: &AppState) -> Result<(), ApiError> {
    // 1. Validate claim content is not empty
    if packet.claim.content.trim().is_empty() {
        return Err(ApiError::refused_with(
            RefusalStatus::BadRequest,
            "ValidationError",
            "Claim content cannot be empty or whitespace",
            serde_json::json!({ "field": "claim.content" }),
        ));
    }

    // 1b. Validate claim content length (DoS prevention)
    if packet.claim.content.len() > MAX_CLAIM_CONTENT_LENGTH {
        return Err(ApiError::refused_with(
            RefusalStatus::BadRequest,
            "ValidationError",
            format!(
                "Claim content too long: {} bytes, maximum is {} bytes",
                packet.claim.content.len(),
                MAX_CLAIM_CONTENT_LENGTH
            ),
            serde_json::json!({
                "field": "claim.content",
                "length": packet.claim.content.len(),
                "max_allowed": MAX_CLAIM_CONTENT_LENGTH
            }),
        ));
    }

    // 1b-ii. Reject labels carrying an unexpanded shell variable.
    // `packet.claim.labels` is caller-supplied and is written by a raw
    // `UPDATE claims SET labels` in `submit_packet`, NOT through
    // `ClaimRepository`, so it does not inherit the repo-layer guard.
    //
    // Gated on `db` because `epigraph-db` is an optional dependency
    // (`db = ["dep:epigraph-db", ...]`) while `validate_packet` itself is not
    // feature-gated, so an unconditional reference here breaks the
    // `--no-default-features` variant that CI checks. Gating loses nothing: the
    // write this guard protects — `submit_packet`'s raw `UPDATE claims SET
    // labels` — is itself `#[cfg(feature = "db")]`, so without `db` there is no
    // persistence path for an unexpanded label to reach.
    //
    // The same block bounds the label set (backlog 854165dd): at most
    // `MAX_LABELS_PER_CLAIM` labels, none empty or longer than
    // `MAX_LABEL_CHARS` characters.
    #[cfg(feature = "db")]
    {
        let checked = epigraph_db::reject_unexpanded_labels(&packet.claim.labels)
            .and_then(|()| epigraph_db::check_label_bounds(&packet.claim.labels));
        if let Err(e) = checked {
            let reason = match e {
                epigraph_db::DbError::InvalidData { reason } => reason,
                other => other.to_string(),
            };
            return Err(ApiError::refused_with(
                RefusalStatus::BadRequest,
                "ValidationError",
                reason,
                serde_json::json!({
                    "field": "claim.labels",
                    "max_labels": epigraph_db::MAX_LABELS_PER_CLAIM,
                    "max_label_chars": epigraph_db::MAX_LABEL_CHARS
                }),
            ));
        }
    }

    // 1c. Validate idempotency key length (DoS prevention)
    if let Some(ref key) = packet.claim.idempotency_key {
        if key.len() > MAX_IDEMPOTENCY_KEY_LENGTH {
            return Err(ApiError::refused_with(
                RefusalStatus::BadRequest,
                "ValidationError",
                format!(
                    "Idempotency key too long: {} bytes, maximum is {} bytes",
                    key.len(),
                    MAX_IDEMPOTENCY_KEY_LENGTH
                ),
                serde_json::json!({
                    "field": "claim.idempotency_key",
                    "length": key.len(),
                    "max_allowed": MAX_IDEMPOTENCY_KEY_LENGTH
                }),
            ));
        }
    }

    // 2. Validate evidence count is within bounds (DoS prevention)
    if packet.evidence.len() > MAX_EVIDENCE_PER_PACKET {
        return Err(ApiError::refused_with(
            RefusalStatus::BadRequest,
            "ValidationError",
            format!(
                "Too many evidence items: {} provided, maximum is {}",
                packet.evidence.len(),
                MAX_EVIDENCE_PER_PACKET
            ),
            serde_json::json!({
                "field": "evidence",
                "count": packet.evidence.len(),
                "max_allowed": MAX_EVIDENCE_PER_PACKET
            }),
        ));
    }

    // 3. Validate initial_truth if provided
    if let Some(truth) = packet.claim.initial_truth.0 {
        if !truth.is_finite() || !(0.0..=1.0).contains(&truth) {
            return Err(ApiError::refused_with(
                RefusalStatus::BadRequest,
                "ValidationError",
                "Initial truth value must be between 0.0 and 1.0",
                serde_json::json!({ "field": "claim.initial_truth", "value": truth }),
            ));
        }
    }

    // 4. Validate reasoning trace has explanation (no naked assertions)
    if packet.reasoning_trace.explanation.trim().is_empty() {
        return Err(ApiError::refused_with(
            RefusalStatus::BadRequest,
            "ValidationError",
            "Reasoning trace must have a non-empty explanation (no naked assertions)",
            serde_json::json!({ "field": "reasoning_trace.explanation" }),
        ));
    }

    // 4b. Validate explanation length (DoS prevention)
    if packet.reasoning_trace.explanation.len() > MAX_EXPLANATION_LENGTH {
        return Err(ApiError::refused_with(
            RefusalStatus::BadRequest,
            "ValidationError",
            format!(
                "Reasoning explanation too long: {} bytes, maximum is {} bytes",
                packet.reasoning_trace.explanation.len(),
                MAX_EXPLANATION_LENGTH
            ),
            serde_json::json!({
                "field": "reasoning_trace.explanation",
                "length": packet.reasoning_trace.explanation.len(),
                "max_allowed": MAX_EXPLANATION_LENGTH
            }),
        ));
    }

    // 4c. Validate trace inputs count (DoS prevention)
    if packet.reasoning_trace.inputs.len() > MAX_TRACE_INPUTS {
        return Err(ApiError::refused_with(
            RefusalStatus::BadRequest,
            "ValidationError",
            format!(
                "Too many trace inputs: {} provided, maximum is {}",
                packet.reasoning_trace.inputs.len(),
                MAX_TRACE_INPUTS
            ),
            serde_json::json!({
                "field": "reasoning_trace.inputs",
                "count": packet.reasoning_trace.inputs.len(),
                "max_allowed": MAX_TRACE_INPUTS
            }),
        ));
    }

    // 4. Validate reasoning confidence bounds
    if !packet.reasoning_trace.confidence.is_finite()
        || packet.reasoning_trace.confidence < 0.0
        || packet.reasoning_trace.confidence > 1.0
    {
        return Err(ApiError::refused_with(
            RefusalStatus::BadRequest,
            "ValidationError",
            "Reasoning confidence must be between 0.0 and 1.0",
            serde_json::json!({ "field": "reasoning_trace.confidence" }),
        ));
    }

    // 5. Validate evidence content hashes and sizes
    for (i, evidence) in packet.evidence.iter().enumerate() {
        // Validate hex format (must be 64 characters for BLAKE3)
        if evidence.content_hash.len() != 64 {
            return Err(ApiError::refused_with(
                RefusalStatus::BadRequest,
                "ValidationError",
                format!(
                    "Evidence content_hash must be 64 hex characters, got {}",
                    evidence.content_hash.len()
                ),
                serde_json::json!({ "field": format!("evidence[{}].content_hash", i) }),
            ));
        }

        // Verify hex is valid
        if ContentHasher::from_hex(&evidence.content_hash).is_err() {
            return Err(ApiError::refused_with(
                RefusalStatus::BadRequest,
                "ValidationError",
                "Evidence content_hash contains invalid hex characters",
                serde_json::json!({ "field": format!("evidence[{}].content_hash", i) }),
            ));
        }

        // 5b. Validate raw_content length (DoS prevention)
        if let Some(ref raw_content) = evidence.raw_content {
            if raw_content.len() > MAX_RAW_CONTENT_LENGTH {
                return Err(ApiError::refused_with(
                    RefusalStatus::BadRequest,
                    "ValidationError",
                    format!(
                        "Evidence raw_content too long: {} bytes, maximum is {} bytes",
                        raw_content.len(),
                        MAX_RAW_CONTENT_LENGTH
                    ),
                    serde_json::json!({
                        "field": format!("evidence[{}].raw_content", i),
                        "length": raw_content.len(),
                        "max_allowed": MAX_RAW_CONTENT_LENGTH
                    }),
                ));
            }

            // Verify content hash matches
            let computed_hash = ContentHasher::hash(raw_content.as_bytes());
            let computed_hex = ContentHasher::to_hex(&computed_hash);

            if computed_hex != evidence.content_hash {
                return Err(ApiError::refused_with(
                    RefusalStatus::BadRequest,
                    "IntegrityError",
                    "Evidence content hash does not match raw content",
                    serde_json::json!({
                        "field": format!("evidence[{}]", i),
                        "expected_hash": evidence.content_hash,
                        "computed_hash": computed_hex,
                    }),
                ));
            }
        }

        // 5c. Validate URL length in evidence types (DoS prevention)
        if let EvidenceTypeSubmission::Document {
            source_url: Some(url),
            ..
        } = &evidence.evidence_type
        {
            if url.len() > MAX_URL_LENGTH {
                return Err(ApiError::refused_with(
                    RefusalStatus::BadRequest,
                    "ValidationError",
                    format!(
                        "Source URL too long: {} bytes, maximum is {} bytes",
                        url.len(),
                        MAX_URL_LENGTH
                    ),
                    serde_json::json!({
                        "field": format!("evidence[{}].source_url", i),
                        "length": url.len(),
                        "max_allowed": MAX_URL_LENGTH
                    }),
                ));
            }
        }
    }

    // 6. Validate trace input references
    for input in &packet.reasoning_trace.inputs {
        match input {
            TraceInputSubmission::Evidence { index } => {
                if *index >= packet.evidence.len() {
                    return Err(ApiError::refused_with(
                        RefusalStatus::BadRequest,
                        "ValidationError",
                        format!(
                            "Evidence index {} is out of bounds (only {} evidence items provided)",
                            index,
                            packet.evidence.len()
                        ),
                        serde_json::json!({ "field": "reasoning_trace.inputs" }),
                    ));
                }
            }
            TraceInputSubmission::Claim { id } => {
                // Check for circular reference: if idempotency_key matches the claim ID
                // being referenced, this is a self-reference (circular)
                if let Some(ref key) = packet.claim.idempotency_key {
                    if key == &id.to_string() {
                        return Err(ApiError::refused_with(RefusalStatus::BadRequest, "CircularReferenceError", "Reasoning trace cannot reference its own claim (circular reference detected)", serde_json::json!({ "referenced_claim_id": id })));
                    }
                }
                // Whether the caller can read the claim is `persist_packet`'s
                // question, on the caller's stamped transaction. A build with
                // no database stores no claim a packet could cite.
                #[cfg(not(feature = "db"))]
                return Err(unknown_cited_claim(*id));
            }
        }
    }

    // 7. Validate signature (if required)
    //
    // DELIBERATE: the six 401s in this block are `ApiError::Refused` with
    // `RefusalStatus::Unauthorized` and carry NO `WWW-Authenticate`
    // challenge, unlike the bearer 401s (`Unauthorized`, `InvalidSignature`,
    // `SignatureError`), which do.
    //
    // PR-03's acceptance asked for "the challenge header on every 401 shape",
    // and this is the exception, recorded rather than left implicit. An RFC
    // 6750 challenge means *"your bearer credential is the problem; obtain a
    // new one and retry"*. Here the bearer credential was already accepted by
    // `bearer_auth_middleware` several layers out; what failed is the Ed25519
    // signature over the PAYLOAD, a different mechanism at a different layer
    // keyed to a different secret. Telling that client to re-mint its OAuth
    // token would send it round a loop that cannot terminate — the packet
    // would still be unsigned.
    //
    // (RFC 6750 §3 scopes the challenge to requests that fail *bearer* token
    // authentication, so omitting it here is conformant, not a shortcut.)
    if state.config.require_packet_signatures {
        // Validate signature format (128 hex chars for Ed25519)
        if packet.signature.len() != 128 {
            return Err(ApiError::refused_with(
                RefusalStatus::Unauthorized,
                "SignatureError",
                format!(
                    "Signature must be 128 hex characters (64 bytes), got {}",
                    packet.signature.len()
                ),
                serde_json::json!({ "field": "signature" }),
            ));
        }

        // Validate hex format
        if packet.signature.chars().any(|c| !c.is_ascii_hexdigit()) {
            return Err(ApiError::refused_with(
                RefusalStatus::Unauthorized,
                "SignatureError",
                "Signature contains invalid hex characters",
                serde_json::json!({ "field": "signature" }),
            ));
        }

        // 1. Look up the claim agent's public key.
        //
        // When the `db` feature is disabled, we have no public-key store to
        // verify against, so we fail closed: any request on the
        // require_packet_signatures path is rejected. Builds with `db` enabled
        // perform the real Ed25519 verification below.
        #[cfg(feature = "db")]
        {
            // `AgentRepository::public_key_if_signer` filters
            // `key_kind = 'ed25519'`, so the BLAKE3 placeholder keys that
            // `ensure_for_client` writes for keyless OAuth principals can never
            // reach the verifier. They are not forgeable (nobody knows a private
            // key for a hash output), but they are indistinguishable from real
            // keys to any reader that does not filter — and the SQL belongs in
            // the repo layer regardless (CLAUDE.md).
            let agent_id: Uuid = packet.claim.agent_id;
            let mut conn = state
                .db_pool
                .acquire()
                .await
                .map_err(|e| ApiError::InternalError {
                    message: format!("submit/packet: Failed to acquire a database connection: {e}"),
                })?;
            let pub_key_row = epigraph_db::repos::agent::AgentRepository::public_key_if_signer(
                &mut conn, agent_id,
            )
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("submit/packet: Failed to look up agent public key: {e}"),
            })?;

            let pub_key_bytes: [u8; 32] = pub_key_row
                .ok_or_else(|| {
                    ApiError::refused_with(
                        RefusalStatus::Unauthorized,
                        "SignatureError",
                        "Agent not registered, or is not an Ed25519 signer",
                        serde_json::json!({ "field": "claim.agent_id" }),
                    )
                })?
                .try_into()
                .map_err(|_| ApiError::InternalError {
                    message: "submit/packet: Stored public key has wrong length".to_string(),
                })?;

            // 2. Decode the hex signature.
            let mut sig_bytes = [0u8; 64];
            hex::decode_to_slice(&packet.signature, &mut sig_bytes).map_err(|_| {
                ApiError::refused_with(
                    RefusalStatus::Unauthorized,
                    "SignatureError",
                    "Signature contains invalid hex characters",
                    serde_json::json!({ "field": "signature" }),
                )
            })?;

            // 3. Recompute the canonical bytes the client should have signed.
            // The canonical scheme: serialized (claim, evidence, reasoning_trace)
            // tuple, signature field excluded. See EpistemicPacket::signable_bytes.
            let canonical = packet
                .signable_bytes()
                .map_err(|e| ApiError::InternalError {
                    message: format!(
                        "submit/packet: Failed to canonicalize packet for verification: {e}"
                    ),
                })?;

            // 4. Verify.
            match epigraph_crypto::SignatureVerifier::verify(&pub_key_bytes, &canonical, &sig_bytes)
            {
                Ok(true) => { /* fall through */ }
                Ok(false) => {
                    return Err(ApiError::refused_with(
                        RefusalStatus::Unauthorized,
                        "SignatureError",
                        "Signature verification failed",
                        serde_json::json!({ "field": "signature" }),
                    ));
                }
                Err(e) => {
                    tracing::error!(
                        agent_id = %agent_id,
                        error = %e,
                        "Stored public key rejected by Ed25519 verifier — possibly corrupted in agents table"
                    );
                    return Err(ApiError::InternalError {
                        message: format!("submit/packet: Public key verification error: {e}"),
                    });
                }
            }
        }

        // Without the `db` feature there is no public-key store; fail closed.
        #[cfg(not(feature = "db"))]
        {
            return Err(ApiError::refused_with(RefusalStatus::Unauthorized, "SignatureError", "Signature verification requires the `db` feature; submissions require a verified identity", serde_json::json!({ "field": "signature" })));
        }
    }

    Ok(())
}

// =============================================================================
// TRUTH CALCULATION
// =============================================================================

/// Calculate the initial truth value for a claim based on evidence.
///
/// # CRITICAL INVARIANT (BAD ACTOR TEST)
///
/// This function takes ONLY evidence parameters, NOT agent reputation.
/// This is the architectural enforcement of the Bad Actor principle:
/// truth is derived from evidence, never from who makes the claim.
///
/// # Note
///
/// This function delegates to `SubmissionService::calculate_truth_from_evidence`.
/// Kept for backwards compatibility with existing tests.
#[allow(dead_code)]
fn calculate_truth_from_evidence(
    evidence_count: usize,
    methodology: MethodologySubmission,
    confidence: f64,
) -> f64 {
    SubmissionService::calculate_truth_from_evidence(evidence_count, methodology, confidence)
}

// =============================================================================
// TYPE CONVERSIONS (Database Feature)
// =============================================================================

/// The `evidence.evidence_type` a submission is stored under.
#[cfg(feature = "db")]
const fn stored_evidence_type(submission: &EvidenceTypeSubmission) -> &'static str {
    match submission {
        EvidenceTypeSubmission::Document { .. } => "document",
        EvidenceTypeSubmission::Observation { .. } => "observation",
        EvidenceTypeSubmission::Testimony { .. } => "testimony",
        EvidenceTypeSubmission::Literature { .. } => "reference",
        EvidenceTypeSubmission::Figure { .. } => "figure",
    }
}

/// Convert evidence type submission to domain evidence type
#[cfg(feature = "db")]
fn convert_evidence_type(submission: &EvidenceTypeSubmission) -> EvidenceType {
    match submission {
        EvidenceTypeSubmission::Document {
            source_url,
            mime_type,
        } => EvidenceType::Document {
            source_url: source_url.clone(),
            mime_type: mime_type.clone(),
            checksum: None,
        },
        EvidenceTypeSubmission::Observation {
            observed_at,
            method,
            location,
        } => EvidenceType::Observation {
            observed_at: *observed_at,
            method: method.clone(),
            location: location.clone(),
        },
        EvidenceTypeSubmission::Testimony {
            source,
            testified_at,
        } => EvidenceType::Testimony {
            source: source.clone(),
            testified_at: *testified_at,
            verification: None,
        },
        EvidenceTypeSubmission::Literature {
            doi,
            extraction_target,
        } => EvidenceType::Literature {
            doi: doi.clone(),
            extraction_target: extraction_target.clone(),
            page_range: None,
        },
        EvidenceTypeSubmission::Figure {
            doi,
            figure_id,
            caption,
            mime_type,
            page,
        } => EvidenceType::Figure {
            doi: doi.clone(),
            figure_id: figure_id.clone(),
            caption: caption.clone(),
            mime_type: mime_type.clone(),
            page: *page,
        },
    }
}

/// Convert trace input submissions to domain trace inputs
#[cfg(feature = "db")]
fn convert_trace_inputs(
    submissions: &[TraceInputSubmission],
    evidence_ids: &[EvidenceId],
) -> Vec<TraceInput> {
    submissions
        .iter()
        .filter_map(|input| match input {
            TraceInputSubmission::Evidence { index } => evidence_ids
                .get(*index)
                .map(|id| TraceInput::Evidence { id: *id }),
            TraceInputSubmission::Claim { id } => Some(TraceInput::Claim {
                id: ClaimId::from_uuid(*id),
            }),
        })
        .collect()
}

/// Parse a hex-encoded signature to bytes
#[cfg(feature = "db")]
fn parse_signature_hex(hex: &str) -> Option<[u8; 64]> {
    if hex.len() != 128 {
        return None;
    }
    let bytes = hex::decode(hex).ok()?;
    bytes.try_into().ok()
}

// =============================================================================
// DATABASE PERSISTENCE (Database Feature)
// =============================================================================

/// Persist the epistemic packet to the database within a transaction.
///
/// # Order of Operations
/// 1. Verify agent exists (FK constraint)
/// 2. Begin transaction
/// 3. Insert claim (without trace_id initially)
/// 4. Insert reasoning trace (with claim_id)
/// 5. Update claim with trace_id
/// 6. Insert evidence records (with claim_id)
/// 7. Commit transaction
///
/// On any failure, the transaction is rolled back automatically.
///
/// The canonical ids the caller must use downstream (response body, in-memory
/// claim, event, idempotency record, embedding loops). On the create path these
/// are the freshly inserted trace + evidence ids; on the dedup path the trace
/// id of the existing claim and an **empty** evidence list — the existing
/// claim's evidence already lives in the graph and the caller must not echo
/// phantom ids it would then try to embed against non-existent rows (B2).
#[cfg(feature = "db")]
struct PersistOutcome {
    /// The canonical claim id — equal to the pre-generated id on a create,
    /// or the existing row's id on a dedup.
    claim_id: ClaimId,
    /// `true` when the submit collapsed onto an existing claim.
    was_duplicate: bool,
    /// The trace bound to the canonical claim (create: fresh; dedup: existing).
    trace_id: Option<TraceId>,
    /// Evidence ids written on this submit — empty on a dedup.
    evidence_ids: Vec<EvidenceId>,
    /// Where the claim is (docs/tenancy/claim-visibility-controls.md).
    tenancy: epigraph_db::WriteTenancyReport,
}

/// What [`persist_packet`] did: wrote the packet, or found that this caller's
/// idempotency key already has a committed submit and wrote nothing.
#[cfg(feature = "db")]
enum Persisted {
    /// The packet's writes committed, with its idempotency record if keyed.
    Written(PersistOutcome),
    /// The key's stored response, as [`replay_of`] renders it.
    Replayed(SubmitPacketResponse),
}

/// The response for a committed submit: the body the caller receives, and on
/// a keyed submit the body stored in its idempotency record (migration 380).
#[cfg(feature = "db")]
fn response_for(outcome: &PersistOutcome, truth_value: f64) -> SubmitPacketResponse {
    SubmitPacketResponse {
        claim_id: outcome.claim_id.as_uuid(),
        truth_value,
        trace_id: outcome.trace_id.map(|tid| tid.as_uuid()),
        evidence_ids: outcome
            .evidence_ids
            .iter()
            .map(EvidenceId::as_uuid)
            .collect(),
        was_duplicate: outcome.was_duplicate,
        visibility: Some(outcome.tenancy.visibility.to_string()),
        owner_group_id: Some(outcome.tenancy.owner_group_id),
        visibility_note: outcome.tenancy.note.clone(),
    }
}

/// The answer to a repeat of an idempotency key: the stored response's ids and
/// truth value, marked a duplicate. The placement fields are dropped: they
/// described the claim when it was first submitted, and it may have moved
/// since (a privatization, a share).
#[cfg(feature = "db")]
fn replay_of(stored: serde_json::Value) -> Result<SubmitPacketResponse, ApiError> {
    let stored: SubmitPacketResponse =
        serde_json::from_value(stored).map_err(|e| ApiError::InternalError {
            message: format!("submit/packet: unreadable idempotency record: {e}"),
        })?;
    Ok(SubmitPacketResponse {
        was_duplicate: true,
        visibility: None,
        owner_group_id: None,
        visibility_note: None,
        ..stored
    })
}

/// The stored response of this caller's `key`, read on a transaction stamped
/// with the request's viewer (row security admits only the caller's own
/// records) and rolled back. Unlocked: a hit answers the request; a miss
/// decides nothing, and [`persist_packet`] asks again under the key's lock.
#[cfg(feature = "db")]
async fn stored_submission(
    state: &AppState,
    viewer: &epigraph_db::visibility::Viewer,
    principal: Uuid,
    key: &str,
) -> Result<Option<SubmitPacketResponse>, ApiError> {
    let mut tx = state
        .begin_claim_write(viewer, "submit_packet.idempotency")
        .await?;
    let stored = SubmitIdempotencyRepository::find(&mut tx, principal, key)
        .await
        .map_err(|e| ApiError::DatabaseError {
            message: format!("submit/packet: Failed to read the idempotency record: {e}"),
        })?;
    drop(tx);
    stored.map(replay_of).transpose()
}

/// Map a visibility refusal (`ClaimRepository::resolve_write_decl`) for the
/// caller: a malformed request 400, a team the caller may not write 403, and
/// the author refusals as [`author_tenancy_error`] maps them.
#[cfg(feature = "db")]
fn visibility_error(e: epigraph_db::DbError) -> ApiError {
    use epigraph_db::errors::RefusalKind;
    match e {
        epigraph_db::DbError::Refused {
            kind: RefusalKind::Input,
            message,
        } => ApiError::refused(RefusalStatus::BadRequest, "ValidationError", message),
        epigraph_db::DbError::Refused { message, .. } => {
            ApiError::refused(RefusalStatus::Forbidden, "Forbidden", message)
        }
        other => author_tenancy_error(other),
    }
}

/// Map a failure to resolve the packet author's owner group.
///
/// Migration 105's two refusals (`DbError::is_personal_group_refusal`: the
/// author's personal membership is REVOKED, or its did_key is squatted) are a
/// DENIAL, not a server fault: 403, as on every other surface that reaches the
/// definer (`errors.rs`'s `From<DbError>`). The function's text names the agent
/// and the group, so it is LOGGED and kept out of the body, as the
/// `From<DbError>` arm does too. This route answers its own designed 403
/// (`ApiError::Refused`) rather than `From<DbError>`'s, so it needs its own
/// arm; before it, a revoked author got a 500 whose body carried both ids.
#[cfg(feature = "db")]
fn author_tenancy_error(e: epigraph_db::DbError) -> ApiError {
    // Migration 122 (OPL01): the author, or the authenticated caller writing
    // it, is not bound to a human operator.
    if let epigraph_db::DbError::OperatorLinkRequired { message } = &e {
        tracing::warn!(
            detail = %message,
            "submit_packet refused: the author or the caller is not bound to a human operator"
        );
        return ApiError::refused(
            RefusalStatus::Forbidden,
            "Forbidden",
            format!(
                "OPL01: the author agent, or the authenticated caller writing it, is not \
                     bound to a human operator; nothing was written. Fix: {}",
                epigraph_db::OPERATOR_LINK_FIX
            ),
        );
    }
    if let epigraph_db::DbError::OperatorScopeRefused { message } = &e {
        tracing::warn!(
            detail = %message,
            "submit_packet refused: outside the operator's groups, or attributed across humans"
        );
        return ApiError::refused(
            RefusalStatus::Forbidden,
            "Forbidden",
            "OPL02: the write is outside the groups its human operator writes, or names an \
                 author that belongs to another human than the authenticated caller's; nothing \
                 was written.",
        );
    }
    if e.is_personal_group_refusal() {
        tracing::warn!(
            detail = %e,
            "submit_packet refused: the author's personal group cannot own the claim"
        );
        return ApiError::refused(
            RefusalStatus::Forbidden,
            "Forbidden",
            "the author's personal-group membership is revoked, or its personal group is not \
                 usable; restoring it is an operator action. Nothing was written.",
        );
    }
    // ROL01: the agent acts for a role no live human holds.
    if matches!(e, epigraph_db::DbError::RoleHolderRequired { .. }) {
        return ApiError::from(e);
    }
    ApiError::DatabaseError {
        message: format!("submit/packet: Failed to resolve the author's tenancy: {e}"),
    }
}

// The packet's pre-generated ids, its truth value and its idempotency key are
// each a separate input the handler computed; bundling them would only move
// the list into a one-use struct.
#[cfg(feature = "db")]
#[allow(clippy::too_many_arguments)]
async fn persist_packet(
    state: &AppState,
    viewer: &epigraph_db::visibility::Viewer,
    auth: &crate::middleware::bearer::AuthContext,
    packet: &EpistemicPacket,
    claim_id: ClaimId,
    trace_id: TraceId,
    evidence_ids: &[EvidenceId],
    truth_value: f64,
    idempotency: Option<(Uuid, &str)>,
) -> Result<Persisted, ApiError> {
    let agent_id = AgentId::from_uuid(packet.claim.agent_id);
    let pool = &state.db_pool;
    // The request's own viewer: `viewer` is widened below for the write.
    let caller = viewer;

    // 1. Verify agent exists (FK constraint check)
    let agent_exists = AgentRepository::get_by_id(pool, agent_id)
        .await
        .map_err(|e| ApiError::DatabaseError {
            message: format!("submit/packet: Failed to verify agent: {}", e),
        })?;

    if agent_exists.is_none() {
        return Err(ApiError::refused_with(
            RefusalStatus::BadRequest,
            "ValidationError",
            format!("Agent {} does not exist", packet.claim.agent_id),
            serde_json::json!({ "field": "claim.agent_id", "agent_id": packet.claim.agent_id }),
        ));
    }

    // 1a. The packet's author is a BODY field. Before anything is resolved for
    // it (its team lists, its defaults, its personal group), refuse an author
    // the authenticated caller may not name, with the verdict and the codes
    // 122's claims trigger would reach later. Otherwise the resolution's
    // answers and refusals would tell any caller which teams another human's
    // agent writes, and how many (backlog 1c5edc26).
    if viewer.principal() != Some(agent_id.into()) {
        let mut conn = pool.acquire().await.map_err(|e| ApiError::DatabaseError {
            message: format!("submit/packet: Failed to acquire: {e}"),
        })?;
        match AgentRepository::author_naming(&mut conn, viewer.principal(), agent_id.into())
            .await
            .map_err(author_tenancy_error)?
        {
            epigraph_db::AuthorNaming::Admitted => {}
            epigraph_db::AuthorNaming::Unbound => {
                return Err(author_tenancy_error(
                    epigraph_db::DbError::OperatorLinkRequired {
                        message: format!(
                            "submit_packet: the caller {:?} may not name author {}: one \
                             of them is bound to no live human",
                            viewer.principal(),
                            packet.claim.agent_id
                        ),
                    },
                ));
            }
            epigraph_db::AuthorNaming::OtherHuman => {
                return Err(author_tenancy_error(
                    epigraph_db::DbError::OperatorScopeRefused {
                        message: format!(
                            "submit_packet: the caller {:?} may not name author {}, \
                             which belongs to another human",
                            viewer.principal(),
                            packet.claim.agent_id
                        ),
                    },
                ));
            }
        }
    }

    // 1b. Visibility (docs/tenancy/claim-visibility-controls.md), resolved for
    // the packet's author BEFORE the transaction: a team written through the
    // author's human (D-V3) must be stamped into it. The stamp is the CALLER's,
    // so a team must also be one the caller writes (077's WITH CHECK asks the
    // stamp, not the author).
    let choice =
        epigraph_core::VisibilityChoice::parse(packet.visibility.as_deref(), packet.group_id)
            .map_err(|m| {
                ApiError::refused_with(
                    RefusalStatus::BadRequest,
                    "ValidationError",
                    m,
                    serde_json::json!({ "field": "visibility" }),
                )
            })?;
    let resolved = {
        let mut conn = pool.acquire().await.map_err(|e| ApiError::DatabaseError {
            message: format!("submit/packet: Failed to acquire: {e}"),
        })?;
        epigraph_db::ClaimRepository::resolve_write_decl(&mut conn, agent_id.into(), choice)
            .await
            .map_err(visibility_error)?
    };
    // A home group the resolution just provisioned is not in the request's
    // viewer: re-resolve it once, so the dedup find sees a private claim this
    // caller writes (see `routes/claims.rs::create_claim_core`).
    let refreshed = if resolved.decl.visibility_bind() == Some("group")
        && resolved.operator_grant.is_none()
        && viewer.principal() == Some(agent_id.into())
        && viewer.group_bind().is_some_and(|g| {
            resolved
                .decl
                .owner_group_bind()
                .is_some_and(|o| !g.contains(&o))
        }) {
        Some(
            epigraph_db::visibility::Viewer::resolve(pool, agent_id.into())
                .await
                .map_err(author_tenancy_error)?,
        )
    } else {
        None
    };
    let viewer = refreshed.as_ref().unwrap_or(viewer);
    let granted = resolved
        .operator_grant
        .as_ref()
        .and_then(|g| viewer.with_team_write_grant(g));
    let viewer = granted.as_ref().unwrap_or(viewer);
    if resolved.resolved == "team" {
        let team = resolved.decl.owner_group_bind().unwrap_or_default();
        if !viewer.writable_groups().contains(&team) {
            return Err(ApiError::refused(
                RefusalStatus::Forbidden,
                "Forbidden",
                format!(
                    "the authenticated caller does not write team {team}, so it cannot write \
                         this claim there; nothing was written"
                ),
            ));
        }
    }

    // 2. Begin transaction, STAMPED with the authenticated viewer. The
    // packet's author is a body field; migration 122's claims trigger binds
    // the session principal whenever it differs from that author (the caller
    // must be bound and may name only an author of its own human). On the raw
    // pool the trigger saw no principal and checked the body's author alone.
    let mut tx = state
        .begin_claim_write(viewer, "submit_packet")
        .await
        .map_err(|e| ApiError::DatabaseError {
            message: format!("submit/packet: Failed to begin transaction: {e:?}"),
        })?;

    // 2a. A keyed submit (backlog 7849aac6): take the key's lock, so a
    // concurrent submit of the same key waits for this transaction, then ask
    // for a committed record of it. Under READ COMMITTED the find runs after
    // the lock is granted, so it sees a record the other submit committed
    // while this one waited. A hit writes nothing: the transaction is dropped
    // (rolled back) and the stored response answers.
    if let Some((principal, key)) = idempotency {
        SubmitIdempotencyRepository::lock(&mut tx, principal, key)
            .await
            .map_err(|e| ApiError::DatabaseError {
                message: format!("submit/packet: Failed to lock the idempotency key: {e}"),
            })?;
        let stored = SubmitIdempotencyRepository::find(&mut tx, principal, key)
            .await
            .map_err(|e| ApiError::DatabaseError {
                message: format!("submit/packet: Failed to read the idempotency record: {e}"),
            })?;
        if let Some(stored) = stored {
            drop(tx);
            return Ok(Persisted::Replayed(replay_of(stored)?));
        }
    }

    // 2b. Every stored claim the trace cites must be one the CALLER reads
    // (backlog 78cc4f88), asked with the request's own viewer and not the one
    // a team grant widened for the write. After 2a, so a replay is answered
    // by its record even if a cited claim has since been hidden.
    let cited: Vec<Uuid> = packet
        .reasoning_trace
        .inputs
        .iter()
        .filter_map(|input| match input {
            TraceInputSubmission::Claim { id } => Some(*id),
            TraceInputSubmission::Evidence { .. } => None,
        })
        .collect();
    let readable = epigraph_db::ClaimRepository::visible_claim_ids(&mut *tx, caller, &cited)
        .await
        .map_err(|e| ApiError::DatabaseError {
            message: format!("submit/packet: Failed to read the cited claims: {e}"),
        })?;
    if let Some(unknown) = cited.iter().find(|id| !readable.contains(id)) {
        return Err(unknown_cited_claim(*unknown));
    }

    // 3. Find-or-create the claim keyed on (content_hash, agent_id).
    //
    // The claim is created with trace_id = NULL: the FK
    // `claims_trace_id_fkey` forbids referencing a reasoning_trace row that
    // does not exist yet, so we keep the NULL-then-UPDATE dance below. The
    // canonical content_hash is computed inside `create_strict`; the hash and
    // public_key we pass to `with_id` only satisfy the constructor.
    let truth = TruthValue::new(truth_value).map_err(|e| ApiError::InternalError {
        message: format!("submit/packet: Invalid truth value: {}", e),
    })?;

    let agent_uuid: Uuid = agent_id.into();
    let content_hash = ContentHasher::hash(packet.claim.content.as_bytes());
    let now = chrono::Utc::now();

    let mut claim = Claim::with_id(
        claim_id,
        packet.claim.content.clone(),
        agent_id,
        [0u8; 32],    // placeholder; `attest_claim` sets the signer's
        content_hash, // ignored by create_strict, which recomputes the hash
        None,         // trace_id = None: link after the trace exists (FK)
        None,         // the packet's own signature is not a claim signature
        truth,
        now,
        now,
    );
    // The server attests the row it inserts (backlog 953d5707). A duplicate
    // submit returns the existing row and signs nothing onto it.
    let signer_id = crate::edge_signer::attest_claim(state.edge_signing_key(), &mut claim);

    // Tenancy declaration (PR-16), resolved from the packet's author inside
    // the same transaction as the insert. `SubmitPacket` carries no visibility
    // field; a signed packet's author is the principal, and its own personal
    // group is the only owner this surface can name without inventing one.
    //
    // Now the caller's `visibility` (step 1b), whose resolution ran
    // `default_decl_for_author` first: its refusals are unchanged.
    let decl = resolved.decl;

    let (persisted, was_created) = epigraph_db::ClaimRepository::create_or_get_signed(
        &mut tx, viewer, &claim, decl, signer_id,
    )
    .await
    .map_err(|e| {
        // The claims trigger's refusals (OPL01 / OPL02) are denials of
        // the writer's authority, not server faults.
        if e.is_write_authority_refusal() {
            return author_tenancy_error(e);
        }
        if e.is_lock_conflict_refusal() {
            return ApiError::from(e);
        }
        ApiError::DatabaseError {
            message: format!("submit/packet: Failed to insert claim: {}", e),
        }
    })?;
    let canonical_id = persisted.id;
    // All dependent rows hang off the canonical claim id, not the
    // pre-generated one (which differs on a duplicate submit).
    let claim_uuid: Uuid = canonical_id.into();
    let tenancy = epigraph_db::ClaimRepository::write_tenancy_report(
        &mut tx,
        claim_uuid,
        &resolved,
        was_created,
    )
    .await
    .map_err(|e| ApiError::DatabaseError {
        message: format!("submit/packet: Failed to read the claim's tenancy: {e}"),
    })?;

    // Port the `properties` write to the create path (B1): `create_strict`
    // omits `properties`, mirroring `claims.rs::create_claim`. On a duplicate
    // we must not mutate another run's canonical claim, so guard on creation.
    if was_created {
        sqlx::query("UPDATE claims SET properties = COALESCE($1, properties) WHERE id = $2")
            .bind(&packet.claim.properties)
            .bind(claim_uuid)
            .execute(&mut *tx)
            .await
            .map_err(|e| ApiError::DatabaseError {
                message: format!("submit/packet: Failed to set claim properties: {}", e),
            })?;
    }

    // Set labels at creation (parity with `claims.rs::create_claim`), so a
    // multi-principal writer labels the claim it just created as the creator —
    // no separate ownership-gated label PATCH (which would need `claims:admin`).
    // Guarded on creation: a duplicate submit must not relabel another run's claim
    // (pinned by `submit_packet_dedup_leaves_the_first_submits_labels`).
    if was_created && !packet.claim.labels.is_empty() {
        sqlx::query("UPDATE claims SET labels = $1 WHERE id = $2")
            .bind(&packet.claim.labels)
            .bind(claim_uuid)
            .execute(&mut *tx)
            .await
            .map_err(|e| ApiError::DatabaseError {
                message: format!("submit/packet: Failed to set claim labels: {}", e),
            })?;
    }

    // Short-circuit all dependent writes on a duplicate. On a duplicate the
    // raw evidence INSERT below (no `EvidenceRepository` de-duplication) would
    // add a second copy of the canonical claim's evidence;
    // the `trace_id` UPDATE would mutate another run's canonical noun-claim
    // (forbidden, see claim.rs noun-claim invariant); and post-018 the edges
    // have no triple-unique, so re-inserting would silently duplicate the
    // graph. The trace/edge/evidence rows below all reference `claim_uuid`
    // (== canonical id) and `trace_uuid`.
    if was_created {
        // 4. Insert reasoning trace (with claim_id)
        let trace_uuid: Uuid = trace_id.into();
        let methodology = packet.reasoning_trace.methodology.as_domain();
        // The one enum -> reasoning_type mapping, shared with the repo layer
        // rather than copied here. The packet's `MethodologySubmission` has no
        // observation variant, so this transport cannot say "observational".
        let methodology_str =
            epigraph_db::ReasoningTraceRepository::reasoning_type_for(methodology);

        // Convert evidence IDs for trace inputs
        let domain_evidence_ids: Vec<EvidenceId> = evidence_ids.to_vec();
        let trace_inputs =
            convert_trace_inputs(&packet.reasoning_trace.inputs, &domain_evidence_ids);
        let properties_json = serde_json::json!({
            "inputs": trace_inputs,
        });

        sqlx::query!(
        r#"
        INSERT INTO reasoning_traces (id, claim_id, reasoning_type, confidence, explanation, properties, created_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        "#,
        trace_uuid,
        claim_uuid,
        methodology_str,
        packet.reasoning_trace.confidence,
        packet.reasoning_trace.explanation,
        properties_json,
        now
    )
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        ApiError::DatabaseError { message: format!("submit/packet: Failed to insert trace: {}", e) }
    })?;

        // 5. Update claim with trace_id
        sqlx::query!(
            r#"
        UPDATE claims SET trace_id = $1, updated_at = $2 WHERE id = $3
        "#,
            trace_uuid,
            now,
            claim_uuid
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| ApiError::DatabaseError {
            message: format!("submit/packet: Failed to update claim with trace_id: {}", e),
        })?;

        // 5b. Materialize structural edges: agent --AUTHORED--> claim, claim --HAS_TRACE--> trace
        epigraph_db::EdgeRepository::create_signed_conn(
            &mut tx,
            state.edge_signing_key(),
            agent_uuid,
            "agent",
            claim_uuid,
            "claim",
            "AUTHORED",
            None,
            None,
            None,
        )
        .await
        .map_err(|e| ApiError::DatabaseError {
            message: format!("submit/packet: Failed to create AUTHORED edge: {}", e),
        })?;

        epigraph_db::EdgeRepository::create_signed_conn(
            &mut tx,
            state.edge_signing_key(),
            claim_uuid,
            "claim",
            trace_uuid,
            "trace",
            "HAS_TRACE",
            None,
            None,
            None,
        )
        .await
        .map_err(|e| ApiError::DatabaseError {
            message: format!("submit/packet: Failed to create HAS_TRACE edge: {}", e),
        })?;

        epigraph_db::EdgeRepository::create_signed_conn(
            &mut tx,
            state.edge_signing_key(),
            trace_uuid,
            "trace",
            claim_uuid,
            "claim",
            "TRACES",
            None,
            None,
            None,
        )
        .await
        .map_err(|e| ApiError::DatabaseError {
            message: format!("submit/packet: Failed to create TRACES edge: {}", e),
        })?;

        // 6. Insert evidence records
        for (i, evidence_submission) in packet.evidence.iter().enumerate() {
            let evidence_id = evidence_ids[i];
            let evidence_uuid: Uuid = evidence_id.into();

            // Parse content hash from hex
            let content_hash_bytes = ContentHasher::from_hex(&evidence_submission.content_hash)
                .map_err(|_| ApiError::InternalError {
                    message: "submit/packet: Invalid content hash format".to_string(),
                })?;

            // Determine evidence type string
            let evidence_type_str = stored_evidence_type(&evidence_submission.evidence_type);

            // Convert evidence type to JSONB
            let evidence_type_domain = convert_evidence_type(&evidence_submission.evidence_type);
            let evidence_type_json = serde_json::to_value(&evidence_type_domain).map_err(|e| {
                ApiError::InternalError {
                    message: format!("submit/packet: Failed to serialize evidence type: {}", e),
                }
            })?;

            // Parse signature if provided
            let signature_bytes: Option<Vec<u8>> = evidence_submission
                .signature
                .as_ref()
                .and_then(|s| parse_signature_hex(s))
                .map(|arr| arr.to_vec());

            // Signer ID must be present if and only if signature is present
            // (DB CHECK constraint: evidence_signature_requires_signer)
            let signer_id: Option<Uuid> = if signature_bytes.is_some() {
                Some(agent_uuid)
            } else {
                None
            };

            sqlx::query!(
            r#"
            INSERT INTO evidence (id, content_hash, evidence_type, source_url, raw_content, claim_id, signature, signer_id, properties, created_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
            "#,
            evidence_uuid,
            content_hash_bytes.as_slice(),
            evidence_type_str,
            // A Document's URL, so the column REST `claim_provenance` and
            // `get_evidence` read is not always NULL (backlog 43ab8c73).
            epigraph_db::EvidenceRepository::source_url_of(&evidence_type_domain),
            evidence_submission.raw_content.as_deref(),
            claim_uuid,
            signature_bytes.as_deref(),
            signer_id,
            evidence_type_json,
            now
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| evidence_insert_error(i, &e))?;

            // The evidence's `supports` edge to its claim, through the one
            // writer every evidence insert calls (backlog 2d60f619), in this
            // transaction. A packet's evidence carries no direction.
            epigraph_db::EvidenceRepository::link_to_claims_signed_conn(
                &mut tx,
                state.edge_signing_key(),
                evidence_uuid,
                &[claim_uuid],
                epigraph_db::EvidenceDirection::Supports,
            )
            .await
            .map_err(|e| ApiError::DatabaseError {
                message: format!(
                    "submit/packet: Failed to create the evidence's supports edge: {}",
                    e
                ),
            })?;

            // Materialize graph edges: trace --USES_EVIDENCE--> evidence
            epigraph_db::EdgeRepository::create_signed_conn(
                &mut tx,
                state.edge_signing_key(),
                trace_uuid,
                "trace",
                evidence_uuid,
                "evidence",
                "USES_EVIDENCE",
                None,
                None,
                None,
            )
            .await
            .map_err(|e| ApiError::DatabaseError {
                message: format!("submit/packet: Failed to create USES_EVIDENCE edge: {}", e),
            })?;
        }
    } // end `if was_created`

    // On a duplicate, resolve the canonical ids the caller will echo and reject
    // tombstones (B3). `find_by_content_hash_and_agent` (used by
    // `create_or_get`) returns a current row first, but has no `is_current`
    // predicate: with no current row left, a superseded / marked-duplicate one
    // collides on `(content_hash, agent_id)`. `get_by_id` returns the *real* `is_current`; attaching new
    // ingestion data to a tombstone (or returning it as if live) is forbidden.
    //
    // Invariant: structural ingestion nodes (repo/PR/commit) are never
    // superseded, so a 409 here is an operational anomaly, not a normal path.
    // (A partial `UNIQUE … WHERE is_current` index would enforce this in the
    // schema, but that is a migration and out of scope for 2.5.)
    let dedup_trace_id = if was_created {
        None
    } else {
        // On the write's own stamped transaction: a group-visible duplicate
        // (the team / private default) is invisible to the unstamped pool,
        // which would report it as vanished.
        let existing = epigraph_db::ClaimRepository::get_by_id_conn(&mut tx, viewer, canonical_id)
            .await
            .map_err(|e| {
                ApiError::DatabaseError { message: format!("submit/packet: Failed to load existing claim: {}", e) }
            })?
            .ok_or_else(|| {
                ApiError::DatabaseError { message: "submit/packet: claim for (content_hash, agent_id) vanished after find-or-create".to_string() }
            })?;
        if !existing.is_current {
            return Err(ApiError::refused(
                RefusalStatus::Conflict,
                "DuplicateNotCurrent",
                "claim for (content_hash, agent_id) exists but is not current \
                     (superseded/duplicate); refusing to attach to a tombstone",
            ));
        }
        existing.trace_id
    };

    // Carry the canonical ids for the response (B2). On the create path the
    // freshly inserted trace + evidence ids; on the dedup path the existing
    // claim's trace and an empty evidence list (its evidence is already in the
    // graph — echoing the pre-generated ids would make the caller embed against
    // non-existent rows).
    let outcome = PersistOutcome {
        claim_id: canonical_id,
        was_duplicate: !was_created,
        trace_id: if was_created {
            Some(trace_id)
        } else {
            dedup_trace_id
        },
        evidence_ids: if was_created {
            evidence_ids.to_vec()
        } else {
            Vec::new()
        },
        tenancy,
    };

    // 6a. A keyed submit stores its response on this transaction, so the
    // record and the writes it describes commit together or not at all. The
    // primary key is the guarantee behind step 2a's lock: a record that
    // exists anyway (written by a path that did not take the lock) answers
    // this request instead, and this transaction's writes are rolled back.
    if let Some((principal, key)) = idempotency {
        let response = serde_json::to_value(response_for(&outcome, truth_value)).map_err(|e| {
            ApiError::InternalError {
                message: format!("submit/packet: Failed to serialize the response: {e}"),
            }
        })?;
        let wrote = SubmitIdempotencyRepository::record(&mut tx, principal, key, &response)
            .await
            .map_err(|e| ApiError::DatabaseError {
                message: format!("submit/packet: Failed to store the idempotency record: {e}"),
            })?;
        if !wrote {
            let stored = SubmitIdempotencyRepository::find(&mut tx, principal, key)
                .await
                .map_err(|e| ApiError::DatabaseError {
                    message: format!("submit/packet: Failed to read the idempotency record: {e}"),
                })?
                .ok_or_else(|| ApiError::DatabaseError {
                    message: "submit/packet: the idempotency key conflicted but no record of it \
                              is readable"
                        .to_string(),
                })?;
            drop(tx);
            return Ok(Persisted::Replayed(replay_of(stored)?));
        }
    }

    // 6b. The chain-of-custody row, as `POST /api/v1/claims` leaves it: only for
    // a claim this submit created, on its transaction, best-effort.
    if was_created {
        let actor = crate::middleware::provenance::write_actor(auth);
        epigraph_db::WriteRecord::claim_created(&mut tx, &actor, claim_uuid, &content_hash).await;
    }

    // 7. Commit transaction
    tx.commit().await.map_err(|e| ApiError::DatabaseError {
        message: format!("submit/packet: Failed to commit transaction: {}", e),
    })?;

    Ok(Persisted::Written(outcome))
}

// =============================================================================
// HANDLER
// =============================================================================

/// Submit a complete epistemic packet
///
/// POST /api/v1/submit/packet
///
/// Accepts an atomic submission containing claim, evidence, and reasoning trace.
/// Returns the created claim ID and calculated truth value.
///
/// # Errors
///
/// - 400 Bad Request: Validation failures (including malformed JSON)
/// - 401 Unauthorized: Invalid signature (when signatures required)
/// - 201 Created: Success
pub async fn submit_packet(
    // `claims:write`, checked before the body is parsed (backlog f00d75ab).
    #[cfg_attr(not(feature = "db"), allow(unused_variables))]
    crate::middleware::bearer::RequireScopeWrite(auth): crate::middleware::bearer::RequireScopeWrite,
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    payload: Result<Json<EpistemicPacket>, JsonRejection>,
) -> Response {
    // Handle JSON parsing errors - return 400 instead of Axum's default 422
    let Json(packet) = match payload {
        Ok(json) => json,
        Err(rejection) => {
            let message = rejection.body_text();
            return ApiError::refused_with(
                RefusalStatus::BadRequest,
                "ParseError",
                format!("Invalid JSON payload: {}", message),
                serde_json::json!({ "details": message }),
            )
            .into_response();
        }
    };

    #[cfg(feature = "db")]
    crate::middleware::provenance::record_write_call(&state, &viewer, &auth, "submit_packet").await;

    // 1. Validate the packet
    if let Err(e) = validate_packet(&packet, &state).await {
        return e.into_response();
    }

    // 2. Check for an idempotent duplicate, AFTER validation and only among
    //    this caller's own records (backlog 449bc6c1): the key is the
    //    client's, so it is namespaced by the authenticated principal, and a
    //    packet that fails validation never reads a record. The record is
    //    durable (migration 380, backlog 7849aac6): a retry after a restart,
    //    or on another process, is answered with the first submit's response.
    //    A viewer with no principal uses no record. Without a database
    //    nothing is persisted and there is nothing to replay.
    #[cfg(feature = "db")]
    let idempotency: Option<(Uuid, &str)> = packet
        .claim
        .idempotency_key
        .as_deref()
        .and_then(|key| viewer.principal().map(|p| (p, key)));
    #[cfg(feature = "db")]
    if let Some((principal, key)) = idempotency {
        match stored_submission(&state, &viewer, principal, key).await {
            Ok(Some(replay)) => return (StatusCode::CREATED, Json(replay)).into_response(),
            Ok(None) => {}
            Err(e) => return e.into_response(),
        }
    }

    // 3. Calculate truth value from evidence (NOT from reputation - BAD ACTOR TEST)
    //    Delegated to SubmissionService to enforce the architectural principle
    //    that truth is derived from evidence, never from agent reputation.
    let truth_value = SubmissionService::calculate_truth_from_evidence(
        packet.evidence.len(),
        packet.reasoning_trace.methodology,
        packet.reasoning_trace.confidence,
    );

    // 4. Generate IDs for the created entities
    let claim_id = Uuid::new_v4();
    let trace_id = Uuid::new_v4();
    let evidence_ids: Vec<Uuid> = packet.evidence.iter().map(|_| Uuid::new_v4()).collect();

    // 5. Persist to database (when db feature is enabled)
    //
    // This performs an atomic transaction that:
    //    - Verifies agent exists (FK constraint)
    //    - Inserts claim record
    //    - Inserts reasoning trace record
    //    - Inserts evidence records
    //    - Commits transaction
    //    - On any failure, rolls back (no partial state)
    //
    // Persist and resolve the *canonical* ids the response and downstream
    // bookkeeping must carry. On a duplicate submit the find-or-create resolves
    // to an existing row, so the response/idempotency record must report that
    // claim's id, its trace, an empty evidence list (B2 — no phantom ids), and
    // `was_duplicate = true`. The pre-generated `trace_id` / `evidence_ids`
    // locals are kept intact for the in-memory propagation claim and the
    // figure-embedding loop (which indexes `evidence_ids[i]`); the full
    // propagation/embedding skip on dedup is Task 5.
    // (visibility, owner group, note) for the response; set by the db build.
    #[allow(unused_mut, unused_assignments)]
    let mut packet_tenancy: Option<(String, Uuid, Option<String>)> = None;
    #[cfg(feature = "db")]
    let (claim_id, was_duplicate, response_trace_id, response_evidence_ids) = {
        let domain_claim_id = ClaimId::from_uuid(claim_id);
        let domain_trace_id = TraceId::from_uuid(trace_id);
        let domain_evidence_ids: Vec<EvidenceId> = evidence_ids
            .iter()
            .map(|id| EvidenceId::from_uuid(*id))
            .collect();

        match persist_packet(
            &state,
            &viewer,
            &auth,
            &packet,
            domain_claim_id,
            domain_trace_id,
            &domain_evidence_ids,
            truth_value,
            idempotency,
        )
        .await
        {
            // A committed submit of this caller's key, found under the key's
            // lock: its stored response answers, and nothing was written, so
            // there is nothing to embed or announce.
            Ok(Persisted::Replayed(replay)) => {
                return (StatusCode::CREATED, Json(replay)).into_response();
            }
            Ok(Persisted::Written(outcome)) => {
                // Carry the canonical claim's *actual* trace, faithfully `None`
                // when the deduped claim has no trace. No fallback to the
                // pre-generated `trace_id`: it was never inserted into
                // `reasoning_traces` (the trace INSERT is gated on `was_created`),
                // so echoing it would advertise a phantom trace id the caller
                // would then try to operate on (B2 — no phantom trace/evidence).
                let response_trace_id: Option<Uuid> = outcome.trace_id.map(|tid| tid.as_uuid());
                let response_evidence_ids: Vec<Uuid> = outcome
                    .evidence_ids
                    .iter()
                    .map(EvidenceId::as_uuid)
                    .collect();
                packet_tenancy = Some((
                    outcome.tenancy.visibility.to_string(),
                    outcome.tenancy.owner_group_id,
                    outcome.tenancy.note.clone(),
                ));
                (
                    outcome.claim_id.as_uuid(),
                    outcome.was_duplicate,
                    response_trace_id,
                    response_evidence_ids,
                )
            }
            Err(e) => return e.into_response(),
        }
    };
    // Without the db feature there is no persistence step; the response simply
    // echoes the pre-generated ids and is never a duplicate. The viewer is
    // still REQUIRED to reach this handler (`ViewerExtractor` enforces the same
    // two 401 branches in both builds); there is simply no repo read to thread
    // it into here.
    #[cfg(not(feature = "db"))]
    let (was_duplicate, response_trace_id, response_evidence_ids) = {
        let _ = &viewer;
        (false, Some(trace_id), evidence_ids.clone())
    };

    // 6-7. (removed) The claim used to be copied, content included, into an
    // in-memory `PropagationOrchestrator` here, under a process-global write
    // lock, and "propagated". Nothing in the API ever adds a dependency to
    // that orchestrator, so the propagation could not reach another claim, the
    // code that would have persisted a result was commented out, and the map
    // has no eviction: a long-running server kept every packet-submitted
    // claim's text (host telemetry included) until it restarted (backlog
    // 7b3722b5). Belief is computed from stored mass functions on read; this
    // route writes no in-memory graph.

    // 8. Generate and store embedding for the claim content
    //
    // This enables semantic search to find this claim based on meaning.
    // Embedding generation is non-blocking: if the service is unavailable
    // or fails, the claim submission still succeeds.
    //
    // Skip telemetry-shaped claims (backlog d323bc31): a `telemetry` label or
    // any non-null `properties.event`. Hosts sign every observable event as a
    // claim for tamper-evidence; embedding sentence-shaped operational events
    // like "Container X exited code 0 after Yms" has no semantic value and
    // costs an embedding call per event. The rule is
    // `epigraph_db::is_telemetry_shaped`, the Rust twin of the SQL predicate
    // the embedding backfill enumerates, NOT a list of known event names: a
    // name list here embedded every event a host added later, which the
    // backfill then treated as outside the population anyway.
    #[cfg(feature = "db")]
    let is_telemetry =
        epigraph_db::is_telemetry_shaped(&packet.claim.labels, packet.claim.properties.as_ref());

    // Skip re-embedding on a duplicate submit (§5): the canonical claim already
    // carries its embedding from the create path; re-running the (paid) embed
    // and overwriting the column for an unchanged claim is wasted work.
    #[cfg(feature = "db")]
    if !was_duplicate {
        if let Some(embedding_service) = state.storing_embedding_service() {
            if is_telemetry {
                tracing::debug!(
                    claim_id = %claim_id,
                    "Skipping embedding for telemetry-shaped claim"
                );
            } else {
                match embedding_service.generate(&packet.claim.content).await {
                    Ok(embedding) => {
                        // Provider-agnostic pgvector literal (Jina, OpenAI, ...).
                        let pgvector_str = epigraph_db::pgvector_literal(&embedding);
                        // Stored on the authority that wrote the claim: a
                        // transaction stamped with the caller's viewer. On the
                        // unstamped `db_pool` row security refused this UPDATE
                        // for every writer (`AppState::store_claim_embedding_as`).
                        match state
                            .store_claim_embedding_as(
                                &viewer,
                                claim_id,
                                &pgvector_str,
                                "submit_packet.embed",
                            )
                            .await
                        {
                            Ok(true) => tracing::debug!(
                                claim_id = %claim_id,
                                embedding_dim = embedding.len(),
                                "Generated and stored embedding for claim"
                            ),
                            Ok(false) => tracing::warn!(
                                claim_id = %claim_id,
                                "Claim embedding matched no row (claim missing, sealed, \
                                 superseded, or not writable by the caller); no vector stored"
                            ),
                            Err(e) => tracing::warn!(
                                claim_id = %claim_id,
                                error = %e,
                                "Failed to store claim embedding"
                            ),
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            claim_id = %claim_id,
                            error = %e,
                            "Failed to generate embedding for claim"
                        );
                        // Continue anyway - claim submission shouldn't fail due to embedding issues
                    }
                }
            }
        }
    } // end `if !was_duplicate` (skip claim re-embed on dedup)
      // No non-`db` twin: without a database there is nowhere to store a claim
      // vector, and generating one only to drop it would be a paid no-op. (It
      // used to call `EmbeddingService::store`, which no real provider
      // implemented; backlog ccc588d4.)

    // 8a. Generate and store embeddings for figure evidence
    //
    // When the embedding service supports multimodal (e.g., Jina v4), figure
    // evidence gets image embeddings via generate_from_image(). When multimodal
    // is unavailable, falls back to embedding the figure caption text. Which
    // evidence has a text to embed is `evidence_embedding_text`'s answer, which
    // the job an unseal queues follows too.
    // This is non-blocking: failures don't affect claim submission.
    //
    // Skip on a duplicate submit (§5): the create path's evidence rows already
    // carry their embeddings, and on dedup no new evidence was inserted
    // (`outcome.evidence_ids` is empty) — re-embedding by the pre-generated
    // `evidence_ids` would only churn paid embed calls against rows that either
    // already have an embedding or do not exist.
    #[cfg(feature = "db")]
    if !was_duplicate {
        if let Some(embedding_service) = state.storing_embedding_service() {
            for (i, evidence_submission) in packet.evidence.iter().enumerate() {
                let submitted = &evidence_submission.evidence_type;
                let caption = match submitted {
                    EvidenceTypeSubmission::Figure { caption, .. } => caption.as_deref(),
                    _ => None,
                };
                if let Some(text) =
                    epigraph_db::evidence_embedding_text(stored_evidence_type(submitted), caption)
                {
                    let evidence_id = evidence_ids[i];

                    let embedding_result = match (
                        &evidence_submission.raw_content,
                        embedding_service.as_multimodal(),
                    ) {
                        // The image itself, where the provider takes one.
                        (Some(image), Some(multimodal)) => {
                            multimodal.generate_from_image(image).await
                        }
                        _ => embedding_service.generate(text).await,
                    };

                    match embedding_result {
                        Ok(embedding) => {
                            let pgvector_str = epigraph_db::pgvector_literal(&embedding);
                            // Same authority as the packet's insert, for the
                            // same reason as the claim's vector above.
                            match state
                                .store_evidence_embedding_as(
                                    &viewer,
                                    evidence_id,
                                    &pgvector_str,
                                    "submit_packet.embed_figure",
                                )
                                .await
                            {
                                Ok(true) => {
                                    let mode = if embedding_service.as_multimodal().is_some() {
                                        "image"
                                    } else {
                                        "caption"
                                    };
                                    tracing::debug!(
                                        evidence_id = %evidence_id,
                                        embedding_dim = embedding.len(),
                                        mode,
                                        "Generated and stored figure evidence embedding"
                                    );
                                }
                                Ok(false) => tracing::warn!(
                                    evidence_id = %evidence_id,
                                    "Figure evidence embedding matched no row; no vector stored"
                                ),
                                Err(e) => tracing::warn!(
                                    evidence_id = %evidence_id,
                                    error = %e,
                                    "Failed to store figure evidence embedding"
                                ),
                            }
                        }
                        Err(e) => {
                            tracing::warn!(
                                evidence_id = %evidence_id,
                                error = %e,
                                "Failed to generate figure evidence embedding"
                            );
                        }
                    }
                }
            }
        }
    } // end `if !was_duplicate` (skip figure-evidence re-embed on dedup)

    let response = SubmitPacketResponse {
        claim_id,
        truth_value,
        trace_id: response_trace_id,
        evidence_ids: response_evidence_ids,
        was_duplicate,
        visibility: packet_tenancy.as_ref().map(|t| t.0.clone()),
        owner_group_id: packet_tenancy.as_ref().map(|t| t.1),
        visibility_note: packet_tenancy.and_then(|t| t.2),
    };

    // 9. Publish ClaimSubmitted event (fire-and-forget)
    //
    // Event publishing must not fail the request. If the event bus is
    // unavailable or the publish fails, the claim submission still succeeds.
    let _ = state
        .event_bus
        .publish(EpiGraphEvent::ClaimSubmitted {
            claim_id: ClaimId::from_uuid(claim_id),
            agent_id: AgentId::from_uuid(packet.claim.agent_id),
            initial_truth: TruthValue::new(truth_value).unwrap_or_else(|_| TruthValue::uncertain()),
        })
        .await;

    (StatusCode::CREATED, Json(response)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn methodology_weight_ordering() {
        assert!(MethodologySubmission::FormalProof.weight_modifier() > 1.0);
        assert!(MethodologySubmission::Deductive.weight_modifier() > 1.0);
        assert_eq!(
            MethodologySubmission::BayesianInference.weight_modifier(),
            1.0
        );
        assert!(MethodologySubmission::Heuristic.weight_modifier() < 1.0);
    }

    /// The methodology weight table is ONE table: core's
    /// `Methodology::weight_modifier`. The packet route's
    /// `MethodologySubmission::weight_modifier` must answer exactly what core
    /// answers for every variant, by core's wire name (backlog 19e46f05).
    #[test]
    fn the_core_and_submit_methodology_weights_agree() {
        use epigraph_core::Methodology as M;
        let all = [
            M::Deductive,
            M::Inductive,
            M::Abductive,
            M::Instrumental,
            M::Extraction,
            M::BayesianInference,
            M::VisualInspection,
            M::FormalProof,
            M::Heuristic,
        ];
        for m in all {
            // Exhaustive: a new variant fails to compile here until `all`
            // lists it.
            match m {
                M::Deductive
                | M::Inductive
                | M::Abductive
                | M::Instrumental
                | M::Extraction
                | M::BayesianInference
                | M::VisualInspection
                | M::FormalProof
                | M::Heuristic => {}
            }
            let wire = serde_json::to_value(m).expect("serialize");
            let name = wire.as_str().expect("a unit variant is a string");
            let submitted: MethodologySubmission =
                serde_json::from_value(wire.clone()).expect("the packet route accepts core's name");
            assert_eq!(submitted.as_domain(), m, "{name}");
            assert_eq!(submitted.weight_modifier(), m.weight_modifier(), "{name}");
        }
    }

    #[test]
    fn truth_calculation_no_evidence_yields_low_truth() {
        // BAD ACTOR TEST: No evidence should yield low truth
        let truth = calculate_truth_from_evidence(0, MethodologySubmission::Heuristic, 0.99);

        // With 0 evidence and heuristic (0.5 weight), truth should be low
        // Even with max confidence, no evidence means low truth
        assert!(
            truth <= 0.6,
            "No evidence should not produce high truth, got {}",
            truth
        );
    }

    #[test]
    fn truth_calculation_strong_evidence_yields_reasonable_truth() {
        // Strong methodology + multiple evidence should yield reasonable truth
        let truth = calculate_truth_from_evidence(3, MethodologySubmission::FormalProof, 0.95);

        assert!(
            truth > 0.5,
            "Strong evidence should produce reasonable truth, got {}",
            truth
        );
        assert!(
            truth <= 0.85,
            "Initial truth should be capped, got {}",
            truth
        );
    }
}

/// `ViewerExtractor` requires an `AuthContext` on the request, which
/// the bearer middleware installs in production. Test routers built from a
/// bare `Router::new()` carry none, so they 401 before reaching the handler.
///
/// File-level so both feature arms reach it: `event_tests` (not(db)) and
/// `signature_verification_tests` (db) each build such routers. It used to
/// live inside the db module only, which left the not(db) lib-test target
/// unable to resolve it.
#[cfg(test)]
fn test_auth() -> crate::middleware::bearer::AuthContext {
    crate::middleware::bearer::test_auth_with_scopes(&[
        "claims:read",
        "claims:write",
        "edges:read",
        "edges:write",
        "workflows:read",
        "workflows:write",
    ])
}

#[cfg(all(test, not(feature = "db")))]
mod event_tests {
    use super::*;
    use crate::state::ApiConfig;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::post;
    use axum::Router;
    use epigraph_crypto::ContentHasher;
    use tower::ServiceExt;

    /// Build a valid epistemic packet JSON payload for testing
    fn valid_packet_json() -> serde_json::Value {
        let raw_content = "test evidence content";
        let hash = ContentHasher::hash(raw_content.as_bytes());
        let hex_hash = ContentHasher::to_hex(&hash);

        serde_json::json!({
            "claim": {
                "content": "Test claim for event publishing",
                "agent_id": Uuid::new_v4(),
            },
            "evidence": [{
                "content_hash": hex_hash,
                "evidence_type": {
                    "type": "document",
                    "source_url": "https://example.com",
                    "mime_type": "text/plain"
                },
                "raw_content": raw_content
            }],
            "reasoning_trace": {
                "methodology": "deductive",
                "inputs": [{ "type": "evidence", "index": 0 }],
                "confidence": 0.8,
                "explanation": "Deductive reasoning from document evidence"
            },
            "signature": "0".repeat(128)
        })
    }

    #[tokio::test]
    async fn test_submit_packet_publishes_claim_submitted_event() {
        let state = AppState::new(ApiConfig {
            require_packet_signatures: false,
            ..ApiConfig::default()
        });

        let router = Router::new()
            .route("/api/v1/submit/packet", post(submit_packet))
            .layer(axum::Extension(test_auth()))
            .with_state(state.clone());

        let body = valid_packet_json();

        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/submit/packet")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_string(&body).unwrap()))
            .unwrap();

        let response = router.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);

        // Verify that a ClaimSubmitted event was published to the event bus
        assert_eq!(
            state.event_bus.history_size(),
            1,
            "Event bus should contain exactly one event after successful submission"
        );

        let history = state.event_bus.get_history().unwrap();
        assert_eq!(history[0].event.event_type(), "ClaimSubmitted");
    }

    #[tokio::test]
    async fn test_submit_packet_no_event_on_validation_failure() {
        let state = AppState::new(ApiConfig {
            require_packet_signatures: false,
            ..ApiConfig::default()
        });

        let router = Router::new()
            .route("/api/v1/submit/packet", post(submit_packet))
            .layer(axum::Extension(test_auth()))
            .with_state(state.clone());

        // Invalid payload: empty claim content
        let body = serde_json::json!({
            "claim": {
                "content": "",
                "agent_id": Uuid::new_v4(),
            },
            "evidence": [],
            "reasoning_trace": {
                "methodology": "deductive",
                "inputs": [],
                "confidence": 0.8,
                "explanation": "Some explanation"
            },
            "signature": "0".repeat(128)
        });

        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/submit/packet")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_string(&body).unwrap()))
            .unwrap();

        let response = router.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        // No event should be published on validation failure
        assert_eq!(
            state.event_bus.history_size(),
            0,
            "Event bus should be empty after failed submission"
        );
    }

    /// Test that submitting a packet without signature headers through the full
    /// router (which layers `bearer_auth_middleware` on `protected`) returns 401
    /// when `require_packet_signatures` is enabled.
    ///
    /// This exercises the complete middleware stack: rate limiter -> signature
    /// verification -> handler, verifying that unauthenticated write requests
    /// are properly rejected before reaching the handler.
    #[tokio::test]
    async fn test_submit_without_signature_headers_returns_401_via_full_router() {
        let state = AppState::new(ApiConfig {
            require_packet_signatures: true,
            ..ApiConfig::default()
        });
        let router = crate::routes::create_router(state);

        let body = valid_packet_json();

        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/submit/packet")
            .header("content-type", "application/json")
            // Intentionally omit X-Signature, X-Public-Key, X-Timestamp headers
            .body(Body::from(serde_json::to_string(&body).unwrap()))
            .unwrap();

        let response = router.oneshot(request).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "Request without signature headers should be rejected by middleware"
        );
    }

    /// Test that submitting malformed (non-JSON) body returns 400 Bad Request.
    /// Uses a direct router (no auth middleware) to isolate JSON parsing behavior.
    #[tokio::test]
    async fn test_submit_malformed_json_returns_400() {
        let state = AppState::new(ApiConfig::default());
        let router = Router::new()
            .route("/api/v1/submit/packet", post(submit_packet))
            .layer(axum::Extension(test_auth()))
            .with_state(state);

        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/submit/packet")
            .header("content-type", "application/json")
            .body(Body::from("this is not valid json {{{"))
            .unwrap();

        let response = router.oneshot(request).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "Malformed JSON should return 400"
        );
    }

    /// Test that submitting a packet with missing required fields returns 400.
    /// The JSON is valid but structurally incomplete (missing `reasoning_trace`).
    /// Uses a direct router (no auth middleware) to isolate validation behavior.
    #[tokio::test]
    async fn test_submit_incomplete_json_returns_400() {
        let state = AppState::new(ApiConfig::default());
        let router = Router::new()
            .route("/api/v1/submit/packet", post(submit_packet))
            .layer(axum::Extension(test_auth()))
            .with_state(state);

        // Valid JSON, but missing required fields (no reasoning_trace, no signature)
        let body = serde_json::json!({
            "claim": {
                "content": "Incomplete packet",
                "agent_id": Uuid::new_v4()
            },
            "evidence": []
        });

        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/submit/packet")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_string(&body).unwrap()))
            .unwrap();

        let response = router.oneshot(request).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "Incomplete JSON (missing required fields) should return 400"
        );
    }

    #[tokio::test]
    async fn test_submit_packet_with_figure_evidence() {
        let state = AppState::new(ApiConfig {
            require_packet_signatures: false,
            ..ApiConfig::default()
        });

        let router = Router::new()
            .route("/api/v1/submit/packet", post(submit_packet))
            .layer(axum::Extension(test_auth()))
            .with_state(state);

        let raw_content = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk";
        let hash = ContentHasher::hash(raw_content.as_bytes());
        let hex_hash = ContentHasher::to_hex(&hash);

        let body = serde_json::json!({
            "claim": {
                "content": "STM image shows atomic resolution of TiO2 surface",
                "agent_id": Uuid::new_v4(),
            },
            "evidence": [{
                "content_hash": hex_hash,
                "evidence_type": {
                    "type": "figure",
                    "doi": "10.1000/test-figure",
                    "figure_id": "Figure 2a",
                    "caption": "STM image of TiO2(110) surface",
                    "mime_type": "image/png",
                    "page": 10
                },
                "raw_content": raw_content
            }],
            "reasoning_trace": {
                "methodology": "visual_inspection",
                "inputs": [{ "type": "evidence", "index": 0 }],
                "confidence": 0.85,
                "explanation": "Direct observation of atomic-resolution STM image"
            },
            "signature": "0".repeat(128)
        });

        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/submit/packet")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_string(&body).unwrap()))
            .unwrap();

        let response = router.oneshot(request).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::CREATED,
            "Figure evidence submission should succeed"
        );
    }
}

#[cfg(all(test, feature = "db"))]
mod signature_verification_tests {
    use super::*;
    use crate::state::{ApiConfig, AppState};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::post;
    use axum::Router;
    use sqlx::PgPool;
    use tower::ServiceExt;

    // ── Test scaffolding ──

    /// Build an `AppState` backed by `pool` with `require_packet_signatures` enabled.
    fn test_state_with_required_signatures(pool: PgPool) -> AppState {
        AppState::with_db(
            pool,
            ApiConfig {
                require_packet_signatures: true,
                ..ApiConfig::default()
            },
        )
    }

    /// Insert an agent with the given Ed25519 public key into the agents
    /// table. Returns the agent's UUID.
    async fn seed_agent_with_pubkey(pool: &PgPool, pub_key: [u8; 32]) -> Uuid {
        sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO agents (public_key, display_name) VALUES ($1, $2) RETURNING id",
        )
        .bind(pub_key.as_slice())
        .bind("signature-verification-test")
        .fetch_one(pool)
        .await
        .unwrap()
    }

    /// Build a minimal `ClaimSubmission` with the given content and agent.
    fn build_test_claim_submission(agent_id: Uuid, content: &str) -> ClaimSubmission {
        ClaimSubmission {
            content: content.to_string(),
            initial_truth: OptionalTruth(None),
            agent_id,
            idempotency_key: None,
            properties: None,
            labels: Vec::new(),
        }
    }

    /// Build a minimal `ReasoningTraceSubmission` with no inputs and no
    /// inner signature. The packet-level signature is what we exercise.
    fn build_test_trace() -> ReasoningTraceSubmission {
        ReasoningTraceSubmission {
            methodology: MethodologySubmission::Deductive,
            inputs: vec![],
            confidence: 0.8,
            explanation: "Trace explanation for signature verification test.".to_string(),
            signature: None,
        }
    }

    /// Send the packet through the submit endpoint and return the response.
    async fn submit_packet_endpoint(
        state: AppState,
        packet: EpistemicPacket,
    ) -> axum::response::Response {
        let router = Router::new()
            .route("/api/v1/submit/packet", post(submit_packet))
            .layer(axum::Extension(test_auth()))
            .with_state(state);

        let body = serde_json::to_string(&packet).unwrap();
        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/submit/packet")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();

        router.oneshot(request).await.unwrap()
    }

    // ── Tests ──

    #[sqlx::test(migrations = "../../migrations")]
    async fn submit_with_valid_signature_succeeds(pool: PgPool) {
        let signer = epigraph_crypto::AgentSigner::generate();
        let pub_key = signer.public_key();
        let agent_id = seed_agent_with_pubkey(&pool, pub_key).await;

        let state = test_state_with_required_signatures(pool.clone());

        let claim = build_test_claim_submission(agent_id, "Verifiable claim content.");
        let evidence: Vec<EvidenceSubmission> = vec![];
        let reasoning_trace = build_test_trace();

        let mut packet = EpistemicPacket {
            claim,
            evidence,
            reasoning_trace,
            signature: String::new(),
            visibility: None,
            group_id: None,
        };
        let canonical = packet.signable_bytes().unwrap();
        packet.signature = hex::encode(signer.sign(&canonical));

        let response = submit_packet_endpoint(state, packet).await;
        assert_eq!(
            response.status(),
            StatusCode::CREATED,
            "Valid Ed25519 signature should pass verification and create the claim"
        );
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn submit_with_invalid_signature_returns_401(pool: PgPool) {
        let real_key = epigraph_crypto::AgentSigner::generate();
        let attacker_key = epigraph_crypto::AgentSigner::generate();
        let agent_id = seed_agent_with_pubkey(&pool, real_key.public_key()).await;

        let state = test_state_with_required_signatures(pool.clone());

        let claim = build_test_claim_submission(agent_id, "Forged content.");
        let evidence: Vec<EvidenceSubmission> = vec![];
        let reasoning_trace = build_test_trace();

        let mut packet = EpistemicPacket {
            claim,
            evidence,
            reasoning_trace,
            signature: String::new(),
            visibility: None,
            group_id: None,
        };
        let canonical = packet.signable_bytes().unwrap();
        // Sign with the attacker's key — wrong key for the agent's stored pubkey.
        packet.signature = hex::encode(attacker_key.sign(&canonical));

        let response = submit_packet_endpoint(state, packet).await;
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "Signature signed by the wrong key must be rejected"
        );
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn submit_with_unknown_agent_id_returns_401(pool: PgPool) {
        let signer = epigraph_crypto::AgentSigner::generate();
        // Never seed this agent into the agents table.
        let unknown_agent = Uuid::new_v4();

        let state = test_state_with_required_signatures(pool.clone());

        let claim = build_test_claim_submission(unknown_agent, "Orphan claim.");
        let evidence: Vec<EvidenceSubmission> = vec![];
        let reasoning_trace = build_test_trace();

        let mut packet = EpistemicPacket {
            claim,
            evidence,
            reasoning_trace,
            signature: String::new(),
            visibility: None,
            group_id: None,
        };
        let canonical = packet.signable_bytes().unwrap();
        packet.signature = hex::encode(signer.sign(&canonical));

        let response = submit_packet_endpoint(state, packet).await;
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "Submission for an unregistered agent must be rejected"
        );
    }

    /// `packet.claim.labels` is caller-supplied and is applied by a raw
    /// `UPDATE claims SET labels` in `submit_packet`, bypassing the
    /// `ClaimRepository` chokepoint — so this path needs (and now has) its own
    /// unexpanded-shell-variable rejection. Backlog f6310444.
    ///
    /// The packet is otherwise fully valid and correctly signed, so a 400 here
    /// can only come from the label check; and the claim must not be written.
    #[sqlx::test(migrations = "../../migrations")]
    async fn submit_packet_rejects_unexpanded_label_and_writes_no_claim(pool: PgPool) {
        let signer = epigraph_crypto::AgentSigner::generate();
        let agent_id = seed_agent_with_pubkey(&pool, signer.public_key()).await;
        let state = test_state_with_required_signatures(pool.clone());

        let content = "Packet whose label array was never interpolated.";
        let mut claim = build_test_claim_submission(agent_id, content);
        claim.labels = vec![
            "fine-label".to_string(),
            "group:$EPICLAW_GROUP_ID".to_string(),
        ];

        let mut packet = EpistemicPacket {
            claim,
            evidence: vec![],
            reasoning_trace: build_test_trace(),
            signature: String::new(),
            visibility: None,
            group_id: None,
        };
        let canonical = packet.signable_bytes().unwrap();
        packet.signature = hex::encode(signer.sign(&canonical));

        let response = submit_packet_endpoint(state, packet).await;
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "an unexpanded shell variable in packet.claim.labels must be a 400"
        );

        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM claims WHERE content = $1")
            .bind(content)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            rows, 0,
            "the packet was persisted despite the 400 — validate_packet runs before \
             the write, so a non-zero count means the check is in the wrong place"
        );
    }

    // ── The error contract (backlog 23db186a) ──
    //
    // The route's refusals are `ApiError`s now. Its 4xx bodies are a client
    // contract (error key, verbatim message, structured details), and its
    // payload-signature 401s carry no bearer challenge; its 5xx are the
    // central redacted bodies. These pin the WHOLE body, not a substring.

    /// Status, `WWW-Authenticate` presence, and the JSON body of `response`.
    async fn status_challenge_body(
        response: axum::response::Response,
    ) -> (StatusCode, bool, serde_json::Value) {
        use http_body_util::BodyExt;
        let status = response.status();
        let challenged = response
            .headers()
            .contains_key(axum::http::header::WWW_AUTHENTICATE);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, challenged, body)
    }

    /// A 400 and a payload-signature 401 answer the route's designed body
    /// byte-for-byte, and the 401 carries no `WWW-Authenticate` challenge.
    #[sqlx::test(migrations = "../../migrations")]
    async fn refusals_answer_the_designed_body_and_the_401_carries_no_challenge(pool: PgPool) {
        let state = test_state_with_required_signatures(pool.clone());
        let agent_id = Uuid::new_v4();

        // 400: empty content (the first validation step).
        let packet = EpistemicPacket {
            claim: build_test_claim_submission(agent_id, "   "),
            evidence: vec![],
            reasoning_trace: build_test_trace(),
            signature: "0".repeat(128),
            visibility: None,
            group_id: None,
        };
        let (status, challenged, body) =
            status_challenge_body(submit_packet_endpoint(state.clone(), packet).await).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(!challenged, "a 400 carries no challenge");
        assert_eq!(
            body,
            serde_json::json!({
                "error": "ValidationError",
                "message": "Claim content cannot be empty or whitespace",
                "details": { "field": "claim.content" },
            })
        );

        // 401: a wrong-length payload signature, refused before any lookup.
        let packet = EpistemicPacket {
            claim: build_test_claim_submission(agent_id, "a claim with a short signature"),
            evidence: vec![],
            reasoning_trace: build_test_trace(),
            signature: "abc".to_string(),
            visibility: None,
            group_id: None,
        };
        let (status, challenged, body) =
            status_challenge_body(submit_packet_endpoint(state.clone(), packet).await).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert!(
            !challenged,
            "a payload-signature 401 must not carry a bearer challenge: the bearer \
             credential was accepted, and re-minting it cannot fix the signature"
        );
        assert_eq!(
            body,
            serde_json::json!({
                "error": "SignatureError",
                "message": "Signature must be 128 hex characters (64 bytes), got 3",
                "details": { "field": "signature" },
            })
        );

        // 400: a body that is not JSON keeps its `ParseError` key and details.
        let router = Router::new()
            .route("/api/v1/submit/packet", post(submit_packet))
            .layer(axum::Extension(test_auth()))
            .with_state(state);
        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/submit/packet")
            .header("content-type", "application/json")
            .body(Body::from("{not json"))
            .unwrap();
        let (status, _, body) = status_challenge_body(router.oneshot(request).await.unwrap()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], "ParseError", "{body}");
        assert!(
            body["message"]
                .as_str()
                .is_some_and(|m| m.starts_with("Invalid JSON payload: ")),
            "{body}"
        );
        assert!(body["details"]["details"].is_string(), "{body}");
    }

    /// A server fault this route builds itself is the central redacted 500:
    /// `author_tenancy_error`'s fallback and `visibility_error`'s pass-through
    /// arm, given a query failure carrying the driver's text, answer the
    /// `DatabaseError` body, and the text stays in the server log.
    #[tokio::test]
    async fn a_route_built_server_fault_is_the_central_redacted_500() {
        use http_body_util::BodyExt;
        let driver = "relation \"tenancy_secret_shadow\" does not exist";
        let query_failed = || epigraph_db::DbError::QueryFailed {
            source: sqlx::Error::Protocol(driver.to_string()),
        };
        for (site, err) in [
            ("author_tenancy_error", author_tenancy_error(query_failed())),
            ("visibility_error", visibility_error(query_failed())),
        ] {
            let response = err.into_response();
            assert_eq!(
                response.status(),
                StatusCode::INTERNAL_SERVER_ERROR,
                "{site}"
            );
            assert!(
                !response
                    .headers()
                    .contains_key(axum::http::header::WWW_AUTHENTICATE),
                "{site}"
            );
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                body,
                serde_json::json!({
                    "error": "DatabaseError",
                    "message": format!("Database error: {}", crate::errors::DATABASE_ERROR_BODY),
                    "details": { "message": crate::errors::DATABASE_ERROR_BODY },
                }),
                "{site}"
            );
            let text = body.to_string();
            assert!(
                !text.contains("tenancy_secret_shadow") && !text.contains("submit/packet"),
                "{site}: the driver's text must stay server-side: {text}"
            );
        }
    }

    /// `evidence_insert_error` on anything but a CHECK refusal is the central
    /// redacted `DatabaseError` 500, whatever the driver said.
    #[tokio::test]
    async fn a_non_check_evidence_insert_error_is_a_redacted_database_500() {
        use http_body_util::BodyExt;
        let driver = "relation \"evidence_secret_shadow\" does not exist";
        let response =
            evidence_insert_error(0, &sqlx::Error::Protocol(driver.to_string())).into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"], "DatabaseError", "{body}");
        assert!(
            !body.to_string().contains("evidence_secret_shadow"),
            "the driver's text must stay server-side: {body}"
        );
    }
}
