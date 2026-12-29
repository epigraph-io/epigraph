//! Challenge endpoints for disputing claims
//!
//! POST /api/v1/claims/:id/challenge - Submit a challenge (protected)
//! GET  /api/v1/claims/:id/challenges - List challenges for a claim
//! POST /api/v1/challenges/:id/resolve - Set a challenge's resolution status
//!      (the challenged claim's owner; protected)
//! POST /api/v1/challenges/:id/withdraw - Withdraw an unresolved challenge
//!      (its challenger; protected)
//!
//! Challenges allow agents to dispute existing claims with counter-evidence.
//! This is a core epistemic mechanism: truth must be contestable to be trustworthy.
//!
//! # Tenancy: every site is converted
//!
//! Conversion shard 7. `list_challenges` reads
//! `ChallengeRepository::list_for_claim` — which carries
//! `/* {VISIBILITY:challenges} */` and, since ruling R-CH1b, the claim's own
//! `/* {VISIBILITY:c} */` — on a viewer-stamped connection from
//! [`AppState::read_as`]. `challenges` is RLS and FORCE with a narrowing policy
//! at migration head 92, so this is one of the sites where the stamp and the
//! in-query predicate must agree about the same group set.
//!
//! `submit_challenge` (backlog 2f2eeaea) writes on ONE transaction stamped
//! with the caller's viewer ([`AppState::write_as`]); it used to write on the
//! raw pool, so a challenge row security refused surfaced as a redacted 500.
//! Who owns the row is operator ruling R-CH1 (it resolved
//! `D-PR16-claim-authorship-is-not-a-credential`): see the handler's doc.
//!
//! [`AppState::write_as`]: crate::AppState::write_as
//! [`AppState::read_as`]: crate::AppState::read_as

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::errors::ApiError;
use crate::middleware::bearer::ViewerExtractor;
use crate::state::AppState;
use epigraph_core::challenge::{Challenge, ChallengeType};
#[cfg(not(feature = "db"))]
use epigraph_core::{AgentId, ClaimId};
#[cfg(not(feature = "db"))]
use epigraph_events::EpiGraphEvent;

// =============================================================================
// SECURITY CONSTANTS
// =============================================================================

/// Maximum length of challenge explanation in bytes.
/// Prevents memory exhaustion from excessively large explanations.
/// Matches the MAX_EXPLANATION_LENGTH used in submit.rs (32KB).
const MAX_EXPLANATION_LENGTH: usize = 32_768;

// =============================================================================
// REQUEST / RESPONSE TYPES
// =============================================================================

/// Request body for submitting a challenge against a claim
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct SubmitChallengeRequest {
    /// The agent raising the challenge. With the database, the challenger is
    /// the authenticated caller: omit this, or name the caller's own agent id
    /// (any other id is refused, 403).
    #[serde(default)]
    pub challenger_id: Option<Uuid>,

    /// Type of challenge (snake_case string matching ChallengeType variants)
    pub challenge_type: String,

    /// Detailed explanation of why this claim is being challenged
    pub explanation: String,
}

/// API response for a challenge
///
/// Uses snake_case strings for enum variants to follow REST API conventions.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ChallengeResponse {
    pub id: Uuid,
    pub claim_id: Uuid,
    pub challenger_id: Uuid,
    pub challenge_type: String,
    pub explanation: String,
    pub state: String,
    pub created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_by: Option<Uuid>,
    /// Set only on a row `include_parents=true` appended (backlog d8108186):
    /// the in-force `decomposes_to` parent of the listed claim that this open
    /// challenge was filed on. Absent on the claim's own challenges.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_parent: Option<Uuid>,
    /// The resolution claims about this challenge that the caller can read,
    /// oldest first: each one that settled it (`challenge_id` is this
    /// challenge), and the one that filed it (`filed_challenge_ids` has it).
    /// Absent when there is none.
    #[cfg(feature = "db")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(value_type = Vec<Object>)]
    pub resolutions: Vec<epigraph_db::ResolutionView>,
}

impl From<Challenge> for ChallengeResponse {
    fn from(c: Challenge) -> Self {
        Self {
            id: c.id.into(),
            claim_id: c.claim_id.into(),
            challenger_id: c.challenger_id.into(),
            challenge_type: format_challenge_type(c.challenge_type),
            explanation: c.explanation,
            state: c.state.to_string(),
            created_at: c.created_at,
            resolved_at: c.resolved_at,
            resolved_by: c.resolved_by.map(Into::into),
            via_parent: None,
            #[cfg(feature = "db")]
            resolutions: Vec::new(),
        }
    }
}

/// Query string of `GET /api/v1/claims/:id/challenges`.
#[derive(Debug, Default, Deserialize)]
pub struct ListChallengesQuery {
    /// Also list the OPEN challenges (`pending`, `under_review`) filed on the
    /// claim's in-force `decomposes_to` parents, after the claim's own, each
    /// tagged `via_parent` (backlog d8108186). Default `false`: the response
    /// is then exactly the claim's own challenges.
    #[serde(default)]
    pub include_parents: bool,
}

/// Response for listing challenges
#[derive(Debug, Serialize, Deserialize)]
pub struct ListChallengesResponse {
    pub challenges: Vec<ChallengeResponse>,
    pub total: usize,
}

// =============================================================================
// ENUM CONVERSION
// =============================================================================

/// Parse a snake_case string into a `ChallengeType` enum variant.
///
/// Returns `None` if the string does not match any known variant.
fn parse_challenge_type(s: &str) -> Option<ChallengeType> {
    match s {
        "insufficient_evidence" => Some(ChallengeType::InsufficientEvidence),
        "outdated_evidence" => Some(ChallengeType::OutdatedEvidence),
        "flawed_methodology" => Some(ChallengeType::FlawedMethodology),
        "contradicting_evidence" => Some(ChallengeType::ContradictingEvidence),
        "factual_error" => Some(ChallengeType::FactualError),
        _ => None,
    }
}

/// Format a `ChallengeType` as a snake_case string for API responses.
fn format_challenge_type(ct: ChallengeType) -> String {
    match ct {
        ChallengeType::InsufficientEvidence => "insufficient_evidence".to_string(),
        ChallengeType::OutdatedEvidence => "outdated_evidence".to_string(),
        ChallengeType::FlawedMethodology => "flawed_methodology".to_string(),
        ChallengeType::ContradictingEvidence => "contradicting_evidence".to_string(),
        ChallengeType::FactualError => "factual_error".to_string(),
    }
}

// =============================================================================
// HANDLERS
// =============================================================================

/// Submit a challenge against a claim
///
/// POST /api/v1/claims/:id/challenge
///
/// Requires a bearer token with `claims:write` (the MCP twin's scope). The
/// challenger is the authenticated principal; a body `challenger_id` naming
/// anyone else is refused.
///
/// # Whose row it is (operator ruling R-CH1, migration 168)
///
/// One transaction stamped with the caller's viewer. Before the INSERT,
/// `ChallengeRepository::admission_of` reads, on that transaction and with the
/// functions the INSERT's triggers use, where the row would land:
///
/// * the caller writes the claim's group (an INSIDER): the row inherits the
///   claim's tenancy, as before;
/// * a PUBLIC claim the caller cannot write (an OUTSIDER): the row is owned by
///   the caller's own write group, public, and never follows the claim;
/// * a NON-public claim the caller can read but not write, or an outsider with
///   no write group of its own: 403, nothing written.
///
/// A claim the caller cannot read answers exactly as a nonexistent claim id
/// (ruling R-CH1b): the same 404 and body, decided by the same one read, so
/// the route is no existence oracle for private claims. The INSERT never gets
/// to discover a missing claim (its foreign-key error would differ).
///
/// # Errors
///
/// - 400 Bad Request: Invalid challenge type or empty / oversized explanation
/// - 401 Unauthorized: Missing or invalid bearer token (middleware)
/// - 403 Forbidden: no `claims:write`, a `challenger_id` that is not the
///   caller, an elevated (read-only) request, or no authority to challenge a
///   claim the caller can read
/// - 404 Not Found: the claim does not exist or the caller cannot read it
/// - 409 Conflict (`duplicate_challenge`): the caller's own challenge with this
///   type and explanation is still open on the claim; `details.challenge_id`
///   names it; or (`claim_sealed`) the claim is sealed and the caller holds no
///   key of its group
/// - 201 Created: Challenge submitted successfully
pub async fn submit_challenge(
    #[cfg(feature = "db")] ViewerExtractor(viewer): ViewerExtractor,
    #[cfg(feature = "db")] auth_ctx: Option<
        axum::Extension<crate::middleware::bearer::AuthContext>,
    >,
    State(state): State<AppState>,
    Path(claim_id): Path<Uuid>,
    Json(request): Json<SubmitChallengeRequest>,
) -> Result<(StatusCode, Json<ChallengeResponse>), ApiError> {
    // 1. Validate challenge_type is a known variant
    // Named with leading underscore in the db path where it's used only for validation.
    #[cfg(feature = "db")]
    let _challenge_type =
        parse_challenge_type(&request.challenge_type).ok_or_else(|| ApiError::ValidationError {
            field: "challenge_type".to_string(),
            reason: format!(
                "Unknown challenge type '{}'. Valid types: insufficient_evidence, \
                 outdated_evidence, flawed_methodology, contradicting_evidence, factual_error",
                request.challenge_type
            ),
        })?;
    #[cfg(not(feature = "db"))]
    let challenge_type =
        parse_challenge_type(&request.challenge_type).ok_or_else(|| ApiError::ValidationError {
            field: "challenge_type".to_string(),
            reason: format!(
                "Unknown challenge type '{}'. Valid types: insufficient_evidence, \
                 outdated_evidence, flawed_methodology, contradicting_evidence, factual_error",
                request.challenge_type
            ),
        })?;

    // 2. Validate explanation is not empty
    if request.explanation.trim().is_empty() {
        return Err(ApiError::ValidationError {
            field: "explanation".to_string(),
            reason: "Explanation cannot be empty".to_string(),
        });
    }

    // 3. Validate explanation length (DoS prevention)
    if request.explanation.len() > MAX_EXPLANATION_LENGTH {
        return Err(ApiError::ValidationError {
            field: "explanation".to_string(),
            reason: format!(
                "Explanation too long: {} bytes, maximum is {} bytes",
                request.explanation.len(),
                MAX_EXPLANATION_LENGTH
            ),
        });
    }

    // 4. Create and submit the challenge
    //
    // When `db` feature is enabled, persist to PostgreSQL via ChallengeRepository.
    // Otherwise, use the in-memory ChallengeService.
    #[cfg(feature = "db")]
    let response = {
        use epigraph_db::repos::challenge::ChallengeAdmission;

        // 4a. Who is asking. Nothing here depends on the claim, so none of it
        //     distinguishes a private claim from a missing one.
        let auth = auth_ctx
            .ok_or(ApiError::Unauthorized {
                reason: "challenge requires authentication".into(),
            })?
            .0;
        crate::middleware::scopes::check_scopes(&auth, &["claims:write"])?;
        let Some(caller) = viewer.principal() else {
            return Err(ApiError::Forbidden {
                reason: "a challenge needs an authenticated challenger".to_string(),
            });
        };
        if request.challenger_id.is_some_and(|named| named != caller) {
            return Err(ApiError::Forbidden {
                reason: "challenger_id must be the authenticated caller's own agent id, or \
                         omitted"
                    .to_string(),
            });
        }

        // 4b. ONE transaction stamped with the caller's viewer, and where the
        //     row would land, read on it (R-CH1). An unreadable claim is the
        //     same 404 as a missing one (R-CH1b).
        let mut tx = state.write_as(&viewer, "submit_challenge").await?;
        let admission = epigraph_db::ChallengeRepository::admission_of(&mut *tx, &viewer, claim_id)
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("Failed to read the challenged claim: {e}"),
            })?
            .ok_or_else(|| ApiError::NotFound {
                entity: "Claim".to_string(),
                id: claim_id.to_string(),
            })?;
        match admission {
            ChallengeAdmission::Insider | ChallengeAdmission::Outsider { .. } => {}
            ChallengeAdmission::NotWriter => {
                return Err(ApiError::Forbidden {
                    reason: "this claim is not public and the caller cannot write its group, \
                             so it cannot challenge it; nothing was written"
                        .to_string(),
                })
            }
            ChallengeAdmission::NoWriterGroup => {
                return Err(ApiError::Forbidden {
                    reason: "a challenge from outside the claim's group is owned by the \
                             challenger's own personal (or operator's) group, and the caller \
                             can write neither; nothing was written"
                        .to_string(),
                })
            }
        }

        // A sealed claim is challenged only by someone who can open it. A seal in
        // flight is waited for here, and none can commit before this transaction
        // ends.
        epigraph_db::refuse_challenge_of_unopened_conn(&mut tx, claim_id, caller).await?;

        // 4c. The caller's own open challenge, word for word, is not filed twice.
        if let Some(existing) = epigraph_db::ChallengeRepository::open_duplicate_of(
            &mut tx,
            &viewer,
            claim_id,
            caller,
            &request.challenge_type,
            &request.explanation,
        )
        .await?
        {
            return Err(ApiError::refused_with(
                crate::errors::RefusalStatus::Conflict,
                "duplicate_challenge",
                format!(
                    "the caller already has an open challenge on claim {claim_id} with this \
                     type and explanation: {existing}; nothing was written"
                ),
                serde_json::json!({ "claim_id": claim_id, "challenge_id": existing }),
            ));
        }

        let challenge_id = epigraph_db::ChallengeRepository::create(
            &mut *tx,
            claim_id,
            Some(caller),
            &request.challenge_type,
            &request.explanation,
        )
        .await
        .map_err(|e| {
            if crate::errors::db_is_insufficient_privilege(&e) {
                tracing::warn!(
                    target: "tenancy.scoped_write",
                    handler = "submit_challenge",
                    claim = %claim_id,
                    error = %e,
                    "the database refused the challenge after the admission read admitted it"
                );
                crate::errors::write_refused("challenge")
            } else {
                ApiError::InternalError {
                    message: format!("Failed to persist challenge: {e}"),
                }
            }
        })?;

        // The event rides the challenge's fate, SAVEPOINT-wrapped so a refused
        // event cannot abort the challenge (the MCP twin's construction).
        epigraph_db::EventRepository::publish_or_log_conn(
            &mut tx,
            "claim.challenged",
            Some(caller),
            &serde_json::json!({
                "challenge_id": challenge_id,
                "claim_id": claim_id,
                "challenge_type": request.challenge_type,
            }),
        )
        .await;

        tx.commit().await.map_err(|e| ApiError::DatabaseError {
            message: format!("Failed to commit the challenge: {e}"),
        })?;

        ChallengeResponse {
            id: challenge_id,
            claim_id,
            challenger_id: caller,
            challenge_type: request.challenge_type.clone(),
            explanation: request.explanation.clone(),
            state: "pending".to_string(),
            created_at: Utc::now(),
            resolved_at: None,
            resolved_by: None,
            via_parent: None,
            resolutions: Vec::new(),
        }
    };

    #[cfg(not(feature = "db"))]
    let response = {
        let challenger_id = request
            .challenger_id
            .ok_or_else(|| ApiError::ValidationError {
                field: "challenger_id".to_string(),
                reason: "challenger_id is required".to_string(),
            })?;
        let challenge = Challenge::new(
            ClaimId::from_uuid(claim_id),
            AgentId::from_uuid(challenger_id),
            challenge_type,
            request.explanation,
        );

        let _challenge_id =
            state
                .challenge_service
                .submit(challenge.clone())
                .map_err(|e| match e {
                    epigraph_core::challenge::ChallengeError::Duplicate { claim_id: cid } => {
                        ApiError::BadRequest {
                            message: format!(
                                "A pending challenge already exists for claim {} by this agent",
                                Uuid::from(cid)
                            ),
                        }
                    }
                    other => ApiError::InternalError {
                        message: format!("Failed to submit challenge: {other}"),
                    },
                })?;

        // Publish ClaimChallenged event (fire-and-forget)
        let _ = state
            .event_bus
            .publish(EpiGraphEvent::ClaimChallenged {
                claim_id: ClaimId::from_uuid(claim_id),
                challenger_id: AgentId::from_uuid(challenger_id),
                challenge_id: epigraph_events::events::ChallengeId::from_uuid(
                    challenge.id.as_uuid(),
                ),
            })
            .await;

        ChallengeResponse::from(challenge)
    };

    Ok((StatusCode::CREATED, Json(response)))
}

/// List all challenges for a specific claim
///
/// GET /api/v1/claims/:id/challenges
///
/// Requires a Bearer token. This doc used to argue the opposite — that
/// transparency is a core epistemic principle, so anyone may see what
/// challenges have been raised against a claim — and PR-03 moved the route
/// onto the `protected` router anyway. The principle survives, its scope
/// changed: transparency is owed to participants in the corpus, not to the
/// unauthenticated internet, because `challenges.explanation` quotes the claim
/// it disputes and so leaks content the reader may not be entitled to.
///
/// The `Viewer` predicate is now applied: this handler takes a
/// `ViewerExtractor` and calls `ChallengeRepository::list_for_claim`, whose SQL
/// carries `/* {VISIBILITY:challenges} */`. The token requirement is no longer
/// the whole control.
///
/// `?include_parents=true` appends the open challenges on the claim's
/// in-force `decomposes_to` parents, each tagged `via_parent`
/// (`ChallengeRepository::list_open_for_parents`, viewer-spliced like the
/// claim's own list). Without it the response is unchanged.
///
/// # Errors
///
/// Returns 200 OK with an empty list if no challenges exist for the claim.
pub async fn list_challenges(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(claim_id): Path<Uuid>,
    Query(query): Query<ListChallengesQuery>,
) -> Result<Json<ListChallengesResponse>, ApiError> {
    #[cfg(feature = "db")]
    let challenge_responses = {
        let mut read = state.read_as(&viewer).await.map_err(|e| {
            tracing::error!(
                target: "tenancy.scoped_read",
                error = %e,
                handler = "list_challenges",
                "could not acquire a viewer-stamped connection"
            );
            ApiError::InternalError {
                message: "Failed to acquire a scoped connection".to_string(),
            }
        })?;

        let rows = epigraph_db::ChallengeRepository::list_for_claim(&mut *read, &viewer, claim_id)
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("Failed to list challenges: {e}"),
            })?;
        let parent_rows = if query.include_parents {
            epigraph_db::ChallengeRepository::list_open_for_parents(&mut *read, &viewer, claim_id)
                .await
                .map_err(|e| ApiError::InternalError {
                    message: format!("Failed to list parent challenges: {e}"),
                })?
        } else {
            Vec::new()
        };
        let ids: Vec<Uuid> = rows
            .iter()
            .chain(parent_rows.iter().map(|(r, _)| r))
            .map(|r| r.id)
            .collect();
        let resolutions =
            epigraph_db::ResolutionRepository::for_challenges(&mut read, &viewer, &ids)
                .await
                .map_err(|e| ApiError::InternalError {
                    message: format!("Failed to read the challenges' resolutions: {e}"),
                })?;
        let response = |r: epigraph_db::ChallengeRow, via_parent: Option<Uuid>| ChallengeResponse {
            resolutions: resolutions
                .iter()
                .filter(|v| v.challenge_id == r.id || v.filed_challenge_ids.contains(&r.id))
                .cloned()
                .collect(),
            id: r.id,
            claim_id: r.claim_id,
            challenger_id: r.challenger_id.unwrap_or(Uuid::nil()),
            challenge_type: r.challenge_type,
            explanation: r.explanation,
            state: r.state,
            created_at: r.created_at,
            resolved_at: r.resolved_at,
            resolved_by: r.resolved_by,
            via_parent,
        };
        rows.into_iter()
            .map(|r| response(r, None))
            .chain(
                parent_rows
                    .into_iter()
                    .map(|(r, parent)| response(r, Some(parent))),
            )
            .collect::<Vec<_>>()
    };

    #[cfg(not(feature = "db"))]
    let challenge_responses = {
        // The viewer is still REQUIRED to reach this handler — `ViewerExtractor`
        // enforces the same two 401 branches in both builds — but there is no
        // visibility predicate to apply to `challenge_service`, which is an
        // in-memory store with no tenancy columns. Bind it away explicitly
        // rather than renaming the parameter `_viewer`, so the `db` arm below
        // keeps the name it actually filters on. The in-memory store has no
        // decomposition edges, so `include_parents` adds nothing here.
        let _ = &viewer;
        let _ = query.include_parents;
        let challenges = state
            .challenge_service
            .list_by_claim(ClaimId::from_uuid(claim_id));
        challenges
            .into_iter()
            .map(ChallengeResponse::from)
            .collect::<Vec<_>>()
    };

    let total = challenge_responses.len();
    Ok(Json(ListChallengesResponse {
        challenges: challenge_responses,
        total,
    }))
}

// =============================================================================
// RESOLUTION (operator rulings R-3, R-13, R-14, R-CH1b)
// =============================================================================

/// The resolution statuses a writer of the challenged claim's group sets.
/// `withdrawn` is the challenger's own act and `pending` is no resolution, so
/// neither is accepted here; migration 168's definer refuses them as well.
pub const RESOLUTION_STATES: &[&str] = &["under_review", "accepted", "rejected"];

/// Request body for `POST /api/v1/challenges/:id/resolve`.
///
/// There is no resolver field, and an unknown field is refused: the resolver
/// is always the authenticated caller (ruling R-13).
#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ResolveChallengeRequest {
    /// `under_review`, `accepted` or `rejected`.
    pub state: String,
    /// Optional JSON recording the resolution (e.g. the reason).
    #[serde(default)]
    pub resolution_details: Option<serde_json::Value>,
    /// The reasons for the decision: the text and the reasoning of the
    /// resolution claim. Absent: `resolution_details.reason`, when it is text.
    #[serde(default)]
    pub reasoning: Option<String>,
    /// What the resolver relied on, kept as the claim's evidence. Absent:
    /// `The challenge weighed: <id>.`, with the challenge's id.
    #[serde(default)]
    pub evidence: Option<String>,
}

/// Response for a resolved challenge.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ChallengeResolutionResponse {
    pub challenge_id: Uuid,
    pub claim_id: Uuid,
    pub state: String,
    pub resolved_by: Option<Uuid>,
    pub resolved_at: Option<DateTime<Utc>>,
    pub resolution_details: Option<serde_json::Value>,
    /// The claim this resolution wrote. Absent for `under_review`, which is no
    /// decision, and for a withdrawal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_claim_id: Option<Uuid>,
    /// The earlier resolution claims it challenges: the one in force first,
    /// then every undecided one. Present only when the challenge was already
    /// resolved: that answer then stands, and `state` still shows it, until the
    /// challenge on it is settled.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub challenges_resolution_ids: Vec<Uuid>,
    /// The challenge filed on each of them, in the same order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub filed_challenge_ids: Vec<Uuid>,
}

/// The SQLSTATE of a database error.
#[cfg(feature = "db")]
fn sqlstate(e: &epigraph_db::DbError) -> Option<String> {
    e.unclassified_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .map(std::borrow::Cow::into_owned)
}

/// Set the resolution status of a challenge
///
/// POST /api/v1/challenges/:id/resolve
///
/// The HTTP twin of the MCP `resolve_challenge` tool. Requires `claims:write`.
/// `accepted` and `rejected` write a resolution CLAIM, authored by the caller
/// (`docs/architecture/resolutions-are-claims.md`); on a challenge that has one
/// already, the new claim challenges it and the first answer stands until that
/// challenge is settled. One transaction stamped with the caller's viewer
/// calls migration 471's definers and, through them, migration 168's
/// `epigraph_resolve_challenge`, which:
///
/// * admits only a writer of the CHALLENGED CLAIM's owning group (ruling R-3):
///   the challenger itself (an outsider owns its row, R-CH1), a stranger and a
///   reader member are refused; the challenger's text and ownership are never
///   touched;
/// * records the caller as `resolved_by` (the session principal; the body has
///   no resolver field and refuses unknown ones, ruling R-13) and appends one
///   `security_events` row naming it;
/// * resolves `pending` -> `accepted` / `rejected` directly, and lets the owner
///   resolve a settled challenge again (ruling R-14), each act audited;
/// * refuses a challenge its challenger withdrew;
/// * answers a challenge on a claim the caller cannot read exactly as a
///   nonexistent id (ruling R-CH1b): the same 404 and body.
///
/// # Errors
///
/// - 400: `state` is not `under_review`, `accepted` or `rejected` (checked
///   before any lookup, so it says nothing about the id)
/// - 401: missing or invalid bearer token (middleware)
/// - 403: no `claims:write`, an elevated (read-only) request, or a caller that
///   does not write the challenged claim's owning group
/// - 404: the challenge does not exist or the caller cannot read its claim
/// - 409: the challenger withdrew the challenge, or `under_review` on a
///   challenge that has a resolution claim
/// - 422: a body field other than `state`, `resolution_details`, `reasoning`
///   and `evidence`
#[cfg(feature = "db")]
pub async fn resolve_challenge(
    ViewerExtractor(viewer): ViewerExtractor,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    State(state): State<AppState>,
    Path(challenge_id): Path<Uuid>,
    Json(request): Json<ResolveChallengeRequest>,
) -> Result<Json<ChallengeResolutionResponse>, ApiError> {
    // Nothing before the definer call depends on the challenge, so none of it
    // distinguishes a hidden challenge from a missing one.
    let auth = auth_ctx
        .ok_or(ApiError::Unauthorized {
            reason: "resolving a challenge requires authentication".into(),
        })?
        .0;
    crate::middleware::scopes::check_scopes(&auth, &["claims:write"])?;
    let Some(resolver) = viewer.principal() else {
        return Err(ApiError::Forbidden {
            reason: "resolving a challenge needs an authenticated resolver".to_string(),
        });
    };
    if !RESOLUTION_STATES.contains(&request.state.as_str()) {
        let hint = if request.state == "withdrawn" {
            " (withdrawal is the challenger's own act, not a resolution)"
        } else {
            ""
        };
        return Err(ApiError::ValidationError {
            field: "state".to_string(),
            reason: format!(
                "'{}' is not a resolution status; valid: {}{hint}",
                request.state,
                RESOLUTION_STATES.join(", ")
            ),
        });
    }

    let not_found = || ApiError::NotFound {
        entity: "Challenge".to_string(),
        id: challenge_id.to_string(),
    };
    let mut tx = state.write_as(&viewer, "resolve_challenge").await?;
    let resolved = epigraph_service::resolutions::set_challenge_status(
        &mut tx,
        &viewer,
        state.edge_signing_key(),
        resolver,
        challenge_id,
        epigraph_service::resolutions::Decision {
            verdict: &request.state,
            reasoning: request.reasoning.as_deref(),
            evidence: request.evidence.as_deref(),
            details: request.resolution_details.as_ref(),
        },
    )
    .await
    .map_err(|e| match sqlstate(&e).as_deref() {
        // A coded refusal, in its own words: migration 471's, or one of the
        // claim write's (an unbound or role writer).
        _ if matches!(e, epigraph_db::DbError::Refused { .. })
            || e.is_write_authority_refusal() =>
        {
            ApiError::from(e)
        }
        _ if e.is_deadlock() => ApiError::Conflict {
            reason: epigraph_db::DEADLOCK_RETRY.to_string(),
        },
        // CR02: missing OR unreadable, one answer (R-CH1b).
        Some("P0002") => not_found(),
        // CR03 (not a writer of the claim's group); CR01 / CR05 cannot reach
        // here past the principal check and `write_as`'s elevation refusal.
        Some("42501") => ApiError::Forbidden {
            reason: "only a writer of the challenged claim's owning group sets a challenge's \
                     resolution status (the challenger may only withdraw its own challenge); \
                     nothing was written"
                .to_string(),
        },
        Some("55000") => ApiError::Conflict {
            reason: "the challenger withdrew this challenge; a withdrawn challenge takes no \
                     resolution status; nothing was written"
                .to_string(),
        },
        Some("22023") => ApiError::ValidationError {
            field: "state".to_string(),
            reason: format!("'{}' is not a resolution status", request.state),
        },
        _ => ApiError::InternalError {
            message: format!("Failed to resolve the challenge: {e}"),
        },
    })?;
    // The caller wrote the row, so it reads it: it can read the claim (CR02
    // passed) and the row-security read follows the claim (168 section 6).
    let row = epigraph_db::ChallengeRepository::get(&mut *tx, &viewer, challenge_id)
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("Failed to read the resolved challenge: {e}"),
        })?
        .ok_or_else(not_found)?;
    tx.commit().await.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit the resolution: {e}"),
    })?;
    Ok(Json(ChallengeResolutionResponse {
        challenge_id: row.id,
        claim_id: row.claim_id,
        state: row.state,
        resolved_by: row.resolved_by,
        resolved_at: row.resolved_at,
        resolution_details: row.resolution_details,
        resolution_claim_id: resolved.as_ref().map(|r| r.resolution_claim_id),
        challenges_resolution_ids: resolved
            .as_ref()
            .map(|r| r.challenges_resolution_ids.clone())
            .unwrap_or_default(),
        filed_challenge_ids: resolved.map(|r| r.filed_challenge_ids).unwrap_or_default(),
    }))
}

// =============================================================================
// WITHDRAWAL (migration 170's withdrawal rule)
// =============================================================================

/// The refusal for a caller that did not file the challenge.
#[cfg(feature = "db")]
const WITHDRAW_NOT_CHALLENGER: &str = "only the challenger withdraws its own challenge; \
     nothing was written";

/// The refusal for a challenge the claim's owner has already settled.
#[cfg(feature = "db")]
const WITHDRAW_SETTLED: &str = "this challenge is settled (accepted or rejected) and its \
     verdict stands; only a pending or under_review challenge is withdrawn; nothing was written";

/// Withdraw a challenge the caller filed
///
/// POST /api/v1/challenges/:id/withdraw
///
/// The HTTP twin of the MCP `withdraw_challenge` tool. Requires `claims:write`
/// (the scope that files a challenge); takes no body. One transaction stamped
/// with the caller's viewer reads the challenge through the viewer, then sets
/// `state = 'withdrawn'` by plain UPDATE (`ChallengeRepository::
/// withdraw_as_challenger`), the one change of a challenge's resolution columns
/// migration 170's guard leaves an application session:
///
/// * only the CHALLENGER withdraws (`challenger_id` is the caller); another
///   writer of the row's group, the claim's owner included, is refused;
/// * only a `pending` or `under_review` challenge is withdrawn; a settled
///   (`accepted` / `rejected`) one keeps its verdict;
/// * `resolved_by`, `resolved_at` and `resolution_details` are unchanged;
/// * withdrawing a challenge the caller already withdrew changes nothing and
///   answers 200;
/// * a challenge the caller cannot read (its claim is hidden from it) answers
///   exactly as a nonexistent id: the same 404 and body.
///
/// The challenger and state checks are made by name before the UPDATE; 170's
/// guard makes them again against the session principal.
///
/// # Errors
///
/// - 401: missing or invalid bearer token (middleware)
/// - 403: no `claims:write`, an elevated (read-only) request, a caller that is
///   not the challenger, or a challenger that no longer writes the
///   challenge's owning group
/// - 404: the challenge does not exist or the caller cannot read it
/// - 409: the challenge is settled
#[cfg(feature = "db")]
pub async fn withdraw_challenge(
    ViewerExtractor(viewer): ViewerExtractor,
    crate::middleware::bearer::RequireScopeWrite(_auth): crate::middleware::bearer::RequireScopeWrite,
    State(state): State<AppState>,
    Path(challenge_id): Path<Uuid>,
) -> Result<Json<ChallengeResolutionResponse>, ApiError> {
    use epigraph_db::repos::challenge::ChallengeWithdrawal;

    // Nothing before the read depends on the challenge, so none of it tells a
    // hidden challenge from a missing one.
    let Some(caller) = viewer.principal() else {
        return Err(ApiError::Forbidden {
            reason: "withdrawing a challenge needs an authenticated challenger".to_string(),
        });
    };

    let not_found = || ApiError::NotFound {
        entity: "Challenge".to_string(),
        id: challenge_id.to_string(),
    };
    let forbidden = |reason: &str| ApiError::Forbidden {
        reason: reason.to_string(),
    };
    let mut tx = state.write_as(&viewer, "withdraw_challenge").await?;
    // One read decides "not found" for a missing id and for a challenge whose
    // claim the caller cannot read alike.
    let row = epigraph_db::ChallengeRepository::get(&mut *tx, &viewer, challenge_id)
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("Failed to read the challenge: {e}"),
        })?
        .ok_or_else(not_found)?;
    match ChallengeWithdrawal::decide(row.challenger_id, &row.state, caller) {
        ChallengeWithdrawal::NotChallenger => return Err(forbidden(WITHDRAW_NOT_CHALLENGER)),
        ChallengeWithdrawal::Settled => {
            return Err(ApiError::Conflict {
                reason: WITHDRAW_SETTLED.to_string(),
            })
        }
        ChallengeWithdrawal::AlreadyWithdrawn => {}
        ChallengeWithdrawal::Withdraw => {
            let withdrawn = epigraph_db::ChallengeRepository::withdraw_as_challenger(
                &mut tx,
                &viewer,
                challenge_id,
            )
            .await
            .map_err(|e| match sqlstate(&e).as_deref() {
                // RSV09: a conflict's challenge, in its own words.
                _ if matches!(e, epigraph_db::DbError::Refused { .. }) => ApiError::from(e),
                _ if e.is_deadlock() => ApiError::Conflict {
                    reason: epigraph_db::DEADLOCK_RETRY.to_string(),
                },
                // 170's guard (CR07): the session principal is not the
                // challenger, or the row is no longer unresolved.
                Some("42501") => forbidden(WITHDRAW_NOT_CHALLENGER),
                _ => ApiError::InternalError {
                    message: format!("Failed to withdraw the challenge: {e}"),
                },
            })?;
            if !withdrawn {
                // Readable, the caller's own, unresolved when read, and no row
                // matched: the challenger no longer writes the row's owning
                // group, or the claim's owner settled it in between.
                return Err(forbidden(
                    "the challenge was not withdrawn: either the challenger no longer writes \
                     the challenge's owning group, or it was settled meanwhile; nothing was \
                     written",
                ));
            }
        }
    }
    let row = epigraph_db::ChallengeRepository::get(&mut *tx, &viewer, challenge_id)
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("Failed to read the withdrawn challenge: {e}"),
        })?
        .ok_or_else(not_found)?;
    tx.commit().await.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit the withdrawal: {e}"),
    })?;
    Ok(Json(ChallengeResolutionResponse {
        challenge_id: row.id,
        claim_id: row.claim_id,
        state: row.state,
        resolved_by: row.resolved_by,
        resolved_at: row.resolved_at,
        resolution_details: row.resolution_details,
        resolution_claim_id: None,
        challenges_resolution_ids: Vec::new(),
        filed_challenge_ids: Vec::new(),
    }))
}

// =============================================================================
// TESTS
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use epigraph_core::{AgentId, ClaimId};

    // ---- Unit tests (no DB needed) ----

    #[test]
    fn test_parse_challenge_type_valid() {
        assert!(parse_challenge_type("insufficient_evidence").is_some());
        assert!(parse_challenge_type("outdated_evidence").is_some());
        assert!(parse_challenge_type("flawed_methodology").is_some());
        assert!(parse_challenge_type("contradicting_evidence").is_some());
        assert!(parse_challenge_type("factual_error").is_some());
    }

    #[test]
    fn test_parse_challenge_type_invalid() {
        assert!(parse_challenge_type("invalid_type").is_none());
        assert!(parse_challenge_type("").is_none());
    }

    #[test]
    fn test_challenge_response_from_domain() {
        let challenge = Challenge::new(
            ClaimId::from_uuid(Uuid::new_v4()),
            AgentId::from_uuid(Uuid::new_v4()),
            ChallengeType::InsufficientEvidence,
            "Not enough data",
        );
        let response = ChallengeResponse::from(challenge);
        assert_eq!(response.challenge_type, "insufficient_evidence");
        assert_eq!(response.state, "pending");
    }

    // ---- Handler integration tests (need AppState without DB) ----

    // not(db) arm only. CI builds AND runs these: `lint-features`, step
    // "No-db lib-test build check" (`cargo test -p epigraph-api
    // --no-default-features --lib`). A bare test router has no bearer
    // middleware, so routes that read an `AuthContext` get the one it would
    // install via `crate::middleware::bearer::test_auth_with_scopes`; the
    // tests asserting a 401 go through `create_router` with no credential.
    #[cfg(not(feature = "db"))]
    mod handler_tests {
        use super::super::*;
        use crate::middleware::bearer::test_auth_with_scopes;
        use crate::state::ApiConfig;
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use axum::routing::{get, post};
        use axum::Router;
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        /// Create a test router with challenge endpoints (no auth middleware for unit tests)
        fn test_router() -> Router {
            let state = AppState::new(ApiConfig {
                require_packet_signatures: false,
                ..ApiConfig::default()
            });

            Router::new()
                .route("/api/v1/claims/:id/challenge", post(submit_challenge))
                .route("/api/v1/claims/:id/challenges", get(list_challenges))
                .layer(axum::Extension(test_auth_with_scopes(&[
                    "claims:read",
                    "claims:write",
                ])))
                .with_state(state)
        }

        /// Helper to parse JSON response body
        async fn parse_body<T: serde::de::DeserializeOwned>(
            response: axum::http::Response<Body>,
        ) -> T {
            let body = response.into_body().collect().await.unwrap().to_bytes();
            serde_json::from_slice(&body).unwrap()
        }

        #[tokio::test]
        async fn test_submit_challenge_valid() {
            let router = test_router();
            let claim_id = Uuid::new_v4();

            let body = serde_json::json!({
                "challenger_id": Uuid::new_v4(),
                "challenge_type": "insufficient_evidence",
                "explanation": "The claim lacks sufficient peer-reviewed evidence."
            });

            let request = Request::builder()
                .method("POST")
                .uri(format!("/api/v1/claims/{claim_id}/challenge"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::CREATED);

            let challenge: ChallengeResponse = parse_body(response).await;
            assert_eq!(challenge.claim_id, claim_id);
            assert_eq!(challenge.challenge_type, "insufficient_evidence");
            assert_eq!(challenge.state, "pending");
            assert_eq!(
                challenge.explanation,
                "The claim lacks sufficient peer-reviewed evidence."
            );
        }

        #[tokio::test]
        async fn test_submit_challenge_invalid_type() {
            let router = test_router();
            let claim_id = Uuid::new_v4();

            let body = serde_json::json!({
                "challenger_id": Uuid::new_v4(),
                "challenge_type": "invalid_type",
                "explanation": "Some explanation."
            });

            let request = Request::builder()
                .method("POST")
                .uri(format!("/api/v1/claims/{claim_id}/challenge"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }

        #[tokio::test]
        async fn test_submit_challenge_empty_explanation() {
            let router = test_router();
            let claim_id = Uuid::new_v4();

            let body = serde_json::json!({
                "challenger_id": Uuid::new_v4(),
                "challenge_type": "factual_error",
                "explanation": ""
            });

            let request = Request::builder()
                .method("POST")
                .uri(format!("/api/v1/claims/{claim_id}/challenge"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }

        #[tokio::test]
        async fn test_submit_challenge_whitespace_only_explanation() {
            let router = test_router();
            let claim_id = Uuid::new_v4();

            let body = serde_json::json!({
                "challenger_id": Uuid::new_v4(),
                "challenge_type": "factual_error",
                "explanation": "   \n\t  "
            });

            let request = Request::builder()
                .method("POST")
                .uri(format!("/api/v1/claims/{claim_id}/challenge"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }

        #[tokio::test]
        async fn test_submit_challenge_explanation_too_long() {
            let router = test_router();
            let claim_id = Uuid::new_v4();
            let long_explanation = "x".repeat(MAX_EXPLANATION_LENGTH + 1);

            let body = serde_json::json!({
                "challenger_id": Uuid::new_v4(),
                "challenge_type": "flawed_methodology",
                "explanation": long_explanation
            });

            let request = Request::builder()
                .method("POST")
                .uri(format!("/api/v1/claims/{claim_id}/challenge"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }

        #[tokio::test]
        async fn test_list_challenges_empty() {
            let router = test_router();
            let claim_id = Uuid::new_v4();

            let request = Request::builder()
                .method("GET")
                .uri(format!("/api/v1/claims/{claim_id}/challenges"))
                .body(Body::empty())
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);

            let list: ListChallengesResponse = parse_body(response).await;
            assert_eq!(list.total, 0);
            assert!(list.challenges.is_empty());
        }

        #[tokio::test]
        async fn test_list_challenges_after_submission() {
            // Use shared state so both requests see the same ChallengeService
            let state = AppState::new(ApiConfig {
                require_packet_signatures: false,
                ..ApiConfig::default()
            });

            let claim_id = Uuid::new_v4();
            let challenger_id = Uuid::new_v4();

            // Submit a challenge directly to the service
            let challenge = Challenge::new(
                ClaimId::from_uuid(claim_id),
                AgentId::from_uuid(challenger_id),
                ChallengeType::FactualError,
                "The earth is not flat.",
            );
            state.challenge_service.submit(challenge).unwrap();

            // Build router with the same state
            let router = Router::new()
                .route("/api/v1/claims/:id/challenges", get(list_challenges))
                .layer(axum::Extension(test_auth_with_scopes(&["claims:read"])))
                .with_state(state);

            let request = Request::builder()
                .method("GET")
                .uri(format!("/api/v1/claims/{claim_id}/challenges"))
                .body(Body::empty())
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);

            let list: ListChallengesResponse = parse_body(response).await;
            assert_eq!(list.total, 1);
            assert_eq!(list.challenges[0].claim_id, claim_id);
            assert_eq!(list.challenges[0].challenger_id, challenger_id);
            assert_eq!(list.challenges[0].challenge_type, "factual_error");
            assert_eq!(list.challenges[0].state, "pending");
        }

        #[tokio::test]
        async fn test_duplicate_challenge_rejected() {
            let state = AppState::new(ApiConfig {
                require_packet_signatures: false,
                ..ApiConfig::default()
            });

            let claim_id = Uuid::new_v4();
            let challenger_id = Uuid::new_v4();

            let router = Router::new()
                .route("/api/v1/claims/:id/challenge", post(submit_challenge))
                .with_state(state);

            let body = serde_json::json!({
                "challenger_id": challenger_id,
                "challenge_type": "insufficient_evidence",
                "explanation": "First challenge."
            });
            let body_str = serde_json::to_string(&body).unwrap();

            // First submission should succeed
            let request = Request::builder()
                .method("POST")
                .uri(format!("/api/v1/claims/{claim_id}/challenge"))
                .header("content-type", "application/json")
                .body(Body::from(body_str.clone()))
                .unwrap();

            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::CREATED);

            // Second submission with same agent + claim should fail (duplicate)
            let body2 = serde_json::json!({
                "challenger_id": challenger_id,
                "challenge_type": "factual_error",
                "explanation": "Second challenge attempt."
            });

            let request2 = Request::builder()
                .method("POST")
                .uri(format!("/api/v1/claims/{claim_id}/challenge"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&body2).unwrap()))
                .unwrap();

            let response2 = router.oneshot(request2).await.unwrap();
            assert_eq!(response2.status(), StatusCode::BAD_REQUEST);
        }

        #[tokio::test]
        async fn test_all_challenge_types_accepted() {
            let valid_types = [
                "insufficient_evidence",
                "outdated_evidence",
                "flawed_methodology",
                "contradicting_evidence",
                "factual_error",
            ];

            for challenge_type in valid_types {
                let state = AppState::new(ApiConfig {
                    require_packet_signatures: false,
                    ..ApiConfig::default()
                });

                let router = Router::new()
                    .route("/api/v1/claims/:id/challenge", post(submit_challenge))
                    .with_state(state);

                let claim_id = Uuid::new_v4();
                let body = serde_json::json!({
                    "challenger_id": Uuid::new_v4(),
                    "challenge_type": challenge_type,
                    "explanation": format!("Testing {challenge_type} challenge type.")
                });

                let request = Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/claims/{claim_id}/challenge"))
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_string(&body).unwrap()))
                    .unwrap();

                let response = router.oneshot(request).await.unwrap();
                assert_eq!(
                    response.status(),
                    StatusCode::CREATED,
                    "Challenge type '{challenge_type}' should be accepted"
                );

                let challenge: ChallengeResponse = parse_body(response).await;
                assert_eq!(challenge.challenge_type, challenge_type);
            }
        }
        // ================================================================
        // Integration tests using the full create_router (with middleware)
        // ================================================================

        /// Helper: build a challenge JSON body
        fn challenge_body(challenger_id: Uuid, challenge_type: &str, explanation: &str) -> String {
            serde_json::to_string(&serde_json::json!({
                "challenger_id": challenger_id,
                "challenge_type": challenge_type,
                "explanation": explanation,
            }))
            .unwrap()
        }

        #[tokio::test]
        async fn test_submit_challenge_without_signature_returns_401() {
            // Use create_router, which layers bearer_auth_middleware on the
            // protected router.
            // Any POST to a protected route without signature headers must be rejected.
            let state = AppState::new(ApiConfig {
                require_packet_signatures: false, // even with flag off, middleware still checks headers
                ..ApiConfig::default()
            });
            let router = crate::routes::create_router(state);

            let claim_id = Uuid::new_v4();
            let body = challenge_body(
                Uuid::new_v4(),
                "insufficient_evidence",
                "No supporting studies cited.",
            );

            let request = Request::builder()
                .method("POST")
                .uri(format!("/api/v1/claims/{claim_id}/challenge"))
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "POST to protected challenge route without signature headers should return 401"
            );
        }

        /// PR-03 INVERSION. This asserted 200, with the comment "The GET
        /// endpoint is public - no auth required". `GET
        /// /api/v1/claims/:id/challenges` returns `challenges.explanation`,
        /// which is free prose about a claim written by whoever disputed it —
        /// so it leaks the disputed claim's substance for any claim id a caller
        /// can guess or enumerate.
        ///
        /// PR-03 closes the anonymous access. Filtering the query itself by the
        /// caller's `Viewer` (so that an AUTHENTICATED caller sees no
        /// explanation for a claim they cannot read) is PR-07.
        #[tokio::test]
        async fn test_list_challenges_via_full_router_is_401() {
            let state = AppState::new(ApiConfig::default());
            let router = crate::routes::create_router(state);

            let nonexistent_id = Uuid::new_v4();
            let request = Request::builder()
                .method("GET")
                .uri(format!("/api/v1/claims/{nonexistent_id}/challenges"))
                .body(Body::empty())
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }

        #[tokio::test]
        async fn test_list_challenges_returns_multiple() {
            // Submit multiple challenges from different agents against the same claim,
            // then verify list_challenges returns all of them.
            let state = AppState::new(ApiConfig {
                require_packet_signatures: false,
                ..ApiConfig::default()
            });

            let claim_id = Uuid::new_v4();

            // Submit 3 challenges directly to the service (bypass auth for setup)
            let types = [
                (ChallengeType::InsufficientEvidence, "insufficient_evidence"),
                (ChallengeType::FlawedMethodology, "flawed_methodology"),
                (ChallengeType::FactualError, "factual_error"),
            ];
            for (ct, _label) in &types {
                let challenge = Challenge::new(
                    ClaimId::from_uuid(claim_id),
                    AgentId::from_uuid(Uuid::new_v4()), // distinct agent each time
                    *ct,
                    format!("Challenge for {:?}", ct),
                );
                state.challenge_service.submit(challenge).unwrap();
            }

            // Build router with same state for the GET endpoint
            let router = Router::new()
                .route("/api/v1/claims/:id/challenges", get(list_challenges))
                .layer(axum::Extension(test_auth_with_scopes(&["claims:read"])))
                .with_state(state);

            let request = Request::builder()
                .method("GET")
                .uri(format!("/api/v1/claims/{claim_id}/challenges"))
                .body(Body::empty())
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);

            let list: ListChallengesResponse = parse_body(response).await;
            assert_eq!(list.total, 3, "Expected 3 challenges, got {}", list.total);
            assert_eq!(list.challenges.len(), 3);

            // All should be for the same claim
            for ch in &list.challenges {
                assert_eq!(ch.claim_id, claim_id);
                assert_eq!(ch.state, "pending");
            }

            // Verify that the challenge types we submitted are present
            let returned_types: Vec<&str> = list
                .challenges
                .iter()
                .map(|c| c.challenge_type.as_str())
                .collect();
            assert!(returned_types.contains(&"insufficient_evidence"));
            assert!(returned_types.contains(&"flawed_methodology"));
            assert!(returned_types.contains(&"factual_error"));
        }

        #[tokio::test]
        async fn test_list_challenges_different_claims_are_isolated() {
            // Challenges for claim A must not appear in the listing for claim B.
            let state = AppState::new(ApiConfig {
                require_packet_signatures: false,
                ..ApiConfig::default()
            });

            let claim_a = Uuid::new_v4();
            let claim_b = Uuid::new_v4();

            // Submit 2 challenges for claim_a
            for _ in 0..2 {
                let challenge = Challenge::new(
                    ClaimId::from_uuid(claim_a),
                    AgentId::from_uuid(Uuid::new_v4()),
                    ChallengeType::FactualError,
                    "Challenge for claim A",
                );
                state.challenge_service.submit(challenge).unwrap();
            }

            // Submit 1 challenge for claim_b
            let challenge = Challenge::new(
                ClaimId::from_uuid(claim_b),
                AgentId::from_uuid(Uuid::new_v4()),
                ChallengeType::OutdatedEvidence,
                "Challenge for claim B",
            );
            state.challenge_service.submit(challenge).unwrap();

            let router = Router::new()
                .route("/api/v1/claims/:id/challenges", get(list_challenges))
                .layer(axum::Extension(test_auth_with_scopes(&["claims:read"])))
                .with_state(state);

            // List for claim A → expect 2
            let request = Request::builder()
                .method("GET")
                .uri(format!("/api/v1/claims/{claim_a}/challenges"))
                .body(Body::empty())
                .unwrap();
            let response = router.clone().oneshot(request).await.unwrap();
            let list_a: ListChallengesResponse = parse_body(response).await;
            assert_eq!(list_a.total, 2, "Claim A should have 2 challenges");

            // List for claim B → expect 1
            let request = Request::builder()
                .method("GET")
                .uri(format!("/api/v1/claims/{claim_b}/challenges"))
                .body(Body::empty())
                .unwrap();
            let response = router.oneshot(request).await.unwrap();
            let list_b: ListChallengesResponse = parse_body(response).await;
            assert_eq!(list_b.total, 1, "Claim B should have 1 challenge");
            assert_eq!(list_b.challenges[0].challenge_type, "outdated_evidence");
        }

        #[tokio::test]
        async fn test_duplicate_challenge_same_agent_same_claim_via_service() {
            // Verify that submitting two challenges from the same agent against
            // the same claim is rejected as a duplicate, even with different types.
            let state = AppState::new(ApiConfig {
                require_packet_signatures: false,
                ..ApiConfig::default()
            });

            let claim_id = Uuid::new_v4();
            let challenger_id = Uuid::new_v4();

            // First challenge should succeed
            let c1 = Challenge::new(
                ClaimId::from_uuid(claim_id),
                AgentId::from_uuid(challenger_id),
                ChallengeType::InsufficientEvidence,
                "First challenge",
            );
            assert!(state.challenge_service.submit(c1).is_ok());

            // Second challenge with same agent + claim should fail
            let c2 = Challenge::new(
                ClaimId::from_uuid(claim_id),
                AgentId::from_uuid(challenger_id),
                ChallengeType::FlawedMethodology,
                "Second challenge - different type",
            );
            let result = state.challenge_service.submit(c2);
            assert!(result.is_err(), "Duplicate challenge should be rejected");

            // Verify only 1 challenge exists
            let challenges = state
                .challenge_service
                .list_by_claim(ClaimId::from_uuid(claim_id));
            assert_eq!(challenges.len(), 1);
        }

        #[tokio::test]
        async fn test_duplicate_challenge_different_agent_same_claim_allowed() {
            // Two different agents should be able to challenge the same claim.
            let state = AppState::new(ApiConfig {
                require_packet_signatures: false,
                ..ApiConfig::default()
            });

            let claim_id = Uuid::new_v4();
            let agent_a = Uuid::new_v4();
            let agent_b = Uuid::new_v4();

            let router = Router::new()
                .route("/api/v1/claims/:id/challenge", post(submit_challenge))
                .with_state(state);

            // Agent A challenges
            let body_a = challenge_body(agent_a, "insufficient_evidence", "Agent A's challenge.");
            let req_a = Request::builder()
                .method("POST")
                .uri(format!("/api/v1/claims/{claim_id}/challenge"))
                .header("content-type", "application/json")
                .body(Body::from(body_a))
                .unwrap();
            let resp_a = router.clone().oneshot(req_a).await.unwrap();
            assert_eq!(resp_a.status(), StatusCode::CREATED);

            // Agent B challenges the same claim
            let body_b = challenge_body(agent_b, "factual_error", "Agent B's challenge.");
            let req_b = Request::builder()
                .method("POST")
                .uri(format!("/api/v1/claims/{claim_id}/challenge"))
                .header("content-type", "application/json")
                .body(Body::from(body_b))
                .unwrap();
            let resp_b = router.oneshot(req_b).await.unwrap();
            assert_eq!(
                resp_b.status(),
                StatusCode::CREATED,
                "Different agents should be able to challenge the same claim"
            );
        }

        #[tokio::test]
        async fn test_submit_challenge_response_fields_match_request() {
            // Verify the response body accurately reflects the submitted challenge.
            let state = AppState::new(ApiConfig {
                require_packet_signatures: false,
                ..ApiConfig::default()
            });

            let router = Router::new()
                .route("/api/v1/claims/:id/challenge", post(submit_challenge))
                .with_state(state);

            let claim_id = Uuid::new_v4();
            let challenger_id = Uuid::new_v4();
            let explanation = "The cited study used a sample size of n=3.";

            let body = challenge_body(challenger_id, "flawed_methodology", explanation);
            let request = Request::builder()
                .method("POST")
                .uri(format!("/api/v1/claims/{claim_id}/challenge"))
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::CREATED);

            let challenge: ChallengeResponse = parse_body(response).await;
            assert_eq!(challenge.claim_id, claim_id);
            assert_eq!(challenge.challenger_id, challenger_id);
            assert_eq!(challenge.challenge_type, "flawed_methodology");
            assert_eq!(challenge.explanation, explanation);
            assert_eq!(challenge.state, "pending");
            assert!(challenge.resolved_at.is_none());
            assert!(challenge.resolved_by.is_none());
            // ID should be a valid UUID (non-nil)
            assert_ne!(challenge.id, Uuid::nil());
        }

        /// PR-03: the routing half of this end-to-end check now terminates at
        /// the auth layer. The handler half — that a challenge submitted
        /// through the service is returned by `list_challenges` — is covered by
        /// `test_list_challenges_returns_multiple` above, which calls the
        /// handler directly.
        #[tokio::test]
        async fn test_list_challenges_via_full_router_after_direct_submission_is_401() {
            // Submit a challenge via the service, then verify the full router
            // refuses to hand it to an unauthenticated caller.
            let state = AppState::new(ApiConfig::default());

            let claim_id = Uuid::new_v4();
            let challenger_id = Uuid::new_v4();

            let challenge = Challenge::new(
                ClaimId::from_uuid(claim_id),
                AgentId::from_uuid(challenger_id),
                ChallengeType::ContradictingEvidence,
                "A 2025 meta-analysis contradicts this claim.",
            );
            state.challenge_service.submit(challenge).unwrap();

            let router = crate::routes::create_router(state);

            let request = Request::builder()
                .method("GET")
                .uri(format!("/api/v1/claims/{claim_id}/challenges"))
                .body(Body::empty())
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "a challenge's explanation is claim-derived content and is not \
                 anonymously readable"
            );
            let _ = (claim_id, challenger_id);
        }
    } // end mod handler_tests

    // not(db) arm only. CI builds AND runs these: `lint-features`, step
    // "No-db lib-test build check" (`cargo test -p epigraph-api
    // --no-default-features --lib`). A bare test router has no bearer
    // middleware, so routes that read an `AuthContext` get the one it would
    // install via `crate::middleware::bearer::test_auth_with_scopes`; the
    // tests asserting a 401 go through `create_router` with no credential.
    #[cfg(not(feature = "db"))]
    mod event_tests {
        use super::super::*;
        use crate::state::ApiConfig;
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use axum::routing::post;
        use axum::Router;
        use tower::ServiceExt;

        #[tokio::test]
        async fn test_submit_challenge_publishes_claim_challenged_event() {
            let state = AppState::new(ApiConfig {
                require_packet_signatures: false,
                ..ApiConfig::default()
            });

            let router = Router::new()
                .route("/api/v1/claims/:id/challenge", post(submit_challenge))
                .with_state(state.clone());

            let claim_id = Uuid::new_v4();
            let body = serde_json::json!({
                "challenger_id": Uuid::new_v4(),
                "challenge_type": "insufficient_evidence",
                "explanation": "This claim lacks peer-reviewed evidence."
            });

            let request = Request::builder()
                .method("POST")
                .uri(format!("/api/v1/claims/{claim_id}/challenge"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::CREATED);

            // Verify that a ClaimChallenged event was published
            assert_eq!(
                state.event_bus.history_size(),
                1,
                "Event bus should contain exactly one event after successful challenge"
            );

            let history = state.event_bus.get_history().unwrap();
            assert_eq!(history[0].event.event_type(), "ClaimChallenged");
        }

        #[tokio::test]
        async fn test_submit_challenge_no_event_on_validation_failure() {
            let state = AppState::new(ApiConfig {
                require_packet_signatures: false,
                ..ApiConfig::default()
            });

            let router = Router::new()
                .route("/api/v1/claims/:id/challenge", post(submit_challenge))
                .with_state(state.clone());

            let claim_id = Uuid::new_v4();
            // Invalid: empty explanation
            let body = serde_json::json!({
                "challenger_id": Uuid::new_v4(),
                "challenge_type": "factual_error",
                "explanation": ""
            });

            let request = Request::builder()
                .method("POST")
                .uri(format!("/api/v1/claims/{claim_id}/challenge"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);

            // No event should be published on validation failure
            assert_eq!(
                state.event_bus.history_size(),
                0,
                "Event bus should be empty after failed challenge submission"
            );
        }
    } // end mod event_tests
}
