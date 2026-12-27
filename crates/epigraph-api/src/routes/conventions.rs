//! Convention & skill endpoints (Phase 7)
//!
//! Protected (POST/DELETE):
//! - `POST /api/v1/conventions` — learn a convention (create claim with "convention" label)
//! - `DELETE /api/v1/conventions/:id` — forget a convention (add counter-evidence)
//! - `POST /api/v1/skills/share` — share a workflow to global scope
//!
//! Authenticated (GET):
//! - `GET /api/v1/skills` — list workflow skills
//!
//! (This header said "Public (GET)" and was stale. `list_skills` carries a
//! `ViewerExtractor`, which 401s an unauthenticated caller, so the endpoint has
//! not been public for some time. `forget_convention` and `share_skill` carry
//! one too, and so, since backlog 73d4f7ff, does `learn_convention`, which
//! also gates on an `AuthContext` plus a `claims:admin` scope check. No handler's
//! posture was changed by conversion shard 7: no `ViewerExtractor` was added or
//! removed anywhere in `src/routes/` and no routed handler signature changed.
//! The header was describing a contract the code had already left behind.)
//!
//! # Tenancy: no raw-pool site is left
//!
//! Conversion shard 7. `list_skills` reads through a viewer-stamped connection
//! from [`AppState::read_as`]. It shares `WorkflowRepository::list` with
//! `routes/workflows.rs::list_workflows`, so ONE repository signature widening
//! serves two converted sites in two files; that statement already carried
//! `/* {VISIBILITY:c} */` over `claims`.
//!
//! `learn_convention` (backlog 1c822492) writes every row of the request on
//! ONE transaction from `AppState::write_as`, stamped with the caller's
//! viewer: the convention is authored by its `claims:admin` caller and owned
//! by the caller's home group. It holds no raw-pool alias any more.
//!
//! `forget_convention` (backlog d7368e01) also reads and writes on ONE
//! `AppState::write_as` transaction.
//!
//! `share_skill` (backlog d7368e01) reads the workflow and writes its copy on
//! ONE `AppState::write_as` transaction: the copy is authored by the sharer
//! and owned by the target team.
//!
//! [`AppState::read_as`]: crate::AppState::read_as

use crate::errors::ApiError;
use crate::middleware::bearer::ViewerExtractor;
use crate::state::AppState;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

// =============================================================================
// REQUEST / RESPONSE TYPES
// =============================================================================

/// Request to learn a new convention
#[derive(Debug, Deserialize)]
pub struct LearnConventionRequest {
    /// The convention content (e.g. "Always use snake_case for Rust functions")
    pub content: String,
    /// Supporting evidence for this convention
    pub evidence: String,
    /// Confidence in this convention (0.0-1.0, default 0.7)
    #[serde(default = "default_confidence")]
    pub confidence: f64,
    /// Tags for categorization
    #[serde(default)]
    pub tags: Vec<String>,
}

fn default_confidence() -> f64 {
    0.7
}

/// Response for a convention
#[derive(Debug, Serialize)]
pub struct ConventionResponse {
    pub claim_id: Uuid,
    pub content: String,
    pub truth_value: f64,
    pub labels: Vec<String>,
    /// Answered by a forget: whether the convention's truth was lowered.
    /// `false` means the refuting evidence was attached and the truth was left
    /// to the convention's owner, whose group the caller does not write;
    /// `truth_value` is then the unchanged stored truth.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truth_written: Option<bool>,
}

/// Request to share a workflow skill to global scope
#[derive(Debug, Deserialize)]
pub struct ShareSkillRequest {
    /// UUID of the workflow to share. It must be public already, and current.
    pub workflow_id: Uuid,
    /// The team that will own the shared copy; the caller must be able to
    /// write it. Omitted: the caller's default team, else the only team it
    /// writes, else a 400.
    #[serde(default)]
    pub group_id: Option<Uuid>,
}

/// Response for a shared skill
#[derive(Debug, Serialize)]
pub struct ShareSkillResponse {
    pub shared_claim_id: Uuid,
    pub original_workflow_id: Uuid,
    pub edge_id: Uuid,
    /// The team that owns the shared copy.
    pub owner_group_id: Uuid,
}

/// Query parameters for listing skills
#[derive(Debug, Deserialize)]
pub struct ListSkillsQuery {
    pub category: Option<String>,
    #[serde(default = "default_min_truth")]
    pub min_truth: f64,
    #[serde(default = "default_limit")]
    pub limit: i64,
}

fn default_min_truth() -> f64 {
    0.3
}

fn default_limit() -> i64 {
    20
}

/// Response for a skill entry
#[derive(Debug, Serialize)]
pub struct SkillResponse {
    pub id: Uuid,
    pub content: String,
    pub truth_value: f64,
    pub properties: Option<serde_json::Value>,
}

// =============================================================================
// HANDLERS
// =============================================================================

/// Learn a convention — creates a claim with "convention" label and empirical evidence.
///
/// `POST /api/v1/conventions`
///
/// A convention is authored by its `claims:admin` CALLER and owned by the
/// caller's home group, publicly visible (`default_decl_for_author`, backlog
/// 1c822492). Every row of the request (the claim, its labels, the evidence
/// and its `evidence -> claim` `supports` edge, the reasoning trace, the
/// claim's `trace_id` and the AUTHORED / TRACES / HAS_TRACE edges) is ONE
/// write on a transaction stamped with the caller's viewer, so the database's
/// row security decides it and a refusal or fault leaves nothing behind.
///
/// Until then the claim, its labels, trace and structural edges were written
/// on the raw, unstamped pool under a zero-key system agent: on the
/// application role `claims_tenancy`'s `WITH CHECK` refused that INSERT (a
/// 500), and on a privileged pool the claim landed in the system agent's
/// group, with the caller's evidence attached to it in a second transaction.
///
/// The claim's embedding is stored after the commit, through the caller's
/// stamped transaction ([`AppState::embed_claim_as`]), best-effort.
///
/// [`AppState::embed_claim_as`]: crate::AppState::embed_claim_as
pub async fn learn_convention(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Json(request): Json<LearnConventionRequest>,
) -> Result<(StatusCode, Json<ConventionResponse>), ApiError> {
    let auth = auth_ctx
        .ok_or(ApiError::Unauthorized {
            reason: "learn_convention requires authentication".into(),
        })?
        .0;
    crate::middleware::scopes::check_scopes(&auth, &["claims:admin"])?;
    if request.content.trim().is_empty() {
        return Err(ApiError::ValidationError {
            field: "content".to_string(),
            reason: "Convention content cannot be empty".to_string(),
        });
    }
    // Refused (400), not clamped, with the other 400s before the transaction.
    let confidence = epigraph_core::validate_unit_interval("confidence", request.confidence)?;
    // `request.tags` is caller-supplied and is added to the label array below.
    // Refused here, with the other 400s, before the transaction opens.
    epigraph_db::reject_unexpanded_labels(&request.tags).map_err(|e| {
        ApiError::ValidationError {
            field: "tags".to_string(),
            reason: match e {
                epigraph_db::DbError::InvalidData { reason } => reason,
                other => other.to_string(),
            },
        }
    })?;
    // The author is the authenticated principal, as on `POST /api/v1/claims`.
    let Some(author) = auth.agent_id else {
        return Err(ApiError::Unauthorized {
            reason: "token carries no agent_id; re-authenticate to obtain a token bound to a \
                     principal"
                .to_string(),
        });
    };

    let agent_id = epigraph_core::AgentId::from_uuid(author);
    let truth = epigraph_core::TruthValue::clamped(confidence);

    let mut tx = state.write_as(&viewer, "learn_convention").await?;

    let pub_key = epigraph_db::AgentRepository::get_by_id(&mut *tx, agent_id)
        .await?
        .ok_or_else(|| ApiError::Unauthorized {
            reason: format!("token names agent {author}, which does not exist"),
        })?
        .public_key;

    let mut claim = epigraph_core::Claim::new(request.content.clone(), agent_id, pub_key, truth);
    claim.content_hash = epigraph_crypto::ContentHasher::hash(request.content.as_bytes());
    // The server attests the row it inserts (backlog 953d5707); `pub_key`
    // stays the author's for the evidence and the trace below.
    let signer_id = crate::edge_signer::attest_claim(state.edge_signing_key(), &mut claim);

    // ('public', the caller's home group). Resolved on the stamped transaction,
    // so a rollback takes anything the resolution provisioned with it.
    let decl = epigraph_db::ClaimRepository::default_decl_for_author(&mut tx, author).await?;
    // The legacy create answers a content-hash dedup hit with the EXISTING
    // row, which is another write's: labelling it, or attaching this
    // request's evidence and trace to it, would write onto a claim this
    // request did not create. Refused, with nothing written.
    let (_, inserted) = epigraph_db::ClaimRepository::create_signed_reporting_conn(
        &mut tx, &claim, decl, signer_id, None,
    )
    .await?;
    if !inserted {
        return Err(ApiError::Conflict {
            reason: "a claim with this content already exists".to_string(),
        });
    }

    // Labels: convention + any user tags.
    let mut add = vec!["convention".to_string(), "learned".to_string()];
    add.extend(request.tags);
    let labels =
        epigraph_db::ClaimRepository::update_labels_conn(&mut tx, claim.id.as_uuid(), &add, &[])
            .await?;

    // The evidence, with its `evidence -> claim` `supports` edge (backlog
    // 2d60f619).
    let evidence_hash = epigraph_crypto::ContentHasher::hash(request.evidence.as_bytes());
    let evidence = epigraph_core::Evidence::new(
        agent_id,
        pub_key,
        evidence_hash,
        epigraph_core::EvidenceType::Observation {
            observed_at: chrono::Utc::now(),
            method: "convention_learning".to_string(),
            location: None,
        },
        Some(request.evidence),
        claim.id,
    );
    epigraph_db::EvidenceRepository::create(
        &mut *tx,
        &evidence,
        epigraph_db::EvidenceEdge::supports(state.edge_signing_key()),
    )
    .await?;

    // The reasoning trace.
    let trace = epigraph_core::ReasoningTrace::new(
        agent_id,
        pub_key,
        epigraph_core::Methodology::Heuristic,
        vec![epigraph_core::TraceInput::Evidence { id: evidence.id }],
        confidence,
        format!("Convention learned: {}", request.content),
    );
    epigraph_db::ReasoningTraceRepository::create(&mut *tx, &trace, claim.id).await?;
    epigraph_db::ClaimRepository::update_trace_id_conn(&mut tx, claim.id, trace.id).await?;

    // The structural edges. Inside the transaction an error is returned, not
    // swallowed: a failed statement aborts the transaction anyway.
    let claim_uuid = claim.id.as_uuid();
    let trace_uuid = trace.id.as_uuid();
    for (source, source_type, target, target_type, relationship) in [
        (author, "agent", claim_uuid, "claim", "AUTHORED"),
        (trace_uuid, "trace", claim_uuid, "claim", "TRACES"),
        (claim_uuid, "claim", trace_uuid, "trace", "HAS_TRACE"),
    ] {
        epigraph_db::EdgeRepository::create_signed_conn(
            &mut tx,
            state.edge_signing_key(),
            source,
            source_type,
            target,
            target_type,
            relationship,
            None,
            None,
            None,
        )
        .await?;
    }
    tx.commit().await?;

    // After the commit, so a failed embed changes nothing.
    state
        .embed_claim_as(
            &viewer,
            claim_uuid,
            &request.content,
            "learn_convention.embed",
        )
        .await;

    Ok((
        StatusCode::CREATED,
        Json(ConventionResponse {
            claim_id: claim_uuid,
            content: request.content,
            truth_value: confidence,
            labels,
            truth_written: None,
        }),
    ))
}

/// Forget a convention — adds strong counter-evidence to drive truth toward 0.
///
/// `DELETE /api/v1/conventions/:id`
///
/// # Writers only, on a private convention (backlog 5b98b7ce)
///
/// Only a writer of a private convention's owner group may forget it; a
/// reader who cannot write it is refused and nothing is written. A PRIVATE
/// convention is one whose visibility is not `public`.
///
/// # A public convention of another group: evidence, never its truth
///
/// Any caller may attach refuting evidence to a PUBLIC convention (migration
/// 114's rule), but its truth belongs to its owner group. A caller that writes
/// that group lowers it; one that does not leaves it as it is, and the answer
/// says so (`truth_written: false`). That is what `report_workflow_outcome`
/// does with a foreign public claim.
///
/// # One write, as the caller (backlog d7368e01)
///
/// Every write is on ONE transaction stamped with the caller, so the forget
/// lands whole or not at all. The truth update of a public convention used to
/// run on the raw pool after the evidence had committed: a session no
/// writer-keyed rule could judge, refused by row security on a clean migrate,
/// so the forget answered 500 over evidence it had already stored.
///
/// The claim and its tenancy are read on the caller's stamped transaction,
/// through the caller's viewer, and the writer check runs before ANY write:
/// no evidence row, no `refutes` edge, no truth change and no principal agent
/// row for a refused caller. There is no admin override: `claims:admin` is the
/// route's scope, held by every caller that reaches the check.
/// `tests/forget_convention_writer_only.rs` pins the pair (a reader refused,
/// the same principal admitted on a group it writes).
///
/// # Errors
///
/// - 401 Unauthorized: no authentication
/// - 403 Forbidden: no `claims:admin` scope, or the convention is private and
///   the caller does not write its owner group
/// - 404 Not Found: no convention with this id that the caller may read
pub async fn forget_convention(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Path(claim_id): Path<Uuid>,
) -> Result<Json<ConventionResponse>, ApiError> {
    let auth = auth_ctx
        .ok_or(ApiError::Unauthorized {
            reason: "forget_convention requires authentication".into(),
        })?
        .0;
    crate::middleware::scopes::check_scopes(&auth, &["claims:admin"])?;

    let claim_id_typed = epigraph_core::ClaimId::from_uuid(claim_id);

    // ONE transaction stamped with the CALLER's viewer carries the read, the
    // writer check and every write. The read is on it, not on the raw
    // pool: an unstamped application session sees no private row, so a raw
    // read 404'd every private convention, its writers' included.
    let mut tx = state.write_as(&viewer, "forget_convention").await?;
    let claim = epigraph_db::ClaimRepository::get_by_id(&mut *tx, &viewer, claim_id_typed)
        .await?
        .ok_or(ApiError::NotFound {
            entity: "convention".to_string(),
            id: claim_id.to_string(),
        })?;

    // Writers only, on a private convention (backlog 5b98b7ce), decided
    // before any write: a refusal drops the transaction, so nothing is
    // written. The caller can read the claim (the read above found it), so a
    // 403 discloses nothing a 404 would hide.
    let tenancy =
        epigraph_db::ClaimRepository::tenancy_of_conn(&mut tx, &viewer, &[claim_id]).await?;
    // Fails closed: the read above found the claim through the same viewer,
    // so an empty answer here is not a case to admit.
    let Some((_, visibility, owner)) = tenancy.first() else {
        return Err(ApiError::NotFound {
            entity: "convention".to_string(),
            id: claim_id.to_string(),
        });
    };
    let private = visibility != "public";
    let writes_owner_group = viewer.writable_groups().contains(owner);
    if private && !writes_owner_group {
        return Err(ApiError::Forbidden {
            reason: "only a writer of a private convention's owner group may forget it; \
                     a reader who cannot write it is refused and nothing is written"
                .into(),
        });
    }

    // Derive a deterministic public key from the calling principal so that
    // refutation evidence is attributed to the caller, not a zero-byte system agent.
    let principal_id = auth.owner_id.unwrap_or(auth.client_id);
    let principal_bytes = principal_id.as_bytes();
    // Repeat the 16-byte UUID to fill a 32-byte key (deterministic, unique per principal).
    let mut pub_key = [0u8; 32];
    pub_key[..16].copy_from_slice(principal_bytes);
    pub_key[16..].copy_from_slice(principal_bytes);

    // Get-or-create an agent row for this principal, on the transaction the
    // read and the check opened (agents are untenanted): a second pool
    // checkout while that transaction is held would let a burst of concurrent
    // forgets starve the pool, and a forget refused or failed later now
    // leaves no principal agent row behind.
    let principal_agent = if let Some(a) =
        epigraph_db::AgentRepository::get_by_public_key(&mut *tx, &pub_key)
            .await
            .map_err(|e| ApiError::InternalError {
                message: e.to_string(),
            })? {
        a
    } else {
        let agent = epigraph_core::Agent::new(pub_key, Some(format!("principal:{principal_id}")));
        // The agent stands for an OAuth client, so it takes that client's kind
        // (backlog 9d4673a0): the plain create stores `'human'`, which is
        // right for a person's client only. An owner whose client row is gone
        // keeps that default, because nothing says it is software.
        let software = if principal_id == auth.client_id {
            auth.client_type != crate::middleware::bearer::ClientType::Human
        } else {
            epigraph_db::OAuthClientRepository::get_by_id_conn(&mut tx, principal_id)
                .await?
                .is_some_and(|c| c.client_type != "human")
        };
        let created = if software {
            epigraph_db::AgentRepository::create_signer_conn(
                &mut tx,
                &agent,
                epigraph_db::SignerAgentType::SoftwareAgent,
            )
            .await
        } else {
            epigraph_db::AgentRepository::create_conn(&mut tx, &agent).await
        };
        created.map_err(|e| ApiError::InternalError {
            message: e.to_string(),
        })?
    };
    let agent_id = epigraph_core::AgentId::from_uuid(principal_agent.id.as_uuid());
    let evidence_text = "Convention explicitly forgotten/deprecated";
    let evidence_hash = epigraph_crypto::ContentHasher::hash(evidence_text.as_bytes());
    let evidence = epigraph_core::Evidence::new(
        agent_id,
        pub_key,
        evidence_hash,
        epigraph_core::EvidenceType::Observation {
            observed_at: chrono::Utc::now(),
            method: "convention_deprecation".to_string(),
            location: None,
        },
        Some(evidence_text.to_string()),
        claim_id_typed,
    );
    // The evidence and its `evidence -> claim` `refutes` edge, in ONE
    // transaction stamped with the CALLER's viewer (backlog 2d60f619; migration
    // 120, D8): the caller writes the edge, so between two public endpoints it
    // owns it, as the separate best-effort edge write this replaces did. The
    // evidence row is the caller's write too (migration 114's attach rule on a
    // public claim it does not own). The transaction was opened above for the
    // read and the writer check, and carries the principal agent
    // get-or-create since then.
    epigraph_db::EvidenceRepository::create(
        &mut *tx,
        &evidence,
        epigraph_db::EvidenceEdge::refutes(state.edge_signing_key()),
    )
    .await?;

    // Read labels, on the transaction: the caller read the claim through its
    // viewer above, and an unstamped application session sees no private row.
    let labels: Vec<String> = sqlx::query_scalar("SELECT labels FROM claims WHERE id = $1")
        .bind(claim_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| ApiError::InternalError {
            message: e.to_string(),
        })?
        .unwrap_or_default();

    // The truth update, on the same transaction. Decided in Rust from the
    // tenancy read above, not left to row security, so every login answers
    // alike: a public convention's truth is its owner group's to write.
    let truth = if writes_owner_group {
        // Drive truth to near-zero via Bayesian refutation
        // TODO: migrate to CDST pignistic probability (BayesianUpdater is deprecated)
        #[allow(deprecated)]
        let updater = epigraph_engine::BayesianUpdater::new();
        let new_truth = updater
            .update_with_refutation(claim.truth_value, 1.0)
            .unwrap_or(epigraph_core::TruthValue::clamped(0.05));
        epigraph_db::ClaimRepository::update_truth_value(&mut *tx, claim_id_typed, new_truth)
            .await?;
        new_truth
    } else {
        claim.truth_value
    };
    tx.commit().await?;

    Ok(Json(ConventionResponse {
        claim_id,
        content: claim.content,
        truth_value: truth.value(),
        labels,
        truth_written: Some(writes_owner_group),
    }))
}

/// List workflow skills: the committed ones. A workflow that waits for review
/// or was rejected (migration 417) is not offered as a skill.
///
/// `GET /api/v1/skills`
pub async fn list_skills(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Query(params): Query<ListSkillsQuery>,
) -> Result<Json<Vec<SkillResponse>>, ApiError> {
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "list_skills",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    let rows = epigraph_db::WorkflowRepository::list(
        &mut *read,
        &viewer,
        params.min_truth,
        params.category.as_deref(),
        true,
        params.limit,
    )
    .await
    .map_err(|e| ApiError::InternalError {
        message: e.to_string(),
    })?;

    let results: Vec<SkillResponse> = rows
        .into_iter()
        .map(|r| SkillResponse {
            id: r.id,
            content: r.content,
            truth_value: r.truth_value,
            properties: Some(r.properties),
        })
        .collect();

    Ok(Json(results))
}

/// The flat workflow `share_skill` may copy: labelled `workflow`, public,
/// current and committed. A claim the caller cannot read and one that is no workflow are the
/// same 404.
async fn shareable_workflow(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    id: Uuid,
) -> Result<epigraph_db::FlatWorkflowClaim, ApiError> {
    let workflow = epigraph_db::WorkflowRepository::flat_workflow_claim(conn, viewer, id)
        .await?
        .ok_or_else(|| ApiError::NotFound {
            entity: "workflow".to_string(),
            id: id.to_string(),
        })?;
    if workflow.visibility != epigraph_core::Visibility::Public.as_str() {
        return Err(ApiError::Forbidden {
            reason: "this workflow is not public, and a shared copy is; publish the workflow \
                     first (publicize_claims), then share it. Nothing was written"
                .to_string(),
        });
    }
    if !workflow.is_current {
        return Err(ApiError::Conflict {
            reason: "this workflow is retired or superseded, and a shared copy would be current; \
                     share its current version. Nothing was written"
                .to_string(),
        });
    }
    if workflow.candidate_state != "committed" {
        return Err(ApiError::Conflict {
            reason: "this workflow is not committed (it waits for review, or was rejected), and a \
                     shared copy would be; share it once it is committed. Nothing was written"
                .to_string(),
        });
    }
    Ok(workflow)
}

/// The workflow stopped being shareable while it was being shared.
fn source_changed() -> ApiError {
    ApiError::Conflict {
        reason: "the workflow changed while it was being shared (made private, retired or \
                 relabelled); nothing was written"
            .to_string(),
    }
}

/// Share a workflow skill to global scope: a public copy owned by a team.
///
/// `POST /api/v1/skills/share`
///
/// # Who authors the copy, and who owns it (backlog d7368e01)
///
/// Teams own, writers get credit. The SHARER is the copy's author
/// (`agent_id`, and its AUTHORED edge); the target team is its owner. The team
/// is resolved by the rule `POST /api/v1/claims` applies to a team write
/// (`ClaimRepository::resolve_visibility_choice`): a team the sharer may not
/// write is refused, and a personal group is never one.
///
/// # Only a current, public, committed workflow
///
/// The copy is current and labelled `workflow`, so sharing a retired workflow
/// would bring it back, and sharing any other claim would list it as a skill.
/// Both are refused. So is a workflow that waits for review or was rejected
/// (migration 417): the copy would be live without the review.
///
/// The copy is public, so copying a private workflow would publish it on the
/// word of anyone who can read it. That is `publicize_claims`' act, under its
/// own authority check; here a workflow that is not public is refused.
///
/// # One write, as the caller
///
/// The copy, its labels and its AUTHORED and SHARED_BY edges are ONE
/// transaction stamped with the caller, so a refusal or fault leaves nothing
/// behind. They used to be written on the raw pool as a zero-key system agent,
/// which row security refuses on the application role (a 500).
///
/// The copy has the original's exact content, so it is inserted with
/// `create_strict_signed`: the deduplicating create answers with the original
/// itself. In its place, a team that already owns a current claim with this
/// content is answered 409. That holds against a concurrent share into the team
/// and a concurrent create by the same author. It is not an invariant of the
/// team: `POST /api/v1/claims` looks for duplicates per author, so another
/// member can still record the same content there, before or after a share.
///
/// With the API's signing key configured the copy is attested by the server,
/// as `POST /api/v1/claims` attests its row; without one it is unsigned.
///
/// # Errors
///
/// - 400: no `group_id`, and no single team is implied
/// - 403: no `claims:write` scope, a team the caller may not write, or a
///   workflow that is not public
/// - 404: the caller cannot read the workflow, it does not exist, or the claim
///   is not labelled `workflow`
/// - 409: the workflow is retired, or stopped being shareable during the
///   request; or the team already owns a current claim with this content
pub async fn share_skill(
    // `claims:write`, checked before the body is parsed (backlog f00d75ab).
    _scope: crate::middleware::bearer::RequireScopeWrite,
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Json(request): Json<ShareSkillRequest>,
) -> Result<(StatusCode, Json<ShareSkillResponse>), ApiError> {
    // The author is the principal the transaction is stamped with.
    let Some(sharer) = viewer.principal() else {
        return Err(ApiError::Unauthorized {
            reason: "share_skill requires an authenticated principal".to_string(),
        });
    };

    // Before the write transaction, because a team the caller writes only
    // through its live human has to be in that transaction's stamp.
    let resolution = {
        let mut read = state.read_as(&viewer).await?;
        epigraph_db::ClaimRepository::resolve_visibility_choice(
            &mut read,
            sharer,
            epigraph_core::VisibilityChoice::Team(request.group_id),
        )
        .await?
    };
    let Some(team) = resolution.team() else {
        return Err(ApiError::InternalError {
            message: "a team write resolved to no team".to_string(),
        });
    };
    let granted = resolution
        .grant()
        .and_then(|g| viewer.with_team_write_grant(g));
    let viewer = granted.unwrap_or(viewer);

    let mut tx = state.write_as(&viewer, "share_skill").await?;

    let original = shareable_workflow(&mut tx, &viewer, request.workflow_id).await?;
    let truth = original
        .truth_value
        .and_then(|t| epigraph_core::TruthValue::new(t).ok())
        .ok_or_else(|| ApiError::InternalError {
            message: format!("workflow {} has no usable truth value", original.id),
        })?;

    let author = epigraph_core::AgentId::from_uuid(sharer);
    let pub_key = epigraph_db::AgentRepository::get_by_id(&mut *tx, author)
        .await?
        .ok_or_else(|| ApiError::Unauthorized {
            reason: format!("token names agent {sharer}, which does not exist"),
        })?
        .public_key;

    // Lock, then find, then insert. The team's pair serializes two shares into
    // it; the sharer's and the text's are the locks an ordinary public create by
    // the same author takes.
    let content_hash = epigraph_crypto::ContentHasher::hash(original.content.as_bytes());
    epigraph_db::ClaimRepository::lock_content_hash_agents(
        &mut tx,
        &[team, sharer, epigraph_db::TEXT_LOCK_HOLDER].map(|id| (content_hash.to_vec(), id)),
    )
    .await?;
    if let Some(existing) = epigraph_db::ClaimRepository::find_current_by_content_hash_and_owner(
        &mut tx,
        &viewer,
        content_hash.as_slice(),
        team,
    )
    .await?
    {
        return Err(ApiError::Conflict {
            reason: format!(
                "group {team} already owns this content as claim {existing}; nothing was written"
            ),
        });
    }

    let mut shared_claim =
        epigraph_core::Claim::new(original.content.clone(), author, pub_key, truth);
    shared_claim.content_hash = content_hash;
    // The server attests the copy it inserts (backlog 953d5707).
    let signer_id = crate::edge_signer::attest_claim(state.edge_signing_key(), &mut shared_claim);
    let shared_id = shared_claim.id.as_uuid();
    epigraph_db::ClaimRepository::create_strict_signed(
        &mut tx,
        &shared_claim,
        epigraph_core::TenancyDecl::public(team),
        signer_id,
    )
    .await
    .map_err(|e| {
        // The transaction is stamped with the groups the viewer had when the
        // request came in, while the team was resolved after that: a team the
        // caller joined in between is resolved but not in the stamp. (One it
        // LEFT since then is still in the stamp, so that share lands.) A coded
        // refusal (e.g. ROL01) keeps its own answer.
        let refused = crate::errors::db_is_insufficient_privilege(&e);
        match ApiError::from(e) {
            ApiError::DatabaseError { .. } if refused => crate::errors::write_refused("copy"),
            other => other,
        }
    })?;

    epigraph_db::ClaimRepository::update_labels_conn(
        &mut tx,
        shared_id,
        &["workflow", "global", "shared"].map(String::from),
        &[],
    )
    .await?;

    epigraph_db::EdgeRepository::create_signed_conn(
        &mut tx,
        state.edge_signing_key(),
        sharer,
        "agent",
        shared_id,
        "claim",
        epigraph_db::AUTHORED_RELATIONSHIP,
        None,
        None,
        None,
    )
    .await?;
    // From the copy to the original. Between two public claims the edge belongs
    // to its source claim's group (migration 482), here the team.
    let edge_id = epigraph_db::EdgeRepository::create_signed_conn(
        &mut tx,
        state.edge_signing_key(),
        shared_id,
        "claim",
        request.workflow_id,
        "claim",
        "SHARED_BY",
        None,
        None,
        None,
    )
    .await
    .map_err(|e| match e {
        // The copy is this transaction's own row, so the endpoint that is gone
        // is the original: the caller can no longer read it.
        epigraph_db::DbError::ForeignKeyViolation { .. } => source_changed(),
        other => other.into(),
    })?;

    // Again, LAST: the original may have been made private, retired or
    // relabelled since it was read above. This narrows that window to the
    // commit itself; it does not close it (a row lock would take the UPDATE
    // policy, which refuses another group's row).
    shareable_workflow(&mut tx, &viewer, request.workflow_id)
        .await
        .map_err(|e| match e {
            ApiError::NotFound { .. } | ApiError::Forbidden { .. } | ApiError::Conflict { .. } => {
                source_changed()
            }
            other => other,
        })?;
    tx.commit().await?;

    // After the commit, so a failed embed changes nothing.
    state
        .embed_claim_as(&viewer, shared_id, &original.content, "share_skill.embed")
        .await;

    Ok((
        StatusCode::CREATED,
        Json(ShareSkillResponse {
            shared_claim_id: shared_id,
            original_workflow_id: request.workflow_id,
            edge_id,
            owner_group_id: team,
        }),
    ))
}
