//! GET /api/v1/claims/:id/cross_source_matches (T20).
//!
//! Returns two arrays for the given claim:
//! - `corroborates`: claim→claim edges with relationship `CORROBORATES` or
//!   `corroborates`, either direction. These include agent-asserted
//!   corroborations as well as matcher promotions; only the matcher's carry
//!   `properties.source = 'cross_source_matcher'`.
//! - `pending`: `match_candidates` rows in `status = 'pending'`. Promoted /
//!   rejected rows are intentionally omitted — the UI surface for those is
//!   either the CORROBORATES edge itself or admin tooling.
//!
//! POST /api/v1/match_candidates/:id/decide takes `promote`, `reject` and
//! `retire`. `retire` is the undo of a promotion — the only verdict that
//! accepts an already-decided row (see `decide_candidate`).
//!
//! KNOWN GAP: `corroborates` is the only edge array, so a pair promoted as a
//! *contradiction* (see `decide_candidate`) leaves `pending` without appearing
//! anywhere in this response. Surfacing contradictions needs a response-shape
//! change; tracked separately.
//!
//! 404 when the claim doesn't exist. 200 with empty arrays when it exists
//! but has no matches.

use axum::extract::Query;
use axum::{
    extract::{Path, State},
    Json,
};
use serde::Serialize;
use std::collections::HashMap;
use uuid::Uuid;

use crate::middleware::bearer::ViewerExtractor;
use crate::{errors::ApiError, state::AppState};

// Cross-source matches reads two tables (edges, match_candidates) via raw
// sqlx. Local helpers fold sqlx errors into ApiError::DatabaseError so the
// existing DbError → ApiError bridge isn't bypassed silently.
#[cfg(feature = "db")]
fn map_sqlx<T>(r: Result<T, sqlx::Error>) -> Result<T, ApiError> {
    r.map_err(|e| ApiError::DatabaseError {
        message: e.to_string(),
    })
}

#[derive(Serialize)]
pub struct CorroboratesEdge {
    pub edge_id: String,
    pub source_id: String,
    pub target_id: String,
    pub properties: serde_json::Value,
}

#[derive(Serialize)]
pub struct PendingCandidate {
    pub id: String,
    pub claim_a: String,
    pub claim_b: String,
    pub score: f32,
    pub features: serde_json::Value,
    /// The verifier was last asked about the pair and gave no verdict.
    pub verifier_declined: bool,
    /// The last call to the verifier about the pair or one of its claims failed.
    pub verifier_failed: bool,
    pub verifier_verdict: Option<String>,
    pub verifier_rationale: Option<String>,
    pub matcher_run_id: Option<String>,
    pub created_at: String,
}

#[derive(Serialize)]
pub struct CrossSourceMatchesResponse {
    pub claim_id: String,
    pub corroborates: Vec<CorroboratesEdge>,
    pub pending: Vec<PendingCandidate>,
}

/// # Tenancy (PR-09)
///
/// This is the HTTP twin of MCP `find_cross_source_matches`, and it carried the
/// same two fail-opens: an unfiltered `CORROBORATES` edge scan (duplicated
/// verbatim from the MCP tool) and an unfiltered `list_for_claim`. Both now go
/// through `MatchCandidateRepo`, viewer-scoped, and the duplication is gone —
/// one repo function serves both transports, which is what CLAUDE.md's "do not
/// duplicate SQL between them" asks for.
///
/// That makes the two transports return identical row sets *by construction*,
/// which is a structural argument and **not** a tested one. Plan §8.4 #16's
/// parameterised MCP/HTTP parity suite does not exist in this tree and PR-09
/// does not write it; the non-delivery is recorded in the PR-09 ledger entry as
/// D-PR16-mcp-http-parity-suite. An earlier revision of this comment asserted
/// the parity property as held. It is not asserted here, because nothing tests
/// it — the same standard `no_inline_sql_in_tools.rs`'s module doc applies to
/// its own acceptance line.
///
/// The existence probe is scoped too: a claim the viewer cannot read must 404
/// exactly as a nonexistent one does (§8.5), or this endpoint is an existence
/// oracle for every private claim id.
///
/// # Scope
///
/// Requires `claims:read`, checked here rather than left to router placement,
/// for the same reason `list_candidates` below gives. It matches the MCP twin
/// (`find_cross_source_matches` in `epigraph-mcp/src/scope_map.rs`). The check
/// runs before the existence probe, so a caller without the scope gets the
/// same 403 for an absent id as for a present one.
#[cfg(feature = "db")]
pub async fn get_cross_source_matches(
    State(state): State<AppState>,
    ViewerExtractor(viewer): ViewerExtractor,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Path(claim_id): Path<Uuid>,
) -> Result<Json<CrossSourceMatchesResponse>, ApiError> {
    let auth = auth_ctx
        .ok_or(ApiError::Unauthorized {
            reason: "get_cross_source_matches requires authentication".into(),
        })?
        .0;
    crate::middleware::scopes::check_scopes(&auth, &["claims:read"])?;

    // 404 if the claim doesn't exist *for this viewer*. Using count(*) so we
    // don't pay for the full row hydration we'd get from
    // ClaimRepository::get_by_id.
    let exists_sql = viewer.splice(
        "SELECT COUNT(*)::bigint FROM claims c
             WHERE c.id = $1 /* {VISIBILITY:c} */",
        2,
    );
    let mut exists_q = sqlx::query_as::<_, (i64,)>(&exists_sql).bind(claim_id);
    // Guarded, not `unwrap_or(&[])`: a `Bypass` viewer renders no predicate and
    // would receive one bind more than the statement references.
    if let Some(g) = viewer.group_bind() {
        exists_q = exists_q.bind(g);
    }
    // The probe and both reads share ONE viewer-stamped connection. They ran
    // on `state.db_pool` (and a `MatchCandidateRepo` built over it), an
    // unstamped `epigraph_app` session in production, where the FORCEd
    // `claims` policy admitted public claims only: a member asking about its
    // own group-private claim got a 404 here.
    let mut read =
        crate::routes::open_scoped_read(&state, &viewer, "get_cross_source_matches").await?;
    let exists: (i64,) = map_sqlx(exists_q.fetch_one(&mut *read).await)?;
    if exists.0 == 0 {
        return Err(ApiError::NotFound {
            entity: "claim".to_string(),
            id: claim_id.to_string(),
        });
    }

    let edge_rows = map_sqlx(
        epigraph_db::MatchCandidateRepo::corroborates_edges_for_claim_conn(
            &mut read, &viewer, claim_id,
        )
        .await,
    )?;
    let corroborates: Vec<CorroboratesEdge> = edge_rows
        .into_iter()
        .map(|(id, src, tgt, properties)| CorroboratesEdge {
            edge_id: id.to_string(),
            source_id: src.to_string(),
            target_id: tgt.to_string(),
            properties,
        })
        .collect();

    let candidate_rows = map_sqlx(
        epigraph_db::MatchCandidateRepo::list_for_claim_conn(&mut read, &viewer, claim_id).await,
    )?;
    crate::routes::finish_scoped_read(read, "get_cross_source_matches").await?;
    let pending: Vec<PendingCandidate> = candidate_rows
        .into_iter()
        .filter(|r| r.status == "pending")
        .map(|r| PendingCandidate {
            id: r.id.to_string(),
            claim_a: r.claim_a.to_string(),
            claim_b: r.claim_b.to_string(),
            score: r.score,
            features: r.features,
            verifier_declined: r.verifier_declined,
            verifier_failed: r.verifier_failed,
            verifier_verdict: r.verifier_verdict,
            verifier_rationale: r.verifier_rationale,
            matcher_run_id: r.matcher_run_id.map(|u| u.to_string()),
            created_at: r.created_at.to_rfc3339(),
        })
        .collect();

    Ok(Json(CrossSourceMatchesResponse {
        claim_id: claim_id.to_string(),
        corroborates,
        pending,
    }))
}

#[cfg(not(feature = "db"))]
pub async fn get_cross_source_matches(
    State(_state): State<AppState>,
    Path(claim_id): Path<Uuid>,
) -> Result<Json<CrossSourceMatchesResponse>, ApiError> {
    Ok(Json(CrossSourceMatchesResponse {
        claim_id: claim_id.to_string(),
        corroborates: Vec::new(),
        pending: Vec::new(),
    }))
}

#[derive(serde::Deserialize)]
pub struct ListCandidatesQuery {
    pub status: Option<String>,
    pub limit: i64,
}

#[derive(Serialize)]
pub struct PendingCandidateOut {
    pub id: String,
    pub claim_a: String,
    pub claim_a_excerpt: String,
    /// `candidate` or `rejected` while claim A is not committed (migration
    /// 417), absent once it is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claim_a_candidate_state: Option<String>,
    pub claim_b: String,
    pub claim_b_excerpt: String,
    /// The same for claim B.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claim_b_candidate_state: Option<String>,
    pub score: f32,
    /// The verifier was last asked about the pair and gave no verdict.
    pub verifier_declined: bool,
    /// The last call to the verifier about the pair or one of its claims failed.
    pub verifier_failed: bool,
    pub verifier_verdict: Option<String>,
    pub verifier_rationale: Option<String>,
    pub created_at: String,
}

fn excerpt(content: Option<&String>) -> String {
    match content {
        Some(c) => {
            let trimmed: String = c.chars().take(200).collect();
            if c.chars().count() > 200 {
                format!("{trimmed}…")
            } else {
                trimmed
            }
        }
        None => "(claim not found)".to_string(),
    }
}

/// Lists cross-source match candidates, including verbatim content excerpts of
/// both claims in each pair.
///
/// Fails closed on its own rather than trusting router placement: the
/// `#[cfg(feature = "db")]` router puts this path in the protected chain, but
/// the `#[cfg(not(feature = "db"))]` router registers the same path under
/// `public`. Guarding here means the handler cannot leak claim content if it is
/// ever re-placed in a public chain. `claims:read` matches the MCP twin of this
/// operation (`list_match_candidates` in `epigraph-mcp/src/scope_map.rs`);
/// the sibling `decide_candidate` requires `claims:write`, as does its MCP twin.
#[cfg(feature = "db")]
pub async fn list_candidates(
    State(state): State<AppState>,
    ViewerExtractor(viewer): ViewerExtractor,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Query(q): Query<ListCandidatesQuery>,
) -> Result<Json<Vec<PendingCandidateOut>>, ApiError> {
    let auth = auth_ctx
        .ok_or(ApiError::Unauthorized {
            reason: "list_candidates requires authentication".into(),
        })?
        .0;
    crate::middleware::scopes::check_scopes(&auth, &["claims:read"])?;

    let status_ref = match q.status.as_deref() {
        Some(s @ ("pending" | "promoted" | "rejected" | "stale")) => Some(s),
        Some(other) => {
            return Err(ApiError::BadRequest {
                message: format!(
                    "status must be one of pending|promoted|rejected|stale, got {other}"
                ),
            });
        }
        None => None,
    };

    // Both reads share ONE viewer-stamped connection, for the reason given in
    // `get_cross_source_matches`: on the unstamped `state.db_pool` every
    // candidate naming the caller's own group-private claim was dropped by the
    // `claims` join, and its excerpt by the content read.
    let mut read = crate::routes::open_scoped_read(&state, &viewer, "list_candidates").await?;
    let rows = map_sqlx(
        epigraph_db::MatchCandidateRepo::list_conn(&mut read, &viewer, status_ref, q.limit).await,
    )?;

    let mut claim_ids: Vec<Uuid> = Vec::with_capacity(rows.len() * 2);
    for r in &rows {
        claim_ids.push(r.claim_a);
        claim_ids.push(r.claim_b);
    }
    claim_ids.sort_unstable();
    claim_ids.dedup();

    // PR-09: was an inline unfiltered `SELECT id, content FROM claims`. The
    // ids can now only come from candidates the viewer can already see, so this
    // was defence-in-depth rather than a live leak — but a route-layer content
    // read with no viewer is the exact shape `no_bypass_in_handlers.rs` and
    // CLAUDE.md's "all SQL stays in repos" exist to keep out.
    //
    // `_any_version`, deliberately. The obvious call is `contents_by_ids`, and
    // an earlier revision made it — but that function carries
    // `COALESCE(is_current, true) = true`, a contract of the rerank pool it was
    // written for. `match_candidates` rows outlive the claims they name:
    // nothing prunes the queue when `supersede_claim` / `mark_duplicate` flips
    // `is_current`, so every such pair would have rendered as the literal
    // "(claim not found)" — a silent narrowing of an endpoint whose doc above
    // promises verbatim excerpts, and actively false text, since the claim
    // exists. The visibility predicate is identical between the two, so this is
    // a version-scope choice, not a read-authority one.
    let content_by_id: HashMap<Uuid, String> =
        epigraph_db::ClaimRepository::contents_by_ids_any_version(&mut *read, &viewer, &claim_ids)
            .await?;
    let uncommitted = epigraph_db::CandidateStateRepository::uncommitted_among(
        &mut read,
        &viewer,
        &claim_ids,
        &[],
    )
    .await?;
    crate::routes::finish_scoped_read(read, "list_candidates").await?;

    let out = rows
        .into_iter()
        .map(|r| PendingCandidateOut {
            id: r.id.to_string(),
            claim_a_excerpt: excerpt(content_by_id.get(&r.claim_a)),
            claim_a_candidate_state: uncommitted.state_of(r.claim_a),
            claim_a: r.claim_a.to_string(),
            claim_b_excerpt: excerpt(content_by_id.get(&r.claim_b)),
            claim_b_candidate_state: uncommitted.state_of(r.claim_b),
            claim_b: r.claim_b.to_string(),
            score: r.score,
            verifier_declined: r.verifier_declined,
            verifier_failed: r.verifier_failed,
            verifier_verdict: r.verifier_verdict,
            verifier_rationale: r.verifier_rationale,
            created_at: r.created_at.to_rfc3339(),
        })
        .collect();

    Ok(Json(out))
}

#[cfg(not(feature = "db"))]
pub async fn list_candidates(
    State(_state): State<AppState>,
    Query(_q): Query<ListCandidatesQuery>,
) -> Result<Json<Vec<PendingCandidateOut>>, ApiError> {
    Ok(Json(Vec::new()))
}

#[derive(serde::Deserialize)]
pub struct DecideCandidateRequest {
    pub verdict: String,
}

/// Map a conditional decide's outcome: a candidate decided by a concurrent
/// request between this one's read and its write gets the SAME 409 as a
/// sequential replay on a decided row (`reject_if_decided`), because to the
/// caller the two are the same fact. A promote whose `verifier_verdict` was
/// re-scored in between also gets a 409: the row is still decidable, but not
/// on the verdict this request read. A promote with a structural endpoint
/// (backlog 642a3c93: a thesis, section or paragraph, never a cross-source
/// match) is a 422 `StructuralEndpoint` whose `details` are `{"code":
/// "STRUCTURAL_ENDPOINT", "claim_ids": [...]}`, the code MCP
/// `decide_match_candidate` answers in its `data.code`. A promote of a
/// candidate that the verifier declined when it was last asked is a 422
/// `VerifierDeclined`, `details` `{"code": "VERIFIER_DECLINED"}`, and of one
/// where the last call to it, about the pair or one of its claims, failed a 422
/// `VerifierFailed`, code `VERIFIER_FAILED`.
#[cfg(feature = "db")]
fn refuse_if_lost_race(id: Uuid, outcome: epigraph_db::DecideOutcome) -> Result<(), ApiError> {
    match outcome {
        epigraph_db::DecideOutcome::Decided => Ok(()),
        epigraph_db::DecideOutcome::AlreadyDecided { status } => Err(ApiError::Conflict {
            reason: format!("candidate {id} already decided (status={status})"),
        }),
        epigraph_db::DecideOutcome::VerdictChanged { verdict } => Err(ApiError::Conflict {
            reason: format!(
                "candidate {id}: its verifier_verdict changed (now {}) while this promote was \
                 in flight, so the edge polarity it resolved no longer holds; nothing was \
                 written. Re-read the candidate and decide again",
                verdict.as_deref().unwrap_or("none")
            ),
        }),
        epigraph_db::DecideOutcome::StructuralEndpoint { claim_ids } => {
            Err(ApiError::refused_with(
                crate::errors::RefusalStatus::UnprocessableEntity,
                "StructuralEndpoint",
                format!(
                    "cannot promote candidate {id}: {} is a structural node (a thesis, section \
                     or paragraph, properties.level 0-2), which is never a cross-source match; \
                     nothing was written. Reject it instead.",
                    claim_ids
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(" and ")
                ),
                serde_json::json!({
                    "code": epigraph_db::repos::match_candidate::STRUCTURAL_ENDPOINT,
                    "claim_ids": claim_ids,
                }),
            ))
        }
        epigraph_db::DecideOutcome::VerifierDeclined => Err(ApiError::refused_with(
            crate::errors::RefusalStatus::UnprocessableEntity,
            "VerifierDeclined",
            format!(
                "cannot promote candidate {id}: the verifier was last asked about this pair and gave no \
                 verdict, so how the claims relate is not known; nothing was written. Reject it, \
                 or promote it once it has a new verdict."
            ),
            serde_json::json!({
                "code": epigraph_db::repos::match_candidate::VERIFIER_DECLINED,
            }),
        )),
        epigraph_db::DecideOutcome::VerifierFailed => Err(ApiError::refused_with(
            crate::errors::RefusalStatus::UnprocessableEntity,
            "VerifierFailed",
            format!(
                "cannot promote candidate {id}: the last call to the verifier about this pair \
                 or one of its claims failed, so how the claims relate is not known; nothing was written. Reject it, \
                 or promote it once it has a new verdict."
            ),
            serde_json::json!({
                "code": epigraph_db::repos::match_candidate::VERIFIER_FAILED,
            }),
        )),
    }
}

/// The answer when the write that decides a candidate lost a lock conflict: nothing was
/// committed, so the request can be sent again. Said here and not by a place in
/// `middleware::attach_conflict::LINK_ROUTES`: the route reads the candidate again after
/// its commit, and a `retire` can have recorded a deferral, so it can also fail later.
#[cfg(feature = "db")]
fn undecided(e: &epigraph_db::DbError) -> ApiError {
    tracing::warn!(error = %e, "a decision lost a lock conflict");
    ApiError::from(epigraph_db::lock_conflict_refusal())
}

/// Decide a match candidate: `promote`, `reject` or `retire`.
///
/// # Errors
/// 403 without the verdict's scope; 404 for a candidate that does not exist,
/// and, on `promote` and `reject`, for one naming a claim the caller cannot
/// read (`retire` is an administrative act over every candidate); 409 for one
/// already decided, and with the code `lock_conflict` when the database ended a promote
/// or reject over a lock another change held.
#[cfg(feature = "db")]
pub async fn decide_candidate(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Path(id): Path<Uuid>,
    Json(req): Json<DecideCandidateRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = auth_ctx
        .ok_or(ApiError::Unauthorized {
            reason: "decide_candidate requires authentication".into(),
        })?
        .0;
    // Scope is per-VERDICT, not per-route, because this one entry point covers
    // two different kinds of act:
    //   promote / reject  — ADDITIVE. They record a decision and, for promote,
    //                       create an edge. `claims:write`, same as filing a
    //                       challenge.
    //   retire            — AUTHORITATIVE. It withdraws an assertion someone
    //                       else made: it retracts the edge and deletes the
    //                       derived factors, bp_messages and BBAs. That is the
    //                       same class of act as supersession, so it takes
    //                       `claims:admin`, matching the peer routes
    //                       (versioning::mark_duplicate, conflicts,
    //                       policies).
    // A single route-wide `claims:write` would let any writer withdraw another
    // principal's assertion, and 50 of 825 production oauth_clients hold
    // `claims:write`.
    let required: &[&str] = if req.verdict.eq_ignore_ascii_case("retire") {
        &["claims:admin"]
    } else {
        &["claims:write"]
    };
    crate::middleware::scopes::check_scopes(&auth, required)?;

    // Decision provenance: prefer agent_id, fall back to client_id (sub).
    //
    // HISTORICAL NOTE (corrected in PR-02): OAuth *service* clients — notably
    // the Telegram approval bridge — were created with `agent_id = NULL` and
    // nothing ever linked one, so `auth.agent_id` was `None` for every decision
    // they made and `decided_by` was written as NULL, silently dropping the
    // identity behind a promotion that creates a real CORROBORATES edge.
    // `AgentRepository::ensure_for_client` now materialises a principal at every
    // token-mint site, so `auth.agent_id` is populated for any token minted
    // since. The fallback stays: tokens minted BEFORE PR-02 are still in
    // circulation until they expire, and test helpers mint `agent_id: None`
    // directly. Collapsing the ~20 `agent_id.or(client_id)` sites across
    // claims/edges/belief/graph_query is PR-03/PR-06 work.
    //
    // `agents.id` and `oauth_clients.id` are disjoint UUID spaces, so a reader
    // can tell which kind of principal a `decided_by` names by looking it up;
    // `match_candidates.decided_by` has no foreign key, so a client UUID here
    // violates no constraint. Same `agent_id.or(client_id)` idiom already used
    // for authenticated identity in `routes/claims.rs`.
    let decided_by = auth.agent_id.or(Some(auth.client_id));

    let not_found = || ApiError::NotFound {
        entity: "match_candidate".to_string(),
        id: id.to_string(),
    };
    let row = if req.verdict.eq_ignore_ascii_case("retire") {
        let mut read = state.read_as(&viewer).await?;
        match epigraph_db::MatchCandidateRepo::get_conn(&mut read, id).await {
            Err(sqlx::Error::RowNotFound) => return Err(not_found()),
            r => map_sqlx(r)?,
        }
    } else {
        let mut read = state.read_as(&viewer).await?;
        map_sqlx(epigraph_db::MatchCandidateRepo::get_readable_conn(&mut read, &viewer, id).await)?
            .ok_or_else(not_found)?
    };

    // Undecided-only guard. This lives *inside* the `promote` / `reject` arms
    // rather than above the match, because those two are the verdicts that
    // must not be replayed: a second `promote` overwrites `decided_by` and
    // re-creates an edge a retirement just removed, and a re-`reject` rewrites
    // the provenance of a ruling already made.
    //
    // `retire` is the deliberate exception — it is the *undo* of a decision,
    // so a decided row is precisely its input. Hoisting the guard above the
    // match (its original position) is what made a promoted candidate
    // unretractable over HTTP at all, leaving the `retire_match_candidates`
    // operator binary on the host as the only route.
    let reject_if_decided = || -> Result<(), ApiError> {
        if row.status == "pending" {
            return Ok(());
        }
        Err(ApiError::Conflict {
            reason: format!("candidate {id} already decided (status={})", row.status),
        })
    };

    match req.verdict.as_str() {
        "retire" => {
            use epigraph_engine::admin_cascade::{self, CascadeCause, CascadeTrigger};
            // Migrations 117 and 118: the retirement is ADMINISTRATIVE end to
            // end. The flip to `stale` is refused on a non-privileged session
            // (118's `match_candidates_stale_guard`), and the matcher edge it
            // retracts is owned by nobody when both claims are public (117).
            // So the flip, the retraction and the derived-row deletes run
            // together, in one transaction, on the maintenance connection,
            // audited under this caller. The status read above is the
            // precondition: a candidate decided again meanwhile is refused.
            let mut trigger = CascadeTrigger::new(
                CascadeCause::MatchRetire,
                viewer.principal(),
                Some(epigraph_engine::admin_cascade::OauthPrincipal::from(&auth)),
                id,
                None,
            );
            trigger.candidate_status = Some(row.status.clone());
            let db_err = |e: String| ApiError::DatabaseError { message: e };
            let (cascade, outcome, belief_cascade) = match state.admin_cascade_session().await {
                Ok(mut session) => {
                    let (conn, admin_viewer) = session.split();
                    admin_cascade::apply_match_retire(conn, admin_viewer, &viewer, &trigger, id)
                        .await
                }
                // No maintenance connection: nothing about the candidate
                // changes. The whole retirement is recorded as a deferred
                // request, on a transaction stamped with the CALLER's viewer
                // (117's definer attributes the row to the session principal
                // and records the candidate's status itself), for the
                // operator's replay to carry out.
                Err(reason) => {
                    let mut tx = state.write_as(&viewer, "decide_candidate.retire").await?;
                    let status = admin_cascade::record_deferral(&mut *tx, &trigger, &reason)
                        .await
                        .map_err(|e| {
                            db_err(format!("Failed to record the deferred retirement: {e}"))
                        })?;
                    tx.commit().await.map_err(|e| db_err(e.to_string()))?;
                    (status, None, Default::default())
                }
            };
            // Not retired (deferred, or refused on the maintenance connection):
            // the candidate is as it was, and the response says so rather than
            // reporting a retirement that did not happen.
            let Some(outcome) = outcome else {
                let mut read = state.read_as(&viewer).await?;
                let now = map_sqlx(epigraph_db::MatchCandidateRepo::get_conn(&mut read, id).await)?;
                return Ok(Json(serde_json::json!({
                    "id": id.to_string(),
                    "status": now.status,
                    "previous_status": row.status,
                    "retired": false,
                    "cascade": cascade,
                    "edges_retracted": 0,
                    "factors_deleted": 0,
                    "bp_messages_deleted": 0,
                    "bbas_invalidated": 0,
                    "affected_claims": Vec::<String>::new(),
                    "retracted_edges": Vec::<serde_json::Value>::new(),
                })));
            };
            let previous_status = outcome.previous_status.clone();

            // When the retirement withdrew anything, the cascade already
            // re-derived both endpoints' belief from the `mass_functions` that
            // survive (`belief_cascade`, audited under
            // `cascade.belief_audit_event_id`). Re-running
            // `POST /api/v1/bp/propagate` would NOT do that job: it builds its
            // variables from the surviving `factors` only, so an endpoint whose
            // only factor was the matcher edge is no longer a variable and keeps
            // whatever value a past `apply_updates: true` run wrote, and scalar
            // BP seeds its priors from that stored value. A propagate after the
            // retirement folds the remaining factors back in; it is optional.
            return Ok(Json(serde_json::json!({
                "id": id.to_string(),
                "status": "stale",
                "previous_status": previous_status,
                "retired": true,
                "cascade": cascade,
                "belief_cascade": belief_cascade,
                "edges_retracted": outcome.edges_retracted,
                "factors_deleted": outcome.factors_deleted,
                "bp_messages_deleted": outcome.bp_messages_deleted,
                "bbas_invalidated": outcome.bbas_invalidated,
                "affected_claims": outcome.affected_claims
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>(),
                // The undo record. The delete is irreversible and the edge
                // properties carry the promotion's whole provenance, so the
                // online path returns what the `retire_match_candidates`
                // binary writes to its `--dump` file.
                "retracted_edges": outcome.retracted_edges,
            })));
        }
        "promote" => {
            reject_if_decided()?;
            // Resolve the polarity FIRST — before the current-ness guard and
            // before the status write. "promote" is the operator saying "act on
            // this pair", not "these claims agree": the relationship comes
            // from the row's own `verifier_verdict`. Writing CORROBORATES
            // unconditionally recorded the exact inverse of the verifier's
            // finding for contradicting pairs. Resolving up front also means a
            // refused promote cannot leave the row `promoted` with no edge.
            let disposition =
                epigraph_engine::matching::verifier::promotion_disposition_for_column(
                    row.verifier_verdict.as_deref(),
                )
                .map_err(|e| ApiError::BadRequest {
                    message: format!("cannot promote candidate {id}: {e}"),
                })?;
            let Some(relationship) = disposition.edge_relationship() else {
                return Err(ApiError::BadRequest {
                    message: format!(
                        "cannot promote candidate {id}: verifier_verdict '{}' means the claims \
                         are unrelated, so there is no edge to record. Reject it instead.",
                        row.verifier_verdict.as_deref().unwrap_or("distinct")
                    ),
                });
            };

            // The guard, the status flip and the edge run on ONE transaction
            // stamped from the caller, as MCP `decide_match_candidate` runs
            // them: an unstamped session reads no group-private claim, so a
            // member's promote of its own private pair would be refused below
            // as "not current".
            let mut tx = state.write_as(&viewer, "decide_candidate").await?;
            let all_current = epigraph_db::ClaimRepository::are_all_current(
                &mut *tx,
                &viewer,
                &[row.claim_a, row.claim_b],
            )
            .await
            .map_err(|e| ApiError::DatabaseError {
                message: e.to_string(),
            })?;
            if !all_current {
                return Err(ApiError::BadRequest {
                    message: format!(
                        "cannot promote candidate {id}: both claims must be current \
                         (is_current=true)"
                    ),
                });
            }

            // Conditional on the row still being `pending` with the verdict
            // read above (`MatchCandidateRepo::promote_if_pending_conn`):
            // `reject_if_decided` above is a read-then-gate check that two
            // concurrent decides can both pass, and this write is what decides
            // the race. A reject that commits first is never overwritten, a
            // retirement cannot slip between the status flip and the edge
            // INSERT, and a matcher re-score of the verdict `relationship` was
            // resolved from refuses the promote instead of inverting it.
            //
            // The transaction is stamped with the caller: the edge belongs to
            // the group that owns its source claim (migration 482), so the
            // database refuses a decider who does not write for that group
            // (`LNK01`, 403) and the candidate stays `pending`.
            let props = serde_json::json!({
                "candidate_id": id,
                "score": row.score,
                "features": row.features,
                "verifier_verdict": row.verifier_verdict,
                "decided_by": decided_by,
                "source": "cross_source_matcher",
            });
            let outcome = epigraph_db::MatchCandidateRepo::promote_if_pending_conn(
                &mut tx,
                state.edge_signing_key(),
                id,
                decided_by,
                row.verifier_verdict.as_deref(),
                relationship,
                props,
            )
            .await
            .map_err(|e| {
                if e.is_lock_conflict() {
                    return undecided(&e);
                }
                // A pair with a group-private side, and a caller who reads both
                // claims but does not write for the group that owns the edge:
                // row security refuses the edge, and the flip goes with it.
                let coded = epigraph_db::refusal_codes::guard_code(&e).is_some()
                    || epigraph_db::refusal_codes::route_code(&e).is_some();
                if !coded && crate::errors::db_is_insufficient_privilege(&e) {
                    return crate::errors::write_refused("candidate's edge");
                }
                // Migration 482's coded refusal (`LNK01`, 403: the source claim's
                // group owns the edge and the decider does not write for it) is
                // answered by the shared mapping with its code, as is every other
                // error.
                ApiError::from(e)
            })?;
            refuse_if_lost_race(id, outcome)?;
            tx.commit().await?;
        }
        "reject" => {
            reject_if_decided()?;
            let mut tx = state.write_as(&viewer, "decide_candidate").await?;
            let outcome =
                epigraph_db::MatchCandidateRepo::reject_if_pending_conn(&mut tx, id, decided_by)
                    .await
                    .map_err(|e| {
                        if e.is_lock_conflict() {
                            return undecided(&e);
                        }
                        ApiError::DatabaseError {
                            message: e.to_string(),
                        }
                    })?;
            refuse_if_lost_race(id, outcome)?;
            tx.commit().await?;
        }
        other => {
            return Err(ApiError::BadRequest {
                message: format!("verdict must be 'promote', 'reject' or 'retire', got {other}"),
            });
        }
    }

    let mut read = state.read_as(&viewer).await?;
    let updated = map_sqlx(epigraph_db::MatchCandidateRepo::get_conn(&mut read, id).await)?;
    Ok(Json(serde_json::json!({
        "id": updated.id.to_string(),
        "status": updated.status,
    })))
}
