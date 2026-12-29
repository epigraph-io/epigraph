//! MCP tools for the cross-source matcher (T19).
//!
//! Read-or-decide tools only: no MCP route runs the matcher, on demand or
//! otherwise. MCP exposes the review surface listed below.
//!
//! New claims are matched by the nightly `cross_source_sweep --apply` run
//! (`crates/epigraph-cli/src/bin/cross_source_sweep.rs`). Each run seeds the
//! current claims that were never scanned or were last scanned over 7 days
//! ago, newest first, up to its `--limit`, and stamps
//! `claims.last_match_scan_at` on every seed it took. A claim waits until a
//! run reaches it: on a day when more claims are created than one run's limit,
//! the older never-scanned ones are left for later runs. No fixed latency is
//! promised. `find_cross_source_matches` reports a claim's coverage:
//! `never_swept: true` means no run has scanned it yet, so an empty candidate
//! list says nothing about it; `last_swept_at` is when one last did. A
//! structural claim (thesis, section or paragraph, `properties.level` 0-2) is
//! never a seed: it is reported as `structural: true` with no `never_swept`.
//!
//! - `find_cross_source_matches`: return existing match_candidates + CORROBORATES
//!   edges for a claim, plus the claim's sweep coverage
//!   (`last_swept_at` / `never_swept`) so an empty result is interpretable.
//!   Read-only.
//! - `list_match_candidates`: list the queue, sorted by score desc, optionally
//!   filtered by status.
//! - `decide_match_candidate`: promote or reject a `pending` row. Promotion
//!   writes the edge the row's `verifier_verdict` calls for — `CORROBORATES`
//!   for same/paraphrase/overlapping, `contradicts` for contradicts — and
//!   refuses outright for `distinct`. A promote is also refused when either
//!   claim is a structural node (thesis, section or paragraph,
//!   `properties.level` 0-2), with the named code `STRUCTURAL_ENDPOINT` in
//!   `data.code`, and when the verifier declined the pair when it was last
//!   asked, with the code `VERIFIER_DECLINED`, or the last call about the pair or
//!   one of its claims failed, with the code `VERIFIER_FAILED`. Both arms refuse a row that is already decided,
//!   matching the HTTP route's 409. Refused on a read-only server, at dispatch like
//!   every write tool, and here again for a direct caller.
//! - `retire_match_candidate`: the undo of a promotion, and a SEPARATE tool
//!   because it carries `claims:admin`. It retracts the matcher edge together
//!   with the `factors` / `bp_messages` the `edges_auto_factor` trigger
//!   derived from it and flips the row to `stale`.

#![allow(clippy::wildcard_imports)]

use rmcp::model::*;
use serde::Serialize;

use crate::errors::{internal_error, invalid_params, parse_uuid, McpError};
use crate::server::EpiGraphMcpFull;
use crate::types::*;

use epigraph_db::repos::match_candidate::{
    STRUCTURAL_ENDPOINT, VERIFIER_DECLINED, VERIFIER_FAILED,
};
use epigraph_db::{ClaimRepository, DecideOutcome, MatchCandidateRepo};

fn success_json(value: &impl serde::Serialize) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(value).map_err(internal_error)?,
    )]))
}

#[derive(Serialize)]
struct CandidateOut {
    id: String,
    claim_a: String,
    claim_b: String,
    score: f32,
    status: String,
    /// The verifier was last asked about the pair and gave no verdict.
    verifier_declined: bool,
    /// The last call to the verifier about the pair or one of its claims failed.
    verifier_failed: bool,
    verifier_verdict: Option<String>,
    verifier_rationale: Option<String>,
    matcher_run_id: Option<String>,
    features: serde_json::Value,
    created_at: String,
    /// `candidate` (waiting for review) or `rejected` (migration 417) for the
    /// claim of that side; absent on a committed claim, and in the answers of
    /// the tools that decide a pair.
    #[serde(skip_serializing_if = "Option::is_none")]
    claim_a_candidate_state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    claim_b_candidate_state: Option<String>,
}

/// The listed pairs, each side marked when its claim is not committed.
async fn rows_to_out(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    rows: Vec<epigraph_db::MatchCandidateRow>,
) -> Result<Vec<CandidateOut>, McpError> {
    let ids: Vec<uuid::Uuid> = rows.iter().flat_map(|r| [r.claim_a, r.claim_b]).collect();
    let uncommitted =
        epigraph_db::CandidateStateRepository::uncommitted_among(conn, viewer, &ids, &[])
            .await
            .map_err(internal_error)?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let (a, b) = (r.claim_a, r.claim_b);
            CandidateOut {
                claim_a_candidate_state: uncommitted.state_of(a),
                claim_b_candidate_state: uncommitted.state_of(b),
                ..row_to_out(r)
            }
        })
        .collect())
}

fn row_to_out(r: epigraph_db::MatchCandidateRow) -> CandidateOut {
    CandidateOut {
        id: r.id.to_string(),
        claim_a: r.claim_a.to_string(),
        claim_b: r.claim_b.to_string(),
        score: r.score,
        status: r.status,
        verifier_declined: r.verifier_declined,
        verifier_failed: r.verifier_failed,
        verifier_verdict: r.verifier_verdict,
        verifier_rationale: r.verifier_rationale,
        matcher_run_id: r.matcher_run_id.map(|u| u.to_string()),
        features: r.features,
        created_at: r.created_at.to_rfc3339(),
        claim_a_candidate_state: None,
        claim_b_candidate_state: None,
    }
}

pub async fn find_cross_source_matches(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: FindCrossSourceMatchesParams,
) -> Result<CallToolResult, McpError> {
    let claim_id = parse_uuid(&params.claim_id)?;
    // All three reads on ONE connection stamped with the caller's viewer:
    // each joins `claims` / `edges`, whose row security on the plain pool's
    // session admits public rows only.
    let mut read = server.read_as(viewer, "find_cross_source_matches").await?;

    let candidates = MatchCandidateRepo::list_for_claim_conn(&mut read, viewer, claim_id)
        .await
        .map_err(internal_error)?;
    let candidates_out = rows_to_out(&mut read, viewer, candidates).await?;

    // Pull corroborates edges incident on the claim, in either stored spelling.
    // These are not only already-promoted matches: the matcher's rows carry
    // `properties.source = 'cross_source_matcher'`, while agent-asserted
    // corroborations (HTTP edge route `CORROBORATES`, MCP `link_epistemic`
    // `corroborates`) carry no such marker. Read `properties` to tell them
    // apart. The SQL moved to `MatchCandidateRepo::corroborates_edges_for_claim`
    // (PR-09): it was inline here and byte-identical inline in
    // `routes/cross_source.rs`, and neither copy filtered.
    let edges = MatchCandidateRepo::corroborates_edges_for_claim_conn(&mut read, viewer, claim_id)
        .await
        .map_err(internal_error)?;

    let corroborates: Vec<serde_json::Value> = edges
        .into_iter()
        .map(|(id, source_id, target_id, properties)| {
            serde_json::json!({
                "edge_id":    id.to_string(),
                "source_id":  source_id.to_string(),
                "target_id":  target_id.to_string(),
                "properties": properties,
            })
        })
        .collect();

    // Sweep coverage (backlog 4194b4a7 ask 3 / 9a513d47). Without it, an empty
    // `candidates` array is ambiguous between "the matcher scanned this claim
    // and found nothing" and "the matcher has never looked at this claim" —
    // and only the second is actionable (run the sweep). The per-claim marker
    // already existed (`claims.last_match_scan_at`, migration 037, stamped by
    // the `cross_source_sweep` CLI); nothing read it back out.
    //
    // The three-state return of `last_match_scan_at` is load-bearing: for a
    // claim this viewer cannot read we emit NEITHER field, keeping the
    // existing non-leaking shape (unreadable claim -> empty arrays, no 404).
    // Emitting `never_swept: true` there would answer a question about a row
    // the caller has no right to, and would answer it wrongly.
    let mut out = serde_json::json!({
        "claim_id":     claim_id.to_string(),
        "candidates":   candidates_out,
        "corroborates": corroborates,
    });
    let last_scan = MatchCandidateRepo::last_match_scan_at_conn(&mut read, viewer, claim_id)
        .await
        .map_err(internal_error)?;
    // A structural claim (thesis, section, paragraph; backlog 642a3c93) is
    // never a sweep seed, so it is never stamped. `never_swept: true` would
    // send the caller to wait for a sweep that can never cover it; say
    // `structural: true` instead and leave `never_swept` out.
    let structural = MatchCandidateRepo::is_structural_conn(&mut read, viewer, claim_id)
        .await
        .map_err(internal_error)?
        .unwrap_or(false);
    read.commit().await.map_err(internal_error)?;
    match last_scan {
        Some(scan) if structural => {
            out["structural"] = serde_json::json!(true);
            out["last_swept_at"] = scan.map_or(serde_json::Value::Null, |ts| {
                serde_json::json!(ts.to_rfc3339())
            });
        }
        Some(Some(ts)) => {
            out["last_swept_at"] = serde_json::json!(ts.to_rfc3339());
            out["never_swept"] = serde_json::json!(false);
        }
        Some(None) => {
            out["last_swept_at"] = serde_json::Value::Null;
            out["never_swept"] = serde_json::json!(true);
        }
        None => {}
    }
    success_json(&out)
}

pub async fn list_match_candidates(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: ListMatchCandidatesParams,
) -> Result<CallToolResult, McpError> {
    let limit = params.limit.unwrap_or(50).clamp(1, 500);

    let status_owned = params.status.as_deref().map(|s| s.to_lowercase());
    let status_ref = match status_owned.as_deref() {
        Some(s @ ("pending" | "promoted" | "rejected" | "stale")) => Some(s),
        Some(other) => {
            return Err(invalid_params(format!(
                "status must be one of pending|promoted|rejected|stale, got {other}"
            )));
        }
        None => None,
    };

    let mut read = server.read_as(viewer, "list_match_candidates").await?;
    let rows = MatchCandidateRepo::list_conn(&mut read, viewer, status_ref, limit)
        .await
        .map_err(internal_error)?;
    let out = rows_to_out(&mut read, viewer, rows).await?;
    read.commit().await.map_err(internal_error)?;
    success_json(&out)
}

/// Map a conditional decide's outcome: a candidate decided by a concurrent
/// caller between this call's read and its write gets the SAME refusal as a
/// sequential replay on a decided row (`reject_if_decided`), because to the
/// caller the two are the same fact. A promote whose `verifier_verdict` was
/// re-scored in between is refused too: the row is still decidable, but not on
/// the verdict this call read.
///
/// A promote with a structural endpoint (backlog 642a3c93) is not a race but
/// is answered here too, since the repo decides it on the same transaction:
/// `INVALID_PARAMS` whose message opens with [`STRUCTURAL_ENDPOINT`] and whose
/// `data` is `{"code": "STRUCTURAL_ENDPOINT", "claim_ids": [...], "retryable":
/// false}`. The claim ids are the candidate's own endpoints, which the caller
/// already read (`are_all_current` ran as the caller first).
fn refuse_if_lost_race(candidate_id: uuid::Uuid, outcome: DecideOutcome) -> Result<(), McpError> {
    match outcome {
        DecideOutcome::Decided => Ok(()),
        DecideOutcome::AlreadyDecided { status } => Err(invalid_params(format!(
            "candidate {candidate_id} already decided (status={status}); use \
             retire_match_candidate to undo a promotion"
        ))),
        DecideOutcome::VerdictChanged { verdict } => Err(invalid_params(format!(
            "candidate {candidate_id}: its verifier_verdict changed (now {}) while this promote \
             was in flight, so the edge polarity it resolved no longer holds; nothing was \
             written. Re-read the candidate and decide again",
            verdict.as_deref().unwrap_or("none")
        ))),
        DecideOutcome::StructuralEndpoint { claim_ids } => Err(McpError {
            code: ErrorCode::INVALID_PARAMS,
            message: format!(
                "{STRUCTURAL_ENDPOINT}: cannot promote candidate {candidate_id}: {} is a \
                 structural node (a thesis, section or paragraph, properties.level 0-2), which \
                 is never a cross-source match; nothing was written. Reject it instead.",
                claim_ids
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(" and ")
            )
            .into(),
            data: Some(serde_json::json!({
                "code": STRUCTURAL_ENDPOINT,
                "claim_ids": claim_ids,
                "retryable": false,
            })),
        }),
        DecideOutcome::VerifierDeclined => Err(McpError {
            code: ErrorCode::INVALID_PARAMS,
            message: format!(
                "{VERIFIER_DECLINED}: cannot promote candidate {candidate_id}: the verifier was last asked about this pair and gave no \
                 verdict, so how the claims relate is not known; nothing was written. Reject it, \
                 or promote it once it has a new verdict."
            )
            .into(),
            data: Some(serde_json::json!({
                "code": VERIFIER_DECLINED,
                "retryable": false,
            })),
        }),
        DecideOutcome::VerifierFailed => Err(McpError {
            code: ErrorCode::INVALID_PARAMS,
            message: format!(
                "{VERIFIER_FAILED}: cannot promote candidate {candidate_id}: the last call to \
                 the verifier about this pair or one of its claims failed, so how the claims relate is not known; \
                 nothing was written. Reject it, or promote it once it has a new verdict."
            )
            .into(),
            data: Some(serde_json::json!({
                "code": VERIFIER_FAILED,
                "retryable": false,
            })),
        }),
    }
}

/// Promote or reject a `pending` match candidate.
///
/// `promote` writes the edge the row's `verifier_verdict` calls for
/// (`CORROBORATES` or `contradicts`), stamped with the candidate's id in
/// `properties.candidate_id`; `reject` writes no edge. How that stamp links an
/// edge back to its candidate, and which other paths write it, is in
/// `docs/architecture/match-candidate-edge-provenance.md`.
///
/// The caller must be able to read both of the candidate's claims; otherwise
/// the answer is the one for a candidate that does not exist.
pub async fn decide_match_candidate(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: DecideMatchCandidateParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    server.reject_if_read_only()?;
    let candidate_id = parse_uuid(&params.candidate_id)?;
    let decision = params.verdict.to_lowercase();

    let repo = MatchCandidateRepo::new(server.pool.clone());
    let row = {
        let mut read = server.read_as(viewer, "decide_match_candidate").await?;
        MatchCandidateRepo::get_readable_conn(&mut read, viewer, candidate_id)
            .await
            .map_err(internal_error)?
            .ok_or_else(|| invalid_params(format!("match candidate {candidate_id} not found")))?
    };

    let acting = server.write_identity(auth, viewer).await?;
    let acting_agent = acting.agent_id();

    // Already-decided gate — transport parity with
    // `routes/cross_source.rs::decide_candidate`'s `reject_if_decided`
    // (409 Conflict, pinned by
    // `cross_source_route_tests::promote_and_reject_still_refuse_an_already_decided_candidate`).
    // Both decide arms are guarded because both corrupt the edge/row pairing
    // when replayed on a decided row: `reject` on a `promoted` row flips the
    // status while leaving the matcher edge live (an edge with no owning
    // candidate), and `promote` on a `stale` row re-creates the very edge a
    // `retire_match_candidate` just retracted. The undo is
    // `retire_match_candidate`, which deliberately carries NO such gate —
    // retirement is only ever applied to an already-`promoted` row.
    let reject_if_decided = || -> Result<(), McpError> {
        if row.status == "pending" {
            return Ok(());
        }
        Err(invalid_params(format!(
            "candidate {candidate_id} already decided (status={}); use \
             retire_match_candidate to undo a promotion",
            row.status
        )))
    };

    match decision.as_str() {
        "promote" => {
            reject_if_decided()?;
            // Resolve the polarity FIRST — before the current-ness guard and
            // before the status write. "promote" is the operator saying "act on
            // this pair", not "these claims agree": the relationship comes from
            // the row's own `verifier_verdict`. Writing CORROBORATES
            // unconditionally recorded the exact inverse of the verifier's
            // finding for contradicting pairs. Resolving up front also means a
            // refused promote cannot leave the row `promoted` with no edge.
            let disposition =
                epigraph_engine::matching::verifier::promotion_disposition_for_column(
                    row.verifier_verdict.as_deref(),
                )
                .map_err(|e| {
                    invalid_params(format!("cannot promote candidate {candidate_id}: {e}"))
                })?;
            let Some(relationship) = disposition.edge_relationship() else {
                return Err(invalid_params(format!(
                    "cannot promote candidate {candidate_id}: verifier_verdict '{}' means the \
                     claims are unrelated, so there is no edge to record. Reject it instead.",
                    row.verifier_verdict.as_deref().unwrap_or("distinct")
                )));
            };

            // The guard, the status flip and the edge all run on ONE
            // transaction stamped from the acting agent. On the plain pool (an
            // unstamped application session in production) row security hides
            // every group-private claim, so the guard below refused a member's
            // promote of a pair touching its own private claim as "not
            // current", and the edge INSERT, owned by that claim's group, would
            // have been refused by `edges_tenancy` anyway.
            // The matcher edge is attested at INSERT with the server's key
            // (backlog `dae795f8`), resolved before the stamped transaction.
            let edge_key = server.edge_signing_key().await?;
            let mut tx = crate::claim_helper::begin_author_stamped_tx(
                server,
                acting,
                "decide_match_candidate",
            )
            .await?;

            // Guard: the edge must connect two live claims. If
            // either endpoint was superseded or marked duplicate (is_current =
            // false) since the candidate was generated, promoting would create
            // a structural inconsistency — an edge incident on a retired claim
            // (backlog bug 5c7fc645). Refuse rather than write it. Read as the
            // caller: an endpoint it cannot read is refused the same way.
            if !ClaimRepository::are_all_current(&mut *tx, viewer, &[row.claim_a, row.claim_b])
                .await
                .map_err(internal_error)?
            {
                return Err(invalid_params(format!(
                    "cannot promote candidate {candidate_id}: a '{relationship}' edge requires \
                     both claims to be current (is_current=true). One of {} / {} is superseded, a \
                     duplicate, or missing.",
                    row.claim_a, row.claim_b
                )));
            }

            // The status flip and the edge write are ONE transaction, and the
            // flip is conditional on the row still being `pending` with the
            // verdict read above (`MatchCandidateRepo::promote_if_pending_conn`).
            // The early `reject_if_decided` above is a read-then-gate check
            // that two concurrent decides can both pass; this is what decides
            // the race, so a reject that commits first is never overwritten, a
            // retirement cannot slip between the flip and the edge, and a
            // matcher re-score of the verdict `relationship` was resolved from
            // refuses the promote instead of inverting it.
            //
            // The edge goes through `EdgeRepository::create_symmetric_if_absent_signed_conn`
            // (inside the repo method): its existence check is the FAST PATH,
            // and migration 090's `edges_symmetric_relationship_uniq` is what
            // makes the answer true for a duplicate the check cannot see. The
            // index is keyed on the `"source": "cross_source_matcher"` marker
            // the props below stamp. The are_all_current guard above stays
            // here at the call site.
            let props = serde_json::json!({
                "candidate_id":     candidate_id,
                "score":            row.score,
                "features":         row.features,
                "verifier_verdict": row.verifier_verdict,
                "decided_by":       acting_agent,
                "source":           "cross_source_matcher",
            });
            let outcome = MatchCandidateRepo::promote_if_pending_conn(
                &mut tx,
                Some(edge_key),
                candidate_id,
                Some(acting_agent),
                row.verifier_verdict.as_deref(),
                relationship,
                props,
            )
            .await
            .map_err(|e| crate::errors::undecided(e, crate::errors::db_caller_error))?;
            refuse_if_lost_race(candidate_id, outcome)?;
            tx.commit().await.map_err(internal_error)?;
        }
        "reject" => {
            reject_if_decided()?;
            let outcome = repo
                .reject_if_pending(candidate_id, Some(acting_agent))
                .await
                .map_err(|e| crate::errors::undecided(e, internal_error))?;
            refuse_if_lost_race(candidate_id, outcome)?;
        }
        other => {
            // `retire` is NOT handled here — it is its own tool because it
            // carries `claims:admin` rather than `claims:write` (see
            // `retire_match_candidate`'s doc comment). The old message listed
            // it as a valid verdict while rejecting it, which read as a bug.
            return Err(invalid_params(format!(
                "verdict must be 'promote' or 'reject', got {other}. To undo a \
                 promotion, call the separate `retire_match_candidate` tool."
            )));
        }
    }

    let updated = repo.get(candidate_id).await.map_err(internal_error)?;
    success_json(&row_to_out(updated))
}

/// Retire a promoted match candidate: retract its matcher edge and delete the
/// derived factors, bp_messages and BBAs, flipping the row to `stale`.
///
/// A SEPARATE tool from [`decide_match_candidate`] on purpose. `SCOPE_MAP` holds
/// one scope per tool, and this is not the same kind of act as promote/reject:
/// those are additive and take `claims:write` (the scope that files a challenge),
/// while this withdraws an assertion the MATCHER made, never the caller's own,
/// and takes `claims:admin`: withdrawing another principal's assertion is an
/// administrative act. (Supersession shared that scope until batch OA1; it is
/// now the caller's own act on a claim it writes, at `claims:write`, so it is
/// no longer the justification here.) Keeping them in one tool would force one
/// of the two to carry the wrong scope, and `claims:write` is widely held.
///
/// The edge is RETRACTED (`valid_to` closed), not deleted, so the promotion's
/// provenance — `properties.decided_by` in particular — survives; see
/// `MatchCandidateRepo::retire`. The derived rows ARE deleted, because they are
/// materializations that regenerate from live edges.
///
/// When the retirement withdrew anything, the cascade then re-derives both
/// endpoints' belief from their surviving `mass_functions` (reported as
/// `belief_cascade`; see `admin_cascade::apply_match_retire` for why a later
/// `bp/propagate` cannot do that repair).
///
/// Why the edges are found by claim pair and not by `candidate_id`:
/// `docs/architecture/match-candidate-edge-provenance.md`, section (d).
pub async fn retire_match_candidate(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: RetireMatchCandidateParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    use epigraph_engine::admin_cascade::{self, CascadeCause, CascadeTrigger};

    server.reject_if_read_only()?;
    let candidate_id = parse_uuid(&params.candidate_id)?;
    // The acting agent is the CALLER (batch H-b, D1): the deferral and the
    // audit row name the principal that asked for the retirement.
    let acting = server.write_identity(auth, viewer).await?;
    let acting_agent = acting.agent_id();
    let repo = MatchCandidateRepo::new(server.pool.clone());
    // `match_candidates` carries no tenancy; a missing id is the caller's
    // error, reported before anything is written or deferred.
    let before = repo.get(candidate_id).await.map_err(|e| match e {
        sqlx::Error::RowNotFound => {
            invalid_params(format!("match candidate {candidate_id} not found"))
        }
        e => internal_error(e),
    })?;

    // Migrations 117 and 118: the retirement is ADMINISTRATIVE end to end.
    // The flip to `stale` is refused on a non-privileged session (118's
    // `match_candidates_stale_guard`), and the matcher edge it retracts is
    // owned by nobody when both claims are public (117). So the flip, the
    // retraction and the derived-row deletes run together, in one transaction,
    // on the maintenance connection, audited under this caller; the status the
    // caller saw is the precondition, so a candidate decided again meanwhile is
    // refused rather than retired.
    let mut trigger = CascadeTrigger::new(
        CascadeCause::MatchRetire,
        Some(acting_agent),
        auth.map(epigraph_engine::admin_cascade::OauthPrincipal::from),
        candidate_id,
        None,
    );
    trigger.candidate_status = Some(before.status.clone());
    let session = crate::maintenance::admin_cascade_session(server).await;
    let (cascade, retirement, belief_cascade) = match session {
        Ok(mut session) => {
            let (conn, admin_viewer) = session.split();
            admin_cascade::apply_match_retire(conn, admin_viewer, viewer, &trigger, candidate_id)
                .await
        }
        // No maintenance connection: nothing about the candidate changes. The
        // whole retirement is recorded as a deferred request, on a transaction
        // stamped from the acting agent (117's definer attributes the row to
        // the session principal and records the candidate's status itself),
        // for the operator's replay to carry out.
        Err(reason) => {
            let mut tx = crate::claim_helper::begin_author_stamped_tx(
                server,
                acting,
                "retire_match_candidate",
            )
            .await?;
            let status = admin_cascade::record_deferral(&mut *tx, &trigger, &reason)
                .await
                .map_err(internal_error)?;
            tx.commit().await.map_err(internal_error)?;
            (status, None, Default::default())
        }
    };

    let updated = repo.get(candidate_id).await.map_err(internal_error)?;
    let retired = retirement.is_some();
    success_json(&serde_json::json!({
        "candidate": row_to_out(updated),
        "previous_status": before.status,
        "retired": retired,
        "cascade": cascade,
        "belief_cascade": belief_cascade,
        "retirement": retirement,
    }))
}
