#![allow(clippy::wildcard_imports)]

use rmcp::model::*;

use crate::errors::{internal_error, invalid_params, parse_uuid, McpError};
use crate::server::EpiGraphMcpFull;
use crate::types::*;

use epigraph_db::repos::challenge::ChallengeAdmission;
use epigraph_db::{ChallengeRepository, EventRepository};

/// The `data.rule` of [`challenge_not_writer`].
pub const CHALLENGE_NOT_WRITER_RULE: &str = "challenge_requires_claim_group_writer";

/// The named refusal for a challenge against a NON-PUBLIC claim the challenger
/// can read but whose owning group it cannot write (ruling R-CH1: an outsider's
/// challenge is the outsider's own row, and on a non-public claim such a row
/// would be hidden from the claim's own owners, so it is not written). The
/// database would refuse the INSERT too; this says so by name instead of
/// passing on the row-security error. `INVALID_REQUEST`, like
/// `crate::errors::claim_not_writer`: a denial of authority, not a server fault
/// and not a bad parameter. Not that helper itself, because its text offers
/// `claims:admin` as a way in, and a `claims:admin` token changes nothing here.
///
/// It does NOT name the claim's owning group: no claim read surface returns
/// `owner_group_id`. Same shape as `claim_not_writer`'s `data`.
fn challenge_not_writer(claim_id: uuid::Uuid) -> McpError {
    McpError {
        code: ErrorCode::INVALID_REQUEST,
        message: std::borrow::Cow::from(format!(
            "cannot challenge claim {claim_id}: it is not public, and the challenger holds no \
             live writer or admin membership in its group (a challenger outside the claim's \
             group may challenge only a public claim); nothing was written"
        )),
        data: Some(serde_json::json!({
            "error": "not_writer",
            "rule": CHALLENGE_NOT_WRITER_RULE,
            "claim_id": claim_id,
            "retryable": false,
        })),
    }
}

/// The `data.rule` of [`challenge_no_writer_group`].
pub const CHALLENGE_NO_WRITER_GROUP_RULE: &str = "challenge_requires_an_own_write_group";

/// An outsider's challenge on a public claim is owned by the challenger's own
/// write group (`epigraph_writer_group()`: its operator's personal group, else
/// its own), and this challenger has none it can write. Nothing could own the
/// row, so the database would refuse it; this says so by name.
fn challenge_no_writer_group(claim_id: uuid::Uuid) -> McpError {
    McpError {
        code: ErrorCode::INVALID_REQUEST,
        message: std::borrow::Cow::from(format!(
            "cannot challenge claim {claim_id}: a challenge from outside the claim's group is \
             owned by the challenger's own personal (or operator's) group, and the challenger \
             can write neither; nothing was written"
        )),
        data: Some(serde_json::json!({
            "error": "no_writer_group",
            "rule": CHALLENGE_NO_WRITER_GROUP_RULE,
            "claim_id": claim_id,
            "retryable": false,
        })),
    }
}

/// The challenger's own challenge with this type and explanation is still open
/// on the claim (`ChallengeRepository::open_duplicate_of`), so filing it again
/// would only repeat it. Names the open one.
fn duplicate_challenge(claim_id: uuid::Uuid, existing: uuid::Uuid) -> McpError {
    McpError {
        code: ErrorCode::INVALID_REQUEST,
        message: std::borrow::Cow::from(format!(
            "the challenger already has an open challenge on claim {claim_id} with this type \
             and explanation: {existing}; nothing was written"
        )),
        data: Some(serde_json::json!({
            "error": "duplicate_challenge",
            "claim_id": claim_id,
            "challenge_id": existing,
            "retryable": false,
        })),
    }
}

/// A `42501` from the challenge INSERT AFTER [`challenge_claim`]'s preflight
/// admitted the challenger. That is not the caller's denial (the preflight
/// already answers that by name): it is a membership revoked in between, or a
/// server-side GRANT / policy fault. So it is logged, and answered as an
/// `INTERNAL_ERROR` with a fixed message: neither the raw row-security text
/// nor a `not_writer` refusal that would blame the caller.
fn challenge_refused_after_preflight(claim_id: uuid::Uuid, e: &epigraph_db::DbError) -> McpError {
    tracing::error!(
        target: "tenancy.scoped_write",
        tool = "challenge_claim",
        claim_id = %claim_id,
        error = %e,
        "challenge INSERT refused (insufficient_privilege) after the writer preflight admitted \
         the challenger. Nothing was written."
    );
    McpError {
        code: ErrorCode::INTERNAL_ERROR,
        message: std::borrow::Cow::from(format!(
            "challenge_claim: the database refused the challenge on claim {claim_id} after the \
             writer check admitted it (a membership change in between, or a server-side policy \
             fault; the detail is in the server log); nothing was written"
        )),
        data: Some(serde_json::json!({
            "error": "write_refused_after_preflight",
            "claim_id": claim_id,
        })),
    }
}

/// `true` for PostgreSQL's `insufficient_privilege` (SQLSTATE `42501`), which
/// a row-security `WITH CHECK` raises.
fn is_insufficient_privilege(e: &epigraph_db::DbError) -> bool {
    e.unclassified_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .as_deref()
        == Some("42501")
}

const VALID_CHALLENGE_TYPES: &[&str] = &[
    "insufficient_evidence",
    "outdated_evidence",
    "flawed_methodology",
    "contradicting_evidence",
    "factual_error",
];

/// Submit a typed challenge against a claim.
///
/// # One author-stamped transaction
///
/// `challenges` is a tier-A table with migration 077's strict
/// `WITH CHECK (owner_group_id = ANY(epigraph_writable_groups()))`, and nothing
/// on the MCP request path stamped that GUC, so on a cleanly-migrated schema
/// this tool was refused with `42501` on every call — loudly, which is why it
/// was one of the safest to convert. The write now runs on a connection stamped
/// from the challenger's own viewer, through
/// `claim_helper::begin_author_stamped_tx`, the same construction `submit_claim`
/// and `memorize` use.
///
/// # Why the event INSERT moved to `publish_or_log_conn`
///
/// The event was `let _ = EventRepository::insert(&server.pool, …)` —
/// fire-and-forget, on a second pool checkout. Inside a transaction that spelling
/// is actively harmful: PostgreSQL aborts the whole transaction on the first
/// failed statement, so a swallowed error resurfaces at `COMMIT` as `25P02
/// current transaction is aborted` with the real cause nowhere in the error the
/// caller receives. `EventRepository::publish_or_log_conn` keeps the
/// fire-and-forget contract by wrapping the INSERT in a SAVEPOINT, and it makes
/// the event share the challenge's fate: no `claim.challenged` event for a
/// challenge that was rolled back.
///
/// # Whose row it is (ruling R-CH1, migration 168)
///
/// * An INSIDER (the challenger writes the claim's owning group): the row
///   inherits the claim's tenancy, as every claim-derived row does.
/// * An OUTSIDER on a PUBLIC claim: the row is owned by the challenger's own
///   write group, public, `writer_owned`, and never follows the claim (a later
///   privatization does not drag it along). Before 168 this was refused.
/// * An outsider on a NON-public claim it can read: refused by name
///   ([`challenge_not_writer`]); an outsider with no write group of its own:
///   refused by name ([`challenge_no_writer_group`]).
/// * A SEALED claim: only a challenger who can open it
///   (`epigraph_db::refuse_challenge_of_unopened_conn`), else `claim_sealed`.
/// * A claim the challenger cannot read: "not found", with exactly the text a
///   nonexistent claim id gets (ruling R-CH1b), so the refusal is no existence
///   oracle.
///
/// The decision is `ChallengeRepository::admission_of`, read on the stamped
/// transaction with the functions the INSERT's triggers use, so the preflight
/// and the row cannot disagree. A `42501` from the INSERT itself, past the
/// preflight, is a server-side fault or a race, not the caller's denial
/// ([`challenge_refused_after_preflight`]).
pub async fn challenge_claim(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: ChallengeclaimParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    let claim_id = parse_uuid(&params.claim_id)?;

    if !VALID_CHALLENGE_TYPES.contains(&params.challenge_type.as_str()) {
        return Err(invalid_params(format!(
            "Invalid challenge_type '{}'. Valid: {}",
            params.challenge_type,
            VALID_CHALLENGE_TYPES.join(", ")
        )));
    }

    if params.explanation.trim().is_empty() {
        return Err(invalid_params("explanation cannot be empty"));
    }

    // The challenger is the request's principal (batch H-b, D1): the caller
    // over HTTP, this server's agent on stdio.
    let challenger = server.write_identity(auth, viewer).await?;
    let agent_id = challenger.agent_id();

    let mut tx =
        crate::claim_helper::begin_author_stamped_tx(server, challenger, "challenge_claim").await?;

    // Preflight (R-CH1): where the row would land, read through the request's
    // viewer (an unreadable claim is not found, worded exactly as a missing
    // one) on the stamped transaction the INSERT uses.
    let admission = ChallengeRepository::admission_of(&mut *tx, viewer, claim_id)
        .await
        .map_err(internal_error)?
        .ok_or_else(|| invalid_params(format!("claim {claim_id} not found")))?;
    match admission {
        ChallengeAdmission::Insider | ChallengeAdmission::Outsider { .. } => {}
        ChallengeAdmission::NotWriter => return Err(challenge_not_writer(claim_id)),
        ChallengeAdmission::NoWriterGroup => return Err(challenge_no_writer_group(claim_id)),
    }

    // A sealed claim is challenged only by someone who can open it. A seal in
    // flight is waited for here, and none can commit before this transaction ends.
    epigraph_db::refuse_challenge_of_unopened_conn(&mut tx, claim_id, agent_id)
        .await
        .map_err(crate::errors::db_caller_error)?;

    if let Some(existing) = ChallengeRepository::open_duplicate_of(
        &mut tx,
        viewer,
        claim_id,
        agent_id,
        &params.challenge_type,
        &params.explanation,
    )
    .await
    .map_err(internal_error)?
    {
        return Err(duplicate_challenge(claim_id, existing));
    }

    let challenge_id = ChallengeRepository::create(
        &mut *tx,
        claim_id,
        Some(agent_id),
        &params.challenge_type,
        &params.explanation,
    )
    .await
    .map_err(|e| {
        if is_insufficient_privilege(&e) {
            challenge_refused_after_preflight(claim_id, &e)
        } else {
            // A classified denial (166's ROL01 from the write trigger every
            // app-written table carries, say) is answered as on every other
            // write tool; the rest is `internal_error`'s, as before.
            crate::errors::db_caller_error(e)
        }
    })?;

    // Durable event, in the same transaction and SAVEPOINT-wrapped: it rides the
    // challenge's fate, and a refused event cannot abort the challenge.
    EventRepository::publish_or_log_conn(
        &mut tx,
        "claim.challenged",
        Some(agent_id),
        &serde_json::json!({
            "challenge_id": challenge_id,
            "claim_id": claim_id,
            "challenge_type": params.challenge_type,
        }),
    )
    .await;

    tx.commit().await.map_err(internal_error)?;

    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::json!({
            "challenge_id": challenge_id,
            "claim_id": claim_id,
            "challenge_type": params.challenge_type,
            "state": "pending",
        })
        .to_string(),
    )]))
}

/// List challenges for a claim.
pub async fn list_challenges(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: ListChallengesParams,
) -> Result<CallToolResult, McpError> {
    let claim_id = parse_uuid(&params.claim_id)?;

    let mut read = server.read_as(viewer, "list_challenges").await?;
    let challenges = ChallengeRepository::list_for_claim(&mut *read, viewer, claim_id)
        .await
        .map_err(internal_error)?;
    // Backlog d8108186: the open challenges on the claim's in-force
    // `decomposes_to` parents, on the same viewer-stamped read, appended and
    // tagged `via_parent`. Absent flag: nothing appended, output unchanged.
    let parent_challenges = if params.include_parents.unwrap_or(false) {
        ChallengeRepository::list_open_for_parents(&mut *read, viewer, claim_id)
            .await
            .map_err(internal_error)?
    } else {
        Vec::new()
    };
    let ids: Vec<uuid::Uuid> = challenges
        .iter()
        .chain(parent_challenges.iter().map(|(c, _)| c))
        .map(|c| c.id)
        .collect();
    let resolutions = epigraph_db::ResolutionRepository::for_challenges(&mut read, viewer, &ids)
        .await
        .map_err(internal_error)?;
    read.commit().await.map_err(internal_error)?;

    let entry = |c: epigraph_db::ChallengeRow| {
        // The resolution claims that settled this challenge, and the one that
        // filed it. Absent when there is none the caller can read.
        let about: Vec<_> = resolutions
            .iter()
            .filter(|r| r.challenge_id == c.id || r.filed_challenge_ids.contains(&c.id))
            .collect();
        let mut e = serde_json::json!({
            "id": c.id,
            "claim_id": c.claim_id,
            "challenger_id": c.challenger_id,
            "challenge_type": c.challenge_type,
            "explanation": c.explanation,
            "state": c.state,
            "created_at": c.created_at.to_rfc3339(),
        });
        if !about.is_empty() {
            e["resolutions"] = serde_json::json!(about);
        }
        e
    };
    let results: Vec<serde_json::Value> = challenges
        .into_iter()
        .map(entry)
        .chain(parent_challenges.into_iter().map(|(c, parent)| {
            let mut e = entry(c);
            e["via_parent"] = serde_json::json!(parent);
            e
        }))
        .collect();

    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::json!({
            "challenges": results,
            "total": results.len(),
        })
        .to_string(),
    )]))
}

/// The resolution statuses a writer of the challenged claim's group sets.
/// `withdrawn` is the challenger's own act and `pending` is no resolution;
/// migration 168's definer refuses both as well.
const RESOLUTION_STATES: &[&str] = &["under_review", "accepted", "rejected"];

/// The `data.rule` of [`challenge_not_claim_owner`].
pub const CHALLENGE_RESOLUTION_RULE: &str = "challenge_resolution_requires_claim_group_writer";

/// The named refusal for a resolver that does not write the CHALLENGED
/// CLAIM's owning group (ruling R-3; R-13: the challenger, which owns an
/// outsider's row, may only withdraw it). `INVALID_REQUEST`: a denial of
/// authority. Names neither group.
fn challenge_not_claim_owner(challenge_id: uuid::Uuid) -> McpError {
    McpError {
        code: ErrorCode::INVALID_REQUEST,
        message: std::borrow::Cow::from(format!(
            "cannot set the resolution status of challenge {challenge_id}: only a writer of the \
             challenged claim's owning group sets it (the challenger may only withdraw its own \
             challenge); nothing was written"
        )),
        data: Some(serde_json::json!({
            "error": "not_claim_owner",
            "rule": CHALLENGE_RESOLUTION_RULE,
            "challenge_id": challenge_id,
            "retryable": false,
        })),
    }
}

/// A challenge its challenger withdrew takes no resolution status (168's CR06).
fn challenge_withdrawn(challenge_id: uuid::Uuid) -> McpError {
    McpError {
        code: ErrorCode::INVALID_REQUEST,
        message: std::borrow::Cow::from(format!(
            "challenge {challenge_id} was withdrawn by its challenger; a withdrawn challenge \
             takes no resolution status; nothing was written"
        )),
        data: Some(serde_json::json!({
            "error": "challenge_withdrawn",
            "challenge_id": challenge_id,
            "retryable": false,
        })),
    }
}

/// Set a challenge's resolution status as a writer of the challenged claim's
/// owning group (operator rulings R-3, R-13, R-14, R-CH1b). The MCP twin of
/// `POST /api/v1/challenges/:id/resolve`.
///
/// One transaction stamped as the request's principal (the caller over HTTP,
/// this server's agent on stdio) calls `ChallengeRepository::
/// resolve_as_claim_owner`, i.e. migration 168's `epigraph_resolve_challenge`:
///
/// * only a writer of the challenged claim's owning group passes; the
///   challenger itself (an outsider owns its own row, R-CH1), a stranger and a
///   reader member get [`challenge_not_claim_owner`], and the challenger's
///   text and ownership are never reachable from here;
/// * `resolved_by` is the session principal: [`ResolveChallengeParams`] has
///   no resolver field and refuses unknown ones (R-13), and migration 170
///   refuses every plain-SQL change of the resolution columns;
/// * `pending` -> `accepted` / `rejected` directly, and resolving a settled
///   challenge again, are allowed (R-14); each writes a resolution claim by the
///   caller, a later one challenging the resolution in force instead of
///   replacing it (`epigraph_service::resolutions`), and appends a
///   `security_events` row naming the resolver;
/// * a withdrawn challenge is refused ([`challenge_withdrawn`]);
/// * a challenge whose claim the caller cannot read is "not found", in exactly
///   the text a random id gets (R-CH1b): the definer answers both with CR02.
///
/// The state is validated before any lookup, so a bad state says nothing
/// about the id either.
pub async fn resolve_challenge(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: ResolveChallengeParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    let challenge_id = parse_uuid(&params.challenge_id)?;
    if !RESOLUTION_STATES.contains(&params.state.as_str()) {
        let hint = if params.state == "withdrawn" {
            " (withdrawal is the challenger's own act, not a resolution)"
        } else {
            ""
        };
        return Err(invalid_params(format!(
            "'{}' is not a resolution status; valid: {}{hint}",
            params.state,
            RESOLUTION_STATES.join(", ")
        )));
    }

    let resolver = server.write_identity(auth, viewer).await?;
    let signer = server.edge_signing_key().await?;
    let mut tx =
        crate::claim_helper::begin_author_stamped_tx(server, resolver, "resolve_challenge").await?;

    let not_found = || invalid_params(format!("challenge {challenge_id} not found"));
    let resolved = epigraph_service::resolutions::set_challenge_status(
        &mut tx,
        viewer,
        Some(signer),
        resolver.agent_id(),
        challenge_id,
        epigraph_service::resolutions::Decision {
            verdict: &params.state,
            reasoning: params.reasoning.as_deref(),
            evidence: params.evidence.as_deref(),
            details: params.resolution_details.as_ref(),
        },
    )
    .await
    .map_err(|e| {
        if e.is_lock_conflict_refusal() {
            return crate::errors::internal_error(e);
        }
        // Migration 471's refusals, in their own words.
        if let epigraph_db::DbError::Refused { message, .. } = &e {
            return McpError {
                code: ErrorCode::INVALID_REQUEST,
                message: std::borrow::Cow::from(message.clone()),
                data: Some(serde_json::json!({
                    "error": "resolution_refused",
                    "challenge_id": challenge_id,
                    "retryable": false,
                })),
            };
        }
        if e.is_deadlock() {
            return challenge_deadlock(challenge_id);
        }
        match e
            .unclassified_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .as_deref()
        {
            // CR02: missing OR unreadable, one answer (R-CH1b).
            Some("P0002") => not_found(),
            Some("42501") => challenge_not_claim_owner(challenge_id),
            Some("55000") => challenge_withdrawn(challenge_id),
            Some("22023") => {
                invalid_params(format!("'{}' is not a resolution status", params.state))
            }
            _ => crate::errors::db_caller_error(e),
        }
    })?;
    // The caller just wrote the row, so it can read it (its claim passed
    // CR02, and 168's read policy follows the claim).
    let row = ChallengeRepository::get(&mut *tx, viewer, challenge_id)
        .await
        .map_err(internal_error)?
        .ok_or_else(not_found)?;
    tx.commit().await.map_err(internal_error)?;

    let mut answer = serde_json::json!({
        "challenge_id": row.id,
        "claim_id": row.claim_id,
        "state": row.state,
        "resolved_by": row.resolved_by,
        "resolved_at": row.resolved_at.map(|t| t.to_rfc3339()),
        "resolution_details": row.resolution_details,
    });
    if let Some(r) = resolved {
        answer["resolution_claim_id"] = serde_json::json!(r.resolution_claim_id);
        if !r.challenges_resolution_ids.is_empty() {
            answer["challenges_resolution_ids"] = serde_json::json!(r.challenges_resolution_ids);
            answer["filed_challenge_ids"] = serde_json::json!(r.filed_challenge_ids);
        }
    }
    Ok(CallToolResult::success(vec![ContentBlock::text(
        answer.to_string(),
    )]))
}

/// The `data.rule` of [`challenge_not_challenger`] and
/// [`challenge_settled`].
pub const CHALLENGE_WITHDRAWAL_RULE: &str = "challenge_withdrawal_is_the_challengers_own_act";

/// The one answer here that is worth sending again, with the code of every
/// lost lock conflict.
fn challenge_deadlock(challenge_id: uuid::Uuid) -> McpError {
    let mut data = serde_json::Map::new();
    data.insert("error".into(), "deadlock".into());
    let kind = crate::errors::McpErrorKind::Conflict;
    data.insert("kind".into(), kind.as_str().into());
    data.insert("challenge_id".into(), challenge_id.to_string().into());
    epigraph_core::lock_conflict::mark(epigraph_db::DEADLOCK_RETRY, &mut data);
    McpError {
        code: ErrorCode::INVALID_REQUEST,
        message: std::borrow::Cow::from(epigraph_db::DEADLOCK_RETRY),
        data: Some(data.into()),
    }
}

/// The named refusal for a caller that did not file the challenge (migration
/// 170's withdrawal rule: only the challenger withdraws). `INVALID_REQUEST`,
/// a denial of authority.
fn challenge_not_challenger(challenge_id: uuid::Uuid) -> McpError {
    McpError {
        code: ErrorCode::INVALID_REQUEST,
        message: std::borrow::Cow::from(format!(
            "cannot withdraw challenge {challenge_id}: only the challenger withdraws its own \
             challenge; nothing was written"
        )),
        data: Some(serde_json::json!({
            "error": "not_challenger",
            "rule": CHALLENGE_WITHDRAWAL_RULE,
            "challenge_id": challenge_id,
            "retryable": false,
        })),
    }
}

/// The named refusal for a settled challenge: the claim owner's verdict
/// stands (migration 170: only a `pending` or `under_review` challenge is
/// withdrawn).
fn challenge_settled(challenge_id: uuid::Uuid) -> McpError {
    McpError {
        code: ErrorCode::INVALID_REQUEST,
        message: std::borrow::Cow::from(format!(
            "cannot withdraw challenge {challenge_id}: it is settled (accepted or rejected) and \
             its verdict stands; only a pending or under_review challenge is withdrawn; nothing \
             was written"
        )),
        data: Some(serde_json::json!({
            "error": "challenge_settled",
            "rule": CHALLENGE_WITHDRAWAL_RULE,
            "challenge_id": challenge_id,
            "retryable": false,
        })),
    }
}

/// An admitted withdrawal whose UPDATE matched no row: the challenger no
/// longer writes the challenge's owning group (an insider whose membership
/// ended), or the claim's owner settled it between the read and the write.
fn challenge_not_withdrawn(challenge_id: uuid::Uuid) -> McpError {
    McpError {
        code: ErrorCode::INVALID_REQUEST,
        message: std::borrow::Cow::from(format!(
            "challenge {challenge_id} was not withdrawn: either the challenger no longer writes \
             the challenge's owning group, or it was settled meanwhile; nothing was written"
        )),
        data: Some(serde_json::json!({
            "error": "not_withdrawn",
            "rule": CHALLENGE_WITHDRAWAL_RULE,
            "challenge_id": challenge_id,
            "retryable": false,
        })),
    }
}

/// Withdraw a challenge the caller filed (migration 170's withdrawal rule).
/// The MCP twin of `POST /api/v1/challenges/:id/withdraw`.
///
/// One transaction stamped as the request's principal (the caller over HTTP,
/// this server's agent on stdio) reads the challenge through the viewer and
/// sets `state = 'withdrawn'` by plain UPDATE (`ChallengeRepository::
/// withdraw_as_challenger`):
///
/// * only the challenger withdraws; another writer of the row's group, the
///   claim's owner included, gets [`challenge_not_challenger`];
/// * only a `pending` or `under_review` challenge is withdrawn; a settled one
///   gets [`challenge_settled`];
/// * `resolved_by`, `resolved_at` and `resolution_details` are unchanged, and
///   withdrawing an already-withdrawn challenge changes nothing and succeeds;
/// * a challenge whose claim the caller cannot read is "not found", in exactly
///   the text a random id gets: one read decides both.
///
/// Both rules are checked by name before the UPDATE, and 170's guard checks
/// them again against the session principal.
pub async fn withdraw_challenge(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: WithdrawChallengeParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    use epigraph_db::repos::challenge::ChallengeWithdrawal;

    let challenge_id = parse_uuid(&params.challenge_id)?;
    let challenger = server.write_identity(auth, viewer).await?;
    let caller = challenger.agent_id();
    let mut tx =
        crate::claim_helper::begin_author_stamped_tx(server, challenger, "withdraw_challenge")
            .await?;

    let not_found = || invalid_params(format!("challenge {challenge_id} not found"));
    let row = ChallengeRepository::get(&mut *tx, viewer, challenge_id)
        .await
        .map_err(internal_error)?
        .ok_or_else(not_found)?;
    match ChallengeWithdrawal::decide(row.challenger_id, &row.state, caller) {
        ChallengeWithdrawal::NotChallenger => return Err(challenge_not_challenger(challenge_id)),
        ChallengeWithdrawal::Settled => return Err(challenge_settled(challenge_id)),
        ChallengeWithdrawal::AlreadyWithdrawn => {}
        ChallengeWithdrawal::Withdraw => {
            let withdrawn =
                ChallengeRepository::withdraw_as_challenger(&mut tx, viewer, challenge_id)
                    .await
                    .map_err(|e| {
                        if e.is_deadlock() {
                            challenge_deadlock(challenge_id)
                        } else if is_insufficient_privilege(&e) {
                            // 170's guard (CR07): the session principal is not
                            // the challenger.
                            challenge_not_challenger(challenge_id)
                        } else {
                            crate::errors::db_caller_error(e)
                        }
                    })?;
            if !withdrawn {
                return Err(challenge_not_withdrawn(challenge_id));
            }
        }
    }
    let row = ChallengeRepository::get(&mut *tx, viewer, challenge_id)
        .await
        .map_err(internal_error)?
        .ok_or_else(not_found)?;
    tx.commit().await.map_err(internal_error)?;

    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::json!({
            "challenge_id": row.id,
            "claim_id": row.claim_id,
            "state": row.state,
            "resolved_by": row.resolved_by,
            "resolved_at": row.resolved_at.map(|t| t.to_rfc3339()),
            "resolution_details": row.resolution_details,
        })
        .to_string(),
    )]))
}
