//! The Rulings Docket WRITE path (backlog f717ae8c, wave W03): an operator's
//! ruling on a docket item, and the item's dossier, each written as a claim
//! owned by the operators' TEAM group.
//!
//! * `POST /api/v1/rulings/docket/:item_id/ruling`: an `operator-ruling`
//!   claim, `properties.ruling = {item_id, choice, note, ruled_at[,
//!   option_label]}`, content `Ruling on <item_id>: <choice>. <note>`, and the
//!   edge `item -RESOLVED_BY-> ruling` (the direction `ingest_git` uses:
//!   `target -RESOLVED_BY-> PR`).
//!
//!   `option_label` (at most 200 characters, optional) is the chosen
//!   option's label as the operator saw it, so a bare choice still reads
//!   right after the item's dossier is replaced. It is stored beside the
//!   ruling and read back, but it is NOT part of the content: a re-submit
//!   with or without a label matches the same ruling (and, like every
//!   re-submit, rewrites nothing on it). A blank label is not stored.
//!
//!   `legacy_claim_ids` (at most 20 distinct claim ids, optional, never the
//!   item itself) names earlier claims that recorded the same decision before
//!   the docket existed. Each is linked `legacy -derived_from-> ruling`
//!   (origin to descendant, as lowercase `derived_from` is read), signed, in
//!   the ruling's transaction; a re-submit of an existing
//!   ruling adds the links it lacks (so the links can be added after an
//!   import by sending the same rulings again under the same token). An id
//!   the caller cannot read is a 400 on `legacy_claim_ids`, answered the same
//!   whether the claim is absent or invisible, and nothing is written. The
//!   edges tenancy trigger owns each edge from its endpoints: the team's for a
//!   public legacy claim or one in the team; for one private to another group,
//!   that group's (the source end), co-owned by the team, so the caller must
//!   write that group too, else the edge is refused 403 and nothing is written.
//! * `PUT /api/v1/rulings/docket/:item_id/dossier`: a `ruling-dossier` claim,
//!   `properties.dossier = {item_id, question, background, options,
//!   recommendation, cluster[, stakes][, context]}`, content
//!   `Dossier for <item_id> (<first 16 hex of BLAKE3 of the canonical
//!   properties.dossier JSON>): <question>`, and the edge
//!   `item -relates_to-> dossier`. A changed dossier is a NEW claim (its
//!   content carries the digest); the newest one is the item's dossier and the
//!   older ones are its history.
//!
//!   `stakes` (what rides on the decision, at most 4,000 characters) and
//!   `context` (at most 20 evidence entries `{kind, ref, title, excerpt, why,
//!   claim_id?}`, `kind` one of `graph`, `code`, `doc`, `pr`, `arch_review`;
//!   `ref` and `title` non-blank and at most 500 characters, `why` at most
//!   500 and `excerpt` at most 2,000, both may be blank) are optional. They are
//!   stored only when present: a blank `stakes` and an empty `context` are
//!   omitted, so a dossier without them has the canonical JSON and digest it
//!   had before the two fields existed. A context `claim_id` is stored as
//!   given, never looked up: an entry may cite a claim the writer cannot read,
//!   and the claim page a reader follows decides what they see. A bound broken
//!   is a 400 naming the field (`dossier.stakes`, `dossier.context[i].kind`).
//!
//! # Ownership goes to the team, credit to the caller
//!
//! Both claims are owned by the TEAM group the request names (`group_id`,
//! visibility team), never by the caller's personal group: ownership goes to
//! the team, not to the author. The caller is the author (`agent_id`, and an `AUTHORED` edge). The team is
//! always passed by the client; the server holds no team configuration.
//!
//! # Nothing is ever written on the item
//!
//! A docket item is authored by many agents and owned by many groups, and
//! `PATCH /api/v1/claims/:id` needs owner-or-admin. So neither route writes a
//! label or a property on the item: the ruling and the dossier are separate
//! claims linked to it by an edge, and the item only has to be READABLE by the
//! caller.
//!
//! # The gate, in order
//!
//! `claims:write` (401/403, the `RequireScopeWrite` extractor, before the
//! body is read); for a RULING, the person themselves (below, 403); the body
//! (400), the item readable through the caller's viewer (404), then the item
//! itself (400):
//!
//! * for a RULING, the item must be a docket item by the docket read's own
//!   predicate (`epigraph_db::repos::rulings_docket::item_predicate`; see
//!   `routes/rulings_docket.rs`): a current claim, not labelled
//!   `operator-ruling` or `decision-record`, that carries `docket`, or both
//!   `decision` and `backlog`, or `decision-needed` or `graph_conflict`, or
//!   has a dossier or a ruling the caller reads. A `decision`-only record is
//!   refused until a dossier puts it on the docket;
//! * for a DOSSIER, the item must be a current claim labelled `decision`,
//!   `decision-needed`, `graph_conflict` or `docket` and not
//!   `operator-ruling` (`core::is_dossier_eligible`). This is broader than
//!   the docket on purpose: the dossier is what promotes a real `decision`
//!   question without `backlog`. A `decision-record` claim still takes a
//!   dossier, which never lists it. No label is ever written on the item;
//!
//! then `group_id` not a personal group (400), and the caller a writer of that team, directly or
//! through its live human (403); then, for a ruling, each `legacy_claim_ids`
//! entry readable by the caller (400), checked only after the team, so it
//! tells a caller who may not write the team nothing about those claims.
//! The bounds of `legacy_claim_ids` (count, repeats, the item itself) are
//! part of the body check. The personal-group test reads the `groups`
//! row through the caller's own stamp, so it can only recognise a personal
//! group the caller can see; another agent's personal group stays invisible
//! and is answered 403 like any group the caller does not write, which does not
//! disclose whether it exists.
//!
//! # A ruling is the operator's own act
//!
//! A ruling records what a person decided, so only that person records it: the
//! token must be a person's own (`AuthContext::is_persons_own_token`: a human
//! client's, not delegated to a run), refused before the body is judged, and
//! its principal a registered human operator (`core::require_human_operator`,
//! asked by the core's gate and again on the write transaction). An agent
//! client's token is refused even when it names that person. This is the rule
//! the MCP tool `docket_record_ruling` applies. A DOSSIER asks for neither:
//! agents prepare questions, people answer them.
//!
//! # One transaction
//!
//! The claim, its labels and properties, the item edge and the `AUTHORED` edge
//! are written on ONE transaction stamped from the caller (`AppState::write_as`,
//! with the D-V3 team-write grant when the caller writes the team through its
//! human), and commit together or not at all. The item is read again on that
//! transaction before anything is written.
//!
//! The edge's owner is decided by the edges tenancy trigger from its endpoints
//! (070/072/120/284): a public item's edge is the team's; an item in the same
//! team gives a team edge; an item private to ANOTHER group A gives an edge
//! owned by A and co-owned by the team, which `edges_tenancy`'s WITH CHECK
//! admits only when the caller writes A. A caller who merely reads such an
//! item is therefore refused 403 with nothing written (the claim rolls back
//! with the refused edge).
//!
//! # Idempotent on (content_hash, author)
//!
//! An identical re-submit by the same caller returns the existing claim with
//! `was_created: false` (200) and rewrites nothing on it, as `POST
//! /api/v1/claims` with `if_not_exists` does. A matched row that is not this
//! item's ruling (or dossier), that has been retired, or that another group
//! owns than the `group_id` asked for is a 409, never silently adopted.
//!
//! `ruled_at` is not part of a ruling's content, so repeating an OLDER ruling
//! (`moot`, then `reopen`, then `moot` with the same note) matches the first
//! claim, which a later ruling supersedes. That is a 409 (add to the note),
//! not a 200 that leaves the item on the later choice, unless the request
//! carries the matched ruling's own `ruled_at` (an import re-run), which is
//! the idempotent 200.

//!
//! # Where the core lives
//!
//! The gate and the writes are `epigraph_service::rulings_docket::record`,
//! which the MCP docket tools run too; these handlers parse the request, open
//! the caller's stamped read and write, and answer the core's
//! [`DocketError`](epigraph_service::rulings_docket::DocketError) with the
//! status it names.

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use chrono::Utc;
use epigraph_service::rulings_docket::record as core;
use uuid::Uuid;

pub use core::{
    dossier_content, dossier_digest16, is_dossier_eligible, ruling_content, DocketWrite, Dossier,
    DossierContext, DossierInput, DossierOption, DossierRecommendation, PutDossierRequest,
    PutDossierResponse, RecordRulingRequest, RecordRulingResponse, Ruling, MAX_CHOICE_CHARS,
    MAX_NOTE_BYTES, MAX_OPTION_LABEL_CHARS, MAX_RULED_AT_SKEW_SECS, OPERATOR_RULING_LABEL,
    RELATES_TO, RESOLVED_BY, RULING_DOSSIER_LABEL,
};
pub use epigraph_service::rulings_docket::DOCKET_LABELS;

use super::rulings_docket::from_docket;
use crate::errors::ApiError;
use crate::middleware::bearer::{AuthContext, RequireScopeWrite, ViewerExtractor};
use crate::state::AppState;

/// The authenticated caller's agent (`claims:write` is already checked by the
/// `RequireScopeWrite` extractor, ahead of the body).
fn caller_of(auth: &AuthContext) -> Result<Uuid, ApiError> {
    auth.agent_id.ok_or_else(|| ApiError::Unauthorized {
        reason: "token carries no agent_id; re-authenticate to obtain a token bound to a \
                 principal"
            .to_string(),
    })
}

/// The read-only gate on the caller's stamped read: a registered person (for a
/// ruling), the item (for `write`), then the team. Returns the D-V3 grant when
/// the caller writes the team through its live human.
async fn gate(
    state: &AppState,
    viewer: &epigraph_db::Viewer,
    caller: Uuid,
    item_id: Uuid,
    group_id: Uuid,
    write: DocketWrite,
) -> Result<Option<epigraph_db::TeamWriteGrant>, ApiError> {
    let mut read = state.read_as(viewer).await?;
    core::gate(&mut read, viewer, caller, item_id, group_id, write)
        .await
        .map_err(from_docket)
}

/// `POST /api/v1/rulings/docket/:item_id/ruling`: record an operator ruling on
/// a docket item; see the module doc.
///
/// 403, with nothing written, unless a registered human operator calls it on
/// their own token.
///
/// 201 `{ruling, was_created: true}`, or 200 `{ruling, was_created: false}`
/// for an identical re-submit by the same caller.
pub async fn record_ruling(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    RequireScopeWrite(auth): RequireScopeWrite,
    Path(item_id): Path<Uuid>,
    Json(request): Json<RecordRulingRequest>,
) -> Result<(StatusCode, Json<RecordRulingResponse>), ApiError> {
    // The database reads the principal only, so an agent client's token naming
    // the person is stopped here; the core's gate then asks who they are.
    if !auth.is_persons_own_token() {
        return Err(from_docket(core::not_the_operator(core::RULING_ACT)));
    }
    let caller = caller_of(&auth)?;
    core::validate_ruling(&request).map_err(from_docket)?;
    core::validate_legacy_claim_ids(item_id, &request.legacy_claim_ids).map_err(from_docket)?;
    let ruled_at =
        core::normalize_ruled_at(request.ruled_at.as_deref(), Utc::now()).map_err(from_docket)?;
    let grant = gate(
        &state,
        &viewer,
        caller,
        item_id,
        request.group_id,
        DocketWrite::Ruling,
    )
    .await?;
    let granted = grant.as_ref().and_then(|g| viewer.with_team_write_grant(g));
    let viewer = granted.as_ref().unwrap_or(&viewer);

    let mut tx = state.write_as(viewer, "record_ruling").await?;
    let answer = core::record_ruling_on(
        &mut tx,
        state.edge_signing_key(),
        viewer,
        caller,
        item_id,
        &request,
        &ruled_at,
    )
    .await
    .map_err(from_docket)?;
    tx.commit().await.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit the ruling: {e}"),
    })?;

    let status = if answer.was_created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(answer)))
}

/// `PUT /api/v1/rulings/docket/:item_id/dossier`: record a docket item's
/// dossier; see the module doc.
///
/// 201 `{dossier_claim_id, was_created: true}`, or 200 with `was_created:
/// false` when the caller already recorded this exact dossier.
pub async fn put_dossier(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    RequireScopeWrite(auth): RequireScopeWrite,
    Path(item_id): Path<Uuid>,
    Json(request): Json<PutDossierRequest>,
) -> Result<(StatusCode, Json<PutDossierResponse>), ApiError> {
    let caller = caller_of(&auth)?;
    let dossier = core::dossier_from_input(item_id, request.dossier).map_err(from_docket)?;
    let grant = gate(
        &state,
        &viewer,
        caller,
        item_id,
        request.group_id,
        DocketWrite::Dossier,
    )
    .await?;
    let granted = grant.as_ref().and_then(|g| viewer.with_team_write_grant(g));
    let viewer = granted.as_ref().unwrap_or(&viewer);

    let mut tx = state.write_as(viewer, "put_dossier").await?;
    let answer = core::put_dossier_on(
        &mut tx,
        state.edge_signing_key(),
        viewer,
        caller,
        request.group_id,
        &dossier,
    )
    .await
    .map_err(from_docket)?;
    tx.commit().await.map_err(|e| ApiError::DatabaseError {
        message: format!("Failed to commit the dossier: {e}"),
    })?;

    let status = if answer.was_created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(answer)))
}
