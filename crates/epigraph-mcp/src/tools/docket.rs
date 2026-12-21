//! The Rulings Docket over MCP (backlog 3ed8be55): `docket_list`,
//! `docket_item`, `docket_file_item_with_dossier`, `docket_put_dossier` and
//! `docket_record_ruling`, the MCP side of the HTTP docket API
//! (`GET /api/v1/rulings/docket[/:item_id]`, `PUT .../dossier`, `POST
//! .../ruling`).
//!
//! Every tool runs the shared core, `epigraph_service::rulings_docket`, so an
//! item, dossier or ruling filed here is exactly the claim, label and edge
//! the HTTP routes write and the docket read counts: nothing is built by hand.
//!
//! * Reads run on the request viewer's stamped read.
//! * Writes run the core's gate on that read (the item, the TEAM `group_id`
//!   the caller writes, directly or through its live human), then ONE
//!   transaction stamped from the caller's write identity with the D-V3
//!   team-write grant, which commits the claim, its label and properties,
//!   the item edge and the caller's `AUTHORED` edge together or not at all.
//!   The team owns every row; the caller is its author.
//! * An agent FILES items and dossiers. `docket_record_ruling` records the
//!   operator's own decision, so it refuses any caller that is not a
//!   registered human operator signed in as themselves: the token must be a
//!   human client's own, undelegated one, and its principal a registered
//!   human operator (`record::require_human_operator`). An agent client's
//!   token (even one naming the human), an operated agent, a delegated run
//!   token, a service agent and a stdio session are refused with nothing
//!   written. The gate is the token's: a connector the operator signs in
//!   with as themselves (a dynamically registered human client) holds such a
//!   token, so the model driving it can rule, with no step-up like the
//!   Explorer's. The HTTP ruling route is not changed here.
//! * A dossier filed here is complete (`record::decision_dossier`): question,
//!   background, stakes, at least two options each with consequence, effort
//!   and follow_up, a recommendation naming one of them, and evidence ids
//!   the caller can read, and optionally context entries. Stakes and context
//!   are the stored dossier's own fields; evidence is stored in its
//!   background, so the docket API and the Explorer show them.

use epigraph_service::rulings_docket::{read, record, DocketError};
use rmcp::model::{CallToolResult, ContentBlock};
use serde::Serialize;
use uuid::Uuid;

use crate::errors::{db_caller_error, denied, internal_error, invalid_params, McpError};
use crate::server::EpiGraphMcpFull;
use crate::types::{
    DocketFileItemWithDossierParams, DocketItemParams, DocketListParams, DocketPutDossierParams,
    DocketRecordRulingParams,
};

/// The docket list's default and largest page, as the HTTP route's.
const DEFAULT_LIMIT: i64 = 20;
const MAX_LIMIT: i64 = 100;

/// A docket core error in this server's classes: input `INVALID_PARAMS`
/// (a missing or invisible item reads "not found"), authority and state
/// `INVALID_REQUEST`, a repository error as every caller-facing write maps
/// one.
fn from_docket(e: DocketError) -> McpError {
    match e {
        DocketError::Invalid { field, reason } => invalid_params(format!("{field}: {reason}")),
        e @ DocketError::NotFound { .. } => invalid_params(e.to_string()),
        DocketError::Unauthorized(m) | DocketError::Forbidden(m) | DocketError::Conflict(m) => {
            denied(m)
        }
        e @ DocketError::WriteRefused(_) => denied(e.to_string()),
        DocketError::Internal(m) => crate::errors::internal_error_text(m),
        DocketError::Db(e) => db_caller_error(e),
    }
}

fn success_json<T: Serialize>(value: &T) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(value).map_err(internal_error)?,
    )]))
}

fn uuid_param(field: &str, raw: &str) -> Result<Uuid, McpError> {
    Uuid::parse_str(raw.trim())
        .map_err(|_| invalid_params(format!("{field} {raw:?} is not a uuid")))
}

/// `docket_list`: one page of docket items, newest first.
///
/// # Errors
/// `INVALID_PARAMS` for a bad status, label or cursor; internal for a failed
/// read.
pub async fn docket_list(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: DocketListParams,
) -> Result<CallToolResult, McpError> {
    const TOOL: &str = "docket_list";
    let limit = params.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    let after = params
        .after
        .as_deref()
        .map(|token| {
            epigraph_db::repos::claim::KeysetPosition::decode(token).ok_or_else(|| {
                invalid_params(
                    "after: not a cursor this tool issued: pass back next_cursor unchanged",
                )
            })
        })
        .transpose()?;
    let mut conn = server.read_as(viewer, TOOL).await?;
    let page = read::list_docket_on(
        &mut conn,
        viewer,
        params.status.as_deref(),
        params.label.as_deref(),
        limit,
        after,
        TOOL,
    )
    .await
    .map_err(from_docket)?;
    conn.commit().await.map_err(internal_error)?;
    success_json(&page)
}

/// `docket_item`: one item with every ruling and dossier.
///
/// # Errors
/// `INVALID_PARAMS` for a malformed id or an item that is absent, not
/// visible, superseded or not a docket item; internal for a failed read.
pub async fn docket_item(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: DocketItemParams,
) -> Result<CallToolResult, McpError> {
    const TOOL: &str = "docket_item";
    let item_id = uuid_param("item_id", &params.item_id)?;
    let mut conn = server.read_as(viewer, TOOL).await?;
    let detail = read::docket_item_on(&mut conn, viewer, item_id, TOOL)
        .await
        .map_err(from_docket)?;
    conn.commit().await.map_err(internal_error)?;
    success_json(&detail)
}

/// `docket_file_item_with_dossier`: a new decision item (labels `backlog`,
/// `decision`) and its complete dossier, both owned by the team, in one
/// transaction.
///
/// # Errors
/// `INVALID_PARAMS` for an incomplete dossier, a blank item, a personal
/// `group_id` or unreadable evidence; `INVALID_REQUEST` when the caller does
/// not write the team or matches a record it already made that is not this
/// one. Nothing is written on any refusal.
pub async fn docket_file_item_with_dossier(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: DocketFileItemWithDossierParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    const TOOL: &str = "docket_file_item_with_dossier";
    let group_id = uuid_param("group_id", &params.group_id)?;
    // Validated before anything is read or written; the item id is not known
    // yet, so the dossier is checked against a placeholder and rebuilt below.
    record::decision_dossier(Uuid::nil(), params.dossier.clone()).map_err(from_docket)?;
    let caller = server.write_identity(auth, viewer).await?;
    let grant = {
        let mut conn = server.read_as(viewer, TOOL).await?;
        record::team_gate(&mut conn, caller.agent_id(), group_id)
            .await
            .map_err(from_docket)?
    };
    // The request viewer widened by the D-V3 grant when the caller writes the
    // team through its live human (the stamp refuses a grant for anyone else).
    let granted = grant.as_ref().and_then(|g| viewer.with_team_write_grant(g));
    let write_viewer = granted.as_ref().unwrap_or(viewer);
    let attest = server.edge_signing_key().await?;

    let mut tx =
        crate::claim_helper::begin_author_stamped_tx_for(server, caller, TOOL, grant.as_ref())
            .await?;
    let (item_id, item_was_created) = record::file_item_on(
        &mut tx,
        Some(attest),
        write_viewer,
        caller.agent_id(),
        group_id,
        &params.item,
    )
    .await
    .map_err(from_docket)?;
    let (dossier, evidence) =
        record::decision_dossier(item_id, params.dossier).map_err(from_docket)?;
    record::require_readable_evidence(&mut tx, write_viewer, &evidence)
        .await
        .map_err(from_docket)?;
    let filed = record::put_dossier_on(
        &mut tx,
        Some(attest),
        write_viewer,
        caller.agent_id(),
        group_id,
        &dossier,
    )
    .await
    .map_err(from_docket)?;
    tx.commit().await.map_err(internal_error)?;
    success_json(&serde_json::json!({
        "item_id": item_id,
        "item_was_created": item_was_created,
        "dossier_claim_id": filed.dossier_claim_id,
        "dossier_was_created": filed.was_created,
    }))
}

/// `docket_put_dossier`: a complete dossier for an existing docket item.
///
/// # Errors
/// As [`docket_file_item_with_dossier`], plus `INVALID_PARAMS` for an item
/// that is absent, not visible or takes no dossier
/// (`record::require_dossier_target`).
pub async fn docket_put_dossier(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: DocketPutDossierParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    const TOOL: &str = "docket_put_dossier";
    let item_id = uuid_param("item_id", &params.item_id)?;
    let group_id = uuid_param("group_id", &params.group_id)?;
    let (dossier, evidence) =
        record::decision_dossier(item_id, params.dossier).map_err(from_docket)?;
    let caller = server.write_identity(auth, viewer).await?;
    let grant = {
        let mut conn = server.read_as(viewer, TOOL).await?;
        record::gate(
            &mut conn,
            viewer,
            caller.agent_id(),
            item_id,
            group_id,
            record::DocketWrite::Dossier,
        )
        .await
        .map_err(from_docket)?
    };
    // The request viewer widened by the D-V3 grant when the caller writes the
    // team through its live human (the stamp refuses a grant for anyone else).
    let granted = grant.as_ref().and_then(|g| viewer.with_team_write_grant(g));
    let write_viewer = granted.as_ref().unwrap_or(viewer);
    let attest = server.edge_signing_key().await?;

    let mut tx =
        crate::claim_helper::begin_author_stamped_tx_for(server, caller, TOOL, grant.as_ref())
            .await?;
    record::require_readable_evidence(&mut tx, write_viewer, &evidence)
        .await
        .map_err(from_docket)?;
    let filed = record::put_dossier_on(
        &mut tx,
        Some(attest),
        write_viewer,
        caller.agent_id(),
        group_id,
        &dossier,
    )
    .await
    .map_err(from_docket)?;
    tx.commit().await.map_err(internal_error)?;
    success_json(&filed)
}

/// `docket_record_ruling`: the operator's ruling on a docket item. Refused
/// unless the caller is a registered human operator signed in as themselves.
///
/// # Errors
/// `INVALID_REQUEST` for any other caller, for a caller who does not write
/// the team, and for a repeat of an older ruling; `INVALID_PARAMS` for a bad
/// choice, note, option label or item. Nothing is written on any refusal.
pub async fn docket_record_ruling(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: DocketRecordRulingParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    const TOOL: &str = "docket_record_ruling";
    // The operator rules in person: a HUMAN client's own, undelegated token.
    // A stdio session (the server's own agent), an agent client's token (even
    // one naming the human's principal) and a delegated run token are refused
    // before anything is read; the database predicate below then confirms the
    // principal is a registered human operator.
    let in_person = crate::caller_authority::CallerAuthority::of(auth)
        .auth()
        .is_some_and(|token| {
            token.client_type == epigraph_auth::ClientType::Human && token.delegated_by.is_none()
        });
    if !in_person {
        return Err(from_docket(record::not_the_operator(TOOL)));
    }
    let item_id = uuid_param("item_id", &params.item_id)?;
    let request = record::RecordRulingRequest {
        group_id: uuid_param("group_id", &params.group_id)?,
        choice: params.choice,
        note: params.note.unwrap_or_default(),
        ruled_at: None,
        option_label: params.option_label,
        legacy_claim_ids: vec![],
    };
    record::validate_ruling(&request).map_err(from_docket)?;
    let ruled_at = record::normalize_ruled_at(None, chrono::Utc::now()).map_err(from_docket)?;
    let caller = server.write_identity(auth, viewer).await?;
    let grant = {
        let mut conn = server.read_as(viewer, TOOL).await?;
        record::require_human_operator(&mut conn, caller.agent_id(), TOOL)
            .await
            .map_err(from_docket)?;
        record::gate(
            &mut conn,
            viewer,
            caller.agent_id(),
            item_id,
            request.group_id,
            record::DocketWrite::Ruling,
        )
        .await
        .map_err(from_docket)?
    };
    // The request viewer widened by the D-V3 grant when the caller writes the
    // team through its live human (the stamp refuses a grant for anyone else).
    let granted = grant.as_ref().and_then(|g| viewer.with_team_write_grant(g));
    let write_viewer = granted.as_ref().unwrap_or(viewer);
    let attest = server.edge_signing_key().await?;

    let mut tx =
        crate::claim_helper::begin_author_stamped_tx_for(server, caller, TOOL, grant.as_ref())
            .await?;
    let answer = record::record_ruling_on(
        &mut tx,
        Some(attest),
        write_viewer,
        caller.agent_id(),
        item_id,
        &request,
        &ruled_at,
    )
    .await
    .map_err(from_docket)?;
    tx.commit().await.map_err(internal_error)?;
    success_json(&answer)
}
