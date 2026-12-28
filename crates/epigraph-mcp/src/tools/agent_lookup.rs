//! `find_agent` and `get_agent`: look up a person, an LLM agent or a system
//! identity by name or by id (backlog 94cc12db, 8b29593c).
//!
//! Both read through `epigraph_db::AgentLookupRepository`, the code that
//! serves `GET /api/v1/agents/search`, on ONE connection stamped from the
//! caller's viewer (`ScopedPool::read_as`), so the MCP and HTTP surfaces apply
//! the same viewer rules. What a card discloses, and why each field is safe to
//! show the caller, is that module's doc.

use rmcp::model::{CallToolResult, ContentBlock};

use crate::errors::{internal_error, invalid_params, parse_uuid, McpError};
use crate::server::EpiGraphMcpFull;
use crate::types::{FindAgentParams, GetAgentParams};

fn scoped<'a>(
    server: &'a EpiGraphMcpFull,
    tool: &str,
) -> Result<&'a epigraph_db::ScopedPool, McpError> {
    server.scoped.as_ref().ok_or_else(|| {
        crate::errors::internal_error_text(format!(
            "{tool} needs a tenancy-aware pool; this server has none"
        ))
    })
}

fn db_param_error(e: epigraph_db::DbError) -> McpError {
    match e {
        epigraph_db::DbError::InvalidData { reason } => invalid_params(reason),
        other => internal_error(other),
    }
}

/// `find_agent(name, kind?, role?, limit?)`.
///
/// # Errors
/// `invalid_params` for a name outside 2..=200 characters, an unknown kind or
/// a blank role; `internal_error` for a server without a tenancy-aware pool
/// and for a database fault.
pub async fn find_agent(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: FindAgentParams,
) -> Result<CallToolResult, McpError> {
    let query = epigraph_db::FindAgentQuery::new(
        &params.name,
        params.kind.as_deref(),
        params.role.as_deref(),
        params.limit,
    )
    .map_err(db_param_error)?;
    let mut read = scoped(server, "find_agent")?
        .read_as(viewer)
        .await
        .map_err(internal_error)?;
    let result = epigraph_db::AgentLookupRepository::find(&mut read, viewer, &query)
        .await
        .map_err(internal_error)?;
    read.commit().await.map_err(internal_error)?;
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(&result).map_err(internal_error)?,
    )]))
}

/// `get_agent(agent_id)`.
///
/// # Errors
/// `invalid_params` for a malformed id and for an id with no agent;
/// `internal_error` as [`find_agent`].
pub async fn get_agent(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: GetAgentParams,
) -> Result<CallToolResult, McpError> {
    let id = parse_uuid(&params.agent_id)?;
    let mut read = scoped(server, "get_agent")?
        .read_as(viewer)
        .await
        .map_err(internal_error)?;
    // A merged author record answers as the one it was merged into.
    let id = epigraph_db::AgentRepository::merged_into(&mut *read, id)
        .await
        .map_err(internal_error)?
        .unwrap_or(id);
    let card = epigraph_db::AgentLookupRepository::card(&mut read, viewer, id)
        .await
        .map_err(internal_error)?;
    read.commit().await.map_err(internal_error)?;
    let card = card.ok_or_else(|| invalid_params(format!("agent {id} not found")))?;
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(&card).map_err(internal_error)?,
    )]))
}

/// MCP `countersign_authorship`: the named person (or its live operator)
/// confirms or declines a pending authorship (`epigraph_db::countersign`). The
/// old id of a merged paper acts on the surviving one, as in the REST twin.
pub async fn countersign_authorship(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: crate::types::CountersignAuthorshipParams,
) -> Result<CallToolResult, McpError> {
    let asked = parse_uuid(&params.paper_id)?;
    let agent = params.agent_id.as_deref().map(parse_uuid).transpose()?;
    let ingested_by = params.ingested_by.as_deref().map(parse_uuid).transpose()?;
    let decision =
        epigraph_db::CountersignDecision::parse(&params.decision).map_err(db_param_error)?;
    let mut tx = scoped(server, "countersign_authorship")?
        .begin_as(viewer)
        .await
        .map_err(crate::errors::db_caller_error)?;
    let paper = epigraph_db::PaperRepository::resolve_merged_conn(&mut tx, asked)
        .await
        .map_err(crate::errors::db_caller_error)?;
    let rows = match epigraph_db::CountersignRepository::countersign_conn(
        &mut tx,
        paper,
        agent,
        decision,
        ingested_by,
    )
    .await
    {
        Ok(rows) => rows,
        Err(epigraph_db::DbError::Refused { kind, message }) => {
            return Err(crate::errors::refused(kind, message));
        }
        Err(e) => return Err(crate::errors::db_caller_error(e)),
    };
    tx.commit().await.map_err(internal_error)?;
    let mut body = if rows.is_empty() {
        serde_json::json!({
            "paper_id": paper,
            "decision": decision.as_str(),
            "changed": [],
            "message": "nothing pending: no in-force authorship of this agent on this paper \
                        awaits a countersignature (it was never pending, or was already \
                        confirmed or declined); nothing was written",
        })
    } else {
        serde_json::json!({
            "paper_id": paper,
            "decision": decision.as_str(),
            "changed": rows,
        })
    };
    if paper != asked {
        body["resolved_from"] = serde_json::json!(asked);
    }
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(&body).map_err(internal_error)?,
    )]))
}

/// `link_agent_identity` parameters (backlog 9e24553e). Kept here rather than
/// in `types.rs`: the tool and its REST twin are this module's.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct LinkAgentIdentityParams {
    #[schemars(
        description = "The UUID of the document ingest's PERSON author record (the agent the \
                       ingest created from an author's name or ORCID)."
    )]
    pub ingest_agent_id: String,
    #[schemars(description = "The UUID of the registered human it belongs to.")]
    pub human_agent_id: String,
    #[schemars(description = "Why the two are the same person (recorded in the audit trail).")]
    pub reason: String,
}

/// `unlink_agent_identity` parameters (backlog 9e24553e).
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct UnlinkAgentIdentityParams {
    #[schemars(description = "The link_id link_agent_identity returned.")]
    pub link_id: String,
    #[schemars(description = "Why the link is ended (recorded in the audit trail).")]
    pub reason: String,
}

/// `correct_author_name` parameters.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct CorrectAuthorNameParams {
    #[schemars(
        description = "The author record's agent id (find_agent, or query_paper's authors)."
    )]
    pub agent_id: String,
    #[schemars(description = "The author's name as it should read, 1 to 255 characters.")]
    pub name: String,
    #[schemars(description = "Why it is corrected (recorded in the audit trail).")]
    pub reason: String,
}

/// A refusal of migration 371's or 556's verbs, by kind (operator ruling R-55): an
/// input refusal is `invalid_params` (HTTP 400), an authority or state one
/// `INVALID_REQUEST` (a denial), each with the database's coded words.
fn identity_link_error(e: epigraph_db::DbError) -> McpError {
    match e {
        epigraph_db::DbError::Refused {
            kind: epigraph_db::RefusalKind::Input,
            message,
        } => invalid_params(message),
        epigraph_db::DbError::Refused { kind, message } => crate::errors::refused(kind, message),
        other => crate::errors::db_caller_error(other),
    }
}

/// MCP `link_agent_identity` (`claims:admin`): an instance admin links a
/// document ingest's person author record to its registered human
/// (`epigraph_db::repos::agent::AgentIdentityLinkRepository::link_conn`, on
/// the caller's stamped transaction). Display only: no edge, claim or
/// signature is written, and the link grants no write authority.
///
/// # Errors
/// `invalid_params` for a malformed id and for the definer's input refusals
/// (AIL02..AIL05); `INVALID_REQUEST` for a caller that is not a live instance
/// admin (AIL01) or a record already linked (AIL06).
pub async fn link_agent_identity(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: LinkAgentIdentityParams,
) -> Result<CallToolResult, McpError> {
    let ingest = parse_uuid(&params.ingest_agent_id)?;
    let human = parse_uuid(&params.human_agent_id)?;
    let mut tx = scoped(server, "link_agent_identity")?
        .begin_as(viewer)
        .await
        .map_err(crate::errors::db_caller_error)?;
    let link = epigraph_db::repos::agent::AgentIdentityLinkRepository::link_conn(
        &mut tx,
        viewer,
        ingest,
        human,
        &params.reason,
    )
    .await
    .map_err(identity_link_error)?;
    tx.commit().await.map_err(internal_error)?;
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(&link).map_err(internal_error)?,
    )]))
}

/// MCP `unlink_agent_identity` (`claims:admin`): end a link; its row stays,
/// with the revoke stamped, and the record may be linked again.
///
/// # Errors
/// `invalid_params` for a malformed id, an unknown link (AIL07) or a blank
/// reason (AIL02); `INVALID_REQUEST` for a non-admin (AIL01) or a link
/// already ended (AIL08).
pub async fn unlink_agent_identity(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: UnlinkAgentIdentityParams,
) -> Result<CallToolResult, McpError> {
    let link = parse_uuid(&params.link_id)?;
    let mut tx = scoped(server, "unlink_agent_identity")?
        .begin_as(viewer)
        .await
        .map_err(crate::errors::db_caller_error)?;
    let ended = epigraph_db::repos::agent::AgentIdentityLinkRepository::unlink_conn(
        &mut tx,
        link,
        &params.reason,
    )
    .await
    .map_err(identity_link_error)?;
    tx.commit().await.map_err(internal_error)?;
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(&ended).map_err(internal_error)?,
    )]))
}

/// MCP `correct_author_name` (`claims:admin`): an instance admin corrects the
/// name of a document ingest's public author record
/// (`IngestAuthorRepository::correct_name_conn`, migration 556, on the caller's
/// stamped transaction). Only the shown name changes.
///
/// # Errors
/// `invalid_params` for a malformed id and the definer's input refusals (AIL02,
/// AIL03); `INVALID_REQUEST` for a caller that is not a live instance admin
/// (AIL01).
pub async fn correct_author_name(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: CorrectAuthorNameParams,
) -> Result<CallToolResult, McpError> {
    let author = parse_uuid(&params.agent_id)?;
    let mut tx = scoped(server, "correct_author_name")?
        .begin_as(viewer)
        .await
        .map_err(crate::errors::db_caller_error)?;
    let corrected = epigraph_db::IngestAuthorRepository::correct_name_conn(
        &mut tx,
        author,
        &params.name,
        &params.reason,
    )
    .await
    .map_err(identity_link_error)?;
    tx.commit().await.map_err(internal_error)?;
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(&corrected).map_err(internal_error)?,
    )]))
}
