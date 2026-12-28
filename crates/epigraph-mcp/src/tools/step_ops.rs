//! MCP wrappers for `add_step` and `delete_step`. Persistence lives in
//! [`epigraph_ingest_executor::workflow_steps`]; this module is a thin
//! parameter/response shim for the MCP tool surface.

use rmcp::model::{CallToolResult, ContentBlock};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::errors::{internal_error, invalid_params, parse_uuid, McpError};
use crate::server::EpiGraphMcpFull;

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct AddStepParams {
    /// Workflow's canonical_name (slug).
    pub canonical_name: String,
    /// Step text to append/insert.
    pub step_text: String,
    /// 0-indexed insertion slot in the `step_follows` chain. `None` (or
    /// out-of-range) appends. An append to a plan whose every `executes` edge
    /// the workflow-ingest stamp can read is public is indexed one past the
    /// largest `plan_index` it can read, and a step put back where such a plan
    /// had it takes its index again. Every other add (an insert, or an
    /// append to a plan with a non-public `executes` edge or with no integer
    /// `plan_index`) is left unindexed (`plan_index: null` in the response).
    /// The chain readers (find_workflow, find_workflow_hierarchical, the
    /// outcome reports' `step_index`) list it at slot `position`: they walk
    /// the `step_follows` chain, not `plan_index` (ruling R-38). Two
    /// exceptions: when the plan's `step_follows` pairs fork or cycle there is
    /// no single chain and those readers fall back to stored `plan_index`
    /// order (an unindexed step last), and `get_workflow_plan` always reports
    /// stored order.
    #[serde(default)]
    pub position: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct AddStepResponse {
    pub workflow_id: Uuid,
    pub step_claim_id: Uuid,
    pub step_index: u32,
    /// The step's `plan_index`, or `null` when the step was left unindexed.
    pub plan_index: Option<u32>,
    pub step_lineage_id: Uuid,
    pub already_present: bool,
    /// Whether this call stored the step's embedding. `false` when the
    /// workflow opted out of embedding (`ingest_workflow` with
    /// `embed: false`, or a parent generation that did; migration 382), in
    /// which case no text was sent to the embedder; also `false` when the
    /// step was already present or the best-effort embed stored nothing.
    pub embedded: bool,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct DeleteStepParams {
    pub canonical_name: String,
    /// Lineage UUID of the step to soft-delete.
    pub step_lineage_id: String,
}

#[derive(Debug, Serialize)]
pub struct DeleteStepResponse {
    pub workflow_id: Uuid,
    pub step_claim_id: Uuid,
    pub step_lineage_id: Uuid,
    /// The head workflow's `executes` edges into the lineage that were
    /// retired. The step claim itself is not written (backlog 99f6dd92).
    pub retired_edge_ids: Vec<Uuid>,
    /// The `[before, after]` neighbours of the removed step that were not
    /// linked, because their order is another team's to state, and any other
    /// two steps the removal put apart; they are read by `plan_index`.
    pub gap_left_open: Vec<[Uuid; 2]>,
}

fn success_json<T: Serialize>(value: &T) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(value).map_err(internal_error)?,
    )]))
}

/// [`epigraph_db::DbError::is_deadlock`] for a driver error the executor did
/// not wrap.
fn is_deadlock(e: &sqlx::Error) -> bool {
    e.as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .as_deref()
        == Some("40P01")
}

fn map_step_err(e: epigraph_ingest_executor::StepOpError) -> McpError {
    use epigraph_ingest_executor::IngestExecutorError as X;
    use epigraph_ingest_executor::StepOpError as E;
    match e {
        // The call gave way to another change of the same plan or steps:
        // nothing was written, and it says so with `retryable: true`.
        E::Repo(db) | E::Executor(X::Repository(db)) if db.is_deadlock() => {
            crate::errors::deadlock_retry()
        }
        E::Db(db) | E::Executor(X::Database(db)) if is_deadlock(&db) => {
            crate::errors::deadlock_retry()
        }
        E::Invalid(msg) => invalid_params(msg),
        // A missing workflow or step: INVALID_PARAMS as before, kind
        // `not_found` (the bare canonical name a `WorkflowNotFound` carries
        // does not say "not found" for the message classifier to read).
        E::WorkflowNotFound(msg) => crate::errors::mcp_error(
            rmcp::model::ErrorCode::INVALID_PARAMS,
            crate::errors::McpErrorKind::NotFound,
            msg,
        ),
        E::StepNotFound { .. } => crate::errors::mcp_error(
            rmcp::model::ErrorCode::INVALID_PARAMS,
            crate::errors::McpErrorKind::NotFound,
            e.to_string(),
        ),
        E::PhaseMissing => invalid_params(e.to_string()),
        // A denial of authority over a row (the chain edge, the step claim),
        // not a server fault and not a parameter the caller can fix: the same
        // INVALID_REQUEST `db_caller_error` gives migration 105's refusals.
        E::ChainRewireRefused { .. }
        | E::StepNotWritable { .. }
        | E::GroupNotWritable { .. }
        | E::PlanMemberRefused { .. } => crate::errors::denied(e.to_string()),
        E::Executor(x) => crate::errors::executor_caller_error("executor error", x),
        // The TYPED error, never its `to_string()` (backlog 0bc4636e): a
        // designed refusal (`DbError::Refused`, a coded database message) is
        // recognised by its type and sent as written; anything else is
        // redacted and logged. Stringified, a refusal was redacted too.
        E::Db(e) => internal_error(e),
        // A repository error is classified as on every other write tool
        // (`db_caller_error`): migration 105's personal-group refusals, a
        // row-security `WriteRefused`, an operator-link or elevation denial
        // and a supersede refusal are INVALID_REQUEST, `InvalidData` is
        // INVALID_PARAMS, and everything else goes to `internal_error` (a
        // `DbError::Refused` sent as written, driver text redacted).
        E::Repo(e) => crate::errors::db_caller_error(e),
    }
}

/// The caller's authority over the head of `canonical_name` (batch H-b, H3;
/// see `tools::workflow_authority`): `need` over its owner group (a writer
/// for `add_step`, an admin for `delete_step`), or, for `add_step` only, the
/// audited admin arm. An unknown name is left to the executor, which reports it
/// as not found. Returns the head and the grant, so the write can be recorded
/// on the same transaction once it has been made.
#[allow(clippy::too_many_arguments)]
async fn require_authority_over(
    server: &EpiGraphMcpFull,
    conn: &mut sqlx::PgConnection,
    auth: Option<&epigraph_auth::AuthContext>,
    caller: crate::write_identity::WriteIdentity,
    viewer: &epigraph_db::visibility::Viewer,
    canonical_name: &str,
    tool_name: &'static str,
    need: epigraph_db::Control,
) -> Result<Option<(uuid::Uuid, crate::tools::workflow_authority::WorkflowGrant)>, McpError> {
    let Some(head) = epigraph_db::WorkflowRepository::head_by_canonical(&mut *conn, canonical_name)
        .await
        .map_err(|e| {
            crate::errors::internal_error_logged(
                format!("{tool_name}: could not resolve the workflow"),
                e,
            )
        })?
    else {
        return Ok(None);
    };
    // A head the caller cannot read is answered as the executor answers an
    // unknown name (backlog c831df4a).
    let not_found = || {
        map_step_err(epigraph_ingest_executor::StepOpError::WorkflowNotFound(
            canonical_name.to_string(),
        ))
    };
    let grant = crate::tools::workflow_authority::require_workflow_authority(
        server, conn, auth, caller, viewer, head, tool_name, need, &not_found,
    )
    .await?;
    Ok(Some((head, grant)))
}

/// Append or middle-insert a step under an existing workflow.
///
/// # One stamped transaction, not five pool checkouts
///
/// The step claim is authored by the CALLER (the request's write identity)
/// and owned by a group it writes (`epigraph_ingest_executor::owner`), so on
/// the unstamped pool its INSERT is refused on a cleanly-migrated schema. The
/// stamp is therefore the caller's own — see
/// [`crate::claim_helper::begin_caller_workflow_tx`].
///
/// Holding one transaction across the whole call also makes the chain rewire
/// atomic. `add_step` writes the claim, an `executes` edge, a `decomposes_to`
/// edge and up to three `step_follows` rewires including a `DELETE`; on separate
/// checkouts a refusal at the last of those left a step spliced into a broken
/// chain, which `ordered_steps` then reported by appending the orphan in
/// plan order — a silent reordering rather than an error. Retrying is
/// safe because the claim id is `compound_claim_id(step_hash, canonical_name)`
/// and the INSERT carries `ON CONFLICT (id) DO NOTHING`.
pub async fn add_step(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: AddStepParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    let caller = server.write_identity(auth, viewer).await?;
    // The server's own key attests every edge the step writes at INSERT,
    // resolved before the caller's transaction begins.
    let edge_key = server.edge_signing_key().await?;
    let mut tx = crate::claim_helper::begin_caller_workflow_tx(server, caller, "add_step").await?;
    // H3 (batch H-b): the CALLER's authority over the workflow, before the
    // write, on the caller's own stamp.
    let authority = require_authority_over(
        server,
        &mut tx,
        auth,
        caller,
        viewer,
        &params.canonical_name,
        "add_step",
        epigraph_db::Control::Writer,
    )
    .await?;
    // The audited admin arm's act, which migration 414's plan membership
    // definer re-checks when the step's `executes` edge goes through it (a
    // public plan in a group the caller does not write).
    let admin_act = match (&authority, auth) {
        (Some((_, grant)), Some(a)) if grant.is_admin() => {
            Some(epigraph_db::repos::PlanMemberAdminAct {
                client_id: a.client_id,
                token_jti: a.jti,
            })
        }
        _ => None,
    };
    let r = epigraph_ingest_executor::add_step_as(
        &mut tx,
        Some(edge_key),
        caller.agent_id(),
        admin_act,
        &params.canonical_name,
        &params.step_text,
        params.position,
    )
    .await
    .map_err(map_step_err)?;
    // AUTHORSHIP (operator rulings, 2026-10-13): the acting agent (the caller
    // over HTTP, this server's pinned agent on stdio) AUTHORED the step claim
    // this call created, and the claim is its own (`claims.agent_id`).
    if r.claim_created {
        epigraph_ingest_executor::record_caller_authorship(
            &mut tx,
            Some(edge_key),
            caller.agent_id(),
            &[r.step_claim_id],
            "add_step",
        )
        .await
        .map_err(|e| {
            crate::errors::internal_error_logged("add_step: could not record authorship", e)
        })?;
    }
    // The embed opt-out (migration 382), read on the act's own transaction,
    // before anything can reach the embedder, of the workflow the step was
    // added to AND of every workflow executing the step claim's lineage. A
    // step claim is content-addressed per canonical name, so an earlier
    // generation of the name may already execute the claim this call reused;
    // when that generation opted out, the claim is not embedded either, even
    // if this head did not inherit the flag. The executors come from 219's
    // definer (the unfiltered set); one this stamp cannot read fails closed.
    let mut executing =
        epigraph_db::WorkflowRepository::step_lineage_executors(&mut tx, r.step_claim_id)
            .await
            .map_err(|e| {
                crate::errors::internal_error_logged(
                    "add_step: could not read the step's executing workflows",
                    e,
                )
            })?;
    executing.push(r.workflow_id);
    let embed_opt_out = epigraph_db::WorkflowRepository::embed_opt_out_any(&mut *tx, &executing)
        .await
        .map_err(|e| {
            crate::errors::internal_error_logged(
                "add_step: could not read the workflow's embed opt-out",
                e,
            )
        })?;
    // The arm that admitted the caller is recorded with the write: the admin
    // arm's audit row, or the provenance row of any other arm (stdio included,
    // backlog 222289f3).
    if let Some((head, grant)) = authority {
        crate::tools::workflow_authority::record_workflow_write(
            &mut tx,
            auth,
            caller,
            "add_step",
            head,
            grant,
            serde_json::json!({
                "canonical_name": params.canonical_name,
                "step_claim_id": r.step_claim_id,
                "step_lineage_id": r.step_lineage_id,
                "step_index": r.step_index,
                "already_present": r.already_present,
            }),
        )
        .await?;
    }
    tx.commit()
        .await
        .map_err(|e| crate::errors::internal_error_logged("add_step: could not commit", e))?;

    // Post-commit and best-effort, deliberately outside the transaction: the
    // embed holds a network round trip to OpenAI, and CLAUDE.md's embedding
    // policy forbids a failed embed from unwinding a committed claim.
    // Stored through the caller, which authored the step: a step of a group
    // plan is not readable as public, so the embedder's own path (which reads
    // the author off the row as public) would store nothing for it. A workflow
    // that opted out of embedding sends no text at all.
    let mut embedded = false;
    if let (Some(content), false) = (r.inserted_content.clone(), embed_opt_out) {
        embedded = crate::tools::workflow_ingest::embed_created_workflow_claims(
            server,
            caller,
            &[(r.step_claim_id, content)],
        )
        .await
            > 0;
    }

    success_json(&AddStepResponse {
        workflow_id: r.workflow_id,
        step_claim_id: r.step_claim_id,
        step_index: r.step_index,
        plan_index: r.plan_index,
        step_lineage_id: r.step_lineage_id,
        already_present: r.already_present,
        embedded,
    })
}

/// Take a step lineage out of the head workflow's plan: its `executes`
/// membership edge is retired (`valid_to`), and the step claim, which other
/// generations may share, is not written (backlog 99f6dd92; see
/// `epigraph_ingest_executor::delete_step`).
///
/// Same stamp as [`add_step`], the caller's own. Removing a step is a
/// retirement: the workflow gate requires a live ADMIN of the workflow's
/// owner group (`DELETE_STEP_NEEDS`), and the retirement runs through the
/// definer `epigraph_retire_plan_members` (re-bodied by migration 435), which
/// re-checks exactly that: a live ADMIN of the `workflows` row's owner group,
/// or a privileged session. Anyone else is refused (`WFO05`, surfaced as
/// `StepNotWritable`), and nothing is written. The `step_follows` edge that then links the
/// step's neighbours is an ordinary INSERT on that stamp, signed by this
/// server's key.
pub async fn delete_step(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: DeleteStepParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    let lineage = parse_uuid(&params.step_lineage_id)?;
    let caller = server.write_identity(auth, viewer).await?;
    // The bridge `step_follows` edge `delete_step` may write is attested by the
    // server's own key, resolved before the transaction begins (as `add_step`).
    let edge_key = server.edge_signing_key().await?;
    let mut tx =
        crate::claim_helper::begin_caller_workflow_tx(server, caller, "delete_step").await?;
    // H3 (batch H-b); see `add_step`.
    let authority = require_authority_over(
        server,
        &mut tx,
        auth,
        caller,
        viewer,
        &params.canonical_name,
        "delete_step",
        crate::tools::workflow_authority::DELETE_STEP_NEEDS,
    )
    .await?;
    let r = epigraph_ingest_executor::delete_step(
        &mut tx,
        Some(edge_key),
        &params.canonical_name,
        lineage,
    )
    .await
    .map_err(map_step_err)?;
    // The write's provenance row, naming the owner-group arm that admitted it
    // (stdio included, backlog 222289f3): a retirement has no admin arm.
    if let Some((head, grant)) = authority {
        crate::tools::workflow_authority::record_workflow_write(
            &mut tx,
            auth,
            caller,
            "delete_step",
            head,
            grant,
            serde_json::json!({
                "canonical_name": params.canonical_name,
                "step_claim_id": r.step_claim_id,
                "step_lineage_id": r.step_lineage_id,
                "retired_edge_ids": r.retired_edge_ids,
                "gap_left_open": r.gap_left_open,
            }),
        )
        .await?;
    }
    tx.commit()
        .await
        .map_err(|e| crate::errors::internal_error_logged("delete_step: could not commit", e))?;
    success_json(&DeleteStepResponse {
        workflow_id: r.workflow_id,
        step_claim_id: r.step_claim_id,
        step_lineage_id: r.step_lineage_id,
        retired_edge_ids: r.retired_edge_ids,
        gap_left_open: r.gap_left_open,
    })
}

#[cfg(test)]
mod tests {
    use super::map_step_err;
    use crate::errors::INTERNAL_ERROR_MESSAGE;
    use epigraph_ingest_executor::StepOpError as E;

    /// A refusal the repo layer authored reaches the `add_step` /
    /// `delete_step` caller as written (backlog 0bc4636e). The mapper used to
    /// stringify the error first (`internal_error(e.to_string())`), which
    /// erased the `DbError` type `designed_refusal` recognises it by, so the
    /// caller got the redacted internal error instead of the reason.
    #[test]
    fn a_repo_refusal_reaches_the_caller_as_written() {
        const MESSAGE: &str = "workflow step 5c1e is not current; refusing";
        let mapped = map_step_err(E::Repo(epigraph_db::DbError::Refused {
            kind: epigraph_db::RefusalKind::State,
            message: MESSAGE.to_string(),
        }));
        assert_eq!(mapped.code, rmcp::model::ErrorCode::INTERNAL_ERROR);
        assert_eq!(
            mapped.message, MESSAGE,
            "the refusal was not sent as written"
        );
    }

    /// A repository denial reaches the caller classified as on every other
    /// write tool (`db_caller_error`), not as the redacted internal error: a
    /// row-security `WriteRefused` is INVALID_REQUEST with its text and an
    /// `InvalidData` rejection is INVALID_PARAMS with its reason. The old
    /// mapper sent both to `internal_error`, which redacts them.
    #[test]
    fn a_repo_denial_is_classified_as_on_every_write_tool() {
        let denied = map_step_err(E::Repo(epigraph_db::DbError::WriteRefused {
            entity: "claim".to_string(),
            id: uuid::Uuid::nil(),
            action: "update".to_string(),
        }));
        assert_eq!(denied.code, rmcp::model::ErrorCode::INVALID_REQUEST);
        assert!(
            denied.message.contains("may read it but not update it"),
            "{}",
            denied.message
        );

        const REASON: &str = "step text carries unexpanded shell syntax";
        let invalid = map_step_err(E::Repo(epigraph_db::DbError::InvalidData {
            reason: REASON.to_string(),
        }));
        assert_eq!(invalid.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert!(invalid.message.contains(REASON), "{}", invalid.message);
    }

    /// The other half: a driver or protocol error, bare or converted into a
    /// `DbError`, stays redacted. Passing the typed error must not open a
    /// path for server text.
    #[test]
    fn a_driver_error_stays_redacted() {
        const SECRET: &str = "connection to db-host-7f3a:5432 reset";
        for mapped in [
            map_step_err(E::Db(sqlx::Error::Protocol(SECRET.to_string()))),
            map_step_err(E::Repo(epigraph_db::DbError::from(sqlx::Error::Protocol(
                SECRET.to_string(),
            )))),
        ] {
            assert_eq!(mapped.code, rmcp::model::ErrorCode::INTERNAL_ERROR);
            assert_eq!(mapped.message, INTERNAL_ERROR_MESSAGE, "{}", mapped.message);
        }
    }
}
