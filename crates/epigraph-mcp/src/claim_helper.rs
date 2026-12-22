//! The MCP writers' claim helpers. Idempotent claim creation and its verb-edge
//! (`AUTHORED` for a creation, `CORROBORATED` for a dedup hit) are
//! in `epigraph_service::claims`, re-exported here. See
//! docs/architecture/noun-claims-and-verb-edges.md and
//! docs/superpowers/specs/2026-04-26-s3a-epigraph-mcp-writer-migration-design.md.

use epigraph_db::ClaimRepository;

use crate::errors::{internal_error, McpError};
use crate::server::EpiGraphMcpFull;

/// The author-stamped write transaction and its refusal triple
/// ([`author_write_authority`](epigraph_service::ctx::author_write_authority)), defined in the service crate since backlog
/// 30133ca8 (`epigraph_service::ctx`, where the full rationale is) and
/// re-exported here so every `claim_helper::begin_author_stamped_tx(server,
/// ..)` call site is unchanged: [`EpiGraphMcpFull`] is an
/// `epigraph_service::ServiceHost`, so the helpers stamp from its `Ctx` and
/// answer in its own error type. The service crate holds the only definitions.
pub use epigraph_service::ctx::{
    begin_author_stamped_tx, begin_author_stamped_tx_for, resolve_claim_visibility,
};

/// Map a visibility-control error for the caller. A designed refusal keeps its
/// text, with `Input` as `INVALID_PARAMS` and `Authority`/`State` as
/// `INVALID_REQUEST`. A claim the caller cannot read is answered exactly as a
/// missing one. Everything else goes to [`crate::errors::db_caller_error`].
pub fn visibility_caller_error(e: epigraph_db::DbError) -> McpError {
    use epigraph_db::errors::RefusalKind;
    match e {
        epigraph_db::DbError::Refused {
            kind: RefusalKind::Input,
            message,
        } => crate::errors::invalid_params(message),
        epigraph_db::DbError::Refused { kind, message } => crate::errors::refused(kind, message),
        epigraph_db::DbError::NotFound { entity, id } => {
            crate::errors::invalid_params(format!("{entity} {id} not found"))
        }
        other => crate::errors::db_caller_error(other),
    }
}

/// The viewer the reads of ONE write run through (the DS wiring, the
/// read-backs), when the request's own viewer would not see the row:
///
/// * the resolution just PROVISIONED the author's home group
///   (`default_decl_for_author` mints a personal group on a miss), which the
///   viewer resolved at the start of the request does not hold, so a private
///   claim written there would be invisible to its own DS wiring. The viewer
///   is re-resolved once (the rare first-write path; `epigraph-api`
///   `routes/claims.rs::create_claim_core` does the same);
/// * a D-V3 team grant: the viewer widened by it, for this write only.
///
/// `None` when neither applies, or when the grant names another agent: the
/// caller then keeps its own viewer, and the stamp (which refuses such a
/// grant) decides.
///
/// # Errors
/// `McpError::internal_error` if the re-resolve fails.
pub async fn write_viewer(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    author: uuid::Uuid,
    resolved: &epigraph_db::ResolvedWriteDecl,
) -> Result<Option<epigraph_db::visibility::Viewer>, McpError> {
    let refreshed = if resolved.operator_grant.is_none()
        && resolved.decl.visibility_bind() == Some("group")
        && viewer.principal() == Some(author)
        && viewer.group_bind().is_some_and(|g| {
            resolved
                .decl
                .owner_group_bind()
                .is_some_and(|o| !g.contains(&o))
        }) {
        Some(
            epigraph_db::visibility::Viewer::resolve(&server.pool, author)
                .await
                .map_err(internal_error)?,
        )
    } else {
        None
    };
    let granted = resolved.operator_grant.as_ref().and_then(|g| {
        refreshed
            .as_ref()
            .unwrap_or(viewer)
            .with_team_write_grant(g)
    });
    Ok(granted.or(refreshed))
}

/// Begin the ONE transaction a WORKFLOW write runs in (`store_workflow`,
/// `ingest_workflow`, `improve_workflow_hierarchy`, `add_step`, `delete_step`,
/// `deprecate_workflow`, and the post-commit DS wiring of an ingest), stamped
/// from the CALLER's own viewer: [`begin_author_stamped_tx`] for the request's
/// write identity, exactly as every other writer tool.
///
/// # Why the caller and no longer the workflow-ingest system agent
///
/// These writes used to be authored by, and stamped from, ONE shared
/// workflow-ingest system agent, and the caller was bound to that agent's
/// human (`epigraph_ingest_executor::require_caller_write_authority`). Once
/// the system agent was live-linked to one human operator, every OTHER human
/// was refused `OPL02` ("holds no writer/admin membership in group <that
/// operator's group>"), however fully it was onboarded into a team, and the
/// rows of the one human it admitted landed in the operator's group under a
/// shared identity. Now the executor authors every row as the caller
/// (`epigraph_ingest_executor::execute_workflow_ingest_plan_in_group`,
/// `epigraph_ingest_executor::add_step`) and owns it in a group the caller
/// writes (`epigraph_ingest_executor::owner`), so the stamp is the caller's
/// and the database's own checks (row security, migration 122's claims
/// trigger) apply to the real writer. No caller can write into a group it
/// does not write through any of these paths: the stamp is its own, and the
/// executor re-checks a chosen group live on this transaction.
///
/// The authority over an EXISTING workflow (`tools::workflow_authority`: the
/// submitter, its operator, or the audited admin arm) is unchanged and still
/// checked at every call site on this transaction, before the write.
///
/// # Errors
/// As [`begin_author_stamped_tx`]: no `ScopedPool`, an unresolvable viewer, an
/// author with no writable group, or a failed `BEGIN` / stamp. Never a
/// fallback to the unstamped pool.
pub async fn begin_caller_workflow_tx<'p>(
    server: &'p EpiGraphMcpFull,
    caller: crate::write_identity::WriteIdentity,
    tool_name: &'static str,
) -> Result<epigraph_db::ScopedTx<'p>, McpError> {
    begin_author_stamped_tx(server, caller, tool_name).await
}

/// The canonical claim's text when it still needs an embedding, read as the
/// CALLER: the repair-embed check `submit_claim` and `memorize` run after a
/// content-hash dedup hit (`was_created == false`).
///
/// On the plain pool this read was blind to group-private rows, so a dedup hit
/// on the caller's own private claim whose vector was missing answered "no
/// embedding needed" and the claim stayed out of semantic recall. A failure is
/// reported as text for the caller's warning, never returned as an error: the
/// claim is committed, and the maintenance backfill covers a skipped embed.
///
/// # Errors
/// The read's failure, as text.
pub async fn claim_text_if_embedding_missing_as_caller(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: uuid::Uuid,
) -> Result<Option<String>, String> {
    let mut read = server
        .read_as(viewer, "claim_text_if_embedding_missing")
        .await
        .map_err(|e| format!("{e:?}"))?;
    let text = ClaimRepository::claim_text_if_embedding_missing(&mut *read, viewer, claim_id)
        .await
        .map_err(|e| e.to_string())?;
    read.commit().await.map_err(|e| e.to_string())?;
    Ok(text)
}

/// The post-commit, author-stamped embed of a claim, and the one stamped
/// embedding store under it, defined in the service crate since backlog
/// 371bd58a (`epigraph_service::claims`, where the full rationale is) and
/// re-exported here so every `claim_helper::embed_claim_author_stamped(server,
/// ..)` call site is unchanged: [`EpiGraphMcpFull`] is an
/// `epigraph_service::ServiceHost` and an
/// [`EmbeddingSource`](epigraph_service::claims::EmbeddingSource) (its own
/// embedder, below).
pub use epigraph_service::claims::{embed_claim_author_stamped, embed_claim_author_stamped_for};

/// The stamped embedding store the embedder and the workflow ingest call
/// (`epigraph_service::claims::store_embedding_author_stamped`), re-exported
/// for this crate only.
pub(crate) use epigraph_service::claims::store_embedding_author_stamped;

/// The best-effort verb-edge emit a submission's transaction runs (a
/// SAVEPOINT around the edge INSERT), defined in the service crate since
/// backlog 371bd58a and re-exported here. It answers an
/// `epigraph_service::ServiceError`; a caller in this crate maps it with
/// [`crate::errors::from_service`], which answers a failed SAVEPOINT exactly
/// as `internal_error` did.
pub use epigraph_service::claims::emit_verb_edge_best_effort;

/// The MCP server generates a claim's embedding through its own embedder.
impl epigraph_service::claims::EmbeddingSource for EpiGraphMcpFull {
    fn generate_embedding(
        &self,
        text: &str,
    ) -> impl std::future::Future<Output = Result<Vec<f32>, String>> + Send {
        self.embedder.generate(text)
    }
}

/// The claim INSERT core, defined in the service crate since backlog 371bd58a
/// and re-exported here: the idempotent create with its verb-edge, the tenancy
/// the claim landed in, and the DS wiring a creation runs in its own
/// transaction. Each answers an `epigraph_service::ServiceError`; a caller in
/// this crate maps it with [`crate::errors::from_service`], which answers
/// exactly as the functions did when they lived here.
pub use epigraph_service::claims::{
    claim_tenancy_report, create_claim_idempotent, create_claim_idempotent_gated,
    wire_ds_for_new_claim_in_tx,
};
