//! Idempotent claim creation + its verb-edge emission (`AUTHORED` for a
//! creation, `CORROBORATED` for a dedup hit) for MCP-layer writers. See docs/architecture/noun-claims-and-verb-edges.md and
//! docs/superpowers/specs/2026-04-26-s3a-epigraph-mcp-writer-migration-design.md.

use epigraph_core::Claim;
use epigraph_db::repos::EdgeSigningKey;
use epigraph_db::ClaimRepository;
use serde_json::json;
use sqlx::PgConnection;

use crate::errors::{internal_error, internal_error_logged, internal_error_text, McpError};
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

/// The tenancy the claim landed in, read on the write's own transaction
/// (`ClaimRepository::write_tenancy_report`, D-V4 note included).
///
/// # Errors
/// `McpError::internal_error` if the read fails.
pub async fn claim_tenancy_report(
    conn: &mut PgConnection,
    claim_id: uuid::Uuid,
    resolved: &epigraph_db::ResolvedWriteDecl,
    was_created: bool,
) -> Result<epigraph_db::WriteTenancyReport, McpError> {
    ClaimRepository::write_tenancy_report(conn, claim_id, resolved, was_created)
        .await
        .map_err(internal_error)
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

/// Run `ds_auto::auto_wire_ds_for_claim` INSIDE the submission's own
/// author-stamped transaction, before COMMIT. A failure is RETURNED.
///
/// # Why the DS wiring joined the write transaction
///
/// It used to run post-commit on its own stamped transaction and be warn-only.
/// On failure the tool reported success with `belief: null` over a claim that
/// had committed without the BBA every consumer's belief read is derived from.
/// That is the partial-state-behind-a-success-response shape the R3 gate
/// forbids. The reason it stayed outside was that the wiring was refused
/// outright on the unstamped pool (`claim_frames` carries no orphan
/// `*_privacy` policy), and folding a refusal into the write would have
/// converted a WARN into a total `submit_claim` outage. That reason is gone.
/// The wiring now runs on the same stamp as the claim, and the rows it writes
/// (`claim_frames`, `mass_functions`, the cached-belief `UPDATE claims`) take
/// their tenancy from that claim. If the claim may be written, so may its
/// wiring. What is left is a genuine failure, and a genuine failure should fail
/// the submission.
///
/// Retrying is safe: nothing committed, `create_claim_idempotent` dedupes on
/// `(content_hash, agent_id)`, and the Evidence / Trace rows the failed attempt
/// built were in the rolled-back transaction, so no orphan is left behind.
///
/// # THE `was_created` GATE IS THE CALLER'S AND MUST NOT MOVE
///
/// Both callers gate this on `was_created` alone, and the asymmetry with the
/// embed gate (which was deliberately widened) is not an oversight — the two
/// have OPPOSITE safety properties. Re-running the embed overwrites one vector
/// with an equivalent one; re-running this COMBINES the same mass a second time
/// and inflates the claim's belief. This helper therefore takes no view on when
/// it should run: it is called inside the caller's `if was_created` and that is
/// where the decision stays.
///
/// `persist_truth_from_pignistic` folds the caller's follow-up
/// `UPDATE claims SET truth_value` into the SAME transaction. `submit_claim`
/// needs it and `memorize` does not. The UPDATE writes a value DERIVED from the
/// BBA this wiring just stored, so the two are one fact.
///
/// # Errors
/// `McpError::internal_error` naming the step, when the wiring or the
/// `truth_value` update fails. The caller propagates it and never reaches
/// COMMIT, so nothing is written.
pub async fn wire_ds_for_new_claim_in_tx(
    conn: &mut PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    author_agent_id: uuid::Uuid,
    claim_id: uuid::Uuid,
    input: crate::tools::ds_auto::DsAutoInput<'_>,
    persist_truth_from_pignistic: bool,
    tool_name: &'static str,
) -> Result<crate::tools::ds_auto::DsAutoResult, McpError> {
    let result = crate::tools::ds_auto::auto_wire_ds_for_claim(
        &mut *conn,
        viewer,
        claim_id,
        author_agent_id,
        input,
    )
    .await
    .map_err(|e| {
        tracing::error!(
            claim_id = %claim_id,
            tool = tool_name,
            "ds auto-wire failed inside the submission transaction: {e}. Rolling back the \
             whole submission; nothing was written"
        );
        internal_error_text(format!(
            "{tool_name}: the claim's Dempster-Shafer belief could not be wired. The \
             submission was rolled back and nothing was written; retrying is safe."
        ))
    })?;

    if persist_truth_from_pignistic {
        let ds_truth = epigraph_core::TruthValue::clamped(result.pignistic_prob);
        ClaimRepository::update_truth_value_conn(
            &mut *conn,
            epigraph_core::ClaimId::from_uuid(claim_id),
            ds_truth,
        )
        .await
        .map_err(|e| {
            internal_error_logged(
                format!(
                    "{tool_name}: the truth value derived from the claim's belief could not \
                     be stored. The submission was rolled back and nothing was written."
                ),
                e,
            )
        })?;
    }

    Ok(result)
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

/// Idempotently create a claim by `(content_hash, agent_id)` and emit one
/// verb-edge marking the submission lifecycle event.
///
/// Mirrors the API handler's pattern at routes/claims.rs: dedup via
/// `ClaimRepository::create_or_get`, then the verb-edge. Each submission
/// emits exactly one edge: `AUTHORED` when it created the claim
/// (`was_created`), and `CORROBORATED` on a content-hash dedup hit, which
/// re-asserts the agent's own claim without writing it (ownership spec P4:
/// `AUTHORED` means only "wrote or restated").
///
/// # This takes a connection, not a pool, and that is the fix
///
/// It used to take `&PgPool`, acquire its own checkout for the claim, drop it,
/// and then emit AUTHORED on a second checkout. Three consequences, all
/// observed in production:
///
/// 1. **The claim committed on its own.** A caller whose trace INSERT was then
///    refused (`42501` on `reasoning_traces`, the unstamped-connection defect
///    `epigraph-db/tests/rls_enforcement.rs` pins) got an error with no claim
///    id, while the claim row survived with no trace, no evidence and no
///    AUTHORED edge. The log line this function used to carry said so in as
///    many words: *"claim row persisted as orphan"*.
/// 2. **The connection could not be the stamped one.** Only
///    `ScopedPool::begin_as` stamps the tenancy GUCs the 077 policies read, and
///    it yields a transaction. A pool parameter cannot accept one.
/// 3. **Each checkout was a separate tenancy context**, so which statements were
///    admitted depended on which pooled connection each one happened to get.
///
/// The caller now owns the transaction — see
/// `tools::claims::submit_claim` and `tools::memory::memorize` — and passes
/// `&mut *tx`.
///
/// `viewer` is the CALLER's read authority, deliberately distinct from the
/// author's authority that stamped the connection: the spliced predicate on the
/// dedup read asks "may this caller see this row", while the session GUCs ask
/// "may the author write into this group". Both must hold; neither substitutes
/// for the other.
///
/// # Errors
/// Returns `McpError::internal_error` if `default_decl_for_author` or
/// `ClaimRepository::create_or_get` fail. A verb-edge failure is not returned
/// (logged + rolled back to a savepoint, see
/// [`emit_verb_edge_best_effort`]).
pub async fn create_claim_idempotent(
    conn: &mut PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim: &Claim,
    signer_agent_id: Option<uuid::Uuid>,
    tool_name: &'static str,
    edge_key: Option<EdgeSigningKey<'_>>,
    decl: epigraph_core::TenancyDecl,
) -> Result<(Claim, bool), McpError> {
    create_claim_idempotent_gated(
        conn,
        viewer,
        claim,
        signer_agent_id,
        tool_name,
        edge_key,
        decl,
        None,
    )
    .await
}

/// [`create_claim_idempotent`], recording the novelty gate's outcome for
/// this submission on its verb-edge (`gate`'s
/// [`GateTelemetry::properties`](crate::tools::novelty_gate::GateTelemetry::properties),
/// backlog c9e81bb0), so `memory_health_stats` can aggregate the write path's
/// classifications without a table of its own. `None` writes the edge as
/// [`create_claim_idempotent`] does.
///
/// # Errors
/// As [`create_claim_idempotent`].
#[allow(clippy::too_many_arguments)]
pub async fn create_claim_idempotent_gated(
    conn: &mut PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim: &Claim,
    signer_agent_id: Option<uuid::Uuid>,
    tool_name: &'static str,
    edge_key: Option<EdgeSigningKey<'_>>,
    decl: epigraph_core::TenancyDecl,
    gate: Option<&crate::tools::novelty_gate::GateTelemetry>,
) -> Result<(Claim, bool), McpError> {
    // Tenancy declaration. Every MCP writer that reaches this helper
    // (`submit_claim`, `memorize`, `batch_submit_claims`) resolves it from the
    // caller's `visibility` / `group_id` through
    // `ClaimRepository::resolve_write_decl` (team by default, private and public
    // on request; docs/tenancy/claim-visibility-controls.md) BEFORE the
    // transaction opens, because a team the author writes only through its human
    // must be stamped into the transaction (`begin_author_stamped_tx_for`).
    // `resolve_write_decl` calls `default_decl_for_author` first, so its
    // refusals (OPL01, OPL02, RVK01) still fire for every visibility.
    // The signature is persisted with its SIGNER (batch H-b, D1-sig): the author
    // is `claim.agent_id`, the signer is `signer_agent_id`, and since D1 they
    // differ for every authenticated caller. `verify_claim` checks the stored
    // signature against the signer's key. `None` stores no signature, as before.
    let (claim, was_created) =
        ClaimRepository::create_or_get_signed(&mut *conn, viewer, claim, decl, signer_agent_id)
            .await
            .map_err(internal_error)?;

    let mut properties = json!({"tool": tool_name, "was_created": was_created});
    if let (Some(gate), Some(props)) = (gate, properties.as_object_mut()) {
        props.extend(gate.properties());
    }
    // A creation is authorship; a dedup hit re-asserts the agent's own claim
    // and is recorded as a corroboration (ownership spec P4).
    let relationship = if was_created {
        epigraph_db::AUTHORED_RELATIONSHIP
    } else {
        epigraph_db::CORROBORATED_RELATIONSHIP
    };
    emit_verb_edge_best_effort(
        &mut *conn,
        claim.agent_id.as_uuid(),
        "agent",
        claim.id.as_uuid(),
        "claim",
        relationship,
        Some(properties),
        tool_name,
        edge_key,
    )
    .await
    .map_err(crate::errors::from_service)?;

    // Note: the durable `claim.created` event for this submission is emitted
    // inside `ClaimRepository::create_strict` (which `create_or_get` calls on
    // the success branch). Centralizing the emit at the repository boundary
    // ensures all writers — submit_claim, ingest_paper, ingest_workflow,
    // batch ingestion, API conventions — produce the event, not just the
    // MCP submit_claim path. See claim.rs::create_strict for the emit site
    // and crates/epigraph-db/src/repos/event.rs::publish_or_log_conn for
    // the transactional sink.

    Ok((claim, was_created))
}
