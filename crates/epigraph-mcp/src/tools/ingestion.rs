#![allow(clippy::wildcard_imports)]

use rmcp::model::*;
use uuid::Uuid;

use crate::caller_authority::CallerAuthority;
use crate::errors::{from_service, internal_error, invalid_params, McpError};
use crate::server::EpiGraphMcpFull;
use crate::types::*;

use epigraph_ingest::document::schema::DocumentExtraction;
// The ingest twins' cores (backlog 22c9321e): defined in the service crate,
// re-exported here under their old paths.
pub use epigraph_service::ingest::{
    check_already_ingested_on, refuse_placeholder_document_key, structure_source_extraction,
};
use epigraph_service::ingest::{
    ingest_document_spine_request, paper_already_ingested_on, prepare_ingest, IngestOptions,
};

fn success_json(value: &impl serde::Serialize) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(value).map_err(internal_error)?,
    )]))
}

// ────────────────────────────────────────────────────────────────────────────
// structure_source — raw markdown/plaintext → verbatim DocumentExtraction
// ────────────────────────────────────────────────────────────────────────────
/// Deterministically structure raw markdown/plaintext (or an agent-supplied
/// messy-input `segmentation`) into a verbatim [`DocumentExtraction`].
/// Read-only / no DB writes — pure compute, hence `clippy::unused_async`: the
/// `#[tool]` server method must be `async`, and it `.await`s this fn.
#[allow(clippy::unused_async)]
pub async fn structure_source(
    _server: &EpiGraphMcpFull,
    params: StructureSourceParams,
) -> Result<CallToolResult, McpError> {
    success_json(&structure_source_extraction(params).map_err(from_service)?)
}

// ────────────────────────────────────────────────────────────────────────────
// ingest_document — hierarchical DocumentExtraction → graph
// ────────────────────────────────────────────────────────────────────────────

/// The refusal of [`ingest_document`] over HTTP. Fixed text: it names neither
/// the path nor anything about it.
const FILE_PATH_IS_STDIO_ONLY: &str = "ingest_document reads file_path only on stdio; over HTTP \
     pass the extraction itself to ingest_document_inline. Nothing was read or written";

/// Ingest an extraction from a file beside the server: STDIO ONLY (backlog
/// 9af5525b). Over HTTP the caller's files are not on this disk, so the call is
/// refused before the path is looked at, with one answer whatever it names, as
/// `label_dedup` refuses `profile_path`.
pub async fn ingest_document(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: IngestDocumentParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    if CallerAuthority::of(auth).is_http() {
        return Err(invalid_params(FILE_PATH_IS_STDIO_ONLY));
    }
    let canonical = std::fs::canonicalize(&params.file_path)
        .map_err(|e| invalid_params(format!("invalid file path: {e}")))?;
    let cwd = std::env::current_dir()
        .map_err(|e| crate::errors::internal_error_logged("cannot determine CWD", e))?;
    if !canonical.starts_with(&cwd) {
        return Err(invalid_params(
            "file path must be within the working directory",
        ));
    }
    let data = tokio::fs::read_to_string(&canonical)
        .await
        .map_err(|e| invalid_params(format!("cannot read {}: {e}", canonical.display())))?;
    let extraction: DocumentExtraction =
        serde_json::from_str(&data).map_err(|e| invalid_params(format!("invalid JSON: {e}")))?;

    ingest_answer(
        server,
        viewer,
        "ingest_document",
        extraction,
        IngestOptions {
            wait: params.wait,
            visibility: params.visibility,
            group_id: params.group_id,
            workflow_id: params.workflow_id,
            refuse_other_scope_copy: params.refuse_other_scope_copy,
        },
        auth,
    )
    .await
}

/// Inline (typed-param) counterpart to [`ingest_document`]. Takes a
/// `DocumentExtraction` directly instead of a file path and runs the same
/// request ([`epigraph_service::ingest::prepare_ingest`]), so an MCP client can
/// produce the hierarchy in-band, without first writing a file it then can't
/// reference. `POST /api/v1/ingest/document` runs it too.
pub async fn ingest_document_inline(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: IngestDocumentInlineParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    let (extraction, options) = params.into_parts();
    ingest_answer(
        server,
        viewer,
        "ingest_document_inline",
        extraction,
        options,
        auth,
    )
    .await
}

/// The author's permit for one document walk
/// ([`EpiGraphMcpFull::ingest_walks`]), or the refusal at once
/// ([`crate::errors::walk_refused`]).
async fn walk_permit(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<epigraph_service::ingest_walks::WalkPermit, McpError> {
    let author = server.write_identity(auth, viewer).await?.agent_id();
    server.ingest_walks.try_start(author).map_err(|refused| {
        tracing::warn!(%author, ?refused, "document ingest refused");
        crate::errors::walk_refused(refused)
    })
}

/// The two full-document ingest tools' answer: the request the service crate
/// prepares, then its walk waited for (the DEFAULT, backlog 81d8afe0) or
/// detached (an explicit `wait: false`).
///
/// A waited walk's failure reaches the caller with a correlation id
/// (`errors::with_correlation_id`) and the note that nothing was written;
/// detached, it reaches only the server log, and the caller can infer it only
/// from `query_paper`'s claim_count staying 0 (backlog b1924b39).
async fn ingest_answer(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    tool: &'static str,
    extraction: DocumentExtraction,
    options: IngestOptions,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    let (prepared, viewer) = prepare_ingest(server, viewer, tool, extraction, options, auth)
        .await
        .map_err(from_service)?;
    // After every refusal the preflight makes, so this one never hides one. A
    // queued walk keeps its permit until it ends.
    let permit = walk_permit(server, &viewer, auth).await?;
    if !prepared.waits() {
        return success_json(&prepared.queue(server, viewer, auth, permit));
    }
    let answer = crate::errors::with_correlation_id("ingest_document", async {
        prepared
            .run(server, &viewer, auth)
            .await
            .map_err(from_service)
    })
    .await
    .map_err(|e| {
        // It says itself that nothing was written, and a client knows it by its
        // whole text.
        if epigraph_core::lock_conflict::is_answer(&e.message) {
            return e;
        }
        McpError {
            code: e.code,
            message: std::borrow::Cow::from(format!(
                "{}. {}",
                e.message,
                prepared.nothing_written_note()
            )),
            data: e.data,
        }
    })?;
    drop(permit);
    success_json(&answer)
}

/// Gate check: returns `Some(paper_id)` iff a paper of `doi` that `viewer` can
/// read has a `processed_by` edge `viewer` can read whose
/// `properties.pipeline` equals `pipeline_version`. Mirrors the inline gate
/// used by `do_ingest_document`.
///
/// Every read runs on ONE read stamped from `viewer`
/// (`EpiGraphMcpFull::read_as`). The `papers` rows too, since migration 246
/// gives them row security: a stranger asking about a document another group
/// ingested privately finds no row and gets `None`, never the paper's id (no
/// existence oracle). A member may read several rows of one document (its
/// group's and the public one); any of them carrying the stamp answers.
pub async fn paper_already_ingested(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    doi: &str,
    pipeline_version: &str,
) -> Result<Option<Uuid>, McpError> {
    let mut read = server.read_as(viewer, "check_already_ingested").await?;
    let hit = paper_already_ingested_on(&mut read, viewer, doi, pipeline_version)
        .await
        .map_err(from_service)?;
    read.commit().await.map_err(internal_error)?;
    Ok(hit)
}

/// Pre-flight idempotency check exposing the same `(doi, pipeline)` gate that
/// `do_ingest_document` runs internally. Lets callers (skills, orchestrators)
/// short-circuit *before* paying for an `extract-claims` LLM call when a
/// paper has already been processed at the requested pipeline version.
///
/// This tool only reads the gate; it does no extraction or ingestion. To
/// actually save extraction cost on re-runs, callers must invoke this tool
/// first and skip their own LLM call when `already_ingested` is true.
///
/// When the caller omits `pipeline_version`, matches the whole
/// [`PIPELINE_VERSION_BASE`] family — the whole-document stamp and every
/// per-chapter `:ch{n}` stamp the ingest walk writes — and
/// reports which stamps were found. A default-mode `true` therefore means AT
/// LEAST ONE stamp in the family exists, not that every chunk landed. An
/// explicit `pipeline_version` is matched exactly, which is how a caller gates
/// a single chunk: each chunk writes its own stamp
/// (`EdgeRepository::create_processed_by_stamp_if_absent_conn`).
pub async fn check_already_ingested(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: CheckAlreadyIngestedParams,
) -> Result<CallToolResult, McpError> {
    // Refused before a connection is taken, as it always was.
    refuse_placeholder_document_key(&params.doi).map_err(from_service)?;
    let mut read = server.read_as(viewer, "check_already_ingested").await?;
    let answer = check_already_ingested_on(&mut read, viewer, params)
        .await
        .map_err(from_service)?;
    read.commit().await.map_err(internal_error)?;
    success_json(&answer)
}

/// Phase 1 of the two-phase ingest flow. Writes thesis + sections +
/// paragraphs (levels 0–2) and returns which paragraph paths are NEW so the
/// caller atomizes only those before submitting atoms via
/// `ingest_document_inline`. Skips atoms entirely. Structural nodes are keyed
/// on (document key, title, structural path, text), so re-ingesting the SAME
/// document reuses them; a DIFFERENT document that happens to share a heading
/// or a boilerplate paragraph gets its own nodes.
pub async fn ingest_document_spine(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: IngestDocumentSpineParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    let _permit = walk_permit(server, viewer, auth).await?;
    let answer = crate::errors::with_correlation_id("ingest_document_spine", async {
        ingest_document_spine_request(server, viewer, params, auth)
            .await
            .map_err(from_service)
    })
    .await?;
    success_json(&answer)
}

/// The retention policy lives in `epigraph-ingest` so every ingest path (this
/// writer and the `ingest_literature` CLI) applies the same allowlist; it is
/// re-exported here for existing callers.
///
/// The licence it is given here comes from `papers.licence` of the row found
/// by DOI. Since migration 255 (backlog 9ee6799d) the application role can
/// neither write that column nor UPDATE a paper's `doi` or `id` (which would
/// move a licensed row onto another DOI): only an operator sets a licence,
/// through the audited maintenance definer `epigraph_set_paper_licence`.
pub use epigraph_ingest::common::licence::passage_retention_permitted;

// ────────────────────────────────────────────────────────────────────────────
// The document walk: defined in the service crate (backlog 15f37caf). These
// are its MCP answers: the response as the tool's JSON, a refusal as
// `from_service` maps it.
// ────────────────────────────────────────────────────────────────────────────

pub use epigraph_service::ingest::{literature_evidence_body, IngestTenancy};

/// The MCP server's embedder is the walk's.
impl epigraph_service::ingest::IngestHost for EpiGraphMcpFull {
    fn embeddings_disabled(&self) -> bool {
        self.embedder.embeddings_disabled()
    }

    fn embed_and_store(
        &self,
        claim_id: Uuid,
        text: &str,
    ) -> impl std::future::Future<Output = bool> + Send {
        self.embedder.embed_and_store(claim_id, text)
    }
}

/// [`epigraph_service::ingest::do_ingest_document`], as the tool's answer.
///
/// # Errors
/// The walk's refusal or failure, as [`from_service`] answers it.
pub async fn do_ingest_document(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    extraction: &DocumentExtraction,
    auth: Option<&epigraph_auth::AuthContext>,
    choice: epigraph_core::VisibilityChoice,
) -> Result<CallToolResult, McpError> {
    let response =
        epigraph_service::ingest::do_ingest_document(server, viewer, extraction, auth, choice)
            .await
            .map_err(from_service)?;
    success_json(&response)
}

/// [`epigraph_service::ingest::do_ingest_document_reporting`], as the tool's
/// answer and the [`IngestTenancy`] it wrote with.
///
/// # Errors
/// Every error of [`do_ingest_document`].
pub async fn do_ingest_document_reporting(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    extraction: &DocumentExtraction,
    auth: Option<&epigraph_auth::AuthContext>,
    choice: epigraph_core::VisibilityChoice,
) -> Result<(CallToolResult, IngestTenancy), McpError> {
    let (response, tenancy) = epigraph_service::ingest::do_ingest_document_reporting(
        server, viewer, extraction, auth, choice,
    )
    .await
    .map_err(from_service)?;
    Ok((success_json(&response)?, tenancy))
}

/// [`epigraph_service::ingest::do_ingest_document_in_workflow`], as the
/// tool's answer.
///
/// # Errors
/// Every error of [`do_ingest_document`], and `invalid_params` for an
/// unreadable `workflow_id`.
pub async fn do_ingest_document_in_workflow(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    extraction: &DocumentExtraction,
    auth: Option<&epigraph_auth::AuthContext>,
    choice: epigraph_core::VisibilityChoice,
    workflow_id: Uuid,
) -> Result<CallToolResult, McpError> {
    let response = epigraph_service::ingest::do_ingest_document_in_workflow(
        server,
        viewer,
        extraction,
        auth,
        choice,
        workflow_id,
    )
    .await
    .map_err(from_service)?;
    success_json(&response)
}

/// [`epigraph_service::ingest::do_ingest_document_spine`], as the tool's
/// answer.
///
/// # Errors
/// The walk's refusal or failure, as [`from_service`] answers it.
pub async fn do_ingest_document_spine(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    extraction: &DocumentExtraction,
    auth: Option<&epigraph_auth::AuthContext>,
    choice: epigraph_core::VisibilityChoice,
) -> Result<CallToolResult, McpError> {
    let response = epigraph_service::ingest::do_ingest_document_spine(
        server, viewer, extraction, auth, choice,
    )
    .await
    .map_err(from_service)?;
    success_json(&response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use epigraph_db::{EdgeRepository, PaperRepository};
    use epigraph_service::ingest::PIPELINE_VERSION_BASE;

    /// A server over the test pool with a lazily connected `ScopedPool` on the
    /// pool's own options (a superuser, so row security filters nothing): the
    /// gate's caller read is `read_as`, which refuses on a server with no
    /// `ScopedPool`. The application-role behaviour is
    /// `tests/dedup_probes_app_role.rs`'s.
    fn server_over(pool: &sqlx::PgPool) -> EpiGraphMcpFull {
        let signer = epigraph_crypto::AgentSigner::from_bytes(&[0x51u8; 32]).expect("signer");
        let embedder = crate::embed::McpEmbedder::new(pool.clone(), None);
        let scoped = epigraph_db::ScopedPool::connect_lazy_for_tests(
            (*pool.connect_options()).clone(),
            epigraph_db::SessionGucMode::Session,
        );
        EpiGraphMcpFull::new(pool.clone(), signer, embedder, false).with_scoped_pool(scoped)
    }

    /// Gate returns false when the DOI is unknown, false when the paper exists
    /// but has no `processed_by` edge at this pipeline version, and true once
    /// the edge is present.
    #[sqlx::test(migrations = "../../migrations")]
    async fn paper_already_ingested_gate(pool: sqlx::PgPool) {
        let doi = "urn:test:check-gate";

        // Unknown DOI → not ingested.
        assert!(paper_already_ingested(
            &server_over(&pool),
            &epigraph_db::visibility::Viewer::resolve(&pool, uuid::Uuid::nil())
                .await
                .expect("resolve viewer"),
            doi,
            PIPELINE_VERSION_BASE
        )
        .await
        .expect("gate query")
        .is_none());

        // Create the paper without a processed_by edge → still not ingested.
        let paper_id = PaperRepository::get_or_create(
            &mut pool.acquire().await.expect("acquire"),
            doi,
            Some("test"),
            None,
            epigraph_core::TenancyDecl::instance_wide(),
        )
        .await
        .expect("create paper");
        assert!(paper_already_ingested(
            &server_over(&pool),
            &epigraph_db::visibility::Viewer::resolve(&pool, uuid::Uuid::nil())
                .await
                .expect("resolve viewer"),
            doi,
            PIPELINE_VERSION_BASE
        )
        .await
        .expect("gate query")
        .is_none());

        // Insert a `processed_by` edge with a *different* pipeline → still not
        // ingested under PIPELINE_VERSION_BASE. Edges enforce target existence, so
        // create a real agent first.
        let agent_a = epigraph_core::Agent::new([7u8; 32], Some("test-agent-a".to_string()));
        let agent_a_id: Uuid = epigraph_db::AgentRepository::create(&pool, &agent_a)
            .await
            .expect("create agent a")
            .id
            .into();
        EdgeRepository::create_if_not_exists(
            &pool,
            paper_id,
            "paper",
            agent_a_id,
            "agent",
            "processed_by",
            Some(serde_json::json!({ "pipeline": "some-other-pipeline" })),
            None,
            None,
        )
        .await
        .expect("create edge with other pipeline");
        assert!(paper_already_ingested(
            &server_over(&pool),
            &epigraph_db::visibility::Viewer::resolve(&pool, uuid::Uuid::nil())
                .await
                .expect("resolve viewer"),
            doi,
            PIPELINE_VERSION_BASE
        )
        .await
        .expect("gate query")
        .is_none());

        // Insert a `processed_by` edge with the matching pipeline (different
        // target so it isn't deduped by the (source,target,relationship) key).
        let agent_b = epigraph_core::Agent::new([8u8; 32], Some("test-agent-b".to_string()));
        let agent_b_id: Uuid = epigraph_db::AgentRepository::create(&pool, &agent_b)
            .await
            .expect("create agent b")
            .id
            .into();
        EdgeRepository::create_if_not_exists(
            &pool,
            paper_id,
            "paper",
            agent_b_id,
            "agent",
            "processed_by",
            Some(serde_json::json!({ "pipeline": PIPELINE_VERSION_BASE })),
            None,
            None,
        )
        .await
        .expect("create edge with matching pipeline");
        let hit = paper_already_ingested(
            &server_over(&pool),
            &epigraph_db::visibility::Viewer::resolve(&pool, uuid::Uuid::nil())
                .await
                .expect("resolve viewer"),
            doi,
            PIPELINE_VERSION_BASE,
        )
        .await
        .expect("gate query");
        assert_eq!(hit, Some(paper_id));
    }
}
