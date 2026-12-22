#![allow(clippy::wildcard_imports)]

use rmcp::model::*;
use uuid::Uuid;

use crate::errors::{from_service, internal_error, invalid_params, McpError};
use crate::server::EpiGraphMcpFull;
use crate::types::*;

use epigraph_ingest::document::schema::DocumentExtraction;
// The ingest twins' cores (backlog 22c9321e): defined in the service crate,
// re-exported here under their old paths.
pub use epigraph_service::ingest::{
    check_already_ingested_on, refuse_placeholder_document_key, structure_source_extraction,
};
use epigraph_service::ingest::{other_scope_copy_warning, paper_already_ingested_on, DocumentCopy};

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

pub async fn ingest_document(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: IngestDocumentParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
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

    let doi = resolve_doi(&extraction);
    let title = extraction.source.title.clone();
    // The label set is validated before ANY write, here in the handler: the walk
    // runs detached, so a refusal there would reach only the server log after
    // the caller was told `queued`. The core re-derives (and re-checks) the
    // same set.
    ingest_claim_labels(&extraction, &doi)?;
    refuse_lineage_relationships(&extraction)?;
    refuse_corroborated_relationships(&extraction)?;
    refuse_unresolved_relationship_paths(&extraction, IngestLevels::Full)?;
    refuse_bad_author_ids(&extraction)?;
    refuse_out_of_range_confidences(&extraction)?;
    let choice = parse_ingest_visibility(params.visibility.as_deref(), params.group_id.as_deref())?;
    let workflow_id = parse_ingest_workflow(params.workflow_id.as_deref())?;

    // The ingest is handed to a task DETACHED from this request, so it needs an
    // owned viewer: a spawned task is `'static` and cannot borrow the caller's.
    // `Viewer` is not `Clone`; `detach_scoped` is the narrow replacement, and
    // what it yields is the caller's own scoped read authority and nothing
    // wider. THAT IS THE WHOLE OF THE CLAIM, said narrowly because the obvious
    // over-reading is wrong: it constrains the VIEWER the detached task holds,
    // not the task's database reach. `do_ingest_document` spends this `&Viewer`
    // on its DS reads; its WRITES are authorised by the transaction it stamps
    // from the ingesting agent (`begin_author_stamped_tx`), not by this viewer.
    //
    // Before any DB read or write, which is the file's own stated convention
    // two guards up in `do_ingest_document`: fail closed first. On the refusal
    // arm nothing has been written, so no `papers` row survives an ingest that
    // was refused. `request_viewer` resolves an
    // `agents.id` on both transports, so the arm is not reachable today — it is
    // written as a refusal rather than an `expect` because the state it would
    // represent is a widening, and those fail closed. `invalid_request` rather
    // than `internal_error` for the same reason `request_viewer` uses it one
    // frame up: a denial of authority is not a server fault, and classifying it
    // as one would send an operator hunting a crash.
    //
    // An ELEVATED request is refused before the detach: `detach_scoped`
    // downgrades it to the principal's scoped viewer, so nothing after this
    // line could still see that the request was elevated (and read-only).
    crate::write_identity::refuse_elevated(viewer)?;
    let viewer = viewer.detach_scoped().ok_or_else(|| {
        McpError::invalid_request(
            "ingest_document requires the caller's own read authority",
            None,
        )
    })?;

    let strict = params.refuse_other_scope_copy.unwrap_or(false);
    let (paper, copies) = preflight_write_authority(
        server,
        &viewer,
        "ingest_document",
        auth,
        &extraction.source,
        &doi,
        choice,
        strict,
    )
    .await?;
    preflight_workflow(server, &viewer, "ingest_document", workflow_id).await?;
    // Warn-only, from the payload, before the walk detaches (backlog 72850d43).
    let atomicity = extraction_atomicity(&extraction);
    // `wait` defaults to TRUE (backlog 81d8afe0): a detached walk's failure
    // reaches only the server log, so the queued answer is the explicit
    // `wait: false` opt-in, never what a caller gets by naming nothing.
    if params.wait.unwrap_or(true) {
        return ingest_in_request(
            server,
            &viewer,
            &extraction,
            auth,
            &doi,
            choice,
            workflow_id,
            strict,
        )
        .await
        .map(|r| with_atomicity(r, atomicity));
    }
    // Nothing is written before the walk (backlog b995f117): the walk writes the
    // `papers` row on its own transaction, under the id announced here.
    let paper_id = paper.id;
    // A CLONE of the parent, not a fresh `new_shared`: it must carry the
    // parent's `agent_db_id` cache, `ScopedPool` and `privileged_pool` — the
    // exact state the preflight above was run against.
    //
    // The cache is the load-bearing part. A fresh server has an EMPTY
    // `agent_db_id`, so the task's `agent_id()` re-ran PR-09's
    // `ensure_personal_group` on the unstamped pool — the reviving `ON
    // CONFLICT` — once per ingest rather than once per process. MEASURED by
    // review (SQL trace of the detached task): agents lookup ->
    // `epigraph_ensure_personal_group` -> the revoked personal membership is
    // live again -> `INSERT INTO claims`.
    let bg = server.clone();
    let doi_log = doi.clone();
    // Owned, for the same `'static` reason as the viewer: the detached walk
    // authors as the request's principal (batch H-b, D1), so it needs the
    // request's token, not a borrow of it.
    let auth = auth.cloned();
    // Tracked, so a stdio process waits for the walk before it exits
    // (`crate::background`, backlog b928ccc1).
    server.background.spawn(async move {
        if let Err(e) = crate::errors::with_correlation_id(
            "ingest_document",
            ingest_document_walk(
                &bg,
                &viewer,
                &extraction,
                auth.as_ref(),
                choice,
                Some(paper_id),
                workflow_id,
                strict,
            ),
        )
        .await
        {
            tracing::error!(
                target: "tenancy.scoped_write",
                doi = doi_log,
                "background ingest_document failed and wrote NOTHING, its papers row \
                 included (the walk is one transaction): {e:?}"
            );
        }
    });
    success_json(&queued_response(
        &doi,
        paper.title.as_deref().unwrap_or(&title),
        paper_id,
        atomicity,
        &copies,
    ))
}

/// Inline (typed-param) counterpart to [`ingest_document`]. Takes a
/// `DocumentExtraction` directly instead of a file path and routes it through
/// the same [`do_ingest_document`] core, so an MCP client can produce the
/// hierarchy in-band — without first writing a file it then can't reference.
/// Identical graph result and idempotency gate as the file-path path.
pub async fn ingest_document_inline(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: IngestDocumentInlineParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    // Defaults to TRUE, as in `ingest_document` above (backlog 81d8afe0).
    let wait = params.wait.unwrap_or(true);
    let strict = params.refuse_other_scope_copy.unwrap_or(false);
    let choice = parse_ingest_visibility(params.visibility.as_deref(), params.group_id.as_deref())?;
    let workflow_id = parse_ingest_workflow(params.workflow_id.as_deref())?;
    let extraction = params.extraction;
    let doi = resolve_doi(&extraction);
    let title = extraction.source.title.clone();
    // Before any write, for the reason given in `ingest_document` above.
    ingest_claim_labels(&extraction, &doi)?;
    refuse_lineage_relationships(&extraction)?;
    refuse_corroborated_relationships(&extraction)?;
    refuse_unresolved_relationship_paths(&extraction, IngestLevels::Full)?;
    refuse_bad_author_ids(&extraction)?;
    refuse_out_of_range_confidences(&extraction)?;

    // Same detached-task ownership requirement, the same refusals (an elevated
    // request first, before the detach downgrades it) and the same
    // before-any-DB-write placement as `ingest_document` above.
    crate::write_identity::refuse_elevated(viewer)?;
    let viewer = viewer.detach_scoped().ok_or_else(|| {
        McpError::invalid_request(
            "ingest_document_inline requires the caller's own read authority",
            None,
        )
    })?;

    let (paper, copies) = preflight_write_authority(
        server,
        &viewer,
        "ingest_document_inline",
        auth,
        &extraction.source,
        &doi,
        choice,
        strict,
    )
    .await?;
    preflight_workflow(server, &viewer, "ingest_document_inline", workflow_id).await?;
    // Warn-only, from the payload, before the walk detaches (backlog 72850d43).
    let atomicity = extraction_atomicity(&extraction);
    if wait {
        return ingest_in_request(
            server,
            &viewer,
            &extraction,
            auth,
            &doi,
            choice,
            workflow_id,
            strict,
        )
        .await
        .map(|r| with_atomicity(r, atomicity));
    }
    // Nothing is written before the walk; see `ingest_document` above.
    let paper_id = paper.id;
    // A clone of the parent, sharing its `agent_db_id` cache; see
    // `ingest_document` above for why a fresh `new_shared` revived revoked
    // memberships.
    let bg = server.clone();
    let doi_log = doi.clone();
    // Owned, for the same `'static` reason as the viewer: the detached walk
    // authors as the request's principal (batch H-b, D1), so it needs the
    // request's token, not a borrow of it.
    let auth = auth.cloned();
    // Tracked, so a stdio process waits for the walk before it exits
    // (`crate::background`, backlog b928ccc1).
    server.background.spawn(async move {
        if let Err(e) = crate::errors::with_correlation_id(
            "ingest_document",
            ingest_document_walk(
                &bg,
                &viewer,
                &extraction,
                auth.as_ref(),
                choice,
                Some(paper_id),
                workflow_id,
                strict,
            ),
        )
        .await
        {
            tracing::error!(
                target: "tenancy.scoped_write",
                doi = doi_log,
                "background ingest_document_inline failed and wrote NOTHING, its papers row \
                 included (the walk is one transaction): {e:?}"
            );
        }
    });
    success_json(&queued_response(
        &doi,
        paper.title.as_deref().unwrap_or(&title),
        paper_id,
        atomicity,
        &copies,
    ))
}

/// The `wait: true` arm of the two document ingest handlers, which is their
/// DEFAULT (backlog 81d8afe0): run the walk IN the request and hand its
/// result, or its error, to the caller. Only an explicit `wait: false`
/// detaches it.
///
/// Detached, a walk that fails past [`preflight_write_authority`] (a constraint
/// on one of the document's rows, a refused trace, a malformed axis) reaches
/// only the server log, and the caller, already told `queued`, can infer it
/// only from `query_paper`'s claim_count staying 0 (backlog b1924b39). Waiting
/// is what `ingest_document_spine` already does.
///
/// Called AFTER the same `refuse_elevated` / `detach_scoped` / preflight the
/// detached arm runs, so both modes author under exactly the same authority.
/// `do_ingest_document` gets-or-creates the `papers` row on the walk's own
/// transaction, after its verbatim and axis guards, so a walk that fails at
/// any point leaves no `papers` row, and the error says so.
#[allow(clippy::too_many_arguments)]
async fn ingest_in_request(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    extraction: &DocumentExtraction,
    auth: Option<&epigraph_auth::AuthContext>,
    doi: &str,
    choice: epigraph_core::VisibilityChoice,
    workflow_id: Option<Uuid>,
    strict: bool,
) -> Result<CallToolResult, McpError> {
    crate::errors::with_correlation_id(
        "ingest_document",
        ingest_document_walk(
            server,
            viewer,
            extraction,
            auth,
            choice,
            None,
            workflow_id,
            strict,
        ),
    )
    .await
    .map_err(|e| McpError {
        code: e.code,
        message: std::borrow::Cow::from(format!(
            "{}. The ingest walk is one transaction, so no papers row, claims or edges \
                 were written for document_key {doi:?}. Fix the cause and retry: a retry is \
                 safe and converges on existing nodes.",
            e.message
        )),
        data: e.data,
    })
}

/// Shared response body for the two queued ingest entry points.
/// Examples [`extraction_atomicity`] lists; the counts cover every atom.
const ATOMICITY_EXAMPLES: usize = 10;
/// Characters of an example atom's text the warning quotes.
const ATOMICITY_EXAMPLE_CHARS: usize = 200;

/// The warn-only atomicity gate at document ingest (backlog `72850d43`):
/// every `sections[].paragraphs[].atoms[]` entry is run through
/// `epigraph_core::atomicity::conjunct_screen`, and the ones that screen
/// compound are reported. `None` when none does. Paragraph text is not
/// screened: a paragraph is compound by design, its atoms are not.
///
/// Computed from the payload before the walk detaches, so the queued
/// response carries it too; nothing is refused on it.
fn extraction_atomicity(extraction: &DocumentExtraction) -> Option<serde_json::Value> {
    let mut screened = 0usize;
    let mut compound = 0usize;
    let mut examples = Vec::new();
    for (si, section) in extraction.sections.iter().enumerate() {
        for (pi, paragraph) in section.paragraphs.iter().enumerate() {
            for (ai, atom) in paragraph.atoms.iter().enumerate() {
                screened += 1;
                let screen = epigraph_core::atomicity::conjunct_screen(atom);
                if !screen.is_compound() {
                    continue;
                }
                compound += 1;
                if examples.len() < ATOMICITY_EXAMPLES {
                    examples.push(serde_json::json!({
                        "section": si,
                        "paragraph": pi,
                        "atom": ai,
                        "sentences": screen.sentences,
                        "clause_joins": screen.clause_joins,
                        "quantities": screen.quantities,
                        "conjunct_count": screen.conjunct_count,
                        "text": atom.chars().take(ATOMICITY_EXAMPLE_CHARS).collect::<String>(),
                    }));
                }
            }
        }
    }
    (compound > 0).then(|| {
        serde_json::json!({
            "atoms_screened": screened,
            "compound_atoms": compound,
            "examples": examples,
            "note": "These atoms appear to assert several independent things (conjunct_count \
                     >= 2). The ingest proceeds exactly as it would without this warning; \
                     nothing is refused. Split them \
                     in the extraction, or later with decompose_claims --redecompose, so a \
                     dispute can target the one assertion it disputes.",
        })
    })
}

/// `result` with `atomicity` added to its JSON body under `"atomicity"`.
/// A body that is not one JSON object is returned unchanged.
fn with_atomicity(
    mut result: CallToolResult,
    atomicity: Option<serde_json::Value>,
) -> CallToolResult {
    let Some(atomicity) = atomicity else {
        return result;
    };
    let body = result
        .content
        .first()
        .and_then(|c| c.as_text())
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t.text).ok());
    if let Some(serde_json::Value::Object(mut map)) = body {
        map.insert("atomicity".to_string(), atomicity);
        if let Ok(text) = serde_json::to_string_pretty(&serde_json::Value::Object(map)) {
            result.content[0] = ContentBlock::text(text);
        }
    }
    result
}

fn queued_response(
    doi: &str,
    title: &str,
    paper_id: Uuid,
    atomicity: Option<serde_json::Value>,
    copies: &[DocumentCopy],
) -> serde_json::Value {
    let mut note = String::from(
        "wait=false: DB writes are running as a detached background task, as ONE transaction \
         that also writes the papers row: for a new document, query_paper(`document_key`) finds \
         nothing until the walk commits, and a document that never appears means the walk \
         failed (see the server log); resubmit with wait omitted (it defaults to true) to see \
         the error. Confirm the writes \
         landed by query_paper's claim_count rising, not with check_already_ingested, which is \
         already true after ingest_document_spine or any earlier ingest of this document. \
         `title` is the title the papers row holds, which an earlier ingest may have set.",
    );
    if is_synthetic_key(doi) {
        note.push_str(
            " This document has no DOI, so `document_key` was SYNTHESIZED from its identity \
             — it is the key to poll and label with, not a real DOI. Set source.external_id \
             to pin the key to your own run id so re-ingests converge on this same node.",
        );
    }
    let mut body = serde_json::json!({
        "status": "queued",
        // `paper_id` is the addressable node; `document_key` is what `papers.doi`,
        // the `doi:<key>` claim label, and check_already_ingested are keyed on.
        "paper_id": paper_id,
        "document_key": doi,
        "synthesized_key": is_synthetic_key(doi),
        // Retained under its original name for callers that already read it.
        "doi": doi,
        "title": title,
        "note": note,
    });
    if let (Some(a), Some(map)) = (atomicity, body.as_object_mut()) {
        map.insert("atomicity".to_string(), a);
    }
    if let (Some(warning), Some(map)) =
        (other_scope_copy_warning(doi, copies), body.as_object_mut())
    {
        map.insert("other_scope_copies".to_string(), serde_json::json!(copies));
        map.insert("other_scope_warning".to_string(), warning.into());
    }
    body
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
/// on (document title, structural path, text), so re-ingesting the SAME
/// document reuses them; a DIFFERENT document that happens to share a heading
/// or a boilerplate paragraph gets its own nodes.
pub async fn ingest_document_spine(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: IngestDocumentSpineParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    let choice = parse_ingest_visibility(params.visibility.as_deref(), params.group_id.as_deref())?;
    let workflow_id = parse_ingest_workflow(params.workflow_id.as_deref())?;
    crate::errors::with_correlation_id(
        "ingest_document_spine",
        spine_walk(
            server,
            viewer,
            &params.extraction,
            auth,
            choice,
            workflow_id,
            params.refuse_other_scope_copy.unwrap_or(false),
        ),
    )
    .await
}

/// Parse an ingest's optional `workflow_id` (backlog b7354adc): the
/// `workflows` row the ingest follows, recorded on the paper's ingest entry.
/// Whether the caller may read it is checked on a connection
/// ([`preflight_workflow`], and again in the walk).
fn parse_ingest_workflow(workflow_id: Option<&str>) -> Result<Option<Uuid>, McpError> {
    workflow_id
        .map(|w| {
            Uuid::parse_str(w.trim())
                .map_err(|_| invalid_params(format!("workflow_id {w:?} is not a UUID")))
        })
        .transpose()
}

/// Refuse, before anything is written or detached, a `workflow_id` the
/// caller may not read, on the caller's own stamped read: the ingest is
/// authored by the request's principal, so its reads are the caller's. The
/// walk checks again on its own transaction, and migration 366's recorder a
/// third time.
async fn preflight_workflow(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    tool_name: &'static str,
    workflow_id: Option<Uuid>,
) -> Result<(), McpError> {
    let Some(workflow_id) = workflow_id else {
        return Ok(());
    };
    let mut read = server.read_as(viewer, tool_name).await?;
    let readable = epigraph_db::WorkflowRepository::readable_ids(&mut read, viewer, &[workflow_id])
        .await
        .map_err(internal_error)?;
    if readable.contains(&workflow_id) {
        Ok(())
    } else {
        Err(unreadable_workflow(workflow_id))
    }
}

/// Parse an ingest's `visibility` / `group_id` (docs/tenancy/claim-visibility-controls.md).
fn parse_ingest_visibility(
    visibility: Option<&str>,
    group_id: Option<&str>,
) -> Result<epigraph_core::VisibilityChoice, McpError> {
    epigraph_core::VisibilityChoice::parse_str(visibility, group_id).map_err(invalid_params)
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

use epigraph_service::ingest::{is_synthetic_key, resolve_doi, IngestLevels};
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

/// The handlers' walk ([`epigraph_service::ingest::ingest_document_walk`]),
/// as the tool's answer.
#[allow(clippy::too_many_arguments)]
async fn ingest_document_walk(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    extraction: &DocumentExtraction,
    auth: Option<&epigraph_auth::AuthContext>,
    choice: epigraph_core::VisibilityChoice,
    group_copy_id: Option<Uuid>,
    workflow_id: Option<Uuid>,
    strict: bool,
) -> Result<CallToolResult, McpError> {
    let response = epigraph_service::ingest::ingest_document_walk(
        server,
        viewer,
        extraction,
        auth,
        choice,
        group_copy_id,
        workflow_id,
        strict,
    )
    .await
    .map_err(from_service)?;
    success_json(&response)
}

/// The spine handler's walk ([`epigraph_service::ingest::spine_walk`]), as
/// the tool's answer.
async fn spine_walk(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    extraction: &DocumentExtraction,
    auth: Option<&epigraph_auth::AuthContext>,
    choice: epigraph_core::VisibilityChoice,
    workflow_id: Option<Uuid>,
    strict: bool,
) -> Result<CallToolResult, McpError> {
    let response = epigraph_service::ingest::spine_walk(
        server,
        viewer,
        extraction,
        auth,
        choice,
        workflow_id,
        strict,
    )
    .await
    .map_err(from_service)?;
    success_json(&response)
}

/// [`epigraph_service::ingest::preflight_write_authority`], refusing as the
/// tool does.
#[allow(clippy::too_many_arguments)]
async fn preflight_write_authority(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    tool_name: &'static str,
    auth: Option<&epigraph_auth::AuthContext>,
    source: &epigraph_ingest::document::schema::DocumentSource,
    doi: &str,
    choice: epigraph_core::VisibilityChoice,
    strict: bool,
) -> Result<(epigraph_db::repos::paper::PlannedPaper, Vec<DocumentCopy>), McpError> {
    epigraph_service::ingest::preflight_write_authority(
        server, viewer, tool_name, auth, source, doi, choice, strict,
    )
    .await
    .map_err(from_service)
}

fn ingest_claim_labels(
    extraction: &DocumentExtraction,
    doi: &str,
) -> Result<Vec<String>, McpError> {
    epigraph_service::ingest::ingest_claim_labels(extraction, doi).map_err(from_service)
}

fn refuse_lineage_relationships(extraction: &DocumentExtraction) -> Result<(), McpError> {
    epigraph_service::ingest::refuse_lineage_relationships(extraction).map_err(from_service)
}

fn refuse_corroborated_relationships(extraction: &DocumentExtraction) -> Result<(), McpError> {
    epigraph_service::ingest::refuse_corroborated_relationships(extraction).map_err(from_service)
}

fn refuse_unresolved_relationship_paths(
    extraction: &DocumentExtraction,
    levels: IngestLevels,
) -> Result<(), McpError> {
    epigraph_service::ingest::refuse_unresolved_relationship_paths(extraction, levels)
        .map_err(from_service)
}

fn refuse_bad_author_ids(extraction: &DocumentExtraction) -> Result<(), McpError> {
    epigraph_service::ingest::refuse_bad_author_ids(extraction).map_err(from_service)
}

fn refuse_out_of_range_confidences(extraction: &DocumentExtraction) -> Result<(), McpError> {
    epigraph_service::ingest::refuse_out_of_range_confidences(extraction).map_err(from_service)
}

fn unreadable_workflow(workflow_id: Uuid) -> McpError {
    from_service(epigraph_service::ingest::unreadable_workflow(workflow_id))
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

    // --- the warn-only atomicity gate at ingest (backlog 72850d43) ---

    fn extraction_with_atoms(atoms: &[&[&str]]) -> DocumentExtraction {
        serde_json::from_value(serde_json::json!({
            "source": {"title": "b42 atomicity"},
            "sections": [{
                "title": "s",
                "paragraphs": atoms.iter().map(|a| serde_json::json!({
                    // Compound by design: the paragraph is never screened.
                    "text": "One. Two. Three; four.",
                    "atoms": a,
                })).collect::<Vec<_>>(),
            }],
        }))
        .expect("extraction")
    }

    #[test]
    fn ingest_atomicity_reports_only_compound_atoms() {
        let none = extraction_with_atoms(&[&["The pump failed.", "The backup took over."]]);
        assert!(
            extraction_atomicity(&none).is_none(),
            "atomic atoms: no field"
        );

        let mixed = extraction_with_atoms(&[
            &["The pump failed."],
            &[
                "The pump failed, but the backup took over.",
                "The alarm rang.",
            ],
        ]);
        let a = extraction_atomicity(&mixed).expect("a compound atom is reported");
        assert_eq!(a["atoms_screened"], 3);
        assert_eq!(a["compound_atoms"], 1);
        let ex = &a["examples"][0];
        assert_eq!(
            (
                ex["section"].clone(),
                ex["paragraph"].clone(),
                ex["atom"].clone()
            ),
            (0.into(), 1.into(), 0.into())
        );
        assert_eq!(ex["conjunct_count"], 2);
    }

    #[test]
    fn ingest_atomicity_is_added_to_the_response_body() {
        let body = queued_response(
            "10.1/b42",
            "t",
            Uuid::nil(),
            Some(serde_json::json!({"compound_atoms": 1})),
            &[],
        );
        assert_eq!(body["atomicity"]["compound_atoms"], 1);
        assert_eq!(body["status"], "queued");
        assert!(queued_response("10.1/b42", "t", Uuid::nil(), None, &[])
            .get("atomicity")
            .is_none());

        let result = CallToolResult::success(vec![ContentBlock::text(r#"{"status":"ok"}"#)]);
        let out = with_atomicity(result, Some(serde_json::json!({"compound_atoms": 2})));
        let text = out.content[0].as_text().unwrap().text.clone();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["status"], "ok");
        assert_eq!(v["atomicity"]["compound_atoms"], 2);
    }
}
