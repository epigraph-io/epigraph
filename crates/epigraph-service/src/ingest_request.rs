//! One document-ingest REQUEST, from its parameters to its answer (backlog
//! fff61b9e): the validation, the preflight and the two ways of running the
//! walk (waited for, or detached) that the MCP tools `ingest_document`,
//! `ingest_document_inline` and `ingest_document_spine` and the HTTP twins of
//! the last two (`epigraph-api`'s `routes::mcp_write_twins`) all run.
//!
//! It moved here from the MCP crate's `tools::ingestion`, where the file-path
//! and the inline handler each held a copy. The parameter types moved with it
//! from the MCP crate's `types`, which re-exports them: both front ends
//! deserialize the SAME type, so a field cannot exist on one surface only.
//!
//! What stays in a front end is what its transport owns: reading
//! `ingest_document`'s file, the scope check, and turning a [`ServiceError`]
//! into its own error (the MCP server also stamps a correlation id on one).

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};
use uuid::Uuid;

use epigraph_ingest::document::schema::DocumentExtraction;

use super::walk::{
    ingest_claim_labels, ingest_document_walk, is_synthetic_key, preflight_write_authority,
    refuse_bad_author_ids, refuse_corroborated_relationships, refuse_lineage_relationships,
    refuse_out_of_range_confidences, refuse_unresolved_relationship_paths,
    refuse_wrong_typed_relationships, resolve_doi, spine_walk, unreadable_workflow,
    IngestDocumentResponse, IngestDocumentSpineResponse, IngestHost, IngestLevels,
};
use super::{other_scope_copy_warning, DocumentCopy};
use crate::errors::{internal_error, invalid_params, ServiceError};

// Defensive, as `deserialize_document_source` is: some MCP clients send an
// object-typed argument as a JSON-encoded string.
fn deserialize_document_extraction<'de, D>(d: D) -> Result<DocumentExtraction, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Either {
        Object(Box<DocumentExtraction>),
        Str(String),
    }

    match Either::deserialize(d)? {
        Either::Object(e) => Ok(*e),
        Either::Str(s) => serde_json::from_str(&s).map_err(serde::de::Error::custom),
    }
}

/// Inline counterpart to the MCP crate's `IngestDocumentParams`. Where `ingest_document`
/// takes a `file_path` to an opaque JSON file, this carries the typed
/// `DocumentExtraction` directly, so the full hierarchical shape is
/// self-documenting in the tool schema — the fix for MCP-only agents that
/// cannot write a file first and otherwise have to guess the JSON shape.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct IngestDocumentInlineParams {
    #[schemars(
        description = "Hierarchical document extraction passed inline (no file): source (title, doi/uri, source_type, authors, journal, year, metadata), thesis, thesis_derivation, sections (each with a title + optional heading_span {start,end} and paragraphs, where each paragraph has text (verbatim source), optional span {start,end}, atoms, generality, confidence, methodology, evidence_type), relationships, an optional top-level source_text, and an optional top-level `labels` array of caller labels (e.g. a stage tag) applied to every claim the ingest writes or resolves to, in addition to the writer's own `doi:<document key>` label (a claim another agent authored that the ingest converges onto gets the doi: label only). When source_text is present the writer re-runs the verbatim guard, re-verifying each paragraph's text against its span; when it is absent — the case for AUTHORED records (an ELN entry, run summary, or anything with no external source to quote) — the guard is skipped and each paragraph's text is trusted as-is, so this is a supported SINGLE-CALL path with no `structure_source` / `ingest_document_spine` prerequisite. Lands the same graph as `ingest_document` — paper node, claims at every level down to atoms, decomposes_to / section_follows / supports edges, evidence, traces, embeddings, and CDST mass functions for atoms. Idempotent per document: structural nodes (thesis/section/paragraph) are keyed on (document title, structural path, text) and atoms on content hash, so re-ingesting an abstract then the full paper is safe — existing nodes are reused and only new content is written. Structural nodes are NOT shared between documents; atoms still converge across documents by design."
    )]
    #[serde(deserialize_with = "deserialize_document_extraction")]
    pub extraction: DocumentExtraction,
    /// Synchronous by default (backlog 81d8afe0): `None`/`true` waits for the
    /// walk; `false` is the explicit fire-and-forget opt-in.
    #[schemars(
        description = "Optional, default true: the call waits for the all-or-nothing walk and returns its result (claims_ingested, claims_skipped_dedup, relationships_created, ...) or its error; a failed walk writes nothing, the papers row included, so retrying is safe; a dropped or timed-out connection is not a failed walk (it may still commit), so check query_paper before treating it as one. false = fire-and-forget: returns {status: 'queued', paper_id, document_key} and a failed walk reaches only the server log."
    )]
    #[serde(default)]
    pub wait: Option<bool>,

    #[schemars(
        description = "Who may read the claim: \"team\" (the default), \"private\" or \"public\". Omitted: PRIVATE if your own default is private (set_default_group private: true), else your default team (set_default_group) while you may still write it, else your human operator's default (private, or its team on the same condition), else your only team, else PRIVATE with a visibility_note saying why; never public unless you ask for it. \"team\" writes into group_id, or your default team, and needs a live writer or admin membership of that team, yours or your human operator's (a reader membership is refused and nothing is written). \"private\" is readable only by your home group (your personal group, or your operator's). \"public\" is readable by every authenticated agent. A public ingest of a paper whose recorded licence does not permit republishing its text (an unset licence does not) is refused whole with LIC05 and writes nothing, because its paragraph claims carry the paragraphs verbatim: ingest it to a team or private instead, or have an operator record a permitting licence on the paper first (with wait: false the refusal reaches only the server log). Applies to every claim this ingest creates; their evidence, traces and asserts edges inherit it. It also scopes the paper's own record (title, DOI, journal): a team or private ingest writes a paper row only that group reads, so its processed_by stamp and its authored and asserts edges (including onto already-public claims it converges onto) are the group's too, and to anyone outside the group check_already_ingested and query_paper answer as for an unknown document. Another group's private copy of the same document is a separate paper. Still readable by every agent whatever you pass: the author agents themselves (an author's name), and an author's asserts edge onto an already-public claim the ingest converges onto (which ties that name to that claim, though not to the document), so do not ingest a document whose author list is itself confidential. Publicizing or sharing the claims later does not yet widen the paper row. Claims the ingest converges onto (existing atoms) keep their own visibility. If the same content already exists from you with another visibility, the existing claim is returned unchanged and visibility_note says so. publicize_claims (team admins) and share_claims_with_team change it later."
    )]
    #[serde(default)]
    pub visibility: Option<String>,

    #[schemars(
        description = "Team group UUID for visibility \"team\" (naming it implies \"team\" when visibility is omitted). Refused beside \"private\" or \"public\"."
    )]
    #[serde(default)]
    pub group_id: Option<String>,

    #[schemars(
        description = "Optional: the ingest workflow this ingest follows, as a `workflows` row UUID (what ingest_workflow returns and get_workflow_plan takes). Recorded, with the ingesting agent, the human it is bound to, its prompt snapshot and the time, on the paper's ingest entry (GET /api/v1/papers: `workflow_id`, `derived: false`), shown only to readers who may read that workflow. Only the first ingest of a paper by an agent is recorded. A workflow you cannot read is refused and nothing is written."
    )]
    #[serde(default)]
    pub workflow_id: Option<String>,

    #[schemars(
        description = "Default false. Refuse, writing nothing, an ingest that would create this scope's papers row beside a readable row in another scope; otherwise it proceeds with other_scope_warning."
    )]
    #[serde(default)]
    pub refuse_other_scope_copy: Option<bool>,
}

/// Parameters for the `ingest_document_spine` MCP tool. Phase 1 of the
/// two-phase ingest flow: writes thesis + sections + paragraphs (levels 0–2)
/// and returns which paragraph paths are NEW so the caller can atomize only
/// those before calling `ingest_document_inline` with atoms.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct IngestDocumentSpineParams {
    #[schemars(
        description = "DocumentExtraction whose `atoms` fields are EMPTY (e.g. the output of `structure_source`). Writes thesis + sections + paragraphs into the graph (structural nodes are scoped to this document, not shared with other papers that share a heading); atom fields are ignored. Returns `new_paragraph_paths` — the subset of paragraph paths that are NEW to this ingest. Atomize only those paragraphs, fill their atoms, then call `ingest_document_inline` with the full extraction. Two-phase ingest: spine first → atomize new paragraphs only → inline with atoms. An optional top-level `labels` array of caller labels (e.g. a stage tag) is applied to every node this call writes, in addition to the writer's own `doi:<document key>` label; a node another agent authored gets the doi: label only."
    )]
    #[serde(deserialize_with = "deserialize_document_extraction")]
    pub extraction: DocumentExtraction,

    #[schemars(
        description = "Who may read the claim: \"team\" (the default), \"private\" or \"public\". Omitted: PRIVATE if your own default is private (set_default_group private: true), else your default team (set_default_group) while you may still write it, else your human operator's default (private, or its team on the same condition), else your only team, else PRIVATE with a visibility_note saying why; never public unless you ask for it. \"team\" writes into group_id, or your default team, and needs a live writer or admin membership of that team, yours or your human operator's (a reader membership is refused and nothing is written). \"private\" is readable only by your home group (your personal group, or your operator's). \"public\" is readable by every authenticated agent. A public ingest of a paper whose recorded licence does not permit republishing its text (an unset licence does not) is refused whole with LIC05 and writes nothing, because its paragraph claims carry the paragraphs verbatim: ingest it to a team or private instead, or have an operator record a permitting licence on the paper first. Applies to every claim this ingest creates; their evidence, traces and asserts edges inherit it. It also scopes the paper's own record (title, DOI, journal): a team or private ingest writes a paper row only that group reads, so its processed_by stamp and its authored and asserts edges (including onto already-public claims it converges onto) are the group's too, and to anyone outside the group check_already_ingested and query_paper answer as for an unknown document. Another group's private copy of the same document is a separate paper. Still readable by every agent whatever you pass: the author agents themselves (an author's name), and an author's asserts edge onto an already-public claim the ingest converges onto (which ties that name to that claim, though not to the document), so do not ingest a document whose author list is itself confidential. Publicizing or sharing the claims later does not yet widen the paper row. Claims the ingest converges onto (existing atoms) keep their own visibility. If the same content already exists from you with another visibility, the existing claim is returned unchanged and visibility_note says so. publicize_claims (team admins) and share_claims_with_team change it later."
    )]
    #[serde(default)]
    pub visibility: Option<String>,

    #[schemars(
        description = "Team group UUID for visibility \"team\" (naming it implies \"team\" when visibility is omitted). Refused beside \"private\" or \"public\"."
    )]
    #[serde(default)]
    pub group_id: Option<String>,

    #[schemars(
        description = "Optional: the ingest workflow this ingest follows, as a `workflows` row UUID (what ingest_workflow returns and get_workflow_plan takes). Recorded, with the ingesting agent, the human it is bound to, its prompt snapshot and the time, on the paper's ingest entry (GET /api/v1/papers: `workflow_id`, `derived: false`), shown only to readers who may read that workflow. Only the first ingest of a paper by an agent is recorded. A workflow you cannot read is refused and nothing is written."
    )]
    #[serde(default)]
    pub workflow_id: Option<String>,

    #[schemars(
        description = "Default false. Refuse, writing nothing, an ingest that would create this scope's papers row beside a readable row in another scope; otherwise it proceeds with other_scope_warning."
    )]
    #[serde(default)]
    pub refuse_other_scope_copy: Option<bool>,
}

/// The parameters of a document ingest beside the document itself: the ones
/// `ingest_document` and `ingest_document_inline` share.
#[derive(Debug, Default)]
pub struct IngestOptions {
    /// `None`/`true` waits for the walk; `false` detaches it.
    pub wait: Option<bool>,
    /// `"team"`, `"private"` or `"public"`; the resolver's default when unset.
    pub visibility: Option<String>,
    /// The team of a `"team"` ingest.
    pub group_id: Option<String>,
    /// The `workflows` row the ingest follows.
    pub workflow_id: Option<String>,
    /// Refuse an ingest that would create a second scope's papers row.
    pub refuse_other_scope_copy: Option<bool>,
}

impl IngestDocumentInlineParams {
    /// The document, and everything else.
    #[must_use]
    pub fn into_parts(self) -> (DocumentExtraction, IngestOptions) {
        (
            self.extraction,
            IngestOptions {
                wait: self.wait,
                visibility: self.visibility,
                group_id: self.group_id,
                workflow_id: self.workflow_id,
                refuse_other_scope_copy: self.refuse_other_scope_copy,
            },
        )
    }
}

/// The answer of a walk that ran in the request: its report, with the
/// warn-only `atomicity` block when an atom screens compound.
#[derive(Debug, Serialize)]
pub struct WaitedIngest {
    #[serde(flatten)]
    pub report: IngestDocumentResponse,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub atomicity: Option<serde_json::Value>,
}

/// A document ingest that passed every check that can be made before the walk:
/// the payload's own ([`prepare_ingest`] names them) and the caller's write
/// authority. Nothing is written yet; [`Self::run`] or [`Self::queue`] writes.
///
/// It carries no viewer: [`prepare_ingest`] returns the one the walk runs with
/// beside it, so each use names whose read authority it takes.
pub struct PreparedIngest {
    tool: &'static str,
    extraction: DocumentExtraction,
    choice: epigraph_core::VisibilityChoice,
    workflow_id: Option<Uuid>,
    strict: bool,
    wait: bool,
    doi: String,
    paper_id: Uuid,
    stored_title: Option<String>,
    copies: Vec<DocumentCopy>,
    atomicity: Option<serde_json::Value>,
}

/// Validate a document ingest and check that the caller may write it, before
/// anything is written: the one path into [`PreparedIngest`].
///
/// In order: the visibility and workflow parameters, the caller labels, the
/// relationships, the author ids and the confidences (all from the payload);
/// then the refusal of an ELEVATED request, which must come before
/// `detach_scoped` downgrades the viewer and hides that it was elevated; then,
/// on the caller's own stamped connections, the write authority over the
/// group the rows will belong to and the readability of `workflow_id`.
///
/// Every refusal here reaches the caller even when the walk is to be
/// detached; a refusal the walk makes later would reach only the server log.
///
/// The viewer returned beside the request is the caller's own scoped read
/// authority, owned, and nothing wider (`Viewer::detach_scoped`): the one to
/// give [`PreparedIngest::run`] or [`PreparedIngest::queue`].
///
/// # Errors
/// The first check that fails, as the walk's own refusals are classified.
pub async fn prepare_ingest<H: IngestHost>(
    host: &H,
    viewer: &epigraph_db::visibility::Viewer,
    tool: &'static str,
    extraction: DocumentExtraction,
    options: IngestOptions,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<(PreparedIngest, epigraph_db::visibility::Viewer), ServiceError> {
    let strict = options.refuse_other_scope_copy.unwrap_or(false);
    let choice =
        parse_ingest_visibility(options.visibility.as_deref(), options.group_id.as_deref())?;
    let workflow_id = parse_ingest_workflow(options.workflow_id.as_deref())?;
    let doi = resolve_doi(&extraction);
    // The label set is validated before ANY write: the walk may run detached,
    // where a refusal would reach only the server log after the caller was told
    // `queued`. The walk re-derives (and re-checks) the same set.
    ingest_claim_labels(&extraction, &doi)?;
    refuse_lineage_relationships(&extraction)?;
    refuse_corroborated_relationships(&extraction)?;
    refuse_wrong_typed_relationships(&extraction)?;
    refuse_unresolved_relationship_paths(&extraction, IngestLevels::Full)?;
    refuse_bad_author_ids(&extraction)?;
    refuse_out_of_range_confidences(&extraction)?;

    // The walk may be handed to a task DETACHED from this request, so it needs
    // an owned viewer; `Viewer` is not `Clone`, and `detach_scoped` yields the
    // caller's own scoped read authority and nothing wider. It constrains the
    // VIEWER the task holds, not its database reach: the walk's WRITES are
    // authorised by the transaction it stamps from the ingesting agent
    // (`begin_author_stamped_tx`). The refusal arm is not reachable today; it
    // is written as a denial because the state it would represent is a
    // widening, and those fail closed.
    crate::write_identity::refuse_elevated(viewer)?;
    let viewer = viewer.detach_scoped().ok_or_else(|| {
        ServiceError::Denied(format!("{tool} requires the caller's own read authority"))
    })?;

    let (paper, copies) = preflight_write_authority(
        host.ctx(),
        &viewer,
        tool,
        auth,
        &extraction.source,
        &doi,
        choice,
        strict,
    )
    .await?;
    preflight_workflow(host, &viewer, tool, workflow_id).await?;
    // Warn-only, from the payload, before the walk detaches (backlog 72850d43).
    let atomicity = extraction_atomicity(&extraction);
    let prepared = PreparedIngest {
        tool,
        extraction,
        choice,
        workflow_id,
        strict,
        // TRUE by default (backlog 81d8afe0): a detached walk's failure reaches
        // only the server log, so the queued answer is the explicit
        // `wait: false` opt-in, never what a caller gets by naming nothing.
        wait: options.wait.unwrap_or(true),
        doi,
        paper_id: paper.id,
        stored_title: paper.title,
        copies,
        atomicity,
    };
    Ok((prepared, viewer))
}

/// How long a queued walk goes on asking for its share of the lock table while
/// other large ingests run (`ClaimRepository::BULK_SLOT_WAIT` is one try). Its
/// caller was told `queued` and would not see the refusal. Longer than a very
/// large document takes.
const QUEUED_WALK_PATIENCE: std::time::Duration = std::time::Duration::from_secs(30 * 60);

/// How long it pauses between two tries, holding no connection.
const QUEUED_WALK_PAUSE: std::time::Duration = std::time::Duration::from_secs(10);

/// `walk`, run again after `pause` as long as it is refused over a lock
/// ([`ServiceError::is_lock_conflict_refusal`]) or ended to resolve a deadlock
/// ([`ServiceError::is_deadlock`]), until `patience` is over. Any other answer,
/// and the last of these, is returned.
///
/// Safe to repeat: the document walk is one transaction, both answers undo all
/// of it, and after its commit it returns no error. Nothing outside the
/// transaction is done before the commit, and the next run reads everything
/// again.
async fn again_while_refused<T, F>(
    patience: std::time::Duration,
    pause: std::time::Duration,
    mut walk: impl FnMut() -> F,
) -> Result<T, ServiceError>
where
    F: std::future::Future<Output = Result<T, ServiceError>>,
{
    let started = std::time::Instant::now();
    loop {
        match walk().await {
            Err(e)
                if (e.is_lock_conflict_refusal() || e.is_deadlock())
                    && started.elapsed() < patience =>
            {
                tracing::info!(
                    deadlock = e.is_deadlock(),
                    "a queued document ingest gave way to another writer and runs again"
                );
                tokio::time::sleep(pause).await;
            }
            answer => return answer,
        }
    }
}

impl PreparedIngest {
    /// Whether the caller asked to wait for the walk (the default).
    #[must_use]
    pub const fn waits(&self) -> bool {
        self.wait
    }

    /// What a front end adds to the message of an error [`Self::run`]
    /// returned: that nothing was written, and that a retry is safe.
    #[must_use]
    pub fn nothing_written_note(&self) -> String {
        format!(
            "The ingest walk is one transaction, so no papers row, claims or edges \
                 were written for document_key {:?}. Fix the cause and retry: a retry is \
                 safe and converges on existing nodes.",
            self.doi
        )
    }

    /// Run the walk IN the request and return its report. It gets or creates
    /// the `papers` row on its own transaction, after its verbatim and axis
    /// guards, so a walk that fails at any point leaves no `papers` row.
    ///
    /// # Errors
    /// The walk's refusal or failure; nothing was written.
    pub async fn run<H: IngestHost>(
        &self,
        host: &H,
        viewer: &epigraph_db::visibility::Viewer,
        auth: Option<&epigraph_auth::AuthContext>,
    ) -> Result<WaitedIngest, ServiceError> {
        let report = ingest_document_walk(
            host,
            viewer,
            &self.extraction,
            auth,
            self.choice,
            None,
            self.workflow_id,
            self.strict,
        )
        .await?;
        Ok(WaitedIngest {
            report,
            atomicity: self.atomicity.clone(),
        })
    }

    /// Detach the walk and return the `queued` answer. Nothing is written
    /// before the walk (backlog b995f117): it writes the `papers` row on its
    /// own transaction, under the id announced here.
    ///
    /// The task owns a CLONE of the host, not a fresh one: it must carry the
    /// context the preflight ran against (the resolved-agent cell, the
    /// `ScopedPool`, the privileged-pool declaration). With an empty agent
    /// cell the task would resolve the process's agent again, once per ingest.
    /// It is tracked ([`crate::background`]), so a front end that drains its
    /// tasks at shutdown waits for it. One that does not cuts it at exit: before
    /// the walk's commit nothing is written; after it the claims stay and the
    /// belief rows, a second transaction, are lost.
    ///
    /// `held` is dropped when the walk ends, whichever way it ends: a front end
    /// that limits its walks passes the walk's permit, any other `()`.
    pub fn queue<H: IngestHost>(
        self,
        host: &H,
        viewer: epigraph_db::visibility::Viewer,
        auth: Option<&epigraph_auth::AuthContext>,
        held: impl Send + 'static,
    ) -> serde_json::Value {
        use tracing::Instrument;
        let answer = queued_response(
            &self.doi,
            self.stored_title.as_deref(),
            self.paper_id,
            self.atomicity.clone(),
            &self.copies,
        );
        let bg = host.clone();
        // Owned: the detached walk authors as the request's principal (batch
        // H-b, D1), so it needs the request's token, not a borrow of it.
        let auth = auth.cloned();
        let span = tracing::error_span!(
            "ingest_walk",
            operation = "ingest_document",
            correlation_id = %Uuid::new_v4()
        );
        host.ctx().background.spawn(
            async move {
                let _held = held;
                let walk = again_while_refused(QUEUED_WALK_PATIENCE, QUEUED_WALK_PAUSE, || {
                    ingest_document_walk(
                        &bg,
                        &viewer,
                        &self.extraction,
                        auth.as_ref(),
                        self.choice,
                        Some(self.paper_id),
                        self.workflow_id,
                        self.strict,
                    )
                })
                .await;
                if let Err(e) = walk {
                    tracing::error!(
                        target: "tenancy.scoped_write",
                        paper_id = %self.paper_id,
                        tool = self.tool,
                        "background document ingest failed and wrote NOTHING, its papers row \
                         included (the walk is one transaction): {}",
                        e.log_text()
                    );
                }
            }
            .instrument(span),
        );
        answer
    }
}

/// `ingest_document_spine`: thesis, sections and paragraphs (levels 0 to 2) of
/// a document, and which paragraph paths are new. Always waited for; the walk
/// makes the same author and visibility checks itself, first.
///
/// # Errors
/// A malformed parameter, or the walk's refusal or failure; nothing was
/// written.
pub async fn ingest_document_spine_request<H: IngestHost>(
    host: &H,
    viewer: &epigraph_db::visibility::Viewer,
    params: IngestDocumentSpineParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<IngestDocumentSpineResponse, ServiceError> {
    let choice = parse_ingest_visibility(params.visibility.as_deref(), params.group_id.as_deref())?;
    let workflow_id = parse_ingest_workflow(params.workflow_id.as_deref())?;
    spine_walk(
        host,
        viewer,
        &params.extraction,
        auth,
        choice,
        workflow_id,
        params.refuse_other_scope_copy.unwrap_or(false),
    )
    .await
}

/// Parse an ingest's optional `workflow_id` (backlog b7354adc): the
/// `workflows` row the ingest follows, recorded on the paper's ingest entry.
/// Whether the caller may read it is checked on a connection
/// ([`preflight_workflow`], and again in the walk).
fn parse_ingest_workflow(workflow_id: Option<&str>) -> Result<Option<Uuid>, ServiceError> {
    workflow_id
        .map(|w| {
            Uuid::parse_str(w.trim())
                .map_err(|_| invalid_params(format!("workflow_id {w:?} is not a UUID")))
        })
        .transpose()
}

/// Parse an ingest's `visibility` / `group_id`
/// (docs/tenancy/claim-visibility-controls.md).
fn parse_ingest_visibility(
    visibility: Option<&str>,
    group_id: Option<&str>,
) -> Result<epigraph_core::VisibilityChoice, ServiceError> {
    epigraph_core::VisibilityChoice::parse_str(visibility, group_id).map_err(invalid_params)
}

/// Refuse, before anything is written or detached, a `workflow_id` the
/// caller may not read, on the caller's own stamped read: the ingest is
/// authored by the request's principal, so its reads are the caller's. The
/// walk checks again on its own transaction, and migration 366's recorder a
/// third time.
async fn preflight_workflow<H: IngestHost>(
    host: &H,
    viewer: &epigraph_db::visibility::Viewer,
    tool_name: &'static str,
    workflow_id: Option<Uuid>,
) -> Result<(), ServiceError> {
    let Some(workflow_id) = workflow_id else {
        return Ok(());
    };
    let mut read = host.ctx().read_as(viewer, tool_name).await?;
    let readable = epigraph_db::WorkflowRepository::readable_ids(&mut read, viewer, &[workflow_id])
        .await
        .map_err(internal_error)?;
    if readable.contains(&workflow_id) {
        Ok(())
    } else {
        Err(unreadable_workflow(workflow_id))
    }
}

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

/// The answer of a queued (`wait: false`) document ingest.
fn queued_response(
    doi: &str,
    title: Option<&str>,
    paper_id: Uuid,
    atomicity: Option<serde_json::Value>,
    copies: &[DocumentCopy],
) -> serde_json::Value {
    let mut note = String::from(
        "wait=false: DB writes are running as a detached background task, as ONE transaction \
         that also writes the papers row: for a new document, query_paper(`document_key`) (over \
         HTTP, GET /api/v1/papers?doi=`document_key`) finds nothing until the walk commits, and a document that never appears means the walk \
         failed (see the server log); resubmit with wait omitted (it defaults to true) to see \
         the error. Confirm the writes \
         landed by query_paper's claim_count rising, not with check_already_ingested (over HTTP, \
         GET /api/v1/ingest/already-ingested), which is already true after \
         ingest_document_spine (POST /api/v1/ingest/document/spine) or any earlier ingest of this document. \
         `title` is the title the papers row holds, which an earlier ingest may have set, or \
         the one this ingest gives it. An ingest changes no field of a paper that belongs to a \
         group you do not write: `title` is null when such a paper has none, and a \
         `source_digest` it does not record stays unrecorded (query_paper shows it).",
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A database error with this SQLSTATE.
    #[derive(Debug)]
    struct Coded(&'static str);

    impl std::fmt::Display for Coded {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.0)
        }
    }

    impl std::error::Error for Coded {}

    impl sqlx::error::DatabaseError for Coded {
        fn message(&self) -> &str {
            self.0
        }
        fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
            Some(self.0.into())
        }
        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }
        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }
        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }
        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::Other
        }
    }

    fn coded(code: &'static str) -> sqlx::Error {
        sqlx::Error::Database(Box::new(Coded(code)))
    }

    /// A queued walk is run again after the retryable refusal and after a
    /// deadlock, however the error reached it, and only after those, until its
    /// patience ends.
    #[tokio::test]
    async fn a_queued_walk_is_run_again_only_after_a_lock_refusal_or_a_deadlock() {
        use std::time::Duration;
        let busy = || internal_error(epigraph_db::bulk_claims_refusal());
        let tries = &std::cell::Cell::new(0);
        let run = |patience, fail_until: i32, error: fn() -> ServiceError| {
            tries.set(0);
            again_while_refused(patience, Duration::from_millis(1), move || {
                tries.set(tries.get() + 1);
                let done = tries.get() > fail_until;
                async move {
                    if done {
                        Ok(())
                    } else {
                        Err(error())
                    }
                }
            })
        };
        let long = Duration::from_secs(60);
        run(long, 2, busy).await.expect("the third try succeeds");
        assert_eq!(tries.get(), 3);
        for deadlock in [
            (|| internal_error(coded("40P01"))) as fn() -> ServiceError,
            || internal_error(epigraph_db::DbError::from(coded("40P01"))),
            || crate::errors::db_caller_error(epigraph_db::DbError::from(coded("40P01"))),
        ] {
            run(long, 2, deadlock).await.expect("run again");
            assert_eq!(tries.get(), 3);
            run(Duration::ZERO, 2, deadlock)
                .await
                .expect_err("no patience");
            assert_eq!(tries.get(), 1);
        }
        for other in [
            (|| invalid_params("no")) as fn() -> ServiceError,
            || internal_error(coded("40001")),
            || internal_error(epigraph_db::DbError::from(coded("23514"))),
        ] {
            run(long, 2, other)
                .await
                .expect_err("another error ends it");
            assert_eq!(tries.get(), 1);
        }
        let last = run(Duration::ZERO, 2, busy).await.expect_err("no patience");
        assert!(last.is_lock_conflict_refusal());
        assert_eq!(tries.get(), 1);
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
            Some("t"),
            Uuid::nil(),
            Some(serde_json::json!({"compound_atoms": 1})),
            &[],
        );
        assert_eq!(body["atomicity"]["compound_atoms"], 1);
        assert_eq!(body["status"], "queued");
        assert!(
            queued_response("10.1/b42", Some("t"), Uuid::nil(), None, &[])
                .get("atomicity")
                .is_none()
        );
    }
}
