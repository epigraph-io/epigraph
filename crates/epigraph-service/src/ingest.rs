//! The ingest operations the MCP tools `structure_source` and
//! `check_already_ingested` and their HTTP twins (`POST
//! /api/v1/ingest/structure-source` and `GET /api/v1/ingest/already-ingested`,
//! in `epigraph-api`'s `routes::mcp_twins`) both run, with their parameter and
//! response types (backlog 22c9321e). They moved here from the MCP crate's
//! `tools::ingestion` and `types`, which re-export them, so the two surfaces
//! share one implementation and the API reaches it without the MCP crate.
//!
//! The document walk behind `ingest_document`, `ingest_document_inline`, the
//! spine and the operator `ingest-document` CLI moved here too (backlog
//! 15f37caf): `ingest_walk.rs`, with the author resolution it runs in
//! `ingest_authors.rs`. A front end runs it on a [`crate::Ctx`] through an
//! [`IngestHost`]; the MCP crate keeps thin wrappers that answer as tool results.
//! One ingest REQUEST (its parameters, preflight and waited or queued answer)
//! is `ingest_request.rs` (backlog fff61b9e), run by the MCP tools and by
//! `POST /api/v1/ingest/document` and `POST /api/v1/ingest/document/spine`.

use epigraph_db::PaperRepository;
use epigraph_ingest::document::schema::{
    ByteSpan, DocumentExtraction, DocumentSource, Paragraph, Section,
};
use epigraph_ingest::document::structure::{
    parse_structure, slice_segmentation, SourceFormat, StructuredDoc,
};
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};
use uuid::Uuid;

use crate::errors::{db_fault, ServiceError};

#[path = "ingest_author_nodes.rs"]
mod author_nodes;
#[path = "ingest_authors.rs"]
pub(crate) mod authors;
#[path = "ingest_request.rs"]
mod request;
#[path = "ingest_walk.rs"]
mod walk;

pub use author_nodes::GroupAuthor;
pub use request::{
    ingest_document_spine_request, prepare_ingest, IngestDocumentInlineParams,
    IngestDocumentSpineParams, IngestOptions, PreparedIngest, WaitedIngest,
};
pub use walk::{
    do_ingest_document, do_ingest_document_in_workflow, do_ingest_document_reporting,
    do_ingest_document_spine, factor_order, ingest_claim_labels, ingest_document_walk,
    is_synthetic_key, literature_evidence_body, preflight_write_authority, refuse_bad_author_ids,
    refuse_corroborated_relationships, refuse_lineage_relationships,
    refuse_out_of_range_confidences, refuse_unresolved_relationship_paths,
    refuse_wrong_typed_relationships, resolve_doi, spine_walk, stamp_privileged_ingest,
    unreadable_workflow, AuthorCandidate, FactorStep, IngestAuthorReport, IngestDocumentResponse,
    IngestDocumentSpineResponse, IngestHost, IngestLevels, IngestTenancy, RefusedRootAttach,
    RefusedSourceLink, ReplacedAuthor, SourceDigestMismatch, DS_BATCH,
};

// ────────────────────────────────────────────────────────────────────────────
// structure_source: raw markdown/plaintext to a verbatim DocumentExtraction
// ────────────────────────────────────────────────────────────────────────────

// Defensive deserializer for object-typed parameters like `DocumentSource`.
//
// Some MCP clients stringify object-valued arguments (sending the JSON object
// as a JSON-encoded string) when the schema field isn't explicitly typed as
// `"type": "object"`. Accept both shapes so a client bug doesn't make the
// tool uncallable.
fn deserialize_document_source<'de, D>(
    d: D,
) -> Result<epigraph_ingest::document::schema::DocumentSource, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Either {
        Object(epigraph_ingest::document::schema::DocumentSource),
        Str(String),
    }

    match Either::deserialize(d)? {
        Either::Object(src) => Ok(src),
        Either::Str(s) => serde_json::from_str(&s).map_err(serde::de::Error::custom),
    }
}

/// Parameters for the `structure_source` MCP tool. Deterministically slices raw
/// markdown/plaintext (or an agent-supplied messy-input `segmentation`) into a
/// verbatim `DocumentExtraction` — sections + paragraphs as byte-exact source
/// slices, with `atoms` left EMPTY for the agent to fill and resubmit via
/// `ingest_document_inline`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct StructureSourceParams {
    #[schemars(
        description = "Raw source text to structure into a verbatim section/paragraph tree."
    )]
    pub text: String,
    #[schemars(
        description = "Document source metadata (title, doi/uri, source_type, authors, year, …) — same shape as DocumentExtraction.source."
    )]
    #[serde(deserialize_with = "deserialize_document_source")]
    pub source: epigraph_ingest::document::schema::DocumentSource,
    #[schemars(
        description = "Format of `text`: \"markdown\" or \"plaintext\". Determines the deterministic parser."
    )]
    pub format: String,
    #[schemars(
        description = "Optional messy-input boundary segmentation: per-section heading + verbatim paragraph block strings, located in order. When present, overrides deterministic parsing."
    )]
    #[serde(default)]
    pub segmentation: Option<epigraph_ingest::document::structure::SegmentationWire>,
}

/// Map a verbatim [`StructuredDoc`] into a [`DocumentExtraction`] with atoms
/// EMPTY. The agent fills `atoms` per paragraph and resubmits via
/// `ingest_document_inline`. `source_text` + per-node spans are populated so the
/// writer's verbatim guard re-verifies the round-trip.
fn structured_doc_to_extraction(doc: StructuredDoc, source: DocumentSource) -> DocumentExtraction {
    let sections = doc
        .sections
        .into_iter()
        .map(|s| Section {
            title: s
                .heading
                .as_ref()
                .map(|h| h.text.clone())
                .unwrap_or_default(),
            heading_span: s.heading.map(|h| ByteSpan {
                start: h.start,
                end: h.end,
            }),
            // Deterministic structuring cannot infer a labeled axis from raw
            // bytes (issue #222). The agent adds `axis` to the paragraphs (or
            // sections) it wants placed on one before resubmitting via
            // `ingest_document_inline`.
            axis: None,
            paragraphs: s
                .paragraphs
                .into_iter()
                .map(|p| Paragraph {
                    text: p.span.text,
                    span: Some(ByteSpan {
                        start: p.span.start,
                        end: p.span.end,
                    }),
                    atoms: Vec::new(),
                    generality: Vec::new(),
                    confidence: 0.8,
                    methodology: Some("verbatim_structurer".to_string()),
                    evidence_type: None,
                    axis: None,
                    axis_labels: Vec::new(),
                    page: None,
                    instruments_used: Vec::new(),
                    reagents_involved: Vec::new(),
                    conditions: Vec::new(),
                })
                .collect(),
        })
        .collect();
    DocumentExtraction {
        source,
        thesis: None,
        thesis_derivation: Default::default(),
        sections,
        relationships: Vec::new(),
        source_text: Some(doc.source_text),
        labels: Vec::new(),
    }
}

/// The answer `structure_source` gives, as a value: the ONE implementation the
/// MCP tool and its HTTP twin (`POST /api/v1/ingest/structure-source`, in
/// `epigraph-api`'s `routes::mcp_twins`) both run, so the two cannot drift.
///
/// # Errors
/// [`ServiceError::InvalidParams`] for an unknown `format`, or when the segmentation or the
/// deterministic parse fails.
pub fn structure_source_extraction(
    params: StructureSourceParams,
) -> Result<DocumentExtraction, ServiceError> {
    let doc = if let Some(seg) = params.segmentation {
        slice_segmentation(&params.text, &seg.into())
            .map_err(|e| ServiceError::InvalidParams(format!("segmentation failed: {e}")))?
    } else {
        let fmt = match params.format.as_str() {
            "markdown" => SourceFormat::Markdown,
            "plaintext" => SourceFormat::PlainText,
            other => {
                return Err(ServiceError::InvalidParams(format!(
                    "unknown format {other:?}; use markdown|plaintext"
                )))
            }
        };
        parse_structure(&params.text, fmt)
            .map_err(|e| ServiceError::InvalidParams(format!("structuring failed: {e}")))?
    };
    Ok(structured_doc_to_extraction(doc, params.source))
}

// ────────────────────────────────────────────────────────────────────────────
// check_already_ingested: the (document key, pipeline) gate
// ────────────────────────────────────────────────────────────────────────────

/// The base pipeline version stamp the hierarchical document ingest writes on
/// a paper's `processed_by` edge (a chunked ingest appends `:ch{n}` to it),
/// and the family [`check_already_ingested_on`] matches when the caller names
/// no stamp.
pub const PIPELINE_VERSION_BASE: &str = "hierarchical_extraction_v2";

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CheckAlreadyIngestedParams {
    #[schemars(
        description = "Document identity key to check: a real DOI, or the `document_key` \
                       an ingest call returned for a document with no DOI (a \
                       `urn:epigraph:doc:*` key). Placeholders like \"unknown\" are \
                       rejected — they are not an identity."
    )]
    pub doi: String,
    #[schemars(
        description = "Pipeline version stamp, matched EXACTLY when given (e.g. \
                       'hierarchical_extraction_v2:ch3' to check one chapter of a chunked ingest; \
                       each chunk writes its own stamp). Omit to match the current hierarchical \
                       extraction pipeline's whole family: the whole-document stamp \
                       'hierarchical_extraction_v2' AND every per-chapter \
                       'hierarchical_extraction_v2:ch{n}' stamp. A default-mode \
                       already_ingested=true means AT LEAST ONE stamp in the family exists, not \
                       that every chapter landed; matched_pipeline_versions lists which were \
                       found."
    )]
    pub pipeline_version: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CheckAlreadyIngestedResponse {
    pub already_ingested: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paper_id: Option<String>,
    pub doi: String,
    /// The stamp requested, or the base stamp when the caller omitted it.
    pub pipeline_version: String,
    /// The `processed_by` stamps actually found: the one exact stamp for an
    /// explicit `pipeline_version`, or every stamp in the base family
    /// (`base` and `base:ch{n}`, sorted) when it was omitted. Empty when not
    /// ingested (backlog 02653c4a). Each chunk of a chunked ingest writes its
    /// own stamp, so in default mode this is the list of chunks that landed,
    /// and `already_ingested` is `true` as soon as it holds ONE entry. A
    /// document chunk-ingested by an older server may list only its first
    /// chunk.
    pub matched_pipeline_versions: Vec<String>,
}

/// The exact-stamp gate on `conn`, a read the caller already holds, stamped
/// from `viewer`: `Some(paper_id)` iff a paper of `doi` the viewer can read
/// has a `processed_by` edge the viewer can read whose `properties.pipeline`
/// is `pipeline_version`. The MCP crate's `paper_already_ingested` and the
/// exact-stamp arm of [`check_already_ingested_on`] (and so of its HTTP twin)
/// run it. The caller commits.
///
/// # Errors
/// [`ServiceError::Fault`] when a read fails.
pub async fn paper_already_ingested_on(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    doi: &str,
    pipeline_version: &str,
) -> Result<Option<Uuid>, ServiceError> {
    let papers = PaperRepository::visible_by_document_key(&mut *conn, viewer, doi)
        .await
        .map_err(db_fault)?;
    for p in papers {
        if PaperRepository::has_processed_by_edge(&mut *conn, viewer, p.id, pipeline_version)
            .await
            .map_err(db_fault)?
        {
            return Ok(Some(p.id));
        }
    }
    Ok(None)
}

// ────────────────────────────────────────────────────────────────────────────
// Copies of one document in several scopes (backlog 1b1e16a5)
// ────────────────────────────────────────────────────────────────────────────

/// One readable `papers` row of a document: its id and the scope it was
/// written in (`public` or `group`). Never the owning group's id: a caller
/// may read a group's row without being told which group holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct DocumentCopy {
    pub paper_id: String,
    pub visibility: String,
}

impl From<epigraph_db::repos::paper::PaperCopy> for DocumentCopy {
    fn from(c: epigraph_db::repos::paper::PaperCopy) -> Self {
        Self {
            paper_id: c.id.to_string(),
            visibility: c.visibility,
        }
    }
}

/// Every row of `doi` that `viewer` reads on `conn`, except `own` (the row of
/// the ingest's declared scope, `None` when that scope has none yet): the
/// copies an ingest into its own scope does NOT write to. Read as the caller
/// (the viewer's predicate and `conn`'s row security), so a copy the caller
/// cannot read is never reported.
///
/// # Errors
/// [`ServiceError::Fault`] when the read fails.
pub async fn other_scope_copies_on(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    doi: &str,
    own: Option<Uuid>,
) -> Result<Vec<DocumentCopy>, ServiceError> {
    Ok(
        PaperRepository::visible_copies_by_document_key(conn, viewer, doi)
            .await
            .map_err(db_fault)?
            .into_iter()
            .filter(|c| Some(c.id) != own)
            .map(DocumentCopy::from)
            .collect(),
    )
}

/// The warning an ingest answers when `copies` (from
/// [`other_scope_copies_on`]) is not empty: the document now has a row in
/// the ingest's scope AND readable rows elsewhere, and a reader of the key
/// may be shown either.
#[must_use]
pub fn other_scope_copy_warning(doi: &str, copies: &[DocumentCopy]) -> Option<String> {
    let first = copies.first()?;
    Some(format!(
        "document_key {doi:?} also has {n} readable papers row(s) in another scope (first: \
         paper_id {id}, visibility {vis}; all in other_scope_copies). This ingest wrote its \
         own scope's row, not those. To add to an existing copy, ingest with its scope; \
         query_paper lists every copy.",
        n = copies.len(),
        id = first.paper_id,
        vis = first.visibility,
    ))
}

/// The opt-in strict mode (`refuse_other_scope_copy`): refuse, before any
/// write, an ingest that would CREATE its scope's row of `doi` while `copies`
/// lists a readable row elsewhere. A re-ingest into the scope's existing row
/// (`creating` false) is never refused; it only warns.
///
/// # Errors
/// [`ServiceError::InvalidParams`] naming the first other copy.
pub fn refuse_other_scope_copy(
    doi: &str,
    copies: &[DocumentCopy],
    creating: bool,
) -> Result<(), ServiceError> {
    match copies.first() {
        Some(first) if creating => Err(ServiceError::InvalidParams(format!(
            "refuse_other_scope_copy: document_key {doi:?} already has a readable papers row \
             in another scope (paper_id {id}, visibility {vis}), and this ingest would create \
             a second row in its own scope. Nothing was written. Ingest with that row's \
             visibility, or omit refuse_other_scope_copy to create the copy.",
            id = first.paper_id,
            vis = first.visibility,
        ))),
        _ => Ok(()),
    }
}

/// A placeholder is not an identity. Answering the gate for `doi: "unknown"`
/// used to report on whatever shared bucket every DOI-less document had
/// collapsed into (issue #356); fail loudly and point at the real key instead.
///
/// # Errors
/// [`ServiceError::InvalidParams`] when `doi` is a placeholder.
pub fn refuse_placeholder_document_key(doi: &str) -> Result<(), ServiceError> {
    if epigraph_db::repos::paper::is_placeholder_document_key(doi) {
        return Err(ServiceError::InvalidParams(format!(
            "{doi:?} is a placeholder, not a document identity. Documents with no DOI are keyed \
             on a synthesized `urn:epigraph:doc:*` key — pass the `document_key` the ingest \
             call returned (set source.external_id to control it)."
        )));
    }
    Ok(())
}

/// The answer `check_already_ingested` gives, read on `conn`, the caller's
/// viewer-stamped read: the ONE implementation the MCP tool and its HTTP twin
/// (`GET /api/v1/ingest/already-ingested`, in `epigraph-api`'s
/// `routes::mcp_twins`) both run, so the two cannot drift. The caller commits.
///
/// # Errors
/// [`ServiceError::InvalidParams`] for a placeholder key ([`refuse_placeholder_document_key`],
/// checked again here so no caller can skip it); [`ServiceError::Fault`]
/// when a read fails (the MCP tool answers it as its redacted internal
/// error).
pub async fn check_already_ingested_on(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    params: CheckAlreadyIngestedParams,
) -> Result<CheckAlreadyIngestedResponse, ServiceError> {
    refuse_placeholder_document_key(&params.doi)?;
    // An explicit `pipeline_version` is matched EXACTLY — that is how a caller
    // gates one chunk (`...:ch3`). An omitted one used to default to the bare
    // base stamp, which a chunked ingest never writes (it stamps `base:ch{n}`
    // via `effective_pipeline_version`), so a textbook ingested chapter by
    // chapter read as never ingested (backlog 02653c4a, G8). The default now
    // matches the whole family the ingest tools actually write: the base stamp
    // and every `base:ch{n}`. The explicit arm stays exact, and it is reliable
    // for every chunk only because each chunk now writes its own stamp (G8
    // review: the triple-keyed writer kept only the first chunk's).
    //
    // The `papers` rows and their `processed_by` stamps are read as the CALLER
    // on `conn` (see [`paper_already_ingested_on`]): on the plain pool a
    // group-private ingest read as "not ingested" to the group that ran it,
    // and, before migration 246, any caller learned the paper id of a
    // document only a team ingested. Since 246 a caller may read several rows
    // of one document (its group's and the public one); the first that
    // carries a matching stamp answers.
    let (pipeline, paper_id, matched) = match params.pipeline_version {
        Some(exact) => {
            let paper_id =
                paper_already_ingested_on(&mut *conn, viewer, &params.doi, &exact).await?;
            let matched = paper_id.map(|_| vec![exact.clone()]).unwrap_or_default();
            (exact, paper_id, matched)
        }
        None => {
            let papers = PaperRepository::visible_by_document_key(&mut *conn, viewer, &params.doi)
                .await
                .map_err(db_fault)?;
            let mut found = (None, Vec::new());
            for p in papers {
                let matched = PaperRepository::processed_by_pipelines_in_family(
                    &mut *conn,
                    viewer,
                    p.id,
                    PIPELINE_VERSION_BASE,
                )
                .await
                .map_err(db_fault)?;
                if !matched.is_empty() {
                    found = (Some(p.id), matched);
                    break;
                }
            }
            let (paper_id, matched) = found;
            (PIPELINE_VERSION_BASE.to_string(), paper_id, matched)
        }
    };

    Ok(CheckAlreadyIngestedResponse {
        already_ingested: paper_id.is_some(),
        paper_id: paper_id.map(|id| id.to_string()),
        doi: params.doi,
        pipeline_version: pipeline,
        matched_pipeline_versions: matched,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `check_already_ingested` gate (and its HTTP twin) refuses a
    /// prefixed or slashed placeholder as it refuses a bare one, and still
    /// answers for a real key that merely contains a placeholder word.
    #[test]
    fn the_gate_refuses_prefixed_or_slashed_placeholders() {
        for raw in [
            "unknown",
            "doi:unknown",
            "https://doi.org/unknown",
            "unknown/",
            "https://doi.org/",
        ] {
            let err = refuse_placeholder_document_key(raw)
                .expect_err(&format!("{raw:?} must be refused"));
            assert!(
                err.message().is_some_and(|m| m.contains("placeholder")),
                "{raw:?}: {err:?}"
            );
        }
        for key in [
            "10.5555/unknown",
            "doi:10.5555/unknown",
            "https://example.org/unknown",
            "urn:epigraph:doc:unknown-0123456789abcdef",
        ] {
            assert!(refuse_placeholder_document_key(key).is_ok(), "{key:?}");
        }
    }
}
