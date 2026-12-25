#![allow(clippy::wildcard_imports)]

use rmcp::model::*;

use crate::errors::{internal_error, invalid_params, unit_interval, McpError};
use crate::server::EpiGraphMcpFull;
use crate::types::*;

use epigraph_crypto::ContentHasher;
use epigraph_db::repos::claim::LabelCursor;
use epigraph_db::{ClaimRepository, EvidenceRepository, PaperRepository, ReasoningTraceRepository};

fn success_json(value: &impl serde::Serialize) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(value).map_err(internal_error)?,
    )]))
}

/// Render the `Claim` rows a handler selected as `ClaimResponse`s,
/// with their stored labels and real retirement state.
///
/// `query_claims_by_evidence` and `query_claims_by_methodology` used to emit
/// `labels: Vec::new()`, `is_current: true`, `supersedes: None` for every row —
/// although their reads return superseded rows and project their
/// `is_current` / `supersedes` (drain unit U008, backlog `1e6efd2d` residual;
/// the same defect `query_claims` had under `babd5904` / `a85ee585`). Labels
/// come from ONE `labels_by_ids` read over the selection, which is viewer-spliced
/// and deliberately not `is_current`-filtered; an id it does not return gets `[]`.
///
/// NOT ONE SNAPSHOT. The caller's row read and this label read are two
/// statements on the caller's stamped read (`conn`, from
/// `EpiGraphMcpFull::read_as`). That is a bare connection in `Session` mode and a
/// READ COMMITTED transaction otherwise, so each statement takes its own
/// snapshot either way, and a concurrent `update_labels` between them can
/// pair a row with its newer labels. That is the same accepted shape as
/// `query_claims` (backlog `babd5904`); both errors propagate, so nothing is
/// silently defaulted. `query_paper` and `query_undecomposed_claims` read the
/// same way. Only REST `get_claim` reads row and labels in one statement.
async fn claim_responses(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claims: Vec<epigraph_core::Claim>,
) -> Result<Vec<ClaimResponse>, McpError> {
    let ids: Vec<uuid::Uuid> = claims.iter().map(|c| c.id.as_uuid()).collect();
    let labels_map = ClaimRepository::labels_by_ids(&mut *conn, viewer, &ids)
        .await
        .map_err(internal_error)?;
    let uncommitted =
        epigraph_db::CandidateStateRepository::uncommitted_among(conn, viewer, &ids, &[])
            .await
            .map_err(internal_error)?;
    Ok(claims
        .into_iter()
        .map(|claim| {
            let id = claim.id.as_uuid();
            ClaimResponse {
                id: id.to_string(),
                content: claim.content.clone(),
                truth_value: claim.truth_value.value(),
                agent_id: claim.agent_id.as_uuid().to_string(),
                content_hash: ContentHasher::to_hex(&claim.content_hash),
                created_at: claim.created_at.to_rfc3339(),
                labels: labels_map.get(&id).cloned().unwrap_or_default(),
                is_current: claim.is_current,
                supersedes: claim.supersedes.map(|s| s.as_uuid().to_string()),
                belief_score: None,
                candidate_state: uncommitted.state_of(id),
            }
        })
        .collect())
}

/// Default page size for asserted claims when the caller supplies no `limit`.
///
/// Was a hardcoded 100 with no caller override, which produced ~62K-character
/// single-shot responses on densely-decomposed papers (arXiv:2607.05794's
/// paragraph/atom claims) and blew the MCP tool output token limit, erroring
/// the call out entirely rather than returning a first page (backlog
/// `0e6ec456`). 25 claims is a quarter of that worst case; callers who want
/// the old behaviour pass `limit: 100`, and `claim_count` still reports the
/// full total so a pager knows where it is.
const DEFAULT_PAPER_CLAIM_LIMIT: i64 = 25;

/// Hard ceiling on `limit`, so a caller cannot re-create the unbounded case.
const MAX_PAPER_CLAIM_LIMIT: i64 = 200;

/// Most ingests of one paper `query_paper` names in `ingests`.
const MAX_PAPER_INGESTS: i64 = 10;

/// What `query_paper`'s `source_digest` is a digest of: the plain, unkeyed
/// BLAKE3 the document ingest walk records (`record_source_digest` in
/// `tools::ingestion`).
const SOURCE_DIGEST_ALG: &str = "blake3";

/// Most authors listed for the listed ingest.
const MAX_INGEST_AUTHORS: i64 = 200;

/// Look up a paper by DOI and return its title, its claim count, the ingests
/// of it, and ONE ingest's own listing: that ingest's authors and one page of
/// its asserted claims (`limit`/`offset`, default
/// [`DEFAULT_PAPER_CLAIM_LIMIT`]).
///
/// The earlier implementation searched claim *content* for the DOI substring
/// via `ClaimRepository::list(.., Some(doi))` — that almost never matched, so
/// every paper looked like a "bare shell with claim_count=0", which then made
/// EpiClaw's nightly monitor mis-diagnose `ingest_document`'s (correct)
/// `already_ingested=true` idempotency response as a bug.
///
/// The real shape: papers are first-class nodes joined to claims by
/// `paper -asserts-> claim` edges and to authors by
/// `agent -authored-> paper` edges. Both are read only as the document ingest
/// wrote them (ingest-written, `epigraph_db::ingest_written_edge_sql`): an
/// edge of either shape written any other way is not this paper's
/// provenance, so it is neither listed nor counted.
///
/// ONE INGEST PER LISTING. A paper is shared by its document key across
/// every ingester, and each ingest principal writes its own marked edges
/// (`epigraph_db::ingest_written`). One ingest's authors next to another
/// ingest's claims would credit the first ingest's authors with whatever the
/// second ingest stated under the same key. So `authors` and `claims` are
/// always one principal's (the edges' marker `by`): the `ingested_by` the
/// caller names, else the paper's first ingest. Every ingest is named in
/// `ingests`, with its own count, to be listed by passing its id. Each listed
/// claim says whether THIS ingest created it (`created_claim`).
///
/// Returns a zero-shaped response (claim_count=0, empty title/authors) when
/// the DOI isn't in the graph. Callers (the monitor) use this as a dedup
/// probe and expect a structured response, not a 404.
///
/// `claim_count` is `max(asserted_count, labeled_count)`, where
/// `asserted_count` counts the claims ANY ingest of the paper asserts (each
/// once): the `asserts`-edge count alone under-reports a partially-ingested
/// paper, because ingestion labels a claim `doi:<doi>` before it links the
/// `asserts` edge (see `PaperRepository::count_claims_by_doi_label`). Without
/// the label-based floor, a crash between those two writes leaves a claim in
/// the graph that this probe would report as `claim_count=0`, letting the
/// nightly monitor re-extract an already (partially) ingested paper.
///
/// This closes the write-order race going forward; it does not retroactively
/// recover claims ingested before the `doi:<doi>` label existed (they carry
/// neither the label nor, in the failure case, the edge — no DOI-keyed query
/// can find them). Investigating backlog 7c6ce1b3-b372-4727-a510-43e63001bf18
/// (arXiv 2504.18085) found exactly that: its orphaned claims predate the
/// label and are unlabeled in the live DB, so this fix prevents the same
/// class of gap from recurring rather than repairing that specific paper
/// (which was already made whole by a subsequent full re-ingestion).
pub async fn query_paper(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: QueryPaperParams,
) -> Result<CallToolResult, McpError> {
    let limit = params
        .limit
        .unwrap_or(DEFAULT_PAPER_CLAIM_LIMIT)
        .clamp(1, MAX_PAPER_CLAIM_LIMIT);
    let offset = params.offset.unwrap_or(0).max(0);
    let asked: Option<uuid::Uuid> = match params.ingested_by.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(s) => Some(s.parse().map_err(|_| {
            crate::errors::invalid_params(format!(
                "ingested_by {s:?} is not an agent id; pass one of a previous response's \
                 ingests[].ingested_by"
            ))
        })?),
    };

    // Canonical key first (a `https://doi.org/` spelling finds the bare-DOI
    // row), then the key as given; see `PaperRepository::visible_by_document_key`. Since
    // migration 246 `papers` carries the tenancy of the ingest that wrote it,
    // so the lookup runs on the caller's stamped read like every claim-derived
    // read below: a document another group ingested privately answers exactly
    // as an unknown one (no existence oracle). Of several readable rows (the
    // caller's group's copy and the public one) the group's own comes first,
    // and every one is listed in `copies` with its scope (backlog 1b1e16a5):
    // an ingest in another scope writes another row, which the answer would
    // otherwise hide.
    let mut read = server.read_as(viewer, "query_paper").await?;
    let rows = PaperRepository::visible_copies_by_document_key(&mut read, viewer, &params.doi)
        .await
        .map_err(internal_error)?;
    let copies: Vec<DocumentCopy> = rows.iter().cloned().map(DocumentCopy::from).collect();
    let paper = rows.into_iter().next();

    let Some(paper) = paper else {
        return success_json(&PaperResponse {
            doi: params.doi,
            title: String::new(),
            ingested_by: None,
            authors: vec![],
            authors_truncated: false,
            claim_count: 0,
            asserted_claim_count: 0,
            returned: 0,
            offset,
            limit,
            has_more: false,
            claims: vec![],
            ingests: vec![],
            ingests_truncated: false,
            source_digest: None,
            source_digest_alg: None,
            paper_id: None,
            visibility: None,
            copies,
        });
    };

    let asserted_count = PaperRepository::count_asserted_claims(&mut *read, viewer, paper.id)
        .await
        .map_err(internal_error)?;
    // Node-existence probe, independent of the `asserts` edge: catches claims
    // a partial/crashed ingestion already labelled `doi:<doi>` but never got
    // to link, which `asserted_count` alone would silently report as zero.
    let labeled_count = PaperRepository::count_claims_by_doi_label(&mut *read, viewer, &paper.doi)
        .await
        .map_err(internal_error)?;
    let claim_count = asserted_count.max(labeled_count);
    // The recorded source digest (migration 377), on the same stamped read
    // that found the row.
    let source_digest = PaperRepository::source_digest(&mut *read, paper.id)
        .await
        .map_err(internal_error)?;

    let mut principals =
        PaperRepository::ingest_principals(&mut *read, viewer, paper.id, MAX_PAPER_INGESTS + 1)
            .await
            .map_err(internal_error)?;
    let ingests_truncated = principals.len() > usize::try_from(MAX_PAPER_INGESTS).unwrap_or(10);
    principals.truncate(usize::try_from(MAX_PAPER_INGESTS).unwrap_or(10));
    let mut ingests = Vec::with_capacity(principals.len());
    for p in &principals {
        ingests.push(PaperIngestSummary {
            ingested_by: p.ingested_by.to_string(),
            asserted_claim_count: PaperRepository::count_asserted_claims_by(
                &mut *read,
                viewer,
                paper.id,
                p.ingested_by,
            )
            .await
            .map_err(internal_error)?,
            first_written_at: p.first_written_at.to_rfc3339(),
        });
    }
    // The listed ingest: the one asked for (even when it is past the
    // `ingests` cap), else the paper's first.
    let listed = asked.or_else(|| principals.first().map(|p| p.ingested_by));

    let (authors, authors_truncated, asserted_claim_count, claim_rows) = match listed {
        None => (Vec::new(), false, 0, Vec::new()),
        Some(by) => {
            let mut authors = PaperRepository::list_authors_by(
                &mut *read,
                viewer,
                paper.id,
                by,
                MAX_INGEST_AUTHORS + 1,
            )
            .await
            .map_err(internal_error)?;
            let truncated = authors.len() > usize::try_from(MAX_INGEST_AUTHORS).unwrap_or(200);
            authors.truncate(usize::try_from(MAX_INGEST_AUTHORS).unwrap_or(200));
            let count = PaperRepository::count_asserted_claims_by(&mut *read, viewer, paper.id, by)
                .await
                .map_err(internal_error)?;
            let rows = PaperRepository::list_asserted_claims_by(
                &mut *read, viewer, paper.id, by, limit, offset,
            )
            .await
            .map_err(internal_error)?;
            (authors, truncated, count, rows)
        }
    };
    let authors = authors
        .into_iter()
        .map(|a| AuthorResponse {
            agent_id: a.agent_id.to_string(),
            name: a.display_name.unwrap_or_default(),
            position: a.position,
            pending_countersign: a.pending_countersign,
            ingested_by: a.ingested_by.map(|u| u.to_string()),
        })
        .collect();

    // Labels in one batched, viewer-spliced read over the page, and the row's
    // real retirement state — not `labels: []` / `is_current: true` /
    // `supersedes: None`. The page does not filter on `is_current` (the
    // paging below depends on that row set), so a superseded asserted claim
    // is on the page and must say so (drain unit U008, backlog `1e6efd2d`
    // residual). The replacement cascades leave an ingest's assertion on the
    // row it created or found, so a superseded or duplicate claim the
    // ingest asserted stays listed here, retired.
    let ids: Vec<uuid::Uuid> = claim_rows.iter().map(|c| c.claim.id).collect();
    let labels_map = ClaimRepository::labels_by_ids(&mut *read, viewer, &ids)
        .await
        .map_err(internal_error)?;
    let uncommitted =
        epigraph_db::CandidateStateRepository::uncommitted_among(&mut read, viewer, &ids, &[])
            .await
            .map_err(internal_error)?;

    let mut claims = Vec::with_capacity(claim_rows.len());
    for row in claim_rows {
        let c = row.claim;
        claims.push(PaperClaimResponse {
            claim: ClaimResponse {
                id: c.id.to_string(),
                content: c.content.clone(),
                truth_value: c.truth_value,
                agent_id: c.agent_id.to_string(),
                content_hash: ContentHasher::to_hex(&c.content_hash),
                created_at: c.created_at.to_rfc3339(),
                labels: labels_map.get(&c.id).cloned().unwrap_or_default(),
                is_current: c.is_current,
                supersedes: c.supersedes.map(|s| s.to_string()),
                belief_score: None,
                candidate_state: uncommitted.state_of(c.id),
            },
            created_claim: row.created_claim,
        });
    }

    // `has_more` must TERMINATE. A SHORT PAGE IS THE END OF THE SET: the repo
    // query asked for `limit` rows and PostgreSQL returned fewer, so there
    // are none left. The count comparison (the listed ingest's own count,
    // one predicate with the page) only stops a page that lands exactly on
    // the boundary without one extra empty round-trip. A paper with labelled
    // claims and no linked assertion (a partial ingest) lists no ingest, so
    // nothing pages.
    let returned = claims.len();
    let has_more =
        returned as i64 == limit && offset.saturating_add(returned as i64) < asserted_claim_count;

    success_json(&PaperResponse {
        doi: paper.doi,
        title: paper.title.unwrap_or_default(),
        ingested_by: listed.map(|u| u.to_string()),
        authors,
        authors_truncated,
        claim_count,
        asserted_claim_count,
        returned,
        offset,
        limit,
        has_more,
        claims,
        ingests,
        ingests_truncated,
        source_digest_alg: source_digest.as_ref().map(|_| SOURCE_DIGEST_ALG),
        source_digest,
        paper_id: Some(paper.id.to_string()),
        visibility: Some(paper.visibility),
        copies,
    })
}

/// The stored `evidence.evidence_type` an `evidence_type` argument names: the
/// stored value itself, or the domain name of a type stored under another one
/// (`literature`, `consensus`).
fn stored_evidence_type(named: &str) -> Result<&'static str, McpError> {
    let named = named.trim().to_lowercase();
    let stored = match named.as_str() {
        "literature" => "reference",
        "consensus" => "computation",
        other => other,
    };
    epigraph_core::STORED_EVIDENCE_TYPES
        .iter()
        .copied()
        .find(|t| *t == stored)
        .ok_or_else(|| {
            invalid_params(format!(
                "evidence_type {named:?} is not one of {}",
                epigraph_core::STORED_EVIDENCE_TYPES.join(", ")
            ))
        })
}

/// The newest readable claims with readable evidence of the named type; the
/// filter is `ClaimRepository::list_by_evidence_type`'s.
pub async fn query_claims_by_evidence(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: QueryClaimsByEvidenceParams,
) -> Result<CallToolResult, McpError> {
    let limit = params.limit.unwrap_or(20).clamp(1, 100);
    let min_truth = unit_interval("min_truth", params.min_truth.unwrap_or(0.0))?;
    // 0.0 is the documented default: no strength filter, so evidence with no
    // recorded strength still matches.
    let min_strength = Some(unit_interval(
        "min_strength",
        params.min_strength.unwrap_or(0.0),
    )?)
    .filter(|s| *s > 0.0);
    let evidence_type = stored_evidence_type(&params.evidence_type)?;

    let mut read = server.read_as(viewer, "query_claims_by_evidence").await?;
    let claims = ClaimRepository::list_by_evidence_type(
        &mut *read,
        viewer,
        evidence_type,
        min_strength,
        min_truth,
        limit,
    )
    .await
    .map_err(internal_error)?;

    success_json(&claim_responses(&mut read, viewer, claims).await?)
}

/// The newest readable claims whose readable reasoning trace is of the named
/// methodology; the filter is `ClaimRepository::list_by_reasoning_type`'s.
pub async fn query_claims_by_methodology(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: QueryClaimsByMethodologyParams,
) -> Result<CallToolResult, McpError> {
    let limit = params.limit.unwrap_or(20).clamp(1, 100);
    let min_truth = unit_interval("min_truth", params.min_truth.unwrap_or(0.0))?;
    let reasoning_types = ReasoningTraceRepository::reasoning_types_matching(&params.methodology);
    if reasoning_types.is_empty() {
        return Err(invalid_params(format!(
            "methodology {:?} is not one of {}",
            params.methodology,
            ReasoningTraceRepository::REASONING_TYPES.join(", ")
        )));
    }

    let mut read = server
        .read_as(viewer, "query_claims_by_methodology")
        .await?;
    let claims = ClaimRepository::list_by_reasoning_type(
        &mut *read,
        viewer,
        &reasoning_types,
        min_truth,
        limit,
    )
    .await
    .map_err(internal_error)?;

    success_json(&claim_responses(&mut read, viewer, claims).await?)
}

pub async fn query_claims_by_label(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: QueryClaimsByLabelParams,
) -> Result<CallToolResult, McpError> {
    let limit = params.limit.unwrap_or(20).clamp(1, 100);
    let min_truth = params.min_truth.unwrap_or(0.0);
    let offset = params.offset.unwrap_or(0).max(0);

    if params.labels.is_empty() {
        return Err(crate::errors::invalid_params(
            "labels must contain at least one label",
        ));
    }
    // One currency parameter and default across the query_claims* family
    // (backlog 5179afe6): current only unless the caller asks. The deprecated
    // `current_only` keeps its documented meaning, `false` = no filter.
    let is_current = Currency::resolve(
        params.currency,
        params
            .current_only
            .map(|c| if c { Currency::Current } else { Currency::All }),
        "current_only",
    )
    .map_err(crate::errors::invalid_params)?
    .is_current_filter();
    // `after` present (even "") selects the keyset response shape; absent
    // keeps the legacy bare array (backlog 6f072833).
    let keyset = params.after.is_some();
    let after = match params.after.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(token) => Some(LabelCursor::decode(token).ok_or_else(|| {
            crate::errors::invalid_params(
                "malformed `after` cursor; pass back the previous response's next_cursor unchanged",
            )
        })?),
    };
    if after.is_some() && offset > 0 {
        return Err(crate::errors::invalid_params(
            "`after` and a non-zero `offset` cannot be combined; page with `after` alone",
        ));
    }

    let mut read = server.read_as(viewer, "query_claims_by_label").await?;
    let rows = ClaimRepository::list_by_labels(
        &mut *read,
        viewer,
        epigraph_db::LabelQuery {
            labels: &params.labels,
            exclude_labels: &params.exclude_labels,
            is_current,
            min_truth,
            limit,
            offset,
            after,
        },
    )
    .await
    .map_err(internal_error)?;
    let next_cursor = LabelCursor::next_page(&rows, limit).map(|c| c.encode());
    let ids: Vec<uuid::Uuid> = rows.iter().map(|(c, _)| c.id.as_uuid()).collect();
    let uncommitted =
        epigraph_db::CandidateStateRepository::uncommitted_among(&mut read, viewer, &ids, &[])
            .await
            .map_err(internal_error)?;

    // Opt-in only: without the flag no evidence query runs and the response
    // carries no `source_urls` key (backlog 43ab8c73).
    let mut source_urls = if params.include_source_urls {
        Some(
            EvidenceRepository::source_urls_by_claim_ids(&mut *read, viewer, &ids)
                .await
                .map_err(internal_error)?,
        )
    } else {
        None
    };

    let mut results: Vec<ClaimWithSources> = Vec::with_capacity(rows.len());
    for (c, labels) in rows {
        let id = c.id.as_uuid();
        results.push(ClaimWithSources {
            claim: ClaimResponse {
                id: id.to_string(),
                content: c.content.clone(),
                truth_value: c.truth_value.value(),
                agent_id: c.agent_id.as_uuid().to_string(),
                content_hash: ContentHasher::to_hex(&c.content_hash),
                created_at: c.created_at.to_rfc3339(),
                labels,
                is_current: c.is_current,
                supersedes: c.supersedes.map(|s| s.as_uuid().to_string()),
                belief_score: None,
                candidate_state: uncommitted.state_of(id),
            },
            source_urls: source_urls
                .as_mut()
                .map(|m| m.remove(&id).unwrap_or_default()),
        });
    }

    if keyset {
        /// The `after`-mode response: a page plus the cursor of the next one
        /// (`null` once the set is exhausted).
        #[derive(serde::Serialize)]
        struct KeysetPage {
            claims: Vec<ClaimWithSources>,
            next_cursor: Option<String>,
        }
        return success_json(&KeysetPage {
            claims: results,
            next_cursor,
        });
    }
    success_json(&results)
}
