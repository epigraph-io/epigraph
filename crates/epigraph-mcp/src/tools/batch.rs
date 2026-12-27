#![allow(clippy::wildcard_imports)]

use rmcp::model::*;

use crate::errors::{internal_error, invalid_params, McpError};
use crate::server::EpiGraphMcpFull;
use crate::types::*;

/// Batch submit multiple claims (max 100).
///
/// Each entry is converted with `From<BatchClaimEntry> for SubmitClaimParams`
/// (every `submit_claim` field passes through; see that impl for the drift
/// guard) and submitted through the SAME pipeline as `submit_claim`, one entry
/// at a time, each on its own transaction. A refused entry — an unknown
/// methodology or evidence_type, a bad label, a refused write — is refused
/// before or inside its own transaction, so it writes nothing and the other
/// entries still land.
///
/// # Response (additive only)
///
/// `submitted`, `errors` and `error_details` are unchanged. `results` is new:
/// one object per entry, in input order, `{index, status: "ok", ...the full
/// submit_claim response}` or `{index, status: "error", error, kind, code}`.
///
/// A refused entry is reported in ONE shape in both lists ([`entry_error`],
/// backlog 63e7fa8d): `error` is the message as the tool would have sent it,
/// and `kind` / `code` are its `data`'s ([`crate::errors::McpErrorKind`]).
/// `error_details` used to carry a debug dump of the Rust error value instead.
///
/// When EVERY entry was refused the result is marked `is_error`, with the same
/// body: the call wrote nothing, and a client that reads only the flag must not
/// take it for a success. That includes an exact replay of a batch that landed:
/// each entry is refused as `duplicate_evidence` and carries that `refusal` and
/// the existing `claim_id`, so a client can tell it from a failure. One landed
/// entry makes it a success, because a client that retries a failed call whole
/// would submit that entry again.
pub async fn batch_submit_claims(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: BatchSubmitClaimsParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    if params.claims.is_empty() {
        return Err(invalid_params("claims array cannot be empty"));
    }
    if params.claims.len() > 100 {
        return Err(invalid_params("Maximum 100 claims per batch"));
    }

    // Refuse up front, before any entry is attempted, when the request has no
    // author (see `EpiGraphMcpFull::write_identity`); each entry resolves the
    // same identity again inside `submit_claim_response`.
    let _author = server.write_identity(auth, viewer).await?;
    let mut submitted = 0_usize;
    let mut errors = Vec::new();
    let mut results = Vec::with_capacity(params.claims.len());

    for (i, entry) in params.claims.into_iter().enumerate() {
        // Read BEFORE the conversion fills the batch defaults: once converted,
        // a defaulted methodology or confidence is indistinguishable from a
        // supplied one.
        let supplied = SuppliedByEntry {
            methodology: entry.methodology.is_some(),
            confidence: entry.confidence.is_some(),
        };
        let claim_params = SubmitClaimParams::from(entry);

        match crate::tools::claims::submit_claim_response(server, viewer, claim_params, auth).await
        {
            Ok(mut response) => {
                submitted += 1;
                if let Some(d) = response.deduplicated.as_mut() {
                    supplied.unlist_defaulted_inputs(d);
                }
                let mut row = serde_json::to_value(&response).map_err(internal_error)?;
                if let Some(obj) = row.as_object_mut() {
                    obj.insert("index".into(), serde_json::json!(i));
                    obj.insert("status".into(), serde_json::json!("ok"));
                }
                results.push(row);
            }
            Err(e) => {
                let detail = entry_error(i, e);
                let mut row = detail.clone();
                row.insert("status".into(), serde_json::json!("error"));
                results.push(serde_json::Value::Object(row));
                errors.push(serde_json::Value::Object(detail));
            }
        }
    }

    let body = vec![ContentBlock::text(
        serde_json::json!({
            "submitted": submitted,
            "errors": errors.len(),
            "error_details": errors,
            "results": results,
        })
        .to_string(),
    )];
    // `claims` is not empty (checked above), so none submitted = all refused.
    Ok(if submitted == 0 {
        CallToolResult::error(body)
    } else {
        CallToolResult::success(body)
    })
}

/// The one shape a refused batch entry is reported in, in `error_details` and
/// (with `status: "error"`) in `results`: `{index, error, kind, code}`, the
/// message the tool would have sent and the kind and refusal code its `data`
/// names ([`crate::errors::with_kind`], so an error built without a helper
/// is classified as the dispatcher would classify it). An entry that lost a
/// lock conflict has the code `lock_conflict` and also carries
/// `retryable: true`: nothing of that entry was kept, and it alone can be sent
/// again. An entry whose evidence the claim already holds also carries
/// `refusal: "duplicate_evidence"` and the `claim_id`, both from that refusal's
/// `data`.
fn entry_error(index: usize, e: McpError) -> serde_json::Map<String, serde_json::Value> {
    let e = crate::errors::with_kind(crate::errors::lock_conflict_answer(
        "batch_submit_claims",
        e,
    ));
    let field = |key: &str| {
        e.data
            .as_ref()
            .and_then(|d| d.get(key))
            .cloned()
            .unwrap_or(serde_json::Value::Null)
    };
    let mut out = serde_json::Map::new();
    out.insert("index".into(), serde_json::json!(index));
    out.insert("error".into(), serde_json::json!(e.message));
    out.insert("kind".into(), field("kind"));
    out.insert("code".into(), field("code"));
    if field("code") == epigraph_core::lock_conflict::LOCK_CONFLICT_CODE {
        out.insert("retryable".into(), field("retryable"));
    }
    if field("error") == "duplicate_evidence" {
        out.insert("refusal".into(), field("error"));
        out.insert("claim_id".into(), field("claim_id"));
    }
    out
}

/// Which of the inputs that `From<BatchClaimEntry> for SubmitClaimParams`
/// defaults the entry actually carried.
#[derive(Debug, Clone, Copy)]
struct SuppliedByEntry {
    methodology: bool,
    confidence: bool,
}

impl SuppliedByEntry {
    /// Drop a defaulted `methodology` / `confidence` from both lists of a
    /// `deduplicated` block.
    ///
    /// `tools::claims::dedup_block` lists both unconditionally, because they
    /// are required on `submit_claim` and so always caller-supplied there. A
    /// batch entry may omit them and get `BATCH_DEFAULT_METHODOLOGY` /
    /// `BATCH_DEFAULT_CONFIDENCE` instead, and `Deduplicated` promises to list
    /// only inputs the caller supplied (G11/G15 review: an entry that omitted
    /// both was told its `methodology` and `confidence` had been applied). The
    /// default is still what the content-hash path records on the new
    /// reasoning trace; it is simply not an input of this call.
    fn unlist_defaulted_inputs(self, d: &mut Deduplicated) {
        let defaulted = |name: &&str| {
            (*name == "methodology" && !self.methodology)
                || (*name == "confidence" && !self.confidence)
        };
        d.inputs_applied.retain(|n| !defaulted(n));
        d.inputs_discarded.retain(|n| !defaulted(n));
    }
}

/// Get system statistics.
///
/// # Tenancy (PR-09)
///
/// Every cardinality except `agents` is now **viewer-scoped**: the numbers are
/// "rows this viewer can read", not "rows that exist". Before PR-09 this
/// function took a `&Viewer` and spent it on exactly one call
/// (`TripleRepository::index_counts`) while issuing eight raw `SELECT COUNT(*)`
/// statements of its own, so any principal — including the nil principal of an
/// unauthenticated HTTP call — learned the exact global corpus size. That is a
/// membership oracle, and it was invisible to a lint keyed on the presence of
/// the parameter.
///
/// `agents` and the triple/entity index counts stay corpus-wide and are
/// annotated `VISIBILITY-EXEMPT:` at their repo functions
/// (`corpus_stats.rs::agent_count`, `triple.rs::index_counts`): neither table
/// carries migration 062's tenancy columns, and both numbers exist to tell
/// "the index is empty" apart from "your query matched nothing".
pub async fn system_stats(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: SystemStatsParams,
) -> Result<CallToolResult, McpError> {
    let detailed = params.detailed.unwrap_or(false);

    // Every count on ONE connection stamped with the caller's viewer: on the
    // plain pool, row security admits public rows only, so a member's own
    // group-private rows would be missing from its counts.
    let mut read = server.read_as(viewer, "system_stats").await?;
    let counts =
        epigraph_db::CorpusStatsRepository::tenant_counts_conn(&mut read, viewer, detailed)
            .await
            .map_err(internal_error)?;
    let agent_count = epigraph_db::CorpusStatsRepository::agent_count(&mut *read, viewer)
        .await
        .map_err(internal_error)?;

    let mut stats = serde_json::json!({
        "claims": counts.claims,
        "evidence": counts.evidence,
        "edges": counts.edges,
        "agents": agent_count,
        "frames": counts.frames,
        // The belief modes this process read at startup (SPEC §10.2), the
        // same report as the API's `/health` → `belief_modes`; the pre-flip
        // mode check (SPEC §10.4) compares it across live processes, stdio
        // clients included.
        "belief_modes": epigraph_engine::belief_modes::current(),
        // What the process SERVES where that can differ from the configured
        // mode (backlog 820c15f1), as `/health` → `belief_modes_served`.
        "belief_modes_served": epigraph_engine::belief_view::ServedBeliefModes::current(),
    });

    if detailed {
        // Structured triple/entity index health. Surfaced here so an empty /
        // unpopulated RDF layer is observable, rather than silently reported as
        // count=0 / entity-not-found by query_triples/search_triples/
        // entity_neighborhood (backlog ae2784a9).
        let index = epigraph_db::TripleRepository::index_counts(&mut *read, viewer)
            .await
            .map_err(internal_error)?;

        stats["workflows"] = serde_json::json!(counts.workflow_claims.unwrap_or(0));
        stats["challenges"] = serde_json::json!(counts.challenges.unwrap_or(0));
        stats["embeddings"] = serde_json::json!(counts.embedded_claims.unwrap_or(0));
        stats["triples"] = serde_json::json!(index.triples);
        stats["entities"] = serde_json::json!(index.entities);
        stats["entity_mentions"] = serde_json::json!(index.entity_mentions);

        // The unsigned-edge metric (backlog dae795f8): how many readable edges
        // carry an attestation, so the edge-signing gap is visible, not tacit.
        let edge_signing = epigraph_db::repos::edge_signature::EdgeSignatureRepository::coverage(
            &mut *read, viewer,
        )
        .await
        .map_err(internal_error)?;
        stats["edges_signed"] = serde_json::json!(edge_signing.signed);
        stats["edges_unsigned"] = serde_json::json!(edge_signing.unsigned);
        // The unsigned-claim metric (backlog 953d5707), the claims' twin of
        // the edge one: readable claims with and without a signature.
        stats["claims_signed"] = serde_json::json!(counts.signed_claims.unwrap_or(0));
        stats["claims_unsigned"] = serde_json::json!(counts.unsigned_claims.unwrap_or(0));

        // Whether the cross-source sweep is keeping up with the readable claims.
        let sweep =
            epigraph_db::CorpusStatsRepository::cross_source_sweep_status_conn(&mut read, viewer)
                .await
                .map_err(internal_error)?;
        stats["cross_source_last_scan_at"] = serde_json::json!(sweep.last_scan_at);
        stats["cross_source_never_scanned"] = serde_json::json!(sweep.never_scanned);
    }
    read.commit().await.map_err(internal_error)?;

    Ok(CallToolResult::success(vec![ContentBlock::text(
        stats.to_string(),
    )]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(by: DedupBy, applied: &[&'static str], discarded: &[&'static str]) -> Deduplicated {
        Deduplicated {
            by,
            existing_claim_id: uuid::Uuid::nil().to_string(),
            inputs_applied: applied.to_vec(),
            inputs_discarded: discarded.to_vec(),
        }
    }

    /// The novelty-gate arm lists `methodology` and `confidence` as DISCARDED
    /// unconditionally; a batch entry that omitted them must see neither.
    #[test]
    fn a_defaulted_input_leaves_both_lists_and_a_supplied_one_stays() {
        let omitted = SuppliedByEntry {
            methodology: false,
            confidence: false,
        };
        let mut gate = block(
            DedupBy::NoveltyGate,
            &[],
            &[
                "content",
                "methodology",
                "evidence_data",
                "evidence_type",
                "confidence",
            ],
        );
        omitted.unlist_defaulted_inputs(&mut gate);
        assert_eq!(
            gate.inputs_discarded,
            vec!["content", "evidence_data", "evidence_type"]
        );

        let only_methodology = SuppliedByEntry {
            methodology: true,
            confidence: false,
        };
        let mut hash = block(
            DedupBy::ContentHash,
            &[
                "methodology",
                "evidence_data",
                "evidence_type",
                "confidence",
                "labels",
            ],
            &[],
        );
        only_methodology.unlist_defaulted_inputs(&mut hash);
        assert_eq!(
            hash.inputs_applied,
            vec!["methodology", "evidence_data", "evidence_type", "labels"]
        );
    }
}
