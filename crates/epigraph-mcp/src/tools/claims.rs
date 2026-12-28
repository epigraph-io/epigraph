#![allow(clippy::wildcard_imports)]

use rmcp::model::*;

use crate::caller_authority::CallerAuthority;
use crate::errors::{
    db_caller_error, from_service, internal_error, invalid_params, parse_uuid, McpError,
};
use crate::server::EpiGraphMcpFull;
use crate::tools::ds_auto;
use crate::types::*;
// Phase 2 of a submission, defined in the service crate since backlog 371bd58a.
use epigraph_service::claims::{
    submission_evidence, write_submission, WriteSubmissionError, WrittenSubmission,
};
// The twin cores of `verify_claim` and `query_undecomposed_claims` (backlog
// 36c354e5): defined in the service crate, re-exported here under their old
// paths.
pub use epigraph_service::claims_read::{
    undecomposed_claims_page, verify_claim_report, VerifyClaimReport,
};

use epigraph_core::{AgentId, Claim, ClaimId, Evidence, EvidenceType, Methodology, TruthValue};
use epigraph_crypto::ContentHasher;
use epigraph_db::PatchClaimInput;
use epigraph_db::{ClaimRepository, EvidenceRepository, ReasoningTraceRepository};
use uuid::Uuid;

/// Resolve an agent-supplied methodology string to a [`Methodology`].
///
/// The accepted vocabulary is the union of three sets, and nothing else — that
/// rule is what keeps this function from drifting into ad-hoc synonyms:
///
/// 1. every canonical key in `calibration.toml` `[methodology_profiles]` and
///    every alias in `[methodology_aliases]`. The DS calibrator already has a
///    tuned profile for each; rejecting one here means the write surface will
///    not accept a methodology the belief engine is calibrated to score.
///    Enforced by `tests::the_calibrated_methodology_vocabulary_is_accepted`.
/// 2. the serde (snake_case) name of every `Methodology` variant, so a value
///    read back off a stored `ReasoningTrace` round-trips. Enforced by
///    `tests::every_methodology_variant_is_reachable_from_the_mcp_surface`.
/// 3. `direct_observation` / `observation` — the plain-language names for the
///    dominant evidence mode of an engineering defect report (BL-9).
///
/// Hyphens normalize to underscores, so calibration's `"meta-analysis"` alias
/// resolves too.
///
/// `Methodology` is deliberately coarser (9 variants) than the calibration
/// vocabulary (15 profiles + 14 aliases), so several strings share a variant.
/// The enum is the trust-modifier bucket; the calibration key is the tuned
/// mass profile.
fn parse_methodology(s: &str) -> Result<Methodology, String> {
    let token = normalize_methodology(s);
    lookup_methodology(&token)
        .map(|&(_, bucket, _)| bucket)
        .ok_or_else(|| format!("unknown methodology: {token}"))
}

/// The `reasoning_traces.reasoning_type` a submitted methodology string is
/// stored as, or `None` if [`parse_methodology`] would reject the string.
///
/// Read from the same [`METHODOLOGY_VOCABULARY`] row as the trust bucket, so
/// every accepted string has an explicit value by construction. This is
/// finer than `ReasoningTraceRepository::reasoning_type_for(bucket)`: the
/// observation family shares the `Instrumental` bucket with the statistical
/// family but is stored as `observational` (backlog e207bb6d).
fn reasoning_type_for_submitted(s: &str) -> Option<&'static str> {
    lookup_methodology(&normalize_methodology(s)).map(|&(_, _, reasoning_type)| reasoning_type)
}

/// The `reasoning_type` a submission's trace is stored as:
/// [`reasoning_type_for_submitted`] of the caller's string.
///
/// `parse_methodology` has already rejected any string outside
/// [`METHODOLOGY_VOCABULARY`] before a write starts, so the `None` arm is
/// unreachable by construction. It falls back to the enum-level mapping
/// rather than failing the write, and warns; the submitted string is still
/// recorded verbatim on the trace, so nothing is lost.
fn trace_reasoning_type(submitted: &str, bucket: Methodology) -> &'static str {
    reasoning_type_for_submitted(submitted).unwrap_or_else(|| {
        tracing::warn!(
            submitted,
            ?bucket,
            "methodology accepted by parse_methodology has no vocabulary row; \
             storing the enum-level reasoning_type"
        );
        ReasoningTraceRepository::reasoning_type_for(bucket)
    })
}

/// Hyphens normalize to underscores and case folds, so calibration's
/// `"meta-analysis"` alias and `"Direct-Observation"` resolve. The one
/// normalizer both lookups share.
fn normalize_methodology(s: &str) -> String {
    s.to_lowercase().replace('-', "_")
}

fn lookup_methodology(token: &str) -> Option<&'static (&'static str, Methodology, &'static str)> {
    METHODOLOGY_VOCABULARY.iter().find(|(t, _, _)| *t == token)
}

/// The accepted methodology vocabulary: `(normalized token, trust bucket,
/// reasoning_type)`. One row per token, so every string the MCP surface
/// accepts has both a [`Methodology`] and an explicit stored
/// `reasoning_type`. The third column must be in
/// `ReasoningTraceRepository::REASONING_TYPES` (the `reasoning_type_valid`
/// CHECK); `tests::every_accepted_methodology_has_an_explicit_reasoning_type_in_the_check_set`
/// enforces that.
///
/// The `reasoning_type` column equals `ReasoningTraceRepository::reasoning_type_for(bucket)`
/// on every row except the observation family, which is stored as
/// `observational` instead of `statistical`. Instrumental, negative_result,
/// visual_inspection and the extraction family stay `statistical` (the CHECK
/// has no closer value); the trace keeps the submitted string verbatim at
/// `properties.submitted_methodology` either way.
#[rustfmt::skip]
const METHODOLOGY_VOCABULARY: &[(&str, Methodology, &str)] = &[
    ("bayesian_inference", Methodology::BayesianInference, "statistical"),
    ("bayesian", Methodology::BayesianInference, "statistical"),

    ("deductive_logic", Methodology::Deductive, "deductive"),
    ("deductive", Methodology::Deductive, "deductive"),
    ("deductive_reasoning", Methodology::Deductive, "deductive"),
    ("theoretical_derivation", Methodology::Deductive, "deductive"),

    // meta-analysis is a statistical synthesis over a population of prior
    // studies — an inductive generalization, not a formal proof. It used to
    // map to FormalProof, handing the single highest trust modifier in the
    // system (1.2, above Deductive's 1.1) to an empirical synthesis that
    // calibration.toml itself ranks BELOW deductive_logic (0.80 vs 0.85).
    ("inductive_generalization", Methodology::Inductive, "inductive"),
    ("inductive", Methodology::Inductive, "inductive"),
    ("meta_analysis", Methodology::Inductive, "inductive"),
    ("meta", Methodology::Inductive, "inductive"),

    ("abductive", Methodology::Abductive, "abductive"),

    // Direct observation lands on Instrumental by the repo's own authority:
    // calibration.toml [methodology_aliases] maps
    // `experimental_observation = "instrumental"`. `statistical_analysis`
    // stays here to agree with the sibling mapping
    // `ingestion::methodology_from_planned`. The bucket is shared; the stored
    // reasoning_type is not — an observation is not a statistical inference.
    ("statistical_analysis", Methodology::Instrumental, "statistical"),
    ("statistical", Methodology::Instrumental, "statistical"),
    ("statistical_inference", Methodology::Instrumental, "statistical"),
    ("instrumental", Methodology::Instrumental, "statistical"),
    ("instrumental_measurement", Methodology::Instrumental, "statistical"),
    ("computational", Methodology::Instrumental, "statistical"),
    ("computational_simulation", Methodology::Instrumental, "statistical"),
    ("observational", Methodology::Instrumental, "observational"),
    ("observation", Methodology::Instrumental, "observational"),
    ("direct_observation", Methodology::Instrumental, "observational"),
    ("experimental_observation", Methodology::Instrumental, "observational"),
    ("negative_result", Methodology::Instrumental, "statistical"),

    ("visual_inspection", Methodology::VisualInspection, "statistical"),

    // Reading an assertion out of a document, rather than deriving or
    // measuring it.
    ("extraction", Methodology::Extraction, "statistical"),
    ("llm_extraction", Methodology::Extraction, "statistical"),
    ("literature_synthesis", Methodology::Extraction, "statistical"),
    ("legal_document_review", Methodology::Extraction, "statistical"),
    ("textbook_assertion", Methodology::Extraction, "statistical"),

    ("formal_proof", Methodology::FormalProof, "deductive"),
    ("proof", Methodology::FormalProof, "deductive"),
    ("mathematical_proof", Methodology::FormalProof, "deductive"),

    ("expert_elicitation", Methodology::Heuristic, "abductive"),
    ("expert", Methodology::Heuristic, "abductive"),
    ("testimonial", Methodology::Heuristic, "abductive"),
    ("heuristic", Methodology::Heuristic, "abductive"),
];

fn parse_evidence_type(s: &str, source_url: Option<&str>) -> Result<EvidenceType, String> {
    match s.to_lowercase().as_str() {
        "empirical" => Ok(EvidenceType::Observation {
            observed_at: chrono::Utc::now(),
            method: "empirical".to_string(),
            location: None,
        }),
        "statistical" | "logical" | "circumstantial" => Ok(EvidenceType::Document {
            source_url: source_url.map(String::from),
            mime_type: "text/plain".to_string(),
            checksum: None,
        }),
        "testimonial" => Ok(EvidenceType::Testimony {
            source: source_url.unwrap_or("unknown").to_string(),
            testified_at: chrono::Utc::now(),
            verification: None,
        }),
        other => Err(format!(
            "unknown evidence type: {other}. Expected: empirical, statistical, logical, testimonial, circumstantial"
        )),
    }
}

/// The most dataset rows `get_claim` lists for one claim (the oldest first);
/// a row is up to about 21 KB at the validator's bounds, so this keeps the
/// response under about 700 KB however many rows are attached. More is
/// reported as `datasets_truncated`.
const GET_CLAIM_MAX_DATASETS: usize = 32;

/// The evidence type a submission's evidence row is stored as.
///
/// `evidence_type` is parsed (and so validated) whether or not a `dataset` is
/// given: it still names the calibration weight and the DS wiring's evidence
/// category. A `dataset` only decides the STORED variant, which becomes
/// [`EvidenceType::Dataset`], normalised and validated by
/// [`EvidenceType::dataset`] (backlog c8beb101). Runs before anything is
/// written, so a bad dataset refuses the call (or, in a batch, its entry) and
/// writes nothing.
fn submission_evidence_type(
    evidence_type: &str,
    source_url: Option<&str>,
    dataset: Option<&crate::types::DatasetEvidenceParams>,
) -> Result<EvidenceType, McpError> {
    let parsed = parse_evidence_type(evidence_type, source_url).map_err(invalid_params)?;
    match dataset {
        Some(d) => {
            EvidenceType::dataset(d.clone().into()).map_err(|e| invalid_params(e.to_string()))
        }
        None => Ok(parsed),
    }
}

/// The largest claim content, in bytes, the claim-writing tools accept. The
/// same cap as the HTTP twins (`epigraph-api` `routes/submit.rs` and
/// `routes/batch.rs`, `MAX_CLAIM_CONTENT_LENGTH`), so the two transports agree
/// on what a claim may be. Document ingest (`ingest_document*`) has its own,
/// larger cap and does not go through this check.
pub const MAX_CLAIM_CONTENT_LENGTH: usize = 65_536;

/// Refuse claim `content` longer than [`MAX_CLAIM_CONTENT_LENGTH`] bytes as the
/// caller's error. Run it before anything is resolved, embedded or written.
pub(crate) fn check_claim_content_length(content: &str) -> Result<(), McpError> {
    if content.len() > MAX_CLAIM_CONTENT_LENGTH {
        return Err(invalid_params(format!(
            "content is {} bytes; the maximum is {MAX_CLAIM_CONTENT_LENGTH} bytes",
            content.len()
        )));
    }
    Ok(())
}

fn success_json(value: &impl serde::Serialize) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(value).map_err(internal_error)?,
    )]))
}

pub async fn submit_claim(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: SubmitClaimParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    success_json(&submit_claim_response(server, viewer, params, auth).await?)
}

/// `submit_claim` as a typed response rather than a serialized tool result.
///
/// `batch_submit_claims` calls this per entry and returns each entry's FULL
/// response (backlog 73657204). It used to call [`submit_claim`] and re-parse
/// the JSON text for `claim_id` alone, discarding truth_value, content_hash,
/// embedded and the whole Dempster-Shafer block for every batch entry.
pub(crate) async fn submit_claim_response(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: SubmitClaimParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<SubmitClaimResponse, McpError> {
    let sub = match prepare_submission(server, viewer, params, auth).await? {
        PreparedSubmission::NearDuplicate {
            existing_id,
            distance,
            mut sub,
        } => {
            match corroborate_submission(server, viewer, existing_id, distance, &mut sub).await? {
                Some(response) => return Ok(response),
                // Refused: `sub` now carries the refusal (and, when its
                // readers may read the match, the `near-duplicate` label), and
                // is inserted as the caller's own claim.
                None => *sub,
            }
        }
        PreparedSubmission::Fresh(sub) => *sub,
    };
    let mut tx = crate::claim_helper::begin_author_stamped_tx_for(
        server,
        sub.author,
        "submit_claim",
        sub.tenancy.operator_grant.as_ref(),
    )
    .await?;
    // A team written through the author's human (D-V3) is read through too, for
    // this write only: the DS wiring and the read-backs ask about the claim
    // through the caller's viewer, and must see the row this call wrote.
    let granted =
        crate::claim_helper::write_viewer(server, viewer, sub.author.agent_id(), &sub.tenancy)
            .await?;
    let viewer = granted.as_ref().unwrap_or(viewer);
    let written = write_submission(&mut tx, server, viewer, &sub.to_write(), "submit_claim")
        .await
        .map_err(write_submission_error)?;
    if written.was_created {
        let recorded = crate::write_identity::write_actor(Some(sub.author.agent_id()), auth);
        epigraph_db::WriteRecord::claim_created(
            &mut tx,
            &recorded,
            written.claim.id.as_uuid(),
            &sub.content_hash,
        )
        .await;
    }
    // COMMIT. Everything after this line is post-commit and best-effort.
    tx.commit().await.map_err(internal_error)?;
    finish_submission(server, viewer, sub, written, "submit_claim").await
}

/// `stage_candidate_claim`: [`submit_claim_response`]'s write with the claim
/// stored as a candidate (migration 417, backlog d24e7189). It never adds to
/// an existing claim: a near-duplicate or a repeat of the author's own claim
/// is refused and nothing is written.
pub(crate) async fn stage_claim_response(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: SubmitClaimParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<SubmitClaimResponse, McpError> {
    const TOOL: &str = "stage_candidate_claim";
    let already_there = |id: Uuid| {
        invalid_params(format!(
            "claim {id} already says this, so nothing was staged. Use update_with_evidence to \
             add evidence to it, or change the content."
        ))
    };
    let sub = match prepare_submission(server, viewer, params, auth).await? {
        PreparedSubmission::NearDuplicate { existing_id, .. } => {
            return Err(already_there(existing_id));
        }
        PreparedSubmission::Fresh(sub) => *sub,
    };
    let mut tx = crate::claim_helper::begin_author_stamped_tx_for(
        server,
        sub.author,
        TOOL,
        sub.tenancy.operator_grant.as_ref(),
    )
    .await?;
    let granted =
        crate::claim_helper::write_viewer(server, viewer, sub.author.agent_id(), &sub.tenancy)
            .await?;
    let viewer = granted.as_ref().unwrap_or(viewer);
    let mut write = sub.to_write();
    write.staged = true;
    let written = write_submission(&mut tx, server, viewer, &write, TOOL)
        .await
        .map_err(write_submission_error)?;
    if !written.was_created {
        // Dropped, not committed: the existing claim is left as it is.
        return Err(already_there(written.claim.id.as_uuid()));
    }
    tx.commit().await.map_err(internal_error)?;
    finish_submission(server, viewer, sub, written, TOOL).await
}

/// The novelty gate matched `existing_id`: attach this submission's evidence
/// to it as corroboration (`novelty_gate::corroborate`, backlog 4f4c6175) and
/// answer with the existing claim, or, when the caller may not attach there
/// (backlogs 5578f693, fef24216), record the refusal on `sub` (and flag it
/// `near-duplicate` when its readers may read the match), and answer `None` so
/// the caller inserts it as its own claim.
/// `sub.pending_embedding` already holds the gate's vector, so that insert
/// pays for no second embedding.
async fn corroborate_submission(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    existing_id: Uuid,
    distance: Option<f64>,
    sub: &mut Submission,
) -> Result<Option<SubmitClaimResponse>, McpError> {
    let evidence = submission_evidence(server, &sub.to_write(), ClaimId::from_uuid(existing_id));
    let outcome = crate::tools::novelty_gate::corroborate(
        server,
        viewer,
        sub.author,
        existing_id,
        crate::tools::novelty_gate::CorroboratingEvidence {
            evidence: &evidence,
            source_url: sub
                .params
                .source_url
                .as_deref()
                .or_else(|| EvidenceRepository::source_url_of(&evidence.evidence_type)),
            strength: sub.confidence,
            tenancy: &sub.tenancy,
            distance,
            tool: "submit_claim",
        },
    )
    .await?;
    let crate::tools::novelty_gate::CorroborationOutcome::Attached { evidence_id } = outcome else {
        // Labelled only when the claim's readers may read the match too
        // (`novelty_gate::neighbour_covers_write`).
        if outcome.flags_near_duplicate()
            && !sub.params.labels.iter().any(|l| l == "near-duplicate")
        {
            sub.params.labels.push("near-duplicate".to_string());
        }
        sub.corroboration = Some(outcome.report(existing_id));
        return Ok(None);
    };
    let existing =
        crate::tools::novelty_gate::read_back_after_attach(server, viewer, existing_id).await;
    Ok(Some(SubmitClaimResponse {
        claim_id: existing_id.to_string(),
        // The existing claim's own truth_value: a corroboration never writes it.
        truth_value: existing.as_ref().map(|c| c.truth_value.value()),
        content_hash: existing
            .as_ref()
            .map(|c| ContentHasher::to_hex(&c.content_hash)),
        embedded: false,
        belief: None,
        plausibility: None,
        pignistic_prob: None,
        frame_id: None,
        // The caller is TOLD this is not an insert, and what became of each
        // input it sent (backlog a3e63a12).
        deduplicated: Some(dedup_block(
            DedupBy::NoveltyGate,
            existing_id,
            &sub.params,
            evidence_id.is_some(),
        )),
        visibility: None,
        owner_group_id: None,
        visibility_note: None,
        // About the SUBMITTED text, on every path.
        atomicity: crate::types::AtomicityWarning::for_content(&sub.params.content),
        gate_skipped: None,
        corroboration: Some(outcome.report(existing_id)),
    }))
}

/// The `deduplicated` block for a `submit_claim` answered with an existing
/// claim (backlog a3e63a12). Each list is what the path in question ACTUALLY
/// does with the input, read off the code below, not what one might expect:
///
/// * [`DedupBy::NoveltyGate`] — the submission CORROBORATES the existing claim
///   (`corroborate_submission`, backlog 4f4c6175): an Evidence row
///   (evidence_data, evidence_type, a dataset, and source_url in
///   `evidence.source_url`) and its BBA (confidence) are written on it. Its
///   wording, methodology, reasoning and labels are written nowhere: no claim
///   row and no reasoning trace. When `evidence_written` is false (the caller's
///   group had attached the same evidence body already) nothing is written and
///   every input is discarded.
/// * [`DedupBy::ContentHash`] — `write_submission` still runs in full on the
///   existing claim: `update_labels_conn` UNIONS the labels in; a new Evidence
///   row (evidence_data, evidence_type, and source_url in `evidence.source_url`)
///   and a new ReasoningTrace (methodology, reasoning,
///   confidence) are written and linked by DERIVED_FROM / HAS_TRACE edges. The
///   trace becomes the claim's canonical trace only if it had none. The DS
///   auto-wire is skipped (`was_created` is false), so none of it moves the
///   existing belief. `novelty_threshold` is never consulted: the exact-content
///   pre-check skips the gate. `source_url` is stored in `evidence.source_url`
///   for every evidence type, `empirical` included (whose evidence type has no
///   URL slot of its own, `parse_evidence_type`) — true of a fresh insert as
///   well. It is also the source identity the combine step uses to fold a
///   re-observation of the same source cautiously (backlog 4c42c0bf). A hit
///   whose `evidence_data` the claim already holds in the evidence row's
///   tenancy gets no block at all: the evidence row would duplicate one, so
///   the call is refused and writes nothing ([`evidence_data_already_on_claim`],
///   backlog 24719c37).
///
/// Only supplied inputs are listed; see `types::Deduplicated`. On a
/// novelty-gate hit `novelty_threshold` is the input that DECIDED the hit, so
/// it is listed in neither.
fn dedup_block(
    by: DedupBy,
    existing_claim_id: Uuid,
    params: &SubmitClaimParams,
    evidence_written: bool,
) -> Deduplicated {
    let mut applied: Vec<&'static str> = Vec::new();
    let mut discarded: Vec<&'static str> = Vec::new();
    match by {
        DedupBy::NoveltyGate => {
            discarded.extend(["content", "methodology"]);
            let evidence_inputs = if evidence_written {
                &mut applied
            } else {
                &mut discarded
            };
            evidence_inputs.extend(["evidence_data", "evidence_type", "confidence"]);
            if params.source_url.is_some() {
                evidence_inputs.push("source_url");
            }
            if params.dataset.is_some() {
                evidence_inputs.push("dataset");
            }
            if params.reasoning.is_some() {
                discarded.push("reasoning");
            }
            if !params.labels.is_empty() {
                discarded.push("labels");
            }
        }
        DedupBy::ContentHash => {
            applied.extend([
                "methodology",
                "evidence_data",
                "evidence_type",
                "confidence",
            ]);
            if params.source_url.is_some() {
                applied.push("source_url");
            }
            if params.reasoning.is_some() {
                applied.push("reasoning");
            }
            if !params.labels.is_empty() {
                applied.push("labels");
            }
            if params.dataset.is_some() {
                applied.push("dataset");
            }
            if params.novelty_threshold.is_some() {
                discarded.push("novelty_threshold");
            }
        }
    }
    Deduplicated {
        by,
        existing_claim_id: existing_claim_id.to_string(),
        inputs_applied: applied,
        inputs_discarded: discarded,
    }
}

/// What [`prepare_submission`] decided.
enum PreparedSubmission {
    /// The novelty gate matched `existing_id` at `distance`: the submission
    /// corroborates it, or, when it may not, is written as its own flagged
    /// claim (`corroborate_submission`). Nothing is written yet.
    NearDuplicate {
        existing_id: Uuid,
        distance: Option<f64>,
        sub: Box<Submission>,
    },
    /// A submission to write.
    Fresh(Box<Submission>),
}

/// Everything [`write_submission`] and [`finish_submission`] need, computed once
/// by [`prepare_submission`] before any transaction opens.
struct Submission {
    params: SubmitClaimParams,
    author: crate::write_identity::WriteIdentity,
    agent_id: Uuid,
    signer_agent_id: Uuid,
    agent_id_typed: AgentId,
    pub_key: [u8; 32],
    confidence: f64,
    weight: f64,
    raw_truth: f64,
    claim: Claim,
    content_hash: [u8; 32],
    methodology: Methodology,
    evidence_type: EvidenceType,
    pending_embedding: Option<String>,
    /// The resolved `visibility` / `group_id` (docs/tenancy/claim-visibility-controls.md).
    tenancy: epigraph_db::ResolvedWriteDecl,
    /// Why the novelty gate could not run, when it should have (backlog
    /// 8482b8fc). Reported on the response.
    gate_skipped: Option<crate::tools::novelty_gate::GateSkip>,
    /// How the write path classified this submission, recorded on its
    /// verb-edge (`AUTHORED` or `CORROBORATED`) for `memory_health_stats`
    /// (backlog c9e81bb0).
    gate: crate::tools::novelty_gate::GateTelemetry,
    /// Why a near-duplicate was inserted instead of corroborating the claim the
    /// gate matched (backlogs 5578f693, fef24216). Reported on the response.
    corroboration: Option<crate::types::Corroboration>,
}

impl Submission {
    /// What the service crate's [`write_submission`] writes of this
    /// submission. Taken at the write, not in [`prepare_submission`]:
    /// [`corroborate_submission`] may still add the `near-duplicate` label.
    fn to_write(&self) -> epigraph_service::claims::Submission<'_> {
        epigraph_service::claims::Submission {
            agent_id: self.agent_id,
            agent_id_typed: self.agent_id_typed,
            signer_agent_id: self.signer_agent_id,
            pub_key: self.pub_key,
            confidence: self.confidence,
            weight: self.weight,
            claim: &self.claim,
            labels: &self.params.labels,
            methodology: self.methodology,
            submitted_methodology: &self.params.methodology,
            reasoning_type: trace_reasoning_type(&self.params.methodology, self.methodology),
            reasoning: self.params.reasoning.as_deref(),
            evidence_data: &self.params.evidence_data,
            evidence_type: &self.evidence_type,
            source_url: self.params.source_url.as_deref(),
            tenancy: &self.tenancy,
            gate: self.gate.properties(),
            staged: false,
        }
    }
}

/// This server's answer to a refused or failed [`write_submission`].
fn write_submission_error(e: WriteSubmissionError) -> McpError {
    match e {
        WriteSubmissionError::EvidenceDataAlreadyOnClaim { claim_id } => {
            evidence_data_already_on_claim(claim_id)
        }
        WriteSubmissionError::Service(e) => from_service(e),
    }
}

/// Phase 1 of a submission: validation, the signed [`Claim`], and the write-side
/// novelty gate. Nothing is written.
///
/// # Why a submission is three phases
///
/// `submit_claim` is also the first write of `resolve_backlog_item`, and that tool
/// must commit its resolution claim, its `justifies` edges and the original's
/// `resolved` label as ONE fact. It used to call `submit_claim` whole, which
/// committed the resolution claim on its own transaction before the edges and
/// the label patch ran, so a failure after it left a resolution claim for an item
/// still reading as open. Splitting the pipeline lets that caller run
/// [`write_submission`] on its own transaction and share one code path with
/// `submit_claim` rather than a copy of it.
async fn prepare_submission(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    mut params: SubmitClaimParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<PreparedSubmission, McpError> {
    // The size cap FIRST: before the author is resolved, before the novelty
    // gate embeds the content and before any write. `submit_claim`,
    // `batch_submit_claims` (per entry) and `resolve_backlog_item` all pass
    // through here.
    check_claim_content_length(&params.content)?;
    // Refused, not clamped, before anything is resolved or written.
    let confidence = crate::errors::unit_interval("confidence", params.confidence)?;
    let methodology = parse_methodology(&params.methodology).map_err(invalid_params)?;
    let evidence_type = submission_evidence_type(
        &params.evidence_type,
        params.source_url.as_deref(),
        params.dataset.as_ref(),
    )?;

    // Label validation runs HERE — before any write — not at the
    // `ClaimRepository::update_labels` call further down. The repo layer
    // refuses unexpanded shell syntax either way (backlog f6310444), but that
    // call happens AFTER `create_claim_idempotent` has already persisted the
    // claim, so a guard there returns an error while leaving an ORPHAN claim
    // behind: a row with none of the labels the caller asked for, and nothing
    // marking it as the residue of a failed submission. That is the same
    // "guard after the write" shape this branch's own HTTP tests assert must
    // not happen (they check the 400 AND `COUNT(*) = 0`).
    //
    // `batch_submit_claims` delegates here per entry, so this also bounds a
    // bad label's blast radius to its own index instead of leaving one orphan
    // per rejected row.
    epigraph_db::reject_unexpanded_labels(&params.labels).map_err(db_caller_error)?;

    // The AUTHOR is the request's own principal (batch H-b, D1): the caller over
    // HTTP, this server's agent on stdio. The SIGNER stays this server's key; the
    // two are recorded apart (`claims.signer_id`, `evidence.signer_id`).
    let author = server.write_identity(auth, viewer).await?;
    let agent_id = author.agent_id();
    // Visibility BEFORE the novelty gate and before any transaction: a refused
    // team (reader membership, not a member) costs no embedding call and writes
    // nothing, and a team written through the author's human must be stamped
    // into the transaction (`begin_author_stamped_tx_for`).
    let tenancy = crate::claim_helper::resolve_claim_visibility(
        server,
        agent_id,
        params.visibility.as_deref(),
        params.group_id.as_deref(),
    )
    .await?;
    let agent_id_typed = AgentId::from_uuid(agent_id);
    let signer_agent_id = server.signer_agent_id().await?;
    let pub_key = server.signer.public_key();

    // `confidence` is the caller's own number, so it is an agent assessment
    // (backlog 331f7e57), weighted as testimony by the served calibration
    // (`CALIBRATION_PATH`, else the compiled-in copy; backlog d83b998a).
    // `params.evidence_type` describes the evidence row, not this weight.
    let weight = epigraph_engine::calibration::agent_assessment_weight();
    let raw_truth = (confidence * weight).clamp(0.01, 0.99);
    let truth_value = TruthValue::clamped(raw_truth);

    let mut claim = Claim::new(params.content.clone(), agent_id_typed, pub_key, truth_value);
    let content_hash = ContentHasher::hash(params.content.as_bytes());
    claim.content_hash = content_hash;
    claim.signature = Some(
        server
            .signer
            .sign_entity(epigraph_crypto::SignedEntity::Claim, &content_hash),
    );

    // Write-side semantic novelty gate (backlog 1bcaed94, Task 6.4). Runs
    // ONLY on genuinely new content: a read-only content-hash existence
    // check happens FIRST so an exact-content resubmit takes the existing
    // create_claim_idempotent dedup path unchanged (no embedding call, no
    // gate, byte-identical to pre-gate behavior — the gate augments that
    // path, it does not replace it). See crate::tools::novelty_gate. Both the
    // probe and the gate read as the CALLER, so a resubmit or near-duplicate of
    // the caller's own group-private claim is found.
    let is_exact_resubmit =
        crate::tools::novelty_gate::exact_resubmit_probe(server, viewer, &content_hash, agent_id)
            .await?;
    let mut pending_embedding: Option<String> = None;
    let mut gate_skipped: Option<crate::tools::novelty_gate::GateSkip> = None;
    let mut near_duplicate: Option<(Uuid, Option<f64>)> = None;
    let mut gate = crate::tools::novelty_gate::GateTelemetry::exact_resubmit();
    if !is_exact_resubmit {
        let novelty_threshold = params
            .novelty_threshold
            .unwrap_or(crate::tools::novelty_gate::DEFAULT_NOVELTY_THRESHOLD);
        match crate::tools::novelty_gate::decide(
            server,
            viewer,
            server.embedder.as_ref(),
            &params.content,
            novelty_threshold,
            &params.labels,
        )
        .await
        {
            // The gate could not run: fall through exactly as before this
            // feature existed (insert, then embed best-effort post-insert),
            // and say so on the response (backlog 8482b8fc).
            Err(skip) => {
                gate_skipped = Some(skip);
                gate = crate::tools::novelty_gate::GateTelemetry::skipped(skip);
            }
            Ok(verdict) => {
                // Measured against the neighbours the claim's own audience can
                // read: the verb-edge carrying it has that audience.
                gate = crate::tools::novelty_gate::GateTelemetry::of_verdict(&verdict, &tenancy);
                let crate::tools::novelty_gate::GateVerdict {
                    decision,
                    embedding: pgvec,
                    nearest_distance,
                    ..
                } = verdict;
                // Every decision keeps the already-generated, pgvector-formatted
                // embedding, so an insert below (a fresh claim, a flagged one,
                // or a near-duplicate that may not corroborate) stores it
                // directly instead of paying for a second embedding call.
                pending_embedding = Some(pgvec);
                if let crate::tools::novelty_gate::GateDecision::ReturnExisting(existing_id) =
                    decision
                {
                    // Semantic duplicate. Phase 1 writes nothing (see this
                    // function's doc): the caller corroborates `existing_id`
                    // with this submission's evidence, or inserts it flagged
                    // when it may not (`corroborate_submission`). The match is
                    // corpus-wide, so `existing_id` may be another agent's
                    // claim; `resolve_backlog_item` never gets here (it passes
                    // novelty_threshold = 0.0).
                    near_duplicate = Some((existing_id, nearest_distance));
                }
                if matches!(
                    decision,
                    crate::tools::novelty_gate::GateDecision::InsertFlagged
                ) && !params.labels.iter().any(|l| l == "near-duplicate")
                {
                    params.labels.push("near-duplicate".to_string());
                }
            }
        }
    }

    let sub = Box::new(Submission {
        params,
        author,
        agent_id,
        signer_agent_id,
        agent_id_typed,
        pub_key,
        confidence,
        weight,
        raw_truth,
        claim,
        content_hash,
        methodology,
        evidence_type,
        pending_embedding,
        tenancy,
        gate_skipped,
        gate,
        corroboration: None,
    });
    Ok(match near_duplicate {
        Some((existing_id, distance)) => PreparedSubmission::NearDuplicate {
            existing_id,
            distance,
            sub,
        },
        None => PreparedSubmission::Fresh(sub),
    })
}

/// Phase 3 of a submission, after COMMIT: the best-effort embedding (CLAUDE.md's
/// policy) and the response.
async fn finish_submission(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    sub: Submission,
    written: WrittenSubmission,
    tool_name: &'static str,
) -> Result<SubmitClaimResponse, McpError> {
    let Submission {
        params,
        agent_id,
        raw_truth,
        content_hash,
        mut pending_embedding,
        gate_skipped,
        corroboration,
        ..
    } = sub;
    let WrittenSubmission {
        claim,
        was_created,
        ds,
        tenancy,
    } = written;
    let claim_uuid = claim.id.as_uuid();

    // EMBEDDING. Gated on `was_created` OR "the canonical row is missing its
    // vector", never on `was_created` alone.
    //
    // `was_created` alone is what made the orphan repair half a repair. A
    // production orphan committed its claim and lost its trace to the 42501
    // BEFORE this post-commit embed ran, so it carries `is_current = true` AND
    // `embedding IS NULL` — CLAUDE.md's `live_missing` violation. The retry that
    // repairs its provenance took the `was_created == false` branch, which
    // returned `{"embedded": false}` with HTTP success and a comment asserting
    // "canonical embedding already exists". For that row the comment was false
    // and the claim stayed invisible to `recall()` forever.
    //
    // `claim_text_if_embedding_missing` is the gate rather than a bare
    // `embedding IS NULL` read because the embedded population excludes
    // telemetry and sealed rows — see `EMBEDDABLE_POPULATION` in
    // `epigraph-db/src/repos/claim.rs`. A read failure means we cannot tell, and
    // the conservative answer is not to embed (the maintenance backfill
    // enumerates the same population and will pick it up).
    let embed_text: Option<String> = if was_created {
        Some(params.content.clone())
    } else {
        // As the caller: a dedup hit on its own group-private claim must see
        // that the vector is missing (the plain pool could not see the row).
        match crate::claim_helper::claim_text_if_embedding_missing_as_caller(
            server, viewer, claim_uuid,
        )
        .await
        {
            Ok(text) => text,
            Err(e) => {
                tracing::warn!(
                    claim_id = %claim_uuid,
                    "could not read whether the canonical claim still needs an embedding; \
                     skipping the repair embed: {e}"
                );
                None
            }
        }
    };

    // The store runs on an AUTHOR-STAMPED connection, not on `server.pool`: the
    // `UPDATE claims SET embedding` is governed by `claims_tenancy`'s WITH CHECK
    // and is refused on an unstamped session, silently, because the embed is
    // best-effort. See `claim_helper::embed_claim_author_stamped` for the
    // measurement and for why the provider call stays outside the transaction.
    //
    // Both arms go through it: the novelty gate's already-generated vector when
    // there is one (no second OpenAI call), and a fresh `generate` otherwise —
    // the gate's own embedder-failure path and the repair arm, where the
    // exact-resubmit shortcut means the gate never ran. The previous fallback,
    // `McpEmbedder::embed_and_store`, stores through the embedder's OWN
    // unstamped pool and is therefore refused in exactly the same way.
    let embedded = match embed_text {
        None => false,
        Some(text) => {
            crate::claim_helper::embed_claim_author_stamped(
                server,
                agent_id,
                claim_uuid,
                &text,
                pending_embedding.take(),
                tool_name,
            )
            .await
        }
    };

    // A resubmit reports the CANONICAL truth, not this submission's raw value.
    let final_truth = if was_created {
        ds.as_ref()
            .map(|d| d.pignistic_prob.clamp(0.01, 0.99))
            .unwrap_or(raw_truth)
    } else {
        claim.truth_value.value()
    };

    Ok(SubmitClaimResponse {
        claim_id: claim_uuid.to_string(),
        truth_value: Some(final_truth),
        content_hash: Some(ContentHasher::to_hex(&content_hash)),
        embedded,
        belief: ds.as_ref().map(|d| d.belief),
        plausibility: ds.as_ref().map(|d| d.plausibility),
        pignistic_prob: ds.as_ref().map(|d| d.pignistic_prob),
        frame_id: ds.as_ref().map(|d| d.frame_id.to_string()),
        // `was_created` from the idempotent create, not the read-only
        // pre-check: it is what decided whether DS ran, and it also covers a
        // concurrent writer landing the same content between the two.
        deduplicated: (!was_created)
            .then(|| dedup_block(DedupBy::ContentHash, claim_uuid, &params, true)),
        visibility: Some(tenancy.visibility.to_string()),
        owner_group_id: Some(tenancy.owner_group_id.to_string()),
        visibility_note: tenancy.note,
        // Warn-only (backlog 72850d43): the claim above is already committed.
        atomicity: crate::types::AtomicityWarning::for_content(&params.content),
        gate_skipped: gate_skipped.map(|reason| crate::types::GateSkipped { reason }),
        corroboration,
    })
}

pub async fn query_claims(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: QueryClaimsParams,
) -> Result<CallToolResult, McpError> {
    let limit = params.limit.unwrap_or(20).clamp(1, 100);
    let min = params.min_truth.unwrap_or(0.0);
    let max = params.max_truth.unwrap_or(1.0);

    // Retirement state defaults to current-only. This tool is used as an
    // assessment-queue proxy (`query_claims(max_truth=0.4)`), and returning
    // superseded/refuted claims made already-resolved work resurface every
    // cycle (backlog a85ee585). `currency` is the one parameter the
    // query_claims* family shares (backlog 5179afe6); `is_current` is its
    // deprecated alias, `false` meaning superseded only.
    let is_current = Currency::resolve(
        params.currency,
        params.is_current.map(|c| {
            if c {
                Currency::Current
            } else {
                Currency::Superseded
            }
        }),
        "is_current",
    )
    .map_err(invalid_params)?
    .is_current_filter();

    // Filter by the BELIEF SCORE range AND retirement state in SQL (before
    // LIMIT) so matching claims outside the most-recent `limit` rows are still
    // reachable (bug 5a55a48e) and excluded rows don't consume the limit
    // budget. The score is the DS pignistic probability when the claim has a
    // DS cache, else `truth_value` — the same score `recall`'s `min_truth`
    // gates on (GitHub #395). This used to filter the stale authored
    // `truth_value`, so a refuted claim (BetP 0.18, `truth_value` 0.78) never
    // entered a `max_truth=0.4` assessment queue.
    //
    // `exclude_spine` drops every claim at properties.level 0-2 (document
    // spine nodes, and workflow thesis/phase/step nodes too) in the same
    // pre-LIMIT pass: on the `max_truth=0.4` queue the spine paragraphs were
    // most of the page (backlog 31e7b727). Off unless the caller asks.
    let exclude_spine = params.exclude_spine.unwrap_or(false);

    // The created_at window and offset (backlog 24caecaa): bound in SQL before
    // LIMIT, inside the same viewer-filtered statement, so paging by offset
    // lists every readable claim created in the window. Both refusals run
    // before any statement, so they cannot depend on what the caller may see.
    let window = epigraph_db::CreatedWindow {
        after: params.created_after,
        before: params.created_before,
    };
    if window.is_inverted() {
        return Err(invalid_params(
            "created_after is later than created_before; no claim can be created in that window",
        ));
    }
    let offset = params.offset.unwrap_or(0);
    if offset < 0 {
        return Err(invalid_params("offset must not be negative"));
    }

    let mut read = server.read_as(viewer, "query_claims").await?;
    let claims = ClaimRepository::list_by_belief_range(
        &mut *read,
        viewer,
        min,
        max,
        is_current,
        limit,
        offset,
        exclude_spine,
        window,
    )
    .await
    .map_err(internal_error)?;

    // No per-id access map. `list_by_belief_range` is spliced with `viewer`, so
    // a claim this caller may not read is not in `claims`. The map existed to
    // fail closed on an id the batch helper skipped — a hazard created by
    // doing the check in a second pass keyed by id, which no longer happens.
    let ids: Vec<Uuid> = claims.iter().map(|(c, _)| c.id.as_uuid()).collect();

    // Populate labels via a single batch round-trip for all returned ids
    // (backlog babd5904: this handler previously hardcoded `labels: Vec::new()`
    // while get_claim on the same id returned them). Batch fetch avoids the
    // N+1 fan-out of per-claim get_labels calls; the helper does NOT filter on
    // is_current, so an explicit `is_current=false` request keeps its labels,
    // matching get_labels' label source. A missing id → no labels.
    let labels_map = ClaimRepository::labels_by_ids(&mut *read, viewer, &ids)
        .await
        .map_err(internal_error)?;
    let uncommitted =
        epigraph_db::CandidateStateRepository::uncommitted_among(&mut read, viewer, &ids, &[])
            .await
            .map_err(internal_error)?;
    read.commit().await.map_err(internal_error)?;

    let results: Vec<ClaimResponse> = claims
        .into_iter()
        .map(|(c, score)| {
            let id = c.id.as_uuid();
            ClaimResponse {
                id: id.to_string(),
                content: c.content.clone(),
                truth_value: c.truth_value.value(),
                agent_id: c.agent_id.as_uuid().to_string(),
                content_hash: ContentHasher::to_hex(&c.content_hash),
                created_at: c.created_at.to_rfc3339(),
                labels: labels_map.get(&id).cloned().unwrap_or_default(),
                // The row's real retirement state, not a hardcoded `true` /
                // `None` (backlog a85ee585) — `list_by_belief_range`
                // projects both columns.
                is_current: c.is_current,
                supersedes: c.supersedes.map(|s| s.as_uuid().to_string()),
                // What min_truth / max_truth were compared against.
                belief_score: Some(score),
                candidate_state: uncommitted.state_of(id),
            }
        })
        .collect();

    success_json(&results)
}

pub async fn get_claim(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: GetClaimParams,
) -> Result<CallToolResult, McpError> {
    let id = parse_uuid(&params.claim_id)?;
    let claim_id = ClaimId::from_uuid(id);

    // Resolve the optional (frame, perspective) lens up front (both-or-neither,
    // parse, existence) so a bad lens fails fast before any belief compute.
    let lens = crate::tools::lens::resolve_lens(
        params.frame_id.as_deref(),
        params.perspective_id.as_deref(),
    )?;
    let viewer_lens = crate::tools::lens::wants_viewer_lens(
        params.viewer_lens,
        params.frame_id.as_deref(),
        params.perspective_id.as_deref(),
    )?;
    // The claim's own reads on ONE connection stamped with the caller's
    // viewer: on the plain pool row security admits public rows only, so a
    // member's own group-private claim would read as not found.
    let mut read = server.read_as(viewer, "get_claim").await?;
    if let Some((frame_id, perspective_id)) = lens {
        crate::tools::lens::validate_lens_exists(&mut read, viewer, frame_id, perspective_id)
            .await?;
    }

    let (claim, labels) = ClaimRepository::get_by_id_with_labels(&mut *read, viewer, claim_id)
        .await
        .map_err(internal_error)?
        .ok_or_else(|| invalid_params(format!("claim {id} not found")))?;
    // The `ok_or_else` above is now the ONLY outcome for a claim this viewer
    // cannot read: `get_by_id_with_labels` filters, and the redaction pass that
    // used to turn an already-fetched row into `("[REDACTED]", "")` is gone. A
    // private claim and a nonexistent uuid therefore produce the same error.
    let content = claim.content.clone();
    let content_hash = ContentHasher::to_hex(&claim.content_hash);
    // Cached CDST classification ('supported' | 'contradicted' |
    // 'not_enough_info' | null). Flattened onto the standard claim response so
    // existing `ClaimResponse` consumers are unaffected.
    let classification = ClaimRepository::get_classification(&mut *read, viewer, id)
        .await
        .map_err(internal_error)?;
    // The open challenges on it this caller can read, always (possibly 0): a
    // reader's cue to call `list_challenges`, with no effect on belief
    // (backlog 9bc507f2).
    let open_challenge_count =
        epigraph_db::ChallengeRepository::open_counts_by_claim_ids(&mut *read, viewer, &[id])
            .await
            .map_err(internal_error)?
            .remove(&id)
            .unwrap_or(0);
    // The typed retirement record (migration 398; backlog 5f0c974a): which
    // relation a retired claim's retirement asserts and, for a retraction,
    // the retracting claim, which is named only when this caller may read it.
    // Absent for a current claim and for a retirement not yet typed.
    let retirement = ClaimRepository::retirement_record(&mut *read, viewer, id)
        .await
        .map_err(internal_error)?;

    // A claim stored for review, or rejected by one, says so.
    let candidate_state =
        epigraph_db::CandidateStateRepository::uncommitted_among(&mut read, viewer, &[id], &[])
            .await
            .map_err(internal_error)?
            .state_of(id);

    // The resolution claims that settle something about this claim, and its own
    // record when it is one (migration 471; backlog 915dc064). Absent when
    // there is none the caller can read.
    let resolutions = epigraph_db::ResolutionRepository::for_claim(&mut read, viewer, id)
        .await
        .map_err(internal_error)?;

    // The URLs of the claim's evidence, always (possibly empty): one
    // single-id call to the batched, per-evidence-row-filtered read, so a
    // consumer needs no `get_provenance` to find them (backlog 43ab8c73).
    let source_urls = EvidenceRepository::source_urls_by_claim_ids(&mut *read, viewer, &[id])
        .await
        .map_err(internal_error)?
        .remove(&id)
        .unwrap_or_default();
    // The claim's dataset evidence, always (possibly empty): the structured
    // fields a reader resolves and verifies the data by, without parsing
    // evidence_data (backlog c8beb101). Filtered per evidence row, as the URLs.
    // Capped (the oldest GET_CLAIM_MAX_DATASETS), since anyone who can attach
    // evidence to the claim can attach dataset rows; one more is read so
    // `datasets_truncated` can say there were more.
    let mut datasets = EvidenceRepository::datasets_by_claim_ids(
        &mut *read,
        viewer,
        &[id],
        i64::try_from(GET_CLAIM_MAX_DATASETS + 1).unwrap_or(i64::MAX),
    )
    .await
    .map_err(internal_error)?
    .remove(&id)
    .unwrap_or_default();
    let datasets_truncated = datasets.len() > GET_CLAIM_MAX_DATASETS;
    datasets.truncate(GET_CLAIM_MAX_DATASETS);

    // Additive lensed belief: compute the claim's belief under the chosen lens.
    // Frame/perspective existence is already validated, so a compute failure
    // here is a genuine internal error (single-claim tool → propagate, no
    // page-degrade semantics). On the same stamped read.
    let lensed_belief = match lens {
        Some((frame_id, perspective_id)) => {
            let interval = epigraph_engine::belief_query::get_perspective_belief_conn(
                &mut read,
                viewer,
                id,
                frame_id,
                perspective_id,
            )
            .await
            .map_err(|e| match e {
                epigraph_engine::BeliefQueryError::FrameNotFound(fid) => {
                    invalid_params(format!("frame {fid} not found"))
                }
                // Unreachable in practice — the claim row was fetched above —
                // but mapping it keeps the engine's not-found signal from
                // degrading into a 500 if that ordering ever changes.
                epigraph_engine::BeliefQueryError::ClaimNotFound(cid) => {
                    invalid_params(format!("claim {cid} not found"))
                }
                epigraph_engine::BeliefQueryError::ParseMasses(msg) => {
                    invalid_params(format!("invalid mass function: {msg}"))
                }
                other => internal_error(other),
            })?;
            Some(LensedBelief::from_interval(
                frame_id,
                perspective_id,
                &interval,
            ))
        }
        // The caller's viewer lens (backlog c08ba5fa), on the same stamped
        // read: folded for this caller, never stored.
        None if viewer_lens => {
            crate::tools::lens::viewer_lensed_belief(&mut read, viewer, id).await?
        }
        None => None,
    };
    read.commit().await.map_err(internal_error)?;

    // Who filed it: the same block, from the same repo call, as
    // `GET /api/v1/claims/:id`. It needs the caller's viewer-STAMPED
    // connection (the prompt-snapshot gate reads the session principal), so
    // a server built
    // without a scoped pool omits the block rather than answer it unstamped.
    let authored_by = match server.scoped.as_ref() {
        Some(scoped) => {
            let mut read = scoped.read_as(viewer).await.map_err(internal_error)?;
            let block = epigraph_db::AuthoredByRepository::for_claim(
                &mut read,
                viewer,
                claim.id.as_uuid(),
                claim.agent_id.as_uuid(),
                claim.created_at,
                epigraph_db::PROMPT_SNAPSHOT_AUDIENCE,
            )
            .await
            .map_err(internal_error)?;
            read.commit().await.map_err(internal_error)?;
            Some(block)
        }
        None => None,
    };

    #[derive(serde::Serialize)]
    struct GetClaimResponse {
        #[serde(flatten)]
        claim: ClaimResponse,
        classification: Option<String>,
        open_challenge_count: i64,
        #[serde(skip_serializing_if = "Option::is_none")]
        lensed_belief: Option<LensedBelief>,
        source_urls: Vec<String>,
        datasets: Vec<epigraph_db::DatasetEvidence>,
        /// Present (true) only when the claim has more dataset rows than
        /// `datasets` lists.
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        datasets_truncated: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        authored_by: Option<epigraph_db::AuthoredBy>,
        #[serde(skip_serializing_if = "Option::is_none")]
        retirement: Option<epigraph_db::repos::claim_retraction::RetirementRecord>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        resolutions: Vec<epigraph_db::ResolutionView>,
    }

    success_json(&GetClaimResponse {
        claim: ClaimResponse {
            id: claim.id.as_uuid().to_string(),
            content,
            truth_value: claim.truth_value.value(),
            agent_id: claim.agent_id.as_uuid().to_string(),
            content_hash,
            created_at: claim.created_at.to_rfc3339(),
            labels,
            is_current: claim.is_current,
            supersedes: claim.supersedes.map(|s| s.as_uuid().to_string()),
            belief_score: None,
            candidate_state,
        },
        classification,
        open_challenge_count,
        lensed_belief,
        source_urls,
        datasets,
        datasets_truncated,
        authored_by,
        retirement,
        resolutions,
    })
}

/// Report the crypto state of a claim: does the body still match its stored
/// digest, and did a known key sign that digest.
///
/// # The integrity answer is three-valued, deliberately
///
/// `claims.content_hash` is not `blake3(content)` on every row. The canonical
/// Tier-1 document pipeline binds
/// `compound_content_hash(blake3(text), artifact_seed)` on every thesis,
/// section and paragraph node so that migration 013's
/// `UNIQUE (content_hash, agent_id)` cannot collapse two papers' "Introduction"
/// rows (`epigraph_ingest::common::plan::PlannedClaim::content_hash` is the
/// contract; `epigraph_mcp::tools::ingestion` binds it verbatim). For that class
/// `blake3(content) != stored` holds on *untampered* rows, and the seed is not
/// carried on the claim, so the comparison decides nothing — reported as
/// [`HashCheck::NotApplicable`] rather than as a mismatch.
///
/// Workflow thesis, phase and step rows written since backlog 6178a205 bind the
/// same kind of digest with seed `canonical_name` and carry a
/// `content_hash_scope` marker. That seed IS recoverable: the workflow that
/// wrote the row links it with an `executes` edge in the same transaction, so
/// the digest is re-derived from the executing workflows' `canonical_name`s and
/// the answer is `match` / `mismatch` like a plain row. Only a marked row with no
/// visible executing workflow stays `not_applicable`. Workflow rows written
/// before 6178a205 keep the plain digest, carry no marker, and are compared
/// normally.
///
/// A document seed is deliberately NOT guessed back. `verify_claim` was filed
/// as theatre (backlog `49c17386`) for asserting certainty it did not have;
/// recomputing a compound digest from an inferred seed would reintroduce
/// exactly that, one level deeper. The workflow seed is read off the graph, and
/// a match against it requires a blake3 preimage of the stored digest.
///
/// # A sealed claim is reported as sealed, not as tampered (backlog 0a6ce179)
///
/// The seal (`PrivatizationRepository::seal_claims_conn`) replaces the body
/// with an id sentinel, the digest with BLAKE3 of the CIPHERTEXT, and the
/// signature with the server's v1 signature over that digest (backlog
/// aa366aa6, migration 357). Compared as a plain row, every sealed claim
/// reported `mismatch`, the tampering signal. See [`VerifyClaimReport`] for
/// what a sealed row reports to a member of the sealing group and to anyone
/// else who reads it.
pub async fn verify_claim(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: VerifyClaimParams,
) -> Result<CallToolResult, McpError> {
    let id = parse_uuid(&params.claim_id)?;
    // Every read on ONE connection stamped with the caller's viewer (the plain
    // pool's session sees public rows only).
    let mut read = server.read_as(viewer, "verify_claim").await?;
    let report = verify_claim_report(&mut read, viewer, id)
        .await
        .map_err(from_service)?;
    read.commit().await.map_err(internal_error)?;
    let report = report.ok_or_else(|| invalid_params(format!("claim {id} not found")))?;
    success_json(&report)
}

/// The steps of `ds_auto::auto_wire_ds_update` (and the helpers it calls)
/// whose name the caller may read: each is a literal of ds_auto's own,
/// written as the `"<step>: <cause>"` prefix of its error.
const DS_UPDATE_STEPS: &[&str] = &[
    "assign_claim",
    "binary frame",
    "build BBA",
    "cache_owner_frame_for_claim",
    "combine_multiple",
    "discount",
    "evidence source_url read",
    "evidence_type_weights",
    "fallback get_by_name",
    "frame visibility",
    "get_by_name",
    "get_for_claim_binary_frames",
    "intra_evidence_locality_factor",
    "lock claim",
    "parse stored BBA",
    "serialize BBA",
    "store BBA",
    "store truth_value seed",
    "truth_value seed",
    "update_claim_belief",
];

/// The caller's message for a failed DS wire in `update_with_evidence`.
///
/// `e` is ds_auto's `"<step>: <cause>"`. The cause can be driver text (a
/// constraint, SQL, a host) and stays in the server log (backlog 49863d2c);
/// the step is kept only when it is one of [`DS_UPDATE_STEPS`], so an error
/// of any other shape gets the step-less message (fails closed).
fn ds_wire_failure_message(e: &str) -> String {
    const TAIL: &str = "the claim's Dempster-Shafer belief could not be wired. Rolled back; \
                        nothing from this submission was stored";
    match e.split_once(": ").map(|(step, _)| step) {
        Some(step) if DS_UPDATE_STEPS.contains(&step) => format!("{step}: {TAIL}"),
        _ => TAIL.to_string(),
    }
}

/// The Dempster-Shafer half of attaching one evidence row to a claim, on the
/// caller's author-stamped transaction, AFTER the evidence row was written on
/// it: the frame the evidence is filed on, its BBA combined into the claim's
/// cached belief (`ds_auto::auto_wire_ds_update_filed_on`), and the claim's
/// Beta-Bernoulli track and divergence row. Returns the combination.
///
/// Shared by `update_with_evidence` and the novelty gate's corroboration
/// (`novelty_gate::corroborate`, backlog 4f4c6175), so a corroborating
/// submission's evidence is combined exactly as evidence attached by hand is.
/// It never writes the claim ROW (`truth_value`, `labels`, `content`): that is
/// the caller's decision. `seed_truth` is `ds_auto`'s `seed_truth_prior`: true
/// only when the caller may file the authored `truth_value` as the author's
/// BBA (a writer of the claim's group adding evidence by hand).
///
/// # Errors
/// A caller error for a promoted hypothesis whose filing frame is missing or
/// malformed; the designed `ds_wire_failure_message` text for a failed wire
/// (the cause is logged); an internal error otherwise. The caller drops its
/// transaction, so nothing is written.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn wire_attached_evidence_in_tx(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    claim_id: Uuid,
    agent_id: Uuid,
    evidence: ds_auto::EvidenceSource,
    strength: f64,
    supports: bool,
    seed_truth: bool,
    tool: &'static str,
) -> Result<ds_auto::DsAutoResult, McpError> {
    // `strength` is the CALLER's number, so its BBA is an agent assessment
    // (backlog 331f7e57), weighted as testimony by the served calibration
    // (`CALIBRATION_PATH`, else the compiled-in copy; backlog d83b998a). The
    // evidence type the caller declared is on the evidence row this BBA cites;
    // it describes what was cited and no longer picks the weight: "empirical,
    // 0.9" used to read Bel 0.9 on the caller's say-so.
    let weight = epigraph_engine::calibration::agent_assessment_weight();

    // ── CDST UPDATE — A FAILURE IS A RETURNED ERROR THAT ROLLS EVERYTHING BACK ──
    //
    // #497 ("update_with_evidence best-effort") made this failure non-fatal and
    // disclosed it as `belief_wired: false`. That was right FOR ITS TREE: there
    // the evidence INSERT had already self-committed on the unstamped pool, the
    // wiring ran on a sibling pool connection and was refused in production
    // (`new row violates row-level security policy for table "claim_frames"`),
    // so a fatal error reported total failure for a call whose evidence row the
    // database had kept.
    //
    // Neither premise survives D2. The wiring runs on THIS stamped transaction,
    // so the production refusal it was working around is the thing D2 removes,
    // and the evidence row is uncommitted until everything below succeeds. A
    // failure here therefore leaves NOTHING behind — no evidence, no BBA, no
    // truth write, no labels — and an error is now the complete and truthful
    // answer. Swallowing it instead would commit exactly the BBA-less evidence
    // row the note above explains is worse than nothing (it blocks the identical
    // re-submit via the same-owner evidence de-duplication). The error text keeps
    // the failing step as its prefix (`assign_claim:`, `store BBA:`,
    // `update_claim_belief:`, …), so the caller still learns WHICH step failed,
    // which is the part of #497's disclosure that still has a referent.
    //
    // `submit_claim` still treats its own DS wiring as best-effort, and that is
    // not a discrepancy: there the CLAIM is the primary write and it has already
    // committed in its own transaction before the wire runs, so the claim
    // exists either way. Here the evidence row IS the submission, and it is in
    // the same unit as its BBA.
    //
    // C-1: pass evidence UUID as perspective_id so each evidence gets its own BBA row
    // A hypothesis's status and promotion gate read its status frame
    // (`hypothesis_assessment`, or `research_validity` once promoted), never
    // `binary_truth`, so its evidence is filed there (operator rulings R-8 and
    // R-17, backlog 4146768d). A missing or non-binary status frame is the
    // caller's refusal, with nothing written.
    let file_on = epigraph_engine::promotion::hypothesis_filing_frame(&mut *conn, viewer, claim_id)
        .await
        .map_err(|e| match e {
            epigraph_db::DbError::InvalidData { .. } | epigraph_db::DbError::NotFound { .. } => {
                invalid_params(e.to_string())
            }
            other => internal_error(other),
        })?
        .map(|frame| frame.id);
    let ds = ds_auto::auto_wire_ds_update_filed_on(
        &mut *conn,
        viewer,
        claim_id,
        agent_id,
        strength,
        weight, // from calibration.toml (C1 fix: single weight source)
        supports,
        Some(epigraph_engine::calibration::AGENT_ASSESSMENT_EVIDENCE_TYPE),
        evidence, // C-1: the evidence's own slot prevents BBA upsert overwrite
        seed_truth,
        file_on,
    )
    .await
    .map_err(|e| {
        // The reply is designed text and the cause reaches only the log.
        // #497 added this warn so that one log query
        // ("ds auto-wire failed") finds every dropped wire, whichever tool
        // dropped it; `submit_claim`'s path emits the same prefix with the same
        // `claim_id`/`tool` fields. The wording differs because the outcome
        // does: here the whole submission is rolled back.
        tracing::warn!(
            claim_id = %claim_id,
            tool,
            "ds auto-wire failed: {e}. Rolled back; nothing from this submission was stored"
        );
        crate::errors::internal_error_logged(ds_wire_failure_message(&e), &e)
    })?;

    // The claim's Beta-Bernoulli track and its DS-vs-Bayesian divergence row
    // (backlog f50344c0), kept as `POST /frames/:id/evidence` keeps them, by
    // the same functions: the evidence BBA's mass on TRUE (index 0 of the
    // binary frame) goes to alpha, the rest of its non-conflict mass to beta,
    // and the row records this call's BetP against that posterior on the
    // cache's frame, for `get_divergence`. Every call here stores a new BBA
    // (an identical `evidence_data` is refused at the insert), so it is always
    // counted, and so is every text-free submission on a sealed claim, which has
    // no body to recognise a repeat by. Both are best-effort, each under its own savepoint: the row is
    // claim-derived, and a non-owner of a public claim is refused it (and the
    // Beta write) without losing the evidence. A cold start (the claim's track
    // still at the Beta(1, 1) prior before this call) records no row: see
    // `epigraph_engine::ds_divergence`.
    let beta_update = epigraph_engine::ds_divergence::apply_beta_update(
        &mut *conn,
        viewer,
        claim_id,
        Some(epigraph_engine::ds_divergence::beta_increments(
            &ds.evidence_bba,
            Some(0),
        )),
        // Never a replacement: each call files its BBA under its own
        // evidence's perspective.
        None,
        tool,
    )
    .await
    .map_err(internal_error)?;
    let frame_version =
        epigraph_engine::ds_divergence::frame_version(&mut *conn, viewer, ds.frame_id, tool)
            .await
            .map_err(internal_error)?;
    epigraph_engine::ds_divergence::record_divergence(
        &mut *conn,
        claim_id,
        ds.frame_id,
        ds.pignistic_prob,
        beta_update,
        frame_version,
        tool,
    )
    .await
    .map_err(internal_error)?;

    Ok(ds)
}

/// MCP `update_with_evidence`: attach evidence to an existing claim, run the
/// Dempster-Shafer update ([`ds_auto::auto_wire_ds_update`]) and, on a claim
/// the caller may write, move its `truth_value`, all in one caller-stamped
/// transaction.
///
/// # The same-team evidence rule (backlog a984d3ad)
///
/// Who may move a claim's `truth_value` with evidence is decided by GROUP,
/// not by authorship:
///
/// * a live writer (or admin) of the claim's owner group moves it, whether or
///   not it authored the claim: a team's claims are the team's, and a
///   colleague's evidence is evidence (`truth_written = true`,
///   `evidence_owner = "claim_owner"`);
/// * an operated agent does so too on a claim, group-visible or public, of a
///   team its live human operator writes, holding no membership of its own
///   (migrations 392 and 469);
/// * any other caller outside that group never does. On a group-private claim it
///   cannot read, the call is refused as not found with nothing written; on
///   a PUBLIC claim it may attach to (migration 114), the evidence and its
///   BBA are its own and the claim row stays its owner's (`truth_written =
///   false`, `truth_after = truth_before`), and labels are refused.
///
/// # A sealed claim takes evidence without text
///
/// A sealed claim's `truth_value` moves with evidence as an open claim's does,
/// for the same callers. No evidence row may stand in plaintext under a seal
/// (`EVS01`, migration 477), so the call must carry none of the fields that
/// hold free text (`evidence_data`, `source_url`, `labels`): `evidence_type`
/// (a fixed list), `supports` and `strength` are filed as a BBA that cites no
/// evidence row. One that does carry text is refused with `EVS01`, nothing
/// written, and the refusal names the fields to leave out. On a claim that is
/// not sealed `evidence_data` stays required.
///
/// An open claim refuses a repeated `evidence_data`; without text there is
/// nothing to recognise a repeat by, so a sealed claim requires the caller's
/// `submission_id`, a UUID. The BBA's slot is derived from claim, author and
/// that id, the id itself is stored nowhere, and a slot that is taken is
/// refused as `duplicate_evidence`.
///
/// Authorship gates only the LABELS such a call carries (over HTTP every
/// label, on every transport the retirement label), below.
///
/// Pinned on the application role by
/// `tests/update_with_evidence_label_ownership.rs`.
pub async fn update_with_evidence(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: UpdateWithEvidenceParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    // The claim ROW (its labels, its truth_value) is written under
    // `claims:write`, as on REST (PATCH /api/v1/claims/:id and .../labels),
    // over and above the tool's own `evidence:write`. Stdio carries no token
    // and has no scope gate. Labels are refused here, before anything of the
    // request is resolved or written; the truth_value write is left out and
    // reported.
    let may_write_claim = auth.is_none_or(|a| a.has_scope("claims:write"));
    if !params.labels.is_empty() && !may_write_claim {
        return Err(crate::errors::denied(
            "Forbidden: tool 'update_with_evidence' requires scope 'claims:write' to add labels; \
             nothing was written. Resubmit without `labels`, or with a token that has the scope.",
        ));
    }
    // Refused, not clamped, before the claim is resolved or anything written.
    let strength = crate::errors::unit_interval("strength", params.strength)?;
    // Two addressing modes, exactly one required: id-mode (`claim_id`) or
    // name-mode (`canonical_name` + `step_index`), the latter resolved through
    // the same `executes`-edge walk `report_hierarchical_outcome` uses (#352).
    let claim_id = if !params.claim_id.trim().is_empty() {
        if params.canonical_name.is_some() || params.step_index.is_some() {
            return Err(invalid_params(
                "provide EITHER claim_id OR (canonical_name + step_index), not both",
            ));
        }
        parse_uuid(params.claim_id.trim())?
    } else if let (Some(name), Some(idx)) = (params.canonical_name.as_deref(), params.step_index) {
        // On the caller's stamped read, not the plain pool: the step walk's
        // claims and `executes` edges are tenancy-filtered, and an unstamped
        // application session admits public rows only, so a group-private
        // workflow's steps answered "no step" to the group's own members. The
        // read is released before anything below takes a write transaction.
        let mut read = server.read_as(viewer, "update_with_evidence").await?;
        let resolved = epigraph_db::WorkflowRepository::resolve_step_claim_conn(
            &mut read, viewer, name, idx, true,
        )
        .await
        // `InvalidData` (every head of the step's lineage is retired) is
        // the caller's to fix, not an internal error.
        .map_err(crate::errors::db_caller_error)?;
        drop(read);
        resolved.ok_or_else(|| {
            invalid_params(format!(
                "no step at index {idx} of workflow '{name}' (unknown workflow or index out of range)"
            ))
        })?
    } else {
        return Err(invalid_params(
            "provide a claim to update: either `claim_id`, or both `canonical_name` and `step_index`",
        ));
    };
    let evidence_type = parse_evidence_type(&params.evidence_type, params.source_url.as_deref())
        .map_err(invalid_params)?;
    let text_fields = readable_text_fields(&params);
    let has_evidence_data = !params.evidence_data.trim().is_empty();

    // Same placement rule as `submit_claim`: validate the caller's labels
    // before anything is written. The additive label merge at the bottom of
    // this function runs AFTER the Evidence insert, the DS/BBA wiring and the
    // truth_value update, so a rejection there would move the claim's belief
    // on the strength of a submission the caller was told had failed.
    epigraph_db::reject_unexpanded_labels(&params.labels).map_err(db_caller_error)?;

    // Author = the request's principal (batch H-b, D1); signer = this server.
    // See `prepare_submission` for why the evidence row names the SIGNER.
    let author = server.write_identity(auth, viewer).await?;
    let agent_id = author.agent_id();
    let signer_agent_id = server.signer_agent_id().await?;
    let pub_key = server.signer.public_key();

    // Create evidence
    let evidence_hash = ContentHasher::hash(params.evidence_data.as_bytes());
    let mut evidence = Evidence::new(
        AgentId::from_uuid(signer_agent_id),
        pub_key,
        evidence_hash,
        evidence_type,
        Some(params.evidence_data),
        ClaimId::from_uuid(claim_id),
    );
    evidence.signature = Some(
        server
            .signer
            .sign_entity(epigraph_crypto::SignedEntity::Evidence, &evidence_hash),
    );

    // HISTORY, kept short because the next block supersedes it: before D2 this
    // evidence INSERT was deliberately left UNSTAMPED. Stamped on its own it
    // would have had to self-commit (migration 046's
    // `mass_functions.evidence_id -> evidence(id)` FK, with the DS wiring on a
    // sibling connection), and the still-unconverted DS wiring then failed at
    // `claim_frames` — a committed evidence row whose BBA never landed. MEASURED
    // on the pre-branch binary, CONFIG B: `update_with_evidence` ->
    // "assign_claim: ... policy for table \"claim_frames\"" with the evidence
    // row committed.
    //
    // (An earlier form of this note also called that orphan a RETRY AMPLIFIER —
    // "`Evidence::new` mints a fresh v4 UUID and `EvidenceRepository::create`
    // has no `ON CONFLICT`, so each retry appends another row". #497 measured
    // that premise wrong for an IDENTICAL retry: `content_hash` is
    // `blake3(evidence_data)` and the same-owner evidence de-duplication
    // (`EvidenceRepository::create`; migration 001's unique key until 171)
    // refuses it as "Duplicate entity already exists". Only a RE-WORDED retry
    // adds a row. That makes a committed BBA-less row WORSE, not better: it
    // blocks the identical re-submission that would land the contribution.)
    //
    // ── D2: evidence -> BBA -> truth_value -> labels, ONE STAMPED UNIT ──
    //
    // THE OBJECTION ABOVE IS ANSWERED BY THE TRANSACTION, NOT WAIVED. It said
    // stamping this INSERT alone "converts a clean refusal into a committed
    // orphan". That is true of a SELF-COMMITTING stamped INSERT. Here the INSERT
    // joins the transaction that also carries the DS wiring, the truth write and
    // the label merge: if any of them fails, nothing is committed, so there is
    // no BBA-less row left behind to refuse the identical re-submission — the
    // caller's retry of the same `evidence_data` is the recovery, and it is
    // pinned in `tests/update_with_evidence_ds_wiring_failure_is_atomic.rs`.
    //
    // AND THE FK ORDERING THAT FORCED THE SPLIT DISSOLVES. Migration 046 gives
    // `mass_functions.evidence_id` a foreign key to `evidence(id)`, which is why
    // the evidence row had to exist before `auto_wire_ds_update` could reference
    // it. A foreign key is checked at statement time against the CURRENT
    // transaction's snapshot, not at commit, so an uncommitted evidence row in
    // this same transaction satisfies it. The two writes no longer need separate
    // commits to be orderable.
    let mut tx =
        crate::claim_helper::begin_author_stamped_tx(server, author, "update_with_evidence")
            .await?;

    // One writer of this claim's belief at a time, from before the first read
    // (`before`, the prior belief) to the commit: an overlapping submission
    // waits here and then folds this one's BBA too (backlog a9fb90d0).
    epigraph_db::MassFunctionRepository::lock_claim_for_refold(&mut tx, viewer, claim_id)
        .await
        .map_err(internal_error)?;

    // Read the claim through the caller's viewer on THIS stamped transaction,
    // before anything is written, as `submit_ds_evidence` does. Not on
    // `server.pool`: that is an unstamped application connection in
    // production, which RLS lets see no group-private row whatever the viewer
    // says, so an agent adding evidence to its OWN group-private claim was told
    // "not found". An unreadable private claim and a nonexistent id still give
    // the same answer.
    let claim = ClaimRepository::get_by_id(&mut *tx, viewer, ClaimId::from_uuid(claim_id))
        .await
        .map_err(internal_error)?
        .ok_or_else(|| invalid_params(format!("claim {claim_id} not found")))?;

    // ── A LABEL MERGE NEEDS CONTROL OF THE CLAIM'S OWNER GROUP ─────────────
    //
    // The same gate `update_labels` and `patch_claim` take, on every transport:
    // a writer of the owning group (or, over HTTP, `claims:admin`), whoever
    // authored the claim, `resolved` included. Only when labels are present:
    // the evidence itself, and the truth write it drives, follow the
    // same-team evidence rule in this function's doc (a writer of the claim's
    // owner group moves truth_value; backlog a984d3ad).
    //
    // Before `EvidenceRepository::create`, on THIS stamped tx, so a refusal
    // writes nothing: `tx` is dropped and rolls back. Asked BEFORE the
    // foreign-public rule below, so a caller with no control of the owner
    // group gets the gate's coded refusal (`not_claim_writer`) rather than
    // that rule's. No admin path: a `claims:admin` caller on a group it cannot
    // write is either foreign-public (labels refused below) or refused by
    // `claims_tenancy`, and on a group it can write the plain merge under its
    // own stamp is the right write.
    if !params.labels.is_empty() {
        let owner_group =
            crate::tools::admin_write::owner_group_of(&mut tx, viewer, claim_id).await?;
        CallerAuthority::of(auth)
            .must_own(
                &mut tx,
                author,
                ControlAsk {
                    claim: claim_id,
                    owner_group,
                    verb: epigraph_db::ControlVerb::Label,
                    need: epigraph_db::Control::Writer,
                    action: "relabel",
                },
            )
            .await?;
    }

    // ── MIGRATION 114: A NON-OWNER ATTACHING TO A PUBLIC CLAIM ──────────
    //
    // Asked on THIS stamped transaction, so "can read" and "can write" are the
    // session's own answers. When true, the evidence row and its BBA are the
    // caller's (the `<table>_attach_writer` trigger owns them by the caller's
    // group, public), the DS cache is refreshed through the audited definer
    // path inside `update_claim_belief`, and the claim ROW is not written: its
    // `truth_value` and `labels` stay the owner's. A label merge is therefore
    // refused HERE, before anything is written, rather than dropped silently
    // after the evidence lands (dropped run-tag labels were backlog f14592cb).
    let foreign_claim =
        epigraph_db::repos::foreign_attach::is_foreign_public_claim(&mut tx, claim_id)
            .await
            .map_err(internal_error)?;
    if foreign_claim && !params.labels.is_empty() {
        return Err(invalid_params(format!(
            "claim {claim_id} is a public claim this caller does not own: evidence can be \
             attached (it is owned by the caller's group and stays public), but its labels \
             belong to the claim's owner. Resubmit without `labels`; nothing was written."
        )));
    }

    // Asked under the lock taken above, so a seal that commits first is seen
    // here and one that comes later waits for this call.
    let sealed = epigraph_db::claim_is_sealed_conn(&mut tx, claim_id)
        .await
        .map_err(internal_error)?;
    let evidence_source = if sealed {
        // Who may is asked first: a caller that may not add evidence gets the
        // answer an open claim gives it. The BBA alone would not ask all of it
        // (`may_add_own_evidence`).
        if !epigraph_db::repos::foreign_attach::may_add_own_evidence(&mut tx, claim_id)
            .await
            .map_err(internal_error)?
        {
            return Err(evidence_not_writer(claim_id));
        }
        if !text_fields.is_empty() {
            return Err(sealed_claim_takes_no_text(claim_id, &text_fields));
        }
        let slot = epigraph_db::repos::mass_function::submission_slot(
            claim_id,
            agent_id,
            submission_id_of(claim_id, params.submission_id.as_deref())?,
        );
        // Under the claim's lock, so of two calls with one id the second sees
        // the first one's BBA.
        if let Some(filed) = epigraph_db::MassFunctionRepository::evidence_slot_holder(
            &mut *tx, viewer, claim_id, agent_id, slot,
        )
        .await
        .map_err(internal_error)?
        {
            return Err(submission_already_recorded(claim_id, filed));
        }
        ds_auto::EvidenceSource::Textless(slot)
    } else {
        if !has_evidence_data {
            return Err(invalid_params(format!(
                "evidence_data is required: claim {claim_id} is not sealed, and only a sealed \
                 claim takes evidence without text; nothing was written. {CHECK_BEFORE_A_RETRY}"
            )));
        }
        ds_auto::EvidenceSource::Row(evidence.id.as_uuid())
    };

    // As in `write_submission`: the column holds the caller's URL for every
    // evidence type, including `empirical` (backlog 43ab8c73). It is the
    // source identity the combine step uses to fold a re-observation of the
    // SAME source cautiously rather than as independent corroboration
    // (backlog 4c42c0bf, `epigraph_engine::source_dependence`).
    if evidence_source.row().is_some() {
        EvidenceRepository::create_with_source_url(
            &mut *tx,
            &evidence,
            params
                .source_url
                .as_deref()
                .or_else(|| EvidenceRepository::source_url_of(&evidence.evidence_type)),
            // The evidence's edge to the claim, in this transaction, in the
            // direction its BBA is filed (`supports` / `refutes`, backlog
            // 2d60f619).
            epigraph_db::EvidenceEdge::new(Some(server.edge_signing_key().await?), params.supports),
        )
        .await
        // A claim this caller can read but not write (not public, so not
        // migration 114's attach): the evidence inherits the claim's group and
        // row security refuses it. A named refusal, not an internal error
        // (backlog 1c93eec8); `tx` is dropped, so nothing is written. On a
        // foreign PUBLIC claim the same refusal has a different cause (no
        // writable personal or operator group to own the attachment), so it
        // takes its own refusal.
        .map_err(|e| evidence_insert_error(e, claim_id, foreign_claim))?;
    }

    let before = claim.truth_value.value();

    // Capture pre-combination pignistic to detect the counterintuitive-but-correct
    // case where SUPPORTING evidence lowers belief (Task 3.6, backlog 3b60a785).
    // Compare pignistic-vs-pignistic. `get_belief_columns` reads the persisted
    // `pignistic_prob` column (distinct from `truth_value`; see claim.rs docs).
    // It is NULL for a claim with no prior DS state — in that case fall back to
    // `truth_value` (`before`), which `auto_wire_ds_update` seeds as a BBA and
    // the fresh evidence is combined against (backlog fc55465b). Its
    // monotonicity clamp bounds a supports=true BetP below by that same prior,
    // up to the combined plausibility, so the warning is reachable only when
    // the prior sits above what the stored BBAs make plausible.
    let pre_pignistic =
        ClaimRepository::get_belief_columns(&mut *tx, viewer, ClaimId::from_uuid(claim_id))
            .await
            .map_err(internal_error)?
            .and_then(|c| c.pignistic_prob);

    let ds = wire_attached_evidence_in_tx(
        &mut tx,
        viewer,
        claim_id,
        agent_id,
        evidence_source,
        strength,
        params.supports,
        // Seed the authored truth_value only on a claim this caller writes.
        !foreign_claim,
        "update_with_evidence",
    )
    .await?;

    // ── THE TWO CLAIM UPDATES, IN ONE AUTHOR-STAMPED TRANSACTION ────────
    //
    // Both are `UPDATE claims`, so both are governed by `claims_tenancy`'s
    // `WITH CHECK` and both were refused on the unstamped pool. They share a
    // transaction because they are one decision about one row: the belief this
    // submission produced, and the labels it was submitted under. Splitting them
    // is how a successful truth update with dropped labels happens — the shape
    // backlog f14592cb reported for the labels themselves.
    //
    // AFTER the DS wiring, necessarily: `after_truth` is derived from
    // `ds.pignistic_prob`, so there is nothing to write until the recompute has
    // run. The label merge stays in the same unit rather than moving earlier,
    // because a label rejection must not leave the claim's belief moved on the
    // strength of a submission the caller was told had failed — the placement rule
    // the caller-label validation at the top of this function already follows.
    //
    // IT SERVES ONLY CLAIMS THE CALLER'S
    // GROUPS OWN. The stamp carries the write identity's writable set, and
    // `claims_tenancy`'s `WITH CHECK` asks about the ROW's `owner_group_id` — the
    // TARGET claim's group, not the evidence author's. So `update_with_evidence`
    // against another agent's claim stays refused on a cleanly-migrated schema,
    // exactly as `update_labels` does. That residual is pinned on the non-bypassing
    // role by `epigraph-db/tests/tool_write_tables_require_a_stamp.rs::
    // relabelling_a_foreign_groups_claim_is_refused_on_a_stamped_app_session` and
    // its `…_lands_when_the_session_carries_the_claims_own_group` pair; the same
    // statement holds for `challenge_claim` and `submit_ds_evidence`, and each
    // states it at its own site. It is a tenancy-model decision, not a defect here.
    //
    // MIGRATION 114: on a public claim the caller does not own, neither update
    // runs (labels were refused above) and `truth_after` reports the unchanged
    // value. The recombined DS belief is still returned below.
    // A token without `claims:write` leaves the claim row alone the same way.
    let truth_written = !foreign_claim && may_write_claim;
    let after_truth = if truth_written {
        TruthValue::clamped(ds.pignistic_prob)
    } else {
        claim.truth_value
    };
    if !truth_written {
        tx.commit().await.map_err(internal_error)?;
    } else {
        ClaimRepository::update_truth_value_conn(
            &mut tx,
            ClaimId::from_uuid(claim_id),
            after_truth,
        )
        .await
        .map_err(internal_error)?;

        // Additive label merge on the dedup-match write, mirroring submit_claim's
        // and memorize's dedup-hit behavior: labels union into the claim's
        // existing array (ClaimRepository::update_labels dedupes via
        // array_agg(DISTINCT ...)), never overwriting labels from the claim's
        // original creation cycle. Fixes backlog f14592cb: run-tag labels (e.g.
        // norcal-rfp-2026-07-05) were previously dropped on every call because
        // UpdateWithEvidenceParams had no labels field at all.
        if !params.labels.is_empty() {
            ClaimRepository::update_labels_conn(&mut tx, claim_id, &params.labels, &[])
                .await
                .map_err(db_caller_error)?;
        }
        tx.commit().await.map_err(internal_error)?;
    }

    // Warn when SUPPORTING evidence lowered the pignistic probability. Compare
    // pignistic-to-pignistic; when the claim had no prior DS state the column is
    // NULL, so fall back to the truth_value the fresh BBA combined against.
    let pre_belief = pre_pignistic.unwrap_or(before);
    let mut warnings: Vec<String> = Vec::new();
    if params.supports && ds.pignistic_prob < pre_belief {
        warnings.push(
            "Supporting evidence decreased belief — the new evidence has high \
             ignorance mass relative to the prior; this is mathematically correct \
             DS combination, not a bug."
                .to_string(),
        );
    }
    // The refuting counterpart (backlog b191f198). A refute is not clamped
    // (that would write a value no fold of the BBAs gives), so its result can
    // land ABOVE the prior: the fold re-reads every stored two-hypothesis BBA,
    // and a prior below their fold (a stale cache, or one carried from a
    // frame this fold does not read) is replaced by it. Without this note a
    // refute read as raising belief, with no word on why.
    if !params.supports && ds.pignistic_prob > pre_belief {
        // With no cache the prior was `truth_value`, seeded as a BBA bounded
        // to the profile's seed range, so the cause named differs.
        let cause = if pre_pignistic.is_some() {
            "the pre-call cached value was below the fold of the BBAs already stored (a \
             stale cache, or one carried from another frame)"
        } else {
            "the claim had no cached belief, so the prior was its truth_value, which the \
             fold reads as a seed BBA bounded to the belief profile's truth_seed_min / \
             truth_seed_max, together with any BBAs already stored: the bound or those \
             BBAs put the fold above it"
        };
        warnings.push(format!(
            "Refuting evidence left belief above the claim's pre-call belief: pignistic_prob \
             is {} after this call, above {pre_belief} before it (pignistic_before, or \
             truth_before when the claim had no cached belief). This call re-folded every \
             stored two-hypothesis BBA of the claim, and {cause}. The refute's own BBA is \
             mass_function_id.",
            ds.pignistic_prob
        ));
    }
    // The same symptom on the claim ROW (backlog b191f198 review): a claim's
    // `truth_value` can lag its cache (a non-owner attach refolds the cache and
    // never writes `truth_value`, migration 114). An owner's refute that lowers
    // BetP below the cache still writes `truth_value` UP to that BetP, which
    // the check above cannot see. With no cache the prior IS `truth_value`, so
    // the check above already covers it; a non-owner never writes it.
    if !params.supports && pre_pignistic.is_some() && after_truth.value() > before {
        warnings.push(format!(
            "Refuting evidence raised truth_value from {before} to {}: the claim's \
             truth_value lagged its cached belief (pignistic_before), and an update writes \
             truth_value from the refolded pignistic_prob, not from truth_before.",
            after_truth.value()
        ));
    }
    if !foreign_claim && !truth_written {
        warnings.push(
            "truth_value was not written: that needs scope claims:write, which this token does \
             not have. The evidence and its BBA are stored, and belief, plausibility and \
             pignistic_prob in this response include them. Sending this evidence again is \
             refused as a repeat and does not write truth_value; the next new evidence sent \
             with claims:write writes it from the recombined belief."
                .to_string(),
        );
    }
    if sealed {
        warnings.push(format!(
            "claim {claim_id} is sealed, so no evidence row was written (evidence_id is null): \
             the strength and direction are stored as the BBA mass_function_id, and \
             evidence_type was checked but not stored. The same submission_id sent again is \
             refused as a repeat; a new one counts as a new observation."
        ));
    }
    // Migration 114: a non-owner refreshes a claim's cached belief only on the
    // frame the cache already carries, and seeds one only on `binary_truth`
    // when the claim has no cache at all. When that refused the write, the
    // belief / plausibility / pignistic_prob below are THIS call's combination
    // and the claim's cache still holds its previous values: say so.
    if !ds.cache_written {
        warnings.push(format!(
            "claim {claim_id}'s cached belief was NOT updated: it is carried on another frame \
             (or on an older cache with no recorded frame), which a non-owner does not \
             re-point. Your evidence and its BBA are stored; belief, plausibility and \
             pignistic_prob in this response are this call's combination on frame {}, \
             not the claim's cached values.",
            ds.frame_id
        ));
    }
    // Backlog 8ff648c9: the three ways the cache write departs from "this
    // call's fold, on the frame that owns the cache", each named, never silent.
    let notes = ds.cache_notes;
    if let (Some(fold), Some(prior)) = (notes.clamped_from, notes.clamp_prior) {
        warnings.push(format!(
            "The monotonicity clamp fired: this call's fold of the claim's two-hypothesis BBAs \
             gives pignistic_prob {fold}, below the claim's prior {prior} (its cached \
             pignistic_prob, or its truth_value when it had none), so the supporting update \
             was held at {} instead. That value is not a fold of the stored BBAs, and a \
             recompute from them will not reproduce it.",
            ds.pignistic_prob
        ));
    }
    // The previous frame's id is named only when the caller can see that
    // frame (frames are tenanted); otherwise the re-point is still reported.
    if let Some(from) = notes.repointed_from {
        let carried_on = match from {
            ds_auto::RepointedFrom::Frame(id) => format!("frame {id}"),
            ds_auto::RepointedFrom::Hidden => "a frame not visible to this caller".to_string(),
        };
        warnings.push(format!(
            "claim {claim_id}'s cached belief was carried on {carried_on}; this call replaced \
             it with its fold and re-pointed the cache to {} (belief_frame_id).",
            ds.frame_id
        ));
    }
    if let Some(owner) = notes.owner_elsewhere {
        warnings.push(match owner {
            Some(owner) => format!(
                "The cache-owner rule elects frame {owner} for claim {claim_id}, not {} where \
                 this call wrote its cache: the next recompute refolds the cache on {owner}, \
                 and its values may differ from these (the clamp, per-frame overrides).",
                ds.frame_id
            ),
            None => format!(
                "claim {claim_id} has no cache-owner frame (a compound, whose belief is a query \
                 over its leaves, or a claim whose only inputs are ingest templates): the cache \
                 this call wrote is not one any recompute keeps."
            ),
        });
    }
    let warning = (!warnings.is_empty()).then(|| warnings.join(" "));

    // `belief_wired` / `bba_stored` / `ds_wire_error` are #497's response fields,
    // kept because clients may already read them. Under D2 a success response is
    // only reachable when the whole unit committed, so they are constant here:
    // the wire landed (`true`), this submission's BBA is persisted (`true`, which
    // #497 defines as always true when `belief_wired` is), and there is no wire
    // error to report. A failed wire never reaches this line — it is the `?`
    // above, with everything rolled back.
    success_json(&UpdateResponse {
        claim_id: claim_id.to_string(),
        truth_before: before,
        pignistic_before: pre_pignistic,
        truth_after: after_truth.value(),
        truth_written,
        evidence_owner: if foreign_claim {
            "writer"
        } else {
            "claim_owner"
        },
        evidence_id: evidence_source.row().map(|id| id.to_string()),
        mass_function_id: ds.mass_function_id.to_string(),
        belief_wired: true,
        bba_stored: true,
        cache_written: ds.cache_written,
        ds_wire_error: None,
        belief: Some(ds.belief),
        plausibility: Some(ds.plausibility),
        pignistic_prob: Some(ds.pignistic_prob),
        fold_pignistic_prob: notes.clamped_from,
        cache_repointed_from: notes.repointed_from.map(|from| match from {
            ds_auto::RepointedFrom::Frame(id) => id.to_string(),
            ds_auto::RepointedFrom::Hidden => "hidden".to_string(),
        }),
        cache_owner_frame_id: notes
            .owner_elsewhere
            .map(|owner| owner.map_or_else(|| "none".to_string(), |f| f.to_string())),
        warning,
    })
}

/// One claim-control question: may the caller perform `action` on `claim`,
/// owned by `owner_group`, whose verb class is `verb`, at level `need`?
///
/// `owner_group` is the claim's `owner_group_id` as the CALLER's viewer read it
/// (`ClaimRepository::write_target_of`), so a claim the caller cannot read was
/// already answered "not found" and a refusal here concerns a visible claim.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ControlAsk<'a> {
    /// The claim acted on (named in the refusal).
    pub claim: Uuid,
    /// Its owning group.
    pub owner_group: Uuid,
    /// `Label` for a write of labels only, `Content` for anything else.
    pub verb: epigraph_db::ControlVerb,
    /// `Writer` for an edit, a supersede or a dedup; `Admin` to retract.
    pub need: epigraph_db::Control,
    /// The verb the refusal names ("relabel", "patch", "retract", ...).
    pub action: &'a str,
}

/// Per-claim authorization for every MCP tool that controls an existing claim
/// (ownership P1, backlog 2e2c3ec3: teams own, writers get credit).
///
/// Control of a claim is control of its OWNER GROUP, never authorship. The
/// caller is admitted when
///
/// 1. `epigraph_db::GroupMembershipRepository::owner_group_control_conn`, asked
///    for the caller on `conn`, answers at least `ask.need`: a live `writer`
///    (direct or role-derived) or `admin` (direct) of the owning group that the
///    transaction's stamp also writes, and for a `Label` verb also a writer
///    through the operator-team grant of migration 392 (an operated agent
///    whose live operator writes the group); answered
///    [`OwnershipGrant::OwnerGroup`]; or
/// 2. over HTTP, the token holds `claims:admin`: answered
///    [`OwnershipGrant::ClaimsAdmin`], which writes a group the caller cannot
///    write only through the audited admin path
///    (`tools::admin_write::takes_admin_path`).
///
/// Otherwise the coded refusal, with nothing written:
/// [`crate::errors::claim_not_admin`] (`not_claim_admin`) for a writer asked
/// for an admin act, [`crate::errors::claim_not_writer`] (`not_claim_writer`)
/// for every other caller. The same rule holds on both transports; on stdio
/// the caller is the server's own agent. An author that no longer writes the
/// group, and an operator or delegate of the author with no membership, hold
/// nothing (no link arm exists).
///
/// `caller` is the request's [`crate::write_identity::WriteIdentity`], the
/// principal the write that follows is stamped as, and `conn` MUST be a
/// transaction stamped as that caller (the predicate answers only for the
/// session principal). Decide it on the transaction the act commits on, before
/// any `claims:admin` borrow of another stamp. The answer does not depend on
/// the database login: on a session that bypasses row security (a server run
/// on a superuser DSN) the caller is admitted exactly as on the application
/// role, and this gate is then the only owner-group check the act meets.
///
/// # Errors
/// The coded refusal above, or an internal error when the predicate's read
/// fails (the gate does not decide on an answer it did not get).
pub(crate) async fn require_owner_or_admin(
    conn: &mut sqlx::PgConnection,
    auth: Option<&epigraph_auth::AuthContext>,
    caller: crate::write_identity::WriteIdentity,
    ask: ControlAsk<'_>,
) -> Result<OwnershipGrant, McpError> {
    let held = epigraph_db::GroupMembershipRepository::owner_group_control_conn(
        conn,
        caller.agent_id(),
        ask.owner_group,
        ask.verb,
    )
    .await
    .map_err(internal_error)?;
    if ask.need.admits(held) {
        return Ok(OwnershipGrant::OwnerGroup(
            held.expect("admits() holds only for a present control"),
        ));
    }
    if let CallerAuthority::Http(auth) = CallerAuthority::of(auth) {
        if auth.has_scope("claims:admin") {
            return Ok(OwnershipGrant::ClaimsAdmin);
        }
    }
    tracing::info!(
        claim = %ask.claim,
        owner_group = %ask.owner_group,
        caller = %caller.agent_id(),
        verb = ?ask.verb,
        need = ask.need.as_str(),
        held = held.map(epigraph_db::Control::as_str),
        "claim control refused"
    );
    Err(
        if ask.need == epigraph_db::Control::Admin && held.is_some() {
            crate::errors::claim_not_admin(ask.claim, ask.action)
        } else {
            crate::errors::claim_not_writer(ask.claim, ask.action)
        },
    )
}

/// Which arm of [`require_owner_or_admin`] admitted a caller.
///
/// Returned rather than discarded because ONE arm changes how the write must be
/// made: `ClaimsAdmin` carries no write authority of its own, so its write into
/// a group the caller cannot write goes through the audited admin path and
/// never borrows anyone's stamp (batch H-b, D2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OwnershipGrant {
    /// The caller controls the claim's owning group at this level.
    OwnerGroup(epigraph_db::Control),
    /// An authenticated `claims:admin` caller that does not control it.
    ClaimsAdmin,
}

/// The operator arm of the AGENT-keyed ownership rules that still compare a
/// row's owning agent with the caller (`perspectives::
/// require_perspective_owner_or_admin`, `tools::workflow_authority`); claims
/// are not among them (they are controlled by their owner group,
/// [`require_owner_or_admin`]).
///
/// It allows `caller == author_op(target)` (the operator itself, over its
/// linked agents' rows, retired links included) and, with `allow_actor`,
/// `actor_op(caller) == author_op(target)` (an agent acting for that operator).
///
/// The TARGET side reads `AgentRepository::operator_of_author` and the CALLER
/// side `AgentRepository::operator_actor` (migration 107's two definer reads).
/// Swapping either is a defect: an author read on the caller side would let a
/// retired identity — whose key may be exposed — act for its operator, and an
/// actor read on the target side would take the operator's ownership of a
/// retired or revoked agent's claims away. A lookup failure is an error, not a
/// `false`: the gate must not quietly decide ownership without the answer it
/// asked for.
///
/// `allow_actor` is `false` on the HTTP transport: there only `caller ==
/// author_op(target)` (the operator itself) is admitted, never the actor arm,
/// except for a delegated run token whose delegation is live.
///
/// Both reads run on `conn`, the act's transaction. The actor read takes the
/// link lock first (`AgentRepository::operator_actor_for_act`), so a retire
/// of the caller's link cannot commit between this read and the act's commit.
/// The author read needs no lock: it counts retired links too, and a link
/// record is never deleted.
pub(crate) async fn operator_arm_allows(
    conn: &mut sqlx::PgConnection,
    caller: uuid::Uuid,
    target: uuid::Uuid,
    allow_actor: bool,
) -> Result<bool, McpError> {
    let Some(target_op) = epigraph_db::AgentRepository::operator_of_author(&mut *conn, target)
        .await
        .map_err(internal_error)?
        .map(|a| a.operator_id)
    else {
        // An author with no link record has no operator for anyone to share.
        return Ok(false);
    };
    let reason = if caller == target_op {
        "caller is the operator of the claim's author"
    } else if allow_actor
        && epigraph_db::AgentRepository::operator_actor_for_act(&mut *conn, caller)
            .await
            .map_err(internal_error)?
            .is_some_and(|l| l.operator_id == target_op)
    {
        "caller acts for the operator of the claim's author"
    } else {
        return Ok(false);
    };
    tracing::info!(
        caller = %caller,
        target_agent = %target,
        operator = %target_op,
        reason,
        "claim ownership granted through an operator link"
    );
    Ok(true)
}

/// The delegate arm of the agent-keyed ownership rules (operator ruling R-183;
/// see [`operator_arm_allows`]): `true` when the caller's ACTING operator link
/// (`AgentRepository::operator_actor`, the caller-side definer read) names
/// `target`, the claim's author. Never the author read on the caller side: a
/// retired identity's key may be exposed. A lookup failure is an error, not a
/// `false`. Read on `conn`, the act's transaction, under the link lock
/// (`AgentRepository::operator_actor_for_act`), as the actor arm's read.
pub(crate) async fn delegate_arm_allows(
    conn: &mut sqlx::PgConnection,
    caller: uuid::Uuid,
    target: uuid::Uuid,
) -> Result<bool, McpError> {
    let acting = epigraph_db::AgentRepository::operator_actor_for_act(&mut *conn, caller)
        .await
        .map_err(internal_error)?;
    if !acting.is_some_and(|l| l.operator_id == target) {
        return Ok(false);
    }
    tracing::info!(
        caller = %caller,
        target_agent = %target,
        operator = %target,
        reason = "caller acts for the claim's author through a live operator link",
        "claim ownership granted through a delegate link"
    );
    Ok(true)
}

/// One-call backlog-item retirement.
///
/// Submits a resolution claim via the canonical `submit_claim` pipeline
/// (full lifecycle: idempotent create + Evidence + ReasoningTrace +
/// DERIVED_FROM/HAS_TRACE/AUTHORED edges + DS auto-wire + embedding +
/// label patch), then PATCHes the original claim's labels with
/// `add=["resolved", "scan-pending"]` ([`SCAN_PENDING_LABEL`]). The original
/// keeps `is_current=true` and
/// `supersedes=None` — retirement is label-side, not lineage-side.
///
/// # All-or-nothing, on ONE author-stamped transaction
///
/// The resolution claim, its `justifies` edges and the original's `resolved`
/// label commit together, or nothing does. It used to call `submit_claim`
/// whole, which committed the resolution claim on its own transaction and then
/// wrote the edges and the label patch on the unstamped pool. A failure there
/// returned an error carrying a `resolution_claim_id` for the reconciler to
/// back-fill, over a committed resolution for an item still reading as open:
/// partial state by contract. The label PATCH is an `UPDATE claims` that
/// `claims_tenancy`'s WITH CHECK refuses on an unstamped session, so on a
/// cleanly-migrated schema that partial state was the normal outcome.
///
/// The stamp is the write identity's (the caller over HTTP, the server agent on
/// stdio), the author of the resolution claim, as
/// for every other MCP write. The label PATCH therefore succeeds for an item
/// owned by that agent's group, which is the item the stdio ownership gate
/// admits. A `claims:admin` HTTP caller retiring ANOTHER agent's item is
/// refused on a cleanly-migrated schema with nothing written: carrying the
/// caller's admin authority into a group this process cannot write is the
/// cross-agent ownership question (#374), not a stamping one. Only the
/// embedding of the resolution claim runs after COMMIT, best-effort.
pub async fn resolve_backlog_item(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: crate::types::ResolveBacklogItemParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    let original_id = parse_uuid(&params.original_id)?;

    // THE GATE READS RUN ON A STAMPED TRANSACTION, not the unstamped pool, and
    // it is a separate one from the write transaction below. The transaction is
    // needed because on an unstamped session `claims_tenancy`'s USING admits only
    // public rows, so a group-private original or basis read "not found" even for
    // its own author: the gate refused the one population the write stamp
    // exists to admit. It is SEPARATE because the submission's first phase can
    // call the embedding provider (the novelty gate), and a provider round trip
    // must not hold a transaction open. This one only reads; dropping it rolls
    // back nothing.
    let caller = server.write_identity(auth, viewer).await?;
    let mut gate_tx =
        crate::claim_helper::begin_author_stamped_tx(server, caller, "resolve_backlog_item")
            .await?;

    // Confirm the target exists; we do NOT require the "backlog" label —
    // a stricter precondition belongs to the call site (HTTP filters /
    // operator UI) rather than the verb.

    // Authorization: retiring an item is a LABEL write on it, so the caller
    // must be a writer of the item's owner group (`resolved` needs a writer,
    // not an admin), through the operator-team grant included, or hold
    // `claims:admin` over HTTP. Asked here, before the provider call, so a
    // refused caller costs nothing; asked again on the write transaction.
    // `owner_group_of` answers an unreadable or missing id "not found".
    let owner_group =
        crate::tools::admin_write::owner_group_of(&mut gate_tx, viewer, original_id).await?;
    let retire_ask = |owner_group| ControlAsk {
        claim: original_id,
        owner_group,
        verb: epigraph_db::ControlVerb::Label,
        need: epigraph_db::Control::Writer,
        action: "resolve",
    };
    require_owner_or_admin(&mut gate_tx, auth, caller, retire_ask(owner_group)).await?;

    // The resolution claim takes the ORIGINAL's visibility
    // (docs/tenancy/claim-visibility-controls.md section 3.3), not the default
    // team: a public backlog item resolved into a team would read as resolved
    // to everyone, while only the team could read why. Read on this stamped
    // transaction, so a group-private original is seen.
    let (resolution_visibility, resolution_group) = {
        let home = ClaimRepository::default_decl_for_author(&mut gate_tx, caller.agent_id())
            .await
            .map_err(db_caller_error)?
            .owner_group_bind();
        match ClaimRepository::tenancy_on_session_conn(&mut gate_tx, &[original_id])
            .await
            .map_err(internal_error)?
            .into_iter()
            .next()
        {
            Some((_, v, _)) if v == "public" => (Some("public".to_string()), None),
            Some((_, _, owner)) if Some(owner) == home => (Some("private".to_string()), None),
            Some((_, _, owner)) => (Some("team".to_string()), Some(owner.to_string())),
            None => (None, None),
        }
    };

    // Resolve the closure basis BEFORE anything is created.
    //
    // Ordering is the load-bearing decision here: a bad or unreadable basis id
    // discovered AFTER `submit_claim` would leave an orphan resolution claim
    // with no edges — and, once the label patch ran, an item that looks closed
    // with no recorded basis at all, which is the exact failure this parameter
    // exists to prevent.
    //
    // The existence check goes through the caller's `viewer`, the same read
    // `original` above uses. That is deliberate and is the tenancy property of
    // this feature: a caller cannot point a `justifies` edge at a claim they
    // cannot see, and an invisible basis is REFUSED rather than silently
    // dropped. Silently dropping would be worse than either alternative — it
    // would record a closure whose basis set is quietly smaller than the one
    // the caller asked for.
    let mut basis_ids: Vec<uuid::Uuid> = Vec::with_capacity(params.basis_claim_ids.len());
    for raw in &params.basis_claim_ids {
        let basis_uuid = parse_uuid(raw)?;
        if basis_uuid == original_id {
            return Err(invalid_params(format!(
                "basis claim {basis_uuid} is the backlog item being resolved; a closure \
                 cannot be its own justification"
            )));
        }
        ClaimRepository::get_by_id(&mut *gate_tx, viewer, ClaimId::from_uuid(basis_uuid))
            .await
            .map_err(internal_error)?
            .ok_or_else(|| {
                invalid_params(format!("basis claim {basis_uuid} not found or not visible"))
            })?;
        if !basis_ids.contains(&basis_uuid) {
            basis_ids.push(basis_uuid);
        }
    }
    drop(gate_tx);

    // 1. The resolution claim, through the canonical pipeline's first phase
    //    (validation + signing). Nothing is written yet.
    let methodology = params
        .methodology
        .unwrap_or_else(|| "expert_elicitation".to_string());
    let resolution_content = format!("Resolves {}: {}", original_id, params.resolution_content);
    let submit_params = crate::types::SubmitClaimParams {
        content: resolution_content,
        methodology,
        evidence_data: format!(
            "Operational resolution of backlog claim {}. Filed via resolve_backlog_item.",
            original_id
        ),
        evidence_type: "testimonial".to_string(),
        confidence: 0.8,
        source_url: None,
        reasoning: Some(format!(
            "Backlog claim {original_id} retired by agent assertion via resolve_backlog_item."
        )),
        labels: vec!["resolved".to_string()],
        // Resolution claims are operational provenance records, not
        // epistemic content competing for novelty against the corpus —
        // never suppress or flag them via the semantic gate.
        novelty_threshold: Some(0.0),
        visibility: resolution_visibility,
        group_id: resolution_group,
        dataset: None,
    };
    let sub = match prepare_submission(server, viewer, submit_params, auth).await? {
        PreparedSubmission::Fresh(sub) => *sub,
        // Unreachable at `novelty_threshold = 0.0`: no distance is below zero,
        // so the gate never returns an existing claim for a resolution. Refused
        // rather than trusted, because following it would retire the item
        // against a claim this call did not write.
        PreparedSubmission::NearDuplicate { .. } => {
            return Err(crate::errors::internal_error_text(
                "resolve_backlog_item: the novelty gate returned an existing claim for a \
                 resolution at threshold 0.0; refusing to retire the item against a claim this \
                 call did not write. Nothing was written.",
            ))
        }
    };

    // THE ONE TRANSACTION. Resolution claim, `justifies` edges and the label
    // PATCH all run on it; see the function doc.
    let mut tx = crate::claim_helper::begin_author_stamped_tx_for(
        server,
        sub.author,
        "resolve_backlog_item",
        sub.tenancy.operator_grant.as_ref(),
    )
    .await?;
    let granted =
        crate::claim_helper::write_viewer(server, viewer, sub.author.agent_id(), &sub.tenancy)
            .await?;
    let viewer = granted.as_ref().unwrap_or(viewer);

    // RE-DECIDE THE GATE ON THE WRITE TRANSACTION. The reads above ran on
    // `gate_tx`, which is gone, and `prepare_submission` may have spent a
    // provider round trip since. An original reassigned, or a basis privatized
    // or deleted, inside that window would otherwise still be written against.
    // So the original and every basis are read again through the caller's
    // viewer, on the transaction the writes run on, and the control check is
    // re-run HERE against the owner group read on it (review finding,
    // atomicity-authz): a membership revoked, or the item moved to another
    // group, inside that window refuses the write.
    // Both reads are cheap point lookups; the gate above stays, because it is
    // what refuses a bad request BEFORE the provider call.
    let owner_group = ClaimRepository::write_target_of(&mut *tx, viewer, original_id)
        .await
        .map_err(internal_error)?
        .map(|(_, group)| group)
        .ok_or_else(|| {
            invalid_params(format!(
                "claim {original_id} is no longer visible; nothing was written"
            ))
        })?;
    let grant = require_owner_or_admin(&mut tx, auth, caller, retire_ask(owner_group)).await?;
    for basis_uuid in &basis_ids {
        ClaimRepository::get_by_id(&mut *tx, viewer, ClaimId::from_uuid(*basis_uuid))
            .await
            .map_err(internal_error)?
            .ok_or_else(|| {
                invalid_params(format!(
                    "basis claim {basis_uuid} is no longer visible; nothing was written"
                ))
            })?;
    }

    let written = write_submission(&mut tx, server, viewer, &sub.to_write(), "submit_claim")
        .await
        .map_err(write_submission_error)?;
    let resolution_uuid = written.claim.id.as_uuid();
    let resolution_id = resolution_uuid.to_string();

    // 2. Record the closure basis as `basis -justifies-> resolution` edges,
    //    BEFORE the label patch. The item must not read as closed until its
    //    basis is on the graph, because a closure with a `resolved` label and
    //    no basis is precisely the un-reopenable state this records against.
    //    Now that both are in one transaction the order is also what a reader
    //    of this function sees, not a partial-failure guarantee.
    //
    //    `create_if_not_exists_conn` keys on (source, target, relationship), so
    //    a retried call re-asserts rather than duplicating.
    let mut basis_edge_ids: Vec<String> = Vec::with_capacity(basis_ids.len());
    for basis_uuid in &basis_ids {
        // Direction is `basis -justifies-> resolution`, NOT the reverse. Two
        // reasons, and the second is the load-bearing one:
        //   1. It is the correct English reading — the basis justifies the
        //      resolution, not the other way round.
        //   2. `EdgeRepository::list_current_claim_targets`, which
        //      `retraction_cascade` uses to enumerate downstream work, takes a
        //      `source_id` and walks `WHERE e.source_id = $1`. With the basis on
        //      the TARGET side, retracting a basis could never reach the
        //      resolution that rested on it.
        // NOTE this alone does NOT make the closure defeasible — see the
        // `basis_claim_ids` doc in types.rs. `sheaf::restriction_kind_with_profile`
        // does not name "justifies", so it takes the `_ => Neutral` arm, and
        // `auto_wire_edge_if_epistemic` short-circuits on Neutral, so the edge
        // carries no BBA and the cascade's BBA filter skips it regardless of
        // direction. This direction is a precondition for a future fix, not the
        // fix itself.
        //
        // TENANCY. The trigger owns the edge by its endpoints: when both are
        // public, the group that owns the basis (the source end, migration
        // 482), otherwise the private endpoint's group. So a public basis of a
        // group this agent does not write for is refused (`LNK01`) and the
        // whole resolution rolls back.
        // Attested at INSERT by this server's key (R-49/R-50); a dedup hit
        // returns the existing edge unchanged.
        let (row, _was_created) = epigraph_db::EdgeRepository::create_if_not_exists_signed_conn(
            &mut tx,
            Some(server.edge_signing_key().await?),
            *basis_uuid,
            "claim",
            resolution_uuid,
            "claim",
            JUSTIFIES_RELATIONSHIP,
            Some(serde_json::json!({
                "via": "resolve_backlog_item",
                "closure_of": original_id.to_string(),
            })),
            None,
            None,
        )
        .await
        .map_err(|e| {
            // The basis is a public claim of a group this agent does not write
            // for (`LNK01`): a denial, with the database's coded words.
            if e.is_source_claim_link_refusal() {
                return crate::errors::db_caller_error(e);
            }
            crate::errors::internal_error_logged(
                format!(
                    "resolve_backlog_item: could not record basis {basis_uuid}. Nothing was \
                     written: the resolution claim was rolled back with it."
                ),
                e,
            )
        })?;
        basis_edge_ids.push(row.id.to_string());
    }

    // 3. PATCH the original's labels: add "resolved", keep "backlog". In the
    //    same transaction: a refusal here rolls back the resolution claim and
    //    its edges, so an item is never left open beside a resolution of it.
    //
    //    A `claims:admin` caller retiring an item in a group it cannot write
    //    takes the audited admin path for THIS step (batch H-b, D2): the
    //    resolution claim and its edges are the admin's own, in the admin's own
    //    group, and only the original's label crosses the group boundary, through
    //    the definer that records the admin as principal and writes the audit
    //    row. Same transaction, so the whole retirement is still one fact.
    //
    //    `scan-pending` rides with `resolved` on both arms (backlog fdee7d79):
    //    an item retired through THIS tool enters the observation lifecycle
    //    in the same write that retires it. A `resolved` label added any other
    //    way (`update_labels`, the HTTP labels route) gets no `scan-pending`,
    //    so `resolved` alone does not prove an item was queued for a check.
    let retire_labels = [RETIREMENT_LABEL.to_string(), SCAN_PENDING_LABEL.to_string()];
    let after_labels = if crate::tools::admin_write::takes_admin_path(grant, viewer, owner_group) {
        crate::tools::admin_write::admin_patch(
            &mut tx,
            auth,
            original_id,
            epigraph_db::AdminClaimAction::ResolveBacklogItem,
            &retire_labels,
            &[],
            None,
            None,
        )
        .await?
        .labels
    } else {
        ClaimRepository::update_labels_conn(&mut tx, original_id, &retire_labels, &[])
            .await
            .map_err(|e| {
                // A sealed claim is not edited in place (`claim_sealed`).
                if matches!(e, epigraph_db::DbError::Refused { .. }) {
                    return db_caller_error(e);
                }
                crate::errors::internal_error_logged(
                    format!(
                        "resolve_backlog_item: could not label {original_id} resolved. Nothing \
                         was written: the resolution claim and its basis edges were rolled back \
                         with it."
                    ),
                    e,
                )
            })?
    };

    if written.was_created {
        let recorded = crate::write_identity::write_actor(Some(caller.agent_id()), auth);
        epigraph_db::WriteRecord::claim_created(
            &mut tx,
            &recorded,
            resolution_uuid,
            &sub.content_hash,
        )
        .await;
    }
    tx.commit().await.map_err(internal_error)?;

    // After COMMIT, best-effort: the resolution claim's embedding, exactly as
    // `submit_claim` does it. Its response is not returned; this tool's is.
    let _ = finish_submission(server, viewer, sub, written, "submit_claim").await;

    success_json(&serde_json::json!({
        "resolution_claim_id": resolution_id,
        "original_id": original_id.to_string(),
        "original_labels": after_labels,
        "basis_claim_ids": basis_ids.iter().map(|u| u.to_string()).collect::<Vec<_>>(),
        "basis_edge_ids": basis_edge_ids,
    }))
}

/// Relationship byte string for a closure-basis edge: resolution → basis.
/// Defined once in `epigraph-auth`, which `epigraph-api`'s allow-list reads
/// too, so the edge this tool writes is one `POST /api/v1/edges` accepts.
pub use epigraph_auth::relationships::JUSTIFIES_RELATIONSHIP;

/// The one label that carries RETIREMENT semantics.
///
/// Exact byte string on purpose: it must be the same literal the canonical
/// open-backlog query filters on
/// (`query_claims_by_label(labels=["backlog"], exclude_labels=["resolved"])`,
/// `CLAUDE.md`). A case variant such as `Resolved` is deliberately NOT gated,
/// because it does not retire anything either — `exclude_labels` would not
/// match it, so the claim stays visible in every backlog query.
pub(crate) const RETIREMENT_LABEL: &str = "resolved";

/// The label `resolve_backlog_item` adds to the original beside
/// [`RETIREMENT_LABEL`] (backlog fdee7d79): the resolution has not yet been
/// checked against the system it claims to have fixed.
///
/// The lifecycle is `resolved -> scan-pending -> observed:yes|partial|no`. A
/// later check, outside this server, replaces this label with one of the
/// `observed:*` outcomes through `update_labels`; `observed:no` also files a
/// new backlog item. `resolved` stays on the item in every state, so the
/// open-backlog query is unchanged. Only the backlog item carries it, never
/// the resolution claim.
pub const SCAN_PENDING_LABEL: &str = "scan-pending";

/// Whether `e` is the database's UNCODED row-security refusal of a write to
/// `table` (`42501`, "new row violates row-level security policy ... for table
/// \"<table>\""): a tenancy `WITH CHECK` refused the stamp. A CODED `42501` a
/// trigger raises (a designed refusal with its own text), or a row-security
/// refusal on any OTHER table, is not this.
pub(crate) fn refused_by_row_security_on(e: &epigraph_db::DbError, table: &str) -> bool {
    matches!(
        e,
        epigraph_db::DbError::QueryFailed { source: sqlx::Error::Database(d) }
            if d.code().as_deref() == Some("42501")
                && d.message().starts_with("new row violates row-level security policy")
                && d.message().ends_with(&format!("for table \"{table}\""))
    )
}

/// The `data.rule` of [`evidence_not_writer`].
pub const EVIDENCE_NOT_WRITER_RULE: &str = "evidence_requires_claim_group_writer";

/// The named refusal for `update_with_evidence` on a claim the caller can read
/// but whose owning group its stamp cannot write (backlog 1c93eec8): a claim
/// that is not public (so migration 114's non-owner attach does not apply)
/// in a group where the caller is, say, a reader.
///
/// The evidence row inherits the claim's group, so the database refuses its
/// INSERT with an uncoded `42501`, before the DS wiring or the truth write
/// run. That is a denial of authority, so it is `INVALID_REQUEST` like
/// [`label_not_writer`], not the `INTERNAL_ERROR` a server fault takes: no
/// retry of the same request can succeed. It does not name the owning group,
/// and unlike [`label_not_writer`] it names no admin path, because this tool
/// has none.
fn evidence_not_writer(claim_id: Uuid) -> McpError {
    McpError {
        code: ErrorCode::INVALID_REQUEST,
        message: std::borrow::Cow::from(format!(
            "cannot attach evidence to claim {claim_id}: the claim is not public and is owned \
             by a group this write's identity holds no live writer or admin membership in, so \
             the database refused the write; nothing was written. Attach it as a writer of \
             that group"
        )),
        data: Some(serde_json::json!({
            "error": "not_writer",
            "rule": EVIDENCE_NOT_WRITER_RULE,
            "claim_id": claim_id,
            "retryable": false,
        })),
    }
}

/// The `data.rule` of [`evidence_data_already_on_claim`].
pub const EVIDENCE_DATA_ALREADY_ON_CLAIM_RULE: &str = "evidence_data_already_on_claim";

/// The named refusal for a `submit_claim` content-hash hit whose
/// `evidence_data` the claim already holds in the same tenancy (backlog
/// 24719c37).
///
/// Evidence on one claim is de-duplicated per owner on its body (BLAKE3 of
/// `evidence_data`, migration 171), so `EvidenceRepository` refuses the new
/// row with `DbError::DuplicateKey`, which used to surface as an opaque
/// `INTERNAL_ERROR`. It names the claim, which the caller can already read (a
/// content-hash hit reports it as `existing_claim_id`), and the input to
/// change. A dataset rides on its own evidence row, so it needs its own
/// `evidence_data` too.
fn evidence_data_already_on_claim(claim_id: Uuid) -> McpError {
    duplicate_evidence(
        claim_id,
        format!(
            "claim {claim_id} already exists with this content and already holds this \
             evidence_data, so the new evidence row duplicates one it has; nothing was written. \
             To attach more evidence (a dataset included), give it its own evidence_data, \
             e.g. a one-line description of the run"
        ),
    )
}

/// The `data.rule` of [`submission_already_recorded`].
pub const SUBMISSION_ID_ALREADY_RECORDED_RULE: &str = "submission_id_already_recorded";

/// Said by the two refusals a retry meets when the claim was sealed or unsealed
/// since the first call: an open claim knows a repeat by its text and a sealed
/// one by its `submission_id`, and neither sees the other's record.
const CHECK_BEFORE_A_RETRY: &str = "If this is a retry of a call whose answer you did not get, \
     check the claim first (list_claim_bbas): the claim may have been sealed or unsealed in \
     between, and evidence already recorded would then count twice";

/// The caller's `submission_id` for evidence on a sealed claim. Its value is
/// never repeated: a UUID's bytes are the caller's own.
fn submission_id_of(claim_id: Uuid, given: Option<&str>) -> Result<Uuid, McpError> {
    let given = given.map(str::trim).filter(|id| !id.is_empty());
    let problem = match given.map(Uuid::parse_str) {
        Some(Ok(id)) => return Ok(id),
        Some(Err(_)) => "must be a UUID",
        None => "is required",
    };
    Err(invalid_params(format!(
        "submission_id {problem}: claim {claim_id} is sealed, and its evidence has no text to \
         recognise a repeat by; nothing was written. Send the call again with submission_id set \
         to a new random UUID. A retry of the same submission reuses that UUID and is counted \
         once; a new observation takes a new one"
    )))
}

/// The refusal of a `submission_id` this author has used on this sealed claim,
/// with whatever numbers: the `duplicate_evidence` an open claim answers a
/// repeated `evidence_data` with. It names the BBA the first call stored, which
/// a caller that lost that call's answer does not have.
fn submission_already_recorded(
    claim_id: Uuid,
    filed: epigraph_db::repos::mass_function::SlotHolder,
) -> McpError {
    let mut err = duplicate_evidence(
        claim_id,
        format!(
            "claim {claim_id} already holds the evidence sent with this submission_id, as BBA \
             {}{}; nothing was written. Your first call was recorded and counted; do not send it \
             again. Use a new submission_id only for a different observation",
            filed.id,
            if filed.retracted {
                ", which was retracted since"
            } else {
                ""
            },
        ),
    );
    if let Some(serde_json::Value::Object(data)) = err.data.as_mut() {
        data.insert("rule".into(), SUBMISSION_ID_ALREADY_RECORDED_RULE.into());
        data.insert("mass_function_id".into(), filed.id.to_string().into());
    }
    err
}

/// `INVALID_PARAMS` with `message` and the `duplicate_evidence` data every
/// refusal of repeated evidence carries.
fn duplicate_evidence(claim_id: Uuid, message: String) -> McpError {
    let mut err = invalid_params(message);
    if let Some(serde_json::Value::Object(data)) = err.data.as_mut() {
        data.insert("error".into(), "duplicate_evidence".into());
        data.insert("rule".into(), EVIDENCE_DATA_ALREADY_ON_CLAIM_RULE.into());
        data.insert("claim_id".into(), claim_id.to_string().into());
        data.insert("retryable".into(), false.into());
    }
    err
}

/// The `data.rule` of [`evidence_attach_no_home_group`].
pub const EVIDENCE_ATTACH_NO_HOME_GROUP_RULE: &str = "evidence_attach_requires_writable_home_group";

/// The named refusal for `update_with_evidence` on a PUBLIC claim the caller
/// does not own (migration 114's non-owner attach) when the attachment has no
/// group to be owned by.
///
/// Migration 114 owns an attachment to a foreign public claim by
/// `epigraph_writer_group()`: the caller's personal group, or its operator's
/// for an operated agent, and only when the stamp can write that group. A
/// caller whose stamp writes some other group but neither of those gets NULL,
/// the row falls back to the claim's group, and row security refuses it with
/// the same uncoded `42501` as [`evidence_not_writer`]. The claim IS public
/// and joining its owning group is not the remedy, so this refusal says so
/// rather than reusing that text. Same class (`INVALID_REQUEST`, not
/// retryable, no group id).
fn evidence_attach_no_home_group(claim_id: Uuid) -> McpError {
    McpError {
        code: ErrorCode::INVALID_REQUEST,
        message: std::borrow::Cow::from(format!(
            "cannot attach evidence to public claim {claim_id}: evidence a non-owner attaches \
             to a public claim is owned by the caller's own personal group (or its operator's \
             personal group), and this write's identity holds no live writer membership in \
             either, so the database refused the write; nothing was written. Attach it from \
             an identity that can write its own personal group"
        )),
        data: Some(serde_json::json!({
            "error": "not_writer",
            "rule": EVIDENCE_ATTACH_NO_HOME_GROUP_RULE,
            "claim_id": claim_id,
            "retryable": false,
        })),
    }
}

/// The named refusal for an attach (`update_with_evidence`, a flat
/// `report_workflow_outcome`) whose evidence body the claim already holds in
/// the tenancy the new row would have: `EvidenceRepository`'s own
/// de-duplication, `DbError::DuplicateKey` with no constraint. The same
/// `data` as [`evidence_data_already_on_claim`]; `remedy` says what to change.
/// `None` for any other error, a real unique violation included.
pub(crate) fn repeated_evidence_refusal(
    e: &epigraph_db::DbError,
    claim_id: Uuid,
    remedy: &str,
) -> Option<McpError> {
    if !matches!(
        e,
        epigraph_db::DbError::DuplicateKey {
            constraint: None,
            ..
        }
    ) {
        return None;
    }
    Some(duplicate_evidence(
        claim_id,
        format!("claim {claim_id} already holds this evidence; nothing was written. {remedy}"),
    ))
}

/// The fields of an `update_with_evidence` call that hold free text and are
/// given, by name. Every other field is an id, a number, a boolean, the fixed
/// `evidence_type` list, or the `canonical_name` a step is looked up by, which
/// is stored nowhere.
fn readable_text_fields(params: &UpdateWithEvidenceParams) -> Vec<&'static str> {
    // Destructured, so that a field added later has to be placed here.
    let UpdateWithEvidenceParams {
        claim_id: _,
        canonical_name: _,
        step_index: _,
        evidence_data,
        evidence_type: _,
        supports: _,
        strength: _,
        source_url,
        labels,
        // Parsed as a UUID, and only a hash of it is stored.
        submission_id: _,
    } = params;
    [
        ("evidence_data", !evidence_data.trim().is_empty()),
        (
            "source_url",
            source_url.as_deref().is_some_and(|u| !u.trim().is_empty()),
        ),
        ("labels", !labels.is_empty()),
    ]
    .into_iter()
    .filter_map(|(name, given)| given.then_some(name))
    .collect()
}

/// The refusal of `update_with_evidence` on a sealed claim when the call
/// carries text: the code the database's own guard answers with (`EVS01`,
/// migration 477), and how to send the evidence without it. It never repeats
/// the text.
fn sealed_claim_takes_no_text(claim_id: Uuid, fields: &[&str]) -> McpError {
    crate::errors::refused(
        epigraph_db::errors::RefusalKind::State,
        format!(
            "{}: claim {claim_id} is sealed, and evidence on a sealed claim carries no readable \
             text; nothing was written. Send it again without {}: evidence_type, supports, \
             strength and a submission_id (a UUID) are enough, and they move the claim's \
             truth_value as on a claim that is not sealed. {CHECK_BEFORE_A_RETRY}",
            epigraph_db::refusal_codes::EVIDENCE_UNDER_SEAL_REFUSED,
            fields.join(", "),
        ),
    )
}

/// Map the error of `update_with_evidence`'s evidence INSERT: a body the claim
/// already holds is [`repeated_evidence_refusal`]; the uncoded
/// row-security refusal on `evidence` is [`evidence_not_writer`] on a claim
/// that is not foreign-public, and [`evidence_attach_no_home_group`] on one
/// that is (`foreign_claim`, measured on the same transaction before the
/// INSERT); everything else keeps [`internal_error`], so a coded refusal or a
/// fault still reaches the caller as it did before.
fn evidence_insert_error(e: epigraph_db::DbError, claim_id: Uuid, foreign_claim: bool) -> McpError {
    if refused_by_row_security_on(&e, "evidence") {
        tracing::warn!(
            target: "tenancy.scoped_write",
            claim_id = %claim_id,
            tool = "update_with_evidence",
            foreign_claim,
            error = %e,
            "evidence write refused by row security: the row's owning group is not in the \
             stamp's writable set; nothing was written"
        );
        return if foreign_claim {
            evidence_attach_no_home_group(claim_id)
        } else {
            evidence_not_writer(claim_id)
        };
    }
    repeated_evidence_refusal(
        &e,
        claim_id,
        "To attach more evidence, give it its own evidence_data",
    )
    .unwrap_or_else(|| internal_error(e))
}

/// The `data.rule` of [`label_not_writer`].
pub const LABEL_NOT_WRITER_RULE: &str = "label_requires_claim_group_writer";

/// The named refusal for a label write (`update_labels`, `patch_claim`) onto a
/// claim whose owning group the write's stamp cannot write (backlog 3e7bfee3).
///
/// Migration 077's `claims_tenancy` `WITH CHECK` refuses the `UPDATE claims`
/// with `42501` when the claim's `owner_group_id` is not in the stamp's
/// writable set. That is a denial of authority, so it is `INVALID_REQUEST`
/// (like `crate::errors::claim_not_writer`), not the `INTERNAL_ERROR` a server
/// fault takes: no retry of the same request can succeed. It does not name the
/// owning group (no claim read surface returns `owner_group_id`), and it names
/// the two ways in: the audited admin path, or the owning group's own writer.
fn label_not_writer(claim_id: Uuid, action: &str) -> McpError {
    McpError {
        code: ErrorCode::INVALID_REQUEST,
        message: std::borrow::Cow::from(format!(
            "cannot {action} claim {claim_id}: the claim is owned by a group this write's \
             identity holds no live writer or admin membership in, so the database refused \
             the write; nothing was written. Make the change as a writer of that group \
             (the owning agent's key), or through the audited admin path over HTTP with a \
             claims:admin token"
        )),
        data: Some(serde_json::json!({
            "error": "not_writer",
            "rule": LABEL_NOT_WRITER_RULE,
            "claim_id": claim_id,
            "retryable": false,
        })),
    }
}

/// Map the error of a label `UPDATE claims` on a stamped transaction for the
/// caller: the row-security `WITH CHECK` refusal ON `claims` itself (uncoded
/// `42501`, "new row violates row-level security policy ... for table
/// \"claims\"") is [`label_not_writer`]; everything else keeps
/// [`db_caller_error`], so a CODED `42501` a trigger raises (a designed
/// refusal), or a row-security refusal on ANOTHER table a trigger writes,
/// still reaches the caller as it was before.
///
/// `patch_claim` routes every write through here, including a
/// properties-only or trace-only patch: it is the same `UPDATE claims`, so the
/// same refusal, and the message names no label-specific remedy.
///
/// Mapped at the statement rather than preflighted against the stamp's
/// writable set, so it changes the ANSWER only, never which writes are
/// admitted: the database's own decision stays the one that counts.
fn label_write_error(e: epigraph_db::DbError, claim_id: Uuid, action: &str) -> McpError {
    if refused_by_row_security_on(&e, "claims") {
        tracing::warn!(
            target: "tenancy.scoped_write",
            claim_id = %claim_id,
            action,
            error = %e,
            "label write refused by row security: the claim's owning group is not in the \
             stamp's writable set; nothing was written"
        );
        return label_not_writer(claim_id, action);
    }
    db_caller_error(e)
}

pub async fn update_labels(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: crate::types::UpdateLabelsParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    if params.add.is_empty() && params.remove.is_empty() {
        return Err(invalid_params("must specify at least one of add/remove"));
    }
    let id = parse_uuid(&params.claim_id)?;
    // Author-stamped, because this is an `UPDATE claims` and `claims_tenancy`'s
    // WITH CHECK refuses it on an unstamped session. The stamp is the CALLER's
    // (batch H-b, D1): an author, or an operator over its agents' claims, writes
    // the group its own stamp can write. A `claims:admin` caller relabelling a
    // claim in a group it cannot write takes the audited admin path instead
    // (D2, `tools::admin_write`): same transaction (stamped from the ADMIN, never
    // the author), a definer that re-checks the grant and writes the audit row.
    let caller = server.write_identity(auth, viewer).await?;
    let mut tx =
        crate::claim_helper::begin_author_stamped_tx(server, caller, "update_labels").await?;
    let out = relabel_claim(
        &mut tx,
        viewer,
        auth,
        caller,
        id,
        &params.add,
        &params.remove,
    )
    .await?;
    tx.commit().await.map_err(internal_error)?;
    success_json(&serde_json::json!({
        "claim_id": id,
        "labels": out.labels,
        "admin_path": out.admin_path,
    }))
}

/// What one label write through [`relabel_claim`] left on the claim.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RelabelOutcome {
    /// The claim's labels after the write, as the statement returned them.
    pub labels: Vec<String>,
    /// Whether the write went through the audited admin path.
    pub admin_path: bool,
}

/// The per-claim body of [`update_labels`]: every gate it runs and the write
/// itself, on a transaction the CALLER opened (stamped from `caller` by
/// `begin_author_stamped_tx`) and commits.
///
/// A refusal returns before the write; the caller drops `tx`, which rolls back
/// everything the transaction wrote.
async fn relabel_claim(
    tx: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    auth: Option<&epigraph_auth::AuthContext>,
    caller: crate::write_identity::WriteIdentity,
    id: Uuid,
    add: &[String],
    remove: &[String],
) -> Result<RelabelOutcome, McpError> {
    // `db_caller_error`, not `internal_error`: a label refused by
    // `reject_unexpanded_labels` is the caller's input, not a server fault. The
    // repo layer refuses it inside the same statement that would have written
    // it, so nothing is persisted — only the reported code was wrong here.
    //
    // CONTROL OF THE CLAIM'S OWNER GROUP for the whole mutation, on every
    // transport, whatever the labels (ownership P1): a writer of the owning
    // group, whoever authored the claim, through the operator-team grant
    // included (a LABEL verb), or `claims:admin` over HTTP. Read on the SAME
    // stamped transaction; a refusal drops `tx`, which rolls back, so nothing
    // is written. `owner_group_of` answers an unreadable claim "not found".
    let owner_group = crate::tools::admin_write::owner_group_of(tx, viewer, id).await?;
    let grant = CallerAuthority::of(auth)
        .must_own(
            &mut *tx,
            caller,
            ControlAsk {
                claim: id,
                owner_group,
                verb: epigraph_db::ControlVerb::Label,
                need: epigraph_db::Control::Writer,
                action: "relabel",
            },
        )
        .await?;
    let admin_path = crate::tools::admin_write::takes_admin_path(grant, viewer, owner_group);
    let labels = if admin_path {
        crate::tools::admin_write::admin_patch(
            tx,
            auth,
            id,
            epigraph_db::AdminClaimAction::UpdateLabels,
            add,
            remove,
            None,
            None,
        )
        .await?
        .labels
    } else {
        // A claim owned by a group the stamp cannot write: the named
        // `label_not_writer` refusal, not an internal error (backlog 3e7bfee3).
        ClaimRepository::update_labels_conn(tx, id, add, remove)
            .await
            .map_err(|e| label_write_error(e, id, "relabel"))?
    };
    Ok(RelabelOutcome { labels, admin_path })
}

pub async fn patch_claim(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: crate::types::PatchClaimParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    let id = parse_uuid(&params.claim_id)?;
    let trace = match &params.trace_id {
        Some(s) => Some(parse_uuid(s)?),
        None => None,
    };
    if trace.is_none()
        && params.properties.is_none()
        && params.add_labels.is_empty()
        && params.remove_labels.is_empty()
    {
        return Err(invalid_params(
            "at least one of trace_id/properties/add_labels/remove_labels required",
        ));
    }
    // ONE TRANSACTION, STAMPED FROM THE WRITE IDENTITY (the caller over HTTP, the server's own agent on stdio; batch H-b D1), and every read
    // and write below runs on it.
    //
    // This was `server.pool.begin()`: atomic, but carrying no tenancy context,
    // so on a cleanly-migrated schema `claims_tenancy`'s `WITH CHECK` refused
    // `patch_claim_atomic_conn`'s UPDATE. That session's writable set is `{}`.
    // It was not converted with `update_labels` because
    // `patch_claim_atomic_conn` took a `&mut sqlx::Transaction`, which a
    // `ScopedTx` is not. It now takes the connection a `ScopedTx` derefs to.
    //
    // THE STAMP IS THE WRITE IDENTITY's, the same as `update_labels`, and for
    // the same reason. A claim owned by a group the caller cannot write is
    // refused loudly (`42501` from the UPDATE, or not-found from the row lock),
    // with nothing written — unless the caller holds `claims:admin`, in which
    // case the whole patch takes the audited admin path (batch H-b, D2).
    let caller = server.write_identity(auth, viewer).await?;
    let mut tx =
        crate::claim_helper::begin_author_stamped_tx(server, caller, "patch_claim").await?;

    // The CALLER's read authority, on the same transaction: an invisible claim
    // is reported as not found, exactly like a missing one (backlog 30c29c52).
    let owner_group = crate::tools::admin_write::owner_group_of(&mut tx, viewer, id).await?;

    // CONTROL OF THE CLAIM'S OWNER GROUP for the whole patch, on every
    // transport (ownership P1): a writer of the owning group, whoever authored
    // the claim, or `claims:admin` over HTTP. A patch of labels only is a LABEL
    // verb (the operator-team grant also admits it, as the database does); a
    // trace or properties change is CONTENT.
    let verb = if trace.is_none() && params.properties.is_none() {
        epigraph_db::ControlVerb::Label
    } else {
        epigraph_db::ControlVerb::Content
    };
    let grant = CallerAuthority::of(auth)
        .must_own(
            &mut tx,
            caller,
            ControlAsk {
                claim: id,
                owner_group,
                verb,
                need: epigraph_db::Control::Writer,
                action: "patch",
            },
        )
        .await?;
    let admin_path = crate::tools::admin_write::takes_admin_path(grant, viewer, owner_group);
    let diff: epigraph_db::PatchClaimDiff = if admin_path {
        crate::tools::admin_write::admin_patch(
            &mut tx,
            auth,
            id,
            epigraph_db::AdminClaimAction::PatchClaim,
            &params.add_labels,
            &params.remove_labels,
            params.properties.as_ref(),
            trace,
        )
        .await?
        .into()
    } else {
        ClaimRepository::patch_claim_atomic_conn(
            &mut tx,
            ClaimId::from_uuid(id),
            &PatchClaimInput {
                trace_id: trace,
                properties: params.properties.clone(),
                add_labels: params.add_labels.clone(),
                remove_labels: params.remove_labels.clone(),
            },
        )
        .await
        .map_err(|e| label_write_error(e, id, "patch"))?
    };
    // The row `PATCH /api/v1/claims/:id` leaves (backlog 49efaec1). Best-effort
    // here, as every row an MCP write leaves: a refused one keeps the patch.
    let recorded = crate::write_identity::write_actor(Some(caller.agent_id()), auth);
    if let Err(e) = epigraph_db::WriteRecord::claim_patched(&mut tx, &recorded, id, &diff).await {
        tracing::warn!(claim_id = %id, error = %e, "patch_claim: failed to record provenance");
    }
    tx.commit().await.map_err(internal_error)?;
    success_json(&serde_json::json!({
        "claim_id": id,
        "after_labels": diff.after_labels,
        "after_properties": diff.after_props,
        "after_trace": diff.after_trace,
        "admin_path": admin_path,
    }))
}

pub async fn query_undecomposed_claims(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: crate::types::QueryUndecomposedClaimsParams,
) -> Result<CallToolResult, McpError> {
    let mut read = server.read_as(viewer, "query_undecomposed_claims").await?;
    let results = undecomposed_claims_page(&mut read, viewer, params)
        .await
        .map_err(from_service)?;
    read.commit().await.map_err(internal_error)?;
    success_json(&results)
}

#[cfg(test)]
mod tests {
    // Nested in `tests` because `tests/no_inline_sql_in_tools.rs` requires the first
    // `#[cfg(test)]` in a tools file to introduce `mod tests` and be the last item.
    mod repeated_evidence_tests {
        use super::super::repeated_evidence_refusal;
        use epigraph_db::DbError;
        use uuid::Uuid;

        fn duplicate_key(constraint: Option<&str>) -> DbError {
            DbError::DuplicateKey {
                entity: "Evidence".into(),
                constraint: constraint.map(Into::into),
            }
        }

        /// The repository's own de-duplication names no constraint and is the
        /// caller's repeat. A unique violation the database raised names one:
        /// it is not a repeated body, so it is left to the caller's mapping.
        #[test]
        fn only_the_repositorys_own_duplicate_is_a_repeated_body() {
            let claim = Uuid::new_v4();
            let refusal = repeated_evidence_refusal(&duplicate_key(None), claim, "remedy")
                .expect("the repository's own de-duplication is named");
            assert_eq!(refusal.data.expect("data")["error"], "duplicate_evidence");

            let raised = duplicate_key(Some("evidence_pkey"));
            assert!(repeated_evidence_refusal(&raised, claim, "remedy").is_none());
        }
    }

    mod dedup_block_tests {
        //! The lists `dedup_block` reports per path. Both arms are also measured
        //! end-to-end: the content-hash arm in `tests/dedup_response_signal.rs`,
        //! the novelty-gate arm in `tests/novelty_gate_corroboration_app_role.rs`.
        use super::super::dedup_block;
        use crate::types::{DedupBy, SubmitClaimParams};

        fn params() -> SubmitClaimParams {
            SubmitClaimParams {
                content: "c".into(),
                methodology: "direct_observation".into(),
                evidence_data: "e".into(),
                evidence_type: "logical".into(),
                confidence: 0.5,
                source_url: Some("u".into()),
                reasoning: Some("r".into()),
                labels: vec!["l".into()],
                novelty_threshold: Some(0.1),
                visibility: None,
                group_id: None,
                dataset: Some(
                    serde_json::from_value(serde_json::json!({
                        "root_uri": "s3://b/run",
                        "manifest_hash": format!("blake3:{}", "0".repeat(64)),
                        "file_count": 1,
                        "total_bytes": 1
                    }))
                    .unwrap(),
                ),
            }
        }

        /// A corroboration (backlog 4f4c6175) records the evidence inputs on
        /// the existing claim and drops the claim-level ones.
        #[test]
        fn a_novelty_gate_corroboration_applies_the_evidence_inputs_only() {
            let d = dedup_block(DedupBy::NoveltyGate, uuid::Uuid::nil(), &params(), true);
            for want in [
                "evidence_data",
                "evidence_type",
                "confidence",
                "source_url",
                "dataset",
            ] {
                assert!(d.inputs_applied.contains(&want), "{want}: {d:?}");
                assert!(!d.inputs_discarded.contains(&want), "{want}: {d:?}");
            }
            for want in ["content", "methodology", "reasoning", "labels"] {
                assert!(d.inputs_discarded.contains(&want), "{want}: {d:?}");
                assert!(!d.inputs_applied.contains(&want), "{want}: {d:?}");
            }
            assert!(
                !d.inputs_discarded.contains(&"novelty_threshold")
                    && !d.inputs_applied.contains(&"novelty_threshold"),
                "the threshold decided the hit; it was not discarded: {d:?}"
            );
        }

        /// A repeat of evidence the caller's group had already attached writes
        /// nothing, so nothing is applied.
        #[test]
        fn a_repeated_corroboration_discards_every_supplied_input() {
            let d = dedup_block(DedupBy::NoveltyGate, uuid::Uuid::nil(), &params(), false);
            assert!(d.inputs_applied.is_empty(), "{d:?}");
            for want in [
                "content",
                "methodology",
                "evidence_data",
                "evidence_type",
                "confidence",
                "source_url",
                "reasoning",
                "labels",
                "dataset",
            ] {
                assert!(d.inputs_discarded.contains(&want), "{want}: {d:?}");
            }
        }

        #[test]
        fn unsupplied_inputs_are_listed_nowhere() {
            let mut p = params();
            p.source_url = None;
            p.reasoning = None;
            p.labels.clear();
            p.novelty_threshold = None;
            p.dataset = None;
            for by in [DedupBy::NoveltyGate, DedupBy::ContentHash] {
                let d = dedup_block(by, uuid::Uuid::nil(), &p, true);
                for absent in [
                    "source_url",
                    "reasoning",
                    "labels",
                    "novelty_threshold",
                    "dataset",
                ] {
                    assert!(
                        !d.inputs_applied.contains(&absent)
                            && !d.inputs_discarded.contains(&absent),
                        "{absent} listed for {by:?}: {d:?}"
                    );
                }
            }
        }
    }

    use super::parse_methodology;
    use epigraph_core::Methodology;
    use epigraph_engine::calibration::CalibrationConfig;

    /// The canonical accepted string for every [`Methodology`] variant.
    ///
    /// The `match` is exhaustive **on purpose**: adding a tenth variant to
    /// `Methodology` breaks this file at compile time, forcing whoever adds it
    /// to also give it a route in through the MCP write surface. Three variants
    /// (`Abductive`, `Extraction`, `VisualInspection`) sat unreachable from
    /// `parse_methodology` precisely because nothing enforced this.
    const fn canonical_token(m: Methodology) -> &'static str {
        match m {
            Methodology::Deductive => "deductive_logic",
            Methodology::Inductive => "inductive_generalization",
            Methodology::Abductive => "abductive",
            Methodology::Instrumental => "instrumental",
            Methodology::Extraction => "extraction",
            Methodology::BayesianInference => "bayesian_inference",
            Methodology::VisualInspection => "visual_inspection",
            Methodology::FormalProof => "formal_proof",
            Methodology::Heuristic => "expert_elicitation",
        }
    }

    const ALL_METHODOLOGIES: [Methodology; 9] = [
        Methodology::Deductive,
        Methodology::Inductive,
        Methodology::Abductive,
        Methodology::Instrumental,
        Methodology::Extraction,
        Methodology::BayesianInference,
        Methodology::VisualInspection,
        Methodology::FormalProof,
        Methodology::Heuristic,
    ];

    #[test]
    fn every_methodology_variant_is_reachable_from_the_mcp_surface() {
        for m in ALL_METHODOLOGIES {
            let token = canonical_token(m);
            assert_eq!(
                parse_methodology(token),
                Ok(m),
                "Methodology::{m:?} has no accepted string on the submit_claim \
                 surface — an agent can never record a claim under it"
            );
        }
    }

    #[test]
    fn direct_observation_is_an_accepted_methodology() {
        // BL-9: the dominant evidence mode for an engineering defect is "I ran
        // it and watched it fail". Every one of these was rejected outright.
        // Instrumental is the repo's own answer: calibration.toml
        // [methodology_aliases] maps `experimental_observation = "instrumental"`.
        for s in [
            "direct_observation",
            "observation",
            "observational",
            "experimental_observation",
            "Direct-Observation",
        ] {
            assert_eq!(
                parse_methodology(s),
                Ok(Methodology::Instrumental),
                "{s:?} must be accepted as direct observation"
            );
        }
    }

    #[test]
    fn meta_analysis_is_an_inductive_generalization_not_a_formal_proof() {
        for s in ["meta_analysis", "meta-analysis", "meta"] {
            assert_eq!(
                parse_methodology(s),
                Ok(Methodology::Inductive),
                "{s:?} must resolve to an inductive generalization over studies"
            );
        }
        // The concrete harm of the old mapping, stated on the single scale it
        // lives on: FormalProof (1.2) is the highest trust modifier in the
        // system, above Deductive (1.1). A statistical synthesis of prior
        // studies must not outrank deductive logic — calibration.toml ranks
        // meta_analysis 0.80 BELOW deductive_logic 0.85.
        let meta = parse_methodology("meta_analysis").expect("meta_analysis parses");
        assert!(
            meta.weight_modifier() < Methodology::Deductive.weight_modifier(),
            "meta-analysis weight {} must be below deductive logic's {}",
            meta.weight_modifier(),
            Methodology::Deductive.weight_modifier()
        );
    }

    #[test]
    fn previously_unreachable_variants_now_parse() {
        assert_eq!(parse_methodology("abductive"), Ok(Methodology::Abductive));
        assert_eq!(parse_methodology("extraction"), Ok(Methodology::Extraction));
        assert_eq!(
            parse_methodology("visual_inspection"),
            Ok(Methodology::VisualInspection)
        );
        // FormalProof lost its only (mis-mapped) route when meta_analysis was
        // retargeted; it must keep one under its own name.
        assert_eq!(
            parse_methodology("formal_proof"),
            Ok(Methodology::FormalProof)
        );
    }

    /// Drift guard, mirroring `tests/evidence_type_vocab.rs`: a methodology the
    /// DS calibrator has a tuned profile for must not be rejected by the write
    /// surface that produces the claims it calibrates.
    #[test]
    fn the_calibrated_methodology_vocabulary_is_accepted() {
        let cal =
            CalibrationConfig::from_workspace_root().expect("load workspace calibration.toml");

        // Non-vacuity. `from_workspace_root()` does NOT error when
        // calibration.toml is unreadable — it silently returns
        // `default_for_phase2_fallback()`, whose maps are all EMPTY, which
        // would make both loops below iterate zero times and pass trivially.
        assert!(
            cal.methodology_profiles.contains_key("observational"),
            "calibration.toml did not load (empty fallback) — this test would \
             otherwise pass vacuously"
        );
        assert!(
            cal.methodology_aliases
                .contains_key("experimental_observation"),
            "calibration.toml aliases did not load — this test would otherwise \
             pass vacuously"
        );

        for key in cal
            .methodology_profiles
            .keys()
            .filter(|k| k.as_str() != "default")
        {
            assert!(
                parse_methodology(key).is_ok(),
                "calibration.toml [methodology_profiles] has a tuned profile for \
                 {key:?} but the MCP submit_claim surface rejects it"
            );
        }
        for alias in cal.methodology_aliases.keys() {
            assert!(
                parse_methodology(alias).is_ok(),
                "calibration.toml [methodology_aliases] accepts {alias:?} but the \
                 MCP submit_claim surface rejects it"
            );
        }
    }

    #[test]
    fn the_five_correct_pre_existing_mappings_are_preserved() {
        // BL-9 changed exactly one existing arm (meta_analysis). These five are
        // load-bearing for already-stored traces and must not move.
        assert_eq!(
            parse_methodology("bayesian_inference"),
            Ok(Methodology::BayesianInference)
        );
        assert_eq!(
            parse_methodology("deductive_logic"),
            Ok(Methodology::Deductive)
        );
        assert_eq!(
            parse_methodology("inductive_generalization"),
            Ok(Methodology::Inductive)
        );
        // `resolve_backlog_item` defaults to this string on every backlog
        // retirement; calibration ranks expert_elicitation lowest (0.45 support
        // / 0.45 ignorance) and Heuristic is the lowest weight (0.5).
        assert_eq!(
            parse_methodology("expert_elicitation"),
            Ok(Methodology::Heuristic)
        );
        // Agrees with the sibling mapping `ingestion::methodology_from_planned`,
        // which maps "statistical" | "instrumental" | "computational" the same way.
        assert_eq!(
            parse_methodology("statistical_analysis"),
            Ok(Methodology::Instrumental)
        );
    }

    #[test]
    fn an_unknown_methodology_is_still_rejected() {
        assert!(parse_methodology("vibes").is_err());
        assert!(parse_methodology("").is_err());
    }

    use super::{
        normalize_methodology, reasoning_type_for_submitted, trace_reasoning_type,
        METHODOLOGY_VOCABULARY,
    };
    use epigraph_db::ReasoningTraceRepository;

    /// Every accepted string has an explicit stored reasoning_type, and it is
    /// one `reasoning_type_valid` admits — so no accepted submission can fail
    /// at the CHECK, and none silently falls back.
    #[test]
    fn every_accepted_methodology_has_an_explicit_reasoning_type_in_the_check_set() {
        assert!(METHODOLOGY_VOCABULARY.len() >= 36, "vocabulary shrank");
        for &(token, _, reasoning_type) in METHODOLOGY_VOCABULARY {
            assert!(
                ReasoningTraceRepository::REASONING_TYPES.contains(&reasoning_type),
                "{token:?} maps to {reasoning_type:?}, which reasoning_type_valid refuses"
            );
            assert_eq!(
                reasoning_type_for_submitted(token),
                Some(reasoning_type),
                "{token:?}"
            );
        }
    }

    /// A row whose token is not already normalized, or that repeats an
    /// earlier token, can never be reached by a lookup.
    #[test]
    fn every_vocabulary_row_is_reachable() {
        let mut seen = std::collections::HashSet::new();
        for &(token, _, _) in METHODOLOGY_VOCABULARY {
            assert_eq!(
                normalize_methodology(token),
                token,
                "{token:?} is not in normalized form, so no input can match it"
            );
            assert!(seen.insert(token), "{token:?} appears twice");
        }
    }

    /// The trust bucket and stored reasoning_type for every accepted token,
    /// written out independently of the table (the buckets are the arms of
    /// the pre-table `parse_methodology` match), so a moved or mis-edited row
    /// fails here. Exactly one family (the observation family) differs from
    /// the enum-level `ReasoningTraceRepository::reasoning_type_for(bucket)`.
    #[test]
    fn reasoning_type_table_rows() {
        let expected: &[(&[&str], Methodology, &str)] = &[
            (
                &["bayesian_inference", "bayesian"],
                Methodology::BayesianInference,
                "statistical",
            ),
            (
                &[
                    "deductive_logic",
                    "deductive",
                    "deductive_reasoning",
                    "theoretical_derivation",
                ],
                Methodology::Deductive,
                "deductive",
            ),
            (
                &[
                    "inductive_generalization",
                    "inductive",
                    "meta_analysis",
                    "meta",
                ],
                Methodology::Inductive,
                "inductive",
            ),
            (&["abductive"], Methodology::Abductive, "abductive"),
            (
                &[
                    "statistical_analysis",
                    "statistical",
                    "statistical_inference",
                ],
                Methodology::Instrumental,
                "statistical",
            ),
            (
                &["computational", "computational_simulation"],
                Methodology::Instrumental,
                "statistical",
            ),
            (
                &[
                    "direct_observation",
                    "observation",
                    "observational",
                    "experimental_observation",
                ],
                Methodology::Instrumental,
                "observational",
            ),
            (
                &["instrumental", "instrumental_measurement"],
                Methodology::Instrumental,
                "statistical",
            ),
            (
                &["negative_result"],
                Methodology::Instrumental,
                "statistical",
            ),
            (
                &["visual_inspection"],
                Methodology::VisualInspection,
                "statistical",
            ),
            (
                &[
                    "extraction",
                    "llm_extraction",
                    "literature_synthesis",
                    "legal_document_review",
                    "textbook_assertion",
                ],
                Methodology::Extraction,
                "statistical",
            ),
            (
                &["formal_proof", "proof", "mathematical_proof"],
                Methodology::FormalProof,
                "deductive",
            ),
            (
                &["expert_elicitation", "expert", "testimonial", "heuristic"],
                Methodology::Heuristic,
                "abductive",
            ),
        ];
        let mut covered = 0;
        for (tokens, bucket, want) in expected {
            for token in *tokens {
                assert_eq!(
                    parse_methodology(token),
                    Ok(*bucket),
                    "{token:?} must stay in the {bucket:?} trust bucket"
                );
                assert_eq!(
                    reasoning_type_for_submitted(token),
                    Some(*want),
                    "{token:?} must be stored as {want:?}"
                );
                covered += 1;
            }
        }
        assert_eq!(
            covered,
            METHODOLOGY_VOCABULARY.len(),
            "a vocabulary row has no expected reasoning_type here"
        );

        let differs: Vec<&str> = METHODOLOGY_VOCABULARY
            .iter()
            .filter(|(_, bucket, rt)| ReasoningTraceRepository::reasoning_type_for(*bucket) != *rt)
            .map(|(t, _, _)| *t)
            .collect();
        assert_eq!(
            differs,
            [
                "observational",
                "observation",
                "direct_observation",
                "experimental_observation"
            ],
            "only the observation family may differ from the enum-level mapping"
        );
    }

    #[test]
    fn the_calibrated_methodology_vocabulary_has_a_reasoning_type() {
        let cal =
            CalibrationConfig::from_workspace_root().expect("load workspace calibration.toml");
        assert!(
            cal.methodology_aliases
                .contains_key("experimental_observation"),
            "calibration.toml did not load (empty fallback) — vacuous otherwise"
        );
        for key in cal
            .methodology_profiles
            .keys()
            .filter(|k| k.as_str() != "default")
            .chain(cal.methodology_aliases.keys())
        {
            assert!(
                reasoning_type_for_submitted(key).is_some(),
                "calibration.toml knows {key:?} but it has no stored reasoning_type"
            );
        }
    }

    #[test]
    fn the_trace_reasoning_type_reads_the_submitted_string_and_falls_back_to_the_bucket() {
        // The submitted string decides, normalized like parse_methodology.
        assert_eq!(
            trace_reasoning_type("Direct-Observation", Methodology::Instrumental),
            "observational"
        );
        assert_eq!(
            trace_reasoning_type("statistical_analysis", Methodology::Instrumental),
            "statistical"
        );
        // Unreachable through submit_claim (parse_methodology rejects first),
        // but if it ever happens the write still stores a CHECK-valid value:
        // the enum-level mapping of the bucket, not a hardcoded default.
        assert_eq!(
            trace_reasoning_type("vibes", Methodology::FormalProof),
            "deductive"
        );
        assert_eq!(
            trace_reasoning_type("vibes", Methodology::Instrumental),
            "statistical"
        );
    }

    /// A failed DS wire tells the caller WHICH of ds_auto's steps failed and
    /// nothing of the cause; an error that does not open with one of those
    /// steps gets the step-less message (backlog 49863d2c).
    #[test]
    fn a_ds_wire_failure_message_keeps_the_step_and_withholds_the_cause() {
        use super::ds_wire_failure_message;
        let late = ds_wire_failure_message(
            "update_claim_belief: error returned from database: new row for relation \
             \"claims\" violates check constraint \"chk_secret_5c1e\"",
        );
        assert!(late.starts_with("update_claim_belief: "), "{late}");
        assert!(late.contains("Rolled back"), "{late}");
        assert!(
            !late.contains("chk_secret_5c1e") && !late.contains("violates"),
            "{late}"
        );
        let spaced = ds_wire_failure_message("store truth_value seed: pool timed out");
        assert!(spaced.starts_with("store truth_value seed: "), "{spaced}");
        assert!(!spaced.contains("timed out"), "{spaced}");

        // Not a ds_auto step: the step-less message, whatever the prefix's shape.
        for e in [
            "error returned from database: relation \"secret_5c1e\" does not exist",
            "frame \"binary_truth\": could not open a savepoint: db-host-5c1e",
            "assign_claim_secret_5c1e: x",
            "ASSIGN_CLAIM: x",
            "assign_claim",
            "",
        ] {
            let m = ds_wire_failure_message(e);
            assert!(
                m.starts_with("the claim's Dempster-Shafer belief could not be wired"),
                "{e:?} -> {m}"
            );
            assert!(!m.contains("5c1e") && !m.contains("ASSIGN"), "{e:?} -> {m}");
        }
    }

    mod evidence_insert_error_tests {
        //! Which database errors `update_with_evidence`'s evidence INSERT names
        //! (backlog 1c93eec8): only the UNCODED row-security refusal on
        //! `evidence` itself, split by whether the claim is foreign-public. A
        //! coded `42501` a trigger raises, a row-security refusal on another
        //! table, and any other fault keep `internal_error`. The two named
        //! arms are measured end to end in
        //! `tests/update_with_evidence_not_writer_refusal.rs`; the negative
        //! arms cannot be produced on demand through the tool, so they are
        //! pinned here on a synthetic database error.
        use super::super::{
            evidence_insert_error, EVIDENCE_ATTACH_NO_HOME_GROUP_RULE, EVIDENCE_NOT_WRITER_RULE,
        };
        use rmcp::model::ErrorCode;
        use std::borrow::Cow;

        #[derive(Debug)]
        struct FakeDbError {
            code: &'static str,
            message: String,
        }
        impl std::fmt::Display for FakeDbError {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(&self.message)
            }
        }
        impl std::error::Error for FakeDbError {}
        impl sqlx::error::DatabaseError for FakeDbError {
            fn message(&self) -> &str {
                &self.message
            }
            fn code(&self) -> Option<Cow<'_, str>> {
                Some(Cow::Borrowed(self.code))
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

        fn db_error(code: &'static str, message: &str) -> epigraph_db::DbError {
            epigraph_db::DbError::QueryFailed {
                source: sqlx::Error::Database(Box::new(FakeDbError {
                    code,
                    message: message.to_string(),
                })),
            }
        }

        const RLS_ON_EVIDENCE: &str =
            "new row violates row-level security policy for table \"evidence\"";

        #[test]
        fn the_uncoded_refusal_on_evidence_is_named_by_claim_kind() {
            let claim = uuid::Uuid::new_v4();
            let e = evidence_insert_error(db_error("42501", RLS_ON_EVIDENCE), claim, false);
            assert_eq!(e.code, ErrorCode::INVALID_REQUEST, "{e:?}");
            let data = e.data.clone().expect("data");
            assert_eq!(data["rule"], EVIDENCE_NOT_WRITER_RULE, "{e:?}");
            assert!(e.message.contains("is not public"), "{e:?}");

            let e = evidence_insert_error(db_error("42501", RLS_ON_EVIDENCE), claim, true);
            assert_eq!(e.code, ErrorCode::INVALID_REQUEST, "{e:?}");
            let data = e.data.clone().expect("data");
            assert_eq!(data["error"], "not_writer", "{e:?}");
            assert_eq!(data["rule"], EVIDENCE_ATTACH_NO_HOME_GROUP_RULE, "{e:?}");
            assert!(
                !e.message.contains("is not public"),
                "a foreign PUBLIC claim's refusal must not call it not public: {e:?}"
            );
        }

        #[test]
        fn other_refusals_and_faults_stay_internal_errors() {
            let claim = uuid::Uuid::new_v4();
            for foreign in [false, true] {
                for (code, message) in [
                    // A coded refusal a trigger raises with its own text.
                    ("42501", "permission denied: designed trigger refusal"),
                    // Row security on a table OTHER than evidence.
                    (
                        "42501",
                        "new row violates row-level security policy for table \"mass_functions\"",
                    ),
                    // The right text under another SQLSTATE.
                    ("23514", RLS_ON_EVIDENCE),
                ] {
                    let e = evidence_insert_error(db_error(code, message), claim, foreign);
                    assert_eq!(
                        e.code,
                        ErrorCode::INTERNAL_ERROR,
                        "({code}, {message:?}, foreign={foreign}) must stay an internal error: \
                         {e:?}"
                    );
                    assert!(
                        e.data.as_ref().is_none_or(|d| d.get("rule").is_none()),
                        "no named rule on an internal error: {e:?}"
                    );
                }
            }
        }
    }
}
