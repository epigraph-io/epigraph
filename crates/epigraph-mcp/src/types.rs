#![allow(clippy::doc_markdown)]

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};

/// The `novelty_threshold` parameter text of `submit_claim` and `memorize`,
/// written ONCE (backlog 093a17b1). The two tools differ only in what
/// corroborates a matched claim (`$corroborates`) and the verb for the
/// near-duplicate flag (`$flagged`). The status-label list is pinned to
/// `epigraph_core::labels::STATUS_CLAIM_LABELS` by
/// `novelty_gate::tests::tool_schema_descriptions_list_every_status_label`;
/// write each label as a bare token there (no quotes or colons touching it).
macro_rules! novelty_threshold_doc {
    ($corroborates:literal, $flagged:literal) => {
        concat!(
            "Semantic novelty gate threshold on ANN cosine distance to the nearest existing \
             (is_current) claim, checked only on genuinely new content (after content-hash \
             dedup). Default 0.05: a nearer match returns the EXISTING claim id instead of \
             inserting a new claim, and ",
            $corroborates,
            " (an evidence row, its BBA combined into the claim's belief, an AUTHORED edge \
             from you; the claim's truth_value, labels and content stay its owner's): the \
             response carries deduplicated.by='novelty_gate' and corroboration.evidence_id. \
             If you cannot write that claim, or it has a different visibility than this \
             write, your own claim is inserted instead, ",
            $flagged,
            " 'near-duplicate' when everyone who can read it can also read the match, and \
             corroboration.refused says why. A match in [threshold, 0.15) still inserts but \
             is labeled 'near-duplicate'. Set to 0.0 to always insert (escape hatch) — the \
             0.15 near-duplicate label still applies. Not needed for recurring status \
             reports: a claim labelled status or telemetry, the generic status labels, or \
             with one of the legacy product labels gen-status, generator-summary, \
             review-status, revise-status, research-scan, norcal-rfp-gen-status, \
             norcal-rfp-review-status, norcal-rfp-revise-status, norcal-rfp-dedup-status, \
             grant-gen-status, grant-run-status, grant-dedup-status or journal-status (kept \
             until their reporters relabel to status) is never deduplicated by this gate \
             (as if 0.0 were passed), so successive runs that differ only in numbers and \
             dates each persist as their own claim."
        )
    };
}

/// `submit_claim`'s `novelty_threshold` description (the `novelty_threshold_doc` template).
pub const SUBMIT_CLAIM_NOVELTY_THRESHOLD_DOC: &str =
    novelty_threshold_doc!("this call's evidence corroborates it", "labeled");

/// `memorize`'s `novelty_threshold` description (the `novelty_threshold_doc` template).
pub const MEMORIZE_NOVELTY_THRESHOLD_DOC: &str = novelty_threshold_doc!(
    "this memory corroborates it as testimony evidence",
    "tagged"
);

// Defensive deserializer for `Option<Vec<String>>` parameters.
//
// Some MCP clients double-encode array arguments when they appear
// alongside required string fields, so `tags: ["a","b"]` arrives at
// the server as the JSON-encoded string `"[\"a\",\"b\"]"`. The default
// `Vec` deserializer rejects this with `expected a sequence` and the
// tool call fails before any work happens. Accept both shapes so a
// client bug doesn't silently break every call.
fn deserialize_opt_string_array<'de, D>(d: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Either {
        Vec(Vec<String>),
        Str(String),
    }

    match Option::<Either>::deserialize(d)? {
        None => Ok(None),
        Some(Either::Vec(v)) => Ok(Some(v)),
        Some(Either::Str(s)) if s.is_empty() => Ok(None),
        Some(Either::Str(s)) => serde_json::from_str(&s)
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}

fn deserialize_document_extraction<'de, D>(
    d: D,
) -> Result<epigraph_ingest::document::schema::DocumentExtraction, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Either {
        Object(Box<epigraph_ingest::document::schema::DocumentExtraction>),
        Str(String),
    }

    match Either::deserialize(d)? {
        Either::Object(e) => Ok(*e),
        Either::Str(s) => serde_json::from_str(&s).map_err(serde::de::Error::custom),
    }
}

fn deserialize_workflow_extraction<'de, D>(
    d: D,
) -> Result<epigraph_ingest::workflow::WorkflowExtraction, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Either {
        Object(Box<epigraph_ingest::workflow::WorkflowExtraction>),
        Str(String),
    }

    match Either::deserialize(d)? {
        Either::Object(e) => Ok(*e),
        Either::Str(s) => serde_json::from_str(&s).map_err(serde::de::Error::custom),
    }
}

// ── Claims ──

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SubmitClaimParams {
    #[schemars(
        description = "The epistemic claim content (e.g. 'Water boils at 100C at standard pressure')"
    )]
    pub content: String,

    #[schemars(
        description = "How the claim was derived. Use direct_observation (aliases: observation, observational) when you saw it yourself — a run, a test failure, a measured defect; this is the usual answer for an engineering finding. Other accepted values: instrumental, statistical_analysis, computational, negative_result, bayesian_inference, deductive_logic, theoretical_derivation, formal_proof, inductive_generalization, meta_analysis, abductive, visual_inspection, extraction, legal_document_review, textbook_assertion, expert_elicitation."
    )]
    pub methodology: String,

    #[schemars(
        description = "The supporting evidence text. Stored permanently for human audit — not just hashed."
    )]
    pub evidence_data: String,

    #[schemars(
        description = "Evidence type: empirical, statistical, logical, testimonial, circumstantial. Types the evidence row; it does not weight the belief (the number you supply is wired once as an agent assessment, at the testimonial weight)"
    )]
    pub evidence_type: String,

    #[schemars(description = "Confidence level 0.0-1.0")]
    pub confidence: f64,

    #[schemars(
        description = "Source URL, DOI, or reference for the evidence. Optional but strongly recommended."
    )]
    pub source_url: Option<String>,

    #[schemars(
        description = "Why does the evidence support this claim? Explicit reasoning produces richer provenance."
    )]
    pub reasoning: Option<String>,

    #[schemars(
        description = "Optional labels to attach to the new claim (e.g. ['backlog','bug'])"
    )]
    #[serde(default)]
    pub labels: Vec<String>,

    #[schemars(
        description = SUBMIT_CLAIM_NOVELTY_THRESHOLD_DOC
    )]
    #[serde(default)]
    pub novelty_threshold: Option<f64>,

    #[schemars(
        description = "Who may read the claim: \"team\" (the default), \"private\" or \"public\". Omitted: PRIVATE if your own default is private (set_default_group private: true), else your default team (set_default_group) while you may still write it, else your human operator's default (private, or its team on the same condition), else your only team, else PRIVATE with a visibility_note saying why; never public unless you ask for it. \"team\" writes into group_id, or your default team, and needs a live writer or admin membership of that team, yours or your human operator's (a reader membership is refused and nothing is written). \"private\" is readable only by your home group (your personal group, or your operator's). \"public\" is readable by every authenticated agent. The claim's evidence, trace and edges inherit it. If the same content already exists from you with another visibility, the existing claim is returned unchanged and visibility_note says so. publicize_claims (team admins) and share_claims_with_team change it later."
    )]
    #[serde(default)]
    pub visibility: Option<String>,

    #[schemars(
        description = "Team group UUID for visibility \"team\" (naming it implies \"team\" when visibility is omitted). Refused beside \"private\" or \"public\"."
    )]
    #[serde(default)]
    pub group_id: Option<String>,
    #[schemars(
        description = "Structured dataset evidence (optional): the evidence commits to a multi-file dataset by its manifest's digest, so a reader can resolve and verify the data without parsing evidence_data. When given, the evidence row is stored as type \"dataset\" with these fields plus an attestation: this server's Ed25519 signature over them, bound to the evidence and claim ids (returned by get_claim's datasets and get_provenance); evidence_type still types the evidence row as usual (it does not weight the belief; confidence is wired as an agent assessment), and evidence_data is still required (a one-line description of the run is enough). Evidence on one claim is de-duplicated on evidence_data, so two datasets on the same claim need different evidence_data. An invalid dataset refuses the call and writes nothing."
    )]
    #[serde(default)]
    pub dataset: Option<DatasetEvidenceParams>,
}

/// A dataset evidence input (backlog c8beb101): `submit_claim`'s and
/// `batch_submit_claims`'s `dataset`, turned into
/// `epigraph_core::EvidenceType::Dataset` by `EvidenceType::dataset`, which
/// normalises and validates it.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct DatasetEvidenceParams {
    #[schemars(
        description = "Where the dataset lives: a URI or path naming its root directory (e.g. s3://bucket/campaign/run-0042/). Also stored as the evidence's source_url when the call passes no source_url of its own."
    )]
    pub root_uri: String,

    #[schemars(
        description = "Where the manifest can be fetched, if not at a known name under root_uri (optional)."
    )]
    #[serde(default)]
    pub manifest_uri: Option<String>,

    #[schemars(
        description = "The blob store id of the manifest, if it was uploaded as a blob (optional)."
    )]
    #[serde(default)]
    pub manifest_blob_id: Option<String>,

    #[schemars(
        description = "The manifest's digest as <algorithm>:<hex>, e.g. blake3:af13... or sha256:e3b0... (bare hex is accepted when hash_algorithm is given). Algorithms: blake3, sha256, sha512. Stored lower-case with its prefix."
    )]
    pub manifest_hash: String,

    #[schemars(
        description = "The digest's algorithm (blake3, sha256 or sha512). Optional when manifest_hash carries the prefix; must agree with it when both are given."
    )]
    #[serde(default)]
    pub hash_algorithm: Option<String>,

    #[schemars(description = "How many files the manifest lists.")]
    pub file_count: u64,

    #[schemars(description = "The summed size in bytes of the files the manifest lists.")]
    pub total_bytes: u64,

    #[schemars(description = "An episcience sample id the dataset belongs to (optional).")]
    #[serde(default)]
    pub sample_id: Option<String>,

    #[schemars(
        description = "Blob store ids of dataset files that were uploaded (optional, at most 64)."
    )]
    #[serde(default)]
    pub blob_ids: Vec<String>,
}

impl From<DatasetEvidenceParams> for epigraph_core::DatasetManifestInput {
    fn from(p: DatasetEvidenceParams) -> Self {
        let DatasetEvidenceParams {
            root_uri,
            manifest_uri,
            manifest_blob_id,
            manifest_hash,
            hash_algorithm,
            file_count,
            total_bytes,
            sample_id,
            blob_ids,
        } = p;
        Self {
            root_uri,
            manifest_uri,
            manifest_blob_id,
            manifest_hash,
            hash_algorithm,
            file_count,
            total_bytes,
            sample_id,
            blob_ids,
        }
    }
}

/// The retirement population a `query_claims*` read returns (backlog
/// `5179afe6`): one parameter, one default, across `query_claims` and
/// `query_claims_by_label`, which used to name it `is_current` (default
/// current) and `current_only` (default both) respectively.
///
/// `current` is `is_current = true` only (the default), `superseded` the
/// superseded / retired rows only, `all` both populations.
//
// The variants carry plain `//` comments, not doc comments, on purpose:
// schemars renders a unit-variant enum with variant docs as a per-variant
// `oneOf`, and the tool schema should advertise the flat
// `{"type": "string", "enum": [...]}` the way `RecallRouteParam` does (pinned
// by `tool_input_schema_types`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Currency {
    // `is_current = true` only. The default.
    #[default]
    Current,
    // Superseded / retired rows only.
    Superseded,
    // Both populations.
    All,
}

impl Currency {
    /// The repository's `is_current` filter: `Some(true)`, `Some(false)` or
    /// `None` (no filter).
    #[must_use]
    pub const fn is_current_filter(self) -> Option<bool> {
        match self {
            Self::Current => Some(true),
            Self::Superseded => Some(false),
            Self::All => None,
        }
    }

    /// Resolve `currency` against a deprecated alias already mapped to a
    /// [`Currency`]. Either alone decides; neither means [`Currency::Current`];
    /// both must agree.
    ///
    /// # Errors
    /// The alias contradicts `currency`. The message names `alias`.
    pub fn resolve(
        currency: Option<Self>,
        alias: Option<Self>,
        alias_name: &str,
    ) -> Result<Self, String> {
        match (currency, alias) {
            (Some(c), Some(a)) if c != a => Err(format!(
                "`{alias_name}` (deprecated) contradicts `currency`; pass `currency` alone"
            )),
            (Some(c), _) | (None, Some(c)) => Ok(c),
            (None, None) => Ok(Self::Current),
        }
    }
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct QueryClaimsParams {
    #[schemars(
        description = "Minimum belief score (0.0-1.0, default 0.0). The score is the claim's \
                       Dempster-Shafer pignistic probability when it has DS state, else its \
                       truth_value — the same score recall's min_truth gates on — and each result \
                       reports it as belief_score."
    )]
    pub min_truth: Option<f64>,

    #[schemars(
        description = "Maximum belief score (0.0-1.0, default 1.0), on the same score as \
                       min_truth. A claim refuted by epistemic evidence has a low belief score even \
                       when its authored truth_value is still high, so max_truth=0.4 finds it."
    )]
    pub max_truth: Option<f64>,

    #[schemars(description = "Maximum number of results (default 20)")]
    pub limit: Option<i64>,

    #[schemars(
        description = "Which retirement population to return: \"current\" (the DEFAULT: \
                       superseded/refuted claims are excluded, so a queue built on this tool \
                       does not keep re-surfacing claims that were already resolved), \
                       \"superseded\" (retired rows only) or \"all\" (both). The same \
                       parameter, values and default as query_claims_by_label's `currency`. \
                       Does not change the response shape."
    )]
    #[serde(default)]
    pub currency: Option<Currency>,

    #[schemars(
        description = "DEPRECATED alias of `currency`: true = \"current\", false = \
                       \"superseded\". Passing it together with a `currency` it contradicts \
                       is refused as invalid params."
    )]
    pub is_current: Option<bool>,

    #[schemars(
        description = "When true, drop EVERY claim whose properties.level is 0, 1 or 2, in SQL \
                       before LIMIT: document thesis/section/paragraph nodes (headings, keyword \
                       lists, captions, transcript turns) AND workflow thesis/phase/step nodes \
                       (including evolve_step rows). Atoms (level 3) and unleveled claims are \
                       kept. Default false (no level filter)."
    )]
    pub exclude_spine: Option<bool>,

    #[schemars(
        description = "Keep only claims created at or after this instant (RFC 3339, e.g. \
                       2026-11-01T00:00:00Z; inclusive). Applied in SQL before limit/offset, so \
                       with created_before and offset this is a COMPLETE listing of what was \
                       created in a window, page by page, unlike recall's semantic `since` \
                       (a capped top-k). Omit for no lower bound."
    )]
    #[serde(default)]
    pub created_after: Option<chrono::DateTime<chrono::Utc>>,

    #[schemars(
        description = "Keep only claims created at or before this instant (RFC 3339; \
                       inclusive). A created_before earlier than created_after is refused as \
                       invalid params. Omit for no upper bound."
    )]
    #[serde(default)]
    pub created_before: Option<chrono::DateTime<chrono::Utc>>,

    #[schemars(
        description = "Rows to skip before the page starts (default 0, never negative). The \
                       order is created_at newest first with ties broken by id, so stepping \
                       offset by limit visits every matching row exactly once while the \
                       window's contents do not change; a page shorter than limit is the \
                       last. Offsets are positional: a claim created (or written with a \
                       back-dated created_at) inside the window between pages shifts later \
                       pages by one, repeating or skipping a row. Fix created_before to a past \
                       instant for a stable walk."
    )]
    #[serde(default)]
    pub offset: Option<i64>,
}

// `query_undecomposed_claims`'s parameters: defined in the service crate with
// the core both its MCP tool and its HTTP twin run (backlog 36c354e5).
pub use epigraph_service::claims_read::QueryUndecomposedClaimsParams;

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetWorkflowPlanParams {
    #[schemars(
        description = "The hierarchical workflow's id: the `workflows`-table id that ingest_workflow returns (deterministic from canonical_name and generation)."
    )]
    pub workflow_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct FindAgentParams {
    #[schemars(
        description = "The name to look up (2 to 200 characters), or an ORCID / ROR id. Case-insensitive and accent-folded: 'jose nunez' finds 'José Núñez'."
    )]
    pub name: String,
    #[schemars(
        description = "Optional: keep only agents of this kind: human, llm_agent, system, role, ingest_author or unknown. Kind is derived from evidence you may see, never from the legacy agent_type column."
    )]
    #[serde(default)]
    pub kind: Option<String>,
    #[schemars(
        description = "Optional: keep only agents holding this role ('role:<key>' or '<key>')."
    )]
    #[serde(default)]
    pub role: Option<String>,
    #[schemars(description = "Optional: at most this many results (default 10, at most 25).")]
    #[serde(default)]
    pub limit: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetAgentParams {
    #[schemars(description = "The UUID of the agent (for example a claim's agent_id).")]
    pub agent_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CountersignAuthorshipParams {
    #[schemars(
        description = "The UUID of the paper (query_paper's paper id) on which you were \
                              named as an author, pending your countersignature."
    )]
    pub paper_id: String,
    #[schemars(
        description = "confirm (you are an author of this document: the naming stops \
                              being pending) or decline (you are not: the naming is retracted)."
    )]
    pub decision: String,
    #[schemars(
        description = "Optional. The agent named, when you act as its live human \
                              operator; default: yourself."
    )]
    #[serde(default)]
    pub agent_id: Option<String>,
    #[schemars(
        description = "Optional. Only the naming by this ingester (query_paper's \
                              ingested_by on the pending author); default: every pending naming \
                              of the agent on this paper."
    )]
    #[serde(default)]
    pub ingested_by: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetClaimParams {
    #[schemars(description = "The UUID of the claim to retrieve")]
    pub claim_id: String,

    #[schemars(
        description = "Optional lens frame UUID (from list_frames). Must be paired with perspective_id. \
                       When both are set, the response carries an additive lensed_belief computed under that (frame, perspective) lens; the global truth_value is unchanged."
    )]
    #[serde(default)]
    pub frame_id: Option<String>,

    #[schemars(
        description = "Optional lens perspective UUID (from list_perspectives). Must be paired with frame_id. \
                       The perspective's source/locality reliability re-weights the claim's BBAs on-read."
    )]
    #[serde(default)]
    pub perspective_id: Option<String>,

    #[schemars(
        description = "Optional. true adds lensed_belief with kind \"viewer\": this claim's belief folded on read from every input YOU may read, \
                       including inputs narrower than the claim (an edge co-owned by two of your groups) that the shared belief never folds. \
                       Never stored. Cannot be combined with frame_id or perspective_id."
    )]
    #[serde(default)]
    pub viewer_lens: Option<bool>,
}

/// Additive per-claim belief computed under a read lens.
///
/// Attached as an `Option<LensedBelief>` on the four context-delivery read
/// tools (`recall`, `recall_with_context`, `get_claim`, `get_belief`) ONLY when
/// a valid lens is supplied. Serialize-only with
/// `#[serde(skip_serializing_if = "Option::is_none")]` on the field so a
/// lens-free call is byte-identical to today (the key is omitted, never `null`).
///
/// `kind` names the lens:
/// * `"perspective"`: `epigraph_engine::belief_query::get_perspective_belief`
///   recomputes the claim's belief on-read, re-discounting every stored BBA
///   by the perspective's reliability maps;
/// * `"viewer"` (`get_claim` and `get_belief` with `viewer_lens`; backlog
///   c08ba5fa): `epigraph_engine::belief_query::viewer_lensed_belief_conn`
///   folds on read every input the CALLER may read, on the frame the shared
///   cache folds, including an input narrower than the claim (a co-owned
///   edge) that the shared belief never folds. Never stored; no
///   `perspective_id`.
///
/// Order claims by `pignistic_prob` (BetP).
#[derive(Debug, Clone, Serialize)]
pub struct LensedBelief {
    /// Which lens computed this value: `"perspective"` or `"viewer"`.
    pub kind: &'static str,
    /// Echoes the lens frame UUID (for a viewer lens, the frame the shared
    /// cache folds).
    pub frame_id: String,
    /// Echoes the lens perspective UUID; absent for a viewer lens.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub perspective_id: Option<String>,
    /// Dempster-Shafer belief (lower probability bound) under the lens.
    pub belief: f64,
    /// Dempster-Shafer plausibility (upper probability bound) under the lens.
    pub plausibility: f64,
    /// Pignistic probability (BetP) under the lens — use for ordering.
    pub pignistic_prob: f64,
}

impl LensedBelief {
    /// The `kind` of a `(frame, perspective)` lens.
    pub const PERSPECTIVE: &'static str = "perspective";
    /// The `kind` of the caller's viewer lens.
    pub const VIEWER: &'static str = "viewer";

    /// Build a perspective lens from a computed `BeliefInterval`, carrying
    /// only the lens fields (spec §5 names exactly frame_id, perspective_id,
    /// belief, plausibility, pignistic_prob — not mass/source/framed).
    #[must_use]
    pub fn from_interval(
        frame_id: uuid::Uuid,
        perspective_id: uuid::Uuid,
        interval: &epigraph_engine::BeliefInterval,
    ) -> Self {
        Self {
            kind: Self::PERSPECTIVE,
            perspective_id: Some(perspective_id.to_string()),
            ..Self::viewer(frame_id, interval)
        }
    }

    /// Build the caller's viewer lens: `interval` folded on `frame_id` (the
    /// shared cache's frame) from the inputs the caller may read.
    #[must_use]
    pub fn viewer(frame_id: uuid::Uuid, interval: &epigraph_engine::BeliefInterval) -> Self {
        Self {
            kind: Self::VIEWER,
            frame_id: frame_id.to_string(),
            perspective_id: None,
            belief: interval.belief,
            plausibility: interval.plausibility,
            pignistic_prob: interval.pignistic_prob,
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct VerifyClaimParams {
    #[schemars(description = "The UUID of the claim to verify")]
    pub claim_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UpdateWithEvidenceParams {
    #[schemars(
        description = "The UUID of the claim to update (id-mode). Provide this, OR both canonical_name and step_index to address a workflow step by name."
    )]
    #[serde(default)]
    pub claim_id: String,

    #[schemars(
        description = "(name-mode) Canonical workflow name; with step_index, resolves to the current head of that step's lineage — the same executes-edge walk report_hierarchical_outcome uses. Alternative to claim_id."
    )]
    #[serde(default)]
    pub canonical_name: Option<String>,

    #[schemars(
        description = "(name-mode) Zero-based step index within the workflow (used with canonical_name)."
    )]
    #[serde(default)]
    pub step_index: Option<usize>,

    #[schemars(
        description = "The new evidence text. Stored permanently for human audit — not just hashed."
    )]
    pub evidence_data: String,

    #[schemars(
        description = "Evidence type: empirical, statistical, logical, testimonial, circumstantial. Types the evidence row; it does not weight the belief (the number you supply is wired once as an agent assessment, at the testimonial weight)"
    )]
    pub evidence_type: String,

    #[schemars(description = "true if evidence supports the claim, false if it refutes it")]
    pub supports: bool,

    #[schemars(
        description = "Evidence strength 0.0-1.0. Wired once as an agent assessment, at the testimonial weight (0.6x), whatever evidence_type is declared"
    )]
    pub strength: f64,

    #[schemars(description = "Source URL or DOI for this evidence (optional)")]
    pub source_url: Option<String>,

    #[schemars(
        description = "Optional labels to add to the claim (e.g. current-cycle run tags like \
                        'norcal-rfp-2026-07-05'). Additive: merged into the claim's existing \
                        label array via ClaimRepository::update_labels, never overwrites \
                        pre-existing labels — matches submit_claim/memorize's dedup-hit behavior."
    )]
    #[serde(default)]
    pub labels: Vec<String>,
}

// ── Provenance ──

/// Parameters for MCP `resolve_claim_id_prefix` (backlog `30d8b667`).
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ResolveClaimIdPrefixParams {
    #[schemars(
        description = "The abbreviated claim id: 8 to 32 hex digits from the start of the uuid \
                       (e.g. 30d8b667, or 30d8b667-0ca4; hyphens and case are ignored). A full \
                       uuid resolves to itself."
    )]
    pub prefix: String,

    #[schemars(description = "Most matches to return (default 10, at most 50).")]
    #[serde(default)]
    pub limit: Option<i64>,
}

/// Parameters for MCP `screen_claim_atomicity` (backlog `72850d43`).
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ScreenClaimAtomicityParams {
    #[schemars(description = "The UUIDs of the claims to screen (1 to 200)")]
    pub claim_ids: Vec<String>,
}

/// Parameters for MCP `query_compound_claims` (backlog `c4a8436b`).
#[derive(Debug, Deserialize, JsonSchema)]
pub struct QueryCompoundClaimsParams {
    #[schemars(
        description = "Which claims to walk: \"atoms\" (default) for the targets of an in-force \
                       decomposes_to edge, \"all\" for every current claim whatever its edges."
    )]
    #[serde(default)]
    pub population: Option<String>,

    #[schemars(
        description = "Only claims with no in-force decomposes_to children (default true): the \
                       compound claims nothing has split yet, which is what \
                       decompose_claims --redecompose takes. false also returns compound claims \
                       that already have children."
    )]
    #[serde(default)]
    pub leaves_only: Option<bool>,

    #[schemars(description = "Smallest conjunct_count to return (default 2, at least 2).")]
    #[serde(default)]
    pub min_conjuncts: Option<u32>,

    #[schemars(description = "Most claims to return (default 50, at most 200).")]
    #[serde(default)]
    pub limit: Option<u32>,

    #[schemars(
        description = "Most claims of the population to screen in this call (default 2000, \
                       at most 10000). The walk stops at the first of limit hits or max_scan \
                       screened; next_cursor resumes it."
    )]
    #[serde(default)]
    pub max_scan: Option<u32>,

    #[schemars(description = "A previous call's next_cursor, to continue the walk.")]
    #[serde(default)]
    pub after: Option<String>,
}

/// Parameters for MCP `lint_claim_id_citations` (backlog `30d8b667`).
#[derive(Debug, Deserialize, JsonSchema)]
pub struct LintClaimIdCitationsParams {
    #[schemars(description = "The UUID of the claim whose text to lint")]
    pub claim_id: String,
}

/// Parameters for MCP `export_provenance_prov_o` (backlog `4ba388eb`).
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ExportProvenanceProvOParams {
    #[schemars(description = "The UUID of the claim whose provenance to export")]
    pub claim_id: String,

    #[schemars(
        description = "Maximum ancestor depth to walk. The walk follows derivation edges \
                       INTO a claim (the derived_from family plus supports, elaborates, \
                       decomposes_to), never refutes, contradicts or a successor's \
                       supersedes. Default 5, clamped to 1..=20. When a claim you can read \
                       lies past it, the document reports `truncated: true` and \
                       `depth_truncated: true`."
    )]
    #[serde(default)]
    pub max_depth: Option<i32>,

    #[schemars(
        description = "Maximum number of claims kept as entities, nearest-first (the root, \
                       then ancestors by ascending depth, then supersedes predecessors). \
                       Default 50, clamped to 1..=200. Only claims you can read count. The \
                       document reports `truncated: true` when this cap cut it."
    )]
    #[serde(default)]
    pub max_nodes: Option<usize>,

    #[schemars(
        description = "Per-claim content character budget. Default 500, clamped to \
                       50..=4000. Entities whose content was cut carry \
                       `content_truncated: true` and the original `content_chars`."
    )]
    #[serde(default)]
    pub max_content_chars: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetProvenanceParams {
    #[schemars(description = "The UUID of the claim to get provenance for")]
    pub claim_id: String,

    #[schemars(
        description = "Response shape: \"bundle\" (the default; the lineage bundle) or \
                       \"chain\" (the derivation chain {root, nodes, edges, truncated, \
                       cycles}). Any other value is refused. max_nodes, max_content_chars \
                       and max_output_chars apply to bundle only."
    )]
    #[serde(default)]
    pub shape: Option<String>,

    #[schemars(
        description = "Maximum ancestor depth to walk. Bundle: default 5, clamped to \
                       1..=20. Chain: default 4, clamped to 1..=8. The response reports \
                       `truncated: true` when the walk stopped early."
    )]
    pub max_depth: Option<i32>,

    #[schemars(
        description = "shape=\"chain\" only (refused with bundle): restrict the walk to \
                       these relationships. Default: supports, corroborates, elaborates, \
                       decomposes_to, supersedes. Direction per relationship is fixed \
                       (supersedes outgoing, the rest incoming)."
    )]
    #[serde(default)]
    pub relationships: Option<Vec<String>>,

    #[schemars(
        description = "Maximum number of claim nodes kept in the bundle. Default 50, \
                       clamped to 1..=500. The target claim plus its nearest ancestors \
                       are kept; `truncated: true` when the cap bit."
    )]
    pub max_nodes: Option<usize>,

    #[schemars(
        description = "Per-claim content character budget. Default 500, clamped to \
                       50..=20000. Entities whose content was cut carry \
                       `content_truncated: true` and the original `content_chars`."
    )]
    pub max_content_chars: Option<usize>,

    #[schemars(
        description = "Budget for the whole response, in characters of compact JSON. \
                       Default 40000, clamped to 10000..=500000. Claims are admitted \
                       nearest-first with their evidence (at most 10 per claim) and \
                       traces until the next would overrun it; the bundle then reports \
                       `budget_exhausted: true` and `truncated: true`."
    )]
    pub max_output_chars: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SweepSemanticDuplicatesParams {
    #[schemars(
        description = "Cosine DISTANCE below which two claims are near-duplicates \
                       (0.0 = identical). Default 0.10."
    )]
    #[serde(default)]
    pub similarity_threshold: Option<f64>,

    #[schemars(
        description = "Restrict the sweep to these agent UUIDs. Default: cross-agent — the \
                       duplicate corpus spans 20+ agents, so scoping to one usually misses \
                       the duplicates."
    )]
    #[serde(default)]
    pub agent_scope: Option<Vec<String>>,

    #[schemars(description = "Restrict the sweep to claims carrying ALL these labels.")]
    #[serde(default)]
    pub labels_scope: Option<Vec<String>>,

    #[schemars(
        description = "When true (the DEFAULT), report clusters without mutating anything. \
                       Set false to actually collapse exact-restatement clusters."
    )]
    #[serde(default)]
    pub dry_run: Option<bool>,

    #[schemars(description = "Claims scanned this call (default 500, capped 2000).")]
    #[serde(default)]
    pub limit: Option<i64>,

    #[schemars(description = "Resume offset for paging through the corpus (default 0).")]
    #[serde(default)]
    pub offset: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ConsolidateClaimsParams {
    #[schemars(
        description = "UUIDs of the 2..=20 is_current claims to consolidate. What happens to \
                       each depends on mode."
    )]
    pub source_claim_ids: Vec<String>,

    #[schemars(
        description = "The synthesized text of the new claim, for mode merge or abstract. The \
                       CALLER synthesizes this — the server never invokes an LLM. Omit it for \
                       mode identity, which writes no new claim."
    )]
    #[serde(default)]
    pub merged_content: String,

    #[schemars(
        description = "One of: identity | merge | abstract. identity: the sources restate one \
                       of them (survivor_claim_id); every other source is marked a duplicate \
                       of it, exactly as mark_duplicate does, and can be un-marked. merge: \
                       the sources are complementary; a new claim is written and every \
                       source is retired into it. abstract: a new, more general claim is \
                       linked to each source by a generalizes edge; nothing is retired. \
                       rewrite is accepted as merge."
    )]
    pub mode: String,

    #[schemars(
        description = "Mode identity only: the source that stays current; every other source \
                       is marked a duplicate of it. Refused for the other modes."
    )]
    #[serde(default)]
    pub survivor_claim_id: Option<String>,

    #[schemars(
        description = "Why these claims were consolidated; recorded on the lineage, \
                       generalizes or identity edges."
    )]
    pub reason: String,

    #[schemars(
        description = "Confidence for the new claim (merge or abstract). Defaults to the \
                       highest source truth_value * 0.95, so a new claim never claims more \
                       certainty than its best input. Refused for mode identity."
    )]
    #[serde(default)]
    pub confidence: Option<f64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetRecallEventsParams {
    #[schemars(description = "Only events logged by this agent UUID.")]
    #[serde(default)]
    pub agent_id: Option<String>,

    #[schemars(
        description = "Only events whose result set CONTAINED this claim UUID — \
                       'which queries ever surfaced this claim?'"
    )]
    #[serde(default)]
    pub claim_id: Option<String>,

    #[schemars(description = "Only events at or after this RFC3339 timestamp.")]
    #[serde(default)]
    pub since: Option<String>,

    #[schemars(description = "Only events at or before this RFC3339 timestamp.")]
    #[serde(default)]
    pub until: Option<String>,

    #[schemars(description = "Max events to return (default 50, capped at 500).")]
    #[serde(default)]
    pub limit: Option<i64>,

    #[schemars(description = "Skip this many events (default 0).")]
    #[serde(default)]
    pub offset: Option<i64>,
}

/// `memory_health_stats` (backlog c9e81bb0).
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct MemoryHealthStatsParams {
    #[schemars(
        description = "The agent whose submissions to count (UUID). Default: the calling agent."
    )]
    #[serde(default)]
    pub agent_id: Option<String>,

    #[schemars(description = "The window, in days back from now (1..=365). Default 7.")]
    #[serde(default)]
    pub window_days: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetProvenanceChainParams {
    #[schemars(description = "The UUID of the conclusion claim to trace backwards from")]
    pub claim_id: String,

    #[schemars(description = "How many derivation hops to walk. Clamped to 1..=8. Default 4.")]
    #[serde(default)]
    pub max_depth: Option<u8>,

    #[schemars(
        description = "Restrict the traversal to these relationships. Default: \
                       supports, corroborates, elaborates, decomposes_to, supersedes. \
                       Traversal DIRECTION per relationship is fixed by the schema \
                       (supersedes is followed outgoing, the rest incoming) and is not \
                       caller-selectable."
    )]
    #[serde(default)]
    pub relationships: Option<Vec<String>>,
}

// ── Memory ──

#[derive(Debug, Deserialize, JsonSchema)]
pub struct MemorizeParams {
    #[schemars(description = "The fact, observation, or decision to remember")]
    pub content: String,

    #[schemars(description = "How confident you are in this memory (0.0-1.0, default 0.7)")]
    pub confidence: Option<f64>,

    #[schemars(
        description = "Tags for categorization, e.g. ['code', 'rust'] or ['decision', 'architecture']. \
                       Persisted as claim labels — discoverable via `query_claims_by_label`. \
                       Labels accumulate non-destructively when memorize is called more than once on the same content."
    )]
    #[serde(default, deserialize_with = "deserialize_opt_string_array")]
    pub tags: Option<Vec<String>>,

    #[schemars(
        description = MEMORIZE_NOVELTY_THRESHOLD_DOC
    )]
    #[serde(default)]
    pub novelty_threshold: Option<f64>,

    #[schemars(
        description = "Who may read the claim: \"team\" (the default), \"private\" or \"public\". Omitted: PRIVATE if your own default is private (set_default_group private: true), else your default team (set_default_group) while you may still write it, else your human operator's default (private, or its team on the same condition), else your only team, else PRIVATE with a visibility_note saying why; never public unless you ask for it. \"team\" writes into group_id, or your default team, and needs a live writer or admin membership of that team, yours or your human operator's (a reader membership is refused and nothing is written). \"private\" is readable only by your home group (your personal group, or your operator's). \"public\" is readable by every authenticated agent. The claim's evidence, trace and edges inherit it. If the same content already exists from you with another visibility, the existing claim is returned unchanged and visibility_note says so. publicize_claims (team admins) and share_claims_with_team change it later."
    )]
    #[serde(default)]
    pub visibility: Option<String>,

    #[schemars(
        description = "Team group UUID for visibility \"team\" (naming it implies \"team\" when visibility is omitted). Refused beside \"private\" or \"public\"."
    )]
    #[serde(default)]
    pub group_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RecallParams {
    #[schemars(description = "What you want to remember — describe the topic or question")]
    pub query: String,

    #[schemars(description = "Minimum truth value for returned memories (0.0-1.0, default 0.3)")]
    pub min_truth: Option<f64>,

    #[schemars(description = "Maximum number of memories to return (default 10)")]
    pub limit: Option<i64>,

    #[schemars(
        description = "Restrict recall to claims carrying ALL these labels/tags (array containment). Default: no tag filter."
    )]
    #[serde(default)]
    pub tags: Vec<String>,

    #[schemars(
        description = "Restrict recall to claims authored by this agent UUID. Default: any agent. An invalid UUID is rejected, not silently ignored."
    )]
    #[serde(default)]
    pub agent_id: Option<String>,

    #[schemars(
        description = "Optional lens frame UUID (from list_frames). Must be paired with perspective_id. \
                       When both are set, each returned claim carries an additive lensed_belief computed under that (frame, perspective) lens. Ranking stays on the global truth_value; min_truth gates on the UNFRAMED DS pignistic probability (falling back to truth_value for a claim with no DS cache), so it is not the lensed value and not the authored scalar."
    )]
    #[serde(default)]
    pub frame_id: Option<String>,

    #[schemars(
        description = "Optional lens perspective UUID (from list_perspectives). Must be paired with frame_id. \
                       The perspective's source/locality reliability re-weights each claim's BBAs on-read."
    )]
    #[serde(default)]
    pub perspective_id: Option<String>,

    #[schemars(
        description = "When true, also search workflows.goal_embedding and RRF-merge workflow hits \
                       into the results (tagged result_type=\"workflow\"). Default false: recall \
                       searches claims only, byte-identical to pre-existing behavior."
    )]
    #[serde(default)]
    pub include_workflows: bool,

    #[schemars(
        description = "When true, drop claims that are actively contested (any is_current claim \
                       contradicts/refutes them) from the results. Applied AFTER ranking, so a \
                       page may come back short rather than back-filling with worse-ranked hits. \
                       Default false: contested claims are returned, annotated with dispute_count \
                       / is_contested / contesting_claim_ids."
    )]
    #[serde(default)]
    pub exclude_contested: bool,

    #[schemars(
        description = "Optional RFC3339 timestamp. When set, the CANDIDATE POOL is narrowed to \
                       claims (and, with include_workflows, workflows) whose created_at is at or \
                       after this instant — enabling \"what changed since T?\" semantic queries. \
                       Filters on creation time, NOT last-update time: a belief recomputation \
                       bumps updated_at without changing content, so an updated_at window would \
                       report the whole recomputed corpus as new. Default: no window, byte-\
                       identical to omitting the parameter. No default window is ever applied — \
                       every hit carries created_at, so a caller who wants a different temporal \
                       policy can apply it themselves."
    )]
    #[serde(default)]
    pub since: Option<chrono::DateTime<chrono::Utc>>,

    #[schemars(
        description = "Optional theme UUID (from list_themes / get_theme). When set, the CANDIDATE \
                       POOL of every claims retrieval surface — the hybrid dense leg, the hybrid \
                       lexical leg, and the embedder-down lexical fallback — is narrowed in SQL to \
                       that theme's members BEFORE each leg's LIMIT, so no off-theme claim can \
                       reach the caller and no off-theme claim consumes pool budget. Distinct from \
                       recall_with_context's diverse=true, which picks themes internally by \
                       centroid similarity and lets you pin none of them. Mutually exclusive with \
                       theme_label. A malformed UUID or an unknown theme is REJECTED, never \
                       silently ignored — a dropped scope filter would widen recall to the whole \
                       corpus while you believe it is scoped."
    )]
    #[serde(default)]
    pub theme_id: Option<String>,

    #[schemars(
        description = "Optional exact theme label, resolved to a theme UUID. Mutually exclusive \
                       with theme_id. Rejected when it matches zero themes, and rejected (listing \
                       the candidates) when it matches more than one — claim_themes has no \
                       UNIQUE(label) constraint, so 'the first match' could be any of several \
                       distinct themes."
    )]
    #[serde(default)]
    pub theme_label: Option<String>,

    #[schemars(
        description = "Skip the first N ranked claims (default 0). Combine with limit to walk a \
                       theme to exhaustion; the response carries next_offset and more_available. \
                       Applied in SQL on the fused ranking, whose ORDER BY carries a claim_id \
                       tiebreaker so a page boundary cannot show one claim twice and another \
                       never. CAVEAT: min_truth and exclude_contested are applied in Rust AFTER \
                       the SQL page, so a page can come back SHORTER than limit while more pages \
                       remain — use more_available, not an empty page, as the stop condition. \
                       Rejected together with include_workflows=true: workflows are a separate \
                       id-space with no ranking continuity across claim pages, so paging them \
                       alongside claims would re-serve the same workflows on every page."
    )]
    #[serde(default)]
    pub offset: Option<i64>,

    #[schemars(
        description = "SHAPE-CHANGING OPT-IN. When true, REPLACE the flat `results` array with an `epistemic_partition` \
                       object grouping the same hits into `confirmed` (belief_score at or above the \
                       served belief profile's gates.confirmed_score, default 0.75, and \
                       not contested), `open_question` (is_contested — any live \
                       contradicts/refutes), and `uncertain` (everything else). The score is \
                       each hit's `belief_score`, the same value `min_truth` gates on, not its \
                       authored `truth_value`. Contest is \
                       checked FIRST, so a high-scoring claim carrying a live refutation is \
                       reported as an open question rather than as confirmed. Ranking is \
                       UNCHANGED: each bucket keeps the RRF order the flat list would have had, \
                       and the union of the three buckets is exactly the flat list — this \
                       regroups the page, it does not filter or re-rank it. `results` is OMITTED \
                       when this is true, so a caller opts into the new shape explicitly. \
                       Default false: output is byte-identical to recall without this parameter."
    )]
    #[serde(default)]
    pub epistemic_partition: bool,

    #[schemars(
        description = "Optional intra-result diversity constraint, as a COSINE DISTANCE in \
                       (0.0, 2.0] over claims.embedding. When set, a greedy MMR pass walks the \
                       ranked page top-down and DROPS any hit sitting closer than this to a hit \
                       already kept above it, so a query cannot come back as ten paraphrases of \
                       one fact. 0.15 is a reasonable starting value; larger = more aggressive \
                       de-duplication. SHRINKS the page rather than back-filling — the SQL page \
                       is already truncated to limit, so there is nothing below to promote, and \
                       this matches how min_truth and exclude_contested already behave. Use \
                       paging.more_available, not a short page, as the stop condition. Hits \
                       whose distance cannot be MEASURED are always KEPT, never dropped: that \
                       covers workflow hits (include_workflows=true — they are not claims rows) \
                       and any claim with no embedding, as on the embedder-down lexical \
                       fallback, where this parameter therefore does nothing. A value outside \
                       the range is REJECTED, not clamped. Default: no diversity filtering."
    )]
    #[serde(default)]
    pub diversity_radius: Option<f64>,

    #[schemars(
        description = "Retrieval route. \"similarity\" (the default) is the hybrid dense + lexical \
                       page alone. \"auto\" adds a theme leg only when that page is SPARSE: fewer \
                       than min(5, limit) hits, or a best dense similarity below 0.4. The theme \
                       leg takes the query's 3 nearest themes by centroid and their current \
                       members you may read, nearest first, and merges them into the page by \
                       reciprocal rank (k = 60) before min_truth and limit apply, so a claim \
                       whose theme is near the query can surface although the claim itself is \
                       not. \"hierarchical\" serves the theme leg ALONE (theme members only; no \
                       coverage fields, since no hybrid pool ran). A theme hit carries \"theme\" \
                       in matched_via, and on a page the theme leg touched rrf_score is the \
                       merged score. When route is given the response carries route_used: the \
                       route that actually produced the page, so \"similarity\" when auto found \
                       the page full and strong, when the embedder was down, or when the theme \
                       read failed; and, when the theme leg ran, theme_leg {themes: [{theme_id, \
                       label}], added: the returned claims that only the theme leg supplied}. \
                       auto and hierarchical are REJECTED with tags, agent_id, offset, \
                       theme_id or theme_label, which the theme leg cannot honour, and \
                       hierarchical also with include_workflows=true; since is honoured. \
                       Themes are only those with at least one current member you may read. Unknown values are rejected. Omitted: byte-identical to recall \
                       before this parameter existed."
    )]
    #[serde(default)]
    pub route: Option<RecallRouteParam>,

    #[schemars(
        description = "When true, also return `historical`: up to 10 RETIRED claims \
                       (superseded, merged or withdrawn) you may read, each {claim_id, content, \
                       retired: true, successor_id (when a readable claim replaced it), leg: \
                       \"lineage\" (a predecessor of a claim on this page) or \"lexical\" (its \
                       own text matches the query, within tags/agent_id/since/theme scope), \
                       score}. Every historical score is below the lowest score in `results`, \
                       which still holds current claims only. Not gated by min_truth. Default \
                       false: no `historical` key, byte-identical to recall without it."
    )]
    #[serde(default)]
    pub include_superseded: Option<bool>,

    #[schemars(
        description = "Opt-in recency preference in [0, 1] (default 0: off). Each fused score is \
                       multiplied by (1 - w) + w * 0.5^(age_days / half_life_days), age from \
                       created_at, AFTER the RRF fusion and BEFORE the cut to limit, over a \
                       candidate window of at least 50, so a newer claim below the page can enter \
                       it. rrf_score is reported undecayed. Rejected with offset > 0 when \
                       positive, so paging.more_available is false. Echoed as recency \
                       {recency_weight, half_life_days} when either is passed. Out of range is \
                       rejected, not clamped."
    )]
    #[serde(default)]
    pub recency_weight: Option<f64>,

    #[schemars(
        description = "Half-life of recency_weight's decay, in days (default 365, must be > 0)."
    )]
    #[serde(default)]
    pub half_life_days: Option<f64>,

    #[schemars(
        description = "When true, also return retention_diagnostics {n_evicted_relevant, \
                       estimated_retention_ceiling, top_evicted_ids, saturated}: how many RETIRED \
                       claims you may read are relevant (a predecessor of a claim on this page, or \
                       own text matching the query within tags/agent_id/since/theme scope: the \
                       include_superseded legs), up to 5 of their ids, and current / (current + \
                       evicted), where current is n_total_candidates, or the page's claims on the \
                       lexical fallback (1.0 when both are 0). The count is a lower bound; \
                       saturated=true when a count hit a cap (a leg's fetch cap, a saturated \
                       pool, or a full or offset fallback page). Changes neither results nor \
                       historical. Default false: no key."
    )]
    #[serde(default)]
    pub retention_diagnostics: Option<bool>,
}

/// `recall`'s default `half_life_days` (backlog 86516894).
pub const DEFAULT_RECENCY_HALF_LIFE_DAYS: f64 = 365.0;

/// Validate `recall`'s `recency_weight` and `half_life_days` and fill their
/// defaults, returning `(weight, half_life_days)`.
///
/// Rejects rather than clamps, as [`validate_diversity_radius`] does: both
/// change which claims come back, so a silently clamped value serves a page
/// the caller did not ask for.
///
/// # Errors
/// Returns the caller-facing message when the weight is not finite or not in
/// `[0, 1]`, or the half-life is not finite or not positive.
pub(crate) fn validate_recency(
    weight: Option<f64>,
    half_life_days: Option<f64>,
) -> Result<(f64, f64), String> {
    let w = weight.unwrap_or(0.0);
    if !w.is_finite() || !(0.0..=1.0).contains(&w) {
        return Err(format!(
            "recency_weight must be a finite value in [0.0, 1.0]; got {w}. Omit it (or pass 0) \
             for no recency preference."
        ));
    }
    let h = half_life_days.unwrap_or(DEFAULT_RECENCY_HALF_LIFE_DAYS);
    if !h.is_finite() || h <= 0.0 {
        return Err(format!(
            "half_life_days must be a finite value above 0; got {h}. Default \
             {DEFAULT_RECENCY_HALF_LIFE_DAYS}."
        ));
    }
    Ok((w, h))
}

/// The share of its fused score a hit `age_days` old keeps under recency
/// weight `w` and half-life `h`: `(1 - w) + w * 0.5^(age_days / h)`. A
/// negative age (a clock skew, a future `created_at`) counts as zero, so no
/// hit is lifted above its fused score. `1.0` at every age when `w = 0`.
pub(crate) fn recency_factor(w: f64, h: f64, age_days: f64) -> f64 {
    (1.0 - w) + w * 0.5f64.powf(age_days.max(0.0) / h)
}

/// The spelling of `recall`'s `route` parameter (backlog a47df8ed); see
/// [`RecallParams::route`]. Mapped onto the engine's
/// [`epigraph_engine::recall::RecallRoute`], whose `as_str` is also the audit
/// spelling, so the parameter and the audit row cannot disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum RecallRouteParam {
    Similarity,
    Auto,
    Hierarchical,
}

impl From<RecallRouteParam> for epigraph_engine::recall::RecallRoute {
    fn from(p: RecallRouteParam) -> Self {
        match p {
            RecallRouteParam::Similarity => Self::Similarity,
            RecallRouteParam::Auto => Self::Auto,
            RecallRouteParam::Hierarchical => Self::Hierarchical,
        }
    }
}

// ── Ingestion ──

// ── Paper Queries ──

#[derive(Debug, Deserialize, JsonSchema)]
pub struct QueryPaperParams {
    #[schemars(description = "DOI of the paper (e.g. '10.48550/arXiv.2508.16798')")]
    pub doi: String,

    #[schemars(
        description = "Maximum asserted claims to return in this page. Default 25, \
                       clamped to 1..=200. `claim_count` remains the full total, so \
                       `claim_count > offset + returned` means there are more pages."
    )]
    pub limit: Option<i64>,

    #[schemars(description = "Asserted claims to skip (paging). Default 0.")]
    pub offset: Option<i64>,

    #[schemars(
        description = "Which ingest of the paper to list: the agent id of an ingester from a \
                       previous response's `ingests[]`. Default: the paper's first ingest. \
                       The authors and claims listed are always ONE ingest's own."
    )]
    #[serde(default)]
    pub ingested_by: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct QueryClaimsByEvidenceParams {
    #[schemars(
        description = "Evidence type: observation, computation, reference, testimony, document"
    )]
    pub evidence_type: String,

    #[schemars(description = "Minimum evidence strength (0.0-1.0, default 0.0)")]
    pub min_strength: Option<f64>,

    #[schemars(description = "Minimum truth value (0.0-1.0, default 0.0)")]
    pub min_truth: Option<f64>,

    #[schemars(description = "Maximum results (default 20)")]
    pub limit: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct QueryClaimsByMethodologyParams {
    #[schemars(
        description = "Methodology: statistical, deductive, inductive, abductive, analogical"
    )]
    pub methodology: String,

    #[schemars(description = "Minimum truth value (0.0-1.0, default 0.0)")]
    pub min_truth: Option<f64>,

    #[schemars(description = "Maximum results (default 20)")]
    pub limit: Option<i64>,
}

// ── Label Queries ──

#[derive(Debug, Deserialize, JsonSchema)]
pub struct QueryClaimsByLabelParams {
    #[schemars(
        description = "Labels to filter by — returns claims containing ALL specified labels (e.g. [\"backlog\", \"pending\"]). Uses PostgreSQL array containment (@>) with GIN index."
    )]
    pub labels: Vec<String>,

    #[schemars(
        description = "Labels to exclude — drops claims containing ANY of these labels (e.g. [\"resolved\"]). Default: no exclusion."
    )]
    #[serde(default)]
    pub exclude_labels: Vec<String>,

    #[schemars(
        description = "Which retirement population to return: \"current\" (the DEFAULT: superseded/retired claims are dropped), \"superseded\" (retired rows only) or \"all\" (both). The same parameter, values and default as query_claims' `currency`. Does not change the response shape."
    )]
    #[serde(default)]
    pub currency: Option<Currency>,

    #[schemars(
        description = "DEPRECATED alias of `currency`: true = \"current\", false = \"all\" (no retirement filter, this parameter's old default). Omitting it no longer returns superseded rows; pass currency=\"all\" for them. Passing it together with a `currency` it contradicts is refused as invalid params."
    )]
    #[serde(default)]
    pub current_only: Option<bool>,

    #[schemars(description = "Minimum truth value (0.0-1.0, default 0.0)")]
    pub min_truth: Option<f64>,

    #[schemars(description = "Maximum results (default 20)")]
    pub limit: Option<i64>,

    #[schemars(
        description = "Skip the first N matching claims (default 0). Kept for compatibility; prefer `after`, whose page boundaries do not drift under concurrent writes. Results are ordered by `(created_at DESC, id DESC)`."
    )]
    #[serde(default)]
    pub offset: Option<i64>,

    #[schemars(
        description = "SHAPE-CHANGING OPT-IN. Opaque keyset cursor. When present (even \"\"), the response is an object {claims: [...], next_cursor: string|null} instead of a bare array: pass \"\" for the first page, then each response's next_cursor unchanged; next_cursor is null once the set is exhausted. Omit it for the legacy bare-array response. Cannot be combined with a non-zero `offset`."
    )]
    #[serde(default)]
    pub after: Option<String>,

    #[schemars(
        description = "Opt-in (default false). When true, each returned claim carries `source_urls`: the URLs of the evidence attached to it (the evidence `source_url`; for older rows a document URL, an http(s) testimony source, or a DOI as https://doi.org/<doi>), oldest evidence first, deduplicated. Costs one extra batched query for the page. When false the response is unchanged and no `source_urls` key is present."
    )]
    #[serde(default)]
    pub include_source_urls: bool,
}

// ── Workflows ──

#[derive(Debug, Deserialize, JsonSchema)]
pub struct StoreWorkflowParams {
    #[schemars(
        description = "What this workflow accomplishes (e.g. 'Deploy Rust binary to Windows server')"
    )]
    pub goal: String,

    #[schemars(
        description = "Ordered list of steps (e.g. ['cargo build --release', 'scp binary to server'])"
    )]
    pub steps: Vec<String>,

    #[schemars(
        description = "Conditions that must hold before starting (e.g. ['Rust toolchain installed'])"
    )]
    #[serde(default, deserialize_with = "deserialize_opt_string_array")]
    pub prerequisites: Option<Vec<String>>,

    #[schemars(description = "Expected outcome when the workflow succeeds")]
    pub expected_outcome: Option<String>,

    #[schemars(description = "Confidence in this workflow's steps, 0.0-1.0 (default 0.8)")]
    pub confidence: Option<f64>,

    #[schemars(
        description = "Tags for categorization (e.g. ['deployment', 'rust', 'windows']). Stored on the workflows row as metadata.tags (trimmed, empties dropped, de-duplicated) on the FIRST store only: a re-store of the same goal is a no-op that keeps the original tags. Not added as claim labels."
    )]
    #[serde(default, deserialize_with = "deserialize_opt_string_array")]
    pub tags: Option<Vec<String>>,

    #[schemars(
        description = "Optional declared tenancy, as for ingest_workflow: {\"visibility\": \"group\", \"owner_group_id\": <uuid>} keeps the workflow private to that group; {\"visibility\": \"public\", \"owner_group_id\": <uuid>} publishes it, owned by that group (the only way to make a new workflow public). You must yourself hold a live writer or admin membership of the group. Omitted: the workflow is private to its owner group, your one team group if you write exactly one, else your own default (personal) group."
    )]
    #[serde(default)]
    pub tenancy: Option<epigraph_ingest::workflow::WorkflowTenancy>,

    #[schemars(
        description = "Mint a new generation-0 lineage even when an existing hierarchical workflow has a near-identical goal (default false). Without it, a goal whose embedding is at least 0.90 cosine-similar to a live workflow's goal under a DIFFERENT canonical_name stores nothing and returns the head of that workflow's lineage with matched_existing=true, its similarity and a hint to evolve it with improve_workflow_hierarchy instead. Only a workflow in exactly the tenancy this store would use is matched: the declared tenancy, else the private default a new lineage gets; a public or other-group plan you can merely read is never matched. An identical goal (same canonical_name) is a no-op as before (already_ingested)."
    )]
    #[serde(default)]
    pub force_new: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct FindWorkflowParams {
    #[schemars(description = "What you want to accomplish — describes the workflow goal")]
    pub goal: String,

    #[schemars(description = "Minimum truth value for returned workflows (0.0-1.0, default 0.3)")]
    pub min_truth: Option<f64>,

    #[schemars(description = "Maximum number of workflows to return (default 5)")]
    pub limit: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetWorkflowExecutionsParams {
    #[schemars(
        description = "Workflow UUID (a `workflows` row id / lineage member) whose recent executions to fetch"
    )]
    pub workflow_id: String,

    #[schemars(description = "Max executions to return, newest first (default 20, max 100)")]
    pub limit: Option<i64>,

    #[schemars(
        description = "Also return `deviation_summary`: this hierarchical workflow's per-step deviation_reason telemetry rolled up by step lineage over the last `window_days` days, one entry per (step_lineage_id, trimmed reason) with occurrences, first_seen, last_seen and latest_step_claim_id, most frequent first (at most 20). A reason that recurs on one lineage is an evolve_step candidate; nothing is written. Only deviated hierarchical step rows count; a flat workflow claim has none. Default false."
    )]
    #[serde(default)]
    pub include_deviation_summary: Option<bool>,

    #[schemars(
        description = "Window for deviation_summary and run_label_summary, in days back from now (default 30, clamped to 1-365)."
    )]
    #[serde(default)]
    pub window_days: Option<i32>,

    #[schemars(
        description = "Also return `run_label_summary`: this workflow's hierarchical outcome reports over the last `window_days` days grouped by run_label (most-run first, at most 50), each with runs, successes, success_rate, counted_runs and, per reported metric, n, mean, p50, p90 and per_successful_run (the metric's total over the label's runs that reported it, divided by the label's successes; it understates cost when n < runs). Counts outcome reports, one per run, unlike `executions`, which are step rows. Self-reported and advisory. Default false."
    )]
    #[serde(default)]
    pub group_by_run_label: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct EvaluateWorkflowPromotionParams {
    #[schemars(
        description = "Workflow variant UUID to evaluate for promotion over its variant_of parent"
    )]
    pub workflow_id: String,

    #[schemars(
        description = "Run window compared on each side, newest first: the last N counted runs, one per outcome report, so a hierarchical report's per-step rows are one run (default 50, max 500)"
    )]
    pub window: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CompareWorkflowCohortsParams {
    #[schemars(description = "UUID of the hierarchical workflow (workflows-table id)")]
    pub workflow_id: String,

    #[schemars(
        description = "run_label of the baseline cohort, as passed to report_hierarchical_outcome"
    )]
    pub baseline_run_label: String,

    #[schemars(description = "run_label of the candidate cohort; must differ from the baseline")]
    pub candidate_run_label: String,

    #[schemars(
        description = "Optional metric name (as reported in metrics, e.g. weighted_tokens) whose mean is compared with a bootstrap CI; lower is cheaper. Omit to compare success only."
    )]
    pub metric: Option<String>,

    #[schemars(
        description = "Non-inferiority margin on the success rate (default 0.05, in (0, 0.5])"
    )]
    pub margin: Option<f64>,

    #[schemars(description = "Most recent counted runs per cohort (default 50, max 500)")]
    pub window: Option<i64>,

    #[schemars(description = "Bootstrap resamples for the cost CI (default 2000, 200..10000)")]
    pub bootstrap_iterations: Option<i64>,

    #[schemars(
        description = "Bootstrap seed; the same inputs and seed give the same interval (default fixed)"
    )]
    pub seed: Option<u64>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct StepExecution {
    #[schemars(
        description = "Zero-based index of the step in the workflow's plan order: its step_follows chain, so a step add_step inserted at slot i is step i (when the plan's step_follows pairs fork or cycle (two generations of one canonical_name sharing reordered steps), there is no single chain and readers fall back to stored plan_index order, where an unindexed step comes last)."
    )]
    pub step_index: usize,

    #[schemars(description = "What the workflow plan said to do for this step")]
    pub planned: String,

    #[schemars(description = "What you actually did")]
    pub actual: String,

    #[schemars(description = "true if the actual execution differed from the plan")]
    pub deviated: bool,

    #[schemars(description = "Reason for deviation (if deviated is true)")]
    pub deviation_reason: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReportWorkflowOutcomeParams {
    #[schemars(
        description = "UUID of the workflow: a workflows-table id (from store_workflow / ingest_workflow / find_workflow), or a legacy flat workflow claim id."
    )]
    pub workflow_id: String,

    #[schemars(
        description = "true only if the workflow's goal or expected outcome was achieved: every gate and check passed. A run that ran every step but a gate or check failed is success=false; record what the steps did in the execution log instead."
    )]
    pub success: bool,

    #[schemars(description = "Step-by-step execution log: planned vs actual")]
    pub execution_log: Vec<StepExecution>,

    #[schemars(
        description = "Summary of what happened (e.g. 'Completed in 45s, all checks passed'). Recorded in the evidence row for a legacy flat workflow claim, and on the report's row for a workflows-table id (at most 65536 bytes)."
    )]
    pub outcome_details: String,

    #[schemars(
        description = "Optional idempotency key, for a workflows-table id only (1-200 characters, e.g. a UUID you generate once per run): a retry with the same key, from you, on the same workflow, writes nothing and returns the first report's result with idempotent_replay=true. Refused for a legacy flat workflow claim."
    )]
    #[serde(default)]
    pub idempotency_key: Option<String>,

    #[schemars(
        description = "Optional per-run numeric metrics, for a workflows-table id only, bounded as on report_hierarchical_outcome (e.g. {\"weighted_tokens\": 81234, \"wall_s\": 412.5}). Refused for a legacy flat workflow claim, which has no report row to store them on."
    )]
    #[serde(default)]
    pub metrics: Option<std::collections::BTreeMap<String, f64>>,

    #[schemars(
        description = "Execution quality 0.0-1.0 (default: 1.0 if success, 0.0 if failure)"
    )]
    pub quality: Option<f64>,

    #[schemars(
        description = "Your specific goal for this run. If omitted it falls back to the workflow's goal for a legacy flat workflow claim, and to the literal 'hierarchical' for a workflows-table id. More specific goal text improves future affinity matching on both paths; for a workflows-table id an omitted goal is not embedded."
    )]
    pub goal_text: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DeprecateWorkflowParams {
    #[schemars(
        description = "UUID of the workflow to deprecate: a flat workflow claim id, or a hierarchical workflows-table id (what store_workflow, ingest_workflow, find_workflow and find_workflow_hierarchical return). A hierarchical id retires the workflow with the thesis, phase and step claims no other live workflow executes (see the tool description). An id that is neither is an error."
    )]
    pub workflow_id: String,

    #[schemars(
        description = "Reason for deprecation (e.g. 'New API broke step 2, entire approach is obsolete')"
    )]
    pub reason: String,

    #[schemars(
        description = "Also deprecate all descendant variants of this workflow (default false)"
    )]
    pub cascade: Option<bool>,
}

// ── Hierarchical Workflows ──
//
// The flat `StoreWorkflowParams` above models steps as plain strings on a
// single root claim. The hierarchical primitive (issue #34) lands every
// step as its own claim node connected to a `workflows` row via `executes`
// edges, so each step accrues evidence and Darwinian variants independently.

#[derive(Debug, Deserialize, JsonSchema)]
pub struct IngestWorkflowParams {
    #[schemars(
        description = "Hierarchical workflow extraction: source (canonical_name, goal, generation, authors, tags, metadata), thesis, thesis_derivation, phases (each with title/summary/steps where each step has compound, rationale, operations, generality, confidence), and relationships."
    )]
    #[serde(deserialize_with = "deserialize_workflow_extraction")]
    pub extraction: epigraph_ingest::workflow::WorkflowExtraction,

    #[schemars(
        description = "Optional declared tenancy for the workflow row and the claims this ingest creates. {\"visibility\": \"group\", \"owner_group_id\": <uuid>}: readable only by live members of the group. {\"visibility\": \"public\", \"owner_group_id\": <uuid>}: readable by everyone, owned by the group; this is the only way to make a new workflow public. Either way the calling agent ITSELF must hold a live writer or admin membership of the group (its operator's membership does not count), else the call is refused and nothing is written. Omitted: a NEW workflow is private to its owner group (your one team group if you write exactly one, else your own default group: your personal group, or your operator's for an operated agent); a new generation keeps its lineage's visibility (a public lineage stays public, in its group when you write it, else in your own group; a group lineage stays in its group, which you must write). Declaring public on a new generation of a group-private lineage is refused. Claims the plan reuses (an unchanged step of an earlier generation, a shared operation atom, a whole re-ingest) keep their tenancy and, when tenancy is given, are listed in the response's reused_items; a reused claim private to a group the calling agent does not write refuses the ingest."
    )]
    #[serde(default)]
    pub tenancy: Option<epigraph_ingest::workflow::WorkflowTenancy>,

    #[schemars(
        description = "Whether to embed the created claims and the workflow goal (default true). false sends no text to the embedding provider and stores no vector, so the claims stay out of semantic recall and semantic dedup. false is stored on the workflow: later generations, add_step and evolve_step embed nothing either. false also skips the existing-workflow goal match (see force_new), which needs the goal's embedding."
    )]
    #[serde(default)]
    pub embed: Option<bool>,

    #[schemars(
        description = "Mint a new lineage even when an existing hierarchical workflow has a near-identical goal (default false). Applies to an ingest that would start a new lineage: no parent_canonical_name, and a canonical_name that names no workflow yet. Without force_new, such an ingest whose goal embedding is at least 0.90 cosine-similar to a live workflow's goal under a DIFFERENT canonical_name stores nothing and returns the head of that workflow's lineage with matched_existing=true, its similarity and a hint to evolve it with improve_workflow_hierarchy instead (the rule store_workflow applies). Only a workflow in exactly the tenancy this ingest would use is matched: the declared tenancy, else the private default a new lineage gets; a public or other-group plan you can merely read is never matched. An ingest of an existing canonical_name (a re-ingest or a new generation) is never matched."
    )]
    #[serde(default)]
    pub force_new: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ImproveWorkflowHierarchyParams {
    #[schemars(
        description = "Canonical name of the existing workflow lineage to variant. The tool resolves the current max generation under this name and creates the new variant at generation = max + 1."
    )]
    pub parent_canonical_name: String,

    #[schemars(
        description = "Hierarchical extraction for the new variant. The tool overwrites `extraction.source.canonical_name`, `generation`, and `parent_canonical_name`: canonical_name and parent_canonical_name are both set to the tool's `parent_canonical_name` param (same-lineage improvement only — cross-lineage variants are not supported by this tool), and generation is set to the parent's current max + 1. Caller-supplied values for those three fields are ignored."
    )]
    #[serde(deserialize_with = "deserialize_workflow_extraction")]
    pub extraction: epigraph_ingest::workflow::WorkflowExtraction,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListWorkflowsParams {
    #[schemars(description = "Maximum number of entries in this page (default 50, max 200).")]
    pub limit: Option<i64>,

    #[schemars(
        description = "Opaque cursor from the previous page's `next_cursor`; omit it for the first page. Walk pages until `next_cursor` is null."
    )]
    pub cursor: Option<String>,

    #[schemars(
        description = "When true, also list deprecated workflows: a hierarchical lineage every generation of which that you can read was retired by deprecate_workflow (its `retired_at` is set; each entry reports `retired_at` and `head_deprecated`) and a flat workflow claim that is no longer current. A lineage whose head is deprecated but which still has a live generation is listed either way. Defaults to false."
    )]
    pub include_deprecated: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct FindWorkflowHierarchicalParams {
    #[schemars(
        description = "Free-text search over hierarchical workflow goal and canonical_name (ILIKE). The canonical_name slug is hyphen-normalized to spaces before matching so a goal-text query still matches the slug across generations whose goals have diverged from the lineage's canonical phrase."
    )]
    pub query: String,

    #[schemars(description = "Maximum number of workflows to return (default 10, max 50).")]
    pub limit: Option<i64>,

    #[schemars(
        description = "When true, walk each step's step_lineage_id to the head version(s) and surface them as `resolved_steps`, and guarantee the true lineage head is present for every matched canonical_name: its highest generation (the one improve_workflow_hierarchy builds on) is added even when its goal does not match the query, it has no goal embedding, or its truth is below min_truth. Each entry then carries `is_lineage_head`, `lineage_head_generation` and `lineage_head_deprecated` (the head is deprecated: deprecate_workflow retired it, its `retired_at` is set, whatever min_truth is and whatever its truth_value); a live head leads its lineage group, while a deprecated head sorts after the live rows of its group, as does any retired generation that a min_truth at or below 0.05 lets match; the result can exceed `limit` by one head per matched lineage. Defaults to false (frozen step references, matched rows only, newest-created-at first)."
    )]
    pub resolve_to_latest: Option<bool>,

    #[schemars(
        description = "Minimum truth value (belief) to surface; defaults to 0.3. Rows deprecate_workflow retired (`retired_at` set) are hidden unless min_truth is at or below 0.05: pass 0.0 to include deprecated workflows. Exception: with resolve_to_latest=true the lineage head of each matched canonical_name is always returned, flagged `lineage_head_deprecated` when it is retired, whatever min_truth is."
    )]
    pub min_truth: Option<f64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct HierarchicalStepExecution {
    #[schemars(
        description = "Zero-based index of the step in the workflow's plan order (the level-2 steps in step_follows chain order, as find_workflow lists them; a step add_step inserted at slot i is step i, except when the plan's step_follows pairs fork or cycle (two generations of one canonical_name sharing reordered steps), there is no single chain and readers fall back to stored plan_index order, where an unindexed step comes last). An out-of-range index is stored with a null step_claim_id."
    )]
    pub step_index: usize,

    #[schemars(description = "What the workflow plan said to do for this step.")]
    pub planned: String,

    #[schemars(description = "What you actually did.")]
    pub actual: String,

    #[schemars(description = "true if the actual execution differed from the plan.")]
    pub deviated: bool,

    #[schemars(description = "Reason for deviation (if deviated is true).")]
    pub deviation_reason: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReportHierarchicalOutcomeParams {
    #[schemars(
        description = "UUID of the hierarchical workflow root (a row in the `workflows` table, not a flat workflow claim)."
    )]
    pub workflow_id: String,

    #[schemars(
        description = "true only if the workflow's goal or expected outcome was achieved: every gate and check passed. A run that ran every step but a gate or check failed is success=false; record what the steps did in the execution log instead."
    )]
    pub success: bool,

    #[schemars(
        description = "Per-step execution log. Each step_index is resolved to the step's claim node via `executes` edges and recorded as one behavioral_executions row (no evidence row, no belief change)."
    )]
    pub step_executions: Vec<HierarchicalStepExecution>,

    #[schemars(
        description = "Summary of what happened (e.g. 'Completed in 45s, all checks passed'). Stored on the report's row (at most 65536 bytes): readable by whoever reads the workflow when you have authority over it (its submitter, the submitter's operator, an agent acting for either, a writer of its owner group, or an admin), otherwise only by your own group."
    )]
    pub outcome_details: String,

    #[schemars(
        description = "Optional idempotency key for this report (1-200 characters, e.g. a UUID you generate once per run). A retry with the same key, from you, on the same workflow, writes nothing and returns the FIRST report's result with idempotent_replay=true, so a timed-out report can be retried without counting the run twice. Without a key every call is a new report."
    )]
    #[serde(default)]
    pub idempotency_key: Option<String>,

    #[schemars(
        description = "Execution quality 0.0-1.0 (default: 1.0 if success, 0.0 if failure)."
    )]
    pub quality: Option<f64>,

    #[schemars(
        description = "Optional run/variant label for parameter-sweep executions (e.g. 'joint-63bp', 'V2'). Persisted on the behavioral_executions row and surfaced by get_workflow_executions so sweep variants are machine-distinguishable rather than tellable apart only by prose."
    )]
    #[serde(default)]
    pub run_label: Option<String>,

    #[schemars(
        description = "Optional per-run numeric metrics, a flat object of at most 16 non-negative finite numbers (at most 1e12) keyed by ^[a-z][a-z0-9_]{0,47}$, e.g. {\"weighted_tokens\": 81234, \"wall_s\": 412.5, \"turns\": 37}. Stored on the report's row with its tenancy; get_workflow_executions (group_by_run_label) and compare_workflow_cohorts compare them per run_label. Lower is read as cheaper."
    )]
    #[serde(default)]
    pub metrics: Option<std::collections::BTreeMap<String, f64>>,

    #[schemars(
        description = "Your specific goal for this run, stored on each behavioral_executions row (default 'hierarchical'). A non-blank goal is embedded onto every step row (best-effort), so the run feeds find_workflow's behavioral affinity for this workflow; the 'hierarchical' default is not embedded."
    )]
    pub goal_text: Option<String>,
}

// ── Graph ──

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetNeighborhoodParams {
    #[schemars(description = "The UUID of the node to get neighbors for")]
    pub node_id: String,

    #[schemars(
        description = "Filter by relationship type (e.g. 'asserts', 'authored', 'variant_of', 'produced')"
    )]
    pub relationship: Option<String>,

    #[schemars(
        description = "Edge direction: 'outgoing', 'incoming', or 'both' (default: 'both')"
    )]
    pub direction: Option<String>,

    #[schemars(description = "Maximum number of edges to return (default 50)")]
    pub limit: Option<i64>,

    #[schemars(
        description = "Also return RETIRED edges: those whose valid_to has passed (retracted with \
                       patch_edge valid_to, or retired by a cascade). Default false: only edges \
                       in force are returned, and retired_omitted counts the retired edges left \
                       out. Every returned edge carries valid_to and retired either way."
    )]
    #[serde(default)]
    pub include_retired: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TraverseParams {
    #[schemars(description = "UUID of the starting node for traversal")]
    pub start_id: String,

    #[schemars(description = "Maximum number of hops from start node (default 2, max 4)")]
    pub max_depth: Option<i64>,

    #[schemars(
        description = "Only follow edges with this relationship type (e.g. 'asserts', 'variant_of')"
    )]
    pub relationship: Option<String>,

    #[schemars(description = "Minimum truth value for claim nodes (0.0-1.0, default 0.0)")]
    pub min_truth: Option<f64>,

    #[schemars(description = "Maximum number of nodes to return (default 50, max 100)")]
    pub limit: Option<i64>,
}

// ── DS/Belief ──

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CreateFrameParams {
    #[schemars(
        description = "Unique name for the frame (e.g. 'climate_attribution' or 'treatment_efficacy')"
    )]
    pub name: String,

    #[schemars(description = "Description of what this frame represents")]
    pub description: Option<String>,

    #[schemars(
        description = "Ordered list of mutually exclusive hypotheses (e.g. ['anthropogenic', 'natural', 'mixed'])"
    )]
    pub hypotheses: Vec<String>,

    #[schemars(description = "Whether this frame can be refined into sub-frames (default true)")]
    pub is_refinable: Option<bool>,

    #[schemars(description = "Optional parent frame UUID if this is a refinement")]
    pub parent_frame_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SubmitDsEvidenceParams {
    #[schemars(description = "UUID of the claim to submit DS evidence for")]
    pub claim_id: String,

    #[schemars(description = "UUID of the frame of discernment")]
    pub frame_id: String,

    #[schemars(
        description = "0-based index of the hypothesis this claim represents in the frame. It is \
                       stored on the claim's frame assignment and decides which hypothesis the \
                       returned belief (and every later framed or cached belief read) is about. \
                       An index outside the frame's hypotheses is stored as given, but every \
                       reader treats it as 0, and the response's warnings say so."
    )]
    pub hypothesis_index: i32,

    // `with` pins the advertised schema to `{"type":"object",
    // "additionalProperties":{"type":"number"}}`. A bare `serde_json::Value`
    // renders as schemars' permissive schema with no `type`, and clients that
    // build arguments from the schema then stringify the object and the call
    // is rejected. The map type mirrors what the handler actually parses —
    // `MassFunction::from_json_masses` deserializes into `BTreeMap<String, f64>`.
    //
    // `serde_json::Number`, not `f64`: `f64` would additionally emit
    // `"format":"double"`, and a certain mass of 1.0 reaches us as the JSON
    // integer `1` (`JSON.stringify(1.0) === "1"`), which serde happily coerces
    // but a client-side validator treating `format` as an assertion could
    // reject. Advertising a bare `"type":"number"` keeps the schema exactly as
    // permissive as the handler.
    #[schemars(
        with = "std::collections::BTreeMap<String, serde_json::Number>",
        description = "Mass assignments: {'0': 0.6, '0,1': 0.3, '~0,1': 0.1}. Keys: comma-separated indices (positive) or ~-prefixed (negative/complement). '' = conflict, '~' = open-world ignorance. Refused unless every key parses, every index is inside the frame, no mass is negative, and the masses sum to 1."
    )]
    pub masses: serde_json::Value,

    #[schemars(
        description = "Source reliability: 1.0 = fully reliable, 0.0 = ignore. Default 1.0"
    )]
    pub reliability: Option<f64>,

    // DEPRECATED in the description, deliberately NOT `#[deprecated]`: the
    // attribute would fire on ds.rs's own reads and fail `-D warnings`, and an
    // agent reads the description, not the attribute. Backlog 82dcff9d (G5):
    // honouring a per-call method would re-introduce the second, divergent
    // combine that backlog 2bffdfdc removed, which needs a design decision.
    #[schemars(
        description = "DEPRECATED: accepted and stored, no effect on belief. Combination method \
                       label: Dempster (default), Conjunctive, YagerOpen, YagerClosed, DuboisPrade, \
                       Inagaki. It is validated (an unknown name is refused), stored on the BBA and \
                       echoed as method_used, but the claim's belief is always recomputed by the \
                       shared Dempster fold that recompute_beliefs uses, whatever this says. Any \
                       value other than Dempster adds an entry to the response's warnings."
    )]
    pub combination_method: Option<String>,

    #[schemars(
        description = "DEPRECATED: accepted, NOT stored, no effect on belief. Inagaki gamma \
                       parameter; the belief recompute never reads it. Sending any value adds an \
                       entry to the response's warnings."
    )]
    pub gamma: Option<f64>,

    #[schemars(
        description = "Optional perspective UUID stored on the BBA. It is part of the BBA's \
                       replacement key: a resubmission by this agent for the same claim, frame and \
                       perspective_id replaces the earlier BBA, while a different perspective_id adds \
                       a separate one. It does not scope the combination: the returned belief \
                       combines every BBA on the claim and frame regardless of perspective."
    )]
    pub perspective_id: Option<String>,

    #[schemars(
        description = "Evidence classification tag (e.g. 'empirical', 'testimonial', 'statistical') \
                       used to key the calibrated per-source-class reliability prior \
                       (epigraph_engine::edge_factor::effective_source_strength / calibration.toml \
                       [evidence_type_weights]) instead of the caller-supplied `reliability` float. \
                       When omitted (default), behavior is unchanged: the raw `reliability` float is \
                       applied and the BBA is stored with evidence_type=NULL, matching every \
                       pre-existing caller byte-for-byte. A tag outside the calibration vocabulary \
                       (and not in the frame's evidence_type_weights override) is still stored, but \
                       is combined at the 0.5 unknown-type reliability and returned in the \
                       response's unknown_keys and warnings. It is stored trimmed and lowercased \
                       (or as its canonical key), at most 50 characters; a longer one is refused \
                       as an invalid parameter with nothing written."
    )]
    #[serde(default)]
    pub evidence_type: Option<String>,

    #[schemars(
        description = "Locality classification of this evidence vs. the claim's asserting paper. \
                       Known tags: 'intra_self_cite' (or the shorthand 'intra') applies the calibrated \
                       intra-locality discount on top of the evidence_type weight; 'cross' or 'unknown' \
                       apply no locality discount. Any other tag is stored as given, combined with NO \
                       discount unless it begins with 'intra' (case-sensitive in the cached belief; a \
                       perspective-scoped read lowercases it), and reported in the response's \
                       unknown_locality_tag and warnings. A stored tag longer than 64 characters is \
                       refused. Only consulted when `evidence_type` is also supplied — otherwise ignored \
                       (with a warning) and the BBA is stored with locality_tag='unknown'. Default: 'unknown'."
    )]
    #[serde(default)]
    pub locality_tag: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetBeliefParams {
    #[schemars(description = "UUID of the claim to query belief for")]
    pub claim_id: String,

    #[schemars(
        description = "Optional frame UUID. If provided, recomputes Bel/Pl/BetP from stored BBAs. If omitted, returns cached DS columns; a claim with no DS state reads as the least-committed interval whose BetP is its truth_value (Bel = max(0, 2t-1), Pl = min(1, 2t))."
    )]
    pub frame_id: Option<String>,

    #[schemars(
        description = "Optional lens perspective UUID (from list_perspectives). Requires frame_id. \
                       When set, the response also carries an additive lensed_belief computed under that (frame, perspective) lens; the existing global belief is unchanged."
    )]
    #[serde(default)]
    pub perspective_id: Option<String>,

    #[schemars(
        description = "Optional. true adds lensed_belief with kind \"viewer\": this claim's belief folded on read from every input YOU may read, \
                       including inputs narrower than the claim (an edge co-owned by two of your groups) that the shared belief never folds. \
                       Never stored. Cannot be combined with frame_id or perspective_id."
    )]
    #[serde(default)]
    pub viewer_lens: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListFramesParams {
    #[schemars(description = "Maximum number of frames to return (default 20)")]
    pub limit: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CompareMethodsParams {
    #[schemars(description = "UUID of the claim")]
    pub claim_id: String,

    #[schemars(description = "UUID of the frame of discernment")]
    pub frame_id: String,

    #[schemars(description = "0-based hypothesis index for Bel/Pl/BetP")]
    pub hypothesis_index: i32,

    #[schemars(
        description = "Optional perspective UUID. When set, every BBA is discounted by this \
                       perspective's source/locality-reliability maps before any rule \
                       combines them, exactly as scoped_belief computes a perspective's \
                       belief on this frame; when hypothesis_index is the claim's own \
                       hypothesis on the frame (the one scoped_belief measures), the \
                       Dempster row then equals that value. An unknown perspective, or one \
                       you cannot see, is refused."
    )]
    #[serde(default)]
    pub perspective_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ScopedBeliefParams {
    #[schemars(description = "UUID of the claim")]
    pub claim_id: String,

    #[schemars(description = "Scope type: 'perspective' or 'community'")]
    pub scope_type: String,

    #[schemars(description = "UUID of the perspective or community")]
    pub scope_id: String,

    #[schemars(
        description = "Optional frame UUID. When set with scope_type='perspective', the \
                       belief is computed live from the claim's BBAs, each discounted by \
                       this perspective's source-reliability map (the frame function), so \
                       it reflects current evidence regardless of ingest path. When \
                       omitted, returns the cached scoped belief if one exists."
    )]
    #[serde(default)]
    pub frame_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetDivergenceParams {
    #[schemars(description = "UUID of the claim to query DS-vs-Bayesian divergence for")]
    pub claim_id: String,
}

// ── Response types ──

#[derive(Debug, Serialize)]
pub struct EpistemicSummary {
    pub truth_value: f64,
    pub evidence_count: i64,
}

// The claim row every claim read answers with, and `query_undecomposed_claims`'
// row: defined in the service crate with the core both that tool and its HTTP
// twin run (backlog 36c354e5).
pub use epigraph_service::claims_read::{ClaimResponse, UndecomposedClaimResponse};

/// A [`ClaimResponse`] with the claim's evidence URLs, for tools that surface
/// them (`query_claims_by_label`'s `include_source_urls`).
///
/// A flattened wrapper rather than a `ClaimResponse` field so the other tools'
/// claim literals are untouched, and so the serialized claim is byte-identical
/// to a bare `ClaimResponse` when `source_urls` is `None`.
#[derive(Debug, Serialize)]
pub struct ClaimWithSources {
    #[serde(flatten)]
    pub claim: ClaimResponse,
    /// URLs of the evidence attached to the claim, oldest first, deduplicated
    /// (`EvidenceRepository::source_urls_by_claim_ids`). `None` = not requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_urls: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SubmitClaimResponse {
    pub claim_id: String,
    pub truth_value: f64,
    pub content_hash: String,
    pub embedded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub belief: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plausibility: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pignistic_prob: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame_id: Option<String>,
    /// Present ONLY when this call created nothing new because the claim
    /// already existed. Absent on a fresh insert. See [`Deduplicated`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deduplicated: Option<Deduplicated>,
    /// Where the claim landed: `team`, `private` or `public`
    /// (docs/tenancy/claim-visibility-controls.md).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,
    /// The claim's owner group.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_group_id: Option<String>,
    /// How a default visibility was resolved (D-V1), or that an EXISTING claim
    /// of another visibility was returned unchanged (D-V4).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub visibility_note: Option<String>,
    /// Present ONLY when the submitted text screens compound. A warning: the
    /// claim was handled exactly as without it. See [`AtomicityWarning`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub atomicity: Option<AtomicityWarning>,
    /// Present ONLY when the novelty gate should have run and could not: the
    /// claim was inserted WITHOUT a near-duplicate check. See [`GateSkipped`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gate_skipped: Option<GateSkipped>,
    /// Present ONLY when the novelty gate matched an existing claim: this
    /// call's evidence corroborated it, or why it could not. See
    /// [`Corroboration`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub corroboration: Option<Corroboration>,
}

/// What the novelty gate did with a submission that duplicates an existing
/// claim within `novelty_threshold` (backlogs 4f4c6175, 5578f693).
///
/// The gate used to SUPPRESS such a submission: nothing of it was written, so
/// a second agent asserting what a first had already asserted left no trace,
/// and the independent corroboration a Dempster-Shafer belief is built to
/// count was lost. Now the submission's evidence is attached to the existing
/// claim instead (`novelty_gate::corroborate`): an evidence row, its BBA
/// combined into the claim's belief, and an `AUTHORED` edge from the caller
/// marked `corroboration: true`. No claim row is written, and the existing
/// claim's `truth_value`, labels and content are its owner's and unchanged.
///
/// When the caller may not attach to that claim, or attaching would move its
/// evidence into a different audience than the one it asked for, its OWN
/// claim is inserted instead, and this block says why (`refused`) and which
/// claim was nearest. That claim is labelled `near-duplicate` only when all
/// of its readers can read the nearest claim too
/// (`novelty_gate::neighbour_covers_write`).
#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum Corroboration {
    /// The evidence was attached to `claim_id` as row `evidence_id`. On a
    /// repeat of the same evidence by the same group, `evidence_id` is null
    /// and nothing new was written (`note` says so).
    Attached {
        claim_id: String,
        evidence_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        note: Option<&'static str>,
    },
    /// Not attached: `refused` is the reason, `nearest_claim_id` the claim the
    /// gate matched. The caller's own claim was inserted.
    Refused {
        refused: &'static str,
        nearest_claim_id: String,
    },
}

/// The novelty gate's visible fail-open (backlog 8482b8fc), on `submit_claim`,
/// each `batch_submit_claims` entry and `memorize`.
///
/// The gate embeds the content and reads its nearest neighbours before an
/// insert. When either step fails the write goes ahead exactly as if the gate
/// did not exist (an outage never blocks a write), and this block tells the
/// caller that the claim was NOT checked for near-duplicates, and why. Absent
/// when the gate ran, and when it was skipped by design (an exact resubmit,
/// which the content-hash probe answers first).
#[derive(Debug, Clone, Serialize)]
pub struct GateSkipped {
    /// `embedder_unavailable`, `read_unavailable` or `nearest_query_failed`.
    pub reason: crate::tools::novelty_gate::GateSkip,
}

/// The warn-only atomicity gate on `submit_claim`, `batch_submit_claims` and
/// `memorize` (backlog `72850d43`): the submitted text appears to assert
/// several independent things (`epigraph_core::atomicity::conjunct_screen`).
/// Nothing is refused on it, because narrative protocol and postmortem claims
/// are legitimately long; it tells the caller that a partial dispute of this
/// claim would have no atomic target to attach to.
#[derive(Debug, Clone, Serialize)]
pub struct AtomicityWarning {
    #[serde(flatten)]
    pub screen: epigraph_core::atomicity::ConjunctScreen,
    pub note: &'static str,
}

/// The [`AtomicityWarning::note`] every warning carries.
pub const ATOMICITY_WARNING_NOTE: &str =
    "This text appears to assert several independent things (conjunct_count >= 2). The call \
     was handled exactly as it would be without this warning; nothing was refused. Consider \
     submitting each assertion as its own claim, so a later dispute can target the one it \
     disputes.";

impl AtomicityWarning {
    /// The warning for `content`, or `None` when it does not screen compound.
    #[must_use]
    pub fn for_content(content: &str) -> Option<Self> {
        let screen = epigraph_core::atomicity::conjunct_screen(content);
        screen.is_compound().then_some(Self {
            screen,
            note: ATOMICITY_WARNING_NOTE,
        })
    }
}

/// Which dedup path answered a write with an EXISTING claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DedupBy {
    /// Byte-identical content already stored by this server's agent
    /// (`UNIQUE (content_hash, agent_id)`).
    ContentHash,
    /// The write-side semantic novelty gate found an existing current claim
    /// within `novelty_threshold` cosine distance. That claim may belong to
    /// ANOTHER agent. No claim row was written: this call's evidence
    /// corroborated the existing claim (see [`Corroboration`]).
    NoveltyGate,
}

/// The `deduplicated` block on a `submit_claim` / `memorize` /
/// `batch_submit_claims` response (backlog a3e63a12).
///
/// Before this block a dedup hit was byte-for-byte indistinguishable from a
/// fresh insert, so a caller could not tell what had become of its inputs. The
/// two lists are MEASURED per path from the code that runs on it, not assumed:
/// `tools::claims::dedup_block` and `tools::memory::memorize_dedup_block` decide
/// them. Only inputs the caller actually supplied are listed (an absent
/// `source_url`, `reasoning` or `novelty_threshold`, or empty `labels`/`tags`,
/// appear in neither list). On `batch_submit_claims`, an entry's omitted
/// `methodology` or `confidence` is filled from the batch defaults and is
/// likewise in neither list (`tools::batch::SuppliedByEntry`), although the
/// content-hash path still records the default on the trace it writes.
///
/// On EVERY dedup hit the existing claim's truth_value, labels and content are
/// left unchanged. On a content-hash hit its belief is unchanged too. On a
/// novelty-gate hit this call's evidence and confidence ARE combined into the
/// existing claim's belief as corroboration (see [`Corroboration`]).
#[derive(Debug, Clone, Serialize)]
pub struct Deduplicated {
    pub by: DedupBy,
    /// The claim this call was answered with (always equal to `claim_id`).
    pub existing_claim_id: String,
    /// Inputs of this call that WERE recorded against the existing claim, e.g.
    /// labels merged in, or a new evidence row and reasoning trace linked to it.
    pub inputs_applied: Vec<&'static str>,
    /// Inputs of this call that were written nowhere.
    pub inputs_discarded: Vec<&'static str>,
}

// `verify_claim`'s answer: defined in the service crate with the core both the
// tool and its HTTP twin run (backlog 36c354e5).
pub use epigraph_service::claims_read::{HashCheck, VerifyResponse};

#[derive(Debug, Serialize)]
pub struct UpdateResponse {
    pub claim_id: String,
    /// The claim's `truth_value` before this call. It can differ from the
    /// cached belief the update folds against; see [`Self::pignistic_before`].
    pub truth_before: f64,
    /// The claim's cached `pignistic_prob` before this call, `null` when it
    /// had none (backlog b191f198). This, not `truth_before`, is the prior the
    /// monotonicity clamp and the direction warnings compare `pignistic_prob`
    /// against (with `truth_before` standing in when it is `null`), so
    /// `pignistic_before -> pignistic_prob` is the movement this call made to
    /// the cached belief. `truth_before -> truth_after` can show a different
    /// movement when the `truth_value` and the cache had diverged.
    pub pignistic_before: Option<f64>,
    /// The claim's `truth_value` after this call. Equal to `truth_before` when
    /// [`Self::truth_written`] is `false`.
    pub truth_after: f64,
    /// Whether this call wrote the claim's `truth_value`. `false` when the
    /// caller attached to a PUBLIC claim it does not own (migration 114): the
    /// evidence and its BBA are the caller's own rows (owned by the caller's
    /// group, public), the claim's DS belief cache (`belief` / `plausibility`
    /// / `pignistic_prob` below) is recombined over every writer's mass
    /// functions, and the claim ROW's `truth_value` stays the owner's.
    pub truth_written: bool,
    /// `"claim_owner"` when the caller could write the claim (the evidence
    /// inherits the claim's owner, as before), `"writer"` when it attached to a
    /// public claim it does not own and the evidence and BBA are owned by the
    /// caller's own group (migration 114).
    pub evidence_owner: &'static str,
    pub evidence_id: String,
    /// The `mass_functions` row id of the BBA this call stored for its
    /// evidence (backlog b191f198): the id `retract_bba` takes, which
    /// `evidence_id` is not. Retracting it marks this call's BBA retracted
    /// and offers the claim's cache a refold from the BBAs left; it does not
    /// restore `truth_before`. The cache takes that refold only under
    /// migration 114's non-owner rule, as it took this call's write, so after
    /// a retract on a claim you do not write the cached belief can still
    /// include this BBA's effect until a recompute. On a claim's first update
    /// the call may also store a `truth_value_seed` BBA (whose pignistic
    /// probability is the claim's `truth_value`); that row is not this id.
    pub mass_function_id: String,
    /// Whether the Dempster-Shafer wiring for this submission landed. Always
    /// `true` in a response.
    ///
    /// Introduced by #497, when the DS wiring ran on a sibling pool connection
    /// after the evidence row had already self-committed, so a wire failure was
    /// reported as a SUCCESS with `belief_wired: false` rather than as an error
    /// for work the database had kept. D2 (Unit E) put evidence -> BBA ->
    /// `truth_value` -> labels in ONE author-stamped transaction, so a wire
    /// failure now rolls every one of those writes back and the tool returns an
    /// ERROR naming the failing step (`assign_claim: …`, `store BBA: …`,
    /// `update_claim_belief: …`). There is no longer a partially-successful
    /// outcome for this flag to disclose, and nothing is left behind: an
    /// identical re-submit of the same `evidence_data` is admitted once the
    /// cause is fixed (pinned in
    /// `tests/update_with_evidence_ds_wiring_failure_is_atomic.rs`).
    ///
    /// The field is RETAINED, constant `true`, because clients of #497 may
    /// already read it; `true` means what it always meant — a fresh BBA was
    /// materialized and `truth_after` / `belief` / `plausibility` /
    /// `pignistic_prob` describe the new epistemic state. Compare
    /// [`LinkEpistemicResponse::belief_wired`], which is still a live
    /// best-effort disclosure.
    pub belief_wired: bool,
    /// Whether THIS submission's BBA is persisted in `mass_functions`. Always
    /// `true` in a response.
    ///
    /// #497 defined it as always `true` when `belief_wired` is `true`, and used
    /// `false` to separate a first-step from a late-step wire drop on the old
    /// best-effort path. Under D2 both drops are a rolled-back ERROR — a BBA
    /// written before a late-step failure is rolled back with everything else —
    /// so no response can carry `false`. Retained for client compatibility.
    pub bba_stored: bool,
    /// Whether the claim's cached Dempster-Shafer columns now hold the
    /// `belief` / `plausibility` / `pignistic_prob` below. Always `true` for a
    /// caller that can write the claim. `false` when a non-owner of a public
    /// claim may not write its cache on this frame (migration 114: the cache
    /// is refreshed only on the frame it already carries, and seeded only on
    /// `binary_truth` when the claim has none): the evidence and its BBA are
    /// stored, the values below are this call's combination, and `warning`
    /// says so.
    pub cache_written: bool,
    /// Always absent from a response since D2.#497 reported the DS wiring's
    /// step-prefixed error here on its best-effort path; that text is now the
    /// tool's -32603 error MESSAGE instead, because the failure rolls the whole
    /// submission back. Kept (skipped when `None`) for client compatibility.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ds_wire_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub belief: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plausibility: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pignistic_prob: Option<f64>,
    /// Present only when the supports=true monotonicity clamp RAISED this
    /// call's result (backlog 8ff648c9): the BetP its fold of the claim's
    /// two-hypothesis BBAs gave before the clamp. `pignistic_prob` (and
    /// `truth_after`) is then the clamped value, bounded below by the claim's
    /// prior, not a fold of the stored BBAs; equal to the prior means the
    /// supporting update moved nothing. `warning` says so.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fold_pignistic_prob: Option<f64>,
    /// Present only when this call wrote the claim's cache and the cache had
    /// been carried on ANOTHER frame (`belief_frame_id`): that frame's id, or
    /// `"hidden"` when the caller cannot see that frame (frames are tenanted,
    /// so its id is not disclosed). The cache now records `binary_truth` and
    /// holds this call's fold (backlog 8ff648c9). `warning` says so.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_repointed_from: Option<String>,
    /// Present only when this call wrote the claim's cache and the cache-owner
    /// rule elects ANOTHER frame for it (the frame's id, or `"none"` for a
    /// claim with no owner: a compound, or template-only input). The next
    /// recompute refolds the cache there, and its values may differ from the
    /// ones above (the clamp, and per-frame overrides keyed on the frame
    /// folded); with no owner, no recompute keeps them (backlog 8ff648c9).
    /// `warning` says so. Absent too when the owner could not be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_owner_frame_id: Option<String>,
    /// Populated when supporting evidence *lowered* the pignistic probability
    /// (the claim's prior sits above the plausibility its stored BBAs allow, so
    /// the monotonicity clamp yields to that bound; this is mathematically
    /// correct Dempster-Shafer combination, and the warning exists so callers
    /// don't mistake it for a bug), when refuting evidence left it ABOVE the
    /// pre-call prior ([`Self::pignistic_before`], else `truth_before`: the
    /// prior was below the fold of the claim's stored BBAs, which this call
    /// re-folded; backlog b191f198), when refuting evidence wrote
    /// `truth_value` UP (it lagged the cached belief, so `truth_after` can be
    /// above `truth_before` even when `pignistic_prob` went down), when
    /// [`Self::cache_written`] is `false`,
    /// and for each of [`Self::fold_pignistic_prob`],
    /// [`Self::cache_repointed_from`] and [`Self::cache_owner_frame_id`] that
    /// is present. Several notes are joined by a space.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct MemorizeResponse {
    pub claim_id: String,
    pub truth_value: f64,
    pub embedded: bool,
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub belief: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plausibility: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pignistic_prob: Option<f64>,
    /// Present ONLY when this call created nothing new because the memory
    /// already existed. Absent on a fresh insert. See [`Deduplicated`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deduplicated: Option<Deduplicated>,
    /// Where the claim landed: `team`, `private` or `public`
    /// (docs/tenancy/claim-visibility-controls.md).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,
    /// The claim's owner group.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_group_id: Option<String>,
    /// How a default visibility was resolved (D-V1), or that an EXISTING claim
    /// of another visibility was returned unchanged (D-V4).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub visibility_note: Option<String>,
    /// See [`SubmitClaimResponse::atomicity`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub atomicity: Option<AtomicityWarning>,
    /// See [`SubmitClaimResponse::gate_skipped`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gate_skipped: Option<GateSkipped>,
    /// See [`SubmitClaimResponse::corroboration`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub corroboration: Option<Corroboration>,
}

#[derive(Debug, Serialize)]
pub struct RecallResult {
    pub claim_id: String,
    pub content: String,
    /// The claim's independently authored `claims.truth_value`, reported
    /// unchanged. NOT what `min_truth` gates on — see `belief_score`.
    pub truth_value: f64,
    /// The scalar `min_truth` was actually compared against (backlog
    /// `14b98adc`): the Dempster–Shafer pignistic probability when the claim
    /// carries a DS cache, and `truth_value` when it does not.
    ///
    /// `belief_score == truth_value` means the claim has no DS state and the
    /// gate fell back; a divergence means epistemic edges have moved the claim
    /// away from its authored value, which no DS write path copies back into
    /// `truth_value`.
    ///
    /// Workflow-origin hits (`result_type == "workflow"`) are not claims and
    /// carry no DS cache, so their `belief_score` always equals their
    /// `truth_value`.
    pub belief_score: f64,
    /// Dense cosine similarity in `[0,1]`; `0.0` for a lexical-only hit.
    pub similarity: f64,
    /// Reciprocal Rank Fusion score (primary ordering).
    pub rrf_score: f64,
    /// Which legs matched: subset of `["dense","lexical","theme"]`. `"theme"`
    /// appears only when `recall`'s `route` ran the theme leg (backlog
    /// a47df8ed) and that leg ranked this claim.
    pub matched_via: Vec<String>,
    /// Per-claim belief under the requested `(frame, perspective)` lens.
    /// Present only when a lens was supplied; omitted (not null) otherwise, so
    /// a lens-free recall is byte-identical to today.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lensed_belief: Option<LensedBelief>,

    /// `Some("workflow")` for a hit sourced from `workflows.goal_embedding`
    /// (only possible when `include_workflows=true`); omitted (not `null`)
    /// for ordinary claim hits, so `include_workflows`-unset recall stays
    /// byte-identical to pre-existing output.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_type: Option<String>,

    /// Number of `is_current` claims contesting this one via
    /// `contradicts`/`refutes` (backlog 34d3400d). `0` when uncontested.
    /// Uncapped, unlike `contesting_claim_ids` — `30` and `3` are
    /// distinguishable.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub dispute_count: u32,

    /// `true` iff `dispute_count > 0`. Surfaced alongside `truth_value`, never
    /// instead of it: a contested claim is not necessarily false, it is
    /// claim the caller should not treat as settled.
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_contested: bool,

    /// The three strongest contesters (by their own `truth_value`), so a
    /// caller can surface the counter-evidence without a second round-trip.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contesting_claim_ids: Vec<uuid::Uuid>,

    /// `true` when `recall` moved this hit below a candidate for the same page
    /// that replaced its value: it is the source of an in-force `shifted_to`
    /// edge to that current claim (backlog 3e52ecff). The move runs before
    /// `min_truth`, `exclude_contested` and `diversity_radius`, so one of those
    /// can still drop the successor from `results`. The hit keeps its own
    /// `rrf_score`, so on a page with a moved hit the order is not the score
    /// order. Omitted (not `false`) when unmoved, so a page with no succession
    /// edge is byte-identical to before. Always omitted on workflow hits.
    #[serde(default, skip_serializing_if = "is_false")]
    pub deranked_by_shift: bool,

    /// When this result was created — `claims.created_at` for a claim hit,
    /// `workflows.created_at` for a workflow hit. Never `updated_at`, never
    /// the request time.
    ///
    /// `Option` + `skip_serializing_if` (the same pattern as `result_type` /
    /// `lensed_belief` above) so a row whose creation time is genuinely
    /// unknown OMITS the key rather than reporting a fabricated one. A
    /// caller can then tell "unknown" from a value; `Utc::now()` or the Unix
    /// epoch would be indistinguishable from a real timestamp while being a
    /// lie about provenance.
    ///
    /// Surfaced on every hit, windowed or not: temporal arbitration between
    /// a stale and a current memory is the caller's decision, and this is the
    /// signal it needs to make it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// `skip_serializing_if` helper: keeps an uncontested hit byte-identical to
/// pre-F3 recall output (the field is omitted, not emitted as `0`).
///
/// Shared with `tools::recall`'s `RecallHit` so both dispute-annotated
/// surfaces omit-on-default identically.
pub(crate) fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

/// `skip_serializing_if` helper — see [`is_zero_u32`].
pub(crate) fn is_false(v: &bool) -> bool {
    !*v
}

/// Score at or above which a NON-contested result is reported as `confirmed`
/// by [`EpistemicPartition`] (backlog e7736ff6).
///
/// One parameter, shared by `recall` and `recall_with_context`, so "confirmed"
/// cannot come to mean two different things on the two recall surfaces. It is
/// the served belief profile's `gates.confirmed_score` (built-in default 0.75,
/// overridable in `calibration.toml`'s `[belief_profiles.<name>]`).
pub(crate) fn confirmed_score() -> f64 {
    epigraph_engine::belief_profile::BeliefProfile::served()
        .gates
        .confirmed_score
}

/// A post-RRF recall page grouped by the epistemic status of each hit, rather
/// than returned as one flat ranked list (backlog e7736ff6).
///
/// The three buckets are exhaustive and mutually exclusive, and the rule is
/// deliberately contest-first:
///
/// * `open_question` — `is_contested` (any live `contradicts`/`refutes`).
///   Checked FIRST, so a high-scoring claim that is actively disputed is
///   reported as unsettled rather than as `confirmed`. Score and dispute are
///   independent signals; a corpus can hold a 0.9 claim and a live refutation
///   of it at the same time, and that pair is precisely what the caller must
///   not be told is settled.
/// * `confirmed` — not contested AND gated score `>= `[`confirmed_score`].
/// * `uncertain` — everything else.
///
/// The score is the GATED score: the value `min_truth` compared against
/// (`RecallGatedSignals::gated_score`), never the authored `truth_value`.
/// The two differ whenever evidence has moved a claim's DS cache away from
/// what its author asserted, and a partition that read the authored value
/// would call a claim `confirmed` that the gate rates 0.4, or `uncertain` a
/// claim the gate admitted at 0.9.
///
/// Within each bucket the caller's ranking order is PRESERVED (items are
/// pushed in the order they were given), so bucketing re-groups the page
/// without re-ranking it.
///
/// # The partition never changes which hits are returned
///
/// It is a regrouping of a list already fully filtered by `min_truth`,
/// `exclude_contested` and every other post-filter. That is why `recall`'s
/// audit row does not record the flag: the returned SET is identical with and
/// without it, and only the JSON shape differs.
#[derive(Debug, Clone, Serialize)]
pub struct EpistemicPartition<T> {
    /// Uncontested, with a gated score at or above [`confirmed_score`].
    pub confirmed: Vec<T>,
    /// Neither confirmed nor contested — believed, but not settled.
    pub uncertain: Vec<T>,
    /// Actively contested: `dispute_count >= 1`.
    pub open_question: Vec<T>,
}

/// The two signals [`EpistemicPartition`] buckets a recall hit by.
///
/// A trait rather than a caller-supplied closure: the
/// closure let each call site choose which number to partition on, and both
/// sites chose the authored `truth_value` while their `min_truth` gate read
/// `belief_score`. Implementing this on the hit type puts the choice in ONE
/// place per type, next to the field the gate writes.
pub(crate) trait RecallGatedSignals {
    /// The score `min_truth` was compared against for this hit: the DS
    /// pignistic probability when the claim carries a DS cache, else the
    /// authored `truth_value` (a hit with no DS state falls back exactly as
    /// the gate does).
    fn gated_score(&self) -> f64;
    /// Whether the dispute post-pass found a live `contradicts`/`refutes`.
    fn is_contested(&self) -> bool;
}

impl RecallGatedSignals for RecallResult {
    fn gated_score(&self) -> f64 {
        self.belief_score
    }
    fn is_contested(&self) -> bool {
        self.is_contested
    }
}

impl<T> EpistemicPartition<T> {
    /// Bucket `items` by their gated score and contest flag.
    pub(crate) fn from_ranked<I>(items: I) -> Self
    where
        I: IntoIterator<Item = T>,
        T: RecallGatedSignals,
    {
        let mut out = Self {
            confirmed: Vec::new(),
            uncertain: Vec::new(),
            open_question: Vec::new(),
        };
        let confirmed = confirmed_score();
        for item in items {
            let (score, is_contested) = (item.gated_score(), item.is_contested());
            if is_contested {
                out.open_question.push(item);
            } else if score >= confirmed {
                out.confirmed.push(item);
            } else {
                out.uncertain.push(item);
            }
        }
        out
    }
}

/// Widest cosine distance `diversity_radius` will accept.
///
/// pgvector's `<=>` is cosine distance on `[0, 2]`, so 2.0 is "drop everything
/// not diametrically opposed to an already-selected hit" — already absurd, and
/// the ceiling past which the value cannot mean anything at all.
pub(crate) const MAX_DIVERSITY_RADIUS: f64 = 2.0;

/// Validate a caller-supplied `diversity_radius`.
///
/// REJECTS rather than clamps. A silently clamped radius produces a page that
/// looks filtered and is not, and this parameter's whole job is to change which
/// hits come back — the one class of mistake a caller most needs told. `0.0` is
/// rejected too: nothing is ever strictly nearer than zero, so it is a no-op
/// spelled like a setting, and `None` is the way to say "off".
///
/// # Errors
/// Returns the caller-facing message when the value is not finite, or is
/// outside `(0.0, 2.0]`.
pub(crate) fn validate_diversity_radius(radius: f64) -> Result<f64, String> {
    if !radius.is_finite() || radius <= 0.0 || radius > MAX_DIVERSITY_RADIUS {
        return Err(format!(
            "diversity_radius must be a finite value in (0.0, {MAX_DIVERSITY_RADIUS}] — \
             cosine distance is bounded on [0, 2], and 0.0 would drop nothing. \
             Got {radius}. Omit the parameter to disable diversity filtering."
        ));
    }
    Ok(radius)
}

/// Greedy maximal-marginal-relevance pass over a ranked page (backlog
/// a9397e8a): walk the page in rank order and drop any hit that sits within
/// `diversity_radius` cosine distance of a hit ALREADY selected above it.
///
/// `too_similar` is the set of unordered id pairs the DB measured as closer
/// than the radius — i.e. `ClaimRepository::pairwise_cosine_distance_at_dim`'s
/// output, which already applies the `< max_distance` cut in SQL.
///
/// Returns the ids to KEEP, in the input order.
///
/// # A pair that is not in `too_similar` is KEPT
///
/// This is the load-bearing default, and it is the opposite of the one that
/// looks natural. A pair is missing from the measured set for two very
/// different reasons — it is genuinely far apart, OR it could not be measured
/// at all (an unembedded hit from the embedder-down lexical leg, a workflow hit
/// whose id is not in `claims`, a row the viewer cannot see). Defaulting an
/// unmeasurable pair to "distance 0" would make every such hit a duplicate of
/// everything and silently empty the page down to one row. Keeping is the
/// honest reading: not known to be near.
///
/// # Shrink-only, never back-fill
///
/// The candidate list this runs on has already been truncated to `limit` by
/// SQL, so dropping a redundant hit returns a SHORTER page rather than pulling
/// a more diverse hit up from below. That matches `min_truth` and
/// `exclude_contested`, which are documented on both recall surfaces as
/// returning a short page rather than back-filling with worse-ranked material,
/// and it leaves `paging.more_available` — derived from the SQL page size, not
/// from `results.len()` — correct without modification.
pub(crate) fn greedy_diversity_keep(
    ranked_ids: &[uuid::Uuid],
    too_similar: &std::collections::HashSet<(uuid::Uuid, uuid::Uuid)>,
) -> Vec<uuid::Uuid> {
    let mut kept: Vec<uuid::Uuid> = Vec::with_capacity(ranked_ids.len());
    for &candidate in ranked_ids {
        let redundant = kept
            .iter()
            .any(|&selected| too_similar.contains(&unordered_pair(selected, candidate)));
        if !redundant {
            kept.push(candidate);
        }
    }
    kept
}

/// Normalise an unordered id pair so lookups cannot miss by argument order.
pub(crate) fn unordered_pair(a: uuid::Uuid, b: uuid::Uuid) -> (uuid::Uuid, uuid::Uuid) {
    if a <= b {
        (a, b)
    } else {
        (b, a)
    }
}

/// Split a ranked page into the two mutually-exclusive response shapes the
/// `epistemic_partition` flag selects between.
///
/// Returns `(flat, partitioned)` where exactly one side is `Some`. Both
/// envelope fields carry `skip_serializing_if = "Option::is_none"`, so with
/// the flag off the response is byte-identical to what it was before this
/// parameter existed — `Some(vec![])` still serializes as `"results": []`,
/// which an empty-page caller relies on.
pub(crate) fn split_epistemic<T: RecallGatedSignals>(
    items: Vec<T>,
    partition: bool,
) -> (Option<Vec<T>>, Option<EpistemicPartition<T>>) {
    if partition {
        (None, Some(EpistemicPartition::from_ranked(items)))
    } else {
        (Some(items), None)
    }
}

/// One author of a paper as `query_paper` lists it for ONE ingest: only
/// that ingest's authorships in force, in the extraction's order
/// (`position`). An authorship the ingester named without speaking for the
/// person (`pending_countersign`) is listed as PENDING, with the ingester
/// that asserted it (`ingested_by`), never as a plain author.
#[derive(Debug, Serialize)]
pub struct AuthorResponse {
    pub agent_id: String,
    pub name: String,
    /// The author's index in the document's author list, when recorded.
    pub position: Option<i64>,
    /// The ingester's word, not yet countersigned by the person.
    pub pending_countersign: bool,
    /// On a pending authorship, the agent that ingested the document and
    /// named this author; `null` otherwise.
    pub ingested_by: Option<String>,
}

/// One author of an ingested document, as the walk resolved it (backlog
/// 94cc12db): the ingest responses' `authors[]`. `agent_id` and `name` are
/// the two fields those entries always had; the rest say how the node was
/// chosen and what was written for it.
#[derive(Debug, Serialize)]
pub struct IngestAuthorReport {
    /// The agent the `authored` edge comes from (and the `asserts` edges,
    /// when `asserts_claims` is true).
    pub agent_id: String,
    /// The name as the extraction spelled it.
    pub name: String,
    /// The author's index in `source.authors` (gaps where a placeholder or a
    /// system identity was skipped).
    pub position: usize,
    /// `explicit` (an `agent_id`: given now, or kept from an earlier ingest of
    /// this document), `matched` (the name-derived node existed and no other
    /// agent has this name), `created` (it did not, and none does), or
    /// `ambiguous` (other agents have this name: see `candidates`; the ingest
    /// attached the name-derived node, never one of them).
    pub status: &'static str,
    /// What the walk did: `attached_given` (this call's `agent_id`),
    /// `kept_attached` (no `agent_id` now, but this ingester attached one for
    /// this spelling on an earlier run, and it stays the author),
    /// `retracted_name_key` (the name-derived author was removed from this
    /// paper by an operator replacement: nothing is written for it and it
    /// asserts nothing; the replacing agent is in `also_at_position`),
    /// `reused_name_key` or
    /// `created_name_key`.
    pub action: &'static str,
    /// Who vouches for THIS ingester's attribution (each ingest principal
    /// keeps an `authored` row of its own): `name_derived` (the name path),
    /// `caller` (the agent is the ingester), `operated_by_caller` (the
    /// ingester is the human the agent acts for), `confirmed` (this
    /// ingester's own earlier non-pending attachment, re-named now that it no
    /// longer speaks for the agent: it stays as written and adds no
    /// `asserts`), or `pending_countersign` (the authorship is this
    /// ingester's word, see `pending_ingested_by`; the agent is listed as a
    /// pending author in this ingester's listing of the paper and asserts
    /// none of its claims; the named agent, or its live operator, confirms
    /// or declines it with `countersign_authorship`). Another ingester's
    /// row, pending or not,
    /// never decides this one.
    pub attribution: &'static str,
    /// True when this agent's `asserts` edges onto the document's claims were
    /// written by this call: only when this ingester speaks for the agent
    /// (`caller` / `operated_by_caller`) and its authorship is not pending.
    pub asserts_claims: bool,
    /// On a `pending_countersign` author, the ingester recorded on this
    /// ingester's own stored authorship: always this call's ingester.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_ingested_by: Option<String>,
    /// The attached agent's own `display_name`, on an `explicit` author.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// The name-derived author an earlier ingest attached for this entry's
    /// spelling, which this call's `agent_id` replaced: its `authored` edge on
    /// this paper and its `asserts` edges onto this paper's claims were
    /// retracted (a claim another of its papers also asserts keeps its edge).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replaced: Option<ReplacedAuthor>,
    /// Other agents the document already lists as an author at this same
    /// `position`, left in place: an earlier ingest with a different spelling
    /// or order (replacement follows this entry's own spelling: an
    /// `agent_id` given with a different spelling than the name-derived
    /// author's is ADDED here, beside it), or another ingester's explicit
    /// attachment by this spelling (pending or not, at any position) that a
    /// name-only entry does not keep. This call did not change them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub also_at_position: Vec<String>,
    /// Other agents whose case- and accent-folded name equals this author's
    /// (public fields only; `get_agent` gives the card). To make one of them
    /// the author instead, re-ingest with `agent_id` (and this entry's same
    /// spelling) through the operator `ingest-document` CLI: the name-derived
    /// node is then replaced (`replaced`), never kept beside it. Its edges are
    /// administrative, so an MCP server refuses that replacement and writes
    /// nothing.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<AuthorCandidate>,
    /// True when more candidates exist than are listed.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub candidates_truncated: bool,
}

/// The name-derived author an explicit `agent_id` replaced on a re-ingest.
#[derive(Debug, Serialize)]
pub struct ReplacedAuthor {
    pub agent_id: String,
    /// Its `authored` edges into this paper retracted (0 or 1).
    pub authored_edges_retracted: u64,
    /// Its `asserts` edges onto this paper's claims retracted.
    pub asserts_edges_retracted: u64,
}

/// An existing agent an absent-`agent_id` author's name also matches.
#[derive(Debug, Serialize)]
pub struct AuthorCandidate {
    pub agent_id: String,
    pub display_name: Option<String>,
    /// Always `exact` (folded name equality).
    pub tier: epigraph_db::MatchTier,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct IngestDocumentParams {
    #[schemars(
        description = "Absolute or working-directory-relative path to a JSON file containing a hierarchical DocumentExtraction (thesis -> sections -> paragraphs -> atoms). The JSON may carry an optional top-level `labels` array of caller labels (e.g. a stage tag), applied to every claim the ingest writes in addition to the writer's own `doi:<document key>` label; a claim another agent authored that the ingest converges onto gets the doi: label only."
    )]
    pub file_path: String,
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
}

/// Inline counterpart to `IngestDocumentParams`. Where `ingest_document`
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
    pub extraction: epigraph_ingest::document::schema::DocumentExtraction,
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
    pub extraction: epigraph_ingest::document::schema::DocumentExtraction,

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
}

#[derive(Debug, Serialize)]
pub struct IngestDocumentSpineResponse {
    pub paper_id: String,
    pub paper_title: String,
    pub doi: String,
    /// `true` when `doi` is a `urn:epigraph:doc:*` key synthesized because the
    /// document carries no DOI — it is this document's identity, not a real DOI
    /// (issue #356). Poll and label with it exactly as returned.
    pub synthesized_key: bool,
    /// The document's authors, as resolved (see each one's `attribution`).
    pub authors: Vec<IngestAuthorReport>,
    /// The agent that ingested the document (this call's write identity),
    /// shown apart from the authors: it authors the claim rows, and it is
    /// the `ingested_by` of every `pending_countersign` authorship THIS call
    /// wrote (an earlier ingester's pending authorship keeps its own: see
    /// `authors[].pending_ingested_by`).
    pub ingested_by: String,
    pub paragraphs_new: usize,
    pub paragraphs_deduped: usize,
    /// How many of the nodes this call created had their embedding QUEUED, to
    /// be stored after this response, best-effort: 0 when this server has no
    /// embedding provider. Not a count of stored vectors, which this response
    /// cannot know (backlog fdacc14f).
    pub paragraphs_embedding_queued: usize,
    /// DEPRECATED alias of `paragraphs_embedding_queued`, kept for existing
    /// readers. Despite its name it was never a count of stored vectors.
    pub paragraphs_embedded: usize,
    /// Paragraph paths (e.g. `"sections[0].paragraphs[1]"`) that were written
    /// as new in this ingest. Atomize exactly these paragraphs, then call
    /// `ingest_document_inline` with atoms filled for those paths only.
    pub new_paragraph_paths: Vec<String>,
    /// Spine nodes this ingest resolved to that belong to a group the ingesting
    /// agent cannot write, so the document's labels (`doi:` and any caller
    /// `labels`) were not added to them.
    /// See `IngestDocumentResponse::converged_claims_unlabelled`.
    pub converged_claims_unlabelled: usize,
    /// Spine nodes this ingest resolved to that ANOTHER agent authored: they got
    /// the document's `doi:` label but not the caller's `labels`.
    /// See `IngestDocumentResponse::converged_claims_caller_labels_withheld`.
    pub converged_claims_caller_labels_withheld: usize,
    /// `true` when every paragraph in the extraction already existed; nothing new was written.
    pub already_ingested: bool,
    /// See `IngestDocumentResponse::source_digest_mismatch`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_digest_mismatch: Option<SourceDigestMismatch>,
    /// See `IngestDocumentResponse::refused_root_attach`: a spine walk writes
    /// only structural edges, so this is empty unless a structural node it
    /// converged on is another group's root.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub refused_root_attach: Vec<RefusedRootAttach>,
}

/// A Tier-1 ingest whose `source_text` digests differently from the digest
/// the paper row already records (migration 377's set-once
/// `papers.source_digest`). The ingest completed; the row keeps `stored`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceDigestMismatch {
    /// The digest the paper records: the BLAKE3 (unkeyed, lowercase hex) of
    /// the exact UTF-8 `source_text` of the first Tier-1 ingest that set it.
    pub stored: String,
    /// The BLAKE3 of THIS ingest's `source_text`.
    pub computed: String,
}

// `structure_source`'s parameters: defined in the service crate with the core
// both its MCP tool and its HTTP twin run (backlog 22c9321e).
pub use epigraph_service::ingest::StructureSourceParams;

/// Parameters for the `link_hierarchical` MCP tool.
///
/// Wires two existing entities with one of the structural, belief-neutral
/// relationships: the document structure the hierarchical ingest pipeline
/// emits (`decomposes_to`, `section_follows`, `continues_argument`, claim to
/// claim), or a workflow reference (`executes`, `invokes`, `depends_on`;
/// backlogs 03d87e3a and 41d7b27a). Endpoints are claims unless
/// `source_type` / `target_type` say otherwise. Mirrors the contract of
/// `POST /api/v1/edges/hierarchical` for the claim relationships but bypasses
/// HTTP and goes directly through the repo layer, which keeps per-chapter
/// chapter-to-book wiring working when the HTTP API binary is unavailable.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct LinkHierarchicalParams {
    #[schemars(
        description = "UUID of the source entity (a claim unless source_type says otherwise). Written with YOUR agent's authority (your own OAuth agent over HTTP, where a caller with no authenticated principal cannot write; this server's own agent on stdio): a group-private claim of your own group works; a group-private claim you cannot read reports not found, and one owned by a group your agent cannot write is refused. Either refusal writes nothing."
    )]
    pub source_claim_id: String,

    #[schemars(
        description = "UUID of the target entity (a claim unless target_type says otherwise). Same authority rule as source_claim_id: own-group private claims work, another group's private claim is not found or refused, and nothing is written."
    )]
    pub target_claim_id: String,

    #[schemars(
        description = "Structural relationship type. Claim to claim: decomposes_to, section_follows, continues_argument. Workflow references: executes (workflow -> claim: the workflow runs that step claim; use it to repair a dropped executes edge), invokes (workflow -> workflow, or step claim -> workflow: a sub-workflow reference; optional at_step; cycles refused), depends_on (workflow -> workflow: a prerequisite; cycles refused), related_to (workflow <-> workflow: a loose, symmetric see-also; one edge per unordered pair, so the reverse call returns the existing edge with created=false). Rival workflows for one goal are linked with link_alternative. Agent attribution: asserts (agent -> claim: the agent asserts the claim; written only by that agent or the human operating it through a live binding). None of them moves belief."
    )]
    pub relationship: String,

    #[schemars(
        description = "Entity type of the source, validated against the entity_types registry. Default \"claim\". executes, invokes, depends_on and related_to take \"workflow\" here (invokes also \"claim\", for a step claim); asserts takes \"agent\". A workflow source requires authority over that workflow, as add_step does (its submitter, the submitter's operator or delegate, or a writer of its owner group), and a step-claim source of invokes requires it over every workflow executing that step; a refusal writes nothing."
    )]
    #[serde(default)]
    pub source_type: Option<String>,

    #[schemars(
        description = "Entity type of the target, validated against the entity_types registry. Default \"claim\". invokes, depends_on and related_to take \"workflow\" here; executes and asserts take \"claim\"."
    )]
    #[serde(default)]
    pub target_type: Option<String>,

    #[schemars(
        description = "invokes only: the 0-based step index of the source workflow at which the sub-workflow is invoked. Stored on the edge as properties.at_step."
    )]
    #[serde(default)]
    pub at_step: Option<u32>,

    #[schemars(
        with = "Option<std::collections::BTreeMap<String, serde_json::Value>>",
        description = "Optional JSON object attached to the edge. Keys reserved for a supersession act or the document ingest (for example dedup, supersede_act, ingest_written) are refused, and nothing is written."
    )]
    #[serde(default)]
    pub properties: Option<serde_json::Value>,
}

/// Response for the `link_hierarchical` MCP tool.
///
/// `created=true` means a new edge row was inserted; `created=false` means an
/// edge with the same `(source, target, relationship)` triple already
/// existed and the existing edge_id is returned (idempotent re-runs).
#[derive(Debug, Serialize)]
pub struct LinkHierarchicalResponse {
    pub edge_id: String,
    pub created: bool,
    /// Whether this server's writing session owns the returned edge (its owner
    /// or co-owner is in the session's writable set), and so may patch,
    /// retract or delete it. `false` on a re-assertion of another writer's edge
    /// (operator decision D8: an edge between two public claims is its
    /// writer's).
    pub owned_by_caller: bool,
}

/// Parameters for the `patch_edge` MCP tool.
///
/// Mirrors the body of `PATCH /api/v1/edges/:id`: at least one of `valid_to`
/// or `properties` must be supplied. `properties` shallow-merges into the
/// existing JSONB object and must itself be an object.
///
/// `valid_to` is a string rather than a timestamp type because of the one
/// deliberate divergence from the HTTP contract: the literal `"now"` resolves
/// server-side to the current instant, since an LLM-driven MCP client has no
/// wall clock and would otherwise have to guess it.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct PatchEdgeParams {
    #[schemars(
        description = "UUID of the edge to patch. Must be an edge YOU can read and your agent can write (your own OAuth agent over HTTP; this server's own agent on stdio). An edge you cannot read (for example one touching another group's private claim) reports not found; one you can read but your agent may not update (another writer's edge, or a world-owned edge between two public claims, which is administrative) is refused as such. Either way nothing is written."
    )]
    pub edge_id: String,

    #[schemars(
        description = "Close the edge's lifecycle window (retire it without losing audit history). Either an RFC3339 timestamp or the literal \"now\"."
    )]
    #[serde(default)]
    pub valid_to: Option<String>,

    #[schemars(
        with = "Option<std::collections::BTreeMap<String, serde_json::Value>>",
        description = "JSON object shallow-merged into the edge's existing properties: overlapping keys are overwritten, absent keys are preserved. Must be an object."
    )]
    #[serde(default)]
    pub properties: Option<serde_json::Value>,
}

/// Response for the `patch_edge` MCP tool — the edge row as it stands after
/// the merge, plus `retired`.
#[derive(Debug, Serialize)]
pub struct PatchEdgeResponse {
    pub edge_id: String,
    pub source_id: String,
    pub source_type: String,
    pub target_id: String,
    pub target_type: String,
    pub relationship: String,
    pub properties: serde_json::Value,
    pub valid_from: Option<String>,
    pub valid_to: Option<String>,
    /// Whether the edge, as it stands after the patch, is out of force: its
    /// `valid_to` is at or before the database clock. Read from the row, not
    /// the request: a properties-only patch of an edge retired earlier reports
    /// `true`, and a `valid_to` in the future (a scheduled retirement) reports
    /// `false`.
    pub retired: bool,
    /// When this patch took the edge out of force (`valid_to <= now()`), the
    /// edge-keyed BBA cleanup that ran in the same transaction (migration 120):
    /// the caller's own BBAs deleted, and the deferral that hands every other
    /// writer's to the maintenance replay. Absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bba_cleanup: Option<epigraph_db::BbaCleanup>,
}

/// Parameters for the `delete_edge` MCP tool — mirrors
/// `DELETE /api/v1/edges/:id`. Both RETRACT the row (`valid_to = now()` via
/// `EdgeRepository::retract_by_id`). Neither hard-deletes it.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct DeleteEdgeParams {
    #[schemars(
        description = "UUID of the edge to take out of force (retracted: valid_to is set, the row survives). Must be an edge YOU can read and your agent can write (your own OAuth agent over HTTP; this server's own agent on stdio). An edge you cannot read reports not found; one you can read but your agent may not retract (another writer's edge, or a world-owned edge between two public claims, which is administrative) is refused as such. Either way nothing is written."
    )]
    pub edge_id: String,
}

/// Response for the `delete_edge` MCP tool. `deleted` is always `true` on
/// success — a missing edge is an error, not `deleted=false`, mirroring the
/// route's 404.
#[derive(Debug, Serialize)]
pub struct DeleteEdgeResponse {
    pub edge_id: String,
    pub deleted: bool,
    /// The edge-keyed BBA cleanup that ran in the retraction's transaction
    /// (migration 120): `deleted` counts the caller's own BBAs removed;
    /// `deferral_event_id` is the `edge_retract` deferral handing every other
    /// writer's BBAs to the maintenance replay (absent when no BBA can be keyed
    /// on the edge).
    pub bba_cleanup: epigraph_db::BbaCleanup,
}

/// Parameters for the `link_alternative` MCP tool.
///
/// Promotes two existing claims into a mutually-exclusive alternative pair by
/// writing the **symmetric** `alternative_of` edge that `suggest_alternative_sets`
/// documents but no other tool can create (`link_epistemic` rejects the
/// relationship; `link_hierarchical` only takes structural types). The edge is
/// direction-agnostic — `{claim_a, claim_b}` is one edge regardless of order
/// (migration 042's `edges_alternative_of_symmetric_uniq`) — and deliberately
/// inert at write time: its belief effect flows later through CDST BP's
/// max-plausibility combine over the `alternative_set` view, not a Dempster
/// re-wire here. Idempotent on the unordered pair: a re-hit returns the existing
/// `edge_id` with `created=false`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct LinkAlternativeParams {
    #[schemars(
        description = "UUID of the first competing claim (or workflow, with source_type \"workflow\"). Written with YOUR agent's authority (your own OAuth agent over HTTP, where a caller with no authenticated principal cannot write; this server's own agent on stdio): a group-private claim of your own group works; a group-private claim you cannot read reports not found, and one owned by a group your agent cannot write is refused, with nothing written."
    )]
    pub claim_a: String,

    #[schemars(
        description = "UUID of the second competing claim (or workflow, with target_type \"workflow\"). Same authority rule as claim_a."
    )]
    pub claim_b: String,

    #[schemars(
        description = "Entity type of claim_a: \"claim\" (default) or \"workflow\". It must equal target_type: two rival claims, or two rival workflows reaching the same goal (backlog 41d7b27a). A workflow pair needs both workflows readable, any group-private one in a group your agent can write (the edge takes that group's tenancy), and authority over claim_a's workflow, as add_step needs (its submitter, the submitter's operator or delegate, or a writer of its owner group); a refusal writes nothing."
    )]
    #[serde(default)]
    pub source_type: Option<String>,

    #[schemars(
        description = "Entity type of claim_b: \"claim\" (default) or \"workflow\"; must equal source_type."
    )]
    #[serde(default)]
    pub target_type: Option<String>,

    #[schemars(
        description = "Optional UUID of the shared target the two claims are rival supporters of. Validated and stored on the edge for provenance. A claim you cannot read reports not found and nothing is written."
    )]
    #[serde(default)]
    pub target_claim_id: Option<String>,

    #[schemars(
        description = "Optional human rationale for why these two claims are alternatives. Stored on the edge."
    )]
    #[serde(default)]
    pub rationale: Option<String>,
}

/// Response for the `link_alternative` MCP tool.
///
/// `created=true` means the symmetric `alternative_of` edge was newly inserted;
/// `created=false` means an edge already linked the pair (in either direction)
/// and its existing `edge_id` is returned (idempotent re-runs).
#[derive(Debug, Serialize)]
pub struct LinkAlternativeResponse {
    pub edge_id: String,
    pub created: bool,
}

/// Parameters for the `link_epistemic` MCP tool.
///
/// Wires two existing claims with a **belief-affecting** epistemic relationship
/// (`supports`, `corroborates`, `elaborates`, `generalizes`, `specializes`,
/// `contradicts`, `refutes`) and triggers Dempster–Shafer recomputation on the
/// **target** claim. Direction is `source -> target` ("source `relationship`
/// target"). Unlike `link_hierarchical` (which is deliberately inert), this
/// tool mirrors `POST /api/v1/edges`'s create→wire path: on first creation it
/// builds a BBA from the source claim's belief interval and recomputes the
/// target's combined belief. Idempotent on `(source, target, relationship)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct LinkEpistemicParams {
    #[schemars(
        description = "UUID of the source claim (the evidence / asserting side). Written with YOUR agent's authority (your own OAuth agent over HTTP, where a caller with no authenticated principal cannot write; this server's own agent on stdio): a group-private claim of your own group works; a group-private claim you cannot read reports not found, and one owned by a group your agent cannot write is refused, with nothing written."
    )]
    pub source_claim_id: String,

    #[schemars(
        description = "UUID of the target claim (the side whose belief is recomputed). Same authority rule as source_claim_id for the edge itself. A PUBLIC target owned by a group your agent cannot write still gets the edge, but its belief is not moved: the response reports belief_wired=false."
    )]
    pub target_claim_id: String,

    #[schemars(
        description = "Epistemic relationship type. One of: supports, corroborates, elaborates, generalizes, specializes, contradicts, refutes; or the structural relations that move no belief: cites, qualifies (a scope caveat: the source bounds the conditions under which the target applies; moves no belief), SAME_MEANING_AS (an identity assertion: the two claims say the same thing and both stay current; moves no belief), in that exact upper-case spelling (it replaces EQUIVALENT_TO, which is refused for new edges; existing EQUIVALENT_TO edges still read as this link; for evidence of equivalence, which feeds an evidential_support belief-propagation factor, write the lower-case equivalent_to over POST /api/v1/edges), and shifted_to (temporal succession: the target's value replaced the source's; moves no belief, and recall ranks the source below the target; a pair carries at most one, so the reversal is refused). Use qualifies, not contradicts, for a caveat that limits where the target holds without saying it is false. (supersedes is intentionally NOT accepted — use supersede_claim.)"
    )]
    pub relationship: String,

    #[schemars(
        with = "Option<std::collections::BTreeMap<String, serde_json::Value>>",
        description = "Optional JSON object attached to the edge. Keys reserved for a supersession act or the document ingest (for example dedup, supersede_act, ingest_written) are refused, and nothing is written."
    )]
    #[serde(default)]
    pub properties: Option<serde_json::Value>,
}

/// Belief interval echoed back in [`LinkEpistemicResponse`] so the caller can
/// observe the target claim's combined belief after the wire.
#[derive(Debug, Serialize)]
pub struct LinkEpistemicBelief {
    pub belief: f64,
    pub plausibility: f64,
    pub pignistic_prob: f64,
}

/// Response for the `link_epistemic` MCP tool.
///
/// `was_created=true` means a new edge row was inserted; `false` means an edge
/// with the same `(source, target, relationship)` — or, for a symmetric
/// relationship, the same unordered pair — already existed (idempotent re-hit).
/// Belief wiring is attempted on EVERY call, re-hits included. `belief_wired` is
/// `true` only when THIS call materialized the edge's BBA and recomputed the
/// target (engine outcome `Wired`), which a re-hit can do when the edge had no
/// BBA yet and its source has since gained belief. It is `false` when no belief
/// moved: the edge was already wired, the source has no belief interval, the
/// transfer was vacuous, the relationship is structural, or the wire was
/// refused or failed (e.g. a target owned by a group the calling agent cannot
/// write) — the edge row stays either way. `target_belief` is a best-effort read of the
/// target's cached DS columns after the recompute (`None` if the target carries
/// no belief yet or the read failed).
#[derive(Debug, Serialize)]
pub struct LinkEpistemicResponse {
    pub edge_id: String,
    pub was_created: bool,
    /// Whether this server's writing session owns the returned edge (see
    /// `LinkHierarchicalResponse::owned_by_caller`).
    pub owned_by_caller: bool,
    pub relationship: String,
    pub belief_wired: bool,
    /// Why `belief_wired` is false (backlog 0a996437); omitted when it is
    /// true. One of `source_has_no_belief`, `structural_relationship`,
    /// `vacuous_source_mass`, `already_wired` or `refused_or_failed` (the
    /// wiring was refused, e.g. a target this caller cannot write, or failed);
    /// `edge_retracted` and `source_author_unresolved` are defensive values
    /// seen only under a concurrent retraction or removal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub belief_wired_reason: Option<&'static str>,
    /// The claim `target_belief` describes, and the one the belief wire
    /// recomputed.
    ///
    /// Normally equals the request's `target_claim_id`. It is the request's
    /// `source_claim_id` in exactly one case: a SYMMETRIC relationship
    /// (`contradicts` / `corroborates`) that deduped against an edge already
    /// stored in the opposite direction. Those two orderings are one fact, so
    /// only one row exists, and both the wire and this readback follow the
    /// row's recorded orientation rather than the caller's argument order.
    /// Always echoed so a caller never has to infer which claim the interval
    /// belongs to.
    pub belief_target_claim_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_belief: Option<LinkEpistemicBelief>,
    /// Present only under `EPIGRAPH_CONTRADICT_COMPOUND_GUARD=warn` (the
    /// default) for a `contradicts` / `refutes` edge whose target text screens
    /// compound and that has no decomposition (backlog b4c2fc2f): `{conjuncts,
    /// hint}`. The edge was written exactly as without it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partial_contradiction_risk:
        Option<epigraph_engine::contradiction_guard::PartialContradictionRisk>,
}

/// One edge of a `batch_link_epistemic` call: exactly a `link_epistemic`
/// request (see [`LinkEpistemicParams`]).
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct BatchLinkEpistemicEdge {
    #[schemars(description = "UUID of the source claim, as link_epistemic's source_claim_id.")]
    pub source_claim_id: String,

    #[schemars(description = "UUID of the target claim, as link_epistemic's target_claim_id.")]
    pub target_claim_id: String,

    #[schemars(
        description = "The relationship, exactly as link_epistemic accepts it (same list, same spellings)."
    )]
    pub relationship: String,

    #[schemars(
        with = "Option<std::collections::BTreeMap<String, serde_json::Value>>",
        description = "Optional JSON object attached to the edge, as link_epistemic's properties (reserved keys are refused)."
    )]
    #[serde(default)]
    pub properties: Option<serde_json::Value>,
}

/// How `batch_link_epistemic` treats a row it cannot write.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BatchLinkMode {
    /// Write every valid row, each in its own savepoint; report the others.
    #[default]
    PerEdge,
    /// Write nothing unless every row is valid and every write succeeds.
    AllOrNothing,
}

impl BatchLinkMode {
    /// The wire spelling, echoed in the response.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PerEdge => "per_edge",
            Self::AllOrNothing => "all_or_nothing",
        }
    }
}

/// Parameters for the `batch_link_epistemic` MCP tool (backlog 2ab4d695).
#[derive(Debug, Deserialize, JsonSchema)]
pub struct BatchLinkEpistemicParams {
    #[schemars(
        description = "The edges, 1 to 1000, each {source_claim_id, target_claim_id, relationship, properties?} exactly as link_epistemic takes them, written in input order on one transaction. Before any write every row is checked; a row is rejected, with link_epistemic's text for the same request, for a missing or unreadable claim, an invalid relationship or spelling, a self-loop, a reserved property key, a refused compound contradiction target, a repeat of an earlier row (contradicts / corroborates in both directions is one edge) or a shifted_to pair in both directions. The response is {mode, dry_run, committed, totals {requested, created, existing, rejected, failed, belief_wired, refolds}, results (one per edge in input order: status created / existing / rejected / failed, and link_epistemic's edge_id, owned_by_caller, belief_wired, belief_wired_reason, belief_target_claim_id, partial_contradiction_risk, or error), targets (each recomputed claim's belief after the batch)}. Each touched target's belief is recomputed once, after its last edge (earlier only when a later edge reads it as its source), so the result equals the same link_epistemic calls made one by one."
    )]
    pub edges: Vec<BatchLinkEpistemicEdge>,

    #[schemars(
        description = "per_edge (default): write every valid row, each in its own savepoint, and report the others (a write the database refuses is status failed, rolled back alone). all_or_nothing: write nothing unless every row is valid and every write succeeds; otherwise the call is refused with data.rejected (the invalid rows) or data.failed_index (the write that failed)."
    )]
    #[serde(default)]
    pub mode: Option<BatchLinkMode>,

    #[schemars(
        description = "true: validate and run the whole batch, report what it would do, then roll it back so nothing is written. Default false."
    )]
    #[serde(default)]
    pub dry_run: Option<bool>,
}

/// One row of a [`BatchLinkEpistemicResponse`], in input order.
#[derive(Debug, Serialize)]
pub struct BatchLinkEpistemicRow {
    pub index: usize,
    /// `created`, `existing` (an idempotent re-hit), `rejected` (refused by
    /// validation, nothing attempted) or `failed` (the write was refused and
    /// rolled back to the row's savepoint).
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub edge_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relationship: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owned_by_caller: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub belief_wired: Option<bool>,
    /// As `link_epistemic`'s `belief_wired_reason`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub belief_wired_reason: Option<&'static str>,
    /// As `link_epistemic`'s: the claim the wire recomputed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub belief_target_claim_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partial_contradiction_risk:
        Option<epigraph_engine::contradiction_guard::PartialContradictionRisk>,
    /// Why the row was rejected or failed: `link_epistemic`'s own text for
    /// the same request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The refusal's structured data, when it has one (the compound
    /// contradiction guard's).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_data: Option<serde_json::Value>,
}

/// The counts of a [`BatchLinkEpistemicResponse`].
#[derive(Debug, Default, Serialize)]
pub struct BatchLinkEpistemicTotals {
    pub requested: usize,
    pub created: usize,
    pub existing: usize,
    pub rejected: usize,
    pub failed: usize,
    pub belief_wired: usize,
    /// Belief recomputes run: one per touched target, plus one for a target
    /// a later row reads as its source.
    pub refolds: usize,
}

/// A target whose belief the batch wired, after the batch.
#[derive(Debug, Serialize)]
pub struct BatchLinkEpistemicTarget {
    pub claim_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub belief: Option<LinkEpistemicBelief>,
    /// The end-of-batch recompute of this target failed (`per_edge` only):
    /// its rows' mass functions are stored, but `belief` is the cache from
    /// before the batch until the next recompute of the claim.
    pub refold_failed: bool,
}

/// Response for the `batch_link_epistemic` MCP tool.
#[derive(Debug, Serialize)]
pub struct BatchLinkEpistemicResponse {
    pub mode: &'static str,
    pub dry_run: bool,
    /// Whether the batch's writes were committed: false on a dry run.
    pub committed: bool,
    pub totals: BatchLinkEpistemicTotals,
    pub results: Vec<BatchLinkEpistemicRow>,
    /// Every claim a written row's belief wire touched, with its cached
    /// belief after the batch, in first-touched order.
    pub targets: Vec<BatchLinkEpistemicTarget>,
}

#[derive(Debug, Serialize)]
pub struct IngestDocumentResponse {
    pub paper_id: String,
    pub paper_title: String,
    pub doi: String,
    /// `true` when `doi` is a `urn:epigraph:doc:*` key synthesized because the
    /// document carries no DOI — it is this document's identity, not a real DOI
    /// (issue #356). Poll and label with it exactly as returned.
    pub synthesized_key: bool,
    /// The document's authors, as resolved (see each one's `attribution`).
    pub authors: Vec<IngestAuthorReport>,
    /// The agent that ingested the document (this call's write identity),
    /// shown apart from the authors: it authors the claim rows, and it is
    /// the `ingested_by` of every `pending_countersign` authorship THIS call
    /// wrote (an earlier ingester's pending authorship keeps its own: see
    /// `authors[].pending_ingested_by`).
    pub ingested_by: String,
    pub claims_ingested: usize,
    /// How many of the claims this call created had their embedding QUEUED, to
    /// be stored after this response, best-effort: 0 when this server has no
    /// embedding provider. Not a count of stored vectors, which this response
    /// cannot know (backlog fdacc14f).
    pub claims_embedding_queued: usize,
    /// DEPRECATED alias of `claims_embedding_queued`, kept for existing
    /// readers. Despite its name it was never a count of stored vectors.
    pub claims_embedded: usize,
    pub claims_skipped_dedup: usize,
    pub relationships_created: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claims_ds_wired: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ds_frame_id: Option<String>,
    /// Atoms this ingest queued for a BBA of their own (the atoms it created,
    /// and those counted in `atom_bbas_backfilled`) that still carry none
    /// after it: 0 when every one was wired. Non-zero when the post-commit DS
    /// half failed for some or all of them; a re-ingest of the same document
    /// by the same agent, into the same scope, wires them. It counts atom BBAs
    /// only: an epistemic edge factor whose source atom had no belief when
    /// the edge was wired is not counted, and a re-ingest does not rewire it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claims_missing_bba: Option<usize>,
    /// Atoms this ingest converged on that carried no BBA of their own,
    /// typically because an earlier ingest's DS half was lost, and that this
    /// ingest queued for one. No ingest gives another agent's atom one. A
    /// private or team ingest gives one only to the agent's non-public atoms
    /// in the ingest's own group, never to a public atom. Such a retry still
    /// reports `already_ingested`.
    pub atom_bbas_backfilled: usize,
    /// Claims this ingest RESOLVED TO (content-addressed convergence onto a row
    /// that already existed) but could not tag with the document's labels (its
    /// `doi:` label and any caller `labels`), because they belong to a group the
    /// ingesting agent cannot write. The paper still `asserts` each of them; only
    /// the labels are missing. Disclosed rather
    /// than swallowed, so a caller counting a paper's claim set by label can
    /// see the gap.
    ///
    /// **Who actually sees it.** This response reaches the operator
    /// `ingest-document` CLI, which calls `do_ingest_document` synchronously,
    /// and the MCP tools `ingest_document` and `ingest_document_inline` in
    /// their default (`wait` omitted or true) mode (`ingest_document_spine`
    /// returns its own response type with the same field). With an explicit
    /// `wait: false` those two tools answer `queued` and run the walk in a
    /// spawned task whose response is dropped — then the count reaches only
    /// the server log (one WARN per unlabelled claim, target
    /// `tenancy.scoped_write`), and a caller that needs the gap must compare
    /// the paper's `asserts` edges against its `doi:` label set itself.
    pub converged_claims_unlabelled: usize,
    /// Claims this ingest RESOLVED TO that another agent authored, which got the
    /// document's `doi:` label but NOT the caller's `labels`: caller vocabulary
    /// (a `resolved`, a `policy:` tag) is never written onto someone else's
    /// claim by an ingest, even one the ingesting agent's group membership lets
    /// it write. Disjoint from `converged_claims_unlabelled` (which counts rows
    /// that got no label at all) and always 0 when the extraction carries no
    /// `labels`. Reaches callers exactly as `converged_claims_unlabelled` does;
    /// a `wait: false` (detached) walk logs one WARN per claim (target
    /// `tenancy.scoped_write`).
    pub converged_claims_caller_labels_withheld: usize,
    pub already_ingested: bool,
    /// Present only for a Tier-1 ingest (the extraction carries
    /// `source_text`) of a paper whose recorded `source_digest` differs from
    /// the BLAKE3 of this ingest's text: the paper keeps the first digest
    /// (set once) and the ingest completed as usual. Absent for a Tier-2
    /// ingest, for a paper this ingest gave its first digest, for one that
    /// already recorded the same digest, and for a chunked ingest
    /// (`source.metadata.chapter_index`), whose text is one chunk of the
    /// document and is not recorded. A `wait: false` walk logs it instead.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_digest_mismatch: Option<SourceDigestMismatch>,
    /// Plan `decomposes_to` edges this ingest did NOT write because the
    /// database refused them (`DCR01`, migration 407): the target is a claim
    /// this ingest converged on that is the ROOT of a tree (no public parent)
    /// in a group the ingesting agent does not write, typically a claim
    /// someone filed on its own that the document repeats. The paper still
    /// `asserts` that claim and records this ingest of it; only the edge
    /// placing it under the document's node is missing, and the claim stays
    /// the root it was. Everything else the document holds was written.
    /// Absent when nothing was refused. A `wait: false` walk logs one WARN
    /// per refused edge (target `tenancy.scoped_write`) instead.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub refused_root_attach: Vec<RefusedRootAttach>,
}

/// One plan `decomposes_to` edge a document ingest skipped because the
/// database refused it as an attach above another group's root claim
/// (`DCR01`; see [`IngestDocumentResponse::refused_root_attach`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RefusedRootAttach {
    /// The document's node the edge would have come from.
    pub source_id: String,
    /// The existing claim it would have attached above.
    pub target_id: String,
}

// `check_already_ingested`'s parameters and answer: defined in the service
// crate with the core both its MCP tool and its HTTP twin run (backlog
// 22c9321e).
pub use epigraph_service::ingest::{CheckAlreadyIngestedParams, CheckAlreadyIngestedResponse};

/// `query_paper`'s answer: the paper, and ONE ingest's own listing of it.
///
/// A paper is shared by its document key across every ingester, and each
/// ingest principal's document ingest writes edges of its own. `authors`,
/// `claims` and `asserted_claim_count` are the listed ingest's
/// (`ingested_by`): that ingest's authors with that ingest's claims, never
/// another ingest's beside them. Every ingest of the paper is in `ingests`;
/// list another by passing its `ingested_by`.
#[derive(Debug, Serialize)]
pub struct PaperResponse {
    pub doi: String,
    pub title: String,
    /// The ingest listed below (an agent id): the one asked for, or the
    /// paper's first ingest. `null` when the paper has no readable ingest.
    pub ingested_by: Option<String>,
    /// The listed ingest's authors.
    pub authors: Vec<AuthorResponse>,
    /// The listed ingest's author list reached its cap.
    pub authors_truncated: bool,
    /// How many claims the paper has in the graph, independent of paging and
    /// of which ingest is listed: the larger of the claims any ingest of the
    /// paper asserts (each once) and the claims labelled `doi:<doi>` (a
    /// node-presence signal for a partially ingested paper, which a claim's
    /// own writer can also set, so not provenance). The duplicate-ingest
    /// gate's number.
    pub claim_count: i64,
    /// The claims the LISTED ingest asserts (its own ingest-written,
    /// in-force `asserts` edges): the set `claims` pages over.
    pub asserted_claim_count: i64,
    /// `claims.len()` — the size of THIS page, not the total.
    pub returned: usize,
    /// Echo of the applied `offset` (after clamping).
    pub offset: i64,
    /// Echo of the applied `limit` (after clamping).
    pub limit: i64,
    /// `true` when this page is full and `offset + returned <
    /// asserted_claim_count`, i.e. another page of this ingest exists.
    pub has_more: bool,
    /// One page of the listed ingest's claims.
    pub claims: Vec<PaperClaimResponse>,
    /// Every ingest of the paper a reader can see, oldest first, at most
    /// ten; the listed one included.
    pub ingests: Vec<PaperIngestSummary>,
    /// More ingests exist than are in `ingests`.
    pub ingests_truncated: bool,
    /// The paper's recorded source digest (migration 377): the digest
    /// commits to the exact UTF-8 `source_text` of the Tier-1 ingest that
    /// set it, the FIRST Tier-1 ingest of this paper row (it is set once per
    /// row, so per scope: a group's private copy of a public paper records
    /// its own; a later ingest of other text into the same row was answered
    /// `source_digest_mismatch` and changed nothing). Lowercase hex of `source_digest_alg`. `null`
    /// when no Tier-1 ingest has recorded one (a Tier-2 paper, a chunked
    /// ingest, a paper ingested before 377) and for an unknown document.
    pub source_digest: Option<String>,
    /// `"blake3"` (plain, unkeyed BLAKE3 over the text's bytes) when
    /// `source_digest` is set, else `null`.
    pub source_digest_alg: Option<&'static str>,
}

/// One claim of one ingest's listing of a paper.
#[derive(Debug, Serialize)]
pub struct PaperClaimResponse {
    #[serde(flatten)]
    pub claim: ClaimResponse,
    /// THIS ingest created the claim: its document's authors are the
    /// claim's primary authors. `false`: the ingest found the claim already
    /// there (it corroborates; the claim's filer or creating ingest stays
    /// primary).
    pub created_claim: bool,
}

/// One ingest of a paper, as `query_paper` names it in `ingests`.
#[derive(Debug, Serialize)]
pub struct PaperIngestSummary {
    /// The ingesting agent; pass it as `ingested_by` to list this ingest.
    pub ingested_by: String,
    /// The claims this ingest asserts.
    pub asserted_claim_count: i64,
    /// When this ingest first wrote to the paper.
    pub first_written_at: String,
}

#[derive(Debug, Serialize)]
pub struct StoreWorkflowResponse {
    /// `workflows.id` (deterministic from canonical_name + generation). A
    /// re-ingest of a row the caller cannot read is refused rather than
    /// answered (backlogs c831df4a, ea93e471).
    pub workflow_id: String,
    pub canonical_name: String,
    pub goal: String,
    pub generation: i32,
    pub step_count: usize,
    pub claims_ingested: usize,
    /// `true` if a workflow with this `(canonical_name, generation)` was
    /// already present and the call short-circuited.
    pub already_ingested: bool,
    /// `true` when nothing was stored because an existing hierarchical
    /// workflow under ANOTHER canonical_name, in the same tenancy this store
    /// would use, has a near-identical goal (backlog 5e54282f);
    /// `workflow_id`, `canonical_name`, `goal` and `generation` then describe
    /// the head of that workflow's lineage. Pass `force_new: true` to mint
    /// anyway.
    pub matched_existing: bool,
    /// The matched workflow's goal similarity (cosine), with `matched_existing`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub similarity: Option<f64>,
    /// What to do instead, with `matched_existing`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct FindWorkflowResult {
    pub workflow_id: String,
    pub goal: String,
    pub steps: Vec<String>,
    pub truth_value: f64,
    pub similarity: f64,
    pub use_count: i64,
    pub success_count: i64,
    pub generation: i64,
    pub parent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub behavioral_affinity: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub behavioral_success_rate: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub behavioral_execution_count: Option<i64>,
    /// Set by the workflow-promotion maintenance pass (`refresh_workflow_promotion`)
    /// from the variant's `properties.promotion.promotable`, serialized flat as
    /// `promotable` plus `promotion_basis`; absent when never evaluated.
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub promotion: Option<PromotionFlag>,
    /// Hierarchical results only (absent for flat workflow claims). `steps` is
    /// the FROZEN plan text: the claims the workflow's `executes` edges named
    /// at ingest. `Some(true)` when at least one of those steps has since been
    /// evolved (`evolve_step`), so its lineage head differs from the frozen
    /// claim; the heads are in [`Self::evolved_steps`]. Absent when the
    /// lineage lookup failed (best-effort).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_evolved_steps: Option<bool>,
    /// The steps whose lineage head is not the frozen claim, indexed the way
    /// `evolve_step` / `report_hierarchical_outcome` index steps. Absent when
    /// nothing evolved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evolved_steps: Option<Vec<EvolvedStep>>,
    /// Hierarchical results only: the highest `generation` that exists for
    /// this workflow's `canonical_name`. Greater than `generation` when a newer
    /// generation of the same lineage exists.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_generation: Option<i64>,
    /// Hierarchical results only (absent for flat workflow claims, and when
    /// the lookup failed): the in-force workflow references touching this
    /// workflow that the caller can read (backlog 41d7b27a), `[]` when none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub references: Option<Vec<WorkflowReference>>,
}

/// The promotion gate's verdict on a workflow variant as discovery shows it.
///
/// `promotable: true` means the gate found the variant statistically better
/// than its parent. It is ADVISORY (backlog 74eedb3a): the executions it
/// counts are outcome reports the callers submitted themselves, so the flag
/// never appears without `promotion_basis` naming that basis
/// ([`epigraph_engine::workflow_promotion::PROMOTION_BASIS`]). One struct, so
/// the two fields cannot be emitted apart.
#[derive(Debug, Serialize)]
pub struct PromotionFlag {
    pub promotable: bool,
    pub promotion_basis: &'static str,
}

impl PromotionFlag {
    #[must_use]
    pub fn new(promotable: bool) -> Self {
        Self {
            promotable,
            promotion_basis: epigraph_engine::workflow_promotion::PROMOTION_BASIS,
        }
    }
}

/// One workflow reference of a hierarchical workflow, as `find_workflow` and
/// `find_workflow_hierarchical` surface it (backlog 41d7b27a).
#[derive(Debug, Serialize)]
pub struct WorkflowReference {
    /// `invokes`, `depends_on`, `related_to` or `alternative_of`.
    pub relationship: String,
    /// `outgoing` (this workflow, or one of its steps, references the other),
    /// `incoming` (the other workflow, or one of its steps, references this
    /// one), or `mutual` for the symmetric `related_to` and `alternative_of`.
    pub direction: String,
    /// The workflow at the other end.
    pub workflow_id: String,
    pub canonical_name: String,
    pub generation: i64,
    pub goal: String,
    /// A step claim's `invokes`: the step claim it is written from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via_step_claim_id: Option<String>,
    /// `invokes` only: the step index it was written with.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at_step: Option<i64>,
    pub edge_id: String,
}

impl From<epigraph_db::WorkflowReferenceRow> for WorkflowReference {
    fn from(r: epigraph_db::WorkflowReferenceRow) -> Self {
        Self {
            relationship: r.relationship,
            direction: r.direction,
            workflow_id: r.other_workflow_id.to_string(),
            canonical_name: r.other_canonical_name,
            generation: i64::from(r.other_generation),
            goal: r.other_goal,
            via_step_claim_id: r.via_step_claim_id.map(|id| id.to_string()),
            at_step: r.at_step,
            edge_id: r.edge_id.to_string(),
        }
    }
}

/// One frozen step of a hierarchical [`FindWorkflowResult`] whose lineage head
/// has moved on: listed when the lineage has more than one head, or its single
/// head is not the frozen claim. A step whose sole head is the frozen claim is
/// not listed, even when that claim is retired (it never evolved).
#[derive(Debug, Serialize)]
pub struct EvolvedStep {
    /// The index `evolve_step` / `report_hierarchical_outcome` take. It counts
    /// the `executes` edges the caller can see, so it is not guaranteed to be
    /// the position of the same step in [`FindWorkflowResult::steps`]; match on
    /// `frozen_claim_id` when that matters.
    pub step_index: usize,
    pub frozen_claim_id: String,
    /// The newest head with `is_current=true`, which is the claim name-mode
    /// `evolve_step` and `update_with_evidence` act on. When no head of the
    /// lineage is current, the newest head, with [`Self::is_current`] false.
    pub head_claim_id: String,
    pub head_content: String,
    /// `false` when every head of the lineage is retired (`is_current=false`
    /// with no `supersedes` edge): the step cannot be evolved or take
    /// evidence by name until it is revived or re-ingested.
    pub is_current: bool,
    /// The lineage has more than one head (concurrent `revises`); the head
    /// shown is the newest, and the caller must reconcile before relying on it.
    pub pending_resolution: bool,
}

#[derive(Debug, Serialize)]
pub struct ReportWorkflowOutcomeResponse {
    pub workflow_id: String,
    pub evidence_id: String,
    pub truth_before: f64,
    /// The workflow claim's `truth_value` after this call. Equal to
    /// `truth_before` when [`Self::truth_written`] is `false`.
    pub truth_after: f64,
    /// Whether this call wrote the workflow claim's `truth_value`. `false` when
    /// the caller reported on a PUBLIC workflow claim it does not own
    /// (migration 114): the outcome evidence and its BBA are the caller's own
    /// rows (owned by the caller's group, public), and the claim ROW stays its
    /// owner's.
    pub truth_written: bool,
    /// Whether the workflow claim's cached Dempster-Shafer columns were written
    /// by this call. See [`UpdateResponse::cache_written`].
    pub cache_written: bool,
    pub total_uses: i64,
    pub success_rate: f64,
    /// Present when [`Self::cache_written`] is `false`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DeprecateWorkflowResponse {
    /// Workflow ids (a flat workflow claim or a hierarchical `workflows` row)
    /// whose state this call changed. An id already deprecated is not listed.
    pub deprecated_ids: Vec<String>,
    /// Thesis, phase and step claims of a hierarchical workflow that this call
    /// retired (`is_current = false`, embeddings nulled).
    pub retired_claim_ids: Vec<String>,
    /// Claims of a deprecated hierarchical workflow that were KEPT because
    /// another live workflow still executes them.
    pub kept_shared_claim_ids: Vec<String>,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct NeighborhoodEdge {
    pub edge_id: String,
    pub source_id: String,
    pub source_type: String,
    pub target_id: String,
    pub target_type: String,
    pub relationship: String,
    /// The end of the edge's validity window (RFC3339), `None` while it is
    /// open. A future `valid_to` is a scheduled retirement.
    pub valid_to: Option<String>,
    /// Whether the edge is out of force: `valid_to` set and not after the
    /// database clock at read time (backlog c7b9d39f). Only
    /// `include_retired: true` returns such an edge.
    pub retired: bool,
}

#[derive(Debug, Serialize)]
pub struct NeighborhoodResponse {
    pub node_id: String,
    /// The node's entity type(s) as recorded on the edges this caller can see
    /// ('claim', 'paper', 'workflow', 'agent', ...). Normally one; empty when
    /// the node has no visible edges.
    pub node_types: Vec<String>,
    pub edge_count: usize,
    pub edges: Vec<NeighborhoodEdge>,
    /// Retired edges that matched the filters but were left out because
    /// `include_retired` was not set. 0 when it was.
    pub retired_omitted: usize,
}

#[derive(Debug, Serialize)]
pub struct TraverseNode {
    pub id: String,
    pub node_type: String,
    pub label: Option<String>,
    /// The node's independently authored `claims.truth_value`, reported
    /// unchanged. `None` for a non-claim node. NOT what `min_truth` gates on.
    pub truth_value: Option<f64>,
    /// The scalar `min_truth` was compared against (backlog `14b98adc`): the
    /// Dempster–Shafer pignistic probability when the node carries a DS cache,
    /// else `truth_value`. `None` for a non-claim node.
    ///
    /// The same value whatever `min_truth` was (backlog `1574d9b4`), and the
    /// one `recall` reports as `belief_score` for the same claim and caller.
    pub belief_score: Option<f64>,
    pub depth: i32,
}

#[derive(Debug, Serialize)]
pub struct TraverseEdge {
    pub source_id: String,
    pub target_id: String,
    pub relationship: String,
}

#[derive(Debug, Serialize)]
pub struct TraverseResponse {
    pub start_id: String,
    pub nodes: Vec<TraverseNode>,
    /// Only edges whose source AND target are in `nodes`.
    pub edges: Vec<TraverseEdge>,
    /// Edges the walk followed (relationship filter already applied) that are
    /// not in `edges` because an endpoint was not returned: the node `limit`
    /// was reached, or `min_truth` dropped it. Always present, 0 when nothing
    /// was left out (backlog cdd8d097).
    pub edges_omitted: usize,
    pub depth_reached: i32,
}

// ── DS Response types ──

#[derive(Debug, Serialize)]
pub struct CreateFrameResponse {
    pub frame_id: String,
    pub name: String,
    pub hypotheses: Vec<String>,
    pub version: i32,
}

#[derive(Debug, Serialize)]
pub struct DsEvidenceResponse {
    pub mass_function_id: String,
    pub claim_id: String,
    pub frame_id: String,
    pub belief: f64,
    pub plausibility: f64,
    pub ignorance: f64,
    pub pignistic_prob: f64,
    pub mass_on_conflict: f64,
    pub mass_on_missing: f64,
    pub bba_count: i64,
    pub method_used: String,
    /// What this call did to the caller's BBA for this (claim, frame,
    /// perspective_id): `inserted` (none existed), `unchanged` (an identical
    /// BBA was already stored, so nothing new was combined) or `replaced` (an
    /// earlier, different BBA was overwritten in place, same id). Backlog
    /// bcbe34b2.
    pub write_outcome: String,
    /// True iff `write_outcome` is `unchanged`: an identical resubmission is
    /// stored once, not combined again.
    pub deduplicated: bool,
    /// Human-readable notes about inputs that were ACCEPTED but do not do what
    /// their name suggests (e.g. a non-default `combination_method` or any
    /// `gamma`, neither of which changes the returned belief). Omitted when
    /// empty. Never a refusal: the evidence was stored.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// The supplied `evidence_type`, when the belief recompute cannot resolve
    /// it to a calibrated weight (not a calibration key or alias, and not in
    /// the frame's own override), so the BBA was combined at the 0.5
    /// unknown-type reliability. A WARNING, not a refusal: the BBA was stored.
    /// A matching sentence is in `warnings`. Omitted when empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unknown_keys: Vec<String>,
    /// The supplied `locality_tag`, when it was stored but is outside the
    /// locality vocabulary (`cross`, `intra`, `intra_self_cite`, `unknown`),
    /// so the fold discounts it only if it begins with `intra`. A WARNING, not
    /// a refusal; a matching sentence is in `warnings`. Kept apart from
    /// `unknown_keys`, which names evidence-type keys only. Omitted when unset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unknown_locality_tag: Option<String>,
    /// Set when the claim is a COMPOUND and the server runs
    /// `EPIGRAPH_COMPOUND_WRITE_GUARD=warn` (backlog 7435772c, SPEC §4.1 W3):
    /// the BBA was stored, but a compound's belief is derived from its atoms,
    /// so it is never folded into the compound's cached belief (the derived
    /// compound view reads its refutation mass, as for every compound row).
    /// `visible_atoms` lists the atoms this caller can see (`{id, content}`, at most 50; `visible_atom_count` is
    /// the full count): write there instead. A matching sentence is in
    /// `warnings`. Under `refuse` the call is refused instead. Omitted for a
    /// claim that is not a compound.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deprecated_compound_target: Option<epigraph_engine::compound_write_guard::CompoundTarget>,
}

#[derive(Debug, Serialize)]
pub struct BeliefResponse {
    pub claim_id: String,
    pub belief: f64,
    pub plausibility: f64,
    pub ignorance: f64,
    pub pignistic_prob: f64,
    pub mass_on_conflict: f64,
    pub mass_on_missing: f64,
    pub source: String,
    /// Belief under the requested `(frame, perspective)` lens. Present only when
    /// a perspective_id was supplied (frame_id required); omitted (not null)
    /// otherwise so a lens-free get_belief is byte-identical to today. The
    /// top-level belief/plausibility/etc remain the global (unlensed) values.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lensed_belief: Option<LensedBelief>,
    /// The claim's belief under the atom-level model, beside the served value
    /// (`EPIGRAPH_COMPOUND_BELIEF=shadow` only; omitted, not null, otherwise,
    /// so a get_belief in the default mode is byte-identical to today). A
    /// compound carries `basis: "derived"`: computed from its visible atoms,
    /// not evidence about the claim. The top-level fields stay the served
    /// values.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shadow: Option<epigraph_engine::belief_view::BeliefView>,
}

#[derive(Debug, Serialize)]
pub struct FrameEntry {
    pub frame_id: String,
    pub name: String,
    pub description: Option<String>,
    pub hypotheses: Vec<String>,
    pub version: i32,
    pub parent_frame_id: Option<String>,
    pub is_refinable: bool,
}

/// `compare_methods`' answer: the engine's comparison, which its REST twin
/// serializes too.
pub use epigraph_engine::rule_comparison::{
    RuleComparison as CompareMethodsResponse, RuleResult as CompareMethodResult,
};

#[derive(Debug, Serialize)]
pub struct ScopedBeliefResponse {
    pub claim_id: String,
    pub scope_type: String,
    pub scope_id: String,
    pub belief: f64,
    pub plausibility: f64,
    pub mass_on_conflict: f64,
    pub mass_on_missing: f64,
    pub pignistic_prob: Option<f64>,
}

#[derive(Debug, Serialize)]
pub struct DivergenceResponse {
    pub claim_id: String,
    pub pignistic_prob: f64,
    pub bayesian_posterior: f64,
    pub kl_divergence: f64,
    pub computed_at: String,
}

// ── Claim mutation ──

#[derive(Debug, Deserialize, JsonSchema)]
pub struct MarkDuplicateParams {
    #[schemars(description = "UUID of the duplicate claim")]
    pub claim_id: String,
    #[schemars(description = "UUID of the canonical claim")]
    pub canonical_id: String,
    #[schemars(description = "Reason for marking duplicate")]
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RetractClaimParams {
    #[schemars(description = "UUID of the claim to retire as retracted (must be current)")]
    pub claim_id: String,
    #[schemars(
        description = "UUID of the CURRENT claim that retracts it (public, or in a group you write)"
    )]
    pub retracted_by: String,
    #[schemars(
        description = "Why the claim is retracted (required; recorded on the retracted_by edge)"
    )]
    pub reason: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UnmarkDuplicateParams {
    #[schemars(description = "UUID of the claim to un-mark (a claim mark_duplicate retired)")]
    pub claim_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SupersedeClaimParams {
    #[schemars(description = "UUID of the claim being superseded")]
    pub claim_id: String,
    #[schemars(description = "Content of the new superseding claim")]
    pub content: String,
    #[schemars(description = "Truth value of the new claim (0.0–1.0)")]
    pub truth_value: f64,
    #[schemars(description = "Why the previous claim is being superseded")]
    pub reason: String,
}

/// `submit_bug_report` (migration 207's intake).
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SubmitBugReportParams {
    #[schemars(description = "One-line summary of the defect; at most 200 characters, not blank.")]
    pub title: String,

    #[schemars(
        description = "What happened and what should have happened; at most 20480 bytes, not \
                       blank."
    )]
    pub description: String,

    #[schemars(description = "Optional: blocker, major or minor.")]
    #[serde(default)]
    pub severity: Option<String>,

    #[schemars(
        description = "Optional: the affected component as a short lower-case slug (letters, \
                       digits and hyphens, at most 48), e.g. mcp, api, ingest."
    )]
    #[serde(default)]
    pub component: Option<String>,

    #[schemars(description = "Optional: steps to reproduce; at most 20480 bytes.")]
    #[serde(default)]
    pub repro: Option<String>,

    #[schemars(
        description = "Optional: supporting text such as a log excerpt or an error message; at \
                       most 51200 bytes. Never paste secrets."
    )]
    #[serde(default)]
    pub evidence: Option<String>,
}

/// `list_my_bug_reports`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListMyBugReportsParams {
    #[schemars(description = "Maximum reports to return, newest first (default 50, at most 200).")]
    #[serde(default)]
    pub limit: Option<i64>,
}

/// `create_team_group` (migration 263).
#[derive(Debug, Deserialize, JsonSchema)]
pub struct CreateTeamGroupParams {
    #[schemars(
        description = "The group's name, 1 to 255 characters (surrounding space trimmed). You may hold only one active team group of a name (case-insensitive); other people's group names do not matter."
    )]
    pub name: String,
    #[schemars(description = "Optional reason, recorded in the group.team_created audit event.")]
    #[serde(default)]
    pub reason: Option<String>,
}

/// `list_my_groups` (migration 263). Takes no arguments.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct ListMyGroupsParams {}

/// `invite_to_group` (migration 263).
#[derive(Debug, Deserialize, JsonSchema)]
pub struct InviteToGroupParams {
    #[schemars(description = "UUID of the team group (you must be a live admin of it).")]
    pub group_id: String,
    #[schemars(
        description = "UUID of the Person to invite: their own agent id, not an agent they operate. The invite does not check that it is a person; only a registered Person can accept."
    )]
    pub agent_id: String,
    #[schemars(
        description = "The role the membership will have if they accept: reader (the default), writer or admin."
    )]
    #[serde(default)]
    pub role: Option<String>,
    #[schemars(
        description = "Optional note shown to the invitee and recorded in the audit event."
    )]
    #[serde(default)]
    pub reason: Option<String>,
}

/// `accept_group_invitation` (migration 263).
#[derive(Debug, Deserialize, JsonSchema)]
pub struct AcceptGroupInvitationParams {
    #[schemars(description = "UUID of an invitation addressed to you (see list_my_groups).")]
    pub invitation_id: String,
}

/// `decline_group_invitation` (migration 263).
#[derive(Debug, Deserialize, JsonSchema)]
pub struct DeclineGroupInvitationParams {
    #[schemars(description = "UUID of an invitation addressed to you (see list_my_groups).")]
    pub invitation_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ResolveBacklogItemParams {
    #[schemars(description = "UUID of the backlog claim being retired")]
    pub original_id: String,

    #[schemars(
        description = "Narrative explaining how the issue was resolved. Will be prefixed with 'Resolves <original_id>: '."
    )]
    pub resolution_content: String,

    #[schemars(
        description = "Methodology for the resolution claim (default: 'expert_elicitation'). Use 'inductive_generalization' if the resolution generalizes from an observed pattern."
    )]
    pub methodology: Option<String>,

    /// The CLOSURE BASIS: the claims whose content justified closing the item.
    ///
    /// Without it a closure records no basis at all, so nothing can even
    /// identify a reopen candidate when later evidence contradicts whatever the
    /// resolution rested on. Each id becomes a
    /// `basis -justifies-> resolution` edge.
    ///
    /// WHAT THIS DOES AND DOES NOT BUY, measured rather than assumed — the
    /// backlog item that requested this asserted the stronger claim, and it is
    /// false on two independent counts today:
    ///   * `sheaf::restriction_kind_with_profile` does not name `"justifies"`,
    ///     so it takes the `_ => RestrictionKind::Neutral` arm;
    ///     `auto_wire_edge_if_epistemic` short-circuits on Neutral, so the edge
    ///     carries no BBA. `invalidate_and_rewire`'s own doc says "Only edges
    ///     that actually carried a BBA become targets", so `retraction_cascade`
    ///     skips it.
    ///   * `semantic_graph_neighbors` hard-codes its relationship set and does
    ///     not include `justifies`, so no existing traversal consumes it.
    ///
    /// What it DOES buy: the basis is recorded durably and is reverse-queryable
    /// — given a retracted basis, a query on `edges.source_id` finds every
    /// closure that rested on it. Making the cascade act on that automatically
    /// is a separate change (it requires giving `justifies` a non-Neutral
    /// restriction kind, which is a belief-semantics decision).
    ///
    /// Optional and defaulted so every existing caller stays wire-compatible.
    #[schemars(
        description = "UUIDs of the claims that justified this resolution (the closure basis). Each becomes a `basis -justifies-> resolution` edge, recording WHY the item was closed so that a later retraction of a basis can be reverse-queried to find the closures resting on it. It does NOT by itself reopen anything: `justifies` carries no belief mass today, so retraction_cascade and recompute_beliefs do not act on it. Must be visible to the caller."
    )]
    #[serde(default)]
    pub basis_claim_ids: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UpdateLabelsParams {
    #[schemars(description = "UUID of the claim to label")]
    pub claim_id: String,
    #[schemars(description = "Labels to add (idempotent)")]
    #[serde(default)]
    pub add: Vec<String>,
    #[schemars(description = "Labels to remove (idempotent)")]
    #[serde(default)]
    pub remove: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PatchClaimParams {
    #[schemars(
        description = "UUID of the claim to patch. Must be a claim you can read (otherwise: not found) and one owned by a group your agent can write (otherwise: refused, nothing written). When you are authenticated (HTTP) you must also own it or hold claims:admin."
    )]
    pub claim_id: String,
    #[schemars(description = "New trace_id (must reference an existing reasoning_traces row)")]
    pub trace_id: Option<String>,
    #[schemars(
        with = "Option<std::collections::BTreeMap<String, serde_json::Value>>",
        description = "JSONB to merge into properties"
    )]
    pub properties: Option<serde_json::Value>,
    #[schemars(description = "Labels to add")]
    #[serde(default)]
    pub add_labels: Vec<String>,
    #[schemars(description = "Labels to remove")]
    #[serde(default)]
    pub remove_labels: Vec<String>,
}

// ── Challenges ──

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ChallengeclaimParams {
    #[schemars(description = "UUID of the claim to challenge")]
    pub claim_id: String,

    #[schemars(
        description = "Challenge type: insufficient_evidence, outdated_evidence, flawed_methodology, contradicting_evidence, factual_error"
    )]
    pub challenge_type: String,

    #[schemars(description = "Detailed explanation of why this claim is being challenged")]
    pub explanation: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListChallengesParams {
    #[schemars(description = "UUID of the claim to list challenges for")]
    pub claim_id: String,
    /// Backlog d8108186: also list the open challenges on the claim's
    /// in-force `decomposes_to` parents, tagged `via_parent`.
    #[schemars(
        description = "Also list the open (pending or under_review) challenges filed on the claim's decomposes_to parents, after its own, each tagged via_parent. Default false."
    )]
    #[serde(default)]
    pub include_parents: Option<bool>,
}

/// `resolve_challenge`'s parameters. There is no resolver field, and an
/// unknown field is refused: the resolver is always the calling principal
/// (operator ruling R-13).
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResolveChallengeParams {
    #[schemars(description = "UUID of the challenge to resolve")]
    pub challenge_id: String,

    #[schemars(
        description = "Resolution status to set: under_review, accepted or rejected. A pending challenge may be accepted or rejected directly, and a settled one re-resolved."
    )]
    pub state: String,

    #[schemars(description = "Optional JSON object recording the resolution (e.g. the reason)")]
    #[serde(default)]
    pub resolution_details: Option<serde_json::Value>,
}

/// `withdraw_challenge`'s parameters. There is no challenger field, and an
/// unknown field is refused: the challenger is always the calling principal.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WithdrawChallengeParams {
    #[schemars(description = "UUID of the challenge to withdraw")]
    pub challenge_id: String,
}

// ── Events ──

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListEventsParams {
    #[schemars(description = "Filter by event type (e.g. 'claim.created', 'claim.challenged')")]
    pub event_type: Option<String>,

    #[schemars(description = "Filter by actor UUID")]
    pub actor_id: Option<String>,

    #[schemars(description = "Maximum number of events to return (default 50)")]
    pub limit: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PublishEventParams {
    #[schemars(description = "Event type (e.g. 'claim.created', 'analysis.completed')")]
    pub event_type: String,

    #[schemars(
        description = "UUID of the actor (agent) triggering this event. Over an authenticated (HTTP) connection it must be your own agent id (omitted, it defaults to you); another agent's id is refused. On stdio it is recorded as given."
    )]
    pub actor_id: Option<String>,

    #[schemars(
        with = "std::collections::BTreeMap<String, serde_json::Value>",
        description = "JSON payload with event details"
    )]
    pub payload: serde_json::Value,
}

// ── Claim visibility (docs/tenancy/claim-visibility-controls.md) ──

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct PublicizeClaimsParams {
    #[schemars(
        description = "UUIDs of team or private claims to make PUBLIC (1 to 500). All or nothing: if any claim is not found, not readable, sealed, or owned by a group you are not a live ADMIN of, nothing changes and the error lists each refused claim. Already-public claims are reported as already_public. A paragraph claim (level 2) that a document ingest created from a paper whose recorded licence does not permit republishing its text (an unset licence does not) is never made public: the whole call is refused with LIC05 and nothing changes. The owner group is unchanged. Unpinned evidence and traces follow the claim, and edges between claims that are now public become public. Give claim_ids or selection, not both."
    )]
    #[serde(default)]
    pub claim_ids: Vec<String>,

    #[schemars(
        description = "Instead of claim_ids: a root claim and the closure to walk from it (by default what it decomposes_to and supports, outgoing, 3 edges deep). Every claim reached that you may publish is published with the root; a claim you may not (another group's, sealed, not yours to publish, superseded) is a boundary: listed with its reason, left untouched, and not walked through. A claim you cannot read is never followed or named. All or nothing, at most 500 claims. A closed-licence paper's paragraph claim reached by the walk is not a boundary: the whole call is refused with LIC05 (see claim_ids)."
    )]
    #[serde(default)]
    pub selection: Option<SelectionParams>,

    #[schemars(
        description = "true: change nothing and return the plan ({claims, boundaries, capped}) the call would carry out and, when it would run, its effects (edges_widened, edges_kept, evidence_moved, evidence_kept), measured by running it and rolling it back. Run it first on a selection."
    )]
    #[serde(default)]
    pub dry_run: Option<bool>,

    #[schemars(
        description = "Why these claims are being published. Required, and recorded in the claim.publicized audit event."
    )]
    pub reason: String,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct ShareClaimsWithTeamParams {
    #[schemars(
        description = "UUIDs of PRIVATE claims (owned by your home group) to move into a team (1 to 500). You must have written each claim, or be an admin of your home group. All or nothing. Visibility stays group-only: the team's members can read them afterwards. Public and team claims are refused; publicize_claims publishes. Give claim_ids or selection, not both."
    )]
    #[serde(default)]
    pub claim_ids: Vec<String>,

    #[schemars(
        description = "Instead of claim_ids: a root claim and the closure to walk from it (by default what it decomposes_to and supports, outgoing, 3 edges deep). Every claim reached that you may share moves with the root; a claim you may not (public, already a team's, written by someone else, sealed, superseded) is a boundary: listed with its reason, left untouched, and not walked through. A claim you cannot read is never followed or named. All or nothing, at most 500 claims."
    )]
    #[serde(default)]
    pub selection: Option<SelectionParams>,

    #[schemars(
        description = "true: change nothing and return the plan ({claims, boundaries, capped}) the call would carry out and, when it would run, its effects (edges_widened, edges_kept, evidence_moved, evidence_kept), measured by running it and rolling it back. Run it first on a selection."
    )]
    #[serde(default)]
    pub dry_run: Option<bool>,

    #[schemars(
        description = "UUID of the team to move the claims into. You need your own live writer or admin membership of it."
    )]
    pub group_id: String,

    #[schemars(
        description = "Why. Required, and recorded in the claim.shared_with_team audit event."
    )]
    pub reason: String,
}

/// `narrow_claims` (migration 396, backlog c83619e4).
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct NarrowClaimsParams {
    #[schemars(
        description = "UUIDs of YOUR OWN claims to narrow (1 to 500): claims you wrote, or an agent you operate wrote. All or nothing."
    )]
    pub claim_ids: Vec<String>,

    #[schemars(
        description = "\"group\": take PUBLIC claims back to their owning group (the inverse of publicize_claims; you must be a live member of that group). \"private\": take TEAM claims back to your home group (the inverse of share_claims_with_team). A public claim goes to \"group\" first."
    )]
    pub to: String,

    #[schemars(description = "Why. Required, and recorded in the claim.narrowed audit event.")]
    pub reason: String,
}

/// The response of `narrow_claims`.
#[derive(Debug, Serialize)]
pub struct NarrowClaimsResponse {
    pub results: Vec<NarrowClaimsItem>,
}

#[derive(Debug, Serialize)]
pub struct NarrowClaimsItem {
    pub claim_id: String,
    /// `narrowed`.
    pub outcome: String,
    /// The readers the act removed.
    pub readers_losing: Option<i64>,
    /// `no_reader_loses` or `undo_window`.
    pub admitted_by: Option<String>,
}

/// A subgraph for `publicize_claims` / `share_claims_with_team` (backlog
/// 02d9e9a1).
#[derive(Debug, Default, Clone, Deserialize, JsonSchema)]
pub struct SelectionParams {
    #[schemars(description = "UUID of the claim to start from.")]
    pub root: String,

    #[schemars(
        description = "Edge types to follow (default [\"decomposes_to\", \"supports\"]). Any of decomposes_to, supports, corroborates, elaborates, specializes, generalizes, refines, section_follows, continues_argument."
    )]
    #[serde(default)]
    pub edge_types: Option<Vec<String>>,

    #[schemars(
        description = "'outgoing' (default: from the root to what it decomposes_to or supports), 'incoming' (to what decomposes into or supports it), or 'both'."
    )]
    #[serde(default)]
    pub direction: Option<String>,

    #[schemars(
        description = "Edges to walk from the root, 0 to 10 (default 3; 0: the root alone)."
    )]
    #[serde(default)]
    pub max_depth: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SetDefaultGroupParams {
    #[schemars(
        description = "UUID of the team claim writes default to when they name no visibility (it must be a team the agent, or its human operator, may write). Omit or pass null (with private unset) to clear the default. With no default, a write goes to the human's default, else the only team, else private."
    )]
    #[serde(default)]
    pub group_id: Option<String>,
    #[schemars(
        description = "true: the default is PRIVATE. A write that names no visibility then lands in the agent's home group (its operator's personal group for an operated agent), ahead of its human's default team and of the only-team fallback. Not together with group_id."
    )]
    #[serde(default)]
    pub private: Option<bool>,
    #[schemars(
        description = "UUID of the agent whose default to set. Omit for your own. Another agent's default may be set only by its live human operator (a live, not retired, operator link)."
    )]
    #[serde(default)]
    pub agent_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SetProfileVisibilityParams {
    #[schemars(
        description = "\"public\": your name is shown to everyone. \"group\": your name is shown only to people who share a team or community with you, and to anyone who can read a claim you, or one of your agents while bound to you, filed. If you, or an agent while bound to you, made a PUBLIC assertion (a claim, a challenge, an assessment of a claim or a document ingest), your name is shown to everyone whatever this setting says; and once you, or such an agent, countersigned an authorship, everyone who can read that paper sees your name. Your id is always shown."
    )]
    pub visibility: String,
}

#[derive(Debug, Serialize)]
pub struct VisibilityActResponse {
    /// Present for a selection or a dry run: whether this was a dry run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dry_run: Option<bool>,
    /// Present for a selection or a dry run: the plan
    /// (`epigraph_engine::visibility_act::VisibilityPlan`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan: Option<serde_json::Value>,
    /// Per-claim outcome: `publicized` / `already_public`, or `shared`. Empty
    /// on a dry run.
    pub results: Vec<VisibilityActItem>,
}

#[derive(Debug, Serialize)]
pub struct VisibilityActItem {
    pub claim_id: String,
    pub outcome: String,
}

// ── Batch / Staging / Stats ──

#[derive(Debug, Deserialize, JsonSchema)]
pub struct BatchSubmitClaimsParams {
    #[schemars(description = "Array of claim objects to submit (max 100)")]
    pub claims: Vec<BatchClaimEntry>,
}

/// One entry of `batch_submit_claims`: every field `submit_claim` accepts
/// (backlog 73657204).
///
/// This used to carry five of `SubmitClaimParams`'s nine fields, and the batch
/// tool hard-coded the other four — `methodology: "inductive_generalization"`
/// (which sets the trust modifier), `source_url: None`, `reasoning: None`,
/// `novelty_threshold: None` — so a batch submission could not say how a claim
/// was derived or where its evidence came from.
///
/// # Why the two structs cannot drift again
///
/// They are kept separate only because two fields are REQUIRED on
/// `submit_claim` and optional here (`methodology`, `confidence`), which a
/// flattened shared struct cannot express. Drift is closed in both directions
/// at compile time by `From<BatchClaimEntry> for SubmitClaimParams`: it
/// destructures this struct exhaustively with no `..` (a field added here is a
/// hard error, E0027, until the pattern binds it, and a bound field that is not
/// passed through is an unused variable, which `-D warnings` refuses) and builds
/// `SubmitClaimParams` with a full struct literal (a field added there and
/// missing here is a missing-field error). The schema-level ratchet
/// `tests/batch_submit_claims_parity.rs` additionally pins that this entry's
/// advertised properties are a superset of `submit_claim`'s.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct BatchClaimEntry {
    #[schemars(description = "The claim content")]
    pub content: String,

    #[schemars(
        description = "How the claim was derived; the same vocabulary as submit_claim's \
                       methodology (direct_observation, instrumental, statistical_analysis, \
                       deductive_logic, inductive_generalization, ...). Optional: when omitted \
                       the entry is submitted as inductive_generalization, which is what every \
                       batch entry used before this field existed. An unknown value refuses \
                       THIS entry only (reported in results/error_details) and writes nothing \
                       for it; the other entries still land."
    )]
    #[serde(default)]
    pub methodology: Option<String>,

    #[schemars(description = "Evidence text. Stored permanently for human audit.")]
    pub evidence_data: String,

    #[schemars(
        description = "Evidence type: empirical, statistical, logical, testimonial, circumstantial. Types the evidence row; it does not weight the belief (the number you supply is wired once as an agent assessment, at the testimonial weight)"
    )]
    pub evidence_type: String,

    #[schemars(description = "Confidence 0.0-1.0 (default 0.5)")]
    pub confidence: Option<f64>,

    #[schemars(
        description = "Source URL, DOI, or reference for the evidence, as in submit_claim. \
                       Optional but strongly recommended."
    )]
    #[serde(default)]
    pub source_url: Option<String>,

    #[schemars(
        description = "Why the evidence supports this claim, as in submit_claim. Stored on the \
                       entry's reasoning trace."
    )]
    #[serde(default)]
    pub reasoning: Option<String>,

    #[schemars(
        description = "Optional labels to attach to the new claim (e.g. ['backlog','bug'])"
    )]
    #[serde(default)]
    pub labels: Vec<String>,

    #[schemars(
        description = "Semantic novelty gate threshold for this entry, exactly as submit_claim's \
                       novelty_threshold (default 0.05; 0.0 always inserts)."
    )]
    #[serde(default)]
    pub novelty_threshold: Option<f64>,

    #[schemars(
        description = "Who may read the claim: \"team\" (the default), \"private\" or \"public\". Omitted: PRIVATE if your own default is private (set_default_group private: true), else your default team (set_default_group) while you may still write it, else your human operator's default (private, or its team on the same condition), else your only team, else PRIVATE with a visibility_note saying why; never public unless you ask for it. \"team\" writes into group_id, or your default team, and needs a live writer or admin membership of that team, yours or your human operator's (a reader membership is refused and nothing is written). \"private\" is readable only by your home group (your personal group, or your operator's). \"public\" is readable by every authenticated agent. The claim's evidence, trace and edges inherit it. If the same content already exists from you with another visibility, the existing claim is returned unchanged and visibility_note says so. publicize_claims (team admins) and share_claims_with_team change it later."
    )]
    #[serde(default)]
    pub visibility: Option<String>,

    #[schemars(
        description = "Team group UUID for visibility \"team\" (naming it implies \"team\" when visibility is omitted). Refused beside \"private\" or \"public\"."
    )]
    #[serde(default)]
    pub group_id: Option<String>,

    #[schemars(
        description = "Structured dataset evidence for this entry, exactly as submit_claim's dataset. An invalid dataset refuses THIS entry only and writes nothing for it."
    )]
    #[serde(default)]
    pub dataset: Option<DatasetEvidenceParams>,
}

/// The methodology a batch entry gets when it names none — the value every
/// batch entry was hard-coded to before [`BatchClaimEntry::methodology`]
/// existed, so an existing caller's submissions are unchanged.
pub const BATCH_DEFAULT_METHODOLOGY: &str = "inductive_generalization";

/// The confidence a batch entry gets when it names none (unchanged).
pub const BATCH_DEFAULT_CONFIDENCE: f64 = 0.5;

impl From<BatchClaimEntry> for SubmitClaimParams {
    fn from(entry: BatchClaimEntry) -> Self {
        // EXHAUSTIVE on both sides, deliberately: no `..` in the pattern and
        // none in the literal. See `BatchClaimEntry`'s doc for why that is the
        // drift guard.
        let BatchClaimEntry {
            content,
            methodology,
            evidence_data,
            evidence_type,
            confidence,
            source_url,
            reasoning,
            labels,
            novelty_threshold,
            visibility,
            group_id,
            dataset,
        } = entry;
        Self {
            content,
            methodology: methodology.unwrap_or_else(|| BATCH_DEFAULT_METHODOLOGY.to_string()),
            evidence_data,
            evidence_type,
            confidence: confidence.unwrap_or(BATCH_DEFAULT_CONFIDENCE),
            source_url,
            reasoning,
            labels,
            novelty_threshold,
            visibility,
            group_id,
            dataset,
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SystemStatsParams {
    #[schemars(description = "Include detailed breakdowns by type (default false)")]
    pub detailed: Option<bool>,
}

// ── Sheaf ──

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CheckSheafConsistencyParams {
    #[schemars(
        description = "Minimum consistency radius to include in results (0.0-1.0, default 0.1). Higher values return only the most inconsistent nodes."
    )]
    pub min_radius: Option<f64>,

    #[schemars(
        description = "Maximum number of sections to return, sorted by inconsistency (default 50, max 200)"
    )]
    pub limit: Option<i64>,

    #[schemars(
        description = "Restriction profile for edge belief transmission: 'scientific' (default) or 'regulatory'. Scientific uses looser factors; regulatory uses stricter transmission."
    )]
    pub profile: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SheafCohomologyParams {
    #[schemars(
        description = "Minimum edge inconsistency to count as an obstruction (default 0.05). Lower values surface more subtle inconsistencies."
    )]
    pub threshold: Option<f64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReconcileSheafParams {
    #[schemars(
        description = "Minimum obstruction inconsistency to process in reconciliation (default 0.15). Only obstructions above this threshold trigger belief-propagation repair."
    )]
    pub min_inconsistency: Option<f64>,

    #[schemars(
        description = "Maximum outer reconciliation iterations (default 3). Each pass re-checks which obstructions remain after the previous BP run."
    )]
    pub max_depth: Option<usize>,

    #[schemars(
        description = "Restriction profile: 'scientific' (default) or 'regulatory'. Determines edge transmission factors used during reconciliation."
    )]
    pub profile: Option<String>,
}

// ── Sheaf Response types ──

#[derive(Debug, Serialize)]
pub struct SheafSectionEntry {
    pub node_id: String,
    pub local_betp: f64,
    /// BetP of the all-neighbour average restricted interval. Display only:
    /// `consistency_radius` is not `|local_betp - expected_betp|` once a
    /// Positive neighbour is present.
    pub expected_betp: f64,
    /// Max of the Positive-group Bel-floor shortfall (the node's Bel below
    /// the strongest supporter's restricted Bel; over-support scores 0) and
    /// `|local_betp - expected|` over the Negative/FrameEvidence group.
    pub consistency_radius: f64,
    /// Neighbour rows that constrain this node. The source side of a
    /// directional positive edge (supports, elaborates, specializes,
    /// generalizes) is not counted, so a pure supporter reports 0.
    pub neighbor_count: usize,
    pub local_belief: f64,
    pub local_plausibility: f64,
    pub open_world_local: f64,
    pub open_world_expected: f64,
    /// Interval twin of `consistency_radius`: the max of the Bel-floor
    /// shortfall and the Hausdorff distance to the Negative/FrameEvidence
    /// group's expected interval.
    pub interval_inconsistency: f64,
    /// `|width_local - width_expected|` against the all-neighbour average.
    pub ignorance_inconsistency: f64,
}

#[derive(Debug, Serialize)]
pub struct CheckSheafConsistencyResponse {
    pub sections: Vec<SheafSectionEntry>,
    pub min_radius_threshold: f64,
    pub max_radius: f64,
}

#[derive(Debug, Serialize)]
pub struct CdstObstructionEntry {
    pub source_id: String,
    pub target_id: String,
    pub relationship: String,
    pub source_betp: f64,
    pub target_betp: f64,
    pub expected_target_betp: f64,
    pub edge_inconsistency: f64,
    pub obstruction_kind: String,
    pub conflict_component: f64,
    pub ignorance_component: f64,
    pub open_world_component: f64,
}

#[derive(Debug, Serialize)]
pub struct SheafCohomologyResponse {
    pub h0: usize,
    pub h1: f64,
    pub h1_normalized: f64,
    pub edge_count: usize,
    pub consistency_threshold: f64,
    pub conflict_h1: f64,
    pub ignorance_h1: f64,
    pub open_world_h1: f64,
    pub belief_conflict_count: usize,
    pub open_world_spread_count: usize,
    pub frame_closure_count: usize,
    pub ignorance_drift_count: usize,
    pub obstructions: Vec<CdstObstructionEntry>,
    pub obstruction_count: usize,
}

#[derive(Debug, Serialize)]
pub struct UpdatedIntervalEntry {
    pub node_id: String,
    pub bel: f64,
    pub pl: f64,
    pub betp: f64,
    pub open_world: f64,
}

#[derive(Debug, Serialize)]
pub struct FrameEvidenceProposalEntry {
    pub target_claim_id: String,
    pub evidence_source_id: String,
    pub proposed_reduction: f64,
    pub confidence: f64,
    pub scope_description: String,
}

#[derive(Debug, Serialize)]
pub struct OversizedClusterEntry {
    pub node_count: usize,
    pub obstruction_count: usize,
    pub max_inconsistency: f64,
}

#[derive(Debug, Serialize)]
pub struct ReconcileSheafResponse {
    pub clusters_processed: usize,
    pub converged: bool,
    pub total_iterations: usize,
    pub updated_count: usize,
    pub updated_intervals: Vec<UpdatedIntervalEntry>,
    pub frame_evidence_proposals: Vec<FrameEvidenceProposalEntry>,
    pub oversized_clusters: Vec<OversizedClusterEntry>,
    pub min_inconsistency: f64,
    pub max_depth: usize,
}

// ── Perspectives ──

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CreatePerspectiveParams {
    #[schemars(
        description = "Name for the perspective (e.g. 'climate_skeptic' or 'bayesian_analyst')"
    )]
    pub name: String,

    #[schemars(description = "Description of what this perspective represents")]
    pub description: Option<String>,

    #[schemars(
        description = "UUID of the agent who owns this perspective (defaults to the calling agent: your own OAuth agent over HTTP, where a caller with no authenticated principal cannot write; this server's own agent on stdio). Over HTTP it must be your own agent id; another agent's id is refused."
    )]
    pub owner_agent_id: Option<String>,

    #[schemars(
        description = "Perspective type: analytical, ideological, disciplinary, cultural (default: analytical)"
    )]
    pub perspective_type: Option<String>,

    #[schemars(description = "Frame UUIDs this perspective is associated with")]
    #[serde(default, deserialize_with = "deserialize_opt_string_array")]
    pub frame_ids: Option<Vec<String>>,

    #[schemars(
        description = "How the perspective was extracted: ai_generated, manual, survey (default: ai_generated)"
    )]
    pub extraction_method: Option<String>,

    #[schemars(description = "Confidence calibration 0.0-1.0 (default 0.5)")]
    pub confidence_calibration: Option<f64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SetSourceReliabilityParams {
    #[schemars(description = "UUID of the perspective whose source-reliability lens to set")]
    pub perspective_id: String,

    #[schemars(
        description = "Map of evidence-type tag -> reliability alpha in [0,1] (e.g. {\"empirical\":0.95,\"testimonial\":0.3}). This is the frame-function lens read by scoped_belief. It is looked up with each BBA's evidence_type LOWERCASED and strict-key, so keys must be lowercase evidence-type vocabulary (calibration.toml [evidence_type_weights] keys or [evidence_type_aliases]). Any other key is still stored but is reported back in unknown_keys and warnings, because it matches no BBA the ingest and edge paths write. An empty map clears the override."
    )]
    pub source_reliability: std::collections::HashMap<String, f64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListPerspectivesParams {
    #[schemars(description = "Maximum number of perspectives to return (default 20)")]
    pub limit: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetPerspectiveParams {
    #[schemars(description = "UUID of the perspective to retrieve")]
    pub perspective_id: String,
}

// ── Ownership ──

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AssignOwnershipParams {
    #[schemars(description = "UUID of the node to assign ownership for")]
    pub node_id: String,

    #[schemars(
        description = "Type of node: claim, agent, evidence, perspective, community, context, frame (default: claim)"
    )]
    pub node_type: Option<String>,

    #[schemars(description = "Partition type: public, community, private (default: public)")]
    pub partition_type: Option<String>,

    #[schemars(description = "UUID of the agent who owns this node (defaults to current agent)")]
    pub owner_id: Option<String>,

    #[schemars(description = "For community partitions: community UUID that gates read access")]
    pub community_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetOwnershipParams {
    #[schemars(description = "UUID of the node to get ownership info for")]
    pub node_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UpdatePartitionParams {
    #[schemars(description = "UUID of the node to update")]
    pub node_id: String,

    #[schemars(description = "New partition type: public, community, private")]
    pub partition_type: String,
}

// ── RDF Triple Layer ──

#[derive(Debug, Deserialize, JsonSchema)]
pub struct QueryTriplesParams {
    #[schemars(
        description = "Subject entity name (optional; omit to match any subject). Requires subject_type. A name that matches no entity returns no triples and is listed in `unresolved`."
    )]
    pub subject: Option<String>,
    #[schemars(
        description = "Subject entity type_top: Material, Molecule, Method, etc. Required when subject is given; there is no default."
    )]
    pub subject_type: Option<String>,
    #[schemars(description = "Predicate pattern — matches via trigram similarity (optional)")]
    pub predicate: Option<String>,
    #[schemars(
        description = "Object entity name (optional; omit to match any object). Requires object_type. A name that matches no entity returns no triples and is listed in `unresolved`."
    )]
    pub object: Option<String>,
    #[schemars(
        description = "Object entity type_top. Required when object is given; there is no default."
    )]
    pub object_type: Option<String>,
    #[schemars(
        description = "Minimum triple confidence threshold, 0.0–1.0 (default 0.0 — no filtering)"
    )]
    pub min_confidence: Option<f64>,
    #[schemars(description = "Maximum results (default 20)")]
    pub limit: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct EntityNeighborhoodParams {
    #[schemars(description = "Entity name or UUID — returns all triples involving this entity")]
    pub entity: String,
    #[schemars(description = "Entity type hint for name resolution (optional, default Material)")]
    pub entity_type: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SearchTriplesParams {
    #[schemars(
        description = "Natural language query — searches triples via entity matching + embedding fallback"
    )]
    pub query: String,
    #[schemars(description = "Maximum results (default 20)")]
    pub limit: Option<i64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Backlog 86516894: defaults fill in, the range edges are accepted, and
    /// everything outside them (NaN and infinities included) is refused.
    #[test]
    fn validate_recency_fills_defaults_and_refuses_out_of_range() {
        assert_eq!(validate_recency(None, None), Ok((0.0, 365.0)));
        assert_eq!(validate_recency(Some(1.0), Some(0.5)), Ok((1.0, 0.5)));
        assert_eq!(validate_recency(Some(0.0), None), Ok((0.0, 365.0)));
        for (w, h) in [
            (Some(-0.01), None),
            (Some(1.01), None),
            (Some(f64::NAN), None),
            (Some(f64::INFINITY), None),
            (None, Some(0.0)),
            (None, Some(-1.0)),
            (None, Some(f64::NAN)),
            (None, Some(f64::INFINITY)),
        ] {
            assert!(validate_recency(w, h).is_err(), "{w:?} {h:?}");
        }
    }

    /// The decay: one at age zero, `1 - w/2` at one half-life, `1 - w` in the
    /// limit, exactly one at every age when `w = 0`, and never above one.
    #[test]
    fn recency_factor_decays_by_half_life_and_is_flat_at_zero_weight() {
        let close = |a: f64, b: f64| (a - b).abs() < 1e-12;
        assert!(close(recency_factor(1.0, 365.0, 0.0), 1.0));
        assert!(close(recency_factor(1.0, 365.0, 365.0), 0.5));
        assert!(close(recency_factor(0.5, 365.0, 730.0), 0.625));
        assert!(close(recency_factor(0.4, 10.0, 1e9), 0.6));
        for age in [0.0, 1.0, 365.0, 1e6] {
            assert_eq!(recency_factor(0.0, 365.0, age), 1.0);
        }
        assert!(
            close(recency_factor(1.0, 365.0, -30.0), 1.0),
            "a future row is not lifted"
        );
    }

    #[test]
    fn memorize_tags_accepts_array() {
        let p: MemorizeParams =
            serde_json::from_str(r#"{"content":"x","tags":["a","b"]}"#).unwrap();
        assert_eq!(p.tags.as_deref(), Some(["a".into(), "b".into()].as_slice()));
    }

    #[test]
    fn memorize_tags_accepts_double_encoded_string() {
        // Some MCP clients double-encode array params alongside string params.
        let p: MemorizeParams =
            serde_json::from_str(r#"{"content":"x","tags":"[\"a\",\"b\"]"}"#).unwrap();
        assert_eq!(p.tags.as_deref(), Some(["a".into(), "b".into()].as_slice()));
    }

    #[test]
    fn memorize_tags_accepts_null() {
        let p: MemorizeParams = serde_json::from_str(r#"{"content":"x","tags":null}"#).unwrap();
        assert!(p.tags.is_none());
    }

    #[test]
    fn memorize_tags_accepts_missing() {
        let p: MemorizeParams = serde_json::from_str(r#"{"content":"x"}"#).unwrap();
        assert!(p.tags.is_none());
    }

    #[test]
    fn memorize_tags_empty_string_is_none() {
        let p: MemorizeParams = serde_json::from_str(r#"{"content":"x","tags":""}"#).unwrap();
        assert!(p.tags.is_none());
    }

    #[test]
    fn memorize_tags_invalid_string_errors() {
        let r: Result<MemorizeParams, _> =
            serde_json::from_str(r#"{"content":"x","tags":"not-json"}"#);
        assert!(r.is_err());
    }

    #[test]
    fn structure_source_params_accepts_stringified_source() {
        // Simulate a client that double-encodes the `source` object as a JSON string.
        let raw = serde_json::json!({
            "text": "hello world",
            "format": "plaintext",
            "source": "{\"title\":\"On the Stability of DNA Origami\",\"doi\":\"10.1002/anie.201802890\",\"source_type\":\"Paper\",\"authors\":[{\"name\":\"Kielar, C.\"}],\"journal\":\"Angew. Chem.\",\"year\":2018,\"metadata\":{\"pmid\":\"29799663\"}}"
        });
        let params: StructureSourceParams =
            serde_json::from_value(raw).expect("should deserialize");
        assert_eq!(params.source.title, "On the Stability of DNA Origami");
        assert_eq!(params.source.doi.as_deref(), Some("10.1002/anie.201802890"));
    }

    #[test]
    fn structure_source_params_accepts_object_source() {
        // Normal path: `source` arrives as a proper JSON object.
        let raw = serde_json::json!({
            "text": "hello world",
            "format": "plaintext",
            "source": {
                "title": "On the Stability of DNA Origami",
                "doi": "10.1002/anie.201802890"
            }
        });
        let params: StructureSourceParams =
            serde_json::from_value(raw).expect("should deserialize");
        assert_eq!(params.source.title, "On the Stability of DNA Origami");
    }

    #[test]
    fn ingest_document_inline_accepts_stringified_extraction() {
        let inner = serde_json::json!({
            "source": {"title": "Kielar 2018", "doi": "10.1002/anie.201802890"},
            "sections": []
        });
        let raw = serde_json::json!({ "extraction": inner.to_string() });
        let params: IngestDocumentInlineParams =
            serde_json::from_value(raw).expect("should deserialize");
        assert_eq!(params.extraction.source.title, "Kielar 2018");
    }

    #[test]
    fn ingest_document_inline_accepts_object_extraction() {
        let raw = serde_json::json!({
            "extraction": {
                "source": {"title": "Kielar 2018", "doi": "10.1002/anie.201802890"},
                "sections": []
            }
        });
        let params: IngestDocumentInlineParams =
            serde_json::from_value(raw).expect("should deserialize");
        assert_eq!(params.extraction.source.title, "Kielar 2018");
    }

    #[test]
    fn ingest_workflow_accepts_stringified_extraction() {
        let inner = serde_json::json!({
            "source": {"canonical_name": "test-workflow", "goal": "do stuff"},
            "phases": []
        });
        let raw = serde_json::json!({ "extraction": inner.to_string() });
        let params: IngestWorkflowParams = serde_json::from_value(raw).expect("should deserialize");
        assert_eq!(params.extraction.source.canonical_name, "test-workflow");
    }
}

// ── Cross-source matching (T19) ──

#[derive(Debug, Deserialize, JsonSchema)]
pub struct FindCrossSourceMatchesParams {
    #[schemars(description = "Claim UUID to look up existing cross-source matches for")]
    pub claim_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListMatchCandidatesParams {
    #[schemars(description = "Optional status filter: pending | promoted | rejected | stale")]
    pub status: Option<String>,
    #[schemars(description = "Maximum candidates to return (default 50, max 500)")]
    pub limit: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DecideMatchCandidateParams {
    #[schemars(description = "Match-candidate UUID to decide on")]
    pub candidate_id: String,
    #[schemars(
        description = "Decision: 'promote' (records the edge the row's verifier_verdict calls for — corroborates for same/paraphrase/overlapping, contradicts for contradicts; refused for distinct) or 'reject'. To undo a promotion use the separate `retire_match_candidate` tool — it requires claims:admin because it withdraws another principal's assertion."
    )]
    pub verdict: String,
}

/// Params for `retire_match_candidate`.
///
/// Deliberately a SEPARATE tool from `decide_match_candidate` rather than a third
/// verdict on it. `SCOPE_MAP` is one scope per tool, and retirement is a different
/// class of act from promote/reject: those are additive (`claims:write`, the scope
/// that files a challenge), whereas retirement withdraws an assertion another
/// principal (the matcher) made, never the caller's own, which is administrative
/// (`claims:admin`). Supersession is no longer the analogy: since batch OA1 it is
/// the caller's act on a claim it writes, at `claims:write`. Folding it back into
/// `decide_match_candidate` would force one of the two to hold the wrong scope.
/// `sudo` (elevation plan EL-11): why the caller asks to elevate. Shown on
/// the ceremony page and kept on the ticket, the session and their audit
/// rows.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SudoParams {
    #[schemars(
        description = "Why you need to elevate (shown on the confirmation page and kept in the audit trail; at most 500 characters)"
    )]
    pub reason: String,
}

/// `propose_admin_act` (elevation plan EL-12b): an administrative act an
/// ELEVATED caller asks its own passkey to confirm.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProposeAdminActParams {
    #[schemars(
        description = "The act: role.grant, role.end, claim.custodial_supersede or passkey.register"
    )]
    pub kind: String,
    #[schemars(
        description = "The act's arguments, exactly the kind's keys. role.grant: role, holder (uuid), valid_from (time or null: from the execution), valid_to (time or null: open-ended), reason. role.end: assignment (uuid), reason. claim.custodial_supersede: claim (uuid), content_sha256 (64 hex), truth (decimal string, six places), reason, allow_owned (bool). passkey.register: person (your own uuid), label (or null), reason"
    )]
    pub args: serde_json::Map<String, serde_json::Value>,
    #[schemars(
        description = "Why you propose it (shown on the confirmation page and kept in the audit trail; at most 500 characters)"
    )]
    pub reason: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RetireMatchCandidateParams {
    #[schemars(description = "Match-candidate UUID to retire")]
    pub candidate_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RecomputeBeliefsParams {
    #[schemars(
        description = "Explicit claim UUIDs to recompute. Highest-priority target selector — when present and non-empty, `labels` and the bulk enumeration are ignored."
    )]
    #[serde(default)]
    pub claim_ids: Option<Vec<String>>,

    #[schemars(
        description = "Recompute every current claim carrying ALL of these labels (e.g. a paper's claim set — ingest_document/ingest_document_inline tag every claim they write with `doi:<doi>`, so pass that to recompute just one paper). Used only when `claim_ids` is absent/empty."
    )]
    #[serde(default)]
    pub labels: Option<Vec<String>>,

    #[schemars(
        description = "Cap on the number of claims processed (default 500, max 2000). For the bulk path (no claim_ids/labels) this bounds the DISTINCT-claim enumeration and the response reports `truncated=true` when more remain — page with repeated calls or use the `epigraph-recompute-belief` CLI for full-DB rebuilds."
    )]
    pub limit: Option<i64>,

    #[schemars(
        description = "Offset into the bulk DISTINCT-claim enumeration for pagination (default 0). Ignored when `claim_ids` or `labels` is given."
    )]
    #[serde(default)]
    pub offset: Option<i64>,
}

// ── Label-family dedup (plan / apply / probe) ──

/// One would-be claim a writer asks `probe_label_dedup` about.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct LabelDedupCandidateParam {
    #[schemars(description = "Caller-chosen key, echoed back with the verdict")]
    pub key: String,
    #[schemars(description = "The content the writer is about to file")]
    pub content: String,
    #[schemars(description = "The labels the writer is about to file it with")]
    #[serde(default)]
    pub labels: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct PlanLabelDedupParams {
    #[schemars(
        description = "STDIO ONLY. Path of the dedup profile file: absolute under, or relative to, the profile root this server was started with (EPIGRAPH_MCP_PROFILE_ROOT). Refused over HTTP, when no root is set, outside the root, through a symlink, or when it is not a regular file. Exactly one of profile_path / profile_json / profile_claim_id."
    )]
    pub profile_path: Option<String>,
    #[schemars(
        description = "HTTP ONLY. The dedup profile as inline JSON text (schema label-dedup-profile/v2). Refused on stdio. Exactly one of profile_path / profile_json / profile_claim_id."
    )]
    pub profile_json: Option<String>,
    #[schemars(
        description = "Id of a claim whose content is the dedup profile's exact bytes (a profile stored in the graph). Read as you: a claim you cannot read is PROFILE_NOT_FOUND, like a missing one. Its bytes must hash to profile_hash. Over HTTP always accepted; on stdio only when this server was started with a pin (EPIGRAPH_MCP_PROFILE_PIN), else PROFILE_CLAIM_REFUSED. The plan reports it in profile_source. Exactly one of profile_path / profile_json / profile_claim_id."
    )]
    pub profile_claim_id: Option<String>,
    #[schemars(
        description = "REQUIRED. BLAKE3 (hex) of the exact profile bytes; a profile that hashes differently is refused (PROFILE_HASH_MISMATCH). On stdio it must also equal the pin this server was started with (EPIGRAPH_MCP_PROFILE_PIN) when one is set."
    )]
    pub profile_hash: String,
    #[schemars(description = "Run tag substituted into {run_tag}; must be a valid label")]
    pub run_tag: String,
    #[schemars(
        description = "YYYY-MM-DD. Required by the closeout and lifecycle sections; never defaulted to today"
    )]
    pub as_of: Option<String>,
    #[schemars(
        description = "Sections to plan: any of hygiene, dedup, closeout, lifecycle, signal_dedup. Default [hygiene, dedup]"
    )]
    #[serde(default)]
    pub sections: Vec<String>,
    #[schemars(
        description = "Most claims read per family (default and server cap 5000; a larger value is clamped and the clamp reported). A family larger than this is reported truncated, and apply refuses a truncated plan."
    )]
    pub max_claims: Option<i64>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct ApplyLabelDedupParams {
    #[schemars(description = "As plan_label_dedup (stdio only)")]
    pub profile_path: Option<String>,
    #[schemars(description = "As plan_label_dedup (HTTP only)")]
    pub profile_json: Option<String>,
    #[schemars(description = "As plan_label_dedup")]
    pub profile_claim_id: Option<String>,
    #[schemars(description = "As plan_label_dedup")]
    pub profile_hash: String,
    #[schemars(description = "As plan_label_dedup")]
    pub run_tag: String,
    #[schemars(description = "As plan_label_dedup")]
    pub as_of: Option<String>,
    #[schemars(description = "As plan_label_dedup")]
    #[serde(default)]
    pub sections: Vec<String>,
    #[schemars(description = "As plan_label_dedup")]
    pub max_claims: Option<i64>,
    #[schemars(
        description = "REQUIRED. The plan_hash of the plan you reviewed. Apply re-plans from live state with the same arguments and refuses with PLAN_DRIFT, writing nothing, when the hash differs."
    )]
    pub plan_hash: String,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct ProbeLabelDedupParams {
    #[schemars(description = "As plan_label_dedup (stdio only)")]
    pub profile_path: Option<String>,
    #[schemars(description = "As plan_label_dedup (HTTP only)")]
    pub profile_json: Option<String>,
    #[schemars(description = "As plan_label_dedup")]
    pub profile_claim_id: Option<String>,
    #[schemars(description = "As plan_label_dedup")]
    pub profile_hash: String,
    #[schemars(description = "At most 100 would-be claims to classify")]
    pub candidates: Vec<LabelDedupCandidateParam>,
    #[schemars(
        description = "Also match against closed lifecycle signals (verdict match_only). Default false"
    )]
    #[serde(default)]
    pub include_closed_signals: bool,
    #[schemars(description = "As plan_label_dedup")]
    pub max_claims: Option<i64>,
}

/// One label change an apply committed, as `apply_label_dedup` returned it.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct AppliedLabelChangeParam {
    pub unit: String,
    pub claim_id: String,
    #[serde(default)]
    pub labels_added: Vec<String>,
    #[serde(default)]
    pub labels_removed: Vec<String>,
}

/// One duplicate an apply marked, as `apply_label_dedup` returned it.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct AppliedMarkParam {
    pub unit: String,
    #[schemars(description = "The marked duplicate")]
    pub dup: String,
    #[schemars(description = "The claim it was marked a duplicate of")]
    pub canonical: String,
    #[schemars(description = "The matching tier, as the apply returned it")]
    pub rule: String,
    #[serde(default)]
    pub matched_on: String,
    #[schemars(
        description = "The identity edge the mark wrote; when given, a claim marked again since (a new edge) is not un-marked"
    )]
    #[serde(default)]
    pub identity_edge: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct RevertLabelDedupParams {
    #[schemars(description = "applied_units from the apply_label_dedup response, verbatim")]
    #[serde(default)]
    pub applied_units: Vec<AppliedLabelChangeParam>,
    #[schemars(description = "applied_marks from the apply_label_dedup response, verbatim")]
    #[serde(default)]
    pub applied_marks: Vec<AppliedMarkParam>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct LabelDedupIndexViewParams {
    #[schemars(description = "Canonical claim ids (at most 100)")]
    pub claim_ids: Vec<String>,
    #[schemars(
        description = "Cap on the duplicates read across all canonicals (default and server cap 5000); a read that hits it is reported truncated"
    )]
    pub max_claims: Option<i64>,
    #[schemars(
        description = "Leave out a duplicate whose author has another owner than the canonical's, as the plan does (default true); each one left out is listed in foreign_duplicates_ignored. false returns every duplicate"
    )]
    pub same_owner_only: Option<bool>,
}
