//! The `recall` core (backlog 6c79d2df): retrieval, the theme, lens,
//! partition and diversity post-passes, the workflows leg and the audit write,
//! shared by the MCP `recall` tool and its HTTP twin `POST /api/v1/recall`.
//!
//! The front ends embed the query (or do not: no embedder is a lexical-only
//! recall, never an error), then call [`recall_post_embed`] through their
//! [`RecallHost`]. The answer is the typed [`RecallEnvelope`]; each front end
//! renders it as its transport renders JSON. The parameter type
//! ([`RecallParams`]) is defined here so the tool's advertised schema and the
//! route's request body are one type.

#![allow(clippy::doc_markdown)]

use std::future::Future;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use epigraph_core::ClaimId;
use epigraph_db::{ClaimRepository, HybridHit, StoredSpace, WorkflowRepository};
use epigraph_engine::recall::{ann_page_is_sparse, rrf_merge, theme_leg_on, RecallRoute, ThemeLeg};

use crate::errors::{Fault, ServiceError};
use crate::lens::LensedBelief;

/// Per-leg candidate pool size before RRF fusion in hybrid recall.
pub const HYBRID_CANDIDATE_POOL: i64 = 50;
/// Reciprocal Rank Fusion constant `k` (canonical default 60).
pub const HYBRID_RRF_K: i64 = 60;
/// Dense-similarity floor (`1 - cosine distance`) above which a hybrid recall
/// candidate counts toward `recall`'s `n_total_candidates` (backlog 8c511f13).
/// Lexical candidates always count. 0.40 is the floor the backlog item proposed
/// as a sensible minimum relevance; it only shapes the reported count, never
/// which hits are returned.
pub const RECALL_MATCH_MIN_SIMILARITY: f64 = 0.40;

/// What a front end lends the recall core: the viewer-stamped read, the pool
/// the audit row is written through, and somewhere to run that write without
/// awaiting it.
///
/// A trait rather than [`Ctx`](crate::ctx::Ctx) because the HTTP front end has
/// no `Ctx`: each front end answers from what it was built with, and each
/// keeps its own refusal text for a server built without a `ScopedPool`.
pub trait RecallHost: Sync {
    /// One read stamped with `viewer`, for every read of the page. Refuses,
    /// never falls back to the plain pool (see [`crate::ctx::Ctx::read_as`]).
    fn read_as<'a>(
        &'a self,
        viewer: &'a epigraph_db::visibility::Viewer,
        tool: &'static str,
    ) -> impl Future<Output = Result<epigraph_db::ScopedRead<'a>, ServiceError>> + Send;

    /// The pool the audit row is written through, stamped as the request
    /// principal ([`write_recall_audit`]). `None` drops the row.
    fn audit_scoped(&self) -> Option<epigraph_db::ScopedPool>;

    /// Run the audit write detached from the response.
    fn spawn_detached<F>(&self, future: F)
    where
        F: Future<Output = ()> + Send + 'static;
}

impl RecallHost for crate::ctx::Ctx {
    fn read_as<'a>(
        &'a self,
        viewer: &'a epigraph_db::visibility::Viewer,
        tool: &'static str,
    ) -> impl Future<Output = Result<epigraph_db::ScopedRead<'a>, ServiceError>> + Send {
        crate::ctx::Ctx::read_as(self, viewer, tool)
    }

    fn audit_scoped(&self) -> Option<epigraph_db::ScopedPool> {
        self.scoped.clone()
    }

    /// On the context's tracked set, not a bare `tokio::spawn` (backlog
    /// 8a23217d): the stdio entry point drains it before the process exits.
    fn spawn_detached<F>(&self, future: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.background.spawn(future);
    }
}

fn invalid_params(msg: impl Into<String>) -> ServiceError {
    ServiceError::InvalidParams(msg.into())
}

/// A repository or driver error: a server fault whose detail is the log's.
trait IntoFault {
    fn into_fault(self) -> Fault;
}

impl IntoFault for epigraph_db::DbError {
    fn into_fault(self) -> Fault {
        Fault::Db(self)
    }
}

impl IntoFault for sqlx::Error {
    fn into_fault(self) -> Fault {
        Fault::Sqlx(self)
    }
}

#[allow(clippy::needless_pass_by_value)] // the `map_err` shape
fn internal_error<E: IntoFault>(e: E) -> ServiceError {
    ServiceError::Fault(e.into_fault())
}

// ── Parameters ──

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
        description = "Optional. true adds to each hit you can fold lensed_belief with kind \"viewer\": the claim's belief folded on read from every input YOU may read, \
                       including inputs narrower than the claim (an edge co-owned by two of your groups) that the shared belief never folds. \
                       Absent on a compound or a claim with no input you may read. Never stored; ranking and min_truth stay on the shared belief. \
                       Cannot be combined with frame_id or perspective_id."
    )]
    #[serde(default)]
    pub viewer_lens: Option<bool>,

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

    #[schemars(
        description = "Embedding space the dense leg searches, by registered name. Omit for the default, openai-3-small-1536. Another space is searched only when this server has its embedding provider (rejected otherwise, never answered from the default), and it is echoed as `space`. route other than \"similarity\" and include_workflows=true read theme centroids and workflow goal vectors, which only the default space has, so they are rejected with another space."
    )]
    #[serde(default)]
    pub space: Option<String>,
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
pub fn validate_recency(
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
pub fn recency_factor(w: f64, h: f64, age_days: f64) -> f64 {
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

// ── Results ──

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
    /// Per-claim belief under the requested lens: `(frame, perspective)`, or
    /// the caller's own (`viewer_lens`), which a compound or a claim with no
    /// input the caller may read does not have. Present only when a lens was supplied; omitted (not null) otherwise, so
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

    /// Open challenges (`pending`, `under_review`) on this claim that the
    /// caller can read; `list_challenges` returns them (backlog 9bc507f2).
    /// Apart from `dispute_count` on purpose: an open challenge is an
    /// unapproved objection, so it does not set `is_contested`, and no filter,
    /// rank or partition reads it. Omitted when `0` and on workflow hits.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub open_challenge_count: u32,

    /// `candidate` (waiting for review) or `rejected` (migration 417); absent
    /// on a committed row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_state: Option<String>,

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
pub fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

/// `skip_serializing_if` helper — see [`is_zero_u32`].
pub fn is_false(v: &bool) -> bool {
    !*v
}

/// Score at or above which a NON-contested result is reported as `confirmed`
/// by [`EpistemicPartition`] (backlog e7736ff6).
///
/// One parameter, shared by `recall` and `recall_with_context`, so "confirmed"
/// cannot come to mean two different things on the two recall surfaces. It is
/// the served belief profile's `gates.confirmed_score` (built-in default 0.75,
/// overridable in `calibration.toml`'s `[belief_profiles.<name>]`).
pub fn confirmed_score() -> f64 {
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
pub trait RecallGatedSignals {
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
    pub fn from_ranked<I>(items: I) -> Self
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
pub const MAX_DIVERSITY_RADIUS: f64 = 2.0;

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
pub fn validate_diversity_radius(radius: f64) -> Result<f64, String> {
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
pub fn greedy_diversity_keep(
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
pub fn unordered_pair(a: uuid::Uuid, b: uuid::Uuid) -> (uuid::Uuid, uuid::Uuid) {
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
pub fn split_epistemic<T: RecallGatedSignals>(
    items: Vec<T>,
    partition: bool,
) -> (Option<Vec<T>>, Option<EpistemicPartition<T>>) {
    if partition {
        (None, Some(EpistemicPartition::from_ranked(items)))
    } else {
        (Some(items), None)
    }
}

// ── The audit row ──

/// Why a recall audit row has no owner — and therefore must not be written.
///
/// **Every variant is a DROP, and that is the whole point of the type.** It has
/// no shape meaning "write it instance-wide", so the widening is unreachable
/// from a caller that handles the failure sloppily. The earlier spelling —
/// `Result<Option<Uuid>, DbError>` — did have such a shape: `Ok(None)` selected
/// `TenancyDecl::instance_wide()`, and a caller that reached it through an
/// `.ok()` on a fallible identity lookup turned a transient failure into a
/// world-readable row carrying the querying agent's raw query text. The `Err`
/// arm failed closed and the `None` arm failed open; only the type can keep
/// those from drifting apart again.
///
/// A retrieval that is not audited is recoverable from the request log; a
/// disclosure is not.
///
/// Shared by both MCP recall surfaces so the rule has one spelling.
#[derive(Debug)]
pub enum AuditOwnerUnresolved {
    /// The surface produced no principal at all. On the MCP transports this is
    /// a bypass viewer, which `request_viewer` never returns — so it is a
    /// defensive arm, and it drops rather than widening for the same reason the
    /// lookup failure does.
    NoPrincipal,
    /// The process built no `ScopedPool`, so there is no connection on which
    /// the principal's own rows are visible. Reading on the unstamped pool
    /// instead is the defect this helper was rewritten for (#493), so it drops.
    NoScopedPool,
    /// The principal holds no LIVE membership of its personal group: never
    /// provisioned, or revoked. Either way this read path does not provision it
    /// — see [`recall_audit_owner_group`].
    NoLivePersonalGroup,
    /// There IS a principal and the read itself failed.
    Lookup(epigraph_db::DbError),
}

impl std::fmt::Display for AuditOwnerUnresolved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoPrincipal => f.write_str("the call carried no principal"),
            Self::NoScopedPool => {
                f.write_str("the process has no ScopedPool to read the principal's group on")
            }
            Self::NoLivePersonalGroup => f.write_str(
                "the principal holds no live membership of its personal group (never \
                 provisioned, or revoked); a recall does not provision one",
            ),
            Self::Lookup(e) => write!(f, "the principal's personal group could not be read: {e}"),
        }
    }
}

/// The group that will own a recall audit row: **the request principal's**
/// personal group — READ, never minted.
///
/// `principal` is [`Viewer::principal`](epigraph_db::Viewer::principal), not
/// `EpiGraphMcpFull::agent_id`, and the distinction is the security property.
/// `agent_id` resolves the agent for the *signer's public key* — one agent per
/// process — while `get_recall_events` filters with the viewer built from the
/// *per-request* `AuthContext`. On stdio the two are the same value. On the
/// HTTP transport they are not, and owning the row from the process identity
/// would both misattribute it and suppress it from the agent that authored it.
///
/// # Why it no longer calls `personal_group_of_pool` (#493)
///
/// That helper is read-first-then-MINT, and its read ran on the UNSTAMPED pool,
/// where `groups_tenancy` hides every group from an `epigraph_app` connection.
/// So on every recall the read reported "no group", and the mint —
/// `epigraph_ensure_personal_group`, whose migration-077 body is `ON CONFLICT
/// … DO UPDATE SET revoked_at = NULL, role = 'admin'` — revived a revoked
/// principal's personal membership as admin. A recall is a read; it has no
/// standing to change anyone's membership, so it now never provisions at all.
///
/// The read runs on a transaction stamped from the principal's OWN viewer (the
/// `system_agent_write_authority` pattern), where the personal group is visible
/// iff the principal holds a live membership of it. Liveness is then checked a
/// second time against the viewer's group set, which `Viewer::resolve` read
/// through the `epigraph_live_memberships` definer. The second check is what
/// makes the answer independent of the connection's role: on a BYPASSRLS
/// connection the group row reads back whether or not the membership is live,
/// and "visible" alone would own a revoked principal's audit row by the group
/// it was revoked from.
///
/// # Errors
/// [`AuditOwnerUnresolved`] — see that type: every variant means drop the row.
///
/// # Returns the stamped transaction too
///
/// Alongside the group, the open transaction the read ran on, stamped from the
/// principal's own viewer, so that [`write_recall_audit`] inserts the audit row
/// on it (see that function for why the insert cannot run on the pool). A
/// caller that only wants the group drops it, which rolls the read back.
pub async fn recall_audit_owner_group(
    scoped: Option<&epigraph_db::ScopedPool>,
    principal: Option<Uuid>,
) -> Result<(Uuid, epigraph_db::ScopedTx<'_>), AuditOwnerUnresolved> {
    let principal = principal.ok_or(AuditOwnerUnresolved::NoPrincipal)?;
    let scoped = scoped.ok_or(AuditOwnerUnresolved::NoScopedPool)?;
    let viewer = epigraph_db::Viewer::resolve(scoped.inner(), principal)
        .await
        .map_err(AuditOwnerUnresolved::Lookup)?;
    let mut tx = scoped
        .begin_as(&viewer)
        .await
        .map_err(AuditOwnerUnresolved::Lookup)?;
    let group =
        epigraph_db::GroupMembershipRepository::visible_personal_group_conn(&mut tx, principal)
            .await
            .map_err(AuditOwnerUnresolved::Lookup)?;
    match group {
        Some(g) if viewer.group_bind().is_some_and(|live| live.contains(&g)) => Ok((g, tx)),
        _ => Err(AuditOwnerUnresolved::NoLivePersonalGroup),
    }
}

/// Why a recall audit row was not written. Either way the recall is served.
#[derive(Debug)]
pub enum RecallAuditNotWritten {
    /// No owner could be resolved: the row is DROPPED, never widened.
    Unresolved(AuditOwnerUnresolved),
    /// The owner resolved and the insert (or its commit) failed.
    Write(epigraph_db::DbError),
}

/// Write one recall audit row: resolve the owner group AND insert the row on
/// ONE transaction stamped from the request principal's own viewer, then
/// commit. Shared by both MCP recall surfaces.
///
/// # Why on the stamped transaction (batch F review)
///
/// The insert used to run on the UNSTAMPED pool
/// (`RecallEventRepository::log(&pool, …)`), and `recall_events_tenancy`'s
/// WITH CHECK is `epigraph_bypass() OR epigraph_definer_bypass() OR
/// (epigraph_principal_id() IS NOT NULL AND agent_id =
/// epigraph_principal_id())`. As `epigraph_app` that is false on an unstamped
/// connection, so EVERY audit row was refused. The review measured this on the
/// e2e harness, configs A and B: the server log showed "new row violates
/// row-level security policy for table \"recall_events\"", and the
/// `recall_events` count was 0. The owner is already resolved on a
/// transaction stamped with principal = the row's `agent_id`. Writing there
/// satisfies the policy by construction, and the owner decision and the write
/// see one snapshot.
///
/// `build` receives the resolved owner group and returns the event.
pub async fn write_recall_audit(
    scoped: Option<&epigraph_db::ScopedPool>,
    principal: Option<Uuid>,
    build: impl FnOnce(Uuid) -> epigraph_db::NewRecallEvent,
) -> Result<Uuid, RecallAuditNotWritten> {
    let (group, mut tx) = recall_audit_owner_group(scoped, principal)
        .await
        .map_err(RecallAuditNotWritten::Unresolved)?;
    let id = epigraph_db::RecallEventRepository::log(&mut *tx, build(group))
        .await
        .map_err(RecallAuditNotWritten::Write)?;
    tx.commit().await.map_err(RecallAuditNotWritten::Write)?;
    Ok(id)
}

// ── The core ──

/// Parse the optional `agent_id` recall scope filter. A present-but-invalid
/// UUID is an ERROR, never a silently dropped filter — silently ignoring it
/// would widen recall to every agent (a scope bypass) while the caller
/// believes the results are scoped. Blank/whitespace is treated as absent.
fn parse_agent_filter(raw: Option<&str>) -> Result<Option<uuid::Uuid>, String> {
    match raw.map(str::trim) {
        None | Some("") => Ok(None),
        Some(s) => uuid::Uuid::parse_str(s)
            .map(Some)
            .map_err(|e| format!("invalid agent_id {s:?}: {e}")),
    }
}

/// The recall pipeline after the query embedding: the MCP `recall` tool, its
/// `__test_only::recall_with_pgvec` entry point (which skips the embedder:
/// there is no API key in CI) and `POST /api/v1/recall` all run this.
/// `pgvec_opt` is the query embedding as a pgvector literal; `None` (no
/// embedder, or it failed) is a lexical-only claims leg and no workflows leg.
///
/// Recomputes `limit`/`min_truth` from `params` internally so the
/// extraction sites cannot drift.
///
/// # Errors
/// [`ServiceError::InvalidParams`] for a rejected parameter combination,
/// whatever `host.read_as` refuses with, and [`ServiceError::Fault`] for a
/// database failure.
pub async fn recall_post_embed(
    host: &impl RecallHost,
    viewer: &epigraph_db::visibility::Viewer,
    params: RecallParams,
    space: Option<&StoredSpace>,
    pgvec_opt: Option<String>,
) -> Result<RecallEnvelope, ServiceError> {
    let limit = params.limit.unwrap_or(10).clamp(1, 50);
    let min_truth = params.min_truth.unwrap_or(0.3);
    let agent_filter = parse_agent_filter(params.agent_id.as_deref()).map_err(invalid_params)?;
    let offset = params.offset.unwrap_or(0).max(0);
    let tags = params.tags;
    let tags_opt: Option<&[String]> = if tags.is_empty() { None } else { Some(&tags) };

    // Route (backlog a47df8ed). Omitted is `Similarity`, the page this tool
    // served before the parameter existed; the engine's `RecallRoute` has no
    // `Default` precisely so that each surface picks its own.
    let route: RecallRoute = params
        .route
        .map(Into::into)
        .unwrap_or(RecallRoute::Similarity);
    crate::spaces::require_named_space(params.space.as_deref(), space)?;
    crate::spaces::refuse_default_space_only(
        space,
        route != RecallRoute::Similarity,
        "route other than \"similarity\"",
        "theme centroids",
    )?;
    crate::spaces::refuse_default_space_only(
        space,
        params.include_workflows,
        "include_workflows=true",
        "workflow goal vectors",
    )?;
    if route != RecallRoute::Similarity {
        refuse_unscoped_theme_route(
            route,
            &tags,
            agent_filter,
            offset,
            params.theme_id.is_some() || params.theme_label.is_some(),
            params.include_workflows,
        )?;
    }

    // Every read of the page (theme, lens, retrieval, workflows leg, belief,
    // dispute and diversity post-passes) on ONE connection stamped with the
    // caller's viewer, taken after the query embedding: on the plain pool row
    // security admits public rows only, so a member's own group-private
    // claims would never be recalled.
    let mut read = host.read_as(viewer, "recall").await?;

    // Theme scope (backlog c95a2509). Resolved up front, and fails closed on
    // every ambiguity — see `themes::resolve_theme_selector`. Sharing that
    // resolver with `get_theme` is what makes `theme_label` mean the same thing
    // on both tools.
    let theme = crate::themes::resolve_theme_selector(
        &mut read,
        viewer,
        params.theme_id.as_deref(),
        params.theme_label.as_deref(),
    )
    .await?;
    let theme_filter = theme.as_ref().map(|t| t.id);

    // The workflows leg is the fourth candidate-producing surface on this tool,
    // and it is the one a theme filter CANNOT be pushed into: `workflows` rows
    // carry no `theme_id`, so a theme-scoped recall that still ran that leg
    // would hand back unthemed workflow hits inside a result the caller asked
    // to be confined to one theme. Rejecting is chosen over silently skipping
    // the leg because a caller who passed `include_workflows=true` asked for
    // something this combination cannot deliver, and a quietly-dropped option
    // is the failure mode the `since`-window work already had to stamp out on
    // this surface.
    if theme_filter.is_some() && params.include_workflows {
        return Err(invalid_params(
            "theme_id/theme_label cannot be combined with include_workflows=true: workflows carry \
             no theme_id, so the workflow hits could not be confined to the theme. Drop one.",
        ));
    }

    // Paging and the workflows leg are likewise incompatible. The two hit lists
    // are disjoint id-spaces RRF-merged in Rust after the SQL page; an offset
    // applied to the claims leg alone would re-serve the same top workflows on
    // every page, and there is no ranking continuity to offset them by.
    if offset > 0 && params.include_workflows {
        return Err(invalid_params(
            "offset cannot be combined with include_workflows=true: offset pages the claims \
             ranking, and the workflows leg has no page-consistent counterpart, so the same \
             workflows would reappear on every page.",
        ));
    }

    // Resolve the optional (frame, perspective) lens up front (both-or-neither,
    // parse, existence) so the bulk retrieval / ranking / min_truth path — all
    // unchanged by the lens (retrieval and ranking stay on similarity/RRF, and
    // min_truth stays on the UNLENSED belief; backlog 14b98adc moved it from
    // `truth_value` to the global DS cache, not to a per-perspective value) —
    // is never entered with a bad lens,
    // and the existence round-trips run ONCE, not per claim.
    // Same up-front-validation rule as the lens below: a malformed
    // `diversity_radius` is rejected BEFORE any retrieval runs, so a caller who
    // mistyped it gets told instead of paying for a page and then losing it.
    let diversity_radius = params
        .diversity_radius
        .map(validate_diversity_radius)
        .transpose()
        .map_err(invalid_params)?;

    // Recency preference (backlog 86516894), validated up front for the same
    // reason. A positive weight re-ranks a WINDOW of at least
    // `HYBRID_CANDIDATE_POOL` candidates and cuts it to `limit` after the
    // decay, so a newer claim ranked below the page can enter it; every leg
    // that would otherwise cut to `limit` first (the SQL page on both
    // branches, the theme leg and its fusion) takes `fetch_limit` instead. A
    // weight of 0 fetches exactly the page as before, so its output cannot
    // differ by construction. Refused beside an offset: a re-ranked window has
    // no page continuity, so page 2 could repeat or skip page 1's claims.
    let (recency_weight, half_life_days) =
        validate_recency(params.recency_weight, params.half_life_days).map_err(invalid_params)?;
    let recency_on = recency_weight > 0.0;
    if recency_on && offset > 0 {
        return Err(invalid_params(
            "recency_weight > 0 cannot be combined with offset: the decay re-ranks a candidate \
             window before the cut, so pages of it are not continuous. Drop offset, or pass \
             recency_weight 0 to page.",
        ));
    }
    let fetch_limit = if recency_on {
        limit.max(HYBRID_CANDIDATE_POOL)
    } else {
        limit
    };

    let viewer_lens = crate::lens::wants_viewer_lens(
        params.viewer_lens,
        params.frame_id.as_deref(),
        params.perspective_id.as_deref(),
    )?;
    let lens =
        crate::lens::resolve_lens(params.frame_id.as_deref(), params.perspective_id.as_deref())?;
    if let Some((frame_id, perspective_id)) = lens {
        crate::lens::validate_lens_exists(&mut read, viewer, frame_id, perspective_id).await?;
    }

    // Hybrid retrieval: dense (claims.embedding) + lexical (content_tsv), RRF-fused.
    // On embedder failure (pgvec_opt is None), degrade to lexical-only — which,
    // unlike the old ILIKE fallback, still honors tag/agent scope because it
    // filters in SQL.
    //
    // `params.since` is threaded into BOTH branches: the window must not
    // silently widen just because the embedder happened to be down.
    //
    // `theme_filter` and `offset` are threaded into BOTH branches for the same
    // reason: a scope that held on the hybrid path but not on the degrade path
    // would widen to the whole corpus precisely when the embedder is down.
    //
    // `candidates` (backlog 8c511f13) is the hybrid pool's well-matched count
    // before the page cut. The embedder-down path has no ANN candidate pool,
    // so it reports none and the response omits the coverage fields.
    //
    // Route (backlog a47df8ed). `Hierarchical` runs the theme leg IN PLACE of
    // the hybrid page; if it cannot run (no query vector) or fails, the hybrid
    // page is served and `route_used` says `similarity`, the way the engine's
    // routed recall falls back.
    let mut theme_leg: Option<ThemeLeg> = None;
    // The optional reads of this page that failed, named for the caller
    // (backlog d6d73a05): `RecallEnvelope::degraded`. Every optional read runs
    // under its own savepoint, so its failure cannot abort the transaction the
    // rest of the page reads in (`SessionGucMode::Transaction`); a read the
    // page cannot be served without fails the call.
    let mut degraded: Vec<&'static str> = Vec::new();
    if route == RecallRoute::Hierarchical {
        if let Some(pgvec) = pgvec_opt.as_deref() {
            match theme_leg_on(
                &mut read,
                viewer,
                pgvec,
                RECALL_QUERY_DIM,
                fetch_limit as usize,
                params.since,
            )
            .await
            {
                Ok(leg) => theme_leg = Some(leg),
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "recall: hierarchical theme leg failed; serving the similarity page"
                    );
                    degraded.push("theme_leg");
                }
            }
        }
    }
    let (mut hits, candidates): (Vec<HybridHit>, Option<epigraph_db::HybridCandidates>) =
        match pgvec_opt.as_deref() {
            // No hybrid pool ran, so there is no coverage to report.
            Some(_) if theme_leg.is_some() => (Vec::new(), None),
            Some(pgvec) => {
                let page = ClaimRepository::search_hybrid_page_in_space_conn(
                    &mut read,
                    viewer,
                    space,
                    pgvec,
                    &params.query,
                    HYBRID_CANDIDATE_POOL,
                    HYBRID_RRF_K,
                    fetch_limit,
                    offset,
                    tags_opt,
                    agent_filter,
                    params.since,
                    theme_filter,
                    RECALL_MATCH_MIN_SIMILARITY,
                )
                .await
                .map_err(internal_error)?;
                (page.hits, Some(page.candidates))
            }
            None => (
                ClaimRepository::search_lexical_scoped_since_in_theme(
                    &mut *read,
                    viewer,
                    &params.query,
                    HYBRID_RRF_K,
                    fetch_limit,
                    offset,
                    tags_opt,
                    agent_filter,
                    params.since,
                    theme_filter,
                )
                .await
                .map_err(internal_error)?,
                None,
            ),
        };
    // `Auto` adds the theme leg only when the hybrid page is sparse by the
    // engine's own test, read off the page's dense similarities (a
    // lexical-only hit counts as 0.0: it is not near the query in embedding
    // space). A failed theme read serves the hybrid page as it is.
    if route == RecallRoute::Auto {
        if let Some(pgvec) = pgvec_opt.as_deref() {
            // The page's rows only: with a recency window `hits` runs past
            // `limit`, and the sparse test is about the page the caller gets.
            let ann = ann_view(&hits[..hits.len().min(limit as usize)]);
            if ann_page_is_sparse(&ann, limit as usize) {
                match theme_leg_on(
                    &mut read,
                    viewer,
                    pgvec,
                    RECALL_QUERY_DIM,
                    fetch_limit as usize,
                    params.since,
                )
                .await
                {
                    Ok(leg) => theme_leg = Some(leg),
                    Err(e) => {
                        tracing::warn!(
                            error = %e,
                            "recall: auto theme leg failed; serving the hybrid page alone"
                        );
                        degraded.push("theme_leg");
                    }
                }
            }
        }
    }
    // Merged BEFORE the workflows merge, the `limit` cut and the `min_truth`
    // gate below, so a theme hit competes for the page on rank and is gated
    // like any other claim.
    let theme_on_page: std::collections::HashMap<uuid::Uuid, f64> = match &theme_leg {
        Some(leg) => {
            let (fused, on_page) = fuse_theme_leg(hits, &leg.members, fetch_limit as usize);
            hits = fused;
            on_page
        }
        None => std::collections::HashMap::new(),
    };

    // The page's well-matched claims, by the same rule the pool count uses, so
    // the coverage numerator and denominator count the same kind of row.
    let matched_on_page: std::collections::HashSet<uuid::Uuid> = hits
        .iter()
        .filter(|h| {
            h.in_lexical
                || h.dense_similarity
                    .is_some_and(|s| s >= RECALL_MATCH_MIN_SIMILARITY)
        })
        .map(|h| h.claim_id)
        .collect();

    // Captured BEFORE the min_truth / exclude_contested post-filters shrink the
    // page. `hits.len()` is what SQL could supply for this window, so
    // `== limit` is the exact "another page may exist" signal; the post-filtered
    // `results.len()` is not (a page filtered down to zero is not the end of the
    // walk).
    // Capped at `limit`: with a positive `recency_weight` `hits` is the wider
    // window, and only `limit` of it can reach the page.
    let sql_page_len = (hits.len() as i64).min(limit);

    // Workflows ANN leg (opt-in, backlog 88a09fd2 / Task 6.3). Only runs when
    // BOTH include_workflows=true AND the query embedding succeeded — there is
    // no lexical fallback for workflows.goal_embedding, so on embedder failure
    // this leg is silently absent rather than serving stale/irrelevant rows.
    // Ranked by cosine distance (best first), independent of the claims dense+
    // lexical fusion above; RRF-merged with the claims ranking below using the
    // SAME k constant/formula `search_hybrid_scoped` already uses in SQL for
    // its dense+lexical fusion (`HYBRID_RRF_K`), just applied in
    // Rust across two disjoint (claim vs workflow) ranked lists instead of two
    // legs of one list.
    //
    // Read as the CALLER: a `workflows` row carries its plan's tenancy since
    // migration 183 (ruling R-74), so a member finds its group's workflows and
    // nobody else does.
    let workflow_hits: Vec<epigraph_db::WorkflowGoalEmbeddingHit> = if params.include_workflows {
        match pgvec_opt.as_deref() {
            Some(pgvec) => WorkflowRepository::search_by_goal_embedding_since(
                &mut read,
                viewer,
                pgvec,
                HYBRID_CANDIDATE_POOL,
                params.since,
            )
            .await
            .map_err(internal_error)?,
            None => Vec::new(),
        }
    } else {
        Vec::new()
    };

    // RRF-merge: claims already carry a fused `rrf_score` from the SQL dense+
    // lexical fusion — that score is used ONLY to establish the claims'
    // relative rank order here (rank 1 = best), then discarded. Each item's
    // merged score is a single `1/(k + rank)` term against its own list;
    // claims and workflows are disjoint id-spaces so nothing sums across
    // lists (unlike the dense+lexical fusion, where the SAME claim can appear
    // in both legs and its two terms sum).
    #[derive(Clone)]
    enum MergedHit {
        Claim(HybridHit),
        Workflow(epigraph_db::WorkflowGoalEmbeddingHit),
    }
    let mut merged: Vec<(f64, MergedHit)> = Vec::with_capacity(hits.len() + workflow_hits.len());
    for (idx, hit) in hits.iter().enumerate() {
        let rank = idx as f64 + 1.0;
        merged.push((
            1.0 / (HYBRID_RRF_K as f64 + rank),
            MergedHit::Claim(hit.clone()),
        ));
    }
    for (idx, hit) in workflow_hits.iter().enumerate() {
        let rank = idx as f64 + 1.0;
        merged.push((
            1.0 / (HYBRID_RRF_K as f64 + rank),
            MergedHit::Workflow(hit.clone()),
        ));
    }
    merged.sort_by(|a, b| b.0.total_cmp(&a.0));

    // Recency decay (backlog 86516894), after the RRF order and before the
    // succession re-rank and the `limit` cut: each item's merged score times
    // `recency_factor` of its age from `created_at` (never `updated_at`, which
    // a belief recompute rewrites corpus-wide). A stable sort, so equal
    // decayed scores keep the RRF order. The decayed value only orders the
    // list; the tuple keeps the merged score, so a workflow hit's reported
    // `rrf_score` is undecayed like a claim's.
    //
    // Claim ages come from one batched, viewer-scoped read of the window. Its
    // error propagates: on the transaction-mode read a failed statement would
    // abort every later read of this page, so it cannot degrade quietly. A
    // claim the read does not return (deleted, or hidden since the page ran)
    // decays as if infinitely old; the per-hit fetch below drops it anyway.
    if recency_on {
        let claim_ids: Vec<uuid::Uuid> = merged
            .iter()
            .filter_map(|(_, h)| match h {
                MergedHit::Claim(c) => Some(c.claim_id),
                MergedHit::Workflow(_) => None,
            })
            .collect();
        let created: std::collections::HashMap<uuid::Uuid, chrono::DateTime<chrono::Utc>> =
            ClaimRepository::get_by_ids_with_labels(&mut *read, viewer, &claim_ids)
                .await
                .map_err(internal_error)?
                .into_iter()
                .map(|(c, _)| (c.id.as_uuid(), c.created_at))
                .collect();
        let now = chrono::Utc::now();
        let factor = |at: Option<chrono::DateTime<chrono::Utc>>| match at {
            Some(at) => {
                let age_days = (now - at).num_seconds() as f64 / 86_400.0;
                recency_factor(recency_weight, half_life_days, age_days)
            }
            None => 1.0 - recency_weight,
        };
        let mut keyed: Vec<(f64, (f64, MergedHit))> = merged
            .into_iter()
            .map(|(score, h)| {
                let at = match &h {
                    MergedHit::Claim(c) => created.get(&c.claim_id).copied(),
                    MergedHit::Workflow(w) => Some(w.created_at),
                };
                (score * factor(at), (score, h))
            })
            .collect();
        keyed.sort_by(|a, b| b.0.total_cmp(&a.0));
        merged = keyed.into_iter().map(|(_, item)| item).collect();
    }

    // Temporal-succession re-rank (backlog 3e52ecff), after the RRF order and
    // before the `limit` cut. A claim hit that is the source of an in-force
    // `shifted_to` edge to a current claim also on this list moves to just
    // below that successor, and is marked `deranked_by_shift`. One batched read
    // over the list's own ids, on the same viewer-stamped connection; a hit
    // whose successor is not on the list stays where it is. Degrade-not-fail:
    // a failed read serves the RRF order, and it runs under its own savepoint
    // (`shifted_pairs_degrading`), so on the transaction-mode read a failure
    // does not abort the transaction every later read of this page runs on.
    //
    // Unlike the dispute pass below, which only annotates, this re-orders:
    // succession means the source end is STALE, not contested, so the caller
    // asking for the current value wants the successor first. The moved hit
    // keeps its own scores. It runs before the `limit` cut, so a source moved
    // below a successor in the page's last slot falls off the page, as any
    // hit ranked below the cut does (only possible when workflow hits make
    // the list longer than `limit`).
    let deranked_by_shift: std::collections::HashSet<uuid::Uuid> = {
        let claim_ids: Vec<uuid::Uuid> = merged
            .iter()
            .filter_map(|(_, h)| match h {
                MergedHit::Claim(c) => Some(c.claim_id),
                MergedHit::Workflow(_) => None,
            })
            .collect();
        match shifted_pairs_degrading(&mut read, viewer, &claim_ids).await {
            Ok(pairs) => {
                let pairs: Vec<(uuid::Uuid, uuid::Uuid)> = pairs
                    .into_iter()
                    .map(|p| (p.source_id, p.target_id))
                    .collect();
                derank_below_successors(
                    &mut merged,
                    |(_, h)| match h {
                        MergedHit::Claim(c) => Some(c.claim_id),
                        MergedHit::Workflow(_) => None,
                    },
                    &pairs,
                )
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "temporal succession read failed; serving the page in RRF order"
                );
                degraded.push("succession");
                std::collections::HashSet::new()
            }
        }
    };
    merged.truncate(limit as usize);

    // Backlog 14b98adc: `min_truth` gates on the DS pignistic probability, not
    // on `claims.truth_value` — which no DS write path refreshes, so a claim
    // refuted by epistemic edges kept passing a gate set against its pre-edge
    // authored value. Resolved in ONE round-trip for the page, BEFORE the loop;
    // a per-hit read would add an N+1 on top of the `get_by_id` below. Only
    // claim hits are looked up: workflows are a different id-space with no DS
    // cache. Degrade-not-fail — a failed lookup yields an empty map, every
    // hit then falls back to the `truth_value` already in hand, and the
    // response names `belief` in `degraded`.
    let belief_by_claim = {
        let ids: Vec<uuid::Uuid> = merged
            .iter()
            .filter_map(|(_, h)| match h {
                MergedHit::Claim(c) => Some(c.claim_id),
                MergedHit::Workflow(_) => None,
            })
            .collect();
        let mut sp = optional_read(&mut read).await?;
        let got = ClaimRepository::effective_belief_batch(&mut *sp, viewer, &ids).await;
        sp.rollback().await.map_err(internal_error)?;
        match got {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "DS belief batch failed; min_truth falls back to claims.truth_value for this page"
                );
                degraded.push("belief");
                std::collections::HashMap::new()
            }
        }
    };

    let mut results = Vec::new();
    for (merged_rrf_score, merged_hit) in merged {
        match merged_hit {
            MergedHit::Claim(hit) => {
                // `None` is a claim retired or hidden since the page was read;
                // a failed read is an error, never a missing hit.
                if let Some(claim) =
                    ClaimRepository::get_by_id(&mut *read, viewer, ClaimId::from_uuid(hit.claim_id))
                        .await
                        .map_err(internal_error)?
                {
                    let tv = claim.truth_value.value();
                    // Absent key == invisible to this viewer / deleted between
                    // the ANN page and this read. Falling back to the `tv`
                    // already in hand keeps a claim with no DS state
                    // byte-identical to pre-fix behaviour.
                    let score = belief_by_claim.get(&hit.claim_id).copied().unwrap_or(tv);
                    if score >= min_truth {
                        let mut matched_via = Vec::new();
                        if hit.dense_similarity.is_some() {
                            matched_via.push("dense".to_string());
                        }
                        if hit.in_lexical {
                            matched_via.push("lexical".to_string());
                        }
                        let theme_similarity = theme_on_page.get(&hit.claim_id).copied();
                        if theme_similarity.is_some() {
                            matched_via.push("theme".to_string());
                        }

                        // Without a workflows leg (include_workflows=false, the
                        // default), `merged_rrf_score` is 1/(k+rank) where rank is
                        // the claim's position in `hits` — the SAME ordering
                        // `hit.rrf_score` already produced (hits is sorted by
                        // rrf_score DESC in SQL). Reporting hit.rrf_score (not
                        // merged_rrf_score) here keeps the field byte-identical to
                        // pre-Task-6.3 output for claims-only recall.
                        let _ = merged_rrf_score;
                        results.push(RecallResult {
                            claim_id: hit.claim_id.to_string(),
                            content: claim.content,
                            truth_value: tv,
                            belief_score: score,
                            // A theme-only hit has no dense leg entry, but
                            // the theme leg ranked it on the same column, so
                            // its real cosine is reported, not 0.0.
                            similarity: hit.dense_similarity.or(theme_similarity).unwrap_or(0.0),
                            rrf_score: hit.rrf_score,
                            matched_via,
                            // Populated by the bounded lens post-pass below (once
                            // per page, backlog 9e33ddf7's N+1 fix), keyed by
                            // claim_id. None until then.
                            lensed_belief: None,
                            result_type: None,
                            // Populated by the bounded dispute post-pass below
                            // (backlog 34d3400d), keyed by claim_id.
                            dispute_count: 0,
                            is_contested: false,
                            contesting_claim_ids: Vec::new(),
                            open_challenge_count: 0,
                            candidate_state: None,
                            deranked_by_shift: deranked_by_shift.contains(&hit.claim_id),
                            // The claim's real creation instant, straight off
                            // the row `get_by_id` already fetched — no extra
                            // round-trip, and specifically NOT `updated_at`,
                            // which a belief recompute rewrites corpus-wide.
                            created_at: Some(claim.created_at),
                        });
                    }
                }
            }
            MergedHit::Workflow(hit) => {
                // A row `deprecate_workflow` retired keeps its belief, so the
                // truth gate alone no longer hides it (backlog 99f6dd92): it is
                // returned only when `min_truth` opts in to retired rows, as
                // on the hierarchical readers.
                if hit.truth_value >= min_truth
                    && (!hit.retired
                        || epigraph_db::WorkflowRepository::min_truth_includes_retired(min_truth))
                {
                    results.push(RecallResult {
                        claim_id: hit.workflow_id.to_string(),
                        content: hit.content,
                        truth_value: hit.truth_value,
                        // A workflow row is not a claim: it has no DS cache to
                        // read, so the gate value IS its truth_value. Reported
                        // rather than omitted so the field means the same thing
                        // ("what min_truth compared against") on every row.
                        belief_score: hit.truth_value,
                        similarity: hit.similarity,
                        rrf_score: merged_rrf_score,
                        // Workflows aren't claims, so the batch lens post-pass's
                        // claim_id-keyed lookup below never matches a workflow_id
                        // — lensed_belief stays None for workflow-origin results,
                        // which is correct (lensing is a claim-belief concept).
                        matched_via: vec!["dense".to_string()],
                        lensed_belief: None,
                        result_type: Some("workflow".to_string()),
                        // Dispute is a claim-belief concept; workflows are not
                        // claims, so the post-pass below skips them and these
                        // stay at their uncontested defaults.
                        dispute_count: 0,
                        is_contested: false,
                        contesting_claim_ids: Vec::new(),
                        open_challenge_count: 0,
                        candidate_state: None,
                        // Succession is a claim relation; a workflow hit is
                        // never moved by it.
                        deranked_by_shift: false,
                        // The workflow's OWN `workflows.created_at`, selected
                        // by the ANN leg. Not `Utc::now()`: a workflow row is
                        // not a claim, and inventing a timestamp to satisfy
                        // the type would make every workflow the newest thing
                        // in the corpus and sort it first under any recency
                        // preference — self-consistent, invisible on
                        // inspection, and false.
                        created_at: Some(hit.created_at),
                    });
                }
            }
        }
    }

    // Bounded lens post-pass: when a lens is active, resolve the perspective row
    // + per-frame overrides ONCE for the whole page (the N+1 fix, backlog
    // 9e33ddf7) instead of once per claim, then annotate each already-built
    // result keyed by claim_id. Per-claim degrade-not-fail is preserved: each
    // claim carries its own `Result`, so one malformed claim warns + serves a
    // null lens without aborting the page (spec §8). min_truth/ranking stayed
    // on the UNLENSED `score` above (the global DS cache, backlog 14b98adc) and
    // are untouched here: a lens annotates, it does not gate.
    if let Some((frame_id, perspective_id)) = lens {
        let claim_ids: Vec<uuid::Uuid> = results
            .iter()
            .filter_map(|r| uuid::Uuid::parse_str(&r.claim_id).ok())
            .collect();
        // Rolled back whether or not it failed: a per-claim `Err` inside an `Ok`
        // batch can also have aborted the savepoint, and there is no write.
        let mut sp = optional_read(&mut read).await?;
        let got = epigraph_engine::belief_query::get_perspective_belief_batch_conn(
            &mut sp,
            viewer,
            &claim_ids,
            frame_id,
            perspective_id,
        )
        .await;
        sp.rollback().await.map_err(internal_error)?;
        let mut lens_failed = false;
        match got {
            Ok(intervals) => {
                let mut by_claim: std::collections::HashMap<uuid::Uuid, _> =
                    intervals.into_iter().collect();
                for r in &mut results {
                    let Ok(cid) = uuid::Uuid::parse_str(&r.claim_id) else {
                        continue;
                    };
                    match by_claim.remove(&cid) {
                        Some(Ok(interval)) => {
                            r.lensed_belief = Some(LensedBelief::from_interval(
                                frame_id,
                                perspective_id,
                                &interval,
                            ));
                        }
                        Some(Err(e)) => {
                            tracing::warn!(
                                claim_id = %cid,
                                error = %e,
                                "lensed belief compute failed; serving null lens for this claim"
                            );
                            lens_failed = true;
                        }
                        None => {}
                    }
                }
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "lensed belief batch failed; serving null lens for this page"
                );
                lens_failed = true;
            }
        }
        if lens_failed {
            degraded.push("lens");
        }
    }

    // The caller's own lens (backlog c08ba5fa), exclusive with the one above:
    // one batch for the page, under the same rule (it annotates, it does not
    // gate). Workflow hits are not claims and get none.
    if viewer_lens {
        let claim_ids: Vec<uuid::Uuid> = results
            .iter()
            .filter(|r| r.result_type.is_none())
            .filter_map(|r| uuid::Uuid::parse_str(&r.claim_id).ok())
            .collect();
        let (mut by_claim, failed) =
            crate::lens::viewer_lensed_page(&mut read, viewer, &claim_ids).await?;
        for r in &mut results {
            r.lensed_belief = uuid::Uuid::parse_str(&r.claim_id)
                .ok()
                .and_then(|id| by_claim.remove(&id));
        }
        if failed {
            degraded.push("lens");
        }
    }

    // Bounded dispute post-pass (backlog 34d3400d): one batched follow-up query
    // over the ids this page already returned, NOT a join inside the ANN/RRF
    // SQL — the signal must not put the HNSW plan at risk. Same shape as the
    // lens post-pass above: once per page, keyed by claim_id, degrade-not-fail
    // (a failed dispute lookup serves an unannotated page rather than failing
    // the recall).
    //
    // Ranking is deliberately untouched: per MemSyco-Bench the failure mode is
    // MISSING signal, not mis-ordering, so dispute informs the caller without
    // re-ranking behind their back.
    {
        let claim_ids: Vec<uuid::Uuid> = results
            .iter()
            .filter(|r| r.result_type.is_none()) // workflows aren't claims
            .filter_map(|r| uuid::Uuid::parse_str(&r.claim_id).ok())
            .collect();
        let mut sp = optional_read(&mut read).await?;
        let got = ClaimRepository::dispute_batch(&mut *sp, viewer, &claim_ids).await;
        sp.rollback().await.map_err(internal_error)?;
        match got {
            Ok(mut by_claim) => {
                for r in &mut results {
                    let Ok(cid) = uuid::Uuid::parse_str(&r.claim_id) else {
                        continue;
                    };
                    // Absent key == uncontested (repo contract), so the
                    // default 0/false/[] below is the correct reading.
                    if let Some(d) = by_claim.remove(&cid) {
                        r.dispute_count = d.dispute_count.max(0) as u32;
                        r.is_contested = d.dispute_count > 0;
                        r.contesting_claim_ids = d.contesting_claim_ids;
                    }
                }
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "dispute batch failed; serving page without dispute annotations"
                );
                degraded.push("dispute");
            }
        }

        // A claim stored for review, or rejected by one, says so (migration
        // 417).
        let mut sp = optional_read(&mut read).await?;
        let got = epigraph_db::CandidateStateRepository::uncommitted_among(
            &mut sp,
            viewer,
            &claim_ids,
            &[],
        )
        .await;
        sp.rollback().await.map_err(internal_error)?;
        match got {
            Ok(uncommitted) => {
                for r in &mut results {
                    r.candidate_state = uuid::Uuid::parse_str(&r.claim_id)
                        .ok()
                        .and_then(|id| uncommitted.state_of(id));
                }
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "candidate state batch failed; serving page without candidate marks"
                );
                degraded.push("candidate_state");
            }
        }

        // Post-filter, applied AFTER ranking and truncation — so a page whose
        // hits are contested comes back short rather than back-filling with
        // worse-ranked material. This matches how `min_truth` already behaves
        // (merged.truncate(limit) runs before the min_truth drop above).
        if params.exclude_contested {
            results.retain(|r| !r.is_contested);
        }
    }

    // Diversity post-filter (backlog a9397e8a): greedy MMR over the ranked
    // page, dropping any hit within `diversity_radius` cosine distance of a
    // hit already kept above it.
    //
    // Runs BEFORE the audit block below, which derives `returned_claim_ids`
    // from `results`. An audit row naming claims the caller never received
    // would be a false disclosure record, and this is the only post-filter on
    // this surface that runs late enough to create one.
    //
    // Claim ids only. A workflow hit (`result_type = Some("workflow")`) carries
    // a `workflows.id` in `claim_id` and has no row in `claims`, so it can
    // neither be measured nor suppress anything — `greedy_diversity_keep`'s
    // keep-on-unmeasurable rule covers it, and the filter below re-admits it
    // explicitly rather than relying on a uuid from a foreign id-space failing
    // to collide.
    if let Some(radius) = diversity_radius {
        let claim_ids: Vec<uuid::Uuid> = results
            .iter()
            .filter(|r| r.result_type.is_none())
            .filter_map(|r| uuid::Uuid::parse_str(&r.claim_id).ok())
            .collect();
        // Measured in the space the dense leg searched: `claims.embedding`,
        // the 1536d column, unless the caller named another.
        let mut sp = optional_read(&mut read).await?;
        let pairs = match space {
            None => {
                ClaimRepository::pairwise_cosine_distance_at_dim(
                    &mut *sp, viewer, &claim_ids, radius, 1536,
                )
                .await
            }
            Some(space) => {
                ClaimRepository::pairwise_cosine_distance_in_space(
                    &mut *sp, viewer, &claim_ids, radius, space,
                )
                .await
            }
        };
        sp.rollback().await.map_err(internal_error)?;
        match pairs {
            Ok(pairs) => {
                // The repo already applied the `< radius` cut in SQL, so every
                // returned pair IS a too-similar pair.
                let too_similar: std::collections::HashSet<(uuid::Uuid, uuid::Uuid)> = pairs
                    .iter()
                    .map(|p| unordered_pair(p.claim_a, p.claim_b))
                    .collect();
                let keep: std::collections::HashSet<uuid::Uuid> =
                    greedy_diversity_keep(&claim_ids, &too_similar)
                        .into_iter()
                        .collect();
                results.retain(|r| {
                    // Workflow hits, and any row whose id will not parse, are
                    // outside the measured id-space entirely.
                    if r.result_type.is_some() {
                        return true;
                    }
                    match uuid::Uuid::parse_str(&r.claim_id) {
                        Ok(id) => keep.contains(&id),
                        Err(_) => true,
                    }
                });
            }
            Err(e) => {
                // Degrade-not-fail, matching the lens and dispute post-passes
                // above: serve the undiversified page rather than lose results
                // already retrieved. Deliberately NOT a silent success — a
                // caller reading the log can tell a page that was not filtered
                // from one that had nothing to filter.
                tracing::warn!(
                    error = %e,
                    "diversity filter failed; serving the page without it"
                );
                degraded.push("diversity");
            }
        }
    }

    // Open challenges (backlog 9bc507f2), once per page, after every filter so
    // the count cannot change which hits are served. Degrade-not-fail, like the
    // dispute post-pass: a page whose count could not be read says so.
    {
        let claim_ids: Vec<uuid::Uuid> = results
            .iter()
            .filter(|r| r.result_type.is_none()) // workflows aren't claims
            .filter_map(|r| uuid::Uuid::parse_str(&r.claim_id).ok())
            .collect();
        let mut sp = optional_read(&mut read).await?;
        let got = epigraph_db::ChallengeRepository::open_counts_by_claim_ids(
            &mut *sp, viewer, &claim_ids,
        )
        .await;
        sp.rollback().await.map_err(internal_error)?;
        match got {
            Ok(counts) => {
                for r in results.iter_mut().filter(|r| r.result_type.is_none()) {
                    let open = uuid::Uuid::parse_str(&r.claim_id)
                        .ok()
                        .and_then(|id| counts.get(&id).copied())
                        .unwrap_or(0);
                    r.open_challenge_count = u32::try_from(open).unwrap_or(u32::MAX);
                }
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "open-challenge count failed; serving page without it"
                );
                degraded.push("open_challenges");
            }
        }
    }

    // Historical legs (backlog 3ea542cf), opt-in, after the page is final, on
    // the same viewer-stamped connection: the retired predecessors of this
    // page's claims, and the retired claims whose own text matches the query
    // within the page's scope. `results` is untouched and holds current
    // claims only; see `merge_historical` and `cap_historical` for the merge and
    // the score cap.
    //
    // The retention diagnostic (backlog bd1ab376) reads the SAME two legs, so
    // what it counts is exactly what `include_superseded` could serve: a
    // retired row has no embedding (`chk_deprecated_no_embedding`), so lineage
    // from the page (the successor's embedding standing in for the retired
    // row's) and the lexical match are the only relevance signals it has.
    // Both legs carry the viewer predicate on every returned row, so a claim
    // the caller cannot read is never counted. Run once when either flag is
    // set.
    let include_superseded = params.include_superseded.unwrap_or(false);
    let want_retention = params.retention_diagnostics.unwrap_or(false);
    let (historical, retention): (Option<Vec<HistoricalHit>>, Option<RetentionDiagnostics>) =
        if include_superseded || want_retention {
            let page_ids: Vec<uuid::Uuid> = results
                .iter()
                .filter(|r| r.result_type.is_none())
                .filter_map(|r| uuid::Uuid::parse_str(&r.claim_id).ok())
                .collect();
            // The diagnostic counts, so its lexical leg reads to the module's
            // row ceiling. `historical` is unchanged by the wider read: it
            // keeps the top `HISTORICAL_CAP` by per-leg rank, and a row past
            // that rank in its own leg already has that many rows ahead of it.
            let lexical_fetch = if want_retention {
                epigraph_db::repos::MAX_HISTORY_ROWS
            } else {
                HISTORICAL_LEG_FETCH
            };
            let lineage = ClaimRepository::predecessors_of(
                &mut read,
                viewer,
                &page_ids,
                epigraph_db::repos::MAX_PREDECESSOR_DEPTH,
                HISTORICAL_LINEAGE_FETCH,
            )
            .await
            .map_err(internal_error)?;
            let lexical = ClaimRepository::search_retired_lexical_scoped(
                &mut read,
                viewer,
                &params.query,
                epigraph_db::repos::RetiredLexicalScope {
                    tags: tags_opt,
                    agent_id: agent_filter,
                    since: params.since,
                    theme_id: theme_filter,
                },
                lexical_fetch,
            )
            .await
            .map_err(internal_error)?;
            // Current relevant claims: the hybrid pool's well-matched count,
            // the same number `n_total_candidates` reports; on the paths with
            // no pool (embedder down, hierarchical route), the page's claims.
            // Either may undercount: the pool when a leg hit its cap, the page
            // when it is full (more claims match past `limit`) or is not the
            // first one. That undercount is folded into `saturated` with the
            // historical legs' own caps, so `saturated: false` means both
            // sides of the ceiling were read in full.
            let (current, current_capped) = match candidates {
                Some(c) => (c.matched.max(0), c.pool_saturated),
                None => (page_ids.len() as i64, offset > 0 || sql_page_len >= limit),
            };
            let saturated = current_capped
                || lineage.len() as i64 >= HISTORICAL_LINEAGE_FETCH
                || lexical.len() as i64 >= lexical_fetch;
            let floor = results
                .iter()
                .map(|r| r.rrf_score)
                .fold(None, |m: Option<f64>, s| Some(m.map_or(s, |m| m.min(s))));
            let evicted = merge_historical(&page_ids, lineage, lexical);
            let retention =
                want_retention.then(|| retention_diagnostics(&evicted, current, saturated));
            let historical = include_superseded.then(|| cap_historical(evicted, floor));
            (historical, retention)
        } else {
            (None, None)
        };

    // Id is minted HERE, not read back from the insert: the write is spawned,
    // so the response must be able to cite the event without awaiting it.
    let event_id = uuid::Uuid::new_v4();

    // Recall audit log (backlog 8cbffa0e). Fire-and-forget AFTER the response
    // is fully built: an audit-write failure must never fail, delay, or alter
    // a recall that already has its results — same best-effort contract as
    // post-commit embedding. Spawned, so the caller does not wait on it.
    {
        let returned_claim_ids: Vec<uuid::Uuid> = results
            .iter()
            .filter(|r| r.result_type.is_none()) // claims only; workflows are a different id-space
            .filter_map(|r| uuid::Uuid::parse_str(&r.claim_id).ok())
            .collect();
        // THE AUDIT ROW'S IDENTITY IS THE REQUEST PRINCIPAL, NOT THE PROCESS.
        // This was `server.agent_id()`, which resolves the agent for the
        // SIGNER'S PUBLIC KEY — one agent per process — while
        // `get_recall_events` filters with the viewer built from the
        // per-request `AuthContext`. On stdio the two are the same value and
        // nothing moves. On the HTTP transport they are not, and owning the row
        // from the process identity would misattribute it AND suppress it from
        // the agent that authored it.
        //
        // Nothing here borrows the request, so everything the write needs is
        // assembled as owned values and the group lookup happens INSIDE the
        // spawn — `058_recall_events.sql`'s table comment is the contract
        // ("never blocks a recall"), and resolving a personal group is a pool
        // acquire plus a SELECT plus, on an agent's first recall, a mint.
        let principal = viewer.principal();
        let query_text = params.query.clone();
        let query_pgvector = pgvec_opt.clone();
        let mut params_json = serde_json::json!({
            "limit": limit,
            "min_truth": min_truth,
            "tags": tags,
            "agent_filter": agent_filter,
            "include_workflows": params.include_workflows,
            "exclude_contested": params.exclude_contested,
            // A retrieval whose temporal window cannot be reconstructed from
            // its audit row is an unauditable retrieval: the same query with
            // and without a window returns different sets, so the window is
            // part of what was asked.
            "since": params.since,
            // Same argument for the theme scope and the page offset: the same
            // query pinned to a theme, or taken at offset 20, returns a
            // different set, so both are part of what was asked and a
            // retrieval whose scope cannot be reconstructed from its audit row
            // is an unauditable retrieval. The RESOLVED theme id is logged, not
            // the raw selector, so a `theme_label` lookup stays reconstructible
            // after the label is renamed.
            "theme_id": theme_filter,
            "offset": offset,
            // Recorded for the same reason as `since` and `theme_id`: it
            // changes WHICH claims came back, so a retrieval whose diversity
            // cut cannot be reconstructed from its audit row is an unauditable
            // retrieval. `epistemic_partition` is deliberately NOT recorded —
            // it regroups the response without changing the set.
            "diversity_radius": params.diversity_radius,
            // The route, and whether the theme leg actually ran, change which
            // claims came back, so without them the row cannot be replayed.
            // Same keys and spellings as the engine's routed recall writes.
            "route": route.as_str(),
            "theme_leg": theme_leg.is_some(),
            // Recorded because it changes what came back. The retired claims
            // it disclosed are listed here, beside `returned_claim_ids`, which
            // keeps meaning the current page.
            // Recorded because a positive weight changes which claims come
            // back (backlog 86516894); the defaults are logged when omitted,
            // so the row always says what the ranking used.
            "recency_weight": recency_weight,
            "half_life_days": half_life_days,
            "include_superseded": include_superseded,
            "historical_claim_ids": historical
                .as_ref()
                .map(|h| h.iter().map(|x| x.claim_id.clone()).collect::<Vec<_>>()),
            // The diagnostic names retired claims, so the row records the flag
            // and the ids it disclosed, as for `historical_claim_ids`.
            "retention_diagnostics": want_retention,
            "evicted_claim_ids": retention.as_ref().map(|d| d.top_evicted_ids.clone()),
        });
        // The space changes which claims came back. A row without the key
        // searched the default, as every row before the parameter existed did.
        if let Some(space) = space {
            params_json["space"] = space.name().into();
        }
        let scoped = host.audit_scoped();
        // Tracked, like `recall_with_context`'s (backlog 8a23217d): the stdio
        // entry point drains the server's background set before it exits.
        host.spawn_detached(async move {
            // Unresolvable ⇒ DROP, never widen, and never mint (#493). The row
            // is written on the principal-stamped transaction that resolved its
            // owner; see `recall::write_recall_audit`.
            let written = write_recall_audit(scoped.as_ref(), principal, |owner_group_id| {
                epigraph_db::NewRecallEvent {
                    id: event_id,
                    agent_id: principal,
                    tool: "recall".to_string(),
                    query_text,
                    query_pgvector,
                    params: params_json,
                    returned_claim_ids,
                    owner_group_id: Some(owner_group_id),
                }
            })
            .await;
            match written {
                Ok(_) => {}
                Err(RecallAuditNotWritten::Unresolved(e)) => {
                    tracing::warn!(reason = %e, "recall audit skipped rather than widened");
                }
                Err(RecallAuditNotWritten::Write(e)) => tracing::warn!(
                    error = %e,
                    "recall audit log failed; recall itself unaffected"
                ),
            }
        });
    }

    // Candidate coverage (backlog 8c511f13), over the claims this response
    // actually carries (after min_truth, exclude_contested and the diversity
    // cut; workflow hits are a different id-space and never count).
    let coverage = candidates.map(|c| {
        let returned = results
            .iter()
            .filter(|r| r.result_type.is_none())
            .filter_map(|r| uuid::Uuid::parse_str(&r.claim_id).ok())
            .filter(|id| matched_on_page.contains(id))
            .count();
        RecallCoverage::new(returned, c)
    });

    // Epistemic partitioning (backlog e7736ff6). Runs LAST, on the page every
    // other stage has already settled:
    //
    //  * AFTER the dispute post-pass — `is_contested` is `false` on every
    //    result until that pass runs, so bucketing any earlier would leave
    //    `open_question` permanently empty while every happy-path test still
    //    passed.
    //  * AFTER `exclude_contested`'s retain — partitioning rows that are about
    //    to be dropped would be both wasted and misleading.
    //  * AFTER the audit block — that block derives `returned_claim_ids` from
    //    `results`, and this consumes `results` by value.
    //
    // The score is `belief_score`, the value `min_truth` gated on above, read
    // out of the already-built result through `RecallGatedSignals` rather than
    // chosen here: this site used to pass `truth_value`, which the gate stopped
    // reading when it moved to the DS cache, so the threshold and the gate
    // disagreed on every claim whose evidence has moved it.
    // Counted on what the caller receives, after every gate and cut: the claims
    // only the theme leg supplied.
    let theme_leg_out = theme_leg.map(|leg| ThemeLegOut {
        themes: leg
            .themes
            .into_iter()
            .map(|(id, label)| ThemeLegTheme {
                theme_id: id.to_string(),
                label,
            })
            .collect(),
        added: results
            .iter()
            .filter(|r| r.result_type.is_none() && r.matched_via == ["theme"])
            .count(),
    });
    let route_used = params.route.map(|_| {
        if theme_leg_out.is_some() {
            route.as_str()
        } else {
            RecallRoute::Similarity.as_str()
        }
    });

    let (results, epistemic_partition) = split_epistemic(results, params.epistemic_partition);

    Ok(RecallEnvelope {
        results,
        epistemic_partition,
        recall_event_id: Some(event_id.to_string()),
        // Echoed only when a theme scope or a page offset was actually
        // requested, so an unscoped recall's response stays byte-identical to
        // what it produced before this feature existed.
        theme_scope: theme.as_ref().map(|t| ThemeScopeOut {
            theme_id: t.id.to_string(),
            label: t.label.clone(),
            member_count: t.member_count,
        }),
        paging: (offset > 0 || theme_filter.is_some()).then(|| RecallPaging {
            offset,
            limit,
            sql_page_len,
            next_offset: offset + sql_page_len,
            // A recency-weighted page is one re-ranked window and `offset` is
            // refused beside it, so there is no next page to follow.
            more_available: sql_page_len == limit && !recency_on,
        }),
        n_total_candidates: coverage.map(|c| c.n_total_candidates),
        coverage_rate: coverage.map(|c| c.coverage_rate),
        candidate_pool_saturated: coverage.map(|c| c.candidate_pool_saturated),
        route_used,
        theme_leg: theme_leg_out,
        historical,
        // Echoed when either parameter was passed, so a recall without them
        // is byte-identical to before they existed.
        retention_diagnostics: retention,
        degraded,
        space: space.map(|s| s.name().to_string()),
        recency: (params.recency_weight.is_some() || params.half_life_days.is_some()).then_some(
            RecencyOut {
                recency_weight,
                half_life_days,
            },
        ),
    })
}

/// The dimension of the query vector `recall` embeds: its claims legs search
/// `claims.embedding`, the 1536-d column, so the theme leg reads the 1536-d
/// centroids and member vectors to rank on the same geometry.
const RECALL_QUERY_DIM: usize = 1536;

/// Open the savepoint one optional read of the page runs in: `conn` is the
/// page's one stamped read, a transaction in `SessionGucMode::Transaction`,
/// which a failed statement would otherwise abort for every later read. The
/// caller rolls it back whatever the read answered (it wrote nothing), and a
/// savepoint that cannot be opened or rolled back fails the call.
pub(crate) async fn optional_read(
    conn: &mut sqlx::PgConnection,
) -> Result<sqlx::Transaction<'_, sqlx::Postgres>, ServiceError> {
    sqlx::Connection::begin(conn).await.map_err(internal_error)
}

/// [`ClaimRepository::shifted_pairs_among`] under its own savepoint, for the
/// recall re-rank's degrade-not-fail read. `conn` is the page's one stamped
/// read; in `SessionGucMode::Transaction` that is a transaction, and a failed
/// statement inside it would abort it, so every later read of the page (the
/// belief batch, the per-hit claim fetches) would fail too and the page would
/// come back empty with no error. The savepoint confines the failure to this
/// read. In session mode it is a short transaction around one `SELECT`.
async fn shifted_pairs_degrading(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    ids: &[uuid::Uuid],
) -> Result<Vec<epigraph_db::repos::ShiftedPair>, epigraph_db::DbError> {
    use sqlx::Acquire;
    if ids.len() < 2 {
        return Ok(Vec::new());
    }
    let mut sp = conn.begin().await?;
    match ClaimRepository::shifted_pairs_among(&mut sp, viewer, ids).await {
        Ok(pairs) => {
            sp.commit().await?;
            Ok(pairs)
        }
        Err(e) => {
            // Dropping `sp` would roll back too; roll back explicitly so the
            // page's read is usable before this returns.
            let _ = sp.rollback().await;
            Err(e)
        }
    }
}

/// Move each item that is the SOURCE of a pair in `pairs` (`(source,
/// successor)`) to just below the lowest-placed of its successors on `items`,
/// and return the ids of the items moved. An item none of whose successors is
/// on the list, or that already sits below all of them, is not moved.
///
/// Repeated until nothing moves, so a chain `a -> b -> c` ends `c, b, a`: each
/// value below its successor. Bounded at `items.len() + 1` passes, because the
/// pair index forbids only 2-cycles and a longer cycle can never settle.
/// `id_of` answers `None` for an item outside the id-space (a workflow hit),
/// which is never moved and never a successor. Relative order of every item
/// that does not move is preserved.
fn derank_below_successors<T>(
    items: &mut Vec<T>,
    id_of: impl Fn(&T) -> Option<uuid::Uuid>,
    pairs: &[(uuid::Uuid, uuid::Uuid)],
) -> std::collections::HashSet<uuid::Uuid> {
    let mut successors: std::collections::BTreeMap<uuid::Uuid, Vec<uuid::Uuid>> =
        std::collections::BTreeMap::new();
    for (source, target) in pairs {
        if source != target {
            successors.entry(*source).or_default().push(*target);
        }
    }
    let mut moved = std::collections::HashSet::new();
    if successors.is_empty() {
        return moved;
    }
    for _ in 0..=items.len() {
        let mut changed = false;
        // Each source moves at most once per pass, in the order the pass
        // started with, so one pass is at most `items.len()` moves.
        let order: Vec<uuid::Uuid> = items.iter().filter_map(&id_of).collect();
        for id in order {
            let Some(targets) = successors.get(&id) else {
                continue;
            };
            let Some(at) = items.iter().position(|it| id_of(it) == Some(id)) else {
                continue;
            };
            let lowest = items
                .iter()
                .enumerate()
                .filter(|(_, it)| id_of(it).is_some_and(|t| targets.contains(&t)))
                .map(|(pos, _)| pos)
                .max();
            if let Some(pos) = lowest.filter(|pos| *pos > at) {
                // Removing the item shifts its successor up by one, so
                // inserting at `pos` lands just below it.
                let item = items.remove(at);
                items.insert(pos, item);
                moved.insert(id);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    moved
}

/// Refuse a theme route beside a scope the theme leg does not filter on
/// (backlog a47df8ed). The leg reads theme members by centroid, viewer-scoped
/// and `since`-windowed, but it has no tag, author, offset or pinned-theme
/// predicate: served anyway, it would hand back claims outside the scope the
/// caller asked for, the silent widening this tool refuses elsewhere.
///
/// `Hierarchical` is also refused beside `include_workflows=true`: it serves
/// theme members only, and the workflows leg would merge non-member rows into
/// that page. `Auto` keeps the workflows leg, which merges after the theme
/// leg exactly as it merges after the plain hybrid page.
fn refuse_unscoped_theme_route(
    route: RecallRoute,
    tags: &[String],
    agent_filter: Option<uuid::Uuid>,
    offset: i64,
    theme_scoped: bool,
    include_workflows: bool,
) -> Result<(), ServiceError> {
    if route == RecallRoute::Hierarchical && include_workflows {
        return Err(invalid_params(
            "route=hierarchical cannot be combined with include_workflows=true: hierarchical \
             serves theme members only, and workflows are not theme members. Drop \
             include_workflows, or use route=auto or route=similarity.",
        ));
    }
    let clash = if !tags.is_empty() {
        Some("tags")
    } else if agent_filter.is_some() {
        Some("agent_id")
    } else if offset > 0 {
        Some("offset")
    } else if theme_scoped {
        Some("theme_id/theme_label")
    } else {
        None
    };
    match clash {
        None => Ok(()),
        Some(what) => Err(invalid_params(format!(
            "route={} cannot be combined with {what}: the theme leg does not filter or page on \
             it, so its hits could fall outside what you asked for. Drop {what}, or use \
             route=similarity.",
            route.as_str()
        ))),
    }
}

/// The hybrid page as the ranked `(claim_id, similarity)` list the engine's
/// sparse test and [`rrf_merge`] take, in page order. A lexical-only hit has
/// no dense similarity and counts as 0.0.
fn ann_view(hits: &[HybridHit]) -> Vec<(uuid::Uuid, f64)> {
    hits.iter()
        .map(|h| (h.claim_id, h.dense_similarity.unwrap_or(0.0)))
        .collect()
}

/// Fuse the hybrid page with the theme leg's members by the engine's
/// [`rrf_merge`], cut to `limit`. A hybrid hit keeps its legs and takes the
/// fused score as its `rrf_score`; a theme-only claim enters as a hit with no
/// dense or lexical leg. Also returns, for every claim the theme leg ranked
/// that made the page, its cosine similarity to the query.
fn fuse_theme_leg(
    hits: Vec<HybridHit>,
    theme: &[(uuid::Uuid, f64)],
    limit: usize,
) -> (Vec<HybridHit>, std::collections::HashMap<uuid::Uuid, f64>) {
    let ann = ann_view(&hits);
    let mut by_id: std::collections::HashMap<uuid::Uuid, HybridHit> =
        hits.into_iter().map(|h| (h.claim_id, h)).collect();
    let mut on_page = std::collections::HashMap::new();
    let fused = rrf_merge(&ann, theme, limit)
        .into_iter()
        .map(|m| {
            if m.via_theme {
                on_page.insert(m.claim_id, m.similarity);
            }
            match by_id.remove(&m.claim_id) {
                Some(mut hit) => {
                    hit.rrf_score = m.rrf_score;
                    hit
                }
                None => HybridHit {
                    claim_id: m.claim_id,
                    rrf_score: m.rrf_score,
                    dense_similarity: None,
                    in_lexical: false,
                },
            }
        })
        .collect();
    (fused, on_page)
}

/// `theme_leg` in a routed recall's response: which themes the leg drew from
/// and how many returned claims only it supplied.
#[derive(serde::Serialize)]
struct ThemeLegOut {
    themes: Vec<ThemeLegTheme>,
    added: usize,
}

#[derive(serde::Serialize)]
struct ThemeLegTheme {
    theme_id: String,
    label: String,
}

/// How much of the well-matched candidate pool a recall response covers
/// (backlog 8c511f13), so a caller can tell "10 of 12" from "10 of 90" and
/// decide whether to raise `limit`, page on with `offset`, or narrow the query.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct RecallCoverage {
    /// Well-matched candidates in the hybrid pool before `limit`/`offset`:
    /// every lexical match plus every dense candidate with similarity at least
    /// [`RECALL_MATCH_MIN_SIMILARITY`]. Bounded by the pool (each leg holds at
    /// most `HYBRID_CANDIDATE_POOL` rows), so it is a lower bound when
    /// `candidate_pool_saturated` is set.
    pub(crate) n_total_candidates: i64,
    /// Returned well-matched claims divided by `n_total_candidates`, clamped
    /// to [0, 1]; 1.0 when the pool holds no well-matched candidate (nothing
    /// was left out). With `offset`, it is this page's share of the pool. An
    /// upper bound when `candidate_pool_saturated` is set.
    pub(crate) coverage_rate: f64,
    /// The true total may be higher than `n_total_candidates`: a leg's cap
    /// may have cut well-matched rows off, or the dense leg's exact retry
    /// timed out and the count comes from its possibly short first pass.
    pub(crate) candidate_pool_saturated: bool,
}

impl RecallCoverage {
    pub(crate) fn new(returned_matched: usize, pool: epigraph_db::HybridCandidates) -> Self {
        let total = pool.matched.max(0);
        let coverage_rate = if total == 0 {
            1.0
        } else {
            (returned_matched as f64 / total as f64).clamp(0.0, 1.0) // computed ratio, not caller input
        };
        Self {
            n_total_candidates: total,
            coverage_rate,
            candidate_pool_saturated: pool.pool_saturated,
        }
    }
}

/// The theme a recall was confined to, echoed back so a theme-scoped retrieval
/// is self-describing rather than opaque: the caller can see WHICH theme the
/// label resolved to, and `member_count` bounds how far a walk can go.
#[derive(serde::Serialize)]
struct ThemeScopeOut {
    theme_id: String,
    label: String,
    /// Live count of `is_current` claims in the theme — the ceiling on what a
    /// limit/offset walk can enumerate, before `min_truth` and the lexical /
    /// dense predicates cut it further.
    member_count: i64,
}

/// Paging state for a theme-scoped or offset recall.
///
/// `more_available` is derived from `sql_page_len`, the size of the page SQL
/// produced, NOT from `results.len()`. `min_truth` and `exclude_contested` run
/// in Rust after the SQL page, so a fully-filtered page has `results == []`
/// while more pages remain. Treating an empty `results` as the end of the walk
/// would silently truncate it. It is always false on a recency-weighted page:
/// that page is one re-ranked window, and `offset` is refused beside a
/// positive `recency_weight`, so a walk cannot continue from it.
#[derive(serde::Serialize)]
struct RecallPaging {
    offset: i64,
    limit: i64,
    sql_page_len: i64,
    next_offset: i64,
    more_available: bool,
}

/// Response envelope carrying the audit-event id alongside the hits, so an
/// agent can cite which retrieval fed a downstream decision (composes with the
/// PROV-O layer from PR #334).
#[derive(serde::Serialize)]
pub struct RecallEnvelope {
    /// The flat RRF-ranked page. `None` — and therefore absent from the JSON —
    /// exactly when `epistemic_partition=true` replaced it with the bucketed
    /// shape below. `Some(vec![])` still serializes as `"results": []`, so a
    /// zero-hit recall is unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    results: Option<Vec<RecallResult>>,
    /// The same page regrouped by epistemic status (backlog e7736ff6).
    /// Present only when the caller asked for it.
    #[serde(skip_serializing_if = "Option::is_none")]
    epistemic_partition: Option<EpistemicPartition<RecallResult>>,
    /// Same contract as `RecallWithContextResponse::recall_event_id`: the id the
    /// audit row is written under, minted before an asynchronous best-effort
    /// write, so it does not prove a row exists.
    #[serde(skip_serializing_if = "Option::is_none")]
    recall_event_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    theme_scope: Option<ThemeScopeOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    paging: Option<RecallPaging>,
    /// See [`RecallCoverage`]. The three coverage fields are present on the
    /// hybrid path and absent on the embedder-down lexical fallback, which has
    /// no ANN candidate pool to count.
    #[serde(skip_serializing_if = "Option::is_none")]
    n_total_candidates: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    coverage_rate: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    candidate_pool_saturated: Option<bool>,
    /// Present only when the caller passed `route` (backlog a47df8ed), so a
    /// recall without it is byte-identical to before the parameter existed.
    /// The route that produced the page: the requested one when the theme leg
    /// ran, else `similarity`.
    #[serde(skip_serializing_if = "Option::is_none")]
    route_used: Option<&'static str>,
    /// Present exactly when the theme leg ran.
    #[serde(skip_serializing_if = "Option::is_none")]
    theme_leg: Option<ThemeLegOut>,
    /// Present exactly when the caller passed `include_superseded: true`
    /// (an empty array when nothing retired matched), so a recall without
    /// it is byte-identical to before the parameter existed.
    #[serde(skip_serializing_if = "Option::is_none")]
    historical: Option<Vec<HistoricalHit>>,
    /// The recency preference the page was ranked under (backlog 86516894),
    /// defaults filled in. Present exactly when the caller passed
    /// `recency_weight` or `half_life_days`.
    #[serde(skip_serializing_if = "Option::is_none")]
    recency: Option<RecencyOut>,
    /// Present exactly when the caller passed `retention_diagnostics: true`
    /// (backlog bd1ab376); see [`RetentionDiagnostics`].
    #[serde(skip_serializing_if = "Option::is_none")]
    retention_diagnostics: Option<RetentionDiagnostics>,
    /// The optional reads that failed, so this page is partial (backlog
    /// d6d73a05): `theme_leg` (the page is the similarity page), `succession`
    /// (not re-ranked below successors), `belief` (`belief_score` and the
    /// `min_truth` gate used `truth_value`), `lens` (a null `lensed_belief`),
    /// `dispute` (no dispute annotation, so `exclude_contested` dropped
    /// nothing), `candidate_state` (no hit is marked as waiting or rejected),
    /// `diversity` (not filtered), `open_challenges` (no hit carries
    /// `open_challenge_count`, whatever is open on it). Absent when every read
    /// succeeded, so such a recall is byte-identical to before the field
    /// existed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    degraded: Vec<&'static str>,
    /// The embedding space the dense leg searched. Present exactly when it is
    /// not the default, so a recall in the default space is byte-identical to
    /// before the parameter existed.
    #[serde(skip_serializing_if = "Option::is_none")]
    space: Option<String>,
}

/// `recency` in a recall response: the weight and half-life applied.
#[derive(serde::Serialize)]
struct RecencyOut {
    recency_weight: f64,
    half_life_days: f64,
}

/// The most rows `historical` carries.
const HISTORICAL_CAP: usize = 10;

/// Rows the lexical historical leg fetches before the two legs are merged and
/// cut to [`HISTORICAL_CAP`], so a claim both legs reach does not cost a slot.
/// Its SQL orders by `ts_rank_cd`, the order it is served in, so the cut keeps
/// the best rows.
const HISTORICAL_LEG_FETCH: i64 = 2 * HISTORICAL_CAP as i64;

/// Rows the lineage leg fetches: the read's own ceiling, not
/// [`HISTORICAL_LEG_FETCH`]. `predecessors_of` orders by `(depth, id)`, while
/// `merge_historical` ranks by the page position of each row's seed, so a
/// small cut in SQL kept depth-1 rows by UUID and could drop the top hit's
/// direct predecessor while serving a lower hit's. At this ceiling a page's
/// rows are cut only when its predecessors run past 200, and then the deepest
/// go first (a full page is at most 50 seeds).
const HISTORICAL_LINEAGE_FETCH: i64 = epigraph_db::repos::MAX_HISTORY_ROWS;

/// The best historical score as a fraction of the lowest current score on the
/// page: every historical row then scores strictly below every current hit.
const HISTORICAL_SCORE_CEILING: f64 = 0.5;

/// One retired claim in `recall`'s `historical` array (backlog 3ea542cf).
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
struct HistoricalHit {
    claim_id: String,
    content: String,
    /// Always `true`: both legs read retired rows only.
    retired: bool,
    /// The readable claim that replaced it: for the lineage leg the claim the
    /// walk reached it from, for the lexical leg the earliest readable claim
    /// naming it as predecessor. Omitted when there is none.
    #[serde(skip_serializing_if = "Option::is_none")]
    successor_id: Option<String>,
    /// `"lineage"` or `"lexical"`: the leg that ranked it (lineage when both).
    leg: &'static str,
    /// The leg's reciprocal-rank score (`1 / (k + rank)`), scaled so the best
    /// row sits at [`HISTORICAL_SCORE_CEILING`] of the lowest current score
    /// when the page has one. Order-preserving.
    score: f64,
}

/// The most ids `retention_diagnostics.top_evicted_ids` carries.
const RETENTION_TOP_IDS: usize = 5;

/// `retention_diagnostics` in a recall response (backlog bd1ab376): how much
/// of what is relevant to the query was retired out of the current corpus.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
struct RetentionDiagnostics {
    /// Distinct retired claims the caller may read that the two historical
    /// legs reach (see `recall`). A lower bound when `saturated`.
    n_evicted_relevant: usize,
    /// `current / (current + n_evicted_relevant)`, where `current` is the
    /// well-matched current candidates (`n_total_candidates`), or the page's
    /// claims on a path with no candidate pool; `1.0` when both are zero. The
    /// most of the relevant record a current-only recall could ever return.
    estimated_retention_ceiling: f64,
    /// The first [`RETENTION_TOP_IDS`] of them, in `historical` order.
    top_evicted_ids: Vec<String>,
    /// A count behind the diagnostic hit a cap, so neither number is exact:
    /// a historical leg returned as many rows as it fetches, the hybrid pool
    /// was saturated (`candidate_pool_saturated`), or, with no candidate
    /// pool, the page was full or not the first one (its claims undercount
    /// `current`).
    saturated: bool,
}

/// Build the diagnostic from the merged, uncapped historical rows.
fn retention_diagnostics(
    evicted: &[HistoricalHit],
    current: i64,
    saturated: bool,
) -> RetentionDiagnostics {
    let n = evicted.len();
    let current = current.max(0) as f64;
    let total = current + n as f64;
    RetentionDiagnostics {
        n_evicted_relevant: n,
        estimated_retention_ceiling: if total == 0.0 { 1.0 } else { current / total },
        top_evicted_ids: evicted
            .iter()
            .take(RETENTION_TOP_IDS)
            .map(|h| h.claim_id.clone())
            .collect(),
        saturated,
    }
}

/// Cut merged historical rows to [`HISTORICAL_CAP`] and scale their scores:
/// `floor` is the lowest score in `results`. When present every score is
/// scaled so the best one is `HISTORICAL_SCORE_CEILING * floor`; with an
/// empty page the leg scores are reported as they are.
fn cap_historical(mut out: Vec<HistoricalHit>, floor: Option<f64>) -> Vec<HistoricalHit> {
    out.truncate(HISTORICAL_CAP);
    if let (Some(floor), Some(best)) = (floor, out.first().map(|h| h.score)) {
        let factor = HISTORICAL_SCORE_CEILING * floor / best;
        for h in &mut out {
            h.score *= factor;
        }
    }
    out
}

/// Merge the two historical legs, best first, uncapped and unscaled.
///
/// - Lineage rows rank by the page position of the current claim their walk
///   started from, then by depth (a direct predecessor of the top hit first);
///   lexical rows keep `ts_rank_cd` order. Each takes `1 / (k + rank)` within
///   its leg, `k` = [`HYBRID_RRF_K`].
/// - A claim both legs reach is kept once, at its better score, as
///   `lineage` (which names its successor) on a tie.
/// - A row whose id is on the page is dropped (both legs read retired rows,
///   so this is defensive).
fn merge_historical(
    page_ids: &[uuid::Uuid],
    lineage: Vec<epigraph_db::repos::PredecessorHit>,
    lexical: Vec<epigraph_db::repos::RetiredLexicalHit>,
) -> Vec<HistoricalHit> {
    let k = HYBRID_RRF_K as f64;
    let on_page = |id: &uuid::Uuid| page_ids.contains(id);

    // The page position of the seed each lineage row descends from: follow
    // `successor_id` up through the returned rows until it names a seed.
    let successor_of: std::collections::HashMap<uuid::Uuid, uuid::Uuid> =
        lineage.iter().map(|h| (h.id, h.successor_id)).collect();
    let hops = lineage.len();
    let root_position = |mut id: uuid::Uuid| -> usize {
        for _ in 0..=hops {
            if let Some(pos) = page_ids.iter().position(|p| *p == id) {
                return pos;
            }
            match successor_of.get(&id) {
                Some(next) => id = *next,
                None => break,
            }
        }
        usize::MAX
    };
    let mut lineage = lineage;
    lineage.sort_by_cached_key(|h| (root_position(h.successor_id), h.depth, h.id));

    let mut by_id: std::collections::HashMap<uuid::Uuid, HistoricalHit> =
        std::collections::HashMap::new();
    let mut take = |id: uuid::Uuid, hit: HistoricalHit| {
        if on_page(&id) {
            return;
        }
        match by_id.get(&id) {
            Some(kept) if kept.score >= hit.score => {}
            _ => {
                by_id.insert(id, hit);
            }
        }
    };
    for (rank, h) in lineage.into_iter().enumerate() {
        take(
            h.id,
            HistoricalHit {
                claim_id: h.id.to_string(),
                content: h.content,
                retired: true,
                successor_id: Some(h.successor_id.to_string()),
                leg: "lineage",
                score: 1.0 / (k + rank as f64 + 1.0),
            },
        );
    }
    for (rank, h) in lexical.into_iter().enumerate() {
        take(
            h.id,
            HistoricalHit {
                claim_id: h.id.to_string(),
                content: h.content,
                retired: true,
                successor_id: h.successor_id.map(|s| s.to_string()),
                leg: "lexical",
                score: 1.0 / (k + rank as f64 + 1.0),
            },
        );
    }

    let mut out: Vec<HistoricalHit> = by_id.into_values().collect();
    out.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| (a.leg != "lineage").cmp(&(b.leg != "lineage")))
            .then_with(|| a.claim_id.cmp(&b.claim_id))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u128) -> uuid::Uuid {
        uuid::Uuid::from_u128(n)
    }

    /// Every case of the shift re-rank on bare ids (`None` stands for a
    /// workflow hit): a source moves to just below its successor, a chain ends
    /// newest first, an off-list successor moves nothing, an already-lower
    /// source is not marked, and a 3-cycle (which the pair index cannot
    /// forbid) still terminates.
    #[test]
    fn derank_below_successors_moves_each_source_below_its_successor() {
        let ids = |v: &[Option<uuid::Uuid>]| v.to_vec();

        let mut page = ids(&[Some(id(1)), None, Some(id(2)), Some(id(3))]);
        let moved = derank_below_successors(&mut page, |x| *x, &[(id(1), id(2))]);
        assert_eq!(page, ids(&[None, Some(id(2)), Some(id(1)), Some(id(3))]));
        assert_eq!(moved, [id(1)].into_iter().collect());

        let mut chain = ids(&[Some(id(1)), Some(id(2)), Some(id(3))]);
        let moved = derank_below_successors(&mut chain, |x| *x, &[(id(1), id(2)), (id(2), id(3))]);
        assert_eq!(chain, ids(&[Some(id(3)), Some(id(2)), Some(id(1))]));
        assert_eq!(moved, [id(1), id(2)].into_iter().collect());

        let mut off = ids(&[Some(id(1)), Some(id(2))]);
        let moved = derank_below_successors(&mut off, |x| *x, &[(id(1), id(9))]);
        assert_eq!(off, ids(&[Some(id(1)), Some(id(2))]));
        assert!(moved.is_empty());

        let mut lower = ids(&[Some(id(2)), Some(id(1))]);
        let moved = derank_below_successors(&mut lower, |x| *x, &[(id(1), id(2))]);
        assert_eq!(lower, ids(&[Some(id(2)), Some(id(1))]));
        assert!(moved.is_empty(), "nothing moved, nothing marked");

        let mut cycle = ids(&[Some(id(1)), Some(id(2)), Some(id(3))]);
        let pairs = [(id(1), id(2)), (id(2), id(3)), (id(3), id(1))];
        let _ = derank_below_successors(&mut cycle, |x| *x, &pairs);
        let mut sorted = cycle.clone();
        sorted.sort();
        assert_eq!(sorted, ids(&[Some(id(1)), Some(id(2)), Some(id(3))]));
    }

    fn pred(n: u128, successor: u128, depth: i32) -> epigraph_db::repos::PredecessorHit {
        epigraph_db::repos::PredecessorHit {
            id: id(n),
            successor_id: id(successor),
            depth,
            content: format!("p{n}"),
            is_current: false,
            created_at: chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
            updated_at: chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
        }
    }

    fn lex(n: u128, successor: Option<u128>) -> epigraph_db::repos::RetiredLexicalHit {
        epigraph_db::repos::RetiredLexicalHit {
            id: id(n),
            content: format!("l{n}"),
            is_current: false,
            created_at: chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
            updated_at: chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
            rank: 0.1,
            successor_id: successor.map(id),
        }
    }

    /// What `recall` serves as `historical`: the merge, then the cap.
    fn assemble_historical(
        page_ids: &[uuid::Uuid],
        lineage: Vec<epigraph_db::repos::PredecessorHit>,
        lexical: Vec<epigraph_db::repos::RetiredLexicalHit>,
        floor: Option<f64>,
    ) -> Vec<HistoricalHit> {
        cap_historical(merge_historical(page_ids, lineage, lexical), floor)
    }

    /// The retention diagnostic counts the whole merged list, not the ten
    /// `historical` keeps; names its first five in that order; and its
    /// ceiling is current / (current + evicted), 1.0 when both are zero.
    #[test]
    fn retention_diagnostics_counts_the_uncapped_merge() {
        let page = [id(100), id(200)];
        let lineage = vec![pred(21, 200, 1), pred(12, 11, 2), pred(11, 100, 1)];
        let mut lexical = vec![lex(11, Some(100)), lex(100, None)];
        lexical.extend((30..42).map(|n| lex(n, None)));
        let merged = merge_historical(&page, lineage, lexical);
        // 3 lineage + 12 lexical; 11 is in both legs, 100 is on the page.
        assert_eq!(merged.len(), 15);

        let d = retention_diagnostics(&merged, 5, true);
        assert_eq!(
            d.n_evicted_relevant, 15,
            "uncapped: more than HISTORICAL_CAP"
        );
        let first_five: Vec<String> = merged.iter().take(5).map(|h| h.claim_id.clone()).collect();
        assert_eq!(d.top_evicted_ids, first_five);
        assert!((d.estimated_retention_ceiling - 0.25).abs() < 1e-12);
        assert!(d.saturated);

        let none = retention_diagnostics(&[], 0, false);
        assert_eq!(none.n_evicted_relevant, 0);
        assert_eq!(none.estimated_retention_ceiling, 1.0);
        assert!(none.top_evicted_ids.is_empty());
        assert_eq!(
            retention_diagnostics(&merged[..2], 0, false).estimated_retention_ceiling,
            0.0,
            "everything relevant is retired"
        );
        assert_eq!(
            retention_diagnostics(&[], -3, false).estimated_retention_ceiling,
            1.0,
            "a negative count is read as zero"
        );
    }

    /// The historical merge: lineage rows follow their seed's page position,
    /// a row both legs reach is kept once as lineage, a page id is never
    /// served, the cut is ten, and every score sits below the page floor in
    /// the merged order.
    #[test]
    fn assemble_historical_merges_dedups_caps_and_stays_below_the_floor() {
        let page = [id(100), id(200)];
        // 21 is a predecessor of the SECOND page hit, 11 of the first, 12 of 11.
        let lineage = vec![pred(21, 200, 1), pred(12, 11, 2), pred(11, 100, 1)];
        let mut lexical = vec![lex(11, Some(100)), lex(100, None)];
        lexical.extend((30..42).map(|n| lex(n, None)));
        let out = assemble_historical(&page, lineage, lexical, Some(0.016));

        assert_eq!(out.len(), HISTORICAL_CAP);
        let order: Vec<String> = out.iter().map(|h| h.claim_id.clone()).collect();
        assert_eq!(order[0], id(11).to_string(), "{order:?}");
        assert_eq!(out[0].leg, "lineage", "a tie keeps lineage");
        assert_eq!(
            out[0].successor_id.as_deref(),
            Some(id(100).to_string().as_str())
        );
        assert!(
            !order.contains(&id(100).to_string()),
            "a page id is never historical"
        );
        assert_eq!(
            order.iter().filter(|c| **c == id(11).to_string()).count(),
            1,
            "deduplicated"
        );
        for w in out.windows(2) {
            assert!(w[0].score >= w[1].score, "ordered by score");
        }
        assert!(out
            .iter()
            .all(|h| h.retired && h.score > 0.0 && h.score < 0.016));
        assert!((out[0].score - HISTORICAL_SCORE_CEILING * 0.016).abs() < 1e-12);

        let unscaled = assemble_historical(&[], Vec::new(), vec![lex(7, None)], None);
        assert_eq!(unscaled.len(), 1);
        assert!((unscaled[0].score - 1.0 / (HYBRID_RRF_K as f64 + 1.0)).abs() < 1e-12);
        assert_eq!(unscaled[0].leg, "lexical");
        assert!(unscaled[0].successor_id.is_none());
    }

    #[test]
    fn parse_agent_filter_none_or_blank_is_unscoped() {
        assert_eq!(parse_agent_filter(None).unwrap(), None);
        assert_eq!(parse_agent_filter(Some("")).unwrap(), None);
        assert_eq!(parse_agent_filter(Some("   ")).unwrap(), None);
    }

    #[test]
    fn parse_agent_filter_accepts_valid_uuid() {
        let u = uuid::Uuid::new_v4();
        assert_eq!(parse_agent_filter(Some(&u.to_string())).unwrap(), Some(u));
    }

    #[test]
    fn parse_agent_filter_rejects_bad_uuid_instead_of_silently_dropping() {
        // A present-but-invalid agent_id MUST error. Silently returning None
        // would widen recall to every agent while the caller believes the
        // results are scoped — a scope bypass.
        assert!(parse_agent_filter(Some("not-a-uuid")).is_err());
    }
}
