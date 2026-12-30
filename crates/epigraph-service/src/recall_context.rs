//! The `recall_with_context` core (backlog e4437f4d): candidate retrieval over
//! every embedded claim, the graph-expansion, rerank, lens, dispute and
//! diversity post-passes, the batched structural context and the audit write,
//! shared by the MCP `recall_with_context` / `claim_context` tools and the HTTP
//! twin `POST /api/v1/recall/context`.
//!
//! See docs/superpowers/specs/2026-05-05-recall-with-context-design.md for the
//! original paragraph-primary design; since drain U082 (backlog a1d89aab) the
//! seed is the whole corpus and paper/section parentage is an enrichment
//! attribute, omitted for a parentless hit.
//!
//! The front ends validate what costs nothing ([`reject_diverse_with_paper_doi_filter`],
//! [`resolve_centroid_dim`]), embed the query, then call
//! [`recall_with_context_post_embed`] through their [`RecallHost`]. The answer
//! is the typed [`RecallWithContextResponse`]; each front end renders it as
//! its transport renders JSON. The parameter type ([`RecallWithContextParams`])
//! is defined here so the tool's advertised schema and the route's request
//! body are one type.

#![allow(clippy::doc_markdown)]

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use epigraph_db::StoredSpace;

use crate::errors::ServiceError;
use crate::recall::{
    write_recall_audit, RecallAuditNotWritten, RecallCoverage, RecallHost, HYBRID_CANDIDATE_POOL,
    RECALL_MATCH_MIN_SIMILARITY,
};

fn invalid_params(msg: impl Into<String>) -> ServiceError {
    ServiceError::InvalidParams(msg.into())
}

/// A `recall_with_context` step failed on the server: the caller reads which
/// step (designed text), and the error itself goes to the server log
/// ([`ServiceError::InternalLogged`]). Each front end renders that split as its
/// transport does (backlog e0f0cb68 (2)).
pub fn recall_fault(step: &str, cause: impl std::fmt::Display) -> ServiceError {
    ServiceError::InternalLogged {
        message: format!("recall_with_context: {step}; the detail is in the server log"),
        cause: cause.to_string(),
    }
}

/// Corpus cardinality reported alongside every `recall_with_context` response.
///
/// PR-09: the claim counts are viewer-scoped, and since migration 246 the
/// paper count is too (`papers` carries `owner_group_id`). `claim_themes` has
/// no tenancy columns (migration 069 registers it `tenancy_exempt`), so the
/// theme count is scoped through its members instead (backlog 408e1f7a): a
/// theme counts when the viewer can read at least one of its current members,
/// the rule `list_themes`' `total` (`ClaimThemeRepository::count_summaries`)
/// applies, so the two report one population.
async fn compute_corpus_scope<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    viewer: &epigraph_db::visibility::Viewer,
) -> Result<CorpusScope, sqlx::Error> {
    // Per spec §3.1 / Locked-in 5.5: corpus_scope always populated on success.
    // One round-trip with subselects to avoid four separate COUNT queries.
    let row = sqlx::query!(
        r#"
        SELECT
          (SELECT COUNT(*) FROM claims c
             WHERE ($1::bool OR c.visibility = 'public'
                    OR c.owner_group_id = ANY($2::uuid[]))) AS claims_total,
          (SELECT COUNT(*) FROM claims c2
             WHERE (c2.properties->>'level')::int = 2
               AND ($1::bool OR c2.visibility = 'public'
                    OR c2.owner_group_id = ANY($2::uuid[]))) AS paragraph_total,
          -- `papers` carries owner_group_id since migration 246 (a team's or
          -- agent's private ingest writes a group row): filtered like the
          -- claim counts above, on top of the row security that admits the
          -- same rows to this stamped read.
          (SELECT COUNT(*) FROM papers p
             WHERE ($1::bool OR p.visibility = 'public'
                    OR p.owner_group_id = ANY($2::uuid[]))) AS paper_total,
          -- `claim_themes` carries no tenancy columns (069 registers it
          -- tenancy_exempt), so a theme is counted through its members: only
          -- when the caller can read at least one current member. An
          -- unscoped count reported the themes made only of claims the
          -- caller cannot read, which list_themes hides (backlog 408e1f7a).
          (SELECT COUNT(*) FROM claim_themes t
             WHERE EXISTS (
                 SELECT 1 FROM claims c3
                  WHERE c3.theme_id = t.id AND c3.is_current
                    AND ($1::bool OR c3.visibility = 'public'
                         OR c3.owner_group_id = ANY($2::uuid[])))) AS themes_total
        "#,
        viewer.bypass_bind(),
        viewer.group_bind().unwrap_or(&[])
    )
    .fetch_one(executor)
    .await?;
    Ok(CorpusScope {
        claims_total: row.claims_total.unwrap_or(0).max(0) as usize,
        paragraph_total: row.paragraph_total.unwrap_or(0).max(0) as usize,
        paper_total: row.paper_total.unwrap_or(0).max(0) as usize,
        themes_total: row.themes_total.unwrap_or(0).max(0) as usize,
    })
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct RecallWithContextParams {
    pub query: String,
    pub limit: Option<u32>,
    pub min_truth: Option<f64>,
    /// Query-embedding dimension. Only `1536` (the default, the
    /// `claims.embedding` column every write path fills) is accepted. `3072`
    /// is refused: `claims.embedding_3072` is offline-only, written by
    /// `epigraph-cli reembed` alone.
    pub centroid_dim: Option<u32>,
    /// Restrict hits to claims a paper with this DOI / document key `asserts`.
    /// Applies to the flat ANN path only: combined with `diverse=true` it is
    /// REJECTED (backlog a2991ea6), because the diverse pipeline's theme
    /// candidate query has no DOI predicate and would silently ignore it.
    pub paper_doi_filter: Option<String>,
    pub siblings_limit: Option<u32>,
    pub corroborates_limit: Option<u32>,
    /// Max epistemic-edge neighbours returned **per relationship** per hit
    /// (supports / refutes / contradicts / specializes / elaborates / cites / qualifies).
    /// Default 4, minimum 1 (0 is raised to 1). Per-relationship rather than
    /// per-hit so a claim with many `supports` edges cannot crowd out its single
    /// `refutes`. The floor keeps `epistemic_edges_total` honest: the total rides
    /// on the returned rows, so a cap of 0 would report `total: 0,
    /// truncated: false` for a hit that has visible neighbours.
    pub epistemic_limit: Option<u32>,
    pub neighbor_paragraphs_limit: Option<u32>,
    /// When `true`, run the diverse retrieval pipeline before structural
    /// enrichment: pull candidates from the most-similar themes and use
    /// submodular [`diverse_select`] to spread the selection across the
    /// theme graph. Mirrors `POST /api/v1/search/semantic?diverse=true`.
    /// Default `false` (existing flat ANN behaviour).
    ///
    /// Falls back to flat ANN if the corpus has no themes yet.
    ///
    /// Rejected together with `paper_doi_filter` (see there).
    ///
    /// [`diverse_select`]: epigraph_engine::diverse_select::diverse_select
    pub diverse: Option<bool>,
    /// Max number of themes to consider in diverse mode. Default 5.
    /// Ignored when `diverse=false`.
    pub max_themes: Option<u32>,
    /// Coverage vs relevance tradeoff for diverse mode. `0.0` = pure
    /// relevance, `1.0` = pure coverage. Default `0.4`. Ignored when
    /// `diverse=false`.
    pub diversity_weight: Option<f32>,
    /// Candidate-pool top-K — the second-stage cutoff after theme
    /// selection. The diverse pipeline first picks the `max_themes`
    /// most-similar themes, then pulls up to this many claims from
    /// them as input to submodular `diverse_select`. Bigger pool =
    /// finer cluster granularity reaches retrieval, at the cost of more
    /// SQL work and a quadratic in-memory similarity matrix.
    ///
    /// Default is
    /// [`DEFAULT_CANDIDATE_POOL`](epigraph_engine::diverse_retrieval::DEFAULT_CANDIDATE_POOL)
    /// (100). Clamped to
    /// [`MAX_CANDIDATE_POOL`](epigraph_engine::diverse_retrieval::MAX_CANDIDATE_POOL)
    /// (1000) to keep the matrix bounded. Ignored when `diverse=false`.
    pub candidate_pool: Option<u32>,
    /// When `true`, widen the flat-ANN candidate pool and re-rank it with a
    /// cross-encoder before structural enrichment. Degrades to plain flat ANN
    /// (a warn, not an error) when no `RERANK_API_KEY` is configured. Default
    /// `false`. Independent of `diverse`; if both set, rerank runs on the
    /// diverse selection's output.
    pub rerank: Option<bool>,
    /// Pool-widening multiplier for `rerank`. Final pool = `limit *
    /// rerank_pool_factor`, clamped to `[limit, 200]`. Default 5. Ignored when
    /// `rerank=false`.
    pub rerank_pool_factor: Option<u32>,
    /// When `true` (and `rerank=true`), run the MiniCheck-style groundedness
    /// gate and DROP passages judged ungrounded. Requires a registered
    /// `LlmProvider`; degrades to annotate-only when none is active. Default
    /// `false`.
    pub groundedness_gate: Option<bool>,
    /// Optional lens frame UUID (from `list_frames`). Must be paired with
    /// `perspective_id`. When both are set, each returned hit carries an
    /// additive `lensed_belief` computed under that `(frame, perspective)` lens.
    /// Retrieval and rerank stay on similarity; `min_truth` stays UNLENSED —
    /// since backlog `14b98adc` it gates on the global DS pignistic probability
    /// (`belief_score`), which is a different value from `lensed_belief` and
    /// from the raw `truth_value` the gate used to read.
    pub frame_id: Option<String>,
    /// Optional lens perspective UUID (from `list_perspectives`). Must be paired
    /// with `frame_id`. The perspective's source/locality reliability re-weights
    /// each hit's BBAs on-read.
    pub perspective_id: Option<String>,
    /// Optional. `true` adds to each hit you can fold `lensed_belief` with
    /// `kind` `"viewer"`: the claim's belief folded on read from every input
    /// YOU may read, including inputs narrower than the claim (an edge
    /// co-owned by two of your groups) that the shared belief never folds.
    /// Absent on a compound hit (a paragraph with atoms) or one with no input
    /// you may read.
    /// Never stored; retrieval, rerank and `min_truth` stay on the shared
    /// belief. Cannot be combined with `frame_id` or `perspective_id`.
    pub viewer_lens: Option<bool>,
    /// When set, after the normal ANN seed retrieval, follow outgoing
    /// supports/corroborates/elaborates edges up to this many hops from each
    /// ANN seed and fold the reached claims into the candidate pool (deduped
    /// against the seeds), reranked by
    /// `similarity * (1 + 0.1 * in_epistemic_degree)` before the usual
    /// `min_truth`/context-enrichment pipeline runs. `None` (the default)
    /// preserves today's flat-ANN-only behaviour byte-for-byte. Clamped to
    /// `[1, 4]` to match the `traverse` MCP tool's depth bound. Composes with
    /// `diverse`/`rerank` — expansion runs on whichever seed pool those
    /// stages already produced.
    pub graph_expansion_depth: Option<u32>,
    /// When `true`, drop hits that are actively contested (any `is_current`
    /// claim `contradicts`/`refutes` them). Applied AFTER ranking and context
    /// enrichment, so a page may come back short rather than back-filling with
    /// worse-ranked material. Default `false`: contested hits are returned,
    /// annotated with `dispute_count` / `is_contested` / `contesting_claim_ids`.
    #[serde(default)]
    pub exclude_contested: bool,
    /// Optional RFC3339 creation-time window. When set, the candidate pool on
    /// EVERY retrieval surface — flat ANN, the diverse/theme pipeline, and
    /// graph expansion — is narrowed to claims with
    /// `created_at >= since`, in SQL, before each surface's `LIMIT`, so no
    /// hit older than `since` can reach the caller on any path.
    ///
    /// **Completeness caveat on `diverse=true`.** The theme *shortlist* is
    /// chosen by centroid similarity before the window is applied, so a theme
    /// holding only pre-window claims still consumes one of `max_themes`
    /// slots and the page can come back SHORT of `limit`. Nothing pre-window
    /// leaks; the result may just be less complete than an unwindowed diverse
    /// call would suggest. Set `diverse=false` for a windowed query that must
    /// be exhaustive.
    ///
    /// **Boundary: the window constrains top-level HITS, not their CONTEXT.**
    /// `atoms`, `siblings`, `corroborates`, `epistemic_edges`,
    /// `neighbor_paragraphs`, `section` and `paper` are deliberately NOT
    /// filtered. A two-year-old supporting paragraph is legitimate evidence
    /// for a claim created yesterday; dropping it would remove the caller's
    /// ability to see *why* a recent hit is believed, which is the opposite of
    /// what this parameter is for.
    /// "What changed since T" is a question about hits; the reasons a hit is
    /// believed are older than the change by construction.
    ///
    /// Filters on creation time, never `updated_at` — belief recomputation
    /// rewrites `updated_at` without changing content. Default: no window,
    /// and no window is ever applied implicitly.
    #[serde(default)]
    pub since: Option<chrono::DateTime<chrono::Utc>>,
    /// SHAPE-CHANGING OPT-IN. When `true`, REPLACE the flat `results` array with an
    /// `epistemic_partition` object grouping the same hits into `confirmed`
    /// (`belief_score` at or above the served belief profile's
    /// `gates.confirmed_score`, default 0.75, and not contested), `open_question`
    /// (`is_contested` — any live `contradicts`/`refutes`), and `uncertain`
    /// (everything else). The score is each hit's `belief_score`, the same
    /// value `min_truth` gates on, not its authored `truth_value`. Contest is
    /// checked FIRST, so a high-scoring paragraph
    /// carrying a live refutation is reported as an open question rather than
    /// as confirmed.
    ///
    /// Ranking is UNCHANGED: each bucket keeps the order the flat list would
    /// have had, and the union of the three buckets is exactly the flat list.
    /// This regroups the page; it does not filter or re-rank it, and it runs
    /// after every other post-filter (`min_truth`, `exclude_contested`), so
    /// the returned SET is identical with and without it.
    ///
    /// `results` is OMITTED when this is true. Default `false`: output is
    /// byte-identical to `recall_with_context` without this parameter.
    #[serde(default)]
    pub epistemic_partition: bool,
    /// Optional intra-result diversity constraint, as a COSINE DISTANCE in
    /// `(0.0, 2.0]`. When set, a greedy MMR pass walks the ranked page
    /// top-down and DROPS any hit sitting closer than this to a hit already
    /// kept above it, so a query cannot come back as ten paraphrases of one
    /// paragraph. `0.15` is a reasonable starting value.
    ///
    /// Measured in the SAME vector space the retrieval used, the 1536-d
    /// `claims.embedding` that `centroid_dim_used` names (the 3072-d column is
    /// offline-only and never retrieved here, backlog c54590e7).
    ///
    /// SHRINKS the page rather than back-filling: with `rerank=false` the
    /// candidate pool is exactly `limit`, so there is nothing below to promote.
    /// Same contract as `exclude_contested`. (`min_truth` differs: it runs
    /// before the cut to `limit` and back-fills from the retrieved pool.)
    ///
    /// Hits whose distance cannot be MEASURED are always KEPT — a paragraph
    /// with no vector in the searched column is not known to be near anything.
    ///
    /// Runs LAST, after `min_truth` and `exclude_contested`, so only a hit
    /// that is ITSELF being returned can suppress another. Ordering it
    /// earlier would let a paragraph
    /// those filters are about to discard evict its surviving near-duplicate on
    /// the way out — which makes switching on a de-duplication filter DELETE a
    /// hit rather than merely de-duplicate.
    ///
    /// A value outside the range is REJECTED, not clamped. Default: no
    /// diversity filtering.
    #[serde(default)]
    pub diversity_radius: Option<f64>,
    /// When `true`, REORDER the page so hits that share a `decomposes_to`
    /// parent (the atoms of one compound claim, the paragraphs of one
    /// section) come back adjacent, each group at the rank of its
    /// best-ranked member and in rank order within it (backlog 4e856a99).
    /// Each hit with a visible parent then carries `parent_claim_id`; a hit
    /// with none keeps its own rank. A hit with several parents is grouped
    /// under its first by `(created_at, id)`.
    ///
    /// Regroups, never filters: the returned SET is identical with and
    /// without it. Runs after every post-filter (`min_truth`,
    /// `exclude_contested`, `diversity_radius`), so grouping cannot change
    /// which hits survive, and before `epistemic_partition`, whose buckets
    /// keep the grouped order. Default `false`: hit order and shape are
    /// unchanged.
    #[serde(default)]
    pub group_by_parent: bool,
    /// Embedding space to search, by registered name. Omit for the default,
    /// `openai-3-small-1536`. Another space is searched only when this server
    /// has its embedding provider (rejected otherwise, never answered from the
    /// default); it is echoed as `space`, and `centroid_dim_used` is its
    /// dimension. Rejected with `diverse=true`, which reads theme centroids
    /// only the default space has, and with `centroid_dim`.
    #[serde(default)]
    pub space: Option<String>,
}

/// The audit row's `params`, with the searched space when it is not the
/// default: it changes which claims came back. A row without the key searched
/// the default, as every row before the parameter existed did.
fn audit_params(space: Option<&StoredSpace>, mut params: serde_json::Value) -> serde_json::Value {
    if let Some(space) = space {
        params["space"] = space.name().into();
    }
    params
}

/// Spawn the fire-and-forget recall audit write (backlog 8cbffa0e).
///
/// Shared by the empty-result early return and the main path so the two
/// cannot drift. A zero-result recall is deliberately logged too: "this query
/// returned nothing at that time" is exactly the kind of claim an audit needs
/// to be able to settle.
///
/// The id is minted by the caller rather than read back from the insert,
/// because the write is not awaited. It is tracked, though: it runs on the
/// host's [`RecallHost::spawn_detached`]; the MCP host's is the server's
/// tracked set, which the stdio entry point drains before the process exits.
fn spawn_recall_audit(
    host: &impl RecallHost,
    event_id: Uuid,
    principal: Option<Uuid>,
    query: &str,
    pgvec: &str,
    params_json: serde_json::Value,
    returned_claim_ids: Vec<Uuid>,
) {
    let query = query.to_string();
    let pgvec = pgvec.to_string();
    let scoped = host.audit_scoped();
    // Through the host (backlog 8a23217d): the MCP host runs it on the
    // server's tracked set, which the stdio entry point waits for before it
    // exits, so a session that recalls and closes at once still leaves its
    // audit row.
    host.spawn_detached(async move {
        // Resolved inside the spawn: everything this needs is owned, so nothing
        // here borrows the request. The group lookup (a viewer resolve and one
        // stamped SELECT, never a mint, #493) and the insert on that same
        // stamped transaction stay off the response path.
        // `058_recall_events.sql`'s own table comment is the contract: "never
        // blocks a recall".
        let written = write_recall_audit(scoped.as_ref(), principal, |owner_group_id| {
            epigraph_db::NewRecallEvent {
                id: event_id,
                // The REQUEST principal, not the process identity. See
                // `recall_audit_owner_group`.
                agent_id: principal,
                tool: "recall_with_context".to_string(),
                query_text: query,
                query_pgvector: Some(pgvec),
                params: params_json,
                returned_claim_ids,
                owner_group_id: Some(owner_group_id),
            }
        })
        .await;
        match written {
            Ok(_) => {}
            Err(RecallAuditNotWritten::Unresolved(e)) => tracing::warn!(
                reason = %e,
                "recall_with_context audit skipped rather than widened"
            ),
            Err(RecallAuditNotWritten::Write(e)) => tracing::warn!(
                error = %e,
                "recall_with_context audit log failed; recall unaffected"
            ),
        }
    });
}

#[derive(Debug, Clone, Serialize)]
pub struct RecallWithContextResponse {
    /// The flat ranked page. `None` — and therefore absent from the JSON —
    /// exactly when `epistemic_partition=true` replaced it with the bucketed
    /// shape below. `Some(vec![])` still serializes as `"results": []`, so a
    /// zero-hit recall is unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub results: Option<Vec<RecallHit>>,
    /// The same page regrouped by epistemic status (backlog e7736ff6).
    /// Present only when the caller asked for it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epistemic_partition: Option<crate::recall::EpistemicPartition<RecallHit>>,
    pub corpus_scope: CorpusScope,
    pub centroid_dim_used: u32,
    /// The embedding space searched. Present exactly when it is not the
    /// default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub space: Option<String>,
    /// How many retrieved candidates the `min_truth` belief floor dropped
    /// (backlog 75920ad6), counted over every candidate this request
    /// retrieved, not only the returned page (backlog d830c073): the floor
    /// runs BEFORE the cut to `limit`, and a dropped candidate's slot is
    /// back-filled from the ranked candidates behind it. The retrieved set is
    /// `limit` candidates on the default flat path, the over-fetched pool
    /// with `rerank`, and the expanded set with `graph_expansion_depth`.
    /// Counts only that gate: a hit removed by `exclude_contested` or
    /// `diversity_radius`, or one whose row vanished mid-request, is not
    /// counted. `0` when the floor dropped nothing, including when there were
    /// no candidates at all.
    pub below_confidence_floor: usize,
    /// `true` exactly when candidates WERE retrieved but none cleared the
    /// `min_truth` floor: "relevant material exists, none believed enough",
    /// as distinct from "nothing relevant" (`false` with
    /// `below_confidence_floor: 0`). Since the floor runs before the cut, it
    /// means no retrieved candidate cleared it, not only none on the page.
    /// Read from the floor alone, so a page later emptied by
    /// `exclude_contested` or `diversity_radius` is not reported as
    /// insufficient confidence.
    pub insufficient_confidence: bool,
    /// Well-matched candidates in the pool this search drew from, before the
    /// cut to `limit` (backlog 8c511f13): embedded claims the viewer can read,
    /// inside `paper_doi_filter` / `since`, with similarity at least
    /// [`RECALL_MATCH_MIN_SIMILARITY`]. Dense only, unlike `recall`'s field of
    /// the same name: this search has no lexical leg, so a text-only match can
    /// never be returned and is not counted. The pool is the nearest
    /// [`HYBRID_CANDIDATE_POOL`] claims, or the rerank pool when that is larger.
    ///
    /// The three coverage fields are present together, on the flat path only:
    /// absent for every `diverse=true` request, its flat fallback included.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub n_total_candidates: Option<i64>,
    /// The share of `n_total_candidates` this response returns, in [0, 1];
    /// 1.0 when there are none. An upper bound when `candidate_pool_saturated`
    /// is set, since the total is then a lower bound.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage_rate: Option<f64>,
    /// The true total may be higher than `n_total_candidates`: every row of a
    /// full pool cleared the floor, or the kNN's exact retry timed out.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_pool_saturated: Option<bool>,
    /// Id the audit row for this retrieval is written under (backlog
    /// 8cbffa0e), so a caller can cite which recall fed a downstream decision.
    ///
    /// The id is minted BEFORE the write, and the write is asynchronous and
    /// best-effort, so an id is not proof that a row exists: the row is dropped
    /// (logged server-side, never widened) when the caller has no live
    /// membership of its own personal group — a recall never provisions one
    /// (#493) — when the process has no `ScopedPool`, or when the insert fails.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recall_event_id: Option<String>,
    /// `candidate_state` when that optional read failed, so no claim on this
    /// page is marked as waiting or rejected; absent otherwise. The page's
    /// other optional reads (lens, dispute, parents) are only logged when they
    /// fail, not named here.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub degraded: Vec<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecallHit {
    /// The hit's claim id. Named for the paragraph-primary design it predates
    /// (and kept, since every consumer reads it): since drain U082 a hit can
    /// be any embedded claim — a paragraph, an atom, a section, a workflow
    /// step, a `submit_claim` / `memorize` claim.
    pub paragraph_id: Uuid,
    pub paragraph_content: String,
    /// `candidate` or `rejected` while the hit is not committed (migration 417),
    /// absent once it is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_state: Option<String>,
    pub similarity: f64,
    /// Cross-encoder relevance score; `None` when rerank was off/skipped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rerank_score: Option<f64>,
    /// Groundedness verdict (`"grounded"`/`"ungrounded"`); `None` when the gate
    /// was off/skipped. Surfaced alongside, NOT instead of, belief/truth.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<epigraph_engine::rerank::Groundedness>,
    /// Per-hit belief under the requested lens: `(frame, perspective)`, or the
    /// caller's own (`viewer_lens`), which a compound hit or one with no input
    /// the caller may read does not have. Present only when a lens was supplied; omitted (not null) otherwise so a
    /// lens-free recall is byte-identical to today. Surfaced ALONGSIDE the
    /// global `truth_value`, not instead of it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lensed_belief: Option<crate::lens::LensedBelief>,
    /// The paragraph claim's independently authored `claims.truth_value`,
    /// reported unchanged. NOT what `min_truth` gates on — see `belief_score`.
    pub truth_value: f64,
    /// The scalar `min_truth` was actually compared against (backlog
    /// `14b98adc`): the UNLENSED Dempster–Shafer pignistic probability when the
    /// paragraph carries a DS cache, and `truth_value` when it does not.
    ///
    /// Equality with `truth_value` means "no DS state, the gate fell back".
    /// Distinct from `lensed_belief`, which is a per-perspective annotation and
    /// gates nothing.
    pub belief_score: f64,
    /// The paper that `asserts` this hit (an `ingest_document` paragraph,
    /// section or atom). OMITTED — never `null`, never fabricated — for a hit
    /// with no paper attribution: a `submit_claim` / `memorize` claim, a
    /// workflow step. Since drain U082 (backlog a1d89aab) parentage is an
    /// enrichment attribute, not an eligibility filter.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paper: Option<PaperMeta>,
    /// The level-1 section this hit decomposes from; `null` when there is
    /// none (every non-paragraph hit, and a paragraph with no section). Kept
    /// serialized as `null`, as it always was, so existing paragraph hits
    /// keep the same key set; only `paper` changed shape in drain U082.
    pub section: Option<SectionMeta>,
    pub atoms: Vec<AtomChild>,
    pub atoms_total: usize,
    pub atoms_truncated: bool,
    pub siblings: Vec<SiblingParagraph>,
    pub siblings_total: usize,
    pub siblings_truncated: bool,
    pub corroborates: Vec<CorroboratesEdge>,
    pub corroborates_total: usize,
    pub corroborates_truncated: bool,
    /// Epistemic-edge neighbours (supports / refutes / contradicts / specializes /
    /// elaborates / cites / qualifies), capped at `epistemic_limit` PER RELATIONSHIP.
    /// `direction` is from this paragraph's view: incoming `refutes` = "is refuted
    /// by", incoming `qualifies` = "is qualified by" (a scope caveat).
    /// Always serialized (like `corroborates`), so an empty list means "none
    /// visible", not "not computed" (backlog 922a1e54).
    pub epistemic_edges: Vec<EpistemicEdgeNeighbor>,
    /// Every epistemic neighbour visible to the caller, across relationships,
    /// before the per-relationship cap.
    pub epistemic_edges_total: usize,
    pub epistemic_edges_truncated: bool,
    pub neighbor_paragraphs: Vec<NeighborParagraph>,
    pub neighbor_paragraphs_total: usize,
    pub neighbor_paragraphs_truncated: bool,
    /// Number of `is_current` claims contesting this paragraph via
    /// `contradicts`/`refutes` (backlog 34d3400d). `0` when uncontested.
    /// Uncapped, unlike `contesting_claim_ids`.
    #[serde(skip_serializing_if = "crate::recall::is_zero_u32")]
    pub dispute_count: u32,
    /// `true` iff `dispute_count > 0`. Surfaced ALONGSIDE `truth_value`, not
    /// instead of it — contested means unsettled, not false.
    #[serde(skip_serializing_if = "crate::recall::is_false")]
    pub is_contested: bool,
    /// The three strongest contesters (by their own `truth_value`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub contesting_claim_ids: Vec<Uuid>,
    /// `claims.created_at` for this paragraph — its creation instant, not
    /// `updated_at` and not the request time. `Option` +
    /// `skip_serializing_if` so an unresolvable row omits the key instead of
    /// reporting a fabricated timestamp.
    ///
    /// Surfaced on every hit whether or not `since` was supplied: the caller
    /// needs the signal to arbitrate between a stale and a current memory
    /// even when it did not ask for a window.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The `decomposes_to` parent this hit was grouped under. Present only
    /// with `group_by_parent=true` and only for a hit with a visible parent;
    /// omitted otherwise, so a default page keeps its shape.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_claim_id: Option<Uuid>,
}

/// The id and the `candidate_state` field of every claim `hits` give whose
/// query does not already leave out what is not committed.
fn candidate_marks(
    hits: &mut [RecallHit],
) -> impl Iterator<Item = (Uuid, &mut Option<String>)> + '_ {
    hits.iter_mut().flat_map(|h| {
        std::iter::once((h.paragraph_id, &mut h.candidate_state))
            .chain(
                h.section
                    .iter_mut()
                    .map(|s| (s.section_id, &mut s.candidate_state)),
            )
            .chain(
                h.atoms
                    .iter_mut()
                    .map(|a| (a.atom_id, &mut a.candidate_state)),
            )
            .chain(
                h.siblings
                    .iter_mut()
                    .map(|s| (s.paragraph_id, &mut s.candidate_state)),
            )
            .chain(
                h.neighbor_paragraphs
                    .iter_mut()
                    .map(|n| (n.paragraph_id, &mut n.candidate_state)),
            )
    })
}

impl crate::recall::RecallGatedSignals for RecallHit {
    /// `belief_score`: the value `min_truth` compared against for this hit.
    fn gated_score(&self) -> f64 {
        self.belief_score
    }
    fn is_contested(&self) -> bool {
        self.is_contested
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PaperMeta {
    pub paper_id: Uuid,
    pub doi: Option<String>,
    pub title: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SectionMeta {
    pub section_id: Uuid,
    pub content: String,
    /// `candidate` or `rejected` while the section is not committed (migration 417),
    /// absent once it is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_state: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AtomChild {
    pub atom_id: Uuid,
    pub content: String,
    /// The atom's independently authored `claims.truth_value`, reported
    /// unchanged.
    pub truth_value: f64,
    /// The atom's effective belief, on the same scale as the hit's own
    /// `belief_score`: its DS pignistic probability when it carries a DS
    /// cache, else `truth_value`. Equality with `truth_value` means "no DS
    /// state". This is what lets a reader of a compound hit see which atom
    /// carries the doubt: the authored values say what was asserted, this says
    /// what the evidence now supports.
    pub belief_score: f64,
    pub bridge_to_paragraphs: Vec<Uuid>,
    /// `candidate` or `rejected` while the atom is not committed (migration 417),
    /// absent once it is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_state: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SiblingParagraph {
    pub paragraph_id: Uuid,
    pub content: String,
    pub truth_value: f64,
    /// `candidate` or `rejected` while the paragraph is not committed (migration 417),
    /// absent once it is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_state: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CorroboratesEdge {
    pub claim_id: Uuid,
    pub content: String,
    pub similarity: f64,
    pub paper_doi: Option<String>,
}

/// Epistemic relationship types carried through structural context assembly
/// (in addition to the corroborates edges handled separately above).
///
/// Deliberately excludes `decomposes_to` and `continues_argument`: those are
/// document-skeleton structure, already carried by their own context fields,
/// and counting them here would double-report the skeleton as argument.
const EPISTEMIC_EDGE_RELATIONSHIPS: &[&str] = &[
    "supports",
    "refutes",
    "contradicts",
    "specializes",
    "elaborates",
    "cites",
    // A scope caveat ("A bounds the conditions under which B applies"; backlog
    // 99582af7) travels with the claim it bounds, so a reader of the hit also
    // reads where it does not hold. Belief-neutral, so not in `is_contested`.
    "qualifies",
];

/// Whether a returned epistemic-edge hit is the source or the target of the
/// edge. This matters because e.g. "refutes" read backwards means "is
/// refuted by".
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EdgeDirection {
    Outgoing,
    Incoming,
}

#[derive(Debug, Clone, Serialize)]
pub struct EpistemicEdgeNeighbor {
    pub claim_id: Uuid,
    pub content: String,
    pub relationship: String,
    pub direction: EdgeDirection,
    pub truth_value: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct NeighborParagraph {
    pub paragraph_id: Uuid,
    pub content: String,
    pub truth_value: f64,
    pub paper: PaperMeta,
    pub via: Vec<NeighborPath>,
    /// `candidate` or `rejected` while the paragraph is not committed (migration 417),
    /// absent once it is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_state: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NeighborPath {
    ContinuesArgument,
    AtomBridge {
        atom_id: Uuid,
    },
    AtomAtomBridge {
        atom_a: Uuid,
        atom_b: Uuid,
        relationship: String,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct CorpusScope {
    pub claims_total: usize,
    pub paragraph_total: usize,
    pub paper_total: usize,
    /// Themes with at least one current member the caller can read: the
    /// population `list_themes` pages through, not every theme row.
    pub themes_total: usize,
}

/// Weight applied to `in_epistemic_degree` in the graph-expansion rerank
/// formula: `similarity * (1 + GRAPH_EXPANSION_DEGREE_WEIGHT * in_degree)`.
/// Matches the coefficient named in claim 29e789fd's design sketch.
const GRAPH_EXPANSION_DEGREE_WEIGHT: f64 = 0.1;

/// Stage 4 of [`recall_with_context_post_embed`]: fold graph-reachable
/// claims into the ANN seed pool and rerank the combined set.
///
/// 1. BFS up to `depth` hops (clamped `[1,4]`) from every seed in `seeds`,
///    following outgoing supports/corroborates/elaborates edges
///    ([`epigraph_db::EXPANSION_RELATIONSHIPS`]) — the same edge-walk
///    `traverse` does internally, reproduced directly against
///    `ClaimRepository`/`EdgeRepository` rather than round-tripping the MCP
///    tool layer (which only takes a single relationship string and returns
///    a serialized `CallToolResult`).
/// 2. Dedup: a claim already in `seeds` is never added a second time as an
///    expansion hit, even if graph-reachable from another seed. Every level is
///    emitted, matching both ANN seed surfaces, which seed on the whole corpus
///    since drain U082 (the level-2 emission filter of backlog `4e856a99` was
///    removed with it).
/// 3. Assign each expanded claim a base "similarity" derived from the
///    HIGHEST-similarity seed in the whole seed set, decayed by the hop
///    count at which BFS first reached the claim
///    (`best_seed_similarity * 0.7^hops`) — expanded claims have no ANN
///    score of their own, and this keeps them rankable alongside direct
///    hits while ranking closer expansions above farther ones. This is a
///    conservative approximation, not a true per-path "closest reaching
///    seed" score: `graph_expand_seeds`' BFS reports hop count from the
///    frontier as a whole, not which specific seed a given path originated
///    from, so the single highest seed similarity is used as an upper bound
///    for every expanded claim rather than tracking per-seed provenance.
/// 4. Rerank the combined (seed ∪ expansion) set by
///    `similarity * (1 + 0.1 * in_epistemic_degree)`, where
///    `in_epistemic_degree` is the claim's in-degree over the full
///    `link_epistemic` allowlist ([`epigraph_db::EPISTEMIC_RELATIONSHIPS`] —
///    all 7 types, not just the 3 traversal types: a claim's authority is a
///    function of everyone who has weighed in on it, including
///    `contradicts`/`refutes`, not only the reinforcing subset), computed in
///    one batched `GROUP BY` query
///    ([`epigraph_db::ClaimRepository::in_epistemic_degree_batch`]) — not
///    one query per claim.
async fn apply_graph_expansion(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    seeds: Vec<epigraph_db::ClaimEmbeddingHit>,
    depth: u32,
    since: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<Vec<epigraph_db::ClaimEmbeddingHit>, ServiceError> {
    let seed_ids: Vec<Uuid> = seeds.iter().map(|h| h.claim_id).collect();
    let seed_similarity: std::collections::HashMap<Uuid, f64> =
        seeds.iter().map(|h| (h.claim_id, h.similarity)).collect();

    // Expansion output is folded into `raw_hits`, i.e. into the TOP-LEVEL
    // results — so it is a candidate-producing surface, not a context
    // surface, and every row it contributes must satisfy the window. The
    // walk itself is not pruned (an old claim may bridge to a new one); only
    // the emitted destinations are, and only in-window destinations consume
    // the expansion budget.
    let expansion = epigraph_db::ClaimRepository::graph_expand_seeds_since_conn(
        &mut *conn, viewer, &seed_ids, depth, since,
    )
    .await
    .map_err(|e| recall_fault("graph expansion could not traverse from the seed claims", e))?;

    // No level filter on the emitted rows. Backlog 4e856a99 added one
    // (`ClaimRepository::paragraph_level_ids`, removed with it) so that
    // expansion could not promote an atom
    // while both ANN seed surfaces were level=2 only. Since drain U082
    // (backlog a1d89aab; operator ruling 2026-10-14) both seed surfaces draw
    // from the whole corpus, so the rule that kept expansion consistent with
    // them is now "no level filter" too: an atom reached by a supports edge is
    // exactly as eligible as an atom reached by the kNN.

    // Best (highest) decayed score per expanded claim, in case it's
    // reachable from more than one seed at different hop counts / seed
    // similarities. graph_expand_seeds already dedupes to each claim's
    // SHORTEST hop count overall, but that shortest path may not originate
    // from the highest-similarity seed, so we still need a max-fold here
    // rather than trusting hop count alone as the tiebreak.
    const HOP_DECAY: f64 = 0.7;
    let mut expanded_similarity: std::collections::HashMap<Uuid, f64> =
        std::collections::HashMap::new();
    for hit in &expansion {
        // graph_expand_seeds reports hops from the frontier as a whole, not
        // per-originating-seed, so approximate the base with the highest
        // seed similarity available — a conservative upper bound that still
        // makes expanded claims rank below their strongest supporting seed
        // once hop decay is applied.
        let best_seed_similarity = seed_similarity.values().cloned().fold(0.0_f64, f64::max);
        let score = best_seed_similarity * HOP_DECAY.powi(hit.hops);
        expanded_similarity
            .entry(hit.claim_id)
            .and_modify(|s| *s = s.max(score))
            .or_insert(score);
    }

    let mut combined = seeds;
    for (claim_id, similarity) in expanded_similarity {
        combined.push(epigraph_db::ClaimEmbeddingHit {
            claim_id,
            similarity,
        });
    }

    if combined.is_empty() {
        return Ok(combined);
    }

    let all_ids: Vec<Uuid> = combined.iter().map(|h| h.claim_id).collect();
    let degree = epigraph_db::ClaimRepository::in_epistemic_degree_batch(conn, viewer, &all_ids)
        .await
        .map_err(|e| recall_fault("could not read the candidates' epistemic degree", e))?;

    combined.sort_by(|a, b| {
        let score = |h: &epigraph_db::ClaimEmbeddingHit| {
            let d = degree.get(&h.claim_id).copied().unwrap_or(0) as f64;
            h.similarity * (1.0 + GRAPH_EXPANSION_DEGREE_WEIGHT * d)
        };
        score(b)
            .partial_cmp(&score(a))
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    Ok(combined)
}

/// The flat kNN's candidate pool, kept for the response's coverage fields.
struct CoveragePool {
    candidates: epigraph_db::HybridCandidates,
    /// The pool's well-matched claims.
    matched: std::collections::HashSet<Uuid>,
}

impl CoveragePool {
    fn coverage(&self, returned: &[RecallHit]) -> RecallCoverage {
        let returned_matched = returned
            .iter()
            .filter(|h| self.matched.contains(&h.paragraph_id))
            .count();
        RecallCoverage::new(returned_matched, self.candidates)
    }
}

/// Refuse `diverse=true` together with `paper_doi_filter`.
///
/// The diverse pipeline draws its candidates from the selected themes
/// (`claims_in_themes_at_dim_since`), which has no DOI predicate, so the filter
/// used to be dropped without a word and the caller got claims from any paper
/// while believing the result was scoped to one. Refused, as `recall` refuses
/// `theme_id` beside `include_workflows`, until the predicate is wired.
pub fn reject_diverse_with_paper_doi_filter(
    params: &RecallWithContextParams,
) -> Result<(), ServiceError> {
    if params.diverse.unwrap_or(false) && params.paper_doi_filter.is_some() {
        return Err(invalid_params(
            "paper_doi_filter cannot be combined with diverse=true: the diverse pipeline \
             selects candidates by theme and cannot restrict them to one paper. Drop \
             paper_doi_filter, or set diverse=false for a paper-scoped search.",
        ));
    }
    Ok(())
}

/// Refuse what a space other than the default cannot serve: `diverse`, whose
/// theme centroids exist only in the default space, and `centroid_dim`, which
/// chooses between the default space's columns.
///
/// # Errors
/// [`ServiceError::InvalidParams`] naming the refused option, or when `space`
/// is not the space `params` names.
pub fn reject_space_combinations(
    params: &RecallWithContextParams,
    space: Option<&StoredSpace>,
) -> Result<(), ServiceError> {
    crate::spaces::require_named_space(params.space.as_deref(), space)?;
    crate::spaces::refuse_default_space_only(
        space,
        params.diverse.unwrap_or(false),
        "diverse=true",
        "theme centroids",
    )?;
    crate::spaces::refuse_default_space_only(
        space,
        params.centroid_dim.is_some(),
        "centroid_dim",
        "the columns it selects between",
    )
}

/// The `centroid_dim` a recall reads: online recall reads only
/// `claims.embedding` (1536-d), the column every write path fills (backlog
/// c54590e7). `embedding_3072` has one writer, the offline `epigraph-cli
/// reembed`, so a recall over it missed every claim written since the last
/// re-embed; it is kept for offline comparison and no longer auto-detected or
/// accepted here. 3072 is refused rather than ignored, so a caller who asks for
/// it is told instead of silently served 1536.
///
/// Run before the query is embedded, so a refused value costs no embedding.
///
/// # Errors
/// [`ServiceError::InvalidParams`] for any value but 1536.
pub fn resolve_centroid_dim(params: &RecallWithContextParams) -> Result<u32, ServiceError> {
    match params.centroid_dim {
        None | Some(1536) => Ok(1536),
        Some(3072) => Err(invalid_params(
            "centroid_dim=3072 is offline-only: claims.embedding_3072 is written only by \
             `epigraph-cli reembed`, so it misses every claim written since the last \
             re-embed; omit centroid_dim (recall reads the 1536-d embedding)",
        )),
        Some(d) => Err(invalid_params(format!(
            "centroid_dim must be 1536 (got {d}); omit it for the default"
        ))),
    }
}

/// Everything `recall_with_context` does after the query is embedded: the
/// defaults and clamps, the optional `(frame, perspective)` lens (resolved and
/// existence-checked ONCE, before the page loop, so a bad lens fails fast and
/// the bounded post-pass never round-trips the repo per claim for existence),
/// then [`recall_with_context_core`].
///
/// `centroid_dim` is [`resolve_centroid_dim`]'s answer, `space`
/// [`crate::spaces::resolve_space`]'s, and `pgvec` the query embedded in that
/// space, as a pgvector literal.
///
/// # Errors
/// [`ServiceError::InvalidParams`] for a rejected parameter or lens; whatever
/// `host.read_as` refuses with; [`ServiceError::InternalLogged`] for a failed
/// pipeline step.
pub async fn recall_with_context_post_embed(
    host: &impl RecallHost,
    viewer: &epigraph_db::visibility::Viewer,
    params: &RecallWithContextParams,
    centroid_dim: u32,
    space: Option<&StoredSpace>,
    pgvec: &str,
) -> Result<RecallWithContextResponse, ServiceError> {
    let limit = params.limit.unwrap_or(10).clamp(1, 50);
    let min_truth = params.min_truth.unwrap_or(0.3);
    let siblings_limit = params.siblings_limit.unwrap_or(8);
    let corroborates_limit = params.corroborates_limit.unwrap_or(4);
    let epistemic_limit = params.epistemic_limit.unwrap_or(4).max(1);
    let neighbor_paragraphs_limit = params.neighbor_paragraphs_limit.unwrap_or(16);

    // Before `resolve_lens`, whose existence reads a refused pair must not reach.
    crate::lens::wants_viewer_lens(
        params.viewer_lens,
        params.frame_id.as_deref(),
        params.perspective_id.as_deref(),
    )?;
    let lens =
        crate::lens::resolve_lens(params.frame_id.as_deref(), params.perspective_id.as_deref())?;
    if let Some((frame_id, perspective_id)) = lens {
        let mut read = host.read_as(viewer, "recall_with_context").await?;
        crate::lens::validate_lens_exists(&mut read, viewer, frame_id, perspective_id).await?;
        read.commit().await.map_err(crate::errors::db_fault)?;
    }

    recall_with_context_core(
        host,
        viewer,
        params,
        centroid_dim,
        space,
        pgvec,
        limit,
        min_truth,
        siblings_limit,
        corroborates_limit,
        epistemic_limit,
        neighbor_paragraphs_limit,
        lens,
        None,
    )
    .await
}

/// The retrieval-and-enrichment pipeline behind `recall_with_context`, and,
/// with `pinned`, behind `claim_context`.
///
/// `pinned = Some(id)` replaces the candidate retrieval (stage 3) with the one
/// claim `id`: no kNN, no query vector, so the hit is that claim and never a
/// near-duplicate of it (backlog 0720d208). Everything after retrieval is the
/// same code, so the hit carries exactly the enrichment a search hit carries.
/// A claim the viewer cannot read has no core in the viewer-filtered batch
/// fetch and yields an empty page, as a deleted one does. A pinned read is a
/// lookup, not a recall: it writes no recall-audit row and returns no
/// `recall_event_id`.
#[allow(clippy::too_many_arguments)]
pub async fn recall_with_context_core(
    host: &impl RecallHost,
    viewer: &epigraph_db::visibility::Viewer,
    params: &RecallWithContextParams,
    centroid_dim: u32,
    space: Option<&StoredSpace>,
    pgvec: &str,
    limit: u32,
    min_truth: f64,
    siblings_limit: u32,
    corroborates_limit: u32,
    epistemic_limit: u32,
    neighbor_paragraphs_limit: u32,
    lens: Option<(Uuid, Uuid)>,
    pinned: Option<Uuid>,
) -> Result<RecallWithContextResponse, ServiceError> {
    // Validated before any retrieval runs, so a mistyped radius is reported
    // instead of being paid for and then discarded. Checked here rather than in
    // the wrapper because `__test_only::recall_with_context_with_pgvec` enters
    // at this function, and a validation the test path skips is a validation
    // the tests cannot pin.
    let diversity_radius = params
        .diversity_radius
        .map(crate::recall::validate_diversity_radius)
        .transpose()
        .map_err(invalid_params)?;
    // Same placement, for the same reason.
    reject_diverse_with_paper_doi_filter(params)?;
    reject_space_combinations(params, space)?;
    let viewer_lens = crate::lens::wants_viewer_lens(
        params.viewer_lens,
        params.frame_id.as_deref(),
        params.perspective_id.as_deref(),
    )?;
    // The dimension of the vectors actually searched, which is what the
    // response and the audit row report.
    let centroid_dim = space.map_or(centroid_dim, StoredSpace::dimension);

    // Every read of the pipeline on a connection stamped with the caller's
    // viewer, held throughout except across the rerank stage's outside calls
    // (stage 4.5 gives it back and takes a new one): on the plain pool row
    // security admits public rows only, so a member's own group-private claims
    // would never be seeds, context or corpus counts.
    let mut read = host.read_as(viewer, "recall_with_context").await?;

    // Stage 3: candidate retrieval. Two paths:
    //
    //  - `diverse=true`: run the shared diverse-retrieval pipeline
    //    (theme lookup → candidate pool → similarity-neighbour graph →
    //    `diverse_select`). Falls back to flat ANN when the corpus has
    //    no themes yet, when the themes do not cover the query's nearest
    //    neighbourhood (the theme-coverage guard in `run_diverse_pipeline_conn`,
    //    which REST `/api/v1/search/semantic?diverse=true` applies too), OR
    //    when no candidates were found in the selected themes.
    //
    //  - `diverse=false` (default): flat whole-corpus ANN over
    //    `claims.embedding` (1536-d; the 3072-d column is offline-only).
    //
    // The `paper_doi_filter` does NOT apply to the diverse path —
    // claims_in_themes_at_dim_since has no DOI predicate — so the combination
    // was refused above (`reject_diverse_with_paper_doi_filter`) and
    // `paper_doi_filter` is always `None` inside the `diverse` arm below.
    let diverse = params.diverse.unwrap_or(false);
    // Stage 3 sizing. When rerank is on, OVER-FETCH the flat candidate pool
    // (`want * pool_factor`, clamped to [want, 200]) so the cross-encoder has a
    // surplus to re-rank before truncation; otherwise fetch exactly `want`.
    // This is the seed's root-cause fix: flat recall previously fetched only
    // `limit`, leaving nothing to re-rank.
    let want = limit as usize;
    let pool = if params.rerank.unwrap_or(false) {
        let factor = params.rerank_pool_factor.unwrap_or(5).max(1) as usize;
        (want.saturating_mul(factor)).clamp(want, 200)
    } else {
        want
    };
    let flat_limit = pool as i64;
    // Set by the flat kNN arm alone, so a pinned read and every `diverse=true`
    // request report no coverage: the first retrieves nothing, the second
    // draws from themes (and its flat fallback keeps the same response shape).
    let mut coverage_pool: Option<CoveragePool> = None;
    let mut raw_hits = if let Some(claim_id) = pinned {
        vec![epigraph_db::ClaimEmbeddingHit {
            claim_id,
            similarity: 1.0,
        }]
    } else if diverse {
        let max_themes = params.max_themes.unwrap_or(5).clamp(1, 50) as i32;
        let alpha = params.diversity_weight.unwrap_or(0.4);
        // Clamp candidate_pool at the request boundary so the caller sees
        // the value they'll actually get. `build_similarity_neighbors` is
        // O(n²) in candidate count, so MAX_CANDIDATE_POOL keeps the matrix
        // bounded (≤1M entries at 1000) — the user explicitly asked for
        // this lever so finer cluster granularity can reach retrieval.
        let candidate_pool = params
            .candidate_pool
            .map(|n| n.min(epigraph_engine::diverse_retrieval::MAX_CANDIDATE_POOL))
            .map(|n| n as i32)
            .unwrap_or(epigraph_engine::diverse_retrieval::DEFAULT_CANDIDATE_POOL);
        let config = epigraph_engine::diverse_retrieval::DiverseRetrievalConfig {
            centroid_dim,
            max_themes,
            candidate_pool,
            budget: limit as usize,
            alpha,
            // recall_with_context seeds on the whole corpus (drain U082,
            // backlog a1d89aab), like the flat path above: a parentless claim
            // in a selected theme is a candidate, and the batched context
            // fetch omits what it has no edges for (`paper`, `section`, the
            // hierarchy lists) rather than dropping it.
            paragraph_only: false,
            // The diverse pipeline bypasses `search_by_embedding` entirely,
            // so the window has to reach it here or `diverse=true` would
            // silently ignore `since`.
            since: params.since,
        };
        let selected = epigraph_engine::diverse_retrieval::run_diverse_pipeline_conn(
            &mut read, viewer, pgvec, config,
        )
        .await
        .map_err(|e| recall_fault("diverse retrieval failed", e))?;

        if selected.is_empty() {
            // No themes, themes that do not cover this query's neighbourhood,
            // or no candidates in themes — fall back to flat ANN so callers
            // still get relevant results in an unclustered, partially
            // clustered, or stale-clustered corpus.
            epigraph_db::ClaimRepository::search_by_embedding_since_conn(
                &mut read,
                viewer,
                pgvec,
                centroid_dim,
                flat_limit,
                params.paper_doi_filter.as_deref(),
                params.since,
                epigraph_db::EmbeddingSeedScope::AllClaims,
            )
            .await
            .map_err(|e| recall_fault("the kNN fallback search failed", e))?
        } else {
            selected
                .into_iter()
                .map(
                    |(id, _content, similarity)| epigraph_db::ClaimEmbeddingHit {
                        claim_id: id,
                        similarity,
                    },
                )
                .collect()
        }
    } else {
        // Flat whole-corpus kNN (every embedded claim the viewer can see, at
        // any level; optional paper_doi pre-filter), in the space asked for.
        //
        // Read at least `HYBRID_CANDIDATE_POOL` deep, the depth `recall`
        // counts its dense leg at, so the coverage fields can say how many
        // well-matched candidates lie past the cut (backlog 8c511f13).
        let count_pool = flat_limit.max(HYBRID_CANDIDATE_POOL);
        let mut page = epigraph_db::ClaimRepository::search_by_embedding_page_conn(
            &mut read,
            viewer,
            space,
            pgvec,
            centroid_dim,
            count_pool,
            params.paper_doi_filter.as_deref(),
            params.since,
            epigraph_db::EmbeddingSeedScope::AllClaims,
        )
        .await
        .map_err(|e| recall_fault("the kNN search failed", e))?;
        coverage_pool = Some(CoveragePool {
            candidates: page.candidates(count_pool, RECALL_MATCH_MIN_SIMILARITY),
            matched: page
                .hits
                .iter()
                .filter(|h| h.similarity >= RECALL_MATCH_MIN_SIMILARITY)
                .map(|h| h.claim_id)
                .collect(),
        });
        // Cut back to the retrieved set before anything else reads it: the
        // rows past `flat_limit` are counted, never graph seeds, rerank
        // candidates or back-fill for the belief floor.
        page.hits.truncate(pool);
        page.hits
    };

    if raw_hits.is_empty() {
        // Empty result still returns corpus_scope (#52 Finding 2).
        let corpus_scope = compute_corpus_scope(&mut *read, viewer)
            .await
            .map_err(|e| recall_fault("could not compute the corpus scope", e))?;
        let event_id = Uuid::new_v4();
        spawn_recall_audit(
            host,
            event_id,
            viewer.principal(),
            &params.query,
            pgvec,
            // `since` is recorded on the EMPTY path too: "this window
            // returned nothing at that time" is exactly the claim an audit
            // has to be able to settle, and it is unsettleable without the
            // window that produced it.
            audit_params(
                space,
                serde_json::json!({
                    "limit": limit,
                    "min_truth": min_truth,
                    "empty": true,
                    "since": params.since,
                }),
            ),
            vec![],
        );
        // The empty page honours `epistemic_partition` too: a caller that
        // asked for the bucketed shape must get three empty buckets, not a
        // silently different shape on the zero-hit path. Getting `results: []`
        // back from a partitioned request would look like the flag was ignored.
        let (results, epistemic_partition) =
            crate::recall::split_epistemic(Vec::<RecallHit>::new(), params.epistemic_partition);
        let coverage = coverage_pool.map(|p| p.coverage(&[]));
        return Ok(RecallWithContextResponse {
            results,
            epistemic_partition,
            corpus_scope,
            centroid_dim_used: centroid_dim,
            space: space.map(|s| s.name().to_string()),
            // No candidates: the floor had nothing to drop. This is the
            // "nothing relevant" answer, not "insufficient confidence".
            below_confidence_floor: 0,
            insufficient_confidence: false,
            n_total_candidates: coverage.map(|c| c.n_total_candidates),
            coverage_rate: coverage.map(|c| c.coverage_rate),
            candidate_pool_saturated: coverage.map(|c| c.candidate_pool_saturated),
            recall_event_id: Some(event_id.to_string()),
            degraded: Vec::new(),
        });
    }

    // Stage 4: graph expansion (Task 6.1 / claim 29e789fd). Default-off —
    // `None` reproduces today's flat-ANN-only `raw_hits` exactly. When set,
    // follow outgoing supports/corroborates/elaborates edges up to
    // `graph_expansion_depth` hops from each ANN seed, fold the reached
    // claims into the pool (deduped against the seeds — a claim that's both
    // an ANN seed and graph-reachable is not double-counted), and rerank the
    // combined set by `similarity * (1 + 0.1 * in_epistemic_degree)`.
    //
    // Runs BEFORE the optional cross-encoder rerank stage so `rerank=true`
    // (when both are set) re-ranks the graph-expanded pool, not just the raw
    // ANN seeds — matching "expand seeds, then rank" rather than "rank seeds,
    // then expand the winners".
    if let Some(depth) = params.graph_expansion_depth {
        raw_hits = apply_graph_expansion(&mut read, viewer, raw_hits, depth, params.since).await?;
    }

    // Stage 4.5: cross-encoder rerank + optional groundedness gate over the
    // widened pool. Reorders by RELEVANCE; the cut to `want` happens after the
    // belief floor below (backlog d830c073), still BEFORE the expensive
    // fetch_batched_context. Belief/truth fields are untouched here:
    // rerank_score/verdict are surfaced as SEPARATE metadata.
    let mut rerank_meta: std::collections::HashMap<
        Uuid,
        (Option<f64>, Option<epigraph_engine::rerank::Groundedness>),
    > = std::collections::HashMap::new();
    if params.rerank.unwrap_or(false) {
        let ids: Vec<Uuid> = raw_hits.iter().map(|h| h.claim_id).collect();
        let contents = epigraph_db::ClaimRepository::contents_by_ids(&mut *read, viewer, &ids)
            .await
            .map_err(|e| recall_fault("could not fetch claim content for reranking", e))?;
        let cands: Vec<epigraph_engine::rerank::RerankCandidate> = raw_hits
            .iter()
            .filter_map(|h| {
                contents
                    .get(&h.claim_id)
                    .map(|c| epigraph_engine::rerank::RerankCandidate {
                        id: h.claim_id,
                        content: c.clone(),
                    })
            })
            .collect();
        match epigraph_engine::rerank::build_rerank_client_from_env() {
            Some(Ok(client)) => {
                use epigraph_engine::rerank::RerankClient;
                // Give the connection back before the reranker and the LLM are
                // called (each may take tens of seconds): held across them, a
                // pool's worth of slow reranks stalls every other read
                // (backlog 99137fc5). Everything read again below applies the
                // viewer's visibility itself, so a claim hidden or deleted in
                // between drops out of the page as it does between any two
                // reads here.
                read.commit().await.map_err(crate::errors::db_fault)?;
                match client.rerank(&params.query, &cands).await {
                    Ok(scores) => {
                        // No BetP belief is carried on this flat path yet, so
                        // belief stays `None`; the merge preserves it untouched.
                        let inputs: Vec<(Uuid, f64, Option<f64>)> = raw_hits
                            .iter()
                            .map(|h| (h.claim_id, h.similarity, None))
                            .collect();
                        let mut merged =
                            epigraph_engine::rerank::merge_rerank_scores(&inputs, &scores);
                        // Optional groundedness gate over the survivors (top `want`).
                        if params.groundedness_gate.unwrap_or(false) {
                            let llm = epigraph_interfaces::default_llm_provider();
                            if llm.is_active() {
                                let top: Vec<epigraph_engine::rerank::RerankCandidate> = merged
                                    .iter()
                                    .take(want)
                                    .filter_map(|h| {
                                        contents.get(&h.id).map(|c| {
                                            epigraph_engine::rerank::RerankCandidate {
                                                id: h.id,
                                                content: c.clone(),
                                            }
                                        })
                                    })
                                    .collect();
                                let gate = epigraph_engine::rerank::GroundednessGate::new(&*llm);
                                if let Ok(verdicts) = gate.judge(&params.query, &top).await {
                                    let vmap: std::collections::HashMap<
                                        Uuid,
                                        epigraph_engine::rerank::Groundedness,
                                    > = top.iter().map(|c| c.id).zip(verdicts).collect();
                                    merged = epigraph_engine::rerank::apply_groundedness(
                                        merged, &vmap, true,
                                    );
                                }
                            } else {
                                // KNOWN LIMITATION: the deployed epigraph-mcp binary
                                // registers no LlmProvider, so the gate is inert here and
                                // annotates nothing. Follow-up: register a provider in mcp
                                // `main` (the built-ins are `epigraph_service::llm`, behind
                                // that crate's `llm` feature, since backlog 365f85a4).
                                tracing::warn!(
                                    "groundedness_gate requested but no active LlmProvider; annotating only"
                                );
                            }
                        }
                        // No cut here: the belief floor below runs over the
                        // whole reranked pool and cuts to `want` after it.
                        for h in &merged {
                            rerank_meta.insert(h.id, (h.rerank_score, h.verdict));
                        }
                        let order: Vec<Uuid> = merged.iter().map(|h| h.id).collect();
                        let by_id: std::collections::HashMap<Uuid, epigraph_db::ClaimEmbeddingHit> =
                            raw_hits.into_iter().map(|h| (h.claim_id, h)).collect();
                        raw_hits = order
                            .into_iter()
                            .filter_map(|id| by_id.get(&id).cloned())
                            .collect();
                    }
                    Err(e) => tracing::warn!("rerank failed, using flat order: {e}"),
                }
                read = host.read_as(viewer, "recall_with_context").await?;
            }
            Some(Err(e)) => tracing::warn!("rerank not possible, using flat order: {e}"),
            None => tracing::warn!("rerank requested but RERANK_API_KEY absent; flat order"),
        }
    }
    // Stage 4.6: the `min_truth` belief floor, over the WHOLE ranked pool and
    // BEFORE the cut to `want` (backlog d830c073). It used to run after the
    // cut, on the page alone, so a better-ranked candidate below the floor
    // took a page slot a candidate past the cut would have filled, and
    // `below_confidence_floor` / `insufficient_confidence` described only the
    // page. Now a dropped candidate's slot is back-filled from the ranked
    // pool, and the count covers every retrieved candidate.
    //
    // "Retrieved" is the pool this request already fetched: `want` on the
    // default flat path, the over-fetched pool when `rerank` is set, the
    // expanded set under `graph_expansion_depth`. The floor does not widen the
    // kNN itself, so on the default path there is nothing past the cut to
    // back-fill from and the count already covers every candidate.
    //
    // Backlog 14b98adc: the floor reads the DS pignistic probability, not
    // `claims.truth_value` — which no DS write path refreshes, so a paragraph
    // refuted by epistemic edges kept clearing a floor set against its
    // pre-edge authored value. One round-trip for the whole pool.
    // Degrade-not-fail: an error yields an empty map, nothing is dropped here,
    // and every hit is floored after the context fetch on the `truth_value` it
    // carries, i.e. on the page alone, as before this fix. An id absent from
    // the map (invisible, or deleted mid-request) is kept here for the same
    // fall-back.
    let pool_ids: Vec<Uuid> = raw_hits.iter().map(|h| h.claim_id).collect();
    let mut belief_by_claim = match epigraph_db::ClaimRepository::effective_belief_batch(
        &mut *read, viewer, &pool_ids,
    )
    .await
    {
        Ok(m) => m,
        Err(e) => {
            tracing::warn!(
                error = %e,
                "DS belief batch failed; min_truth falls back to claims.truth_value for this page"
            );
            std::collections::HashMap::new()
        }
    };
    // Candidates the belief floor dropped (backlog 75920ad6). Only the
    // `min_truth` drop counts; a vanished core is not a confidence fact.
    let mut below_confidence_floor = 0_usize;
    raw_hits.retain(|h| match belief_by_claim.get(&h.claim_id) {
        Some(&score) if score < min_truth => {
            below_confidence_floor += 1;
            false
        }
        _ => true,
    });
    // The ids the floor already judged; only the others are floored after the
    // context fetch, so no candidate is counted twice.
    let floored_before_cut: std::collections::HashSet<Uuid> =
        belief_by_claim.keys().copied().collect();
    raw_hits.truncate(want);

    // Stage 5: batch context fetches.
    let paragraph_ids: Vec<Uuid> = raw_hits.iter().map(|h| h.claim_id).collect();
    let ctx = fetch_batched_context(
        &mut read,
        viewer,
        &paragraph_ids,
        siblings_limit,
        corroborates_limit,
        epistemic_limit,
    )
    .await
    .map_err(|e| recall_fault("could not fetch the context batch", e))?;

    // The context atoms' effective belief, so each atom is reported on the
    // scale the hit itself is gated on. The atom ids come from
    // `fetch_batched_context`, which already applied the viewer's visibility;
    // `effective_belief_batch` applies it again, and an atom it does not return
    // keeps its `truth_value` fall-back. Degrade-not-fail, as above.
    let atom_ids: Vec<Uuid> = ctx
        .atoms_by_paragraph
        .values()
        .flat_map(|atoms| atoms.iter().map(|a| a.atom_id))
        .filter(|id| !belief_by_claim.contains_key(id))
        .collect::<std::collections::HashSet<Uuid>>()
        .into_iter()
        .collect();
    match epigraph_db::ClaimRepository::effective_belief_batch(&mut *read, viewer, &atom_ids).await
    {
        Ok(m) => belief_by_claim.extend(m),
        Err(e) => tracing::warn!(
            error = %e,
            "DS belief batch for context atoms failed; atoms report claims.truth_value"
        ),
    }

    // Stage 6: drop hits whose core vanished, floor the ones the pool batch
    // could not score, assemble.
    let mut results = Vec::with_capacity(raw_hits.len());
    for hit in raw_hits {
        let paragraph_id = hit.claim_id;
        let (rerank_score, verdict) = rerank_meta
            .get(&paragraph_id)
            .copied()
            .unwrap_or((None, None));
        let core = match ctx.paragraph_meta.get(&paragraph_id) {
            Some(c) => c,
            None => continue, // paragraph deleted between kNN and batch fetch
        };
        // Absent key == invisible to this viewer / deleted between the kNN and
        // this read; fall back to the truth_value already in hand.
        let belief_score = belief_by_claim
            .get(&paragraph_id)
            .copied()
            .unwrap_or(core.truth_value);
        // Only a hit the pool batch did not score (it failed, or the id was
        // absent) is floored here; the rest already cleared the floor above.
        if !floored_before_cut.contains(&paragraph_id) && belief_score < min_truth {
            below_confidence_floor += 1;
            continue;
        }
        // No paper attribution is NOT a reason to drop the hit (drain U082,
        // backlog a1d89aab): `paper` is omitted from it instead. Below,
        // `section`, `atoms`, `siblings` and `neighbor_paragraphs` are keyed by
        // the paper hierarchy's edges (decomposes_to / continues_argument /
        // atom bridges), so in practice only a level-2 paragraph hit gets them
        // filled — an atom or section hit keeps its `paper` with those empty.
        // `corroborates` and `epistemic_edges` are keyed by the hit's OWN
        // edges with no level or paper predicate, so a parentless claim with
        // supports / refutes / corroborates edges gets them populated.
        let paper = ctx.paper_meta.get(&paragraph_id).cloned();

        let mut atoms = ctx
            .atoms_by_paragraph
            .get(&paragraph_id)
            .cloned()
            .unwrap_or_default();
        for atom in &mut atoms {
            if let Some(&score) = belief_by_claim.get(&atom.atom_id) {
                atom.belief_score = score;
            }
        }
        let atoms_total = ctx
            .atoms_total_by_paragraph
            .get(&paragraph_id)
            .copied()
            .unwrap_or(atoms.len());
        let atoms_truncated = atoms_total > atoms.len();

        let siblings = ctx
            .siblings_by_paragraph
            .get(&paragraph_id)
            .cloned()
            .unwrap_or_default();
        let siblings_total = ctx
            .siblings_total_by_paragraph
            .get(&paragraph_id)
            .copied()
            .unwrap_or(siblings.len());
        let siblings_truncated = siblings_total > siblings.len();

        let corroborates = ctx
            .corroborates_by_paragraph
            .get(&paragraph_id)
            .cloned()
            .unwrap_or_default();
        let corroborates_total = ctx
            .corroborates_total_by_paragraph
            .get(&paragraph_id)
            .copied()
            .unwrap_or(corroborates.len());
        let corroborates_truncated = corroborates_total > corroborates.len();

        let epistemic_edges = ctx
            .epistemic_edges_by_paragraph
            .get(&paragraph_id)
            .cloned()
            .unwrap_or_default();
        let epistemic_edges_total = ctx
            .epistemic_edges_total_by_paragraph
            .get(&paragraph_id)
            .copied()
            .unwrap_or(epistemic_edges.len());
        let epistemic_edges_truncated = epistemic_edges_total > epistemic_edges.len();

        let (neighbor_paragraphs, neighbor_paragraphs_total, neighbor_paragraphs_truncated) =
            assemble_neighbor_paragraphs(
                paragraph_id,
                &atoms,
                &siblings,
                &ctx,
                neighbor_paragraphs_limit,
            );

        results.push(RecallHit {
            paragraph_id,
            paragraph_content: core.content.clone(),
            // Filled once per page, below.
            candidate_state: None,
            similarity: hit.similarity,
            rerank_score,
            verdict,
            // Populated by the bounded lens post-pass below (after the loop),
            // once per page, keyed by paragraph_id. None until then.
            lensed_belief: None,
            truth_value: core.truth_value,
            belief_score,
            paper,
            section: ctx.section_meta.get(&paragraph_id).cloned(),
            atoms,
            atoms_total,
            atoms_truncated,
            siblings,
            siblings_total,
            siblings_truncated,
            corroborates,
            corroborates_total,
            corroborates_truncated,
            epistemic_edges,
            epistemic_edges_total,
            epistemic_edges_truncated,
            neighbor_paragraphs,
            neighbor_paragraphs_total,
            neighbor_paragraphs_truncated,
            // Populated by the bounded dispute post-pass below (after the
            // loop), once per page, keyed by paragraph_id.
            dispute_count: 0,
            is_contested: false,
            contesting_claim_ids: Vec::new(),
            created_at: Some(core.created_at),
            // Filled by the `group_by_parent` pass below, when requested.
            parent_claim_id: None,
        });
    }
    // Read here, straight after the floor and before any later filter, so the
    // flag means "the floor left the page empty" and nothing else. With the
    // floor ahead of the cut, an empty page means NO retrieved candidate
    // cleared it, not only the ones that happened to fall on this page.
    let insufficient_confidence = below_confidence_floor > 0 && results.is_empty();

    // Bounded lens post-pass: when a lens is active, annotate each already-built
    // hit with its lensed belief, keyed by paragraph_id. This does NOT touch
    // retrieval, rerank, diverse selection, or min_truth (all unlensed —
    // min_truth on the global DS `belief_score`, backlog 14b98adc, the others
    // on similarity). Per-claim degrade-not-fail: a compute error for ONE hit yields
    // null + a warn, never an aborted page (spec §8).
    if let Some((frame_id, perspective_id)) = lens {
        // Batch the lens post-pass so the perspective row + per-frame overrides
        // are resolved ONCE for the whole page, not once per hit (the N+1 fixed
        // in backlog 9e33ddf7). Per-hit degrade-not-fail is preserved: each
        // claim carries its own `Result`, so one malformed claim warns + serves
        // a null lens without aborting the page.
        let claim_ids: Vec<Uuid> = results.iter().map(|h| h.paragraph_id).collect();
        match epigraph_engine::belief_query::get_perspective_belief_batch_conn(
            &mut read,
            viewer,
            &claim_ids,
            frame_id,
            perspective_id,
        )
        .await
        {
            Ok(intervals) => {
                let mut by_claim: std::collections::HashMap<Uuid, _> =
                    intervals.into_iter().collect();
                for hit in &mut results {
                    match by_claim.remove(&hit.paragraph_id) {
                        Some(Ok(interval)) => {
                            hit.lensed_belief = Some(crate::lens::LensedBelief::from_interval(
                                frame_id,
                                perspective_id,
                                &interval,
                            ));
                        }
                        Some(Err(e)) => {
                            tracing::warn!(
                                claim_id = %hit.paragraph_id,
                                error = %e,
                                "lensed belief compute failed; serving null lens for this claim"
                            );
                        }
                        None => {}
                    }
                }
            }
            Err(e) => {
                // Page-level failure (e.g. frame vanished): degrade the whole
                // lens to null rather than abort the recall, matching the
                // per-hit degrade-not-fail contract.
                tracing::warn!(
                    error = %e,
                    "lensed belief batch failed; serving null lens for this page"
                );
            }
        }
    }

    // The caller's own lens (backlog c08ba5fa), exclusive with the one above:
    // one batch for the page, under the same degrade-not-fail rule.
    if viewer_lens {
        let claim_ids: Vec<Uuid> = results.iter().map(|h| h.paragraph_id).collect();
        let (mut by_claim, _failed) =
            crate::lens::viewer_lensed_page(&mut read, viewer, &claim_ids).await?;
        for hit in &mut results {
            hit.lensed_belief = by_claim.remove(&hit.paragraph_id);
        }
    }

    // Bounded dispute post-pass (backlog 34d3400d), the same batched shape as
    // `tools::memory::recall`'s — one follow-up query over the ids this page
    // already returned, never a join inside the ANN/RRF SQL.
    //
    // Keyed on `paragraph_id`: paragraphs ARE claims (level-2 rows in the same
    // table), so `dispute_batch` takes them directly, exactly as the lens
    // post-pass above does.
    //
    // Scope: TOP-LEVEL hits only. The `atoms`/`siblings`/`corroborates`/
    // `neighbor_paragraphs` children are context for a hit, not results the
    // caller is being asked to act on, and annotating them would multiply the
    // id set by the fan-out of every hit. A caller that needs a child's
    // dispute status can recall it as a hit in its own right.
    {
        let paragraph_ids: Vec<Uuid> = results.iter().map(|h| h.paragraph_id).collect();
        match epigraph_db::ClaimRepository::dispute_batch(&mut *read, viewer, &paragraph_ids).await
        {
            Ok(mut by_claim) => {
                for hit in &mut results {
                    // Absent key == uncontested, per the repo contract.
                    if let Some(d) = by_claim.remove(&hit.paragraph_id) {
                        hit.dispute_count = d.dispute_count.max(0) as u32;
                        hit.is_contested = d.dispute_count > 0;
                        hit.contesting_claim_ids = d.contesting_claim_ids;
                    }
                }
            }
            Err(e) => {
                // Degrade-not-fail, matching the lens contract above: serve the
                // page unannotated rather than lose results already retrieved.
                tracing::warn!(
                    error = %e,
                    "dispute batch failed; serving page without dispute annotations"
                );
            }
        }

        // Post-filter after ranking/enrichment — a page may come back short
        // rather than back-fill with worse-ranked material. (`min_truth` no
        // longer sets that precedent here: it runs before the cut and
        // back-fills, backlog d830c073.)
        if params.exclude_contested {
            results.retain(|h| !h.is_contested);
        }
    }

    // Diversity post-filter (backlog a9397e8a): greedy MMR over the ranked
    // page, dropping any hit within `diversity_radius` cosine distance of a hit
    // already kept above it.
    //
    // # Why this runs LAST, not on the seed set
    //
    // An earlier revision ran it right after `raw_hits.truncate(want)`, which
    // is cheaper — a dropped paragraph never pays for its siblings, atoms,
    // corroborates and neighbour fan-out in `fetch_batched_context`. It is also
    // WRONG, and the test
    // `a_hit_another_filter_will_drop_cannot_suppress_a_surviving_one` pins the
    // exact failure: `min_truth` was then applied AFTER context assembly, so
    // a low-truth paragraph ranked first could evict its high-truth
    // near-duplicate and then be dropped itself by `min_truth`. The measured
    // result was a page that returned the 0.9 paragraph WITHOUT the radius and
    // nothing at all WITH it — switching on a de-duplication filter deleted
    // the good hit. `min_truth` now runs before the cut (backlog d830c073),
    // but `exclude_contested` still has that shape, and so would any later
    // post-filter (as did the missing-paper drop, removed in drain U082). The
    // test now pins the ordering through `exclude_contested`: a contested
    // near-duplicate ranked first must not evict the clean one.
    //
    // Running last makes the rule "a hit may only be suppressed by a hit that
    // is itself being returned", and makes this surface agree with
    // `tools::memory::recall`, where `min_truth` and `exclude_contested`
    // already ran first. The lost saving is bounded and buys correctness.
    //
    // Still ahead of `spawn_recall_audit` below, which derives
    // `returned_claim_ids` from `results`: an audit row naming paragraphs the
    // caller never received would be a false disclosure record.
    //
    // `centroid_dim` is the space the retrieval used, passed through rather
    // than restated, so the distance is always measured in the vector space
    // the page was ranked in: the 1536-d column (the 3072-d one is
    // offline-only and stage 1 refuses it), or the space the caller named.
    if let Some(radius) = diversity_radius {
        let ids: Vec<Uuid> = results.iter().map(|h| h.paragraph_id).collect();
        let pairs = match space {
            None => {
                epigraph_db::ClaimRepository::pairwise_cosine_distance_at_dim(
                    &mut *read,
                    viewer,
                    &ids,
                    radius,
                    centroid_dim,
                )
                .await
            }
            Some(space) => {
                epigraph_db::ClaimRepository::pairwise_cosine_distance_in_space(
                    &mut *read, viewer, &ids, radius, space,
                )
                .await
            }
        };
        match pairs {
            Ok(pairs) => {
                // The repo applied the `< radius` cut in SQL, so every returned
                // pair IS a too-similar pair. A pair that is ABSENT is kept —
                // see `greedy_diversity_keep`; a paragraph with no vector in
                // the searched column is not known to be near anything.
                let too_similar: std::collections::HashSet<(Uuid, Uuid)> = pairs
                    .iter()
                    .map(|p| crate::recall::unordered_pair(p.claim_a, p.claim_b))
                    .collect();
                let keep: std::collections::HashSet<Uuid> =
                    crate::recall::greedy_diversity_keep(&ids, &too_similar)
                        .into_iter()
                        .collect();
                results.retain(|h| keep.contains(&h.paragraph_id));
            }
            Err(e) => {
                // Degrade-not-fail, matching the lens and dispute post-passes:
                // serve the undiversified page rather than lose hits already
                // retrieved, and say so in the log so an unfiltered page is
                // distinguishable from one with nothing to filter.
                tracing::warn!(
                    error = %e,
                    "diversity filter failed; serving the page without it"
                );
            }
        }
    }

    // Parent grouping (backlog 4e856a99): after every filter, so it cannot
    // change which hits survive; before the audit spawn, so
    // `returned_claim_ids` is in the order served; before the partition, whose
    // buckets keep the flat order they are handed. One batched parent lookup
    // per page. Degrade-not-fail, like the post-passes above: a failed lookup
    // serves the page in rank order rather than losing it.
    if params.group_by_parent {
        let ids: Vec<Uuid> = results.iter().map(|h| h.paragraph_id).collect();
        match epigraph_db::ClaimContextRepository::first_parent_ids(&mut read, viewer, &ids).await {
            Ok(parents) => {
                for hit in &mut results {
                    hit.parent_claim_id = parents.get(&hit.paragraph_id).copied();
                }
                results = group_hits_by_parent(results);
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "parent lookup failed; serving the page without group_by_parent"
                );
            }
        }
    }

    // A claim stored for review, or rejected by one, says so (migration 417):
    // each hit, and the claims given as its context. The corroborating and
    // epistemic neighbours are committed by their own queries.
    let mut degraded: Vec<&'static str> = Vec::new();
    let mut sp = crate::recall::optional_read(&mut read).await?;
    let got = epigraph_db::CandidateStateRepository::uncommitted_among(
        &mut sp,
        viewer,
        &candidate_marks(&mut results)
            .map(|(id, _)| id)
            .collect::<Vec<_>>(),
        &[],
    )
    .await;
    sp.rollback()
        .await
        .map_err(|e| recall_fault("could not end an optional read", e))?;
    match got {
        Ok(uncommitted) => {
            for (id, mark) in candidate_marks(&mut results) {
                *mark = uncommitted.state_of(id);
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

    let corpus_scope = compute_corpus_scope(&mut *read, viewer)
        .await
        .map_err(|e| recall_fault("could not compute the corpus scope", e))?;

    // Recall audit log (backlog 8cbffa0e) — same fire-and-forget contract as
    // `tools::memory::recall`: spawned after the response is assembled so an
    // audit failure can never fail or delay a retrieval that already
    // succeeded. Id is minted here rather than read back from the insert.
    // A pinned read (`claim_context`) is a lookup by id, not a retrieval: there
    // is no query to audit and nothing ranked, so it writes no audit row.
    let event_id = if pinned.is_some() {
        None
    } else {
        let event_id = Uuid::new_v4();
        spawn_recall_audit(
            host,
            event_id,
            viewer.principal(),
            &params.query,
            pgvec,
            audit_params(
                space,
                serde_json::json!({
                    "limit": limit,
                    "min_truth": min_truth,
                    "centroid_dim": centroid_dim,
                    "diverse": params.diverse,
                    "rerank": params.rerank,
                    "graph_expansion_depth": params.graph_expansion_depth,
                    "exclude_contested": params.exclude_contested,
                    // See the empty-path literal above: the window is part of the
                    // question, so it has to survive into the audit row.
                    "since": params.since,
                    // Same argument: the radius changes WHICH paragraphs came back, so
                    // a retrieval whose diversity cut cannot be reconstructed from its
                    // audit row is an unauditable retrieval. `epistemic_partition` and
                    // `group_by_parent` are deliberately absent — they regroup the
                    // response without changing the set.
                    "diversity_radius": params.diversity_radius,
                }),
            ),
            results.iter().map(|h| h.paragraph_id).collect(),
        );
        Some(event_id)
    };

    // Candidate coverage (backlog 8c511f13), over the hits this response
    // carries, after every filter. A hit graph expansion brought in from
    // outside the counted pool is not in `matched` and never counts.
    let coverage = coverage_pool.map(|p| p.coverage(&results));

    // Epistemic partitioning (backlog e7736ff6), in the same position as
    // `tools::memory::recall`'s: after the dispute post-pass (nothing is
    // `is_contested` before it, so bucketing earlier would leave
    // `open_question` permanently empty), after `exclude_contested`'s retain,
    // and after the audit spawn, which derives `returned_claim_ids` from
    // `results` and must name exactly the hits that were served.
    //
    // The score is `belief_score`, the value `min_truth` gated on above, read
    // back off the built hit through `RecallGatedSignals` rather than chosen
    // here: this site used to pass `truth_value`, which the gate stopped
    // reading when it moved to the DS cache, and the two disagree on every
    // claim whose evidence has moved it.
    let (results, epistemic_partition) =
        crate::recall::split_epistemic(results, params.epistemic_partition);

    Ok(RecallWithContextResponse {
        results,
        epistemic_partition,
        corpus_scope,
        centroid_dim_used: centroid_dim,
        space: space.map(|s| s.name().to_string()),
        below_confidence_floor,
        insufficient_confidence,
        n_total_candidates: coverage.map(|c| c.n_total_candidates),
        coverage_rate: coverage.map(|c| c.coverage_rate),
        candidate_pool_saturated: coverage.map(|c| c.candidate_pool_saturated),
        recall_event_id: event_id.map(|id| id.to_string()),
        degraded,
    })
}

/// Stable regrouping for `group_by_parent`: hits sharing a group key come back
/// adjacent, each group at the position of its best-ranked (first) member and
/// in rank order within it. The key is the hit's `parent_claim_id`, or its own
/// id when it has none, so a parent that is itself a hit joins the group of
/// its own child hits. Pure reordering: same hits, same count.
fn group_hits_by_parent(hits: Vec<RecallHit>) -> Vec<RecallHit> {
    let mut groups: Vec<Vec<RecallHit>> = Vec::new();
    let mut slot: std::collections::HashMap<Uuid, usize> = std::collections::HashMap::new();
    for hit in hits {
        let key = hit.parent_claim_id.unwrap_or(hit.paragraph_id);
        match slot.get(&key) {
            Some(&i) => groups[i].push(hit),
            None => {
                slot.insert(key, groups.len());
                groups.push(vec![hit]);
            }
        }
    }
    groups.into_iter().flatten().collect()
}

pub struct ParagraphCore {
    pub content: String,
    pub truth_value: f64,
    /// `claims.created_at`, carried through the batched context fetch so the
    /// hit can report a real creation instant without a second round-trip.
    /// Context enrichment does NOT window on it — see `RecallHit::created_at`.
    pub created_at: chrono::DateTime<chrono::Utc>,
}

pub struct BatchedContext {
    pub paragraph_meta: std::collections::HashMap<Uuid, ParagraphCore>,
    pub paper_meta: std::collections::HashMap<Uuid, PaperMeta>,
    pub paragraph_to_section: std::collections::HashMap<Uuid, Uuid>,
    pub section_meta: std::collections::HashMap<Uuid, SectionMeta>,
    pub atoms_by_paragraph: std::collections::HashMap<Uuid, Vec<AtomChild>>,
    pub atoms_total_by_paragraph: std::collections::HashMap<Uuid, usize>,
    pub siblings_by_paragraph: std::collections::HashMap<Uuid, Vec<SiblingParagraph>>,
    pub siblings_total_by_paragraph: std::collections::HashMap<Uuid, usize>,
    pub corroborates_by_paragraph: std::collections::HashMap<Uuid, Vec<CorroboratesEdge>>,
    pub corroborates_total_by_paragraph: std::collections::HashMap<Uuid, usize>,
    pub epistemic_edges_by_paragraph: std::collections::HashMap<Uuid, Vec<EpistemicEdgeNeighbor>>,
    pub epistemic_edges_total_by_paragraph: std::collections::HashMap<Uuid, usize>,
    /// continues_argument neighbors of each input paragraph (bidirectional).
    pub continues_argument_by_paragraph: std::collections::HashMap<Uuid, Vec<Uuid>>,
    /// atom_a -> [(atom_b, relationship)] where atom_a is one of "our" atoms
    /// (a level=3 child of an input paragraph) and atom_b is on the OTHER end
    /// of any non-decomposes_to edge between two level=3 atoms.
    pub atom_atom_links_by_atom: std::collections::HashMap<Uuid, Vec<(Uuid, String)>>,
    /// atom_b -> [parent paragraph IDs] (full parent list for atoms reached via
    /// atom-atom-bridge). Used to resolve which paragraphs contain atom_b.
    pub paragraphs_by_atom: std::collections::HashMap<Uuid, Vec<Uuid>>,
}

/// Batched structural context for a set of paragraph hits.
///
/// # Tenancy (PR-09)
///
/// This function is the single largest fail-open the MCP surface had. It took a
/// bare `&sqlx::PgPool` and no `Viewer`, and it is called from
/// `recall_with_context_post_embed` — which *does* hold a `&Viewer` and passes
/// it to seven other calls. So a viewer-scoped seed set was enriched with
/// unscoped neighbours: the tenancy filter applied to the hits and was then
/// bypassed for the section text, sibling paragraphs, atom children,
/// CORROBORATES neighbours and paper attribution returned alongside them. Four
/// of the ten statements selected `c.content` directly.
///
/// Every one of the ten now carries the static three-bind visibility form
/// (`$N::bool OR <alias>.visibility = 'public' OR <alias>.owner_group_id =
/// ANY($M::uuid[])`) rather than `Viewer::splice`, because `sqlx::query!` needs
/// a compile-time literal of fixed arity and cannot take a spliced string —
/// the same reason `repos/claim.rs`'s four macro read sites use that spelling.
/// `visibility.rs`'s module doc names it as the accepted equivalent.
///
/// Three of the ten (`bridge_to_paragraphs`, `continues_argument`,
/// `atom_b -> parent paragraphs`) previously touched only `edges` and returned
/// bare claim ids. They gained a `JOIN claims` purely so there is something to
/// filter on: an id is a disclosure, and the neighbour ids feed
/// `all_paragraph_ids`, which the last two statements then hydrate into content.
///
/// # The `edges` rows are filtered too (backlog batch B08)
///
/// The claims predicate alone left every `edges` row walked here unfiltered,
/// so an edge private to another group between two readable claims still
/// shaped the result: a section, an atom, a sibling, a neighbour id, a paper
/// attribution, and the window totals (`F-edges-unfiltered`, the MCP residual).
/// Every `edges` alias now also carries the static form of
/// `Viewer::edge_predicate_fragment`, spelled as statement 7b already spells
/// it, on the same two binds. In statements 4, 7 and 7b the predicate sits
/// BEFORE the window functions, so `total` never counts a hidden edge. The
/// paper attribution in statement 7 carries it inside its `LEFT JOIN LATERAL`:
/// a hidden attribution leaves `paper_doi` empty rather than dropping the
/// readable neighbour.
///
/// # One row per neighbour (backlog 11402482)
///
/// Statement 7 used to `LEFT JOIN edges asserts_e` straight onto the
/// neighbour, so a neighbour with two visible `paper -asserts->` rows was
/// listed twice, took two of the paragraph's `corroborates_limit` slots and
/// counted twice in `total`. That happens whenever two papers assert one claim,
/// and whenever two ingest principals ingest one paper (the ingest keeps one
/// marked row of a fact per principal, `epigraph_db::ingest_written`). The
/// attribution is now ONE paper per neighbour, picked by a lateral subquery
/// (the oldest visible asserting row in force; a retired one names no paper),
/// so a neighbour's asserting rows no longer multiply it in the list or in
/// `total`; a claim two papers assert shows one of their DOIs. This is about
/// the attribution join only: the `neighbors` CTE still yields one row per
/// visible `corroborates` row, so a neighbour linked by two of them (both
/// directions, both spellings, or two parallel rows) is listed once per row,
/// as before.
///
/// # A deliberate deviation, recorded
///
/// The SQL stays in `crates/epigraph-mcp/src/tools/` rather than moving to
/// `crates/epigraph-db/src/repos/` as CLAUDE.md requires. Ten `sqlx::query!`
/// macros, six anonymous row shapes and the `BatchedContext` type would have to
/// move together, and `recall.rs` is the one caller. The security property —
/// the filter — is delivered here; the relocation is recorded as outstanding in
/// `crates/epigraph-mcp/tests/no_inline_sql_in_tools.rs`'s expected set, which
/// is an exact-set ratchet, so it cannot quietly grow.
///
/// `conn` is the tool's viewer-stamped read (`EpiGraphMcpFull::read_as`), so
/// every statement runs under the viewer's own session GUCs: on an unstamped
/// session row security admits public rows only, whatever the predicate
/// admits. (A test holding a pool goes through `__test_only`'s wrapper.)
pub async fn fetch_batched_context(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    paragraph_ids: &[Uuid],
    siblings_limit: u32,
    corroborates_limit: u32,
    epistemic_limit: u32,
) -> Result<BatchedContext, sqlx::Error> {
    let v_bypass = viewer.bypass_bind();
    let v_groups: &[Uuid] = viewer.group_bind().unwrap_or(&[]);
    let mut paragraph_meta: std::collections::HashMap<Uuid, ParagraphCore> = Default::default();
    let mut paper_meta: std::collections::HashMap<Uuid, PaperMeta> = Default::default();
    let mut paragraph_to_section: std::collections::HashMap<Uuid, Uuid> = Default::default();
    let mut section_meta: std::collections::HashMap<Uuid, SectionMeta> = Default::default();
    let mut atoms_by_paragraph: std::collections::HashMap<Uuid, Vec<AtomChild>> =
        Default::default();
    let mut atoms_total_by_paragraph: std::collections::HashMap<Uuid, usize> = Default::default();
    let mut siblings_by_paragraph: std::collections::HashMap<Uuid, Vec<SiblingParagraph>> =
        Default::default();
    let mut siblings_total_by_paragraph: std::collections::HashMap<Uuid, usize> =
        Default::default();
    let mut corroborates_by_paragraph: std::collections::HashMap<Uuid, Vec<CorroboratesEdge>> =
        Default::default();
    let mut corroborates_total_by_paragraph: std::collections::HashMap<Uuid, usize> =
        Default::default();
    let mut epistemic_edges_by_paragraph: std::collections::HashMap<
        Uuid,
        Vec<EpistemicEdgeNeighbor>,
    > = Default::default();
    let mut epistemic_edges_total_by_paragraph: std::collections::HashMap<Uuid, usize> =
        Default::default();
    let mut continues_argument_by_paragraph: std::collections::HashMap<Uuid, Vec<Uuid>> =
        Default::default();
    let mut atom_atom_links_by_atom: std::collections::HashMap<Uuid, Vec<(Uuid, String)>> =
        Default::default();
    let mut paragraphs_by_atom: std::collections::HashMap<Uuid, Vec<Uuid>> = Default::default();

    if paragraph_ids.is_empty() {
        return Ok(BatchedContext {
            paragraph_meta,
            paper_meta,
            paragraph_to_section,
            section_meta,
            atoms_by_paragraph,
            atoms_total_by_paragraph,
            siblings_by_paragraph,
            siblings_total_by_paragraph,
            corroborates_by_paragraph,
            corroborates_total_by_paragraph,
            epistemic_edges_by_paragraph,
            epistemic_edges_total_by_paragraph,
            continues_argument_by_paragraph,
            atom_atom_links_by_atom,
            paragraphs_by_atom,
        });
    }

    // Liveness (backlog bc76b481). Every leg below that joins a claim it hands
    // back as context requires `is_current` on that claim: the section parent,
    // atoms, bridge parents, siblings, corroborating and epistemic neighbours,
    // and the neighbour paragraphs reached by `continues_argument` or an
    // atom-atom bridge (legs 8-10). A superseded claim is retired content;
    // returned as a hit's context, a caller reads it as current support.
    // Supersession (and the dedup / merge cascades) re-points `decomposes_to`
    // and `corroborates` onto the replacement, so a superseded claim still
    // hanging off a parent is a stale row whose successor is returned instead.
    // Every leg that reads `edges` (2-10) also applies `EDGE_IN_FORCE` to the
    // edge, the paper attributions included: a retracted edge (`delete_edge`
    // sets `valid_to`) is not live context. Leg 1
    // (`paragraph_meta`) deliberately has no `is_current`: `claim_context`
    // pins a claim by id and must still resolve a superseded one.

    // 3. Section parents (level=1 via decomposes_to incoming).
    {
        let rows = sqlx::query!(
            r#"
            SELECT e.target_id AS paragraph_id, c.id AS section_id, c.content
            FROM edges e
            JOIN claims c ON c.id = e.source_id
            WHERE e.target_id = ANY($1)
              AND e.relationship = 'decomposes_to'
              AND (e.valid_to IS NULL OR e.valid_to > now())
              AND (c.properties->>'level')::int = 1
              AND c.is_current
              AND ($2::bool OR c.visibility = 'public'
                   OR c.owner_group_id = ANY($3::uuid[]))
              AND ($2::bool OR e.visibility = 'public'
                   OR (e.owner_group_id = ANY($3::uuid[])
                       AND (e.co_owner_group_id IS NULL
                            OR e.co_owner_group_id = ANY($3::uuid[]))))
            "#,
            paragraph_ids,
            v_bypass,
            v_groups
        )
        .fetch_all(&mut *conn)
        .await?;
        for r in rows {
            paragraph_to_section.insert(r.paragraph_id, r.section_id);
            section_meta.insert(
                r.paragraph_id,
                SectionMeta {
                    section_id: r.section_id,
                    content: r.content,
                    candidate_state: None,
                },
            );
        }
    }

    // 4. Atoms (level=3) — windowed by paragraph; cap at 50 atoms per paragraph.
    let atoms_per_paragraph_cap: i64 = 50;
    {
        let rows = sqlx::query!(
            r#"
            WITH ranked AS (
                SELECT
                    e.source_id AS paragraph_id,
                    c.id AS atom_id,
                    c.content,
                    c.truth_value,
                    ROW_NUMBER() OVER (PARTITION BY e.source_id ORDER BY c.created_at) AS rn,
                    COUNT(*) OVER (PARTITION BY e.source_id) AS total
                FROM edges e
                JOIN claims c ON c.id = e.target_id
                WHERE e.source_id = ANY($1)
                  AND e.relationship = 'decomposes_to'
                  AND (e.valid_to IS NULL OR e.valid_to > now())
                  AND (c.properties->>'level')::int = 3
                  AND c.is_current
                  AND ($3::bool OR c.visibility = 'public'
                       OR c.owner_group_id = ANY($4::uuid[]))
                  AND ($3::bool OR e.visibility = 'public'
                       OR (e.owner_group_id = ANY($4::uuid[])
                           AND (e.co_owner_group_id IS NULL
                                OR e.co_owner_group_id = ANY($4::uuid[]))))
            )
            SELECT
                paragraph_id AS "paragraph_id!",
                atom_id AS "atom_id!",
                content AS "content!",
                truth_value AS "truth_value!",
                total AS "total!"
            FROM ranked
            WHERE rn <= $2
            "#,
            paragraph_ids,
            atoms_per_paragraph_cap,
            v_bypass,
            v_groups
        )
        .fetch_all(&mut *conn)
        .await?;
        for r in rows {
            atoms_total_by_paragraph
                .entry(r.paragraph_id)
                .or_insert_with(|| r.total.max(0) as usize);
            atoms_by_paragraph
                .entry(r.paragraph_id)
                .or_default()
                .push(AtomChild {
                    atom_id: r.atom_id,
                    content: r.content,
                    truth_value: r.truth_value,
                    // The fall-back value; `recall_with_context_post_embed`
                    // overwrites it from the page's one effective-belief batch.
                    belief_score: r.truth_value,
                    bridge_to_paragraphs: vec![],
                    candidate_state: None,
                });
        }
    }

    // 5. bridge_to_paragraphs: for each atom in atoms_by_paragraph, find OTHER parents.
    {
        let atom_ids: Vec<Uuid> = atoms_by_paragraph
            .values()
            .flat_map(|v| v.iter().map(|a| a.atom_id))
            .collect();
        if !atom_ids.is_empty() {
            let rows = sqlx::query!(
                r#"
                SELECT e.target_id AS "atom_id!", e.source_id AS "parent_paragraph_id!"
                FROM edges e
                JOIN claims cp ON cp.id = e.source_id
                WHERE e.target_id = ANY($1)
                  AND e.relationship = 'decomposes_to'
                  AND (e.valid_to IS NULL OR e.valid_to > now())
                  AND cp.is_current
                  AND ($2::bool OR cp.visibility = 'public'
                       OR cp.owner_group_id = ANY($3::uuid[]))
                  AND ($2::bool OR e.visibility = 'public'
                       OR (e.owner_group_id = ANY($3::uuid[])
                           AND (e.co_owner_group_id IS NULL
                                OR e.co_owner_group_id = ANY($3::uuid[]))))
                "#,
                &atom_ids,
                v_bypass,
                v_groups
            )
            .fetch_all(&mut *conn)
            .await?;
            let mut all_parents: std::collections::HashMap<Uuid, Vec<Uuid>> = Default::default();
            for r in rows {
                all_parents
                    .entry(r.atom_id)
                    .or_default()
                    .push(r.parent_paragraph_id);
            }
            for (paragraph_id, atoms) in atoms_by_paragraph.iter_mut() {
                for atom in atoms.iter_mut() {
                    if let Some(parents) = all_parents.get(&atom.atom_id) {
                        atom.bridge_to_paragraphs = parents
                            .iter()
                            .filter(|p| **p != *paragraph_id)
                            .copied()
                            .collect();
                    }
                }
            }
        }
    }

    // 6. Sibling paragraphs (level=2 sharing the same section).
    {
        let section_ids: Vec<Uuid> = paragraph_to_section.values().copied().collect();
        if !section_ids.is_empty() {
            let rows = sqlx::query!(
                r#"
                SELECT
                    e.source_id AS section_id,
                    e.target_id AS paragraph_id,
                    c.content,
                    c.truth_value
                FROM edges e
                JOIN claims c ON c.id = e.target_id
                WHERE e.source_id = ANY($1)
                  AND e.relationship = 'decomposes_to'
                  AND (e.valid_to IS NULL OR e.valid_to > now())
                  AND (c.properties->>'level')::int = 2
                  AND c.is_current
                  AND ($2::bool OR c.visibility = 'public'
                       OR c.owner_group_id = ANY($3::uuid[]))
                  AND ($2::bool OR e.visibility = 'public'
                       OR (e.owner_group_id = ANY($3::uuid[])
                           AND (e.co_owner_group_id IS NULL
                                OR e.co_owner_group_id = ANY($3::uuid[]))))
                "#,
                &section_ids,
                v_bypass,
                v_groups
            )
            .fetch_all(&mut *conn)
            .await?;

            // Group by section_id.
            let mut by_section: std::collections::HashMap<Uuid, Vec<(Uuid, String, f64)>> =
                Default::default();
            for r in rows {
                by_section.entry(r.section_id).or_default().push((
                    r.paragraph_id,
                    r.content,
                    r.truth_value,
                ));
            }

            for (paragraph_id, section_id) in &paragraph_to_section {
                if let Some(group) = by_section.get(section_id) {
                    let other_siblings: Vec<&(Uuid, String, f64)> = group
                        .iter()
                        .filter(|(pid, _, _)| pid != paragraph_id)
                        .collect();
                    siblings_total_by_paragraph.insert(*paragraph_id, other_siblings.len());
                    let truncated: Vec<SiblingParagraph> = other_siblings
                        .iter()
                        .take(siblings_limit as usize)
                        .map(|(pid, content, tv)| SiblingParagraph {
                            paragraph_id: *pid,
                            content: content.clone(),
                            truth_value: *tv,
                            candidate_state: None,
                        })
                        .collect();
                    siblings_by_paragraph.insert(*paragraph_id, truncated);
                }
            }
        }
    }

    // 7. CORROBORATES: paragraph → ANY direction. Sort by edge strength desc, tie-break truth_value desc.
    {
        let rows = sqlx::query!(
            r#"
            WITH neighbors AS (
                SELECT e.source_id AS paragraph_id, e.target_id AS neighbor_id,
                       COALESCE(CASE WHEN jsonb_typeof(e.properties->'strength') = 'number' THEN (e.properties->>'strength')::float8 END, 0.0) AS strength
                FROM edges e
                WHERE e.source_id = ANY($1) AND e.relationship IN ('CORROBORATES', 'corroborates')
                  AND (e.valid_to IS NULL OR e.valid_to > now())
                  AND e.candidate_state = 'committed'
                  AND ($3::bool OR e.visibility = 'public'
                       OR (e.owner_group_id = ANY($4::uuid[])
                           AND (e.co_owner_group_id IS NULL
                                OR e.co_owner_group_id = ANY($4::uuid[]))))
                UNION ALL
                SELECT e.target_id AS paragraph_id, e.source_id AS neighbor_id,
                       COALESCE(CASE WHEN jsonb_typeof(e.properties->'strength') = 'number' THEN (e.properties->>'strength')::float8 END, 0.0) AS strength
                FROM edges e
                WHERE e.target_id = ANY($1) AND e.relationship IN ('CORROBORATES', 'corroborates')
                  AND (e.valid_to IS NULL OR e.valid_to > now())
                  AND e.candidate_state = 'committed'
                  AND ($3::bool OR e.visibility = 'public'
                       OR (e.owner_group_id = ANY($4::uuid[])
                           AND (e.co_owner_group_id IS NULL
                                OR e.co_owner_group_id = ANY($4::uuid[]))))
            ),
            joined AS (
                SELECT
                    n.paragraph_id, n.neighbor_id, n.strength,
                    c.content, c.truth_value,
                    p.doi AS paper_doi
                FROM neighbors n
                JOIN claims c
                  ON c.id = n.neighbor_id
                 AND c.is_current AND c.candidate_state = 'committed'
                 AND ($3::bool OR c.visibility = 'public'
                      OR c.owner_group_id = ANY($4::uuid[]))
                LEFT JOIN LATERAL (
                    SELECT pp.doi
                    FROM edges asserts_e
                    JOIN papers pp ON pp.id = asserts_e.source_id
                    WHERE asserts_e.target_id = c.id
                      AND asserts_e.relationship = 'asserts'
                      AND asserts_e.source_type = 'paper'
                      AND (asserts_e.valid_to IS NULL OR asserts_e.valid_to > now())
                      AND ($3::bool OR asserts_e.visibility = 'public'
                           OR (asserts_e.owner_group_id = ANY($4::uuid[])
                               AND (asserts_e.co_owner_group_id IS NULL
                                    OR asserts_e.co_owner_group_id = ANY($4::uuid[]))))
                    ORDER BY asserts_e.created_at, asserts_e.id
                    LIMIT 1
                ) p ON true
            ),
            ranked AS (
                SELECT *,
                    ROW_NUMBER() OVER (PARTITION BY paragraph_id ORDER BY strength DESC, truth_value DESC) AS rn,
                    COUNT(*) OVER (PARTITION BY paragraph_id) AS total
                FROM joined
            )
            SELECT
                paragraph_id AS "paragraph_id!",
                neighbor_id AS "neighbor_id!",
                content AS "content!",
                strength AS "strength!",
                truth_value AS "truth_value!",
                paper_doi AS "paper_doi?",
                total AS "total!"
            FROM ranked
            WHERE rn <= $2
            "#,
            paragraph_ids,
            i64::from(corroborates_limit),
            v_bypass,
            v_groups
        )
        .fetch_all(&mut *conn)
        .await?;
        for r in rows {
            corroborates_total_by_paragraph
                .entry(r.paragraph_id)
                .or_insert_with(|| r.total.max(0) as usize);
            corroborates_by_paragraph
                .entry(r.paragraph_id)
                .or_default()
                .push(CorroboratesEdge {
                    claim_id: r.neighbor_id,
                    content: r.content,
                    similarity: r.strength,
                    paper_doi: r.paper_doi,
                });
        }
    }

    // 7b. Epistemic-edge neighbours — bidirectional, per-relationship capped.
    //
    // Carries the same static three-bind visibility form as the other ten queries in
    // this function. It was authored on a branch where `Viewer` did not exist, so it
    // arrived here without one — and because both branches merely ADDED a parameter to
    // this function, git conflicted only on the test call sites. Resolving those the
    // obvious way produces a tree that compiles, passes, and returns epistemic-edge
    // neighbours across tenancy boundaries. See ops note
    // 2026-09-18-tenancy-epistemic-edge-viewer-gap.md and claim 76df5e6e.
    //
    // Direction is part of the payload because it carries the meaning: an
    // incoming `refutes` means "is refuted by", which is the opposite claim
    // about credibility from an outgoing one.
    //
    // Three predicates beyond the neighbour claim's visibility, all applied in
    // `neighbors` / `joined` — BEFORE the window functions, so `total` (and the
    // hit's `epistemic_edges_truncated`) never counts a row the caller cannot see:
    //   * the EDGE's own tenancy, verbatim from `ClaimRepository::dispute_batch`.
    //     Migration 070 honours a `('group', G)` edge between two public claims,
    //     so the neighbour's visibility alone would disclose another group's
    //     private assertion that two public claims are related;
    //   * `EDGE_IN_FORCE` (`epigraph_db::repos::edge`), inlined because
    //     `query!` needs a literal: a retracted edge (`delete_edge` sets
    //     `valid_to`) is not live argument;
    //   * neighbour `is_current`, as `dispute_batch` joins `src.is_current`: a
    //     superseded claim is not live argument either.
    //
    // Nor is an edge or a neighbour that waits for review or was rejected
    // (migration 417); legs 7 and 9 leave those out as well.
    {
        let relationships: Vec<String> = EPISTEMIC_EDGE_RELATIONSHIPS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let rows = sqlx::query!(
            r#"
            WITH neighbors AS (
                SELECT e.source_id AS paragraph_id, e.target_id AS neighbor_id,
                       e.relationship, 'outgoing' AS direction
                FROM edges e
                WHERE e.source_id = ANY($1) AND e.relationship = ANY($3)
                  AND (e.valid_to IS NULL OR e.valid_to > now())
                  AND e.candidate_state = 'committed'
                  AND ($4::bool OR e.visibility = 'public'
                       OR (e.owner_group_id = ANY($5::uuid[])
                           AND (e.co_owner_group_id IS NULL
                                OR e.co_owner_group_id = ANY($5::uuid[]))))
                UNION ALL
                SELECT e.target_id AS paragraph_id, e.source_id AS neighbor_id,
                       e.relationship, 'incoming' AS direction
                FROM edges e
                WHERE e.target_id = ANY($1) AND e.relationship = ANY($3)
                  AND (e.valid_to IS NULL OR e.valid_to > now())
                  AND e.candidate_state = 'committed'
                  AND ($4::bool OR e.visibility = 'public'
                       OR (e.owner_group_id = ANY($5::uuid[])
                           AND (e.co_owner_group_id IS NULL
                                OR e.co_owner_group_id = ANY($5::uuid[]))))
            ),
            joined AS (
                SELECT n.paragraph_id, n.neighbor_id, n.relationship, n.direction,
                       c.content, c.truth_value
                FROM neighbors n
                JOIN claims c ON c.id = n.neighbor_id
                  AND c.is_current AND c.candidate_state = 'committed'
                  AND ($4::bool OR c.visibility = 'public'
                       OR c.owner_group_id = ANY($5::uuid[]))
            ),
            ranked AS (
                SELECT *,
                    ROW_NUMBER() OVER (
                        PARTITION BY paragraph_id, relationship
                        ORDER BY truth_value DESC, neighbor_id
                    ) AS rn,
                    COUNT(*) OVER (PARTITION BY paragraph_id) AS total
                FROM joined
            )
            SELECT
                paragraph_id AS "paragraph_id!",
                neighbor_id AS "neighbor_id!",
                content AS "content!",
                relationship AS "relationship!",
                direction AS "direction!",
                truth_value AS "truth_value!",
                total AS "total!"
            FROM ranked
            WHERE rn <= $2
            "#,
            paragraph_ids,
            i64::from(epistemic_limit),
            &relationships,
            v_bypass,
            v_groups
        )
        .fetch_all(&mut *conn)
        .await?;
        for r in rows {
            epistemic_edges_total_by_paragraph
                .entry(r.paragraph_id)
                .or_insert_with(|| r.total.max(0) as usize);
            epistemic_edges_by_paragraph
                .entry(r.paragraph_id)
                .or_default()
                .push(EpistemicEdgeNeighbor {
                    claim_id: r.neighbor_id,
                    content: r.content,
                    relationship: r.relationship,
                    direction: if r.direction == "incoming" {
                        EdgeDirection::Incoming
                    } else {
                        EdgeDirection::Outgoing
                    },
                    truth_value: r.truth_value,
                });
        }
    }

    // 8. continues_argument neighbors (Query A) — bidirectional.
    {
        let rows = sqlx::query!(
            r#"
            SELECT e.source_id AS "paragraph_id!", e.target_id AS "neighbor_id!"
            FROM edges e
            JOIN claims cn ON cn.id = e.target_id
            WHERE e.source_id = ANY($1) AND e.relationship = 'continues_argument'
              AND (e.valid_to IS NULL OR e.valid_to > now())
              AND cn.is_current
              AND ($2::bool OR cn.visibility = 'public'
                   OR cn.owner_group_id = ANY($3::uuid[]))
              AND ($2::bool OR e.visibility = 'public'
                   OR (e.owner_group_id = ANY($3::uuid[])
                       AND (e.co_owner_group_id IS NULL
                            OR e.co_owner_group_id = ANY($3::uuid[]))))
            UNION ALL
            SELECT e.target_id AS "paragraph_id!", e.source_id AS "neighbor_id!"
            FROM edges e
            JOIN claims cn ON cn.id = e.source_id
            WHERE e.target_id = ANY($1) AND e.relationship = 'continues_argument'
              AND (e.valid_to IS NULL OR e.valid_to > now())
              AND cn.is_current
              AND ($2::bool OR cn.visibility = 'public'
                   OR cn.owner_group_id = ANY($3::uuid[]))
              AND ($2::bool OR e.visibility = 'public'
                   OR (e.owner_group_id = ANY($3::uuid[])
                       AND (e.co_owner_group_id IS NULL
                            OR e.co_owner_group_id = ANY($3::uuid[]))))
            "#,
            paragraph_ids,
            v_bypass,
            v_groups
        )
        .fetch_all(&mut *conn)
        .await?;
        for r in rows {
            continues_argument_by_paragraph
                .entry(r.paragraph_id)
                .or_default()
                .push(r.neighbor_id);
        }
    }

    // 9. Atom-atom edges (Query C) — both directions. Restricted to non-decomposes_to
    //    edges between two level=3 atoms. atom_a is "ours" (a level=3 child of an
    //    input paragraph); atom_b is on the other end.
    {
        let our_atom_ids: Vec<Uuid> = atoms_by_paragraph
            .values()
            .flat_map(|v| v.iter().map(|a| a.atom_id))
            .collect();
        if !our_atom_ids.is_empty() {
            let rows = sqlx::query!(
                r#"
                WITH forward AS (
                    SELECT e.source_id AS atom_a, e.target_id AS atom_b, e.relationship
                    FROM edges e
                    JOIN claims ca ON ca.id = e.source_id
                    JOIN claims cb ON cb.id = e.target_id
                    WHERE e.source_id = ANY($1)
                      AND e.relationship != 'decomposes_to'
                      AND (e.valid_to IS NULL OR e.valid_to > now())
                      AND e.candidate_state = 'committed' AND cb.candidate_state = 'committed'
                      AND (ca.properties->>'level')::int = 3
                      AND (cb.properties->>'level')::int = 3
                      AND cb.is_current
                      AND ($2::bool OR cb.visibility = 'public'
                           OR cb.owner_group_id = ANY($3::uuid[]))
                      AND ($2::bool OR e.visibility = 'public'
                           OR (e.owner_group_id = ANY($3::uuid[])
                               AND (e.co_owner_group_id IS NULL
                                    OR e.co_owner_group_id = ANY($3::uuid[]))))
                ),
                backward AS (
                    SELECT e.target_id AS atom_a, e.source_id AS atom_b, e.relationship
                    FROM edges e
                    JOIN claims ca ON ca.id = e.target_id
                    JOIN claims cb ON cb.id = e.source_id
                    WHERE e.target_id = ANY($1)
                      AND e.relationship != 'decomposes_to'
                      AND (e.valid_to IS NULL OR e.valid_to > now())
                      AND e.candidate_state = 'committed' AND cb.candidate_state = 'committed'
                      AND (ca.properties->>'level')::int = 3
                      AND (cb.properties->>'level')::int = 3
                      AND cb.is_current
                      AND ($2::bool OR cb.visibility = 'public'
                           OR cb.owner_group_id = ANY($3::uuid[]))
                      AND ($2::bool OR e.visibility = 'public'
                           OR (e.owner_group_id = ANY($3::uuid[])
                               AND (e.co_owner_group_id IS NULL
                                    OR e.co_owner_group_id = ANY($3::uuid[]))))
                )
                SELECT atom_a AS "atom_a!", atom_b AS "atom_b!", relationship AS "relationship!"
                FROM forward
                UNION ALL
                SELECT atom_a AS "atom_a!", atom_b AS "atom_b!", relationship AS "relationship!"
                FROM backward
                "#,
                &our_atom_ids,
                v_bypass,
                v_groups
            )
            .fetch_all(&mut *conn)
            .await?;
            for r in rows {
                atom_atom_links_by_atom
                    .entry(r.atom_a)
                    .or_default()
                    .push((r.atom_b, r.relationship));
            }
        }
    }

    // 10. atom_b -> parent paragraphs (Query D). atom_b is the "outside" atom in
    //     atom-atom-bridge; we need to know which paragraph(s) decompose to it.
    {
        let atom_b_ids: Vec<Uuid> = atom_atom_links_by_atom
            .values()
            .flat_map(|v| v.iter().map(|(b, _)| *b))
            .collect();
        if !atom_b_ids.is_empty() {
            let rows = sqlx::query!(
                r#"
                SELECT e.source_id AS "paragraph_id!", e.target_id AS "atom_id!"
                FROM edges e
                JOIN claims c ON c.id = e.source_id
                WHERE e.target_id = ANY($1)
                  AND e.relationship = 'decomposes_to'
                  AND (e.valid_to IS NULL OR e.valid_to > now())
                  AND (c.properties->>'level')::int = 2
                  AND c.is_current
                  AND ($2::bool OR c.visibility = 'public'
                       OR c.owner_group_id = ANY($3::uuid[]))
                  AND ($2::bool OR e.visibility = 'public'
                       OR (e.owner_group_id = ANY($3::uuid[])
                           AND (e.co_owner_group_id IS NULL
                                OR e.co_owner_group_id = ANY($3::uuid[]))))
                "#,
                &atom_b_ids,
                v_bypass,
                v_groups
            )
            .fetch_all(&mut *conn)
            .await?;
            for r in rows {
                paragraphs_by_atom
                    .entry(r.atom_id)
                    .or_default()
                    .push(r.paragraph_id);
            }
        }
    }

    // 11. Build the union of all paragraph IDs that paragraph_meta + paper_meta
    //     must cover: input paragraphs ∪ continues_argument neighbors ∪
    //     atom-bridge parents ∪ atom-atom-bridge parents.
    let mut all_paragraph_ids: Vec<Uuid> = paragraph_ids.to_vec();
    for v in continues_argument_by_paragraph.values() {
        all_paragraph_ids.extend(v.iter().copied());
    }
    for atoms in atoms_by_paragraph.values() {
        for atom in atoms {
            all_paragraph_ids.extend(atom.bridge_to_paragraphs.iter().copied());
        }
    }
    for v in paragraphs_by_atom.values() {
        all_paragraph_ids.extend(v.iter().copied());
    }
    all_paragraph_ids.sort();
    all_paragraph_ids.dedup();

    // 1. Paragraphs themselves (content + truth_value + created_at) — extended
    //    to cover neighbor IDs.
    //
    //    Note what is NOT here: a `since` predicate. This fetch populates both
    //    the hits' own metadata AND their context (siblings, neighbours,
    //    atom parents), and the window is deliberately a hits-only concept —
    //    windowing here would blank the context of a legitimately-returned
    //    recent hit. The filtering happens on the candidate surfaces upstream.
    {
        let rows = sqlx::query!(
            "SELECT c.id, c.content, c.truth_value, c.created_at FROM claims c \
             WHERE c.id = ANY($1) \
               AND ($2::bool OR c.visibility = 'public' \
                    OR c.owner_group_id = ANY($3::uuid[]))",
            &all_paragraph_ids,
            v_bypass,
            v_groups
        )
        .fetch_all(&mut *conn)
        .await?;
        for r in rows {
            paragraph_meta.insert(
                r.id,
                ParagraphCore {
                    content: r.content,
                    truth_value: r.truth_value,
                    created_at: r.created_at,
                },
            );
        }
    }

    // 2. Papers via paper-attribution asserts edge — extended to cover neighbor IDs.
    {
        let rows = sqlx::query!(
            r#"
            SELECT
                e.target_id AS paragraph_id,
                p.id AS paper_id,
                p.doi,
                COALESCE(p.title, '') AS "title!"
            FROM edges e
            JOIN papers p ON p.id = e.source_id
            JOIN claims c ON c.id = e.target_id
            WHERE e.target_id = ANY($1)
              AND e.relationship = 'asserts'
              AND e.source_type = 'paper'
              AND (e.valid_to IS NULL OR e.valid_to > now())
              AND ($2::bool OR c.visibility = 'public'
                   OR c.owner_group_id = ANY($3::uuid[]))
              AND ($2::bool OR e.visibility = 'public'
                   OR (e.owner_group_id = ANY($3::uuid[])
                       AND (e.co_owner_group_id IS NULL
                            OR e.co_owner_group_id = ANY($3::uuid[]))))
            "#,
            &all_paragraph_ids,
            v_bypass,
            v_groups
        )
        .fetch_all(&mut *conn)
        .await?;
        for r in rows {
            paper_meta.insert(
                r.paragraph_id,
                PaperMeta {
                    paper_id: r.paper_id,
                    doi: Some(r.doi),
                    title: r.title,
                },
            );
        }
    }

    Ok(BatchedContext {
        paragraph_meta,
        paper_meta,
        paragraph_to_section,
        section_meta,
        atoms_by_paragraph,
        atoms_total_by_paragraph,
        siblings_by_paragraph,
        siblings_total_by_paragraph,
        corroborates_by_paragraph,
        corroborates_total_by_paragraph,
        epistemic_edges_by_paragraph,
        epistemic_edges_total_by_paragraph,
        continues_argument_by_paragraph,
        atom_atom_links_by_atom,
        paragraphs_by_atom,
    })
}

#[derive(Default)]
struct NeighborParagraphAccumulator {
    via: Vec<NeighborPath>,
}

fn neighbor_path_priority(p: &NeighborPath) -> u8 {
    match p {
        NeighborPath::ContinuesArgument => 0,
        NeighborPath::AtomBridge { .. } => 1,
        NeighborPath::AtomAtomBridge { .. } => 2,
    }
}

/// Build the per-hit `neighbor_paragraphs` list.
///
/// Aggregates three reachability paths (continues_argument, atom-bridge,
/// atom-atom-bridge) across `ctx`, dedupes by paragraph_id, drops siblings
/// plus the result paragraph itself plus paragraphs missing paper attribution,
/// sorts by (min path priority asc, truth_value desc), and caps at
/// `neighbor_paragraphs_limit`.
///
/// Returns `(materialized, total_pre_truncation, truncated_flag)`.
pub fn assemble_neighbor_paragraphs(
    paragraph_id: Uuid,
    atoms: &[AtomChild],
    siblings: &[SiblingParagraph],
    ctx: &BatchedContext,
    neighbor_paragraphs_limit: u32,
) -> (Vec<NeighborParagraph>, usize, bool) {
    let mut by_id: std::collections::HashMap<Uuid, NeighborParagraphAccumulator> =
        Default::default();

    // (1) continues_argument
    if let Some(neighbors) = ctx.continues_argument_by_paragraph.get(&paragraph_id) {
        for nbr in neighbors {
            if *nbr == paragraph_id {
                continue;
            }
            by_id
                .entry(*nbr)
                .or_default()
                .via
                .push(NeighborPath::ContinuesArgument);
        }
    }

    // (2) atom-bridge
    for atom in atoms.iter() {
        for parent in &atom.bridge_to_paragraphs {
            if *parent == paragraph_id {
                continue;
            }
            by_id
                .entry(*parent)
                .or_default()
                .via
                .push(NeighborPath::AtomBridge {
                    atom_id: atom.atom_id,
                });
        }
    }

    // (3) atom-atom-bridge
    let atom_ids_under_p: std::collections::HashSet<Uuid> =
        atoms.iter().map(|a| a.atom_id).collect();
    for atom_a in atom_ids_under_p.iter() {
        if let Some(links) = ctx.atom_atom_links_by_atom.get(atom_a) {
            for (atom_b, relationship) in links {
                if let Some(parent_paragraphs) = ctx.paragraphs_by_atom.get(atom_b) {
                    for parent in parent_paragraphs {
                        if *parent == paragraph_id {
                            continue;
                        }
                        by_id
                            .entry(*parent)
                            .or_default()
                            .via
                            .push(NeighborPath::AtomAtomBridge {
                                atom_a: *atom_a,
                                atom_b: *atom_b,
                                relationship: relationship.clone(),
                            });
                    }
                }
            }
        }
    }

    // Drop siblings (avoid duplicate reporting per spec §3.8).
    let sibling_ids: std::collections::HashSet<Uuid> =
        siblings.iter().map(|s| s.paragraph_id).collect();
    by_id.retain(|pid, _| !sibling_ids.contains(pid));

    // Drop paragraphs with no paper meta.
    by_id.retain(|pid, _| ctx.paper_meta.contains_key(pid));

    let neighbor_paragraphs_total = by_id.len();

    // Materialize.
    let mut materialized: Vec<NeighborParagraph> = by_id
        .into_iter()
        .filter_map(|(pid, acc)| {
            let core = ctx.paragraph_meta.get(&pid)?;
            let paper = ctx.paper_meta.get(&pid)?.clone();
            Some(NeighborParagraph {
                paragraph_id: pid,
                content: core.content.clone(),
                truth_value: core.truth_value,
                paper,
                via: acc.via,
                candidate_state: None,
            })
        })
        .collect();

    materialized.sort_by(|a, b| {
        let a_p = a
            .via
            .iter()
            .map(neighbor_path_priority)
            .min()
            .unwrap_or(255);
        let b_p = b
            .via
            .iter()
            .map(neighbor_path_priority)
            .min()
            .unwrap_or(255);
        a_p.cmp(&b_p).then(
            b.truth_value
                .partial_cmp(&a.truth_value)
                .unwrap_or(std::cmp::Ordering::Equal),
        )
    });

    let limit = neighbor_paragraphs_limit as usize;
    let neighbor_paragraphs_truncated = materialized.len() > limit;
    materialized.truncate(limit);

    (
        materialized,
        neighbor_paragraphs_total,
        neighbor_paragraphs_truncated,
    )
}

#[cfg(test)]
mod tests {
    use epigraph_engine::rerank::{HttpRerankClient, RerankProviderConfig};

    /// This crate links the real rerank client, not the stub
    /// `epigraph-engine` compiles without its `rerank` feature. A front end
    /// must not depend on another one to turn that feature on (backlog
    /// 2c0d2ea9: the API got it only through the MCP crate).
    #[test]
    fn recall_links_the_real_rerank_client() {
        let client = HttpRerankClient::new(RerankProviderConfig {
            endpoint: "http://localhost".into(),
            model: "m".into(),
            api_key: "k".into(),
        });
        assert!(
            client.is_ok(),
            "epigraph-service must enable epigraph-engine's `rerank` feature"
        );
    }
}
