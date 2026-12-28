//! Library API for the LLM bridge reranker.
//!
//! Two entry points:
//! - [`rerank_global_join`] — original behaviour: scan all pairs above similarity
//!   threshold (drives the `rerank_bridges` CLI default mode).
//! - [`rerank_candidates_table`] — read pairs from a caller-supplied table
//!   that any pool connection can see (`rerank_bridges --candidates-table`).
//! - [`find_candidates_from_table`] + [`rerank_candidates`] — the same, split
//!   so the read can run in the session that owns a TEMP scratch table
//!   (drives `bridge_component` / `bridge_sweep` / the cross-source verifier).
//!
//! All share the same batch loop, prompt, and edge-creation helpers.

use epigraph_db::repos::claim::not_sealed_sql;
use epigraph_engine::matching::verifier::ClaimCheck;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::bridge::candidates::public_current;
use crate::enrichment::llm_client::{create_llm_client, LlmError, LlmProvider};
use crate::enrichment::rate_limit::RateLimitBudget;
use crate::rerank::candidates::{CandidatePair, DiscardReason, ValidationResult};
use crate::rerank::errors::RerankError;
use crate::rerank::prompt::{build_validation_prompt, parse_validation_response};

// =============================================================================
// CONFIG / SUMMARY
// =============================================================================

/// Which claims a run may take its candidates from. In either scope the claims
/// are read again just before each model call, whose prompt is written from that
/// read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClaimScope {
    /// Both ends public and current, checked when the candidates are read and
    /// again just before each model call, because a run can outlast a change.
    /// An edge is written only while both ends are still in the scope.
    #[default]
    PublicCurrent,
    /// Every claim the connection reads, less the sealed ones, whose text is a
    /// placeholder. For a caller that has already chosen
    /// its pairs under its own rule: the cross-source verifier
    /// ([`crate::matching_client::RerankBridgesClient`]).
    Corpus,
}

impl ClaimScope {
    /// The scope as an `AND …` fragment over the two claim aliases.
    fn and_clause(self, a: &str, b: &str) -> String {
        match self {
            Self::PublicCurrent => {
                format!("AND {} AND {}", public_current(a), public_current(b))
            }
            Self::Corpus => format!("AND {} AND {}", not_sealed_sql(a), not_sealed_sql(b)),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RerankConfig {
    pub min_similarity: f64,
    pub batch_size: usize,
    pub provider: String,
    pub model: Option<String>,
    pub dry_run: bool,
    pub limit: Option<i64>,
    /// Which claims candidates are taken from.
    pub scope: ClaimScope,
    /// Print per-batch progress to stdout. Binary sets true; library callers
    /// that just want a summary should leave false.
    pub verbose: bool,
    /// How long the calls may wait for rate limits in all. Clones share it, so
    /// one config, or copies of one, is one budget.
    pub rate_limit: RateLimitBudget,
}

impl Default for RerankConfig {
    fn default() -> Self {
        Self {
            min_similarity: 0.40,
            batch_size: 10,
            provider: "epigraph".to_string(),
            model: None,
            dry_run: false,
            limit: None,
            scope: ClaimScope::default(),
            verbose: false,
            rate_limit: RateLimitBudget::default(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct RerankSummary {
    /// Number of candidate pairs sent to the LLM (= input candidate count,
    /// less `out_of_scope`).
    pub candidates_evaluated: usize,
    /// Pairs dropped just before their model call because an end had left
    /// [`RerankConfig::scope`] since the candidates were read.
    pub out_of_scope: usize,
    /// Pairs the LLM marked `valid: true` (regardless of edge creation).
    pub llm_accepted: usize,
    /// Pairs the LLM marked `valid: false`.
    pub llm_rejected: usize,
    /// Edges actually inserted (zero if `dry_run` is set).
    pub edges_created: usize,
    /// Per-batch errors (LLM failures, edge insert failures, missing entries).
    pub errors: usize,
    /// Accepted pairs whose edge could not be checked or written. Also counted
    /// in `errors`.
    pub edge_failures: usize,
    /// Accepted pairs whose edge was not written because an end had left
    /// [`RerankConfig::scope`] since the model call. Not an error.
    pub edges_withheld: usize,
    /// Batches whose answers do not count as complete: no answer, no usable
    /// verdict in it, or an entry in it that names no pair of the batch. No
    /// verdict of such a batch is acted on.
    pub batches_lost: usize,
    /// Model calls made, those repeated after a rate limit included.
    pub model_calls: usize,
    /// Wall-clock duration of the rerank loop.
    pub duration_ms: u128,
    /// First accepted pair whose relationship is `contradicts`.
    pub sample_contradiction: Option<CandidatePair>,
    /// Counts per accepted relationship type.
    pub relationship_counts: std::collections::HashMap<String, usize>,
    /// Per-pair LLM verdicts in input order. Lets library callers (e.g. the
    /// cross-source matcher's verifier wrapper) attribute verdicts back to
    /// their pairs without re-parsing. Populated regardless of `dry_run`.
    pub per_pair_verdicts: Vec<PerPairVerdict>,
    /// Pairs that were batched but got no usable verdict, each with the reason.
    /// Disjoint from `per_pair_verdicts`. A batched pair in neither list is one
    /// the model answered about and simply omitted — that distinction is the
    /// point of this field.
    ///
    /// `errors` counts these; this says *why*. Note the complement is not
    /// visible here: a pair the caller asked about that never survived
    /// `find_candidates_from_table` appears in neither list and in no counter,
    /// because the reranker never saw it.
    pub per_pair_discards: Vec<PerPairDiscard>,
}

impl RerankSummary {
    /// Counts of `per_pair_discards` by reason, keyed on the
    /// [`DiscardReason::as_str`] text.
    ///
    /// **The values are pair counts, not event counts.** A batch-scoped reason
    /// is recorded against every unexplained pair in its batch, so a single
    /// malformed entry in a batch of 50 silent pairs reports as `50`. Read an
    /// entry as "50 pairs got no verdict, and this is why", never as "50 things
    /// went wrong".
    ///
    /// This is the operational readout the old `errors` counter could not give:
    /// `errors: 300` is the same number whether one LLM call failed on a
    /// 300-pair run, the model answered and omitted 300 pairs, or 300 entries
    /// named relationships outside the vocabulary. Those call for completely
    /// different responses.
    ///
    /// Consumed today only by `rerank_inner`'s end-of-run `eprintln!`. It is
    /// deliberately not written anywhere persistent — see [`DiscardReason`].
    pub fn discard_breakdown(&self) -> std::collections::BTreeMap<&'static str, usize> {
        let mut out = std::collections::BTreeMap::new();
        for d in &self.per_pair_discards {
            *out.entry(d.reason.as_str()).or_insert(0) += 1;
        }
        out
    }

    /// Whether the run did what it was asked: no batch was lost
    /// ([`Self::batches_lost`]), and every accepted edge was written.
    ///
    /// The bridge programs exit 1 when it did not. Not the same as
    /// `errors == 0`, which also counts single pairs the model left out of, or
    /// answered wrongly in, an otherwise usable answer.
    pub fn is_complete(&self) -> bool {
        self.edge_failures == 0 && self.batches_lost == 0
    }
}

/// What `bridge_component` and `bridge_sweep` report about one rerank.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RerankReport {
    pub candidates_evaluated: usize,
    /// Pairs left out before their model call ([`RerankSummary::out_of_scope`]).
    pub out_of_scope: usize,
    pub llm_accepted: usize,
    pub llm_rejected: usize,
    pub edges_created: usize,
    pub edge_failures: usize,
    /// [`RerankSummary::edges_withheld`].
    pub edges_withheld: usize,
    /// [`RerankSummary::batches_lost`].
    pub batches_lost: usize,
    /// Pairs without a verdict, plus `edge_failures`.
    pub errors: usize,
    /// Pairs without a verdict, by reason ([`RerankSummary::discard_breakdown`]).
    /// A pair the model left out of a readable answer has no reason, so it is
    /// in `errors` only.
    pub no_verdict: std::collections::BTreeMap<&'static str, usize>,
    /// [`RerankSummary::is_complete`].
    pub complete: bool,
    pub duration_ms: u128,
}

impl From<&RerankSummary> for RerankReport {
    fn from(s: &RerankSummary) -> Self {
        Self {
            candidates_evaluated: s.candidates_evaluated,
            out_of_scope: s.out_of_scope,
            llm_accepted: s.llm_accepted,
            llm_rejected: s.llm_rejected,
            edges_created: s.edges_created,
            edge_failures: s.edge_failures,
            edges_withheld: s.edges_withheld,
            batches_lost: s.batches_lost,
            errors: s.errors,
            no_verdict: s.discard_breakdown(),
            complete: s.is_complete(),
            duration_ms: s.duration_ms,
        }
    }
}

/// Per-pair verdict surfaced alongside aggregate counts. Mirrors the
/// `ValidationResult` shape but carries the candidate's UUIDs so callers can
/// align it with their own pair list.
#[derive(Debug, Clone)]
pub struct PerPairVerdict {
    pub source_id: Uuid,
    pub target_id: Uuid,
    pub valid: bool,
    pub relationship: Option<String>,
    pub strength: Option<f64>,
    pub rationale: String,
}

/// A pair that was assigned to a batch but got no usable verdict out of it,
/// keyed to the candidate's UUIDs so callers can align it without re-parsing.
#[derive(Debug, Clone)]
pub struct PerPairDiscard {
    pub source_id: Uuid,
    pub target_id: Uuid,
    pub reason: DiscardReason,
}

/// Everything one LLM batch yields, in one value.
///
/// Extracted from [`rerank_inner`] so the parse → attribute step is reachable
/// without a database or a live LLM. The tests at the bottom of this module
/// drive it directly, which is the point: they exercise the same code the batch
/// loop runs, rather than a re-implementation of it.
pub(crate) struct BatchInterpretation {
    /// Entries that survived parsing and validation, in response order.
    pub results: Vec<ValidationResult>,
    /// One per surviving entry, keyed to the batch's claim UUIDs.
    pub verdicts: Vec<PerPairVerdict>,
    /// Unanswered pairs whose silence is explained by a discard.
    pub discards: Vec<PerPairDiscard>,
    /// Batch indices with no surviving entry — the model was silent about
    /// them, or their entry was discarded. Counted as errors by the caller.
    pub unanswered: Vec<usize>,
    /// Whether the batch counts in [`RerankSummary::batches_lost`].
    pub lost: bool,
}

/// No list of verdicts came back for this batch: the LLM call itself failed or
/// was not made, or the model declined, or its answer was not JSON.
///
/// Every pair is unanswered and every one carries `reason`
/// ([`DiscardReason::BatchCallFailed`], [`DiscardReason::RateLimited`],
/// [`DiscardReason::ScopeCheckFailed`],
/// [`DiscardReason::AnswerRefused`] or [`DiscardReason::AnswerUnreadable`]).
/// Without this, a failed call left all
/// `batch_size` pairs looking exactly like pairs the model *answered about and
/// omitted* — the same conflation this module exists to remove, one layer up.
pub(crate) fn interpret_failed_batch(
    batch: &[CandidatePair],
    reason: DiscardReason,
) -> BatchInterpretation {
    BatchInterpretation {
        results: Vec::new(),
        verdicts: Vec::new(),
        discards: batch
            .iter()
            .map(|pair| PerPairDiscard {
                source_id: pair.source_id,
                target_id: pair.target_id,
                reason,
            })
            .collect(),
        unanswered: (0..batch.len()).collect(),
        lost: true,
    }
}

/// Parse one batch response and attribute every entry back to its pair.
///
/// Pure: no I/O. `batch` is the slice of candidates the prompt described, so
/// `batch.len()` is the bound `pair_index` is checked against.
///
/// Attribution rule, and the reason it is shaped this way: a reason is
/// recorded *against a pair*, so it has to be true of that pair. A discard
/// naming an in-range `pair_index` is pair-scoped and belongs to that pair.
/// Everything else — a non-array response, an entry too broken to read an
/// index from, an index outside the batch — is batch-scoped: it is reported
/// against every otherwise-unexplained unanswered pair, but worded as a
/// statement about the batch (see [`DiscardReason::as_str`]), never as a claim
/// that *this* pair's entry was the broken one. Batch-scoped damage therefore
/// suppresses the "the model was silent about this pair" reading without
/// fabricating attribution — an instrument that guesses is worse than one that
/// admits what it does not know.
pub(crate) fn interpret_batch_response(
    batch: &[CandidatePair],
    json: &serde_json::Value,
) -> BatchInterpretation {
    let parsed = parse_validation_response(json, batch.len());
    let mut results = parsed.results;

    let mut attributed: std::collections::HashMap<usize, DiscardReason> =
        std::collections::HashMap::new();
    let mut batch_wide: Option<DiscardReason> = None;
    for discard in &parsed.discards {
        match discard.pair_index {
            Some(i) if i < batch.len() && discard.reason.is_pair_scoped() => {
                attributed.entry(i).or_insert(discard.reason);
            }
            // Batch-scoped: keep the first one seen. Reporting several
            // batch-level faults per pair would not tell a reader anything the
            // first one doesn't, and would make the strings ungroupable.
            //
            // The classification is total on purpose: anything that lands here
            // is about to be smeared over every unexplained pair in the batch,
            // so a reason worded as a claim about one identified pair would
            // become false for all the others. `parse_validation_response`
            // already bounds-checks the index it recovers, which should make
            // this branch unreachable for a pair-scoped reason — the downgrade
            // makes the invariant structural rather than a promise about the
            // caller's care, so a future reason cannot reopen it.
            _ => {
                let reason = if discard.reason.is_pair_scoped() {
                    DiscardReason::UnattributableEntry
                } else {
                    discard.reason
                };
                batch_wide.get_or_insert(reason);
            }
        }
    }
    // An entry that names no pair of the batch leaves in doubt which pairs the
    // other entries are about, so none of them is a verdict.
    if batch_wide.is_some() {
        results.clear();
    }

    // One verdict per pair: entries that agree count once, and entries that do
    // not are no verdict.
    let says = |r: &ValidationResult| (r.valid, r.valid.then(|| r.relationship.clone()));
    let mut first: std::collections::HashMap<usize, _> = std::collections::HashMap::new();
    for r in &results {
        if *first.entry(r.pair_index).or_insert_with(|| says(r)) != says(r) {
            attributed.insert(r.pair_index, DiscardReason::ContradictoryEntries);
        }
    }
    results.retain(|r| {
        attributed.get(&r.pair_index) != Some(&DiscardReason::ContradictoryEntries)
            && first.remove(&r.pair_index).is_some()
    });

    let verdicts: Vec<PerPairVerdict> = results
        .iter()
        .map(|result| {
            let pair = &batch[result.pair_index];
            PerPairVerdict {
                source_id: pair.source_id,
                target_id: pair.target_id,
                valid: result.valid,
                relationship: result.relationship.clone(),
                strength: result.strength,
                rationale: result.rationale.clone(),
            }
        })
        .collect();

    let responded: std::collections::HashSet<usize> =
        results.iter().map(|r| r.pair_index).collect();
    let unanswered: Vec<usize> = (0..batch.len())
        .filter(|i| !responded.contains(i))
        .collect();

    let discards: Vec<PerPairDiscard> = unanswered
        .iter()
        .filter_map(|&i| {
            let reason = attributed.get(&i).copied().or(batch_wide)?;
            Some(PerPairDiscard {
                source_id: batch[i].source_id,
                target_id: batch[i].target_id,
                reason,
            })
        })
        .collect();

    let lost = results.is_empty();

    BatchInterpretation {
        results,
        verdicts,
        discards,
        unanswered,
        lost,
    }
}

// =============================================================================
// PUBLIC ENTRY POINTS
// =============================================================================

/// Rerank the global candidate space — equivalent to the original
/// `rerank_bridges` invocation pattern. `source_filter` and `target_filter`
/// are optional WHERE fragments aliased as `c1` / `c2`; each narrows
/// `config.scope`.
pub async fn rerank_global_join(
    pool: &PgPool,
    source_filter: Option<&str>,
    target_filter: Option<&str>,
    config: &RerankConfig,
) -> Result<RerankSummary, RerankError> {
    let candidates = find_candidates_global(pool, source_filter, target_filter, config).await?;
    rerank_inner(pool, candidates, config).await
}

/// Rerank pairs from a caller-supplied table. The table must have
/// `(source_id uuid, target_id uuid)` columns; any extra columns are ignored.
/// Similarity is recomputed in SQL for consistency with the global path.
///
/// The table is read on a connection taken from `pool`, so it must be a
/// regular table (e.g. one an operator passes to `rerank_bridges
/// --candidates-table`). A TEMP table is visible only in the session that
/// created it, which a pool connection is in general not: for that case run
/// [`find_candidates_from_table`] on the owning connection or transaction,
/// then [`rerank_candidates`] on the pool.
///
/// Caveats for callers (Tasks 4/5):
/// - `config.min_similarity` is **ignored** in this path — selection is the
///   caller's responsibility.
/// - The caller should deduplicate pairs ordered consistently (e.g. always
///   `min(a,b), max(a,b)`); duplicate `(A,B)` and `(B,A)` rows would burn LLM
///   tokens twice before the post-hoc `edge_exists` check skips the second
///   insert.
pub async fn rerank_candidates_table(
    pool: &PgPool,
    candidates_table: &str,
    config: &RerankConfig,
) -> Result<RerankSummary, RerankError> {
    let candidates = {
        let mut conn = pool.acquire().await?;
        find_candidates_from_table(&mut conn, candidates_table, config).await?
    };
    rerank_inner(pool, candidates, config).await
}

/// Run the LLM batch loop over candidates already read by
/// [`find_candidates_from_table`].
///
/// Edge checks and (unless `config.dry_run`) edge writes run on `pool`. The
/// candidates are owned values, so the connection or transaction they were
/// read on — and any TEMP scratch table on it — can be released before the
/// loop's LLM calls start.
pub async fn rerank_candidates(
    pool: &PgPool,
    candidates: Vec<CandidatePair>,
    config: &RerankConfig,
) -> Result<RerankSummary, RerankError> {
    rerank_inner(pool, candidates, config).await
}

// =============================================================================
// CANDIDATE DISCOVERY
// =============================================================================

async fn find_candidates_global(
    pool: &PgPool,
    source_filter: Option<&str>,
    target_filter: Option<&str>,
    config: &RerankConfig,
) -> Result<Vec<CandidatePair>, RerankError> {
    let source_clause = source_filter.map_or(String::new(), |f| format!("AND ({f})"));
    let target_clause = target_filter.map_or(String::new(), |f| format!("AND ({f})"));
    let scope_clause = config.scope.and_clause("c1", "c2");
    let limit_clause = config
        .limit
        .map_or("LIMIT 10000".to_string(), |n| format!("LIMIT {n}"));

    let query = format!(
        r#"
        SELECT
            c1.id AS source_id,
            c1.content AS source_content,
            c1.properties->>'paper_doi' AS source_doi,
            c2.id AS target_id,
            c2.content AS target_content,
            c2.properties->>'paper_doi' AS target_doi,
            (1 - (c1.embedding <=> c2.embedding))::float8 AS similarity
        FROM claims c1
        JOIN claims c2 ON c2.id > c1.id
        WHERE c1.embedding IS NOT NULL
          AND c2.embedding IS NOT NULL
          AND (1 - (c1.embedding <=> c2.embedding)) >= $1
          AND NOT EXISTS (
              SELECT 1 FROM edges e
              WHERE (e.source_id = c1.id AND e.target_id = c2.id)
                 OR (e.source_id = c2.id AND e.target_id = c1.id)
          )
          {scope_clause}
          {source_clause}
          {target_clause}
        ORDER BY similarity DESC
        {limit_clause}
        "#
    );

    let rows = sqlx::query_as::<
        _,
        (
            Uuid,
            String,
            Option<String>,
            Uuid,
            String,
            Option<String>,
            f64,
        ),
    >(&query)
    .bind(config.min_similarity)
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(
            |(
                source_id,
                source_content,
                source_doi,
                target_id,
                target_content,
                target_doi,
                similarity,
            )| CandidatePair {
                source_id,
                target_id,
                source_content,
                target_content,
                source_doi,
                target_doi,
                similarity,
            },
        )
        .collect())
}

/// Read the candidate pairs listed in `candidates_table` (columns
/// `(source_id uuid, target_id uuid)`), joined to their claims, on `conn`.
///
/// Pairs without an embedding on either side, pairs already connected by an
/// edge in either direction, and pairs outside `config.scope` are dropped; `config.limit` caps the rest,
/// highest similarity first. `config.min_similarity` is ignored here.
///
/// `conn` must be a session that can see the table. For a TEMP table that is
/// the connection or transaction that created it — pass `&mut *tx`. Running
/// this on any other pool connection fails with "relation does not exist",
/// which is why it takes a connection rather than a pool.
pub async fn find_candidates_from_table(
    conn: &mut PgConnection,
    candidates_table: &str,
    config: &RerankConfig,
) -> Result<Vec<CandidatePair>, RerankError> {
    // SECURITY: candidates_table is interpolated into SQL — restrict to a
    // safe identifier shape to block injection. Caller is internal but the
    // table name comes from CLI args.
    if !is_safe_identifier(candidates_table) {
        return Err(RerankError::Config(format!(
            "candidates_table name must be [a-zA-Z0-9_]+: {candidates_table}"
        )));
    }

    let scope_clause = config.scope.and_clause("c1", "c2");
    let limit_clause = config.limit.map_or(String::new(), |n| format!("LIMIT {n}"));

    let query = format!(
        r#"
        SELECT
            c1.id AS source_id,
            c1.content AS source_content,
            c1.properties->>'paper_doi' AS source_doi,
            c2.id AS target_id,
            c2.content AS target_content,
            c2.properties->>'paper_doi' AS target_doi,
            (1 - (c1.embedding <=> c2.embedding))::float8 AS similarity
        FROM {candidates_table} ct
        JOIN claims c1 ON c1.id = ct.source_id
        JOIN claims c2 ON c2.id = ct.target_id
        WHERE c1.embedding IS NOT NULL
          AND c2.embedding IS NOT NULL
          AND NOT EXISTS (
              SELECT 1 FROM edges e
              WHERE (e.source_id = c1.id AND e.target_id = c2.id)
                 OR (e.source_id = c2.id AND e.target_id = c1.id)
          )
          {scope_clause}
        ORDER BY similarity DESC
        {limit_clause}
        "#
    );

    let rows = sqlx::query_as::<
        _,
        (
            Uuid,
            String,
            Option<String>,
            Uuid,
            String,
            Option<String>,
            f64,
        ),
    >(&query)
    .fetch_all(&mut *conn)
    .await?;

    Ok(rows
        .into_iter()
        .map(
            |(
                source_id,
                source_content,
                source_doi,
                target_id,
                target_content,
                target_doi,
                similarity,
            )| CandidatePair {
                source_id,
                target_id,
                source_content,
                target_content,
                source_doi,
                target_doi,
                similarity,
            },
        )
        .collect())
}

/// The text and DOI of those of `ids` that are in `scope` now.
async fn read_claims(
    pool: &PgPool,
    scope: ClaimScope,
    ids: &[Uuid],
) -> Result<std::collections::HashMap<Uuid, (String, Option<String>)>, sqlx::Error> {
    Ok(
        sqlx::query_as::<_, (Uuid, String, Option<String>)>(&format!(
            "SELECT c.id, c.content, c.properties->>'paper_doi' \
           FROM claims c WHERE c.id = ANY($1) {}",
            match scope {
                ClaimScope::PublicCurrent => format!("AND {}", public_current("c")),
                ClaimScope::Corpus => format!("AND {}", not_sealed_sql("c")),
            }
        ))
        .bind(ids)
        .fetch_all(pool)
        .await?
        .into_iter()
        .map(|(id, content, doi)| (id, (content, doi)))
        .collect(),
    )
}

/// The pairs of `batch` whose two claims are in `scope` now, with the text and
/// DOI read by [`read_claims`].
async fn read_again(
    pool: &PgPool,
    scope: ClaimScope,
    batch: &[CandidatePair],
) -> Result<Vec<CandidatePair>, sqlx::Error> {
    let ids: Vec<Uuid> = batch
        .iter()
        .flat_map(|p| [p.source_id, p.target_id])
        .collect();
    let claims = read_claims(pool, scope, &ids).await?;
    Ok(batch
        .iter()
        .filter_map(|p| {
            let (source_content, source_doi) = claims.get(&p.source_id)?.clone();
            let (target_content, target_doi) = claims.get(&p.target_id)?.clone();
            Some(CandidatePair {
                source_id: p.source_id,
                target_id: p.target_id,
                source_content,
                target_content,
                source_doi,
                target_doi,
                similarity: p.similarity,
            })
        })
        .collect())
}

fn is_safe_identifier(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

// =============================================================================
// CORE BATCH LOOP
// =============================================================================

async fn rerank_inner(
    pool: &PgPool,
    candidates: Vec<CandidatePair>,
    config: &RerankConfig,
) -> Result<RerankSummary, RerankError> {
    let started = std::time::Instant::now();
    let mut summary = RerankSummary {
        candidates_evaluated: candidates.len(),
        ..Default::default()
    };

    if candidates.is_empty() {
        summary.duration_ms = started.elapsed().as_millis();
        return Ok(summary);
    }

    let llm = client(config)?;
    let model_name = llm.model_name().to_string();

    let num_batches = candidates.len().div_ceil(config.batch_size);

    for (batch_idx, batch) in candidates.chunks(config.batch_size).enumerate() {
        if config.verbose {
            println!(
                "\n--- Batch {}/{} ({} pairs) ---",
                batch_idx + 1,
                num_batches,
                batch.len()
            );
        }

        // From here on `batch` is what the last prompt described: every
        // `pair_index` the model answers with is an index into it.
        let (batch, answer) = ask(pool, &*llm, config, batch, &mut summary).await;
        let batch = &batch[..];
        if batch.is_empty() {
            continue;
        }
        let json = match answer {
            Ok(json) => json,
            Err(reason) => {
                summary.errors += batch.len();
                summary.batches_lost += 1;
                // Record WHY these pairs have no verdict. Bumping `errors` and
                // moving on used to leave every pair in the batch
                // indistinguishable from one the model answered about and
                // omitted.
                summary
                    .per_pair_discards
                    .extend(interpret_failed_batch(batch, reason).discards);
                continue;
            }
        };

        let BatchInterpretation {
            results,
            verdicts,
            discards,
            unanswered,
            lost,
        } = interpret_batch_response(batch, &json);
        summary.batches_lost += usize::from(lost);

        // Capture per-pair verdicts before mutating `summary` further. Output
        // preserves input order across batches.
        summary.per_pair_verdicts.extend(verdicts);
        summary.per_pair_discards.extend(discards);

        for result in &results {
            let pair = &batch[result.pair_index];

            if result.valid {
                summary.llm_accepted += 1;
                let rel = result.relationship.as_deref().unwrap_or("analogous");
                let str_val = result.strength.unwrap_or(0.5);

                *summary
                    .relationship_counts
                    .entry(rel.to_string())
                    .or_insert(0) += 1;

                if rel == "contradicts" && summary.sample_contradiction.is_none() {
                    summary.sample_contradiction = Some(pair.clone());
                }

                if config.verbose {
                    let rationale_preview: String = result.rationale.chars().take(80).collect();
                    println!(
                        "  ACCEPT pair {} (sim={:.3}): {} --[{}({:.2})]--> {} | {}",
                        result.pair_index,
                        pair.similarity,
                        &pair.source_id.to_string()[..8],
                        rel,
                        str_val,
                        &pair.target_id.to_string()[..8],
                        rationale_preview
                    );
                }

                if !config.dry_run {
                    match edge_exists(pool, pair.source_id, pair.target_id).await {
                        Ok(true) => {
                            if config.verbose {
                                println!("    (edge already exists, skipping)");
                            }
                        }
                        Ok(false) => {
                            match create_edge(pool, config.scope, pair, result, &model_name).await {
                                Ok(Some(edge_id)) => {
                                    summary.edges_created += 1;
                                    if config.verbose {
                                        println!("    Created edge {edge_id}");
                                    }
                                }
                                Ok(None) => {
                                    summary.edges_withheld += 1;
                                    if config.verbose {
                                        println!("    (a claim has left the scope, skipping)");
                                    }
                                }
                                Err(e) => {
                                    summary.errors += 1;
                                    summary.edge_failures += 1;
                                    eprintln!("    ERROR creating edge: {e}");
                                }
                            }
                        }
                        Err(e) => {
                            summary.errors += 1;
                            summary.edge_failures += 1;
                            eprintln!("    ERROR checking edge existence: {e}");
                        }
                    }
                }
            } else {
                summary.llm_rejected += 1;
                if config.verbose {
                    let rationale_preview: String = result.rationale.chars().take(100).collect();
                    println!(
                        "  REJECT pair {} (sim={:.3}): {}",
                        result.pair_index, pair.similarity, rationale_preview
                    );
                }
            }
        }

        // Count pairs the LLM didn't return usable results for.
        for i in unanswered {
            eprintln!("  WARNING: LLM did not return a result for pair {i}");
            summary.errors += 1;
        }
    }

    // One line naming *what kind* of failure the `errors` count is made of.
    // Unconditional (not `verbose`-gated) because the library callers — the
    // cross-source sweep in particular — run with `verbose: false` and are
    // exactly the ones whose operators have no other trace.
    //
    // The header says "pairs" because that is what the numbers count: one
    // batch-scoped fault is reported against every unexplained pair in its
    // batch, so `50 × the LLM call for this batch failed` is fifty affected
    // pairs, not fifty failed calls. Leaving that ambiguous would make the
    // instrument's own output misreadable.
    let breakdown = summary.discard_breakdown();
    if !breakdown.is_empty() {
        let rendered: Vec<String> = breakdown
            .iter()
            .map(|(reason, n)| format!("{n} × {reason}"))
            .collect();
        eprintln!(
            "  no-verdict breakdown (pairs, by reason): {}",
            rendered.join("; ")
        );
    }

    summary.duration_ms = started.elapsed().as_millis();
    Ok(summary)
}

// =============================================================================
// EDGE HELPERS (private)
// =============================================================================

/// Check if an edge already exists between two claims (either direction).
pub(crate) async fn edge_exists(pool: &PgPool, a: Uuid, b: Uuid) -> Result<bool, sqlx::Error> {
    let row = sqlx::query_scalar::<_, i64>(
        r#"
        SELECT COUNT(*) FROM edges
        WHERE source_type = 'claim' AND target_type = 'claim'
          AND ((source_id = $1 AND target_id = $2)
            OR (source_id = $2 AND target_id = $1))
        "#,
    )
    .bind(a)
    .bind(b)
    .fetch_one(pool)
    .await?;

    Ok(row > 0)
}

/// Create a validated edge in the edges table. `None`: an end is no longer in
/// `scope`, which the insert itself checks, and nothing was written.
pub(crate) async fn create_edge(
    pool: &PgPool,
    scope: ClaimScope,
    pair: &CandidatePair,
    result: &ValidationResult,
    model_name: &str,
) -> Result<Option<Uuid>, sqlx::Error> {
    let properties = serde_json::json!({
        "strength": result.strength.unwrap_or(0.5),
        "cosine_similarity": pair.similarity,
        "validation_method": "llm_rerank",
        "validation_model": model_name,
        "rationale": result.rationale,
        "source_doi": pair.source_doi,
        "target_doi": pair.target_doi,
        "source": "rerank_bridges",
    });

    let relationship = result.relationship.as_deref().unwrap_or("analogous");

    let scope_clause = scope.and_clause("c1", "c2");
    sqlx::query_scalar::<_, Uuid>(&format!(
        r#"
        INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, properties)
        SELECT c1.id, 'claim', c2.id, 'claim', $3, $4
        FROM claims c1, claims c2
        WHERE c1.id = $1 AND c2.id = $2 {scope_clause}
        RETURNING id
        "#
    ))
    .bind(pair.source_id)
    .bind(pair.target_id)
    .bind(relationship)
    .bind(properties)
    .fetch_optional(pool)
    .await
}

fn client(config: &RerankConfig) -> Result<std::sync::Arc<dyn LlmProvider>, RerankError> {
    // The LLM client factory reads `ENRICHMENT_MODEL` from env. If the caller
    // supplied an override via `config.model`, propagate it before constructing
    // the client. (Process-global mutation; library callers in async contexts
    // should be aware, but the rerank loop is single-shot per process today.)
    if let Some(ref model) = config.model {
        std::env::set_var("ENRICHMENT_MODEL", model);
    }
    create_llm_client(&config.provider).map_err(|e| RerankError::Llm(e.to_string()))
}

/// Two pairs of plain facts, one related and one not, that are in no database.
fn control_pairs() -> [CandidatePair; 2] {
    let pair = |n: u128, source: &str, target: &str, similarity| CandidatePair {
        source_id: Uuid::from_u128(2 * n),
        target_id: Uuid::from_u128(2 * n + 1),
        source_content: source.into(),
        target_content: target.into(),
        source_doi: None,
        target_doi: None,
        similarity,
    };
    [
        pair(
            1,
            "Water boils at a lower temperature when the surrounding pressure is reduced.",
            "On a high mountain, where air pressure is low, water boils below 100 degrees Celsius.",
            0.85,
        ),
        pair(
            2,
            "Copper conducts electricity better than iron at room temperature.",
            "The bark of the cork oak grows back after it has been harvested.",
            0.40,
        ),
    ]
}

/// Ask the model about `pairs` as they are, in the prompt of any other batch and
/// with the waits `budget` allows after rate limits. Returns the number of pairs
/// with a usable verdict, or the reason there is no answer, and the model calls
/// made.
async fn ask_as_given(
    llm: &dyn LlmProvider,
    budget: &RateLimitBudget,
    pairs: &[CandidatePair],
) -> (Result<usize, DiscardReason>, usize) {
    let prompt = build_validation_prompt(pairs);
    let (answer, calls) = budget.call(|| llm.complete_json(&prompt)).await;
    let usable = match answer {
        Ok(json) => Ok(interpret_batch_response(pairs, &json).verdicts.len()),
        Err(e) => Err(report_no_answer("a check question", pairs, &e)),
    };
    (usable, calls)
}

fn why_no_answer(e: &LlmError) -> DiscardReason {
    match e {
        LlmError::Refusal { .. } => DiscardReason::AnswerRefused,
        LlmError::MalformedResponse { .. } => DiscardReason::AnswerUnreadable,
        LlmError::RateLimited { .. } => DiscardReason::RateLimited,
        _ => DiscardReason::BatchCallFailed,
    }
}

/// Log that a call about `pairs` got no answer, and return why.
///
/// The line gives the kind of failure, the length of its message and the claim
/// ids. The message itself is left out: it may hold the model's reply, which may
/// quote the claims.
fn report_no_answer(asked: &str, pairs: &[CandidatePair], e: &LlmError) -> DiscardReason {
    let kind = match e {
        LlmError::NotAvailable(_) => "no provider",
        LlmError::RequestFailed { .. } => "request failed",
        LlmError::MalformedResponse { .. } => "malformed response",
        LlmError::RateLimited { .. } => "rate limited",
        LlmError::MissingApiKey { .. } => "no API key",
        LlmError::Refusal { .. } => "refusal",
    };
    let reason = why_no_answer(e);
    let ids: Vec<String> = pairs
        .iter()
        .map(|p| format!("{}/{}", p.source_id, p.target_id))
        .collect();
    eprintln!(
        "  ERROR asking the model {asked}: {} ({kind}, message of {} bytes not shown); pairs: {}",
        reason.as_str(),
        e.to_string().len(),
        ids.join(" ")
    );
    reason
}

/// Ask the model about [`control_pairs`]. Returns whether both got a usable
/// verdict, whatever it says, and the model calls made.
pub(crate) async fn ask_control(config: &RerankConfig) -> Result<(bool, usize), RerankError> {
    let llm = client(config)?;
    let pairs = control_pairs();
    let (usable, calls) = ask_as_given(&*llm, &config.rate_limit, &pairs).await;
    Ok((usable == Ok(pairs.len()), calls))
}

/// Ask the model about `claim` beside a text of [`control_pairs`]. A claim that
/// is not in the scope is not asked about.
///
/// The answer settles every pair of the claim, so a reply that cannot be used is
/// asked for once more. A refusal is not: the same prompt gets the same one.
pub(crate) async fn ask_about_claim(
    pool: &PgPool,
    config: &RerankConfig,
    claim: Uuid,
) -> Result<ClaimCheck, RerankError> {
    let read = read_claims(pool, config.scope, &[claim]).await?;
    let Some((content, doi)) = read.get(&claim).cloned() else {
        return Ok(ClaimCheck::default());
    };
    let [_, mut pair] = control_pairs();
    pair.source_id = claim;
    pair.source_content = content;
    pair.source_doi = doi;
    let llm = client(config)?;
    let pairs = [pair];
    let budget = &config.rate_limit;
    let (mut usable, mut model_calls) = ask_as_given(&*llm, budget, &pairs).await;
    let refused = usable == Err(DiscardReason::AnswerRefused);
    let limited = |usable| usable == Err(DiscardReason::RateLimited);
    if usable != Ok(1)
        && !refused
        && !limited(usable)
        && !usable.is_err_and(DiscardReason::is_call_missing)
    {
        let (second, calls) = ask_as_given(&*llm, budget, &pairs).await;
        usable = second;
        model_calls += calls;
    }
    let call_failed = usable.is_err_and(DiscardReason::is_call_missing);
    Ok(ClaimCheck {
        declined: usable != Ok(1) && !call_failed && !limited(usable),
        model_calls,
        call_failed,
    })
}

/// Ask the model about `batch`, again after each wait that
/// [`RerankConfig::rate_limit`] allows. Once that is used up nothing is sent.
///
/// The claims are read just before each send, a repeated one included, and the
/// prompt is written from that read. Pairs that have left the scope are dropped
/// and counted in [`RerankSummary::out_of_scope`].
///
/// Returns the pairs the last prompt described with the model's answer, or with
/// the reason there is none. When no pair was left to ask about, the list is
/// empty, nothing was sent, and the answer means nothing.
async fn ask(
    pool: &PgPool,
    llm: &dyn LlmProvider,
    config: &RerankConfig,
    batch: &[CandidatePair],
    summary: &mut RerankSummary,
) -> (Vec<CandidatePair>, Result<serde_json::Value, DiscardReason>) {
    let mut pairs = batch.to_vec();
    let budget = &config.rate_limit;
    loop {
        if budget.is_used_up() {
            return (pairs, Err(DiscardReason::RateLimited));
        }
        match read_again(pool, config.scope, &pairs).await {
            Ok(read) => {
                let dropped = pairs.len() - read.len();
                summary.out_of_scope += dropped;
                summary.candidates_evaluated -= dropped;
                pairs = read;
            }
            Err(e) => {
                eprintln!("  ERROR checking the batch's claims: {e}");
                return (pairs, Err(DiscardReason::ScopeCheckFailed));
            }
        }
        if pairs.is_empty() {
            return (pairs, Ok(serde_json::Value::Null));
        }
        summary.model_calls += 1;
        match llm.complete_json(&build_validation_prompt(&pairs)).await {
            Ok(json) => {
                budget.answered();
                return (pairs, Ok(json));
            }
            Err(LlmError::RateLimited { retry_after_secs }) => {
                budget.wait(retry_after_secs).await;
            }
            Err(e) => {
                budget.answered();
                let reason = report_no_answer("a batch", &pairs, &e);
                return (pairs, Err(reason));
            }
        }
    }
}

// =============================================================================
// TESTS
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate() -> CandidatePair {
        CandidatePair {
            source_id: Uuid::new_v4(),
            target_id: Uuid::new_v4(),
            source_content: "src".to_string(),
            target_content: "tgt".to_string(),
            source_doi: None,
            target_doi: None,
            similarity: 0.5,
        }
    }

    /// `summary.errors` counts every batch index without a surviving result —
    /// discarded entries included. Extracting the loop into
    /// `interpret_batch_response` must not quietly change that count.
    #[test]
    fn interpret_counts_discarded_and_silent_pairs_alike_as_unanswered() {
        let batch = vec![candidate(), candidate(), candidate()];
        let json = serde_json::json!([
            // pair 0 omitted (silent); pair 1 discarded (bad relationship)
            {"pair_index": 1, "valid": true, "relationship": "causes",
             "strength": 0.7, "rationale": "r"},
            {"pair_index": 2, "valid": true, "relationship": "supports",
             "strength": 0.7, "rationale": "r"},
        ]);

        let interpretation = interpret_batch_response(&batch, &json);

        assert_eq!(interpretation.unanswered, vec![0, 1]);
        assert_eq!(interpretation.results.len(), 1);
        assert_eq!(interpretation.verdicts.len(), 1);
        // Only the discarded pair gets a reason; the silent one gets none, and
        // that absence is the signal.
        assert_eq!(interpretation.discards.len(), 1);
        assert_eq!(interpretation.discards[0].source_id, batch[1].source_id);
        assert_eq!(
            interpretation.discards[0].reason,
            DiscardReason::RelationshipOutOfVocabulary
        );
    }

    /// A `pair_index` outside the batch names no real pair, so it must be
    /// treated as batch damage — reported against every unanswered pair, never
    /// pinned to a pair we merely guessed at.
    #[test]
    fn out_of_bounds_index_is_batch_scoped_not_pinned_to_a_pair() {
        let batch = vec![candidate(), candidate()];
        let json = serde_json::json!([
            {"pair_index": 7, "valid": true, "relationship": "supports",
             "strength": 0.7, "rationale": "r"}
        ]);

        let interpretation = interpret_batch_response(&batch, &json);

        assert_eq!(interpretation.unanswered, vec![0, 1]);
        assert_eq!(interpretation.discards.len(), 2);
        for d in &interpretation.discards {
            assert_eq!(d.reason, DiscardReason::PairIndexOutOfBounds);
        }
    }

    /// A batch whose LLM call never returned yields no verdicts, every pair
    /// unanswered, and a `BatchCallFailed` reason for each — so downstream can
    /// say "we never got an answer" instead of "the model omitted this pair".
    #[test]
    fn failed_batch_marks_every_pair_as_call_failed() {
        let batch = vec![candidate(), candidate(), candidate()];

        let interpretation = interpret_failed_batch(&batch, DiscardReason::BatchCallFailed);

        assert!(interpretation.results.is_empty());
        assert!(interpretation.verdicts.is_empty());
        assert_eq!(interpretation.unanswered, vec![0, 1, 2]);
        assert_eq!(interpretation.discards.len(), 3);
        for (d, pair) in interpretation.discards.iter().zip(&batch) {
            assert_eq!(d.reason, DiscardReason::BatchCallFailed);
            assert_eq!(d.source_id, pair.source_id);
        }
    }

    /// Scope classification is what keeps the emitted strings true: only
    /// reasons carrying an in-range `pair_index` may be attributed to a pair.
    #[test]
    fn only_entry_level_reasons_are_pair_scoped() {
        for r in [
            DiscardReason::EntrySchemaMismatch,
            DiscardReason::RelationshipOutOfVocabulary,
            DiscardReason::StrengthOutOfRange,
            DiscardReason::ContradictoryEntries,
        ] {
            assert!(r.is_pair_scoped(), "{r:?} should be pair-scoped");
        }
        for r in [
            DiscardReason::BatchCallFailed,
            DiscardReason::RateLimited,
            DiscardReason::AnswerRefused,
            DiscardReason::AnswerUnreadable,
            DiscardReason::ScopeCheckFailed,
            DiscardReason::ResponseNotArray,
            DiscardReason::UnattributableEntry,
            DiscardReason::PairIndexOutOfBounds,
        ] {
            assert!(!r.is_pair_scoped(), "{r:?} should be batch-scoped");
            assert!(
                r.as_str().contains("batch"),
                "batch-scoped reason {r:?} must say so: {:?}",
                r.as_str()
            );
        }
    }

    /// The invariant behind every emitted string, asserted as a property rather
    /// than pinned by one fixture: nothing that ends up smeared across a whole
    /// batch may be worded as a claim about one identified pair.
    ///
    /// The entry below is malformed (`valid` is a plain `bool`, so `"yes"`
    /// fails deserialization) *and* names an index outside the batch. Before
    /// the bounds check in `parse_validation_response`, the index was recovered
    /// and the discard came back pair-scoped as `EntrySchemaMismatch`; the
    /// `i < batch.len()` guard in `interpret_batch_response` then rejected it,
    /// dropping a pair-scoped reason into the batch-wide slot, from where
    /// "this pair's entry did not match the verdict schema" was reported
    /// against pairs that never had an entry at all.
    #[test]
    fn a_batch_wide_reason_is_never_worded_as_a_claim_about_one_pair() {
        let batch = vec![candidate(), candidate()];
        let json = serde_json::json!([{"pair_index": 7, "valid": "yes"}]);

        let interpretation = interpret_batch_response(&batch, &json);

        assert_eq!(
            interpretation.discards.len(),
            2,
            "both silent pairs must be explained, or this test proves nothing"
        );
        for d in &interpretation.discards {
            assert!(
                !d.reason.is_pair_scoped(),
                "{:?} smeared batch-wide but is worded as a claim about one \
                 pair: {:?}",
                d.reason,
                d.reason.as_str()
            );
        }
    }

    /// A lost batch or a lost edge makes a run incomplete; a pair the model
    /// left out of, or answered wrongly in, a usable answer does not.
    #[test]
    fn a_run_is_complete_unless_a_batch_or_an_edge_was_lost() {
        let batch = [candidate(), candidate()];
        let entry = |pair_index: usize, relationship: &str| {
            serde_json::json!({
                "pair_index": pair_index, "valid": true, "relationship": relationship,
                "strength": 0.7, "rationale": "r"
            })
        };
        let good = |i| entry(i, "supports");
        let bad = |i| entry(i, "causes");
        let garbage = serde_json::json!("no entry");
        // (complete, pairs without a verdict, the model's answer)
        for (complete, errors, json) in [
            (true, 0, serde_json::json!([good(0), good(1)])),
            (true, 1, serde_json::json!([good(0)])),
            (true, 1, serde_json::json!([good(0), bad(1)])),
            (false, 2, serde_json::json!({"verdicts": []})),
            (false, 2, serde_json::json!([])),
            (false, 2, serde_json::json!([bad(0), bad(1)])),
            (false, 2, serde_json::json!([garbage])),
            // An entry that names no pair of the batch voids the others.
            (false, 2, serde_json::json!([good(0), garbage])),
            (false, 2, serde_json::json!([good(0), good(2)])),
            (false, 2, serde_json::json!([good(1), good(2)])),
            (false, 2, serde_json::json!([good(0), good(1), garbage])),
            (false, 2, serde_json::json!([good(0), good(1), good(2)])),
        ] {
            let summary = summarize(vec![interpret_batch_response(&batch, &json)]);
            assert_eq!(summary.per_pair_verdicts.len(), 2 - errors, "{json}");
            assert_eq!(summary.errors, errors, "{json}");
            assert_eq!(summary.is_complete(), complete, "{json}");
        }
        for reason in [
            DiscardReason::BatchCallFailed,
            DiscardReason::RateLimited,
            DiscardReason::AnswerRefused,
            DiscardReason::AnswerUnreadable,
            DiscardReason::ScopeCheckFailed,
        ] {
            let summary = summarize(vec![interpret_failed_batch(&batch, reason)]);
            assert_eq!(summary.errors, 2);
            assert!(!summary.is_complete(), "{reason:?}");
        }
        let edge_lost = RerankSummary {
            edge_failures: 1,
            ..RerankSummary::default()
        };
        assert!(!edge_lost.is_complete());
    }

    /// Several entries for one pair give one verdict when they agree, and none
    /// when they do not.
    #[test]
    fn a_pair_has_one_verdict_or_none() {
        let batch = [candidate(), candidate()];
        let entry = |pair_index: usize, valid: bool, relationship: &str| {
            serde_json::json!({
                "pair_index": pair_index, "valid": valid, "relationship": relationship,
                "strength": 0.7, "rationale": "r"
            })
        };
        let yes = entry(0, true, "supports");
        let no = entry(0, false, "supports");
        for (again, verdicts) in [(&yes, 2), (&no, 1), (&entry(0, true, "contradicts"), 1)] {
            let json = serde_json::json!([yes, entry(1, true, "refines"), again]);
            let got = interpret_batch_response(&batch, &json);
            assert_eq!(got.verdicts.len(), verdicts, "{json}");
            assert_eq!(got.results.len(), verdicts, "{json}");
            assert_eq!(got.unanswered.len(), 2 - verdicts, "{json}");
            assert!(!got.lost, "{json}");
            if let [d] = &got.discards[..] {
                assert_eq!(d.source_id, batch[0].source_id);
                assert_eq!(d.reason, DiscardReason::ContradictoryEntries);
            } else {
                assert_eq!(verdicts, 2, "{json}");
            }
        }
        // Agreed rejections, whatever relationship they carry.
        let json = serde_json::json!([no, entry(0, false, "refines")]);
        assert_eq!(interpret_batch_response(&batch, &json).verdicts.len(), 1);
    }

    /// Accumulate batches into a `RerankSummary` the way `rerank_inner` does,
    /// so the tests below read the same struct a production caller reads.
    fn summarize(batches: Vec<BatchInterpretation>) -> RerankSummary {
        let mut s = RerankSummary::default();
        for b in batches {
            s.errors += b.unanswered.len();
            s.batches_lost += usize::from(b.lost);
            s.per_pair_verdicts.extend(b.verdicts);
            s.per_pair_discards.extend(b.discards);
        }
        s
    }

    /// The headline defect, at the level where it is actually observable.
    ///
    /// A batch whose LLM call failed outright and a pair the model answered
    /// about and omitted are completely different events — one means the
    /// verifier never ran, the other means it ran and had nothing to say — and
    /// they call for opposite operator responses. Before this change both
    /// showed up as nothing but `+1 errors`, so a run reporting `errors: 300`
    /// could be one dead API key or three hundred genuinely-silent pairs and
    /// there was no way to tell.
    #[test]
    fn failed_llm_call_and_model_silence_are_distinguishable_in_the_summary() {
        let call_failed = candidate();
        let silent = candidate();

        let s = summarize(vec![
            interpret_failed_batch(
                std::slice::from_ref(&call_failed),
                DiscardReason::BatchCallFailed,
            ),
            // Well-formed empty array: the model answered and named nobody.
            interpret_batch_response(std::slice::from_ref(&silent), &serde_json::json!([])),
        ]);

        assert_eq!(s.errors, 2, "both pairs are still counted as errors");
        assert_eq!(
            s.discard_breakdown(),
            [("the LLM call for this batch failed", 1)]
                .into_iter()
                .collect(),
            "a failed call must be named, and model silence must NOT be — the \
             absence of a reason is what marks genuine silence"
        );
    }

    /// The other bypass the reverted PR #381 got wrong. An out-of-vocabulary
    /// relationship is a real model answer we threw away; silence is not. Both
    /// used to be a bare `continue` plus `+1 errors`.
    #[test]
    fn discarded_entry_and_model_silence_are_distinguishable_in_the_summary() {
        let silent = candidate();
        let oov = candidate();
        let batch = vec![silent, oov.clone()];
        let json = serde_json::json!([
            {"pair_index": 1, "valid": true, "relationship": "causes",
             "strength": 0.7, "rationale": "A causes B"}
        ]);

        let s = summarize(vec![interpret_batch_response(&batch, &json)]);

        assert_eq!(s.errors, 2);
        assert_eq!(s.per_pair_discards.len(), 1, "only the discarded pair");
        assert_eq!(s.per_pair_discards[0].source_id, oov.source_id);
        assert_eq!(
            s.discard_breakdown(),
            [(
                "this pair's relationship was outside the accepted vocabulary",
                1
            )]
            .into_iter()
            .collect()
        );
    }

    /// `discard_breakdown`'s values count *pairs*, not faults. One damaged
    /// entry in a batch of three silent pairs reports as `3`, which is why the
    /// rendered line says "(pairs, by reason)" — a reader who takes the number
    /// as an event count would conclude three separate things went wrong.
    #[test]
    fn breakdown_values_count_affected_pairs_not_faults() {
        let batch = vec![candidate(), candidate(), candidate()];
        // A single out-of-range entry: one fault, three unexplained pairs.
        let json = serde_json::json!([
            {"pair_index": 9, "valid": true, "relationship": "supports",
             "strength": 0.7, "rationale": "r"}
        ]);

        let s = summarize(vec![interpret_batch_response(&batch, &json)]);

        assert_eq!(
            s.discard_breakdown(),
            [(
                "the batch response contained an entry naming a pair_index outside the batch",
                3
            )]
            .into_iter()
            .collect(),
            "one fault, three pairs — the count is of pairs"
        );
    }

    #[test]
    fn test_is_safe_identifier_accepts_alphanumeric_underscore() {
        assert!(is_safe_identifier("foo"));
        assert!(is_safe_identifier("foo_bar"));
        assert!(is_safe_identifier("Foo123"));
        assert!(is_safe_identifier("_underscore"));
        assert!(is_safe_identifier("bridge_test_candidates"));
    }

    #[test]
    fn test_is_safe_identifier_rejects_injection() {
        assert!(!is_safe_identifier(""));
        assert!(!is_safe_identifier("foo; DROP TABLE"));
        assert!(!is_safe_identifier("foo bar"));
        assert!(!is_safe_identifier("foo-bar"));
        assert!(!is_safe_identifier("foo.bar"));
        assert!(!is_safe_identifier("foo'bar"));
        assert!(!is_safe_identifier("\"foo\""));
    }

    #[test]
    fn test_edge_properties_schema() {
        let pair = CandidatePair {
            source_id: Uuid::new_v4(),
            target_id: Uuid::new_v4(),
            source_content: "src".to_string(),
            target_content: "tgt".to_string(),
            source_doi: Some("paper/123".to_string()),
            target_doi: Some("textbook/chem".to_string()),
            similarity: 0.48,
        };
        let result = ValidationResult {
            pair_index: 0,
            valid: true,
            relationship: Some("supports".to_string()),
            strength: Some(0.75),
            rationale: "Genuine scientific connection".to_string(),
        };

        // Mirror the JSON shape that create_edge() builds — keep this in sync.
        let properties = serde_json::json!({
            "strength": result.strength.unwrap_or(0.5),
            "cosine_similarity": pair.similarity,
            "validation_method": "llm_rerank",
            "validation_model": "claude-sonnet-5-6",
            "rationale": result.rationale,
            "source_doi": pair.source_doi,
            "target_doi": pair.target_doi,
            "source": "rerank_bridges",
        });

        assert!(properties["strength"].is_number());
        assert!(properties["cosine_similarity"].is_number());
        assert_eq!(properties["validation_method"], "llm_rerank");
        assert!(properties["validation_model"].is_string());
        assert!(properties["rationale"].is_string());
        assert_eq!(properties["source"], "rerank_bridges");
    }
}
