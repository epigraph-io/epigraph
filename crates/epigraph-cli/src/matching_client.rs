//! Production [`VerifierClient`] for the cross-source matcher.
//!
//! The engine crate (`epigraph-engine::matching::verifier`) defines the trait;
//! we cannot define this impl there because `epigraph-cli` already depends on
//! `epigraph-engine`. This module wraps [`crate::rerank::find_candidates_from_table`]
//! and [`crate::rerank::rerank_candidates`] and harvests per-pair verdicts from the extended [`RerankSummary::per_pair_verdicts`]
//! channel (no edges written — dry-run only).
//!
//! [`VerifierClient`]: epigraph_engine::matching::verifier::VerifierClient
//! [`RerankSummary::per_pair_verdicts`]: crate::rerank::RerankSummary::per_pair_verdicts

use std::collections::{HashMap, HashSet};

use async_trait::async_trait;
use epigraph_engine::matching::verifier::{
    Verdict, VerifierClient, VerifyReport, REJECTED_RELATIONSHIP,
};
use sqlx::PgPool;
use uuid::Uuid;

use crate::rerank::{
    find_candidates_from_table, rerank_candidates, ClaimScope, PerPairVerdict, RerankConfig,
    RerankSummary,
};

/// Wraps the Phase 7 reranker as a [`VerifierClient`].
///
/// Each `verify()` call:
/// 1. Opens one transaction and creates a `TEMP` table named
///    `matcher_verify_<uuid>` (safe identifier characters only) with
///    `ON COMMIT DROP`.
/// 2. Inserts the pairs, deduplicated to canonical `(min, max)` order so the
///    reranker doesn't bill us twice for `(A,B)` and `(B,A)`.
/// 3. Reads the candidates back with `find_candidates_from_table` in the same
///    transaction, commits (which drops the table), then runs
///    `rerank_candidates` with `dry_run=true`. Edges are NOT written by the
///    reranker — the matcher policy layer owns that.
/// 4. Joins the per-pair verdicts back to the input order via
///    [`align_verdicts`]. Pairs the reranker returned no row for yield `None`
///    ("no answer"), which the pipeline skips; the LLM's own `valid: false`
///    rejections are a real answer and carry
///    [`epigraph_engine::matching::verifier::REJECTED_RELATIONSHIP`].
pub struct RerankBridgesClient {
    pool: PgPool,
    config: RerankConfig,
}

impl RerankBridgesClient {
    /// New client with default rerank config (dry-run forced, batch=10) and
    /// [`ClaimScope::Corpus`]: `cross_source_sweep` matches over the whole
    /// corpus and verifies every pair it scored.
    pub fn new(pool: PgPool) -> Self {
        let config = RerankConfig {
            dry_run: true,
            scope: ClaimScope::Corpus,
            ..RerankConfig::default()
        };
        Self { pool, config }
    }

    /// Override the rerank config; `dry_run` is forced to `true` regardless of
    /// what the caller passes, since edge-writing is the matcher policy's job.
    /// The caller's `scope` is kept.
    pub fn with_config(pool: PgPool, mut config: RerankConfig) -> Self {
        config.dry_run = true;
        Self { pool, config }
    }
}

/// Join the reranker's per-pair output back onto the caller's pair list,
/// preserving order and the one-slot-per-input-pair contract.
///
/// `None` is returned for any pair the reranker produced **no row** for, *for
/// any reason whatsoever*. That is the verifier saying *"I have no answer"*, and
/// it must stay distinct from every verdict value. The known upstream paths, as
/// of writing, are these five — and none of them is a finding about the pair:
///
/// 1. the model answered the batch but omitted this pair,
/// 2. the batch's LLM call failed outright — `rerank::core::rerank_inner`'s
///    `call_llm_with_retry` `Err` arm bumps `summary.errors` and `continue`s, so
///    every pair in that batch is absent,
/// 3. the pair never reached the model at all —
///    `rerank::core::find_candidates_from_table` filters out pairs already
///    connected by any edge in either direction (and anything without an
///    embedding), while the matcher pipeline applies no such filter, so on a
///    re-run the highest-scoring pairs are systematically absent,
/// 4. [`crate::rerank::RerankConfig::limit`] truncated the candidate set before
///    the batch loop,
/// 5. [`crate::rerank::prompt::parse_validation_response`] dropped the model's
///    answer — an unparseable item, a `pair_index` out of bounds, or a
///    `valid: true` answer whose `relationship` is outside `VALID_RELATIONSHIPS`
///    or whose `strength` is outside `[0.3, 1.0]`.
///
/// The list is deliberately *not* load-bearing: this function keys on the
/// absence of a row, so a sixth path added tomorrow lands on `None` too. That
/// matters, since PR #381 tried to tell such paths apart inside a rationale
/// string, enumerated only some of them, and shipped a literal that asserted
/// "the model returned no entry" for pairs the model was demonstrably never
/// asked about. Because a `None` causes the pipeline to write nothing, no
/// string asserts anything and none can be false.
///
/// `valid: false` is the opposite case: the model *did* answer and said the
/// pair is not a real bridge. It is stamped with
/// [`REJECTED_RELATIONSHIP`], which `map_relationship` sends to
/// `MatchVerdict::Distinct` → Reject — the same outcome it has always had, now
/// carried by a string that means only that.
///
/// It used to be stamped with the literal `"derives_from"`, which reached
/// `Distinct` only via the `_` fallback arm, i.e. only because `derives_from`
/// was an unmapped member of the reranker's own vocabulary. That made a
/// rejection and a `valid: true, relationship: "derives_from"` endorsement
/// byte-identical by the time the policy layer saw them (issue #388), and it
/// would have turned any future `derives_from` arm into a silent rewrite of
/// every rejection — `MatchVerdict::Overlapping.promotion_disposition()` is
/// `Corroborate`, so the rejections would have become human-promotable into
/// `CORROBORATES` edges.
pub fn align_verdicts(
    pairs: &[(Uuid, Uuid)],
    per_pair_verdicts: Vec<PerPairVerdict>,
) -> Vec<Option<Verdict>> {
    // Index verdicts by canonical pair so we can re-align to caller order.
    let mut by_pair: HashMap<(Uuid, Uuid), PerPairVerdict> = HashMap::new();
    for v in per_pair_verdicts {
        let key = if v.source_id < v.target_id {
            (v.source_id, v.target_id)
        } else {
            (v.target_id, v.source_id)
        };
        by_pair.insert(key, v);
    }

    pairs
        .iter()
        .map(|(a, b)| {
            let key = if a < b { (*a, *b) } else { (*b, *a) };
            // No row from the reranker => no answer. Do NOT fabricate one.
            let per_pair = by_pair.get(&key)?;
            if !per_pair.valid {
                return Some(Verdict {
                    source_id: *a,
                    target_id: *b,
                    relationship: REJECTED_RELATIONSHIP.to_string(),
                    strength: per_pair.strength.unwrap_or(0.0) as f32,
                    rationale: per_pair.rationale.clone(),
                });
            }
            Some(Verdict {
                source_id: *a,
                target_id: *b,
                relationship: per_pair
                    .relationship
                    .clone()
                    .unwrap_or_else(|| "analogous".to_string()),
                strength: per_pair.strength.unwrap_or(0.5) as f32,
                rationale: per_pair.rationale.clone(),
            })
        })
        .collect()
}

/// The pairs of `sent` the reranker returned no row for. Every one of them
/// reached the model, so unlike a pair that was filtered out beforehand it is
/// worth asking about again. Orientation does not matter.
fn unanswered_pairs(
    sent: &[(Uuid, Uuid)],
    per_pair_verdicts: &[PerPairVerdict],
) -> Vec<(Uuid, Uuid)> {
    let ordered = |a: Uuid, b: Uuid| if a < b { (a, b) } else { (b, a) };
    let answered: HashSet<(Uuid, Uuid)> = per_pair_verdicts
        .iter()
        .map(|v| ordered(v.source_id, v.target_id))
        .collect();
    sent.iter()
        .copied()
        .filter(|&(a, b)| !answered.contains(&ordered(a, b)))
        .collect()
}

/// Did this rerank call reach the model for at least one pair and come back
/// with a usable answer for **none** of them?
///
/// That is an outage, not a finding, and it must not be reported as a run of
/// `None`s. `rerank_inner`'s LLM-failure arm does `continue`, not `return Err`,
/// so a total provider failure returns `Ok` with an empty `per_pair_verdicts` —
/// which post-fix means every pair is skipped, nothing is written, the pipeline
/// returns `Ok`, and `cross_source_sweep` would go on to stamp
/// `last_match_scan_at` on every seed and exit 0. Seven days of seeds
/// black-holed by a successful-looking sweep. This has already been observed in
/// prod as `401 Unauthorized` on every verifier call while the process still
/// exited 0 with well-formed JSON — `cross-source-sweep-nightly.sh` currently
/// greps stderr for auth strings to catch it, a heuristic this check replaces
/// structurally.
///
/// `candidates_evaluated` is the count that survived
/// `find_candidates_from_table`, so pairs dropped **before** the model — already
/// edged (the routine, high-volume case on a re-run), no embedding, or
/// `limit`-truncated — are not counted here. A fully already-linked corpus
/// therefore yields `candidates_evaluated == 0` and is *not* flagged: the sweep
/// legitimately had nothing to ask, and must still stamp its seeds or it would
/// re-scan the same window forever. The predicate fires only when the model was
/// genuinely asked and genuinely said nothing usable.
///
/// A *partial* failure is deliberately not flagged: some real answers came back,
/// those are findings, and the unanswered remainder is reported through
/// `RunReport::unanswered_pairs`, whose seeds the sweep leaves unstamped so the
/// next one asks again. An honest batch of `valid: false` answers is
/// likewise not flagged — `rerank_inner` pushes rejections into
/// `per_pair_verdicts` too, so "the model said no to everything" is a result,
/// not an outage.
///
/// **Known wedge, accepted deliberately.** A *persistent* malformed-response
/// mode — every answer dropped by
/// [`crate::rerank::prompt::parse_validation_response`] because the
/// `relationship` is out of vocabulary or the `strength` is outside
/// `[0.3, 1.0]` — also leaves `per_pair_verdicts` empty and so fires this
/// predicate. That is intended: a model emitting only unusable answers is
/// malfunctioning. But because the error aborts the run *upstream* of the
/// `last_match_scan_at` stamp, the sweep will retry the same seed window every
/// night until an operator intervenes. Loud-and-stuck is the deliberate choice
/// over silent-and-advancing; the alternative — telling a transport failure
/// apart from a parse failure — is not derivable from `RerankSummary::errors`
/// (the whole-batch arm adds `batch.len()` at once, the parse-drop path adds one
/// per unanswered index) and would need a new field on the summary.
pub fn is_total_verifier_outage(summary: &RerankSummary) -> bool {
    summary.candidates_evaluated > 0 && summary.per_pair_verdicts.is_empty()
}

#[async_trait]
impl VerifierClient for RerankBridgesClient {
    async fn verify(&self, pairs: &[(Uuid, Uuid)]) -> anyhow::Result<Vec<Option<Verdict>>> {
        Ok(self.verify_reporting(pairs).await?.slots)
    }

    async fn verify_reporting(&self, pairs: &[(Uuid, Uuid)]) -> anyhow::Result<VerifyReport> {
        if pairs.is_empty() {
            return Ok(VerifyReport::default());
        }

        // Canonical-order dedup before insertion: the reranker's internal
        // similarity-DESC sort is stable, but it would otherwise see (a,b)
        // and (b,a) as two distinct rows and burn tokens twice.
        let mut canon: Vec<(Uuid, Uuid)> = pairs
            .iter()
            .map(|(a, b)| if a < b { (*a, *b) } else { (*b, *a) })
            .collect();
        canon.sort_unstable();
        canon.dedup();

        let table = format!("matcher_verify_{}", Uuid::new_v4().simple());
        // The scratch table is a TEMP table, read in the session that created
        // it. A regular table would need CREATE on a schema, which neither the
        // application role nor the maintenance login holds (by design), and a
        // TEMP table is invisible to any other pooled connection — so the
        // create, the insert and the candidate read all run on ONE transaction.
        // A transaction rather than a bare acquired connection because only a
        // transaction keeps one server session behind a transaction-mode
        // pooler (`EPIGRAPH_SESSION_GUC_MODE=transaction`). The maintenance
        // bypass is keyed on the login (`session_user`), so it holds here as on
        // any other statement on this pool.
        //
        // `ON COMMIT DROP` removes the table on commit, and a `?` below drops
        // `tx`, which rolls back and removes it too: no exit path leaves it
        // behind, and nothing has to remember to drop it. The transaction ends
        // before the LLM calls, so it is never held open across them.
        let (sources, targets): (Vec<Uuid>, Vec<Uuid>) = canon.iter().copied().unzip();
        let candidates = {
            let mut tx = self.pool.begin().await?;
            sqlx::query(&format!(
                "CREATE TEMP TABLE {table} \
                 (source_id uuid NOT NULL, target_id uuid NOT NULL) ON COMMIT DROP"
            ))
            .execute(&mut *tx)
            .await?;
            sqlx::query(&format!(
                "INSERT INTO {table} (source_id, target_id) \
                 SELECT * FROM unnest($1::uuid[], $2::uuid[])"
            ))
            .bind(&sources)
            .bind(&targets)
            .execute(&mut *tx)
            .await?;
            let candidates = find_candidates_from_table(&mut tx, &table, &self.config)
                .await
                .map_err(|e| anyhow::anyhow!(e))?;
            tx.commit().await?;
            candidates
        };

        let sent: Vec<(Uuid, Uuid)> = candidates
            .iter()
            .map(|c| (c.source_id, c.target_id))
            .collect();
        let summary = rerank_candidates(&self.pool, candidates, &self.config)
            .await
            .map_err(|e| anyhow::anyhow!(e))?;

        // Fail loudly BEFORE handing the pipeline a vector of `None`s it would
        // (correctly) skip and the sweep would (incorrectly) read as "the
        // corpus stopped matching". See `is_total_verifier_outage`.
        if is_total_verifier_outage(&summary) {
            anyhow::bail!(
                "verifier outage: the reranker sent {} candidate pair(s) to the model \
                 and got a usable answer for none of them ({} error(s) recorded). \
                 Refusing to report this as \"no matches\" — a run of no-answers here \
                 would skip every pair, write nothing, and still stamp every seed as \
                 scanned.",
                summary.candidates_evaluated,
                summary.errors
            );
        }

        Ok(VerifyReport {
            unanswered: unanswered_pairs(&sent, &summary.per_pair_verdicts),
            slots: align_verdicts(pairs, summary.per_pair_verdicts),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn per_pair(a: Uuid, b: Uuid, valid: bool) -> PerPairVerdict {
        PerPairVerdict {
            source_id: a,
            target_id: b,
            valid,
            relationship: valid.then(|| "supports".to_string()),
            strength: Some(0.9),
            rationale: "model spoke".to_string(),
        }
    }

    /// `cross_source_sweep` builds its verifier with `new` and matches over the
    /// whole corpus.
    #[tokio::test]
    async fn the_sweeps_verifier_reads_the_whole_corpus_and_writes_no_edge() {
        let pool = PgPool::connect_lazy("postgres://unused.invalid/unused").unwrap();
        let config = RerankBridgesClient::new(pool).config;
        assert_eq!(config.scope, ClaimScope::Corpus);
        assert!(config.dry_run);
    }

    /// THE regression guard for defect B: a pair the reranker produced no row
    /// for must come back as `None`, not as a synthetic verdict. Before this,
    /// the miss returned `derives_from`/0.0, which `map_relationship` sent to
    /// `MatchVerdict::Distinct` → Reject → `patch_verdict('distinct')`.
    #[test]
    fn a_pair_the_reranker_did_not_answer_on_yields_no_verdict() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let out = align_verdicts(&[(a, b)], Vec::new());
        assert_eq!(out.len(), 1, "one slot per input pair");
        assert!(
            out[0].is_none(),
            "silence must not be laundered into a verdict, got {:?}",
            out[0]
        );
    }

    /// The complement: an explicit `valid: false` IS an answer — the model was
    /// asked and said no. Skipping those too would throw away real rejections.
    ///
    /// The relationship assertion is the issue-#388 half: a rejection must
    /// carry `REJECTED_RELATIONSHIP` and NOT `derives_from`, which is a
    /// member of the reranker's endorsement vocabulary. Sharing that string
    /// made the two indistinguishable downstream.
    #[test]
    fn an_explicit_llm_rejection_is_still_a_verdict() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let out = align_verdicts(&[(a, b)], vec![per_pair(a, b, false)]);
        let v = out[0]
            .as_ref()
            .expect("valid:false is an answer, not silence");
        assert_eq!(v.relationship, REJECTED_RELATIONSHIP);
        assert_ne!(
            v.relationship, "derives_from",
            "a rejection must not borrow an endorsement relationship"
        );
        assert_eq!(v.rationale, "model spoke");
    }

    /// The sentinel must map to the same verdict the old overloaded literal
    /// did, so this change moves no rejection. Pinned as a unit test rather
    /// than an explicit `map_relationship` arm, which would duplicate `_`.
    #[test]
    fn the_rejection_sentinel_still_maps_to_distinct() {
        use epigraph_engine::matching::verifier::{map_relationship, MatchVerdict};
        assert_eq!(
            map_relationship(REJECTED_RELATIONSHIP, 0.0),
            MatchVerdict::Distinct
        );
    }

    /// The sentinel must never become a vocabulary member, or the overload
    /// this commit removes comes straight back.
    #[test]
    fn the_rejection_sentinel_is_not_in_the_reranker_vocabulary() {
        assert!(
            !crate::rerank::candidates::VALID_RELATIONSHIPS.contains(&REJECTED_RELATIONSHIP),
            "REJECTED_RELATIONSHIP leaked into VALID_RELATIONSHIPS"
        );
    }

    /// A total LLM failure must NOT be laundered into "the corpus stopped
    /// matching". `rerank_inner`'s failure arm `continue`s, so the summary comes
    /// back `Ok` with pairs sent and zero verdicts; post-fix that would skip
    /// every pair, write nothing, and let the sweep stamp every seed as scanned
    /// while exiting 0.
    #[test]
    fn pairs_sent_to_the_model_with_zero_answers_is_an_outage() {
        let summary = RerankSummary {
            candidates_evaluated: 10,
            errors: 10,
            per_pair_verdicts: Vec::new(),
            ..Default::default()
        };
        assert!(
            is_total_verifier_outage(&summary),
            "10 pairs asked, 0 answered is an outage, not a corpus signal"
        );
    }

    /// The routine case this must NOT fire on: every pair was filtered out
    /// before the model (already edged / no embedding / `limit`), so nothing was
    /// asked and nothing could be answered. Flagging it would fail the sweep
    /// every night on an already-linked corpus AND wedge it re-scanning the same
    /// seed window forever, because the `last_match_scan_at` stamp is downstream
    /// of the error.
    #[test]
    fn a_corpus_with_nothing_left_to_ask_is_not_an_outage() {
        let summary = RerankSummary {
            candidates_evaluated: 0,
            errors: 0,
            per_pair_verdicts: Vec::new(),
            ..Default::default()
        };
        assert!(
            !is_total_verifier_outage(&summary),
            "no pair reached the model, so there is no verifier failure to report"
        );
    }

    /// A partial failure is a real result plus a shortfall, not an outage: the
    /// answers that did arrive are findings and must be acted on. The
    /// unanswered remainder is reported via `RunReport::unanswered_pairs`.
    #[test]
    fn a_partial_batch_failure_is_not_an_outage() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let summary = RerankSummary {
            candidates_evaluated: 10,
            errors: 9,
            per_pair_verdicts: vec![per_pair(a, b, true)],
            ..Default::default()
        };
        assert!(
            !is_total_verifier_outage(&summary),
            "one real answer means the model was reachable; do not fail the run"
        );
    }

    /// Only a pair that was sent and got no row back is unanswered: a
    /// rejection is an answer, an answer in the other orientation counts, and
    /// a pair the reranker never sent is not in the list at all.
    #[test]
    fn unanswered_pairs_are_the_sent_ones_without_a_row() {
        let [a, b, c, d] = [(); 4].map(|()| Uuid::new_v4());
        let sent = [(a, b), (a, c), (a, d)];
        assert_eq!(
            unanswered_pairs(&sent, &[per_pair(b, a, true), per_pair(a, c, false)]),
            vec![(a, d)]
        );
        assert_eq!(unanswered_pairs(&sent, &[]), sent.to_vec());
        assert!(unanswered_pairs(&[], &[per_pair(a, b, true)]).is_empty());
    }

    /// Alignment is by canonical pair, so a verdict reported in the opposite
    /// orientation still matches — and every input slot is filled, silent or
    /// not, so the pipeline's length check cannot be tripped by a `None`.
    #[test]
    fn alignment_is_orientation_independent_and_positional() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let c = Uuid::new_v4();
        // Answer only for the (a,b) pair, reported as (b,a).
        let out = align_verdicts(&[(a, c), (a, b)], vec![per_pair(b, a, true)]);
        assert_eq!(out.len(), 2);
        assert!(out[0].is_none(), "unanswered pair keeps its slot as None");
        let v = out[1]
            .as_ref()
            .expect("reversed-orientation answer must match");
        assert_eq!(v.relationship, "supports");
        assert_eq!(
            (v.source_id, v.target_id),
            (a, b),
            "caller's orientation is preserved"
        );
    }
}
