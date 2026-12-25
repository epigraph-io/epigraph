//! LLM verifier interface for the mid score band.
//!
//! See `docs/superpowers/specs/2026-05-21-cross-source-matching-design.md` §4
//! ("LLM Verifier"). High-band pairs auto-promote; mid-band pairs invoke a
//! verifier; low-band pairs are dropped.
//!
//! The engine crate only owns:
//! - The [`Verdict`] / [`MatchVerdict`] data types.
//! - The [`VerifierClient`] trait — pluggable so tests can inject a fake.
//! - [`map_relationship`] — translates the reranker's relationship vocabulary
//!   (`supports | contradicts | derives_from | refines | analogous`) into the
//!   matcher's coarser [`MatchVerdict`] enum that drives the policy layer.
//!
//! The production implementation lives outside this crate (planned in
//! `epigraph-cli`, alongside `rerank::rerank_candidates_table`), to avoid the
//! `epigraph-cli` → `epigraph-engine` → `epigraph-cli` cycle that would result
//! from importing it here. The binary/pipeline glue constructs the concrete
//! client and hands it to the orchestrator (T16) as `&dyn VerifierClient`.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Raw verdict emitted by an LLM verifier for a single candidate pair.
///
/// Mirrors the per-pair shape of `epigraph-cli`'s `ValidationResult` so a thin
/// adapter in the CLI crate can map between them. `relationship` is the
/// reranker's vocabulary; downstream code coerces via [`map_relationship`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Verdict {
    pub source_id: Uuid,
    pub target_id: Uuid,
    pub relationship: String,
    pub strength: f32,
    pub rationale: String,
}

/// Matcher-level interpretation of a verdict — what the policy layer cares about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchVerdict {
    /// Same underlying claim (corroboration target).
    Same,
    /// Paraphrase / analogous restatement of the same idea.
    Paraphrase,
    /// Overlapping but distinct (e.g. one refines the other).
    Overlapping,
    /// Contradicts — surfaces a contradiction signal (spec §Failure Modes).
    Contradicts,
    /// Related but not the same claim — drop from matcher's perspective.
    Distinct,
}

impl MatchVerdict {
    /// String form persisted in `match_candidates.verifier_verdict`.
    /// Vocabulary is fixed by spec §5: `same|paraphrase|overlapping|
    /// contradicts|distinct`. T19/T20 consumers depend on this exact set.
    pub fn as_column_str(self) -> &'static str {
        match self {
            MatchVerdict::Same => "same",
            MatchVerdict::Paraphrase => "paraphrase",
            MatchVerdict::Overlapping => "overlapping",
            MatchVerdict::Contradicts => "contradicts",
            MatchVerdict::Distinct => "distinct",
        }
    }

    /// Inverse of [`Self::as_column_str`] — read a stored
    /// `match_candidates.verifier_verdict` back into the enum. Returns `None`
    /// for anything outside the spec §5 vocabulary (which the
    /// `match_candidates_verdict_valid` CHECK in migration 036 also enforces
    /// at the database level).
    pub fn from_column_str(s: &str) -> Option<Self> {
        match s {
            "same" => Some(MatchVerdict::Same),
            "paraphrase" => Some(MatchVerdict::Paraphrase),
            "overlapping" => Some(MatchVerdict::Overlapping),
            "contradicts" => Some(MatchVerdict::Contradicts),
            "distinct" => Some(MatchVerdict::Distinct),
            _ => None,
        }
    }

    /// What a *promote* decision on a candidate carrying this verdict should
    /// record. See [`PromotionDisposition`].
    pub fn promotion_disposition(self) -> PromotionDisposition {
        match self {
            MatchVerdict::Same | MatchVerdict::Paraphrase | MatchVerdict::Overlapping => {
                PromotionDisposition::Corroborate
            }
            MatchVerdict::Contradicts => PromotionDisposition::Contradict,
            MatchVerdict::Distinct => PromotionDisposition::Drop,
        }
    }
}

/// [`Verdict::relationship`] for an EXPLICIT model rejection (`valid: false`).
///
/// Not an edge relationship and not a member of the reranker vocabulary — it is
/// the one string a rejection is allowed to carry, precisely so a rejection is
/// never confusable with an endorsement.
///
/// Before this existed, `epigraph_cli::matching_client::align_verdicts` stamped
/// `valid: false` with the literal `"derives_from"`, which worked only because
/// `derives_from` had no [`map_relationship`] arm and fell to
/// [`MatchVerdict::Distinct`] alongside it. That coupling is what made issue
/// #388 unfixable in isolation: giving `derives_from` its own arm would have
/// dragged every explicit rejection along with it.
///
/// It must stay OUT of `epigraph_cli::rerank::candidates::VALID_RELATIONSHIPS`
/// — asserted by
/// `epigraph-cli/tests/reranker_vocabulary_coverage.rs`, which cannot live here
/// because `epigraph-cli` depends on this crate and not the reverse.
pub const REJECTED_RELATIONSHIP: &str = "llm_rejected";

/// Edge relationship for a corroborating promotion.
///
/// Lower case, the canonical spelling every edge writer stores
/// (`epigraph_core::edge::relationships::canonical_relationship`, backlog
/// 3ce5e00c). It was `CORROBORATES`; rows the matcher wrote under that spelling
/// stay until the operator case-fold, and every reader and the matcher's
/// unique index (migration 175) match both spellings meanwhile.
pub const CORROBORATES_RELATIONSHIP: &str = "corroborates";

/// Edge relationship for a contradicting promotion.
///
/// **Lowercase on purpose**, like [`CORROBORATES_RELATIONSHIP`]: the canonical
/// spelling. Both the automatic path
/// (`matching::policy`'s `WriteContradicts` arm) and the human-decide path must
/// emit the same byte string or the same pair acquires two edges and every
/// `WHERE relationship = 'contradicts'` query sees half the population.
pub const CONTRADICTS_RELATIONSHIP: &str = "contradicts";

/// What promoting a `match_candidates` row should write to the graph.
///
/// Promotion is an operator saying "yes, act on this pair" — *not* "these two
/// claims agree". The verifier already decided the polarity; the decide path's
/// job is to record it faithfully.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromotionDisposition {
    /// The pair states the same thing: write a `CORROBORATES` edge.
    Corroborate,
    /// The pair conflicts: write a `contradicts` edge.
    Contradict,
    /// The pair is unrelated — there is no true edge in either polarity, so
    /// promoting is a category error. Callers must refuse rather than invent
    /// a relationship.
    Drop,
}

impl PromotionDisposition {
    /// Edge relationship to write, or `None` when nothing should be written.
    pub fn edge_relationship(self) -> Option<&'static str> {
        match self {
            PromotionDisposition::Corroborate => Some(CORROBORATES_RELATIONSHIP),
            PromotionDisposition::Contradict => Some(CONTRADICTS_RELATIONSHIP),
            PromotionDisposition::Drop => None,
        }
    }
}

/// A stored `verifier_verdict` outside the spec §5 vocabulary.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unrecognized verifier_verdict '{0}'")]
pub struct UnknownVerdict(pub String);

/// Resolve a stored `match_candidates.verifier_verdict` into the edge a
/// *promote* decision should record.
///
/// This is the single mapping shared by the HTTP route
/// (`epigraph-api` `decide_candidate`) and its MCP twin
/// (`decide_match_candidate`) so the two surfaces cannot drift apart.
///
/// - `None` (verdict column NULL — rows the verifier never scored) resolves to
///   [`PromotionDisposition::Corroborate`]. That is the historical behaviour of
///   both surfaces, and refusing here would make every unverified pending row
///   permanently un-promotable — a regression on the human review queue rather
///   than a fix.
/// - Any string outside the vocabulary is an error, so callers fail closed
///   instead of guessing a polarity. Unreachable through the database (the
///   `match_candidates_verdict_valid` CHECK blocks it), kept as a belt-and-braces
///   guard against a future migration widening the column.
pub fn promotion_disposition_for_column(
    verdict: Option<&str>,
) -> Result<PromotionDisposition, UnknownVerdict> {
    match verdict {
        None => Ok(PromotionDisposition::Corroborate),
        Some(s) => MatchVerdict::from_column_str(s)
            .map(MatchVerdict::promotion_disposition)
            .ok_or_else(|| UnknownVerdict(s.to_string())),
    }
}

/// Map the LLM-reranker relationship vocabulary onto a [`MatchVerdict`].
///
/// Vocabulary defined in `epigraph_cli::rerank::candidates::VALID_RELATIONSHIPS`
/// (`supports | contradicts | derives_from | refines | analogous`).
/// `elaborates` is also accepted here for forward-compatibility — the spec
/// lists it even though the current prompt does not emit it. Unknown strings
/// default to [`MatchVerdict::Distinct`] (conservative: do not corroborate),
/// and that is also where [`REJECTED_RELATIONSHIP`] lands.
///
/// # `derives_from` → `Overlapping` (issue #388)
///
/// Every member of the reranker vocabulary is offered to the model as a legal
/// answer *when it endorses the pair*, so none of them may reach the `_` arm.
/// `derives_from` did, and the prompt's own gloss — "A is a logical consequence
/// or application of B" — describes a real relationship, not a non-match. It
/// takes the same verdict as `refines`, which glosses the same way.
///
/// Both map to `Overlapping`, which routes to `PolicyAction::Reject` exactly as
/// `Distinct` does (`matching::pipeline`), so no edge is written automatically
/// and no existing edge changes. What moves is the persisted
/// `match_candidates.verifier_verdict`: `'overlapping'` instead of `'distinct'`,
/// and hence `PromotionDisposition::Corroborate` instead of `Drop` when a human
/// later promotes the row — which is the point. A `distinct` row is permanently
/// un-promotable, so an endorsed pair was being retired.
///
/// This is safe ONLY because explicit rejections no longer borrow the string:
/// see [`REJECTED_RELATIONSHIP`]. Reversing that commit while keeping this arm
/// would turn every `valid: false` answer into a promotable corroboration.
///
/// Already-stored rows are NOT rewritten by this change; re-verifying them needs
/// a fresh reranker run, and `#384`'s `decided_at IS NOT NULL` freeze means
/// human-decided rows will not move even then.
pub fn map_relationship(rel: &str, _strength: f32) -> MatchVerdict {
    match rel {
        "supports" | "elaborates" => MatchVerdict::Same,
        "analogous" => MatchVerdict::Paraphrase,
        "refines" | "derives_from" => MatchVerdict::Overlapping,
        "contradicts" => MatchVerdict::Contradicts,
        _ => MatchVerdict::Distinct,
    }
}

/// What [`VerifierClient::verify_reporting`] returns.
#[derive(Debug, Clone, Default)]
pub struct VerifyReport {
    /// One slot per input pair, in order, exactly as [`VerifierClient::verify`]
    /// returns them.
    pub slots: Vec<Option<Verdict>>,
    /// The pairs that were SENT to the model and came back without a usable
    /// answer (the batch's call failed, the model omitted the pair, or its
    /// answer could not be read), in either orientation. A `None` slot whose
    /// pair is absent here was never asked, for a lasting reason such as an
    /// edge that already joins the two; asking again soon would not help.
    pub unanswered: Vec<(Uuid, Uuid)>,
    /// The pairs among those that the model's reply says nothing about. A
    /// refusal, and an answer that could not be used, do say something.
    pub silent: Vec<(Uuid, Uuid)>,
    /// Whether the reply could not be read at all. It may then not be the
    /// model's, so on its own it settles nothing about the pairs.
    pub unreadable: bool,
    /// Model calls made, a repeated one included.
    pub model_calls: usize,
    /// Whether pairs went unanswered because no answer arrived at all, rather
    /// than because the model declined, or its answer left them out or could
    /// not be used.
    pub call_failed: bool,
}

/// Did the verifier fail this run as a whole? It did when the model was asked,
/// gave a usable answer for **no** pair, and either a call failed or the replies
/// said nothing about more than one pair. A lone pair that the model left out
/// says something about that pair, not about the model.
///
/// An outage is not a finding: read as "no matches" it would skip every
/// pair, write nothing, and still let the sweep stamp every seed as scanned.
/// `run_pipeline` returns an error instead, so the seeds stay due.
///
/// `silent` counts the pairs of [`VerifyReport::silent`]. Pairs dropped before
/// the model (already joined by an edge, no embedding) are not in it, so a
/// corpus with nothing left to ask about is not an outage and its seeds are
/// stamped. A partial failure is not one either: the answers that arrived are
/// findings. An explicit rejection is an answer, so "the model said no to
/// everything" is a result.
///
/// A refusal, or an answer that cannot be used, is about the pairs it was given:
/// they have no verdict and are reported ([`VerifyReport::unanswered`]), and the
/// run succeeds.
#[must_use]
pub fn is_verifier_outage(answered: usize, silent: usize, call_failed: bool) -> bool {
    answered == 0 && (call_failed || silent > 1)
}

/// Pluggable LLM verifier. The production impl wraps
/// `epigraph_cli::rerank::rerank_candidates_table` (created in T18 binary
/// wiring); tests inject a fake.
#[allow(clippy::double_must_use)] // async_trait's generated #[must_use] on an already-must-use boxed future
#[async_trait]
pub trait VerifierClient: Send + Sync {
    /// Return one **slot** per input pair, in the same order. Implementations
    /// MUST preserve `pairs[i]` ↔ `result[i]` alignment so the pipeline can
    /// attribute verdicts back to `match_candidates` rows without a second
    /// lookup.
    ///
    /// `None` means **the verifier has no answer for this pair** — it is not a
    /// verdict and must never be coerced into one. Reaching that state is
    /// routine and has several causes that the verifier cannot tell apart from
    /// the outside: the model answered the batch but omitted the pair, the
    /// whole batch's LLM call failed, or the pair was dropped before it was
    /// ever sent (e.g. `epigraph_cli::rerank::core::find_candidates_from_table`
    /// excludes pairs already carrying an edge). All of them mean the same
    /// thing operationally — *we learned nothing about this pair* — so they
    /// share one carrier and the pipeline skips the pair entirely rather than
    /// writing a fabricated verdict over whatever a previous run established.
    ///
    /// Before this became `Option`, the production impl fabricated a
    /// `derives_from`/`strength: 0.0` placeholder for exactly these cases;
    /// [`map_relationship`] sent it to [`MatchVerdict::Distinct`] → Reject →
    /// `patch_verdict('distinct')`, destroying 123 real verdicts in prod.
    async fn verify(&self, pairs: &[(Uuid, Uuid)]) -> anyhow::Result<Vec<Option<Verdict>>>;

    /// [`Self::verify`], also naming the pairs the model was asked about and
    /// did not answer. The pipeline calls this one, and the sweep leaves the
    /// seeds of those pairs due. The default is for an implementation that
    /// cannot tell a pair it asked about from one it did not: it reports none.
    ///
    /// The pipeline passes a pair that a reply left without a verdict a second
    /// time, alone.
    async fn verify_reporting(&self, pairs: &[(Uuid, Uuid)]) -> anyhow::Result<VerifyReport> {
        Ok(VerifyReport {
            slots: self.verify(pairs).await?,
            unanswered: Vec::new(),
            silent: Vec::new(),
            unreadable: false,
            model_calls: 0,
            call_failed: false,
        })
    }

    /// Names what the verdicts depend on besides the claims: the model and the
    /// question put to it. A pair whose stored verdict came from the same
    /// verifier is not asked about again while neither claim's text has
    /// changed. The default, `None`, is for a verifier that is always asked.
    fn verifier_id(&self) -> Option<String> {
        None
    }

    /// Divide `pairs` into the batches the pipeline passes to
    /// [`Self::verify_reporting`] one at a time, as indices into `pairs`. The
    /// pipeline writes the verdicts of a batch before it asks for the next.
    ///
    /// Implementations keep the order of `pairs`, which is the order of the
    /// seeds, and leave out a pair they would not ask about: it is then a pair
    /// without an answer. The default is one batch of everything, for an
    /// implementation that makes no model call.
    async fn batches(&self, pairs: &[(Uuid, Uuid)]) -> anyhow::Result<Vec<Vec<usize>>> {
        Ok(vec![(0..pairs.len()).collect()])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [MatchVerdict; 5] = [
        MatchVerdict::Same,
        MatchVerdict::Paraphrase,
        MatchVerdict::Overlapping,
        MatchVerdict::Contradicts,
        MatchVerdict::Distinct,
    ];

    /// `from_column_str` must be the exact inverse of `as_column_str` for every
    /// variant. If someone adds a sixth verdict and only extends one direction,
    /// promotion silently falls through to the unrecognized branch.
    #[test]
    fn column_str_round_trips_for_every_verdict() {
        for v in ALL {
            assert_eq!(
                MatchVerdict::from_column_str(v.as_column_str()),
                Some(v),
                "round-trip failed for {v:?}"
            );
        }
    }

    /// (answered, passed over in silence, a call failed) -> outage. Nothing
    /// sent is a corpus with nothing left to ask about; a partial failure is a
    /// result plus a shortfall; one pair is too few to tell unless its call
    /// failed.
    #[test]
    fn a_run_without_an_answer_is_an_outage_unless_one_pair_was_left_out() {
        for (answered, silent, call_failed, outage) in [
            (0, 10, false, true),
            (0, 2, false, true),
            (0, 1, true, true),
            (0, 0, true, true),
            (0, 1, false, false),
            (0, 0, false, false),
            (1, 9, true, false),
            (10, 0, false, false),
        ] {
            assert_eq!(
                is_verifier_outage(answered, silent, call_failed),
                outage,
                "{answered} {silent} {call_failed}"
            );
        }
    }

    /// The five column values the `match_candidates_verdict_valid` CHECK
    /// (migration 036) admits must all be decidable — no promotable row can
    /// land in the unrecognized branch.
    #[test]
    fn every_check_constrained_verdict_has_a_disposition() {
        use PromotionDisposition::{Contradict, Corroborate, Drop};
        let expected = [
            ("same", Corroborate),
            ("paraphrase", Corroborate),
            ("overlapping", Corroborate),
            ("contradicts", Contradict),
            ("distinct", Drop),
        ];
        for (col, want) in expected {
            assert_eq!(
                promotion_disposition_for_column(Some(col)),
                Ok(want),
                "wrong disposition for '{col}'"
            );
        }
    }

    /// A contradiction must never be recorded as a corroboration — the exact
    /// inversion this mapping exists to prevent.
    #[test]
    fn contradicts_maps_to_the_lowercase_contradicts_edge() {
        let rel = promotion_disposition_for_column(Some("contradicts"))
            .unwrap()
            .edge_relationship();
        assert_eq!(rel, Some("contradicts"));
        assert_ne!(rel, Some(CORROBORATES_RELATIONSHIP));
        // Casing is identity for edge dedup, so pin the byte string.
        assert_eq!(CONTRADICTS_RELATIONSHIP, "contradicts");
    }

    /// `distinct` has no truthful edge in either polarity.
    #[test]
    fn distinct_yields_no_edge_relationship() {
        assert_eq!(
            promotion_disposition_for_column(Some("distinct"))
                .unwrap()
                .edge_relationship(),
            None
        );
    }

    /// NULL verdict keeps the pre-fix behaviour so unverified pending rows stay
    /// promotable.
    #[test]
    fn null_verdict_still_corroborates() {
        assert_eq!(
            promotion_disposition_for_column(None),
            Ok(PromotionDisposition::Corroborate)
        );
    }

    /// Out-of-vocabulary strings fail closed rather than defaulting to
    /// corroboration.
    #[test]
    fn unrecognized_verdict_is_an_error() {
        let err = promotion_disposition_for_column(Some("REFUTES")).unwrap_err();
        assert_eq!(err, UnknownVerdict("REFUTES".to_string()));
        assert!(err.to_string().contains("REFUTES"));
    }
}
