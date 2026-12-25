//! Pipeline orchestrator for the cross-source matcher.
//!
//! Wires blocker → scorer → band classification → verifier → policy.
//! See `docs/superpowers/specs/2026-05-21-cross-source-matching-design.md` §3.

use crate::matching::blocker::{
    compound_nbhd::CompoundNbhdBlocker,
    content_hash_prefix::ContentHashBlocker,
    embedding_ann::EmbeddingAnnBlocker,
    shared_triple::SharedTripleBlocker,
    stance_probe::{StanceProbeBlocker, StanceProbeStats},
    theme_cluster::ThemeClusterBlocker,
    union_block_detailed, Blocker,
};
use crate::matching::calibration::MatcherConfig;
use crate::matching::policy::{ActOutcome, Policy, PolicyAction, VerdictBasis};
use crate::matching::scorer::{score_pair, MatchFeatures};
use crate::matching::verifier::{
    is_verifier_outage, map_relationship, MatchVerdict, Verdict, VerifierClient, VerifyReport,
};
use epigraph_crypto::ContentHasher;
use epigraph_db::repos::match_candidate::{MatchCandidateRepo, OpenVerdict};
use epigraph_db::repos::match_features::MatchFeatureRepository;
use epigraph_db::MaintenanceSession;
use epigraph_embeddings::EmbeddingService;
use sqlx::PgPool;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use uuid::Uuid;

pub struct RunInputs {
    pub seeds: Vec<Uuid>,
    pub cfg: MatcherConfig,
    pub verifier: Box<dyn VerifierClient>,
    pub auto_promote: bool,
    /// Embedder for the stance-seeking probe stage (a04248cf). `Some` adds a
    /// [`StanceProbeBlocker`] to the union; it must embed into the same space
    /// as `claims.embedding`. `None` runs the neighbourhood blockers only.
    pub probe_embedder: Option<Arc<dyn EmbeddingService>>,
    /// No batch is started once the verifier has made this many model calls
    /// ([`VerifyReport::model_calls`]). A call repeated after a rate limit
    /// counts, so the last batch can take the run one over.
    pub max_model_calls: usize,
}

#[derive(Debug, Clone)]
pub struct RunReport {
    pub run_id: Uuid,
    /// Distinct pairs the blockers retrieved, before any filter (recall
    /// stage). `retrieved_pairs == ineligible_dropped + same_source_dropped +
    /// scanned_pairs`.
    pub retrieved_pairs: usize,
    /// Retrieved pairs dropped because an endpoint is non-substantive: a
    /// structural node (thesis, section or paragraph, `properties.level`
    /// 0-2; backlog 642a3c93), an excluded label, or a host event.
    pub ineligible_dropped: usize,
    /// Retrieved pairs dropped by the structural same-source filter.
    pub same_source_dropped: usize,
    /// Pairs that survived the recall-stage filters and were scored.
    pub scanned_pairs: usize,
    pub promoted: usize,
    /// Candidates staged as `pending` for human review (`auto_promote=false`).
    pub staged: usize,
    pub mid_band: usize,
    pub rejected: usize,
    /// Mid-band pairs whose candidate had already been decided: they are not
    /// sent to the verifier (or, when the decision landed during the run, the
    /// answer is not acted on). The decision stands, no edge is written, and
    /// the pair is in none of `promoted`, `staged`, `rejected` and
    /// `skipped_no_verdict`.
    pub already_decided: usize,
    /// Verdict writes the `decided_at` gate refused because a human had
    /// already ruled on the pair. Decided pairs are held back from the
    /// verifier (`already_decided`), so nonzero means a pair was decided while
    /// this run was verifying it — see [`Policy::verdict_writes_suppressed`].
    pub verdict_writes_suppressed: usize,
    /// Pairs whose stored verdict was used again instead of asking the verifier.
    /// Each is also in the counter of its outcome.
    pub verdicts_reused: usize,
    /// Pairs the verifier had **no answer** for (`verify` returned `None`).
    /// These are skipped outright — no candidate row, no verdict, no edge — so
    /// they are neither promoted, staged, nor rejected, and the other counters
    /// alone cannot account for them.
    ///
    /// **This is not an outage alarm.** A large, routine baseline is expected:
    /// the production verifier's pre-LLM candidate query filters out every pair
    /// already connected by an edge in either direction, while this pipeline
    /// applies no such filter, so on any re-run over an edge-dense corpus the
    /// structural `decomposes_to` / `section_follows` pairs land here as a
    /// matter of course. A rise here means "fewer pairs got a fresh answer",
    /// which is consistent with both a verifier problem and an already-linked
    /// corpus; this counter cannot tell them apart. Total verifier silence is
    /// alarmed at the seam that *can* tell them apart — see
    /// [`is_verifier_outage`].
    pub skipped_no_verdict: usize,
    /// The pairs among those that WERE sent to the model and got no usable
    /// answer ([`VerifyReport::unanswered`]), alone or in a call that failed.
    pub unanswered_pairs: Vec<(Uuid, Uuid)>,
    /// The pairs among those that the model replied about, alone, without a
    /// verdict. They do not keep their seeds due: they are asked about again
    /// when the seeds are next swept. The seeds of the other unanswered pairs
    /// stay due.
    pub given_up_pairs: Vec<(Uuid, Uuid)>,
    /// Pairs left when the run reached [`RunInputs::max_model_calls`]; empty
    /// when it did not. They are in none of the other outcome counters, and
    /// their seeds stay due.
    pub unasked_pairs: Vec<(Uuid, Uuid)>,
    /// Model calls the verifier made.
    pub model_calls: usize,
    /// Whether `model_calls` reached [`RunInputs::max_model_calls`]. A run can
    /// reach it on its last pair: whether pairs were left is `unasked_pairs`.
    pub model_call_cap_reached: bool,
    /// Whether the stance-probe stage ran (an embedder was supplied).
    pub stance_probe_enabled: bool,
    /// Seeds, probe texts and skipped seeds of the stance-probe stage.
    pub stance_probe: StanceProbeStats,
    /// Distinct pairs the probe blockers retrieved, before any filter
    /// (included in `retrieved_pairs`).
    pub probe_retrieved_pairs: usize,
    /// Of those, pairs no neighbourhood blocker retrieved: the probes' own
    /// recall contribution.
    pub probe_only_pairs: usize,
    /// Probe-only pairs that survived the recall-stage filters and were scored.
    pub probe_only_kept: usize,
    /// Probe-only pairs that scored at or above `bands.mid` and were routed to
    /// the verifier. `probe_only_kept - probe_only_routed` were rejected on
    /// score: a probe-found pair is far from the seed by construction, so a
    /// low ratio here reads as "retrieved, then rejected by the scorer".
    pub probe_only_routed: usize,
}

/// Run the matcher over `inputs.seeds`. The blockers and the pair scorer
/// (`score_pair`) read on `session`, a maintenance session: its privileged
/// connection and the bypass viewer minted for it, together, so the corpus-wide
/// sweep's reads never run a viewer on a raw pool (which admits public rows only
/// under row security, whatever the viewer says). `pool` carries the source-key
/// derivation, the candidate repository and the policy's writes.
pub async fn run_pipeline(
    pool: &PgPool,
    session: &mut MaintenanceSession<'_>,
    inputs: RunInputs,
) -> anyhow::Result<RunReport> {
    let run_id = Uuid::new_v4();
    let fan_out = inputs.cfg.fan_out.max_per_claim;
    let mut blockers: Vec<Box<dyn Blocker>> = vec![
        Box::new(EmbeddingAnnBlocker::new(fan_out)),
        Box::new(ThemeClusterBlocker::new(fan_out)),
        Box::new(CompoundNbhdBlocker::new(fan_out)),
        Box::new(SharedTripleBlocker::new(fan_out)),
        Box::new(ContentHashBlocker),
    ];
    // Stance-seeking probes (a04248cf): embedding happens here, before any
    // write, so an embedding failure aborts the run with nothing written and
    // the caller does not stamp the seeds as scanned.
    let stance_probe_enabled = inputs.probe_embedder.is_some();
    let mut stance_probe = StanceProbeStats::default();
    if let Some(embedder) = &inputs.probe_embedder {
        let (probe, stats) =
            StanceProbeBlocker::prepare(session, embedder.as_ref(), &inputs.seeds, fan_out).await?;
        stance_probe = stats;
        blockers.push(Box::new(probe));
    }
    let outcome = union_block_detailed(
        pool,
        session,
        &blockers,
        &inputs.seeds,
        inputs.cfg.filter,
        &inputs.cfg.eligibility,
    )
    .await?;
    let block_stats = outcome.stats;
    let probe_only = outcome.probe_only;
    let pairs = outcome.pairs;
    let mut probe_only_routed = 0usize;

    let mut mid_band = 0usize;
    let mut rejected = 0usize;
    let mut already_decided = 0usize;
    let mut skipped_no_verdict = 0usize;
    let policy = Policy::new(pool.clone(), run_id, inputs.auto_promote);

    // First pass: score every pair, route by band. Mid-band goes to a queue
    // for the verifier so we batch its LLM call once.
    let mut mid_pairs: Vec<(Uuid, Uuid)> = Vec::new();
    let mut mid_features: Vec<MatchFeatures> = Vec::new();
    for (a, b) in &pairs {
        let (conn, viewer) = session.split();
        let f = score_pair(conn, viewer, *a, *b, &inputs.cfg.weights).await?;
        // Route BOTH high- and mid-band pairs through the verifier. The former
        // high-band fast path (`score >= bands.high`) auto-promoted to
        // CORROBORATES with NO verification, which silently corroborated
        // strongly-cosine but opposite-stance pairs — and missing-mass pairs
        // whose `belief_alignment` fell back to the neutral 0.5 — because the
        // contradiction check lives only in the verifier. Verifying the high
        // band closes that hole; the second-pass dispatch below promotes only
        // on Same/Paraphrase, writes `contradicts` on Contradicts, and rejects
        // otherwise. Cost: high-band pairs now incur one verifier call;
        // acceptable since `auto_promote` defaults off and a future
        // `belief_alignment`-gated fast-path can re-optimize the clear cases.
        if f.score >= inputs.cfg.bands.mid {
            if probe_only.contains(&(*a, *b)) {
                probe_only_routed += 1;
            }
            mid_pairs.push((*a, *b));
            mid_features.push(f);
        } else {
            // Low band — not even recorded as a candidate (see spec §6 state
            // machine: [dropped]). Keep the rejected counter for telemetry.
            let _ = f;
            rejected += 1;
        }
    }

    // `mid_band` counts every pair ROUTED to the verifier's band, including
    // the ones already decided and the ones it had no answer for — it is the
    // band-distribution telemetry and must not move because of either.
    mid_band += mid_pairs.len();

    // A decided pair is not asked about: its status and verdict are frozen
    // (`MatchCandidateRepo::upsert`), so the answer could change nothing.
    let ordered = |(a, b): (Uuid, Uuid)| if a < b { (a, b) } else { (b, a) };
    let keys: Vec<(Uuid, Uuid)> = mid_pairs.iter().copied().map(ordered).collect();
    let decided = MatchCandidateRepo::new(pool.clone())
        .decided_pairs(&keys)
        .await?;
    let mut undecided: Vec<((Uuid, Uuid), MatchFeatures)> = mid_pairs
        .into_iter()
        .zip(mid_features)
        .filter(|(pair, _)| !decided.contains(&ordered(*pair)))
        .collect();
    already_decided += keys.len() - undecided.len();
    // Seed by seed, in the order given: a run that stops at its cap has then
    // finished its first seeds, rather than a part of every seed.
    let position: HashMap<Uuid, usize> = inputs
        .seeds
        .iter()
        .enumerate()
        .map(|(i, id)| (*id, i))
        .collect();
    let first_seed = |(a, b): (Uuid, Uuid)| {
        let of = |id| position.get(&id).copied().unwrap_or(usize::MAX);
        of(a).min(of(b))
    };
    // Within a seed the order changes from run to run, so that no pair always
    // stands in the way of the ones behind it.
    undecided.sort_by_cached_key(|(pair, _)| {
        let (a, b) = ordered(*pair);
        let draw = [run_id, a, b].map(Uuid::into_bytes).concat();
        (first_seed(*pair), ContentHasher::hash(&draw))
    });
    let (mid_pairs, mid_features): (Vec<_>, Vec<_>) = undecided.into_iter().unzip();

    // What a verdict on each pair depends on. The texts are read here, before
    // any call: a claim reworded later in the run leaves a digest that no longer
    // matches, so its pair is asked about again.
    let digests: Vec<Option<String>> = match inputs.verifier.verifier_id() {
        Some(verifier) if !mid_pairs.is_empty() => {
            let ids: Vec<Uuid> = mid_pairs.iter().flat_map(|&(a, b)| [a, b]).collect();
            let (conn, viewer) = session.split();
            let texts = MatchFeatureRepository::content_digests(conn, viewer, &ids).await?;
            mid_pairs
                .iter()
                .map(|&pair| {
                    let (lo, hi) = ordered(pair);
                    let on = format!("{verifier}\n{}\n{}", texts.get(&lo)?, texts.get(&hi)?);
                    Some(ContentHasher::to_hex(&ContentHasher::hash(on.as_bytes())))
                })
                .collect()
        }
        _ => vec![None; mid_pairs.len()],
    };
    let mut tally = Tally::default();
    let dispatch = Dispatch {
        policy: &policy,
        pairs: &mid_pairs,
        features: &mid_features,
        digests: &digests,
    };

    // Second pass: verifier + policy dispatch for mid-band, batch by batch. The
    // verdicts of a batch are written before the next one is asked about, so a
    // run that stops part way keeps the ones it has.
    let mut unanswered_pairs = Vec::new();
    let mut unasked_pairs = Vec::new();
    let mut model_calls = 0usize;
    let mut answered = 0usize;
    let mut silent: HashSet<(Uuid, Uuid)> = HashSet::new();
    let mut call_failed = false;
    let mut batches = if mid_pairs.is_empty() {
        Vec::new()
    } else {
        inputs.verifier.batches(&mid_pairs).await?
    };
    // A pair that has its verdict is not asked about.
    let mut verdicts_reused = 0usize;
    if digests.iter().any(Option::is_some) {
        let keys: Vec<(Uuid, Uuid)> = mid_pairs.iter().copied().map(ordered).collect();
        let stored = MatchCandidateRepo::new(pool.clone())
            .open_verdicts(&keys)
            .await?;
        let mut to_ask = Vec::new();
        for i in batches.iter().flatten().copied() {
            let known = stored
                .get(&keys[i])
                .and_then(|open| stored_verdict(keys[i], open, digests[i].as_deref()));
            match known {
                Some(verdict) => {
                    dispatch.act(i, verdict, &mut tally).await?;
                    verdicts_reused += 1;
                }
                None => to_ask.push(i),
            }
        }
        if verdicts_reused > 0 {
            let left: Vec<(Uuid, Uuid)> = to_ask.iter().map(|&i| mid_pairs[i]).collect();
            batches = inputs
                .verifier
                .batches(&left)
                .await?
                .into_iter()
                .map(|batch| batch.into_iter().map(|j| to_ask[j]).collect())
                .collect();
        }
    }
    // A pair in no batch is one the verifier would not ask about.
    let in_a_batch: usize = batches.iter().map(Vec::len).sum();
    skipped_no_verdict += mid_pairs.len() - verdicts_reused - in_a_batch;
    let mut queue: VecDeque<Vec<usize>> = batches.into();
    let mut sent: HashSet<(Uuid, Uuid)> = HashSet::new();
    let mut no_verdict_alone: Vec<((Uuid, Uuid), bool)> = Vec::new();
    while let Some(batch) = queue.pop_front() {
        let batch_pairs: Vec<(Uuid, Uuid)> = batch.iter().map(|&i| mid_pairs[i]).collect();
        if model_calls >= inputs.max_model_calls {
            unasked_pairs.extend(batch_pairs);
            continue;
        }
        let VerifyReport {
            slots: verdicts,
            unanswered,
            silent: passed_over,
            unreadable,
            model_calls: calls,
            call_failed: failed,
        } = inputs.verifier.verify_reporting(&batch_pairs).await?;
        model_calls += calls;
        call_failed |= failed;
        sent.extend(batch_pairs.iter().copied().map(ordered));
        if verdicts.len() != batch_pairs.len() {
            anyhow::bail!(
                "verifier returned {} verdict slots for {} pairs — alignment violated",
                verdicts.len(),
                batch_pairs.len()
            );
        }
        // The last reply about a pair is the one that counts.
        let left_out: HashSet<(Uuid, Uuid)> = unanswered.iter().copied().map(ordered).collect();
        silent.retain(|pair| !left_out.contains(pair));
        silent.extend(passed_over.into_iter().map(ordered));
        // A pair that the reply to a batch leaves without a verdict is asked
        // about once more, alone: what kept it from having one may be another
        // pair of the batch. A failed call is not repeated.
        let ask_again = batch.len() > 1 && !failed;
        if !ask_again {
            if !failed {
                no_verdict_alone.extend(unanswered.iter().map(|&pair| (pair, unreadable)));
            }
            unanswered_pairs.extend(unanswered);
        }
        let mut again = Vec::new();
        for (i, slot) in batch.into_iter().zip(verdicts) {
            // No answer is not a verdict. Skip the pair completely: no upsert,
            // no `patch_verdict`, no edge. Whatever a previous run stored stays
            // stored. Writing anything here is the defect — the placeholder
            // that used to arrive in this slot mapped to `Distinct` and
            // overwrote real verdicts with `distinct`, which #382 then makes
            // permanently un-promotable.
            match slot {
                Some(verdict) => {
                    answered += 1;
                    dispatch.act(i, verdict, &mut tally).await?;
                }
                None if ask_again && left_out.contains(&ordered(mid_pairs[i])) => again.push(i),
                None => skipped_no_verdict += 1,
            }
        }
        // Next in line, so that a run that stops at its cap has finished its
        // first seeds.
        for i in again.into_iter().rev() {
            queue.push_front(vec![i]);
        }
    }
    if is_verifier_outage(answered, silent.len(), call_failed) {
        anyhow::bail!(
            "verifier outage: the reranker sent {} candidate pair(s) to the model and got \
             a usable answer for none of them. Refusing to report this as \"no matches\": \
             the seeds stay due.",
            sent.len()
        );
    }
    // A pair without a verdict even when asked about alone is given up for this
    // round. A reply that could not be read counts only in a run in which the
    // model was heard at least once.
    let given_up_pairs: Vec<(Uuid, Uuid)> = no_verdict_alone
        .into_iter()
        .filter(|&(_, unreadable)| answered > 0 || !unreadable)
        .map(|(pair, _)| pair)
        .collect();

    let promoted = tally.promoted;
    rejected += tally.rejected;
    already_decided += tally.already_decided;

    // When not auto-promoting, every AutoPromote/WriteContradicts decision
    // above actually STAGED a `pending` candidate for human review (Policy
    // wrote `status='pending'` under the same `auto_promote` flag), so report
    // it honestly as `staged` rather than `promoted`.
    let (promoted, staged) = if inputs.auto_promote {
        (promoted, 0usize)
    } else {
        (0usize, promoted)
    };

    Ok(RunReport {
        run_id,
        retrieved_pairs: block_stats.retrieved,
        ineligible_dropped: block_stats.ineligible_dropped,
        same_source_dropped: block_stats.same_source_dropped,
        scanned_pairs: pairs.len(),
        promoted,
        staged,
        mid_band,
        rejected,
        already_decided,
        verdicts_reused,
        verdict_writes_suppressed: policy.verdict_writes_suppressed(),
        skipped_no_verdict,
        unanswered_pairs,
        given_up_pairs,
        unasked_pairs,
        model_calls,
        model_call_cap_reached: model_calls >= inputs.max_model_calls,
        stance_probe_enabled,
        stance_probe,
        probe_retrieved_pairs: block_stats.probe_retrieved,
        probe_only_pairs: block_stats.probe_only,
        probe_only_kept: block_stats.probe_only_kept,
        probe_only_routed,
    })
}

/// What became of the verdicts acted on.
#[derive(Default)]
struct Tally {
    promoted: usize,
    rejected: usize,
    already_decided: usize,
}

/// Turns the verdict on one pair of a run into its candidate row and edge.
struct Dispatch<'a> {
    policy: &'a Policy,
    pairs: &'a [(Uuid, Uuid)],
    features: &'a [MatchFeatures],
    digests: &'a [Option<String>],
}

impl Dispatch<'_> {
    async fn act(&self, i: usize, verdict: Verdict, tally: &mut Tally) -> anyhow::Result<()> {
        let (action, counter) = match map_relationship(&verdict.relationship, verdict.strength) {
            MatchVerdict::Same | MatchVerdict::Paraphrase => {
                (PolicyAction::AutoPromote, &mut tally.promoted)
            }
            MatchVerdict::Contradicts => (PolicyAction::WriteContradicts, &mut tally.promoted),
            MatchVerdict::Overlapping | MatchVerdict::Distinct => {
                (PolicyAction::Reject, &mut tally.rejected)
            }
        };
        let basis = self.digests[i].clone().map(|digest| VerdictBasis {
            digest,
            relationship: verdict.relationship.clone(),
            strength: verdict.strength,
        });
        let (a, b) = self.pairs[i];
        match self
            .policy
            .act_on(
                action,
                a,
                b,
                &self.features[i],
                Some(verdict),
                basis.as_ref(),
            )
            .await?
        {
            ActOutcome::Recorded => *counter += 1,
            ActOutcome::AlreadyDecided => tally.already_decided += 1,
        }
        Ok(())
    }
}

/// The verdict stored on `open`, when it was given on what `digest` stands for.
fn stored_verdict(
    (source_id, target_id): (Uuid, Uuid),
    open: &OpenVerdict,
    digest: Option<&str>,
) -> Option<Verdict> {
    let basis: VerdictBasis = serde_json::from_value(open.basis.clone()).ok()?;
    let column = map_relationship(&basis.relationship, basis.strength).as_column_str();
    (digest == Some(basis.digest.as_str()) && column == open.verdict).then(|| Verdict {
        source_id,
        target_id,
        relationship: basis.relationship,
        strength: basis.strength,
        rationale: open.rationale.clone().unwrap_or_default(),
    })
}
