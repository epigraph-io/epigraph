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
    map_relationship, ClaimCheck, MatchVerdict, Verdict, VerifierClient, VerifyReport,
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
    /// counts, so the last batch can take the run one over, and so can the
    /// control question ([`VerifierClient::ask_control`]) after it.
    pub max_model_calls: usize,
}

/// Declined pairs of a claim without a verdict in the run after which the
/// verifier is asked about the claim itself
/// ([`VerifierClient::ask_about_claim`]). If it declines that too, the claim's
/// other pairs are settled without asking. Otherwise they are asked about like
/// any other pair, however many of them were declined.
///
/// The same number of pairs whose own call failed leads to the same question. If
/// that call fails too, the claim's other pairs are left for a later run.
const DECLINES_BEFORE_CHECK: usize = 3;

/// Calls that fail one after the other before the control question is asked
/// again: more than one pair with a failing call can stand together, and a model
/// that has stopped working fails them all.
const FAILURES_BEFORE_CONTROL: usize = 3;

pub use epigraph_db::repos::match_candidate::FAILED_RUNS_BEFORE_PARKING;

#[derive(Debug, Clone, Default)]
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
    /// corpus; this counter cannot tell them apart. A run in which the model was
    /// asked and gave no verdict at all is an error instead — see
    /// [`NoUsableVerdict`].
    pub skipped_no_verdict: usize,
    /// Of those, the pairs left without a verdict by the model in this run: their
    /// call failed, or it replied without one even when asked about the pair
    /// alone, or when asked about one of its claims on its own.
    pub unanswered_pairs: Vec<(Uuid, Uuid)>,
    /// The pairs among those without a reply: their call failed, alone or in a
    /// run on a model that does not work, or the call about one of their claims
    /// did. When the model is known to have worked after the failure, the failure
    /// is counted on the candidate (`MatchCandidateRepo::note_failed`, once an
    /// hour at most). Their seeds stay due, except beside `parked_pairs`.
    pub failed_pairs: Vec<(Uuid, Uuid)>,
    /// The pairs among those that are parked after this run, with
    /// [`FAILED_RUNS_BEFORE_PARKING`] failures counted or more. No verdict was
    /// given on them, and they are asked about again after
    /// `match_candidate::PARKED_DAYS`.
    pub parked_pairs: Vec<(Uuid, Uuid)>,
    /// Pairs of `skipped_no_verdict` not asked about because an earlier run
    /// parked them.
    pub parked_before: usize,
    /// Pairs of `skipped_no_verdict` not asked about because a failure was
    /// counted against them in the last hour. Their seeds stay due.
    pub waiting_pairs: Vec<(Uuid, Uuid)>,
    /// The pairs among those that are settled: the model replied without a
    /// verdict, and it is known to have worked, by a later verdict of this run
    /// or by its answer to the control question. They are
    /// noted on their candidates (`MatchCandidateRepo::note_declined`) and not
    /// asked about again while the verifier and both texts are the same.
    pub given_up_pairs: Vec<(Uuid, Uuid)>,
    /// Pairs of `skipped_no_verdict` not asked about because an earlier run
    /// noted them.
    pub declined_before: usize,
    /// Verdicts the model gave in this run, the stored ones not included.
    pub verdicts_given: usize,
    /// Whether a call about a pair or a claim of this run failed.
    pub call_failed: bool,
    /// The claims with a verdict on some pair in this run, given or reused.
    pub claims_with_verdict: HashSet<Uuid>,
    /// Whether the control question was answered, when the run last asked it.
    pub control_answered: Option<bool>,
    /// Pairs left when the run reached [`RunInputs::max_model_calls`], when the
    /// control question was not answered, or when the run was `rate_limited`,
    /// those of the batch that was refused included. They are in none of the
    /// other outcome counters, and their seeds stay due.
    pub unasked_pairs: Vec<(Uuid, Uuid)>,
    /// Whether the run stopped asking because of a rate limit it could not wait
    /// out ([`VerifierClient::rate_limited`]). No failure is counted for it.
    pub rate_limited: bool,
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

impl RunReport {
    /// Why somebody should look at this run although it ended normally, as
    /// reported to them:
    ///
    /// - `model_stopped`: the control question was not answered.
    /// - `no_new_verdict`: calls failed, and the model gave no verdict on any
    ///   pair, although the control question or stored verdicts say it works.
    /// - `pairs_parked`: `parked_pairs` is not empty.
    ///
    /// A pair whose call always fails is asked about once an hour until it is
    /// parked, and once after each time it was parked for. So it accounts for
    /// three such runs, and then one a week, at most.
    pub fn attention(&self) -> Vec<&'static str> {
        [
            (self.control_answered == Some(false), "model_stopped"),
            (
                self.verdicts_given == 0 && self.call_failed,
                "no_new_verdict",
            ),
            (!self.parked_pairs.is_empty(), "pairs_parked"),
        ]
        .into_iter()
        .filter_map(|(holds, reason)| holds.then_some(reason))
        .collect()
    }
}

/// The model was asked about pairs of this run and gave a usable verdict on none
/// of them. "No matches" would be the wrong reading, so the run is an error and
/// its seeds stay due, whether it had one pair or many.
///
/// It is not an error when the run also used stored verdicts and the control
/// question was answered: then the model works, and only the pairs left over have
/// no verdict. Nor is it one when nothing but a rate limit kept the model from
/// answering ([`RunReport::rate_limited`]).
///
/// A pair the model always declines fails one run, not every run. If the control
/// question was answered, the pair is noted ([`RunReport::given_up_pairs`]), and
/// the next run finishes its seeds without asking. If it was not, nothing is
/// noted, and every run fails until the model works again. A pair whose call
/// always fails can fail the runs that ask about it and have nothing else
/// ([`RunReport::attention`]).
#[derive(Debug)]
pub struct NoUsableVerdict {
    pub report: Box<RunReport>,
}

impl std::fmt::Display for NoUsableVerdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "verifier outage: the model gave no usable verdict on any pair of this run \
             ({} model call(s), {} pair(s) without a verdict, {} not reached; control \
             question {}). This is not \"no matches\": the seeds stay due.",
            self.report.model_calls,
            self.report.unanswered_pairs.len(),
            self.report.unasked_pairs.len(),
            match self.report.control_answered {
                Some(true) => "answered",
                Some(false) => "not answered",
                None => "not asked",
            }
        )
    }
}

impl std::error::Error for NoUsableVerdict {}

/// Run the matcher over `inputs.seeds`. The blockers and the pair scorer
/// (`score_pair`) read on `session`, a maintenance session: its privileged
/// connection and the bypass viewer minted for it, together, so the corpus-wide
/// sweep's reads never run a viewer on a raw pool (which admits public rows only
/// under row security, whatever the viewer says). `pool` carries the source-key
/// derivation, the candidate repository and the policy's writes.
///
/// # Errors
/// A read or write failing, the verifier itself failing, or
/// [`NoUsableVerdict`].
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
    let candidates = MatchCandidateRepo::new(pool.clone());
    let decided = candidates.decided_pairs(&keys).await?;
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
    let mut unasked_pairs = Vec::new();
    let mut model_calls = 0usize;
    let mut answered = 0usize;
    let mut call_failed = false;
    let mut batches = if mid_pairs.is_empty() {
        Vec::new()
    } else {
        inputs.verifier.batches(&mid_pairs).await?
    };
    let keys: Vec<(Uuid, Uuid)> = mid_pairs.iter().copied().map(ordered).collect();
    let mut standing = Standing::default();
    // A pair that has its verdict is not asked about, nor is one the verifier
    // declined when it was asked the same.
    let mut verdicts_reused = 0usize;
    let mut declined_before = 0usize;
    let mut parked_before = 0usize;
    let mut waiting_pairs = Vec::new();
    if digests.iter().any(Option::is_some) {
        let stored = candidates.open_verdicts(&keys).await?;
        let declined = candidates.declined(&keys).await?;
        let failed_before = candidates.failed(&keys).await?;
        let mut to_ask = Vec::new();
        for i in batches.iter().flatten().copied() {
            let digest = digests[i].as_deref();
            let known = stored
                .get(&keys[i])
                .and_then(|open| stored_verdict(keys[i], open, digest));
            if let Some(verdict) = known {
                dispatch.act(i, verdict, &mut tally).await?;
                standing.verdict(keys[i]);
                verdicts_reused += 1;
            } else if digest.is_some() && declined.get(&keys[i]).map(String::as_str) == digest {
                standing.declined(keys[i]);
                declined_before += 1;
            } else if let Some(noted) = failed_before
                .get(&keys[i])
                .filter(|noted| noted.resting && Some(noted.digest.as_str()) == digest)
            {
                standing.failed(keys[i]);
                if noted.runs >= FAILED_RUNS_BEFORE_PARKING {
                    parked_before += 1;
                } else {
                    waiting_pairs.push(mid_pairs[i]);
                }
            } else {
                to_ask.push(i);
            }
        }
        if verdicts_reused + declined_before + parked_before + waiting_pairs.len() > 0 {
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
    let mut control_answered = None;
    let mut no_verdict_in_reply = false;
    let mut settled_one = false;
    let mut given_up_pairs = Vec::new();
    let mut failed: Vec<usize> = Vec::new();
    // How many of `failed` the model is known to have worked after. They are
    // counted at once, so that a run that is killed later has counted them.
    let mut proven = 0usize;
    let mut parked_pairs = Vec::new();
    let mut failures_in_a_row = 0usize;
    // The parts of the batches whose call failed. They wait until every other
    // batch had its turn, because nothing says that they ever get a reply.
    let mut parts: Vec<Vec<usize>> = Vec::new();
    // Pairs to settle once the model is known to have worked after them.
    let mut unproven: Vec<usize> = Vec::new();
    while let Some(asked_for) = queue.pop_front().or_else(|| parts.pop()) {
        let mut batch = Vec::with_capacity(asked_for.len());
        for i in asked_for {
            // A pair is declined because of one of its two texts, and nothing
            // tells which. So a claim with several declined pairs is asked about
            // on its own, and only that answer says something about its other
            // pairs. One call is kept back, for a pair.
            let (a, b) = keys[i];
            for claim in [a, b] {
                if standing.is_in_doubt(claim)
                    && control_answered != Some(false)
                    && !inputs.verifier.rate_limited()
                    && inputs.max_model_calls.saturating_sub(model_calls) > 1
                {
                    let check = inputs.verifier.ask_about_claim(claim).await?;
                    model_calls += check.model_calls;
                    if inputs.verifier.rate_limited() {
                        continue;
                    }
                    call_failed |= check.call_failed;
                    no_verdict_in_reply |= check.declined;
                    standing.checked(claim, check);
                }
            }
            if standing.is_declined(a) || standing.is_declined(b) {
                settled_one = true;
                skipped_no_verdict += 1;
                unproven.push(i);
            } else if standing.fails(a) || standing.fails(b) {
                failed.push(i);
            } else {
                batch.push(i);
            }
        }
        if batch.is_empty() {
            continue;
        }
        if model_calls >= inputs.max_model_calls
            || control_answered == Some(false)
            || inputs.verifier.rate_limited()
        {
            unasked_pairs.extend(batch.iter().map(|&i| mid_pairs[i]));
            continue;
        }
        // Unless calls fail, every run settles a pair at least, however low its
        // cap: until it has, a batch is no larger than the calls left can take
        // down to one pair.
        if !settled_one {
            let fits = largest_batch_for(inputs.max_model_calls - model_calls);
            if batch.len() > fits {
                queue.push_front(batch.split_off(fits));
            }
        }
        let batch_pairs: Vec<(Uuid, Uuid)> = batch.iter().map(|&i| mid_pairs[i]).collect();
        let VerifyReport {
            slots: verdicts,
            unanswered,
            model_calls: calls,
            call_failed: call_without_reply,
        } = inputs.verifier.verify_reporting(&batch_pairs).await?;
        model_calls += calls;
        if verdicts.len() != batch_pairs.len() {
            anyhow::bail!(
                "verifier returned {} verdict slots for {} pairs — alignment violated",
                verdicts.len(),
                batch_pairs.len()
            );
        }
        let left_out: HashSet<(Uuid, Uuid)> = unanswered.iter().copied().map(ordered).collect();
        let asked_alone = batch.len() == 1;
        let mut again = Vec::new();
        let mut verdict_in_reply = false;
        for (i, slot) in batch.into_iter().zip(verdicts) {
            // No answer is not a verdict. Skip the pair completely: no upsert,
            // no `patch_verdict`, no edge. Whatever a previous run stored stays
            // stored. Writing a verdict here is the defect — the placeholder
            // that used to arrive in this slot mapped to `Distinct` and
            // overwrote real verdicts with `distinct`, which #382 then makes
            // permanently un-promotable.
            match slot {
                Some(verdict) => {
                    answered += 1;
                    verdict_in_reply = true;
                    dispatch.act(i, verdict, &mut tally).await?;
                    standing.verdict(keys[i]);
                }
                None if left_out.contains(&keys[i]) => again.push(i),
                None => skipped_no_verdict += 1,
            }
        }
        settled_one |= verdict_in_reply;
        let mut works = verdict_in_reply;
        call_failed |= call_without_reply;
        if inputs.verifier.rate_limited() {
            unasked_pairs.extend(again.iter().map(|&i| mid_pairs[i]));
        } else if call_without_reply {
            // Either the model does not work, or one pair makes the call fail. A
            // model that works is asked about the parts, down to that pair.
            failures_in_a_row += 1;
            let ask = answered == 0 && control_answered.is_none()
                || failures_in_a_row >= FAILURES_BEFORE_CONTROL;
            if ask {
                works =
                    ask_control(&*inputs.verifier, &mut model_calls, &mut control_answered).await?;
                failures_in_a_row = 0;
            }
            if asked_alone || control_answered == Some(false) {
                for i in again {
                    standing.failed(keys[i]);
                    failed.push(i);
                }
            } else {
                let second = again.split_off(again.len().div_ceil(2));
                parts.extend([second, again].into_iter().filter(|part| !part.is_empty()));
            }
        } else {
            failures_in_a_row = 0;
            no_verdict_in_reply |= !again.is_empty();
            // What kept a pair from having a verdict may be another pair of its
            // batch, so it is asked about again in a smaller one: the pairs a reply
            // left out together, those of a reply without any verdict in halves.
            // They are next in line, so that a run that stops at its cap has
            // finished its first seeds.
            if asked_alone {
                for i in again {
                    settled_one = true;
                    skipped_no_verdict += 1;
                    standing.declined(keys[i]);
                    unproven.push(i);
                }
            } else if verdict_in_reply || again.len() < 2 {
                push_next(&mut queue, again);
            } else {
                let second = again.split_off(again.len() / 2);
                push_next(&mut queue, second);
                push_next(&mut queue, again);
            }
            // A model that has given no verdict yet is tried on the control pairs at
            // its first reply without one, so that a run on a model that does not
            // work ends there.
            if !works && answered == 0 && control_answered.is_none() && no_verdict_in_reply {
                works =
                    ask_control(&*inputs.verifier, &mut model_calls, &mut control_answered).await?;
            }
        }
        if works {
            parked_pairs.extend(
                dispatch
                    .count_failures(&candidates, run_id, &failed[proven..])
                    .await?,
            );
            proven = failed.len();
            for i in unproven.drain(..) {
                dispatch.give_up(&candidates, run_id, i).await?;
                given_up_pairs.push(mid_pairs[i]);
            }
        }
    }
    let to_prove = !unproven.is_empty() || failed[proven..].iter().any(|&i| digests[i].is_some());
    if to_prove && control_answered != Some(false) && !inputs.verifier.rate_limited() {
        // On a model that does not work, a failure says nothing about its pair.
        if ask_control(&*inputs.verifier, &mut model_calls, &mut control_answered).await? {
            parked_pairs.extend(
                dispatch
                    .count_failures(&candidates, run_id, &failed[proven..])
                    .await?,
            );
            for i in unproven.drain(..) {
                dispatch.give_up(&candidates, run_id, i).await?;
                given_up_pairs.push(mid_pairs[i]);
            }
        }
    }
    skipped_no_verdict += failed.len();
    let failed_pairs: Vec<(Uuid, Uuid)> = failed.iter().map(|&i| mid_pairs[i]).collect();
    let mut unanswered_pairs = failed_pairs.clone();
    unanswered_pairs.extend(&given_up_pairs);
    unanswered_pairs.extend(unproven.iter().map(|&i| mid_pairs[i]));
    let rate_limited = inputs.verifier.rate_limited();
    let no_usable_verdict = answered == 0
        && (call_failed || (no_verdict_in_reply && !rate_limited))
        && (verdicts_reused == 0 || control_answered != Some(true));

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

    let report = RunReport {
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
        failed_pairs,
        given_up_pairs,
        parked_pairs,
        parked_before,
        waiting_pairs,
        declined_before,
        verdicts_given: answered,
        call_failed,
        claims_with_verdict: standing.with_verdict,
        control_answered,
        unasked_pairs,
        rate_limited,
        model_calls,
        model_call_cap_reached: model_calls >= inputs.max_model_calls,
        stance_probe_enabled,
        stance_probe,
        probe_retrieved_pairs: block_stats.probe_retrieved,
        probe_only_pairs: block_stats.probe_only,
        probe_only_kept: block_stats.probe_only_kept,
        probe_only_routed,
    };
    if no_usable_verdict {
        return Err(NoUsableVerdict {
            report: Box::new(report),
        }
        .into());
    }
    Ok(report)
}

/// Ask the control question and note the answer. A question that was rate limited
/// has none, and says nothing about whether the model works.
async fn ask_control(
    verifier: &dyn VerifierClient,
    model_calls: &mut usize,
    control_answered: &mut Option<bool>,
) -> anyhow::Result<bool> {
    let control = verifier.ask_control().await?;
    *model_calls += control.model_calls;
    if control.answered || !verifier.rate_limited() {
        *control_answered = Some(control.answered);
    }
    Ok(control.answered)
}

fn push_next(queue: &mut VecDeque<Vec<usize>>, batch: Vec<usize>) {
    if !batch.is_empty() {
        queue.push_front(batch);
    }
}

/// The most pairs a batch may have for `calls` model calls to take it down to
/// one pair by halves, the control question included: `n` pairs take
/// `2 + log2(n)` calls. One pair is always asked about.
fn largest_batch_for(calls: usize) -> usize {
    u32::try_from(calls.saturating_sub(1))
        .ok()
        .and_then(|halvings| 1usize.checked_shl(halvings))
        .map_or(usize::MAX, |n| (n - 1).max(1))
}

/// What a run knows about its claims, from the stored verdicts and notes and
/// from its own calls.
#[derive(Default)]
struct Standing {
    with_verdict: HashSet<Uuid>,
    /// Declined pairs per claim. A pair counts for both of its claims, so this
    /// is a reason to ask about a claim, and says nothing about it.
    declines: HashMap<Uuid, usize>,
    /// Pairs per claim whose own call failed, in this run or in the one since
    /// which they rest, counted the same way.
    failures: HashMap<Uuid, usize>,
    /// The claims asked about on their own, with the answer.
    checked: HashMap<Uuid, ClaimCheck>,
}

impl Standing {
    fn verdict(&mut self, (a, b): (Uuid, Uuid)) {
        self.with_verdict.extend([a, b]);
    }

    fn declined(&mut self, (a, b): (Uuid, Uuid)) {
        for claim in [a, b] {
            *self.declines.entry(claim).or_default() += 1;
        }
    }

    fn failed(&mut self, (a, b): (Uuid, Uuid)) {
        for claim in [a, b] {
            *self.failures.entry(claim).or_default() += 1;
        }
    }

    fn checked(&mut self, claim: Uuid, check: ClaimCheck) {
        self.checked.insert(claim, check);
    }

    fn is_in_doubt(&self, claim: Uuid) -> bool {
        (reached(&self.declines, claim) || reached(&self.failures, claim))
            && !self.with_verdict.contains(&claim)
            && !self.checked.contains_key(&claim)
    }

    /// The verifier declined the claim itself, so it would decline any pair with
    /// it. A verdict on one of its pairs says otherwise.
    fn is_declined(&self, claim: Uuid) -> bool {
        self.checked.get(&claim).is_some_and(|check| check.declined)
            && !self.with_verdict.contains(&claim)
    }

    /// The call about the claim itself failed, as those about several of its pairs
    /// did. Beside declined pairs only, a failed call says nothing.
    fn fails(&self, claim: Uuid) -> bool {
        self.checked
            .get(&claim)
            .is_some_and(|check| check.call_failed)
            && reached(&self.failures, claim)
            && !self.with_verdict.contains(&claim)
    }
}

fn reached(pairs: &HashMap<Uuid, usize>, claim: Uuid) -> bool {
    pairs.get(&claim).copied().unwrap_or(0) >= DECLINES_BEFORE_CHECK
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
    /// Note on the pair's candidate that the verifier declined it.
    async fn give_up(
        &self,
        candidates: &MatchCandidateRepo,
        run_id: Uuid,
        i: usize,
    ) -> anyhow::Result<()> {
        if let Some(digest) = &self.digests[i] {
            let (a, b) = self.pairs[i];
            let f = &self.features[i];
            candidates
                .note_declined(
                    (a.min(b), a.max(b)),
                    f.score,
                    serde_json::to_value(f)?,
                    run_id,
                    digest,
                )
                .await?;
        }
        Ok(())
    }

    /// Count on the candidates of the pairs at `failed` that their call failed.
    /// Those of them that are now parked. A pair without a digest takes no note.
    async fn count_failures(
        &self,
        candidates: &MatchCandidateRepo,
        run_id: Uuid,
        failed: &[usize],
    ) -> anyhow::Result<Vec<(Uuid, Uuid)>> {
        let mut parked = Vec::new();
        for &i in failed {
            let Some(digest) = &self.digests[i] else {
                continue;
            };
            let (a, b) = self.pairs[i];
            let f = &self.features[i];
            let runs = candidates
                .note_failed(
                    (a.min(b), a.max(b)),
                    f.score,
                    serde_json::to_value(f)?,
                    run_id,
                    digest,
                )
                .await?;
            if runs.is_some_and(|runs| runs >= FAILED_RUNS_BEFORE_PARKING) {
                parked.push((a, b));
            }
        }
        Ok(parked)
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    /// Whatever the cap, the first batch can be taken down to one pair within
    /// it: the batch, the control question, and one call per halving.
    #[test]
    fn the_first_batch_fits_the_calls_left() {
        for (calls, pairs) in [(1, 1), (2, 1), (3, 3), (4, 7), (5, 15)] {
            assert_eq!(largest_batch_for(calls), pairs, "{calls} calls");
            if calls > 1 {
                let halvings = usize::BITS - 1 - pairs.leading_zeros();
                assert!(2 + halvings as usize <= calls);
            }
        }
        assert_eq!(largest_batch_for(usize::MAX), usize::MAX);
    }

    /// Declined pairs put a claim in doubt and never settle it. The answer about
    /// the claim itself does, unless one of its pairs has a verdict.
    #[test]
    fn only_the_answer_about_a_claim_settles_it() {
        let claim = Uuid::new_v4();
        let mut standing = Standing::default();
        for _ in 0..DECLINES_BEFORE_CHECK {
            assert!(!standing.is_in_doubt(claim));
            standing.declined((Uuid::new_v4(), claim));
        }
        assert!(standing.is_in_doubt(claim));
        assert!(!standing.is_declined(claim));
        for declined in [false, true] {
            let check = ClaimCheck {
                declined,
                ..ClaimCheck::default()
            };
            standing.checked(claim, check);
            assert!(!standing.is_in_doubt(claim));
            assert_eq!(standing.is_declined(claim), declined);
        }
        standing.verdict((claim, Uuid::new_v4()));
        assert!(!standing.is_declined(claim));
    }

    /// A failed call about a claim holds back its pairs when their own calls
    /// failed too, and not when they were declined.
    #[test]
    fn a_failed_call_about_a_claim_counts_beside_failed_pairs_only() {
        for (of_pairs, held_back) in [
            (Standing::failed as fn(&mut Standing, _), true),
            (Standing::declined, false),
        ] {
            let claim = Uuid::new_v4();
            let mut standing = Standing::default();
            for _ in 0..DECLINES_BEFORE_CHECK {
                of_pairs(&mut standing, (Uuid::new_v4(), claim));
            }
            assert!(standing.is_in_doubt(claim));
            let check = ClaimCheck {
                call_failed: true,
                ..ClaimCheck::default()
            };
            standing.checked(claim, check);
            assert_eq!(standing.fails(claim), held_back);
            assert!(!standing.is_declined(claim));
        }
    }
}
