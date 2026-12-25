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
use crate::matching::policy::{ActOutcome, Policy, PolicyAction};
use crate::matching::scorer::{score_pair, MatchFeatures};
use crate::matching::verifier::{map_relationship, MatchVerdict, VerifierClient, VerifyReport};
use epigraph_db::repos::match_candidate::MatchCandidateRepo;
use epigraph_db::MaintenanceSession;
use epigraph_embeddings::EmbeddingService;
use sqlx::PgPool;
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
    /// Candidates staged as `pending` for human review: every promotion when
    /// `auto_promote=false`, else those whose link is itself waiting for review
    /// (`ActOutcome::HeldForReview`).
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
    /// `epigraph_cli::matching_client::is_total_verifier_outage`.
    pub skipped_no_verdict: usize,
    /// The pairs among those that WERE sent to the model and got no usable
    /// answer ([`VerifyReport::unanswered`]). The sweep does not stamp their
    /// seeds, so the next one asks again.
    pub unanswered_pairs: Vec<(Uuid, Uuid)>,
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

    let mut promoted = 0usize;
    let mut mid_band = 0usize;
    let mut rejected = 0usize;
    let mut already_decided = 0usize;
    // Promotions left pending because the link itself waits for review.
    let mut held = 0usize;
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
    let (mid_pairs, mid_features): (Vec<_>, Vec<_>) = mid_pairs
        .into_iter()
        .zip(mid_features)
        .filter(|(pair, _)| !decided.contains(&ordered(*pair)))
        .unzip();
    already_decided += keys.len() - mid_pairs.len();

    // Second pass: verifier batch + policy dispatch for mid-band.
    let mut unanswered_pairs = Vec::new();
    if !mid_pairs.is_empty() {
        let VerifyReport {
            slots: verdicts,
            unanswered,
        } = inputs.verifier.verify_reporting(&mid_pairs).await?;
        unanswered_pairs = unanswered;
        if verdicts.len() != mid_pairs.len() {
            anyhow::bail!(
                "verifier returned {} verdict slots for {} pairs — alignment violated",
                verdicts.len(),
                mid_pairs.len()
            );
        }
        for ((pair, slot), features) in mid_pairs.into_iter().zip(verdicts).zip(mid_features) {
            // No answer is not a verdict. Skip the pair completely: no upsert,
            // no `patch_verdict`, no edge. Whatever a previous run stored stays
            // stored. Writing anything here is the defect — the placeholder
            // that used to arrive in this slot mapped to `Distinct` and
            // overwrote real verdicts with `distinct`, which #382 then makes
            // permanently un-promotable.
            let Some(verdict) = slot else {
                skipped_no_verdict += 1;
                continue;
            };
            let mv = map_relationship(&verdict.relationship, verdict.strength);
            let (a, b) = pair;
            let (action, counter) = match mv {
                MatchVerdict::Same | MatchVerdict::Paraphrase => {
                    (PolicyAction::AutoPromote, &mut promoted)
                }
                MatchVerdict::Contradicts => (PolicyAction::WriteContradicts, &mut promoted),
                MatchVerdict::Overlapping | MatchVerdict::Distinct => {
                    (PolicyAction::Reject, &mut rejected)
                }
            };
            match policy.act(action, a, b, &features, Some(verdict)).await? {
                ActOutcome::Recorded => *counter += 1,
                ActOutcome::AlreadyDecided => already_decided += 1,
                ActOutcome::HeldForReview => held += 1,
            }
        }
    }

    // When not auto-promoting, every AutoPromote/WriteContradicts decision
    // above actually STAGED a `pending` candidate for human review (Policy
    // wrote `status='pending'` under the same `auto_promote` flag), so report
    // it honestly as `staged` rather than `promoted`.
    let (promoted, staged) = if inputs.auto_promote {
        (promoted, held)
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
        verdict_writes_suppressed: policy.verdict_writes_suppressed(),
        skipped_no_verdict,
        unanswered_pairs,
        stance_probe_enabled,
        stance_probe,
        probe_retrieved_pairs: block_stats.probe_retrieved,
        probe_only_pairs: block_stats.probe_only,
        probe_only_kept: block_stats.probe_only_kept,
        probe_only_routed,
    })
}
