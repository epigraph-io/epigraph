//! `cross_source_sweep --recent`: the short-interval drain that runs the
//! cross-source matcher over claims written in the last window (backlog
//! efc1d318, the drain half of 6ed02d04).
//!
//! # The claim row is the queue entry
//!
//! A new claim is inserted with `claims.last_match_scan_at IS NULL`, committed
//! atomically with the claim itself. That NULL stamp is the "match due" signal:
//! no job row, no new privilege, no migration, and an ingest of hundreds of
//! claims coalesces into one drain pass by construction. The drain selects
//!
//! * `is_current` claims,
//! * with a NULL `last_match_scan_at`,
//! * created, or committed by a review, within the window (default one day),
//! * with an embedding,
//! * carrying none of [`excluded_labels`] (the `status` marker plus every
//!   [`STATUS_CLAIM_LABELS`] entry, matched exactly),
//! * and passing the matcher's own eligibility gate: never a structural
//!   claim (`properties->>'level'` 0, 1 or 2: thesis, section, paragraph;
//!   backlog 642a3c93), and none of `[matcher.eligibility] exclude_labels`
//!   and no host-provenance `properties->>'event'`, applied exactly when the
//!   matcher applies it (a non-empty list),
//!
//! oldest first, capped, runs them through the SAME `run_pipeline` (same
//! `MatcherConfig`, verifier and `auto_promote`) as the default sweep, and
//! stamps them. A claim that ages out of the window unscanned still has a NULL
//! stamp, so the default sweep (NULL or older than 7 days) picks it up.
//!
//! # Pairs whose call failed
//!
//! A claim older than the window is taken again when a pair of it may be asked
//! about again after a failed call (`MatchCandidateRepo::note_failed`: an hour
//! later, or a week later once the pair is parked) and it has not been scanned for
//! 7 days, which is when the default sweep may take it too. Only the timer of
//! this mode is shipped, and the default sweep takes the newest claims first, so
//! neither the stamp nor the window may be the end of a parked pair. The scan
//! stamps the claim, so one whose pair no longer comes up is taken once a week and
//! not by every run.
//!
//! Claims with a failed pair come after all others: they stay due for hours, and
//! more of them than the cap would leave no place for a new claim.
//!
//! The last two criteria keep the cap for claims the matcher can score. A
//! claim the eligibility gate drops would only cost stance-probe embedding
//! calls before every pair it yields is discarded, and then be stamped. A
//! claim whose embed-on-write failed would get only the non-embedding
//! blockers and then be stamped, hiding it from the default sweep for 7 days
//! after `embed_backfill` gives it a vector; left unstamped, it stays due
//! until it is embedded. The default sweep passes over it for the same reason
//! (see [`select_due_seeds`]), so ageing out of the window does not lose it.
//!
//! The selection and the run-then-stamp step live here, not in the binary, so
//! a test can drive exactly what the binary runs with a mock verifier.

use std::collections::HashSet;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use epigraph_core::labels::STATUS_CLAIM_LABELS;
use epigraph_db::repos::corpus_stats::CROSS_SOURCE_SEED_RULE;
use epigraph_db::repos::match_candidate::STRUCTURAL_LEVELS;
use epigraph_db::MatchCandidateRepo;
use epigraph_embeddings::EmbeddingService;
use epigraph_engine::matching::calibration::{EligibilityConfig, MatcherConfig};
use epigraph_engine::matching::pipeline::{run_pipeline, RunInputs, RunReport};
use epigraph_engine::matching::verifier::VerifierClient;
use sqlx::PgPool;
use uuid::Uuid;

/// The `--window` default: one day.
pub const DEFAULT_WINDOW: &str = "1d";

/// The `--max-model-calls` default. A run that would need more stops there and
/// leaves the seeds it did not finish due, so the next run goes on with them.
pub const DEFAULT_MAX_MODEL_CALLS: NonZeroUsize = NonZeroUsize::new(100).unwrap();

/// The structural marker for a status claim. Like `telemetry`, it is one of
/// the [`STATUS_CLAIM_LABELS`] entries (backlog 093a17b1); kept here
/// so the drain excludes it whatever that list holds.
pub const STATUS_MARKER_LABEL: &str = "status";

/// Labels that keep a claim out of the `--recent` drain: [`STATUS_MARKER_LABEL`]
/// plus every [`STATUS_CLAIM_LABELS`] entry, each once. Matched EXACTLY, as the
/// novelty gate matches them: a topic label such as `daily-journal` is not
/// excluded.
#[must_use]
pub fn excluded_labels() -> Vec<&'static str> {
    let mut labels = vec![STATUS_MARKER_LABEL];
    for l in STATUS_CLAIM_LABELS {
        if !labels.contains(&l) {
            labels.push(l);
        }
    }
    labels
}

/// Parse a `--window` value: a positive integer followed by `d`, `h` or `m`
/// (days, hours, minutes), e.g. `1d`, `6h`, `90m`.
///
/// # Errors
/// A missing or unknown unit, a non-numeric or zero count, or an overflow.
pub fn parse_window(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    let err = || format!("invalid window {s:?}: expected <N>d, <N>h or <N>m with N > 0");
    let unit = s.chars().last().ok_or_else(err)?;
    let secs_per_unit: u64 = match unit {
        'd' => 86_400,
        'h' => 3_600,
        'm' => 60,
        _ => return Err(err()),
    };
    let count: u64 = s[..s.len() - 1].parse().map_err(|_| err())?;
    if count == 0 {
        return Err(err());
    }
    let secs = count.checked_mul(secs_per_unit).ok_or_else(err)?;
    Ok(Duration::from_secs(secs))
}

/// The `--recent` seed selection: current, committed, never-scanned, embedded,
/// non-status claims created within `window` that pass the matcher's
/// `eligibility` gate, oldest first, at most `cap`. A claim that waited for
/// review counts from its commit as well (`candidate_decided_at`, migration
/// 417; NULL on a claim that never waited), or one that waited longer than
/// `window` would be left to the default sweep. After them come the claims
/// with a pair whose call failed, those of any age included that are to be
/// scanned again for it (module docs).
///
/// `eligibility` must be the `MatcherConfig` the run uses, so the drain and
/// the matcher agree on what is matchable.
///
/// # Errors
/// The query failing.
pub async fn select_recent_seeds(
    pool: &PgPool,
    window: Duration,
    cap: i64,
    eligibility: &EligibilityConfig,
) -> sqlx::Result<Vec<Uuid>> {
    let mut excluded: Vec<String> = excluded_labels().into_iter().map(String::from).collect();
    // The matcher's gate (epigraph-engine `blocker::filter_ineligible`) drops
    // a structural claim always and, only for a non-empty `exclude_labels`,
    // the labels AND any `properties->>'event'` claim. Mirror that exactly.
    let matcher_gate = !eligibility.exclude_labels.is_empty();
    excluded.extend(eligibility.exclude_labels.iter().cloned());
    let with_failures = MatchCandidateRepo::new(pool.clone())
        .claims_with_failures()
        .await?;
    let ask_again: Vec<Uuid> = with_failures
        .iter()
        .filter_map(|&(id, again)| again.then_some(id))
        .collect();
    let with_failures: Vec<Uuid> = with_failures.into_iter().map(|(id, _)| id).collect();
    // `labels` is `text[] NOT NULL DEFAULT '{}'` (migration 001), so `&&`
    // never yields NULL here and an unlabelled claim is kept.
    sqlx::query_scalar(
        "SELECT id FROM claims
         WHERE id IN (
               SELECT id FROM claims
               WHERE is_current
                 AND last_match_scan_at IS NULL
                 AND (created_at > now() - make_interval(secs => $1)
                      OR candidate_decided_at > now() - make_interval(secs => $1))
               UNION
               SELECT id FROM claims
               WHERE id = ANY($6)
                 AND (last_match_scan_at IS NULL
                      OR last_match_scan_at < now() - INTERVAL '7 days'))
           AND is_current
           AND candidate_state = 'committed'
           AND embedding IS NOT NULL
           AND NOT (labels && $2::text[])
           AND (NOT $4 OR (properties->>'event') IS NULL)
           AND NOT (COALESCE(btrim(properties->>'level'), '') = ANY($5::text[]))
         ORDER BY id = ANY($7), NOT (id = ANY($6)), created_at ASC, id ASC
         LIMIT $3",
    )
    .bind(window.as_secs_f64())
    .bind(&excluded)
    .bind(cap)
    .bind(matcher_gate)
    .bind(&STRUCTURAL_LEVELS[..])
    .bind(&ask_again)
    .bind(&with_failures)
    .fetch_all(pool)
    .await
}

/// The default sweep's seed selection: current, embedded claims never scanned
/// or last scanned over 7 days ago, newest first, at most `limit`. Recent claims go
/// first so newly ingested material gets attention before the older
/// unscanned tail, which a backfill pass can take.
///
/// A structural claim (`properties->>'level'` 0, 1 or 2: thesis, section,
/// paragraph) is never taken (backlog 642a3c93): the matcher drops every pair
/// it is part of (`blocker::filter_ineligible`), so as a seed it would spend
/// the limit and the stance-probe embedding calls on nothing. It is never
/// stamped either, so `find_cross_source_matches` keeps reporting it as
/// never swept, which it is.
///
/// A claim with no `embedding` is not taken either. The nearest-neighbour
/// blocker has no vector to rank by for it and returns arbitrary claims, and
/// the stamp would then hide it for 7 days after its embedding arrives. Left
/// unstamped, it is due as soon as it is embedded. `embedding` is the column
/// the matcher reads; `embedding_3072` does not make a claim matchable.
///
/// Nor is a claim that waits for review or was rejected (migration 417). Left
/// unstamped, a waiting one is due as soon as it is committed.
///
/// # Errors
/// The query failing.
pub async fn select_due_seeds(pool: &PgPool, limit: i64) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar(&due_seeds_sql())
        .bind(&STRUCTURAL_LEVELS[..])
        .bind(limit)
        .fetch_all(pool)
        .await
}

/// [`select_due_seeds`]'s query. A condition on which claims are seeds goes in
/// [`CROSS_SOURCE_SEED_RULE`], which `system_stats` counts with too.
#[must_use]
pub fn due_seeds_sql() -> String {
    format!(
        "SELECT id FROM claims
         WHERE (last_match_scan_at IS NULL
                OR last_match_scan_at < now() - INTERVAL '7 days')
           AND {CROSS_SOURCE_SEED_RULE}
         ORDER BY created_at DESC
         LIMIT $2"
    )
}

/// What one sweep pass runs the matcher with. Both the default sweep and
/// `--recent` build it the same way, so the two modes share one verifier,
/// policy and threshold set.
pub struct SweepInputs {
    pub cfg: MatcherConfig,
    pub verifier: Box<dyn VerifierClient>,
    pub auto_promote: bool,
    pub probe_embedder: Option<Arc<dyn EmbeddingService>>,
    /// Stamp `last_match_scan_at` on the seeds after a successful run, except
    /// the seeds [`sweep_seeds`] names as unfinished. False
    /// only for `--count-only`, an analysis run that must not hide the seeds
    /// from the next real sweep.
    pub stamp: bool,
    /// [`RunInputs::max_model_calls`].
    pub max_model_calls: usize,
}

/// Run the matcher over `seeds`, then (when `inputs.stamp`) stamp them so the
/// next sweep moves forward. An error returns before the stamp, so a run that
/// failed, or in which the model gave no usable verdict at all
/// (`NoUsableVerdict`), leaves every seed due. A stamp drops a claim from
/// `--recent` for good, unless a parked pair of it is to be asked about again,
/// and from the default sweep for 7 days, so these seeds of a run that succeeds
/// stay due as well:
///
/// - a seed of a pair whose model call failed, in this run or in the last hour,
///   or that the run did not reach, until the pair is parked;
/// - a seed with a pair the model declined in this run
///   (`RunReport::given_up_pairs`) and no verdict on any other pair. The next
///   run does not ask about that pair again and finishes the seed;
/// - the same beside a pair this run parked (`RunReport::parked_pairs`).
///
/// The blockers and the pair scorer both read on `scorer`, the sweep's
/// maintenance session (its connection and bypass viewer together).
///
/// # Errors
/// `run_pipeline` failing (`NoUsableVerdict` included), or the stamp update
/// failing.
pub async fn sweep_seeds(
    pool: &PgPool,
    scorer: &mut epigraph_db::MaintenanceSession<'_>,
    seeds: &[Uuid],
    inputs: SweepInputs,
) -> anyhow::Result<RunReport> {
    let report = run_pipeline(
        pool,
        scorer,
        RunInputs {
            seeds: seeds.to_vec(),
            cfg: inputs.cfg,
            verifier: inputs.verifier,
            auto_promote: inputs.auto_promote,
            probe_embedder: inputs.probe_embedder,
            max_model_calls: inputs.max_model_calls,
        },
    )
    .await?;
    let done_with: HashSet<(Uuid, Uuid)> = report
        .given_up_pairs
        .iter()
        .chain(&report.parked_pairs)
        .copied()
        .collect();
    let mut unfinished: HashSet<Uuid> = HashSet::new();
    for &(a, b) in report
        .unanswered_pairs
        .iter()
        .chain(&report.unasked_pairs)
        .chain(&report.waiting_pairs)
    {
        let settled = done_with.contains(&(a, b));
        unfinished.extend(
            [a, b]
                .into_iter()
                .filter(|claim| !(settled && report.claims_with_verdict.contains(claim))),
        );
    }
    let scanned: Vec<Uuid> = seeds
        .iter()
        .copied()
        .filter(|id| !unfinished.contains(id))
        .collect();
    if inputs.stamp && !scanned.is_empty() {
        sqlx::query(
            "UPDATE claims SET last_match_scan_at = now() WHERE id IN \
             (SELECT id FROM claims WHERE id = ANY($1) ORDER BY id FOR NO KEY UPDATE)",
        )
        .bind(&scanned)
        .execute(pool)
        .await?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_window_accepts_days_hours_minutes() {
        assert_eq!(parse_window("1d"), Ok(Duration::from_secs(86_400)));
        assert_eq!(parse_window("6h"), Ok(Duration::from_secs(21_600)));
        assert_eq!(parse_window("90m"), Ok(Duration::from_secs(5_400)));
        assert_eq!(
            parse_window(DEFAULT_WINDOW),
            Ok(Duration::from_secs(86_400))
        );
    }

    #[test]
    fn parse_window_rejects_zero_garbage_and_overflow() {
        for bad in [
            "",
            "d",
            "0d",
            "0m",
            "1",
            "24",
            "1w",
            "1s",
            "-1d",
            "1.5d",
            "abc",
            "1dd",
            "99999999999999999999d",
        ] {
            assert!(parse_window(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn excluded_labels_are_the_status_marker_and_every_status_claim_label() {
        let ex = excluded_labels();
        assert!(ex.contains(&"status"));
        assert!(ex.contains(&"telemetry"));
        for l in STATUS_CLAIM_LABELS {
            assert!(ex.contains(&l), "{l} must be excluded");
        }
        assert!(
            !ex.contains(&"daily-journal"),
            "topic labels are not status labels"
        );
        let mut unique = ex.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), ex.len(), "each label once: {ex:?}");
    }
}
