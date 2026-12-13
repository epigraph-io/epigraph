//! Advisory comparison of two run cohorts of one workflow (backlog 4a338576):
//! is the candidate cohort's success rate non-inferior to the baseline's, and,
//! when a metric is named, is it cheaper on that metric?
//!
//! The inputs are self-reported outcome reports (see
//! [`crate::workflow_promotion::PROMOTION_BASIS`]), so the answer is advice
//! for whoever chooses between two ways of running a workflow, never a gate:
//! nothing here writes or promotes.
//!
//! # Success: Wilson non-inferiority
//!
//! With `threshold = baseline_rate - margin` (the baseline's observed rate,
//! as the promotion gate compares a variant's Wilson lower bound against its
//! parent's observed rate):
//!
//! * [`SuccessVerdict::InsufficientData`]: either cohort has fewer than
//!   `min_runs` runs;
//! * [`SuccessVerdict::NonInferior`]: the candidate's Wilson LOWER bound is at
//!   least `threshold`;
//! * [`SuccessVerdict::Inferior`]: the candidate's Wilson UPPER bound is
//!   below `threshold` (the data rule non-inferiority out, not merely fail to
//!   show it);
//! * [`SuccessVerdict::Inconclusive`] otherwise.
//!
//! # Cost: percentile bootstrap of the mean difference
//!
//! Over the runs of each cohort that reported the metric, the difference of
//! means `candidate - baseline` is resampled `bootstrap_iterations` times
//! (each cohort resampled with replacement on its own) and the 2.5th and
//! 97.5th percentiles bound a 95% interval. An interval wholly below zero is
//! [`CostVerdict::Cheaper`], wholly above is [`CostVerdict::Costlier`],
//! otherwise [`CostVerdict::NoClearDifference`]. The generator is SplitMix64
//! from `seed`, so a comparison is reproducible from its echoed seed.

use serde::Serialize;

use crate::workflow_promotion::wilson_lower_bound;

/// The seed used when the caller names none, so that the same cohorts always
/// answer the same way.
pub const DEFAULT_COHORT_SEED: u64 = 0x4a33_8576;

/// One run of a cohort.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CohortRun {
    pub success: bool,
    /// The compared metric's value, `None` when not requested or the run did
    /// not report it.
    pub metric: Option<f64>,
}

/// Tunables for [`compare_cohorts`].
#[derive(Debug, Clone, PartialEq)]
pub struct CohortConfig {
    /// How far below the baseline's success rate the candidate may be and
    /// still be non-inferior.
    pub margin: f64,
    /// Wilson interval z-score.
    pub z: f64,
    /// Minimum runs per cohort, and minimum metric-reporting runs per cohort
    /// for the cost comparison.
    pub min_runs: usize,
    pub bootstrap_iterations: usize,
    pub seed: u64,
}

impl Default for CohortConfig {
    fn default() -> Self {
        Self {
            margin: 0.05,
            z: 1.96,
            min_runs: 10,
            bootstrap_iterations: 2000,
            seed: DEFAULT_COHORT_SEED,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SuccessVerdict {
    NonInferior,
    Inferior,
    Inconclusive,
    InsufficientData,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CostVerdict {
    Cheaper,
    Costlier,
    NoClearDifference,
    InsufficientData,
    NotRequested,
}

/// One cohort's figures.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CohortSummary {
    pub runs: usize,
    pub successes: usize,
    pub success_rate: f64,
    pub wilson_lower: f64,
    pub wilson_upper: f64,
    /// Runs that reported the compared metric (0 when none was requested).
    pub metric_runs: usize,
    pub metric_mean: Option<f64>,
}

/// The bootstrap interval of `mean(candidate) - mean(baseline)`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CostInterval {
    pub mean_difference: f64,
    pub ci_low: f64,
    pub ci_high: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CohortComparison {
    pub baseline: CohortSummary,
    pub candidate: CohortSummary,
    /// `baseline.success_rate - margin`.
    pub non_inferiority_threshold: f64,
    pub success_verdict: SuccessVerdict,
    pub cost_verdict: CostVerdict,
    pub cost: Option<CostInterval>,
    /// `prefer_candidate` (non-inferior and cheaper), `candidate_non_inferior`
    /// (non-inferior, and no metric named or no clear cost difference),
    /// `keep_baseline` (inferior, or costlier), or `inconclusive`.
    pub recommendation: &'static str,
}

/// The Wilson score interval's upper bound (the mirror of
/// [`wilson_lower_bound`]): 1.0 for an empty sample.
#[must_use]
pub fn wilson_upper_bound(successes: i64, total: i64, z: f64) -> f64 {
    if total <= 0 {
        return 1.0;
    }
    1.0 - wilson_lower_bound(total - successes, total, z)
}

/// Compare `candidate` with `baseline`; `metric_requested` says whether a
/// cost comparison was asked for.
#[must_use]
pub fn compare_cohorts(
    baseline: &[CohortRun],
    candidate: &[CohortRun],
    metric_requested: bool,
    config: &CohortConfig,
) -> CohortComparison {
    let base = summarise(baseline, config.z);
    let cand = summarise(candidate, config.z);
    let threshold = base.success_rate - config.margin;

    let success_verdict = if base.runs < config.min_runs || cand.runs < config.min_runs {
        SuccessVerdict::InsufficientData
    } else if cand.wilson_lower >= threshold {
        SuccessVerdict::NonInferior
    } else if cand.wilson_upper < threshold {
        SuccessVerdict::Inferior
    } else {
        SuccessVerdict::Inconclusive
    };

    let (cost_verdict, cost) = if !metric_requested {
        (CostVerdict::NotRequested, None)
    } else {
        let b = metric_values(baseline);
        let c = metric_values(candidate);
        if b.len() < config.min_runs || c.len() < config.min_runs {
            (CostVerdict::InsufficientData, None)
        } else {
            let interval = bootstrap_mean_difference(&b, &c, config);
            let verdict = if interval.ci_high < 0.0 {
                CostVerdict::Cheaper
            } else if interval.ci_low > 0.0 {
                CostVerdict::Costlier
            } else {
                CostVerdict::NoClearDifference
            };
            (verdict, Some(interval))
        }
    };

    let recommendation = match (success_verdict, cost_verdict) {
        (SuccessVerdict::Inferior, _) | (_, CostVerdict::Costlier) => "keep_baseline",
        (SuccessVerdict::NonInferior, CostVerdict::Cheaper) => "prefer_candidate",
        (
            SuccessVerdict::NonInferior,
            CostVerdict::NotRequested | CostVerdict::NoClearDifference,
        ) => "candidate_non_inferior",
        _ => "inconclusive",
    };

    CohortComparison {
        baseline: base,
        candidate: cand,
        non_inferiority_threshold: threshold,
        success_verdict,
        cost_verdict,
        cost,
        recommendation,
    }
}

fn metric_values(runs: &[CohortRun]) -> Vec<f64> {
    runs.iter()
        .filter_map(|r| r.metric)
        .filter(|v| v.is_finite())
        .collect()
}

fn mean(values: &[f64]) -> Option<f64> {
    if values.is_empty() {
        None
    } else {
        Some(values.iter().sum::<f64>() / values.len() as f64)
    }
}

fn summarise(runs: &[CohortRun], z: f64) -> CohortSummary {
    let n = runs.len();
    let successes = runs.iter().filter(|r| r.success).count();
    let values = metric_values(runs);
    CohortSummary {
        runs: n,
        successes,
        success_rate: if n == 0 {
            0.0
        } else {
            successes as f64 / n as f64
        },
        wilson_lower: wilson_lower_bound(successes as i64, n as i64, z),
        wilson_upper: wilson_upper_bound(successes as i64, n as i64, z),
        metric_runs: values.len(),
        metric_mean: mean(&values),
    }
}

/// SplitMix64: a small, well-mixed, seedable generator (no external crate).
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// An index in `0..len` (`len > 0`); the modulo bias is below 2^-40 for
    /// any cohort this is called with.
    fn index(&mut self, len: usize) -> usize {
        (self.next_u64() % len as u64) as usize
    }

    fn resampled_mean(&mut self, values: &[f64]) -> f64 {
        let total: f64 = (0..values.len())
            .map(|_| values[self.index(values.len())])
            .sum();
        total / values.len() as f64
    }
}

/// The percentile bootstrap of `mean(candidate) - mean(baseline)`; both
/// slices are non-empty.
fn bootstrap_mean_difference(
    baseline: &[f64],
    candidate: &[f64],
    config: &CohortConfig,
) -> CostInterval {
    let observed = mean(candidate).unwrap_or(0.0) - mean(baseline).unwrap_or(0.0);
    let b = config.bootstrap_iterations.max(1);
    let mut rng = SplitMix64(config.seed);
    let mut diffs: Vec<f64> = (0..b)
        .map(|_| rng.resampled_mean(candidate) - rng.resampled_mean(baseline))
        .collect();
    diffs.sort_by(f64::total_cmp);
    let lo = ((0.025 * b as f64).floor() as usize).min(b - 1);
    let hi = ((0.975 * b as f64).ceil() as usize)
        .saturating_sub(1)
        .min(b - 1);
    CostInterval {
        mean_difference: observed,
        ci_low: diffs[lo],
        ci_high: diffs[hi],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runs(successes: usize, total: usize) -> Vec<CohortRun> {
        (0..total)
            .map(|i| CohortRun {
                success: i < successes,
                metric: None,
            })
            .collect()
    }

    fn with_metric(successes: usize, values: &[f64]) -> Vec<CohortRun> {
        values
            .iter()
            .enumerate()
            .map(|(i, v)| CohortRun {
                success: i < successes,
                metric: Some(*v),
            })
            .collect()
    }

    #[test]
    fn the_upper_bound_mirrors_the_lower_bound() {
        let (s, n, z) = (45, 50, 1.96);
        let lo = wilson_lower_bound(s, n, z);
        let hi = wilson_upper_bound(s, n, z);
        assert!(lo < 0.9 && 0.9 < hi, "{lo} < 0.9 < {hi}");
        assert_eq!(wilson_upper_bound(0, 0, z), 1.0);
        assert_eq!(wilson_upper_bound(10, 10, z), 1.0);
    }

    #[test]
    fn the_success_verdict_follows_the_wilson_bounds() {
        let base = runs(48, 50);
        let cfg = CohortConfig::default();
        let threshold = 48.0 / 50.0 - cfg.margin;

        // 45/50: the lower bound is under the threshold, the upper over it.
        assert!(wilson_lower_bound(45, 50, cfg.z) < threshold, "PREMISE");
        assert!(wilson_upper_bound(45, 50, cfg.z) >= threshold, "PREMISE");
        let c = compare_cohorts(&base, &runs(45, 50), false, &cfg);
        assert_eq!(c.success_verdict, SuccessVerdict::Inconclusive);
        assert_eq!(c.recommendation, "inconclusive");
        assert!((c.non_inferiority_threshold - threshold).abs() < 1e-12);

        // A wide margin admits 45/50.
        let wide = CohortConfig {
            margin: 0.2,
            ..cfg.clone()
        };
        assert!(wilson_lower_bound(45, 50, cfg.z) >= 0.96 - 0.2, "PREMISE");
        let c = compare_cohorts(&base, &runs(45, 50), false, &wide);
        assert_eq!(c.success_verdict, SuccessVerdict::NonInferior);
        assert_eq!(c.cost_verdict, CostVerdict::NotRequested);
        assert_eq!(c.recommendation, "candidate_non_inferior");

        // 20/50: even the upper bound is under the threshold.
        assert!(wilson_upper_bound(20, 50, cfg.z) < threshold, "PREMISE");
        let c = compare_cohorts(&base, &runs(20, 50), false, &cfg);
        assert_eq!(c.success_verdict, SuccessVerdict::Inferior);
        assert_eq!(c.recommendation, "keep_baseline");

        // Nine candidate runs are too few, whatever they say.
        let c = compare_cohorts(&base, &runs(9, 9), false, &cfg);
        assert_eq!(c.success_verdict, SuccessVerdict::InsufficientData);
        assert_eq!(c.candidate.runs, 9);
        assert_eq!(c.recommendation, "inconclusive");
    }

    #[test]
    fn a_wholly_cheaper_candidate_is_preferred_when_non_inferior() {
        let cfg = CohortConfig {
            margin: 0.2,
            ..CohortConfig::default()
        };
        let base = with_metric(20, &[100.0; 20]);
        let cand = with_metric(20, &[50.0; 20]);
        let c = compare_cohorts(&base, &cand, true, &cfg);
        assert_eq!(c.success_verdict, SuccessVerdict::NonInferior);
        assert_eq!(c.cost_verdict, CostVerdict::Cheaper);
        let cost = c.cost.expect("an interval");
        assert_eq!(
            (cost.mean_difference, cost.ci_low, cost.ci_high),
            (-50.0, -50.0, -50.0)
        );
        assert_eq!(c.recommendation, "prefer_candidate");
        assert_eq!(c.candidate.metric_mean, Some(50.0));

        // The same costs the other way round: costlier, keep the baseline.
        let c = compare_cohorts(&cand, &base, true, &cfg);
        assert_eq!(c.cost_verdict, CostVerdict::Costlier);
        assert_eq!(c.recommendation, "keep_baseline");
    }

    #[test]
    fn overlapping_costs_are_no_clear_difference_and_reproducible_by_seed() {
        let values: Vec<f64> = (0..30).map(|i| f64::from(i % 10) * 10.0).collect();
        let mut shifted = values.clone();
        shifted.rotate_left(3);
        let base = with_metric(30, &values);
        let cand = with_metric(30, &shifted);
        // 30/30 has a Wilson lower bound of ~0.89: a 0.2 margin admits it.
        let cfg = CohortConfig {
            margin: 0.2,
            ..CohortConfig::default()
        };
        let a = compare_cohorts(&base, &cand, true, &cfg);
        assert_eq!(a.cost_verdict, CostVerdict::NoClearDifference);
        let cost = a.cost.clone().expect("an interval");
        assert!(cost.ci_low < 0.0 && cost.ci_high > 0.0, "{cost:?}");
        assert_eq!(a.success_verdict, SuccessVerdict::NonInferior);
        assert_eq!(a.recommendation, "candidate_non_inferior");
        assert_eq!(
            compare_cohorts(&base, &cand, true, &cfg),
            a,
            "same seed, same answer"
        );
        let other = CohortConfig {
            seed: 7,
            ..cfg.clone()
        };
        assert_ne!(
            compare_cohorts(&base, &cand, true, &other).cost,
            a.cost,
            "the seed drives the resampling"
        );
    }

    #[test]
    fn too_few_metric_runs_is_insufficient_cost_data() {
        let cfg = CohortConfig::default();
        let mut cand = with_metric(20, &[50.0; 9]);
        cand.extend(runs(11, 11));
        let base = with_metric(20, &[100.0; 20]);
        let c = compare_cohorts(&base, &cand, true, &cfg);
        assert_eq!(c.candidate.runs, 20);
        assert_eq!(c.candidate.metric_runs, 9);
        assert_eq!(c.cost_verdict, CostVerdict::InsufficientData);
        assert!(c.cost.is_none());
    }

    #[test]
    fn the_interval_ranks_are_the_2_5th_and_97_5th_percentiles() {
        // One baseline value and a candidate of 0..=99: each bootstrap
        // difference is a resampled mean of 0..=99 minus 0, so the interval
        // straddles the observed 49.5 on both sides.
        let base = vec![0.0; 10];
        let cand: Vec<f64> = (0..100).map(f64::from).collect();
        let cfg = CohortConfig::default();
        let i = bootstrap_mean_difference(&base, &cand, &cfg);
        assert!((i.mean_difference - 49.5).abs() < 1e-12);
        assert!(i.ci_low < 49.5 && 49.5 < i.ci_high, "{i:?}");
        // The standard error of the mean of 0..=99 is ~2.9: the 95% interval
        // is about +-5.7 wide, far from the min/max ranks (+-~10).
        assert!(i.ci_low > 41.0 && i.ci_high < 58.0, "{i:?}");
        assert!(i.ci_low < 46.5 && i.ci_high > 52.5, "{i:?}");
    }
}
