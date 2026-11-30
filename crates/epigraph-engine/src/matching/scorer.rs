//! Pair scorer: computes 9 match features and a weighted combined score.
//!
//! See `docs/superpowers/specs/2026-05-21-cross-source-matching-design.md`
//! Tasks 11 + 12.

use epigraph_db::repos::match_features::MatchFeatureRepository;
use epigraph_db::Viewer;
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use uuid::Uuid;

/// All computed features for a candidate pair plus the combined score.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchFeatures {
    /// Cosine similarity of claim embeddings: `1 - (a.embedding <=> b.embedding)`.
    /// Returns `0.0` if either embedding is NULL.
    /// The `0.0`-on-NULL default is deliberate (not the neutral-`0.5` fallback `belief_alignment`/`theme_proximity` use): a missing embedding on an `is_current` non-telemetry claim violates the embedding invariant, so similarity is suppressed rather than guessed — and since the default weights sum to `1.0`, the max score with `embed_cosine = 0` is `0.65`, below the default `0.85` high band, so such a pair never auto-promotes.
    pub embed_cosine: f32,
    /// Jaccard over `(subject_id, predicate)` triples.
    pub triple_overlap: f32,
    /// Jaccard over entity IDs in subject ∪ object columns per claim.
    pub entity_jaccard: f32,
    /// Whether `properties->>'method_id'` is equal and non-null in both claims.
    pub method_match: bool,
    /// Jaccard over `claim_clusters.cluster_id` sets (0 or 1 row each).
    pub nbhd_overlap: f32,
    /// Jaccard over `edges.target_id` where `relationship = 'cites'`.
    pub citation_overlap: f32,
    /// Adamic-Adar over claim↔claim edges (any relationship), tanh-normalized
    /// to (0, 1). Common neighbors weighted by 1/ln(degree), so rare shared
    /// neighbors count more than hub-connected ones. Tested orthogonal to
    /// `embed_cosine` on SciFact — adds match-recall without false positives
    /// because easy negatives almost never share graph neighbors.
    pub graph_overlap: f32,
    /// Stance alignment from stored CDST mass functions: `1 - 2|BetP_a - BetP_b|`
    /// clamped to `[0, 1]`. Both-supported or both-unsupported pairs → ~1;
    /// support-vs-deny → ~0. Returns 1.0 (no signal) if either claim has no
    /// mass function. Designed to break the cosine+graph precision ceiling
    /// at hard-negative same-topic-opposite-stance pairs.
    pub belief_alignment: f32,
    /// Topic-cluster proximity from semantic themes (`claim_themes`).
    /// 1.0 when both claims share `theme_id`; otherwise cosine similarity
    /// of the two themes' centroids. 0.5 (neutral) when either claim is
    /// unthemed. Captures macro-topic signal beyond per-claim cosine —
    /// e.g. two claims both about "DNA origami" but with different
    /// phrasings cluster to the same theme even when their per-claim
    /// embeddings drift.
    pub theme_proximity: f32,
    /// `|days(a.created_at - b.created_at)|`; reported but not in score.
    pub temporal_dist_days: i32,
    /// Normalized weighted sum of the nine similarity features.
    pub score: f32,
}

/// Weights for the nine features that contribute to `score`.
///
/// `temporal_dist_days` is reported but deferred to calibration.
#[derive(Debug, Clone, Deserialize)]
pub struct Weights {
    pub embed_cosine: f32,
    pub triple_overlap: f32,
    pub entity_jaccard: f32,
    pub method_match: f32,
    pub nbhd_overlap: f32,
    pub citation_overlap: f32,
    #[serde(default = "default_graph_overlap")]
    pub graph_overlap: f32,
    #[serde(default = "default_belief_alignment")]
    pub belief_alignment: f32,
    #[serde(default = "default_theme_proximity")]
    pub theme_proximity: f32,
}

fn default_graph_overlap() -> f32 {
    0.10
}
fn default_belief_alignment() -> f32 {
    0.15
}
fn default_theme_proximity() -> f32 {
    0.10
}

impl Default for Weights {
    fn default() -> Self {
        Self {
            embed_cosine: 0.35,
            triple_overlap: 0.15,
            entity_jaccard: 0.10,
            method_match: 0.05,
            nbhd_overlap: 0.05,
            citation_overlap: 0.05,
            graph_overlap: 0.10,
            belief_alignment: 0.10,
            theme_proximity: 0.05,
        }
    }
}

/// Weighted average over only the features that produced a real signal.
///
/// Each entry is `(weight, Some(value))` when the feature fired, or
/// `(weight, None)` when it had no data to compare — `None` features are
/// excluded from BOTH the numerator and the denominator (renormalization).
/// This is the fix for cross-source score dilution (backlog 9b50c331): the
/// old combiner divided by the sum of all nine weights even though the
/// structural features are ~0 by construction for cross-source pairs.
///
/// `embed_cosine` is always passed as `Some` (its `0.0`-on-NULL is deliberate
/// suppression, not missing data), so `denom >= w.embed_cosine > 0` always
/// holds; the `denom == 0` branch is defensive only.
fn renormalized_score(weighted: &[(f32, Option<f32>)]) -> f32 {
    let mut num = 0.0_f32;
    let mut den = 0.0_f32;
    for (w, v) in weighted {
        if let Some(val) = v {
            num += w * val;
            den += w;
        }
    }
    if den == 0.0 {
        0.0
    } else {
        (num / den).clamp(0.0, 1.0)
    }
}

/// Compute all 9 features for the claim pair `(a, b)` and combine them.
///
/// Uses five focused queries to keep each one readable and debuggable (they
/// live in `epigraph_db::repos::match_features::MatchFeatureRepository`):
/// 1. Embedding cosine + scalar fields (method_match, temporal_dist_days).
/// 2. Jaccard features (triple_overlap, entity_jaccard, nbhd_overlap, citation_overlap).
/// 3. Adamic-Adar graph_overlap over claim↔claim edges.
/// 4. belief_alignment from stored CDST mass functions.
/// 5. theme_proximity from claims.theme_id + claim_themes.centroid.
///
/// Every statement reads as `viewer`, on `conn`, the connection that viewer
/// was minted for: the sweep passes its maintenance session's connection and
/// bypass, and a scoped viewer on its stamped connection gets features built
/// only from rows it may see.
pub async fn score_pair(
    conn: &mut PgConnection,
    viewer: &Viewer,
    a: Uuid,
    b: Uuid,
    w: &Weights,
) -> Result<MatchFeatures, sqlx::Error> {
    // The five statements live in the repository; the doc above describes
    // what each computes.
    let f = MatchFeatureRepository::pair_features(conn, viewer, a, b).await?;
    let embed_cosine = f.embed_cosine;
    let method_match_opt = f.method_match;
    let temporal_dist_days = f.temporal_dist_days;
    let triple_overlap_opt = f.triple_overlap;
    let entity_jaccard_opt = f.entity_jaccard;
    let nbhd_overlap_opt = f.nbhd_overlap;
    let citation_overlap_opt = f.citation_overlap;
    let graph_overlap_opt = f.graph_overlap;

    // belief_alignment = clamp(1 - 2|BetP_a - BetP_b|, 0, 1) over the binary
    // frame's {supported, unsupported}.
    let belief_alignment_opt: Option<f32> = match (f.betp_a, f.betp_b) {
        (Some(pa), Some(pb)) => Some((1.0 - 2.0 * (pa - pb).abs()).clamp(0.0, 1.0) as f32),
        // No mass function on at least one side → not applicable (excluded
        // from the renormalized denominator, rather than a neutral 0.5 that
        // would dilute the score).
        _ => None,
    };

    // Shared-theme pairs → 1.0; different themes → centroid cosine; either
    // unthemed → not applicable.
    let theme_proximity_opt: Option<f32> = f.theme_proximity.map(|v| v.clamp(0.0, 1.0));

    // ------------------------------------------------------------------
    // Combined score: renormalized weighted average over fired features.
    // method_match contributes 1.0/0.0 when both claims have a method_id,
    // and is excluded (None) when either lacks one.
    // ------------------------------------------------------------------
    let method_match_val: Option<f32> = method_match_opt.map(|m| if m { 1.0_f32 } else { 0.0_f32 });

    let score = renormalized_score(&[
        (w.embed_cosine, Some(embed_cosine)),
        (w.triple_overlap, triple_overlap_opt),
        (w.entity_jaccard, entity_jaccard_opt),
        (w.method_match, method_match_val),
        (w.nbhd_overlap, nbhd_overlap_opt),
        (w.citation_overlap, citation_overlap_opt),
        (w.graph_overlap, graph_overlap_opt),
        (w.belief_alignment, belief_alignment_opt),
        (w.theme_proximity, theme_proximity_opt),
    ]);

    Ok(MatchFeatures {
        embed_cosine,
        // Reported feature values keep their pre-change sentinels so the
        // telemetry vector (match_candidates.features) is unchanged; only the
        // `score` math changed.
        triple_overlap: triple_overlap_opt.unwrap_or(0.0),
        entity_jaccard: entity_jaccard_opt.unwrap_or(0.0),
        method_match: method_match_opt.unwrap_or(false),
        nbhd_overlap: nbhd_overlap_opt.unwrap_or(0.0),
        citation_overlap: citation_overlap_opt.unwrap_or(0.0),
        graph_overlap: graph_overlap_opt.unwrap_or(0.0),
        belief_alignment: belief_alignment_opt.unwrap_or(0.5),
        theme_proximity: theme_proximity_opt.unwrap_or(0.5),
        temporal_dist_days,
        score,
    })
}
