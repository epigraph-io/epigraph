//! The clustering arithmetic and the frame-assignment write of
//! `dekg migrate create-frames`.
//!
//! `create-frames` clusters claim embeddings, creates one frame per cluster
//! whose hypotheses are quoted from the cluster's first claims, then binds the
//! cluster's claims to that frame in `claim_frames`. What is decided per claim
//! or per row lives here, apart from the clustering, so it can be tested with
//! fixed inputs:
//!
//! * a claim is bound to the hypothesis whose claim it is NEAREST to
//!   ([`nearest_hypothesis`]); the binding feeds the frame's Bayesian track, so
//!   it has to say something about the claim's content;
//! * the count [`assign_claims_to_frame`] returns is rows WRITTEN, not rows
//!   attempted: a binding that already exists (`ON CONFLICT DO NOTHING`) is
//!   not counted;
//! * a failed insert (a frame or claim that does not exist, a refused row)
//!   stops the run with an error, and the caller's transaction takes the frame
//!   and every earlier binding back with it.
//!
//! `tests/dekg_create_frames_assign.rs` pins the write on a fresh database,
//! `tests/dekg_migrate_verbs.rs` the whole command.

use anyhow::{Context, Result};
use sqlx::PgConnection;
use uuid::Uuid;

/// The index of the hypothesis closest to `claim`, by Euclidean distance
/// between embeddings. A tie goes to the lower index. `None` when there is no
/// hypothesis.
#[must_use]
pub fn nearest_hypothesis(claim: &[f32], hypotheses: &[&[f32]]) -> Option<usize> {
    let distance = |h: &[f32]| -> f64 {
        claim
            .iter()
            .zip(h)
            .map(|(a, b)| (f64::from(*a) - f64::from(*b)).powi(2))
            .sum()
    };
    (0..hypotheses.len())
        .min_by(|&a, &b| distance(hypotheses[a]).total_cmp(&distance(hypotheses[b])))
}

/// How good a clustering into `k` clusters is, given the mean squared
/// distance of a point to its centroid. Higher is better, and for one mean
/// distance fewer clusters score higher: every added cluster has to bring the
/// distance down by enough to pay for itself.
#[must_use]
pub fn cluster_count_score(mean_squared_distance: f64, k: usize) -> f64 {
    -mean_squared_distance * (1.0 + 0.05 * k as f64)
}

/// Bind each `(claim_id, hypothesis_index)` of one cluster to `frame_id`.
///
/// Each insert is `ON CONFLICT DO NOTHING`, and the return value is the number
/// of rows actually inserted. `conn` is the transaction that created the
/// frame.
///
/// # Errors
/// An index is not one of the frame's `hypothesis_count` hypotheses (checked
/// for every assignment before anything is written), or an insert fails. The
/// first failure is returned at once and none after it is attempted; the
/// caller must roll back.
pub async fn assign_claims_to_frame(
    conn: &mut PgConnection,
    frame_id: Uuid,
    assignments: &[(Uuid, usize)],
    hypothesis_count: usize,
) -> Result<u64> {
    if let Some((claim_id, index)) = assignments.iter().find(|(_, i)| *i >= hypothesis_count) {
        anyhow::bail!(
            "claim {claim_id} is assigned hypothesis {index} of frame {frame_id}, which has \
             {hypothesis_count}"
        );
    }
    let mut inserted_total = 0u64;
    for (claim_id, index) in assignments {
        let inserted = sqlx::query(
            "INSERT INTO claim_frames (claim_id, frame_id, hypothesis_index) \
             VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
        )
        .bind(claim_id)
        .bind(frame_id)
        .bind(i32::try_from(*index).context("hypothesis index")?)
        .execute(&mut *conn)
        .await
        .context("insert claim_frames assignment")?;
        inserted_total += inserted.rows_affected();
    }
    Ok(inserted_total)
}

#[cfg(test)]
mod tests {
    use super::{cluster_count_score, nearest_hypothesis};

    #[test]
    fn the_nearest_hypothesis_wins_and_a_tie_goes_to_the_first() {
        let hypotheses: [&[f32]; 3] = [&[1.0, 0.0], &[0.0, 1.0], &[0.0, 1.0]];
        assert_eq!(nearest_hypothesis(&[0.9, 0.1], &hypotheses), Some(0));
        assert_eq!(nearest_hypothesis(&[0.1, 0.9], &hypotheses), Some(1));
        assert_eq!(nearest_hypothesis(&[1.0, 0.0], &[]), None);
    }

    #[test]
    fn more_clusters_must_pay_for_themselves() {
        assert!(cluster_count_score(1.0, 2) > cluster_count_score(1.0, 3));
        assert!(cluster_count_score(1.0, 2) < cluster_count_score(0.5, 3));
        // Also beyond k = 20, where a `1 - 0.05 k` factor changes sign.
        assert!(cluster_count_score(1.0, 20) > cluster_count_score(1.0, 30));
    }
}
