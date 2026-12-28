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
//!   back with it.
//!
//! `tests/dekg_create_frames_assign.rs` pins the write on a fresh database,
//! `tests/dekg_migrate_verbs.rs` the whole command.

use anyhow::{Context, Result};
use sqlx::PgConnection;
use std::collections::HashSet;
use uuid::Uuid;

/// The claims of `claim_ids` that a frame may quote and bind (public,
/// current and committed), locked until the caller's transaction ends.
///
/// `FOR SHARE` conflicts with any update of the claim. Without it a claim
/// restricted between this read and the commit would keep a public binding:
/// the restriction carries over to the bindings it can see, and an uncommitted
/// one is not among them. The rows are locked in id order, as the writes that
/// restrict, share or publish a batch of claims do, so two of them wait for
/// each other instead of deadlocking.
///
/// # Errors
/// The read fails.
pub async fn lock_qualifying_claims(
    conn: &mut PgConnection,
    claim_ids: &[Uuid],
) -> Result<HashSet<Uuid>> {
    let locked: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM claims \
          WHERE id = ANY($1) AND is_current AND visibility = 'public' \
            AND candidate_state = 'committed' \
          ORDER BY id FOR SHARE",
    )
    .bind(claim_ids)
    .fetch_all(&mut *conn)
    .await
    .context("lock the cluster's claims")?;
    Ok(locked.into_iter().collect())
}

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
/// One statement, `ON CONFLICT DO NOTHING`; the return value is the number of
/// rows actually inserted. `conn` is the transaction that created the frame
/// and locked the claims, so what is written here does not wait on a round
/// trip per claim while other writers wait on the claims.
///
/// # Errors
/// An index is not one of the frame's `hypothesis_count` hypotheses, or the
/// insert fails. Nothing is written then.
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
    let claim_ids: Vec<Uuid> = assignments.iter().map(|(id, _)| *id).collect();
    let indexes = assignments
        .iter()
        .map(|(_, index)| i32::try_from(*index))
        .collect::<Result<Vec<i32>, _>>()
        .context("hypothesis index")?;
    let inserted = sqlx::query(
        "INSERT INTO claim_frames (claim_id, frame_id, hypothesis_index) \
         SELECT a.claim_id, $2, a.hypothesis_index \
           FROM unnest($1::uuid[], $3::int[]) AS a(claim_id, hypothesis_index) \
         ON CONFLICT DO NOTHING",
    )
    .bind(&claim_ids)
    .bind(frame_id)
    .bind(&indexes)
    .execute(&mut *conn)
    .await
    .context("insert claim_frames assignment")?;
    Ok(inserted.rows_affected())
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
