//! Shared-triple blocker — claims with overlapping (subject_id, predicate).

use super::{canonical, Blocker, CandidatePair};
use async_trait::async_trait;
use epigraph_db::repos::match_blocker::MatchBlockerRepository;
use epigraph_db::MaintenanceSession;
use uuid::Uuid;

pub struct SharedTripleBlocker {
    pub per_triple_cap: usize,
}

impl SharedTripleBlocker {
    pub fn new(per_triple_cap: usize) -> Self {
        Self { per_triple_cap }
    }
}

#[async_trait]
impl Blocker for SharedTripleBlocker {
    /// One statement for the whole seed set (backlog d69a4d24). It used to
    /// run one self-join per seed, and `run_pipeline` builds this blocker on
    /// every matcher run, so a sweep paid one round trip per seed even with
    /// an empty triple index.
    ///
    /// The statement keeps the per-seed semantics exactly
    /// ([`MatchBlockerRepository::shared_triple_mates`]): each seed's
    /// neighbours are capped at `per_triple_cap` on their own. A duplicated
    /// seed is collapsed before the query; it could only repeat pairs the
    /// final `dedup` removes.
    async fn candidates(
        &self,
        session: &mut MaintenanceSession<'_>,
        seeds: &[Uuid],
    ) -> Result<Vec<CandidatePair>, sqlx::Error> {
        let mut distinct: Vec<Uuid> = seeds.to_vec();
        distinct.sort_unstable();
        distinct.dedup();
        if distinct.is_empty() {
            return Ok(Vec::new());
        }
        let (conn, viewer) = session.split();
        let rows = MatchBlockerRepository::shared_triple_mates(
            conn,
            viewer,
            &distinct,
            self.per_triple_cap as i64,
        )
        .await?;
        let mut out: Vec<CandidatePair> = rows
            .into_iter()
            .filter_map(|(seed, n)| canonical(seed, n))
            .collect();
        out.sort_unstable();
        out.dedup();
        Ok(out)
    }
}
