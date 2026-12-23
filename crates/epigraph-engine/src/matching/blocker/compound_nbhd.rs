//! Co-cluster blocker — claims in the same `claim_clusters.cluster_id`.

use super::{canonical, Blocker, CandidatePair};
use async_trait::async_trait;
use epigraph_db::repos::match_blocker::MatchBlockerRepository;
use epigraph_db::MaintenanceSession;
use uuid::Uuid;

pub struct CompoundNbhdBlocker {
    pub per_cluster_cap: usize,
}

impl CompoundNbhdBlocker {
    pub fn new(per_cluster_cap: usize) -> Self {
        Self { per_cluster_cap }
    }
}

#[async_trait]
impl Blocker for CompoundNbhdBlocker {
    async fn candidates(
        &self,
        session: &mut MaintenanceSession<'_>,
        seeds: &[Uuid],
    ) -> Result<Vec<CandidatePair>, sqlx::Error> {
        let mut out = Vec::new();
        for &seed in seeds {
            let (conn, viewer) = session.split();
            let nbrs = MatchBlockerRepository::cluster_mates(
                conn,
                viewer,
                seed,
                self.per_cluster_cap as i64,
            )
            .await?;
            for n in nbrs {
                if let Some(p) = canonical(seed, n) {
                    out.push(p);
                }
            }
        }
        out.sort_unstable();
        out.dedup();
        Ok(out)
    }
}
