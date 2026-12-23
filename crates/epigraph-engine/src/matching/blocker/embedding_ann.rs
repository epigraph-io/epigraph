//! kNN over `claims.embedding` via the existing HNSW index (migration 007).

use super::{canonical, Blocker, CandidatePair};
use async_trait::async_trait;
use epigraph_db::repos::match_blocker::MatchBlockerRepository;
use epigraph_db::MaintenanceSession;
use uuid::Uuid;

/// Top-K cosine neighbors per seed.
pub struct EmbeddingAnnBlocker {
    pub top_k: usize,
}

impl EmbeddingAnnBlocker {
    pub fn new(top_k: usize) -> Self {
        Self { top_k }
    }
}

#[async_trait]
impl Blocker for EmbeddingAnnBlocker {
    async fn candidates(
        &self,
        session: &mut MaintenanceSession<'_>,
        seeds: &[Uuid],
    ) -> Result<Vec<CandidatePair>, sqlx::Error> {
        if seeds.is_empty() {
            return Ok(Vec::new());
        }
        let mut out: Vec<CandidatePair> = Vec::new();
        for &seed in seeds {
            let (conn, viewer) = session.split();
            let neighbors =
                MatchBlockerRepository::nearest_to_claim(conn, viewer, seed, self.top_k as i64)
                    .await?;
            for nbr in neighbors {
                if let Some(p) = canonical(seed, nbr) {
                    out.push(p);
                }
            }
        }
        out.sort_unstable();
        out.dedup();
        Ok(out)
    }
}
