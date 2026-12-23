//! Co-theme blocker — claims that share a `claims.theme_id`.

use super::{canonical, Blocker, CandidatePair};
use async_trait::async_trait;
use epigraph_db::repos::match_blocker::MatchBlockerRepository;
use epigraph_db::MaintenanceSession;
use uuid::Uuid;

pub struct ThemeClusterBlocker {
    pub per_theme_cap: usize,
}

impl ThemeClusterBlocker {
    pub fn new(per_theme_cap: usize) -> Self {
        Self { per_theme_cap }
    }
}

#[async_trait]
impl Blocker for ThemeClusterBlocker {
    async fn candidates(
        &self,
        session: &mut MaintenanceSession<'_>,
        seeds: &[Uuid],
    ) -> Result<Vec<CandidatePair>, sqlx::Error> {
        let mut out = Vec::new();
        for &seed in seeds {
            let (conn, viewer) = session.split();
            let nbrs =
                MatchBlockerRepository::theme_mates(conn, viewer, seed, self.per_theme_cap as i64)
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
