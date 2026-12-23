//! Content-hash equality blocker — claims with identical content_hash.

use super::{canonical, Blocker, CandidatePair};
use async_trait::async_trait;
use epigraph_db::repos::match_blocker::MatchBlockerRepository;
use epigraph_db::MaintenanceSession;
use uuid::Uuid;

pub struct ContentHashBlocker;

#[async_trait]
impl Blocker for ContentHashBlocker {
    async fn candidates(
        &self,
        session: &mut MaintenanceSession<'_>,
        seeds: &[Uuid],
    ) -> Result<Vec<CandidatePair>, sqlx::Error> {
        let mut out = Vec::new();
        for &seed in seeds {
            let (conn, viewer) = session.split();
            let nbrs = MatchBlockerRepository::content_hash_twins(conn, viewer, seed).await?;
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
