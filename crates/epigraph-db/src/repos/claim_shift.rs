//! The viewer-scoped read behind `recall`'s temporal-succession re-rank: which
//! claims of a page are the SOURCE end of an in-force `shifted_to` edge whose
//! target is also on that page.
//!
//! `A shifted_to B` says B's value replaced A's (migration 358 holds the pair
//! unique and anti-symmetric). It moves no belief; what it licenses is a
//! retrieval preference, the successor first. The read takes the page's ids
//! and answers only pairs with BOTH ends among them, so it can never introduce
//! a claim the page did not already hold, and it is one batched query over the
//! ids retrieval returned, never a join inside the ranked SQL.
//!
//! # Visibility
//!
//! The edge and both endpoints each carry their own viewer predicate, so a
//! pair is returned only when the viewer may read the edge itself, not merely
//! its two endpoints: a re-rank caused by a hidden edge would disclose that
//! the edge exists. The successor must be current, so a retired successor
//! never moves a current claim below it.

use crate::errors::DbError;
use crate::repos::claim::ClaimRepository;
use uuid::Uuid;

/// One in-force `shifted_to` edge between two claims of a page, as
/// [`ClaimRepository::shifted_pairs_among`] returns it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::FromRow)]
pub struct ShiftedPair {
    /// The claim whose value was replaced (the edge's source).
    pub source_id: Uuid,
    /// The claim whose value replaced it (the edge's target), current.
    pub target_id: Uuid,
}

impl ClaimRepository {
    /// The in-force claim/claim `shifted_to` edges whose source AND target are
    /// both in `ids` and whose target is current, ordered by
    /// `(source_id, target_id)`, each pair once.
    ///
    /// Visibility: see the module documentation. The edge, its source and its
    /// target each carry the viewer predicate.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    pub async fn shifted_pairs_among(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
        ids: &[Uuid],
    ) -> Result<Vec<ShiftedPair>, DbError> {
        if ids.len() < 2 {
            return Ok(Vec::new());
        }
        let sql = viewer.splice(
            r#"
            SELECT DISTINCT e.source_id, e.target_id
            FROM edges e
            JOIN claims s ON s.id = e.source_id
            JOIN claims t ON t.id = e.target_id
            WHERE e.source_id = ANY($1::uuid[])
              AND e.target_id = ANY($1::uuid[])
              AND e.source_id <> e.target_id
              AND e.source_type = 'claim'
              AND e.target_type = 'claim'
              AND e.relationship = 'shifted_to'
              AND (e.valid_to IS NULL OR e.valid_to > now())
              AND COALESCE(t.is_current, true)
              /* {EDGE_VISIBILITY:e} */
              /* {VISIBILITY:s} */
              /* {VISIBILITY:t} */
            ORDER BY e.source_id, e.target_id
            "#,
            2,
        );
        let mut q = sqlx::query_as::<_, ShiftedPair>(&sql).bind(ids);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(&mut *conn).await?)
    }
}
