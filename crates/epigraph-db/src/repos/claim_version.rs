//! Read access to `claim_versions`, which is frozen history.
//!
//! No application session adds a row (migration 433: the application role
//! holds no INSERT, and a `BEFORE INSERT` trigger refuses `CVF01` should the
//! privilege come back); the rows the table holds stay readable under row
//! security. A supersession's actor is recorded by the act's `AUTHORED` edge
//! onto the successor, not here. This module therefore only reads.

use crate::errors::DbError;
use chrono::{DateTime, Utc};
use uuid::Uuid;

/// A single version snapshot of a claim.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ClaimVersionRow {
    pub id: Uuid,
    pub claim_id: Uuid,
    pub version_number: i32,
    pub content: String,
    pub truth_value: f64,
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
}

pub struct ClaimVersionRepository;

impl ClaimVersionRepository {
    /// List all versions for a claim, most recent first.
    pub async fn list_by_claim<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        claim_id: Uuid,
    ) -> Result<Vec<ClaimVersionRow>, DbError> {
        let sql = viewer.splice(
            "SELECT id, claim_id, version_number, content, truth_value, created_by, created_at \
             FROM claim_versions \
             WHERE claim_id = $1 \
             /* {VISIBILITY:claim_versions} */ \
             ORDER BY version_number DESC",
            2,
        );
        let mut q = sqlx::query_as::<_, ClaimVersionRow>(&sql).bind(claim_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows = q.fetch_all(executor).await?;
        Ok(rows)
    }
}
