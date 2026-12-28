//! Repository for learning event operations.
//!
//! Learning events record lessons from conflict resolution,
//! including extraction adjustments for pipeline improvement.

use crate::errors::DbError;
use crate::visibility::Viewer;
use chrono::{DateTime, Utc};
use uuid::Uuid;

/// Learning event row.
#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize)]
pub struct LearningEventRow {
    pub id: Uuid,
    pub challenge_id: Uuid,
    pub conflict_claim_a: Option<Uuid>,
    pub conflict_claim_b: Option<Uuid>,
    pub resolution: String,
    pub lesson: String,
    pub extraction_adjustments: Option<serde_json::Value>,
    pub created_at: DateTime<Utc>,
}

pub struct LearningEventRepository;

impl LearningEventRepository {
    /// Insert a learning event from conflict resolution.
    #[allow(clippy::too_many_arguments)]
    pub async fn insert<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        challenge_id: Uuid,
        claim_a_id: Option<Uuid>,
        claim_b_id: Option<Uuid>,
        resolution: &str,
        lesson: &str,
        extraction_adjustments: Option<&serde_json::Value>,
    ) -> Result<Uuid, DbError> {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO learning_events \
             (id, challenge_id, conflict_claim_a, conflict_claim_b, resolution, lesson, extraction_adjustments) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(id)
        .bind(challenge_id)
        .bind(claim_a_id)
        .bind(claim_b_id)
        .bind(resolution)
        .bind(lesson)
        .bind(extraction_adjustments)
        .execute(executor)
        .await?;
        Ok(id)
    }

    /// Query learning events by challenge, claim, or text search. The first
    /// of the three that is given selects the rows; with none, the newest.
    ///
    /// `lesson` and `resolution` are free text about a challenge over two
    /// claims, and the table has no tenancy columns. Its row policy (538) and
    /// this predicate state the same rule, the policy for the session's groups,
    /// so `executor` must be stamped with `viewer`. A row is
    /// returned only when `viewer` can read its challenge, the challenged
    /// claim, and each conflict claim it names (a NULL one names nothing). It
    /// filters before the `LIMIT`, so a hidden row takes no slot.
    pub async fn list<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        challenge_id: Option<Uuid>,
        claim_id: Option<Uuid>,
        search_text: Option<&str>,
        limit: i64,
    ) -> Result<Vec<LearningEventRow>, DbError> {
        // Exactly one filter arm, over `$1`.
        let filter = if challenge_id.is_some() {
            "le.challenge_id = $1::uuid"
        } else if claim_id.is_some() {
            "(le.conflict_claim_a = $1::uuid OR le.conflict_claim_b = $1::uuid)"
        } else if search_text.is_some() {
            "(le.lesson ILIKE $1 OR le.resolution ILIKE $1)"
        } else {
            "$1::text IS NULL"
        };
        let sql = viewer.splice(
            &format!(
                "SELECT le.id, le.challenge_id, le.conflict_claim_a, le.conflict_claim_b, \
                        le.resolution, le.lesson, le.extraction_adjustments, le.created_at \
                 FROM learning_events le \
                 WHERE {filter} \
                   AND EXISTS (SELECT 1 FROM challenges ch JOIN claims c ON c.id = ch.claim_id \
                               WHERE ch.id = le.challenge_id \
                               /* {{VISIBILITY:ch}} */ /* {{VISIBILITY:c}} */) \
                   AND (le.conflict_claim_a IS NULL \
                        OR EXISTS (SELECT 1 FROM claims a WHERE a.id = le.conflict_claim_a \
                                   /* {{VISIBILITY:a}} */)) \
                   AND (le.conflict_claim_b IS NULL \
                        OR EXISTS (SELECT 1 FROM claims b WHERE b.id = le.conflict_claim_b \
                                   /* {{VISIBILITY:b}} */)) \
                 ORDER BY le.created_at DESC LIMIT $2"
            ),
            3,
        );
        let mut q = sqlx::query_as::<_, LearningEventRow>(&sql);
        q = if let Some(id) = challenge_id.or(claim_id) {
            q.bind(id)
        } else {
            q.bind(search_text.map(|text| format!("%{text}%")))
        };
        q = q.bind(limit);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        q.fetch_all(executor).await.map_err(DbError::from)
    }
}
