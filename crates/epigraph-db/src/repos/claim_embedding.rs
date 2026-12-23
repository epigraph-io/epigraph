//! Repositories for the per-space vector store (migration 420):
//! `embedding_spaces`, the registry, and `claim_embeddings`, one vector per
//! (claim, space). Design: `docs/architecture/embedding-spaces.md`.

use super::claim::{EMBEDDABLE_POPULATION, NOT_EMBED_OPTED_OUT_PLAN_CLAIM};
use crate::errors::DbError;
use chrono::{DateTime, Utc};
use sqlx::FromRow;
use tracing::instrument;
use uuid::Uuid;

/// One registered embedding space: a provider's model at one dimension.
#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct RegisteredSpace {
    pub id: Uuid,
    pub name: String,
    /// `openai`, `jina` or `local`.
    pub provider: String,
    pub model: String,
    pub dimension: i32,
    /// Set for a `local` space and only for one.
    pub weights_hash: Option<String>,
    pub retired_at: Option<DateTime<Utc>>,
}

/// Reads of the `embedding_spaces` registry. A space is registered on the
/// maintenance role, never by the application.
pub struct EmbeddingSpaceRepository;

impl EmbeddingSpaceRepository {
    /// The space named `name`, retired or not, or `None`.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor))]
    pub async fn by_name<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        name: &str,
    ) -> Result<Option<RegisteredSpace>, DbError> {
        Ok(sqlx::query_as(
            "SELECT id, name, provider, model, dimension, weights_hash, retired_at \
               FROM embedding_spaces WHERE name = $1",
        )
        .bind(name)
        .fetch_optional(executor)
        .await?)
    }

    /// Whether the space `id` is registered and not retired.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor))]
    pub async fn is_live<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        id: Uuid,
    ) -> Result<bool, DbError> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM embedding_spaces WHERE id = $1 AND retired_at IS NULL)",
        )
        .bind(id)
        .fetch_one(executor)
        .await?)
    }
}

/// The leading CTE of every statement that retires claims: it deletes their
/// per-space vectors in the retiring statement. `claims` is the comparison that
/// names them, e.g. `= $1` or `= ANY($2)`.
///
/// Migration 420 refuses the COMMIT of a transaction that leaves a non-current
/// claim with a `claim_embeddings` row, so a retirement without this aborts for
/// a claim that has one. A vector another transaction commits after this
/// statement's snapshot is not seen here and is refused by that same check, so
/// run [`LOCK_CLAIM_TO_RETIRE`] first.
pub(crate) fn drop_space_vectors_cte(claims: &str) -> String {
    format!(
        "WITH dropped_space_vectors AS ( \
             DELETE FROM claim_embeddings WHERE claim_id {claims}) "
    )
}

/// Locks the claim `$1` as its retirement's `UPDATE` would, in a statement of
/// its own BEFORE it, on the same transaction. A vector insert locks the claim
/// too (420's row guard), so once this returns every such insert has ended and
/// the retiring statement's snapshot holds what it committed. A lock in the
/// retiring statement itself would not refresh that statement's snapshot.
///
/// No row means the claim is missing or not writable here; the retiring
/// statement decides what that means.
pub(crate) const LOCK_CLAIM_TO_RETIRE: &str = "\
     -- VISIBILITY-EXEMPT: WRITE path. Locks the row the next statement retires; \
     the row is not returned to a caller.\n\
     SELECT 1 FROM claims WHERE id = $1 FOR NO KEY UPDATE";

/// A claim that is owed a vector in some space, and its place in
/// [`ClaimVectorRepository::find_claims_missing`]'s order. It carries no text:
/// see [`ClaimVectorRepository::text_if_missing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromRow)]
pub struct MissingClaim {
    pub id: Uuid,
    pub created_at: DateTime<Utc>,
}

/// The unaliased `claims` row is owed a vector in the space `$1`.
fn owed_a_vector() -> String {
    format!(
        "NOT EXISTS (SELECT 1 FROM claim_embeddings v \
                      WHERE v.claim_id = claims.id AND v.space_id = $1) \
         AND {EMBEDDABLE_POPULATION} \
         AND {NOT_EMBED_OPTED_OUT_PLAN_CLAIM}"
    )
}

/// Writes and maintenance reads of `claim_embeddings`.
pub struct ClaimVectorRepository;

impl ClaimVectorRepository {
    /// Current, embeddable claims with no vector in `space`, oldest first and
    /// only those after the claim `after` in that order: the per-space form of
    /// [`ClaimRepository::find_claims_needing_embeddings`](super::claim::ClaimRepository::find_claims_needing_embeddings),
    /// over the same population.
    ///
    /// Read each claim's text with [`text_if_missing`](Self::text_if_missing)
    /// just before it is embedded: a page can take hours, and a claim can leave
    /// the population meanwhile.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn find_claims_missing<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        space: Uuid,
        after: Option<MissingClaim>,
        limit: i64,
    ) -> Result<Vec<MissingClaim>, DbError> {
        debug_assert!(
            viewer.is_bypass(),
            "find_claims_missing is a maintenance enumerator; a Scoped viewer here would \
             silently leave other tenants unembedded"
        );
        Ok(sqlx::query_as(&format!(
            "-- VISIBILITY-EXEMPT: the per-space embedding backfill must see every\n\
             -- unembedded row, as `find_claims_needing_embeddings` does. It runs under\n\
             -- SystemReason::EmbeddingBackfill on a maintenance connection.\n\
             SELECT id, created_at FROM claims \
              WHERE {} \
                AND ($3::timestamptz IS NULL OR (created_at, id) > ($3, $4::uuid)) \
              ORDER BY created_at, id \
              LIMIT $2",
            owed_a_vector()
        ))
        .bind(space)
        .bind(limit)
        .bind(after.map(|c| c.created_at))
        .bind(after.map(|c| c.id))
        .fetch_all(executor)
        .await?)
    }

    /// The text to embed `claim` in `space` from, or `None` when it is not owed
    /// a vector there: the same condition as
    /// [`find_claims_missing`](Self::find_claims_missing), as of now.
    ///
    /// Maintenance only, as that function is: under row security an opted-out
    /// workflow this session cannot see would not exclude its plan.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn text_if_missing<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        claim: Uuid,
        space: Uuid,
    ) -> Result<Option<String>, DbError> {
        debug_assert!(
            viewer.is_bypass(),
            "text_if_missing reads every workflow's opt-out; a Scoped viewer's row security \
             would hide an opted-out plan from it"
        );
        let sql = viewer.splice(
            &format!(
                "SELECT content FROM claims \
                  WHERE id = $2 AND {} /* {{VISIBILITY:claims}} */",
                owed_a_vector()
            ),
            3,
        );
        let mut q = sqlx::query_scalar(&sql).bind(space).bind(claim);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_optional(executor).await?)
    }

    /// Store `vector` (a pgvector literal) for `claim` in `space`. `true` when
    /// this call stored it; `false` when there was nothing to store: the claim
    /// already has a vector there, or left the embedded population since its
    /// text was read (retired, sealed, marked as telemetry, or made part of the
    /// plan of a workflow that opted out of embedding).
    ///
    /// The claim is locked in a statement of its own first, as in
    /// [`ClaimRepository::store_embedding_if_unsealed`](super::claim::ClaimRepository::store_embedding_if_unsealed),
    /// so the insert sees a retirement or a seal that committed while this call
    /// waited. An opt-out does not lock the claim, so one that commits after the
    /// insert began is not seen; nor is that of a workflow row security hides.
    /// A transaction that stores vectors for several claims takes them
    /// in `claim_id` order.
    ///
    /// # Errors
    /// Returns `DbError` when 420's row guard refuses the row (the session does
    /// not write the claim's group, the space is retired, the vector has
    /// another dimension), when the claim does not exist, or when a query fails.
    #[instrument(skip(conn, vector))]
    pub async fn store_if_missing<'c, A: sqlx::Acquire<'c, Database = sqlx::Postgres>>(
        conn: A,
        claim: Uuid,
        space: Uuid,
        vector: &str,
    ) -> Result<bool, DbError> {
        let mut tx = conn.begin().await?;
        sqlx::query(
            "-- VISIBILITY-EXEMPT: WRITE path. Locks the row the next statement checks; \
             the row is not returned to a caller.\n\
             SELECT 1 FROM claims WHERE id = $1 FOR UPDATE",
        )
        .bind(claim)
        .fetch_optional(&mut *tx)
        .await?;
        // Phrased as "not known to be outside the population", so a claim this
        // session cannot see still reaches the guard and its refusal, not a
        // `false`.
        let stored = sqlx::query(&format!(
            "-- VISIBILITY-EXEMPT: WRITE path. 420's row guard authorises the insert.\n\
             INSERT INTO claim_embeddings (claim_id, space_id, vector) \
             SELECT $1::uuid, $2::uuid, $3::vector \
              WHERE NOT EXISTS (SELECT 1 FROM claims \
                                 WHERE id = $1 \
                                   AND ({EMBEDDABLE_POPULATION} \
                                        AND {NOT_EMBED_OPTED_OUT_PLAN_CLAIM}) IS NOT TRUE) \
                AND NOT EXISTS (SELECT 1 FROM claim_encryption ce WHERE ce.claim_id = $1) \
             ON CONFLICT (claim_id, space_id) DO NOTHING"
        ))
        .bind(claim)
        .bind(space)
        .bind(vector)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(stored.rows_affected() > 0)
    }
}
