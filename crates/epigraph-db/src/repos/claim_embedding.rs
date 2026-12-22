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

/// Writes and maintenance reads of `claim_embeddings`.
pub struct ClaimVectorRepository;

impl ClaimVectorRepository {
    /// Current, embeddable claims with no vector in `space`, oldest first, as
    /// (id, content): the per-space form of
    /// [`ClaimRepository::find_claims_needing_embeddings`](super::claim::ClaimRepository::find_claims_needing_embeddings),
    /// over the same population.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn find_claims_missing<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        space: Uuid,
        limit: i64,
    ) -> Result<Vec<(Uuid, String)>, DbError> {
        debug_assert!(
            viewer.is_bypass(),
            "find_claims_missing is a maintenance enumerator; a Scoped viewer here would \
             silently leave other tenants unembedded"
        );
        Ok(sqlx::query_as(&format!(
            "-- VISIBILITY-EXEMPT: the per-space embedding backfill must see every\n\
             -- unembedded row, as `find_claims_needing_embeddings` does. It runs under\n\
             -- SystemReason::EmbeddingBackfill on a maintenance connection.\n\
             SELECT id, content FROM claims \
              WHERE NOT EXISTS (SELECT 1 FROM claim_embeddings v \
                                 WHERE v.claim_id = claims.id AND v.space_id = $1) \
                AND {EMBEDDABLE_POPULATION} \
                AND {NOT_EMBED_OPTED_OUT_PLAN_CLAIM} \
              ORDER BY created_at \
              LIMIT $2"
        ))
        .bind(space)
        .bind(limit)
        .fetch_all(executor)
        .await?)
    }

    /// Store `vector` (a pgvector literal) for `claim` in `space`, unless the
    /// claim already has one there. `true` when this call stored it.
    ///
    /// The database holds the rules (420's row guard): the session writes the
    /// claim's group or is a maintenance session, the claim is current and not
    /// sealed, the space is not retired, and the vector has its dimension. The
    /// guard locks the claim row, so a transaction that stores vectors for
    /// several claims takes them in `claim_id` order.
    ///
    /// # Errors
    /// Returns `DbError` when the guard refuses the row or the query fails.
    #[instrument(skip(executor, vector))]
    pub async fn store_if_missing<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        claim: Uuid,
        space: Uuid,
        vector: &str,
    ) -> Result<bool, DbError> {
        let stored = sqlx::query(
            "INSERT INTO claim_embeddings (claim_id, space_id, vector) \
             VALUES ($1, $2, $3::vector) \
             ON CONFLICT (claim_id, space_id) DO NOTHING",
        )
        .bind(claim)
        .bind(space)
        .bind(vector)
        .execute(executor)
        .await?;
        Ok(stored.rows_affected() > 0)
    }
}
