//! Embedding spaces: the registry and the vectors stored per space (backlog
//! e54da21d; design note `docs/architecture/embedding-spaces.md`).
//!
//! Vectors of two spaces are never comparable, so a reader names the space it
//! searches. The two spaces today's columns hold are registered beside the
//! rest (migration 420):
//!
//! * [`DEFAULT_EMBEDDING_SPACE`] is `claims.embedding`, which every online
//!   reader searches unless told otherwise. It has no [`StoredSpace`]: a
//!   reader asked for it runs the statement it always ran.
//! * [`OFFLINE_EMBEDDING_SPACE`] is `claims.embedding_3072`, which no online
//!   reader may search.
//!
//! Every other space lives in `claim_embeddings`, and a reader reaches it
//! through a [`StoredSpace`], which only the registry can produce.

use std::collections::{HashMap, HashSet};

use uuid::Uuid;

use crate::errors::DbError;

/// The space `claims.embedding` holds.
pub const DEFAULT_EMBEDDING_SPACE: &str = "openai-3-small-1536";
/// The space `claims.embedding_3072` holds. Offline only.
pub const OFFLINE_EMBEDDING_SPACE: &str = "openai-3-large-3072";

/// One registered space.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct EmbeddingSpaceRow {
    pub id: Uuid,
    pub name: String,
    pub dimension: i32,
    pub retired: bool,
}

impl EmbeddingSpaceRow {
    /// The `claims` column this space's vectors live in, when it is one of the
    /// two column spaces.
    fn column(&self) -> Option<&'static str> {
        match self.name.as_str() {
            DEFAULT_EMBEDDING_SPACE => Some("embedding"),
            OFFLINE_EMBEDDING_SPACE => Some("embedding_3072"),
            _ => None,
        }
    }
}

/// A live space whose vectors are rows of `claim_embeddings`.
///
/// Its fields are private and [`Self::from_row`] is the only constructor, so
/// the SQL it renders carries a uuid and an integer read from the registry,
/// never caller text. They are rendered as literals because pgvector can use
/// a space's partial HNSW index only when the statement repeats the index's
/// cast and `space_id` predicate exactly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSpace {
    id: Uuid,
    name: String,
    dimension: u32,
}

impl StoredSpace {
    /// `None` for a retired space and for the two column spaces.
    #[must_use]
    pub fn from_row(row: &EmbeddingSpaceRow) -> Option<Self> {
        if row.retired || row.column().is_some() {
            return None;
        }
        Some(Self {
            id: row.id,
            name: row.name.clone(),
            dimension: u32::try_from(row.dimension).ok()?,
        })
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn dimension(&self) -> u32 {
        self.dimension
    }

    /// `alias`'s vector, cast as this space's partial index casts it.
    pub(crate) fn vector_sql(&self, alias: &str) -> String {
        format!("({alias}.vector::vector({}))", self.dimension)
    }

    /// The predicate that keeps `alias` to this space's rows.
    pub(crate) fn rows_sql(&self, alias: &str) -> String {
        format!("{alias}.space_id = '{}'::uuid", self.id)
    }
}

/// Where a kNN statement over `claims c` reads its vectors: a `claims` column,
/// or one space's rows of `claim_embeddings` (alias `sv`).
#[derive(Debug, Clone, Copy)]
pub(crate) enum VectorSource<'a> {
    Column(&'static str),
    Space(&'a StoredSpace),
}

impl<'a> VectorSource<'a> {
    /// The space's rows, or `claims.embedding` for the default space (`None`).
    pub(crate) fn of(space: Option<&'a StoredSpace>) -> Self {
        space.map_or(Self::Column("embedding"), Self::Space)
    }

    /// The FROM item(s) that bring `c`, and the vector, into scope.
    pub(crate) fn relation_sql(self) -> &'static str {
        match self {
            Self::Column(_) => "claims c",
            Self::Space(_) => "claim_embeddings sv JOIN claims c ON c.id = sv.claim_id",
        }
    }

    pub(crate) fn vector_sql(self) -> String {
        match self {
            Self::Column(column) => format!("c.{column}"),
            Self::Space(space) => space.vector_sql("sv"),
        }
    }

    /// The predicate that a row has a vector here.
    pub(crate) fn present_sql(self) -> String {
        match self {
            Self::Column(column) => format!("c.{column} IS NOT NULL"),
            Self::Space(space) => space.rows_sql("sv"),
        }
    }
}

/// Reads of `embedding_spaces` and per-space facts about claims.
pub struct EmbeddingSpaceRepository;

impl EmbeddingSpaceRepository {
    /// Every registered space, retired ones included, by name.
    ///
    /// # Errors
    /// Returns [`DbError::QueryFailed`] if the query fails.
    pub async fn list<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
    ) -> Result<Vec<EmbeddingSpaceRow>, DbError> {
        Ok(sqlx::query_as(
            "SELECT id, name, dimension, retired_at IS NOT NULL AS retired \
               FROM embedding_spaces ORDER BY name",
        )
        .fetch_all(executor)
        .await?)
    }

    /// How many current members of each of `theme_ids` that `viewer` can read
    /// have a vector in `space`. A theme with none is absent from the map.
    ///
    /// # Errors
    /// Returns [`DbError::QueryFailed`] if the query fails.
    pub async fn theme_member_counts<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        space: &StoredSpace,
        theme_ids: &[Uuid],
    ) -> Result<HashMap<Uuid, i64>, DbError> {
        let sql = viewer.splice(
            &format!(
                "SELECT c.theme_id, COUNT(*)::int8 \
                   FROM claims c \
                   JOIN claim_embeddings sv ON sv.claim_id = c.id AND {rows} \
                  WHERE c.theme_id = ANY($1) AND COALESCE(c.is_current, true) \
                    /* {{VISIBILITY:c}} */ \
                  GROUP BY c.theme_id",
                rows = space.rows_sql("sv"),
            ),
            2,
        );
        let mut q = sqlx::query_as::<_, (Uuid, i64)>(&sql).bind(theme_ids);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?.into_iter().collect())
    }

    /// Those of `claim_ids` that `viewer` can read and that have a vector in
    /// `space`.
    ///
    /// # Errors
    /// Returns [`DbError::QueryFailed`] if the query fails.
    pub async fn claims_with_vector<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &crate::visibility::Viewer,
        space: &StoredSpace,
        claim_ids: &[Uuid],
    ) -> Result<HashSet<Uuid>, DbError> {
        let sql = viewer.splice(
            &format!(
                "SELECT c.id \
                   FROM claims c \
                   JOIN claim_embeddings sv ON sv.claim_id = c.id AND {rows} \
                  WHERE c.id = ANY($1) \
                    /* {{VISIBILITY:c}} */",
                rows = space.rows_sql("sv"),
            ),
            2,
        );
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql).bind(claim_ids);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?.into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: &str, retired: bool) -> EmbeddingSpaceRow {
        EmbeddingSpaceRow {
            id: Uuid::nil(),
            name: name.into(),
            dimension: 8,
            retired,
        }
    }

    /// Only a live space outside the two columns can be read from the store:
    /// a [`StoredSpace`] for the default would search the wrong table, and one
    /// for the 3072 space would give `embedding_3072`'s space an online reader.
    #[test]
    fn only_a_live_space_outside_the_columns_is_stored() {
        assert!(StoredSpace::from_row(&row("local-8", false)).is_some());
        assert_eq!(StoredSpace::from_row(&row("local-8", true)), None);
        assert_eq!(
            StoredSpace::from_row(&row(DEFAULT_EMBEDDING_SPACE, false)),
            None
        );
        assert_eq!(
            StoredSpace::from_row(&row(OFFLINE_EMBEDDING_SPACE, false)),
            None
        );
    }

    /// The fragments a space's partial HNSW index needs, on the planner: with
    /// the exact scan disabled, the kNN a reader builds from them is an index
    /// scan of that index, and the vector columns' statement is unchanged.
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_reader_of_a_space_can_use_its_partial_index(pool: sqlx::PgPool) {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO embedding_spaces (id, name, provider, model, dimension, weights_hash) \
             VALUES ($1, 'local-8', 'local', 'test-model', 8, 'sha256:00')",
        )
        .bind(id)
        .execute(&pool)
        .await
        .expect("register space");
        sqlx::query(&format!(
            "CREATE INDEX local_8_hnsw ON claim_embeddings \
             USING hnsw ((vector::vector(8)) vector_cosine_ops) WHERE space_id = '{id}'::uuid"
        ))
        .execute(&pool)
        .await
        .expect("index the space");
        let space = EmbeddingSpaceRepository::list(&pool)
            .await
            .expect("list")
            .iter()
            .find(|r| r.id == id)
            .and_then(StoredSpace::from_row)
            .expect("stored space");

        let source = VectorSource::of(Some(&space));
        let mut tx = pool.begin().await.expect("begin");
        for off in ["enable_seqscan", "enable_sort", "enable_bitmapscan"] {
            sqlx::query(&format!("SET LOCAL {off} = off"))
                .execute(&mut *tx)
                .await
                .expect("set");
        }
        let plan: Vec<String> = sqlx::query_scalar(&format!(
            "EXPLAIN SELECT c.id FROM {} WHERE {} AND c.is_current \
             ORDER BY {} <=> '[1,0,0,0,0,0,0,0]'::vector LIMIT 5",
            source.relation_sql(),
            source.present_sql(),
            source.vector_sql(),
        ))
        .fetch_all(&mut *tx)
        .await
        .expect("explain");
        let plan = plan.join("\n");
        assert!(plan.contains("local_8_hnsw"), "{plan}");

        let default = VectorSource::of(None);
        assert_eq!(default.relation_sql(), "claims c");
        assert_eq!(default.vector_sql(), "c.embedding");
        assert_eq!(default.present_sql(), "c.embedding IS NOT NULL");
    }
}
