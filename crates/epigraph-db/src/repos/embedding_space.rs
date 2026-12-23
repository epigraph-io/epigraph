//! Embedding spaces: the registry, the vectors stored per space, and the
//! embedding audits per space (backlog e54da21d; design note
//! `docs/architecture/embedding-spaces.md`).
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
//! Every other space of claims lives in `claim_embeddings`, and a reader
//! reaches it through a [`StoredSpace`], which only the registry can produce. A
//! space that holds evidence (migration 449) lives in `evidence_embeddings` and
//! has no `StoredSpace`.

use std::collections::{HashMap, HashSet};

use tracing::instrument;
use uuid::Uuid;

use super::claim::{EMBEDDABLE_POPULATION, NOT_EMBED_OPTED_OUT_PLAN_CLAIM};
use super::claim_embedding::RegisteredSpace;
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
    pub model: String,
    pub dimension: i32,
    /// Set for a local model's space, and only for one.
    pub weights_hash: Option<String>,
    pub retired: bool,
    /// What the vectors are computed from: `claims` or `evidence` (migration
    /// 449).
    pub holds: String,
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

    /// Whether the space's vectors are computed from claims. Anything else is
    /// not a claim space, including a kind this build does not know.
    #[must_use]
    pub fn holds_claims(&self) -> bool {
        self.holds == "claims"
    }
}

/// A live space of claims whose vectors are rows of `claim_embeddings`.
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
    model: String,
    dimension: u32,
    weights_hash: Option<String>,
}

impl StoredSpace {
    /// `None` for a retired space, for the two column spaces, and for a space
    /// that does not hold claims.
    #[must_use]
    pub fn from_row(row: &EmbeddingSpaceRow) -> Option<Self> {
        if row.retired || row.column().is_some() || !row.holds_claims() {
            return None;
        }
        Some(Self {
            id: row.id,
            name: row.name.clone(),
            model: row.model.clone(),
            dimension: u32::try_from(row.dimension).ok()?,
            weights_hash: row.weights_hash.clone(),
        })
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The model whose vectors the space holds.
    #[must_use]
    pub fn model(&self) -> &str {
        &self.model
    }

    /// The weights a local model must run; `None` for an API model.
    #[must_use]
    pub fn weights_hash(&self) -> Option<&str> {
        self.weights_hash.as_deref()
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

/// The embedding audits of one space, over the whole corpus.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct EmbeddingSpaceAudit {
    pub space: String,
    pub dimension: i32,
    /// Where the space's vectors live: `claims.embedding`,
    /// `claims.embedding_3072`, `claim_embeddings` or `evidence_embeddings`.
    pub store: String,
    /// Current, embeddable claims with no vector in the space. `None` for a
    /// retired space, which accepts no vector and so is owed none, and for a
    /// space that holds evidence.
    pub live_missing: Option<i64>,
    /// Non-current claims that still carry a vector in the space.
    pub stale_present: i64,
    /// Sealed claims that still carry a vector in the space. Must be zero.
    pub sealed_with_embedding: i64,
    /// Evidence rows whose own content is sealed and that still carry a vector
    /// in the space. Must be zero. Read from the evidence column of a column
    /// space and from `evidence_embeddings` for any other.
    pub sealed_evidence_with_embedding: i64,
}

/// An unseal's restoration is in flight for the claim: CLAUDE.md, "Auditing
/// the gap". The job writes `claims.embedding`, so only that space's audit
/// excuses it.
const NO_RESTORATION_IN_FLIGHT: &str = "NOT EXISTS ( \
     SELECT 1 FROM jobs j \
      WHERE j.job_type = 'embedding_generation' \
        AND j.state IN ('pending','running') \
        AND j.created_at > now() - interval '24 hours' \
        AND j.payload #>> '{EmbeddingGeneration,claim_id}' = claims.id::text)";

/// Reads of `embedding_spaces` and per-space facts about claims.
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
            "SELECT id, name, provider, model, dimension, weights_hash, retired_at, holds \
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

    /// Every registered space, retired ones included, by name.
    ///
    /// # Errors
    /// Returns [`DbError::QueryFailed`] if the query fails.
    pub async fn list<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
    ) -> Result<Vec<EmbeddingSpaceRow>, DbError> {
        Ok(sqlx::query_as(
            "SELECT id, name, model, dimension, weights_hash, \
                    retired_at IS NOT NULL AS retired, holds \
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

    /// [`EmbeddingSpaceAudit`] for every registered space, by name.
    ///
    /// The default space's three numbers are CLAUDE.md's "Auditing the gap"
    /// restricted to `claims.embedding`; `embed_backfill`'s population is the
    /// same. A column space also counts rows its space id has in
    /// `claim_embeddings` as stale or sealed, so a copy of the column cannot
    /// hide there; it does not count them as filling the gap, because readers
    /// of that space read the column.
    ///
    /// `live_missing` for a space other than the default counts EVERY
    /// embeddable claim: which groups are configured for which space is not
    /// recorded anywhere yet. A space that holds evidence is owed no claim
    /// vector; it is still reported, because a sealed vector in it must be.
    ///
    /// # Errors
    /// Returns [`DbError::QueryFailed`] if a query fails.
    pub async fn audit(
        conn: &mut sqlx::PgConnection,
        viewer: &crate::visibility::Viewer,
    ) -> Result<Vec<EmbeddingSpaceAudit>, DbError> {
        debug_assert!(
            viewer.is_bypass(),
            "the embedding audits are corpus-wide; a Scoped viewer would report other \
             tenants' gaps and sealed vectors as zero"
        );
        let mut audits = Vec::new();
        for space in Self::list(&mut *conn).await? {
            let row = format!(
                "EXISTS (SELECT 1 FROM claim_embeddings sv \
                          WHERE sv.claim_id = claims.id AND sv.space_id = '{}'::uuid)",
                space.id
            );
            let (store, missing, present) = match space.column() {
                Some(column) => (
                    format!("claims.{column}"),
                    format!("{column} IS NULL"),
                    format!("({column} IS NOT NULL OR {row})"),
                ),
                None => (
                    if space.holds_claims() {
                        "claim_embeddings".to_string()
                    } else {
                        "evidence_embeddings".to_string()
                    },
                    format!("NOT {row}"),
                    row.clone(),
                ),
            };
            let in_flight = if space.name == DEFAULT_EMBEDDING_SPACE {
                NO_RESTORATION_IN_FLIGHT
            } else {
                "true"
            };
            let (live_missing, stale_present, sealed_with_embedding): (i64, i64, i64) =
                sqlx::query_as(&format!(
                    r#"
                    -- VISIBILITY-EXEMPT: a corpus-wide audit on a maintenance
                    -- connection (debug_assert above). It returns counts only.
                    SELECT COUNT(*) FILTER (WHERE is_current AND {missing}
                               AND {EMBEDDABLE_POPULATION}
                               AND {NOT_EMBED_OPTED_OUT_PLAN_CLAIM}
                               AND {in_flight}),
                           COUNT(*) FILTER (WHERE NOT is_current AND {present}),
                           COUNT(*) FILTER (WHERE {present}
                               AND EXISTS (SELECT 1 FROM claim_encryption ce
                                            WHERE ce.claim_id = claims.id))
                      FROM claims
                    "#
                ))
                .fetch_one(&mut *conn)
                .await?;
            // Keyed on the row's own ciphertext, not its claim's: a sealed claim
            // can keep another group's plaintext evidence.
            let sealed_evidence_with_embedding = match space.column() {
                None => {
                    sqlx::query_scalar(
                        "SELECT COUNT(*) FROM evidence_embeddings v \
                          WHERE v.space_id = $1 \
                            AND EXISTS (SELECT 1 FROM evidence_encryption ee \
                                         WHERE ee.evidence_id = v.evidence_id)",
                    )
                    .bind(space.id)
                    .fetch_one(&mut *conn)
                    .await?
                }
                Some(column) => {
                    sqlx::query_scalar(&format!(
                        "SELECT COUNT(*) FROM evidence e \
                          WHERE e.{column} IS NOT NULL \
                            AND EXISTS (SELECT 1 FROM evidence_encryption ee \
                                         WHERE ee.evidence_id = e.id)"
                    ))
                    .fetch_one(&mut *conn)
                    .await?
                }
            };
            let owed = !space.retired && space.holds_claims();
            audits.push(EmbeddingSpaceAudit {
                space: space.name,
                dimension: space.dimension,
                store,
                live_missing: owed.then_some(live_missing),
                stale_present,
                sealed_with_embedding,
                sealed_evidence_with_embedding,
            });
        }
        Ok(audits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: &str, retired: bool) -> EmbeddingSpaceRow {
        EmbeddingSpaceRow {
            id: Uuid::nil(),
            name: name.into(),
            model: "test-model".into(),
            dimension: 8,
            weights_hash: Some("sha256:00".into()),
            retired,
            holds: "claims".into(),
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

    /// An evidence space's vectors are not in `claim_embeddings`: a claim read
    /// of one would answer from an empty store.
    #[test]
    fn an_evidence_space_is_not_a_stored_claim_space() {
        let mut image = row("image-8", false);
        assert!(StoredSpace::from_row(&image).is_some());
        image.holds = "evidence".into();
        assert_eq!(StoredSpace::from_row(&image), None);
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
