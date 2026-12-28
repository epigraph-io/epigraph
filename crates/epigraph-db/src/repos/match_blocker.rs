//! The SQL of the cross-source matcher's candidate generators
//! (`epigraph_engine::matching::blocker`), which ran it inline until backlog
//! c6a964f8.
//!
//! Each function is one blocker's retrieval for one seed (or, for the shared
//! triples and the eligibility gate, for a whole id set). The engine keeps what
//! is not SQL: pair canonicalisation, the union, deduplication, the source
//! filter and the probe texts.
//!
//! # Viewer and tenancy
//!
//! Every tenanted table read here (`claims`, `claim_clusters`, `triples`) is
//! filtered by the caller's [`Viewer`] through a spliced marker, on the SEED's
//! row as well as on the neighbour's. The one production caller is the
//! corpus-wide `cross_source_sweep`, whose maintenance session hands over its
//! privileged connection and its bypass viewer together; a bypass renders no
//! predicate and binds nothing, so the sweep retrieves every row. A scoped
//! viewer retrieves only claims it may see, and a seed it may not see behaves
//! as an id that does not exist: no rows, except from
//! [`MatchBlockerRepository::nearest_to_claim`], which then has no vector to
//! rank by and returns visible claims in no particular order.

use crate::repos::claim::not_sealed_sql;
use crate::repos::match_candidate::STRUCTURAL_LEVELS;
use crate::visibility::Viewer;
use sqlx::PgConnection;
use uuid::Uuid;

/// The matcher blockers' statements. See the module doc.
pub struct MatchBlockerRepository;

impl MatchBlockerRepository {
    /// The `limit` claims nearest to `seed`'s stored embedding by cosine
    /// distance, `seed` excluded.
    ///
    /// The seed's vector is a scalar subquery, not a join: a CROSS JOIN form
    /// (`c1` x `c2` with `WHERE c1.id = $1`) keeps the planner from seeing a
    /// constant operand and it seq-scans, where the subquery lets it use the
    /// HNSW index (`idx_claims_embedding_hnsw`).
    ///
    /// A seed with no embedding gives a NULL distance to every claim, so the
    /// rows are then up to `limit` embedded claims in no particular order.
    ///
    /// # Errors
    /// The statement's error.
    pub async fn nearest_to_claim(
        conn: &mut PgConnection,
        viewer: &Viewer,
        seed: Uuid,
        limit: i64,
    ) -> Result<Vec<Uuid>, sqlx::Error> {
        let sql = viewer.splice(
            "SELECT c.id FROM claims c
             WHERE c.id <> $1
               AND c.embedding IS NOT NULL /* {VISIBILITY:c} */
             ORDER BY c.embedding <=> (SELECT s.embedding FROM claims s
                                       WHERE s.id = $1 /* {VISIBILITY:s} */)
             LIMIT $2",
            3,
        );
        let mut q = sqlx::query_scalar(&sql).bind(seed).bind(limit);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        q.fetch_all(&mut *conn).await
    }

    /// The `limit` claims nearest to the vector literal `probe` by cosine
    /// distance, `seed` excluded. Same shape as [`Self::nearest_to_claim`]: a
    /// constant operand, so the planner can use the HNSW cosine index.
    ///
    /// # Errors
    /// The statement's error, including pgvector's refusal of a `probe` whose
    /// dimension differs from the column's.
    pub async fn nearest_to_vector(
        conn: &mut PgConnection,
        viewer: &Viewer,
        seed: Uuid,
        probe: &str,
        limit: i64,
    ) -> Result<Vec<Uuid>, sqlx::Error> {
        let sql = viewer.splice(
            "SELECT c.id FROM claims c
             WHERE c.id <> $1
               AND c.embedding IS NOT NULL /* {VISIBILITY:c} */
             ORDER BY c.embedding <=> $2::vector
             LIMIT $3",
            4,
        );
        let mut q = sqlx::query_scalar(&sql).bind(seed).bind(probe).bind(limit);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        q.fetch_all(&mut *conn).await
    }

    /// Up to `limit` claims in the same `claim_clusters` cluster as `seed`.
    ///
    /// # Errors
    /// The statement's error.
    pub async fn cluster_mates(
        conn: &mut PgConnection,
        viewer: &Viewer,
        seed: Uuid,
        limit: i64,
    ) -> Result<Vec<Uuid>, sqlx::Error> {
        let sql = viewer.splice(
            "SELECT cc2.claim_id
             FROM claim_clusters cc1
             JOIN claim_clusters cc2
                  ON cc2.cluster_id = cc1.cluster_id
                 AND cc2.claim_id <> cc1.claim_id
             WHERE cc1.claim_id = $1 /* {VISIBILITY:cc1} */ /* {VISIBILITY:cc2} */
             LIMIT $2",
            3,
        );
        let mut q = sqlx::query_scalar(&sql).bind(seed).bind(limit);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        q.fetch_all(&mut *conn).await
    }

    /// Every other claim with `seed`'s `content_hash`.
    ///
    /// # Errors
    /// The statement's error.
    pub async fn content_hash_twins(
        conn: &mut PgConnection,
        viewer: &Viewer,
        seed: Uuid,
    ) -> Result<Vec<Uuid>, sqlx::Error> {
        let sql = viewer.splice(
            "SELECT c2.id
             FROM claims c1
             JOIN claims c2 ON c2.content_hash = c1.content_hash AND c2.id <> c1.id
             WHERE c1.id = $1 /* {VISIBILITY:c1} */ /* {VISIBILITY:c2} */",
            2,
        );
        let mut q = sqlx::query_scalar(&sql).bind(seed);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        q.fetch_all(&mut *conn).await
    }

    /// Up to `limit` claims with `seed`'s `theme_id`; none for an unthemed seed.
    ///
    /// # Errors
    /// The statement's error.
    pub async fn theme_mates(
        conn: &mut PgConnection,
        viewer: &Viewer,
        seed: Uuid,
        limit: i64,
    ) -> Result<Vec<Uuid>, sqlx::Error> {
        let sql = viewer.splice(
            "SELECT c2.id
             FROM claims c1
             JOIN claims c2 ON c2.theme_id = c1.theme_id AND c2.id <> c1.id
             WHERE c1.id = $1 AND c1.theme_id IS NOT NULL
               /* {VISIBILITY:c1} */ /* {VISIBILITY:c2} */
             LIMIT $2",
            3,
        );
        let mut q = sqlx::query_scalar(&sql).bind(seed).bind(limit);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        q.fetch_all(&mut *conn).await
    }

    /// `(seed, neighbour)` for every claim sharing a `(subject_id, predicate)`
    /// with a seed, in one statement for the whole seed set (backlog d69a4d24).
    ///
    /// The `LATERAL` subquery keeps each seed's neighbours `DISTINCT` and
    /// capped at `per_seed` on their own, so a seed with many neighbours cannot
    /// use up another seed's share. Pass distinct seeds: a repeated one only
    /// repeats its rows.
    ///
    /// # Errors
    /// The statement's error.
    pub async fn shared_triple_mates(
        conn: &mut PgConnection,
        viewer: &Viewer,
        seeds: &[Uuid],
        per_seed: i64,
    ) -> Result<Vec<(Uuid, Uuid)>, sqlx::Error> {
        let sql = viewer.splice(
            "SELECT s.seed, n.claim_id
             FROM unnest($1::uuid[]) AS s(seed)
             CROSS JOIN LATERAL (
                 SELECT DISTINCT t2.claim_id
                 FROM triples t1
                 JOIN triples t2
                      ON t2.subject_id = t1.subject_id
                     AND t2.predicate  = t1.predicate
                     AND t2.claim_id  <> t1.claim_id
                 WHERE t1.claim_id = s.seed /* {VISIBILITY:t1} */ /* {VISIBILITY:t2} */
                 LIMIT $2
             ) n",
            3,
        );
        let mut q = sqlx::query_as(&sql).bind(seeds).bind(per_seed);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        q.fetch_all(&mut *conn).await
    }

    /// The claims of `ids` that are eligible to match. A claim is dropped when
    ///
    /// * it waits for review or was rejected (migration 417), always;
    /// * it is sealed, always: there is no text to compare;
    /// * its `properties->>'level'` is one of [`STRUCTURAL_LEVELS`] (thesis,
    ///   section, paragraph), always; a claim with no level is kept;
    /// * or, for a non-empty `exclude_labels`, it carries one of them or a
    ///   host-provenance `properties->>'event'` marker. A claim with NULL
    ///   labels is kept.
    ///
    /// # Errors
    /// The statement's error.
    pub async fn eligible_ids(
        conn: &mut PgConnection,
        viewer: &Viewer,
        ids: &[Uuid],
        exclude_labels: &[String],
    ) -> Result<Vec<Uuid>, sqlx::Error> {
        let sql = viewer.splice(
            &format!(
                "SELECT c.id FROM claims c
             WHERE c.id = ANY($1)
               AND c.candidate_state = 'committed'
               AND {not_sealed}
               AND NOT (COALESCE(btrim(c.properties->>'level'), '') = ANY($4::text[]))
               AND (NOT $3 OR (NOT (COALESCE(c.labels, '{{}}'::text[]) && $2::text[])
                               AND (c.properties->>'event') IS NULL))
               /* {{VISIBILITY:c}} */",
                not_sealed = not_sealed_sql("c"),
            ),
            5,
        );
        let mut q = sqlx::query_scalar(&sql)
            .bind(ids)
            .bind(exclude_labels)
            .bind(!exclude_labels.is_empty())
            .bind(&STRUCTURAL_LEVELS[..]);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        q.fetch_all(&mut *conn).await
    }

    /// `(id, content, dimension of the stored embedding)` for each of `seeds`,
    /// the stance probe's input. The dimension is `None` for an unembedded
    /// claim.
    ///
    /// # Errors
    /// The statement's error.
    pub async fn probe_seeds(
        conn: &mut PgConnection,
        viewer: &Viewer,
        seeds: &[Uuid],
    ) -> Result<Vec<(Uuid, String, Option<i32>)>, sqlx::Error> {
        let sql = viewer.splice(
            "SELECT c.id, c.content, vector_dims(c.embedding) FROM claims c
             WHERE c.id = ANY($1) /* {VISIBILITY:c} */",
            2,
        );
        let mut q = sqlx::query_as(&sql).bind(seeds);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        q.fetch_all(&mut *conn).await
    }
}
