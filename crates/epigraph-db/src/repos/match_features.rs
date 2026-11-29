//! The SQL of the cross-source matcher's pair scorer
//! (`epigraph_engine::matching::scorer::score_pair`), which ran it inline until
//! backlog c6a964f8.
//!
//! [`MatchFeatureRepository::pair_features`] runs the scorer's five focused
//! statements for one claim pair and returns the raw values
//! ([`PairFeatureRow`]). The weighting, the renormalised score and the
//! reported sentinels stay in the engine; the feature definitions (what each
//! statement computes and why) are documented on `MatchFeatures` there.
//!
//! # Pool and tenancy
//!
//! The matcher runs on the maintenance pool (`cross_source_sweep` and
//! `bridge_component` connect through `MaintenancePool`), over pairs its
//! blockers drew from the whole corpus, so the statements take the pool and no
//! `Viewer` (registered in `epigraph-db/tests/pool_read_lint.rs`). What they
//! return is a handful of similarity numbers for two ids the caller already
//! holds, never claim content.

use sqlx::{PgPool, Row};
use uuid::Uuid;

/// The raw per-pair values the scorer's five statements produce. `None`
/// means the feature did not fire (no triples, no cluster, no citation, no
/// common neighbour, no mass function, no theme), which the engine excludes
/// from its renormalised score.
#[derive(Debug, Clone, PartialEq)]
pub struct PairFeatureRow {
    /// `1 - (a.embedding <=> b.embedding)`, `0.0` when either is NULL.
    pub embed_cosine: f32,
    /// Both claims' `properties.method_id` are equal; `None` when either lacks one.
    pub method_match: Option<bool>,
    /// Whole days between the two `created_at`s.
    pub temporal_dist_days: i32,
    pub triple_overlap: Option<f32>,
    pub entity_jaccard: Option<f32>,
    pub nbhd_overlap: Option<f32>,
    pub citation_overlap: Option<f32>,
    /// `tanh` of the Adamic-Adar sum over in-force claim-to-claim edges.
    pub graph_overlap: Option<f32>,
    /// BetP of the newest unretracted mass function of `a` and of `b`.
    pub betp_a: Option<f64>,
    pub betp_b: Option<f64>,
    /// `1.0` for a shared theme, else the centroids' cosine; `None` when
    /// either claim is unthemed.
    pub theme_proximity: Option<f32>,
}

/// The pair scorer's statements. See the module doc.
pub struct MatchFeatureRepository;

impl MatchFeatureRepository {
    /// The five statements of the pair scorer for `(a, b)`, in order:
    /// embedding cosine and the scalar fields; the Jaccard features (triples,
    /// entities, `claim_clusters`, `cites` targets); Adamic-Adar over in-force
    /// claim-to-claim edges; the newest unretracted BBA's BetP per claim; and
    /// theme proximity.
    ///
    /// # Errors
    /// The first failing statement's error.
    pub async fn pair_features(
        pool: &PgPool,
        a: Uuid,
        b: Uuid,
    ) -> Result<PairFeatureRow, sqlx::Error> {
        // Embedding cosine + scalar features.
        let row1 = sqlx::query(
            r#"
            WITH a AS (SELECT embedding, properties, created_at FROM claims WHERE id = $1),
                 b AS (SELECT embedding, properties, created_at FROM claims WHERE id = $2)
            SELECT
                COALESCE(
                    (1.0 - ((SELECT embedding FROM a) <=> (SELECT embedding FROM b)))::real,
                    0.0::real
                ) AS embed_cosine,
                CASE
                    WHEN (SELECT properties->>'method_id' FROM a) IS NULL
                      OR (SELECT properties->>'method_id' FROM b) IS NULL
                        THEN NULL
                    ELSE (SELECT properties->>'method_id' FROM a)
                         = (SELECT properties->>'method_id' FROM b)
                END AS method_match,
                COALESCE(
                    ABS(EXTRACT(DAY FROM (
                        (SELECT created_at FROM a) - (SELECT created_at FROM b)
                    )))::int,
                    0
                ) AS temporal_dist_days
        "#,
        )
        .bind(a)
        .bind(b)
        .fetch_one(pool)
        .await?;

        // Jaccard features.
        let row2 = sqlx::query(
            r#"
            WITH
                -- Subject-predicate pairs per claim
                ta_sp AS (
                    SELECT subject_id, predicate FROM triples WHERE claim_id = $1
                ),
                tb_sp AS (
                    SELECT subject_id, predicate FROM triples WHERE claim_id = $2
                ),
                -- Entity sets (subject ∪ object) per claim
                ta_ent AS (
                    SELECT subject_id AS e FROM triples WHERE claim_id = $1
                    UNION
                    SELECT object_id  AS e FROM triples WHERE claim_id = $1 AND object_id IS NOT NULL
                ),
                tb_ent AS (
                    SELECT subject_id AS e FROM triples WHERE claim_id = $2
                    UNION
                    SELECT object_id  AS e FROM triples WHERE claim_id = $2 AND object_id IS NOT NULL
                ),
                -- Cluster IDs per claim (at most 1 row each)
                cca AS (SELECT cluster_id FROM claim_clusters WHERE claim_id = $1),
                ccb AS (SELECT cluster_id FROM claim_clusters WHERE claim_id = $2),
                -- Citation targets per claim. Deliberately NOT filtered on
                -- `valid_to`: `cites` is bibliographic, and nothing in the codebase
                -- retracts a citation. Filtering here would be inert today and would
                -- wrongly couple bibliographic overlap to evidential retraction if a
                -- retraction path for `cites` is ever added.
                cita AS (
                    SELECT target_id FROM edges
                    WHERE source_id = $1 AND relationship = 'cites'
                ),
                citb AS (
                    SELECT target_id FROM edges
                    WHERE source_id = $2 AND relationship = 'cites'
                )
            SELECT
                -- triple_overlap: Jaccard(ta_sp, tb_sp)
                (
                    (SELECT COUNT(*)::real FROM (SELECT * FROM ta_sp INTERSECT SELECT * FROM tb_sp) i)
                    / NULLIF(
                        (SELECT COUNT(*)::real FROM (SELECT * FROM ta_sp UNION SELECT * FROM tb_sp) u),
                        0
                    )
                )::real AS triple_overlap,
                -- entity_jaccard: Jaccard(ta_ent, tb_ent)
                (
                    (SELECT COUNT(*)::real FROM (SELECT * FROM ta_ent INTERSECT SELECT * FROM tb_ent) i)
                    / NULLIF(
                        (SELECT COUNT(*)::real FROM (SELECT * FROM ta_ent UNION SELECT * FROM tb_ent) u),
                        0
                    )
                )::real AS entity_jaccard,
                -- nbhd_overlap: Jaccard(cca.cluster_id, ccb.cluster_id)
                (
                    (SELECT COUNT(*)::real FROM (SELECT * FROM cca INTERSECT SELECT * FROM ccb) i)
                    / NULLIF(
                        (SELECT COUNT(*)::real FROM (SELECT * FROM cca UNION SELECT * FROM ccb) u),
                        0
                    )
                )::real AS nbhd_overlap,
                -- citation_overlap: Jaccard(cita.target_id, citb.target_id)
                (
                    (SELECT COUNT(*)::real FROM (SELECT * FROM cita INTERSECT SELECT * FROM citb) i)
                    / NULLIF(
                        (SELECT COUNT(*)::real FROM (SELECT * FROM cita UNION SELECT * FROM citb) u),
                        0
                    )
                )::real AS citation_overlap
        "#,
        )
        .bind(a)
        .bind(b)
        .fetch_one(pool)
        .await?;

        // Adamic-Adar on claim<->claim edges (any relationship). Common
        // neighbours of (a, b) weighted by 1/ln(degree), tanh-normalised.
        let row3 = sqlx::query(
            r#"
            -- Every leg filters retracted edges. Without this the matcher has a
            -- feedback loop: retiring a promoted match retracts its edge, but the
            -- retracted edge still counts as a shared neighbour, so `graph_overlap`
            -- stays inflated for the pair that was just retired and can push it back
            -- above threshold to be re-proposed. The retirement would silently undo
            -- itself on the next sweep.
            WITH na AS (
                SELECT target_id AS nbr FROM edges
                    WHERE source_id = $1 AND source_type = 'claim' AND target_type = 'claim'
                      AND (valid_to IS NULL OR valid_to > now())
                UNION
                SELECT source_id FROM edges
                    WHERE target_id = $1 AND source_type = 'claim' AND target_type = 'claim'
                      AND (valid_to IS NULL OR valid_to > now())
            ),
            nb AS (
                SELECT target_id AS nbr FROM edges
                    WHERE source_id = $2 AND source_type = 'claim' AND target_type = 'claim'
                      AND (valid_to IS NULL OR valid_to > now())
                UNION
                SELECT source_id FROM edges
                    WHERE target_id = $2 AND source_type = 'claim' AND target_type = 'claim'
                      AND (valid_to IS NULL OR valid_to > now())
            ),
            common AS (
                SELECT na.nbr FROM na JOIN nb USING (nbr)
                WHERE na.nbr <> $1 AND na.nbr <> $2
            ),
            deg AS (
                SELECT c.nbr, (
                    SELECT COUNT(*) FROM edges
                    WHERE (source_id = c.nbr OR target_id = c.nbr)
                      AND source_type = 'claim' AND target_type = 'claim'
                      AND (valid_to IS NULL OR valid_to > now())
                ) AS d FROM common c
            )
            SELECT
                TANH(SUM(1.0 / GREATEST(LN(d::float8), 0.5)))::real AS graph_overlap
            FROM deg
        "#,
        )
        .bind(a)
        .bind(b)
        .fetch_one(pool)
        .await?;

        // belief_alignment's inputs: BetP of the binary frame's supported
        // hypothesis, m({0}) + 0.5 * m({0,1}), from the newest unretracted
        // mass function per claim.
        let row4 = sqlx::query(
            r#"
            WITH
                ma AS (
                    SELECT masses FROM mass_functions
                    WHERE claim_id = $1 AND retracted_at IS NULL
                    ORDER BY created_at DESC
                    LIMIT 1
                ),
                mb AS (
                    SELECT masses FROM mass_functions
                    WHERE claim_id = $2 AND retracted_at IS NULL
                    ORDER BY created_at DESC
                    LIMIT 1
                )
            SELECT
                (SELECT COALESCE((masses->>'0')::float8, 0.0)
                      + 0.5 * COALESCE((masses->>'0,1')::float8, 0.0)
                 FROM ma) AS betp_a,
                (SELECT COALESCE((masses->>'0')::float8, 0.0)
                      + 0.5 * COALESCE((masses->>'0,1')::float8, 0.0)
                 FROM mb) AS betp_b
        "#,
        )
        .bind(a)
        .bind(b)
        .fetch_one(pool)
        .await?;

        // theme_proximity via claims.theme_id + claim_themes.centroid.
        let row5 = sqlx::query(
            r#"
            WITH a AS (SELECT theme_id FROM claims WHERE id = $1),
                 b AS (SELECT theme_id FROM claims WHERE id = $2)
            SELECT
                CASE
                    WHEN (SELECT theme_id FROM a) IS NULL
                      OR (SELECT theme_id FROM b) IS NULL
                        THEN NULL
                    WHEN (SELECT theme_id FROM a) = (SELECT theme_id FROM b)
                        THEN 1.0::real
                    ELSE
                        COALESCE(
                            (1.0 - (
                                (SELECT centroid FROM claim_themes
                                    WHERE id = (SELECT theme_id FROM a))
                                <=>
                                (SELECT centroid FROM claim_themes
                                    WHERE id = (SELECT theme_id FROM b))
                            ))::real,
                            0.5::real
                        )
                END AS theme_proximity
        "#,
        )
        .bind(a)
        .bind(b)
        .fetch_one(pool)
        .await?;

        Ok(PairFeatureRow {
            embed_cosine: row1.try_get("embed_cosine")?,
            method_match: row1.try_get("method_match")?,
            temporal_dist_days: row1.try_get("temporal_dist_days")?,
            triple_overlap: row2.try_get("triple_overlap")?,
            entity_jaccard: row2.try_get("entity_jaccard")?,
            nbhd_overlap: row2.try_get("nbhd_overlap")?,
            citation_overlap: row2.try_get("citation_overlap")?,
            graph_overlap: row3.try_get("graph_overlap")?,
            betp_a: row4.try_get("betp_a")?,
            betp_b: row4.try_get("betp_b")?,
            theme_proximity: row5.try_get("theme_proximity")?,
        })
    }
}
