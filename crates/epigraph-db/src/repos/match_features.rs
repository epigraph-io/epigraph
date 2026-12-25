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
//! # Viewer and tenancy
//!
//! Every tenanted table the five statements read (`claims`, `triples`,
//! `claim_clusters`, `edges`, `mass_functions`) is filtered by the caller's
//! [`Viewer`] through a spliced marker. The one production caller is the
//! `cross_source_sweep` CLI, which holds a `MaintenancePool` and passes its
//! maintenance session's connection and bypass viewer together, so the
//! corpus-wide sweep reads every row as before (a bypass renders no predicate
//! and binds nothing). The statements run on the connection the caller passes
//! (never a raw pool), so the viewer and the connection it was minted for
//! travel together. A scoped viewer reads only the rows
//! it may see: a feature built from rows it cannot see does not fire, exactly
//! as if those rows did not exist. `claim_themes` carries no tenancy and is
//! read unfiltered, but only for theme ids taken from claims the viewer can
//! see.

use crate::visibility::Viewer;
use sqlx::{PgConnection, Row};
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
    /// The SHA-256 (hex) of the text of each of `claims` that `viewer` can see:
    /// equal digests, unchanged text.
    ///
    /// # Errors
    /// The query's error.
    pub async fn content_digests(
        conn: &mut PgConnection,
        viewer: &Viewer,
        claims: &[Uuid],
    ) -> Result<std::collections::HashMap<Uuid, String>, sqlx::Error> {
        let sql = viewer.splice(
            "SELECT c.id, encode(sha256(convert_to(c.content, 'UTF8')), 'hex')
             FROM claims c
             WHERE c.id = ANY($1) /* {VISIBILITY:c} */",
            2,
        );
        let mut q = sqlx::query_as::<_, (Uuid, String)>(&sql).bind(claims);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(&mut *conn).await?.into_iter().collect())
    }

    /// The five statements of the pair scorer for `(a, b)`, in order:
    /// embedding cosine and the scalar fields; the Jaccard features (triples,
    /// entities, `claim_clusters`, `cites` targets); Adamic-Adar over in-force
    /// claim-to-claim edges; the newest unretracted BBA's BetP per claim; and
    /// theme proximity. Each statement splices `viewer` at bind `$3`; see the
    /// module doc.
    ///
    /// # Errors
    /// The first failing statement's error.
    pub async fn pair_features(
        conn: &mut PgConnection,
        viewer: &Viewer,
        a: Uuid,
        b: Uuid,
    ) -> Result<PairFeatureRow, sqlx::Error> {
        // Every statement binds `(a, b)` and then the viewer's group array at
        // `$3`, which a bypass viewer does not emit and must not bind. All five
        // run on the caller's connection, the one its viewer was minted for
        // (a raw pool would admit public rows only under row security,
        // whatever the viewer says).
        macro_rules! run {
            ($sql:expr $(,)?) => {{
                let sql = viewer.splice($sql, 3);
                let mut q = sqlx::query(&sql).bind(a).bind(b);
                if let Some(g) = viewer.group_bind() {
                    q = q.bind(g);
                }
                q.fetch_one(&mut *conn).await
            }};
        }

        // Embedding cosine + scalar features.
        let row1 = run!(
            r#"
            WITH a AS (SELECT c.embedding, c.properties, c.created_at FROM claims c
                       WHERE c.id = $1 /* {VISIBILITY:c} */),
                 b AS (SELECT c.embedding, c.properties, c.created_at FROM claims c
                       WHERE c.id = $2 /* {VISIBILITY:c} */)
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
        "#
        )?;

        // Jaccard features.
        let row2 = run!(
            r#"
            WITH
                -- Subject-predicate pairs per claim
                ta_sp AS (
                    SELECT t.subject_id, t.predicate FROM triples t
                    WHERE t.claim_id = $1 /* {VISIBILITY:t} */
                ),
                tb_sp AS (
                    SELECT t.subject_id, t.predicate FROM triples t
                    WHERE t.claim_id = $2 /* {VISIBILITY:t} */
                ),
                -- Entity sets (subject ∪ object) per claim
                ta_ent AS (
                    SELECT t.subject_id AS e FROM triples t
                    WHERE t.claim_id = $1 /* {VISIBILITY:t} */
                    UNION
                    SELECT t.object_id  AS e FROM triples t
                    WHERE t.claim_id = $1 AND t.object_id IS NOT NULL /* {VISIBILITY:t} */
                ),
                tb_ent AS (
                    SELECT t.subject_id AS e FROM triples t
                    WHERE t.claim_id = $2 /* {VISIBILITY:t} */
                    UNION
                    SELECT t.object_id  AS e FROM triples t
                    WHERE t.claim_id = $2 AND t.object_id IS NOT NULL /* {VISIBILITY:t} */
                ),
                -- Cluster IDs per claim (at most 1 row each)
                cca AS (SELECT cc.cluster_id FROM claim_clusters cc
                        WHERE cc.claim_id = $1 /* {VISIBILITY:cc} */),
                ccb AS (SELECT cc.cluster_id FROM claim_clusters cc
                        WHERE cc.claim_id = $2 /* {VISIBILITY:cc} */),
                -- Citation targets per claim. Deliberately NOT filtered on
                -- `valid_to`: `cites` is bibliographic, and nothing in the codebase
                -- retracts a citation. Filtering here would be inert today and would
                -- wrongly couple bibliographic overlap to evidential retraction if a
                -- retraction path for `cites` is ever added.
                cita AS (
                    SELECT e.target_id FROM edges e
                    WHERE e.source_id = $1 AND e.relationship = 'cites'
                      /* {EDGE_VISIBILITY:e} */
                ),
                citb AS (
                    SELECT e.target_id FROM edges e
                    WHERE e.source_id = $2 AND e.relationship = 'cites'
                      /* {EDGE_VISIBILITY:e} */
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
        )?;

        // Adamic-Adar on claim<->claim edges (any relationship). Common
        // neighbours of (a, b) weighted by 1/ln(degree), tanh-normalised.
        let row3 = run!(
            r#"
            -- Every leg filters retracted edges. Without this the matcher has a
            -- feedback loop: retiring a promoted match retracts its edge, but the
            -- retracted edge still counts as a shared neighbour, so `graph_overlap`
            -- stays inflated for the pair that was just retired and can push it back
            -- above threshold to be re-proposed. The retirement would silently undo
            -- itself on the next sweep.
            WITH na AS (
                SELECT e.target_id AS nbr FROM edges e
                    WHERE e.source_id = $1 AND e.source_type = 'claim' AND e.target_type = 'claim'
                      AND (e.valid_to IS NULL OR e.valid_to > now()) /* {EDGE_VISIBILITY:e} */
                UNION
                SELECT e.source_id FROM edges e
                    WHERE e.target_id = $1 AND e.source_type = 'claim' AND e.target_type = 'claim'
                      AND (e.valid_to IS NULL OR e.valid_to > now()) /* {EDGE_VISIBILITY:e} */
            ),
            nb AS (
                SELECT e.target_id AS nbr FROM edges e
                    WHERE e.source_id = $2 AND e.source_type = 'claim' AND e.target_type = 'claim'
                      AND (e.valid_to IS NULL OR e.valid_to > now()) /* {EDGE_VISIBILITY:e} */
                UNION
                SELECT e.source_id FROM edges e
                    WHERE e.target_id = $2 AND e.source_type = 'claim' AND e.target_type = 'claim'
                      AND (e.valid_to IS NULL OR e.valid_to > now()) /* {EDGE_VISIBILITY:e} */
            ),
            common AS (
                SELECT na.nbr FROM na JOIN nb USING (nbr)
                WHERE na.nbr <> $1 AND na.nbr <> $2
            ),
            deg AS (
                SELECT c.nbr, (
                    SELECT COUNT(*) FROM edges e
                    WHERE (e.source_id = c.nbr OR e.target_id = c.nbr)
                      AND e.source_type = 'claim' AND e.target_type = 'claim'
                      AND (e.valid_to IS NULL OR e.valid_to > now()) /* {EDGE_VISIBILITY:e} */
                ) AS d FROM common c
            )
            SELECT
                TANH(SUM(1.0 / GREATEST(LN(d::float8), 0.5)))::real AS graph_overlap
            FROM deg
        "#
        )?;

        // belief_alignment's inputs: BetP of the binary frame's supported
        // hypothesis, m({0}) + 0.5 * m({0,1}), from the newest unretracted
        // mass function per claim.
        let row4 = run!(
            r#"
            WITH
                ma AS (
                    SELECT mf.masses FROM mass_functions mf
                    WHERE mf.claim_id = $1 AND mf.retracted_at IS NULL /* {VISIBILITY:mf} */
                    ORDER BY mf.created_at DESC
                    LIMIT 1
                ),
                mb AS (
                    SELECT mf.masses FROM mass_functions mf
                    WHERE mf.claim_id = $2 AND mf.retracted_at IS NULL /* {VISIBILITY:mf} */
                    ORDER BY mf.created_at DESC
                    LIMIT 1
                )
            SELECT
                (SELECT COALESCE((masses->>'0')::float8, 0.0)
                      + 0.5 * COALESCE((masses->>'0,1')::float8, 0.0)
                 FROM ma) AS betp_a,
                (SELECT COALESCE((masses->>'0')::float8, 0.0)
                      + 0.5 * COALESCE((masses->>'0,1')::float8, 0.0)
                 FROM mb) AS betp_b
        "#
        )?;

        // theme_proximity via claims.theme_id + claim_themes.centroid.
        let row5 = run!(
            r#"
            WITH a AS (SELECT c.theme_id FROM claims c WHERE c.id = $1 /* {VISIBILITY:c} */),
                 b AS (SELECT c.theme_id FROM claims c WHERE c.id = $2 /* {VISIBILITY:c} */)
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
        "#
        )?;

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
