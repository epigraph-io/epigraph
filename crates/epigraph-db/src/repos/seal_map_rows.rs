//! What a seal clears from the claim MAP: stored cluster labels, the rows that
//! place a claim in a graph cluster or neighbourhood, and the text a stored
//! Atlas map holds of it (backlog 06cdffaa).
//!
//! * `cluster_labels.label` (migration 051) is a stored label of a k-means
//!   cluster: excerpts, or a summary, of members' text
//!   (`scripts/cluster_claims.py::label_clusters`,
//!   `scripts/evidential_clustering.py`, `scripts/refine_clusters.py`). The
//!   seal replaces it with the scripts' own placeholder, `cluster-<id>`, which
//!   `scripts/label_themes_llm.py` treats as "not labelled yet". The row stays,
//!   so a label a script writes later lands as usual; the operator's one-off
//!   pass replaces such a label when its run holds a sealed claim. A label is kept only when
//!   the members it was written from are known and none is sealed ([`UNTRACED`]):
//!   `scripts/project_to_themes.py` is its one reader, and the LLM pass after a
//!   projection names a placeholder from the theme's public members.
//! * `claim_cluster_membership` (015) and `claim_neighborhood_membership` (026)
//!   hold one row per claim and graph run. The seal deletes the sealed claims'
//!   rows of every run, as it takes them out of their theme. The nightly run
//!   leaves sealed claims out (`ClusterRunRepository::louvain_claim_nodes`, and
//!   the neighbourhood pass's member read, whatever theme the claim has), and
//!   places an unsealed claim again.
//! * `graph_neighborhoods.label` (026) is a name `label_themes_llm.py
//!   --neighborhoods` writes from members' text. A neighbourhood's members are
//!   written once, with it, so the membership row is the link: the label goes
//!   back to a placeholder of the clustering job's form ([`NEIGHBORHOOD_PLACEHOLDER`])
//!   before the row is deleted. `GraphViewRepository::theme_neighborhoods`
//!   returns it numbered by position, as it does every unnamed neighbourhood.
//! * `atlas_map_levels.payload` (210) labels each claim and evidence node with
//!   its text. The seal gives the group's stored maps [`ATLAS_NO_TEXT`] there,
//!   and moves the group's `left_n` counter (452), so every run built before it
//!   (one still building included) is refused until the next nightly run. The
//!   runs stay: the nightly builds on the previous one.
//!
//! `claim_clusters` (the k-means membership) is READ here, to find the labels,
//! as `PrivatizationRepository::sealed_only_cluster_centroids_conn` reads it to
//! find the centroids.
//!
//! The seal and the operator's one-off pass
//! (`epigraph-operator privatization clear-sealed-map-rows`) run on the
//! maintenance connection as the table owner; nothing here takes a `Viewer`,
//! because which rows go depends on what is sealed and not on who asks.

use sqlx::PgConnection;
use uuid::Uuid;

use crate::errors::DbError;

/// The graph map's membership tables, whose rows for a sealed claim are
/// deleted. Named in the seal preview (`routes::privatization::SEAL_DESTROYS`).
pub const SEAL_DELETE_MAP_TABLES: &[&str] =
    &["claim_cluster_membership", "claim_neighborhood_membership"];

/// The label a neighbourhood gets when its name is cleared: one the graph
/// route re-emits by position (`^neighborhood-[0-9]+$`), the same for all.
pub const NEIGHBORHOOD_PLACEHOLDER: &str = "neighborhood-0";

/// The label of an Atlas node with no text to show, as the map builders write
/// it for a blank claim.
pub const ATLAS_NO_TEXT: &str = "(no text)";

/// The label a cluster gets when its stored one is cleared, over
/// `cluster_labels l`.
const PLACEHOLDER: &str = "'cluster-' || l.cluster_id::text";

/// Over `cluster_labels l`: a sealed claim is a member of the label's cluster.
/// ANY sealed member, not "all members sealed": a label mixes the text of
/// several. `$1` is a `uuid[]` narrowing the sealed members, or NULL for all.
const HAS_SEALED_MEMBER: &str = "\
    EXISTS (SELECT 1 FROM public.claim_clusters m \
              JOIN public.claim_encryption ce ON ce.claim_id = m.claim_id \
             WHERE m.cluster_run_id = l.cluster_run_id AND m.cluster_id = l.cluster_id \
               AND ($1::uuid[] IS NULL OR m.claim_id = ANY($1::uuid[])))";

/// Over `cluster_labels l`: a sealed claim is a member of ANY cluster of the
/// label's run. For the one-off pass: an excerpt label may quote a claim that
/// its run placed in a neighbouring cluster, and [`QUOTES_CLAIM`] needs the
/// content.
const HAS_SEALED_IN_RUN: &str = "\
    EXISTS (SELECT 1 FROM public.claim_clusters m \
              JOIN public.claim_encryption ce ON ce.claim_id = m.claim_id \
             WHERE m.cluster_run_id = l.cluster_run_id)";

/// Over `cluster_labels l`: the members the label was written from cannot be
/// told from `claim_clusters`. That table holds one row per claim, so a claim
/// leaves its cluster when a script splits it or clusters the claim in another
/// run, and every script that does so writes labels in the same pass. A label
/// is therefore traced only when no label is newer and its cluster still has
/// the `sample_count` members recorded with it. This errs towards replacing: a
/// label older than an unrelated split is replaced too.
const UNTRACED: &str = "\
    (EXISTS (SELECT 1 FROM public.cluster_labels n WHERE n.created_at > l.created_at) \
     OR (SELECT count(*) FROM public.claim_clusters m \
          WHERE m.cluster_run_id = l.cluster_run_id AND m.cluster_id = l.cluster_id) \
        < greatest(l.sample_count, 1))";

/// Over `graph_neighborhoods h`: a sealed claim of `$1` (NULL for all) is a
/// member of a neighbourhood that has a name.
const NAMED_WITH_SEALED_MEMBER: &str = "\
    h.label !~ '^neighborhood-[0-9]+$' \
    AND EXISTS (SELECT 1 FROM public.claim_neighborhood_membership m \
                  JOIN public.claim_encryption ce ON ce.claim_id = m.claim_id \
                 WHERE m.neighborhood_id = h.id \
                   AND ($1::uuid[] IS NULL OR m.claim_id = ANY($1::uuid[])))";

/// Over `cluster_labels l`: the label holds the excerpt the labelling scripts
/// take of a claim of `$1` (`substring(content for 100)`, joined by `"; "`,
/// with or without `evidential_clustering`'s `DS: ` before it), matched as a
/// whole excerpt.
/// `claim_clusters` is `UNIQUE (claim_id)`, so this is how a label of an
/// EARLIER run is found. It reads `claims.content`, so it runs before the seal
/// blanks the claim.
const QUOTES_CLAIM: &str = "\
    EXISTS (SELECT 1 FROM public.claims c \
             WHERE c.id = ANY($1::uuid[]) AND btrim(c.content) <> '' \
               AND (strpos('; ' || l.label || '; ', \
                           '; ' || substring(c.content for 100) || '; ') > 0 \
                    OR strpos('; ' || regexp_replace(l.label, '^DS: ', '') || '; ', \
                              '; ' || substring(c.content for 100) || '; ') > 0))";

/// Over `cluster_labels l`: a name `refine_clusters.py` stored for a split of
/// a run that holds a sealed claim. It is typed after reading the members of
/// the whole split, so a sealed member of any sibling cluster counts.
const REFINED: &str = "l.label LIKE 'Refined: %'";

/// Over the element `n` of a leaf document's `nodes`: it is a claim of `$1`
/// (NULL for all) that is sealed, or a sealed evidence row of one, and its
/// label is not `$3` yet.
const SEALED_NODE: &str = "\
    (n->>'label' IS DISTINCT FROM $3 \
     AND n->>'id' IN ( \
         SELECT ce.claim_id::text FROM public.claim_encryption ce \
          WHERE $1::uuid[] IS NULL OR ce.claim_id = ANY($1::uuid[]) \
         UNION ALL \
         SELECT ee.evidence_id::text FROM public.evidence_encryption ee \
           JOIN public.evidence ev ON ev.id = ee.evidence_id \
          WHERE $1::uuid[] IS NULL OR ev.claim_id = ANY($1::uuid[])))";

/// Over `atlas_map_levels l`: a leaf of a map of group `$2` (NULL for every
/// map) with a [`SEALED_NODE`].
const LEAF_WITH_SEALED_NODE: &str = "\
    ($2::uuid IS NULL OR l.owner_group_id = $2) \
    AND EXISTS (SELECT 1 FROM jsonb_array_elements( \
                    CASE WHEN jsonb_typeof(l.payload->'nodes') = 'array' \
                         THEN l.payload->'nodes' ELSE '[]'::jsonb END) n \
                 WHERE {SEALED_NODE})";

/// The map rows sealed claims have, or had until a call here cleared them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SealedMapRows {
    /// `(cluster_run_id, cluster_id)` of the labels of runs that hold a sealed
    /// claim, ordered.
    pub labels: Vec<(Uuid, i32)>,
    /// The same, for the other labels whose source members cannot be told.
    pub untraced_labels: Vec<(Uuid, i32)>,
    /// The named graph neighbourhoods with a sealed member, ordered.
    pub neighborhoods: Vec<Uuid>,
    /// `(table, rows)`, one entry per [`SEAL_DELETE_MAP_TABLES`], in its order.
    pub memberships: Vec<(&'static str, u64)>,
    /// Stored Atlas leaf documents that label a sealed node with text.
    pub atlas_levels: u64,
}

impl SealedMapRows {
    fn with_labels(mut rows: Vec<(Uuid, i32, bool)>) -> Self {
        rows.sort_unstable();
        let (sealed, untraced): (Vec<_>, Vec<_>) = rows.into_iter().partition(|r| r.2);
        let pairs = |v: Vec<(Uuid, i32, bool)>| v.into_iter().map(|r| (r.0, r.1)).collect();
        Self {
            labels: pairs(sealed),
            untraced_labels: pairs(untraced),
            ..Self::default()
        }
    }
}

/// The map rows a seal clears. See the module doc.
pub struct SealMapRowsRepository;

impl SealMapRowsRepository {
    /// Replace with the placeholder the stored labels of the clusters `sealed`
    /// belong to, any stored label that quotes one of them, any [`REFINED`]
    /// name of a run that holds a sealed claim, and any whose source members
    /// cannot be told ([`UNTRACED`]).
    ///
    /// The seal calls it after its `claim_encryption` INSERT and BEFORE it
    /// blanks `claims.content`, which [`QUOTES_CLAIM`] reads.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn clear_labels_at_seal_conn(
        conn: &mut PgConnection,
        sealed: &[Uuid],
    ) -> Result<(), DbError> {
        sqlx::query(&format!(
            "UPDATE public.cluster_labels l SET label = {PLACEHOLDER} \
              WHERE l.label <> {PLACEHOLDER} \
                AND ({HAS_SEALED_MEMBER} OR {QUOTES_CLAIM} OR {UNTRACED} \
                     OR ({REFINED} AND {HAS_SEALED_IN_RUN}))"
        ))
        .bind(sealed)
        .execute(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        Ok(())
    }

    /// Take `claims` off the graph map, in every run: their neighbourhoods'
    /// labels become placeholders, then their [`SEAL_DELETE_MAP_TABLES`] rows
    /// are deleted. `None` is every sealed claim. Returns the neighbourhoods
    /// and the row count per table.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn clear_graph_rows_conn(
        conn: &mut PgConnection,
        claims: Option<&[Uuid]>,
    ) -> Result<(Vec<Uuid>, Vec<(&'static str, u64)>), DbError> {
        let mut neighborhoods: Vec<Uuid> = sqlx::query_scalar(&format!(
            "UPDATE public.graph_neighborhoods h \
                SET label = '{NEIGHBORHOOD_PLACEHOLDER}' \
              WHERE {NAMED_WITH_SEALED_MEMBER} RETURNING h.id"
        ))
        .bind(claims)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        neighborhoods.sort_unstable();
        let mut memberships = Vec::with_capacity(SEAL_DELETE_MAP_TABLES.len());
        for &table in SEAL_DELETE_MAP_TABLES {
            let deleted = sqlx::query(&format!(
                "DELETE FROM public.{table} m USING public.claim_encryption ce \
                  WHERE ce.claim_id = m.claim_id \
                    AND ($1::uuid[] IS NULL OR m.claim_id = ANY($1::uuid[]))"
            ))
            .bind(claims)
            .execute(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;
            memberships.push((table, deleted.rows_affected()));
        }
        Ok((neighborhoods, memberships))
    }

    /// Take the text of sealed claims and of their sealed evidence out of the
    /// stored Atlas maps: `claims` sealed just now by `group`, in its maps, or
    /// with `None` every sealed claim, in every map. The maps concerned
    /// (`group`'s in any case, as one may be building) then count as having
    /// lost a row, so no run built before this commits is served. Returns the
    /// number of documents changed.
    ///
    /// The seal calls it after it wrote the evidence ciphertext rows.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn clear_atlas_text_conn(
        conn: &mut PgConnection,
        sealed: Option<(&[Uuid], Uuid)>,
    ) -> Result<u64, DbError> {
        let leaf = LEAF_WITH_SEALED_NODE.replace("{SEALED_NODE}", SEALED_NODE);
        let owners: Vec<Uuid> = sqlx::query_scalar(&format!(
            "UPDATE public.atlas_map_levels l \
                SET payload = jsonb_set(l.payload, ARRAY['nodes'], ( \
                    SELECT jsonb_agg(CASE WHEN {SEALED_NODE} \
                                          THEN jsonb_set(n, ARRAY['label'], to_jsonb($3::text)) \
                                          ELSE n END ORDER BY ord) \
                      FROM jsonb_array_elements(l.payload->'nodes') WITH ORDINALITY t(n, ord))) \
              WHERE {leaf} RETURNING l.owner_group_id"
        ))
        .bind(sealed.map(|s| s.0))
        .bind(sealed.map(|s| s.1))
        .bind(ATLAS_NO_TEXT)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        let mut maps = owners.clone();
        maps.extend(sealed.map(|s| s.1));
        // Migration 452's `epigraph_readable_set_bump`, for a departure, as
        // table DML: only its owning role may call the function.
        sqlx::query(
            "INSERT INTO public.readable_set_epochs AS e \
                    (owner_group_id, visibility, n, left_n, n_xact, left_xact) \
             SELECT g.id, CASE WHEN g.kind = 'world' THEN 'public' ELSE 'group' END, \
                    1, 1, pg_current_xact_id(), pg_current_xact_id() \
               FROM public.groups g \
              WHERE g.id = ANY($1::uuid[]) AND g.kind IN ('world', 'team', 'community') \
              ORDER BY g.id \
             ON CONFLICT (owner_group_id) DO UPDATE \
                SET n = e.n + 1, left_n = e.left_n + 1, \
                    n_xact = excluded.n_xact, left_xact = excluded.left_xact \
              WHERE e.left_xact IS DISTINCT FROM excluded.left_xact",
        )
        .bind(&maps)
        .execute(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        Ok(owners.len() as u64)
    }

    /// The map rows [`Self::clear_sealed_conn`] would clear. Reads only.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn find_sealed_conn(conn: &mut PgConnection) -> Result<SealedMapRows, DbError> {
        let labels = sqlx::query_as(&format!(
            "SELECT l.cluster_run_id, l.cluster_id, {HAS_SEALED_IN_RUN} \
               FROM public.cluster_labels l \
              WHERE l.label <> {PLACEHOLDER} AND ({HAS_SEALED_IN_RUN} OR {UNTRACED})"
        ))
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        let mut found = SealedMapRows::with_labels(labels);
        found.neighborhoods = sqlx::query_scalar(&format!(
            "SELECT h.id FROM public.graph_neighborhoods h \
              WHERE {NAMED_WITH_SEALED_MEMBER} ORDER BY h.id"
        ))
        .bind(None::<&[Uuid]>)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        for &table in SEAL_DELETE_MAP_TABLES {
            let rows: i64 = sqlx::query_scalar(&format!(
                "SELECT count(*) FROM public.{table} m \
                   JOIN public.claim_encryption ce ON ce.claim_id = m.claim_id"
            ))
            .fetch_one(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;
            found.memberships.push((table, rows.unsigned_abs()));
        }
        let leaf = LEAF_WITH_SEALED_NODE.replace("{SEALED_NODE}", SEALED_NODE);
        let levels: i64 = sqlx::query_scalar(&format!(
            "SELECT count(*) FROM public.atlas_map_levels l WHERE {leaf}"
        ))
        .bind(None::<&[Uuid]>)
        .bind(None::<Uuid>)
        .bind(ATLAS_NO_TEXT)
        .fetch_one(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        found.atlas_levels = levels.unsigned_abs();
        Ok(found)
    }

    /// Clear the map rows of EVERY sealed claim, in the caller's transaction,
    /// and return what was cleared: the one-off pass for claims sealed before
    /// the seal did this itself. It replaces every label of a run that holds a
    /// sealed claim ([`HAS_SEALED_IN_RUN`]) and every [`UNTRACED`] one.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault (`42501` on a login without the grants).
    pub async fn clear_sealed_conn(conn: &mut PgConnection) -> Result<SealedMapRows, DbError> {
        let labels = sqlx::query_as(&format!(
            "UPDATE public.cluster_labels l SET label = {PLACEHOLDER} \
              WHERE l.label <> {PLACEHOLDER} AND ({HAS_SEALED_IN_RUN} OR {UNTRACED}) \
             RETURNING l.cluster_run_id, l.cluster_id, {HAS_SEALED_IN_RUN}"
        ))
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        let mut cleared = SealedMapRows::with_labels(labels);
        (cleared.neighborhoods, cleared.memberships) =
            Self::clear_graph_rows_conn(conn, None).await?;
        cleared.atlas_levels = Self::clear_atlas_text_conn(conn, None).await?;
        Ok(cleared)
    }
}
