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
//!   the neighbourhood pass's member read, whatever theme the claim has), looks
//!   again as it writes (`cluster_run::sealed_among_locked_conn`), and places an
//!   unsealed claim again.
//! * `graph_neighborhoods.label` (026) is a name `label_themes_llm.py
//!   --neighborhoods` writes from members' text. A neighbourhood's members are
//!   written once, with it, so the membership row is the link: the label goes
//!   back to a placeholder of the clustering job's form ([`NEIGHBORHOOD_PLACEHOLDER`])
//!   before the row is deleted. `GraphViewRepository::theme_neighborhoods`
//!   returns it numbered by position, as it does every unnamed neighbourhood.
//! * `atlas_map_levels.payload` (210) labels each claim and evidence node with
//!   its text, and repeats names a model wrote from claims' text. In every
//!   stored run that drew a sealed claim, or a resolution about one (471), of
//!   any map, the seal gives the nodes [`ATLAS_NO_TEXT`] and clears every name
//!   with its record (`params.naming`). When the run its readers are served was
//!   changed, or a newer one still being built, it moves the map's `left_n`
//!   counter (452), so that map is refused until the next nightly run, which
//!   names it again. A map of which only older runs were changed stays served.
//!   The runs stay: the nightly builds on the previous one. A publish takes the
//!   same lock, and clears its own run when a claim left the map since it read
//!   it ([`SealMapRowsRepository::clear_atlas_run_since_conn`]).
//!
//! `claim_clusters` (the k-means membership) is READ here, to find the labels.
//! `PrivatizationRepository::delete_clusters_with_sealed_members_conn` deletes
//! the rows of a cluster with a sealed member, so labels are cleared first: at
//! the seal, and in the operator's centroid pass, which calls
//! [`SealMapRowsRepository::clear_sealed_labels_conn`] in its transaction.
//!
//! The seal and the operator's one-off pass
//! (`epigraph-operator privatization clear-sealed-map-rows`) run on the
//! maintenance connection as the table owner; which rows go depends on what is
//! sealed and not on who asks, so a `Viewer` is taken only to read counters.

use sqlx::PgConnection;
use uuid::Uuid;

use crate::errors::DbError;
use crate::repos::atlas_map::{AtlasMap, AtlasMapRepository, MapEpochs};
use crate::visibility::Viewer;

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

/// The ids, as text, of the nodes to clear: the sealed claims of `$1` (NULL
/// for all) and their sealed evidence, and the resolutions about those claims
/// that the seal blanked with them (migration 471,
/// `epigraph_resolution_scrub`), with the evidence of each. `about` is that
/// function's own search; `blanked` keeps the claims that carry its
/// placeholder and no ciphertext of their own. The seal's `claim_encryption`
/// INSERT fires it, so its writes are there when this is read.
const SEALED_IDS: &str = "\
    (WITH RECURSIVE about(id) AS ( \
         SELECT ce.claim_id FROM public.claim_encryption ce \
          WHERE $1::uuid[] IS NULL OR ce.claim_id = ANY($1::uuid[]) \
         UNION \
         SELECT r.resolution_claim_id \
           FROM about a JOIN public.claim_resolutions r \
             ON a.id = r.settled_claim_id \
             OR (NOT r.own_home AND a.id IN (r.claim_lo, r.claim_hi, r.winner_id))), \
     blanked(id) AS ( \
         SELECT c.id FROM about a JOIN public.claims c ON c.id = a.id \
          WHERE c.content = '[sealed:x' || replace(c.id::text, '-', '') || ']' \
            AND NOT EXISTS (SELECT 1 FROM public.claim_encryption e WHERE e.claim_id = c.id)) \
     SELECT ce.claim_id::text FROM public.claim_encryption ce \
      WHERE $1::uuid[] IS NULL OR ce.claim_id = ANY($1::uuid[]) \
     UNION ALL \
     SELECT b.id::text FROM blanked b \
     UNION ALL \
     SELECT ev.id::text FROM blanked b JOIN public.evidence ev ON ev.claim_id = b.id \
     UNION ALL \
     SELECT ee.evidence_id::text FROM public.evidence_encryption ee \
       JOIN public.evidence ev ON ev.id = ee.evidence_id \
      WHERE $1::uuid[] IS NULL OR ev.claim_id = ANY($1::uuid[]))";

/// Over `atlas_map_levels l`: one member of the cleared document, the array
/// `key` with every element `x` mapped by `element`, or nothing when the
/// document has no such array.
fn mapped_array(key: &str, element: &str) -> String {
    format!(
        "CASE WHEN jsonb_typeof(l.payload->'{key}') = 'array' \
              THEN jsonb_build_object('{key}', ( \
                   SELECT COALESCE(jsonb_agg({element} ORDER BY ord), '[]'::jsonb) \
                     FROM jsonb_array_elements(l.payload->'{key}') WITH ORDINALITY t(x, ord))) \
              ELSE '{{}}'::jsonb END"
    )
}

/// Over `atlas_map_levels l`: the document with [`ATLAS_NO_TEXT`] (`$2`) on
/// the [`SEALED_IDS`] nodes and without any name: its own and its children's
/// (flagged for naming, as the contract asks), its breadcrumbs' and its link
/// targets'.
fn cleared_payload() -> String {
    const UNNAMED: &str = "'{\"name\": null, \"needs_naming\": true}'::jsonb";
    const NO_NAME: &str = "x || '{\"name\": null}'::jsonb";
    format!(
        "(l.payload || CASE WHEN l.payload ? 'name' THEN {UNNAMED} ELSE '{{}}'::jsonb END \
          || {} || {} || {} || {} || {})",
        mapped_array("children", &format!("x || {UNNAMED}")),
        mapped_array("breadcrumbs", NO_NAME),
        mapped_array("targets", NO_NAME),
        mapped_array("outgoing", "jsonb_set(x, '{target,name}', 'null'::jsonb)"),
        mapped_array(
            "nodes",
            &format!(
                "CASE WHEN x->>'id' IN {SEALED_IDS} \
                      THEN jsonb_set(x, '{{label}}', to_jsonb($2::text)) ELSE x END"
            )
        ),
    )
}

/// The Atlas runs, of any map and finished or not, with a leaf that draws one
/// of the [`SEALED_IDS`].
fn runs_that_drew_sealed() -> String {
    format!(
        "(SELECT d.run_id FROM public.atlas_map_levels d \
           WHERE EXISTS (SELECT 1 FROM jsonb_array_elements( \
                             CASE WHEN jsonb_typeof(d.payload->'nodes') = 'array' \
                                  THEN d.payload->'nodes' ELSE '[]'::jsonb END) n \
                          WHERE n->>'id' IN {SEALED_IDS}))"
    )
}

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
    /// Stored Atlas documents that hold text of a sealed node, or a name, in a
    /// run that drew one.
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

    /// Take the text of sealed claims, of their sealed evidence and of the
    /// resolutions blanked with them ([`SEALED_IDS`]), and every name, out of
    /// the stored Atlas runs that drew them, of any map (a claim that was
    /// public is on every team's): `sealed` are the claims a seal of
    /// a group just sealed, `None` is every sealed claim. Returns the number of
    /// documents changed.
    ///
    /// Every run that drew one is cleared, whatever its age. A map then counts
    /// as having lost a row, so that no run of it built before this commits is
    /// served, when the cleared runs include the one it is served from (its
    /// latest finished run) or an unfinished one opened since, and the sealing
    /// group's own map in any case: a build of it may hold the text in memory
    /// only ([`Self::clear_atlas_run_since_conn`]). The world row's counter is
    /// part of every map's check, so it moves only when the public map itself
    /// has to be withdrawn. A map with only older runs cleared is served as
    /// before; an undo that brings such a run back serves it without the text.
    ///
    /// The seal calls it last, after it wrote the evidence ciphertext rows.
    ///
    /// # Locks
    ///
    /// It takes the publish lock of every map, in group id order, before it
    /// reads a run, so a run being published is either read here or published
    /// after this commits. Order: the privatization lock, the seal's row locks,
    /// the map locks, the Atlas rows, the counters. A publisher holds one map
    /// lock and waits for none of the others. An operator build holds its
    /// map's lock throughout: the seal's `lock_timeout` then ends the seal with
    /// `55P03`, nothing written, and a retry seals.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn clear_atlas_text_conn(
        conn: &mut PgConnection,
        sealed: Option<(&[Uuid], Uuid)>,
    ) -> Result<u64, DbError> {
        AtlasMapRepository::lock_all_maps_for_publish(conn).await?;
        let changed = Self::clear_atlas_runs(conn, sealed.map(|s| s.0), None).await?;
        // The order of `AtlasServeRepository::served_run`; an unfinished run
        // older than the served one is what `AtlasMapRepository::prune_runs`
        // deletes. Read after the locks above, so no publish changes it.
        let mut maps: Vec<Uuid> = sqlx::query_scalar(
            "SELECT DISTINCT r.owner_group_id FROM public.atlas_map_runs r \
               LEFT JOIN LATERAL ( \
                    SELECT s.id, s.created_at FROM public.atlas_map_runs s \
                     WHERE s.owner_group_id = r.owner_group_id \
                       AND s.visibility = r.visibility AND s.finished_at IS NOT NULL \
                     ORDER BY s.finished_at DESC, s.id DESC LIMIT 1) served ON true \
              WHERE r.id = ANY($1::uuid[]) \
                AND (r.id = served.id \
                     OR (r.finished_at IS NULL \
                         AND COALESCE(r.created_at >= served.created_at, true)))",
        )
        .bind(&changed)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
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
        Ok(changed.len() as u64)
    }

    /// For a publisher of `map`, holding its publish lock, before it finishes
    /// `run_id`: when a row left the map (or the public map) since the
    /// counters `read`, clear the run as a seal clears a stored one. `read` are
    /// the counters of the oldest snapshot that text of the run comes from: the
    /// publisher's own, or, when it copies a stored run's documents, those that
    /// run recorded.
    ///
    /// An unmoved pair means that no text read in that snapshot was sealed since.
    /// A claim is sealed only under its owning group and only while private, so
    /// just before the seal the group's own map is the only one that may draw
    /// it, and a seal always moves that map's counter. Any other map could draw
    /// it only before it was made private or changed group, and that write
    /// moved the counter of the map it left (452). The claim's evidence and
    /// the resolutions about it follow its tenancy, in the same way.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn clear_atlas_run_since_conn(
        conn: &mut PgConnection,
        viewer: &Viewer,
        map: AtlasMap,
        run_id: Uuid,
        read: MapEpochs,
    ) -> Result<(), DbError> {
        let now = AtlasMapRepository::map_epochs(conn, viewer, map).await?;
        if (now.map_left, now.public_left) != (read.map_left, read.public_left) {
            Self::clear_atlas_runs(conn, None, Some(run_id)).await?;
        }
        Ok(())
    }

    /// The writes of the two functions above, in every run or in `only`: the
    /// run of each document changed.
    async fn clear_atlas_runs(
        conn: &mut PgConnection,
        claims: Option<&[Uuid]>,
        only: Option<Uuid>,
    ) -> Result<Vec<Uuid>, DbError> {
        let runs: Vec<Uuid> = sqlx::query_scalar(&format!(
            "SELECT DISTINCT r.run_id FROM {} r WHERE $2::uuid IS NULL OR r.run_id = $2",
            runs_that_drew_sealed()
        ))
        .bind(claims)
        .bind(only)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        if runs.is_empty() {
            return Ok(Vec::new());
        }
        let cleared = cleared_payload();
        let changed = sqlx::query_scalar(&format!(
            "UPDATE public.atlas_map_levels l SET payload = {cleared} \
              WHERE l.run_id = ANY($3::uuid[]) AND l.payload IS DISTINCT FROM {cleared} \
             RETURNING l.run_id"
        ))
        .bind(claims)
        .bind(ATLAS_NO_TEXT)
        .bind(&runs)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        sqlx::query(
            "UPDATE public.atlas_map_runs SET params = params - 'naming' \
              WHERE id = ANY($1::uuid[]) AND params ? 'naming'",
        )
        .bind(&runs)
        .execute(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        Ok(changed)
    }

    /// The labels [`Self::clear_sealed_labels_conn`] would replace; the other
    /// fields are empty. Reads only.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn find_sealed_labels_conn(
        conn: &mut PgConnection,
    ) -> Result<SealedMapRows, DbError> {
        let labels = sqlx::query_as(&format!(
            "SELECT l.cluster_run_id, l.cluster_id, {HAS_SEALED_IN_RUN} \
               FROM public.cluster_labels l \
              WHERE l.label <> {PLACEHOLDER} AND ({HAS_SEALED_IN_RUN} OR {UNTRACED})"
        ))
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        Ok(SealedMapRows::with_labels(labels))
    }

    /// Replace with the placeholder every stored cluster label of a run that
    /// holds a sealed claim ([`HAS_SEALED_IN_RUN`]) and every [`UNTRACED`] one,
    /// and return them; the other fields are empty.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault (`42501` on a login without the grants).
    pub async fn clear_sealed_labels_conn(
        conn: &mut PgConnection,
    ) -> Result<SealedMapRows, DbError> {
        let labels = sqlx::query_as(&format!(
            "UPDATE public.cluster_labels l SET label = {PLACEHOLDER} \
              WHERE l.label <> {PLACEHOLDER} AND ({HAS_SEALED_IN_RUN} OR {UNTRACED}) \
             RETURNING l.cluster_run_id, l.cluster_id, {HAS_SEALED_IN_RUN}"
        ))
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        Ok(SealedMapRows::with_labels(labels))
    }

    /// The map rows [`Self::clear_sealed_conn`] would clear. Reads only.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn find_sealed_conn(conn: &mut PgConnection) -> Result<SealedMapRows, DbError> {
        let mut found = Self::find_sealed_labels_conn(conn).await?;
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
        let levels: i64 = sqlx::query_scalar(&format!(
            "SELECT count(*) FROM public.atlas_map_levels l \
              WHERE l.run_id IN {} AND l.payload IS DISTINCT FROM {}",
            runs_that_drew_sealed(),
            cleared_payload()
        ))
        .bind(None::<&[Uuid]>)
        .bind(ATLAS_NO_TEXT)
        .fetch_one(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        found.atlas_levels = levels.unsigned_abs();
        Ok(found)
    }

    /// Clear the map rows of EVERY sealed claim, in the caller's transaction,
    /// and return what was cleared: the one-off pass for claims sealed before
    /// the seal did this itself. The labels are those of
    /// [`Self::clear_sealed_labels_conn`].
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault (`42501` on a login without the grants).
    pub async fn clear_sealed_conn(conn: &mut PgConnection) -> Result<SealedMapRows, DbError> {
        let mut cleared = Self::clear_sealed_labels_conn(conn).await?;
        (cleared.neighborhoods, cleared.memberships) =
            Self::clear_graph_rows_conn(conn, None).await?;
        cleared.atlas_levels = Self::clear_atlas_text_conn(conn, None).await?;
        Ok(cleared)
    }
}
