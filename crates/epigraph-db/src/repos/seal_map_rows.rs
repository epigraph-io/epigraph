//! What a seal clears from the claim MAP: stored cluster labels, and the rows
//! that place a claim in a graph cluster or neighbourhood (backlog 06cdffaa).
//!
//! * `cluster_labels.label` (migration 051) is a stored label of a k-means
//!   cluster: excerpts, or a summary, of members' text
//!   (`scripts/cluster_claims.py::label_clusters`,
//!   `scripts/evidential_clustering.py`, `scripts/refine_clusters.py`). The
//!   seal replaces it with the scripts' own placeholder, `cluster-<id>`, which
//!   `scripts/label_themes_llm.py` treats as "not labelled yet". The row stays,
//!   so a label a script writes later lands as usual.
//! * `claim_cluster_membership` (015) and `claim_neighborhood_membership` (026)
//!   hold one row per claim and graph run. The seal deletes the sealed claims'
//!   rows of every run, as it takes them out of their theme. The nightly run
//!   leaves sealed claims out (`ClusterRunRepository::louvain_claim_nodes`; the
//!   neighbourhood pass reads theme members, and a sealed claim has no theme),
//!   and places an unsealed claim again.
//!
//! `claim_clusters` (the k-means membership) is READ here and never written:
//! it is what ties a sealed claim to the labels and centroids of its cluster
//! (`PrivatizationRepository::sealed_only_cluster_centroids_conn`).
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

/// Over `cluster_labels l`: the label holds the excerpt the labelling scripts
/// take of a claim of `$1` (`substring(content for 100)`, joined by `"; "`,
/// after `evidential_clustering`'s `DS: `), matched as a whole excerpt.
/// `claim_clusters` is `UNIQUE (claim_id)`, so this is how a label of an
/// EARLIER run is found. It reads `claims.content`, so it finds nothing once
/// the seal has blanked the claim.
const QUOTES_CLAIM: &str = "\
    EXISTS (SELECT 1 FROM public.claims c \
             WHERE c.id = ANY($1::uuid[]) AND btrim(c.content) <> '' \
               AND strpos('; ' || regexp_replace(l.label, '^DS: ', '') || '; ', \
                          '; ' || substring(c.content for 100) || '; ') > 0)";

/// The map rows sealed claims have, or had until a call here cleared them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SealedMapRows {
    /// `(cluster_run_id, cluster_id)` of the labels, ordered.
    pub labels: Vec<(Uuid, i32)>,
    /// `(table, rows)`, one entry per [`SEAL_DELETE_MAP_TABLES`], in its order.
    pub memberships: Vec<(&'static str, u64)>,
}

/// The map rows a seal clears. See the module doc.
pub struct SealMapRowsRepository;

impl SealMapRowsRepository {
    /// Replace the stored labels of the clusters `sealed` belong to, and any
    /// stored label that quotes one of them, with the placeholder. Returns the
    /// replaced `(cluster_run_id, cluster_id)`, ordered.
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
    ) -> Result<Vec<(Uuid, i32)>, DbError> {
        Self::clear_labels(
            conn,
            Some(sealed),
            &format!("({HAS_SEALED_MEMBER} OR {QUOTES_CLAIM})"),
        )
        .await
    }

    /// Delete the rows `claims` have in [`SEAL_DELETE_MAP_TABLES`], in every
    /// run. `None` is every sealed claim. Returns the count per table.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn delete_memberships_conn(
        conn: &mut PgConnection,
        claims: Option<&[Uuid]>,
    ) -> Result<Vec<(&'static str, u64)>, DbError> {
        let mut out = Vec::with_capacity(SEAL_DELETE_MAP_TABLES.len());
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
            out.push((table, deleted.rows_affected()));
        }
        Ok(out)
    }

    /// The map rows [`Self::clear_sealed_conn`] would clear. Reads only.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault.
    pub async fn find_sealed_conn(conn: &mut PgConnection) -> Result<SealedMapRows, DbError> {
        let labels = sqlx::query_as::<_, (Uuid, i32)>(&format!(
            "SELECT l.cluster_run_id, l.cluster_id FROM public.cluster_labels l \
              WHERE l.label <> {PLACEHOLDER} AND {HAS_SEALED_MEMBER} \
              ORDER BY l.cluster_run_id, l.cluster_id"
        ))
        .bind(None::<&[Uuid]>)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        let mut memberships = Vec::with_capacity(SEAL_DELETE_MAP_TABLES.len());
        for &table in SEAL_DELETE_MAP_TABLES {
            let rows: i64 = sqlx::query_scalar(&format!(
                "SELECT count(*) FROM public.{table} m \
                   JOIN public.claim_encryption ce ON ce.claim_id = m.claim_id"
            ))
            .fetch_one(&mut *conn)
            .await
            .map_err(|source| DbError::QueryFailed { source })?;
            memberships.push((table, rows.unsigned_abs()));
        }
        Ok(SealedMapRows {
            labels,
            memberships,
        })
    }

    /// Clear the map rows of EVERY sealed claim, in the caller's transaction,
    /// and return what was cleared: the one-off pass for claims sealed before
    /// the seal did this itself. Labels go by current membership only
    /// ([`HAS_SEALED_MEMBER`]); the sealed text is no longer there to match.
    ///
    /// # Errors
    ///
    /// [`DbError`] for a query fault (`42501` on a login without the grants).
    pub async fn clear_sealed_conn(conn: &mut PgConnection) -> Result<SealedMapRows, DbError> {
        Ok(SealedMapRows {
            labels: Self::clear_labels(conn, None, HAS_SEALED_MEMBER).await?,
            memberships: Self::delete_memberships_conn(conn, None).await?,
        })
    }

    async fn clear_labels(
        conn: &mut PgConnection,
        claims: Option<&[Uuid]>,
        which: &str,
    ) -> Result<Vec<(Uuid, i32)>, DbError> {
        let mut cleared = sqlx::query_as::<_, (Uuid, i32)>(&format!(
            "UPDATE public.cluster_labels l SET label = {PLACEHOLDER} \
              WHERE l.label <> {PLACEHOLDER} AND {which} \
             RETURNING l.cluster_run_id, l.cluster_id"
        ))
        .bind(claims)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| DbError::QueryFailed { source })?;
        cleared.sort_unstable();
        Ok(cleared)
    }
}
