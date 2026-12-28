//! The writes of the per-theme neighbourhood pass
//! (`epigraph_jobs::cluster_graph::neighborhood`), which ran them inline until
//! backlog c6a964f8, and its theme list.
//!
//! The pass runs inside the nightly `cluster_graph` job, on the drain timer's
//! maintenance pool. It writes `graph_neighborhoods`,
//! `claim_neighborhood_membership` and `neighborhood_edges`; every reader of
//! those rows filters by its own viewer (see `graph_view.rs`). The pass's two
//! reads of `claims` and `edges` are NOT here: a repo read of those tables takes
//! a `Viewer`, and the job's handler holds a bare pool it cannot mint one from.

use sqlx::PgPool;
use uuid::Uuid;

use crate::repos::claim_role::{is_compound_sql, is_procedural_sql};
use crate::repos::cluster_run::sealed_among_locked_conn;
use crate::repos::edge::EDGE_IN_FORCE;

/// Whether the row `alias` of `claims` is one the pass places in a
/// neighbourhood of its theme: current, not sealed, and neither a compound nor
/// procedural by the one role spelling (`claim_role`). A theme with no such
/// claim gets no neighbourhood.
#[must_use]
pub fn neighborhood_member_sql(alias: &str) -> String {
    format!(
        "({alias}.is_current \
          AND NOT EXISTS (SELECT 1 FROM claim_encryption ce WHERE ce.claim_id = {alias}.id) \
          AND NOT {compound} AND NOT {procedural})",
        compound = is_compound_sql(alias),
        procedural = is_procedural_sql(alias),
    )
}

/// One neighbourhood to write: its `graph_neighborhoods` row and its members.
#[derive(Debug, Clone, PartialEq)]
pub struct NewNeighborhood {
    pub id: Uuid,
    pub label: String,
    pub mean_betp: Option<f64>,
    pub dominant_frame_id: Option<Uuid>,
    /// The member claims; `size` is their count.
    pub members: Vec<Uuid>,
}

/// The neighbourhood pass's statements. See the module doc.
pub struct ClusterNeighborhoodRepository;

impl ClusterNeighborhoodRepository {
    /// The ids of every theme, or of those in `only` that exist.
    ///
    /// # Errors
    /// The statement's error.
    pub async fn theme_ids(pool: &PgPool, only: Option<&[Uuid]>) -> Result<Vec<Uuid>, sqlx::Error> {
        match only {
            None => {
                sqlx::query_scalar("SELECT id FROM claim_themes")
                    .fetch_all(pool)
                    .await
            }
            Some(ids) => {
                sqlx::query_scalar("SELECT id FROM claim_themes WHERE id = ANY($1)")
                    .bind(ids)
                    .fetch_all(pool)
                    .await
            }
        }
    }

    /// Write one theme's neighbourhoods for run `run_id`, each with one
    /// membership row per member, in one transaction. A member sealed since the
    /// caller read it gets no row ([`sealed_among_locked_conn`]); `size` stays
    /// the count the caller gave, as it does when a seal deletes a row.
    ///
    /// The members are locked for the one `INSERT` of their rows, which comes
    /// last. The rows are not deleted again afterwards, as a Louvain run's
    /// are: the maintenance role holds no DELETE on this table. Its foreign
    /// key locks the claims while the rows are written in any case.
    ///
    /// # Errors
    /// The first failing statement's error; nothing is committed then.
    pub async fn write_neighborhoods(
        pool: &PgPool,
        run_id: Uuid,
        theme_id: Uuid,
        neighborhoods: &[NewNeighborhood],
    ) -> Result<(), sqlx::Error> {
        let mut tx = pool.begin().await?;
        for n in neighborhoods {
            sqlx::query(
                "INSERT INTO graph_neighborhoods
                 (id, run_id, theme_id, label, size, mean_betp, dominant_frame_id)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(n.id)
            .bind(run_id)
            .bind(theme_id)
            .bind(&n.label)
            .bind(n.members.len() as i32)
            .bind(n.mean_betp)
            .bind(n.dominant_frame_id)
            .execute(&mut *tx)
            .await?;
        }

        let members: Vec<Uuid> = neighborhoods
            .iter()
            .flat_map(|n| n.members.iter().copied())
            .collect();
        let sealed = sealed_among_locked_conn(&mut tx, &members).await?;
        let (claims, hoods): (Vec<Uuid>, Vec<Uuid>) = neighborhoods
            .iter()
            .flat_map(|n| n.members.iter().map(|m| (*m, n.id)))
            .filter(|(m, _)| !sealed.contains(m))
            .unzip();
        sqlx::query(
            "INSERT INTO claim_neighborhood_membership (run_id, claim_id, neighborhood_id)
             SELECT $1, u.claim_id, u.neighborhood_id
             FROM UNNEST($2::uuid[], $3::uuid[]) AS u(claim_id, neighborhood_id)",
        )
        .bind(run_id)
        .bind(&claims)
        .bind(&hoods)
        .execute(&mut *tx)
        .await?;
        tx.commit().await
    }

    /// Write `neighborhood_edges` for `(run_id, theme_id)`: the summed
    /// `forward_strength` of every edge in force between two of the theme's
    /// neighbourhoods, where that sum is positive.
    ///
    /// `LEAST`/`GREATEST` canonicalize the pair so the
    /// `neighborhood_edges_check` constraint (`neighborhood_a <
    /// neighborhood_b`) always holds. The lateral join evaluates
    /// `edge_to_factor_type` once per row, not once per aggregate call.
    ///
    /// # Errors
    /// The statement's error.
    pub async fn write_neighborhood_edges(
        pool: &PgPool,
        run_id: Uuid,
        theme_id: Uuid,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(&format!(
            r#"
            INSERT INTO neighborhood_edges (run_id, neighborhood_a, neighborhood_b, weight)
            SELECT $1::uuid                                          AS run_id,
                   LEAST(ma.neighborhood_id, mb.neighborhood_id)    AS a,
                   GREATEST(ma.neighborhood_id, mb.neighborhood_id) AS b,
                   SUM(COALESCE(ft.forward_strength, 0))            AS weight
            FROM edges e
            JOIN claim_neighborhood_membership ma
              ON ma.claim_id = e.source_id AND ma.run_id = $1
            JOIN claim_neighborhood_membership mb
              ON mb.claim_id = e.target_id AND mb.run_id = $1
            JOIN graph_neighborhoods na
              ON na.id = ma.neighborhood_id AND na.theme_id = $2
            JOIN graph_neighborhoods nb
              ON nb.id = mb.neighborhood_id AND nb.theme_id = $2
            LEFT JOIN LATERAL edge_to_factor_type(e.relationship) ft ON true
            WHERE ma.neighborhood_id <> mb.neighborhood_id
              AND {EDGE_IN_FORCE}
            GROUP BY 1, 2, 3
            HAVING SUM(COALESCE(ft.forward_strength, 0)) > 0
            "#
        ))
        .bind(run_id)
        .bind(theme_id)
        .execute(pool)
        .await?;
        Ok(())
    }
}
