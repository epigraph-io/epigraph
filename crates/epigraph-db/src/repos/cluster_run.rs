//! The "latest cluster run" lookup, and where a claim sits inside it.
//!
//! Every graph `expand` route resolves the run the same way and answers 404
//! for anything that is not in *that* run: `routes/graph.rs` `overview`,
//! `expand` and `themes_expand`, `routes/graph_neighborhood.rs` `expand`, and
//! `GET /claims/:id/placement` all call [`ClusterRunRepository::latest`]
//! (`epigraph-api/tests/cluster_run_lookup_is_shared_test.rs` pins that none
//! of them inlines its own spelling). So the ids `placement` hands out are ones
//! `expand` accepts at that moment, and both go stale together when the next
//! run lands. `atlas_layout.rs` records the same run id on a layout run.
//!
//! "Latest" means the newest **Louvain** run: `graph_cluster_runs.algo =
//! 'louvain'` (migration 028's column default, which the `cluster_graph` jobs
//! runner relies on by not naming the column). `POST
//! /api/v1/clusters/build-from-bridges` writes `algo = 'louvain_bridge'` rows
//! into the same table; those runs have no neighbourhoods, and before the
//! filter a bridge run completing after the Louvain run became "latest" and
//! every expand route answered 404 for the real run's clusters and
//! neighbourhoods (backlog 523dcb4f). Migration 028's
//! `(algo, completed_at DESC)` index serves the filtered lookup.
//!
//! # The bridge run (`algo = 'louvain_bridge'`)
//!
//! [`ClusterRunRepository::bridge_edges`], [`ClusterRunRepository::bridge_paragraphs`],
//! [`ClusterRunRepository::insert_bridge_run`] and
//! [`ClusterRunRepository::gc_bridge_runs`] are the SQL of `POST
//! /api/v1/clusters/build-from-bridges`, which used to run them inline in the
//! route on the raw pool with no viewer (backlog 67c905a3 and 04ab6607). The
//! handler now runs all four on ONE transaction stamped with the caller's
//! viewer: the two reads splice it, so a paragraph the caller cannot read is
//! not a node and an edge it cannot read is not a bridge, and the INSERTS are
//! decided by row security against the same stamp. A membership row inherits
//! its claim's tenancy (migration 070's `epigraph_inherit_tenancy_stmt`), so a
//! run can only be committed by a caller who may write every paragraph it
//! clusters; a refusal (`42501`) aborts the whole transaction.
//!
//! The retention sweep ([`ClusterRunRepository::gc_bridge_runs`]) is NOT
//! decided by that stamp: see its doc.
//!
//! # The nightly Louvain run (`algo = 'louvain'`)
//!
//! [`ClusterRunRepository::louvain_claim_nodes`],
//! [`ClusterRunRepository::louvain_edges`],
//! [`ClusterRunRepository::write_louvain_clusters`] and
//! [`ClusterRunRepository::gc_louvain_runs`] are the SQL of the `cluster_graph`
//! job (`epigraph_jobs::cluster_graph::runner::run_clustering`), which ran them
//! inline until backlog c6a964f8. That job runs on the drain timer's
//! maintenance pool (operator decision D9), which bypasses row security, and it
//! clusters the whole corpus: its reads are corpus-wide maintenance
//! enumerators, where a scoped viewer would be wrong rather than safer, so they
//! take the pool and no `Viewer` (registered in
//! `epigraph-db/tests/pool_read_lint.rs`). The membership rows it writes take
//! their claim's tenancy (migration 070), and every reader of them splices the
//! caller's viewer. The run's `graph_clusters` aggregates (`size`, `mean_betp`,
//! the dominant frame) and its `cluster_edges` weights carry no tenancy and are
//! computed over every member, so no route serves them: `graph_view.rs`
//! recomputes them per viewer.

use std::collections::HashSet;

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use crate::errors::{DbError, RefusalKind};
use crate::repos::edge::{EDGE_IN_FORCE, EDGE_IN_FORCE_UNALIASED};
use crate::visibility::Viewer;

/// `graph_cluster_runs.algo` for a bridge run, distinguishing it from the
/// nightly SUPPORTS/CONTRADICTS Louvain run (`algo = 'louvain'`, which
/// [`ClusterRunRepository::latest`] serves).
pub const ALGO_LOUVAIN_BRIDGE: &str = "louvain_bridge";

/// One bridge between two paragraph-level claims: the number of atoms both
/// decompose into. `para_a < para_b`, so each unordered pair appears once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::FromRow)]
pub struct BridgeEdgeRow {
    pub para_a: Uuid,
    pub para_b: Uuid,
    pub weight: i64,
}

/// The most recent completed clustering run.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ClusterRunRow {
    pub run_id: Uuid,
    pub completed_at: DateTime<Utc>,
    pub degraded: bool,
}

/// Where a claim sits in the theme / cluster / neighbourhood hierarchy.
///
/// Every field but `claim_id` is optional and frequently all-null: clustering
/// is operator-triggered rather than scheduled, theme assignment covers a
/// bounded number of claims per run, and only leaf claims (a `theme_id` and no
/// outgoing `decomposes_to`) are given a neighbourhood at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimPlacement {
    pub claim_id: Uuid,
    pub theme_id: Option<Uuid>,
    pub cluster_run_id: Option<Uuid>,
    pub cluster_id: Option<Uuid>,
    pub neighborhood_id: Option<Uuid>,
    pub run_completed_at: Option<DateTime<Utc>>,
}

/// One node of the nightly Louvain graph: a claim, its cached pignistic
/// probability, and ONE frame it belongs to (the lowest `claim_frames.frame_id`,
/// or `None` when it has none).
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct LouvainClaimNode {
    pub id: Uuid,
    pub pignistic_prob: Option<f64>,
    pub frame_id: Option<Uuid>,
}

/// One `graph_clusters` row of a Louvain run, as the job computed it.
#[derive(Debug, Clone, PartialEq)]
pub struct NewGraphCluster {
    pub id: Uuid,
    pub label: String,
    pub size: i32,
    pub mean_betp: Option<f64>,
    pub dominant_frame_id: Option<Uuid>,
}

/// Membership rows are written in batches of this many `(claim, cluster)`
/// pairs, one multi-row `INSERT` each.
const MEMBERSHIP_BATCH: usize = 1000;

/// Those of `claims` that are sealed now, looked up under a lock that keeps a
/// seal of any of them from starting until `conn`'s transaction ends.
///
/// A clustering run reads its claims long before it writes their membership
/// rows. The seal deletes the rows that exist when it runs, so each writer
/// calls this and keeps no row of a sealed claim: a seal that came before is
/// seen here, and one that comes after waits for the rows and deletes them.
///
/// Two statements, not one: the lock waits for a seal in progress, and the
/// second statement's snapshot then includes it. The insert is no
/// substitute: `claim_cluster_membership` has no foreign key to `claims`, so
/// writing a row locks no claim.
/// `FOR KEY SHARE` conflicts with the seal's `FOR UPDATE`, taken in the same
/// id order (`PrivatizationRepository::lock_claims_for_seal_conn`). It
/// conflicts with every other `SELECT ... FOR UPDATE` of a claim as well, and
/// several edits take one (`ClaimRepository::store_embedding`, for one). So a
/// writer calls this as late as it can and ends its transaction right after.
/// A plain `UPDATE` that changes no key does not wait for it.
///
/// # Errors
/// The failing statement's error.
pub(crate) async fn sealed_among_locked_conn(
    conn: &mut sqlx::PgConnection,
    claims: &[Uuid],
) -> Result<HashSet<Uuid>, sqlx::Error> {
    sqlx::query("SELECT 1 FROM claims WHERE id = ANY($1) ORDER BY id FOR KEY SHARE")
        .bind(claims)
        .execute(&mut *conn)
        .await?;
    let sealed: Vec<Uuid> =
        sqlx::query_scalar("SELECT claim_id FROM claim_encryption WHERE claim_id = ANY($1)")
            .bind(claims)
            .fetch_all(&mut *conn)
            .await?;
    Ok(sealed.into_iter().collect())
}

/// Delete run `run_id`'s `claim_cluster_membership` rows of those of `claims`
/// that are sealed ([`sealed_among_locked_conn`]). The last statement of a run's
/// write, so the claims are locked for this step alone and not for the inserts.
///
/// # Errors
/// The failing statement's error, or `DbError::Refused` (`State`) for a sealed
/// claim whose row was not deleted (row security hides a refused row from a
/// `DELETE`). The refusal names the run and counts rows; it names no claim. The
/// caller must then not commit.
async fn unplace_sealed_conn(
    conn: &mut sqlx::PgConnection,
    run_id: Uuid,
    claims: &[Uuid],
) -> Result<(), DbError> {
    let sealed: Vec<Uuid> = sealed_among_locked_conn(&mut *conn, claims)
        .await?
        .into_iter()
        .collect();
    if sealed.is_empty() {
        return Ok(());
    }
    let deleted = sqlx::query(
        "DELETE FROM claim_cluster_membership WHERE run_id = $1 AND claim_id = ANY($2)",
    )
    .bind(run_id)
    .bind(&sealed)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if deleted < sealed.len() as u64 {
        return Err(DbError::Refused {
            kind: RefusalKind::State,
            message: format!(
                "run {run_id}: {} of its claims are sealed and only {deleted} rows could be deleted",
                sealed.len()
            ),
        });
    }
    Ok(())
}

pub struct ClusterRunRepository;

impl ClusterRunRepository {
    /// The run every graph `expand` route treats as current: the newest
    /// completed run with `algo = 'louvain'`, or `None` when no Louvain run
    /// has completed. A `louvain_bridge` run is never current, however recent
    /// (see the module doc).
    ///
    /// # This function takes no `Viewer`, deliberately
    ///
    /// `graph_cluster_runs` is not in migration 062's `tier_a` array — it holds
    /// `(run_id, completed_at, degraded)`, an operational record of when the
    /// clusterer last finished, with no `visibility` or `owner_group_id` column
    /// a predicate could be spliced onto and no claim content in any row. The
    /// tenancy decision belongs to the membership tables this run id is then
    /// used against ([`Self::claim_placement`] below, and the `expand` routes),
    /// which ARE in `tier_a` and are filtered there.
    ///
    /// Generic over the executor rather than taking `&PgPool` so a caller
    /// holding a viewer-stamped connection can pass `&mut *read` and keep every
    /// statement of its request on the one connection.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the lookup fails.
    pub async fn latest<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
    ) -> Result<Option<ClusterRunRow>, DbError> {
        let row = sqlx::query_as::<_, ClusterRunRow>(
            "SELECT run_id, completed_at, degraded
             FROM graph_cluster_runs
             WHERE algo = 'louvain'
             ORDER BY completed_at DESC
             LIMIT 1",
        )
        .fetch_optional(executor)
        .await?;
        Ok(row)
    }

    /// Resolve `claim_id` to its theme, cluster and neighbourhood, as `viewer`
    /// may see them.
    ///
    /// Returns `None` when the claim does not exist **or** when the viewer may
    /// not read it — the caller's 404, and deliberately the same 404 either
    /// way. There is no claim text in this response, but a theme, cluster or
    /// neighbourhood id is a pointer into a view that renders that text, and an
    /// answer echoing the id back confirms the claim exists.
    ///
    /// The run fields are populated only when the claim is actually a member of
    /// something in the latest run, so "no run yet" and "clustered, but this
    /// claim was left out" both read as all-null rather than dangling a run
    /// id and a timestamp off a claim with no placement.
    ///
    /// All three statements are viewer-filtered: `claim_cluster_membership` and
    /// `claim_neighborhood_membership` are both in migration 062's `tier_a`
    /// array and carry `owner_group_id`, so a membership row is as much a
    /// tenanted row as the claim it names.
    ///
    /// `&mut PgConnection` rather than a generic executor because it runs four
    /// statements and they must describe one corpus on one stamped connection.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if any of the lookups fails.
    pub async fn claim_placement(
        conn: &mut sqlx::PgConnection,
        viewer: &Viewer,
        claim_id: Uuid,
    ) -> Result<Option<ClaimPlacement>, DbError> {
        // `theme_id` is a column on the claim, so this doubles as the
        // existence check — and, now that it carries the predicate, as the
        // visibility check. `None` means "no such claim" and "not yours"
        // indistinguishably, which is the point.
        let claim_sql = viewer.splice(
            "SELECT c.theme_id FROM claims c WHERE c.id = $1 /* {VISIBILITY:c} */",
            2,
        );
        let mut claim_q = sqlx::query_as::<_, (Option<Uuid>,)>(&claim_sql).bind(claim_id);
        // Guarded, not `unwrap_or(&[])`: a Bypass viewer renders no `$2`, and
        // an unconditional bind is an arity error rather than a wider read.
        if let Some(g) = viewer.group_bind() {
            claim_q = claim_q.bind(g);
        }
        let claim: Option<(Option<Uuid>,)> = claim_q.fetch_optional(&mut *conn).await?;
        let Some((theme_id,)) = claim else {
            return Ok(None);
        };

        let Some(run) = Self::latest(&mut *conn).await? else {
            return Ok(Some(ClaimPlacement {
                claim_id,
                theme_id,
                cluster_run_id: None,
                cluster_id: None,
                neighborhood_id: None,
                run_completed_at: None,
            }));
        };

        let cluster_sql = viewer.splice(
            "SELECT m.cluster_id FROM claim_cluster_membership m \
             WHERE m.claim_id = $1 AND m.run_id = $2 /* {VISIBILITY:m} */",
            3,
        );
        let mut cluster_q = sqlx::query_scalar::<_, Uuid>(&cluster_sql)
            .bind(claim_id)
            .bind(run.run_id);
        if let Some(g) = viewer.group_bind() {
            cluster_q = cluster_q.bind(g);
        }
        let cluster_id: Option<Uuid> = cluster_q.fetch_optional(&mut *conn).await?;

        let neighborhood_sql = viewer.splice(
            "SELECT n.neighborhood_id FROM claim_neighborhood_membership n \
             WHERE n.claim_id = $1 AND n.run_id = $2 /* {VISIBILITY:n} */",
            3,
        );
        let mut neighborhood_q = sqlx::query_scalar::<_, Uuid>(&neighborhood_sql)
            .bind(claim_id)
            .bind(run.run_id);
        if let Some(g) = viewer.group_bind() {
            neighborhood_q = neighborhood_q.bind(g);
        }
        let neighborhood_id: Option<Uuid> = neighborhood_q.fetch_optional(&mut *conn).await?;

        let placed = cluster_id.is_some() || neighborhood_id.is_some();
        Ok(Some(ClaimPlacement {
            claim_id,
            theme_id,
            cluster_run_id: placed.then_some(run.run_id),
            cluster_id,
            neighborhood_id,
            run_completed_at: placed.then_some(run.completed_at),
        }))
    }

    /// The bridge graph's edges, as `viewer` may see them: for each pair of
    /// paragraph-level claims (`properties->>'level' = 2`), the number of atom
    /// children they share through `decomposes_to`, kept when it is at least
    /// `min_shared_atoms`. Only edges in force count: a retracted
    /// `decomposes_to` is no longer the paragraph's atom.
    ///
    /// Both the `decomposes_to` edge (`{EDGE_VISIBILITY:e}`) and the paragraph
    /// (`{VISIBILITY:p}`) are filtered, inside the CTE, so a bridge exists only
    /// through edges the viewer can read between paragraphs it can read. The
    /// atom itself is not joined: an edge to an atom private to another group
    /// is stamped with that group by the edge trigger, so the edge marker is
    /// what hides it.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the query fails.
    pub async fn bridge_edges(
        conn: &mut sqlx::PgConnection,
        viewer: &Viewer,
        min_shared_atoms: i64,
    ) -> Result<Vec<BridgeEdgeRow>, DbError> {
        let template = format!(
            "WITH atom_parents AS (
                SELECT e.target_id AS atom_id, e.source_id AS paragraph_id
                FROM edges e
                JOIN claims p ON p.id = e.source_id
                WHERE e.relationship = 'decomposes_to'
                  AND {EDGE_IN_FORCE}
                  AND (p.properties->>'level')::int = 2
                  /* {{EDGE_VISIBILITY:e}} */ /* {{VISIBILITY:p}} */
            )
            SELECT
                a.paragraph_id  AS para_a,
                b.paragraph_id  AS para_b,
                COUNT(*)::bigint AS weight
            FROM atom_parents a
            JOIN atom_parents b
                ON a.atom_id = b.atom_id
               AND a.paragraph_id < b.paragraph_id
            GROUP BY a.paragraph_id, b.paragraph_id
            HAVING COUNT(*) >= $1"
        );
        let sql = viewer.splice(&template, 2);
        let mut q = sqlx::query_as::<_, BridgeEdgeRow>(&sql).bind(min_shared_atoms);
        // Guarded: a Bypass viewer renders no `$2`, and an unconditional bind
        // is an arity error rather than a wider read.
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(&mut *conn).await?)
    }

    /// The bridge graph's nodes, as `viewer` may see them: every
    /// paragraph-level claim with at least one `decomposes_to` atom child,
    /// through an edge in force that the viewer can read. A paragraph with no bridge is still
    /// a node (it gets a cluster of its own).
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the query fails.
    pub async fn bridge_paragraphs(
        conn: &mut sqlx::PgConnection,
        viewer: &Viewer,
    ) -> Result<Vec<Uuid>, DbError> {
        let template = format!(
            "SELECT DISTINCT e.source_id
             FROM edges e
             JOIN claims p ON p.id = e.source_id
             WHERE e.relationship = 'decomposes_to'
               AND {EDGE_IN_FORCE}
               AND (p.properties->>'level')::int = 2
               /* {{EDGE_VISIBILITY:e}} */ /* {{VISIBILITY:p}} */"
        );
        let sql = viewer.splice(&template, 1);
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(&mut *conn).await?)
    }

    /// Write one bridge run: a `graph_cluster_runs` row with
    /// `algo = 'louvain_bridge'`, one `graph_clusters` row per community, and
    /// one `claim_cluster_membership` row per `(paragraph, community)` in
    /// `assignments`. Returns the new run id.
    ///
    /// Runs on the caller's connection, which the route has stamped. The
    /// membership rows take their tenancy from the paragraph (migration 070),
    /// so row security admits them only for paragraphs the stamp may write.
    ///
    /// A paragraph sealed since the caller read it keeps no row: the rows of
    /// sealed paragraphs are deleted last ([`unplace_sealed_conn`]). Its
    /// cluster keeps its `size`, as in [`Self::write_louvain_clusters`]. The
    /// paragraphs stay locked until the caller commits, so nothing slow may
    /// follow this call. The stamp sees every seal that matters: a claim is sealed only under its owner group, and a row is
    /// admitted only when that group is writable to the stamp.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if any insert fails, including a `42501`
    /// refusal from row security, and `DbError::Refused` when a sealed
    /// paragraph's row could not be deleted. The caller must then not commit.
    pub async fn insert_bridge_run(
        conn: &mut sqlx::PgConnection,
        assignments: &[(Uuid, u32)],
    ) -> Result<Uuid, DbError> {
        use std::collections::BTreeMap;

        let run_id = Uuid::new_v4();

        // Community -> its cluster id, in community order so the rows are
        // written deterministically.
        let mut sizes: BTreeMap<u32, i32> = BTreeMap::new();
        for (_, comm) in assignments {
            *sizes.entry(*comm).or_default() += 1;
        }

        // `degraded` is FALSE for bridge runs: an empty graph is zero
        // clusters, the truthful answer, not a fallback.
        sqlx::query(
            "INSERT INTO graph_cluster_runs (run_id, cluster_count, degraded, algo)
             VALUES ($1, $2, FALSE, $3)",
        )
        .bind(run_id)
        .bind(i32::try_from(sizes.len()).unwrap_or(i32::MAX))
        .bind(ALGO_LOUVAIN_BRIDGE)
        .execute(&mut *conn)
        .await?;

        let mut cluster_ids: BTreeMap<u32, Uuid> = BTreeMap::new();
        let mut ids: Vec<Uuid> = Vec::with_capacity(sizes.len());
        let mut labels: Vec<String> = Vec::with_capacity(sizes.len());
        let mut cluster_sizes: Vec<i32> = Vec::with_capacity(sizes.len());
        for (comm, size) in &sizes {
            let id = Uuid::new_v4();
            cluster_ids.insert(*comm, id);
            ids.push(id);
            labels.push(format!("bridge-cluster-{comm}"));
            cluster_sizes.push(*size);
        }
        if !ids.is_empty() {
            sqlx::query(
                "INSERT INTO graph_clusters
                 (id, run_id, label, size, mean_betp, dominant_type, dominant_frame_id, degraded)
                 SELECT u.id, $2, u.label, u.size, NULL, 'paragraph', NULL, FALSE
                 FROM UNNEST($1::uuid[], $3::text[], $4::int[]) AS u(id, label, size)",
            )
            .bind(&ids)
            .bind(run_id)
            .bind(&labels)
            .bind(&cluster_sizes)
            .execute(&mut *conn)
            .await?;
        }

        if !assignments.is_empty() {
            let ids: Vec<Uuid> = assignments.iter().map(|(id, _)| *id).collect();
            let member_clusters: Vec<Uuid> = assignments
                .iter()
                .map(|(_, comm)| cluster_ids[comm])
                .collect();
            sqlx::query(
                "INSERT INTO claim_cluster_membership (claim_id, cluster_id, run_id)
                 SELECT u.claim_id, u.cluster_id, $3
                 FROM UNNEST($1::uuid[], $2::uuid[]) AS u(claim_id, cluster_id)",
            )
            .bind(&ids)
            .bind(&member_clusters)
            .bind(run_id)
            .execute(&mut *conn)
            .await?;
            unplace_sealed_conn(&mut *conn, run_id, &ids).await?;
        }

        Ok(run_id)
    }

    /// Garbage-collect old bridge runs, keeping the newest `retain` by
    /// `completed_at`. Scoped by `algo`, so the nightly Louvain runs are never
    /// touched.
    ///
    /// NOT scoped by caller. `graph_cluster_runs` and `graph_clusters` carry no
    /// tenancy and no row security, and a run's membership rows go with its
    /// clusters through a foreign-key cascade that consults no policy. So the
    /// newest `retain` bridge runs are kept across EVERY caller: one caller's
    /// run can retire runs another caller wrote, including runs that cluster
    /// the other caller's group-private paragraphs. The stamp on the
    /// connection does not narrow this sweep; only the inserts in
    /// [`Self::insert_bridge_run`] are decided by it. Whether bridge runs
    /// should be per-group, or a maintenance job, is open.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if any delete fails.
    pub async fn gc_bridge_runs(conn: &mut sqlx::PgConnection, retain: u32) -> Result<(), DbError> {
        sqlx::query(
            "WITH old AS (
                SELECT run_id FROM graph_cluster_runs
                WHERE algo = $2
                ORDER BY completed_at DESC
                OFFSET $1
            )
            DELETE FROM graph_cluster_runs WHERE run_id IN (SELECT run_id FROM old)",
        )
        .bind(i64::from(retain))
        .bind(ALGO_LOUVAIN_BRIDGE)
        .execute(&mut *conn)
        .await?;

        // Cascade by hand: `graph_clusters.run_id` and
        // `claim_cluster_membership.run_id` are not foreign keys to
        // `graph_cluster_runs`; only `claim_cluster_membership.cluster_id`
        // cascades.
        //
        // ZERO ROWS IS FINE HERE (W10 sweep). On the application role this
        // membership DELETE is owner-scoped (migration 115) and may match
        // nothing without an error. Nothing is lost: every membership row hangs
        // off a `graph_clusters` row of the same run, and the `graph_clusters`
        // DELETE below removes those memberships through
        // `claim_cluster_membership_cluster_id_fkey ON DELETE CASCADE`, a
        // referential action that consults no policy. This statement runs
        // first only so a privileged session does the work without the
        // cascade.
        sqlx::query(
            "DELETE FROM claim_cluster_membership
             WHERE run_id NOT IN (SELECT run_id FROM graph_cluster_runs)",
        )
        .execute(&mut *conn)
        .await?;
        sqlx::query(
            "DELETE FROM graph_clusters
             WHERE run_id NOT IN (SELECT run_id FROM graph_cluster_runs)",
        )
        .execute(&mut *conn)
        .await?;
        Ok(())
    }

    /// The session's `temp_file_limit`, as the server spells it: `-1` is no
    /// limit. Only a superuser sets it, for the login the session was opened
    /// with (`ALTER ROLE ... SET`); a role the login is a member of passes no
    /// setting on.
    ///
    /// # Errors
    /// The statement's error.
    pub async fn temp_file_limit<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
    ) -> Result<String, sqlx::Error> {
        sqlx::query_scalar("SELECT current_setting('temp_file_limit')")
            .fetch_one(executor)
            .await
    }

    /// Every CURRENT claim with its cached `pignistic_prob` and one frame: the
    /// node set of the nightly Louvain run. `DISTINCT ON (c.id)` over
    /// `LEFT JOIN claim_frames` keeps one row per claim, the lowest frame id,
    /// so the pick is deterministic.
    ///
    /// `c.is_current`, the spelling every reader of a run joins on
    /// (`graph_view.rs`): a superseded claim is not a node, so it gets no
    /// membership row and does not count toward a cluster's stored `size` and
    /// `mean_betp`, and its edges (skipped by the job for want of a node, and
    /// by the `cluster_edges` aggregate for want of a membership row) do not
    /// connect clusters (backlog c6a964f8's review). A SEALED claim is not a
    /// node either (backlog 06cdffaa): the seal takes it off the map
    /// (`repos::seal_map_rows`), and the next run keeps it off until it is
    /// unsealed. Otherwise corpus-wide and unfiltered by design: see the module
    /// doc.
    ///
    /// # Errors
    /// The statement's error.
    pub async fn louvain_claim_nodes(pool: &PgPool) -> Result<Vec<LouvainClaimNode>, sqlx::Error> {
        sqlx::query_as::<_, LouvainClaimNode>(
            "SELECT DISTINCT ON (c.id)
                    c.id, c.pignistic_prob, cf.frame_id
             FROM claims c
             LEFT JOIN claim_frames cf ON cf.claim_id = c.id
             WHERE c.is_current
               AND NOT EXISTS (SELECT 1 FROM claim_encryption ce WHERE ce.claim_id = c.id)
             ORDER BY c.id, cf.frame_id",
        )
        .fetch_all(pool)
        .await
    }

    /// `(source_id, target_id)` of every edge in force whose `relationship` is
    /// one of `relationships`: the Louvain run's edge set. A retracted edge
    /// connects nothing. Corpus-wide, as
    /// [`Self::louvain_claim_nodes`].
    ///
    /// # Errors
    /// The statement's error.
    pub async fn louvain_edges(
        pool: &PgPool,
        relationships: &[&str],
    ) -> Result<Vec<(Uuid, Uuid)>, sqlx::Error> {
        sqlx::query_as::<_, (Uuid, Uuid)>(&format!(
            "SELECT source_id AS source, target_id AS target
             FROM edges
             WHERE relationship = ANY($1)
               AND {EDGE_IN_FORCE_UNALIASED}"
        ))
        .bind(relationships)
        .fetch_all(pool)
        .await
    }

    /// Write a Louvain run in ONE transaction: its `graph_cluster_runs` row
    /// (`cluster_count` is the length of `clusters`; `algo` is left to its
    /// column default, `'louvain'` (migration 028), which [`Self::latest`]
    /// selects on), one `graph_clusters` row per entry of `clusters`, then
    /// one `claim_cluster_membership` row per `(claim_id, cluster_id)` of
    /// `memberships`, in batches of 1000. With `inter_cluster_edges` set, it
    /// then aggregates `cluster_edges` for the run: per unordered pair of
    /// distinct clusters, the count of edges in force of those relationships
    /// between their members.
    ///
    /// A claim sealed since the caller read it keeps no row: the rows of
    /// sealed claims are deleted last ([`unplace_sealed_conn`]), so the claims
    /// are not locked while the rows above are written. The counts stay as
    /// they were computed with that claim (its cluster's `size` and
    /// `mean_betp`, and the `cluster_edges` weights), as they do when a seal
    /// deletes a row.
    ///
    /// The run row belongs to the transaction because both retention sweeps
    /// ([`Self::gc_louvain_runs`], [`Self::gc_bridge_runs`]) delete the
    /// clusters and memberships of a run that has no run row: committed
    /// without it, a run is a sweep's garbage until the row arrives.
    ///
    /// # Errors
    /// The first failing statement's error, or `DbError::Refused` when a sealed
    /// claim's row could not be deleted; nothing is committed then.
    pub async fn write_louvain_clusters(
        pool: &PgPool,
        run_id: Uuid,
        clusters: &[NewGraphCluster],
        degraded: bool,
        memberships: &[(Uuid, Uuid)],
        inter_cluster_edges: Option<&[&str]>,
    ) -> Result<(), DbError> {
        let mut tx = pool.begin().await?;
        sqlx::query(
            "INSERT INTO graph_cluster_runs (run_id, cluster_count, degraded)
             VALUES ($1, $2, $3)",
        )
        .bind(run_id)
        .bind(i32::try_from(clusters.len()).unwrap_or(i32::MAX))
        .bind(degraded)
        .execute(&mut *tx)
        .await?;

        for c in clusters {
            sqlx::query(
                "INSERT INTO graph_clusters
                 (id, run_id, label, size, mean_betp, dominant_type, dominant_frame_id, degraded)
                 VALUES ($1, $2, $3, $4, $5, 'claim', $6, $7)",
            )
            .bind(c.id)
            .bind(run_id)
            .bind(&c.label)
            .bind(c.size)
            .bind(c.mean_betp)
            .bind(c.dominant_frame_id)
            .bind(degraded)
            .execute(&mut *tx)
            .await?;
        }

        for batch in memberships.chunks(MEMBERSHIP_BATCH) {
            let mut q = String::from(
                "INSERT INTO claim_cluster_membership (claim_id, cluster_id, run_id) VALUES ",
            );
            let params: Vec<String> = (0..batch.len())
                .map(|i| {
                    let base = i * 3;
                    format!("(${}, ${}, ${})", base + 1, base + 2, base + 3)
                })
                .collect();
            q.push_str(&params.join(", "));
            let mut query = sqlx::query(&q);
            for (claim_id, cluster_id) in batch {
                query = query.bind(claim_id).bind(cluster_id).bind(run_id);
            }
            query.execute(&mut *tx).await?;
        }

        if let Some(relationships) = inter_cluster_edges {
            sqlx::query(&format!(
                r#"
                INSERT INTO cluster_edges (run_id, cluster_a, cluster_b, weight)
                SELECT $1::uuid AS run_id,
                       LEAST(ma.cluster_id, mb.cluster_id) AS cluster_a,
                       GREATEST(ma.cluster_id, mb.cluster_id) AS cluster_b,
                       COUNT(*)::int AS weight
                FROM edges e
                JOIN claim_cluster_membership ma ON ma.claim_id = e.source_id AND ma.run_id = $1
                JOIN claim_cluster_membership mb ON mb.claim_id = e.target_id AND mb.run_id = $1
                WHERE e.relationship = ANY($2)
                  AND {EDGE_IN_FORCE}
                  AND ma.cluster_id <> mb.cluster_id
                GROUP BY 1, 2, 3
                "#
            ))
            .bind(run_id)
            .bind(relationships)
            .execute(&mut *tx)
            .await?;
        }

        let ids: Vec<Uuid> = memberships.iter().map(|(claim, _)| *claim).collect();
        unplace_sealed_conn(&mut tx, run_id, &ids).await?;
        tx.commit().await?;
        Ok(())
    }

    /// The Louvain job's retention sweep: keep the newest `retain` Louvain
    /// runs by `completed_at`, then delete the `cluster_edges`,
    /// `claim_cluster_membership` and `graph_clusters` rows of every run that
    /// no longer has a `graph_cluster_runs` row.
    ///
    /// Scoped by `algo`, as [`Self::gc_bridge_runs`] is: bridge runs are
    /// neither counted nor retired here, so each kind keeps its own newest
    /// runs.
    ///
    /// ZERO ROWS IS FINE HERE (W10 sweep): it runs on the maintenance pool
    /// (migration 119 grants it these DELETEs), which bypasses row security,
    /// so a row it does not delete is a row that does not exist. It is
    /// idempotent cleanup either way: the `graph_clusters` DELETE cascades the
    /// same memberships through `claim_cluster_membership_cluster_id_fkey`.
    ///
    /// # Errors
    /// The first failing statement's error.
    pub async fn gc_louvain_runs(pool: &PgPool, retain: u32) -> Result<(), sqlx::Error> {
        sqlx::query(
            r#"
            WITH old AS (
                SELECT run_id FROM graph_cluster_runs
                WHERE algo = 'louvain'
                ORDER BY completed_at DESC
                OFFSET $1
            )
            DELETE FROM graph_cluster_runs WHERE run_id IN (SELECT run_id FROM old);
            "#,
        )
        .bind(i64::from(retain))
        .execute(pool)
        .await?;
        sqlx::query(
            "DELETE FROM cluster_edges WHERE run_id NOT IN (SELECT run_id FROM graph_cluster_runs)",
        )
        .execute(pool)
        .await?;
        sqlx::query(
            "DELETE FROM claim_cluster_membership WHERE run_id NOT IN (SELECT run_id FROM graph_cluster_runs)",
        )
        .execute(pool)
        .await?;
        sqlx::query(
            "DELETE FROM graph_clusters WHERE run_id NOT IN (SELECT run_id FROM graph_cluster_runs)",
        )
        .execute(pool)
        .await?;
        Ok(())
    }
}
