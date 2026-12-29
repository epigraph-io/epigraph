//! Viewer-filtered reads backing the graph-visualisation endpoints
//! (`routes/graph.rs`, `routes/graph_neighborhood.rs`).
//!
//! # Why this module exists
//!
//! These statements lived inline in `crates/epigraph-api/src/routes/` until
//! PR-07, which is both a CLAUDE.md violation ("All SQL stays in
//! `crates/epigraph-db/src/repos/`") and the reason they were never filtered:
//! the `{VISIBILITY:...}` marker convention is a *repo-layer* convention, and a
//! handler cannot splice a predicate it never writes.
//!
//! The graph endpoints are a soft target precisely because they do not look
//! like claim reads. They are named for clusters, neighborhoods and layouts,
//! but every one of them joins `claims` to fetch a human-readable `label` —
//! which is `claims.content`, verbatim. An unfiltered graph expansion is a
//! corpus dump with a force-directed diagram on top.
//!
//! # What is filtered here, and what is deliberately not
//!
//! Three groups of tables appear in these statements. They are listed
//! separately because they have genuinely different reasons, and an earlier
//! version of this comment collapsed them into one sentence that read as
//! though the membership tables were exempt.
//!
//! 1. **`claims` — filtered.** Every node projection joins it for the
//!    human-readable `label`, which is `claims.content` verbatim.
//!
//! 2. **`claim_cluster_membership` and `claim_neighborhood_membership` —
//!    filtered.** Both ARE in migration 062's `tier_a` array (alongside
//!    `claim_clusters`), so both carry `owner_group_id` and `visibility`. Every
//!    function here traverses one of them, and all four join sites now splice
//!    `/* {VISIBILITY:m} */`. Leaving them unfiltered would have disclosed
//!    *which* claims a private cluster or neighborhood contains even where the
//!    claim rows themselves were withheld.
//!
//!    `claim_frames` and `frames` are filtered the same way: a projection that
//!    returns a frame's id joins the frame with its own marker, because a
//!    public claim can sit in a frame the viewer cannot read. The claim is
//!    still served, under the lowest frame the viewer can read or under none.
//!
//! 3. **Cluster/run/neighborhood metadata — no column to filter on, so its
//!    aggregates are NOT served.** `graph_cluster_runs`, `graph_clusters`,
//!    `graph_neighborhoods`, `cluster_edges` and `neighborhood_edges` are
//!    absent from the `tier_a` array. They hold no claim content, but their
//!    `size`, `mean_betp`, `dominant_frame_id`, `label` and `weight` are
//!    computed over EVERY member and edge, so serving one tells a viewer how
//!    many private members a group has and what they are believed to be. The
//!    routes therefore recompute them per viewer from groups 1 and 2:
//!    [`cluster_overview`], [`cluster_overview_edges`] and
//!    [`cluster_visible_size`] for clusters (backlog 82d84fc9),
//!    [`theme_neighborhoods`] and [`theme_neighborhood_edges`] for
//!    neighbourhoods (backlog 01e0b839). Only a run's id, time and `degraded`
//!    flag, and the ids of groups with a readable member, are served as stored.
//!    Note this is a different set of tables from group 2 despite the similar
//!    names; `claim_clusters` (tenancy-bearing) is not `graph_clusters` (not
//!    tenancy-bearing).
//!
//! # The `edges` traversals — filtered
//!
//! [`subgraph_edges`] has been filtered since PR-07 (finding M8), with
//! [`Viewer::edge_predicate_fragment`] via `/* {EDGE_VISIBILITY:edges} */`
//! since PR-13. The `edges` joins *inside the node projections* —
//! [`expand_cluster_nodes`], [`neighborhood_compound_nodes`],
//! [`neighborhood_atomic_nodes`], [`neighborhood_compound_groups`] and
//! [`compound_neighbors`] — carried no marker until backlog batch B08 added one
//! to each (`F-edges-unfiltered`). They disclosed *structure* (which ids relate
//! to which, and degree counts), never content, because the returned rows were
//! already claims-filtered.
//!
//! The neighborhood expansion's EDGE arrays — [`neighborhood_induced_edges`],
//! [`neighborhood_direct_edges`], [`neighborhood_structural_edges`] and
//! [`neighborhood_atomic_edges`] — were inline in `graph_neighborhood.rs` and
//! moved here in the same batch. Once the node projection walked only readable
//! edges, the handler's unfiltered statements described a DIFFERENT graph from
//! `nodes`: they classified compound vs standalone over every edge, so an atom
//! served as standalone (its only parent edge hidden) lost its readable edges,
//! and that absence disclosed the hidden edge. Each of them now uses the node
//! projection's `atoms` CTE and filters every `edges` read, including the one
//! it returns.
//!
//! # A `decomposes_to` edge counts only while it is in force
//!
//! Every `decomposes_to` read here also requires
//! `(valid_to IS NULL OR valid_to > now())`, at the same place as its marker.
//! A retired decomposition neither makes its source a compound nor hides its
//! target behind a parent. The node projections and the edge arrays apply it
//! alike, or one response would draw a compound with no line to anything.
//!
//! # Where a marker goes
//!
//! Each marker's placement follows one rule: the result must equal what the
//! statement returns on a graph WITHOUT the edges the viewer cannot read.
//!
//! * In a `JOIN`'s `WHERE`, or a scalar subquery's `WHERE`, the edge simply is
//!   not walked.
//! * In a `LEFT JOIN ... ON` that COUNTS or MAPS (`expand_cluster_nodes`'s
//!   degree, `compound_neighbors`' projection onto a parent compound), the
//!   predicate goes in the `ON`: in `WHERE` it would drop the left row, a
//!   readable claim, whenever every edge it has is hidden.
//! * Inside a `NOT EXISTS` that CLASSIFIES a readable row (`standalone_nodes`,
//!   `center_atoms`), the predicate goes inside it. A hidden edge then no
//!   longer changes the classification, which is the point: the row being
//!   classified is already readable, so no unreadable row is admitted by the
//!   suppression failing to fire. This is NOT the fail-open shape the
//!   `visibility.rs` module doc warns about, where a filtered `LEFT JOIN` is
//!   used to SUPPRESS a row that must stay suppressed.
//!
//! [`cluster_overview`]: GraphViewRepository::cluster_overview
//! [`cluster_overview_edges`]: GraphViewRepository::cluster_overview_edges
//! [`cluster_visible_size`]: GraphViewRepository::cluster_visible_size
//! [`theme_neighborhoods`]: GraphViewRepository::theme_neighborhoods
//! [`theme_neighborhood_edges`]: GraphViewRepository::theme_neighborhood_edges
//! [`subgraph_edges`]: GraphViewRepository::subgraph_edges
//! [`expand_cluster_nodes`]: GraphViewRepository::expand_cluster_nodes
//! [`neighborhood_compound_nodes`]: GraphViewRepository::neighborhood_compound_nodes
//! [`neighborhood_atomic_nodes`]: GraphViewRepository::neighborhood_atomic_nodes
//! [`neighborhood_compound_groups`]: GraphViewRepository::neighborhood_compound_groups
//! [`compound_neighbors`]: GraphViewRepository::compound_neighbors
//! [`neighborhood_induced_edges`]: GraphViewRepository::neighborhood_induced_edges
//! [`neighborhood_direct_edges`]: GraphViewRepository::neighborhood_direct_edges
//! [`neighborhood_structural_edges`]: GraphViewRepository::neighborhood_structural_edges
//! [`neighborhood_atomic_edges`]: GraphViewRepository::neighborhood_atomic_edges
//! [`Viewer::edge_predicate_fragment`]: crate::visibility::Viewer::edge_predicate_fragment

use tracing::instrument;
use uuid::Uuid;

use crate::errors::DbError;
use crate::repos::edge::other_end_readable;
use crate::visibility::Viewer;

/// A graph node as the visualisation endpoints render it.
///
/// `label` is `COALESCE(claims.content, id::text)` — i.e. claim content.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct GraphNodeRow {
    pub id: Uuid,
    pub label: String,
    pub entity_type: String,
    pub pignistic_prob: Option<f64>,
    pub frame_id: Option<Uuid>,
    pub cluster_id: Option<Uuid>,
    pub conflict_k: Option<f64>,
}

/// One cluster of a Louvain run, aggregated over the members the viewer can
/// read (backlog 82d84fc9). No field is the stored `graph_clusters` value.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct ClusterSummaryRow {
    pub cluster_id: Uuid,
    /// The dominant frame id as text, else `unframed` in a degraded run, else
    /// `cluster-K`, K being the cluster's position in THIS viewer's list. The
    /// spellings are the clustering job's; the stored label is computed over
    /// every member, so it is never returned.
    pub label: String,
    /// Members the viewer can read; always >= 1.
    pub size: i32,
    /// Mean `pignistic_prob` of those members that have one.
    pub mean_betp: Option<f64>,
    /// The frame most of those members carry, each member counted under its
    /// lowest readable frame id, as the clustering job does.
    pub dominant_frame_id: Option<Uuid>,
}

/// The clusters [`GraphViewRepository::cluster_overview`] selected.
#[derive(Debug, Clone)]
pub struct ClusterOverviewPage {
    pub clusters: Vec<ClusterSummaryRow>,
    /// Every cluster of the run with a readable member, before `min_size` and
    /// `limit`.
    pub total: i64,
}

/// [`GraphViewRepository::cluster_overview`]'s SQL row: a cluster, or the
/// all-NULL sentinel that carries `total` when no cluster was selected.
#[derive(Debug, sqlx::FromRow)]
struct ClusterOverviewSqlRow {
    total: i64,
    cluster_id: Option<Uuid>,
    label: Option<String>,
    size: Option<i32>,
    mean_betp: Option<f64>,
    dominant_frame_id: Option<Uuid>,
}

/// An inter-cluster edge: `a < b`, and `weight` counts the edges the viewer
/// can read between members of `a` and `b` the viewer can read.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ClusterEdgeRow {
    pub a: Uuid,
    pub b: Uuid,
    pub weight: i32,
}

/// An edge between two nodes of a cluster expansion.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ClusterNodeEdgeRow {
    pub source_id: Uuid,
    pub target_id: Uuid,
    pub relationship: String,
    /// Whether `relationship` is in the caller's allowlist.
    pub is_allowed: bool,
}

/// A node of an atomic (claim-level) neighborhood expansion.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AtomicNodeRow {
    pub id: Uuid,
    pub label: String,
    pub compound_id: Option<Uuid>,
    pub pignistic_prob: Option<f64>,
    pub frame_id: Option<Uuid>,
}

/// A node of a compound-mode neighborhood expansion: either a compound (a
/// claim with `decomposes_to` children in the neighborhood, or a member with
/// children anywhere) or a standalone claim.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct CompoundNodeRow {
    pub id: Uuid,
    pub label: String,
    pub kind: String,
    pub atom_count: i32,
    pub pignistic_prob: Option<f64>,
    pub frame_id: Option<Uuid>,
}

/// A claim node in a `load_subgraph_conn` response.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SubgraphClaimRow {
    pub id: Uuid,
    pub content: String,
    pub truth_value: f64,
    pub confidence: Option<f64>,
    pub methodology: Option<String>,
    pub belief: Option<f64>,
    pub plausibility: Option<f64>,
    pub pignistic_prob: Option<f64>,
    pub mass_on_missing: Option<f64>,
}

/// An evidence node in a `load_subgraph_conn` response.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SubgraphEvidenceRow {
    pub id: Uuid,
    pub source_url: Option<String>,
    pub properties: serde_json::Value,
}

/// A theme as `GET /api/v1/graph/themes/:id/expand` sees it: its stored label
/// and the number of its CURRENT members the viewer can read.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ThemeVisibleSummaryRow {
    /// `claim_themes.label`, cut to 200 characters. Stored, not
    /// viewer-derived: the theme scripts build it from public members only.
    pub label: String,
    /// Current members of the theme the viewer can read; always >= 1.
    pub visible_members: i64,
}

/// One neighbourhood of a theme expansion, aggregated over the members the
/// viewer can read (backlog 01e0b839).
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ThemeNeighborhoodRow {
    pub id: Uuid,
    /// `graph_neighborhoods.label` once `scripts/label_themes_llm.py
    /// --neighborhoods` has named it from public members only. A stored
    /// positional placeholder (`neighborhood-N`) or a bare UUID (the dominant
    /// frame id an older clustering job stored, computed over private members
    /// too) is never returned: it is re-emitted as `neighborhood-K`, K being
    /// the row's position in THIS viewer's list, so neither the frame nor a
    /// gap left by a hidden neighbourhood reaches the caller.
    pub label: String,
    /// Current members the viewer can read, never the stored `size`.
    pub size: i32,
    /// Mean `pignistic_prob` of those members, never the stored mean.
    pub mean_betp: Option<f64>,
    /// The frame most of those members carry (each member counted under its
    /// lowest frame id, as the clustering job does), never the stored one.
    pub dominant_frame_id: Option<Uuid>,
}

/// An inter-neighbourhood edge of a theme expansion: `a < b`, and `weight` is
/// the summed `forward_strength` of the edges the viewer can read between
/// members of `a` and `b` the viewer can read.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ThemeNeighborhoodEdgeRow {
    pub a: Uuid,
    pub b: Uuid,
    pub weight: f64,
}

/// An edge in a `load_subgraph_conn` response.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SubgraphEdgeRow {
    pub id: Uuid,
    pub source_id: Uuid,
    pub target_id: Uuid,
    pub source_type: String,
    pub target_type: String,
    pub relationship: String,
    pub properties: serde_json::Value,
}

/// A parent compound and the neighborhood atoms it decomposes to.
/// Result row for [`GraphViewRepository::subgraph_traces`].
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SubgraphTraceRow {
    pub id: Uuid,
    pub methodology: String,
    pub confidence: f64,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct CompoundGroupRow {
    pub compound_id: Uuid,
    pub label: String,
    pub member_atom_ids: Vec<Uuid>,
}

/// An epistemic edge between two nodes of a neighborhood expansion, for
/// [`GraphViewRepository::neighborhood_direct_edges`] and
/// [`GraphViewRepository::neighborhood_atomic_edges`].
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct NeighborhoodEdgeRow {
    pub source_id: Uuid,
    pub target_id: Uuid,
    pub relationship: String,
}

/// A compound-to-compound edge induced from atom-level edges, for
/// [`GraphViewRepository::neighborhood_induced_edges`].
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct InducedEdgeRow {
    pub source: Uuid,
    pub target: Uuid,
    pub relationship: String,
    pub strength: f64,
    pub atom_edge_count: i32,
}

/// A structural link between two compounds, for
/// [`GraphViewRepository::neighborhood_structural_edges`].
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct StructuralEdgeRow {
    pub source: Uuid,
    pub target: Uuid,
    pub kind: String,
    pub atom_count: i64,
}

/// A neighbouring compound in the compound-neighborhood projection.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct CompoundNeighborRow {
    pub id: Uuid,
    pub content: String,
    pub relationship: String,
    pub atom_edge_count: i64,
    pub total_strength: f64,
    pub pignistic_prob: Option<f64>,
}

/// The node table `POST /api/v1/graph/query` anchors on (a closed set: no
/// caller string ever reaches a table name).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GqlNodeTable {
    Claims,
    Evidence,
    Agents,
    ReasoningTraces,
}

impl GqlNodeTable {
    const fn table(self) -> &'static str {
        match self {
            Self::Claims => "claims",
            Self::Evidence => "evidence",
            Self::Agents => "agents",
            Self::ReasoningTraces => "reasoning_traces",
        }
    }

    /// `agents` carries no tenancy columns (it is not in migration 062's
    /// `tier_a`), so it is the one anchor with no predicate to splice.
    const fn tenanted(self) -> bool {
        !matches!(self, Self::Agents)
    }
}

/// A column a graph-query condition may name.
#[derive(Debug, Clone, PartialEq)]
pub enum GqlColumn {
    TruthValue,
    /// `properties->>'confidence'` as a finite number; NULL (no match) when it
    /// is not one, as in [`GraphViewRepository::subgraph_claims`].
    Confidence,
    /// `properties->>'<name>'`; `name` must be ASCII alphanumeric or `_`.
    /// Against a number it is read as [`Self::Confidence`] is, and a value that
    /// is no finite number matches nothing. Against a boolean only `=` is
    /// defined, and matches the text `true` or `false`.
    Property(String),
}

/// `properties->>'<name>'` as a finite `float8`, NULL when it is not one. `name`
/// is written into the statement, so the caller has checked its characters.
fn finite_number_property(name: &str) -> String {
    let text = format!("properties->>'{name}'");
    format!(
        "CASE WHEN NOT pg_input_is_valid({text}, 'float8') THEN NULL \
         WHEN abs(({text})::float8) < 'Infinity' THEN ({text})::float8 END"
    )
}

/// A graph-query comparison operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GqlOp {
    Eq,
    Gt,
    Lt,
    Gte,
    Lte,
}

/// A graph-query comparison value. Numbers and text are bound; a boolean is
/// written into the statement (it is one of two fixed tokens).
#[derive(Debug, Clone, PartialEq)]
pub enum GqlValue {
    Number(f64),
    Text(String),
    Bool(bool),
}

/// One `WHERE` condition on the anchor table.
#[derive(Debug, Clone, PartialEq)]
pub struct GqlCondition {
    pub column: GqlColumn,
    pub op: GqlOp,
    pub value: GqlValue,
}

/// Which way a graph-query walk follows `edges`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GqlDirection {
    Outgoing,
    Incoming,
    Any,
}

/// The `edges` walk of a graph query with an edge pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GqlWalk<'a> {
    /// Already checked against the route's relationship allowlist; bound, not
    /// written into the statement.
    pub relationship: Option<&'a str>,
    pub direction: GqlDirection,
    pub min_hops: usize,
    pub max_hops: usize,
}

/// Reads for the graph-visualisation endpoints.
pub struct GraphViewRepository;

impl GraphViewRepository {
    /// The clusters of run `run_id` that hold at least one member the viewer
    /// can read, by `size DESC, cluster_id`, every aggregate recomputed over
    /// those members (backlog 82d84fc9).
    ///
    /// `graph_clusters` is not read: its `size`, `mean_betp`,
    /// `dominant_frame_id` and `label` are computed by the clustering job over
    /// EVERY member. `min_size` and `limit` compare the recomputed size, so
    /// neither which clusters come back nor their order depends on a member
    /// the viewer cannot read, and a cluster with no readable member is absent
    /// and not in `total`.
    ///
    /// The members are the run's own: a claim superseded since the run still
    /// counts, as it is still a node of [`Self::expand_cluster_nodes`].
    /// `degraded` is the run's flag; it only picks the frameless label.
    ///
    /// With a `limit`, counting the readable members chooses the page, and only
    /// the page's members are then given a frame: by one probe each while they
    /// are at most an eighth of the run's readable members, by one pass over
    /// `claim_frames` when they are more (a probe costs several times a pass's
    /// share). Without a `limit`, a single pass aggregates everything. All give
    /// the same rows. The stored `graph_clusters.size` does not preselect
    /// candidates: `total` needs the count over every readable member anyway,
    /// and a stored size below the readable one would drop a cluster that
    /// belongs on the page. The LEFT JOIN from a one-row relation keeps `total`
    /// when `min_size` selects nothing.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn cluster_overview<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        run_id: Uuid,
        degraded: bool,
        min_size: Option<i32>,
        limit: Option<i64>,
    ) -> Result<ClusterOverviewPage, DbError> {
        let sql = if limit.is_some() {
            viewer.splice(
                "WITH members AS MATERIALIZED (
                    SELECT m.cluster_id, m.claim_id, c.pignistic_prob
                    FROM claim_cluster_membership m
                    JOIN claims c ON c.id = m.claim_id
                    WHERE m.run_id = $1 /* {VISIBILITY:m} */ /* {VISIBILITY:c} */
                ),
                sizes AS MATERIALIZED (
                    SELECT cluster_id, COUNT(*)::int4 AS size
                    FROM members
                    GROUP BY cluster_id
                ),
                page AS MATERIALIZED (
                    SELECT cluster_id, size,
                           row_number() OVER (ORDER BY size DESC, cluster_id) AS pos
                    FROM (
                        SELECT cluster_id, size FROM sizes
                        WHERE $3::int4 IS NULL OR size >= $3::int4
                        ORDER BY size DESC, cluster_id
                        LIMIT $4::int8
                    ) top
                ),
                gate AS MATERIALIZED (
                    -- Does the page hold more than an eighth of the members?
                    SELECT COALESCE((SELECT SUM(size) FROM page), 0) * 8
                             > (SELECT COUNT(*) FROM members) AS wide
                ),
                readable_frames AS MATERIALIZED (
                    SELECT fr.id FROM frames fr WHERE true /* {VISIBILITY:fr} */
                ),
                by_frame AS (
                    -- A narrow page: one index probe per member for its frame.
                    SELECT p.cluster_id, p.size, p.pos, f.frame_id,
                           COUNT(*) AS members,
                           SUM(m.pignistic_prob) AS betp_sum,
                           COUNT(m.pignistic_prob) AS betp_count
                    FROM page p
                    JOIN members m ON m.cluster_id = p.cluster_id
                    LEFT JOIN LATERAL (
                        SELECT cf.frame_id
                        FROM claim_frames cf
                        WHERE cf.claim_id = m.claim_id
                          AND cf.frame_id IN (SELECT id FROM readable_frames)
                          /* {VISIBILITY:cf} */
                        ORDER BY cf.frame_id
                        LIMIT 1
                    ) f ON true
                    WHERE NOT (SELECT wide FROM gate)
                    GROUP BY p.cluster_id, p.size, p.pos, f.frame_id
                    UNION ALL
                    -- A wide page: every claim's frame in one pass, then a join.
                    SELECT p.cluster_id, p.size, p.pos, f.frame_id,
                           COUNT(*), SUM(m.pignistic_prob), COUNT(m.pignistic_prob)
                    FROM page p
                    JOIN members m ON m.cluster_id = p.cluster_id
                    LEFT JOIN (
                        SELECT DISTINCT ON (cf.claim_id) cf.claim_id, cf.frame_id
                        FROM claim_frames cf
                        WHERE cf.frame_id IN (SELECT id FROM readable_frames)
                          /* {VISIBILITY:cf} */
                        ORDER BY cf.claim_id, cf.frame_id
                    ) f ON f.claim_id = m.claim_id
                    WHERE (SELECT wide FROM gate)
                    GROUP BY p.cluster_id, p.size, p.pos, f.frame_id
                ),
                agg AS (
                    SELECT cluster_id, size, pos,
                           (SUM(betp_sum) / NULLIF(SUM(betp_count), 0)::float8)::float8 AS mean_betp,
                           (array_agg(frame_id ORDER BY members DESC, frame_id)
                                FILTER (WHERE frame_id IS NOT NULL))[1] AS dominant_frame_id
                    FROM by_frame
                    GROUP BY cluster_id, size, pos
                )
                SELECT (SELECT COUNT(*) FROM sizes)::int8 AS total,
                       a.cluster_id,
                       CASE WHEN a.cluster_id IS NULL THEN NULL
                            WHEN a.dominant_frame_id IS NOT NULL THEN a.dominant_frame_id::text
                            WHEN $2::bool THEN 'unframed'
                            ELSE 'cluster-' || a.pos
                       END AS label,
                       a.size, a.mean_betp, a.dominant_frame_id
                FROM (SELECT 1) AS one
                LEFT JOIN agg a ON true
                ORDER BY a.pos",
                5,
            )
        } else {
            // Every cluster is on the page, so choosing it first only adds a
            // second read of the members. `LIMIT NULL` is `LIMIT ALL`.
            viewer.splice(
                "WITH by_frame AS (
                    SELECT m.cluster_id, f.frame_id,
                           COUNT(*) AS members,
                           SUM(c.pignistic_prob) AS betp_sum,
                           COUNT(c.pignistic_prob) AS betp_count
                    FROM claim_cluster_membership m
                    JOIN claims c ON c.id = m.claim_id
                    LEFT JOIN (
                        SELECT DISTINCT ON (cf.claim_id) cf.claim_id, cf.frame_id
                        FROM claim_frames cf
                        JOIN frames fr ON fr.id = cf.frame_id
                        WHERE true /* {VISIBILITY:cf} */ /* {VISIBILITY:fr} */
                        ORDER BY cf.claim_id, cf.frame_id
                    ) f ON f.claim_id = c.id
                    WHERE m.run_id = $1 /* {VISIBILITY:m} */ /* {VISIBILITY:c} */
                    GROUP BY m.cluster_id, f.frame_id
                ),
                agg AS (
                    SELECT cluster_id,
                           SUM(members)::int4 AS size,
                           (SUM(betp_sum) / NULLIF(SUM(betp_count), 0)::float8)::float8 AS mean_betp,
                           (array_agg(frame_id ORDER BY members DESC, frame_id)
                                FILTER (WHERE frame_id IS NOT NULL))[1] AS dominant_frame_id
                    FROM by_frame
                    GROUP BY cluster_id
                ),
                ranked AS (
                    SELECT cluster_id, size, mean_betp, dominant_frame_id,
                           row_number() OVER (ORDER BY size DESC, cluster_id) AS pos
                    FROM agg
                ),
                page AS (
                    SELECT * FROM ranked
                    WHERE $3::int4 IS NULL OR size >= $3::int4
                    ORDER BY pos
                    LIMIT $4::int8
                )
                SELECT (SELECT COUNT(*) FROM ranked)::int8 AS total,
                       p.cluster_id,
                       CASE WHEN p.cluster_id IS NULL THEN NULL
                            WHEN p.dominant_frame_id IS NOT NULL THEN p.dominant_frame_id::text
                            WHEN $2::bool THEN 'unframed'
                            ELSE 'cluster-' || p.pos
                       END AS label,
                       p.size, p.mean_betp, p.dominant_frame_id
                FROM (SELECT 1) AS one
                LEFT JOIN page p ON true
                ORDER BY p.pos",
                5,
            )
        };
        let mut q = sqlx::query_as::<_, ClusterOverviewSqlRow>(&sql)
            .bind(run_id)
            .bind(degraded)
            .bind(min_size)
            .bind(limit);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        let rows = q.fetch_all(executor).await?;
        let total = rows.first().map_or(0, |r| r.total);
        let clusters = rows
            .into_iter()
            .filter_map(|r| match (r.cluster_id, r.label, r.size) {
                (Some(cluster_id), Some(label), Some(size)) => Some(ClusterSummaryRow {
                    cluster_id,
                    label,
                    size,
                    mean_betp: r.mean_betp,
                    dominant_frame_id: r.dominant_frame_id,
                }),
                // The empty-page sentinel of the LEFT JOIN.
                _ => None,
            })
            .collect();
        Ok(ClusterOverviewPage { clusters, total })
    }

    /// Edges between the clusters of run `run_id`, heaviest first, counted
    /// live over what the viewer can read: both endpoint claims and their
    /// membership rows carry a claim marker and the edge an edge marker. Only
    /// edges in force count: one retired through `valid_to` adds nothing. The
    /// stored `cluster_edges` is NOT read; its weights count every edge
    /// (backlog 82d84fc9).
    ///
    /// `relationships` is the clustering job's edge set, so a viewer who can
    /// read everything gets the weights the job stored. The job stores none
    /// for a degraded run; do not call this for one. `among` keeps only the
    /// edges between two of the given clusters.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer, relationships, among))]
    pub async fn cluster_overview_edges<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        run_id: Uuid,
        relationships: &[&str],
        among: Option<&[Uuid]>,
        limit: Option<i64>,
    ) -> Result<Vec<ClusterEdgeRow>, DbError> {
        let sql = viewer.splice(
            "SELECT LEAST(ma.cluster_id, mb.cluster_id) AS a,
                    GREATEST(ma.cluster_id, mb.cluster_id) AS b,
                    COUNT(*)::int4 AS weight
             FROM edges e
             JOIN claim_cluster_membership ma ON ma.claim_id = e.source_id AND ma.run_id = $1
             JOIN claims ca ON ca.id = ma.claim_id
             JOIN claim_cluster_membership mb ON mb.claim_id = e.target_id AND mb.run_id = $1
             JOIN claims cb ON cb.id = mb.claim_id
             WHERE e.relationship = ANY($2)
               AND (e.valid_to IS NULL OR e.valid_to > now())
               AND ma.cluster_id <> mb.cluster_id
               AND ($3::uuid[] IS NULL
                    OR (ma.cluster_id IN (SELECT unnest($3::uuid[]))
                        AND mb.cluster_id IN (SELECT unnest($3::uuid[]))))
               /* {VISIBILITY:ma} */ /* {VISIBILITY:ca} */
               /* {VISIBILITY:mb} */ /* {VISIBILITY:cb} */
               /* {EDGE_VISIBILITY:e} */
             GROUP BY 1, 2
             ORDER BY weight DESC, a, b
             LIMIT $4::int8",
            5,
        );
        let mut q = sqlx::query_as::<_, ClusterEdgeRow>(&sql)
            .bind(run_id)
            .bind(relationships)
            .bind(among)
            .bind(limit);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// How many members of `cluster_id` in run `run_id` the viewer can read:
    /// the size [`Self::cluster_overview`] reports, and the number of nodes
    /// [`Self::expand_cluster_nodes`] returns under an unlimited budget. `0`
    /// covers an unknown cluster and one with no readable member alike, so a
    /// caller that answers 404 on it discloses neither.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn cluster_visible_size<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        cluster_id: Uuid,
        run_id: Uuid,
    ) -> Result<i64, DbError> {
        let sql = viewer.splice(
            "SELECT COUNT(*)::int8
             FROM claim_cluster_membership m
             JOIN claims c ON c.id = m.claim_id
             WHERE m.cluster_id = $1 AND m.run_id = $2
               /* {VISIBILITY:m} */ /* {VISIBILITY:c} */",
            3,
        );
        let mut q = sqlx::query_scalar::<_, i64>(&sql)
            .bind(cluster_id)
            .bind(run_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_one(executor).await?)
    }

    /// Nodes of one cluster in the latest graph-cluster run, ordered by
    /// allowlisted-relationship degree then pignistic probability.
    ///
    /// Backs `GET /api/v1/graph/clusters/:id/expand`. `degree_relationships`
    /// is the relationship allowlist used for the degree ordering.
    ///
    /// The degree counts only in-force edges the viewer can read, onto a node
    /// the viewer can read: the order is served, and it must not follow a link
    /// that is not. The checks are in the `LEFT JOIN`'s `ON`, not in `WHERE`: a
    /// member whose every edge is left out keeps a degree of 0 instead of being
    /// dropped.
    ///
    /// The degree counts FACTS, not rows: one `(source, target, relationship)`
    /// counts once however many rows store it. The default allowlist includes
    /// `asserts`, and the document ingest keeps one marked `agent -asserts->`
    /// / `paper -asserts->` row per ingest principal (`crate::ingest_written`),
    /// so counting rows would rank a claim higher each time another principal
    /// ingests its document (backlog 11402482). The `FILTER` keeps a member
    /// with no readable edge at 0: the LEFT JOIN's all-NULL row is not a fact.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer, degree_relationships))]
    pub async fn expand_cluster_nodes<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        cluster_id: Uuid,
        run_id: Uuid,
        degree_relationships: &[String],
        budget: i64,
    ) -> Result<Vec<GraphNodeRow>, DbError> {
        let far_end = other_end_readable(viewer, "m.claim_id");
        let sql = viewer.splice(
            &format!(
                "WITH degree AS (
                SELECT m.claim_id,
                       COUNT(DISTINCT (e.source_id, e.target_id, e.relationship))
                           FILTER (WHERE e.id IS NOT NULL) AS deg
                FROM claim_cluster_membership m
                LEFT JOIN edges e ON (e.source_id = m.claim_id OR e.target_id = m.claim_id)
                                  AND e.relationship = ANY($3)
                                  AND (e.valid_to IS NULL OR e.valid_to > now())
                                  /* {{EDGE_VISIBILITY:e}} */{far_end}
                WHERE m.cluster_id = $1 AND m.run_id = $2 /* {{VISIBILITY:m}} */
                GROUP BY m.claim_id
            )
            SELECT c.id,
                   COALESCE(c.content, c.id::text) AS label,
                   'claim'::text AS entity_type,
                   c.pignistic_prob,
                   (SELECT cf.frame_id FROM claim_frames cf
                    JOIN frames fr ON fr.id = cf.frame_id
                    WHERE cf.claim_id = c.id /* {{VISIBILITY:cf}} */ /* {{VISIBILITY:fr}} */
                    ORDER BY cf.frame_id LIMIT 1) AS frame_id,
                   $1::uuid AS cluster_id,
                   NULL::float8 AS conflict_k
            FROM degree d
            JOIN claims c ON c.id = d.claim_id
            WHERE true /* {{VISIBILITY:c}} */
            ORDER BY d.deg DESC NULLS LAST, c.pignistic_prob DESC NULLS LAST
            LIMIT $4"
            ),
            5,
        );
        let mut q = sqlx::query_as::<_, GraphNodeRow>(&sql)
            .bind(cluster_id)
            .bind(run_id)
            .bind(degree_relationships)
            .bind(budget);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// Every in-force edge the viewer can read between two of `node_ids`, each
    /// tagged with whether its relationship is in `allowlist` (`None` allows
    /// all). The row has no `valid_to`, so a retired edge is left out rather
    /// than drawn as live.
    ///
    /// The edge carries its own marker: an edge between two readable claims
    /// can itself be private, and then neither the edge nor its count may be
    /// served. Pass the ids [`Self::expand_cluster_nodes`] returned; the
    /// endpoints are not checked here.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer, node_ids, allowlist))]
    pub async fn cluster_node_edges<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        node_ids: &[Uuid],
        allowlist: Option<&[String]>,
    ) -> Result<Vec<ClusterNodeEdgeRow>, DbError> {
        let sql = viewer.splice(
            "SELECT e.source_id, e.target_id, e.relationship,
                    ($2::text[] IS NULL OR e.relationship = ANY($2::text[])) AS is_allowed
             FROM edges e
             WHERE e.source_id = ANY($1) AND e.target_id = ANY($1)
               AND (e.valid_to IS NULL OR e.valid_to > now())
               /* {EDGE_VISIBILITY:e} */",
            3,
        );
        let mut q = sqlx::query_as::<_, ClusterNodeEdgeRow>(&sql)
            .bind(node_ids)
            .bind(allowlist);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// The theme's stored label and its count of current members the viewer
    /// can read, or `None` when the theme does not exist OR the viewer can
    /// read none of its current members. The two are deliberately one answer
    /// (the caller's 404): a theme's existence and label are only shown to a
    /// viewer who can read one of its members, as in
    /// `ClaimThemeRepository::overview_page`.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn theme_visible_summary<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        theme_id: Uuid,
    ) -> Result<Option<ThemeVisibleSummaryRow>, DbError> {
        let sql = viewer.splice(
            "SELECT left(t.label, 200) AS label, COUNT(c.id)::int8 AS visible_members
             FROM claim_themes t
             JOIN claims c ON c.theme_id = t.id AND c.is_current /* {VISIBILITY:c} */
             WHERE t.id = $1
             GROUP BY t.id, t.label",
            2,
        );
        let mut q = sqlx::query_as::<_, ThemeVisibleSummaryRow>(&sql).bind(theme_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_optional(executor).await?)
    }

    /// The neighbourhoods of `theme_id` in run `run_id` that hold at least one
    /// current member the viewer can read, largest (by readable members)
    /// first, at most `budget`.
    ///
    /// Every aggregate is recomputed over the readable members only. The
    /// stored `size`, `mean_betp` and `dominant_frame_id` are computed by the
    /// clustering job over ALL members, so returning them would tell a viewer
    /// how many private members a neighbourhood has and leak their mean
    /// pignistic probability. The membership row, the claim, the
    /// `claim_frames` row and the frame all carry a marker (all are tier-A).
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn theme_neighborhoods<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        run_id: Uuid,
        theme_id: Uuid,
        budget: i64,
    ) -> Result<Vec<ThemeNeighborhoodRow>, DbError> {
        let sql = viewer.splice(
            "WITH members AS (
                SELECT m.neighborhood_id,
                       c.pignistic_prob,
                       (SELECT cf.frame_id FROM claim_frames cf
                        JOIN frames fr ON fr.id = cf.frame_id
                        WHERE cf.claim_id = c.id /* {VISIBILITY:cf} */ /* {VISIBILITY:fr} */
                        ORDER BY cf.frame_id LIMIT 1) AS frame_id
                FROM graph_neighborhoods n
                JOIN claim_neighborhood_membership m
                  ON m.neighborhood_id = n.id AND m.run_id = n.run_id
                JOIN claims c ON c.id = m.claim_id
                WHERE n.run_id = $1 AND n.theme_id = $2 AND c.is_current
                  /* {VISIBILITY:m} */ /* {VISIBILITY:c} */
            ),
            agg AS (
                SELECT neighborhood_id,
                       COUNT(*)::int4 AS size,
                       AVG(pignistic_prob)::float8 AS mean_betp
                FROM members
                GROUP BY neighborhood_id
            )
            SELECT n.id,
                   CASE WHEN n.label ~ '^neighborhood-[0-9]+$'
                          OR n.label ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                        THEN 'neighborhood-' || row_number() OVER (ORDER BY a.size DESC, n.id)
                        ELSE n.label
                   END AS label,
                   a.size, a.mean_betp,
                   (SELECT mb.frame_id FROM members mb
                    WHERE mb.neighborhood_id = a.neighborhood_id AND mb.frame_id IS NOT NULL
                    GROUP BY mb.frame_id
                    ORDER BY COUNT(*) DESC, mb.frame_id
                    LIMIT 1) AS dominant_frame_id
            FROM agg a
            JOIN graph_neighborhoods n ON n.id = a.neighborhood_id
            ORDER BY a.size DESC, n.id
            LIMIT $3",
            4,
        );
        let mut q = sqlx::query_as::<_, ThemeNeighborhoodRow>(&sql)
            .bind(run_id)
            .bind(theme_id)
            .bind(budget);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// Inter-neighbourhood edges among `neighborhood_ids` in run `run_id`,
    /// summed live over what the viewer can read: both endpoint claims and
    /// their membership rows carry a claim marker and the edge an edge
    /// marker, so a private member or a private edge contributes no weight
    /// and a pair joined only through them has no edge. An edge retired through
    /// `valid_to` contributes nothing either. Same canonical pair
    /// and `forward_strength > 0` rule as the clustering job's stored
    /// `neighborhood_edges`, which is NOT read (its weights count every
    /// edge).
    ///
    /// Precondition: pass the ids [`Self::theme_neighborhoods`] returned.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer, neighborhood_ids))]
    pub async fn theme_neighborhood_edges<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        run_id: Uuid,
        neighborhood_ids: &[Uuid],
    ) -> Result<Vec<ThemeNeighborhoodEdgeRow>, DbError> {
        let sql = viewer.splice(
            "SELECT LEAST(ma.neighborhood_id, mb.neighborhood_id) AS a,
                    GREATEST(ma.neighborhood_id, mb.neighborhood_id) AS b,
                    SUM(COALESCE(ft.forward_strength, 0))::float8 AS weight
             FROM claim_neighborhood_membership ma
             JOIN claims ca ON ca.id = ma.claim_id
             JOIN edges e ON e.source_id = ma.claim_id
             JOIN claim_neighborhood_membership mb
               ON mb.claim_id = e.target_id AND mb.run_id = ma.run_id
             JOIN claims cb ON cb.id = mb.claim_id
             LEFT JOIN LATERAL edge_to_factor_type(e.relationship) ft ON true
             WHERE ma.run_id = $1
               AND ma.neighborhood_id = ANY($2)
               AND mb.neighborhood_id = ANY($2)
               AND ma.neighborhood_id <> mb.neighborhood_id
               AND ca.is_current AND cb.is_current
               AND (e.valid_to IS NULL OR e.valid_to > now())
               /* {VISIBILITY:ma} */ /* {VISIBILITY:ca} */
               /* {VISIBILITY:mb} */ /* {VISIBILITY:cb} */
               /* {EDGE_VISIBILITY:e} */
             GROUP BY 1, 2
             HAVING SUM(COALESCE(ft.forward_strength, 0)) > 0
             ORDER BY 1, 2",
            3,
        );
        let mut q = sqlx::query_as::<_, ThemeNeighborhoodEdgeRow>(&sql)
            .bind(run_id)
            .bind(neighborhood_ids);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// Whether `neighborhood_id` belongs to run `run_id` and holds at least one
    /// member the viewer can read. `false` covers an unknown neighborhood and
    /// an unreadable one alike, so a caller that answers 404 on it gives one
    /// answer for both.
    ///
    /// Both the membership row and the claim carry a marker, as in the node
    /// projections below.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn neighborhood_is_readable<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        neighborhood_id: Uuid,
        run_id: Uuid,
    ) -> Result<bool, DbError> {
        let sql = viewer.splice(
            "SELECT EXISTS (
                SELECT 1
                FROM graph_neighborhoods n
                JOIN claim_neighborhood_membership m ON m.neighborhood_id = n.id
                JOIN claims c ON c.id = m.claim_id
                WHERE n.id = $1 AND n.run_id = $2
                  /* {VISIBILITY:m} */ /* {VISIBILITY:c} */
             )",
            3,
        );
        let mut q = sqlx::query_scalar::<_, bool>(&sql)
            .bind(neighborhood_id)
            .bind(run_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_one(executor).await?)
    }

    /// Compound-mode nodes of one precomputed neighborhood: each compound that
    /// owns atoms in the neighborhood, each member that is itself a compound
    /// (a readable child, in the neighborhood or not), plus each standalone
    /// atom. So every readable member is served as itself or through a parent.
    /// `atom_count` counts atoms in the neighborhood, so it is 0 for a member
    /// whose children are all outside it.
    ///
    /// Both arms of the `UNION ALL` project `claims.content` as `label`, so
    /// **both** carry a visibility marker. A predicate on only one arm would
    /// look filtered in review and leak through the other — which is why the
    /// marker is written per-`FROM`, not per-statement.
    ///
    /// The `atoms` CTE joins `claims` and carries `{VISIBILITY:ac}` as well as
    /// the membership marker, so `atom_count` counts only atoms the viewer can
    /// read (`F-atom-count-cardinality`). The membership row normally inherits
    /// its claim's tenancy, but the count must not depend on that: a bare count
    /// of unreadable atoms is a cardinality oracle, the shape
    /// `MassFunctionRepository::count_for_claim` documents.
    ///
    /// Every `edges` read carries `{EDGE_VISIBILITY:e}`, including the two
    /// `NOT EXISTS` probes in `standalone_nodes`: an atom whose only
    /// `decomposes_to` edge is hidden is served as standalone, exactly as if
    /// the edge did not exist. Unfiltered, the probe would drop that readable
    /// atom from the response, and its absence would tell the viewer a hidden
    /// edge exists.
    ///
    /// The two probes also require the claim at the edge's other end to be
    /// readable: a compound the viewer cannot read is not served, so its atom
    /// is served as standalone rather than not at all.
    ///
    /// `frame_id` is the lowest of the claim's frames the viewer can read, by
    /// the `claim_frames` row and by the frame itself, as in
    /// [`Self::theme_neighborhoods`].
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn neighborhood_compound_nodes<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        neighborhood_id: Uuid,
    ) -> Result<Vec<CompoundNodeRow>, DbError> {
        let sql = viewer.splice(
            r#"
            WITH atoms AS (
                SELECT m.claim_id
                FROM claim_neighborhood_membership m
                JOIN claims ac ON ac.id = m.claim_id
                WHERE m.neighborhood_id = $1 /* {VISIBILITY:m} */ /* {VISIBILITY:ac} */
            ),
            compound_to_atoms AS (
                SELECT e.source_id AS compound_id, e.target_id AS atom_id
                FROM edges e
                JOIN atoms a ON a.claim_id = e.target_id
                WHERE e.relationship = 'decomposes_to'
                  AND (e.valid_to IS NULL OR e.valid_to > now())
                  /* {EDGE_VISIBILITY:e} */
            ),
            member_compounds AS (
                SELECT DISTINCT a.claim_id AS id
                FROM atoms a
                JOIN edges ch ON ch.source_id = a.claim_id
                JOIN claims cc ON cc.id = ch.target_id
                WHERE ch.relationship = 'decomposes_to'
                  AND (ch.valid_to IS NULL OR ch.valid_to > now())
                  /* {EDGE_VISIBILITY:ch} */ /* {VISIBILITY:cc} */
            ),
            compound_nodes AS (
                -- COUNT(atom_id): a member_compounds row adds no atom.
                SELECT x.id, COUNT(x.atom_id)::int AS atom_count
                FROM (SELECT compound_id AS id, atom_id FROM compound_to_atoms
                      UNION ALL
                      SELECT id, NULL FROM member_compounds) x
                GROUP BY x.id
            ),
            standalone_nodes AS (
                SELECT a.claim_id AS id
                FROM atoms a
                WHERE NOT EXISTS (SELECT 1 FROM edges e JOIN claims pc ON pc.id = e.source_id WHERE e.target_id = a.claim_id AND e.relationship = 'decomposes_to' AND (e.valid_to IS NULL OR e.valid_to > now()) /* {EDGE_VISIBILITY:e} */ /* {VISIBILITY:pc} */)
                  AND NOT EXISTS (SELECT 1 FROM edges e JOIN claims cc ON cc.id = e.target_id WHERE e.source_id = a.claim_id AND e.relationship = 'decomposes_to' AND (e.valid_to IS NULL OR e.valid_to > now()) /* {EDGE_VISIBILITY:e} */ /* {VISIBILITY:cc} */)
            )
            SELECT c.id, COALESCE(c.content, c.id::text) AS label, 'compound'::text AS kind,
                   cn.atom_count, c.pignistic_prob,
                   (SELECT cf.frame_id FROM claim_frames cf
                    JOIN frames fr ON fr.id = cf.frame_id
                    WHERE cf.claim_id = c.id /* {VISIBILITY:cf} */ /* {VISIBILITY:fr} */
                    ORDER BY cf.frame_id LIMIT 1) AS frame_id
            FROM compound_nodes cn JOIN claims c ON c.id = cn.id
            WHERE true /* {VISIBILITY:c} */
            UNION ALL
            SELECT c.id, COALESCE(c.content, c.id::text), 'standalone'::text, 0, c.pignistic_prob,
                   (SELECT cf.frame_id FROM claim_frames cf
                    JOIN frames fr ON fr.id = cf.frame_id
                    WHERE cf.claim_id = c.id /* {VISIBILITY:cf} */ /* {VISIBILITY:fr} */
                    ORDER BY cf.frame_id LIMIT 1)
            FROM standalone_nodes s JOIN claims c ON c.id = s.id
            WHERE true /* {VISIBILITY:c} */
            "#,
            2,
        );
        let mut q = sqlx::query_as::<_, CompoundNodeRow>(&sql).bind(neighborhood_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// Claim-level nodes belonging to one precomputed neighborhood.
    ///
    /// `compound_id` is a projected identifier, so its subquery walks only a
    /// `decomposes_to` edge the viewer can read from a claim the viewer can
    /// read; of several compounds it names the one with the lowest id.
    /// `frame_id` is chosen as in [`Self::neighborhood_compound_nodes`].
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn neighborhood_atomic_nodes<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        neighborhood_id: Uuid,
    ) -> Result<Vec<AtomicNodeRow>, DbError> {
        let sql = viewer.splice(
            r#"
            SELECT c.id,
                   COALESCE(c.content, c.id::text) AS label,
                   (SELECT e.source_id FROM edges e JOIN claims pc ON pc.id = e.source_id
                    WHERE e.target_id = c.id AND e.relationship = 'decomposes_to'
                      AND (e.valid_to IS NULL OR e.valid_to > now())
                      /* {EDGE_VISIBILITY:e} */ /* {VISIBILITY:pc} */
                    ORDER BY e.source_id LIMIT 1) AS compound_id,
                   c.pignistic_prob,
                   (SELECT cf.frame_id FROM claim_frames cf
                    JOIN frames fr ON fr.id = cf.frame_id
                    WHERE cf.claim_id = c.id /* {VISIBILITY:cf} */ /* {VISIBILITY:fr} */
                    ORDER BY cf.frame_id LIMIT 1) AS frame_id
            FROM claim_neighborhood_membership m
            JOIN claims c ON c.id = m.claim_id
            WHERE m.neighborhood_id = $1 /* {VISIBILITY:c} */ /* {VISIBILITY:m} */
            "#,
            2,
        );
        let mut q = sqlx::query_as::<_, AtomicNodeRow>(&sql).bind(neighborhood_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// The compound groupings of an atomic neighborhood: each parent compound
    /// with its member atom ids.
    ///
    /// `label` is the compound's `claims.content`, which is why this is
    /// filtered even though the row is nominally an edge aggregate. It sits in
    /// the same handler as [`Self::neighborhood_atomic_nodes`]; converting only
    /// the node projection would have left the compound labels leaking from
    /// the same response body.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn neighborhood_compound_groups<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        neighborhood_id: Uuid,
    ) -> Result<Vec<CompoundGroupRow>, DbError> {
        let sql = viewer.splice(
            r#"
            SELECT e.source_id AS compound_id,
                   COALESCE(c.content, c.id::text) AS label,
                   array_agg(e.target_id ORDER BY e.target_id) AS member_atom_ids
            FROM edges e
            JOIN claims c ON c.id = e.source_id
            JOIN claim_neighborhood_membership m ON m.claim_id = e.target_id AND m.neighborhood_id = $1
            WHERE e.relationship = 'decomposes_to'
              AND (e.valid_to IS NULL OR e.valid_to > now())
              /* {VISIBILITY:c} */ /* {VISIBILITY:m} */ /* {EDGE_VISIBILITY:e} */
            GROUP BY 1, 2
            "#,
            2,
        );
        let mut q = sqlx::query_as::<_, CompoundGroupRow>(&sql).bind(neighborhood_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// Compound-to-compound edges of a compound-mode neighborhood expansion,
    /// induced from the in-force epistemic edges between the compounds' atoms.
    ///
    /// The `atoms` CTE is the one [`Self::neighborhood_compound_nodes`] uses
    /// (membership and the atom's own `claims` row, both filtered), and every
    /// `edges` read carries `{EDGE_VISIBILITY:..}`: the atom-to-compound map
    /// and the atom-level edge alike. So an induced edge, its `strength` and its
    /// `atom_edge_count` are computed over the graph the node projection
    /// describes, and an atom-level edge the viewer cannot read induces nothing.
    ///
    /// The compound endpoints are NOT claims-filtered here; the handler keeps
    /// only edges whose endpoints survived the node projection.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn neighborhood_induced_edges<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        neighborhood_id: Uuid,
    ) -> Result<Vec<InducedEdgeRow>, DbError> {
        let sql = viewer.splice(
            r#"
            WITH atoms AS (
                SELECT m.claim_id
                FROM claim_neighborhood_membership m
                JOIN claims ac ON ac.id = m.claim_id
                WHERE m.neighborhood_id = $1 /* {VISIBILITY:m} */ /* {VISIBILITY:ac} */
            ),
            atom_to_compound AS (
                SELECT d.target_id AS atom_id, d.source_id AS compound_id
                FROM edges d JOIN atoms a ON a.claim_id = d.target_id
                WHERE d.relationship = 'decomposes_to'
                  AND (d.valid_to IS NULL OR d.valid_to > now())
                  /* {EDGE_VISIBILITY:d} */
            )
            SELECT a2c_s.compound_id AS source,
                   a2c_t.compound_id AS target,
                   e.relationship,
                   SUM(ft.forward_strength)::double precision AS strength,
                   COUNT(*)::int AS atom_edge_count
            FROM edges e
            JOIN atoms a_s ON a_s.claim_id = e.source_id
            JOIN atoms a_t ON a_t.claim_id = e.target_id
            JOIN atom_to_compound a2c_s ON a2c_s.atom_id = e.source_id
            JOIN atom_to_compound a2c_t ON a2c_t.atom_id = e.target_id
            LEFT JOIN LATERAL edge_to_factor_type(e.relationship) ft ON true
            WHERE a2c_s.compound_id <> a2c_t.compound_id
              AND e.relationship <> 'decomposes_to'
              AND ft.forward_strength > 0
              AND (e.valid_to IS NULL OR e.valid_to > now())
              /* {EDGE_VISIBILITY:e} */
            GROUP BY 1, 2, 3
            "#,
            2,
        );
        let mut q = sqlx::query_as::<_, InducedEdgeRow>(&sql).bind(neighborhood_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// Direct edges between the nodes of a compound-mode neighborhood
    /// expansion: any in-force edge whose two endpoints are both a compound or
    /// a standalone of the neighborhood.
    ///
    /// The compound/standalone classification here MUST be the one
    /// [`Self::neighborhood_compound_nodes`] makes, so it is written the same
    /// way: the same `atoms` CTE, a compound is the source of a readable
    /// `decomposes_to` edge onto a readable atom, or a member with a readable
    /// one to any readable claim, and a standalone is a readable
    /// atom with no readable `decomposes_to` edge to a readable claim either way
    /// (both predicates sit INSIDE each `NOT EXISTS`, per the module doc). Classified over
    /// unfiltered `edges`, an atom whose only parent edge is hidden was a
    /// standalone in `nodes` but in neither set here, so its readable edges
    /// were dropped and their absence disclosed the hidden parent.
    ///
    /// The returned edge itself carries the predicate too, so a hidden edge
    /// between two served nodes is not returned.
    ///
    /// The `neighborhood_compounds` predicate is not observable through the
    /// handler today: a compound reached only through a hidden edge is not in
    /// `nodes`, and the handler's endpoint filter drops its edges anyway
    /// (measured by deleting that marker: every arm stays green). It is kept so
    /// this classification matches the node projection's without leaning on
    /// that filter.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn neighborhood_direct_edges<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        neighborhood_id: Uuid,
    ) -> Result<Vec<NeighborhoodEdgeRow>, DbError> {
        let sql = viewer.splice(
            r#"
            WITH atoms AS (
                SELECT m.claim_id
                FROM claim_neighborhood_membership m
                JOIN claims ac ON ac.id = m.claim_id
                WHERE m.neighborhood_id = $1 /* {VISIBILITY:m} */ /* {VISIBILITY:ac} */
            ),
            neighborhood_compounds AS (
                SELECT d.source_id AS id
                FROM edges d
                JOIN atoms a ON a.claim_id = d.target_id
                WHERE d.relationship = 'decomposes_to'
                  AND (d.valid_to IS NULL OR d.valid_to > now())
                  /* {EDGE_VISIBILITY:d} */
                UNION
                SELECT a.claim_id
                FROM atoms a
                JOIN edges d ON d.source_id = a.claim_id
                JOIN claims cc ON cc.id = d.target_id
                WHERE d.relationship = 'decomposes_to'
                  AND (d.valid_to IS NULL OR d.valid_to > now())
                  /* {EDGE_VISIBILITY:d} */ /* {VISIBILITY:cc} */
            ),
            neighborhood_standalones AS (
                SELECT a.claim_id AS id
                FROM atoms a
                WHERE NOT EXISTS (SELECT 1 FROM edges p JOIN claims pc ON pc.id = p.source_id WHERE p.target_id = a.claim_id AND p.relationship = 'decomposes_to' AND (p.valid_to IS NULL OR p.valid_to > now()) /* {EDGE_VISIBILITY:p} */ /* {VISIBILITY:pc} */)
                  AND NOT EXISTS (SELECT 1 FROM edges ch JOIN claims cc ON cc.id = ch.target_id WHERE ch.source_id = a.claim_id AND ch.relationship = 'decomposes_to' AND (ch.valid_to IS NULL OR ch.valid_to > now()) /* {EDGE_VISIBILITY:ch} */ /* {VISIBILITY:cc} */)
            ),
            compound_universe AS (
                SELECT id FROM neighborhood_compounds UNION SELECT id FROM neighborhood_standalones
            )
            SELECT e.source_id, e.target_id, e.relationship
            FROM edges e
            JOIN compound_universe u_s ON u_s.id = e.source_id
            JOIN compound_universe u_t ON u_t.id = e.target_id
            -- No relationship filter: if both endpoints are displayed, an edge in
            -- force is displayed. Users hide unwanted types via GraphControls toggles.
            WHERE (e.valid_to IS NULL OR e.valid_to > now()) /* {EDGE_VISIBILITY:e} */
            "#,
            2,
        );
        let mut q = sqlx::query_as::<_, NeighborhoodEdgeRow>(&sql).bind(neighborhood_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// Structural links between the compounds of a compound-mode neighborhood
    /// expansion: two compounds that parent the same atom (`shared_atom`), or
    /// that are both `decomposes_to` children of one parent
    /// (`shared_ancestor`).
    ///
    /// Every `edges` read carries `{EDGE_VISIBILITY:..}`, and the atoms are the
    /// [`Self::neighborhood_compound_nodes`] `atoms` CTE, so a link exists only
    /// through edges and atoms the viewer can read. A member that is itself a
    /// compound is a node, so it takes part in `shared_ancestor`, whose
    /// count additionally joins the ancestor's `claims` row with its own marker:
    /// the count is a number of ancestor claims, and a count of claims the
    /// viewer cannot read is a cardinality oracle (`F-atom-count-cardinality`'s
    /// shape).
    ///
    /// The compounds are the readable ones of that projection's nodes, so every
    /// link joins two served nodes.
    ///
    /// The links grow with the square of the compounds under one parent, so at
    /// most `limit` are returned, those with the highest count first. Ask for
    /// one more than the answer may hold to learn whether it was cut: only
    /// readable compounds, atoms and ancestors enter the order and the cut.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn neighborhood_structural_edges<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        neighborhood_id: Uuid,
        limit: i64,
    ) -> Result<Vec<StructuralEdgeRow>, DbError> {
        let sql = viewer.splice(
            r#"
            WITH atoms AS (
                SELECT m.claim_id
                FROM claim_neighborhood_membership m
                JOIN claims ac ON ac.id = m.claim_id
                WHERE m.neighborhood_id = $1 /* {VISIBILITY:m} */ /* {VISIBILITY:ac} */
            ),
            parent_of_atom AS (
                -- For each atom in the neighborhood: its readable parent compounds
                SELECT d.source_id AS parent_id, d.target_id AS atom_id
                FROM edges d
                JOIN atoms a ON a.claim_id = d.target_id
                JOIN claims pc ON pc.id = d.source_id
                WHERE d.relationship = 'decomposes_to'
                  AND (d.valid_to IS NULL OR d.valid_to > now())
                  /* {EDGE_VISIBILITY:d} */ /* {VISIBILITY:pc} */
            ),
            nbhd_compounds AS (
                SELECT parent_id AS id FROM parent_of_atom
                UNION
                SELECT a.claim_id
                FROM atoms a
                JOIN edges d ON d.source_id = a.claim_id
                JOIN claims cc ON cc.id = d.target_id
                WHERE d.relationship = 'decomposes_to'
                  AND (d.valid_to IS NULL OR d.valid_to > now())
                  /* {EDGE_VISIBILITY:d} */ /* {VISIBILITY:cc} */
            ),
            shared_atom_pairs AS (
                -- Compounds A,B that both parent the same atom in this neighborhood
                SELECT
                    LEAST(p1.parent_id, p2.parent_id)    AS source,
                    GREATEST(p1.parent_id, p2.parent_id) AS target,
                    'shared_atom'::text                  AS kind,
                    COUNT(*)::bigint                     AS atom_count
                FROM parent_of_atom p1
                JOIN parent_of_atom p2
                  ON p1.atom_id = p2.atom_id AND p1.parent_id < p2.parent_id
                GROUP BY 1, 2, 3
            ),
            ancestor_of AS MATERIALIZED (
                -- Each compound's decomposes_to ancestors. Pairs are formed
                -- within one ancestor, never over all compounds.
                SELECT DISTINCT nc.id, pa.source_id AS ancestor_id
                FROM nbhd_compounds nc
                JOIN edges pa ON pa.target_id = nc.id AND pa.relationship = 'decomposes_to'
                JOIN claims anc ON anc.id = pa.source_id
                WHERE (pa.valid_to IS NULL OR pa.valid_to > now())
                  /* {EDGE_VISIBILITY:pa} */ /* {VISIBILITY:anc} */
            ),
            shared_ancestor_pairs AS (
                -- Compounds A,B in the neighborhood with a common ancestor
                SELECT
                    a1.id                   AS source,
                    a2.id                   AS target,
                    'shared_ancestor'::text AS kind,
                    COUNT(*)::bigint        AS atom_count
                FROM ancestor_of a1
                JOIN ancestor_of a2
                  ON a2.ancestor_id = a1.ancestor_id AND a1.id < a2.id
                GROUP BY 1, 2, 3
            )
            SELECT * FROM (
                SELECT * FROM shared_atom_pairs
                UNION ALL
                SELECT * FROM shared_ancestor_pairs
            ) links
            ORDER BY atom_count DESC, kind DESC, source, target
            LIMIT $2
            "#,
            3,
        );
        let mut q = sqlx::query_as::<_, StructuralEdgeRow>(&sql)
            .bind(neighborhood_id)
            .bind(limit);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// The in-force epistemic edges between the members of an atomic-mode
    /// neighborhood expansion (`decomposes_to` excluded, positive
    /// `forward_strength` only).
    ///
    /// The edge carries `{EDGE_VISIBILITY:e}`, so a hidden edge between two
    /// served members is not returned. Both membership joins carry
    /// `{VISIBILITY:..}`; the members' `claims` rows are filtered by the
    /// handler, which keeps only edges whose endpoints survived
    /// [`Self::neighborhood_atomic_nodes`].
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn neighborhood_atomic_edges<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        neighborhood_id: Uuid,
    ) -> Result<Vec<NeighborhoodEdgeRow>, DbError> {
        let sql = viewer.splice(
            r#"
            SELECT e.source_id, e.target_id, e.relationship
            FROM edges e
            JOIN claim_neighborhood_membership ms ON ms.claim_id = e.source_id AND ms.neighborhood_id = $1
            JOIN claim_neighborhood_membership mt ON mt.claim_id = e.target_id AND mt.neighborhood_id = $1
            LEFT JOIN LATERAL edge_to_factor_type(e.relationship) ft ON true
            WHERE e.relationship <> 'decomposes_to'
              AND ft.forward_strength > 0
              AND (e.valid_to IS NULL OR e.valid_to > now())
              /* {EDGE_VISIBILITY:e} */ /* {VISIBILITY:ms} */ /* {VISIBILITY:mt} */
            "#,
            2,
        );
        let mut q = sqlx::query_as::<_, NeighborhoodEdgeRow>(&sql).bind(neighborhood_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// The centre claim's content for a compound-neighborhood expansion.
    ///
    /// `Ok(None)` when the claim does not exist **or the viewer cannot see
    /// it**; the caller renders both as 404 so the endpoint is not an
    /// existence oracle.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn compound_center_content<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        claim_id: Uuid,
    ) -> Result<Option<String>, DbError> {
        let sql = viewer.splice(
            "SELECT content FROM claims WHERE id = $1 /* {VISIBILITY:claims} */",
            2,
        );
        let mut q = sqlx::query_scalar::<_, String>(&sql).bind(claim_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_optional(executor).await?)
    }

    /// Compounds adjacent to `claim_id` through in-force, positive-weight
    /// epistemic edges, aggregated by (compound, relationship).
    ///
    /// Both endpoints of every epistemic edge are projected to their parent
    /// compound (or themselves if standalone); the centre's own projection is
    /// excluded so the result carries no self-loops.
    ///
    /// All four `edges` reads are filtered. `center_atoms`' positive arm and
    /// its `NOT EXISTS` carry the SAME predicate, so the centre is "its
    /// readable children, or itself when it has none"; and
    /// [`Self::center_decomposition`] uses that predicate too, so the centre's
    /// reported kind and the neighbour set describe one graph. The projection
    /// `LEFT JOIN edges d` carries it in the `ON`: an atom whose parent edge is
    /// hidden stands as itself rather than projecting onto that parent.
    ///
    /// The claim at the other end of each of these edges must be readable too:
    /// a child of the centre, a neighbouring atom, and the parent an atom
    /// projects onto. A neighbour whose parent claim the viewer cannot read
    /// stands as itself, and an atom the viewer cannot read counts for nothing.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn compound_neighbors<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        claim_id: Uuid,
        limit: i64,
    ) -> Result<Vec<CompoundNeighborRow>, DbError> {
        let sql = viewer.splice(
            r#"
            WITH seed AS (
                SELECT $1::uuid AS center
            ),
            center_atoms AS (
                SELECT e.target_id AS atom_id
                FROM seed
                JOIN edges e ON e.source_id = seed.center
                JOIN claims cc ON cc.id = e.target_id
                WHERE e.relationship = 'decomposes_to'
                  AND (e.valid_to IS NULL OR e.valid_to > now())
                  /* {EDGE_VISIBILITY:e} */ /* {VISIBILITY:cc} */
                UNION
                SELECT seed.center FROM seed
                WHERE NOT EXISTS (
                    SELECT 1 FROM edges ce JOIN claims cc ON cc.id = ce.target_id
                    WHERE ce.source_id = (SELECT center FROM seed)
                    AND ce.relationship = 'decomposes_to'
                    AND (ce.valid_to IS NULL OR ce.valid_to > now())
                    /* {EDGE_VISIBILITY:ce} */ /* {VISIBILITY:cc} */
                )
            ),
            epistemic_edges AS (
                SELECT
                    CASE WHEN ca.atom_id = e.source_id THEN e.target_id ELSE e.source_id END AS other_atom_id,
                    e.relationship,
                    ft.forward_strength
                FROM edges e
                JOIN edge_to_factor_type(e.relationship) ft ON ft.forward_strength > 0
                JOIN center_atoms ca
                    ON ca.atom_id = e.source_id OR ca.atom_id = e.target_id
                WHERE e.source_id != e.target_id
                  AND (e.valid_to IS NULL OR e.valid_to > now())
                  /* {EDGE_VISIBILITY:e} */
            ),
            projected AS (
                SELECT
                    COALESCE(d.source_id, ee.other_atom_id) AS compound_id,
                    ee.relationship,
                    ee.forward_strength
                FROM epistemic_edges ee
                JOIN claims oc ON oc.id = ee.other_atom_id
                LEFT JOIN edges d
                    ON d.target_id = ee.other_atom_id
                    AND d.relationship = 'decomposes_to'
                    AND (d.valid_to IS NULL OR d.valid_to > now())
                    /* {EDGE_VISIBILITY:d} */
                    AND EXISTS (SELECT 1 FROM claims pc
                                WHERE pc.id = d.source_id /* {VISIBILITY:pc} */)
                WHERE true /* {VISIBILITY:oc} */
            )
            SELECT
                c.id,
                c.content,
                p.relationship,
                COUNT(*)::bigint AS atom_edge_count,
                SUM(p.forward_strength)::double precision AS total_strength,
                c.pignistic_prob
            FROM projected p
            JOIN claims c ON c.id = p.compound_id
            WHERE p.compound_id != $1::uuid /* {VISIBILITY:c} */
            GROUP BY c.id, c.content, p.relationship, c.pignistic_prob
            ORDER BY atom_edge_count DESC, c.id
            LIMIT $2
            "#,
            3,
        );
        let mut q = sqlx::query_as::<_, CompoundNeighborRow>(&sql)
            .bind(claim_id)
            .bind(limit);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// Whether `claim_id` has a `decomposes_to` child, and whether it has a
    /// `decomposes_to` parent, counting only edges the viewer can read to
    /// claims the viewer can read.
    ///
    /// Backs `center_kind` in `GET /api/v1/claims/:id/compound_neighborhood`.
    /// The handler ran these as two inline `COUNT(*)`s over unfiltered `edges`,
    /// so a hidden edge between two public claims turned a standalone centre
    /// into a `compound` or an `atom` (`F-aggregate-existence-oracles`). Two
    /// `EXISTS` in one statement, each carrying the same two predicates as
    /// [`Self::compound_neighbors`]' `center_atoms`, so the reported kind and
    /// the neighbour set describe one graph.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn center_decomposition<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        claim_id: Uuid,
    ) -> Result<(bool, bool), DbError> {
        let sql = viewer.splice(
            "SELECT \
               EXISTS (SELECT 1 FROM edges ch JOIN claims cc ON cc.id = ch.target_id \
                        WHERE ch.source_id = $1 AND ch.relationship = 'decomposes_to' \
                          AND (ch.valid_to IS NULL OR ch.valid_to > now()) \
                          /* {EDGE_VISIBILITY:ch} */ /* {VISIBILITY:cc} */), \
               EXISTS (SELECT 1 FROM edges pa JOIN claims pc ON pc.id = pa.source_id \
                        WHERE pa.target_id = $1 AND pa.relationship = 'decomposes_to' \
                          AND (pa.valid_to IS NULL OR pa.valid_to > now()) \
                          /* {EDGE_VISIBILITY:pa} */ /* {VISIBILITY:pc} */)",
            2,
        );
        let mut q = sqlx::query_as::<_, (bool, bool)>(&sql).bind(claim_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_one(executor).await?)
    }

    /// Claim nodes of an arbitrary id set, for `load_subgraph_conn`.
    ///
    /// # Why this exists
    ///
    /// `routes/graph_query_utils.rs::load_subgraph_conn` is a **shared helper**
    /// reached from three handlers (`graph_query.rs` twice, `edges.rs` once).
    /// It took no `Viewer` and ran
    /// `SELECT id, content, ... FROM claims WHERE id = ANY($1)` unfiltered,
    /// building each node's `label` from `content`. Because the helper's
    /// signature had no viewer in it, there was nothing at any call site for a
    /// reviewer to notice — every caller looked filtered and none was. That is
    /// what makes it worth its own repo function rather than a fix in place.
    ///
    /// `confidence` is `None` where the free-form `properties` hold anything
    /// that is not a finite `float8`, so one such claim does not fail the whole
    /// read. PostgreSQL sorts NaN above every number, so the bound drops it too.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer, node_ids))]
    pub async fn subgraph_claims<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        node_ids: &[Uuid],
    ) -> Result<Vec<SubgraphClaimRow>, DbError> {
        let sql = viewer.splice(
            "SELECT id, content, truth_value, \
                    CASE WHEN NOT pg_input_is_valid(properties->>'confidence', 'float8') THEN NULL \
                         WHEN abs((properties->>'confidence')::float8) < 'Infinity' \
                         THEN (properties->>'confidence')::float8 END AS confidence, \
                    properties->>'methodology' AS methodology, \
                    belief, plausibility, pignistic_prob, mass_on_missing \
             FROM claims \
             WHERE id = ANY($1) /* {VISIBILITY:claims} */",
            2,
        );
        let mut q = sqlx::query_as::<_, SubgraphClaimRow>(&sql).bind(node_ids);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// Evidence nodes of an arbitrary id set, for `load_subgraph_conn`.
    ///
    /// `evidence` is a `tier_a` root in migration 062 and carries its own
    /// tenancy columns, so it is filtered on its own predicate rather than
    /// being inferred from the claims it supports.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer, node_ids))]
    pub async fn subgraph_evidence<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        node_ids: &[Uuid],
    ) -> Result<Vec<SubgraphEvidenceRow>, DbError> {
        let sql = viewer.splice(
            "SELECT id, source_url, properties \
             FROM evidence \
             WHERE id = ANY($1) /* {VISIBILITY:evidence} */",
            2,
        );
        let mut q = sqlx::query_as::<_, SubgraphEvidenceRow>(&sql).bind(node_ids);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// Edges wholly inside an id set, for `load_subgraph_conn`.
    ///
    /// `edges` is a `tier_a` root and carries tenancy columns, so unlike the
    /// structural traversals elsewhere in this module this one CAN be filtered
    /// on its own predicate today, and is.
    ///
    /// # The caller must pass SURVIVING ids
    ///
    /// This doc previously asserted that "the caller additionally narrows
    /// `node_ids` to the ids that survived the node projections". No caller
    /// did: `load_subgraph_conn` fetched edges FIRST, before any node projection had
    /// run, and never recomputed the set — so the response's `edges` array
    /// enumerated ids the `nodes` projection had withheld (an id-enumeration
    /// oracle, since `edges.visibility` defaults to `'public'` under migration
    /// 062 and the edge predicate therefore matches every row today). PR-07's
    /// follow-up reordered `load_subgraph_conn` so the narrowing the doc described
    /// actually happens.
    ///
    /// The obligation is on the caller and cannot be enforced by a signature,
    /// so it is stated here as a precondition rather than implied: pass the ids
    /// that survived the node projections, not the caller's raw request set.
    /// Both endpoints must be in the set for an edge to be returned, so an edge
    /// survives exactly when both of its endpoints did.
    ///
    /// # One row per fact
    ///
    /// One `(source, target, relationship)` fact can be stored as several rows:
    /// the document ingest keeps one marked row of an `agent -asserts-> claim`
    /// (or `paper -asserts-> claim`, `agent -authored-> paper`) fact per ingest
    /// principal (`crate::ingest_written`), and nothing else enforces triple
    /// uniqueness since migrations 017/018/053. A graph view draws a fact once,
    /// so this returns one row per fact (backlog 11402482): the oldest visible
    /// in-force row (`valid_to` unset or in the future), by `created_at` then
    /// `id`. A fact whose visible rows are all retired is not returned: the row
    /// carries no `valid_to`, so nothing would say it is retired. Both
    /// predicates sit in the `WHERE`, before `DISTINCT ON` picks, so the
    /// representative is always a row in force that the viewer can read.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer, node_ids))]
    pub async fn subgraph_edges<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        node_ids: &[Uuid],
    ) -> Result<Vec<SubgraphEdgeRow>, DbError> {
        let sql = viewer.splice(
            "SELECT DISTINCT ON (source_id, target_id, relationship) \
                    id, source_id, target_id, source_type, target_type, \
                    relationship, properties \
             FROM edges \
             WHERE source_id = ANY($1) AND target_id = ANY($1) \
               AND (valid_to IS NULL OR valid_to > now()) \
               /* {EDGE_VISIBILITY:edges} */ \
             ORDER BY source_id, target_id, relationship, created_at, id",
            2,
        );
        let mut q = sqlx::query_as::<_, SubgraphEdgeRow>(&sql).bind(node_ids);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// Reasoning-trace nodes of an arbitrary id set, for `load_subgraph_conn`.
    ///
    /// `reasoning_traces` IS in migration 062's `tier_a` array — it is listed
    /// beside `challenges` and `experiment_triples` — and therefore carries
    /// `owner_group_id` and `visibility` like every other `tier_a` table. The
    /// projection was left inline and unfiltered in `graph_query_utils.rs` on
    /// the recorded grounds that the table "has no `owner_group_id` to filter
    /// on", which is false. The disclosure is small (a methodology label and a
    /// confidence float) but the justification was wrong, and a wrong
    /// justification is what stops a site from ever being revisited.
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer, node_ids))]
    pub async fn subgraph_traces<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        node_ids: &[Uuid],
    ) -> Result<Vec<SubgraphTraceRow>, DbError> {
        let sql = viewer.splice(
            "SELECT id, reasoning_type AS methodology, confidence              FROM reasoning_traces              WHERE id = ANY($1) /* {VISIBILITY:reasoning_traces} */",
            2,
        );
        let mut q = sqlx::query_as::<_, SubgraphTraceRow>(&sql).bind(node_ids);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// The node ids a graph query selects: the anchor rows matching
    /// `conditions` (newest first, `limit` of them), or, with a `walk`, every
    /// node the walk reaches from those anchors at a depth in
    /// `min_hops..=max_hops`. The caller projects the ids through
    /// `load_subgraph_conn`, which filters each node table again.
    ///
    /// # Viewer
    ///
    /// Both halves are filtered, and they have to be (backlog 4815dcf7). This
    /// statement lived inline in `routes/graph_query.rs` and spent no viewer:
    /// only the final projection did. So a caller-chosen property predicate
    /// matched rows the caller cannot read and the walk returned their readable
    /// neighbours, the walk crossed edges the caller cannot read, and
    /// unreadable rows filled the `LIMIT` window before the projection dropped
    /// them. The anchor table carries `{VISIBILITY:n}` (except `agents`, which
    /// has no tenancy columns, as in `load_subgraph_conn`), and the recursive step
    /// carries `{EDGE_VISIBILITY:e}`, so the walk follows only edges the viewer
    /// can read. Both markers bind the same group array. The walk crosses only
    /// an edge in force, as [`Self::claim_neighborhood_ids`] does.
    ///
    /// # Errors
    /// `DbError::InvalidData` for a property name outside `[A-Za-z0-9_]`, or a
    /// comparison [`GqlColumn`] does not define (a number column with text or a
    /// boolean, an order over booleans, `truth_value` off the claims table);
    /// `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer, conditions))]
    pub async fn graph_query_node_ids<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        table: GqlNodeTable,
        conditions: &[GqlCondition],
        limit: i64,
        walk: Option<GqlWalk<'_>>,
    ) -> Result<Vec<Uuid>, DbError> {
        enum Bind<'b> {
            Number(f64),
            Text(&'b str),
        }
        let mut binds: Vec<Bind<'_>> = Vec::new();
        let mut filters = String::new();
        for c in conditions {
            let number = matches!(c.value, GqlValue::Number(_));
            let column = match &c.column {
                GqlColumn::TruthValue | GqlColumn::Confidence if !number => {
                    return Err(DbError::InvalidData {
                        reason: "truth_value and confidence compare with a number only".to_string(),
                    });
                }
                GqlColumn::TruthValue if !matches!(table, GqlNodeTable::Claims) => {
                    return Err(DbError::InvalidData {
                        reason: "truth_value is a property of claim nodes only".to_string(),
                    });
                }
                GqlColumn::TruthValue => "truth_value".to_string(),
                GqlColumn::Confidence => finite_number_property("confidence"),
                GqlColumn::Property(name) => {
                    if name.is_empty()
                        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    {
                        return Err(DbError::InvalidData {
                            reason: format!("invalid graph-query property name: {name}"),
                        });
                    }
                    match c.value {
                        GqlValue::Number(_) => finite_number_property(name),
                        GqlValue::Bool(_) if c.op != GqlOp::Eq => {
                            return Err(DbError::InvalidData {
                                reason: format!("{name} compares with true or false by = only"),
                            });
                        }
                        GqlValue::Bool(_) | GqlValue::Text(_) => format!("properties->>'{name}'"),
                    }
                }
            };
            let op = match c.op {
                GqlOp::Eq => "=",
                GqlOp::Gt => ">",
                GqlOp::Lt => "<",
                GqlOp::Gte => ">=",
                GqlOp::Lte => "<=",
            };
            let rhs = match &c.value {
                GqlValue::Number(n) => {
                    binds.push(Bind::Number(*n));
                    format!("${}", binds.len())
                }
                GqlValue::Text(t) => {
                    binds.push(Bind::Text(t));
                    format!("${}", binds.len())
                }
                GqlValue::Bool(b) => format!("'{b}'"),
            };
            filters.push_str(&format!(" AND {column} {op} {rhs}"));
        }
        let name = table.table();
        let anchor_marker = if table.tenanted() {
            " /* {VISIBILITY:n} */"
        } else {
            ""
        };
        // `agents.properties` (`full_name`, `email`, `affiliations`) is a
        // profile DETAIL: matching on it is an oracle for it, as a private
        // ORCID would be (finding L5). An agent anchor that any condition
        // touched is kept only where migration 309's disclosure admits its
        // details on the stamped session, before the LIMIT, so a hidden
        // match neither returns nor takes a slot (spec 7 row H6).
        if matches!(table, GqlNodeTable::Agents) && !conditions.is_empty() {
            filters.push_str(
                " AND COALESCE((SELECT d.details FROM public.epigraph_agent_disclosure(n.id) d), \
                 false)",
            );
        }
        let anchor = format!(
            "SELECT n.id FROM {name} n WHERE true{filters}{anchor_marker} \
             ORDER BY n.created_at DESC, n.id LIMIT {limit}"
        );
        let sql = match walk {
            None => anchor,
            Some(w) => {
                let rel = match w.relationship {
                    Some(r) => {
                        binds.push(Bind::Text(r));
                        format!(" AND e.relationship = ${}", binds.len())
                    }
                    None => String::new(),
                };
                // The recursive step filters the EDGE it crosses, not the node
                // it passes through: an intermediate node is hidden only
                // because an edge touching it inherits its endpoints' tenancy
                // (migration 070's trigger, the endpoint meet), so a walk never
                // crosses an edge onto or off a node the viewer cannot read. An
                // edge whose tenancy was changed without re-stamping breaks
                // that; F-edges-unfiltered in docs/tenancy/progress.json owns
                // the residual.
                let join = match w.direction {
                    GqlDirection::Outgoing => "e.source_id = p.id",
                    GqlDirection::Incoming => "e.target_id = p.id",
                    GqlDirection::Any => "(e.source_id = p.id OR e.target_id = p.id)",
                };
                format!(
                    "WITH RECURSIVE paths(id, depth) AS ( \
                       (SELECT a.id, 0 FROM ({anchor}) a) \
                       UNION \
                       SELECT CASE WHEN e.source_id = p.id THEN e.target_id ELSE e.source_id END, \
                              p.depth + 1 \
                       FROM edges e JOIN paths p ON {join} \
                       WHERE p.depth < {max}{rel} \
                         AND (e.valid_to IS NULL OR e.valid_to > now()) \
                         /* {{EDGE_VISIBILITY:e}} */ \
                     ) \
                     SELECT DISTINCT id FROM paths WHERE depth >= {min}",
                    max = w.max_hops,
                    min = w.min_hops,
                )
            }
        };
        let marked = table.tenanted() || walk.is_some();
        let sql = if marked {
            viewer.splice(&sql, binds.len() + 1)
        } else {
            sql
        };
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql);
        for b in &binds {
            q = match b {
                Bind::Number(n) => q.bind(*n),
                Bind::Text(t) => q.bind(*t),
            };
        }
        if marked {
            if let Some(g) = viewer.group_bind() {
                q = q.bind(g);
            }
        }
        Ok(q.fetch_all(executor).await?)
    }

    /// The claim ids within `max_depth` hops of `center` over the epistemic
    /// relationships (`supports`, `refutes`, `contradicts`, `corroborates`,
    /// `elaborates`, `specializes`, `generalizes`), walking only what `viewer`
    /// can read. `center` itself is always in the result.
    ///
    /// Backs `POST /api/v1/graph/compose` (backlog 52b96600). The statement
    /// lived inline in `routes/computation.rs` and ran on the raw pool with no
    /// viewer, so the counts and the boundary inconsistency it fed were
    /// computed over other groups' claims and edges. Each hop now:
    ///
    /// * crosses only an edge that is in force and that the viewer can read
    ///   (`{EDGE_VISIBILITY:e}`);
    /// * steps only ONTO a claim the viewer can read (`{VISIBILITY:t}`), which
    ///   the edge predicate alone does not give: an edge's own tenancy columns
    ///   can be public while an endpoint is not;
    /// * steps only FROM a claim the viewer can read (`{VISIBILITY:f}`). Every
    ///   node after the seed already is one, so this only constrains the seed:
    ///   a `center` the viewer cannot read is not expanded and answers exactly
    ///   as an id that names no claim (`[center]`), so the result is not an
    ///   oracle for whether a hidden claim exists.
    ///
    /// All three markers resolve to the one group bind (`$3`).
    ///
    /// # Errors
    /// Returns `DbError::QueryFailed` if the database query fails.
    #[instrument(skip(executor, viewer))]
    pub async fn claim_neighborhood_ids<'e, E: sqlx::PgExecutor<'e>>(
        executor: E,
        viewer: &Viewer,
        center: Uuid,
        max_depth: i32,
    ) -> Result<Vec<Uuid>, DbError> {
        let sql = viewer.splice(
            "WITH RECURSIVE neighborhood AS ( \
                 SELECT $1::uuid AS node_id, 0 AS depth \
                 UNION \
                 SELECT CASE WHEN e.source_id = n.node_id THEN e.target_id \
                             ELSE e.source_id END, \
                        n.depth + 1 \
                   FROM neighborhood n \
                   JOIN edges e ON (e.source_id = n.node_id OR e.target_id = n.node_id) \
                  WHERE n.depth < $2 \
                    AND e.source_type = 'claim' AND e.target_type = 'claim' \
                    AND e.relationship IN ('supports', 'refutes', 'contradicts', \
                                           'corroborates', 'elaborates', 'specializes', \
                                           'generalizes') \
                    AND (e.valid_to IS NULL OR e.valid_to > now()) \
                    /* {EDGE_VISIBILITY:e} */ \
                    AND EXISTS (SELECT 1 FROM claims f \
                                 WHERE f.id = n.node_id /* {VISIBILITY:f} */) \
                    AND EXISTS (SELECT 1 FROM claims t \
                                 WHERE t.id = CASE WHEN e.source_id = n.node_id \
                                                   THEN e.target_id ELSE e.source_id END \
                                   /* {VISIBILITY:t} */) \
             ) \
             SELECT DISTINCT node_id FROM neighborhood",
            3,
        );
        let mut q = sqlx::query_scalar::<_, Uuid>(&sql)
            .bind(center)
            .bind(max_depth);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        Ok(q.fetch_all(executor).await?)
    }
}
