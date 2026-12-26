//! /api/v1/graph/{overview, clusters/:id/expand, neighborhood} — read-only
//! endpoints over the latest successful clustering run.
//!
//! # Tenancy: every handler here reads as its caller
//!
//! Each runs on a viewer-stamped connection from [`AppState::read_as`], and no
//! precomputed cluster aggregate is served. `graph_clusters` and
//! `cluster_edges` carry no tenancy columns and are computed by the clustering
//! job over EVERY member, private ones included, so their `size`,
//! `mean_betp`, `dominant_frame_id`, `label` and `weight` are not read:
//! `overview` and `expand` recompute them over what the caller can read
//! (`GraphViewRepository::{cluster_overview, cluster_overview_edges,
//! cluster_visible_size}`, backlog 82d84fc9). A cluster the caller can read no
//! member of is absent from `overview` and its totals, and is the same 404 as
//! an unknown cluster in `expand`.
//!
//! What still depends on every member, by design: WHICH claims share a cluster
//! (one partition is computed for the whole corpus) and the run's id, time and
//! `degraded` flag.
//!
//! `expand`'s nodes and the edges among them come from
//! `GraphViewRepository::{expand_cluster_nodes, cluster_node_edges}`. The
//! edges carry a predicate of their own: an edge between two readable claims
//! can be private, and then it is neither served nor counted in
//! `filtered_edge_count`.
//!
//! `themes_overview` (backlog 57917c13) runs on a [`AppState::read_as`]
//! connection too, and is viewer-scoped by the spliced `claims` predicate in
//! `ClaimThemeRepository::overview_page`: the per-theme count is of the
//! current members the caller can read, and theme rows narrow to those with
//! at least one such member. Its LABELS are not viewer-scoped. The theme
//! scripts now build them from public members only
//! (`scripts/theme_lib.py::public_label_source`), but a label stored before
//! that rule may still be derived from members the caller cannot read (the
//! label residual on `D-PR16-theme-cluster-viewer-scope`).
//!
//! `themes_expand` (backlog 01e0b839) runs on a [`AppState::read_as`]
//! connection as well. The theme answers 404 unless the caller can read one of
//! its current members, neighbourhoods narrow to those with a readable current
//! member, and every aggregate (size, mean pignistic probability, dominant
//! frame, inter-neighbourhood edge weight) is recomputed over what the caller
//! can read, in `GraphViewRepository::{theme_visible_summary,
//! theme_neighborhoods, theme_neighborhood_edges}`. Neighbourhood labels are
//! stored `neighborhood-N` placeholders until
//! `scripts/label_themes_llm.py --neighborhoods` names them from public
//! members only (`scripts/theme_lib.py::public_label_source`); a label stored
//! before that rule shares the theme-label residual above.
//!
//! [`AppState::read_as`]: crate::AppState::read_as

use axum::{
    extract::{Path, Query, State},
    Json,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::middleware::bearer::ViewerExtractor;
use crate::AppState;

/// Claim-level edge relationships exposed to the graph view.
///
/// Covers the dominant epistemic relationship types in the corpus —
/// hierarchical decomposition, corroboration, support/contradiction,
/// refinement, equivalence, evidence, etc. — plus their case variants.
///
/// This is intentionally *broader* than [`epigraph_jobs::cluster_graph::runner::EPISTEMIC_RELATIONSHIPS`]
/// (which is the clustering job's edge set). Rendering filters by readability;
/// clustering filters by what it weights as community-formation signal.
///
/// Excluded by design (kept out to keep the subgraph readable):
///   `same_source`, `produced` — provenance, not epistemic
///   `has_method_capability` — agent↔method, not claim↔claim
///   `section_follows`, `CONTAINS` — document structure
///   `DUPLICATE` — flagged for triage, not render
const GRAPH_VIEW_RELATIONSHIPS: &[&str] = &[
    // Hierarchical
    "decomposes_to",
    "refines",
    "REFINES",
    "specializes",
    // Corroboration / support
    "CORROBORATES",
    "corroborates",
    "supports",
    "SUPPORTS",
    "provides_evidence",
    "asserts",
    "enables",
    // Contradiction / challenge
    "refutes",
    "contradicts",
    "CONTRADICTS",
    "challenges",
    // Argument continuation
    "continues_argument",
    "elaborates",
    // Equivalence / variants
    "same_as",
    "equivalent_to",
    // The belief-neutral identity link: its legacy spelling, kept for the rows
    // written before it was renamed, and its current one (backlog c64875db).
    "EQUIVALENT_TO",
    "SAME_MEANING_AS",
    "analogous",
    "variant_of",
    "definitional_variant_of",
    // Generic / cross-reference
    "relates_to",
    "RELATES_TO",
    // Lineage / temporal
    "supersedes",
    "SUPERSEDES",
    "derived_from",
    "DERIVED_FROM",
    "derives_from",
];

/// Resolve the effective relationship allowlist for a single request.
///
/// `None` → default (`GRAPH_VIEW_RELATIONSHIPS`).
/// `Some("*")` or `Some("all")` → returns `None` (caller treats as "no filter").
/// Otherwise → comma-split, trimmed, non-empty entries.
///
/// Every entry is expanded to all its stored spellings
/// (`epigraph_core::edge::relationships::relationship_spellings`), so a
/// case-folded relationship (`supports`, `contradicts`, `corroborates`,
/// `refutes`) matches its legacy upper-case rows and its canonical lower-case
/// ones whichever spelling the caller named (backlog 3ce5e00c). Any other
/// entry stays the single exact spelling it was (`REFINES` != `refines`).
/// Order is kept and repeats are dropped.
fn resolve_relationship_filter(override_param: Option<&str>) -> Option<Vec<String>> {
    let entries: Vec<&str> = match override_param.map(str::trim).filter(|s| !s.is_empty()) {
        None => GRAPH_VIEW_RELATIONSHIPS.to_vec(),
        Some(s) if s == "*" || s.eq_ignore_ascii_case("all") => return None,
        Some(s) => s
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect(),
    };
    let mut out: Vec<String> = Vec::with_capacity(entries.len());
    for spelling in entries
        .into_iter()
        .flat_map(epigraph_core::edge::relationships::relationship_spellings)
    {
        if !out.contains(&spelling) {
            out.push(spelling);
        }
    }
    Some(out)
}

#[derive(Debug, Serialize)]
pub struct OverviewResponse {
    pub run_id: Option<Uuid>,
    pub generated_at: Option<chrono::DateTime<chrono::Utc>>,
    pub degraded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<&'static str>,
    pub supernodes: Vec<Supernode>,
    pub cluster_edges: Vec<ClusterEdgeOut>,
    /// Count of every supernode the caller can read a member of. Emitted only when the request
    /// carried a bound (see [`OverviewParams::is_bounded`]), so the default
    /// body keeps its exact shape.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_supernodes: Option<i64>,
    /// `true` when the bound actually cut supernodes or edges. Emitted only
    /// when the request carried a bound.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncated: Option<bool>,
}

/// One cluster, every field aggregated over the members the CALLER can read
/// (backlog 82d84fc9), never the stored `graph_clusters` values. See
/// [`epigraph_db::repos::graph_view::ClusterSummaryRow`] for each field.
#[derive(Debug, Serialize)]
pub struct Supernode {
    pub cluster_id: Uuid,
    pub label: String,
    pub size: i32,
    pub mean_betp: Option<f64>,
    /// Always `claim`: a cluster's members are claims.
    pub dominant_type: Option<String>,
    pub dominant_frame_id: Option<Uuid>,
}

/// Edges the caller can read between readable members of clusters `a` and `b`,
/// counted into `weight`; never the stored `cluster_edges` weight.
#[derive(Debug, Serialize)]
pub struct ClusterEdgeOut {
    pub a: Uuid,
    pub b: Uuid,
    pub weight: i32,
}

/// Query params of `GET /api/v1/graph/communities/overview`.
///
/// Every bound is opt-in: with none of `limit`, `min_size`, `include_edges`
/// or `edge_limit` present the handler returns the unbounded body. `color_by` is not a bound.
///
/// The presence of ANY of those four keys selects the bounded response shape,
/// even when its value bounds nothing: `?include_edges=true` alone still adds
/// `total_supernodes` / `truncated` and orders edges by `weight DESC`. The
/// keys are typed, so a malformed value (`?limit=abc`, `?include_edges=1`)
/// is a 400 from the query extractor rather than being ignored.
#[derive(Debug, Deserialize)]
pub struct OverviewParams {
    #[serde(default)]
    pub color_by: Option<String>,
    /// Return only the top-N supernodes by `size DESC, id ASC`. Clamped to
    /// `1..=OVERVIEW_BOUND_MAX`.
    #[serde(default)]
    pub limit: Option<i64>,
    /// Drop supernodes whose `size` (as the caller sees it) is below this. A FILTER, not a cap: with
    /// no `limit` every qualifying supernode and (without `edge_limit`) every
    /// edge among them still comes back, so a caller with a body budget must
    /// also pass `limit` and `edge_limit`.
    #[serde(default)]
    pub min_size: Option<i32>,
    /// `false` returns `cluster_edges: []` without reading them. Default `true`.
    #[serde(default)]
    pub include_edges: Option<bool>,
    /// Keep only the heaviest N edges (`weight DESC`). Clamped to
    /// `1..=OVERVIEW_BOUND_MAX`.
    #[serde(default)]
    pub edge_limit: Option<i64>,
    /// How long the caller waits, in milliseconds, clamped to
    /// `1..=OVERVIEW_TIMEOUT_MAX_MS`. A statement of this request that runs
    /// longer is cancelled in the database and the answer is a 503, so a
    /// caller that has given up leaves no query running. It can only lower
    /// the connection's own `statement_timeout`: a shorter one stays in force,
    /// and is what applies when this is absent.
    #[serde(default)]
    pub timeout_ms: Option<i64>,
}

/// Ceiling for `timeout_ms`.
pub const OVERVIEW_TIMEOUT_MAX_MS: i64 = 60_000;

/// Ceiling for `limit` and `edge_limit`, so a client cannot ask for a negative
/// or absurd `LIMIT`.
pub const OVERVIEW_BOUND_MAX: i64 = 10_000;

impl OverviewParams {
    /// Whether the request opted into the bounded response. `color_by` does
    /// not count: it never changed the body and must not start to. Neither does
    /// `timeout_ms`, which bounds the wait and not the response.
    #[must_use]
    pub const fn is_bounded(&self) -> bool {
        self.limit.is_some()
            || self.min_size.is_some()
            || self.include_edges.is_some()
            || self.edge_limit.is_some()
    }
}

#[derive(Debug, Serialize)]
pub struct ExpandResponse {
    pub cluster_id: Uuid,
    pub truncated: bool,
    /// Members the CALLER can read, never the stored `graph_clusters.size`
    /// (backlog 82d84fc9). `total_size - nodes.len()` is what the budget cut.
    pub total_size: i64,
    pub nodes: Vec<NodeOut>,
    pub edges: Vec<EdgeOut>,
    /// Count of edges the caller can read between the returned `nodes` whose `relationship` is
    /// not in `GRAPH_VIEW_RELATIONSHIPS` (e.g. `produced`, `same_source`,
    /// `CONTAINS`). Lets the GUI render "this node has N relationships not
    /// shown in the readability tier" instead of an ambiguous empty payload.
    pub filtered_edge_count: i64,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct NodeOut {
    pub id: Uuid,
    pub label: String,
    pub entity_type: String,
    pub pignistic_prob: Option<f64>,
    pub frame_id: Option<Uuid>,
    pub cluster_id: Option<Uuid>,
    pub conflict_k: Option<f64>,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct EdgeOut {
    pub source: Uuid,
    pub target: Uuid,
    pub relationship: String,
}

#[derive(Debug, Deserialize)]
pub struct ExpandParams {
    #[serde(default = "default_budget")]
    pub budget: i64,
    /// Override the default relationship allowlist for this request.
    /// Comma-separated list of relationship strings, or "*" / "all" for no filter.
    /// When absent, uses `GRAPH_VIEW_RELATIONSHIPS`.
    #[serde(default)]
    pub relationships: Option<String>,
}
const fn default_budget() -> i64 {
    200
}

#[derive(Debug, Deserialize)]
pub struct NeighborhoodParams {
    pub node_id: Uuid,
    #[serde(default = "default_hops")]
    pub hops: i64,
    #[serde(default = "default_budget")]
    pub budget: i64,
    /// Override the default relationship allowlist for this request.
    /// Comma-separated list of relationship strings, or "*" / "all" for no filter.
    /// When absent, uses `GRAPH_VIEW_RELATIONSHIPS`.
    #[serde(default)]
    pub relationships: Option<String>,
}
const fn default_hops() -> i64 {
    1
}

/// Cluster-level overview of the latest clustering run: supernodes and the
/// edges between them.
///
/// Viewer-scoped (backlog 82d84fc9): only clusters the caller can read a
/// member of, each aggregate recomputed over the readable members, and edge
/// weights over the readable edges between them. Ordering, `min_size`,
/// `limit`, `total_supernodes` and `truncated` all follow those recomputed
/// numbers, so none of them moves with a member the caller cannot read.
///
/// With no bound in the query string this returns EVERY such supernode
/// (`size DESC`) and EVERY such cluster edge; epigraph-gui reads that shape. A caller with a body budget (the Explorer
/// BFF) opts in with [`OverviewParams`]:
///
/// * `limit` / `min_size` select the top supernodes by `size DESC, id ASC`,
///   and then only the edges INDUCED among the returned supernodes come back;
/// * `edge_limit` keeps the heaviest edges (`weight DESC, cluster_a,
///   cluster_b`);
/// * `include_edges=false` skips the edge read entirely.
///
/// A bounded response also carries `total_supernodes` and `truncated`.
/// `timeout_ms` bounds the time instead: see [`OverviewParams::timeout_ms`].
pub async fn overview(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Query(params): Query<OverviewParams>,
) -> Result<Json<OverviewResponse>, (axum::http::StatusCode, String)> {
    use epigraph_db::GraphViewRepository;

    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "overview",
            "could not acquire a viewer-stamped connection"
        );
        (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "failed to acquire a scoped connection".to_string(),
        )
    })?;
    // A transaction, so that a `timeout_ms` bound is local to it: when the
    // client hangs up and this future is dropped, the bound goes with it and
    // never reaches the pooled connection's next user.
    let mut tx = sqlx::Acquire::begin(&mut *read)
        .await
        .map_err(|e| internal_db(e.into()))?;
    if let Some(ms) = params.timeout_ms {
        let ms = ms.clamp(1, OVERVIEW_TIMEOUT_MAX_MS).unsigned_abs();
        epigraph_db::lower_local_statement_timeout(&mut tx, std::time::Duration::from_millis(ms))
            .await
            .map_err(|e| internal_db(e.into()))?;
    }
    // The latest-run lookup lives in `ClusterRunRepository::latest`, not here:
    // the day it changes, an inlined copy would make
    // `GET /claims/:id/placement` hand out an id this route no longer
    // recognises.
    let latest = epigraph_db::ClusterRunRepository::latest(&mut *tx)
        .await
        .map_err(overview_failed)?;
    let Some(epigraph_db::ClusterRunRow {
        run_id,
        completed_at: generated_at,
        degraded,
    }) = latest
    else {
        return Ok(Json(OverviewResponse {
            run_id: None,
            generated_at: None,
            degraded: false,
            status: Some("no_clusters_computed"),
            supernodes: vec![],
            cluster_edges: vec![],
            total_supernodes: None,
            truncated: None,
        }));
    };

    let clamp = |n: i64| n.clamp(1, OVERVIEW_BOUND_MAX);
    let page = GraphViewRepository::cluster_overview(
        &mut *tx,
        &viewer,
        run_id,
        degraded,
        params.min_size,
        params.limit.map(clamp),
    )
    .await
    .map_err(overview_failed)?;
    let total = page.total;
    let supernodes: Vec<Supernode> = page
        .clusters
        .into_iter()
        .map(|c| Supernode {
            cluster_id: c.cluster_id,
            label: c.label,
            size: c.size,
            mean_betp: c.mean_betp,
            dominant_type: Some("claim".to_string()),
            dominant_frame_id: c.dominant_frame_id,
        })
        .collect();
    let nodes_cut = i64::try_from(supernodes.len()).unwrap_or(i64::MAX) < total;

    let mut edges_cut = false;
    // The clustering job writes no inter-cluster edges for a degraded run (its
    // clusters are frames, not communities), so none are recomputed for one.
    let cluster_edges = if params.include_edges.unwrap_or(true) && !degraded {
        // Restrict to the induced subgraph only when the supernode set was
        // actually bounded; with `edge_limit` alone every cluster is returned
        // and shipping every id as an array would be pure overhead.
        let induced: Option<Vec<Uuid>> = (params.limit.is_some() || params.min_size.is_some())
            .then(|| supernodes.iter().map(|s| s.cluster_id).collect());
        let edge_limit = params.edge_limit.map(clamp);
        let mut edges = GraphViewRepository::cluster_overview_edges(
            &mut *tx,
            &viewer,
            run_id,
            epigraph_jobs::cluster_graph::runner::EPISTEMIC_RELATIONSHIPS,
            induced.as_deref(),
            // One row past the cap distinguishes "cut" from "exactly fit".
            edge_limit.map(|n| n + 1),
        )
        .await
        .map_err(overview_failed)?;
        if let Some(cap) = edge_limit.and_then(|n| usize::try_from(n).ok()) {
            if edges.len() > cap {
                edges.truncate(cap);
                edges_cut = true;
            }
        }
        edges
            .into_iter()
            .map(|e| ClusterEdgeOut {
                a: e.a,
                b: e.b,
                weight: e.weight,
            })
            .collect()
    } else {
        vec![]
    };

    // Read-only: nothing to keep.
    tx.rollback().await.map_err(|e| internal_db(e.into()))?;

    let bounded = params.is_bounded();
    Ok(Json(OverviewResponse {
        run_id: Some(run_id),
        generated_at: Some(generated_at),
        degraded,
        status: None,
        supernodes,
        cluster_edges,
        total_supernodes: bounded.then_some(total),
        truncated: bounded.then_some(nodes_cut || edges_cut),
    }))
}

/// The answer to a failed overview read: a 503 when a statement ran past its
/// `statement_timeout` (`57014 query_canceled`), else the opaque 500.
fn overview_failed(e: epigraph_db::DbError) -> (axum::http::StatusCode, String) {
    let canceled = matches!(
        &e,
        epigraph_db::DbError::QueryFailed { source }
            if source
                .as_database_error()
                .and_then(sqlx::error::DatabaseError::code)
                .as_deref()
                == Some("57014")
    );
    if canceled {
        tracing::warn!(target: "api.overview_timeout", "communities overview ran past its time bound");
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "the communities overview ran past its time bound".to_string(),
        );
    }
    internal_db(e)
}

/// Expand one cluster into its member claims.
///
/// Everything is read as the caller's `Viewer`. A node's `label` is
/// `claims.content` verbatim, so before PR-07 this endpoint returned other
/// tenants' claim text to any authenticated principal that knew (or guessed,
/// from `/graph/overview`) a cluster id. `total_size` counts the members the
/// caller can read, and a cluster with none is the same 404 as a cluster that
/// is not in the latest run (backlog 82d84fc9).
pub async fn expand(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(cluster_id): Path<Uuid>,
    Query(params): Query<ExpandParams>,
) -> Result<Json<ExpandResponse>, (axum::http::StatusCode, String)> {
    use axum::http::StatusCode;
    // ONE viewer-stamped connection for every statement this handler runs, so
    // they all run under the same tenancy context.
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "expand",
            "could not acquire a viewer-stamped connection"
        );
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to acquire a scoped connection".to_string(),
        )
    })?;
    // Shared lookup, fed this handler's viewer-stamped connection so main's
    // one-connection property survives. `graph_cluster_runs` carries no
    // tenancy columns, so `latest` takes no viewer; see its doc.
    let latest_run = epigraph_db::ClusterRunRepository::latest(&mut *read)
        .await
        .map_err(internal_db)?;
    let Some(run_id) = latest_run.map(|r| r.run_id) else {
        return Err((StatusCode::NOT_FOUND, "no completed run".into()));
    };
    let total_size = epigraph_db::GraphViewRepository::cluster_visible_size(
        &mut *read, &viewer, cluster_id, run_id,
    )
    .await
    .map_err(internal_db)?;
    if total_size == 0 {
        // Unknown, or no member the caller can read: one answer, so a cluster
        // of unreadable claims is not confirmed to exist.
        return Err((StatusCode::NOT_FOUND, "cluster not in latest run".into()));
    }

    let budget = params.budget.max(1);
    let allowlist = resolve_relationship_filter(params.relationships.as_deref());
    // For ordering by allowlisted-degree, fall back to the full default list
    // when the request opts into "no filter" (i.e. `*`/`all`); otherwise the
    // ORDER BY collapses to all-zero and ordering becomes arbitrary.
    let degree_list: Vec<String> = match allowlist.as_deref() {
        Some(list) => list.to_vec(),
        None => GRAPH_VIEW_RELATIONSHIPS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    };
    let nodes: Vec<NodeOut> = epigraph_db::GraphViewRepository::expand_cluster_nodes(
        &mut *read,
        &viewer,
        cluster_id,
        run_id,
        &degree_list,
        budget,
    )
    .await
    .map_err(internal_db)?
    .into_iter()
    .map(|r| NodeOut {
        id: r.id,
        label: r.label,
        entity_type: r.entity_type,
        pignistic_prob: r.pignistic_prob,
        frame_id: r.frame_id,
        cluster_id: r.cluster_id,
        conflict_k: r.conflict_k,
    })
    .collect();

    let node_ids: Vec<Uuid> = nodes.iter().map(|n| n.id).collect();
    let (shown, hidden_by_type): (Vec<_>, Vec<_>) =
        epigraph_db::GraphViewRepository::cluster_node_edges(
            &mut *read,
            &viewer,
            &node_ids,
            allowlist.as_deref(),
        )
        .await
        .map_err(internal_db)?
        .into_iter()
        .partition(|e| e.is_allowed);
    let edges = shown
        .into_iter()
        .map(|e| EdgeOut {
            source: e.source_id,
            target: e.target_id,
            relationship: e.relationship,
        })
        .collect();
    let filtered_edge_count = i64::try_from(hidden_by_type.len()).unwrap_or(i64::MAX);

    // PR-07: `truncated` means "the budget cut this response short": there are
    // members the caller can read beyond the returned `nodes`. A cluster that
    // exactly fills the budget is complete. Both it and `total_size` are
    // viewer-scoped, so neither tells the caller about a member it cannot read.
    Ok(Json(ExpandResponse {
        cluster_id,
        truncated: total_size > nodes.len() as i64,
        total_size,
        nodes,
        edges,
        filtered_edge_count,
    }))
}

pub async fn neighborhood(
    State(_state): State<AppState>,
    Query(_params): Query<NeighborhoodParams>,
) -> Result<Json<()>, (axum::http::StatusCode, String)> {
    Err((
        axum::http::StatusCode::GONE,
        "GET /api/v1/graph/neighborhood is deprecated; use /graph/themes/{theme_id}/expand and /graph/neighborhoods/{neighborhood_id}/expand".into(),
    ))
}

#[derive(Debug, Serialize)]
pub struct ThemeOut {
    pub id: Uuid,
    /// The stored theme label, cut to 200 characters. NOT viewer-scoped. The
    /// theme scripts build stored labels from public, non-intake members only
    /// (`scripts/theme_lib.py::public_label_source`), but a label stored
    /// before that rule, until an operator relabels, may still be derived from
    /// members the caller cannot read. Residual recorded on
    /// `D-PR16-theme-cluster-viewer-scope`.
    pub label: String,
    /// Current claims assigned to this theme that the CALLER can read. Live,
    /// never the stored `claim_themes.claim_count` (backlog 57917c13).
    pub claim_count: i64,
}

#[derive(Debug, Serialize)]
pub struct ThemesOverviewResponse {
    pub themes: Vec<ThemeOut>,
    /// Themes with at least one member the caller can read.
    pub total: i64,
    /// Pass back as `after`; `null` at the end.
    pub next_cursor: Option<String>,
}

/// Query params of `GET /api/v1/graph/themes/overview`. Typed, so a
/// malformed `limit` is the query extractor's 400.
#[derive(Debug, Deserialize)]
pub struct ThemesOverviewParams {
    /// Page size, clamped to `1..=THEME_OVERVIEW_PAGE_MAX` (200, the default).
    #[serde(default)]
    pub limit: Option<i64>,
    /// The previous page's `next_cursor`, unchanged. Empty = first page.
    #[serde(default)]
    pub after: Option<String>,
}

/// `GET /api/v1/graph/themes/overview` — viewer-scoped, cursor-paged.
///
/// Which themes appear and their `claim_count` are per viewer (owner ruling
/// A1): a theme is listed only when the caller can read at least one current
/// member, and the count is of those members, ordered `claim_count DESC, id
/// ASC`. [`themes_expand`] holds the same per-viewer guarantees for one
/// theme's neighbourhoods; `/api/v1/themes/split-candidates` does not yet.
/// Labels are corpus-derived for mixed themes (see [`ThemeOut::label`]).
pub async fn themes_overview(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Query(params): Query<ThemesOverviewParams>,
) -> Result<Json<ThemesOverviewResponse>, (axum::http::StatusCode, String)> {
    use axum::http::StatusCode;
    use epigraph_db::repos::claim_theme::{ThemeOverviewCursor, THEME_OVERVIEW_PAGE_MAX};

    let limit = params
        .limit
        .unwrap_or(THEME_OVERVIEW_PAGE_MAX)
        .clamp(1, THEME_OVERVIEW_PAGE_MAX);
    let after = match params.after.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(token) => Some(ThemeOverviewCursor::decode(token).ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "malformed `after` cursor; pass back `next_cursor` of the previous page \
                 unchanged"
                    .to_string(),
            )
        })?),
    };

    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "themes_overview",
            "could not acquire a viewer-stamped connection"
        );
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to acquire a scoped connection".to_string(),
        )
    })?;
    let page = epigraph_db::ClaimThemeRepository::overview_page(&mut *read, &viewer, after, limit)
        .await
        .map_err(internal_db)?;

    Ok(Json(ThemesOverviewResponse {
        themes: page
            .themes
            .into_iter()
            .map(|t| ThemeOut {
                id: t.id,
                label: t.label,
                claim_count: t.member_count,
            })
            .collect(),
        total: page.total,
        next_cursor: page.next.map(|c| c.encode()),
    }))
}

#[derive(Debug, Serialize)]
pub struct NeighborhoodOut {
    pub id: Uuid,
    pub label: String,
    pub size: i32,
    pub mean_betp: Option<f64>,
    pub dominant_frame_id: Option<Uuid>,
}

#[derive(Debug, Serialize)]
pub struct NeighborhoodEdgeOut {
    pub a: Uuid,
    pub b: Uuid,
    pub weight: f64,
}

#[derive(Debug, Serialize)]
pub struct ThemeExpandResponse {
    pub theme_id: Uuid,
    /// The budget left out a neighbourhood the caller can read.
    pub truncated: bool,
    pub neighborhoods: Vec<NeighborhoodOut>,
    pub neighborhood_edges: Vec<NeighborhoodEdgeOut>,
}

/// `GET /api/v1/graph/themes/:theme_id/expand` — viewer-scoped (backlog
/// 01e0b839).
///
/// One viewer-stamped connection for the whole response. A theme the caller
/// cannot read any current member of is the same 404 as a theme that does not
/// exist, as in [`themes_overview`]. Each neighbourhood is listed only when
/// the caller can read at least one of its current members, and its `size`,
/// `mean_betp`, `dominant_frame_id` and the inter-neighbourhood edge weights
/// are recomputed over what the caller can read
/// (`GraphViewRepository::{theme_neighborhoods, theme_neighborhood_edges}`);
/// the stored aggregates, computed over every member, are not returned.
///
/// Labels are stored, not viewer-derived, and are built from public members
/// only: a neighbourhood's is `neighborhood-N` until
/// `scripts/label_themes_llm.py --neighborhoods` names it, and the
/// single-node answer for a theme with no run or no readable neighbourhood
/// carries the theme's own label (the one [`themes_overview`] returns).
pub async fn themes_expand(
    ViewerExtractor(viewer): crate::middleware::bearer::ViewerExtractor,
    State(state): State<AppState>,
    Path(theme_id): Path<Uuid>,
    Query(params): Query<ExpandParams>,
) -> Result<Json<ThemeExpandResponse>, (axum::http::StatusCode, String)> {
    use axum::http::StatusCode;
    use epigraph_db::GraphViewRepository;

    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "themes_expand",
            "could not acquire a viewer-stamped connection"
        );
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to acquire a scoped connection".to_string(),
        )
    })?;

    let Some(theme) = GraphViewRepository::theme_visible_summary(&mut *read, &viewer, theme_id)
        .await
        .map_err(internal_db)?
    else {
        return Err((StatusCode::NOT_FOUND, "theme not found".into()));
    };

    let latest_run = epigraph_db::ClusterRunRepository::latest(&mut *read)
        .await
        .map_err(internal_db)?;
    let Some(run_id) = latest_run.map(|r| r.run_id) else {
        return Ok(Json(synthesize_pre_run_response(theme_id, &theme)));
    };

    let budget = params.budget.max(1);
    // One row past the budget distinguishes "cut" from "exactly fit".
    let mut rows = GraphViewRepository::theme_neighborhoods(
        &mut *read,
        &viewer,
        run_id,
        theme_id,
        budget.saturating_add(1),
    )
    .await
    .map_err(internal_db)?;
    let kept = usize::try_from(budget).unwrap_or(usize::MAX);
    let truncated = rows.len() > kept;
    rows.truncate(kept);
    let neighborhoods: Vec<NeighborhoodOut> = rows
        .into_iter()
        .map(|n| NeighborhoodOut {
            id: n.id,
            label: n.label,
            size: n.size,
            mean_betp: n.mean_betp,
            dominant_frame_id: n.dominant_frame_id,
        })
        .collect();

    if neighborhoods.is_empty() {
        return Ok(Json(synthesize_pre_run_response(theme_id, &theme)));
    }

    let nbr_id_set: Vec<Uuid> = neighborhoods.iter().map(|n| n.id).collect();
    let edges: Vec<NeighborhoodEdgeOut> =
        GraphViewRepository::theme_neighborhood_edges(&mut *read, &viewer, run_id, &nbr_id_set)
            .await
            .map_err(internal_db)?
            .into_iter()
            .map(|e| NeighborhoodEdgeOut {
                a: e.a,
                b: e.b,
                weight: e.weight,
            })
            .collect();

    Ok(Json(ThemeExpandResponse {
        theme_id,
        truncated,
        neighborhoods,
        neighborhood_edges: edges,
    }))
}

/// The single-node answer when there is no run, or the run gave the caller no
/// readable neighbourhood of this theme: the theme itself, named by its
/// stored label (never the old literal `synthetic`), sized by its readable
/// current members.
fn synthesize_pre_run_response(
    theme_id: Uuid,
    theme: &epigraph_db::repos::graph_view::ThemeVisibleSummaryRow,
) -> ThemeExpandResponse {
    ThemeExpandResponse {
        theme_id,
        truncated: false,
        neighborhoods: vec![NeighborhoodOut {
            id: theme_id,
            label: theme.label.clone(),
            size: i32::try_from(theme.visible_members).unwrap_or(i32::MAX),
            mean_betp: None,
            dominant_frame_id: None,
        }],
        neighborhood_edges: vec![],
    }
}

/// A 500 for a failed statement. The driver's error is LOGGED, never sent:
/// the body is [`crate::errors::INTERNAL_ERROR_BODY`], as for every
/// `ApiError::InternalError` (F-route-error-text-remainder).
fn internal_db(e: epigraph_db::DbError) -> (axum::http::StatusCode, String) {
    tracing::error!(target: "api.internal_error", route = "graph", detail = %e, "internal error");
    (
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        crate::errors::INTERNAL_ERROR_BODY.to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every failed statement in this file answers through `internal_db`,
    /// which may not hand the driver's error text to the caller
    /// (F-route-error-text-remainder).
    #[test]
    fn internal_answers_never_carry_the_driver_error() {
        let driver = "relation \"graph_runs\" does not exist";
        let (status, body) = internal_db(epigraph_db::DbError::QueryFailed {
            source: sqlx::Error::Protocol(driver.to_string()),
        });
        assert_eq!(status, axum::http::StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!body.contains("graph_runs"), "{body}");
        assert!(!body.contains("does not exist"), "{body}");
        assert_eq!(body, crate::errors::INTERNAL_ERROR_BODY);
    }

    /// Relationship types we expect the graph view to traverse.
    /// Adding a row here without adding the matching string to
    /// `GRAPH_VIEW_RELATIONSHIPS` will fail this test, which is the point:
    /// the constant is the single source of truth for what the GUI's
    /// expand-this-node action will surface.
    const EXPECTED_INCLUDED: &[&str] = &[
        // Hierarchical
        "decomposes_to",
        "refines",
        "REFINES",
        "specializes",
        // Corroboration / support
        "CORROBORATES",
        "corroborates",
        "supports",
        "SUPPORTS",
        "provides_evidence",
        "asserts",
        "enables",
        // Contradiction / challenge
        "refutes",
        "contradicts",
        "CONTRADICTS",
        "challenges",
        // Argument continuation
        "continues_argument",
        "elaborates",
        // Equivalence / variants
        "same_as",
        "equivalent_to",
        // The belief-neutral identity link: legacy `EQUIVALENT_TO` rows
        // (backlog f07e9624) and the `SAME_MEANING_AS` rows HTTP
        // `POST /api/v1/edges` and MCP `link_epistemic` write now (backlog
        // c64875db).
        "EQUIVALENT_TO",
        "SAME_MEANING_AS",
        "analogous",
        "variant_of",
        "definitional_variant_of",
        // Generic / cross-reference
        "relates_to",
        "RELATES_TO",
        // Lineage / temporal
        "supersedes",
        "SUPERSEDES",
        "derived_from",
        "DERIVED_FROM",
        "derives_from",
    ];

    /// Relationships the design explicitly excludes — keep them out so a
    /// future "just add everything" refactor doesn't pollute the subgraph.
    const EXPECTED_EXCLUDED: &[&str] = &[
        "same_source",
        "produced",
        "has_method_capability",
        "section_follows",
        "CONTAINS",
        "DUPLICATE",
    ];

    #[test]
    fn graph_view_allowlist_contains_expected_relationships() {
        for rel in EXPECTED_INCLUDED {
            assert!(
                GRAPH_VIEW_RELATIONSHIPS.contains(rel),
                "missing from allowlist: {rel}",
            );
        }
    }

    #[test]
    fn graph_view_allowlist_excludes_design_excluded_relationships() {
        for rel in EXPECTED_EXCLUDED {
            assert!(
                !GRAPH_VIEW_RELATIONSHIPS.contains(rel),
                "should not be in allowlist: {rel}",
            );
        }
    }

    #[test]
    fn expand_response_serializes_filtered_count() {
        let r = ExpandResponse {
            cluster_id: Uuid::nil(),
            truncated: false,
            total_size: 1,
            nodes: Vec::new(),
            edges: Vec::new(),
            filtered_edge_count: 7,
        };
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["filtered_edge_count"], 7);
    }

    #[test]
    fn resolve_filter_none_returns_default_allowlist() {
        let result = resolve_relationship_filter(None).unwrap();
        // Pick any well-known default from GRAPH_VIEW_RELATIONSHIPS to avoid coupling
        // this test to the full set. Either "decomposes_to" or "supports" is a stable
        // choice — see the constant definition near the top of graph.rs.
        assert!(result.contains(&"decomposes_to".to_string()));
        assert!(result.contains(&"supports".to_string()));
    }

    #[test]
    fn resolve_filter_empty_string_falls_back_to_default() {
        let result = resolve_relationship_filter(Some("")).unwrap();
        assert!(result.contains(&"decomposes_to".to_string()));
    }

    #[test]
    fn resolve_filter_whitespace_only_falls_back_to_default() {
        let result = resolve_relationship_filter(Some("   ")).unwrap();
        assert!(result.contains(&"decomposes_to".to_string()));
    }

    #[test]
    fn resolve_filter_star_returns_none() {
        assert!(resolve_relationship_filter(Some("*")).is_none());
    }

    #[test]
    fn resolve_filter_all_case_insensitive() {
        assert!(resolve_relationship_filter(Some("ALL")).is_none());
        assert!(resolve_relationship_filter(Some("All")).is_none());
        assert!(resolve_relationship_filter(Some("all")).is_none());
    }

    #[test]
    fn resolve_filter_expands_a_folded_relationship_to_both_spellings() {
        // Backlog 3ce5e00c: `?relationships=SUPPORTS` used to bind the one
        // spelling, so every canonical lower-case `supports` edge was counted
        // as filtered out, and `?relationships=supports` hid the legacy rows.
        for asked in ["SUPPORTS", "supports", "Supports"] {
            assert_eq!(
                resolve_relationship_filter(Some(asked)).unwrap(),
                vec!["supports".to_string(), "SUPPORTS".to_string()],
                "{asked}"
            );
        }
        // Mixed with an unfolded entry; repeats collapse.
        assert_eq!(
            resolve_relationship_filter(Some("contradicts,REFINES,CONTRADICTS")).unwrap(),
            vec![
                "contradicts".to_string(),
                "CONTRADICTS".to_string(),
                "REFINES".to_string()
            ]
        );
        // The default allow-list covers both spellings of every folded one.
        let default = resolve_relationship_filter(None).unwrap();
        for rel in ["supports", "contradicts", "corroborates", "refutes"] {
            assert!(default.contains(&rel.to_string()), "{rel}");
            assert!(default.contains(&rel.to_ascii_uppercase()), "{rel}");
        }
    }

    #[test]
    fn resolve_filter_comma_separated_trims_and_filters_empty() {
        let result =
            resolve_relationship_filter(Some("produced, same_source ,  ,CONTAINS")).unwrap();
        assert_eq!(
            result,
            vec![
                "produced".to_string(),
                "same_source".to_string(),
                "CONTAINS".to_string()
            ]
        );
    }
}
