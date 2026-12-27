//! Per-theme Louvain pass: builds a Louvain decomposition of each
//! semantic theme's atomic-claim subgraph, persisted to `graph_neighborhoods`,
//! `claim_neighborhood_membership`, and `neighborhood_edges`.
//!
//! ## What is "atomic"?
//!
//! A claim is included in the theme subgraph when it:
//!   - has `claims.theme_id = <theme>`, AND
//!   - is current: a superseded or retired claim keeps its `theme_id`, but no
//!     reader of a run shows it, AND
//!   - is not sealed (no `claim_encryption` row), whatever its `theme_id`, AND
//!   - is neither a compound nor procedural by the ONE role spelling
//!     (`epigraph_db::repos::claim_role::{IS_COMPOUND_SQL, IS_PROCEDURAL_SQL}`;
//!     backlog fe1cdcdf): an atom, a standalone claim, or a rule.
//!
//! A compound's cached BetP is a fold of its own BBAs, not a belief derived
//! from its leaves, so it must not enter a neighbourhood's `mean_betp`. The
//! role decides "compound" over IN-FORCE `decomposes_to` edges to current
//! children: a claim whose decomposition was retired is an atom again. (This
//! replaced a hand-rolled "has any `decomposes_to` out-edge" test, which read
//! retired edges too and excluded every procedural interior node but kept
//! procedural leaves.)
//!
//! ## Edge weights
//!
//! Edge weight = `forward_strength` from `edge_to_factor_type(relationship)`
//! (see migration 011). Edges whose `forward_strength = 0` (e.g. CONTRADICTS,
//! DERIVED_FROM) contribute nothing to the modularity signal — the Louvain
//! filter `weight > 0` discards them before they reach the algorithm. Only
//! edges in force count, here and in `neighborhood_edges`.
//!
//! ## Skip thresholds
//!
//! When a theme has fewer than `SKIP_THRESHOLD_NODES` nodes **or** fewer than
//! `SKIP_THRESHOLD_EDGES` positive-weight edges we skip Louvain and produce a
//! **single synthetic neighborhood** holding all claims.  This avoids spending
//! Louvain iterations on trivially small subgraphs.
//!
//! Both thresholds default to **50 nodes** and **10 edges**.  When a theme has
//! fewer than `skip_threshold_nodes` nodes **or** fewer than
//! `skip_threshold_edges` positive-weight edges we skip Louvain and produce a
//! single synthetic neighborhood.  These values are overridable via `Config`
//! so that integration tests can set them to 0 and always exercise the Louvain
//! path without needing large fixtures.

use std::collections::HashMap;

use epigraph_db::repos::claim_role::{is_compound_sql, is_procedural_sql};
use epigraph_db::repos::cluster_neighborhood::{ClusterNeighborhoodRepository, NewNeighborhood};
use epigraph_db::repos::edge::EDGE_IN_FORCE;
use sqlx::PgPool;
use uuid::Uuid;

use super::louvain::{louvain, LouvainInput};

/// Configuration for the per-theme neighborhood pass.
#[derive(Debug)]
pub struct Config {
    pub resolution: f64,
    /// Minimum number of in-theme nodes required to run Louvain.
    /// Themes with fewer nodes than this emit a single synthetic neighborhood.
    pub skip_threshold_nodes: usize,
    /// Minimum number of positive-weight edges required to run Louvain.
    /// Themes with fewer edges than this emit a single synthetic neighborhood.
    pub skip_threshold_edges: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            resolution: 1.0,
            skip_threshold_nodes: SKIP_THRESHOLD_NODES,
            skip_threshold_edges: SKIP_THRESHOLD_EDGES,
        }
    }
}

/// Minimum number of in-theme nodes required to run Louvain (production default).
/// Below this, we emit a single synthetic neighborhood.
pub const SKIP_THRESHOLD_NODES: usize = 50;

/// Minimum number of positive-weight edges required to run Louvain (production default).
/// Below this, we emit a single synthetic neighborhood.
pub const SKIP_THRESHOLD_EDGES: usize = 10;

#[derive(Debug, sqlx::FromRow)]
struct AtomRow {
    id: Uuid,
    pignistic_prob: Option<f64>,
    frame_id: Option<Uuid>,
}

#[derive(Debug, sqlx::FromRow)]
struct WeightedEdgeRow {
    source: Uuid,
    target: Uuid,
    weight: f64,
}

/// Run the neighborhood detection pass for themes.
///
/// When `theme_ids` is `None`, all themes in `claim_themes` are processed.
/// When `Some(ids)`, only the specified themes are processed.  Scoping by
/// theme is useful for incremental re-runs (e.g., after a new ingest) and
/// for integration tests running against a live DB that has many themes.
///
/// For each theme, fetches its atomic claims, runs Louvain community detection
/// over the SUPPORTS/positive-weight subgraph, and writes the results to:
/// - `graph_neighborhoods` (one row per community)
/// - `claim_neighborhood_membership` (one row per claim)
/// - `neighborhood_edges` (one row per cross-neighborhood edge with weight > 0)
///
/// An error in one theme is logged and skipped; other themes continue.
pub async fn run_theme_neighborhoods(
    pool: &PgPool,
    run_id: Uuid,
    cfg: &Config,
    theme_ids: Option<&[Uuid]>,
) -> Result<(), sqlx::Error> {
    let themes = ClusterNeighborhoodRepository::theme_ids(pool, theme_ids).await?;

    for theme_id in themes {
        if let Err(e) = run_one_theme(pool, run_id, theme_id, cfg).await {
            tracing::warn!(
                theme_id = %theme_id,
                error = ?e,
                "neighborhood pass failed for theme; skipping"
            );
        }
    }
    Ok(())
}

/// Run the neighborhood detection pass for a single theme.
async fn run_one_theme(
    pool: &PgPool,
    run_id: Uuid,
    theme_id: Uuid,
    cfg: &Config,
) -> Result<(), sqlx::Error> {
    // Fetch the theme's atoms: every current, unsealed claim in this theme that is neither a
    // compound nor procedural by the ONE role spelling (`claim_role`; backlog
    // fe1cdcdf). A compound's cached BetP is a fold of its own BBAs, not a
    // belief, so it stays out of the neighbourhood and its `mean_betp`; a
    // workflow tree's truth is a lifecycle marker. Uses DISTINCT ON (c.id) to
    // collapse multiple frame memberships to one row.
    let atoms_sql = format!(
        r#"
        SELECT DISTINCT ON (c.id) c.id, c.pignistic_prob, cf.frame_id
        FROM claims c
        LEFT JOIN claim_frames cf ON cf.claim_id = c.id
        WHERE c.theme_id = $1
          AND c.is_current
          AND NOT EXISTS (SELECT 1 FROM claim_encryption ce WHERE ce.claim_id = c.id)
          AND NOT {compound}
          AND NOT {procedural}
        ORDER BY c.id, cf.frame_id
        "#,
        compound = is_compound_sql("c"),
        procedural = is_procedural_sql("c"),
    );
    let atoms: Vec<AtomRow> = sqlx::query_as::<_, AtomRow>(&atoms_sql)
        .bind(theme_id)
        .fetch_all(pool)
        .await?;

    if atoms.is_empty() {
        return Ok(());
    }

    let atom_ids: Vec<Uuid> = atoms.iter().map(|a| a.id).collect();

    // Pull positive-weight edges in force between in-theme atoms.
    // Uses a LATERAL join on edge_to_factor_type() to evaluate the function
    // once per row (cheaper than a correlated subquery).
    let edges: Vec<WeightedEdgeRow> = sqlx::query_as::<_, WeightedEdgeRow>(&format!(
        r#"
        SELECT e.source_id AS source,
               e.target_id AS target,
               ft.forward_strength AS weight
        FROM edges e
        LEFT JOIN LATERAL edge_to_factor_type(e.relationship) ft ON true
        WHERE e.source_id = ANY($1)
          AND e.target_id = ANY($1)
          AND {EDGE_IN_FORCE}
          AND ft.forward_strength > 0
        "#
    ))
    .bind(&atom_ids)
    .fetch_all(pool)
    .await?;

    // Below threshold: emit a single synthetic neighborhood.
    if atoms.len() < cfg.skip_threshold_nodes || edges.len() < cfg.skip_threshold_edges {
        return write_single_neighborhood(pool, run_id, theme_id, &atoms).await;
    }

    // Map UUIDs → dense u32 indices for Louvain.
    let mut id_to_idx: HashMap<Uuid, u32> = HashMap::with_capacity(atoms.len());
    for (i, a) in atoms.iter().enumerate() {
        id_to_idx.insert(a.id, i as u32);
    }

    let mut weighted_pairs: Vec<(u32, u32, f64)> = Vec::with_capacity(edges.len());
    for e in &edges {
        let (Some(&a), Some(&b)) = (id_to_idx.get(&e.source), id_to_idx.get(&e.target)) else {
            continue;
        };
        if a == b {
            continue;
        }
        weighted_pairs.push((a, b, e.weight));
    }

    let result = louvain(&LouvainInput {
        node_count: atoms.len(),
        edges: weighted_pairs,
        resolution: cfg.resolution,
    })
    .map_err(|e| sqlx::Error::Protocol(format!("louvain: {e}")))?;

    write_neighborhoods(pool, run_id, theme_id, &atoms, &result.assignments).await?;
    ClusterNeighborhoodRepository::write_neighborhood_edges(pool, run_id, theme_id).await
}

/// Emit a single neighborhood containing all atoms (used when the subgraph is
/// too small for Louvain to be meaningful).
async fn write_single_neighborhood(
    pool: &PgPool,
    run_id: Uuid,
    theme_id: Uuid,
    atoms: &[AtomRow],
) -> Result<(), sqlx::Error> {
    let (mean_betp, dominant_frame_id) = aggregate_neighborhood(atoms, |_| true);
    let neighborhood = NewNeighborhood {
        id: Uuid::new_v4(),
        label: "neighborhood-1".to_string(),
        mean_betp,
        dominant_frame_id,
        members: atoms.iter().map(|a| a.id).collect(),
    };
    ClusterNeighborhoodRepository::write_neighborhoods(pool, run_id, theme_id, &[neighborhood])
        .await
}

/// Write Louvain community results to the neighborhoods tables.
async fn write_neighborhoods(
    pool: &PgPool,
    run_id: Uuid,
    theme_id: Uuid,
    atoms: &[AtomRow],
    assignments: &[u32],
) -> Result<(), sqlx::Error> {
    let mut groups: HashMap<u32, Vec<usize>> = HashMap::new();
    for (idx, comm) in assignments.iter().enumerate() {
        groups.entry(*comm).or_default().push(idx);
    }

    let neighborhoods: Vec<NewNeighborhood> = groups
        .values()
        .enumerate()
        .map(|(n_idx, members)| {
            let (mean_betp, dominant_frame_id) =
                aggregate_neighborhood(atoms, |i| members.contains(&i));
            NewNeighborhood {
                id: Uuid::new_v4(),
                // Always the positional placeholder, never the dominant frame's
                // id (backlog 01e0b839). The frame is computed over EVERY
                // member, private ones included, and is stored in its own
                // `dominant_frame_id` column; a UUID is no name either.
                // `scripts/label_themes_llm.py --neighborhoods` replaces the
                // placeholder with a name built from public members only.
                label: format!("neighborhood-{}", n_idx + 1),
                mean_betp,
                dominant_frame_id,
                members: members.iter().map(|&m| atoms[m].id).collect(),
            }
        })
        .collect();
    ClusterNeighborhoodRepository::write_neighborhoods(pool, run_id, theme_id, &neighborhoods).await
}

/// Compute mean pignistic probability and dominant frame for a subset of atoms.
fn aggregate_neighborhood<F: Fn(usize) -> bool>(
    atoms: &[AtomRow],
    member: F,
) -> (Option<f64>, Option<Uuid>) {
    let mut sum = 0.0_f64;
    let mut n = 0i32;
    let mut frame_counts: HashMap<Uuid, i32> = HashMap::new();

    for (i, a) in atoms.iter().enumerate() {
        if !member(i) {
            continue;
        }
        if let Some(b) = a.pignistic_prob {
            sum += b;
            n += 1;
        }
        if let Some(f) = a.frame_id {
            *frame_counts.entry(f).or_insert(0) += 1;
        }
    }

    let mean_betp = if n > 0 { Some(sum / n as f64) } else { None };
    let dominant = frame_counts
        .iter()
        .max_by_key(|(_, c)| **c)
        .map(|(k, _)| *k);
    (mean_betp, dominant)
}
