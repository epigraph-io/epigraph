//! Orchestrates a single clustering run: load edges + claims, run Louvain,
//! compute supernode metadata, persist results, GC old runs.
//!
//! Every statement is in `epigraph_db::repos::cluster_run::ClusterRunRepository`
//! (its "nightly Louvain run" section; backlog c6a964f8). This module keeps
//! the algorithm and the per-cluster aggregates (`mean_betp`, the dominant
//! frame, the label).

use epigraph_db::repos::cluster_run::{ClusterRunRepository, LouvainClaimNode, NewGraphCluster};
use sqlx::PgPool;
use std::collections::HashMap;
use uuid::Uuid;

use super::louvain::{louvain, LouvainInput};

/// Edge relationship strings considered "epistemic" for clustering. Governance
/// edges (OCCUPIES, GOVERNED_BY, HAS_ROLE) are excluded by NOT being listed.
///
/// Both stored spellings of each relationship are listed: the HTTP route and DS
/// writers store `SUPPORTS` / `CONTRADICTS`, MCP `link_epistemic` stores
/// `supports` / `contradicts`, and they are the same relationship
/// (`epigraph_core::edge::relationships::CASE_FOLDED_RELATIONSHIPS`).
pub const EPISTEMIC_RELATIONSHIPS: &[&str] =
    &["SUPPORTS", "supports", "CONTRADICTS", "contradicts"];

#[derive(Debug)]
pub struct RunConfig {
    pub resolution: f64,
    pub retain_runs: u32,
}

#[derive(Debug)]
pub struct RunSummary {
    pub run_id: Uuid,
    pub cluster_count: usize,
    pub degraded: bool,
}

type ClaimRow = LouvainClaimNode;

pub async fn run_clustering(pool: &PgPool, cfg: &RunConfig) -> Result<RunSummary, sqlx::Error> {
    // Schema reality (verified against migrations/001_initial_schema.sql, 2026-04-27):
    //   - `claims` has NO `frame_id` column; frame association is via the `claim_frames`
    //     join table (PK: claim_id, frame_id). A claim can belong to multiple frames; for
    //     clustering "dominant frame" we pick one, the lowest frame id
    //     (`ClusterRunRepository::louvain_claim_nodes`).
    let claims: Vec<ClaimRow> = ClusterRunRepository::louvain_claim_nodes(pool).await?;
    let edges: Vec<(Uuid, Uuid)> =
        ClusterRunRepository::louvain_edges(pool, EPISTEMIC_RELATIONSHIPS).await?;

    // Map claim UUIDs to dense u32 ids.
    let mut id_to_idx: HashMap<Uuid, u32> = HashMap::with_capacity(claims.len());
    for (i, c) in claims.iter().enumerate() {
        id_to_idx.insert(c.id, i as u32);
    }
    let mut edge_pairs: Vec<(u32, u32, f64)> = Vec::with_capacity(edges.len());
    for (source, target) in &edges {
        let (Some(&a), Some(&b)) = (id_to_idx.get(source), id_to_idx.get(target)) else {
            continue;
        };
        if a == b {
            continue;
        }
        edge_pairs.push((a, b, 1.0));
    }

    let input = LouvainInput {
        node_count: claims.len(),
        edges: edge_pairs,
        resolution: cfg.resolution,
    };
    let result = louvain(&input).map_err(|e| sqlx::Error::Protocol(format!("louvain: {e}")))?;

    let run_id = Uuid::new_v4();
    let degraded = unique_count(&result.assignments) < 2;

    if degraded {
        write_degraded_by_frame(pool, &claims, run_id).await?;
    } else {
        write_clusters(pool, &claims, &result.assignments, run_id).await?;
    }

    let cluster_count = unique_count_after_write(pool, run_id).await?;
    ClusterRunRepository::insert_louvain_run(pool, run_id, cluster_count as i32, degraded).await?;

    // Per-theme neighborhood pass (additive; does not affect community clustering).
    // Uses the production-default skip thresholds; passes None to walk every theme.
    if let Err(e) = super::neighborhood::run_theme_neighborhoods(
        pool,
        run_id,
        &super::neighborhood::Config::default(),
        None,
    )
    .await
    {
        tracing::warn!(run_id = %run_id, error = ?e, "neighborhood pass failed; communities still persisted");
    }

    ClusterRunRepository::gc_louvain_runs(pool, cfg.retain_runs).await?;

    Ok(RunSummary {
        run_id,
        cluster_count,
        degraded,
    })
}

fn unique_count(assignments: &[u32]) -> usize {
    let mut seen: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    for a in assignments {
        seen.insert(*a);
    }
    seen.len()
}

async fn unique_count_after_write(pool: &PgPool, run_id: Uuid) -> Result<usize, sqlx::Error> {
    Ok(ClusterRunRepository::louvain_cluster_count(pool, run_id).await? as usize)
}

async fn write_clusters(
    pool: &PgPool,
    claims: &[ClaimRow],
    assignments: &[u32],
    run_id: Uuid,
) -> Result<(), sqlx::Error> {
    // Build per-community aggregates: members, mean_betp, dominant_frame_id.
    use std::collections::HashMap;
    let mut groups: HashMap<u32, Vec<usize>> = HashMap::new();
    for (idx, comm) in assignments.iter().enumerate() {
        groups.entry(*comm).or_default().push(idx);
    }

    let mut cluster_ids: HashMap<u32, Uuid> = HashMap::new();
    let mut rows: Vec<NewGraphCluster> = Vec::with_capacity(groups.len());
    for (comm, members) in &groups {
        let cluster_id = Uuid::new_v4();
        cluster_ids.insert(*comm, cluster_id);

        let size = members.len() as i32;
        let mut sum_betp = 0.0_f64;
        let mut count_betp = 0i32;
        let mut frame_counts: HashMap<Uuid, i32> = HashMap::new();
        for &m in members {
            if let Some(b) = claims[m].pignistic_prob {
                sum_betp += b;
                count_betp += 1;
            }
            if let Some(f) = claims[m].frame_id {
                *frame_counts.entry(f).or_insert(0) += 1;
            }
        }
        let mean_betp = if count_betp > 0 {
            Some(sum_betp / count_betp as f64)
        } else {
            None
        };
        let dominant_frame_id = frame_counts
            .iter()
            .max_by_key(|(_, c)| **c)
            .map(|(k, _)| *k);
        let label = dominant_frame_id
            .map(|f| f.to_string())
            .unwrap_or_else(|| format!("cluster-{comm}"));

        rows.push(NewGraphCluster {
            id: cluster_id,
            label,
            size,
            mean_betp,
            dominant_frame_id,
        });
    }

    let memberships: Vec<(Uuid, Uuid)> = assignments
        .iter()
        .enumerate()
        .map(|(idx, comm)| (claims[idx].id, cluster_ids[comm]))
        .collect();

    // Inter-cluster edge counts are aggregated in the same transaction.
    ClusterRunRepository::write_louvain_clusters(
        pool,
        run_id,
        &rows,
        false,
        &memberships,
        Some(EPISTEMIC_RELATIONSHIPS),
    )
    .await
}

async fn write_degraded_by_frame(
    pool: &PgPool,
    claims: &[ClaimRow],
    run_id: Uuid,
) -> Result<(), sqlx::Error> {
    use std::collections::HashMap;
    let mut by_frame: HashMap<Uuid, Vec<usize>> = HashMap::new();
    let mut orphans: Vec<usize> = Vec::new();
    for (i, c) in claims.iter().enumerate() {
        match c.frame_id {
            Some(f) => by_frame.entry(f).or_default().push(i),
            None => orphans.push(i),
        }
    }
    let mut rows: Vec<NewGraphCluster> = Vec::with_capacity(by_frame.len() + 1);
    let mut memberships: Vec<(Uuid, Uuid)> = Vec::with_capacity(claims.len());
    for (frame, members) in &by_frame {
        let cluster_id = Uuid::new_v4();
        rows.push(NewGraphCluster {
            id: cluster_id,
            label: frame.to_string(),
            size: members.len() as i32,
            mean_betp: mean_betp_of(claims, members),
            dominant_frame_id: Some(*frame),
        });
        memberships.extend(members.iter().map(|&m| (claims[m].id, cluster_id)));
    }
    if !orphans.is_empty() {
        let cluster_id = Uuid::new_v4();
        rows.push(NewGraphCluster {
            id: cluster_id,
            label: "unframed".to_string(),
            size: orphans.len() as i32,
            mean_betp: mean_betp_of(claims, &orphans),
            dominant_frame_id: None,
        });
        memberships.extend(orphans.iter().map(|&m| (claims[m].id, cluster_id)));
    }
    ClusterRunRepository::write_louvain_clusters(pool, run_id, &rows, true, &memberships, None)
        .await
}

fn mean_betp_of(claims: &[ClaimRow], idxs: &[usize]) -> Option<f64> {
    let mut sum = 0.0_f64;
    let mut n = 0i32;
    for &i in idxs {
        if let Some(b) = claims[i].pignistic_prob {
            sum += b;
            n += 1;
        }
    }
    if n == 0 {
        None
    } else {
        Some(sum / n as f64)
    }
}
