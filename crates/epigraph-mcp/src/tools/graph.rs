#![allow(clippy::wildcard_imports)]

use std::collections::{HashSet, VecDeque};

use rmcp::model::*;

use crate::errors::{internal_error, parse_uuid, McpError};
use crate::server::EpiGraphMcpFull;
use crate::types::*;

use epigraph_core::ClaimId;
use epigraph_db::{
    AgentRepository, ClaimRepository, EdgeEnd, EdgeRepository, EdgeRow, IncidentEdges,
    PaperRepository,
};

fn success_json(value: &impl serde::Serialize) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(value).map_err(internal_error)?,
    )]))
}

pub async fn get_neighborhood(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: GetNeighborhoodParams,
) -> Result<CallToolResult, McpError> {
    let asked_id = parse_uuid(&params.node_id)?;
    let limit = params.limit.unwrap_or(50).clamp(1, 200);
    let direction = params.direction.as_deref().unwrap_or("both");

    let mut read = server.read_as(viewer, "get_neighborhood").await?;
    // The old id of a merged paper or author record answers for the one it was
    // merged into (backlog 34864fb5), for a caller who may read both rows; for
    // anyone else it stays an id with no edges, like an unknown one.
    let node_id = PaperRepository::resolve_merged_conn(&mut read, asked_id)
        .await
        .map_err(internal_error)?;
    let node_id = AgentRepository::merged_into(&mut *read, node_id)
        .await
        .map_err(internal_error)?
        .unwrap_or(node_id);

    // The node's REAL endpoint type(s), read from the viewer-filtered edges
    // (backlog cdd8d097). The repo reads below key on `(id, type)`, and this
    // tool used to pass the literal "claim", so a paper, workflow or agent node
    // returned 0 edges.
    let node_types = EdgeRepository::endpoint_types(&mut *read, viewer, node_id)
        .await
        .map_err(internal_error)?;

    // Retirement is judged on the database clock, the one `valid_to` is
    // compared against by every in-force read (`EDGE_IN_FORCE`). Retired edges
    // are left out unless `include_retired` is set, BEFORE the cut to `limit`,
    // so they cannot crowd live ones off the page (backlog c7b9d39f).
    let now = EdgeRepository::db_now(&mut *read)
        .await
        .map_err(internal_error)?;
    let in_force_at = (!params.include_retired.unwrap_or(false)).then_some(now);

    // Every filter and the cut run in SQL (backlog 8ec97b71): a hub's edges
    // are never all loaded to serve `limit` of them. One more than `limit` is
    // asked for, so a cut page says so. A filter on a case-folded relationship
    // (`supports`, `contradicts`, `corroborates`, `refutes`) matches every
    // stored spelling of it (backlog 3ce5e00c); any other relationship is
    // matched exactly (`REFINES` != `refines`).
    let mut ends = Vec::new();
    if direction == "outgoing" || direction == "both" {
        ends.push(EdgeEnd::Source);
    }
    if direction == "incoming" || direction == "both" {
        ends.push(EdgeEnd::Target);
    }
    let mut rows: Vec<EdgeRow> = Vec::new();
    let mut retired_omitted = 0i64;
    for end in ends {
        for node_type in &node_types {
            let of = IncidentEdges {
                node_id,
                node_type,
                end,
                relationship: params.relationship.as_deref(),
            };
            let wanted = limit + 1 - rows.len() as i64;
            if wanted > 0 {
                rows.extend(
                    EdgeRepository::incident_page(&mut *read, viewer, &of, in_force_at, wanted)
                        .await
                        .map_err(internal_error)?,
                );
            }
            if in_force_at.is_some() {
                retired_omitted +=
                    EdgeRepository::count_retired_incident(&mut *read, viewer, &of, now)
                        .await
                        .map_err(internal_error)?;
            }
        }
    }
    let truncated = rows.len() as i64 > limit;
    rows.truncate(limit as usize);
    let edge_ids: Vec<uuid::Uuid> = rows.iter().map(|e| e.id).collect();
    let uncommitted =
        epigraph_db::CandidateStateRepository::uncommitted_among(&mut read, viewer, &[], &edge_ids)
            .await
            .map_err(internal_error)?;
    let edges: Vec<NeighborhoodEdge> = rows
        .into_iter()
        .map(|e| neighborhood_edge(e, now, &uncommitted))
        .collect();

    success_json(&NeighborhoodResponse {
        node_id: node_id.to_string(),
        resolved_from: (node_id != asked_id).then(|| asked_id.to_string()),
        node_types,
        edge_count: edges.len(),
        edges,
        truncated,
        retired_omitted,
    })
}

/// The most outgoing edges [`traverse`] follows from one node, per endpoint
/// type. Above the node limit's own maximum (100), so a node's cut fan-out can
/// still fill a page; a cut sets `truncated`.
pub const TRAVERSE_MAX_EDGES_PER_NODE: i64 = 200;

fn neighborhood_edge(
    e: EdgeRow,
    now: chrono::DateTime<chrono::Utc>,
    uncommitted: &epigraph_db::UncommittedRows,
) -> NeighborhoodEdge {
    let retired = e.retired_at(now);
    NeighborhoodEdge {
        edge_id: e.id.to_string(),
        source_id: e.source_id.to_string(),
        source_type: e.source_type,
        target_id: e.target_id.to_string(),
        target_type: e.target_type,
        relationship: e.relationship,
        valid_to: e.valid_to.map(|t| t.to_rfc3339()),
        retired,
        candidate_state: uncommitted.state_of(e.id),
    }
}

pub async fn traverse(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: TraverseParams,
) -> Result<CallToolResult, McpError> {
    let asked_id = parse_uuid(&params.start_id)?;
    let max_depth = params.max_depth.unwrap_or(2).clamp(1, 4) as i32;
    let node_limit = params.limit.unwrap_or(50).clamp(1, 100) as usize;
    let min_truth = params.min_truth.unwrap_or(0.0);

    let mut visited: HashSet<uuid::Uuid> = HashSet::new();
    let mut nodes = Vec::new();
    // Ids pushed into `nodes`. Not `visited`, which also holds nodes that were
    // queued but never admitted (node cap) or were dropped by `min_truth`.
    let mut admitted: HashSet<uuid::Uuid> = HashSet::new();
    // Every edge followed during the walk, as raw (id, source, target, relationship).
    // Filtered to edges between ADMITTED nodes only after the walk (backlog
    // cdd8d097): the node cap and `min_truth` bound `nodes`, but each expanded
    // node contributes up to `TRAVERSE_MAX_EDGES_PER_NODE` edges here, and the
    // BFS admits a target only after the edge to it was collected, so the
    // filter cannot run at push time.
    let mut collected: Vec<(uuid::Uuid, uuid::Uuid, uuid::Uuid, String)> = Vec::new();
    // Each queued node carries the endpoint type(s) it is known by (backlog
    // aedde855). A node reached over an edge takes that edge's `target_type`;
    // the start node's are read from its visible edges. The walk used to
    // expand every node with `get_by_source(.., "claim")`, so it could neither
    // leave a paper or workflow node nor type one as anything but 'unknown'.
    let mut queue: VecDeque<(uuid::Uuid, i32, Vec<String>)> = VecDeque::new();
    let mut depth_reached = 0;
    // Whether a node's edges were cut at the cap, or a reached node was left
    // unvisited at the node limit (backlog 8ec97b71).
    let mut truncated = false;

    // Every read below propagates its error (backlog d6d73a05). A swallowed one
    // served a partial walk that looked complete, and on a transaction-mode
    // read it also aborted the transaction the rest of the walk runs in.
    let mut read = server.read_as(viewer, "traverse").await?;
    // As in `get_neighborhood`. Only the start node needs it: a merge moves the
    // old row's edges to the surviving one, so the walk meets the new id.
    let start_id = PaperRepository::resolve_merged_conn(&mut read, asked_id)
        .await
        .map_err(internal_error)?;
    let start_id = AgentRepository::merged_into(&mut *read, start_id)
        .await
        .map_err(internal_error)?
        .unwrap_or(start_id);
    let start_types = EdgeRepository::endpoint_types(&mut *read, viewer, start_id)
        .await
        .map_err(internal_error)?;
    queue.push_back((start_id, 0, start_types));
    visited.insert(start_id);

    while let Some((current_id, depth, node_types)) = queue.pop_front() {
        if nodes.len() >= node_limit {
            truncated = true;
            break;
        }
        depth_reached = depth_reached.max(depth);

        // Label/truth come from the claims table, so only a claim has them. A
        // node with no known type (no visible edges: an isolated start node) is
        // still probed as a claim, as before.
        let may_be_claim = node_types.is_empty() || node_types.iter().any(|t| t == "claim");
        let (label, truth) = if may_be_claim {
            match ClaimRepository::get_by_id(&mut *read, viewer, ClaimId::from_uuid(current_id))
                .await
                .map_err(internal_error)?
            {
                Some(claim) => (
                    Some(claim.content.chars().take(100).collect::<String>()),
                    Some(claim.truth_value.value()),
                ),
                None => (None, None),
            }
        } else {
            (None, None)
        };

        // Filter by min_truth — on the Dempster-Shafer pignistic probability,
        // NOT on `claims.truth_value` (backlog 14b98adc). No DS write path
        // refreshes `truth_value`, so a node thoroughly refuted by epistemic
        // edges kept clearing a caller's gate at its pre-edge authored value.
        //
        // Resolved per node rather than batched because the walk is a BFS: the
        // frontier is not known until the node ahead of it has been expanded.
        // This is the same shape as the `get_by_id` above, so it adds at most
        // one query per visited node (capped at `node_limit` = 100) — and it is
        // skipped entirely on the DEFAULT path, where `min_truth` is 0.0 and
        // the comparison cannot drop anything whichever column it reads.
        let belief_score = match truth {
            Some(tv) if min_truth > 0.0 => {
                let resolved = ClaimRepository::effective_belief_batch(
                    &mut *read,
                    viewer,
                    std::slice::from_ref(&current_id),
                )
                .await
                .map_err(internal_error)?
                .get(&current_id)
                .copied()
                // Absent key == invisible / deleted mid-walk. Fall back to the
                // truth_value already in hand.
                .unwrap_or(tv);
                Some(resolved)
            }
            other => other,
        };
        if let Some(score) = belief_score {
            if score < min_truth {
                continue;
            }
        }

        admitted.insert(current_id);
        nodes.push(TraverseNode {
            id: current_id.to_string(),
            node_type: if truth.is_some() {
                "claim".to_string()
            } else {
                // The recorded endpoint type ('paper', 'workflow', 'agent',
                // ...). 'unknown' only when none is visible.
                node_types
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "unknown".to_string())
            },
            label,
            truth_value: truth,
            // What `min_truth` was compared against: the DS pignistic
            // probability, or `truth_value` when the node carries no DS cache.
            // On the default `min_truth = 0.0` path this is `truth_value` for
            // now and is resolved in one batch after the walk.
            belief_score,
            depth,
            candidate_state: None,
        });

        if depth < max_depth {
            // Outgoing edges under every type this node is known by. A node
            // with no known type is expanded as a claim, the previous
            // behaviour for exactly that case.
            let expand_as: Vec<String> = if node_types.is_empty() {
                vec!["claim".to_string()]
            } else {
                node_types
            };
            for node_type in &expand_as {
                // The relationship filter runs in SQL, before the cap, so other
                // edges cannot use the cap up.
                let of = IncidentEdges {
                    node_id: current_id,
                    node_type,
                    end: EdgeEnd::Source,
                    relationship: params.relationship.as_deref(),
                };
                let mut outgoing = EdgeRepository::incident_page(
                    &mut *read,
                    viewer,
                    &of,
                    None,
                    TRAVERSE_MAX_EDGES_PER_NODE + 1,
                )
                .await
                .map_err(internal_error)?;
                if outgoing.len() as i64 > TRAVERSE_MAX_EDGES_PER_NODE {
                    truncated = true;
                    outgoing.truncate(TRAVERSE_MAX_EDGES_PER_NODE as usize);
                }

                for e in outgoing {
                    collected.push((e.id, e.source_id, e.target_id, e.relationship));

                    if visited.insert(e.target_id) {
                        queue.push_back((e.target_id, depth + 1, vec![e.target_type]));
                    }
                }
            }
        }
    }

    // On the default path (`min_truth` 0.0) the per-node lookup above is
    // skipped, because it cannot change which nodes are admitted. It used to
    // leave `belief_score` holding the AUTHORED `truth_value`, so the same
    // claim read 0.40 here and 0.62 from `recall` (backlog 1574d9b4). One
    // batched read after the walk fills in the score `recall` reports: the DS
    // pignistic probability when the claim has DS state, else `truth_value`.
    // A claim absent from the map keeps the `truth_value` already in hand
    // (`effective_belief_batch`'s fall-back contract). A FAILED read fails the
    // call: `belief_score` would otherwise carry the authored value unmarked.
    if min_truth <= 0.0 {
        let claim_ids: Vec<uuid::Uuid> = nodes
            .iter()
            .filter(|n| n.truth_value.is_some())
            .filter_map(|n| n.id.parse().ok())
            .collect();
        let beliefs = ClaimRepository::effective_belief_batch(&mut *read, viewer, &claim_ids)
            .await
            .map_err(internal_error)?;
        for node in &mut nodes {
            let resolved = node
                .id
                .parse::<uuid::Uuid>()
                .ok()
                .and_then(|id| beliefs.get(&id));
            if let (Some(_), Some(score)) = (node.truth_value, resolved) {
                node.belief_score = Some(*score);
            }
        }
    }

    // Mark the claims and edges that are not committed.
    let claim_ids: Vec<uuid::Uuid> = admitted.iter().copied().collect();
    let edge_ids: Vec<uuid::Uuid> = collected.iter().map(|(id, ..)| *id).collect();
    let uncommitted = epigraph_db::CandidateStateRepository::uncommitted_among(
        &mut read, viewer, &claim_ids, &edge_ids,
    )
    .await
    .map_err(internal_error)?;
    for node in &mut nodes {
        node.candidate_state = node.id.parse().ok().and_then(|id| uncommitted.state_of(id));
    }

    // Keep only edges whose endpoints were both admitted. An edge to a node
    // beyond the node cap, or to one `min_truth` dropped, would otherwise
    // dangle; `edges_omitted` counts them.
    let collected_count = collected.len();
    let edges: Vec<TraverseEdge> = collected
        .into_iter()
        .filter(|(_, source, target, _)| admitted.contains(source) && admitted.contains(target))
        .map(|(id, source, target, relationship)| TraverseEdge {
            source_id: source.to_string(),
            target_id: target.to_string(),
            relationship,
            candidate_state: uncommitted.state_of(id),
        })
        .collect();
    let edges_omitted = collected_count - edges.len();

    success_json(&TraverseResponse {
        start_id: start_id.to_string(),
        resolved_from: (start_id != asked_id).then(|| asked_id.to_string()),
        nodes,
        edges,
        edges_omitted,
        truncated,
        depth_reached,
    })
}
