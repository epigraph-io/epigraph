#![allow(clippy::wildcard_imports)]

use rmcp::model::*;

use crate::errors::{internal_error, McpError};
use crate::server::EpiGraphMcpFull;
use crate::types::*;

use epigraph_db::repos::factor::FactorRepository;
use epigraph_db::SheafRepository;

fn success_json(value: &impl serde::Serialize) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(value).map_err(internal_error)?,
    )]))
}

/// GET-equivalent: compute CDST sheaf sections for all claims.
///
/// Reads every visible claim's whole in-force neighbourhood (relationships
/// matched case-insensitively) and scores it with
/// `epigraph_engine::build_cdst_sections`: a directional positive edge
/// constrains only its target, and `params.profile` picks the restriction
/// factors. `limit` truncates the OUTPUT (worst first), never the scan.
/// A shortfall that competition inside the claim's alternative set explains is
/// listed apart (`epigraph_engine::alternative_competition`).
pub async fn check_sheaf_consistency(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: CheckSheafConsistencyParams,
) -> Result<CallToolResult, McpError> {
    let min_radius = params.min_radius.unwrap_or(0.1);
    let limit = params.limit.unwrap_or(50).clamp(1, 200);
    let profile = match params.profile.as_deref() {
        Some("regulatory") => epigraph_engine::sheaf::RestrictionProfile::regulatory(),
        _ => epigraph_engine::sheaf::RestrictionProfile::scientific(),
    };

    let mut read = server.read_as(viewer, "check_sheaf_consistency").await?;
    let rows = SheafRepository::get_claim_neighbor_betp_pairs(&mut *read, viewer, None)
        .await
        .map_err(internal_error)?;
    let contradicted = epigraph_engine::contradicted_claims(
        rows.iter()
            .map(|r| (r.claim_id, r.neighbor_id, r.relationship.as_str())),
    );
    let alternative_sets: epigraph_engine::cdst_bp::AltSetMembership =
        FactorRepository::in_force_alternative_sets(&mut read, viewer, &contradicted)
            .await
            .map_err(internal_error)?
            .into_iter()
            .collect();

    let neighbor_rows: Vec<epigraph_engine::NeighborRow> = rows
        .iter()
        .filter_map(|row| {
            Some(epigraph_engine::NeighborRow {
                claim_id: row.claim_id,
                local: interval(
                    row.claim_betp?,
                    row.claim_belief,
                    row.claim_plausibility,
                    row.claim_open_world,
                ),
                neighbor_id: row.neighbor_id,
                neighbor: interval(
                    row.neighbor_betp?,
                    row.neighbor_belief,
                    row.neighbor_plausibility,
                    row.neighbor_open_world,
                ),
                relationship: row.relationship.clone(),
                outgoing: row.direction == "outgoing",
            })
        })
        .collect();

    let (sections, mut alternative_competition) =
        epigraph_engine::build_cdst_sections_with_alternatives(
            &neighbor_rows,
            &profile,
            &alternative_sets,
        );
    // As for the sections: the same cut-off, and a list the limit truncates.
    alternative_competition.retain(|c| c.shortfall >= min_radius);
    let alternative_competition_count = alternative_competition.len();
    alternative_competition.truncate(limit as usize);

    let mut sections: Vec<SheafSectionEntry> = sections
        .into_iter()
        .map(|section| SheafSectionEntry {
            node_id: section.node_id.to_string(),
            local_betp: section.local_betp,
            expected_betp: section.expected_betp,
            consistency_radius: section.consistency_radius,
            neighbor_count: section.neighbor_count,
            local_belief: section.local_interval.bel,
            local_plausibility: section.local_interval.pl,
            open_world_local: section.open_world_local,
            open_world_expected: section.open_world_expected,
            interval_inconsistency: section.interval_inconsistency,
            ignorance_inconsistency: section.ignorance_inconsistency,
        })
        .filter(|s| s.consistency_radius >= min_radius)
        .collect();

    // Sort by consistency_radius descending (worst first).
    sections.sort_by(|a, b| {
        b.consistency_radius
            .partial_cmp(&a.consistency_radius)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    sections.truncate(limit as usize);

    let max_radius = sections
        .first()
        .map(|s| s.consistency_radius)
        .unwrap_or(0.0);

    success_json(&CheckSheafConsistencyResponse {
        sections,
        min_radius_threshold: min_radius,
        max_radius,
        alternative_competition,
        alternative_competition_count,
    })
}

/// A claim's belief interval from its cached scalars: `[bel, pl]` around
/// BetP, falling back to the point interval at BetP when Bel / Pl are NULL,
/// with the measured open-world mass when there is one.
fn interval(
    betp: f64,
    belief: Option<f64>,
    plausibility: Option<f64>,
    open_world: Option<f64>,
) -> epigraph_engine::EpistemicInterval {
    let base = epigraph_engine::EpistemicInterval::from_scalar(
        betp,
        belief.unwrap_or(betp),
        plausibility.unwrap_or(betp),
    );
    epigraph_engine::EpistemicInterval::new(
        base.bel,
        base.pl,
        open_world.unwrap_or(base.open_world),
    )
}

/// Compute sheaf cohomology — global inconsistency measure with decomposed H¹.
pub async fn sheaf_cohomology(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: SheafCohomologyParams,
) -> Result<CallToolResult, McpError> {
    let threshold = params.threshold.unwrap_or(0.05);

    let mut read = server.read_as(viewer, "sheaf_cohomology").await?;
    let edge_pairs = SheafRepository::get_epistemic_edge_pairs(&mut *read, viewer, None)
        .await
        .map_err(internal_error)?;
    let contradicted = epigraph_engine::contradicted_claims(
        edge_pairs
            .iter()
            .map(|e| (e.source_id, e.target_id, e.relationship.as_str())),
    );
    let alternative_sets: epigraph_engine::cdst_bp::AltSetMembership =
        FactorRepository::in_force_alternative_sets(&mut read, viewer, &contradicted)
            .await
            .map_err(internal_error)?
            .into_iter()
            .collect();

    let profile = epigraph_engine::sheaf::RestrictionProfile::scientific();

    let cdst_obstructions: Vec<epigraph_engine::CdstSheafObstruction> = edge_pairs
        .iter()
        .filter_map(|ep| {
            let source_betp = ep.source_betp?;
            let target_betp = ep.target_betp?;

            let source_iv = epigraph_engine::EpistemicInterval::from_scalar(
                source_betp,
                ep.source_belief.unwrap_or(source_betp),
                ep.source_plausibility.unwrap_or(source_betp),
            );
            let source_iv = epigraph_engine::EpistemicInterval::new(
                source_iv.bel,
                source_iv.pl,
                ep.source_open_world.unwrap_or(source_iv.open_world),
            );

            let target_iv = epigraph_engine::EpistemicInterval::from_scalar(
                target_betp,
                ep.target_belief.unwrap_or(target_betp),
                ep.target_plausibility.unwrap_or(target_betp),
            );
            let target_iv = epigraph_engine::EpistemicInterval::new(
                target_iv.bel,
                target_iv.pl,
                ep.target_open_world.unwrap_or(target_iv.open_world),
            );

            Some(epigraph_engine::compute_cdst_edge_inconsistency(
                ep.source_id,
                ep.target_id,
                source_iv,
                target_iv,
                &ep.relationship,
                &profile,
            ))
        })
        .collect();

    let (cohomology, mut alternative_competition) =
        epigraph_engine::compute_cdst_cohomology_with_alternatives(
            cdst_obstructions,
            threshold,
            &profile,
            &alternative_sets,
        );
    let alternative_competition_count = alternative_competition.len();
    alternative_competition.truncate(50);

    let top_obstructions: Vec<CdstObstructionEntry> = cohomology
        .obstructions
        .iter()
        .take(50)
        .map(|o| CdstObstructionEntry {
            source_id: o.source_id.to_string(),
            target_id: o.target_id.to_string(),
            relationship: o.relationship.clone(),
            source_betp: o.source_interval.betp(),
            target_betp: o.target_interval.betp(),
            expected_target_betp: o.expected_interval.betp(),
            edge_inconsistency: o.interval_inconsistency,
            obstruction_kind: format!("{:?}", o.obstruction_kind),
            conflict_component: o.conflict_component,
            ignorance_component: o.ignorance_component,
            open_world_component: o.open_world_component,
        })
        .collect();

    success_json(&SheafCohomologyResponse {
        h0: cohomology.h0,
        h1: cohomology.h1,
        h1_normalized: cohomology.h1_normalized,
        edge_count: cohomology.edge_count,
        consistency_threshold: threshold,
        conflict_h1: cohomology.conflict_h1,
        ignorance_h1: cohomology.ignorance_h1,
        open_world_h1: cohomology.open_world_h1,
        belief_conflict_count: cohomology.belief_conflict_count,
        open_world_spread_count: cohomology.open_world_spread_count,
        frame_closure_count: cohomology.frame_closure_count,
        ignorance_drift_count: cohomology.ignorance_drift_count,
        obstructions: top_obstructions,
        obstruction_count: cohomology.obstructions.len(),
        alternative_competition,
        alternative_competition_count,
    })
}

/// Phase 2: reconcile sheaf obstructions via interval belief propagation.
pub async fn reconcile_sheaf(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: ReconcileSheafParams,
) -> Result<CallToolResult, McpError> {
    let mut read = server.read_as(viewer, "reconcile_sheaf").await?;
    let edge_pairs = SheafRepository::get_epistemic_edge_pairs(&mut *read, viewer, None)
        .await
        .map_err(internal_error)?;

    let profile = match params.profile.as_deref() {
        Some("regulatory") => epigraph_engine::sheaf::RestrictionProfile::regulatory(),
        _ => epigraph_engine::sheaf::RestrictionProfile::scientific(),
    };

    // Hand the connection back before computing: the run needs none.
    read.commit().await.map_err(internal_error)?;

    let recon_config = epigraph_engine::ReconciliationConfig::for_request(
        params.min_inconsistency,
        params.max_depth,
    );

    // CPU-bound over every epistemic edge the caller can read, so it runs off
    // the async workers.
    let (result, recon_config) = tokio::task::spawn_blocking(move || {
        let result = epigraph_engine::reconcile_edge_pairs(&edge_pairs, &profile, &recon_config);
        (result, recon_config)
    })
    .await
    .map_err(internal_error)?;

    let updated_intervals: Vec<UpdatedIntervalEntry> = result
        .updated_intervals
        .iter()
        .take(200)
        .map(|(id, iv)| UpdatedIntervalEntry {
            node_id: id.to_string(),
            bel: iv.bel,
            pl: iv.pl,
            betp: iv.betp(),
            open_world: iv.open_world,
        })
        .collect();

    let frame_evidence_proposals: Vec<FrameEvidenceProposalEntry> = result
        .frame_evidence_proposals
        .iter()
        .take(50)
        .map(|p| FrameEvidenceProposalEntry {
            target_claim_id: p.target_claim_id.to_string(),
            evidence_source_id: p.evidence_source_id.to_string(),
            proposed_reduction: p.proposed_reduction,
            confidence: p.confidence,
            scope_description: p.scope_description.clone(),
        })
        .collect();

    let oversized_clusters: Vec<OversizedClusterEntry> = result
        .oversized_clusters
        .iter()
        .map(|c| OversizedClusterEntry {
            node_count: c.node_count,
            obstruction_count: c.obstruction_count,
            max_inconsistency: c.max_inconsistency,
        })
        .collect();

    success_json(&ReconcileSheafResponse {
        clusters_processed: result.clusters_processed,
        converged: result.converged,
        total_iterations: result.total_iterations,
        updated_count: result.updated_intervals.len(),
        updated_intervals,
        frame_evidence_proposals,
        oversized_clusters,
        edges_without_factor: result.edges_without_factor,
        min_inconsistency: recon_config.min_inconsistency,
        max_depth: recon_config.max_depth,
    })
}
