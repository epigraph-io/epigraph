//! The review queue of candidate claims and edges (migration 417, backlog
//! d24e7189): rows stored for review, which move no belief until a writer of
//! the group that owns them commits them.
//!
//! * `list_candidates`: what waits that the caller can read;
//! * `decide_candidate_claims` / `decide_candidate_edges`: commit or reject
//!   up to 500 in one transaction. Two tools, because a claim's decision takes
//!   `claims:write` and an edge's `edges:write`;
//! * `stage_candidate_claim` / `stage_candidate_edge`: store one, through the
//!   write path of `submit_claim` / `link_epistemic`.
//!
//! The decision rules are `epigraph_engine::candidate_review`'s, shared with
//! the HTTP routes (`epigraph-api`'s `routes/candidates.rs`).

use epigraph_core::ClaimId;
use epigraph_db::repos::claim::KeysetPosition;
use epigraph_db::{CandidateKind, CandidateStateRepository, ClaimRepository, EdgeRepository};
use epigraph_engine::candidate_review::{
    stage_refusal, unwired_link_message, ReviewError, ReviewRequest,
};
use rmcp::model::*;

use crate::errors::{
    db_caller_error, internal_error, internal_error_logged, invalid_params, parse_uuid, McpError,
};
use crate::server::EpiGraphMcpFull;
use crate::tools::link_epistemic::{
    check_link_request, record_link_edge, screen_compound_target, upsert_link_edge,
    withhold_link_words,
};
use crate::types::{
    DecideCandidatesParams, LinkEpistemicParams, ListCandidatesParams, SubmitClaimParams,
};

fn success_json(value: &impl serde::Serialize) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(value).map_err(internal_error)?,
    )]))
}

pub async fn list_candidates(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: ListCandidatesParams,
) -> Result<CallToolResult, McpError> {
    let kind = params
        .kind
        .as_deref()
        .map(|raw| {
            CandidateKind::parse(raw)
                .ok_or_else(|| invalid_params("kind must be 'claim' or 'edge'"))
        })
        .transpose()?;
    let limit = params.limit.unwrap_or(50).clamp(1, 500);
    let after = params
        .after
        .as_deref()
        .map(|raw| {
            KeysetPosition::decode(raw)
                .ok_or_else(|| invalid_params("after must be a next_cursor this tool returned"))
        })
        .transpose()?;

    let mut read = server.read_as(viewer, "list_candidates").await?;
    let mut rows = CandidateStateRepository::list_queue(&mut read, viewer, kind, after, limit + 1)
        .await
        .map_err(internal_error)?;
    read.commit().await.map_err(internal_error)?;

    // One row past the page says whether there is another.
    let more = rows.len() as i64 > limit;
    rows.truncate(limit as usize);
    let mut out = serde_json::json!({
        "candidates": rows
            .iter()
            .map(|r| {
                let mut row = serde_json::json!({
                    "kind": r.kind,
                    "id": r.id,
                    "owner_group_id": r.owner_group_id,
                    "created_at": r.created_at,
                    "can_decide": r.can_decide,
                });
                if r.kind == CandidateKind::Claim.as_str() {
                    row["content"] = serde_json::json!(r.content);
                    row["agent_id"] = serde_json::json!(r.agent_id);
                } else {
                    row["relationship"] = serde_json::json!(r.relationship);
                    row["source_id"] = serde_json::json!(r.source_id);
                    row["target_id"] = serde_json::json!(r.target_id);
                }
                row
            })
            .collect::<Vec<_>>(),
    });
    if let (true, Some(last)) = (more, rows.last()) {
        out["next_cursor"] = serde_json::json!(last.cursor().encode());
    }
    success_json(&out)
}

pub async fn decide_candidate_claims(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: DecideCandidatesParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    decide(
        server,
        viewer,
        CandidateKind::Claim,
        params,
        auth,
        "decide_candidate_claims",
    )
    .await
}

pub async fn decide_candidate_edges(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: DecideCandidatesParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    decide(
        server,
        viewer,
        CandidateKind::Edge,
        params,
        auth,
        "decide_candidate_edges",
    )
    .await
}

async fn decide(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    kind: CandidateKind,
    params: DecideCandidatesParams,
    auth: Option<&epigraph_auth::AuthContext>,
    tool: &'static str,
) -> Result<CallToolResult, McpError> {
    let ids = params
        .ids
        .iter()
        .map(|id| parse_uuid(id))
        .collect::<Result<Vec<_>, _>>()?;
    let request = ReviewRequest::new(kind, &params.decision, &ids, params.reason.as_deref())
        .map_err(|(field, reason)| invalid_params(format!("{field}: {reason}")))?;

    let actor = server.write_identity(auth, viewer).await?;
    let mut tx = crate::claim_helper::begin_author_stamped_tx(server, actor, tool).await?;
    let report = request.apply(&mut tx, viewer).await.map_err(|e| match e {
        ReviewError::Db(e) => db_caller_error(e),
        ReviewError::Wire { edge, cause } => {
            internal_error_logged(unwired_link_message(edge), cause)
        }
        ReviewError::Refold(e) => internal_error(e),
    })?;
    tx.commit().await.map_err(internal_error)?;

    success_json(&serde_json::json!({
        "decision": params.decision,
        "decided": report.outcome.decided,
        "not_decided": report.not_decided,
        "wired_edges": report.outcome.wired_edges,
        "refolded_targets": report.outcome.refolded_targets,
        "live_twins": report.live_twins,
    }))
}

pub async fn stage_candidate_claim(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: SubmitClaimParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    let staged = crate::tools::claims::stage_claim_response(server, viewer, params, auth).await?;
    let mut out = serde_json::to_value(&staged).map_err(internal_error)?;
    out["candidate_state"] = serde_json::json!("candidate");
    success_json(&out)
}

pub async fn stage_candidate_edge(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: LinkEpistemicParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    const TOOL: &str = "stage_candidate_edge";
    let mut link = check_link_request(
        &params.source_claim_id,
        &params.target_claim_id,
        &params.relationship,
        params.properties,
    )?;
    if let Some(reason) = stage_refusal(&link.relationship, link.properties.as_ref()) {
        return Err(invalid_params(reason));
    }

    let actor = server.write_identity(auth, viewer).await?;
    let actor_id = actor.agent_id();
    let mut tx = crate::claim_helper::begin_author_stamped_tx(server, actor, TOOL).await?;

    let mut target_content = String::new();
    for (side, id) in [
        ("source_claim_id", link.source_id),
        ("target_claim_id", link.target_id),
    ] {
        let Some(claim) = ClaimRepository::get_by_id(&mut *tx, viewer, ClaimId::from_uuid(id))
            .await
            .map_err(internal_error)?
        else {
            return Err(invalid_params(format!("{side} {id} not found")));
        };
        target_content = claim.content;
    }
    let partial_contradiction_risk =
        screen_compound_target(server, &mut tx, &link, &target_content, TOOL, actor_id).await?;

    let withheld = withhold_link_words(&mut tx, &mut link).await?;
    let edge_key = server.edge_signing_key().await?;
    CandidateStateRepository::arm_candidate_writes(&mut tx)
        .await
        .map_err(internal_error)?;
    let edge = upsert_link_edge(&mut tx, edge_key, &link).await?;
    if !edge.was_created {
        // Dropped, not committed: the existing link is left as it is.
        return Err(invalid_params(format!(
            "this link already exists (edge {}); nothing was staged",
            edge.edge_id
        )));
    }
    CandidateStateRepository::disarm_candidate_writes(&mut tx)
        .await
        .map_err(internal_error)?;
    let recorded = crate::write_identity::write_actor(Some(actor_id), auth);
    record_link_edge(&mut tx, &recorded, &edge, &link).await;
    let owned_by_caller = EdgeRepository::owned_by_session(&mut *tx, edge.edge_id)
        .await
        .map_err(internal_error)?;
    tx.commit().await.map_err(internal_error)?;
    if let Some(risk) = &partial_contradiction_risk {
        risk.log_accepted(TOOL, Some(actor_id));
    }

    let mut out = serde_json::json!({
        "edge_id": edge.edge_id,
        "relationship": link.relationship,
        "candidate_state": "candidate",
        "owned_by_caller": owned_by_caller,
    });
    if let Some(risk) = &partial_contradiction_risk {
        out["partial_contradiction_risk"] = serde_json::to_value(risk).map_err(internal_error)?;
    }
    if let Some(notice) = withheld {
        out[epigraph_db::PROPERTIES_WITHHELD_KEY] = notice.into();
    }
    success_json(&out)
}

#[cfg(test)]
mod tests {
    use crate::tools::link_epistemic::{EPISTEMIC_RELATIONSHIPS, STRUCTURAL_RELATIONSHIPS};
    use epigraph_engine::candidate_review::STAGEABLE_RELATIONSHIPS;
    use std::collections::BTreeSet;

    /// A relationship added to `link_epistemic` must be decided on here too:
    /// can it wait for review, or does it act as soon as the row exists?
    /// `shifted_to` is the one that does not wait.
    #[test]
    fn the_stageable_links_are_link_epistemics() {
        let stageable: BTreeSet<_> = STAGEABLE_RELATIONSHIPS.iter().copied().collect();
        let linkable: BTreeSet<_> = EPISTEMIC_RELATIONSHIPS
            .iter()
            .chain(STRUCTURAL_RELATIONSHIPS)
            .copied()
            .filter(|r| *r != "shifted_to")
            .collect();
        assert_eq!(stageable, linkable);
    }
}
