//! `GET /api/v1/claims/:id/ego` — the hydrated, degree-capped depth-1
//! neighbourhood of a claim (plan §2.2).
//!
//! The claim page's outlink list and the graph canvas both read this one
//! route. It replaces `GET /claims/:id/neighborhood` + one `GET /claims/:id`
//! per neighbour for that job: the N+1 runs against a 10-connection pool with
//! no statement timeout, and `claim_neighborhood`'s 500-edge cut collects
//! outgoing rows first, so a claim with many outlinks loses every backlink.
//!
//! # What a viewer cannot see is absent
//!
//! A centre claim the viewer may not read is a 404, byte-identical to the 404
//! for a uuid that names nothing — not a centre-only body with a zeroed degree,
//! which confirmed the claim existed.
//!
//! A *neighbour* the viewer may not read is simply not in `nodes`, and the edge
//! that pointed at it is dropped with it. That rule is unchanged from the
//! redaction era; only its trigger is. A raw `claim_id` plus a relationship
//! name already says more than an absent node should — it says a claim exists,
//! that it stands in this relation to the centre, and which relation. The
//! trigger is now "not in the hydrated set" rather than "redacted", which also
//! covers the id that matches no row in any entity table.
//!
//! # A bare typed node is for a neighbour with no tenancy to withhold
//!
//! "Not in the hydrated set" used to mean *dropped* only for a `claim`. Every
//! other type was emitted as a bare typed node — id, declared type, edges
//! kept — and `evidence`, `reasoning_traces`, `perspectives`, `contexts`,
//! `communities` and `frames` all carry their own `(visibility,
//! owner_group_id)`, so a non-member received the id, type and relationship of
//! a group-private row. For a trace it was also an oracle: a non-member read
//! label `"trace"` where a member read `"deductive (0.90)"`.
//!
//! A bare node is now emitted only for a type in
//! `EgoEdges::untenanted_types` — `EgoRepository::untenanted_entity_types`,
//! i.e. a registered type whose declared tier is not `'columns'` AND whose
//! backing table has no `owner_group_id` to filter on (agent, activity, …;
//! `paper` is hydrated, and filtered, since migration 246). Anything else
//! that did not hydrate is DROPPED together with its edges:
//! a tenanted row the viewer may not read, an id no table knows about, and a
//! type this route cannot check are one answer, which is what stops the
//! difference between them being readable off the response.
//!
//! The decision is fail-closed by construction: the set names the types that
//! may be shown, so an unregistered type, or a type registered after this code
//! was written, is withheld rather than published.
//!
//! `total_edges` needs no correction here. `EgoRepository::edges` counts the
//! degree inside the same viewer predicate that produces the edge rows — and
//! since that predicate dispatches on the far endpoint's type with the same
//! `untenanted_types` set this handler uses, the number is the visible degree
//! by construction rather than the true degree minus whatever this handler
//! happened to drop. `truncated` stays cap-only, so the pair says "the cap cut
//! the list" and never "there is more you cannot see".
//!
//! # A claim node carries no cached BetP
//!
//! A claim node is `{ id, entity_type, label, content, truth_value, labels,
//! is_current }`. There is deliberately no `pignistic_prob` (nor `belief` /
//! `plausibility`): a compound claim's cached belief columns are a fold of its
//! own BBAs rather than a value derived from its leaves, so serving them needs
//! the claim's role, and this payload is a flat hydration with no role to
//! dispatch on. Colouring a compound's node by its cached BetP would show a
//! viewer a number that does not mean what the colour implies, so the field is
//! absent rather than present with a caveat.
//!
//! The Explorer's graph canvas ramps node fill on `truth_value` for this
//! reason; the claim page's belief figure comes from
//! `GET /api/v1/claims/:id/belief`, which is role-aware and frame-scoped. Do
//! not re-add a belief field here — `epigraph-db`'s
//! `tests/no_role_blind_belief_reads.rs` will fail, and registering the reader
//! instead would move DONE criterion D5 backwards.
//!
//! All SQL lives in `epigraph_db::EgoRepository`.

use std::collections::{HashMap, HashSet};

use axum::{
    extract::{Path, Query, State},
    Json,
};
use epigraph_db::visibility::Viewer;
use epigraph_db::{EgoEntity, EgoRepository};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::errors::ApiError;
use crate::middleware::bearer::ViewerExtractor;
use crate::state::AppState;

const DEFAULT_MAX_DEGREE: u32 = 40;
const MIN_MAX_DEGREE: u32 = 1;
const MAX_MAX_DEGREE: u32 = 200;

/// Longest `label` this route emits. Counted in characters and cut on a char
/// boundary — the same rule `load_subgraph_conn` uses, at the length the graph
/// canvas renders.
const MAX_LABEL_CHARS: usize = 160;

#[derive(Debug, Deserialize)]
pub struct EgoQuery {
    /// `u32` rather than `u8`/`u16` so an out-of-range value is clamped here
    /// instead of rejected by axum as a plain-text 400.
    #[serde(default)]
    pub max_degree: Option<u32>,
    /// Comma-separated relationship names, matched case-insensitively. Absent
    /// or empty means every relationship.
    #[serde(default)]
    pub relationships: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct EgoNode {
    pub id: Uuid,
    pub entity_type: String,
    pub label: String,
    // Claim-only fields. Omitted, not null, for other entity types — the
    // convention every other read route here follows.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truth_value: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub labels: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_current: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct EgoEdge {
    pub id: Uuid,
    pub source_id: Uuid,
    pub target_id: Uuid,
    pub source_type: String,
    pub target_type: String,
    pub relationship: String,
    /// Relative to the centre: `"out"` when the centre is the edge's source.
    pub direction: &'static str,
}

#[derive(Debug, Serialize)]
pub struct EgoResponse {
    pub center: EgoNode,
    pub nodes: Vec<EgoNode>,
    pub edges: Vec<EgoEdge>,
    /// Every depth-1 edge matching the relationship filter that this viewer
    /// may see, before the degree cap. Counted in the database inside the
    /// viewer predicate, so it is not the claim's raw degree — that number
    /// would state exactly how many neighbours the viewer is not allowed to
    /// know about. Not the size of `edges` either: that is additionally cut by
    /// the cap.
    pub total_edges: i64,
    /// `true` when the degree cap cut the edge set — never when tenancy did.
    /// A client may therefore read this as "there is more to see", which is
    /// what the Explorer's "connection limit cut the list" notice does.
    pub truncated: bool,
}

/// Cut `label` to [`MAX_LABEL_CHARS`] characters, never mid-character.
pub(crate) fn clip_label(label: &str) -> String {
    if label.chars().count() <= MAX_LABEL_CHARS {
        return label.to_string();
    }
    let head: String = label.chars().take(MAX_LABEL_CHARS - 3).collect();
    format!("{head}...")
}

fn parse_relationships(raw: Option<&str>) -> Option<Vec<String>> {
    let names: Vec<String> = raw?
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if names.is_empty() {
        None
    } else {
        Some(names)
    }
}

/// Build the wire node for a hydrated entity.
///
/// Every entity reaching this function came back from a viewer-filtered read,
/// so there is no second, blanked spelling of a node to build — a claim's
/// `label` is simply its content, clipped.
fn to_node(entity: EgoEntity) -> EgoNode {
    let is_claim = entity.entity_type == "claim";
    let label = match (is_claim, entity.content.as_deref()) {
        (true, Some(text)) => clip_label(text),
        _ => clip_label(&entity.label),
    };
    EgoNode {
        id: entity.id,
        entity_type: entity.entity_type,
        label,
        content: entity.content,
        truth_value: entity.truth_value,
        labels: entity.labels,
        is_current: entity.is_current,
    }
}

/// A neighbour that no entity table knows about, **of a type with no tenancy
/// of its own**: the edge still declares its type, so it is rendered as a bare
/// typed node rather than dropped. Callers must check the type against
/// `EgoEdges::untenanted_types` first — see the module docs.
fn unhydrated_node(id: Uuid, entity_type: &str) -> EgoNode {
    EgoNode {
        id,
        entity_type: entity_type.to_string(),
        label: entity_type.to_string(),
        content: None,
        truth_value: None,
        labels: None,
        is_current: None,
    }
}

/// `GET /api/v1/claims/:id/ego`
pub async fn claim_ego(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Path(claim_id): Path<Uuid>,
    Query(params): Query<EgoQuery>,
) -> Result<Json<EgoResponse>, ApiError> {
    claim_ego_as(&viewer, &state, claim_id, params, &[]).await
}

/// The ego body as `viewer` reads it, with every edge whose far endpoint has
/// a type in `hidden_far_types` left out of the count, the edges and the
/// nodes (`EgoRepository::edges`). The signed-in route hides nothing; the
/// guest route (`routes/guest.rs`) hides agents.
pub(crate) async fn claim_ego_as(
    viewer: &Viewer,
    state: &AppState,
    claim_id: Uuid,
    params: EgoQuery,
    hidden_far_types: &[&str],
) -> Result<Json<EgoResponse>, ApiError> {
    let max_degree = params
        .max_degree
        .unwrap_or(DEFAULT_MAX_DEGREE)
        .clamp(MIN_MAX_DEGREE, MAX_MAX_DEGREE) as usize;
    let relationships = parse_relationships(params.relationships.as_deref());

    // One viewer-stamped connection for all four statements, so the centre
    // check, the degree count and the neighbour hydration describe the same
    // corpus.
    let mut read = state.read_as(viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "claim_ego",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;

    let Some(center_entity) = EgoRepository::center(&mut read, viewer, claim_id).await? else {
        return Err(ApiError::NotFound {
            entity: "Claim".to_string(),
            id: claim_id.to_string(),
        });
    };

    let fetched = EgoRepository::edges(
        &mut read,
        viewer,
        claim_id,
        max_degree,
        relationships.as_deref(),
        hidden_far_types,
    )
    .await?;

    // Neighbour id → the entity type the edge declares for it.
    let mut declared_type: HashMap<Uuid, String> = HashMap::new();
    let mut edges: Vec<EgoEdge> = Vec::new();
    for row in &fetched.outbound {
        declared_type.insert(row.target_id, row.target_type.clone());
        edges.push(EgoEdge {
            id: row.id,
            source_id: row.source_id,
            target_id: row.target_id,
            source_type: row.source_type.clone(),
            target_type: row.target_type.clone(),
            relationship: row.relationship.clone(),
            direction: "out",
        });
    }
    for row in &fetched.inbound {
        declared_type.insert(row.source_id, row.source_type.clone());
        edges.push(EgoEdge {
            id: row.id,
            source_id: row.source_id,
            target_id: row.target_id,
            source_type: row.source_type.clone(),
            target_type: row.target_type.clone(),
            relationship: row.relationship.clone(),
            direction: "in",
        });
    }
    declared_type.remove(&claim_id);

    let neighbour_ids: Vec<Uuid> = declared_type.keys().copied().collect();
    let hydrated = EgoRepository::hydrate(&mut read, viewer, &neighbour_ids).await?;

    crate::routes::finish_scoped_read(read, "claim_ego").await?;

    let mut nodes: Vec<EgoNode> = Vec::new();
    let mut seen: HashSet<Uuid> = HashSet::new();
    for entity in hydrated {
        // An id can exist in more than one table (a uuid collision across
        // entity tables); keep the first hydration, matching the edge's
        // declared type where they agree.
        if seen.insert(entity.id) {
            nodes.push(to_node(entity));
        }
    }
    // A declared neighbour that hydration did not return is an id no entity
    // table knows about, or a tenanted row this viewer may not read, and this
    // handler cannot tell the two apart — by design, since telling them apart
    // IS the existence oracle. A bare typed node is therefore emitted ONLY for
    // a type that has no tenancy to withhold (`untenanted_types`, from the
    // registry on the same connection); every other non-hydrated neighbour is
    // dropped, and the retain below drops its edges with it.
    for (id, entity_type) in &declared_type {
        if !seen.contains(id) && fetched.untenanted_types.contains(entity_type) {
            nodes.push(unhydrated_node(*id, entity_type));
            seen.insert(*id);
        }
    }

    // An edge to a node that is not in `nodes` is dropped. `total_edges` is
    // untouched: the repo already counted only the edges whose far endpoint
    // this viewer may see — by the same per-type rule applied here — so it
    // needs no correction, and correcting it twice would under-report.
    let kept_ids: HashSet<Uuid> = nodes
        .iter()
        .map(|n| n.id)
        .chain(std::iter::once(claim_id))
        .collect();
    edges.retain(|e| kept_ids.contains(&e.source_id) && kept_ids.contains(&e.target_id));

    Ok(Json(EgoResponse {
        center: to_node(center_entity),
        nodes,
        edges,
        total_edges: fetched.total_edges,
        truncated: fetched.truncated,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_labels_are_untouched() {
        assert_eq!(clip_label("a short claim"), "a short claim");
        let exact = "x".repeat(MAX_LABEL_CHARS);
        assert_eq!(clip_label(&exact), exact);
    }

    #[test]
    fn long_labels_are_cut_on_a_char_boundary() {
        // Multi-byte throughout: a byte-slice at 157 would land mid-character
        // and panic.
        let long = "é".repeat(MAX_LABEL_CHARS + 10);
        let clipped = clip_label(&long);
        assert_eq!(clipped.chars().count(), MAX_LABEL_CHARS);
        assert!(clipped.ends_with("..."));
    }

    #[test]
    fn relationship_filter_is_none_when_blank() {
        assert_eq!(parse_relationships(None), None);
        assert_eq!(parse_relationships(Some("")), None);
        assert_eq!(
            parse_relationships(Some("supports, REFUTES")),
            Some(vec!["supports".to_string(), "REFUTES".to_string()])
        );
    }
}
