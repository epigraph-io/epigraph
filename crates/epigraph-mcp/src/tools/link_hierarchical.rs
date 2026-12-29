//! `link_hierarchical` — cross-tier structural edge creation between claims.
//!
//! Counterpart to the new `POST /api/v1/edges/hierarchical` HTTP endpoint.
//! Bypasses HTTP and goes directly through `EdgeRepository::create_if_not_exists`
//! so per-chapter ingest wiring (e.g. chapter thesis → book thesis,
//! chapter[N] → chapter[N+1]) can continue from a Claude Code session even
//! when the API binary is unavailable.
//!
//! Tight contract — narrower than the generic `POST /api/v1/edges` route:
//! - `relationship` must be one of `HIERARCHICAL_RELATIONSHIPS` (claim to
//!   claim), `WORKFLOW_REFERENCE_RELATIONSHIPS` (backlogs 03d87e3a and
//!   41d7b27a: `executes` workflow -> claim, `invokes` workflow|claim ->
//!   workflow, `depends_on` workflow -> workflow, `related_to` workflow <->
//!   workflow) or
//!   `AGENT_ATTRIBUTION_RELATIONSHIPS` (backlog c6949159: `asserts` agent ->
//!   claim),
//! - both endpoints must exist and be readable; their types default to
//!   `"claim"`, are validated against the `entity_types` registry, and must be
//!   a pair the relationship admits ([`endpoint_types_for`]),
//! - an edge with a workflow at either end asks for `claims:write` over HTTP
//!   beside the tool's `edges:write` (`require_workflow_edge_scope`),
//! - a workflow SOURCE requires authority over that workflow
//!   (`require_workflow_authority`, the gate `add_step` uses), and the write
//!   is recorded as that gate's writes are. A step-claim source of `invokes`
//!   requires that authority over every workflow executing the step, and a
//!   claim no workflow executes is refused. A symmetric `related_to` requires
//!   it over BOTH workflows, since both readers list it as `mutual`,
//! - `executes` writes from the HEAD generation of a lineage only (as
//!   `add_step` does), so a frozen older generation's plan is not extended;
//!   its target is a claim of the plan's own lineage (any level: the repair
//!   path), or a workflow STEP the caller or the submitter wrote
//!   (`WorkflowRepository::is_step_shaped`, backlog 298317a7),
//! - the edge takes the MEET of its endpoints' tenancies, a workflow end met
//!   with its own row (migration 219): a reference touching a group-private
//!   workflow is that group's, readable only where the workflow is. So every
//!   group-private end of a workflow reference (a workflow, or the step claim
//!   of an `executes` or an `invokes`) must be a group the write identity can
//!   write (`GroupMembershipRepository::session_can_write_group_conn`, the
//!   question `edges_tenancy`'s WITH CHECK asks), refused by name otherwise
//!   with nothing written; this also refuses the co-owned meet row security
//!   would admit (an own-group end with an end of a group the caller only
//!   reads). An edge between two PUBLIC ends is owned by its SOURCE end's
//!   group (migration 413; operator ruling 2026-12-06, option 1), so the
//!   caller must write that group too (refused by name otherwise, nothing
//!   written); `owned_by_caller` is then true and a writer of that group may
//!   patch or retract it, except an `executes` edge: the generic edge tools
//!   refuse a PUBLIC plan's to everyone (`WEX01`; `delete_step` changes a
//!   public plan's membership) and any other to all but a live admin of the
//!   workflow's owner group (`WEX02`); the field is read from the row, so a re-run
//!   that returns an edge written before 413 (still world-owned) reports
//!   false,
//! - `asserts` credits its source agent with the claim, so only that agent or
//!   the human operating it through a live binding may write it
//!   (`AgentRepository::speaks_for`, the HTTP route's rule, no admin arm); an
//!   agent's edge onto a public claim is world-owned, like the HTTP route's,
//!   so `owned_by_caller` is false and its writer cannot retract it,
//! - `invokes`, `depends_on` and `executes` refuse an edge that would close a
//!   cycle through in-force `invokes` / `executes` (or `depends_on`) edges,
//!   including edges the caller cannot read (walked by migration 254's
//!   definer; the refusal names only the two endpoints, never the hidden
//!   edges); the check and the insert are serialized per relationship set,
//! - `properties` may not carry a reserved key
//!   (`epigraph_db::RESERVED_EDGE_PROPERTIES`), refused with the HTTP edges
//!   route's text (`epigraph_db::reserved_edge_property_refusal`),
//! - the call is idempotent on `(source, target, relationship)`; a symmetric
//!   reference (`related_to`, [`is_symmetric_reference`]) is idempotent on the
//!   UNORDERED pair, as `link_alternative` is (migration 353's unique index
//!   backs the dedup), so `B related_to A` returns `A related_to B`'s edge.
//!
//! Intentionally side-effect-free vs the generic POST: no DS recomputation,
//! no factor inserts, no `edge.added` event, no provenance. These structural
//! edges carry no evidential semantics and the matching `ingest_document`
//! flow treats them the same way.
//!
//! Residual, stated: references written before migration 413 between two
//! public ends stay world-owned (administrative) until `epigraph-operator
//! reown-workflow-edges` moves them to their source end's group.

use rmcp::model::*;

use crate::errors::{internal_error, internal_error_logged, invalid_params, parse_uuid, McpError};
use crate::server::EpiGraphMcpFull;
use crate::types::{LinkHierarchicalParams, LinkHierarchicalResponse};

use epigraph_core::ClaimId;
use epigraph_db::{ClaimRepository, EdgeRepository};

/// Allowed relationship strings — mirror of
/// `HIERARCHICAL_RELATIONSHIPS` in `epigraph-api`'s `routes/edges.rs`. Kept as a local
/// constant so the MCP crate does not take a code dep on the API crate.
pub const HIERARCHICAL_RELATIONSHIPS: &[&str] =
    &["decomposes_to", "section_follows", "continues_argument"];

/// The workflow references (backlogs 03d87e3a, 41d7b27a), all structural and
/// belief-neutral. Kept apart from [`HIERARCHICAL_RELATIONSHIPS`], which
/// mirrors the HTTP hierarchical route's claim-only list.
pub const WORKFLOW_REFERENCE_RELATIONSHIPS: &[&str] =
    &["executes", "invokes", "depends_on", "related_to"];

/// The agent attribution this tool writes (backlog c6949159): `asserts`,
/// agent -> claim, the edge that attributes a claim to the agent asserting it.
/// It credits the agent with the claim's content, so only that agent or the
/// human operating it through a live binding may write it
/// (`epigraph_db::credited_agent_end`, `AgentRepository::speaks_for`: the rule
/// `POST /api/v1/edges` applies).
pub const AGENT_ATTRIBUTION_RELATIONSHIPS: &[&str] = &["asserts"];

/// The `(source_type, target_type)` pairs `relationship` admits; empty for a
/// relationship this tool does not write.
///
/// - the document-structure relationships stay claim to claim;
/// - `executes`: a workflow runs a step claim (the edge `store_workflow` and
///   `add_step` write; this is its repair path);
/// - `invokes`: a sub-workflow reference, from a workflow or from one of its
///   step claims;
/// - `depends_on`: a prerequisite workflow;
/// - `related_to`: a loose, symmetric see-also between two workflows;
/// - `asserts`: an agent asserts a claim (its attribution).
#[must_use]
pub fn endpoint_types_for(relationship: &str) -> &'static [(&'static str, &'static str)] {
    match relationship {
        "decomposes_to" | "section_follows" | "continues_argument" => &[("claim", "claim")],
        "executes" => &[("workflow", "claim")],
        "invokes" => &[("workflow", "workflow"), ("claim", "workflow")],
        "depends_on" | "related_to" => &[("workflow", "workflow")],
        "asserts" => &[("agent", "claim")],
        _ => &[],
    }
}

/// The relationships a cycle through a new `relationship` edge is walked
/// along, or `None` when the relationship is not cycle-checked.
///
/// `invokes` walks `executes` too: a step claim's `invokes` belongs to the
/// workflow that executes the step, so `W1 -executes-> S1 -invokes-> W2`
/// followed by `W2 -invokes-> W1` is a cycle. `executes` walks the same
/// pair: `W -executes-> S` closes a loop when `S` already invokes back to `W`.
#[must_use]
pub fn cycle_walk_for(relationship: &str) -> Option<&'static [&'static str]> {
    match relationship {
        "invokes" | "executes" => Some(&["invokes", "executes"]),
        "depends_on" => Some(&["depends_on"]),
        _ => None,
    }
}

/// Whether `relationship` is symmetric: `{a, b}` is one edge whichever end is
/// named first, written through the symmetric dedup
/// (`EdgeRepository::create_symmetric_if_absent_returning_signed_conn`) and
/// backed by migration 353's unique index. Not cycle-checked: a see-also
/// carries no order.
#[must_use]
pub fn is_symmetric_reference(relationship: &str) -> bool {
    relationship == "related_to"
}

fn is_hierarchical_relationship(s: &str) -> bool {
    HIERARCHICAL_RELATIONSHIPS.contains(&s)
        || WORKFLOW_REFERENCE_RELATIONSHIPS.contains(&s)
        || AGENT_ATTRIBUTION_RELATIONSHIPS.contains(&s)
}

/// Whether the `(id, entity_type)` endpoint exists for `viewer`, on the
/// stamped transaction. Only the types [`endpoint_types_for`] names reach
/// here.
async fn endpoint_exists(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    id: uuid::Uuid,
    entity_type: &str,
) -> Result<bool, McpError> {
    match entity_type {
        "claim" => Ok(
            ClaimRepository::get_by_id(&mut *conn, viewer, ClaimId::from_uuid(id))
                .await
                .map_err(internal_error)?
                .is_some(),
        ),
        "workflow" => epigraph_db::WorkflowRepository::viewer_reads_row(&mut *conn, viewer, id)
            .await
            .map_err(internal_error),
        // Agent rows are universally readable (their public key renders
        // authorship), so existence needs no viewer.
        "agent" => Ok(epigraph_db::AgentRepository::get_by_id(
            &mut *conn,
            epigraph_core::AgentId::from_uuid(id),
        )
        .await
        .map_err(internal_error)?
        .is_some()),
        other => Err(internal_error_logged(
            "link_hierarchical: no existence check for this entity type",
            format!("entity type '{other}'"),
        )),
    }
}

fn success_json(value: &impl serde::Serialize) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(value).map_err(internal_error)?,
    )]))
}

pub async fn link_hierarchical(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: LinkHierarchicalParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    do_link_hierarchical(server, viewer, params, auth).await
}

/// Core wiring logic factored out so integration tests can call it directly
/// without round-tripping through the rmcp dispatch layer. Mirrors the
/// `do_ingest_document` factoring in `tools/ingestion.rs`.
pub async fn do_link_hierarchical(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: LinkHierarchicalParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    let source_id = parse_uuid(&params.source_claim_id)?;
    let target_id = parse_uuid(&params.target_claim_id)?;
    let source_type = params.source_type.as_deref().unwrap_or("claim");
    let target_type = params.target_type.as_deref().unwrap_or("claim");
    crate::tools::workflow_authority::require_workflow_edge_scope(
        auth,
        "link_hierarchical",
        [source_type, target_type],
    )?;

    // Tight allow-list — narrower than VALID_RELATIONSHIPS on purpose. New
    // entries must come from `HIERARCHICAL_RELATIONSHIPS` or
    // `WORKFLOW_REFERENCE_RELATIONSHIPS`.
    if !is_hierarchical_relationship(&params.relationship) {
        return Err(invalid_params(format!(
            "invalid relationship '{}'. Valid hierarchical types: {}. Valid workflow references: \
             {}. Valid agent attribution: {}",
            params.relationship,
            HIERARCHICAL_RELATIONSHIPS.join(", "),
            WORKFLOW_REFERENCE_RELATIONSHIPS.join(", "),
            AGENT_ATTRIBUTION_RELATIONSHIPS.join(", "),
        )));
    }

    // No self-loops: equal UUIDs always loop (ids are unique across tables).
    if source_id == target_id {
        return Err(invalid_params(
            "self-loops are not allowed (source and target are the same entity)",
        ));
    }
    // The keys only an act or the document ingest writes (backlog 3676c459),
    // checked on the caller's own `properties` before `at_step` is merged in:
    // refused with the HTTP edges route's text, as `patch_edge` refuses them.
    if let Some(reason) = params
        .properties
        .as_ref()
        .and_then(epigraph_db::reserved_edge_property_refusal)
    {
        return Err(invalid_params(reason));
    }
    if params.at_step.is_some() && params.relationship != "invokes" {
        return Err(invalid_params(format!(
            "at_step is only meaningful for invokes, not '{}'",
            params.relationship
        )));
    }

    // ONE TRANSACTION, STAMPED FROM THE WRITE IDENTITY (the caller over HTTP, the server's own agent on stdio; batch H-b D1). The two
    // existence reads and the INSERT all run on it.
    //
    // The INSERT used to run on the unstamped pool. `edges_tenancy`'s WITH CHECK
    // then admitted only what its static arm admits: an edge between two PUBLIC
    // claims, which 070's BEFORE trigger makes world-owned. An edge touching a
    // group-private claim is owned by that claim's group, and on a
    // cleanly-migrated schema it was refused. Production admitted it only through
    // the orphan `edges_privacy` policy that R3 drops.
    //
    // The READS move too, and they are what make the stamp able to succeed. On
    // an unstamped session `claims_tenancy`'s USING admits only public rows, so a
    // group-private endpoint read "not found" before the INSERT was reached.
    // Converting only the INSERT would have been a conversion its own target
    // population could never reach.
    //
    // THE STAMP IS THE WRITE IDENTITY's (`EpiGraphMcpFull::write_identity`), as for every other MCP write: the edge
    // is owned by an endpoint's group, and the population this admits is the
    // server agent's own claims. An endpoint in another agent's private group is
    // refused loudly by the WITH CHECK (or, for a co-owned edge, by RETURNING's
    // intersection read) and nothing is written. Whether a caller should carry
    // write authority into a group this process cannot write is the cross-agent
    // ownership question (#374), not a stamping one.
    let actor = server.write_identity(auth, viewer).await?;
    // This server's key attests the edge at INSERT. Resolved BEFORE the
    // transaction: the first resolution of the server's own agent reads the
    // pool, and taking a second pool connection while the write's transaction
    // holds one is the hold-and-wait shape (backlog bdc96181), as the ingest
    // resolves its key before its transaction.
    let edge_key = server.edge_signing_key().await?;
    let mut tx =
        crate::claim_helper::begin_author_stamped_tx(server, actor, "link_hierarchical").await?;

    // Endpoint types: registered (the `entity_types` registry, as the HTTP
    // edges route validates them), then a pair this relationship admits.
    for (side, ty) in [("source_type", source_type), ("target_type", target_type)] {
        if epigraph_db::EntityTypeRepository::get_by_name_conn(&mut tx, ty)
            .await
            .map_err(internal_error)?
            .is_none()
        {
            return Err(invalid_params(format!(
                "{side} '{ty}' is not a registered entity type"
            )));
        }
    }
    let admitted = endpoint_types_for(&params.relationship);
    if !admitted.contains(&(source_type, target_type)) {
        let pairs: Vec<String> = admitted
            .iter()
            .map(|(s, t)| format!("{s} -> {t}"))
            .collect();
        return Err(invalid_params(format!(
            "'{}' does not link {source_type} -> {target_type}. It links: {}",
            params.relationship,
            pairs.join(", "),
        )));
    }

    // Verify both endpoints exist via the repo layer (per CLAUDE.md, SQL stays
    // in epigraph-db). Disambiguate which side is missing so the caller can
    // fix the right end of the link.
    if !endpoint_exists(&mut tx, viewer, source_id, source_type).await? {
        return Err(invalid_params(format!(
            "source_claim_id {source_id} not found (no readable {source_type} has that id)"
        )));
    }
    if !endpoint_exists(&mut tx, viewer, target_id, target_type).await? {
        return Err(invalid_params(format!(
            "target_claim_id {target_id} not found (no readable {target_type} has that id)"
        )));
    }

    // An edge that credits an agent with content (`asserts` from it, backlog
    // c6949159) puts words in that agent's mouth: only the agent itself, or
    // the human operating it through a binding in force, may write it. The
    // HTTP edges route's rule and refusal text, and like it no admin arm.
    if let Some(end) =
        epigraph_db::credited_agent_end(source_type, target_type, &params.relationship)
    {
        let credited = match end {
            epigraph_db::CreditedEnd::Source => source_id,
            epigraph_db::CreditedEnd::Target => target_id,
        };
        let speaks =
            epigraph_db::AgentRepository::speaks_for(&mut *tx, actor.agent_id(), &[credited])
                .await
                .map_err(internal_error)?
                .contains_key(&credited);
        if !speaks {
            return Err(invalid_params(epigraph_db::AGENT_ATTRIBUTION_REFUSAL));
        }
    }

    // The edge takes the MEET of its endpoints' tenancies (migration 219 meets
    // a workflow end with its own row), so a workflow reference touching a
    // group-private end (a workflow, or the step claim of an `executes` or an
    // `invokes`) is owned by that end's group, or co-owned with it. Every
    // group-private end must therefore be one the write identity's stamp can
    // write: the co-owned meet (an own-group end with an end of a group the
    // caller only reads) is admitted by row security, and is refused here so
    // a reference never lands in a group without a writer's say. A public end
    // is checked below (a both-public edge is its source end's, migration 413). Both
    // endpoints were read through the caller's viewer above, so this names
    // nothing it cannot read. The claim-to-claim structural relationships
    // keep row security's rule alone.
    if WORKFLOW_REFERENCE_RELATIONSHIPS.contains(&params.relationship.as_str()) {
        for (side, id, ty) in [
            ("source", source_id, source_type),
            ("target", target_id, target_type),
        ] {
            let private_owner = match ty {
                "workflow" => {
                    epigraph_db::WorkflowRepository::tenancy_as_viewer(&mut tx, viewer, id)
                        .await
                        .map_err(internal_error)?
                        .filter(|(v, _)| v != "public")
                        .map(|(_, owner)| owner)
                }
                "claim" => ClaimRepository::tenancy_of_conn(&mut tx, viewer, &[id])
                    .await
                    .map_err(internal_error)?
                    .into_iter()
                    .find(|(_, v, _)| v != "public")
                    .map(|(_, _, owner)| owner),
                _ => None,
            };
            let Some(owner) = private_owner else {
                continue;
            };
            if !epigraph_db::GroupMembershipRepository::session_can_write_group_conn(&mut tx, owner)
                .await
                .map_err(internal_error)?
            {
                return Err(invalid_params(format!(
                    "refused: the {side} {ty} {id} is private to a group this caller cannot \
                     write. A '{}' edge takes that group's tenancy, so only a writer of it may \
                     add one. Nothing was written.",
                    params.relationship
                )));
            }
        }
    }

    // A workflow SOURCE changes what that workflow runs or references, so it
    // takes the authority `add_step` takes over it (backlog 03d87e3a: "under
    // the same authority checks"), decided before anything is written. A
    // step-claim source of `invokes` is that step's workflows' reference
    // ([`cycle_walk_for`]), so it takes the same authority over EVERY
    // workflow that executes the step's lineage; a claim no workflow executes
    // is not a step and is refused. A SYMMETRIC reference is a statement
    // about BOTH workflows (each reader lists it as `mutual`), so it takes
    // that authority over both ends: otherwise any agent could pin a
    // see-also naming its own workflow onto another agent's, readable on
    // every search for it and retractable by neither.
    let governed: Vec<uuid::Uuid> = if is_symmetric_reference(&params.relationship) {
        vec![source_id, target_id]
    } else if source_type == "workflow" {
        vec![source_id]
    } else if params.relationship == "invokes" {
        let executing =
            epigraph_db::WorkflowRepository::workflows_executing_step_lineage(&mut tx, source_id)
                .await
                .map_err(internal_error)?;
        if executing.is_empty() {
            return Err(invalid_params(format!(
                "refused: claim {source_id} is not a step of any workflow (nothing executes it). \
                 An invokes from a claim belongs to the workflow running that step. Nothing was \
                 written."
            )));
        }
        executing
    } else {
        Vec::new()
    };
    let mut grants = Vec::with_capacity(governed.len());
    for workflow_id in governed {
        let not_found = move || invalid_params(format!("workflow {workflow_id} not found"));
        let grant = crate::tools::workflow_authority::require_workflow_authority(
            server,
            &mut tx,
            auth,
            actor,
            viewer,
            workflow_id,
            "link_hierarchical",
            epigraph_db::Control::Writer,
            &not_found,
        )
        .await?;
        grants.push((workflow_id, grant));
    }

    if WORKFLOW_REFERENCE_RELATIONSHIPS.contains(&params.relationship.as_str()) {
        // Between two PUBLIC ends the edge is owned by its SOURCE end's group
        // (migration 413), which row security then requires the caller to
        // write; refused here by name rather than by the row-security error.
        let public_source_owner = match source_type {
            "workflow" => {
                epigraph_db::WorkflowRepository::tenancy_as_viewer(&mut tx, viewer, source_id)
                    .await
                    .map_err(internal_error)?
                    .filter(|(v, _)| v == "public")
                    .map(|(_, owner)| owner)
            }
            "claim" => ClaimRepository::tenancy_of_conn(&mut tx, viewer, &[source_id])
                .await
                .map_err(internal_error)?
                .into_iter()
                .find(|(_, v, _)| v == "public")
                .map(|(_, _, owner)| owner),
            _ => None,
        }
        .filter(|g| !g.is_nil() && *g != uuid::Uuid::from_u128(0xdead));
        if let Some(owner) = public_source_owner {
            if !epigraph_db::GroupMembershipRepository::session_can_write_group_conn(&mut tx, owner)
                .await
                .map_err(internal_error)?
            {
                return Err(invalid_params(format!(
                    "refused: the source {source_type} {source_id} is owned by a group this \
                     caller cannot write. A '{}' edge from it is owned by that group (its source \
                     end), so only a writer of it may add one. Nothing was written.",
                    params.relationship
                )));
            }
        }
    }

    // `executes` extends a plan, which `add_step` does only on the head of a
    // lineage: an older generation is frozen (a pinned generation is verified
    // against exactly its `executes` edges), so its plan is not repaired here.
    if params.relationship == "executes" {
        let names = epigraph_db::WorkflowRepository::canonical_names_of(&mut *tx, &[source_id])
            .await
            .map_err(internal_error)?;
        let head = match names.first() {
            Some(name) => epigraph_db::WorkflowRepository::head_by_canonical(&mut *tx, name)
                .await
                .map_err(internal_error)?,
            None => None,
        };
        if head != Some(source_id) {
            return Err(invalid_params(format!(
                "refused: workflow {source_id} is not the head generation of its lineage; \
                 executes is written to the head only (an older generation's plan is frozen). \
                 Nothing was written."
            )));
        }

        // The target must already be THIS plan's step: a claim whose step
        // lineage a generation of this lineage executes (the repair of a
        // dropped edge; retracted edges count), or a claim of a group the
        // caller WRITES (ownership P1: control is the owner group, never
        // authorship, so a teammate's step in the team's group is adopted and
        // the caller's own claim in a group it no longer writes is not).
        // Otherwise any workflow owner could adopt another team's public
        // claim as a step, and every gate that takes authority over "the
        // workflows executing this step" (`evolve_step`, a step-claim
        // `invokes`) would then answer to them.
        let lineage_name = names.first().cloned().unwrap_or_default();
        let executing =
            epigraph_db::WorkflowRepository::workflows_executing_step_lineage(&mut tx, target_id)
                .await
                .map_err(internal_error)?;
        let executing_names =
            epigraph_db::WorkflowRepository::canonical_names_of(&mut *tx, &executing)
                .await
                .map_err(internal_error)?;
        let in_lineage = executing_names.contains(&lineage_name);
        if !in_lineage {
            let step_group = ClaimRepository::tenancy_of_conn(&mut tx, viewer, &[target_id])
                .await
                .map_err(internal_error)?
                .into_iter()
                .next()
                .map(|(_, _, owner)| owner);
            let held = match step_group {
                Some(group) => epigraph_db::GroupMembershipRepository::owner_group_control_conn(
                    &mut tx,
                    actor.agent_id(),
                    group,
                    epigraph_db::ControlVerb::Content,
                )
                .await
                .map_err(internal_error)?,
                None => None,
            };
            if !epigraph_db::Control::Writer.admits(held) {
                return Err(invalid_params(format!(
                    "refused: claim {target_id} is not a step of this workflow's lineage, and the \
                     caller is no live writer of the group that owns it. executes repairs or \
                     extends this plan with its own team's steps; it does not adopt another \
                     group's claim. Nothing was written."
                )));
            }
            // A claim of a group the caller writes is adopted only when it is
            // a STEP (backlog
            // 298317a7): plan readers and the outcome reports take every
            // level-2 `executes` target as one, so an ordinary claim (or a
            // level-2 paragraph, which has no step lineage) is refused. The
            // in-lineage branch above repairs every level, as the executor
            // writes `executes` to the thesis and phases too.
            if !epigraph_db::WorkflowRepository::is_step_shaped(&mut tx, viewer, target_id)
                .await
                .map_err(internal_error)?
            {
                return Err(invalid_params(format!(
                    "refused: claim {target_id} is not a step of this workflow's lineage, and it \
                     is not a workflow step (a plan level-2 claim with a step lineage, as \
                     store_workflow, add_step and evolve_step write). executes adopts only a \
                     step; add_step writes a new one. Nothing was written."
                )));
            }
        }
    }

    // Cycle refusal (backlog 41d7b27a): `source -rel-> target` closes a cycle
    // exactly when `target` already reaches `source`. The walk sees every
    // in-force edge, readable or not (backlog 7149132e), and the message
    // names only the two endpoints read above, whichever edges closed it.
    if let Some(walk) = cycle_walk_for(&params.relationship) {
        if EdgeRepository::reaches_in_force_conn(&mut tx, target_id, source_id, walk)
            .await
            .map_err(internal_error)?
        {
            return Err(invalid_params(format!(
                "refused: {source_type} {source_id} {} {target_type} {target_id} would close a \
                 cycle ({target_id} already reaches {source_id} through {}). Nothing was written.",
                params.relationship,
                walk.join(" / "),
            )));
        }
    }

    let mut properties = params.properties.clone();
    if let Some(step) = params.at_step {
        let mut obj = match properties.take() {
            None => serde_json::Map::new(),
            Some(serde_json::Value::Object(m)) => m,
            Some(_) => {
                return Err(invalid_params(
                    "properties must be a JSON object when at_step is given",
                ))
            }
        };
        obj.insert("at_step".to_string(), serde_json::json!(step));
        properties = Some(serde_json::Value::Object(obj));
    }
    let withheld = epigraph_db::withhold_link_words_conn(
        &mut tx,
        [(source_id, source_type), (target_id, target_type)],
        properties.as_mut(),
    )
    .await
    .map_err(internal_error)?;

    // Attested at INSERT by this server's key (R-49/R-50); a dedup hit
    // returns the existing edge unchanged. A symmetric reference dedups on
    // the unordered pair (both ends are workflows: `endpoint_types_for`).
    let (edge_id, was_created) = if is_symmetric_reference(&params.relationship) {
        EdgeRepository::create_symmetric_if_absent_returning_signed_conn(
            &mut tx,
            Some(edge_key),
            source_id,
            target_id,
            source_type,
            &params.relationship,
            properties.unwrap_or_else(|| serde_json::json!({})),
        )
        .await
        .map_err(crate::errors::db_caller_error)?
    } else {
        let (edge_row, was_created) = EdgeRepository::create_if_not_exists_signed_conn(
            &mut tx,
            Some(edge_key),
            source_id,
            source_type,
            target_id,
            target_type,
            &params.relationship,
            properties,
            None,
            None,
        )
        .await
        .map_err(crate::errors::db_caller_error)?;
        (edge_row.id, was_created)
    };
    for (workflow_id, grant) in grants {
        crate::tools::workflow_authority::record_workflow_write(
            &mut tx,
            auth,
            actor,
            "link_hierarchical",
            workflow_id,
            grant,
            serde_json::json!({
                "edge_id": edge_id,
                "source_id": source_id,
                "source_type": source_type,
                "relationship": params.relationship,
                "target_id": target_id,
                "target_type": target_type,
                "created": was_created,
            }),
        )
        .await?;
    }
    let owned_by_caller = EdgeRepository::owned_by_session(&mut *tx, edge_id)
        .await
        .map_err(internal_error)?;
    tx.commit().await.map_err(internal_error)?;

    success_json(&LinkHierarchicalResponse {
        edge_id: edge_id.to_string(),
        created: was_created,
        owned_by_caller,
        properties_withheld: (withheld && was_created)
            .then_some(epigraph_db::PROPERTIES_WITHHELD_NOTICE),
    })
}
