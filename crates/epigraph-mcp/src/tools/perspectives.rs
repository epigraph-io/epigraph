#![allow(clippy::wildcard_imports)]

use rmcp::model::*;

use crate::caller_authority::CallerAuthority;
use crate::errors::{internal_error, invalid_params, parse_uuid, McpError};
use crate::server::EpiGraphMcpFull;
use crate::types::*;

use epigraph_db::{EdgeRepository, PerspectiveRepository};

fn success_json(value: &impl serde::Serialize) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(value).map_err(internal_error)?,
    )]))
}

/// Create a new perspective (frame of discernment viewpoint).
pub async fn create_perspective(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: CreatePerspectiveParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    if params.name.is_empty() || params.name.len() > 200 {
        return Err(invalid_params("name must be between 1 and 200 characters"));
    }

    let calibration = params.confidence_calibration.unwrap_or(0.5);
    if !(0.0..=1.0).contains(&calibration) {
        return Err(invalid_params("confidence_calibration must be in [0, 1]"));
    }

    // The caller (batch H-b, D1), not the shared server signer. Over the
    // authenticated transport a DIFFERENT owner is refused (batch H-b review:
    // an OAuth caller created a perspective owned by, with a PERSPECTIVE_OF
    // edge to, a foreign agent); stdio keeps the parameter as given.
    let me = server.write_identity(auth, viewer).await?.agent_id();
    let owner_agent_id = if let Some(ref id) = params.owner_agent_id {
        let requested = parse_uuid(id)?;
        if CallerAuthority::of(auth).is_http() && requested != me {
            return Err(invalid_params(format!(
                "owner_agent_id {requested} is not the calling agent ({me}); over an \
                 authenticated connection a perspective is owned by its caller. Omit \
                 owner_agent_id or pass your own. Nothing was written."
            )));
        }
        Some(requested)
    } else {
        Some(me)
    };

    let frame_ids: Vec<uuid::Uuid> = params
        .frame_ids
        .unwrap_or_default()
        .iter()
        .map(|s| parse_uuid(s))
        .collect::<Result<Vec<_>, _>>()?;

    let perspective_type = params.perspective_type.as_deref().unwrap_or("analytical");
    if let Some(why) = epigraph_db::repos::perspective::reserved_perspective_type(perspective_type)
    {
        return Err(invalid_params(why));
    }
    let extraction_method = params
        .extraction_method
        .as_deref()
        .unwrap_or("ai_generated");

    let row = PerspectiveRepository::create(
        &server.pool,
        &params.name,
        params.description.as_deref(),
        owner_agent_id,
        Some(perspective_type),
        &frame_ids,
        Some(extraction_method),
        Some(calibration),
    )
    .await
    .map_err(internal_error)?;

    // Materialize PERSPECTIVE_OF edge if owner specified, best-effort as
    // before. A world-owned structural edge (an `agent` target): attested at
    // INSERT by this server's key (R-49/R-50), the only point it can be signed.
    // The policy for a best-effort structural edge (shared with
    // `record_auth_lineage`): when the key cannot be resolved, write the edge
    // UNSIGNED and say so, never degrade silently.
    if let Some(agent_id) = owner_agent_id {
        let edge_key = match server.edge_signing_key().await {
            Ok(k) => Some(k),
            Err(e) => {
                tracing::warn!(
                    perspective = %row.id,
                    error = ?e,
                    "PERSPECTIVE_OF edge: the server's signing key is unavailable; \
                     writing the edge UNSIGNED"
                );
                None
            }
        };
        let _ = EdgeRepository::create_signed(
            &server.pool,
            edge_key,
            row.id,
            "perspective",
            agent_id,
            "agent",
            "PERSPECTIVE_OF",
            None,
            None,
            None,
        )
        .await;
    }

    success_json(&serde_json::json!({
        "perspective_id": row.id.to_string(),
        "name": row.name,
        "description": row.description,
        "owner_agent_id": row.owner_agent_id.map(|id| id.to_string()),
        "perspective_type": row.perspective_type,
        "frame_ids": row.frame_ids.map(|ids| ids.iter().map(|id| id.to_string()).collect::<Vec<_>>()),
        "confidence_calibration": row.confidence_calibration,
        "created_at": row.created_at.to_rfc3339(),
    }))
}

/// Whether `caller` may set the source reliability of a perspective owned by
/// agent `owner` (the nil id for an ownerless one). Perspectives are owned by
/// an AGENT (`perspectives.owner_agent_id`), not by a group, so this keeps
/// the agent-keyed rule claims used before they were controlled by their
/// owner group. Over HTTP: `claims:admin`; the owner itself; the owner's
/// operator ([`crate::tools::claims::operator_arm_allows`]), or, through a
/// delegated run token whose delegation is live now
/// ([`crate::tools::viewer::live_delegation`]), an agent acting for that
/// operator or for the owner ([`crate::tools::claims::delegate_arm_allows`]).
/// stdio is ungated (the batch H-b bar): `true`. An ownerless perspective
/// matches no agent and no operator link, so only `claims:admin` passes.
///
/// A failed lookup is an error, not a `false`: the gate does not decide on an
/// answer it did not get.
async fn require_perspective_owner_or_admin(
    server: &EpiGraphMcpFull,
    conn: &mut sqlx::PgConnection,
    auth: Option<&epigraph_auth::AuthContext>,
    caller: crate::write_identity::WriteIdentity,
    owner: uuid::Uuid,
) -> Result<bool, McpError> {
    let CallerAuthority::Http(auth) = CallerAuthority::of(auth) else {
        return Ok(true);
    };
    let caller_agent = caller.agent_id();
    if auth.has_scope(crate::scope_map::CLAIMS_ADMIN) || caller_agent == owner {
        return Ok(true);
    }
    let allow_actor = crate::tools::viewer::live_delegation(server, Some(auth), caller_agent)
        .await?
        .is_some();
    if crate::tools::claims::operator_arm_allows(&mut *conn, caller_agent, owner, allow_actor)
        .await?
    {
        return Ok(true);
    }
    Ok(allow_actor
        && crate::tools::claims::delegate_arm_allows(&mut *conn, caller_agent, owner).await?)
}

/// Set a perspective's source-reliability map (the frame-function lens): evidence-type
/// tag -> alpha in [0,1], merged into `properties.source_reliability`. Empty map clears it.
/// Set a perspective's source-reliability map.
///
/// # Stamped, owned, and never success over nothing (batch H-b review)
///
/// This ran on the unstamped pool with no ownership check and reported
/// `status: set` whatever the UPDATE did. Measured on config A: `OK` with
/// nothing stored for a group-private foreign perspective (the UPDATE's USING
/// filtered it out) and for a random uuid; `42501` for a foreign public one. It
/// now runs on a transaction stamped from the write identity, reads the
/// perspective through the caller's viewer (an invisible or missing one is
/// "not found"), requires over HTTP what `patch_claim` requires of a claim —
/// the perspective's owner, the owner's operator, or `claims:admin` (a
/// perspective with no owner needs `claims:admin`) — and refuses a write that
/// changed no row. stdio keeps no ownership check (the batch H-b bar), but is
/// now stamped and row-checked like HTTP.
pub async fn set_source_reliability(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: SetSourceReliabilityParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    let id = parse_uuid(&params.perspective_id)?;
    for (tag, &alpha) in &params.source_reliability {
        if alpha.is_nan() || !(0.0..=1.0).contains(&alpha) {
            return Err(invalid_params(format!(
                "reliability for '{tag}' must be in [0, 1]"
            )));
        }
    }
    let caller = server.write_identity(auth, viewer).await?;
    let mut tx =
        crate::claim_helper::begin_author_stamped_tx(server, caller, "set_source_reliability")
            .await?;
    let row = PerspectiveRepository::get_by_id(&mut *tx, viewer, id)
        .await
        .map_err(internal_error)?
        .ok_or_else(|| invalid_params(format!("perspective {id} not found")))?;
    // Over HTTP the caller must own the perspective; stdio is ungated. A
    // perspective with no owner has no author arm; only claims:admin passes
    // (the nil id matches no agent and no operator link).
    let owner = row.owner_agent_id.unwrap_or_else(uuid::Uuid::nil);
    if !require_perspective_owner_or_admin(server, &mut tx, auth, caller, owner).await? {
        return Err(invalid_params(format!(
            "perspective {id} is owned by agent {owner}; setting its source reliability over \
             HTTP requires that owner, its operator, an agent acting for it through a live \
             delegated run token, or claims:admin (caller agent {}). Nothing was written.",
            caller.agent_id()
        )));
    }
    let changed =
        PerspectiveRepository::set_source_reliability_conn(&mut tx, id, &params.source_reliability)
            .await
            .map_err(crate::errors::db_caller_error)?;
    if changed == 0 {
        return Err(invalid_params(format!(
            "perspective {id} is not writable by the calling agent ({}): the update changed no \
             row. Nothing was written.",
            caller.agent_id()
        )));
    }
    tx.commit().await.map_err(internal_error)?;

    // Backlog 86ee2d30 (G12): a tag outside the lens's reach is still stored —
    // the vocabulary is operator-extensible, so this is a WARNING, never a
    // refusal — but the caller is told. A non-lowercase key can never apply. A
    // lowercase unknown key applies only to BBAs whose evidence_type is that
    // same unrecognised string, which only submit_ds_evidence writes (G12
    // review measured it moving scoped_belief); for a typo it does nothing.
    let (unknown_keys, warnings) = unknown_source_reliability_keys(
        params.source_reliability.keys().map(String::as_str),
        epigraph_engine::belief_profile::BeliefProfile::served(),
    );
    let mut out = serde_json::json!({
        "perspective_id": id.to_string(),
        "source_reliability": params.source_reliability,
        "status": "set",
    });
    if !unknown_keys.is_empty() {
        out["unknown_keys"] = serde_json::json!(unknown_keys);
        out["warnings"] = serde_json::json!(warnings);
    }
    success_json(&out)
}

/// The keys of a perspective `source_reliability` map that the frame-function
/// lens can never match, with one warning sentence each (backlog 86ee2d30).
///
/// Two ways a key is dead, both read off
/// `edge_factor::effective_source_strength_with_perspective`, which looks the
/// map up with the BBA's LOWERCASED `evidence_type`, strict-key:
/// 1. the key is not lowercase — it can never equal a lowercased string;
/// 2. the key is outside the engine's evidence-type vocabulary
///    ([`epigraph_engine::edge_factor::is_known_evidence_type_key_in`], read
///    from the served belief profile the fold uses). No
///    write path tags a BBA with such a string except `submit_ds_evidence`
///    naming it verbatim, which reports it as unknown in turn.
///
/// Sorted, so the response is deterministic.
fn unknown_source_reliability_keys<'a>(
    keys: impl Iterator<Item = &'a str>,
    profile: &epigraph_engine::belief_profile::BeliefProfile,
) -> (Vec<String>, Vec<String>) {
    let mut keys: Vec<&str> = keys.collect();
    keys.sort_unstable();
    let mut unknown = Vec::new();
    let mut warnings = Vec::new();
    for key in keys {
        if key != key.to_lowercase() {
            warnings.push(format!(
                "source_reliability key {key:?} is stored but can never apply: BBA evidence \
                 types are matched lowercased and strict-key, so spell it {:?}.",
                key.to_lowercase()
            ));
            unknown.push(key.to_string());
        } else if !epigraph_engine::edge_factor::is_known_evidence_type_key_in(key, profile) {
            warnings.push(format!(
                "source_reliability key {key:?} is stored but is not in the evidence-type \
                 vocabulary (calibration.toml [evidence_type_weights] keys, \
                 [evidence_type_aliases], or the edge relationship names). It applies only to \
                 BBAs whose evidence_type is that same unrecognised string, which no write path \
                 produces except a submit_ds_evidence call naming it (reported there as unknown \
                 too); if it is a typo it changes no belief. Known keys: {}.",
                crate::tools::ds::known_evidence_type_keys().join(", ")
            ));
            unknown.push(key.to_string());
        }
    }
    (unknown, warnings)
}

/// List all perspectives with optional pagination.
pub async fn list_perspectives(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: ListPerspectivesParams,
) -> Result<CallToolResult, McpError> {
    let limit = params.limit.unwrap_or(20).clamp(1, 100);

    let mut read = server.read_as(viewer, "list_perspectives").await?;
    let rows = PerspectiveRepository::list(&mut *read, viewer, limit, 0)
        .await
        .map_err(internal_error)?;

    let results: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "perspective_id": r.id.to_string(),
                "name": r.name,
                "description": r.description,
                "owner_agent_id": r.owner_agent_id.map(|id| id.to_string()),
                "perspective_type": r.perspective_type,
                "confidence_calibration": r.confidence_calibration,
                "created_at": r.created_at.to_rfc3339(),
                // Lens maps so an agent can SEE what a perspective up/down-weights
                // before choosing it as a (frame, perspective) lens. Serialize as
                // a JSON object when present, `null` when the perspective sets no
                // override (Option<HashMap> → object/null).
                "source_reliability": r.source_reliability(),
                "locality_reliability": r.locality_reliability(),
            })
        })
        .collect();

    success_json(&results)
}

/// Get a single perspective by ID.
pub async fn get_perspective(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: GetPerspectiveParams,
) -> Result<CallToolResult, McpError> {
    let id = parse_uuid(&params.perspective_id)?;

    let mut read = server.read_as(viewer, "get_perspective").await?;
    let row = PerspectiveRepository::get_by_id(&mut *read, viewer, id)
        .await
        .map_err(internal_error)?
        .ok_or_else(|| invalid_params(format!("perspective {id} not found")))?;

    success_json(&serde_json::json!({
        "perspective_id": row.id.to_string(),
        "name": row.name,
        "description": row.description,
        "owner_agent_id": row.owner_agent_id.map(|id| id.to_string()),
        "perspective_type": row.perspective_type,
        "frame_ids": row.frame_ids.map(|ids| ids.iter().map(|id| id.to_string()).collect::<Vec<_>>()),
        "extraction_method": row.extraction_method,
        "confidence_calibration": row.confidence_calibration,
        "created_at": row.created_at.to_rfc3339(),
    }))
}

// PR-14 deleted three tools from this file: `assign_ownership` (was here at
// :297), `get_ownership` (:354) and `update_partition` (:386), together with
// the `require_declassify_authority` gate helper that guarded the two writes.
//
// They were the last readers and writers of the legacy `ownership` ACL table,
// a partition model that the tenancy columns replaced. Their read half
// (`get_ownership`) took no `Viewer` and disclosed a node's owner and
// partition to anyone who asked, which made it an oracle for the very input
// the write gate decides on; deleting the surface is the resolution
// `progress.json::F-PR11-ownership-reads-are-an-owner-oracle` names.
//
// Their deletion also closes the scope asymmetry PR-12 recorded: the MCP
// `assign_ownership` entry sat at `claims:write` while the HTTP route with the
// identical declassification power required `claims:admin`. With both surfaces
// gone there is no longer a cheaper transport for the same power.
