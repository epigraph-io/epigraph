#![allow(clippy::wildcard_imports)]

use rmcp::model::*;

use crate::errors::{from_service, internal_error, invalid_params, parse_uuid, McpError};
use crate::server::EpiGraphMcpFull;
use crate::types::*;

use epigraph_db::{
    DivergenceRepository, FrameRepository, MassFunctionRepository, ScopedBeliefRepository,
};
use epigraph_ds::{CombinationMethod, FocalElement, FrameOfDiscernment, MassFunction};

fn success_json(value: &impl serde::Serialize) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(value).map_err(internal_error)?,
    )]))
}

fn parse_combination_method(s: &str) -> Result<CombinationMethod, String> {
    match s.to_lowercase().as_str() {
        "dempster" => Ok(CombinationMethod::Dempster),
        "conjunctive" | "tbm" => Ok(CombinationMethod::Conjunctive),
        "yageropen" | "yager_open" => Ok(CombinationMethod::YagerOpen),
        "yagerclosed" | "yager_closed" => Ok(CombinationMethod::YagerClosed),
        "duboisprade" | "dubois_prade" => Ok(CombinationMethod::DuboisPrade),
        "inagaki" => Ok(CombinationMethod::Inagaki),
        other => Err(format!("unknown combination method: {other}. Options: Dempster, Conjunctive, YagerOpen, YagerClosed, DuboisPrade, Inagaki")),
    }
}

/// Parse the CALLER-SUPPLIED masses of a write (`submit_ds_evidence`).
///
/// Unlike `MassFunction::from_json_masses`, the lenient parser for trusted
/// stored rows, nothing here is taken on trust:
///
/// - a focal-element key that does not parse is refused. The stored-row parser
///   turns it into the empty set, i.e. CONFLICT mass, so `{"true": 0.6,
///   "true,false": 0.4}` was stored as `{"": 0.4}`;
/// - two keys naming the same focal element (`"0,1"` and `"1,0"`) are refused
///   rather than the later one silently replacing the earlier;
/// - the masses are validated by `MassFunction::new`: no negative or NaN
///   mass, no focal element outside the frame, and a sum of 1. Nothing
///   downstream checks (there is no constraint on `mass_functions.masses`),
///   so `{"0": 3.0}` was stored and folded by every later recompute.
fn parse_submitted_masses(
    frame: &FrameOfDiscernment,
    masses_json: &serde_json::Value,
) -> Result<MassFunction, McpError> {
    let submitted: std::collections::BTreeMap<String, f64> =
        serde_json::from_value(masses_json.clone())
            .map_err(|e| invalid_params(format!("invalid mass function: {e}")))?;
    let mut masses = std::collections::BTreeMap::new();
    for (key, mass) in submitted {
        let focal = epigraph_ds::focal_serde::key_to_focal(&key).map_err(|e| {
            invalid_params(format!(
                "invalid mass function: focal element key '{key}' is not a comma-separated \
                 list of hypothesis indices, optionally ~-prefixed ({e})"
            ))
        })?;
        if masses.insert(focal, mass).is_some() {
            return Err(invalid_params(format!(
                "invalid mass function: key '{key}' names the same focal element as an \
                 earlier key; give each focal element once"
            )));
        }
    }
    // `MassFunction::new`, as the HTTP twin (`POST /frames/:id/evidence`)
    // builds it: every mass non-negative and not NaN, every focal element
    // inside the frame, the masses summing to 1.
    MassFunction::new(frame.clone(), masses)
        .map_err(|e| invalid_params(format!("invalid mass function: {e}")))
}

pub async fn create_frame(
    server: &EpiGraphMcpFull,
    params: CreateFrameParams,
) -> Result<CallToolResult, McpError> {
    if params.hypotheses.len() < 2 {
        return Err(invalid_params("frame requires at least 2 hypotheses"));
    }
    // Refused, not deduplicated (backlog e5da67ef): see
    // `FrameOfDiscernment::first_duplicate_hypothesis`.
    if let Some(dup) = FrameOfDiscernment::first_duplicate_hypothesis(&params.hypotheses) {
        return Err(invalid_params(format!(
            "frame hypotheses must be distinct: `{dup}` appears more than once. Nothing was \
             written."
        )));
    }

    // Check if parent is specified and valid
    if let Some(ref parent_id_str) = params.parent_frame_id {
        let parent_id = parse_uuid(parent_id_str)?;
        let frame = FrameRepository::create_refinement(
            &server.pool,
            parent_id,
            &params.name,
            params.description.as_deref(),
            &params.hypotheses,
        )
        .await
        .map_err(internal_error)?;

        return success_json(&CreateFrameResponse {
            frame_id: frame.id.to_string(),
            name: frame.name,
            hypotheses: frame.hypotheses,
            version: frame.version,
        });
    }

    let frame = FrameRepository::create(
        &server.pool,
        &params.name,
        params.description.as_deref(),
        &params.hypotheses,
    )
    .await
    .map_err(internal_error)?;

    success_json(&CreateFrameResponse {
        frame_id: frame.id.to_string(),
        name: frame.name,
        hypotheses: frame.hypotheses,
        version: frame.version,
    })
}

/// The `data.rule` of [`bba_not_writer`].
pub const BBA_NOT_WRITER_RULE: &str = "bba_requires_owning_group_writer";

/// The named refusal for `submit_ds_evidence` when row security refuses the
/// frame assignment or the BBA: the row's owning group is not one this write's
/// identity can write. Three cases, told apart by what this call already read:
///
/// * a claim that is not public, in a group the caller only reads;
/// * a public claim where this agent's earlier BBA for the same key belongs to
///   a group it no longer writes (`replaces`), so the upsert cannot reach it;
/// * a public claim the caller has no group of its own to attach from.
///
/// A denial of authority, so `INVALID_REQUEST` like
/// `tools::claims::update_with_evidence`'s refusals, not the `INTERNAL_ERROR`
/// a server fault takes. It names no owning group.
fn bba_not_writer(claim_id: uuid::Uuid, foreign_claim: bool, replaces: bool) -> McpError {
    let why = if foreign_claim && replaces {
        "this agent already has a BBA for this claim, frame and perspective_id, and it is owned \
         by a group this write's identity holds no live writer or admin membership in, so it \
         cannot be replaced; nothing was written and the stored BBA still counts. A writer of \
         that group can retract it (retract_bba)"
    } else if foreign_claim {
        "a BBA a non-owner attaches to a public claim is owned by the caller's own personal \
         group (or its operator's), and this write's identity can write neither; nothing was \
         written. Submit it from an identity that can write its own personal group"
    } else {
        "the claim is owned by a group this write's identity holds no live writer or admin \
         membership in; nothing was written. Submit it as a writer of that group"
    };
    McpError {
        code: ErrorCode::INVALID_REQUEST,
        message: std::borrow::Cow::from(format!("cannot file a BBA on claim {claim_id}: {why}")),
        data: Some(serde_json::json!({
            "error": "not_writer",
            "rule": BBA_NOT_WRITER_RULE,
            "claim_id": claim_id,
            "retryable": false,
        })),
    }
}

/// [`bba_not_writer`] for the uncoded row-security refusal on `table`;
/// everything else (a coded refusal, a fault) keeps [`internal_error`].
fn bba_write_error(
    e: epigraph_db::DbError,
    table: &str,
    claim_id: uuid::Uuid,
    foreign_claim: bool,
    replaces: bool,
) -> McpError {
    if crate::tools::claims::refused_by_row_security_on(&e, table) {
        tracing::warn!(
            target: "tenancy.scoped_write",
            claim_id = %claim_id,
            tool = "submit_ds_evidence",
            foreign_claim,
            replaces,
            error = %e,
            "BBA write refused by row security: the row's owning group is not in the stamp's \
             writable set; nothing was written"
        );
        return bba_not_writer(claim_id, foreign_claim, replaces);
    }
    internal_error(e)
}

pub async fn submit_ds_evidence(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: SubmitDsEvidenceParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    let claim_id = parse_uuid(&params.claim_id)?;
    let frame_id = parse_uuid(&params.frame_id)?;
    let perspective_id = match &params.perspective_id {
        Some(s) => Some(parse_uuid(s)?),
        None => None,
    };

    let method = params
        .combination_method
        .as_deref()
        .map(parse_combination_method)
        .transpose()
        .map_err(invalid_params)?
        .unwrap_or(CombinationMethod::Dempster);
    let method_name = format!("{method:?}");

    // Backlog 82dcff9d (G5): both parameters are deprecated — accepted, and
    // `combination_method` stored, but neither reaches the belief (see the
    // recompute below). A caller who sends a non-default value believes it
    // does something, so the response says it did not.
    let mut warnings = deprecated_parameter_warnings(method, params.gamma);

    // The frame, read as the CALLER on its stamped read. Frames carry tenancy,
    // and on the application role an unstamped connection admits public rows
    // only, so a member's own group-private frame answered "frame not found".
    // Released at once: the write transaction below is taken separately.
    let mut read = server.read_as(viewer, "submit_ds_evidence").await?;
    let mut frame_row = FrameRepository::get_by_id(&mut *read, viewer, frame_id)
        .await
        .map_err(internal_error)?
        .ok_or_else(|| invalid_params(format!("frame {frame_id} not found")))?;
    drop(read);

    let frame = FrameOfDiscernment::new(frame_row.name.clone(), frame_row.hypotheses.clone())
        .map_err(internal_error)?;

    // Parse the mass function. Reliability handling forks on whether the
    // caller opted into calibrated per-source-class discounting:
    //
    // - `evidence_type` supplied: store the RAW (undiscounted) masses plus
    //   the resolved `evidence_type`/`locality_tag` metadata, and let the
    //   existing shared recompute path below
    //   (`recompute_claim_belief_on_frame` -> `recompute_combined_belief` ->
    //   `epigraph_engine::edge_factor::effective_source_strength`) derive
    //   the calibrated discount from that metadata + `calibration.toml`
    //   ([evidence_type_weights], locality composition) at combine time —
    //   the same discount authority `auto_wire_ds_update` already uses
    //   (issue #197 Phase 2/4). We must NOT also pre-discount here: this
    //   function already reads its returned belief back from the `claims`
    //   row *after* delegating to that same recompute path (backlog
    //   2bffdfdc), so a pre-discount would double-apply the calibrated
    //   weight (e.g. testimonial 0.6 x 0.6 = 0.36) while `params.reliability`
    //   is simply ignored in favor of the calibrated prior.
    // - `evidence_type` omitted (default): EXACT pre-change behavior —
    //   pre-discount the stored masses by the raw `params.reliability`
    //   float and store `evidence_type = NULL`, `locality_tag = "unknown"`,
    //   so `effective_source_strength` falls through to its legacy/unknown
    //   tiers exactly as it did before this change. `locality_tag` alone
    //   (without `evidence_type`) is a no-op for the same reason: step (1)
    //   of `effective_source_strength` fires whenever `evidence_type` is
    //   `None` and never reaches locality composition, so we fold that case
    //   into the legacy branch too rather than silently accepting a
    //   parameter that couldn't affect anything.
    let mut mass_fn = parse_submitted_masses(&frame, &params.masses)?;
    // Trimmed BEFORE the emptiness test, the same trim the canonicaliser
    // applies: a whitespace-only type is stored as no type (NULL), so it must
    // also take the legacy branch and apply `reliability`, exactly as if it
    // were omitted. Tested untrimmed, it took the calibrated branch and its
    // undiscounted masses were then combined at the legacy tier.
    let calibrated_evidence_type = params
        .evidence_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    // What is STORED is the canonical key (`Testimony` -> `testimonial`), or the
    // caller's own key lowercased when the calibration does not know it
    // (bc06ec6f). The vocabulary warning below names the trimmed key the caller
    // sent, before canonicalisation.
    let stored_evidence_type =
        epigraph_engine::calibration::canonical_evidence_type(calibrated_evidence_type);
    // The STORED key must fit the column (`varchar(50)`), like the locality
    // tag below. A longer one reached the INSERT and came back as a redacted
    // internal error with nothing written, so this refusal changes no call
    // that succeeds today.
    check_stored_evidence_type_len(stored_evidence_type.as_deref())?;

    let stored_locality_tag = if calibrated_evidence_type.is_some() {
        params.locality_tag.as_deref().unwrap_or("unknown")
    } else {
        "unknown"
    };
    // A tag that is STORED must fit the column (`varchar(64)`, migration 228).
    // A longer one used to reach the INSERT and come back as a redacted
    // internal error with nothing written, so this refusal changes no call
    // that succeeds today; a tag sent without `evidence_type` is dropped, not
    // stored, and is never refused.
    check_stored_locality_tag_len(stored_locality_tag)?;
    if calibrated_evidence_type.is_none() {
        let reliability =
            crate::errors::unit_interval("reliability", params.reliability.unwrap_or(1.0))?;
        if reliability < 1.0 {
            mass_fn = epigraph_ds::combination::discount(&mass_fn, reliability)
                .map_err(internal_error)?;
        }
    }

    let author = server.write_identity(auth, viewer).await?;
    let agent_id = author.agent_id();

    let masses_json = serde_json::to_value(
        mass_fn
            .masses()
            .iter()
            .map(|(fe, m)| (focal_to_key(fe), *m))
            .collect::<std::collections::HashMap<String, f64>>(),
    )
    .map_err(internal_error)?;

    // ── THE TWO TIER-A WRITES AND THE RECOMPUTE, IN ONE STAMPED TRANSACTION ──
    //
    // `claim_frames` and `mass_functions` both carry migration 077's strict
    // `WITH CHECK (owner_group_id = ANY(epigraph_writable_groups()))` and neither
    // has an orphan `*_privacy` policy to fall back on, so on the unstamped pool
    // this tool was refused with `42501` on its FIRST write — MEASURED on both
    // schema configurations, `new row violates row-level security policy for
    // table "claim_frames"`. That is also why `mass_functions` stayed 0 through
    // every e2e run.
    //
    // The two belong together: a `claim_frames` assignment with no BBA is a frame
    // membership that moves no belief, and a BBA whose claim is not assigned to
    // the frame is unreachable from `recompute_claim_belief_on_frame`'s own
    // enumeration. Before this they were two pool checkouts and therefore two
    // tenancy contexts.
    //
    // THE RECOMPUTE BELOW IS IN THE SAME TRANSACTION, and so is the commit. That
    // makes the whole tool one unit: `claim_frames`, `mass_functions` and the
    // claim's cached `belief`/`plausibility`/`pignistic_prob` either all land or
    // none do (see the note at the recompute call for where it used to stop).
    //
    // HISTORY, kept short. An earlier revision of this block converted only the
    // two writes above and left the recompute on `epigraph_engine::edge_factor`'s
    // pool-bound DS machinery. On a cleanly-migrated schema the tool then
    // committed `claim_frames` + `mass_functions` and failed afterwards at the
    // recompute's `UPDATE claims`, leaving the cached belief stale behind an error
    // response. The only repair for that window was out-of-band
    // (`epigraph-cli recompute_claim_belief` on `MaintenancePool::connect`),
    // because the in-band `recompute_beliefs` tool was then hard-disabled (it now
    // runs on the maintenance connection, batch H1). D2 moved the recompute onto
    // this connection, so that window no longer exists and there is nothing to
    // repair.
    //
    // Retry-safety is still worth recording, though it no longer carries a
    // committed-partial argument. `assign_claim` is `ON CONFLICT … DO UPDATE` and
    // `store_with_perspective` upserts on
    // `(claim_id, frame_id, source_agent_id, perspective_id, slot)`, so a repeat call
    // re-states the same BBA rather than combining its mass twice.
    //
    // AND IT SUCCEEDS ONLY FOR CLAIMS THIS SERVER'S GROUP OWNS. Stated here because
    // "the whole tool is one unit that lands" is true only of that case, and the
    // reported e2e arm was run on the agent's own claim. `claim_frames` and
    // `mass_functions` are CLAIM-DERIVED: migration 074's
    // `epigraph_derived_require_tenancy` fills `(visibility, owner_group_id)` from
    // the parent claim and 070 arm (c) re-stamps it, so the `WITH CHECK` asks about
    // the CLAIM's group, not the evidence author's. The stamp here carries
    // the write identity's writable set, so a BBA against ANOTHER group's claim is
    // still refused on a cleanly-migrated schema. `tools/challenges.rs` states the
    // same residual for `challenge_claim` in its doc header, and
    // `epigraph-db/tests/tool_write_tables_require_a_stamp.rs::
    // a_challenge_against_a_foreign_groups_claim_is_still_refused` pins it on the
    // non-bypassing role. `tools/claims.rs::update_with_evidence` has the same shape
    // for the same reason. Whether an admin scope should carry write authority into
    // a group it is not a member of is a tenancy-model decision, not a bug here.
    let mut tx =
        crate::claim_helper::begin_author_stamped_tx(server, author, "submit_ds_evidence").await?;

    // Read the claim through the caller's viewer BEFORE anything is written, on
    // the stamped transaction (not `server.pool`, which is an unstamped
    // application connection in production and hides every group-private row
    // from RLS whatever the viewer says). A group-private claim the caller
    // cannot read then gives exactly the answer a nonexistent id gives. Without
    // this read the first write below was the first thing to touch the claim,
    // and it answered an unreadable private claim with a row-level-security
    // refusal and a nonexistent one with a foreign-key error: an existence
    // oracle. (Migration 114 then decides who owns what this call writes: see
    // the tool description.)
    epigraph_db::ClaimRepository::get_by_id(
        &mut *tx,
        viewer,
        epigraph_core::ClaimId::from_uuid(claim_id),
    )
    .await
    .map_err(internal_error)?
    .ok_or_else(|| invalid_params(format!("claim {claim_id} not found")))?;

    // EPIGRAPH_COMPOUND_WRITE_GUARD (backlog 7435772c, SPEC §4.1 W3): these
    // masses carry no evidence text, so on a COMPOUND they can never be
    // attributed to its atoms. The role is decided by structure (migration
    // 193's definer), before anything is written. `refuse` refuses with the
    // atoms this caller can see; `warn` goes ahead (the row is inert: a
    // compound has no cache-owner frame, so neither the recompute below nor
    // any later owner-rule recompute folds it), tells the caller and, once
    // the write commits, logs it.
    let deprecated_compound_target = match epigraph_engine::compound_write_guard::decide(
        &mut tx,
        viewer,
        claim_id,
        server.compound_write_guard,
        "submit_ds_evidence",
        Some(agent_id),
    )
    .await
    .map_err(internal_error)?
    {
        epigraph_engine::compound_write_guard::GuardDecision::NotCompound => None,
        epigraph_engine::compound_write_guard::GuardDecision::Accept(target) => {
            warnings.push(target.warning());
            Some(target)
        }
        epigraph_engine::compound_write_guard::GuardDecision::Refuse(target) => {
            return Err(compound_target_refusal(&target));
        }
    };

    // Evidence named on `hypothesis_assessment` for a PROMOTED hypothesis goes
    // to the frame its readers read, `research_validity` (writers follow the
    // readers, operator ruling R-8; `POST /frames/:id/evidence` does the same).
    // The target has the named frame's hypothesis count (refused otherwise), so
    // the masses parsed above address it unchanged.
    let named_frame = frame_id;
    let frame_id = match epigraph_engine::promotion::promoted_hypothesis_evidence_frame(
        &mut tx, viewer, claim_id, frame_id,
    )
    .await
    // The redirect's refusals are the CALLER's (the masses cannot address the
    // target frame, or it is missing), answered as invalid params like the
    // REST twin's 400/404, with nothing written; anything else is internal.
    .map_err(|e| match e {
        epigraph_db::DbError::InvalidData { .. } | epigraph_db::DbError::NotFound { .. } => {
            invalid_params(e.to_string())
        }
        other => internal_error(other),
    })? {
        Some(target) => {
            warnings.push(epigraph_engine::promotion::redirected_evidence_warning(
                claim_id,
                named_frame,
                target.id,
            ));
            let id = target.id;
            frame_row = target;
            id
        }
        None => frame_id,
    };

    // The frame-scoped checks below are about the frame the BBA is FILED on
    // (the redirect's target, when there is one), not the one named: its
    // hypotheses and its `evidence_type_weights` override are what the
    // recompute reads.
    // Backlog 45cbaef4 (G6): an index that names none of the frame's
    // hypotheses is stored as given (the column is an unconstrained integer, and
    // refusing would change a call that used to succeed), but every belief
    // reader resolves it to 0 through `edge_factor::resolve_hypothesis_index`.
    // Say so rather than let the caller believe it addressed that hypothesis.
    let resolved_index = epigraph_engine::edge_factor::resolve_hypothesis_index(
        Some(params.hypothesis_index),
        frame.hypothesis_count(),
    );
    if usize::try_from(params.hypothesis_index).ok() != Some(resolved_index) {
        warnings.push(format!(
            "hypothesis_index={} names none of this frame's {} hypotheses (valid: 0..={}); it \
             was stored as given, but every belief read, including the belief returned here, \
             is about hypothesis 0 ({:?}).",
            params.hypothesis_index,
            frame.hypothesis_count(),
            frame.hypothesis_count().saturating_sub(1),
            frame_row
                .hypotheses
                .first()
                .map(String::as_str)
                .unwrap_or_default(),
        ));
    }

    // Backlog 86ee2d30 (G12): an `evidence_type` outside the vocabulary the
    // recompute resolves is ACCEPTED and silently combined at the 0.5
    // unknown-type weight (`effective_source_strength`'s last tier: this path
    // stores no `source_strength`). Report it, never refuse it — the vocabulary
    // is operator-extensible and a new key may be deliberate.
    let unknown_keys = match calibrated_evidence_type {
        Some(et) if !evidence_type_resolves(server, frame_id, et).await => {
            warnings.push(format!(
                "evidence_type={et:?} is not in the calibration vocabulary \
                 (calibration.toml [evidence_type_weights] keys or [evidence_type_aliases]) and \
                 has no entry in this frame's evidence_type_weights override, so this BBA is \
                 combined at the 0.5 unknown-type reliability. Known keys: {}.",
                known_evidence_type_keys().join(", ")
            ));
            vec![et.to_string()]
        }
        _ => Vec::new(),
    };
    // The same silent-failure class for `locality_tag` (backlog 86ee2d30):
    // a tag outside the vocabulary is stored and folded as cross (no
    // discount), and a tag sent without `evidence_type` is dropped.
    warnings.extend(locality_tag_warning(
        calibrated_evidence_type.is_some(),
        params.locality_tag.as_deref(),
    ));
    // The machine-readable twin of that warning, like `unknown_keys` is for
    // `evidence_type`: set only for a STORED tag outside the vocabulary.
    let unknown_locality_tag = params
        .locality_tag
        .as_deref()
        .filter(|tag| {
            calibrated_evidence_type.is_some()
                && !epigraph_engine::edge_factor::is_known_locality_tag(tag)
        })
        .map(str::to_string);

    // Migration 114: on a public claim this caller does not own, the BBA is the
    // caller's own row, but the claim's frame assignment and its cached belief
    // stay the owner's. Say so in the response rather than let a kept
    // hypothesis_index or an un-re-pointed cache look like a silent drop.
    let foreign_claim =
        epigraph_db::repos::foreign_attach::is_foreign_public_claim(&mut tx, claim_id)
            .await
            .map_err(internal_error)?;
    if foreign_claim {
        warnings.push(format!(
            "claim {claim_id} is a public claim this caller does not own: this BBA is stored, \
             owned by the caller's group and public. The claim's frame assignment keeps the \
             hypothesis_index its owner set (a missing binary_truth assignment can only be \
             created at index 0), and the claim's cached belief (the belief returned here) is \
             refreshed only when this frame is the claim's cache-owner frame and the cache already \
             carries it, or seeded on binary_truth when the claim has no cache at all; a \
             non-owner never re-points it to another frame."
        ));
    }

    // An owner's assessment slot (`/claims/:id/assess`, ruling Q-U027F-2) is
    // addressable only through assess: a row keyed (agent, the agent's slot
    // perspective) would overwrite or forge it.
    if epigraph_db::repos::mass_function::is_assessment_slot(Some(agent_id), perspective_id) {
        return Err(invalid_params(
            "perspective_id is this agent's assessment slot, written only by \
             POST /api/v1/claims/:id/assess; choose another perspective",
        ));
    }
    // One writer of this claim's belief at a time, from before the first read
    // to the commit (backlog a9fb90d0).
    MassFunctionRepository::lock_claim_for_refold(&mut tx, viewer, claim_id)
        .await
        .map_err(internal_error)?;
    // The claim as this caller reads it NOW: the lock may have waited for an
    // act that narrowed its audience.
    epigraph_db::ClaimRepository::get_by_id(
        &mut *tx,
        viewer,
        epigraph_core::ClaimId::from_uuid(claim_id),
    )
    .await
    .map_err(internal_error)?
    .ok_or_else(|| invalid_params(format!("claim {claim_id} not found")))?;
    epigraph_engine::sealed_bba::refuse_unlisted_words_on_sealed_claim(
        &mut tx,
        claim_id,
        stored_evidence_type.as_deref(),
        stored_locality_tag,
    )
    .await
    .map_err(crate::errors::db_caller_error)?;
    // The claim's index on the frame BEFORE this call assigns it: the index a
    // BBA this call replaces was counted with on the Beta track, and so the
    // one its increment is withdrawn at (backlog 862d8404).
    let prior_index = FrameRepository::get_claim_assignment(&mut *tx, viewer, claim_id, frame_id)
        .await
        .map_err(internal_error)?
        .and_then(|a| a.hypothesis_index);
    FrameRepository::assign_claim(&mut *tx, claim_id, frame_id, Some(params.hypothesis_index))
        .await
        .map_err(|e| bba_write_error(e, "claim_frames", claim_id, foreign_claim, false))?;

    // source_strength stays NULL either way: the calibrated path derives
    // reliability dynamically from evidence_type at recompute time
    // (effective_source_strength), and the legacy path already baked the
    // raw `reliability` float into the pre-discounted masses above rather
    // than caching it here — unchanged from pre-change behavior.
    //
    // Backlog bcbe34b2: the upsert below returns only the row id, so an
    // identical resubmission and a silent overwrite both looked like a first
    // submission. Read this agent's row for the key first, on the same
    // transaction, and report what the write does to it. (The caller's row
    // has an agent, so the cached-combination exclusion never hides it.)
    // The key's prior row is picked by the probe the REST twin shares
    // (`bba_write_outcome::prior_for`), so the transports agree on it.
    use epigraph_db::bba_write_outcome::{prior_for, BbaWriteOutcome};
    let rows = MassFunctionRepository::get_for_claim_frame(&mut *tx, viewer, claim_id, frame_id)
        .await
        .map_err(internal_error)?;
    // A replacement also yields what the replaced row was counted with on the
    // Beta track, withdrawn below as this BBA's increment is added (backlog
    // 862d8404); `None` for a row the track never counted.
    let (write_outcome, withdrawn) = match prior_for(&rows, Some(agent_id), perspective_id) {
        None => (BbaWriteOutcome::Inserted, None),
        Some(row)
            if restates_bba(
                row,
                &masses_json,
                &method_name,
                stored_evidence_type.as_deref(),
                stored_locality_tag,
            ) =>
        {
            (BbaWriteOutcome::Unchanged, None)
        }
        Some(row) => (
            BbaWriteOutcome::Replaced,
            epigraph_engine::ds_divergence::replaced_increments(row, &frame, prior_index),
        ),
    };
    // The BBA about to be overwritten, if this caller may read it: taken now,
    // because the upsert below reuses its row (backlog 5d0f3d49).
    let replaced_bba = match prior_for(&rows, Some(agent_id), perspective_id) {
        Some(prior) if write_outcome == BbaWriteOutcome::Replaced => {
            epigraph_service::claim_bbas::replaced_bba(&mut tx, viewer, auth, prior)
                .await
                .map_err(internal_error)?
        }
        _ => None,
    };
    match write_outcome {
        BbaWriteOutcome::Unchanged => warnings.push(
            "this BBA is identical to the one this agent already stored for this claim, frame \
             and perspective_id; it is stored once and was not combined again, so the belief \
             did not move on its account."
                .to_string(),
        ),
        BbaWriteOutcome::Replaced => warnings.push(
            "this BBA REPLACED this agent's earlier, different BBA for this claim, frame and \
             perspective_id (same mass_function_id); it was not added beside it, and \
             bayesian_posterior counts it in place of the replaced BBA. To add independent \
             evidence, submit it under a distinct perspective_id."
                .to_string(),
        ),
        BbaWriteOutcome::Inserted => {}
    }
    let mf_id = MassFunctionRepository::store_with_perspective(
        &mut *tx,
        claim_id,
        frame_id,
        Some(agent_id),
        perspective_id,
        &masses_json,
        None,
        Some(&method_name),
        None,
        stored_evidence_type.as_deref(), // NULL unless caller opted in (backlog a2b71568)
        stored_locality_tag,             // "unknown" unless evidence_type was also supplied
        None, // manual DS submission has no evidence row in scope (issue #197 Phase 3)
    )
    .await
    .map_err(|e| {
        let replaces = write_outcome != BbaWriteOutcome::Inserted;
        bba_write_error(e, "mass_functions", claim_id, foreign_claim, replaces)
    })?;

    // Count stored BBAs for the response (bba_count is informational only).
    // Read INSIDE the transaction so it counts the row just stored rather than
    // whatever a sibling connection can see.
    let bba_count =
        MassFunctionRepository::get_for_claim_frame(&mut *tx, viewer, claim_id, frame_id)
            .await
            .map_err(internal_error)?
            .len();

    // The claim's Beta-Bernoulli track (backlog f50344c0), kept as
    // `POST /frames/:id/evidence` keeps it, by the same function: the stored
    // BBA's mass on the claim's assigned hypothesis goes to alpha, the rest of
    // its non-conflict mass to beta. An identical resubmission was counted
    // when it was first stored and is not counted again; a replacement
    // withdraws the replaced BBA's increment as it adds its own. Best-effort, under
    // its own savepoint: a refused statement (a non-owner of a public claim
    // does not write its row) never aborts this submission.
    let assigned_index =
        FrameRepository::get_claim_assignment(&mut *tx, viewer, claim_id, frame_id)
            .await
            .map_err(internal_error)?
            .and_then(|a| a.hypothesis_index);
    let beta_update = epigraph_engine::ds_divergence::apply_beta_update(
        &mut tx,
        viewer,
        claim_id,
        (write_outcome != BbaWriteOutcome::Unchanged)
            .then(|| epigraph_engine::ds_divergence::beta_increments(&mass_fn, assigned_index)),
        withdrawn,
        "submit_ds_evidence",
    )
    .await
    .map_err(internal_error)?;

    // Combine + persist the claim's cached belief via the SAME code path
    // `recompute_beliefs` uses (`recompute_claim_belief_on_frame` ->
    // `recompute_combined_belief`), instead of re-deriving it here with a
    // second, divergent implementation. Backlog 2bffdfdc: the old inline
    // combine here used raw stored masses with no dynamic reliability
    // discount and a fixed-method pairwise loop, while `recompute_beliefs`
    // applies the issue-197 discount chain and `combine_multiple` —
    // same BBA rows, two different answers. Delegating here makes the two
    // tools compute identically by construction.
    //
    // `params.combination_method` and `params.gamma` do not influence the
    // stored/returned belief: the shared recompute always folds with Dempster
    // (via `combine_multiple`, since U025). This is the accepted consequence of
    // unification; both are deprecated and warned about (backlog 82dcff9d).
    //
    // `params.hypothesis_index` DOES: it is stored in `claim_frames` just above,
    // and the recompute's `edge_factor::resolve_hypothesis_index` reads it back,
    // as every framed belief read does (backlog 45cbaef4). A value outside the
    // frame is stored as given but read as 0 by all of them; see the warning
    // pushed where the frame is loaded. (This comment used to say the recompute
    // always targets index 0. It has not since the cache writer started reading
    // the stored index.)
    //
    // IT RUNS INSIDE THE SAME TRANSACTION, and the commit moved below it. Its
    // `UPDATE claims SET belief/plausibility/pignistic_prob` is where
    // `submit_ds_evidence` STOPPED on a cleanly-migrated schema: the statement
    // ran on the unstamped pool, where `claims_tenancy`'s `WITH CHECK` refuses
    // it. Errors here are propagated (DS is the primary belief authority on this
    // path), so on the old shape a refusal returned an error with the BBA already
    // committed and the claim's cached belief still describing the evidence
    // before it — success-shaped state behind a failure-shaped response. Now the
    // BBA and the belief it implies are one unit.
    //
    // ONLY WHEN THIS FRAME OWNS THE CACHE (backlog d33a5c9f). A claim's cache
    // is ONE frame's fold, and `cache_owner_frame_for_claim` names that frame
    // for every other recomputer (the bulk recomputes, retract, assess). This
    // path used to fold whatever frame it was handed and, for a session that
    // may write the claim row, re-point the cache to it: one `claim_validity`
    // BBA replaced the `binary_truth` fold `update_with_evidence` had built,
    // and the next owner-rule recompute put it back. The owner is resolved
    // here, after this call's BBA is stored, so a claim whose only input is
    // this BBA gets this frame. A compound has no owner, so its cache (a query
    // over its leaves) is not written from its own BBAs here either.
    let cache_owner =
        MassFunctionRepository::cache_owner_frame_for_claim(&mut *tx, viewer, claim_id)
            .await
            .map_err(internal_error)?;
    let cache_written = if cache_owner == Some(frame_id) {
        epigraph_engine::edge_factor::recompute_claim_belief_on_frame(
            &mut tx, viewer, claim_id, frame_id,
        )
        .await
        .map_err(internal_error)?
    } else {
        false
    };

    // Read back exactly what the shared recompute path just wrote, so the
    // response can never drift from what a later `recompute_beliefs` call
    // (with no new evidence) would produce.
    //
    // ON THE WRITE TRANSACTION, BEFORE THE COMMIT (backlog F3, `15c00c7a`).
    // This read used to run after `tx.commit()`, on `server.pool`, so every way
    // it could fail — the claim invisible to the request viewer below, or
    // invisible to the pool's UNSTAMPED `epigraph_app` connection, which hides
    // every `group`-visibility row — returned an error for a frame assignment,
    // BBA and recomputed belief that had already committed. The description's
    // contract is "a refusal … writes nothing", so the read that can refuse now
    // runs where a refusal still rolls everything back: `?` below drops `tx`
    // uncommitted. MEASURED before the move
    // (`tests/ds_evidence_no_error_after_commit.rs`): the server agent's OWN
    // group-private claim on an `epigraph_app` pool answered "claim … not
    // found" with 1 BBA and 1 `claim_frames` row committed, and so did a
    // request viewer that cannot read the claim. On the transaction the read
    // sees what the author's stamp sees, which is the row it just updated.
    #[allow(clippy::type_complexity)]
    let (c_belief, c_plausibility, c_mass_on_empty, c_pignistic_prob, c_mass_on_missing, c_frame): (
        Option<f64>,
        Option<f64>,
        Option<f64>,
        Option<f64>,
        Option<f64>,
        Option<uuid::Uuid>,
    ) = {
        // PR-09: this is a per-id belief oracle over a caller-supplied uuid —
        // it returns the BetP and mass distribution of any claim in the corpus.
        // Filtered rather than exempted: the id comes from the request, so an
        // unfiltered read here answers "what does this private claim believe?"
        // for anyone who can guess an id. `fetch_optional` + the not-found
        // branch below make an invisible claim indistinguishable from a
        // nonexistent one (plan §8.5).
        //
        // NOTE that this refusal is DIFFERENT IN KIND from the other three
        // per-id oracles PR-09 hardened. `ds_auto.rs`, `link_epistemic.rs` and
        // `workflows.rs` all DEGRADE when the row is invisible (no prior, skip
        // the best-effort recompute, skip the cascade child) and leave the
        // write-half question to PR-16. This one aborts the whole call, so it
        // DOES decide the write half for `submit_ds_evidence`: a viewer that
        // cannot read the claim cannot submit evidence against it. That is the
        // right answer under D3 — you may not assert about what you may not
        // read — but it is a decision, not a side effect, and the ledger's
        // D-PR16-per-id-claim-oracles-write-half is scoped to the other three
        // for that reason.
        //
        // Reachable today, independently of PR-12: a caller passing a
        // NONEXISTENT claim_id now gets `invalid_request` where the previous
        // `fetch_one` gave `RowNotFound` -> internal_error. Strictly better,
        // and recorded in the PR-09 ledger's behaviour_changes.
        let sql = viewer.splice(
            "SELECT belief, plausibility, mass_on_empty, pignistic_prob, mass_on_missing,
                    belief_frame_id
             FROM claims c WHERE c.id = $1 /* {VISIBILITY:c} */",
            2,
        );
        let mut q = sqlx::query_as(&sql).bind(claim_id);
        if let Some(g) = viewer.group_bind() {
            q = q.bind(g);
        }
        q.fetch_optional(&mut *tx)
            .await
            .map_err(internal_error)?
            .ok_or_else(|| {
                rmcp::model::ErrorData::invalid_request(format!("claim {claim_id} not found"), None)
            })?
    };

    // The claim's cache carries THIS call's combination only when the
    // recompute above ran AND wrote it. It does not run when another frame owns
    // the cache, or the claim has no owner (a compound); and migration 114 lets
    // a non-owner of a public claim refresh a cache only on the frame it
    // already carries, or seed one only on `binary_truth` when the claim has
    // none. A cache that already names this frame is not enough: one this path
    // re-pointed before the owner gate still names it, without this BBA. Then
    // the response reports this frame's combination, computed by the same
    // write-free pipeline, and says the cache was not updated, rather than
    // presenting a cache that does not include this BBA as this call's belief
    // (or failing on an empty one after the BBA was stored).
    let (belief, plausibility, mass_on_empty, pignistic_prob, mass_on_missing) = match (
        cache_written && c_frame == Some(frame_id),
        c_belief,
        c_plausibility,
        c_mass_on_empty,
        c_mass_on_missing,
    ) {
        (true, Some(b), Some(pl), Some(me), Some(mm)) => (b, pl, me, c_pignistic_prob, mm),
        _ => {
            let preview = epigraph_engine::edge_factor::preview_claim_belief_on_frame(
                &mut tx, viewer, claim_id, frame_id,
            )
            .await
            .map_err(internal_error)?
            .ok_or_else(|| internal_error("no BBA on this frame after storing one"))?;
            warnings.push(match cache_owner {
                Some(owner) if owner != frame_id => format!(
                    "claim {claim_id}'s cached belief was NOT updated by this call: the claim's \
                     cache is the fold of its cache-owner frame {owner}, not of frame {frame_id} \
                     (a frame with an input at least as widely readable as the claim ranks \
                     first, then binary_truth, then claim_validity, then the frame the cache \
                     already records, then the frame of the earliest input). This BBA is stored \
                     on frame {frame_id}. belief, plausibility and pignistic_prob here are this \
                     frame's combination, not the claim's cache."
                ),
                None => format!(
                    "claim {claim_id}'s cached belief was NOT updated by this call: the claim \
                     has no cache-owner frame (a compound, whose belief is derived from the \
                     claims it decomposes into, has none), so no BBA of its own is folded into \
                     its cache. belief, plausibility and pignistic_prob here are this frame's \
                     combination, not the claim's cache."
                ),
                Some(_) => format!(
                    "claim {claim_id}'s cached belief was NOT updated by this call: this frame \
                     owns the cache, but the cache carries another frame (or an older cache \
                     with no recorded frame, or none on a frame other than binary_truth), which \
                     a non-owner of the claim does not re-point or seed. belief, plausibility \
                     and pignistic_prob here are this frame's combination, not the claim's cache."
                ),
            });
            (
                preview.belief,
                preview.plausibility,
                preview.conflict_k,
                Some(preview.pignistic_prob),
                preview.missing_mass,
            )
        }
    };

    // The DS-vs-Bayesian divergence row `get_divergence` reads (backlog
    // f50344c0): this call's BetP against the Beta posterior above, on the
    // frame the BBA was filed on. Only the REST twin used to write it, so
    // `get_divergence` had no data for a claim whose evidence came in here.
    // Best-effort, under its own savepoint: the row is claim-derived, and a
    // writer that does not write the claim's group is refused it without
    // losing the submission. A cold start (the claim's track still at the
    // Beta(1, 1) prior before this call) records no row: see
    // `epigraph_engine::ds_divergence`.
    if let Some(p) = pignistic_prob {
        epigraph_engine::ds_divergence::record_divergence(
            &mut tx,
            claim_id,
            frame_id,
            p,
            beta_update,
            Some(frame_row.version),
            "submit_ds_evidence",
        )
        .await
        .map_err(internal_error)?;
    }

    tx.commit().await.map_err(internal_error)?;
    // The compound write has landed: only now does it count in the guard's
    // journal (a call that failed above added no line).
    if let Some(target) = &deprecated_compound_target {
        target.log_accepted("submit_ds_evidence", Some(agent_id));
    }

    let betp = pignistic_prob.unwrap_or(0.0);
    let ign = plausibility - belief;

    success_json(&DsEvidenceResponse {
        mass_function_id: mf_id.to_string(),
        claim_id: claim_id.to_string(),
        frame_id: frame_id.to_string(),
        belief,
        plausibility,
        ignorance: ign,
        pignistic_prob: betp,
        mass_on_conflict: mass_on_empty,
        mass_on_missing,
        bba_count: bba_count as i64,
        method_used: method_name,
        write_outcome: write_outcome.as_str().to_string(),
        deduplicated: write_outcome.deduplicated(),
        replaced_bba,
        warnings,
        unknown_keys,
        unknown_locality_tag,
        deprecated_compound_target,
    })
}

/// The `refuse`-mode answer to a textless BBA write on a compound
/// (`EPIGRAPH_COMPOUND_WRITE_GUARD=refuse`): `INVALID_PARAMS`, the caller's
/// remedy (write on the atoms) in the message, and the machine-keyed body
/// the REST twin's 422 carries in `data`. Nothing was written.
fn compound_target_refusal(
    target: &epigraph_engine::compound_write_guard::CompoundTarget,
) -> McpError {
    McpError {
        code: rmcp::model::ErrorCode::INVALID_PARAMS,
        message: std::borrow::Cow::from(target.refusal()),
        data: Some(target.refusal_data()),
    }
}

/// Whether `row` already holds exactly what this call is about to store, by
/// the probe `POST /api/v1/frames/:id/evidence` shares
/// (`epigraph_db::bba_write_outcome`), with this path's columns: no
/// `source_strength`, `conflict_k` or `evidence_id`.
fn restates_bba(
    row: &epigraph_db::MassFunctionRow,
    masses_json: &serde_json::Value,
    method_name: &str,
    evidence_type: Option<&str>,
    locality_tag: &str,
) -> bool {
    epigraph_db::bba_write_outcome::restates(
        row,
        &epigraph_db::bba_write_outcome::BbaWrite {
            masses: masses_json,
            combination_method: method_name,
            evidence_type,
            locality_tag,
            source_strength: None,
            conflict_k: None,
            evidence_id: None,
        },
    )
}

/// The belief profile the recompute folds under before any frame tier: the
/// served (default) profile, whose weight and alias tables come from
/// `calibration.toml` and its `[belief_profiles]` table. A vocabulary verdict
/// read from it agrees with the weights `edge_factor::compute_combined_belief`
/// resolves (a frame's own `evidence_type_weights` key is checked separately,
/// in [`evidence_type_resolves`]).
fn recompute_profile() -> &'static epigraph_engine::belief_profile::BeliefProfile {
    epigraph_engine::belief_profile::BeliefProfile::served()
}

/// Every evidence-type key the served profile resolves (canonical keys and
/// aliases), sorted — what a caller told its key is unknown needs to see.
pub(crate) fn known_evidence_type_keys() -> Vec<String> {
    let r = &recompute_profile().reliability;
    let mut keys: Vec<String> = r
        .evidence_type_weights
        .keys()
        .chain(r.evidence_type_aliases.keys())
        .cloned()
        .collect();
    keys.sort();
    keys.dedup();
    keys
}

/// Would the recompute resolve `evidence_type` to a real weight for a BBA on
/// `frame_id` rather than the 0.5 unknown-type fallback? True when it is in the
/// served profile's vocabulary ([`epigraph_engine::edge_factor::is_known_evidence_type_key_in`])
/// or the frame's own strict-key `evidence_type_weights` override names it
/// (Tier 1 of `effective_source_strength`).
///
/// The override read is `VISIBILITY-EXEMPT` at the repo; it is spent here only
/// on a frame this caller already read through its viewer, and only as a
/// yes/no about the caller's own key. A failed read counts as "no override",
/// matching the recompute's own `.ok().flatten()`.
async fn evidence_type_resolves(server: &EpiGraphMcpFull, frame_id: uuid::Uuid, et: &str) -> bool {
    if epigraph_engine::edge_factor::is_known_evidence_type_key_in(et, recompute_profile()) {
        return true;
    }
    FrameRepository::get_per_frame_evidence_type_weights(&server.pool, frame_id)
        .await
        .ok()
        .flatten()
        .is_some_and(|m| m.contains_key(&et.to_lowercase()))
}

/// The warning a `submit_ds_evidence` call earns for its `locality_tag`, if
/// any (backlog 86ee2d30). Never a refusal, like the `evidence_type` warning.
///
/// - Sent without `evidence_type`: the tag is dropped and the BBA stored with
///   `"unknown"` (see the reliability fork in [`submit_ds_evidence`]). Sending
///   `"unknown"` itself changes nothing, so it earns no warning.
/// - Sent with `evidence_type` but outside
///   [`epigraph_engine::edge_factor::KNOWN_LOCALITY_TAGS`]: stored as given,
///   and the fold discounts it only if it begins with `intra`.
fn locality_tag_warning(
    evidence_type_supplied: bool,
    locality_tag: Option<&str>,
) -> Option<String> {
    let tag = locality_tag?;
    if !evidence_type_supplied {
        return (tag != "unknown").then(|| {
            format!(
                "locality_tag={tag:?} was ignored: it is only consulted together with \
                 evidence_type, so this BBA was stored with locality_tag \"unknown\" and no \
                 locality discount."
            )
        });
    }
    if epigraph_engine::edge_factor::is_known_locality_tag(tag) {
        return None;
    }
    // The claim's cached belief folds with the case-sensitive
    // `starts_with("intra")`; a perspective-scoped read lowercases first
    // (`effective_source_strength_profiled`), so a capitalised intra tag is
    // the one case where the two disagree.
    let effect = if tag.starts_with("intra") {
        "it begins with \"intra\", so the intra-locality discount still applies"
    } else if tag.to_lowercase().starts_with("intra") {
        "the claim's cached belief combines it as cross-source evidence, with NO locality \
         discount (that check is case-sensitive), while a perspective-scoped read lowercases \
         it and DOES apply the intra discount; send it lowercase"
    } else {
        "it is combined as cross-source evidence, with NO locality discount"
    };
    Some(format!(
        "locality_tag={tag:?} is not in the locality vocabulary; it was stored as given, and \
         {effect}. Known tags: {}.",
        epigraph_engine::edge_factor::KNOWN_LOCALITY_TAGS.join(", ")
    ))
}

/// The longest `mass_functions.locality_tag` the column stores, in
/// characters: it is `varchar(64)` (migration 228, which widened 045's
/// `varchar(20)` so `intra_methodological_overlap` fits). A longer tag is a
/// database error at write time, so write paths that take a caller's tag
/// refuse it up front. A column width, not a belief parameter: it lives here,
/// outside the belief fold modules the literal ratchet scans.
const LOCALITY_TAG_MAX_CHARS: usize = 64;

/// Refuse a `locality_tag` that would be stored but cannot fit the column
/// ([`LOCALITY_TAG_MAX_CHARS`], counted in characters as `varchar` does), as a
/// parameter error naming the limit.
fn check_stored_locality_tag_len(stored: &str) -> Result<(), McpError> {
    let max = LOCALITY_TAG_MAX_CHARS;
    let len = stored.chars().count();
    if len > max {
        return Err(invalid_params(format!(
            "locality_tag is {len} characters; at most {max} are stored. Known tags: {}.",
            epigraph_engine::edge_factor::KNOWN_LOCALITY_TAGS.join(", ")
        )));
    }
    Ok(())
}

/// The longest `mass_functions.evidence_type` the column stores, in
/// characters: it is `varchar(50)` (migration 001). The stored key is the
/// caller's `evidence_type` canonicalised
/// (`epigraph_engine::calibration::canonical_evidence_type`: an alias maps to
/// its canonical key, and a key the calibration does not know is stored
/// trimmed and lowercased), so it is the caller's own string whenever the key
/// is unknown. A column width, not a belief parameter, kept beside
/// [`LOCALITY_TAG_MAX_CHARS`] for the same reason.
const EVIDENCE_TYPE_MAX_CHARS: usize = 50;

/// Refuse an `evidence_type` whose STORED key cannot fit the column
/// ([`EVIDENCE_TYPE_MAX_CHARS`], counted in characters as `varchar` does, on
/// the canonicalised key, since lowercasing can lengthen it), as a parameter
/// error naming the limit. No stored key (omitted or blank) always passes.
fn check_stored_evidence_type_len(stored: Option<&str>) -> Result<(), McpError> {
    let Some(stored) = stored else {
        return Ok(());
    };
    let max = EVIDENCE_TYPE_MAX_CHARS;
    let len = stored.chars().count();
    if len > max {
        return Err(invalid_params(format!(
            "evidence_type is {len} characters as stored (trimmed and lowercased); at most {max} \
             are stored. Known keys: {}.",
            known_evidence_type_keys().join(", ")
        )));
    }
    Ok(())
}

/// The `warnings` a `submit_ds_evidence` call earns by sending a deprecated
/// parameter a non-default value (backlog 82dcff9d, G5).
///
/// Dempster is the default and is what an omitted `combination_method` parses
/// to, so it earns nothing; `gamma` has no default at all, so ANY value does.
fn deprecated_parameter_warnings(method: CombinationMethod, gamma: Option<f64>) -> Vec<String> {
    let mut out = Vec::new();
    if !matches!(method, CombinationMethod::Dempster) {
        out.push(format!(
            "combination_method={method:?} is deprecated: it was stored on the BBA and is \
             echoed as method_used, but it did not change the returned belief. The claim's \
             belief is always recomputed by the shared Dempster fold (the one \
             recompute_beliefs uses)."
        ));
    }
    if let Some(g) = gamma {
        out.push(format!(
            "gamma={g} is deprecated: it was neither stored nor used, and did not change the \
             returned belief."
        ));
    }
    out
}

pub async fn get_belief(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: GetBeliefParams,
) -> Result<CallToolResult, McpError> {
    get_belief_in_mode(
        server,
        viewer,
        params,
        epigraph_engine::belief_view::CompoundBeliefMode::current(),
    )
    .await
}

/// [`get_belief`] under an explicit `EPIGRAPH_COMPOUND_BELIEF` mode: in
/// `shadow` the response also carries the claim's atom-level `shadow` view;
/// in `legacy` it is exactly today's response.
pub async fn get_belief_in_mode(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: GetBeliefParams,
    mode: epigraph_engine::belief_view::CompoundBeliefMode,
) -> Result<CallToolResult, McpError> {
    let claim_id = parse_uuid(&params.claim_id)?;
    let frame_id = params.frame_id.as_deref().map(parse_uuid).transpose()?;

    // Optional (frame, perspective) lens. For get_belief the rule is one-sided:
    // frame_id may legitimately appear alone (the existing framed-but-unlensed
    // path); only perspective_id present requires frame_id. Validate + check
    // existence up front so a bad lens fails fast.
    let lens = crate::tools::lens::resolve_lens_get_belief(
        params.frame_id.as_deref(),
        params.perspective_id.as_deref(),
    )?;
    let viewer_lens = crate::tools::lens::wants_viewer_lens(
        params.viewer_lens,
        params.frame_id.as_deref(),
        params.perspective_id.as_deref(),
    )?;
    // Every read of the call (lens existence, the belief, the lensed belief,
    // the shadow view) on ONE connection stamped with the caller's viewer: on
    // the plain pool row security admits public rows only, so a member's own
    // group-private claim, frame and BBAs would read as absent.
    let mut read = server.read_as(viewer, "get_belief").await?;
    if let Some((lens_frame, lens_perspective)) = lens {
        crate::tools::lens::validate_lens_exists(&mut read, viewer, lens_frame, lens_perspective)
            .await?;
    }

    let interval =
        epigraph_engine::belief_query::get_belief_conn(&mut read, viewer, claim_id, frame_id)
            .await
            .map_err(|e| match e {
                epigraph_engine::BeliefQueryError::FrameNotFound(id) => {
                    invalid_params(format!("frame {id} not found"))
                }
                epigraph_engine::BeliefQueryError::ClaimNotFound(id) => {
                    invalid_params(format!("claim {id} not found"))
                }
                epigraph_engine::BeliefQueryError::ParseMasses(msg) => {
                    invalid_params(format!("invalid mass function: {msg}"))
                }
                other => internal_error(other),
            })?;

    // Additive lensed interval, computed under the chosen (frame, perspective).
    // The top-level belief/plausibility/etc above stay the global (unlensed)
    // values. Existence already validated → a compute failure is internal.
    let lensed_belief = match lens {
        Some((lens_frame, lens_perspective)) => {
            let lensed = epigraph_engine::belief_query::get_perspective_belief_conn(
                &mut read,
                viewer,
                claim_id,
                lens_frame,
                lens_perspective,
            )
            .await
            .map_err(|e| match e {
                epigraph_engine::BeliefQueryError::FrameNotFound(id) => {
                    invalid_params(format!("frame {id} not found"))
                }
                epigraph_engine::BeliefQueryError::ClaimNotFound(id) => {
                    invalid_params(format!("claim {id} not found"))
                }
                epigraph_engine::BeliefQueryError::ParseMasses(msg) => {
                    invalid_params(format!("invalid mass function: {msg}"))
                }
                other => internal_error(other),
            })?;
            Some(LensedBelief::from_interval(
                lens_frame,
                lens_perspective,
                &lensed,
            ))
        }
        // The caller's viewer lens (backlog c08ba5fa): folded on the frame
        // the shared cache folds (`frame_id` is refused with it), never
        // stored.
        None if viewer_lens => {
            crate::tools::lens::viewer_lensed_belief(&mut read, viewer, claim_id).await?
        }
        None => None,
    };

    let shadow =
        epigraph_engine::belief_query::shadow_belief_conn(&mut read, viewer, claim_id, mode).await;
    let candidate_state = epigraph_db::CandidateStateRepository::uncommitted_among(
        &mut read,
        viewer,
        &[claim_id],
        &[],
    )
    .await
    .map_err(internal_error)?
    .state_of(claim_id);
    read.commit().await.map_err(internal_error)?;

    let ignorance = interval.plausibility - interval.belief;
    success_json(&BeliefResponse {
        claim_id: claim_id.to_string(),
        candidate_state,
        belief: interval.belief,
        plausibility: interval.plausibility,
        ignorance,
        pignistic_prob: interval.pignistic_prob,
        mass_on_conflict: interval.mass_on_conflict,
        mass_on_missing: interval.mass_on_missing,
        source: interval.source,
        lensed_belief,
        shadow,
    })
}

pub async fn list_frames(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: ListFramesParams,
) -> Result<CallToolResult, McpError> {
    let limit = params.limit.unwrap_or(20).clamp(1, 100);
    let mut read = server.read_as(viewer, "list_frames").await?;
    let frames = FrameRepository::list(&mut *read, viewer, limit, 0)
        .await
        .map_err(internal_error)?;
    read.commit().await.map_err(internal_error)?;

    let entries: Vec<FrameEntry> = frames
        .into_iter()
        .map(|f| FrameEntry {
            frame_id: f.id.to_string(),
            name: f.name,
            description: f.description,
            hypotheses: f.hypotheses,
            version: f.version,
            parent_frame_id: f.parent_frame_id.map(|p| p.to_string()),
            is_refinable: f.is_refinable,
        })
        .collect();

    success_json(&entries)
}

/// MCP `compare_methods`: every combination rule on the claim's BBAs, under
/// an optional perspective lens, from
/// [`epigraph_engine::rule_comparison::compare_rules_conn`] (its REST twin,
/// `GET /api/v1/claims/:id/compare-methods`, calls the same function).
pub async fn compare_methods(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: CompareMethodsParams,
) -> Result<CallToolResult, McpError> {
    use epigraph_engine::rule_comparison::{compare_rules_conn, parse_id};
    let claim_id = parse_id(&params.claim_id).map_err(compare_rules_error)?;
    let frame_id = parse_id(&params.frame_id).map_err(compare_rules_error)?;
    let perspective_id = params
        .perspective_id
        .as_deref()
        .map(parse_id)
        .transpose()
        .map_err(compare_rules_error)?;

    // Every read on ONE connection stamped with the caller's viewer: on the
    // plain pool row security admits public rows only, so a member's own
    // group-private claim, frame, perspective and BBAs would read as absent.
    let mut read = server.read_as(viewer, "compare_methods").await?;
    let comparison = compare_rules_conn(
        &mut read,
        viewer,
        claim_id,
        frame_id,
        perspective_id,
        params.hypothesis_index,
    )
    .await
    .map_err(compare_rules_error)?;
    read.commit().await.map_err(internal_error)?;
    success_json(&comparison)
}

/// A refused comparison, as the tool reports it: a claim the caller cannot
/// read is "not found" exactly as one that does not exist.
fn compare_rules_error(e: epigraph_engine::rule_comparison::CompareRulesError) -> McpError {
    use epigraph_engine::rule_comparison::CompareRulesError;
    match e {
        CompareRulesError::ClaimNotFound(_) | CompareRulesError::Invalid(_) => {
            invalid_params(e.to_string())
        }
        CompareRulesError::Internal(inner) => internal_error(inner),
    }
}

/// MCP `list_claim_bbas`: the claim's stored BBAs on one frame, from
/// [`epigraph_service::claim_bbas::list_claim_bbas_on`] (its REST twin,
/// `GET /api/v1/claims/:id/bbas`, calls the same function).
pub async fn list_claim_bbas(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: ListClaimBbasParams,
) -> Result<CallToolResult, McpError> {
    let mut read = server.read_as(viewer, "list_claim_bbas").await?;
    let page = epigraph_service::claim_bbas::list_claim_bbas_on(&mut read, viewer, &params)
        .await
        .map_err(from_service)?;
    read.commit().await.map_err(internal_error)?;
    let page =
        page.ok_or_else(|| invalid_params(format!("claim {} not found", params.claim_id)))?;
    success_json(&page)
}

pub async fn scoped_belief(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: ScopedBeliefParams,
) -> Result<CallToolResult, McpError> {
    let claim_id = parse_uuid(&params.claim_id)?;
    let scope_id = parse_uuid(&params.scope_id)?;

    let scope_type = match params.scope_type.to_lowercase().as_str() {
        "perspective" => "perspective",
        "community" => "community",
        other => {
            return Err(invalid_params(format!(
                "scope_type must be 'perspective' or 'community', got '{other}'"
            )));
        }
    };

    // Frame function: when a frame is given for a perspective scope, compute the
    // belief live from the claim's labelled BBAs — each discounted by this
    // perspective's source-reliability map — rather than reading the cache. This
    // reflects current evidence no matter how it was ingested.
    let mut read = server.read_as(viewer, "scoped_belief").await?;
    let candidate_state =
        epigraph_db::CandidateStateRepository::uncommitted_state(&mut read, viewer, claim_id)
            .await
            .map_err(internal_error)?;
    if scope_type == "perspective" {
        if let Some(frame_id_str) = params.frame_id.as_deref() {
            let frame_id = parse_uuid(frame_id_str)?;
            let interval = epigraph_engine::belief_query::get_perspective_belief_conn(
                &mut read, viewer, claim_id, frame_id, scope_id,
            )
            .await
            .map_err(|e| match e {
                epigraph_engine::BeliefQueryError::FrameNotFound(id) => {
                    invalid_params(format!("frame {id} not found"))
                }
                // Without this arm the engine's new not-found signal would fall
                // through to `internal_error` and turn a precise diagnostic
                // into a 500.
                epigraph_engine::BeliefQueryError::ClaimNotFound(id) => {
                    invalid_params(format!("claim {id} not found"))
                }
                epigraph_engine::BeliefQueryError::ParseMasses(msg) => {
                    invalid_params(format!("invalid mass function: {msg}"))
                }
                other => internal_error(other),
            })?;
            read.commit().await.map_err(internal_error)?;
            return success_json(&ScopedBeliefResponse {
                claim_id: claim_id.to_string(),
                scope_type: scope_type.to_string(),
                scope_id: scope_id.to_string(),
                belief: interval.belief,
                plausibility: interval.plausibility,
                mass_on_conflict: interval.mass_on_conflict,
                mass_on_missing: interval.mass_on_missing,
                pignistic_prob: Some(interval.pignistic_prob),
                candidate_state,
            });
        }
    }

    let row = ScopedBeliefRepository::get(&mut *read, viewer, claim_id, scope_type, Some(scope_id))
        .await
        .map_err(internal_error)?
        .ok_or_else(|| {
            invalid_params(format!(
                "no scoped belief for claim {claim_id} with {scope_type} {scope_id}"
            ))
        })?;
    read.commit().await.map_err(internal_error)?;

    success_json(&ScopedBeliefResponse {
        claim_id: claim_id.to_string(),
        scope_type: scope_type.to_string(),
        scope_id: scope_id.to_string(),
        belief: row.belief,
        plausibility: row.plausibility,
        mass_on_conflict: row.mass_on_empty,
        mass_on_missing: row.mass_on_missing,
        pignistic_prob: row.pignistic_prob,
        candidate_state,
    })
}

pub async fn get_divergence(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: GetDivergenceParams,
) -> Result<CallToolResult, McpError> {
    let claim_id = parse_uuid(&params.claim_id)?;

    let mut read = server.read_as(viewer, "get_divergence").await?;
    let candidate_state =
        epigraph_db::CandidateStateRepository::uncommitted_state(&mut read, viewer, claim_id)
            .await
            .map_err(internal_error)?;
    let row = DivergenceRepository::get_latest(&mut *read, viewer, claim_id)
        .await
        .map_err(internal_error)?
        .ok_or_else(|| {
            invalid_params(format!(
                "no divergence data for claim {claim_id} (none recorded in the last 7 days; \
                 a claim's first live Beta update records none)"
            ))
        })?;
    read.commit().await.map_err(internal_error)?;

    success_json(&DivergenceResponse {
        claim_id: claim_id.to_string(),
        pignistic_prob: row.pignistic_prob,
        bayesian_posterior: row.bayesian_posterior,
        kl_divergence: row.kl_divergence,
        computed_at: row.computed_at.to_rfc3339(),
        candidate_state,
    })
}

/// Convert a FocalElement to a string key for JSON serialization.
fn focal_to_key(fe: &FocalElement) -> String {
    if fe.is_conflict() {
        return String::new();
    }
    let indices: Vec<String> = fe
        .subset
        .iter()
        .map(std::string::ToString::to_string)
        .collect();
    if fe.complement {
        format!("~{}", indices.join(","))
    } else {
        indices.join(",")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binary_frame() -> FrameOfDiscernment {
        FrameOfDiscernment::new("binary_truth", vec!["true".into(), "false".into()]).expect("frame")
    }

    fn refusal(masses: serde_json::Value) -> String {
        let err = parse_submitted_masses(&binary_frame(), &masses)
            .expect_err(&format!("{masses} must be refused"));
        assert_eq!(err.code, ErrorCode::INVALID_PARAMS, "{masses}");
        err.message.into_owned()
    }

    /// Backlog 86ee2d30: a `locality_tag` outside the vocabulary, or one sent
    /// without `evidence_type`, used to change the belief (or not) with no
    /// signal. Each case names what the fold does with it.
    #[test]
    fn locality_tag_warning_names_what_the_fold_does() {
        // Backlog 14c03c71: `intra_methodological_overlap` is in the
        // vocabulary since migration 228 widened the column; it earns no
        // warning, and the tag list is the vocabulary exactly.
        for tag in [
            "cross",
            "intra",
            "intra_methodological_overlap",
            "intra_self_cite",
            "unknown",
        ] {
            assert_eq!(locality_tag_warning(true, Some(tag)), None, "{tag}");
        }
        assert_eq!(locality_tag_warning(true, None), None);
        assert_eq!(locality_tag_warning(false, None), None);
        assert_eq!(locality_tag_warning(false, Some("unknown")), None);

        let w = locality_tag_warning(true, Some("self-cite")).expect("misspelt intra tag");
        assert!(
            w.contains("\"self-cite\"")
                && w.contains("NO locality discount")
                && w.contains("intra_self_cite"),
            "{w}"
        );
        // The cached belief's check is case-sensitive, a perspective-scoped
        // read's is not: the warning must say both, not just "no discount".
        let w = locality_tag_warning(true, Some("Intra_self_cite")).expect("capitalised");
        assert!(
            w.contains("cached belief")
                && w.contains("NO locality discount")
                && w.contains("perspective-scoped read")
                && w.contains("DOES apply the intra discount"),
            "{w}"
        );
        let w = locality_tag_warning(true, Some("self-cite")).expect("misspelt");
        assert!(!w.contains("perspective-scoped"), "{w}");
        let w = locality_tag_warning(true, Some("intra_other")).expect("unlisted intra tag");
        assert!(w.contains("discount still applies"), "{w}");

        let w = locality_tag_warning(false, Some("intra_self_cite")).expect("dropped tag");
        assert!(w.contains("ignored") && w.contains("evidence_type"), "{w}");
    }

    /// Backlog 01807a57: a stored tag longer than the `varchar(64)` column
    /// (migration 228) is refused as a parameter error naming the limit; 64
    /// characters, or 64 multi-byte characters (more than 64 bytes), pass,
    /// and so does the engine-named 28-character tag 045's column refused.
    #[test]
    fn an_over_long_stored_locality_tag_is_refused_by_characters() {
        assert!(check_stored_locality_tag_len("unknown").is_ok());
        assert!(check_stored_locality_tag_len("intra_methodological_overlap").is_ok());
        assert!(check_stored_locality_tag_len(&"a".repeat(64)).is_ok());
        assert!(check_stored_locality_tag_len(&"\u{e9}".repeat(64)).is_ok());
        let err = check_stored_locality_tag_len(&"a".repeat(65)).expect_err("65 characters");
        assert_eq!(err.code, ErrorCode::INVALID_PARAMS);
        assert!(
            err.message.contains("65 characters") && err.message.contains("64"),
            "{}",
            err.message
        );
    }

    /// Backlog 2fe81d61: on the write path an unparseable focal key became the
    /// empty set (conflict mass) and colliding keys overwrote each other.
    #[test]
    fn submitted_masses_refuse_unparseable_and_colliding_keys() {
        // Hypothesis NAMES instead of indices (what `scripts/e2e/probe-tools.sh`
        // sent): both keys used to collapse onto the conflict element.
        let msg = refusal(serde_json::json!({"true": 0.6, "true,false": 0.4}));
        assert!(msg.contains("true"), "the error must name the key: {msg}");
        assert!(refusal(serde_json::json!({"0, 1": 1.0})).contains("0, 1"));
        assert!(refusal(serde_json::json!({"T": 1.0})).contains("'T'"));

        // "0,1" and "1,0" are the same focal element.
        let msg = refusal(serde_json::json!({"0,1": 0.3, "1,0": 1.0}));
        assert!(msg.contains("same focal element"), "{msg}");

        // The documented key forms stay accepted, conflict and open-world
        // ignorance included.
        for ok in [
            serde_json::json!({"0": 0.6, "0,1": 0.4}),
            serde_json::json!({"0": 0.8, "~": 0.2}),
            serde_json::json!({"~0": 0.5, "0,1": 0.5}),
            serde_json::json!({"": 0.1, "0": 0.9}),
        ] {
            let parsed = parse_submitted_masses(&binary_frame(), &ok)
                .unwrap_or_else(|e| panic!("{ok} must be accepted: {}", e.message));
            assert_eq!(
                parsed.masses().len(),
                ok.as_object().expect("object").len(),
                "{ok}: every key is its own focal element"
            );
        }
    }

    /// Backlog 0b4a135f: the write path stored masses that do not sum to 1,
    /// are negative or above 1, or sit on a focal element outside the frame.
    /// The HTTP twin (`POST /frames/:id/evidence`) refuses all of them through
    /// `MassFunction::new`.
    #[test]
    fn submitted_masses_are_validated_like_the_http_twin() {
        for (masses, needle) in [
            (serde_json::json!({"0": 3.0}), "sum"),
            (serde_json::json!({"0": 0.6}), "sum"),
            (serde_json::json!({"0": 0.6, "0,1": 0.6}), "sum"),
            (serde_json::json!({"0": -0.2, "0,1": 1.2}), "Negative"),
            (serde_json::json!({"7": 1.0}), "outside frame"),
            (serde_json::json!({"~7": 1.0}), "outside frame"),
            (serde_json::json!({}), "sum"),
        ] {
            let msg = refusal(masses.clone());
            assert!(
                msg.starts_with("invalid mass function:") && msg.contains(needle),
                "{masses}: expected a '{needle}' refusal, got: {msg}"
            );
        }

        let ok = parse_submitted_masses(
            &binary_frame(),
            &serde_json::json!({"0": 0.7, "1": 0.1, "0,1": 0.2}),
        )
        .expect("a valid BBA is accepted");
        let total: f64 = ok.masses().values().sum();
        assert!((total - 1.0).abs() < 1e-9);
    }
}
