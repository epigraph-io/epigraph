//! Hierarchical workflow ingest tool.
//!
//! `do_ingest_workflow` walks a `WorkflowExtraction` JSON payload, persists
//! the claim hierarchy (thesis → phases → steps → operation atoms), writes
//! `workflow —executes→ claim` edges for every planned claim, resolves author
//! placeholder edges, and returns a summary. Mirrors `do_ingest_document` in
//! `ingestion.rs`.
//!
//! The persistence body lives in [`epigraph_ingest_executor::execute_workflow_ingest_plan`];
//! this module is now a thin wrapper that builds an ingest plan, invokes the
//! executor, and maps the result into the MCP response shape.

use rmcp::model::*;

use crate::errors::{internal_error, invalid_params, McpError};
use crate::server::EpiGraphMcpFull;
use crate::tools::ds_auto;
use crate::types::{ImproveWorkflowHierarchyParams, IngestWorkflowParams};

use epigraph_ingest::workflow::WorkflowExtraction;

fn success_json(value: &impl serde::Serialize) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(value).map_err(internal_error)?,
    )]))
}

// ── Response type ──────────────────────────────────────────────────────────

#[derive(Debug, serde::Serialize)]
pub struct IngestWorkflowResponse {
    /// The row this ingest wrote or re-ingested. Always a row the caller
    /// reads: a re-ingest of a row it cannot read is refused instead
    /// (backlogs c831df4a, ea93e471).
    pub workflow_id: String,
    pub canonical_name: String,
    pub generation: i32,
    /// The stored plan's step claims: entry `i` is the claim the outcome tools
    /// resolve `step_index` `i` to, because both read
    /// `WorkflowRepository::plan_step_claim_ids`. Entry `i` need not be the
    /// submitted step `i`: a re-ingest lists the EXISTING workflow's steps, and
    /// an older generation's `step_follows` edges order the steps a new one
    /// shares with it. The list can be shorter than the plan. It ends at the
    /// first step whose position cannot be established: one the caller cannot
    /// read, or one after a repeated step or operation text (a repeated claim
    /// keeps one `executes` edge, which leaves a gap in the ordinals).
    /// `get_workflow_plan`'s `chain_order` lists every step the caller can
    /// read. Absent with `matched_existing`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step_claim_ids: Option<Vec<uuid::Uuid>>,
    pub claims_ingested: usize,
    pub claims_skipped_dedup: usize,
    pub executes_edges: usize,
    pub relationships_created: usize,
    /// The links this call wrote that say what a reviewer rejected: the new
    /// link, the rejected one (which stays rejected) and their claims. Absent
    /// when there is none the caller can read.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub restores_rejected_links: Vec<epigraph_db::RestoredLink>,
    pub already_ingested: bool,
    /// Whether THIS call's row insert created the `workflows` row
    /// (`WorkflowIngestExecutionResult::row_created`). Not part of the
    /// answer: it keys the post-commit goal embedding, which is stored only on
    /// a row the call created.
    #[serde(skip)]
    pub row_created: bool,
    /// Whether the workflow row has opted out of embedding
    /// (`workflows.embed_opt_out`, migration 382), read on the ingest's own
    /// transaction after this call recorded its own opt-out: set by this
    /// call's `embed: false`, inherited from a parent generation, or already
    /// stored on the row. Not part of the answer: when `true` the entry point
    /// sends no text to the embedder at all.
    #[serde(skip)]
    pub embed_opt_out: bool,
    /// Where what this call created landed: `group` or `public`, as `tenancy`
    /// spells it. Absent when nothing was created.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub visibility: Option<&'static str>,
    /// The group that owns it, with `visibility`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_group_id: Option<uuid::Uuid>,
    /// Set when no tenancy was declared and the workflow fell back to
    /// private: what happened and why.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub visibility_note: Option<String>,
    /// Present only when the call DECLARED a tenancy: every planned claim the
    /// call did not create whose tenancy differs from the declared one
    /// (`epigraph_ingest_executor::ReusedClaim`). `visibility` and
    /// `owner_group_id` are `null` for a claim the caller cannot read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reused_items: Option<Vec<ReusedItem>>,
    /// `true` when nothing was stored because an existing hierarchical
    /// workflow under ANOTHER canonical_name, in the tenancy this ingest would
    /// use, has a near-identical goal (backlog 1e56802f, the rule
    /// `store_workflow` applies); `workflow_id`, `canonical_name`, `goal` and
    /// `generation` then describe the head of that workflow's lineage. Pass
    /// `force_new: true` to mint anyway.
    pub matched_existing: bool,
    /// The matched workflow's goal, with `matched_existing`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub goal: Option<String>,
    /// The matched workflow's goal similarity (cosine), with `matched_existing`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub similarity: Option<f64>,
    /// What to do instead, with `matched_existing`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

impl IngestWorkflowResponse {
    /// The answer to an ingest that stored nothing because `hit`, an existing
    /// lineage head in the tenancy the ingest would use, has a near-identical
    /// goal (backlog 1e56802f).
    fn matched(hit: epigraph_ingest_executor::WorkflowGoalMatch) -> Self {
        Self {
            workflow_id: hit.id.to_string(),
            hint: Some(hit.hint("ingest_workflow")),
            canonical_name: hit.canonical_name,
            generation: hit.generation,
            step_claim_ids: None,
            claims_ingested: 0,
            claims_skipped_dedup: 0,
            executes_edges: 0,
            relationships_created: 0,
            restores_rejected_links: Vec::new(),
            already_ingested: false,
            row_created: false,
            embed_opt_out: false,
            visibility: None,
            owner_group_id: None,
            visibility_note: None,
            reused_items: None,
            matched_existing: true,
            goal: Some(hit.goal),
            similarity: Some(hit.similarity),
        }
    }
}

/// One entry of [`IngestWorkflowResponse::reused_items`].
#[derive(Debug, serde::Serialize)]
pub struct ReusedItem {
    pub claim_id: uuid::Uuid,
    pub visibility: Option<String>,
    pub owner_group_id: Option<uuid::Uuid>,
}

impl From<epigraph_ingest_executor::ReusedClaim> for ReusedItem {
    fn from(r: epigraph_ingest_executor::ReusedClaim) -> Self {
        Self {
            claim_id: r.claim_id,
            visibility: r.visibility,
            owner_group_id: r.owner_group_id,
        }
    }
}

// ── Pool-only inner ────────────────────────────────────────────────────────

/// The viewer a workflow write made AS `caller` reads through, when it is not
/// `viewer` itself: `None` when `viewer` already names `caller` (over HTTP,
/// where `write_identity` refused a viewer naming another principal), else
/// `caller`'s own viewer, resolved here (on stdio the write identity is this
/// server's own agent whatever viewer a driver passed). Shared by the ingest
/// executor and `store_workflow`'s existing-workflow match, so the one
/// pre-viewer resolve lives in one place.
///
/// # Errors
/// `McpError::internal_error` if the resolve fails.
pub(crate) async fn caller_viewer(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    caller: uuid::Uuid,
    context: &'static str,
) -> Result<Option<epigraph_db::visibility::Viewer>, McpError> {
    if viewer.principal() == Some(caller) {
        return Ok(None);
    }
    epigraph_db::visibility::Viewer::resolve(&server.pool, caller)
        .await
        .map(Some)
        .map_err(|e| {
            crate::errors::internal_error_logged(
                format!("{context}: could not resolve the caller's viewer"),
                e,
            )
        })
}

/// Inner helper: runs the executor and builds the response, but also returns
/// the executor's `inserted` vec so MCP entry points can embed those claims
/// inline. `pub(crate)` so sibling MCP tool modules (e.g.
/// `workflows::store_workflow`) can drive the same embed loop without
/// duplicating the executor wiring.
///
/// The embed goes through `McpEmbedder::embed_and_store`, whose
/// `StorePath::AuthorStamped` arm reads the author off the ROW (here the
/// caller's own agent) rather than taking it from a caller.
///
/// # The plan walk is one stamped transaction
///
/// `epigraph_ingest_executor::execute_workflow_ingest_plan` used to run on
/// `server.pool`, where migration 077's `claims_tenancy` `WITH CHECK` refuses
/// its first claim INSERT on a cleanly-migrated schema — that refusal is why
/// `store_workflow` was entirely unavailable there. The rows are authored by
/// the CALLER (the request's write identity) and owned by a group it writes,
/// so the stamp is the caller's own
/// ([`crate::claim_helper::begin_caller_workflow_tx`]).
///
/// Wrapping the walk in a transaction also makes the failure ATOMIC. Before, a
/// refusal partway through left the `workflows` row, the claims inserted so far
/// and their `executes` edges behind. Now the ingest either lands whole or
/// leaves nothing — and re-running it converges, because every write in the walk
/// is keyed on a deterministic id with an `ON CONFLICT` clause.
///
/// # A declared tenancy (`declared`)
///
/// `Some(('group', g))` makes every row the walk creates private to `g`;
/// `Some(('public', g))`, the explicit request to publish, makes them public,
/// owned by `g` (`epigraph_ingest_executor::execute_workflow_ingest_plan_in_group`).
/// The CALLER's own membership of `g` is required (its human's does not
/// count): checked on `viewer` before any transaction
/// (`require_caller_writes_group`, so a refusal begins nothing), and again
/// LIVE by the executor on the stamped transaction. `None` lands where
/// `epigraph_ingest_executor::owner` decides: a new generation keeps its
/// lineage's visibility; a new workflow lands where the caller's undeclared
/// claims do (its default team, else private with a note).
///
/// # The embed opt-out (`opt_out`, migration 382)
///
/// `true` (an `ingest_workflow` with `embed: false`) records the opt-out on
/// the `workflows` row ([`record_ingest_embed_opt_out`]) on THIS transaction,
/// before it commits, whenever the walk wrote the plan (not on a
/// short-circuited re-ingest, which writes nothing). A row the stamp cannot
/// update refuses the whole ingest, nothing written: a plan committed with its
/// opt-out lost would be embedded by the next `add_step`. The response's
/// `embed_opt_out` is the row's flag after that, so an inherited opt-out is
/// honoured by an entry point that passed `false`.
pub(crate) async fn execute_workflow_ingest_with_inserted(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    extraction: &WorkflowExtraction,
    auth: Option<&epigraph_auth::AuthContext>,
    declared: Option<epigraph_core::TenancyDecl>,
    opt_out: bool,
) -> Result<(IngestWorkflowResponse, Vec<(uuid::Uuid, String)>), McpError> {
    // Supersede SPEC K12a: a `supersedes` relationship is the act's alone.
    epigraph_ingest::common::schema::refuse_lineage_relationships(&extraction.relationships)
        .map_err(invalid_params)?;
    // Ownership spec P4: a `CORROBORATED` relationship is the re-assertion
    // acts' alone.
    epigraph_ingest::common::schema::refuse_corroborated_relationships(&extraction.relationships)
        .map_err(invalid_params)?;
    // A relation the registry enforces between other types cannot join two
    // claims (backlog 0bd0d926).
    epigraph_ingest::common::schema::refuse_wrong_typed_relationships(&extraction.relationships)
        .map_err(invalid_params)?;
    // A relationship path that names no phase, step or operation would be
    // skipped by the plan builder without a word (backlog cb063a98).
    epigraph_ingest::common::paths::refuse_unresolved_relationship_paths(
        &epigraph_ingest::workflow::builder::unresolved_relationship_paths(extraction),
    )
    .map_err(invalid_params)?;
    // Workflow authors are name-derived only: an `agent_id` (a document-ingest
    // field on the shared `AuthorEntry`, backlog 94cc12db) is refused rather
    // than silently ignored.
    epigraph_ingest::common::schema::refuse_author_agent_ids(&extraction.source.authors)
        .map_err(invalid_params)?;
    // H3 (batch H-b): the submitter is recorded by THIS entry point, never
    // taken from the caller's metadata; see `tools::workflow_authority`.
    let caller = server.write_identity(auth, viewer).await?;
    // The rows are written AS `caller`, so every read and check below is made
    // through `caller`'s own viewer. Over HTTP that is `viewer` itself
    // (`write_identity` refused a viewer naming another principal); on stdio
    // the write identity is this server's own agent whatever viewer a driver
    // passed, and its viewer is resolved here.
    let resolved = caller_viewer(server, viewer, caller.agent_id(), "workflow ingest").await?;
    let viewer = resolved.as_ref().unwrap_or(viewer);
    if let Some(group) = declared.and_then(|d| d.owner_group_bind()) {
        epigraph_ingest_executor::require_caller_writes_group(viewer, caller.agent_id(), group)
            .map_err(|e| crate::errors::executor_caller_error("workflow ingest", e))?;
    }
    let mut extraction = extraction.clone();
    crate::tools::workflow_authority::strip_submitter(&mut extraction.source.metadata);
    let extraction = &extraction;
    let plan = epigraph_ingest::workflow::builder::build_ingest_plan(extraction);

    // The server's own key attests every edge the walk and the authorship
    // record write at INSERT, resolved before the caller's transaction.
    let edge_key = server.edge_signing_key().await?;
    let mut tx =
        crate::claim_helper::begin_caller_workflow_tx(server, caller, "workflow_ingest").await?;

    // WHICH EXISTING ROWS THIS INGEST TOUCHES (batch H-b, H3 review): the exact
    // row (a re-ingest, which the executor short-circuits), the head of the
    // lineage `canonical_name` already names (a new generation of it, parent
    // or no parent), and exactly the row the executor links as `parent_id`.
    let anchors = epigraph_db::WorkflowRepository::ingest_anchors(
        &mut tx,
        &extraction.source.canonical_name,
        extraction.source.generation as i32,
        extraction.source.parent_canonical_name.as_deref(),
    )
    .await
    .map_err(internal_error)?;
    // Whether the row looked absent BEFORE the walk: only then are the
    // lineage head and the linked parent checked here. Whether this call
    // CREATED the row is the row insert's own answer (`result.row_created`),
    // because a row another caller is still creating is invisible to this read.
    let expect_create = anchors.existing.is_none();
    // `inherited`: `Some(x)` = the new row inherits submitter `x` (possibly no
    // record); `None` = a brand-new lineage, whose submitter is the caller.
    let mut inherited: Option<Option<uuid::Uuid>> = None;
    let mut admin_write = false;
    // Every anchor's grant, so the arm that admitted the caller over it is
    // recorded with the write (`record_caller_workflow_write`).
    let mut grants: Vec<(uuid::Uuid, crate::tools::workflow_authority::WorkflowGrant)> =
        Vec::with_capacity(2);
    // An anchor the caller cannot read (a lineage head or linked parent in a
    // group it is not in) is refused without naming it (backlog c831df4a).
    let not_found = || {
        invalid_params(format!(
            "workflow_ingest: canonical_name '{}' (generation {}) extends a workflow lineage \
             this caller cannot read. Nothing was written.",
            extraction.source.canonical_name, extraction.source.generation
        ))
    };
    if expect_create {
        let mut checked: Vec<uuid::Uuid> = Vec::with_capacity(2);
        for anchor in [anchors.lineage_head, anchors.linked_parent]
            .into_iter()
            .flatten()
        {
            if checked.contains(&anchor) {
                continue;
            }
            checked.push(anchor);
            let grant = crate::tools::workflow_authority::require_workflow_authority(
                server,
                &mut tx,
                auth,
                caller,
                viewer,
                anchor,
                "workflow_ingest",
                epigraph_db::Control::Writer,
                &not_found,
            )
            .await?;
            admin_write |= grant.is_admin();
            grants.push((anchor, grant));
            // The lineage head is checked first, so a new generation of an
            // existing name inherits ITS submitter; a new name forked from a
            // parent inherits the parent's.
            inherited.get_or_insert(grant.owner);
        }
    }

    // A walk that would write under a row that already exists and shows this
    // caller no plan (a row read before the walk, e.g. one the
    // pre-transaction ingest left behind, or one ANOTHER caller committed
    // while this call's row insert waited on it) stops before writing
    // anything under it (`ExistingWorkflowNeedsAuthority`). That is a write to
    // an existing workflow and needs the same authority as any other:
    // checked here, on the same transaction, and only if the caller is
    // admitted does the walk run again with that row admitted.
    let mut admitted: Option<uuid::Uuid> = None;
    // The audited admin act, for a row of the plan no writer arm admits: a
    // generation the caller's own group owns may link out of a reused claim
    // another team owns. Its own check, never implied by the arm above.
    let admin_act =
        crate::tools::workflow_authority::plan_admin_act(&mut tx, auth, caller, "workflow_ingest")
            .await?;
    let result = loop {
        match epigraph_ingest_executor::execute_workflow_ingest_plan_in_group(
            &mut tx,
            Some(edge_key),
            &plan,
            extraction,
            viewer,
            declared,
            admitted,
            admin_act,
        )
        .await
        {
            Err(
                epigraph_ingest_executor::IngestExecutorError::ExistingWorkflowNeedsAuthority {
                    workflow_id: existing,
                    ..
                },
            ) if admitted.is_none() => {
                if !grants.iter().any(|(anchor, _)| *anchor == existing) {
                    let grant = crate::tools::workflow_authority::require_workflow_authority(
                        server,
                        &mut tx,
                        auth,
                        caller,
                        viewer,
                        existing,
                        "workflow_ingest",
                        epigraph_db::Control::Writer,
                        &not_found,
                    )
                    .await?;
                    admin_write |= grant.is_admin();
                    grants.push((existing, grant));
                }
                admitted = Some(existing);
            }
            other => {
                break other
                    .map_err(|e| crate::errors::executor_caller_error("workflow ingest", e))?
            }
        }
    };
    let creating = result.row_created;
    // AUTHORSHIP (operator rulings, 2026-10-13): the acting agent (the caller
    // over HTTP, this server's pinned agent on stdio) AUTHORED every claim this
    // ingest CREATED (`result.inserted`: thesis, phase, step and operation
    // claims new to the graph); a reused claim keeps its creator's edge.
    let created: Vec<uuid::Uuid> = result.inserted.iter().map(|(id, _)| *id).collect();
    epigraph_ingest_executor::record_caller_authorship(
        &mut tx,
        Some(edge_key),
        caller.agent_id(),
        &created,
        "workflow_ingest",
    )
    .await
    .map_err(|e| {
        crate::errors::internal_error_logged("workflow ingest: could not record authorship", e)
    })?;
    // Recorded only when THIS call created the row: a re-ingest of an existing
    // (possibly pre-H-b, unrecorded) workflow must not make its caller the owner.
    // `submitter` is what the audit trail names too: for a row this call did
    // NOT create it is the row's own recorded submitter (the grant over the
    // admitted row read it), never the caller, so no provenance row reads as
    // if the caller had created it.
    let submitter = if creating {
        inherited.unwrap_or(Some(caller.agent_id()))
    } else {
        admitted
            .and_then(|row| grants.iter().find(|(anchor, _)| *anchor == row))
            .and_then(|(_, grant)| grant.owner)
    };
    if creating {
        if let Some(submitter) = submitter {
            epigraph_db::WorkflowRepository::record_submitter(
                &mut *tx,
                result.workflow_id,
                submitter,
            )
            .await
            .map_err(internal_error)?;
        }
    }
    // The provenance of the authority exercised over each existing anchor
    // through a non-admin authenticated arm: one row per anchor, naming the
    // anchor (the workflow the caller had authority over) and the row created.
    for (anchor, grant) in &grants {
        crate::tools::workflow_authority::record_caller_workflow_write(
            &mut tx,
            auth,
            caller,
            "workflow_ingest",
            *anchor,
            *grant,
            serde_json::json!({
                "created_workflow_id": result.workflow_id,
                "canonical_name": extraction.source.canonical_name,
                "generation": extraction.source.generation,
                "parent_canonical_name": extraction.source.parent_canonical_name,
                "lineage_head_before": anchors.lineage_head,
                "linked_parent": anchors.linked_parent,
                "recorded_submitter": if creating { submitter } else { None },
            }),
        )
        .await?;
    }
    if admin_write {
        crate::tools::workflow_authority::audit_admin_workflow_write(
            &mut tx,
            auth,
            caller,
            "workflow_ingest",
            result.workflow_id,
            submitter,
            serde_json::json!({
                "canonical_name": extraction.source.canonical_name,
                "generation": extraction.source.generation,
                "parent_canonical_name": extraction.source.parent_canonical_name,
                "lineage_head_before": anchors.lineage_head,
                "linked_parent": anchors.linked_parent,
                "claims_ingested": result.claims_ingested,
            }),
        )
        .await?;
    }
    // A re-ingest reports the EXISTING row, read on the caller's own stamp
    // and through its viewer. A row the caller may not read is not reported
    // at all (backlog ea93e471): the ingest is REFUSED, before the commit, with
    // the refusal the executor gives a lineage with generations the caller
    // cannot read (migration 202's `LineageOutsideView`), which is what a
    // caller gets for this name wherever row security hides the row. Leaving
    // only the id out (backlog c831df4a) still answered `already_ingested`
    // with a re-ingest's counts, which a fresh name never does: an existence
    // oracle for a hidden workflow.
    if result.already_ingested
        && epigraph_db::WorkflowRepository::tenancy_as_viewer(&mut tx, viewer, result.workflow_id)
            .await
            .map_err(|e| {
                crate::errors::internal_error_logged(
                    "workflow ingest: could not read the workflow as the caller",
                    e,
                )
            })?
            .is_none()
    {
        return Err(crate::errors::executor_caller_error(
            "workflow ingest",
            epigraph_ingest_executor::IngestExecutorError::LineageOutsideView {
                canonical_name: extraction.source.canonical_name.clone(),
            },
        ));
    }
    let embed_opt_out = record_ingest_embed_opt_out(&mut tx, &result, opt_out).await?;
    let step_claim_ids = plan_step_claim_ids(&mut tx, viewer, result.workflow_id).await?;
    tx.commit().await.map_err(|e| {
        crate::errors::internal_error_logged("workflow ingest: could not commit", e)
    })?;

    // The DS wiring runs in its OWN caller-stamped transaction, after the
    // ingest commit. `claim_frames` / `mass_functions` / the cached-belief
    // `UPDATE claims` are all owned by the same group as the claims they hang
    // off, so this needs the same stamp the plan walk needed, and on the
    // unstamped pool it was refused on BOTH configurations (`claim_frames`
    // carries no orphan `*_privacy` policy).
    //
    // A SECOND transaction rather than the ingest's own, because this half is
    // best-effort: a DS failure must not roll back a workflow that landed. Inside
    // it the per-entry work is SAVEPOINT-wrapped by `auto_wire_ds_batch` and
    // `auto_wire_edge_if_epistemic`, so one bad entry does not abort the rest.
    // A short-circuited re-ingest created nothing to wire, and begins nothing.
    let ds_tx = if result.already_ingested {
        None
    } else {
        Some(
            crate::claim_helper::begin_caller_workflow_tx(server, caller, "workflow_ingest_ds")
                .await,
        )
    };
    match ds_tx {
        None => {}
        Some(Ok(mut ds_tx)) => {
            wire_ds_after_ingest(&mut ds_tx, viewer, &plan, &result).await;
            if let Err(e) = ds_tx.commit().await {
                tracing::warn!(
                    workflow_id = %result.workflow_id,
                    "workflow ds wiring could not commit: {e}. The ingest is stored; its claims \
                     carry no BBA until a recompute reaches them"
                );
            }
        }
        Some(Err(e)) => tracing::warn!(
            workflow_id = %result.workflow_id,
            "workflow ds wiring skipped: {}. The ingest is stored and intact",
            e.message
        ),
    }

    // Every claim the walk left current without a vector: the ones it created
    // and the ones it revived from a workflow deprecation (backlog 1767f2ae).
    let inserted = result.claims_to_embed();
    let (visibility, owner_group_id) = result.landed().unzip();
    let response = IngestWorkflowResponse {
        workflow_id: result.workflow_id.to_string(),
        canonical_name: result.canonical_name,
        generation: result.generation,
        step_claim_ids: Some(step_claim_ids),
        claims_ingested: result.claims_ingested,
        claims_skipped_dedup: result.claims_skipped_dedup,
        executes_edges: result.executes_edges_created,
        relationships_created: result.relationship_edges_created,
        restores_rejected_links: result.restored_links.clone(),
        already_ingested: result.already_ingested,
        row_created: result.row_created,
        embed_opt_out,
        visibility,
        owner_group_id,
        visibility_note: result.visibility_note,
        reused_items: declared.map(|_| {
            result
                .reused_items
                .into_iter()
                .map(ReusedItem::from)
                .collect()
        }),
        matched_existing: false,
        goal: None,
        similarity: None,
        hint: None,
    };
    Ok((response, inserted))
}

/// [`IngestWorkflowResponse::step_claim_ids`], read on the ingest's own
/// transaction so that a new plan's uncommitted rows are in it.
async fn plan_step_claim_ids(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    workflow_id: uuid::Uuid,
) -> Result<Vec<uuid::Uuid>, McpError> {
    epigraph_db::WorkflowRepository::plan_step_claim_ids(conn, viewer, workflow_id)
        .await
        .map_err(|e| {
            crate::errors::internal_error_logged("workflow ingest: could not read the steps", e)
        })
}

/// Record a workflow ingest's embed opt-out (migration 382, backlog 58b5433e)
/// on the ingest's own transaction, and answer whether the row has opted out.
///
/// `requested` (`embed: false`) sets `workflows.embed_opt_out` when the walk
/// wrote the plan (`!already_ingested`): the row this call created, or the
/// existing row it was admitted to fill. A set that matches no row (the stamp
/// may not update it: 237's owner-scoped `workflows_update_owner`) is refused
/// INVALID_REQUEST before the commit, so nothing is written, rather than a
/// plan landing with its opt-out lost. The answer is then the row's own flag,
/// read on the same transaction, so an opt-out inherited from a parent
/// generation (`WorkflowRepository::insert_root`) or already stored counts
/// too.
async fn record_ingest_embed_opt_out(
    conn: &mut sqlx::PgConnection,
    result: &epigraph_ingest_executor::WorkflowIngestExecutionResult,
    requested: bool,
) -> Result<bool, McpError> {
    if requested && !result.already_ingested {
        let set =
            epigraph_db::WorkflowRepository::set_embed_opt_out(&mut *conn, result.workflow_id)
                .await
                .map_err(|e| {
                    crate::errors::internal_error_logged(
                        "workflow ingest: could not record the embed opt-out",
                        e,
                    )
                })?;
        if set != 1 {
            return Err(crate::errors::denied(
                "workflow ingest: embed:false could not be recorded on the workflow row (this \
                 caller does not write the row's owner group). Nothing was written.",
            ));
        }
    }
    epigraph_db::WorkflowRepository::embed_opt_out_any(&mut *conn, &[result.workflow_id])
        .await
        .map_err(|e| {
            crate::errors::internal_error_logged(
                "workflow ingest: could not read the embed opt-out",
                e,
            )
        })
}

/// Post-commit DS wiring for a completed workflow ingest: an edge-factor BBA for
/// every newly-inserted epistemic plan edge, plus a per-claim BBA for every
/// newly-inserted level-3 operation atom.
///
/// # Post-commit and best-effort, deliberately outside the ingest transaction
///
/// The ingest is committed by the time this runs, and every failure below is
/// warned rather than returned. Pulling it inside the stamped transaction would
/// make a DS failure roll the whole ingest back — turning a WARN into a total
/// `store_workflow` outage, which is the fail-closed-regression-as-data-loss
/// shape `claim_helper::emit_verb_edge_best_effort`'s doc says this programme is
/// trying not to create.
///
/// Factored out of [`execute_workflow_ingest_with_inserted`] when that function
/// took the server instead of a pool: `do_ingest_workflow_via_pool` is the
/// `#[sqlx::test]` fixture and it must keep firing the same wiring, or a test
/// asserting on `mass_functions` measures the refactor instead of the tool.
/// MEASURED — the first revision of this change did lose it, and
/// `ingest_workflow_tags_atom_bbas_with_normalized_evidence_type` failed with
/// "expected exactly 2 operation-atom BBAs tagged 'empirical', found 0".
async fn wire_ds_after_ingest(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    plan: &epigraph_ingest::common::plan::IngestPlan,
    result: &epigraph_ingest_executor::WorkflowIngestExecutionResult,
) {
    // Auto-wire DS factors for newly-inserted epistemic edges. The executor
    // returns the edges so the caller can fire this without pulling
    // `epigraph-engine` into the executor's dep graph (matches the embedding
    // pattern documented in CLAUDE.md "Embedding policy").
    let Some(agent_id) = result.author_id else {
        return;
    };
    for e in &result.inserted_edges {
        ds_auto::auto_wire_edge_if_epistemic(
            &mut *conn,
            viewer,
            true, // executor only emits an InsertedPlanEdge when was_created=true
            e.edge_id,
            e.source_id,
            &e.source_type,
            e.target_id,
            &e.target_type,
            &e.relationship,
            agent_id,
        )
        .await;
    }

    // Per-claim CDST batch wire (operation atoms only) — parity with
    // `do_ingest_document`, which wires a per-atom BBA carrying the
    // normalised `evidence_type` so the tag reaches `mass_functions` and
    // participates in `effective_source_strength` / the per-perspective
    // frame function. The workflow hierarchy edges (decomposes / *_follows /
    // executes / asserts) all map to `RestrictionKind::Neutral`, so edge
    // auto-wire writes no BBA — without this loop the operation atoms would
    // have no BBA at all. Only newly-inserted level-3 atoms get an entry:
    // thesis/phase/step claims are structural (matching the document path,
    // where only level-3 atoms are wired). `weight` mirrors the document
    // default for an untagged-methodology claim (`Methodology::Extraction`).
    let inserted_ids: std::collections::HashSet<uuid::Uuid> =
        result.inserted.iter().map(|(id, _)| *id).collect();
    let ds_entries: Vec<ds_auto::BatchDsEntry> = plan
        .claims
        .iter()
        .filter(|c| c.level == 3 && inserted_ids.contains(&c.id))
        .map(|c| {
            // Same rule as the document path: the methodology weight applies
            // once (backlog 331f7e57). Workflow steps carry no axis
            // declaration; the builder always plans `axis: None`, so this is
            // the binary frame (#222).
            ds_auto::BatchDsEntry::ingest_atom(
                c.id,
                c.confidence,
                epigraph_core::Methodology::Extraction.weight_modifier(),
                c.evidence_type.clone(),
                c.axis.clone(),
            )
        })
        .collect();
    if !ds_entries.is_empty() {
        if let Err(e) = ds_auto::auto_wire_ds_batch(&mut *conn, viewer, &ds_entries, agent_id).await
        {
            tracing::warn!("workflow ds auto-wire batch failed: {e}");
        }
    }
}

/// Pool-only ingest logic, for test fixtures that hold a `sqlx::test`-managed
/// pool and no server.
///
/// **This is the UNSTAMPED path and it is deliberately not the production one.**
/// `#[sqlx::test]` connects as `epigraph` — superuser, `BYPASSRLS`, owner of
/// every protected table — so the tenancy stamp is inert there and an extra
/// connection is all a stamp would buy. Production goes through
/// [`execute_workflow_ingest_with_inserted`], which takes the server so it can
/// reach the `ScopedPool`. A caller that reaches for this function with a real
/// least-privilege pool gets the refusal the conversion exists to remove, which
/// is the correct outcome: it means the call site needs a server, not a pool.
///
/// Thin wrapper over [`epigraph_ingest_executor::execute_workflow_ingest_plan`];
/// see that function for the canonical persistence semantics. Does NOT embed
/// — embedding happens in the MCP entry point [`do_ingest_workflow`], which
/// has access to `server.embedder`.
///
/// **The walk runs in ONE transaction, as production's does.** Unstamped is a
/// deliberate difference from production; autocommit was not. On a bare pooled
/// checkout every statement got its own `NOW()`, so the fixture's plan got
/// strictly increasing `created_at` values that production's never has — and a
/// reader ordering a workflow's steps by `created_at` passed every test built on
/// this fixture while it returned steps in UUID order on the server. A fixture
/// that differs from production on the very property under test cannot see it.
///
/// Test builds only: the crate's own tests, and its integration tests through
/// the `test-support` feature.
#[cfg(any(test, feature = "test-support"))]
pub async fn do_ingest_workflow_via_pool(
    pool: &sqlx::PgPool,
    viewer: &epigraph_db::visibility::Viewer,
    extraction: &WorkflowExtraction,
) -> Result<IngestWorkflowResponse, McpError> {
    let plan = epigraph_ingest::workflow::builder::build_ingest_plan(extraction);
    let (result, step_claim_ids) = {
        // Named `unstamped_tx`, not `tx`: `residual_unstamped_writes.rs`'s
        // executor-call register counts calls spelled `&mut tx` as STAMPED, and
        // this one is not.
        let mut unstamped_tx = pool.begin().await.map_err(|e| {
            crate::errors::internal_error_logged("workflow ingest: could not begin", e)
        })?;
        // No server, so no key: this fixture path writes unsigned edges.
        let result = epigraph_ingest_executor::execute_workflow_ingest_plan(
            &mut unstamped_tx,
            None,
            &plan,
            extraction,
        )
        .await
        .map_err(|e| crate::errors::executor_caller_error("workflow ingest", e))?;
        let step_claim_ids =
            plan_step_claim_ids(&mut unstamped_tx, viewer, result.workflow_id).await?;
        unstamped_tx.commit().await.map_err(|e| {
            crate::errors::internal_error_logged("workflow ingest: could not commit", e)
        })?;
        (result, step_claim_ids)
    };
    {
        let mut ds_conn = pool.acquire().await.map_err(|e| {
            crate::errors::internal_error_logged("workflow ingest: could not acquire", e)
        })?;
        wire_ds_after_ingest(&mut ds_conn, viewer, &plan, &result).await;
    }
    Ok(IngestWorkflowResponse {
        workflow_id: result.workflow_id.to_string(),
        canonical_name: result.canonical_name.clone(),
        generation: result.generation,
        step_claim_ids: Some(step_claim_ids),
        claims_ingested: result.claims_ingested,
        claims_skipped_dedup: result.claims_skipped_dedup,
        executes_edges: result.executes_edges_created,
        relationships_created: result.relationship_edges_created,
        restores_rejected_links: result.restored_links.clone(),
        already_ingested: result.already_ingested,
        row_created: result.row_created,
        // The unstamped fixture records no opt-out and embeds nothing.
        embed_opt_out: false,
        visibility: None,
        owner_group_id: None,
        visibility_note: None,
        reused_items: None,
        matched_existing: false,
        goal: None,
        similarity: None,
        hint: None,
    })
}

// ── MCP entry point ────────────────────────────────────────────────────────

/// Store `pgvec` as `claim_id`'s embedding, for a claim a workflow ingest just
/// created. Best-effort: `false` (with a WARN) when nothing was stored.
///
/// `author` is the agent that authored the claim, which a workflow write
/// knows (the caller's own agent, [`embed_created_workflow_claims`]).
/// `Some` stores on a transaction stamped from that agent
/// (`claim_helper::store_embedding_author_stamped`), which is the only way to
/// store on a GROUP-PRIVATE claim: the embedder's own path
/// (`McpEmbedder::store_vector`) resolves the author by reading the claim as
/// PUBLIC, which a group-private claim is not, so it stores nothing there.
/// `None` keeps that path, for a public claim of unknown author.
pub async fn store_ingest_embedding(
    server: &EpiGraphMcpFull,
    author: Option<uuid::Uuid>,
    claim_id: uuid::Uuid,
    pgvec: &str,
) -> bool {
    let stored = match author {
        Some(author) => {
            crate::claim_helper::store_embedding_author_stamped(
                server.scoped.as_ref(),
                &server.pool,
                author,
                claim_id,
                pgvec,
                "workflow_ingest",
            )
            .await
        }
        None => server.embedder.store_vector(claim_id, pgvec).await,
    };
    match stored {
        Ok(true) => true,
        Ok(false) => {
            tracing::warn!(
                claim_id = %claim_id,
                "workflow ingest embedding stored nothing (claim missing, sealed, superseded, or \
                 not writable by its author's viewer)"
            );
            false
        }
        Err(e) => {
            tracing::warn!(claim_id = %claim_id, "workflow ingest embedding store failed: {e}");
            false
        }
    }
}

/// Store a workflow's goal embedding on a transaction stamped from the
/// CALLER, the identity that wrote the row (workflow writes are made as the
/// caller, into a group it writes). Since migration 183 a `workflows` row
/// carries its plan's tenancy, so the plain pool cannot see (and so cannot
/// update) a row declared into a group, and a row the caller does not write
/// is left alone by row security. A server with no
/// [`ScopedPool`](epigraph_db::ScopedPool) stores nothing: the stamped
/// transaction refuses to open and the refusal is logged (backlog 4cbd4192;
/// it used to fall back to the raw pool). Best-effort: a failure is logged and
/// the row stays findable by text.
pub(crate) async fn store_workflow_goal_embedding(
    server: &EpiGraphMcpFull,
    caller: crate::write_identity::WriteIdentity,
    workflow_id: uuid::Uuid,
    embedding: &[f32],
) {
    let mut tx = match crate::claim_helper::begin_caller_workflow_tx(
        server,
        caller,
        "workflow_goal_embedding",
    )
    .await
    {
        Ok(tx) => tx,
        Err(e) => {
            tracing::warn!(workflow_id = %workflow_id, error = %e.message, "goal embedding not stored: could not begin a caller-stamped transaction");
            return;
        }
    };
    let stored =
        match epigraph_db::WorkflowRepository::set_goal_embedding(&mut *tx, workflow_id, embedding)
            .await
        {
            Ok(n) => tx.commit().await.map(|()| n).map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        };
    match stored {
        Ok(1) => {}
        Ok(n) => {
            tracing::warn!(workflow_id = %workflow_id, rows = n, "goal embedding matched no readable workflow row");
        }
        Err(e) => {
            tracing::warn!(workflow_id = %workflow_id, error = %e, "set_goal_embedding failed")
        }
    }
}

/// The `workflows` row whose goal embedding an ingest entry point may store:
/// only the row this call's insert CREATED (`row_created`), never one that
/// already existed (a re-ingest, or a row the walk was admitted under, whose
/// stored goal is not the request's). A re-ingest of an existing
/// `(canonical_name, generation)` used to embed the REQUEST's goal and store
/// it on the existing row, so any caller that could read a public workflow
/// could re-rank it in every caller's `find_workflow_hierarchical` without
/// writing its group or passing the lineage authority gate; a caller racing
/// another's creation of the row did the same.
pub(crate) fn goal_embedding_target(response: &IngestWorkflowResponse) -> Option<uuid::Uuid> {
    if !response.row_created {
        return None;
    }
    uuid::Uuid::parse_str(&response.workflow_id).ok()
}

/// Embed every claim a workflow write CREATED, best-effort, storing through
/// the caller (`store_ingest_embedding` with its agent), which authored them.
/// The embedder's own store path resolves a claim's author by reading it as
/// PUBLIC, which a group-private claim is not; and every undeclared workflow
/// write is private to its owner group, so that path would store nothing.
///
/// Returns how many vectors it stored (`add_step` and `evolve_step` report
/// `embedded` from it).
pub(crate) async fn embed_created_workflow_claims(
    server: &EpiGraphMcpFull,
    caller: crate::write_identity::WriteIdentity,
    inserted: &[(uuid::Uuid, String)],
) -> usize {
    let mut stored = 0;
    for (claim_id, content) in inserted {
        match server.embedder.generate(content).await {
            Ok(v) => {
                let pgvec = epigraph_db::pgvector_literal(&v);
                if store_ingest_embedding(server, Some(caller.agent_id()), *claim_id, &pgvec).await
                {
                    stored += 1;
                }
            }
            Err(e) => tracing::warn!("embedding failed (claim still stored): {e}"),
        }
    }
    stored
}

/// The existing lineage an `ingest_workflow` that would start a NEW lineage
/// should land on instead (backlog 1e56802f), and the goal vector computed to
/// decide it (reused as the new row's goal embedding when nothing matched).
///
/// `store_workflow` has matched a reworded goal onto the existing lineage since
/// backlog 5e54282f, but `ingest_workflow` minted a generation-0 lineage for
/// every new canonical_name, so a recurring job that ingests under a reworded
/// name forked a fresh lineage on every rewording. The rule is the store's,
/// [`epigraph_ingest_executor::matching_workflow_conn`] through
/// `workflows::matching_workflow`, with the same `force_new` escape.
///
/// Nothing is matched, and NO goal text reaches the embedder, when:
/// * `force_new` is set;
/// * `embed` is false (`embed: false` sends no text to the embedder at all);
/// * the extraction names a `parent_canonical_name` (an explicit lineage);
/// * `canonical_name` already names a workflow, readable or not
///   ([`epigraph_ingest_executor::lineage_name_taken_conn`]): a re-ingest or a
///   new generation is the ingest's own business, and a row that has opted out
///   of embedding (migration 382) must get no embedder call from a re-ingest
///   that passed no `embed: false`.
///
/// The request is first refused exactly as the ingest itself would refuse its
/// PAYLOAD, with the same errors: a `supersedes` relationship, an author
/// `agent_id` and a declared group the caller does not write before anything
/// is read, then blank claim content or a content-less plan
/// ([`epigraph_ingest_executor::refuse_malformed_workflow_plan`]) once the
/// name is known to be free and before the goal is embedded. So a payload the
/// ingest refuses is never answered with a match. A refusal that is not the
/// payload's (the server's own edge-signing key) is left to the ingest. A
/// failed name read or embedding matches nothing, and the ingest goes on as it
/// would without matching.
async fn ingest_goal_match(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    extraction: &WorkflowExtraction,
    auth: Option<&epigraph_auth::AuthContext>,
    declared: Option<epigraph_core::TenancyDecl>,
    embed: bool,
    force_new: bool,
) -> Result<
    (
        Option<epigraph_ingest_executor::WorkflowGoalMatch>,
        Option<Vec<f32>>,
    ),
    McpError,
> {
    if force_new || !embed || extraction.source.parent_canonical_name.is_some() {
        return Ok((None, None));
    }
    epigraph_ingest::common::schema::refuse_lineage_relationships(&extraction.relationships)
        .map_err(invalid_params)?;
    // Ownership spec P4: a `CORROBORATED` relationship is the re-assertion
    // acts' alone.
    epigraph_ingest::common::schema::refuse_corroborated_relationships(&extraction.relationships)
        .map_err(invalid_params)?;
    // A relation the registry enforces between other types cannot join two
    // claims (backlog 0bd0d926).
    epigraph_ingest::common::schema::refuse_wrong_typed_relationships(&extraction.relationships)
        .map_err(invalid_params)?;
    epigraph_ingest::common::schema::refuse_author_agent_ids(&extraction.source.authors)
        .map_err(invalid_params)?;
    let caller = server.write_identity(auth, viewer).await?;
    let resolved = caller_viewer(server, viewer, caller.agent_id(), "workflow ingest").await?;
    let caller_view = resolved.as_ref().unwrap_or(viewer);
    if let Some(group) = declared.and_then(|d| d.owner_group_bind()) {
        epigraph_ingest_executor::require_caller_writes_group(
            caller_view,
            caller.agent_id(),
            group,
        )
        .map_err(|e| crate::errors::executor_caller_error("workflow ingest", e))?;
    }

    let canonical_name = &extraction.source.canonical_name;
    let mut tx =
        crate::claim_helper::begin_caller_workflow_tx(server, caller, "workflow_ingest").await?;
    let taken = epigraph_ingest_executor::lineage_name_taken_conn(&mut tx, canonical_name).await;
    // Read-only: roll back whatever the read left, before branching on it.
    if let Err(e) = tx.rollback().await {
        tracing::warn!(error = %e, "workflow ingest: could not end the name read");
    }
    match taken {
        Ok(false) => {}
        Ok(true) => return Ok((None, None)),
        Err(e) => {
            tracing::warn!(error = %e, "workflow ingest: name read failed; not matching");
            return Ok((None, None));
        }
    }
    // The walk's own payload pre-flight, before the goal is embedded, with
    // the walk's error. For a new name with no parent none of the walk's
    // earlier refusals (a hidden name or parent, an inherited group) applies,
    // so the request is refused exactly as the walk would refuse it.
    epigraph_ingest_executor::refuse_malformed_workflow_plan(
        &epigraph_ingest::workflow::builder::build_ingest_plan(extraction),
        extraction,
    )
    .map_err(|e| crate::errors::executor_caller_error("workflow ingest", e))?;

    let qvec = match server.embedder.generate(&extraction.source.goal).await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = ?e, "workflow ingest goal embedding failed; not matching");
            return Ok((None, None));
        }
    };
    let hit = crate::tools::workflows::matching_workflow(
        server,
        viewer,
        auth,
        declared,
        epigraph_ingest_executor::WorkflowGoalQuery {
            canonical_name,
            goal: &extraction.source.goal,
            qvec: &qvec,
        },
        "workflow_ingest",
    )
    .await?;
    Ok((hit, Some(qvec)))
}

/// MCP tool: ingest a `WorkflowExtraction` JSON.
///
/// `tenancy`: see [`execute_workflow_ingest_with_inserted`]'s declared group.
/// `embed = false` skips every embedding call (the claims and the goal), so no
/// text reaches the embedding provider (OD-6), and records the opt-out on the
/// workflow row (migration 382) so `add_step` and `evolve_step` honour it. A
/// row that has opted out (inherited from its parent generation, or stored
/// earlier) is not embedded either, whatever `embed` says.
///
/// An ingest that would start a new lineage with a goal near-identical to an
/// existing lineage's in the tenancy it would use stores nothing and answers
/// with that lineage's head, `matched_existing: true`, unless `force_new`
/// ([`ingest_goal_match`], backlog 1e56802f).
pub async fn do_ingest_workflow(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    extraction: &WorkflowExtraction,
    auth: Option<&epigraph_auth::AuthContext>,
    tenancy: Option<epigraph_ingest::workflow::WorkflowTenancy>,
    embed: bool,
    force_new: bool,
) -> Result<CallToolResult, McpError> {
    let declared = tenancy.map(|t| t.decl());
    let (hit, goal_vec) =
        ingest_goal_match(server, viewer, extraction, auth, declared, embed, force_new).await?;
    if let Some(hit) = hit {
        return success_json(&IngestWorkflowResponse::matched(hit));
    }
    let (response, inserted) =
        execute_workflow_ingest_with_inserted(server, viewer, extraction, auth, declared, !embed)
            .await?;
    let caller = server.write_identity(auth, viewer).await?;

    if !embed || response.embed_opt_out {
        return success_json(&response);
    }

    // Embed inline, best-effort. Satisfies the is_current=true → has-embedding
    // invariant (CLAUDE.md "Embedding policy"). Failures warn and continue —
    // embedding is recoverable via backfill; the workflow ingest is not.
    embed_created_workflow_claims(server, caller, &inserted).await;

    // Also embed the workflows-table goal for semantic find_workflow_hierarchical.
    // Best-effort: workflow is still findable via ILIKE fallback if this errors.
    // Only for a row this call WROTE ([`goal_embedding_target`]). The vector
    // the match computed is reused when there is one.
    if let Some(wf_id) = goal_embedding_target(&response) {
        let qvec = match goal_vec {
            Some(v) => Ok(v),
            None => server.embedder.generate(&extraction.source.goal).await,
        };
        match qvec {
            Ok(qvec) => {
                store_workflow_goal_embedding(server, caller, wf_id, &qvec).await;
            }
            Err(e) => {
                tracing::warn!(workflow_id=%wf_id, error=?e, "goal embedding generation failed");
            }
        }
    }

    success_json(&response)
}

/// Param-driven MCP tool entry point. Thin wrapper over `do_ingest_workflow`.
pub async fn ingest_workflow(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: IngestWorkflowParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    do_ingest_workflow(
        server,
        viewer,
        &params.extraction,
        auth,
        params.tenancy,
        params.embed.unwrap_or(true),
        params.force_new.unwrap_or(false),
    )
    .await
}

// ── improve_workflow_hierarchy ─────────────────────────────────────────────
//
// Creates a generation-incremented variant of an existing hierarchical
// workflow lineage. Idempotent on `(canonical_name, generation)` via the
// underlying executor's gate: a fully-formed variant at the resolved
// generation is detected and reported as `already_ingested`. Note that the
// resolved generation is always `max(generation) + 1` for the canonical
// lineage, so back-to-back calls each produce a fresh generation rather
// than no-oping the second call.
//
// We do NOT add the `'workflow'` label to the thesis claim. That label is
// reserved for FLAT workflow claims (the `store_workflow` / `improve_workflow`
// lineage). Hierarchical workflows live in the `workflows` table and use
// `kind: workflow_thesis` on the root claim, matching `do_ingest_workflow`'s
// behavior.

#[derive(Debug, serde::Serialize)]
pub struct ImproveWorkflowHierarchyResponse {
    pub parent_canonical_name: String,
    pub parent_generation: i32,
    pub new_generation: i32,
    /// As [`IngestWorkflowResponse::workflow_id`].
    pub workflow_id: String,
    pub claims_ingested: usize,
    /// As [`IngestWorkflowResponse::restores_rejected_links`].
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub restores_rejected_links: Vec<epigraph_db::RestoredLink>,
    pub already_ingested: bool,
    /// Where the new generation landed: `group` or `public`, its lineage's
    /// visibility.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub visibility: Option<&'static str>,
    /// The group that owns it, with `visibility`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_group_id: Option<uuid::Uuid>,
    /// As [`IngestWorkflowResponse::row_created`]; not part of the answer.
    #[serde(skip)]
    pub row_created: bool,
    /// As [`IngestWorkflowResponse::embed_opt_out`]: the new generation
    /// inherited its parent's opt-out (migration 382). Not part of the answer.
    #[serde(skip)]
    pub embed_opt_out: bool,
}

/// The highest generation of `canonical_name` the CALLER can see, read on its
/// own stamp: the identity whose plan walk the new generation goes through.
/// Since migration 183 a `workflows` row carries its plan's tenancy, so the
/// plain pool would see public generations only and number a new generation at
/// or below a group-private head. A generation hidden from the caller makes the
/// walk's hidden-rows guard (migration 202) refuse it, with nothing written.
/// A server with no [`ScopedPool`](epigraph_db::ScopedPool) is refused by
/// [`EpiGraphMcpFull::read_as`] with nothing read (backlog 4cbd4192): it used
/// to fall back to the raw pool, which on the application role sees public
/// generations only.
async fn lineage_max_generation(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    canonical_name: &str,
) -> Result<Option<i32>, McpError> {
    // Read as the CALLER: the generation it extends is one it can see. A
    // generation it cannot see makes the new one collide with it, which the
    // executor refuses (`WorkflowOutsideView`) with nothing written. It used to
    // be read on the system agent's stamp, whose resolution could provision
    // that agent's group (a write).
    let mut tx = server.read_as(viewer, "improve_workflow_hierarchy").await?;
    let max =
        epigraph_db::WorkflowRepository::max_generation_by_canonical(&mut *tx, canonical_name)
            .await
            .map_err(internal_error)?;
    tx.commit().await.map_err(internal_error)?;
    Ok(max)
}

/// Inner helper: resolves the variant's identity and ingests it, and returns
/// the executor's `inserted` vec so MCP entry points can embed.
/// Called by `improve_workflow_hierarchy` (this module) — kept private since
/// no other module needs the inserted vec for this path.
async fn improve_workflow_hierarchy_with_inserted(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    parent_canonical_name: &str,
    mut extraction: WorkflowExtraction,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<(ImproveWorkflowHierarchyResponse, Vec<(uuid::Uuid, String)>), McpError> {
    let parent_max = lineage_max_generation(server, viewer, parent_canonical_name)
        .await?
        .ok_or_else(|| {
            invalid_params(format!(
                "no workflow with canonical_name={parent_canonical_name}"
            ))
        })?;

    let new_generation = parent_max + 1;

    extraction.source.canonical_name = parent_canonical_name.to_string();
    extraction.source.generation = u32::try_from(new_generation).map_err(|e| {
        crate::errors::internal_error_logged("new_generation does not fit in u32", e)
    })?;
    extraction.source.parent_canonical_name = Some(parent_canonical_name.to_string());

    let (response, inserted) =
        execute_workflow_ingest_with_inserted(server, viewer, &extraction, auth, None, false)
            .await?;

    let improve_response = ImproveWorkflowHierarchyResponse {
        parent_canonical_name: parent_canonical_name.to_string(),
        parent_generation: parent_max,
        new_generation,
        workflow_id: response.workflow_id,
        claims_ingested: response.claims_ingested,
        restores_rejected_links: response.restores_rejected_links,
        already_ingested: response.already_ingested,
        visibility: response.visibility,
        owner_group_id: response.owner_group_id,
        row_created: response.row_created,
        embed_opt_out: response.embed_opt_out,
    };
    Ok((improve_response, inserted))
}

/// Pool-only logic for `improve_workflow_hierarchy`. Resolves the max
/// generation for `parent_canonical_name`, overwrites the caller-supplied
/// extraction source fields with the resolved variant identity, then calls
/// the shared inner helper to perform the actual hierarchical ingest.
///
/// Caller-supplied values for `extraction.source.canonical_name`,
/// `extraction.source.generation`, and `extraction.source.parent_canonical_name`
/// are intentionally OVERWRITTEN so that the variant's identity is dictated
/// by the resolver, not the caller. Does NOT embed — embedding happens in
/// the MCP entry point [`improve_workflow_hierarchy`].
///
/// **Unstamped, like [`do_ingest_workflow_via_pool`], and for the same reason:**
/// it is a fixture entry point for `#[sqlx::test]`, which connects as a
/// `BYPASSRLS` superuser. The production path is
/// [`improve_workflow_hierarchy`], which holds a server and can reach the
/// `ScopedPool`. Test builds only, as that one is.
#[cfg(any(test, feature = "test-support"))]
pub async fn improve_workflow_hierarchy_via_pool(
    pool: &sqlx::PgPool,
    viewer: &epigraph_db::visibility::Viewer,
    parent_canonical_name: &str,
    mut extraction: WorkflowExtraction,
) -> Result<ImproveWorkflowHierarchyResponse, McpError> {
    let parent_max =
        epigraph_db::WorkflowRepository::max_generation_by_canonical(pool, parent_canonical_name)
            .await
            .map_err(internal_error)?
            .ok_or_else(|| {
                invalid_params(format!(
                    "no workflow with canonical_name={parent_canonical_name}"
                ))
            })?;
    let new_generation = parent_max + 1;
    extraction.source.canonical_name = parent_canonical_name.to_string();
    extraction.source.generation = u32::try_from(new_generation).map_err(|e| {
        crate::errors::internal_error_logged("new_generation does not fit in u32", e)
    })?;
    extraction.source.parent_canonical_name = Some(parent_canonical_name.to_string());

    let response = do_ingest_workflow_via_pool(pool, viewer, &extraction).await?;
    Ok(ImproveWorkflowHierarchyResponse {
        parent_canonical_name: parent_canonical_name.to_string(),
        parent_generation: parent_max,
        new_generation,
        workflow_id: response.workflow_id,
        claims_ingested: response.claims_ingested,
        restores_rejected_links: response.restores_rejected_links,
        already_ingested: response.already_ingested,
        visibility: response.visibility,
        owner_group_id: response.owner_group_id,
        row_created: response.row_created,
        embed_opt_out: response.embed_opt_out,
    })
}

/// MCP tool entry point for `improve_workflow_hierarchy`.
pub async fn improve_workflow_hierarchy(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: ImproveWorkflowHierarchyParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    // Save goal before params.extraction is consumed by improve_workflow_hierarchy_with_inserted.
    let goal = params.extraction.source.goal.clone();
    let (response, inserted) = improve_workflow_hierarchy_with_inserted(
        server,
        viewer,
        &params.parent_canonical_name,
        params.extraction,
        auth,
    )
    .await?;
    let caller = server.write_identity(auth, viewer).await?;

    // A lineage that opted out of embedding (migration 382) passes it on to
    // the new generation, whose ingest then sends no text to the embedder.
    if response.embed_opt_out {
        return success_json(&response);
    }

    // Embed inline, best-effort (see `do_ingest_workflow` for rationale).
    embed_created_workflow_claims(server, caller, &inserted).await;

    // Also embed into workflows.goal_embedding for find_workflow_hierarchical.
    // Without this, the new higher-generation row has NULL goal_embedding and is
    // invisible to find_hierarchical_by_embedding's WHERE goal_embedding IS NOT NULL
    // filter — the embedding search silently surfaces the last-embedded generation
    // instead of the latest one. Mirrors the identical block in do_ingest_workflow.
    // Only on a row this call created (see `goal_embedding_target`).
    if let Some(wf_id) = response
        .row_created
        .then(|| uuid::Uuid::parse_str(&response.workflow_id).ok())
        .flatten()
    {
        match server.embedder.generate(&goal).await {
            Ok(qvec) => {
                store_workflow_goal_embedding(server, caller, wf_id, &qvec).await;
            }
            Err(e) => {
                tracing::warn!(workflow_id=%wf_id, error=?e, "goal embedding generation failed");
            }
        }
    }

    success_json(&response)
}

// ── Integration tests ──────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use epigraph_ingest::workflow::schema::{Phase, Step, WorkflowSource};
    use uuid::Uuid;

    fn minimal_extraction() -> WorkflowExtraction {
        WorkflowExtraction {
            source: WorkflowSource {
                canonical_name: "test-workflow-ingest".to_string(),
                goal: "Run integration tests for ingest".to_string(),
                generation: 0,
                parent_canonical_name: None,
                authors: vec![],
                expected_outcome: None,
                tags: vec![],
                metadata: serde_json::json!({}),
            },
            thesis: Some("This workflow validates ingest idempotency".to_string()),
            thesis_derivation: epigraph_ingest::common::schema::ThesisDerivation::TopDown,
            phases: vec![Phase {
                title: "Phase 1".to_string(),
                summary: "Execute the first and only phase".to_string(),
                steps: vec![Step {
                    compound: "Run the integration test suite".to_string(),
                    rationale: "CI must pass".to_string(),
                    operations: vec!["cargo test".to_string(), "check exit code".to_string()],
                    generality: vec![2, 1],
                    confidence: 0.9,
                    evidence_type: None,
                }],
            }],
            relationships: vec![],
        }
    }

    /// Smoke test: a fresh extraction ingests without error and returns
    /// `already_ingested: false` with at least one claim inserted.
    #[sqlx::test(migrations = "../../migrations")]
    async fn ingest_workflow_smoke(pool: sqlx::PgPool) {
        let extraction = minimal_extraction();
        let result = do_ingest_workflow_via_pool(
            &pool,
            &epigraph_db::visibility::Viewer::resolve(&pool, uuid::Uuid::nil())
                .await
                .expect("resolve viewer"),
            &extraction,
        )
        .await
        .expect("ingest must succeed");

        assert!(
            !result.already_ingested,
            "first ingest should not be skipped"
        );
        assert!(
            result.claims_ingested > 0,
            "expected at least one new claim"
        );
        assert!(result.executes_edges > 0, "expected executes edges");
    }

    /// Idempotency test: ingesting the same extraction twice returns
    /// `already_ingested: true` on the second call.
    #[sqlx::test(migrations = "../../migrations")]
    async fn ingest_workflow_idempotent(pool: sqlx::PgPool) {
        let mut extraction = minimal_extraction();
        // Use a unique canonical_name so this test doesn't collide with smoke.
        extraction.source.canonical_name = "test-workflow-idempotent".to_string();

        let r1 = do_ingest_workflow_via_pool(
            &pool,
            &epigraph_db::visibility::Viewer::resolve(&pool, uuid::Uuid::nil())
                .await
                .expect("resolve viewer"),
            &extraction,
        )
        .await
        .expect("first ingest");
        assert!(!r1.already_ingested);

        let r2 = do_ingest_workflow_via_pool(
            &pool,
            &epigraph_db::visibility::Viewer::resolve(&pool, uuid::Uuid::nil())
                .await
                .expect("resolve viewer"),
            &extraction,
        )
        .await
        .expect("second ingest");
        assert!(r2.already_ingested, "second ingest should be a no-op");

        // After re-ingest, edge count should be unchanged.
        let exec_edges_after: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM edges WHERE source_id = $1 AND relationship = 'executes'",
        )
        .bind(Uuid::parse_str(&r1.workflow_id).expect("valid uuid"))
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            exec_edges_after, r1.executes_edges as i64,
            "re-ingest must not duplicate executes edges"
        );

        let claim_count_after: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM claims WHERE id IN \
             (SELECT target_id FROM edges WHERE source_id = $1 AND relationship = 'executes')",
        )
        .bind(Uuid::parse_str(&r1.workflow_id).expect("valid uuid"))
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            claim_count_after, r1.executes_edges as i64,
            "re-ingest must not duplicate claims"
        );
    }

    /// Cross-source convergence: same atom text in a document and a workflow → same claim id.
    #[sqlx::test(migrations = "../../migrations")]
    async fn ingest_workflow_atom_converges_with_document_atom(pool: sqlx::PgPool) {
        // Build the document's plan deterministically and manually persist its atom claim.
        let doc_extraction: epigraph_ingest::document::DocumentExtraction = serde_json::from_str(
            r#"{
                "source": {"title": "Test Paper", "source_type": "Paper", "authors": []},
                "thesis": "Doc thesis",
                "sections": [{
                    "title": "Body",
                    "paragraphs": [{
                        "text": "P1",
                        "atoms": ["text-embedding-3-large produces 3072-dimensional vectors."],
                        "generality": [1], "confidence": 0.9
                    }]
                }],
                "relationships": []
            }"#,
        )
        .unwrap();

        let doc_plan = epigraph_ingest::document::build_ingest_plan(&doc_extraction);
        let atom_text = "text-embedding-3-large produces 3072-dimensional vectors.";
        let hash = blake3::hash(atom_text.as_bytes());
        let expected_atom_id = Uuid::new_v5(
            &epigraph_ingest::common::ids::ATOM_NAMESPACE,
            hash.as_bytes(),
        );

        // Manually insert the document atom (mirrors what do_ingest_document would do).
        let sys_agent_id = epigraph_ingest_executor::get_or_create_system_agent(
            &mut pool.acquire().await.expect("acquire"),
        )
        .await
        .unwrap();
        let doc_atom = doc_plan.claims.iter().find(|c| c.level == 3).unwrap();
        assert_eq!(doc_atom.id, expected_atom_id);
        epigraph_db::ClaimRepository::create_with_id_if_absent(
            &pool,
            doc_atom.id,
            &doc_atom.content,
            &doc_atom.content_hash,
            sys_agent_id,
            epigraph_core::TruthValue::clamped(0.5),
            &["paper_atom".to_string()],
            epigraph_db::ClaimRepository::default_decl_for_author_pool(&pool, sys_agent_id)
                .await
                .unwrap(),
        )
        .await
        .unwrap();

        // Now ingest a workflow that uses the same atom text as one of its operations.
        let wf_extraction: epigraph_ingest::workflow::WorkflowExtraction = serde_json::from_str(
            r#"{
                "source": {"canonical_name": "embed-pipeline-convergence-test", "goal": "G", "generation": 0, "authors": []},
                "thesis": "Workflow thesis",
                "phases": [{
                    "title": "Embed", "summary": "Embed step",
                    "steps": [{
                        "compound": "Run embedding",
                        "operations": ["text-embedding-3-large produces 3072-dimensional vectors."],
                        "generality": [1], "confidence": 0.9
                    }]
                }]
            }"#,
        )
        .unwrap();
        let wf_result = do_ingest_workflow_via_pool(
            &pool,
            &epigraph_db::visibility::Viewer::resolve(&pool, uuid::Uuid::nil())
                .await
                .expect("resolve viewer"),
            &wf_extraction,
        )
        .await
        .unwrap();

        // Exactly one row in claims with this id (no duplicate from ingest).
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM claims WHERE id = $1")
            .bind(expected_atom_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 1, "atom must converge to one claim node, not two");

        // The workflow has an `executes` edge to the same atom.
        let wf_id = Uuid::parse_str(&wf_result.workflow_id).expect("valid uuid");
        let wf_edge: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM edges \
             WHERE source_id = $1 AND target_id = $2 AND relationship = 'executes'",
        )
        .bind(wf_id)
        .bind(expected_atom_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(wf_edge, 1);
    }

    /// executes-edges test: the workflow row is linked to every planned claim.
    #[sqlx::test(migrations = "../../migrations")]
    async fn ingest_workflow_executes_edges_created(pool: sqlx::PgPool) {
        let mut extraction = minimal_extraction();
        extraction.source.canonical_name = "test-workflow-executes".to_string();

        let result = do_ingest_workflow_via_pool(
            &pool,
            &epigraph_db::visibility::Viewer::resolve(&pool, uuid::Uuid::nil())
                .await
                .expect("resolve viewer"),
            &extraction,
        )
        .await
        .expect("ingest must succeed");

        // Count executes edges in DB.
        let wf_id = Uuid::parse_str(&result.workflow_id).expect("valid uuid");
        let db_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM edges \
             WHERE source_id = $1 AND source_type = 'workflow' AND relationship = 'executes'",
        )
        .bind(wf_id)
        .fetch_one(&pool)
        .await
        .expect("count query");

        assert_eq!(
            db_count, result.executes_edges as i64,
            "DB edge count must match reported executes_edges"
        );
        assert!(db_count > 0, "must have at least one executes edge");
    }

    /// End-to-end parity with #208 (document side): a workflow step tagged
    /// (mixed-case) "Empirical" must produce operation-atom BBAs whose
    /// `mass_functions.evidence_type` is the normalized canonical 'empirical'.
    /// Asserts on the DB-stored value, not the in-memory plan. Also covers the
    /// unknown-tag → None path and confirms structural claims (thesis/phase/
    /// step compound) get no per-claim BBA.
    #[sqlx::test(migrations = "../../migrations")]
    async fn ingest_workflow_tags_atom_bbas_with_normalized_evidence_type(pool: sqlx::PgPool) {
        let extraction = WorkflowExtraction {
            source: WorkflowSource {
                canonical_name: "test-workflow-evidence-type".to_string(),
                goal: "Validate evidence_type wiring".to_string(),
                generation: 0,
                parent_canonical_name: None,
                authors: vec![],
                expected_outcome: None,
                tags: vec![],
                metadata: serde_json::json!({}),
            },
            thesis: Some("Workflow evidence-type tags reach the BBA".to_string()),
            thesis_derivation: epigraph_ingest::common::schema::ThesisDerivation::TopDown,
            phases: vec![Phase {
                title: "Phase 1".to_string(),
                summary: "Tagged phase".to_string(),
                steps: vec![
                    Step {
                        compound: "Empirical step compound".to_string(),
                        rationale: "measured directly".to_string(),
                        operations: vec![
                            "Empirical operation one under standard conditions".to_string(),
                            "Empirical operation two replicating operation one".to_string(),
                        ],
                        generality: vec![1, 1],
                        confidence: 0.9,
                        evidence_type: Some("Empirical".to_string()), // mixed case
                    },
                    Step {
                        compound: "Untagged step compound".to_string(),
                        rationale: "no evidence type".to_string(),
                        operations: vec!["Operation with a bogus tag source".to_string()],
                        generality: vec![1],
                        confidence: 0.9,
                        evidence_type: Some("made_up_type".to_string()), // unknown → None
                    },
                ],
            }],
            relationships: vec![],
        };

        do_ingest_workflow_via_pool(
            &pool,
            &epigraph_db::visibility::Viewer::resolve(&pool, uuid::Uuid::nil())
                .await
                .expect("resolve viewer"),
            &extraction,
        )
        .await
        .expect("ingest must succeed");

        // The two operation atoms under the "Empirical" step carry the
        // normalized canonical tag on their BBA.
        let empirical_bbas: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM mass_functions WHERE evidence_type = 'empirical'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            empirical_bbas, 2,
            "expected exactly 2 operation-atom BBAs tagged 'empirical', found {empirical_bbas}"
        );

        // The raw (un-normalized) mixed-case value never reaches the column.
        let raw_case: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM mass_functions WHERE evidence_type = 'Empirical'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            raw_case, 0,
            "raw 'Empirical' must be normalized to lowercase"
        );

        // The unknown tag is dropped: its atom BBA exists but is untagged.
        let bogus: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM mass_functions WHERE evidence_type = 'made_up_type'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(bogus, 0, "unknown tag must not reach mass_functions");

        // Exactly 3 operation atoms total → 3 per-claim BBAs; no BBA for the
        // structural thesis/phase/step claims (only level-3 atoms are wired).
        let total_bbas: i64 = sqlx::query_scalar("SELECT count(*) FROM mass_functions")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            total_bbas, 3,
            "one BBA per operation atom; structural claims get none, found {total_bbas}"
        );
    }

    /// Regression test for k1-trace-bug: `improve_workflow_hierarchy` must not
    /// produce a `claims_content_not_empty` constraint violation when a Phase
    /// has an empty (or omitted) `summary`.
    ///
    /// `Phase.summary` is `#[serde(default)]` so it defaults to `""` when
    /// absent from JSON. Before the fix, `build_ingest_plan` used
    /// `phase.summary.clone()` as the level-1 claim content without guarding
    /// against an empty value, causing PostgreSQL to reject the INSERT with
    /// `ERROR: new row violates check constraint "claims_content_not_empty"`.
    ///
    /// The fix falls back to `phase.title` in `builder.rs` when summary is blank.
    /// This test validates the full end-to-end path through
    /// `improve_workflow_hierarchy_via_pool`.
    #[sqlx::test(migrations = "../../migrations")]
    async fn improve_workflow_hierarchy_empty_phase_summary_succeeds(pool: sqlx::PgPool) {
        // 1. Seed the base workflow (generation 0).
        let mut base = minimal_extraction();
        base.source.canonical_name = "weekly-capability-audit".to_string();
        do_ingest_workflow_via_pool(
            &pool,
            &epigraph_db::visibility::Viewer::resolve(&pool, uuid::Uuid::nil())
                .await
                .expect("resolve viewer"),
            &base,
        )
        .await
        .expect("base workflow ingest must succeed");

        // 2. Build an improved extraction where summary is explicitly empty —
        //    this is the triggering condition from the bug report.
        let improved = WorkflowExtraction {
            source: epigraph_ingest::workflow::schema::WorkflowSource {
                canonical_name: "will-be-overwritten".to_string(),
                goal: "Improved audit capabilities".to_string(),
                generation: 99, // overwritten by improve_workflow_hierarchy_via_pool
                parent_canonical_name: None, // overwritten
                authors: vec![],
                expected_outcome: None,
                tags: vec![],
                metadata: serde_json::json!({}),
            },
            thesis: Some("Improved thesis".to_string()),
            thesis_derivation: epigraph_ingest::common::schema::ThesisDerivation::TopDown,
            phases: vec![Phase {
                title: "Capability Review Phase".to_string(),
                summary: "".to_string(), // empty — the serde default; was the bug trigger
                steps: vec![Step {
                    compound: "Review all system capabilities".to_string(),
                    rationale: "Ensure completeness".to_string(),
                    operations: vec!["audit step".to_string()],
                    generality: vec![1],
                    confidence: 0.85,
                    evidence_type: None,
                }],
            }],
            relationships: vec![],
        };

        // 3. Must succeed without a constraint violation.
        let result = improve_workflow_hierarchy_via_pool(
            &pool,
            &epigraph_db::visibility::Viewer::resolve(&pool, uuid::Uuid::nil())
                .await
                .expect("resolve viewer"),
            "weekly-capability-audit",
            improved,
        )
        .await
        .expect("improve must not violate claims_content_not_empty constraint");

        assert!(!result.already_ingested, "should be a fresh generation");
        assert!(
            result.claims_ingested > 0,
            "expected at least one new claim"
        );
        assert_eq!(result.parent_generation, 0);
        assert_eq!(result.new_generation, 1);

        // 4. Verify the phase claim actually has the title as content (not empty).
        //    Read by key (backlog c08b1937): the level-1 claims the NEW
        //    generation's workflow row executes, not the most recent one anywhere.
        let workflow_id = Uuid::parse_str(&result.workflow_id).expect("workflow id");
        let phases: Vec<String> = sqlx::query_scalar(
            "SELECT c.content FROM claims c \
             JOIN edges e ON e.target_id = c.id \
             WHERE e.source_id = $1 AND e.relationship = 'executes' \
               AND c.properties->>'level' = '1'",
        )
        .bind(workflow_id)
        .fetch_all(&pool)
        .await
        .expect("read the workflow's phase claims");
        assert_eq!(phases.len(), 1, "one phase executed: {phases:?}");
        let phase_content = &phases[0];

        assert_eq!(
            phase_content, "Capability Review Phase",
            "phase claim content must fall back to title when summary is empty"
        );
    }

    /// A server with no `ScopedPool` stores no goal embedding (backlog
    /// 4cbd4192): the store runs on a caller-stamped transaction or not at
    /// all. The old fallback wrote it on the raw pool, so on this superuser
    /// database the row's `goal_embedding` was set. Best-effort, so the
    /// refusal is a warning and the row stays findable by text.
    #[sqlx::test(migrations = "../../migrations")]
    async fn goal_embedding_is_not_stored_without_a_scoped_pool(pool: sqlx::PgPool) {
        let viewer = epigraph_db::visibility::Viewer::resolve(&pool, Uuid::nil())
            .await
            .expect("resolve viewer");
        let mut extraction = minimal_extraction();
        extraction.source.canonical_name = "goal-embedding-no-scoped-pool".to_string();
        let ingested = do_ingest_workflow_via_pool(&pool, &viewer, &extraction)
            .await
            .expect("seed ingest");
        let workflow_id = Uuid::parse_str(&ingested.workflow_id).expect("workflow id");

        let signer = epigraph_crypto::AgentSigner::from_bytes(&[0x4Cu8; 32]).expect("signer");
        let embedder = crate::embed::McpEmbedder::new(pool.clone(), None);
        let unscoped = EpiGraphMcpFull::new(pool.clone(), signer, embedder, false);
        // This test is the stdio caller: there is no request token, so the
        // resolver's stdio arm names the server's own signer, as it would for a
        // stdio client. (Tool bodies forward the request's `auth`; the ratchet
        // keeps a literal `None` out of them, and this test has no request.)
        let auth: Option<&epigraph_auth::AuthContext> = None;
        let caller = unscoped
            .write_identity(auth, &viewer)
            .await
            .expect("the stdio identity of the server under test");
        store_workflow_goal_embedding(&unscoped, caller, workflow_id, &[0.25_f32; 1536]).await;

        let stored: bool =
            sqlx::query_scalar("SELECT goal_embedding IS NOT NULL FROM workflows WHERE id = $1")
                .bind(workflow_id)
                .fetch_one(&pool)
                .await
                .expect("read the row");
        assert!(
            !stored,
            "a server with no ScopedPool must not store the goal embedding on its raw pool"
        );
    }
}
