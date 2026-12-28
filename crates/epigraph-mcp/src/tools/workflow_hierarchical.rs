//! Hierarchical workflow query and outcome tools.
//!
//! Companions to `workflow_ingest::do_ingest_workflow`. These operate on the
//! `workflows` table (hierarchical roots) — distinct from the legacy flat
//! workflow claims handled in `workflows.rs`.
//!
//! - `find_workflow_hierarchical` — ILIKE search over goal and a
//!   hyphen-normalized canonical_name; filters belief by `min_truth`, and
//!   rows `deprecate_workflow` retired (`retired_at`) drop out unless
//!   `min_truth` is at or below 0.05. Each row lists its workflow
//!   references (`invokes`, `depends_on`, `related_to`, `alternative_of`;
//!   backlog 41d7b27a), omitted when that lookup fails.
//! - `list_workflows` — keyset-paginated enumeration of every hierarchical
//!   lineage head and flat workflow claim the caller reads, with no text
//!   filter.
//! - `set_workflow_portability` — the owning team's portability marker on one
//!   generation (backlog 893cb6d6), which the finders' `portability` filter
//!   reads.
//! - `report_hierarchical_outcome` — updates `workflows.metadata` counters
//!   and writes per-step `behavioral_executions` rows with `step_claim_id`
//!   resolved from the workflow's `executes` edges in plan order.
//!
//! Mirrors the API routes
//! `GET /api/v1/workflows/hierarchical/search` and
//! `POST /api/v1/workflows/hierarchical/:id/outcome`.

use rmcp::model::*;
use uuid::Uuid;

use crate::errors::{internal_error, McpError};
use crate::server::EpiGraphMcpFull;
use crate::types::{
    FindWorkflowHierarchicalParams, HierarchicalStepExecution, ListWorkflowsParams,
    ReportHierarchicalOutcomeParams, SetWorkflowPortabilityParams,
};

fn success_json(value: &impl serde::Serialize) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(value).map_err(internal_error)?,
    )]))
}

fn invalid_uuid(field: &'static str) -> McpError {
    crate::errors::invalid_params(format!("invalid UUID for `{field}`"))
}

/// INVALID_PARAMS, as before; kind `not_found` (the message says "no ...
/// with id", which the message classifier does not read as a missing row).
fn not_found(workflow_id: Uuid) -> McpError {
    crate::errors::mcp_error(
        rmcp::model::ErrorCode::INVALID_PARAMS,
        crate::errors::McpErrorKind::NotFound,
        format!(
            "no hierarchical workflow with id {workflow_id} (use ingest_workflow first, or check whether this is a flat workflow)"
        ),
    )
}

/// Parse a reader's optional portability filter (backlog 893cb6d6); blank is
/// no filter.
///
/// # Errors
/// `invalid_params` naming the accepted values.
pub(crate) fn parse_portability(
    value: Option<&str>,
) -> Result<Option<epigraph_db::PortabilityFilter>, McpError> {
    epigraph_db::PortabilityFilter::parse_opt(value).map_err(crate::errors::invalid_params)
}

/// A row's portability as a response field: its stored marker, or null when
/// unmarked (host-bound).
fn portability_field(stored: Option<&str>) -> serde_json::Value {
    epigraph_db::PortabilityMarker::response_value(
        epigraph_db::PortabilityMarker::of_stored(stored).as_ref(),
    )
}

// ── find_workflow_hierarchical ─────────────────────────────────────────────

pub async fn find_workflow_hierarchical(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: FindWorkflowHierarchicalParams,
) -> Result<CallToolResult, McpError> {
    let limit = params.limit.unwrap_or(10).clamp(1, 50);
    let resolve_to_latest = params.resolve_to_latest.unwrap_or(false);
    let portability = parse_portability(params.portability.as_deref())?;
    // Default 0.3 is a belief floor. Retired rows (`retired_at`, set by
    // deprecate_workflow) are hidden unless min_truth is at or below 0.05
    // (`WorkflowRepository::min_truth_includes_retired`): callers can pass 0.0
    // to see the deprecated cemetery.
    let min_truth = params.min_truth.unwrap_or(0.3);
    // Cosine-similarity floor for embedding hits. 0.5 mirrors the
    // behavioral_affinity_lineage default used by flat find_workflow.
    let similarity_threshold = 0.5_f64;

    // Try embedding-first to tolerate paraphrasing, punctuation drift, and
    // word-order differences. Falls through to ILIKE substring match (the
    // legacy search_hierarchical_by_text path) when the embedder is
    // unavailable, the API call fails, or zero workflows have an embedding
    // similar enough to clear the threshold.
    let mut search_path = "ilike";
    let qvec = if server.embedder.is_mock() {
        None
    } else {
        match server.embedder.generate(&params.query).await {
            Ok(qvec) => Some(qvec),
            Err(e) => {
                tracing::warn!(
                    error = ?e,
                    "embedder.generate failed; falling back to ILIKE"
                );
                None
            }
        }
    };

    // Both searches read `workflows` rows, which carry their plan's tenancy
    // (ruling R-74, migration 183): run them as the CALLER, on one
    // viewer-stamped read taken after the embedding round trip, so a member
    // finds its group's workflows and nobody else does. The step resolution
    // below reads claims and edges on the same read. A server with no
    // tenancy-aware pool refuses (`EpiGraphMcpFull::read_as`).
    let mut read = server.read_as(viewer, "find_workflow_hierarchical").await?;
    let mut rows = match qvec {
        Some(qvec) => {
            let found = epigraph_db::WorkflowRepository::find_hierarchical_by_embedding(
                &mut *read,
                &qvec,
                similarity_threshold,
                min_truth,
                limit,
                resolve_to_latest,
                portability.as_ref(),
            )
            .await;
            match found {
                Ok(rs) if !rs.is_empty() => {
                    search_path = "embedding";
                    rs
                }
                Ok(_) => Vec::new(), // embedding ran but no rows cleared threshold
                Err(e) => {
                    tracing::warn!(
                        error = ?e,
                        "find_hierarchical_by_embedding failed; falling back to ILIKE"
                    );
                    Vec::new()
                }
            }
        }
        None => Vec::new(),
    };

    if rows.is_empty() {
        rows = epigraph_db::WorkflowRepository::search_hierarchical_by_text(
            &mut *read,
            &params.query,
            limit,
            min_truth,
            resolve_to_latest,
            portability.as_ref(),
        )
        .await
        .map_err(internal_error)?;
    }

    // With `resolve_to_latest` both searches add the head of every matched
    // canonical_name (the row `improve_workflow_hierarchy` builds on), so the
    // highest generation per group in `rows` IS the lineage head.
    let heads = resolve_to_latest.then(|| epigraph_db::repos::workflow::lineage_heads_in(&rows));
    // Both searches filter the MATCHED rows on portability, but not the heads
    // `resolve_to_latest` adds, so the true head is known above. A head the
    // filter does not admit is dropped only now: the rows that stay still say
    // whether they are the head, and no returned row fails the filter.
    if let Some(filter) = portability.as_ref() {
        rows.retain(|r| filter.admits(&r.metadata));
    }

    // The workflow references touching each row (backlog 41d7b27a), read in
    // one statement on the same viewer-stamped read: only references, steps
    // and workflows the caller reads are named. Best-effort, as in
    // `find_workflow`: a failed lookup omits `references` on every row
    // rather than failing the search.
    let row_ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    let mut references = crate::tools::workflows::workflow_references_best_effort(
        &mut read,
        viewer,
        &row_ids,
        "find_workflow_hierarchical",
    )
    .await;

    // What each `resolved_steps` list may lack, in `get_workflow_plan`'s
    // counts. A failure fails the call, as the step resolution's does.
    let mut plan_gaps = if resolve_to_latest {
        epigraph_ingest_executor::workflow_plan::plan_gaps(&mut read, viewer, &row_ids)
            .await
            .map_err(internal_error)?
    } else {
        std::collections::HashMap::new()
    };

    let mut workflows: Vec<serde_json::Value> = Vec::with_capacity(rows.len());
    for r in rows {
        let lineage = heads
            .as_ref()
            .and_then(|h| h.get(&r.canonical_name))
            .copied();
        let mut entry = serde_json::json!({
            "workflow_id": r.id,
            "canonical_name": r.canonical_name,
            "generation": r.generation,
            "goal": r.goal,
            "parent_id": r.parent_id,
            "portability": portability_field(
                r.metadata
                    .get(epigraph_db::repos::workflow_portability::PORTABILITY_KEY)
                    .and_then(serde_json::Value::as_str),
            ),
            "metadata": r.metadata,
            "created_at": r.created_at,
            "truth_value": r.truth_value,
            "retired_at": r.retired_at,
        });
        if let Some(references) = references.as_mut() {
            let refs = references.remove(&r.id).unwrap_or_default();
            entry["references"] = serde_json::to_value(refs).map_err(internal_error)?;
        }

        if let Some((head_id, head_generation, head_retired)) = lineage {
            entry["is_lineage_head"] = serde_json::json!(head_id == r.id);
            entry["lineage_head_generation"] = serde_json::json!(head_generation);
            // A deprecated head is still the head; it is disclosed, not hidden.
            // Deprecated is `retired_at`, not `min_truth` or belief (backlogs
            // e3a003db, 99f6dd92): the same test the repo statement sorted
            // on, and the REST route's.
            entry["lineage_head_deprecated"] = serde_json::json!(head_retired);
        }

        if resolve_to_latest {
            let resolved = epigraph_db::WorkflowRepository::resolve_steps_to_heads_conn(
                &mut read, viewer, r.id,
            )
            .await
            .map_err(internal_error)?;
            entry["resolved_steps"] = serde_json::to_value(resolved).map_err(internal_error)?;
            if let Some(gaps) = plan_gaps.remove(&r.id) {
                entry["plan_gaps"] = serde_json::to_value(gaps).map_err(internal_error)?;
            }
        }

        workflows.push(entry);
    }
    read.commit().await.map_err(internal_error)?;

    success_json(&serde_json::json!({
        "workflows": workflows,
        "total": workflows.len(),
        "resolve_to_latest": resolve_to_latest,
        "min_truth": min_truth,
        "search_path": search_path,
        "portability": portability.as_ref().map(epigraph_db::PortabilityFilter::as_sql_arg),
    }))
}

// ── list_workflows ─────────────────────────────────────────────────────────

/// Where a `list_workflows` page starts. The enumeration walks the
/// hierarchical lineages (keyed on `canonical_name`) and then the flat
/// workflow claims (keyed on claim id).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListWorkflowsCursor {
    /// The first page.
    Start,
    /// After this `canonical_name` in the hierarchical store.
    Hierarchical(String),
    /// In the flat store, after this claim id (`None`: from its start).
    Flat(Option<Uuid>),
}

impl ListWorkflowsCursor {
    /// Parse a cursor a previous page returned. Anything else is refused.
    ///
    /// # Errors
    /// `invalid_params` for a cursor this tool did not issue.
    pub fn parse(cursor: Option<&str>) -> Result<Self, McpError> {
        let bad = || {
            crate::errors::invalid_params(
                "list_workflows: `cursor` is not one this tool issued; pass the previous page's \
                 `next_cursor` unchanged, or omit it for the first page"
                    .to_string(),
            )
        };
        match cursor {
            None | Some("") => Ok(Self::Start),
            Some(c) => {
                if let Some(name) = c.strip_prefix("h:") {
                    if name.is_empty() {
                        return Err(bad());
                    }
                    Ok(Self::Hierarchical(name.to_string()))
                } else if let Some(id) = c.strip_prefix("f:") {
                    if id.is_empty() {
                        return Ok(Self::Flat(None));
                    }
                    Uuid::parse_str(id)
                        .map(|u| Self::Flat(Some(u)))
                        .map_err(|_| bad())
                } else {
                    Err(bad())
                }
            }
        }
    }

    /// The wire form [`Self::parse`] reads back.
    #[must_use]
    pub fn encode(&self) -> String {
        match self {
            Self::Start => String::new(),
            Self::Hierarchical(name) => format!("h:{name}"),
            Self::Flat(None) => "f:".to_string(),
            Self::Flat(Some(id)) => format!("f:{id}"),
        }
    }
}

/// Enumerate every workflow the caller may read, page by page, with no text
/// filter (backlog 039ef40a): one entry per hierarchical LINEAGE (its head,
/// the highest generation the caller reads), then one per flat workflow
/// claim. Runs as the caller on one viewer-stamped read, so a group-private
/// lineage is listed to its group's readers only.
pub async fn list_workflows(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: ListWorkflowsParams,
) -> Result<CallToolResult, McpError> {
    let limit = params.limit.unwrap_or(50).clamp(1, 200);
    let include_deprecated = params.include_deprecated.unwrap_or(false);
    let cursor = ListWorkflowsCursor::parse(params.cursor.as_deref())?;
    // A flat workflow claim has no portability marker: host-bound (backlog
    // 893cb6d6). A filter that does not admit host-bound rows lists none.
    let portability = parse_portability(params.portability.as_deref())?;
    let flat_admitted = portability
        .as_ref()
        .is_none_or(epigraph_db::PortabilityFilter::admits_flat);

    let mut read = server.read_as(viewer, "list_workflows").await?;
    let mut workflows: Vec<serde_json::Value> = Vec::new();
    let mut next: Option<ListWorkflowsCursor> = None;

    // ── 1. Hierarchical lineages, unless the cursor is already past them. ──
    let flat_after = match &cursor {
        ListWorkflowsCursor::Flat(after) => *after,
        ListWorkflowsCursor::Start | ListWorkflowsCursor::Hierarchical(_) => {
            let after = match &cursor {
                ListWorkflowsCursor::Hierarchical(name) => Some(name.as_str()),
                _ => None,
            };
            // Live is `retired_at IS NULL` (backlog 99f6dd92), the same rule
            // `find_workflow_hierarchical`'s `lineage_head_deprecated` uses.
            let mut rows = epigraph_db::WorkflowRepository::list_hierarchical_lineage_heads(
                &mut *read,
                after,
                include_deprecated,
                limit + 1,
                portability.as_ref(),
            )
            .await
            .map_err(internal_error)?;
            if rows.len() as i64 > limit {
                rows.truncate(limit as usize);
                if let Some(last) = rows.last() {
                    next = Some(ListWorkflowsCursor::Hierarchical(
                        last.canonical_name.clone(),
                    ));
                }
            }
            for r in rows {
                workflows.push(serde_json::json!({
                    "store": "hierarchical",
                    "workflow_id": r.id,
                    "canonical_name": r.canonical_name,
                    "generation": r.generation,
                    "generations": r.generations,
                    "goal": r.goal,
                    "parent_id": r.parent_id,
                    "created_at": r.created_at,
                    "truth_value": r.truth_value,
                    "retired_at": r.retired_at,
                    "head_deprecated": r.retired_at.is_some(),
                    "live_workflow_id": r.live_id,
                    "live_generation": r.live_generation,
                    "deprecated": r.live_id.is_none(),
                    "portability": portability_field(r.portability.as_deref()),
                }));
            }
            None
        }
    };

    // ── 2. Flat workflow claims, with whatever room the page has left. ──
    if next.is_none() && flat_admitted {
        let room = limit - workflows.len() as i64;
        // A full page of lineages still needs to know whether flat rows
        // follow: probe one, so the last page is the one with a null cursor.
        let fetch = room.max(0) + 1;
        let mut rows = epigraph_db::WorkflowRepository::list_flat_page(
            &mut *read,
            viewer,
            flat_after,
            include_deprecated,
            fetch,
        )
        .await
        .map_err(internal_error)?;
        if rows.len() as i64 > room {
            rows.truncate(room.max(0) as usize);
            next = Some(ListWorkflowsCursor::Flat(
                rows.last().map(|r| r.id).or(flat_after),
            ));
        }
        let ids: Vec<uuid::Uuid> = rows.iter().map(|r| r.id).collect();
        let uncommitted =
            epigraph_db::CandidateStateRepository::uncommitted_among(&mut read, viewer, &ids, &[])
                .await
                .map_err(internal_error)?;
        for r in rows {
            let mut row = serde_json::json!({
                "store": "flat",
                "workflow_id": r.id,
                "content": r.content,
                "truth_value": r.truth_value,
                "labels": r.labels,
                "is_current": r.is_current,
                "deprecated": !r.is_current,
                "portability": serde_json::Value::Null,
            });
            if let Some(state) = uncommitted.state_of(r.id) {
                row["candidate_state"] = state.into();
            }
            workflows.push(row);
        }
    }
    read.commit().await.map_err(internal_error)?;

    success_json(&serde_json::json!({
        "workflows": workflows,
        "count": workflows.len(),
        "next_cursor": next.map(|c| c.encode()),
        "include_deprecated": include_deprecated,
        "portability": portability.as_ref().map(epigraph_db::PortabilityFilter::as_sql_arg),
    }))
}

// ── set_workflow_portability ───────────────────────────────────────────────

/// Store or clear the portability marker of ONE workflow generation (backlog
/// 893cb6d6), on one transaction stamped with the caller.
///
/// Settable by the OWNING TEAM: the caller must pass the workflow authority
/// gate every workflow write passes (`require_workflow_authority`) AND write
/// the row's owner group now: a live writer or admin membership of it plus the
/// transaction's own stamp (`epigraph_ingest_executor::caller_writes_group_now`,
/// never a fact about the login). A caller the gate admits on its audited
/// `claims:admin` arm who does not write that group is refused with nothing
/// written, rather than told a marker was stored.
/// The locking read and the UPDATE are owner-scoped as well (237's
/// `workflows_update_owner`), which a row-security-exempt login skips; the
/// explicit check is the one that holds on every login. The value it replaces
/// is read under the row lock after the gate, so the audit row's
/// `portability_before` is the value this UPDATE replaced.
///
/// A marker is stored with the `wfd1` digest of the frozen plan it marks, as
/// the caller reads it on this transaction, and counts for a run only while
/// the plan still has that digest (see `epigraph_db::StoredPortability`). A
/// plan with no digest (an item the caller cannot read, an unindexed or
/// retracted edge, a gap or a duplicate `plan_index`) cannot be marked.
/// Clearing needs no digest.
///
/// # Errors
/// `invalid_params` for a malformed id or marker, a workflow the caller
/// cannot read (answered as not found), a refusal of the gate, a caller that
/// does not write the owner group, and a plan with no digest to mark;
/// `internal_error` for a database fault.
pub async fn set_workflow_portability(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: SetWorkflowPortabilityParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    const TOOL: &str = "set_workflow_portability";
    let workflow_id = crate::errors::parse_uuid(&params.workflow_id)?;
    let marker = params
        .portability
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(epigraph_db::PortabilityMarker::parse)
        .transpose()
        .map_err(crate::errors::invalid_params)?;
    let caller = server.write_identity(auth, viewer).await?;
    let mut tx = crate::claim_helper::begin_caller_workflow_tx(server, caller, TOOL).await?;

    let missing = move || not_found(workflow_id);
    let missing_answer: &(dyn Fn() -> McpError + Send + Sync) = &missing;
    // Read before the gate only to answer a row the caller cannot read as
    // not found; the value the write replaces is read under the lock below.
    epigraph_db::WorkflowRepository::stored_portability(&mut *tx, workflow_id)
        .await
        .map_err(internal_error)?
        .ok_or_else(missing)?;
    let grant = crate::tools::workflow_authority::require_workflow_authority(
        server,
        &mut tx,
        auth,
        caller,
        viewer,
        workflow_id,
        TOOL,
        epigraph_db::Control::Writer,
        missing_answer,
    )
    .await?;
    let not_owner = || {
        crate::errors::invalid_params(format!(
            "{TOOL}: only a writer of workflow {workflow_id}'s owner group (its owning team) can \
             set its portability. Nothing was written."
        ))
    };
    // After the gate: the locking read is owner-scoped (237), so a caller
    // that does not write the owner group reads nothing and takes no lock.
    let before = epigraph_db::WorkflowRepository::lock_stored_portability(&mut *tx, workflow_id)
        .await
        .map_err(internal_error)?
        .ok_or_else(not_owner)?;
    // The owning-team rule itself, asked of the locked row's owner group: the
    // row policy above is skipped by a login exempt from row security.
    let (_, owner_group) = epigraph_db::WorkflowRepository::tenancy_of(&mut *tx, workflow_id)
        .await
        .map_err(internal_error)?
        .ok_or_else(not_owner)?;
    if !epigraph_ingest_executor::caller_writes_group_now(&mut tx, caller.agent_id(), owner_group)
        .await
        .map_err(internal_error)?
    {
        return Err(not_owner());
    }
    let digest = match marker.as_ref() {
        None => None,
        Some(_) => Some(
            epigraph_ingest_executor::workflow_plan::frozen_plan(&mut tx, viewer, workflow_id)
                .await
                .map_err(internal_error)?
                .and_then(|plan| plan.digest_echo)
                .ok_or_else(|| {
                    crate::errors::invalid_params(format!(
                        "{TOOL}: workflow {workflow_id}'s plan has no wfd1 digest as you read it \
                         (an item you cannot read, an unindexed or retracted executes edge, or \
                         a gap or duplicate in its plan_index), so a marker could not be bound \
                         to it. Nothing was written."
                    ))
                })?,
        ),
    };
    let matched = epigraph_db::WorkflowRepository::set_portability(
        &mut *tx,
        workflow_id,
        marker.as_ref().zip(digest.as_deref()),
    )
    .await
    .map_err(internal_error)?;
    if matched == 0 {
        return Err(not_owner());
    }
    let after = marker
        .as_ref()
        .map(epigraph_db::PortabilityMarker::as_stored);
    crate::tools::workflow_authority::record_workflow_write(
        &mut tx,
        auth,
        caller,
        TOOL,
        workflow_id,
        grant,
        serde_json::json!({
            "portability_before": before.marker,
            "portability_wfd1_before": before.digest,
            "portability_after": after,
            "portability_wfd1_after": digest,
        }),
    )
    .await?;
    tx.commit().await.map_err(internal_error)?;

    success_json(&serde_json::json!({
        "workflow_id": workflow_id,
        "portability": after,
        "wfd1": digest,
        "previous_portability": portability_field(before.marker.as_deref()),
    }))
}

// ── report_hierarchical_outcome ────────────────────────────────────────────

pub async fn report_hierarchical_outcome(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: ReportHierarchicalOutcomeParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    let workflow_id =
        Uuid::parse_str(&params.workflow_id).map_err(|_| invalid_uuid("workflow_id"))?;
    let run_id = params
        .run_id
        .as_deref()
        .map(|r| Uuid::parse_str(r.trim()).map_err(|_| invalid_uuid("run_id")))
        .transpose()?;

    do_report_hierarchical_outcome_with_embedder(
        server.scoped.as_ref(),
        viewer,
        server.embedder.as_ref(),
        &crate::tools::workflow_authority::ReporterAuthority {
            server,
            auth,
            viewer,
        },
        workflow_id,
        params.success,
        &params.step_executions,
        params.quality,
        params.goal_text.as_deref(),
        params.run_label.as_deref(),
        OutcomeReportMeta {
            outcome_details: &params.outcome_details,
            idempotency_key: params.idempotency_key.as_deref(),
            metrics: params.metrics.as_ref(),
            companion: None,
            run_id,
        },
    )
    .await
}

/// What a hierarchical outcome report says beyond its counters and step rows,
/// stored on its `workflow_outcome_reports` row (migration 221, backlog
/// 9928b61f): the caller's `outcome_details` (which used to be accepted and
/// dropped) and its optional idempotency key.
#[derive(Debug, Clone, Copy, Default)]
pub struct OutcomeReportMeta<'a> {
    pub outcome_details: &'a str,
    /// A retry with the same key, from the same principal, on the same
    /// workflow, writes nothing and is answered with the first report's
    /// result (`idempotent_replay: true`).
    pub idempotency_key: Option<&'a str>,
    /// Optional per-run numeric metrics (migration 418, backlog 4a338576),
    /// stored on the report row; an empty object is stored as NULL. A replay
    /// answers from the stored row and ignores these (first write wins).
    pub metrics: Option<&'a std::collections::BTreeMap<String, f64>>,
    /// The reporter-owned companion claim to write in the report's own
    /// transaction (`report_workflow_outcome`'s `index_outcome`, backlog
    /// c276b834), built before the transaction opens; its owner and
    /// visibility are resolved at step 5b, after a replay has answered.
    /// `None` writes none, and the report is byte-identical to one without it.
    pub companion: Option<CompanionWrite<'a>>,
    /// The `start_workflow_run` run this report is made under (migration
    /// 425), or `None`. The report is refused, with nothing written, unless
    /// the run is the reporter's own and locked this report's workflow id; a
    /// run takes one report.
    pub run_id: Option<Uuid>,
}

/// A companion claim to write with a report, and the key that attests its
/// edges.
#[derive(Debug, Clone, Copy)]
pub struct CompanionWrite<'a> {
    pub companion: &'a epigraph_service::workflow_outcome::OutcomeCompanion,
    pub edge_key: Option<epigraph_db::repos::EdgeSigningKey<'a>>,
}

/// Refuse a key or a details text migration 221 would refuse, or a metrics
/// object migration 418 (or the shared key and ceiling rules) would refuse,
/// before anything is embedded or written.
fn validate_report_meta(meta: OutcomeReportMeta<'_>) -> Result<(), McpError> {
    if let Some(key) = meta.idempotency_key {
        epigraph_db::repos::validate_outcome_idempotency_key(key)
            .map_err(crate::errors::invalid_params)?;
    }
    if let Some(metrics) = meta.metrics {
        epigraph_db::repos::validate_outcome_metrics(metrics)
            .map_err(crate::errors::invalid_params)?;
    }
    let n = meta.outcome_details.len();
    if n > epigraph_db::repos::workflow::OUTCOME_DETAILS_MAX_BYTES {
        return Err(crate::errors::invalid_params(format!(
            "`outcome_details` is {n} bytes; the limit is {}",
            epigraph_db::repos::workflow::OUTCOME_DETAILS_MAX_BYTES
        )));
    }
    Ok(())
}

/// The tool's answer for one report, built from its transport-neutral result:
/// the same shape for a fresh report and for an idempotent replay, which adds
/// `idempotent_replay: true`.
fn outcome_response(
    workflow_id: Uuid,
    report_id: Uuid,
    result: &epigraph_db::HierarchicalOutcomeResult,
    replayed: bool,
    run_id: Option<Uuid>,
) -> serde_json::Value {
    let c = result.counters;
    let mut response = serde_json::json!({
        "workflow_id": workflow_id,
        "report_id": report_id,
        "idempotent_replay": replayed,
        "use_count": c.use_count,
        "success_count": c.success_count,
        "failure_count": c.failure_count,
        "avg_variance": c.avg_variance,
        "variance": result.variance,
        // All or nothing: every requested step row was written, or the call
        // returned an error and none was.
        "step_executions_written": result.step_executions_written,
        // The rows written with a NULL step_claim_id, in request order.
        "unresolved_step_indices": result.unresolved_step_indices,
    });
    if let Some(w) = unresolved_steps_warning(&result.unresolved_step_indices) {
        response["warning"] = serde_json::Value::String(w);
    }
    if let Some(id) = result.outcome_claim_id {
        response["outcome_claim_id"] = serde_json::Value::String(id.to_string());
    }
    if let Some(run_id) = run_id {
        response["run_id"] = serde_json::json!(run_id);
    }
    response
}

/// How a hierarchical outcome report learns what its reporter is to the
/// workflow (migration 363, backlog 1b2a760b): asked on the report's OWN
/// stamped transaction, after the counters moved and before any row is
/// written, so the standing and the rows it decides commit together.
///
/// The transports answer with the workflow-authority rule every workflow
/// mutation uses (`workflow_authority::ReporterAuthority` here, the HTTP
/// route's own twin); a fixed [`epigraph_db::ReporterStanding`] answers
/// itself.
#[async_trait::async_trait]
pub trait ReporterStandingProbe: Send + Sync {
    /// The reporter's standing over `workflow_id`, read on `conn`.
    ///
    /// # Errors
    /// An internal error when the authority read fails; never a refusal (a
    /// reporter without authority is [`epigraph_db::ReporterStanding::Outsider`]).
    async fn standing(
        &self,
        conn: &mut sqlx::PgConnection,
        workflow_id: Uuid,
    ) -> Result<epigraph_db::ReporterStanding, McpError>;
}

#[async_trait::async_trait]
impl ReporterStandingProbe for epigraph_db::ReporterStanding {
    async fn standing(
        &self,
        _conn: &mut sqlx::PgConnection,
        _workflow_id: Uuid,
    ) -> Result<epigraph_db::ReporterStanding, McpError> {
        Ok(*self)
    }
}

/// Refuse an [`epigraph_db::ReporterStanding::Outsider`] that writes no
/// default group, before any row is written: its report and runs would be
/// owned by that group, and the database would refuse them with a bare
/// 42501. Shared with the HTTP route, which words its own answer.
///
/// # Errors
/// The refusal, or an internal error if the read fails.
pub async fn require_outsider_write_group(
    conn: &mut sqlx::PgConnection,
    standing: epigraph_db::ReporterStanding,
) -> Result<(), McpError> {
    if !standing.reporter_owned() {
        return Ok(());
    }
    match epigraph_db::WorkflowRepository::reporter_write_group(&mut *conn)
        .await
        .map_err(internal_error)?
    {
        Some(_) => Ok(()),
        None => Err(crate::errors::invalid_params(OUTSIDER_WITHOUT_GROUP)),
    }
}

/// The refusal [`require_outsider_write_group`] answers; the HTTP route
/// answers the same text from [`epigraph_db::ReporterStanding`].
pub const OUTSIDER_WITHOUT_GROUP: &str = epigraph_db::ReporterStanding::OUTSIDER_WITHOUT_GROUP;

/// The `goal_text` the step rows fall back to when a report names no goal.
const GOAL_PLACEHOLDER: &str = "hierarchical";

/// The goal text a hierarchical outcome report should embed, if any: the
/// trimmed `goal_text`, unless it is blank or the `"hierarchical"`
/// placeholder. Embedding a placeholder would make every goal-less report
/// "similar" to every other one in `behavioral_affinity_hierarchical`.
fn report_goal_to_embed(goal_text: Option<&str>) -> Option<&str> {
    goal_text
        .map(str::trim)
        .filter(|g| !g.is_empty() && *g != GOAL_PLACEHOLDER)
}

/// Embed the report's goal, best-effort, BEFORE the transaction (embedder
/// latency stays out of the `workflows` row lock), then report. An embedder
/// failure is a NULL `goal_embedding`, never a failed report: the same
/// contract as the flat `report_workflow_outcome` path's "Embed the goal text
/// for affinity matching". Shared by `report_hierarchical_outcome` and the
/// hierarchical branch of `report_workflow_outcome`.
#[allow(clippy::too_many_arguments)]
pub async fn do_report_hierarchical_outcome_with_embedder(
    scoped: Option<&epigraph_db::ScopedPool>,
    viewer: &epigraph_db::visibility::Viewer,
    embedder: &dyn epigraph_embeddings::EmbeddingService,
    standing: &dyn ReporterStandingProbe,
    workflow_id: Uuid,
    success: bool,
    step_executions: &[HierarchicalStepExecution],
    quality: Option<f64>,
    goal_text: Option<&str>,
    run_label: Option<&str>,
    meta: OutcomeReportMeta<'_>,
) -> Result<CallToolResult, McpError> {
    // Refuse a bad report before paying for an embedding.
    validate_quality(quality)?;
    validate_report_meta(meta)?;
    let goal_embedding = match report_goal_to_embed(goal_text) {
        Some(goal) => match embedder.generate(goal).await {
            Ok(vec) => Some(vec),
            Err(e) => {
                tracing::warn!(workflow_id = %workflow_id, "hierarchical goal embedding failed: {e}");
                None
            }
        },
        None => None,
    };
    do_report_hierarchical_outcome_as(
        scoped,
        viewer,
        standing,
        workflow_id,
        success,
        step_executions,
        quality,
        goal_text,
        run_label,
        goal_embedding.as_deref(),
        meta,
    )
    .await
}

/// Refuse a report under `run_id` unless the run is `viewer`'s own and locked
/// `workflow_id` (migration 425). Read on the report's stamped transaction,
/// before any write. Another principal's run answers exactly like an unknown
/// id; a mismatch names only the run's own locked generation, never anything
/// about the workflow id the report named.
async fn require_locked_run(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    run_id: Uuid,
    workflow_id: Uuid,
) -> Result<(), McpError> {
    let principal = viewer.principal().ok_or_else(|| {
        crate::errors::invalid_params(
            "`run_id` needs an authenticated caller: a run belongs to the principal that \
             started it. Nothing was written.",
        )
    })?;
    let run = epigraph_db::WorkflowRunRepository::find_own(conn, principal, run_id)
        .await
        .map_err(internal_error)?
        .ok_or_else(|| {
            crate::errors::invalid_params(format!(
                "run {run_id} not found: a run id comes from start_workflow_run and only its \
                 starter may report under it. Nothing was written."
            ))
        })?;
    if run.workflow_id != workflow_id {
        return Err(crate::errors::invalid_params(format!(
            "run {run_id} locked generation {} of {} (workflow_id {}); this report names \
             workflow_id {workflow_id}, another generation or workflow. Report against the \
             locked workflow_id, or start a new run. Nothing was written.",
            run.generation, run.canonical_name, run.workflow_id
        )));
    }
    Ok(())
}

/// Refuse an idempotent replay whose `run_id` is not the run the stored
/// report was recorded under (migration 425). A replay without a `run_id`
/// is answered (with the stored run); one naming the stored run is answered;
/// one naming any other run, including a report stored with no run, is
/// refused before anything is written. The stored report is the caller's
/// own (the key lookup is scoped to the reporting principal), so naming its
/// run discloses nothing the caller did not write.
fn refuse_replay_under_another_run(
    report_id: Uuid,
    stored_run: Option<Uuid>,
    requested_run: Option<Uuid>,
) -> Result<(), McpError> {
    let Some(requested) = requested_run else {
        return Ok(());
    };
    if stored_run == Some(requested) {
        return Ok(());
    }
    let recorded_under = match stored_run {
        Some(r) => format!("run {r}"),
        None => "no run".to_string(),
    };
    Err(crate::errors::invalid_params(format!(
        "this idempotency_key names report {report_id}, recorded under {recorded_under}; \
         this retry names run {requested}. A key names one report and its run: retry with \
         the report's own run_id (or none), or use a new key. Nothing was written."
    )))
}

/// Refuse a `quality` the `behavioral_executions` CHECK (migration 002:
/// `quality IS NULL OR quality BETWEEN 0 AND 1`) would refuse anyway, before
/// anything is written. NaN is refused too: it fails every comparison, so
/// the CHECK would refuse it as well.
fn validate_quality(quality: Option<f64>) -> Result<(), McpError> {
    match quality {
        Some(q) if !(q.is_finite() && (0.0..=1.0).contains(&q)) => {
            Err(crate::errors::invalid_params(format!(
                "`quality` must be a finite number in [0, 1]; got {q}"
            )))
        }
        _ => Ok(()),
    }
}

// The unresolved-step disclosure and log text both transports share live in
// the service crate (backlog c30363a8); re-exported so this module's callers
// and `epigraph_mcp::tools::workflow_hierarchical::*` paths are unchanged.
pub use epigraph_service::workflow_outcome::{unresolved_steps_warning, UNRESOLVED_STEPS_LOG};

/// Outcome reporting for hierarchical workflows, on ONE transaction stamped
/// with the REPORTER's viewer. Updates `workflows.metadata` rolling counters and
/// writes per-step `behavioral_executions` rows with `step_claim_id` resolved
/// from the workflow's `executes` edges (level=2 claims, in plan order) that
/// the reporter can read.
///
/// ALL OR NOTHING (U033 / I229). The counter read, the counter write, the
/// step lookup and every step row run on ONE transaction, and the counter
/// read takes `FOR UPDATE` on the `workflows` row, so two concurrent reports
/// serialize instead of both writing `use_count = n + 1`. A step row the
/// database refuses fails the whole report and rolls the counters back; it
/// used to be logged and skipped while the tool answered success.
///
/// # Why the transaction is stamped
///
/// `behavioral_executions` rows take the workflow's tenancy and are admitted
/// only for a session that reads it (migration 240); the counter write on
/// `workflows` (row security since migration 183) reaches only a row the
/// stamp reads. The step LOOKUP reads `claims` and `edges`,
/// and on an UNSTAMPED application session row security admits only public
/// rows. This used to run on a plain `pool.begin()`, so for a workflow whose
/// steps are group-private EVERY reporter, the group's own members included,
/// had each row written with a NULL `step_claim_id`, silently. Stamped, a
/// member resolves its group's steps, and a step_index it cannot resolve is
/// recorded with a NULL id and disclosed ([`unresolved_steps_warning`], plus a
/// WARN log line per report).
///
/// # A reporter that reads none of the plan is refused
///
/// A reporter that does not read the PLAN gets the same [`not_found`] error as
/// an unknown id, and nothing is written: its `workflows` row (which carries
/// the plan's tenancy and row security since migration 183, ruling R-74) and
/// at least one STEP `executes` edge (a visible thesis, phase or shared
/// level-3 atom does not count, so a step-less plan is refused to every
/// reporter: `WorkflowRepository::viewer_reads_plan_structure`, on the stamped
/// transaction). It used to record the run with every step NULL,
/// so any `claims:write` holder could move the counters of a workflow it
/// cannot read.
///
/// Refuses, rather than falling back to an unstamped transaction, when this
/// process has no [`epigraph_db::ScopedPool`]: a fallback would be the
/// silently-NULL path again.
///
/// `goal_embedding` is computed by the caller BEFORE this runs (embedder
/// latency stays out of the row lock) and is written on every step row, so
/// the report feeds `behavioral_affinity_hierarchical`.
#[allow(clippy::too_many_arguments)]
pub async fn do_report_hierarchical_outcome_as(
    scoped: Option<&epigraph_db::ScopedPool>,
    viewer: &epigraph_db::visibility::Viewer,
    standing: &dyn ReporterStandingProbe,
    workflow_id: Uuid,
    success: bool,
    step_executions: &[HierarchicalStepExecution],
    quality: Option<f64>,
    goal_text: Option<&str>,
    run_label: Option<&str>,
    goal_embedding: Option<&[f32]>,
    meta: OutcomeReportMeta<'_>,
) -> Result<CallToolResult, McpError> {
    // 0. Validate before touching the database.
    validate_quality(quality)?;
    validate_report_meta(meta)?;

    let scoped = scoped.ok_or_else(|| {
        tracing::error!(
            target: "tenancy.scoped_write",
            tool = "report_hierarchical_outcome",
            "report refused: this process was not built from a ScopedPool"
        );
        crate::errors::internal_error_text(
            "report_hierarchical_outcome: this process was not built from a ScopedPool, so the \
             step lookup cannot be stamped with the caller's viewer. Nothing was written.",
        )
    })?;
    let mut tx = scoped
        .begin_as(viewer)
        .await
        .map_err(crate::errors::db_caller_error)?;

    // 0a. The companion's lock, before any row lock below.
    if let Some(write) = meta.companion {
        epigraph_service::workflow_outcome::lock_outcome_companion(
            &mut tx,
            write.companion.claim.agent_id.as_uuid(),
            &write.companion.claim.content,
        )
        .await
        .map_err(crate::errors::from_service)?;
    }

    // 0b. A report under a run (migration 425) is held to the generation the
    //     run locked, before anything is written: the run must be the
    //     reporter's own (read on this stamp, whose row security admits only
    //     the session principal's runs) and must have locked THIS workflow id.
    if let Some(run_id) = meta.run_id {
        require_locked_run(&mut tx, viewer, run_id, workflow_id).await?;
    }

    // 1-3. Lock the workflow row, refuse a reporter that reads none of the
    //      plan's STEP `executes` edges exactly like a missing id (before any
    //      write), and move the rolling counters. One repository function,
    //      shared with the HTTP route (backlog c34a0643): the lock read and the
    //      plan check splice the viewer's predicates on this stamped
    //      transaction, which `workflows`' row security (migration 183) agrees
    //      with.
    let variance = epigraph_db::repos::hierarchical_outcome_variance(
        step_executions.iter().map(|s| s.deviated),
    );
    //      A repeated idempotency key is answered here with the first
    //      report's stored result, and nothing is written (backlog 9928b61f).
    let counters = match epigraph_db::WorkflowRepository::record_hierarchical_outcome(
        &mut tx,
        viewer,
        workflow_id,
        success,
        variance,
        meta.idempotency_key,
    )
    .await
    .map_err(internal_error)?
    {
        epigraph_db::HierarchicalOutcomeRecord::NotFound => return Err(not_found(workflow_id)),
        epigraph_db::HierarchicalOutcomeRecord::Replayed {
            report_id,
            result,
            run_id: stored_run,
        } => {
            // The key names ONE report, recorded under ONE run (or none). A
            // retry naming a different run is refused, so the response never
            // tells a harness its report is bound to a run it is not bound
            // to, and that run stays unconsumed. The answer carries the
            // STORED run, never the retry's.
            refuse_replay_under_another_run(report_id, stored_run, meta.run_id)?;
            tx.commit().await.map_err(internal_error)?;
            return success_json(&outcome_response(
                workflow_id,
                report_id,
                &result,
                true,
                stored_run,
            ));
        }
        epigraph_db::HierarchicalOutcomeRecord::Recorded(counters) => counters,
    };
    // 3b. What the reporter is to the workflow (migration 363), on this
    //     transaction: a reporter without authority over it writes rows owned
    //     by its own group that do not count toward promotion; the counters
    //     above aggregate every report. A replay (above) answers the stored
    //     result whatever the standing is now.
    let standing = standing.standing(&mut tx, workflow_id).await?;
    require_outsider_write_group(&mut tx, standing).await?;
    let quality = quality.unwrap_or(if success { 1.0 } else { 0.0 });

    // 4. Resolve step_index → step_claim_id via this workflow's `executes`
    //    edges, restricted to level=2 (steps), in PLAN order, through the
    //    reporter's viewer on this stamped transaction. The order key (the
    //    `plan_index` ordinal, `created_at` only as the fallback) lives in
    //    `WorkflowRepository::plan_step_claim_ids`, which the HTTP route
    //    shares, so "step N" means one step on both transports.
    let step_claim_ids =
        epigraph_db::WorkflowRepository::plan_step_claim_ids(&mut tx, viewer, workflow_id)
            .await
            .map_err(internal_error)?;

    // 5. Per-step behavioral_executions rows. Single timestamp groups them.
    //    A refused row fails the report: `?` drops `tx`, which rolls back the
    //    counter UPDATE and every earlier step row.
    let report_ts = chrono::Utc::now();
    let goal_text_owned = goal_text.unwrap_or(GOAL_PLACEHOLDER).to_string();
    let goal_embedding_pgvec = goal_embedding.map(epigraph_db::pgvector_literal);
    let mut unresolved: Vec<usize> = Vec::new();
    for step_exec in step_executions {
        let step_claim_id = step_claim_ids.get(step_exec.step_index).copied();
        if step_claim_id.is_none() {
            unresolved.push(step_exec.step_index);
        }
        let step_beliefs = serde_json::json!({
            "deviated": step_exec.deviated,
            "deviation_reason": step_exec.deviation_reason,
        });
        let row = epigraph_db::BehavioralExecutionRow {
            id: Uuid::new_v4(),
            workflow_id,
            goal_text: goal_text_owned.clone(),
            success,
            step_beliefs,
            tool_pattern: vec![step_exec.planned.clone()],
            quality: Some(quality),
            deviation_count: i32::from(step_exec.deviated),
            total_steps: 1,
            created_at: report_ts,
            step_claim_id,
            run_label: run_label.map(str::to_string),
        };
        epigraph_db::BehavioralExecutionRepository::create_reported(
            &mut *tx,
            row,
            goal_embedding_pgvec.as_deref(),
            standing,
            meta.run_id,
        )
        .await
        .map_err(internal_error)?;
    }

    // 5b. The reporter's companion claim, when asked for (backlog c276b834):
    //     owned by the reporter at its default visibility, resolved here on
    //     this transaction (after the replay above, so a replayed key answers
    //     whatever the default is now), so a refusal rolls the whole report
    //     back. Before the report row, so its id is stored in the result a
    //     replay answers.
    let outcome_claim_id = match meta.companion {
        Some(write) => Some(
            epigraph_service::workflow_outcome::write_outcome_companion(
                &mut tx,
                viewer,
                write.companion,
                workflow_id,
                write.edge_key,
                "report_workflow_outcome",
            )
            .await
            .map_err(crate::errors::from_service)?,
        ),
        None => None,
    };

    // 6. The report's own row: what it said and what it produced, so a retry
    //    with its key is answered from here. Same transaction: a refused row
    //    rolls back the counters and every step row.
    let result = epigraph_db::HierarchicalOutcomeResult {
        counters,
        variance,
        step_executions_written: step_executions.len(),
        unresolved_step_indices: unresolved,
        outcome_claim_id,
    };
    let report_id = epigraph_db::WorkflowRepository::insert_hierarchical_outcome_report(
        &mut tx,
        viewer,
        epigraph_db::NewHierarchicalOutcomeReport {
            workflow_id,
            idempotency_key: meta.idempotency_key,
            success,
            quality: Some(quality),
            run_label,
            outcome_details: meta.outcome_details,
            result: &result,
            metrics: meta.metrics,
            standing,
            run_id: meta.run_id,
        },
    )
    .await
    .map_err(internal_error)?;

    tx.commit().await.map_err(internal_error)?;

    let unresolved = &result.unresolved_step_indices;
    if !unresolved.is_empty() {
        // Every unattributed row is logged, the all-invisible case included:
        // the old guard (`!step_claim_ids.is_empty()`) is what kept that case
        // silent. The count of visible steps is deliberately not logged
        // alongside the principal, for the same reason the warning omits it.
        tracing::warn!(
            workflow_id = %workflow_id,
            principal = ?viewer.principal(),
            unresolved_step_indices = ?unresolved,
            "{}",
            UNRESOLVED_STEPS_LOG
        );
    }

    success_json(&outcome_response(
        workflow_id,
        report_id,
        &result,
        false,
        meta.run_id,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::workflow_ingest::do_ingest_workflow_via_pool;
    use epigraph_ingest::workflow::schema::{Phase, Step, WorkflowSource};
    use epigraph_ingest::workflow::WorkflowExtraction;

    /// A [`epigraph_db::ScopedPool`] over the `#[sqlx::test]` database, built
    /// from the pool's own connect options (no query: see
    /// `crate::maintenance`'s `scoped_pool_over` for why a `sqlx::query*` here
    /// would trip `tests/no_inline_sql_in_tools.rs`).
    async fn scoped_over(pool: &sqlx::PgPool) -> epigraph_db::ScopedPool {
        let db = pool
            .connect_options()
            .get_database()
            .expect("the #[sqlx::test] pool names its ephemeral database")
            .to_string();
        let base = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
        let (authority, query) = match base.split_once('?') {
            Some((a, q)) => (a, Some(q)),
            None => (base.as_str(), None),
        };
        let prefix = authority
            .trim_end_matches('/')
            .rsplit_once('/')
            .expect("DATABASE_URL must carry a database path")
            .0;
        let url = match query {
            Some(q) => format!("{prefix}/{db}?{q}"),
            None => format!("{prefix}/{db}"),
        };
        epigraph_db::ScopedPool::connect(&url, epigraph_db::SessionGucMode::Session)
            .await
            .expect("ScopedPool::connect over the ephemeral test database")
    }

    /// The viewer these unit tests report as: a principal with no groups. The
    /// test pool is the superuser, so row security filters nothing here and
    /// these tests pin the counters / atomicity / ordering contract only. What
    /// a stamped reporter can and cannot resolve is pinned on the application
    /// role in `tests/hierarchical_outcome_stamped_reads.rs`.
    async fn test_viewer(pool: &sqlx::PgPool) -> epigraph_db::visibility::Viewer {
        epigraph_db::visibility::Viewer::resolve(pool, Uuid::nil())
            .await
            .expect("resolve viewer")
    }

    #[allow(clippy::too_many_arguments)]
    async fn report_on_test_scope(
        pool: &sqlx::PgPool,
        workflow_id: Uuid,
        success: bool,
        step_executions: &[HierarchicalStepExecution],
        quality: Option<f64>,
        goal_text: Option<&str>,
        run_label: Option<&str>,
        goal_embedding: Option<&[f32]>,
    ) -> Result<CallToolResult, McpError> {
        let scoped = scoped_over(pool).await;
        do_report_hierarchical_outcome_as(
            Some(&scoped),
            &test_viewer(pool).await,
            &epigraph_db::ReporterStanding::PlanTenant,
            workflow_id,
            success,
            step_executions,
            quality,
            goal_text,
            run_label,
            goal_embedding,
            OutcomeReportMeta::default(),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn report_with_embedder_on_test_scope(
        pool: &sqlx::PgPool,
        embedder: &dyn epigraph_embeddings::EmbeddingService,
        workflow_id: Uuid,
        success: bool,
        step_executions: &[HierarchicalStepExecution],
        quality: Option<f64>,
        goal_text: Option<&str>,
        run_label: Option<&str>,
    ) -> Result<CallToolResult, McpError> {
        let scoped = scoped_over(pool).await;
        do_report_hierarchical_outcome_with_embedder(
            Some(&scoped),
            &test_viewer(pool).await,
            embedder,
            &epigraph_db::ReporterStanding::PlanTenant,
            workflow_id,
            success,
            step_executions,
            quality,
            goal_text,
            run_label,
            OutcomeReportMeta::default(),
        )
        .await
    }

    fn extraction(canonical_name: &str) -> WorkflowExtraction {
        WorkflowExtraction {
            source: WorkflowSource {
                canonical_name: canonical_name.to_string(),
                goal: "Validate hierarchical outcome reporting".to_string(),
                generation: 0,
                parent_canonical_name: None,
                authors: vec![],
                expected_outcome: None,
                tags: vec![],
                metadata: serde_json::json!({}),
            },
            thesis: Some("This workflow validates outcome reporting".to_string()),
            thesis_derivation: epigraph_ingest::common::schema::ThesisDerivation::TopDown,
            phases: vec![Phase {
                title: "Phase 1".to_string(),
                summary: "Single phase".to_string(),
                steps: vec![
                    Step {
                        compound: "Step A".to_string(),
                        rationale: String::new(),
                        operations: vec!["op a1".to_string()],
                        generality: vec![1],
                        confidence: 0.9,
                        evidence_type: None,
                    },
                    Step {
                        compound: "Step B".to_string(),
                        rationale: String::new(),
                        operations: vec!["op b1".to_string()],
                        generality: vec![1],
                        confidence: 0.9,
                        evidence_type: None,
                    },
                ],
            }],
            relationships: vec![],
        }
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn report_outcome_updates_counters_and_writes_step_rows(pool: sqlx::PgPool) {
        let ext = extraction("test-outcome-counters");
        let ingest = do_ingest_workflow_via_pool(
            &pool,
            &epigraph_db::visibility::Viewer::resolve(&pool, uuid::Uuid::nil())
                .await
                .expect("resolve viewer"),
            &ext,
        )
        .await
        .unwrap();
        let workflow_id = Uuid::parse_str(&ingest.workflow_id).unwrap();

        let steps = vec![
            HierarchicalStepExecution {
                step_index: 0,
                planned: "Step A".to_string(),
                actual: "Step A — done".to_string(),
                deviated: false,
                deviation_reason: None,
            },
            HierarchicalStepExecution {
                step_index: 1,
                planned: "Step B".to_string(),
                actual: "Step B — pivoted".to_string(),
                deviated: true,
                deviation_reason: Some("blocked".to_string()),
            },
        ];

        report_on_test_scope(
            &pool,
            workflow_id,
            true,
            &steps,
            None,
            Some("smoke run"),
            None,
            None,
        )
        .await
        .expect("outcome must succeed");

        let (metadata,): (serde_json::Value,) =
            sqlx::query_as("SELECT metadata FROM workflows WHERE id = $1")
                .bind(workflow_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(metadata["use_count"].as_i64(), Some(1));
        assert_eq!(metadata["success_count"].as_i64(), Some(1));
        assert_eq!(metadata["failure_count"].as_i64(), Some(0));

        let exec_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM behavioral_executions WHERE workflow_id = $1")
                .bind(workflow_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(exec_count, 2, "one row per step_execution");

        let with_step_claim: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM behavioral_executions \
             WHERE workflow_id = $1 AND step_claim_id IS NOT NULL",
        )
        .bind(workflow_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            with_step_claim, 2,
            "every step_execution must resolve to a step claim node"
        );
    }

    fn two_steps() -> Vec<HierarchicalStepExecution> {
        vec![
            HierarchicalStepExecution {
                step_index: 0,
                planned: "Step A".to_string(),
                actual: "Step A done".to_string(),
                deviated: false,
                deviation_reason: None,
            },
            HierarchicalStepExecution {
                step_index: 1,
                planned: "Step B".to_string(),
                actual: "Step B done".to_string(),
                deviated: false,
                deviation_reason: None,
            },
        ]
    }

    async fn ingest_fixture(pool: &sqlx::PgPool, canonical_name: &str) -> Uuid {
        let viewer = epigraph_db::visibility::Viewer::resolve(pool, uuid::Uuid::nil())
            .await
            .expect("resolve viewer");
        let ingest = do_ingest_workflow_via_pool(pool, &viewer, &extraction(canonical_name))
            .await
            .unwrap();
        Uuid::parse_str(&ingest.workflow_id).unwrap()
    }

    async fn counters_and_rows(pool: &sqlx::PgPool, workflow_id: Uuid) -> (serde_json::Value, i64) {
        let (metadata,): (serde_json::Value,) =
            sqlx::query_as("SELECT metadata FROM workflows WHERE id = $1")
                .bind(workflow_id)
                .fetch_one(pool)
                .await
                .unwrap();
        let rows: i64 =
            sqlx::query_scalar("SELECT count(*) FROM behavioral_executions WHERE workflow_id = $1")
                .bind(workflow_id)
                .fetch_one(pool)
                .await
                .unwrap();
        (metadata, rows)
    }

    /// U033 / I229: a step row the database refuses must fail the whole
    /// report. Real DB failure injection (a BEFORE INSERT trigger that
    /// refuses only the second step), not a mock. On the pre-fix code the
    /// counters were written first in their own autocommit, step A landed,
    /// step B was skipped with a warn, and the tool reported success.
    #[sqlx::test(migrations = "../../migrations")]
    async fn report_outcome_is_all_or_nothing_when_a_step_row_fails(pool: sqlx::PgPool) {
        let workflow_id = ingest_fixture(&pool, "test-outcome-atomic").await;
        // A sequence is not transactional, so the trigger's `nextval` survives
        // the rollback its own RAISE causes: it is what ties the failure to the
        // injected refusal now that the driver text no longer reaches the
        // caller (backlog 49863d2c).
        sqlx::query("CREATE SEQUENCE u033_refusals")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "CREATE FUNCTION u033_fail() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN IF NEW.tool_pattern[1] = 'Step B' THEN \
               PERFORM nextval('u033_refusals'); RAISE EXCEPTION 'u033 injected'; END IF; \
             RETURN NEW; END $$",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "CREATE TRIGGER u033_fail BEFORE INSERT ON behavioral_executions \
             FOR EACH ROW EXECUTE FUNCTION u033_fail()",
        )
        .execute(&pool)
        .await
        .unwrap();

        let res = report_on_test_scope(
            &pool,
            workflow_id,
            true,
            &two_steps(),
            None,
            Some("atomicity run"),
            None,
            None,
        )
        .await;
        let err = res.expect_err("a refused step row must fail the report");
        // Tie the failure to the injected refusal of step B, so an unrelated
        // early error (begin, lookup) cannot satisfy this test.
        assert_eq!(err.code, ErrorCode::INTERNAL_ERROR, "{err:?}");
        let (refusals, fired): (i64, bool) =
            sqlx::query_as("SELECT last_value, is_called FROM u033_refusals")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(
            fired && refusals == 1,
            "the failure must be the injected refusal of step B: {err:?}"
        );
        assert!(
            !err.message.contains("u033 injected"),
            "the database's error text must not reach the caller: {err:?}"
        );

        let (metadata, rows) = counters_and_rows(&pool, workflow_id).await;
        assert!(
            metadata.get("use_count").is_none(),
            "counters must not move when a step row fails: {metadata}"
        );
        assert_eq!(rows, 0, "step A must roll back with step B");
    }

    /// U033 / I229: `quality` is client-supplied and
    /// `behavioral_executions.quality` carries CHECK (0..=1). An out-of-range
    /// value must be refused as INVALID_PARAMS before anything is written. On
    /// the pre-fix code the counters moved, the CHECK silently refused every
    /// step row, and the tool reported success.
    #[sqlx::test(migrations = "../../migrations")]
    async fn report_outcome_rejects_out_of_range_quality_without_side_effects(pool: sqlx::PgPool) {
        let workflow_id = ingest_fixture(&pool, "test-outcome-quality").await;
        for bad in [1.5_f64, -0.1, f64::NAN] {
            let err = report_on_test_scope(
                &pool,
                workflow_id,
                true,
                &two_steps(),
                Some(bad),
                Some("quality run"),
                None,
                None,
            )
            .await
            .expect_err("out-of-range quality must be refused");
            assert_eq!(
                err.code,
                ErrorCode::INVALID_PARAMS,
                "quality {bad}: {err:?}"
            );
        }
        let (metadata, rows) = counters_and_rows(&pool, workflow_id).await;
        assert!(
            metadata.get("use_count").is_none(),
            "a refused report must not move counters: {metadata}"
        );
        assert_eq!(rows, 0, "a refused report must write no step rows");

        // Positive control: the boundary value 1.0 is accepted and lands.
        report_on_test_scope(
            &pool,
            workflow_id,
            true,
            &two_steps(),
            Some(1.0),
            Some("quality run"),
            None,
            None,
        )
        .await
        .expect("quality 1.0 is in range");
        let (metadata, rows) = counters_and_rows(&pool, workflow_id).await;
        assert_eq!(metadata["use_count"].as_i64(), Some(1));
        assert_eq!(rows, 2);
    }

    /// U033 / I229 regression guard (not a red test: an unlocked
    /// read-modify-write can pass by luck). Concurrent reports must not lose
    /// increments; `FOR UPDATE` on the `workflows` row serializes them.
    #[sqlx::test(migrations = "../../migrations")]
    async fn concurrent_reports_do_not_lose_increments(pool: sqlx::PgPool) {
        let workflow_id = ingest_fixture(&pool, "test-outcome-concurrent").await;
        let mut handles = Vec::new();
        for i in 0..8 {
            let pool = pool.clone();
            handles.push(tokio::spawn(async move {
                report_on_test_scope(
                    &pool,
                    workflow_id,
                    i % 2 == 0,
                    &two_steps(),
                    None,
                    Some("concurrency run"),
                    None,
                    None,
                )
                .await
                .map(|_| ())
                .map_err(|e| e.message.to_string())
            }));
        }
        for h in handles {
            h.await.expect("join").expect("report must succeed");
        }
        let (metadata, rows) = counters_and_rows(&pool, workflow_id).await;
        assert_eq!(metadata["use_count"].as_i64(), Some(8), "{metadata}");
        assert_eq!(metadata["success_count"].as_i64(), Some(4), "{metadata}");
        assert_eq!(metadata["failure_count"].as_i64(), Some(4), "{metadata}");
        assert_eq!(rows, 16, "two step rows per report");
    }

    /// U033 / I229: the counter read takes `FOR UPDATE`, so a report that
    /// arrives while another transaction holds the `workflows` row WAITS and
    /// then increments the committed value. Deterministic, unlike
    /// `concurrent_reports_do_not_lose_increments`: the holder writes
    /// `use_count = 5` and keeps its lock until the report is observed blocked
    /// in `pg_stat_activity`. Without the lock the report reads the stale row
    /// (no `use_count`), blocks only at its UPDATE, and then overwrites the
    /// holder's 5 with 1.
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_report_waits_for_a_held_counter_row_and_increments_the_committed_value(
        pool: sqlx::PgPool,
    ) {
        let workflow_id = ingest_fixture(&pool, "test-outcome-row-lock").await;
        let mut holder = pool.begin().await.unwrap();
        sqlx::query("SELECT metadata FROM workflows WHERE id = $1 FOR UPDATE")
            .bind(workflow_id)
            .execute(&mut *holder)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE workflows \
             SET metadata = jsonb_set(COALESCE(metadata, '{}'::jsonb), '{use_count}', '5') \
             WHERE id = $1",
        )
        .bind(workflow_id)
        .execute(&mut *holder)
        .await
        .unwrap();

        let report_pool = pool.clone();
        let report = tokio::spawn(async move {
            report_on_test_scope(
                &report_pool,
                workflow_id,
                true,
                &two_steps(),
                None,
                Some("row lock run"),
                None,
                None,
            )
            .await
            .map(|_| ())
            .map_err(|e| e.message.to_string())
        });

        // Sync point: the report is blocked on the held row. Bounded by
        // iterations, not wall time.
        let mut blocked = false;
        for _ in 0..1000 {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity \
                 WHERE datname = current_database() AND wait_event_type = 'Lock'",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            if waiting > 0 {
                blocked = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            blocked,
            "the report never blocked on the held workflows row"
        );

        holder.commit().await.unwrap();
        report.await.expect("join").expect("report must succeed");
        let (metadata, rows) = counters_and_rows(&pool, workflow_id).await;
        assert_eq!(
            metadata["use_count"].as_i64(),
            Some(6),
            "the report must increment the committed 5, not overwrite it: {metadata}"
        );
        assert_eq!(rows, 2);
    }

    fn mock_embedder() -> epigraph_embeddings::MockProvider {
        epigraph_embeddings::MockProvider::new(epigraph_embeddings::EmbeddingConfig::openai(1536))
    }

    /// U033 / I229: only a real goal is embedded. The `"hierarchical"`
    /// placeholder the step rows fall back to, and blank text, are not goals:
    /// embedding them would make every such report "similar" to every other.
    #[test]
    fn report_goal_to_embed_skips_blank_and_placeholder() {
        assert_eq!(report_goal_to_embed(None), None);
        assert_eq!(report_goal_to_embed(Some("")), None);
        assert_eq!(report_goal_to_embed(Some("   ")), None);
        assert_eq!(report_goal_to_embed(Some("hierarchical")), None);
        assert_eq!(
            report_goal_to_embed(Some("  Deploy with zero downtime ")),
            Some("Deploy with zero downtime")
        );
    }

    /// U033 / I229 part (4): the report's goal is embedded once and written on
    /// every step row, and those rows then reach `behavioral_affinity_hierarchical`
    /// under the workflow's own id, which is what `find_workflow`'s
    /// hierarchical leg looks up. Before U033 every row had a NULL
    /// `goal_embedding`. The embedder is the deterministic `MockProvider` (the
    /// OpenAI boundary); the database is real.
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_reported_goal_is_embedded_on_every_step_row_and_reaches_affinity(
        pool: sqlx::PgPool,
    ) {
        let workflow_id = ingest_fixture(&pool, "test-outcome-embedding").await;
        let goal = "Validate hierarchical outcome reporting";
        let embedder = mock_embedder();
        report_with_embedder_on_test_scope(
            &pool,
            &embedder,
            workflow_id,
            true,
            &two_steps(),
            None,
            Some(goal),
            None,
        )
        .await
        .expect("report must succeed");

        let embedded: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM behavioral_executions \
             WHERE workflow_id = $1 AND goal_embedding IS NOT NULL",
        )
        .bind(workflow_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(embedded, 2, "every step row carries the goal embedding");

        let qvec = epigraph_embeddings::EmbeddingService::generate(&embedder, goal)
            .await
            .unwrap();
        let hits = epigraph_db::BehavioralExecutionRepository::behavioral_affinity_hierarchical(
            &pool,
            &epigraph_db::pgvector_literal(&qvec),
            0.5,
            1,
            20,
        )
        .await
        .unwrap();
        assert!(
            hits.iter()
                .any(|(id, sim, n)| *id == workflow_id && *sim > 0.99 && *n == 1),
            "the report must feed affinity under the workflow's id: {hits:?}"
        );
    }

    /// Best-effort: an embedder failure leaves the rows un-embedded but never
    /// fails the report (the flat `report_workflow_outcome` path's contract).
    #[sqlx::test(migrations = "../../migrations")]
    async fn an_embedder_failure_does_not_fail_the_report(pool: sqlx::PgPool) {
        let workflow_id = ingest_fixture(&pool, "test-outcome-embed-fail").await;
        let failing = mock_embedder().with_failures(1.0);
        report_with_embedder_on_test_scope(
            &pool,
            &failing,
            workflow_id,
            true,
            &two_steps(),
            None,
            Some("Validate hierarchical outcome reporting"),
            None,
        )
        .await
        .expect("an embedder failure must not fail the report");
        let (metadata, rows) = counters_and_rows(&pool, workflow_id).await;
        assert_eq!(metadata["use_count"].as_i64(), Some(1));
        assert_eq!(rows, 2);
        let embedded: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM behavioral_executions \
             WHERE workflow_id = $1 AND goal_embedding IS NOT NULL",
        )
        .bind(workflow_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(embedded, 0);
    }

    /// A process with no `ScopedPool` cannot stamp the step lookup, so the
    /// report is REFUSED and writes nothing: no fallback to an unstamped
    /// transaction, which would be the silently-NULL path this replaced.
    /// Positive control on the same workflow: with a `ScopedPool` the same
    /// report lands.
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_report_without_a_scoped_pool_is_refused_and_writes_nothing(pool: sqlx::PgPool) {
        let workflow_id = ingest_fixture(&pool, "test-outcome-no-scope").await;
        let err = do_report_hierarchical_outcome_as(
            None,
            &test_viewer(&pool).await,
            &epigraph_db::ReporterStanding::PlanTenant,
            workflow_id,
            true,
            &two_steps(),
            Some(0.5),
            Some("no scope"),
            None,
            None,
            OutcomeReportMeta::default(),
        )
        .await
        .expect_err("no ScopedPool: the report must be refused");
        assert!(err.message.contains("ScopedPool"), "{err:?}");
        let (metadata, rows) = counters_and_rows(&pool, workflow_id).await;
        assert!(
            metadata.get("use_count").is_none(),
            "a refused report must not move counters: {metadata}"
        );
        assert_eq!(rows, 0, "a refused report must write no step rows");

        report_on_test_scope(
            &pool,
            workflow_id,
            true,
            &two_steps(),
            Some(0.5),
            Some("no scope"),
            None,
            None,
        )
        .await
        .expect("with a ScopedPool the report lands");
        let (metadata, rows) = counters_and_rows(&pool, workflow_id).await;
        assert_eq!(metadata["use_count"].as_i64(), Some(1));
        assert_eq!(rows, 2);
    }

    // ── idempotency and outcome_details (backlog 9928b61f) ──────────────────

    /// Report through the stamped test scope with `meta`, answering the
    /// tool's JSON.
    async fn report_with_meta(
        pool: &sqlx::PgPool,
        workflow_id: Uuid,
        success: bool,
        meta: OutcomeReportMeta<'_>,
    ) -> Result<serde_json::Value, McpError> {
        let scoped = scoped_over(pool).await;
        let r = do_report_hierarchical_outcome_as(
            Some(&scoped),
            &test_viewer(pool).await,
            &epigraph_db::ReporterStanding::PlanTenant,
            workflow_id,
            success,
            &two_steps(),
            None,
            Some("idempotency run"),
            None,
            None,
            meta,
        )
        .await?;
        let text = r
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("a text block");
        Ok(serde_json::from_str(&text).expect("JSON"))
    }

    /// Every `workflow_outcome_reports` row of `workflow_id`, oldest first:
    /// `(idempotency_key, outcome_details, success)`. Superuser read.
    async fn report_rows(
        pool: &sqlx::PgPool,
        workflow_id: Uuid,
    ) -> Vec<(Option<String>, String, bool)> {
        sqlx::query_as(
            "SELECT idempotency_key, outcome_details, success FROM workflow_outcome_reports \
             WHERE workflow_id = $1 ORDER BY created_at, id",
        )
        .bind(workflow_id)
        .fetch_all(pool)
        .await
        .unwrap()
    }

    /// A retry with the same key counts the run ONCE: the counters, the step
    /// rows and the report rows are exactly what the first call left, and the
    /// retry is answered with the first call's result and report id. A
    /// different key, and an unkeyed call, are new reports. On the old code
    /// the retry moved `use_count` to 2 and wrote two more step rows.
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_retry_with_the_same_idempotency_key_counts_the_run_once(pool: sqlx::PgPool) {
        let workflow_id = ingest_fixture(&pool, "test-outcome-idempotent").await;
        let meta = OutcomeReportMeta {
            outcome_details: "first attempt: all checks passed",
            idempotency_key: Some("run-7f3a"),
            metrics: None,
            companion: None,
            run_id: None,
        };
        let first = report_with_meta(&pool, workflow_id, true, meta)
            .await
            .expect("first report");
        assert_eq!(first["idempotent_replay"], serde_json::json!(false));
        assert_eq!(first["use_count"], serde_json::json!(1));

        // The retry says something different on purpose: a key names ONE
        // report, and the retry is answered with that report.
        let retry = report_with_meta(
            &pool,
            workflow_id,
            false,
            OutcomeReportMeta {
                outcome_details: "retry",
                idempotency_key: Some("run-7f3a"),
                metrics: None,
                companion: None,
                run_id: None,
            },
        )
        .await
        .expect("retry");
        assert_eq!(
            retry["idempotent_replay"],
            serde_json::json!(true),
            "{retry}"
        );
        assert_eq!(retry["report_id"], first["report_id"]);
        for k in [
            "use_count",
            "success_count",
            "failure_count",
            "avg_variance",
            "variance",
            "step_executions_written",
            "unresolved_step_indices",
        ] {
            assert_eq!(retry[k], first[k], "{k}: {retry} vs {first}");
        }
        let (metadata, rows) = counters_and_rows(&pool, workflow_id).await;
        assert_eq!(metadata["use_count"].as_i64(), Some(1), "{metadata}");
        assert_eq!(metadata["failure_count"].as_i64(), Some(0), "{metadata}");
        assert_eq!(rows, 2, "the retry must write no step row");
        assert_eq!(report_rows(&pool, workflow_id).await.len(), 1);

        // A different key and no key are each a new report.
        let other = report_with_meta(
            &pool,
            workflow_id,
            false,
            OutcomeReportMeta {
                outcome_details: "second run",
                idempotency_key: Some("run-8b21"),
                metrics: None,
                companion: None,
                run_id: None,
            },
        )
        .await
        .expect("second key");
        assert_eq!(other["idempotent_replay"], serde_json::json!(false));
        assert_eq!(other["use_count"], serde_json::json!(2));
        report_with_meta(&pool, workflow_id, true, OutcomeReportMeta::default())
            .await
            .expect("unkeyed");
        let (metadata, rows) = counters_and_rows(&pool, workflow_id).await;
        assert_eq!(metadata["use_count"].as_i64(), Some(3), "{metadata}");
        assert_eq!(rows, 6);
    }

    /// `outcome_details` is stored with its report, beside the key and the
    /// success flag the report carried. On the old code the argument was
    /// accepted and no column held it.
    #[sqlx::test(migrations = "../../migrations")]
    async fn outcome_details_is_persisted_with_the_report(pool: sqlx::PgPool) {
        let workflow_id = ingest_fixture(&pool, "test-outcome-details").await;
        report_with_meta(
            &pool,
            workflow_id,
            false,
            OutcomeReportMeta {
                outcome_details: "gate 3 failed: lint ratchet",
                idempotency_key: None,
                metrics: None,
                companion: None,
                run_id: None,
            },
        )
        .await
        .expect("report");
        assert_eq!(
            report_rows(&pool, workflow_id).await,
            vec![(None, "gate 3 failed: lint ratchet".to_string(), false)]
        );
    }

    /// Two reports with one key, arriving while the counter row is held,
    /// serialize on the row lock: the second finds the first's committed
    /// report row and replays it, so the run is counted once. Without the
    /// lookup AFTER the lock (or with no lookup), both would increment.
    #[sqlx::test(migrations = "../../migrations")]
    async fn concurrent_reports_with_one_key_count_the_run_once(pool: sqlx::PgPool) {
        let workflow_id = ingest_fixture(&pool, "test-outcome-idempotent-race").await;
        let mut holder = pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM workflows WHERE id = $1 FOR UPDATE")
            .bind(workflow_id)
            .execute(&mut *holder)
            .await
            .unwrap();
        let spawn = |pool: sqlx::PgPool| {
            tokio::spawn(async move {
                report_with_meta(
                    &pool,
                    workflow_id,
                    true,
                    OutcomeReportMeta {
                        outcome_details: "raced",
                        idempotency_key: Some("race-key"),
                        metrics: None,
                        companion: None,
                        run_id: None,
                    },
                )
                .await
                .map_err(|e| e.message.to_string())
            })
        };
        let a = spawn(pool.clone());
        let b = spawn(pool.clone());
        // Sync point: both reports are blocked on the held row. Bounded by
        // iterations, not wall time.
        let mut blocked = false;
        for _ in 0..1000 {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity \
                 WHERE datname = current_database() AND wait_event_type = 'Lock'",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            if waiting >= 2 {
                blocked = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            blocked,
            "the two reports never both blocked on the held row"
        );
        holder.commit().await.unwrap();
        let a = a.await.expect("join").expect("report a");
        let b = b.await.expect("join").expect("report b");
        let replays = [&a, &b]
            .iter()
            .filter(|r| r["idempotent_replay"] == serde_json::json!(true))
            .count();
        assert_eq!(replays, 1, "exactly one of the two must replay: {a} / {b}");
        assert_eq!(a["report_id"], b["report_id"]);
        let (metadata, rows) = counters_and_rows(&pool, workflow_id).await;
        assert_eq!(metadata["use_count"].as_i64(), Some(1), "{metadata}");
        assert_eq!(rows, 2);
        assert_eq!(report_rows(&pool, workflow_id).await.len(), 1);
    }

    /// A blank or over-long key, and an over-long `outcome_details`, are
    /// refused before anything is written.
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_malformed_key_or_oversized_details_is_refused_without_side_effects(
        pool: sqlx::PgPool,
    ) {
        let workflow_id = ingest_fixture(&pool, "test-outcome-key-refusals").await;
        let long_key = "k".repeat(201);
        let long_details = "d".repeat(65_537);
        for meta in [
            OutcomeReportMeta {
                outcome_details: "",
                idempotency_key: Some("   "),
                metrics: None,
                companion: None,
                run_id: None,
            },
            OutcomeReportMeta {
                outcome_details: "",
                idempotency_key: Some(&long_key),
                metrics: None,
                companion: None,
                run_id: None,
            },
            OutcomeReportMeta {
                outcome_details: &long_details,
                idempotency_key: None,
                metrics: None,
                companion: None,
                run_id: None,
            },
        ] {
            let err = report_with_meta(&pool, workflow_id, true, meta)
                .await
                .expect_err("refused");
            assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS, "{err:?}");
        }
        let (metadata, rows) = counters_and_rows(&pool, workflow_id).await;
        assert!(metadata.get("use_count").is_none(), "{metadata}");
        assert_eq!(rows, 0);
        assert!(report_rows(&pool, workflow_id).await.is_empty());
    }

    /// The run's `metrics` of `workflow_id`'s report rows, oldest first.
    async fn report_metrics(
        pool: &sqlx::PgPool,
        workflow_id: Uuid,
    ) -> Vec<Option<serde_json::Value>> {
        sqlx::query_scalar(
            "SELECT metrics FROM workflow_outcome_reports \
             WHERE workflow_id = $1 ORDER BY created_at, id",
        )
        .bind(workflow_id)
        .fetch_all(pool)
        .await
        .unwrap()
    }

    /// Backlog 4a338576: a report's per-run metrics are stored on its row
    /// (migration 418), an empty object as NULL, and the bounds are
    /// inclusive (16 keys, a 48-byte name, a value of exactly 1e12). On the
    /// old code the tool had no `metrics` and every row read NULL.
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_reports_metrics_are_stored_on_its_row_and_an_empty_object_as_null(
        pool: sqlx::PgPool,
    ) {
        let workflow_id = ingest_fixture(&pool, "test-outcome-metrics").await;
        let run: std::collections::BTreeMap<String, f64> = [
            ("weighted_tokens".to_string(), 81_234.0),
            ("wall_s".to_string(), 412.5),
        ]
        .into_iter()
        .collect();
        let empty = std::collections::BTreeMap::new();
        let mut at_bounds: std::collections::BTreeMap<String, f64> =
            (0..15).map(|i| (format!("k{i:02}"), 1e12)).collect();
        at_bounds.insert(format!("m{}", "x".repeat(47)), 0.0);
        for metrics in [Some(&run), Some(&empty), None, Some(&at_bounds)] {
            report_with_meta(
                &pool,
                workflow_id,
                true,
                OutcomeReportMeta {
                    outcome_details: "",
                    idempotency_key: None,
                    metrics,
                    companion: None,
                    run_id: None,
                },
            )
            .await
            .expect("accepted");
        }
        let stored = report_metrics(&pool, workflow_id).await;
        assert_eq!(stored.len(), 4, "{stored:?}");
        let first = stored[0]
            .as_ref()
            .and_then(|m| m.as_object())
            .expect("stored");
        assert_eq!(first.len(), 2, "{first:?}");
        assert_eq!(
            first["weighted_tokens"].as_f64(),
            Some(81_234.0),
            "{first:?}"
        );
        assert_eq!(first["wall_s"].as_f64(), Some(412.5), "{first:?}");
        assert_eq!(stored[1], None, "an empty object is stored as NULL");
        assert_eq!(stored[2], None);
        assert_eq!(
            stored[3]
                .as_ref()
                .and_then(|m| m.as_object())
                .map(|m| m.len()),
            Some(16),
            "{:?}",
            stored[3]
        );
    }

    /// Backlog 4a338576: a metrics object the shared bounds refuse is
    /// INVALID_PARAMS before anything is written (not a database error after
    /// the counters moved). NaN and infinity are refused here because JSON
    /// cannot carry them (serde writes NaN as null, which 418 refuses late).
    #[sqlx::test(migrations = "../../migrations")]
    async fn malformed_metrics_are_refused_without_side_effects(pool: sqlx::PgPool) {
        let workflow_id = ingest_fixture(&pool, "test-outcome-metrics-refusals").await;
        let one = |k: &str, v: f64| -> std::collections::BTreeMap<String, f64> {
            [(k.to_string(), v)].into_iter().collect()
        };
        let seventeen: std::collections::BTreeMap<String, f64> =
            (0..17).map(|i| (format!("k{i:02}"), 1.0)).collect();
        let refused = [
            seventeen,
            one("Bad-Key", 1.0),
            one("", 1.0),
            one("9lives", 1.0),
            one(&format!("m{}", "x".repeat(48)), 1.0),
            one("tokens", f64::NAN),
            one("tokens", f64::INFINITY),
            one("tokens", -1.0),
            one("tokens", 2e12),
        ];
        for metrics in &refused {
            let err = report_with_meta(
                &pool,
                workflow_id,
                true,
                OutcomeReportMeta {
                    outcome_details: "",
                    idempotency_key: None,
                    metrics: Some(metrics),
                    companion: None,
                    run_id: None,
                },
            )
            .await
            .expect_err("refused");
            assert_eq!(
                err.code,
                rmcp::model::ErrorCode::INVALID_PARAMS,
                "{metrics:?}: {err:?}"
            );
        }
        let (metadata, rows) = counters_and_rows(&pool, workflow_id).await;
        assert!(metadata.get("use_count").is_none(), "{metadata}");
        assert_eq!(rows, 0);
        assert!(report_rows(&pool, workflow_id).await.is_empty());
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn report_outcome_404s_for_unknown_workflow(pool: sqlx::PgPool) {
        let bogus = Uuid::new_v4();
        let err = report_on_test_scope(&pool, bogus, true, &[], None, None, None, None)
            .await
            .expect_err("unknown workflow id must error");
        assert!(err.message.contains("no hierarchical workflow"));
    }
}
