#![allow(clippy::wildcard_imports)]

use rmcp::model::*;

use crate::errors::{internal_error, invalid_params, parse_uuid, McpError};
use crate::server::EpiGraphMcpFull;
use crate::tools::ds_auto;
use crate::types::*;

use epigraph_core::{AgentId, Claim, ClaimId, Evidence, EvidenceType, TruthValue};
use epigraph_crypto::ContentHasher;
use epigraph_db::{
    BehavioralExecutionRepository, ClaimRepository, EdgeRepository, EvidenceRepository,
    WorkflowRepository,
};

use epigraph_db::pgvector_literal;
use epigraph_engine::workflow_promotion::PROMOTION_BASIS;

fn success_json(value: &impl serde::Serialize) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::success(vec![ContentBlock::text(
        serde_json::to_string_pretty(value).map_err(internal_error)?,
    )]))
}

/// Read-only window into a workflow's recent behavioral executions, newest
/// first: per-run `success`, `quality`, `tool_pattern`, `deviation_count`, and
/// `step_beliefs` (per-step `deviation_reason`), plus a `window_success_rate`.
/// With `include_deviation_summary`, also the per-step `deviation_reason`s
/// rolled up by step lineage over `window_days`
/// (`BehavioralExecutionRepository::deviation_summary`), the input an
/// `evolve_step` proposal starts from.
/// This is the telemetry the workflow-evolution proposer reads before
/// proposing a variant; an invalid `workflow_id` errors rather than returning
/// an empty set (which would read as "no runs" and mislead the proposer).
///
/// Read as the CALLER (`server.read_as`). A run carries its workflow's tenancy
/// under row security (migration 240), and the repo also admits a run only
/// when its workflow (a `workflows` row or a flat workflow claim) is one
/// `viewer` reads, so the two agree: a workflow
/// private to a group the caller is not in answers exactly like an unknown id,
/// with no rows, and its `goal_text` / `step_beliefs` never leave the database.
pub async fn get_workflow_executions(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: GetWorkflowExecutionsParams,
) -> Result<CallToolResult, McpError> {
    let workflow_id = parse_uuid(params.workflow_id.trim())?;
    let limit = params.limit.unwrap_or(20).clamp(1, 100);

    let window_days = params.window_days.unwrap_or(30).clamp(1, 365);

    let mut read = server.read_as(viewer, "get_workflow_executions").await?;
    let rows =
        BehavioralExecutionRepository::recent_executions(&mut *read, viewer, workflow_id, limit)
            .await
            .map_err(internal_error)?;
    // Backlog 0a2ed32d: the per-step deviation telemetry rolled up by step
    // lineage, read on the same stamped read as the rows.
    let deviation_summary = if params.include_deviation_summary.unwrap_or(false) {
        Some(
            BehavioralExecutionRepository::deviation_summary(
                &mut *read,
                viewer,
                workflow_id,
                window_days,
                20,
            )
            .await
            .map_err(internal_error)?,
        )
    } else {
        None
    };
    // Backlog 4a338576: the hierarchical outcome reports rolled up by
    // run_label, with each label's metric distributions, on the same read.
    let run_label_summary = if params.group_by_run_label.unwrap_or(false) {
        Some(
            epigraph_db::WorkflowRepository::run_label_summary(
                &mut read,
                viewer,
                workflow_id,
                window_days,
            )
            .await
            .map_err(internal_error)?,
        )
    } else {
        None
    };
    read.commit().await.map_err(internal_error)?;

    let returned = rows.len();
    let successes = rows.iter().filter(|r| r.row.success).count();
    let window_success_rate = if returned > 0 {
        successes as f64 / returned as f64
    } else {
        0.0
    };
    let executions: Vec<serde_json::Value> = rows
        .iter()
        .map(|e| {
            let r = &e.row;
            serde_json::json!({
                "id": r.id,
                "goal_text": r.goal_text,
                "success": r.success,
                "quality": r.quality,
                "deviation_count": r.deviation_count,
                "total_steps": r.total_steps,
                "tool_pattern": r.tool_pattern,
                "step_beliefs": r.step_beliefs,
                "run_label": r.run_label,
                // Migration 425: the start_workflow_run run the report was made
                // under, and the generation it locked (null without a run).
                "run_id": e.run_id,
                "run_generation": e.run_generation,
                "created_at": r.created_at,
            })
        })
        .collect();

    let mut response = serde_json::json!({
        "workflow_id": workflow_id,
        "returned": returned,
        "window_success_rate": window_success_rate,
        "executions": executions,
    });
    if let Some(summary) = deviation_summary {
        response["deviation_summary"] = serde_json::json!({
            "window_days": window_days,
            "reasons": summary,
        });
    }
    if let Some(labels) = run_label_summary {
        response["run_label_summary"] = serde_json::json!({
            "window_days": window_days,
            "source": "workflow_outcome_reports",
            "promotion_basis": PROMOTION_BASIS,
            "labels": labels,
        });
    }
    success_json(&response)
}

/// Evaluate whether a workflow variant is statistically ready to be promoted
/// over its immediate (`variant_of`) parent — the autonomous-statistical-gate
/// verdict the workflow-evolution maintenance pass consumes. Resolves the
/// parent, compares both sides over the SAME run window with the Wilson
/// lower-bound gate, and returns the verdict. READ-ONLY: it decides, it does
/// not promote (applying a promotion is a separate, deliberate step).
pub async fn evaluate_workflow_promotion(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: EvaluateWorkflowPromotionParams,
) -> Result<CallToolResult, McpError> {
    let variant_id = parse_uuid(params.workflow_id.trim())?;
    let window = params.window.unwrap_or(50).clamp(1, 500);
    let assessment = assess_workflow_promotion(server, viewer, variant_id, window).await?;
    success_json(&assessment.to_json())
}

/// The longest run label `compare_workflow_cohorts` accepts, in bytes.
const COHORT_RUN_LABEL_MAX_BYTES: usize = 1024;

/// Compare two run_label cohorts of one hierarchical workflow (backlog
/// 4a338576): is the candidate's success rate non-inferior to the
/// baseline's (Wilson bounds against a margin), and, with `metric`, is its
/// mean cost lower (a seeded bootstrap CI of the mean difference). See
/// `epigraph_engine::workflow_cohort` for the rules.
///
/// Each cohort is its `window` most recent reports that COUNT TOWARD
/// PROMOTION (migration 363): an outsider's runs are in neither cohort.
/// Both reads run as the CALLER on one stamped read, so a workflow the caller
/// cannot read yields two empty cohorts, exactly like an unknown id.
/// Advisory: it returns a verdict and changes nothing.
pub async fn compare_workflow_cohorts(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: CompareWorkflowCohortsParams,
) -> Result<CallToolResult, McpError> {
    use epigraph_engine::workflow_cohort::{
        compare_cohorts, CohortConfig, CohortRun, DEFAULT_COHORT_SEED,
    };

    let workflow_id = parse_uuid(params.workflow_id.trim())?;
    let baseline = params.baseline_run_label.as_str();
    let candidate = params.candidate_run_label.as_str();
    for (field, label) in [
        ("baseline_run_label", baseline),
        ("candidate_run_label", candidate),
    ] {
        if label.trim().is_empty() || label.len() > COHORT_RUN_LABEL_MAX_BYTES {
            return Err(invalid_params(format!(
                "{field} must be a non-empty run_label of at most \
                 {COHORT_RUN_LABEL_MAX_BYTES} bytes"
            )));
        }
    }
    if baseline == candidate {
        return Err(invalid_params(
            "baseline_run_label and candidate_run_label must differ",
        ));
    }
    let metric = params.metric.as_deref();
    if let Some(m) = metric {
        if !epigraph_db::repos::workflow::is_outcome_metric_name(m) {
            return Err(invalid_params(
                "metric must match ^[a-z][a-z0-9_]{0,47}$, as in report_hierarchical_outcome's metrics",
            ));
        }
    }
    let margin = params.margin.unwrap_or(0.05);
    if !(margin.is_finite() && margin > 0.0 && margin <= 0.5) {
        return Err(invalid_params("margin must be in (0, 0.5]"));
    }
    let window = params.window.unwrap_or(50).clamp(1, 500);
    let iterations = params
        .bootstrap_iterations
        .unwrap_or(2000)
        .clamp(200, 10_000);
    let seed = params.seed.unwrap_or(DEFAULT_COHORT_SEED);

    let mut read = server.read_as(viewer, "compare_workflow_cohorts").await?;
    let mut cohorts = Vec::with_capacity(2);
    for label in [baseline, candidate] {
        let rows =
            WorkflowRepository::cohort_runs(&mut *read, viewer, workflow_id, label, metric, window)
                .await
                .map_err(internal_error)?;
        cohorts.push(
            rows.into_iter()
                .map(|r| CohortRun {
                    success: r.success,
                    metric: r.metric,
                })
                .collect::<Vec<_>>(),
        );
    }
    read.commit().await.map_err(internal_error)?;

    let config = CohortConfig {
        margin,
        // Clamped to 200..=10_000 above, so the conversion cannot fail.
        bootstrap_iterations: usize::try_from(iterations).unwrap_or(2000),
        seed,
        ..CohortConfig::default()
    };
    let comparison = compare_cohorts(&cohorts[0], &cohorts[1], metric.is_some(), &config);
    success_json(&serde_json::json!({
        "workflow_id": workflow_id,
        "baseline_run_label": baseline,
        "candidate_run_label": candidate,
        "metric": metric,
        "window": window,
        "margin": margin,
        "min_runs": config.min_runs,
        "bootstrap_iterations": config.bootstrap_iterations,
        "seed": seed,
        "cohort_source": "workflow_outcome_reports (counts_for_promotion)",
        "promotion_basis": PROMOTION_BASIS,
        "comparison": comparison,
    }))
}

/// One workflow variant's promotion assessment: its parent (if any), both
/// sides' counts over the same window, and the gate verdict. Shared by the
/// read-only `evaluate_workflow_promotion` tool and the write-side
/// `refresh_workflow_promotion` pass so both compute the verdict identically.
struct PromotionAssessment {
    variant_id: uuid::Uuid,
    parent_id: Option<uuid::Uuid>,
    window: i64,
    min_executions: i64,
    variant: (i64, i64),
    parent: (i64, i64),
    /// `None` exactly when the workflow has no parent (a lineage root).
    verdict: Option<epigraph_engine::workflow_promotion::WorkflowPromotionVerdict>,
}

impl PromotionAssessment {
    fn parent_rate(&self) -> f64 {
        let (s, t) = self.parent;
        if t <= 0 {
            0.0
        } else {
            s as f64 / t as f64
        }
    }

    fn to_json(&self) -> serde_json::Value {
        match &self.verdict {
            None => serde_json::json!({
                "workflow_id": self.variant_id,
                "parent_id": serde_json::Value::Null,
                "promotable": false,
                "promotion_basis": PROMOTION_BASIS,
                "reason": "workflow has no variant_of/supersedes parent (it is a lineage root); nothing to promote over",
            }),
            Some(v) => serde_json::json!({
                "workflow_id": self.variant_id,
                "parent_id": self.parent_id,
                "window": self.window,
                "min_executions": self.min_executions,
                "variant": { "successes": self.variant.0, "total": self.variant.1 },
                "parent": { "successes": self.parent.0, "total": self.parent.1, "success_rate": self.parent_rate() },
                "promotable": v.promotable,
                "promotion_basis": PROMOTION_BASIS,
                "variant_lower_bound": v.variant_lower_bound,
                "parent_rate": v.parent_rate,
                "reason": v.reason,
            }),
        }
    }
}

/// Resolve the variant's immediate parent, pull both sides' (successes, total)
/// over the SAME window (mixing windows would be apples-to-oranges), and apply
/// the Wilson gate. A lineage root yields `verdict: None`.
///
/// Every read runs as the CALLER, on one stamped read (`server.read_as`).
async fn assess_workflow_promotion(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    variant_id: uuid::Uuid,
    window: i64,
) -> Result<PromotionAssessment, McpError> {
    use epigraph_engine::workflow_promotion::{
        evaluate_workflow_promotion as gate, WorkflowPromotionConfig, WorkflowSampleStats,
    };
    let config = WorkflowPromotionConfig::default();

    // The variant_of / supersedes edge is a viewer-filtered content read, so it
    // runs on the CALLER's stamped read. On the plain pool the application
    // role's row security admits public edges only: a member's own
    // group-private variant edge read as missing, the variant was reported as
    // a lineage root ("nothing to promote over"), and refresh skipped its
    // write, all without an error.
    //
    // The run counts come from `behavioral_executions`, whose rows carry
    // their workflow's tenancy (migration 240), and `promotion_stats` also
    // counts only the runs of a workflow `viewer` reads: a
    // public `variant_of` edge to a private parent no longer discloses that
    // parent's success record. All three reads share this one stamped read,
    // released before refresh's write, so the tool never holds two pooled
    // connections.
    let mut read = server.read_as(viewer, "assess_workflow_promotion").await?;
    // The typed error (backlog 0bc4636e): a coded database refusal keeps the
    // type `internal_error` recognises it by; its `to_string()` did not.
    let parent_id = WorkflowRepository::immediate_variant_parent(&mut *read, viewer, variant_id)
        .await
        .map_err(internal_error)?;

    // Only the runs that COUNT TOWARD PROMOTION (migration 363, backlog
    // cbfd49bf): a hierarchical run reported by the workflow's submitter, its
    // operator or an admin, a flat workflow claim's run, and every run
    // recorded before 363. A reader without authority over the workflow
    // still reports (its run moves the plan's counters) but cannot move the
    // verdict.
    let variant =
        BehavioralExecutionRepository::promotion_stats(&mut *read, viewer, variant_id, window)
            .await
            .map_err(internal_error)?;

    let parent = match parent_id {
        None => (0, 0),
        Some(pid) => {
            BehavioralExecutionRepository::promotion_stats(&mut *read, viewer, pid, window)
                .await
                .map_err(internal_error)?
        }
    };
    read.commit().await.map_err(internal_error)?;

    let verdict = parent_id.map(|_| {
        let parent_rate = if parent.1 <= 0 {
            0.0
        } else {
            parent.0 as f64 / parent.1 as f64
        };
        gate(
            &WorkflowSampleStats {
                successes: variant.0,
                total: variant.1,
            },
            parent_rate,
            &config,
        )
    });

    Ok(PromotionAssessment {
        variant_id,
        parent_id,
        window,
        min_executions: config.min_executions,
        variant,
        parent,
        verdict,
    })
}

/// Apply layer (additive promotable flag). Re-evaluate a workflow variant's
/// promotion verdict and write it to the variant claim's
/// `properties.promotion`, OVERWRITING any prior value. This is bidirectional
/// by construction: a variant that has regressed below threshold gets
/// `promotable: false` on the next run rather than keeping a stale `true`. A
/// lineage root (no parent) is left untouched. The maintenance pass / scheduled
/// job calls this per candidate variant; `find_workflow` surfaces the flag.
///
/// The write runs on the caller's stamped transaction (backlog d7368e01) and
/// is an edit of the variant claim, so it needs a writer of the claim's owner
/// group: another group's readable variant is refused `not_claim_writer`, and
/// an agent attached to a role nobody holds is refused `ROL01`. Nothing is
/// written on a refusal.
pub async fn refresh_workflow_promotion(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: EvaluateWorkflowPromotionParams,
) -> Result<CallToolResult, McpError> {
    let variant_id = parse_uuid(params.workflow_id.trim())?;
    let window = params.window.unwrap_or(50).clamp(1, 500);
    let assessment = assess_workflow_promotion(server, viewer, variant_id, window).await?;

    let Some(verdict) = &assessment.verdict else {
        return success_json(&serde_json::json!({
            "workflow_id": variant_id,
            "refreshed": false,
            "reason": "lineage root (no variant_of parent); nothing to promote over",
        }));
    };

    // Overwrite properties.promotion with the CURRENT verdict (provenance for
    // audit + demotion). Overwriting — not a write-once set — is what keeps the
    // flag honest as more executions accrue.
    let promotion = serde_json::json!({
        "promotion": {
            "promotable": verdict.promotable,
            "lower_bound": verdict.variant_lower_bound,
            "parent_rate": verdict.parent_rate,
            "parent_id": assessment.parent_id,
            "n": assessment.variant.1,
            "evaluated_at": chrono::Utc::now().to_rfc3339(),
        }
    });
    let scoped = server.scoped.as_ref().ok_or_else(|| {
        crate::errors::internal_error_text(
            "refresh_workflow_promotion needs a tenancy-aware pool; this server has none",
        )
    })?;
    let mut tx = scoped
        .begin_as(viewer)
        .await
        .map_err(crate::errors::db_caller_error)?;
    let written = ClaimRepository::merge_properties(
        &mut tx,
        viewer,
        epigraph_core::ClaimId::from_uuid(variant_id),
        &promotion,
    )
    .await
    .map_err(crate::errors::db_caller_error)?;
    if !written {
        // A claim the caller can read is named. One it cannot read is reached
        // through a `variant_of` edge it CAN read (a public edge), and is
        // answered as not found, so the refusal does not confirm it.
        let readable = ClaimRepository::tenancy_of_conn(&mut tx, viewer, &[variant_id])
            .await
            .map_err(internal_error)?;
        if readable.is_empty() {
            return Err(invalid_params(format!("claim {variant_id} not found")));
        }
        return Err(McpError {
            message: format!(
                "claim {variant_id} is owned by a group you do not write: only a writer of that \
                 group may refresh its promotion verdict; nothing was written"
            )
            .into(),
            ..crate::errors::claim_not_writer(variant_id, "refresh")
        });
    }
    tx.commit().await.map_err(crate::errors::db_caller_error)?;

    success_json(&serde_json::json!({
        "workflow_id": variant_id,
        "parent_id": assessment.parent_id,
        "refreshed": true,
        "promotable": verdict.promotable,
        "promotion_basis": PROMOTION_BASIS,
        "variant_lower_bound": verdict.variant_lower_bound,
        "parent_rate": verdict.parent_rate,
        "reason": verdict.reason,
    }))
}

fn parse_workflow_content(content: &str) -> (String, Vec<String>, Vec<String>, Option<String>) {
    serde_json::from_str::<serde_json::Value>(content).map_or_else(
        |_| (content.to_string(), vec![], vec![], None),
        |val| {
            let goal = val
                .get("goal")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string();
            let steps: Vec<String> = val
                .get("steps")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_default();
            let prereqs: Vec<String> = val
                .get("prerequisites")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_default();
            let expected_outcome = val
                .get("expected_outcome")
                .and_then(serde_json::Value::as_str)
                .map(String::from);
            (goal, steps, prereqs, expected_outcome)
        },
    )
}

/// Lowercase ASCII slug; non-alnum -> `-`; collapse runs; trim.
fn slugify_workflow_goal(s: &str) -> String {
    s.to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .split('-')
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("-")
}

const DEFAULT_WORKFLOW_CONFIDENCE: f64 = 0.8;

/// Resolve the caller-supplied workflow confidence: `None` falls back to 0.8;
/// a value outside 0.0..=1.0 (NaN and +/-inf included) is refused with
/// INVALID_PARAMS, not clamped (backlog 41cd11dd).
fn resolve_workflow_confidence(c: Option<f64>) -> Result<f64, McpError> {
    match c {
        Some(v) => crate::errors::unit_interval("confidence", v),
        None => Ok(DEFAULT_WORKFLOW_CONFIDENCE),
    }
}

/// Store a new hierarchical workflow.
///
/// Input shape stays simple (`goal` + `steps[]`); internally builds a
/// `WorkflowExtraction` and runs the hierarchical ingest pipeline. Each step
/// becomes a first-class claim under a single `"Body"` phase. The workflow
/// itself is a row in the `workflows` table, identified by a deterministic
/// UUID from `(canonical_name, generation)`. Idempotent on `canonical_name`.
pub async fn store_workflow(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: StoreWorkflowParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    use epigraph_ingest::common::schema::ThesisDerivation;
    use epigraph_ingest::workflow::schema::{Phase, Step, WorkflowSource};
    use epigraph_ingest::workflow::WorkflowExtraction;

    // Refused before the goal is embedded or matched, so a refusal costs nothing.
    let confidence = resolve_workflow_confidence(params.confidence)?;
    let canonical_name = slugify_workflow_goal(&params.goal);

    // Embed the goal ONCE, best-effort: it decides whether this goal is a
    // rewording of a workflow already in the tenancy this store would use
    // (backlog 5e54282f; see `matching_workflow`), and
    // the same vector is stored as the new row's goal embedding below. An
    // embedder failure keeps today's behaviour (no matching, no goal vector).
    let goal_vec = match server.embedder.generate(&params.goal).await {
        Ok(v) => Some(v),
        Err(e) => {
            tracing::warn!(error = ?e, "store_workflow goal embedding failed; not matching");
            None
        }
    };
    if !params.force_new.unwrap_or(false) {
        if let Some(qvec) = goal_vec.as_deref() {
            let declared = params.tenancy.map(|t| t.decl());
            if let Some(hit) = matching_workflow(
                server,
                viewer,
                auth,
                declared,
                epigraph_ingest_executor::WorkflowGoalQuery {
                    canonical_name: &canonical_name,
                    goal: &params.goal,
                    qvec,
                },
                "store_workflow",
            )
            .await?
            {
                return success_json(&StoreWorkflowResponse {
                    workflow_id: hit.id.to_string(),
                    hint: Some(hit.hint("store_workflow")),
                    canonical_name: hit.canonical_name,
                    goal: hit.goal,
                    generation: hit.generation,
                    step_count: 0,
                    claims_ingested: 0,
                    already_ingested: false,
                    visibility: None,
                    owner_group_id: None,
                    visibility_note: None,
                    matched_existing: true,
                    similarity: Some(hit.similarity),
                });
            }
        }
    }

    let prereqs = params.prerequisites.unwrap_or_default();
    let tags = params.tags.unwrap_or_default();

    let phases = if params.steps.is_empty() {
        vec![]
    } else {
        vec![Phase {
            title: "Body".to_string(),
            // `summary = "Body"` (not goal) avoids a `compound_claim_id`
            // collision with the thesis claim — both would hash the same
            // (content_hash, canonical_name) tuple if both used the goal.
            summary: "Body".to_string(),
            steps: params
                .steps
                .iter()
                .map(|t| Step {
                    compound: t.clone(),
                    rationale: String::new(),
                    operations: vec![],
                    generality: vec![],
                    confidence,
                    // Flat store_workflow steps have no operation atoms, so no
                    // evidence_type source; the BBA-wiring loop only fires for
                    // level-3 atoms.
                    evidence_type: None,
                })
                .collect(),
        }]
    };

    let extraction = WorkflowExtraction {
        source: WorkflowSource {
            canonical_name: canonical_name.clone(),
            goal: params.goal.clone(),
            generation: 0,
            parent_canonical_name: None,
            authors: vec![],
            expected_outcome: params.expected_outcome.clone(),
            tags,
            metadata: serde_json::json!({ "prerequisites": prereqs }),
        },
        thesis: Some(params.goal.clone()),
        thesis_derivation: ThesisDerivation::default(),
        phases,
        relationships: vec![],
    };

    let (response, inserted) =
        crate::tools::workflow_ingest::execute_workflow_ingest_with_inserted(
            server,
            viewer,
            &extraction,
            auth,
            params.tenancy.map(|t| t.decl()),
            false,
        )
        .await?;
    let caller = server.write_identity(auth, viewer).await?;

    // A workflow row that opted out of embedding (migration 382: a scaffold an
    // `embed: false` ingest filled earlier) gets no vector from this call.
    if !response.embed_opt_out {
        // Embed inline, best-effort. Satisfies the is_current=true →
        // has-embedding invariant (CLAUDE.md "Embedding policy"). Mirrors
        // `do_ingest_workflow` — without this, step claims created via
        // `store_workflow` land without embeddings and break semantic search.
        // Stored through the caller, which authored them (an undeclared store
        // is private to its owner group).
        crate::tools::workflow_ingest::embed_created_workflow_claims(server, caller, &inserted)
            .await;

        // Also embed the workflow goal into workflows.goal_embedding for
        // embedding-first find_workflow_hierarchical (and the matching above).
        // The vector computed before the ingest is reused; an embedder failure
        // there was already logged.
        if let (Some(wf_id), Some(qvec)) = (
            crate::tools::workflow_ingest::goal_embedding_target(&response),
            goal_vec.as_deref(),
        ) {
            crate::tools::workflow_ingest::store_workflow_goal_embedding(
                server, caller, wf_id, qvec,
            )
            .await;
        }
    }

    success_json(&StoreWorkflowResponse {
        workflow_id: response.workflow_id,
        canonical_name: response.canonical_name,
        goal: params.goal,
        generation: response.generation,
        step_count: params.steps.len(),
        claims_ingested: response.claims_ingested,
        already_ingested: response.already_ingested,
        visibility: response.visibility,
        owner_group_id: response.owner_group_id,
        visibility_note: response.visibility_note,
        matched_existing: false,
        similarity: None,
        hint: None,
    })
}

/// The match threshold, shared with the REST twin (backlog 51d599a9).
pub use epigraph_ingest_executor::STORE_WORKFLOW_MATCH_THRESHOLD;

/// [`epigraph_ingest_executor::matching_workflow_conn`] for this store's
/// caller: the rule (tenancy, tokens, heads, an identical goal is no match) lives
/// there, shared with REST `POST /api/v1/workflows` (backlog 51d599a9) and
/// with `ingest_workflow` on both transports (backlog 1e56802f; `tool` names
/// the calling tool in the stamp and the log). Here
/// the caller is the write identity (on stdio this server's own agent,
/// whatever viewer a driver passed), read on a transaction stamped from it
/// and rolled back. A failed match READ is logged and matches nothing, so the
/// store goes on as it would without matching, as REST does: one input, one
/// answer on either transport (review of 51d599a9). Resolving the caller and
/// opening its transaction still fail the call, as the store itself would.
pub(crate) async fn matching_workflow(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    auth: Option<&epigraph_auth::AuthContext>,
    declared: Option<epigraph_core::TenancyDecl>,
    query: epigraph_ingest_executor::WorkflowGoalQuery<'_>,
    tool: &'static str,
) -> Result<Option<epigraph_ingest_executor::WorkflowGoalMatch>, McpError> {
    let caller = server.write_identity(auth, viewer).await?;
    let resolved =
        crate::tools::workflow_ingest::caller_viewer(server, viewer, caller.agent_id(), tool)
            .await?;
    let caller_viewer = resolved.as_ref().unwrap_or(viewer);
    let mut tx = crate::claim_helper::begin_caller_workflow_tx(server, caller, tool).await?;
    let found = epigraph_ingest_executor::matching_workflow_conn(
        &mut tx,
        caller_viewer,
        caller.agent_id(),
        declared,
        query,
    )
    .await;
    // Read-only: roll back whatever the read left, before branching on it.
    if let Err(e) = tx.rollback().await {
        tracing::warn!(error = %e, tool, "could not end the goal match read");
    }
    match found {
        Ok(found) => Ok(found),
        Err(e) => {
            tracing::warn!(error = %e, tool, "goal match failed; not matching");
            Ok(None)
        }
    }
}

pub async fn find_workflow(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: FindWorkflowParams,
) -> Result<CallToolResult, McpError> {
    // Refuse a malformed portability filter before the embedder round trip.
    crate::tools::workflow_hierarchical::parse_portability(params.portability.as_deref())?;
    // Generate embedding once — reused for both semantic search and behavioral
    // affinity. Failure here is non-fatal: we still want the ILIKE fallback to
    // run (offline embedders shouldn't blank the whole tool). The post-embed
    // pipeline (extracted to mirror recall.rs's recall_with_context split) lets
    // integration tests skip the OpenAI embedder via `__test_only`.
    //
    // A space other than the default is embedded by its own provider, and is
    // refused, not degraded to the text fallback, when this server has none or
    // the provider fails.
    let space =
        crate::tools::memory::resolve_space(server, viewer, params.space.as_deref()).await?;
    let embedded = match &space {
        None => server
            .embedder
            .generate(&params.goal)
            .await
            .map_err(|e| e.to_string()),
        Some(space) => Ok(server.embed_in_space(space, &params.goal).await?),
    };
    let pgvec_opt = match embedded {
        Ok(v) => Some(pgvector_literal(&v)),
        Err(e) => {
            tracing::warn!("embedder failed in find_workflow; relying on text fallback: {e}");
            None
        }
    };

    find_workflow_post_embed(server, viewer, &params, space.as_ref(), pgvec_opt).await
}

/// A read's rows, or, when it failed: nothing and a warning in the default
/// space, the error in a named one.
///
/// Dropping a workflow without a word reads as "no such workflow". A caller
/// that names a space has asked for that space's answer, and gets no text
/// matches in its place, so it is told the search failed. The default space
/// keeps the behaviour it always had.
fn best_effort_in_default<T: Default>(
    read: Result<T, epigraph_db::DbError>,
    space: Option<&epigraph_db::StoredSpace>,
    what: &str,
) -> Result<T, McpError> {
    match read {
        Err(e) if space.is_none() => {
            tracing::warn!("{what} failed: {e}");
            Ok(T::default())
        }
        read => read.map_err(internal_error),
    }
}

/// Post-embedding pipeline: shared by `find_workflow` and the
/// `__test_only::find_workflow_with_pgvec` entry point that lets integration
/// tests skip the OpenAI embedder (no API key available in CI / sandbox).
///
/// Recomputes `limit`/`min_truth` from `params` internally (rather than taking
/// them as args) so the public wrapper stays minimal and the two extraction
/// sites cannot drift, mirroring recall.rs's wrapper pattern.
async fn find_workflow_post_embed(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: &FindWorkflowParams,
    space: Option<&epigraph_db::StoredSpace>,
    pgvec_opt: Option<String>,
) -> Result<CallToolResult, McpError> {
    let limit = params.limit.unwrap_or(5).clamp(1, 20);
    let min_truth = params.min_truth.unwrap_or(0.3);
    // Portability (backlog 893cb6d6): the hierarchical legs filter in SQL, so
    // the limit is spent on admitted rows; a flat workflow claim has no
    // marker, so it is host-bound and both flat legs are skipped unless the
    // filter admits host-bound workflows.
    let portability =
        crate::tools::workflow_hierarchical::parse_portability(params.portability.as_deref())?;
    let flat_admitted = portability
        .as_ref()
        .is_none_or(epigraph_db::PortabilityFilter::admits_flat);

    // Semantic search over claims.embedding (workflow vectors live on claims,
    // not evidence; evidence.embedding is 100% empty in prod). Scoped to the
    // "workflow" label so only workflow claims compete for the budget.
    let workflow_tag = vec!["workflow".to_string()];
    // Every read below runs as the CALLER, on ONE connection stamped with its
    // viewer: claims, edges and (since migration 183, ruling R-74) `workflows`
    // rows carry tenancy under FORCEd row security, and on the plain
    // application pool only public rows would be found, the caller's own
    // group's workflows included.
    let mut read = server.read_as(viewer, "find_workflow").await?;
    let semantic_hits = if let Some(pgvec) = pgvec_opt.as_deref().filter(|_| flat_admitted) {
        ClaimRepository::search_by_embedding_scoped_in_space(
            &mut read,
            viewer,
            space,
            pgvec,
            limit * 3,
            Some(&workflow_tag),
            None,
        )
        .await
        .map_err(internal_error)?
    } else {
        Vec::new()
    };

    // Behavioral affinity lookup (best-effort; only when embedding is available).
    // `behavioral_executions.goal_embedding` holds the default space only, so a
    // query vector from another space must not reach either affinity read: a
    // result found in that space carries no affinity.
    let affinity_pgvec = pgvec_opt.as_deref().filter(|_| space.is_none());
    let affinity_map: std::collections::HashMap<uuid::Uuid, (f64, i64)> =
        if let Some(pgvec) = affinity_pgvec {
            match BehavioralExecutionRepository::behavioral_affinity_lineage(
                &mut *read, viewer, pgvec, 0.5, // min_similarity
                1,   // min_executions
                20,  // limit
            )
            .await
            {
                Ok(rows) => rows
                    .into_iter()
                    .map(|(id, sim, count)| (id, (sim, count)))
                    .collect(),
                Err(e) => {
                    tracing::warn!("behavioral affinity lookup failed: {e}");
                    std::collections::HashMap::new()
                }
            }
        } else {
            std::collections::HashMap::new()
        };
    // Hierarchical outcome reports (U033) are keyed on their `workflows.id`,
    // which `find_lineage_root` returns unchanged for a hierarchical row. A
    // SEPARATE query with its own budget: sharing the lineage query's limit
    // would let hierarchical roots push flat roots out of it. The key spaces
    // are disjoint (a `workflows.id` is never a claim id), so extending the
    // map cannot overwrite a flat entry.
    let mut affinity_map = affinity_map;
    if let Some(pgvec) = affinity_pgvec {
        match BehavioralExecutionRepository::behavioral_affinity_hierarchical(
            &mut *read, pgvec, 0.5, // min_similarity
            1,   // min_executions
            20,  // limit
        )
        .await
        {
            Ok(rows) => {
                affinity_map.extend(rows.into_iter().map(|(id, sim, count)| (id, (sim, count))))
            }
            Err(e) => tracing::warn!("hierarchical behavioral affinity lookup failed: {e}"),
        }
    }

    // Hierarchical leg (backlog 18168514). `store_workflow` writes a row in the
    // `workflows` table and labels its claims `workflow_thesis` / `workflow_step`
    // — never `workflow` — so the label-scoped passes above could NEVER return
    // anything `store_workflow` produced. Searching only the flat store made
    // that tool's output permanently invisible to the tool named to find it,
    // which is the long-standing convention in epiclaw scheduled-task prompts.
    //
    // Best-effort in the default space: a failure here degrades to the flat-only
    // behaviour rather than blanking the whole tool. In a named space it is an
    // error (`best_effort_in_default`).
    let hierarchical_hits = if let Some(pgvec) = pgvec_opt.as_deref() {
        let hits = match space {
            None => {
                WorkflowRepository::search_hierarchical_by_embedding_scored(
                    &mut read,
                    viewer,
                    pgvec,
                    min_truth,
                    limit * 3,
                    portability.as_ref(),
                )
                .await
            }
            // The goal vectors are the default space's; see the function.
            Some(space) => {
                WorkflowRepository::search_hierarchical_by_thesis_in_space(
                    &mut read,
                    viewer,
                    space,
                    pgvec,
                    min_truth,
                    limit * 3,
                    portability.as_ref(),
                )
                .await
            }
        };
        best_effort_in_default(hits, space, "hierarchical workflow embedding search")?
    } else {
        Vec::new()
    };

    // Step texts for the hierarchical candidates, resolved in ONE query before
    // ranking. A `workflows` row carries no inline steps, and a result with an
    // empty `steps` array is precisely what caused the 2026-08-18 incident, so
    // rows whose steps cannot be resolved are dropped below rather than
    // surfaced hollow.
    let hierarchical_ids: Vec<uuid::Uuid> = hierarchical_hits.iter().map(|r| r.id).collect();
    let mut hierarchical_steps = best_effort_in_default(
        WorkflowRepository::step_texts_for_hierarchical(&mut read, viewer, &hierarchical_ids).await,
        space,
        "hierarchical step resolution",
    )?;

    // Merge both stores onto ONE ranked list before truncating to `limit`.
    // Appending the hierarchical leg after the flat leg had already consumed
    // the budget would leave the measured failure untouched: the two
    // content-free flat records (305050d2, d32ee4e8) outrank everything for
    // theme-maintenance queries, so they would still fill the window. Both
    // legs score `1 - cosine_distance` from the SAME query embedding, so the
    // similarities are directly comparable.
    enum Candidate {
        Flat(epigraph_db::ClaimEmbeddingHit),
        Hierarchical(epigraph_db::ScoredHierarchicalWorkflowRow),
    }
    let mut candidates: Vec<(f64, Candidate)> =
        Vec::with_capacity(semantic_hits.len() + hierarchical_hits.len());
    for hit in semantic_hits {
        candidates.push((hit.similarity, Candidate::Flat(hit)));
    }
    for row in hierarchical_hits {
        candidates.push((row.similarity, Candidate::Hierarchical(row)));
    }
    candidates.sort_by(|a, b| b.0.total_cmp(&a.0));

    // Build results, enriching with behavioral data
    let mut results = Vec::new();
    // The `workflows` ids among `results`, for the references pass below.
    let mut hierarchical_results: Vec<uuid::Uuid> = Vec::new();
    for (_, candidate) in candidates {
        if results.len() >= limit as usize {
            break;
        }
        match candidate {
            Candidate::Flat(hit) => {
                let claim = ClaimRepository::get_by_id(
                    &mut *read,
                    viewer,
                    epigraph_core::ClaimId::from_uuid(hit.claim_id),
                )
                .await;
                if let Some(claim) =
                    best_effort_in_default(claim, space, "flat workflow claim read")?
                {
                    if let Some(r) = enrich_workflow_result(
                        &mut read,
                        viewer,
                        hit.claim_id,
                        &claim,
                        hit.similarity,
                        min_truth,
                        &affinity_map,
                    )
                    .await
                    {
                        results.push(r);
                    }
                }
            }
            Candidate::Hierarchical(row) => {
                let steps = hierarchical_steps.remove(&row.id).unwrap_or_default();
                if let Some(r) =
                    hierarchical_workflow_result(&mut read, viewer, &row, steps, &affinity_map)
                        .await
                {
                    hierarchical_results.push(row.id);
                    results.push(r);
                }
            }
        }
    }

    // Fallback: workflows usually have no associated evidence with embeddings,
    // so the semantic path above frequently returns empty even when a perfectly
    // good ILIKE match exists. The 144 production workflows live as claims
    // labeled `workflow` (the legacy `workflows` table has only 3 test rows),
    // so we search claims directly. When semantic hits came in below half the
    // requested limit, augment with an ILIKE pass on workflow-labeled claims.
    // Resolves claim 903e5120.
    //
    // Default space only, like the hierarchical half below: a match on words
    // alone, echoed with a named space, would pass for that space's answer. An
    // empty page there says what is true, that the space holds no match.
    let limit_usize = limit as usize;
    let half = (limit_usize / 2).max(1);
    if space.is_none() && flat_admitted && results.len() < half {
        let text_hits = ClaimRepository::search_by_label_and_text(
            &mut *read,
            viewer,
            &["workflow".to_string()],
            &params.goal,
            min_truth,
            limit * 2,
        )
        .await
        .unwrap_or_else(|e| {
            tracing::warn!("search_by_label_and_text fallback failed: {e}");
            Vec::new()
        });

        let already_seen: std::collections::HashSet<String> =
            results.iter().map(|r| r.workflow_id.clone()).collect();

        for claim in text_hits {
            if results.len() >= limit_usize {
                break;
            }
            let claim_uuid = claim.id.as_uuid();
            if already_seen.contains(&claim_uuid.to_string()) {
                continue;
            }
            if let Some(r) = enrich_workflow_result(
                &mut read,
                viewer,
                claim_uuid,
                &claim,
                0.0, // text-fallback hit; no semantic similarity score
                min_truth,
                &affinity_map,
            )
            .await
            {
                results.push(r);
            }
        }
    }

    // Hierarchical half of the same fallback. Needed for more than symmetry:
    // the embedding leg above is skipped entirely when the embedder is
    // unavailable (`pgvec_opt` is None), which is also the configuration the
    // integration tests run in — without this leg the union would be
    // unreachable exactly where it is cheapest to verify.
    if space.is_none() && results.len() < half {
        let text_rows = WorkflowRepository::search_hierarchical_by_text(
            &mut *read,
            &params.goal,
            limit * 2,
            min_truth,
            false, // frozen steps, not lineage heads — see step_texts_for_hierarchical
            portability.as_ref(),
        )
        .await
        .unwrap_or_else(|e| {
            tracing::warn!("search_hierarchical_by_text fallback failed: {e}");
            Vec::new()
        });

        let already_seen: std::collections::HashSet<String> =
            results.iter().map(|r| r.workflow_id.clone()).collect();
        let text_ids: Vec<uuid::Uuid> = text_rows
            .iter()
            .filter(|r| !already_seen.contains(&r.id.to_string()))
            .map(|r| r.id)
            .collect();
        let mut text_steps =
            WorkflowRepository::step_texts_for_hierarchical(&mut read, viewer, &text_ids)
                .await
                .unwrap_or_else(|e| {
                    tracing::warn!("hierarchical step resolution failed: {e}");
                    std::collections::HashMap::new()
                });

        for row in text_rows {
            if results.len() >= limit_usize {
                break;
            }
            if already_seen.contains(&row.id.to_string()) {
                continue;
            }
            let scored = epigraph_db::ScoredHierarchicalWorkflowRow {
                id: row.id,
                canonical_name: row.canonical_name,
                generation: row.generation,
                goal: row.goal,
                parent_id: row.parent_id,
                metadata: row.metadata,
                created_at: row.created_at,
                truth_value: row.truth_value,
                retired_at: row.retired_at,
                similarity: 0.0, // text-fallback hit; no semantic similarity score
            };
            let steps = text_steps.remove(&scored.id).unwrap_or_default();
            if let Some(r) =
                hierarchical_workflow_result(&mut read, viewer, &scored, steps, &affinity_map).await
            {
                hierarchical_results.push(scored.id);
                results.push(r);
            }
        }
    }

    attach_plan_gaps(&mut read, viewer, &hierarchical_results, &mut results).await?;
    attach_workflow_references(&mut read, viewer, &hierarchical_results, &mut results).await;
    let ids: Vec<uuid::Uuid> = results
        .iter()
        .filter_map(|r| r.workflow_id.parse().ok())
        .collect();
    let uncommitted =
        epigraph_db::CandidateStateRepository::uncommitted_among(&mut read, viewer, &ids, &[])
            .await
            .map_err(internal_error)?;
    for result in &mut results {
        let id = result.workflow_id.parse().ok();
        result.candidate_state = id.and_then(|id| uncommitted.state_of(id));
    }
    if let Some(space) = space {
        for result in &mut results {
            result.space = Some(space.name().to_string());
        }
    }

    read.commit().await.map_err(internal_error)?;
    success_json(&results)
}

/// The in-force workflow references touching each of `workflow_ids`
/// (backlog 41d7b27a), as `viewer` reads them, in ONE statement on the
/// caller's stamped read. Best-effort, like the other hierarchical
/// enrichments: the read runs in its own savepoint, so a failure (a
/// statement timeout on a widely referenced workflow, say) returns `None`,
/// the caller omits `references`, and the rest of the read stays usable.
/// Both workflow readers (`find_workflow`, `find_workflow_hierarchical`)
/// share it, so they fail the same way.
pub(crate) async fn workflow_references_best_effort(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    workflow_ids: &[uuid::Uuid],
    tool: &str,
) -> Option<std::collections::HashMap<uuid::Uuid, Vec<crate::types::WorkflowReference>>> {
    use sqlx::Acquire;
    if workflow_ids.is_empty() {
        return Some(std::collections::HashMap::new());
    }
    let mut sp = match conn.begin().await {
        Ok(sp) => sp,
        Err(e) => {
            tracing::warn!("{tool}: could not open the references read: {e}");
            return None;
        }
    };
    match WorkflowRepository::references_of_conn(&mut sp, viewer, workflow_ids).await {
        Ok(found) => {
            if let Err(e) = sp.commit().await {
                tracing::warn!("{tool}: could not end the references read: {e}");
                return None;
            }
            Some(
                found
                    .into_iter()
                    .map(|(id, rows)| (id, rows.into_iter().map(Into::into).collect()))
                    .collect(),
            )
        }
        Err(e) => {
            tracing::warn!("{tool}: workflow references lookup failed: {e}");
            let _ = sp.rollback().await;
            None
        }
    }
}

/// Fill `references` on the hierarchical entries of `results` (backlog
/// 41d7b27a), through [`workflow_references_best_effort`]: a failed lookup
/// leaves `references` absent.
async fn attach_workflow_references(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    workflow_ids: &[uuid::Uuid],
    results: &mut [FindWorkflowResult],
) {
    if workflow_ids.is_empty() {
        return;
    }
    let Some(mut found) =
        workflow_references_best_effort(conn, viewer, workflow_ids, "find_workflow").await
    else {
        return;
    };
    let wanted: std::collections::HashSet<String> =
        workflow_ids.iter().map(ToString::to_string).collect();
    for result in results.iter_mut() {
        if !wanted.contains(&result.workflow_id) {
            continue;
        }
        let Ok(id) = result.workflow_id.parse::<uuid::Uuid>() else {
            continue;
        };
        result.references = Some(found.remove(&id).unwrap_or_default());
    }
}

/// Fill `plan_gaps` on the hierarchical entries of `results`. Unlike
/// `references`, a failed read fails the call: `steps` without its counts
/// would read as a whole plan.
///
/// # Errors
/// `internal_error` when the read fails.
async fn attach_plan_gaps(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    workflow_ids: &[uuid::Uuid],
    results: &mut [FindWorkflowResult],
) -> Result<(), McpError> {
    let gaps = epigraph_ingest_executor::workflow_plan::plan_gaps(conn, viewer, workflow_ids)
        .await
        .map_err(internal_error)?;
    for (id, gaps) in gaps {
        let id = id.to_string();
        for result in results.iter_mut().filter(|r| r.workflow_id == id) {
            result.plan_gaps = Some(gaps);
        }
    }
    Ok(())
}

/// Render a hierarchical `workflows` row into the same `FindWorkflowResult`
/// shape the flat workflow claims use, so `find_workflow` can return both
/// stores in one ranked list.
///
/// Returns `None` when `steps` is empty. That guard is the whole reason this
/// function takes resolved steps rather than resolving them lazily: a
/// `workflows` row holds no inline steps, and `FindWorkflowResult.steps` is a
/// `Vec<String>` the caller is expected to execute. Emitting `[]` is exactly
/// the shape that caused the 2026-08-18 incident — an agent instructed to
/// "follow the best-matching workflow steps" got an empty array, fell back to
/// a bare `theme_cluster` with `wipe_first=true`, and destroyed 76 themes. A
/// step-less workflow is not a usable answer to "find me a workflow", so it is
/// withheld rather than surfaced hollow.
///
/// The truth floor is NOT re-applied here: both hierarchical queries already
/// filter on `truth_value >= min_truth` in SQL, and drop a row
/// `deprecate_workflow` retired (`retired_at`) unless `min_truth` opts in to
/// retired rows (`WorkflowRepository::min_truth_includes_retired`).
///
/// `conn` is the caller's viewer-stamped read (`EpiGraphMcpFull::read_as`).
async fn hierarchical_workflow_result(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    row: &epigraph_db::ScoredHierarchicalWorkflowRow,
    steps: Vec<String>,
    affinity_map: &std::collections::HashMap<uuid::Uuid, (f64, i64)>,
) -> Option<FindWorkflowResult> {
    if steps.is_empty() {
        tracing::debug!(
            workflow_id = %row.id,
            "find_workflow: withholding hierarchical workflow with no resolvable steps"
        );
        return None;
    }

    // Counters live in `workflows.metadata`, written by
    // `report_hierarchical_outcome`; a flat workflow's equivalents are
    // counted from its `behavioral_executions` rows
    // (`flat_workflow_run_counts`).
    let use_count = row
        .metadata
        .get("use_count")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(0);
    let success_count = row
        .metadata
        .get("success_count")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(0);

    let lineage_root = WorkflowRepository::find_lineage_root(&mut *conn, viewer, row.id)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(workflow_id = %row.id, "find_lineage_root failed: {e}");
            row.id
        });
    let (behavioral_affinity, behavioral_execution_count) = match affinity_map.get(&lineage_root) {
        Some(&(sim, count)) => (Some(sim), Some(count)),
        None => (None, None),
    };

    let behavioral_success_rate = if use_count > 0 {
        #[allow(clippy::cast_precision_loss)]
        Some(success_count as f64 / use_count as f64)
    } else {
        None
    };

    // `steps` above is the FROZEN plan (backlog 563165f2): the claims the
    // `executes` edges named at ingest, never lineage heads, which the
    // workflow-pin programme relies on. Disclose, additively, which of those
    // steps have since been evolved and to what, plus the lineage's newest
    // generation, so a caller following `steps` is not silently running stale
    // text. Best-effort: a failed lookup leaves the fields absent rather than
    // dropping the result.
    let (has_evolved_steps, evolved_steps) =
        match WorkflowRepository::resolve_steps_to_heads_conn(&mut *conn, viewer, row.id).await {
            Ok(resolved) => {
                let evolved: Vec<EvolvedStep> = resolved
                    .into_iter()
                    .filter_map(|s| {
                        // The head named is the one name-mode `evolve_step` /
                        // `update_with_evidence` act on
                        // (`WorkflowRepository::resolve_step_claim`): the
                        // newest CURRENT head. Only when no head is current is
                        // the newest (retired) one shown, flagged
                        // `is_current=false`, never presented as current.
                        let head = s
                            .heads
                            .iter()
                            .find(|h| h.is_current)
                            .or_else(|| s.heads.first())?;
                        if s.heads.len() == 1 && head.id == s.frozen_claim_id {
                            return None;
                        }
                        Some(EvolvedStep {
                            step_index: s.step_index,
                            frozen_claim_id: s.frozen_claim_id.to_string(),
                            head_claim_id: head.id.to_string(),
                            head_content: head.content.clone(),
                            is_current: head.is_current,
                            pending_resolution: s.pending_resolution,
                        })
                    })
                    .collect();
                (
                    Some(!evolved.is_empty()),
                    (!evolved.is_empty()).then_some(evolved),
                )
            }
            Err(e) => {
                tracing::warn!(workflow_id = %row.id, "resolve_steps_to_heads failed: {e}");
                (None, None)
            }
        };
    // The lineage's newest generation the CALLER reads: a generation declared
    // into a group it does not read is neither counted nor hinted at.
    let latest_generation = match WorkflowRepository::max_generation_by_canonical(
        &mut *conn,
        &row.canonical_name,
    )
    .await
    {
        Ok(max) => max.map(i64::from),
        Err(e) => {
            tracing::warn!(workflow_id = %row.id, "max_generation_by_canonical failed: {e}");
            None
        }
    };

    Some(FindWorkflowResult {
        workflow_id: row.id.to_string(),
        goal: row.goal.clone(),
        steps,
        truth_value: row.truth_value,
        similarity: row.similarity,
        use_count,
        success_count,
        generation: i64::from(row.generation),
        parent_id: row.parent_id.map(|id| id.to_string()),
        behavioral_affinity,
        behavioral_success_rate,
        behavioral_execution_count,
        // `promotable` is written by `refresh_workflow_promotion` onto the FLAT
        // claim's `properties.promotion`; hierarchical rows have no equivalent
        // field, so it stays absent rather than being faked as `false`.
        promotion: None,
        has_evolved_steps,
        evolved_steps,
        latest_generation,
        // Filled for every hierarchical result by `attach_workflow_references`.
        references: None,
        // Filled for every hierarchical result by `attach_plan_gaps`.
        plan_gaps: None,
        portability: epigraph_db::PortabilityMarker::of_metadata(&row.metadata)
            .map(|m| m.as_stored()),
        space: None,
        candidate_state: None,
    })
}

/// Build a `FindWorkflowResult` from a workflow claim, applying the shared
/// filters (min_truth, non-empty goal/steps) and behavioral enrichment.
///
/// Returns `None` when the claim fails the truth-value floor or has neither
/// a goal nor steps. Used by both the semantic and text-fallback loops in
/// `find_workflow` to keep enrichment behavior identical.
async fn enrich_workflow_result(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    workflow_id: uuid::Uuid,
    claim: &Claim,
    similarity: f64,
    min_truth: f64,
    affinity_map: &std::collections::HashMap<uuid::Uuid, (f64, i64)>,
) -> Option<FindWorkflowResult> {
    if claim.truth_value.value() < min_truth {
        return None;
    }
    let (goal, steps, _prereqs, _expected) = parse_workflow_content(&claim.content);
    if goal.is_empty() && steps.is_empty() {
        return None;
    }

    let val: serde_json::Value = serde_json::from_str(&claim.content).unwrap_or_default();
    // The run counters come from the persisted runs, not from the claim's
    // content (backlog b2ac99f2): see `flat_workflow_run_counts`.
    let (use_count, success_count) = flat_workflow_run_counts(&mut *conn, viewer, workflow_id)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(workflow_id = %workflow_id, "flat workflow run counts failed: {e}");
            (0, 0)
        });
    let generation = val
        .get("generation")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(0);
    let parent_id = val
        .get("parent_id")
        .and_then(serde_json::Value::as_str)
        .map(String::from);

    // Look up behavioral data via lineage root (best-effort; reuse the
    // affinity_map already built from the original embedding query).
    let lineage_root = WorkflowRepository::find_lineage_root(&mut *conn, viewer, workflow_id)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(workflow_id = %workflow_id, "find_lineage_root failed: {e}");
            workflow_id
        });

    let (behavioral_affinity, behavioral_execution_count) = match affinity_map.get(&lineage_root) {
        Some(&(sim, count)) => (Some(sim), Some(count)),
        None => (None, None),
    };

    // Success rate is per-workflow (not per-lineage). Only report if
    // this specific workflow has executions — variants with zero
    // executions show None, not Some(0.0).
    let behavioral_success_rate = if behavioral_execution_count.is_some() {
        match BehavioralExecutionRepository::rolling_success_rate(&mut *conn, workflow_id, 20).await
        {
            Ok(rate) if rate > 0.0 => Some(rate),
            _ => None,
        }
    } else {
        None
    };

    // Promotion flag set by the refresh_workflow_promotion maintenance pass.
    // Advisory metadata, labelled with its self-reported basis; best-effort (a
    // lookup failure must not drop the result).
    let promotion =
        ClaimRepository::promotion_flag(&mut *conn, viewer, ClaimId::from_uuid(workflow_id))
            .await
            .unwrap_or(None)
            .map(PromotionFlag::new);

    Some(FindWorkflowResult {
        workflow_id: workflow_id.to_string(),
        goal,
        steps,
        truth_value: claim.truth_value.value(),
        similarity,
        use_count,
        success_count,
        generation,
        parent_id,
        behavioral_affinity,
        behavioral_success_rate,
        behavioral_execution_count,
        promotion,
        // Flat workflow claims carry their steps inline; there is no step
        // lineage to disclose.
        has_evolved_steps: None,
        evolved_steps: None,
        latest_generation: None,
        // A flat workflow claim is no `workflows` row, so no workflow
        // reference names it, and it carries no portability marker.
        references: None,
        plan_gaps: None,
        portability: None,
        space: None,
        candidate_state: None,
    })
}

/// A flat workflow claim's run counters `(use_count, success_count)`: every
/// `behavioral_executions` row recorded for it, and the successful ones, as
/// `viewer` reads them (backlog b2ac99f2).
///
/// A flat workflow claim is signed, immutable content, so a counter kept
/// inside that content can never move: `report_workflow_outcome` used to add
/// one to the content's `use_count` for its answer and persist nothing, so
/// every flat workflow reported `use_count` 0 in `find_workflow` and
/// `total_uses` 1 on every report. Each flat report records one
/// `behavioral_executions` row keyed on the claim id (MCP best-effort after
/// its commit, REST in the same transaction), so that table is the persisted
/// history both readers now count. Run it on `viewer`'s STAMPED
/// connection (the callee's parent filter and the table's row security).
///
/// The read runs in its own savepoint (`conn` is inside the caller's
/// transaction), and both callers treat a failure as best-effort: a failed
/// read rolls back to the savepoint only, so it neither aborts the report's
/// outcome write nor leaves the caller's transaction failed for the reads
/// that follow it.
async fn flat_workflow_run_counts(
    conn: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    workflow_id: uuid::Uuid,
) -> Result<(i64, i64), epigraph_db::DbError> {
    use sqlx::Acquire;
    let mut sp = conn.begin().await?;
    match BehavioralExecutionRepository::success_stats(&mut *sp, viewer, workflow_id, i64::MAX)
        .await
    {
        Ok((successes, total)) => {
            sp.commit().await?;
            Ok((total, successes))
        }
        Err(e) => {
            // Dropping `sp` would roll back too; roll back explicitly so the
            // caller's transaction is usable before this returns.
            let _ = sp.rollback().await;
            Err(e)
        }
    }
}

/// Build `index_outcome`'s companion claim (backlog c276b834, ruling
/// c31db63d option b) BEFORE the report's transaction opens: its content from
/// the reporter's own `outcome_details` and execution-log `actual` text only,
/// authored by the reporter, signed by this server, and its vector generated
/// best-effort. `None` when `index_outcome` is false. Its owner and
/// visibility (the reporter's default, as `submit_claim` resolves it) and the
/// operator-grant refusal are `write_outcome_companion`'s, on the report's
/// transaction after an idempotency replay has answered, so a replayed key
/// returns the stored result whatever the reporter's default is now.
async fn prepare_outcome_companion(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    auth: Option<&epigraph_auth::AuthContext>,
    params: &ReportWorkflowOutcomeParams,
) -> Result<Option<epigraph_service::workflow_outcome::OutcomeCompanion>, McpError> {
    use epigraph_service::workflow_outcome as wo;
    if !params.index_outcome {
        return Ok(None);
    }
    let author = server.write_identity(auth, viewer).await?.agent_id();
    let steps: Vec<wo::CompanionStep<'_>> = params
        .execution_log
        .iter()
        .map(|s| wo::CompanionStep {
            step_index: s.step_index,
            actual: &s.actual,
            deviated: s.deviated,
            deviation_reason: s.deviation_reason.as_deref(),
        })
        .collect();
    let content = wo::companion_content(
        params.success,
        chrono::Utc::now().date_naive(),
        &params.outcome_details,
        &steps,
    );
    let embedding = match server.embedder.generate(&content).await {
        Ok(v) => Some(pgvector_literal(&v)),
        Err(e) => {
            tracing::warn!("outcome companion embedding failed (stored unembedded): {e}");
            None
        }
    };
    let signer_id = server.signer_agent_id().await?;
    Ok(Some(wo::OutcomeCompanion {
        claim: wo::companion_claim(
            content,
            author,
            server.signer.public_key(),
            Some(&server.signer),
        ),
        signer_id: Some(signer_id),
        embedding,
    }))
}

pub async fn report_workflow_outcome(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: ReportWorkflowOutcomeParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    let workflow_id = parse_uuid(&params.workflow_id)?;

    // `store_workflow` was migrated to the hierarchical ingest pipeline, so
    // workflow_ids it returns are rows in the `workflows` table — NOT claim
    // ids. Probe `workflows` first; if the id lives there, delegate to the
    // hierarchical outcome path. Falls through to the legacy claims-table
    // flat-workflow path only when the id is not a hierarchical workflow
    // (preserves backward-compat for the ~144 legacy flat-workflow claims).
    //
    // Read as the CALLER (ruling R-74, migration 183): a `workflows` row
    // declared into a group the caller does not read routes exactly as an
    // unknown id does, and a member's row routes to the hierarchical path. A
    // server with no `ScopedPool` is refused here with nothing read (backlog
    // 4cbd4192): it used to probe its raw pool, where the application role
    // admits public rows only and a member's own row would route as unknown.
    let is_hierarchical: bool = {
        let mut read = server.read_as(viewer, "report_workflow_outcome").await?;
        let readable =
            epigraph_db::WorkflowRepository::viewer_reads_row(&mut read, viewer, workflow_id)
                .await
                .map_err(internal_error)?;
        read.commit().await.map_err(internal_error)?;
        readable
    };

    if is_hierarchical {
        let companion = prepare_outcome_companion(server, viewer, auth, &params).await?;
        let edge_key = match companion {
            Some(_) => Some(server.edge_signing_key().await?),
            None => None,
        };
        // Map flat StepExecution → HierarchicalStepExecution (identical
        // field shape; the two structs exist only because each tool owns
        // its own JsonSchema-derived params type).
        let step_executions: Vec<crate::types::HierarchicalStepExecution> = params
            .execution_log
            .iter()
            .map(|s| crate::types::HierarchicalStepExecution {
                step_index: s.step_index,
                planned: s.planned.clone(),
                actual: s.actual.clone(),
                deviated: s.deviated,
                deviation_reason: s.deviation_reason.clone(),
            })
            .collect();
        // Resolved through the caller's viewer on a stamped transaction, so a
        // member reads its group's private steps (see the callee).
        return crate::tools::workflow_hierarchical::do_report_hierarchical_outcome_with_embedder(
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
            &step_executions,
            params.quality,
            params.goal_text.as_deref(),
            None,
            crate::tools::workflow_hierarchical::OutcomeReportMeta {
                outcome_details: &params.outcome_details,
                idempotency_key: params.idempotency_key.as_deref(),
                metrics: params.metrics.as_ref(),
                companion: companion.as_ref().map(|companion| {
                    crate::tools::workflow_hierarchical::CompanionWrite {
                        companion,
                        edge_key,
                    }
                }),
                run_id: None,
            },
        )
        .await;
    }

    // A legacy flat workflow claim has no report row to key a retry on. Refuse
    // a key rather than accept it and still count the retry (backlog 9928b61f).
    // Worded for an unknown id too: this runs before the claim lookup.
    if params.idempotency_key.is_some() {
        return Err(invalid_params(format!(
            "workflow {workflow_id} is not a workflows-table id you can read; \
             `idempotency_key` is supported for workflows-table ids only"
        )));
    }
    // Per-run metrics live on the hierarchical report row (migration 418); a
    // flat claim has none, so refuse them rather than drop them (backlog
    // 4a338576). Before any write, like the key refusal above.
    if params.metrics.is_some() {
        return Err(invalid_params(format!(
            "workflow {workflow_id} is not a workflows-table id you can read; \
             `metrics` is supported for workflows-table ids only"
        )));
    }

    // `index_outcome`'s companion, built before the transaction (backlog
    // c276b834); written in it, below.
    let companion = prepare_outcome_companion(server, viewer, auth, &params).await?;

    // Author = the request's principal (batch H-b, D1); signer = this server.
    let author = server.write_identity(auth, viewer).await?;
    let agent_id = author.agent_id();
    let signer_typed = AgentId::from_uuid(server.signer_agent_id().await?);
    let pub_key = server.signer.public_key();

    let quality = params
        .quality
        .unwrap_or(if params.success { 1.0 } else { 0.0 });

    // Create evidence from execution log
    let evidence_text = serde_json::to_string_pretty(&serde_json::json!({
        "success": params.success,
        "outcome_details": params.outcome_details,
        "execution_log": params.execution_log,
        "quality": quality,
    }))
    .map_err(internal_error)?;

    let evidence_hash = ContentHasher::hash(evidence_text.as_bytes());
    // `Evidence::agent_id` is `evidence.signer_id`: this server signs it.
    let mut evidence = Evidence::new(
        signer_typed,
        pub_key,
        evidence_hash,
        EvidenceType::Observation {
            observed_at: chrono::Utc::now(),
            method: "workflow_execution".to_string(),
            location: None,
        },
        Some(evidence_text),
        epigraph_core::ClaimId::from_uuid(workflow_id),
    );
    evidence.signature = Some(
        server
            .signer
            .sign_entity(epigraph_crypto::SignedEntity::Evidence, &evidence_hash),
    );

    // ── HISTORY: WHY THE EVIDENCE WRITE WAS ONCE LEFT UNSTAMPED ─────────
    //
    // Superseded by the D2 block below, which stamps it; kept because the
    // measurement is what D2 had to answer. Same site, same argument and the same
    // measurement as `tools::claims::update_with_evidence`, which was unstamped
    // for this reason earlier in this branch. `evidence` is tier-A under migration 077's strict
    // `WITH CHECK (owner_group_id = ANY(epigraph_writable_groups()))`, so on the
    // unstamped pool this INSERT is refused on a cleanly-migrated schema — and
    // that refusal is currently the tool's WHOLE outcome, because nothing has
    // been written before it.
    //
    // Stamping it cannot make this tool whole, and the obstruction is structural:
    // migration 046 gives `mass_functions.evidence_id` a FK to `evidence(id)`, and
    // `ds_auto::auto_wire_ds_update` below runs on a SIBLING pool connection that
    // cannot see an uncommitted row. So a stamped evidence INSERT is forced to
    // COMMIT ON ITS OWN, and the DS wiring that follows is itself unconverted —
    // it writes `claim_frames`, which carries no orphan `*_privacy` policy and is
    // therefore refused on BOTH configurations.
    //
    // MEASURED with the real binary over a unix socket as `epigraph_app`
    // (`rolbypassrls = false`), on a legacy flat workflow claim owned by the MCP
    // server agent's own group — the only ownership shape this stamp could ever
    // serve — via `scripts/e2e/probe-workflow.sh`:
    //
    //   CONFIG A, stamped:   `evidence_rows=1`, then
    //                        `assign_claim: … row-level security policy for table
    //                        "claim_frames"`.            ← committed orphan
    //   CONFIG A, unstamped: `evidence_rows=0`, and
    //                        `… policy for table "evidence"`. ← clean refusal
    //   CONFIG B, either:    `evidence_rows=1`, then the same `claim_frames`
    //                        failure.                     ← the stamp changes nothing
    //
    // So the stamp buys nothing on either configuration and, on the one this
    // programme exists to make reachable, trades a clean refusal for a committed
    // orphan. (An earlier form of this note also called it a retry amplifier,
    // on the premise that a fresh `EvidenceId` plus no `ON CONFLICT` appends a
    // row per retry. That is wrong for an IDENTICAL retry: `content_hash` is
    // `blake3(evidence_text)`, a deterministic serialization of the call's
    // arguments, and the same-owner evidence de-duplication
    // (`EvidenceRepository::create`) refuses it. Only a retry with different
    // arguments adds a row. See `tools::claims::update_with_evidence`, where the
    // same correction is measured.) Re-adding the stamp belongs in D2, which has
    // to put evidence → BBA → truth_value into one unit anyway.
    //
    // ── D2 lands here too: evidence -> BBA -> truth_value, ONE STAMPED UNIT ──
    //
    // "the DS wiring that follows is itself unconverted" and "a SIBLING pool
    // connection that cannot see an uncommitted row" were both true and are both
    // now false. `ds_auto::auto_wire_ds_update` takes a connection, so it runs on
    // THIS transaction, and migration 046's FK from `mass_functions.evidence_id`
    // is checked against this transaction's own snapshot — an uncommitted evidence
    // row in the same transaction satisfies it. The stamped INSERT is therefore no
    // longer forced to commit alone, which removes the objection: nothing commits
    // unless everything does, so a failed call leaves no BBA-less evidence row
    // behind to make the evidence de-duplication refuse the identical
    // retry that would land it.
    let mut tx =
        crate::claim_helper::begin_author_stamped_tx(server, author, "report_workflow_outcome")
            .await?;

    // The companion's lock, before any row lock below.
    if let Some(companion) = companion.as_ref() {
        epigraph_service::workflow_outcome::lock_outcome_companion(
            &mut tx,
            companion.claim.agent_id.as_uuid(),
            &companion.claim.content,
        )
        .await
        .map_err(crate::errors::from_service)?;
    }

    // Before the first read, as `update_with_evidence` takes it.
    epigraph_db::MassFunctionRepository::lock_claim_for_refold(&mut tx, viewer, workflow_id)
        .await
        .map_err(internal_error)?;

    // ── MIGRATION 114: A NON-OWNER REPORTING ON A PUBLIC WORKFLOW CLAIM ──
    //
    // Most legacy flat workflow claims are public and owned by a group no
    // reporting agent can write (the world group). As in
    // `tools::claims::update_with_evidence`: the outcome evidence and its BBA
    // are the caller's own rows (the `<table>_attach_writer` trigger owns them
    // by the caller's group, public), the DS cache is refreshed through the
    // audited definer path inside `update_claim_belief`, and the claim ROW is
    // not written -- its `truth_value` stays its owner's (`truth_written =
    // false`). Asked on THIS stamped transaction, so "can read" and "can write"
    // are the session's own answers.
    //
    // The claim itself is read on the same stamped transaction through the
    // caller's viewer (not on `server.pool`, an unstamped application
    // connection in production that sees no group-private row), so a caller's
    // OWN group-private workflow claim is found, and an unreadable one answers
    // exactly as a missing one.
    let claim = ClaimRepository::get_by_id(
        &mut *tx,
        viewer,
        epigraph_core::ClaimId::from_uuid(workflow_id),
    )
    .await
    .map_err(internal_error)?
    .ok_or_else(|| {
        invalid_params(format!(
            "workflow {workflow_id} not found in `workflows` or `claims` tables"
        ))
    })?;
    let foreign_claim =
        epigraph_db::repos::foreign_attach::is_foreign_public_claim(&mut tx, workflow_id)
            .await
            .map_err(internal_error)?;

    // The evidence's edge to the workflow claim, in this transaction, in the
    // direction its BBA is filed below (`success` supports, a failure refutes;
    // backlog 2d60f619).
    EvidenceRepository::create(
        &mut *tx,
        &evidence,
        epigraph_db::EvidenceEdge::new(Some(server.edge_signing_key().await?), params.success),
    )
    .await
    // The same report twice is the caller's repeat, not a server fault.
    .map_err(|e| {
        crate::tools::claims::repeated_evidence_refusal(
            &e,
            workflow_id,
            "This outcome is already recorded; to record another run, say what differed in it",
        )
        .unwrap_or_else(|| internal_error(e))
    })?;

    let before = claim.truth_value.value();

    // CDST update: replace Bayesian update with calibration-weighted DS combination.
    // quality is the confidence signal; success determines supports/refutes direction.
    // `quality` is the REPORTING agent's own number, so its BBA is an agent
    // assessment (backlog 331f7e57), weighted as testimony, not as the
    // `observation` its evidence row above is typed (that tag describes the
    // row). The served calibration (`CALIBRATION_PATH`, else the compiled-in
    // copy), never a cwd file with a 0.7 fallback (backlog d83b998a).
    let weight = epigraph_engine::calibration::agent_assessment_weight();
    let ds = ds_auto::auto_wire_ds_update(
        &mut tx,
        viewer,
        workflow_id,
        agent_id,
        quality,
        weight,
        params.success,
        Some(epigraph_engine::calibration::AGENT_ASSESSMENT_EVIDENCE_TYPE),
        Some(evidence.id.as_uuid()), // unique perspective per evidence submission
        !foreign_claim, // seed the authored truth_value only on a claim this caller writes
    )
    .await
    .map_err(internal_error)?;

    // The workflow claim's Beta-Bernoulli track and its DS-vs-Bayesian
    // divergence row (backlog d3648d3c), kept exactly as
    // `update_with_evidence` keeps them after the same `ds_auto` update: the
    // outcome BBA (stored under this call's own evidence perspective, so it is
    // always a new row and always counted) moves the track on hypothesis 0,
    // and the row records this call's BetP against the posterior on the
    // cache's frame. A failed outcome's BBA sits on FALSE, so all its
    // non-conflict mass goes to beta. Best-effort, under savepoints; a cold
    // start records no row (`epigraph_engine::ds_divergence`).
    epigraph_engine::ds_divergence::track_counted_bba(
        &mut tx,
        viewer,
        epigraph_engine::ds_divergence::CountedBba {
            claim_id: workflow_id,
            frame_id: ds.frame_id,
            bba: &ds.evidence_bba,
            hypothesis_index: Some(0),
            pignistic_prob: Some(ds.pignistic_prob),
        },
        "report_workflow_outcome",
    )
    .await
    .map_err(internal_error)?;

    // Derive truth_value from CDST pignistic probability. `UPDATE claims`, and it
    // commits in the SAME stamped transaction as the evidence INSERT and the DS
    // wiring above — there is no longer an unstamped write before it, and no
    // self-committing unit of its own. It is the tool's last HARD write: what
    // follows the commit is `BehavioralExecutionRepository::create`, which is
    // warn-only and runs on a fresh transaction on the same author stamp
    // (`behavioral_executions` is under FORCEd row security since migration
    // 240, keyed on its workflow's tenancy).
    // After the DS wiring necessarily, because the value comes from it.
    //
    // MIGRATION 114: skipped for a public workflow claim this caller does not
    // own (see `foreign_claim` above); `truth_after` then reports the
    // unchanged value.
    let after = if foreign_claim {
        claim.truth_value
    } else {
        TruthValue::clamped(ds.pignistic_prob)
    };
    if !foreign_claim {
        ClaimRepository::update_truth_value_conn(
            &mut tx,
            epigraph_core::ClaimId::from_uuid(workflow_id),
            after,
        )
        .await
        .map_err(internal_error)?;
    }
    // The run counters this call answers (`total_uses`, `success_rate`): the
    // workflow's persisted runs before this report
    // (`flat_workflow_run_counts`, backlog b2ac99f2), read on this stamped
    // transaction, plus this report, whose run row is written below. Best
    // effort, like that run row: a failed read costs the answer's counters,
    // never the outcome this transaction records.
    let (prior_uses, prior_successes) = flat_workflow_run_counts(&mut tx, viewer, workflow_id)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(workflow_id = %workflow_id, "flat workflow run counts failed: {e}");
            (0, 0)
        });
    let use_count = prior_uses + 1;
    let success_count = prior_successes + i64::from(params.success);
    // The reporter's companion claim (backlog c276b834), in this transaction:
    // a refusal rolls the evidence and the truth update back with it.
    let outcome_claim_id = match companion.as_ref() {
        Some(companion) => Some(
            epigraph_service::workflow_outcome::write_outcome_companion(
                &mut tx,
                viewer,
                companion,
                workflow_id,
                Some(server.edge_signing_key().await?),
                "report_workflow_outcome",
            )
            .await
            .map_err(crate::errors::from_service)?,
        ),
        None => None,
    };
    tx.commit().await.map_err(internal_error)?;

    // ── Behavioral execution row (best-effort) ──────────────────────────
    // Derive goal text: prefer agent-supplied, fall back to workflow claim goal.
    let (parsed_goal, _, _, _) = parse_workflow_content(&claim.content);
    let behavioral_goal = params.goal_text.unwrap_or(parsed_goal);

    // Derive step-level data from execution log
    let deviation_count = params.execution_log.iter().filter(|s| s.deviated).count() as i32;
    let total_steps = params.execution_log.len() as i32;
    let tool_pattern: Vec<String> = params
        .execution_log
        .iter()
        .map(|s| s.planned.clone())
        .collect();
    let step_beliefs: serde_json::Value = params
        .execution_log
        .iter()
        .enumerate()
        .map(|(i, s)| {
            (
                i.to_string(),
                serde_json::json!({
                    "deviated": s.deviated,
                    "deviation_reason": s.deviation_reason,
                }),
            )
        })
        .collect::<serde_json::Map<String, serde_json::Value>>()
        .into();

    // Embed the goal text for affinity matching
    let goal_embedding_pgvec = match server.embedder.generate(&behavioral_goal).await {
        Ok(vec) => Some(pgvector_literal(&vec)),
        Err(e) => {
            tracing::warn!("behavioral goal embedding failed: {e}");
            None
        }
    };

    let behavioral_row = epigraph_db::BehavioralExecutionRow {
        id: uuid::Uuid::new_v4(),
        workflow_id,
        goal_text: behavioral_goal,
        success: params.success,
        step_beliefs,
        tool_pattern,
        quality: Some(quality),
        deviation_count,
        total_steps,
        created_at: chrono::Utc::now(),
        step_claim_id: None,
        run_label: None,
    };

    // On the author's stamp (migration 240): the row takes the workflow
    // claim's tenancy under FORCEd row security, and its INSERT policy admits
    // it only for a session that reads the claim. On the raw pool (an
    // unstamped session, which reads public rows only) a member's run of its
    // own group-private workflow was refused and only logged. A fresh
    // transaction after the commit above, so the embedder call stays out of
    // that one; still best-effort.
    let recorded = async {
        let mut run_tx =
            crate::claim_helper::begin_author_stamped_tx(server, author, "report_workflow_outcome")
                .await
                .map_err(|e| e.message.to_string())?;
        BehavioralExecutionRepository::create(
            &mut *run_tx,
            behavioral_row,
            goal_embedding_pgvec.as_deref(),
        )
        .await
        .map_err(|e| e.to_string())?;
        run_tx.commit().await.map_err(|e| e.to_string())
    }
    .await;
    if let Err(e) = recorded {
        tracing::warn!(workflow_id = %workflow_id, "behavioral execution write failed: {e}");
    }

    success_json(&ReportWorkflowOutcomeResponse {
        workflow_id: workflow_id.to_string(),
        evidence_id: evidence.id.as_uuid().to_string(),
        truth_before: before,
        truth_after: after.value(),
        truth_written: !foreign_claim,
        cache_written: ds.cache_written,
        total_uses: use_count,
        success_rate: if use_count > 0 {
            success_count as f64 / use_count as f64
        } else {
            0.0
        },
        warning: (!ds.cache_written).then(|| {
            format!(
                "workflow claim {workflow_id}'s cached belief was NOT updated: it is carried on \
                 another frame (or on an older cache with no recorded frame), which a non-owner \
                 does not re-point. The outcome evidence and its BBA are stored."
            )
        }),
        outcome_claim_id: outcome_claim_id.map(|id| id.to_string()),
    })
}

pub async fn deprecate_workflow(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    params: DeprecateWorkflowParams,
    auth: Option<&epigraph_auth::AuthContext>,
) -> Result<CallToolResult, McpError> {
    let workflow_id = parse_uuid(&params.workflow_id)?;
    let cascade = params.cascade.unwrap_or(false);
    let caller = server.write_identity(auth, viewer).await?;

    let mut deprecated_ids = Vec::new();

    // ── THE FLAT PATH: ONE AUTHOR-STAMPED TRANSACTION ───────────────────
    //
    // `deprecate_claim` is an `UPDATE claims`, so `claims_tenancy`'s WITH CHECK
    // governs it and an unstamped session is refused with `42501`. The cascade
    // makes that worse than a single refusal: it walks a tree deprecating one
    // claim at a time, so a refusal partway through used to leave a HALF-
    // DEPRECATED hierarchy — some variants flipped, some still current, and
    // `find_workflow_hierarchical` returning the ones that were missed.
    //
    // THE STAMP IS LOAD-BEARING, AND THAT IS MEASURED RATHER THAN ARGUED.
    //
    // A review finding held that this conversion is INERT for its own target
    // population, because every workflow claim is authored by the
    // `workflow-ingest-system` agent while this tool stamps from
    // `server.agent_id()`. The authorship half is correct —
    // `epigraph_ingest_executor::execute_workflow_ingest_plan` resolves
    // `get_or_create_system_agent` and passes that id to
    // `create_with_id_if_absent` — but the population half does not survive
    // measurement. Taken as `epigraph_app` (`rolbypassrls = false`) with the real
    // binary over a unix socket, via `scripts/e2e/probe-workflow.sh`, on a
    // cleanly-migrated schema, differing only in the binary:
    //
    //   flat workflow claim owned by the server agent's OWN group
    //     stamped   -> succeeds, `is_current = false`
    //     unstamped -> `new row violates row-level security policy for table
    //                   "claims"`, `is_current = true`
    //   the same claim owned by a FOREIGN group
    //     stamped   -> refused;  unstamped -> refused
    //
    // Revert the stamp and the write fails; restore it and the write lands. On
    // CONFIG B both binaries succeed, so production sees no change.
    //
    // WHY THE FOREIGN CASE IS NOT THE ANSWER HERE. The reviewer reached it with
    // raw SQL. Through the tool it is not reachable: `store_workflow` returns a
    // `workflows` ROW id, and `find_workflow` and `find_workflow_hierarchical`
    // both return that same id (MEASURED: the id they returned was present in
    // `workflows` and absent from `claims`). No discovery tool in this surface
    // hands `deprecate_workflow` a system-agent-owned CLAIM id.
    //
    // A HIERARCHICAL workflow id (a `workflows` row, not a claim) used to run
    // this same path: `deprecate_claim` matched zero rows, the thesis, phase and
    // step claims stayed current, and the id was reported as deprecated anyway.
    // It now takes `deprecate_hierarchical_workflow` below (U017; backlog
    // fe874d2a), on the caller's own stamp, behind the workflow
    // authority rule. The dispatch is by what the id IS: a claim this caller
    // can read takes this path (flat first, so an id that is both keeps
    // today's behaviour), else a `workflows` row takes the hierarchical one,
    // else nothing was deprecated and the call says so.
    //
    // TWO AUTHORITIES IN ONE LOOP, AND THEY NAME ONE PRINCIPAL. The stamp is
    // `write_identity`'s: the token's principal over authenticated HTTP (batch
    // H-b), this server's own agent on stdio. The traversal below splices the
    // caller's `viewer` (the read authority), which `write_identity` has
    // already checked names the same principal. So over HTTP the UPDATE reaches
    // only rows the caller's groups may write (`claims_tenancy`'s USING side
    // filters any other row to zero rows, silently, with no `42501`), and the
    // cascade enumerates only children the caller can read; on stdio both are
    // the server agent. (This paragraph used to say the session GUCs carried
    // the SERVER agent's groups on every transport; that predates
    // `write_identity`, and U017's council caught the stale claim.) The
    // `viewer.splice` label oracle below is filtered rather than exempted so a
    // child the caller cannot read is never cascaded into.
    //
    // The traversal reads run on the same stamped connection as the writes, which
    // is the correct direction: an unstamped read returns FEWER rows, so a
    // cascade planned on one connection and executed on another could silently
    // skip a child it was entitled to deprecate.
    let mut tx =
        crate::claim_helper::begin_author_stamped_tx(server, caller, "deprecate_workflow").await?;

    // DISPATCH. The claim read uses the CALLER's viewer, the read authority
    // the cascade below already uses. An id the caller cannot read is an
    // error, not a reported deprecation. The caller-stamped UPDATE that used
    // to run on it was USING-filtered to zero rows, yet the id was listed
    // (pinned by `an_unreadable_flat_claim_is_an_error_not_a_deprecation`).
    // Since ownership P1 the flat path retires only a `workflow`-labelled claim
    // (as the HTTP twin always required) and only for a live ADMIN of its
    // owner group: deprecation is a retirement (`flat_workflow_admin`). A
    // readable claim that is not a workflow is refused, nothing written.
    // The existence check runs on the same caller-stamped transaction:
    // `workflows` has row security keyed on the plan's tenancy (migration
    // 183), so a row declared into a group the caller does not read is
    // answered like an unknown id.
    let is_claim = ClaimRepository::get_by_id(
        &mut *tx,
        viewer,
        epigraph_core::ClaimId::from_uuid(workflow_id),
    )
    .await
    .map_err(internal_error)?
    .is_some()
        && is_workflow_claim(&mut tx, viewer, workflow_id).await?;
    if !is_claim {
        let is_row = epigraph_db::WorkflowRepository::exists(&mut *tx, workflow_id)
            .await
            .map_err(internal_error)?;
        let readable_claim = ClaimRepository::get_by_id(
            &mut *tx,
            viewer,
            epigraph_core::ClaimId::from_uuid(workflow_id),
        )
        .await
        .map_err(internal_error)?
        .is_some();
        tx.rollback().await.map_err(internal_error)?;
        if !is_row {
            if readable_claim {
                return Err(crate::errors::invalid_params(format!(
                    "claim {workflow_id} carries no `workflow` label: deprecate_workflow retires \
                     workflows only. Nothing was written."
                )));
            }
            return Err(deprecate_target_not_found(workflow_id));
        }
        return deprecate_hierarchical_workflow(
            server,
            viewer,
            auth,
            caller,
            workflow_id,
            cascade,
            params,
        )
        .await;
    }

    // WHAT IS RETIRED: the target and, with `cascade`, every descendant the
    // caller can read. The whole set is collected before any write.
    let mut targets = vec![workflow_id];
    if cascade {
        // A5: Walk both 'supersedes' and 'variant_of' edges, but only
        // deprecate workflow-labeled claims to avoid corrupting regular
        // claim-version supersedes chains.
        const DESCENDANT_REL: &[&str] = &["variant_of", "supersedes"];

        // The clock `EDGE_IN_FORCE` reads, for the withdrawn links below.
        let now = EdgeRepository::db_now(&mut *tx)
            .await
            .map_err(internal_error)?;

        let mut visited: std::collections::HashSet<uuid::Uuid> = std::collections::HashSet::new();
        visited.insert(workflow_id);
        let mut queue = vec![workflow_id];
        while let Some(current) = queue.pop() {
            // PROPAGATED, not swallowed. This read was `.unwrap_or_default()`
            // before the branch, and on `&server.pool` that was harmless: the
            // target's deprecation had already autocommitted and a failed read
            // merely skipped the children. INSIDE the transaction the same swallow
            // is a poison pill, and the failure it produces is WORSE than the
            // `25P02` one might expect.
            //
            // MEASURED, by dropping `edges` inside a `#[sqlx::test]` database and
            // calling this tool with `cascade: true` on the swallowing revision:
            //
            //     {"deprecated_ids": ["dc975b42-…"], "reason": "cascade read failure"}
            //     is_error: false
            //
            // — success, with nothing written. The mechanism is PostgreSQL's, not
            // sqlx's: after an error inside a transaction block, `COMMIT` is
            // accepted and returns the `ROLLBACK` command tag rather than an error
            // (verified directly: `BEGIN; INSERT…; SELECT FROM <missing>; COMMIT;`
            // leaves zero rows and raises nothing on the COMMIT). So the swallow
            // aborts the transaction, the loop exits with an empty edge list,
            // `tx.commit()` returns `Ok`, and the tool reports a deprecation that
            // was discarded in full. A caller cannot tell, and neither can a log.
            //
            // That is the failure mode #494's SAVEPOINT discipline exists to
            // prevent (`EventRepository::publish_or_log_conn` opens one;
            // `create_or_get`'s duplicate-key re-find opens one). A SAVEPOINT would
            // work here too, but propagation is the better answer for THIS read: a
            // savepoint preserves the "skip the children" behaviour, and that
            // behaviour was only ever an accident of running outside a transaction.
            // A cascade that cannot enumerate its children has not completed.
            let edges = EdgeRepository::get_by_target(&mut *tx, viewer, current, "claim")
                .await
                .map_err(internal_error)?;

            for edge in edges {
                if !DESCENDANT_REL.contains(&edge.relationship.as_str()) {
                    continue;
                }
                // A withdrawn link makes nothing a descendant, as in REST's
                // `WorkflowRepository::find_descendants`: the claim behind it
                // is neither retired nor able to refuse the cascade.
                if edge.retired_at(now) {
                    continue;
                }
                let child_id = edge.source_id;
                // Workflow-labelled claims only. A child the caller cannot
                // read answers false here too, so it is neither retired nor
                // named: hidden reads as missing.
                if !is_workflow_claim(&mut tx, viewer, child_id).await? {
                    continue;
                }
                if visited.insert(child_id) {
                    targets.push(child_id);
                    queue.push(child_id);
                }
            }
        }
    }

    // A retirement: a live ADMIN of the owner group of EVERY claim it retires
    // (ownership P1), and of the live row sharing its id, checked over the whole
    // set on this transaction before any write. One descendant the caller does
    // not administer refuses the whole call and names itself, as over REST
    // (operator ruling 18bc6ffd): a lineage is never retired in part.
    for id in &targets {
        flat_workflow_admin(&mut tx, viewer, caller, *id).await?;
    }

    for id in &targets {
        // Deprecate the claim (A4: also set is_current = false).
        // `deprecate_claim_if_current` ALSO nulls both embedding columns in the
        // same statement — required by CLAUDE.md "Embedding policy → Cleanup
        // paths" so the deprecated workflow drops out of semantic recall and does
        // not inflate the `stale_present` audit count — and matches only a row
        // that is still current, so a re-run reports nothing.
        let claim_rows = ClaimRepository::deprecate_claim_if_current(
            &mut *tx,
            epigraph_core::ClaimId::from_uuid(*id),
        )
        .await
        .map_err(deprecate_write_error)?;
        // Mirror onto the hierarchical `workflows` row (no-op when this
        // workflow has only a flat-claim representation). Without this,
        // `find_workflow_hierarchical` keeps returning the deprecated row.
        // `workflows` has row security since migration 183, and since 237 its
        // UPDATE reaches only a row whose owner group this stamp WRITES; any other
        // row matches nothing here, without an error. It is in the transaction so
        // the two halves of one deprecation cannot land apart: a row this caller
        // READS that matched nothing and is not already deprecated refuses the
        // whole call (`refuse_a_live_row_left_behind`) instead of committing the
        // claim's half alone. A row it cannot read was never written on this
        // stamp, before 237 either, and reads here as a flat-only id.
        // The row's lifecycle is `retired_at` (migration 364, backlog 99f6dd92);
        // its `truth_value` is belief and is not written.
        let row_rows = epigraph_db::WorkflowRepository::retire_if_live(&mut *tx, *id)
            .await
            .map_err(deprecate_write_error)?;
        if row_rows == 0 {
            refuse_a_live_row_left_behind(&mut tx, *id, None).await?;
        }
        // REPORT ONLY WHAT CHANGED (U017). The id used to be listed whether or
        // not anything was written.
        if claim_rows > 0 || row_rows > 0 {
            deprecated_ids.push(id.to_string());
        }
    }

    tx.commit().await.map_err(internal_error)?;

    success_json(&DeprecateWorkflowResponse {
        deprecated_ids,
        retired_claim_ids: Vec::new(),
        kept_shared_claim_ids: Vec::new(),
        reason: params.reason,
    })
}

/// Whether claim `id` carries the `workflow` label, as `viewer` reads it on
/// `tx` (false for a claim it cannot read).
///
/// PR-09: a label-membership oracle over an id. Filtered rather than exempted:
/// a claim the viewer cannot read must not be deprecated, cascaded into or
/// named, and `unwrap_or(false)` already means "not a workflow, skip".
async fn is_workflow_claim(
    tx: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    id: uuid::Uuid,
) -> Result<bool, McpError> {
    let sql = viewer.splice(
        "SELECT 'workflow' = ANY(c.labels) FROM claims c \
         WHERE c.id = $1 /* {VISIBILITY:c} */",
        2,
    );
    let mut q = sqlx::query_scalar(&sql).bind(id);
    if let Some(g) = viewer.group_bind() {
        q = q.bind(g);
    }
    Ok(q.fetch_optional(&mut *tx)
        .await
        .map_err(internal_error)?
        .unwrap_or(false))
}

/// Whether `caller` is a live ADMIN of `group` on `tx`
/// (`owner_group_control_conn` at `ControlVerb::Content`).
async fn admins_group(
    tx: &mut sqlx::PgConnection,
    caller: crate::write_identity::WriteIdentity,
    group: uuid::Uuid,
) -> Result<bool, McpError> {
    let held = epigraph_db::GroupMembershipRepository::owner_group_control_conn(
        tx,
        caller.agent_id(),
        group,
        epigraph_db::ControlVerb::Content,
    )
    .await
    .map_err(internal_error)?;
    Ok(epigraph_db::Control::Admin.admits(held))
}

/// The owner group of the LIVE hierarchical `workflows` row sharing id `id`,
/// as `tx`'s stamp reaches it (the reach `retire_if_live` has), when it is
/// another group than `claim_group`; `None` when there is no such row. A flat
/// deprecation mirrors onto that row, and retiring it is a retirement of THAT
/// group's workflow (ownership P1), so the claim's group never vouches for it.
async fn live_row_group_other_than(
    tx: &mut sqlx::PgConnection,
    id: uuid::Uuid,
    claim_group: uuid::Uuid,
) -> Result<Option<uuid::Uuid>, McpError> {
    let Some((_, row_group)) = epigraph_db::WorkflowRepository::tenancy_of(&mut *tx, id)
        .await
        .map_err(internal_error)?
    else {
        return Ok(None);
    };
    if row_group == claim_group {
        return Ok(None);
    }
    let live = matches!(
        epigraph_db::WorkflowRepository::retired_at_of(&mut *tx, id)
            .await
            .map_err(internal_error)?,
        Some(None)
    );
    Ok(live.then_some(row_group))
}

/// The flat path's authority over the workflow claim `id`, the target or a
/// cascaded descendant (ownership P1): deprecation is a retirement, so a live ADMIN of the claim's owner group,
/// and of the owner group of the live hierarchical row sharing its id when
/// that row is another group's (`live_row_group_other_than`). There is no
/// other arm: a `claims:admin` token is not consulted and the refusal offers
/// none (operator ruling 99bf36ee), so this does not go through
/// `tools::claims::require_owner_or_admin`, whose refusals do.
async fn flat_workflow_admin(
    tx: &mut sqlx::PgConnection,
    viewer: &epigraph_db::visibility::Viewer,
    caller: crate::write_identity::WriteIdentity,
    id: uuid::Uuid,
) -> Result<(), McpError> {
    let Some((_, _, group)) = ClaimRepository::tenancy_of_conn(&mut *tx, viewer, &[id])
        .await
        .map_err(internal_error)?
        .into_iter()
        .next()
    else {
        return Err(deprecate_target_not_found(id));
    };
    if !admins_group(tx, caller, group).await? {
        return Err(crate::errors::flat_workflow_not_admin(
            id,
            format!(
                "workflow claim {id}: caller agent {} is no live admin of its owner group \
                 {group}. Deprecating a workflow is a retirement and requires a live admin of \
                 the owner group of every claim it deprecates. Nothing was written.",
                caller.agent_id()
            ),
        ));
    }
    match live_row_group_other_than(tx, id, group).await? {
        Some(row_group) if !admins_group(tx, caller, row_group).await? => {
            Err(crate::errors::flat_workflow_not_admin(
                id,
                format!(
                    "workflow {id}: caller agent {} is no live admin of its hierarchical row's \
                     owner group. Deprecating a workflow retires the row that shares its id, \
                     which requires a live admin of that row's owner group. Nothing was written.",
                    caller.agent_id()
                ),
            ))
        }
        _ => Ok(()),
    }
}

/// `deprecate_workflow`'s answer when row security refuses one of its writes
/// (backlog ab353d54): an UNCODED `42501` from a deprecation UPDATE (the
/// claims tenancy policy's WITH CHECK, `new row violates row-level security
/// policy`), the transaction aborted and nothing written. The gate admits a
/// live admin of the WORKFLOW ROW's owner group; a claim the plan executes may
/// be owned by another group, which that caller need not write, and a public
/// claim passes row security's read side, so the refusal comes from the write.
/// It is a
/// denial the caller can act on, `INVALID_REQUEST` naming the missing group
/// write authority, as `evolve_step` answers its own `42501`; it used to be
/// the opaque INTERNAL_ERROR, which reads as a server fault and invites a
/// retry. A coded refusal of the writer's authority that the repository
/// classified (migration 166's ROL01, 122's OPL01/OPL02, 105's RVK01/RVK02)
/// is the same caller's denial, `INVALID_REQUEST` naming its code, as
/// `db_caller_error` answers it on every other write tool (backlog 9122935f:
/// since `WorkflowRepository` returns `DbError` it arrives classified). Any
/// other CODED refusal (`XX00: ...`) and every other error keep
/// [`internal_error`]'s handling.
fn deprecate_write_error<E: std::fmt::Display + 'static>(e: E) -> McpError {
    let any: &dyn std::any::Any = &e;
    if let Some(denial) = any
        .downcast_ref::<epigraph_db::DbError>()
        .and_then(crate::errors::write_authority_caller_error)
    {
        return denial;
    }
    let source = match any.downcast_ref::<epigraph_db::DbError>() {
        Some(epigraph_db::DbError::QueryFailed { source }) => Some(source),
        _ => any.downcast_ref::<sqlx::Error>(),
    };
    if let Some(sqlx::Error::Database(d)) = source {
        if d.code().as_deref() == Some("42501") && !crate::errors::coded(d.message()) {
            tracing::warn!(
                target: "tenancy.scoped_write",
                tool = "deprecate_workflow",
                error = %e,
                "row security refused the deprecation write"
            );
            return crate::errors::denied(
                "deprecate_workflow: refused: the caller does not write the group that owns \
                 this workflow or a claim it executes, so row security refused the \
                 deprecation. It needs write authority over that owner group as well as \
                 authority over the workflow. Nothing was written.",
            );
        }
    }
    internal_error(e)
}

/// `deprecate_workflow`'s answer for an id that names nothing the caller can
/// read. The hierarchical path's authority gate gives the same answer for a
/// target (or, with `cascade`, a descendant) the caller cannot read, so a
/// hidden row is not told apart from a missing one (backlog c831df4a).
fn deprecate_target_not_found(workflow_id: uuid::Uuid) -> McpError {
    invalid_params(format!(
        "no claim you can read and no hierarchical workflows row has id {workflow_id}; \
         nothing was deprecated"
    ))
}

/// After a [`WorkflowRepository::retire_if_live`] on the caller's stamp that
/// changed nothing, refuse the deprecation (nothing is committed: the error
/// drops the transaction) unless `workflow_id`'s row already reads retired.
///
/// Since migration 237 a `workflows` UPDATE reaches only a row whose owner
/// group the session WRITES, and a filtered row raises nothing. Both
/// deprecation paths admit only a live admin of that group (ownership P1), so
/// this is the check behind the gate, not a second rule: a write that matched
/// no row while the claims of the same deprecation are retired would commit
/// the claim / row split the transaction exists to prevent. A row the caller cannot read gets `not_found` when one is
/// given (the hierarchical path, where the row is known to exist and the
/// answer must not tell a hidden row from a missing one) and passes otherwise
/// (the flat path, where no row is the normal answer).
async fn refuse_a_live_row_left_behind(
    conn: &mut sqlx::PgConnection,
    workflow_id: uuid::Uuid,
    not_found: Option<&(dyn Fn() -> McpError + Send + Sync)>,
) -> Result<(), McpError> {
    let lifecycle = epigraph_db::WorkflowRepository::retired_at_of(&mut *conn, workflow_id)
        .await
        .map_err(internal_error)?;
    match lifecycle {
        Some(Some(_retired_at)) => Ok(()),
        None => match not_found {
            Some(answer) => Err(answer()),
            None => Ok(()),
        },
        Some(None) => Err(invalid_params(format!(
            "deprecate_workflow: hierarchical workflow {workflow_id} was not deprecated: the \
             database admits a change to a workflows row only from a writer of the row's owner \
             group, and this session does not write it. Ask an admin of the workflow's owner \
             group. Nothing was written."
        ))),
    }
}

/// `deprecate_workflow` for a HIERARCHICAL workflow id (a `workflows` row):
/// retire the workflow as a unit (U017; backlog fe874d2a).
///
/// * ONE transaction on the CALLER's own stamp (`begin_caller_workflow_tx`,
///   as `step_ops::delete_step`): the caller retires only rows of groups it
///   writes (row security refuses the rest), including a plan the shared
///   system agent wrote before workflow writes moved to the caller.
/// * The target set is the row plus, with `cascade`, every row descended from
///   it through `workflows.parent_id` (the lineage the `workflow -variant_of->
///   workflow` edges describe).
/// * `require_workflow_authority` over EVERY target, with NO lock held, so a
///   caller without authority is refused before it takes or waits for any
///   lineage row lock; one refusal writes nothing. A retirement: each target
///   needs a live ADMIN of its owner group (ownership P1) and has no
///   `claims:admin` arm (ruling 99bf36ee); on stdio the target must be readable
///   on the caller's own stamp (backlog 222289f3; `workflow_authority`'s stdio
///   arm).
/// * Then every `workflows` row sharing a `canonical_name` with a target is
///   locked, so two concurrent deprecations of one lineage cannot each keep a
///   claim the other is retiring.
/// * Then authority is RE-CHECKED over every target under that lock (TOCTOU),
///   before any write; only those grants admit the write and drive the audit.
/// * Per target: `workflows.retired_at` set (its `truth_value`, belief, is not
///   written; backlog 99f6dd92), then every level 0-2 claim
///   it executes that no live workflow outside the target set also executes
///   is retired (`is_current = false`, both ANN columns nulled). A claim a
///   live sibling still executes is kept and reported in
///   `kept_shared_claim_ids`. Level-3 operation atoms are never retired:
///   their ids are global and a document may share one.
/// * Each authenticated target's provenance row (`workflows.caller_write`) is
///   written on the same transaction.
/// * Only what changed is reported.
///
/// A retired claim is MARKED (`ClaimRepository::retire_for_workflow_deprecation`
/// records the truth value it had), because the claim id depends only on the
/// text and the `canonical_name`: a later generation
/// (`improve_workflow_hierarchy`) or `add_step` that reuses the exact text
/// reuses this row. The shared executor and `add_step` revive a marked claim
/// they reuse (current again, its truth value back, re-embedded by the
/// caller), so the new live workflow does not execute a retired, unembedded
/// step (backlog 1767f2ae). An `evolve_step` supersede leaves no marker and
/// is never revived.
async fn deprecate_hierarchical_workflow(
    server: &EpiGraphMcpFull,
    viewer: &epigraph_db::visibility::Viewer,
    auth: Option<&epigraph_auth::AuthContext>,
    caller: crate::write_identity::WriteIdentity,
    workflow_id: uuid::Uuid,
    cascade: bool,
    params: DeprecateWorkflowParams,
) -> Result<CallToolResult, McpError> {
    const TOOL: &str = "deprecate_workflow";
    let mut tx = crate::claim_helper::begin_caller_workflow_tx(server, caller, TOOL).await?;

    let mut targets = vec![workflow_id];
    if cascade {
        for d in WorkflowRepository::lineage_descendants(&mut *tx, workflow_id)
            .await
            .map_err(internal_error)?
        {
            if !targets.contains(&d) {
                targets.push(d);
            }
        }
    }

    // AUTHORITY, THEN THE LOCK, THEN AUTHORITY AGAIN (security review of U017:
    // lock-before-authz).
    //
    // 1. Authority over the WHOLE target set with no lock held. A caller with
    //    no authority over the lineage is refused here, before it takes, or
    //    queues for, a single row lock: the lock used to come first, so every
    //    refused `claims:write` call first waited on and then held every row of
    //    the lineage until its refusal rolled back, a repeatable contention
    //    lever on anyone's workflow.
    let not_found = || deprecate_target_not_found(workflow_id);
    let not_found_answer: &(dyn Fn() -> McpError + Send + Sync) = &not_found;
    for &row in &targets {
        crate::tools::workflow_authority::require_workflow_authority(
            server,
            &mut tx,
            auth,
            caller,
            viewer,
            row,
            TOOL,
            epigraph_db::Control::Admin,
            &not_found,
        )
        .await?;
    }
    if cascade {
        // 1b. The descendants are read on the CALLER's stamp, where a generation
        // private to a group the caller is not in is invisible: the cascade
        // would deprecate the part it sees and report success. Refused
        // instead, nothing written, when any generation of a target's name is
        // hidden from the caller (migration 202's check, as every workflow
        // write asks it). BY DESIGN (ruling e5f6a9d7, backlog aa2fb722): a
        // wholly hidden fork under another name (a private variant of a
        // visible parent, named differently) is not seen by this check and is
        // not part of the cascade. It belongs to a group the caller cannot
        // read, whose members deprecate it; the cascade neither deprecates it
        // nor signals it (no count, no event), and the tool description says
        // so. This is not an open gap. Asked after the
        // authority check, so a caller with no authority over the part it
        // sees is refused by the gate and learns nothing about hidden rows.
        let names = WorkflowRepository::canonical_names_of(&mut *tx, &targets)
            .await
            .map_err(internal_error)?;
        for name in &names {
            if WorkflowRepository::name_has_hidden_rows_conn(&mut tx, name)
                .await
                .map_err(internal_error)?
            {
                return Err(invalid_params(format!(
                    "{TOOL}: cascade refused: the lineage '{name}' has generations this caller \
                     cannot read, so a cascade would deprecate only part of it. Deprecate the \
                     rows you can read without cascade, or ask a member of the group that owns \
                     the rest. Nothing was written."
                )));
            }
        }
    }

    // 2. Serialize against any other deprecation that could share a claim with
    //    this target set, BEFORE the sharing rule reads other workflows' truth
    //    (write skew; see `lock_lineages_for_deprecation`).
    WorkflowRepository::lock_lineages_for_deprecation(&mut tx, &targets)
        .await
        .map_err(internal_error)?;

    // 3. RE-CHECK under the lock (TOCTOU): the call may have waited on the lock
    //    while another transaction changed what step 1 read (a row's recorded
    //    owner group, the caller's membership). Only the grant decided here,
    //    with every lineage row the caller READS now locked against another
    //    deprecation (through 237's lock definer, so a row of an owner group
    //    the caller does not write is locked too), admits the write and drives
    //    the per-target provenance row; step 1's grants are discarded.
    let mut grants = Vec::with_capacity(targets.len());
    for &row in &targets {
        grants.push(
            crate::tools::workflow_authority::require_workflow_authority(
                server,
                &mut tx,
                auth,
                caller,
                viewer,
                row,
                TOOL,
                epigraph_db::Control::Admin,
                &not_found,
            )
            .await?,
        );
    }

    let mut deprecated_ids = Vec::new();
    let mut retired_claim_ids = Vec::new();
    let mut kept_shared_claim_ids: Vec<String> = Vec::new();
    for (&row, grant) in targets.iter().zip(&grants) {
        // THE ROW. Since migration 237 a `workflows` UPDATE on the stamp reaches
        // only a row whose owner group the caller WRITES, which the gate's one
        // arm for a retirement (a live admin of that group) implies. A write
        // that matched nothing refuses the call unless the row already reads
        // retired (`refuse_a_live_row_left_behind`).
        let row_changed = WorkflowRepository::retire_if_live(&mut *tx, row)
            .await
            .map_err(deprecate_write_error)?;
        if row_changed == 0 {
            refuse_a_live_row_left_behind(&mut tx, row, Some(not_found_answer)).await?;
        }
        let claims = WorkflowRepository::executed_structural_claims(&mut *tx, row, &targets)
            .await
            .map_err(internal_error)?;
        let mut row_retired = Vec::new();
        let mut row_kept = Vec::new();
        for c in claims {
            if c.shared {
                row_kept.push(c.id.to_string());
                continue;
            }
            let n = ClaimRepository::retire_for_workflow_deprecation(
                &mut *tx,
                epigraph_core::ClaimId::from_uuid(c.id),
            )
            .await
            .map_err(deprecate_write_error)?;
            if n > 0 {
                row_retired.push(c.id.to_string());
            }
        }
        // The provenance row, from the post-lock grant only (step 3).
        let details = serde_json::json!({
            "row_retired": true,
            "workflow_row_changed": row_changed > 0,
            "retired_claim_ids": row_retired,
            "kept_shared_claim_ids": row_kept,
            "cascade": cascade,
            "reason": params.reason,
        });
        crate::tools::workflow_authority::record_workflow_write(
            &mut tx, auth, caller, TOOL, row, *grant, details,
        )
        .await?;
        if row_changed > 0 {
            deprecated_ids.push(row.to_string());
        }
        retired_claim_ids.extend(row_retired);
        for k in row_kept {
            if !kept_shared_claim_ids.contains(&k) {
                kept_shared_claim_ids.push(k);
            }
        }
    }

    tx.commit().await.map_err(|e| {
        crate::errors::internal_error_logged(format!("{TOOL}: could not commit"), e)
    })?;

    success_json(&DeprecateWorkflowResponse {
        deprecated_ids,
        retired_claim_ids,
        kept_shared_claim_ids,
        reason: params.reason,
    })
}

#[doc(hidden)]
pub mod __test_only {
    use super::{find_workflow_post_embed, EpiGraphMcpFull, FindWorkflowParams, McpError};
    use rmcp::model::CallToolResult;

    /// Integration-test entry point that skips the OpenAI embedder.
    ///
    /// Tests cannot call the real embedder (no API key in CI / sandbox),
    /// so they pre-format a known pgvector literal and dispatch directly
    /// into the post-embed pipeline. This is the same code that
    /// `find_workflow` runs after `embedder.generate`.
    pub async fn find_workflow_with_pgvec(
        server: &EpiGraphMcpFull,
        viewer: &epigraph_db::visibility::Viewer,
        params: FindWorkflowParams,
        pgvec: Option<String>,
    ) -> Result<CallToolResult, McpError> {
        let space =
            crate::tools::memory::resolve_space(server, viewer, params.space.as_deref()).await?;
        find_workflow_post_embed(server, viewer, &params, space.as_ref(), pgvec).await
    }
}

#[cfg(test)]
mod tests {
    use super::resolve_workflow_confidence;

    use rmcp::model::ErrorCode;

    #[test]
    fn none_defaults_to_0_8() {
        assert_eq!(resolve_workflow_confidence(None).unwrap(), 0.8);
    }

    #[test]
    fn in_range_passes_through_ends_included() {
        for v in [0.0, 0.3, 1.0] {
            assert_eq!(resolve_workflow_confidence(Some(v)).unwrap(), v);
        }
    }

    /// Above one, below zero, NaN and both infinities are refused as the
    /// caller's error naming the field; they used to clamp (or, for NaN,
    /// silently take the default).
    #[test]
    fn out_of_range_nan_and_infinities_are_refused() {
        for v in [1.7, -0.5, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let err = resolve_workflow_confidence(Some(v)).expect_err("refused");
            assert_eq!(err.code, ErrorCode::INVALID_PARAMS, "{v}");
            assert!(err.message.contains("confidence"), "{}", err.message);
        }
    }
}
