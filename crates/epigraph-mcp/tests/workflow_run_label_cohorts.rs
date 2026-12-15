//! Backlog 4a338576: run_label cohorts of one workflow, read on the
//! application role through the tool functions with real tokens.
//!
//! * `get_workflow_executions` with `group_by_run_label` rolls the
//!   hierarchical outcome reports up by run_label: runs, successes, success
//!   rate, counted runs, and per metric n, mean, p50, p90 and the total per
//!   successful run. An outsider's report (migration 363: private to the
//!   outsider, not counted) is in the outsider's own roll-up only.
//!
//! * `compare_workflow_cohorts` compares two labels' counted runs: a
//!   candidate as successful and cheaper than the baseline is
//!   `prefer_candidate`, whatever an outsider reported under its label; a
//!   stranger to a workflow narrowed to its group gets two empty cohorts
//!   (`insufficient_data`); malformed parameters are refused.
//!
//! # Verified to fail
//!
//! On the old code the tool did not exist. With the cohorts read without the
//! `counts_for_promotion` filter, the outsider's failed runs join the
//! candidate cohort and the comparison is no longer `prefer_candidate`.
//!
//! On the old code the parameter did not exist and no report carried
//! metrics. Measured by mutating the repository: with the cost per
//! successful run divided by all runs, the `base` arm fails; with
//! `counted_runs` counting every run, the outsider's arm fails. With the
//! `{VISIBILITY:r}` markers dropped this test still passes (row security on
//! the application role is the second fence); epigraph-db's
//! `workflow_run_label_summary` pins the markers on the superuser.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use std::collections::BTreeMap;

use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::types::{
    CompareWorkflowCohortsParams, GetWorkflowExecutionsParams, HierarchicalStepExecution,
    ReportHierarchicalOutcomeParams,
};
use sqlx::PgPool;
use uuid::Uuid;

async fn app_role_server(pool: &PgPool) -> EpiGraphMcpFull {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    build_scoped_test_server(plain, scoped)
}

/// A PUBLIC hierarchical plan submitted by `submitter`, owned by `group`,
/// with one public step.
async fn plan(pool: &PgPool, submitter: Uuid, group: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5)",
    )
    .bind(id)
    .bind(format!("cohort plan {id}"))
    .bind(id.as_bytes().repeat(2))
    .bind(submitter)
    .bind(group)
    .execute(pool)
    .await
    .expect("plan claim");
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, goal, visibility, owner_group_id, metadata) \
         VALUES ($1, $2, 'a goal', 'public', $3, \
                 jsonb_build_object('epigraph_submitted_by', $4::text))",
    )
    .bind(id)
    .bind(format!("cohort-mcp-{id}"))
    .bind(group)
    .bind(submitter)
    .execute(pool)
    .await
    .expect("workflow row");
    let step = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, properties) \
         VALUES ($1, $2, $3, 0.8, $4, true, 'public', $5, '{\"level\": 2}'::jsonb)",
    )
    .bind(step)
    .bind(format!("cohort step {step}"))
    .bind(step.as_bytes().repeat(2))
    .bind(submitter)
    .bind(group)
    .execute(pool)
    .await
    .expect("step claim");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'workflow', $2, 'claim', 'executes')",
    )
    .bind(id)
    .bind(step)
    .execute(pool)
    .await
    .expect("executes edge");
    id
}

/// One report of `workflow_id` with `run_label` and one `weighted_tokens`
/// metric (none when `tokens` is `None`).
async fn report(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    auth: &epigraph_auth::AuthContext,
    workflow_id: Uuid,
    run_label: Option<&str>,
    success: bool,
    tokens: Option<f64>,
) {
    let metrics: Option<BTreeMap<String, f64>> =
        tokens.map(|t| [("weighted_tokens".to_string(), t)].into_iter().collect());
    epigraph_mcp::tools::workflow_hierarchical::report_hierarchical_outcome(
        server,
        viewer,
        ReportHierarchicalOutcomeParams {
            idempotency_key: None,
            workflow_id: workflow_id.to_string(),
            success,
            step_executions: vec![HierarchicalStepExecution {
                step_index: 0,
                planned: "the step".to_string(),
                actual: "done".to_string(),
                deviated: false,
                deviation_reason: None,
            }],
            outcome_details: String::new(),
            quality: Some(1.0),
            run_label: run_label.map(str::to_string),
            metrics,
            goal_text: None,
            run_id: None,
        },
        Some(auth),
    )
    .await
    .expect("the report is recorded");
}

async fn executions(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    wf: Uuid,
    group_by_run_label: Option<bool>,
) -> serde_json::Value {
    let out = epigraph_mcp::tools::workflows::get_workflow_executions(
        server,
        viewer,
        GetWorkflowExecutionsParams {
            include_deviation_summary: None,
            window_days: None,
            group_by_run_label,
            workflow_id: wf.to_string(),
            limit: Some(100),
        },
    )
    .await
    .expect("get_workflow_executions");
    first_text(&out)
}

/// The summary entry of `label` (`None`: the unlabelled runs).
fn label<'a>(json: &'a serde_json::Value, label: Option<&str>) -> &'a serde_json::Value {
    json["run_label_summary"]["labels"]
        .as_array()
        .unwrap_or_else(|| panic!("a run_label_summary: {json}"))
        .iter()
        .find(|l| l["run_label"].as_str() == label)
        .unwrap_or_else(|| panic!("label {label:?} in {json}"))
}

fn close(a: &serde_json::Value, b: f64) -> bool {
    a.as_f64().is_some_and(|a| (a - b).abs() < 1e-9)
}

#[sqlx::test(migrations = "../../migrations")]
async fn group_by_run_label_rolls_up_reports_with_metric_distributions(pool: PgPool) {
    let scopes = ["claims:read", "claims:write"];
    let (submitter, s_auth, s_view) = seed_caller(&pool, &scopes).await;
    let (_outsider, o_auth, o_view) = seed_caller(&pool, &scopes).await;
    let (_stranger, _x_auth, x_view) = seed_caller(&pool, &scopes).await;
    let group = personal_group_of(&pool, submitter).await;
    let wf = plan(&pool, submitter, group).await;
    let server = app_role_server(&pool).await;

    for (success, tokens) in [(true, 100.0), (true, 200.0), (false, 300.0), (true, 400.0)] {
        report(
            &server,
            &s_view,
            &s_auth,
            wf,
            Some("base"),
            success,
            Some(tokens),
        )
        .await;
    }
    for tokens in [50.0, 150.0] {
        report(
            &server,
            &s_view,
            &s_auth,
            wf,
            Some("cand"),
            true,
            Some(tokens),
        )
        .await;
    }
    report(&server, &s_view, &s_auth, wf, None, false, None).await;
    // An outsider's run: private to the outsider and not counted (363).
    report(
        &server,
        &o_view,
        &o_auth,
        wf,
        Some("base"),
        true,
        Some(10_000.0),
    )
    .await;

    let plain = executions(&server, &x_view, wf, None).await;
    assert!(
        plain.get("run_label_summary").is_none(),
        "absent unless asked for: {plain}"
    );

    let json = executions(&server, &x_view, wf, Some(true)).await;
    let summary = &json["run_label_summary"];
    assert_eq!(summary["source"], "workflow_outcome_reports", "{json}");
    assert_eq!(summary["window_days"], 30, "{json}");
    assert_eq!(
        summary["labels"].as_array().map(Vec::len),
        Some(3),
        "{json}"
    );
    assert_eq!(
        summary["labels"][0]["run_label"], "base",
        "most-run first: {json}"
    );

    let base = label(&json, Some("base"));
    assert_eq!(
        base["runs"], 4,
        "the outsider's run is not the stranger's: {base}"
    );
    assert_eq!(base["successes"], 3, "{base}");
    assert_eq!(base["counted_runs"], 4, "{base}");
    assert!(close(&base["success_rate"], 0.75), "{base}");
    let t = &base["metrics"]["weighted_tokens"];
    assert_eq!(t["n"], 4, "{t}");
    assert!(close(&t["mean"], 250.0), "{t}");
    assert!(close(&t["p50"], 250.0), "{t}");
    assert!(close(&t["p90"], 370.0), "linear interpolation: {t}");
    assert!(
        close(&t["per_successful_run"], 1000.0 / 3.0),
        "the failed run's cost is charged to the successes: {t}"
    );

    let cand = label(&json, Some("cand"));
    assert_eq!(cand["runs"], 2, "{cand}");
    assert!(close(&cand["success_rate"], 1.0), "{cand}");
    assert!(close(
        &cand["metrics"]["weighted_tokens"]["per_successful_run"],
        100.0
    ));

    let none = label(&json, None);
    assert_eq!(none["runs"], 1, "{none}");
    assert!(close(&none["success_rate"], 0.0), "{none}");
    assert_eq!(none["metrics"], serde_json::json!({}), "{none}");

    // The outsider reads its own report beside the plan's: five base runs,
    // four of them counted.
    let own = executions(&server, &o_view, wf, Some(true)).await;
    let base = label(&own, Some("base"));
    assert_eq!(base["runs"], 5, "{base}");
    assert_eq!(base["counted_runs"], 4, "{base}");
    assert_eq!(base["metrics"]["weighted_tokens"]["n"], 5, "{base}");
}

fn compare_params(wf: Uuid, baseline: &str, candidate: &str) -> CompareWorkflowCohortsParams {
    CompareWorkflowCohortsParams {
        workflow_id: wf.to_string(),
        baseline_run_label: baseline.to_string(),
        candidate_run_label: candidate.to_string(),
        metric: Some("weighted_tokens".to_string()),
        margin: Some(0.2),
        window: None,
        bootstrap_iterations: None,
        seed: None,
    }
}

async fn compare(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    params: CompareWorkflowCohortsParams,
) -> Result<serde_json::Value, String> {
    epigraph_mcp::tools::workflows::compare_workflow_cohorts(server, viewer, params)
        .await
        .map(|out| first_text(&out))
        .map_err(|e| e.message.to_string())
}

#[sqlx::test(migrations = "../../migrations")]
async fn compare_workflow_cohorts_judges_the_counted_runs_of_two_labels(pool: PgPool) {
    let scopes = ["claims:read", "claims:write"];
    let (submitter, s_auth, s_view) = seed_caller(&pool, &scopes).await;
    let (_outsider, o_auth, o_view) = seed_caller(&pool, &scopes).await;
    let (_stranger, _x_auth, x_view) = seed_caller(&pool, &scopes).await;
    let group = personal_group_of(&pool, submitter).await;
    let wf = plan(&pool, submitter, group).await;
    let server = app_role_server(&pool).await;

    // Baseline: 11 of 12 succeed at about 1000 tokens; candidate: 12 of 12
    // at about 400.
    for i in 0..12_u32 {
        let jitter = f64::from(i) * 10.0;
        report(
            &server,
            &s_view,
            &s_auth,
            wf,
            Some("base"),
            i != 0,
            Some(950.0 + jitter),
        )
        .await;
        report(
            &server,
            &s_view,
            &s_auth,
            wf,
            Some("cand"),
            true,
            Some(350.0 + jitter),
        )
        .await;
    }
    // An outsider's failed, costly runs under the candidate's label: private
    // to the outsider and not counted (363), so in neither cohort.
    for _ in 0..12 {
        report(
            &server,
            &o_view,
            &o_auth,
            wf,
            Some("cand"),
            false,
            Some(50_000.0),
        )
        .await;
    }

    for viewer in [&s_view, &o_view, &x_view] {
        let json = compare(&server, viewer, compare_params(wf, "base", "cand"))
            .await
            .expect("compare_workflow_cohorts");
        assert_eq!(json["promotion_basis"], "self_reported", "{json}");
        let c = &json["comparison"];
        assert_eq!(c["baseline"]["runs"], 12, "{json}");
        assert_eq!(c["baseline"]["successes"], 11, "{json}");
        assert_eq!(
            c["candidate"]["runs"], 12,
            "the outsider's runs are in no cohort: {json}"
        );
        assert_eq!(c["candidate"]["successes"], 12, "{json}");
        assert_eq!(c["success_verdict"], "non_inferior", "{json}");
        assert_eq!(c["cost_verdict"], "cheaper", "{json}");
        assert!(close(&c["cost"]["mean_difference"], -600.0), "{json}");
        assert!(
            c["cost"]["ci_high"].as_f64().is_some_and(|h| h < 0.0),
            "{json}"
        );
        assert_eq!(c["recommendation"], "prefer_candidate", "{json}");
    }

    // The same inputs and seed answer the same interval.
    let a = compare(&server, &x_view, compare_params(wf, "base", "cand"))
        .await
        .expect("first");
    let b = compare(&server, &x_view, compare_params(wf, "base", "cand"))
        .await
        .expect("second");
    assert_eq!(a["comparison"]["cost"], b["comparison"]["cost"]);

    // Narrowed to its group, the workflow is the stranger's no longer.
    sqlx::query("UPDATE workflows SET visibility = 'group' WHERE id = $1")
        .bind(wf)
        .execute(&pool)
        .await
        .expect("narrow the workflow");
    let hidden = compare(&server, &x_view, compare_params(wf, "base", "cand"))
        .await
        .expect("a hidden workflow is not an error");
    assert_eq!(hidden["comparison"]["baseline"]["runs"], 0, "{hidden}");
    assert_eq!(hidden["comparison"]["candidate"]["runs"], 0, "{hidden}");
    assert_eq!(
        hidden["comparison"]["success_verdict"], "insufficient_data",
        "{hidden}"
    );
    assert_eq!(hidden["comparison"]["recommendation"], "inconclusive");

    for (params, needle) in [
        (compare_params(wf, "base", "base"), "must differ"),
        (compare_params(wf, "", "cand"), "baseline_run_label"),
        (
            CompareWorkflowCohortsParams {
                metric: Some("Weighted Tokens".to_string()),
                ..compare_params(wf, "base", "cand")
            },
            "metric",
        ),
        (
            CompareWorkflowCohortsParams {
                margin: Some(0.0),
                ..compare_params(wf, "base", "cand")
            },
            "margin",
        ),
        (
            CompareWorkflowCohortsParams {
                margin: Some(0.6),
                ..compare_params(wf, "base", "cand")
            },
            "margin",
        ),
    ] {
        let err = compare(&server, &s_view, params)
            .await
            .expect_err("a malformed parameter is refused");
        assert!(err.contains(needle), "{needle:?} in {err}");
    }
}
