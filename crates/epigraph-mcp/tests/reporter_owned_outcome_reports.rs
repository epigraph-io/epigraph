//! `report_hierarchical_outcome` decides each reporter's standing with the
//! workflow-authority rule (migration 363, backlog 1b2a760b with 6b864266,
//! 8a6d11e3 and cbfd49bf), on the application role, through the tool function
//! with a real token.
//!
//! * Twenty successful reports from a reader WITHOUT authority over a public
//!   plan move its `use_count` to 20, leave `evaluate_workflow_promotion`'s
//!   variant sample at zero, and are readable (`outcome_details`, step rows)
//!   by the reporter only: neither a stranger nor the plan's own submitter
//!   reads them. One report from the submitter moves the promotion sample.
//! * A retry with the reporter's idempotency key is answered with the stored
//!   report and moves nothing.
//! * A writer of the plan's owner group keeps the plan's pair and counts
//!   (ownership P1); a live `claims:admin` grant keeps it and counts, with one
//!   `workflows.admin_write` audit row (none more on a replay).
//!
//! # Verified to fail
//!
//! With `ReporterAuthority::standing` answering `PlanTenant` for every caller
//! (the pre-363 behaviour: every row takes the plan's tenancy), the stranger
//! reads the outsider's twenty reports and runs. With `assess_workflow_promotion`
//! reading `success_stats` instead of `promotion_stats`, the outsider's twenty
//! runs enter the variant sample.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::types::{
    EvaluateWorkflowPromotionParams, GetWorkflowExecutionsParams, HierarchicalStepExecution,
    ReportHierarchicalOutcomeParams,
};
use sqlx::PgPool;
use uuid::Uuid;

async fn app_role_server(pool: &PgPool) -> (EpiGraphMcpFull, ScopedPool) {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    (build_scoped_test_server(plain, scoped.clone()), scoped)
}

/// A PUBLIC hierarchical plan submitted by `submitter`, owned by `group`,
/// with one public step. Its id is also a public claim's id, so a
/// claim-typed `variant_of` edge can name it (the edge shape
/// `evaluate_workflow_promotion` resolves a parent through).
async fn plan(pool: &PgPool, submitter: Uuid, group: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5)",
    )
    .bind(id)
    .bind(format!("reporter-owned plan {id}"))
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
    .bind(format!("ror-mcp-{id}"))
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
    .bind(format!("reporter-owned step {step}"))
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

async fn report(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    auth: &epigraph_auth::AuthContext,
    workflow_id: Uuid,
    success: bool,
    key: Option<&str>,
    details: &str,
) -> serde_json::Value {
    report_steps(server, viewer, auth, workflow_id, success, key, details, 1).await
}

/// [`report`] with `steps` step executions. The plan has one step, so every
/// index past 0 is written as an unresolved step row: the run still writes
/// `steps` `behavioral_executions` rows, which is what the promotion tests
/// below need.
#[allow(clippy::too_many_arguments)]
async fn report_steps(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    auth: &epigraph_auth::AuthContext,
    workflow_id: Uuid,
    success: bool,
    key: Option<&str>,
    details: &str,
    steps: usize,
) -> serde_json::Value {
    let out = epigraph_mcp::tools::workflow_hierarchical::report_hierarchical_outcome(
        server,
        viewer,
        ReportHierarchicalOutcomeParams {
            idempotency_key: key.map(str::to_string),
            workflow_id: workflow_id.to_string(),
            success,
            step_executions: (0..steps)
                .map(|step_index| HierarchicalStepExecution {
                    step_index,
                    planned: "the step".to_string(),
                    actual: "done".to_string(),
                    deviated: false,
                    deviation_reason: Some(details.to_string()),
                })
                .collect(),
            outcome_details: details.to_string(),
            quality: Some(1.0),
            run_label: None,
            metrics: None,
            goal_text: Some(details.to_string()),
            run_id: None,
        },
        Some(auth),
    )
    .await
    .expect("the report is recorded");
    first_text(&out)
}

async fn variant_sample(server: &EpiGraphMcpFull, viewer: &Viewer, variant: Uuid) -> (i64, i64) {
    variant_sample_in(server, viewer, variant, 50).await
}

/// `evaluate_workflow_promotion`'s variant `(successes, total)` over the
/// newest `window` runs.
async fn variant_sample_in(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    variant: Uuid,
    window: i64,
) -> (i64, i64) {
    let out = epigraph_mcp::tools::workflows::evaluate_workflow_promotion(
        server,
        viewer,
        EvaluateWorkflowPromotionParams {
            workflow_id: variant.to_string(),
            window: Some(window),
        },
    )
    .await
    .expect("evaluate_workflow_promotion");
    let json = first_text(&out);
    (
        json["variant"]["successes"]
            .as_i64()
            .unwrap_or_else(|| panic!("a variant sample: {json}")),
        json["variant"]["total"].as_i64().expect("total"),
    )
}

/// `(report rows, step rows)` with these details that `viewer` reads.
async fn readable(scoped: &ScopedPool, viewer: &Viewer, details: &str) -> (i64, i64) {
    let mut read = scoped.read_as(viewer).await.expect("stamped read");
    let n: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM workflow_outcome_reports WHERE outcome_details = $1), \
                (SELECT count(*) FROM behavioral_executions WHERE goal_text = $1)",
    )
    .bind(details)
    .fetch_one(&mut *read)
    .await
    .expect("policy read");
    read.commit().await.expect("close read");
    n
}

async fn executions_seen(server: &EpiGraphMcpFull, viewer: &Viewer, wf: Uuid) -> usize {
    let out = epigraph_mcp::tools::workflows::get_workflow_executions(
        server,
        viewer,
        GetWorkflowExecutionsParams {
            include_deviation_summary: None,
            window_days: None,
            group_by_run_label: None,
            workflow_id: wf.to_string(),
            limit: Some(100),
        },
    )
    .await
    .expect("get_workflow_executions");
    first_text(&out)["executions"]
        .as_array()
        .map_or(0, Vec::len)
}

async fn use_count(pool: &PgPool, wf: Uuid) -> i64 {
    sqlx::query_scalar("SELECT (metadata->>'use_count')::bigint FROM workflows WHERE id = $1")
        .bind(wf)
        .fetch_one(pool)
        .await
        .expect("use_count")
}

#[sqlx::test(migrations = "../../migrations")]
async fn outsider_reports_are_private_counted_and_do_not_move_promotion(pool: PgPool) {
    let scopes = ["claims:read", "claims:write"];
    let (submitter, s_auth, s_view) = seed_caller(&pool, &scopes).await;
    let (_outsider, o_auth, o_view) = seed_caller(&pool, &scopes).await;
    let (_stranger, _x_auth, x_view) = seed_caller(&pool, &scopes).await;
    let group = personal_group_of(&pool, submitter).await;
    let parent = plan(&pool, submitter, group).await;
    let variant = plan(&pool, submitter, group).await;
    insert_claim_edge(&pool, variant, parent, "variant_of").await;
    let (server, scoped) = app_role_server(&pool).await;

    // The parent's record, from its submitter: 0 of 2.
    for _ in 0..2 {
        report(&server, &s_view, &s_auth, parent, false, None, "parent run").await;
    }
    assert_eq!(variant_sample(&server, &x_view, variant).await, (0, 0));

    let secret = "outsider run details";
    for _ in 0..20 {
        report(&server, &o_view, &o_auth, variant, true, None, secret).await;
    }
    assert_eq!(
        use_count(&pool, variant).await,
        20,
        "the counters count every report"
    );
    assert_eq!(
        variant_sample(&server, &x_view, variant).await,
        (0, 0),
        "twenty outsider reports leave the promotion sample unchanged"
    );
    assert_eq!(variant_sample(&server, &o_view, variant).await, (0, 0));

    assert_eq!(readable(&scoped, &o_view, secret).await, (20, 20));
    assert_eq!(
        readable(&scoped, &x_view, secret).await,
        (0, 0),
        "a stranger reads neither the outsider's outcome_details nor its step rows"
    );
    assert_eq!(
        readable(&scoped, &s_view, secret).await,
        (0, 0),
        "the plan's submitter does not read them either"
    );
    assert_eq!(executions_seen(&server, &x_view, variant).await, 0);
    assert_eq!(executions_seen(&server, &o_view, variant).await, 20);

    report(
        &server,
        &s_view,
        &s_auth,
        variant,
        true,
        None,
        "submitter run",
    )
    .await;
    assert_eq!(
        variant_sample(&server, &x_view, variant).await,
        (1, 1),
        "one submitter report moves the promotion sample"
    );
    assert_eq!(readable(&scoped, &x_view, "submitter run").await, (1, 1));
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_outsiders_retry_replays_its_stored_report(pool: PgPool) {
    let scopes = ["claims:read", "claims:write"];
    let (submitter, _s_auth, _s_view) = seed_caller(&pool, &scopes).await;
    let (_outsider, o_auth, o_view) = seed_caller(&pool, &scopes).await;
    let group = personal_group_of(&pool, submitter).await;
    let wf = plan(&pool, submitter, group).await;
    let (server, scoped) = app_role_server(&pool).await;

    let first = report(&server, &o_view, &o_auth, wf, true, Some("run-1"), "keyed").await;
    let again = report(&server, &o_view, &o_auth, wf, true, Some("run-1"), "keyed").await;
    assert_eq!(first["idempotent_replay"], false, "{first}");
    assert_eq!(again["idempotent_replay"], true, "{again}");
    assert_eq!(again["report_id"], first["report_id"]);
    assert_eq!(use_count(&pool, wf).await, 1, "the retry moved nothing");
    assert_eq!(readable(&scoped, &o_view, "keyed").await, (1, 1));
}

/// `(owner, visibility, reporter_owned, counts_for_promotion)` of the report
/// row and then the step rows with these details, read on the harness.
async fn stamps(pool: &PgPool, details: &str) -> Vec<(Uuid, String, bool, bool)> {
    sqlx::query_as(
        "SELECT * FROM ( \
             SELECT 0 AS k, owner_group_id, visibility::text, reporter_owned, \
                    counts_for_promotion \
               FROM workflow_outcome_reports WHERE outcome_details = $1 \
             UNION ALL \
             SELECT 1, owner_group_id, visibility::text, reporter_owned, counts_for_promotion \
               FROM behavioral_executions WHERE goal_text = $1) s ORDER BY k",
    )
    .bind(details)
    .fetch_all(pool)
    .await
    .expect("stamps")
    .into_iter()
    .map(|(_, g, v, o, c): (i32, Uuid, String, bool, bool)| (g, v, o, c))
    .collect()
}

/// The two arms the outsider test does not reach. A writer of the plan's
/// owner group (not its submitter) keeps the plan's pair and COUNTS toward
/// promotion (ownership P1: control is the owner group; the recorded
/// submitter grants nothing). A live `claims:admin` grant keeps the plan's pair,
/// counts, and writes exactly one `workflows.admin_write` audit row on the
/// report's transaction; a replay of its key writes no second one.
#[sqlx::test(migrations = "../../migrations")]
async fn the_writer_arm_counts_and_the_admin_arm_counts_audited(pool: PgPool) {
    let scopes = ["claims:read", "claims:write"];
    let (submitter, _s_auth, _s_view) = seed_caller(&pool, &scopes).await;
    let (writer, w_auth, w_view) = seed_caller(&pool, &scopes).await;
    let (admin, a_auth, a_view) =
        seed_caller(&pool, &["claims:read", "claims:write", "claims:admin"]).await;
    seed_admin_grant(&pool, &a_auth).await;
    let group = personal_group_of(&pool, writer).await;
    let wf = plan(&pool, submitter, group).await;
    let (server, _scoped) = app_role_server(&pool).await;

    report(&server, &w_view, &w_auth, wf, true, None, "writer run").await;
    let plan_pair = (group, "public".to_string(), false, true);
    assert_eq!(
        stamps(&pool, "writer run").await,
        vec![plan_pair.clone(), plan_pair],
        "an owner-group writer keeps the plan's pair and counts"
    );

    let audits = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM security_events \
              WHERE event_type = 'workflows.admin_write' AND agent_id = $1 \
                AND details->>'action' = 'report_hierarchical_outcome'",
        )
        .bind(admin)
        .fetch_one(&pool)
        .await
        .expect("admin audits")
    };
    let first = report(
        &server,
        &a_view,
        &a_auth,
        wf,
        true,
        Some("admin-1"),
        "admin run",
    )
    .await;
    assert_eq!(first["idempotent_replay"], false, "{first}");
    let counted = (group, "public".to_string(), false, true);
    assert_eq!(
        stamps(&pool, "admin run").await,
        vec![counted.clone(), counted],
        "the audited admin arm keeps the plan's pair and counts"
    );
    assert_eq!(audits().await, 1, "the admin's counting report is audited");
    let again = report(
        &server,
        &a_view,
        &a_auth,
        wf,
        true,
        Some("admin-1"),
        "admin run",
    )
    .await;
    assert_eq!(again["idempotent_replay"], true, "{again}");
    assert_eq!(audits().await, 1, "a replay writes no second audit row");
}

/// Backlog 2e84b19b: a hierarchical report writes one `behavioral_executions`
/// row per step, each carrying the run's `success`. The promotion sample
/// counted those rows, so ONE eighteen-step run from the submitter was
/// eighteen trials and alone cleared `min_executions` (10). It is one trial.
#[sqlx::test(migrations = "../../migrations")]
async fn one_many_step_run_is_one_promotion_trial(pool: PgPool) {
    let scopes = ["claims:read", "claims:write"];
    let (submitter, s_auth, s_view) = seed_caller(&pool, &scopes).await;
    let (_stranger, _x_auth, x_view) = seed_caller(&pool, &scopes).await;
    let group = personal_group_of(&pool, submitter).await;
    let parent = plan(&pool, submitter, group).await;
    let wf = plan(&pool, submitter, group).await;
    insert_claim_edge(&pool, wf, parent, "variant_of").await;
    let (server, scoped) = app_role_server(&pool).await;

    report_steps(&server, &s_view, &s_auth, wf, true, None, "long run", 18).await;
    assert_eq!(
        readable(&scoped, &x_view, "long run").await,
        (1, 18),
        "the run is one report with eighteen step rows"
    );
    assert_eq!(
        variant_sample(&server, &x_view, wf).await,
        (1, 1),
        "one eighteen-step run is one promotion trial, not eighteen"
    );

    report_steps(&server, &s_view, &s_auth, wf, false, None, "failed run", 18).await;
    assert_eq!(
        variant_sample(&server, &x_view, wf).await,
        (1, 2),
        "a second (failed) run is the second trial"
    );
    assert_eq!(use_count(&pool, wf).await, 2);
}

/// Backlog 2e84b19b: the promotion window is the newest `window` RUNS. On
/// rows, a window of 2 held only the two step rows of the newest run, so the
/// older failure fell out of the sample.
#[sqlx::test(migrations = "../../migrations")]
async fn the_promotion_window_counts_runs_not_step_rows(pool: PgPool) {
    let scopes = ["claims:read", "claims:write"];
    let (submitter, s_auth, s_view) = seed_caller(&pool, &scopes).await;
    let group = personal_group_of(&pool, submitter).await;
    let parent = plan(&pool, submitter, group).await;
    let wf = plan(&pool, submitter, group).await;
    insert_claim_edge(&pool, wf, parent, "variant_of").await;
    let (server, _scoped) = app_role_server(&pool).await;

    for (success, details) in [(true, "oldest"), (false, "middle"), (true, "newest")] {
        report_steps(&server, &s_view, &s_auth, wf, success, None, details, 2).await;
    }
    assert_eq!(
        variant_sample_in(&server, &s_view, wf, 2).await,
        (1, 2),
        "the newest two runs are a success and a failure"
    );
    assert_eq!(variant_sample_in(&server, &s_view, wf, 50).await, (2, 3));
}
