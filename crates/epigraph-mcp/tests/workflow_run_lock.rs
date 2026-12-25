//! `start_workflow_run` locks one generation and returns its plan, and
//! `report_hierarchical_outcome(run_id)` is held to that generation
//! (migration 425, backlog e85a6d5f). On the application role, through the
//! tool functions with real tokens.
//!
//! * `a_run_locks_the_live_head_and_returns_its_plan`: by canonical_name the
//!   run locks the live head (a newer retired generation is skipped), and its
//!   `plan` is exactly `get_workflow_plan`'s payload for that generation, with
//!   `wfd1` its `digest_echo` and `owner_group_id` the locked row's owner
//!   group; by workflow_id it locks that generation; a request naming both,
//!   or neither, is refused.
//! * `a_report_is_held_to_the_locked_generation`: a report under the run that
//!   names another generation is refused and writes NOTHING (counters, step
//!   rows, report rows); the locked generation's report is recorded with the
//!   run id on the report and on every step row, `get_workflow_executions`
//!   lists the run id and the locked generation, an idempotent replay of it is
//!   still answered, and a second report under the run is refused with
//!   nothing written.
//! * `a_run_is_its_starters_alone`: another caller's report under the run is
//!   refused exactly like an unknown run id, and writes nothing.
//! * `a_replay_answers_its_stored_run`: an idempotent replay naming a run
//!   other than the one its stored report was recorded under (a report made
//!   with no run, or under another of the caller's runs) is refused with
//!   nothing written and the named run left unconsumed; a replay without a
//!   run, or naming the stored run, answers the STORED run.
//! * `a_plan_without_a_digest_starts_a_run_that_locks_no_digest`: a plan none
//!   of whose edges has a `plan_index` is handed back with its reconstructed
//!   reading, the run stores a NULL `wfd1`, and a report under it is recorded.
//!
//! # Verified to fail
//!
//! On the old code neither the tool nor the parameter existed. Measured by
//! mutation: with the `run.workflow_id != workflow_id` check removed from
//! `require_locked_run`, the other-generation report is recorded and
//! `a_report_is_held_to_the_locked_generation` fails; with `meta.run_id`
//! replaced by `None` on the step rows, the executions arm fails; with
//! `find_own`'s `principal_id = $2` dropped AND 425's read policy widened to
//! `USING (true)`, `a_run_is_its_starters_alone` fails. With the replay arm
//! answering the retry's `run_id` and skipping
//! `refuse_replay_under_another_run` (the review's probe of c240fb11e),
//! `a_replay_answers_its_stored_run` fails.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::types::{
    GetWorkflowExecutionsParams, GetWorkflowPlanParams, HierarchicalStepExecution,
    ReportHierarchicalOutcomeParams, StartWorkflowRunParams,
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

/// Generation `generation` of the PUBLIC lineage `name`, submitted by
/// `submitter`, owned by `group`, with one public step claim at plan index 0.
async fn generation_of(
    pool: &PgPool,
    name: &str,
    generation: i32,
    submitter: Uuid,
    group: Uuid,
) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, generation, goal, visibility, owner_group_id, \
                                metadata) \
         VALUES ($1, $2, $3, 'a goal', 'public', $4, \
                 jsonb_build_object('epigraph_submitted_by', $5::text))",
    )
    .bind(id)
    .bind(name)
    .bind(generation)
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
    .bind(format!("run lock step {step}"))
    .bind(step.as_bytes().repeat(2))
    .bind(submitter)
    .bind(group)
    .execute(pool)
    .await
    .expect("step claim");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'workflow', $2, 'claim', 'executes', \
                 '{\"plan_index\": 0, \"level\": 2}'::jsonb)",
    )
    .bind(id)
    .bind(step)
    .execute(pool)
    .await
    .expect("executes edge");
    id
}

async fn start(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    workflow_id: Option<Uuid>,
    canonical_name: Option<&str>,
) -> Result<serde_json::Value, String> {
    epigraph_mcp::tools::workflow_run::start_workflow_run(
        server,
        viewer,
        StartWorkflowRunParams {
            portability: None,
            workflow_id: workflow_id.map(|w| w.to_string()),
            canonical_name: canonical_name.map(str::to_string),
        },
    )
    .await
    .map(|out| first_text(&out))
    .map_err(|e| e.message.to_string())
}

async fn report(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    auth: &epigraph_auth::AuthContext,
    workflow_id: Uuid,
    run_id: Option<&str>,
    key: Option<&str>,
) -> Result<serde_json::Value, String> {
    epigraph_mcp::tools::workflow_hierarchical::report_hierarchical_outcome(
        server,
        viewer,
        ReportHierarchicalOutcomeParams {
            idempotency_key: key.map(str::to_string),
            workflow_id: workflow_id.to_string(),
            success: true,
            step_executions: vec![HierarchicalStepExecution {
                step_index: 0,
                planned: "the step".to_string(),
                actual: "done".to_string(),
                deviated: false,
                deviation_reason: None,
            }],
            outcome_details: "a run".to_string(),
            quality: Some(1.0),
            run_label: None,
            metrics: None,
            goal_text: None,
            run_id: run_id.map(str::to_string),
        },
        Some(auth),
    )
    .await
    .map(|out| first_text(&out))
    .map_err(|e| e.message.to_string())
}

/// `(use_count, step rows, report rows)` of `wf`, on the superuser.
async fn written(pool: &PgPool, wf: Uuid) -> (i64, i64, i64) {
    sqlx::query_as(
        "SELECT COALESCE((SELECT (metadata->>'use_count')::bigint FROM workflows WHERE id = $1), 0), \
                (SELECT count(*) FROM behavioral_executions WHERE workflow_id = $1), \
                (SELECT count(*) FROM workflow_outcome_reports WHERE workflow_id = $1)",
    )
    .bind(wf)
    .fetch_one(pool)
    .await
    .expect("written")
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_run_locks_the_live_head_and_returns_its_plan(pool: PgPool) {
    let scopes = ["claims:read", "claims:write"];
    let (submitter, _auth, view) = seed_caller(&pool, &scopes).await;
    let group = personal_group_of(&pool, submitter).await;
    let g0 = generation_of(&pool, "run-lock", 0, submitter, group).await;
    let g1 = generation_of(&pool, "run-lock", 1, submitter, group).await;
    let g2 = generation_of(&pool, "run-lock", 2, submitter, group).await;
    sqlx::query("UPDATE workflows SET retired_at = now() WHERE id = $1")
        .bind(g2)
        .execute(&pool)
        .await
        .expect("retire generation 2");
    let server = app_role_server(&pool).await;

    let run = start(&server, &view, None, Some("run-lock"))
        .await
        .expect("a run of the live head");
    assert_eq!(run["workflow_id"], serde_json::json!(g1), "{run}");
    assert_eq!(run["generation"], 1, "the retired generation 2 is skipped");
    assert_eq!(run["canonical_name"], "run-lock");
    let plan = first_text(
        &epigraph_mcp::tools::workflow_plan::get_workflow_plan(
            &server,
            &view,
            GetWorkflowPlanParams {
                workflow_id: g1.to_string(),
            },
        )
        .await
        .expect("get_workflow_plan"),
    );
    assert_eq!(
        run["plan"], plan,
        "the run returns get_workflow_plan's payload"
    );
    assert!(
        plan["digest_echo"]
            .as_str()
            .is_some_and(|d| d.starts_with("wfd1:")),
        "CALIBRATION: the fixture plan has a digest: {plan}"
    );
    assert_eq!(run["wfd1"], plan["digest_echo"]);
    let row_owner: Uuid = sqlx::query_scalar("SELECT owner_group_id FROM workflows WHERE id = $1")
        .bind(g1)
        .fetch_one(&pool)
        .await
        .expect("harness: the locked row's owner group");
    assert_eq!(
        run["plan"]["owner_group_id"],
        serde_json::json!(row_owner.to_string()),
        "the run's plan carries the locked row's owner group: {run}"
    );
    let stored: (Uuid, i32, Option<String>) = sqlx::query_as(
        "SELECT workflow_id, generation, wfd1 FROM workflow_runs WHERE id = $1::text::uuid",
    )
    .bind(run["run_id"].as_str().expect("run_id"))
    .fetch_one(&pool)
    .await
    .expect("the run row");
    assert_eq!(
        stored,
        (g1, 1, plan["digest_echo"].as_str().map(str::to_string)),
        "the run row locks what the caller was shown"
    );

    let exact = start(&server, &view, Some(g0), None)
        .await
        .expect("a run of an exact generation");
    assert_eq!(
        (exact["workflow_id"].clone(), exact["generation"].clone()),
        (serde_json::json!(g0), serde_json::json!(0))
    );

    for (id, name) in [(Some(g0), Some("run-lock")), (None, None)] {
        let err = start(&server, &view, id, name)
            .await
            .expect_err("both or neither target is refused");
        assert!(err.contains("exactly one"), "{err}");
    }
    let err = start(&server, &view, None, Some("no-such-lineage"))
        .await
        .expect_err("an unknown lineage");
    assert!(err.contains("no generation you can read"), "{err}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_report_is_held_to_the_locked_generation(pool: PgPool) {
    let scopes = ["claims:read", "claims:write"];
    let (submitter, auth, view) = seed_caller(&pool, &scopes).await;
    let group = personal_group_of(&pool, submitter).await;
    let g0 = generation_of(&pool, "held", 0, submitter, group).await;
    let g1 = generation_of(&pool, "held", 1, submitter, group).await;
    let server = app_role_server(&pool).await;

    let run = start(&server, &view, None, Some("held"))
        .await
        .expect("start");
    let run_id = run["run_id"].as_str().expect("run_id").to_string();
    assert_eq!(run["workflow_id"], serde_json::json!(g1));

    // Another generation of the same lineage: refused, nothing written.
    let err = report(&server, &view, &auth, g0, Some(&run_id), None)
        .await
        .expect_err("a report against another generation");
    assert!(err.contains("locked generation 1 of held"), "{err}");
    assert_eq!(written(&pool, g0).await, (0, 0, 0), "nothing on g0");
    assert_eq!(written(&pool, g1).await, (0, 0, 0), "nothing on g1");

    // The locked generation: recorded with the run id everywhere.
    let out = report(&server, &view, &auth, g1, Some(&run_id), Some("k1"))
        .await
        .expect("the locked generation's report");
    assert_eq!(out["run_id"], run_id.as_str(), "{out}");
    assert_eq!(written(&pool, g1).await, (1, 1, 1));
    let (report_run, step_run): (Option<Uuid>, Option<Uuid>) = sqlx::query_as(
        "SELECT (SELECT run_id FROM workflow_outcome_reports WHERE workflow_id = $1), \
                (SELECT run_id FROM behavioral_executions WHERE workflow_id = $1)",
    )
    .bind(g1)
    .fetch_one(&pool)
    .await
    .expect("stored run ids");
    let expected = Some(Uuid::parse_str(&run_id).expect("uuid"));
    assert_eq!((report_run, step_run), (expected, expected));

    let execs = first_text(
        &epigraph_mcp::tools::workflows::get_workflow_executions(
            &server,
            &view,
            GetWorkflowExecutionsParams {
                include_deviation_summary: None,
                window_days: None,
                group_by_run_label: None,
                workflow_id: g1.to_string(),
                limit: Some(10),
            },
        )
        .await
        .expect("get_workflow_executions"),
    );
    let row = &execs["executions"][0];
    assert_eq!(row["run_id"], run_id.as_str(), "{execs}");
    assert_eq!(row["run_generation"], 1, "{execs}");

    // A replay of the first report (same key) is still answered.
    let replay = report(&server, &view, &auth, g1, Some(&run_id), Some("k1"))
        .await
        .expect("an idempotent replay under the run");
    assert_eq!(replay["idempotent_replay"], true, "{replay}");

    // A second report under the run is refused, and writes nothing.
    let err = report(&server, &view, &auth, g1, Some(&run_id), None)
        .await
        .expect_err("a second report under one run");
    assert!(err.contains("already has an outcome report"), "{err}");
    assert_eq!(written(&pool, g1).await, (1, 1, 1), "nothing more on g1");

    // A report without a run is unchanged.
    report(&server, &view, &auth, g0, None, None)
        .await
        .expect("a report without a run");
    assert_eq!(written(&pool, g0).await, (1, 1, 1));
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_run_is_its_starters_alone(pool: PgPool) {
    let scopes = ["claims:read", "claims:write"];
    let (submitter, _s_auth, s_view) = seed_caller(&pool, &scopes).await;
    let (_other, o_auth, o_view) = seed_caller(&pool, &scopes).await;
    let group = personal_group_of(&pool, submitter).await;
    let g0 = generation_of(&pool, "alone", 0, submitter, group).await;
    let server = app_role_server(&pool).await;

    let run = start(&server, &s_view, Some(g0), None)
        .await
        .expect("start");
    let run_id = run["run_id"].as_str().expect("run_id").to_string();

    let theirs = report(&server, &o_view, &o_auth, g0, Some(&run_id), None)
        .await
        .expect_err("another caller's report under the run");
    let unknown_id = Uuid::new_v4().to_string();
    let unknown = report(&server, &o_view, &o_auth, g0, Some(&unknown_id), None)
        .await
        .expect_err("an unknown run id");
    assert_eq!(
        theirs.replace(&run_id, "<run>"),
        unknown.replace(&unknown_id, "<run>"),
        "another caller's run answers exactly like an unknown id"
    );
    assert!(theirs.contains("not found"), "{theirs}");
    assert_eq!(written(&pool, g0).await, (0, 0, 0), "nothing written");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_replay_answers_its_stored_run(pool: PgPool) {
    let scopes = ["claims:read", "claims:write"];
    let (submitter, auth, view) = seed_caller(&pool, &scopes).await;
    let group = personal_group_of(&pool, submitter).await;
    let g0 = generation_of(&pool, "replayed", 0, submitter, group).await;
    let server = app_role_server(&pool).await;
    let run_of = |v: &serde_json::Value| v["run_id"].as_str().expect("run_id").to_string();
    let stored_run = |key: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, Option<Uuid>>(
                "SELECT run_id FROM workflow_outcome_reports \
                 WHERE workflow_id = $1 AND idempotency_key = $2",
            )
            .bind(g0)
            .bind(key)
            .fetch_one(&pool)
            .await
            .expect("stored report")
        }
    };

    // A report made with no run, then a run on the same generation.
    report(&server, &view, &auth, g0, None, Some("k1"))
        .await
        .expect("a report without a run");
    let r = run_of(&start(&server, &view, Some(g0), None).await.expect("run R"));

    // Replaying k1 under R is refused: the stored report has no run.
    let err = report(&server, &view, &auth, g0, Some(&r), Some("k1"))
        .await
        .expect_err("a replay naming a run its report was not recorded under");
    assert!(err.contains("recorded under no run"), "{err}");
    assert!(err.contains("Nothing was written"), "{err}");
    assert_eq!(written(&pool, g0).await, (1, 1, 1), "nothing more written");
    assert_eq!(stored_run("k1").await, None, "k1 stays without a run");

    // A replay without a run answers the stored (absent) run.
    let replay = report(&server, &view, &auth, g0, None, Some("k1"))
        .await
        .expect("a replay without a run");
    assert_eq!(replay["idempotent_replay"], true, "{replay}");
    assert!(replay.get("run_id").is_none(), "{replay}");

    // R was not consumed by the refused replay: its own report is recorded.
    let out = report(&server, &view, &auth, g0, Some(&r), Some("k2"))
        .await
        .expect("R's first report");
    assert_eq!(out["idempotent_replay"], false, "{out}");
    assert_eq!(out["run_id"], r.as_str(), "{out}");
    let r_uuid = Uuid::parse_str(&r).expect("uuid");
    assert_eq!(stored_run("k2").await, Some(r_uuid));
    assert_eq!(written(&pool, g0).await, (2, 2, 2));

    // Two of the caller's own runs: k2 is A's (R's) report; a replay of it
    // naming another run B is refused and names the stored run.
    let b = run_of(&start(&server, &view, Some(g0), None).await.expect("run B"));
    let err = report(&server, &view, &auth, g0, Some(&b), Some("k2"))
        .await
        .expect_err("a replay naming another of the caller's runs");
    assert!(err.contains(&format!("recorded under run {r}")), "{err}");
    assert_eq!(written(&pool, g0).await, (2, 2, 2), "nothing more written");

    // A replay without a run, or naming the stored run, answers the STORED run.
    for named in [None, Some(r.as_str())] {
        let replay = report(&server, &view, &auth, g0, named, Some("k2"))
            .await
            .expect("a replay answered");
        assert_eq!(replay["idempotent_replay"], true, "{replay}");
        assert_eq!(replay["run_id"], r.as_str(), "{replay}");
    }

    // B was not consumed either.
    let out = report(&server, &view, &auth, g0, Some(&b), Some("k3"))
        .await
        .expect("B's first report");
    assert_eq!(out["run_id"], b.as_str(), "{out}");
    assert_eq!(written(&pool, g0).await, (3, 3, 3));
}

/// A phase and a step under it, neither edge with a `plan_index`: the tool and
/// the run return the reconstructed reading, and nothing takes it for a
/// digest. The run starts with a NULL `wfd1` and its report is recorded.
#[sqlx::test(migrations = "../../migrations")]
async fn a_plan_without_a_digest_starts_a_run_that_locks_no_digest(pool: PgPool) {
    let scopes = ["claims:read", "claims:write"];
    let (submitter, auth, view) = seed_caller(&pool, &scopes).await;
    let group = personal_group_of(&pool, submitter).await;
    let wf = generation_of(&pool, "no-digest", 0, submitter, group).await;
    let step: Uuid = sqlx::query_scalar(
        "UPDATE edges SET properties = '{\"level\": 2}' \
          WHERE source_id = $1 AND relationship = 'executes' RETURNING target_id",
    )
    .bind(wf)
    .fetch_one(&pool)
    .await
    .expect("harness: strip plan_index");
    let phase = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, properties) \
         VALUES ($1, 'the phase', $2, 0.8, $3, true, 'public', $4, '{\"level\": 1}'::jsonb)",
    )
    .bind(phase)
    .bind(phase.as_bytes().repeat(2))
    .bind(submitter)
    .bind(group)
    .execute(&pool)
    .await
    .expect("phase claim");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'workflow', $2, 'claim', 'executes', '{\"level\": 1}'::jsonb), \
                ($2, 'claim', $3, 'claim', 'decomposes_to', '{}'::jsonb)",
    )
    .bind(wf)
    .bind(phase)
    .bind(step)
    .execute(&pool)
    .await
    .expect("phase edges");
    let server = app_role_server(&pool).await;

    let run = start(&server, &view, Some(wf), None)
        .await
        .expect("a plan without a digest still starts a run");
    let plan = first_text(
        &epigraph_mcp::tools::workflow_plan::get_workflow_plan(
            &server,
            &view,
            GetWorkflowPlanParams {
                workflow_id: wf.to_string(),
            },
        )
        .await
        .expect("get_workflow_plan"),
    );
    assert_eq!(run["plan"], plan, "one payload");
    assert_eq!(plan["items"], serde_json::json!([]), "{plan}");
    assert_eq!(plan["digest_echo"], serde_json::Value::Null);
    let read = &plan["reconstructed"];
    assert_eq!(read["resolved"], true, "{plan}");
    let ids: Vec<&str> = read["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|i| i["claim_id"].as_str().expect("id"))
        .collect();
    assert_eq!(ids, [phase.to_string(), step.to_string()]);

    assert_eq!(run["wfd1"], serde_json::Value::Null, "{run}");
    let run_id = run["run_id"].as_str().expect("run_id");
    let stored: Option<String> =
        sqlx::query_scalar("SELECT wfd1 FROM workflow_runs WHERE id = $1::text::uuid")
            .bind(run_id)
            .fetch_one(&pool)
            .await
            .expect("the run row");
    assert_eq!(stored, None, "no digest is locked");

    let out = report(&server, &view, &auth, wf, Some(run_id), None)
        .await
        .expect("a report under the run");
    assert_eq!(out["run_id"], run_id, "{out}");
    assert_eq!(written(&pool, wf).await, (1, 1, 1));
}
