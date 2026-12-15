//! Migration 363 (backlog 1b2a760b, with 6b864266, 8a6d11e3 and cbfd49bf): a
//! hierarchical outcome report from a reader WITHOUT authority over the
//! workflow, and its run rows, belong to the reporter's own group; only the
//! submitter's, its operator's or an admin's runs count toward promotion.
//! Measured AS the application role under real stamps.
//!
//! * An outsider's report on a PUBLIC plan is owned by the outsider's group:
//!   a non-member reads neither its `outcome_details` nor its run rows; the
//!   outsider does; the plan counters include it; a retry with its key
//!   replays the stored result; the promotion statistics do not count it.
//! * A promoting reporter's rows keep the plan's tenancy and count; a
//!   plan-tenant reporter's keep the tenancy and do not count.
//! * A plan narrowed after the reports moves the plan-tenanted rows and leaves
//!   the reporter-owned ones where they were.
//! * The database refuses a reporter-owned row on a workflow the session does
//!   not read, on a flat workflow claim, from a session with no write group,
//!   or declared to count; an undeclared run counts on a flat claim only.
//! * The backfill keeps each existing report where 221 put it.
//! * The undo refuses while reporter-owned rows exist, widens them only on
//!   the operator's flag, restores 240's bodies verbatim, and 363 re-applies.
//!
//! # Verified to fail
//!
//! On the pre-363 schema every test fails (no `reporter_owned` /
//! `counts_for_promotion` columns). With 363 applied but its INSERT policies'
//! reporter-owned `EXISTS` on `workflows` removed,
//! `a_reporter_owned_row_is_refused_where_it_would_leak_or_widen` fails on
//! the stranger's insert; with `AND NOT be.reporter_owned` removed from the
//! follow function, `a_plan_change_moves_only_the_plan_tenanted_rows` fails;
//! with the `counts_for_promotion` filter removed from `promotion_stats`,
//! `an_outsiders_report_is_its_own_and_does_not_promote` fails.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::{
    BehavioralExecutionRepository, BehavioralExecutionRow, HierarchicalOutcomeRecord,
    HierarchicalOutcomeResult, NewHierarchicalOutcomeReport, ReporterStanding, ScopedPool,
    SessionGucMode, WorkflowRepository,
};
use sqlx::PgPool;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");
const MIGRATION_363: &str = include_str!("../../../migrations/363_reporter_owned_outcome_rows.sql");
const UNDO_363: &str = include_str!("../../../docs/runbooks/363-undo.sql");

struct World {
    scoped: ScopedPool,
    plain: PgPool,
    submitter: Viewer,
    outsider: Viewer,
    stranger: Viewer,
    submitter_group: Uuid,
    outsider_group: Uuid,
    /// A public plan owned by the submitter's group, with one public step.
    plan: Uuid,
}

async fn plan_row(pool: &PgPool, visibility: &str, owner: Uuid, submitter: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, goal, visibility, owner_group_id, metadata) \
         VALUES ($1, $2, 'a goal', $3, $4, jsonb_build_object('epigraph_submitted_by', $5::text))",
    )
    .bind(id)
    .bind(format!("ror-{id}"))
    .bind(visibility)
    .bind(owner)
    .bind(submitter)
    .execute(pool)
    .await
    .expect("workflow row");
    id
}

/// A level-2 step claim with the plan's own tenancy, linked by `executes`, so
/// `viewer_reads_plan_structure` admits every reader of the plan.
async fn step(pool: &PgPool, agent: Uuid, visibility: &str, owner: Uuid, workflow: Uuid) {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, properties) \
         VALUES ($1, $2, $3, 0.8, $4, true, $5, $6, '{\"level\": 2}'::jsonb)",
    )
    .bind(id)
    .bind(format!("reporter-owned step {id}"))
    .bind(id.as_bytes().repeat(2))
    .bind(agent)
    .bind(visibility)
    .bind(owner)
    .execute(pool)
    .await
    .expect("step claim");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'workflow', $2, 'claim', 'executes')",
    )
    .bind(workflow)
    .bind(id)
    .execute(pool)
    .await
    .expect("executes edge");
}

async fn world(pool: &PgPool) -> World {
    let (s, sg) = fixture::seed_agent_with_group(pool, "ror-submitter").await;
    let (o, og) = fixture::seed_agent_with_group(pool, "ror-outsider").await;
    let (x, _) = fixture::seed_agent_with_group(pool, "ror-stranger").await;
    let plan = plan_row(pool, "public", sg, s).await;
    step(pool, s, "public", sg, plan).await;
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    World {
        scoped,
        plain: fixture::downgraded_pool(pool, "epigraph_app").await,
        submitter: Viewer::resolve(pool, s).await.expect("submitter viewer"),
        outsider: Viewer::resolve(pool, o).await.expect("outsider viewer"),
        stranger: Viewer::resolve(pool, x).await.expect("stranger viewer"),
        submitter_group: sg,
        outsider_group: og,
        plan,
    }
}

fn run_row(workflow_id: Uuid, success: bool, secret: &str) -> BehavioralExecutionRow {
    BehavioralExecutionRow {
        id: Uuid::new_v4(),
        workflow_id,
        goal_text: secret.to_string(),
        success,
        step_beliefs: serde_json::json!({"deviated": false, "deviation_reason": secret}),
        tool_pattern: vec!["bash".into()],
        quality: Some(1.0),
        deviation_count: 0,
        total_steps: 1,
        created_at: chrono::Utc::now(),
        step_claim_id: None,
        run_label: None,
    }
}

/// One report as the transports write it: counters, one step row, the report
/// row, on ONE transaction stamped from `viewer`. Returns the record answer
/// and, for a fresh report, its id.
async fn report(
    w: &World,
    viewer: &Viewer,
    workflow: Uuid,
    standing: ReporterStanding,
    key: Option<&str>,
    details: &str,
) -> (HierarchicalOutcomeRecord, Option<Uuid>) {
    let mut tx = w.scoped.begin_as(viewer).await.expect("stamped tx");
    let record =
        WorkflowRepository::record_hierarchical_outcome(&mut tx, viewer, workflow, true, 0.0, key)
            .await
            .expect("record");
    let HierarchicalOutcomeRecord::Recorded(counters) = record.clone() else {
        tx.commit().await.expect("commit");
        return (record, None);
    };
    BehavioralExecutionRepository::create_reported(
        &mut *tx,
        run_row(workflow, true, details),
        None,
        standing,
        None,
    )
    .await
    .expect("step row");
    let result = HierarchicalOutcomeResult {
        counters,
        variance: 0.0,
        step_executions_written: 1,
        unresolved_step_indices: vec![],
        outcome_claim_id: None,
    };
    let id = WorkflowRepository::insert_hierarchical_outcome_report(
        &mut tx,
        viewer,
        NewHierarchicalOutcomeReport {
            workflow_id: workflow,
            idempotency_key: key,
            success: true,
            quality: Some(1.0),
            run_label: None,
            outcome_details: details,
            result: &result,
            metrics: None,
            standing,
            run_id: None,
        },
    )
    .await
    .expect("report row");
    tx.commit().await.expect("commit");
    (record, Some(id))
}

/// `(owner_group_id, visibility, reporter_owned, counts_for_promotion)` of the
/// report row with these details, and of the run rows whose goal is them,
/// read on the harness superuser.
async fn stamps(pool: &PgPool, details: &str) -> Vec<(Uuid, String, bool, bool)> {
    let mut rows: Vec<(Uuid, String, bool, bool)> = sqlx::query_as(
        "SELECT owner_group_id, visibility::text, reporter_owned, counts_for_promotion \
           FROM workflow_outcome_reports WHERE outcome_details = $1 \
         UNION ALL \
         SELECT owner_group_id, visibility::text, reporter_owned, counts_for_promotion \
           FROM behavioral_executions WHERE goal_text = $1",
    )
    .bind(details)
    .fetch_all(pool)
    .await
    .expect("stamps");
    rows.sort();
    rows
}

/// What `viewer`'s stamped session reads of `details`: report rows, run rows.
async fn reads(w: &World, viewer: &Viewer, details: &str) -> (i64, i64) {
    let mut read = w.scoped.read_as(viewer).await.expect("stamped read");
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

async fn stats(w: &World, viewer: &Viewer, workflow: Uuid) -> ((i64, i64), (i64, i64)) {
    let mut read = w.scoped.read_as(viewer).await.expect("stamped read");
    let all = BehavioralExecutionRepository::success_stats(&mut *read, viewer, workflow, 50)
        .await
        .expect("success_stats");
    let promo = BehavioralExecutionRepository::promotion_stats(&mut *read, viewer, workflow, 50)
        .await
        .expect("promotion_stats");
    read.commit().await.expect("close read");
    (all, promo)
}

async fn use_count(pool: &PgPool, workflow: Uuid) -> Option<i64> {
    sqlx::query_scalar("SELECT (metadata->>'use_count')::bigint FROM workflows WHERE id = $1")
        .bind(workflow)
        .fetch_one(pool)
        .await
        .expect("counters")
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_outsiders_report_is_its_own_and_does_not_promote(pool: PgPool) {
    let w = world(&pool).await;
    let secret = "outsider run details";
    let (first, report_id) = report(
        &w,
        &w.outsider,
        w.plan,
        ReporterStanding::Outsider,
        Some("k-1"),
        secret,
    )
    .await;
    assert!(matches!(first, HierarchicalOutcomeRecord::Recorded(_)));

    assert_eq!(
        stamps(&pool, secret).await,
        vec![
            (w.outsider_group, "group".to_string(), true, false),
            (w.outsider_group, "group".to_string(), true, false),
        ],
        "the report row and its run row are the outsider's own group's"
    );
    assert_eq!(
        reads(&w, &w.stranger, secret).await,
        (0, 0),
        "a non-member of the reporter's group reads neither the report nor the run"
    );
    assert_eq!(
        reads(&w, &w.submitter, secret).await,
        (0, 0),
        "the plan's own submitter does not read an outsider's private report"
    );
    assert_eq!(reads(&w, &w.outsider, secret).await, (1, 1));
    let unstamped: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM workflow_outcome_reports WHERE outcome_details = $1",
    )
    .bind(secret)
    .fetch_one(&w.plain)
    .await
    .expect("unstamped read");
    assert_eq!(unstamped, 0, "an unstamped session reads no private report");

    assert_eq!(
        use_count(&pool, w.plan).await,
        Some(1),
        "the counters include it"
    );

    let (again, none) = report(
        &w,
        &w.outsider,
        w.plan,
        ReporterStanding::Outsider,
        Some("k-1"),
        secret,
    )
    .await;
    assert!(none.is_none());
    match again {
        HierarchicalOutcomeRecord::Replayed { report_id: id, .. } => {
            assert_eq!(Some(id), report_id, "the retry replays the stored report");
        }
        other => panic!("a retry must replay: {other:?}"),
    }
    assert_eq!(
        use_count(&pool, w.plan).await,
        Some(1),
        "a replay moves nothing"
    );

    // The outsider still counts its own run as a run; nobody counts it toward
    // promotion.
    assert_eq!(stats(&w, &w.outsider, w.plan).await, ((1, 1), (0, 0)));
    assert_eq!(stats(&w, &w.stranger, w.plan).await, ((0, 0), (0, 0)));
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_authority_report_keeps_the_plan_tenancy(pool: PgPool) {
    let w = world(&pool).await;
    report(
        &w,
        &w.submitter,
        w.plan,
        ReporterStanding::Promoting,
        None,
        "submitter run",
    )
    .await;
    report(
        &w,
        &w.outsider,
        w.plan,
        ReporterStanding::PlanTenant,
        None,
        "plan-tenant run",
    )
    .await;
    assert_eq!(
        stamps(&pool, "submitter run").await,
        vec![
            (w.submitter_group, "public".to_string(), false, true),
            (w.submitter_group, "public".to_string(), false, true),
        ]
    );
    assert_eq!(
        stamps(&pool, "plan-tenant run").await,
        vec![
            (w.submitter_group, "public".to_string(), false, false),
            (w.submitter_group, "public".to_string(), false, false),
        ]
    );
    assert_eq!(reads(&w, &w.stranger, "submitter run").await, (1, 1));
    assert_eq!(
        stats(&w, &w.stranger, w.plan).await,
        ((2, 2), (1, 1)),
        "every reader counts both runs as runs, and only the promoting one toward promotion"
    );
    assert_eq!(use_count(&pool, w.plan).await, Some(2));
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_plan_change_moves_only_the_plan_tenanted_rows(pool: PgPool) {
    let w = world(&pool).await;
    report(
        &w,
        &w.submitter,
        w.plan,
        ReporterStanding::Promoting,
        None,
        "follows",
    )
    .await;
    report(
        &w,
        &w.outsider,
        w.plan,
        ReporterStanding::Outsider,
        None,
        "stays",
    )
    .await;
    sqlx::query("UPDATE workflows SET visibility = 'group' WHERE id = $1")
        .bind(w.plan)
        .execute(&pool)
        .await
        .expect("privatize the plan");
    assert_eq!(
        stamps(&pool, "follows").await,
        vec![
            (w.submitter_group, "group".to_string(), false, true),
            (w.submitter_group, "group".to_string(), false, true),
        ],
        "a plan-tenanted report and run follow the narrowed plan"
    );
    assert_eq!(reads(&w, &w.stranger, "follows").await, (0, 0));
    assert_eq!(
        stamps(&pool, "stays").await,
        vec![
            (w.outsider_group, "group".to_string(), true, false),
            (w.outsider_group, "group".to_string(), true, false),
        ],
        "a reporter-owned report and run stay the reporter's"
    );

    sqlx::query("UPDATE workflows SET visibility = 'public' WHERE id = $1")
        .bind(w.plan)
        .execute(&pool)
        .await
        .expect("publish the plan again");
    assert_eq!(
        reads(&w, &w.stranger, "stays").await,
        (0, 0),
        "publishing the plan never publishes a reporter's own rows"
    );
}

/// `(workflow, report count)` of `behavioral_affinity_hierarchical` for
/// `goal`, read on `viewer`'s stamped session.
async fn affinity(w: &World, viewer: &Viewer, goal: &str) -> Vec<(Uuid, i64)> {
    let mut read = w.scoped.read_as(viewer).await.expect("stamped read");
    let hits = BehavioralExecutionRepository::behavioral_affinity_hierarchical(
        &mut *read, goal, 0.5, 1, 20,
    )
    .await
    .expect("affinity");
    read.commit().await.expect("close read");
    hits.into_iter().map(|(id, _, n)| (id, n)).collect()
}

/// Backlog 8a6d11e3's second half: a reporter-owned run still feeds
/// `behavioral_affinity_hierarchical` (find_workflow's hierarchical affinity,
/// run on the caller's stamped read) for the reporter's own group, and for
/// nobody else.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reporter_owned_run_feeds_its_own_groups_affinity_only(pool: PgPool) {
    let w = world(&pool).await;
    sqlx::query("UPDATE workflows SET truth_value = 0.9 WHERE id = $1")
        .bind(w.plan)
        .execute(&pool)
        .await
        .expect("a live plan");
    let mut v = vec!["0"; 1536];
    v[7] = "1";
    let goal = format!("[{}]", v.join(","));

    let mut tx = w.scoped.begin_as(&w.outsider).await.expect("tx");
    BehavioralExecutionRepository::create_reported(
        &mut *tx,
        run_row(w.plan, true, "affinity run"),
        Some(&goal),
        ReporterStanding::Outsider,
        None,
    )
    .await
    .expect("reporter-owned run with a goal embedding");
    tx.commit().await.expect("commit");

    assert_eq!(
        affinity(&w, &w.outsider, &goal).await,
        vec![(w.plan, 1)],
        "the reporter's own group still sees its run in the affinity"
    );
    assert!(
        affinity(&w, &w.stranger, &goal).await.is_empty(),
        "a reader of the public plan outside the reporter's group does not"
    );
}

/// `Err(SQLSTATE)` or `Ok(())` of `sql` (binding `a`, `b`) on a transaction
/// stamped from `viewer` (or the unstamped application pool), rolled back.
async fn try_write(w: &World, viewer: Option<&Viewer>, sql: &str, a: Uuid) -> Result<(), String> {
    let code = |e: sqlx::Error| {
        e.as_database_error()
            .and_then(|d| d.code().map(|c| c.to_string()))
            .unwrap_or_else(|| e.to_string())
    };
    match viewer {
        Some(v) => {
            let mut tx = w.scoped.begin_as(v).await.expect("stamped tx");
            let r = sqlx::query(sql)
                .bind(a)
                .execute(&mut *tx)
                .await
                .map(|_| ())
                .map_err(code);
            drop(tx);
            r
        }
        None => {
            let mut tx = w.plain.begin().await.expect("plain tx");
            let r = sqlx::query(sql)
                .bind(a)
                .execute(&mut *tx)
                .await
                .map(|_| ())
                .map_err(code);
            drop(tx);
            r
        }
    }
}

const OWNED_REPORT: &str = "INSERT INTO workflow_outcome_reports \
     (workflow_id, success, result, reporter_owned) VALUES ($1, true, '{}'::jsonb, true)";
const OWNED_RUN: &str = "INSERT INTO behavioral_executions \
     (id, workflow_id, goal_text, success, step_beliefs, tool_pattern, reporter_owned) \
     VALUES (gen_random_uuid(), $1, 'x', true, '{}'::jsonb, ARRAY['t'], true)";

#[sqlx::test(migrations = "../../migrations")]
async fn a_reporter_owned_row_is_refused_where_it_would_leak_or_widen(pool: PgPool) {
    let w = world(&pool).await;
    let submitter_id = w.submitter.principal().expect("submitter");
    let private = plan_row(&pool, "group", w.submitter_group, submitter_id).await;

    // A workflow the session does not read: the stamp's definer finds it, the
    // policy's EXISTS (under `workflows_read`) does not.
    assert_eq!(
        try_write(&w, Some(&w.stranger), OWNED_REPORT, private).await,
        Err("42501".into()),
        "a reporter-owned report on an unreadable workflow"
    );
    assert_eq!(
        try_write(&w, Some(&w.stranger), OWNED_RUN, private).await,
        Err("42501".into()),
        "a reporter-owned run on an unreadable workflow"
    );
    assert_eq!(
        try_write(&w, Some(&w.outsider), OWNED_REPORT, w.plan).await,
        Ok(())
    );

    // A flat workflow claim has no workflow authority: reporter-owned runs
    // name `workflows` rows only.
    let flat = fixture::seed_public_claim(&pool, submitter_id, "ror flat workflow").await;
    assert_eq!(
        try_write(&w, Some(&w.outsider), OWNED_RUN, flat).await,
        Err("23503".into())
    );

    // No principal, so no write group to own the row.
    assert_eq!(
        try_write(&w, None, OWNED_REPORT, w.plan).await,
        Err("42501".into()),
        "an unstamped session has no group to own a private report"
    );

    // A reporter-owned row never counts toward promotion.
    assert_eq!(
        try_write(
            &w,
            Some(&w.outsider),
            "INSERT INTO workflow_outcome_reports \
                 (workflow_id, success, result, reporter_owned, counts_for_promotion) \
             VALUES ($1, true, '{}'::jsonb, true, true)",
            w.plan
        )
        .await,
        Err("23514".into())
    );

    // A declared pair is overwritten: a reporter cannot publish its own row
    // or file it under the plan's group.
    let mut tx = w.scoped.begin_as(&w.outsider).await.expect("tx");
    let stamped: (Uuid, String) = sqlx::query_as(
        "INSERT INTO workflow_outcome_reports \
             (workflow_id, success, result, reporter_owned, owner_group_id, visibility) \
         VALUES ($1, true, '{}'::jsonb, true, $2, 'public') \
         RETURNING owner_group_id, visibility::text",
    )
    .bind(w.plan)
    .bind(w.submitter_group)
    .fetch_one(&mut *tx)
    .await
    .expect("declared reporter-owned report");
    drop(tx);
    assert_eq!(stamped, (w.outsider_group, "group".to_string()));

    // An undeclared run: a `workflows` row's does not count, a flat claim's
    // does (240's writers of flat runs are unchanged).
    let mut tx = w.scoped.begin_as(&w.submitter).await.expect("tx");
    for wf in [w.plan, flat] {
        BehavioralExecutionRepository::create(&mut *tx, run_row(wf, true, "undeclared"), None)
            .await
            .expect("undeclared run");
    }
    let counts: Vec<(Uuid, bool)> = sqlx::query_as(
        "SELECT workflow_id, counts_for_promotion FROM behavioral_executions \
          WHERE goal_text = 'undeclared' ORDER BY workflow_id = $1 DESC",
    )
    .bind(w.plan)
    .fetch_all(&mut *tx)
    .await
    .expect("read back");
    drop(tx);
    assert_eq!(counts, vec![(w.plan, false), (flat, true)]);
}

/// Migrate to 362, seed reports as 221 stored them, then apply 363.
#[sqlx::test(migrations = false)]
async fn the_backfill_keeps_each_report_where_its_workflow_put_it(pool: PgPool) {
    let before = sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version < 363)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    };
    let mut conn = pool.acquire().await.expect("acquire");
    before.run(&mut *conn).await.expect("migrate to 362");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    drop(conn);

    let (s, sg) = fixture::seed_agent_with_group(&pool, "ror-bf-submitter").await;
    let (o, _) = fixture::seed_agent_with_group(&pool, "ror-bf-other").await;
    let public = plan_row(&pool, "public", sg, s).await;
    let private = plan_row(&pool, "group", sg, s).await;
    for (wf, reporter, details) in [
        (public, Some(s), "bf submitter public"),
        (public, Some(o), "bf other public"),
        (private, Some(s), "bf submitter private"),
        (private, None, "bf nobody private"),
    ] {
        sqlx::query(
            "INSERT INTO workflow_outcome_reports \
                 (workflow_id, reporter_id, success, outcome_details, result) \
             VALUES ($1, $2, true, $3, '{}'::jsonb)",
        )
        .bind(wf)
        .bind(reporter)
        .bind(details)
        .execute(&pool)
        .await
        .expect("seed a 221 report");
    }
    sqlx::query(
        "INSERT INTO behavioral_executions \
             (id, workflow_id, goal_text, success, step_beliefs, tool_pattern) \
         VALUES (gen_random_uuid(), $1, 'bf run', true, '{}'::jsonb, ARRAY['t'])",
    )
    .bind(public)
    .execute(&pool)
    .await
    .expect("seed a 240 run");

    let mut conn = pool.acquire().await.expect("acquire");
    MIGRATOR.run(&mut *conn).await.expect("migrate to head");
    drop(conn);

    for (details, expected) in [
        ("bf submitter public", (sg, "public", false, true)),
        ("bf other public", (sg, "public", false, false)),
        ("bf submitter private", (sg, "group", false, true)),
        ("bf nobody private", (sg, "group", false, false)),
    ] {
        let got: (Uuid, String, bool, bool) = sqlx::query_as(
            "SELECT owner_group_id, visibility::text, reporter_owned, counts_for_promotion \
               FROM workflow_outcome_reports WHERE outcome_details = $1",
        )
        .bind(details)
        .fetch_one(&pool)
        .await
        .expect("backfilled report");
        assert_eq!(
            got,
            (expected.0, expected.1.to_string(), expected.2, expected.3),
            "{details}"
        );
    }
    let run: (bool, bool) = sqlx::query_as(
        "SELECT reporter_owned, counts_for_promotion FROM behavioral_executions \
          WHERE goal_text = 'bf run'",
    )
    .fetch_one(&pool)
    .await
    .expect("backfilled run");
    assert_eq!(run, (false, true), "a run recorded before 363 still counts");
}

async fn md5_of(pool: &PgPool, f: &str) -> Option<String> {
    sqlx::query_scalar("SELECT md5(prosrc) FROM pg_proc WHERE oid = to_regprocedure($1)")
        .bind(f)
        .fetch_optional(pool)
        .await
        .expect("md5")
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_undo_refuses_to_widen_unless_told_and_round_trips(pool: PgPool) {
    let w = world(&pool).await;
    report(
        &w,
        &w.outsider,
        w.plan,
        ReporterStanding::Outsider,
        None,
        "undo private",
    )
    .await;

    let mut conn = pool.acquire().await.expect("acquire");
    let refused = sqlx::raw_sql(UNDO_363)
        .execute(&mut *conn)
        .await
        .expect_err("the undo must refuse while a reporter-owned row exists");
    sqlx::query("ROLLBACK")
        .execute(&mut *conn)
        .await
        .expect("leave the aborted undo transaction");
    drop(conn);
    assert_eq!(
        refused
            .as_database_error()
            .and_then(|d| d.code().map(|c| c.to_string())),
        Some("55000".to_string()),
        "{refused}"
    );
    let still: i64 =
        sqlx::query_scalar("SELECT count(*) FROM workflow_outcome_reports WHERE reporter_owned")
            .fetch_one(&pool)
            .await
            .expect("363 still applied");
    assert_eq!(still, 1);

    let mut conn = pool.acquire().await.expect("acquire");
    sqlx::query("SET epigraph.undo_363_widen = 'on'")
        .execute(&mut *conn)
        .await
        .expect("operator flag");
    sqlx::raw_sql(UNDO_363)
        .execute(&mut *conn)
        .await
        .expect("the undo with the flag");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    drop(conn);

    for (f, md5) in [
        (
            "public.epigraph_behavioral_execution_inherit_tenancy()",
            "3e2db9e044b152f09280dcc9f6f8089a",
        ),
        (
            "public.epigraph_workflow_behavioral_executions_follow()",
            "dfac745633133faad18269afd279913d",
        ),
        (
            "public.epigraph_claim_behavioral_executions_follow()",
            "323a0eaec9773d7a3057e6e0962c70f3",
        ),
    ] {
        assert_eq!(
            md5_of(&pool, f).await.as_deref(),
            Some(md5),
            "{f} is 240's body again"
        );
    }
    let cols: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' \
           AND column_name IN ('reporter_owned', 'counts_for_promotion') \
           AND table_name IN ('workflow_outcome_reports', 'behavioral_executions')",
    )
    .fetch_one(&pool)
    .await
    .expect("columns");
    assert_eq!(cols, 0);
    // 221's posture: the report is read through its (public) workflow again.
    assert_eq!(
        reads_details(&w, &w.stranger, "undo private").await,
        1,
        "the flag widened the row, as documented"
    );

    // And 363 re-applies over the undone schema.
    sqlx::raw_sql(&format!("BEGIN;\n{MIGRATION_363}\nCOMMIT;"))
        .execute(&pool)
        .await
        .expect("363 re-applies after its undo");
    assert_eq!(
        stamps_report(&pool, "undo private").await,
        (w.submitter_group, "public".to_string(), false, false),
        "re-applied, the widened row is backfilled as a plan row"
    );
}

async fn reads_details(w: &World, viewer: &Viewer, details: &str) -> i64 {
    let mut read = w.scoped.read_as(viewer).await.expect("stamped read");
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM workflow_outcome_reports WHERE outcome_details = $1",
    )
    .bind(details)
    .fetch_one(&mut *read)
    .await
    .expect("policy read");
    read.commit().await.expect("close read");
    n
}

async fn stamps_report(pool: &PgPool, details: &str) -> (Uuid, String, bool, bool) {
    sqlx::query_as(
        "SELECT owner_group_id, visibility::text, reporter_owned, counts_for_promotion \
           FROM workflow_outcome_reports WHERE outcome_details = $1",
    )
    .bind(details)
    .fetch_one(pool)
    .await
    .expect("report stamp")
}
