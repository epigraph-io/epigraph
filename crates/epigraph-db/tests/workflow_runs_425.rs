//! Migration 425 (backlog e85a6d5f): `workflow_runs`, the run a hierarchical
//! outcome report can be held to, `WorkflowRunRepository`, and the one-report-
//! per-run index on `workflow_outcome_reports`.
//!
//! Measured on the APPLICATION ROLE (`epigraph_app`, non-bypassing) wherever
//! row security is the claim; the superuser pool the harness hands out
//! bypasses every policy, so an isolation assertion there would be vacuous.
//!
//! * `the_table_is_forced_and_the_application_holds_select_and_insert_only`.
//! * `a_principal_reads_and_starts_only_its_own_runs`: stamped as A, a run of
//!   a plan A reads is recorded with the row's own generation; stamped as B,
//!   A's run is invisible (to the repository and to an unfiltered SELECT) and
//!   a run naming A is refused; nobody starts a run on a plan it cannot read;
//!   an unstamped application session reads none and writes none.
//! * `the_live_head_skips_retired_and_unreadable_generations`.
//! * `a_run_takes_one_outcome_report`: a second report row under one run id is
//!   refused with the designed refusal; reports without a run never collide.
//! * `the_425_undo_returns_the_catalog_below_425`: `docs/runbooks/425-undo.sql`,
//!   run twice, leaves the catalog exactly as it is below 425.
//!
//! Verified to fail: with 425's read and insert policies rewritten to
//! `USING (true)` / `WITH CHECK (true)` the isolation test fails; with the
//! unique index dropped the one-report test fails; with the undo's DROP TABLE
//! removed the undo test fails.

#[path = "viewer_fixture.rs"]
mod fixture;

use std::collections::BTreeSet;

use epigraph_db::repos::workflow_run::{RUN_ALREADY_REPORTED, RUN_ONCE_INDEX};
use epigraph_db::{
    DbError, HierarchicalOutcomeCounters, HierarchicalOutcomeResult, NewHierarchicalOutcomeReport,
    ReporterStanding, ScopedPool, SessionGucMode, Viewer, WorkflowRepository,
    WorkflowRunRepository,
};
use sqlx::PgPool;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

const INSUFFICIENT_PRIVILEGE: &str = "42501";

fn db_code(e: &DbError) -> Option<String> {
    match e {
        DbError::QueryFailed { source } => source
            .as_database_error()
            .and_then(|d| d.code())
            .map(|c| c.to_string()),
        _ => None,
    }
}

async fn app_scoped(pool: &PgPool) -> ScopedPool {
    let url = fixture::database_url_for(pool).await;
    ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
        .await
        .expect("application-role ScopedPool")
}

async fn superuser_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*)::bigint FROM public.workflow_runs")
        .fetch_one(pool)
        .await
        .expect("count")
}

/// A `workflows` row of `owner`'s tenancy, at `generation`.
async fn workflow_row(
    pool: &PgPool,
    name: &str,
    generation: i32,
    visibility: &str,
    owner: Uuid,
) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, generation, goal, visibility, owner_group_id) \
         VALUES ($1, $2, $3, 'a goal', $4, $5)",
    )
    .bind(id)
    .bind(name)
    .bind(generation)
    .bind(visibility)
    .bind(owner)
    .execute(pool)
    .await
    .expect("workflow row");
    id
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_table_is_forced_and_the_application_holds_select_and_insert_only(pool: PgPool) {
    let (enabled, forced): (bool, bool) = sqlx::query_as(
        "SELECT relrowsecurity, relforcerowsecurity FROM pg_class \
          WHERE oid = 'public.workflow_runs'::regclass",
    )
    .fetch_one(&pool)
    .await
    .expect("the table exists");
    assert!(enabled && forced, "ENABLE and FORCE row security");

    let mut held = BTreeSet::new();
    for privilege in [
        "SELECT",
        "INSERT",
        "UPDATE",
        "DELETE",
        "TRUNCATE",
        "REFERENCES",
        "TRIGGER",
    ] {
        let has: bool = sqlx::query_scalar(
            "SELECT has_table_privilege('epigraph_app', 'public.workflow_runs', $1)",
        )
        .bind(privilege)
        .fetch_one(&pool)
        .await
        .expect("privilege probe");
        if has {
            held.insert(privilege);
        }
    }
    assert_eq!(
        held,
        BTreeSet::from(["INSERT", "SELECT"]),
        "the application role holds SELECT and INSERT only"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_principal_reads_and_starts_only_its_own_runs(pool: PgPool) {
    let (a, ga) = fixture::seed_agent_with_group(&pool, "run-a").await;
    let (b, gb) = fixture::seed_agent_with_group(&pool, "run-b").await;
    let public = workflow_row(&pool, "run-public", 3, "public", ga).await;
    let private_b = workflow_row(&pool, "run-private-b", 0, "group", gb).await;
    let scoped = app_scoped(&pool).await;
    let viewer_a = Viewer::resolve(&pool, a).await.expect("viewer a");
    let viewer_b = Viewer::resolve(&pool, b).await.expect("viewer b");

    // A starts a run of the public plan: the generation is the row's own.
    let mut tx = scoped.begin_as(&viewer_a).await.expect("begin_as a");
    let run = WorkflowRunRepository::start(&mut tx, &viewer_a, a, public, None)
        .await
        .expect("start")
        .expect("A reads the public plan");
    assert_eq!(
        (run.principal_id, run.workflow_id, run.generation),
        (a, public, 3),
        "the run locks the row's own generation"
    );
    assert_eq!(run.canonical_name, "run-public");
    assert_eq!(
        WorkflowRunRepository::find_own(&mut tx, a, run.id)
            .await
            .expect("find"),
        Some(run.clone()),
        "A finds its own run"
    );
    // A cannot start a run on B's private plan: the row is not readable.
    assert_eq!(
        WorkflowRunRepository::start(&mut tx, &viewer_a, a, private_b, None)
            .await
            .expect("start on an unreadable plan is not an error"),
        None,
        "a run on a plan A cannot read"
    );
    tx.commit().await.expect("commit a");
    assert_eq!(superuser_count(&pool).await, 1, "one run");

    // B cannot read A's run, by the repository or by an unfiltered read.
    let mut tx = scoped.begin_as(&viewer_b).await.expect("begin_as b");
    assert_eq!(
        WorkflowRunRepository::find_own(&mut tx, a, run.id)
            .await
            .expect("find"),
        None,
        "B reads A's run by naming A's principal"
    );
    assert_eq!(
        WorkflowRunRepository::find_own(&mut tx, b, run.id)
            .await
            .expect("find"),
        None,
        "B reads A's run under its own principal"
    );
    let visible: i64 = sqlx::query_scalar("SELECT count(*)::bigint FROM public.workflow_runs")
        .fetch_one(&mut *tx)
        .await
        .expect("count as b");
    assert_eq!(visible, 0, "an unfiltered read shows B none of A's runs");
    drop(tx);

    // B cannot start a run under A's principal.
    let mut tx = scoped.begin_as(&viewer_b).await.expect("begin_as b");
    let e = WorkflowRunRepository::start(&mut tx, &viewer_b, a, public, None)
        .await
        .expect_err("B started a run under A's principal");
    assert_eq!(db_code(&e).as_deref(), Some(INSUFFICIENT_PRIVILEGE), "{e}");
    drop(tx);

    // The insert policy itself refuses a run on a plan the session cannot
    // read, whatever the statement selects.
    let mut tx = scoped.begin_as(&viewer_a).await.expect("begin_as a");
    let e = sqlx::query(
        "INSERT INTO workflow_runs (principal_id, workflow_id, canonical_name, generation) \
         VALUES ($1, $2, 'run-private-b', 0)",
    )
    .bind(a)
    .bind(private_b)
    .execute(&mut *tx)
    .await
    .expect_err("A recorded a run on a plan it cannot read");
    assert_eq!(
        e.as_database_error().and_then(|d| d.code()).as_deref(),
        Some(INSUFFICIENT_PRIVILEGE),
        "{e}"
    );
    drop(tx);

    // An unstamped application session reads none and writes none.
    let raw = fixture::downgraded_pool(&pool, "epigraph_app").await;
    let unstamped: i64 = sqlx::query_scalar("SELECT count(*)::bigint FROM public.workflow_runs")
        .fetch_one(&raw)
        .await
        .expect("count unstamped");
    assert_eq!(unstamped, 0, "an unstamped session reads no run");
    let e = sqlx::query(
        "INSERT INTO workflow_runs (principal_id, workflow_id, canonical_name, generation) \
         VALUES ($1, $2, 'run-public', 3)",
    )
    .bind(a)
    .bind(public)
    .execute(&raw)
    .await
    .expect_err("an unstamped session recorded a run");
    assert_eq!(
        e.as_database_error().and_then(|d| d.code()).as_deref(),
        Some(INSUFFICIENT_PRIVILEGE),
        "{e}"
    );
    assert_eq!(superuser_count(&pool).await, 1, "nothing else was written");
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_live_head_skips_retired_and_unreadable_generations(pool: PgPool) {
    let (a, ga) = fixture::seed_agent_with_group(&pool, "head-a").await;
    let (_b, gb) = fixture::seed_agent_with_group(&pool, "head-b").await;
    let g0 = workflow_row(&pool, "head-lineage", 0, "public", ga).await;
    let g1 = workflow_row(&pool, "head-lineage", 1, "public", ga).await;
    let g2 = workflow_row(&pool, "head-lineage", 2, "public", ga).await;
    // Generation 3 is private to a group A is not in.
    let _g3 = workflow_row(&pool, "head-lineage", 3, "group", gb).await;
    sqlx::query("UPDATE workflows SET retired_at = now() WHERE id = $1")
        .bind(g2)
        .execute(&pool)
        .await
        .expect("retire generation 2");
    let scoped = app_scoped(&pool).await;
    let viewer_a = Viewer::resolve(&pool, a).await.expect("viewer a");

    let mut tx = scoped.begin_as(&viewer_a).await.expect("begin_as a");
    assert_eq!(
        WorkflowRunRepository::live_head(&mut tx, &viewer_a, "head-lineage")
            .await
            .expect("live head"),
        Some(g1),
        "generation 3 is unreadable and generation 2 is retired, so the live head is 1"
    );
    assert_eq!(
        WorkflowRunRepository::live_head(&mut tx, &viewer_a, "no-such-lineage")
            .await
            .expect("live head"),
        None
    );
    drop(tx);
    let _ = g0;
}

/// One report row on `workflow` under `run_id`, as `viewer`, committed.
async fn report_under(
    scoped: &ScopedPool,
    viewer: &Viewer,
    workflow: Uuid,
    run_id: Option<Uuid>,
) -> Result<Uuid, DbError> {
    let result = HierarchicalOutcomeResult {
        counters: HierarchicalOutcomeCounters {
            use_count: 1,
            success_count: 1,
            failure_count: 0,
            avg_variance: 0.0,
        },
        variance: 0.0,
        step_executions_written: 0,
        unresolved_step_indices: vec![],
        outcome_claim_id: None,
    };
    let mut tx = scoped.begin_as(viewer).await.expect("begin_as");
    let id = WorkflowRepository::insert_hierarchical_outcome_report(
        &mut tx,
        viewer,
        NewHierarchicalOutcomeReport {
            workflow_id: workflow,
            idempotency_key: None,
            success: true,
            quality: Some(1.0),
            run_label: None,
            outcome_details: "",
            result: &result,
            metrics: None,
            standing: ReporterStanding::PlanTenant,
            run_id,
        },
    )
    .await?;
    tx.commit().await.expect("commit");
    Ok(id)
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_run_takes_one_outcome_report(pool: PgPool) {
    let (a, ga) = fixture::seed_agent_with_group(&pool, "once-a").await;
    let plan = workflow_row(&pool, "once-plan", 0, "group", ga).await;
    let scoped = app_scoped(&pool).await;
    let viewer_a = Viewer::resolve(&pool, a).await.expect("viewer a");

    let mut tx = scoped.begin_as(&viewer_a).await.expect("begin_as a");
    let run = WorkflowRunRepository::start(&mut tx, &viewer_a, a, plan, None)
        .await
        .expect("start")
        .expect("A reads its group's plan");
    tx.commit().await.expect("commit");

    report_under(&scoped, &viewer_a, plan, Some(run.id))
        .await
        .expect("the run's first report");
    let e = report_under(&scoped, &viewer_a, plan, Some(run.id))
        .await
        .expect_err("a second report under the same run");
    match &e {
        DbError::Refused { message, .. } => assert_eq!(message, RUN_ALREADY_REPORTED),
        other => panic!("expected the {RUN_ONCE_INDEX} refusal, got {other:?}"),
    }
    // Reports without a run never collide.
    report_under(&scoped, &viewer_a, plan, None)
        .await
        .expect("an unkeyed report without a run");
    report_under(&scoped, &viewer_a, plan, None)
        .await
        .expect("another one");
    let stored: Vec<Option<Uuid>> = sqlx::query_scalar(
        "SELECT run_id FROM workflow_outcome_reports WHERE workflow_id = $1 ORDER BY created_at",
    )
    .bind(plan)
    .fetch_all(&pool)
    .await
    .expect("reports");
    assert_eq!(stored, vec![Some(run.id), None, None]);
}

fn up_to(max: i64) -> sqlx::migrate::Migrator {
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version <= max)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    }
}

/// Run `migrator` on one connection and reset it: 001's pg_dump header leaves
/// session-level SETs behind.
async fn migrate(pool: &PgPool, migrator: &sqlx::migrate::Migrator) {
    let mut conn = pool.acquire().await.expect("acquire");
    migrator.run(&mut *conn).await.expect("migrate");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

/// The `public` catalog by name: relations (with ACL), columns, policies,
/// triggers and constraints.
async fn catalog(pool: &PgPool) -> BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT 'rel ' || c.relname || ' ' || c.relkind::text || ' ' \
                || COALESCE(c.relacl::text, '-') \
           FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'col ' || c.relname || '.' || a.attname \
           FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid \
          WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r' \
            AND a.attnum > 0 AND NOT a.attisdropped \
         UNION ALL \
         SELECT 'pol ' || c.relname || '.' || pol.polname \
           FROM pg_policy pol JOIN pg_class c ON c.oid = pol.polrelid \
          WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'trg ' || c.relname || '.' || t.tgname \
           FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid \
          WHERE NOT t.tgisinternal AND c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'con ' || c.relname || '.' || k.conname \
           FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid \
          WHERE c.relnamespace = 'public'::regnamespace",
    )
    .fetch_all(pool)
    .await
    .expect("catalog");
    rows.into_iter().collect()
}

#[sqlx::test(migrations = false)]
async fn the_425_undo_returns_the_catalog_below_425(pool: PgPool) {
    migrate(&pool, &up_to(424)).await;
    let before = catalog(&pool).await;
    migrate(&pool, &up_to(425)).await;
    let through = catalog(&pool).await;
    let added: BTreeSet<&String> = through.difference(&before).collect();
    let removed: BTreeSet<&String> = before.difference(&through).collect();
    for name in [
        "rel workflow_runs r",
        "rel workflow_outcome_reports_run_once i",
        "col workflow_outcome_reports.run_id",
        "col behavioral_executions.run_id",
        "pol workflow_runs.workflow_runs_read",
        "pol workflow_runs.workflow_runs_insert",
        "trg workflow_runs.role_agent_write_check",
        "con workflow_runs.workflow_runs_pkey",
    ] {
        assert!(
            added.iter().any(|e| e.starts_with(name)),
            "CALIBRATION: 425 adds {name}: {added:?}"
        );
    }
    assert!(
        removed.is_empty(),
        "CALIBRATION: 425 only adds; it changes nothing that existed: {removed:?}"
    );

    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/425-undo.sql"),
    )
    .expect("docs/runbooks/425-undo.sql");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        let after = catalog(&pool).await;
        assert_eq!(
            after.symmetric_difference(&before).collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "after the {run} run the catalog is exactly the one below 425"
        );
    }
}
