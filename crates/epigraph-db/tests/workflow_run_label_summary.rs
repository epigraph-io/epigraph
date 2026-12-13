//! `WorkflowRepository::run_label_summary` and `cohort_runs` (backlog
//! 4a338576) filter the report rows and the workflow by the viewer
//! themselves, measured on the harness superuser, where row security does
//! not apply, so the statements' own filters are the only fence.
//!
//! * A report narrowed to its group on a public workflow is in the member's
//!   roll-up and cohort and not in a stranger's.
//! * A group workflow's reports are in no stranger's roll-up or cohort.
//! * A cohort holds only the runs that count toward promotion, newest first,
//!   at most `window` of them, each with the requested metric's value.
//!
//! # Verified to fail
//!
//! With the `{VISIBILITY:r}` markers removed from the statements, the
//! stranger's roll-up and cohort of the public workflow hold the narrowed
//! report; with `counts_for_promotion IS TRUE` dropped from `cohort_runs`,
//! the uncounted run is in the cohort; with the `{VISIBILITY:w}` marker
//! removed from the roll-up's label statement or from `cohort_runs`, the
//! stranger sees the widened report on the group workflow. (The roll-up's
//! metric statement keeps its own `{VISIBILITY:w}` as a second fence: its
//! rows are only attached to labels the label statement returned, so no
//! test can observe that marker alone.)

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::WorkflowRepository;
use sqlx::PgPool;
use uuid::Uuid;

async fn workflow(pool: &PgPool, visibility: &str, owner: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, goal, visibility, owner_group_id) \
         VALUES ($1, $2, 'a goal', $3, $4)",
    )
    .bind(id)
    .bind(format!("rls-summary-{id}"))
    .bind(visibility)
    .bind(owner)
    .execute(pool)
    .await
    .expect("workflow row");
    id
}

/// A report labelled `a` with `{"turns": turns}`; the 363 trigger stamps the
/// workflow's tenancy. Returns its id.
async fn report(pool: &PgPool, workflow: Uuid, turns: f64) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO workflow_outcome_reports \
             (workflow_id, success, result, run_label, metrics) \
         VALUES ($1, true, '{}'::jsonb, 'a', jsonb_build_object('turns', $2::float8)) \
         RETURNING id",
    )
    .bind(workflow)
    .bind(turns)
    .fetch_one(pool)
    .await
    .expect("seed report")
}

async fn runs_of_a(pool: &PgPool, viewer: &Viewer, workflow: Uuid) -> Option<(i64, i64)> {
    let mut conn = pool.acquire().await.expect("connection");
    let labels = WorkflowRepository::run_label_summary(&mut conn, viewer, workflow, 30)
        .await
        .expect("run_label_summary");
    labels
        .iter()
        .find(|l| l.run_label.as_deref() == Some("a"))
        .map(|l| (l.runs, l.metrics.get("turns").map_or(0, |d| d.n)))
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_summary_filters_reports_and_workflow_by_the_viewer(pool: PgPool) {
    let (m, g) = fixture::seed_agent_with_group(&pool, "rls-member").await;
    let (s, _) = fixture::seed_agent_with_group(&pool, "rls-stranger").await;
    let member = Viewer::resolve(&pool, m).await.expect("member viewer");
    let stranger = Viewer::resolve(&pool, s).await.expect("stranger viewer");

    let public = workflow(&pool, "public", g).await;
    report(&pool, public, 10.0).await;
    let narrowed = report(&pool, public, 30.0).await;
    sqlx::query("UPDATE workflow_outcome_reports SET visibility = 'group' WHERE id = $1")
        .bind(narrowed)
        .execute(&pool)
        .await
        .expect("narrow one report to its group");

    assert_eq!(runs_of_a(&pool, &member, public).await, Some((2, 2)));
    assert_eq!(
        runs_of_a(&pool, &stranger, public).await,
        Some((1, 1)),
        "the narrowed report is not the stranger's"
    );

    let private = workflow(&pool, "group", g).await;
    let hidden = report(&pool, private, 5.0).await;
    // The report itself is public, so only the workflow filter hides it
    // (under 363 an outsider's report on a workflow it later loses keeps its
    // own tenancy; review finding on D1212haa-05).
    sqlx::query("UPDATE workflow_outcome_reports SET visibility = 'public' WHERE id = $1")
        .bind(hidden)
        .execute(&pool)
        .await
        .expect("widen the report");
    assert_eq!(runs_of_a(&pool, &member, private).await, Some((1, 1)));
    assert_eq!(
        runs_of_a(&pool, &stranger, private).await,
        None,
        "a hidden workflow answers like an unknown one"
    );
}

/// A report labelled `label` with `{"turns": turns}`, counting toward
/// promotion when `counted`, created `seconds` later than the first.
async fn cohort_report(
    pool: &PgPool,
    workflow: Uuid,
    label: &str,
    success: bool,
    turns: f64,
    counted: bool,
    seconds: i64,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO workflow_outcome_reports \
             (workflow_id, success, result, run_label, metrics, counts_for_promotion, created_at) \
         VALUES ($1, $2, '{}'::jsonb, $3, jsonb_build_object('turns', $4::float8), $5, \
                 now() - make_interval(secs => 1000 - $6::float8)) \
         RETURNING id",
    )
    .bind(workflow)
    .bind(success)
    .bind(label)
    .bind(turns)
    .bind(counted)
    .bind(seconds as f64)
    .fetch_one(pool)
    .await
    .expect("seed cohort report")
}

async fn cohort(
    pool: &PgPool,
    viewer: &Viewer,
    workflow: Uuid,
    metric: Option<&str>,
    window: i64,
) -> Vec<(bool, Option<f64>)> {
    WorkflowRepository::cohort_runs(pool, viewer, workflow, "c", metric, window)
        .await
        .expect("cohort_runs")
        .into_iter()
        .map(|r| (r.success, r.metric))
        .collect()
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_cohort_holds_the_viewers_counted_runs_newest_first(pool: PgPool) {
    let (m, g) = fixture::seed_agent_with_group(&pool, "cohort-member").await;
    let (s, _) = fixture::seed_agent_with_group(&pool, "cohort-stranger").await;
    let member = Viewer::resolve(&pool, m).await.expect("member viewer");
    let stranger = Viewer::resolve(&pool, s).await.expect("stranger viewer");

    let public = workflow(&pool, "public", g).await;
    cohort_report(&pool, public, "c", true, 1.0, true, 1).await;
    cohort_report(&pool, public, "c", false, 2.0, true, 2).await;
    cohort_report(&pool, public, "c", true, 99.0, false, 3).await;
    cohort_report(&pool, public, "other", true, 98.0, true, 4).await;
    let narrowed = cohort_report(&pool, public, "c", true, 3.0, true, 5).await;
    sqlx::query("UPDATE workflow_outcome_reports SET visibility = 'group' WHERE id = $1")
        .bind(narrowed)
        .execute(&pool)
        .await
        .expect("narrow one report to its group");

    assert_eq!(
        cohort(&pool, &member, public, Some("turns"), 10).await,
        vec![(true, Some(3.0)), (false, Some(2.0)), (true, Some(1.0))],
        "counted runs of the label only, newest first"
    );
    assert_eq!(
        cohort(&pool, &member, public, Some("turns"), 2).await,
        vec![(true, Some(3.0)), (false, Some(2.0))],
        "at most window runs"
    );
    assert_eq!(
        cohort(&pool, &member, public, None, 10).await,
        vec![(true, None), (false, None), (true, None)],
        "no metric requested"
    );
    assert_eq!(
        cohort(&pool, &member, public, Some("wall_s"), 10).await,
        vec![(true, None), (false, None), (true, None)],
        "a metric the runs did not report"
    );
    assert_eq!(
        cohort(&pool, &stranger, public, Some("turns"), 10).await,
        vec![(false, Some(2.0)), (true, Some(1.0))],
        "the narrowed report is not the stranger's"
    );

    let private = workflow(&pool, "group", g).await;
    let hidden = cohort_report(&pool, private, "c", true, 5.0, true, 6).await;
    // The report itself is public, so only the workflow filter hides it.
    sqlx::query("UPDATE workflow_outcome_reports SET visibility = 'public' WHERE id = $1")
        .bind(hidden)
        .execute(&pool)
        .await
        .expect("widen the report");
    assert_eq!(cohort(&pool, &member, private, None, 10).await.len(), 1);
    assert!(
        cohort(&pool, &stranger, private, None, 10).await.is_empty(),
        "a hidden workflow answers like an unknown one"
    );
}
