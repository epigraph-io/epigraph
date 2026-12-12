//! `WorkflowRepository::run_label_summary` (backlog 4a338576) filters the
//! report rows and the workflow by the viewer itself, measured on the harness
//! superuser, where row security does not apply, so the statement's own
//! filters are the only fence.
//!
//! * A report narrowed to its group on a public workflow is in the member's
//!   roll-up and not in a stranger's.
//! * A group workflow's reports are in no stranger's roll-up.
//!
//! # Verified to fail
//!
//! With the `{VISIBILITY:r}` markers removed from both statements, the
//! stranger's roll-up of the public workflow counts the narrowed report.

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
        .map(|l| (l.runs, l.metrics["turns"].n))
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
    report(&pool, private, 5.0).await;
    assert_eq!(runs_of_a(&pool, &member, private).await, Some((1, 1)));
    assert_eq!(
        runs_of_a(&pool, &stranger, private).await,
        None,
        "a hidden workflow answers like an unknown one"
    );
}
