//! E2E test for the pre-flight empty-content guard in `execute_workflow_ingest_plan`.
//!
//! A `#[sqlx::test]`, so it runs on its own database at this tree's migration
//! head and never on the one `DATABASE_URL` names (backlog acffb2c4).

use epigraph_ingest::common::schema::ThesisDerivation;
use epigraph_ingest::workflow::builder::build_ingest_plan;
use epigraph_ingest::workflow::schema::{Phase, WorkflowSource};
use epigraph_ingest::workflow::WorkflowExtraction;
use epigraph_ingest_executor::error::IngestExecutorError;
use epigraph_ingest_executor::execute_workflow_ingest_plan;

/// Verify the pre-flight guard catches an empty thesis BEFORE any DB write.
#[sqlx::test(migrations = "../../migrations")]
async fn e2e_empty_thesis_rejected_before_db_write(pool: sqlx::PgPool) {
    let canonical = "e2e-guard-test-empty-thesis-xyzzy-000";
    let extraction = WorkflowExtraction {
        source: WorkflowSource {
            canonical_name: canonical.to_string(),
            goal: "E2E guard test".to_string(),
            generation: 0,
            parent_canonical_name: None,
            authors: vec![],
            expected_outcome: None,
            tags: vec![],
            metadata: serde_json::json!({}),
        },
        thesis: Some(String::new()), // empty thesis → pre-flight must catch this
        thesis_derivation: ThesisDerivation::TopDown,
        phases: vec![Phase {
            title: "Phase A".to_string(),
            summary: "Non-empty summary".to_string(),
            steps: vec![],
        }],
        relationships: vec![],
    };

    let plan = build_ingest_plan(&extraction);

    let result = execute_workflow_ingest_plan(
        &mut pool.acquire().await.expect("acquire"),
        None,
        &plan,
        &extraction,
    )
    .await;

    assert!(result.is_err(), "empty thesis must be rejected");
    match result.unwrap_err() {
        IngestExecutorError::InvalidContent { path } => {
            assert!(
                path.contains("thesis"),
                "error path should mention 'thesis'; got: {path}"
            );
        }
        other => panic!("expected InvalidContent, got: {other:?}"),
    }

    // No zombie row should have been written.
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM workflows WHERE canonical_name = $1")
        .bind(canonical)
        .fetch_one(&pool)
        .await
        .expect("count query");

    assert_eq!(
        count, 0,
        "no workflows row should exist after a guard rejection"
    );
}
