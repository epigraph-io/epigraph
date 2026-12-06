//! Integration test for the `improve_workflow_hierarchy` MCP tool.
//!
//! Verifies that calling the tool against an existing canonical workflow
//! resolves the max generation, ingests the new extraction at generation
//! `parent_max + 1`, and links it via `parent_canonical_name`. Also
//! confirms that each call produces a fresh generation (no implicit
//! idempotent no-op when the new generation hasn't been written yet).

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_ingest::common::schema::ThesisDerivation;
use epigraph_ingest::workflow::schema::{Phase, Step, WorkflowSource};
use epigraph_ingest::workflow::WorkflowExtraction;

fn parent_extraction(canonical: &str) -> WorkflowExtraction {
    WorkflowExtraction {
        source: WorkflowSource {
            canonical_name: canonical.to_string(),
            goal: "Original flat-mapped workflow".to_string(),
            generation: 1,
            parent_canonical_name: None,
            authors: vec![],
            expected_outcome: None,
            tags: vec![],
            metadata: serde_json::json!({}),
        },
        thesis: None,
        thesis_derivation: ThesisDerivation::TopDown,
        phases: vec![Phase {
            title: "Body".to_string(),
            summary: "Flat steps as a single phase".to_string(),
            steps: vec![Step {
                compound: "do thing".to_string(),
                rationale: "because".to_string(),
                operations: vec!["step 1".to_string()],
                generality: vec![1],
                confidence: 0.5,
                evidence_type: None,
            }],
        }],
        relationships: vec![],
    }
}

fn improved_extraction() -> WorkflowExtraction {
    // Caller leaves canonical_name / generation / parent_canonical_name
    // arbitrary; the tool overwrites them.
    let mut e = parent_extraction("ignored-by-tool");
    e.source.goal = "Refined hierarchical re-authoring".to_string();
    e.phases = vec![
        Phase {
            title: "Setup".to_string(),
            summary: "Prepare prerequisites".to_string(),
            steps: vec![Step {
                compound: "install deps".to_string(),
                rationale: "code needs them".to_string(),
                operations: vec!["pip install".to_string()],
                generality: vec![2],
                confidence: 0.9,
                evidence_type: None,
            }],
        },
        Phase {
            title: "Execute".to_string(),
            summary: "Run the workflow".to_string(),
            steps: vec![Step {
                compound: "run".to_string(),
                rationale: "main work".to_string(),
                operations: vec!["./run.sh".to_string()],
                generality: vec![2],
                confidence: 0.9,
                evidence_type: None,
            }],
        },
    ];
    e
}

#[sqlx::test(migrations = "../../migrations")]
async fn improve_workflow_hierarchy_increments_generation(pool: sqlx::PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let canonical = "test-improve-hier-increments";

    // Ingest parent at generation 1.
    epigraph_mcp::tools::workflow_ingest::do_ingest_workflow_via_pool(
        &pool,
        &viewer,
        &parent_extraction(canonical),
    )
    .await
    .expect("parent ingest");

    // First improve: parent_max=1, new_generation=2.
    let new_gen = epigraph_mcp::tools::workflow_ingest::improve_workflow_hierarchy_via_pool(
        &pool,
        &viewer,
        canonical,
        improved_extraction(),
    )
    .await
    .expect("improve");

    assert_eq!(new_gen.parent_generation, 1);
    assert_eq!(new_gen.new_generation, 2);
    assert!(!new_gen.already_ingested);

    // Verify the workflows row was created at generation 2 with the parent
    // linkage in place via the executor's variant_of edge logic.
    let row: (i32, Option<uuid::Uuid>) =
        sqlx::query_as("SELECT generation, parent_id FROM workflows WHERE id = $1::uuid")
            .bind(&new_gen.workflow_id)
            .fetch_one(&pool)
            .await
            .expect("workflows row exists");
    assert_eq!(row.0, 2);
    assert!(
        row.1.is_some(),
        "variant should have parent_id pointing at gen 1 root"
    );

    // Second improve: parent_max is now 2, so new_generation=3. Each call
    // produces a fresh variant; idempotency is on (canonical_name, generation),
    // not on the tool entrypoint.
    let new_gen2 = epigraph_mcp::tools::workflow_ingest::improve_workflow_hierarchy_via_pool(
        &pool,
        &viewer,
        canonical,
        improved_extraction(),
    )
    .await
    .expect("second improve");
    assert_eq!(new_gen2.parent_generation, 2);
    assert_eq!(new_gen2.new_generation, 3);
    assert!(!new_gen2.already_ingested);
}

#[sqlx::test(migrations = "../../migrations")]
async fn improve_workflow_hierarchy_errors_when_parent_missing(pool: sqlx::PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let result = epigraph_mcp::tools::workflow_ingest::improve_workflow_hierarchy_via_pool(
        &pool,
        &viewer,
        "nonexistent-canonical-name-xyzzy",
        improved_extraction(),
    )
    .await;

    assert!(
        result.is_err(),
        "improving a non-existent canonical_name should error"
    );
    let err_msg = format!("{:?}", result.unwrap_err());
    assert!(
        err_msg.contains("no workflow with canonical_name"),
        "error message should mention missing canonical_name; got: {err_msg}"
    );
}

/// Regression: improve_workflow_hierarchy must not fail with
/// `claims_content_not_empty` when a phase omits `summary` (serde default "").
/// The builder falls back to `phase.title`, so the ingest must SUCCEED and the
/// persisted phase claim must contain the title text.
#[sqlx::test(migrations = "../../migrations")]
async fn improve_workflow_hierarchy_empty_phase_summary_uses_title(pool: sqlx::PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let canonical = "test-improve-hier-empty-summary";

    epigraph_mcp::tools::workflow_ingest::do_ingest_workflow_via_pool(
        &pool,
        &viewer,
        &parent_extraction(canonical),
    )
    .await
    .expect("parent ingest");

    let extraction = WorkflowExtraction {
        source: WorkflowSource {
            canonical_name: "ignored".to_string(),
            goal: "Test empty summary fallback".to_string(),
            generation: 0,
            parent_canonical_name: None,
            authors: vec![],
            expected_outcome: None,
            tags: vec![],
            metadata: serde_json::json!({}),
        },
        thesis: None,
        thesis_derivation: ThesisDerivation::TopDown,
        phases: vec![Phase {
            title: "Phase With No Summary".to_string(),
            summary: String::new(), // ← blank: builder falls back to title
            steps: vec![Step {
                compound: "some step".to_string(),
                rationale: "irrelevant".to_string(),
                operations: vec![],
                generality: vec![],
                confidence: 0.8,
                evidence_type: None,
            }],
        }],
        relationships: vec![],
    };

    let result = epigraph_mcp::tools::workflow_ingest::improve_workflow_hierarchy_via_pool(
        &pool, &viewer, canonical, extraction,
    )
    .await
    .expect("empty summary should not cause a constraint violation; builder falls back to title");

    assert!(!result.already_ingested);
    assert!(
        result.claims_ingested > 0,
        "expected at least one new claim"
    );

    // Verify the phase claim content is the title, not an empty string. Read
    // by key (backlog c08b1937): the level-1 claims THIS generation's workflow
    // row executes, not the most recently created one anywhere.
    let workflow_id = uuid::Uuid::parse_str(&result.workflow_id).expect("workflow id");
    let phases: Vec<String> = sqlx::query_scalar(
        "SELECT c.content FROM claims c \
         JOIN edges e ON e.target_id = c.id \
         WHERE e.source_id = $1 AND e.relationship = 'executes' \
           AND (c.properties->>'level')::int = 1",
    )
    .bind(workflow_id)
    .fetch_all(&pool)
    .await
    .expect("read the workflow's phase claims");
    assert_eq!(phases.len(), 1, "one phase executed: {phases:?}");
    let phase_content = &phases[0];
    assert_eq!(
        phase_content, "Phase With No Summary",
        "phase claim content must be the title when summary is blank"
    );
}

/// Regression: improve_workflow_hierarchy must reject extractions with a blank
/// thesis string (Some("")) before writing to the DB.
#[sqlx::test(migrations = "../../migrations")]
async fn improve_workflow_hierarchy_rejects_empty_thesis(pool: sqlx::PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let canonical = "test-improve-hier-empty-thesis";

    epigraph_mcp::tools::workflow_ingest::do_ingest_workflow_via_pool(
        &pool,
        &viewer,
        &parent_extraction(canonical),
    )
    .await
    .expect("parent ingest");

    let bad_extraction = WorkflowExtraction {
        source: WorkflowSource {
            canonical_name: "ignored".to_string(),
            goal: "Test empty thesis rejection".to_string(),
            generation: 0,
            parent_canonical_name: None,
            authors: vec![],
            expected_outcome: None,
            tags: vec![],
            metadata: serde_json::json!({}),
        },
        thesis: Some(String::new()), // ← blank thesis
        thesis_derivation: ThesisDerivation::TopDown,
        phases: vec![Phase {
            title: "A Phase".to_string(),
            summary: "valid summary".to_string(),
            steps: vec![],
        }],
        relationships: vec![],
    };

    let result = epigraph_mcp::tools::workflow_ingest::improve_workflow_hierarchy_via_pool(
        &pool,
        &viewer,
        canonical,
        bad_extraction,
    )
    .await;

    assert!(
        result.is_err(),
        "empty thesis should be rejected before DB write"
    );
    let err_msg = format!("{}", result.unwrap_err());
    assert!(
        err_msg.contains("blank claim content") || err_msg.contains("empty"),
        "error should describe the blank content problem; got: {err_msg}"
    );
}

/// U032 (backlog 28fb40c4 / 1e6872e7): `improve_workflow_hierarchy` mints
/// `max(generation) + 1` on EVERY call, so a payload whose steps were lost (an
/// unrecognised key parses as `phases: []`) used to commit a step-less
/// generation per attempt — the 7 empty stubs of the weekly-capability-audit
/// lineage. It must be refused as INVALID_PARAMS (a caller error, so the agent
/// stops retrying, not INTERNAL_ERROR, which invites a retry) and must mint
/// nothing, however often it is retried.
#[sqlx::test(migrations = "../../migrations")]
async fn improve_with_no_steps_is_invalid_params_and_mints_no_generation(pool: sqlx::PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let canonical = "test-improve-hier-no-steps";
    epigraph_mcp::tools::workflow_ingest::do_ingest_workflow_via_pool(
        &pool,
        &viewer,
        &parent_extraction(canonical),
    )
    .await
    .expect("parent ingest");
    let max_before = epigraph_db::WorkflowRepository::max_generation_by_canonical(&pool, canonical)
        .await
        .expect("max generation")
        .expect("the parent exists");

    let mut stepless = improved_extraction();
    stepless.thesis = Some("A re-authoring whose steps were lost".to_string());
    stepless.phases = vec![];
    for _retry in 0..2 {
        let err = epigraph_mcp::tools::workflow_ingest::improve_workflow_hierarchy_via_pool(
            &pool,
            &viewer,
            canonical,
            stepless.clone(),
        )
        .await
        .expect_err("a step-less new generation must be refused");
        assert_eq!(
            err.code,
            rmcp::model::ErrorCode::INVALID_PARAMS,
            "a step-less generation is the caller's error; got {err:?}"
        );
        assert!(
            err.message.contains("empty workflow generation"),
            "the refusal must say why; got: {}",
            err.message
        );
    }

    let max_after = epigraph_db::WorkflowRepository::max_generation_by_canonical(&pool, canonical)
        .await
        .expect("max generation")
        .expect("the parent exists");
    assert_eq!(max_after, max_before, "no generation was minted");
}

/// U032: an agent reads the tool descriptions, so they must say a step-less
/// generation is refused (and that retrying it is pointless) and how a parent
/// is resolved.
#[test]
fn the_tool_descriptions_state_the_step_less_refusal_and_parent_linking() {
    let tools = epigraph_mcp::server::EpiGraphMcpFull::static_tools();
    let describe = |name: &str| -> String {
        tools
            .iter()
            .find(|t| t.name == name)
            .and_then(|t| t.description.as_deref().map(str::to_string))
            .unwrap_or_else(|| panic!("tool {name} has a description"))
    };
    // Since the description trim of backlog 12244c11 the served text says it
    // in short (the pre-trim wording is in the tool reference doc).
    let improve = describe("improve_workflow_hierarchy");
    assert!(
        improve.contains("one with no steps")
            && improve.contains("mints nothing")
            && improve.contains("rather than retrying"),
        "{improve}"
    );
    let ingest = describe("ingest_workflow");
    assert!(
        ingest.contains("A generation above 0 with no steps is refused")
            && ingest.contains("highest existing generation of this canonical_name below it")
            && ingest.contains("Generation 0 with a thesis and no steps is accepted"),
        "{ingest}"
    );
}
