//! `find_workflow` and `find_workflow_hierarchical` say what their step lists
//! may lack, in the counts `get_workflow_plan` gives the same caller.
//!
//! Each stage changes the stored plan and reads it through all three tools as
//! a group member and as a caller outside the group. The plan tool is the
//! expected value, and its counts are pinned too, so the comparison cannot
//! hold over constants. The application-role case is the REST twin in
//! `epigraph-api/tests/workflow_frozen_plan_read.rs`.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use common::{build_scoped_test_server, first_text, seed_caller};
use epigraph_db::repos::privatization::PrivatizationRepository;
use epigraph_db::visibility::Viewer;
use epigraph_db::GroupRepository;
use epigraph_mcp::tools;
use epigraph_mcp::types::{
    FindWorkflowHierarchicalParams, FindWorkflowParams, GetWorkflowPlanParams, IngestWorkflowParams,
};
use epigraph_mcp::EpiGraphMcpFull;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

const VECTORS: &str = include_str!("../../epigraph-ingest/tests/fixtures/wfd1-vectors.json");
const COUNTS: [&str; 3] = ["hidden_count", "plan_index_gaps", "retracted_edges"];

async fn hierarchical(server: &EpiGraphMcpFull, viewer: &Viewer, latest: bool) -> Value {
    let r = tools::workflow_hierarchical::find_workflow_hierarchical(
        server,
        viewer,
        FindWorkflowHierarchicalParams {
            query: "ACME-123456".into(),
            limit: None,
            resolve_to_latest: Some(latest),
            min_truth: None,
            portability: None,
        },
    )
    .await
    .expect("find_workflow_hierarchical");
    first_text(&r)["workflows"][0].clone()
}

/// Each finder's `(step count, plan_gaps)` for `viewer`, checked against the
/// plan tool's counts, which are returned.
async fn counts(server: &EpiGraphMcpFull, viewer: &Viewer, wf: Uuid, steps: usize) -> [u64; 3] {
    let plan = tools::workflow_plan::get_workflow_plan(
        server,
        viewer,
        GetWorkflowPlanParams {
            workflow_id: wf.to_string(),
        },
    )
    .await
    .expect("get_workflow_plan");
    let plan = first_text(&plan);
    let found = tools::workflows::__test_only::find_workflow_with_pgvec(
        server,
        viewer,
        FindWorkflowParams {
            space: None,
            portability: None,
            goal: "ACME-123456".into(),
            limit: Some(5),
            min_truth: Some(0.0),
        },
        None,
    )
    .await
    .expect("find_workflow");
    let found = first_text(&found)[0].clone();
    let latest = hierarchical(server, viewer, true).await;
    for (hit, list) in [(&found, "steps"), (&latest, "resolved_steps")] {
        assert_eq!(hit["workflow_id"], json!(wf.to_string()), "{hit}");
        assert_eq!(hit[list].as_array().map(Vec::len), Some(steps), "{hit}");
        let gaps = hit["plan_gaps"].as_object().expect("plan_gaps");
        assert_eq!(gaps.len(), COUNTS.len(), "only the counts: {hit}");
        for key in COUNTS {
            assert_eq!(gaps[key], plan[key], "{key}: {hit}");
        }
    }
    COUNTS.map(|key| plan[key].as_u64().expect("count"))
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_finders_report_the_plan_reads_gap_counts(pool: PgPool) {
    let vectors: Value = serde_json::from_str(VECTORS).expect("vectors");
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let (_, token, submitter) = seed_caller(&pool, &["claims:write"]).await;
    let (member, _, _) = seed_caller(&pool, &["claims:read"]).await;
    let (_, _, outsider) = seed_caller(&pool, &["claims:read"]).await;
    tools::workflow_ingest::ingest_workflow(
        &server,
        &submitter,
        IngestWorkflowParams {
            extraction: serde_json::from_value(vectors["ingest"]["extraction"].clone())
                .expect("extraction"),
            tenancy: Some(common::public_tenancy_for(&submitter)),
            embed: None,
            force_new: None,
        },
        Some(&token),
    )
    .await
    .expect("ingest");
    let id = |v: &Value| Uuid::parse_str(v.as_str().expect("uuid")).expect("uuid");
    let wf = id(&vectors["ingest"]["workflow_id"]);
    // The first and second of the three steps: the plan goes on after both.
    let first = id(&vectors["ingest"]["plan"][2]["claim_id"]);
    let second = id(&vectors["ingest"]["plan"][5]["claim_id"]);

    assert_eq!(counts(&server, &outsider, wf, 3).await, [0, 0, 0], "whole");
    let frozen = hierarchical(&server, &outsider, false).await;
    assert!(
        frozen.get("plan_gaps").is_none(),
        "no step list, no counts: {frozen}"
    );

    // The step and, following it, its link are private to a group.
    let g = Uuid::new_v4();
    GroupRepository::create_with_admin(
        &pool,
        g,
        Some("plan-gaps group"),
        &format!("did:epigraph:test:plan-gaps:{g}"),
        blake3::hash(g.as_bytes()).as_bytes(),
        None,
        member,
    )
    .await
    .expect("group");
    let member = Viewer::resolve(&pool, member).await.expect("viewer");
    let mut conn = pool.acquire().await.expect("acquire");
    PrivatizationRepository::restrict_claims_conn(&mut conn, &[second], g)
        .await
        .expect("restrict");
    drop(conn);
    assert_eq!(counts(&server, &member, wf, 3).await, [0, 0, 0], "member");
    assert_eq!(counts(&server, &outsider, wf, 2).await, [0, 1, 0], "link");

    // The link is readable and its step is not.
    sqlx::query(
        "UPDATE edges SET visibility = 'public', co_owner_group_id = NULL, \
                owner_group_id = (SELECT owner_group_id FROM edges \
                                   WHERE source_id = $1 AND target_id = $3 \
                                     AND relationship = 'executes') \
          WHERE source_id = $1 AND target_id = $2 AND relationship = 'executes'",
    )
    .bind(wf)
    .bind(second)
    .bind(first)
    .execute(&pool)
    .await
    .expect("open the link");
    assert_eq!(counts(&server, &member, wf, 3).await, [0, 0, 0], "member");
    assert_eq!(counts(&server, &outsider, wf, 2).await, [1, 1, 0], "step");

    // A removed step is told apart by `retracted_edges`.
    sqlx::query(
        "UPDATE edges SET valid_to = now() \
          WHERE source_id = $1 AND target_id = $2 AND relationship = 'executes'",
    )
    .bind(wf)
    .bind(first)
    .execute(&pool)
    .await
    .expect("retract");
    assert_eq!(counts(&server, &member, wf, 2).await, [0, 1, 1], "removed");
    assert_eq!(counts(&server, &outsider, wf, 1).await, [1, 2, 1], "both");
}
