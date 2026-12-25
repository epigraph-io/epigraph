//! `ingest_workflow` answers with the stored plan's step claim ids
//! (`step_claim_ids`), on the application role, through the tool function with
//! real tokens.
//!
//! * `the_answer_lists_the_stored_steps_in_plan_order`: entry `i` is the claim
//!   the plan's own `executes` edges put at step `i`, across phases, and the
//!   claim an outcome report's `step_index` `i` is attached to.
//! * `a_re_ingest_lists_the_existing_steps`: a re-ingest whose step texts
//!   differ writes nothing and lists the workflow's own steps, not the ids the
//!   submitted text would have had.
//! * `the_list_ends_before_a_step_the_caller_cannot_read`: another caller's
//!   re-ingest of a public workflow is shown the steps before the hidden one
//!   and no others.
//! * `the_list_ends_after_a_repeated_text_the_caller_reads`: a step after a
//!   repeated operation or step text is not listed, even for the author, while
//!   `get_workflow_plan`'s `chain_order` has it.
//! * `an_older_generations_order_holds_for_shared_steps`: entry `i` of a new
//!   generation is not the submitted step `i`.
//!
//! The field is absent when nothing was stored for a near-identical goal:
//! `ingest_workflow_matches_existing.rs`.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use common::{build_scoped_test_server, first_text, seed_caller};
use epigraph_auth::AuthContext;
use epigraph_db::repos::privatization::PrivatizationRepository;
use epigraph_db::visibility::Viewer;
use epigraph_db::{GroupRepository, ScopedPool, SessionGucMode};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::types::{IngestWorkflowParams, ReportHierarchicalOutcomeParams};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

const STEPS: [&str; 3] = [
    "Weigh the dry reagent on the balance",
    "Dissolve the reagent in water",
    "Record the final volume in the log",
];

async fn app_role_server(pool: &PgPool) -> EpiGraphMcpFull {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    build_scoped_test_server(plain, scoped)
}

/// A public generation 0 of `name`: two phases, holding `steps[..2]` and
/// `steps[2..]`.
async fn ingest(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    auth: &AuthContext,
    name: &str,
    steps: [&str; 3],
) -> Value {
    let [a, b, c] = steps.map(|s| step(s, &[]));
    ingest_phases(server, viewer, auth, name, 0, vec![vec![a, b], vec![c]]).await
}

fn step(text: &str, operations: &[&str]) -> Value {
    json!({"compound": text, "rationale": "", "operations": operations,
           "generality": vec![0; operations.len()], "confidence": 0.9})
}

/// A public `generation` of `name` with one phase per element of `phases`.
async fn ingest_phases(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    auth: &AuthContext,
    name: &str,
    generation: u32,
    phases: Vec<Vec<Value>>,
) -> Value {
    let phases: Vec<Value> = phases
        .into_iter()
        .enumerate()
        .map(|(i, steps)| {
            json!({"title": format!("Phase {i}"), "steps": steps,
                   "summary": format!("Phase {i} of generation {generation} of {name}")})
        })
        .collect();
    let extraction = serde_json::from_value(json!({
        "source": {"canonical_name": name, "goal": format!("The goal of {name}"),
                   "generation": generation, "metadata": {}},
        "thesis": format!("The thesis of {name}"),
        "thesis_derivation": "TopDown",
        "phases": phases,
        "relationships": [],
    }))
    .expect("extraction");
    let answer = epigraph_mcp::tools::workflow_ingest::ingest_workflow(
        server,
        viewer,
        IngestWorkflowParams {
            extraction,
            tenancy: Some(common::public_tenancy_for(viewer)),
            embed: None,
            force_new: None,
        },
        Some(auth),
    )
    .await
    .expect("ingest");
    first_text(&answer)
}

fn listed(answer: &Value) -> Vec<Uuid> {
    serde_json::from_value(answer["step_claim_ids"].clone())
        .unwrap_or_else(|e| panic!("step_claim_ids ({e}): {answer}"))
}

fn workflow_id(answer: &Value) -> Uuid {
    common::parse_uuid_field(answer, "workflow_id")
}

/// `(claim, text)` of the plan's level-2 claims by their `executes` ordinal,
/// read by the harness superuser without the code under test.
async fn stored_steps(pool: &PgPool, workflow: Uuid) -> Vec<(Uuid, String)> {
    sqlx::query_as(
        "SELECT c.id, c.content FROM edges e JOIN claims c ON c.id = e.target_id \
          WHERE e.source_id = $1 AND e.relationship = 'executes' \
            AND c.properties->>'level' = '2' \
          ORDER BY (e.properties->>'plan_index')::int",
    )
    .bind(workflow)
    .fetch_all(pool)
    .await
    .expect("the stored steps")
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_answer_lists_the_stored_steps_in_plan_order(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (_, auth, viewer) = seed_caller(&pool, &["claims:write"]).await;

    let answer = ingest(&server, &viewer, &auth, "step-ids-fresh", STEPS).await;
    assert_eq!(answer["already_ingested"], false, "calibration: {answer}");
    let stored = stored_steps(&pool, workflow_id(&answer)).await;
    let texts: Vec<&str> = stored.iter().map(|(_, t)| t.as_str()).collect();
    assert_eq!(texts, STEPS, "calibration: the plan as stored");
    let ids: Vec<Uuid> = stored.iter().map(|(id, _)| *id).collect();
    assert_eq!(listed(&answer), ids);

    let params: ReportHierarchicalOutcomeParams = serde_json::from_value(json!({
        "workflow_id": answer["workflow_id"],
        "success": true,
        "outcome_details": "ran",
        "step_executions": (0..STEPS.len())
            .map(|i| json!({"step_index": i, "planned": format!("step {i}"),
                            "actual": "done", "deviated": false}))
            .collect::<Vec<_>>(),
    }))
    .expect("report params");
    epigraph_mcp::tools::workflow_hierarchical::report_hierarchical_outcome(
        &server,
        &viewer,
        params,
        Some(&auth),
    )
    .await
    .expect("report");
    let attached: Vec<(String, Option<Uuid>)> = sqlx::query_as(
        "SELECT tool_pattern[1], step_claim_id FROM behavioral_executions \
          WHERE workflow_id = $1 ORDER BY 1",
    )
    .bind(workflow_id(&answer))
    .fetch_all(&pool)
    .await
    .expect("the step rows");
    let want: Vec<(String, Option<Uuid>)> = listed(&answer)
        .into_iter()
        .enumerate()
        .map(|(i, id)| (format!("step {i}"), Some(id)))
        .collect();
    assert_eq!(attached, want, "step_index i is entry i");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_re_ingest_lists_the_existing_steps(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (_, auth, viewer) = seed_caller(&pool, &["claims:write"]).await;
    let first = ingest(&server, &viewer, &auth, "step-ids-again", STEPS).await;

    let changed = [
        "Weigh the wet reagent instead",
        STEPS[1],
        "Discard the final volume",
    ];
    let again = ingest(&server, &viewer, &auth, "step-ids-again", changed).await;
    assert_eq!(again["already_ingested"], true, "calibration: {again}");
    assert_eq!(again["workflow_id"], first["workflow_id"], "{again}");
    assert_eq!(listed(&again).len(), STEPS.len());
    assert_eq!(listed(&again), listed(&first));
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_list_ends_before_a_step_the_caller_cannot_read(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (_, auth, viewer) = seed_caller(&pool, &["claims:write"]).await;
    let (member, _, _) = seed_caller(&pool, &["claims:read"]).await;
    let (_, other_auth, other) = seed_caller(&pool, &["claims:write"]).await;
    let first = ingest(&server, &viewer, &auth, "step-ids-hidden", STEPS).await;
    let steps = listed(&first);

    let seen = ingest(&server, &other, &other_auth, "step-ids-hidden", STEPS).await;
    assert_eq!(listed(&seen), steps, "calibration: the public plan in full");

    let g = Uuid::new_v4();
    GroupRepository::create_with_admin(
        &pool,
        g,
        Some("step ids group"),
        &format!("did:epigraph:test:step-ids:{g}"),
        blake3::hash(g.as_bytes()).as_bytes(),
        None,
        member,
    )
    .await
    .expect("the group");
    let mut conn = pool.acquire().await.expect("acquire");
    PrivatizationRepository::restrict_claims_conn(&mut conn, &steps[1..2], g)
        .await
        .expect("restrict the second step");
    drop(conn);

    let cut = ingest(&server, &other, &other_auth, "step-ids-hidden", STEPS).await;
    assert_eq!(cut["already_ingested"], true, "calibration: {cut}");
    assert_eq!(listed(&cut), steps[..1]);
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_list_ends_after_a_repeated_text_the_caller_reads(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (_, auth, viewer) = seed_caller(&pool, &["claims:write"]).await;
    let [a, b, c] = STEPS;
    let shared = &["Read the display"][..];
    for (name, steps) in [
        (
            "step-ids-operation",
            vec![step(a, shared), step(b, shared), step(c, &[])],
        ),
        (
            "step-ids-repeat",
            vec![step(a, &[]), step(b, &[]), step(a, &[]), step(c, &[])],
        ),
    ] {
        let answer = ingest_phases(&server, &viewer, &auth, name, 0, vec![steps]).await;
        let workflow = workflow_id(&answer);
        let stored = stored_steps(&pool, workflow).await;
        let texts: Vec<&str> = stored.iter().map(|(_, t)| t.as_str()).collect();
        assert_eq!(texts, STEPS, "{name}: calibration: the plan as stored");
        let ids: Vec<Uuid> = stored.iter().map(|(id, _)| *id).collect();
        assert_eq!(listed(&answer), ids[..2], "{name}");

        let plan = first_text(
            &epigraph_mcp::tools::workflow_plan::get_workflow_plan(
                &server,
                &viewer,
                serde_json::from_value(json!({"workflow_id": workflow})).expect("plan params"),
            )
            .await
            .expect("plan"),
        );
        assert_eq!(plan["chain_order"], json!(ids), "{name}: {plan}");
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_older_generations_order_holds_for_shared_steps(pool: PgPool) {
    let server = app_role_server(&pool).await;
    let (_, auth, viewer) = seed_caller(&pool, &["claims:write"]).await;
    let [a, b, _] = STEPS;
    let name = "step-ids-generations";
    let one_phase = vec![vec![step(a, &[]), step(b, &[])]];
    let first = ingest_phases(&server, &viewer, &auth, name, 0, one_phase).await;
    let swapped = vec![vec![step(b, &[])], vec![step(a, &[])]];
    let second = ingest_phases(&server, &viewer, &auth, name, 1, swapped).await;
    assert_eq!(second["already_ingested"], false, "calibration: {second}");
    let stored = stored_steps(&pool, workflow_id(&second)).await;
    let texts: Vec<&str> = stored.iter().map(|(_, t)| t.as_str()).collect();
    assert_eq!(texts, [b, a], "calibration: stored in the submitted order");
    assert_eq!(listed(&second), listed(&first));
    assert_eq!(listed(&second), [stored[1].0, stored[0].0]);
}
