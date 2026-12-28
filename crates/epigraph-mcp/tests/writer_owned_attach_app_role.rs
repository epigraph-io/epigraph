//! The four attach tools, driven end to end on the APPLICATION ROLE, onto a
//! public claim owned by the world group and authored by another agent
//! (migration 114, writer-owned derived rows).
//!
//! # Why a downgraded pool on both sides
//!
//! `#[sqlx::test]` connects as the superuser `epigraph`, which bypasses RLS and
//! which 114 deliberately leaves on the old path, so a tool test on that pool
//! passes identically on a tree without 114. Here BOTH of the server's pools are
//! downgraded with `SET SESSION AUTHORIZATION epigraph_app` (so `session_user` is
//! the app role, as for the production app DSN): the `ScopedPool` its stamped
//! transactions come from (`ScopedPool::connect_downgraded_for_tests`, the
//! `test-support` feature) and the plain pool its unstamped reads use
//! (`fixture::downgraded_pool`). Seeding and `Viewer::resolve` run on the
//! original superuser pool, as the fixture's own header requires.
//!
//! `mark_duplicate` is driven here for the server agent's own duplicate onto a
//! world canonical (it dedups on a connection stamped from the server agent;
//! since batch OA1 an unwritable canonical needs `claims:admin`, see
//! `dedup_owner`). The move of
//! OTHER writers' BBAs on a stamped application session is pinned in
//! `epigraph-db/tests/writer_owned_derived_rows.rs::
//! mark_duplicate_onto_a_world_canonical_moves_every_writers_bba`.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::types::{
    LinkEpistemicParams, ReportWorkflowOutcomeParams, StepExecution, SubmitDsEvidenceParams,
    UpdateWithEvidenceParams,
};
use sqlx::PgPool;
use uuid::Uuid;

/// The two memberless owners an undeclared superuser-seeded claim can land in:
/// the world group, and the seed group 074's seed escape stamps.
const WORLD: Uuid = Uuid::nil();
const SEED: Uuid = Uuid::from_u128(0xdead);

/// The claim's owner, asserted to be one of the two groups nobody can write,
/// which is the shape of a shared claim this batch is about.
async fn memberless_owner(pool: &PgPool, claim: Uuid) -> Uuid {
    let owner = claim_row(pool, claim).await.0;
    assert!(
        owner == WORLD || owner == SEED,
        "fixture: expected a memberless (world / seed) owner, got {owner}"
    );
    let members: i64 =
        sqlx::query_scalar("SELECT count(*) FROM group_memberships WHERE group_id = $1")
            .bind(owner)
            .fetch_one(pool)
            .await
            .expect("members");
    assert_eq!(members, 0, "fixture: the owning group must be memberless");
    owner
}

/// A server whose every connection is the application role, its agent, the
/// agent's personal group, and the agent's viewer (resolved on the superuser
/// pool).
async fn app_role_server(pool: &PgPool) -> (EpiGraphMcpFull, Uuid, Uuid, Viewer) {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every arm here is vacuous"
    );
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let who: String = sqlx::query_scalar("SELECT session_user::text")
        .fetch_one(&plain)
        .await
        .expect("session_user");
    assert_eq!(
        who, "epigraph_app",
        "the unstamped pool must be the app role too"
    );
    let server = build_scoped_test_server(plain, scoped);
    let agent = server.server_agent_id().await.expect("server agent");
    let group = personal_group_of(pool, agent).await;
    let viewer = Viewer::resolve(pool, agent).await.expect("viewer");
    (server, agent, group, viewer)
}

async fn tenancy(pool: &PgPool, table: &str, id: Uuid) -> (Uuid, String, bool) {
    sqlx::query_as(&format!(
        "SELECT owner_group_id, visibility::text, writer_owned FROM {table} WHERE id = $1"
    ))
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("read {table} {id}: {e}"))
}

async fn claim_row(pool: &PgPool, claim: Uuid) -> (Uuid, f64, Vec<String>, Option<f64>) {
    sqlx::query_as(
        "SELECT owner_group_id, truth_value, labels, pignistic_prob FROM claims WHERE id = $1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("claim row")
}

async fn binary_truth(pool: &PgPool) -> Uuid {
    // Get-or-create: `frames.name` is UNIQUE, and a test that builds two
    // fixtures asks for the frame twice.
    let existing: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM frames WHERE name = 'binary_truth'")
            .fetch_optional(pool)
            .await
            .expect("read binary_truth");
    if let Some(id) = existing {
        return id;
    }
    epigraph_db::FrameRepository::create(
        pool,
        "binary_truth",
        Some("canonical binary frame"),
        &["TRUE".to_string(), "FALSE".to_string()],
    )
    .await
    .expect("binary_truth")
    .id
}

fn uwe(claim: Uuid, data: &str, labels: Vec<String>) -> UpdateWithEvidenceParams {
    UpdateWithEvidenceParams {
        submission_id: None,
        canonical_name: None,
        step_index: None,
        claim_id: claim.to_string(),
        evidence_type: "empirical".into(),
        evidence_data: data.into(),
        source_url: None,
        supports: true,
        strength: 0.8,
        labels,
    }
}

/// update_with_evidence onto another agent's world claim: the evidence and its
/// BBA are the writer's (its personal group, public), the claim's cache is
/// seeded, and its truth_value and labels are untouched. A label-carrying call
/// is refused with nothing written.
#[sqlx::test(migrations = "../../migrations")]
async fn update_with_evidence_attaches_writer_owned_rows_to_a_world_claim(pool: PgPool) {
    let (server, _agent, group, viewer) = app_role_server(&pool).await;
    binary_truth(&pool).await;
    let claim = seed_claim(&pool, "a world claim someone else wrote", 0.5).await;
    let owner0 = memberless_owner(&pool, claim).await;

    let refused = epigraph_mcp::tools::claims::update_with_evidence(
        &server,
        &viewer,
        uwe(claim, "labelled evidence", vec!["run-tag".into()]),
        None,
    )
    .await;
    assert!(
        refused.is_err(),
        "labels on a claim the caller does not own are refused"
    );

    let res = epigraph_mcp::tools::claims::update_with_evidence(
        &server,
        &viewer,
        uwe(claim, "an observation supporting the claim", vec![]),
        None,
    )
    .await
    .expect("a non-owner attaches evidence on the app role");
    let body = first_text(&res);
    assert_eq!(body["truth_written"], false);
    assert_eq!(body["evidence_owner"], "writer");
    assert_eq!(
        body["cache_written"], true,
        "an uncached claim is seeded on binary_truth"
    );
    let ev = parse_uuid_field(&body, "evidence_id");
    assert_eq!(
        tenancy(&pool, "evidence", ev).await,
        (group, "public".into(), true)
    );
    let bba: Uuid = sqlx::query_scalar("SELECT id FROM mass_functions WHERE evidence_id = $1")
        .bind(ev)
        .fetch_one(&pool)
        .await
        .expect("the evidence's BBA");
    assert_eq!(
        tenancy(&pool, "mass_functions", bba).await,
        (group, "public".into(), true)
    );
    let (owner, truth, labels, betp) = claim_row(&pool, claim).await;
    assert_eq!(owner, owner0, "attaching never re-owns the claim");
    assert!(
        (truth - 0.5).abs() < 1e-12,
        "truth_value is the owner's: {truth}"
    );
    assert!(labels.is_empty(), "no label landed: {labels:?}");
    assert!(betp.is_some(), "the cache was seeded");
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM evidence WHERE claim_id = $1")
        .bind(claim)
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(n, 1, "the refused labelled call wrote nothing");
}

/// The truth_value seed (backlog fc55465b, drain U026) on the application
/// role. A claim in the server agent's own group, AUTHORED BY ANOTHER AGENT,
/// with truth 0.85 and no BBA: the seed row is attributed to the claim's author
/// while the session's principal is the server agent, so this pins that
/// `mass_functions`' policies and `epigraph_attach_writer_owner` admit it (they
/// key on the owning group, not on `source_agent_id`). The row inherits the
/// claim's group, and the combine sees it. The evidence BBA stores the
/// caller's strength `e` as `agent_assessment`, which the fold discounts once
/// by its weight `w` (backlog 331f7e57), so {T 0.7} ⊕ {T ew} leaves
/// m(Θ) = 0.3(1-ew), and BetP = 1 - 0.15(1-ew).
#[sqlx::test(migrations = "../../migrations")]
async fn update_with_evidence_seeds_a_writable_claim_by_another_author(pool: PgPool) {
    let (server, agent, group, viewer) = app_role_server(&pool).await;
    binary_truth(&pool).await;
    let claim = seed_claim(&pool, "a team claim a colleague wrote", 0.85).await;
    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
        .bind(claim)
        .bind(group)
        .execute(&pool)
        .await
        .expect("re-own the claim into the server agent's group");
    let author: Uuid = sqlx::query_scalar("SELECT agent_id FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(&pool)
        .await
        .expect("author");
    assert_ne!(
        author, agent,
        "fixture: the claim's author is not the caller"
    );

    let res = epigraph_mcp::tools::claims::update_with_evidence(
        &server,
        &viewer,
        uwe(
            claim,
            "an observation supporting a colleague's claim",
            vec![],
        ),
        None,
    )
    .await
    .expect("a group writer adds evidence to a colleague's claim on the app role");
    let body = first_text(&res);
    assert_eq!(body["truth_written"], true);

    let seeds: Vec<(Uuid, Option<Uuid>)> = sqlx::query_as(
        "SELECT id, source_agent_id FROM mass_functions \
          WHERE claim_id = $1 AND combination_method = 'truth_value_seed'",
    )
    .bind(claim)
    .fetch_all(&pool)
    .await
    .expect("seed rows");
    assert_eq!(seeds.len(), 1, "one seed row: {seeds:?}");
    assert_eq!(seeds[0].1, Some(author), "attributed to the claim's author");
    assert_eq!(
        tenancy(&pool, "mass_functions", seeds[0].0).await,
        (group, "public".into(), false),
        "the seed is a claim-owned row, not a writer-owned one"
    );
    let ev = parse_uuid_field(&body, "evidence_id");
    let masses: serde_json::Value =
        sqlx::query_scalar("SELECT masses FROM mass_functions WHERE evidence_id = $1")
            .bind(ev)
            .fetch_one(&pool)
            .await
            .expect("the evidence's BBA");
    let e = masses["0"].as_f64().expect("a supporting evidence BBA");
    let w = epigraph_engine::calibration::agent_assessment_weight();
    let betp = body["pignistic_prob"].as_f64().expect("pignistic_prob");
    assert!(
        (betp - (1.0 - 0.15 * (1.0 - e * w))).abs() < 1e-9,
        "the seed participates in the combine: BetP {betp}, evidence mass {e}, weight {w}"
    );
}

/// A non-owner attaching to a PUBLIC claim does not seed it (scope Q2): the
/// seed would be a row attributed to the claim's author but written, and
/// owned, by the caller's group. The clamp's `truth_value` fallback still
/// applies to it.
#[sqlx::test(migrations = "../../migrations")]
async fn update_with_evidence_does_not_seed_a_world_claim_it_does_not_own(pool: PgPool) {
    let (server, _agent, _group, viewer) = app_role_server(&pool).await;
    binary_truth(&pool).await;
    let claim = seed_claim(&pool, "a world claim with an authored truth", 0.85).await;
    memberless_owner(&pool, claim).await;

    let res = epigraph_mcp::tools::claims::update_with_evidence(
        &server,
        &viewer,
        uwe(claim, "an observation on someone else's claim", vec![]),
        None,
    )
    .await
    .expect("a non-owner attaches evidence on the app role");
    let body = first_text(&res);
    assert_eq!(body["truth_written"], false);

    let seeds: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mass_functions \
          WHERE claim_id = $1 AND combination_method = 'truth_value_seed'",
    )
    .bind(claim)
    .fetch_one(&pool)
    .await
    .expect("count seeds");
    assert_eq!(seeds, 0, "a foreign attach writes no seed");
}

/// W11: on a world claim whose cache carries an older frameless value, the
/// evidence lands but the cache is not overwritten, and the response says so
/// instead of presenting the call's combination as the claim's cache.
#[sqlx::test(migrations = "../../migrations")]
async fn update_with_evidence_reports_a_cache_it_did_not_write(pool: PgPool) {
    let (server, _agent, _group, viewer) = app_role_server(&pool).await;
    binary_truth(&pool).await;
    let claim = seed_claim(&pool, "a world claim with an older cache", 0.5).await;
    sqlx::query(
        "UPDATE claims SET belief = 0.8, plausibility = 0.9, pignistic_prob = 0.85, \
                           belief_frame_id = NULL WHERE id = $1",
    )
    .bind(claim)
    .execute(&pool)
    .await
    .expect("older frameless cache");

    let res = epigraph_mcp::tools::claims::update_with_evidence(
        &server,
        &viewer,
        uwe(claim, "weak counter-observation", vec![]),
        None,
    )
    .await
    .expect("the evidence still lands");
    let body = first_text(&res);
    assert_eq!(body["cache_written"], false);
    assert!(
        body["warning"]
            .as_str()
            .unwrap_or_default()
            .contains("NOT updated"),
        "{body}"
    );
    assert_eq!(
        claim_row(&pool, claim).await.3,
        Some(0.85),
        "the cache is untouched"
    );
}

/// W12: the agent's OWN group-private claim is found (the read is on the
/// stamped transaction); another group's private claim answers exactly as a
/// missing id does.
#[sqlx::test(migrations = "../../migrations")]
async fn update_with_evidence_reads_the_claim_on_the_stamped_transaction(pool: PgPool) {
    let (server, agent, group, viewer) = app_role_server(&pool).await;
    binary_truth(&pool).await;
    let own_private = fixture::seed_group_claim(&pool, agent, group, "my own private claim").await;
    let (stranger, stranger_group) = fixture::seed_agent_with_group(&pool, "stranger").await;
    let foreign_private =
        fixture::seed_group_claim(&pool, stranger, stranger_group, "not mine").await;
    let missing = Uuid::new_v4();

    let res = epigraph_mcp::tools::claims::update_with_evidence(
        &server,
        &viewer,
        uwe(own_private, "evidence on my own private claim", vec![]),
        None,
    )
    .await
    .expect("an agent's own group-private claim is found on the app role");
    let body = first_text(&res);
    assert_eq!(body["truth_written"], true);
    assert_eq!(body["evidence_owner"], "claim_owner");

    let msg = |r: Result<rmcp::model::CallToolResult, rmcp::ErrorData>, id: Uuid| {
        r.expect_err("refused")
            .message
            .replace(&id.to_string(), "<id>")
    };
    let a = msg(
        epigraph_mcp::tools::claims::update_with_evidence(
            &server,
            &viewer,
            uwe(foreign_private, "x", vec![]),
            None,
        )
        .await,
        foreign_private,
    );
    let b = msg(
        epigraph_mcp::tools::claims::update_with_evidence(
            &server,
            &viewer,
            uwe(missing, "x", vec![]),
            None,
        )
        .await,
        missing,
    );
    assert_eq!(a, b, "an unreadable private claim answers as a missing one");
}

/// submit_ds_evidence onto another agent's world claim: the BBA is the
/// writer's, the claim-frame row is the claim's (world), a FALSE binding on
/// binary_truth is refused with nothing written, and the TRUE one lands.
#[sqlx::test(migrations = "../../migrations")]
async fn submit_ds_evidence_attaches_a_writer_owned_bba_to_a_world_claim(pool: PgPool) {
    let (server, agent, group, viewer) = app_role_server(&pool).await;
    let bt = binary_truth(&pool).await;
    let claim = seed_claim(&pool, "a world claim for DS evidence", 0.5).await;
    let owner0 = memberless_owner(&pool, claim).await;
    let params = |idx: i32| -> SubmitDsEvidenceParams {
        serde_json::from_value(serde_json::json!({
            "claim_id": claim.to_string(),
            "frame_id": bt.to_string(),
            "hypothesis_index": idx,
            "masses": {"0": 0.7, "0,1": 0.3},
        }))
        .expect("params")
    };

    let refused =
        epigraph_mcp::tools::ds::submit_ds_evidence(&server, &viewer, params(1), None).await;
    let e = refused.expect_err("a non-owner cannot bind a world claim to FALSE");
    assert!(e.message.contains("FA07"), "{e:?}");
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM mass_functions WHERE claim_id = $1")
        .bind(claim)
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(n, 0, "the refused call wrote nothing");

    epigraph_mcp::tools::ds::submit_ds_evidence(&server, &viewer, params(0), None)
        .await
        .expect("the TRUE binding lands on the app role");
    let bba: Uuid = sqlx::query_scalar(
        "SELECT id FROM mass_functions WHERE claim_id = $1 AND source_agent_id = $2",
    )
    .bind(claim)
    .bind(agent)
    .fetch_one(&pool)
    .await
    .expect("the BBA");
    assert_eq!(
        tenancy(&pool, "mass_functions", bba).await,
        (group, "public".into(), true)
    );
    let (cf_owner, idx): (Uuid, Option<i32>) = sqlx::query_as(
        "SELECT owner_group_id, hypothesis_index FROM claim_frames WHERE claim_id = $1",
    )
    .bind(claim)
    .fetch_one(&pool)
    .await
    .expect("assignment");
    assert_eq!(
        (cf_owner, idx),
        (owner0, Some(0)),
        "the assignment is the claim's"
    );
    assert!(
        claim_row(&pool, claim).await.3.is_some(),
        "the cache was seeded"
    );
}

/// link_epistemic into another agent's world claim: belief_wired=true, the
/// edge's BBA on the target is the writer's, and the target's truth_value is
/// untouched.
#[sqlx::test(migrations = "../../migrations")]
async fn link_epistemic_wires_belief_into_a_world_claim(pool: PgPool) {
    let (server, _agent, group, viewer) = app_role_server(&pool).await;
    binary_truth(&pool).await;
    let source = seed_claim_with_belief(&pool, 0.8, 0.95, Some(0.9)).await;
    let target = seed_claim(&pool, "a world target someone else wrote", 0.5).await;
    let owner0 = memberless_owner(&pool, target).await;

    let res = epigraph_mcp::tools::link_epistemic::link_epistemic(
        &server,
        &viewer,
        LinkEpistemicParams {
            source_claim_id: source.to_string(),
            target_claim_id: target.to_string(),
            relationship: "supports".into(),
            properties: None,
        },
        None,
    )
    .await
    .expect("link_epistemic on the app role");
    let body = first_text(&res);
    assert_eq!(body["belief_wired"], true, "{body}");
    let edge = parse_uuid_field(&body, "edge_id");
    let bba: Uuid = sqlx::query_scalar(
        "SELECT id FROM mass_functions \
          WHERE claim_id = $1 AND slot_kind = 'edge' AND slot_id = $2",
    )
    .bind(target)
    .bind(edge)
    .fetch_one(&pool)
    .await
    .expect("the edge's BBA on the target");
    assert_eq!(
        tenancy(&pool, "mass_functions", bba).await,
        (group, "public".into(), true)
    );
    let (owner, truth, _, betp) = claim_row(&pool, target).await;
    assert_eq!(owner, owner0, "attaching never re-owns the claim");
    assert!((truth - 0.5).abs() < 1e-12);
    assert!(betp.is_some(), "the target's cache was wired");
}

/// W4(a): report_workflow_outcome on a shared (world-owned) legacy flat
/// workflow claim: the outcome evidence is the reporter's, the claim's
/// truth_value is not written, and the call succeeds.
#[sqlx::test(migrations = "../../migrations")]
async fn report_workflow_outcome_on_a_world_workflow_claim_leaves_its_truth_alone(pool: PgPool) {
    let (server, _agent, group, viewer) = app_role_server(&pool).await;
    binary_truth(&pool).await;
    let wf = seed_workflow_claim(&pool, "ship a shared workflow", &["build", "test"]).await;
    let owner0 = memberless_owner(&pool, wf).await;

    let res = epigraph_mcp::tools::workflows::report_workflow_outcome(
        &server,
        &viewer,
        ReportWorkflowOutcomeParams {
            metrics: None,
            idempotency_key: None,
            workflow_id: wf.to_string(),
            success: true,
            execution_log: vec![StepExecution {
                step_index: 0,
                planned: "build".into(),
                actual: "build".into(),
                deviated: false,
                deviation_reason: None,
            }],
            outcome_details: "ran clean".into(),
            quality: Some(0.9),
            goal_text: None,
            index_outcome: false,
        },
        None,
    )
    .await
    .expect("reporting on a shared workflow lands on the app role");
    let body = first_text(&res);
    assert_eq!(body["truth_written"], false, "{body}");
    assert_eq!(body["truth_after"], body["truth_before"]);
    let ev = parse_uuid_field(&body, "evidence_id");
    assert_eq!(
        tenancy(&pool, "evidence", ev).await,
        (group, "public".into(), true)
    );
    let (owner, truth, _, _) = claim_row(&pool, wf).await;
    assert_eq!(owner, owner0, "reporting never re-owns the workflow claim");
    assert!(
        (truth - 0.5).abs() < 1e-12,
        "the workflow claim's truth stays its owner's"
    );
}

/// A clean successful outcome report, as the two seed cases below send it.
fn clean_outcome(wf: Uuid) -> ReportWorkflowOutcomeParams {
    ReportWorkflowOutcomeParams {
        metrics: None,
        idempotency_key: None,
        workflow_id: wf.to_string(),
        success: true,
        execution_log: vec![StepExecution {
            step_index: 0,
            planned: "build".into(),
            actual: "build".into(),
            deviated: false,
            deviation_reason: None,
        }],
        outcome_details: "ran clean".into(),
        quality: Some(0.9),
        goal_text: None,
        index_outcome: false,
    }
}

/// A legacy flat workflow claim with an authored truth_value of 0.85 and no
/// BBA (`seed_workflow_claim` writes 0.5, the vacuous seed, which would make
/// both cases below pass whether or not the gate exists).
async fn workflow_claim_with_truth(pool: &PgPool, goal: &str) -> Uuid {
    let wf = seed_workflow_claim(pool, goal, &["build", "test"]).await;
    sqlx::query("UPDATE claims SET truth_value = 0.85 WHERE id = $1")
        .bind(wf)
        .execute(pool)
        .await
        .expect("author a truth_value");
    wf
}

async fn seed_count(pool: &PgPool, claim: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM mass_functions \
          WHERE claim_id = $1 AND combination_method = 'truth_value_seed'",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("count seeds")
}

/// The truth_value seed (backlog fc55465b, drain U026) through
/// report_workflow_outcome: a workflow claim in the server agent's own group,
/// authored by another agent, with truth 0.85 and no BBA, gets exactly one
/// seed row before its outcome evidence is combined.
#[sqlx::test(migrations = "../../migrations")]
async fn report_workflow_outcome_seeds_a_writable_workflow_claim(pool: PgPool) {
    let (server, _agent, group, viewer) = app_role_server(&pool).await;
    binary_truth(&pool).await;
    let wf = workflow_claim_with_truth(&pool, "ship a team workflow").await;
    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
        .bind(wf)
        .bind(group)
        .execute(&pool)
        .await
        .expect("re-own the workflow claim into the server agent's group");

    let res = epigraph_mcp::tools::workflows::report_workflow_outcome(
        &server,
        &viewer,
        clean_outcome(wf),
        None,
    )
    .await
    .expect("reporting on a team workflow lands on the app role");
    let body = first_text(&res);
    assert_eq!(body["truth_written"], true, "{body}");
    assert_eq!(seed_count(&pool, wf).await, 1, "one seed row: {body}");
}

/// The run row of a flat report (backlog 88cf603b, migration 240). Since 240
/// `behavioral_executions` takes its workflow's tenancy under FORCEd row
/// security, so a run of a GROUP-PRIVATE workflow claim is admitted only on a
/// session that reads it. The tool wrote it best-effort on the raw pool (an
/// unstamped application session, which reads public rows only), so a member's
/// run of its own group's workflow was refused and only logged, while the tool
/// answered success. Verified to fail with the write on `&server.pool`: 0 rows.
#[sqlx::test(migrations = "../../migrations")]
async fn report_workflow_outcome_records_the_run_of_a_group_workflow_claim(pool: PgPool) {
    let (server, _agent, group, viewer) = app_role_server(&pool).await;
    binary_truth(&pool).await;
    let wf = workflow_claim_with_truth(&pool, "ship a private team workflow").await;
    sqlx::query("UPDATE claims SET owner_group_id = $2, visibility = 'group' WHERE id = $1")
        .bind(wf)
        .bind(group)
        .execute(&pool)
        .await
        .expect("make the workflow claim private to the server agent's group");

    epigraph_mcp::tools::workflows::report_workflow_outcome(
        &server,
        &viewer,
        clean_outcome(wf),
        None,
    )
    .await
    .expect("reporting on a private team workflow lands on the app role");
    let runs: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT owner_group_id, visibility::text FROM behavioral_executions \
          WHERE workflow_id = $1",
    )
    .bind(wf)
    .fetch_all(&pool)
    .await
    .expect("read the runs on the superuser pool");
    assert_eq!(
        runs,
        vec![(group, "group".to_string())],
        "one run, recorded with its workflow's tenancy"
    );
}

/// The run counters a flat report answers come from the workflow's
/// persisted runs (backlog b2ac99f2), read on the caller's STAMPED
/// transaction: a GROUP-PRIVATE workflow claim's runs are visible only to a
/// session that reads the claim (migration 240), so an unstamped application
/// read counts none of them. Before the fix the counter was the claim
/// content's `use_count` plus one, so the second report also answered 1.
#[sqlx::test(migrations = "../../migrations")]
async fn two_reports_on_a_group_private_flat_workflow_count_two_uses(pool: PgPool) {
    let (server, _agent, group, viewer) = app_role_server(&pool).await;
    binary_truth(&pool).await;
    let wf = workflow_claim_with_truth(&pool, "count a private team workflow").await;
    sqlx::query("UPDATE claims SET owner_group_id = $2, visibility = 'group' WHERE id = $1")
        .bind(wf)
        .bind(group)
        .execute(&pool)
        .await
        .expect("make the workflow claim private to the server agent's group");

    let first = epigraph_mcp::tools::workflows::report_workflow_outcome(
        &server,
        &viewer,
        clean_outcome(wf),
        None,
    )
    .await
    .expect("first report");
    let first = first_text(&first);
    assert_eq!(first["total_uses"].as_i64(), Some(1), "{first}");

    // A second, distinct run (an identical report is the same evidence).
    let mut second_outcome = clean_outcome(wf);
    second_outcome.outcome_details = format!("{} (second run)", second_outcome.outcome_details);
    let second = epigraph_mcp::tools::workflows::report_workflow_outcome(
        &server,
        &viewer,
        second_outcome,
        None,
    )
    .await
    .expect("second report");
    let second = first_text(&second);
    assert_eq!(
        second["total_uses"].as_i64(),
        Some(2),
        "the second report of a group-private flat workflow counts the first run: {second}"
    );
    let runs: i64 =
        sqlx::query_scalar("SELECT count(*) FROM behavioral_executions WHERE workflow_id = $1")
            .bind(wf)
            .fetch_one(&pool)
            .await
            .expect("count the runs on the superuser pool");
    assert_eq!(runs, 2, "fixture: one run row per report");
}

/// A non-owner reporting on a SHARED workflow claim does not seed it (scope
/// Q2), exactly as update_with_evidence's foreign attach does not.
#[sqlx::test(migrations = "../../migrations")]
async fn report_workflow_outcome_does_not_seed_a_world_workflow_claim(pool: PgPool) {
    let (server, _agent, _group, viewer) = app_role_server(&pool).await;
    binary_truth(&pool).await;
    let wf = workflow_claim_with_truth(&pool, "ship a shared workflow").await;
    memberless_owner(&pool, wf).await;

    let res = epigraph_mcp::tools::workflows::report_workflow_outcome(
        &server,
        &viewer,
        clean_outcome(wf),
        None,
    )
    .await
    .expect("reporting on a shared workflow lands on the app role");
    let body = first_text(&res);
    assert_eq!(body["truth_written"], false, "{body}");
    assert_eq!(
        seed_count(&pool, wf).await,
        0,
        "a foreign report writes no seed"
    );
}

async fn set_frameless_cache(pool: &PgPool, claim: Uuid) {
    sqlx::query(
        "UPDATE claims SET belief = 0.8, plausibility = 0.9, pignistic_prob = 0.85, \
                           mass_on_empty = 0, mass_on_missing = 0, belief_frame_id = NULL \
          WHERE id = $1",
    )
    .bind(claim)
    .execute(pool)
    .await
    .expect("older frameless cache");
}

/// link_epistemic into a world claim whose cache is an older frameless one:
/// the edge's BBA is stored (belief_wired=true) but the cache is not
/// overwritten, and target_belief reports the cache AS STORED, not a value the
/// database does not hold.
#[sqlx::test(migrations = "../../migrations")]
async fn link_epistemic_reports_the_stored_cache_when_it_may_not_write_it(pool: PgPool) {
    let (server, _agent, group, viewer) = app_role_server(&pool).await;
    binary_truth(&pool).await;
    let source = seed_claim_with_belief(&pool, 0.8, 0.95, Some(0.9)).await;
    let target = seed_claim(&pool, "a world target with an older cache", 0.5).await;
    memberless_owner(&pool, target).await;
    set_frameless_cache(&pool, target).await;

    let res = epigraph_mcp::tools::link_epistemic::link_epistemic(
        &server,
        &viewer,
        LinkEpistemicParams {
            source_claim_id: source.to_string(),
            target_claim_id: target.to_string(),
            relationship: "supports".into(),
            properties: None,
        },
        None,
    )
    .await
    .expect("link_epistemic on the app role");
    let body = first_text(&res);
    assert_eq!(
        body["belief_wired"], true,
        "the edge's BBA was stored: {body}"
    );
    let edge = parse_uuid_field(&body, "edge_id");
    let bba: Uuid = sqlx::query_scalar(
        "SELECT id FROM mass_functions \
          WHERE claim_id = $1 AND slot_kind = 'edge' AND slot_id = $2",
    )
    .bind(target)
    .bind(edge)
    .fetch_one(&pool)
    .await
    .expect("the edge's BBA");
    assert_eq!(
        tenancy(&pool, "mass_functions", bba).await,
        (group, "public".into(), true)
    );
    let stored = claim_row(&pool, target).await.3;
    assert_eq!(stored, Some(0.85), "the older cache is not overwritten");
    assert_eq!(
        body["target_belief"]["pignistic_prob"].as_f64(),
        stored,
        "target_belief is the cache as stored: {body}"
    );
}

/// submit_ds_evidence onto an uncached world claim on a frame the writer made:
/// the BBA is stored, the cache is not seeded (only binary_truth seeds), and the
/// response returns this frame's combination with a warning instead of failing
/// on the empty cache after the BBA was written.
#[sqlx::test(migrations = "../../migrations")]
async fn submit_ds_evidence_on_a_writer_frame_reports_an_unwritten_cache(pool: PgPool) {
    let (server, agent, group, viewer) = app_role_server(&pool).await;
    binary_truth(&pool).await;
    let own = epigraph_db::FrameRepository::create(
        &pool,
        "wown-writer-frame",
        Some("a writer-made frame"),
        &["h_yes".to_string(), "h_no".to_string()],
    )
    .await
    .expect("writer frame")
    .id;
    let claim = seed_claim(&pool, "an uncached world claim", 0.5).await;
    memberless_owner(&pool, claim).await;

    let params: SubmitDsEvidenceParams = serde_json::from_value(serde_json::json!({
        "claim_id": claim.to_string(),
        "frame_id": own.to_string(),
        "hypothesis_index": 0,
        "masses": {"0": 0.7, "0,1": 0.3},
    }))
    .expect("params");
    let res = epigraph_mcp::tools::ds::submit_ds_evidence(&server, &viewer, params, None)
        .await
        .expect("the BBA lands and the call answers");
    let body = first_text(&res);
    let warnings = body["warnings"].to_string();
    assert!(warnings.contains("NOT updated"), "{body}");
    assert!(
        body["pignistic_prob"].as_f64().unwrap_or(0.0) > 0.5,
        "the response carries this frame's combination: {body}"
    );
    assert_eq!(
        claim_row(&pool, claim).await.3,
        None,
        "a non-owner never seeds a cache on a frame of its own"
    );
    let bba: Uuid = sqlx::query_scalar(
        "SELECT id FROM mass_functions WHERE claim_id = $1 AND source_agent_id = $2",
    )
    .bind(claim)
    .bind(agent)
    .fetch_one(&pool)
    .await
    .expect("the BBA");
    assert_eq!(
        tenancy(&pool, "mass_functions", bba).await,
        (group, "public".into(), true)
    );
}

/// Migration 117 (batch W10), the dedup on the APPLICATION ROLE, driven through
/// the real tool by a caller that is NOT an admin: the duplicate's own writer
/// (a `claims:write` token whose owner is the server agent).
///
/// The ACT -- marking the agent's own duplicate of a WORLD canonical -- runs on
/// the transaction stamped from the server agent. The CASCADE runs on the
/// server's maintenance connection and reaches rows the agent does not own:
/// the duplicate's outgoing edge collides with the canonical's, so it is
/// retracted and its edge-keyed BBA (owned by a memberless group) dropped; and
/// ANOTHER writer's edge into the duplicate is re-pointed onto the canonical.
/// One `security_events` row names the caller -- the stamped agent, and the
/// OAuth owner -- the cause and what it touched.
#[sqlx::test(migrations = "../../migrations")]
async fn mark_duplicate_tool_lands_on_the_app_role_for_the_agents_own_duplicate(pool: PgPool) {
    let (server, agent, group, viewer) = app_role_server(&pool).await;
    let f = dedup_fixture(&pool, agent, group).await;

    let r = epigraph_mcp::tools::supersede::mark_duplicate(
        &server,
        &viewer,
        epigraph_mcp::types::MarkDuplicateParams {
            claim_id: f.dup.to_string(),
            canonical_id: f.canonical.to_string(),
            reason: None,
        },
        Some(&dedup_owner(agent)),
    )
    .await
    .expect("the stamped dedup lands on the app role");
    let body = first_text(&r);
    assert_eq!(body["mode"], "mark_duplicate", "{body}");
    // D9: the act commits on the app role and the cascade is deferred; the
    // replay applies it on the maintenance connection.
    assert_eq!(body["cascade"]["status"], "deferred", "{body}");
    let report = replay_now(&pool, "w12a-dedup").await;
    assert_eq!((report.applied, report.failed), (1, 0), "{report:?}");
    let (current, supersedes): (bool, Option<Uuid>) =
        sqlx::query_as("SELECT is_current, supersedes FROM claims WHERE id = $1")
            .bind(f.dup)
            .fetch_one(&pool)
            .await
            .expect("dup");
    assert!(!current, "the duplicate is retired");
    assert_eq!(supersedes, Some(f.canonical));
    let gone: bool =
        sqlx::query_scalar("SELECT NOT EXISTS (SELECT 1 FROM mass_functions WHERE id = $1)")
            .bind(f.bba)
            .fetch_one(&pool)
            .await
            .expect("bba");
    assert!(
        gone,
        "the retracted collision edge's BBA, which the agent does not own, was dropped"
    );
    let target: Uuid = sqlx::query_scalar("SELECT target_id FROM edges WHERE id = $1")
        .bind(f.other_writers_edge)
        .fetch_one(&pool)
        .await
        .expect("other writer's edge");
    assert_eq!(
        target, f.canonical,
        "another writer's edge into the duplicate now points at the canonical"
    );

    let (applied_id, who, details) = applied_row(&pool, "dedup", f.dup).await;
    assert_eq!(who, Some(agent), "attributed to the caller's stamped agent");
    assert_eq!(
        details["replay_of"]["deferred_event_id"], body["cascade"]["audit_event_id"],
        "the applied row names the deferral it replays: {details}"
    );
    assert_eq!(
        details["trigger"]["oauth"]["owner_id"],
        serde_json::json!(agent),
        "and to the OAuth principal behind the call: {details}"
    );
    // The applied row names the caller, so it counts; the ids are on its
    // agent-less companion row (backlog 2587cb67).
    assert_eq!(details["touched"]["edges_retracted"], 1, "{details}");
    let (_, ids) = applied_ids_row(&pool, applied_id).await;
    assert_eq!(
        ids["touched"]["edges_retracted"],
        serde_json::json!([f.dup_edge]),
        "{ids}"
    );
    assert!(
        ids["touched"]["edges_retargeted"]
            .as_array()
            .is_some_and(|a| a.contains(&serde_json::json!(f.other_writers_edge))),
        "{ids}"
    );
    let definer_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'derived.cascade_bba_delete'",
    )
    .fetch_one(&pool)
    .await
    .expect("definer audit");
    assert_eq!(
        definer_rows, 0,
        "the cascade never took the non-privileged definer path"
    );
}

// ===========================================================================
// Migration 117 (batch W10): the retraction cascade is an administrative act.
// ===========================================================================

/// Run the deferred-cascade replay once, as `epigraph-cascade-replay.timer`
/// does under operator decision D9 (batch W12a): `replay_deferred` on a
/// connection that runs as `epigraph_maintenance` (not a superuser). Every
/// request path defers under D9 (no request-serving MCP server attaches a
/// maintenance pool), so the tests below assert the deferral and then the
/// replay's effect, where they used to assert an in-process applied cascade.
async fn replay_now(pool: &PgPool, label: &str) -> epigraph_engine::admin_cascade::ReplayReport {
    let url = fixture::database_url_for(pool).await;
    let maintenance = fixture::downgraded_pool(pool, "epigraph_maintenance").await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("ScopedPool")
            .with_maintenance_pool(maintenance);
    let mut session = scoped
        .maintenance_session(epigraph_db::visibility::SystemReason::BeliefRecomputation)
        .await
        .expect("maintenance session");
    session
        .assert_privileged()
        .await
        .expect("the replay's connection is privileged");
    let (conn, admin_viewer) = session.split();
    epigraph_engine::admin_cascade::replay_deferred(
        conn,
        admin_viewer,
        label,
        50,
        epigraph_engine::admin_cascade::DEFAULT_MAX_FAILURES,
    )
    .await
    .expect("replay")
}

/// The one `cascade.admin_applied` row the replay wrote for `(cause, subject)`:
/// `(id, agent_id, details)`.
async fn applied_row(
    pool: &PgPool,
    cause: &str,
    subject: Uuid,
) -> (Uuid, Option<Uuid>, serde_json::Value) {
    sqlx::query_as(
        "SELECT id, agent_id, details FROM security_events \
          WHERE event_type = 'cascade.admin_applied' AND details->>'cause' = $1 \
            AND details#>>'{trigger,subject_id}' = $2::text",
    )
    .bind(cause)
    .bind(subject)
    .fetch_one(pool)
    .await
    .expect("exactly one applied row for the cascade")
}

/// A caller that is NOT an admin: a `claims:write` token issued to `owner`.
fn non_admin_owner(owner: Uuid) -> epigraph_auth::AuthContext {
    // `agent_id` names the owner (batch H-b, D1): an authenticated write is
    // authored and stamped as the token's agent, and a token with no agent
    // principal cannot write at all.
    epigraph_auth::AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(owner),
        owner_id: Some(owner),
        client_type: epigraph_auth::ClientType::Service,
        scopes: vec!["claims:write".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

/// The token the dedup tests here drive `mark_duplicate` with: the
/// duplicate's writer, WITH `claims:admin`.
///
/// Every dedup in this file marks the agent's own duplicate onto a WORLD
/// canonical the agent cannot write, because that is the shape whose cascade
/// (moving other writers' edges and BBAs onto a public claim nobody here owns)
/// these tests pin. Since batch OA1 the canonical is a target claim of the act:
/// a `claims:write` caller may only choose a canonical it could write, so this
/// shape needs `claims:admin` (see `own_claim_authority_app_role.rs::
/// a_canonical_the_caller_cannot_write_is_refused_at_claims_write`). The act
/// still runs on the same stamp as before, the caller's viewer (the server
/// agent's, which writes the duplicate's group), so the cascade under test is
/// unchanged.
fn dedup_owner(owner: Uuid) -> epigraph_auth::AuthContext {
    let mut auth = non_admin_owner(owner);
    auth.scopes.push("claims:admin".to_string());
    auth
}

/// A public claim owned by `group`, authored by `agent`.
async fn public_claim_of(pool: &PgPool, agent: Uuid, group: Uuid, content: &str) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5)",
    )
    .bind(id)
    .bind(content)
    .bind(&hash)
    .bind(agent)
    .bind(group)
    .execute(pool)
    .await
    .expect("a public claim owned by a group");
    id
}

async fn edge_between(pool: &PgPool, source: Uuid, target: Uuid) -> Uuid {
    let e = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, 'claim', $3, 'claim', 'supports')",
    )
    .bind(e)
    .bind(source)
    .bind(target)
    .execute(pool)
    .await
    .expect("edge");
    e
}

/// An edge-keyed BBA written by the (privileged) harness: claim-owned, i.e.
/// owned by whatever group the target claim is -- never the agent's.
async fn harness_edge_bba(
    pool: &PgPool,
    target: Uuid,
    frame: Uuid,
    source_agent: Uuid,
    edge: Uuid,
) -> Uuid {
    epigraph_db::MassFunctionRepository::store_in_slot(
        pool,
        target,
        frame,
        Some(source_agent),
        epigraph_db::BbaSlot::Edge(edge),
        &serde_json::json!({"0": 0.6, "0,1": 0.4}),
        None,
        Some("test"),
        None,
        None,
        "unknown",
        None,
    )
    .await
    .expect("edge BBA")
}

struct DedupFixture {
    dup: Uuid,
    canonical: Uuid,
    dup_edge: Uuid,
    bba: Uuid,
    other_writers_edge: Uuid,
}

/// The agent's public duplicate of a WORLD canonical. `dup -> third` collides
/// with `canonical -> third` and carries a BBA the agent does not own; another
/// writer X's public claim points INTO the duplicate.
async fn dedup_fixture(pool: &PgPool, agent: Uuid, group: Uuid) -> DedupFixture {
    let dup = public_claim_of(pool, agent, group, "my duplicate").await;
    let canonical = seed_claim(pool, "a world canonical", 0.5).await;
    let third = seed_claim(pool, "a world third claim", 0.5).await;
    let (x, x_group) = fixture::seed_agent_with_group(pool, "writer-x").await;
    let xc = public_claim_of(pool, x, x_group, "X's claim about the duplicate").await;
    let bt = binary_truth(pool).await;
    let dup_edge = edge_between(pool, dup, third).await;
    let _canon_edge = edge_between(pool, canonical, third).await;
    let other_writers_edge = edge_between(pool, xc, dup).await;
    let bba = harness_edge_bba(pool, third, bt, agent, dup_edge).await;
    let bba_owner = tenancy(pool, "mass_functions", bba).await.0;
    assert_eq!(bba_owner, memberless_owner(pool, third).await);
    DedupFixture {
        dup,
        canonical,
        dup_edge,
        bba,
        other_writers_edge,
    }
}

/// The same dedup on a server with NO administrative connection: the act
/// commits (the duplicate is retired), the cascade is reported deferred with
/// a `security_events` row naming the caller, and nothing the agent does not
/// own was touched.
#[sqlx::test(migrations = "../../migrations")]
async fn mark_duplicate_without_an_admin_connection_commits_the_act_and_defers(pool: PgPool) {
    let (server, agent, group, viewer) = app_role_server(&pool).await;
    let f = dedup_fixture(&pool, agent, group).await;

    let r = epigraph_mcp::tools::supersede::mark_duplicate(
        &server,
        &viewer,
        epigraph_mcp::types::MarkDuplicateParams {
            claim_id: f.dup.to_string(),
            canonical_id: f.canonical.to_string(),
            reason: None,
        },
        Some(&dedup_owner(agent)),
    )
    .await
    .expect("the act commits");
    let body = first_text(&r);
    assert_eq!(body["cascade"]["status"], "deferred", "{body}");
    let current: bool = sqlx::query_scalar("SELECT is_current FROM claims WHERE id = $1")
        .bind(f.dup)
        .fetch_one(&pool)
        .await
        .expect("dup");
    assert!(!current, "the act committed");
    let (bba_left, still_on_dup): (bool, bool) = sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM mass_functions WHERE id = $1), \
                (SELECT target_id = $3 FROM edges WHERE id = $2)",
    )
    .bind(f.bba)
    .bind(f.other_writers_edge)
    .bind(f.dup)
    .fetch_one(&pool)
    .await
    .expect("state");
    assert!(
        bba_left && still_on_dup,
        "the deferred cascade touched nothing"
    );
    let event_id: Uuid = body["cascade"]["audit_event_id"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .expect("the deferral carries its audit row id");
    let (et, who, cause): (String, Option<Uuid>, String) = sqlx::query_as(
        "SELECT event_type::text, agent_id, details->>'cause' FROM security_events WHERE id = $1",
    )
    .bind(event_id)
    .fetch_one(&pool)
    .await
    .expect("the deferral row");
    assert_eq!(
        (et.as_str(), who, cause.as_str()),
        ("cascade.deferred", Some(agent), "dedup")
    );
}

struct SupersedeFixture {
    old: Uuid,
    incoming: Uuid,
    outgoing: Uuid,
    bba: Uuid,
}

/// The agent's own public claim S; another writer X's public claim points INTO
/// it; S supports a WORLD claim T, whose edge-keyed BBA (frozen from S's
/// interval, owned by T's memberless group) the agent does not own.
async fn supersede_fixture(pool: &PgPool, agent: Uuid, group: Uuid) -> SupersedeFixture {
    let old = public_claim_of(pool, agent, group, "my claim, about to be corrected").await;
    let (x, x_group) = fixture::seed_agent_with_group(pool, "writer-x").await;
    let xc = public_claim_of(pool, x, x_group, "X's claim that cites mine").await;
    let t = seed_claim(pool, "a world claim my claim supports", 0.5).await;
    let bt = binary_truth(pool).await;
    let incoming = edge_between(pool, xc, old).await;
    let outgoing = edge_between(pool, old, t).await;
    let bba = harness_edge_bba(pool, t, bt, agent, outgoing).await;
    assert_eq!(
        tenancy(pool, "mass_functions", bba).await.0,
        memberless_owner(pool, t).await
    );
    SupersedeFixture {
        old,
        incoming,
        outgoing,
        bba,
    }
}

/// Migration 117, the supersede on the APPLICATION ROLE by a caller that is not
/// an admin (the claim's own writer). The act -- retire the claim, insert the
/// replacement -- runs on the stamped transaction; the cascade runs on the
/// maintenance connection: ANOTHER writer's incoming edge and the claim's
/// outgoing edge move onto the replacement, and the BBA frozen from the old
/// claim's interval (a row the agent does not own) is invalidated. One
/// `security_events` row names the caller.
#[sqlx::test(migrations = "../../migrations")]
async fn supersede_tool_on_the_app_role_runs_its_cascade_with_admin_authority(pool: PgPool) {
    let (server, agent, group, viewer) = app_role_server(&pool).await;
    let f = supersede_fixture(&pool, agent, group).await;

    let r = epigraph_mcp::tools::supersede::supersede_claim(
        &server,
        &viewer,
        epigraph_mcp::types::SupersedeClaimParams {
            claim_id: f.old.to_string(),
            content: "my claim, corrected".to_string(),
            truth_value: 0.6,
            reason: "a correction".to_string(),
            cause: None,
        },
        Some(&non_admin_owner(agent)),
    )
    .await
    .expect("the owner's supersede lands on the app role");
    let body = first_text(&r);
    // D9: deferred on the request path, applied by the replay.
    assert_eq!(body["cascade"]["status"], "deferred", "{body}");
    let report = replay_now(&pool, "w12a-supersede").await;
    assert_eq!((report.applied, report.failed), (1, 0), "{report:?}");
    let new_id: Uuid = body["new_claim_id"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .expect("new id");
    let (inc_target, out_source): (Uuid, Uuid) = sqlx::query_as(
        "SELECT (SELECT target_id FROM edges WHERE id = $1), \
                (SELECT source_id FROM edges WHERE id = $2)",
    )
    .bind(f.incoming)
    .bind(f.outgoing)
    .fetch_one(&pool)
    .await
    .expect("edges");
    assert_eq!(
        (inc_target, out_source),
        (new_id, new_id),
        "another writer's edge and the claim's own edge moved onto the replacement"
    );
    let gone: bool =
        sqlx::query_scalar("SELECT NOT EXISTS (SELECT 1 FROM mass_functions WHERE id = $1)")
            .bind(f.bba)
            .fetch_one(&pool)
            .await
            .expect("bba");
    assert!(
        gone,
        "the BBA frozen from the retired claim was invalidated"
    );

    let (event_id, who, details) = applied_row(&pool, "supersede", f.old).await;
    let invalidated: Option<i64> = sqlx::query_scalar(
        "SELECT (details#>>'{belief,invalidated_bbas}')::bigint FROM security_events \
          WHERE event_type = 'cascade.belief_rederived' \
            AND details->>'applied_event_id' = $1::text",
    )
    .bind(event_id)
    .fetch_one(&pool)
    .await
    .expect("the belief row the replay wrote");
    assert!(invalidated >= Some(1), "{invalidated:?}");
    assert_eq!(who, Some(agent));
    assert_eq!(details["trigger"]["subject_id"], serde_json::json!(f.old));
    assert_eq!(details["trigger"]["object_id"], serde_json::json!(new_id));
    assert_eq!(
        details["trigger"]["oauth"]["owner_id"],
        serde_json::json!(agent)
    );
    assert_eq!(details["touched"]["edges_retargeted"], 1, "{details}");
    let (_, ids) = applied_ids_row(&pool, event_id).await;
    assert_eq!(
        ids["touched"]["edges_retargeted"],
        serde_json::json!([f.incoming]),
        "the companion row keeps the ids: {ids}"
    );
}

/// The same supersede with NO administrative connection: the act commits (the
/// claim is retired, its replacement exists), the edges stay where they were,
/// the BBA is untouched, and the deferral is recorded under the caller.
#[sqlx::test(migrations = "../../migrations")]
async fn supersede_without_an_admin_connection_commits_the_act_and_defers(pool: PgPool) {
    let (server, agent, group, viewer) = app_role_server(&pool).await;
    let f = supersede_fixture(&pool, agent, group).await;

    let r = epigraph_mcp::tools::supersede::supersede_claim(
        &server,
        &viewer,
        epigraph_mcp::types::SupersedeClaimParams {
            claim_id: f.old.to_string(),
            content: "my claim, corrected".to_string(),
            truth_value: 0.6,
            reason: "a correction".to_string(),
            cause: None,
        },
        Some(&non_admin_owner(agent)),
    )
    .await
    .expect("the act commits");
    let body = first_text(&r);
    assert_eq!(body["cascade"]["status"], "deferred", "{body}");
    let new_id: Uuid = body["new_claim_id"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .expect("new id");
    let (old_current, new_sup): (bool, Option<Uuid>) = sqlx::query_as(
        "SELECT (SELECT is_current FROM claims WHERE id = $1), \
                (SELECT supersedes FROM claims WHERE id = $2)",
    )
    .bind(f.old)
    .bind(new_id)
    .fetch_one(&pool)
    .await
    .expect("claims");
    assert_eq!(
        (old_current, new_sup),
        (false, Some(f.old)),
        "the act committed"
    );
    let (inc_target, bba_left): (Uuid, bool) = sqlx::query_as(
        "SELECT (SELECT target_id FROM edges WHERE id = $1), \
                EXISTS (SELECT 1 FROM mass_functions WHERE id = $2)",
    )
    .bind(f.incoming)
    .bind(f.bba)
    .fetch_one(&pool)
    .await
    .expect("state");
    assert_eq!(inc_target, f.old, "the deferred cascade moved no edge");
    assert!(bba_left, "and invalidated nothing");
    let event_id: Uuid = body["cascade"]["audit_event_id"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .expect("the deferral carries its audit row id");
    let (et, who, cause, reason): (String, Option<Uuid>, String, String) = sqlx::query_as(
        "SELECT event_type::text, agent_id, details->>'cause', details->>'reason' \
           FROM security_events WHERE id = $1",
    )
    .bind(event_id)
    .fetch_one(&pool)
    .await
    .expect("the deferral row");
    assert_eq!(
        (et.as_str(), who, cause.as_str()),
        ("cascade.deferred", Some(agent), "supersede")
    );
    // The D9 wording (batch W12a): the server does not hold the administrative
    // connection, and the maintenance replay applies the cascade. It names no
    // row, and it no longer tells the operator to set the maintenance
    // variable on this unit, which now refuses boot.
    assert_eq!(
        reason,
        epigraph_engine::admin_cascade::REASON_NOT_CONFIGURED,
        "{reason}"
    );
    assert!(
        reason.contains("operator decision D9") && reason.contains("maintenance replay"),
        "{reason}"
    );
    assert!(!reason.contains("MAINTENANCE_DATABASE_URL"), "{reason}");
}

// ===========================================================================
// W10 revision: what the caller is told, consolidation, and the replay.
// ===========================================================================

/// The ids a JSON body spells.
fn mentions(body: &serde_json::Value, id: Uuid) -> bool {
    body.to_string().contains(&id.to_string())
}

/// The supersede cascade re-points EVERY writer's edge on the retired claim,
/// including edges between another group's PRIVATE claims and the caller's
/// public one, and re-derives the private downstream claim. The caller cannot
/// read those rows, so the tool result names none of them. Under operator
/// decision D9 the result is always the deferral (no `touched`, no belief
/// report, a reason with no ids); the replay then touches the private rows and
/// its audit rows keep every id.
#[sqlx::test(migrations = "../../migrations")]
async fn the_supersede_result_names_no_row_the_caller_cannot_read(pool: PgPool) {
    let (server, agent, group, viewer) = app_role_server(&pool).await;
    let f = supersede_fixture(&pool, agent, group).await;
    let t: Uuid = sqlx::query_scalar("SELECT target_id FROM edges WHERE id = $1")
        .bind(f.outgoing)
        .fetch_one(&pool)
        .await
        .expect("T");
    let (h, h_group) = fixture::seed_agent_with_group(&pool, "private-group-h").await;
    let hp1 = fixture::seed_group_claim(&pool, h, h_group, "H's private citing claim").await;
    let hp2 = fixture::seed_group_claim(&pool, h, h_group, "H's private downstream claim").await;
    let into_old = edge_between(&pool, hp1, f.old).await;
    let out_of_old = edge_between(&pool, f.old, hp2).await;
    let bt = binary_truth(&pool).await;
    harness_edge_bba(&pool, hp2, bt, h, out_of_old).await;
    // A cached belief on both downstream claims, so the belief cascade reports
    // each one (as unbacked: its only BBA is invalidated).
    sqlx::query(
        "UPDATE claims SET belief = 0.8, plausibility = 0.9, pignistic_prob = 0.85 \
          WHERE id = ANY($1)",
    )
    .bind(vec![t, hp2])
    .execute(&pool)
    .await
    .expect("plant cached beliefs");
    let visible = epigraph_db::ClaimRepository::visible_claim_ids(&pool, &viewer, &[hp1, hp2, t])
        .await
        .expect("visible ids");
    assert_eq!(
        visible,
        std::iter::once(t).collect(),
        "fixture: the caller reads T and neither of H's private claims"
    );

    let r = epigraph_mcp::tools::supersede::supersede_claim(
        &server,
        &viewer,
        epigraph_mcp::types::SupersedeClaimParams {
            claim_id: f.old.to_string(),
            content: "my claim, corrected".to_string(),
            truth_value: 0.6,
            reason: "a correction".to_string(),
            cause: None,
        },
        Some(&non_admin_owner(agent)),
    )
    .await
    .expect("the owner's supersede lands on the app role");
    let body = first_text(&r);
    assert_eq!(body["cascade"]["status"], "deferred", "{body}");
    assert!(body["cascade"]["touched"].is_null(), "{body}");
    assert_eq!(
        body["cascade"]["reason"],
        epigraph_engine::admin_cascade::REASON_NOT_CONFIGURED,
        "{body}"
    );
    let report = replay_now(&pool, "w12a-no-leak").await;
    assert_eq!((report.applied, report.failed), (1, 0), "{report:?}");
    let new_id = parse_uuid_field(&body, "new_claim_id");
    let (moved_in, moved_out): (Uuid, Uuid) = sqlx::query_as(
        "SELECT (SELECT target_id FROM edges WHERE id = $1), \
                (SELECT source_id FROM edges WHERE id = $2)",
    )
    .bind(into_old)
    .bind(out_of_old)
    .fetch_one(&pool)
    .await
    .expect("edges");
    assert_eq!(
        (moved_in, moved_out),
        (new_id, new_id),
        "calibration: the cascade DID touch the private rows"
    );
    for (id, what) in [
        (hp1, "H's private claim"),
        (hp2, "H's private downstream claim"),
        (into_old, "the private edge into the retired claim"),
        (out_of_old, "the private edge out of it"),
        (f.incoming, "another writer's edge id"),
    ] {
        assert!(
            !mentions(&body, id),
            "the result names {what} ({id}): {body}"
        );
    }

    // Nor does any cascade row the CALLER can read: `security_events_read`
    // admits the rows naming it except the applied and belief rows (migration
    // 169), so it reads its deferral, and the ids live on rows it cannot read.
    let readable = cascade_rows_readable_by(&pool, agent).await;
    assert!(
        readable.iter().any(|(t, _)| t == "cascade.deferred"),
        "calibration: the caller reads its own deferral: {readable:?}"
    );
    assert!(
        readable
            .iter()
            .all(|(t, _)| t != "cascade.admin_applied" && t != "cascade.belief_rederived"),
        "the caller reads no applied or belief row (migration 169): {readable:?}"
    );
    for (event_type, d) in &readable {
        for (id, what) in [
            (hp1, "H's private claim"),
            (hp2, "H's private downstream claim"),
            (into_old, "the private edge into the retired claim"),
            (out_of_old, "the private edge out of it"),
        ] {
            assert!(
                !mentions(d, id),
                "a `{event_type}` row the caller can read names {what} ({id}): {d}"
            );
        }
    }

    let (event, _, _) = applied_row(&pool, "supersede", f.old).await;
    let (_, ids) = applied_ids_row(&pool, event).await;
    let touched = &ids["touched"];
    assert!(
        mentions(touched, into_old) && mentions(touched, out_of_old),
        "the agent-less companion row keeps the ids: {touched}"
    );
    let (belief_owner, belief): (Option<Uuid>, serde_json::Value) = sqlx::query_as(
        "SELECT agent_id, details->'belief' FROM security_events \
          WHERE event_type = 'cascade.belief_rederived_ids' \
            AND details->>'applied_event_id' = $1::text",
    )
    .bind(event)
    .fetch_one(&pool)
    .await
    .expect("the belief row's agent-less companion");
    assert_eq!(belief_owner, None, "the belief companion row is agent-less");
    assert!(
        mentions(&belief, t),
        "the downstream claim the caller can read was re-derived: {belief}"
    );
    assert!(
        mentions(&belief, hp2),
        "the belief companion row keeps it: {belief}"
    );
}

fn consolidate_params(ids: &[Uuid], content: &str) -> epigraph_mcp::types::ConsolidateClaimsParams {
    epigraph_mcp::types::ConsolidateClaimsParams {
        source_claim_ids: ids.iter().map(ToString::to_string).collect(),
        merged_content: content.to_string(),
        mode: "merge".to_string(),
        reason: "w10 consolidation".to_string(),
        confidence: Some(0.7),
        survivor_claim_id: None,
    }
}

/// `consolidate_claims` on the APPLICATION ROLE by a `claims:write` caller:
/// the merge is its act; another writer's edges on the retired sources (world
/// edges no app session can update) move onto the merged claim through the
/// maintenance connection, audited under the caller. Before 117's split this
/// reported success with zero edges migrated.
#[sqlx::test(migrations = "../../migrations")]
async fn consolidate_tool_on_the_app_role_runs_its_edge_migration_with_admin_authority(
    pool: PgPool,
) {
    let (server, agent, group, viewer) = app_role_server(&pool).await;
    let s1 = public_claim_of(&pool, agent, group, "my source one").await;
    let s2 = public_claim_of(&pool, agent, group, "my source two").await;
    let (x, x_group) = fixture::seed_agent_with_group(&pool, "writer-x").await;
    let xc = public_claim_of(&pool, x, x_group, "X's claim").await;
    let into_s1 = edge_between(&pool, xc, s1).await;
    let out_of_s2 = edge_between(&pool, s2, xc).await;

    let r = epigraph_mcp::tools::consolidate::consolidate_claims(
        &server,
        &viewer,
        consolidate_params(&[s1, s2], "my merged claim"),
        Some(&non_admin_owner(agent)),
    )
    .await
    .expect("the owner's consolidation lands on the app role");
    let body = first_text(&r);
    // D9: deferred on the request path, applied by the replay.
    assert_eq!(body["cascade"]["status"], "deferred", "{body}");
    let report = replay_now(&pool, "w12a-consolidate").await;
    assert_eq!((report.applied, report.failed), (1, 0), "{report:?}");
    let merged = parse_uuid_field(&body, "merged_claim_id");
    let (t, s): (Uuid, Uuid) = sqlx::query_as(
        "SELECT (SELECT target_id FROM edges WHERE id = $1), \
                (SELECT source_id FROM edges WHERE id = $2)",
    )
    .bind(into_s1)
    .bind(out_of_s2)
    .fetch_one(&pool)
    .await
    .expect("edges");
    assert_eq!((t, s), (merged, merged), "both edges follow the merge");
    let (_, who, details) = applied_row(&pool, "consolidate", merged).await;
    assert_eq!(who, Some(agent), "attributed to the caller");
    assert_eq!(
        details["touched"]["edges_migrated"]
            .as_array()
            .map(Vec::len)
            .or_else(|| details["touched"]["edges_migrated"]
                .as_u64()
                .map(|n| n as usize)),
        Some(2),
        "{details}"
    );
}

/// A server with NO administrative connection (a stdio agent's shape) defers
/// every cascade and records it in the act's transaction. The operator's
/// replay (`replay_deferred`, on a maintenance connection) then applies each
/// one, names the original caller and the deferral it replays, and a second
/// run finds nothing pending.
#[sqlx::test(migrations = "../../migrations")]
async fn deferred_cascades_are_replayed_on_the_maintenance_connection(pool: PgPool) {
    let (server, agent, group, viewer) = app_role_server(&pool).await;
    let sf = supersede_fixture(&pool, agent, group).await;
    let df = dedup_fixture(&pool, agent, group).await;
    let s1 = public_claim_of(&pool, agent, group, "my source one").await;
    let s2 = public_claim_of(&pool, agent, group, "my source two").await;
    let (x, x_group) = fixture::seed_agent_with_group(&pool, "writer-x2").await;
    let xc = public_claim_of(&pool, x, x_group, "X's claim").await;
    let into_s1 = edge_between(&pool, xc, s1).await;
    let auth = non_admin_owner(agent);
    // The same token with claims:admin for the dedup onto a world canonical
    // (see `dedup_owner`); one OAuth client throughout, as the deferral rows
    // below expect.
    let dedup_auth = {
        let mut a = auth.clone();
        a.scopes.push("claims:admin".to_string());
        a
    };

    let sup = first_text(
        &epigraph_mcp::tools::supersede::supersede_claim(
            &server,
            &viewer,
            epigraph_mcp::types::SupersedeClaimParams {
                claim_id: sf.old.to_string(),
                content: "my claim, corrected".to_string(),
                truth_value: 0.6,
                reason: "a correction".to_string(),
                cause: None,
            },
            Some(&auth),
        )
        .await
        .expect("supersede act"),
    );
    let dedup = first_text(
        &epigraph_mcp::tools::supersede::mark_duplicate(
            &server,
            &viewer,
            epigraph_mcp::types::MarkDuplicateParams {
                claim_id: df.dup.to_string(),
                canonical_id: df.canonical.to_string(),
                reason: None,
            },
            Some(&dedup_auth),
        )
        .await
        .expect("dedup act"),
    );
    let cons = first_text(
        &epigraph_mcp::tools::consolidate::consolidate_claims(
            &server,
            &viewer,
            consolidate_params(&[s1, s2], "my merged claim"),
            Some(&auth),
        )
        .await
        .expect("consolidate act"),
    );
    let mut deferrals = Vec::new();
    for b in [&sup, &dedup, &cons] {
        assert_eq!(b["cascade"]["status"], "deferred", "{b}");
        deferrals.push(parse_uuid_field(&b["cascade"], "audit_event_id"));
    }
    let new_id = parse_uuid_field(&sup, "new_claim_id");
    let merged = parse_uuid_field(&cons, "merged_claim_id");

    // Each deferral was written by 117's definer, not by this code: it reads
    // back through `from_audit` as exactly the trigger the tool built, and the
    // database attributed it to the session principal.
    use epigraph_engine::admin_cascade::{CascadeCause, CascadeTrigger, OauthPrincipal};
    let oauth = Some(OauthPrincipal {
        client_id: Some(auth.client_id),
        owner_id: Some(agent),
        agent_id: Some(agent),
    });
    let expected = [
        CascadeTrigger::new(
            CascadeCause::Supersede,
            Some(agent),
            oauth.clone(),
            sf.old,
            Some(new_id),
        ),
        CascadeTrigger::new(
            CascadeCause::Dedup,
            Some(agent),
            oauth.clone(),
            df.dup,
            Some(df.canonical),
        ),
        CascadeTrigger {
            sources: vec![s1, s2],
            ..CascadeTrigger::new(
                CascadeCause::Consolidate,
                Some(agent),
                oauth.clone(),
                merged,
                None,
            )
        },
    ];
    for (id, want) in deferrals.iter().zip(expected) {
        let (who, details): (Option<Uuid>, serde_json::Value) = sqlx::query_as(
            "SELECT agent_id, details FROM security_events \
              WHERE id = $1 AND event_type = 'cascade.deferred'",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("the deferral row");
        assert_eq!(who, Some(agent));
        assert_eq!(details["recorded_by"], "epigraph_record_cascade_deferral");
        assert_eq!(
            CascadeTrigger::from_audit(&details),
            Some(want),
            "{details}"
        );
    }
    let target = |e: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, Uuid>("SELECT target_id FROM edges WHERE id = $1")
                .bind(e)
                .fetch_one(&pool)
                .await
                .expect("edge target")
        }
    };
    assert_eq!(target(sf.incoming).await, sf.old, "deferred: nothing moved");

    let url = fixture::database_url_for(&pool).await;
    let maintenance = fixture::downgraded_pool(&pool, "epigraph_maintenance").await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("ScopedPool")
            .with_maintenance_pool(maintenance);
    let mut session = scoped
        .maintenance_session(epigraph_db::visibility::SystemReason::BeliefRecomputation)
        .await
        .expect("maintenance session");
    let (conn, admin_viewer) = session.split();
    let report = epigraph_engine::admin_cascade::replay_deferred(
        conn,
        admin_viewer,
        "w10-test",
        50,
        epigraph_engine::admin_cascade::DEFAULT_MAX_FAILURES,
    )
    .await
    .expect("replay");
    assert_eq!(
        (
            report.pending,
            report.applied,
            report.failed,
            report.unreadable
        ),
        (3, 3, 0, 0),
        "{report:?}"
    );
    assert_eq!(
        target(sf.incoming).await,
        new_id,
        "the supersede cascade replayed"
    );
    assert_eq!(
        target(df.other_writers_edge).await,
        df.canonical,
        "the dedup cascade replayed"
    );
    assert_eq!(
        target(into_s1).await,
        merged,
        "the consolidation cascade replayed"
    );

    let replays: Vec<(Option<Uuid>, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT agent_id, details#>>'{replay_of,deferred_event_id}', \
                details#>>'{replay_of,replayed_by}' \
           FROM security_events WHERE event_type = 'cascade.admin_applied' ORDER BY created_at",
    )
    .fetch_all(&pool)
    .await
    .expect("applied rows");
    assert_eq!(replays.len(), 3, "{replays:?}");
    for (who, of, by) in &replays {
        assert_eq!(
            *who,
            Some(agent),
            "the replay still names the original caller"
        );
        assert!(
            of.as_deref()
                .and_then(|s| s.parse::<Uuid>().ok())
                .is_some_and(|d| deferrals.contains(&d)),
            "and the deferral it replays: {of:?}"
        );
        assert_eq!(by.as_deref(), Some("w10-test"));
    }

    let (conn, admin_viewer) = session.split();
    let again = epigraph_engine::admin_cascade::replay_deferred(
        conn,
        admin_viewer,
        "w10-test",
        50,
        epigraph_engine::admin_cascade::DEFAULT_MAX_FAILURES,
    )
    .await
    .expect("second replay");
    assert_eq!((again.pending, again.applied), (0, 0), "{again:?}");
}

/// The repair and its audit row commit together or not at all. With the
/// maintenance role unable to append to `security_events`, the supersede's act
/// still commits, but the cascade reports `failed`: another writer's edge is
/// NOT re-pointed (the repair rolled back with its refused audit row), so no
/// cross-owner change exists without the row naming its caller.
#[sqlx::test(migrations = "../../migrations")]
async fn an_applied_repair_never_commits_without_its_audit_row(pool: PgPool) {
    let (server, agent, group, viewer) = app_role_server(&pool).await;
    let f = supersede_fixture(&pool, agent, group).await;

    let r = epigraph_mcp::tools::supersede::supersede_claim(
        &server,
        &viewer,
        epigraph_mcp::types::SupersedeClaimParams {
            claim_id: f.old.to_string(),
            content: "my claim, corrected".to_string(),
            truth_value: 0.6,
            reason: "a correction".to_string(),
            cause: None,
        },
        Some(&non_admin_owner(agent)),
    )
    .await
    .expect("the act still commits");
    let body = first_text(&r);
    // D9: deferred on the request path. The REPLAY is where the repair and
    // its audit row commit together, so that is where the append is refused.
    assert_eq!(body["cascade"]["status"], "deferred", "{body}");
    sqlx::query("REVOKE INSERT ON security_events FROM epigraph_maintenance")
        .execute(&pool)
        .await
        .expect("revoke the maintenance role's audit append");
    let report = replay_now(&pool, "w12a-no-audit").await;
    assert_eq!(
        (report.applied, report.failed),
        (0, 1),
        "the repair failed with its refused audit row: {report:?}"
    );
    let current: bool = sqlx::query_scalar("SELECT is_current FROM claims WHERE id = $1")
        .bind(f.old)
        .fetch_one(&pool)
        .await
        .expect("old");
    assert!(!current, "the caller's act committed");
    let target: Uuid = sqlx::query_scalar("SELECT target_id FROM edges WHERE id = $1")
        .bind(f.incoming)
        .fetch_one(&pool)
        .await
        .expect("X's edge");
    assert_eq!(
        target, f.old,
        "the repair rolled back with its refused audit row: nothing moved unaudited"
    );
    let applied: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_type = 'cascade.admin_applied'",
    )
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(applied, 0);
}

/// A promoted match candidate between two public claims, and its matcher edge
/// (owned by nobody: both endpoints are public), seeded by the harness.
async fn promoted_candidate(pool: &PgPool, agent: Uuid, group: Uuid, status: &str) -> (Uuid, Uuid) {
    let c1 = public_claim_of(pool, agent, group, "match side one").await;
    let c2 = public_claim_of(pool, agent, group, "match side two").await;
    let (a, b) = if c1 < c2 { (c1, c2) } else { (c2, c1) };
    let edge = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, $2, 'claim', $3, 'claim', 'CORROBORATES', \
                 '{\"source\": \"cross_source_matcher\"}'::jsonb)",
    )
    .bind(edge)
    .bind(a)
    .bind(b)
    .execute(pool)
    .await
    .expect("matcher edge");
    let cand: Uuid = sqlx::query_scalar(
        "INSERT INTO match_candidates (claim_a, claim_b, score, features, status) \
         VALUES ($1, $2, 0.9, '{}'::jsonb, $3) RETURNING id",
    )
    .bind(a)
    .bind(b)
    .bind(status)
    .fetch_one(pool)
    .await
    .expect("candidate");
    (cand, edge)
}

async fn retire_as(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    auth: &epigraph_auth::AuthContext,
    cand: Uuid,
) -> serde_json::Value {
    first_text(
        &epigraph_mcp::tools::matching::retire_match_candidate(
            server,
            viewer,
            epigraph_mcp::types::RetireMatchCandidateParams {
                candidate_id: cand.to_string(),
            },
            Some(auth),
        )
        .await
        .expect("retire_match_candidate"),
    )
}

async fn candidate_state(pool: &PgPool, cand: Uuid, edge: Uuid) -> (String, bool) {
    sqlx::query_as(
        "SELECT mc.status, e.valid_to IS NULL FROM match_candidates mc, edges e \
          WHERE mc.id = $1 AND e.id = $2",
    )
    .bind(cand)
    .bind(edge)
    .fetch_one(pool)
    .await
    .expect("candidate and edge")
}

/// Migration 118 (W11, #518) applied: its stale guard refuses a flip to
/// `stale` on an application-role session. `retire_match_candidate` on the
/// APPLICATION ROLE:
/// * with a maintenance connection, the whole retirement runs there: the
///   candidate is `stale`, the matcher edge retracted, and one applied audit
///   row names the caller;
/// * without one, nothing about the candidate changes; the retirement is a
///   deferred request (its row records the status it was asked against), and
///   the operator's replay carries it out;
/// * a request whose candidate was decided again before the replay is refused
///   by the replay and changes nothing; the refusal is permanent, so the replay
///   closes the request as OBSOLETE on first sight (one `cascade.retired` row
///   naming the re-decided candidate) instead of failing it, and a second
///   replay has nothing left to retry (backlog f58ea02a). Before the fix the
///   replay wrote a `cascade.admin_failed` row whose reason called the request
///   replayable, and retried it up to `DEFAULT_MAX_FAILURES` times.
#[sqlx::test(migrations = "../../migrations")]
async fn retire_tool_under_118_runs_on_the_admin_path_and_defers_without_one(pool: PgPool) {
    let (first_server, agent, group, viewer) = app_role_server(&pool).await;
    let (server, agent2, _, viewer2) = app_role_server(&pool).await;
    let auth = non_admin_owner(agent);
    let auth2 = non_admin_owner(agent2);

    // D9: the request path records the whole retirement as deferred; the
    // replay's admin path carries it out under the requester's name.
    let (applied, applied_edge) = promoted_candidate(&pool, agent, group, "promoted").await;
    fixture::assert_stale_guard_refuses_the_app_role(&pool, applied).await;
    let body = retire_as(&first_server, &viewer, &auth, applied).await;
    assert_eq!(body["cascade"]["status"], "deferred", "{body}");
    assert_eq!(body["retired"], false, "{body}");
    let report = replay_now(&pool, "w12a-retire-first").await;
    assert_eq!((report.applied, report.failed), (1, 0), "{report:?}");
    assert_eq!(
        candidate_state(&pool, applied, applied_edge).await,
        ("stale".to_string(), false)
    );
    let (_, who, details) = applied_row(&pool, "match_retire", applied).await;
    let decided_by: Option<Uuid> =
        sqlx::query_scalar("SELECT decided_by FROM match_candidates WHERE id = $1")
            .bind(applied)
            .fetch_one(&pool)
            .await
            .expect("candidate");
    assert_eq!((who, decided_by), (Some(agent), Some(agent)));
    assert_eq!(
        details["touched"]["previous_status"], "promoted",
        "{details}"
    );

    // No admin connection: deferred, candidate untouched.
    let (deferred, deferred_edge) = promoted_candidate(&pool, agent, group, "promoted").await;
    let body = retire_as(&server, &viewer2, &auth2, deferred).await;
    assert_eq!(body["cascade"]["status"], "deferred", "{body}");
    assert_eq!(body["retired"], false, "{body}");
    assert_eq!(body["candidate"]["status"], "promoted", "{body}");
    assert_eq!(
        candidate_state(&pool, deferred, deferred_edge).await,
        ("promoted".to_string(), true)
    );
    let (et, who, asked): (String, Option<Uuid>, Option<String>) = sqlx::query_as(
        "SELECT event_type::text, agent_id, details#>>'{trigger,candidate_status}' \
           FROM security_events WHERE id = $1",
    )
    .bind(parse_uuid_field(&body["cascade"], "audit_event_id"))
    .fetch_one(&pool)
    .await
    .expect("deferral row");
    assert_eq!(
        (et.as_str(), who, asked.as_deref()),
        ("cascade.deferred", Some(agent2), Some("promoted"))
    );

    // A request made while the candidate was pending; it is promoted before
    // the replay, so carrying the request out would withdraw a promotion the
    // requester never saw.
    let (moved, moved_edge) = promoted_candidate(&pool, agent, group, "pending").await;
    let body = retire_as(&server, &viewer2, &auth2, moved).await;
    assert_eq!(body["cascade"]["status"], "deferred", "{body}");
    sqlx::query("UPDATE match_candidates SET status = 'promoted' WHERE id = $1")
        .bind(moved)
        .execute(&pool)
        .await
        .expect("promoted meanwhile");

    let maintenance = fixture::downgraded_pool(&pool, "epigraph_maintenance").await;
    let url = fixture::database_url_for(&pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("ScopedPool")
            .with_maintenance_pool(maintenance);
    let mut session = scoped
        .maintenance_session(epigraph_db::visibility::SystemReason::BeliefRecomputation)
        .await
        .expect("maintenance session");
    let (conn, admin_viewer) = session.split();
    let report = epigraph_engine::admin_cascade::replay_deferred(
        conn,
        admin_viewer,
        "w10-retire-test",
        50,
        epigraph_engine::admin_cascade::DEFAULT_MAX_FAILURES,
    )
    .await
    .expect("replay");
    assert_eq!(
        (report.applied, report.failed, report.obsolete),
        (1, 0, 1),
        "{report:?}"
    );
    assert_eq!(
        candidate_state(&pool, deferred, deferred_edge).await,
        ("stale".to_string(), false),
        "the deferred request was carried out"
    );
    assert_eq!(
        candidate_state(&pool, moved, moved_edge).await,
        ("promoted".to_string(), true),
        "the request made against another status changed nothing"
    );
    let refused = report
        .items
        .iter()
        .find(|i| i.subject_id == Some(moved))
        .expect("the refused request is reported");
    assert_eq!(
        refused.status.status,
        epigraph_engine::admin_cascade::CascadeState::Obsolete,
        "{refused:?}"
    );
    let reason = refused.status.reason.as_deref().unwrap_or_default();
    assert!(
        reason.contains("decided again") && !reason.contains("replayable"),
        "the caller's copy must say the request is obsolete, not replayable: {refused:?}"
    );

    // The audit trail: no failed row for the refused request, and exactly one
    // closing row, agent-less, naming the candidate, the status the request
    // was made against, and the deferral it closes.
    let rows: Vec<(String, Option<Uuid>, serde_json::Value)> = sqlx::query_as(
        "SELECT event_type::text, agent_id, details FROM security_events \
          WHERE event_type IN ('cascade.admin_failed', 'cascade.retired') \
            AND details->>'cause' = 'match_retire' \
            AND details->'trigger'->>'subject_id' = $1::text",
    )
    .bind(moved)
    .fetch_all(&pool)
    .await
    .expect("the refused request's audit rows");
    assert_eq!(rows.len(), 1, "{rows:?}");
    let (event_type, agent, details) = &rows[0];
    assert_eq!(
        (event_type.as_str(), *agent),
        ("cascade.retired", None),
        "{details}"
    );
    assert_eq!(details["outcome"], "obsolete", "{details}");
    let why = details["reason"].as_str().unwrap_or_default();
    assert!(
        why.contains(&moved.to_string())
            && why.contains("pending")
            && why.contains("decided again"),
        "the closing row must name the re-decided candidate and the status it was asked \
         against: {details}"
    );
    assert_eq!(
        details["replay_of"]["deferred_event_id"],
        refused.deferred_event_id.to_string(),
        "{details}"
    );

    // Closed on first sight: nothing is pending or stuck for the candidate, and
    // a second replay retries nothing.
    let again = epigraph_engine::admin_cascade::replay_deferred(
        conn,
        admin_viewer,
        "w10-retire-test",
        50,
        epigraph_engine::admin_cascade::DEFAULT_MAX_FAILURES,
    )
    .await
    .expect("second replay");
    assert!(
        again.items.iter().all(|i| i.subject_id != Some(moved)) && again.stuck.is_empty(),
        "the obsolete request was replayed again: {again:?}"
    );
    assert_eq!(
        candidate_state(&pool, moved, moved_edge).await,
        ("promoted".to_string(), true)
    );

    // The request path's own maintenance connection meets the same refusal
    // (the candidate decided again between the caller's read and the lock):
    // obsolete at once, never a replayable failed row.
    use epigraph_engine::admin_cascade::{apply_match_retire, CascadeCause, CascadeTrigger};
    let mut direct =
        CascadeTrigger::new(CascadeCause::MatchRetire, Some(agent2), None, moved, None);
    direct.candidate_status = Some("rejected".to_string());
    let (status, outcome, _) =
        apply_match_retire(conn, admin_viewer, admin_viewer, &direct, moved).await;
    assert_eq!(
        status.status,
        epigraph_engine::admin_cascade::CascadeState::Obsolete,
        "{status:?}"
    );
    assert!(outcome.is_none(), "{outcome:?}");
    let pending = epigraph_db::repos::admin_cascade::pending_replays(&mut *conn, 50, 5)
        .await
        .expect("pending");
    assert!(
        pending
            .iter()
            .all(|p| p.details["trigger"]["subject_id"] != moved.to_string()),
        "the request path's refusal left a replayable row: {pending:?}"
    );

    // Any OTHER failure of a retirement stays replayable, and its reason does
    // not claim a committed caller's act: a retirement has none (here the
    // candidate does not exist).
    let ghost = Uuid::new_v4();
    let missing = CascadeTrigger::new(CascadeCause::MatchRetire, Some(agent2), None, ghost, None);
    let (status, _, _) =
        apply_match_retire(conn, admin_viewer, admin_viewer, &missing, ghost).await;
    assert_eq!(
        status.status,
        epigraph_engine::admin_cascade::CascadeState::Failed,
        "{status:?}"
    );
    let reason = status.reason.as_deref().unwrap_or_default();
    assert!(
        !reason.contains("the caller's act committed") && reason.contains("replayable"),
        "a failed retirement's reason must fit a retirement: {reason}"
    );
}

// ===========================================================================
// Migration 120 (D8): the administrative cascade keeps a writer's edge its
// writer's.
// ===========================================================================

/// An edge `writer` writes between two public claims (a session stamped as the
/// writer, privileged harness connection: 120's arm (i) applies to privileged
/// sessions with a principal), plus its edge-factor perspective.
async fn writer_edge(pool: &PgPool, writer: Uuid, source: Uuid, target: Uuid) -> Uuid {
    let v = Viewer::resolve(pool, writer).await.expect("resolve");
    let csv = |ids: &[Uuid]| {
        ids.iter()
            .map(Uuid::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    let mut conn = pool.acquire().await.expect("acquire");
    sqlx::query(
        "SELECT set_config('epigraph.group_ids', $1, false), \
                set_config('epigraph.writable_group_ids', $2, false), \
                set_config('epigraph.principal_id', $3, false)",
    )
    .bind(csv(v.group_bind().expect("scoped")))
    .bind(csv(v.writable_groups()))
    .bind(writer.to_string())
    .execute(&mut *conn)
    .await
    .expect("stamp the writer");
    let e: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'supports') RETURNING id",
    )
    .bind(source)
    .bind(target)
    .fetch_one(&mut *conn)
    .await
    .expect("the writer's edge");
    sqlx::query(
        "SELECT set_config('epigraph.group_ids', '', false), \
                set_config('epigraph.writable_group_ids', '', false), \
                set_config('epigraph.principal_id', '', false)",
    )
    .execute(&mut *conn)
    .await
    .expect("unstamp");
    e
}

/// `(owner, visibility, co_owner, writer_group_id, source, target)` of an edge.
type EdgeState = (Uuid, String, Option<Uuid>, Option<Uuid>, Uuid, Uuid);

async fn edge_state(pool: &PgPool, e: Uuid) -> EdgeState {
    sqlx::query_as(
        "SELECT owner_group_id, visibility::text, co_owner_group_id, writer_group_id, \
                source_id, target_id FROM edges WHERE id = $1",
    )
    .bind(e)
    .fetch_one(pool)
    .await
    .expect("edge state")
}

/// Brief test 9, on the maintenance login (the replay): the dedup, supersede
/// and consolidation cascades each re-point ANOTHER writer's edge onto the
/// canonical / replacement / merged claim, and that edge is still its writer's
/// afterwards (120's arm (u): a re-point keeps a public edge's owner), with its
/// author record. The writer's edge-keyed BBA moves with the dedup and stays
/// the writer's (`writer_owned`).
#[sqlx::test(migrations = "../../migrations")]
async fn the_admin_cascade_keeps_another_writers_edge_its_writers(pool: PgPool) {
    let (server, agent, group, viewer) = app_role_server(&pool).await;
    let (x, x_group) = fixture::seed_agent_with_group(&pool, "writer-x").await;
    let bt = binary_truth(&pool).await;

    // dedup
    let dup = public_claim_of(&pool, agent, group, "my duplicate").await;
    let canonical = seed_claim(&pool, "a world canonical", 0.5).await;
    let xc1 = public_claim_of(&pool, x, x_group, "X cites my duplicate").await;
    let dedup_edge = writer_edge(&pool, x, xc1, dup).await;
    let x_bba = {
        let p = pool.clone();
        fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
            let v = Viewer::resolve(&p, x).await.expect("resolve");
            let csv = |ids: &[Uuid]| {
                ids.iter()
                    .map(Uuid::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            };
            sqlx::query(
                "SELECT set_config('epigraph.group_ids', $1, false), \
                        set_config('epigraph.writable_group_ids', $2, false), \
                        set_config('epigraph.principal_id', $3, false)",
            )
            .bind(csv(v.group_bind().expect("scoped")))
            .bind(csv(v.writable_groups()))
            .bind(x.to_string())
            .execute(&mut *conn)
            .await
            .expect("stamp X");
            let id = epigraph_db::MassFunctionRepository::store_in_slot(
                &mut *conn,
                dup,
                bt,
                Some(x),
                epigraph_db::BbaSlot::Edge(dedup_edge),
                &serde_json::json!({"0": 0.6, "0,1": 0.4}),
                None,
                Some("test"),
                None,
                None,
                "unknown",
                None,
            )
            .await
            .expect("X's edge-keyed BBA");
            (conn, id)
        })
        .await
    };
    assert_eq!(
        tenancy(&pool, "mass_functions", x_bba).await,
        (x_group, "public".to_string(), true),
        "fixture shape: X's writer-owned BBA"
    );
    // supersede
    let old = public_claim_of(&pool, agent, group, "my claim, to be corrected").await;
    let xc2 = public_claim_of(&pool, x, x_group, "X cites my claim").await;
    let supersede_edge = writer_edge(&pool, x, xc2, old).await;
    // consolidate
    let s1 = public_claim_of(&pool, agent, group, "my source one").await;
    let s2 = public_claim_of(&pool, agent, group, "my source two").await;
    let xc3 = public_claim_of(&pool, x, x_group, "X cites my source").await;
    let consolidate_edge = writer_edge(&pool, x, xc3, s1).await;
    for e in [dedup_edge, supersede_edge, consolidate_edge] {
        let s = edge_state(&pool, e).await;
        assert_eq!(
            (s.0, s.3),
            (x_group, Some(x_group)),
            "fixture shape: X's edge"
        );
    }

    epigraph_mcp::tools::supersede::mark_duplicate(
        &server,
        &viewer,
        epigraph_mcp::types::MarkDuplicateParams {
            claim_id: dup.to_string(),
            canonical_id: canonical.to_string(),
            reason: None,
        },
        Some(&dedup_owner(agent)),
    )
    .await
    .expect("dedup");
    let r = epigraph_mcp::tools::supersede::supersede_claim(
        &server,
        &viewer,
        epigraph_mcp::types::SupersedeClaimParams {
            claim_id: old.to_string(),
            content: "my claim, corrected".to_string(),
            truth_value: 0.6,
            reason: "a correction".to_string(),
            cause: None,
        },
        Some(&non_admin_owner(agent)),
    )
    .await
    .expect("supersede");
    let new_id = parse_uuid_field(&first_text(&r), "new_claim_id");
    let r = epigraph_mcp::tools::consolidate::consolidate_claims(
        &server,
        &viewer,
        consolidate_params(&[s1, s2], "my merged claim"),
        Some(&non_admin_owner(agent)),
    )
    .await
    .expect("consolidate");
    let merged = parse_uuid_field(&first_text(&r), "merged_claim_id");

    let report = replay_now(&pool, "w12b-test9").await;
    assert_eq!((report.applied, report.failed), (3, 0), "{report:?}");

    for (e, moved_to, why) in [
        (dedup_edge, canonical, "dedup"),
        (supersede_edge, new_id, "supersede"),
        (consolidate_edge, merged, "consolidate"),
    ] {
        let s = edge_state(&pool, e).await;
        assert_eq!(s.5, moved_to, "{why}: the cascade re-pointed X's edge");
        assert_eq!(
            (s.0, s.1.as_str(), s.2, s.3),
            (x_group, "public", None, Some(x_group)),
            "{why}: X's edge is still X's after the administrative re-point"
        );
    }
    let (bba_claim, bba_owner, bba_writer_owned): (Uuid, Uuid, bool) = sqlx::query_as(
        "SELECT claim_id, owner_group_id, writer_owned FROM mass_functions WHERE id = $1",
    )
    .bind(x_bba)
    .fetch_one(&pool)
    .await
    .expect("X's BBA moved, not removed");
    assert_eq!(
        (bba_claim, bba_owner, bba_writer_owned),
        (canonical, x_group, true),
        "X's edge-keyed BBA moved to the canonical and is still X's"
    );
}

// ===========================================================================
// What the triggering agent can read of an applied cascade (backlog 2587cb67).
// The applied row names the triggering agent, so its `touched` carries COUNTS,
// never the ids of the edges the cascade moved (most of them other writers').
// The ids are kept on an agent-less companion row (`cascade.admin_applied_ids`)
// that privileged and admin sessions read. Since migration 169 (backlog
// 9d6f21c5 part 2) `security_events_read` no longer shows the triggering agent
// the applied row itself either.
// ===========================================================================

/// Every `cascade.*` row `principal` can read, as the application role stamped
/// with that principal and nothing else (no bypass, no admin): `(event_type,
/// details)`.
async fn cascade_rows_readable_by(
    pool: &PgPool,
    principal: Uuid,
) -> Vec<(String, serde_json::Value)> {
    let app = fixture::downgraded_pool(pool, "epigraph_app").await;
    let mut conn = app.acquire().await.expect("acquire");
    sqlx::query("SELECT set_config('epigraph.principal_id', $1, false)")
        .bind(principal.to_string())
        .execute(&mut *conn)
        .await
        .expect("stamp the principal");
    sqlx::query_as(
        "SELECT event_type::text, details FROM security_events \
          WHERE event_type LIKE 'cascade.%' ORDER BY created_at, id",
    )
    .fetch_all(&mut *conn)
    .await
    .expect("read as the principal")
}

/// The agent-less companion row keeping the ids of applied row `applied`, read
/// on the superuser pool: `(agent_id, details)`.
async fn applied_ids_row(pool: &PgPool, applied: Uuid) -> (Option<Uuid>, serde_json::Value) {
    sqlx::query_as(
        "SELECT agent_id, details FROM security_events \
          WHERE event_type = 'cascade.admin_applied_ids' \
            AND details->>'applied_event_id' = $1::text",
    )
    .bind(applied)
    .fetch_one(pool)
    .await
    .expect("exactly one companion row for the applied row")
}

/// The triggering agent reads its deferral for `cause` (so the check below is
/// not vacuous) and no applied or belief row (migration 169), and no cascade row it can
/// read names any of `edges`; it cannot read the companion row. The applied
/// row's counts are checked by each caller on the superuser pool.
fn assert_trigger_reads_no_edge_ids(
    rows: &[(String, serde_json::Value)],
    cause: &str,
    edges: &[(Uuid, &str)],
) {
    assert!(
        rows.iter()
            .any(|(t, d)| t == "cascade.deferred" && d["cause"] == cause),
        "calibration: the triggering agent reads its own deferral: {rows:?}"
    );
    assert!(
        rows.iter()
            .all(|(t, _)| t != "cascade.admin_applied" && t != "cascade.belief_rederived"),
        "the triggering agent reads no applied or belief row (migration 169): {rows:?}"
    );
    for (id, what) in edges {
        for (t, d) in rows {
            assert!(
                !mentions(d, *id),
                "a `{t}` row the triggering agent can read names {what} ({id}): {d}"
            );
        }
    }
    assert!(
        rows.iter().all(|(t, _)| t != "cascade.admin_applied_ids"),
        "the triggering agent cannot read the companion row: {rows:?}"
    );
}

/// The applied row (`applied`, `who`) and the belief rows following it, read
/// on the superuser pool, all name `agent`: so the trigger reading none of
/// them (above) is the read policy's doing, not a row that stopped naming it.
/// `belief_rows` is how many belief rows the path writes (measured: one for
/// dedup and supersede, none for consolidate, whose belief exclusion above is
/// therefore forward-looking only).
async fn assert_cascade_rows_name(
    pool: &PgPool,
    applied: Uuid,
    who: Option<Uuid>,
    agent: Uuid,
    belief_rows: usize,
) {
    assert_eq!(
        who,
        Some(agent),
        "the applied row names the triggering agent"
    );
    let belief: Vec<Option<Uuid>> = sqlx::query_scalar(
        "SELECT agent_id FROM security_events \
          WHERE event_type = 'cascade.belief_rederived' \
            AND details->>'applied_event_id' = $1::text",
    )
    .bind(applied)
    .fetch_all(pool)
    .await
    .expect("the belief rows of the applied row");
    assert_eq!(
        belief,
        vec![Some(agent); belief_rows],
        "the belief rows following the applied row name the triggering agent"
    );
}

/// The applied row's `touched` carries counts only (read on the superuser
/// pool): the row names the triggering agent, whatever reads it.
fn assert_touched_counts_only(details: &serde_json::Value) {
    let touched = &details["touched"];
    assert!(
        touched
            .as_object()
            .is_some_and(|o| !o.is_empty() && o.values().all(|v| !v.is_array())),
        "the applied row's `touched` carries counts only: {touched}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_dedup_applied_row_names_no_edge_ids_to_its_trigger(pool: PgPool) {
    let (server, agent, group, viewer) = app_role_server(&pool).await;
    let f = dedup_fixture(&pool, agent, group).await;
    let r = epigraph_mcp::tools::supersede::mark_duplicate(
        &server,
        &viewer,
        epigraph_mcp::types::MarkDuplicateParams {
            claim_id: f.dup.to_string(),
            canonical_id: f.canonical.to_string(),
            reason: None,
        },
        Some(&dedup_owner(agent)),
    )
    .await
    .expect("the dedup lands on the app role");
    let body = first_text(&r);
    assert_eq!(body["cascade"]["status"], "deferred", "{body}");
    let report = replay_now(&pool, "applied-ids-dedup").await;
    assert_eq!((report.applied, report.failed), (1, 0), "{report:?}");

    let rows = cascade_rows_readable_by(&pool, agent).await;
    assert_trigger_reads_no_edge_ids(
        &rows,
        "dedup",
        &[
            (f.other_writers_edge, "another writer's re-pointed edge"),
            (f.dup_edge, "the retracted collision edge"),
        ],
    );

    let (applied_id, who, details) = applied_row(&pool, "dedup", f.dup).await;
    assert_cascade_rows_name(&pool, applied_id, who, agent, 1).await;
    assert_touched_counts_only(&details);
    assert_eq!(details["touched"]["edges_retargeted"], 1, "{details}");
    assert_eq!(details["touched"]["edges_retracted"], 1, "{details}");
    let (who, ids) = applied_ids_row(&pool, applied_id).await;
    assert_eq!(who, None, "the companion row is agent-less");
    assert_eq!(ids["cause"], "dedup", "{ids}");
    assert_eq!(ids["subject_id"], serde_json::json!(f.dup), "{ids}");
    assert_eq!(
        ids["touched"]["edges_retracted"],
        serde_json::json!([f.dup_edge]),
        "{ids}"
    );
    assert_eq!(
        ids["touched"]["edges_retargeted"],
        serde_json::json!([f.other_writers_edge]),
        "{ids}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_supersede_applied_row_names_no_edge_ids_to_its_trigger(pool: PgPool) {
    let (server, agent, group, viewer) = app_role_server(&pool).await;
    let f = supersede_fixture(&pool, agent, group).await;
    let r = epigraph_mcp::tools::supersede::supersede_claim(
        &server,
        &viewer,
        epigraph_mcp::types::SupersedeClaimParams {
            claim_id: f.old.to_string(),
            content: "my claim, corrected".to_string(),
            truth_value: 0.6,
            reason: "a correction".to_string(),
            cause: None,
        },
        Some(&non_admin_owner(agent)),
    )
    .await
    .expect("the owner's supersede lands on the app role");
    let body = first_text(&r);
    assert_eq!(body["cascade"]["status"], "deferred", "{body}");
    let report = replay_now(&pool, "applied-ids-supersede").await;
    assert_eq!((report.applied, report.failed), (1, 0), "{report:?}");

    let rows = cascade_rows_readable_by(&pool, agent).await;
    assert_trigger_reads_no_edge_ids(
        &rows,
        "supersede",
        &[
            (f.incoming, "another writer's re-pointed edge"),
            (f.outgoing, "the re-sourced edge"),
        ],
    );

    let (applied_id, who, details) = applied_row(&pool, "supersede", f.old).await;
    assert_cascade_rows_name(&pool, applied_id, who, agent, 1).await;
    assert_touched_counts_only(&details);
    assert_eq!(details["touched"]["edges_retargeted"], 1, "{details}");
    let (who, ids) = applied_ids_row(&pool, applied_id).await;
    assert_eq!(who, None, "the companion row is agent-less");
    assert_eq!(
        ids["touched"]["edges_retargeted"],
        serde_json::json!([f.incoming]),
        "{ids}"
    );
    assert!(mentions(&ids["touched"], f.outgoing), "{ids}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_consolidate_applied_row_names_no_edge_ids_to_its_trigger(pool: PgPool) {
    let (server, agent, group, viewer) = app_role_server(&pool).await;
    let s1 = public_claim_of(&pool, agent, group, "my source one").await;
    let s2 = public_claim_of(&pool, agent, group, "my source two").await;
    let (x, x_group) = fixture::seed_agent_with_group(&pool, "writer-x").await;
    let xc = public_claim_of(&pool, x, x_group, "X's claim").await;
    let into_s1 = edge_between(&pool, xc, s1).await;
    let out_of_s2 = edge_between(&pool, s2, xc).await;
    let r = epigraph_mcp::tools::consolidate::consolidate_claims(
        &server,
        &viewer,
        consolidate_params(&[s1, s2], "my merged claim"),
        Some(&non_admin_owner(agent)),
    )
    .await
    .expect("the owner's consolidation lands on the app role");
    let body = first_text(&r);
    assert_eq!(body["cascade"]["status"], "deferred", "{body}");
    let report = replay_now(&pool, "applied-ids-consolidate").await;
    assert_eq!((report.applied, report.failed), (1, 0), "{report:?}");
    let merged = parse_uuid_field(&body, "merged_claim_id");

    let rows = cascade_rows_readable_by(&pool, agent).await;
    assert_trigger_reads_no_edge_ids(
        &rows,
        "consolidate",
        &[
            (into_s1, "another writer's edge into a source"),
            (out_of_s2, "an edge out of a source"),
        ],
    );

    let (applied_id, who, details) = applied_row(&pool, "consolidate", merged).await;
    assert_cascade_rows_name(&pool, applied_id, who, agent, 0).await;
    assert_touched_counts_only(&details);
    assert_eq!(details["touched"]["edges_migrated"], 2, "{details}");
    let (who, ids) = applied_ids_row(&pool, applied_id).await;
    assert_eq!(who, None, "the companion row is agent-less");
    assert!(
        mentions(&ids["touched"]["edges_migrated"], into_s1)
            && mentions(&ids["touched"]["edges_migrated"], out_of_s2),
        "{ids}"
    );
}
