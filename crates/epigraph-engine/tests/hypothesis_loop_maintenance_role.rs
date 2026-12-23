//! The hypothesis and experiment loop (`epigraph_engine::hypothesis_loop`,
//! backlog 2e64b8a2) end to end, as an operator command runs it: a bypass
//! viewer on a connection logged in as `epigraph_maintenance`.
//!
//! The routes run the same functions under a scoped viewer on the application
//! role (`epigraph-api/tests/experiment_loop_app_role.rs`,
//! `hypothesis_promote_standing_app_role.rs`). What only a command exercises is
//! the maintenance role's own grants on every table the loop writes, and the
//! promotion standing of a viewer with no writable set of its own: a superuser
//! test connection would answer both questions wrongly.

mod viewer_fixture;

use epigraph_db::ClaimRepository;
use epigraph_engine::hypothesis_loop::{self as hloop, LoopError};
use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture as fixture;

async fn ensure_frame(pool: &PgPool, name: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['true','false']::text[]) \
         ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name RETURNING id",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("seed {name} frame: {e}"))
}

async fn bbas_on(pool: &PgPool, claim: Uuid, frame: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM mass_functions WHERE claim_id = $1 AND frame_id = $2")
        .bind(claim)
        .bind(frame)
        .fetch_one(pool)
        .await
        .expect("count BBAs")
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_loop_runs_on_the_maintenance_role_from_create_to_promote(pool: PgPool) {
    let assessment = ensure_frame(&pool, "hypothesis_assessment").await;
    let validity = ensure_frame(&pool, "research_validity").await;
    let (agent, _group) = fixture::seed_agent_with_group(&pool, "2e64b8a2-loop").await;
    let (_scoped, viewer) = fixture::bypass(&pool).await;
    let maint = fixture::downgraded_pool(&pool, "epigraph_maintenance").await;
    let role: (String, bool) = sqlx::query_as(
        "SELECT current_user::text, rolsuper FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(&maint)
    .await
    .expect("read the role");
    assert_eq!(
        role,
        ("epigraph_maintenance".to_string(), false),
        "CALIBRATION: the loop must run as the maintenance role"
    );

    let mut tx = maint.begin().await.expect("begin");
    let decl = ClaimRepository::default_decl_for_author(&mut tx, agent)
        .await
        .expect("the author's declaration");
    let vector = epigraph_db::pgvector_literal(&vec![0.01_f32; 1536]);
    let created = hloop::create_hypothesis(
        &mut tx,
        &viewer,
        &hloop::NewHypothesis {
            statement: "2e64b8a2 the loop runs on the maintenance role",
            research_question: Some("does it"),
            search_radius: 0.3,
            agent_id: agent,
            decl,
            vector: &vector,
            store_vector: true,
            key: None,
        },
    )
    .await
    .expect("create");
    tx.commit().await.expect("commit create");
    let id = created.id;
    assert_eq!(created.frame_id, assessment);
    assert_eq!(bbas_on(&pool, id, assessment).await, 1, "the prior");

    // Not ready yet, and the gate says so rather than writing.
    let mut conn = maint.acquire().await.expect("acquire");
    let status = hloop::hypothesis_status(&mut conn, &viewer, id)
        .await
        .expect("status");
    assert_eq!(status.status.as_deref(), Some("active"));
    let refused = hloop::promote(&mut conn, &viewer, &status).await;
    assert!(
        matches!(refused, Err(LoopError::NotReady(_))),
        "an untested hypothesis is not promotable; got {refused:?}"
    );

    let mut tx = maint.begin().await.expect("begin");
    let experiment =
        hloop::create_experiment(&mut tx, None, id, agent, None, Some("measure it twice"))
            .await
            .expect("create experiment");
    let first = [serde_json::json!(
        {"value": 5.0, "random_error": 0.01, "systematic_error": 0.0}
    )];
    let result = hloop::submit_results(&mut tx, None, experiment, "instrument", &first)
        .await
        .expect("submit");
    let held = hloop::add_measurements(&mut tx, result, &first)
        .await
        .expect("add");
    assert_eq!(held, 2, "the appended measurement counts");
    // A second result: one analysis, discounted as evidence of unknown type,
    // does not reach the promotion gate by itself.
    let second = hloop::submit_results(&mut tx, None, experiment, "instrument", &first)
        .await
        .expect("submit the second result");
    let limits = [serde_json::json!({"type": "small_sample_size"})];
    let request = hloop::AnalysisRequest {
        hypothesis_id: id,
        experiment_id: experiment,
        result_id: second,
        author: agent,
        direction: epigraph_engine::EvidenceDirection::Supports,
        scope_limitations: &limits,
        expected_value: None,
    };
    hloop::analyze(&mut tx, &viewer, None, &request)
        .await
        .expect("analyze the second result");
    let (analysis, _) = hloop::analyze(
        &mut tx,
        &viewer,
        None,
        &hloop::AnalysisRequest {
            result_id: result,
            ..request
        },
    )
    .await
    .expect("analyze");
    tx.commit().await.expect("commit experiment");

    let edges: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT source_type, relationship, target_type FROM edges \
          WHERE source_id = $1 OR target_id = $1 OR source_id = $2 OR target_id = $2 \
             OR (source_type = 'evidence' AND target_id = $3) \
          ORDER BY 1, 2, 3",
    )
    .bind(analysis)
    .bind(result)
    .bind(id)
    .fetch_all(&pool)
    .await
    .expect("read edges");
    let edges: Vec<(&str, &str, &str)> = edges
        .iter()
        .map(|(s, r, t)| (s.as_str(), r.as_str(), t.as_str()))
        .collect();
    let direction = edges
        .iter()
        .find(|(s, _, t)| *s == "evidence" && *t == "claim")
        .map(|(_, r, _)| r.to_lowercase());
    assert_eq!(direction.as_deref(), Some("supports"), "edges: {edges:?}");
    for wanted in [
        ("analysis", "analyzes", "experiment_result"),
        ("analysis", "concludes", "claim"),
        ("evidence", "interpreted_by", "analysis"),
        ("experiment_result", "result_of", "experiment"),
    ] {
        assert!(edges.contains(&wanted), "missing {wanted:?} in {edges:?}");
    }

    let status = hloop::hypothesis_status(&mut conn, &viewer, id)
        .await
        .expect("status");
    assert!(
        status.promotion.ready,
        "CALIBRATION: promotable after the analysis; failures {:?}",
        status.promotion.failures
    );
    let mut tx = maint.begin().await.expect("begin");
    let frame = hloop::promote(&mut tx, &viewer, &status)
        .await
        .expect("promote");
    tx.commit().await.expect("commit promote");
    assert_eq!(frame, validity);
    assert_eq!(
        (
            bbas_on(&pool, id, assessment).await,
            bbas_on(&pool, id, validity).await
        ),
        (0, 3),
        "the promotion moves the prior and both error-derived BBAs"
    );

    // The status read before the promotion no longer authorizes one.
    let mut tx = maint.begin().await.expect("begin");
    let again = hloop::promote(&mut tx, &viewer, &status).await;
    assert!(
        matches!(again, Err(LoopError::AlreadyPromoted { .. })),
        "a hypothesis is promoted once; got {again:?}"
    );
}
