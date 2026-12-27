//! A hypothesis's belief is ONE fold (backlog 4146768d): two
//! analyses and one SUPPORTS edge on a hypothesis all contribute to one fold
//! that `get_belief`, `GET /hypothesis/:id/status` and the promotion read
//! identically, before and after the promotion.
//!
//! # What was wrong, measured at origin/main before this file
//!
//! * `analyze` stored its error-derived BBA under the agent's unslotted key
//!   (267's NULLS NOT DISTINCT unique key), so the second analysis by the
//!   same agent REPLACED the first: one row, not two.
//! * The edge wire stored an edge into a hypothesis on `binary_truth`, which
//!   then owned the claim's cache (the owner rule's rule 1) while the status
//!   read `hypothesis_assessment`.
//! * The status read `mass_rows.last()`, the latest row alone, and the
//!   promotion moved only that row, leaving the rest on a frame no reader of
//!   a promoted hypothesis reads.
//!
//! # Harness
//!
//! As `promoted_hypothesis_bba_folded_once.rs`: the app runs on the per-test
//! database through `ScopedPool::connect` (row security bypassed); the
//! definer's refusals on the application role are pinned in
//! `epigraph-db/tests/hypothesis_bba_promote_definer_422.rs`.

#![cfg(feature = "db")]

mod common;
mod viewer_fixture;

use axum::extract::State;
use axum::Extension;
use axum::Json;
use epigraph_api::middleware::bearer::{AuthContext, ViewerExtractor};
use epigraph_api::middleware::ClientType;
use epigraph_api::routes::edges::{create_edge, CreateEdgeRequest};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::net::SocketAddr;
use tokio::sync::oneshot;
use uuid::Uuid;

const EPS: f64 = 1e-9;

async fn spawn_app(conn_opts: &PgConnectOptions) -> (SocketAddr, oneshot::Sender<()>, AppState) {
    let base = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let db = conn_opts.get_database().expect("test database name");
    let prefix = base
        .split_once('?')
        .map_or(base.as_str(), |(a, _)| a)
        .trim_end_matches('/')
        .rsplit_once('/')
        .expect("DATABASE_URL must carry a database path")
        .0
        .to_string();
    let scoped = epigraph_db::ScopedPool::connect(
        &format!("{prefix}/{db}"),
        epigraph_db::SessionGucMode::Session,
    )
    .await
    .expect("ScopedPool::connect");
    let state = AppState::with_scoped_pool(scoped, ApiConfig::default()).with_dev_jwt_fallback();
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    let app = epigraph_api::routes::create_router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });
    (addr, tx, state)
}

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

/// `(id, slot_kind)` of every BBA of `claim` on `frame`, oldest first.
async fn rows(pool: &PgPool, claim: Uuid, frame: Uuid) -> Vec<(Uuid, Option<String>)> {
    sqlx::query_as(
        "SELECT id, slot_kind FROM mass_functions WHERE claim_id = $1 AND frame_id = $2 \
         ORDER BY created_at ASC, id ASC",
    )
    .bind(claim)
    .bind(frame)
    .fetch_all(pool)
    .await
    .expect("read BBA rows")
}

/// A completed experiment with a result, analysed through the real route.
async fn analyze_new_result(pool: &PgPool, addr: SocketAddr, agent: Uuid, claim: Uuid) {
    let (experiment, result) = seed_result(pool, agent, claim).await;
    analyze(pool, addr, agent, experiment, result).await;
}

/// An experiment on `claim` with one result, not yet analysed.
async fn seed_result(pool: &PgPool, agent: Uuid, claim: Uuid) -> (Uuid, Uuid) {
    let experiment: Uuid = sqlx::query_scalar(
        "INSERT INTO experiments (hypothesis_id, created_by, status) \
         VALUES ($1, $2, 'collecting') RETURNING id",
    )
    .bind(claim)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("seed experiment");
    let result: Uuid = sqlx::query_scalar(
        "INSERT INTO experiment_results (experiment_id, data_source, raw_measurements, measurement_count) \
         VALUES ($1, 'instrument', $2, 2) RETURNING id",
    )
    .bind(experiment)
    .bind(serde_json::json!([
        {"value": 1.2, "random_error": 0.05, "systematic_error": 0.02},
        {"value": 1.1, "random_error": 0.05, "systematic_error": 0.02}
    ]))
    .fetch_one(pool)
    .await
    .expect("seed result");
    (experiment, result)
}

/// Analyse `result` of `experiment` through the real route (a supporting
/// analysis), then mark the experiment complete.
async fn analyze(pool: &PgPool, addr: SocketAddr, agent: Uuid, experiment: Uuid, result: Uuid) {
    let token = common::mint_token_with_agent(&["claims:read", "claims:write"], agent);
    let resp = reqwest::Client::new()
        .post(format!(
            "http://{addr}/api/v1/experiments/{experiment}/results/{result}/analyze"
        ))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "agent_id": agent,
            "direction": "supports",
            "scope_limitations": [{"type": "small_sample_size"}],
            "expected_value": 0.0,
        }))
        .send()
        .await
        .expect("analyze request");
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.expect("json body");
    assert!(status.is_success(), "analyze: {status} {body}");
    sqlx::query("UPDATE experiments SET status = 'complete' WHERE id = $1")
        .bind(experiment)
        .execute(pool)
        .await
        .expect("complete the experiment");
}

fn auth(agent: Uuid) -> Option<Extension<AuthContext>> {
    Some(Extension(AuthContext {
        client_id: agent,
        agent_id: Some(agent),
        owner_id: Some(agent),
        client_type: ClientType::Service,
        scopes: vec!["edges:write".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }))
}

async fn get_status(addr: SocketAddr, agent: Uuid, claim: Uuid) -> serde_json::Value {
    let token = common::mint_token_with_agent(&["claims:read"], agent);
    let resp = reqwest::Client::new()
        .get(format!("http://{addr}/api/v1/hypothesis/{claim}/status"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("status request");
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.expect("json body");
    assert!(status.is_success(), "status: {status} {body}");
    body
}

/// What `get_belief` serves (the unframed read: the claim's cache), and the
/// frame the cache records.
async fn served(pool: &PgPool, viewer: &Viewer, claim: Uuid) -> (f64, Option<Uuid>) {
    let mut conn = pool.acquire().await.unwrap();
    let interval = epigraph_engine::belief_query::get_belief_conn(&mut conn, viewer, claim, None)
        .await
        .expect("get_belief");
    assert_eq!(interval.source, "cached", "get_belief serves the cache");
    let frame: Option<Uuid> =
        sqlx::query_scalar("SELECT belief_frame_id FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(pool)
            .await
            .unwrap();
    (interval.belief, frame)
}

async fn fold(
    pool: &PgPool,
    viewer: &Viewer,
    claim: Uuid,
    frame: Uuid,
) -> epigraph_engine::edge_factor::CombinedBeliefPreview {
    let mut conn = pool.acquire().await.unwrap();
    epigraph_engine::edge_factor::preview_claim_belief_on_frame(&mut conn, viewer, claim, frame)
        .await
        .expect("fold")
        .expect("the frame holds input")
}

#[sqlx::test(migrations = "../../migrations")]
async fn two_analyses_and_a_supports_edge_are_one_fold_read_alike_by_every_reader(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let pool = pool_opts
        .connect_with(conn_opts.clone())
        .await
        .expect("seeding pool");
    let hyp = ensure_frame(&pool, "hypothesis_assessment").await;
    let rv = ensure_frame(&pool, "research_validity").await;
    let binary = ensure_frame(&pool, "binary_truth").await;
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "4146768d-analyst").await;
    let claim =
        viewer_fixture::seed_group_claim(&pool, agent, group, "4146768d one-fold hypothesis").await;
    sqlx::query(
        "UPDATE claims SET properties = properties || '{\"hypothesis_status\": \"active\"}' \
         WHERE id = $1",
    )
    .bind(claim)
    .execute(&pool)
    .await
    .expect("make it a hypothesis");
    sqlx::query(
        "INSERT INTO claim_frames (claim_id, frame_id, hypothesis_index) VALUES ($1, $2, 0)",
    )
    .bind(claim)
    .bind(hyp)
    .execute(&pool)
    .await
    .expect("bind it to hypothesis_assessment");
    let source =
        viewer_fixture::seed_group_claim(&pool, agent, group, "4146768d supporting claim").await;
    sqlx::query(
        "UPDATE claims SET belief = 0.8, plausibility = 0.9, pignistic_prob = 0.85 WHERE id = $1",
    )
    .bind(source)
    .execute(&pool)
    .await
    .expect("give the source an interval");

    let (addr, _shutdown, state) = spawn_app(&conn_opts).await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");

    // Two analyses by the SAME agent, then one SUPPORTS edge.
    analyze_new_result(&pool, addr, agent, claim).await;
    analyze_new_result(&pool, addr, agent, claim).await;
    let edge_viewer = Viewer::resolve(&pool, agent).await.expect("viewer");
    let (code, Json(body)) = create_edge(
        ViewerExtractor(edge_viewer),
        State(state.clone()),
        auth(agent),
        Json(CreateEdgeRequest {
            source_id: source,
            target_id: claim,
            source_type: "claim".to_string(),
            target_type: "claim".to_string(),
            relationship: "SUPPORTS".to_string(),
            properties: None,
            labels: None,
            valid_from: None,
            valid_to: None,
            if_not_exists: false,
        }),
    )
    .await
    .expect("create_edge");
    assert_eq!(code, axum::http::StatusCode::CREATED);
    let edge = body.edge.id;

    // All three inputs are rows on the status frame; none on binary_truth.
    let on_hyp = rows(&pool, claim, hyp).await;
    let kinds: Vec<Option<&str>> = on_hyp.iter().map(|(_, k)| k.as_deref()).collect();
    assert_eq!(
        kinds.iter().filter(|k| **k == Some("analysis")).count(),
        2,
        "each analysis is its own row: {on_hyp:?}"
    );
    assert_eq!(
        kinds.iter().filter(|k| **k == Some("edge")).count(),
        1,
        "the edge's BBA is on the hypothesis's frame: {on_hyp:?}"
    );
    assert!(
        rows(&pool, claim, binary).await.is_empty(),
        "nothing of the hypothesis lands on binary_truth"
    );
    let edge_row: Uuid = sqlx::query_scalar(
        "SELECT id FROM mass_functions WHERE claim_id = $1 AND slot_kind = 'edge' AND slot_id = $2",
    )
    .bind(claim)
    .bind(edge)
    .fetch_one(&pool)
    .await
    .expect("the edge's row");

    // Every input contributes: dropping any one changes the fold.
    let all = fold(&pool, &viewer, claim, hyp).await;
    for (id, kind) in &on_hyp {
        let mut conn = pool.acquire().await.unwrap();
        let without = epigraph_engine::edge_factor::preview_claim_belief_on_frame_adjusted(
            &mut conn,
            &viewer,
            claim,
            hyp,
            |rows| rows.into_iter().filter(|r| r.id != *id).collect(),
        )
        .await
        .expect("counterfactual fold")
        .map_or(0.0, |p| p.belief);
        assert!(
            (all.belief - without).abs() > EPS,
            "the {kind:?} row {id} contributes to the fold ({} with it, {without} without)",
            all.belief
        );
    }
    assert!(on_hyp.iter().any(|(id, _)| *id == edge_row));

    // get_belief, status and the promotion gate read that one fold.
    let (cached, cache_frame) = served(&pool, &viewer, claim).await;
    assert_eq!(cache_frame, Some(hyp), "the status frame owns the cache");
    assert!(
        (cached - all.belief).abs() < EPS,
        "get_belief {cached} is the fold {}",
        all.belief
    );
    let st = get_status(addr, agent, claim).await;
    let supported = st["belief"]["supported"].as_f64().unwrap();
    let unsupported = st["belief"]["unsupported"].as_f64().unwrap();
    assert!(
        (supported - all.belief).abs() < EPS,
        "status {supported} is the fold {}",
        all.belief
    );
    assert!(
        (unsupported - all.disbelief).abs() < EPS,
        "status unsupported {unsupported} is the fold's {}",
        all.disbelief
    );
    assert_eq!(
        st["promotion"]["ready"], true,
        "the gate reads the fold: {st}"
    );

    // The promotion moves all three rows and the readers follow them.
    let token = common::mint_token_with_agent(&["claims:read", "claims:write"], agent);
    let resp = reqwest::Client::new()
        .post(format!("http://{addr}/api/v1/hypothesis/{claim}/promote"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("promote request");
    let code = resp.status();
    let text = resp.text().await.unwrap_or_default();
    assert!(code.is_success(), "promote: {code} {text}");
    assert!(
        rows(&pool, claim, hyp).await.is_empty(),
        "nothing is left on hypothesis_assessment"
    );
    let moved: Vec<Uuid> = rows(&pool, claim, rv)
        .await
        .into_iter()
        .map(|r| r.0)
        .collect();
    let mut expected: Vec<Uuid> = on_hyp.iter().map(|r| r.0).collect();
    let mut got = moved.clone();
    expected.sort();
    got.sort();
    assert_eq!(got, expected, "the same rows, moved in place");
    let after = fold(&pool, &viewer, claim, rv).await;
    assert!(
        (after.belief - all.belief).abs() < EPS,
        "the moved fold {} is the fold the gate read {}",
        after.belief,
        all.belief
    );
    let (cached, cache_frame) = served(&pool, &viewer, claim).await;
    assert_eq!(
        cache_frame,
        Some(rv),
        "research_validity owns the cache after promotion"
    );
    assert!(
        (cached - after.belief).abs() < EPS,
        "get_belief {cached} after promotion"
    );
    let st = get_status(addr, agent, claim).await;
    assert_eq!(st["status"], "promoted");
    let supported = st["belief"]["supported"].as_f64().unwrap();
    assert!(
        (supported - after.belief).abs() < EPS,
        "status {supported} after promotion is the fold {}",
        after.belief
    );
}

/// Analysing ONE result twice keeps ONE analysis row on the hypothesis, and
/// the fold, the cache and the status read the same before and after the
/// repeat. Keyed on the fresh `analyses` row (review of backlog 4146768d), a
/// repeat added a second identical row that Dempster's rule counted as
/// independent evidence, so one result could clear the promotion gate.
#[sqlx::test(migrations = "../../migrations")]
async fn re_analysing_one_result_replaces_its_row_instead_of_counting_it_twice(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let pool = pool_opts
        .connect_with(conn_opts.clone())
        .await
        .expect("seeding pool");
    let hyp = ensure_frame(&pool, "hypothesis_assessment").await;
    let _rv = ensure_frame(&pool, "research_validity").await;
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "4146768d-reanalyst").await;
    let claim =
        viewer_fixture::seed_group_claim(&pool, agent, group, "4146768d re-analysed hypothesis")
            .await;
    sqlx::query(
        "UPDATE claims SET properties = properties || '{\"hypothesis_status\": \"active\"}' \
         WHERE id = $1",
    )
    .bind(claim)
    .execute(&pool)
    .await
    .expect("make it a hypothesis");
    sqlx::query(
        "INSERT INTO claim_frames (claim_id, frame_id, hypothesis_index) VALUES ($1, $2, 0)",
    )
    .bind(claim)
    .bind(hyp)
    .execute(&pool)
    .await
    .expect("bind it to hypothesis_assessment");

    let (addr, _shutdown, _state) = spawn_app(&conn_opts).await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");

    let (experiment, result) = seed_result(&pool, agent, claim).await;
    analyze(&pool, addr, agent, experiment, result).await;
    let first = fold(&pool, &viewer, claim, hyp).await;
    let (served_first, _) = served(&pool, &viewer, claim).await;

    analyze(&pool, addr, agent, experiment, result).await;
    let on_hyp = rows(&pool, claim, hyp).await;
    assert_eq!(
        on_hyp
            .iter()
            .filter(|(_, k)| k.as_deref() == Some("analysis"))
            .count(),
        1,
        "a re-analysis of one result replaces its row: {on_hyp:?}"
    );
    let second = fold(&pool, &viewer, claim, hyp).await;
    assert!(
        (second.belief - first.belief).abs() < 1e-9,
        "one result is counted once: fold Bel {} after the repeat, {} before",
        second.belief,
        first.belief
    );
    let (served_second, _) = served(&pool, &viewer, claim).await;
    assert!(
        (served_second - served_first).abs() < 1e-9 && (served_second - second.belief).abs() < 1e-9,
        "get_belief serves the one fold: {served_second} (before {served_first}, fold {})",
        second.belief
    );
    let st = get_status(addr, agent, claim).await;
    let supported = st["belief"]["supported"].as_f64().expect("status belief");
    assert!(
        (supported - second.belief).abs() < 1e-9,
        "status reads the one fold: {supported} vs {}",
        second.belief
    );
    assert_eq!(
        st["promotion"]["ready"], false,
        "one result analysed twice does not clear the promotion gate: {st}"
    );
}
