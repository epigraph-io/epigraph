//! The experiment loop and the method catalog over HTTP on the APPLICATION
//! ROLE (backlog 30c84267).
//!
//! # What was wrong, measured before this file
//!
//! `routes/experiment_loop.rs` gated every route on the hypothesis through the
//! caller's viewer (the hypothesis write gate) and then wrote on `state.db_pool`. On a production
//! deployment that pool is `epigraph_app` with no tenancy stamp, under FORCEd
//! row security. Two of the loop's writes take the HYPOTHESIS's tenancy: the
//! `tests_hypothesis` / `provides_evidence` edges onto it and the
//! error-derived BBA on it. Unstamped, `WITH CHECK` sees an empty writable set
//! and refuses both for every group-owned hypothesis, so for a caller with full
//! write authority:
//!
//! * `POST /api/v1/experiments/new` answered 200 with an experiment no edge tied
//!   to its hypothesis (the edge's error was dropped by `.ok()`);
//! * `POST .../analyze` answered 500 after its analysis row, its `analyzes`
//!   edge and the `analyzing` status had already committed.
//!
//! Every superuser-pool experiment test passes either way, because a superuser
//! bypasses row security; `hypothesis_promote_standing_app_role.rs` seeds its
//! analysis through a superuser app for exactly this reason.
//!
//! # The instrument
//!
//! The app under test runs both its raw `db_pool` and its stamped `ScopedPool`
//! as `epigraph_app`, as on production. The hypothesis is group-private and its
//! author is the group's admin. Every effect is read back through the
//! superuser seeding pool.
//!
//! Verified to fail on the pre-conversion handlers: the loop arm fails at its
//! first edge check (`tests_hypothesis` edge count 0, expected 1), and with
//! that check removed at `analyze` (500). The method-catalog arm is a
//! regression pin for the two `routes/experiments.rs` handlers moved onto the
//! caller's stamped connection: both tables carry no tenancy, so it passes on
//! either tree, and it is not offered as proof of a defect.
//!
//! # The refusals the stamp brings, and the catalog write's atomicity
//!
//! * A role-attached agent outside its holder window (migration 166, ROL01) is
//!   now refused on these tables, because the per-statement check sees the
//!   real principal. It answers the coded 403 every write surface answers,
//!   not a 500 server fault.
//! * A row-security refusal (42501) past the hypothesis gate, on the edge onto
//!   the hypothesis, is a 403, and the experiment row written before it does
//!   not commit.
//! * `POST /api/v1/methods` writes the method and its capability links as one
//!   unit: a link that fails leaves no method behind. The pre-conversion
//!   handler kept the method, dropped the link's error and still counted it.
#![cfg(feature = "db")]

#[allow(dead_code)]
mod common;
mod viewer_fixture;

use axum::extract::State;
use axum::response::IntoResponse;
use axum::{Extension, Json};
use epigraph_api::embedding_restore::EmbeddingProviderKind;
use epigraph_api::errors::ApiError;
use epigraph_api::middleware::bearer::{AuthContext, ViewerExtractor};
use epigraph_api::middleware::ClientType;
use epigraph_api::routes::experiment_loop::{create_experiment, CreateExperimentRequest};
use epigraph_api::routes::experiments::{add_method, AddMethodRequest};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_embeddings::{EmbeddingConfig, EmbeddingService, MockProvider};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::net::SocketAddr;
use tokio::sync::oneshot;
use uuid::Uuid;

const RW: &[&str] = &["claims:read", "claims:write"];

/// The state under test: raw and stamped pools both `epigraph_app`, with a
/// mock embedder declared as the provider that owns the stored vector columns
/// (so `POST /api/v1/methods` stores a method embedding `find_methods` can
/// rank).
async fn app_role_state(pool: &PgPool) -> AppState {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every arm here is vacuous"
    );
    let url = viewer_fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let raw = viewer_fixture::downgraded_pool(pool, "epigraph_app").await;
    let service: std::sync::Arc<dyn EmbeddingService> =
        std::sync::Arc::new(MockProvider::new(EmbeddingConfig::openai(1536)));
    let mut state = AppState::with_db(raw, ApiConfig::default())
        .with_embedding_service(service)
        .with_embedding_provider(EmbeddingProviderKind::OpenAi);
    state.scoped = Some(scoped);
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    state
}

/// The app under test, served over HTTP on [`app_role_state`].
async fn spawn_app_role(pool: &PgPool) -> (SocketAddr, oneshot::Sender<()>) {
    let app = epigraph_api::routes::create_router(app_role_state(pool).await);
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
    (addr, tx)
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

async fn send(
    addr: SocketAddr,
    agent: Uuid,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
) -> (u16, Value) {
    let token = common::mint_token_with_agent(RW, agent);
    let mut req = reqwest::Client::new()
        .request(method, format!("http://{addr}{path}"))
        .bearer_auth(&token);
    if let Some(b) = body {
        req = req.json(&b);
    }
    let res = req.send().await.expect("request");
    let status = res.status().as_u16();
    let text = res.text().await.unwrap_or_default();
    let value = serde_json::from_str(&text).unwrap_or(Value::String(text));
    (status, value)
}

async fn post(addr: SocketAddr, agent: Uuid, path: &str, body: Value) -> (u16, Value) {
    send(addr, agent, reqwest::Method::POST, path, Some(body)).await
}

fn uuid_at(body: &Value, key: &str) -> Uuid {
    Uuid::parse_str(
        body[key]
            .as_str()
            .unwrap_or_else(|| panic!("{key} in {body}")),
    )
    .expect("uuid")
}

/// Edges `source -relationship-> target` (any validity), read as superuser.
async fn edges(pool: &PgPool, source: Uuid, target: Uuid, relationship: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE source_id = $1 AND target_id = $2 \
         AND relationship = $3",
    )
    .bind(source)
    .bind(target)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .expect("count edges")
}

async fn experiment_status(pool: &PgPool, experiment: Uuid) -> String {
    sqlx::query_scalar("SELECT status FROM experiments WHERE id = $1")
        .bind(experiment)
        .fetch_one(pool)
        .await
        .expect("experiment status")
}

/// A group writer runs the whole loop on a group-private hypothesis, on the
/// application role, and every write lands: the experiment with its
/// `tests_hypothesis` edge, the result with its `result_of` edge, the
/// measurements, and the analysis with both its edges and its BBA.
#[sqlx::test(migrations = "../../migrations")]
async fn a_group_writer_runs_the_experiment_loop_on_the_application_role(pool: PgPool) {
    let hyp_frame = ensure_frame(&pool, "hypothesis_assessment").await;
    let (owner, group) = viewer_fixture::seed_agent_with_group(&pool, "30c84267-owner").await;
    let hypothesis = viewer_fixture::seed_group_claim(
        &pool,
        owner,
        group,
        &format!("30c84267 hypothesis {}", Uuid::new_v4()),
    )
    .await;
    let visibility: String = sqlx::query_scalar("SELECT visibility FROM claims WHERE id = $1")
        .bind(hypothesis)
        .fetch_one(&pool)
        .await
        .expect("hypothesis visibility");
    assert_eq!(
        visibility, "group",
        "fixture: the hypothesis must be group-private, or row security has nothing to refuse"
    );
    let (addr, _shutdown) = spawn_app_role(&pool).await;

    // 1. Create: the experiment AND its edge onto the hypothesis.
    let (status, body) = post(
        addr,
        owner,
        "/api/v1/experiments/new",
        json!({ "hypothesis_id": hypothesis, "protocol": "30c84267 protocol" }),
    )
    .await;
    assert_eq!(status, 200, "create: {body}");
    let experiment = uuid_at(&body, "experiment_id");
    assert_eq!(
        edges(&pool, experiment, hypothesis, "tests_hypothesis").await,
        1,
        "create answered 200, so the experiment's `tests_hypothesis` edge onto the \
         group-private hypothesis must exist (on the unstamped pool row security refused it \
         and the handler dropped the error)"
    );

    // 2. Start.
    let (status, body) = post(
        addr,
        owner,
        &format!("/api/v1/experiments/{experiment}/start"),
        json!({}),
    )
    .await;
    assert_eq!(status, 200, "start: {body}");
    assert_eq!(experiment_status(&pool, experiment).await, "running");

    // 3. Results: the result, its edge and the `collecting` status.
    let (status, body) = post(
        addr,
        owner,
        &format!("/api/v1/experiments/{experiment}/results"),
        json!({
            "data_source": "instrument",
            "measurements": [
                {"value": 1.2, "random_error": 0.05, "systematic_error": 0.02},
            ],
        }),
    )
    .await;
    assert_eq!(status, 200, "results: {body}");
    let result = uuid_at(&body, "result_id");
    assert_eq!(edges(&pool, result, experiment, "result_of").await, 1);
    assert_eq!(experiment_status(&pool, experiment).await, "collecting");

    // 4. More measurements on that result.
    let (status, body) = post(
        addr,
        owner,
        &format!("/api/v1/experiments/{experiment}/results/{result}/measurements"),
        json!({
            "measurements": [
                {"value": 1.1, "random_error": 0.05, "systematic_error": 0.02},
            ],
        }),
    )
    .await;
    assert_eq!(status, 200, "measurements: {body}");
    assert_eq!(body["total_measurements"], 2, "measurements: {body}");

    // 5. Analyze: the analysis, both edges, the BBA and both statuses.
    let (status, body) = post(
        addr,
        owner,
        &format!("/api/v1/experiments/{experiment}/results/{result}/analyze"),
        json!({
            "direction": "supports",
            "scope_limitations": [{"type": "small_sample_size"}],
            "expected_value": 0.0,
        }),
    )
    .await;
    assert_eq!(
        status, 200,
        "analyze by the hypothesis's group admin must succeed on the application role: {body}"
    );
    let analysis = uuid_at(&body, "analysis_id");
    assert_eq!(uuid_at(&body, "hypothesis_id"), hypothesis);
    assert_eq!(edges(&pool, analysis, result, "analyzes").await, 1);
    assert_eq!(edges(&pool, analysis, hypothesis, "concludes").await, 1);
    let bbas: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mass_functions WHERE claim_id = $1 AND frame_id = $2 \
         AND source_agent_id = $3 AND combination_method = 'error_derived'",
    )
    .bind(hypothesis)
    .bind(hyp_frame)
    .bind(owner)
    .fetch_one(&pool)
    .await
    .expect("count BBAs");
    assert_eq!(
        bbas, 1,
        "the analysis's error-derived BBA on the hypothesis"
    );
    let result_status: String =
        sqlx::query_scalar("SELECT status FROM experiment_results WHERE id = $1")
            .bind(result)
            .fetch_one(&pool)
            .await
            .expect("result status");
    assert_eq!(result_status, "complete");
    assert_eq!(experiment_status(&pool, experiment).await, "complete");

    // 6. List.
    let (status, body) = send(
        addr,
        owner,
        reqwest::Method::GET,
        &format!("/api/v1/experiments?hypothesis_id={hypothesis}"),
        None,
    )
    .await;
    assert_eq!(status, 200, "list: {body}");
    let listed: Vec<&str> = body["experiments"]
        .as_array()
        .expect("experiments array")
        .iter()
        .filter_map(|e| e["id"].as_str())
        .collect();
    assert_eq!(
        listed,
        vec![experiment.to_string().as_str()],
        "list: {body}"
    );
}

/// The evidence rows on `claim`: (id, stored type, raw content, content hash,
/// owner group, visibility), read as superuser.
async fn evidence_on(
    pool: &PgPool,
    claim: Uuid,
) -> Vec<(Uuid, String, String, Vec<u8>, Uuid, String)> {
    sqlx::query_as(
        "SELECT id, evidence_type, raw_content, content_hash, owner_group_id, visibility::text \
           FROM evidence WHERE claim_id = $1 ORDER BY created_at",
    )
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("read evidence")
}

/// The `properties` of every `source -relationship-> target` edge.
async fn edge_properties(
    pool: &PgPool,
    source: Uuid,
    target: Uuid,
    relationship: &str,
) -> Vec<Value> {
    sqlx::query_scalar(
        "SELECT properties FROM edges WHERE source_id = $1 AND target_id = $2 \
         AND relationship = $3",
    )
    .bind(source)
    .bind(target)
    .bind(relationship)
    .fetch_all(pool)
    .await
    .expect("read edge properties")
}

/// Backlog 6e68279f: `analyze` files the result it analyzes as an EVIDENCE
/// row on the hypothesis, records it as the analysis's input with an
/// `evidence --interpreted_by--> analysis` edge, and concludes on the
/// hypothesis with an `analysis --concludes--> claim` edge carrying the
/// direction and the error-derived masses. It no longer writes the
/// `analysis --provides_evidence--> claim` edge (a relationship the edge
/// route does not admit, and no evidence row behind it).
///
/// On the application role, on a group-private hypothesis, so the evidence
/// row must take the hypothesis's tenancy under the caller's stamp. A second
/// analysis of the SAME result interprets the SAME evidence row (the data is
/// one observation, whatever reads it) rather than filing it twice, and the
/// hypothesis status still finds the analysis's explicit scope through the
/// new edge.
#[sqlx::test(migrations = "../../migrations")]
async fn analyze_files_the_result_as_evidence_and_concludes_on_the_hypothesis(pool: PgPool) {
    ensure_frame(&pool, "hypothesis_assessment").await;
    let (owner, group) = viewer_fixture::seed_agent_with_group(&pool, "6e68279f-owner").await;
    let hypothesis = viewer_fixture::seed_group_claim(
        &pool,
        owner,
        group,
        &format!("6e68279f hypothesis {}", Uuid::new_v4()),
    )
    .await;
    let (addr, _shutdown) = spawn_app_role(&pool).await;

    let (status, body) = post(
        addr,
        owner,
        "/api/v1/experiments/new",
        json!({ "hypothesis_id": hypothesis, "protocol": "6e68279f protocol" }),
    )
    .await;
    assert_eq!(status, 200, "create: {body}");
    let experiment = uuid_at(&body, "experiment_id");
    let (status, body) = post(
        addr,
        owner,
        &format!("/api/v1/experiments/{experiment}/start"),
        json!({}),
    )
    .await;
    assert_eq!(status, 200, "start: {body}");
    let (status, body) = post(
        addr,
        owner,
        &format!("/api/v1/experiments/{experiment}/results"),
        json!({
            "data_source": "instrument",
            "measurements": [
                {"value": 1.2, "random_error": 0.05, "systematic_error": 0.02},
                {"value": 1.1, "random_error": 0.05, "systematic_error": 0.02},
            ],
        }),
    )
    .await;
    assert_eq!(status, 200, "results: {body}");
    let result = uuid_at(&body, "result_id");

    let status_path = format!("/api/v1/hypothesis/{hypothesis}/status");
    let (status, before) = send(addr, owner, reqwest::Method::GET, &status_path, None).await;
    assert_eq!(status, 200, "status before: {before}");
    assert!(
        before["promotion"]["failures"]
            .as_array()
            .expect("failures")
            .iter()
            .any(|f| f == "NoExplicitScope"),
        "CALIBRATION: before any analysis the scope is not explicit: {before}"
    );
    assert!(
        evidence_on(&pool, hypothesis).await.is_empty(),
        "CALIBRATION: no evidence on the hypothesis before analyze"
    );

    let analyze_path = format!("/api/v1/experiments/{experiment}/results/{result}/analyze");
    let (status, body) = post(
        addr,
        owner,
        &analyze_path,
        json!({
            "direction": "refutes",
            "scope_limitations": [{"type": "small_sample_size"}],
            "expected_value": 0.0,
        }),
    )
    .await;
    assert_eq!(status, 200, "analyze: {body}");
    let analysis = uuid_at(&body, "analysis_id");

    // The evidence row: the result's measurements, on the hypothesis, in its
    // tenancy, hashed as every evidence row is.
    let rows = evidence_on(&pool, hypothesis).await;
    assert_eq!(
        rows.len(),
        1,
        "one evidence row on the hypothesis: {rows:?}"
    );
    let (evidence, ev_type, raw, hash, owner_group, visibility) = rows[0].clone();
    assert_eq!(ev_type, "observation");
    assert_eq!(
        hash,
        epigraph_crypto::ContentHasher::hash(raw.as_bytes()).to_vec(),
        "content_hash is BLAKE3 of raw_content"
    );
    let filed: Value = serde_json::from_str(&raw).expect("raw_content is JSON");
    assert_eq!(filed["experiment_id"], json!(experiment), "{filed}");
    assert_eq!(filed["result_id"], json!(result), "{filed}");
    assert_eq!(filed["data_source"], json!("instrument"), "{filed}");
    assert_eq!(
        filed["measurements"].as_array().map(Vec::len),
        Some(2),
        "{filed}"
    );
    assert_eq!(
        (owner_group, visibility.as_str()),
        (group, "group"),
        "the evidence takes the group-private hypothesis's tenancy"
    );
    assert_eq!(
        edges(&pool, evidence, hypothesis, "refutes").await,
        1,
        "the evidence row's own edge to its claim carries the analysis's direction"
    );

    // The analysis interprets it, and concludes on the hypothesis.
    assert_eq!(edges(&pool, evidence, analysis, "interpreted_by").await, 1);
    let concludes = edge_properties(&pool, analysis, hypothesis, "concludes").await;
    assert_eq!(concludes.len(), 1, "one concludes edge: {concludes:?}");
    let props = &concludes[0];
    assert_eq!(props["direction"], json!("refutes"), "{props}");
    for k in [
        "precision_ratio",
        "evidence_strength",
        "m_evidence",
        "m_frame_ignorance",
        "m_open_world",
    ] {
        assert!(props[k].is_number(), "{k} in {props}");
    }
    assert_eq!(
        props["m_evidence"], body["mass_function"]["m_evidence"],
        "the edge carries the mass the analysis reported"
    );
    assert_eq!(
        edges(&pool, analysis, hypothesis, "provides_evidence").await,
        0,
        "the analysis no longer writes a provides_evidence edge"
    );
    let record = epigraph_db::AnalysisRepository::get(&pool, analysis)
        .await
        .expect("read the analysis")
        .expect("the analysis exists");
    assert_eq!(
        record.input_evidence_ids,
        vec![evidence],
        "the analysis's input is the evidence row, through its interpreted_by edge"
    );

    // The hypothesis status finds the analysis's explicit scope through the
    // concludes edge.
    let (status, after) = send(addr, owner, reqwest::Method::GET, &status_path, None).await;
    assert_eq!(status, 200, "status after: {after}");
    assert!(
        !after["promotion"]["failures"]
            .as_array()
            .expect("failures")
            .iter()
            .any(|f| f == "NoExplicitScope"),
        "the analysis's scope limitations are found: {after}"
    );

    // A second analysis of the same result interprets the same evidence row.
    let (status, body) = post(
        addr,
        owner,
        &analyze_path,
        json!({
            "direction": "supports",
            "scope_limitations": [],
            "expected_value": 0.0,
        }),
    )
    .await;
    assert_eq!(status, 200, "re-analyze: {body}");
    let second = uuid_at(&body, "analysis_id");
    assert_ne!(second, analysis);
    let rows = evidence_on(&pool, hypothesis).await;
    assert_eq!(
        rows.iter().map(|r| r.0).collect::<Vec<_>>(),
        vec![evidence],
        "the same result is one evidence row, not two"
    );
    assert_eq!(edges(&pool, evidence, second, "interpreted_by").await, 1);
    let concludes = edge_properties(&pool, second, hypothesis, "concludes").await;
    assert_eq!(concludes.len(), 1, "{concludes:?}");
    assert_eq!(concludes[0]["direction"], json!("supports"));
}

/// Whether `body` (a hypothesis status) still lists `NoExplicitScope`.
fn lacks_explicit_scope(body: &Value) -> bool {
    body["promotion"]["failures"]
        .as_array()
        .unwrap_or_else(|| panic!("failures in {body}"))
        .iter()
        .any(|f| f == "NoExplicitScope")
}

/// The promotion gate's explicit-scope criterion cannot be met by an outsider
/// who forges a `concludes` edge (review of backlog 6e68279f).
///
/// The gate reads `analysis --concludes--> hypothesis` now that `analyze`
/// writes it, and `concludes` is in `/api/v1/edges`'s allow-list, while
/// `POST /api/v1/analyses` files an analysis with any `scope_limitations`.
/// An agent outside the hypothesis's group, with `edges:write`, can therefore
/// file both. The gate counts an analysis only when it also `analyzes` a
/// result of one of the hypothesis's experiments, an edge only the gated
/// experiment loop writes, so the forgery leaves `NoExplicitScope` in place.
/// `analyze_files_the_result_as_evidence_and_concludes_on_the_hypothesis` is
/// the CONTROL: the loop's own analysis clears it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_forged_concludes_edge_does_not_clear_the_scope_criterion(pool: PgPool) {
    let (owner, group) = viewer_fixture::seed_agent_with_group(&pool, "6e68279f-gate-owner").await;
    let (outsider, _) =
        viewer_fixture::seed_agent_with_group(&pool, "6e68279f-gate-outsider").await;
    let hypothesis = public_claim_in(
        &pool,
        owner,
        group,
        &format!("6e68279f gated hypothesis {}", Uuid::new_v4()),
    )
    .await;
    let (addr, _shutdown) = spawn_app_role(&pool).await;
    let status_path = format!("/api/v1/hypothesis/{hypothesis}/status");

    let (status, before) = send(addr, owner, reqwest::Method::GET, &status_path, None).await;
    assert_eq!(status, 200, "status before: {before}");
    assert!(
        lacks_explicit_scope(&before),
        "CALIBRATION: no analysis yet: {before}"
    );

    // The outsider files an analysis with a scope limitation, then points it
    // at the hypothesis through the generic edge route.
    let outsider_token =
        common::mint_token_with_agent(&["claims:read", "claims:write", "edges:write"], outsider);
    let client = reqwest::Client::new();
    let res = client
        .post(format!("http://{addr}/api/v1/analyses"))
        .bearer_auth(&outsider_token)
        .json(&json!({
            "analysis_type": "forged_scope",
            "method_description": "none",
            "inference_path": "none",
            "agent_id": outsider,
            "input_evidence_ids": [],
            "properties": {"scope_limitations": [{"type": "small_sample_size"}]},
        }))
        .send()
        .await
        .expect("POST analyses");
    let code = res.status().as_u16();
    let body: Value = res.json().await.unwrap_or(Value::Null);
    assert_eq!(
        code, 201,
        "CALIBRATION: the outsider files an analysis: {body}"
    );
    let analysis = uuid_at(&body, "id");

    let res = client
        .post(format!("http://{addr}/api/v1/edges"))
        .bearer_auth(&outsider_token)
        .json(&json!({
            "source_id": analysis,
            "source_type": "analysis",
            "target_id": hypothesis,
            "target_type": "claim",
            "relationship": "concludes",
        }))
        .send()
        .await
        .expect("POST edges");
    let code = res.status().as_u16();
    let text = res.text().await.unwrap_or_default();
    assert_eq!(
        code, 201,
        "CALIBRATION: the generic edge route admits the outsider's concludes edge, so the gate \
         is what must refuse it: {text}"
    );
    assert_eq!(edges(&pool, analysis, hypothesis, "concludes").await, 1);

    let (status, after) = send(addr, owner, reqwest::Method::GET, &status_path, None).await;
    assert_eq!(status, 200, "status after: {after}");
    assert!(
        lacks_explicit_scope(&after),
        "an analysis that analyzed none of the hypothesis's experiments must not meet the \
         explicit-scope criterion: {after}"
    );
}

/// An analysis of private claims of two groups is owned by its agent's own
/// group, so its row policy asks nothing about theirs: the route does. A reader
/// of both groups who writes neither gets 403 and leaves no row, and so does a
/// writer of only one; a writer of both files it.
#[sqlx::test(migrations = "../../migrations")]
async fn an_analysis_of_two_groups_claims_needs_both_groups_writer(pool: PgPool) {
    let (one, group_one) = viewer_fixture::seed_agent_with_group(&pool, "75d6dd3c-one").await;
    let (two, group_two) = viewer_fixture::seed_agent_with_group(&pool, "75d6dd3c-two").await;
    let (caller, own) = viewer_fixture::seed_agent_with_group(&pool, "75d6dd3c-caller").await;
    for group in [group_one, group_two] {
        sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             VALUES ($1, $2, ''::bytea, 0, 'reader')",
        )
        .bind(group)
        .bind(caller)
        .execute(&pool)
        .await
        .expect("reader membership");
    }
    let claims = [
        viewer_fixture::seed_group_claim(&pool, one, group_one, "75d6dd3c of one").await,
        viewer_fixture::seed_group_claim(&pool, two, group_two, "75d6dd3c of two").await,
    ];
    let (addr, _shutdown) = spawn_app_role(&pool).await;
    let body = json!({
        "analysis_type": "statistical",
        "method_description": "75d6dd3c two groups",
        "inference_path": "a -> b",
        "agent_id": caller,
        "input_evidence_ids": [],
        "claim_ids": claims,
    });
    for (writes, want) in [(None, 403), (Some(group_one), 403), (Some(group_two), 201)] {
        if let Some(group) = writes {
            sqlx::query(
                "UPDATE group_memberships SET role = 'writer' WHERE group_id = $1 AND agent_id = $2",
            )
            .bind(group)
            .bind(caller)
            .execute(&pool)
            .await
            .expect("writer membership");
        }
        let (status, answer) = post(addr, caller, "/api/v1/analyses", body.clone()).await;
        assert_eq!(status, want, "writes {writes:?} too: {answer}");
        let rows: Vec<(Uuid, String)> =
            sqlx::query_as("SELECT owner_group_id, visibility::text FROM analyses")
                .fetch_all(&pool)
                .await
                .expect("analyses");
        let expected = if want == 201 {
            vec![(own, "group".to_string())]
        } else {
            Vec::new()
        };
        assert_eq!(rows, expected, "writes {writes:?} too");
    }
}

/// `POST /api/v1/analyses` on the application role, concluding on a
/// group-private claim. A caller who cannot read the claim gets the 404 of a
/// missing one; a reader of the group who may not write it gets 403; neither
/// leaves a row. A writer's analysis lands private to the claim's group, with
/// its edge and its ledger row, and one on a public claim lands public.
#[sqlx::test(migrations = "../../migrations")]
async fn an_analysis_is_filed_under_the_claim_it_concludes_on(pool: PgPool) {
    let (author, group) = viewer_fixture::seed_agent_with_group(&pool, "75d6dd3c-author").await;
    let (reader, _) = viewer_fixture::seed_agent_with_group(&pool, "75d6dd3c-reader").await;
    let (stranger, _) = viewer_fixture::seed_agent_with_group(&pool, "75d6dd3c-stranger").await;
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'reader')",
    )
    .bind(group)
    .bind(reader)
    .execute(&pool)
    .await
    .expect("reader membership");
    let private =
        viewer_fixture::seed_group_claim(&pool, author, group, "75d6dd3c private conclusion").await;
    let public = public_claim_in(&pool, author, group, "75d6dd3c public conclusion").await;
    let (addr, _shutdown) = spawn_app_role(&pool).await;
    let body = |agent: Uuid, claims: &[Uuid]| {
        json!({
            "analysis_type": "statistical",
            "method_description": "75d6dd3c method",
            "inference_path": "a -> b",
            "agent_id": agent,
            "input_evidence_ids": [],
            "claim_ids": claims,
        })
    };
    let count = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM analyses")
            .fetch_one(&pool)
            .await
            .expect("count analyses")
    };

    let missing = Uuid::new_v4();
    for (who, agent, claim, want) in [
        ("a stranger", stranger, private, 404),
        ("a missing claim", stranger, missing, 404),
        ("a reader", reader, private, 403),
    ] {
        let (status, answer) = post(
            addr,
            agent,
            "/api/v1/analyses",
            body(agent, &[public, claim]),
        )
        .await;
        assert_eq!(status, want, "{who}: {answer}");
    }
    assert_eq!(count().await, 0, "a refused analysis leaves no row");

    for (claim, visibility) in [(private, "group"), (public, "public")] {
        let (status, answer) = post(addr, author, "/api/v1/analyses", body(author, &[claim])).await;
        assert_eq!(status, 201, "the author: {answer}");
        let id = uuid_at(&answer, "id");
        let pair: (Uuid, String) =
            sqlx::query_as("SELECT owner_group_id, visibility::text FROM analyses WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .expect("the analysis pair");
        assert_eq!(pair.1, visibility, "on {claim}");
        if visibility == "group" {
            assert_eq!(pair.0, group);
        }
        assert_eq!(edges(&pool, id, claim, "concludes").await, 1);
        let ledger: Vec<String> = sqlx::query_scalar(
            "SELECT visibility::text FROM provenance_log \
              WHERE record_type = 'analysis' AND record_id = $1",
        )
        .bind(id)
        .fetch_all(&pool)
        .await
        .expect("the analysis's ledger rows");
        assert!(
            ledger.iter().all(|v| v == visibility),
            "the ledger follows the analysis: {ledger:?}"
        );
    }
}

/// The answer to `POST /api/v1/analyses` counts the evidence the analysis is
/// linked to, not the ids the request lists: an id listed twice is one input
/// (backlog 93184de6). The older array column is dropped first, so the route
/// is shown to write and answer without it.
#[sqlx::test(migrations = "../../migrations")]
async fn an_analysis_answers_with_the_inputs_it_is_linked_to(pool: PgPool) {
    sqlx::query("ALTER TABLE analyses DROP COLUMN IF EXISTS input_evidence_ids")
        .execute(&pool)
        .await
        .expect("drop the older record");
    let (author, group) = viewer_fixture::seed_agent_with_group(&pool, "93184de6-author").await;
    let (other, theirs) = viewer_fixture::seed_agent_with_group(&pool, "93184de6-other").await;
    let claim = public_claim_in(&pool, author, group, "93184de6 conclusion").await;
    let private = viewer_fixture::seed_group_claim(&pool, author, group, "93184de6 source").await;
    let sealed = viewer_fixture::seed_group_claim(&pool, other, theirs, "93184de6 hidden").await;
    let one = viewer_fixture::seed_evidence(&pool, claim, "document").await;
    let two = viewer_fixture::seed_evidence(&pool, private, "document").await;
    let unseen = viewer_fixture::seed_evidence(&pool, sealed, "document").await;
    let (addr, _shutdown) = spawn_app_role(&pool).await;
    let file = |inputs: Vec<Uuid>| {
        post(
            addr,
            author,
            "/api/v1/analyses",
            json!({
                "analysis_type": "statistical",
                "method_description": "93184de6 method",
                "inference_path": "a -> b",
                "agent_id": author,
                "input_evidence_ids": inputs,
                "claim_ids": [claim],
            }),
        )
    };
    for (inputs, want) in [(vec![one, two, one], 2), (vec![], 0)] {
        let (status, answer) = file(inputs).await;
        assert_eq!(status, 201, "{answer}");
        assert_eq!(answer["input_evidence_count"], json!(want), "{answer}");
    }
    // Evidence the caller cannot read is a 404 that names the id asked for,
    // exactly as an id that names nothing, and leaves no analysis behind.
    let nowhere = Uuid::new_v4();
    let mut answers = Vec::new();
    for id in [unseen, nowhere] {
        let (status, answer) = file(vec![one, id]).await;
        assert_eq!(status, 404, "{answer}");
        let text = answer.to_string();
        assert!(text.contains(&id.to_string()), "{text}");
        assert!(!text.contains(&one.to_string()), "{text}");
        answers.push(text.replace(&id.to_string(), "<id>"));
    }
    assert_eq!(answers[0], answers[1], "the two refusals are the same");
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM analyses")
        .fetch_one(&pool)
        .await
        .expect("count analyses");
    assert_eq!(kept, 2, "a refused analysis leaves no row");
}

/// Regression pin: the method catalog's write and search run on the caller's
/// stamped connection on the application role. Not a defect proof (see the
/// module doc).
#[sqlx::test(migrations = "../../migrations")]
async fn the_method_catalog_writes_and_searches_on_the_application_role(pool: PgPool) {
    let (agent, _group) = viewer_fixture::seed_agent_with_group(&pool, "30c84267-methods").await;
    let (addr, _shutdown) = spawn_app_role(&pool).await;
    let name = format!("30c84267 method {}", Uuid::new_v4());

    let (status, body) = post(
        addr,
        agent,
        "/api/v1/methods",
        json!({
            "name": name,
            "technique_type": "characterization",
            "measures": "lattice constant",
            "capabilities": ["lattice_constant", "phase_identification"],
        }),
    )
    .await;
    assert_eq!(status, 200, "add_method: {body}");
    let method = uuid_at(&body, "method_id");
    assert_eq!(body["capabilities_linked"], 2, "add_method: {body}");
    assert_eq!(body["embedded"], true, "add_method: {body}");
    let links: i64 =
        sqlx::query_scalar("SELECT count(*) FROM method_capabilities WHERE method_id = $1")
            .bind(method)
            .fetch_one(&pool)
            .await
            .expect("count capability links");
    assert_eq!(links, 2, "both capability links committed with the method");

    let (status, body) = send(
        addr,
        agent,
        reqwest::Method::GET,
        "/api/v1/methods/search?query=lattice%20constant&technique_type=characterization&limit=50",
        None,
    )
    .await;
    assert_eq!(status, 200, "find_methods: {body}");
    let hit = body["methods"]
        .as_array()
        .expect("methods array")
        .iter()
        .find(|m| m["id"] == json!(method))
        .unwrap_or_else(|| panic!("find_methods must return the new method: {body}"));
    let mut caps: Vec<&str> = hit["capabilities"]
        .as_array()
        .expect("capabilities array")
        .iter()
        .filter_map(|c| c["capability"].as_str())
        .collect();
    caps.sort_unstable();
    assert_eq!(caps, vec!["lattice_constant", "phase_identification"]);
}

// ── The refusals the stamp brings ─────────────────────────────────────────

/// A `public` claim owned by `group` (not the world group), so the hypothesis
/// write gate admits exactly the members who write `group`, while any viewer
/// can read it.
async fn public_claim_in(pool: &PgPool, agent: Uuid, group: Uuid, content: &str) -> Uuid {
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
    .expect("seed public claim");
    let (visibility, owner): (String, Uuid) =
        sqlx::query_as("SELECT visibility, owner_group_id FROM claims WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("read the seeded claim back");
    assert_eq!(
        (visibility.as_str(), owner),
        ("public", group),
        "fixture: a public claim owned by the group"
    );
    id
}

/// Experiments filed against `hypothesis`, read as superuser.
async fn experiments_on(pool: &PgPool, hypothesis: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM experiments WHERE hypothesis_id = $1")
        .bind(hypothesis)
        .fetch_one(pool)
        .await
        .expect("count experiments")
}

/// Methods named `name`, read as superuser.
async fn methods_named(pool: &PgPool, name: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM methods WHERE name = $1")
        .bind(name)
        .fetch_one(pool)
        .await
        .expect("count methods")
}

/// The role the ROL01 fixture attaches an agent to.
const ROL01_ROLE: &str = "role:test-experiment-loop-rol01";

/// A platform role with its role node (as `role_attached_agents.rs` seeds it).
async fn seed_role(pool: &PgPool, key: &str) {
    let node = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO agents (id, public_key, display_name, agent_type, role, labels) \
         VALUES ($1, uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid()), $2, 'role', \
                 'custom', ARRAY['role'])",
    )
    .bind(node)
    .bind(key)
    .execute(pool)
    .await
    .expect("role node");
    sqlx::query(
        "INSERT INTO platform_roles (key, elevates, reads_audit, role_node_id, description) \
         VALUES ($1, false, false, $2, 'test role')",
    )
    .bind(key)
    .bind(node)
    .execute(pool)
    .await
    .expect("platform role");
}

/// Attach `agent` to `role` through the maintenance definer, live from a few
/// seconds ago.
async fn attach_to_role(pool: &PgPool, role: &str, agent: Uuid) {
    let role = role.to_string();
    viewer_fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let _: Uuid = sqlx::query_scalar(
            "SELECT public.epigraph_attach_agent_to_role($1, $2, now() - interval '5 seconds', \
                                                         NULL, 'test attach')",
        )
        .bind(&role)
        .bind(agent)
        .fetch_one(&mut *conn)
        .await
        .expect("the maintenance role attaches");
        (conn, ())
    })
    .await;
}

/// Grant `role` to `holder`, live from a few seconds ago, open-ended.
async fn grant_role(pool: &PgPool, role: &str, holder: Uuid) {
    let _: Uuid = sqlx::query_scalar(
        "SELECT public.epigraph_grant_role($1, $2, now() - interval '5 seconds', NULL, NULL, \
                'test grant')",
    )
    .bind(role)
    .bind(holder)
    .fetch_one(pool)
    .await
    .expect("grant role");
}

/// The body's reason text, whichever key the error renders it under.
fn reason_of(body: &Value) -> String {
    body["details"]["reason"]
        .as_str()
        .or_else(|| body["reason"].as_str())
        .or_else(|| body["message"].as_str())
        .map_or_else(|| body.to_string(), str::to_string)
}

/// The ROL01 (migration 166) fixture. X is bound to human A and writes A's
/// group, but X is attached to a role nobody holds, so once armed the
/// database's per-statement check refuses X's first write on any table the
/// application role writes. Returns `(state, a, x, hypothesis)`, the
/// hypothesis public and owned by A's group.
///
/// The handlers are called directly with X's resolved viewer, as
/// `supersede_coded_denials_http.rs` drives its ROL01 pin: the HTTP bearer
/// layer refuses an operated agent's token before any handler runs, and what
/// is under test is how the handler maps the database's refusal. The
/// unstamped pool never ran the check at all (no principal).
async fn rol01_fixture(pool: &PgPool, label: &str) -> (AppState, Uuid, Uuid, Uuid) {
    seed_role(pool, ROL01_ROLE).await;
    let (a, ag) = viewer_fixture::seed_human_operator(pool, &format!("{label}-human-a")).await;
    let (x, _) = viewer_fixture::seed_agent_with_group(pool, &format!("{label}-agent-x")).await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_operator(&mut conn, x, a)
            .await
            .expect("live link");
    }
    let hypothesis = public_claim_in(pool, a, ag, &format!("{label} hypothesis")).await;
    attach_to_role(pool, ROL01_ROLE, x).await;
    sqlx::query("INSERT INTO operator_binding_arming DEFAULT VALUES")
        .execute(pool)
        .await
        .expect("arm (the harness stands in for the maintenance role)");
    (app_role_state(pool).await, a, x, hypothesis)
}

/// ROL01 on the experiment loop: filing an experiment as an agent of an
/// unheld role is the coded 403 every write surface answers, with nothing
/// written. Before, the refusal came back as a 500, a server fault the
/// caller could not act on.
///
/// CONTROL: once A holds the role, the same request lands with its edge, so
/// the refusal was the role's and nothing else (not the hypothesis gate).
#[sqlx::test(migrations = "../../migrations")]
async fn a_role_attached_agent_without_its_holder_files_no_experiment(pool: PgPool) {
    let (state, a, x, hypothesis) = rol01_fixture(&pool, "30c84267-rol01-loop").await;

    let viewer = Viewer::resolve(&pool, x).await.expect("resolve");
    let e = create_as(&state, viewer, x, hypothesis)
        .await
        .expect_err("an agent of an unheld role may not file an experiment once armed");
    let (status, reason) = rendered(e).await;
    assert_eq!(status, 403, "{reason}");
    assert!(reason.starts_with("ROL01"), "the code is named: {reason}");
    assert!(
        !reason.contains(&x.to_string()),
        "the database's text (naming the agent) stays in the log: {reason}"
    );
    assert_eq!(
        experiments_on(&pool, hypothesis).await,
        0,
        "nothing written"
    );

    grant_role(&pool, ROL01_ROLE, a).await;
    let viewer = Viewer::resolve(&pool, x).await.expect("resolve");
    let created = create_as(&state, viewer, x, hypothesis)
        .await
        .unwrap_or_else(|e| panic!("CONTROL: A now holds the role: {e:?}"));
    let experiment = uuid_at(&created, "experiment_id");
    assert_eq!(
        edges(&pool, experiment, hypothesis, "tests_hypothesis").await,
        1
    );
}

/// ROL01 on the method catalog: `POST /api/v1/methods` as an agent of an
/// unheld role is the coded 403, with no method written.
///
/// CONTROL: once A holds the role, the same request lands.
#[sqlx::test(migrations = "../../migrations")]
async fn a_role_attached_agent_without_its_holder_adds_no_method(pool: PgPool) {
    let (state, a, x, _hypothesis) = rol01_fixture(&pool, "30c84267-rol01-method").await;
    let name = format!("30c84267 rol01 method {}", Uuid::new_v4());
    let request = || {
        Json(AddMethodRequest {
            name: name.clone(),
            technique_type: "characterization".into(),
            measures: None,
            resolution: None,
            limitations: None,
            required_equipment: None,
            conditions: None,
            capabilities: Some(vec!["lattice_constant".into()]),
        })
    };

    let viewer = Viewer::resolve(&pool, x).await.expect("resolve");
    let e = add_method(
        ViewerExtractor(viewer),
        State(state.clone()),
        bearer(x),
        request(),
    )
    .await
    .expect_err("an agent of an unheld role may not add a method once armed");
    let (status, reason) = rendered(e).await;
    assert_eq!(status, 403, "{reason}");
    assert!(reason.starts_with("ROL01"), "the code is named: {reason}");
    assert_eq!(methods_named(&pool, &name).await, 0, "nothing written");

    grant_role(&pool, ROL01_ROLE, a).await;
    let viewer = Viewer::resolve(&pool, x).await.expect("resolve");
    let Json(body) = add_method(
        ViewerExtractor(viewer),
        State(state.clone()),
        bearer(x),
        request(),
    )
    .await
    .unwrap_or_else(|e| panic!("CONTROL: A now holds the role: {e:?}"));
    assert_eq!(body["capabilities_linked"], 1, "CONTROL: {body}");
    assert_eq!(methods_named(&pool, &name).await, 1, "CONTROL: it landed");
}

fn bearer(agent: Uuid) -> Option<Extension<AuthContext>> {
    Some(Extension(AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(Uuid::new_v4()),
        client_type: ClientType::Agent,
        scopes: RW.iter().map(|s| (*s).to_string()).collect(),
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }))
}

async fn rendered(e: ApiError) -> (u16, String) {
    let resp = e.into_response();
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, reason_of(&body))
}

async fn create_as(
    state: &AppState,
    viewer: Viewer,
    caller: Uuid,
    hypothesis: Uuid,
) -> Result<Value, ApiError> {
    create_experiment(
        ViewerExtractor(viewer),
        State(state.clone()),
        bearer(caller),
        Json(CreateExperimentRequest {
            hypothesis_id: hypothesis,
            agent_id: None,
            method_ids: None,
            protocol: Some("30c84267 direct call".into()),
        }),
    )
    .await
    .map(|Json(v)| v)
}

/// A row-security refusal (42501) that reaches the write past the hypothesis
/// gate is a 403 naming the hypothesis, and nothing commits.
///
/// How it is provoked: the gate and the edge's `WITH CHECK` both read the
/// viewer's stamped writable set, so on a stock schema a group-write refusal
/// is caught by the gate first (measured: a viewer resolved before its
/// writer membership is revoked still writes, because the stamp carries the
/// set it was resolved with). The arm is the backstop for a policy that
/// refuses what the gate admitted. To make the database raise exactly that,
/// this test adds a RESTRICTIVE insert policy on `edges` for the application
/// role that refuses any edge onto this one hypothesis; the error is
/// PostgreSQL's own "new row violates row-level security policy" (42501).
/// The experiment row is written on the same transaction BEFORE the edge, so
/// "nothing commits" is a real property: it is rolled back with the edge.
///
/// CONTROL: with the policy dropped, the same request lands.
#[sqlx::test(migrations = "../../migrations")]
async fn a_row_security_refusal_past_the_gate_is_a_403_and_nothing_commits(pool: PgPool) {
    let (owner, group) = viewer_fixture::seed_agent_with_group(&pool, "30c84267-42501-owner").await;
    let hypothesis = public_claim_in(&pool, owner, group, "30c84267 42501 hypothesis").await;
    sqlx::query(&format!(
        "CREATE POLICY test_refuse_edges_onto_hypothesis ON edges AS RESTRICTIVE FOR INSERT \
         TO epigraph_app WITH CHECK (target_id <> '{hypothesis}'::uuid)"
    ))
    .execute(&pool)
    .await
    .expect("add the refusing policy");
    let state = app_role_state(&pool).await;
    let pool_ref = &pool;
    let viewer = move || async move { Viewer::resolve(pool_ref, owner).await.expect("resolve") };

    let e = create_as(&state, viewer().await, owner, hypothesis)
        .await
        .expect_err("row security refuses the edge onto the hypothesis");
    let (status, reason) = rendered(e).await;
    assert_eq!(status, 403, "{reason}");
    assert!(
        reason.contains("no write authority over the group that owns this hypothesis"),
        "the database's 42501 is the group-write 403 naming the hypothesis: {reason}"
    );
    assert_eq!(
        experiments_on(&pool, hypothesis).await,
        0,
        "the experiment row written before the refused edge did not commit"
    );

    sqlx::query("DROP POLICY test_refuse_edges_onto_hypothesis ON edges")
        .execute(&pool)
        .await
        .expect("drop the refusing policy");
    create_as(&state, viewer().await, owner, hypothesis)
        .await
        .unwrap_or_else(|e| panic!("CONTROL: without the policy the request lands: {e:?}"));
    assert_eq!(experiments_on(&pool, hypothesis).await, 1, "CONTROL");
}

/// The method and its capability links are one unit. A capability the
/// database cannot store (a NUL byte, which PostgreSQL text refuses) fails its
/// link, and the request fails with no method and no link left behind. The
/// pre-conversion handler wrote the method, dropped the link's error, still
/// counted the link and answered 200 (`capabilities_linked: 2`, one link row).
#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_capability_link_leaves_no_method_behind(pool: PgPool) {
    let (agent, _group) = viewer_fixture::seed_agent_with_group(&pool, "30c84267-nul").await;
    let (addr, _shutdown) = spawn_app_role(&pool).await;
    let name = format!("30c84267 nul method {}", Uuid::new_v4());

    let (status, body) = post(
        addr,
        agent,
        "/api/v1/methods",
        json!({
            "name": name,
            "technique_type": "characterization",
            "capabilities": ["lattice_constant", "bad\u{0}capability"],
        }),
    )
    .await;
    assert!(
        status >= 400,
        "a link that failed is an error for the whole write, not a 200: {status} {body}"
    );
    assert_eq!(methods_named(&pool, &name).await, 0, "no method committed");
    let links: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM method_capabilities mc JOIN methods m ON m.id = mc.method_id \
         WHERE m.name = $1",
    )
    .bind(&name)
    .fetch_one(&pool)
    .await
    .expect("count capability links");
    assert_eq!(links, 0, "no capability link committed");
}

/// A public claim `group` owns, so its members write it.
async fn public_claim_of(pool: &PgPool, agent: Uuid, group: Uuid, content: &str) -> Uuid {
    let id = Uuid::new_v4();
    let mut conn = pool.acquire().await.expect("acquire");
    epigraph_db::ClaimRepository::create_with_id_if_absent_conn(
        &mut conn,
        id,
        content,
        &epigraph_crypto::ContentHasher::hash(content.as_bytes()),
        agent,
        epigraph_core::TruthValue::uncertain(),
        &[],
        epigraph_core::TenancyDecl::public(group),
    )
    .await
    .expect("seed a public claim of the group");
    id
}

/// Give `claim` grounded evidence: a paper that asserts it, with the edge
/// taking the claim's tenancy.
async fn ground(pool: &PgPool, claim: Uuid) {
    sqlx::query(
        "WITH p AS (INSERT INTO papers (id, doi, title) \
                    VALUES (gen_random_uuid(), '10.src/' || gen_random_uuid()::text, 'src') \
                    RETURNING id) \
         INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         SELECT p.id, 'paper', $1, 'claim', 'asserts' FROM p",
    )
    .bind(claim)
    .execute(pool)
    .await
    .expect("ground the source");
}

/// File one result on `hypothesis` whose measurement names `source`, analyze
/// it over HTTP as `agent`, and return the answer with how many analyses the
/// result has.
async fn analyze_from_source(
    pool: &PgPool,
    addr: SocketAddr,
    agent: Uuid,
    hypothesis: Uuid,
    source: impl ToString,
) -> (u16, Value, i64) {
    let (status, body) = post(
        addr,
        agent,
        "/api/v1/experiments/new",
        json!({ "hypothesis_id": hypothesis }),
    )
    .await;
    assert_eq!(status, 200, "create: {body}");
    let experiment = uuid_at(&body, "experiment_id");
    let (status, body) = post(
        addr,
        agent,
        &format!("/api/v1/experiments/{experiment}/results"),
        json!({
            "data_source": "instrument",
            "measurements": [{"value": 1.2, "random_error": 0.05, "systematic_error": 0.02,
                              "source": source.to_string()}],
        }),
    )
    .await;
    assert_eq!(status, 200, "results: {body}");
    let result = uuid_at(&body, "result_id");
    let (status, body) = post(
        addr,
        agent,
        &format!("/api/v1/experiments/{experiment}/results/{result}/analyze"),
        json!({ "direction": "supports", "scope_limitations": [], "expected_value": 0.0 }),
    )
    .await;
    let analyses: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM edges WHERE target_id = $1 AND relationship = 'analyzes'",
    )
    .bind(result)
    .fetch_one(pool)
    .await
    .expect("count analyses");
    (status, body, analyses)
}

/// A measurement's `source` that names a claim must name one with grounded
/// evidence that every reader of the hypothesis may read: the id is stored in
/// the hypothesis's evidence. Every other claim is refused in one wording, a
/// missing one's, and nothing is filed.
#[sqlx::test(migrations = "../../migrations")]
async fn a_measurement_source_is_grounded_and_readable_by_the_hypothesis_readers(pool: PgPool) {
    use viewer_fixture::{seed_agent_with_group, seed_group_claim, seed_public_claim};
    ensure_frame(&pool, "hypothesis_assessment").await;
    let (owner, group) = seed_agent_with_group(&pool, "2e64b8a2-source").await;
    let (_, second) = seed_agent_with_group(&pool, "2e64b8a2-second").await;
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'writer')",
    )
    .bind(second)
    .bind(owner)
    .execute(&pool)
    .await
    .expect("join the second group");
    let public_hypothesis = public_claim_of(&pool, owner, group, "a public hypothesis").await;
    let group_hypothesis = seed_group_claim(&pool, owner, group, "a group hypothesis").await;
    let public = seed_public_claim(&pool, owner, "a public source").await;
    let private = seed_group_claim(&pool, owner, group, "a source of the group").await;
    let elsewhere = seed_group_claim(&pool, owner, second, "a source of the second group").await;
    for claim in [public, private, elsewhere] {
        ground(&pool, claim).await;
    }
    let ungrounded = seed_public_claim(&pool, owner, "a source without evidence").await;
    let missing = Uuid::new_v4();
    let (addr, _shutdown) = spawn_app_role(&pool).await;

    for (hypothesis, source, what) in [
        (public_hypothesis, public, "public on public"),
        (group_hypothesis, public, "public on group"),
        (group_hypothesis, private, "the group's own on group"),
    ] {
        let (status, body, analyses) =
            analyze_from_source(&pool, addr, owner, hypothesis, source).await;
        assert_eq!((status, analyses), (200, 1), "{what}: {body}");
    }

    let (status, body, analyses) =
        analyze_from_source(&pool, addr, owner, public_hypothesis, missing).await;
    assert_eq!((status, analyses), (400, 0), "a missing claim: {body}");
    let refusal = body.to_string().replace(&missing.to_string(), "<source>");
    assert!(
        refusal.contains("lack grounded evidence"),
        "the refusal names the reason: {refusal}"
    );
    for (hypothesis, source, what) in [
        (public_hypothesis, ungrounded, "ungrounded"),
        (public_hypothesis, private, "a group's on public"),
        (group_hypothesis, elsewhere, "another group's on group"),
    ] {
        let (status, body, analyses) =
            analyze_from_source(&pool, addr, owner, hypothesis, source).await;
        assert_eq!((status, analyses), (400, 0), "{what}: {body}");
        assert_eq!(
            body.to_string().replace(&source.to_string(), "<source>"),
            refusal,
            "{what}: the wording of a missing claim"
        );
        let stored: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM evidence WHERE claim_id = $1 \
                             AND raw_content LIKE '%' || $2 || '%')",
        )
        .bind(hypothesis)
        .bind(source.to_string())
        .fetch_one(&pool)
        .await
        .expect("read the evidence");
        assert!(!stored, "{what}: no evidence row names the source");
    }
}

/// A hypothesis is no source of its own evidence, also once it has grounded
/// evidence and would pass as a source of another one's.
#[sqlx::test(migrations = "../../migrations")]
async fn a_hypothesis_is_not_its_own_measurement_source(pool: PgPool) {
    ensure_frame(&pool, "hypothesis_assessment").await;
    let (owner, group) = viewer_fixture::seed_agent_with_group(&pool, "2e64b8a2-circular").await;
    let hypothesis = public_claim_of(&pool, owner, group, "a circular one").await;
    let other = public_claim_of(&pool, owner, group, "another one").await;
    ground(&pool, hypothesis).await;
    let (addr, _shutdown) = spawn_app_role(&pool).await;

    let (status, body, _) = analyze_from_source(&pool, addr, owner, other, hypothesis).await;
    assert_eq!(status, 200, "CALIBRATION: it grounds another one: {body}");
    let (status, body, analyses) =
        analyze_from_source(&pool, addr, owner, hypothesis, hypothesis).await;
    assert_eq!((status, analyses), (400, 0), "{body}");
    assert!(
        body.to_string().contains("Circularity rejected"),
        "refused as circular, not as ungrounded: {body}"
    );
}

/// The spellings of a claim id a measurement's `source` may use, beside the
/// bare id.
fn spellings(id: Uuid) -> [String; 4] {
    [
        format!(" {id}"),
        format!("{id}\n"),
        format!("claim:{id}"),
        format!("\tclaim: {id} "),
    ]
}

/// The `source` rule reads the claim id in each of its spellings: a public
/// hypothesis takes a public source and refuses one of the group.
#[sqlx::test(migrations = "../../migrations")]
async fn a_measurement_source_is_read_in_each_spelling_of_its_id(pool: PgPool) {
    use viewer_fixture::{seed_agent_with_group, seed_group_claim, seed_public_claim};
    ensure_frame(&pool, "hypothesis_assessment").await;
    let (owner, group) = seed_agent_with_group(&pool, "2e64b8a2-spelling").await;
    let hypothesis = public_claim_of(&pool, owner, group, "a public hypothesis").await;
    let public = seed_public_claim(&pool, owner, "a public source").await;
    let private = seed_group_claim(&pool, owner, group, "a source of the group").await;
    ground(&pool, public).await;
    ground(&pool, private).await;
    let (addr, _shutdown) = spawn_app_role(&pool).await;

    for source in spellings(public) {
        let (status, body, analyses) =
            analyze_from_source(&pool, addr, owner, hypothesis, &source).await;
        assert_eq!((status, analyses), (200, 1), "{source:?}: {body}");
    }
    for source in spellings(private) {
        let (status, body, analyses) =
            analyze_from_source(&pool, addr, owner, hypothesis, &source).await;
        assert_eq!((status, analyses), (400, 0), "{source:?}: {body}");
        assert!(
            body.to_string().contains("lack grounded evidence"),
            "{source:?}: {body}"
        );
    }
}

/// The hypothesis is recognized as its own source in each spelling of its id.
#[sqlx::test(migrations = "../../migrations")]
async fn a_hypothesis_is_its_own_source_in_each_spelling_of_its_id(pool: PgPool) {
    ensure_frame(&pool, "hypothesis_assessment").await;
    let (owner, group) = viewer_fixture::seed_agent_with_group(&pool, "2e64b8a2-own").await;
    let hypothesis = public_claim_of(&pool, owner, group, "a circular one").await;
    ground(&pool, hypothesis).await;
    let (addr, _shutdown) = spawn_app_role(&pool).await;

    for source in spellings(hypothesis) {
        let (status, body, analyses) =
            analyze_from_source(&pool, addr, owner, hypothesis, &source).await;
        assert_eq!((status, analyses), (400, 0), "{source:?}: {body}");
        assert!(
            body.to_string().contains("Circularity rejected"),
            "{source:?}: {body}"
        );
    }
}
