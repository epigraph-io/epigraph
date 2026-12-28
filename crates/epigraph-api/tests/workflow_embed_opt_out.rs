//! A workflow's embed opt-out is persisted at ingest and honoured afterwards
//! (migration 382, backlog 58b5433e), on REST and on stdio MCP.
//!
//! `ingest_workflow` with `embed: false` sends no text to the embedding
//! provider. These tests pin that the choice OUTLIVES the call: it is stored
//! on the `workflows` row (`embed_opt_out`), a new generation of the lineage
//! inherits it, and `add_step` / `evolve_step` on the workflow then make no
//! embedder call, store no `claims.embedding` and answer `embedded: false`.
//!
//! Every zero-call assertion has a positive twin in the same test, on the same
//! harness: a default ingest's workflow, on which the same `add_step` and
//! `evolve_step` DO call the embedder, store the vector and answer
//! `embedded: true`. So "zero calls" measures the opt-out, not a harness whose
//! embedder never runs.
//!
//! The harness is production-shaped: the router runs on an `epigraph_app`
//! `ScopedPool` with a counting embedding service, and the MCP server is an
//! app-role stdio server whose embedder generates through a counting closure
//! (`McpEmbedder::with_generator`) and stores through the production
//! author-stamped path. The harness superuser only seeds and inspects.
#![cfg(feature = "db")]

#[allow(dead_code)]
mod common;

#[path = "viewer_fixture.rs"]
mod fixture;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use epigraph_api::state::{ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_embeddings::{EmbeddingError, EmbeddingService, TokenUsage};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const WRITE_SCOPES: &[&str] = &["claims:read", "claims:write", "edges:write"];
const DIM: usize = 1536;

fn uuid_of(v: &Value) -> Uuid {
    Uuid::parse_str(
        v.as_str()
            .unwrap_or_else(|| panic!("not a uuid string: {v}")),
    )
    .unwrap_or_else(|e| panic!("not a uuid: {v}: {e}"))
}

// ─────────────────────────────────────────────────────────────────────────────
// Counting embedders
// ─────────────────────────────────────────────────────────────────────────────

/// Texts an embedder was asked to embed.
type Calls = Arc<AtomicUsize>;

fn calls(c: &Calls) -> usize {
    c.load(Ordering::SeqCst)
}

/// The router's embedding service: counts every text it is asked to embed
/// and answers a fixed vector.
struct CountingEmbedder(Calls);

#[async_trait::async_trait]
impl EmbeddingService for CountingEmbedder {
    async fn generate(&self, _text: &str) -> Result<Vec<f32>, EmbeddingError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(vec![0.25_f32; DIM])
    }
    async fn batch_generate(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>, EmbeddingError> {
        self.0.fetch_add(texts.len(), Ordering::SeqCst);
        Ok(texts.iter().map(|_| vec![0.25_f32; DIM]).collect())
    }
    fn dimension(&self) -> usize {
        DIM
    }
    fn token_usage(&self) -> TokenUsage {
        TokenUsage::default()
    }
    fn reset_token_usage(&self) {}
    async fn health_check(&self) -> Result<(), EmbeddingError> {
        Ok(())
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// The REST transport
// ─────────────────────────────────────────────────────────────────────────────

struct Api {
    router: axum::Router,
    calls: Calls,
}

impl Api {
    async fn prod_shaped(pool: &PgPool) -> Self {
        let url = fixture::database_url_for(pool).await;
        let scoped =
            ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
                .await
                .expect("app-role ScopedPool");
        let calls: Calls = Arc::default();
        let service: Arc<dyn EmbeddingService> = Arc::new(CountingEmbedder(calls.clone()));
        let state = AppState::with_scoped_pool(scoped, ApiConfig::default())
            .with_dev_jwt_fallback()
            .with_embedding_service(service);
        state
            .load_entity_type_cache()
            .await
            .expect("load the entity-type cache");
        Self {
            router: epigraph_api::routes::create_router(state),
            calls,
        }
    }

    async fn post(&self, uri: &str, token: &str, body: &Value) -> (StatusCode, Value) {
        let req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        let resp = self.router.clone().oneshot(req).await.expect("router");
        let status = resp.status();
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        let value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        (status, value)
    }

    async fn post_ok(&self, uri: &str, token: &str, body: &Value) -> Value {
        let (status, out) = self.post(uri, token, body).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {out}");
        out
    }

    async fn ingest(&self, token: &str, body: &Value) -> Value {
        self.post_ok("/api/v1/workflows/ingest", token, body).await
    }

    async fn add_step(&self, token: &str, name: &str, text: &str) -> Value {
        self.post_ok(
            "/api/v1/workflows/steps",
            token,
            &json!({"canonical_name": name, "step_text": text}),
        )
        .await
    }

    async fn evolve(&self, token: &str, parent: Uuid, content: &str) -> Value {
        self.post_ok(
            &format!("/api/v1/workflows/steps/{parent}/evolve"),
            token,
            &json!({"parent_id": parent, "content": content, "edge_type": "revises"}),
        )
        .await
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// The stdio MCP transport
// ─────────────────────────────────────────────────────────────────────────────

/// An app-role stdio MCP server keyed by `seed`, whose embedder counts every
/// text it generates for and stores through the production author-stamped
/// path.
async fn mcp_server(pool: &PgPool, seed: u8) -> (epigraph_mcp::server::EpiGraphMcpFull, Calls) {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let signer = epigraph_crypto::AgentSigner::from_bytes(&[seed; 32]).expect("signer");
    let calls: Calls = Arc::default();
    let counter = calls.clone();
    let embedder = epigraph_mcp::embed::McpEmbedder::new(plain.clone(), None)
        .with_scoped_pool(scoped.clone())
        .with_generator(Arc::new(move |_text: &str| {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok(vec![0.5_f32; DIM])
        }));
    let server = epigraph_mcp::server::EpiGraphMcpFull::new(plain, signer, embedder, false)
        .with_scoped_pool(scoped);
    (server, calls)
}

/// The stdio server's own agent, created by its first viewer resolution.
async fn stdio_agent(
    pool: &PgPool,
    server: &epigraph_mcp::server::EpiGraphMcpFull,
    seed: u8,
) -> Uuid {
    epigraph_mcp::tools::viewer::request_viewer(server, None)
        .await
        .expect("the stdio viewer");
    let key = epigraph_crypto::AgentSigner::from_bytes(&[seed; 32])
        .expect("signer")
        .public_key();
    sqlx::query_scalar("SELECT id FROM agents WHERE public_key = $1")
        .bind(key.as_slice())
        .fetch_one(pool)
        .await
        .expect("the stdio server's agent row")
}

fn tool_json(out: &rmcp::model::CallToolResult) -> Value {
    assert_ne!(
        out.is_error,
        Some(true),
        "the tool reported an error: {out:?}"
    );
    let text = out
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("a text result");
    serde_json::from_str(&text).expect("a JSON result")
}

async fn stdio_viewer(server: &epigraph_mcp::server::EpiGraphMcpFull) -> epigraph_db::Viewer {
    epigraph_mcp::tools::viewer::request_viewer(server, None)
        .await
        .expect("the stdio viewer")
}

async fn mcp_ingest(
    server: &epigraph_mcp::server::EpiGraphMcpFull,
    extraction: Value,
    embed: Option<bool>,
) -> Value {
    let mut params = json!({ "extraction": extraction });
    if let Some(embed) = embed {
        params["embed"] = json!(embed);
    }
    let params = serde_json::from_value(params).expect("the tool's parameters");
    let viewer = stdio_viewer(server).await;
    let out = epigraph_mcp::tools::workflow_ingest::ingest_workflow(server, &viewer, params, None)
        .await
        .unwrap_or_else(|e| panic!("ingest_workflow: {}", e.message));
    tool_json(&out)
}

async fn mcp_add_step(
    server: &epigraph_mcp::server::EpiGraphMcpFull,
    name: &str,
    text: &str,
) -> Value {
    let viewer = stdio_viewer(server).await;
    let out = epigraph_mcp::tools::step_ops::add_step(
        server,
        &viewer,
        epigraph_mcp::tools::step_ops::AddStepParams {
            canonical_name: name.to_string(),
            step_text: text.to_string(),
            position: None,
        },
        None,
    )
    .await
    .unwrap_or_else(|e| panic!("add_step: {}", e.message));
    tool_json(&out)
}

async fn mcp_evolve(
    server: &epigraph_mcp::server::EpiGraphMcpFull,
    parent: Uuid,
    content: &str,
) -> Value {
    let viewer = stdio_viewer(server).await;
    let out = epigraph_mcp::tools::evolve_step::evolve_step(
        server,
        &viewer,
        epigraph_mcp::tools::evolve_step::EvolveStepParams {
            parent_id: parent.to_string(),
            canonical_name: None,
            step_index: None,
            step_lineage_id: String::new(),
            content: content.to_string(),
            edge_type: "revises".to_string(),
            rationale: None,
            level: None,
        },
        None,
    )
    .await
    .unwrap_or_else(|e| panic!("evolve_step: {}", e.message));
    tool_json(&out)
}

async fn mcp_improve(
    server: &epigraph_mcp::server::EpiGraphMcpFull,
    parent: &str,
    extraction: Value,
) -> Value {
    let params =
        serde_json::from_value(json!({"parent_canonical_name": parent, "extraction": extraction}))
            .expect("the tool's parameters");
    let viewer = stdio_viewer(server).await;
    let out = epigraph_mcp::tools::workflow_ingest::improve_workflow_hierarchy(
        server, &viewer, params, None,
    )
    .await
    .unwrap_or_else(|e| panic!("improve_workflow_hierarchy: {}", e.message));
    tool_json(&out)
}

// ─────────────────────────────────────────────────────────────────────────────
// Payloads and harness reads
// ─────────────────────────────────────────────────────────────────────────────

/// One phase with one level-2 step carrying one operation atom. Every text
/// embeds `name`, so it is new to the graph for each `name`.
fn extraction(name: &str, generation: u32, parent: Option<&str>) -> Value {
    let mut source = json!({"canonical_name": name,
                            "goal": format!("workflow goal for {name} gen {generation}"),
                            "generation": generation, "metadata": {}});
    if let Some(p) = parent {
        source["parent_canonical_name"] = json!(p);
    }
    json!({
        "source": source,
        "thesis_derivation": "TopDown",
        "phases": [{"title": "Body", "summary": format!("{name} phase gen {generation}"),
                    "steps": [{"compound": format!("{name} step gen {generation}"),
                               "rationale": "ordered",
                               "operations": [format!("{name} operation gen {generation}")],
                               "generality": [], "confidence": 0.8}]}],
        "relationships": []
    })
}

async fn opt_out_of(pool: &PgPool, workflow: Uuid) -> bool {
    sqlx::query_scalar("SELECT embed_opt_out FROM workflows WHERE id = $1")
        .bind(workflow)
        .fetch_one(pool)
        .await
        .expect("the workflow's embed_opt_out")
}

async fn has_embedding(pool: &PgPool, claim: Uuid) -> bool {
    sqlx::query_scalar("SELECT embedding IS NOT NULL FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("the claim's embedding")
}

/// `(planned claims, of them embedded, goal embedded)` for workflow `wf`.
async fn plan_embeddings(pool: &PgPool, wf: Uuid) -> (i64, i64, bool) {
    let (all, embedded): (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE c.embedding IS NOT NULL) \
           FROM edges e JOIN claims c ON c.id = e.target_id \
          WHERE e.source_id = $1 AND e.relationship = 'executes'",
    )
    .bind(wf)
    .fetch_one(pool)
    .await
    .expect("plan embeddings");
    let goal: bool =
        sqlx::query_scalar("SELECT goal_embedding IS NOT NULL FROM workflows WHERE id = $1")
            .bind(wf)
            .fetch_one(pool)
            .await
            .expect("goal embedding");
    (all, embedded, goal)
}

/// What one `add_step` then `evolve_step` on workflow `name` did: the
/// embedder calls each made, the vector each stored, and each `embedded`.
#[derive(Debug, PartialEq, Eq)]
struct StepEmbeds {
    add_calls: usize,
    add_stored: bool,
    add_embedded: Value,
    evolve_calls: usize,
    evolve_stored: bool,
    evolve_embedded: Value,
}

impl StepEmbeds {
    fn none() -> Self {
        Self {
            add_calls: 0,
            add_stored: false,
            add_embedded: json!(false),
            evolve_calls: 0,
            evolve_stored: false,
            evolve_embedded: json!(false),
        }
    }

    fn one_each() -> Self {
        Self {
            add_calls: 1,
            add_stored: true,
            add_embedded: json!(true),
            evolve_calls: 1,
            evolve_stored: true,
            evolve_embedded: json!(true),
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// REST
// ─────────────────────────────────────────────────────────────────────────────

async fn rest_steps(pool: &PgPool, api: &Api, token: &str, name: &str) -> StepEmbeds {
    let start = calls(&api.calls);
    let added = api
        .add_step(token, name, &format!("{name} added step"))
        .await;
    let add_calls = calls(&api.calls) - start;
    let step = uuid_of(&added["step_claim_id"]);
    assert_eq!(added["already_present"], json!(false), "{added}");

    let start = calls(&api.calls);
    let evolved = api
        .evolve(token, step, &format!("{name} evolved step"))
        .await;
    let evolve_calls = calls(&api.calls) - start;
    let new_claim = uuid_of(&evolved["claim_id"]);
    StepEmbeds {
        add_calls,
        add_stored: has_embedding(pool, step).await,
        add_embedded: added["embedded"].clone(),
        evolve_calls,
        evolve_stored: has_embedding(pool, new_claim).await,
        evolve_embedded: evolved["embedded"].clone(),
    }
}

/// REST: after an `embed: false` ingest the row is opted out, and `add_step`
/// and `evolve_step` on it make no embedder call, store no vector and answer
/// `embedded: false`. Calibrated on the same router by a default ingest, whose
/// row is not opted out and on which the same two calls embed once each.
#[sqlx::test(migrations = "../../migrations")]
async fn rest_add_step_and_evolve_step_honour_the_ingest_opt_out(pool: PgPool) {
    let (h, _og) = fixture::seed_human_operator(&pool, "embed-opt-out-rest").await;
    let api = Api::prod_shaped(&pool).await;
    let token = common::mint_token_with_agent(WRITE_SCOPES, h);

    // Calibration: the default ingest embeds, and so do its steps.
    let start = calls(&api.calls);
    let on = api
        .ingest(&token, &extraction("acme-rest-opt-on", 0, None))
        .await;
    let on_wf = uuid_of(&on["workflow_id"]);
    assert!(
        calls(&api.calls) > start,
        "CALIBRATION: the default ingest embeds"
    );
    assert!(
        !opt_out_of(&pool, on_wf).await,
        "a default ingest has not opted out"
    );
    assert_eq!(
        rest_steps(&pool, &api, &token, "acme-rest-opt-on").await,
        StepEmbeds::one_each(),
        "CALIBRATION: on a default workflow add_step and evolve_step embed once each"
    );

    // The opt-out.
    let mut body = extraction("acme-rest-opt-off", 0, None);
    body["embed"] = json!(false);
    let start = calls(&api.calls);
    let off = api.ingest(&token, &body).await;
    let off_wf = uuid_of(&off["workflow_id"]);
    assert_eq!(
        calls(&api.calls) - start,
        0,
        "embed:false calls no embedder"
    );
    assert!(
        opt_out_of(&pool, off_wf).await,
        "embed:false is stored on the row"
    );
    assert_eq!(
        rest_steps(&pool, &api, &token, "acme-rest-opt-off").await,
        StepEmbeds::none(),
        "on an opted-out workflow add_step and evolve_step call no embedder and store nothing"
    );
}

/// REST: a new generation of an opted-out lineage inherits the flag and its
/// default ingest embeds nothing; a new generation of a default lineage does
/// not, and embeds (the calibration).
#[sqlx::test(migrations = "../../migrations")]
async fn rest_a_child_generation_keeps_the_opt_out(pool: PgPool) {
    let (h, _og) = fixture::seed_human_operator(&pool, "embed-opt-out-rest-child").await;
    let api = Api::prod_shaped(&pool).await;
    let token = common::mint_token_with_agent(WRITE_SCOPES, h);

    api.ingest(&token, &extraction("acme-rest-child-on", 0, None))
        .await;
    let start = calls(&api.calls);
    let on1 = api
        .ingest(
            &token,
            &extraction("acme-rest-child-on", 1, Some("acme-rest-child-on")),
        )
        .await;
    let on1_wf = uuid_of(&on1["workflow_id"]);
    assert!(
        !opt_out_of(&pool, on1_wf).await,
        "CALIBRATION: nothing to inherit"
    );
    assert!(
        calls(&api.calls) > start,
        "CALIBRATION: the child of a default lineage embeds"
    );
    let (all, embedded, goal) = plan_embeddings(&pool, on1_wf).await;
    assert!(
        all > 0 && embedded == all && goal,
        "CALIBRATION: {all} {embedded} {goal}"
    );

    let mut body = extraction("acme-rest-child-off", 0, None);
    body["embed"] = json!(false);
    api.ingest(&token, &body).await;
    let start = calls(&api.calls);
    let off1 = api
        .ingest(
            &token,
            &extraction("acme-rest-child-off", 1, Some("acme-rest-child-off")),
        )
        .await;
    let off1_wf = uuid_of(&off1["workflow_id"]);
    assert!(
        opt_out_of(&pool, off1_wf).await,
        "the child generation keeps the opt-out"
    );
    assert_eq!(
        calls(&api.calls) - start,
        0,
        "the child of an opted-out lineage calls no embedder, embed absent"
    );
    let (all, embedded, goal) = plan_embeddings(&pool, off1_wf).await;
    assert_eq!(
        (all > 0, embedded, goal),
        (true, 0, false),
        "no vector stored"
    );
    assert_eq!(
        rest_steps(&pool, &api, &token, "acme-rest-child-off").await,
        StepEmbeds::none(),
        "add_step and evolve_step on the child generation honour the inherited opt-out"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// stdio MCP
// ─────────────────────────────────────────────────────────────────────────────

async fn mcp_steps(
    pool: &PgPool,
    server: &epigraph_mcp::server::EpiGraphMcpFull,
    embeds: &Calls,
    name: &str,
) -> StepEmbeds {
    let start = calls(embeds);
    let added = mcp_add_step(server, name, &format!("{name} added step")).await;
    let add_calls = calls(embeds) - start;
    let step = uuid_of(&added["step_claim_id"]);
    assert_eq!(added["already_present"], json!(false), "{added}");

    let start = calls(embeds);
    let evolved = mcp_evolve(server, step, &format!("{name} evolved step")).await;
    let evolve_calls = calls(embeds) - start;
    let new_claim = uuid_of(&evolved["claim_id"]);
    StepEmbeds {
        add_calls,
        add_stored: has_embedding(pool, step).await,
        add_embedded: added["embedded"].clone(),
        evolve_calls,
        evolve_stored: has_embedding(pool, new_claim).await,
        evolve_embedded: evolved["embedded"].clone(),
    }
}

/// stdio MCP: the twin of
/// [`rest_add_step_and_evolve_step_honour_the_ingest_opt_out`], plus a new
/// generation through `improve_workflow_hierarchy`, which inherits the flag
/// and embeds nothing (calibrated by the default lineage's improve, which
/// embeds).
#[sqlx::test(migrations = "../../migrations")]
async fn mcp_add_step_evolve_step_and_improve_honour_the_ingest_opt_out(pool: PgPool) {
    let (h, _og) = fixture::seed_human_operator(&pool, "embed-opt-out-mcp").await;
    let (server, embeds) = mcp_server(&pool, 0xE5).await;
    let c = stdio_agent(&pool, &server, 0xE5).await;
    fixture::as_role(&pool, "epigraph_maintenance", move |mut conn| async move {
        sqlx::query("SELECT * FROM public.epigraph_link_operator($1, $2)")
            .bind(c)
            .bind(h)
            .execute(&mut *conn)
            .await
            .expect("link the stdio agent to its human");
        (conn, ())
    })
    .await;

    // Calibration: the default ingest embeds, and so do its steps and its
    // improved generation.
    let start = calls(&embeds);
    let on = mcp_ingest(&server, extraction("acme-mcp-opt-on", 0, None), None).await;
    let on_wf = uuid_of(&on["workflow_id"]);
    assert!(
        calls(&embeds) > start,
        "CALIBRATION: the default ingest embeds"
    );
    assert!(
        !opt_out_of(&pool, on_wf).await,
        "a default ingest has not opted out"
    );
    assert_eq!(
        mcp_steps(&pool, &server, &embeds, "acme-mcp-opt-on").await,
        StepEmbeds::one_each(),
        "CALIBRATION: on a default workflow add_step and evolve_step embed once each"
    );
    let start = calls(&embeds);
    let on1 = mcp_improve(
        &server,
        "acme-mcp-opt-on",
        extraction("acme-mcp-opt-on", 1, None),
    )
    .await;
    let on1_wf = uuid_of(&on1["workflow_id"]);
    assert!(
        !opt_out_of(&pool, on1_wf).await,
        "CALIBRATION: nothing to inherit"
    );
    assert!(
        calls(&embeds) > start,
        "CALIBRATION: the default lineage's improve embeds"
    );

    // The opt-out.
    let start = calls(&embeds);
    let off = mcp_ingest(
        &server,
        extraction("acme-mcp-opt-off", 0, None),
        Some(false),
    )
    .await;
    let off_wf = uuid_of(&off["workflow_id"]);
    assert_eq!(calls(&embeds) - start, 0, "embed:false calls no embedder");
    assert!(
        opt_out_of(&pool, off_wf).await,
        "embed:false is stored on the row"
    );
    assert_eq!(
        mcp_steps(&pool, &server, &embeds, "acme-mcp-opt-off").await,
        StepEmbeds::none(),
        "on an opted-out workflow add_step and evolve_step call no embedder and store nothing"
    );

    // A new generation keeps it.
    let start = calls(&embeds);
    let off1 = mcp_improve(
        &server,
        "acme-mcp-opt-off",
        extraction("acme-mcp-opt-off", 1, None),
    )
    .await;
    let off1_wf = uuid_of(&off1["workflow_id"]);
    assert!(
        opt_out_of(&pool, off1_wf).await,
        "the improved generation keeps the opt-out"
    );
    assert_eq!(calls(&embeds) - start, 0, "the improve calls no embedder");
    let (all, embedded, goal) = plan_embeddings(&pool, off1_wf).await;
    assert_eq!(
        (all > 0, embedded, goal),
        (true, 0, false),
        "no vector stored"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// A step claim an opted-out generation runs, re-added under a head that did not
// inherit the flag
// ─────────────────────────────────────────────────────────────────────────────

/// The step claim workflow `wf` executes (the one level-2 step of
/// [`extraction`]).
async fn step_of(pool: &PgPool, wf: Uuid) -> Uuid {
    sqlx::query_scalar(
        "SELECT c.id FROM edges e JOIN claims c ON c.id = e.target_id \
          WHERE e.source_id = $1 AND e.relationship = 'executes' \
            AND btrim(c.properties->>'level') = '2'",
    )
    .bind(wf)
    .fetch_one(pool)
    .await
    .expect("the workflow's step claim")
}

/// REST: a step claim is content-addressed per canonical name, so every
/// generation of a name shares it. Generation 1 of an opted-out name, linked to
/// a DIFFERENT lineage's row as its parent (the documented cross-lineage fork
/// shape), inherits that parent's `false` and becomes the head. `add_step` of
/// generation 0's step text on that head reuses generation 0's claim; the
/// opted-out generation 0 executes it, so it is not embedded. Calibrated on the
/// same head by a step no opted-out workflow runs, which embeds once.
#[sqlx::test(migrations = "../../migrations")]
async fn rest_add_step_does_not_embed_a_step_an_opted_out_generation_runs(pool: PgPool) {
    let (h, _og) = fixture::seed_human_operator(&pool, "embed-opt-out-rest-shared").await;
    let api = Api::prod_shaped(&pool).await;
    let token = common::mint_token_with_agent(WRITE_SCOPES, h);

    let mut body = extraction("acme-rest-shared", 0, None);
    body["embed"] = json!(false);
    let gen0 = uuid_of(&api.ingest(&token, &body).await["workflow_id"]);
    let shared = step_of(&pool, gen0).await;
    assert!(opt_out_of(&pool, gen0).await, "generation 0 opted out");
    api.ingest(&token, &extraction("acme-rest-fork-parent", 0, None))
        .await;
    let gen1 = uuid_of(
        &api.ingest(
            &token,
            &extraction("acme-rest-shared", 1, Some("acme-rest-fork-parent")),
        )
        .await["workflow_id"],
    );
    assert!(
        !opt_out_of(&pool, gen1).await,
        "SETUP: generation 1 inherits its cross-lineage parent's flag"
    );

    // Calibration: the head is not opted out, so a step no opted-out workflow
    // runs embeds.
    let start = calls(&api.calls);
    let fresh = api
        .add_step(&token, "acme-rest-shared", "acme-rest-shared fresh step")
        .await;
    assert_eq!(
        (
            calls(&api.calls) - start,
            fresh["embedded"].clone(),
            has_embedding(&pool, uuid_of(&fresh["step_claim_id"])).await
        ),
        (1, json!(true), true),
        "CALIBRATION: {fresh}"
    );

    let start = calls(&api.calls);
    let added = api
        .add_step(&token, "acme-rest-shared", "acme-rest-shared step gen 0")
        .await;
    assert_eq!(
        uuid_of(&added["workflow_id"]),
        gen1,
        "SETUP: the head: {added}"
    );
    assert_eq!(
        uuid_of(&added["step_claim_id"]),
        shared,
        "SETUP: the claim generation 0 runs is reused: {added}"
    );
    assert_eq!(
        (
            calls(&api.calls) - start,
            added["embedded"].clone(),
            has_embedding(&pool, shared).await
        ),
        (0, json!(false), false),
        "a step claim an opted-out generation runs is not embedded: {added}"
    );
}

/// stdio MCP: the twin of
/// [`rest_add_step_does_not_embed_a_step_an_opted_out_generation_runs`].
#[sqlx::test(migrations = "../../migrations")]
async fn mcp_add_step_does_not_embed_a_step_an_opted_out_generation_runs(pool: PgPool) {
    let (h, _og) = fixture::seed_human_operator(&pool, "embed-opt-out-mcp-shared").await;
    let (server, embeds) = mcp_server(&pool, 0xE6).await;
    let c = stdio_agent(&pool, &server, 0xE6).await;
    fixture::as_role(&pool, "epigraph_maintenance", move |mut conn| async move {
        sqlx::query("SELECT * FROM public.epigraph_link_operator($1, $2)")
            .bind(c)
            .bind(h)
            .execute(&mut *conn)
            .await
            .expect("link the stdio agent to its human");
        (conn, ())
    })
    .await;

    let gen0 = uuid_of(
        &mcp_ingest(&server, extraction("acme-mcp-shared", 0, None), Some(false)).await
            ["workflow_id"],
    );
    let shared = step_of(&pool, gen0).await;
    assert!(opt_out_of(&pool, gen0).await, "generation 0 opted out");
    mcp_ingest(&server, extraction("acme-mcp-fork-parent", 0, None), None).await;
    let gen1 = uuid_of(
        &mcp_ingest(
            &server,
            extraction("acme-mcp-shared", 1, Some("acme-mcp-fork-parent")),
            None,
        )
        .await["workflow_id"],
    );
    assert!(
        !opt_out_of(&pool, gen1).await,
        "SETUP: generation 1 inherits its cross-lineage parent's flag"
    );

    let start = calls(&embeds);
    let fresh = mcp_add_step(&server, "acme-mcp-shared", "acme-mcp-shared fresh step").await;
    assert_eq!(
        (
            calls(&embeds) - start,
            fresh["embedded"].clone(),
            has_embedding(&pool, uuid_of(&fresh["step_claim_id"])).await
        ),
        (1, json!(true), true),
        "CALIBRATION: {fresh}"
    );

    let start = calls(&embeds);
    let added = mcp_add_step(&server, "acme-mcp-shared", "acme-mcp-shared step gen 0").await;
    assert_eq!(
        uuid_of(&added["workflow_id"]),
        gen1,
        "SETUP: the head: {added}"
    );
    assert_eq!(
        uuid_of(&added["step_claim_id"]),
        shared,
        "SETUP: the claim generation 0 runs is reused: {added}"
    );
    assert_eq!(
        (
            calls(&embeds) - start,
            added["embedded"].clone(),
            has_embedding(&pool, shared).await
        ),
        (0, json!(false), false),
        "a step claim an opted-out generation runs is not embedded: {added}"
    );
}
