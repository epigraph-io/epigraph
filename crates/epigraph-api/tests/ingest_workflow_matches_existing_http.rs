//! REST `POST /api/v1/workflows/ingest` matches a reworded goal to the
//! existing hierarchical workflow instead of minting a new lineage (backlog
//! 1e56802f), as `POST /api/v1/workflows` does since backlog 51d599a9
//! (`store_workflow_matches_existing_http.rs`) and MCP `ingest_workflow` does
//! with this change. All ask `epigraph_ingest_executor::matching_workflow_conn`.
//!
//! A recurring job that ingests its plan under a slightly reworded
//! canonical_name and goal used to fork a fresh generation-0 lineage on every
//! rewording, because only the store routes matched.
//!
//! # How the paraphrase is made similar in a test process
//!
//! The router's embedding service is [`WordSetEmbedder`], which derives the
//! vector from the goal's lower-cased words with a few stop words removed and
//! the rest sorted, so two wordings of one goal embed to the SAME vector
//! (cosine 1.0, the geometry a real embedder gives a close paraphrase), and an
//! unrelated goal to a pseudo-random one (cosine near 0). The similarity is
//! computed by pgvector over the stored `workflows.goal_embedding`, through
//! the real handler, on the application role. The service records every text
//! it embeds, so the tests can assert when NO goal text was sent to it.
//!
//! # Verified to fail
//!
//! On the code before this change the reworded ingest minted a second
//! lineage (two rows, `matched_existing` absent).
#![cfg(feature = "db")]

#[allow(dead_code)]
mod common;

#[path = "viewer_fixture.rs"]
mod fixture;

use std::sync::{Arc, Mutex};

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

const DIM: usize = 1536;
const STOP_WORDS: [&str; 6] = ["the", "a", "an", "to", "on", "of"];

/// A deterministic vector for `text` that depends only on its set of
/// non-stop words. FNV-1a over the sorted words seeds an xorshift64 stream;
/// each component is the stream's top 16 bits, centred.
fn goal_vector(text: &str) -> Vec<f32> {
    let lower = text.to_lowercase();
    let mut words: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty() && !STOP_WORDS.contains(w))
        // A real embedding hardly moves with a number, so none is counted.
        .filter(|w| !w.bytes().all(|b| b.is_ascii_digit()))
        .collect();
    words.sort_unstable();
    words.dedup();
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in words.join(" ").bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    let mut out = Vec::with_capacity(DIM);
    for _ in 0..DIM {
        h ^= h << 13;
        h ^= h >> 7;
        h ^= h << 17;
        let top = u16::try_from(h >> 48).expect("the top 16 bits fit a u16");
        out.push(f32::from(top) - 32_768.0);
    }
    out
}

/// Every text the embedding service was asked to embed.
type Texts = Arc<Mutex<Vec<String>>>;

/// The embedding service the router is built with: [`goal_vector`], recording
/// every text.
struct WordSetEmbedder(Texts);

#[async_trait::async_trait]
impl EmbeddingService for WordSetEmbedder {
    async fn generate(&self, text: &str) -> Result<Vec<f32>, EmbeddingError> {
        self.0.lock().expect("texts").push(text.to_string());
        Ok(goal_vector(text))
    }
    async fn batch_generate(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>, EmbeddingError> {
        let mut seen = self.0.lock().expect("texts");
        seen.extend(texts.iter().map(|t| (*t).to_string()));
        Ok(texts.iter().map(|t| goal_vector(t)).collect())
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

/// The router over an `epigraph_app` `ScopedPool` (as `bin/server.rs` builds
/// it), with [`WordSetEmbedder`] as its embedding service.
async fn app(pool: &PgPool) -> (axum::Router, Texts) {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let texts: Texts = Arc::default();
    let state = AppState::with_scoped_pool(scoped, ApiConfig::default())
        .with_dev_jwt_fallback()
        .with_embedding_service(Arc::new(WordSetEmbedder(texts.clone())));
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    (epigraph_api::routes::create_router(state), texts)
}

fn times(texts: &Texts, text: &str) -> usize {
    texts
        .lock()
        .expect("texts")
        .iter()
        .filter(|t| t.as_str() == text)
        .count()
}

async fn ingest(router: &axum::Router, agent: Uuid, body: &Value) -> (StatusCode, Value) {
    let token = common::mint_token_with_agent(&["claims:read", "claims:write"], agent);
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/workflows/ingest")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("router");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, value)
}

/// An ingest body: a one-step `WorkflowExtraction` for `canonical` and `goal`.
fn extraction(canonical: &str, goal: &str) -> Value {
    json!({
        "source": {
            "canonical_name": canonical,
            "goal": goal,
            "generation": 0,
            "authors": []
        },
        // Not the goal's text, so the goal's embedder calls are countable
        // apart from the thesis claim's.
        "thesis": format!("The plan: {goal}"),
        "thesis_derivation": "TopDown",
        "phases": [{
            "title": "Body",
            "summary": format!("body of {canonical}"),
            "steps": [{
                "compound": format!("check the queue depth for {canonical}"),
                "rationale": "the job reports it",
                "operations": [],
                "generality": [1],
                "confidence": 0.8
            }]
        }],
        "relationships": []
    })
}

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(pool)
        .await
        .expect("count")
}

async fn rows_named(pool: &PgPool, canonical: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM workflows WHERE canonical_name = $1")
        .bind(canonical)
        .fetch_one(pool)
        .await
        .expect("count rows")
}

/// A reworded goal under a new canonical_name lands on the existing lineage
/// and stores nothing; `force_new` mints anyway; an unrelated goal mints; the
/// identical ingest stays the ingest's own idempotent no-op.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reworded_ingest_returns_the_existing_workflow_and_mints_nothing(pool: PgPool) {
    let (caller, _) = fixture::seed_agent_with_group(&pool, "ingest-match-caller").await;
    let (router, _texts) = app(&pool).await;
    let tag = Uuid::new_v4().simple().to_string();
    let name = format!("sync-health-{tag}");
    let goal = format!("Check the health of the inbox sync {tag}");
    let reworded_name = format!("inbox-sync-health-check-{tag}");
    let reworded_goal = format!("Check inbox sync health {tag}");

    let (status, original) = ingest(&router, caller, &extraction(&name, &goal)).await;
    assert_eq!(status, StatusCode::OK, "{original}");
    assert_eq!(original["matched_existing"], false, "{original}");

    let workflows_before = count(&pool, "SELECT count(*) FROM workflows").await;
    let claims_before = count(&pool, "SELECT count(*) FROM claims").await;

    let (status, matched) =
        ingest(&router, caller, &extraction(&reworded_name, &reworded_goal)).await;
    assert_eq!(status, StatusCode::OK, "{matched}");
    assert_eq!(matched["matched_existing"], true, "{matched}");
    assert_eq!(matched["workflow_id"], original["workflow_id"], "{matched}");
    assert_eq!(matched["canonical_name"], name.as_str(), "{matched}");
    assert_eq!(matched["goal"], goal.as_str(), "{matched}");
    assert_eq!(matched["claims_ingested"], 0, "{matched}");
    assert_eq!(matched["already_ingested"], false, "{matched}");
    assert!(
        matched["similarity"].as_f64().expect("similarity") >= 0.90,
        "{matched}"
    );
    let hint = matched["hint"].as_str().expect("hint");
    assert!(
        hint.contains("improve_workflow_hierarchy") && hint.contains("/workflows/ingest"),
        "{hint}"
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM workflows").await,
        workflows_before,
        "no workflow row was minted"
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM claims").await,
        claims_before,
        "no claim was written"
    );
    assert_eq!(rows_named(&pool, &reworded_name).await, 0);

    // The identical ingest stays the ingest's idempotent no-op.
    let (status, again) = ingest(&router, caller, &extraction(&name, &goal)).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["already_ingested"], true, "{again}");
    assert_eq!(again["matched_existing"], false, "{again}");
    assert_eq!(rows_named(&pool, &name).await, 1);

    // force_new mints the reworded lineage.
    let mut forced = extraction(&reworded_name, &reworded_goal);
    forced["force_new"] = json!(true);
    let (status, minted) = ingest(&router, caller, &forced).await;
    assert_eq!(status, StatusCode::OK, "{minted}");
    assert_eq!(minted["matched_existing"], false, "{minted}");
    assert_ne!(minted["workflow_id"], original["workflow_id"], "{minted}");
    assert_eq!(rows_named(&pool, &reworded_name).await, 1);

    // An unrelated goal is not a match.
    let unrelated_name = format!("grant-pipeline-{tag}");
    let (status, other) = ingest(
        &router,
        caller,
        &extraction(
            &unrelated_name,
            &format!("Summarize the weekly grant pipeline {tag}"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{other}");
    assert_eq!(other["matched_existing"], false, "{other}");
    assert_eq!(rows_named(&pool, &unrelated_name).await, 1);
}

/// No goal text reaches the embedder for an ingest that cannot match: one of
/// an existing canonical_name (a re-ingest), or one with `embed: false`.
/// `embed: false` therefore also mints, never matches. An explicit
/// `parent_canonical_name` names its lineage and is never redirected.
#[sqlx::test(migrations = "../../migrations")]
async fn an_ingest_that_cannot_match_sends_no_goal_to_the_embedder(pool: PgPool) {
    let (caller, _) = fixture::seed_agent_with_group(&pool, "ingest-match-quiet").await;
    let (router, texts) = app(&pool).await;
    let tag = Uuid::new_v4().simple().to_string();
    let name = format!("nightly-digest-{tag}");
    let goal = format!("Summarize the nightly digest of open items {tag}");

    let (status, original) = ingest(&router, caller, &extraction(&name, &goal)).await;
    assert_eq!(status, StatusCode::OK, "{original}");
    // Exactly once: the vector the match computed is the one stored as the
    // new row's goal embedding, not a second embedding of the same goal.
    let after_first = times(&texts, &goal);
    assert_eq!(
        after_first, 1,
        "a minting ingest embeds its goal exactly once (match and store share it)"
    );

    // A re-ingest of the existing name: no goal embedding for a match.
    let (status, again) = ingest(&router, caller, &extraction(&name, &goal)).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["already_ingested"], true, "{again}");
    assert_eq!(
        times(&texts, &goal),
        after_first,
        "a re-ingest of an existing name sent its goal to the embedder"
    );

    // embed:false under a new name with a reworded goal: no embedder call at
    // all, and so no match; a new lineage.
    let quiet_name = format!("nightly-digest-quiet-{tag}");
    let mut quiet = extraction(
        &quiet_name,
        &format!("Summarize nightly digest of open items {tag}"),
    );
    quiet["embed"] = json!(false);
    let total_before = texts.lock().expect("texts").len();
    let (status, quiet) = ingest(&router, caller, &quiet).await;
    assert_eq!(status, StatusCode::OK, "{quiet}");
    assert_eq!(quiet["matched_existing"], false, "{quiet}");
    assert_eq!(rows_named(&pool, &quiet_name).await, 1);
    assert_eq!(
        texts.lock().expect("texts").len(),
        total_before,
        "embed:false sent text to the embedder"
    );

    // A fork that names its parent lineage is never redirected.
    let fork_name = format!("nightly-digest-fork-{tag}");
    let mut fork = extraction(&fork_name, &goal);
    fork["source"]["generation"] = json!(1);
    fork["source"]["parent_canonical_name"] = json!(name);
    let (status, forked) = ingest(&router, caller, &fork).await;
    assert_eq!(status, StatusCode::OK, "{forked}");
    assert_eq!(forked["matched_existing"], false, "{forked}");
    assert_eq!(rows_named(&pool, &fork_name).await, 1);
}

/// A request the ingest itself refuses is refused, never answered with a
/// match: an author `agent_id` (workflow authors are name-derived only), blank
/// claim content (`InvalidContent`) and a plan with no claims
/// (`EmptyGeneration`). Each reworded payload is refused with the same answer
/// as with `force_new: true`, where the walk itself refuses it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_refused_request_is_not_answered_with_a_match(pool: PgPool) {
    let (caller, _) = fixture::seed_agent_with_group(&pool, "ingest-match-refused").await;
    let (router, _texts) = app(&pool).await;
    let tag = Uuid::new_v4().simple().to_string();
    let goal = format!("Verify the nightly backup restored cleanly {tag}");
    let (status, first) = ingest(
        &router,
        caller,
        &extraction(&format!("backup-check-{tag}"), &goal),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first}");

    let mut bad = extraction(
        &format!("backup-check-reworded-{tag}"),
        &format!("Verify nightly backup restored cleanly {tag}"),
    );
    bad["source"]["authors"] = json!([{"name": "A Designer", "agent_id": Uuid::new_v4()}]);
    let (status, refused) = ingest(&router, caller, &bad).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "an agent_id author must be refused, not matched: {refused}"
    );

    // Blank step content and an empty plan, each under a new name with a goal
    // reworded from the existing lineage's: refused as the walk refuses them.
    let reworded = format!("Verify nightly backup restored cleanly {tag}");
    let mut blank = extraction(&format!("backup-check-blank-{tag}"), &reworded);
    blank["phases"][0]["steps"][0]["compound"] = json!("   ");
    let mut empty = extraction(&format!("backup-check-empty-{tag}"), &reworded);
    empty["thesis"] = Value::Null;
    empty["phases"] = json!([]);
    for (what, payload, needle) in [
        ("blank step content", blank, "blank claim content"),
        ("an empty plan", empty, "empty workflow generation"),
    ] {
        let (status, refused) = ingest(&router, caller, &payload).await;
        let mut forced = payload.clone();
        forced["force_new"] = json!(true);
        let (forced_status, forced) = ingest(&router, caller, &forced).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{what} must be refused, not matched: {refused}"
        );
        assert_eq!(forced_status, StatusCode::BAD_REQUEST, "{what}: {forced}");
        assert_eq!(
            refused, forced,
            "{what}: the match path refuses as the walk does"
        );
        assert!(refused.to_string().contains(needle), "{what}: {refused}");
    }
    assert_eq!(
        rows_named(&pool, &format!("backup-check-blank-{tag}")).await,
        0
    );
    assert_eq!(
        rows_named(&pool, &format!("backup-check-empty-{tag}")).await,
        0
    );
}

/// The ingest matches only in the tenancy it DECLARES: a rewording of the
/// caller's own private plan declared public (in the caller's group) is not
/// matched to the private plan, though the caller reads it, and mints a public
/// lineage; a further rewording declared public lands on THAT public lineage.
#[sqlx::test(migrations = "../../migrations")]
async fn a_declared_ingest_matches_only_in_its_declared_tenancy(pool: PgPool) {
    let (caller, own) = fixture::seed_agent_with_group(&pool, "ingest-match-tenancy").await;
    let (router, _texts) = app(&pool).await;
    let tag = Uuid::new_v4().simple().to_string();

    let (status, private) = ingest(
        &router,
        caller,
        &extraction(
            &format!("preview-prune-{tag}"),
            &format!("Prune the stale preview deployments {tag}"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{private}");
    assert_eq!(private["matched_existing"], false, "{private}");
    assert_eq!(
        tenancy_of(&pool, &private["workflow_id"]).await.0,
        "group",
        "the undeclared plan is private"
    );

    let public_name = format!("preview-prune-public-{tag}");
    let mut public = extraction(
        &public_name,
        &format!("Prune stale preview deployments {tag}"),
    );
    public["tenancy"] = json!({"visibility": "public", "owner_group_id": own});
    let (status, minted) = ingest(&router, caller, &public).await;
    assert_eq!(status, StatusCode::OK, "{minted}");
    assert_eq!(
        minted["matched_existing"], false,
        "a public ingest was redirected onto the caller's private plan: {minted}"
    );
    assert_ne!(minted["workflow_id"], private["workflow_id"], "{minted}");
    assert_eq!(rows_named(&pool, &public_name).await, 1);
    assert_eq!(
        tenancy_of(&pool, &minted["workflow_id"]).await,
        ("public".to_string(), own)
    );

    let again_name = format!("preview-prune-public-again-{tag}");
    let mut again = extraction(
        &again_name,
        &format!("Prune the stale preview deployments {tag}"),
    );
    again["tenancy"] = json!({"visibility": "public", "owner_group_id": own});
    let (status, matched) = ingest(&router, caller, &again).await;
    assert_eq!(status, StatusCode::OK, "{matched}");
    assert_eq!(matched["matched_existing"], true, "{matched}");
    assert_eq!(matched["workflow_id"], minted["workflow_id"], "{matched}");
    assert_eq!(rows_named(&pool, &again_name).await, 0);
}

async fn tenancy_of(pool: &PgPool, wf: &Value) -> (String, Uuid) {
    let id: Uuid = wf.as_str().expect("workflow_id").parse().expect("uuid");
    sqlx::query_as("SELECT visibility::text, owner_group_id FROM workflows WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("tenancy")
}

/// Two goals that differ only in their date are two plans, though they embed
/// to the same vector here; the same date worded another way is one plan
/// (backlog b8dfc935).
#[sqlx::test(migrations = "../../migrations")]
async fn ingests_that_differ_in_a_date_are_different_lineages(pool: PgPool) {
    let (caller, _) = fixture::seed_agent_with_group(&pool, "ingest-match-dates").await;
    let (router, _texts) = app(&pool).await;
    let mut answers = Vec::new();
    for (name, goal) in [
        ("shed-a", "Tidy the garden shed on 2026-10-22"),
        ("shed-b", "Tidy the garden shed on 2026-10-29"),
        ("shed-c", "On 2026/10/29, tidy garden shed"),
    ] {
        let (status, answer) = ingest(&router, caller, &extraction(name, goal)).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        answers.push(answer);
    }
    assert_eq!(answers[1]["matched_existing"], false, "{}", answers[1]);
    assert_ne!(answers[1]["workflow_id"], answers[0]["workflow_id"]);
    assert_eq!(answers[2]["matched_existing"], true, "{}", answers[2]);
    assert_eq!(answers[2]["workflow_id"], answers[1]["workflow_id"]);
}
