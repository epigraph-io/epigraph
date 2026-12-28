#![cfg(feature = "db")]
//! `POST /api/v1/search/semantic` against `POST /api/v1/recall` on one seeded
//! corpus (backlog 29b93cd6): the overlap@10 and latency report a ruling on
//! rebasing or retiring the former needs, and two of the differences
//! that make the two operations distinct.
//!
//! The report test prints; run it with `-- --nocapture`. Its numbers are
//! synthetic: 120 short claims, a bag-of-words embedder and in-process calls,
//! so latency excludes the network and the embedding provider. The same query
//! set runs against a real corpus with `scripts/recall_route_ab.py --candidate
//! semantic`. The routes are not required to agree, so no overlap threshold is
//! asserted: what is asserted is that the measurement means something.

mod common;

#[path = "viewer_fixture.rs"]
mod fixture;

use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Arc;
use std::time::Instant;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use epigraph_api::embedding_restore::EmbeddingProviderKind;
use epigraph_api::{create_router, ApiConfig, AppState};
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_embeddings::{EmbeddingError, EmbeddingService, TokenUsage};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const QUERIES: &str = include_str!("../../../scripts/recall_compare_queries.txt");
const CORPUS: &str = include_str!("fixtures/recall_compare_corpus.txt");
const RECALL: &str = "/api/v1/recall";
const SEMANTIC: &str = "/api/v1/search/semantic";
const DIM: usize = 1536;
const K: usize = 10;

/// Hashed bag of words, unit length: five-letter word prefixes, so texts that
/// share words are near each other, plus lightly weighted letter trigrams, so
/// texts that share no word still have distinct distances. Without the
/// trigrams most of a page would be claims tied at similarity 0, and the
/// overlap would measure how each route breaks ties.
fn bag_of_words(text: &str) -> Vec<f32> {
    let mut v = vec![0.0f32; DIM];
    let mut add = |feature: String, weight: f32| {
        let mut h = DefaultHasher::new();
        feature.hash(&mut h);
        v[(h.finish() % DIM as u64) as usize] += weight;
    };
    for word in text
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.len() > 2)
    {
        let letters: Vec<char> = word.chars().collect();
        add(letters.iter().take(5).collect(), 1.0);
        for trigram in letters.windows(3) {
            add(format!("3:{}", trigram.iter().collect::<String>()), 0.2);
        }
    }
    let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    assert!(norm > 0.0, "no words to embed in {text:?}");
    v.iter().map(|x| x / norm).collect()
}

struct BagOfWords;

#[async_trait::async_trait]
impl EmbeddingService for BagOfWords {
    async fn generate(&self, text: &str) -> Result<Vec<f32>, EmbeddingError> {
        Ok(bag_of_words(text))
    }
    async fn batch_generate(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>, EmbeddingError> {
        Ok(texts.iter().map(|t| bag_of_words(t)).collect())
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

/// The router on the application role. The provider is declared as the one that
/// owns the claims column: with any other, recall drops its dense leg while
/// `/search/semantic` still ranks by the vector, and the comparison is void.
async fn router(pool: &PgPool) -> Router {
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let raw = fixture::downgraded_pool(pool, "epigraph_app").await;
    let mut state = AppState::with_db(raw, ApiConfig::default())
        .with_dev_jwt_fallback()
        .with_embedding_service(Arc::new(BagOfWords))
        .with_embedding_provider(EmbeddingProviderKind::OpenAi);
    state.scoped = Some(scoped);
    create_router(state)
}

async fn seed_embedded(pool: &PgPool, agent: Uuid, content: &str) -> Uuid {
    let id = fixture::seed_public_claim(pool, agent, content).await;
    let vec = epigraph_db::pgvector_literal(&bag_of_words(content));
    fixture::set_claim_embedding(pool, id, &vec).await;
    id
}

/// One 200 answer: its claim ids in rank order, the body, and milliseconds.
async fn ask(router: &Router, token: &str, path: &str, body: &Value) -> (Vec<String>, Value, f64) {
    let req = Request::post(path)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let start = Instant::now();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let ms = start.elapsed().as_secs_f64() * 1000.0;
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(status, StatusCode::OK, "{path} {body}: {text}");
    let answer: Value = serde_json::from_str(&text).expect("JSON body");
    let ids = answer["results"]
        .as_array()
        .unwrap_or_else(|| panic!("{path}: no results array: {answer}"))
        .iter()
        .map(|r| r["claim_id"].as_str().expect("claim_id").to_string())
        .collect();
    (ids, answer, ms)
}

/// Median and nearest-rank p95.
fn median_p95(mut ms: Vec<f64>) -> (f64, f64) {
    ms.sort_by(f64::total_cmp);
    let rank = |p: f64| ms[((p * ms.len() as f64).ceil() as usize).max(1) - 1];
    (rank(0.5), rank(0.95))
}

/// Runs the fixed queries through both routes and prints the report.
#[sqlx::test(migrations = "../../migrations")]
async fn overlap_and_latency_report_over_the_fixed_query_set(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "search-vs-recall").await;
    for content in CORPUS.lines() {
        seed_embedded(&pool, agent, content).await;
    }
    let queries: Vec<&str> = QUERIES
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    assert_eq!(queries.len(), 30, "the fixed query set");

    let router = router(&pool).await;
    let token = common::mint_token_with_agent(&["claims:read"], agent);
    let (mut overlaps, mut top1_same) = (Vec::new(), 0);
    let (mut semantic_ms, mut recall_ms) = (Vec::new(), Vec::new());
    for (i, q) in queries.iter().enumerate() {
        let semantic_body = json!({ "query": q, "limit": K });
        // No belief gate: /search/semantic has none, so this compares ranking.
        let recall_body = json!({ "query": q, "limit": K, "min_truth": 0.0 });
        // One discarded call each, then the first-measured route alternates.
        ask(&router, &token, SEMANTIC, &semantic_body).await;
        ask(&router, &token, RECALL, &recall_body).await;
        let (semantic, recall) = if i % 2 == 0 {
            let s = ask(&router, &token, SEMANTIC, &semantic_body).await;
            (s, ask(&router, &token, RECALL, &recall_body).await)
        } else {
            let r = ask(&router, &token, RECALL, &recall_body).await;
            (ask(&router, &token, SEMANTIC, &semantic_body).await, r)
        };
        assert!(
            recall.1.get("n_total_candidates").is_some(),
            "{q:?}: recall answered from its lexical leg alone, so nothing here compares the \
             routes: {}",
            recall.1
        );
        assert_eq!(semantic.0.len(), K, "{q:?}: a full semantic page");
        assert_eq!(recall.0.len(), K, "{q:?}: a full recall page");
        let a: HashSet<&String> = semantic.0.iter().collect();
        let shared = recall.0.iter().filter(|id| a.contains(id)).count();
        assert!(shared > 0, "{q:?}: the pages share no claim");
        overlaps.push(shared as f64 / K as f64);
        top1_same += usize::from(semantic.0[0] == recall.0[0]);
        semantic_ms.push(semantic.2);
        recall_ms.push(recall.2);
    }

    let mean = overlaps.iter().sum::<f64>() / overlaps.len() as f64;
    let min = overlaps.iter().copied().fold(f64::INFINITY, f64::min);
    let identical = overlaps.iter().filter(|o| **o == 1.0).count();
    let (s50, s95) = median_p95(semantic_ms);
    let (r50, r95) = median_p95(recall_ms);
    println!(
        "REPORT /search/semantic vs /api/v1/recall: {} queries, {} seeded claims\n\
         REPORT overlap@{K}: mean {mean:.3}, min {min:.1}, same set {identical}, \
         same top hit {top1_same}\n\
         REPORT latency ms (in process): semantic median {s50:.1} p95 {s95:.1}; \
         recall median {r50:.1} p95 {r95:.1}",
        queries.len(),
        CORPUS.lines().count(),
    );
}

/// What each route alone does with the same claims at its defaults: recall
/// finds a claim with no embedding by its words and drops one below
/// `min_truth`; semantic search does neither. A change that made either
/// difference disappear would make the comparison above answer a different
/// question, and changes what a caller moved between the routes would get.
#[sqlx::test(migrations = "../../migrations")]
async fn each_route_serves_claims_the_other_does_not(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "search-vs-recall-diff").await;
    let both = seed_embedded(&pool, agent, "quorvalium lattice, the plain note").await;
    let unembedded =
        fixture::seed_public_claim(&pool, agent, "quorvalium lattice, never embedded").await;
    let doubted = seed_embedded(&pool, agent, "quorvalium lattice, the doubted note").await;
    sqlx::query("UPDATE claims SET truth_value = 0.05 WHERE id = $1")
        .bind(doubted)
        .execute(&pool)
        .await
        .expect("lower the truth value");

    let router = router(&pool).await;
    let token = common::mint_token_with_agent(&["claims:read"], agent);
    let body = json!({ "query": "quorvalium lattice" });
    let served = |ids: Vec<String>| ids.into_iter().collect::<HashSet<_>>();
    let ids = |claims: &[Uuid]| claims.iter().map(Uuid::to_string).collect::<HashSet<_>>();

    let (semantic, ..) = ask(&router, &token, SEMANTIC, &body).await;
    assert_eq!(served(semantic), ids(&[both, doubted]), "semantic search");
    let (recall, envelope, _) = ask(&router, &token, RECALL, &body).await;
    assert!(envelope.get("n_total_candidates").is_some(), "{envelope}");
    assert_eq!(served(recall), ids(&[both, unembedded]), "recall");
}
