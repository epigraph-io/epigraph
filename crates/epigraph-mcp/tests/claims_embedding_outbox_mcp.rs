//! MCP `submit_claim` on the application role commits its claim together with
//! exactly one pending `embedding_generation` job naming it (migration 375,
//! backlog ccb47d69).
//!
//! The server holds only `epigraph_app` pools (NOSUPERUSER, NOBYPASSRLS); the
//! harness pool seeds and reads back. The job is written at the claim's COMMIT
//! by 375's deferred trigger, before the tool's post-commit inline embed, so
//! the job is there whether or not that embed lands; a job whose claim already
//! has a vector completes as an `already_embedded` skip in the drain.
//!
//! The payload is compared with the literal `epigraph-jobs`'s
//! `embedding_generation_payload_shape_is_pinned` pins as the serde form of
//! `EpiGraphJob::EmbeddingGeneration { claim_id }` (this crate does not link
//! `epigraph-jobs`; the HTTP half in `epigraph-api` deserializes it).
//!
//! Verified to fail without migration 375 (no job row).

#[path = "viewer_fixture.rs"]
mod fixture;

use std::sync::Arc;

use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::tools::claims::submit_claim;
use epigraph_mcp::types::SubmitClaimParams;
use sqlx::PgPool;
use uuid::Uuid;

/// An app-role stdio server whose embedder stores a fixed vector for any text.
async fn app_role_server(pool: &PgPool, seed: u8) -> EpiGraphMcpFull {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: this arm is vacuous"
    );
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let signer = epigraph_crypto::AgentSigner::from_bytes(&[seed; 32]).expect("signer");
    let embedder = epigraph_mcp::embed::McpEmbedder::new(plain.clone(), None)
        .with_scoped_pool(scoped.clone())
        .with_generator(Arc::new(|_text: &str| Ok(vec![0.01_f32; 1536])));
    EpiGraphMcpFull::new(plain, signer, embedder, /* read_only */ false).with_scoped_pool(scoped)
}

#[sqlx::test(migrations = "../../migrations")]
async fn submit_claim_commits_its_claim_and_exactly_one_pending_embedding_job(pool: PgPool) {
    let server = app_role_server(&pool, 0xC7).await;
    let viewer = epigraph_mcp::tools::viewer::request_viewer(&server, None)
        .await
        .expect("the stdio viewer");

    let out = submit_claim(
        &server,
        &viewer,
        SubmitClaimParams {
            content: "the outbox enqueues an embedding job at commit".to_string(),
            methodology: "direct_observation".to_string(),
            evidence_data: "observed in the outbox test".to_string(),
            evidence_type: "empirical".to_string(),
            confidence: 0.8,
            source_url: None,
            reasoning: None,
            labels: vec![],
            novelty_threshold: Some(0.0),
            visibility: None,
            group_id: None,
            dataset: None,
        },
        None,
    )
    .await
    .expect("submit_claim on the app role");
    assert_ne!(out.is_error, Some(true), "{out:?}");
    let text = out.content[0].as_text().expect("text").text.clone();
    let body: serde_json::Value = serde_json::from_str(&text).expect("json");
    let claim = Uuid::parse_str(body["claim_id"].as_str().expect("claim_id")).expect("uuid");

    let committed: i64 = sqlx::query_scalar("SELECT count(*) FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(&pool)
        .await
        .expect("count the claim");
    assert_eq!(committed, 1, "the claim is committed");

    let jobs: Vec<(String, String, i32, serde_json::Value)> = sqlx::query_as(
        "SELECT job_type::text, state::text, retry_count, payload FROM jobs \
          WHERE payload #>> '{EmbeddingGeneration,claim_id}' = $1::text",
    )
    .bind(claim)
    .fetch_all(&pool)
    .await
    .expect("read the claim's jobs");
    assert_eq!(
        jobs.len(),
        1,
        "submit_claim must leave exactly one embedding job for its claim: {jobs:?}"
    );
    let (job_type, state, retry, payload) = &jobs[0];
    assert_eq!(job_type, "embedding_generation");
    assert_eq!(state, "pending");
    assert_eq!(*retry, 0);
    assert_eq!(
        payload,
        &serde_json::json!({"EmbeddingGeneration": {"claim_id": claim.to_string()}}),
        "the payload is the serde shape of EpiGraphJob::EmbeddingGeneration"
    );
}
