//! POST /api/v1/submit/packet must NOT embed telemetry-shaped claims: a
//! claim labelled `telemetry`, or one whose `properties.event` is any non-null
//! value. Embedding sentence-shaped operational events like "Container X
//! exited code 0 after Yms" has no semantic value and costs an embedding call
//! per event; the host signs them only for tamper-evidence on container
//! lifecycle.
//!
//! The rule is `epigraph_db::is_telemetry_shaped`, the Rust twin of the
//! `EMBEDDABLE_POPULATION` SQL predicate the maintenance enumerator uses, so
//! the write path never embeds a claim the backfill would leave alone. It is
//! deliberately NOT a list of known event names: an event a host starts
//! emitting tomorrow is telemetry by shape (backlog d323bc31).
//!
//! Regression guard: removing the skip-check in `submit.rs` would resume
//! ~thousands of wasted embedding calls per day from the host orchestrator.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use epigraph_api::{create_router, state::AppState, ApiConfig};
use epigraph_embeddings::{EmbeddingConfig, EmbeddingService, MockProvider};
use http_body_util::BodyExt;
use serde_json::json;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

/// A token whose principal is `principal`, the packet's author.
///
/// The author, not a random principal: the post-commit embed is stored on the
/// CALLER's viewer (the authority that wrote the claim), and the claim is owned
/// by the author's personal group. A caller with no writable membership there
/// could not have written the claim on a stamped server at all.
fn test_bearer_token(principal: Uuid) -> String {
    use epigraph_api::oauth::JwtConfig;
    let jwt_config = JwtConfig::from_secret(b"epigraph-dev-secret-change-in-production!!");
    // PR-02 binds every authenticated principal to an `agents.id`; PR-06's
    // `ViewerExtractor` refuses an agentless token with 401 before the handler.
    let (token, _) = jwt_config
        .issue_access_token(
            principal,
            vec!["claims:write".to_string(), "epigraph:write".to_string()],
            "service",
            Some(principal),
            Some(principal),
            chrono::Duration::seconds(300),
            epigraph_auth::AccessTokenBinding::NONE,
        )
        .expect("issue_access_token");
    token
}

async fn submit_packet_with_properties(
    pool: PgPool,
    content: &str,
    properties: Option<serde_json::Value>,
) -> Uuid {
    submit_packet_with(pool, content, properties, &[]).await
}

/// [`submit_packet_with_properties`] that also sets `claim.labels`.
async fn submit_packet_with(
    pool: PgPool,
    content: &str,
    properties: Option<serde_json::Value>,
    labels: &[&str],
) -> Uuid {
    let provider = MockProvider::new(EmbeddingConfig::local(1536));
    let service: Arc<dyn EmbeddingService> = Arc::new(provider);
    let state = AppState::with_db(pool.clone(), ApiConfig::default())
        .with_dev_jwt_fallback()
        .with_embedding_service(service.clone());
    let app = create_router(state);

    let agent_id = Uuid::new_v4();
    // Public key must be unique across agents — derive from the UUID so each
    // call to this helper inserts a distinct row.
    let mut public_key = [0u8; 32];
    public_key[..16].copy_from_slice(agent_id.as_bytes());
    sqlx::query("INSERT INTO agents (id, public_key) VALUES ($1, $2)")
        .bind(agent_id)
        .bind(public_key.as_slice())
        .execute(&pool)
        .await
        .unwrap();
    // Provision the personal group BEFORE the request, as the token mint does
    // in production (PR-02), so the caller's viewer can write the claim's
    // owner group when the request arrives.
    epigraph_db::ClaimRepository::personal_group_of_pool(&pool, agent_id)
        .await
        .expect("provision the agent's personal group");

    let evidence_content = "host observation";
    let evidence_hash = epigraph_crypto::ContentHasher::to_hex(
        &epigraph_crypto::ContentHasher::hash(evidence_content.as_bytes()),
    );

    let mut claim = json!({
        "content": content,
        "initial_truth": 0.99,
        "agent_id": agent_id,
    });
    if let Some(p) = properties {
        claim["properties"] = p;
    }
    if !labels.is_empty() {
        claim["labels"] = json!(labels);
    }

    let body = json!({
        "claim": claim,
        "evidence": [{
            "content_hash": evidence_hash,
            "evidence_type": {
                "type": "observation",
                "observed_at": chrono::Utc::now(),
                "method": "test",
                "location": null
            },
            "raw_content": evidence_content,
            "signature": null
        }],
        "reasoning_trace": {
            "methodology": "deductive",
            "inputs": [{"type": "evidence", "index": 0}],
            "confidence": 0.99,
            "explanation": "test",
            "signature": null
        },
        "signature": "0".repeat(128)
    });

    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/submit/packet")
        .header(header::CONTENT_TYPE, "application/json")
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", test_bearer_token(agent_id)),
        )
        .body(Body::from(body.to_string()))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        status,
        StatusCode::CREATED,
        "submit_packet should succeed; body: {}",
        String::from_utf8_lossy(&bytes)
    );

    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    v["claim_id"].as_str().unwrap().parse().unwrap()
}

#[sqlx::test(migrations = "../../migrations")]
async fn submit_packet_skips_embedding_for_container_exited(pool: PgPool) {
    let claim_id = submit_packet_with_properties(
        pool.clone(),
        "Container epiclaw-sched-foo exited code 0 after 12345ms",
        Some(json!({
            "event": "container_exited",
            "exit_code": 0,
            "duration_ms": 12345_i64
        })),
    )
    .await;

    let has_embedding: bool =
        sqlx::query_scalar("SELECT embedding IS NOT NULL FROM claims WHERE id = $1")
            .bind(claim_id)
            .fetch_one(&pool)
            .await
            .unwrap();

    assert!(
        !has_embedding,
        "claim {claim_id} is host-provenance telemetry (event=container_exited); \
         embedding should be SKIPPED but column is populated"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn submit_packet_skips_embedding_for_all_known_telemetry_events(pool: PgPool) {
    for event in [
        "container_spawned",
        "container_exited",
        "agent_output",
        "task_scheduled",
        "task_executed",
        "message_received",
        "message_sent",
    ] {
        let claim_id = submit_packet_with_properties(
            pool.clone(),
            &format!("telemetry: {event}"),
            Some(json!({"event": event})),
        )
        .await;

        let has_embedding: bool =
            sqlx::query_scalar("SELECT embedding IS NOT NULL FROM claims WHERE id = $1")
                .bind(claim_id)
                .fetch_one(&pool)
                .await
                .unwrap();

        assert!(
            !has_embedding,
            "claim with properties.event = {event:?} should not be embedded \
             (host-telemetry skip)"
        );
    }
}

async fn has_embedding(pool: &PgPool, claim_id: Uuid) -> bool {
    sqlx::query_scalar("SELECT embedding IS NOT NULL FROM claims WHERE id = $1")
        .bind(claim_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrations = "../../migrations")]
async fn submit_packet_still_embeds_non_telemetry_claims(pool: PgPool) {
    // No properties.event and no `telemetry` label → embed as normal. This
    // guards against an overly broad skip rule that would silently drop
    // embeddings for ordinary claims.
    let claim_id = submit_packet_with(
        pool.clone(),
        "An ordinary knowledge claim that should be embedded",
        Some(json!({"kind": "note"})),
        &["hypothesis", "telemetry-adjacent"],
    )
    .await;
    assert!(
        has_embedding(&pool, claim_id).await,
        "ordinary claim {claim_id} (no properties.event, no `telemetry` label) \
         should be embedded"
    );

    // An explicit JSON null under `event` is no event: the SQL predicate's
    // `(properties->>'event') IS NULL` holds for it, so the write path must
    // embed it too or the two halves of the rule disagree.
    let claim_id_null_event = submit_packet_with(
        pool.clone(),
        "A claim whose event key is explicitly null",
        Some(json!({"event": null})),
        &[],
    )
    .await;
    assert!(
        has_embedding(&pool, claim_id_null_event).await,
        "claim {claim_id_null_event} with properties.event = null should be embedded"
    );
}

/// Backlog d323bc31: the skip is the population rule, not a list of known
/// event names. An event value no host emits today is still telemetry-shaped.
#[sqlx::test(migrations = "../../migrations")]
async fn submit_packet_skips_embedding_for_an_unlisted_event(pool: PgPool) {
    let claim_id = submit_packet_with(
        pool.clone(),
        "telemetry: some future host event",
        Some(json!({"event": "some_future_event"})),
        &[],
    )
    .await;
    assert!(
        !has_embedding(&pool, claim_id).await,
        "claim {claim_id} carries properties.event = \"some_future_event\"; it is \
         outside the embedded population and must not be embedded"
    );
}

/// Backlog d323bc31: the `telemetry` label alone puts a claim outside the
/// embedded population, with no `properties.event` at all.
#[sqlx::test(migrations = "../../migrations")]
async fn submit_packet_skips_embedding_for_a_telemetry_label_without_event(pool: PgPool) {
    let claim_id = submit_packet_with(
        pool.clone(),
        "A labelled telemetry claim that carries no event property",
        None,
        &["telemetry", "src:host"],
    )
    .await;
    assert!(
        !has_embedding(&pool, claim_id).await,
        "claim {claim_id} is labelled `telemetry`; it is outside the embedded \
         population and must not be embedded"
    );
}
