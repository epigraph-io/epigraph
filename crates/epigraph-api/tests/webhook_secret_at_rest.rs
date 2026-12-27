#![cfg(feature = "db")]

//! Webhook signing secrets at rest (migration 408, backlog ec302794).
//!
//! * `a_registered_secret_is_stored_only_as_ciphertext_and_its_delivery_verifies`:
//!   a subscription registered over HTTP lands in `webhook_subscriptions` as
//!   ciphertext, nonce and key id only (no column holds the plaintext); boot
//!   hydration carries the sealed form into the store; and a delivery to a
//!   live sink carries an `X-EpiGraph-Signature` that verifies, by an
//!   independent HMAC, against the secret the subscriber registered;
//! * `a_wrong_key_a_wrong_key_id_or_no_key_delivers_nothing`: the same
//!   subscription delivered with other key bytes, another key id, or no key
//!   reaches the sink zero times (each a failed result, nothing dialled), and
//!   with the right key once (the positive control);
//! * `registration_without_a_key_is_refused_503_and_stores_nothing`.
//!
//! Registration resolves every name to a public address (`spawn_app`'s stub),
//! so a URL naming `secret-sink.example` with wiremock's port is accepted;
//! delivery then resolves that name to wiremock through its own guard, as
//! `webhook_dispatcher_wiring.rs` does.

mod common;
#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_api::routes::webhooks::{deliver_event, WebhookDeliveryConfig, WebhookSecretKey};
use epigraph_api::state::{hydrate_webhook_store, WebhookStore};
use epigraph_jobs::egress::{EgressGuard, StubResolver};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::Arc;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const SECRET: &str = "Rk2nP8qL7vN3wBjH5cT0yDrF9gU6eA4z"; // 32 chars
const SINK_HOST: &str = "secret-sink.example";
const SINK_PATH: &str = "/signed";

async fn pool() -> sqlx::PgPool {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL set");
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .expect("connect test pool")
}

async fn sink() -> MockServer {
    let sink = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(SINK_PATH))
        .respond_with(ResponseTemplate::new(200))
        .mount(&sink)
        .await;
    sink
}

fn egress_to(sink: &MockServer) -> EgressGuard {
    let addr = *sink.address();
    EgressGuard::with_resolver(Arc::new(StubResolver::new().with(SINK_HOST, [addr.ip()])))
        .exempt_socket_for_tests(addr)
}

fn config(key: Option<Arc<WebhookSecretKey>>) -> WebhookDeliveryConfig {
    WebhookDeliveryConfig {
        timeout: std::time::Duration::from_millis(500),
        max_retries: 0,
        secret_key: key,
    }
}

/// Register a subscription to `sink` over HTTP as a fresh agent; return
/// `(agent, subscription id, response body)`.
async fn register(addr: std::net::SocketAddr, sink: &MockServer) -> (Uuid, Uuid, String) {
    let p = pool().await;
    let agent = common::seed_system_agent(&p).await;
    let token = common::mint_token_with_agent(&["webhooks:write"], agent);
    let resp = reqwest::Client::new()
        .post(format!("http://{addr}/api/v1/webhooks"))
        .bearer_auth(token)
        .json(&serde_json::json!({
            "url": format!("http://{SINK_HOST}:{}{SINK_PATH}", sink.address().port()),
            "event_types": [],
            "secret": SECRET,
        }))
        .send()
        .await
        .expect("register");
    let status = resp.status();
    let body = resp.text().await.expect("body");
    assert_eq!(status, reqwest::StatusCode::CREATED, "registration: {body}");
    let id: Uuid = serde_json::from_str::<serde_json::Value>(&body).expect("json")["id"]
        .as_str()
        .expect("id")
        .parse()
        .expect("uuid");
    (agent, id, body)
}

/// The subscription `id` as boot hydration loads it from the table, alone in
/// a store (the table is shared with every other test on this database).
async fn hydrated_store_of(pool: &sqlx::PgPool, id: Uuid) -> WebhookStore {
    let all: WebhookStore = Arc::new(tokio::sync::RwLock::new(HashMap::new()));
    hydrate_webhook_store(pool, &all).await.expect("hydrate");
    let sub = all
        .read()
        .await
        .get(&id)
        .cloned()
        .expect("hydration loads the registered subscription");
    Arc::new(tokio::sync::RwLock::new(HashMap::from([(id, sub)])))
}

fn event_for(claim: Uuid, agent: Uuid) -> epigraph_events::EpiGraphEvent {
    epigraph_events::EpiGraphEvent::ClaimSubmitted {
        claim_id: epigraph_core::ClaimId::from_uuid(claim),
        agent_id: epigraph_core::AgentId::from(agent),
        initial_truth: epigraph_core::TruthValue::new(0.5).unwrap(),
    }
}

async fn received(sink: &MockServer) -> Vec<wiremock::Request> {
    sink.received_requests()
        .await
        .expect("wiremock records requests")
        .into_iter()
        .filter(|r| r.url.path() == SINK_PATH)
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_registered_secret_is_stored_only_as_ciphertext_and_its_delivery_verifies() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL set");
    let (addr, _shutdown) = common::spawn_app(&url).await;
    let pool = pool().await;
    let sink = sink().await;
    let (agent, id, body) = register(addr, &sink).await;
    assert!(
        !body.contains(SECRET),
        "the 201 body never echoes the secret"
    );

    // At rest: no plaintext column, and nothing in the row is the secret.
    let secret_column: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.columns \
          WHERE table_schema = 'public' AND table_name = 'webhook_subscriptions' \
            AND column_name = 'secret'",
    )
    .fetch_one(&pool)
    .await
    .expect("catalog");
    assert_eq!(secret_column, 0, "the table has no plaintext secret column");
    let (ciphertext, nonce, key_id, whole_row): (Vec<u8>, Vec<u8>, String, String) =
        sqlx::query_as(
            "SELECT secret_ciphertext, secret_nonce, secret_key_id, to_jsonb(w)::text \
               FROM webhook_subscriptions w WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("the registered row");
    assert_eq!(key_id, epigraph_api::TEST_WEBHOOK_SECRET_KEY_ID);
    assert_eq!(nonce.len(), 12);
    assert_eq!(
        ciphertext.len(),
        SECRET.len() + 16,
        "ciphertext plus GCM tag"
    );
    assert!(
        !ciphertext
            .windows(SECRET.len())
            .any(|w| w == SECRET.as_bytes()),
        "the stored ciphertext contains the plaintext secret"
    );
    assert!(
        !whole_row.contains(SECRET),
        "a column of the stored row holds the plaintext secret: {whole_row}"
    );

    // Delivery: hydrated from the row, opened with the key, signed, received.
    let store = hydrated_store_of(&pool, id).await;
    let claim = fixture::seed_public_claim(&pool, agent, "webhook secret at rest").await;
    let results = deliver_event(
        &egress_to(&sink),
        &pool,
        &store,
        &event_for(claim, agent),
        &config(Some(epigraph_api::test_webhook_secret_key())),
    )
    .await;
    assert_eq!(results.len(), 1, "one owed delivery: {results:?}");
    assert!(results[0].success, "delivered: {results:?}");

    let got = received(&sink).await;
    assert_eq!(got.len(), 1, "the sink received the delivery");
    let header = got[0]
        .headers
        .get("X-EpiGraph-Signature")
        .expect("a signature header")
        .to_str()
        .expect("ascii")
        .to_string();
    let mut mac = Hmac::<Sha256>::new_from_slice(SECRET.as_bytes()).expect("any key length");
    mac.update(&got[0].body);
    assert_eq!(
        header,
        hex::encode(mac.finalize().into_bytes()),
        "the delivery is signed with the secret the subscriber registered"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_key_a_wrong_key_id_or_no_key_delivers_nothing() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL set");
    let (addr, _shutdown) = common::spawn_app(&url).await;
    let pool = pool().await;
    let sink = sink().await;
    let (agent, id, _) = register(addr, &sink).await;
    let store = hydrated_store_of(&pool, id).await;
    let claim = fixture::seed_public_claim(&pool, agent, "webhook wrong key").await;
    let event = event_for(claim, agent);

    let other_bytes = Arc::new(
        WebhookSecretKey::new([0x11u8; 32], epigraph_api::TEST_WEBHOOK_SECRET_KEY_ID).unwrap(),
    );
    let right_bytes_other_id =
        Arc::new(WebhookSecretKey::new([0x5Au8; 32], "another-key-id").unwrap());
    for (key, why) in [
        (Some(other_bytes), "other key bytes under the same key id"),
        (
            Some(right_bytes_other_id),
            "the right key bytes under another key id",
        ),
        (None, "no key at all"),
    ] {
        let results = deliver_event(&egress_to(&sink), &pool, &store, &event, &config(key)).await;
        assert_eq!(results.len(), 1, "{why}: one owed delivery: {results:?}");
        assert!(!results[0].success, "{why}: not delivered");
        assert_eq!(results[0].attempts, 0, "{why}: nothing dialled");
        let error = results[0].error.as_deref().unwrap_or_default();
        assert!(
            error.contains("signing secret unavailable") && !error.contains(SECRET),
            "{why}: refused for the secret, without naming it: {error}"
        );
        assert_eq!(
            received(&sink).await.len(),
            0,
            "{why}: the sink received nothing"
        );
    }

    // Positive control: the same subscription, store and event, right key.
    let results = deliver_event(
        &egress_to(&sink),
        &pool,
        &store,
        &event,
        &config(Some(epigraph_api::test_webhook_secret_key())),
    )
    .await;
    assert!(results[0].success, "the right key delivers: {results:?}");
    assert_eq!(
        received(&sink).await.len(),
        1,
        "the right key reaches the sink"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn registration_without_a_key_is_refused_503_and_stores_nothing() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL set");
    common::assert_test_db_at_head(&url).await;
    let scoped = epigraph_db::ScopedPool::connect_with_options(
        &url,
        epigraph_db::SessionGucMode::Session,
        epigraph_db::ScopedPoolOptions {
            max_connections: 4,
            ..Default::default()
        },
    )
    .await
    .expect("scoped pool");
    // The server's shape with no key configured: no `WebhookSecretKey` layer.
    let app = epigraph_api::routes::create_router(
        epigraph_api::AppState::with_scoped_pool(scoped, epigraph_api::ApiConfig::default())
            .with_dev_jwt_fallback()
            .with_webhook_egress(epigraph_api::test_webhook_egress()),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let pool = pool().await;
    let agent = common::seed_system_agent(&pool).await;
    let token = common::mint_token_with_agent(&["webhooks:write"], agent);
    let resp = reqwest::Client::new()
        .post(format!("http://{addr}/api/v1/webhooks"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "url": "https://hooks.example.com/no-key",
            "event_types": [],
            "secret": SECRET,
        }))
        .send()
        .await
        .expect("register");
    let status = resp.status();
    let body = resp.text().await.expect("body");
    assert_eq!(
        status,
        reqwest::StatusCode::SERVICE_UNAVAILABLE,
        "no key, no registration: {body}"
    );
    assert!(
        body.contains("EPIGRAPH_WEBHOOK_SECRET_KEY") && !body.contains(SECRET),
        "the 503 names the variable and not the secret: {body}"
    );
    let rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM webhook_subscriptions WHERE agent_id = $1")
            .bind(agent)
            .fetch_one(&pool)
            .await
            .expect("count");
    assert_eq!(rows, 0, "a refused registration writes no row");
    let listed = reqwest::Client::new()
        .get(format!("http://{addr}/api/v1/webhooks"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("list")
        .text()
        .await
        .expect("body");
    assert!(
        !listed.contains("no-key"),
        "a refused registration is not in the store: {listed}"
    );
}
