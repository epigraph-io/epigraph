#![cfg(feature = "db")]
//! The `client_credentials` grant issues no refresh token (RFC 6749 section
//! 4.4.3: "A refresh token SHOULD NOT be included"; backlog f78376c5).
//!
//! A confidential client (an agent with its Ed25519 key, a service with its
//! secret) can mint a fresh access token whenever it likes, so a refresh
//! token adds no capability for it, only a long-lived bearer credential (24 h
//! for an agent, 90 days for a service) that nothing presents. Before this
//! change every mint persisted one, so a client that re-mints per call left
//! one live, never-used row behind per call.
//!
//! Driven through the real `/oauth/token` route against a `#[sqlx::test]`
//! database:
//!
//! * the agent arm and the service arm each answer 200 with an access token,
//!   NO `refresh_token` key in the JSON body (absent, not `null`), and write
//!   no `refresh_tokens` row for the client;
//! * calibration, so the absence above is the grant's and not the harness's:
//!   the authorization-code grant on the same router still answers a refresh
//!   token and writes its row, and a legacy service chain (a row seeded as the
//!   old `client_credentials` handler wrote it) still refreshes, because the
//!   refresh grant is unchanged.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use base64::Engine as _;
use chrono::{Duration, Utc};
use ed25519_dalek::{Signer, SigningKey};
use epigraph_api::{create_router, ApiConfig, AppState};
use epigraph_db::repos::authorization_code::AuthorizationCodeRepository;
use epigraph_db::repos::oauth_client::OAuthClientRepository;
use epigraph_db::repos::refresh_token::RefreshTokenRepository;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const SCOPES: &[&str] = &["claims:read"];
const REDIRECT_URI: &str = "https://claude.ai/api/mcp/auth_callback";
const VERIFIER: &str = "cc-no-refresh-fixed-pkce-code-verifier-of-adequate-length-0123";

fn config() -> ApiConfig {
    ApiConfig {
        require_packet_signatures: false,
        max_request_size: 1024 * 1024,
        public_base_url: "http://localhost:8080".to_string(),
        allow_all_identities: true,
    }
}

fn scopes() -> Vec<String> {
    SCOPES.iter().map(|s| (*s).to_string()).collect()
}

async fn post_token(app: &Router, body: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth/token")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .expect("request");
    let resp = app.clone().oneshot(req).await.expect("response");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Every `refresh_tokens` row of the client whose row id is `client`, live or
/// not.
async fn refresh_rows(pool: &PgPool, client: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM refresh_tokens WHERE client_id = $1")
        .bind(client)
        .fetch_one(pool)
        .await
        .expect("count refresh_tokens")
}

/// The answer of a successful `client_credentials` mint: an access token, and
/// no `refresh_token` key at all.
fn assert_no_refresh(status: StatusCode, body: &Value, arm: &str) {
    assert_eq!(status, StatusCode::OK, "{arm}: the mint succeeds: {body}");
    assert!(
        body["access_token"].as_str().is_some_and(|t| !t.is_empty()),
        "{arm}: an access token: {body}"
    );
    assert!(
        body.get("refresh_token").is_none(),
        "{arm}: RFC 6749 4.4.3, no refresh token in the response (absent, not null): {body}"
    );
}

/// An agent row for `key` and an ACTIVE agent client for it (with the human
/// owner client `agents_must_have_owner` requires). Returns `(row id,
/// client_id)`; the client_id is the hex public key.
async fn agent_client(pool: &PgPool, key: &SigningKey) -> (Uuid, String) {
    let public_key = key.verifying_key().to_bytes();
    let agent = Uuid::new_v4();
    sqlx::query("INSERT INTO agents (id, public_key, agent_type) VALUES ($1, $2, 'system')")
        .bind(agent)
        .bind(public_key.to_vec())
        .execute(pool)
        .await
        .expect("agent row");
    let owner: Uuid = sqlx::query_scalar(
        "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status) \
         VALUES ($1, 'owner', 'human', ARRAY['claims:read'], ARRAY['claims:read'], 'active') \
         RETURNING id",
    )
    .bind(format!("owner-{agent}"))
    .fetch_one(pool)
    .await
    .expect("owner client");
    let client_id = hex::encode(public_key);
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, agent_id, owner_id) \
         VALUES ($1, 'cc-no-refresh', 'agent', ARRAY['claims:read'], \
                 ARRAY['claims:read'], 'active', $2, $3) \
         RETURNING id",
    )
    .bind(&client_id)
    .bind(agent)
    .bind(owner)
    .fetch_one(pool)
    .await
    .expect("agent client");
    (id, client_id)
}

/// A fresh version-1 assertion: `timestamp(8B BE) || nonce(16B) ||
/// Ed25519(timestamp || nonce)`, base64 (accepted under the default
/// `EPIGRAPH_ASSERTION_V1=accept`).
fn fresh_assertion(key: &SigningKey) -> String {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let mut msg = Vec::with_capacity(88);
    msg.extend_from_slice(&ts.to_be_bytes());
    msg.extend_from_slice(&Uuid::new_v4().into_bytes());
    let sig = key.sign(&msg);
    msg.extend_from_slice(&sig.to_bytes());
    base64::engine::general_purpose::STANDARD.encode(msg)
}

/// An ACTIVE service client with a secret. Returns `(row id, client_id,
/// secret hex)`.
async fn service_client(pool: &PgPool) -> (Uuid, String, String) {
    let secret: [u8; 32] = rand::random();
    let client_id = format!("cc_svc_{}", Uuid::new_v4().simple());
    let id = OAuthClientRepository::create(
        pool,
        &client_id,
        Some(blake3::hash(&secret).as_bytes()),
        "cc-no-refresh service",
        "service",
        &scopes(),
        &scopes(),
        "active",
        None,
        None,
        Some("CC Test Org"),
        Some("cc@example.com"),
        None,
    )
    .await
    .expect("service client");
    (id, client_id, hex::encode(secret))
}

/// Catches: `handle_client_credentials` creating and returning a refresh
/// token on the agent (Ed25519 assertion) arm.
#[sqlx::test(migrations = "../../migrations")]
async fn an_agent_client_credentials_mint_issues_and_stores_no_refresh_token(pool: PgPool) {
    let key = SigningKey::from_bytes(&rand::random());
    let (id, client_id) = agent_client(&pool, &key).await;
    let app = create_router(AppState::with_db(pool.clone(), config()).with_dev_jwt_fallback());

    for round in 0..2 {
        let (status, body) = post_token(
            &app,
            json!({
                "grant_type": "client_credentials",
                "client_id": client_id,
                "client_assertion_type": "urn:epigraph:ed25519",
                "client_assertion": fresh_assertion(&key),
            }),
        )
        .await;
        assert_no_refresh(status, &body, &format!("agent mint {round}"));
    }
    assert_eq!(
        refresh_rows(&pool, id).await,
        0,
        "two agent mints persist no refresh_tokens row"
    );
}

/// Catches: `handle_client_credentials` creating and returning a refresh
/// token on the service (client secret) arm, the arm whose 90-day rows piled
/// up for a client that re-mints per call.
#[sqlx::test(migrations = "../../migrations")]
async fn a_service_client_credentials_mint_issues_and_stores_no_refresh_token(pool: PgPool) {
    let (id, client_id, secret) = service_client(&pool).await;
    let app = create_router(AppState::with_db(pool.clone(), config()).with_dev_jwt_fallback());

    for round in 0..2 {
        let (status, body) = post_token(
            &app,
            json!({
                "grant_type": "client_credentials",
                "client_id": client_id,
                "client_secret": secret,
            }),
        )
        .await;
        assert_no_refresh(status, &body, &format!("service mint {round}"));
    }
    assert_eq!(
        refresh_rows(&pool, id).await,
        0,
        "two service mints persist no refresh_tokens row"
    );
}

/// Calibration for the two tests above: on the same router shape, the
/// authorization-code grant still answers a refresh token and writes its row
/// (so a refresh token in the body and a row in the table ARE what those tests
/// would see if the grant issued one), and a legacy service chain, seeded as
/// the old `client_credentials` handler wrote it (no family, no issuing app),
/// still rotates on the unchanged refresh grant.
///
/// Catches: the fix reaching beyond `client_credentials` (the code exchange or
/// the refresh grant losing its refresh token).
#[sqlx::test(migrations = "../../migrations")]
async fn the_code_exchange_and_the_refresh_grant_still_issue_refresh_tokens(pool: PgPool) {
    let app = create_router(AppState::with_db(pool.clone(), config()).with_dev_jwt_fallback());

    // authorization_code: one human client that is its own connector.
    let human_client_id = format!("cc_hum_{}", Uuid::new_v4().simple());
    let human = OAuthClientRepository::create(
        &pool,
        &human_client_id,
        None,
        "cc-no-refresh human",
        "human",
        &scopes(),
        &scopes(),
        "active",
        None,
        None,
        None,
        None,
        None,
    )
    .await
    .expect("human client");
    let code = format!("code_{}", Uuid::new_v4().simple());
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Sha256::digest(VERIFIER.as_bytes()));
    AuthorizationCodeRepository::create(
        &pool,
        blake3::hash(code.as_bytes()).as_bytes(),
        &human_client_id,
        human,
        REDIRECT_URI,
        &challenge,
        &scopes(),
        None,
        Utc::now() + Duration::minutes(5),
    )
    .await
    .expect("seed code");
    let (status, body) = post_token(
        &app,
        json!({
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": VERIFIER,
            "redirect_uri": REDIRECT_URI,
            "client_id": human_client_id,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "code grant: {body}");
    assert!(
        body["refresh_token"]
            .as_str()
            .is_some_and(|r| !r.is_empty()),
        "the code exchange still issues a refresh token: {body}"
    );
    assert_eq!(
        refresh_rows(&pool, human).await,
        1,
        "the code exchange still persists its refresh_tokens row"
    );

    // refresh_token: a legacy service chain still rotates.
    let (service, client_id, secret) = service_client(&pool).await;
    let raw: [u8; 32] = rand::random();
    RefreshTokenRepository::create(
        &pool,
        blake3::hash(&raw).as_bytes(),
        service,
        &scopes(),
        Utc::now() + Duration::days(90),
    )
    .await
    .expect("seed a legacy service chain");
    let (status, body) = post_token(
        &app,
        json!({
            "grant_type": "refresh_token",
            "refresh_token": hex::encode(raw),
            "client_id": client_id,
            "client_secret": secret,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "legacy service refresh: {body}");
    assert!(
        body["refresh_token"]
            .as_str()
            .is_some_and(|r| r != hex::encode(raw)),
        "the refresh grant still rotates to a successor: {body}"
    );
}
