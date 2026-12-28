use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use serde_json::Value;
use std::sync::Arc;
use tower::ServiceExt;

use epigraph_api::oauth::providers::ProviderRegistry;
use epigraph_api::{create_router, ApiConfig, AppState};

// Shared RSA/JWKS provider fixture (also used by oauth_redirect_flow.rs). We only
// need build_auth_url here (no network I/O), so a real GoogleProvider registered
// against a wiremock JWKS is the lightest way to make `redirect_flow("google")`
// resolve in the authorize handler without mocking the registry.
mod oauth_providers;

fn config() -> ApiConfig {
    ApiConfig {
        require_packet_signatures: false,
        max_request_size: 1024 * 1024,
        public_base_url: "https://test.example".to_string(),
        // Empty provider allowlists in this file's fixtures + PR-02's
        // fail-closed default would 403 every external grant here. These tests
        // are about the surrounding mechanics, not the gate (see
        // `tests/idp_allowlist.rs` for that), so opt out explicitly.
        allow_all_identities: true,
    }
}

fn app() -> axum::Router {
    if std::env::var("DATABASE_URL").is_err() {
        std::env::set_var(
            "DATABASE_URL",
            "postgres://test_dummy:test_dummy@localhost/test_dummy",
        );
    }
    let state = AppState::new(config())
        .with_dev_jwt_fallback()
        .with_providers(Arc::new(ProviderRegistry::default()));
    create_router(state)
}

async fn get_json(app: axum::Router, uri: &str) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn post_form(app: axum::Router, uri: &str, body: &str) -> (StatusCode, Value) {
    use axum::http::header;
    let req = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// The headers `routes::oauth_response_headers` puts on every response of the
/// OAuth and `/.well-known` routers: anti-framing for the consent page,
/// no-store + `Pragma: no-cache` for tickets and token responses (RFC 6749
/// section 5.1 names both), no referrer for URLs that carry codes.
const OAUTH_HEADERS: [(&str, &str); 5] = [
    ("content-security-policy", "frame-ancestors 'none'"),
    ("x-frame-options", "DENY"),
    ("cache-control", "no-store"),
    ("pragma", "no-cache"),
    ("referrer-policy", "no-referrer"),
];

fn assert_oauth_headers(headers: &axum::http::HeaderMap, what: &str) {
    for (name, expected) in OAUTH_HEADERS {
        assert_eq!(
            headers.get(name).and_then(|v| v.to_str().ok()),
            Some(expected),
            "{what}: header {name}"
        );
    }
}

/// `method uri` with a JSON `body` on `app`: `(status, headers)`.
async fn status_and_headers(
    app: axum::Router,
    method: Method,
    uri: &str,
    body: Body,
) -> (StatusCode, axum::http::HeaderMap) {
    use axum::http::header;
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-forwarded-for", "192.0.2.7")
        .body(body)
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    (resp.status(), resp.headers().clone())
}

/// An OAuth ERROR response carries the headers too: a 400 from the token
/// endpoint, and a 413 for a body over `max_request_size` (the limit is
/// enforced by the handler's body extractor, inside the header layer).
#[tokio::test]
async fn oauth_error_responses_carry_the_oauth_headers() {
    let (status, headers) = status_and_headers(
        app(),
        Method::POST,
        "/oauth/token",
        Body::from(r#"{"grant_type":"authorization_code","code_verifier":"x"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_oauth_headers(&headers, "token endpoint 400");

    let oversized = vec![b' '; config().max_request_size + 1];
    let (status, headers) =
        status_and_headers(app(), Method::POST, "/oauth/token", Body::from(oversized)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_oauth_headers(&headers, "token endpoint 413");
}

/// A rate-limited OAuth response must be uncacheable. The limiter sets
/// no-store itself, and on the OAuth router it also sits inside the OAuth
/// header layer, so either alone would satisfy this. These requests carry no
/// connect info, so the limiter charges both to its fallback bucket; the
/// CONTROL (the first request is 200 and carries the full set) shows the
/// limiter is live and the route is an OAuth one.
#[tokio::test]
async fn a_rate_limited_oauth_response_is_not_cacheable() {
    if std::env::var("DATABASE_URL").is_err() {
        std::env::set_var(
            "DATABASE_URL",
            "postgres://test_dummy:test_dummy@localhost/test_dummy",
        );
    }
    let limiter = epigraph_api::AgentRateLimiter::new(epigraph_api::RateLimitConfig {
        default_rpm: 1,
        global_rpm: 1000,
        replenish_interval_secs: 60,
        enable_global_limit: false,
    });
    let state = AppState::new(config())
        .with_dev_jwt_fallback()
        .with_providers(Arc::new(ProviderRegistry::default()))
        .with_rate_limiter(limiter);
    let app = create_router(state);
    let uri = "/.well-known/oauth-authorization-server";

    let (status, headers) = status_and_headers(app.clone(), Method::GET, uri, Body::empty()).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "control: the first request is admitted"
    );
    assert_oauth_headers(&headers, "control: metadata 200");

    let (status, headers) = status_and_headers(app, Method::GET, uri, Body::empty()).await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "the second request inside the window is limited"
    );
    for (name, expected) in [("cache-control", "no-store"), ("pragma", "no-cache")] {
        assert_eq!(
            headers.get(name).and_then(|v| v.to_str().ok()),
            Some(expected),
            "429 header {name}"
        );
    }
    assert!(
        headers.get("retry-after").is_some(),
        "429 keeps Retry-After"
    );
}

// ── DB-backed authorization_code redeem tests ────────────────────────────────
//
// Each is a `#[sqlx::test]`: it gets its own database, migrated from empty, so
// it runs in the default `cargo test -p epigraph-api` and touches no shared
// database. Each test seeds its own active 'human' oauth_client and a single
// authorization code (UUID-suffixed client_id + raw code).

use base64::Engine as _;
use chrono::{Duration, Utc};
use epigraph_api::oauth::JwtConfig;
use epigraph_db::repos::authorization_code::AuthorizationCodeRepository;
use epigraph_db::repos::oauth_client::OAuthClientRepository;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

const REDIRECT_URI: &str = "https://claude.ai/api/mcp/auth_callback";
const VERIFIER: &str = "this-is-a-fixed-pkce-code-verifier-of-adequate-length-123456";

/// PKCE S256 challenge = base64url-no-pad(SHA256(verifier)) — must match the
/// computation the handler performs over the stored code_challenge.
fn pkce_challenge(verifier: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Build the app with a REAL pool and capture the issuer's jwt_config so token
/// validation cannot drift from the secret the issuing AppState actually used.
async fn db_app(pool: PgPool) -> (axum::Router, PgPool, Arc<JwtConfig>) {
    let state = AppState::with_db(pool.clone(), config())
        .with_dev_jwt_fallback()
        .with_providers(Arc::new(ProviderRegistry::default()));
    let jwt = state.jwt_config.clone();
    let app = create_router(state);
    (app, pool, jwt)
}

/// Seed a 'human' oauth_client with the given status and a fresh single-use
/// authorization code. Returns (varchar client_id used at /authorize, raw code).
/// `expires_at` lets callers seed an already-expired code for the expiry test;
/// `status` lets callers seed a non-active client for the status-gate test.
async fn seed_client_and_code(
    pool: &PgPool,
    scopes: &[String],
    expires_at: chrono::DateTime<Utc>,
    status: &str,
) -> (String, String) {
    let unique = Uuid::new_v4().simple().to_string();
    let client_id = format!("epigraph_test_{unique}");
    // Seed the client's granted_scopes as a STRICT SUPERSET of the code's scopes
    // (extra: tasks:read). handle_authorization_code mints the token from
    // row.scopes (the CODE), NOT the client's granted_scopes — unlike
    // client_credentials, which intersects. The happy-path assertion (token
    // scopes == code scopes) therefore isolates that property: a regression that
    // switched to client-granted scopes would surface the extra scope and fail.
    let mut client_scopes: Vec<String> = scopes.to_vec();
    if !client_scopes.iter().any(|s| s == "tasks:read") {
        client_scopes.push("tasks:read".to_string());
    }
    let oauth_client_uuid = OAuthClientRepository::create(
        pool,
        &client_id,
        None,
        "Claude Connector Test",
        "human",
        &client_scopes, // allowed_scopes (superset)
        &client_scopes, // granted_scopes (superset — must NOT leak into the token)
        status,
        None,
        // owner_id: NULL. It is a self-FK to oauth_clients(id) (a random UUID
        // would violate oauth_clients_owner_id_fkey), and the agents_must_have_owner
        // CHECK only requires it for client_type='agent'. The token claims carry
        // owner_id through verbatim, so a 'human' client with NULL owner is valid here.
        None,
        None,
        None,
        None, // redirect_uris (irrelevant to the token redeem path)
    )
    .await
    .expect("seed oauth_client");

    let code_raw = format!("code_{unique}");
    let challenge = pkce_challenge(VERIFIER);
    AuthorizationCodeRepository::create(
        pool,
        blake3::hash(code_raw.as_bytes()).as_bytes(),
        &client_id,
        oauth_client_uuid,
        REDIRECT_URI,
        &challenge,
        scopes,
        None,
        expires_at,
    )
    .await
    .expect("seed authorization_code");

    (client_id, code_raw)
}

fn token_body(grant_code: &str, verifier: &str, client_id: &str) -> String {
    format!(
        r#"{{"grant_type":"authorization_code","code":"{grant_code}","code_verifier":"{verifier}","redirect_uri":"{REDIRECT_URI}","client_id":"{client_id}"}}"#
    )
}

/// Same as `token_body` but OMITS `client_id` entirely — used to prove the
/// client-binding check is unconditional (RFC 9700 §4.1.3: client_id validation
/// in the authorization_code grant is a MUST).
fn token_body_no_client_id(grant_code: &str, verifier: &str) -> String {
    format!(
        r#"{{"grant_type":"authorization_code","code":"{grant_code}","code_verifier":"{verifier}","redirect_uri":"{REDIRECT_URI}"}}"#
    )
}

#[sqlx::test(migrations = "../../migrations")]
async fn db_authorization_code_happy_path_issues_valid_jwt(pool: PgPool) {
    let scopes = vec!["claims:read".to_string(), "claims:write".to_string()];
    let (app, pool, jwt) = db_app(pool).await;
    let (client_id, code) =
        seed_client_and_code(&pool, &scopes, Utc::now() + Duration::hours(1), "active").await;

    let (status, body) = post_form(
        app,
        "/oauth/token",
        &token_body(&code, VERIFIER, &client_id),
    )
    .await;

    assert_eq!(status, StatusCode::OK, "expected 200, body: {body}");
    let access_token = body["access_token"]
        .as_str()
        .unwrap_or_else(|| panic!("no access_token in {body}"));

    // The issued token must validate under the SAME jwt_config the AppState used,
    // carry aud=epigraph-api, and carry exactly the scopes seeded into the CODE
    // (handle_authorization_code uses row.scopes directly — no granted-scope
    // intersection, unlike client_credentials).
    let claims = jwt
        .validate_token(access_token)
        .expect("issued token must validate");
    assert_eq!(claims.aud, "epigraph-api");
    assert_eq!(
        claims.scopes, scopes,
        "token scopes must equal seeded code scopes"
    );
    assert_eq!(body["scope"], "claims:read claims:write");
}

#[sqlx::test(migrations = "../../migrations")]
async fn db_authorization_code_wrong_verifier_is_rejected(pool: PgPool) {
    let scopes = vec!["claims:read".to_string()];
    let (app, pool, _jwt) = db_app(pool).await;
    let (client_id, code) =
        seed_client_and_code(&pool, &scopes, Utc::now() + Duration::hours(1), "active").await;

    // Identical to happy path except the PKCE verifier is wrong → challenge
    // mismatch → 400. (One factor varied vs the happy path.)
    let (status, _body) =
        post_form(app, "/oauth/token", &token_body(&code, "wrong", &client_id)).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = "../../migrations")]
async fn db_authorization_code_is_single_use(pool: PgPool) {
    let scopes = vec!["claims:read".to_string()];
    let (app, pool, _jwt) = db_app(pool).await;
    let (client_id, code) =
        seed_client_and_code(&pool, &scopes, Utc::now() + Duration::hours(1), "active").await;

    // First redeem succeeds (consume marks used_at atomically).
    let (status1, body1) = post_form(
        app.clone(),
        "/oauth/token",
        &token_body(&code, VERIFIER, &client_id),
    )
    .await;
    assert_eq!(
        status1,
        StatusCode::OK,
        "first redeem must succeed, body: {body1}"
    );

    // Second redeem of the SAME code against the SAME pool/state → already used → 400.
    let (status2, _body2) = post_form(
        app,
        "/oauth/token",
        &token_body(&code, VERIFIER, &client_id),
    )
    .await;
    assert_eq!(
        status2,
        StatusCode::BAD_REQUEST,
        "reused code must be rejected"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn db_authorization_code_expired_is_rejected(pool: PgPool) {
    let scopes = vec!["claims:read".to_string()];
    let (app, pool, _jwt) = db_app(pool).await;
    // expires_at in the past → consume's `expires_at > now()` guard rejects it.
    let (client_id, code) =
        seed_client_and_code(&pool, &scopes, Utc::now() - Duration::hours(1), "active").await;

    let (status, _body) = post_form(
        app,
        "/oauth/token",
        &token_body(&code, VERIFIER, &client_id),
    )
    .await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "expired code must be rejected"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn db_authorization_code_suspended_client_is_forbidden(pool: PgPool) {
    // A valid, unexpired code with the correct PKCE verifier + redirect_uri +
    // client_id — the ONLY varied factor vs the happy path is that the per-user
    // oauth_client is 'suspended', not 'active'. Without the status gate the
    // handler would mint a fresh 1h access token + 30d refresh token for a
    // suspended client (a 30-day blast radius). With the gate it must 403, like
    // the sibling client_credentials/refresh_token handlers.
    let scopes = vec!["claims:read".to_string()];
    let (app, pool, _jwt) = db_app(pool).await;
    let (client_id, code) =
        seed_client_and_code(&pool, &scopes, Utc::now() + Duration::hours(1), "suspended").await;

    let (status, _body) = post_form(
        app,
        "/oauth/token",
        &token_body(&code, VERIFIER, &client_id),
    )
    .await;

    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "suspended client must not redeem a valid code"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn db_authorization_code_omitted_client_id_is_rejected(pool: PgPool) {
    // Identical to the happy path in EVERY factor except one: the token request
    // OMITS `client_id`. The code is valid + unexpired, the PKCE verifier is
    // correct, the redirect_uri matches, and the client is 'active' — so the ONLY
    // thing that can drive a rejection is an unconditional client-binding check.
    //
    // Before the fix: `if let Some(cid) = req.client_id` skips the binding check
    // entirely when client_id is absent, so this redeems to a 200 token (a code
    // captured/replayed for the legitimate Claude client could be redeemed by any
    // caller that simply leaves client_id out). RFC 9700 §4.1.3 makes client_id
    // validation in the authorization_code grant a MUST → this must be 4xx.
    let scopes = vec!["claims:read".to_string()];
    let (app, pool, _jwt) = db_app(pool).await;
    let (_client_id, code) =
        seed_client_and_code(&pool, &scopes, Utc::now() + Duration::hours(1), "active").await;

    let (status, _body) = post_form(
        app,
        "/oauth/token",
        &token_body_no_client_id(&code, VERIFIER),
    )
    .await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a token request that omits client_id must be rejected (RFC 9700 §4.1.3)"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn db_authorization_code_wrong_client_id_is_rejected(pool: PgPool) {
    // Regression coverage for the cross-client binding path: a code minted for
    // client A is redeemed with a present-but-wrong client_id (B). This path was
    // already rejected (the `if let Some(cid)` mismatch branch), so it is NOT the
    // RED→GREEN driver for the unconditional-binding fix — it guards against a
    // future regression that weakens the value-vs-row comparison. One factor
    // varied vs the happy path: client_id is wrong.
    let scopes = vec!["claims:read".to_string()];
    let (app, pool, _jwt) = db_app(pool).await;
    let (_client_id, code) =
        seed_client_and_code(&pool, &scopes, Utc::now() + Duration::hours(1), "active").await;

    let (status, _body) = post_form(
        app,
        "/oauth/token",
        &token_body(&code, VERIFIER, "epigraph_test_some_other_client"),
    )
    .await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a code minted for one client must not be redeemed with a different client_id"
    );
}

#[tokio::test]
async fn authorization_code_missing_code_is_invalid_request() {
    let (status, _body) = post_form(
        app(),
        "/oauth/token",
        r#"{"grant_type":"authorization_code","code_verifier":"x","redirect_uri":"https://claude.ai/api/mcp/auth_callback"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn token_endpoint_accepts_form_urlencoded_body() {
    // OAuth 2.0 token requests are application/x-www-form-urlencoded (RFC 6749 §4.1.3) —
    // what claude.ai and other remote-MCP clients send. Regression for the 415
    // Unsupported Media Type that broke the live connector when the handler was JSON-only:
    // a form body must REACH the handler (missing `code` -> 400), not be rejected at 415.
    use axum::http::header;
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=authorization_code&code_verifier=x&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback",
        ))
        .unwrap();
    let resp = app().oneshot(req).await.unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "form-encoded token request must reach the handler (400 missing code), not 415"
    );
}

#[tokio::test]
async fn authorization_server_metadata_has_required_fields() {
    let (status, body) = get_json(app(), "/.well-known/oauth-authorization-server").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["issuer"], "https://test.example");
    assert_eq!(
        body["authorization_endpoint"],
        "https://test.example/oauth/authorize"
    );
    assert_eq!(body["token_endpoint"], "https://test.example/oauth/token");
    assert_eq!(
        body["registration_endpoint"],
        "https://test.example/oauth/register"
    );
    assert_eq!(body["response_types_supported"][0], "code");
    assert!(body["grant_types_supported"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "authorization_code"));
    assert_eq!(body["code_challenge_methods_supported"][0], "S256");
}

#[tokio::test]
async fn protected_resource_metadata_points_at_this_as() {
    let (status, body) = get_json(app(), "/.well-known/oauth-protected-resource").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["resource"], "https://test.example/mcp");
    assert_eq!(body["authorization_servers"][0], "https://test.example");
    // scopes_supported MUST advertise exactly the scopes a connector
    // authorizing through THIS AS can obtain AND use against /mcp: the
    // codomain of the tool scope table (`epigraph_service::catalog::SCOPE_MAP`)
    // less its admin-only scopes. claims:admin is unreachable here: no
    // register.rs grant path hands it out (it reaches a token only via
    // `bootstrap_clients` or an operator grant), and advertising it would name
    // a scope this AS's clients can never get. analysis:belief is not listed:
    // no MCP tool requires it.
    let listed = scope_set(&body);
    assert_eq!(
        listed,
        mcp_connector_scopes(),
        "the resource doc's scopes_supported must be the tool scope table's \
         non-admin codomain; got: {body}"
    );
}

/// The scope list `doc` advertises, as a set.
fn scope_set(doc: &Value) -> std::collections::BTreeSet<String> {
    doc["scopes_supported"]
        .as_array()
        .unwrap_or_else(|| panic!("scopes_supported: {doc}"))
        .iter()
        .map(|s| s.as_str().expect("a scope string").to_string())
        .collect()
}

/// Tool scopes neither metadata document advertises although a connector
/// could be granted them. `groups:write` carries the group membership acts
/// (create a team group, invite, accept an invitation), which are the
/// Person's own decision: a connector that asks for every advertised scope
/// must not hold them by default. A new tool scope fails the tests below
/// until it is either advertised or named here.
const WITHHELD_FROM_CONNECTORS: &[&str] = &["groups:write"];

/// Every scope an MCP tool requires that a connector is offered: the
/// codomain of `SCOPE_MAP` less the admin-only scopes and
/// [`WITHHELD_FROM_CONNECTORS`].
fn mcp_connector_scopes() -> std::collections::BTreeSet<String> {
    let scopes: std::collections::BTreeSet<String> = epigraph_service::catalog::SCOPE_MAP
        .iter()
        .map(|(_, scope)| *scope)
        .filter(|scope| !epigraph_auth::is_admin_only_scope(scope))
        .filter(|scope| !WITHHELD_FROM_CONNECTORS.contains(scope))
        .map(str::to_string)
        .collect();
    // CALIBRATION: the table's two scope families are both in it, and every
    // withheld scope is one the table really requires.
    assert!(
        scopes.contains("claims:read") && scopes.contains("groups:read"),
        "{scopes:?}"
    );
    for withheld in WITHHELD_FROM_CONNECTORS {
        assert!(
            epigraph_service::catalog::SCOPE_MAP
                .iter()
                .any(|(_, scope)| scope == withheld),
            "CALIBRATION: {withheld} is no tool's scope"
        );
    }
    scopes
}

/// Backlog 6cb1d860: `list_my_groups` requires `groups:read`, and neither
/// metadata document advertised it, so a connector that asks for what
/// `scopes_supported` lists was never granted it and every group tool
/// answered Forbidden. Both documents advertise every scope an MCP tool
/// requires (less the admin-only and withheld ones), and the resource doc's list is a
/// subset of the authorization server's (RFC 9728 / RFC 8414 coherence).
///
/// Neither document advertises a scope in [`WITHHELD_FROM_CONNECTORS`].
///
/// Red on the old code: both lists lacked groups:read. Red on a list that
/// advertises groups:write.
#[tokio::test]
async fn both_metadata_documents_advertise_every_mcp_tool_scope() {
    let (status, as_doc) = get_json(app(), "/.well-known/oauth-authorization-server").await;
    assert_eq!(status, StatusCode::OK);
    let (status, pr_doc) = get_json(app(), "/.well-known/oauth-protected-resource").await;
    assert_eq!(status, StatusCode::OK);
    let (as_listed, pr_listed) = (scope_set(&as_doc), scope_set(&pr_doc));
    let wanted = mcp_connector_scopes();
    let missing_as: Vec<&String> = wanted.difference(&as_listed).collect();
    let missing_pr: Vec<&String> = wanted.difference(&pr_listed).collect();
    assert!(
        missing_as.is_empty() && missing_pr.is_empty(),
        "tool scopes not advertised: authorization server {missing_as:?}, \
         protected resource {missing_pr:?}"
    );
    assert!(
        pr_listed.is_subset(&as_listed),
        "the resource doc lists {pr_listed:?}, not all in the AS doc's {as_listed:?}"
    );
    for withheld in WITHHELD_FROM_CONNECTORS {
        assert!(
            !as_listed.contains(*withheld) && !pr_listed.contains(*withheld),
            "{withheld} is withheld from connectors but advertised: authorization \
             server {as_listed:?}, protected resource {pr_listed:?}"
        );
    }
}

// ── /.well-known/jwks.json (DB-free) ─────────────────────────────────────────
//
// Backlog 7b834860: a federation extension must verify kernel tokens without
// holding anything that can mint one. The kernel serves the public half of its
// Ed25519 signing key; an extension built from that document verifies a kernel
// token and cannot sign.

fn app_with_jwt(cfg: epigraph_api::oauth::JwtConfig) -> axum::Router {
    let _ = app(); // sets the dummy DATABASE_URL the state needs
    let mut state = AppState::new(config())
        .with_dev_jwt_fallback()
        .with_providers(Arc::new(ProviderRegistry::default()));
    state.jwt_config = Arc::new(cfg);
    create_router(state)
}

fn kernel_token(cfg: &epigraph_api::oauth::JwtConfig) -> String {
    cfg.issue_access_token(
        uuid::Uuid::new_v4(),
        vec!["claims:read".to_string()],
        "agent",
        None,
        Some(uuid::Uuid::new_v4()),
        chrono::Duration::minutes(5),
        epigraph_auth::AccessTokenBinding::NONE,
    )
    .unwrap()
    .0
}

/// The served JWK Set is the kernel's public key and nothing else: an
/// extension built from it verifies a kernel token and refuses to mint, and
/// the RFC 8414 document points at it. Fails on a kernel without the route
/// (404) or one that serves a key an extension cannot verify with.
#[tokio::test]
async fn jwks_serves_the_public_key_an_extension_verifies_kernel_tokens_with() {
    let kernel = epigraph_api::oauth::JwtConfig::from_ed25519_seed(&[0x42; 32]);
    let token = kernel_token(&kernel);
    let app = app_with_jwt(kernel);

    let (status, body) = get_json(app.clone(), "/.well-known/jwks.json").await;
    assert_eq!(status, StatusCode::OK);
    let keys = body["keys"].as_array().expect("a JWK Set");
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0]["kty"], "OKP");
    assert_eq!(keys[0]["crv"], "Ed25519");
    assert!(
        keys[0].get("d").is_none(),
        "the private key is never served"
    );

    let extension = epigraph_api::oauth::JwtConfig::verifier_from_jwks(&body.to_string())
        .expect("the served document is a verifier");
    assert!(extension.validate_token(&token).is_ok());
    assert!(
        extension
            .issue_access_token(
                uuid::Uuid::new_v4(),
                vec!["claims:admin".to_string()],
                "service",
                None,
                None,
                chrono::Duration::minutes(5),
                epigraph_auth::AccessTokenBinding::NONE,
            )
            .is_err(),
        "an extension holding the served key cannot mint a kernel token"
    );

    let (_, meta) = get_json(app, "/.well-known/oauth-authorization-server").await;
    assert_eq!(
        meta["jwks_uri"],
        "https://test.example/.well-known/jwks.json"
    );
}

/// A kernel still on the shared secret publishes nothing: an empty set and
/// no `jwks_uri`. Mutation caught: publishing the HS256 secret as an `oct` key.
#[tokio::test]
async fn an_hs256_kernel_publishes_no_key_and_no_jwks_uri() {
    let app = app_with_jwt(epigraph_api::oauth::JwtConfig::from_secret(
        b"a-test-secret-that-is-long-enough-000",
    ));
    let (status, body) = get_json(app.clone(), "/.well-known/jwks.json").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, serde_json::json!({ "keys": [] }));
    let (_, meta) = get_json(app, "/.well-known/oauth-authorization-server").await;
    assert!(meta.get("jwks_uri").is_none());
}

// ── /oauth/authorize entry-point (DB-free) ───────────────────────────────────
//
// PKCE is MANDATORY on the authorization endpoint (OAuth 2.1 / RFC 9700). The
// handler must reject a request that omits `code_challenge` BEFORE any DB
// round-trip, so this test runs against the dummy-pool `app()` with no DB.
#[tokio::test]
async fn authorize_without_pkce_is_rejected() {
    let req = Request::builder()
        .method(Method::GET)
        .uri("/oauth/authorize?response_type=code&client_id=epigraph_x&redirect_uri=https://claude.ai/api/mcp/auth_callback&state=abc")
        .body(Body::empty())
        .unwrap();
    let resp = app().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

// ── DB-seeded authorize → consent → mint → redeem integration tests ──────────
//
// These exercise the handlers from commit 5f02e3c against the real test DB
// (oauth_authorize_sessions + oauth_authorization_codes + oauth_clients), with
// Google's network legs avoided rather than mocked:
//   * /authorize only needs build_auth_url (pure string), so a real GoogleProvider
//     registered against a wiremock JWKS suffices.
//   * /authorize/consent reads the user + scopes from the server-side session row
//     (recorded by the Google callback) and never touches Google, so we seed an
//     ALREADY-transitioned session via the repo and drive consent directly. This
//     proves authorize→consent→mint→redeem end to end WITHOUT mocking the Google
//     callback (the callback leg is covered by manual E2E — see Task 10).
use epigraph_api::oauth::providers::config::{ProviderConfig, ProviderFlow};
use epigraph_api::oauth::providers::google::GoogleProvider;
use epigraph_api::oauth::providers::jwks::JwksCache;
use epigraph_db::repos::authorize_session::AuthorizeSessionRepository;
use oauth_providers::fixtures::ProviderFixture;

const GOOGLE_AUTH_ENDPOINT: &str = "https://accounts.google.com/o/oauth2/v2/auth";

/// A real GoogleProvider config pointed at the fixture's wiremock JWKS. Only
/// build_auth_url is exercised by /authorize (no network I/O), so the JWKS/token
/// endpoints are never hit. Mirrors the helper in oauth_redirect_flow.rs.
fn google_cfg(jwks_url: &str) -> ProviderConfig {
    std::env::set_var("AC_GOOGLE_CLIENT_ID", "test-google-audience");
    std::env::set_var("AC_GOOGLE_CLIENT_SECRET", "test-google-secret");
    ProviderConfig {
        name: "google".into(),
        flow: ProviderFlow::Redirect,
        grant_type: "google_id_token".into(),
        issuer: "https://accounts.google.com".into(),
        extra_issuers: vec!["accounts.google.com".into()],
        jwks_url: jwks_url.into(),
        audience: None,
        audience_env: Some("AC_GOOGLE_CLIENT_ID".into()),
        client_id_env: Some("AC_GOOGLE_CLIENT_ID".into()),
        client_secret_env: Some("AC_GOOGLE_CLIENT_SECRET".into()),
        auth_endpoint: Some(GOOGLE_AUTH_ENDPOINT.into()),
        token_endpoint: Some("https://oauth2.googleapis.com/token".into()),
        redirect_uri: None,
        redirect_uri_env: None,
        auto_provision: true,
        default_scopes: vec!["claims:read".into()],
        allowed_emails: vec![],
        allowed_domains: vec![],
    }
}

/// db_app variant whose ProviderRegistry has a real 'google' redirect provider, so
/// the authorize handler's `redirect_flow("google")` resolves. Returns the fixture
/// too (its wiremock server must outlive the app).
async fn db_app_with_google(pool: PgPool) -> (axum::Router, PgPool, ProviderFixture) {
    let fx = ProviderFixture::new().await;
    let provider = Arc::new(
        GoogleProvider::from_config(&google_cfg(&fx.jwks_url), JwksCache::new())
            .expect("build GoogleProvider"),
    );
    let mut registry = ProviderRegistry::empty();
    registry
        .register(
            provider.clone() as Arc<dyn epigraph_api::oauth::providers::ExternalIdentityProvider>,
            Some(provider as Arc<dyn epigraph_api::oauth::providers::OidcRedirectFlow>),
        )
        .expect("register google");
    let state = AppState::with_db(pool.clone(), config())
        .with_dev_jwt_fallback()
        .with_providers(Arc::new(registry));
    let app = create_router(state);
    (app, pool, fx)
}

/// Seed an active 'human' oauth_client (returns its varchar client_id + UUID).
async fn seed_active_human_client(pool: &PgPool, scopes: &[String]) -> (String, Uuid) {
    let unique = Uuid::new_v4().simple().to_string();
    let client_id = format!("epigraph_test_{unique}");
    let uuid = OAuthClientRepository::create(
        pool,
        &client_id,
        None, // client_secret_hash
        "Claude Connector Consent Test",
        "human",
        scopes, // allowed_scopes
        scopes, // granted_scopes
        "active",
        None, // agent_id
        None, // owner_id (self-FK; NULL is valid for 'human')
        None, // legal_entity_name
        None, // legal_contact_email
        None, // redirect_uris (this helper's callers seed the column via SQL UPDATE)
    )
    .await
    .expect("seed oauth_client");
    (client_id, uuid)
}

/// GET that returns (status, Location header) — for redirect assertions.
async fn get_redirect(app: axum::Router, uri: &str) -> (StatusCode, Option<String>) {
    let req = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let loc = resp
        .headers()
        .get(axum::http::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    (status, loc)
}

/// POST application/x-www-form-urlencoded (the consent endpoint uses axum Form,
/// NOT JSON) and return (status, Location header, every header).
async fn post_consent(
    app: axum::Router,
    body: &str,
) -> (StatusCode, Option<String>, axum::http::HeaderMap) {
    use axum::http::header;
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth/authorize/consent")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let loc = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    (status, loc, resp.headers().clone())
}

/// Seed an authorize session ALREADY transitioned to consent: create() it keyed by
/// a throwaway Google-CSRF state, then transition_to_consent() to bind the resolved
/// user + granted scopes under a fresh unique consent nonce — exactly the row state
/// the Google callback leaves behind, but without invoking Google. Returns the
/// consent ticket (nonce). The session carries the claude redirect_uri, the PKCE
/// challenge over VERIFIER, and a known claude_state to round-trip.
async fn seed_consent_session(
    pool: &PgPool,
    client_id: &str,
    resolved_user: Uuid,
    granted_scopes: &[String],
    claude_state: &str,
) -> String {
    let unique = Uuid::new_v4().simple().to_string();
    let google_state = format!("gstate_{unique}");
    let consent_nonce = format!("consent_{unique}");
    AuthorizeSessionRepository::create(
        pool,
        &google_state,
        client_id,
        REDIRECT_URI,
        &pkce_challenge(VERIFIER),
        Some("claims:read"),
        Some(claude_state),
        "google-verifier-unused-here",
        Utc::now() + Duration::minutes(10),
    )
    .await
    .expect("seed authorize session");
    AuthorizeSessionRepository::transition_to_consent(
        pool,
        &google_state,
        &consent_nonce,
        resolved_user,
        granted_scopes,
    )
    .await
    .expect("transition session to consent")
    .expect("transition returns the rotated row");
    consent_nonce
}

/// Pull the `code` and `state` query params out of a redirect Location.
fn parse_redirect_params(loc: &str) -> std::collections::HashMap<String, String> {
    let q = loc.split_once('?').map(|(_, q)| q).unwrap_or("");
    q.split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

#[sqlx::test(migrations = "../../migrations")]
async fn authorize_redirects_to_google(pool: PgPool) {
    // An active client whose redirect_uris contains exactly the claude callback.
    let (app, pool, _fx) = db_app_with_google(pool).await;
    let scopes = vec!["claims:read".to_string()];
    let (client_id, _uuid) = seed_active_human_client(&pool, &scopes).await;
    // seed_active_human_client passes None for redirect_uris, so seed the column
    // directly here: the authorize handler validates the request's redirect_uri
    // against client.redirect_uris, which must contain the exact claude callback.
    // (The DCR path in register.rs now persists redirect_uris via create's new
    // parameter; this helper keeps the SQL UPDATE to stay independent of it.)
    sqlx::query("UPDATE oauth_clients SET redirect_uris = $2 WHERE client_id = $1")
        .bind(&client_id)
        .bind(&[REDIRECT_URI.to_string()][..])
        .execute(&pool)
        .await
        .expect("seed redirect_uris");

    let uri = format!(
        "/oauth/authorize?response_type=code&client_id={client_id}\
         &redirect_uri={REDIRECT_URI}&code_challenge={}&code_challenge_method=S256&state=abc",
        pkce_challenge(VERIFIER)
    );
    let (status, loc) = get_redirect(app, &uri).await;

    assert!(
        status == StatusCode::SEE_OTHER || status == StatusCode::FOUND,
        "expected 303/302, got {status}"
    );
    let loc = loc.expect("redirect must carry a Location header");
    assert!(
        loc.starts_with(GOOGLE_AUTH_ENDPOINT),
        "Location must be the Google authorize URL, got: {loc}"
    );

    // A pending authorize session row must now exist for this client. The handler
    // keys it by a server-generated Google-CSRF state we don't see, so assert by
    // client_id (UUID-unique to this test, so the count is exactly 1).
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM oauth_authorize_sessions WHERE client_id = $1")
            .bind(&client_id)
            .fetch_one(&pool)
            .await
            .expect("count sessions");
    assert_eq!(
        count, 1,
        "authorize must persist exactly one pending session"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn consent_allow_mints_redeemable_code(pool: PgPool) {
    // End-to-end without Google: seed an active human client + an already-consented
    // session, POST Allow, follow the redirect's code, then redeem it at /oauth/token.
    let scopes = vec!["claims:read".to_string()];
    let (app, pool, jwt) = db_app(pool).await;
    let (client_id, client_uuid) = seed_active_human_client(&pool, &scopes).await;
    let claude_state = "claude-roundtrip-state-xyz";
    let ticket = seed_consent_session(&pool, &client_id, client_uuid, &scopes, claude_state).await;

    let (status, loc, headers) =
        post_consent(app.clone(), &format!("ticket={ticket}&decision=allow")).await;
    // axum's Redirect::to emits 303 See Other (the correct POST→GET redirect).
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "Allow must 303-redirect to the client redirect_uri"
    );
    // The Location carries the code: never cached, never sent as a referrer.
    assert_oauth_headers(&headers, "consent allow 303");
    let loc = loc.expect("Allow must carry a Location header");
    assert!(
        loc.starts_with(REDIRECT_URI),
        "redirect must target the claude callback, got: {loc}"
    );
    let params = parse_redirect_params(&loc);
    let code = params.get("code").expect("redirect must carry a code");
    assert_eq!(
        params.get("state").map(String::as_str),
        Some(claude_state),
        "client's original state must round-trip"
    );

    // The minted code must be looked up under blake3(code_bytes) — the SAME hash the
    // redeem path computes. (This is what binds mint and redeem; a mismatch here is
    // a code that can never be redeemed.)
    let code_hash = blake3::hash(code.as_bytes());
    let row_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM oauth_authorization_codes WHERE code_hash = $1)",
    )
    .bind(code_hash.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .expect("query code row");
    assert!(
        row_exists,
        "an authorization_code row must exist for blake3(code)"
    );

    // Redeem end-to-end: matching verifier + redirect_uri + client_id → 200 + JWT.
    let (rstatus, rbody) =
        post_form(app, "/oauth/token", &token_body(code, VERIFIER, &client_id)).await;
    assert_eq!(
        rstatus,
        StatusCode::OK,
        "redeem must succeed, body: {rbody}"
    );
    let access_token = rbody["access_token"]
        .as_str()
        .unwrap_or_else(|| panic!("no access_token in {rbody}"));
    let claims = jwt
        .validate_token(access_token)
        .expect("issued token must validate");
    assert_eq!(claims.aud, "epigraph-api");
    assert_eq!(
        claims.scopes, scopes,
        "token scopes must equal the session's granted scopes"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn consent_deny_redirects_with_error(pool: PgPool) {
    let scopes = vec!["claims:read".to_string()];
    let (app, pool, _jwt) = db_app(pool).await;
    let (client_id, client_uuid) = seed_active_human_client(&pool, &scopes).await;
    let ticket = seed_consent_session(&pool, &client_id, client_uuid, &scopes, "deny-state").await;

    let (status, loc, headers) = post_consent(app, &format!("ticket={ticket}&decision=deny")).await;

    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "Deny must 303-redirect back to the client"
    );
    assert_oauth_headers(&headers, "consent deny 303");
    let loc = loc.expect("Deny must carry a Location header");
    assert!(
        loc.starts_with(REDIRECT_URI),
        "deny redirect must target the claude callback, got: {loc}"
    );
    let params = parse_redirect_params(&loc);
    assert_eq!(
        params.get("error").map(String::as_str),
        Some("access_denied"),
        "deny must carry error=access_denied, got: {loc}"
    );
    assert!(
        !params.contains_key("code"),
        "deny must NOT mint a code, got: {loc}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn consent_control_byte_state_does_not_panic(pool: PgPool) {
    // Regression for the panic-on-attacker-input finding: axum's Query extractor
    // percent-DECODES the OAuth `state` before it lands in `claude_state`, so a client
    // that began /oauth/authorize with `state=%0A` makes the stored value a literal
    // control byte. The old `format!` + `Redirect::to` path fed that raw byte to
    // `HeaderValue::try_from`, whose `.expect()` PANICS. Seed the decoded value
    // directly (it is the exact row state the authorize step would leave) and assert a
    // clean 303 whose Location percent-encodes the byte instead of panicking.
    let scopes = vec!["claims:read".to_string()];
    let (app, pool, _jwt) = db_app(pool).await;
    let (client_id, client_uuid) = seed_active_human_client(&pool, &scopes).await;
    // A literal newline (0x0A) — the post-percent-decode value of `state=%0A`.
    let evil_state = "before\nafter";
    let ticket = seed_consent_session(&pool, &client_id, client_uuid, &scopes, evil_state).await;

    // Deny path (does not mint a code, isolating the redirect construction).
    let (status, loc, _) = post_consent(app, &format!("ticket={ticket}&decision=deny")).await;

    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "control-byte state must produce a clean redirect, not a panic"
    );
    let loc = loc.expect("redirect must carry a Location header");
    assert!(
        loc.starts_with(REDIRECT_URI),
        "redirect must still target the claude callback, got: {loc}"
    );
    // The byte must be percent-encoded in the Location (a valid header value), never
    // emitted raw. `%0A` is the encoding of the newline.
    assert!(
        loc.contains("state=before%0Aafter"),
        "control byte must be percent-encoded in the redirect, got: {loc}"
    );
    assert!(
        !loc.contains('\n'),
        "Location must not contain a raw control byte, got: {loc:?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn consent_ticket_is_single_use(pool: PgPool) {
    // take() deletes the session row, so a replayed ticket cannot mint a second code.
    let scopes = vec!["claims:read".to_string()];
    let (app, pool, _jwt) = db_app(pool).await;
    let (client_id, client_uuid) = seed_active_human_client(&pool, &scopes).await;
    let ticket =
        seed_consent_session(&pool, &client_id, client_uuid, &scopes, "single-use-state").await;

    let (status1, _loc1, _) =
        post_consent(app.clone(), &format!("ticket={ticket}&decision=allow")).await;
    assert_eq!(status1, StatusCode::SEE_OTHER, "first Allow must succeed");

    let (status2, _loc2, headers2) =
        post_consent(app, &format!("ticket={ticket}&decision=allow")).await;
    assert!(
        status2.is_client_error(),
        "a replayed consent ticket must be rejected (4xx), got {status2}"
    );
    assert_oauth_headers(&headers2, "replayed consent ticket 4xx");
}

// ── RFC 7591 dynamic client registration (Task 9) ────────────────────────────

/// POST a JSON body to `uri` and return (status, parsed JSON body).
async fn post_json2(app: axum::Router, uri: &str, body: serde_json::Value) -> (StatusCode, Value) {
    use axum::http::header;
    let req = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[sqlx::test(migrations = "../../migrations")]
async fn dcr_registration_returns_client_id_and_locks_redirect(pool: PgPool) {
    // A claude.ai-shaped DCR request (redirect_uris + response_types=[code], no
    // client_type) must create an ACTIVE public client and echo back the locked
    // redirect_uri verbatim per RFC 7591.
    let (app, _pool, _jwt) = db_app(pool).await;
    let (status, body) = post_json2(
        app,
        "/oauth/register",
        serde_json::json!({
            "client_name": "Claude",
            "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none"
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "DCR must return 201, got {status}"
    );
    assert!(
        body["client_id"]
            .as_str()
            .expect("client_id present")
            .starts_with("epigraph_"),
        "client_id must be a generated epigraph_ id, got: {:?}",
        body["client_id"]
    );
    assert_eq!(
        body["redirect_uris"][0], "https://claude.ai/api/mcp/auth_callback",
        "the locked redirect_uri must be echoed back, got: {:?}",
        body["redirect_uris"]
    );
}

#[tokio::test]
async fn dcr_rejects_non_claude_redirect_host() {
    // A DCR carrying a redirect_uri whose host is NOT claude.ai/claude.com must be
    // rejected with 400 BEFORE any DB access (the host allowlist runs first), so this
    // runs DB-free under the dummy-DB `app()` like authorization_code_missing_code.
    let (status, _body) = post_json2(
        app(),
        "/oauth/register",
        serde_json::json!({
            "client_name": "Evil",
            "redirect_uris": ["https://evil.example/api/mcp/auth_callback"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none"
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a non-claude redirect host must be rejected with 400, got {status}"
    );
}

/// The consent page (`GET /oauth/callback`'s 200) carries a single-use consent
/// ticket and an Allow button. It must not render inside another origin's frame
/// (a signed-in Google user could be walked onto Allow from an attacker page:
/// clickjacking) and must not be stored by a cache. Driven through the REAL
/// callback, not an error response: Google's token endpoint is a wiremock that
/// returns an ID token signed by the fixture key the JWKS serves, so the handler
/// validates it, provisions the user and renders the page.
#[sqlx::test(migrations = "../../migrations")]
async fn the_consent_page_cannot_be_framed_or_cached(pool: PgPool) {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};

    let fx = ProviderFixture::new().await;
    let now = Utc::now().timestamp();
    let id_token = fx.sign(&serde_json::json!({
        "iss": "https://accounts.google.com",
        "aud": "test-google-audience",
        "sub": format!("u002-{}", Uuid::new_v4().simple()),
        "email": "consent-headers@example.test",
        "email_verified": true,
        "iat": now,
        "exp": now + 600,
    }));
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "id_token": id_token })),
        )
        .mount(&fx.mock_server)
        .await;
    let mut cfg = google_cfg(&fx.jwks_url);
    cfg.token_endpoint = Some(format!("{}/token", fx.mock_server.uri()));
    let provider = Arc::new(
        GoogleProvider::from_config(&cfg, JwksCache::new()).expect("build GoogleProvider"),
    );
    let mut registry = ProviderRegistry::empty();
    registry
        .register(
            provider.clone() as Arc<dyn epigraph_api::oauth::providers::ExternalIdentityProvider>,
            Some(provider as Arc<dyn epigraph_api::oauth::providers::OidcRedirectFlow>),
        )
        .expect("register google");
    let app = create_router(
        AppState::with_db(pool.clone(), config())
            .with_dev_jwt_fallback()
            .with_providers(Arc::new(registry)),
    );

    let google_state = format!("gstate_{}", Uuid::new_v4().simple());
    AuthorizeSessionRepository::create(
        &pool,
        &google_state,
        "u002-requesting-app",
        REDIRECT_URI,
        &pkce_challenge(VERIFIER),
        Some("claims:read"),
        Some("claude-state"),
        "google-verifier",
        Utc::now() + Duration::minutes(10),
    )
    .await
    .expect("seed pending authorize session");

    let req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/oauth/callback?code=google-code&state={google_state}"
        ))
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let body = String::from_utf8_lossy(&body);
    assert_eq!(status, StatusCode::OK, "the consent page renders: {body}");
    assert!(
        body.contains("Authorize Claude") && body.contains("name=\"ticket\""),
        "this is the consent page with its ticket: {body}"
    );
    assert_oauth_headers(&headers, "consent page");
}

/// The router with one Google provider whose token endpoint is
/// `token_endpoint`. The returned fixture serves the provider's JWKS, so it
/// must outlive the router's requests.
async fn app_with_google_token_endpoint(
    pool: &PgPool,
    token_endpoint: String,
) -> (axum::Router, ProviderFixture) {
    let fx = ProviderFixture::new().await;
    let mut cfg = google_cfg(&fx.jwks_url);
    cfg.token_endpoint = Some(token_endpoint);
    let provider = Arc::new(
        GoogleProvider::from_config(&cfg, JwksCache::new()).expect("build GoogleProvider"),
    );
    let mut registry = ProviderRegistry::empty();
    registry
        .register(
            provider.clone() as Arc<dyn epigraph_api::oauth::providers::ExternalIdentityProvider>,
            Some(provider as Arc<dyn epigraph_api::oauth::providers::OidcRedirectFlow>),
        )
        .expect("register google");
    let app = create_router(
        AppState::with_db(pool.clone(), config())
            .with_dev_jwt_fallback()
            .with_providers(Arc::new(registry)),
    );
    (app, fx)
}

/// Drive `POST /oauth/google/exchange` (the device-style code exchange) against
/// a Google provider whose token endpoint is `token_endpoint`; return
/// `(status, body)`.
async fn exchange_against(pool: &PgPool, token_endpoint: String) -> (StatusCode, String) {
    let (app, _fx) = app_with_google_token_endpoint(pool, token_endpoint).await;
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth/google/exchange")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "code": "google-code",
                "code_verifier": VERIFIER,
                "redirect_uri": REDIRECT_URI,
            })
            .to_string(),
        ))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// Drive `GET /oauth/callback` for a fresh pending session against a Google
/// provider whose token endpoint is `token_endpoint`; return `(status, body)`.
async fn callback_against(pool: &PgPool, token_endpoint: String) -> (StatusCode, String) {
    let (app, _fx) = app_with_google_token_endpoint(pool, token_endpoint).await;

    let google_state = format!("gstate_{}", Uuid::new_v4().simple());
    AuthorizeSessionRepository::create(
        pool,
        &google_state,
        "upstream-redaction-app",
        REDIRECT_URI,
        &pkce_challenge(VERIFIER),
        Some("claims:read"),
        Some("claude-state"),
        "google-verifier",
        Utc::now() + Duration::minutes(10),
    )
    .await
    .expect("seed pending authorize session");
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/oauth/callback?code=google-code&state={google_state}"
        ))
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// A `logs_assert` predicate: ONE captured line holds both `message` (the
/// warn's own text) and `detail` (the withheld error's text). A bare
/// `logs_contain(detail)` would also accept any other line naming the same
/// text, such as an HTTP client's debug line for a request URI, so it would not
/// prove the warn carries the error.
fn on_one_line(
    message: &'static str,
    detail: &'static str,
) -> impl Fn(&[&str]) -> Result<(), String> {
    move |lines: &[&str]| {
        lines
            .iter()
            .any(|l| l.contains(message) && l.contains(detail))
            .then_some(())
            .ok_or_else(|| format!("no `{message}` line in the server log carries `{detail}`"))
    }
}

/// A wiremock identity provider with two token endpoints: `/token-error`
/// answers with an OAuth error body naming an internal host, and
/// `/token-garbage` answers 200 with an `id_token` that is not a JWT.
async fn misbehaving_idp() -> wiremock::MockServer {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let idp = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token-error"))
        .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
            "error": "invalid_grant from idp-internal-4b7e.corp"
        })))
        .mount(&idp)
        .await;
    Mock::given(method("POST"))
        .and(path("/token-garbage"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "id_token": "not-a-jwt-4b7e-payload" })),
        )
        .mount(&idp)
        .await;
    idp
}

/// A token endpoint nothing listens on; the transport error names its URL.
const UNREACHABLE_TOKEN_ENDPOINT: &str = "http://127.0.0.1:9/token-path-4b7e";

// The identity provider's error text stays on the server (backlog 49863d2c):
// a failed code exchange answers 502 with a fixed reason, whether the IdP
// answered with an error body or could not be reached at all, and a token that
// fails validation answers 401 with a fixed reason. One test per arm, so each
// arm's red and each probe's red is observed on its own.

/// The IdP answers the code exchange with an error body.
#[tracing_test::traced_test]
#[sqlx::test(migrations = "../../migrations")]
async fn the_callback_withholds_the_identity_providers_error_body(pool: PgPool) {
    let idp = misbehaving_idp().await;
    let (status, body) = callback_against(&pool, format!("{}/token-error", idp.uri())).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert!(
        !body.contains("idp-internal-4b7e") && !body.contains("invalid_grant"),
        "the IdP's error text reached the browser: {body}"
    );
    assert!(
        body.contains("the identity provider's code exchange failed"),
        "the 502 carries the fixed reason: {body}"
    );
    logs_assert(on_one_line("code exchange failed", "idp-internal-4b7e"));
}

/// The token endpoint cannot be reached; the transport error names its URL.
#[tracing_test::traced_test]
#[sqlx::test(migrations = "../../migrations")]
async fn the_callback_withholds_the_token_endpoints_transport_error(pool: PgPool) {
    let (status, body) = callback_against(&pool, UNREACHABLE_TOKEN_ENDPOINT.to_string()).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert!(
        !body.contains("token-path-4b7e") && !body.contains("127.0.0.1"),
        "the token endpoint's URL reached the browser: {body}"
    );
    assert!(
        body.contains("the identity provider's code exchange failed"),
        "the 502 carries the fixed reason: {body}"
    );
    logs_assert(on_one_line("code exchange failed", "token-path-4b7e"));
}

/// The exchange succeeds but the token does not validate.
#[tracing_test::traced_test]
#[sqlx::test(migrations = "../../migrations")]
async fn the_callback_withholds_the_validators_error_text(pool: PgPool) {
    let idp = misbehaving_idp().await;
    let (status, body) = callback_against(&pool, format!("{}/token-garbage", idp.uri())).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(
        !body.contains("InvalidAssertion") && !body.contains("4b7e"),
        "the validator's error text reached the browser: {body}"
    );
    assert!(
        body.contains("the identity provider's token could not be validated"),
        "the 401 carries the fixed reason: {body}"
    );
    // `ProviderError`'s Display of the validator's refusal: text that only the
    // withheld error carries, not the warn's own message.
    logs_assert(on_one_line(
        "id_token validation failed",
        "invalid assertion: bad header",
    ));
}

// The same redaction on the device-style exchange, `POST
// /oauth/:provider/exchange` (oauth/device.rs::exchange_endpoint), which maps
// the provider's `Upstream` error itself rather than through the callback.

/// The IdP answers the device exchange with an error body.
#[tracing_test::traced_test]
#[sqlx::test(migrations = "../../migrations")]
async fn the_device_exchange_withholds_the_identity_providers_error_body(pool: PgPool) {
    let idp = misbehaving_idp().await;
    let (status, body) = exchange_against(&pool, format!("{}/token-error", idp.uri())).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert!(
        !body.contains("idp-internal-4b7e") && !body.contains("invalid_grant"),
        "the IdP's error text reached the client: {body}"
    );
    assert!(
        body.contains("the identity provider request failed"),
        "the 502 carries the fixed reason: {body}"
    );
    logs_assert(on_one_line(
        "identity provider request failed",
        "idp-internal-4b7e",
    ));
}

/// The token endpoint cannot be reached; the transport error names its URL.
#[tracing_test::traced_test]
#[sqlx::test(migrations = "../../migrations")]
async fn the_device_exchange_withholds_the_token_endpoints_transport_error(pool: PgPool) {
    let (status, body) = exchange_against(&pool, UNREACHABLE_TOKEN_ENDPOINT.to_string()).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert!(
        !body.contains("token-path-4b7e") && !body.contains("127.0.0.1"),
        "the token endpoint's URL reached the client: {body}"
    );
    assert!(
        body.contains("the identity provider request failed"),
        "the 502 carries the fixed reason: {body}"
    );
    logs_assert(on_one_line(
        "identity provider request failed",
        "token-path-4b7e",
    ));
}

// ── Loopback (RFC 8252) redirect URIs: native MCP clients such as OpenAI Codex ──
//
// Codex's MCP OAuth (codex-rs/rmcp-client, perform_oauth_login.rs::resolve_redirect_uri
// and oauth_callback.rs) registers and authorizes with an IP-literal loopback
// callback, `http://127.0.0.1:<ephemeral port>/callback/<id>`; with a configured
// callback URL it registers `http://127.0.0.1/callback/...` WITHOUT a port and adds
// the live listener port only to the authorization request, relying on RFC 8252
// §7.3 ("the authorization server MUST allow any port to be specified at the time
// of the request for loopback IP redirect URIs").

/// A Codex-shaped callback id (base64url of 9 SHA-256 bytes of the MCP URL).
const CODEX_CALLBACK: &str = "http://127.0.0.1:53682/callback/Xq3vT0aBk9Lm";

#[sqlx::test(migrations = "../../migrations")]
async fn dcr_accepts_loopback_redirects_for_native_clients(pool: PgPool) {
    let app = create_router(
        AppState::with_db(pool.clone(), config())
            .with_dev_jwt_fallback()
            .with_providers(Arc::new(ProviderRegistry::default())),
    );
    for uri in [
        CODEX_CALLBACK,                           // Codex default: live port in the URI
        "http://127.0.0.1/callback/Xq3vT0aBk9Lm", // Codex configured callback: no port
        "http://127.0.0.1:53682/callback",        // Codex: bare /callback on the live port
        "http://[::1]:53682/callback",            // IPv6 loopback listener
        "http://localhost:53682/callback",        // Claude Code: the name localhost (5c98da7a)
    ] {
        let (status, body) = post_json2(
            app.clone(),
            "/oauth/register",
            serde_json::json!({
                "client_name": "Codex",
                "redirect_uris": [uri],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none"
            }),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "a loopback redirect_uri {uri} must register, got {status}: {body}"
        );
        assert_eq!(
            body["redirect_uris"][0], uri,
            "the loopback redirect_uri must be locked and echoed verbatim, got {body}"
        );
    }
}

#[tokio::test]
async fn dcr_rejects_loopback_lookalikes() {
    // Each of these must be refused by the allowlist BEFORE any DB access (dummy-DB
    // app): only an IP-literal loopback host over plain http, with no userinfo and
    // no fragment, is a loopback redirect.
    for uri in [
        "https://localhost:53682/callback", // loopback redirects are http, localhost too
        "http://user@localhost:53682/callback", // userinfo on localhost
        "http://localhost.evil.example:53682/callback", // a DNS name that starts like localhost
        "http://evil.localhost:53682/callback", // a subdomain of localhost is not localhost
        "http://localhost:53682/callback#frag", // RFC 6749 §3.1.2: no fragment
        "http://127.0.0.2:53682/callback",  // not THE loopback address
        "https://127.0.0.1:53682/callback", // loopback redirects are http
        "http://127.0.0.1.evil.example/callback", // a DNS name that starts like one
        "http://127.0.0.1:80@evil.example/callback", // userinfo trick: the host is evil.example
        "http://user@127.0.0.1:53682/callback", // userinfo on a loopback host
        "http://127.0.0.1:53682/callback#frag", // RFC 6749 §3.1.2: no fragment
        "http://evil.example:53682/callback",
        "ftp://127.0.0.1/callback",
    ] {
        let (status, _body) = post_json2(
            app(),
            "/oauth/register",
            serde_json::json!({
                "client_name": "Lookalike",
                "redirect_uris": [uri],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none"
            }),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{uri} is not an acceptable redirect and must be rejected with 400, got {status}"
        );
    }
}

/// The google-backed app for `pool`, plus an active client whose ONLY registered
/// redirect is `registered`.
async fn loopback_authorize_app(
    pool: &PgPool,
    registered: &str,
) -> (axum::Router, String, ProviderFixture) {
    let fx = ProviderFixture::new().await;
    let provider = Arc::new(
        GoogleProvider::from_config(&google_cfg(&fx.jwks_url), JwksCache::new())
            .expect("build GoogleProvider"),
    );
    let mut registry = ProviderRegistry::empty();
    registry
        .register(
            provider.clone() as Arc<dyn epigraph_api::oauth::providers::ExternalIdentityProvider>,
            Some(provider as Arc<dyn epigraph_api::oauth::providers::OidcRedirectFlow>),
        )
        .expect("register google");
    let app = create_router(
        AppState::with_db(pool.clone(), config())
            .with_dev_jwt_fallback()
            .with_providers(Arc::new(registry)),
    );
    let (client_id, _uuid) = seed_active_human_client(pool, &["claims:read".to_string()]).await;
    sqlx::query("UPDATE oauth_clients SET redirect_uris = $2 WHERE client_id = $1")
        .bind(&client_id)
        .bind(&[registered.to_string()][..])
        .execute(pool)
        .await
        .expect("seed redirect_uris");
    (app, client_id, fx)
}

fn authorize_uri(client_id: &str, redirect_uri: &str) -> String {
    let encoded: String = url::form_urlencoded::byte_serialize(redirect_uri.as_bytes()).collect();
    format!(
        "/oauth/authorize?response_type=code&client_id={client_id}\
         &redirect_uri={encoded}&code_challenge={}&code_challenge_method=S256&state=abc",
        pkce_challenge(VERIFIER)
    )
}

#[sqlx::test(migrations = "../../migrations")]
async fn authorize_accepts_any_request_port_for_a_registered_loopback_redirect(pool: PgPool) {
    // Registered WITHOUT a port (Codex's configured-callback shape); the request
    // carries the listener's ephemeral port.
    let registered = "http://127.0.0.1/callback/Xq3vT0aBk9Lm";
    let requested = "http://127.0.0.1:54321/callback/Xq3vT0aBk9Lm";
    let (app, client_id, _fx) = loopback_authorize_app(&pool, registered).await;

    let (status, loc) = get_redirect(app, &authorize_uri(&client_id, requested)).await;
    assert!(
        status == StatusCode::SEE_OTHER || status == StatusCode::FOUND,
        "a loopback redirect differing only in port must be accepted (RFC 8252 §7.3), got {status}"
    );
    assert!(
        loc.as_deref()
            .unwrap_or("")
            .starts_with(GOOGLE_AUTH_ENDPOINT),
        "the accepted request continues to the identity provider, got {loc:?}"
    );

    // The pending session keeps the REQUEST-time URI (with its port): that is where
    // the code is delivered and what the token exchange later compares exactly.
    let stored: String = sqlx::query_scalar(
        "SELECT redirect_uri FROM oauth_authorize_sessions WHERE client_id = $1",
    )
    .bind(&client_id)
    .fetch_one(&pool)
    .await
    .expect("one pending session");
    assert_eq!(stored, requested);
}

#[sqlx::test(migrations = "../../migrations")]
async fn authorize_relaxes_only_the_loopback_port(pool: PgPool) {
    let (app, client_id, _fx) =
        loopback_authorize_app(&pool, "http://127.0.0.1/callback/Xq3vT0aBk9Lm").await;
    for requested in [
        "http://127.0.0.1:54321/callback/other", // a different path
        "http://127.0.0.1:54321/callback/Xq3vT0aBk9Lm?x=1", // an added query
        "http://localhost:54321/callback/Xq3vT0aBk9Lm", // another loopback host than the registered one
        "http://[::1]:54321/callback/Xq3vT0aBk9Lm",     // a different loopback host
    ] {
        let (status, _loc) = get_redirect(app.clone(), &authorize_uri(&client_id, requested)).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{requested} differs from the registered loopback redirect in more than its port; got {status}"
        );
    }

    // The reverse: a localhost registration is not requested at an IP literal.
    let (app, client_id, _fx) =
        loopback_authorize_app(&pool, "http://localhost/callback/Xq3vT0aBk9Lm").await;
    for requested in [
        "http://127.0.0.1:54321/callback/Xq3vT0aBk9Lm",
        "http://[::1]:54321/callback/Xq3vT0aBk9Lm",
        "http://localhost:54321/callback/other",
    ] {
        let (status, _loc) = get_redirect(app.clone(), &authorize_uri(&client_id, requested)).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{requested} differs from the registered localhost redirect in more than its port; got {status}"
        );
    }

    // A hosted (https) redirect keeps exact matching: no port relaxation for claude.ai.
    let (app, client_id, _fx) = loopback_authorize_app(&pool, REDIRECT_URI).await;
    let (status, _loc) = get_redirect(
        app,
        &authorize_uri(&client_id, "https://claude.ai:8443/api/mcp/auth_callback"),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a claude.ai redirect with a different port must still be rejected, got {status}"
    );
}

/// The consent page `GET /oauth/callback` renders for a pending session whose
/// request carried `redirect_uri` (Google's token endpoint mocked as in
/// `the_consent_page_cannot_be_framed_or_cached`).
async fn consent_page_for(pool: &PgPool, redirect_uri: &str) -> (String, String) {
    consent_page_with_origins(pool, redirect_uri, RedirectOrigins::default()).await
}

/// [`consent_page_for`] on a server configured with `origins`
/// (`EPIGRAPH_OAUTH_REDIRECT_ORIGINS`).
async fn consent_page_with_origins(
    pool: &PgPool,
    redirect_uri: &str,
    origins: RedirectOrigins,
) -> (String, String) {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};

    let fx = ProviderFixture::new().await;
    let now = Utc::now().timestamp();
    let unique = Uuid::new_v4().simple().to_string();
    let email = format!("consent-{unique}@example.test");
    let id_token = fx.sign(&serde_json::json!({
        "iss": "https://accounts.google.com",
        "aud": "test-google-audience",
        "sub": format!("loopback-{unique}"),
        "email": email,
        "email_verified": true,
        "iat": now,
        "exp": now + 600,
    }));
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "id_token": id_token })),
        )
        .mount(&fx.mock_server)
        .await;
    let mut cfg = google_cfg(&fx.jwks_url);
    cfg.token_endpoint = Some(format!("{}/token", fx.mock_server.uri()));
    let provider = Arc::new(
        GoogleProvider::from_config(&cfg, JwksCache::new()).expect("build GoogleProvider"),
    );
    let mut registry = ProviderRegistry::empty();
    registry
        .register(
            provider.clone() as Arc<dyn epigraph_api::oauth::providers::ExternalIdentityProvider>,
            Some(provider as Arc<dyn epigraph_api::oauth::providers::OidcRedirectFlow>),
        )
        .expect("register google");
    let app = create_router(
        AppState::with_db(pool.clone(), config())
            .with_dev_jwt_fallback()
            .with_providers(Arc::new(registry))
            .with_oauth_redirect_origins(origins),
    );

    let google_state = format!("gstate_{}", Uuid::new_v4().simple());
    AuthorizeSessionRepository::create(
        pool,
        &google_state,
        "loopback-requesting-app",
        redirect_uri,
        &pkce_challenge(VERIFIER),
        Some("claims:read"),
        Some("client-state"),
        "google-verifier",
        Utc::now() + Duration::minutes(10),
    )
    .await
    .expect("seed pending authorize session");

    let req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/oauth/callback?code=google-code&state={google_state}"
        ))
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "the consent page renders");
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (String::from_utf8_lossy(&body).into_owned(), email)
}

#[sqlx::test(migrations = "../../migrations")]
async fn consent_names_a_local_application_for_a_loopback_redirect(pool: PgPool) {
    // The page must not tell a Codex (loopback) user that CLAUDE is asking: the
    // label follows the redirect's class, which the server validated, never the
    // self-declared DCR client_name.
    let (body, email) = consent_page_for(&pool, CODEX_CALLBACK).await;
    assert!(
        !body.contains("Claude"),
        "a loopback sign-in must not be presented as Claude: {body}"
    );
    assert!(
        body.contains("Authorize an application on this computer")
            && body.contains("http://127.0.0.1:53682"),
        "the page names a local application and the origin that receives access: {body}"
    );
    assert!(
        body.contains("name=\"ticket\"") && body.contains(&email),
        "it is still the consent page for the signed-in user: {body}"
    );

    // A hosted claude.ai redirect keeps the Claude wording.
    let (body, _email) = consent_page_for(&pool, REDIRECT_URI).await;
    assert!(
        body.contains("Authorize Claude"),
        "a claude.ai sign-in is still presented as Claude: {body}"
    );
}

// ── 5664ea1c: operator-configured redirect origins ───────────────────────

use epigraph_api::oauth::redirect::RedirectOrigins;

const PARTNER_CALLBACK: &str = "https://explorer.example.test/oauth/callback";

fn partner_origins() -> RedirectOrigins {
    RedirectOrigins::parse(Some("https://explorer.example.test")).expect("a valid origin")
}

fn dcr_body(redirect_uri: &str) -> serde_json::Value {
    serde_json::json!({
        "client_name": "Explorer",
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none"
    })
}

/// An operator adds a redirect origin by configuration: dynamic registration
/// with a callback on that origin succeeds and locks it; a callback on an
/// unlisted origin (or a lookalike of the listed one) is still refused on the
/// same server; and the same callback is refused by a server without the
/// setting, so the acceptance is the configuration's.
///
/// Catches: the allowlist ignoring the configured origins, and a configured
/// origin matched by prefix or suffix instead of exactly.
#[sqlx::test(migrations = "../../migrations")]
async fn dcr_accepts_a_configured_origin_and_refuses_an_unlisted_one(pool: PgPool) {
    let configured = create_router(
        AppState::with_db(pool.clone(), config())
            .with_dev_jwt_fallback()
            .with_oauth_redirect_origins(partner_origins()),
    );
    let (status, body) = post_json2(
        configured.clone(),
        "/oauth/register",
        dcr_body(PARTNER_CALLBACK),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "configured origin: {body}");
    assert_eq!(body["redirect_uris"][0], PARTNER_CALLBACK, "{body}");

    for unlisted in [
        "https://other.example.test/oauth/callback",
        "https://explorer.example.test.evil.test/oauth/callback",
        "https://explorer.example.test@evil.test/oauth/callback",
        "http://explorer.example.test/oauth/callback",
        "https://explorer.example.test:8443/oauth/callback",
    ] {
        let (status, body) =
            post_json2(configured.clone(), "/oauth/register", dcr_body(unlisted)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{unlisted}: {body}");
    }

    let (status, body) = post_json2(
        create_router(AppState::with_db(pool.clone(), config()).with_dev_jwt_fallback()),
        "/oauth/register",
        dcr_body(PARTNER_CALLBACK),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "without the setting the same origin is refused: {body}"
    );
}

/// The consent page for a configured origin names that origin, which the
/// server validated, and does not present the sign-in as Claude's.
#[sqlx::test(migrations = "../../migrations")]
async fn consent_names_the_configured_origin(pool: PgPool) {
    let (body, email) = consent_page_with_origins(&pool, PARTNER_CALLBACK, partner_origins()).await;
    assert!(
        !body.contains("Claude"),
        "a configured origin is not presented as Claude: {body}"
    );
    assert!(
        body.contains("https://explorer.example.test") && body.contains(&email),
        "the page names the origin that receives access: {body}"
    );
}

// ── 76691fdd: ChatGPT as a hosted MCP client + RFC 9207 issuer identification ─

/// ChatGPT's dynamic-registration callback when the authorization server
/// advertises RFC 9207 issuer identification.
const CHATGPT_REDIRECT: &str = "https://chatgpt.com/connector_platform_oauth_redirect";
/// ChatGPT's per-connector callback form (one opaque id segment).
const CHATGPT_CALLBACK: &str = "https://chatgpt.com/connector/oauth/cb_Test-01";

fn chatgpt_dcr_body(redirect_uri: &str) -> serde_json::Value {
    serde_json::json!({
        "client_name": "ChatGPT",
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none"
    })
}

/// Both ChatGPT callback forms register as a public client, and the
/// registration locks the exact URI.
///
/// Catches: the hosted allowlist not knowing ChatGPT (the registration is
/// refused with 400).
#[sqlx::test(migrations = "../../migrations")]
async fn dcr_accepts_chatgpt_callbacks(pool: PgPool) {
    let app = create_router(AppState::with_db(pool.clone(), config()).with_dev_jwt_fallback());
    for uri in [CHATGPT_REDIRECT, CHATGPT_CALLBACK] {
        let (status, body) =
            post_json2(app.clone(), "/oauth/register", chatgpt_dcr_body(uri)).await;
        assert_eq!(status, StatusCode::CREATED, "{uri} must register: {body}");
        assert_eq!(body["redirect_uris"][0], uri, "{body}");
        assert!(
            body["client_secret"].is_null(),
            "a public client gets no secret: {body}"
        );
    }
}

/// Only the two exact ChatGPT callback shapes are hosted. Each look-alike is
/// refused by the allowlist before any database access (dummy-DB app).
///
/// Catches: a ChatGPT entry matched by host or prefix (`chatgpt.com/` or
/// `chatgpt.com/connector/oauth/` followed by anything) instead of exactly.
#[tokio::test]
async fn dcr_rejects_chatgpt_lookalikes() {
    for uri in [
        "https://chatgpt.com.evil.example/connector_platform_oauth_redirect",
        "https://chatgpt.com:8443/connector_platform_oauth_redirect",
        "https://chatgpt.com:443/connector_platform_oauth_redirect",
        "http://chatgpt.com/connector_platform_oauth_redirect",
        "https://CHATGPT.com/connector_platform_oauth_redirect",
        "https://user@chatgpt.com/connector_platform_oauth_redirect",
        "https://chatgpt.com@evil.example/connector_platform_oauth_redirect",
        "https://chatgpt.com/connector_platform_oauth_redirect#frag",
        "https://chatgpt.com/connector_platform_oauth_redirect?x=1",
        "https://chatgpt.com/connector_platform_oauth_redirect/",
        "https://chatgpt.com/connector_platform_oauth_redirect_evil",
        "https://chatgpt.com/connector/oauth/",
        "https://chatgpt.com/connector/oauth/a/b",
        "https://chatgpt.com/connector/oauth/a/",
        "https://chatgpt.com/connector/oauth/a?x=1",
        "https://chatgpt.com/connector/oauth/a#frag",
        "https://chatgpt.com/connector/oauth/a%2Fb",
        "https://chatgpt.com/connector/oauth/..",
        "https://chatgpt.com/connector/oauth/a.b",
        "https://chatgpt.com:8443/connector/oauth/a",
        "https://user@chatgpt.com/connector/oauth/a",
        "https://chatgpt.com/other/callback",
        "https://chatgpt.com/",
    ] {
        let (status, _body) = post_json2(app(), "/oauth/register", chatgpt_dcr_body(uri)).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{uri} is not a ChatGPT callback and must be refused, got {status}"
        );
    }
}

/// The consent page for either ChatGPT callback names ChatGPT, which the server
/// matched, and never Claude; claude.ai keeps its wording.
///
/// Catches: a ChatGPT sign-in presented as Claude's (both hosted under one
/// label), or as an anonymous application.
#[sqlx::test(migrations = "../../migrations")]
async fn consent_names_chatgpt_for_a_chatgpt_redirect(pool: PgPool) {
    for uri in [CHATGPT_REDIRECT, CHATGPT_CALLBACK] {
        let (body, email) = consent_page_for(&pool, uri).await;
        assert!(
            body.contains("Authorize ChatGPT") && body.contains(&email),
            "{uri}: the page names ChatGPT and the signed-in user: {body}"
        );
        assert!(
            !body.contains("Claude"),
            "{uri}: not presented as Claude: {body}"
        );
    }
    let (body, _email) = consent_page_for(&pool, REDIRECT_URI).await;
    assert!(body.contains("Authorize Claude"), "{body}");
}

/// Pull `name="ticket" value="…"` out of a rendered consent page.
fn consent_ticket(page: &str) -> String {
    let after = page
        .split_once(r#"name="ticket" value=""#)
        .map(|(_, rest)| rest)
        .unwrap_or_else(|| panic!("no consent ticket in: {page}"));
    after.split('"').next().unwrap_or_default().to_string()
}

/// POST a real `application/x-www-form-urlencoded` body (what a hosted MCP
/// client sends to the token endpoint).
async fn post_urlencoded(
    app: axum::Router,
    uri: &str,
    pairs: &[(&str, &str)],
) -> (StatusCode, Value) {
    use axum::http::header;
    let body: String = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs.iter().copied())
        .finish();
    let req = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// A router with a Google provider whose token endpoint returns an ID token for
/// a fresh user, configured with `origins`. Returns the fixture (its mock
/// server must outlive the requests) and the user's email.
async fn app_signing_in_a_user(
    pool: &PgPool,
    origins: RedirectOrigins,
) -> (axum::Router, ProviderFixture, String) {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};

    let fx = ProviderFixture::new().await;
    let now = Utc::now().timestamp();
    let unique = Uuid::new_v4().simple().to_string();
    let email = format!("chatgpt-{unique}@example.test");
    let id_token = fx.sign(&serde_json::json!({
        "iss": "https://accounts.google.com",
        "aud": "test-google-audience",
        "sub": format!("chatgpt-{unique}"),
        "email": email,
        "email_verified": true,
        "iat": now,
        "exp": now + 600,
    }));
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "id_token": id_token })),
        )
        .mount(&fx.mock_server)
        .await;
    let mut cfg = google_cfg(&fx.jwks_url);
    cfg.token_endpoint = Some(format!("{}/token", fx.mock_server.uri()));
    let provider = Arc::new(
        GoogleProvider::from_config(&cfg, JwksCache::new()).expect("build GoogleProvider"),
    );
    let mut registry = ProviderRegistry::empty();
    registry
        .register(
            provider.clone() as Arc<dyn epigraph_api::oauth::providers::ExternalIdentityProvider>,
            Some(provider as Arc<dyn epigraph_api::oauth::providers::OidcRedirectFlow>),
        )
        .expect("register google");
    let app = create_router(
        AppState::with_db(pool.clone(), config())
            .with_dev_jwt_fallback()
            .with_providers(Arc::new(registry))
            .with_oauth_redirect_origins(origins),
    );
    (app, fx, email)
}

/// The whole sign-in a ChatGPT connector performs, against one server:
/// dynamic registration as a public client, `/oauth/authorize` with PKCE S256
/// and an RFC 8707 `resource`, the identity provider's callback, consent, and
/// the code redeemed at `/oauth/token` with the verifier and no secret. The
/// consent page names ChatGPT (never Claude), and the authorization response
/// carries the client's `state` and the RFC 9207 `iss`, equal to the issuer
/// the metadata document advertises.
///
/// Catches: ChatGPT's callback refused at registration; a hosted ChatGPT
/// sign-in presented as Claude's; an authorization response without `iss`.
#[sqlx::test(migrations = "../../migrations")]
async fn chatgpt_signs_in_as_a_public_pkce_client(pool: PgPool) {
    chatgpt_sign_in(&pool, RedirectOrigins::default(), CHATGPT_REDIRECT).await;
}

/// A ChatGPT connector's sign-in: registered and requested at the same URI.
async fn chatgpt_sign_in(pool: &PgPool, origins: RedirectOrigins, redirect_uri: &str) {
    public_pkce_sign_in(
        pool,
        origins,
        &SignIn {
            client_name: "ChatGPT",
            registered: redirect_uri,
            requested: redirect_uri,
            heading: "Authorize ChatGPT",
            not_named: &["Claude"],
        },
    )
    .await;
}

/// The same sign-in on a server whose operator ALSO lists
/// `https://chatgpt.com` as a redirect origin (the interim setting): the
/// hosted entry still wins, so the page still names ChatGPT.
#[sqlx::test(migrations = "../../migrations")]
async fn chatgpt_signs_in_with_chatgpt_also_a_configured_origin(pool: PgPool) {
    let origins = RedirectOrigins::parse(Some("https://chatgpt.com")).expect("a valid origin");
    chatgpt_sign_in(&pool, origins, CHATGPT_CALLBACK).await;
}

/// One public PKCE client's sign-in, as [`public_pkce_sign_in`] drives it.
struct SignIn<'a> {
    /// The self-declared DCR `client_name` (never shown to the user).
    client_name: &'a str,
    /// The redirect URI the client registers.
    registered: &'a str,
    /// The redirect URI it authorizes and redeems with (a loopback client's
    /// request-time port may differ from the registered one).
    requested: &'a str,
    /// The consent page's heading for this redirect's class.
    heading: &'a str,
    /// Client names the consent page must not show.
    not_named: &'a [&'a str],
}

/// The whole sign-in a hosted or native MCP client performs, against one
/// server: dynamic registration as a public client, `/oauth/authorize` with
/// PKCE S256 and an RFC 8707 `resource`, the identity provider's callback,
/// consent, the code redeemed at `/oauth/token` with the verifier and no
/// secret, and one refresh.
async fn public_pkce_sign_in(pool: &PgPool, origins: RedirectOrigins, c: &SignIn<'_>) {
    let (app, _fx, email) = app_signing_in_a_user(pool, origins).await;
    let redirect_uri = c.requested;

    // 1. Dynamic client registration.
    let mut dcr = chatgpt_dcr_body(c.registered);
    dcr["client_name"] = serde_json::json!(c.client_name);
    let (status, reg) = post_json2(app.clone(), "/oauth/register", dcr).await;
    assert_eq!(status, StatusCode::CREATED, "registration: {reg}");
    let client_id = reg["client_id"].as_str().expect("client_id").to_string();

    // 2. /oauth/authorize, as a hosted MCP client sends it (resource
    // indicator included).
    let encoded: String = url::form_urlencoded::byte_serialize(redirect_uri.as_bytes()).collect();
    let resource: String =
        url::form_urlencoded::byte_serialize(b"https://test.example/mcp").collect();
    let (status, loc) = get_redirect(
        app.clone(),
        &format!(
            "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri={encoded}\
             &code_challenge={}&code_challenge_method=S256&state=chatgpt-state&scope=claims%3Aread\
             &resource={resource}",
            pkce_challenge(VERIFIER)
        ),
    )
    .await;
    assert!(
        status == StatusCode::SEE_OTHER || status == StatusCode::FOUND,
        "authorize continues to the identity provider, got {status}"
    );
    let google = url::Url::parse(&loc.expect("a Location")).expect("an absolute URL");
    let google_state = google
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .expect("the identity provider redirect carries a state");

    // 3. The identity provider returns; the consent page names the client
    // from the redirect's class.
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/oauth/callback?code=google-code&state={google_state}"
        ))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "the consent page renders");
    let page = resp.into_body().collect().await.unwrap().to_bytes();
    let page = String::from_utf8_lossy(&page).into_owned();
    assert!(
        page.contains(c.heading) && page.contains(&email),
        "the page reads {:?} and names the signed-in user: {page}",
        c.heading
    );
    for other in c.not_named {
        assert!(
            !page.contains(other),
            "this sign-in must not be presented as {other}: {page}"
        );
    }

    // 4. Consent: the authorization response goes to the exact registered URI.
    let ticket = consent_ticket(&page);
    let (status, loc, _) =
        post_consent(app.clone(), &format!("ticket={ticket}&decision=allow")).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let back = url::Url::parse(&loc.expect("a Location")).expect("an absolute URL");
    let params: std::collections::HashMap<String, String> =
        back.query_pairs().into_owned().collect();
    let mut without_query = back.clone();
    without_query.set_query(None);
    assert_eq!(without_query.as_str(), redirect_uri);
    assert_eq!(
        params.get("state").map(String::as_str),
        Some("chatgpt-state")
    );
    let (_, meta) = get_json(app.clone(), "/.well-known/oauth-authorization-server").await;
    assert_eq!(
        params.get("iss").map(String::as_str),
        meta["issuer"].as_str(),
        "RFC 9207: the response's iss is the metadata issuer: {back}"
    );
    let code = params.get("code").expect("a code").clone();

    // 5. Token: public client, PKCE verifier, no secret, form-encoded.
    let (status, tok) = post_urlencoded(
        app.clone(),
        "/oauth/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("code_verifier", VERIFIER),
            ("redirect_uri", redirect_uri),
            ("client_id", &client_id),
            ("resource", "https://test.example/mcp"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the code redeems: {tok}");
    assert!(
        tok["access_token"].as_str().is_some_and(|t| !t.is_empty()),
        "{tok}"
    );
    assert_eq!(tok["scope"], "claims:read", "{tok}");

    // 6. Refresh: a hosted client keeps the connection alive by refreshing, as the same
    // public client (its DCR `client_id`, no secret, the same `resource`).
    let refresh = tok["refresh_token"]
        .as_str()
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| panic!("a public PKCE client gets a refresh token: {tok}"))
        .to_string();
    let (status, refreshed) = post_urlencoded(
        app,
        "/oauth/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh),
            ("client_id", &client_id),
            ("resource", "https://test.example/mcp"),
        ],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the refresh token redeems: {refreshed}"
    );
    assert!(
        refreshed["access_token"]
            .as_str()
            .is_some_and(|t| !t.is_empty()),
        "{refreshed}"
    );
    assert!(
        refreshed["refresh_token"]
            .as_str()
            .is_some_and(|t| !t.is_empty() && t != refresh),
        "the refresh rotates to a new token: {refreshed}"
    );
    assert_eq!(refreshed["scope"], "claims:read", "{refreshed}");
}

// ── b0c053df: Google Antigravity as a hosted MCP client ─────────────────

/// Antigravity's one documented OAuth callback (it has no loopback fallback).
const ANTIGRAVITY_REDIRECT: &str = "https://antigravity.google/oauth-callback";

/// Antigravity's whole sign-in with NO configured redirect origin: the
/// built-in exact callback alone lets it register, and the consent page
/// names it.
///
/// Catches: the callback refused at registration (400) without an operator
/// origin, which is how Antigravity's dynamic registration failed before.
#[sqlx::test(migrations = "../../migrations")]
async fn antigravity_signs_in_as_a_public_pkce_client(pool: PgPool) {
    antigravity_sign_in(&pool, RedirectOrigins::default()).await;
}

/// The same sign-in on a server whose operator ALSO lists
/// `https://antigravity.google` (the interim whole-origin setting): the
/// hosted entry wins, so the page still names Antigravity rather than "the
/// application at" an origin.
#[sqlx::test(migrations = "../../migrations")]
async fn antigravity_signs_in_with_its_origin_also_configured(pool: PgPool) {
    let origins =
        RedirectOrigins::parse(Some("https://antigravity.google")).expect("a valid origin");
    antigravity_sign_in(&pool, origins).await;
}

async fn antigravity_sign_in(pool: &PgPool, origins: RedirectOrigins) {
    public_pkce_sign_in(
        pool,
        origins,
        &SignIn {
            client_name: "Antigravity",
            registered: ANTIGRAVITY_REDIRECT,
            requested: ANTIGRAVITY_REDIRECT,
            heading: "Authorize Google Antigravity",
            not_named: &["Claude", "ChatGPT", "Authorize an application"],
        },
    )
    .await;
}

/// Only the exact Antigravity callback is hosted. Each look-alike is refused
/// by the allowlist before any database access (dummy-DB app).
///
/// Catches: an Antigravity entry matched by host, prefix or parsed URL
/// instead of the exact string.
#[tokio::test]
async fn dcr_rejects_antigravity_lookalikes() {
    for uri in [
        "https://antigravity.google.evil.example/oauth-callback",
        "https://evil.antigravity.google/oauth-callback",
        "https://antigravity.google:443/oauth-callback",
        "https://antigravity.google:8443/oauth-callback",
        "http://antigravity.google/oauth-callback",
        "https://ANTIGRAVITY.google/oauth-callback",
        "https://user@antigravity.google/oauth-callback",
        "https://antigravity.google@evil.example/oauth-callback",
        "https://antigravity.google/oauth-callback#frag",
        "https://antigravity.google/oauth-callback?x=1",
        "https://antigravity.google/oauth-callback/",
        "https://antigravity.google/oauth-callback-evil",
        "https://antigravity.google/other/callback",
        "https://antigravity.google/",
    ] {
        let (status, _body) = post_json2(app(), "/oauth/register", chatgpt_dcr_body(uri)).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{uri} is not Antigravity's callback and must be refused, got {status}"
        );
    }
}

// ── 5c98da7a: Claude Code's direct HTTP MCP login on http://localhost ─────

/// Claude Code registers `http://localhost:<port>/callback` and, on a later
/// login, listens on a fresh port: registration, authorize at the new port,
/// consent, token and refresh all succeed with the request-time URI. The
/// consent page is the loopback one ("an application on this computer"),
/// never a named client, whatever `client_name` says.
///
/// Catches: `localhost` refused as a loopback host (the registration is a
/// 400), or its port not relaxed at `/oauth/authorize`.
#[sqlx::test(migrations = "../../migrations")]
async fn claude_code_signs_in_over_a_localhost_loopback(pool: PgPool) {
    public_pkce_sign_in(
        &pool,
        RedirectOrigins::default(),
        &SignIn {
            client_name: "Claude Code",
            registered: "http://localhost:53682/callback",
            requested: "http://localhost:61234/callback",
            heading: "Authorize an application on this computer",
            // The loopback class cannot tell which local application asked,
            // so the page names none: not the self-declared client_name, and
            // not Codex, which the page once offered as its example.
            not_named: &["Claude", "ChatGPT", "Codex"],
        },
    )
    .await;
}

/// The server's config with `public_base_url` = `base`.
fn config_with_base(base: &str) -> ApiConfig {
    ApiConfig {
        public_base_url: base.to_string(),
        ..config()
    }
}

/// RFC 9207: every authorization response (Allow and Deny alike) carries
/// `iss`, equal to the `issuer` the metadata document advertises, and the
/// metadata says so. A configured base URL with a trailing slash is the same
/// issuer in both places.
///
/// Catches: `iss` missing from either response; an `iss` that drifts from the
/// metadata `issuer` (for example a trailing slash kept on one side only); the
/// metadata flag missing, which makes a conforming client ignore `iss`.
#[sqlx::test(migrations = "../../migrations")]
async fn authorization_responses_identify_the_issuer(pool: PgPool) {
    let state = AppState::with_db(pool.clone(), config_with_base("https://test.example/"))
        .with_dev_jwt_fallback()
        .with_providers(Arc::new(ProviderRegistry::default()));
    let app = create_router(state);

    let (_, meta) = get_json(app.clone(), "/.well-known/oauth-authorization-server").await;
    assert_eq!(meta["issuer"], "https://test.example");
    assert_eq!(
        meta["authorization_response_iss_parameter_supported"],
        Value::Bool(true),
        "{meta}"
    );

    let scopes = vec!["claims:read".to_string()];
    let (client_id, client_uuid) = seed_active_human_client(&pool, &scopes).await;
    for decision in ["allow", "deny"] {
        let ticket =
            seed_consent_session(&pool, &client_id, client_uuid, &scopes, "iss-state").await;
        let (status, loc, _) =
            post_consent(app.clone(), &format!("ticket={ticket}&decision={decision}")).await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{decision}");
        let back = url::Url::parse(&loc.expect("a Location")).expect("an absolute URL");
        let params: std::collections::HashMap<String, String> =
            back.query_pairs().into_owned().collect();
        assert_eq!(
            params.get("iss").map(String::as_str),
            Some("https://test.example"),
            "{decision}: {back}"
        );
        assert_eq!(params.get("state").map(String::as_str), Some("iss-state"));
    }

    // RFC 9728 section 3: the protected resource names this same issuer as its
    // authorization server, which is where a client discovers the issuer it
    // then holds `iss` to.
    let (_, prm) = get_json(app, "/.well-known/oauth-protected-resource").await;
    assert_eq!(prm["authorization_servers"][0], meta["issuer"], "{prm}");
}

/// RFC 7591 section 2 makes `client_name` OPTIONAL. A dynamic registration
/// without one gets a server-chosen name (the consent page names the client
/// by its validated callback, never by this field); a legacy EpiGraph
/// registration (one that names a `client_type`) still has to supply it.
///
/// Catches: a hosted client whose registration omits the name refused before
/// any of the allowlist runs (axum's JSON extractor 422).
#[sqlx::test(migrations = "../../migrations")]
async fn dcr_without_a_client_name_registers(pool: PgPool) {
    let app = create_router(AppState::with_db(pool.clone(), config()).with_dev_jwt_fallback());
    let mut body = chatgpt_dcr_body(CHATGPT_REDIRECT);
    body.as_object_mut().unwrap().remove("client_name");
    let (status, reg) = post_json2(app.clone(), "/oauth/register", body).await;
    assert_eq!(status, StatusCode::CREATED, "{reg}");
    assert!(
        reg["client_name"].as_str().is_some_and(|n| !n.is_empty()),
        "the server names the client: {reg}"
    );

    let (status, reg) = post_json2(
        app,
        "/oauth/register",
        serde_json::json!({ "client_type": "human", "redirect_uris": [CHATGPT_REDIRECT] }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{reg}");
}
