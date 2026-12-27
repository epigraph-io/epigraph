#![cfg(feature = "db")]
//! Refresh-grant hardening (U002 follow-ups), end to end on a pool whose every
//! connection runs as the deployed application role.
//!
//! * The refresh grant's `invalid_scope` gate runs AFTER the mint chokepoint
//!   (`oauth::scopes::grantable`), so a `scope` naming only what the chokepoint
//!   strips is refused and the chain is kept (backlog a02bb75f).
//! * A refresh chain stores the CONSENTED scopes, not the chokepoint's output,
//!   so an arm-then-disarm of migration 128's switch is reversible for the
//!   chains minted while it was armed (backlog 35a89d3d).
//! * A confidential client (agent, service) authenticates on the refresh
//!   grant with the credential the `client_credentials` grant verifies, and a
//!   `client_id` on the request must be the chain's own (backlog 0306711a).
//! * An authorization-code chain is bound to the connector app that obtained
//!   it (migration 174): a suspended app keeps no live chain, and an operator
//!   can revoke one app's chains of one person (backlog 7a2111e6).
//!
//! Each test names the defect it catches.

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use base64::Engine as _;
use chrono::{Duration, Utc};
use epigraph_api::{create_router, ApiConfig, AppState};
use epigraph_auth::{EpiGraphClaims, JwtConfig};
use epigraph_db::repos::authorization_code::AuthorizationCodeRepository;
use epigraph_db::repos::oauth_client::OAuthClientRepository;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const REDIRECT_URI: &str = "https://claude.ai/api/mcp/auth_callback";
const VERIFIER: &str = "a11-fixed-pkce-code-verifier-of-adequate-length-0123456789";
const HELD: &[&str] = &["claims:read", "claims:admin"];

fn config() -> ApiConfig {
    ApiConfig {
        require_packet_signatures: false,
        max_request_size: 1024 * 1024,
        public_base_url: "https://test.example".to_string(),
        allow_all_identities: true,
    }
}

fn v(xs: &[&str]) -> Vec<String> {
    xs.iter().map(|s| (*s).to_string()).collect()
}

async fn url_for(pool: &PgPool) -> String {
    let db: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(pool)
        .await
        .expect("current_database()");
    let base = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let prefix = base
        .split_once('?')
        .map_or(base.as_str(), |(a, _)| a)
        .trim_end_matches('/')
        .rsplit_once('/')
        .expect("DATABASE_URL must carry a database path")
        .0
        .to_string();
    format!("{prefix}/{db}")
}

/// A pool whose every connection is `epigraph_app`.
async fn app_role_pool(pool: &PgPool) -> PgPool {
    use sqlx::Executor;
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .after_connect(|conn, _meta| {
            Box::pin(async move {
                conn.execute("SET SESSION AUTHORIZATION epigraph_app")
                    .await?;
                Ok(())
            })
        })
        .connect(&url_for(pool).await)
        .await
        .expect("application-role pool")
}

/// Reads migration 128's switch on EVERY request: these tests arm and disarm
/// mid-run.
async fn state(pool: &PgPool) -> AppState {
    AppState::with_db(app_role_pool(pool).await, config())
        .with_dev_jwt_fallback()
        .with_admin_scope_arming_ttl(std::time::Duration::ZERO)
}

async fn post_token(app: &axum::Router, body: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(Method::POST)
        .uri("/oauth/token")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Arm (or disarm) migration 128's switch, as the harness.
async fn set_armed(pool: &PgPool, armed: bool) {
    sqlx::query(
        "SELECT * FROM public.epigraph_set_admin_scope_enforcement($1, 'oauth_refresh_hardening')",
    )
    .bind(armed)
    .execute(pool)
    .await
    .expect("set the switch");
}

/// The access token's scopes, sorted.
fn token_scopes(jwt: &JwtConfig, body: &Value) -> Vec<String> {
    let token = body["access_token"].as_str().expect("access_token");
    let claims: EpiGraphClaims = jwt.validate_token(token).expect("the token validates");
    let mut scopes = claims.scopes;
    scopes.sort();
    scopes
}

fn refresh_grant(token: &str) -> Value {
    json!({ "grant_type": "refresh_token", "refresh_token": token })
}

fn refresh_token_of(body: &Value) -> String {
    body["refresh_token"]
        .as_str()
        .unwrap_or_else(|| panic!("a refresh token: {body}"))
        .to_string()
}

// ── Fixtures ─────────────────────────────────────────────────────────────────

/// An active client of `client_type` holding `scopes`, with no secret.
async fn client_row(pool: &PgPool, client_id: &str, client_type: &str, scopes: &[String]) -> Uuid {
    OAuthClientRepository::create(
        pool,
        client_id,
        None,
        "a11 client",
        client_type,
        scopes,
        scopes,
        "active",
        None,
        None,
        None,
        None,
        None,
    )
    .await
    .expect("seed client")
}

/// One authorization code: obtained by the connector app `app_client_id`,
/// for the per-user human client `human`, consented with `scopes`.
async fn code_for(pool: &PgPool, app_client_id: &str, human: Uuid, scopes: &[String]) -> String {
    let code = format!("code_{}", Uuid::new_v4().simple());
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Sha256::digest(VERIFIER.as_bytes()));
    AuthorizationCodeRepository::create(
        pool,
        blake3::hash(code.as_bytes()).as_bytes(),
        app_client_id,
        human,
        REDIRECT_URI,
        &challenge,
        scopes,
        None,
        Utc::now() + Duration::minutes(5),
    )
    .await
    .expect("seed code");
    code
}

fn code_grant(code: &str, client_id: &str) -> Value {
    json!({
        "grant_type": "authorization_code",
        "code": code,
        "code_verifier": VERIFIER,
        "redirect_uri": REDIRECT_URI,
        "client_id": client_id,
    })
}

/// A human client that is its own connector (the single-row fixture the
/// older suites use), holding and consenting `HELD`. Returns its client_id
/// and one code.
async fn self_connector_code(pool: &PgPool) -> (String, String) {
    let client_id = format!("a11_{}", Uuid::new_v4().simple());
    let id = client_row(pool, &client_id, "human", &v(HELD)).await;
    let code = code_for(pool, &client_id, id, &v(HELD)).await;
    (client_id, code)
}

// ── a02bb75f: the invalid_scope gate runs after the chokepoint ───────────────

/// A refresh whose `scope` names only a scope the mint chokepoint strips (an
/// admin-only scope, with migration 128's switch armed) issues nothing: it is
/// `invalid_scope` in the RFC 6749 section 5.2 shape, and the chain is kept.
///
/// Catches: the emptiness gate testing the pre-chokepoint set only, which
/// answered 200 with an empty-scope token and rotated the chain.
#[sqlx::test(migrations = "../../migrations")]
async fn a_refresh_scope_naming_only_a_stripped_scope_is_invalid_scope_and_keeps_the_chain(
    pool: PgPool,
) {
    let (client_id, code) = self_connector_code(&pool).await;
    let st = state(&pool).await;
    let jwt = st.jwt_config.clone();
    let app = create_router(st);
    // Minted UNARMED, so the chain holds claims:admin whatever the store
    // rule; then armed.
    let (status, body) = post_token(&app, code_grant(&code, &client_id)).await;
    assert_eq!(status, StatusCode::OK, "code grant: {body}");
    let r0 = refresh_token_of(&body);
    set_armed(&pool, true).await;

    let (status, body) = post_token(
        &app,
        json!({ "grant_type": "refresh_token", "refresh_token": r0, "scope": "claims:admin" }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "scope=claims:admin issues nothing while armed: {body}"
    );
    assert_eq!(body["error"], "invalid_scope", "RFC 6749 5.2 shape: {body}");
    assert!(
        body.get("access_token").is_none(),
        "no token issued: {body}"
    );

    let (status, body) = post_token(&app, refresh_grant(&r0)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the refused request did not spend the presented token: {body}"
    );
    assert_eq!(token_scopes(&jwt, &body), v(&["claims:read"]));
}

/// The 2026-10-08 operator ruling keeps partial overlap LENIENT after the
/// chokepoint too: a `scope` naming one issuable scope and one the chokepoint
/// strips issues the issuable one (200) and rotates the chain. A behaviour
/// pin: it passes on the base as well; it fails if the post-chokepoint gate
/// is made strict (refusing whenever the chokepoint stripped a named scope).
#[sqlx::test(migrations = "../../migrations")]
async fn a_refresh_scope_naming_a_stripped_and_an_issuable_scope_issues_the_issuable_one(
    pool: PgPool,
) {
    let (client_id, code) = self_connector_code(&pool).await;
    let st = state(&pool).await;
    let jwt = st.jwt_config.clone();
    let app = create_router(st);
    let (status, body) = post_token(&app, code_grant(&code, &client_id)).await;
    assert_eq!(status, StatusCode::OK, "code grant: {body}");
    let r0 = refresh_token_of(&body);
    set_armed(&pool, true).await;

    let (status, body) = post_token(
        &app,
        json!({
            "grant_type": "refresh_token",
            "refresh_token": r0,
            "scope": "claims:read claims:admin",
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "partial overlap stays lenient while armed: {body}"
    );
    assert_eq!(token_scopes(&jwt, &body), v(&["claims:read"]));
    assert!(
        body["refresh_token"].as_str().is_some_and(|r| r != r0),
        "a rotated successor: {body}"
    );
    let (status, body) = post_token(&app, refresh_grant(&r0)).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the presented token was spent by the rotation: {body}"
    );
}

/// The post-chokepoint refusal applies only to a request that NAMED a scope.
/// On a chain whose every scope is admin-only, refreshed while armed: a named
/// `claims:admin` is `invalid_scope` and keeps the chain; a blank `scope`
/// (`" "`) and an absent one mean "as originally granted" (RFC 6749
/// section 6) and are answered, not refused (200, nothing the chokepoint
/// stripped in the access token).
///
/// Catches: the `names_a_scope` conjunct dropped, which turned every armed
/// refresh of an admin-only chain into `invalid_scope`.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unnamed_refresh_scope_is_not_the_named_scope_refusal(pool: PgPool) {
    let client_id = format!("a11_adm_{}", Uuid::new_v4().simple());
    let id = client_row(&pool, &client_id, "human", &v(&["claims:admin"])).await;
    let code = code_for(&pool, &client_id, id, &v(&["claims:admin"])).await;
    let st = state(&pool).await;
    let jwt = st.jwt_config.clone();
    let app = create_router(st);
    let (status, body) = post_token(&app, code_grant(&code, &client_id)).await;
    assert_eq!(status, StatusCode::OK, "code grant: {body}");
    assert_eq!(
        token_scopes(&jwt, &body),
        v(&["claims:admin"]),
        "PREMISE: unarmed, the chain issues claims:admin"
    );
    let r0 = refresh_token_of(&body);
    set_armed(&pool, true).await;

    let (status, body) = post_token(
        &app,
        json!({ "grant_type": "refresh_token", "refresh_token": r0, "scope": "claims:admin" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "named, stripped: {body}");
    assert_eq!(body["error"], "invalid_scope", "named, stripped: {body}");

    let (status, body) = post_token(
        &app,
        json!({ "grant_type": "refresh_token", "refresh_token": r0, "scope": " " }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a blank scope names nothing, so it is not refused: {body}"
    );
    assert_eq!(token_scopes(&jwt, &body), Vec::<String>::new());
    let r1 = refresh_token_of(&body);

    let (status, body) = post_token(&app, refresh_grant(&r1)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "an absent scope names nothing, so it is not refused: {body}"
    );
    assert_eq!(token_scopes(&jwt, &body), Vec::<String>::new());
}

// ── 35a89d3d: the chain stores the consent, not the chokepoint's output ──────

// The external grant's fixture (shared with the provider suites).
mod oauth_providers;

use std::sync::Arc;

use epigraph_api::oauth::providers::{
    config::{ProviderConfig, ProviderFlow},
    google::GoogleProvider,
    jwks::JwksCache,
    ExternalIdentityProvider, OidcRedirectFlow, ProviderRegistry,
};
use oauth_providers::fixtures::ProviderFixture;

/// An active SERVICE client holding `scopes`, with a fresh secret. Returns
/// `(client_id, secret hex)`.
async fn service_client(pool: &PgPool, scopes: &[String]) -> (String, String) {
    let secret: [u8; 32] = rand::random();
    let client_id = format!("a11_svc_{}", Uuid::new_v4().simple());
    OAuthClientRepository::create(
        pool,
        &client_id,
        Some(blake3::hash(&secret).as_bytes()),
        "a11 service",
        "service",
        scopes,
        scopes,
        "active",
        None,
        None,
        Some("A11 Test Org"),
        Some("a11@example.com"),
        None,
    )
    .await
    .expect("service client");
    (client_id, hex::encode(secret))
}

fn service_grant(client_id: &str, secret: &str) -> Value {
    json!({
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": secret,
    })
}

/// A LEGACY chain of the confidential client `client_id`, seeded as
/// `client_credentials` wrote one before it stopped issuing refresh tokens
/// (RFC 6749 section 4.4.3, backlog f78376c5): 32 random bytes, hex on the
/// wire, the BLAKE3 hash stored with the consented `scopes`, no family and no
/// issuing app. Such chains stay live in a deployed database until they lapse
/// or are revoked, and the refresh grant still serves them, so its
/// confidential-client checks are pinned on them. Returns the hex token.
async fn legacy_chain(pool: &PgPool, client_id: &str, scopes: &[String]) -> String {
    let client = OAuthClientRepository::get_by_client_id(pool, client_id)
        .await
        .expect("read the client")
        .expect("the client exists");
    let raw: [u8; 32] = rand::random();
    epigraph_db::repos::refresh_token::RefreshTokenRepository::create(
        pool,
        blake3::hash(&raw).as_bytes(),
        client.id,
        scopes,
        Utc::now() + Duration::hours(24),
    )
    .await
    .expect("seed a legacy client_credentials chain");
    hex::encode(raw)
}

fn service_refresh(token: &str, client_id: &str, secret: &str) -> Value {
    json!({
        "grant_type": "refresh_token",
        "refresh_token": token,
        "client_id": client_id,
        "client_secret": secret,
    })
}

/// A chain minted by the code exchange while armed gets `claims:admin` back
/// on its first refresh after a disarm (the consent is the chain's ceiling;
/// the chokepoint runs on every mint).
///
/// Catches: `handle_authorization_code` storing `grantable`'s output, which
/// lost the stripped scope from the chain for good.
#[sqlx::test(migrations = "../../migrations")]
async fn a_code_chain_minted_armed_regains_the_admin_scope_after_a_disarm(pool: PgPool) {
    let (client_id, code) = self_connector_code(&pool).await;
    set_armed(&pool, true).await;
    let st = state(&pool).await;
    let jwt = st.jwt_config.clone();
    let app = create_router(st);
    let (status, body) = post_token(&app, code_grant(&code, &client_id)).await;
    assert_eq!(status, StatusCode::OK, "code grant: {body}");
    assert_eq!(
        token_scopes(&jwt, &body),
        v(&["claims:read"]),
        "PREMISE: armed, the exchange strips claims:admin"
    );
    let r0 = refresh_token_of(&body);

    set_armed(&pool, false).await;
    let (status, body) = post_token(&app, refresh_grant(&r0)).await;
    assert_eq!(status, StatusCode::OK, "refresh: {body}");
    assert_eq!(
        token_scopes(&jwt, &body),
        v(&["claims:admin", "claims:read"]),
        "the disarm is reversible for a chain minted while armed"
    );
}

/// The same for a service's legacy `client_credentials` chain (which stored
/// the consent; the grant opens none any more), refreshed while armed and
/// then after a disarm.
///
/// Catches: a confidential client's rotation storing `grantable`'s output.
#[sqlx::test(migrations = "../../migrations")]
async fn a_client_credentials_chain_minted_armed_regains_the_admin_scope_after_a_disarm(
    pool: PgPool,
) {
    let (client_id, secret) = service_client(&pool, &v(HELD)).await;
    set_armed(&pool, true).await;
    let st = state(&pool).await;
    let jwt = st.jwt_config.clone();
    let app = create_router(st);
    let (status, body) = post_token(&app, service_grant(&client_id, &secret)).await;
    assert_eq!(status, StatusCode::OK, "client_credentials: {body}");
    assert_eq!(
        token_scopes(&jwt, &body),
        v(&["claims:read"]),
        "PREMISE: armed, the grant strips claims:admin"
    );
    assert!(body.get("refresh_token").is_none(), "{body}");
    let legacy = legacy_chain(&pool, &client_id, &v(HELD)).await;
    let (status, body) = post_token(&app, service_refresh(&legacy, &client_id, &secret)).await;
    assert_eq!(status, StatusCode::OK, "armed refresh: {body}");
    assert_eq!(
        token_scopes(&jwt, &body),
        v(&["claims:read"]),
        "PREMISE: armed, the refresh strips claims:admin"
    );
    let r0 = refresh_token_of(&body);

    set_armed(&pool, false).await;
    let (status, body) = post_token(&app, service_refresh(&r0, &client_id, &secret)).await;
    assert_eq!(status, StatusCode::OK, "refresh: {body}");
    assert_eq!(
        token_scopes(&jwt, &body),
        v(&["claims:admin", "claims:read"]),
        "the disarm is reversible for a chain minted while armed"
    );
}

/// A google provider whose auto-provisioned clients hold `HELD`.
fn google_registry(fx: &ProviderFixture) -> Arc<ProviderRegistry> {
    let cid_var = "OAUTH_REFRESH_HARDENING_GOOGLE_CLIENT_ID".to_string();
    let sec_var = "OAUTH_REFRESH_HARDENING_GOOGLE_CLIENT_SECRET".to_string();
    std::env::set_var(&cid_var, "test-audience");
    std::env::set_var(&sec_var, "test-secret");
    let cfg = ProviderConfig {
        name: "google".into(),
        flow: ProviderFlow::Redirect,
        grant_type: "google_id_token".into(),
        issuer: "https://accounts.google.com".into(),
        extra_issuers: vec![],
        jwks_url: fx.jwks_url.clone(),
        audience: None,
        audience_env: Some(cid_var.clone()),
        client_id_env: Some(cid_var),
        client_secret_env: Some(sec_var),
        auth_endpoint: Some("https://example/auth".into()),
        token_endpoint: Some(format!("{}/token", fx.mock_server.uri())),
        redirect_uri: None,
        redirect_uri_env: None,
        auto_provision: true,
        default_scopes: v(HELD),
        allowed_emails: vec![],
        allowed_domains: vec![],
    };
    let provider = Arc::new(GoogleProvider::from_config(&cfg, JwksCache::new()).unwrap());
    let mut r = ProviderRegistry::empty();
    r.register(
        provider.clone() as Arc<dyn ExternalIdentityProvider>,
        Some(provider as Arc<dyn OidcRedirectFlow>),
    )
    .unwrap();
    Arc::new(r)
}

/// The same for an external provider's assertion grant (the shared
/// `provision_external_user` mint, which the redirect exchange also uses).
///
/// Catches: `provision_external_user` storing `grantable`'s output.
#[sqlx::test(migrations = "../../migrations")]
async fn an_external_grant_chain_minted_armed_regains_the_admin_scope_after_a_disarm(pool: PgPool) {
    let fx = ProviderFixture::new().await;
    set_armed(&pool, true).await;
    let st = state(&pool).await.with_providers(google_registry(&fx));
    let jwt = st.jwt_config.clone();
    let app = create_router(st);
    let now = Utc::now().timestamp();
    let id_token = fx.sign(&json!({
        "iss": "https://accounts.google.com",
        "aud": "test-audience",
        "sub": "a11-ext",
        "email": "a11-ext@example.com",
        "email_verified": true,
        "name": "a11-ext",
        "iat": now,
        "exp": now + 600,
    }));
    let (status, body) = post_token(
        &app,
        json!({ "grant_type": "google_id_token", "assertion": id_token }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "external grant: {body}");
    assert_eq!(
        token_scopes(&jwt, &body),
        v(&["claims:read"]),
        "PREMISE: armed, the grant strips claims:admin"
    );
    let r0 = refresh_token_of(&body);

    set_armed(&pool, false).await;
    let (status, body) = post_token(&app, refresh_grant(&r0)).await;
    assert_eq!(status, StatusCode::OK, "refresh: {body}");
    assert_eq!(
        token_scopes(&jwt, &body),
        v(&["claims:admin", "claims:read"]),
        "the disarm is reversible for a chain minted while armed"
    );
}

// ── 0306711a: confidential clients authenticate on the refresh grant ─────────

use ed25519_dalek::{Signer, SigningKey};

/// An agent row for `key` with an ACTIVE agent client holding `claims:read`
/// (and the owner client `agents_must_have_owner` requires). Returns the
/// agent client's `client_id` (the hex public key).
async fn agent_client(pool: &PgPool, key: &SigningKey) -> String {
    let public_key = key.verifying_key().to_bytes();
    let agent = Uuid::new_v4();
    sqlx::query("INSERT INTO agents (id, public_key, agent_type) VALUES ($1, $2, 'system')")
        .bind(agent)
        .bind(public_key.to_vec())
        .execute(pool)
        .await
        .expect("agent row");
    let owner = client_row(
        pool,
        &format!("owner-{agent}"),
        "human",
        &v(&["claims:read"]),
    )
    .await;
    let client_id = hex::encode(public_key);
    sqlx::query(
        "INSERT INTO oauth_clients (client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, agent_id, owner_id) \
         VALUES ($1, 'a11-agent', 'agent', ARRAY['claims:read'], ARRAY['claims:read'], \
                 'active', $2, $3)",
    )
    .bind(&client_id)
    .bind(agent)
    .bind(owner)
    .execute(pool)
    .await
    .expect("agent client");
    client_id
}

/// `timestamp(8B BE) || nonce(16B) || Ed25519(timestamp || nonce)`, base64.
fn assertion(key: &SigningKey) -> String {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let mut msg = Vec::with_capacity(88);
    msg.extend_from_slice(&ts.to_be_bytes());
    msg.extend_from_slice(Uuid::new_v4().as_bytes());
    let sig = key.sign(&msg);
    msg.extend_from_slice(&sig.to_bytes());
    base64::engine::general_purpose::STANDARD.encode(msg)
}

fn agent_grant(client_id: &str, key: &SigningKey) -> Value {
    json!({
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_assertion_type": "urn:epigraph:ed25519",
        "client_assertion": assertion(key),
    })
}

fn agent_refresh(token: &str, client_id: &str, key: &SigningKey) -> Value {
    json!({
        "grant_type": "refresh_token",
        "refresh_token": token,
        "client_id": client_id,
        "client_assertion_type": "urn:epigraph:ed25519",
        "client_assertion": assertion(key),
    })
}

/// A service chain refreshes only with the service's own secret, presented
/// under the chain's own `client_id`. Without a credential or with a wrong
/// secret (`400 invalid_client`, backlog 31d799b3), under another client's id
/// with that client's secret (`401`), or under another client's id with the
/// chain's OWN secret (`401`, the `client_id` binding), the refresh is refused
/// and the presented token is left intact (it then refreshes with the right
/// credential).
///
/// Catches: possession of the refresh token being the only authentication of
/// a confidential client on the refresh grant (RFC 6749 section 6), and a
/// request `client_id` that is not compared with the chain's client.
#[sqlx::test(migrations = "../../migrations")]
async fn a_service_refresh_requires_the_services_own_secret(pool: PgPool) {
    let (client_id, secret) = service_client(&pool, &v(&["claims:read"])).await;
    let (other_id, other_secret) = service_client(&pool, &v(&["claims:read"])).await;
    let app = create_router(state(&pool).await);
    let (status, body) = post_token(&app, service_grant(&client_id, &secret)).await;
    assert_eq!(status, StatusCode::OK, "client_credentials: {body}");
    let r0 = legacy_chain(&pool, &client_id, &v(&["claims:read"])).await;

    let wrong: [u8; 32] = rand::random();
    for (what, req, expected) in [
        ("no credential", refresh_grant(&r0), StatusCode::BAD_REQUEST),
        (
            "a wrong secret",
            service_refresh(&r0, &client_id, &hex::encode(wrong)),
            StatusCode::BAD_REQUEST,
        ),
        (
            "another client's id and secret",
            service_refresh(&r0, &other_id, &other_secret),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "another client's id with the chain's own secret",
            service_refresh(&r0, &other_id, &secret),
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        let (status, body) = post_token(&app, req).await;
        assert_eq!(
            status, expected,
            "{what}: a service refresh must authenticate the service: {body}"
        );
        assert!(body.get("access_token").is_none(), "{what}: {body}");
    }

    let (status, body) = post_token(&app, service_refresh(&r0, &client_id, &secret)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the refused requests left the chain intact: {body}"
    );
}

/// An agent chain refreshes only with a fresh assertion under the agent's own
/// key, presented under the chain's own `client_id`. Without an assertion or
/// with one under another key (`400 invalid_client`), or under ANOTHER agent's
/// `client_id` with an assertion under the chain's own key (`401`, the
/// `client_id` binding), the refresh is refused and the presented token is
/// left intact.
///
/// Catches: the agent arm of the same defect, and of the missing binding.
#[sqlx::test(migrations = "../../migrations")]
async fn an_agent_refresh_requires_an_assertion_under_the_agents_key(pool: PgPool) {
    let key = SigningKey::from_bytes(&[0x5a; 32]);
    let stranger = SigningKey::from_bytes(&[0x5b; 32]);
    let other_agent_key = SigningKey::from_bytes(&[0x5c; 32]);
    let client_id = agent_client(&pool, &key).await;
    let other_agent_id = agent_client(&pool, &other_agent_key).await;
    let app = create_router(state(&pool).await);
    let (status, body) = post_token(&app, agent_grant(&client_id, &key)).await;
    assert_eq!(status, StatusCode::OK, "client_credentials: {body}");
    let r0 = legacy_chain(&pool, &client_id, &v(&["claims:read"])).await;

    for (what, req, expected) in [
        ("no assertion", refresh_grant(&r0), StatusCode::BAD_REQUEST),
        (
            "an assertion under another key",
            agent_refresh(&r0, &client_id, &stranger),
            StatusCode::BAD_REQUEST,
        ),
        (
            "another agent's client_id with the chain's own key",
            agent_refresh(&r0, &other_agent_id, &key),
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        let (status, body) = post_token(&app, req).await;
        assert_eq!(
            status, expected,
            "{what}: an agent refresh must authenticate the agent: {body}"
        );
        assert!(body.get("access_token").is_none(), "{what}: {body}");
    }

    let (status, body) = post_token(&app, agent_refresh(&r0, &client_id, &key)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the refused requests left the chain intact: {body}"
    );
}

// ── 31d799b3: a client-authentication failure is RFC 6749 invalid_client ────

/// POST `/oauth/token` with an optional `Authorization` header. Returns the
/// status, the `WWW-Authenticate` header (if any) and the JSON body.
async fn post_token_authz(
    app: &axum::Router,
    body: Value,
    authorization: Option<&str>,
) -> (StatusCode, Option<String>, Value) {
    let mut req = Request::builder()
        .method(Method::POST)
        .uri("/oauth/token")
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(a) = authorization {
        req = req.header(header::AUTHORIZATION, a);
    }
    let resp = app
        .clone()
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let challenge = resp
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .map(|v| v.to_str().unwrap_or_default().to_string());
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        challenge,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Every way a confidential client can fail to authenticate at the token
/// endpoint, on the `client_credentials` grant and on the refresh grant,
/// answers RFC 6749 section 5.2's `invalid_client`: a 400 (the client
/// authenticated in the body, `client_secret_post`, so no challenge is owed)
/// with `{"error":"invalid_client"}` and ONE generic `error_description` for
/// every case, so the body does not say which check failed. A client that
/// tried HTTP Basic (which this server does not accept) gets the 401 with a
/// `WWW-Authenticate: Basic` challenge section 5.2 requires for that case.
/// The refused requests leave both chains usable.
///
/// Catches: the token endpoint answering client-authentication failures with
/// the generic `{"error":"BadRequest"}` / `{"error":"Unauthorized"}` bodies
/// (and so a client library keying on the RFC code not recognising them), and
/// a description that differs by the check that failed.
#[sqlx::test(migrations = "../../migrations")]
async fn client_authentication_failures_are_rfc_invalid_client(pool: PgPool) {
    let (svc_id, secret) = service_client(&pool, &v(&["claims:read"])).await;
    let key = SigningKey::from_bytes(&[0x6a; 32]);
    let stranger = SigningKey::from_bytes(&[0x6b; 32]);
    let agent_id = agent_client(&pool, &key).await;
    let app = create_router(state(&pool).await);

    let (status, body) = post_token(&app, service_grant(&svc_id, &secret)).await;
    assert_eq!(status, StatusCode::OK, "service client_credentials: {body}");
    let svc_chain = legacy_chain(&pool, &svc_id, &v(&["claims:read"])).await;
    let (status, body) = post_token(&app, agent_grant(&agent_id, &key)).await;
    assert_eq!(status, StatusCode::OK, "agent client_credentials: {body}");
    let agent_chain = legacy_chain(&pool, &agent_id, &v(&["claims:read"])).await;

    let wrong: [u8; 32] = rand::random();
    let wrong = hex::encode(wrong);
    let unknown = format!("a11_svc_{}", Uuid::new_v4().simple());
    let cases: Vec<(&str, Value)> = vec![
        (
            "client_credentials: an unknown client_id",
            service_grant(&unknown, &secret),
        ),
        (
            "client_credentials: no client_id",
            json!({ "grant_type": "client_credentials", "client_secret": secret }),
        ),
        (
            "client_credentials: a service without a secret",
            json!({ "grant_type": "client_credentials", "client_id": svc_id }),
        ),
        (
            "client_credentials: a service with a wrong secret",
            service_grant(&svc_id, &wrong),
        ),
        (
            "client_credentials: a service with a secret that is not hex",
            service_grant(&svc_id, "not-hex"),
        ),
        (
            "client_credentials: an agent without an assertion",
            json!({ "grant_type": "client_credentials", "client_id": agent_id }),
        ),
        (
            "client_credentials: an agent assertion under another key",
            agent_grant(&agent_id, &stranger),
        ),
        (
            "client_credentials: an agent assertion that is not base64",
            json!({
                "grant_type": "client_credentials",
                "client_id": agent_id,
                "client_assertion_type": "urn:epigraph:ed25519",
                "client_assertion": "%%%",
            }),
        ),
        (
            "refresh: a service chain without a credential",
            refresh_grant(&svc_chain),
        ),
        (
            "refresh: a service chain with a wrong secret",
            service_refresh(&svc_chain, &svc_id, &wrong),
        ),
        (
            "refresh: an agent chain without an assertion",
            refresh_grant(&agent_chain),
        ),
        (
            "refresh: an agent chain with an assertion under another key",
            agent_refresh(&agent_chain, &agent_id, &stranger),
        ),
    ];
    let mut description: Option<String> = None;
    for (what, req) in cases {
        let (status, challenge, body) = post_token_authz(&app, req, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{what}: {body}");
        assert_eq!(body["error"], "invalid_client", "{what}: {body}");
        assert!(body.get("access_token").is_none(), "{what}: {body}");
        assert_eq!(challenge, None, "{what}: no challenge for body auth");
        let d = body["error_description"]
            .as_str()
            .unwrap_or_else(|| panic!("{what}: an error_description: {body}"))
            .to_string();
        match &description {
            None => description = Some(d),
            Some(first) => assert_eq!(
                &d, first,
                "{what}: one generic description, whichever check failed"
            ),
        }
    }

    // HTTP Basic: not accepted here, so the credential is missing from the
    // body; RFC 6749 section 5.2 then requires a 401 with a challenge.
    let basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{svc_id}:{secret}"))
    );
    let (status, challenge, body) = post_token_authz(
        &app,
        json!({ "grant_type": "client_credentials", "client_id": svc_id }),
        Some(&basic),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "HTTP Basic: {body}");
    assert_eq!(body["error"], "invalid_client", "HTTP Basic: {body}");
    assert!(
        challenge
            .as_deref()
            .is_some_and(|c| c.to_ascii_lowercase().starts_with("basic ")),
        "HTTP Basic: a Basic challenge, got {challenge:?}"
    );

    // Calibration: nothing above spent either chain.
    let (status, body) = post_token(&app, service_refresh(&svc_chain, &svc_id, &secret)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the service chain is intact: {body}"
    );
    let (status, body) = post_token(&app, agent_refresh(&agent_chain, &agent_id, &key)).await;
    assert_eq!(status, StatusCode::OK, "the agent chain is intact: {body}");
}

// ── 7a2111e6: an authorization-code chain is bound to its connector app ──────

/// A connector app (a DCR client, `human`-typed) and a per-user human client:
/// two rows, so suspending the APP is not the per-user status check.
async fn app_and_human(pool: &PgPool) -> (String, Uuid, Uuid) {
    let app_client_id = format!("a11_dcr_{}", Uuid::new_v4().simple());
    let app = client_row(pool, &app_client_id, "human", &v(&["claims:read"])).await;
    let human = client_row(
        pool,
        &format!("a11_person_{}", Uuid::new_v4().simple()),
        "human",
        &v(&["claims:read"]),
    )
    .await;
    (app_client_id, app, human)
}

async fn set_status(pool: &PgPool, id: Uuid, status: &str) {
    sqlx::query("UPDATE oauth_clients SET status = $2 WHERE id = $1")
        .bind(id)
        .bind(status)
        .execute(pool)
        .await
        .expect("set client status");
}

/// The code exchange for one connector app, returning the refresh token.
async fn connect(pool: &PgPool, app: &axum::Router, app_client_id: &str, human: Uuid) -> String {
    let code = code_for(pool, app_client_id, human, &v(&["claims:read"])).await;
    let (status, body) = post_token(app, code_grant(&code, app_client_id)).await;
    assert_eq!(status, StatusCode::OK, "code grant: {body}");
    refresh_token_of(&body)
}

/// Suspending the connector app that obtained a chain stops that chain at its
/// next refresh (refused, and the token burned: it does not come back when
/// the app is reactivated), including after the chain has rotated.
///
/// Catches: the refresh grant never consulting the issuing app (only the
/// per-user human client), and a rotation that drops the binding.
#[sqlx::test(migrations = "../../migrations")]
async fn a_suspended_connector_app_keeps_no_live_chain(pool: PgPool) {
    let (app_client_id, app_row, human) = app_and_human(&pool).await;
    let router = create_router(state(&pool).await);
    let r0 = connect(&pool, &router, &app_client_id, human).await;

    // Two rotations while the app is active: a successor of the chain's first
    // row, then a successor of a successor, must each carry the binding.
    let (status, body) = post_token(&router, refresh_grant(&r0)).await;
    assert_eq!(status, StatusCode::OK, "first refresh while active: {body}");
    let r1 = refresh_token_of(&body);
    let (status, body) = post_token(&router, refresh_grant(&r1)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "second refresh while active: {body}"
    );
    let r2 = refresh_token_of(&body);

    set_status(&pool, app_row, "suspended").await;
    let (status, body) = post_token(&router, refresh_grant(&r2)).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a suspended connector's twice-rotated chain refreshed: {body}"
    );
    assert!(body.get("access_token").is_none(), "{body}");

    set_status(&pool, app_row, "active").await;
    let (status, body) = post_token(&router, refresh_grant(&r2)).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the denied refresh burned the presented token: {body}"
    );
}

/// Suspending one connector leaves the same person's chain through another
/// connector live.
///
/// Catches: a fix that cuts the person (the human client) instead of the app.
#[sqlx::test(migrations = "../../migrations")]
async fn suspending_one_connector_leaves_the_persons_other_connector_live(pool: PgPool) {
    let (app_a, app_a_row, human) = app_and_human(&pool).await;
    let app_b = format!("a11_dcr_b_{}", Uuid::new_v4().simple());
    client_row(&pool, &app_b, "human", &v(&["claims:read"])).await;
    let router = create_router(state(&pool).await);
    let ra = connect(&pool, &router, &app_a, human).await;
    let rb = connect(&pool, &router, &app_b, human).await;

    set_status(&pool, app_a_row, "suspended").await;
    let (status, body) = post_token(&router, refresh_grant(&ra)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "app A suspended: {body}");
    let (status, body) = post_token(&router, refresh_grant(&rb)).await;
    assert_eq!(status, StatusCode::OK, "app B's chain is untouched: {body}");
}

/// A code obtained by a connector app that is suspended before the exchange
/// mints nothing.
///
/// Catches: the exchange binding a fresh chain to an app that is no longer
/// active.
#[sqlx::test(migrations = "../../migrations")]
async fn a_code_exchange_for_a_suspended_connector_app_is_refused(pool: PgPool) {
    let (app_client_id, app_row, human) = app_and_human(&pool).await;
    let router = create_router(state(&pool).await);
    let code = code_for(&pool, &app_client_id, human, &v(&["claims:read"])).await;
    set_status(&pool, app_row, "suspended").await;
    let (status, body) = post_token(&router, code_grant(&code, &app_client_id)).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a suspended connector app exchanged a code: {body}"
    );
    assert!(body.get("access_token").is_none(), "{body}");
}

/// The operator revoke keyed by (person, app), run as the maintenance role,
/// revokes that app's live chains of that person and nothing else: not the
/// person's chain through another app, and not another person's chain
/// through the same app.
///
/// Catches: the only lever being the per-person revoke, which logs the person
/// out of every connector; and a per-app revoke that drops the person key,
/// which logs everyone out of that app.
#[sqlx::test(migrations = "../../migrations")]
async fn the_operator_revoke_for_one_app_leaves_the_persons_other_app_live(pool: PgPool) {
    let (app_a, app_a_row, human) = app_and_human(&pool).await;
    let app_b = format!("a11_dcr_b_{}", Uuid::new_v4().simple());
    client_row(&pool, &app_b, "human", &v(&["claims:read"])).await;
    let other_person = client_row(
        &pool,
        &format!("a11_person2_{}", Uuid::new_v4().simple()),
        "human",
        &v(&["claims:read"]),
    )
    .await;
    let router = create_router(state(&pool).await);
    let ra = connect(&pool, &router, &app_a, human).await;
    let rb = connect(&pool, &router, &app_b, human).await;
    let ra_other = connect(&pool, &router, &app_a, other_person).await;

    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL ROLE epigraph_maintenance")
        .execute(&mut *tx)
        .await
        .expect("act as the maintenance role");
    let n: i64 =
        sqlx::query_scalar("SELECT public.epigraph_refresh_token_revoke_client_app($1, $2)")
            .bind(human)
            .bind(app_a_row)
            .fetch_one(&mut *tx)
            .await
            .expect("the operator revoke");
    tx.commit().await.expect("commit");
    assert_eq!(n, 1, "app A's one live chain of the person, and no other");
    for (role, expected) in [
        ("public", false),
        ("epigraph_app", false),
        ("epigraph_maintenance", true),
    ] {
        let can: bool = sqlx::query_scalar(
            "SELECT has_function_privilege($1, \
                    'public.epigraph_refresh_token_revoke_client_app(uuid, uuid)', 'EXECUTE')",
        )
        .bind(role)
        .fetch_one(&pool)
        .await
        .expect("privilege");
        assert_eq!(can, expected, "{role} EXECUTE on the per-app revoke");
    }
    for function in [
        "public.epigraph_refresh_token_revoke_client_app(uuid, uuid)",
        "public.epigraph_refresh_token_inherit_issuing_app()",
    ] {
        let config: Option<Vec<String>> =
            sqlx::query_scalar("SELECT proconfig FROM pg_proc WHERE oid = $1::regprocedure")
                .bind(function)
                .fetch_one(&pool)
                .await
                .expect("proconfig");
        assert_eq!(
            config,
            Some(vec!["search_path=pg_catalog, pg_temp".to_string()]),
            "{function} resolves its names in pg_catalog only"
        );
    }

    let (status, body) = post_token(&router, refresh_grant(&ra)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "app A revoked: {body}");
    let (status, body) = post_token(&router, refresh_grant(&rb)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the person's app B chain is untouched: {body}"
    );
    let (status, body) = post_token(&router, refresh_grant(&ra_other)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "another person's app A chain is untouched: {body}"
    );
}

/// A bound chain whose connector app row is GONE (deleted, for example by an
/// orphan-client cleanup) is refused and its token burned: an app the refresh
/// grant cannot find reads as not active. Migration 174 has no foreign key on
/// purpose, so this check is the only guard.
///
/// Catches: a refresh grant that reads a missing app as "nothing to check"
/// and keeps rotating the chain.
#[sqlx::test(migrations = "../../migrations")]
async fn a_chain_whose_connector_app_was_deleted_is_refused_and_burned(pool: PgPool) {
    let (app_client_id, app_row, human) = app_and_human(&pool).await;
    let router = create_router(state(&pool).await);
    let r0 = connect(&pool, &router, &app_client_id, human).await;

    sqlx::query("DELETE FROM oauth_authorization_codes WHERE client_id = $1")
        .bind(&app_client_id)
        .execute(&pool)
        .await
        .expect("delete the app's codes");
    let deleted = sqlx::query("DELETE FROM oauth_clients WHERE id = $1")
        .bind(app_row)
        .execute(&pool)
        .await
        .expect("delete the app")
        .rows_affected();
    assert_eq!(deleted, 1, "PREMISE: the app row is gone");

    let (status, body) = post_token(&router, refresh_grant(&r0)).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a chain of a deleted connector app refreshed: {body}"
    );
    assert!(body.get("access_token").is_none(), "{body}");
    let (status, body) = post_token(&router, refresh_grant(&r0)).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the denied refresh burned the presented token: {body}"
    );
}
