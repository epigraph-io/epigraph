//! Sign-in, refresh, embed handoff and logout (plan §3.3) against a
//! wiremock `/oauth/token` and `/oauth/revoke` shaped like oauth-auth.md
//! §1.4, §3 and §6: form bodies in, `TokenResponse` or the non-RFC
//! `{error, message, details}` body out; revoke takes JSON only.

mod common;

use std::collections::HashMap;
use std::time::Duration as StdDuration;

use axum::body::Body;
use axum::extract::State;
use axum::http::{Method, Request, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{Duration, Utc};
use common::{spawn, spawn_with, TestApp, TestResponse};
use epigraph_explorer::auth::flow::{Handoff, PendingLogin, MAX_PENDING_LOGINS};
use epigraph_explorer::auth::{
    end_session, oauth, refresh_session, settle_sessions, RefreshError, SessionId, SignedIn,
    WriteGrant,
};
use epigraph_explorer::config::{
    ENV_CLIENT_ID, ENV_OAUTH_BASE_URL, ENV_PUBLIC_BASE_URL, ENV_UPSTREAM_TIMEOUT_MS,
};
use epigraph_explorer::{app as explorer_app, AppError, AppState};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use url::Url;
use wiremock::matchers::{body_json, header, method, path};
use wiremock::{Mock, ResponseTemplate};

const CLIENT_ID: &str = "epigraph_explorer_test";
const OAUTH_BASE: &str = "https://api.example.com";
const ORIGIN: &str = "https://explorer.example.com";
const REDIRECT_URI: &str = "https://explorer.example.com/explorer/auth/callback";
const CLAIM_PATH: &str = "/explorer/claim/0b9a5a4e-5f43-4c4b-9a52-3f0d1e2c7a10";

// ---- harness ----------------------------------------------------------------------

/// A signed-in page and BFF route that makes one upstream call with the
/// viewer's bearer, so tests can see which token reached upstream.
async fn probe(State(state): State<AppState>, user: SignedIn) -> Result<Json<Value>, AppError> {
    let v: Value = user.api(&state).get("/api/v1/probe").await?;
    Ok(Json(v))
}

async fn app() -> TestApp {
    spawn_with(
        &[(ENV_CLIENT_ID, CLIENT_ID), (ENV_OAUTH_BASE_URL, OAUTH_BASE)],
        Router::new()
            .route("/probe", get(probe))
            .route("/bff/probe", get(probe)),
    )
    .await
}

fn token_json(access: &str, refresh: &str) -> Value {
    json!({
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": 3600,
        "refresh_token": refresh,
        "scope": "claims:read"
    })
}

fn form(req: &wiremock::Request) -> HashMap<String, String> {
    url::form_urlencoded::parse(&req.body)
        .into_owned()
        .collect()
}

fn is_form(req: &wiremock::Request) -> bool {
    req.headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/x-www-form-urlencoded"))
}

/// `POST /oauth/token` whose form body is exactly `expected`.
fn token_call(expected: &[(&str, &str)]) -> wiremock::MockBuilder {
    let expected: HashMap<String, String> = expected
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .and(move |req: &wiremock::Request| is_form(req) && form(req) == expected)
}

/// The refresh grant presenting `refresh_token`.
fn refresh_call(refresh_token: &str) -> wiremock::MockBuilder {
    token_call(&[
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
        ("client_id", CLIENT_ID),
    ])
}

/// Any `POST /oauth/token` at all (for "never called" expectations).
fn any_token_call() -> wiremock::MockBuilder {
    Mock::given(method("POST")).and(path("/oauth/token"))
}

async fn mount_probe(app: &TestApp, token: &str, status: u16, times: u64) {
    let template = if status == 200 {
        ResponseTemplate::new(200).set_body_json(json!({ "token_seen": token }))
    } else {
        ResponseTemplate::new(status).set_body_json(json!({
            "error": "Unauthorized", "message": "Invalid token: ExpiredSignature"
        }))
    };
    Mock::given(method("GET"))
        .and(path("/api/v1/probe"))
        .and(header("authorization", format!("Bearer {token}").as_str()))
        .respond_with(template)
        .expect(times)
        .mount(&app.upstream)
        .await;
}

/// The value of cookie `name` from a response's `Set-Cookie` headers, with
/// the whole header line.
fn set_cookie(res: &TestResponse, name: &str) -> Option<(String, String)> {
    let prefix = format!("{name}=");
    res.header_all("set-cookie").into_iter().find_map(|line| {
        let value = line.strip_prefix(&prefix)?.split(';').next()?.to_string();
        Some((value, line))
    })
}

async fn send_with(
    app: &TestApp,
    method_: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> TestResponse {
    let mut req = Request::builder().method(method_).uri(uri);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    app.send(req.body(Body::from(body.to_string())).unwrap())
        .await
}

/// A login started at `/auth/login{query}`: what the browser was sent to.
struct Started {
    state: String,
    binding: String,
    params: HashMap<String, String>,
    location: Url,
}

async fn start_login(app: &TestApp, query: &str) -> Started {
    let res = app.get(&format!("/explorer/auth/login{query}")).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.body);
    assert_eq!(res.header("cache-control"), Some("no-store"));
    let location = Url::parse(res.location().expect("Location")).unwrap();
    let params: HashMap<String, String> = location.query_pairs().into_owned().collect();
    let (binding, _) = set_cookie(&res, "epx_login").expect("pre-auth cookie set");
    Started {
        state: params["state"].clone(),
        binding,
        params,
        location,
    }
}

/// Run `/auth/callback` for a started login with this browser's cookies.
async fn finish_login(app: &TestApp, started: &Started, query: &str) -> TestResponse {
    let cookie = format!("epx_login={}", started.binding);
    app.get_with(
        &format!("/explorer/auth/callback?state={}{query}", started.state),
        &[("cookie", &cookie)],
    )
    .await
}

fn attr<'a>(body: &'a str, name: &str) -> Option<&'a str> {
    let needle = format!("{name}=\"");
    let start = body.find(&needle)? + needle.len();
    Some(&body[start..start + body[start..].find('"')?])
}

// ---- login ------------------------------------------------------------------------

#[tokio::test]
async fn login_redirects_to_authorize_with_pkce_s256() {
    let app = app().await;
    let started = start_login(&app, &format!("?return_to={CLAIM_PATH}")).await;

    let loc = &started.location;
    assert_eq!(
        format!(
            "{}://{}{}",
            loc.scheme(),
            loc.host_str().unwrap(),
            loc.path()
        ),
        format!("{OAUTH_BASE}/oauth/authorize"),
        "the browser goes to the browser-facing OAuth base, not the API URL"
    );
    let p = &started.params;
    assert_eq!(p["response_type"], "code");
    assert_eq!(p["client_id"], CLIENT_ID);
    assert_eq!(p["redirect_uri"], REDIRECT_URI);
    assert_eq!(p["code_challenge_method"], "S256");
    assert_eq!(p["scope"], "claims:read groups:read");
    assert_eq!(p.len(), 7, "{p:?}");

    // challenge == base64url_nopad(sha256(verifier)), verifier = 32 random bytes.
    let pending = app
        .state
        .auth_flow
        .pending
        .get(&started.state)
        .expect("pending login stored under state");
    let verifier = &pending.pkce_verifier;
    assert_eq!(verifier.len(), 43);
    assert!(verifier
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    assert_eq!(
        p["code_challenge"],
        URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
    );
    assert_eq!(pending.return_to, CLAIM_PATH);
    assert!(!pending.popup);
    assert_eq!(pending.binding, started.binding);

    // Fresh state and verifier every time.
    let again = start_login(&app, "").await;
    assert_ne!(again.state, started.state);
    let other = app.state.auth_flow.pending.get(&again.state).unwrap();
    assert_ne!(other.pkce_verifier, *verifier);
}

#[tokio::test]
async fn pre_auth_cookie_binds_the_login_to_this_browser() {
    let app = app().await;
    let res = app.get("/explorer/auth/login").await;
    let (binding, line) = set_cookie(&res, "epx_login").unwrap();
    assert_eq!(binding.len(), 43);
    for attr in [
        "HttpOnly",
        "SameSite=Lax",
        "Secure",
        "Path=/explorer/auth",
        "Max-Age=600",
    ] {
        assert!(line.contains(attr), "{attr} missing from {line}");
    }

    // A presented binding is NEVER adopted: `/auth/login` mints a fresh one
    // and stores THAT on the pending login. Adopting the presented value
    // would be a login-CSRF primitive wherever another page can write this
    // cookie (a sibling subdomain under a non-PSL wildcard-DNS parent,
    // where `__Host-` is unavailable): the attacker plants a binding it
    // knows, starts a login in its own browser bound to the same value, and
    // the victim's callback then passes the binding check.
    let planted = epigraph_explorer::auth::random_token(32);
    let res = app
        .get_with(
            "/explorer/auth/login",
            &[("cookie", &format!("epx_login={planted}"))],
        )
        .await;
    let (minted, _) = set_cookie(&res, "epx_login").expect("a binding is always set");
    assert_ne!(minted, planted, "the presented binding must not be adopted");
    assert_ne!(minted, binding, "nor any earlier one");
    let oauth_state = Url::parse(res.location().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "state")
        .expect("state in the authorize URL")
        .1
        .into_owned();
    let pending = app.state.auth_flow.pending.get(&oauth_state).unwrap();
    assert_eq!(
        pending.binding, minted,
        "the pending login is bound to the value the server issued"
    );
    assert_ne!(pending.binding, planted);

    // So a callback that presents the planted value is refused.
    let res = app
        .get_with(
            &format!("/explorer/auth/callback?code=c&state={oauth_state}"),
            &[("cookie", &format!("epx_login={planted}"))],
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.body);
    assert!(res.body.contains("started in this browser"), "{}", res.body);
    assert_eq!(app.state.sessions.len(), 0);
}

/// Item 1 of the review: on a dedicated origin (secure cookies, root base
/// path) both cookies take the `__Host-` prefix, which a browser honours
/// only for `Secure; Path=/` with no `Domain` — so no sibling subdomain can
/// set them. The unprefixed names are the fallback, covered by
/// `pre_auth_cookie_binds_the_login_to_this_browser` and
/// `page_mode_sign_in_end_to_end` at the `/explorer` base path.
#[tokio::test]
async fn a_dedicated_origin_at_the_root_uses_host_prefixed_cookie_names() {
    let app = spawn_with(
        &[
            (ENV_CLIENT_ID, CLIENT_ID),
            (ENV_OAUTH_BASE_URL, OAUTH_BASE),
            (ENV_PUBLIC_BASE_URL, ORIGIN),
        ],
        Router::new().route("/probe", get(probe)),
    )
    .await;

    let res = app.get("/auth/login").await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.body);
    let (binding, line) = set_cookie(&res, "__Host-epx_login").expect("__Host- pre-auth cookie");
    assert!(
        set_cookie(&res, "epx_login").is_none(),
        "the unprefixed name must not be set too: {:?}",
        res.header_all("set-cookie")
    );
    for attr in [
        "HttpOnly",
        "SameSite=Lax",
        "Secure",
        "Path=/",
        "Max-Age=600",
    ] {
        assert!(line.contains(attr), "{attr} missing from {line}");
    }
    assert!(!line.contains("Domain"), "{line}");

    let oauth_state = Url::parse(res.location().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "state")
        .expect("state in the authorize URL")
        .1
        .into_owned();
    let verifier = app
        .state
        .auth_flow
        .pending
        .get(&oauth_state)
        .unwrap()
        .pkce_verifier
        .clone();
    token_call(&[
        ("grant_type", "authorization_code"),
        ("code", "c0de"),
        ("code_verifier", &verifier),
        ("redirect_uri", &format!("{ORIGIN}/auth/callback")),
        ("client_id", CLIENT_ID),
    ])
    .respond_with(ResponseTemplate::new(200).set_body_json(token_json("access-1", "refresh-1")))
    .expect(1)
    .mount(&app.upstream)
    .await;
    mount_probe(&app, "access-1", 200, 1).await;

    let res = app
        .get_with(
            &format!("/auth/callback?code=c0de&state={oauth_state}"),
            &[("cookie", &format!("__Host-epx_login={binding}"))],
        )
        .await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.body);
    let (sid, line) = set_cookie(&res, "__Host-epx_session").expect("__Host- session cookie");
    assert!(
        set_cookie(&res, "epx_session").is_none(),
        "the unprefixed name must not be set too: {:?}",
        res.header_all("set-cookie")
    );
    for attr in ["HttpOnly", "SameSite=Lax", "Secure", "Path=/"] {
        assert!(line.contains(attr), "{attr} missing from {line}");
    }
    assert!(!line.contains("Domain"), "{line}");

    // And the prefixed cookie is the one the server reads back.
    let res = app
        .get_with(
            "/probe",
            &[("cookie", &format!("__Host-epx_session={sid}"))],
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert_eq!(res.json()["token_seen"], "access-1");
}

#[tokio::test]
async fn sign_in_is_disabled_without_a_client_id() {
    let app = spawn().await;
    let res = app.get("/explorer/auth/login").await;
    assert_eq!(res.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        res.body.contains("Sign-in is not configured"),
        "{}",
        res.body
    );
    assert!(app.state.auth_flow.pending.is_empty());
}

#[tokio::test]
async fn pending_logins_are_capped_by_eviction_not_refusal() {
    let app = app().await;
    let entry = |ttl| {
        for i in 0..MAX_PENDING_LOGINS {
            app.state.auth_flow.pending.insert(
                format!("filler-{i}"),
                PendingLogin {
                    pkce_verifier: "v".into(),
                    return_to: "/explorer/".into(),
                    popup: false,
                    binding: "b".into(),
                    created_at: std::time::Instant::now(),
                    step_up: None,
                },
                ttl,
            );
        }
    };

    // Expired entries are purged to make room.
    entry(StdDuration::ZERO);
    let res = app.get("/explorer/auth/login").await;
    assert_eq!(res.status, StatusCode::SEE_OTHER);
    assert_eq!(app.state.auth_flow.pending.len(), 1);

    // A map full of *live* entries must not lock anyone out: the cap evicts
    // the oldest in-flight attempts and this sign-in still starts.
    entry(StdDuration::from_secs(600));
    let res = app.get("/explorer/auth/login").await;
    assert_eq!(
        res.status,
        StatusCode::SEE_OTHER,
        "a full pending map must not refuse sign-in: {}",
        res.body
    );
    let authorize = Url::parse(res.location().expect("Location")).unwrap();
    let oauth_state = authorize
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .expect("state in the authorize URL");
    assert!(
        app.state.auth_flow.pending.get(&oauth_state).is_some(),
        "the new pending login was stored"
    );
    assert_eq!(
        app.state.auth_flow.pending.len(),
        MAX_PENDING_LOGINS,
        "memory stays bounded: one old entry was evicted to make room"
    );

    // And it keeps working under a sustained flood.
    for _ in 0..5 {
        let res = app.get("/explorer/auth/login").await;
        assert_eq!(res.status, StatusCode::SEE_OTHER);
        assert!(app.state.auth_flow.pending.len() <= MAX_PENDING_LOGINS);
    }
}

#[tokio::test]
async fn open_redirect_attempts_land_on_home() {
    let app = app().await;
    for bad in [
        "https://evil.example.net/explorer/",
        "//evil.example.net/explorer/",
        "/\\evil.example.net",
        "/explorer/../evil",
        "/explorer/%2e%2e/evil",
        "/%2F%2Fevil.example.net",
        "/explorer/%0d%0aSet-Cookie:x=y",
        "javascript:alert(1)",
        "/explorers",
        "/explorer/auth/logout",
    ] {
        let q = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("return_to", bad)
            .finish();
        let started = start_login(&app, &format!("?{q}")).await;
        let pending = app.state.auth_flow.pending.get(&started.state).unwrap();
        assert_eq!(pending.return_to, "/explorer/", "{bad:?}");
    }

    // End to end: the post-login redirect is home, not the attacker's URL.
    let started = start_login(&app, "?return_to=https%3A%2F%2Fevil.example.net%2F").await;
    token_call(&[
        ("grant_type", "authorization_code"),
        ("code", "c0de"),
        ("code_verifier", &pending_verifier(&app, &started)),
        ("redirect_uri", REDIRECT_URI),
        ("client_id", CLIENT_ID),
    ])
    .respond_with(ResponseTemplate::new(200).set_body_json(token_json("a1", "r1")))
    .expect(1)
    .mount(&app.upstream)
    .await;
    let res = finish_login(&app, &started, "&code=c0de").await;
    assert_eq!(res.status, StatusCode::SEE_OTHER);
    assert_eq!(res.location(), Some("/explorer/"));
}

fn pending_verifier(app: &TestApp, started: &Started) -> String {
    app.state
        .auth_flow
        .pending
        .get(&started.state)
        .unwrap()
        .pkce_verifier
}

// ---- callback ---------------------------------------------------------------------

#[tokio::test]
async fn page_mode_sign_in_end_to_end() {
    let app = app().await;
    let return_to = "/explorer/search?q=a%20b&mode=label";
    let q = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("return_to", return_to)
        .finish();
    let started = start_login(&app, &format!("?{q}")).await;
    let verifier = pending_verifier(&app, &started);

    // Code redemption: form body, exactly these fields, no client secret.
    token_call(&[
        ("grant_type", "authorization_code"),
        ("code", "c0de"),
        ("code_verifier", &verifier),
        ("redirect_uri", REDIRECT_URI),
        ("client_id", CLIENT_ID),
    ])
    .respond_with(ResponseTemplate::new(200).set_body_json(token_json("access-1", "refresh-1")))
    .expect(1)
    .mount(&app.upstream)
    .await;
    mount_probe(&app, "access-1", 200, 1).await;

    // The browser also carries an older session: it is replaced.
    let old = app.sign_in("old-access");
    let cookie = format!(
        "epx_login={}; epx_session={}",
        started.binding,
        old.as_str()
    );
    let res = app
        .get_with(
            &format!("/explorer/auth/callback?code=c0de&state={}", started.state),
            &[("cookie", &cookie)],
        )
        .await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.body);
    assert_eq!(res.location(), Some(return_to));
    assert_eq!(res.header("cache-control"), Some("no-store"));

    let (sid, line) = set_cookie(&res, "epx_session").expect("session cookie");
    for attr in [
        "HttpOnly",
        "SameSite=Lax",
        "Secure",
        "Path=/explorer",
        "Max-Age=2592000",
    ] {
        assert!(line.contains(attr), "{attr} missing from {line}");
    }
    assert!(!line.contains("Partitioned"), "{line}");
    let sid = SessionId::parse(&sid).expect("well-formed session id");
    assert_ne!(sid, old, "a fresh id, never the old one");
    let session = app.state.sessions.get(&sid).expect("session stored");
    assert_eq!(session.access_token, "access-1");
    assert_eq!(session.refresh_token, "refresh-1");
    let left = (session.expires_at - Utc::now()).num_seconds();
    assert!((3590..=3600).contains(&left), "{left}");
    assert!(
        app.state.sessions.get(&old).is_none(),
        "old session dropped"
    );

    // The new session reaches upstream with its own bearer.
    let res = app.get_as("/explorer/probe", &sid).await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.json()["token_seen"], "access-1");

    // `state` is single use: replaying the callback is refused.
    let res = finish_login(&app, &started, "&code=c0de").await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn unknown_or_mismatched_state_is_refused_without_a_token_call() {
    let app = app().await;
    any_token_call()
        .respond_with(ResponseTemplate::new(200).set_body_json(token_json("a", "r")))
        .expect(0)
        .mount(&app.upstream)
        .await;
    let started = start_login(&app, &format!("?return_to={CLAIM_PATH}")).await;

    // A state we never issued, with this browser's binding.
    let res = app
        .get_with(
            &format!(
                "/explorer/auth/callback?code=c&state={}",
                epigraph_explorer::auth::random_token(32)
            ),
            &[("cookie", &format!("epx_login={}", started.binding))],
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert!(
        res.body.contains("expired or was already used"),
        "{}",
        res.body
    );
    assert!(res.body.contains("Sign in again"));

    // Missing and junk states.
    for q in ["?code=c", "?code=c&state=", "?code=c&state=../../x"] {
        let res = app.get(&format!("/explorer/auth/callback{q}")).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{q}");
    }
    assert_eq!(app.state.sessions.len(), 0);
}

#[tokio::test]
async fn callback_in_another_browser_is_refused() {
    let app = app().await;
    any_token_call()
        .respond_with(ResponseTemplate::new(200).set_body_json(token_json("a", "r")))
        .expect(0)
        .mount(&app.upstream)
        .await;

    // Login CSRF: the right state, but not the browser that started it.
    let started = start_login(&app, &format!("?return_to={CLAIM_PATH}")).await;
    let res = app
        .get(&format!(
            "/explorer/auth/callback?code=c&state={}",
            started.state
        ))
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert!(res.body.contains("started in this browser"), "{}", res.body);
    // The retry link keeps the original destination.
    assert!(
        res.body
            .contains("/explorer/auth/login?return_to=%2Fexplorer%2Fclaim%2F"),
        "{}",
        res.body
    );

    // A different binding cookie is no better, and the state is now spent.
    let started = start_login(&app, "").await;
    let res = app
        .get_with(
            &format!("/explorer/auth/callback?code=c&state={}", started.state),
            &[(
                "cookie",
                &format!("epx_login={}", epigraph_explorer::auth::random_token(32)),
            )],
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    let res = finish_login(&app, &started, "&code=c").await;
    assert!(res.body.contains("expired or was already used"));
    assert_eq!(app.state.sessions.len(), 0);
}

#[tokio::test]
async fn access_denied_is_reported_without_a_token_call() {
    let app = app().await;
    any_token_call()
        .respond_with(ResponseTemplate::new(200).set_body_json(token_json("a", "r")))
        .expect(0)
        .mount(&app.upstream)
        .await;
    let started = start_login(&app, "").await;
    // What upstream's consent POST sends back on "deny" (authorize.rs:325-335).
    let res = finish_login(&app, &started, "&error=access_denied").await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert!(res.body.contains("Sign-in was cancelled."), "{}", res.body);
    // The callback URL (state, code) is never reflected into og:url or links.
    assert!(!res.body.contains(&started.state), "{}", res.body);
    assert!(res
        .body
        .contains("og:url\" content=\"https://explorer.example.com/explorer/\""));
    assert!(set_cookie(&res, "epx_session").is_none());
    assert_eq!(app.state.sessions.len(), 0);

    // Other error codes are not echoed back to the page.
    let started = start_login(&app, "").await;
    let res = finish_login(&app, &started, "&error=%3Cscript%3Eboom").await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert!(!res.body.contains("boom"), "{}", res.body);
}

#[tokio::test]
async fn token_endpoint_errors_are_parsed_and_reported() {
    let app = app().await;
    let cases = [
        (
            400,
            json!({"error": "BadRequest", "message": "Bad request: invalid_grant: PKCE mismatch",
                   "details": {"message": "invalid_grant: PKCE mismatch"}}),
            StatusCode::BAD_REQUEST,
            "took too long or was already used",
        ),
        (
            403,
            json!({"error": "Forbidden", "message": "Forbidden: email not authorized for this provider"}),
            StatusCode::FORBIDDEN,
            "did not allow this account",
        ),
        (
            503,
            json!({"error": "ServiceUnavailable", "message": "database unavailable"}),
            StatusCode::BAD_GATEWAY,
            "sign-in service is unavailable",
        ),
    ];
    for (upstream_status, body, page_status, shown) in cases {
        app.upstream.reset().await;
        any_token_call()
            .respond_with(ResponseTemplate::new(upstream_status).set_body_json(body))
            .expect(1)
            .mount(&app.upstream)
            .await;
        let started = start_login(&app, "").await;
        let res = finish_login(&app, &started, "&code=c0de").await;
        assert_eq!(res.status, page_status, "upstream {upstream_status}");
        assert!(res.body.contains(shown), "{}", res.body);
        for detail in ["PKCE", "email", "database", "c0de", started.state.as_str()] {
            assert!(
                !res.body.contains(detail),
                "upstream detail leaked: {detail}"
            );
        }
        assert_eq!(app.state.sessions.len(), 0);
        // `reset` drops mocks unverified, so check this case's `expect` now.
        app.upstream.verify().await;
    }

    // A text/plain rejection and an unusable 200 body are failures too.
    app.upstream.reset().await;
    any_token_call()
        .respond_with(ResponseTemplate::new(422).set_body_raw(
            "Failed to deserialize the form body",
            "text/plain; charset=utf-8",
        ))
        .mount(&app.upstream)
        .await;
    let started = start_login(&app, "").await;
    let res = finish_login(&app, &started, "&code=c0de").await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);

    app.upstream.reset().await;
    any_token_call()
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"token_type": "Bearer"})))
        .mount(&app.upstream)
        .await;
    let started = start_login(&app, "").await;
    let res = finish_login(&app, &started, "&code=c0de").await;
    assert_eq!(res.status, StatusCode::BAD_GATEWAY);
    assert_eq!(app.state.sessions.len(), 0);
}

// ---- embed sign-in ----------------------------------------------------------------

#[tokio::test]
async fn iframe_navigation_gets_the_embed_sign_in_page() {
    let app = app().await;
    let res = app
        .get_with(
            &format!("/explorer/auth/login?return_to={CLAIM_PATH}"),
            &[("sec-fetch-dest", "iframe")],
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.header("cache-control"), Some("no-store"));
    assert!(res.header("content-security-policy").is_some());
    assert!(
        app.state.auth_flow.pending.is_empty(),
        "no login started yet"
    );
    assert!(set_cookie(&res, "epx_login").is_none());

    let body = &res.body;
    assert_eq!(attr(body, "data-return-to"), Some(CLAIM_PATH));
    assert_eq!(attr(body, "data-redeem"), Some("/explorer/auth/redeem"));
    let login = attr(body, "data-login").unwrap().replace("&#38;", "&");
    assert_eq!(
        login,
        "/explorer/auth/login?mode=popup&return_to=%2Fexplorer%2Fclaim%2F0b9a5a4e-5f43-4c4b-9a52-3f0d1e2c7a10"
    );
    assert!(body.contains("/explorer/static/embed.js?v="), "{body}");
    assert!(
        body.contains(&format!("{ORIGIN}{CLAIM_PATH}")),
        "new-tab link"
    );
    assert!(!body.contains("<script>"), "CSP: no inline script");
    assert!(!body.contains("style="), "CSP: no inline style");

    // The popup itself (mode=popup) is a normal top-level navigation.
    let started = start_login(&app, "?mode=popup").await;
    assert!(
        app.state
            .auth_flow
            .pending
            .get(&started.state)
            .unwrap()
            .popup
    );
}

#[tokio::test]
async fn popup_flow_hands_off_a_single_use_code() {
    let app = app().await;
    let started = start_login(&app, &format!("?mode=popup&return_to={CLAIM_PATH}")).await;
    token_call(&[
        ("grant_type", "authorization_code"),
        ("code", "c0de"),
        ("code_verifier", &pending_verifier(&app, &started)),
        ("redirect_uri", REDIRECT_URI),
        ("client_id", CLIENT_ID),
    ])
    .respond_with(ResponseTemplate::new(200).set_body_json(token_json("access-1", "refresh-1")))
    .expect(1)
    .mount(&app.upstream)
    .await;

    let res = finish_login(&app, &started, "&code=c0de").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert_eq!(res.header("cache-control"), Some("no-store"));
    assert!(
        set_cookie(&res, "epx_session").is_none(),
        "the popup's first-party jar is not the iframe's"
    );
    assert_eq!(attr(&res.body, "data-status"), Some("ok"));
    assert!(res.body.contains("/explorer/static/embed.js?v="));
    assert!(!res.body.contains("<script>"));
    let code = attr(&res.body, "data-handoff")
        .expect("handoff code")
        .to_string();
    assert_eq!(code.len(), 43);
    assert!(!res.body.contains("access-1") && !res.body.contains("refresh-1"));

    let redeem = |origin: Option<&'static str>, body: String| {
        let app = &app;
        async move {
            let mut h = vec![("content-type", "application/x-www-form-urlencoded")];
            if let Some(o) = origin {
                h.push(("origin", o));
            }
            send_with(app, Method::POST, "/explorer/auth/redeem", &h, &body).await
        }
    };

    // Cross-origin and Origin-less POSTs are refused before the code is read,
    // so they do not burn it.
    for origin in [None, Some("https://evil.example.net"), Some("null")] {
        let res = redeem(origin, format!("code={code}")).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{origin:?}");
    }

    let res = redeem(Some(ORIGIN), format!("code={code}")).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.body);
    assert_eq!(res.header("cache-control"), Some("no-store"));
    let (sid, line) = set_cookie(&res, "epx_session").expect("embed cookie");
    for attr in [
        "HttpOnly",
        "SameSite=None",
        "Secure",
        "Partitioned",
        "Path=/explorer",
        "Max-Age=2592000",
    ] {
        assert!(line.contains(attr), "{attr} missing from {line}");
    }
    let sid = SessionId::parse(&sid).unwrap();
    assert_eq!(
        app.state.sessions.get(&sid).unwrap().access_token,
        "access-1"
    );

    // Single use.
    let res = redeem(Some(ORIGIN), format!("code={code}")).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert!(set_cookie(&res, "epx_session").is_none());

    // Junk, missing and expired codes.
    for body in [String::new(), "code=".into(), "code=nope".into()] {
        let res = redeem(Some(ORIGIN), body.clone()).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{body:?}");
    }
    let stale = epigraph_explorer::auth::random_token(32);
    app.state.auth_flow.handoffs.insert(
        stale.clone(),
        Handoff {
            session_id: sid.clone(),
        },
        StdDuration::ZERO,
    );
    let res = redeem(Some(ORIGIN), format!("code={stale}")).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);

    // A code whose session has since ended is worthless.
    let orphan = epigraph_explorer::auth::random_token(32);
    let gone = app.sign_in("x");
    assert!(app.state.sessions.end(&gone));
    app.state.auth_flow.handoffs.insert(
        orphan.clone(),
        Handoff { session_id: gone },
        StdDuration::from_secs(60),
    );
    let res = redeem(Some(ORIGIN), format!("code={orphan}")).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn popup_failures_are_posted_back_not_rendered_as_pages() {
    let app = app().await;
    let started = start_login(&app, "?mode=popup").await;
    let res = finish_login(&app, &started, "&error=access_denied").await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert_eq!(attr(&res.body, "data-status"), Some("error"));
    assert_eq!(
        attr(&res.body, "data-message"),
        Some("Sign-in was cancelled.")
    );
    assert!(attr(&res.body, "data-handoff").is_none());
    assert!(res.body.contains("/explorer/static/embed.js?v="));
    assert!(app.state.auth_flow.handoffs.is_empty());
}

// ---- refresh ----------------------------------------------------------------------

#[tokio::test]
async fn proactive_refresh_rotates_and_stores_both_tokens() {
    let app = app().await;
    // 30 s left: inside the 60 s proactive window.
    let sid =
        app.state
            .sessions
            .create("a1".into(), "r1".into(), Utc::now() + Duration::seconds(30));
    token_call(&[
        ("grant_type", "refresh_token"),
        ("refresh_token", "r1"),
        ("client_id", CLIENT_ID),
    ])
    .respond_with(ResponseTemplate::new(200).set_body_json(token_json("a2", "r2")))
    .expect(1)
    .mount(&app.upstream)
    .await;
    // The next refresh must present the ROTATED token, never r1 again.
    token_call(&[
        ("grant_type", "refresh_token"),
        ("refresh_token", "r2"),
        ("client_id", CLIENT_ID),
    ])
    .respond_with(ResponseTemplate::new(200).set_body_json(token_json("a3", "r3")))
    .expect(1)
    .mount(&app.upstream)
    .await;
    mount_probe(&app, "a2", 200, 1).await;
    mount_probe(&app, "a3", 200, 1).await;

    let res = app.get_as("/explorer/probe", &sid).await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(
        res.json()["token_seen"],
        "a2",
        "the refreshed token was used"
    );
    let s = app.state.sessions.get(&sid).unwrap();
    assert_eq!(
        (s.access_token.as_str(), s.refresh_token.as_str()),
        ("a2", "r2")
    );
    assert!((s.expires_at - Utc::now()).num_seconds() > 3500);

    app.state.sessions.update_tokens(
        &sid,
        "a2".into(),
        "r2".into(),
        Utc::now() - Duration::seconds(1),
    );
    let res = app.get_as("/explorer/probe", &sid).await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.json()["token_seen"], "a3");
    let s = app.state.sessions.get(&sid).unwrap();
    assert_eq!(
        (s.access_token.as_str(), s.refresh_token.as_str()),
        ("a3", "r3")
    );
}

/// Send `n` signed-in page requests at once, each on its own task.
async fn concurrent_probes(app: &TestApp, sid: &SessionId, n: usize) -> Vec<StatusCode> {
    let tasks: Vec<_> = (0..n)
        .map(|_| {
            let router = app.router.clone();
            let cookie = TestApp::cookie(sid);
            tokio::spawn(async move {
                let req = Request::get("/explorer/probe")
                    .header("cookie", cookie)
                    .body(Body::empty())
                    .unwrap();
                router.oneshot(req).await.unwrap().status()
            })
        })
        .collect();
    futures::future::join_all(tasks)
        .await
        .into_iter()
        .map(|r| r.expect("request task"))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_requests_after_expiry_refresh_exactly_once() {
    let app = app().await;
    let sid =
        app.state
            .sessions
            .create("a1".into(), "r1".into(), Utc::now() - Duration::seconds(5));
    // Slow enough that every request arrives while the refresh is in flight.
    token_call(&[
        ("grant_type", "refresh_token"),
        ("refresh_token", "r1"),
        ("client_id", CLIENT_ID),
    ])
    .respond_with(
        ResponseTemplate::new(200)
            .set_body_json(token_json("a2", "r2"))
            .set_delay(StdDuration::from_millis(300)),
    )
    .expect(1)
    .mount(&app.upstream)
    .await;
    mount_probe(&app, "a2", 200, 8).await;

    let statuses = concurrent_probes(&app, &sid, 8).await;
    assert!(
        statuses.iter().all(|s| *s == StatusCode::OK),
        "{statuses:?}"
    );
    let s = app.state.sessions.get(&sid).unwrap();
    assert_eq!(
        (s.access_token.as_str(), s.refresh_token.as_str()),
        ("a2", "r2")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_upstream_401s_share_one_refresh() {
    let app = app().await;
    let sid = app
        .state
        .sessions
        .create("a1".into(), "r1".into(), Utc::now() + Duration::hours(1));
    Mock::given(method("GET"))
        .and(path("/api/v1/probe"))
        .and(header("authorization", "Bearer a1"))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": "Unauthorized", "message": "Invalid token: revoked"
        })))
        .mount(&app.upstream)
        .await;
    token_call(&[
        ("grant_type", "refresh_token"),
        ("refresh_token", "r1"),
        ("client_id", CLIENT_ID),
    ])
    .respond_with(
        ResponseTemplate::new(200)
            .set_body_json(token_json("a2", "r2"))
            .set_delay(StdDuration::from_millis(300)),
    )
    .expect(1)
    .mount(&app.upstream)
    .await;
    mount_probe(&app, "a2", 200, 6).await;

    let statuses = concurrent_probes(&app, &sid, 6).await;
    assert!(
        statuses.iter().all(|s| *s == StatusCode::OK),
        "{statuses:?}"
    );
    assert_eq!(app.state.sessions.get(&sid).unwrap().refresh_token, "r2");
}

/// Mount a single-use `r1`: its first use answers `a2`/`r2` after `delay`,
/// any later use is refused, as upstream refuses a rotated token.
async fn mount_single_use_refresh(app: &TestApp, delay: StdDuration) {
    let r1 = [
        ("grant_type", "refresh_token"),
        ("refresh_token", "r1"),
        ("client_id", CLIENT_ID),
    ];
    token_call(&r1)
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(token_json("a2", "r2"))
                .set_delay(delay),
        )
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&app.upstream)
        .await;
    token_call(&r1)
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": "Unauthorized", "message": "refresh token revoked"
        })))
        .with_priority(2)
        .mount(&app.upstream)
        .await;
}

async fn token_calls(app: &TestApp) -> usize {
    let requests = app.upstream.received_requests().await.unwrap();
    requests
        .iter()
        .filter(|r| r.url.path() == "/oauth/token")
        .count()
}

/// Send a signed-in request and drop it (as a disconnecting browser does)
/// once upstream holds its refresh call, before the answer is sent.
async fn abandon_request_mid_refresh(app: &TestApp, sid: &SessionId) {
    let router = app.router.clone();
    let cookie = TestApp::cookie(sid);
    let request = tokio::spawn(async move {
        let req = Request::get("/explorer/bff/probe")
            .header("cookie", cookie)
            .body(Body::empty())
            .unwrap();
        router.oneshot(req).await.unwrap().status()
    });
    tokio::time::timeout(StdDuration::from_secs(5), async {
        while token_calls(app).await == 0 {
            tokio::time::sleep(StdDuration::from_millis(5)).await;
        }
    })
    .await
    .expect("the refresh reaches upstream");
    request.abort();
    assert!(
        request.await.unwrap_err().is_cancelled(),
        "the request was dropped before it finished"
    );
    assert_eq!(
        app.state.sessions.get(sid).unwrap().refresh_token,
        "r1",
        "the request was dropped before the rotated pair was stored"
    );
}

/// Backlog a682e07d: upstream has already spent `r1` when the browser goes
/// away, so the rotated pair must still be stored, and the next request must
/// wait for it instead of presenting `r1` again.
async fn assert_signed_in_after_an_abandoned_refresh(app: &TestApp, sid: &SessionId) {
    mount_single_use_refresh(app, StdDuration::from_millis(500)).await;
    mount_probe(app, "a2", 200, 1).await;

    abandon_request_mid_refresh(app, sid).await;

    let res = app.get_as("/explorer/bff/probe", sid).await;
    assert_eq!(res.status, StatusCode::OK, "still signed in: {}", res.body);
    assert_eq!(res.json()["token_seen"], "a2");
    let s = app.state.sessions.get(sid).unwrap();
    assert_eq!(
        (s.access_token.as_str(), s.refresh_token.as_str()),
        ("a2", "r2")
    );
    assert_eq!(token_calls(app).await, 1, "r1 is presented once");
}

#[tokio::test]
async fn a_request_abandoned_during_a_proactive_refresh_keeps_the_session() {
    let app = app().await;
    let sid =
        app.state
            .sessions
            .create("a1".into(), "r1".into(), Utc::now() - Duration::seconds(5));
    assert_signed_in_after_an_abandoned_refresh(&app, &sid).await;
}

#[tokio::test]
async fn a_request_abandoned_during_a_refresh_after_a_401_keeps_the_session() {
    let app = app().await;
    let sid = app
        .state
        .sessions
        .create("a1".into(), "r1".into(), Utc::now() + Duration::hours(1));
    // Both the abandoned request and the next one start with `a1`.
    mount_probe(&app, "a1", 401, 2).await;
    assert_signed_in_after_an_abandoned_refresh(&app, &sid).await;
}

#[tokio::test]
async fn logout_after_an_abandoned_refresh_revokes_the_rotated_token() {
    let app = app().await;
    let sid =
        app.state
            .sessions
            .create("a1".into(), "r1".into(), Utc::now() - Duration::seconds(5));
    mount_single_use_refresh(&app, StdDuration::from_millis(500)).await;
    Mock::given(method("POST"))
        .and(path("/oauth/revoke"))
        .and(body_json(
            json!({"token": "r2", "token_type_hint": "refresh_token"}),
        ))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&app.upstream)
        .await;

    abandon_request_mid_refresh(&app, &sid).await;

    let res = post_logout(&app, Some(&sid), Some(ORIGIN)).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER);
    assert!(app.state.sessions.get(&sid).is_none());
}

#[tokio::test]
async fn upstream_401_refreshes_then_retries_with_the_new_token() {
    let app = app().await;
    let sid = app
        .state
        .sessions
        .create("a1".into(), "r1".into(), Utc::now() + Duration::hours(1));
    mount_probe(&app, "a1", 401, 1).await;
    token_call(&[
        ("grant_type", "refresh_token"),
        ("refresh_token", "r1"),
        ("client_id", CLIENT_ID),
    ])
    .respond_with(ResponseTemplate::new(200).set_body_json(token_json("a2", "r2")))
    .expect(1)
    .mount(&app.upstream)
    .await;
    mount_probe(&app, "a2", 200, 1).await;

    let res = app.get_as("/explorer/probe", &sid).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert_eq!(res.json()["token_seen"], "a2");
    let s = app.state.sessions.get(&sid).unwrap();
    assert_eq!(
        (s.access_token.as_str(), s.refresh_token.as_str()),
        ("a2", "r2")
    );
}

#[tokio::test]
async fn second_401_after_a_real_refresh_ends_the_session() {
    let app = app().await;
    let sid = app
        .state
        .sessions
        .create("a1".into(), "r1".into(), Utc::now() + Duration::hours(1));
    mount_probe(&app, "a1", 401, 1).await;
    token_call(&[
        ("grant_type", "refresh_token"),
        ("refresh_token", "r1"),
        ("client_id", CLIENT_ID),
    ])
    .respond_with(ResponseTemplate::new(200).set_body_json(token_json("a2", "r2")))
    .expect(1)
    .mount(&app.upstream)
    .await;
    mount_probe(&app, "a2", 401, 1).await;

    let res = app.get_as("/explorer/probe?x=1", &sid).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER);
    assert_eq!(
        res.location(),
        Some("/explorer/auth/login?return_to=%2Fexplorer%2Fprobe%3Fx%3D1")
    );
    let (value, line) = set_cookie(&res, "epx_session").expect("cookie cleared");
    assert!(value.is_empty() && line.contains("Max-Age=0"), "{line}");
    assert!(app.state.sessions.get(&sid).is_none());
}

#[tokio::test]
async fn rejected_refresh_ends_an_expired_session() {
    let app = app().await;
    let sid =
        app.state
            .sessions
            .create("a1".into(), "r1".into(), Utc::now() - Duration::seconds(5));
    any_token_call()
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "BadRequest",
            "message": "Bad request: invalid_grant: refresh token revoked",
            "details": {"message": "invalid_grant: refresh token revoked"}
        })))
        .expect(1)
        .mount(&app.upstream)
        .await;
    let res = app.get_as("/explorer/bff/probe", &sid).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    assert!(app.state.sessions.get(&sid).is_none());
}

#[tokio::test]
async fn refresh_grant_maps_upstream_failures() {
    let app = app().await;
    any_token_call()
        .and(|req: &wiremock::Request| {
            form(req).get("refresh_token").map(String::as_str) == Some("revoked")
        })
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "BadRequest",
            "message": "Bad request: invalid_grant: refresh token revoked",
            "details": {"message": "invalid_grant: refresh token revoked"}
        })))
        .mount(&app.upstream)
        .await;
    any_token_call()
        .and(|req: &wiremock::Request| {
            form(req).get("refresh_token").map(String::as_str) == Some("down")
        })
        .respond_with(ResponseTemplate::new(503).set_body_string(""))
        .mount(&app.upstream)
        .await;

    assert_eq!(
        oauth::refresh_grant(&app.state, "revoked")
            .await
            .unwrap_err(),
        RefreshError::Rejected("invalid_grant: refresh token revoked".into())
    );
    assert!(matches!(
        oauth::refresh_grant(&app.state, "down").await.unwrap_err(),
        RefreshError::Upstream(_)
    ));
    assert_eq!(
        oauth::refresh_grant(&app.state, "").await.unwrap_err(),
        RefreshError::Rejected("no refresh token stored".into()),
        "no network call without a refresh token"
    );

    // A response without a refresh token keeps the old one.
    app.upstream.reset().await;
    any_token_call()
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                json!({"access_token": "a9", "token_type": "Bearer", "expires_in": 60}),
            ),
        )
        .mount(&app.upstream)
        .await;
    let t = oauth::refresh_grant(&app.state, "r-old").await.unwrap();
    assert_eq!(
        (t.access_token.as_str(), t.refresh_token.as_str()),
        ("a9", "r-old")
    );
}

// ---- logout -----------------------------------------------------------------------

async fn post_logout(app: &TestApp, sid: Option<&SessionId>, origin: Option<&str>) -> TestResponse {
    let cookie = sid.map(TestApp::cookie);
    let mut h: Vec<(&str, &str)> = vec![];
    if let Some(c) = cookie.as_deref() {
        h.push(("cookie", c));
    }
    if let Some(o) = origin {
        h.push(("origin", o));
    }
    send_with(app, Method::POST, "/explorer/auth/logout", &h, "").await
}

#[tokio::test]
async fn logout_revokes_the_read_pair_and_clears_both_cookies() {
    let app = app().await;
    let sid = app
        .state
        .sessions
        .create("a1".into(), "r1".into(), Utc::now() + Duration::hours(1));
    Mock::given(method("POST"))
        .and(path("/oauth/revoke"))
        .and(header("content-type", "application/json"))
        .and(body_json(
            json!({"token": "r1", "token_type_hint": "refresh_token"}),
        ))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&app.upstream)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/revoke"))
        .and(body_json(
            json!({"token": "a1", "token_type_hint": "access_token"}),
        ))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&app.upstream)
        .await;

    let res = post_logout(&app, Some(&sid), Some(ORIGIN)).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER);
    assert_eq!(res.location(), Some("/explorer/"));
    assert_eq!(res.header("cache-control"), Some("no-store"));
    assert!(app.state.sessions.get(&sid).is_none());
    let cleared = res.header_all("set-cookie");
    assert_eq!(cleared.len(), 2, "{cleared:?}");
    assert!(cleared
        .iter()
        .all(|c| c.starts_with("epx_session=;") && c.contains("Max-Age=0")));
    assert!(
        cleared.iter().any(|c| c.contains("Partitioned")),
        "the embed cookie is a separate jar entry: {cleared:?}"
    );
    assert!(cleared.iter().any(|c| !c.contains("Partitioned")));

    // Signed out already: still a clean redirect, nothing revoked.
    let res = post_logout(&app, None, Some(ORIGIN)).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn logout_refuses_cross_origin_posts() {
    let app = app().await;
    Mock::given(method("POST"))
        .and(path("/oauth/revoke"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&app.upstream)
        .await;
    let sid = app.sign_in("a1");
    for origin in [
        None,
        Some("https://evil.example.net"),
        Some("http://explorer.example.com"),
        Some("https://explorer.example.com.evil.example.net"),
    ] {
        let res = post_logout(&app, Some(&sid), origin).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{origin:?}");
        assert!(res.header_all("set-cookie").is_empty());
    }
    assert!(app.state.sessions.get(&sid).is_some(), "session untouched");
}

/// The refresh token and the read access token are each tried, and neither
/// failure keeps the visitor signed in.
#[tokio::test]
async fn logout_survives_a_failed_revocation() {
    let app = app().await;
    Mock::given(method("POST"))
        .and(path("/oauth/revoke"))
        .respond_with(ResponseTemplate::new(500))
        .expect(2)
        .mount(&app.upstream)
        .await;
    let sid = app.sign_in("a1");
    let res = post_logout(&app, Some(&sid), Some(ORIGIN)).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER);
    assert!(app.state.sessions.get(&sid).is_none());
    assert_eq!(res.header_all("set-cookie").len(), 2);
}

/// Upstream takes far longer over each revocation than a sign-out waits: the
/// browser is signed out all the same, and every token is still revoked.
#[tokio::test]
async fn logout_does_not_wait_for_a_slow_revocation() {
    let app = spawn_with(&[(ENV_UPSTREAM_TIMEOUT_MS, "30000")], Router::new()).await;
    let slow = ResponseTemplate::new(200).set_delay(StdDuration::from_millis(3000));
    mount_revoke(&app, slow).await;
    let hour = Utc::now() + Duration::hours(1);
    let sid = app.state.sessions.create("a1".into(), "r1".into(), hour);

    let started = std::time::Instant::now();
    let res = post_logout(&app, Some(&sid), Some(ORIGIN)).await;
    let took = started.elapsed();
    assert!(took < StdDuration::from_millis(4500), "took {took:?}");
    assert_eq!(res.status, StatusCode::SEE_OTHER);
    assert!(app.state.sessions.get(&sid).is_none(), "signed out");
    assert_eq!(res.header_all("set-cookie").len(), 2, "cookies cleared");

    assert_eq!(
        revoked_until(&app, 2).await,
        pairs(&[("r1", "refresh_token"), ("a1", "access_token")]),
        "the revocation goes on"
    );
}

/// A sign-out does not wait for a refresh in flight either. The pair that
/// refresh returns is the one revoked.
#[tokio::test]
async fn logout_does_not_wait_for_a_refresh_in_flight() {
    let app = spawn_with(
        &[
            (ENV_CLIENT_ID, CLIENT_ID),
            (ENV_UPSTREAM_TIMEOUT_MS, "30000"),
        ],
        Router::new().route("/bff/probe", get(probe)),
    )
    .await;
    let past = Utc::now() - Duration::seconds(5);
    let sid = app.state.sessions.create("a1".into(), "r1".into(), past);
    mount_single_use_refresh(&app, StdDuration::from_secs(5)).await;
    mount_revoke(&app, ResponseTemplate::new(200)).await;
    abandon_request_mid_refresh(&app, &sid).await;

    let res = post_logout(&app, Some(&sid), Some(ORIGIN)).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER);
    assert_eq!(res.header_all("set-cookie").len(), 2, "cookies cleared");
    assert!(app.state.sessions.get(&sid).is_none(), "signed out");
    assert!(revoked(&app).await.is_empty(), "the refresh is not over");

    // Waits for the revocation under way, which waits for the refresh.
    settle_sessions(&app.state).await;
    assert_eq!(
        revoked(&app).await,
        pairs(&[("r2", "refresh_token"), ("a2", "access_token")])
    );
    assert_eq!(token_calls(&app).await, 1, "r1 is presented once");
}

/// The process is told to stop while a sign-out's revocation is under way: it
/// revokes both tokens before it is gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_stop_during_a_slow_revocation_still_revokes_both_tokens() {
    let app = spawn_with(&[(ENV_UPSTREAM_TIMEOUT_MS, "30000")], Router::new()).await;
    let slow = ResponseTemplate::new(200).set_delay(StdDuration::from_secs(3));
    mount_revoke(&app, slow).await;
    let hour = Utc::now() + Duration::hours(1);
    let sid = app.state.sessions.create("a1".into(), "r1".into(), hour);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    // Its own runtime, dropped when `serve` returns, as the process's is.
    let state = app.state.clone();
    let server = std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let serving = tokio::spawn(explorer_app::serve(listener, state, async move {
                let _ = stopped.await;
            }));
            let logout = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap()
                .post(format!("http://{addr}/explorer/auth/logout"))
                .header("origin", ORIGIN)
                .header("cookie", TestApp::cookie(&sid));
            let res = logout.send().await.unwrap();
            assert_eq!(res.status(), StatusCode::SEE_OTHER);
            serving.await.unwrap().unwrap();
        });
    });
    assert_eq!(
        revoked_until(&app, 1).await.len(),
        1,
        "the first is under way"
    );
    stop.send(()).unwrap();
    tokio::task::spawn_blocking(move || server.join().unwrap())
        .await
        .unwrap();
    assert_eq!(
        revoked(&app).await,
        pairs(&[("r1", "refresh_token"), ("a1", "access_token")])
    );
}

/// The bodies `/oauth/revoke` received, as `(token, hint)`, in order.
async fn revoked(app: &TestApp) -> Vec<(String, String)> {
    let requests = app.upstream.received_requests().await.unwrap();
    requests
        .iter()
        .filter(|r| r.url.path() == "/oauth/revoke")
        .map(|r| {
            let b: Value = serde_json::from_slice(&r.body).unwrap();
            let field = |k: &str| b[k].as_str().unwrap().to_string();
            (field("token"), field("token_type_hint"))
        })
        .collect()
}

fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
    expected
        .iter()
        .map(|(t, h)| (t.to_string(), h.to_string()))
        .collect()
}

/// Poll `/oauth/revoke` until it has seen `n` calls; the caller asserts.
async fn revoked_until(app: &TestApp, n: usize) -> Vec<(String, String)> {
    for _ in 0..200 {
        if revoked(app).await.len() >= n {
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(20)).await;
    }
    revoked(app).await
}

async fn mount_revoke(app: &TestApp, response: ResponseTemplate) {
    Mock::given(method("POST"))
        .and(path("/oauth/revoke"))
        .respond_with(response)
        .mount(&app.upstream)
        .await;
}

fn grant_write(app: &TestApp, sid: &SessionId, token: &str) {
    let grant = WriteGrant::new(token.into(), Utc::now() + Duration::hours(1));
    app.state.sessions.set_write_grant(sid, grant).unwrap();
}

/// Upstream answers no revocation at first: the browser is signed out at
/// once, and the same tokens are revoked when it answers again, then no more.
#[tokio::test]
async fn a_revocation_upstream_did_not_answer_is_repeated() {
    let app = app().await;
    Mock::given(method("POST"))
        .and(path("/oauth/revoke"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(3)
        .with_priority(1)
        .mount(&app.upstream)
        .await;
    mount_revoke(&app, ResponseTemplate::new(200)).await;
    let sid = app
        .state
        .sessions
        .create("a1".into(), "r1".into(), Utc::now() + Duration::hours(1));
    grant_write(&app, &sid, "w1");

    let res = post_logout(&app, Some(&sid), Some(ORIGIN)).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER);
    assert!(app.state.sessions.get(&sid).is_none(), "signed out");
    let all = pairs(&[
        ("w1", "access_token"),
        ("r1", "refresh_token"),
        ("a1", "access_token"),
    ]);
    assert_eq!(revoked(&app).await, all, "tried at sign-out");

    settle_sessions(&app.state).await;
    let twice = [all.clone(), all].concat();
    assert_eq!(revoked(&app).await, twice, "repeated");
    settle_sessions(&app.state).await;
    assert_eq!(revoked(&app).await, twice, "done once upstream answered");
}

/// One of the three revocations fails: that token is revoked again too.
#[tokio::test]
async fn a_token_whose_revocation_failed_is_tried_again() {
    for failing in ["w1", "r1", "a1"] {
        let app = app().await;
        Mock::given(method("POST"))
            .and(path("/oauth/revoke"))
            .and(move |req: &wiremock::Request| {
                String::from_utf8_lossy(&req.body).contains(failing)
            })
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&app.upstream)
            .await;
        mount_revoke(&app, ResponseTemplate::new(200)).await;
        let hour = Utc::now() + Duration::hours(1);
        let sid = app.state.sessions.create("a1".into(), "r1".into(), hour);
        grant_write(&app, &sid, "w1");
        end_session(&app.state, &sid).unwrap().await.unwrap();

        settle_sessions(&app.state).await;
        let calls = revoked(&app).await;
        let tries = calls.iter().filter(|(token, _)| token == failing).count();
        assert_eq!(tries, 2, "{failing}: {calls:?}");
        settle_sessions(&app.state).await;
        assert_eq!(revoked(&app).await, calls, "done once it succeeded");
    }
}

/// A browser that goes away during its sign-out still has every token revoked.
#[tokio::test]
async fn an_abandoned_logout_still_revokes_every_token() {
    let app = app().await;
    let slow = ResponseTemplate::new(200).set_delay(StdDuration::from_millis(300));
    mount_revoke(&app, slow).await;
    let sid = app
        .state
        .sessions
        .create("a1".into(), "r1".into(), Utc::now() + Duration::hours(1));
    grant_write(&app, &sid, "w1");

    let req = Request::post("/explorer/auth/logout")
        .header("cookie", TestApp::cookie(&sid))
        .header("origin", ORIGIN)
        .body(Body::empty())
        .unwrap();
    let request = tokio::spawn(app.router.clone().oneshot(req));
    assert_eq!(
        revoked_until(&app, 1).await,
        pairs(&[("w1", "access_token")])
    );
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());

    assert_eq!(
        revoked_until(&app, 3).await,
        pairs(&[
            ("w1", "access_token"),
            ("r1", "refresh_token"),
            ("a1", "access_token")
        ])
    );
}

/// Whatever ends a session while a refresh is in flight, what is revoked is
/// the pair that refresh was given.
#[tokio::test]
async fn a_session_that_ends_during_a_refresh_has_the_rotated_token_revoked() {
    for by_age in [false, true] {
        let app = app().await;
        let sid =
            app.state
                .sessions
                .create("a1".into(), "r1".into(), Utc::now() - Duration::seconds(5));
        mount_single_use_refresh(&app, StdDuration::from_millis(500)).await;
        mount_revoke(&app, ResponseTemplate::new(200)).await;
        abandon_request_mid_refresh(&app, &sid).await;

        if by_age {
            let everything = Duration::seconds(-1);
            assert_eq!(app.state.sessions.end_older_than(everything), 1);
            settle_sessions(&app.state).await;
        } else {
            end_session(&app.state, &sid).unwrap().await.unwrap();
        }
        assert!(app.state.sessions.get(&sid).is_none());
        assert_eq!(
            revoked(&app).await,
            pairs(&[("r2", "refresh_token"), ("a2", "access_token")]),
            "by_age={by_age}"
        );
    }
}

/// Both upstream refusals that end a session (`Api::send_exchange` after a
/// second 401, `resolve_auth` after a refused refresh) revoke what it held.
#[tokio::test]
async fn a_session_upstream_refuses_has_its_tokens_revoked() {
    let app = app().await;
    mount_revoke(&app, ResponseTemplate::new(200)).await;
    let refused = app.state.sessions.create(
        "a1".into(),
        "r-old".into(),
        Utc::now() - Duration::seconds(5),
    );
    grant_write(&app, &refused, "w1");
    refresh_call("r-old")
        .respond_with(ResponseTemplate::new(401))
        .mount(&app.upstream)
        .await;
    let res = app.get_as("/explorer/bff/probe", &refused).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    let mut expected = vec![
        ("w1", "access_token"),
        ("r-old", "refresh_token"),
        ("a1", "access_token"),
    ];
    assert_eq!(revoked_until(&app, 3).await, pairs(&expected));

    let sid = app
        .state
        .sessions
        .create("a1".into(), "r1".into(), Utc::now() + Duration::hours(1));
    mount_probe(&app, "a1", 401, 1).await;
    mount_probe(&app, "a2", 401, 1).await;
    refresh_call("r1")
        .respond_with(ResponseTemplate::new(200).set_body_json(token_json("a2", "r2")))
        .mount(&app.upstream)
        .await;
    let res = app.get_as("/explorer/bff/probe", &sid).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    expected.extend([("r2", "refresh_token"), ("a2", "access_token")]);
    assert_eq!(revoked_until(&app, 5).await, pairs(&expected));
}

/// Signing in again in the same browser replaces its session: the old one's
/// tokens are revoked, the new one's are not.
#[tokio::test]
async fn a_new_sign_in_revokes_the_tokens_of_the_session_it_replaces() {
    let app = app().await;
    mount_revoke(&app, ResponseTemplate::new(200)).await;
    any_token_call()
        .respond_with(ResponseTemplate::new(200).set_body_json(token_json("a-new", "r-new")))
        .mount(&app.upstream)
        .await;
    let old = app
        .state
        .sessions
        .create("a1".into(), "r1".into(), Utc::now() + Duration::hours(1));
    grant_write(&app, &old, "w1");

    let started = start_login(&app, "").await;
    let uri = format!("/explorer/auth/callback?code=c&state={}", started.state);
    let cookies = format!("epx_login={}; {}", started.binding, TestApp::cookie(&old));
    let res = app.get_with(&uri, &[("cookie", &cookies)]).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.body);

    let (new, _) = set_cookie(&res, "epx_session").expect("session cookie");
    let new = SessionId::parse(&new).unwrap();
    assert_eq!(app.state.sessions.get(&new).unwrap().refresh_token, "r-new");
    assert!(app.state.sessions.get(&old).is_none());
    let expected = pairs(&[
        ("w1", "access_token"),
        ("r1", "refresh_token"),
        ("a1", "access_token"),
    ]);
    assert_eq!(revoked_until(&app, 3).await, expected);
    settle_sessions(&app.state).await;
    assert_eq!(revoked(&app).await, expected, "nothing else is revoked");
}

/// A sign-in in an embed replaces the session the iframe held, once the code
/// is redeemed: not while the popup signs in (its cookie may be another tab's),
/// not on a redeem that fails, and never the session just handed over.
#[tokio::test]
async fn a_redeemed_sign_in_ends_the_session_it_replaces() {
    let app = app().await;
    mount_revoke(&app, ResponseTemplate::new(200)).await;
    any_token_call()
        .respond_with(ResponseTemplate::new(200).set_body_json(token_json("a-new", "r-new")))
        .mount(&app.upstream)
        .await;
    let hour = Utc::now() + Duration::hours(1);
    let old = app.state.sessions.create("a1".into(), "r1".into(), hour);
    grant_write(&app, &old, "w1");
    let redeem = |origin: &'static str, cookie: Option<&SessionId>, code: String| {
        let (app, cookie) = (&app, cookie.map(TestApp::cookie));
        async move {
            let mut h = vec![("origin", origin)];
            if let Some(c) = cookie.as_deref() {
                h.push(("cookie", c));
            }
            let body = format!("code={code}");
            send_with(app, Method::POST, "/explorer/auth/redeem", &h, &body).await
        }
    };
    let hand_over = |sid: &SessionId| {
        let code = epigraph_explorer::auth::random_token(32);
        let handoff = Handoff {
            session_id: sid.clone(),
        };
        let minute = StdDuration::from_secs(60);
        app.state
            .auth_flow
            .handoffs
            .insert(code.clone(), handoff, minute);
        code
    };

    let started = start_login(&app, "?mode=popup").await;
    let uri = format!("/explorer/auth/callback?code=c&state={}", started.state);
    let cookies = format!("epx_login={}; {}", started.binding, TestApp::cookie(&old));
    let res = app.get_with(&uri, &[("cookie", &cookies)]).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    let code = attr(&res.body, "data-handoff").unwrap().to_string();

    let evil = "https://evil.example.net";
    let res = redeem(evil, Some(&old), code.clone()).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    let res = redeem(ORIGIN, Some(&old), "nope".into()).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert!(app.state.sessions.get(&old).is_some(), "not replaced yet");

    let res = redeem(ORIGIN, Some(&old), code).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.body);
    let (new, _) = set_cookie(&res, "epx_session").expect("embed cookie");
    let new = SessionId::parse(&new).unwrap();
    assert!(app.state.sessions.get(&old).is_none(), "replaced");
    let expected = pairs(&[
        ("w1", "access_token"),
        ("r1", "refresh_token"),
        ("a1", "access_token"),
    ]);
    assert_eq!(revoked_until(&app, 3).await, expected);

    // The session that is handed over, and no session at all.
    for presented in [Some(&new), None] {
        let res = redeem(ORIGIN, presented, hand_over(&new)).await;
        assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.body);
        assert_eq!(app.state.sessions.get(&new).unwrap().refresh_token, "r-new");
    }
    settle_sessions(&app.state).await;
    assert_eq!(revoked(&app).await, expected, "nothing else is revoked");
}

/// A popup session ends, with its tokens revoked, unless a request presents its
/// cookie: its code was never redeemed, or the browser did not keep the cookie.
/// Any page keeps it, one that is not found included.
#[tokio::test]
async fn a_popup_session_ends_unless_a_request_presents_its_cookie() {
    let cases = [
        (false, None),
        (true, None),
        (true, Some("/explorer/bff/probe")),
        (true, Some("/explorer/no-such-page")),
    ];
    for (redeemed, page) in cases {
        let app = app().await;
        mount_revoke(&app, ResponseTemplate::new(200)).await;
        any_token_call()
            .respond_with(ResponseTemplate::new(200).set_body_json(token_json("a1", "r1")))
            .mount(&app.upstream)
            .await;
        let started = start_login(&app, "?mode=popup").await;
        let res = finish_login(&app, &started, "&code=c").await;
        let code = attr(&res.body, "data-handoff").unwrap().to_string();
        let redeem = || async {
            let body = format!("code={code}");
            let h = [("origin", ORIGIN)];
            send_with(&app, Method::POST, "/explorer/auth/redeem", &h, &body).await
        };
        if redeemed {
            let res = redeem().await;
            assert_eq!(res.status, StatusCode::NO_CONTENT);
            let (sid, _) = set_cookie(&res, "epx_session").unwrap();
            if let Some(page) = page {
                app.get_as(page, &SessionId::parse(&sid).unwrap()).await;
            }
        }

        let ended = app.state.sessions.end_awaiting_cookie(StdDuration::ZERO);
        settle_sessions(&app.state).await;
        let case = format!("redeemed: {redeemed}, page: {page:?}");
        if page.is_some() {
            assert_eq!((ended, app.state.sessions.len()), (0, 1), "{case}");
            assert_eq!(revoked(&app).await, pairs(&[]), "{case}");
        } else {
            assert_eq!((ended, app.state.sessions.len()), (1, 0), "{case}");
            assert_eq!(
                revoked(&app).await,
                pairs(&[("r1", "refresh_token"), ("a1", "access_token")]),
                "{case}"
            );
            assert_eq!(redeem().await.status, StatusCode::BAD_REQUEST, "{case}");
        }
    }
}

// ---- housekeeping -----------------------------------------------------------------

/// Upstream spends `r1` and its answer comes after the Explorer stopped
/// waiting. The session does not sit on the spent token: housekeeping
/// presents it once more, upstream refuses it, and the session ends without
/// anybody coming back to it.
#[tokio::test]
async fn a_refresh_whose_answer_was_lost_ends_the_session() {
    let env = [(ENV_CLIENT_ID, CLIENT_ID), (ENV_UPSTREAM_TIMEOUT_MS, "250")];
    let app = spawn_with(&env, Router::new()).await;
    let sid = app
        .state
        .sessions
        .create("a1".into(), "r1".into(), Utc::now() + Duration::hours(1));
    mount_single_use_refresh(&app, StdDuration::from_secs(2)).await;
    mount_revoke(&app, ResponseTemplate::new(200)).await;
    assert!(matches!(
        refresh_session(&app.state, &sid, "a1").await,
        Err(RefreshError::Upstream(_))
    ));
    assert_eq!(app.state.sessions.get(&sid).unwrap().refresh_token, "r1");

    let task = explorer_app::spawn_housekeeping(app.state.clone());
    let seen = revoked_until(&app, 2).await;
    task.abort();
    assert!(app.state.sessions.get(&sid).is_none());
    assert_eq!(token_calls(&app).await, 2, "presented once more, not again");
    let expected = pairs(&[("r1", "refresh_token"), ("a1", "access_token")]);
    assert_eq!(seen, expected);
}

/// The other half: a refresh that failed without spending the token. The
/// session is kept for as long as upstream does not answer, and gets its new
/// pair when it does. A session with no refresh pending is left alone.
#[tokio::test]
async fn a_failed_refresh_is_repeated_and_the_session_survives_an_outage() {
    for outage in [
        ResponseTemplate::new(503),
        ResponseTemplate::new(429),
        ResponseTemplate::new(408),
        ResponseTemplate::new(200).set_body_string("not a token answer"),
    ] {
        let app = app().await;
        let hour = Utc::now() + Duration::hours(1);
        let sid = app.state.sessions.create("a1".into(), "r1".into(), hour);
        let idle = app.state.sessions.create("b1".into(), "s1".into(), hour);
        any_token_call()
            .respond_with(outage.clone())
            .up_to_n_times(3)
            .with_priority(1)
            .mount(&app.upstream)
            .await;
        any_token_call()
            .respond_with(ResponseTemplate::new(200).set_body_json(token_json("a2", "r2")))
            .with_priority(2)
            .mount(&app.upstream)
            .await;
        assert!(matches!(
            refresh_session(&app.state, &sid, "a1").await,
            Err(RefreshError::Upstream(_))
        ));
        for _ in 0..2 {
            settle_sessions(&app.state).await;
            assert_eq!(app.state.sessions.get(&sid).unwrap().refresh_token, "r1");
        }
        settle_sessions(&app.state).await;
        let s = app.state.sessions.get(&sid).unwrap();
        assert_eq!(
            (s.access_token.as_str(), s.refresh_token.as_str()),
            ("a2", "r2"),
            "{outage:?}"
        );
        settle_sessions(&app.state).await;
        assert_eq!(token_calls(&app).await, 4, "nothing left to settle");
        assert_eq!(app.state.sessions.get(&idle).unwrap().refresh_token, "s1");
        assert!(revoked(&app).await.is_empty());
    }
}

/// A clear refusal is final: the token is not presented again, by a request
/// or by housekeeping. The session lasts as long as its access token.
#[tokio::test]
async fn a_refused_refresh_is_not_repeated() {
    let app = app().await;
    mount_revoke(&app, ResponseTemplate::new(200)).await;
    any_token_call()
        .respond_with(ResponseTemplate::new(401))
        .mount(&app.upstream)
        .await;
    mount_probe(&app, "a1", 200, 2).await;
    let soon = Utc::now() + Duration::seconds(50);
    let sid = app.state.sessions.create("a1".into(), "r1".into(), soon);

    for _ in 0..2 {
        let res = app.get_as("/explorer/bff/probe", &sid).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.body);
        settle_sessions(&app.state).await;
    }
    assert!(app.state.sessions.get(&sid).is_some(), "still served");
    assert_eq!(token_calls(&app).await, 1);

    // The same with an access token that has run out: nobody has to come back
    // for the session to end.
    let past = Utc::now() - Duration::seconds(5);
    let expired = app.state.sessions.create("b1".into(), "s1".into(), past);
    assert!(matches!(
        refresh_session(&app.state, &expired, "b1").await,
        Err(RefreshError::Rejected(_))
    ));
    assert!(app.state.sessions.get(&expired).is_some());
    settle_sessions(&app.state).await;
    assert!(app.state.sessions.get(&expired).is_none(), "ended");
    assert_eq!(token_calls(&app).await, 2);
    let expected = pairs(&[("s1", "refresh_token"), ("b1", "access_token")]);
    assert_eq!(revoked_until(&app, 2).await, expected);
}

#[tokio::test]
async fn housekeeping_evicts_expired_sign_in_state() {
    let app = app().await;
    let flow = &app.state.auth_flow;
    flow.pending.insert(
        "expired".into(),
        PendingLogin {
            pkce_verifier: "v".into(),
            return_to: "/explorer/".into(),
            popup: false,
            binding: "b".into(),
            created_at: std::time::Instant::now(),
            step_up: None,
        },
        StdDuration::ZERO,
    );
    flow.handoffs.insert(
        "expired".into(),
        Handoff {
            session_id: SessionId::generate(),
        },
        StdDuration::ZERO,
    );
    flow.handoffs.insert(
        "live".into(),
        Handoff {
            session_id: SessionId::generate(),
        },
        StdDuration::from_secs(60),
    );
    assert_eq!(flow.pending.len() + flow.handoffs.len(), 3);

    // The first tick runs immediately.
    let task = explorer_app::spawn_housekeeping(app.state.clone());
    tokio::time::sleep(StdDuration::from_millis(100)).await;
    task.abort();
    assert_eq!(flow.pending.len(), 0);
    assert_eq!(flow.handoffs.len(), 1, "live entries stay");
}

// ---- request log ------------------------------------------------------------------

/// Everything a `tracing_subscriber` writes, for a test to read.
#[derive(Clone, Default)]
struct Log(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// At the most verbose level the log names the callback's path and nothing of
/// its query string.
#[tokio::test]
async fn the_request_log_has_the_callback_path_without_its_query() {
    let app = spawn().await;
    let log = Log::default();
    let writer = log.clone();
    let guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    );
    // Another test's thread, which has no subscriber, may be the first to
    // reach the span's callsite, and that caches it as disabled. Reach it once
    // and have the cache recomputed for this thread's subscriber.
    app.get("/health").await;
    tracing::callsite::rebuild_interest_cache();
    for base in ["", "/explorer"] {
        app.get(&format!(
            "{base}/auth/callback?code=marker-value&state=marker-value"
        ))
        .await;
    }
    drop(guard);
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("path=/auth/callback"), "{text}");
    assert!(text.contains("path=/explorer/auth/callback"), "{text}");
    assert!(!text.contains("marker-value"), "{text}");
}
