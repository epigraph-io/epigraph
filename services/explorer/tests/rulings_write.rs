//! The Rulings Docket ruling form (backlog f717ae8c; operator ruling
//! 2026-12-07): STEP-UP only. Browsing stays `claims:read groups:read`;
//! "Rule" asks the viewer to grant `claims:write` for the session; the form
//! is CSRF-protected; its handler calls ONLY `POST
//! /api/v1/rulings/docket/{item_id}/ruling`, with the viewer's own step-up
//! token.
//!
//! Against a wiremock upstream standing in for `/oauth/token`,
//! `/oauth/revoke`, the docket read API and the ruling route. Tokens are
//! JWT-shaped (unsigned) so the step-up's same-principal check can read
//! their `agent_id`. All text here is synthetic.

mod common;

use std::path::{Path, PathBuf};

use axum::body::Body;
use axum::http::{header as h, Method, Request, StatusCode};
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{Duration, Utc};
use common::{spawn_with, TestApp, TestResponse};
use epigraph_explorer::auth::{SessionId, WriteGrant};
use epigraph_explorer::config::{ENV_CLIENT_ID, ENV_OAUTH_BASE_URL, ENV_RULINGS_GROUP_ID};
use epigraph_explorer::upstream::claim_write::ClaimAction;
use serde_json::{json, Value};
use url::Url;
use wiremock::matchers::{body_json, header, method, path};
use wiremock::{Mock, ResponseTemplate};

const CLIENT_ID: &str = "epigraph_explorer_test";
const OAUTH_BASE: &str = "https://api.example.com";
const ORIGIN: &str = "https://explorer.example.com";
const TEAM: &str = "6e6e6e6e-0000-4c4b-9a52-3f0d1e2c7a10";
const OPERATOR: &str = "a9e7c1d2-0002-4c4b-9a52-3f0d1e2c7a10";
const SOMEONE_ELSE: &str = "a9e7c1d2-0009-4c4b-9a52-3f0d1e2c7a10";
const AUTHOR: &str = "a9e7c1d2-0001-4c4b-9a52-3f0d1e2c7a10";
const ITEM: &str = "1a1a1a1a-0000-4c4b-9a52-3f0d1e2c7a10";
const DOSSIER: &str = "d0d0d0d0-0002-4c4b-9a52-3f0d1e2c7a10";
const RULING_CLAIM: &str = "f0f0f0f0-0003-4c4b-9a52-3f0d1e2c7a10";
const HOSTILE: &str = "<script>alert(1)</script>";

const DOCKET: &str = "/api/v1/rulings/docket";
const CLUSTERS: &str = "/api/v1/rulings/clusters";

fn item_api() -> String {
    format!("{DOCKET}/{ITEM}")
}
fn ruling_api() -> String {
    format!("{DOCKET}/{ITEM}/ruling")
}
fn rule_page() -> String {
    format!("/explorer/rulings/item/{ITEM}/rule")
}

/// An unsigned JWT-shaped token for `agent`; `nonce` tells tokens apart.
fn jwt(agent: &str, nonce: &str) -> String {
    let payload =
        json!({"sub": "c0c0c0c0-0000-4c4b-9a52-3f0d1e2c7a10", "agent_id": agent, "n": nonce});
    format!(
        "eyJhbGciOiJFZERTQSJ9.{}.c2ln",
        URL_SAFE_NO_PAD.encode(payload.to_string())
    )
}

fn read_token() -> String {
    jwt(OPERATOR, "read")
}
fn write_token() -> String {
    jwt(OPERATOR, "write")
}

fn docket_item() -> Value {
    json!({
        "item_id": ITEM,
        "content": "Synthetic backlog item needs a decision",
        "labels": ["decision-needed"],
        "agent_id": AUTHOR,
        "created_at": "2026-11-30T12:00:00Z",
        "status": "open",
        "dossier_claim_id": DOSSIER,
        "dossier": {
            "item_id": ITEM,
            "question": "Which way for the item?",
            "background": "Synthetic background.",
            "options": [
                {"key": "alpha", "label": "Option Alpha", "consequence": "c", "effort": "S", "follow_up": "f"},
                {"key": "beta", "label": "Option Beta", "consequence": "c", "effort": "L", "follow_up": "f"}
            ],
            "recommendation": {"option_key": "beta", "rationale": "Synthetic rationale"},
            "cluster": null
        },
        "current_ruling": null,
        "ruling_count": 0
    })
}

fn ruling_json(choice: &str, note: &str) -> Value {
    json!({
        "claim_id": RULING_CLAIM,
        "item_id": ITEM,
        "choice": choice,
        "note": note,
        "ruled_at": "2026-12-07T10:00:00.000000Z",
        "author_agent_id": OPERATOR,
        "owner_group_id": TEAM,
        "created_at": "2026-12-07T10:00:00Z",
        "is_current": true
    })
}

/// The app with sign-in and the rulings team configured, the docket read
/// API mounted, and `/oauth/revoke` answering 200.
async fn app() -> TestApp {
    app_with(&[(ENV_RULINGS_GROUP_ID, TEAM)]).await
}

async fn app_with(extra: &[(&str, &str)]) -> TestApp {
    let mut env = vec![(ENV_CLIENT_ID, CLIENT_ID), (ENV_OAUTH_BASE_URL, OAUTH_BASE)];
    env.extend_from_slice(extra);
    let app = spawn_with(&env, Router::new()).await;
    Mock::given(method("GET"))
        .and(path(item_api()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "item": docket_item(), "rulings": [], "dossiers": []
        })))
        .mount(&app.upstream)
        .await;
    Mock::given(method("GET"))
        .and(path(DOCKET))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"items": [docket_item()], "next_cursor": null})),
        )
        .mount(&app.upstream)
        .await;
    Mock::given(method("GET"))
        .and(path(CLUSTERS))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"clusters": []})))
        .mount(&app.upstream)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/revoke"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&app.upstream)
        .await;
    app
}

fn token_json(access: &str, refresh: &str, scope: &str) -> Value {
    json!({
        "access_token": access, "token_type": "Bearer", "expires_in": 3600,
        "refresh_token": refresh, "scope": scope
    })
}

fn set_cookie(res: &TestResponse, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    res.header_all("set-cookie")
        .into_iter()
        .find_map(|line| Some(line.strip_prefix(&prefix)?.split(';').next()?.to_string()))
}

/// A step-up started by pressing Rule: what the browser was sent to.
struct StepUp {
    state: String,
    binding: String,
    authorize: Url,
}

/// Press Rule on a session with no write grant and follow the redirect to
/// `/auth/step-up`, which sends the browser to the authorize endpoint.
async fn press_rule(app: &TestApp, sid: &SessionId) -> StepUp {
    let res = app.get_as(&rule_page(), sid).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.body);
    let to = res.location().expect("Location").to_string();
    let parsed = Url::parse(&format!("{ORIGIN}{to}")).unwrap();
    assert_eq!(parsed.path(), "/explorer/auth/step-up");
    let return_to: Vec<String> = parsed
        .query_pairs()
        .filter(|(k, _)| k == "return_to")
        .map(|(_, v)| v.into_owned())
        .collect();
    assert_eq!(return_to, vec![rule_page()]);

    let res = app.get_as(&to, sid).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.body);
    assert!(
        set_cookie(&res, "epx_session").is_none(),
        "a step-up never sets a session cookie"
    );
    let authorize = Url::parse(res.location().expect("authorize Location")).unwrap();
    let state = authorize
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    StepUp {
        state,
        binding: set_cookie(&res, "epx_login").expect("pre-auth cookie"),
        authorize,
    }
}

/// Answer the step-up's code exchange with `access`/`scope`.
async fn mount_code_exchange(app: &TestApp, access: &str, scope: &str) {
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .and(|req: &wiremock::Request| {
            url::form_urlencoded::parse(&req.body)
                .any(|(k, v)| k == "grant_type" && v == "authorization_code")
        })
        .respond_with(ResponseTemplate::new(200).set_body_json(token_json(
            access,
            "write-refresh",
            scope,
        )))
        .expect(1)
        .mount(&app.upstream)
        .await;
}

/// Finish a step-up at `/auth/callback`, the browser presenting `sid`.
async fn callback(app: &TestApp, s: &StepUp, sid: &SessionId) -> TestResponse {
    let cookie = format!("epx_login={}; epx_session={}", s.binding, sid.as_str());
    app.get_with(
        &format!("/explorer/auth/callback?code=step-code&state={}", s.state),
        &[("cookie", &cookie)],
    )
    .await
}

/// A full, successful step-up for `sid` with the operator's write token.
async fn stepped_up(app: &TestApp, sid: &SessionId) {
    let s = press_rule(app, sid).await;
    mount_code_exchange(app, &write_token(), "claims:write").await;
    let res = callback(app, &s, sid).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.body);
    assert_eq!(res.location(), Some(rule_page().as_str()));
}

/// The ruling form's CSRF token, from the rendered form.
async fn form_csrf(app: &TestApp, sid: &SessionId) -> String {
    let res = app.get_as(&rule_page(), sid).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    let needle = "name=\"csrf_token\" value=\"";
    let start = res.body.find(needle).expect("csrf field") + needle.len();
    res.body[start..start + res.body[start..].find('"').unwrap()].to_string()
}

fn form_body(pairs: &[(&str, &str)]) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        s.append_pair(k, v);
    }
    s.finish()
}

async fn post_rule(
    app: &TestApp,
    sid: &SessionId,
    origin: Option<&str>,
    body: &str,
) -> TestResponse {
    let mut req = Request::builder()
        .method(Method::POST)
        .uri(rule_page())
        .header(h::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(h::COOKIE, TestApp::cookie(sid));
    if let Some(o) = origin {
        req = req.header(h::ORIGIN, o);
    }
    app.send(req.body(Body::from(body.to_string())).unwrap())
        .await
}

/// Upstream requests that reached the ruling route.
async fn ruling_posts(app: &TestApp) -> usize {
    app.upstream
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == ruling_api())
        .count()
}

fn bearer_of(r: &wiremock::Request) -> Option<String> {
    r.headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::to_string)
}

/// `/oauth/revoke` bodies received, as `(token, hint)`.
async fn revocations(app: &TestApp) -> Vec<(String, String)> {
    app.upstream
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/oauth/revoke")
        .map(|r| {
            let v: Value = serde_json::from_slice(&r.body).unwrap();
            (
                v["token"].as_str().unwrap().to_string(),
                v["token_type_hint"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

// ---- the step-up --------------------------------------------------------------------

/// Rule on a read-only session asks for `claims:write` ALONE, through the
/// same authorize endpoint and redirect URI as sign-in, and records the
/// pending step-up against this session.
#[tokio::test]
async fn rule_without_a_grant_asks_for_claims_write_alone() {
    let app = app().await;
    let sid = app.sign_in(&read_token());
    let s = press_rule(&app, &sid).await;
    let params: std::collections::HashMap<String, String> =
        s.authorize.query_pairs().into_owned().collect();
    assert_eq!(s.authorize.path(), "/oauth/authorize");
    assert_eq!(params["scope"], "claims:write");
    assert_eq!(params["client_id"], CLIENT_ID);
    assert_eq!(params["code_challenge_method"], "S256");
    let pending = app.state.auth_flow.pending.get(&s.state).unwrap();
    assert_eq!(pending.step_up.as_ref(), Some(&sid));
    assert!(app.state.sessions.get(&sid).unwrap().write.is_none());
}

/// A signed-out viewer pressing Rule signs in first (the read scopes), and
/// comes back to the rule page.
#[tokio::test]
async fn a_signed_out_viewer_signs_in_before_any_step_up() {
    let app = app().await;
    let res = app.get(&rule_page()).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER);
    assert!(
        res.location().unwrap().contains("/explorer/auth/login?"),
        "{:?}",
        res.location()
    );
    let res = app
        .get(&format!(
            "/explorer/auth/step-up?return_to={}",
            url::form_urlencoded::byte_serialize(rule_page().as_bytes()).collect::<String>()
        ))
        .await;
    assert_eq!(res.status, StatusCode::SEE_OTHER);
    assert!(res.location().unwrap().starts_with("/explorer/auth/login?"));
}

/// A granted step-up keeps the read pair, adds the write grant beside it,
/// revokes the step-up's refresh token at once, and sets no cookie.
#[tokio::test]
async fn a_step_up_adds_a_write_grant_beside_the_read_pair() {
    let app = app().await;
    let sid = app.sign_in(&read_token());
    let s = press_rule(&app, &sid).await;
    mount_code_exchange(&app, &write_token(), "claims:write").await;
    let res = callback(&app, &s, &sid).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.body);
    assert_eq!(res.location(), Some(rule_page().as_str()));
    assert!(res
        .header_all("set-cookie")
        .iter()
        .all(|c| !c.starts_with("epx_session=")));

    let session = app.state.sessions.get(&sid).unwrap();
    assert_eq!(
        session.access_token,
        read_token(),
        "browsing keeps the read token"
    );
    assert_eq!(session.refresh_token, "refresh-token");
    assert!(session.live_write_grant().is_some());
    assert_eq!(app.state.sessions.len(), 1, "no second session");
    assert_eq!(
        revocations(&app).await,
        vec![("write-refresh".to_string(), "refresh_token".to_string())],
        "the step-up refresh token is revoked at once; the write token is kept"
    );
}

/// Upstream did not grant `claims:write` (the operator's own grant lacks
/// it): no grant, both issued tokens revoked, a page that says so.
#[tokio::test]
async fn a_step_up_without_claims_write_is_refused_and_revoked() {
    let app = app().await;
    let sid = app.sign_in(&read_token());
    let s = press_rule(&app, &sid).await;
    mount_code_exchange(&app, &write_token(), "claims:read").await;
    let res = callback(&app, &s, &sid).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.body);
    assert!(res
        .body
        .contains("did not grant this account permission to write"));
    assert!(res.body.contains("Ask again"), "{}", res.body);
    assert!(app.state.sessions.get(&sid).unwrap().write.is_none());
    let revoked = revocations(&app).await;
    assert!(revoked.contains(&("write-refresh".into(), "refresh_token".into())));
    assert!(revoked.contains(&(write_token(), "access_token".into())));
}

/// The step-up was granted by another account than the session's: the
/// ruling would be authored by someone else, so it is discarded.
#[tokio::test]
async fn a_step_up_by_another_account_is_refused() {
    let app = app().await;
    let sid = app.sign_in(&read_token());
    let s = press_rule(&app, &sid).await;
    let other = jwt(SOMEONE_ELSE, "write");
    mount_code_exchange(&app, &other, "claims:write").await;
    let res = callback(&app, &s, &sid).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.body);
    assert!(res.body.contains("different account"), "{}", res.body);
    assert!(app.state.sessions.get(&sid).unwrap().write.is_none());
    assert!(revocations(&app)
        .await
        .contains(&(other, "access_token".into())));
}

/// The callback must come back on the session that asked.
#[tokio::test]
async fn a_step_up_finished_on_another_session_is_refused() {
    let app = app().await;
    let asked = app.sign_in(&read_token());
    let other = app.sign_in(&jwt(OPERATOR, "read-2"));
    let s = press_rule(&app, &asked).await;
    mount_code_exchange(&app, &write_token(), "claims:write").await;
    let res = callback(&app, &s, &other).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.body);
    assert!(app.state.sessions.get(&asked).unwrap().write.is_none());
    assert!(app.state.sessions.get(&other).unwrap().write.is_none());
    assert!(revocations(&app)
        .await
        .contains(&(write_token(), "access_token".into())));
}

/// Inside the Notion embed the step-up is not started: the page offers a
/// new tab instead.
#[tokio::test]
async fn a_step_up_inside_an_iframe_offers_a_new_tab() {
    let app = app().await;
    let sid = app.sign_in(&read_token());
    let res = app
        .get_with(
            "/explorer/auth/step-up?return_to=%2Fexplorer%2Frulings",
            &[
                ("cookie", &TestApp::cookie(&sid)),
                ("sec-fetch-dest", "iframe"),
            ],
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert!(res.body.contains("Open in a new tab"), "{}", res.body);
    assert!(app.state.auth_flow.pending.is_empty());
}

// ---- the form ------------------------------------------------------------------------

/// With a grant, the form lists the dossier's options by key (plus moot),
/// carries the CSRF token, and is never frameable or cached.
#[tokio::test]
async fn the_form_offers_the_dossiers_options_and_a_csrf_token() {
    let app = app().await;
    let sid = app.sign_in(&read_token());
    stepped_up(&app, &sid).await;
    let res = app.get_as(&rule_page(), &sid).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    for key in ["alpha", "beta", "moot"] {
        assert!(
            res.body
                .contains(&format!("name=\"choice\" value=\"{key}\"")),
            "{key}: {}",
            res.body
        );
    }
    assert!(res.body.contains("Option Alpha"));
    let csrf = form_csrf(&app, &sid).await;
    let grant = app.state.sessions.get(&sid).unwrap().write.unwrap();
    assert_eq!(csrf, grant.csrf_token());
    let csp = res.header("content-security-policy").unwrap();
    assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
    assert_eq!(res.header("cache-control"), Some("no-store"));
    assert_eq!(
        ruling_posts(&app).await,
        0,
        "showing the form writes nothing"
    );
}

/// The one write: exactly the ruling route, the viewer's write bearer, and
/// exactly `{group_id, choice, note}`. The recorded ruling is shown.
#[tokio::test]
async fn the_handler_posts_exactly_the_ruling_route_with_the_write_bearer() {
    let app = app().await;
    let sid = app.sign_in(&read_token());
    stepped_up(&app, &sid).await;
    let note = format!("Synthetic note {HOSTILE}");
    Mock::given(method("POST"))
        .and(path(ruling_api()))
        .and(header(
            "authorization",
            format!("Bearer {}", write_token()).as_str(),
        ))
        .and(body_json(
            json!({"group_id": TEAM, "choice": "alpha", "note": note}),
        ))
        .respond_with(
            ResponseTemplate::new(201)
                .set_body_json(json!({"ruling": ruling_json("alpha", &note), "was_created": true})),
        )
        .expect(1)
        .mount(&app.upstream)
        .await;
    let csrf = form_csrf(&app, &sid).await;
    let res = post_rule(
        &app,
        &sid,
        Some(ORIGIN),
        &form_body(&[("csrf_token", &csrf), ("choice", "alpha"), ("note", &note)]),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert!(res.body.contains("Ruling recorded"), "{}", res.body);
    assert!(res.body.contains("<strong>alpha</strong>"), "{}", res.body);
    assert!(res
        .body
        .contains(&format!("/explorer/claim/{RULING_CLAIM}")));
    assert!(!res.body.contains(HOSTILE), "the note is escaped");
    assert!(res
        .header("content-security-policy")
        .unwrap()
        .contains("frame-ancestors 'none'"));
    assert_eq!(ruling_posts(&app).await, 1);
}

/// Browse every docket page with a stepped-up session, then rule: the write
/// bearer reached upstream exactly once, on the ruling route; every other
/// API call carried the read token; no other non-GET API call was made.
#[tokio::test]
async fn the_write_bearer_reaches_only_the_ruling_route() {
    let app = app().await;
    let sid = app.sign_in(&read_token());
    stepped_up(&app, &sid).await;
    for uri in [
        "/explorer/rulings".to_string(),
        "/explorer/rulings?status=all".to_string(),
        format!("/explorer/rulings/item/{ITEM}"),
        "/explorer/rulings/clusters".to_string(),
    ] {
        let res = app.get_as(&uri, &sid).await;
        assert_eq!(res.status, StatusCode::OK, "{uri}: {}", res.body);
    }
    Mock::given(method("POST"))
        .and(path(ruling_api()))
        .respond_with(
            ResponseTemplate::new(201)
                .set_body_json(json!({"ruling": ruling_json("beta", ""), "was_created": true})),
        )
        .mount(&app.upstream)
        .await;
    let csrf = form_csrf(&app, &sid).await;
    let res = post_rule(
        &app,
        &sid,
        Some(ORIGIN),
        &form_body(&[("csrf_token", &csrf), ("choice", "beta"), ("note", "")]),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);

    let all = app.upstream.received_requests().await.unwrap();
    let with_write: Vec<String> = all
        .iter()
        .filter(|r| bearer_of(r).as_deref() == Some(write_token().as_str()))
        .map(|r| format!("{} {}", r.method, r.url.path()))
        .collect();
    assert_eq!(with_write, vec![format!("POST {}", ruling_api())]);
    for r in all.iter().filter(|r| r.url.path().starts_with("/api/")) {
        let is_ruling = r.url.path() == ruling_api();
        if !is_ruling {
            assert_eq!(r.method.as_str(), "GET", "{} {}", r.method, r.url.path());
            assert_eq!(
                bearer_of(r).as_deref(),
                Some(read_token().as_str()),
                "{}",
                r.url.path()
            );
        }
    }
}

/// CSRF: a missing, empty, wrong or other-session token is refused before
/// anything reaches upstream, even with the right Origin and a live grant.
#[tokio::test]
async fn a_missing_or_wrong_csrf_token_is_refused_without_a_write() {
    let app = app().await;
    let sid = app.sign_in(&read_token());
    stepped_up(&app, &sid).await;
    let theirs = app.sign_in(&jwt(OPERATOR, "read-2"));
    let their_grant = WriteGrant::new(jwt(OPERATOR, "w2"), Utc::now() + Duration::hours(1));
    let their_csrf = their_grant.csrf_token().to_string();
    app.state
        .sessions
        .set_write_grant(&theirs, their_grant)
        .unwrap();
    let mine = form_csrf(&app, &sid).await;

    for body in [
        form_body(&[("choice", "alpha"), ("note", "n")]),
        form_body(&[("csrf_token", ""), ("choice", "alpha")]),
        form_body(&[("csrf_token", "x".repeat(43).as_str()), ("choice", "alpha")]),
        form_body(&[("csrf_token", &mine[..42]), ("choice", "alpha")]),
        form_body(&[("csrf_token", &their_csrf), ("choice", "alpha")]),
    ] {
        let res = post_rule(&app, &sid, Some(ORIGIN), &body).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{body}: {}", res.body);
        assert!(
            res.body.contains("did not come from this page"),
            "{}",
            res.body
        );
    }
    assert_eq!(ruling_posts(&app).await, 0);
}

/// The same-origin check stays in front of the CSRF token.
#[tokio::test]
async fn a_cross_origin_post_is_refused_even_with_the_csrf_token() {
    let app = app().await;
    let sid = app.sign_in(&read_token());
    stepped_up(&app, &sid).await;
    let csrf = form_csrf(&app, &sid).await;
    let body = form_body(&[("csrf_token", &csrf), ("choice", "alpha")]);
    for origin in [None, Some("https://evil.example.com"), Some("null")] {
        let res = post_rule(&app, &sid, origin, &body).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{origin:?}");
    }
    assert_eq!(ruling_posts(&app).await, 0);
}

/// Step-up is required before the form posts: a read-only session, and one
/// whose grant has expired, are refused (and sent back to Rule) with the
/// right Origin and the expired grant's own CSRF token.
#[tokio::test]
async fn the_form_posts_only_with_a_live_step_up_grant() {
    let app = app().await;
    let sid = app.sign_in(&read_token());
    let res = post_rule(
        &app,
        &sid,
        Some(ORIGIN),
        &form_body(&[("csrf_token", "x"), ("choice", "alpha")]),
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.body);
    assert!(res.body.contains("Press Rule again"), "{}", res.body);

    let dying = WriteGrant::new(write_token(), Utc::now() + Duration::seconds(2));
    let csrf = dying.csrf_token().to_string();
    app.state.sessions.set_write_grant(&sid, dying).unwrap();
    let res = post_rule(
        &app,
        &sid,
        Some(ORIGIN),
        &form_body(&[("csrf_token", &csrf), ("choice", "alpha")]),
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.body);
    assert!(res.body.contains("Press Rule again"), "{}", res.body);
    let res = app.get_as(&rule_page(), &sid).await;
    assert_eq!(
        res.status,
        StatusCode::SEE_OTHER,
        "an expired grant steps up again"
    );
    assert!(res.location().unwrap().contains("/auth/step-up?"));
    assert_eq!(ruling_posts(&app).await, 0);
}

/// A choice outside the item's current options never reaches upstream.
#[tokio::test]
async fn a_choice_outside_the_dossier_is_refused_without_a_write() {
    let app = app().await;
    let sid = app.sign_in(&read_token());
    stepped_up(&app, &sid).await;
    let csrf = form_csrf(&app, &sid).await;
    for body in [
        form_body(&[("csrf_token", &csrf), ("choice", "gamma")]),
        form_body(&[("csrf_token", &csrf), ("choice", "")]),
        form_body(&[
            ("csrf_token", &csrf),
            ("choice", "alpha"),
            ("choice", "beta"),
        ]),
        form_body(&[
            ("csrf_token", &csrf),
            ("choice", "alpha"),
            ("note", &"n".repeat(20_001)),
        ]),
    ] {
        let res = post_rule(&app, &sid, Some(ORIGIN), &body).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.body);
    }
    assert_eq!(ruling_posts(&app).await, 0);
}

/// The API's coded refusals are shown with their status, code and reason
/// (escaped), never as a 500, and nothing is claimed to be recorded.
#[tokio::test]
async fn a_refusal_is_shown_not_a_500() {
    for (status, body, code, shown) in [
        (
            403,
            json!({"error": "Forbidden", "message": "Forbidden: x",
                   "details": {"reason": format!("you are not a writer of team group {HOSTILE}")}}),
            "Forbidden",
            "you are not a writer of team group",
        ),
        (
            409,
            json!({"error": "Conflict", "message": "Conflict",
                   "details": {"reason": "you already recorded this ruling; add to the note"}}),
            "Conflict",
            "add to the note",
        ),
        (
            400,
            json!({"error": "ValidationError", "message": "Validation",
                   "details": {"field": "item_id", "reason": "claim is not a docket item"}}),
            "ValidationError",
            "claim is not a docket item",
        ),
    ] {
        let app = app().await;
        let sid = app.sign_in(&read_token());
        stepped_up(&app, &sid).await;
        Mock::given(method("POST"))
            .and(path(ruling_api()))
            .respond_with(ResponseTemplate::new(status).set_body_json(body))
            .mount(&app.upstream)
            .await;
        let csrf = form_csrf(&app, &sid).await;
        let res = post_rule(
            &app,
            &sid,
            Some(ORIGIN),
            &form_body(&[("csrf_token", &csrf), ("choice", "alpha")]),
        )
        .await;
        assert_eq!(res.status.as_u16(), status, "{}", res.body);
        assert!(res.body.contains("Ruling not recorded"), "{}", res.body);
        assert!(res.body.contains(code), "{}", res.body);
        assert!(res.body.contains(shown), "{}", res.body);
        assert!(!res.body.contains(HOSTILE), "escaped");
        assert!(!res.body.contains("Ruling recorded"));
        assert!(
            app.state
                .sessions
                .get(&sid)
                .unwrap()
                .live_write_grant()
                .is_some(),
            "a refusal keeps the grant"
        );
    }
}

/// A 401 from the ruling route ends the WRITE grant only: the read session
/// survives untouched, is not refreshed, and the dead grant is revoked.
#[tokio::test]
async fn a_401_drops_only_the_write_grant() {
    let app = app().await;
    let sid = app.sign_in(&read_token());
    stepped_up(&app, &sid).await;
    Mock::given(method("POST"))
        .and(path(ruling_api()))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": "Unauthorized", "message": "Token has been revoked"
        })))
        .expect(1)
        .mount(&app.upstream)
        .await;
    let csrf = form_csrf(&app, &sid).await;
    let res = post_rule(
        &app,
        &sid,
        Some(ORIGIN),
        &form_body(&[("csrf_token", &csrf), ("choice", "alpha")]),
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.body);
    assert!(res.body.contains("Press Rule again"), "{}", res.body);
    let session = app
        .state
        .sessions
        .get(&sid)
        .expect("the read session survives");
    assert_eq!(session.access_token, read_token());
    assert!(session.write.is_none());
    assert!(revocations(&app)
        .await
        .contains(&(write_token(), "access_token".into())));
    let refreshed = app
        .upstream
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| {
            r.url.path() == "/oauth/token"
                && url::form_urlencoded::parse(&r.body)
                    .any(|(k, v)| k == "grant_type" && v == "refresh_token")
        })
        .count();
    assert_eq!(
        refreshed, 0,
        "the read session is never refreshed for a write"
    );
}

/// Logout revokes the write grant as well as the read refresh token.
#[tokio::test]
async fn logout_revokes_the_write_grant() {
    let app = app().await;
    let sid = app.sign_in(&read_token());
    stepped_up(&app, &sid).await;
    let req = Request::builder()
        .method(Method::POST)
        .uri("/explorer/auth/logout")
        .header(h::ORIGIN, ORIGIN)
        .header(h::COOKIE, TestApp::cookie(&sid))
        .body(Body::empty())
        .unwrap();
    let res = app.send(req).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER);
    let revoked = revocations(&app).await;
    assert!(
        revoked.contains(&(write_token(), "access_token".into())),
        "{revoked:?}"
    );
    assert!(revoked.contains(&("refresh-token".into(), "refresh_token".into())));
}

// ---- read-only browsing ---------------------------------------------------------------

/// A read-only session (no step-up) browses the whole docket: the item page
/// offers Rule as a plain link, no page carries a write form, and nothing
/// but GETs with the read token reaches the API.
#[tokio::test]
async fn a_read_only_session_never_sees_a_write() {
    let app = app().await;
    let sid = app.sign_in(&read_token());
    for uri in [
        "/explorer/rulings".to_string(),
        format!("/explorer/rulings/item/{ITEM}"),
        "/explorer/rulings/clusters".to_string(),
    ] {
        let res = app.get_as(&uri, &sid).await;
        assert_eq!(res.status, StatusCode::OK, "{uri}: {}", res.body);
        assert_eq!(
            res.body.matches("method=\"post\"").count(),
            1,
            "only sign-out posts: {uri}"
        );
        assert!(!res.body.contains("csrf_token"), "{uri}");
    }
    let item = app
        .get_as(&format!("/explorer/rulings/item/{ITEM}"), &sid)
        .await;
    assert!(
        item.body.contains(&format!("href=\"{}\"", rule_page())),
        "the Rule link: {}",
        item.body
    );
    // Following Rule is only a redirect to the step-up: no write either.
    let res = app.get_as(&rule_page(), &sid).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER);

    for r in app.upstream.received_requests().await.unwrap() {
        assert_eq!(r.method.as_str(), "GET", "{} {}", r.method, r.url.path());
        assert_eq!(bearer_of(&r).as_deref(), Some(read_token().as_str()));
    }
    assert!(app.state.sessions.get(&sid).unwrap().write.is_none());
}

/// Without a configured team the Rule link is gone and both routes refuse.
#[tokio::test]
async fn without_a_rulings_team_the_form_is_off() {
    let app = app_with(&[]).await;
    let sid = app.sign_in(&read_token());
    let item = app
        .get_as(&format!("/explorer/rulings/item/{ITEM}"), &sid)
        .await;
    assert_eq!(item.status, StatusCode::OK);
    assert!(!item.body.contains("/rule\""), "{}", item.body);
    assert!(item.body.contains("not enabled on this server"));
    let res = app.get_as(&rule_page(), &sid).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    let grant = WriteGrant::new(write_token(), Utc::now() + Duration::hours(1));
    let csrf = grant.csrf_token().to_string();
    app.state.sessions.set_write_grant(&sid, grant).unwrap();
    let res = post_rule(
        &app,
        &sid,
        Some(ORIGIN),
        &form_body(&[("csrf_token", &csrf), ("choice", "alpha")]),
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert_eq!(ruling_posts(&app).await, 0);
}

// ---- the static pin: no other write is reachable ---------------------------------------

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// Every `src/` line (outside `#[cfg(test)]` modules) containing one of
/// `needles`, as `file: trimmed line`.
fn lines_with(needles: &[&str]) -> Vec<String> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    files.sort();
    let mut out = Vec::new();
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap();
        let body = text.split("#[cfg(test)]\nmod tests").next().unwrap();
        let rel = f.strip_prefix(&src).unwrap().display().to_string();
        for line in body.lines() {
            let t = line.trim();
            if t.starts_with("//") {
                continue;
            }
            if needles.iter().any(|n| t.contains(n)) {
                out.push(format!("{rel}: {t}"));
            }
        }
    }
    out
}

/// The Explorer reaches exactly these non-GET upstream calls. The ones that
/// write data are the ruling route (operator ruling 2026-12-07) and the three
/// claim actions challenge, labels and supersede (operator answer
/// 2026-12-22). Adding any other write (a new `Api::post` /
/// `Method::POST|PUT|PATCH|DELETE`, or a new holder of the write grant's
/// bearer) fails here and needs an answer of its own.
#[test]
fn no_other_write_route_is_reachable_from_the_explorer() {
    let calls = lines_with(&[
        "self.post(",
        ".post(format!",
        "Method::POST",
        "Method::PUT",
        "Method::PATCH",
        "Method::DELETE",
        ".put(",
        ".patch(",
        ".delete(",
    ]);
    assert_eq!(
        calls,
        vec![
            // OAuth plumbing (no bearer): code/refresh exchange and revocation.
            "auth/oauth.rs: .post(format!(\"{}/oauth/revoke\", up.base_url()))",
            "auth/oauth.rs: .post(format!(\"{}/oauth/token\", up.base_url()))",
            // Read-semantics POSTs with the READ token.
            "upstream/atlas.rs: self.post(\"/api/v1/claims/batch-get\", &BatchGetBody { ids })",
            // The writes: the three claim actions (and the ruling, below).
            "upstream/claim_write.rs: ClaimAction::Label => Method::PATCH,",
            "upstream/claim_write.rs: ClaimAction::Challenge | ClaimAction::Supersede => Method::POST,",
            // Read-semantics again.
            "upstream/core.rs: self.post(\"/api/v1/search/semantic\", &body).await",
            "upstream/core.rs: let resp: SemanticSearchResponse = self.post(\"/api/v1/search/semantic\", &body).await?;",
            // `Api::post` itself.
            "upstream/mod.rs: self.send::<T, ()>(Method::POST, path, None, Some(bytes))",
            // The write of an operator ruling.
            "upstream/ruling_write.rs: &Method::POST,",
        ],
        "the set of upstream non-GET calls changed"
    );

    // The write grant's bearer is read in exactly three places: the ruling
    // POST, the claim actions' one call, and its revocation.
    assert_eq!(
        lines_with(&[".write_bearer()"]),
        vec![
            "auth/oauth.rs: revoke(state, grant.write_bearer(), \"access_token\").await",
            "upstream/claim_write.rs: .exchange::<()>(&verb, &path, None, Some(&bytes), Some(grant.write_bearer()))",
            "upstream/ruling_write.rs: Some(grant.write_bearer()),",
        ]
    );
    // The ruling route is built in one place.
    assert_eq!(
        lines_with(&["/ruling\""]),
        vec!["upstream/ruling_write.rs: format!(\"/api/v1/rulings/docket/{item}/ruling\")"]
    );
    // The claim actions' upstream paths are built in one place, from the
    // closed list of slugs, and the pages exist for exactly those slugs.
    assert_eq!(
        ClaimAction::ALL.map(ClaimAction::slug),
        ["challenge", "labels", "supersede"]
    );
    assert_eq!(
        lines_with(&["/api/v1/claims/{claim}/"]),
        vec!["upstream/claim_write.rs: (method, format!(\"/api/v1/claims/{claim}/{}\", action.slug()))"]
    );
    assert_eq!(
        lines_with(&["page(ClaimAction::"]),
        vec![
            "pages/claim_write.rs: .route(\"/claim/{id}/challenge\", page(ClaimAction::Challenge))",
            "pages/claim_write.rs: .route(\"/claim/{id}/labels\", page(ClaimAction::Label))",
            "pages/claim_write.rs: .route(\"/claim/{id}/supersede\", page(ClaimAction::Supersede))",
        ]
    );
    // The Explorer's own POST routes: sign-out, the embed redeem, the claim
    // actions, the ruling form.
    assert_eq!(
        lines_with(&["post(logout)", "post(redeem)", ".post(", "routing::post"])
            .into_iter()
            .filter(|l| !l.contains("use axum::routing") && !l.contains("post(format!") && !l.contains("self.post("))
            .collect::<Vec<_>>(),
        vec![
            "auth/mod.rs: .route(\"/auth/logout\", post(logout))",
            "auth/mod.rs: .route(\"/auth/redeem\", post(redeem))",
            "pages/claim_write.rs: .post(",
            "pages/rulings.rs: .route(\"/rulings/item/{id}/rule\", get(rule_form).post(rule_submit))",
        ]
    );
}
