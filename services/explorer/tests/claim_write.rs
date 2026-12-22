//! The three claim actions (backlog d1b2a385, operator answer 2026-12-22):
//! a signed-in person challenges, labels or supersedes a claim with their own
//! step-up token, after a confirmation page; every other write stays refused.
//!
//! Against a wiremock upstream. Whether the kernel really refuses a
//! non-member is proven on its side by `epigraph-api`
//! `tests/explorer_claim_writes_http.rs`, which sends the same request bodies
//! (`contract/claim_writes/v1/requests.json`) asserted here. All text is
//! synthetic.

mod common;

use axum::body::Body;
use axum::http::{header as h, Method, Request, StatusCode};
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{Duration, Utc};
use common::{spawn_with, TestApp, TestResponse, PUBLIC_BASE};
use epigraph_explorer::auth::{SessionId, WriteGrant};
use epigraph_explorer::config::{
    ENV_CLAIM_WRITES, ENV_CLIENT_ID, ENV_DEV_BEARER, ENV_OAUTH_BASE_URL,
};
use serde_json::{json, Value};
use wiremock::matchers::{method, path};
use wiremock::{Mock, ResponseTemplate};

const ORIGIN: &str = "https://explorer.example.com";
const CLAIM: &str = "1c1c1c1c-0000-4c4b-9a52-3f0d1e2c7a10";
const OTHER_CLAIM: &str = "2c2c2c2c-0000-4c4b-9a52-3f0d1e2c7a10";
const NEW_CLAIM: &str = "3c3c3c3c-0000-4c4b-9a52-3f0d1e2c7a10";
const ME: &str = "4d4d4d4d-0000-4c4b-9a52-3f0d1e2c7a10";
const SOMEONE: &str = "5e5e5e5e-0000-4c4b-9a52-3f0d1e2c7a10";
const READ: &str = "read-token";
const WRITE: &str = "write-token";
const HOSTILE: &str = "</textarea><script>alert(1)</script>\"'";
const ACTIONS: [&str; 3] = ["challenge", "labels", "supersede"];

fn page(action: &str) -> String {
    format!("/explorer/claim/{CLAIM}/{action}")
}
fn api(action: &str) -> String {
    format!("/api/v1/claims/{CLAIM}/{action}")
}

/// The request body the kernel's own test sends for `action`.
fn contract(action: &str) -> Value {
    let all: Value =
        serde_json::from_str(include_str!("../contract/claim_writes/v1/requests.json")).unwrap();
    let key = if action == "labels" { "label" } else { action };
    all[key].clone()
}

/// The form fields a browser sends for the contract's request.
fn fields(action: &str) -> Vec<(&'static str, String)> {
    let c = contract(action);
    let s = |k: &str| c[k].as_str().unwrap().replace('\n', "\r\n");
    match action {
        "challenge" => vec![
            ("challenge_type", s("challenge_type")),
            ("explanation", s("explanation")),
        ],
        "labels" => vec![
            ("remove", c["remove"][0].as_str().unwrap().into()),
            ("add", format!("{}\r\n", c["add"][0].as_str().unwrap())),
        ],
        _ => vec![
            ("content", s("content")),
            ("truth_value", c["truth_value"].to_string()),
            ("reason", s("reason")),
        ],
    }
}

fn claim_json(content: &str, labels: &[&str]) -> Value {
    json!({"id": CLAIM, "content": content, "truth_value": 0.5, "labels": labels})
}

fn history_json(is_current: bool) -> Value {
    json!({"claim_id": CLAIM, "total_versions": 1, "current_version": 1,
           "versions": [{"claim_id": CLAIM, "version": 1, "is_current": is_current}]})
}

async fn mount_history(app: &TestApp, template: ResponseTemplate, priority: u8) {
    Mock::given(method("GET"))
        .and(path(api("history")))
        .respond_with(template)
        .with_priority(priority)
        .mount(&app.upstream)
        .await;
}

/// From now on the claim reads as `template` instead.
async fn claim_becomes(app: &TestApp, template: ResponseTemplate) {
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/claims/{CLAIM}")))
        .respond_with(template)
        .with_priority(1)
        .mount(&app.upstream)
        .await;
}

async fn mount_claim(app: &TestApp, body: Value) {
    let current = ResponseTemplate::new(200).set_body_json(history_json(true));
    mount_history(app, current, 5).await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/claims/{CLAIM}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(&app.upstream)
        .await;
}

async fn app_with(claim: Value) -> TestApp {
    let env = [
        (ENV_CLIENT_ID, "epigraph_explorer_test"),
        (ENV_OAUTH_BASE_URL, "https://api.example.com"),
        (ENV_CLAIM_WRITES, "true"),
    ];
    let app = spawn_with(&env, Router::new()).await;
    mount_claim(&app, claim).await;
    Mock::given(method("POST"))
        .and(path("/oauth/revoke"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&app.upstream)
        .await;
    app
}

async fn app() -> TestApp {
    app_with(claim_json("The current statement.", &["before", "kept"])).await
}

/// Answer the write route of `action`.
async fn answer(app: &TestApp, action: &str, template: ResponseTemplate) {
    let verb = if action == "labels" { "PATCH" } else { "POST" };
    Mock::given(method(verb))
        .and(path(api(action)))
        .respond_with(template)
        .mount(&app.upstream)
        .await;
}

fn grant(app: &TestApp, sid: &SessionId, token: &str, ttl: Duration) {
    app.state
        .sessions
        .set_write_grant(sid, WriteGrant::new(token.into(), Utc::now() + ttl))
        .unwrap();
}

/// A session that has done the step-up.
fn writer(app: &TestApp) -> SessionId {
    let sid = app.sign_in(READ);
    grant(app, &sid, WRITE, Duration::hours(1));
    sid
}

/// A session that has done the step-up, whose read token names `agent`.
fn writer_as(app: &TestApp, agent: &str) -> SessionId {
    let claims = URL_SAFE_NO_PAD.encode(json!({"agent_id": agent}).to_string());
    let sid = app.sign_in(&format!("e30.{claims}.c2ln"));
    grant(app, &sid, WRITE, Duration::hours(1));
    sid
}

fn csrf(app: &TestApp, sid: &SessionId) -> String {
    let s = app.state.sessions.get(sid).unwrap();
    s.write.unwrap().csrf_token().to_string()
}

fn encode<S: AsRef<str>>(pairs: &[(&str, S)]) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        s.append_pair(k, v.as_ref());
    }
    s.finish()
}

async fn post(
    app: &TestApp,
    uri: &str,
    sid: Option<&SessionId>,
    origin: Option<&str>,
    body: String,
) -> TestResponse {
    let mut req = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(h::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(sid) = sid {
        req = req.header(h::COOKIE, TestApp::cookie(sid));
    }
    if let Some(o) = origin {
        req = req.header(h::ORIGIN, o);
    }
    app.send(req.body(Body::from(body)).unwrap()).await
}

/// POST `pairs` from our own page with this session's CSRF token.
async fn submit<S: AsRef<str>>(
    app: &TestApp,
    sid: &SessionId,
    action: &str,
    pairs: &[(&str, S)],
) -> TestResponse {
    let token = csrf(app, sid);
    let mut all = vec![("csrf_token", token.as_str())];
    all.extend(pairs.iter().map(|(k, v)| (*k, v.as_ref())));
    post(app, &page(action), Some(sid), Some(ORIGIN), encode(&all)).await
}

/// The hidden `pending` token of a confirmation page.
fn pending(res: &TestResponse) -> String {
    let needle = "name=\"pending\" value=\"";
    let start = res.body.find(needle).expect("pending field") + needle.len();
    res.body[start..start + res.body[start..].find('"').unwrap()].to_string()
}

/// Preview the contract's request and return the confirmation token.
async fn preview(app: &TestApp, sid: &SessionId, action: &str) -> String {
    let res = submit(app, sid, action, &fields(action)).await;
    assert_eq!(res.status, StatusCode::OK, "{action}: {}", res.body);
    pending(&res)
}

async fn confirm(app: &TestApp, sid: &SessionId, action: &str, token: &str) -> TestResponse {
    submit(app, sid, action, &[("step", "confirm"), ("pending", token)]).await
}

async fn preview_and_confirm(app: &TestApp, sid: &SessionId, action: &str) -> TestResponse {
    let token = preview(app, sid, action).await;
    confirm(app, sid, action, &token).await
}

/// Every upstream request that is not a GET or OAuth plumbing.
async fn writes(app: &TestApp) -> Vec<wiremock::Request> {
    app.upstream
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.method.as_str() != "GET" && !r.url.path().starts_with("/oauth/"))
        .collect()
}

fn bearer(r: &wiremock::Request) -> &str {
    r.headers["authorization"].to_str().unwrap()
}

fn assert_guarded(res: &TestResponse) {
    let csp = res.header("content-security-policy").unwrap();
    assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
    assert_eq!(res.header("cache-control"), Some("no-store"));
}

// ---- a member ----------------------------------------------------------------------------

/// Form, confirmation, one write: the exact route and body, with the person's
/// write token there and their read token everywhere else.
#[tokio::test]
async fn a_member_challenges_labels_and_supersedes_after_confirming() {
    for (action, verb, answered, heading) in [
        (
            "challenge",
            "POST",
            json!({"id": NEW_CLAIM}),
            "Challenge filed",
        ),
        (
            "labels",
            "PATCH",
            json!({"id": CLAIM, "labels": ["kept", "reviewed"]}),
            "Labels changed",
        ),
        (
            "supersede",
            "POST",
            json!({"new_claim_id": NEW_CLAIM, "superseded_claim_id": CLAIM}),
            "Claim superseded",
        ),
    ] {
        let app = app().await;
        let status = if action == "labels" { 200 } else { 201 };
        answer(
            &app,
            action,
            ResponseTemplate::new(status).set_body_json(answered),
        )
        .await;
        let sid = writer(&app);

        let form = app.get_as(&page(action), &sid).await;
        assert_eq!(form.status, StatusCode::OK, "{action}: {}", form.body);
        assert!(form.body.contains(&format!("action=\"{}\"", page(action))));
        assert!(form.body.contains(&csrf(&app, &sid)));
        assert_guarded(&form);

        let review = submit(&app, &sid, action, &fields(action)).await;
        assert_eq!(review.status, StatusCode::OK, "{action}: {}", review.body);
        assert!(review.body.contains("What will be sent"));
        assert_guarded(&review);
        assert!(
            writes(&app).await.is_empty(),
            "{action}: nothing is written before the confirmation"
        );

        let done = confirm(&app, &sid, action, &pending(&review)).await;
        assert_eq!(done.status, StatusCode::OK, "{action}: {}", done.body);
        assert!(done.body.contains(heading), "{action}: {}", done.body);
        assert_guarded(&done);
        assert_eq!(
            done.body
                .contains(&format!("/explorer/claim/{NEW_CLAIM}\"")),
            action == "supersede",
            "only a supersession links a new claim"
        );

        let sent = writes(&app).await;
        assert_eq!(sent.len(), 1, "{action}");
        assert_eq!(sent[0].method.as_str(), verb);
        assert_eq!(sent[0].url.path(), api(action));
        assert_eq!(bearer(&sent[0]), format!("Bearer {WRITE}"));
        assert_eq!(
            serde_json::from_slice::<Value>(&sent[0].body).unwrap(),
            contract(action),
            "{action}"
        );
        for r in app.data_requests().await {
            if r.method.as_str() == "GET" {
                assert_eq!(bearer(&r), format!("Bearer {READ}"), "{}", r.url);
            }
        }
    }
}

/// The confirmation is single-use, and belongs to the session, claim and
/// action it was shown for.
#[tokio::test]
async fn a_confirmation_is_used_once_and_only_where_it_was_shown() {
    let app = app().await;
    answer(&app, "supersede", ResponseTemplate::new(201)).await;
    let sid = writer(&app);
    let token = preview(&app, &sid, "supersede").await;

    let other = writer(&app);
    let res = confirm(&app, &other, "supersede", &token).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "another session");
    let res = confirm(&app, &sid, "challenge", &token).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "another action");
    let elsewhere = format!("/explorer/claim/{OTHER_CLAIM}/supersede");
    let body = encode(&[
        ("csrf_token", csrf(&app, &sid).as_str()),
        ("step", "confirm"),
        ("pending", &token),
    ]);
    let res = post(&app, &elsewhere, Some(&sid), Some(ORIGIN), body).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "another claim");
    for bad in ["", "never-issued"] {
        let res = confirm(&app, &sid, "supersede", bad).await;
        assert_eq!(res.status, StatusCode::CONFLICT, "{bad:?}");
    }
    assert!(writes(&app).await.is_empty());

    let res = confirm(&app, &sid, "supersede", &token).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    let res = confirm(&app, &sid, "supersede", &token).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "a double click");
    assert!(res.body.contains("already used"), "{}", res.body);
    assert_eq!(writes(&app).await.len(), 1);
}

/// What is sent is what was shown: fields added to the confirming request
/// change nothing.
#[tokio::test]
async fn a_confirming_request_cannot_change_what_was_shown() {
    let app = app().await;
    answer(&app, "challenge", ResponseTemplate::new(201)).await;
    let sid = writer(&app);
    let token = preview(&app, &sid, "challenge").await;
    let res = submit(
        &app,
        &sid,
        "challenge",
        &[
            ("step", "confirm"),
            ("pending", &token),
            ("explanation", "something else"),
            ("challenger_id", OTHER_CLAIM),
        ],
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    let sent = writes(&app).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&sent[0].body).unwrap(),
        contract("challenge")
    );
}

/// Edit returns to the form with the text, and withdraws the confirmation.
#[tokio::test]
async fn edit_goes_back_to_the_form_with_the_text() {
    let app = app().await;
    let sid = writer(&app);
    let token = preview(&app, &sid, "supersede").await;
    let res = submit(
        &app,
        &sid,
        "supersede",
        &[("step", "edit"), ("pending", &token)],
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert!(res.body.contains("The corrected statement.</textarea>"));
    assert!(res.body.contains("value=\"0.25\""));
    let res = confirm(&app, &sid, "supersede", &token).await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert!(writes(&app).await.is_empty());
}

/// A form that cannot be sent comes back with the reason and the text.
#[tokio::test]
async fn a_form_with_a_mistake_comes_back_with_its_text() {
    let app = app().await;
    let sid = writer(&app);
    let long = "x".repeat(32_769);
    type Case<'a> = (&'a str, Vec<(&'a str, &'a str)>, &'a str);
    let cases: Vec<Case> = vec![
        (
            "challenge",
            vec![("explanation", "typed text")],
            "Choose what is wrong",
        ),
        (
            "challenge",
            vec![("challenge_type", "made_up"), ("explanation", "typed text")],
            "Choose what is wrong",
        ),
        (
            "challenge",
            vec![("challenge_type", "factual_error"), ("explanation", &long)],
            "the limit is 32768",
        ),
        ("labels", vec![("add", "kept")], "Nothing to change"),
        (
            "labels",
            vec![("remove", "never-there")],
            "no longer on this claim",
        ),
        (
            "supersede",
            vec![
                ("content", "typed text"),
                ("truth_value", "2"),
                ("reason", "r"),
            ],
            "from 0 to 1",
        ),
    ];
    for (action, pairs, why) in cases {
        let res = submit(&app, &sid, action, &pairs).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{action} {why}");
        assert!(res.body.contains(why), "{action} {why}: {}", res.body);
        assert!(!res.body.contains("name=\"pending\""));
        if pairs.iter().any(|(_, v)| *v == "typed text") {
            assert!(res.body.contains("typed text</textarea>"), "{}", res.body);
        }
    }
    let twice = [("explanation", "a"), ("explanation", "b")];
    let res = submit(&app, &sid, "challenge", &twice).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "a repeated field");
    let res = submit(&app, &sid, "challenge", &[("step", "force")]).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "an unknown step");
    assert!(writes(&app).await.is_empty());
}

/// The longest texts the API takes fit through the form, percent-encoded.
#[tokio::test]
async fn the_longest_accepted_texts_reach_the_confirmation() {
    let app = app().await;
    let sid = writer(&app);
    let content = "\u{e9}".repeat(32_768);
    let reason = "\u{e9}".repeat(16_384);
    let pairs = [
        ("content", content.as_str()),
        ("truth_value", "1"),
        ("reason", &reason),
    ];
    let res = submit(&app, &sid, "supersede", &pairs).await;
    assert_eq!(res.status, StatusCode::OK);
    let pairs = [
        ("challenge_type", "factual_error"),
        ("explanation", reason.as_str()),
    ];
    let res = submit(&app, &sid, "challenge", &pairs).await;
    assert_eq!(res.status, StatusCode::OK);
}

#[tokio::test]
async fn an_encrypted_claim_is_not_superseded() {
    let mut claim = claim_json("[encrypted]", &[]);
    claim["encrypted_content"] = json!("b3BhcXVl");
    let app = app_with(claim).await;
    let sid = writer(&app);
    let res = app.get_as(&page("supersede"), &sid).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    let res = submit(&app, &sid, "supersede", &fields("supersede")).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert!(res.body.contains("encrypted"));
    assert!(writes(&app).await.is_empty());
}

// ---- the claim changed between the preview and the confirmation ----------------------------

/// Confirm a previewed `action`: refused, nothing sent, the text kept, and
/// the confirmation used up even once the claim could be written again.
async fn assert_confirmation_refused(
    app: &TestApp,
    sid: &SessionId,
    action: &str,
    token: &str,
    status: StatusCode,
    why: &str,
) {
    let res = confirm(app, sid, action, token).await;
    assert_eq!(res.status, status, "{action}: {}", res.body);
    assert!(res.body.contains("Nothing was sent"), "{action}");
    assert!(res.body.contains(why), "{action} {why}: {}", res.body);
    assert!(res.body.contains("What you entered"), "{action}");
    assert_guarded(&res);
    let res = confirm(app, sid, action, token).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{action}: used up");
    assert!(res.body.contains("already used"), "{}", res.body);
    assert!(writes(app).await.is_empty(), "{action}: nothing is written");
}

#[tokio::test]
async fn no_action_is_confirmed_on_a_claim_encrypted_after_the_preview() {
    for (action, status, why) in [
        ("challenge", StatusCode::CONFLICT, "has been encrypted"),
        ("labels", StatusCode::CONFLICT, "has been encrypted"),
        ("supersede", StatusCode::BAD_REQUEST, "is encrypted"),
    ] {
        let app = app().await;
        answer(&app, action, ResponseTemplate::new(201)).await;
        let sid = writer(&app);
        let token = preview(&app, &sid, action).await;
        // The text reads the same, so only the encryption check can refuse.
        let mut claim = claim_json("The current statement.", &["before", "kept"]);
        claim["encrypted_content"] = json!("b3BhcXVl");
        claim_becomes(&app, ResponseTemplate::new(200).set_body_json(claim)).await;
        assert_confirmation_refused(&app, &sid, action, &token, status, why).await;
    }
}

/// An encrypted claim can still be challenged and labelled, unless its sealed
/// text changed meanwhile.
#[tokio::test]
async fn an_encrypted_claim_is_challenged_and_labelled_while_it_stays_the_same() {
    for action in ["challenge", "labels"] {
        let mut claim = claim_json("[encrypted]", &["before", "kept"]);
        claim["encrypted_content"] = json!("b3BhcXVl");
        let app = app_with(claim.clone()).await;
        answer(&app, action, ResponseTemplate::new(200)).await;
        let sid = writer(&app);
        let res = preview_and_confirm(&app, &sid, action).await;
        assert_eq!(res.status, StatusCode::OK, "{action}: {}", res.body);
        let token = preview(&app, &sid, action).await;
        claim["encrypted_content"] = json!("b3RoZXI=");
        claim_becomes(&app, ResponseTemplate::new(200).set_body_json(claim)).await;
        let res = confirm(&app, &sid, action, &token).await;
        assert_eq!(res.status, StatusCode::CONFLICT, "{action}");
        assert_eq!(writes(&app).await.len(), 1, "{action}");
    }
}

#[tokio::test]
async fn no_action_is_confirmed_on_a_claim_whose_text_changed_after_the_preview() {
    for action in ACTIONS {
        let app = app().await;
        answer(&app, action, ResponseTemplate::new(201)).await;
        let sid = writer(&app);
        let token = preview(&app, &sid, action).await;
        let claim = claim_json("Another statement.", &["before", "kept"]);
        claim_becomes(&app, ResponseTemplate::new(200).set_body_json(claim)).await;
        let (status, why) = (StatusCode::CONFLICT, "text has changed");
        assert_confirmation_refused(&app, &sid, action, &token, status, why).await;
    }
}

/// The truth value is part of what a supersession replaces. It moves with the
/// evidence, so it does not stop a challenge or a label.
#[tokio::test]
async fn a_changed_truth_value_stops_a_supersession_only() {
    for action in ACTIONS {
        let app = app().await;
        answer(&app, action, ResponseTemplate::new(201)).await;
        let sid = writer(&app);
        let token = preview(&app, &sid, action).await;
        let mut claim = claim_json("The current statement.", &["before", "kept"]);
        claim["truth_value"] = json!(0.9);
        claim_becomes(&app, ResponseTemplate::new(200).set_body_json(claim)).await;
        if action == "supersede" {
            let (status, why) = (StatusCode::CONFLICT, "truth value has changed");
            assert_confirmation_refused(&app, &sid, action, &token, status, why).await;
        } else {
            let res = confirm(&app, &sid, action, &token).await;
            assert_eq!(res.status, StatusCode::OK, "{action}: {}", res.body);
        }
    }
}

/// Signing out while the claim is being read again withdraws the write.
#[tokio::test]
async fn signing_out_during_the_confirmation_sends_nothing() {
    for (gone, status) in [
        ("session", StatusCode::SEE_OTHER),
        ("grant", StatusCode::FORBIDDEN),
        ("replaced", StatusCode::FORBIDDEN),
    ] {
        let app = app().await;
        answer(&app, "supersede", ResponseTemplate::new(201)).await;
        let sid = writer(&app);
        let token = preview(&app, &sid, "supersede").await;
        let (sessions, who) = (app.state.sessions.clone(), sid.clone());
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/claims/{CLAIM}")))
            .respond_with(move |_: &wiremock::Request| {
                match gone {
                    "session" => drop(sessions.remove(&who)),
                    "grant" => drop(sessions.take_write_grant(&who)),
                    _ => {
                        let other =
                            WriteGrant::new("other".into(), Utc::now() + Duration::hours(1));
                        sessions.set_write_grant(&who, other).unwrap();
                    }
                }
                let claim = claim_json("The current statement.", &["before", "kept"]);
                ResponseTemplate::new(200).set_body_json(claim)
            })
            .with_priority(1)
            .mount(&app.upstream)
            .await;
        let res = confirm(&app, &sid, "supersede", &token).await;
        assert_eq!(res.status, status, "{gone}: {}", res.body);
        assert!(writes(&app).await.is_empty(), "{gone}");
    }
}

/// Retired, no longer readable, or not checkable: no action is sent.
#[tokio::test]
async fn no_action_is_confirmed_on_a_claim_retired_or_hidden_after_the_preview() {
    for action in ACTIONS {
        for (name, status, why) in [
            ("retired", StatusCode::BAD_REQUEST, "retired or replaced"),
            ("hidden", StatusCode::NOT_FOUND, "could not find that claim"),
            ("unreachable", StatusCode::BAD_GATEWAY, "Nothing was sent."),
        ] {
            let app = app().await;
            answer(&app, action, ResponseTemplate::new(201)).await;
            let sid = writer(&app);
            let token = preview(&app, &sid, action).await;
            match name {
                "retired" => {
                    let t = ResponseTemplate::new(200).set_body_json(history_json(false));
                    mount_history(&app, t, 1).await;
                }
                "hidden" => claim_becomes(&app, ResponseTemplate::new(404)).await,
                _ => claim_becomes(&app, ResponseTemplate::new(503)).await,
            }
            assert_confirmation_refused(&app, &sid, action, &token, status, why).await;
        }
    }
}

/// A retired claim has no form either, and a current successor in its history
/// does not make it current.
#[tokio::test]
async fn a_retired_claim_takes_no_action() {
    let replaced = json!({"claim_id": CLAIM, "total_versions": 2, "current_version": 2,
        "versions": [{"claim_id": CLAIM, "version": 1, "is_current": false},
                     {"claim_id": NEW_CLAIM, "version": 2, "is_current": true}]});
    for history in [history_json(false), replaced] {
        let app = app().await;
        let sid = writer(&app);
        let mut tokens = Vec::new();
        for action in ACTIONS {
            answer(&app, action, ResponseTemplate::new(201)).await;
            tokens.push(preview(&app, &sid, action).await);
        }
        let t = ResponseTemplate::new(200).set_body_json(history);
        mount_history(&app, t, 1).await;
        for (action, token) in ACTIONS.into_iter().zip(tokens) {
            for res in [
                app.get_as(&page(action), &sid).await,
                submit(&app, &sid, action, &fields(action)).await,
                confirm(&app, &sid, action, &token).await,
            ] {
                assert_eq!(res.status, StatusCode::BAD_REQUEST, "{action}");
                assert!(res.body.contains("retired or replaced"), "{}", res.body);
            }
        }
        assert!(writes(&app).await.is_empty());
    }
}

// ---- what the confirmation page says --------------------------------------------------------

/// The `(label, value)` rows of a page, unescaped by nothing: the values used
/// here hold no markup.
fn rows(res: &TestResponse) -> Vec<(String, String)> {
    let between = |s: &str, tag: &str| {
        let (_, rest) = s.split_once(&format!("<{tag}>")).unwrap();
        rest.split_once(&format!("</{tag}>")).unwrap().0.to_string()
    };
    let (_, list) = res.body.split_once("<dl class=\"write-sent\">").unwrap();
    let list = list.split_once("</dl>").unwrap().0;
    list.split("<dt>")
        .skip(1)
        .map(|r| (between(&format!("<dt>{r}"), "dt"), between(r, "dd")))
        .collect()
}

/// Every value that is sent is on the page in full, under its name.
#[tokio::test]
async fn the_confirmation_shows_every_value_in_full() {
    let long = |word: &str| format!("{word} {}end of {word}", "0123456789 ".repeat(120));
    let (explanation, content, reason) = (long("explanation"), long("content"), long("reason"));
    let labels: Vec<String> = (0..12)
        .map(|i| format!("l{i:02}{}", "x".repeat(190)))
        .collect();
    let (gone, new) = labels.split_at(6);
    let on: Vec<&str> = gone.iter().map(String::as_str).collect();
    let app = app_with(claim_json("The current statement.", &on)).await;
    let sid = writer(&app);

    let types = [
        ("insufficient_evidence", "Insufficient evidence"),
        ("outdated_evidence", "Outdated evidence"),
        ("flawed_methodology", "Flawed methodology"),
        ("contradicting_evidence", "Contradicting evidence"),
        ("factual_error", "Factual error"),
    ];
    for (value, label) in types {
        let pairs = [("challenge_type", value), ("explanation", &explanation)];
        let res = submit(&app, &sid, "challenge", &pairs).await;
        let want = [("Challenge", label), ("Explanation", &explanation)];
        assert_eq!(rows(&res), want.map(|(k, v)| (k.into(), v.into())));
    }

    let added = new.join("\r\n");
    let mut pairs = vec![("add", added.as_str())];
    pairs.extend(on.iter().map(|l| ("remove", *l)));
    let res = submit(&app, &sid, "labels", &pairs).await;
    let want: Vec<(String, String)> = (new.iter().map(|l| ("Add label".into(), l.clone())))
        .chain(gone.iter().map(|l| ("Remove label".into(), l.clone())))
        .collect();
    assert_eq!(rows(&res), want);

    let pairs = [
        ("content", content.as_str()),
        ("truth_value", "0.125"),
        ("reason", &reason),
    ];
    let res = submit(&app, &sid, "supersede", &pairs).await;
    let want = [
        ("New text", content.as_str()),
        ("Truth value", "0.125"),
        ("Reason", &reason),
    ];
    assert_eq!(rows(&res), want.map(|(k, v)| (k.into(), v.into())));
}

/// Who will see the write, who will own it, and as whom it is made.
#[tokio::test]
async fn the_confirmation_says_who_sees_owns_and_makes_the_write() {
    let app = app().await;
    let nameless = writer(&app);
    let sid = writer_as(&app, ME);
    for (action, reach) in [
        ("challenge", "On a public claim, anyone can read this challenge. If you cannot write for the claim&#39;s team, your own group will own it."),
        ("labels", "Anyone who can read the claim can see its labels."),
        ("supersede", "The new claim has the same visibility and team as the current claim."),
    ] {
        let res = submit(&app, &sid, action, &fields(action)).await;
        assert!(res.body.contains(reach), "{action}: {}", res.body);
        // The account could not be read: its id still names it.
        assert!(res.body.contains("Signed in as account"), "{}", res.body);
        assert!(res.body.contains(ME));
        let res = submit(&app, &nameless, action, &fields(action)).await;
        assert!(res.body.contains("could not tell which account"));
    }
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/agents/{ME}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": ME, "display_name": format!("Example Person {HOSTILE}"),
            "public_key": "ab".repeat(32), "created_at": "2026-01-01T00:00:00Z"
        })))
        .mount(&app.upstream)
        .await;
    for action in ACTIONS {
        let res = submit(&app, &sid, action, &fields(action)).await;
        assert!(res.body.contains("<bdi>Example Person "), "{}", res.body);
        assert!(res.body.contains(ME));
        assert!(!res.body.contains("<script>alert"));
    }
}

/// An open challenge of one's own with the same type and text is pointed out;
/// what to do about it is up to the person.
#[tokio::test]
async fn a_repeated_challenge_is_pointed_out_before_it_is_sent() {
    let same = contract("challenge");
    let on_file = |who: &str, state: &str, text: &str| {
        json!({"challenges": [{"id": NEW_CLAIM, "claim_id": CLAIM, "challenger_id": who,
            "challenge_type": same["challenge_type"], "explanation": text, "state": state}],
            "total": 1})
    };
    let text = same["explanation"].as_str().unwrap();
    for (list, warned) in [
        (on_file(ME, "pending", text), true),
        (on_file(ME, "under_review", text), true),
        (on_file(ME, "withdrawn", text), false),
        (on_file(ME, "pending", "Something else."), false),
        (on_file(SOMEONE, "pending", text), false),
    ] {
        let app = app().await;
        answer(&app, "challenge", ResponseTemplate::new(201)).await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/claims/{CLAIM}/challenges")))
            .respond_with(ResponseTemplate::new(200).set_body_json(list.clone()))
            .mount(&app.upstream)
            .await;
        let sid = writer_as(&app, ME);
        let res = submit(&app, &sid, "challenge", &fields("challenge")).await;
        assert_eq!(res.status, StatusCode::OK);
        let said = res.body.contains("already have an open challenge");
        assert_eq!(said, warned, "{list}");
        let res = confirm(&app, &sid, "challenge", &pending(&res)).await;
        assert_eq!(res.status, StatusCode::OK);
    }
}

/// A long claim is quoted in part, and the page says so.
#[tokio::test]
async fn a_shortened_quote_says_it_is_shortened() {
    for (length, shortened) in [(4_000, false), (4_001, true)] {
        let app = app_with(claim_json(&"q".repeat(length), &["before", "kept"])).await;
        let sid = writer(&app);
        let form = app.get_as(&page("challenge"), &sid).await;
        let review = submit(&app, &sid, "challenge", &fields("challenge")).await;
        for res in [form, review] {
            assert_eq!(res.status, StatusCode::OK);
            assert_eq!(res.body.contains("only the first 4000"), shortened);
        }
    }
}

// ---- characters that do not show --------------------------------------------------------------

/// Control characters are refused, by name and line, in every typed field.
#[tokio::test]
async fn control_characters_are_refused() {
    let app = app().await;
    let sid = writer(&app);
    for (c, code) in [
        ('\0', "U+0000"),
        ('\r', "U+000D"),
        ('\u{1b}', "U+001B"),
        ('\u{7f}', "U+007F"),
        ('\u{85}', "U+0085"),
    ] {
        let bad = format!("first\r\nsec{c}ond");
        let cases = [
            (
                "challenge",
                vec![("challenge_type", "factual_error"), ("explanation", &bad)],
            ),
            ("labels", vec![("add", bad.as_str())]),
            (
                "supersede",
                vec![("content", &bad), ("truth_value", "0.1"), ("reason", "r")],
            ),
            (
                "supersede",
                vec![("content", "new"), ("truth_value", "0.1"), ("reason", &bad)],
            ),
        ];
        for (action, pairs) in cases {
            let res = submit(&app, &sid, action, &pairs).await;
            assert_eq!(res.status, StatusCode::BAD_REQUEST, "{action} {code}");
            assert!(res.body.contains("Line 2 of the"), "{}", res.body);
            assert!(res.body.contains(code), "{action} {code}: {}", res.body);
            assert!(!res.body.contains("name=\"pending\""));
        }
    }
    // Line breaks as a browser sends them, and tabs, are ordinary text.
    let pairs = [
        ("challenge_type", "factual_error"),
        ("explanation", "a\r\n\tb"),
    ];
    let res = submit(&app, &sid, "challenge", &pairs).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
}

/// Characters that do not show are listed next to the text that holds them,
/// and sent as they are: some are ordinary writing.
#[tokio::test]
async fn hidden_characters_are_listed_and_not_refused() {
    let app = app_with(claim_json("quoted\u{2066}text", &["on\u{200b}it"])).await;
    answer(&app, "challenge", ResponseTemplate::new(201)).await;
    let sid = writer(&app);
    let text = "a\u{202e}b\u{200b}c\u{200b}d\u{e0041}e\u{feff} \u{1f469}\u{200d}\u{1f52c}";
    let pairs = [("challenge_type", "factual_error"), ("explanation", text)];
    let res = submit(&app, &sid, "challenge", &pairs).await;
    assert_eq!(res.status, StatusCode::OK);
    let listed = "U+200B (2 times), U+200D, U+202E, U+FEFF, U+E0041<";
    assert!(res.body.contains(listed), "{}", res.body);
    assert!(res.body.contains(">U+2066<"), "the quoted claim's own");
    let res = confirm(&app, &sid, "challenge", &pending(&res)).await;
    assert_eq!(res.status, StatusCode::OK);
    let sent: Value = serde_json::from_slice(&writes(&app).await[0].body).unwrap();
    assert_eq!(sent["explanation"], text, "sent unchanged");

    let pairs = [("add", "re\u{2060}viewed"), ("remove", "on\u{200b}it")];
    let res = submit(&app, &sid, "labels", &pairs).await;
    assert!(res.body.contains(">U+2060<") && res.body.contains(">U+200B<"));
    let pairs = [
        ("content", "n\u{61c}"),
        ("truth_value", "0.1"),
        ("reason", "r\u{2028}"),
    ];
    let res = submit(&app, &sid, "supersede", &pairs).await;
    assert!(res.body.contains(">U+061C<") && res.body.contains(">U+2028<"));
    let res = submit(&app, &sid, "supersede", &fields("supersede")).await;
    assert_eq!(res.body.matches("do not show").count(), 1, "the quote only");
}

// ---- previews waiting for a confirmation -------------------------------------------------------

/// One person's previews, from any number of sessions, push out their own
/// oldest and nobody else's.
#[tokio::test]
async fn a_person_cannot_push_out_anyone_elses_confirmation() {
    let app = app().await;
    answer(&app, "challenge", ResponseTemplate::new(201)).await;
    let theirs = writer_as(&app, SOMEONE);
    let kept = preview(&app, &theirs, "challenge").await;
    let unnamed = writer(&app);
    let also_kept = preview(&app, &unnamed, "challenge").await;

    let (one, two) = (writer_as(&app, ME), writer_as(&app, ME));
    let first = preview(&app, &one, "challenge").await;
    let second = preview(&app, &one, "challenge").await;
    for _ in 0..4 {
        preview(&app, &two, "challenge").await;
    }
    let res = confirm(&app, &one, "challenge", &first).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "their own oldest");
    assert!(res.body.contains("several newer ones"), "{}", res.body);
    let res = confirm(&app, &one, "challenge", &second).await;
    assert_eq!(res.status, StatusCode::OK, "within the cap");

    // A session whose token names nobody has a cap of its own.
    let another = writer(&app);
    for _ in 0..6 {
        preview(&app, &another, "challenge").await;
    }
    for (sid, token) in [(theirs, kept), (unnamed, also_kept)] {
        let res = confirm(&app, &sid, "challenge", &token).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    }
}

/// The claim cannot be read at the preview or the edit: the typed text is on
/// the answer.
#[tokio::test]
async fn typed_text_is_kept_when_the_claim_cannot_be_read() {
    for action in ACTIONS {
        let app = app().await;
        let sid = writer(&app);
        let token = preview(&app, &sid, action).await;
        claim_becomes(&app, ResponseTemplate::new(503)).await;
        let edit = [("step", "edit"), ("pending", &token)];
        for res in [
            submit(&app, &sid, action, &fields(action)).await,
            submit(&app, &sid, action, &edit).await,
        ] {
            assert_eq!(res.status, StatusCode::BAD_GATEWAY, "{action}");
            assert!(res.body.contains("Nothing was sent."), "{}", res.body);
            assert_guarded(&res);
            let c = contract(action);
            for (key, value) in c.as_object().unwrap() {
                let text = match value {
                    Value::Array(a) => a[0].as_str().unwrap().to_string(),
                    Value::String(s) if key != "challenge_type" => s.clone(),
                    Value::String(_) => continue,
                    other => other.to_string(),
                };
                let text = text.replace('\'', "&#39;");
                assert!(res.body.contains(&text), "{action} {key}: {}", res.body);
            }
        }
    }
}

// ---- the off switch ------------------------------------------------------------------------------

/// Off, which is the default: no link, and no page for anyone, with nothing
/// read or sent. The tests above run with it on.
#[tokio::test]
async fn turned_off_there_is_no_link_and_no_page() {
    for env in [&[][..], &[(ENV_CLAIM_WRITES, "false")][..]] {
        let app = spawn_with(env, Router::new()).await;
        let sid = writer(&app);
        for action in ACTIONS {
            let body = encode(&[("csrf_token", csrf(&app, &sid))]);
            for res in [
                app.get(&page(action)).await,
                app.get_as(&page(action), &sid).await,
                post(&app, &page(action), Some(&sid), Some(ORIGIN), body).await,
                submit(&app, &sid, action, &fields(action)).await,
            ] {
                assert_eq!(res.status, StatusCode::FORBIDDEN, "{action}");
                assert!(res.body.contains("turned off"), "{}", res.body);
            }
        }
        assert!(app.data_requests().await.is_empty());

        mount_claim(&app, claim_json("The current statement.", &[])).await;
        let res = app.get_as(&format!("/explorer/claim/{CLAIM}"), &sid).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.body);
        for action in ACTIONS {
            assert!(!res.body.contains(&page(action)), "{action}");
        }
    }
}

// ---- a non-member --------------------------------------------------------------------------

/// The Explorer does not decide ownership: the request goes out as the
/// person, and the kernel's refusal is what they see.
#[tokio::test]
async fn a_non_member_sees_the_kernels_refusal() {
    for action in ["labels", "supersede"] {
        let app = app().await;
        answer(
            &app,
            action,
            ResponseTemplate::new(403).set_body_json(json!({
                "error": "not_owner", "message": format!("not a writer {HOSTILE}"),
                "claim_id": CLAIM, "rule": "not_claim_writer", "retryable": false
            })),
        )
        .await;
        let sid = writer(&app);
        let res = preview_and_confirm(&app, &sid, action).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{action}");
        assert!(res.body.contains("Not changed"));
        assert!(res.body.contains("not_owner"));
        assert!(res.body.contains("Only people who can write for the group"));
        assert!(res
            .body
            .contains(&format!("href=\"{}\"", page("challenge"))));
        assert!(!res.body.contains("<script>alert"), "{}", res.body);
        assert_guarded(&res);
        assert_eq!(writes(&app).await.len(), 1);
        assert!(
            app.state
                .sessions
                .get(&sid)
                .unwrap()
                .live_write_grant()
                .is_some(),
            "a refusal does not end the grant"
        );
    }
}

/// A claim this person cannot read has no form and no preview.
#[tokio::test]
async fn a_claim_the_person_cannot_read_is_a_404() {
    let app = spawn_with(&[(ENV_CLAIM_WRITES, "true")], Router::new()).await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/claims/{CLAIM}")))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({"error": "NotFound"})))
        .mount(&app.upstream)
        .await;
    let sid = writer(&app);
    for action in ACTIONS {
        let res = app.get_as(&page(action), &sid).await;
        assert_eq!(res.status, StatusCode::NOT_FOUND, "{action}");
        let res = submit(&app, &sid, action, &fields(action)).await;
        assert_eq!(res.status, StatusCode::NOT_FOUND, "{action}");
    }
    assert!(writes(&app).await.is_empty());
}

// ---- a guest -------------------------------------------------------------------------------

/// Signed out: the login page, and no upstream call at all.
#[tokio::test]
async fn a_guest_is_sent_to_sign_in() {
    let app = app().await;
    for action in ACTIONS {
        let res = app.get(&page(action)).await;
        assert_eq!(res.status, StatusCode::SEE_OTHER, "{action}");
        assert!(res.location().unwrap().starts_with("/explorer/auth/login?"));
        let mut pairs = fields(action);
        pairs.push(("csrf_token", "x".repeat(43)));
        let res = post(&app, &page(action), None, Some(ORIGIN), encode(&pairs)).await;
        assert_eq!(res.status, StatusCode::SEE_OTHER, "{action}");
        assert!(res.location().unwrap().starts_with("/explorer/auth/login?"));
    }
    assert!(app.data_requests().await.is_empty());
}

/// The developer bearer is not a person's session: it can never write.
#[tokio::test]
async fn the_dev_bearer_cannot_write() {
    let app = spawn_with(
        &[
            (ENV_DEV_BEARER, "dev-token"),
            (ENV_CLAIM_WRITES, "true"),
            (
                epigraph_explorer::config::ENV_PUBLIC_BASE_URL,
                "http://127.0.0.1:8096/explorer",
            ),
        ],
        Router::new(),
    )
    .await;
    for action in ACTIONS {
        let res = app.get(&page(action)).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{action}");
        assert!(res.body.contains("session of your own"), "{}", res.body);
        let origin = Some("http://127.0.0.1:8096");
        let res = post(&app, &page(action), None, origin, encode(&fields(action))).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{action}");
    }
    assert!(app.data_requests().await.is_empty());

    mount_claim(&app, claim_json("The current statement.", &[])).await;
    let res = app.get(&format!("/explorer/claim/{CLAIM}")).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert!(
        !res.body.contains(&page("challenge")),
        "no link to a page that would refuse"
    );
}

// ---- the step-up ----------------------------------------------------------------------------

/// Without a live grant the form asks for one and comes back here; a POST
/// says so and sends nothing.
#[tokio::test]
async fn without_a_live_grant_the_person_is_asked_for_one() {
    let app = app().await;
    let sid = app.sign_in(READ);
    for action in ACTIONS {
        let res = app.get_as(&page(action), &sid).await;
        assert_eq!(res.status, StatusCode::SEE_OTHER, "{action}");
        let to = url::Url::parse(&format!("{ORIGIN}{}", res.location().unwrap())).unwrap();
        assert_eq!(to.path(), "/explorer/auth/step-up");
        let back: Vec<_> = to.query_pairs().into_owned().collect();
        assert_eq!(back, vec![("return_to".to_string(), page(action))]);
    }

    let had = writer(&app);
    let token = preview(&app, &had, "labels").await;
    let old_csrf = csrf(&app, &had);
    grant(&app, &had, WRITE, Duration::seconds(-1));
    let body = encode(&[
        ("csrf_token", old_csrf.as_str()),
        ("step", "confirm"),
        ("pending", &token),
    ]);
    let res = post(&app, &page("labels"), Some(&had), Some(ORIGIN), body).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert!(res.body.contains("Permission needed"), "{}", res.body);
    assert!(writes(&app).await.is_empty());
}

/// Upstream rejects the write token: the grant goes, the read session stays,
/// and the write is not retried with anything else.
#[tokio::test]
async fn a_rejected_write_token_ends_the_grant_and_not_the_session() {
    let app = app().await;
    answer(&app, "supersede", ResponseTemplate::new(401)).await;
    let sid = writer(&app);
    let res = preview_and_confirm(&app, &sid, "supersede").await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert!(res.body.contains("Permission needed"));
    assert!(res.body.contains("The corrected statement."), "text kept");
    assert_eq!(writes(&app).await.len(), 1, "no retry");
    let session = app.state.sessions.get(&sid).unwrap();
    assert_eq!(session.access_token, READ);
    assert!(session.write.is_none());
}

/// No answer is not a refusal: the page says the change may have been made.
#[tokio::test]
async fn an_unanswered_write_is_reported_as_unknown_and_not_retried() {
    for template in [
        ResponseTemplate::new(503),
        ResponseTemplate::new(201).set_delay(std::time::Duration::from_secs(4)),
    ] {
        let app = app().await;
        answer(&app, "supersede", template).await;
        let sid = writer(&app);
        let res = preview_and_confirm(&app, &sid, "supersede").await;
        assert_eq!(res.status, StatusCode::BAD_GATEWAY);
        assert!(res.body.contains("Outcome unknown"), "{}", res.body);
        assert!(res.body.contains("Check the claim"));
        assert!(writes(&app).await.len() <= 1);
    }
}

// ---- CSRF ------------------------------------------------------------------------------------

/// With the right Origin and a live grant, only the grant's own token opens
/// the form's POST, at every step.
#[tokio::test]
async fn a_missing_or_foreign_csrf_token_is_refused() {
    let app = app().await;
    let sid = writer(&app);
    let theirs = csrf(&app, &writer(&app));
    let mine = csrf(&app, &sid);
    for action in ACTIONS {
        let token = preview(&app, &sid, action).await;
        for bad in [None, Some(""), Some(&mine[..42]), Some(theirs.as_str())] {
            for confirming in [false, true] {
                let mut pairs = fields(action);
                if confirming {
                    pairs = vec![("step", "confirm".into()), ("pending", token.clone())];
                }
                pairs.extend(bad.map(|b| ("csrf_token", b.to_string())));
                let res = post(
                    &app,
                    &page(action),
                    Some(&sid),
                    Some(ORIGIN),
                    encode(&pairs),
                )
                .await;
                assert_eq!(res.status, StatusCode::FORBIDDEN, "{action} {bad:?}");
                assert!(res.body.contains("did not come from this page"));
            }
        }
    }
    assert!(writes(&app).await.is_empty());
}

/// Another site's POST is refused even with a valid token.
#[tokio::test]
async fn another_origin_is_refused() {
    let app = app().await;
    let sid = writer(&app);
    for action in ACTIONS {
        let token = preview(&app, &sid, action).await;
        for origin in [None, Some("null"), Some("https://evil.example")] {
            let body = encode(&[
                ("csrf_token", csrf(&app, &sid).as_str()),
                ("step", "confirm"),
                ("pending", &token),
            ]);
            let res = post(&app, &page(action), Some(&sid), origin, body).await;
            assert_eq!(res.status, StatusCode::FORBIDDEN, "{action} {origin:?}");
        }
    }
    assert!(writes(&app).await.is_empty());
}

// ---- XSS -------------------------------------------------------------------------------------

/// Claim text, labels and everything the person typed are text on every page.
#[tokio::test]
async fn hostile_text_stays_text() {
    let app = app_with(claim_json(HOSTILE, &[HOSTILE])).await;
    let reply = json!({"error": HOSTILE, "message": HOSTILE});
    for action in ACTIONS {
        answer(
            &app,
            action,
            ResponseTemplate::new(400).set_body_json(reply.clone()),
        )
        .await;
    }
    let sid = writer(&app);
    let forms: [(&str, Vec<(&str, &str)>); 3] = [
        (
            "challenge",
            vec![
                ("challenge_type", "factual_error"),
                ("explanation", HOSTILE),
            ],
        ),
        ("labels", vec![("remove", HOSTILE), ("add", "<img src=x>")]),
        (
            "supersede",
            vec![
                ("content", HOSTILE),
                ("truth_value", "0.1"),
                ("reason", HOSTILE),
            ],
        ),
    ];
    for (action, pairs) in forms {
        let form = app.get_as(&page(action), &sid).await;
        let review = submit(&app, &sid, action, &pairs).await;
        let token = pending(&review);
        let refused = confirm(&app, &sid, action, &token).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST);
        let again = submit(&app, &sid, action, &pairs).await;
        let edit = [("step", "edit"), ("pending", &pending(&again))];
        let edit = submit(&app, &sid, action, &edit).await;
        let mistaken: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(k, v)| match *k {
                "challenge_type" | "truth_value" => (*k, HOSTILE),
                "add" => (*k, HOSTILE),
                _ => (*k, *v),
            })
            .collect();
        let mistaken = submit(&app, &sid, action, &mistaken).await;
        assert_eq!(mistaken.status, StatusCode::BAD_REQUEST, "{action}");
        for (name, res) in [
            ("form", form),
            ("review", review),
            ("refused", refused),
            ("edit", edit),
            ("mistaken", mistaken),
        ] {
            assert!(!res.body.contains("<script>alert"), "{action} {name}");
            assert!(!res.body.contains("<img src=x>"), "{action} {name}");
            assert!(
                res.body.contains("alert(1)"),
                "{action} {name}: the text is shown"
            );
            assert_guarded(&res);
        }
    }
}

// ---- everything else stays refused ---------------------------------------------------------

/// A route outside the list does not exist here, whoever asks, and a listed
/// one answers only GET and POST.
#[tokio::test]
async fn a_write_outside_the_list_is_refused() {
    let app = app().await;
    let sid = writer(&app);
    let body = || {
        encode(&[
            ("csrf_token", csrf(&app, &sid).as_str()),
            ("step", "confirm"),
        ])
    };
    for other in [
        "retract",
        "mark-duplicate",
        "evidence",
        "publicize",
        "share",
        "edges",
        "",
    ] {
        let uri = page(other);
        let uri = uri.trim_end_matches('/');
        let res = post(&app, uri, Some(&sid), Some(ORIGIN), body()).await;
        assert_eq!(res.status, StatusCode::NOT_FOUND, "POST {uri}");
    }
    for action in ACTIONS {
        for verb in [Method::PUT, Method::PATCH, Method::DELETE] {
            let req = Request::builder()
                .method(verb.clone())
                .uri(page(action))
                .header(h::COOKIE, TestApp::cookie(&sid))
                .header(h::ORIGIN, ORIGIN)
                .body(Body::from(body()))
                .unwrap();
            let res = app.send(req).await;
            assert!(!res.status.is_success(), "{verb} {action}: {}", res.status);
        }
    }
    assert!(app.data_requests().await.is_empty());
}

/// The claim page offers the three actions to a signed-in session only, as
/// plain links.
#[tokio::test]
async fn the_claim_page_links_the_actions_for_a_signed_in_session() {
    let app = app().await;
    let claim = format!("/explorer/claim/{CLAIM}");
    let sid = app.sign_in(READ);
    let signed_in = app.get_as(&claim, &sid).await;
    assert_eq!(signed_in.status, StatusCode::OK, "{}", signed_in.body);
    let guest = app.get(&claim).await;
    assert_eq!(guest.status, StatusCode::OK);
    for action in ACTIONS {
        let link = format!("href=\"{}\"", page(action));
        assert!(signed_in.body.contains(&link), "{action}");
        assert!(!guest.body.contains(&link), "{action}");
    }
    assert!(PUBLIC_BASE.starts_with(ORIGIN));
}
