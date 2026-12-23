//! The `dekg` commands that call the HTTP API, driven through the real binary
//! against a stub server: a refused request fails the command and shows the
//! server's answer, `agent create` sends the fields the API reads, and
//! `conflict list` prints any frame name.

use std::process::Command;

use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const BIN: &str = env!("CARGO_BIN_EXE_dekg");
const ID: &str = "11111111-1111-4111-8111-111111111111";
const ID_2: &str = "22222222-2222-4222-8222-222222222222";

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Run {
    fn show(&self) -> String {
        format!(
            "exit={:?}\n--- stdout\n{}\n--- stderr\n{}",
            self.code, self.stdout, self.stderr
        )
    }
}

fn dekg(api: &MockServer, args: &[&str]) -> Run {
    let out = Command::new(BIN)
        .env_clear()
        .env("EPIGRAPH_TOKEN", "stub-token")
        .env("EPIGRAPH_API_URL", api.uri())
        .args(args)
        .output()
        .expect("spawn dekg");
    Run {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn real_public_key() -> String {
    hex::encode(epigraph_crypto::AgentSigner::generate().public_key())
}

/// Every command whose answer is printed as JSON used to print an error body
/// the same way. Each now fails, names the status, shows the body on stderr
/// and never reports a creation.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_request_fails_the_command() {
    let api = MockServer::start().await;
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({"error": "stub says no"})))
        .mount(&api)
        .await;
    let key = real_public_key();

    let commands: Vec<Vec<&str>> = vec![
        vec!["frame", "list"],
        vec!["frame", "show", ID],
        vec!["frame", "create", "f", "--hypotheses", "a,b"],
        vec!["belief", "show", ID],
        vec!["belief", "scoped", ID],
        vec!["belief", "compare", ID],
        vec!["belief", "ignorance", ID],
        vec!["divergence", "report"],
        vec!["divergence", "show", ID],
        vec!["conflict", "list"],
        vec!["conflict", "show", ID],
        vec![
            "evidence",
            "submit",
            ID,
            "--frame",
            ID_2,
            "--mass",
            "{\"0\": 1.0}",
        ],
        vec!["evidence", "list", ID],
        vec!["agent", "list"],
        vec!["agent", "create", "a", "--public-key", &key],
        vec!["perspective", "list", "--agent-id", ID],
        vec!["perspective", "create", "p", "--agent-id", ID],
        vec!["community", "list"],
        vec!["community", "create", "c"],
        vec!["community", "beliefs", ID, "--claim-id", ID_2],
    ];
    for args in commands {
        let r = dekg(&api, &args);
        assert_eq!(r.code, Some(1), "{args:?}\n{}", r.show());
        assert!(
            r.stderr.contains("403") && r.stderr.contains("stub says no"),
            "{args:?}: the refusal is shown\n{}",
            r.show()
        );
        assert!(!r.stdout.contains("created"), "{args:?}\n{}", r.show());
    }
}

/// The API reads `display_name` and `public_key`; the key is the caller's.
#[tokio::test(flavor = "multi_thread")]
async fn agent_create_sends_the_display_name_and_the_given_key() {
    let api = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/agents"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id": ID})))
        .mount(&api)
        .await;
    let key = real_public_key();

    let r = dekg(&api, &["agent", "create", "Ada", "--public-key", &key]);
    assert_eq!(r.code, Some(0), "{}", r.show());
    assert!(r.stdout.contains("Agent created:"), "{}", r.show());
    let sent = api.received_requests().await.unwrap();
    assert_eq!(sent.len(), 1);
    let body: serde_json::Value = serde_json::from_slice(&sent[0].body).unwrap();
    assert_eq!(body, json!({"display_name": "Ada", "public_key": key}));
}

/// Without a key, or with a value that is not one an agent can hold, nothing
/// is sent.
#[tokio::test(flavor = "multi_thread")]
async fn agent_create_refuses_a_missing_or_placeholder_key() {
    let api = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id": ID})))
        .mount(&api)
        .await;

    let zeros = "0".repeat(64);
    for args in [
        vec!["agent", "create", "Ada"],
        vec!["agent", "create", "Ada", "--public-key", &zeros],
        vec!["agent", "create", "Ada", "--public-key", "abcd"],
        vec!["agent", "create", "Ada", "--public-key", "not hex"],
    ] {
        let r = dekg(&api, &args);
        assert_ne!(r.code, Some(0), "{args:?}\n{}", r.show());
        assert!(r.stderr.contains("--public-key"), "{args:?}\n{}", r.show());
    }
    assert!(api.received_requests().await.unwrap().is_empty());
}

fn frame(id: &str, name: &str) -> serde_json::Value {
    json!({
        "id": id, "name": name, "description": null, "hypotheses": ["a", "b"],
        "parent_frame_id": null, "is_refinable": false,
        "created_at": "2026-01-01T00:00:00Z",
    })
}

async fn frames_and_first_conflict(api: &MockServer, first_name: &str) {
    Mock::given(method("GET"))
        .and(path("/api/v1/frames"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!([frame(ID, first_name), frame(ID_2, "second frame")])),
        )
        .mount(api)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/frames/{ID}/conflict")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "frame_id": ID, "source_count": 2, "avg_conflict_k": 0.25, "max_conflict_k": 0.5,
        })))
        .mount(api)
        .await;
}

/// A frame whose conflict read failed is named, the others are still listed,
/// and the command fails.
#[tokio::test(flavor = "multi_thread")]
async fn conflict_list_reports_the_frames_it_could_not_read() {
    let api = MockServer::start().await;
    frames_and_first_conflict(&api, "first frame").await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/frames/{ID_2}/conflict")))
        .respond_with(ResponseTemplate::new(500).set_body_string("stub broke"))
        .mount(&api)
        .await;

    let r = dekg(&api, &["conflict", "list"]);
    assert!(r.stdout.contains("first frame"), "{}", r.show());
    assert!(
        r.stderr.contains(ID_2) && r.stderr.contains("stub broke"),
        "{}",
        r.show()
    );
    assert_eq!(r.code, Some(1), "{}", r.show());
}

/// Byte 25 of the name falls inside a two-byte character.
#[tokio::test(flavor = "multi_thread")]
async fn conflict_list_cuts_a_name_on_a_character_boundary() {
    let api = MockServer::start().await;
    frames_and_first_conflict(&api, &format!("{}\u{e9} and more", "n".repeat(24))).await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/frames/{ID_2}/conflict")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "frame_id": ID_2, "source_count": 0, "avg_conflict_k": null, "max_conflict_k": null,
        })))
        .mount(&api)
        .await;

    let r = dekg(&api, &["conflict", "list"]);
    assert_eq!(r.code, Some(0), "{}", r.show());
    assert!(
        r.stdout.contains(&format!("{} ", "n".repeat(24))) && r.stdout.contains("second frame"),
        "{}",
        r.show()
    );
}
