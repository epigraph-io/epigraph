//! `import_rulings_docket` run as a real process against a wiremock server
//! that answers the rulings write API's two routes (backlog f717ae8c, Rulings
//! Docket wave 4).
//!
//! Every mock matches the method, the path, the bearer token and the EXACT
//! JSON body, and expects an exact number of calls; wiremock answers anything
//! unmatched with 404, which the command counts as a refusal. So "exit 0 with N
//! created" also proves every request was the contract's request.
//!
//! The fixture's text all carries `SYNTHETIC-FIXTURE-TEXT`, and the token is a
//! sentinel too: every run asserts neither reaches stdout or stderr (the
//! export is private, and the token is a secret). A failing assertion names
//! the sentinel, never the output.

use std::path::PathBuf;
use std::time::Duration;

use serde_json::{json, Value};
use wiremock::matchers::{any, body_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const BIN: &str = env!("CARGO_BIN_EXE_import_rulings_docket");
const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/rulings_docket_synthetic.json"
);
const TEXT: &str = "SYNTHETIC-FIXTURE-TEXT";
const TOKEN: &str = "tok-SECRET-SENTINEL-0123456789";
const GROUP: &str = "00000000-0000-4000-8000-00000000a001";
/// The token's agent, as `GET /api/v1/agents/me` answers it in the
/// `--check-items` tests.
const ME: &str = "00000000-0000-4000-8000-00000000b001";

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Run {
    /// Neither the export's text nor the token reached the output.
    fn assert_private(&self) {
        for (stream, out) in [("stdout", &self.stdout), ("stderr", &self.stderr)] {
            assert!(!out.contains(TEXT), "{stream} quotes the export's text");
            assert!(!out.contains(TOKEN), "{stream} prints the token");
            assert!(
                !out.contains("SECRET-SENTINEL"),
                "{stream} prints part of the token"
            );
        }
    }
}

/// Runs the binary with ONLY `PATH` plus `env`, from a directory with no
/// `.env` above it, so an operator's `EPIGRAPH_TOKEN` cannot leak in.
async fn run(args: &[&str], env: &[(&str, &str)]) -> Run {
    let mut cmd = tokio::process::Command::new(BIN);
    cmd.env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .args(args)
        .current_dir(std::env::temp_dir())
        .kill_on_drop(true);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = tokio::time::timeout(Duration::from_secs(120), cmd.output())
        .await
        .expect("the import finished within 120 s")
        .expect("run the binary");
    Run {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// A fresh scratch directory under the system temp dir.
fn scratch() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "import_rulings_docket-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

fn token_file() -> PathBuf {
    let p = scratch().join("token");
    std::fs::write(&p, format!("{TOKEN}\n")).expect("write token file");
    p
}

fn fixture() -> Value {
    serde_json::from_str(&std::fs::read_to_string(FIXTURE).expect("read fixture"))
        .expect("fixture is JSON")
}

fn write_file(v: &Value) -> PathBuf {
    let p = scratch().join("export.json");
    std::fs::write(&p, v.to_string()).expect("write export");
    p
}

fn bearer() -> String {
    format!("Bearer {TOKEN}")
}

fn item(row: &Value) -> String {
    row["item_id"].as_str().expect("item_id").to_string()
}

/// The PUT body the contract specifies: `{group_id, dossier}`, the dossier
/// without its `item_id`.
fn dossier_body(row: &Value) -> Value {
    let mut dossier = row.clone();
    dossier
        .as_object_mut()
        .expect("dossier object")
        .remove("item_id");
    json!({"group_id": GROUP, "dossier": dossier})
}

/// The POST body the contract specifies, with the row's historical ruled_at.
fn ruling_body(row: &Value) -> Value {
    json!({
        "group_id": GROUP,
        "choice": row["choice"],
        "note": row["note"],
        "ruled_at": row["ruled_at"],
    })
}

fn dossier_mock(row: &Value, status: u16, reply: Value) -> Mock {
    Mock::given(method("PUT"))
        .and(path(format!(
            "/api/v1/rulings/docket/{}/dossier",
            item(row)
        )))
        .and(header("authorization", bearer().as_str()))
        .and(body_json(dossier_body(row)))
        .respond_with(ResponseTemplate::new(status).set_body_json(reply))
}

fn ruling_mock(row: &Value, status: u16, reply: Value) -> Mock {
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/rulings/docket/{}/ruling", item(row))))
        .and(header("authorization", bearer().as_str()))
        .and(body_json(ruling_body(row)))
        .respond_with(ResponseTemplate::new(status).set_body_json(reply))
}

fn dossier_ack(created: bool) -> Value {
    json!({"dossier_claim_id": "00000000-0000-4000-8000-0000000c1a11", "was_created": created})
}

fn ruling_ack(row: &Value, created: bool) -> Value {
    json!({"ruling": {"item_id": row["item_id"], "choice": row["choice"]}, "was_created": created})
}

/// Mounts one exact mock per fixture row, each expected once, all answering
/// `status` with `was_created = created`.
async fn mount_every_row(server: &MockServer, status: u16, created: bool) {
    let fx = fixture();
    for row in fx["dossiers"].as_array().expect("dossiers") {
        dossier_mock(row, status, dossier_ack(created))
            .expect(1)
            .mount(server)
            .await;
    }
    for row in fx["rulings"].as_array().expect("rulings") {
        ruling_mock(row, status, ruling_ack(row, created))
            .expect(1)
            .mount(server)
            .await;
    }
}

/// A server that must receive nothing.
async fn silent_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    server
}

fn base_args<'a>(server: &'a str, token: &'a str) -> Vec<&'a str> {
    vec![
        "--file",
        FIXTURE,
        "--api-url",
        server,
        "--group-id",
        GROUP,
        "--token-file",
        token,
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn imports_every_dossier_then_every_ruling_with_the_operators_token() {
    let server = MockServer::start().await;
    mount_every_row(&server, 201, true).await;
    let token = token_file();
    let uri = server.uri();

    let r = run(&base_args(&uri, token.to_str().expect("utf-8")), &[]).await;

    r.assert_private();
    assert_eq!(r.code, Some(0), "a clean import exits 0");
    assert!(r
        .stdout
        .contains("dossiers: 2 created, 0 unchanged, 0 refused, 0 failed, 0 not attempted"));
    assert!(r
        .stdout
        .contains("rulings: 3 created, 0 unchanged, 0 refused, 0 failed, 0 not attempted"));
    let methods: Vec<String> = server
        .received_requests()
        .await
        .expect("recording")
        .iter()
        .map(|req| req.method.to_string())
        .collect();
    assert_eq!(
        methods,
        ["PUT", "PUT", "POST", "POST", "POST"],
        "every dossier is written before any ruling"
    );
    server.verify().await;
}

/// The fixture's first dossier as a newer version: another question, with
/// stakes and a context.
fn current_with_context() -> Value {
    let mut current = fixture()["dossiers"][0].clone();
    current["question"] = json!(format!("{TEXT}: the current question"));
    current["stakes"] = json!(format!("{TEXT}: a late answer blocks the pretend build."));
    current["context"] = json!([
        {"kind": "graph", "ref": format!("{TEXT}: claim ref"), "title": format!("{TEXT}: cited"),
         "excerpt": format!("{TEXT}: excerpt"), "why": format!("{TEXT}: why"),
         "claim_id": "00000000-0000-4000-8000-0000000c0001"},
        {"kind": "pr", "ref": format!("{TEXT}: pr ref"), "title": format!("{TEXT}: pr"),
         "excerpt": "", "why": ""}
    ]);
    current
}

/// Imports `export`'s dossiers against one exact-body mock each (each
/// expected once); returns the run and the questions of the PUTs, in the
/// order the server received them.
async fn import_dossiers(export: &Value) -> (Run, Vec<Value>) {
    let file = write_file(export);
    let server = MockServer::start().await;
    for row in export["dossiers"].as_array().expect("dossiers") {
        dossier_mock(row, 201, dossier_ack(true))
            .expect(1)
            .mount(&server)
            .await;
    }
    let token = token_file();
    let uri = server.uri();
    let r = run(
        &[
            "--file",
            file.to_str().expect("utf-8"),
            "--api-url",
            &uri,
            "--group-id",
            GROUP,
            "--token-file",
            token.to_str().expect("utf-8"),
        ],
        &[],
    )
    .await;
    let questions = server
        .received_requests()
        .await
        .expect("recording")
        .iter()
        .map(|req| {
            let body: Value = serde_json::from_slice(&req.body).expect("JSON body");
            body["dossier"]["question"].clone()
        })
        .collect();
    server.verify().await;
    (r, questions)
}

/// A dossier's stakes and context reach the write API as the file gives
/// them, and a dossier without them is sent without the two keys (each mock
/// matches its row's exact body).
#[tokio::test(flavor = "multi_thread")]
async fn stakes_and_context_reach_the_write_api_and_an_old_dossier_is_sent_unchanged() {
    let export = json!({
        "dossiers": [current_with_context(), fixture()["dossiers"][1].clone()],
        "rulings": []
    });
    let (r, questions) = import_dossiers(&export).await;
    r.assert_private();
    assert_eq!(r.code, Some(0), "{}{}", r.stdout, r.stderr);
    assert!(
        r.stdout
            .contains("dossiers: 2 created, 0 unchanged, 0 refused, 0 failed, 0 not attempted"),
        "{}",
        r.stdout
    );
    assert_eq!(questions.len(), 2);
}

/// Two dossiers for one item (its history, then its current dossier) are
/// both written, in file order, so the current one is the newer claim.
#[tokio::test(flavor = "multi_thread")]
async fn two_dossiers_for_one_item_are_written_in_file_order() {
    let older = fixture()["dossiers"][0].clone();
    let current = current_with_context();
    let export = json!({"dossiers": [older.clone(), current.clone()], "rulings": []});
    let (r, questions) = import_dossiers(&export).await;
    r.assert_private();
    assert_eq!(r.code, Some(0), "{}{}", r.stdout, r.stderr);
    assert!(
        r.stdout
            .contains("dossiers: 2 created, 0 unchanged, 0 refused, 0 failed, 0 not attempted"),
        "{}",
        r.stdout
    );
    assert_eq!(
        questions,
        [older["question"].clone(), current["question"].clone()],
        "the item's older dossier first, then its current one"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rerun_reports_every_row_unchanged() {
    let server = MockServer::start().await;
    mount_every_row(&server, 200, false).await;
    let token = token_file();
    let uri = server.uri();

    let r = run(&base_args(&uri, token.to_str().expect("utf-8")), &[]).await;

    r.assert_private();
    assert_eq!(r.code, Some(0), "an idempotent re-run exits 0");
    assert!(r
        .stdout
        .contains("dossiers: 0 created, 2 unchanged, 0 refused"));
    assert!(r
        .stdout
        .contains("rulings: 0 created, 3 unchanged, 0 refused"));
    server.verify().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_row_is_counted_and_the_run_goes_on() {
    let server = MockServer::start().await;
    let fx = fixture();
    let d = fx["dossiers"].as_array().expect("dossiers");
    let rl = fx["rulings"].as_array().expect("rulings");
    // The refusal bodies quote the fixture's text: the command must not print it.
    let refusal = |code: &str| json!({"error": code, "message": format!("{TEXT} quoted back")});
    dossier_mock(&d[0], 404, refusal("NotFound"))
        .expect(1)
        .mount(&server)
        .await;
    dossier_mock(&d[1], 201, dossier_ack(true))
        .expect(1)
        .mount(&server)
        .await;
    ruling_mock(&rl[0], 201, ruling_ack(&rl[0], true))
        .expect(1)
        .mount(&server)
        .await;
    ruling_mock(&rl[1], 400, refusal("ValidationError"))
        .expect(1)
        .mount(&server)
        .await;
    ruling_mock(&rl[2], 201, ruling_ack(&rl[2], true))
        .expect(1)
        .mount(&server)
        .await;
    let token = token_file();
    let uri = server.uri();

    let r = run(&base_args(&uri, token.to_str().expect("utf-8")), &[]).await;

    r.assert_private();
    assert_eq!(r.code, Some(1), "a refused row makes the run exit non-zero");
    assert!(r
        .stdout
        .contains("dossiers: 1 created, 0 unchanged, 1 refused (404: 1), 0 failed"));
    assert!(r
        .stdout
        .contains("rulings: 2 created, 0 unchanged, 1 refused (400: 1), 0 failed"));
    assert!(r
        .stderr
        .contains("dossiers[0] item 00000000-0000-4000-8000-0000000d0001: refused 404 (NotFound)"));
    assert!(r.stderr.contains(
        "rulings[1] item 00000000-0000-4000-8000-0000000d0002: refused 400 (ValidationError)"
    ));
    server.verify().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_invalid_file_writes_nothing_and_names_every_bad_row() {
    let server = silent_server().await;
    let mut fx = fixture();
    // dossiers[0] and rulings[0..2] stay valid: a command that wrote rows as
    // it validated them would send those before reaching the bad ones.
    fx["dossiers"][1]["item_id"] = json!(format!("{TEXT} not a uuid"));
    fx["rulings"][2]["ruled_at"] = json!(format!("{TEXT} yesterday"));
    fx["rulings"]
        .as_array_mut()
        .expect("rulings")
        .push(json!({"item_id": GROUP, "note": TEXT, "ruled_at": "2026-01-01T00:00:00Z"}));
    let file = write_file(&fx);
    let token = token_file();
    let uri = server.uri();

    let r = run(
        &[
            "--file",
            file.to_str().expect("utf-8"),
            "--api-url",
            &uri,
            "--group-id",
            GROUP,
            "--token-file",
            token.to_str().expect("utf-8"),
        ],
        &[],
    )
    .await;

    r.assert_private();
    assert_eq!(r.code, Some(2), "an invalid file exits 2");
    for problem in [
        "invalid: dossiers[1].item_id: is not a UUID",
        "invalid: rulings[2].ruled_at: is not an RFC 3339 timestamp",
        "invalid: rulings[3]: missing field `choice`",
        "3 problem(s)",
        "nothing was written",
    ] {
        assert!(r.stderr.contains(problem), "stderr lacks {problem:?}");
    }
    server.verify().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dry_run_sends_nothing_and_needs_no_token() {
    let server = silent_server().await;
    let uri = server.uri();

    let r = run(
        &[
            "--file",
            FIXTURE,
            "--api-url",
            &uri,
            "--group-id",
            GROUP,
            "--dry-run",
            "--limit",
            "1",
        ],
        &[],
    )
    .await;

    r.assert_private();
    assert_eq!(r.code, Some(0));
    assert!(r
        .stdout
        .contains("valid: 2 dossiers, 3 rulings; a run would write 1 dossiers then 1 rulings"));
    server.verify().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_token_comes_from_the_environment_when_no_file_is_given() {
    let server = MockServer::start().await;
    mount_every_row(&server, 201, true).await;
    let uri = server.uri();

    let r = run(
        &["--file", FIXTURE, "--api-url", &uri, "--group-id", GROUP],
        &[("EPIGRAPH_TOKEN", TOKEN)],
    )
    .await;

    r.assert_private();
    assert_eq!(r.code, Some(0));
    assert!(r.stdout.contains("rulings: 3 created"));
    server.verify().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn no_token_means_no_write() {
    let server = silent_server().await;
    let uri = server.uri();

    let r = run(
        &["--file", FIXTURE, "--api-url", &uri, "--group-id", GROUP],
        &[],
    )
    .await;

    r.assert_private();
    assert_eq!(r.code, Some(2));
    assert!(r.stderr.contains("no token"));
    server.verify().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unauthorized_token_stops_the_run() {
    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({"error": "Unauthorized"})))
        .expect(1)
        .mount(&server)
        .await;
    let token = token_file();
    let uri = server.uri();

    let r = run(&base_args(&uri, token.to_str().expect("utf-8")), &[]).await;

    r.assert_private();
    assert_eq!(r.code, Some(1));
    assert!(r.stdout.contains(
        "dossiers: 0 created, 0 unchanged, 1 refused (401: 1), 0 failed, 1 not attempted"
    ));
    assert!(r
        .stdout
        .contains("rulings: 0 created, 0 unchanged, 0 refused, 0 failed, 3 not attempted"));
    server.verify().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn limit_caps_each_kind_in_file_order() {
    let server = MockServer::start().await;
    let fx = fixture();
    dossier_mock(&fx["dossiers"][0], 201, dossier_ack(true))
        .expect(1)
        .mount(&server)
        .await;
    ruling_mock(&fx["rulings"][0], 201, ruling_ack(&fx["rulings"][0], true))
        .expect(1)
        .mount(&server)
        .await;
    let token = token_file();
    let uri = server.uri();
    let mut args = base_args(&uri, token.to_str().expect("utf-8"));
    args.extend(["--limit", "1"]);

    let r = run(&args, &[]).await;

    r.assert_private();
    assert_eq!(r.code, Some(0));
    assert!(r.stdout.contains("dossiers: 1 created"));
    assert!(r.stdout.contains("rulings: 1 created"));
    assert_eq!(
        server.received_requests().await.expect("recording").len(),
        2
    );
    server.verify().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_transient_server_error_is_retried() {
    let server = MockServer::start().await;
    let fx = fixture();
    // Mounted first, so it answers the first PUT of dossiers[0] only.
    dossier_mock(&fx["dossiers"][0], 503, json!({}))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    mount_every_row(&server, 201, true).await;
    let token = token_file();
    let uri = server.uri();

    let r = run(&base_args(&uri, token.to_str().expect("utf-8")), &[]).await;

    r.assert_private();
    assert_eq!(r.code, Some(0), "a retried 503 that then succeeds is clean");
    assert!(r
        .stdout
        .contains("dossiers: 2 created, 0 unchanged, 0 refused, 0 failed"));
    server.verify().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_403_on_one_item_is_a_refusal_and_the_run_goes_on() {
    // An item private to a group the caller only reads is refused 403 for its
    // own rows; every other row must still be sent.
    let server = MockServer::start().await;
    let fx = fixture();
    let d = fx["dossiers"].as_array().expect("dossiers");
    let rl = fx["rulings"].as_array().expect("rulings");
    let forbidden = json!({"error": "Forbidden", "message": format!("{TEXT} quoted back")});
    dossier_mock(&d[0], 403, forbidden.clone())
        .expect(1)
        .mount(&server)
        .await;
    dossier_mock(&d[1], 201, dossier_ack(true))
        .expect(1)
        .mount(&server)
        .await;
    ruling_mock(&rl[0], 201, ruling_ack(&rl[0], true))
        .expect(1)
        .mount(&server)
        .await;
    ruling_mock(&rl[1], 403, forbidden)
        .expect(1)
        .mount(&server)
        .await;
    ruling_mock(&rl[2], 201, ruling_ack(&rl[2], true))
        .expect(1)
        .mount(&server)
        .await;
    let token = token_file();
    let uri = server.uri();

    let r = run(&base_args(&uri, token.to_str().expect("utf-8")), &[]).await;

    r.assert_private();
    assert_eq!(r.code, Some(1), "a 403 row makes the run exit non-zero");
    assert!(r.stdout.contains(
        "dossiers: 1 created, 0 unchanged, 1 refused (403: 1), 0 failed, 0 not attempted"
    ));
    assert!(r.stdout.contains(
        "rulings: 2 created, 0 unchanged, 1 refused (403: 1), 0 failed, 0 not attempted"
    ));
    assert!(r.stderr.contains(
        "dossiers[0] item 00000000-0000-4000-8000-0000000d0001: refused 403 (Forbidden)"
    ));
    server.verify().await;
}

/// A file of `n` dossiers, each on its own synthetic item, plus the fixture's
/// rulings.
fn many_dossiers(n: usize) -> Value {
    let mut fx = fixture();
    let template = fx["dossiers"][0].clone();
    let rows: Vec<Value> = (0..n)
        .map(|i| {
            let mut row = template.clone();
            row["item_id"] = json!(format!("00000000-0000-4000-8000-0000000e{i:04}"));
            row
        })
        .collect();
    fx["dossiers"] = json!(rows);
    fx
}

#[tokio::test(flavor = "multi_thread")]
async fn forbidden_on_ten_distinct_items_in_a_row_stops_the_run() {
    // A --group-id the token cannot write to is refused 403 on every row: the
    // run stops at the default streak of 10 distinct items instead of sending
    // every row of a large export.
    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({"error": "Forbidden"})))
        .expect(10)
        .mount(&server)
        .await;
    let file = write_file(&many_dossiers(12));
    let token = token_file();
    let uri = server.uri();

    let r = run(
        &[
            "--file",
            file.to_str().expect("utf-8"),
            "--api-url",
            &uri,
            "--group-id",
            GROUP,
            "--token-file",
            token.to_str().expect("utf-8"),
        ],
        &[],
    )
    .await;

    r.assert_private();
    assert_eq!(r.code, Some(1));
    assert!(r.stdout.contains(
        "dossiers: 0 created, 0 unchanged, 10 refused (403: 10), 0 failed, 2 not attempted"
    ));
    assert!(r
        .stdout
        .contains("rulings: 0 created, 0 unchanged, 0 refused, 0 failed, 3 not attempted"));
    assert!(r.stderr.contains("check that --group-id"));
    server.verify().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_403_streak_counts_distinct_items_not_rows() {
    // Five rulings on one forbidden item are five per-row refusals of ONE item;
    // with --max-403-streak 2 the run stops only at the second distinct item.
    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({"error": "Forbidden"})))
        .expect(6)
        .mount(&server)
        .await;
    let mut fx = fixture();
    fx["dossiers"] = json!([]);
    let mut rows = Vec::new();
    for i in 0..5 {
        rows.push(json!({
            "item_id": "00000000-0000-4000-8000-0000000f0001",
            "choice": format!("{TEXT} choice {i}"),
            "note": "",
            "ruled_at": "2026-01-01T00:00:00Z",
        }));
    }
    for i in 2..5 {
        rows.push(json!({
            "item_id": format!("00000000-0000-4000-8000-0000000f000{i}"),
            "choice": format!("{TEXT} choice"),
            "note": "",
            "ruled_at": "2026-01-01T00:00:00Z",
        }));
    }
    fx["rulings"] = json!(rows);
    let file = write_file(&fx);
    let token = token_file();
    let uri = server.uri();

    let r = run(
        &[
            "--file",
            file.to_str().expect("utf-8"),
            "--api-url",
            &uri,
            "--group-id",
            GROUP,
            "--token-file",
            token.to_str().expect("utf-8"),
            "--max-403-streak",
            "2",
        ],
        &[],
    )
    .await;

    r.assert_private();
    assert_eq!(r.code, Some(1));
    assert!(r.stdout.contains(
        "rulings: 0 created, 0 unchanged, 6 refused (403: 6), 0 failed, 2 not attempted"
    ));
    server.verify().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_429_is_retried_after_the_wait_its_retry_after_asks_for() {
    let server = MockServer::start().await;
    let fx = fixture();
    // Mounted first, so it answers the first PUT of dossiers[0] only.
    let first = &fx["dossiers"][0];
    Mock::given(method("PUT"))
        .and(path(format!(
            "/api/v1/rulings/docket/{}/dossier",
            item(first)
        )))
        .and(header("authorization", bearer().as_str()))
        .and(body_json(dossier_body(first)))
        .respond_with(
            ResponseTemplate::new(429)
                .insert_header("retry-after", "2")
                .set_body_json(json!({"error": "RateLimited"})),
        )
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    mount_every_row(&server, 201, true).await;
    let token = token_file();
    let uri = server.uri();

    let started = std::time::Instant::now();
    let r = run(&base_args(&uri, token.to_str().expect("utf-8")), &[]).await;
    let elapsed = started.elapsed();

    r.assert_private();
    assert_eq!(r.code, Some(0), "a retried 429 that then succeeds is clean");
    assert!(r
        .stdout
        .contains("dossiers: 2 created, 0 unchanged, 0 refused, 0 failed"));
    // The default backoff before a second attempt is 250 ms; only honouring
    // Retry-After: 2 makes the run take this long.
    assert!(
        elapsed >= Duration::from_millis(1900),
        "the retry waited {elapsed:?}, not the 2 s Retry-After asked for"
    );
    server.verify().await;
}

/// A ruling row's `option_label` and `legacy_claim_ids` are sent with it; the
/// other rows' bodies are exactly the bodies they always were.
#[tokio::test(flavor = "multi_thread")]
async fn a_rulings_option_label_and_legacy_ids_reach_the_write_api() {
    let mut fx = fixture();
    let legacy = "00000000-0000-4000-8000-0000000e1001";
    fx["rulings"][0]["option_label"] = json!(format!("{TEXT}: the label shown"));
    fx["rulings"][0]["legacy_claim_ids"] = json!([legacy]);
    let file = write_file(&fx);
    let server = MockServer::start().await;
    for row in fx["dossiers"].as_array().expect("dossiers") {
        dossier_mock(row, 201, dossier_ack(true))
            .expect(1)
            .mount(&server)
            .await;
    }
    let rulings = fx["rulings"].as_array().expect("rulings");
    let mut labelled = ruling_body(&rulings[0]);
    labelled["option_label"] = rulings[0]["option_label"].clone();
    labelled["legacy_claim_ids"] = json!([legacy]);
    Mock::given(method("POST"))
        .and(path(format!(
            "/api/v1/rulings/docket/{}/ruling",
            item(&rulings[0])
        )))
        .and(header("authorization", bearer().as_str()))
        .and(body_json(labelled))
        .respond_with(ResponseTemplate::new(201).set_body_json(ruling_ack(&rulings[0], true)))
        .expect(1)
        .mount(&server)
        .await;
    for row in &rulings[1..] {
        ruling_mock(row, 201, ruling_ack(row, true))
            .expect(1)
            .mount(&server)
            .await;
    }
    let token = token_file();
    let uri = server.uri();
    let file_arg = file.to_str().expect("utf-8").to_string();
    let mut args = base_args(&uri, token.to_str().expect("utf-8"));
    args[1] = &file_arg;

    let r = run(&args, &[]).await;

    r.assert_private();
    assert_eq!(r.code, Some(0), "stderr: {}", r.stderr.len());
    assert!(r
        .stdout
        .contains("rulings: 3 created, 0 unchanged, 0 refused, 0 failed, 0 not attempted"));
    server.verify().await;
}

// ── --check-items ───────────────────────────────────────────────────────────

const D1: &str = "00000000-0000-4000-8000-0000000d0001";
const D2: &str = "00000000-0000-4000-8000-0000000d0002";
const D3: &str = "00000000-0000-4000-8000-0000000d0003";

fn check_args<'a>(server: &'a str, token: &'a str) -> Vec<&'a str> {
    let mut args = base_args(server, token);
    args.push("--check-items");
    args
}

/// The docket read's answer for one item: `dossiers` (each a stored
/// `properties.dossier`, item_id included) and `rulings` (`{choice, note}`).
fn docket_detail(item_id: &str, dossiers: &[Value], rulings: &[Value]) -> Value {
    json!({
        "item": {"item_id": item_id, "content": format!("{TEXT} item"), "status": "open"},
        "dossiers": dossiers.iter().map(|d| json!({
            "claim_id": "00000000-0000-4000-8000-0000000c0d01",
            "created_at": "2026-01-01T00:00:00Z",
            "dossier": d,
        })).collect::<Vec<_>>(),
        "rulings": rulings,
    })
}

/// A fixture dossier row as the server stores it: the PUT body's dossier
/// plus its item_id.
fn stored_dossier(row: &Value) -> Value {
    let mut d = dossier_body(row)["dossier"].clone();
    d["item_id"] = row["item_id"].clone();
    d
}

/// A fixture ruling row as the server stores it: written by [`ME`] for
/// [`GROUP`], the item's current ruling.
fn stored_ruling(row: &Value) -> Value {
    json!({"claim_id": "00000000-0000-4000-8000-0000000c0e01", "item_id": row["item_id"],
           "choice": row["choice"], "note": row["note"], "ruled_at": row["ruled_at"],
           "author_agent_id": ME, "owner_group_id": GROUP,
           "created_at": "2026-01-01T00:00:00Z", "is_current": true})
}

/// `GET /api/v1/agents/me` answers [`ME`], once.
async fn mount_me(server: &MockServer) {
    mount_get(server, "/api/v1/agents/me", 200, json!({"agent_id": ME})).await;
}

async fn mount_get(server: &MockServer, route: &str, status: u16, body: Value) {
    Mock::given(method("GET"))
        .and(path(route.to_string()))
        .and(header("authorization", bearer().as_str()))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .expect(1)
        .mount(server)
        .await;
}

/// A server on which any write (PUT or POST) is a test failure.
async fn refuse_writes(server: &MockServer) {
    for m in ["PUT", "POST"] {
        Mock::given(method(m))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(server)
            .await;
    }
}

/// `--check-items` reads each distinct item ONCE and reports, by row, what a
/// run would meet: an item the token cannot read (404), a claim that is not a
/// docket item (400: the docket read 404s, the claim read 200s), and an item
/// that already holds another dossier (the row would become its newest). It
/// writes nothing and exits 1; no server or file text is quoted.
#[tokio::test(flavor = "multi_thread")]
async fn check_items_reports_what_a_run_would_meet_and_writes_nothing() {
    let fx = fixture();
    let server = MockServer::start().await;
    refuse_writes(&server).await;
    mount_me(&server).await;
    let mut other = stored_dossier(&fx["dossiers"][0]);
    other["question"] = json!(format!("{TEXT}: an older question"));
    mount_get(
        &server,
        &format!("/api/v1/rulings/docket/{D1}"),
        200,
        docket_detail(D1, &[other], &[]),
    )
    .await;
    mount_get(
        &server,
        &format!("/api/v1/rulings/docket/{D2}"),
        404,
        json!({"error": "NotFound"}),
    )
    .await;
    mount_get(
        &server,
        &format!("/api/v1/claims/{D2}"),
        200,
        json!({"id": D2, "content": TEXT}),
    )
    .await;
    mount_get(
        &server,
        &format!("/api/v1/rulings/docket/{D3}"),
        404,
        json!({"error": "NotFound"}),
    )
    .await;
    mount_get(
        &server,
        &format!("/api/v1/claims/{D3}"),
        404,
        json!({"error": "NotFound"}),
    )
    .await;
    let token = token_file();
    let uri = server.uri();

    let r = run(&check_args(&uri, token.to_str().expect("utf-8")), &[]).await;

    r.assert_private();
    assert_eq!(r.code, Some(1), "a would-be refusal exits 1");
    for line in [
        "items: 3 checked, 1 docket items, 1 unreadable, 1 not docket items, 0 failed",
        "dossiers: 0 new, 0 already present, 1 onto another dossier, 1 would be refused, 0 failed",
        "rulings: 1 new, 0 already present, 0 onto another ruling, 2 would be refused, 0 failed",
        "check-items: nothing was written",
    ] {
        assert!(r.stdout.contains(line), "stdout lacks {line:?}");
    }
    for line in [
        format!("dossiers[0] item {D1}: the item already holds 1 other dossier(s); a run would write this row as its newest"),
        format!("dossiers[1] item {D2}: a run would be refused 400 (not a current docket item)"),
        format!("rulings[1] item {D2}: a run would be refused 400 (not a current docket item)"),
        format!("rulings[2] item {D3}: a run would be refused 404 (not readable with this token)"),
    ] {
        assert!(r.stderr.contains(&line), "stderr lacks {line:?}");
    }
    assert!(
        !r.stderr.contains("rulings[0]"),
        "a new ruling is not flagged"
    );
    server.verify().await;
}

/// After an import, every row is already on the server: `--check-items`
/// reports them present and exits 0.
#[tokio::test(flavor = "multi_thread")]
async fn check_items_after_an_import_finds_every_row_present() {
    let fx = fixture();
    let server = MockServer::start().await;
    refuse_writes(&server).await;
    mount_me(&server).await;
    let d = fx["dossiers"].as_array().expect("dossiers");
    let rl = fx["rulings"].as_array().expect("rulings");
    mount_get(
        &server,
        &format!("/api/v1/rulings/docket/{D1}"),
        200,
        docket_detail(D1, &[stored_dossier(&d[0])], &[stored_ruling(&rl[0])]),
    )
    .await;
    mount_get(
        &server,
        &format!("/api/v1/rulings/docket/{D2}"),
        200,
        docket_detail(D2, &[stored_dossier(&d[1])], &[stored_ruling(&rl[1])]),
    )
    .await;
    mount_get(
        &server,
        &format!("/api/v1/rulings/docket/{D3}"),
        200,
        docket_detail(D3, &[], &[stored_ruling(&rl[2])]),
    )
    .await;
    let token = token_file();
    let uri = server.uri();

    let r = run(&check_args(&uri, token.to_str().expect("utf-8")), &[]).await;

    r.assert_private();
    assert_eq!(r.code, Some(0), "every row present exits 0");
    assert!(r
        .stdout
        .contains("dossiers: 0 new, 2 already present, 0 onto another dossier"));
    assert!(r
        .stdout
        .contains("rulings: 0 new, 3 already present, 0 onto another ruling"));
    server.verify().await;
}

/// A stored ruling with the row's choice and note is this row only as the
/// server's re-submit decides it: written by the token's agent (dedup is on
/// content and author), owned by --group-id, and current or sent with its own
/// `ruled_at`. Another author's copy is flagged (a run writes a second one);
/// another group's, or a superseded one re-sent with a different `ruled_at`,
/// is a would-be 409; a superseded one with its own `ruled_at` is present.
#[tokio::test(flavor = "multi_thread")]
async fn check_items_matches_a_ruling_only_as_the_servers_resubmit_would() {
    let fx = fixture();
    let server = MockServer::start().await;
    refuse_writes(&server).await;
    mount_me(&server).await;
    let d = fx["dossiers"].as_array().expect("dossiers");
    let rl = fx["rulings"].as_array().expect("rulings");
    let mut other_author = stored_ruling(&rl[0]);
    other_author["author_agent_id"] = json!("00000000-0000-4000-8000-00000000b002");
    let mut other_group = stored_ruling(&rl[1]);
    other_group["owner_group_id"] = json!("00000000-0000-4000-8000-00000000a002");
    let mut superseded = stored_ruling(&rl[2]);
    superseded["is_current"] = json!(false);
    superseded["ruled_at"] = json!("2025-12-31T00:00:00Z");
    let mut later = stored_ruling(&rl[2]);
    later["choice"] = json!("later");
    later["ruled_at"] = json!("2026-06-01T00:00:00Z");
    // The same superseded ruling, stored with the row's own instant in the
    // server's spelling: an import re-run, answered unchanged.
    let mut own_instant = superseded.clone();
    own_instant["ruled_at"] = json!("2026-03-04T05:06:07.250000Z");
    for (item, dossiers, rulings) in [
        (D1, vec![stored_dossier(&d[0])], vec![other_author]),
        (D2, vec![stored_dossier(&d[1])], vec![other_group]),
        (D3, vec![], vec![superseded, later.clone()]),
    ] {
        mount_get(
            &server,
            &format!("/api/v1/rulings/docket/{item}"),
            200,
            docket_detail(item, &dossiers, &rulings),
        )
        .await;
    }
    let token = token_file();
    let uri = server.uri();

    let r = run(&check_args(&uri, token.to_str().expect("utf-8")), &[]).await;

    r.assert_private();
    assert_eq!(r.code, Some(1), "no ruling row is present");
    assert!(
        r.stdout.contains(
            "rulings: 0 new, 0 already present, 1 onto another ruling, 2 would be refused, 0 failed"
        ),
        "{}",
        r.stdout
    );
    for line in [
        format!("rulings[0] item {D1}: the item holds this ruling under another author; a run with this token would write a second copy"),
        format!("rulings[1] item {D2}: a run would be refused 409 (this ruling is already recorded under another group)"),
        format!("rulings[2] item {D3}: a run would be refused 409 (this ruling is already recorded and a later ruling supersedes it)"),
    ] {
        assert!(r.stderr.contains(&line), "stderr lacks {line:?}");
    }
    server.verify().await;

    let server = MockServer::start().await;
    refuse_writes(&server).await;
    mount_me(&server).await;
    for (item, dossiers, rulings) in [
        (D1, vec![stored_dossier(&d[0])], vec![stored_ruling(&rl[0])]),
        (D2, vec![stored_dossier(&d[1])], vec![stored_ruling(&rl[1])]),
        (D3, vec![], vec![own_instant, later]),
    ] {
        mount_get(
            &server,
            &format!("/api/v1/rulings/docket/{item}"),
            200,
            docket_detail(item, &dossiers, &rulings),
        )
        .await;
    }
    let uri = server.uri();
    let r = run(&check_args(&uri, token.to_str().expect("utf-8")), &[]).await;
    assert_eq!(r.code, Some(0), "{}\n{}", r.stdout, r.stderr);
    assert!(r
        .stdout
        .contains("rulings: 0 new, 3 already present, 0 onto another ruling"));
    server.verify().await;
}

/// `--limit` caps the rows checked, so only their items are read; another
/// ruling on an item is flagged.
#[tokio::test(flavor = "multi_thread")]
async fn check_items_reads_only_the_limited_rows_items() {
    let server = MockServer::start().await;
    mount_me(&server).await;
    let mut other = stored_ruling(&fixture()["rulings"][0]);
    other["choice"] = json!("another");
    mount_get(
        &server,
        &format!("/api/v1/rulings/docket/{D1}"),
        200,
        docket_detail(D1, &[], &[other]),
    )
    .await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    let token = token_file();
    let uri = server.uri();
    let mut args = check_args(&uri, token.to_str().expect("utf-8"));
    args.extend(["--limit", "1"]);

    let r = run(&args, &[]).await;

    r.assert_private();
    assert_eq!(r.code, Some(1));
    assert!(r.stdout.contains("items: 1 checked"), "one item read");
    assert!(
        r.stdout.contains("dossiers: 1 new"),
        "one dossier row checked"
    );
    assert!(r.stderr.contains(&format!(
        "rulings[0] item {D1}: the item already holds 1 other ruling(s); a run would add one"
    )));
    server.verify().await;
}

/// `--check-items` needs a token, refuses `--dry-run`, and stops at a 401.
#[tokio::test(flavor = "multi_thread")]
async fn check_items_needs_a_token_and_stops_at_a_401() {
    let silent = silent_server().await;
    let uri = silent.uri();
    let r = run(
        &[
            "--file",
            FIXTURE,
            "--api-url",
            &uri,
            "--group-id",
            GROUP,
            "--check-items",
        ],
        &[],
    )
    .await;
    r.assert_private();
    assert_eq!(r.code, Some(2));
    assert!(r.stderr.contains("no token"));
    let token = token_file();
    let mut args = check_args(&uri, token.to_str().expect("utf-8"));
    args.push("--dry-run");
    let r = run(&args, &[]).await;
    assert_eq!(r.code, Some(2), "--check-items with --dry-run is refused");
    silent.verify().await;

    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({"error": "Unauthorized"})))
        .expect(1)
        .mount(&server)
        .await;
    let uri = server.uri();
    let r = run(&check_args(&uri, token.to_str().expect("utf-8")), &[]).await;
    r.assert_private();
    assert_eq!(r.code, Some(1));
    assert!(r.stderr.contains("the token is not accepted"));
    server.verify().await;
}
