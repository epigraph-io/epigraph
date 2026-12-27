//! `ingest_git`, driven as the real binary on a scratch repository against a
//! stub API: what it counts as failed, what it reads out of a commit that
//! lists no files, and which references of a pull request it links.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::json;
use uuid::Uuid;
use wiremock::matchers::{method, path, path_regex, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const BIN: &str = env!("CARGO_BIN_EXE_ingest_git");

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

struct Repo(PathBuf);

impl Repo {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("ingest-git-run-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let repo = Self(dir);
        repo.git(&["init", "-q"]);
        repo
    }

    fn git(&self, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.0)
            .args(["-c", "user.name=T", "-c", "user.email=t@example.com"])
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn empty_commit(&self, message: &str) {
        self.git(&["commit", "-q", "--allow-empty", "-m", message]);
    }

    fn empty_commit_by(&self, author: &str, message: &str) {
        self.git(&[
            "commit",
            "-q",
            "--allow-empty",
            "--author",
            author,
            "-m",
            message,
        ]);
    }

    fn rev_parse(&self, rev: &str) -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.0)
            .args(["rev-parse", rev])
            .output()
            .expect("run git");
        assert!(out.status.success(), "git rev-parse {rev}: {out:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    }

    fn run(&self, args: &[&str]) -> Run {
        let out = Command::new(BIN)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("RUST_LOG", "warn")
            .args(["--repo", self.0.to_str().unwrap()])
            .args(args)
            .current_dir(&self.0)
            .output()
            .expect("run ingest_git");
        Run {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    /// A pull request of the last commit, with `body`.
    fn run_pr(&self, body: &str, extra: &[&str]) -> Run {
        let key = self.0.join("author.key");
        std::fs::write(&key, "a5".repeat(32)).unwrap();
        restrict(&key);
        let orchestrator = Uuid::new_v4().to_string();
        let mut args = vec![
            "--pr-ingest",
            "--repo-slug",
            "example/repo",
            "--pr-number",
            "900",
            "--pr-title",
            "a pull request",
            "--pr-body",
            body,
            "--merge-sha",
            "0123456789abcdef0123456789abcdef01234567",
            "--merged-at",
            "2026-01-02T03:04:05Z",
            "--rev-range",
            "HEAD~1..HEAD",
            "--orchestrator-id",
            &orchestrator,
            "--author-key-file",
            key.to_str().unwrap(),
        ];
        args.extend_from_slice(extra);
        self.run(&args)
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

fn restrict(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// The author check, agent registration and activity routes; a test mounts
/// the others itself.
async fn stub_registration(api: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/api/v1/agents/author-naming"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "agent_id": Uuid::new_v4(), "verdict": "admitted", "caller_bound": true,
            "stored": false, "commit_claims": {}
        })))
        .mount(api)
        .await;
    Mock::given(method("POST"))
        .and(path("/agents"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"id": Uuid::new_v4(), "public_key": "00"})),
        )
        .mount(api)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/activities"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id": Uuid::new_v4()})))
        .mount(api)
        .await;
    Mock::given(method("PUT"))
        .and(path_regex("^/api/v1/activities/.*/complete$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(api)
        .await;
}

async fn stub_submit_ok(api: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/api/v1/submit/packet"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "claim_id": Uuid::new_v4(), "truth_value": 0.5, "was_duplicate": false
        })))
        .mount(api)
        .await;
}

async fn stub_edges(api: &MockServer, status: u16) {
    Mock::given(method("POST"))
        .and(path("/api/v1/edges"))
        .respond_with(ResponseTemplate::new(status).set_body_json(json!({"error": "stub edge"})))
        .mount(api)
        .await;
}

/// The `source_id`s of the `RESOLVED_BY` edges the run posted.
async fn resolved(api: &MockServer) -> Vec<Uuid> {
    api.received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.method.as_str() == "POST" && r.url.path() == "/api/v1/edges")
        .map(|r| serde_json::from_slice::<serde_json::Value>(&r.body).unwrap())
        .filter(|b| b["relationship"] == "RESOLVED_BY")
        .map(|b| b["source_id"].as_str().unwrap().parse().unwrap())
        .collect()
}

/// A packet refused on every attempt is a failed packet, whether the server
/// answers 429 or 5xx.
#[tokio::test(flavor = "multi_thread")]
async fn a_packet_refused_on_every_attempt_is_counted_as_failed() {
    for status in [429u16, 503] {
        let api = MockServer::start().await;
        stub_registration(&api).await;
        Mock::given(method("POST"))
            .and(path("/api/v1/submit/packet"))
            .respond_with(ResponseTemplate::new(status))
            .expect(4)
            .mount(&api)
            .await;
        let repo = Repo::new();
        repo.empty_commit("feat(x): one commit");

        let r = repo.run(&["--endpoint", &api.uri()]);
        assert!(
            r.stdout
                .contains("0 submitted, 0 skipped, 1 failed, 1 total"),
            "{status}: {}",
            r.show()
        );
        assert_eq!(r.code, Some(1), "{status}: {}", r.show());
    }
}

/// A packet accepted on a retry is a submitted packet.
#[tokio::test(flavor = "multi_thread")]
async fn a_packet_accepted_on_a_retry_is_submitted() {
    let api = MockServer::start().await;
    stub_registration(&api).await;
    Mock::given(method("POST"))
        .and(path("/api/v1/submit/packet"))
        .respond_with(ResponseTemplate::new(429))
        .up_to_n_times(1)
        .mount(&api)
        .await;
    stub_submit_ok(&api).await;
    stub_edges(&api, 201).await;
    let repo = Repo::new();
    repo.empty_commit("feat(x): one commit");

    let r = repo.run(&["--endpoint", &api.uri()]);
    assert!(
        r.stdout
            .contains("1 submitted, 0 skipped, 0 failed, 1 total"),
        "{}",
        r.show()
    );
    assert_eq!(r.code, Some(0), "{}", r.show());
}

/// The server's 409 for a submission the database stopped over a lock is
/// tried again, by its code; any other 409 is not, whatever it says.
#[tokio::test(flavor = "multi_thread")]
async fn only_the_lock_conflict_409_is_tried_again() {
    let marked =
        |code: &str| serde_json::json!({ "reason": "any words", "code": code, "retryable": true });
    for (details, counted, code) in [
        (
            marked(epigraph_core::lock_conflict::LOCK_CONFLICT_CODE),
            "1 submitted, 0 skipped, 0 failed, 1 total",
            0,
        ),
        (
            marked("another_code"),
            "0 submitted, 0 skipped, 1 failed, 1 total",
            1,
        ),
        (
            serde_json::json!({ "reason": epigraph_db::LOCK_CONFLICT_RETRY }),
            "0 submitted, 0 skipped, 1 failed, 1 total",
            1,
        ),
    ] {
        let api = MockServer::start().await;
        stub_registration(&api).await;
        Mock::given(method("POST"))
            .and(path("/api/v1/submit/packet"))
            .respond_with(
                ResponseTemplate::new(409)
                    .set_body_json(serde_json::json!({ "error": "Conflict", "details": details })),
            )
            .up_to_n_times(1)
            .mount(&api)
            .await;
        stub_submit_ok(&api).await;
        stub_edges(&api, 201).await;
        let repo = Repo::new();
        repo.empty_commit("feat(x): one commit");

        let r = repo.run(&["--endpoint", &api.uri()]);
        assert!(r.stdout.contains(counted), "{details}: {}", r.show());
        assert_eq!(r.code, Some(code), "{details}: {}", r.show());
    }
}

/// The claim is stored but the edge that records which run made it is
/// refused: the refusal is shown and the exit status is 1.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_provenance_edge_is_reported() {
    let api = MockServer::start().await;
    stub_registration(&api).await;
    stub_submit_ok(&api).await;
    stub_edges(&api, 403).await;
    let repo = Repo::new();
    repo.empty_commit("feat(x): one commit");

    let r = repo.run(&["--endpoint", &api.uri()]);
    assert!(
        r.stdout
            .contains("1 submitted, 0 skipped, 0 failed, 1 total"),
        "{}",
        r.show()
    );
    assert!(
        r.stderr.contains("403") && r.stderr.contains("stub edge"),
        "{}",
        r.show()
    );
    assert_eq!(r.code, Some(1), "{}", r.show());
}

/// A commit that lists no files (an empty commit here; a merge commit in a
/// real history) keeps its last paragraph, and the paragraph is not counted
/// as changed files. A commit with a file still lists it.
#[test]
fn a_commit_without_files_keeps_its_last_paragraph() {
    let repo = Repo::new();
    let message = "feat(x): one commit\n\n**Evidence:**\n- a reason\n\n\
                   **Verification:**\n- first check\n- second check";
    repo.empty_commit(message);
    let r = repo.run(&["--dry-run"]);
    assert_eq!(r.code, Some(0), "{}", r.show());
    assert!(
        r.stdout
            .contains("Evidence: 1 item(s), Verification: 2 item(s)"),
        "{}",
        r.show()
    );
    assert!(r.stdout.contains("Files changed: 0"), "{}", r.show());

    std::fs::write(repo.0.join("a.txt"), "a").unwrap();
    repo.git(&["add", "a.txt"]);
    repo.git(&["commit", "-q", "-m", message]);
    let r = repo.run(&["--dry-run", "--limit", "1"]);
    assert!(
        r.stdout
            .contains("Evidence: 1 item(s), Verification: 2 item(s)")
            && r.stdout.contains("Files changed: 1"),
        "{}",
        r.show()
    );
}

/// Mentioning a claim or a pull request links nothing; only a resolving word
/// directly in front of it does.
#[tokio::test(flavor = "multi_thread")]
async fn only_a_resolving_word_links_a_reference() {
    let api = MockServer::start().await;
    stub_registration(&api).await;
    stub_submit_ok(&api).await;
    stub_edges(&api, 201).await;
    Mock::given(method("GET"))
        .and(path_regex("^/api/v1/claims/.+$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&api)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/claims"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "claims": [
                {"id": Uuid::new_v4(), "content": "filed from PR #7"},
                {"id": Uuid::new_v4(), "content": "filed from PR #8"},
            ],
            "next_cursor": null,
        })))
        .mount(&api)
        .await;
    let (named, mentioned) = (Uuid::new_v4(), Uuid::new_v4());
    let repo = Repo::new();
    repo.empty_commit("feat(x): base");
    repo.empty_commit("feat(x): the change");

    let r = repo.run_pr(
        &format!(
            "Resolves claim {named}.\n\nSee also {mentioned} and #7.\n\
             Not fixed here: #8. Does not resolve {mentioned}."
        ),
        &["--endpoint", &api.uri()],
    );
    assert_eq!(r.code, Some(0), "{}", r.show());
    assert_eq!(resolved(&api).await, vec![named], "{}", r.show());
}

/// Every page of the claims that cite a resolved pull request is read.
#[tokio::test(flavor = "multi_thread")]
async fn every_page_of_citing_claims_is_linked() {
    let api = MockServer::start().await;
    stub_registration(&api).await;
    stub_submit_ok(&api).await;
    stub_edges(&api, 201).await;
    let (first, second) = (Uuid::new_v4(), Uuid::new_v4());
    let page = |id: Uuid, next: serde_json::Value| {
        ResponseTemplate::new(200).set_body_json(json!({
            "claims": [{"id": id, "content": "left open by PR #7"}], "next_cursor": next,
        }))
    };
    Mock::given(method("GET"))
        .and(path("/api/v1/claims"))
        .and(query_param("after", "page-two"))
        .respond_with(page(second, json!(null)))
        .with_priority(1)
        .mount(&api)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/claims"))
        .respond_with(page(first, json!("page-two")))
        .mount(&api)
        .await;
    let repo = Repo::new();
    repo.empty_commit("feat(x): base");
    repo.empty_commit("feat(x): the change");

    let r = repo.run_pr("Fixes #7", &["--endpoint", &api.uri()]);
    assert_eq!(r.code, Some(0), "{}", r.show());
    assert_eq!(resolved(&api).await, vec![first, second], "{}", r.show());
}

/// A lookup the server could not answer is an error, not "no such claim".
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_lookup_fails_the_run() {
    let api = MockServer::start().await;
    stub_registration(&api).await;
    stub_submit_ok(&api).await;
    stub_edges(&api, 201).await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(500).set_body_string("stub lookup broke"))
        .mount(&api)
        .await;
    let repo = Repo::new();
    repo.empty_commit("feat(x): base");
    repo.empty_commit("feat(x): the change");

    for body in [
        "Fixes #7".to_string(),
        format!("Resolves {}", Uuid::new_v4()),
    ] {
        let r = repo.run_pr(&body, &["--endpoint", &api.uri()]);
        assert_eq!(r.code, Some(1), "{body}: {}", r.show());
        assert!(r.stderr.contains("500"), "{body}: {}", r.show());
    }
}

/// An id that is not a claim is dropped, as before.
#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_claim_id_is_dropped() {
    let api = MockServer::start().await;
    stub_registration(&api).await;
    stub_submit_ok(&api).await;
    stub_edges(&api, 201).await;
    let repo = Repo::new();
    repo.empty_commit("feat(x): base");
    repo.empty_commit("feat(x): the change");

    // The stub answers 404 to every route it does not know.
    let r = repo.run_pr(
        &format!("Resolves {}", Uuid::new_v4()),
        &["--endpoint", &api.uri()],
    );
    assert_eq!(r.code, Some(0), "{}", r.show());
    assert!(r.stdout.contains("resolved_links=0"), "{}", r.show());
}

/// The `target_id`s of the `cites` edges the run posted.
async fn cited(api: &MockServer) -> Vec<Uuid> {
    api.received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.method.as_str() == "POST" && r.url.path() == "/api/v1/edges")
        .map(|r| serde_json::from_slice::<serde_json::Value>(&r.body).unwrap())
        .filter(|b| b["relationship"] == "cites")
        .map(|b| b["target_id"].as_str().unwrap().parse().unwrap())
        .collect()
}

/// `GET /api/v1/resolve/prefix` answers `ids` for `prefix`.
async fn stub_prefix(api: &MockServer, prefix: &str, ids: &[Uuid]) {
    let matches: Vec<_> = ids.iter().map(|id| json!({ "id": id })).collect();
    Mock::given(method("GET"))
        .and(path("/api/v1/resolve/prefix"))
        .and(query_param("prefix", prefix))
        .and(query_param("kind", "claim"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"prefix": prefix, "matches": matches, "ambiguous": ids.len() > 1}),
        ))
        .mount(api)
        .await;
}

/// Both modes link a commit to the claims its `Refs:` line names. An id with no
/// answer, a short id with none and one that fits two claims are each
/// reported in the same words, and none of them fails the run.
#[tokio::test(flavor = "multi_thread")]
async fn a_refs_line_links_what_it_names_and_an_unknown_id_is_no_error() {
    let api = MockServer::start().await;
    stub_registration(&api).await;
    stub_submit_ok(&api).await;
    stub_edges(&api, 201).await;
    let (full, short, unknown) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/claims/{full}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&api)
        .await;
    stub_prefix(&api, "0a1b2c3d", &[short]).await;
    stub_prefix(&api, "00000000", &[]).await;
    stub_prefix(&api, "11111111", &[Uuid::new_v4(), Uuid::new_v4()]).await;
    let repo = Repo::new();
    repo.empty_commit("feat(x): base");
    repo.empty_commit(&format!(
        "fix(x): the change\n\n\
         Refs: {full}, backlog 0a1b2c3d, {unknown}, 00000000, 11111111, #12"
    ));

    let endpoint = api.uri();
    let mut seen = 0;
    for mode in ["history", "pr"] {
        let r = if mode == "pr" {
            repo.run_pr("", &["--endpoint", &endpoint])
        } else {
            repo.run(&["--endpoint", &endpoint])
        };
        assert_eq!(r.code, Some(0), "{mode}: {}", r.show());
        let all = cited(&api).await;
        assert_eq!(all[seen..], [full, short], "{mode}: {}", r.show());
        seen = all.len();
        for id in [unknown.to_string().as_str(), "00000000", "11111111"] {
            let line = format!("Refs {id}: names no single claim this caller can read; not linked");
            assert!(r.stderr.contains(&line), "{mode}, {id}: {}", r.show());
        }
        assert!(!r.stderr.contains("#12"), "{mode}: {}", r.show());
    }
}

/// A `Refs:` lookup the server could not answer, or an edge it refused, fails
/// the run in both modes: it is not "no such claim".
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_refs_lookup_or_edge_fails_the_run() {
    for (lookup, broken) in [(500, "stub lookup broke"), (200, "stub edge")] {
        let api = MockServer::start().await;
        stub_registration(&api).await;
        stub_submit_ok(&api).await;
        let id = Uuid::new_v4();
        Mock::given(method("GET"))
            .and(path("/api/v1/resolve/prefix"))
            .respond_with(if lookup == 200 {
                ResponseTemplate::new(200).set_body_json(json!({"matches": [{ "id": id }]}))
            } else {
                ResponseTemplate::new(lookup).set_body_string(broken)
            })
            .mount(&api)
            .await;
        // Every edge but `cites` is accepted.
        Mock::given(method("POST"))
            .and(path("/api/v1/edges"))
            .and(wiremock::matchers::body_partial_json(
                json!({"relationship": "cites"}),
            ))
            .respond_with(ResponseTemplate::new(500).set_body_string(broken))
            .with_priority(1)
            .mount(&api)
            .await;
        stub_edges(&api, 201).await;
        let repo = Repo::new();
        repo.empty_commit("feat(x): base");
        repo.empty_commit("fix(x): the change\n\nRefs: 0a1b2c3d");
        let endpoint = api.uri();
        for r in [
            repo.run(&["--endpoint", &endpoint]),
            repo.run_pr("", &["--endpoint", &endpoint]),
        ] {
            assert_eq!(r.code, Some(1), "{broken}: {}", r.show());
            assert!(r.stderr.contains(broken), "{broken}: {}", r.show());
        }
    }
}

/// A per-author run writes as every git author too: when the server would
/// refuse one, the run names it and sends nothing but the check.
#[tokio::test(flavor = "multi_thread")]
async fn a_per_author_run_with_a_refused_author_writes_nothing() {
    let api = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/agents/author-naming"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "agent_id": null, "verdict": "unbound", "caller_bound": true, "stored": false,
            "commit_claims": {}
        })))
        .with_priority(1)
        .mount(&api)
        .await;
    stub_registration(&api).await;
    stub_submit_ok(&api).await;
    stub_edges(&api, 201).await;
    let repo = Repo::new();
    repo.empty_commit("feat(x): one commit");
    let key = repo.0.join("author.key");
    std::fs::write(&key, "a5".repeat(32)).unwrap();
    restrict(&key);

    let r = repo.run(&[
        "--agent-key",
        "per-author",
        "--author-key-file",
        key.to_str().unwrap(),
        "--endpoint",
        &api.uri(),
    ]);
    assert_eq!(r.code, Some(1), "{}", r.show());
    assert!(
        r.stderr.contains("nothing was written")
            && r.stderr.contains("git author T <t@example.com>"),
        "{}",
        r.show()
    );
    let sent = api.received_requests().await.unwrap();
    assert!(
        !sent.is_empty() && sent.iter().all(|q| q.method.as_str() == "GET"),
        "{}",
        r.show()
    );
}

/// The public keys an operator needs before a live run come from the dry run
/// with the author key file; the live run names the commits it credits to the
/// system agent, without the email. Without the file a dry run shows no key.
#[tokio::test(flavor = "multi_thread")]
async fn a_dry_run_shows_the_authors_keys_and_a_live_run_the_commits_it_credits() {
    let api = MockServer::start().await;
    stub_registration(&api).await;
    stub_submit_ok(&api).await;
    stub_edges(&api, 201).await;
    let repo = Repo::new();
    repo.empty_commit("chore(x): the base");
    repo.empty_commit("feat(x): one commit");

    let dry = repo.run_pr("", &["--dry-run"]);
    assert_eq!(dry.code, Some(0), "{}", dry.show());
    let line = dry
        .stdout
        .lines()
        .find(|l| l.contains("git author T <t@example.com>: public_key "))
        .unwrap_or_else(|| panic!("the author's key is shown: {}", dry.show()));
    let key = line.rsplit(' ').next().unwrap();
    assert_eq!(key.len(), 64, "{line}");

    Mock::given(method("GET"))
        .and(path("/api/v1/agents/author-naming"))
        .and(query_param("public_key", key))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "agent_id": null, "verdict": "unbound", "caller_bound": true, "stored": false,
            "commit_claims": {}
        })))
        .with_priority(1)
        .mount(&api)
        .await;
    let live = repo.run_pr("", &["--endpoint", &api.uri()]);
    assert_eq!(live.code, Some(0), "{}", live.show());
    let notices: Vec<&str> = live
        .stderr
        .lines()
        .filter(|l| l.starts_with("notice: "))
        .collect();
    assert_eq!(notices.len(), 1, "{}", live.show());
    assert!(
        notices[0].contains("goes to the system agent for good")
            && notices[0].contains(key)
            && !notices[0].contains('@'),
        "{}",
        live.show()
    );

    // A commit whose claim the store already has, with the packet's author and
    // content, is neither new nor in question. One that only a retracted claim
    // by another agent names is new.
    let (head, system) = (repo.rev_parse("HEAD"), Uuid::new_v4());
    let content = format!("[feat][x] one commit (commit {})", &head[..12]);
    let answer = |claims: serde_json::Value| {
        ResponseTemplate::new(200).set_body_json(json!({
            "agent_id": system, "verdict": "admitted", "caller_bound": true, "stored": false,
            "commit_claims": claims
        }))
    };
    let naming = || Mock::given(method("GET")).and(path("/api/v1/agents/author-naming"));
    for (by, current) in [(system, true), (Uuid::new_v4(), false)] {
        naming()
            .and(query_param("commit_hashes", &head))
            .respond_with(answer(json!({ &head: [{
                "claim_id": Uuid::new_v4(), "agent_id": by, "is_current": current,
                "first_line": "one commit", "replaced_by": null, "replaced": false,
                "content_hash": blake3::hash(content.as_bytes()).to_hex().to_string()
            }] })))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&api)
            .await;
    }
    naming()
        .respond_with(answer(json!({})))
        .with_priority(2)
        .mount(&api)
        .await;
    let again = repo.run_pr("", &["--endpoint", &api.uri()]);
    assert_eq!(again.code, Some(0), "{}", again.show());
    assert!(!again.stderr.contains("notice: "), "{}", again.show());
    let retracted = repo.run_pr("", &["--endpoint", &api.uri()]);
    assert_eq!(retracted.code, Some(0), "{}", retracted.show());
    assert!(
        retracted.stderr.contains(notices[0]),
        "{}",
        retracted.show()
    );

    let missing = repo.0.join("no-such-file");
    let dry = repo.run_pr(
        "",
        &["--dry-run", "--author-key-file", missing.to_str().unwrap()],
    );
    assert_eq!(dry.code, Some(0), "{}", dry.show());
    assert!(!dry.stdout.contains("public_key"), "{}", dry.show());
}

/// A refused run still names every commit whose author has no linked agent,
/// before the refusal, which lists only the agents it would write as: after a
/// change of the key file that is where an operator sees its own people. A
/// commit whose packet is stored gets no notice, nor does one that a claim
/// names, which the refusal counts. The name is left out when it is the
/// author's address.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_run_names_the_authors_without_a_linked_agent_first() {
    let api = MockServer::start().await;
    let repo = Repo::new();
    repo.empty_commit("chore(x): the base");
    for (name, email) in [
        ("Ada", "ada@example.com"),
        ("Bob at example.com", "bob@example.com"),
        ("Has A Claim", "claimed@example.com"),
        ("Has A Record", "recorded@example.com"),
    ] {
        repo.empty_commit_by(&format!("{name} <{email}>"), &format!("feat(x): by {name}"));
    }
    let answer = |stored: bool, claims: serde_json::Value| {
        ResponseTemplate::new(200).set_body_json(json!({
            "agent_id": null, "verdict": "unbound", "caller_bound": true, "stored": stored,
            "commit_claims": claims
        }))
    };
    let naming = || Mock::given(method("GET")).and(path("/api/v1/agents/author-naming"));
    let agent = Uuid::new_v4();
    let all = ["HEAD~3", "HEAD~2", "HEAD~1", "HEAD"].map(|rev| repo.rev_parse(rev));
    let mut newest_first = all.to_vec();
    newest_first.reverse();
    for order in [all.to_vec(), newest_first] {
        naming()
            .and(query_param("commit_hashes", order.join(",")))
            .respond_with(answer(
                false,
                json!({ &all[2]: [
                {"claim_id": Uuid::new_v4(), "agent_id": agent, "content_hash": "00",
                 "first_line": "x", "is_current": true, "replaced_by": null, "replaced": false},
                {"claim_id": Uuid::new_v4(), "agent_id": agent, "content_hash": "00",
                 "first_line": "x", "is_current": false, "replaced_by": null, "replaced": false}
            ] }),
            ))
            .with_priority(1)
            .mount(&api)
            .await;
    }
    naming()
        .and(query_param("idempotency_key", format!("git:{}", all[3])))
        .respond_with(answer(true, json!({})))
        .with_priority(1)
        .mount(&api)
        .await;
    naming()
        .respond_with(answer(false, json!({})))
        .mount(&api)
        .await;

    let r = repo.run_pr(
        "",
        &["--endpoint", &api.uri(), "--rev-range", "HEAD~4..HEAD"],
    );
    assert_eq!(r.code, Some(1), "{}", r.show());
    let (before, refusal) = r
        .stderr
        .split_once("pr-ingest failed: nothing was written")
        .unwrap_or_else(|| panic!("the run is refused: {}", r.show()));
    assert!(
        refusal.contains("the repository's system agent") && refusal.contains("`notice:` line"),
        "{}",
        r.show()
    );
    assert!(
        refusal.contains("1 claims that name commits of this run need a decision too"),
        "{}",
        r.show()
    );
    let mut notices: Vec<&str> = before
        .lines()
        .filter(|l| l.starts_with("notice: "))
        .collect();
    notices.sort_by_key(|l| l.contains("(name withheld)"));
    assert_eq!(notices.len(), 2, "{}", r.show());
    assert!(
        notices[0].contains(&all[0][..12]) && notices[0].contains("git author Ada (public_key "),
        "{}",
        r.show()
    );
    assert!(
        notices[1].contains(&all[1][..12]) && notices[1].contains("author (name withheld) ("),
        "{}",
        r.show()
    );
    assert!(!before.contains("example.com"), "{}", r.show());
}

/// The server takes 100 commits at a time, and a claim that names the 101st
/// stops the run as one that names the first does. The refusal starts with what
/// to do, lists a bounded number of the claims and counts all of them, so that
/// it fits the 8,000 characters the reconciler's log keeps.
#[tokio::test(flavor = "multi_thread")]
async fn a_long_run_is_asked_about_whole_and_refused_in_a_message_that_fits_a_log() {
    let api = MockServer::start().await;
    let repo = Repo::new();
    repo.empty_commit("chore(x): the base");
    for n in 0..101 {
        repo.empty_commit(&format!("feat(x): change {n} {}", "x".repeat(100)));
    }
    Mock::given(method("GET"))
        .and(path("/api/v1/agents/author-naming"))
        .respond_with(|req: &wiremock::Request| {
            let named: serde_json::Map<String, serde_json::Value> = req
                .url
                .query_pairs()
                .filter(|(key, _)| key == "commit_hashes")
                .flat_map(|(_, list)| list.split(',').map(String::from).collect::<Vec<_>>())
                .map(|sha| {
                    let claim = json!([{
                        "claim_id": Uuid::new_v4(), "agent_id": Uuid::new_v4(),
                        "content_hash": "00", "first_line": "y".repeat(200),
                        "is_current": true, "replaced_by": null, "replaced": false
                    }]);
                    (sha, claim)
                })
                .collect();
            if named.len() > 100 {
                return ResponseTemplate::new(400);
            }
            ResponseTemplate::new(200).set_body_json(json!({
                "agent_id": Uuid::new_v4(), "verdict": "admitted", "caller_bound": true,
                "stored": false, "commit_claims": named
            }))
        })
        .mount(&api)
        .await;
    let r = repo.run_pr(
        "",
        &["--endpoint", &api.uri(), "--rev-range", "HEAD~101..HEAD"],
    );
    assert_eq!(r.code, Some(1), "{}", r.show());
    assert!(!r.stderr.contains("notice: "), "{}", r.show());
    let refusal = r
        .stderr
        .split_once("pr-ingest failed: ")
        .unwrap_or_else(|| panic!("the run is refused: {}", r.show()))
        .1;
    assert!(
        refusal.starts_with("nothing was written: 101 claims name commits of this run"),
        "{}",
        r.show()
    );
    assert_eq!(refusal.matches("\n  - ").count(), 10, "{}", r.show());
    assert!(
        refusal.trim_end().ends_with("\nand 91 more of 101"),
        "{}",
        r.show()
    );
    assert!(refusal.len() < 7_900, "{}: {}", refusal.len(), r.show());
}

/// One commit cannot be given two claims, in whatever case its hash is written.
/// The same claim twice is one confirmation, and two commits may have one each.
#[test]
fn a_commit_is_confirmed_with_one_claim() {
    let repo = Repo::new();
    let (one, other) = (Uuid::new_v4(), Uuid::new_v4());
    let run = |confirmed: &[String]| {
        let mut args = vec!["--dry-run"];
        for pair in confirmed {
            args.extend(["--commit-claim", pair]);
        }
        repo.empty_commit("feat(x): one more");
        repo.run(&args)
    };
    let sha = "ab".repeat(20);
    let r = run(&[
        format!("{sha}={one}"),
        format!("{}={other}", sha.to_uppercase()),
    ]);
    assert_eq!(r.code, Some(1), "{}", r.show());
    assert!(
        r.stderr.contains(&format!(
            "gives commit {sha} two claims, {one} and {other}: "
        )),
        "{}",
        r.show()
    );
    for confirmed in [
        [format!("{sha}={one}"), format!("{sha}={one}")],
        [
            format!("{sha}={one}"),
            format!("{}={other}", "cd".repeat(20)),
        ],
    ] {
        let r = run(&confirmed);
        assert_eq!(r.code, Some(0), "{}", r.show());
    }
}

/// A claim that names a commit and was replaced by one the token does not write
/// cannot be confirmed, so the run stores the commit and says that it passed the
/// claim over. It says nothing about a retracted claim, or once the token has a
/// record of the commit.
#[tokio::test(flavor = "multi_thread")]
async fn a_claim_replaced_by_one_the_token_does_not_write_is_reported() {
    let api = MockServer::start().await;
    let repo = Repo::new();
    repo.empty_commit("chore(x): the base");
    for header in ["replaced", "retracted", "stored"] {
        repo.empty_commit(&format!("feat(x): {header}"));
    }
    let shas = ["HEAD~2", "HEAD~1", "HEAD"].map(|rev| repo.rev_parse(rev));
    let claims = [Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()];
    let named: serde_json::Map<String, serde_json::Value> = (0..3)
        .map(|n| {
            let claim = json!([{
                "claim_id": claims[n], "agent_id": Uuid::new_v4(), "content_hash": "00",
                "first_line": "a line", "is_current": false, "replaced_by": null,
                "replaced": n != 1
            }]);
            (shas[n].clone(), claim)
        })
        .collect();
    let stored = format!("git:{}", shas[2]);
    Mock::given(method("GET"))
        .and(path("/api/v1/agents/author-naming"))
        .respond_with(move |req: &wiremock::Request| {
            let asked = |key: &str, value: Option<&str>| {
                req.url
                    .query_pairs()
                    .any(|(k, v)| k == key && value.is_none_or(|value| v == value))
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "agent_id": Uuid::new_v4(), "verdict": "admitted", "caller_bound": true,
                "stored": asked("idempotency_key", Some(&stored)),
                "commit_claims": if asked("commit_hashes", None) {
                    json!(named)
                } else {
                    json!({})
                }
            }))
        })
        .with_priority(1)
        .mount(&api)
        .await;
    stub_registration(&api).await;
    stub_submit_ok(&api).await;
    stub_edges(&api, 201).await;
    let r = repo.run_pr(
        "",
        &["--endpoint", &api.uri(), "--rev-range", "HEAD~3..HEAD"],
    );
    assert_eq!(r.code, Some(0), "{}", r.show());
    let notices: Vec<&str> = r
        .stderr
        .lines()
        .filter(|l| l.starts_with("notice: "))
        .collect();
    assert_eq!(notices.len(), 1, "{}", r.show());
    assert!(
        notices[0].contains(&format!(
            "commit {} is also named by claim {}",
            &shas[0][..12],
            claims[0]
        )) && notices[0].contains("not by a current claim that this token writes"),
        "{}",
        r.show()
    );
}

/// A commit named by both kinds of claim that nobody can confirm: one replaced by
/// a claim the token does not write, which alone stops nothing, and one that is
/// not committed. The second stops the run before its first write, in either
/// order; the first is still reported, and is not listed as one to settle.
#[tokio::test(flavor = "multi_thread")]
async fn a_replaced_claim_does_not_hide_one_that_is_not_committed() {
    for (state, why) in [
        ("candidate", "waits for review"),
        ("rejected", "was rejected in review"),
    ] {
        for replaced_first in [true, false] {
            let api = MockServer::start().await;
            let repo = Repo::new();
            repo.empty_commit("chore(x): the base");
            repo.empty_commit("feat(x): one commit");
            let sha = repo.rev_parse("HEAD");
            let (replaced, reviewed) = (Uuid::new_v4(), Uuid::new_v4());
            let mut named = [
                json!({"claim_id": replaced, "agent_id": Uuid::new_v4(), "content_hash": "00",
                       "first_line": "a line", "is_current": false, "replaced_by": null,
                       "replaced": true}),
                json!({"claim_id": reviewed, "agent_id": Uuid::new_v4(), "content_hash": "00",
                       "first_line": "a line", "candidate_state": state, "is_current": true,
                       "replaced_by": null, "replaced": false}),
            ];
            if !replaced_first {
                named.reverse();
            }
            let answer = json!({
                "agent_id": Uuid::new_v4(), "verdict": "admitted", "caller_bound": true,
                "stored": false, "commit_claims": { &sha: named }
            });
            Mock::given(method("GET"))
                .and(path("/api/v1/agents/author-naming"))
                .respond_with(ResponseTemplate::new(200).set_body_json(answer))
                .with_priority(1)
                .mount(&api)
                .await;
            stub_registration(&api).await;
            stub_submit_ok(&api).await;
            stub_edges(&api, 201).await;
            let r = repo.run_pr("", &["--endpoint", &api.uri()]);
            let shown = format!("{state}, replaced first {replaced_first}: {}", r.show());
            assert_eq!(r.code, Some(1), "{shown}");
            let writes = api.received_requests().await.expect("the requests");
            assert!(
                writes.iter().all(|w| w.method.as_str() == "GET"),
                "a write: {shown}"
            );
            assert!(r.stderr.contains("1 claims name commits"), "{shown}");
            assert!(
                r.stderr
                    .lines()
                    .any(|l| l.contains(&format!("  - {sha}: claim {reviewed}"))
                        && l.contains(why)),
                "{shown}"
            );
            let of_replaced: Vec<&str> = r
                .stderr
                .lines()
                .filter(|l| l.contains(&replaced.to_string()))
                .collect();
            assert!(
                matches!(of_replaced[..], [one] if one.starts_with("notice: ")),
                "{shown}"
            );
        }
    }
}

/// A packet the server refuses after the first writes is named by its commit.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_refusal_names_the_commit() {
    let api = MockServer::start().await;
    let repo = Repo::new();
    repo.empty_commit("chore(x): the base");
    repo.empty_commit("feat(x): the first");
    repo.empty_commit("feat(x): the second");
    let shas = ["HEAD~1", "HEAD"].map(|rev| repo.rev_parse(rev));
    let key = format!("git:{}", shas[1]);
    Mock::given(method("POST"))
        .and(path("/api/v1/submit/packet"))
        .respond_with(move |req: &wiremock::Request| {
            let packet: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            if packet["claim"]["idempotency_key"] == json!(key) {
                return ResponseTemplate::new(409).set_body_json(json!({ "error": "Conflict" }));
            }
            ResponseTemplate::new(200).set_body_json(json!({
                "claim_id": Uuid::new_v4(), "truth_value": 0.5, "was_duplicate": false
            }))
        })
        .mount(&api)
        .await;
    stub_registration(&api).await;
    stub_edges(&api, 201).await;
    let r = repo.run_pr(
        "",
        &["--endpoint", &api.uri(), "--rev-range", "HEAD~2..HEAD"],
    );
    assert_eq!(r.code, Some(1), "{}", r.show());
    assert!(
        r.stderr
            .contains(&format!("pr-ingest failed: commit {}: submit 409", shas[1])),
        "{}",
        r.show()
    );
    assert!(!r.stderr.contains(&shas[0]), "{}", r.show());
}
