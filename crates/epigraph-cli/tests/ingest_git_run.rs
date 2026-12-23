//! `ingest_git`, driven as the real binary on a scratch repository against a
//! stub API: which references of a pull request it links.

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

/// The routes both modes write to, except the ones a test mounts itself.
async fn stub_registration(api: &MockServer) {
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
