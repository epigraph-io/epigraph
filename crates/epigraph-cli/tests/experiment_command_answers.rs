//! What the `experiment` command answers: `search-methods` reports the outcome
//! of the `method_search` it runs.
//!
//! The real binaries run against the `#[sqlx::test]` database, with both DSN
//! variables set explicitly. No test here reaches a model: the credentials are
//! set empty, which the client factory reads as absent.

mod viewer_fixture;

use sqlx::PgPool;
use std::path::Path;
use std::process::{Command, Output};
use uuid::Uuid;
use viewer_fixture as fixture;

/// Run `experiment` with `path` as its whole `PATH` (where it looks for
/// `method_search`).
fn experiment(url: &str, path: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_experiment"))
        .args(args)
        .env("PATH", path)
        .env("DATABASE_URL", url)
        .env("MAINTENANCE_DATABASE_URL", url)
        .env("CLAUDE_CODE_OAUTH_TOKEN", "")
        .env("ANTHROPIC_API_KEY", "")
        .env("RUST_LOG", "warn")
        .output()
        .expect("spawn experiment")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// The directory of the `method_search` this package builds.
fn built_bins() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_method_search"))
        .parent()
        .expect("the binary is in a directory")
}

/// `search-methods` runs the real `method_search`: a hypothesis without a gap
/// is a success, and one that cannot be read is a failure, not a gap.
#[sqlx::test(migrations = "../../migrations")]
async fn search_methods_runs_method_search(pool: PgPool) {
    let (agent, _group) = fixture::seed_agent_with_group(&pool, "search-methods").await;
    let claim = fixture::seed_public_claim(&pool, agent, "a hypothesis with no experiment").await;
    let url = fixture::database_url_for(&pool).await;

    let out = experiment(&url, built_bins(), &["search-methods", &claim.to_string()]);
    assert!(out.status.success(), "no gap is success: {}", stderr(&out));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("No evidence gaps found"),
        "method_search's own answer reaches the operator"
    );

    let out = experiment(
        &url,
        built_bins(),
        &["search-methods", &Uuid::new_v4().to_string()],
    );
    assert!(!out.status.success(), "an unknown hypothesis is an error");
    assert!(
        stderr(&out).contains("method_search failed") && !stderr(&out).contains("remaining gaps"),
        "a failed run is not reported as a gap: {}",
        stderr(&out)
    );
}

/// Each exit code of `method_search` has its own report. A stub stands in for
/// the program, so every code is reached.
#[cfg(unix)]
#[sqlx::test(migrations = "../../migrations")]
async fn search_methods_tells_a_gap_from_a_failure(pool: PgPool) {
    use std::os::unix::fs::PermissionsExt;
    let url = fixture::database_url_for(&pool).await;
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("stub-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("stub dir");
    for (code, gap) in [(1, false), (2, false), (3, true)] {
        let stub = dir.join("method_search");
        std::fs::write(&stub, format!("#!/bin/sh\nexit {code}\n")).expect("write stub");
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let out = experiment(&url, &dir, &["search-methods", &Uuid::new_v4().to_string()]);
        assert!(!out.status.success(), "exit {code} is not success");
        assert_eq!(
            stderr(&out).contains("remaining gaps"),
            gap,
            "exit {code}: {}",
            stderr(&out)
        );
        assert_eq!(
            stderr(&out).contains("method_search failed"),
            !gap,
            "exit {code}: {}",
            stderr(&out)
        );
    }
    std::fs::remove_dir_all(&dir).expect("remove the stub");
}
