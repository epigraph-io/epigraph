//! What the `experiment` command answers: `search-methods` reports the outcome
//! of the `method_search` it runs, `analyze` takes one of two directions, and
//! `start` says whether an experiment was started.
//!
//! The real binaries run against the `#[sqlx::test]` database, with both DSN
//! variables set explicitly (the maintenance one to nothing). No test here reaches a model: the credentials are
//! set empty, which the client factory reads as absent.

mod viewer_fixture;

use sqlx::PgPool;
use std::path::Path;
use std::process::{Command, Output};
use uuid::Uuid;
use viewer_fixture as fixture;

/// Run `experiment` as `agent` (named by its flag) with `path` as its whole
/// `PATH` (where it looks for `method_search`) and no maintenance DSN.
fn experiment(url: &str, agent: Uuid, path: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_experiment"))
        .arg("--agent-id")
        .arg(agent.to_string())
        .args(args)
        .env("PATH", path)
        .env_remove("EPIGRAPH_AGENT_ID")
        .env("DATABASE_URL", url)
        .env("MAINTENANCE_DATABASE_URL", "")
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

async fn seed_experiment(pool: &PgPool, agent: Uuid, claim: Uuid, status: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO experiments (hypothesis_id, created_by, status) \
         VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(claim)
    .bind(agent)
    .bind(status)
    .fetch_one(pool)
    .await
    .expect("seed experiment")
}

/// `search-methods` runs the real `method_search`: a hypothesis without a gap
/// is a success, and one that cannot be read is a failure, not a gap. The agent
/// is named by the flag alone, so `experiment` must pass it on, and there is no
/// maintenance DSN to fall back on.
#[sqlx::test(migrations = "../../migrations")]
async fn search_methods_runs_method_search(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "search-methods").await;
    let claim =
        fixture::seed_owned_public_claim(&pool, agent, group, "a hypothesis with no experiment")
            .await;
    let url = fixture::database_url_for(&pool).await;

    let out = experiment(
        &url,
        agent,
        built_bins(),
        &["search-methods", &claim.to_string()],
    );
    assert!(out.status.success(), "no gap is success: {}", stderr(&out));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("No evidence gaps found"),
        "method_search's own answer reaches the operator"
    );

    let out = experiment(
        &url,
        agent,
        built_bins(),
        &["search-methods", &Uuid::new_v4().to_string()],
    );
    assert!(!out.status.success(), "an unknown hypothesis is an error");
    assert!(
        stderr(&out).contains("not found") && !stderr(&out).contains("remaining gaps"),
        "an unknown hypothesis is not reported as a gap: {}",
        stderr(&out)
    );
}

/// Each exit code of `method_search` has its own report. A stub stands in for
/// the program, so every code is reached.
#[cfg(unix)]
#[sqlx::test(migrations = "../../migrations")]
async fn search_methods_tells_a_gap_from_a_failure(pool: PgPool) {
    use std::os::unix::fs::PermissionsExt;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "stub").await;
    let claim = fixture::seed_owned_public_claim(&pool, agent, group, "a stubbed one").await;
    let url = fixture::database_url_for(&pool).await;
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("stub-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("stub dir");
    for (code, gap) in [(1, false), (2, false), (3, true)] {
        let stub = dir.join("method_search");
        std::fs::write(&stub, format!("#!/bin/sh\nexit {code}\n")).expect("write stub");
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let out = experiment(&url, agent, &dir, &["search-methods", &claim.to_string()]);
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

/// `analyze` files evidence for `supports` and `refutes` only; any other
/// spelling is refused and nothing is written.
#[sqlx::test(migrations = "../../migrations")]
async fn analyze_refuses_a_direction_it_does_not_know(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "direction").await;
    let claim =
        fixture::seed_owned_public_claim(&pool, agent, group, "a hypothesis with a direction")
            .await;
    sqlx::query(
        "INSERT INTO frames (name, hypotheses) \
         VALUES ('hypothesis_assessment', ARRAY['true','false']::text[]) ON CONFLICT DO NOTHING",
    )
    .execute(&pool)
    .await
    .expect("seed frame");
    let run = seed_experiment(&pool, agent, claim, "collecting").await;
    let result: Uuid = sqlx::query_scalar(
        "INSERT INTO experiment_results (experiment_id, data_source, raw_measurements, measurement_count) \
         VALUES ($1, 'instrument', $2, 1) RETURNING id",
    )
    .bind(run)
    .bind(serde_json::json!([{"value": 1.2, "random_error": 0.05, "systematic_error": 0.02}]))
    .fetch_one(&pool)
    .await
    .expect("seed result");
    let url = fixture::database_url_for(&pool).await;
    let analyze = |direction: &str| {
        experiment(
            &url,
            agent,
            built_bins(),
            &[
                "analyze",
                &result.to_string(),
                "--direction",
                direction,
                "--agent-id",
                &agent.to_string(),
            ],
        )
    };
    let written = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT (SELECT count(*) FROM analyses WHERE agent_id = $1) \
                  + (SELECT count(*) FROM evidence WHERE claim_id = $2) \
                  + (SELECT count(*) FROM mass_functions WHERE claim_id = $2)",
        )
        .bind(agent)
        .bind(claim)
        .fetch_one(&pool)
        .await
        .expect("count what an analyze writes")
    };

    for direction in ["Supports", "support", "SUPPORTS", "for", ""] {
        let out = analyze(direction);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{direction:?} is a usage error: {}",
            stderr(&out)
        );
        assert_eq!(written().await, 0, "{direction:?} writes nothing");
    }
    let out = analyze("supports");
    assert!(
        out.status.success(),
        "calibration: `supports` is analyzed: {}",
        stderr(&out)
    );
    assert_eq!(
        written().await,
        3,
        "one analysis, one evidence row, one BBA"
    );
}

/// `start` starts a designed experiment. An unknown one and one that is past
/// running are refused, and the row is left as it was.
#[sqlx::test(migrations = "../../migrations")]
async fn start_refuses_what_it_cannot_start(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "start").await;
    let claim =
        fixture::seed_owned_public_claim(&pool, agent, group, "a hypothesis to start on").await;
    let url = fixture::database_url_for(&pool).await;
    let start = |id: Uuid| experiment(&url, agent, built_bins(), &["start", &id.to_string()]);
    let row = |id: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, (String, Option<chrono::DateTime<chrono::Utc>>)>(
                "SELECT status, started_at FROM experiments WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("read the experiment")
        }
    };

    let unknown = Uuid::new_v4();
    let out = start(unknown);
    assert!(!out.status.success(), "an unknown experiment is refused");
    assert!(stderr(&out).contains("not found"), "{}", stderr(&out));

    for status in ["collecting", "analyzing", "complete", "failed"] {
        let id = seed_experiment(&pool, agent, claim, status).await;
        let out = start(id);
        assert!(!out.status.success(), "a {status} experiment is refused");
        assert!(stderr(&out).contains(status), "{}", stderr(&out));
        assert_eq!(row(id).await, (status.to_string(), None), "unchanged");
    }

    let id = seed_experiment(&pool, agent, claim, "designed").await;
    let out = start(id);
    assert!(out.status.success(), "a designed one: {}", stderr(&out));
    let started = row(id).await;
    assert_eq!(started.0, "running");
    assert!(started.1.is_some(), "the start time is recorded");
    let out = start(id);
    assert!(out.status.success(), "again: {}", stderr(&out));
    assert_eq!(
        row(id).await,
        started,
        "a repeat keeps the first start time"
    );
}

/// `design --llm` hands `protocol_gen` its own agent, and `--output` and
/// `--overwrite` only when the operator gave them. A stub that prints its arguments stands in.
#[cfg(unix)]
#[sqlx::test(migrations = "../../migrations")]
async fn design_passes_on_only_the_options_given(pool: PgPool) {
    use std::os::unix::fs::PermissionsExt;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "stub").await;
    let claim = fixture::seed_owned_public_claim(&pool, agent, group, "a stubbed one").await;
    let url = fixture::database_url_for(&pool).await;
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("stub-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("stub dir");
    let stub = dir.join("protocol_gen");
    std::fs::write(&stub, "#!/bin/sh\necho \"$@\"\n").expect("write stub");
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let id = claim.to_string();
    let runs_as = agent.to_string();
    let design = ["design", id.as_str(), "--llm"];
    for extra in [
        &[][..],
        &["--output", "p.md"][..],
        &["--output", "p.md", "--overwrite"][..],
    ] {
        let out = experiment(&url, agent, &dir, &[&design[..], extra].concat());
        assert!(out.status.success(), "{}", stderr(&out));
        let mut expected = vec![id.as_str(), "--agent-id", runs_as.as_str()];
        expected.extend(extra);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            expected.join(" ")
        );
    }
    std::fs::remove_dir_all(&dir).expect("remove the stub");
}
