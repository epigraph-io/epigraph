//! `decompose_claims`, driven as the real binary: a run in which a model call
//! or a plan row failed says so in its exit status, after it has finished the
//! work it could do and printed its report.
//!
//! No model is reached. The failing provider is the built-in Anthropic client
//! behind an HTTPS proxy address nothing listens on, so its request dies
//! before a connection to any API exists.

#[path = "viewer_fixture.rs"]
mod viewer_fixture;

use std::path::PathBuf;
use std::process::Command;

use sqlx::PgPool;
use uuid::Uuid;

const BIN: &str = env!("CARGO_BIN_EXE_decompose_claims");

/// Two sentences, so the `looks_atomic` filter does not skip it.
const TEXT: &str = "The exit-test rotor arm turns freely. Its bearing is a single bond.";

struct Run {
    code: Option<i32>,
    stderr: String,
}

/// A loopback address that refuses connections: bound once, then released.
fn refusing_proxy() -> String {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    format!("http://127.0.0.1:{port}")
}

async fn run(pool: &PgPool, args: &[&str]) -> Run {
    let url = viewer_fixture::database_url_for(pool).await;
    let out = Command::new(BIN)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("DATABASE_URL", &url)
        .env("MAINTENANCE_DATABASE_URL", &url)
        .env("RUST_LOG", "warn")
        .env("EPIGRAPH_TOKEN", "unused-nothing-is-submitted")
        .env("ANTHROPIC_API_KEY", "unused-no-request-leaves")
        .env("HTTPS_PROXY", refusing_proxy())
        .args(args)
        .current_dir(std::env::temp_dir())
        .output()
        .expect("run decompose_claims");
    Run {
        code: out.status.code(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn temp_path(stem: &str) -> PathBuf {
    std::env::temp_dir().join(format!("decompose-exit-{stem}-{}", Uuid::new_v4()))
}

async fn seed_claim(pool: &PgPool, content: &str) -> (Uuid, Uuid) {
    let (agent, _) = viewer_fixture::seed_agent_with_group(pool, "decompose-exit").await;
    let claim = viewer_fixture::seed_public_claim(pool, agent, content).await;
    (claim, agent)
}

fn plan_line(claim: Uuid, agent: Uuid, content: &str) -> String {
    serde_json::json!({
        "kind": "decomposition",
        "claim_id": claim,
        "agent_id": agent,
        "content": content,
        // One atom: applying the line submits nothing, so no API is needed.
        "atoms": [content],
        "generality": [0],
        "model": "exit-test",
    })
    .to_string()
}

/// Every batch's model call fails: the run reports each claim and exits 1,
/// with and without `--plan`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_run_whose_model_calls_failed_exits_non_zero(pool: PgPool) {
    let (claim, _) = seed_claim(&pool, TEXT).await;
    let ids = temp_path("ids");
    std::fs::write(&ids, format!("{claim}\n")).unwrap();
    let ids_s = ids.to_str().unwrap();
    let plan = temp_path("plan");

    let run_args = ["--provider", "anthropic", "--ids-file", ids_s];
    let plan_args = [
        "--provider",
        "anthropic",
        "--ids-file",
        ids_s,
        "--plan",
        plan.to_str().unwrap(),
    ];
    for (args, report) in [
        (&run_args[..], "decompose complete: 0 atoms"),
        (&plan_args[..], "plan: 0 of 1 claims answered"),
    ] {
        let r = run(&pool, args).await;
        assert!(
            r.stderr.contains(&format!("LLM-ERROR {claim}")),
            "{args:?}: the failed claim is named:\n{}",
            r.stderr
        );
        assert!(
            r.stderr.contains(report),
            "{args:?}: the report is still printed:\n{}",
            r.stderr
        );
        assert_eq!(r.code, Some(1), "{args:?}:\n{}", r.stderr);
    }
    std::fs::remove_file(&ids).ok();
    std::fs::remove_file(&plan).ok();
}

/// A plan with one line that still holds and one the graph has moved past:
/// the good line is applied, the other is named, and the exit status is 1.
/// The good line alone exits 0.
#[sqlx::test(migrations = "../../migrations")]
async fn a_plan_with_a_refused_line_applies_the_rest_and_exits_non_zero(pool: PgPool) {
    let (good, agent) = seed_claim(&pool, TEXT).await;
    let edited_text = "The second exit-test part is stiff. It is also light.";
    let edited = viewer_fixture::seed_public_claim(&pool, agent, edited_text).await;

    let plan = temp_path("apply");
    let plan_s = plan.to_str().unwrap().to_string();
    std::fs::write(&plan, plan_line(good, agent, TEXT) + "\n").unwrap();
    let clean = run(&pool, &["--apply-plan", &plan_s]).await;
    assert_eq!(clean.code, Some(0), "{}", clean.stderr);

    std::fs::write(
        &plan,
        format!(
            "{}\n{}\n",
            plan_line(good, agent, TEXT),
            plan_line(
                edited,
                agent,
                "Text the claim no longer has. Two sentences."
            )
        ),
    )
    .unwrap();
    let r = run(&pool, &["--apply-plan", &plan_s]).await;
    assert!(
        r.stderr
            .contains(&format!("REFUSED {edited}: ContentChanged")),
        "{}",
        r.stderr
    );
    assert!(
        r.stderr.contains("apply-plan complete: 1 applied"),
        "the line that holds is still applied:\n{}",
        r.stderr
    );
    assert_eq!(r.code, Some(1), "{}", r.stderr);
    std::fs::remove_file(&plan).ok();
}
