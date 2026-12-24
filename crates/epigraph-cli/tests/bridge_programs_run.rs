//! `rerank_bridges`, `bridge_component` and `bridge_sweep`, driven as the real
//! binaries: which claims they propose to the model, and what their exit
//! status and report say when a model call or an edge write failed.
//!
//! No model is reached: `--provider mock` answers with an empty list, without a
//! network call, and the failing provider is the built-in Anthropic client behind an
//! HTTPS proxy address nothing listens on.

#![cfg(feature = "genai")]

mod viewer_fixture;

use std::process::Command;

use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture as fixture;

const RERANK: &str = env!("CARGO_BIN_EXE_rerank_bridges");
const COMPONENT: &str = env!("CARGO_BIN_EXE_bridge_component");
const SWEEP: &str = env!("CARGO_BIN_EXE_bridge_sweep");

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

    /// The JSON report on stdout.
    fn report(&self) -> serde_json::Value {
        serde_json::from_str(&self.stdout).unwrap_or_else(|e| panic!("{e}\n{}", self.show()))
    }
}

fn refusing_address() -> String {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    format!("http://127.0.0.1:{port}")
}

async fn run(pool: &PgPool, bin: &str, args: &[&str]) -> Run {
    let url = fixture::database_url_for(pool).await;
    let out = Command::new(bin)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("DATABASE_URL", &url)
        .env("MAINTENANCE_DATABASE_URL", &url)
        .env("ANTHROPIC_API_KEY", "unused-no-request-leaves")
        .env("HTTPS_PROXY", refusing_address())
        .args(args)
        .current_dir(std::env::temp_dir())
        .output()
        .expect("run the program");
    Run {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// Make `claim` a level-3 atom embedded along `axis`, `jitter` off it.
async fn atom(pool: &PgPool, claim: Uuid, axis: usize, jitter: f32) -> Uuid {
    sqlx::query(
        "UPDATE claims SET properties = COALESCE(properties, '{}'::jsonb) || '{\"level\": 3}' \
          WHERE id = $1",
    )
    .bind(claim)
    .execute(pool)
    .await
    .expect("set level");
    let mut v = vec![0.0f32; 1536];
    v[axis] = 1.0;
    v[axis + 1] = jitter;
    let body: Vec<String> = v.iter().map(f32::to_string).collect();
    fixture::set_claim_embedding(pool, claim, &format!("[{}]", body.join(","))).await;
    claim
}

async fn join(pool: &PgPool, source: Uuid, target: Uuid) {
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'CORROBORATES')",
    )
    .bind(source)
    .bind(target)
    .execute(pool)
    .await
    .expect("join claims");
}

struct Graph {
    /// One public atom, a component of its own.
    small: Uuid,
    /// One atom readable by a group only, a component of its own.
    hidden: Uuid,
    /// The giant component's two atoms like `small`: the nearest is readable by
    /// a group only, the next is public.
    giant_public: Uuid,
}

async fn graph(pool: &PgPool) -> Graph {
    let (agent, group) = fixture::seed_agent_with_group(pool, "bridge-programs").await;
    let small = fixture::seed_public_claim(pool, agent, "small atom").await;
    let hidden = fixture::seed_group_claim(pool, agent, group, "small group atom").await;
    let near = fixture::seed_group_claim(pool, agent, group, "giant group atom").await;
    let giant_public = fixture::seed_public_claim(pool, agent, "giant public atom").await;
    let far = fixture::seed_public_claim(pool, agent, "giant unlike atom").await;
    atom(pool, small, 0, 0.0).await;
    atom(pool, hidden, 0, 0.02).await;
    atom(pool, near, 0, 0.01).await;
    atom(pool, giant_public, 0, 0.3).await;
    atom(pool, far, 10, 0.0).await;
    join(pool, near, giant_public).await;
    join(pool, giant_public, far).await;
    Graph {
        small,
        hidden,
        giant_public,
    }
}

async fn targets_in(pool: &PgPool, table: &serde_json::Value) -> Vec<Uuid> {
    sqlx::query_scalar(&format!(
        "SELECT target_id FROM {}",
        table.as_str().unwrap()
    ))
    .fetch_all(pool)
    .await
    .expect("read the kept candidate table")
}

/// Five claims, all alike but one: of their pairs, only the one between two
/// public claims is a candidate.
#[sqlx::test(migrations = "../../migrations")]
async fn rerank_bridges_evaluates_pairs_of_public_claims(pool: PgPool) {
    graph(&pool).await;
    let r = run(&pool, RERANK, &["--dry-run", "--provider", "mock"]).await;
    assert!(
        r.stdout.contains("Candidates evaluated: 1\n"),
        "{}",
        r.show()
    );
}

/// With one place per source atom, that place goes to the nearest atom that
/// can be proposed, not to a nearer one that cannot.
#[sqlx::test(migrations = "../../migrations")]
async fn bridge_component_gives_its_places_to_public_atoms(pool: PgPool) {
    let g = graph(&pool).await;
    let small = g.small.to_string();
    let args = ["--provider", "mock", "--top-k", "1", "--keep-tables"];
    let r = run(&pool, COMPONENT, &[&[small.as_str()], &args[..]].concat()).await;
    let report = r.report();
    assert_eq!(report["target_size"], 3, "{}", r.show());
    assert_eq!(report["rerank"]["candidates_evaluated"], 1, "{}", r.show());
    assert_eq!(
        targets_in(&pool, &report["candidates_table"]).await,
        vec![g.giant_public]
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn bridge_component_refuses_a_component_without_a_public_atom(pool: PgPool) {
    let g = graph(&pool).await;
    let hidden = g.hidden.to_string();
    let r = run(&pool, COMPONENT, &[&hidden, "--provider", "mock"]).await;
    assert_eq!(r.code, Some(1), "{}", r.show());
    assert!(
        r.stderr.contains("source component has no public, current"),
        "{}",
        r.show()
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn bridge_sweep_gives_its_places_to_public_atoms(pool: PgPool) {
    let g = graph(&pool).await;
    let r = run(
        &pool,
        SWEEP,
        &[
            "--all",
            "--min-component-size",
            "1",
            "--provider",
            "mock",
            "--top-k",
            "1",
            "--keep-tables",
        ],
    )
    .await;
    let report = r.report();
    let components = report["components"].as_array().unwrap();
    assert_eq!(components.len(), 2, "{}", r.show());
    for c in components {
        if c["component_id"] == g.small.to_string() {
            assert_eq!(c["rerank"]["candidates_evaluated"], 1, "{}", r.show());
            assert_eq!(
                targets_in(&pool, &c["candidates_table"]).await,
                vec![g.giant_public]
            );
        } else {
            assert_eq!(c["component_id"], g.hidden.to_string());
            assert_eq!(c["candidates_count"], 0, "{}", r.show());
            assert!(c["rerank"].is_null(), "{}", r.show());
            assert!(
                c["skipped"].as_str().unwrap().contains("no public"),
                "{}",
                r.show()
            );
            assert!(c["error"].is_null(), "{}", r.show());
        }
    }
    // The other component's answer held no verdict.
    assert_eq!(r.code, Some(1), "{}", r.show());
}

/// The report of a run whose every model call failed says so.
fn assert_lost_call(rerank: &serde_json::Value, r: &Run) {
    assert_eq!(rerank["candidates_evaluated"], 1, "{}", r.show());
    assert_eq!(rerank["errors"], 1, "{}", r.show());
    assert_eq!(rerank["complete"], false, "{}", r.show());
    assert_eq!(
        rerank["no_verdict"],
        serde_json::json!({"the LLM call for this batch failed": 1}),
        "{}",
        r.show()
    );
}

/// So does the report of a run whose answer held no verdict. The model gave no
/// reason, so none is reported.
fn assert_empty_answer(rerank: &serde_json::Value, r: &Run) {
    assert_eq!(rerank["errors"], 1, "{}", r.show());
    assert_eq!(rerank["complete"], false, "{}", r.show());
    assert_eq!(rerank["no_verdict"], serde_json::json!({}), "{}", r.show());
    assert_eq!(rerank["batches_lost"], 1, "{}", r.show());
    assert_eq!(r.code, Some(1), "{}", r.show());
}

/// With nothing to propose there is no batch to lose.
#[sqlx::test(migrations = "../../migrations")]
async fn bridge_sweep_exits_zero_when_there_is_nothing_to_propose(pool: PgPool) {
    let hidden = graph(&pool).await.hidden.to_string();
    let args = ["--components", &hidden, "--provider", "mock"];
    let r = run(&pool, SWEEP, &args).await;
    let component = &r.report()["components"][0];
    assert!(component["rerank"].is_null(), "{}", r.show());
    assert!(component["skipped"].is_string(), "{}", r.show());
    assert_eq!(r.code, Some(0), "{}", r.show());
}

#[sqlx::test(migrations = "../../migrations")]
async fn rerank_bridges_exits_non_zero_when_a_model_call_failed(pool: PgPool) {
    graph(&pool).await;
    let r = run(&pool, RERANK, &["--dry-run", "--provider", "anthropic"]).await;
    assert!(r.stdout.contains("Errors:               1"), "{}", r.show());
    assert_eq!(r.code, Some(1), "{}", r.show());

    // An answer that arrived, without a verdict in it.
    let r = run(&pool, RERANK, &["--dry-run", "--provider", "mock"]).await;
    assert!(r.stdout.contains("Batches lost:         1"), "{}", r.show());
    assert_eq!(r.code, Some(1), "{}", r.show());
}

#[sqlx::test(migrations = "../../migrations")]
async fn bridge_component_reports_a_failed_model_call_and_exits_non_zero(pool: PgPool) {
    let small = graph(&pool).await.small.to_string();
    let r = run(&pool, COMPONENT, &[&small, "--provider", "anthropic"]).await;
    assert_eq!(r.code, Some(1), "{}", r.show());
    assert_lost_call(&r.report()["rerank"], &r);

    let r = run(&pool, COMPONENT, &[&small, "--provider", "mock"]).await;
    assert_empty_answer(&r.report()["rerank"], &r);
}

#[sqlx::test(migrations = "../../migrations")]
async fn bridge_sweep_reports_a_failed_model_call_and_exits_non_zero(pool: PgPool) {
    let small = graph(&pool).await.small.to_string();
    let args = ["--components", small.as_str(), "--provider"];
    let r = run(&pool, SWEEP, &[&args[..], &["anthropic"]].concat()).await;
    assert_eq!(r.code, Some(1), "{}", r.show());
    let report = r.report();
    assert!(report["components"][0]["error"].is_null(), "{}", r.show());
    assert_lost_call(&report["components"][0]["rerank"], &r);
}

/// A component whose processing failed (here: no such provider) fails the
/// sweep, after its report.
#[sqlx::test(migrations = "../../migrations")]
async fn bridge_sweep_exits_non_zero_when_a_component_errored(pool: PgPool) {
    let small = graph(&pool).await.small.to_string();
    let args = ["--components", &small, "--provider", "no-such-provider"];
    let r = run(&pool, SWEEP, &args).await;
    let error = r.report()["components"][0]["error"].clone();
    assert!(
        error.as_str().unwrap().contains("no-such-provider"),
        "{}",
        r.show()
    );
    assert_eq!(r.code, Some(1), "{}", r.show());
}
