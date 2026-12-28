//! `embed_bridge`, driven as the real binary: which claims it proposes to the
//! model, what it needs before it starts, and what its exit status says.
//!
//! No model is reached: `--provider mock` answers "no relationships" without
//! a network call, and the failing provider is the built-in Anthropic client
//! behind an HTTPS proxy address nothing listens on. What a confirmed
//! relationship does (the request, its token, a refusal) is covered by the
//! binary's own unit tests, which can hand it a canned model answer.

mod viewer_fixture;

use std::process::Command;

use sqlx::PgPool;
use uuid::Uuid;
use viewer_fixture as fixture;

const BIN: &str = env!("CARGO_BIN_EXE_embed_bridge");
const DIM: usize = 1536;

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

fn refusing_address() -> String {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    format!("http://127.0.0.1:{port}")
}

async fn run(pool: &PgPool, args: &[&str], token: Option<&str>) -> Run {
    let url = fixture::database_url_for(pool).await;
    let mut cmd = Command::new(BIN);
    cmd.env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("DATABASE_URL", &url)
        .env("MAINTENANCE_DATABASE_URL", &url)
        .env("API_ENDPOINT", refusing_address())
        .env("ANTHROPIC_API_KEY", "unused-no-request-leaves")
        .env("HTTPS_PROXY", refusing_address())
        .args(args)
        .current_dir(std::env::temp_dir());
    if let Some(t) = token {
        cmd.env("EPIGRAPH_TOKEN", t);
    }
    let out = cmd.output().expect("run embed_bridge");
    Run {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// `axis` set to 1.0 and a small `jitter` beside it: two claims on one axis
/// are far above the 0.80 similarity floor, two on different axes at 0.
fn embedding(axis: usize, jitter: f32) -> String {
    let mut v = vec![0.0f32; DIM];
    v[axis] = 1.0;
    v[axis + 1] = jitter;
    let body: Vec<String> = v.iter().map(f32::to_string).collect();
    format!("[{}]", body.join(","))
}

async fn public(pool: &PgPool, agent: Uuid, text: &str, axis: usize, jitter: f32) -> Uuid {
    let id = fixture::seed_public_claim(pool, agent, text).await;
    fixture::set_claim_embedding(pool, id, &embedding(axis, jitter)).await;
    id
}

/// Two look-alike pairs: both ends public, and one end readable by a group
/// only. Only the first is a candidate. (A retired claim has no embedding,
/// `chk_deprecated_no_embedding`, so it cannot be one.)
#[sqlx::test(migrations = "../../migrations")]
async fn only_public_claims_are_candidates(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "embed-bridge").await;
    public(&pool, agent, "bridge pair one, left", 0, 0.0).await;
    public(&pool, agent, "bridge pair one, right", 0, 0.01).await;

    public(&pool, agent, "bridge pair two, public end", 10, 0.0).await;
    let hidden = fixture::seed_group_claim(&pool, agent, group, "bridge pair two, group end").await;
    fixture::set_claim_embedding(&pool, hidden, &embedding(10, 0.01)).await;

    let r = run(&pool, &["--dry-run", "--provider", "mock"], None).await;
    assert_eq!(r.code, Some(0), "{}", r.show());
    assert!(
        r.stdout.contains("Found 1 candidate pairs"),
        "only the pair of public claims is proposed\n{}",
        r.show()
    );
}

/// A run that would submit edges needs a token, and says so before it reads
/// the corpus or calls a model. An empty token is no token.
#[sqlx::test(migrations = "../../migrations")]
async fn a_live_run_without_a_token_is_refused_up_front(pool: PgPool) {
    for token in [None, Some("")] {
        let r = run(&pool, &["--provider", "mock"], token).await;
        assert_eq!(r.code, Some(1), "{}", r.show());
        assert!(r.stderr.contains("EPIGRAPH_TOKEN"), "{}", r.show());
        assert!(
            !r.stdout.contains("candidate"),
            "refused before the corpus read\n{}",
            r.show()
        );
    }
}

/// A batch whose model call failed was not evaluated: the run exits 1.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_model_call_makes_the_exit_status_non_zero(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "embed-bridge").await;
    public(&pool, agent, "bridge failing call, left", 0, 0.0).await;
    public(&pool, agent, "bridge failing call, right", 0, 0.01).await;

    let r = run(&pool, &["--dry-run", "--provider", "anthropic"], None).await;
    assert!(r.stdout.contains("Found 1 candidate pairs"), "{}", r.show());
    assert_eq!(r.code, Some(1), "{}", r.show());
}

/// Put `claim` in the review state `state` (migration 417), as a stage or a
/// decision leaves it.
async fn set_review_state(pool: &PgPool, claim: Uuid, state: &str) {
    sqlx::raw_sql(&format!(
        "SET session_replication_role = replica; \
         UPDATE claims SET candidate_state = '{state}', \
                candidate_decided_by = CASE WHEN '{state}' = 'rejected' THEN agent_id END, \
                candidate_decided_at = CASE WHEN '{state}' = 'rejected' THEN now() END, \
                candidate_reason = CASE WHEN '{state}' = 'rejected' THEN 'no' END \
          WHERE id = '{claim}'; \
         RESET session_replication_role;"
    ))
    .execute(pool)
    .await
    .expect("set the review state");
}

/// A claim that waits for review, or was rejected, is one end of no candidate
/// pair, on either side; the committed pair is the control.
#[sqlx::test(migrations = "../../migrations")]
async fn only_committed_claims_are_candidates(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "embed-bridge").await;
    public(&pool, agent, "bridge pair one, left", 0, 0.0).await;
    public(&pool, agent, "bridge pair one, right", 0, 0.01).await;
    for (i, (state, first)) in [
        ("candidate", true),
        ("candidate", false),
        ("rejected", true),
        ("rejected", false),
    ]
    .into_iter()
    .enumerate()
    {
        let axis = 10 * (i + 1);
        let mut pair = [
            public(
                &pool,
                agent,
                &format!("bridge pair {axis}, left"),
                axis,
                0.0,
            )
            .await,
            public(
                &pool,
                agent,
                &format!("bridge pair {axis}, right"),
                axis,
                0.01,
            )
            .await,
        ];
        // The query orders a pair by id: hold each side in turn.
        pair.sort();
        set_review_state(&pool, pair[usize::from(!first)], state).await;
    }
    let r = run(&pool, &["--dry-run", "--provider", "mock"], None).await;
    assert_eq!(r.code, Some(0), "{}", r.show());
    assert!(r.stdout.contains("Found 1 candidate pairs"), "{}", r.show());
}
