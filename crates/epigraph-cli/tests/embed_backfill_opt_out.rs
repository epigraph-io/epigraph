//! The embedding backfills never select the plan of a workflow that opted out
//! of embedding (backlog ef753ae9).
//!
//! An `ingest_workflow` with `embed: false` sends no plan text to the
//! embedding provider and records the choice on its `workflows` row
//! (`embed_opt_out`, migration 382). Its claims are current and unembedded BY
//! REQUEST, which is exactly the `is_current AND embedding IS NULL` shape the
//! maintenance backfills select on. Before this change `embed_backfill`
//! (claims leg and goal leg) and `epigraph-cli reembed` selected them, so the
//! next backfill sent the plan to the provider anyway.
//!
//! The fixture mirrors what an opted-out ingest writes: the executor writes a
//! `workflow —executes→ claim` edge to EVERY plan claim, at every level, and
//! gives level-2 and level-3 claims a `step_lineage_id`. An `evolve_step` head
//! shares its parent's lineage and has no `executes` edge of its own (the edge
//! stays on the frozen step), so it is in the fixture too. A step of a
//! workflow that did NOT opt out, and a claim no workflow executes, are the
//! calibration: an exclusion that dropped every step, or every claim, fails on
//! them.
//!
//! Each binary run uses `env_clear()` and a temp-dir cwd, as
//! `embed_backfill_workflows.rs` does.

#[path = "viewer_fixture.rs"]
mod viewer_fixture;

use std::process::Command;
use std::sync::Arc;

use epigraph_cli::reembed::{run, ReembedConfig, ReembedTarget};
use epigraph_embeddings::{EmbeddingConfig, MockProvider};
use sqlx::PgPool;
use uuid::Uuid;

const BIN: &str = env!("CARGO_BIN_EXE_embed_backfill");

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Run {
    fn has_line(&self, line: &str) -> bool {
        self.stdout.lines().any(|l| l == line)
    }
}

async fn run_bin(pool: &PgPool, args: &[&str]) -> Run {
    let url = viewer_fixture::database_url_for(pool).await;
    let out = Command::new(BIN)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("DATABASE_URL", &url)
        .env("RUST_LOG", "warn")
        .env("EPIGRAPH_ENV", "test")
        .current_dir(std::env::temp_dir())
        .args(args)
        .output()
        .expect("run embed_backfill");
    Run {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

async fn seed_agent(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (public_key, display_name, agent_type, labels) \
         VALUES (sha256(gen_random_uuid()::text::bytea), 'embed-opt-out-backfill', 'system', \
                 ARRAY['test']) \
         RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("seed agent")
}

/// A `workflows` row with a goal and no goal vector, opted out or not.
async fn seed_workflow(pool: &PgPool, goal: &str, opted_out: bool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, generation, goal, metadata, embed_opt_out) \
         VALUES ($1, $2, 0, $3, '{}'::jsonb, $4)",
    )
    .bind(id)
    .bind(format!("embed-opt-out-backfill-{}", id.simple()))
    .bind(goal)
    .bind(opted_out)
    .execute(pool)
    .await
    .expect("seed workflow");
    id
}

/// A current claim with both vector columns NULL, and the lineage the
/// executor gives a level-2 or level-3 plan claim.
async fn seed_claim(pool: &PgPool, agent: Uuid, content: &str, lineage: Option<Uuid>) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current, \
                             embedding, embedding_3072, step_lineage_id) \
         VALUES ($1, sha256($1::bytea), 0.5, $2, true, NULL, NULL, $3) \
         RETURNING id",
    )
    .bind(content)
    .bind(agent)
    .bind(lineage)
    .fetch_one(pool)
    .await
    .expect("seed claim")
}

async fn executes(pool: &PgPool, workflow: Uuid, claim: Uuid) {
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, 'workflow', $3, 'claim', 'executes')",
    )
    .bind(Uuid::new_v4())
    .bind(workflow)
    .bind(claim)
    .execute(pool)
    .await
    .expect("seed executes edge");
}

struct Fixture {
    opted_out_workflow: Uuid,
    control_workflow: Uuid,
    /// Every claim of the opted-out plan, including the evolved head.
    opted_out_claims: Vec<Uuid>,
    /// The other workflow's step and a claim no workflow executes.
    owed_claims: Vec<Uuid>,
}

async fn seed(pool: &PgPool) -> Fixture {
    let agent = seed_agent(pool).await;

    let opted_out_workflow = seed_workflow(pool, "private plan goal text", true).await;
    let step_lineage = Uuid::new_v4();
    let thesis = seed_claim(pool, agent, "private plan thesis", None).await;
    let step = seed_claim(pool, agent, "private plan step", Some(step_lineage)).await;
    let operation = seed_claim(pool, agent, "private plan operation", Some(Uuid::new_v4())).await;
    for claim in [thesis, step, operation] {
        executes(pool, opted_out_workflow, claim).await;
    }
    // `evolve_step`'s head: same lineage as the step, no `executes` edge.
    let evolved = seed_claim(
        pool,
        agent,
        "private plan step, evolved",
        Some(step_lineage),
    )
    .await;

    let control_workflow = seed_workflow(pool, "public plan goal text", false).await;
    let control_step = seed_claim(pool, agent, "public plan step", Some(Uuid::new_v4())).await;
    executes(pool, control_workflow, control_step).await;
    let standalone = seed_claim(pool, agent, "a claim no workflow executes", None).await;

    Fixture {
        opted_out_workflow,
        control_workflow,
        opted_out_claims: vec![thesis, step, operation, evolved],
        owed_claims: vec![control_step, standalone],
    }
}

async fn has(pool: &PgPool, column: &str, id: Uuid) -> bool {
    sqlx::query_scalar(&format!(
        "SELECT {column} IS NOT NULL FROM claims WHERE id = $1"
    ))
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("read vector column")
}

async fn has_goal(pool: &PgPool, id: Uuid) -> bool {
    sqlx::query_scalar("SELECT goal_embedding IS NOT NULL FROM workflows WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read goal_embedding")
}

/// The backfill cohort: a dry run counts the owed claims and the control
/// workflow's goal, and none of the opted-out plan.
#[sqlx::test(migrations = "../../migrations")]
async fn the_backfill_dry_run_selects_none_of_an_opted_out_plan(pool: PgPool) {
    let _fixture = seed(&pool).await;

    let run = run_bin(&pool, &["--dry-run"]).await;
    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    assert!(
        run.has_line("embed_backfill: 2 claims need embeddings"),
        "the cohort is the other workflow's step and the unexecuted claim, not the 4 \
         claims of the opted-out plan; stdout: {}",
        run.stdout
    );
    assert!(
        run.has_line("embed_backfill: 1 workflows need goal embeddings"),
        "the opted-out workflow's goal is not in the goal leg; stdout: {}",
        run.stdout
    );
}

/// A real run writes no vector onto the opted-out plan or its goal, and still
/// embeds what is owed.
#[sqlx::test(migrations = "../../migrations")]
async fn the_backfill_embeds_nothing_of_an_opted_out_plan(pool: PgPool) {
    let f = seed(&pool).await;

    let run = run_bin(&pool, &["--allow-mock", "--limit", "50"]).await;
    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);

    for id in &f.owed_claims {
        assert!(
            has(&pool, "embedding", *id).await,
            "CALIBRATION: an owed claim is embedded; stdout: {}",
            run.stdout
        );
    }
    assert!(
        has_goal(&pool, f.control_workflow).await,
        "CALIBRATION: the other workflow's goal is embedded"
    );
    for id in &f.opted_out_claims {
        assert!(
            !has(&pool, "embedding", *id).await,
            "claim {id} of the opted-out plan was embedded"
        );
    }
    assert!(
        !has_goal(&pool, f.opted_out_workflow).await,
        "the opted-out workflow's goal was embedded"
    );
}

/// `epigraph-cli reembed --target claims` (the `embedding_3072` writer) sends
/// none of the opted-out plan to its provider either.
#[sqlx::test(migrations = "../../migrations")]
async fn reembed_writes_nothing_of_an_opted_out_plan(pool: PgPool) {
    let f = seed(&pool).await;

    let summary = run(
        &pool,
        ReembedConfig {
            target: ReembedTarget::Claims,
            batch_size: 50,
            embedding_provider: Arc::new(MockProvider::new(EmbeddingConfig::openai(3072))),
            checkpoint_path: None,
        },
    )
    .await
    .expect("reembed run");

    for id in &f.owed_claims {
        assert!(
            has(&pool, "embedding_3072", *id).await,
            "CALIBRATION: an owed claim is re-embedded"
        );
    }
    for id in &f.opted_out_claims {
        assert!(
            !has(&pool, "embedding_3072", *id).await,
            "claim {id} of the opted-out plan was re-embedded"
        );
    }
    assert_eq!(
        summary.rows_written,
        f.owed_claims.len(),
        "exactly the owed claims are written"
    );
}
