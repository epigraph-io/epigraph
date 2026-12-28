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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use epigraph_cli::embed_backfill::{backfill_claims, backfill_workflow_goal_embeddings};
use epigraph_cli::reembed::{run, ReembedConfig, ReembedTarget};
use epigraph_db::{ClaimRepository, WorkflowRepository};
use epigraph_embeddings::{
    EmbeddingConfig, EmbeddingError, EmbeddingService, MockProvider, TokenUsage,
};
use sqlx::{PgPool, Row};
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
            send_held: Vec::new(),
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

/// A provider that, on its first batch, makes `victim` a claim of an
/// opted-out plan (an `executes` edge from `workflow`), between reembed's
/// fetch and its write.
struct OptsOutMidBatch {
    inner: MockProvider,
    pool: PgPool,
    workflow: Uuid,
    victim: Uuid,
    fired: AtomicBool,
}

#[async_trait]
impl EmbeddingService for OptsOutMidBatch {
    async fn generate(&self, text: &str) -> Result<Vec<f32>, EmbeddingError> {
        self.inner.generate(text).await
    }

    async fn batch_generate(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>, EmbeddingError> {
        if !self.fired.swap(true, Ordering::SeqCst) {
            executes(&self.pool, self.workflow, self.victim).await;
        }
        self.inner.batch_generate(texts).await
    }

    fn dimension(&self) -> usize {
        self.inner.dimension()
    }

    fn token_usage(&self) -> TokenUsage {
        self.inner.token_usage()
    }

    fn reset_token_usage(&self) {
        self.inner.reset_token_usage();
    }

    async fn health_check(&self) -> Result<(), EmbeddingError> {
        self.inner.health_check().await
    }
}

/// reembed re-checks the opt-out in its UPDATE, not only in its fetch: a
/// claim that joins an opted-out plan while its batch is at the provider gets
/// no `embedding_3072`, and the run still writes the rest of the batch.
#[sqlx::test(migrations = "../../migrations")]
async fn reembed_rechecks_the_opt_out_at_write_time(pool: PgPool) {
    let f = seed(&pool).await;
    // The control step joins the opted-out plan during the provider call.
    let victim = f.owed_claims[0];
    let provider = Arc::new(OptsOutMidBatch {
        inner: MockProvider::new(EmbeddingConfig::openai(3072)),
        pool: pool.clone(),
        workflow: f.opted_out_workflow,
        victim,
        fired: AtomicBool::new(false),
    });

    let summary = run(
        &pool,
        ReembedConfig {
            target: ReembedTarget::Claims,
            batch_size: 50,
            embedding_provider: provider,
            checkpoint_path: None,
            send_held: Vec::new(),
        },
    )
    .await
    .expect("reembed run");

    assert!(
        !has(&pool, "embedding_3072", victim).await,
        "a claim that joined an opted-out plan during the provider call was written"
    );
    assert!(
        has(&pool, "embedding_3072", f.owed_claims[1]).await,
        "CALIBRATION: the rest of the batch is written"
    );
    assert_eq!(
        summary.rows_written, 1,
        "only the still-owed claim is written"
    );
}

/// A provider that records what it is sent and runs `sql` during its first
/// request.
struct ChangesRowsOnce {
    pool: PgPool,
    sql: std::sync::Mutex<Vec<String>>,
    sent: std::sync::Mutex<Vec<String>>,
}

#[async_trait]
impl EmbeddingService for ChangesRowsOnce {
    async fn generate(&self, text: &str) -> Result<Vec<f32>, EmbeddingError> {
        self.sent.lock().expect("sent").push(text.to_string());
        let sql = std::mem::take(&mut *self.sql.lock().expect("sql"));
        for statement in sql {
            sqlx::query(&statement)
                .execute(&self.pool)
                .await
                .expect("change the row");
        }
        Ok(vec![0.01; 1536])
    }

    async fn batch_generate(&self, _texts: &[&str]) -> Result<Vec<Vec<f32>>, EmbeddingError> {
        unreachable!("the backfill sends one text at a time")
    }

    fn dimension(&self) -> usize {
        1536
    }

    fn token_usage(&self) -> TokenUsage {
        TokenUsage::default()
    }

    fn reset_token_usage(&self) {}

    async fn health_check(&self) -> Result<(), EmbeddingError> {
        Ok(())
    }
}

/// Both legs read each text just before they send it: a claim retired, sealed,
/// marked as telemetry or opted out after the selection, and a goal opted out
/// or filled by another writer after it, are not sent. They count as neither
/// written nor failed, so they do not make the run exit 2.
#[sqlx::test(migrations = "../../migrations")]
async fn the_backfill_does_not_send_what_changed_after_the_selection(pool: PgPool) {
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "backfill-turn").await;
    let opted_out = seed_workflow(&pool, "opted-out goal", true).await;
    let mut claims = Vec::new();
    for text in ["first", "retired", "telemetry", "opted out", "sealed"] {
        claims.push(viewer_fixture::seed_group_claim(&pool, agent, group, text).await);
    }
    let (_scoped, viewer) = viewer_fixture::bypass(&pool).await;
    let rows = ClaimRepository::find_claims_needing_embeddings(&pool, &viewer, &[], 100)
        .await
        .expect("select claims");
    assert_eq!(rows.len(), 5, "CALIBRATION: all five are owed a vector");
    let provider = ChangesRowsOnce {
        pool: pool.clone(),
        sql: std::sync::Mutex::new(vec![
            format!(
                "UPDATE claims SET is_current = false WHERE id = '{}'",
                claims[1]
            ),
            format!(
                "UPDATE claims SET labels = ARRAY['telemetry'] WHERE id = '{}'",
                claims[2]
            ),
            format!(
                "INSERT INTO edges (id, source_id, source_type, target_id, target_type, \
                 relationship) VALUES (gen_random_uuid(), '{opted_out}', 'workflow', '{}', \
                 'claim', 'executes')",
                claims[3]
            ),
            format!(
                "INSERT INTO group_key_epochs (group_id, epoch, status) \
                 VALUES ('{group}', 0, 'active')"
            ),
            format!(
                "INSERT INTO claim_encryption (claim_id, group_id, epoch, privacy_tier, \
                 encrypted_content) VALUES ('{}', '{group}', 0, 'fully_private', ''::bytea)",
                claims[4]
            ),
        ]),
        sent: std::sync::Mutex::default(),
    };
    let done = backfill_claims(&pool, &viewer, &provider, rows, &[]).await;
    assert_eq!(*provider.sent.lock().expect("sent"), ["first"]);
    assert_eq!(done, (1, 0));
    for (i, claim) in claims.iter().enumerate() {
        assert_eq!(has(&pool, "embedding", *claim).await, i == 0, "claim {i}");
    }

    let goals = [
        seed_workflow(&pool, "goal one", false).await,
        seed_workflow(&pool, "goal two", false).await,
        seed_workflow(&pool, "goal three", false).await,
    ];
    let rows = WorkflowRepository::find_needing_goal_embedding(&pool, 100)
        .await
        .expect("select goals");
    assert_eq!(rows.len(), 3, "CALIBRATION: all three are owed a vector");
    let provider = ChangesRowsOnce {
        pool: pool.clone(),
        sql: std::sync::Mutex::new(vec![
            format!(
                "UPDATE workflows SET embed_opt_out = true WHERE id = '{}'",
                goals[1]
            ),
            format!(
                "UPDATE workflows SET goal_embedding = array_fill(0.02::real, ARRAY[1536])::vector \
                  WHERE id = '{}'",
                goals[2]
            ),
        ]),
        sent: std::sync::Mutex::default(),
    };
    let done = backfill_workflow_goal_embeddings(&pool, &provider, rows).await;
    assert_eq!(*provider.sent.lock().expect("sent"), ["goal one"]);
    assert_eq!((done.candidates, done.written, done.failed), (3, 1, 0));
    assert!(!has_goal(&pool, goals[1]).await);
}

/// The `live_missing` audit query in CLAUDE.md ("Auditing the gap"), read
/// from the file and executed, does not count an opted-out plan: on the
/// fixture it counts the two owed claims, not the 4 of the opted-out plan.
///
/// The trigger-queued jobs are cancelled first: the audit's own clause skips
/// a claim with a pending `embedding_generation` job younger than 24 h, and
/// every seeded claim has one, so without the cancel every claim would be
/// skipped and the count would be 0 whatever the opt-out clauses did.
#[sqlx::test(migrations = "../../migrations")]
async fn the_live_missing_audit_does_not_count_an_opted_out_plan(pool: PgPool) {
    let _f = seed(&pool).await;
    sqlx::query(
        "UPDATE jobs SET state = 'cancelled' \
          WHERE job_type = 'embedding_generation' AND state = 'pending'",
    )
    .execute(&pool)
    .await
    .expect("cancel the outbox jobs");

    let doc = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../CLAUDE.md"))
        .expect("read CLAUDE.md");
    let start_marker = "### Auditing the gap\n\n```sql\n";
    let start = doc
        .find(start_marker)
        .expect("CLAUDE.md has the audit block under \"Auditing the gap\"")
        + start_marker.len();
    let end_marker = "FROM claims;";
    let end = doc[start..]
        .find(end_marker)
        .expect("the audit statement ends with `FROM claims;`")
        + start
        + end_marker.len()
        - 1;
    let audit = &doc[start..end];
    assert!(
        audit.contains("AS live_missing"),
        "CALIBRATION: the extracted statement is the live_missing audit"
    );

    let row = sqlx::query(audit)
        .fetch_one(&pool)
        .await
        .expect("the CLAUDE.md audit query runs");
    let live_missing: i64 = row.get("live_missing");
    assert_eq!(
        live_missing, 2,
        "live_missing counts the other workflow's step and the unexecuted claim, not the \
         opted-out plan"
    );
}
