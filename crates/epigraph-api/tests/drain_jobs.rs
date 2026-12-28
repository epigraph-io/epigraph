//! The job queue's drain on the maintenance login (operator decision D9, batch
//! W12a; migration 119).
//!
//! Before D9 the API `server` ran the queue in-process on whatever DSN it had,
//! and on a superuser DSN a missing grant on the maintenance role is invisible. The drain now runs as a non-superuser LOGIN
//! in `epigraph_maintenance`, and these tests run it that way:
//!
//! * the LIBRARY arms (`jobs_drain::drain`) on a `ScopedPool` downgraded to
//!   `epigraph_maintenance` with `SET SESSION AUTHORIZATION` (not a
//!   superuser; `epigraph_bypass()` is true through `session_user`), so every
//!   handler's statements meet the real grants and policies;
//! * the BINARY arms (`drain_jobs`, spawned) on real LOGIN roles created for
//!   the test, one in `epigraph_maintenance` and one in `epigraph_app`, so the
//!   refusals are measured on the process an operator runs.
//!
//! The superuser fixture pool only SEEDS rows and READS results.

#[path = "privatization_fixture.rs"]
mod fx;

use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use epigraph_api::embedding_restore::EmbeddingProviderKind;
use epigraph_api::jobs_drain;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_jobs::{EpiGraphJob, JobQueue, PostgresJobQueue};
use fx::viewer_fixture;
use sqlx::PgPool;
use uuid::Uuid;

const BIN: &str = env!("CARGO_BIN_EXE_drain_jobs");

/// A `ScopedPool` whose every connection runs as `epigraph_maintenance`.
async fn maintenance_scoped(pool: &PgPool) -> Arc<ScopedPool> {
    let url = viewer_fixture::database_url_for(pool).await;
    Arc::new(
        ScopedPool::connect_downgraded_for_tests(
            &url,
            SessionGucMode::Session,
            "epigraph_maintenance",
        )
        .await
        .expect("a ScopedPool downgraded to epigraph_maintenance"),
    )
}

/// Calibration: the drain's connection is NOT a superuser and IS privileged.
async fn assert_maintenance_posture(scoped: &ScopedPool) {
    let (is_super, bypass): (bool, bool) = sqlx::query_as(
        "SELECT r.rolsuper, public.epigraph_bypass() FROM pg_roles r \
          WHERE r.rolname = session_user",
    )
    .fetch_one(scoped.inner())
    .await
    .expect("read the drain connection's posture");
    assert!(
        !is_super,
        "CALIBRATION: the drain runs as a superuser, so no grant is exercised"
    );
    assert!(
        bypass,
        "CALIBRATION: epigraph_bypass() is false on the maintenance login"
    );
}

fn mock_embedder() -> Arc<dyn epigraph_embeddings::EmbeddingService> {
    Arc::new(epigraph_embeddings::MockProvider::new(
        epigraph_embeddings::EmbeddingConfig::openai(1536),
    ))
}

/// The drain, built exactly as `drain_jobs` builds it, on `scoped`.
fn runner_on(
    scoped: &Arc<ScopedPool>,
    provider: EmbeddingProviderKind,
) -> (epigraph_jobs::JobRunner, PostgresJobQueue) {
    let queue = PostgresJobQueue::new(scoped.inner().clone());
    let runner = jobs_drain::build_job_runner(
        Arc::clone(scoped),
        Arc::new(queue.clone()),
        mock_embedder(),
        provider,
    );
    (runner, queue)
}

async fn enqueue(pool: &PgPool, job: EpiGraphJob) -> Uuid {
    let job = job.into_job().expect("serialise the job");
    let id: Uuid = job.id.into();
    PostgresJobQueue::new(pool.clone())
        .enqueue(job)
        .await
        .expect("seed the job as the superuser");
    id
}

async fn job_state(pool: &PgPool, id: Uuid) -> (String, Option<String>) {
    sqlx::query_as("SELECT state, error_message FROM jobs WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("the job row")
}

/// Every one of the SIX handlers the drain registers, run on the maintenance
/// login: a graph clustering run (its retention sweep DELETEs from the four
/// clustering tables), a privatization apply and then its revert (the real lifecycle: world, plan,
/// dispatch), a privatization reseal check (clears the group's flag), an
/// `embedding_generation` job (the owning provider's handler, with a mock
/// embedder, writes the claim's vector) and an `evidence_embedding_generation`
/// job (the same for an evidence row). Any grant 119 missed fails its job
/// with `permission denied`, and the report says so. A final run then does
/// nothing and exits 0.
#[sqlx::test(migrations = "../../migrations")]
async fn the_drain_runs_every_job_type_on_the_maintenance_login(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let claim = viewer_fixture::seed_public_claim(&pool, world.actor, "drain apply seed").await;
    let (plan, _) = fx::create_plan(&pool, &world, &[claim]).await;
    let correlation = fx::dispatch(&pool, &world, plan, "applying").await;
    // A previous clustering run, so the retention sweep (retain_runs = 1)
    // deletes a run row and not only zero rows.
    let old_run = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO graph_cluster_runs (run_id, completed_at, cluster_count) \
         VALUES ($1, now() - interval '1 day', 0)",
    )
    .bind(old_run)
    .execute(&pool)
    .await
    .expect("seed an old clustering run");

    let cluster = enqueue(
        &pool,
        EpiGraphJob::ClusterGraph {
            resolution: 1.0,
            retain_runs: 1,
        },
    )
    .await;
    let apply = {
        let job = fx::apply_job(plan, world.actor, &correlation);
        let id: Uuid = job.id.into();
        PostgresJobQueue::new(pool.clone())
            .enqueue(job)
            .await
            .expect("seed the apply job");
        id
    };
    // `embedding_generation`: a public claim with no vector.
    let unembedded = viewer_fixture::seed_public_claim(&pool, world.actor, "drain embed me").await;
    let embed = enqueue(
        &pool,
        EpiGraphJob::EmbeddingGeneration {
            claim_id: unembedded,
        },
    )
    .await;
    // `evidence_embedding_generation`: a figure with no vector.
    sqlx::query(
        "INSERT INTO papers (doi, title, licence, visibility, owner_group_id) \
         VALUES ('10.0000/open', 'Open', 'CC-BY-4.0', 'public', \
                 '00000000-0000-0000-0000-000000000000')",
    )
    .execute(&pool)
    .await
    .expect("seed a paper whose figures may be kept");
    let evidence: Uuid = sqlx::query_scalar(
        "INSERT INTO evidence (content_hash, evidence_type, claim_id, properties) \
         VALUES (decode(repeat('ab', 32), 'hex'), 'figure', $1, \
                 '{\"doi\": \"10.0000/open\", \"caption\": \"drain embed me too\"}') RETURNING id",
    )
    .bind(unembedded)
    .fetch_one(&pool)
    .await
    .expect("seed a figure");
    let embed_evidence = enqueue(
        &pool,
        EpiGraphJob::EvidenceEmbeddingGeneration {
            evidence_id: evidence,
        },
    )
    .await;
    // `privatization_reseal`: a group flagged for re-seal with no stale epoch
    // seal, so the check clears the flag (an UPDATE of `groups`).
    sqlx::query("UPDATE groups SET reseal_required_at = now() WHERE id = $1")
        .bind(world.target_group)
        .execute(&pool)
        .await
        .expect("flag the group for re-seal");
    let reseal = enqueue(
        &pool,
        EpiGraphJob::PrivatizationReseal {
            group_id: world.target_group,
            dispatched_by: world.actor,
            correlation_id: "drain-reseal".to_string(),
        },
    )
    .await;

    let scoped = maintenance_scoped(&pool).await;
    assert_maintenance_posture(&scoped).await;
    // The owning provider's kind, so `embedding_generation` is registered; the
    // embedder is the mock, so no network call is made.
    let (runner, queue) = runner_on(&scoped, EmbeddingProviderKind::OpenAi);
    let report = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
        .await
        .expect("the drain ran");

    assert!(
        report.failures.is_empty(),
        "a job failed on the maintenance login (a missing grant names its table here): {:?}",
        report.failures
    );
    for (name, id) in [
        ("cluster_graph", cluster),
        ("privatization_apply", apply),
        ("embedding_generation", embed),
        ("evidence_embedding_generation", embed_evidence),
        ("privatization_reseal", reseal),
    ] {
        assert_eq!(
            job_state(&pool, id).await,
            ("completed".to_string(), None),
            "{name} did not complete"
        );
    }
    assert_eq!(report.exit_code(), 0);
    assert!(!report.out_of_time);
    // What the jobs did, not only that they returned Ok.
    assert_eq!(fx::plan_state(&pool, plan).await, "applied");
    assert_eq!(
        fx::tenancy(&pool, claim).await,
        ("group".to_string(), world.target_group),
        "the apply job ran but the plan's claim did not move"
    );
    // Count the OLD run, not the total: the run this drain made stays.
    let old_left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM graph_cluster_runs WHERE run_id = $1")
            .bind(old_run)
            .fetch_one(&pool)
            .await
            .expect("count the old run");
    assert_eq!(
        old_left, 0,
        "retain_runs = 1: the old run should have been deleted by the retention sweep"
    );
    let has_vector: bool =
        sqlx::query_scalar("SELECT embedding IS NOT NULL FROM claims WHERE id = $1")
            .bind(unembedded)
            .fetch_one(&pool)
            .await
            .expect("the claim");
    assert!(has_vector, "the embedding job ran but wrote no vector");
    let evidence_has_vector: bool =
        sqlx::query_scalar("SELECT embedding IS NOT NULL FROM evidence WHERE id = $1")
            .bind(evidence)
            .fetch_one(&pool)
            .await
            .expect("the evidence");
    assert!(evidence_has_vector, "the evidence job wrote no vector");
    let still_flagged: bool =
        sqlx::query_scalar("SELECT reseal_required_at IS NOT NULL FROM groups WHERE id = $1")
            .bind(world.target_group)
            .fetch_one(&pool)
            .await
            .expect("the group");
    assert!(!still_flagged, "the reseal check did not clear the flag");

    // The sixth handler: revert the applied plan.
    let revert_correlation = fx::dispatch(&pool, &world, plan, "reverting").await;
    let revert = {
        let job = fx::revert_job(plan, world.actor, &revert_correlation);
        let id: Uuid = job.id.into();
        PostgresJobQueue::new(pool.clone())
            .enqueue(job)
            .await
            .expect("seed the revert job");
        id
    };
    let reverted = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
        .await
        .expect("the revert drain ran");
    assert!(reverted.failures.is_empty(), "{:?}", reverted.failures);
    assert_eq!(
        job_state(&pool, revert).await,
        ("completed".to_string(), None),
        "privatization_revert did not complete"
    );
    assert_eq!(fx::plan_state(&pool, plan).await, "reverted");
    assert_eq!(
        fx::tenancy(&pool, claim).await.0,
        "public",
        "the revert job ran but the plan's claim is still restricted"
    );

    // A final run: nothing left, nothing done, exit 0.
    let again = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
        .await
        .expect("the second drain ran");
    assert_eq!(
        (again.completed, again.failures.len(), again.recovered_stale),
        (0, 0, 0),
        "{again:?}"
    );
    assert_eq!(again.exit_code(), 0);
}

/// A job left `running` by a crashed run (older than the 90-minute bound) is
/// reset and drained; a `running` job younger than that is left alone, since it
/// may still be running.
///
/// The reset counts an attempt, so the row waits out its handler's backoff
/// before it is claimed again (backlog 000cca08): the reaper stores a
/// not-before time, and the job completes on a run once that has passed (here
/// back-dated). Before the fix the reaper stored none.
#[sqlx::test(migrations = "../../migrations")]
async fn the_drain_reaps_a_stale_running_job_and_leaves_a_fresh_one(pool: PgPool) {
    let stale = enqueue(
        &pool,
        EpiGraphJob::ClusterGraph {
            resolution: 1.0,
            retain_runs: 5,
        },
    )
    .await;
    let fresh = enqueue(
        &pool,
        EpiGraphJob::ClusterGraph {
            resolution: 1.0,
            retain_runs: 5,
        },
    )
    .await;
    // Eight attempts used of ten: the counted reap schedules retry number 8,
    // whose default backoff (2^8 s) is far longer than this run.
    sqlx::query(
        "UPDATE jobs SET state = 'running', started_at = now() - interval '2 hours', \
                retry_count = 8, max_retries = 10 WHERE id = $1",
    )
    .bind(stale)
    .execute(&pool)
    .await
    .expect("age the stale job");
    sqlx::query(
        "UPDATE jobs SET state = 'running', started_at = now() - interval '5 minutes' WHERE id = $1",
    )
    .bind(fresh)
    .execute(&pool)
    .await
    .expect("mark the fresh job running");

    let scoped = maintenance_scoped(&pool).await;
    assert_maintenance_posture(&scoped).await;
    let (runner, queue) = runner_on(&scoped, EmbeddingProviderKind::Mock);
    let report = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
        .await
        .expect("the drain ran");

    assert_eq!(report.recovered_stale, 1, "{report:?}");
    assert_eq!(
        report.completed, 0,
        "the run that reaped the job claimed it again inside its backoff: {report:?}"
    );
    let (state, wait): (String, Option<f64>) = sqlx::query_as(
        "SELECT state, extract(epoch FROM run_after - now())::float8 FROM jobs WHERE id = $1",
    )
    .bind(stale)
    .fetch_one(&pool)
    .await
    .expect("the reaped row");
    assert_eq!(state, "pending");
    assert!(
        wait.is_some_and(|s| (200.0..=256.5).contains(&s)),
        "the reaper reset the row without its handler's backoff(8) = 256 s: {wait:?}"
    );
    sqlx::query("UPDATE jobs SET run_after = now() - interval '1 second' WHERE id = $1")
        .bind(stale)
        .execute(&pool)
        .await
        .expect("let the backoff elapse");
    let next = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
        .await
        .expect("the next drain ran");
    assert_eq!(next.completed, 1, "{next:?}");
    assert_eq!(job_state(&pool, stale).await.0, "completed");
    assert_eq!(
        job_state(&pool, fresh).await.0,
        "running",
        "a job younger than the stale bound was reset out from under its runner"
    );
}

/// The drain's reaper counts the attempt: a stale job on its LAST attempt is
/// failed by the reaper (never run again, never left pending), which is a
/// failure of the run (exit 1). A stale ONE-ATTEMPT job (`max_retries = 1`, as
/// the privatization repository enqueues its apply, revert and reseal jobs) is
/// reset uncounted instead: it is re-delivered to its handler, which records
/// its own verdict (here a refusal: its plan does not exist) instead of the
/// reaper's.
///
/// An `embedding_generation` job from an unseal (review W12a-D7) is enqueued
/// with a retry budget (`EMBEDDING_RESTORE_JOB_ATTEMPTS`, backlog 1320b4e3), so
/// its reap is counted like any multi-attempt row's: it goes back to `pending`
/// with one attempt used, for the drain that registers its handler, and is not
/// a failure of the run.
#[sqlx::test(migrations = "../../migrations")]
async fn the_reaper_counts_the_attempt_but_re_delivers_a_privatization_job(pool: PgPool) {
    let spent = enqueue(
        &pool,
        EpiGraphJob::ClusterGraph {
            resolution: 1.0,
            retain_runs: 5,
        },
    )
    .await;
    sqlx::query(
        "UPDATE jobs SET state = 'running', started_at = now() - interval '2 hours', \
                retry_count = max_retries - 1 WHERE id = $1",
    )
    .bind(spent)
    .execute(&pool)
    .await
    .expect("age the job on its last attempt");
    let redelivered = {
        let job = fx::apply_job(Uuid::new_v4(), Uuid::new_v4(), "no-such-dispatch");
        let id: Uuid = job.id.into();
        PostgresJobQueue::new(pool.clone())
            .enqueue(job)
            .await
            .expect("seed");
        id
    };
    // One attempt, as the privatization repository enqueues it (the fixture
    // takes the queue's default).
    sqlx::query(
        "UPDATE jobs SET state = 'running', started_at = now() - interval '2 hours', \
                retry_count = 0, max_retries = 1 WHERE id = $1",
    )
    .bind(redelivered)
    .execute(&pool)
    .await
    .expect("age the privatization job");

    let embedding = enqueue(
        &pool,
        EpiGraphJob::EmbeddingGeneration {
            claim_id: Uuid::new_v4(),
        },
    )
    .await;
    // The budget `PrivatizationRepository::enqueue_job_conn` gives the unseal's
    // re-embedding job.
    sqlx::query(
        "UPDATE jobs SET state = 'running', started_at = now() - interval '2 hours', \
                retry_count = 0, max_retries = $2 WHERE id = $1",
    )
    .bind(embedding)
    .bind(epigraph_db::repos::privatization::EMBEDDING_RESTORE_JOB_ATTEMPTS)
    .execute(&pool)
    .await
    .expect("age the embedding job");

    let scoped = maintenance_scoped(&pool).await;
    let (runner, queue) = runner_on(&scoped, EmbeddingProviderKind::Mock);
    let report = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
        .await
        .expect("the drain ran");

    let (state, retries, err): (String, i32, Option<String>) =
        sqlx::query_as("SELECT state, retry_count, error_message FROM jobs WHERE id = $1")
            .bind(embedding)
            .fetch_one(&pool)
            .await
            .expect("the embedding job row");
    assert_eq!(
        (state.as_str(), retries, err),
        ("pending", 1, None),
        "a stale embedding_generation job on its first attempt must go back to pending with \
         that attempt counted, neither failed nor reset for free"
    );
    assert!(
        report.failures.iter().all(|f| f.job_id != embedding),
        "{report:?}"
    );

    assert_eq!(
        job_state(&pool, spent).await,
        (
            "failed".to_string(),
            Some(epigraph_jobs::REAPED_SPENT_MESSAGE.to_string())
        ),
        "a stale job on its last attempt must be failed by the reaper, not run again"
    );
    let spent_failure = report
        .failures
        .iter()
        .find(|f| f.job_id == spent)
        .unwrap_or_else(|| panic!("the reaped failure is not reported: {report:?}"));
    assert!(spent_failure.terminal);
    assert_eq!(report.exit_code(), 1, "{report:?}");

    let (state, err) = job_state(&pool, redelivered).await;
    assert_eq!(state, "failed", "{report:?}");
    assert_ne!(
        err.as_deref(),
        Some(epigraph_jobs::REAPED_SPENT_MESSAGE),
        "the privatization job was failed by the reaper before its handler ran: its plan \
         would be left mid-flight"
    );
    assert_eq!(
        report.recovered_stale, 2,
        "the one-attempt privatization job and the embedding job with attempts left, and only \
         they, go back to pending: {report:?}"
    );
}

/// A one-attempt job that has already been re-delivered
/// `MAX_CRASH_REDELIVERIES` times after a crash and is found stale again is
/// failed by the reaper, not re-delivered a fourth time (migration 220,
/// backlog 1320b4e3). The run reports it as a terminal failure with the
/// crash-loop message, not the spent-budget one, and exits 1; its handler is
/// never called.
#[sqlx::test(migrations = "../../migrations")]
async fn a_one_attempt_job_past_its_crash_redeliveries_is_failed_by_the_reaper(pool: PgPool) {
    let looping = {
        let job = fx::apply_job(Uuid::new_v4(), Uuid::new_v4(), "no-such-dispatch");
        let id: Uuid = job.id.into();
        PostgresJobQueue::new(pool.clone())
            .enqueue(job)
            .await
            .expect("seed");
        id
    };
    sqlx::query(
        "UPDATE jobs SET state = 'running', started_at = now() - interval '2 hours', \
                retry_count = 0, max_retries = 1, redelivery_count = $2 WHERE id = $1",
    )
    .bind(looping)
    .bind(epigraph_jobs::MAX_CRASH_REDELIVERIES)
    .execute(&pool)
    .await
    .expect("age the job on its last re-delivery");

    let scoped = maintenance_scoped(&pool).await;
    let (runner, queue) = runner_on(&scoped, EmbeddingProviderKind::Mock);
    let report = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
        .await
        .expect("the drain ran");

    assert_eq!(
        job_state(&pool, looping).await,
        (
            "failed".to_string(),
            Some(epigraph_jobs::REAPED_REDELIVERIES_SPENT_MESSAGE.to_string())
        ),
        "a one-attempt job past its re-delivery bound was handed to its handler again"
    );
    let failure = report
        .failures
        .iter()
        .find(|f| f.job_id == looping)
        .unwrap_or_else(|| panic!("the reaped crash loop is not reported: {report:?}"));
    assert!(failure.terminal, "{report:?}");
    assert_eq!(
        failure.error,
        epigraph_jobs::REAPED_REDELIVERIES_SPENT_MESSAGE,
        "{report:?}"
    );
    assert_eq!(
        (report.recovered_stale, report.completed),
        (0, 0),
        "{report:?}"
    );
    assert_eq!(report.exit_code(), 1);
}

/// Backlog e8c8dd03: a privatization apply job the reaper fails after its
/// crash re-deliveries leaves its plan in `applying` with nothing to finish
/// it. The run that reaps it exits 1 (a job failure), but before this every
/// LATER run exited 0 and named nothing while the plan sat mid-flight. The
/// drain now reads such plans at the end of every run
/// (`stranded_privatization_plans` in the report) and exits
/// `EXIT_PLAN_STRANDED` (5) while one exists, until the operator recovers it.
/// The recovery step the runbook names, `POST …/abort`, clears it: the next
/// run is clean.
///
/// Calibrated by the plan BEFORE its job is reaped: a pending apply job
/// names it, so it is not stranded (a dispatch in progress is never
/// reported).
///
/// Verified to fail: without the drain's stranded-plan read, the second run
/// exits 0 and names no plan; without the query's live-job exclusion the
/// pending-job calibration names the plan.
#[sqlx::test(migrations = "../../migrations")]
async fn a_plan_whose_job_the_reaper_failed_is_reported_on_every_run_until_aborted(pool: PgPool) {
    use axum::extract::{Path, State};
    use epigraph_api::middleware::bearer::ViewerExtractor;

    let world = fx::World::seed(&pool).await;
    let claim = viewer_fixture::seed_public_claim(&pool, world.actor, "stranded seed").await;
    // The drain's exit code below is about the plan, not the outbox's job.
    fx::retire_outbox_job(&pool, claim).await;
    let (plan, _) = fx::create_plan(&pool, &world, &[claim]).await;
    let correlation = fx::dispatch(&pool, &world, plan, "applying").await;
    let job = {
        let job = fx::apply_job(plan, world.actor, &correlation);
        let id: Uuid = job.id.into();
        PostgresJobQueue::new(pool.clone())
            .enqueue(job)
            .await
            .expect("seed the apply job");
        id
    };

    let scoped = maintenance_scoped(&pool).await;
    assert_maintenance_posture(&scoped).await;
    let (runner, queue) = runner_on(&scoped, EmbeddingProviderKind::Mock);

    assert_eq!(
        queue
            .stranded_privatization_plans()
            .await
            .expect("read stranded plans"),
        Vec::new(),
        "CALIBRATION: a plan in applying whose apply job is still pending is a dispatch in \
         progress, not a stranded plan"
    );

    // The apply job's handler was killed on every run: one attempt, running
    // past the stale bound, its crash re-deliveries spent.
    sqlx::query(
        "UPDATE jobs SET state = 'running', started_at = now() - interval '2 hours', \
                retry_count = 0, max_retries = 1, redelivery_count = $2 WHERE id = $1",
    )
    .bind(job)
    .bind(epigraph_jobs::MAX_CRASH_REDELIVERIES)
    .execute(&pool)
    .await
    .expect("age the apply job on its last re-delivery");

    let reaping = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
        .await
        .expect("the reaping run");
    assert!(
        reaping
            .failures
            .iter()
            .any(|f| f.job_id == job && f.error == epigraph_jobs::REAPED_REDELIVERIES_SPENT_MESSAGE),
        "CALIBRATION: the reaper fails the apply job: {reaping:?}"
    );
    assert_eq!(reaping.exit_code(), 1, "{reaping:?}");
    assert_eq!(
        fx::plan_state(&pool, plan).await,
        "applying",
        "CALIBRATION: the reaped job leaves its plan mid-flight"
    );
    let expected = vec![epigraph_jobs::StrandedPlan {
        plan_id: plan,
        state: "applying".to_string(),
        last_job_id: Some(job),
        last_job_state: Some("failed".to_string()),
        last_job_error: Some(epigraph_jobs::REAPED_REDELIVERIES_SPENT_MESSAGE.to_string()),
    }];
    assert_eq!(
        reaping.stranded_privatization_plans, expected,
        "the reaping run names the plan its reap stranded"
    );

    // A later run reaps nothing and runs nothing; the plan is still stranded.
    let later = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
        .await
        .expect("a later run");
    assert!(later.failures.is_empty(), "{later:?}");
    assert_eq!(
        later.stranded_privatization_plans, expected,
        "a run after the reap still names the stranded plan"
    );
    assert_eq!(
        later.exit_code(),
        jobs_drain::EXIT_PLAN_STRANDED,
        "a run that found a plan stranded mid-flight exited as healthy: {later:?}"
    );
    let wire = serde_json::to_value(&later).expect("the report serializes");
    assert_eq!(
        wire["stranded_privatization_plans"][0]["plan_id"],
        serde_json::json!(plan),
        "the printed report names the plan: {wire}"
    );

    // The runbook's recovery step: abort the plan.
    let state = fx::split_state(&pool).await;
    let axum::Json(aborted) = epigraph_api::routes::privatization::abort_plan(
        ViewerExtractor(
            epigraph_db::visibility::Viewer::resolve(&pool, world.actor)
                .await
                .expect("resolve"),
        ),
        State(state),
        Some(axum::Extension(fx::auth_for(world.actor))),
        Path(plan),
    )
    .await
    .expect("the stranded plan can be aborted");
    assert_eq!(aborted.state, "failed");

    let recovered = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
        .await
        .expect("the run after the abort");
    assert!(
        recovered.stranded_privatization_plans.is_empty(),
        "an aborted plan is no longer reported: {recovered:?}"
    );
    assert_eq!(recovered.exit_code(), 0, "{recovered:?}");
}

/// The provider gate on `embedding_generation`, and why the drain filters by
/// registered type: with a provider that may not write `claims.embedding` the
/// handler is not registered, and a pending `embedding_generation` job at the
/// HEAD of the queue neither wedges the run nor is touched; the job behind it
/// runs. With the owning provider the handler is registered.
///
/// It is not silent either (backlog f5448fed): the report counts it per type in
/// `pending_unregistered` and the run exits 4, not 0. Once a run that has the
/// handler drains it, the count is gone and the exit is 0 again.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unregistered_job_type_at_the_head_of_the_queue_does_not_wedge_the_drain(pool: PgPool) {
    let head = enqueue(
        &pool,
        EpiGraphJob::EmbeddingGeneration {
            claim_id: Uuid::new_v4(),
        },
    )
    .await;
    let behind = enqueue(
        &pool,
        EpiGraphJob::ClusterGraph {
            resolution: 1.0,
            retain_runs: 5,
        },
    )
    .await;

    let scoped = maintenance_scoped(&pool).await;
    let (mock_runner, queue) = runner_on(&scoped, EmbeddingProviderKind::Mock);
    let (jina_runner, _) = runner_on(&scoped, EmbeddingProviderKind::Jina);
    let (owning_runner, _) = runner_on(&scoped, EmbeddingProviderKind::OpenAi);
    for job_type in ["embedding_generation", "evidence_embedding_generation"] {
        let job_type = job_type.to_string();
        for other in [&mock_runner, &jina_runner] {
            assert!(
                !other.registered_job_types().contains(&job_type),
                "a provider of another space was allowed to run {job_type}"
            );
        }
        assert!(
            owning_runner.registered_job_types().contains(&job_type),
            "the owning provider's {job_type} handler is not registered"
        );
    }

    let report = jobs_drain::drain(&mock_runner, &queue, Duration::from_secs(600))
        .await
        .expect("the drain ran");
    assert_eq!(report.completed, 1, "{report:?}");
    assert_eq!(job_state(&pool, behind).await.0, "completed");
    assert_eq!(
        job_state(&pool, head).await,
        ("pending".to_string(), None),
        "the drain claimed a job it has no handler for"
    );
    assert_eq!(
        report.pending_unregistered,
        std::collections::BTreeMap::from([("embedding_generation".to_string(), 1_i64)]),
        "the run did not report the pending job it cannot claim: {report:?}"
    );
    assert_eq!(
        report.exit_code(),
        jobs_drain::EXIT_PENDING_UNREGISTERED,
        "a run that leaves unclaimable work pending exited as if it had drained: {report:?}"
    );
    assert_eq!(jobs_drain::EXIT_PENDING_UNREGISTERED, 4);

    // The owning provider's run registers the type: it claims the job (its
    // claim does not exist, so it fails transiently and goes back to pending),
    // and reports nothing unregistered.
    let owned = jobs_drain::drain(&owning_runner, &queue, Duration::from_secs(600))
        .await
        .expect("the owning drain ran");
    assert!(
        owned.pending_unregistered.is_empty(),
        "a type this run registers was reported unregistered: {owned:?}"
    );
}

/// `--cancel-pending` is the supported way out of exit 4 on an instance that
/// will never register a type: the named type's PENDING rows end `cancelled`
/// with the fixed message, the run reports them per type, the job of another
/// type still runs, and the run exits 0 instead of 4. A row of that type in
/// any other state is untouched.
///
/// A type the run HAS a handler for is refused before any write: its pending
/// job is left exactly as it was, and so is a stale `running` row the reaper
/// would otherwise have reset (the refusal precedes the reap).
#[sqlx::test(migrations = "../../migrations")]
async fn cancel_pending_clears_an_unregistered_type_and_refuses_a_registered_one(pool: PgPool) {
    let stranded = enqueue(
        &pool,
        EpiGraphJob::EmbeddingGeneration {
            claim_id: Uuid::new_v4(),
        },
    )
    .await;
    let finished = enqueue(
        &pool,
        EpiGraphJob::EmbeddingGeneration {
            claim_id: Uuid::new_v4(),
        },
    )
    .await;
    sqlx::query("UPDATE jobs SET state = 'failed', error_message = 'earlier' WHERE id = $1")
        .bind(finished)
        .execute(&pool)
        .await
        .expect("mark the second embedding job failed");
    let cluster = enqueue(
        &pool,
        EpiGraphJob::ClusterGraph {
            resolution: 1.0,
            retain_runs: 5,
        },
    )
    .await;
    // A stale `running` cluster job: the reaper resets it on any run that
    // reaches the reap.
    let stale = enqueue(
        &pool,
        EpiGraphJob::ClusterGraph {
            resolution: 1.0,
            retain_runs: 5,
        },
    )
    .await;
    sqlx::query(
        "UPDATE jobs SET state = 'running', started_at = now() - interval '3 hours' WHERE id = $1",
    )
    .bind(stale)
    .execute(&pool)
    .await
    .expect("make the cluster job stale");

    let scoped = maintenance_scoped(&pool).await;
    let (runner, queue) = runner_on(&scoped, EmbeddingProviderKind::Mock);

    // Refused: `cluster_graph` has a handler in this run.
    let refused = jobs_drain::drain_cancelling(
        &runner,
        &queue,
        Duration::from_secs(600),
        &[
            "embedding_generation".to_string(),
            "cluster_graph".to_string(),
        ],
    )
    .await;
    assert!(
        matches!(
            refused,
            Err(epigraph_jobs::JobError::PermanentFailure { .. })
        ),
        "a registered type was accepted for cancellation: {refused:?}"
    );
    assert_eq!(job_state(&pool, cluster).await.0, "pending");
    assert_eq!(
        job_state(&pool, stranded).await.0,
        "pending",
        "a refused run still cancelled the unregistered type"
    );
    assert_eq!(
        job_state(&pool, stale).await.0,
        "running",
        "a refused run wrote (it reaped) before refusing"
    );

    // Accepted: only the unregistered type.
    let report = jobs_drain::drain_cancelling(
        &runner,
        &queue,
        Duration::from_secs(600),
        &["embedding_generation".to_string()],
    )
    .await
    .expect("the drain ran");
    assert_eq!(
        report.cancelled_unregistered,
        std::collections::BTreeMap::from([("embedding_generation".to_string(), 1_i64)]),
        "{report:?}"
    );
    assert_eq!(
        job_state(&pool, stranded).await,
        (
            "cancelled".to_string(),
            Some(jobs_drain::CANCELLED_UNREGISTERED_MESSAGE.to_string())
        )
    );
    assert_eq!(
        job_state(&pool, finished).await,
        ("failed".to_string(), Some("earlier".to_string())),
        "a row that was not pending was rewritten"
    );
    assert_eq!(job_state(&pool, cluster).await.0, "completed");
    assert!(
        report.pending_unregistered.is_empty(),
        "the cancelled rows were still reported pending: {report:?}"
    );
    assert_eq!(
        report.exit_code(),
        0,
        "a run that cancelled the only unclaimable type did not exit clean: {report:?}"
    );
}

/// A drain-test handler whose every attempt fails with `error`, declaring
/// `backoff(attempt)` as its retry backoff, and counting its calls.
struct FailsWith {
    job_type: &'static str,
    error: epigraph_jobs::JobError,
    backoff: fn(u32) -> Duration,
    calls: Arc<std::sync::atomic::AtomicU32>,
}

impl FailsWith {
    /// A handler with no backoff: a retry is due at once (the next run).
    fn at_once(job_type: &'static str, error: epigraph_jobs::JobError) -> Self {
        Self {
            job_type,
            error,
            backoff: |_| Duration::ZERO,
            calls: Arc::default(),
        }
    }
}

#[epigraph_jobs::async_trait]
impl epigraph_jobs::JobHandler for FailsWith {
    async fn handle(
        &self,
        _job: &epigraph_jobs::Job,
    ) -> Result<epigraph_jobs::JobResult, epigraph_jobs::JobError> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Err(self.error.clone())
    }

    fn job_type(&self) -> &str {
        self.job_type
    }

    fn backoff(&self, attempt: u32) -> Duration {
        (self.backoff)(attempt)
    }
}

/// A runner with only `handler` registered, on the maintenance login's queue.
fn runner_with(
    scoped: &Arc<ScopedPool>,
    handler: FailsWith,
) -> (epigraph_jobs::JobRunner, PostgresJobQueue) {
    let queue = PostgresJobQueue::new(scoped.inner().clone());
    let mut runner = epigraph_jobs::JobRunner::new(1, Arc::new(queue.clone()));
    runner.register_handler(Arc::new(handler));
    (runner, queue)
}

/// Seed a job of `job_type` with an attempt budget of `max_retries`.
async fn enqueue_typed(pool: &PgPool, job_type: &str, max_retries: u32) -> Uuid {
    let job =
        epigraph_jobs::Job::new(job_type, serde_json::json!({})).with_max_retries(max_retries);
    let id: Uuid = job.id.into();
    PostgresJobQueue::new(pool.clone())
        .enqueue(job)
        .await
        .expect("seed the job as the superuser");
    id
}

/// A job whose handler fails TRANSIENTLY (`JobError::should_retry` true) is
/// put back to `pending` with the retry counted, and not retried in the same
/// run (the handler here declares no backoff, so the next run retries it);
/// when its retries are used up it is
/// `failed`. Every run in which it failed exits 1, the retryable ones included
/// (brief: "1 a job failed").
#[sqlx::test(migrations = "../../migrations")]
async fn a_failing_job_is_retried_next_run_then_fails_terminally(pool: PgPool) {
    let id = enqueue_typed(&pool, "drain_test_transient", 3).await;

    let scoped = maintenance_scoped(&pool).await;
    // No backoff, so each run may retry it: this test is about the retry
    // count; `a_retry_waits_out_the_handlers_backoff` is about the wait.
    let (runner, queue) = runner_with(
        &scoped,
        FailsWith::at_once(
            "drain_test_transient",
            epigraph_jobs::JobError::ProcessingFailed {
                message: "provider answered 503".to_string(),
            },
        ),
    );
    for attempt in 1..=2 {
        let run = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
            .await
            .expect("drain");
        assert_eq!(run.failures.len(), 1, "attempt {attempt}: {run:?}");
        assert!(
            !run.failures[0].terminal,
            "attempt {attempt} of 3 was reported terminal: {run:?}"
        );
        let (state, err) = job_state(&pool, id).await;
        assert_eq!(
            state, "pending",
            "attempt {attempt}: a retryable failure must go back to pending"
        );
        assert!(
            err.is_some(),
            "attempt {attempt}: the error was not recorded"
        );
        assert_eq!(
            run.exit_code(),
            1,
            "attempt {attempt}: a run in which a job failed must alert, even while the job \
             still has retries"
        );
    }
    let last = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
        .await
        .expect("drain");
    assert!(
        last.failures.len() == 1 && last.failures[0].terminal,
        "the third failure must be terminal: {last:?}"
    );
    assert_eq!(job_state(&pool, id).await.0, "failed");
    assert_eq!(last.exit_code(), 1);
    let after = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
        .await
        .expect("drain");
    assert!(
        after.failures.is_empty() && after.completed == 0,
        "a failed job was picked up again: {after:?}"
    );
    assert_eq!(after.exit_code(), 0);
}

/// Seconds from the database's `now()` to the row's not-before time
/// (`jobs.run_after`, migration 261), and its retry count.
async fn wait_and_retries(pool: &PgPool, id: Uuid) -> (Option<f64>, i32) {
    sqlx::query_as(
        "SELECT extract(epoch FROM run_after - now())::float8, retry_count \
           FROM jobs WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("the job row")
}

/// A retryable failure waits out its handler's `JobHandler::backoff` (backlog
/// 6cf042a9). The handler declares `attempt + 1` hours: after the first
/// failure the row's not-before time is one hour out (`backoff(0)`), a run
/// straight after does not call the handler, and once the hour has passed
/// (back-dated here) the next run retries it and schedules the second retry
/// two hours out (`backoff(1)`), the worker loop's attempt index. Before the
/// fix the drain wrote no such time, so the second run re-ran the job at once.
#[sqlx::test(migrations = "../../migrations")]
async fn a_retry_waits_out_the_handlers_backoff(pool: PgPool) {
    let id = enqueue_typed(&pool, "drain_test_backoff", 5).await;

    let scoped = maintenance_scoped(&pool).await;
    let handler = FailsWith {
        job_type: "drain_test_backoff",
        error: epigraph_jobs::JobError::RateLimited {
            retry_after_secs: 60,
        },
        backoff: |attempt| Duration::from_secs(3600 * (u64::from(attempt) + 1)),
        calls: Arc::default(),
    };
    let calls = Arc::clone(&handler.calls);
    let (runner, queue) = runner_with(&scoped, handler);
    let hour = 3600.0_f64;

    let first = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
        .await
        .expect("drain");
    assert!(
        first.failures.len() == 1 && !first.failures[0].terminal,
        "the first failure must be retryable: {first:?}"
    );
    assert!(
        first.failures[0].retry_not_before.is_some(),
        "a retryable failure reported no not-before time: {first:?}"
    );
    let (wait, retries) = wait_and_retries(&pool, id).await;
    let wait = wait.expect("a retryable failure stored no not-before time");
    assert!(
        (hour - 10.0..=hour + 0.5).contains(&wait),
        "the first retry is not backoff(0) = 1h out on the database clock: {wait}s"
    );
    assert_eq!(retries, 1);
    assert_eq!(job_state(&pool, id).await.0, "pending");

    let early = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
        .await
        .expect("drain");
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "a run inside the handler's backoff re-ran the job: {early:?}"
    );
    assert!(
        early.failures.is_empty() && early.completed == 0 && !early.out_of_time,
        "{early:?}"
    );
    assert_eq!(
        early.exit_code(),
        0,
        "a job waiting out its backoff is not a failure of the run"
    );
    assert_eq!(
        wait_and_retries(&pool, id).await.1,
        1,
        "an attempt was spent"
    );
    assert_eq!(job_state(&pool, id).await.0, "pending");

    sqlx::query("UPDATE jobs SET run_after = now() - interval '1 second' WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .expect("let the backoff elapse");
    let due = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
        .await
        .expect("drain");
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "a job whose backoff had passed was not retried: {due:?}"
    );
    assert!(
        due.failures.len() == 1 && !due.failures[0].terminal,
        "{due:?}"
    );
    let (wait, retries) = wait_and_retries(&pool, id).await;
    let wait = wait.expect("the second failure stored no not-before time");
    assert!(
        (2.0 * hour - 10.0..=2.0 * hour + 0.5).contains(&wait),
        "the second retry is not backoff(1) = 2h out: {wait}s"
    );
    assert_eq!(retries, 2);
}

/// A rate limit's `retry_after_secs` is a floor on the retry's not-before time
/// (backlog 000cca08): the drain stores `now() + max(retry_after, backoff)`.
/// The handler here backs off one second while the provider asks for two
/// hours, so the row must wait the two hours. Before the fix the drain read
/// only the handler's backoff and the job was due one second later, so the
/// next timer run hit the same rate limit and spent another attempt.
#[sqlx::test(migrations = "../../migrations")]
async fn a_rate_limited_retry_waits_out_retry_after_when_the_backoff_is_shorter(pool: PgPool) {
    let id = enqueue_typed(&pool, "drain_test_rate_limited", 5).await;

    let scoped = maintenance_scoped(&pool).await;
    let handler = FailsWith {
        job_type: "drain_test_rate_limited",
        error: epigraph_jobs::JobError::RateLimited {
            retry_after_secs: 7200,
        },
        backoff: |_| Duration::from_secs(1),
        calls: Arc::default(),
    };
    let calls = Arc::clone(&handler.calls);
    let (runner, queue) = runner_with(&scoped, handler);

    let first = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
        .await
        .expect("drain");
    assert!(
        first.failures.len() == 1 && !first.failures[0].terminal,
        "a rate limit must be retryable: {first:?}"
    );
    let (wait, retries) = wait_and_retries(&pool, id).await;
    let wait = wait.expect("a retryable failure stored no not-before time");
    assert!(
        (7200.0 - 10.0..=7200.0 + 0.5).contains(&wait),
        "the retry is not retry_after = 2h out on the database clock (the handler's backoff \
         is 1s): {wait}s"
    );
    assert_eq!(retries, 1);

    // Past the handler's one-second backoff, still inside the rate limit.
    sqlx::query("SELECT pg_sleep(1.5)")
        .execute(&pool)
        .await
        .expect("outlast the handler's backoff");
    let early = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
        .await
        .expect("drain");
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "a run inside the provider's retry-after window re-ran the job: {early:?}"
    );
    assert_eq!(job_state(&pool, id).await.0, "pending");
}

/// A job whose handler fails PERMANENTLY (`JobError::should_retry` false: here
/// a payload that will never parse) is `failed` after its first run, with its
/// retry budget unspent, and never handed out again (backlog 09109b93). Before
/// the fix the drain consulted only `retry_count >= max_retries`, so a refusal
/// or a malformed payload was re-run on every timer cycle until the budget ran
/// out.
#[sqlx::test(migrations = "../../migrations")]
async fn a_permanent_failure_is_terminal_on_its_first_run(pool: PgPool) {
    let id = enqueue_typed(&pool, "drain_test_permanent", 3).await;

    let scoped = maintenance_scoped(&pool).await;
    let (runner, queue) = runner_with(
        &scoped,
        FailsWith::at_once(
            "drain_test_permanent",
            epigraph_jobs::JobError::PayloadError {
                message: "missing field `claim_id`".to_string(),
            },
        ),
    );
    let run = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
        .await
        .expect("drain");
    assert!(
        run.failures.len() == 1 && run.failures[0].terminal,
        "a permanent failure was reported retryable: {run:?}"
    );
    let (state, err) = job_state(&pool, id).await;
    assert_eq!(
        state, "failed",
        "a permanent failure went back to pending with 2 of its 3 attempts left"
    );
    assert!(
        err.as_deref().is_some_and(|e| e.contains("missing field")),
        "{err:?}"
    );
    assert_eq!(run.exit_code(), 1);
    let again = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
        .await
        .expect("drain");
    assert!(
        again.failures.is_empty() && again.completed == 0,
        "a permanently failed job was run again: {again:?}"
    );
}

/// A failure the handler calls permanent (`JobError::should_retry()` false) is
/// terminal on the FIRST run, whatever retries the row has left. The drain
/// used to look only at the retry count, so it re-ran such a job on every run
/// until the retries were spent, failing the unit each time.
#[sqlx::test(migrations = "../../migrations")]
async fn a_permanent_failure_is_terminal_on_its_first_run_with_retries_left(pool: PgPool) {
    // A privatization apply for a plan that does not exist: the handler
    // refuses it with `PermanentFailure`. Privatization jobs are enqueued with
    // one retry; this one is given three, so only the error's kind can make
    // the first failure terminal.
    let id = {
        let job = fx::apply_job(Uuid::new_v4(), Uuid::new_v4(), "no-such-dispatch");
        let id: Uuid = job.id.into();
        PostgresJobQueue::new(pool.clone())
            .enqueue(job)
            .await
            .expect("seed");
        id
    };
    sqlx::query("UPDATE jobs SET max_retries = 3 WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .expect("give the job three retries");

    let scoped = maintenance_scoped(&pool).await;
    let (runner, queue) = runner_on(&scoped, EmbeddingProviderKind::Mock);
    let first = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
        .await
        .expect("drain");
    assert!(
        first.failures.len() == 1 && first.failures[0].terminal,
        "a permanent failure with retries left must be terminal: {first:?}"
    );
    let (state, err) = job_state(&pool, id).await;
    assert_eq!(state, "failed", "a permanent failure went back to pending");
    assert!(err.is_some(), "the error was not recorded");
    assert_eq!(first.exit_code(), 1);

    let after = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
        .await
        .expect("drain");
    assert!(
        after.failures.is_empty() && after.completed == 0,
        "a permanently failed job was picked up again: {after:?}"
    );
    assert_eq!(after.exit_code(), 0);
}

/// The exit code's order: a failure (retryable or terminal) is 1 even when
/// the run also ran out of time, because the unit treats 3 as success; out of
/// time alone is 3; nothing to report is 0. A pure check of the report, with
/// no database.
#[test]
fn a_failed_job_outranks_running_out_of_time_in_the_exit_code() {
    let failure = |terminal| jobs_drain::DrainFailure {
        job_id: Uuid::nil(),
        job_type: "cluster_graph".to_string(),
        error: "boom".to_string(),
        terminal,
        attempt_used: true,
        retry_not_before: None,
    };
    let clean = jobs_drain::DrainReport::default();
    assert_eq!(clean.exit_code(), 0);
    let late = jobs_drain::DrainReport {
        out_of_time: true,
        ..jobs_drain::DrainReport::default()
    };
    assert_eq!(late.exit_code(), 3);
    let unregistered =
        || std::collections::BTreeMap::from([("embedding_generation".to_string(), 2)]);
    let stranded = jobs_drain::DrainReport {
        pending_unregistered: unregistered(),
        ..jobs_drain::DrainReport::default()
    };
    assert_eq!(stranded.exit_code(), 4, "unclaimable pending work exited 0");
    let stranded_and_late = jobs_drain::DrainReport {
        pending_unregistered: unregistered(),
        out_of_time: true,
        ..jobs_drain::DrainReport::default()
    };
    assert_eq!(
        stranded_and_late.exit_code(),
        4,
        "unclaimable pending work in a run that also ran out of time exited as the unit's \
         success code"
    );
    let failed_and_stranded = jobs_drain::DrainReport {
        failures: vec![failure(true)],
        pending_unregistered: unregistered(),
        ..jobs_drain::DrainReport::default()
    };
    assert_eq!(
        failed_and_stranded.exit_code(),
        1,
        "a job failure was hidden behind unregistered pending work"
    );
    let stranded_plan = || {
        vec![epigraph_jobs::StrandedPlan {
            plan_id: Uuid::nil(),
            state: "applying".to_string(),
            last_job_id: None,
            last_job_state: None,
            last_job_error: None,
        }]
    };
    let plan_stranded = jobs_drain::DrainReport {
        stranded_privatization_plans: stranded_plan(),
        ..jobs_drain::DrainReport::default()
    };
    assert_eq!(
        plan_stranded.exit_code(),
        jobs_drain::EXIT_PLAN_STRANDED,
        "a plan stranded mid-flight exited 0"
    );
    let plan_stranded_unregistered_late = jobs_drain::DrainReport {
        stranded_privatization_plans: stranded_plan(),
        pending_unregistered: unregistered(),
        out_of_time: true,
        ..jobs_drain::DrainReport::default()
    };
    assert_eq!(
        plan_stranded_unregistered_late.exit_code(),
        jobs_drain::EXIT_PLAN_STRANDED,
        "a stranded plan was hidden behind unregistered pending work or running out of time"
    );
    let failed_and_plan_stranded = jobs_drain::DrainReport {
        failures: vec![failure(true)],
        stranded_privatization_plans: stranded_plan(),
        ..jobs_drain::DrainReport::default()
    };
    assert_eq!(
        failed_and_plan_stranded.exit_code(),
        1,
        "a job failure was hidden behind a stranded plan"
    );
    for terminal in [false, true] {
        let failed = jobs_drain::DrainReport {
            failures: vec![failure(terminal)],
            ..jobs_drain::DrainReport::default()
        };
        assert_eq!(failed.exit_code(), 1, "terminal={terminal}");
        let failed_and_late = jobs_drain::DrainReport {
            failures: vec![failure(terminal)],
            out_of_time: true,
            ..jobs_drain::DrainReport::default()
        };
        assert_eq!(
            failed_and_late.exit_code(),
            1,
            "a failure in a run that also ran out of time exited as the unit's success code \
             (terminal={terminal})"
        );
    }
}

// ---------------------------------------------------------------------------
// The binary, on real LOGIN roles.
// ---------------------------------------------------------------------------

/// A LOGIN role in `parent`, and the database URL that logs in as it. The
/// role is dropped by [`drop_login`]. Its name is unique per test run; roles
/// are cluster-global.
async fn create_login(pool: &PgPool, parent: &str) -> (String, String) {
    let role = format!("drain_{}_{}", parent, Uuid::new_v4().simple());
    let password = Uuid::new_v4().simple().to_string();
    sqlx::query(&format!(
        "CREATE ROLE {role} LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '{password}' IN ROLE {parent}"
    ))
    .execute(pool)
    .await
    .expect("create the login");
    let base = viewer_fixture::database_url_for(pool).await;
    let (scheme_rest, _) = base.split_once('@').expect("the DSN carries credentials");
    let scheme = &scheme_rest[..scheme_rest.find("://").expect("a scheme") + 3];
    let host_path = &base[base.find('@').expect("@") + 1..];
    (
        role.clone(),
        format!("{scheme}{role}:{password}@{host_path}"),
    )
}

async fn drop_login(pool: &PgPool, role: &str) {
    let _ = sqlx::query(&format!("DROP ROLE IF EXISTS {role}"))
        .execute(pool)
        .await;
}

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

fn run_drain(database_url: &str, maintenance_url: Option<&str>) -> Run {
    let mut cmd = Command::new(BIN);
    cmd.env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("DATABASE_URL", database_url)
        .env("RUST_LOG", "warn")
        .current_dir(std::env::temp_dir());
    if let Some(m) = maintenance_url {
        cmd.env("MAINTENANCE_DATABASE_URL", m);
    }
    let out = cmd.output().expect("run drain_jobs");
    Run {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// A belief-mode flag that is not Unicode stops the run before a connection
/// (the DSNs name a port nothing listens on), by name.
#[cfg(unix)]
#[test]
fn the_binary_refuses_a_belief_mode_flag_that_is_not_unicode() {
    use std::os::unix::ffi::OsStrExt as _;
    let dsn = "postgres://nobody:nothing@127.0.0.1:1/unreachable";
    let out = Command::new(BIN)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("DATABASE_URL", dsn)
        .env("MAINTENANCE_DATABASE_URL", dsn)
        .env(
            "EPIGRAPH_COMPOUND_WRITE_GUARD",
            std::ffi::OsStr::from_bytes(b"refuse\xff"),
        )
        .current_dir(std::env::temp_dir())
        .output()
        .expect("run drain_jobs");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("EPIGRAPH_COMPOUND_WRITE_GUARD is set, but its value is not valid Unicode"),
        "{stderr}"
    );
}

/// The binary's three refusals and its two successes, on real logins:
///
/// * unset `MAINTENANCE_DATABASE_URL` (the application login as
///   `DATABASE_URL`): refused, exit 1, nothing drained;
/// * set to the APPLICATION login (unprivileged): refused, exit 1, nothing
///   drained;
/// * set to the maintenance login while another run holds the drain lock:
///   `{"locked": true}`, exit 0, nothing drained;
/// * set to the maintenance login: the job is drained, exit 0.
#[sqlx::test(migrations = "../../migrations")]
async fn the_binary_refuses_without_a_privileged_maintenance_login_and_yields_to_a_held_lock(
    pool: PgPool,
) {
    let (app_role, app_url) = create_login(&pool, "epigraph_app").await;
    let (maint_role, maint_url) = create_login(&pool, "epigraph_maintenance").await;
    viewer_fixture::grant_app_privileges(&pool, "epigraph_app").await;
    let job = enqueue(
        &pool,
        EpiGraphJob::ClusterGraph {
            resolution: 1.0,
            retain_runs: 5,
        },
    )
    .await;

    // Unset, with a PRIVILEGED login as DATABASE_URL: the fallback would work,
    // which is exactly why it is refused (the refusal's own text, not the
    // resolver's WARN that also names the variable).
    let unset = run_drain(&maint_url, None);
    assert_eq!(unset.code, Some(1), "{}", unset.stderr);
    assert!(
        unset
            .stderr
            .contains("runs only on an explicitly configured maintenance DSN"),
        "{}",
        unset.stderr
    );
    assert_eq!(
        job_state(&pool, job).await.0,
        "pending",
        "the fallback to a privileged DATABASE_URL drained a job"
    );
    let unpriv = run_drain(&app_url, Some(&app_url));
    assert_eq!(unpriv.code, Some(1), "{}", unpriv.stderr);
    assert!(
        unpriv.stderr.contains("does not satisfy epigraph_bypass()"),
        "{}",
        unpriv.stderr
    );
    assert_eq!(
        job_state(&pool, job).await.0,
        "pending",
        "a refused run drained a job"
    );

    // Another run holds the drain lock (a session lock, on its own connection).
    let mut holder = pool.acquire().await.expect("a lock-holding connection");
    let held = epigraph_db::repos::maintenance_lock::try_take(
        &mut holder,
        epigraph_db::repos::maintenance_lock::DRAIN_LOCK_KEY,
    )
    .await
    .expect("take the drain lock");
    assert!(held, "CALIBRATION: the drain lock was already held");
    let locked = run_drain(&app_url, Some(&maint_url));
    assert_eq!(locked.code, Some(0), "{}", locked.stderr);
    let report: serde_json::Value =
        serde_json::from_str(locked.stdout.trim()).expect("a JSON report");
    assert_eq!(report["locked"], true, "{report}");
    assert_eq!(
        job_state(&pool, job).await.0,
        "pending",
        "a run that found the lock held drained a job"
    );
    epigraph_db::repos::maintenance_lock::release(
        &mut holder,
        epigraph_db::repos::maintenance_lock::DRAIN_LOCK_KEY,
    )
    .await
    .expect("release the drain lock");
    drop(holder);

    let ok = run_drain(&app_url, Some(&maint_url));
    assert_eq!(ok.code, Some(0), "{}\n{}", ok.stdout, ok.stderr);
    let report: serde_json::Value = serde_json::from_str(ok.stdout.trim()).expect("a JSON report");
    assert_eq!(report["locked"], false, "{report}");
    assert_eq!(report["completed"], 1, "{report}");
    assert_eq!(job_state(&pool, job).await.0, "completed");

    drop_login(&pool, &app_role).await;
    drop_login(&pool, &maint_role).await;
}

/// The pending `embedding_generation` job 375's outbox trigger queued for
/// `claim` (seeded claims commit one statement at a time, so each has one).
async fn outbox_job_of(pool: &PgPool, claim: Uuid) -> Uuid {
    sqlx::query_scalar(
        "SELECT id FROM jobs WHERE job_type = 'embedding_generation' \
            AND payload #>> '{EmbeddingGeneration,claim_id}' = $1::text",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("CALIBRATION: 375's trigger queued exactly one job for the seeded claim")
}

async fn has_embedding(pool: &PgPool, claim: Uuid) -> bool {
    sqlx::query_scalar("SELECT embedding IS NOT NULL FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read claims.embedding")
}

/// A `workflows` row, opted out of embedding (migration 382) or not, that
/// `executes` each of `claims`, as the ingest executor writes it.
async fn seed_executing_workflow(pool: &PgPool, opted_out: bool, claims: &[Uuid]) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, generation, goal, metadata, embed_opt_out) \
         VALUES ($1, $2, 0, 'drain opt-out goal', '{}'::jsonb, $3)",
    )
    .bind(id)
    .bind(format!("drain-opt-out-{}", id.simple()))
    .bind(opted_out)
    .execute(pool)
    .await
    .expect("seed workflow");
    for claim in claims {
        sqlx::query(
            "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, $2, 'workflow', $3, 'claim', 'executes')",
        )
        .bind(Uuid::new_v4())
        .bind(id)
        .bind(claim)
        .execute(pool)
        .await
        .expect("seed executes edge");
    }
    id
}

/// An `embed: false` workflow plan is not sent to the provider by the drain
/// (backlog ef753ae9). Migration 375's trigger does not read
/// `workflows.embed_opt_out`, so each plan claim commits with a pending
/// `embedding_generation` job; the owning provider's drain, on the
/// maintenance login, must complete each as a skip and store no vector, while
/// still embedding a step of a workflow that did not opt out.
///
/// The plan covers both arms of the opt-out predicate: a claim the workflow
/// `executes`, and an `evolve_step` head that shares its lineage with no
/// `executes` edge of its own.
#[sqlx::test(migrations = "../../migrations")]
async fn the_drain_embeds_none_of_an_opted_out_plan(pool: PgPool) {
    let (agent, _group) = viewer_fixture::seed_agent_with_group(&pool, "drain-opt-out").await;
    let lineage = Uuid::new_v4();
    let step = viewer_fixture::seed_public_claim(&pool, agent, "private plan step").await;
    let evolved =
        viewer_fixture::seed_public_claim(&pool, agent, "private plan step, evolved").await;
    let control = viewer_fixture::seed_public_claim(&pool, agent, "public plan step").await;
    sqlx::query("UPDATE claims SET step_lineage_id = $1 WHERE id = ANY($2)")
        .bind(lineage)
        .bind(vec![step, evolved])
        .execute(&pool)
        .await
        .expect("give the step and its evolved head one lineage");
    seed_executing_workflow(&pool, true, &[step]).await;
    seed_executing_workflow(&pool, false, &[control]).await;
    let jobs = [
        outbox_job_of(&pool, step).await,
        outbox_job_of(&pool, evolved).await,
        outbox_job_of(&pool, control).await,
    ];

    let scoped = maintenance_scoped(&pool).await;
    assert_maintenance_posture(&scoped).await;
    let (runner, queue) = runner_on(&scoped, EmbeddingProviderKind::OpenAi);
    let report = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
        .await
        .expect("the drain ran");

    assert!(
        report.failures.is_empty(),
        "an opted-out plan's job must complete as a skip, not fail: {report:?}"
    );
    assert_eq!(report.exit_code(), 0, "{report:?}");
    for job in jobs {
        assert_eq!(job_state(&pool, job).await.0, "completed", "{report:?}");
    }
    assert!(
        has_embedding(&pool, control).await,
        "CALIBRATION: the drain embeds a step of a workflow that did not opt out"
    );
    for claim in [step, evolved] {
        assert!(
            !has_embedding(&pool, claim).await,
            "the drain embedded claim {claim} of an opted-out plan"
        );
    }
}

/// A drain-test handler that, while it runs, commits a pending
/// `embedding_generation` job: a claim written while the drain runs.
struct EnqueuesEmbeddingJob {
    pool: PgPool,
}

#[epigraph_jobs::async_trait]
impl epigraph_jobs::JobHandler for EnqueuesEmbeddingJob {
    async fn handle(
        &self,
        _job: &epigraph_jobs::Job,
    ) -> Result<epigraph_jobs::JobResult, epigraph_jobs::JobError> {
        enqueue(
            &self.pool,
            EpiGraphJob::EmbeddingGeneration {
                claim_id: Uuid::new_v4(),
            },
        )
        .await;
        Ok(epigraph_jobs::JobResult {
            output: serde_json::json!({}),
            execution_duration: Duration::ZERO,
            metadata: epigraph_jobs::JobResultMetadata::default(),
        })
    }

    fn job_type(&self) -> &str {
        "drain_test_enqueues_embedding"
    }
}

/// `--cancel-pending embedding_generation` keeps a run off exit 4 even when an
/// `embedding_generation` job commits DURING the run (since 375, any claim
/// written while a drain runs). The job queued mid-run is cancelled by the
/// same run, and both cancels are counted.
#[sqlx::test(migrations = "../../migrations")]
async fn cancel_pending_also_takes_a_job_queued_during_the_run(pool: PgPool) {
    let before = enqueue(
        &pool,
        EpiGraphJob::EmbeddingGeneration {
            claim_id: Uuid::new_v4(),
        },
    )
    .await;
    let trigger = enqueue_typed(&pool, "drain_test_enqueues_embedding", 3).await;

    let scoped = maintenance_scoped(&pool).await;
    let queue = PostgresJobQueue::new(scoped.inner().clone());
    let mut runner = epigraph_jobs::JobRunner::new(1, Arc::new(queue.clone()));
    runner.register_handler(Arc::new(EnqueuesEmbeddingJob { pool: pool.clone() }));

    let report = jobs_drain::drain_cancelling(
        &runner,
        &queue,
        Duration::from_secs(600),
        &["embedding_generation".to_string()],
    )
    .await
    .expect("the drain ran");

    assert_eq!(job_state(&pool, trigger).await.0, "completed");
    assert_eq!(job_state(&pool, before).await.0, "cancelled");
    let pending: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jobs WHERE job_type = 'embedding_generation' AND state = 'pending'",
    )
    .fetch_one(&pool)
    .await
    .expect("count pending embedding jobs");
    assert_eq!(pending, 0, "the job queued mid-run was left pending");
    assert_eq!(
        report.cancelled_unregistered,
        std::collections::BTreeMap::from([("embedding_generation".to_string(), 2_i64)]),
        "{report:?}"
    );
    assert!(report.pending_unregistered.is_empty(), "{report:?}");
    assert_eq!(
        report.exit_code(),
        0,
        "a run with --cancel-pending exited non-zero for a job queued while it ran: {report:?}"
    );
}

/// An embedding provider that answers every call with a 503 while `down`, and
/// is the deterministic mock otherwise. Counts the calls it gets.
struct OutageProvider {
    inner: epigraph_embeddings::MockProvider,
    down: std::sync::atomic::AtomicBool,
    calls: std::sync::atomic::AtomicU32,
}

impl OutageProvider {
    fn down() -> Arc<Self> {
        Arc::new(Self {
            inner: epigraph_embeddings::MockProvider::new(
                epigraph_embeddings::EmbeddingConfig::openai(1536),
            ),
            down: true.into(),
            calls: 0.into(),
        })
    }

    /// The calls since the last time this was asked.
    fn take_calls(&self) -> u32 {
        self.calls.swap(0, std::sync::atomic::Ordering::SeqCst)
    }
}

#[epigraph_jobs::async_trait]
impl epigraph_embeddings::EmbeddingService for OutageProvider {
    async fn generate(&self, text: &str) -> Result<Vec<f32>, epigraph_embeddings::EmbeddingError> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.down.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(epigraph_embeddings::EmbeddingError::ApiError {
                message: "upstream unavailable".to_string(),
                status_code: Some(503),
            });
        }
        self.inner.generate(text).await
    }

    async fn batch_generate(
        &self,
        texts: &[&str],
    ) -> Result<Vec<Vec<f32>>, epigraph_embeddings::EmbeddingError> {
        self.inner.batch_generate(texts).await
    }

    fn dimension(&self) -> usize {
        self.inner.dimension()
    }

    fn token_usage(&self) -> epigraph_embeddings::TokenUsage {
        self.inner.token_usage()
    }

    fn reset_token_usage(&self) {
        self.inner.reset_token_usage();
    }

    async fn health_check(&self) -> Result<(), epigraph_embeddings::EmbeddingError> {
        self.inner.health_check().await
    }
}

/// The production runner over `provider`, on the maintenance login.
fn runner_over(
    scoped: &Arc<ScopedPool>,
    provider: &Arc<OutageProvider>,
) -> (epigraph_jobs::JobRunner, PostgresJobQueue) {
    let queue = PostgresJobQueue::new(scoped.inner().clone());
    let embedder: Arc<dyn epigraph_embeddings::EmbeddingService> = provider.clone();
    let runner = jobs_drain::build_job_runner(
        Arc::clone(scoped),
        Arc::new(queue.clone()),
        embedder,
        EmbeddingProviderKind::OpenAi,
    );
    (runner, queue)
}

/// Make every waiting retry due now, as if its not-before time had passed.
async fn let_the_waits_pass(pool: &PgPool) {
    sqlx::query("UPDATE jobs SET run_after = now() - interval '1 second' WHERE state = 'pending'")
        .execute(pool)
        .await
        .expect("let the waits pass");
}

/// A provider outage longer than the retry budget costs no claim its vector
/// (backlog c1cea5b6). Five claims are queued and the provider answers 503 for
/// five runs, two more than a job's three attempts: every job stays `pending`
/// with no attempt used, and each run stops after three failures instead of
/// calling the provider for every queued claim. Once the provider answers
/// again, the next run embeds all five.
#[sqlx::test(migrations = "../../migrations")]
async fn a_provider_outage_leaves_the_jobs_pending_and_a_later_run_embeds_them(pool: PgPool) {
    let (agent, _group) = viewer_fixture::seed_agent_with_group(&pool, "drain-outage").await;
    let mut claims = Vec::new();
    for i in 0..5 {
        claims.push(
            viewer_fixture::seed_public_claim(&pool, agent, &format!("outage claim {i}")).await,
        );
    }
    let mut jobs = Vec::new();
    for claim in &claims {
        jobs.push(outbox_job_of(&pool, *claim).await);
    }

    let scoped = maintenance_scoped(&pool).await;
    let provider = OutageProvider::down();
    let (runner, queue) = runner_over(&scoped, &provider);
    for run in 1..=5 {
        let report = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
            .await
            .expect("drain");
        assert_eq!(
            provider.take_calls(),
            jobs_drain::PROVIDER_FAILURES_BEFORE_PAUSE,
            "run {run} did not stop calling a provider that is down: {report:?}"
        );
        assert_eq!(
            report.paused_provider_unavailable,
            std::collections::BTreeMap::from([("embedding_generation".to_string(), 2)]),
            "run {run}: the two jobs it did not reach must be reported"
        );
        assert!(
            report
                .failures
                .iter()
                .all(|f| !f.terminal && !f.attempt_used && f.retry_not_before.is_some()),
            "run {run}: {report:?}"
        );
        assert_eq!(report.exit_code(), 1, "an outage must alert");
        assert!(!report.out_of_time, "{report:?}");
        for job in &jobs {
            assert_eq!(job_state(&pool, *job).await.0, "pending", "run {run}");
            assert_eq!(wait_and_retries(&pool, *job).await.1, 0, "run {run}");
        }
        let_the_waits_pass(&pool).await;
    }

    provider
        .down
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let report = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
        .await
        .expect("drain");
    assert_eq!(report.completed, 5, "{report:?}");
    assert!(report.paused_provider_unavailable.is_empty(), "{report:?}");
    assert_eq!(report.exit_code(), 0, "{report:?}");
    for claim in claims {
        assert!(has_embedding(&pool, claim).await);
    }
}

/// The outage exemption ends at `MAX_PROVIDER_OUTAGE_AGE`: an older job uses
/// its attempts on the same 503 and is then given up, `failed`, with an error
/// that says so on the row and in the run's report. It is never retried for
/// ever.
#[sqlx::test(migrations = "../../migrations")]
async fn a_job_past_the_outage_age_limit_is_given_up_and_reported(pool: PgPool) {
    let (agent, _group) = viewer_fixture::seed_agent_with_group(&pool, "drain-outage-age").await;
    let claim = viewer_fixture::seed_public_claim(&pool, agent, "an old outage claim").await;
    let job = outbox_job_of(&pool, claim).await;
    sqlx::query("UPDATE jobs SET created_at = now() - make_interval(secs => $2) WHERE id = $1")
        .bind(job)
        .bind(epigraph_jobs::MAX_PROVIDER_OUTAGE_AGE.as_secs_f64() + 60.0)
        .execute(&pool)
        .await
        .expect("age the job past the limit");

    let scoped = maintenance_scoped(&pool).await;
    let provider = OutageProvider::down();
    let (runner, queue) = runner_over(&scoped, &provider);
    for attempt in 1..=3 {
        let report = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
            .await
            .expect("drain");
        assert_eq!(report.failures.len(), 1, "attempt {attempt}: {report:?}");
        let failure = &report.failures[0];
        assert!(failure.attempt_used, "attempt {attempt}: {report:?}");
        assert_eq!(failure.terminal, attempt == 3, "attempt {attempt}");
        let (state, error) = job_state(&pool, job).await;
        assert_eq!(state, if attempt == 3 { "failed" } else { "pending" });
        assert_eq!(
            error.as_deref(),
            Some(failure.error.as_str()),
            "the row and the report must say the same"
        );
        assert_eq!(
            failure.error.starts_with("given up: "),
            attempt == 3,
            "attempt {attempt}: {}",
            failure.error
        );
        let_the_waits_pass(&pool).await;
    }
    jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
        .await
        .expect("drain");
    assert_eq!(
        provider.take_calls(),
        3,
        "a job that was given up was tried again"
    );
}

/// A handler of `drain_test_ok` jobs that always succeeds.
struct Succeeds;

#[epigraph_jobs::async_trait]
impl epigraph_jobs::JobHandler for Succeeds {
    async fn handle(
        &self,
        _job: &epigraph_jobs::Job,
    ) -> Result<epigraph_jobs::JobResult, epigraph_jobs::JobError> {
        Ok(epigraph_jobs::JobResult {
            output: serde_json::json!({}),
            execution_duration: Duration::ZERO,
            metadata: epigraph_jobs::JobResultMetadata::default(),
        })
    }

    fn job_type(&self) -> &str {
        "drain_test_ok"
    }
}

/// A provider outage pauses only the job type that needs the provider: a job
/// of another type queued BEHIND all of the failing ones still runs.
#[sqlx::test(migrations = "../../migrations")]
async fn an_outage_of_one_types_provider_does_not_stop_the_other_types(pool: PgPool) {
    for _ in 0..5 {
        enqueue_typed(&pool, "drain_test_outage", 3).await;
    }
    let other = enqueue_typed(&pool, "drain_test_ok", 1).await;

    let scoped = maintenance_scoped(&pool).await;
    let handler = FailsWith::at_once(
        "drain_test_outage",
        epigraph_jobs::JobError::ProviderUnavailable {
            message: "503".to_string(),
            retry_after_secs: 0,
        },
    );
    let calls = Arc::clone(&handler.calls);
    let queue = PostgresJobQueue::new(scoped.inner().clone());
    let mut runner = epigraph_jobs::JobRunner::new(1, Arc::new(queue.clone()));
    runner.register_handler(Arc::new(handler));
    runner.register_handler(Arc::new(Succeeds));

    let report = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
        .await
        .expect("drain");
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        jobs_drain::PROVIDER_FAILURES_BEFORE_PAUSE
    );
    assert_eq!(job_state(&pool, other).await.0, "completed", "{report:?}");
    assert_eq!(
        report.paused_provider_unavailable,
        std::collections::BTreeMap::from([("drain_test_outage".to_string(), 2)])
    );
}

/// A claim superseded before the drain reached its job leaves the run clean:
/// the job completes, nothing is listed in `failures`, and the exit code is 0.
/// The successor's own job, in the same run, stores its vector, which shows
/// the drain's login reads the rows (a hidden row would look deleted).
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_superseded_before_its_job_ran_leaves_exit_0(pool: PgPool) {
    let (agent, _group) = viewer_fixture::seed_agent_with_group(&pool, "drain-superseded").await;
    let old = viewer_fixture::seed_public_claim(&pool, agent, "the first wording").await;
    let (successor, _) = epigraph_db::ClaimRepository::supersede(
        &pool,
        epigraph_core::ClaimId::from_uuid(old),
        "the second wording",
        epigraph_core::TruthValue::new(0.7).expect("in range"),
        "reworded before the drain ran",
        epigraph_db::SupersedeActor::new(agent, epigraph_db::SupersedeTool::SupersedeClaim),
    )
    .await
    .expect("supersede the claim");
    assert_ne!(old, successor, "CALIBRATION");
    let old_job = outbox_job_of(&pool, old).await;
    let successor_job = outbox_job_of(&pool, successor).await;
    assert_eq!(
        job_state(&pool, old_job).await.0,
        "pending",
        "CALIBRATION: superseding a claim leaves its queued job in place"
    );

    let scoped = maintenance_scoped(&pool).await;
    assert_maintenance_posture(&scoped).await;
    let (runner, queue) = runner_on(&scoped, EmbeddingProviderKind::OpenAi);
    let report = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
        .await
        .expect("the drain ran");

    assert!(report.failures.is_empty(), "{report:?}");
    assert_eq!(report.exit_code(), 0, "{report:?}");
    assert_eq!(
        job_state(&pool, old_job).await,
        ("completed".to_string(), None)
    );
    assert_eq!(job_state(&pool, successor_job).await.0, "completed");
    assert!(!has_embedding(&pool, old).await);
    assert!(
        has_embedding(&pool, successor).await,
        "the claim that is current must still be embedded"
    );
}

/// A text read that cannot run is NOT a skip, even for a claim that is owed no
/// vector: the drain does not know that yet. `claim_encryption` is renamed
/// away, which only the text read uses (the two checks before it do not), so
/// every attempt fails there: exit 1 each run, retried until the third attempt
/// ends the job in `failed`. A second claim's job, read again once the table
/// is back, embeds.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_text_read_is_retried_and_then_fails_loudly(pool: PgPool) {
    async fn rename(pool: &PgPool, from: &str, to: &str) {
        sqlx::query(&format!("ALTER TABLE public.{from} RENAME TO {to}"))
            .execute(pool)
            .await
            .expect("rename the table");
    }
    let (agent, _group) = viewer_fixture::seed_agent_with_group(&pool, "drain-read-fails").await;
    let given_up = viewer_fixture::seed_public_claim(&pool, agent, "read never works").await;
    let given_up_job = outbox_job_of(&pool, given_up).await;

    let scoped = maintenance_scoped(&pool).await;
    let (runner, queue) = runner_on(&scoped, EmbeddingProviderKind::OpenAi);
    rename(&pool, "claim_encryption", "claim_encryption_away").await;
    for run in 1..=3 {
        let report = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
            .await
            .expect("the drain ran");
        assert_eq!(report.exit_code(), 1, "run {run}: {report:?}");
        assert_eq!(report.failures.len(), 1, "run {run}: {report:?}");
        assert_eq!(report.failures[0].terminal, run == 3, "run {run}");
        let (state, error) = job_state(&pool, given_up_job).await;
        assert_eq!(state, if run == 3 { "failed" } else { "pending" });
        assert!(
            error
                .as_deref()
                .is_some_and(|e| e.contains("text read failed")),
            "run {run}: the job must fail at the text read, got {error:?}"
        );
        let_the_waits_pass(&pool).await;
    }
    rename(&pool, "claim_encryption_away", "claim_encryption").await;

    let recovers = viewer_fixture::seed_public_claim(&pool, agent, "read works later").await;
    let recovers_job = outbox_job_of(&pool, recovers).await;
    rename(&pool, "claim_encryption", "claim_encryption_away").await;
    let report = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
        .await
        .expect("the drain ran");
    assert_eq!(report.exit_code(), 1, "{report:?}");
    rename(&pool, "claim_encryption_away", "claim_encryption").await;
    let_the_waits_pass(&pool).await;
    let report = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
        .await
        .expect("the drain ran");
    assert_eq!(report.exit_code(), 0, "{report:?}");
    assert_eq!(job_state(&pool, recovers_job).await.0, "completed");
    assert!(has_embedding(&pool, recovers).await);
}

/// A provider that, while it is called for the claim whose text it holds, makes
/// that claim leave the embedded population, then answers with a vector.
struct RetiresDuringCall {
    inner: epigraph_embeddings::MockProvider,
    pool: PgPool,
    agent: Uuid,
    group: Uuid,
    retired: Uuid,
    sealed: Uuid,
    deleted: Uuid,
}

#[epigraph_jobs::async_trait]
impl epigraph_embeddings::EmbeddingService for RetiresDuringCall {
    async fn generate(&self, text: &str) -> Result<Vec<f32>, epigraph_embeddings::EmbeddingError> {
        match text {
            "retired during the call" => {
                epigraph_db::ClaimRepository::supersede(
                    &self.pool,
                    epigraph_core::ClaimId::from_uuid(self.retired),
                    "the wording that replaced it",
                    epigraph_core::TruthValue::new(0.7).expect("in range"),
                    "reworded while the provider was called",
                    epigraph_db::SupersedeActor::new(
                        self.agent,
                        epigraph_db::SupersedeTool::SupersedeClaim,
                    ),
                )
                .await
                .expect("supersede the claim");
            }
            "sealed during the call" => {
                sqlx::query(
                    "INSERT INTO group_key_epochs (group_id, epoch, status) \
                     VALUES ($1, 0, 'active') ON CONFLICT DO NOTHING",
                )
                .bind(self.group)
                .execute(&self.pool)
                .await
                .expect("seed the group key epoch the FK requires");
                sqlx::query(
                    "INSERT INTO claim_encryption (claim_id, group_id, epoch, privacy_tier, \
                                                   encrypted_content) \
                     VALUES ($1, $2, 0, 'fully_private', decode('0badc0de', 'hex'))",
                )
                .bind(self.sealed)
                .bind(self.group)
                .execute(&self.pool)
                .await
                .expect("seal the claim");
            }
            "deleted during the call" => {
                sqlx::query("DELETE FROM claims WHERE id = $1")
                    .bind(self.deleted)
                    .execute(&self.pool)
                    .await
                    .expect("delete the claim");
            }
            _ => {}
        }
        self.inner.generate(text).await
    }

    async fn batch_generate(
        &self,
        texts: &[&str],
    ) -> Result<Vec<Vec<f32>>, epigraph_embeddings::EmbeddingError> {
        self.inner.batch_generate(texts).await
    }

    fn dimension(&self) -> usize {
        self.inner.dimension()
    }

    fn token_usage(&self) -> epigraph_embeddings::TokenUsage {
        self.inner.token_usage()
    }

    fn reset_token_usage(&self) {
        self.inner.reset_token_usage();
    }

    async fn health_check(&self) -> Result<(), epigraph_embeddings::EmbeddingError> {
        self.inner.health_check().await
    }
}

/// A claim superseded, sealed or deleted WHILE the provider is called for it
/// leaves the run clean: no vector is stored, its job completes and the drain
/// exits 0. The provider makes each change itself, between the handler's text
/// read and its store.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_retired_during_the_provider_call_leaves_exit_0(pool: PgPool) {
    let (agent, group) = viewer_fixture::seed_agent_with_group(&pool, "drain-mid-call").await;
    let retired = viewer_fixture::seed_public_claim(&pool, agent, "retired during the call").await;
    let sealed =
        viewer_fixture::seed_group_claim(&pool, agent, group, "sealed during the call").await;
    let deleted = viewer_fixture::seed_public_claim(&pool, agent, "deleted during the call").await;
    let mut jobs = Vec::new();
    for claim in [retired, sealed, deleted] {
        jobs.push(outbox_job_of(&pool, claim).await);
    }

    let scoped = maintenance_scoped(&pool).await;
    let queue = PostgresJobQueue::new(scoped.inner().clone());
    let runner = jobs_drain::build_job_runner(
        Arc::clone(&scoped),
        Arc::new(queue.clone()),
        Arc::new(RetiresDuringCall {
            inner: epigraph_embeddings::MockProvider::new(
                epigraph_embeddings::EmbeddingConfig::openai(1536),
            ),
            pool: pool.clone(),
            agent,
            group,
            retired,
            sealed,
            deleted,
        }),
        EmbeddingProviderKind::OpenAi,
    );
    let report = jobs_drain::drain(&runner, &queue, Duration::from_secs(600))
        .await
        .expect("the drain ran");

    let (current, sealed_rows, deleted_rows): (bool, i64, i64) = sqlx::query_as(
        "SELECT (SELECT is_current FROM claims WHERE id = $1), \
                (SELECT count(*) FROM claim_encryption WHERE claim_id = $2), \
                (SELECT count(*) FROM claims WHERE id = $3)",
    )
    .bind(retired)
    .bind(sealed)
    .bind(deleted)
    .fetch_one(&pool)
    .await
    .expect("read what the provider changed");
    assert_eq!(
        (current, sealed_rows, deleted_rows),
        (false, 1, 0),
        "CALIBRATION: the provider was called for each claim and changed it"
    );
    assert!(report.failures.is_empty(), "{report:?}");
    assert_eq!(report.exit_code(), 0, "{report:?}");
    for job in jobs {
        assert_eq!(job_state(&pool, job).await, ("completed".to_string(), None));
    }
    assert!(!has_embedding(&pool, retired).await);
    assert!(!has_embedding(&pool, sealed).await);
}
