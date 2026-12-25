//! The job queue's drain, run by the `drain_jobs` timer binary (operator
//! decision D9, batch W12a).
//!
//! # Why the queue left `server`
//!
//! Before D9 `bin/server.rs` ran a `JobRunner` forever on a job pool built from
//! the maintenance DSN, beside a stale-job reaper. D9 removes the maintenance
//! DSN from every request-serving process, so the queue moved to a scheduled,
//! privileged binary: `drain_jobs`, run by `epigraph-jobs-drain.timer` as a
//! non-superuser LOGIN in `epigraph_maintenance`. Each run reaps stale
//! `running` rows, then drains the queue until it is empty or the run is out
//! of time, and exits.
//!
//! # This module is the ONE place the handlers are registered
//!
//! [`build_job_runner`] is the registration `bin/server.rs` used to carry,
//! moved here whole (the six handlers and the provider gate on the embedding
//! one), and only `bin/drain_jobs.rs` calls it.
//! `crates/epigraph-db/tests/maintenance_surface_register.rs` pins that no
//! other request-path source constructs a job runner or a job queue.
//!
//! In the library, not in the binary, because a type or function defined in a
//! `[[bin]]` exports nothing: the drain's behaviour is tested by driving
//! [`drain`] directly on a maintenance login.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use epigraph_jobs::{
    cluster_graph::ClusterGraphHandler,
    privatization::{
        PrivatizationApplyHandler, PrivatizationResealHandler, PrivatizationRevertHandler,
    },
    ConfigurableEmbeddingHandler, EvidenceEmbeddingHandler, JobError, JobQueue, JobRunner,
    JobState, PostgresJobQueue,
};
use serde::Serialize;
use uuid::Uuid;

use crate::embedding_restore::{
    ClaimEmbeddingJobService, EmbeddingProviderKind, EvidenceEmbeddingRestoreService,
};

/// A job left in `running` longer than this is reaped at the start of a run.
/// It exceeds the 45-minute statement timeout, so a job that is legitimately
/// running is never reset out from under itself.
///
/// A reap COUNTS as a used attempt ([`PostgresJobQueue::reap_stale_jobs_counting_attempts`]):
/// a job that outlives the unit's start timeout is killed by systemd, and an
/// uncounted reset would re-run it and have it killed again forever. The
/// counted reset bounds that loop by the job's `max_retries`, then fails the
/// row (a failure of the run: exit 1). A counted reset back to `pending` waits
/// out its handler's backoff like any retry, so the run that reaped it does not
/// claim it again at once. A one-attempt row (`max_retries <= 1`:
/// the privatization apply, revert and reseal jobs) is reset uncounted and
/// re-delivered to its handler instead, at most
/// [`epigraph_jobs::MAX_CRASH_REDELIVERIES`] times (migration 220's
/// `redelivery_count`); the reap after that fails it, also exit 1. (The
/// unseal's `embedding_generation` jobs carry a retry budget since backlog
/// 1320b4e3, so their reaps count.)
pub const STALE_AFTER: Duration = Duration::from_secs(90 * 60);

/// The per-connection statement timeout of the drain's pool, unless
/// `EPIGRAPH_JOB_STATEMENT_TIMEOUT_MS` overrides it: a runaway clustering query,
/// or a backend orphaned by a hard restart, self-aborts instead of grinding for
/// hours and saturating Postgres (incident 2026-05-29).
pub const DEFAULT_STATEMENT_TIMEOUT: Duration = Duration::from_secs(45 * 60);

/// The default `--max-runtime`: the run stops claiming new jobs after this.
pub const DEFAULT_MAX_RUNTIME: Duration = Duration::from_secs(50 * 60);

/// How many jobs of one type may fail in a row on an unavailable provider
/// ([`JobError::ProviderUnavailable`]) before the run stops claiming that type
/// (backlog c1cea5b6). More than one, so that a single input the provider
/// always answers with a 5xx cannot keep the jobs behind it waiting; small,
/// because each failure can cost the provider client's full timeout.
pub const PROVIDER_FAILURES_BEFORE_PAUSE: u32 = 3;

/// Build the job runner with every production handler registered, on the
/// maintenance pool.
///
/// `handler_scoped` must be the drain's maintenance `ScopedPool` (the
/// privatization handlers need `unscoped_for_maintenance`, the only mint of the
/// lease `Viewer::system` requires); `queue` is the queue the runner claims
/// from; `embedder` and `provider` come from
/// [`crate::embedding_restore::embedding_service_from_env`].
///
/// # The embedding handler is registered CONDITIONALLY
///
/// `embedding_generation` is enqueued for EVERY new claim that commits
/// without a vector (migration 375's outbox trigger, `claims_enqueue_embedding`)
/// and once per restored claim by `unseal-commit`. It is registered only when
/// the provider OWNS `claims.embedding`
/// ([`EmbeddingProviderKind::may_restore_claim_embeddings`]). The provider
/// chain falls through to a mock without failing, which is correct for a query
/// path and destructive for a write path: an unconditional registration would
/// fill the live ANN column with vectors from whatever provider happened to be
/// configured. Declining leaves the jobs pending, and every run reports them
/// and exits [`EXIT_PENDING_UNREGISTERED`] until a run that registers the type
/// drains them or an operator cancels them (`drain_jobs --cancel-pending
/// embedding_generation`, [`drain_cancelling`]). Since 375 such jobs arrive
/// with every claim write, so on an instance whose provider does not own the
/// column that is not a one-off clean-up: its drain must pass
/// `--cancel-pending embedding_generation` on EVERY run (in the unit's
/// command line), or every run exits 4. (On an instance whose provider owns the
/// column the flag is refused, exit 1: the type has a handler there.) The
/// claims keep a NULL `claims.embedding` until `embed_backfill` runs with an
/// owning provider; `epigraph-cli reembed` does not restore them (it writes
/// `embedding_3072`).
///
/// `evidence_embedding_generation`, which `unseal-commit` queues once per
/// restored evidence row, is registered under the same condition and for the
/// same reason: `evidence.embedding` holds the same provider's vectors. An
/// instance that passes `--cancel-pending embedding_generation` needs
/// `--cancel-pending evidence_embedding_generation` too if it unseals claims.
///
/// # The privatization handlers are registered together
///
/// An unregistered privatization job type would leave a plan mid-flight
/// forever with no error, so `privatization_apply`, `privatization_revert` and
/// `privatization_reseal` are registered side by side. (Under D9 the lifecycle
/// routes that enqueue them answer 501 MOVED; the handlers stay registered so
/// any job already queued is still carried out.)
#[must_use]
pub fn build_job_runner(
    handler_scoped: Arc<epigraph_db::ScopedPool>,
    queue: Arc<dyn JobQueue>,
    embedder: Arc<dyn epigraph_embeddings::EmbeddingService>,
    provider: EmbeddingProviderKind,
) -> JobRunner {
    let handler_pool = Arc::new(handler_scoped.inner().clone());
    // One worker: the drain processes jobs one at a time (see `drain`), and
    // `JobRunner::start` is never called, so the count is not used for
    // concurrency. It is 1 so nothing reads as if it were.
    let mut runner = JobRunner::new(1, Arc::clone(&queue));
    runner.register_handler(Arc::new(ClusterGraphHandler::new(Arc::clone(
        &handler_pool,
    ))));
    runner.register_handler(Arc::new(PrivatizationApplyHandler::new(Arc::clone(
        &handler_scoped,
    ))));
    runner.register_handler(Arc::new(PrivatizationRevertHandler::new(Arc::clone(
        &handler_scoped,
    ))));
    runner.register_handler(Arc::new(PrivatizationResealHandler::new(Arc::clone(
        &handler_scoped,
    ))));
    if provider.may_restore_claim_embeddings() {
        runner.register_handler(Arc::new(ConfigurableEmbeddingHandler::new(Arc::new(
            ClaimEmbeddingJobService::new(Arc::clone(&handler_scoped), Arc::clone(&embedder)),
        ))));
        runner.register_handler(Arc::new(EvidenceEmbeddingHandler::new(Arc::new(
            EvidenceEmbeddingRestoreService::new(Arc::clone(&handler_scoped), embedder),
        ))));
        tracing::info!(
            provider = provider.as_str(),
            "embedding_generation and evidence_embedding_generation handlers registered; \
             unsealed claims and their evidence regain their vectors"
        );
    } else {
        tracing::warn!(
            provider = provider.as_str(),
            "embedding_generation and evidence_embedding_generation NOT registered: this \
             provider must not write claims.embedding or evidence.embedding. \
             Unsealed claims keep NULL vectors until `embed_backfill` runs with an owning \
             provider; their pending jobs wait (exit 4) until cancelled with `--cancel-pending`"
        );
    }
    runner
}

/// One job the run could not complete.
#[derive(Debug, Clone, Serialize)]
pub struct DrainFailure {
    /// The job row.
    pub job_id: Uuid,
    /// Its type.
    pub job_type: String,
    /// The handler's error.
    pub error: String,
    /// `true`: it is now `failed`, because it used its last retry or because
    /// its error is one a retry cannot fix (see [`failure_is_terminal`]).
    /// `false`: it is back to `pending`, and the first run at or after
    /// `retry_not_before` retries it.
    pub terminal: bool,
    /// `false`: an unavailable provider failed it, and the failure did not use
    /// up one of its attempts ([`epigraph_jobs::failure_uses_an_attempt`]).
    pub attempt_used: bool,
    /// For a retryable failure, the row's stored not-before time (`jobs.run_after`,
    /// migration 261): when this run failed it, plus the handler's
    /// `JobHandler::backoff` for the retry. `None` for a terminal failure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_not_before: Option<chrono::DateTime<chrono::Utc>>,
}

/// What one drain run did. Printed as JSON by `drain_jobs`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct DrainReport {
    /// `true` when another run held the drain lock, so this one did nothing.
    /// Set by the binary, never by [`drain`].
    pub locked: bool,
    /// Stale `running` rows reset to `pending` before draining. A stale row
    /// whose reap used its last attempt is not counted here: it is `failed`
    /// and listed in `failures` (terminal).
    pub recovered_stale: u64,
    /// The job types this run had a handler for.
    pub registered: Vec<String>,
    /// Jobs completed.
    pub completed: u64,
    /// Jobs whose handler failed, terminal or awaiting the next run's retry.
    pub failures: Vec<DrainFailure>,
    /// `true` when the run stopped claiming jobs because `max_runtime` ran out
    /// with work still pending.
    pub out_of_time: bool,
    /// Job types this run stopped claiming because their provider was
    /// unavailable for [`PROVIDER_FAILURES_BEFORE_PAUSE`] jobs in a row, each
    /// with the number of due jobs left `pending`, untouched, for the next
    /// run. The failures themselves are in `failures`, so such a run exits 1.
    /// Empty when no provider was down.
    pub paused_provider_unavailable: BTreeMap<String, i64>,
    /// Pending jobs of a type this run has NO handler for, counted per type at
    /// the end of the run. The drain never claims them, so they wait until a
    /// run registers their type (an `embedding_generation` job on an instance
    /// whose embedding provider may not write `claims.embedding`, which since
    /// migration 375 every new claim enqueues, or a type no handler exists for
    /// at all). A type named in `--cancel-pending` is not counted. Empty when
    /// there are none.
    pub pending_unregistered: BTreeMap<String, i64>,
    /// Pending jobs this run CANCELLED because the operator named their type
    /// in `--cancel-pending` ([`drain_cancelling`]), per type. Each such type
    /// had no handler in this run. The sum of the cancel at the start of the
    /// run and the one before the end-of-run count. Empty when none were named
    /// or none were pending.
    pub cancelled_unregistered: BTreeMap<String, i64>,
    /// Privatization plans in `applying` or `reverting` that no pending or
    /// running apply or revert job names, read at the end of the run
    /// ([`PostgresJobQueue::stranded_privatization_plans`], backlog
    /// e8c8dd03). Nothing will move them: their job ended (most often failed
    /// by the reaper after its crash re-deliveries) and left the plan
    /// mid-flight, its claims possibly part-moved. They are reported on EVERY
    /// run until an operator recovers them (abort, then revert:
    /// `epigraph-operator privatization abort|revert --plan <id>`, backlog
    /// bb682f72), so the run exits [`EXIT_PLAN_STRANDED`] instead of 0. Empty
    /// when there are none.
    pub stranded_privatization_plans: Vec<epigraph_jobs::StrandedPlan>,
}

/// The `error_message` of a pending job `drain_jobs --cancel-pending` cancelled.
pub const CANCELLED_UNREGISTERED_MESSAGE: &str =
    "cancelled by drain_jobs --cancel-pending: no handler for this job type is registered \
     on this instance";

/// The exit code of a run that left pending jobs no handler of this run can
/// claim (and had no job failure): see [`DrainReport::exit_code`].
pub const EXIT_PENDING_UNREGISTERED: i32 = 4;

/// The exit code of a run that found a privatization plan stranded in
/// `applying` or `reverting` (and had no job failure): see
/// [`DrainReport::exit_code`] and [`DrainReport::stranded_privatization_plans`].
pub const EXIT_PLAN_STRANDED: i32 = 5;

impl DrainReport {
    /// The process exit code: 1 when any job failed in this run, retryable or
    /// terminal; otherwise 5 ([`EXIT_PLAN_STRANDED`]) when a privatization
    /// plan is stranded mid-flight; otherwise 4 ([`EXIT_PENDING_UNREGISTERED`])
    /// when pending jobs of an unregistered type are waiting; otherwise 3 when
    /// the run ran out of time with work pending; otherwise 0 (drained, or
    /// locked).
    ///
    /// A retryable failure is a failed run: the job is back to `pending` and
    /// a later run retries it once its backoff has passed, but an operator
    /// hears about it the first time
    /// (the timer's `OnFailure=` alert), not only once its retries are spent.
    /// A failure outranks running out of time because the unit treats exit 3
    /// as success (`SuccessExitStatus=3`): a failure in a long run must not be
    /// reported as a clean continuation.
    ///
    /// Unregistered pending work is its own code, not 0: before it the run
    /// exited 0 while those jobs sat in the queue for ever, which reads as
    /// "drained" (backlog f5448fed). It outranks 3 for the same reason a
    /// failure does, and ranks below 1 so a job failure is never hidden.
    ///
    /// A stranded plan (backlog e8c8dd03) is its own code too. The run that
    /// reaps its job already exits 1, but every later run used to exit 0
    /// while the plan sat mid-flight with part of its claims moved, which
    /// reads as "healthy". It outranks 4: a plan whose claims are half-moved
    /// is the more urgent of the two, and both mean an operator must act.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        if !self.failures.is_empty() {
            1
        } else if !self.stranded_privatization_plans.is_empty() {
            EXIT_PLAN_STRANDED
        } else if !self.pending_unregistered.is_empty() {
            EXIT_PENDING_UNREGISTERED
        } else if self.out_of_time {
            3
        } else {
            0
        }
    }
}

/// Whether a handler failure ends the job (`failed`) instead of sending it back
/// to `pending` for the next run.
///
/// Two ways to be terminal: the retries are used up, or the error says a retry
/// cannot help ([`JobError::should_retry`] is false: a payload that does not
/// parse, a handler's refusal, a blocked address). The second used to be
/// ignored, so such a job was re-run on every drain until its retries were
/// spent, failing the unit each time for a failure known to be permanent on
/// the first.
#[must_use]
pub const fn failure_is_terminal(error: &JobError, retry_count: u32, max_retries: u32) -> bool {
    !error.should_retry() || retry_count >= max_retries
}

/// Drain the queue once: reap stale `running` rows (a counted attempt, see
/// [`STALE_AFTER`]), then claim and run the oldest pending job of a registered
/// type, one at a time, until none is left or `max_runtime` has elapsed.
///
/// Each job's final state is written back: `completed` (`JobQueue::update`);
/// or, on a handler error, `failed` once its retries are used up or at once
/// when the error is not retryable ([`failure_is_terminal`]); or else
/// `pending` again with the retry counted and a not-before time
/// ([`PostgresJobQueue::requeue_after`]).
///
/// # A retry waits out the handler's backoff
///
/// The not-before time is `now() + handler.backoff(retry_count - 1)`, the
/// same attempt index the in-process `JobRunner` worker loop sleeps for (or,
/// for a [`JobError::RateLimited`] failure, `now() + retry_after_secs` when
/// that is later: [`epigraph_jobs::retry_delay`]), and
/// no run claims the row before it (backlog 6cf042a9). Nor does THIS run claim
/// it again even once it is due (it is excluded for the rest of the run, so a
/// short backoff cannot spin a failing job through its retry budget in one
/// run). A retry therefore waits for the later of the handler's backoff and
/// the next timer run. Before 261 the drain wrote no such time, so a handler
/// that backs off exponentially, for example against a rate-limited
/// provider, was retried at the timer's cadence whatever its backoff said.
///
/// # A provider outage does not use up the jobs' attempts
///
/// A job failed by [`JobError::ProviderUnavailable`] goes back to `pending`
/// with its attempts intact, due no sooner than
/// [`epigraph_jobs::PROVIDER_OUTAGE_RETRY_DELAY`] later. After
/// [`PROVIDER_FAILURES_BEFORE_PAUSE`] of them in a row the run stops claiming
/// that job type and carries on with the others
/// ([`DrainReport::paused_provider_unavailable`]). A job older than
/// [`epigraph_jobs::MAX_PROVIDER_OUTAGE_AGE`] uses an attempt each time, and
/// the run that spends its last one gives it up: `failed`, a terminal entry in
/// [`DrainReport::failures`] whose error says so (backlog c1cea5b6).
///
/// # Errors
/// A database error reading or claiming from the queue (the run stops; the
/// rows it had not reached are untouched).
pub async fn drain(
    runner: &JobRunner,
    queue: &PostgresJobQueue,
    max_runtime: Duration,
) -> Result<DrainReport, JobError> {
    drain_cancelling(runner, queue, max_runtime, &[]).await
}

/// [`drain`], after cancelling every pending job whose type is in `cancel`
/// (`drain_jobs --cancel-pending <TYPE>`, repeatable).
///
/// This is the supported way out of exit [`EXIT_PENDING_UNREGISTERED`] on an
/// instance that will never register a type, such as `embedding_generation`
/// where the embedding provider may not write `claims.embedding`: without it
/// those rows keep every run at exit 4 and only raw SQL on `jobs` clears them.
/// For `embedding_generation` such an instance passes it on EVERY run, not
/// once: migration 375's outbox trigger enqueues one job per new claim, so the
/// pending set refills between runs.
/// The cancel runs TWICE, at the start of the run and again just before the
/// end-of-run count, because claims keep committing during a run (each with
/// its job). The cancelled rows end `cancelled` with
/// [`CANCELLED_UNREGISTERED_MESSAGE`] and are counted, both passes summed, in
/// [`DrainReport::cancelled_unregistered`]. `pending_unregistered` does not
/// count the named types at all, so a run that cancels the only such type
/// exits 0 (or 3) even when a job of it commits after the second cancel; that
/// job is cancelled by the next run.
///
/// # Errors
/// `JobError::PermanentFailure`, before ANY write (no reap, no cancel), when a
/// type in `cancel` has a handler in this run: those jobs are work this run
/// can do, and cancelling them would discard it. Otherwise as [`drain`].
pub async fn drain_cancelling(
    runner: &JobRunner,
    queue: &PostgresJobQueue,
    max_runtime: Duration,
    cancel: &[String],
) -> Result<DrainReport, JobError> {
    let started = Instant::now();
    let registered = runner.registered_job_types();
    let refused: Vec<&String> = cancel.iter().filter(|t| registered.contains(t)).collect();
    if !refused.is_empty() {
        return Err(JobError::PermanentFailure {
            message: format!(
                "refusing --cancel-pending for {refused:?}: this run has a handler for it, so its \
                 pending jobs are work the drain can do"
            ),
        });
    }
    // A counted reset waits out the handler's backoff for the retry it counted
    // (backlog 000cca08); a type with no handler in this run gets the default.
    let reap_backoff = |job_type: &str, attempt: u32| {
        runner
            .retry_backoff(job_type, attempt)
            .unwrap_or_else(|| epigraph_jobs::default_backoff(attempt))
    };
    let reaped = queue
        .reap_stale_jobs_counting_attempts(STALE_AFTER, &reap_backoff)
        .await?;
    let mut report = DrainReport {
        recovered_stale: reaped.iter().filter(|r| !r.failed).count() as u64,
        failures: reaped
            .iter()
            .filter(|r| r.failed)
            .map(|r| DrainFailure {
                job_id: r.id,
                job_type: r.job_type.clone(),
                error: if r.one_attempt {
                    epigraph_jobs::REAPED_REDELIVERIES_SPENT_MESSAGE
                } else {
                    epigraph_jobs::REAPED_SPENT_MESSAGE
                }
                .to_string(),
                terminal: true,
                attempt_used: true,
                retry_not_before: None,
            })
            .collect(),
        registered: {
            let mut t = runner.registered_job_types();
            t.sort();
            t
        },
        ..DrainReport::default()
    };
    if !cancel.is_empty() {
        report.cancelled_unregistered = queue
            .cancel_pending_of_types(cancel, CANCELLED_UNREGISTERED_MESSAGE)
            .await?;
        tracing::warn!(
            cancelled_unregistered = ?report.cancelled_unregistered,
            "drain: cancelled pending jobs of types this run has no handler for (--cancel-pending)"
        );
    }
    let mut retry_next_run: Vec<Uuid> = Vec::new();
    // The types still being claimed, and how many jobs of each have failed in
    // a row on an unavailable provider.
    let mut claiming = report.registered.clone();
    let mut provider_failures: BTreeMap<String, u32> = BTreeMap::new();
    loop {
        if started.elapsed() >= max_runtime {
            // Out of time only if work this run could have done is left.
            report.out_of_time = queue
                .count_pending_of_types(&claiming, &retry_next_run)
                .await?
                > 0;
            break;
        }
        let Some(mut job) = queue.dequeue_of_types(&claiming, &retry_next_run).await? else {
            break;
        };
        let attempts_before = job.retry_count;
        let outcome = runner.process_job(&mut job).await;
        if matches!(outcome, Err(JobError::ProviderUnavailable { .. })) {
            let failed = provider_failures.entry(job.job_type.clone()).or_default();
            *failed += 1;
            if *failed >= PROVIDER_FAILURES_BEFORE_PAUSE {
                claiming.retain(|t| *t != job.job_type);
            }
        } else {
            provider_failures.remove(&job.job_type);
        }
        match outcome {
            Ok(_) => {
                job.state = JobState::Completed;
                job.updated_at = chrono::Utc::now();
                job.completed_at = Some(job.updated_at);
                queue.update(&job).await?;
                report.completed += 1;
            }
            Err(e) => {
                let terminal = failure_is_terminal(&e, job.retry_count, job.max_retries);
                let error = if terminal && matches!(e, JobError::ProviderUnavailable { .. }) {
                    format!(
                        "given up: the provider was still unavailable after the job's age limit \
                         of {} days and its last attempt: {e}",
                        epigraph_jobs::MAX_PROVIDER_OUTAGE_AGE.as_secs() / 86_400
                    )
                } else {
                    e.to_string()
                };
                job.error_message = Some(error.clone());
                job.updated_at = chrono::Utc::now();
                let retry_not_before = if terminal {
                    job.state = JobState::Failed;
                    job.completed_at = Some(job.updated_at);
                    queue.update(&job).await?;
                    None
                } else {
                    // `process_job` counted this attempt (unless the provider
                    // was unavailable), so the retry about to be scheduled is
                    // number `retry_count - 1` (0 = the first), as in the
                    // worker loop. The handler is registered (the
                    // claim only hands out registered types). A rate limit's
                    // retry-after lengthens it (backlog 000cca08).
                    let backoff = runner
                        .retry_backoff(&job.job_type, job.retry_count.saturating_sub(1))
                        .unwrap_or_default();
                    job.state = JobState::Pending;
                    job.started_at = None;
                    retry_next_run.push(job.id.into());
                    Some(
                        queue
                            .requeue_after(&job, epigraph_jobs::retry_delay(&e, backoff))
                            .await?,
                    )
                };
                tracing::warn!(
                    job_id = %job.id,
                    job_type = %job.job_type,
                    terminal,
                    ?retry_not_before,
                    %error,
                    "drain: job failed"
                );
                report.failures.push(DrainFailure {
                    job_id: job.id.into(),
                    job_type: job.job_type.clone(),
                    error,
                    terminal,
                    attempt_used: job.retry_count > attempts_before,
                    retry_not_before,
                });
            }
        }
    }
    for job_type in report.registered.iter().filter(|t| !claiming.contains(t)) {
        let waiting = queue
            .count_pending_of_types(std::slice::from_ref(job_type), &retry_next_run)
            .await?;
        tracing::error!(
            %job_type,
            waiting,
            "drain: the provider of this job type is unavailable; stopped claiming it for this run"
        );
        report
            .paused_provider_unavailable
            .insert(job_type.clone(), waiting);
    }
    report.stranded_privatization_plans = queue.stranded_privatization_plans().await?;
    if !report.stranded_privatization_plans.is_empty() {
        tracing::error!(
            stranded_privatization_plans = ?report.stranded_privatization_plans,
            "drain: a privatization plan is stranded in applying or reverting with no job to \
             finish it; abort it, then revert it"
        );
    }
    if !cancel.is_empty() {
        // AGAIN, just before the count. Since 375 a claim that commits during
        // the run (a run can last `max_runtime`) leaves a fresh pending
        // `embedding_generation` job; cancelled only at the start, it would be
        // counted below and the run would exit 4 with the flag set.
        for (job_type, n) in queue
            .cancel_pending_of_types(cancel, CANCELLED_UNREGISTERED_MESSAGE)
            .await?
        {
            *report.cancelled_unregistered.entry(job_type).or_default() += n;
        }
    }
    // The named types are left out of the count as well: the operator said
    // this instance does not handle them, so a job of one that commits between
    // the cancel above and this read is not a reason to exit 4. The next run's
    // cancel takes it.
    let not_counted: Vec<String> = report
        .registered
        .iter()
        .chain(cancel.iter())
        .cloned()
        .collect();
    report.pending_unregistered = queue.count_pending_by_type_outside(&not_counted).await?;
    if !report.pending_unregistered.is_empty() {
        tracing::warn!(
            pending_unregistered = ?report.pending_unregistered,
            "drain: pending jobs of a type this run has no handler for are waiting"
        );
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An error that `should_retry()` calls permanent is terminal on the first
    /// failure, with retries left; a transient one is terminal only once the
    /// retries are used up.
    #[test]
    fn a_non_retryable_error_is_terminal_with_retries_left() {
        let permanent = [
            JobError::PermanentFailure {
                message: "refused".into(),
            },
            JobError::PayloadError {
                message: "not json".into(),
            },
            JobError::SsrfBlocked {
                address: "127.0.0.1".into(),
            },
            JobError::Cancelled,
        ];
        for e in &permanent {
            assert!(
                failure_is_terminal(e, 1, 3),
                "{e} is not retryable but was sent back to pending"
            );
        }

        let transient = [
            JobError::ProcessingFailed {
                message: "db down".into(),
            },
            JobError::Timeout {
                timeout: Duration::from_secs(1),
            },
            JobError::RateLimited {
                retry_after_secs: 5,
            },
        ];
        for e in &transient {
            assert!(
                !failure_is_terminal(e, 1, 3),
                "{e} is retryable and has retries left"
            );
            assert!(
                failure_is_terminal(e, 3, 3),
                "{e} has no retries left but was sent back to pending"
            );
        }
    }
}
