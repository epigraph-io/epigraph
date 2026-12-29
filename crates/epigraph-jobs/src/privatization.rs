//! D4 privatization: the apply and revert job handlers.
//!
//! FINAL-PLAN §6.5.5. A 100k-item plan would hold row locks on `claims`,
//! `evidence`, `edges` and seventeen derived tables for minutes, so this is not
//! one transaction — it is a job, batched, resumable, and ordered so that every
//! commit boundary leaves a consistent world.
//!
//! # THE HANDLER RE-VALIDATES. THE HTTP LAYER'S CHECKS ARE NOT THE
//! AUTHORIZATION (sec F5).
//!
//! FINAL-PLAN §6.5.5 states it in those words and the shape of this module is
//! that sentence. `POST …/apply` validates, flips `state='applying'`, enqueues
//! and returns `202`. Everything the enqueuer asserted then arrives here as
//! three fields of a JSON payload, and the plan's own words are that "anything
//! that can insert a `jobs` row could otherwise apply an unapproved,
//! un-second-approved, stale-digest plan with full RLS bypass, and the 409/428
//! responses would be decorative".
//!
//! So [`validate`] re-reads the plan `FOR UPDATE` and refuses unless ALL SIX
//! of §6.5.5's conditions hold, before a single row is touched:
//!
//! 1. `state` is the running state this job is for (`applying` / `reverting`);
//! 2. `approved_by IS NOT NULL AND approved_by <> created_by` whenever
//!    `item_count > 1000` **or** `authors_losing_count > 0`;
//! 3. the approver is a LIVE `role='admin'` of `target_group_id` — re-checked
//!    here because membership can be revoked between approve and dispatch, which
//!    is a window migration 081's approver guard cannot see;
//! 4. the stored `plan_digest` equals a digest RECOMPUTED from
//!    `privatization_plan_items` at dispatch time, not the stored value compared
//!    with itself;
//! 5. `acknowledge_author_loss` is true whenever
//!    `mode='seal' AND authors_losing_count > 0`;
//! 6. `dispatched_by` matches the payload AND a `privatization_dispatch`
//!    `security_events` row with this `correlation_id` is attributed to that
//!    same agent.
//!
//! 7. the dispatcher is STILL a live platform custodian and a live
//!    `role='admin'` of `target_group_id`: the two standing halves of the
//!    route's gate, read through the same `privatization_authority` probe.
//!    Re-read at the start of every batch that writes, so a run stops where
//!    the dispatcher's authority did. The route's third half, the
//!    `instance:admin` scope, belongs to the request's token; no job can
//!    re-read it.
//!
//! An APPLY has an eighth, from §6.5.2's `on_conflict`: no pending item is
//! private to another group under `abort`, and the dispatcher is a live admin
//! of every group that owns one under `reassign`
//! (`PrivatizationRepository::judge_conflicts_conn`). Under `skip` those items
//! stay with their owner.
//!
//! Both directions have a ninth: no claim the run would move is sealed while
//! carrying evidence that is not (migration 477 refuses that move). Evidence can
//! still arrive between this check and a batch; a batch a guard trigger refuses
//! with a guard code rolls back and ends the plan as `failed` ([`Refusal::GuardRefused`]), like a
//! refusal here.
//!
//! **Every refusal writes `privatization_audit(action='plan.abort')` and sets
//! `state='failed'`**, commits that, and only then returns
//! [`JobError::PermanentFailure`] — a refusal is not a transient fault and must
//! not be retried into a hot loop.
//!
//! # The pool type, and an honest accounting of what it guarantees
//!
//! §6.5.5 sketches these handlers as `{ pool: MaintenancePool }` and notes "NOT
//! PgPool (ops F5)". `MaintenancePool` is `epigraph_cli::MaintenancePool` and
//! this crate does not depend on `epigraph-cli`; inverting that layering to name
//! a type would be a larger change than the guarantee is worth. What is taken
//! instead is [`epigraph_db::ScopedPool`], which is nameable here and which is
//! the type that mints a `MaintenanceLease` — and a bypass `Viewer` cannot be
//! built without one. So the bypass viewer the drift rescan needs is reachable
//! only through `ScopedPool`, by construction rather than by convention; the
//! rescan takes it as a whole [`epigraph_db::MaintenanceSession`], so the viewer
//! and the privileged connection it must be spent on are one value.
//!
//! What that does NOT buy: `ScopedPool` does not prove the DSN behind it is
//! privileged. `bin/server.rs` probes that once at boot with
//! `epigraph_db::assert_maintenance_privilege` and refuses to start otherwise,
//! and the job pool shares that DSN. The coupling between "this is a job
//! handler" and "this connection can bypass" therefore remains a convention,
//! which is the already-recorded `D-PR17-maintenance-lease-coupling-is-a-convention`
//! rather than a new finding.
//!
//! # Ordering, batching and the invariant a `kill -9` leaves behind
//!
//! Batch 50 (§6.5.5's ops-F11 correction; the ceiling is [`MAX_BATCH`]), one
//! transaction each, `ORDER BY depth DESC, kind, entity_id` on apply and
//! `depth ASC` on revert, `FOR UPDATE` and never `SKIP LOCKED`.
//!
//! Deepest-first is the invariant, not a preference: at every commit boundary
//! the private set is CLOSED DOWNWARD under the content-derivation relation, so
//! an interrupted apply leaves a downward-closed prefix private and the rest
//! public. The inverse order would leave a private parent with public
//! `decomposes_to` children, and a `kill -9` would leave that state permanently.
//! Revert walks the mirror.
//!
//! Each batch takes ONE GLOBAL advisory lock
//! (`pg_advisory_xact_lock(hashtext('epigraph.privatization'))`, ops F12) rather
//! than a per-plan one: two plans against different target groups can touch the
//! same boundary `edges` rows in opposite orders, and `ClaimRepository::consolidate`
//! takes the opposite lock order to this batch. There is no stated need for
//! concurrent privatizations.
//!
//! # The third handler, and what it can and cannot do
//!
//! [`PrivatizationResealHandler`] is here as of PR-21, and it is deliberately
//! the smallest of the three. §6.5.5 sketched it as driving "the same two-phase
//! manifest protocol (unseal under N, re-seal under N+1)"; a server-side job
//! cannot, because the key is the one thing the server does not hold. §6.7's
//! own closing paragraph is the binding reading: "The server can mark, measure
//! and prepare the manifest; only a key-holding admin can complete it.
//! Automating a job that can only ever fail would convert a stated, visible gap
//! into a red queue nobody trusts."
//!
//! So the ceremony is the CLI's, through the seal/unseal routes, and this
//! handler is the only thing in the system that may clear
//! `groups.reseal_required_at` — after measuring that nothing is still bound to
//! a retired epoch. PR-20 deliberately does not clear it, because rotation
//! moves no `claim_encryption` row.
//!
//! It is keyed on a GROUP rather than a plan. FINAL-PLAN §6.7 says
//! `mode='reseal'`; migration 080's applied, frozen `pp_mode_check` admits only
//! `restrict` and `seal`, so a reseal plan cannot be persisted and PR-21 is
//! assigned no migration. Recorded as a plan correction rather than worked
//! around with DDL.
//!
//! # A revert refolds what it gives back
//!
//! The claims a plan held carry numbers folded for the target group's readers.
//! Each revert batch refolds or judges them, and the claims downstream, for the
//! readers they have again, in its own transaction, as the publicize and share
//! acts do (`epigraph_engine::visibility_act`), and leaves a row for the
//! maintenance replay to follow up.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use uuid::Uuid;

use epigraph_db::repos::privatization::{
    ConflictPolicy, ConflictVerdict, ItemAuditBatch, ItemAuditDirection, PlanAuditEntry, PlanRow,
    PlanTransition, PrivatizationRepository, SelectionError, SkipReason, DRIFT_UNKNOWN_ACTION,
};
use epigraph_db::repos::security_event::SecurityEventRepository;
use epigraph_db::visibility::SystemReason;
use epigraph_db::{PlanKeptLink, ScopedPool};
use epigraph_engine::visibility_act::{self, VisibilityActError};

use crate::{EpiGraphJob, Job, JobError, JobHandler, JobResult, JobResultMetadata};

/// The `jobs.job_type` migration 077's `jobs_app` policy names for apply.
///
/// Spelled as a constant in ONE place and referenced from
/// [`EpiGraphJob::job_type`], because the policy arm that refuses an app-role
/// enqueue of privatization work is a string comparison: a job type that drifts
/// from the policy's spelling is not refused and raises nothing.
pub const APPLY_JOB_TYPE: &str = "privatization_apply";

/// The `jobs.job_type` migration 077's `jobs_app` policy names for revert.
pub const REVERT_JOB_TYPE: &str = "privatization_revert";

/// The `jobs.job_type` migration 077's `jobs_app` policy names for reseal.
///
/// The policy has spelled this string since 077 landed and had no producer
/// until PR-21. It must match the policy literal EXACTLY, for the reason
/// [`APPLY_JOB_TYPE`] gives: a drifted spelling is not refused for the app role
/// and raises nothing.
pub const RESEAL_JOB_TYPE: &str = "privatization_reseal";

/// The `security_events.event_type` the dispatching route writes and condition 6
/// looks for.
pub const DISPATCH_EVENT_TYPE: &str = "privatization_dispatch";

/// The `security_events.details` key that binds a dispatch event to the plan it
/// authorises.
///
/// Condition 6 compares it against the plan the job names, so that a correlation
/// id issued for one plan cannot satisfy the condition for another plan of the
/// same dispatcher. The dispatching route writes this key; a row without it
/// fails the condition.
pub const DISPATCH_SUBJECT_KEY: &str = "plan_id";

/// Items per transaction. FINAL-PLAN §6.5.5's ops-F11 correction: "start at
/// batch = 50 and ramp on measured p95 lock-wait, to a ceiling of 500".
///
/// 50 and not 500 because one 500-claim batch row-locks well over ten thousand
/// derived rows plus the edge set until commit, and the job pool's
/// `statement_timeout` is long enough that nothing would kill it.
pub const DEFAULT_BATCH: i64 = 50;

/// The ceiling [`DEFAULT_BATCH`] may be ramped to, from the same paragraph.
pub const MAX_BATCH: i64 = 500;

/// `node_cap` for the post-apply drift rescan.
///
/// The rescan is one hop along the restatement tier plus the hull, so it is
/// bounded by the applied set's own neighbourhood rather than by the corpus. The
/// cap is here so that a pathological fan-out REFUSES — surfacing as a plan left
/// `applied` whose drift is recorded as UNKNOWN ([`DRIFT_UNKNOWN_ACTION`]) —
/// rather than walking the whole graph inside a batch transaction.
pub const DRIFT_NODE_CAP: i32 = 50_000;

/// Which direction a run walks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    /// `previewed`/`approved` → `applying` → `applied`.
    Apply,
    /// `applied`/`applied_with_drift` → `reverting` → `reverted`.
    Revert,
}

impl Direction {
    /// The plan state a dispatched job of this direction must find.
    const fn running_state(self) -> &'static str {
        match self {
            Direction::Apply => "applying",
            Direction::Revert => "reverting",
        }
    }

    /// The per-item state this direction consumes.
    ///
    /// Revert consumes `applied` and not `pending`, because §6.5.5 says a revert
    /// "un-applies exactly the items with `state='applied'`" — an item the apply
    /// skipped or failed on was never applied and restoring it would write a
    /// tenancy the plan never changed.
    const fn source_item_state(self) -> &'static str {
        match self {
            Direction::Apply => "pending",
            Direction::Revert => "applied",
        }
    }

    /// The per-item state this direction produces.
    const fn target_item_state(self) -> &'static str {
        match self {
            Direction::Apply => "applied",
            Direction::Revert => "reverted",
        }
    }

    /// Deepest-first on apply, shallowest-first on revert.
    const fn deepest_first(self) -> bool {
        matches!(self, Direction::Apply)
    }
}

/// The plan states the refusal path may move to `failed` — every PRE-TERMINAL
/// state migration 080's `pp_state_check` admits.
///
/// Deliberately not the empty list. A refusal must be able to fail a plan that a
/// forged job named in any pre-terminal state, and must NOT relabel a plan that
/// already reached `applied`, `applied_with_drift` or `reverted`. That second
/// case is not hypothetical: `postgres_queue.rs::recover_stale_jobs` resets any
/// job still `running` past its threshold back to `pending` — the recovery this
/// module's one-attempt budget leans on — so a job whose worker died after the
/// terminal write arrives here with the plan already terminal, and condition 1
/// refuses it. An unconditional `failed` would then record a SUCCESSFUL
/// privatization as having failed, and attribute the abort to the plan's author.
/// `failed` is omitted because it is already the destination.
const REFUSABLE_PLAN_STATES: [&str; 6] = [
    "draft",
    "selecting",
    "previewed",
    "approved",
    "applying",
    "reverting",
];

/// Why a run was refused: one of [`check`]'s conditions, or a guard trigger's
/// refusal of a batch.
///
/// The `Display` text is what lands in `privatization_audit` and in the job's
/// failure message. It names the condition and NOT the values that failed it: a
/// refusal reason that quoted the digest or the approver would put plan detail
/// into a job row, which is not a `FORCE`-protected table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// The plan was dispatched again after the dispatch this job carries. The
    /// one refusal that leaves the plan as it is: its state belongs to the
    /// newer dispatch.
    #[error("the plan was dispatched again after this job's dispatch; the newer job runs it")]
    DispatchSuperseded,
    /// Condition 1.
    #[error("the plan is not in the state a dispatched job must find")]
    WrongState,
    /// Condition 2.
    #[error("the plan needs a second approver and does not have a valid one")]
    SecondApproverMissing,
    /// Condition 3.
    #[error("the approver is no longer a live admin of the target group")]
    ApproverNotGroupAdmin,
    /// Condition 4.
    #[error("the stored digest does not describe the frozen item set")]
    DigestStale,
    /// Condition 5.
    #[error("a seal plan that costs an author access needs an acknowledgement")]
    AuthorLossUnacknowledged,
    /// Condition 6.
    #[error("the dispatch is not attributed to an audited request")]
    DispatchUnattributed,
    /// Condition 7, at the start of the run or of a later batch.
    #[error(
        "the dispatcher is no longer both a platform custodian and a live admin of the target \
         group"
    )]
    DispatcherNotAuthorized,
    /// Condition 8, `on_conflict = 'abort'`.
    #[error("the plan holds items another group privately owns and on_conflict is 'abort'")]
    ConflictsUnresolved,
    /// Condition 8, `on_conflict = 'reassign'`.
    #[error("the dispatcher does not administer every group that owns a conflicting item")]
    ReassignNotAuthorized,
    /// Condition 9.
    #[error("the plan would move a sealed claim that carries evidence that is not sealed")]
    SealedClaimMeetsPlaintext,
    /// A guard trigger refused a batch, under this code.
    #[error("the database refused a batch under rule {0}")]
    GuardRefused(&'static str),
}

/// Apply a frozen privatization plan.
pub struct PrivatizationApplyHandler {
    pool: Arc<ScopedPool>,
    batch_size: i64,
}

/// Un-apply a frozen privatization plan.
pub struct PrivatizationRevertHandler {
    pool: Arc<ScopedPool>,
    batch_size: i64,
}

impl PrivatizationApplyHandler {
    /// Bind a handler to the maintenance-DSN pool.
    ///
    /// The pool's privilege is asserted once at process start by
    /// `epigraph_db::assert_maintenance_privilege`; see the module doc for what
    /// that does and does not guarantee.
    #[must_use]
    pub const fn new(pool: Arc<ScopedPool>) -> Self {
        Self {
            pool,
            batch_size: DEFAULT_BATCH,
        }
    }

    /// Override the batch size, clamped to `1..=`[`MAX_BATCH`].
    ///
    /// Present so `privatization_resume.rs` can interrupt a run at a chosen
    /// batch boundary without seeding fifty-one claims per assertion.
    #[must_use]
    pub const fn with_batch_size(mut self, batch: i64) -> Self {
        self.batch_size = clamp_batch(batch);
        self
    }
}

impl PrivatizationRevertHandler {
    /// Bind a handler to the maintenance-DSN pool.
    #[must_use]
    pub const fn new(pool: Arc<ScopedPool>) -> Self {
        Self {
            pool,
            batch_size: DEFAULT_BATCH,
        }
    }

    /// Override the batch size, clamped to `1..=`[`MAX_BATCH`].
    #[must_use]
    pub const fn with_batch_size(mut self, batch: i64) -> Self {
        self.batch_size = clamp_batch(batch);
        self
    }
}

/// `const`-compatible clamp; `Ord::clamp` is not a `const fn`.
const fn clamp_batch(batch: i64) -> i64 {
    if batch < 1 {
        1
    } else if batch > MAX_BATCH {
        MAX_BATCH
    } else {
        batch
    }
}

#[async_trait]
impl JobHandler for PrivatizationApplyHandler {
    async fn handle(&self, job: &Job) -> Result<JobResult, JobError> {
        let (plan_id, dispatched_by, correlation_id) = decode(job, Direction::Apply)?;
        run(
            &self.pool,
            Direction::Apply,
            plan_id,
            dispatched_by,
            &correlation_id,
            self.batch_size,
        )
        .await
    }

    fn job_type(&self) -> &str {
        APPLY_JOB_TYPE
    }

    /// ONE ATTEMPT, NO RETRY BACKOFF BEYOND THE REAPER.
    ///
    /// A privatization that failed mid-way has left a downward-closed prefix
    /// applied and a plan in `applying`; §6.5.5's recovery story is that the
    /// stale-job reaper re-dispatches it and the handler resumes, re-running the
    /// full re-validation. An exponential retry ladder on top of that would
    /// re-enter the same batch every two seconds while the underlying fault —
    /// a lock timeout, a statement timeout — is still true.
    fn max_retries(&self) -> u32 {
        0
    }
}

#[async_trait]
impl JobHandler for PrivatizationRevertHandler {
    async fn handle(&self, job: &Job) -> Result<JobResult, JobError> {
        let (plan_id, dispatched_by, correlation_id) = decode(job, Direction::Revert)?;
        run(
            &self.pool,
            Direction::Revert,
            plan_id,
            dispatched_by,
            &correlation_id,
            self.batch_size,
        )
        .await
    }

    fn job_type(&self) -> &str {
        REVERT_JOB_TYPE
    }

    /// See [`PrivatizationApplyHandler::max_retries`].
    fn max_retries(&self) -> u32 {
        0
    }
}

/// Pull the three payload fields out of a `Job`, refusing the wrong variant.
fn decode(job: &Job, direction: Direction) -> Result<(Uuid, Uuid, String), JobError> {
    let decoded: EpiGraphJob =
        serde_json::from_value(job.payload.clone()).map_err(|e| JobError::PayloadError {
            message: format!("privatization payload is not an EpiGraphJob: {e}"),
        })?;
    match (direction, decoded) {
        (
            Direction::Apply,
            EpiGraphJob::PrivatizationApply {
                plan_id,
                dispatched_by,
                correlation_id,
            },
        )
        | (
            Direction::Revert,
            EpiGraphJob::PrivatizationRevert {
                plan_id,
                dispatched_by,
                correlation_id,
            },
        ) => Ok((plan_id, dispatched_by, correlation_id)),
        (_, other) => Err(JobError::PayloadError {
            message: format!(
                "expected a {} payload, got {}",
                match direction {
                    Direction::Apply => APPLY_JOB_TYPE,
                    Direction::Revert => REVERT_JOB_TYPE,
                },
                other.job_type()
            ),
        }),
    }
}

/// The whole run: re-validate, then batch until the work runs out, then (on
/// apply) rescan for drift and record a terminal state.
async fn run(
    pool: &ScopedPool,
    direction: Direction,
    plan_id: Uuid,
    dispatched_by: Uuid,
    correlation_id: &str,
    batch_size: i64,
) -> Result<JobResult, JobError> {
    let started = std::time::Instant::now();

    let plan = match validate(pool, direction, plan_id, dispatched_by, correlation_id).await? {
        Ok(plan) => plan,
        Err(refusal) => {
            return Err(JobError::PermanentFailure {
                message: format!("privatization plan refused by the handler: {refusal}"),
            })
        }
    };

    let mut processed = 0u64;
    let mut skipped = SkippedItems::default();
    let mut aborted = false;
    loop {
        let outcome = run_batch(
            pool,
            direction,
            &plan,
            dispatched_by,
            correlation_id,
            batch_size,
        )
        .await;
        // A guard refuses the rows as they stand, so another attempt meets it
        // again: the plan ends here, not in its running state.
        let guard = outcome
            .as_ref()
            .err()
            .and_then(epigraph_db::refusal_codes::guard_code);
        if let Some(code) = guard {
            let refusal = Refusal::GuardRefused(code);
            stop_refused_run(pool, direction, plan_id, &refusal, correlation_id).await?;
            return Err(JobError::PermanentFailure {
                message: format!(
                    "privatization plan stopped by the handler after {processed} items: {refusal}"
                ),
            });
        }
        match outcome.map_err(processing_failed)? {
            BatchOutcome::Decided {
                items,
                skipped: passed_over,
            } => {
                processed += items;
                skipped.add(passed_over);
            }
            BatchOutcome::Drained => break,
            BatchOutcome::Refused(refusal) => {
                return Err(JobError::PermanentFailure {
                    message: format!(
                        "privatization plan stopped by the handler after {processed} items: \
                         {refusal}"
                    ),
                })
            }
            BatchOutcome::Aborted => {
                aborted = true;
                break;
            }
        }
    }

    // `POST …/abort` set `state='failed'` and the applied prefix stays applied
    // (§6.5.5). Writing a terminal state here would undo the operator's decision
    // one batch later, which is the shape of bug that makes an abort button
    // untrustworthy.
    if aborted {
        tracing::info!(
            target: "tenancy.privatization",
            plan_id = %plan_id,
            items_processed = processed,
            "a privatization run stopped because the plan left its running state"
        );
        let mut extra = HashMap::new();
        extra.insert("plan_id".to_string(), serde_json::json!(plan_id));
        extra.insert("aborted".to_string(), serde_json::json!(true));
        return Ok(JobResult {
            output: serde_json::json!({ "plan_id": plan_id, "aborted": true }),
            execution_duration: started.elapsed(),
            metadata: JobResultMetadata {
                worker_id: Some("privatization".to_string()),
                items_processed: Some(processed),
                extra,
            },
        });
    }

    // `None` is "the rescan did not answer", which is neither zero nor a count.
    let drift = if direction == Direction::Apply {
        rescan_for_drift(pool, &plan, dispatched_by, correlation_id).await
    } else {
        Some(0)
    };

    // An unknown drift does not change the STATE: the rows are private and
    // `applied` says so. What it changes is the record beside the state.
    let terminal = match (direction, drift) {
        (Direction::Apply, Some(0) | None) => "applied",
        (Direction::Apply, Some(_)) => "applied_with_drift",
        (Direction::Revert, _) => "reverted",
    };
    // THE TERMINAL WRITE IS CONDITIONAL, AND IT IS CONDITIONAL FOR A RACE THAT
    // IS EASY TO MISS. `POST …/abort` can commit between the last batch and this
    // statement. A terminal state written unconditionally would land on top of
    // the `failed` the operator just asked for, one statement later, and the
    // abort button would silently do nothing on the runs where it mattered
    // most. `from_states` is the running state alone, so a plan that has left it
    // is not re-labelled, and `transition_plan_conn`'s row count tells us which
    // happened.
    let finished = {
        let (mut conn, _lease) = pool
            .unscoped_for_maintenance(reason(direction))
            .await
            .map_err(processing_failed)?;
        // ONE TRANSACTION for the state and the "drift unknown" row, so no
        // reader sees `applied` with a zero count and no word that the count
        // was never taken.
        let mut tx = sqlx::Connection::begin(&mut *conn)
            .await
            .map_err(processing_failed)?;
        let finished = PrivatizationRepository::transition_plan_conn(
            &mut tx,
            plan_id,
            PlanTransition::Finish {
                state: terminal,
                from_states: &[direction.running_state().to_string()],
            },
        )
        .await
        .map_err(processing_failed)?;
        if finished == 1 && drift.is_none() {
            PrivatizationRepository::record_plan_audit_conn(
                &mut tx,
                PlanAuditEntry {
                    plan_id,
                    actor_agent_id: dispatched_by,
                    action: DRIFT_UNKNOWN_ACTION,
                    kind: None,
                    entity_id: None,
                    plan_digest: plan.plan_digest.as_deref(),
                    correlation_id: Some(correlation_id),
                },
            )
            .await
            .map_err(processing_failed)?;
        }
        tx.commit().await.map_err(processing_failed)?;
        finished
    };
    let terminal = if finished == 1 {
        terminal
    } else {
        tracing::info!(
            target: "tenancy.privatization",
            plan_id = %plan_id,
            "the plan left its running state before the terminal write; the state it was left \
             in stands"
        );
        "aborted-before-terminal"
    };

    let mut extra = HashMap::new();
    extra.insert("plan_id".to_string(), serde_json::json!(plan_id));
    extra.insert("state".to_string(), serde_json::json!(terminal));
    extra.insert("drift".to_string(), serde_json::json!(drift));
    extra.insert("skipped".to_string(), serde_json::json!(skipped));
    Ok(JobResult {
        output: serde_json::json!({
            "plan_id": plan_id,
            "state": terminal,
            "drift": drift,
            "skipped": skipped,
        }),
        execution_duration: started.elapsed(),
        metadata: JobResultMetadata {
            worker_id: Some("privatization".to_string()),
            items_processed: Some(processed),
            extra,
        },
    })
}

/// The `SystemReason` a bypass on this path is granted under.
const fn reason(direction: Direction) -> SystemReason {
    match direction {
        // There is no `SystemReason::PrivatizationRevert`. `SystemReason::ALL`
        // is a MONOTONICALLY DECREASING register (`viewer_ratchet.rs`), so a
        // slice that adds a variant has to argue for it; a revert is the same
        // authority as an apply over the same rows, so it reuses the reason
        // rather than growing the set.
        Direction::Apply | Direction::Revert => SystemReason::PrivatizationApply,
    }
}

/// §6.5.5's six conditions, on a `FOR UPDATE` re-read.
///
/// Returns `Ok(Ok(plan))` when the run may proceed and `Ok(Err(refusal))` when
/// it may not — the refusal having already been audited and the plan already
/// moved to `failed`, in the same transaction as the re-read
/// ([`Refusal::DispatchSuperseded`] alone does neither). The outer `Err`
/// is a database fault, which is a different thing from a refusal and must not
/// be recorded as one.
async fn validate(
    pool: &ScopedPool,
    direction: Direction,
    plan_id: Uuid,
    dispatched_by: Uuid,
    correlation_id: &str,
) -> Result<Result<PlanRow, Refusal>, JobError> {
    let (mut conn, _lease) = pool
        .unscoped_for_maintenance(reason(direction))
        .await
        .map_err(processing_failed)?;
    let mut tx =
        sqlx::Connection::begin(&mut *conn)
            .await
            .map_err(|e| JobError::ProcessingFailed {
                message: format!("privatization: could not open the validation transaction: {e}"),
            })?;

    PrivatizationRepository::begin_batch_conn(&mut tx)
        .await
        .map_err(processing_failed)?;

    let Some(plan) = PrivatizationRepository::load_plan_for_update_conn(&mut tx, plan_id)
        .await
        .map_err(processing_failed)?
    else {
        // NOT AUDITED AND NOT FAILED, because there is no plan row to attach
        // either to. `privatization_audit.plan_id` is a NOT NULL FK.
        return Err(JobError::PermanentFailure {
            message: "privatization: no such plan".to_string(),
        });
    };

    if PrivatizationRepository::dispatch_superseded_conn(&mut tx, plan.id, correlation_id)
        .await
        .map_err(processing_failed)?
    {
        tracing::warn!(
            target: "tenancy.privatization",
            plan_id = %plan.id,
            "a privatization job from an earlier dispatch was refused; the plan is unchanged"
        );
        return Ok(Err(Refusal::DispatchSuperseded));
    }

    let refusal = check(&mut tx, direction, &plan, dispatched_by, correlation_id).await?;

    if let Some(refusal) = refusal {
        fail_plan_conn(&mut tx, &plan, &refusal, correlation_id)
            .await
            .map_err(processing_failed)?;
        tx.commit().await.map_err(|e| JobError::ProcessingFailed {
            message: format!("privatization: could not commit the refusal: {e}"),
        })?;
        return Ok(Err(refusal));
    }

    tx.commit().await.map_err(|e| JobError::ProcessingFailed {
        message: format!("privatization: could not commit the validation: {e}"),
    })?;
    Ok(Ok(plan))
}

/// §6.5.5: "Every refusal writes `privatization_audit(action='plan.abort')`
/// and sets `state='failed'`." Both, on the caller's transaction, which it
/// commits before the connection goes back to the pool.
async fn fail_plan_conn(
    conn: &mut sqlx::PgConnection,
    plan: &PlanRow,
    refusal: &Refusal,
    correlation_id: &str,
) -> Result<(), epigraph_db::DbError> {
    PrivatizationRepository::record_plan_audit_conn(
        conn,
        PlanAuditEntry {
            plan_id: plan.id,
            // The plan's AUTHOR, not the payload's `dispatched_by`. The
            // payload is the thing under suspicion here; attributing the
            // abort to it would let a forged enqueue choose whose name
            // appears in the audit trail.
            actor_agent_id: plan.created_by,
            action: "plan.abort",
            kind: None,
            entity_id: None,
            plan_digest: plan.plan_digest.as_deref(),
            correlation_id: Some(correlation_id),
        },
    )
    .await?;
    let failed = PrivatizationRepository::transition_plan_conn(
        conn,
        plan.id,
        PlanTransition::Finish {
            state: "failed",
            // EVERY PRE-TERMINAL STATE, and not the empty list. See
            // `REFUSABLE_PLAN_STATES` for why the difference matters.
            from_states: &REFUSABLE_PLAN_STATES
                .iter()
                .map(|s| (*s).to_string())
                .collect::<Vec<_>>(),
        },
    )
    .await?;
    tracing::warn!(
        target: "tenancy.privatization",
        plan_id = %plan.id,
        refusal = %refusal,
        plan_failed = failed == 1,
        "a dispatched privatization job was refused by the handler"
    );
    Ok(())
}

/// Condition 7: does the dispatcher still hold what the route asked of them?
///
/// The same probe the route and the operator CLI use, so the three agree on who
/// is an admin. It reads live DIRECT admin rows, and that is all of them: a
/// role binding confers `reader` or `writer` only (migration 165's
/// `group_role_bindings_member_role`), so no admin is role-derived.
async fn dispatcher_holds_authority_conn(
    conn: &mut sqlx::PgConnection,
    plan: &PlanRow,
    dispatched_by: Uuid,
) -> Result<bool, epigraph_db::DbError> {
    let authority = epigraph_db::InstanceAdminRepository::privatization_authority(
        conn,
        dispatched_by,
        plan.target_group_id,
    )
    .await?;
    Ok(authority.is_instance_admin && authority.is_target_group_admin)
}

/// End a run whose batch a guard trigger refused with a guard code. The batch rolled back, so the
/// plan is failed on a transaction of its own; the items decided before it stay
/// as they are, and a `failed` plan can be reverted. A plan that already left
/// its running state, or that was dispatched again, keeps the state it was given.
async fn stop_refused_run(
    pool: &ScopedPool,
    direction: Direction,
    plan_id: Uuid,
    refusal: &Refusal,
    correlation_id: &str,
) -> Result<(), JobError> {
    let (mut conn, _lease) = pool
        .unscoped_for_maintenance(reason(direction))
        .await
        .map_err(processing_failed)?;
    let mut tx = sqlx::Connection::begin(&mut *conn)
        .await
        .map_err(processing_failed)?;
    PrivatizationRepository::begin_batch_conn(&mut tx)
        .await
        .map_err(processing_failed)?;
    let plan = PrivatizationRepository::load_plan_for_update_conn(&mut tx, plan_id)
        .await
        .map_err(processing_failed)?;
    // As `run_batch`: a plan dispatched again belongs to the newer run.
    let superseded =
        PrivatizationRepository::dispatch_superseded_conn(&mut tx, plan_id, correlation_id)
            .await
            .map_err(processing_failed)?;
    if let Some(plan) = plan.filter(|p| !superseded && p.state == direction.running_state()) {
        fail_plan_conn(&mut tx, &plan, refusal, correlation_id)
            .await
            .map_err(processing_failed)?;
    }
    tx.commit().await.map_err(processing_failed)
}

/// The conditions themselves: §6.5.5's six in its order, then the dispatcher's
/// own authority, then the apply's `on_conflict`, then the sealed claims either
/// direction would move.
///
/// Every arm returns `Some(_)` for "no". There is no arm that returns `None`
/// because a check could not be performed: a database fault propagates as the
/// outer `Err`, and an absent `security_events` row is condition 6 failing
/// rather than condition 6 being skipped.
async fn check(
    conn: &mut sqlx::PgConnection,
    direction: Direction,
    plan: &PlanRow,
    dispatched_by: Uuid,
    correlation_id: &str,
) -> Result<Option<Refusal>, JobError> {
    // 1.
    if plan.state != direction.running_state() {
        return Ok(Some(Refusal::WrongState));
    }

    // 2. The second-approver rule, thresholds from §6.5.5's "Refusal
    //    thresholds" paragraph. `approved_by <> created_by` is re-checked here
    //    even though `pp_four_eyes` is a CHECK constraint, because a constraint
    //    proves what the column holds and this proves what the handler read.
    let needs_second = plan.item_count > 1000 || plan.authors_losing_count > 0;
    if needs_second {
        match plan.approved_by {
            None => return Ok(Some(Refusal::SecondApproverMissing)),
            Some(approver) if approver == plan.created_by => {
                return Ok(Some(Refusal::SecondApproverMissing))
            }
            Some(_) => {}
        }
    }

    // 3. Membership can be revoked between approve and dispatch. Checked
    //    whenever an approver exists, not only when one was REQUIRED: a plan
    //    that carries a stale approver is not made safer by being small.
    if let Some(approver) = plan.approved_by {
        if !PrivatizationRepository::is_live_group_admin_conn(conn, plan.target_group_id, approver)
            .await
            .map_err(processing_failed)?
        {
            return Ok(Some(Refusal::ApproverNotGroupAdmin));
        }
    }

    // 4. RECOMPUTED from the items, never the stored value compared with itself.
    let frozen = PrivatizationRepository::frozen_digest_conn(conn, plan.id)
        .await
        .map_err(processing_failed)?;
    match plan.plan_digest.as_deref() {
        Some(stored) if stored == frozen => {}
        // A plan with no stored digest is refused rather than treated as
        // "nothing to compare": migration 080 makes `plan_digest` nullable
        // because a `draft` row has none, and a dispatched draft is exactly the
        // hand-enqueued case this function exists for.
        _ => return Ok(Some(Refusal::DigestStale)),
    }

    // 5.
    if plan.mode == "seal" && plan.authors_losing_count > 0 && !plan.acknowledge_author_loss {
        return Ok(Some(Refusal::AuthorLossUnacknowledged));
    }

    // 6. Two halves, and both are needed. The first is that the payload agrees
    //    with the row the dispatching UPDATE wrote; the second is that an
    //    audited request produced that row FOR THIS PLAN. A payload that named a
    //    real plan and a real agent would pass the first alone, and a
    //    correlation id issued for a different plan of the same dispatcher would
    //    pass an unbound second.
    if plan.dispatched_by != Some(dispatched_by) {
        return Ok(Some(Refusal::DispatchUnattributed));
    }
    if !SecurityEventRepository::correlation_is_attributed_to_conn(
        conn,
        DISPATCH_EVENT_TYPE,
        correlation_id,
        dispatched_by,
        (DISPATCH_SUBJECT_KEY, plan.id),
    )
    .await
    .map_err(processing_failed)?
    {
        return Ok(Some(Refusal::DispatchUnattributed));
    }

    // 7.
    if !dispatcher_holds_authority_conn(conn, plan, dispatched_by)
        .await
        .map_err(processing_failed)?
    {
        return Ok(Some(Refusal::DispatcherNotAuthorized));
    }

    // 8. Apply only: a revert restores rows this plan moved and takes nothing
    //    from anybody.
    if direction == Direction::Apply {
        match PrivatizationRepository::judge_conflicts_conn(conn, plan, dispatched_by)
            .await
            .map_err(processing_failed)?
        {
            ConflictVerdict::Resolved => {}
            ConflictVerdict::Abort(_) => return Ok(Some(Refusal::ConflictsUnresolved)),
            ConflictVerdict::NotAdministered(_) => return Ok(Some(Refusal::ReassignNotAuthorized)),
        }
    }

    // 9. Both directions move claims between groups, and the database refuses a
    //    sealed one that would meet or carry evidence that is not sealed.
    let meets_plaintext = match direction {
        Direction::Apply => {
            PrivatizationRepository::apply_meets_plaintext_count_conn(
                conn,
                plan.id,
                plan.target_group_id,
                &plan.on_conflict,
            )
            .await
        }
        Direction::Revert => {
            PrivatizationRepository::revert_meets_plaintext_count_conn(
                conn,
                plan.id,
                plan.target_group_id,
            )
            .await
        }
    }
    .map_err(processing_failed)?;
    if meets_plaintext > 0 {
        return Ok(Some(Refusal::SealedClaimMeetsPlaintext));
    }

    Ok(None)
}

/// Why a run left items where they were, as counts, in the job's output.
///
/// COUNTS THIS RUN DECIDED. A run resumed after a crash reports its own
/// batches; the whole plan's answer is the item states and their `error` text.
/// Never ids: a job row is not a `FORCE`-protected table.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
struct SkippedItems {
    /// [`SkipReason::AlreadyInTarget`].
    already_in_target: u64,
    /// [`SkipReason::ChangedSincePreview`].
    changed_since_preview: u64,
    /// [`SkipReason::OwnedByAnotherGroup`].
    owned_by_another_group: u64,
    /// [`SkipReason::DecidedLater`].
    decided_later: u64,
    /// [`SkipReason::LeftTarget`].
    left_target: u64,
}

impl SkippedItems {
    fn count(&mut self, reason: SkipReason, items: u64) {
        *match reason {
            SkipReason::AlreadyInTarget => &mut self.already_in_target,
            SkipReason::ChangedSincePreview => &mut self.changed_since_preview,
            SkipReason::OwnedByAnotherGroup => &mut self.owned_by_another_group,
            SkipReason::DecidedLater => &mut self.decided_later,
            SkipReason::LeftTarget => &mut self.left_target,
        } += items;
    }

    fn add(&mut self, other: Self) {
        self.already_in_target += other.already_in_target;
        self.changed_since_preview += other.changed_since_preview;
        self.owned_by_another_group += other.owned_by_another_group;
        self.decided_later += other.decided_later;
        self.left_target += other.left_target;
    }
}

/// The `security_events.event_type` of a row an apply took out of another
/// group's private set (`on_conflict = 'reassign'`): one per item, in the
/// batch's own transaction.
pub const REASSIGN_EVENT_TYPE: &str = "privatization_reassign";

/// What one batch transaction concluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BatchOutcome {
    /// This many items reached a terminal item state; there may be more.
    Decided {
        /// Every item the batch decided, moved or not.
        items: u64,
        /// The ones it passed over, by reason.
        skipped: SkippedItems,
    },
    /// No item remains in the source state; the run is complete.
    Drained,
    /// The dispatcher's authority ended between batches (condition 7). The plan
    /// is `failed`, and what earlier batches did stands.
    Refused(Refusal),
    /// The plan left its running state between batches — `POST …/abort`, or a
    /// second dispatcher. The run stops and writes no terminal state.
    Aborted,
}

/// One batch, one transaction.
///
/// # The plan state is re-read EVERY batch, not only at dispatch
///
/// §6.5.5 gives the operator `POST …/abort`, which "sets `state='failed'`; the
/// applied prefix stays applied". That is only true if a run in flight notices.
/// The re-read is inside the same transaction as the batch and behind the same
/// global advisory lock, so an abort that commits between two batches is seen by
/// the next one and an abort that commits mid-batch is serialised behind it.
async fn run_batch(
    pool: &ScopedPool,
    direction: Direction,
    plan: &PlanRow,
    dispatched_by: Uuid,
    correlation_id: &str,
    batch_size: i64,
) -> Result<BatchOutcome, epigraph_db::DbError> {
    let mut session = pool.maintenance_session(reason(direction)).await?;
    let (conn, bypass) = session.split();
    let mut tx = sqlx::Connection::begin(conn)
        .await
        .map_err(|source| epigraph_db::DbError::QueryFailed { source })?;

    PrivatizationRepository::begin_batch_conn(&mut tx).await?;

    let still_running = PrivatizationRepository::load_plan_for_update_conn(&mut tx, plan.id)
        .await?
        .is_some_and(|p| p.state == direction.running_state());
    // An abort and a second dispatch can both land between two batches. The
    // plan is running again then, and the run it belongs to is the newer one.
    if !still_running
        || PrivatizationRepository::dispatch_superseded_conn(&mut tx, plan.id, correlation_id)
            .await?
    {
        tx.commit()
            .await
            .map_err(|source| epigraph_db::DbError::QueryFailed { source })?;
        return Ok(BatchOutcome::Aborted);
    }

    let items = PrivatizationRepository::next_batch_conn(
        &mut tx,
        plan.id,
        direction.source_item_state(),
        direction.deepest_first(),
        batch_size,
    )
    .await?;
    // Condition 7 again, before anything this transaction writes. An apply with
    // no item left writes nothing here, so there is nothing left to authorize;
    // a revert still has the plan's `workflows` rows to put back.
    if (direction == Direction::Revert || !items.is_empty())
        && !dispatcher_holds_authority_conn(&mut tx, plan, dispatched_by).await?
    {
        let refusal = Refusal::DispatcherNotAuthorized;
        fail_plan_conn(&mut tx, plan, &refusal, correlation_id).await?;
        tx.commit()
            .await
            .map_err(|source| epigraph_db::DbError::QueryFailed { source })?;
        return Ok(BatchOutcome::Refused(refusal));
    }
    if items.is_empty() {
        // The plan's `workflows` rows go back LAST, in the transaction that
        // finds every claim restored (ruling R-98 Q8(a)): an interrupted or
        // aborted revert leaves a moved row private, never public over private
        // claims. Rows an earlier plan's revert had to leave go back here too,
        // if this one brought their last claim back. A no-op on apply, and on a
        // re-run of this drain.
        if direction == Direction::Revert {
            PrivatizationRepository::restore_plan_workflows_conn(
                &mut tx,
                plan.id,
                dispatched_by,
                Some(correlation_id),
                plan.target_group_id,
            )
            .await?;
        }
        tx.commit()
            .await
            .map_err(|source| epigraph_db::DbError::QueryFailed { source })?;
        return Ok(BatchOutcome::Drained);
    }

    let ids: Vec<Uuid> = items.iter().map(|i| i.entity_id).collect();
    let audit = |entity_ids, action, direction| ItemAuditBatch {
        plan_id: plan.id,
        actor_agent_id: dispatched_by,
        action,
        entity_ids,
        correlation_id: Some(correlation_id),
        direction,
        target_group_id: plan.target_group_id,
    };

    // THE AUDIT ROW GOES ON A DIFFERENT SIDE OF THE TENANCY WRITE IN EACH
    // DIRECTION, and that is the only reason this is a `match` and not two
    // statements. `privatization_plan_items.before_visibility` is the frozen
    // PRE-APPLY image and never changes, so the "other" half of the pair has to
    // come from `claims` — which means it has to be read while `claims` still
    // holds the value that half is supposed to describe. On apply that is after
    // the write; on revert it is before it. See `ItemAuditDirection`.
    // `changed` is the subset of the batch this direction ACTUALLY MOVED, and
    // the rest of the function turns on the difference. See the `skipped` write
    // below for why "looked at" and "changed" must not be the same item state.
    //
    // A revert is a widening act (`epigraph_engine::visibility_act`, "The
    // revert of a privatization plan"): the claims it gives back carry numbers
    // folded for the target group's readers. It locks what it will refold here,
    // before any claim, and refolds once the tenancy and the edges are back.
    let reverting = match direction {
        Direction::Apply => None,
        Direction::Revert => Some(
            visibility_act::before_plan_revert(&mut tx, bypass, &ids)
                .await
                .map_err(refold_failed)?,
        ),
    };
    // The private links with a group neither end was private to, as they were before
    // the batch's first write.
    let kept: Vec<PlanKeptLink>;
    let mut kept_since = Vec::new();
    let (changed, passed_over, moved_workflows) = match direction {
        Direction::Apply => {
            let moves = PrivatizationRepository::restrict_plan_items_conn(
                &mut tx,
                plan.id,
                &ids,
                plan.target_group_id,
                ConflictPolicy::of(&plan.on_conflict, dispatched_by),
            )
            .await?;
            kept = moves.kept;
            let moved = moves.moved;
            let reassigned: Vec<Uuid> = moves.reassigned.iter().map(|c| c.claim_id).collect();
            let passed_over = vec![
                (moves.already_in_target, SkipReason::AlreadyInTarget),
                (moves.changed_since_preview, SkipReason::ChangedSincePreview),
                (moves.conflicts_left, SkipReason::OwnedByAnotherGroup),
            ];
            PrivatizationRepository::record_item_audit_conn(
                &mut tx,
                audit(&moved, "item.apply", ItemAuditDirection::Apply),
            )
            .await?;
            PrivatizationRepository::record_item_audit_conn(
                &mut tx,
                audit(&reassigned, "item.reassign", ItemAuditDirection::Apply),
            )
            .await?;
            for conflict in &moves.reassigned {
                record_reassignment_conn(
                    &mut tx,
                    plan,
                    dispatched_by,
                    correlation_id,
                    conflict.owner_group_id,
                )
                .await?;
            }
            let changed: Vec<Uuid> = moved.iter().chain(&reassigned).copied().collect();
            for (skipped, _) in &passed_over {
                PrivatizationRepository::record_item_audit_conn(
                    &mut tx,
                    audit(skipped, "item.skip", ItemAuditDirection::Skip),
                )
                .await?;
            }
            // The plan goes with its claims (ruling R-98 Q8(a)): a public
            // `workflows` row whose every level 0..2 claim is now in the
            // target group, one of them moved by THIS batch, moves too, and
            // its pre-image goes into the plan's audit trail on this
            // transaction. Decided here, under the lock and on the
            // post-UPDATE state, which is the handler's re-validation of the
            // rows it moves.
            let workflows = PrivatizationRepository::restrict_plan_workflows_conn(
                &mut tx,
                &changed,
                plan.target_group_id,
            )
            .await?;
            PrivatizationRepository::record_workflow_moves_conn(
                &mut tx,
                plan.id,
                dispatched_by,
                Some(correlation_id),
                &workflows,
                plan.target_group_id,
            )
            .await?;
            let moved_workflows: Vec<Uuid> = workflows.iter().map(|w| w.workflow_id).collect();
            // What this plan's revert may make public again.
            PrivatizationRepository::record_public_links_conn(
                &mut tx,
                plan.id,
                dispatched_by,
                Some(correlation_id),
                &moves.links,
                &[changed.as_slice(), &moved_workflows].concat(),
            )
            .await?;
            (changed, passed_over, moved_workflows)
        }
        Direction::Revert => {
            let found = PrivatizationRepository::revertible_plan_items_conn(
                &mut tx,
                plan.id,
                &ids,
                plan.target_group_id,
            )
            .await?;
            let passed_over = vec![
                (found.decided_later, SkipReason::DecidedLater),
                (found.left_target, SkipReason::LeftTarget),
            ];
            for (skipped, _) in &passed_over {
                PrivatizationRepository::record_item_audit_conn(
                    &mut tx,
                    audit(skipped, "item.skip", ItemAuditDirection::Skip),
                )
                .await?;
            }
            PrivatizationRepository::record_item_audit_conn(
                &mut tx,
                audit(&found.revertible, "item.revert", ItemAuditDirection::Revert),
            )
            .await?;
            kept_since = PlanKeptLink::standing(&mut tx, &found.revertible).await?;
            kept = PlanKeptLink::others(&mut tx, &found.revertible, &kept_since).await?;
            PrivatizationRepository::restore_claims_conn(
                &mut tx,
                plan.id,
                &found.revertible,
                plan.target_group_id,
            )
            .await?;
            (found.revertible, passed_over, Vec::new())
        }
    };

    // The meet re-run comes AFTER the tenancy write, in the same transaction, so
    // an edge is never committed disagreeing with its endpoints. It covers the
    // workflows rows this batch moved too (already re-met by
    // `restrict_plan_workflows_conn`; the re-run is idempotent), so every
    // DECLARED edge the batch kept off its meet (migration 260) is recorded in
    // the plan's audit trail on this transaction.
    //
    // Only what the batch MOVED: a claim it passed over stands by another
    // decision, and so do its links.
    let touched = [changed.as_slice(), &moved_workflows].concat();
    let meet = match direction {
        Direction::Apply => {
            PrivatizationRepository::recompute_boundary_meet_conn(&mut tx, &touched).await?
        }
        Direction::Revert => {
            PrivatizationRepository::give_back_boundary_meet_conn(
                &mut tx,
                &touched,
                &[plan.id],
                plan.target_group_id,
            )
            .await?
        }
    };
    PrivatizationRepository::record_edge_holds_conn(
        &mut tx,
        plan.id,
        dispatched_by,
        Some(correlation_id),
        &meet.held,
    )
    .await?;
    PlanKeptLink::settle(&mut tx, &kept, &meet.given).await?;
    PlanKeptLink::give_back(&mut tx, &kept_since, &meet.given).await?;

    if let Some(before) = &reverting {
        visibility_act::after_plan_revert(&mut tx, bypass, plan.id, &changed, before)
            .await
            .map_err(refold_failed)?;
    }

    // AN ITEM STATE MUST MEAN "THIS PLAN CHANGED THIS ROW", NOT "THIS PLAN
    // LOOKED AT IT". An apply leaves a row alone when it already sits in the
    // target group (an ordinary thing for a plan frozen while that row was
    // public to meet: `privatization_one_active_per_group` excludes only
    // CONCURRENT running plans) and when its tenancy is no longer the one the
    // preview froze. `Direction::Revert` consumes items in `applied`, so an
    // item marked `applied` on the strength of having been read would put this
    // plan's selection-time pre-image, and `epigraph.allow_declassify`, over a
    // row this plan never touched. `skipped` is migration 080's own vocabulary
    // for the difference, and the item's `error` says which case it was. A
    // revert says the same of the rows it left: `reverted` is a row it put back.
    let moved = PrivatizationRepository::mark_items_conn(
        &mut tx,
        plan.id,
        "claim",
        &changed,
        direction.target_item_state(),
        None,
    )
    .await?;
    let mut decided = moved;
    let mut skipped = SkippedItems::default();
    for (ids, why) in &passed_over {
        decided += PrivatizationRepository::mark_items_conn(
            &mut tx,
            plan.id,
            "claim",
            ids,
            "skipped",
            Some(why.text()),
        )
        .await?;
        skipped.count(*why, ids.len() as u64);
    }
    // A batch that selected items and decided none of them is a non-terminating
    // loop, not a quiet no-op: `run` would re-select the same rows forever while
    // holding the global privatization lock. `next_batch_conn` and
    // `mark_items_conn` agree on `kind = 'claim'` today, so this cannot fire; it
    // is here so that a future slice which breaks that agreement gets a
    // diagnosable failure instead of a wedge.
    if decided != ids.len() as u64 {
        return Err(epigraph_db::DbError::InvalidData {
            reason: format!(
                "privatization: a batch selected {} items and left {} of them undecided",
                ids.len(),
                ids.len() as u64 - decided
            ),
        });
    }

    // The cursor is the LAST item in the batch's total order, which is what
    // makes "resume from the cursor" and "resume from the item states" agree.
    if let Some(last) = items.last() {
        PrivatizationRepository::transition_plan_conn(
            &mut tx,
            plan.id,
            PlanTransition::Cursor {
                kind: &last.kind,
                depth: last.depth,
                id: last.entity_id,
            },
        )
        .await?;
    }

    tx.commit()
        .await
        .map_err(|source| epigraph_db::DbError::QueryFailed { source })?;
    Ok(BatchOutcome::Decided {
        items: decided,
        skipped,
    })
}

/// A revert batch's refold failed: the batch rolls back, like on any fault. The
/// reason can name a claim, so it goes to the server log and not to the job row.
fn refold_failed(e: VisibilityActError) -> epigraph_db::DbError {
    match e {
        VisibilityActError::Db(e) => e,
        VisibilityActError::Cache(reason) => {
            tracing::error!(
                target: "tenancy.privatization",
                %reason,
                "a revert batch could not bring a cached belief up to date"
            );
            epigraph_db::DbError::InvalidData {
                reason: "privatization revert: a cached belief could not be brought up to date; \
                         the detail is in the server log"
                    .to_string(),
            }
        }
    }
}

/// One [`REASSIGN_EVENT_TYPE`] row, naming the two groups and not the item.
///
/// `security_events` is read by any instance admin, and an entity id is only
/// for an admin of the plan's target group (migration 083's split); the item is
/// on the `item.reassign` audit row with the same correlation id.
async fn record_reassignment_conn(
    conn: &mut sqlx::PgConnection,
    plan: &PlanRow,
    dispatched_by: Uuid,
    correlation_id: &str,
    from_group_id: Uuid,
) -> Result<(), epigraph_db::DbError> {
    use epigraph_db::repos::security_event::SecurityEventRow;

    SecurityEventRepository::log_conn(
        conn,
        &SecurityEventRow {
            id: Uuid::new_v4(),
            event_type: REASSIGN_EVENT_TYPE.to_string(),
            agent_id: Some(dispatched_by),
            success: Some(true),
            details: serde_json::json!({
                DISPATCH_SUBJECT_KEY: plan.id,
                "from_group_id": from_group_id,
                "target_group_id": plan.target_group_id,
            }),
            ip_address: None,
            user_agent: None,
            correlation_id: Some(correlation_id.to_string()),
            created_at: chrono::Utc::now(),
        },
    )
    .await
    .map(|_| ())
}

/// The post-apply drift rescan (sec F9). Returns how many drifted ids it found,
/// or `None` when the rescan did not complete and the number is not known.
///
/// §6.5.5's sec-F9 fix has two halves. This is the half that READS: after the
/// apply it re-derives the restatement neighbourhood of the applied set and
/// reports what the frozen selection does not cover. The half that WRITES — an
/// `AFTER INSERT` companion on `edges` — is not in this slice; see
/// `D-PR18-drift-write-guard` in `docs/tenancy/progress.json` for its location
/// and owner. Because the read half ships, the condition is REPORTED rather than
/// silent: it lands in `drift_ids`, in `plan.drift` audit rows and in a
/// follow-up plan an operator must review. Migration 486 records such links as
/// they are written, in `public_restatement_log`, and refuses none.
///
/// A non-empty result writes `drift_ids`, one `privatization_audit(action=
/// 'plan.drift')` row per id, and auto-creates a follow-up plan in `previewed`
/// against the same target group. The follow-up is `previewed` and not applied:
/// a handler that privatized rows nobody selected would be the standing
/// privatization rule §6.5.1 explicitly refuses to ship.
async fn rescan_for_drift(
    pool: &ScopedPool,
    plan: &PlanRow,
    dispatched_by: Uuid,
    correlation_id: &str,
) -> Option<usize> {
    // A RESCAN FAULT IS NOT A FAILED APPLY, AND THAT DECISION IS MADE ONCE HERE
    // RATHER THAN PER ERROR ARM. By the time this runs every item is `applied`
    // and every claim has moved; `run` writes the terminal state only after this
    // returns, so a propagated error would leave a fully applied plan advertising
    // `applying` forever — and, with a one-attempt budget, the stale-job reaper
    // would re-dispatch it into the same fault indefinitely. The refusal arm
    // already made exactly this call; the database arms had not inherited it.
    //
    // NOR IS IT A ZERO. `None` travels back to `run`, which records it on the
    // plan, so "nothing restates these rows" is only ever said by a rescan that
    // looked.
    match rescan_for_drift_inner(pool, plan, dispatched_by, correlation_id).await {
        Ok(found) => found,
        Err(e) => {
            tracing::warn!(
                target: "tenancy.privatization",
                plan_id = %plan.id,
                error = %e,
                "the post-apply drift rescan faulted; the plan is applied and its drift is \
                 recorded as unknown"
            );
            None
        }
    }
}

/// The rescan itself. Its caller decides what a fault means. `Ok(None)` is a
/// refused rescan: nothing failed, and nothing was measured.
async fn rescan_for_drift_inner(
    pool: &ScopedPool,
    plan: &PlanRow,
    dispatched_by: Uuid,
    correlation_id: &str,
) -> Result<Option<usize>, epigraph_db::DbError> {
    // ONE VALUE, NOT TWO. This was the file's only site that paired a locally
    // minted bypass `Viewer` with a separately-owned `MaintenanceConn` — the
    // shape `D-PR17-maintenance-lease-coupling-is-a-convention` names. The other
    // four `unscoped_for_maintenance` sites in this module mint no viewer at
    // all, so after this conversion the claim on
    // `ScopedPool::maintenance_session` — that the remaining callers of
    // `unscoped_for_maintenance` have no coupling to preserve — is true of every
    // one of them rather than of four out of five.
    let mut session = pool.maintenance_session(reason(Direction::Apply)).await?;

    let applied = PrivatizationRepository::applied_entity_ids_conn(session.conn(), plan.id).await?;
    if applied.is_empty() {
        return Ok(Some(0));
    }

    // `split` rather than two accessors: `restatement_drift_conn` needs the
    // connection mutably and the viewer immutably in one call.
    let (conn, bypass) = session.split();

    let drift = match PrivatizationRepository::restatement_drift_conn(
        conn,
        bypass,
        &applied,
        DRIFT_NODE_CAP,
    )
    .await
    {
        Ok(drift) => drift,
        // A REFUSED rescan is not a failed apply. The rows are private; what
        // is missing is the report that something restates them. Surfaced as
        // an UNKNOWN, so the plan lands `applied` rather than `failed` and an
        // operator can see that the selection has to be re-run by hand.
        Err(SelectionError::Refused(refusal)) => {
            tracing::warn!(
                target: "tenancy.privatization",
                plan_id = %plan.id,
                refusal = %refusal,
                "the post-apply drift rescan was refused; the plan is applied and its \
                 drift is recorded as unknown"
            );
            return Ok(None);
        }
        Err(SelectionError::Db(e)) => return Err(e),
    };
    if drift.is_empty() {
        return Ok(Some(0));
    }

    let drift_ids: Vec<Uuid> = drift.iter().map(|c| c.claim_id).collect();

    let mut tx = sqlx::Connection::begin(&mut *conn)
        .await
        .map_err(|source| epigraph_db::DbError::QueryFailed { source })?;
    PrivatizationRepository::transition_plan_conn(
        &mut tx,
        plan.id,
        PlanTransition::Drift { ids: &drift_ids },
    )
    .await?;
    for id in &drift_ids {
        PrivatizationRepository::record_plan_audit_conn(
            &mut tx,
            PlanAuditEntry {
                plan_id: plan.id,
                actor_agent_id: dispatched_by,
                action: "plan.drift",
                kind: Some("claim"),
                entity_id: Some(*id),
                plan_digest: plan.plan_digest.as_deref(),
                correlation_id: Some(correlation_id),
            },
        )
        .await?;
    }
    PrivatizationRepository::create_followup_drift_plan_conn(
        &mut tx,
        bypass,
        plan,
        &drift,
        dispatched_by,
    )
    .await?;
    tx.commit()
        .await
        .map_err(|source| epigraph_db::DbError::QueryFailed { source })?;

    Ok(Some(drift_ids.len()))
}

/// A database fault is a transient job failure, not a refusal.
fn processing_failed<E: std::fmt::Display>(e: E) -> JobError {
    JobError::ProcessingFailed {
        message: format!("privatization: {e}"),
    }
}

// =============================================================================
// THE LIFECYCLE WRITES AN ABORT AND A DISPATCH MAKE (shared, backlog bb682f72)
// =============================================================================
//
// `routes/privatization.rs` (`POST …/abort`, `…/apply`, `…/revert`) and
// `epigraph-operator privatization abort|revert` make the same database writes
// for the same transition, so they live here, next to [`check`], whose sixth
// condition reads what [`dispatch_conn`] writes. Each runs on the CALLER's
// maintenance transaction and commits nothing: the route adds its
// `platform.custodial_act` row and commits; the operator verb adds its own and
// commits only under `--apply`. Authorization is the caller's: §6.6 in the
// route; in the verb, a live custodian assignment (checked by the act
// recorder) for an abort, and for a revert also the route's target-group
// conditions, read through the same `privatization_authority` probe. Under operator decision D9 no request-serving process holds a
// maintenance pool, so on a stock deployment the operator verb is the only
// surface that reaches these.

/// Which job a dispatch enqueues.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchKind {
    /// [`APPLY_JOB_TYPE`].
    Apply,
    /// [`REVERT_JOB_TYPE`].
    Revert,
}

/// A fault in [`dispatch_conn`].
#[derive(Debug, thiserror::Error)]
pub enum LifecycleError {
    /// A statement failed; the caller's transaction must be rolled back.
    #[error(transparent)]
    Db(#[from] epigraph_db::DbError),
    /// The job payload did not serialize.
    #[error("encode the privatization job: {0}")]
    Encode(#[from] serde_json::Error),
}

/// What [`dispatch_conn`] committed to the caller's transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dispatched {
    /// The `jobs` row the drain will run.
    pub job_id: Uuid,
    /// The token the `security_events` row, the audit row and the job share.
    pub correlation_id: String,
}

/// A fresh correlation id: 32 hex characters, inside `varchar(64)`, legal in
/// `security_events`, `privatization_audit` and a JSON string alike.
#[must_use]
pub fn new_correlation_id() -> String {
    Uuid::new_v4().simple().to_string()
}

/// Stop a running plan: the CONDITIONAL flip to `failed` from `applying`,
/// `reverting` or `failed`, and its `plan.abort` audit row, on the caller's
/// transaction. Returns `false` (and writes nothing) when the plan was in
/// none of those states when the flip ran: the job handler's terminal write
/// committed first, and an unconditional `failed` would stamp itself over an
/// `applied` every item agrees with. `failed` is a source state so a double
/// abort stays idempotent rather than becoming a conflict.
///
/// §6.5.5: the applied prefix stays applied; the undo is a separate revert.
/// The running handler re-reads the plan at every batch boundary behind the
/// global advisory lock, so a run in flight stops at its next batch.
///
/// # Errors
/// [`epigraph_db::DbError`] for a statement fault.
pub async fn abort_plan_conn(
    tx: &mut sqlx::PgConnection,
    plan: &PlanRow,
    actor: Uuid,
) -> Result<bool, epigraph_db::DbError> {
    let moved = PrivatizationRepository::transition_plan_conn(
        tx,
        plan.id,
        PlanTransition::Finish {
            state: "failed",
            from_states: &[
                "applying".to_string(),
                "reverting".to_string(),
                "failed".to_string(),
            ],
        },
    )
    .await?;
    if moved == 0 {
        return Ok(false);
    }
    PrivatizationRepository::record_plan_audit_conn(
        tx,
        PlanAuditEntry {
            plan_id: plan.id,
            actor_agent_id: actor,
            action: "plan.abort",
            kind: None,
            entity_id: None,
            plan_digest: plan.plan_digest.as_deref(),
            correlation_id: None,
        },
    )
    .await?;
    Ok(true)
}

/// Dispatch a plan: the `security_events` row condition 6 of [`check`] looks
/// for ([`DISPATCH_EVENT_TYPE`], attributed to `actor`, the plan id under
/// [`DISPATCH_SUBJECT_KEY`]), the CONDITIONAL flip to `to_state` from one of
/// `from_states`, the `plan.dispatch` audit row and the one-attempt `jobs`
/// row, in that order, on the caller's transaction. Returns `None` when the
/// flip moved nothing (the plan moved underneath the caller); the caller must
/// then roll back, or the event row commits without a dispatch.
///
/// The event row's `details` carry the plan id and target state, never item
/// ids or content: `security_events` is read by a principal-keyed policy, not
/// a group-admin one.
///
/// # Errors
/// [`LifecycleError`]; the caller's transaction must be rolled back.
pub async fn dispatch_conn(
    tx: &mut sqlx::PgConnection,
    plan: &PlanRow,
    actor: Uuid,
    kind: DispatchKind,
    to_state: &str,
    from_states: &[String],
) -> Result<Option<Dispatched>, LifecycleError> {
    use epigraph_db::repos::security_event::SecurityEventRow;

    let correlation_id = new_correlation_id();
    let job = match kind {
        DispatchKind::Apply => EpiGraphJob::PrivatizationApply {
            plan_id: plan.id,
            dispatched_by: actor,
            correlation_id: correlation_id.clone(),
        },
        DispatchKind::Revert => EpiGraphJob::PrivatizationRevert {
            plan_id: plan.id,
            dispatched_by: actor,
            correlation_id: correlation_id.clone(),
        },
    };
    let job_type = job.job_type().to_string();
    let payload = serde_json::to_value(&job)?;

    SecurityEventRepository::log_conn(
        tx,
        &SecurityEventRow {
            id: Uuid::new_v4(),
            event_type: DISPATCH_EVENT_TYPE.to_string(),
            agent_id: Some(actor),
            success: Some(true),
            details: serde_json::json!({
                DISPATCH_SUBJECT_KEY: plan.id,
                "target_group_id": plan.target_group_id,
                "to_state": to_state,
                "item_count": plan.item_count,
            }),
            ip_address: None,
            user_agent: None,
            correlation_id: Some(correlation_id.clone()),
            created_at: chrono::Utc::now(),
        },
    )
    .await?;

    let moved = PrivatizationRepository::transition_plan_conn(
        tx,
        plan.id,
        PlanTransition::Dispatch {
            dispatched_by: actor,
            to_state,
            from_states,
        },
    )
    .await?;
    if moved == 0 {
        return Ok(None);
    }

    PrivatizationRepository::record_plan_audit_conn(
        tx,
        PlanAuditEntry {
            plan_id: plan.id,
            actor_agent_id: actor,
            action: "plan.dispatch",
            kind: None,
            entity_id: None,
            plan_digest: plan.plan_digest.as_deref(),
            correlation_id: Some(&correlation_id),
        },
    )
    .await?;

    let job_id = PrivatizationRepository::enqueue_job_conn(
        tx,
        &job_type,
        &payload,
        epigraph_db::repos::privatization::PRIVATIZATION_JOB_ATTEMPTS,
    )
    .await?;

    Ok(Some(Dispatched {
        job_id,
        correlation_id,
    }))
}

// =============================================================================
// RESEAL (§6.7 point 3)
// =============================================================================

/// Observe that a group's re-seal is finished, and clear its flag.
///
/// See this module's header for why it does no crypto and why it is keyed on a
/// group rather than on a plan.
pub struct PrivatizationResealHandler {
    pool: Arc<ScopedPool>,
}

impl PrivatizationResealHandler {
    /// Bind a handler to the maintenance-DSN pool.
    ///
    /// Same pool as its two siblings, and `ScopedPool` rather than the
    /// `MaintenancePool` §6.5.5's sketch names, for the reason recorded on
    /// [`PrivatizationApplyHandler::new`]: `epigraph-jobs` does not and should
    /// not depend on `epigraph-cli`.
    #[must_use]
    pub const fn new(pool: Arc<ScopedPool>) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl JobHandler for PrivatizationResealHandler {
    async fn handle(&self, job: &Job) -> Result<JobResult, JobError> {
        let started = std::time::Instant::now();

        let decoded: EpiGraphJob =
            serde_json::from_value(job.payload.clone()).map_err(|e| JobError::PayloadError {
                message: format!("privatization reseal payload is not an EpiGraphJob: {e}"),
            })?;
        let EpiGraphJob::PrivatizationReseal {
            group_id,
            dispatched_by,
            correlation_id,
        } = decoded
        else {
            return Err(JobError::PayloadError {
                message: format!(
                    "expected a {RESEAL_JOB_TYPE} payload, got {}",
                    decoded.job_type()
                ),
            });
        };

        // `SystemReason::PrivatizationReseal` has existed since PR-04 and had no
        // consumer until now. It is NOT reused from the apply path: the reason
        // register is closed and monotone (`viewer_ratchet.rs`), and this slot
        // was reserved for exactly this authority — measuring a group's
        // ciphertext epochs and clearing one column — which is a narrower thing
        // than moving rows into a group.
        let (mut conn, _lease) = self
            .pool
            .unscoped_for_maintenance(SystemReason::PrivatizationReseal)
            .await
            .map_err(processing_failed)?;

        let mut tx =
            sqlx::Connection::begin(&mut *conn)
                .await
                .map_err(|e| JobError::ProcessingFailed {
                    message: format!("privatization: could not open the reseal transaction: {e}"),
                })?;
        PrivatizationRepository::begin_batch_conn(&mut tx)
            .await
            .map_err(processing_failed)?;

        let stale = PrivatizationRepository::stale_epoch_seal_count_conn(&mut tx, group_id)
            .await
            .map_err(processing_failed)?;

        // NOT AN ERROR, AND THAT IS THE DESIGN. An unfinished re-seal is the
        // normal state of a group between a member removal and the admin's next
        // key ceremony. Failing the job would put a red row in the queue for a
        // condition only a human with a key can clear, which §6.7 names as the
        // thing not to build. The flag stays set; the gauge keeps counting.
        //
        // A claim a re-seal opened and has not sealed carries no ciphertext, so
        // it is not in the stale count; it is still unfinished work.
        let left_open = PrivatizationRepository::left_open_by_reseal_conn(&mut tx, group_id, None)
            .await
            .map_err(processing_failed)?
            .len();

        let cleared = if stale == 0 && left_open == 0 {
            PrivatizationRepository::clear_reseal_required_conn(&mut tx, group_id)
                .await
                .map_err(processing_failed)?
        } else {
            0
        };

        tx.commit().await.map_err(|e| JobError::ProcessingFailed {
            message: format!("privatization: could not commit the reseal check: {e}"),
        })?;

        let mut extra = HashMap::new();
        extra.insert("group_id".to_string(), serde_json::json!(group_id));
        extra.insert("stale_epoch_rows".to_string(), serde_json::json!(stale));
        extra.insert("left_open".to_string(), serde_json::json!(left_open));
        extra.insert("flag_cleared".to_string(), serde_json::json!(cleared == 1));
        extra.insert(
            "correlation_id".to_string(),
            serde_json::json!(correlation_id),
        );
        extra.insert(
            "dispatched_by".to_string(),
            serde_json::json!(dispatched_by),
        );

        Ok(JobResult {
            output: serde_json::json!({
                "group_id": group_id,
                "stale_epoch_rows": stale,
                "left_open": left_open,
                "flag_cleared": cleared == 1,
            }),
            execution_duration: started.elapsed(),
            metadata: JobResultMetadata {
                worker_id: Some("privatization".to_string()),
                items_processed: Some(cleared),
                extra,
            },
        })
    }

    fn job_type(&self) -> &str {
        RESEAL_JOB_TYPE
    }

    /// See [`PrivatizationApplyHandler::max_retries`].
    fn max_retries(&self) -> u32 {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_job_type_constants_are_the_names_migration_077_spells() {
        // `jobs_app`'s WITH CHECK is a string comparison against these three
        // literals. A rename here that is not made there silently stops the
        // policy from matching, and nothing else in the tree would notice.
        assert_eq!(APPLY_JOB_TYPE, "privatization_apply");
        assert_eq!(REVERT_JOB_TYPE, "privatization_revert");
        let apply = EpiGraphJob::PrivatizationApply {
            plan_id: Uuid::nil(),
            dispatched_by: Uuid::nil(),
            correlation_id: String::new(),
        };
        assert_eq!(apply.job_type(), APPLY_JOB_TYPE);
        let revert = EpiGraphJob::PrivatizationRevert {
            plan_id: Uuid::nil(),
            dispatched_by: Uuid::nil(),
            correlation_id: String::new(),
        };
        assert_eq!(revert.job_type(), REVERT_JOB_TYPE);
    }

    #[test]
    fn a_failed_refold_names_no_claim_in_the_job_error() {
        let claim = Uuid::new_v4();
        let e = refold_failed(VisibilityActError::Cache(format!(
            "the cache of claim {claim}"
        )));
        let text = processing_failed(e).to_string();
        assert!(!text.contains(&claim.to_string()), "{text}");
        assert!(text.contains("the detail is in the server log"), "{text}");
    }

    #[test]
    fn the_batch_size_is_clamped_at_both_ends() {
        assert_eq!(clamp_batch(0), 1);
        assert_eq!(clamp_batch(-7), 1);
        assert_eq!(clamp_batch(50), 50);
        assert_eq!(
            clamp_batch(100_000),
            MAX_BATCH,
            "FINAL-PLAN §6.5.5 caps the ramp at 500; an unbounded batch is the \
             ops-F11 lock-hold this correction exists to prevent"
        );
    }

    #[test]
    fn apply_walks_deepest_first_and_revert_walks_the_mirror() {
        assert!(
            Direction::Apply.deepest_first(),
            "the private set must be closed downward at every commit boundary; \
             the inverse order leaves a private parent with public children"
        );
        assert!(!Direction::Revert.deepest_first());
    }

    #[test]
    fn revert_consumes_applied_items_and_not_pending_ones() {
        assert_eq!(Direction::Revert.source_item_state(), "applied");
        assert_eq!(Direction::Apply.source_item_state(), "pending");
    }

    #[test]
    fn a_wrong_variant_payload_is_refused_rather_than_reinterpreted() {
        let job = EpiGraphJob::PrivatizationRevert {
            plan_id: Uuid::nil(),
            dispatched_by: Uuid::nil(),
            correlation_id: "c".to_string(),
        }
        .into_job()
        .expect("serialises");
        let err = decode(&job, Direction::Apply).expect_err("an apply handler must refuse it");
        assert!(matches!(err, JobError::PayloadError { .. }));
    }
}
