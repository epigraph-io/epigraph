//! Shared setup for the D4 apply/revert regressions.
//!
//! # Why these binaries live in `epigraph-api/tests` and not `epigraph-db/tests`
//!
//! FINAL-PLAN §8.6 names `privatization_resume.rs`, `privatization_revert.rs`
//! and `privatization_drift.rs` alongside the three selection binaries, which
//! are in `epigraph-db`. What they exercise is `epigraph_jobs::privatization`,
//! and `epigraph-jobs` depends on `epigraph-db` — so putting them there would
//! mean adding `epigraph-jobs` as a dev-dependency of `epigraph-db`. Cargo
//! permits that (dev-dependencies may cycle back), so it is not impossible; it
//! is a new build-graph edge from the schema crate to a consumer of it, for a
//! test.
//!
//! `epigraph-api` already depends on both crates and already re-exports the one
//! `viewer_fixture.rs`, so this is the placement that adds no build-graph edge.
//! (`F-PR28-viewer-fixture-duplication`, the copies of that fixture, is closed,
//! and `viewer_fixture_single_source.rs` keeps it so.) The divergence from §8.6's file paths is recorded in
//! `docs/tenancy/progress.json`.
//!
//! # What every test here has to get right about the pool
//!
//! `#[sqlx::test]` connects as `epigraph`, which is superuser, `BYPASSRLS` and
//! the table owner, so on that pool **no policy filters anything**. That is the
//! CORRECT pool for these binaries — the handler runs on the maintenance
//! connection, where `epigraph_bypass()` is true, so the superuser pool is a
//! faithful stand-in for it and the assertions here are about the handler's own
//! logic rather than about RLS. The policy-side assertions live in
//! `epigraph-db/tests/privatization_authz.rs` and
//! `privatization_plan_policies.rs`, which downgrade the role deliberately.

#![allow(dead_code)]

#[path = "split_state/mod.rs"]
mod split_state;
#[path = "viewer_fixture.rs"]
pub mod viewer_fixture;

/// The lifecycle's state: the shared instrument with a maintenance pool.
// Not every binary that includes this fixture builds a state.
#[allow(unused_imports)]
pub use split_state::split_state_with_maintenance as split_state;

/// The private key of the fixture's signing server.
const SERVER_KEY: [u8; 32] = [0x51; 32];

fn server_signer() -> epigraph_crypto::AgentSigner {
    epigraph_crypto::AgentSigner::from_bytes(&SERVER_KEY).expect("the server's key")
}

/// Give this database's server a signing key: [`signing_state`] then has it.
/// Returns the signer agent.
pub async fn register_server_key(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agents (public_key, agent_type) VALUES ($1, 'system') RETURNING id",
    )
    .bind(server_signer().public_key().to_vec())
    .fetch_one(pool)
    .await
    .expect("the server's signer agent")
}

/// [`split_state`], with the server's signing key where the database has it
/// registered ([`register_server_key`]).
pub async fn signing_state(pool: &PgPool) -> epigraph_api::AppState {
    let key = server_signer();
    let agent: Option<Uuid> = sqlx::query_scalar("SELECT id FROM agents WHERE public_key = $1")
        .bind(key.public_key().to_vec())
        .fetch_optional(pool)
        .await
        .expect("look the server's key up");
    split_state(pool).await.with_edge_signer(
        agent.map(|id| Arc::new(epigraph_api::edge_signer::ApiEdgeSigner::new(key, id))),
    )
}

use std::sync::Arc;

use epigraph_db::repos::privatization::{
    ClosureDirection, ClosureRequest, NewPlan, PlanTransition, PrivatizationRepository,
    RESTATEMENT_EDGE_TYPES,
};
use epigraph_db::repos::security_event::{SecurityEventRepository, SecurityEventRow};
use epigraph_db::visibility::SystemReason;
use epigraph_db::ScopedPool;
use epigraph_jobs::privatization::{
    PrivatizationApplyHandler, PrivatizationRevertHandler, DISPATCH_EVENT_TYPE,
};
use epigraph_jobs::{EpiGraphJob, JobError, JobHandler, JobResult};
use sqlx::PgPool;
use uuid::Uuid;

/// The authorization world every D4 plan needs: an instance admin who
/// administers a MATURE target group with two other live admins.
///
/// Migration 081's `epigraph_privatization_plan_guard` fires on the plan INSERT
/// and enforces the maturity and plurality halves in the database, so a fixture
/// that skipped either would fail at `create_previewed_plan` rather than at the
/// assertion, and the failure would look like a bug in the code under test.
pub struct World {
    /// The instance admin who creates and dispatches plans.
    pub actor: Uuid,
    /// The group plans move claims into.
    pub target_group: Uuid,
}

impl World {
    /// Seed the world. Mirrors `privatization_routes.rs::World::seed`.
    pub async fn seed(pool: &PgPool) -> Self {
        let (actor, target_group) = viewer_fixture::seed_agent_with_group(pool, "d4-actor").await;
        viewer_fixture::grant_app_privileges(pool, "epigraph_app").await;

        sqlx::query("UPDATE groups SET created_at = now() - interval '48 hours' WHERE id = $1")
            .bind(target_group)
            .execute(pool)
            .await
            .expect("backdate the target group");
        add_admin(pool, target_group, "d4-co-1").await;
        add_admin(pool, target_group, "d4-co-2").await;

        // Since 123: a role:platform-custodian assignment of a registered human.
        viewer_fixture::make_custodian(pool, actor).await;

        Self {
            actor,
            target_group,
        }
    }
}

/// Add a live `role='admin'` membership to `group`.
pub async fn add_admin(pool: &PgPool, group: Uuid, label: &str) -> Uuid {
    let (agent, _) = viewer_fixture::seed_agent_with_group(pool, label).await;
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'admin')",
    )
    .bind(group)
    .bind(agent)
    .execute(pool)
    .await
    .expect("seed co-admin membership");
    agent
}

/// A `derived_from` edge `source -> target`.
///
/// [`viewer_fixture::seed_edge`] makes a `supports` edge, which is the EPISTEMIC
/// tier and therefore defaults OFF in a privatization closure. The restatement
/// tier is what the closure traverses by default and what the drift rescan looks
/// along, so a fixture that used `supports` would build a graph the code under
/// test correctly ignores.
pub async fn derived_from(pool: &PgPool, source: Uuid, target: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, 'claim', $3, 'claim', 'derived_from')",
    )
    .bind(id)
    .bind(source)
    .bind(target)
    .execute(pool)
    .await
    .expect("seed derived_from edge");
    id
}

/// Retire the `embedding_generation` job migration 375's outbox queued when
/// the fixture claim `claim` was inserted, as the drain would have long before
/// the scenario under test.
///
/// A test that counts the queue, dequeues its head or drains it, and whose
/// subject is the privatization queue (or the unseal's own embedding job),
/// would otherwise also see the outbox's job: a second row per claim, an older
/// head, or (with a provider that may not write `claims.embedding`) a pending
/// job of an unregistered type that makes the drain exit 4.
pub async fn retire_outbox_job(pool: &PgPool, claim: Uuid) {
    sqlx::query(
        "DELETE FROM jobs WHERE job_type = 'embedding_generation' \
           AND payload #>> '{EmbeddingGeneration,claim_id}' = $1::text",
    )
    .bind(claim)
    .execute(pool)
    .await
    .expect("retire the outbox's embedding job for the fixture claim");
}

/// Give `claim` a deterministic, position-varying embedding.
///
/// Acceptance clause 6 is BIT-IDENTITY on `content`, `content_tsv` and
/// `embedding` across a restrict round trip, and a NULL embedding satisfies
/// "unchanged" without exercising anything. A constant vector would too — every
/// element equal means a truncation or a re-quantisation is invisible — so the
/// value varies by position.
pub async fn give_embedding(pool: &PgPool, claim: Uuid) {
    sqlx::query(
        "UPDATE claims SET embedding = replace(replace( \
             (SELECT array_agg((i::float4) / 4096.0 ORDER BY i) \
                FROM generate_series(1, 1536) i)::text, '{', '['), '}', ']')::vector \
         WHERE id = $1",
    )
    .bind(claim)
    .execute(pool)
    .await
    .expect("give the claim an embedding");
}

/// `(content, content_tsv, embedding)` as text, for a bit-identity comparison.
pub async fn content_triple(pool: &PgPool, claim: Uuid) -> (String, String, Option<String>) {
    sqlx::query_as(
        "SELECT c.content, c.content_tsv::text, c.embedding::text \
           FROM claims c WHERE c.id = $1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("read the claim's content columns")
}

/// A `ScopedPool` over the same database, which is what the handlers take.
pub async fn scoped(pool: &PgPool) -> Arc<ScopedPool> {
    Arc::new(viewer_fixture::scoped_pool(pool).await)
}

/// Run the real selection, persist the plan and freeze its items.
///
/// This is the production path — `PrivatizationRepository::select` followed by
/// `create_previewed_plan` and `UnfilteredSelection::freeze_into` — and not a
/// hand-written INSERT, because the digest and the frozen set have to agree or
/// the handler's fourth re-validation condition refuses everything and every
/// test below would pass for the wrong reason.
///
/// Returns `(plan_id, digest)`.
pub async fn create_plan(pool: &PgPool, world: &World, seeds: &[Uuid]) -> (Uuid, [u8; 32]) {
    create_plan_with_mode(pool, world, seeds, "restrict").await
}

/// [`create_plan`], with the plan `mode` chosen.
///
/// # `mode = "seal"` is reachable through the route too, as of PR-21
///
/// This helper predates that: `routes/privatization.rs::create_plan` used to
/// return `501` for `seal`, and persisting one through the repository was the
/// only way to measure the seal-specific refusal in `revert_plan` against the
/// mode it is about rather than against a `restrict` plan that never sealed
/// anything.
///
/// PR-21 removed the 501 arm, so the route is now the shorter path — see
/// `privatization_seal.rs::applied_seal_plan`, which goes through it precisely
/// because "the route answers for seal" is one of the things that file asserts.
/// This helper is kept because it bypasses §6.6's authorization and the group's
/// keyed-ness requirement, which is what lets `privatization_revert.rs` build a
/// seal plan without promoting its group; a caller that wants the production
/// path should use the route.
pub async fn create_plan_with_mode(
    pool: &PgPool,
    world: &World,
    seeds: &[Uuid],
    mode: &str,
) -> (Uuid, [u8; 32]) {
    let scoped = viewer_fixture::scoped_pool(pool).await;
    let (mut conn, lease) = scoped
        .unscoped_for_maintenance(SystemReason::PrivatizationSelection)
        .await
        .expect("maintenance connection");
    let bypass = epigraph_db::visibility::Viewer::system(&lease);

    let edge_types: Vec<String> = RESTATEMENT_EDGE_TYPES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let selection = PrivatizationRepository::select(
        &mut conn,
        bypass,
        ClosureRequest {
            seeds,
            edge_types: &edge_types,
            direction: ClosureDirection::Both,
            max_depth: 3,
            node_cap: 10_000,
        },
        std::time::Duration::from_secs(30),
    )
    .await
    .expect("selection");

    let digest = selection.digest();
    let selector = serde_json::json!({ "seeds": { "ids": { "claims": seeds } } });
    let (plan_id, _) = PrivatizationRepository::create_previewed_plan(
        &mut conn,
        NewPlan {
            mode,
            target_group_id: world.target_group,
            selector: &selector,
            on_conflict: "abort",
            pad_to: 256,
            created_by: world.actor,
            plan_digest: &digest,
            item_count: i32::try_from(selection.item_count()).expect("fits"),
            authors_losing_count: 0,
        },
    )
    .await
    .expect("persist the plan");
    let frozen = selection
        .freeze_into(&mut conn, plan_id)
        .await
        .expect("freeze");
    assert_eq!(
        frozen,
        u64::try_from(selection.item_count()).expect("fits"),
        "CALIBRATION: the freeze must write every selected item, or the stored digest describes \
         a set the plan does not contain and every apply below is refused on condition 4"
    );
    (plan_id, digest)
}

/// Do what `POST …/apply` does to the database, without the HTTP layer.
///
/// The `security_events` row and the state flip in ONE transaction, exactly as
/// `routes/privatization.rs::dispatch` writes them, because FINAL-PLAN §6.5.5's
/// sixth re-validation condition compares the two and a fixture that wrote only
/// the flip would make every handler run refuse.
///
/// Returns the correlation id.
pub async fn dispatch(pool: &PgPool, world: &World, plan_id: Uuid, to_state: &str) -> String {
    let scoped = viewer_fixture::scoped_pool(pool).await;
    let (mut conn, _lease) = scoped
        .unscoped_for_maintenance(SystemReason::PrivatizationApply)
        .await
        .expect("maintenance connection");
    let correlation_id = Uuid::new_v4().simple().to_string();
    let mut tx = sqlx::Connection::begin(&mut *conn)
        .await
        .expect("dispatch transaction");

    SecurityEventRepository::log_conn(
        &mut tx,
        &SecurityEventRow {
            id: Uuid::new_v4(),
            event_type: DISPATCH_EVENT_TYPE.to_string(),
            agent_id: Some(world.actor),
            success: Some(true),
            details: serde_json::json!({ "plan_id": plan_id }),
            ip_address: None,
            user_agent: None,
            correlation_id: Some(correlation_id.clone()),
            created_at: chrono::Utc::now(),
        },
    )
    .await
    .expect("write the dispatch security event");

    let from_states: Vec<String> = match to_state {
        "applying" => vec!["previewed".to_string(), "approved".to_string()],
        _ => vec![
            "applied".to_string(),
            "applied_with_drift".to_string(),
            "failed".to_string(),
        ],
    };
    let moved = PrivatizationRepository::transition_plan_conn(
        &mut tx,
        plan_id,
        PlanTransition::Dispatch {
            dispatched_by: world.actor,
            to_state,
            from_states: &from_states,
        },
    )
    .await
    .expect("flip the plan");
    assert_eq!(
        moved, 1,
        "CALIBRATION: the dispatch flip must move the plan"
    );

    tx.commit().await.expect("commit the dispatch");
    correlation_id
}

/// Build the apply job envelope.
pub fn apply_job(plan_id: Uuid, actor: Uuid, correlation_id: &str) -> epigraph_jobs::Job {
    EpiGraphJob::PrivatizationApply {
        plan_id,
        dispatched_by: actor,
        correlation_id: correlation_id.to_string(),
    }
    .into_job()
    .expect("serialise")
}

/// Build the revert job envelope.
pub fn revert_job(plan_id: Uuid, actor: Uuid, correlation_id: &str) -> epigraph_jobs::Job {
    EpiGraphJob::PrivatizationRevert {
        plan_id,
        dispatched_by: actor,
        correlation_id: correlation_id.to_string(),
    }
    .into_job()
    .expect("serialise")
}

/// Run the apply handler once, at the given batch size.
pub async fn run_apply(
    scoped: &Arc<ScopedPool>,
    job: &epigraph_jobs::Job,
    batch: i64,
) -> Result<JobResult, JobError> {
    PrivatizationApplyHandler::new(Arc::clone(scoped))
        .with_batch_size(batch)
        .handle(job)
        .await
}

/// Run the revert handler once, at the given batch size.
pub async fn run_revert(
    scoped: &Arc<ScopedPool>,
    job: &epigraph_jobs::Job,
    batch: i64,
) -> Result<JobResult, JobError> {
    PrivatizationRevertHandler::new(Arc::clone(scoped))
        .with_batch_size(batch)
        .handle(job)
        .await
}

/// An `AuthContext` carrying `instance:admin` for `agent`.
pub fn auth_for(agent: Uuid) -> epigraph_auth::AuthContext {
    epigraph_auth::AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: None,
        client_type: epigraph_auth::ClientType::Agent,
        scopes: vec!["instance:admin".to_string(), "claims:read".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

/// A plan's `state`.
pub async fn plan_state(pool: &PgPool, plan_id: Uuid) -> String {
    sqlx::query_scalar("SELECT state FROM privatization_plans WHERE id = $1")
        .bind(plan_id)
        .fetch_one(pool)
        .await
        .expect("read the plan state")
}

/// A claim's `(visibility, owner_group_id)`.
pub async fn tenancy(pool: &PgPool, claim: Uuid) -> (String, Uuid) {
    sqlx::query_as("SELECT visibility::text, owner_group_id FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read the claim tenancy")
}

/// A plan's items as `(entity_id, depth, state)`, in the apply order.
pub async fn items(pool: &PgPool, plan_id: Uuid) -> Vec<(Uuid, i32, String)> {
    sqlx::query_as(
        "SELECT entity_id, depth, state FROM privatization_plan_items \
          WHERE plan_id = $1 ORDER BY depth DESC, kind, entity_id",
    )
    .bind(plan_id)
    .fetch_all(pool)
    .await
    .expect("read the plan items")
}

/// Every `privatization_audit` action recorded for a plan.
pub async fn audit_actions(pool: &PgPool, plan_id: Uuid) -> Vec<String> {
    sqlx::query_scalar("SELECT action FROM privatization_audit WHERE plan_id = $1 ORDER BY id")
        .bind(plan_id)
        .fetch_all(pool)
        .await
        .expect("read the audit trail")
}

/// The `(before_visibility, after_visibility)` pairs recorded for one entity
/// under one action.
///
/// The columns `GET /admin/privatization/audit` serves verbatim. Asserting the
/// ACTION alone would pass over a row that recorded no transition at all.
pub async fn audit_pairs(
    pool: &PgPool,
    plan_id: Uuid,
    entity_id: Uuid,
    action: &str,
) -> Vec<(Option<String>, Option<String>)> {
    sqlx::query_as(
        "SELECT before_visibility, after_visibility FROM privatization_audit \
          WHERE plan_id = $1 AND entity_id = $2 AND action = $3 ORDER BY id",
    )
    .bind(plan_id)
    .bind(entity_id)
    .bind(action)
    .fetch_all(pool)
    .await
    .expect("read the audit before/after pair")
}

/// Write a `claim_encryption` row against a claim, as migration 060's
/// encrypted-subgraph feature does.
///
/// Migration 081's `claim_encryption_no_public_sealed` refuses the row while the
/// claim is `public`, so every caller seeds it AFTER the apply.
pub async fn encrypt_claim(pool: &PgPool, claim: Uuid, group: Uuid) {
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT DO NOTHING",
    )
    .bind(group)
    .execute(pool)
    .await
    .expect("seed the group key epoch the FK requires");
    sqlx::query(
        "INSERT INTO claim_encryption (claim_id, group_id, epoch, privacy_tier, \
                                       encrypted_content) \
         VALUES ($1, $2, 0, 'fully_private', decode('0badc0de', 'hex'))",
    )
    .bind(claim)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed a claim_encryption row");
}

/// A plan's `(state, mode, authors_losing_count, item_count)`.
pub async fn plan_shape(pool: &PgPool, plan_id: Uuid) -> (String, String, i32, i32) {
    sqlx::query_as(
        "SELECT state, mode, authors_losing_count, item_count \
           FROM privatization_plans WHERE id = $1",
    )
    .bind(plan_id)
    .fetch_one(pool)
    .await
    .expect("read the plan shape")
}

/// Run one of migration 206's visibility acts as the actor, on a session
/// stamped as the route stamps it, and return its outcome for `claim`.
///
/// `statement` takes the claim array as `$1` and returns the outcome.
pub async fn visibility_act(pool: &PgPool, world: &World, statement: &str, claim: Uuid) -> String {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query(
        "SELECT set_config('epigraph.principal_id', $1, true), \
                set_config('epigraph.group_ids', $2, true), \
                set_config('epigraph.writable_group_ids', $2, true)",
    )
    .bind(world.actor.to_string())
    .bind(world.target_group.to_string())
    .execute(&mut *tx)
    .await
    .expect("stamp the session");
    let outcome: String = sqlx::query_scalar(statement)
        .bind(vec![claim])
        .fetch_one(&mut *tx)
        .await
        .expect("the visibility act");
    tx.commit().await.expect("commit");
    outcome
}

/// Publish `claim` with the shipped `epigraph_publicize_claims`.
pub async fn publicize(pool: &PgPool, world: &World, claim: Uuid) {
    let outcome = visibility_act(
        pool,
        world,
        "SELECT outcome FROM public.epigraph_publicize_claims($1::uuid[], 'test')",
        claim,
    )
    .await;
    assert_eq!(outcome, "publicized", "CALIBRATION");
    assert_eq!(tenancy(pool, claim).await.0, "public", "CALIBRATION");
}

/// Dispatch and run `plan` in `to_state`'s direction; the job's output.
pub async fn run_plan(
    pool: &PgPool,
    world: &World,
    scoped: &Arc<ScopedPool>,
    plan: Uuid,
    to_state: &str,
) -> serde_json::Value {
    let correlation = dispatch(pool, world, plan, to_state).await;
    let result = if to_state == "applying" {
        run_apply(scoped, &apply_job(plan, world.actor, &correlation), 50).await
    } else {
        run_revert(scoped, &revert_job(plan, world.actor, &correlation), 50).await
    };
    result.expect("the job must run to its end").output
}
