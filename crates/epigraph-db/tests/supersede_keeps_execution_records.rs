//! Backlog 4cca5b35: superseding a step must never move
//! the records of the executions that used it.
//!
//! An `activity`, a traced `span` or an `experiment_result` linked to a claim
//! records an execution of THAT claim version. The Supersede cascade
//! (`claim.rs::migrate_superseded_edges`) re-pointed every such edge onto the
//! replacement, in either direction, in every supersession kind: a plain
//! `supersede_claim` of a step has no step-lineage exemption at all, and an
//! `evolve_step(supersedes)` kept only the frozen `executes` / chain /
//! `revises` edges. The records then named a step version that never ran.
//!
//! Each test seeds the same set on one step: an execution-record edge of each
//! endpoint type (incoming from an activity, a span and a result, and an
//! outgoing one to an activity), plus a claim's `supports` that must still
//! follow the replacement (it proves the cascade ran). The three tests run the
//! three supersession paths: the plain act with its cascade (run twice, as a
//! replay of an applied cascade would), `evolve_step(supersedes)` with its
//! cascade, and the deferred replay's entry point that follows the
//! replacement's chain to the current head.
//!
//! The plain test's claim carries no step marker (no `step_lineage_id`, no
//! `executes` edge): the rule covers EVERY claim, as a span closed by
//! `PUT /api/v1/spans/:id/close` (`span -generated->` / `-uses_evidence->` any claim)
//! records the version it ran against whether or not that claim is a step.
//!
//! Verified to fail with the `source_type = ANY($11)` / `target_type =
//! ANY($6)` conjuncts removed from `migrate_superseded_edges`.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_core::{ClaimId, TruthValue};
use epigraph_db::{ClaimRepository, SupersedeActor, SupersedeTool};
use sqlx::PgPool;
use uuid::Uuid;

/// A public claim authored by `agent`, owned by `group`.
async fn claim_of(pool: &PgPool, agent: Uuid, group: Uuid, content: &str) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5)",
    )
    .bind(id)
    .bind(format!("{content} {id}"))
    .bind(&hash)
    .bind(agent)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

async fn edge(
    pool: &PgPool,
    (source, source_type): (Uuid, &str),
    (target, target_type): (Uuid, &str),
    relationship: &str,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(source)
    .bind(source_type)
    .bind(target)
    .bind(target_type)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("seed {relationship} edge: {e}"))
}

/// `(source_id, target_id)` of each edge in `ids`, in that order.
async fn ends(pool: &PgPool, ids: &[Uuid]) -> Vec<(Uuid, Uuid)> {
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        out.push(
            sqlx::query_as("SELECT source_id, target_id FROM edges WHERE id = $1")
                .bind(id)
                .fetch_one(pool)
                .await
                .expect("edge"),
        );
    }
    out
}

/// The execution records of one step, and a control edge that moves.
struct Seeded {
    /// `activity -used-> step`, `span -generated-> step`,
    /// `experiment_result -supports-> step`, `step -informed-> activity`.
    records: Vec<Uuid>,
    /// `supporter -supports-> step`.
    control: Uuid,
    supporter: Uuid,
}

async fn seed_execution_records(pool: &PgPool, agent: Uuid, group: Uuid, step: Uuid) -> Seeded {
    let activity: Uuid = sqlx::query_scalar(
        "INSERT INTO activities (activity_type, started_at, agent_id) \
         VALUES ('workflow_run', now(), $1) RETURNING id",
    )
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("seed activity");
    let span: Uuid = sqlx::query_scalar(
        "INSERT INTO agent_spans (trace_id, span_id, span_name, agent_id) \
         VALUES ('0123456789abcdef0123456789abcdef', '0123456789abcdef', 'run step', $1) \
         RETURNING id",
    )
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("seed span");
    let hypothesis = claim_of(pool, agent, group, "a hypothesis the run tested").await;
    let experiment: Uuid = sqlx::query_scalar(
        "INSERT INTO experiments (hypothesis_id, created_by) VALUES ($1, $2) RETURNING id",
    )
    .bind(hypothesis)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("seed experiment");
    let result: Uuid = sqlx::query_scalar(
        "INSERT INTO experiment_results (experiment_id, data_source) \
         VALUES ($1, 'instrument') RETURNING id",
    )
    .bind(experiment)
    .fetch_one(pool)
    .await
    .expect("seed experiment result");

    let records = vec![
        edge(pool, (activity, "activity"), (step, "claim"), "used").await,
        edge(pool, (span, "span"), (step, "claim"), "generated").await,
        edge(
            pool,
            (result, "experiment_result"),
            (step, "claim"),
            "supports",
        )
        .await,
        edge(pool, (step, "claim"), (activity, "activity"), "informed").await,
    ];
    let supporter = claim_of(pool, agent, group, "a supporting claim").await;
    let control = edge(pool, (supporter, "claim"), (step, "claim"), "supports").await;
    Seeded {
        records,
        control,
        supporter,
    }
}

/// The supersede act on the application role, stamped as `author`, committed.
async fn supersede_act(pool: &PgPool, author: Uuid, group: Uuid, old: Uuid) -> Uuid {
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        sqlx::query(
            "SELECT set_config('epigraph.principal_id', $1, false), \
                    set_config('epigraph.group_ids', $2, false), \
                    set_config('epigraph.writable_group_ids', $2, false)",
        )
        .bind(author.to_string())
        .bind(group.to_string())
        .execute(&mut *conn)
        .await
        .expect("stamp");
        let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
        let (new_id, _) = ClaimRepository::supersede_act_conn(
            &mut tx,
            None,
            ClaimId::from_uuid(old),
            &format!("a restatement of {old}"),
            TruthValue::clamped(0.6),
            "restated",
            SupersedeActor::new(author, SupersedeTool::SupersedeClaim),
        )
        .await
        .expect("the author's supersede act on the application role");
        tx.commit().await.expect("commit");
        sqlx::query(
            "SELECT set_config('epigraph.principal_id', '', false), \
                    set_config('epigraph.group_ids', '', false), \
                    set_config('epigraph.writable_group_ids', '', false)",
        )
        .execute(&mut *conn)
        .await
        .expect("unstamp");
        (conn, new_id)
    })
    .await
}

/// The Supersede cascade's edge half, on the maintenance role.
async fn cascade(pool: &PgPool, old: Uuid, new: Uuid) {
    fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        ClaimRepository::migrate_superseded_edges_conn(&mut conn, old, new)
            .await
            .expect("supersede edge migration on the maintenance role");
        (conn, ())
    })
    .await;
}

fn assert_records_stay(before: &[(Uuid, Uuid)], after: &[(Uuid, Uuid)], step: Uuid) {
    assert_eq!(
        after, before,
        "every execution record (activity, span, experiment_result; incoming and \
         outgoing) stays on the step {step} it executed"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn plain_supersede_leaves_execution_records_on_the_retired_step(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "exec-plain").await;
    let step = claim_of(&pool, author, group, "S1: measure the yield").await;
    let s = seed_execution_records(&pool, author, group, step).await;
    let before = ends(&pool, &s.records).await;

    let head = supersede_act(&pool, author, group, step).await;
    cascade(&pool, step, head).await;
    cascade(&pool, step, head).await;

    assert_eq!(
        ends(&pool, &[s.control]).await,
        vec![(s.supporter, head)],
        "the control supports followed the replacement: the cascade ran"
    );
    assert_records_stay(&before, &ends(&pool, &s.records).await, step);
}

#[sqlx::test(migrations = "../../migrations")]
async fn evolve_step_leaves_execution_records_on_the_frozen_step(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "exec-evolve").await;
    let step = claim_of(&pool, author, group, "S1: measure the yield").await;
    let s = seed_execution_records(&pool, author, group, step).await;
    let before = ends(&pool, &s.records).await;

    let head = ClaimRepository::evolve_step(
        &pool,
        ClaimId::from_uuid(step),
        "S1: measure the yield, in triplicate",
        "supersedes",
        Some("tighter protocol"),
        2,
        author,
    )
    .await
    .expect("evolve_step(supersedes)")
    .new_claim_id;
    cascade(&pool, step, head).await;

    assert_eq!(
        ends(&pool, &[s.control]).await,
        vec![(s.supporter, head)],
        "the control supports followed the head: the cascade ran"
    );
    assert_records_stay(&before, &ends(&pool, &s.records).await, step);
}

/// The deferred replay's entry point re-points onto the CURRENT head of the
/// replacement's chain (here the replacement was itself superseded before the
/// replay ran); the records still stay on the step that ran.
#[sqlx::test(migrations = "../../migrations")]
async fn replay_to_the_head_leaves_execution_records_on_the_retired_step(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "exec-replay").await;
    let step = claim_of(&pool, author, group, "S1: measure the yield").await;
    let s = seed_execution_records(&pool, author, group, step).await;
    let before = ends(&pool, &s.records).await;

    let next = supersede_act(&pool, author, group, step).await;
    let head = supersede_act(&pool, author, group, next).await;
    let (_scoped, bv) = fixture::bypass(&pool).await;
    let v = &bv;
    let chain = fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        let r = ClaimRepository::migrate_superseded_edges_to_head_conn(&mut conn, v, step, next)
            .await
            .expect("the replay's edge migration onto the head");
        (conn, r.1)
    })
    .await;
    assert_eq!(
        chain.last(),
        Some(&head),
        "fixture: the replay reached the head"
    );

    assert_eq!(
        ends(&pool, &[s.control]).await,
        vec![(s.supporter, head)],
        "the control supports followed the head: the replay ran"
    );
    assert_records_stay(&before, &ends(&pool, &s.records).await, step);
}

/// The execution records of one step that are stored as claims, with a control
/// edge that moves.
struct ClaimRecords {
    /// `actual -supports-> step`, `observation -supports-> step`,
    /// `step -derived_from-> actual`, `deviation -deviates_from-> step`.
    records: Vec<Uuid>,
    /// `supporter -supports-> step`.
    control: Uuid,
    supporter: Uuid,
}

async fn labelled_claim(
    pool: &PgPool,
    agent: Uuid,
    group: Uuid,
    label: &str,
    content: &str,
) -> Uuid {
    let id = claim_of(pool, agent, group, content).await;
    sqlx::query("UPDATE claims SET labels = ARRAY[$2]::text[] WHERE id = $1")
        .bind(id)
        .bind(label)
        .execute(pool)
        .await
        .expect("label");
    id
}

async fn seed_claim_records(pool: &PgPool, agent: Uuid, group: Uuid, on: Uuid) -> ClaimRecords {
    let actual = labelled_claim(pool, agent, group, "actual", "ran at 40 C").await;
    let seen = labelled_claim(pool, agent, group, "observation", "the yield was 71%").await;
    let deviation = claim_of(pool, agent, group, "used a smaller flask").await;
    let supporter = claim_of(pool, agent, group, "a supporting claim").await;
    let step = (on, "claim");
    ClaimRecords {
        records: vec![
            edge(pool, (actual, "claim"), step, "supports").await,
            edge(pool, (seen, "claim"), step, "supports").await,
            edge(pool, step, (actual, "claim"), "derived_from").await,
            edge(pool, (deviation, "claim"), step, "deviates_from").await,
        ],
        control: edge(pool, (supporter, "claim"), step, "supports").await,
        supporter,
    }
}

/// Make `step` a step the way the workflow ingest does without a lineage: a
/// workflow `executes` it.
async fn executed_by_a_workflow(pool: &PgPool, step: Uuid) {
    let workflow: Uuid = sqlx::query_scalar(
        "INSERT INTO workflows (id, canonical_name, generation, goal) \
         VALUES (gen_random_uuid(), $1, 0, 'measure the yield') RETURNING id",
    )
    .bind(format!("exec-records-{step}"))
    .fetch_one(pool)
    .await
    .expect("seed workflow");
    edge(pool, (workflow, "workflow"), (step, "claim"), "executes").await;
}

/// A plain supersede moves the `executes` edge that marks this step, so the
/// second cascade (a replay) must still classify the pair as a step's.
#[sqlx::test(migrations = "../../migrations")]
async fn plain_supersede_of_a_step_leaves_its_claim_records(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "claim-rec-plain").await;
    let step = claim_of(&pool, author, group, "S1: measure the yield").await;
    executed_by_a_workflow(&pool, step).await;
    let s = seed_claim_records(&pool, author, group, step).await;
    let before = ends(&pool, &s.records).await;

    let head = supersede_act(&pool, author, group, step).await;
    cascade(&pool, step, head).await;
    cascade(&pool, step, head).await;

    assert_eq!(
        ends(&pool, &[s.control]).await,
        vec![(s.supporter, head)],
        "the control supports followed the replacement: the cascade ran"
    );
    assert_records_stay(&before, &ends(&pool, &s.records).await, step);
}

#[sqlx::test(migrations = "../../migrations")]
async fn evolve_step_leaves_its_claim_records(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "claim-rec-evolve").await;
    let step = claim_of(&pool, author, group, "S1: measure the yield").await;
    let s = seed_claim_records(&pool, author, group, step).await;
    let before = ends(&pool, &s.records).await;

    let head = ClaimRepository::evolve_step(
        &pool,
        ClaimId::from_uuid(step),
        "S1: measure the yield, in triplicate",
        "supersedes",
        Some("tighter protocol"),
        2,
        author,
    )
    .await
    .expect("evolve_step(supersedes)")
    .new_claim_id;
    cascade(&pool, step, head).await;

    assert_eq!(
        ends(&pool, &[s.control]).await,
        vec![(s.supporter, head)],
        "the control supports followed the head: the cascade ran"
    );
    assert_records_stay(&before, &ends(&pool, &s.records).await, step);
}

#[sqlx::test(migrations = "../../migrations")]
async fn replay_to_the_head_leaves_a_steps_claim_records(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "claim-rec-replay").await;
    let step = claim_of(&pool, author, group, "S1: measure the yield").await;
    executed_by_a_workflow(&pool, step).await;
    let s = seed_claim_records(&pool, author, group, step).await;
    let before = ends(&pool, &s.records).await;

    let next = supersede_act(&pool, author, group, step).await;
    let head = supersede_act(&pool, author, group, next).await;
    let (_scoped, bv) = fixture::bypass(&pool).await;
    let v = &bv;
    fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        ClaimRepository::migrate_superseded_edges_to_head_conn(&mut conn, v, step, next)
            .await
            .expect("the replay's edge migration onto the head");
        (conn, ())
    })
    .await;

    assert_eq!(
        ends(&pool, &[s.control]).await,
        vec![(s.supporter, head)],
        "the control supports followed the head: the replay ran"
    );
    assert_records_stay(&before, &ends(&pool, &s.records).await, step);
}

/// The label rule is a STEP rule: what an observation says of an ordinary
/// claim follows that claim's restatement.
#[sqlx::test(migrations = "../../migrations")]
async fn an_ordinary_claims_observations_follow_its_restatement(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "claim-rec-plain-claim").await;
    let hypothesis = claim_of(&pool, author, group, "the yield rises with heat").await;
    let s = seed_claim_records(&pool, author, group, hypothesis).await;

    let head = supersede_act(&pool, author, group, hypothesis).await;
    cascade(&pool, hypothesis, head).await;

    for (source, target) in ends(&pool, &s.records).await {
        assert!(
            source == head || target == head,
            "({source}, {target}) names the restated claim {head}"
        );
    }
}
