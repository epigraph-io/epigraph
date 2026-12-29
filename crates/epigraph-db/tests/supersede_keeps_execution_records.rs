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
//! `executes` edge): the rule covers EVERY claim, as a stored span
//! edge (`span -generated->` / `-uses_evidence->` any claim)
//! records the version it ran against whether or not that claim is a step.
//!
//! The last tests run the other two replacements, `mark_duplicate`
//! (`repair_marked_duplicate`) and `consolidate`
//! (`migrate_consolidated_edges`), which apply the same rule, each followed by
//! its own replay; and the item's done-condition, one step holding every kind
//! of record while the workflow's plan reports `heads_diverged`.
//!
//! Verified to fail with the `source_type = ANY($11)` / `target_type =
//! ANY($6)` conjuncts removed from `migrate_superseded_edges`.
//! The step, dedup, merge and `heads_diverged` tests fail with their cascade's
//! `step_record_sets` emptied; the dedup and merge tests also fail with the
//! endpoint types unbound; the two ordinary-claim tests fail when every claim
//! is classed as a step.
//!
//! An `experiment` linked to the claim, in either direction, is one of the
//! records only a STEP keeps: every step test fails with
//! `STEP_EXECUTION_RECORD_ENDPOINT_TYPES` emptied, the ordinary-claim tests
//! fail with `experiment` in `EXECUTION_RECORD_ENDPOINT_TYPES` instead, and the
//! merge test fails when the merge applies the type to every source because
//! one of them is a step.
//!
//! The step test reads the retired claim, and on a replay the record the first
//! run kept of it (`record_moved_steps`), never the replacement: the three tests
//! that pair an ordinary retired claim with a replacement some workflow
//! executes fail when `retired_steps` asks the replacement too, and the replay
//! halves of the step tests fail without the record.
//!
//! The last tests are about later versions of a step, whose own row carries no
//! mark. They fail when `retired_steps` reads only the retired claim; the
//! replay one also when it ignores an earlier version's `record_moved_steps`
//! row; the ordinary one when every retired claim with an earlier version is
//! classed as a step; the canonical one when the walk follows every
//! `retired_kind`; the cycle one when the walk uses `UNION ALL`.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_core::{ClaimId, TruthValue};
use epigraph_db::{
    ClaimRepository, ConsolidateMode, SupersedeActor, SupersedeTool, WorkflowRepository,
};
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

/// The execution records only a STEP keeps (those stored as claims, and the
/// links of an experiment), with a control edge that moves.
struct StepRecords {
    /// `actual -supports-> step`, `observation -supports-> step`,
    /// `step -derived_from-> actual`, `deviation -deviates_from-> step`,
    /// `experiment -tests_hypothesis-> step`, `step -informed-> experiment`.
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

async fn seed_step_records(pool: &PgPool, agent: Uuid, group: Uuid, on: Uuid) -> StepRecords {
    let actual = labelled_claim(pool, agent, group, "actual", "ran at 40 C").await;
    let seen = labelled_claim(pool, agent, group, "observation", "the yield was 71%").await;
    let deviation = claim_of(pool, agent, group, "used a smaller flask").await;
    let supporter = claim_of(pool, agent, group, "a supporting claim").await;
    let experiment: Uuid = sqlx::query_scalar(
        "INSERT INTO experiments (hypothesis_id, created_by) VALUES ($1, $2) RETURNING id",
    )
    .bind(on)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("seed experiment");
    let run = (experiment, "experiment");
    let step = (on, "claim");
    StepRecords {
        records: vec![
            edge(pool, (actual, "claim"), step, "supports").await,
            edge(pool, (seen, "claim"), step, "supports").await,
            edge(pool, step, (actual, "claim"), "derived_from").await,
            edge(pool, (deviation, "claim"), step, "deviates_from").await,
            edge(pool, run, step, "tests_hypothesis").await,
            edge(pool, step, run, "informed").await,
        ],
        control: edge(pool, (supporter, "claim"), step, "supports").await,
        supporter,
    }
}

/// Make `step` a step the way the workflow ingest does without a lineage: a
/// workflow `executes` it. Returns the workflow.
async fn executed_by_a_workflow(pool: &PgPool, step: Uuid) -> Uuid {
    let workflow: Uuid = sqlx::query_scalar(
        "INSERT INTO workflows (id, canonical_name, generation, goal) \
         VALUES (gen_random_uuid(), $1, 0, 'measure the yield') RETURNING id",
    )
    .bind(format!("exec-records-{step}"))
    .fetch_one(pool)
    .await
    .expect("seed workflow");
    edge(pool, (workflow, "workflow"), (step, "claim"), "executes").await;
    workflow
}

/// A plain supersede moves the `executes` edge that marks this step, so the
/// second cascade (a replay) must still classify the pair as a step's.
#[sqlx::test(migrations = "../../migrations")]
async fn plain_supersede_of_a_step_leaves_its_claim_records(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "claim-rec-plain").await;
    let step = claim_of(&pool, author, group, "S1: measure the yield").await;
    executed_by_a_workflow(&pool, step).await;
    let s = seed_step_records(&pool, author, group, step).await;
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
    let s = seed_step_records(&pool, author, group, step).await;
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
    let s = seed_step_records(&pool, author, group, step).await;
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
    let s = seed_step_records(&pool, author, group, hypothesis).await;

    let head = supersede_act(&pool, author, group, hypothesis).await;
    cascade(&pool, hypothesis, head).await;

    for (source, target) in ends(&pool, &s.records).await {
        assert!(
            source == head || target == head,
            "({source}, {target}) names the restated claim {head}"
        );
    }
}

/// How many of `ids` are still in force.
async fn live(pool: &PgPool, ids: &[Uuid]) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM edges WHERE id = ANY($1) AND valid_to IS NULL")
        .bind(ids)
        .fetch_one(pool)
        .await
        .expect("count live edges")
}

/// The dedup's repair again, as the replay of a deferred cascade runs it.
async fn replay_dedup(pool: &PgPool, dup: Uuid, canonical: Uuid) {
    fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        ClaimRepository::repair_marked_duplicate_conn(
            &mut conn,
            ClaimId::from_uuid(dup),
            ClaimId::from_uuid(canonical),
        )
        .await
        .expect("the dedup replay");
        (conn, ())
    })
    .await;
}

/// The merge's edge migration again, as the replay of a deferred cascade runs
/// it.
async fn replay_merge(pool: &PgPool, merged: Uuid, sources: &[Uuid]) {
    fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        ClaimRepository::migrate_consolidated_edges_conn(&mut conn, merged, sources)
            .await
            .expect("the merge replay");
        (conn, ())
    })
    .await;
}

async fn merge(pool: &PgPool, sources: &[Uuid], actor: Uuid) -> Uuid {
    ClaimRepository::consolidate(
        pool,
        sources,
        "the merged statement",
        0.6,
        ConsolidateMode::Merge,
        "one statement",
        actor,
    )
    .await
    .expect("consolidate")
    .merged_id
}

/// Records of each kind stay on a step marked a duplicate, and stay in force
/// where the canonical already carries the same edge: the collision guards
/// retract a redundant copy, and a record is not one.
#[sqlx::test(migrations = "../../migrations")]
async fn mark_duplicate_leaves_execution_records_on_the_duplicate_step(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "rec-dedup").await;
    let step = claim_of(&pool, author, group, "S1: measure the yield").await;
    let canonical = claim_of(&pool, author, group, "S1: measure the yield (canonical)").await;
    executed_by_a_workflow(&pool, step).await;
    let nodes = seed_execution_records(&pool, author, group, step).await;
    let claims = seed_step_records(&pool, author, group, step).await;
    let mut records = nodes.records.clone();
    records.extend(&claims.records);

    // The same facts already on the canonical, one per collision guard:
    // incoming, outgoing, and the direction-agnostic pair index.
    let [_, (seen, _), (_, actual), (deviation, _), ..] = ends(&pool, &claims.records).await[..]
    else {
        panic!("fixture: the claim records come first");
    };
    let to = (canonical, "claim");
    edge(&pool, (seen, "claim"), to, "supports").await;
    edge(&pool, (deviation, "claim"), to, "deviates_from").await;
    edge(&pool, to, (actual, "claim"), "derived_from").await;
    let from_step = (step, "claim");
    records.push(edge(&pool, from_step, (seen, "claim"), "alternative_of").await);
    edge(&pool, (seen, "claim"), to, "alternative_of").await;
    let norm = claim_of(&pool, author, group, "the standard procedure").await;
    records.push(edge(&pool, from_step, (norm, "claim"), "deviates_from").await);
    edge(&pool, to, (norm, "claim"), "deviates_from").await;
    let before = ends(&pool, &records).await;

    ClaimRepository::mark_duplicate_with_repair(
        &pool,
        ClaimId::from_uuid(step),
        ClaimId::from_uuid(canonical),
    )
    .await
    .expect("mark_duplicate");
    for run in ["the mark", "its replay"] {
        assert_eq!(
            ends(&pool, &[nodes.control, claims.control]).await,
            vec![(nodes.supporter, canonical), (claims.supporter, canonical)],
            "{run}: the control supports moved, so the cascade ran"
        );
        assert_records_stay(&before, &ends(&pool, &records).await, step);
        assert_eq!(
            live(&pool, &records).await,
            records.len() as i64,
            "{run}: every record is still in force"
        );
        replay_dedup(&pool, step, canonical).await;
    }
}

/// The endpoint rule covers every claim, the label rule steps only: an
/// ordinary duplicate keeps its runs and hands its observations on.
#[sqlx::test(migrations = "../../migrations")]
async fn mark_duplicate_of_an_ordinary_claim_moves_its_observations(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "rec-dedup-plain").await;
    let dup = claim_of(&pool, author, group, "the yield rises with heat").await;
    let canonical = claim_of(&pool, author, group, "yield rises with heat").await;
    let nodes = seed_execution_records(&pool, author, group, dup).await;
    let claims = seed_step_records(&pool, author, group, dup).await;
    let before = ends(&pool, &nodes.records).await;

    ClaimRepository::mark_duplicate_with_repair(
        &pool,
        ClaimId::from_uuid(dup),
        ClaimId::from_uuid(canonical),
    )
    .await
    .expect("mark_duplicate");

    assert_records_stay(&before, &ends(&pool, &nodes.records).await, dup);
    for (source, target) in ends(&pool, &claims.records).await {
        assert!(
            source == canonical || target == canonical,
            "({source}, {target}) names the canonical {canonical}"
        );
    }
}

/// A merge of a step with its own observation and an ordinary claim. The
/// step's records stay on it, the one interior to the merge included; the
/// ordinary source's observations and the observation's edge to ANOTHER step
/// move onto the merged claim, because neither of those retired claims ran.
#[sqlx::test(migrations = "../../migrations")]
async fn consolidate_leaves_execution_records_on_the_retired_step(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "rec-merge").await;
    let step = claim_of(&pool, author, group, "S1: measure the yield").await;
    let ordinary = claim_of(&pool, author, group, "the yield rises with heat").await;
    let seen = labelled_claim(&pool, author, group, "observation", "the yield was 70%").await;
    let other_step = claim_of(&pool, author, group, "S2: weigh the product").await;
    executed_by_a_workflow(&pool, step).await;
    executed_by_a_workflow(&pool, other_step).await;
    let nodes = seed_execution_records(&pool, author, group, step).await;
    let claims = seed_step_records(&pool, author, group, step).await;
    let moving = seed_step_records(&pool, author, group, ordinary).await;
    let mut records = nodes.records.clone();
    records.extend(&claims.records);
    records.push(edge(&pool, (seen, "claim"), (step, "claim"), "supports").await);
    let onward = edge(&pool, (seen, "claim"), (other_step, "claim"), "supports").await;
    let before = ends(&pool, &records).await;

    let sources = [step, ordinary, seen];
    let merged = merge(&pool, &sources, author).await;
    for run in ["the merge", "its replay"] {
        assert_eq!(
            ends(&pool, &[nodes.control, claims.control, onward]).await,
            vec![
                (nodes.supporter, merged),
                (claims.supporter, merged),
                (merged, other_step)
            ],
            "{run}: the control edges moved, so the cascade ran"
        );
        for (source, target) in ends(&pool, &moving.records).await {
            assert!(
                source == merged || target == merged,
                "{run}: ({source}, {target}) of the ordinary source names {merged}"
            );
        }
        assert_records_stay(&before, &ends(&pool, &records).await, step);
        assert_eq!(
            live(&pool, &records).await,
            records.len() as i64,
            "{run}: every record is still in force"
        );
        replay_merge(&pool, merged, &sources).await;
    }
}

/// Every record of `s` names `replacement`, not `retired`, and is in force.
async fn assert_records_moved(
    pool: &PgPool,
    s: &StepRecords,
    retired: Uuid,
    replacement: Uuid,
    what: &str,
) {
    for (source, target) in ends(pool, &s.records).await {
        assert!(
            source != retired
                && target != retired
                && (source == replacement || target == replacement),
            "{what}: ({source}, {target}) names the replacement {replacement}"
        );
    }
    assert_eq!(
        live(pool, &s.records).await,
        s.records.len() as i64,
        "{what}: every record is in force"
    );
}

/// The step test reads the RETIRED claim: an ordinary duplicate hands its
/// observations, with their edge BBAs, to a canonical that is itself a
/// workflow step. The replay moves an observation the first run did not see.
#[sqlx::test(migrations = "../../migrations")]
async fn an_ordinary_duplicate_of_a_step_moves_its_observations(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "rec-dedup-into-step").await;
    let dup = claim_of(&pool, author, group, "measure the yield").await;
    let canonical = claim_of(&pool, author, group, "S1: measure the yield").await;
    executed_by_a_workflow(&pool, canonical).await;
    let first = seed_step_records(&pool, author, group, dup).await;
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ('rec-into-step', ARRAY['h0','h1']::text[]) \
         RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("seed a frame");
    for slot in [first.records[0], first.records[1], first.control] {
        sqlx::query(
            "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, slot_kind, slot_id, \
                                         masses) \
             VALUES ($1, $2, $3, 'edge', $4, '{\"0\":0.6,\"0,1\":0.4}'::jsonb)",
        )
        .bind(dup)
        .bind(frame)
        .bind(author)
        .bind(slot)
        .execute(&pool)
        .await
        .expect("seed an edge BBA");
    }

    ClaimRepository::mark_duplicate_with_repair(
        &pool,
        ClaimId::from_uuid(dup),
        ClaimId::from_uuid(canonical),
    )
    .await
    .expect("mark_duplicate");
    assert_records_moved(&pool, &first, dup, canonical, "the mark").await;
    let bbas: Vec<Uuid> =
        sqlx::query_scalar("SELECT claim_id FROM mass_functions WHERE frame_id = $1")
            .bind(frame)
            .fetch_all(&pool)
            .await
            .expect("the edge BBAs");
    assert_eq!(
        bbas,
        vec![canonical; 3],
        "each supporting edge's BBA followed its edge"
    );

    let late = seed_step_records(&pool, author, group, dup).await;
    replay_dedup(&pool, dup, canonical).await;
    assert_records_moved(&pool, &late, dup, canonical, "the replay").await;
}

/// A merge of a step and an ordinary claim, replayed: the step's `executes` is
/// on the merged claim by then, and still marks only the step. An observation
/// left on each source moves from the ordinary one and stays on the step.
#[sqlx::test(migrations = "../../migrations")]
async fn a_merge_replay_classes_each_source_as_the_first_run_did(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "rec-merge-replay").await;
    let step = claim_of(&pool, author, group, "S1: measure the yield").await;
    let ordinary = claim_of(&pool, author, group, "the yield rises with heat").await;
    let workflow = executed_by_a_workflow(&pool, step).await;
    let sources = [step, ordinary];
    let merged = merge(&pool, &sources, author).await;
    let executes: Vec<Uuid> = sqlx::query_scalar(
        "SELECT target_id FROM edges WHERE source_id = $1 AND relationship = 'executes'",
    )
    .bind(workflow)
    .fetch_all(&pool)
    .await
    .expect("the executes edge");
    assert_eq!(executes, vec![merged], "fixture: the merge moved it");

    let on_step = seed_step_records(&pool, author, group, step).await;
    let on_ordinary = seed_step_records(&pool, author, group, ordinary).await;
    let before = ends(&pool, &on_step.records).await;
    for run in ["the replay", "a second replay"] {
        replay_merge(&pool, merged, &sources).await;
        assert_records_moved(&pool, &on_ordinary, ordinary, merged, run).await;
        assert_records_stay(&before, &ends(&pool, &on_step.records).await, step);
        assert_eq!(
            ends(&pool, &[on_step.control]).await,
            vec![(on_step.supporter, merged)],
            "{run}: the step's control supports moved, so the replay ran"
        );
    }
}

/// A workflow that executes the RESTATEMENT of an ordinary claim does not make
/// the retired claim a step for a later replay of the supersession.
#[sqlx::test(migrations = "../../migrations")]
async fn a_replay_ignores_a_workflow_that_executes_only_the_replacement(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "rec-later-step").await;
    let old = claim_of(&pool, author, group, "measure the yield").await;
    let head = supersede_act(&pool, author, group, old).await;
    cascade(&pool, old, head).await;
    executed_by_a_workflow(&pool, head).await;

    let late = seed_step_records(&pool, author, group, old).await;
    cascade(&pool, old, head).await;
    assert_records_moved(&pool, &late, old, head, "the replay").await;
}

/// The done-condition of backlog 4cca5b35: a step superseded with an actual, an
/// observation, a deviation and an outcome report attached. Each still names the
/// executed step while the workflow's plan, which still executes that step,
/// reports `heads_diverged`; and again after the deferred replay.
#[sqlx::test(migrations = "../../migrations")]
async fn records_stay_on_the_executed_step_while_the_plan_reports_heads_diverged(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "rec-diverged").await;
    let step = claim_of(&pool, author, group, "S1: measure the yield").await;
    let workflow = executed_by_a_workflow(&pool, step).await;
    let s = seed_step_records(&pool, author, group, step).await;
    let before = ends(&pool, &s.records).await;
    let report: Uuid = sqlx::query_scalar(
        "INSERT INTO workflow_outcome_reports (workflow_id, success, outcome_details, result) \
         VALUES ($1, true, 'ran once', '{}') RETURNING id",
    )
    .bind(workflow)
    .fetch_one(&pool)
    .await
    .expect("seed the outcome report");
    let run: Uuid = sqlx::query_scalar(
        "INSERT INTO behavioral_executions (workflow_id, goal_text, success, step_claim_id) \
         VALUES ($1, 'measure the yield', true, $2) RETURNING id",
    )
    .bind(workflow)
    .bind(step)
    .fetch_one(&pool)
    .await
    .expect("seed the report's per-step row");

    let (_scoped, bv) = fixture::bypass(&pool).await;
    let plan = || async {
        let mut conn = pool.acquire().await.expect("connection");
        let read = WorkflowRepository::frozen_plan(&mut conn, &bv, workflow)
            .await
            .expect("frozen_plan")
            .expect("the workflow has a row");
        read.edges
            .iter()
            .map(|e| (e.target_id, e.retracted, e.heads_diverged))
            .collect::<Vec<_>>()
    };
    assert_eq!(plan().await, vec![(step, false, Some(false))]);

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

    for pass in ["the supersession", "its replay"] {
        assert_eq!(
            ends(&pool, &[s.control]).await,
            vec![(s.supporter, head)],
            "{pass}: the control supports followed the head"
        );
        assert_eq!(
            plan().await,
            vec![(step, false, Some(true))],
            "{pass}: the plan executes the step that ran and reports its newer head"
        );
        assert_records_stay(&before, &ends(&pool, &s.records).await, step);
        let reported: (Uuid, Option<Uuid>) = sqlx::query_as(
            "SELECT r.workflow_id, b.step_claim_id \
               FROM workflow_outcome_reports r, behavioral_executions b \
              WHERE r.id = $1 AND b.id = $2",
        )
        .bind(report)
        .bind(run)
        .fetch_one(&pool)
        .await
        .expect("the outcome report");
        assert_eq!(
            reported,
            (workflow, Some(step)),
            "{pass}: the outcome report still names the step that ran"
        );
        let v = &bv;
        fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
            ClaimRepository::migrate_superseded_edges_to_head_conn(&mut conn, v, step, head)
                .await
                .expect("the replay's edge migration onto the head");
            (conn, ())
        })
        .await;
    }
}

/// Supersede `old` plainly, run the cascade and its replay, and return the new
/// version.
async fn restate(pool: &PgPool, author: Uuid, group: Uuid, old: Uuid) -> Uuid {
    let new = supersede_act(pool, author, group, old).await;
    cascade(pool, old, new).await;
    cascade(pool, old, new).await;
    new
}

/// Whether `claim` says of itself that it is a step.
async fn marked_a_step(pool: &PgPool, claim: Uuid) -> bool {
    sqlx::query_scalar(
        "SELECT step_lineage_id IS NOT NULL \
             OR EXISTS (SELECT 1 FROM edges \
                         WHERE target_id = claims.id AND relationship = 'executes') \
           FROM claims WHERE id = $1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("read the step marks")
}

/// Records attached to `version`, an unmarked later version of a step, stay on
/// it when it is superseded. Returns the next version.
async fn assert_an_unmarked_version_keeps_its_records(
    pool: &PgPool,
    author: Uuid,
    group: Uuid,
    version: Uuid,
) -> Uuid {
    assert!(
        !marked_a_step(pool, version).await,
        "fixture: {version} carries no step mark of its own"
    );
    let s = seed_step_records(pool, author, group, version).await;
    let before = ends(pool, &s.records).await;
    let next = restate(pool, author, group, version).await;
    assert_eq!(
        ends(pool, &[s.control]).await,
        vec![(s.supporter, next)],
        "the control supports followed the replacement: the cascade ran"
    );
    assert_records_stay(&before, &ends(pool, &s.records).await, version);
    next
}

/// `evolve_step(supersedes)`, with its cascade.
async fn evolve(pool: &PgPool, author: Uuid, step: Uuid) -> Uuid {
    let head = ClaimRepository::evolve_step(
        pool,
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
    cascade(pool, step, head).await;
    head
}

#[sqlx::test(migrations = "../../migrations")]
async fn versions_after_an_evolved_public_step_keep_their_records(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "ver-evolved").await;
    let step = claim_of(&pool, author, group, "S1: measure the yield").await;
    executed_by_a_workflow(&pool, step).await;
    let evolved = evolve(&pool, author, step).await;

    let second = restate(&pool, author, group, evolved).await;
    let third = assert_an_unmarked_version_keeps_its_records(&pool, author, group, second).await;
    assert_an_unmarked_version_keeps_its_records(&pool, author, group, third).await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn versions_after_a_step_known_by_its_lineage_keep_their_records(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "ver-lineage").await;
    let step = claim_of(&pool, author, group, "S1: measure the yield").await;
    sqlx::query("UPDATE claims SET step_lineage_id = gen_random_uuid() WHERE id = $1")
        .bind(step)
        .execute(&pool)
        .await
        .expect("give the step a lineage");

    let second = restate(&pool, author, group, step).await;
    assert_an_unmarked_version_keeps_its_records(&pool, author, group, second).await;
}

/// The second supersede of a non-public step, whose `executes` edge stays on
/// the first version.
#[sqlx::test(migrations = "../../migrations")]
async fn the_second_version_of_a_non_public_step_keeps_its_records(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "ver-group-2").await;
    let step = fixture::seed_group_claim(&pool, author, group, "S1: measure the yield").await;
    executed_by_a_workflow(&pool, step).await;

    let second = restate(&pool, author, group, step).await;
    assert_an_unmarked_version_keeps_its_records(&pool, author, group, second).await;
}

/// The third supersede, with no earlier replacement of a version that held
/// records: the walk reaches the first version over two retirements.
#[sqlx::test(migrations = "../../migrations")]
async fn the_third_version_of_a_non_public_step_keeps_its_records(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "ver-group-3").await;
    let step = fixture::seed_group_claim(&pool, author, group, "S1: measure the yield").await;
    executed_by_a_workflow(&pool, step).await;

    let second = supersede_act(&pool, author, group, step).await;
    let third = supersede_act(&pool, author, group, second).await;
    assert_an_unmarked_version_keeps_its_records(&pool, author, group, third).await;
}

/// Two deferred cascades of one public step, replayed oldest first: the first
/// takes the `executes` edge to the head before the second classifies the
/// version between them.
#[sqlx::test(migrations = "../../migrations")]
async fn a_version_replayed_after_the_first_one_keeps_its_records(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "ver-replay").await;
    let step = claim_of(&pool, author, group, "S1: measure the yield").await;
    let workflow = executed_by_a_workflow(&pool, step).await;
    let second = supersede_act(&pool, author, group, step).await;
    let s = seed_step_records(&pool, author, group, second).await;
    let before = ends(&pool, &s.records).await;
    let head = supersede_act(&pool, author, group, second).await;

    let (_scoped, bv) = fixture::bypass(&pool).await;
    let v = &bv;
    for (old, new) in [(step, second), (second, head), (second, head)] {
        fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
            ClaimRepository::migrate_superseded_edges_to_head_conn(&mut conn, v, old, new)
                .await
                .expect("the replay's edge migration onto the head");
            (conn, ())
        })
        .await;
    }
    let executes: Uuid = sqlx::query_scalar("SELECT target_id FROM edges WHERE source_id = $1")
        .bind(workflow)
        .fetch_one(&pool)
        .await
        .expect("the executes edge");
    assert_eq!(executes, head, "fixture: the first replay moved it");
    assert_eq!(
        ends(&pool, &[s.control]).await,
        vec![(s.supporter, head)],
        "the control supports followed the head: the replay ran"
    );
    assert_records_stay(&before, &ends(&pool, &s.records).await, second);
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_ordinary_claim_restated_twice_hands_its_records_on(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "ver-ordinary").await;
    let first = claim_of(&pool, author, group, "the yield rises with heat").await;
    let second = restate(&pool, author, group, first).await;
    let s = seed_step_records(&pool, author, group, second).await;
    let third = restate(&pool, author, group, second).await;
    assert_records_moved(&pool, &s, second, third, "the second restatement").await;
}

/// Only an earlier VERSION makes a claim a step's: a step marked a duplicate of
/// an ordinary claim is another claim, and its canonical stays an ordinary one.
#[sqlx::test(migrations = "../../migrations")]
async fn an_ordinary_canonical_of_a_step_hands_its_records_on(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "ver-canonical").await;
    let step = claim_of(&pool, author, group, "S1: measure the yield").await;
    sqlx::query("UPDATE claims SET step_lineage_id = $1 WHERE id = $1")
        .bind(step)
        .execute(&pool)
        .await
        .expect("mark the step by its lineage");
    let canonical = claim_of(&pool, author, group, "the yield rises with heat").await;
    ClaimRepository::mark_duplicate_with_repair(
        &pool,
        ClaimId::from_uuid(step),
        ClaimId::from_uuid(canonical),
    )
    .await
    .expect("mark_duplicate");
    assert!(
        marked_a_step(&pool, step).await && !marked_a_step(&pool, canonical).await,
        "fixture: the duplicate is a step and its canonical is not"
    );

    let s = seed_step_records(&pool, author, group, canonical).await;
    let next = restate(&pool, author, group, canonical).await;
    assert_records_moved(&pool, &s, canonical, next, "the restatement").await;
}

/// Retirement records that form a cycle end the walk; they do not hang the
/// cascade. No act writes one, so the test does by hand.
#[sqlx::test(migrations = "../../migrations")]
async fn a_cycle_of_retirement_records_ends_the_walk(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "ver-cycle").await;
    let first = claim_of(&pool, author, group, "the yield rises with heat").await;
    let second = restate(&pool, author, group, first).await;
    let s = seed_step_records(&pool, author, group, second).await;
    let third = supersede_act(&pool, author, group, second).await;
    sqlx::query("UPDATE claims SET retired_into = $2 WHERE id = $1")
        .bind(second)
        .bind(first)
        .execute(&pool)
        .await
        .expect("close the cycle first -> second -> first");

    tokio::time::timeout(
        std::time::Duration::from_secs(20),
        cascade(&pool, second, third),
    )
    .await
    .expect("the cascade ends on a cycle");
    assert_records_moved(&pool, &s, second, third, "the cascade").await;
}

/// A private workflow of `group` that `executes` `claim`.
async fn executed_by_a_private_workflow(pool: &PgPool, claim: Uuid, group: Uuid) {
    let workflow: Uuid = sqlx::query_scalar(
        "INSERT INTO workflows (id, canonical_name, generation, goal, visibility, owner_group_id) \
         VALUES (gen_random_uuid(), $1, 0, 'measure the yield', 'group', $2) RETURNING id",
    )
    .bind(format!("private-{group}-{claim}"))
    .bind(group)
    .fetch_one(pool)
    .await
    .expect("seed a private workflow");
    edge(pool, (workflow, "workflow"), (claim, "claim"), "executes").await;
}

/// A workflow the claim's owner cannot read does not make the claim a step: its
/// observations follow the restatement, on the first run and on a replay that
/// finds the link only then.
#[sqlx::test(migrations = "../../migrations")]
async fn a_workflow_the_owner_cannot_read_makes_no_step(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "rec-own").await;
    let (_, other) = fixture::seed_agent_with_group(&pool, "rec-other").await;
    let claim = claim_of(&pool, author, group, "the yield rises with heat").await;
    executed_by_a_private_workflow(&pool, claim, other).await;
    let s = seed_step_records(&pool, author, group, claim).await;

    let head = supersede_act(&pool, author, group, claim).await;
    cascade(&pool, claim, head).await;
    assert_records_moved(&pool, &s, claim, head, "the first run").await;

    let late = seed_step_records(&pool, author, group, claim).await;
    cascade(&pool, claim, head).await;
    assert_records_moved(&pool, &late, claim, head, "the replay").await;
    let marked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events \
          WHERE event_type = 'cascade.moved_step' AND details->>'subject_id' = $1::text",
    )
    .bind(claim)
    .fetch_one(&pool)
    .await
    .expect("read the moved-step rows");
    assert_eq!(marked, 0, "no run recorded the claim as a step");
}

/// An author who reads the workflow's group through a role reads the workflow,
/// so it makes the claim a step as a membership does.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_workflow_read_through_a_role_makes_a_step(pool: PgPool) {
    use sqlx::Executor;
    let (author, group) = fixture::seed_human_operator(&pool, "rec-role").await;
    let (admin, _) = fixture::seed_human_operator(&pool, "rec-role-admin").await;
    let mut conn = pool.acquire().await.expect("acquire");
    conn.execute("SET SESSION AUTHORIZATION epigraph_maintenance")
        .await
        .expect("act as the maintenance role");
    let team: Uuid =
        sqlx::query_scalar("SELECT public.epigraph_create_team_group('rec-role-team', $1, 'test')")
            .bind(admin)
            .fetch_one(&mut *conn)
            .await
            .expect("create the team");
    sqlx::query(
        "SELECT public.epigraph_define_group_role('role:rec-role', 'a reading role', $1, \
                                                  'reader', true, 'test')",
    )
    .bind(team)
    .execute(&mut *conn)
    .await
    .expect("define the role");
    sqlx::query(
        "SELECT public.epigraph_grant_role('role:rec-role', $1, now() - interval '1 minute', \
                                           NULL, NULL, 'test')",
    )
    .bind(author)
    .execute(&mut *conn)
    .await
    .expect("grant the role");
    conn.execute("RESET SESSION AUTHORIZATION")
        .await
        .expect("reset");
    drop(conn);
    let member: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM group_memberships WHERE group_id = $1 AND agent_id = $2)",
    )
    .bind(team)
    .bind(author)
    .fetch_one(&pool)
    .await
    .expect("read the memberships");
    assert!(!member, "PREMISE: the author has the role only");

    let claim = claim_of(&pool, author, group, "S1: measure the yield").await;
    executed_by_a_private_workflow(&pool, claim, team).await;
    let s = seed_step_records(&pool, author, group, claim).await;
    let before = ends(&pool, &s.records).await;
    restate(&pool, author, group, claim).await;
    assert_records_stay(&before, &ends(&pool, &s.records).await, claim);
}

/// A workflow of the claim's own group makes it a step although its author has
/// left that group since.
#[sqlx::test(migrations = "../../migrations")]
async fn a_workflow_of_the_claims_group_makes_a_step_after_its_author_left(pool: PgPool) {
    let (author, _) = fixture::seed_agent_with_group(&pool, "rec-gone").await;
    let (_, team) = fixture::seed_agent_with_group(&pool, "rec-gone-team").await;
    fixture::seed_membership(&pool, author, team, "writer").await;
    let claim = claim_of(&pool, author, team, "S1: measure the yield").await;
    executed_by_a_private_workflow(&pool, claim, team).await;
    let s = seed_step_records(&pool, author, team, claim).await;
    let before = ends(&pool, &s.records).await;
    let head = supersede_act(&pool, author, team, claim).await;
    sqlx::query(
        "UPDATE group_memberships SET revoked_at = now() WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(team)
    .bind(author)
    .execute(&pool)
    .await
    .expect("revoke the membership");
    cascade(&pool, claim, head).await;
    assert_records_stay(&before, &ends(&pool, &s.records).await, claim);
}

/// A private workflow of the claim's own group, and one of another group its
/// author is a member of, do make it a step; a membership that was revoked
/// does not.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_workflow_the_owner_can_read_makes_a_step(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "rec-own-wf").await;
    let (_, shared) = fixture::seed_agent_with_group(&pool, "rec-shared-wf").await;
    let (_, left) = fixture::seed_agent_with_group(&pool, "rec-left-wf").await;
    for (team, revoked) in [(shared, false), (left, true)] {
        fixture::seed_membership(&pool, author, team, "reader").await;
        if revoked {
            sqlx::query(
                "UPDATE group_memberships SET revoked_at = now() \
                  WHERE group_id = $1 AND agent_id = $2",
            )
            .bind(team)
            .bind(author)
            .execute(&pool)
            .await
            .expect("revoke the membership");
        }
    }

    for (workflow_group, is_step, what) in [
        (group, true, "the claim's own group"),
        (shared, true, "a group the author reads"),
        (left, false, "a group the author left"),
    ] {
        let claim = claim_of(&pool, author, group, "S1: measure the yield").await;
        executed_by_a_private_workflow(&pool, claim, workflow_group).await;
        let s = seed_step_records(&pool, author, group, claim).await;
        let before = ends(&pool, &s.records).await;
        let head = restate(&pool, author, group, claim).await;
        if is_step {
            assert_records_stay(&before, &ends(&pool, &s.records).await, claim);
        } else {
            assert_records_moved(&pool, &s, claim, head, what).await;
        }
    }
}
