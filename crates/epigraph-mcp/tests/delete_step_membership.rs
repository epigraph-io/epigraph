//! `delete_step` retires the head workflow's step MEMBERSHIP (its `executes`
//! edge), not the step claim's belief (backlog 99f6dd92).
//!
//! # The defect this pins
//!
//! `delete_step` used to "soft-delete" a step by writing `truth_value = 0.05`
//! on the step claim and nothing else. The claim kept its `executes` edge, so
//! every plan-order reader (`ordered_steps`, which `add_step` places by;
//! `step_texts_for_hierarchical` and `resolve_steps_to_heads`, which
//! `find_workflow` and `find_workflow_hierarchical` return; the outcome
//! reports' `step_index` mapping) still listed the deleted step at its slot,
//! and an `add_step(position = i)` landed one slot early. The belief write also
//! reached every generation sharing the claim.
//!
//! Now the head workflow's `executes` edge into the lineage is retired
//! (`valid_to`), the readers drop it, and the claim's truth is untouched.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_ingest::common::schema::ThesisDerivation;
use epigraph_ingest::workflow::schema::{Phase, Step, WorkflowSource};
use epigraph_ingest::workflow::WorkflowExtraction;
use epigraph_ingest_executor::workflow_steps::{add_step, delete_step, ordered_steps};
use epigraph_ingest_executor::StepOpError;
use sqlx::PgPool;
use uuid::Uuid;

const A: &str = "alpha: gather the inputs";
const B: &str = "bravo: run the transform";
const C: &str = "charlie: publish the output";
const X: &str = "xray: validate the inputs";

fn extraction(canonical: &str, steps: &[&str]) -> WorkflowExtraction {
    WorkflowExtraction {
        source: WorkflowSource {
            canonical_name: canonical.to_string(),
            goal: format!("{canonical} goal"),
            generation: 0,
            parent_canonical_name: None,
            authors: vec![],
            expected_outcome: None,
            tags: vec![],
            metadata: serde_json::json!({}),
        },
        thesis: Some(format!("{canonical} thesis")),
        thesis_derivation: ThesisDerivation::TopDown,
        phases: vec![Phase {
            title: "Body".to_string(),
            summary: "Body".to_string(),
            steps: steps
                .iter()
                .map(|s| Step {
                    compound: (*s).to_string(),
                    rationale: String::new(),
                    operations: vec![],
                    generality: vec![],
                    confidence: 0.9,
                    evidence_type: None,
                })
                .collect(),
        }],
        relationships: vec![],
    }
}

/// Ingest generation 0 of `canonical` with `steps`; its `workflows` id.
async fn ingest(
    pool: &PgPool,
    viewer: &epigraph_db::Viewer,
    canonical: &str,
    steps: &[&str],
) -> Uuid {
    let r = epigraph_mcp::tools::workflow_ingest::do_ingest_workflow_via_pool(
        pool,
        viewer,
        &extraction(canonical, steps),
    )
    .await
    .expect("ingest");
    Uuid::parse_str(&r.workflow_id).expect("workflow id")
}

/// The step claim of `text` under `canonical` (any generation: ids are
/// scoped to the name), with its `(step_lineage_id, truth_value, is_current)`.
async fn step(pool: &PgPool, workflow_id: Uuid, text: &str) -> (Uuid, Uuid, f64, bool) {
    sqlx::query_as(
        "SELECT c.id, c.step_lineage_id, c.truth_value, c.is_current \
           FROM edges e JOIN claims c ON c.id = e.target_id \
          WHERE e.source_id = $1 AND e.relationship = 'executes' AND c.content = $2 \
          ORDER BY e.created_at LIMIT 1",
    )
    .bind(workflow_id)
    .bind(text)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("step {text:?} under {workflow_id}: {e}"))
}

/// The step texts of `id` as `find_workflow` returns them, checked against
/// the step-head resolution `find_workflow_hierarchical` returns.
async fn read_order(pool: &PgPool, viewer: &epigraph_db::Viewer, id: Uuid) -> Vec<String> {
    let texts: Vec<String> = epigraph_db::WorkflowRepository::step_texts_for_hierarchical(
        &mut pool.acquire().await.expect("acquire"),
        viewer,
        &[id],
    )
    .await
    .expect("step texts")
    .remove(&id)
    .unwrap_or_default();
    let resolved: Vec<Uuid> =
        epigraph_db::WorkflowRepository::resolve_steps_to_heads(pool, viewer, id)
            .await
            .expect("resolve")
            .iter()
            .map(|s| s.frozen_claim_id)
            .collect();
    let mut want = Vec::new();
    for t in &texts {
        want.push(step(pool, id, t).await.0);
    }
    assert_eq!(
        resolved, want,
        "resolve_steps_to_heads agrees with step_texts_for_hierarchical for {id}"
    );
    texts
}

async fn delete(pool: &PgPool, canonical: &str, lineage: Uuid) -> Result<Vec<Uuid>, StepOpError> {
    let mut tx = pool.begin().await.expect("begin");
    let r = delete_step(&mut tx, None, canonical, lineage).await?;
    tx.commit().await.expect("commit");
    Ok(r.retired_edge_ids)
}

async fn add(pool: &PgPool, caller: Uuid, canonical: &str, text: &str, at: Option<u32>) -> bool {
    let mut tx = pool.begin().await.expect("begin");
    let r = add_step(&mut tx, None, caller, canonical, text, at)
        .await
        .unwrap_or_else(|e| panic!("add_step {text:?} at {at:?}: {e}"));
    tx.commit().await.expect("commit");
    r.already_present
}

/// The deleted step leaves every plan-order reader, its membership edge is
/// retired, the claim's truth and currency are untouched, and an
/// `add_step(position = 1)` lands at slot 1 of the plan that remains.
#[sqlx::test(migrations = "../../migrations")]
async fn a_deleted_step_leaves_every_plan_reader_and_its_claim_alone(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let (caller, _group) = fixture::seed_agent_with_group(&pool, "delete-step-caller").await;
    let canonical = format!("delete-step-membership-{}", Uuid::new_v4());
    let wf = ingest(&pool, &viewer, &canonical, &[A, B, C]).await;
    assert_eq!(read_order(&pool, &viewer, wf).await, [A, B, C]);

    let (a, _, _, _) = step(&pool, wf, A).await;
    let (b, b_lineage, b_truth, _) = step(&pool, wf, B).await;
    let (c, _, _, _) = step(&pool, wf, C).await;

    let retired = delete(&pool, &canonical, b_lineage)
        .await
        .expect("delete_step");
    assert_eq!(retired.len(), 1, "one membership edge retired: {retired:?}");

    let (_, _, truth_after, current_after) = step(&pool, wf, B).await;
    assert_eq!(
        truth_after, b_truth,
        "delete_step must not write the step claim's belief"
    );
    assert!(current_after, "the step claim stays current");
    let open: bool = sqlx::query_scalar(
        "SELECT valid_to IS NULL FROM edges \
          WHERE source_id = $1 AND target_id = $2 AND relationship = 'executes'",
    )
    .bind(wf)
    .bind(b)
    .fetch_one(&pool)
    .await
    .expect("membership edge");
    assert!(
        !open,
        "the workflow's executes edge into the step is retired"
    );

    assert_eq!(
        read_order(&pool, &viewer, wf).await,
        [A, C],
        "find_workflow / find_workflow_hierarchical no longer list the deleted step"
    );
    let mut conn = pool.acquire().await.expect("acquire");
    assert_eq!(
        ordered_steps(&mut conn, wf).await.expect("ordered_steps"),
        [a, c],
        "the deleted step holds no slot where add_step places"
    );
    assert_eq!(
        epigraph_db::WorkflowRepository::plan_step_claim_ids(&mut conn, &viewer, wf)
            .await
            .expect("plan_step_claim_ids"),
        [Some(a), Some(c)],
        "the outcome reports' step_index mapping agrees with the readers, past the hole"
    );
    let plan = epigraph_ingest_executor::workflow_plan::frozen_plan(&mut conn, &viewer, wf)
        .await
        .expect("frozen plan")
        .expect("the plan exists");
    assert_eq!(plan.chain_order, [a, c], "the frozen plan's chain order");
    assert_eq!(
        plan.retracted_edges, 1,
        "the frozen plan reports the removal"
    );
    assert!(!plan.retired, "the workflow itself is live");
    drop(conn);

    assert!(!add(&pool, caller, &canonical, X, Some(1)).await);
    assert_eq!(
        read_order(&pool, &viewer, wf).await,
        [A, X, C],
        "add_step(position = 1) lands at slot 1 of the remaining plan"
    );
}

/// A deleted step is put back by an `add_step` of the same text (a new
/// membership edge onto the same, content-addressed claim), and a second
/// `delete_step` of a lineage the plan no longer runs is `StepNotFound`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_deleted_step_comes_back_through_add_step(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let (caller, _group) = fixture::seed_agent_with_group(&pool, "delete-step-readd").await;
    let canonical = format!("delete-step-readd-{}", Uuid::new_v4());
    let wf = ingest(&pool, &viewer, &canonical, &[A, B, C]).await;
    let (_, b_lineage, _, _) = step(&pool, wf, B).await;

    delete(&pool, &canonical, b_lineage)
        .await
        .expect("delete_step");
    assert!(
        matches!(
            delete(&pool, &canonical, b_lineage).await,
            Err(StepOpError::StepNotFound { .. })
        ),
        "a lineage the plan no longer runs is not found"
    );

    assert!(
        !add(&pool, caller, &canonical, B, None).await,
        "a deleted step is not 'already present'"
    );
    assert_eq!(read_order(&pool, &viewer, wf).await, [A, C, B]);
}

/// Replacing the LAST step: `delete_step` retires its edge, and an append
/// then takes the same `plan_index` (a retired edge takes no part in where a
/// new item goes). The outcome reports' step mapping must still reach the
/// appended step: the retired edge whose ordinal a live edge now holds is no
/// hole, so it must not read as a repeated ordinal that cuts the plan there.
#[sqlx::test(migrations = "../../migrations")]
async fn replacing_the_last_step_keeps_every_step_attributable(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let (caller, _group) = fixture::seed_agent_with_group(&pool, "delete-step-replace").await;
    let canonical = format!("delete-step-replace-{}", Uuid::new_v4());
    let wf = ingest(&pool, &viewer, &canonical, &[A, B, C]).await;
    let (a, _, _, _) = step(&pool, wf, A).await;
    let (b, _, _, _) = step(&pool, wf, B).await;
    let (c, c_lineage, _, _) = step(&pool, wf, C).await;
    let index_of = |claim: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, Option<String>>(
                "SELECT properties->>'plan_index' FROM edges \
                  WHERE source_id = $1 AND target_id = $2 AND relationship = 'executes' \
                  ORDER BY created_at DESC LIMIT 1",
            )
            .bind(wf)
            .bind(claim)
            .fetch_one(&pool)
            .await
            .expect("plan_index")
        }
    };
    let c_index = index_of(c).await;

    delete(&pool, &canonical, c_lineage)
        .await
        .expect("delete_step");
    assert!(!add(&pool, caller, &canonical, X, None).await);
    let (x, _, _, _) = step(&pool, wf, X).await;
    assert_eq!(
        index_of(x).await,
        c_index,
        "PRECONDITION: the append reuses the retired edge's plan_index"
    );

    assert_eq!(read_order(&pool, &viewer, wf).await, [A, B, X]);
    let mut conn = pool.acquire().await.expect("acquire");
    assert_eq!(
        epigraph_db::WorkflowRepository::plan_step_claim_ids(&mut conn, &viewer, wf)
            .await
            .expect("plan_step_claim_ids"),
        [Some(a), Some(b), Some(x)],
        "the appended step is attributable in the outcome reports"
    );
}

/// The step claim is shared by every generation that keeps its text; deleting
/// it from the head leaves an older generation's plan as it was.
#[sqlx::test(migrations = "../../migrations")]
async fn an_older_generation_sharing_the_step_keeps_it(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let canonical = format!("delete-step-generations-{}", Uuid::new_v4());
    let gen0 = ingest(&pool, &viewer, &canonical, &[A, B, C]).await;
    let improved = epigraph_mcp::tools::workflow_ingest::improve_workflow_hierarchy_via_pool(
        &pool,
        &viewer,
        &canonical,
        extraction(&canonical, &[A, B, C]),
    )
    .await
    .expect("generation 1");
    let gen1 = Uuid::parse_str(&improved.workflow_id).expect("uuid");
    let (b0, b_lineage, _, _) = step(&pool, gen0, B).await;
    assert_eq!(
        step(&pool, gen1, B).await.0,
        b0,
        "PRECONDITION: the generations share the step claim"
    );

    delete(&pool, &canonical, b_lineage)
        .await
        .expect("delete_step");
    assert_eq!(read_order(&pool, &viewer, gen1).await, [A, C], "the head");
    assert_eq!(
        read_order(&pool, &viewer, gen0).await,
        [A, B, C],
        "the older generation still runs the step"
    );
}

const W: &str = "whiskey: warm the cache";

/// `add_step`, answering the `step_index` it reports.
async fn add_index(
    pool: &PgPool,
    caller: Uuid,
    canonical: &str,
    text: &str,
    at: Option<u32>,
) -> u32 {
    let mut tx = pool.begin().await.expect("begin");
    let r = add_step(&mut tx, None, caller, canonical, text, at)
        .await
        .unwrap_or_else(|e| panic!("add_step {text:?} at {at:?}: {e}"));
    tx.commit().await.expect("commit");
    assert!(
        !r.already_present,
        "{text:?} is put into the plan, not 'already present'"
    );
    r.step_index
}

/// The step ids of `wf` as `ordered_steps` (where `add_step` places) and the
/// outcome reports' `step_index` mapping see them.
async fn placed_and_attributed(
    pool: &PgPool,
    viewer: &epigraph_db::Viewer,
    wf: Uuid,
) -> (Vec<Uuid>, Vec<Uuid>) {
    let mut conn = pool.acquire().await.expect("acquire");
    let placed = ordered_steps(&mut conn, wf).await.expect("ordered_steps");
    let attributed = epigraph_db::WorkflowRepository::plan_step_claim_ids(&mut conn, viewer, wf)
        .await
        .expect("plan_step_claim_ids")
        .into_iter()
        .collect::<Option<Vec<Uuid>>>()
        .expect("every slot of a public plan resolves");
    (placed, attributed)
}

/// Deleting a step keeps the chain around it. `X` is inserted at slot 0, so
/// its membership edge carries no `plan_index` and only the `step_follows`
/// chain `X -> A -> B -> C` places it. Deleting `A` must leave `X, B, C`: the
/// step is gone from the plan, not the link between its neighbours. Without
/// one, `X` is an isolated, unindexed step and every reader sorts it last.
#[sqlx::test(migrations = "../../migrations")]
async fn deleting_a_step_keeps_its_neighbours_in_order(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let (caller, _group) = fixture::seed_agent_with_group(&pool, "delete-step-chain").await;
    let canonical = format!("delete-step-chain-{}", Uuid::new_v4());
    let wf = ingest(&pool, &viewer, &canonical, &[A, B, C]).await;
    assert_eq!(add_index(&pool, caller, &canonical, X, Some(0)).await, 0);
    assert_eq!(
        read_order(&pool, &viewer, wf).await,
        [X, A, B, C],
        "PRECONDITION"
    );

    let (_, a_lineage, _, _) = step(&pool, wf, A).await;
    delete(&pool, &canonical, a_lineage)
        .await
        .expect("delete A");
    let (x, _, _, _) = step(&pool, wf, X).await;
    let (b, _, _, _) = step(&pool, wf, B).await;
    let (c, _, _, _) = step(&pool, wf, C).await;

    assert_eq!(
        read_order(&pool, &viewer, wf).await,
        [X, B, C],
        "find_workflow order"
    );
    let (placed, attributed) = placed_and_attributed(&pool, &viewer, wf).await;
    assert_eq!(placed, [x, b, c], "ordered_steps, where add_step places");
    assert_eq!(attributed, [x, b, c], "the outcome reports' step mapping");

    assert_eq!(add_index(&pool, caller, &canonical, W, Some(1)).await, 1);
    assert_eq!(
        read_order(&pool, &viewer, wf).await,
        [X, W, B, C],
        "add_step(position = 1) lands at the slot it reports"
    );
}

/// A deleted step re-added at a position other than the tail lands there. Its
/// old `step_follows` edges (`A -> B`, `B -> C`) must not survive beside the
/// new `B -> A`: together they are a cycle, every reader falls back to
/// `plan_index` order and lists the unindexed `B` last, while `add_step`
/// reports slot 0.
#[sqlx::test(migrations = "../../migrations")]
async fn a_deleted_step_re_added_at_the_head_lands_there(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let (caller, _group) = fixture::seed_agent_with_group(&pool, "delete-step-readd-head").await;
    let canonical = format!("delete-step-readd-head-{}", Uuid::new_v4());
    let wf = ingest(&pool, &viewer, &canonical, &[A, B, C]).await;
    let (_, b_lineage, _, _) = step(&pool, wf, B).await;
    delete(&pool, &canonical, b_lineage)
        .await
        .expect("delete B");
    assert_eq!(read_order(&pool, &viewer, wf).await, [A, C]);

    assert_eq!(add_index(&pool, caller, &canonical, B, Some(0)).await, 0);
    assert_eq!(
        read_order(&pool, &viewer, wf).await,
        [B, A, C],
        "re-added at slot 0"
    );
    let (a, _, _, _) = step(&pool, wf, A).await;
    let (b, _, _, _) = step(&pool, wf, B).await;
    let (c, _, _, _) = step(&pool, wf, C).await;
    let (placed, _) = placed_and_attributed(&pool, &viewer, wf).await;
    assert_eq!(placed, [b, a, c], "ordered_steps agrees");

    // And re-added between two steps: delete it again, put it back at slot 1.
    let (_, b_lineage, _, _) = step(&pool, wf, B).await;
    delete(&pool, &canonical, b_lineage)
        .await
        .expect("delete B again");
    assert_eq!(read_order(&pool, &viewer, wf).await, [A, C]);
    assert_eq!(add_index(&pool, caller, &canonical, B, Some(1)).await, 1);
    assert_eq!(
        read_order(&pool, &viewer, wf).await,
        [A, B, C],
        "re-added at slot 1"
    );
}

/// Two retired edges on one ordinal: `C` is deleted, the appended `X` takes
/// its `plan_index`, and `X` is deleted too. A step then inserted at slot 1
/// (unindexed) must still be attributable in the outcome reports: the two
/// retired edges are ONE hole, not a repeated ordinal that cuts the plan
/// after `A`.
#[sqlx::test(migrations = "../../migrations")]
async fn two_retired_edges_on_one_ordinal_are_one_hole(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let (caller, _group) = fixture::seed_agent_with_group(&pool, "delete-step-ordinal").await;
    let canonical = format!("delete-step-ordinal-{}", Uuid::new_v4());
    let wf = ingest(&pool, &viewer, &canonical, &[A, B, C]).await;
    let (a, _, _, _) = step(&pool, wf, A).await;
    let (b, _, _, _) = step(&pool, wf, B).await;
    let (_, c_lineage, _, _) = step(&pool, wf, C).await;
    delete(&pool, &canonical, c_lineage)
        .await
        .expect("delete C");
    assert_eq!(add_index(&pool, caller, &canonical, X, None).await, 2);
    let (_, x_lineage, _, _) = step(&pool, wf, X).await;
    delete(&pool, &canonical, x_lineage)
        .await
        .expect("delete X");
    assert_eq!(add_index(&pool, caller, &canonical, W, Some(1)).await, 1);
    let (w, _, _, _) = step(&pool, wf, W).await;

    assert_eq!(read_order(&pool, &viewer, wf).await, [A, W, B]);
    let (placed, attributed) = placed_and_attributed(&pool, &viewer, wf).await;
    assert_eq!(placed, [a, w, b], "ordered_steps");
    assert_eq!(attributed, [a, w, b], "the outcome reports' step mapping");
}
