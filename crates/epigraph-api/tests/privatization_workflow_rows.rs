//! Ruling R-98 Q8(a), backlog 630af617 (4), as the review addendum scopes it:
//! a privatization moves a `workflows` row with its plan only when the plan is
//! privatized AS A UNIT, records the row's pre-image in the plan's audit trail,
//! and a revert puts the row back exactly.
//!
//! The rule, decided in the apply batch's own transaction (behind the global
//! privatization lock, on the claims' state after the batch's UPDATE):
//!
//! * a PUBLIC row executing, at levels 0..2, a claim the batch moved becomes
//!   `('group', target)` only when EVERY level 0..2 claim it executes is now
//!   `('group', target)`; a row with one still-public structural claim, or one
//!   in another group, stays where it is;
//! * the move writes one `privatization_audit` row (`kind = 'workflow'`,
//!   `item.apply`) carrying the row's before and after tenancy;
//! * the revert, once every claim is back, restores each row this plan moved
//!   (and that still carries the plan's stamp) to that recorded pre-image, and
//!   records `item.revert`.
//!
//! Every test runs the real apply and revert handlers. The fully privatized
//! round trip runs them on a maintenance pool DOWNGRADED to
//! `epigraph_maintenance` (the role the job connection is), so the grants,
//! policies and 183's visibility guard on `workflows` are exercised rather
//! than bypassed by the superuser.

#[allow(dead_code)]
mod common;

#[path = "privatization_fixture.rs"]
mod fx;

use std::sync::Arc;

use fx::viewer_fixture;
use sqlx::PgPool;
use uuid::Uuid;

/// A public level-`level` claim authored by the world's actor.
async fn structural_claim(pool: &PgPool, world: &fx::World, content: &str, level: i32) -> Uuid {
    let id = viewer_fixture::seed_public_claim(pool, world.actor, content).await;
    set_level(pool, id, level).await;
    id
}

async fn set_level(pool: &PgPool, claim: Uuid, level: i32) {
    sqlx::query(
        "UPDATE claims SET properties = COALESCE(properties, '{}'::jsonb) \
                || jsonb_build_object('level', $2::int) WHERE id = $1",
    )
    .bind(claim)
    .bind(level)
    .execute(pool)
    .await
    .expect("set the claim's level");
}

/// A `workflows` row with the given tenancy (harness, superuser).
async fn workflow_row(pool: &PgPool, name: &str, visibility: &str, owner: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, goal, generation, metadata, visibility, \
                                owner_group_id) \
         VALUES ($1, $2, $3, 0, '{}'::jsonb, $4, $5)",
    )
    .bind(id)
    .bind(name)
    .bind(format!("goal of {name}"))
    .bind(visibility)
    .bind(owner)
    .execute(pool)
    .await
    .expect("seed the workflows row");
    id
}

/// An `executes` edge `workflow -> claim` at `level`.
async fn executes(pool: &PgPool, workflow: Uuid, claim: Uuid, level: i32) {
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, $2, 'workflow', $3, 'claim', 'executes', jsonb_build_object('level', $4::int))",
    )
    .bind(Uuid::new_v4())
    .bind(workflow)
    .bind(claim)
    .bind(level)
    .execute(pool)
    .await
    .expect("seed the executes edge");
}

async fn row(pool: &PgPool, workflow: Uuid) -> (String, Uuid) {
    sqlx::query_as("SELECT visibility::text, owner_group_id FROM workflows WHERE id = $1")
        .bind(workflow)
        .fetch_one(pool)
        .await
        .expect("read the workflows row")
}

/// Every `kind = 'workflow'` audit row of `plan` as
/// `(action, entity, before_visibility, before_owner, after_visibility, after_owner)`.
type WorkflowAudit = (
    String,
    Uuid,
    Option<String>,
    Option<Uuid>,
    Option<String>,
    Option<Uuid>,
);

async fn workflow_audit(pool: &PgPool, plan: Uuid) -> Vec<WorkflowAudit> {
    sqlx::query_as(
        "SELECT action, entity_id, before_visibility, before_owner_group_id, \
                after_visibility, after_owner_group_id \
           FROM privatization_audit WHERE plan_id = $1 AND kind = 'workflow' ORDER BY id",
    )
    .bind(plan)
    .fetch_all(pool)
    .await
    .expect("read the workflow audit rows")
}

/// The frozen claim set of `plan`, sorted.
async fn frozen(pool: &PgPool, plan: Uuid) -> Vec<Uuid> {
    let mut ids: Vec<Uuid> = fx::items(pool, plan)
        .await
        .into_iter()
        .map(|i| i.0)
        .collect();
    ids.sort();
    ids
}

fn sorted(mut ids: Vec<Uuid>) -> Vec<Uuid> {
    ids.sort();
    ids
}

/// Create, dispatch and apply a plan seeded on `seeds`, asserting it froze
/// exactly `seeds` (CALIBRATION: the closure and hull add nothing, so the
/// "partial" in a test is the partial it says it is).
async fn apply(
    pool: &PgPool,
    world: &fx::World,
    scoped: &Arc<epigraph_db::ScopedPool>,
    seeds: &[Uuid],
) -> Uuid {
    let (plan, _) = fx::create_plan(pool, world, seeds).await;
    assert_eq!(
        frozen(pool, plan).await,
        sorted(seeds.to_vec()),
        "CALIBRATION: the plan froze exactly its seeds"
    );
    let correlation = fx::dispatch(pool, world, plan, "applying").await;
    fx::run_apply(scoped, &fx::apply_job(plan, world.actor, &correlation), 1)
        .await
        .expect("apply");
    assert_eq!(fx::plan_state(pool, plan).await, "applied");
    plan
}

/// (1) A plan only PART of whose structural claims are privatized keeps its
/// row public: the row executes one restricted level-2 claim and one level-2
/// claim the plan leaves public. Moving it would hide a public plan from every
/// reader outside the target group.
#[sqlx::test(migrations = "../../migrations")]
async fn a_partially_privatized_plan_keeps_its_workflows_row_public(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let (_, owner) = viewer_fixture::seed_agent_with_group(&pool, "wf-row-owner").await;
    let a = structural_claim(&pool, &world, "partial plan step a", 2).await;
    let b = structural_claim(&pool, &world, "partial plan step b", 2).await;
    let wf = workflow_row(&pool, "partial-plan", "public", owner).await;
    executes(&pool, wf, a, 2).await;
    executes(&pool, wf, b, 2).await;

    let plan = apply(&pool, &world, &scoped, &[a]).await;

    assert_eq!(
        fx::tenancy(&pool, a).await,
        ("group".to_string(), world.target_group),
        "CALIBRATION: the plan's claim moved"
    );
    assert_eq!(fx::tenancy(&pool, b).await.0, "public", "CALIBRATION");
    assert_eq!(
        row(&pool, wf).await,
        ("public".to_string(), owner),
        "a row with a still-public structural claim is not privatized as a unit and stays public"
    );
    assert_eq!(
        workflow_audit(&pool, plan).await,
        vec![],
        "no row move recorded"
    );
}

/// (2) A plan ALL of whose structural claims are privatized moves its row into
/// the target group, records the pre-image, and a revert puts it back
/// exactly. A level-3 operation atom the row also executes stays public and
/// does not hold the row back (183's rule: atoms say nothing about the plan).
/// Run on the `epigraph_maintenance` role the job connection is.
#[sqlx::test(migrations = "../../migrations")]
async fn a_fully_privatized_plans_row_moves_and_a_revert_restores_it_exactly(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let maintenance = viewer_fixture::downgraded_pool(&pool, "epigraph_maintenance").await;
    let probe: String = sqlx::query_scalar("SELECT session_user::text")
        .fetch_one(&maintenance)
        .await
        .expect("probe");
    assert_eq!(probe, "epigraph_maintenance", "CALIBRATION: downgraded");
    let scoped = Arc::new(
        viewer_fixture::scoped_pool(&pool)
            .await
            .with_maintenance_pool(maintenance),
    );
    let (_, owner) = viewer_fixture::seed_agent_with_group(&pool, "wf-row-owner").await;
    let thesis = structural_claim(&pool, &world, "full plan thesis", 0).await;
    let a = structural_claim(&pool, &world, "full plan step a", 2).await;
    let b = structural_claim(&pool, &world, "full plan step b", 2).await;
    let atom = structural_claim(&pool, &world, "full plan shared atom", 3).await;
    let wf = workflow_row(&pool, "full-plan", "public", owner).await;
    for (claim, level) in [(thesis, 0), (a, 2), (b, 2), (atom, 3)] {
        executes(&pool, wf, claim, level).await;
    }

    // Batch size 1: the row must move with the LAST structural claim, not
    // with the first.
    let plan = apply(&pool, &world, &scoped, &[thesis, a, b]).await;

    assert_eq!(fx::tenancy(&pool, atom).await.0, "public", "CALIBRATION");
    assert_eq!(
        row(&pool, wf).await,
        ("group".to_string(), world.target_group),
        "a plan privatized as a unit takes its row with it"
    );
    assert_eq!(
        workflow_audit(&pool, plan).await,
        vec![(
            "item.apply".to_string(),
            wf,
            Some("public".to_string()),
            Some(owner),
            Some("group".to_string()),
            Some(world.target_group),
        )],
        "the row's pre-image is in the plan's audit trail"
    );

    let correlation = fx::dispatch(&pool, &world, plan, "reverting").await;
    fx::run_revert(&scoped, &fx::revert_job(plan, world.actor, &correlation), 1)
        .await
        .expect("revert");
    assert_eq!(fx::plan_state(&pool, plan).await, "reverted");
    for claim in [thesis, a, b] {
        assert_eq!(fx::tenancy(&pool, claim).await.0, "public", "CALIBRATION");
    }
    assert_eq!(
        row(&pool, wf).await,
        ("public".to_string(), owner),
        "the revert restores the row's recorded pre-image exactly"
    );
    let audit = workflow_audit(&pool, plan).await;
    assert_eq!(audit.len(), 2, "{audit:?}");
    assert_eq!(
        audit[1],
        (
            "item.revert".to_string(),
            wf,
            Some("group".to_string()),
            Some(world.target_group),
            Some("public".to_string()),
            Some(owner),
        ),
        "the restore is audited"
    );
}

/// (2b) A third group's private links with no declaration, at a row that moves
/// with its plan, keep that group and are asked for the target group too. The
/// revert puts each back exactly, also where a link names two groups of its own.
#[sqlx::test(migrations = "../../migrations")]
async fn a_moved_row_keeps_a_third_groups_undeclared_links(pool: PgPool) {
    type Tuple = (String, Uuid, Option<Uuid>, Option<Uuid>, Option<Uuid>);
    async fn tuples(pool: &PgPool, ids: &[Uuid]) -> Vec<Tuple> {
        sqlx::query_as(
            "SELECT visibility::text, owner_group_id, co_owner_group_id, \
                    declared_owner_group_id, declared_co_owner_group_id \
               FROM edges WHERE id = ANY($1) ORDER BY array_position($1, id)",
        )
        .bind(ids)
        .fetch_all(pool)
        .await
        .expect("read the links")
    }
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let (_, owner) = viewer_fixture::seed_agent_with_group(&pool, "wf-row-owner").await;
    let (_, third) = viewer_fixture::seed_agent_with_group(&pool, "wf-third").await;
    let (_, fourth) = viewer_fixture::seed_agent_with_group(&pool, "wf-fourth").await;
    let step = structural_claim(&pool, &world, "third group's links, step", 2).await;
    let far = structural_claim(&pool, &world, "third group's links, far end", 3).await;
    let wf = workflow_row(&pool, "third-groups-links", "public", owner).await;
    executes(&pool, wf, step, 2).await;
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("triggers off");
    let mut links = Vec::new();
    for co in [None, Some(fourth)] {
        for (s, t) in [
            ((far, "claim"), (wf, "workflow")),
            ((wf, "workflow"), (far, "claim")),
        ] {
            let id: Uuid = sqlx::query_scalar(
                "INSERT INTO edges (source_id, source_type, target_id, target_type, \
                                    relationship, visibility, owner_group_id, co_owner_group_id) \
                 VALUES ($1, $2, $3, $4, 'supports', 'group', $5, $6) RETURNING id",
            )
            .bind(s.0)
            .bind(s.1)
            .bind(t.0)
            .bind(t.1)
            .bind(third)
            .bind(co)
            .fetch_one(&mut *tx)
            .await
            .expect("write the link");
            links.push(id);
        }
    }
    tx.commit().await.expect("commit");
    let before = tuples(&pool, &links).await;

    let plan = apply(&pool, &world, &scoped, &[step]).await;
    assert_eq!(
        row(&pool, wf).await.0,
        "group",
        "CALIBRATION: the row moved"
    );
    let held = tuples(&pool, &links).await;
    for link in &held[..2] {
        let mut groups = vec![Some(link.1), link.2];
        groups.sort();
        let mut want = vec![Some(third), Some(world.target_group)];
        want.sort();
        assert_eq!((groups, link.3), (want, None), "{held:?}");
    }
    let nobody = Uuid::from_u128(0xdead);
    for link in &held[2..] {
        assert_eq!(
            (link.1, link.2, link.3, link.4),
            (third, Some(nobody), Some(third), Some(fourth)),
            "{held:?}"
        );
    }

    let correlation = fx::dispatch(&pool, &world, plan, "reverting").await;
    fx::run_revert(&scoped, &fx::revert_job(plan, world.actor, &correlation), 1)
        .await
        .expect("revert");
    assert_eq!(row(&pool, wf).await, ("public".to_string(), owner));
    assert_eq!(tuples(&pool, &links).await, before);
}

/// (3) A row that executes, besides the plan's claim, a structural claim
/// private to ANOTHER group is not moved into the target group: the plan is
/// not the row's whole body, and moving it would take it away from the other
/// group's members.
#[sqlx::test(migrations = "../../migrations")]
async fn a_workflow_executing_another_groups_claims_is_not_moved(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let (other_agent, other) = viewer_fixture::seed_agent_with_group(&pool, "wf-other").await;
    let (_, owner) = viewer_fixture::seed_agent_with_group(&pool, "wf-row-owner").await;
    let a = structural_claim(&pool, &world, "mixed plan step a", 2).await;
    let theirs =
        viewer_fixture::seed_group_claim(&pool, other_agent, other, "mixed plan their step").await;
    set_level(&pool, theirs, 2).await;
    let wf = workflow_row(&pool, "mixed-plan", "public", owner).await;
    executes(&pool, wf, a, 2).await;
    executes(&pool, wf, theirs, 2).await;

    let plan = apply(&pool, &world, &scoped, &[a]).await;

    assert_eq!(
        fx::tenancy(&pool, a).await,
        ("group".to_string(), world.target_group),
        "CALIBRATION: the plan's claim moved"
    );
    assert_eq!(
        fx::tenancy(&pool, theirs).await,
        ("group".to_string(), other),
        "CALIBRATION: the other group's claim is untouched"
    );
    assert_eq!(
        row(&pool, wf).await,
        ("public".to_string(), owner),
        "a row executing another group's claims is not moved into the target group"
    );
    assert_eq!(workflow_audit(&pool, plan).await, vec![]);
}

/// (4) The decision is made on the state at APPLY, not at plan time. Between
/// the plan and the apply, one row gains a still-public level-2 step and
/// another is re-tenanted into a different group by a maintenance session:
/// neither is moved, and neither move is recorded. CALIBRATION: a third row,
/// unchanged since the plan, moves.
#[sqlx::test(migrations = "../../migrations")]
async fn a_row_that_changed_between_plan_and_apply_is_not_moved(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let (_, owner) = viewer_fixture::seed_agent_with_group(&pool, "wf-row-owner").await;
    let (_, elsewhere) = viewer_fixture::seed_agent_with_group(&pool, "wf-elsewhere").await;
    let a = structural_claim(&pool, &world, "drifting plan step a", 2).await;
    let grown = workflow_row(&pool, "grown-plan", "public", owner).await;
    let moved_away = workflow_row(&pool, "moved-away-plan", "public", owner).await;
    let steady = workflow_row(&pool, "steady-plan", "public", owner).await;
    for wf in [grown, moved_away, steady] {
        executes(&pool, wf, a, 2).await;
    }

    let (plan, _) = fx::create_plan(&pool, &world, &[a]).await;
    assert_eq!(frozen(&pool, plan).await, vec![a], "CALIBRATION");
    let added = structural_claim(&pool, &world, "drifting plan new public step", 2).await;
    executes(&pool, grown, added, 2).await;
    sqlx::query("UPDATE workflows SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(moved_away)
        .bind(elsewhere)
        .execute(&pool)
        .await
        .expect("re-tenant the row between plan and apply");
    let correlation = fx::dispatch(&pool, &world, plan, "applying").await;
    fx::run_apply(&scoped, &fx::apply_job(plan, world.actor, &correlation), 50)
        .await
        .expect("apply");

    assert_eq!(
        row(&pool, grown).await,
        ("public".to_string(), owner),
        "a row that gained a public structural step after the plan stays public"
    );
    assert_eq!(
        row(&pool, moved_away).await,
        ("group".to_string(), elsewhere),
        "a row re-tenanted after the plan is left where it now is"
    );
    assert_eq!(
        row(&pool, steady).await,
        ("group".to_string(), world.target_group),
        "CALIBRATION: the unchanged row moves"
    );
    let audit = workflow_audit(&pool, plan).await;
    assert_eq!(
        audit.iter().map(|r| r.1).collect::<Vec<_>>(),
        vec![steady],
        "only the moved row is recorded: {audit:?}"
    );
}

/// Every edge touching `workflow`, as `(edge, visibility, owner, co-owner)`.
async fn workflow_edges(pool: &PgPool, workflow: Uuid) -> Vec<(Uuid, String, Uuid, Option<Uuid>)> {
    sqlx::query_as(
        "SELECT id, visibility::text, owner_group_id, co_owner_group_id FROM edges \
          WHERE source_id = $1 OR target_id = $1 ORDER BY id",
    )
    .bind(workflow)
    .fetch_all(pool)
    .await
    .expect("read the workflow's edges")
}

/// (5) Backlog 630af617 (3), migration 219: the edges of a plan privatized as a
/// unit follow its row. A workflow endpoint now contributes its row's tenancy
/// to an edge's meet, so once the row is `('group', target)` EVERY edge on it
/// is the target's: the `executes` edges onto its moved claims, the one onto
/// the level-3 atom that stays public, and its `variant_of` link to a public
/// parent generation (before, the last two stayed public and named the now
/// private plan). The revert puts every one of them back on its pre-apply
/// tuple exactly; the row goes back last, so the revert re-meets the row's
/// edges once it is public again (before, the `executes` edges onto the
/// restored claims stayed in the target group, met with the still-private
/// row). Run on the `epigraph_maintenance` role the job connection is.
///
/// Since migration 413 (operator ruling 2026-12-06, option 1: an edge with a
/// workflow end is owned by its SOURCE end's group) the plan's public edges
/// start as `('public', owner)`, not `('public', world)`; that is the
/// pre-apply tuple the revert must restore.
#[sqlx::test(migrations = "../../migrations")]
async fn a_privatized_plans_edges_follow_its_row_and_a_revert_restores_them(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let maintenance = viewer_fixture::downgraded_pool(&pool, "epigraph_maintenance").await;
    let scoped = Arc::new(
        viewer_fixture::scoped_pool(&pool)
            .await
            .with_maintenance_pool(maintenance),
    );
    let (_, owner) = viewer_fixture::seed_agent_with_group(&pool, "wf-edges-owner").await;
    let thesis = structural_claim(&pool, &world, "edges plan thesis", 0).await;
    let a = structural_claim(&pool, &world, "edges plan step a", 2).await;
    let atom = structural_claim(&pool, &world, "edges plan shared atom", 3).await;
    let parent = workflow_row(&pool, "edges-plan", "public", owner).await;
    let wf = workflow_row(&pool, "edges-plan-next", "public", owner).await;
    for (claim, level) in [(thesis, 0), (a, 2), (atom, 3)] {
        executes(&pool, wf, claim, level).await;
    }
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'workflow', $2, 'workflow', 'variant_of')",
    )
    .bind(wf)
    .bind(parent)
    .execute(&pool)
    .await
    .expect("seed the variant_of edge");
    let before = workflow_edges(&pool, wf).await;
    assert_eq!(before.len(), 4, "CALIBRATION: {before:?}");
    assert!(
        before
            .iter()
            .all(|e| (e.1.as_str(), e.2, e.3) == ("public", owner, None)),
        "CALIBRATION: a public plan's edges are its group's, ('public', owner) (migration 413): {before:?}"
    );

    let plan = apply(&pool, &world, &scoped, &[thesis, a]).await;
    assert_eq!(
        row(&pool, wf).await,
        ("group".to_string(), world.target_group),
        "CALIBRATION: the row moved with its plan"
    );
    assert_eq!(fx::tenancy(&pool, atom).await.0, "public", "CALIBRATION");
    let applied = workflow_edges(&pool, wf).await;
    assert!(
        applied
            .iter()
            .all(|e| (e.1.as_str(), e.2, e.3) == ("group", world.target_group, None)),
        "every edge on a privatized plan's row is the target group's, the atom's and the \
         parent link included: {applied:?}"
    );

    let correlation = fx::dispatch(&pool, &world, plan, "reverting").await;
    fx::run_revert(&scoped, &fx::revert_job(plan, world.actor, &correlation), 1)
        .await
        .expect("revert");
    assert_eq!(fx::plan_state(&pool, plan).await, "reverted");
    assert_eq!(
        row(&pool, wf).await,
        ("public".to_string(), owner),
        "CALIBRATION: the row is back"
    );
    assert_eq!(
        workflow_edges(&pool, wf).await,
        before,
        "the revert restores every edge on the row to its pre-apply tuple"
    );
}

/// A `workflows` row does not go back to public over a claim of its plan the
/// revert left private.
///
/// Both claims of the workflow are moved, and the row with them. One claim is
/// then published and moved again by a second plan, so the first plan's revert
/// leaves it. The row stays with it, and the audit trail says it was kept.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_keeps_the_row_of_a_plan_it_could_not_fully_restore(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let kept = structural_claim(&pool, &world, "step decided again", 2).await;
    let freed = structural_claim(&pool, &world, "step put back", 2).await;
    let workflow = workflow_row(&pool, "wf-kept", "public", Uuid::nil()).await;
    executes(&pool, workflow, kept, 2).await;
    executes(&pool, workflow, freed, 2).await;
    let here = ("group".to_string(), world.target_group);

    let first = apply(&pool, &world, &scoped, &[kept, freed]).await;
    assert_eq!(row(&pool, workflow).await, here, "CALIBRATION");
    fx::publicize(&pool, &world, kept).await;
    apply(&pool, &world, &scoped, &[kept]).await;

    fx::run_plan(&pool, &world, &scoped, first, "reverting").await;
    assert_eq!(fx::tenancy(&pool, kept).await, here, "CALIBRATION");
    assert_eq!(fx::tenancy(&pool, freed).await.0, "public", "CALIBRATION");
    assert_eq!(row(&pool, workflow).await, here);
    let actions: Vec<String> = workflow_audit(&pool, first)
        .await
        .into_iter()
        .map(|a| a.0)
        .collect();
    assert_eq!(actions, ["item.apply", "item.skip"]);
}

/// A public row executing two public level-2 claims, all three moved into the
/// target group by one plan. Returns `(row, one, two, plan)`.
async fn moved_as_a_unit(
    pool: &PgPool,
    world: &fx::World,
    scoped: &Arc<epigraph_db::ScopedPool>,
    name: &str,
) -> (Uuid, Uuid, Uuid, Uuid) {
    let one = structural_claim(pool, world, &format!("{name} one"), 2).await;
    let two = structural_claim(pool, world, &format!("{name} two"), 2).await;
    let workflow = workflow_row(pool, name, "public", Uuid::nil()).await;
    executes(pool, workflow, one, 2).await;
    executes(pool, workflow, two, 2).await;
    let plan = apply(pool, world, scoped, &[one, two]).await;
    assert_eq!(
        row(pool, workflow).await,
        ("group".to_string(), world.target_group),
        "CALIBRATION: the row moved with its claims"
    );
    (workflow, one, two, plan)
}

async fn workflow_actions(pool: &PgPool, plan: Uuid) -> Vec<String> {
    workflow_audit(pool, plan)
        .await
        .into_iter()
        .map(|a| a.0)
        .collect()
}

/// A row a revert had to leave goes back when a later revert brings its last
/// private claim back, on the record of the plan that moved it.
///
/// Twice: with the claim held by a second plan that is then reverted, and with
/// the claim published by its owner. Publishing alone does not touch the row;
/// a plan over that claim, applied and reverted, brings it back.
#[sqlx::test(migrations = "../../migrations")]
async fn a_row_left_by_one_revert_returns_with_its_last_claim(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let here = ("group".to_string(), world.target_group);
    let before = ("public".to_string(), Uuid::nil());

    let (workflow, held, _, first) = moved_as_a_unit(&pool, &world, &scoped, "wf-back").await;
    let (other, other_held, _, other_plan) =
        moved_as_a_unit(&pool, &world, &scoped, "wf-published").await;
    fx::publicize(&pool, &world, held).await;
    fx::publicize(&pool, &world, other_held).await;
    let second = apply(&pool, &world, &scoped, &[held]).await;
    let third = apply(&pool, &world, &scoped, &[other_held]).await;
    fx::run_plan(&pool, &world, &scoped, first, "reverting").await;
    fx::run_plan(&pool, &world, &scoped, other_plan, "reverting").await;
    assert_eq!(row(&pool, workflow).await, here, "CALIBRATION");
    assert_eq!(row(&pool, other).await, here, "CALIBRATION");

    fx::run_plan(&pool, &world, &scoped, second, "reverting").await;
    assert_eq!(fx::tenancy(&pool, held).await.0, "public", "CALIBRATION");
    assert_eq!(row(&pool, workflow).await, before);
    assert_eq!(
        workflow_actions(&pool, first).await,
        ["item.apply", "item.skip", "item.revert"]
    );
    assert!(workflow_actions(&pool, second).await.is_empty());
    assert_eq!(
        row(&pool, other).await,
        here,
        "a row whose own claim is still private stays"
    );

    fx::publicize(&pool, &world, other_held).await;
    assert_eq!(row(&pool, other).await, here, "publishing moves no row");
    fx::run_plan(&pool, &world, &scoped, third, "reverting").await;
    assert_eq!(
        row(&pool, other).await,
        here,
        "that revert put no claim of this row back"
    );
    let fourth = apply(&pool, &world, &scoped, &[other_held]).await;
    fx::run_plan(&pool, &world, &scoped, fourth, "reverting").await;
    assert_eq!(row(&pool, other).await, before);
}

/// The links of a row an earlier plan moved come back with it when a later
/// plan's revert restores it, on the earlier plan's record of them.
#[sqlx::test(migrations = "../../migrations")]
async fn a_row_restored_for_an_earlier_plan_gets_its_links_back(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let (_, owner) = viewer_fixture::seed_agent_with_group(&pool, "wf-links-owner").await;
    let one = structural_claim(&pool, &world, "links one", 2).await;
    let two = structural_claim(&pool, &world, "links two", 2).await;
    let atom = structural_claim(&pool, &world, "links atom", 3).await;
    let workflow = workflow_row(&pool, "wf-links", "public", owner).await;
    for (claim, level) in [(one, 2), (two, 2), (atom, 3)] {
        executes(&pool, workflow, claim, level).await;
    }
    let before = workflow_edges(&pool, workflow).await;
    let first = apply(&pool, &world, &scoped, &[one, two]).await;
    fx::publicize(&pool, &world, one).await;
    let second = apply(&pool, &world, &scoped, &[one]).await;
    fx::run_plan(&pool, &world, &scoped, first, "reverting").await;
    assert_eq!(row(&pool, workflow).await.0, "group", "CALIBRATION");
    fx::run_plan(&pool, &world, &scoped, second, "reverting").await;
    assert_eq!(row(&pool, workflow).await, ("public".to_string(), owner));
    assert_eq!(workflow_edges(&pool, workflow).await, before);
}

/// The link from a row one plan moved to a claim another plan moved comes back
/// with the last of the two, in both orders.
#[sqlx::test(migrations = "../../migrations")]
async fn a_moved_rows_link_to_another_plans_claim_comes_back_with_the_last(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    for row_first in [true, false] {
        let world = fx::World::seed(&pool).await;
        let other = fx::World::seed(&pool).await;
        let (_, owner) =
            viewer_fixture::seed_agent_with_group(&pool, &format!("wf-two-{row_first}")).await;
        let step = structural_claim(&pool, &world, "two plans, step", 2).await;
        let atom = structural_claim(&pool, &world, "two plans, atom", 3).await;
        let workflow = workflow_row(&pool, &format!("wf-two-{row_first}"), "public", owner).await;
        executes(&pool, workflow, step, 2).await;
        executes(&pool, workflow, atom, 3).await;
        let before = workflow_edges(&pool, workflow).await;
        let first = apply(&pool, &world, &scoped, &[step]).await;
        assert_eq!(row(&pool, workflow).await.0, "group", "CALIBRATION");
        let second = apply(&pool, &other, &scoped, &[atom]).await;
        let mut plans = [(&world, first), (&other, second)];
        if !row_first {
            plans.reverse();
        }
        for (w, plan) in plans {
            assert_ne!(workflow_edges(&pool, workflow).await, before);
            fx::run_plan(&pool, w, &scoped, plan, "reverting").await;
        }
        assert_eq!(
            workflow_edges(&pool, workflow).await,
            before,
            "row first: {row_first}"
        );
    }
}

/// The row stays while ANY claim that was public before the plan is private at
/// that moment: one its owner took back after an earlier batch restored it, and
/// one that has left the target group for another.
#[sqlx::test(migrations = "../../migrations")]
async fn a_row_stays_while_a_claim_of_its_plan_is_private(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let here = ("group".to_string(), world.target_group);

    // It left the target group.
    let (workflow, gone, back, plan) = moved_as_a_unit(&pool, &world, &scoped, "wf-left").await;
    let (_, elsewhere) = viewer_fixture::seed_agent_with_group(&pool, "wf-elsewhere").await;
    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
        .bind(gone)
        .bind(elsewhere)
        .execute(&pool)
        .await
        .expect("move the claim to another group");
    let output = fx::run_plan(&pool, &world, &scoped, plan, "reverting").await;
    assert_eq!(output["skipped"]["left_target"], 1, "{output}");
    assert_eq!(fx::tenancy(&pool, back).await.0, "public", "CALIBRATION");
    assert_eq!(row(&pool, workflow).await, here);

    // Its owner took it back between its restore and the end of the run. A
    // trigger stands in for the owner, who has no window a test could hit.
    let (workflow, taken, back, plan) = moved_as_a_unit(&pool, &world, &scoped, "wf-taken").await;
    sqlx::raw_sql(&format!(
        "CREATE FUNCTION public.test_narrow() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
           IF NEW.state = 'reverted' AND NEW.entity_id = '{taken}' THEN \
             UPDATE public.claims SET visibility = 'group', owner_group_id = '{}' \
              WHERE id = '{taken}'; \
           END IF; RETURN NULL; END $$; \
         CREATE TRIGGER test_narrow AFTER UPDATE ON public.privatization_plan_items \
           FOR EACH ROW EXECUTE FUNCTION public.test_narrow();",
        world.target_group
    ))
    .execute(&pool)
    .await
    .expect("arm the stand-in");
    fx::run_plan(&pool, &world, &scoped, plan, "reverting").await;
    assert_eq!(fx::tenancy(&pool, taken).await, here, "CALIBRATION");
    assert_eq!(fx::tenancy(&pool, back).await.0, "public", "CALIBRATION");
    assert_eq!(row(&pool, workflow).await, here);
    assert_eq!(
        workflow_actions(&pool, plan).await,
        ["item.apply", "item.skip"]
    );
}

/// Two claims hold the row, and a later revert returns only one of them. The
/// other had been found private by that later plan, so only the plan that moved
/// the row knows it was public before.
#[sqlx::test(migrations = "../../migrations")]
async fn a_row_held_by_two_claims_waits_for_both(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let here = ("group".to_string(), world.target_group);
    let (workflow, moved_twice, covered, first) =
        moved_as_a_unit(&pool, &world, &scoped, "wf-two").await;
    fx::publicize(&pool, &world, moved_twice).await;
    let second = apply(&pool, &world, &scoped, &[moved_twice, covered]).await;

    let output = fx::run_plan(&pool, &world, &scoped, first, "reverting").await;
    assert_eq!(output["skipped"]["decided_later"], 2, "{output}");
    assert_eq!(row(&pool, workflow).await, here, "CALIBRATION");

    fx::run_plan(&pool, &world, &scoped, second, "reverting").await;
    assert_eq!(
        fx::tenancy(&pool, moved_twice).await.0,
        "public",
        "CALIBRATION"
    );
    assert_eq!(fx::tenancy(&pool, covered).await, here, "CALIBRATION");
    assert_eq!(row(&pool, workflow).await, here, "one claim still holds it");

    fx::publicize(&pool, &world, covered).await;
    let third = apply(&pool, &world, &scoped, &[covered]).await;
    fx::run_plan(&pool, &world, &scoped, third, "reverting").await;
    assert_eq!(
        row(&pool, workflow).await,
        ("public".to_string(), Uuid::nil())
    );
}

/// A claim no item of the row's own plan names holds the row too: a step added
/// after the apply, and one an earlier plan had moved. The row returns when the
/// plan over that claim is reverted.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_of_another_plan_holds_the_row(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let here = ("group".to_string(), world.target_group);
    let before = ("public".to_string(), Uuid::nil());

    let (workflow, _, _, first) = moved_as_a_unit(&pool, &world, &scoped, "wf-added").await;
    let added = structural_claim(&pool, &world, "a later step", 2).await;
    executes(&pool, workflow, added, 2).await;
    let second = apply(&pool, &world, &scoped, &[added]).await;
    fx::run_plan(&pool, &world, &scoped, first, "reverting").await;
    assert_eq!(fx::tenancy(&pool, added).await, here, "CALIBRATION");
    assert_eq!(row(&pool, workflow).await, here);
    fx::run_plan(&pool, &world, &scoped, second, "reverting").await;
    assert_eq!(row(&pool, workflow).await, before);

    let early = structural_claim(&pool, &world, "an earlier plan's step", 2).await;
    let late = structural_claim(&pool, &world, "the last public step", 2).await;
    let workflow = workflow_row(&pool, "wf-earlier", "public", Uuid::nil()).await;
    executes(&pool, workflow, early, 2).await;
    executes(&pool, workflow, late, 2).await;
    let earlier = apply(&pool, &world, &scoped, &[early]).await;
    assert_eq!(row(&pool, workflow).await, before, "CALIBRATION");
    let mover = apply(&pool, &world, &scoped, &[late]).await;
    assert_eq!(row(&pool, workflow).await, here, "CALIBRATION");
    fx::run_plan(&pool, &world, &scoped, mover, "reverting").await;
    assert_eq!(fx::tenancy(&pool, late).await.0, "public", "CALIBRATION");
    assert_eq!(row(&pool, workflow).await, here);
    fx::run_plan(&pool, &world, &scoped, earlier, "reverting").await;
    assert_eq!(row(&pool, workflow).await, before);
}

/// A later revert that returns one claim leaves the row while a claim only that
/// later plan names is still private.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_only_the_later_plan_names_holds_the_row(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let here = ("group".to_string(), world.target_group);
    let (workflow, moved_twice, _, first) =
        moved_as_a_unit(&pool, &world, &scoped, "wf-only-later").await;
    fx::publicize(&pool, &world, moved_twice).await;
    let added = structural_claim(&pool, &world, "a later step", 2).await;
    executes(&pool, workflow, added, 2).await;
    let second = apply(&pool, &world, &scoped, &[moved_twice, added]).await;
    fx::run_plan(&pool, &world, &scoped, first, "reverting").await;
    let third = apply(&pool, &world, &scoped, &[added]).await;

    let output = fx::run_plan(&pool, &world, &scoped, second, "reverting").await;
    assert_eq!(output["skipped"]["decided_later"], 1, "{output}");
    assert_eq!(
        fx::tenancy(&pool, moved_twice).await.0,
        "public",
        "CALIBRATION"
    );
    assert_eq!(row(&pool, workflow).await, here);
    assert_eq!(fx::plan_state(&pool, third).await, "applied", "CALIBRATION");
}

/// A claim that the plan which moved the row recorded as private at its preview
/// does not hold the row: the row was public over it, and a revert puts that
/// back. One the plan does not name holds it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_private_before_the_plan_does_not_hold_the_row(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let private =
        viewer_fixture::seed_group_claim(&pool, world.actor, world.target_group, "already").await;
    set_level(&pool, private, 2).await;
    let public = structural_claim(&pool, &world, "moved", 2).await;
    let workflow = workflow_row(&pool, "wf-mixed", "public", Uuid::nil()).await;
    executes(&pool, workflow, private, 2).await;
    executes(&pool, workflow, public, 2).await;
    let plan = apply(&pool, &world, &scoped, &[private, public]).await;
    assert_eq!(row(&pool, workflow).await.0, "group", "CALIBRATION");

    fx::run_plan(&pool, &world, &scoped, plan, "reverting").await;
    assert_eq!(fx::tenancy(&pool, private).await.0, "group", "CALIBRATION");
    assert_eq!(
        row(&pool, workflow).await,
        ("public".to_string(), Uuid::nil())
    );

    let unnamed = apply(&pool, &world, &scoped, &[public]).await;
    assert_eq!(row(&pool, workflow).await.0, "group", "CALIBRATION");
    fx::run_plan(&pool, &world, &scoped, unnamed, "reverting").await;
    assert_eq!(fx::tenancy(&pool, public).await.0, "public", "CALIBRATION");
    assert_eq!(row(&pool, workflow).await.0, "group");
}

/// A revert's last step, where every claim is back and only the row is left,
/// checks the dispatcher too.
#[sqlx::test(migrations = "../../migrations")]
async fn the_last_step_of_a_revert_checks_the_dispatcher(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let (workflow, one, two, plan) = moved_as_a_unit(&pool, &world, &scoped, "wf-last").await;
    sqlx::raw_sql(&format!(
        "CREATE FUNCTION public.test_demote() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
           UPDATE public.group_memberships SET role = 'writer' \
            WHERE group_id = '{}' AND agent_id = '{}'; \
           RETURN NULL; END $$; \
         CREATE TRIGGER test_demote AFTER UPDATE ON public.claims \
           FOR EACH STATEMENT EXECUTE FUNCTION public.test_demote();",
        world.target_group, world.actor
    ))
    .execute(&pool)
    .await
    .expect("arm the demotion");

    let correlation = fx::dispatch(&pool, &world, plan, "reverting").await;
    let job = fx::revert_job(plan, world.actor, &correlation);
    match fx::run_revert(&scoped, &job, 50).await {
        Err(epigraph_jobs::JobError::PermanentFailure { message }) => {
            assert!(message.contains("the dispatcher is no longer"), "{message}");
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    for claim in [one, two] {
        assert_eq!(fx::tenancy(&pool, claim).await.0, "public", "CALIBRATION");
    }
    assert_eq!(row(&pool, workflow).await.0, "group");
    assert_eq!(fx::plan_state(&pool, plan).await, "failed");
}

/// Whether a backend of this test's database waits for a lock while it runs a
/// statement that contains `statement`, polled until one does or `task`
/// finishes (deadline 30 s).
async fn waits_in<T>(pool: &PgPool, statement: &str, task: &tokio::task::JoinHandle<T>) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while std::time::Instant::now() < deadline {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
              WHERE datname = current_database() \
                AND (wait_event_type = 'Lock' OR wait_event = 'PgSleep') \
                AND strpos(query, $1) > 0)",
        )
        .bind(statement)
        .fetch_one(pool)
        .await
        .expect("read pg_stat_activity");
        if waiting {
            return true;
        }
        if task.is_finished() {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    false
}

/// `POST /api/v1/workflows/steps/:step/evolve` as `agent`, on the application
/// role.
async fn evolve_step(
    pool: &PgPool,
    agent: Uuid,
    step: Uuid,
) -> tokio::task::JoinHandle<axum::http::StatusCode> {
    use tower::ServiceExt;
    let scoped = epigraph_db::ScopedPool::connect_downgraded_for_tests(
        &viewer_fixture::database_url_for(pool).await,
        epigraph_db::SessionGucMode::Session,
        "epigraph_app",
    )
    .await
    .expect("app-role ScopedPool");
    let state = epigraph_api::AppState::with_scoped_pool(scoped, Default::default())
        .with_dev_jwt_fallback();
    state
        .load_entity_type_cache()
        .await
        .expect("load the entity-type cache");
    let router = epigraph_api::routes::create_router(state);
    let token = common::mint_token_with_agent(&["claims:read", "claims:write"], agent);
    let body = serde_json::json!({
        "parent_id": step, "content": "the step, revised", "edge_type": "revises",
    });
    let request = axum::http::Request::builder()
        .method("POST")
        .uri(format!("/api/v1/workflows/steps/{step}/evolve"))
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .expect("request");
    tokio::spawn(async move { router.oneshot(request).await.expect("router").status() })
}

/// An apply batch and an `evolve_step` of a step of the plan it moves take the
/// plan first and the claims after, so whichever arrives second waits at the
/// plan. In both orders the job finishes, the claim and the plan have moved,
/// and the evolve succeeds.
#[sqlx::test(migrations = "../../migrations")]
async fn an_apply_batch_and_an_evolve_of_its_plan_wait_for_each_other(pool: PgPool) {
    const PLANS: &str = "epigraph_lock_workflows_for_audience_change";
    const CLAIMS: &str = "epigraph_lock_claims_for_audience_change";
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    for batch_first in [true, false] {
        let name = format!("raced-plan-{batch_first}");
        let step = structural_claim(&pool, &world, &format!("{name} step"), 2).await;
        sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
            .bind(step)
            .bind(world.target_group)
            .execute(&pool)
            .await
            .expect("a step its author's group owns");
        let wf = workflow_row(&pool, &name, "public", world.target_group).await;
        executes(&pool, wf, step, 2).await;
        let (plan, _) = fx::create_plan(&pool, &world, &[step]).await;
        let correlation = fx::dispatch(&pool, &world, plan, "applying").await;
        let apply = || {
            let (scoped, job) = (
                Arc::clone(&scoped),
                fx::apply_job(plan, world.actor, &correlation),
            );
            tokio::spawn(async move { fx::run_apply(&scoped, &job, 50).await })
        };

        // Whichever starts first stops at the step's row, held here. The
        // batch waits at most 3 s for a lock, so the hold ends as soon as the
        // second one waits.
        let mut hold = pool.begin().await.expect("the holder's transaction");
        sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR UPDATE")
            .bind(step)
            .execute(&mut *hold)
            .await
            .expect("hold the step's row");
        let (applying, evolving, first, second);
        if batch_first {
            applying = apply();
            first = waits_in(&pool, CLAIMS, &applying).await;
            evolving = evolve_step(&pool, world.actor, step).await;
            second = waits_in(&pool, "epigraph_workflow_lock_readable", &evolving).await;
        } else {
            evolving = evolve_step(&pool, world.actor, step).await;
            first = waits_in(&pool, "COALESCE(c.step_lineage_id, c.id)", &evolving).await;
            applying = apply();
            second = waits_in(&pool, PLANS, &applying).await;
        }
        hold.commit().await.expect("release the step's row");
        let applied = applying.await.expect("the apply task");
        let status = evolving.await.expect("the evolve task");

        applied.unwrap_or_else(|e| panic!("batch_first={batch_first}: the job failed: {e:?}"));
        // An evolve that committed first left a public successor the preview
        // never saw, which the finished job reports as drift. One that ran
        // after the batch wrote its successor in the target group.
        let state = if batch_first {
            "applied"
        } else {
            "applied_with_drift"
        };
        assert_eq!(
            fx::plan_state(&pool, plan).await,
            state,
            "batch_first={batch_first}"
        );
        assert_eq!(status, 200, "batch_first={batch_first}: the evolve");
        assert!(first, "batch_first={batch_first}: the first never waited");
        assert!(
            second,
            "batch_first={batch_first}: the second did not wait on the plan"
        );
        assert_eq!(
            fx::tenancy(&pool, step).await,
            ("group".to_string(), world.target_group),
            "batch_first={batch_first}: the step moved"
        );
        assert_eq!(
            row(&pool, wf).await,
            ("group".to_string(), world.target_group),
            "batch_first={batch_first}: the plan moved with its step"
        );
    }
}

/// `reown-workflows` locks `workflows` against writers first, then its claims and the links
/// it moves. A plan's job that moves a row, or puts one back, takes those in the same order,
/// so beside that command over a claim or a link of the row it waits its turn and neither is
/// ended.
#[sqlx::test(migrations = "../../migrations")]
async fn a_plan_beside_a_command_that_locks_the_workflows_table_waits_its_turn(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let (_, owner) = viewer_fixture::seed_agent_with_group(&pool, "wf-row-owner").await;
    for (reverting, over) in [
        (false, "claims"),
        (false, "edges"),
        (true, "claims"),
        (true, "edges"),
    ] {
        let name = format!("beside-a-reown-{reverting}-{over}");
        let step = structural_claim(&pool, &world, &format!("{name} step"), 2).await;
        let far = structural_claim(&pool, &world, &format!("{name} far end"), 3).await;
        let wf = workflow_row(&pool, &name, "public", owner).await;
        executes(&pool, wf, step, 2).await;
        let link: Uuid = sqlx::query_scalar(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, 'workflow', $2, 'claim', 'supports') RETURNING id",
        )
        .bind(wf)
        .bind(far)
        .fetch_one(&pool)
        .await
        .expect("a link of the row");
        sqlx::query("UPDATE edges SET visibility = 'group' WHERE id = $1")
            .bind(link)
            .execute(&pool)
            .await
            .expect("its owner keeps it private");
        let (plan, to) = if reverting {
            (apply(&pool, &world, &scoped, &[step]).await, "reverting")
        } else {
            (fx::create_plan(&pool, &world, &[step]).await.0, "applying")
        };
        let correlation = fx::dispatch(&pool, &world, plan, to).await;

        let mut command = pool.begin().await.expect("the command's transaction");
        sqlx::query("LOCK TABLE workflows IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *command)
            .await
            .expect("no writer of workflows beside the command");
        let (on, actor) = (Arc::clone(&scoped), world.actor);
        let job = tokio::spawn(async move {
            if reverting {
                let job = fx::revert_job(plan, actor, &correlation);
                fx::run_revert(&on, &job, 50).await.map(|_| ())
            } else {
                let job = fx::apply_job(plan, actor, &correlation);
                fx::run_apply(&on, &job, 50).await.map(|_| ())
            }
        });
        // Whatever it waits in: nothing else here waits for a lock.
        let waited = waits_in(&pool, "", &job).await;
        let shared = if over == "claims" { step } else { link };
        let locked = sqlx::query(&format!("SELECT id FROM {over} WHERE id = $1 FOR UPDATE"))
            .bind(shared)
            .execute(&mut *command)
            .await;
        command.rollback().await.expect("the command ends");
        let ran = job.await.expect("the job's task");

        assert!(waited, "{name}: the job never waited");
        locked.unwrap_or_else(|e| panic!("{name}: the command: {e:?}"));
        ran.unwrap_or_else(|e| panic!("{name}: the job: {e:?}"));
        let want = if reverting { "public" } else { "group" };
        assert_eq!(row(&pool, wf).await.0, want, "{name}");
    }
}
