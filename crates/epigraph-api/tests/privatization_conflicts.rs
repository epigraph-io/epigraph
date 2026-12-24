//! `on_conflict` (FINAL-PLAN §6.5.2): what a plan does with items another group
//! privately owns.
//!
//! Every plan here is made through `POST /plans`, so `on_conflict` travels the
//! way a caller sends it. The claims are AUTHORED by the actor, a member of the
//! target group, whatever group owns them: no author loses access, so no plan
//! needs a second approver and the conflict rule is the only one under test.

#[path = "privatization_fixture.rs"]
mod fx;

use axum::extract::{Path, State};
use axum::response::IntoResponse;
use axum::Json;
use epigraph_api::errors::ApiError;
use epigraph_api::middleware::bearer::ViewerExtractor;
use epigraph_api::routes::privatization::{
    apply_plan, create_plan, ApplyRequest, CreatePlanRequest, DispatchResponse, PlanPreview,
    PlanSeeds, SeedIds,
};
use epigraph_db::visibility::Viewer;
use epigraph_jobs::JobError;
use fx::viewer_fixture;
use sqlx::PgPool;
use uuid::Uuid;

/// Another group the actor belongs to with `role`, or not at all.
async fn other_group(pool: &PgPool, world: &fx::World, label: &str, role: Option<&str>) -> Uuid {
    let (_, group) = viewer_fixture::seed_agent_with_group(pool, label).await;
    if let Some(role) = role {
        sqlx::query(
            "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
             VALUES ($1, $2, ''::bytea, 0, $3)",
        )
        .bind(group)
        .bind(world.actor)
        .bind(role)
        .execute(pool)
        .await
        .expect("seed the actor's membership");
    }
    group
}

async fn viewer(pool: &PgPool, world: &fx::World) -> ViewerExtractor {
    ViewerExtractor(Viewer::resolve(pool, world.actor).await.expect("resolve"))
}

async fn preview(
    pool: &PgPool,
    state: &epigraph_api::AppState,
    world: &fx::World,
    claims: Vec<Uuid>,
    on_conflict: Option<&str>,
) -> PlanPreview {
    let (_, Json(preview)) = create_plan(
        viewer(pool, world).await,
        State(state.clone()),
        Some(axum::Extension(fx::auth_for(world.actor))),
        Json(CreatePlanRequest {
            mode: None,
            target_group_id: world.target_group,
            seeds: PlanSeeds {
                ids: Some(SeedIds { claims }),
                predicate: None,
                saved_query: None,
            },
            closure: None,
            on_conflict: on_conflict.map(str::to_string),
            pad_to: None,
        }),
    )
    .await
    .expect("the plan must be created");
    preview
}

async fn apply(
    pool: &PgPool,
    state: &epigraph_api::AppState,
    world: &fx::World,
    plan: &PlanPreview,
) -> Result<DispatchResponse, ApiError> {
    apply_plan(
        viewer(pool, world).await,
        State(state.clone()),
        Some(axum::Extension(fx::auth_for(world.actor))),
        Path(plan.plan_id),
        Json(ApplyRequest {
            plan_digest: plan.plan_digest.clone(),
            acknowledge_author_loss: None,
        }),
    )
    .await
    .map(|(_, Json(d))| d)
}

/// The status and JSON body a refusal puts on the wire.
async fn on_the_wire(err: ApiError) -> (u16, serde_json::Value) {
    let response = err.into_response();
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read the body");
    (status, serde_json::from_slice(&bytes).expect("a JSON body"))
}

async fn item_state(pool: &PgPool, plan: Uuid, id: Uuid) -> String {
    fx::items(pool, plan)
        .await
        .into_iter()
        .find(|(item, _, _)| *item == id)
        .expect("the item is in the plan")
        .2
}

/// `abort`, the default: the preview names the conflict the actor can read and
/// counts the one it cannot, the apply answers 409 with the same list, and a
/// job dispatched without the route refuses too. Nothing moves.
#[sqlx::test(migrations = "../../migrations")]
async fn abort_refuses_the_apply_and_lists_only_the_readable_conflicts(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let state = fx::split_state(&pool).await;
    let shared = other_group(&pool, &world, "cf-shared", Some("reader")).await;
    let hidden = other_group(&pool, &world, "cf-hidden", None).await;
    let readable = viewer_fixture::seed_group_claim(&pool, world.actor, shared, "readable").await;
    let unreadable =
        viewer_fixture::seed_group_claim(&pool, world.actor, hidden, "unreadable").await;
    let public = viewer_fixture::seed_public_claim(&pool, world.actor, "public").await;

    let plan = preview(
        &pool,
        &state,
        &world,
        vec![readable, unreadable, public],
        None,
    )
    .await;
    assert_eq!(
        plan.counts.conflicts, 2,
        "the public item is not a conflict"
    );
    assert_eq!(plan.counts.conflicts_not_visible_to_actor, 1);
    assert_eq!(plan.conflicts.len(), 1);
    assert_eq!(plan.conflicts[0].id, readable);
    assert_eq!(plan.conflicts[0].current_owner_group_id, shared);
    assert_eq!(plan.conflicts[0].current_visibility, "group");
    assert!(
        plan.conflicts[0].current_owner_display_name.is_some(),
        "the actor is a member of that group and can read its name"
    );
    let preview_wire = serde_json::to_string(&plan).expect("serializes");

    let (status, body) = on_the_wire(
        apply(&pool, &state, &world, &plan)
            .await
            .expect_err("an abort plan with conflicts must not be dispatched"),
    )
    .await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["error"], "privatization_conflicts");
    assert_eq!(body["details"]["conflict_count"], 2);
    assert_eq!(body["details"]["not_visible_to_actor"], 1);
    assert_eq!(body["details"]["conflicts"][0]["id"], readable.to_string());
    for text in [preview_wire, body.to_string()] {
        for id in [unreadable, hidden] {
            assert!(
                !text.contains(&id.to_string()),
                "a conflict the actor cannot read is a count and nothing else: {text}"
            );
        }
    }
    assert_eq!(fx::plan_state(&pool, plan.plan_id).await, "previewed");

    // The handler decides for itself: dispatched past the route, the job
    // refuses and the plan is failed.
    let scoped = fx::scoped(&pool).await;
    let correlation = fx::dispatch(&pool, &world, plan.plan_id, "applying").await;
    let err = fx::run_apply(
        &scoped,
        &fx::apply_job(plan.plan_id, world.actor, &correlation),
        50,
    )
    .await
    .expect_err("the handler must refuse it as well");
    assert!(
        matches!(&err, JobError::PermanentFailure { message } if message.contains("on_conflict")),
        "{err:?}"
    );
    assert_eq!(fx::plan_state(&pool, plan.plan_id).await, "failed");
    assert_eq!(fx::tenancy(&pool, readable).await.1, shared);
    assert_eq!(fx::tenancy(&pool, unreadable).await.1, hidden);
    assert_eq!(fx::tenancy(&pool, public).await.0, "public");
}

/// `skip`: the conflict stays with its owner, its item says `skipped`, the rest
/// moves, and the preview's boundary survey is that of the rest.
#[sqlx::test(migrations = "../../migrations")]
async fn skip_leaves_the_conflicts_and_applies_the_rest(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let state = fx::split_state(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let other = other_group(&pool, &world, "cf-skip", Some("admin")).await;
    let conflict = viewer_fixture::seed_group_claim(&pool, world.actor, other, "theirs").await;
    let public = viewer_fixture::seed_public_claim(&pool, world.actor, "movable").await;
    // An edge between the two: inside the selection, and across the boundary
    // once the conflict is left out of it.
    viewer_fixture::seed_edge(&pool, public, conflict).await;

    let abort = preview(&pool, &state, &world, vec![conflict, public], Some("abort")).await;
    assert_eq!(abort.boundary_edges.claim_to_claim, 0, "CALIBRATION");
    let plan = preview(&pool, &state, &world, vec![conflict, public], Some("skip")).await;
    assert_eq!(plan.counts.conflicts, 1);
    assert_eq!(plan.boundary_edges.claim_to_claim, 1);

    let dispatched = apply(&pool, &state, &world, &plan).await.expect("202");
    let result = fx::run_apply(
        &scoped,
        &fx::apply_job(plan.plan_id, world.actor, &dispatched.correlation_id),
        50,
    )
    .await
    .expect("apply");
    assert_eq!(result.output["skipped"]["owned_by_another_group"], 1);
    assert_eq!(
        fx::tenancy(&pool, conflict).await,
        ("group".to_string(), other),
        "even though the actor administers the owning group: the plan said skip"
    );
    assert_eq!(
        fx::tenancy(&pool, public).await,
        ("group".to_string(), world.target_group)
    );
    assert_eq!(item_state(&pool, plan.plan_id, conflict).await, "skipped");
    assert_eq!(item_state(&pool, plan.plan_id, public).await, "applied");
    assert_eq!(
        fx::audit_pairs(&pool, plan.plan_id, conflict, "item.skip").await,
        vec![(Some("group".to_string()), Some("group".to_string()))]
    );
}

/// `reassign`: refused with 403 unless the caller administers the owning group,
/// re-checked by the job, and recorded per item when it runs. A revert gives
/// the row back.
#[sqlx::test(migrations = "../../migrations")]
async fn reassign_needs_an_admin_of_both_groups_and_is_recorded(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let state = fx::split_state(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let other = other_group(&pool, &world, "cf-reassign", Some("writer")).await;
    let conflict = viewer_fixture::seed_group_claim(&pool, world.actor, other, "theirs").await;

    let plan = preview(&pool, &state, &world, vec![conflict], Some("reassign")).await;
    let (status, body) = on_the_wire(
        apply(&pool, &state, &world, &plan)
            .await
            .expect_err("a writer of the owning group is not its admin"),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"], "privatization_reassign_not_authorized");
    assert_eq!(body["details"]["conflicts"][0]["id"], conflict.to_string());

    let set_role = |role: &'static str| {
        let pool = pool.clone();
        let actor = world.actor;
        async move {
            sqlx::query(
                "UPDATE group_memberships SET role = $3 WHERE group_id = $1 AND agent_id = $2",
            )
            .bind(other)
            .bind(actor)
            .bind(role)
            .execute(&pool)
            .await
            .expect("change the actor's role");
        }
    };

    // Accepted as an admin, then demoted before the job runs.
    set_role("admin").await;
    let dispatched = apply(&pool, &state, &world, &plan).await.expect("202");
    set_role("writer").await;
    let err = fx::run_apply(
        &scoped,
        &fx::apply_job(plan.plan_id, world.actor, &dispatched.correlation_id),
        50,
    )
    .await
    .expect_err("the job re-reads the membership");
    assert!(matches!(err, JobError::PermanentFailure { .. }), "{err:?}");
    assert_eq!(fx::tenancy(&pool, conflict).await.1, other);

    // An admin of both, start to finish.
    set_role("admin").await;
    let plan = preview(&pool, &state, &world, vec![conflict], Some("reassign")).await;
    let dispatched = apply(&pool, &state, &world, &plan).await.expect("202");
    fx::run_apply(
        &scoped,
        &fx::apply_job(plan.plan_id, world.actor, &dispatched.correlation_id),
        50,
    )
    .await
    .expect("apply");
    assert_eq!(
        fx::tenancy(&pool, conflict).await,
        ("group".to_string(), world.target_group)
    );
    assert_eq!(item_state(&pool, plan.plan_id, conflict).await, "applied");
    assert_eq!(
        fx::audit_pairs(&pool, plan.plan_id, conflict, "item.reassign")
            .await
            .len(),
        1
    );
    let events: Vec<serde_json::Value> = sqlx::query_scalar(
        "SELECT details FROM security_events \
          WHERE event_type = 'privatization_reassign' AND correlation_id = $1 AND agent_id = $2",
    )
    .bind(&dispatched.correlation_id)
    .bind(world.actor)
    .fetch_all(&pool)
    .await
    .expect("read the events");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["from_group_id"], other.to_string());
    assert!(
        !events[0].to_string().contains(&conflict.to_string()),
        "the event is read more widely than the plan's items, so it names no item"
    );

    let correlation = fx::dispatch(&pool, &world, plan.plan_id, "reverting").await;
    fx::run_revert(
        &scoped,
        &fx::revert_job(plan.plan_id, world.actor, &correlation),
        50,
    )
    .await
    .expect("revert");
    assert_eq!(
        fx::tenancy(&pool, conflict).await,
        ("group".to_string(), other)
    );
}

/// A move its own plan has reverted is undone, and does not stand between an
/// older plan and its revert.
///
/// The claim goes from public into one group, then by `reassign` into a second
/// one, and back by the second plan's revert. The first plan's move is the
/// newest one again, so its revert gives the claim back too.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reverted_reassign_does_not_hold_the_older_plan(pool: PgPool) {
    let first_world = fx::World::seed(&pool).await;
    let state = fx::split_state(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let second_group = other_group(&pool, &first_world, "cf-second", Some("admin")).await;
    sqlx::query("UPDATE groups SET created_at = now() - interval '48 hours' WHERE id = $1")
        .bind(second_group)
        .execute(&pool)
        .await
        .expect("backdate the second group");
    fx::add_admin(&pool, second_group, "cf-second-co").await;
    let second_world = fx::World {
        actor: first_world.actor,
        target_group: second_group,
    };
    let claim = viewer_fixture::seed_public_claim(&pool, first_world.actor, "there and back").await;

    let (first, _) = fx::create_plan(&pool, &first_world, &[claim]).await;
    fx::run_plan(&pool, &first_world, &scoped, first, "applying").await;
    let second = preview(&pool, &state, &second_world, vec![claim], Some("reassign")).await;
    fx::run_plan(&pool, &second_world, &scoped, second.plan_id, "applying").await;
    assert_eq!(fx::tenancy(&pool, claim).await.1, second_group);
    fx::run_plan(&pool, &second_world, &scoped, second.plan_id, "reverting").await;
    assert_eq!(
        fx::tenancy(&pool, claim).await,
        ("group".to_string(), first_world.target_group)
    );

    let output = fx::run_plan(&pool, &first_world, &scoped, first, "reverting").await;
    assert_eq!(output["skipped"]["decided_later"], 0, "{output}");
    assert_eq!(fx::tenancy(&pool, claim).await.0, "public");
}

/// End the actor's admin role in `group` as soon as a statement updates
/// `claims`: the role is gone when the next batch begins.
async fn demote_after_the_first_write(pool: &PgPool, world: &fx::World, group: Uuid) {
    sqlx::raw_sql(&format!(
        "CREATE FUNCTION public.test_demote() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
           UPDATE public.group_memberships SET role = 'writer' \
            WHERE group_id = '{group}' AND agent_id = '{}'; \
           RETURN NULL; END $$; \
         CREATE TRIGGER test_demote AFTER UPDATE ON public.claims \
           FOR EACH STATEMENT EXECUTE FUNCTION public.test_demote();",
        world.actor
    ))
    .execute(pool)
    .await
    .expect("arm the demotion");
}

/// `reassign` reads the admin role in the owning group again in every batch:
/// when it ends after the first one, no later claim of that group moves.
#[sqlx::test(migrations = "../../migrations")]
async fn a_reassign_stops_moving_when_the_role_in_the_owning_group_ends(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let state = fx::split_state(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let other = other_group(&pool, &world, "cf-midrun", Some("admin")).await;
    let one = viewer_fixture::seed_group_claim(&pool, world.actor, other, "one").await;
    let two = viewer_fixture::seed_group_claim(&pool, world.actor, other, "two").await;
    let plan = preview(&pool, &state, &world, vec![one, two], Some("reassign")).await;
    let dispatched = apply(&pool, &state, &world, &plan).await.expect("202");
    demote_after_the_first_write(&pool, &world, other).await;

    let result = fx::run_apply(
        &scoped,
        &fx::apply_job(plan.plan_id, world.actor, &dispatched.correlation_id),
        1,
    )
    .await
    .expect("the rows it may not move are left, and the run ends");
    assert_eq!(
        result.output["skipped"]["owned_by_another_group"], 1,
        "{}",
        result.output
    );
    let mut owners = [
        fx::tenancy(&pool, one).await.1,
        fx::tenancy(&pool, two).await.1,
    ];
    owners.sort_by_key(|o| *o == other);
    assert_eq!(owners, [world.target_group, other]);
}

/// A public claim another group owns is not a conflict, and the preview says it
/// is there: counted and named in its own list, with a warning. It blocks
/// nothing, so an `abort` plan still moves it.
#[sqlx::test(migrations = "../../migrations")]
async fn the_preview_names_the_public_claims_of_other_groups(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let state = fx::split_state(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let other = other_group(&pool, &world, "cf-public", None).await;
    let theirs = viewer_fixture::seed_public_claim(&pool, world.actor, "theirs, public").await;
    let ours = viewer_fixture::seed_public_claim(&pool, world.actor, "ours, public").await;
    let nobodys = viewer_fixture::seed_public_claim(&pool, world.actor, "the world's").await;
    for (claim, owner) in [
        (theirs, other),
        (ours, world.target_group),
        (nobodys, Uuid::nil()),
    ] {
        sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
            .bind(claim)
            .bind(owner)
            .execute(&pool)
            .await
            .expect("set the owner");
    }

    let plan = preview(&pool, &state, &world, vec![theirs, ours, nobodys], None).await;
    assert_eq!(plan.counts.conflicts, 0);
    assert_eq!(plan.counts.public_owned_by_other_groups, 1);
    let named: Vec<(Uuid, Uuid, &str)> = plan
        .public_owned_by_other_groups
        .iter()
        .map(|i| {
            (
                i.id,
                i.current_owner_group_id,
                i.current_visibility.as_str(),
            )
        })
        .collect();
    assert_eq!(named, [(theirs, other, "public")]);
    assert!(
        plan.warnings
            .iter()
            .any(|w| w.starts_with("1 selected items are public and owned by another group")),
        "{:?}",
        plan.warnings
    );

    let dispatched = apply(&pool, &state, &world, &plan)
        .await
        .expect("not a conflict");
    fx::run_apply(
        &scoped,
        &fx::apply_job(plan.plan_id, world.actor, &dispatched.correlation_id),
        50,
    )
    .await
    .expect("apply");
    assert_eq!(
        fx::tenancy(&pool, theirs).await,
        ("group".to_string(), world.target_group)
    );
}
