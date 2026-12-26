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
    apply_plan, create_plan, revert_plan, ApplyRequest, CreatePlanRequest, DispatchResponse,
    PlanPreview, PlanSeeds, RevertRequest, SeedIds,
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
    try_preview(pool, state, world, claims, on_conflict)
        .await
        .expect("the plan must be created")
}

async fn try_preview(
    pool: &PgPool,
    state: &epigraph_api::AppState,
    world: &fx::World,
    claims: Vec<Uuid>,
    on_conflict: Option<&str>,
) -> Result<PlanPreview, ApiError> {
    create_plan(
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
    .map(|(_, Json(preview))| preview)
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

// ---------------------------------------------------------------------------
// A sealed claim and evidence on it that is not sealed (migration 477)
// ---------------------------------------------------------------------------

/// The refusal's code on the wire.
const SEALED_WITH_PLAINTEXT: &str = "privatization_sealed_claim_with_plaintext_evidence";

async fn revert(
    pool: &PgPool,
    state: &epigraph_api::AppState,
    world: &fx::World,
    plan: &PlanPreview,
) -> Result<DispatchResponse, ApiError> {
    revert_plan(
        viewer(pool, world).await,
        State(state.clone()),
        Some(axum::Extension(fx::auth_for(world.actor))),
        Path(plan.plan_id),
        Json(RevertRequest {
            plan_digest: plan.plan_digest.clone(),
        }),
    )
    .await
    .map(|(_, Json(d))| d)
}

async fn hand_evidence_to(pool: &PgPool, evidence: Uuid, group: Uuid) {
    sqlx::query("UPDATE evidence SET owner_group_id = $2, visibility = 'group' WHERE id = $1")
        .bind(evidence)
        .bind(group)
        .execute(pool)
        .await
        .expect("give the evidence to the group");
}

/// Evidence on `claim` that stays `holder`'s whoever owns the claim.
async fn held_evidence(pool: &PgPool, world: &fx::World, claim: Uuid, holder: Uuid) -> Uuid {
    let evidence = viewer_fixture::seed_evidence(pool, claim, "document").await;
    sqlx::query(
        "INSERT INTO evidence_visibility_pins (evidence_id, pinned_by, reason) \
         VALUES ($1, $2, 'test')",
    )
    .bind(evidence)
    .bind(world.actor)
    .execute(pool)
    .await
    .expect("pin the evidence");
    hand_evidence_to(pool, evidence, holder).await;
    evidence
}

/// Give `evidence` a ciphertext record of its own, as a seal does.
async fn seal_evidence(pool: &PgPool, evidence: Uuid, group: Uuid) {
    sqlx::query(
        "INSERT INTO evidence_encryption (evidence_id, group_id, epoch, privacy_tier, \
                                          encrypted_content) \
         VALUES ($1, $2, 0, 'fully_private', decode('0badc0de', 'hex'))",
    )
    .bind(evidence)
    .bind(group)
    .execute(pool)
    .await
    .expect("the evidence row's ciphertext record");
}

/// Evidence on `claim` that is `holder`'s as its writer's own.
async fn writers_evidence(pool: &PgPool, world: &fx::World, claim: Uuid, holder: Uuid) {
    let evidence = held_evidence(pool, world, claim, holder).await;
    sqlx::query("UPDATE evidence SET writer_owned = true WHERE id = $1")
        .bind(evidence)
        .execute(pool)
        .await
        .expect("mark the evidence writer-owned");
}

/// Two claims `other` privately owns, in the order a run takes them.
async fn two_claims_in_run_order(pool: &PgPool, world: &fx::World, other: Uuid) -> [Uuid; 2] {
    let mut ids = [
        viewer_fixture::seed_group_claim(pool, world.actor, other, "one of theirs").await,
        viewer_fixture::seed_group_claim(pool, world.actor, other, "another of theirs").await,
    ];
    ids.sort_unstable();
    ids
}

/// When a plan item reaches `state`, hand `evidence` to `group`: what another
/// session could commit between two batches of one run.
async fn hand_over_when_an_item_is(pool: &PgPool, state: &str, evidence: Uuid, group: Uuid) {
    for sql in [
        "DROP TRIGGER IF EXISTS test_hand_over ON privatization_plan_items".to_string(),
        format!(
            "CREATE OR REPLACE FUNCTION test_hand_over() RETURNS trigger LANGUAGE plpgsql \
             SECURITY DEFINER AS $$ BEGIN \
               UPDATE evidence SET owner_group_id = '{group}' WHERE id = '{evidence}'; \
               RETURN NULL; END $$"
        ),
        format!(
            "CREATE TRIGGER test_hand_over AFTER UPDATE OF state ON privatization_plan_items \
             FOR EACH ROW WHEN (NEW.state = '{state}') EXECUTE FUNCTION test_hand_over()"
        ),
    ] {
        sqlx::query(&sql).execute(pool).await.expect("test trigger");
    }
}

async fn no_hand_over(pool: &PgPool) {
    sqlx::query("DROP TRIGGER test_hand_over ON privatization_plan_items")
        .execute(pool)
        .await
        .expect("drop the test trigger");
}

/// The refusal says how many claims, and names none of them.
async fn assert_refused_with_a_count(err: ApiError, count: i64, never: &[Uuid]) {
    let (status, body) = on_the_wire(err).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["error"], SEALED_WITH_PLAINTEXT, "{body}");
    assert_eq!(body["details"]["sealed_claim_count"], count, "{body}");
    for id in never {
        assert!(!body.to_string().contains(&id.to_string()), "{body}");
    }
}

/// A `reassign` plan that would move a sealed claim, together with evidence on
/// it that is not sealed, is refused at the preview, with a count, and is not
/// stored. That holds for evidence the target group already holds and for the
/// claim's own unsealed evidence, which would move with it. `skip` moves neither
/// claim, so it is not refused. Neither is a plan whose sealed claims carry sealed
/// evidence, or already stand in the target group.
#[sqlx::test(migrations = "../../migrations")]
async fn a_preview_refuses_to_move_a_sealed_claim_with_plaintext_evidence(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let state = fx::split_state(&pool).await;
    let other = other_group(&pool, &world, "cf-sealed", Some("admin")).await;
    let seed =
        |text: &'static str| viewer_fixture::seed_group_claim(&pool, world.actor, other, text);
    let (held, own, attached, clean, plain) = (
        seed("the target group holds evidence on it").await,
        seed("its own evidence is not sealed").await,
        seed("a writer's own evidence would become the claim's").await,
        seed("sealed with its evidence").await,
        seed("not sealed").await,
    );
    held_evidence(&pool, &world, held, world.target_group).await;
    viewer_fixture::seed_evidence(&pool, own, "document").await;
    let third = other_group(&pool, &world, "cf-sealed-third", None).await;
    writers_evidence(&pool, &world, attached, third).await;
    // Evidence of a third group, and evidence on a claim that is not sealed, are
    // in nobody's way.
    held_evidence(&pool, &world, clean, third).await;
    held_evidence(&pool, &world, plain, world.target_group).await;
    let sealed_too = viewer_fixture::seed_evidence(&pool, clean, "document").await;
    for claim in [held, own, attached, clean] {
        fx::encrypt_claim(&pool, claim, other).await;
    }
    seal_evidence(&pool, sealed_too, other).await;
    // It would count if the plan moved it, and the plan does not.
    let target = world.target_group;
    let settled =
        viewer_fixture::seed_group_claim(&pool, world.actor, target, "there already").await;
    writers_evidence(&pool, &world, settled, third).await;
    fx::encrypt_claim(&pool, settled, target).await;
    let plans = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM privatization_plans")
            .fetch_one(&pool)
            .await
            .expect("count the plans")
    };

    let all = vec![held, own, attached, clean, plain];
    for (claims, count) in [
        (all.clone(), 3),
        (vec![held], 1),
        (vec![own, plain], 1),
        (vec![attached], 1),
    ] {
        let err = try_preview(&pool, &state, &world, claims, Some("reassign"))
            .await
            .expect_err("the plan could not be applied, so it is not offered");
        assert_refused_with_a_count(err, count, &all).await;
    }
    assert_eq!(plans().await, 0, "a refused preview stores no plan");

    preview(&pool, &state, &world, all, Some("skip")).await;
    let movable = vec![clean, plain, settled];
    preview(&pool, &state, &world, movable, Some("reassign")).await;
    assert_eq!(plans().await, 2);
}

/// A sealed claim that changed owner after the preview is one the apply leaves
/// where it is, so its evidence does not stop the rest of the plan. The sealed
/// evidence of a claim the plan does move goes with it.
#[sqlx::test(migrations = "../../migrations")]
async fn an_apply_is_not_refused_for_a_sealed_claim_it_leaves(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let state = fx::split_state(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let other = other_group(&pool, &world, "cf-gone", Some("admin")).await;
    let third = other_group(&pool, &world, "cf-gone-third", None).await;
    let next = other_group(&pool, &world, "cf-gone-next", None).await;
    let [clean, gone] = two_claims_in_run_order(&pool, &world, other).await;
    let sealed_too = viewer_fixture::seed_evidence(&pool, clean, "document").await;
    let evidence = held_evidence(&pool, &world, gone, third).await;
    for claim in [clean, gone] {
        fx::encrypt_claim(&pool, claim, other).await;
    }
    seal_evidence(&pool, sealed_too, other).await;
    let plan = preview(&pool, &state, &world, vec![clean, gone], Some("reassign")).await;

    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
        .bind(gone)
        .bind(next)
        .execute(&pool)
        .await
        .expect("the claim changes owner after the preview");
    hand_evidence_to(&pool, evidence, world.target_group).await;

    let dispatched = apply(&pool, &state, &world, &plan).await.expect("202");
    let job = fx::apply_job(plan.plan_id, world.actor, &dispatched.correlation_id);
    let result = fx::run_apply(&scoped, &job, 50).await.expect("apply");
    assert_eq!(
        result.output["skipped"]["changed_since_preview"], 1,
        "{result:?}"
    );
    assert_eq!(fx::tenancy(&pool, gone).await.1, next);
    assert_eq!(fx::tenancy(&pool, clean).await.1, world.target_group);
    let moved: Uuid = sqlx::query_scalar("SELECT owner_group_id FROM evidence WHERE id = $1")
        .bind(sealed_too)
        .fetch_one(&pool)
        .await
        .expect("read the sealed evidence");
    assert_eq!(moved, world.target_group);
}

/// Evidence that reaches the target group after the preview: the apply route
/// refuses with the count, and a job dispatched past it fails the plan before
/// its first batch. A second delivery finds it `failed` and leaves it so.
#[sqlx::test(migrations = "../../migrations")]
async fn an_apply_refuses_a_sealed_claim_whose_evidence_changed_hands(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let state = fx::split_state(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let other = other_group(&pool, &world, "cf-late", Some("admin")).await;
    let third = other_group(&pool, &world, "cf-late-third", None).await;
    let [plain, sealed] = two_claims_in_run_order(&pool, &world, other).await;
    let evidence = held_evidence(&pool, &world, sealed, third).await;
    fx::encrypt_claim(&pool, sealed, other).await;

    let claims = vec![sealed, plain];
    let plan = preview(&pool, &state, &world, claims, Some("reassign")).await;
    hand_evidence_to(&pool, evidence, world.target_group).await;

    let err = apply(&pool, &state, &world, &plan)
        .await
        .expect_err("the apply must not be dispatched");
    assert_refused_with_a_count(err, 1, &[sealed, plain, evidence]).await;
    assert_eq!(fx::plan_state(&pool, plan.plan_id).await, "previewed");

    let correlation = fx::dispatch(&pool, &world, plan.plan_id, "applying").await;
    let job = fx::apply_job(plan.plan_id, world.actor, &correlation);
    for delivery in 0..2 {
        let err = fx::run_apply(&scoped, &job, 1)
            .await
            .expect_err("the handler must refuse it as well");
        assert!(
            matches!(&err, JobError::PermanentFailure { .. }),
            "delivery {delivery}: {err:?}"
        );
        assert_eq!(fx::plan_state(&pool, plan.plan_id).await, "failed");
        for claim in [sealed, plain] {
            assert_eq!(fx::tenancy(&pool, claim).await.1, other);
            assert_eq!(item_state(&pool, plan.plan_id, claim).await, "pending");
        }
    }
}

/// The same, reached inside the run: the first batch commits, and the evidence
/// changes hands before the second. The database refuses that batch; the plan
/// ends `failed` with the first batch applied, a second delivery changes
/// nothing, and a revert gives the first claim back.
#[sqlx::test(migrations = "../../migrations")]
async fn a_batch_the_database_refuses_ends_the_apply_as_failed(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let state = fx::split_state(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let other = other_group(&pool, &world, "cf-race", Some("admin")).await;
    let third = other_group(&pool, &world, "cf-race-third", None).await;
    let [plain, sealed] = two_claims_in_run_order(&pool, &world, other).await;
    let evidence = held_evidence(&pool, &world, sealed, third).await;
    fx::encrypt_claim(&pool, sealed, other).await;

    let claims = vec![sealed, plain];
    let plan = preview(&pool, &state, &world, claims, Some("reassign")).await;
    let dispatched = apply(&pool, &state, &world, &plan).await.expect("202");
    hand_over_when_an_item_is(&pool, "applied", evidence, world.target_group).await;

    let job = fx::apply_job(plan.plan_id, world.actor, &dispatched.correlation_id);
    let err = fx::run_apply(&scoped, &job, 1)
        .await
        .expect_err("the second batch is refused");
    assert!(
        matches!(&err, JobError::PermanentFailure { message } if message.contains("EVS02")),
        "the job says which rule stopped it: {err:?}"
    );
    for delivery in 0..2 {
        assert_eq!(
            fx::plan_state(&pool, plan.plan_id).await,
            "failed",
            "after delivery {delivery}"
        );
        assert_eq!(fx::tenancy(&pool, plain).await.1, world.target_group);
        assert_eq!(item_state(&pool, plan.plan_id, plain).await, "applied");
        assert_eq!(fx::tenancy(&pool, sealed).await.1, other);
        assert_eq!(item_state(&pool, plan.plan_id, sealed).await, "pending");
        let actions = fx::audit_actions(&pool, plan.plan_id).await;
        assert!(actions.iter().any(|a| a == "plan.abort"), "{actions:?}");
        if delivery == 0 {
            fx::run_apply(&scoped, &job, 1)
                .await
                .expect_err("a second delivery finds a plan that is not running");
        }
    }
    no_hand_over(&pool).await;

    let back = revert(&pool, &state, &world, &plan).await.expect("202");
    let job = fx::revert_job(plan.plan_id, world.actor, &back.correlation_id);
    fx::run_revert(&scoped, &job, 1).await.expect("revert");
    assert_eq!(fx::plan_state(&pool, plan.plan_id).await, "reverted");
    assert_eq!(fx::tenancy(&pool, plain).await.1, other);
}

/// The revert side: a sealed claim the plan reassigned, on which its former
/// group now holds unsealed evidence, cannot go back. The route refuses with the
/// count, a job dispatched past it fails the plan, and so does a batch the
/// database refuses half way. Once the evidence is out of the way the same plan
/// reverts.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_refuses_a_sealed_claim_with_plaintext_evidence(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let state = fx::split_state(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let other = other_group(&pool, &world, "cf-back", Some("admin")).await;
    let third = other_group(&pool, &world, "cf-back-third", None).await;
    let [plain, sealed] = two_claims_in_run_order(&pool, &world, other).await;
    let evidence = held_evidence(&pool, &world, sealed, third).await;
    fx::encrypt_claim(&pool, sealed, other).await;
    let claims = vec![sealed, plain];
    let plan = preview(&pool, &state, &world, claims, Some("reassign")).await;
    let dispatched = apply(&pool, &state, &world, &plan).await.expect("202");
    let job = fx::apply_job(plan.plan_id, world.actor, &dispatched.correlation_id);
    fx::run_apply(&scoped, &job, 1).await.expect("apply");
    assert_eq!(fx::tenancy(&pool, sealed).await.1, world.target_group);

    // Refused before the dispatch, and by the handler before its first batch.
    hand_evidence_to(&pool, evidence, other).await;
    let err = revert(&pool, &state, &world, &plan)
        .await
        .expect_err("the revert must not be dispatched");
    assert_refused_with_a_count(err, 1, &[sealed, plain, evidence]).await;
    assert_eq!(fx::plan_state(&pool, plan.plan_id).await, "applied");
    let correlation = fx::dispatch(&pool, &world, plan.plan_id, "reverting").await;
    let job = fx::revert_job(plan.plan_id, world.actor, &correlation);
    for _delivery in 0..2 {
        let err = fx::run_revert(&scoped, &job, 1)
            .await
            .expect_err("the handler must refuse it as well");
        assert!(matches!(&err, JobError::PermanentFailure { .. }), "{err:?}");
        assert_eq!(fx::plan_state(&pool, plan.plan_id).await, "failed");
        assert_eq!(fx::tenancy(&pool, plain).await.1, world.target_group);
    }

    // Refused by the database, one batch in.
    hand_evidence_to(&pool, evidence, third).await;
    hand_over_when_an_item_is(&pool, "reverted", evidence, other).await;
    let back = revert(&pool, &state, &world, &plan).await.expect("202");
    let job = fx::revert_job(plan.plan_id, world.actor, &back.correlation_id);
    let err = fx::run_revert(&scoped, &job, 1)
        .await
        .expect_err("the second batch is refused");
    assert!(
        matches!(&err, JobError::PermanentFailure { message } if message.contains("EVS02")),
        "{err:?}"
    );
    assert_eq!(fx::plan_state(&pool, plan.plan_id).await, "failed");
    assert_eq!(fx::tenancy(&pool, plain).await.1, other);
    assert_eq!(item_state(&pool, plan.plan_id, sealed).await, "applied");
    no_hand_over(&pool).await;

    // Out of the way: the rest of the plan reverts.
    hand_evidence_to(&pool, evidence, third).await;
    let back = revert(&pool, &state, &world, &plan).await.expect("202");
    let job = fx::revert_job(plan.plan_id, world.actor, &back.correlation_id);
    fx::run_revert(&scoped, &job, 1).await.expect("revert");
    assert_eq!(fx::plan_state(&pool, plan.plan_id).await, "reverted");
    assert_eq!(fx::tenancy(&pool, sealed).await.1, other);
}

/// The refusal counts what the revert would put back. A claim a later plan covers
/// stays where it is, so its evidence does not stop the older plan's revert.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_is_not_refused_for_a_sealed_claim_it_leaves(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let state = fx::split_state(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let other = other_group(&pool, &world, "cf-covered", Some("admin")).await;
    let third = other_group(&pool, &world, "cf-covered-third", None).await;
    let [plain, sealed] = two_claims_in_run_order(&pool, &world, other).await;
    let evidence = held_evidence(&pool, &world, sealed, third).await;
    fx::encrypt_claim(&pool, sealed, other).await;
    let first = preview(&pool, &state, &world, vec![sealed, plain], Some("reassign")).await;
    fx::run_plan(&pool, &world, &scoped, first.plan_id, "applying").await;
    let own = viewer_fixture::seed_public_claim(&pool, world.actor, "the later plan's").await;
    let later = preview(&pool, &state, &world, vec![sealed, own], Some("reassign")).await;
    let output = fx::run_plan(&pool, &world, &scoped, later.plan_id, "applying").await;
    assert_eq!(output["skipped"]["already_in_target"], 1, "CALIBRATION");

    hand_evidence_to(&pool, evidence, other).await;
    let back = revert(&pool, &state, &world, &first).await.expect("202");
    let job = fx::revert_job(first.plan_id, world.actor, &back.correlation_id);
    let result = fx::run_revert(&scoped, &job, 50).await.expect("revert");
    assert_eq!(result.output["skipped"]["decided_later"], 1, "{result:?}");
    assert_eq!(fx::plan_state(&pool, first.plan_id).await, "reverted");
    assert_eq!(fx::tenancy(&pool, plain).await.1, other);
    assert_eq!(fx::tenancy(&pool, sealed).await.1, world.target_group);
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

/// A refused batch of a run that was superseded meanwhile. The older revert run
/// waits for the sealed claim's row; an abort and a second revert dispatch queue
/// behind it. When the database refuses the older run's batch, the plan is the
/// newer run's: it stays `reverting`, and the newer run finishes it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_refused_batch_leaves_a_plan_dispatched_again_to_the_newer_run(pool: PgPool) {
    use epigraph_db::repos::privatization::PRIVATIZATION_LOCK_KEY;
    async fn until_waiting(pool: &PgPool, what: &str, advisory: bool) {
        for _ in 0..500 {
            let waits: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_locks l JOIN pg_stat_activity a USING (pid) \
                  WHERE NOT l.granted AND a.datname = current_database() \
                    AND (l.locktype = 'advisory') = $1)",
            )
            .bind(advisory)
            .fetch_one(pool)
            .await
            .expect("read pg_locks");
            if waits {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("{what} never waited");
    }
    // What the route's dispatch records and the fixture's does not.
    async fn record_dispatch(pool: &PgPool, plan: Uuid, actor: Uuid, correlation: &str) {
        sqlx::query(
            "INSERT INTO privatization_audit (plan_id, actor_agent_id, action, correlation_id) \
             VALUES ($1, $2, 'plan.dispatch', $3)",
        )
        .bind(plan)
        .bind(actor)
        .bind(correlation)
        .execute(pool)
        .await
        .expect("record the dispatch");
    }

    let world = fx::World::seed(&pool).await;
    let state = fx::split_state(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let other = other_group(&pool, &world, "cf-again", Some("admin")).await;
    let third = other_group(&pool, &world, "cf-again-third", None).await;
    let sealed = viewer_fixture::seed_group_claim(&pool, world.actor, other, "theirs").await;
    let evidence = held_evidence(&pool, &world, sealed, third).await;
    fx::encrypt_claim(&pool, sealed, other).await;
    let plan = preview(&pool, &state, &world, vec![sealed], Some("reassign")).await;
    fx::run_plan(&pool, &world, &scoped, plan.plan_id, "applying").await;

    let first = fx::dispatch(&pool, &world, plan.plan_id, "reverting").await;
    record_dispatch(&pool, plan.plan_id, world.actor, &first).await;
    let older = fx::revert_job(plan.plan_id, world.actor, &first);

    // The evidence is on its way to the group the claim would go back to.
    let mut hand_over = pool.begin().await.expect("begin");
    sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR UPDATE")
        .bind(sealed)
        .execute(&mut *hand_over)
        .await
        .expect("hold the claim");
    sqlx::query("UPDATE evidence SET owner_group_id = $2 WHERE id = $1")
        .bind(evidence)
        .bind(other)
        .execute(&mut *hand_over)
        .await
        .expect("hand the evidence over");

    let run = tokio::spawn({
        let (scoped, older) = (scoped.clone(), older.clone());
        async move { fx::run_revert(&scoped, &older, 50).await }
    });
    until_waiting(&pool, "the run", false).await;
    let queued = tokio::spawn({
        let pool = pool.clone();
        async move {
            let mut conn = pool.acquire().await.expect("acquire");
            sqlx::query("SELECT pg_advisory_lock(hashtext($1))")
                .bind(PRIVATIZATION_LOCK_KEY)
                .execute(&mut *conn)
                .await
                .expect("queue behind the batch");
            conn
        }
    });
    until_waiting(&pool, "the second dispatcher", true).await;
    hand_over
        .commit()
        .await
        .expect("the evidence changes hands");

    let mut lock = queued.await.expect("join");
    sqlx::query("UPDATE privatization_plans SET state = 'failed' WHERE id = $1")
        .bind(plan.plan_id)
        .execute(&pool)
        .await
        .expect("abort");
    let second = fx::dispatch(&pool, &world, plan.plan_id, "reverting").await;
    record_dispatch(&pool, plan.plan_id, world.actor, &second).await;
    sqlx::query("SELECT pg_advisory_unlock(hashtext($1))")
        .bind(PRIVATIZATION_LOCK_KEY)
        .execute(&mut *lock)
        .await
        .expect("release");

    let err = run
        .await
        .expect("join")
        .expect_err("the older run is refused");
    assert!(
        matches!(&err, JobError::PermanentFailure { message } if message.contains("EVS02")),
        "CALIBRATION: the database refused the batch: {err:?}"
    );
    assert_eq!(fx::plan_state(&pool, plan.plan_id).await, "reverting");
    let actions = fx::audit_actions(&pool, plan.plan_id).await;
    assert!(!actions.iter().any(|a| a == "plan.abort"), "{actions:?}");

    hand_evidence_to(&pool, evidence, third).await;
    let newer = fx::revert_job(plan.plan_id, world.actor, &second);
    fx::run_revert(&scoped, &newer, 50)
        .await
        .expect("the newer run");
    assert_eq!(fx::plan_state(&pool, plan.plan_id).await, "reverted");
    assert_eq!(fx::tenancy(&pool, sealed).await.1, other);
}
