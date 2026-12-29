//! FINAL-PLAN §8.6 — `privatization_revert.rs`.
//!
//! "`restrict` round trip is bit-identical on `content`, `content_tsv` and
//! `embedding`; **`seal` revert is permitted once unsealed and 409s while
//! sealed** (ops F13)."
//!
//! # Acceptance clause 10, and what PR-21 changed about it
//!
//! The 409 arm ships and is asserted below, against a `mode='seal'` plan
//! persisted through the repository (see
//! `privatization_fixture::create_plan_with_mode` for why that path still
//! exists now that the route also answers for `seal`).
//!
//! When this file was written the positive arm — a seal plan whose items were
//! genuinely sealed and then unsealed CAN be reverted — was unexercisable,
//! because nothing in the product wrote a seal. **PR-21 changed that**: the
//! manifest ceremony is in `privatization_seal.rs`, which drives a real seal and
//! a real unseal through the routes. The positive arm IS now asserted, there:
//! `a_sealed_plan_becomes_revertible_once_its_items_are_unsealed` seals a plan,
//! unseals every item through the key ceremony, and requires the revert to
//! succeed. A reader arriving here to check whether clause 10 is discharged
//! should read that test; this file is the other half. What this file still
//! measures is the
//! refusal's CONDITION — the same request accepted once the encryption row is
//! gone — against a stub ciphertext, which keeps the revert assertions
//! independent of the key ceremony's own correctness.

#[path = "privatization_fixture.rs"]
mod fx;

use epigraph_api::errors::ApiError;
use epigraph_db::repos::privatization::{ConflictPolicy, PrivatizationRepository};
use fx::viewer_fixture;
use sqlx::PgPool;
use uuid::Uuid;

/// A `restrict` round trip leaves `content`, `content_tsv` and `embedding`
/// byte-for-byte as they were — at BOTH ends, not only at the end.
///
/// # Why the apply is measured too
///
/// The clause is written about the round trip, and a round trip that mangled the
/// three columns on apply and restored them on revert would satisfy a
/// before/after comparison while leaving the corpus wrong for the whole time the
/// privatization was in force — which is precisely the window the operator cares
/// about. The three columns are therefore snapshotted at three points.
///
/// # Why `content_tsv` is compared as text and not as a boolean "still there"
///
/// `content_tsv` is `GENERATED ALWAYS` (migration 050). A statement that
/// rewrote `content` would regenerate it silently, so "it is non-null" proves
/// nothing; only the value can tell an untouched column from a re-derived one.
#[sqlx::test(migrations = "../../migrations")]
async fn a_restrict_round_trip_is_bit_identical_on_content_tsv_and_embedding(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;

    let parent = viewer_fixture::seed_public_claim(&pool, world.actor, "round trip parent").await;
    let child = viewer_fixture::seed_public_claim(&pool, world.actor, "round trip child").await;
    fx::derived_from(&pool, child, parent).await;
    fx::give_embedding(&pool, parent).await;
    fx::give_embedding(&pool, child).await;

    let before = fx::content_triple(&pool, parent).await;
    assert!(
        before.2.is_some() && !before.1.is_empty(),
        "CALIBRATION: the fixture must give the claim an embedding AND a tsvector, or the \
         bit-identity assertion is comparing two NULLs"
    );

    let (plan, _) = fx::create_plan(&pool, &world, &[parent]).await;
    let items = fx::items(&pool, plan).await;
    assert_eq!(
        items.len(),
        2,
        "CALIBRATION: the closure must reach the derived child, or the revert below un-applies \
         one row and the boundary-edge arm is never exercised"
    );

    let correlation = fx::dispatch(&pool, &world, plan, "applying").await;
    fx::run_apply(&scoped, &fx::apply_job(plan, world.actor, &correlation), 50)
        .await
        .expect("apply");
    assert_eq!(fx::plan_state(&pool, plan).await, "applied");
    assert_eq!(fx::tenancy(&pool, parent).await.0, "group");

    let during = fx::content_triple(&pool, parent).await;
    assert_eq!(
        before, during,
        "`restrict` must not touch content, content_tsv or embedding. FINAL-PLAN §6.5.4's \
         argument for retaining them is that they are three columns of the SAME row and RLS is \
         row-level, so the predicate that hides one hides all three atomically — an argument that \
         is only sound while the columns are untouched"
    );

    // The boundary edge between two now-private endpoints must be `group`.
    let edge_before_revert: (String, Uuid) = sqlx::query_as(
        "SELECT visibility::text, owner_group_id FROM edges \
          WHERE source_id = $1 AND target_id = $2",
    )
    .bind(child)
    .bind(parent)
    .fetch_one(&pool)
    .await
    .expect("read the boundary edge");
    assert_eq!(
        edge_before_revert,
        ("group".to_string(), world.target_group),
        "the endpoint meet must have narrowed the edge with its endpoints"
    );

    let revert_correlation = fx::dispatch(&pool, &world, plan, "reverting").await;
    fx::run_revert(
        &scoped,
        &fx::revert_job(plan, world.actor, &revert_correlation),
        50,
    )
    .await
    .expect("revert");

    assert_eq!(fx::plan_state(&pool, plan).await, "reverted");
    assert_eq!(
        fx::tenancy(&pool, parent).await.0,
        "public",
        "a `restrict` revert must restore the visibility the freeze captured. Migration 074's \
         `claims_block_widening` refuses group -> public unless the admin declassification \
         surface arms `epigraph.allow_declassify`, and this is that surface"
    );
    assert_eq!(fx::tenancy(&pool, child).await.0, "public");

    let after = fx::content_triple(&pool, parent).await;
    assert_eq!(
        before, after,
        "a `restrict` round trip must be bit-identical on content, content_tsv and embedding"
    );

    let edge_after: (String, Uuid) = sqlx::query_as(
        "SELECT visibility::text, owner_group_id FROM edges \
          WHERE source_id = $1 AND target_id = $2",
    )
    .bind(child)
    .bind(parent)
    .fetch_one(&pool)
    .await
    .expect("read the boundary edge");
    assert_eq!(
        edge_after.0, "public",
        "the boundary meet must RE-RUN on revert. Migration 072's propagation trigger carries \
         `NOT (e.visibility = 'group' AND m.v = 'public')` — it narrows an edge and refuses to \
         widen one — so without an explicit meet the reverted plan leaves its edges private \
         forever and reports itself undone"
    );

    let actions = fx::audit_actions(&pool, plan).await;
    assert!(
        actions.iter().any(|a| a == "item.apply") && actions.iter().any(|a| a == "item.revert"),
        "both directions must leave a per-item audit trail, got {actions:?}"
    );

    // THE AUDIT ROWS MUST RECORD THE TRANSITION, NOT JUST THE FACT OF ONE.
    // `GET /admin/privatization/audit` serves both columns verbatim, so a row
    // whose before and after are equal is a wrong value on a shipped read
    // surface — and it is what a single projection produces on the revert path,
    // because `privatization_plan_items.before_visibility` is the frozen
    // PRE-APPLY image and never moves.
    assert_eq!(
        fx::audit_pairs(&pool, plan, parent, "item.apply").await,
        vec![(Some("public".to_string()), Some("group".to_string()))],
        "the apply row must read public -> group"
    );
    assert_eq!(
        fx::audit_pairs(&pool, plan, parent, "item.revert").await,
        vec![(Some("group".to_string()), Some("public".to_string()))],
        "the revert row must read group -> public. Reusing the apply projection here would \
         record public -> public for an operation that went the other way"
    );
}

/// A revert restores only the rows that still carry THIS plan's tenancy stamp.
///
/// # The control, and why it is the fail-closed direction
///
/// `privatization_plan_items.before_visibility` is a SELECTION-time pre-image:
/// it is written once, by the freeze, and describes the row as it stood before
/// this plan touched it. That is the right value to write back to a row this
/// plan still owns, and the wrong value to write to a row some other decision
/// has since taken over — `privatization_one_active_per_group` is unique on
/// `target_group_id`, not per claim, so a second plan against a different group
/// is an ordinary thing to exist. `restore_claims_conn` therefore matches on
/// `visibility = 'group' AND owner_group_id = <this plan's target>` and leaves
/// everything else alone; this is the one statement in the subsystem that can
/// widen a row's tenancy, so "leave it alone" is the safe answer and the
/// selection-time value is not.
///
/// The positive direction is measured by the round-trip test above, so this one
/// can be exactly the negative.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_leaves_a_claim_another_decision_now_owns_alone(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;

    let stays = viewer_fixture::seed_public_claim(&pool, world.actor, "re-owned").await;
    let (plan, _) = fx::create_plan(&pool, &world, &[stays]).await;
    let correlation = fx::dispatch(&pool, &world, plan, "applying").await;
    fx::run_apply(&scoped, &fx::apply_job(plan, world.actor, &correlation), 50)
        .await
        .expect("apply");
    assert_eq!(
        fx::tenancy(&pool, stays).await,
        ("group".to_string(), world.target_group),
        "CALIBRATION: the apply must have stamped the claim, or the stamp check below is \
         trivially satisfied"
    );

    // AN INDEPENDENT DECISION takes the claim over: it now belongs to a
    // different group, and this plan's selection-time pre-image no longer
    // describes where it came from. Migration 074's widening guard does not see
    // this — group -> group is not a widening — so the stamp check is the
    // control, not the trigger.
    let (_, other_group) = viewer_fixture::seed_agent_with_group(&pool, "other-owner").await;
    sqlx::query("UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(stays)
        .bind(other_group)
        .execute(&pool)
        .await
        .expect("hand the claim to another group");

    let revert_correlation = fx::dispatch(&pool, &world, plan, "reverting").await;
    fx::run_revert(
        &scoped,
        &fx::revert_job(plan, world.actor, &revert_correlation),
        50,
    )
    .await
    .expect("revert");

    assert_eq!(fx::plan_state(&pool, plan).await, "reverted");
    assert_eq!(
        fx::tenancy(&pool, stays).await,
        ("group".to_string(), other_group),
        "the revert must leave a row this plan no longer owns exactly as it found it"
    );
    assert!(
        fx::audit_pairs(&pool, plan, stays, "item.revert")
            .await
            .is_empty(),
        "and it must not claim in the audit trail to have moved a row it did not move"
    );
    assert_eq!(
        fx::items(&pool, plan).await[0].2,
        "skipped",
        "nor in the item's state"
    );
}

/// A revert un-applies only the items this plan actually MOVED, not every item
/// it was frozen over.
///
/// # Why an item state has to mean "changed", not "looked at"
///
/// `restrict_claims_conn` carries an `IS DISTINCT FROM` guard so that
/// re-processing a committed batch fires no trigger and rewrites no derived
/// table. The same guard makes the statement a NO-OP on a row that is already in
/// the target group — which a plan frozen while that row was public will meet as
/// an ordinary matter, with no race:
/// `privatization_one_active_per_group` excludes only CONCURRENT running plans,
/// so two plans against the same group whose frozen sets overlap simply run one
/// after the other. `Direction::Revert` consumes items in `applied`, so if such
/// an item were marked `applied` the revert would write this plan's
/// selection-time pre-image — typically `public` — over a row this plan never
/// changed, with `epigraph.allow_declassify` armed. The item is marked `skipped`
/// instead, which is migration 080's own vocabulary for the difference.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_unapplies_only_the_items_this_plan_actually_moved(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;

    let shared = viewer_fixture::seed_public_claim(&pool, world.actor, "shared subject").await;

    // SECOND plan first: it is frozen while the claim is still public, so its
    // pre-image says `public`. Nothing about this is concurrent — it is simply
    // an older preview.
    let (second, _) = fx::create_plan(&pool, &world, &[shared]).await;
    let (first, _) = fx::create_plan(&pool, &world, &[shared]).await;

    let correlation = fx::dispatch(&pool, &world, first, "applying").await;
    fx::run_apply(
        &scoped,
        &fx::apply_job(first, world.actor, &correlation),
        50,
    )
    .await
    .expect("apply the first plan");
    assert_eq!(
        fx::tenancy(&pool, shared).await,
        ("group".to_string(), world.target_group),
        "CALIBRATION: the first plan must have moved the row"
    );

    let correlation = fx::dispatch(&pool, &world, second, "applying").await;
    fx::run_apply(
        &scoped,
        &fx::apply_job(second, world.actor, &correlation),
        50,
    )
    .await
    .expect("apply the second plan");
    let states: Vec<String> = fx::items(&pool, second)
        .await
        .into_iter()
        .map(|(_, _, s)| s)
        .collect();
    assert_eq!(
        states,
        vec!["skipped".to_string()],
        "the second plan changed nothing about this row, so its item must not say `applied`"
    );

    let correlation = fx::dispatch(&pool, &world, second, "reverting").await;
    fx::run_revert(
        &scoped,
        &fx::revert_job(second, world.actor, &correlation),
        50,
    )
    .await
    .expect("revert the second plan");
    assert_eq!(fx::plan_state(&pool, second).await, "reverted");
    assert_eq!(
        fx::tenancy(&pool, shared).await,
        ("group".to_string(), world.target_group),
        "reverting a plan that moved nothing must move nothing; the row is still where the FIRST \
         plan put it"
    );
    assert!(
        fx::audit_pairs(&pool, second, shared, "item.revert")
            .await
            .is_empty(),
        "and no revert audit row may claim otherwise"
    );
}

/// A revert restores a row only while this plan's own move is the newest
/// decision about it.
///
/// The claim is moved by one plan, published by its owner through the shipped
/// publicize, and moved again by a second plan against the same group. It then
/// stands exactly where the first plan put it, and it stands there by the
/// second plan's decision. Reverting the first plan must leave it and say so;
/// reverting the second puts it back.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_leaves_a_claim_a_later_plan_moved(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let claim = viewer_fixture::seed_public_claim(&pool, world.actor, "twice private").await;
    let here = ("group".to_string(), world.target_group);

    let (first, _) = fx::create_plan(&pool, &world, &[claim]).await;
    fx::run_plan(&pool, &world, &scoped, first, "applying").await;
    fx::publicize(&pool, &world, claim).await;
    let (second, _) = fx::create_plan(&pool, &world, &[claim]).await;
    fx::run_plan(&pool, &world, &scoped, second, "applying").await;
    assert_eq!(fx::items(&pool, second).await[0].2, "applied");
    assert_eq!(fx::tenancy(&pool, claim).await, here, "CALIBRATION");

    let output = fx::run_plan(&pool, &world, &scoped, first, "reverting").await;
    assert_eq!(
        fx::tenancy(&pool, claim).await,
        here,
        "the second plan's decision stands"
    );
    assert_eq!(fx::plan_state(&pool, first).await, "reverted");
    assert_eq!(output["skipped"]["decided_later"], 1, "{output}");
    assert_eq!(fx::items(&pool, first).await[0].2, "skipped");
    assert!(fx::audit_pairs(&pool, first, claim, "item.revert")
        .await
        .is_empty());
    assert_eq!(
        fx::audit_pairs(&pool, first, claim, "item.skip")
            .await
            .len(),
        1
    );

    let output = fx::run_plan(&pool, &world, &scoped, second, "reverting").await;
    assert_eq!(output["skipped"]["decided_later"], 0, "{output}");
    assert_eq!(
        fx::tenancy(&pool, claim).await.0,
        "public",
        "the plan that made the newest move can still be reverted"
    );
}

/// The newest decision need not be a plan's. The owner publishes the claim and
/// takes it back with the shipped acts, so it stands in the target group by the
/// owner's choice, and the revert leaves it there.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_leaves_a_claim_its_owner_took_back(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let claim = viewer_fixture::seed_public_claim(&pool, world.actor, "taken back").await;
    let control = viewer_fixture::seed_public_claim(&pool, world.actor, "untouched").await;
    let here = ("group".to_string(), world.target_group);

    let (plan, _) = fx::create_plan(&pool, &world, &[claim, control]).await;
    fx::run_plan(&pool, &world, &scoped, plan, "applying").await;
    fx::publicize(&pool, &world, claim).await;
    let outcome = fx::visibility_act(
        &pool,
        &world,
        "SELECT outcome FROM public.epigraph_narrow_claims($1::uuid[], 'group', 'test')",
        claim,
    )
    .await;
    assert_eq!(outcome, "narrowed", "CALIBRATION");
    assert_eq!(fx::tenancy(&pool, claim).await, here, "CALIBRATION");

    let output = fx::run_plan(&pool, &world, &scoped, plan, "reverting").await;
    assert_eq!(fx::tenancy(&pool, claim).await, here);
    assert_eq!(output["skipped"]["decided_later"], 1, "{output}");
    assert_eq!(
        fx::tenancy(&pool, control).await.0,
        "public",
        "the claim nobody else decided about goes back"
    );
}

/// A later plan that finds a claim already in the group covers it without
/// moving it, and that is a decision too: while that plan stands, an older
/// plan's revert leaves the claim. Reverting the covering plan first lifts it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_leaves_a_claim_a_later_plan_covers(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let here = ("group".to_string(), world.target_group);

    // Two rounds of the same history, reverted in the two possible orders.
    let mut rounds = Vec::new();
    for tag in ["older plan first", "covering plan first"] {
        let shared = viewer_fixture::seed_public_claim(&pool, world.actor, tag).await;
        let own = viewer_fixture::seed_public_claim(&pool, world.actor, &format!("{tag}, y")).await;
        let (first, _) = fx::create_plan(&pool, &world, &[shared]).await;
        fx::run_plan(&pool, &world, &scoped, first, "applying").await;
        let (second, _) = fx::create_plan(&pool, &world, &[shared, own]).await;
        let output = fx::run_plan(&pool, &world, &scoped, second, "applying").await;
        assert_eq!(output["skipped"]["already_in_target"], 1, "CALIBRATION");
        rounds.push((shared, own, first, second));
    }

    let (shared, own, first, second) = rounds[0];
    let output = fx::run_plan(&pool, &world, &scoped, first, "reverting").await;
    assert_eq!(output["skipped"]["decided_later"], 1, "{output}");
    assert_eq!(fx::tenancy(&pool, shared).await, here);
    fx::run_plan(&pool, &world, &scoped, second, "reverting").await;
    assert_eq!(fx::tenancy(&pool, own).await.0, "public");
    assert_eq!(
        fx::tenancy(&pool, shared).await,
        here,
        "a plan gives back only what it moved"
    );
    fx::publicize(&pool, &world, shared).await;

    let (shared, _, first, second) = rounds[1];
    fx::run_plan(&pool, &world, &scoped, second, "reverting").await;
    assert_eq!(fx::tenancy(&pool, shared).await, here, "CALIBRATION");
    let output = fx::run_plan(&pool, &world, &scoped, first, "reverting").await;
    assert_eq!(output["skipped"]["decided_later"], 0, "{output}");
    assert_eq!(fx::tenancy(&pool, shared).await.0, "public");
}

/// A covering plan counts until it is `reverted`, not only while it is
/// `applied`: a run that failed after it reached the claim, or one that ended
/// with drift, still covers it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_covering_plan_counts_until_it_is_reverted(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let here = ("group".to_string(), world.target_group);

    for state in ["failed", "applied_with_drift"] {
        let claim = viewer_fixture::seed_public_claim(&pool, world.actor, state).await;
        let (first, _) = fx::create_plan(&pool, &world, &[claim]).await;
        fx::run_plan(&pool, &world, &scoped, first, "applying").await;
        let (second, _) = fx::create_plan(&pool, &world, &[claim]).await;
        let output = fx::run_plan(&pool, &world, &scoped, second, "applying").await;
        assert_eq!(output["skipped"]["already_in_target"], 1, "CALIBRATION");
        sqlx::query("UPDATE privatization_plans SET state = $2 WHERE id = $1")
            .bind(second)
            .bind(state)
            .execute(&pool)
            .await
            .expect("end the covering plan in the other state");

        let output = fx::run_plan(&pool, &world, &scoped, first, "reverting").await;
        assert_eq!(output["skipped"]["decided_later"], 1, "{state}: {output}");
        assert_eq!(fx::tenancy(&pool, claim).await, here, "{state}");
    }
}

/// A share is a decision of its own. The claim is moved into a team by a plan,
/// set back into its author's own group with no record, as an operator's bulk
/// tool does, and shared with the team by its author through the shipped act.
/// The share is then the only record later than the plan's move.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_leaves_a_claim_its_owner_shared_with_the_team(pool: PgPool) {
    let home = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let world = team_beside(&pool, &home).await;
    let team = world.target_group;
    let claim = viewer_fixture::seed_public_claim(&pool, world.actor, "shared").await;

    let (plan, _) = fx::create_plan(&pool, &world, &[claim]).await;
    fx::run_plan(&pool, &world, &scoped, plan, "applying").await;
    assert_eq!(fx::tenancy(&pool, claim).await.1, team, "CALIBRATION");
    share_back(&pool, &home, team, claim).await;

    let output = fx::run_plan(&pool, &world, &scoped, plan, "reverting").await;
    assert_eq!(output["skipped"]["decided_later"], 1, "{output}");
    assert_eq!(fx::tenancy(&pool, claim).await, ("group".to_string(), team));
}

/// An act whose transaction overlaps the apply batch counts as later than the
/// batch's move.
///
/// The batch waits for the claim's row. The owner's transaction starts during
/// that wait, and publishes the claim and takes it back once the batch has
/// committed. Its events carry the time it STARTED,
/// which is before the batch wrote its record, so a record stamped with the
/// moment it was written would look like the newer of the two.
#[sqlx::test(migrations = "../../migrations")]
async fn an_act_that_overlaps_the_apply_counts_as_later(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let claim = viewer_fixture::seed_public_claim(&pool, world.actor, "overlap").await;
    let (plan, _) = fx::create_plan(&pool, &world, &[claim]).await;
    let correlation = fx::dispatch(&pool, &world, plan, "applying").await;
    let job = fx::apply_job(plan, world.actor, &correlation);

    let mut hold = pool.begin().await.expect("begin");
    sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR UPDATE")
        .bind(claim)
        .execute(&mut *hold)
        .await
        .expect("hold the row");
    let waits = async {
        for _ in 0..100 {
            let waits: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                                 WHERE datname = current_database() \
                                   AND (wait_event_type = 'Lock' OR wait_event = 'PgSleep'))",
            )
            .fetch_one(&pool)
            .await
            .expect("read the waits");
            if waits {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("CALIBRATION: the batch must be waiting for the row");
    };
    let (ended, batch_ended) = tokio::sync::oneshot::channel::<()>();
    let owner = async {
        waits.await;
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
        hold.commit().await.expect("release the row");
        batch_ended.await.expect("the batch");
        for (act, expected) in [
            (
                "epigraph_publicize_claims($1::uuid[], 'test')",
                "publicized",
            ),
            (
                "epigraph_narrow_claims($1::uuid[], 'group', 'test')",
                "narrowed",
            ),
        ] {
            let outcome: String = sqlx::query_scalar(&format!("SELECT outcome FROM public.{act}"))
                .bind(vec![claim])
                .fetch_one(&mut *tx)
                .await
                .expect("the act");
            assert_eq!(outcome, expected, "CALIBRATION: the plan's move came first");
        }
        tx.commit().await.expect("commit the acts");
    };
    let batch = async {
        let applied = fx::run_apply(&scoped, &job, 50).await;
        ended.send(()).expect("the owner's session is waiting");
        applied
    };
    let (applied, ()) = tokio::join!(batch, owner);
    applied.expect("the apply must run to its end");
    assert_eq!(fx::items(&pool, plan).await[0].2, "applied", "CALIBRATION");

    let output = fx::run_plan(&pool, &world, &scoped, plan, "reverting").await;
    assert_eq!(output["skipped"]["decided_later"], 1, "{output}");
    assert_eq!(
        fx::tenancy(&pool, claim).await,
        ("group".to_string(), world.target_group)
    );
}

/// Two acts whose transactions were both open before the plan ran, and that
/// decided and committed after it. The owner publishes the claim in one and
/// takes it back in the other. Their events carry times older than the plan's
/// move, and they are the newer decisions all the same.
///
/// The control was published before the plan ran: the plan's move is the newest
/// decision about it, so it goes back to public.
#[sqlx::test(migrations = "../../migrations")]
async fn acts_opened_before_the_plan_and_decided_after_it_count_as_later(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let claim = viewer_fixture::seed_public_claim(&pool, world.actor, "opened before").await;
    let control =
        viewer_fixture::seed_group_claim(&pool, world.actor, world.target_group, "before").await;
    fx::publicize(&pool, &world, control).await;

    let open = || async {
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
        tx
    };
    let mut publish = open().await;
    let mut take_back = open().await;

    let (plan, _) = fx::create_plan(&pool, &world, &[claim, control]).await;
    fx::run_plan(&pool, &world, &scoped, plan, "applying").await;

    for (tx, act, expected) in [
        (
            &mut publish,
            "epigraph_publicize_claims($1::uuid[], 'test')",
            "publicized",
        ),
        (
            &mut take_back,
            "epigraph_narrow_claims($1::uuid[], 'group', 'test')",
            "narrowed",
        ),
    ] {
        let outcome: String = sqlx::query_scalar(&format!("SELECT outcome FROM public.{act}"))
            .bind(vec![claim])
            .fetch_one(&mut **tx)
            .await
            .expect("the act");
        assert_eq!(outcome, expected, "CALIBRATION");
        sqlx::query("COMMIT")
            .execute(&mut **tx)
            .await
            .expect("commit the act");
    }
    let older: bool = sqlx::query_scalar(
        "SELECT bool_and(e.created_at < a.created_at) \
           FROM security_events e, privatization_audit a \
          WHERE a.plan_id = $1 AND a.entity_id = $2 AND a.action = 'item.apply' \
            AND e.event_type IN ('claim.publicized', 'claim.narrowed') \
            AND e.details -> 'claim_ids' @> jsonb_build_array($2::uuid)",
    )
    .bind(plan)
    .bind(claim)
    .fetch_one(&pool)
    .await
    .expect("read the times");
    assert!(older, "CALIBRATION: both events are dated before the move");

    let output = fx::run_plan(&pool, &world, &scoped, plan, "reverting").await;
    assert_eq!(output["skipped"]["decided_later"], 1, "{output}");
    assert_eq!(
        fx::tenancy(&pool, claim).await,
        ("group".to_string(), world.target_group),
        "the claim its owner took back stays private"
    );
    assert_eq!(fx::tenancy(&pool, control).await.0, "public");
}

/// An event written before migration 547 has no number. It is compared by time:
/// an act before the plan leaves the claim revertible, one after it does not.
#[sqlx::test(migrations = "../../migrations")]
async fn an_event_without_a_number_is_compared_by_time(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let later = viewer_fixture::seed_public_claim(&pool, world.actor, "act after").await;
    let earlier =
        viewer_fixture::seed_group_claim(&pool, world.actor, world.target_group, "before").await;
    sqlx::query("ALTER TABLE security_events DISABLE TRIGGER security_events_visibility_act_order")
        .execute(&pool)
        .await
        .expect("write events as before 547");
    fx::publicize(&pool, &world, earlier).await;
    let (plan, _) = fx::create_plan(&pool, &world, &[later, earlier]).await;
    fx::run_plan(&pool, &world, &scoped, plan, "applying").await;
    fx::publicize(&pool, &world, later).await;
    let narrow = "SELECT outcome FROM public.epigraph_narrow_claims($1::uuid[], 'group', 'test')";
    assert_eq!(
        fx::visibility_act(&pool, &world, narrow, later).await,
        "narrowed",
        "CALIBRATION"
    );
    let numbered: i64 =
        sqlx::query_scalar("SELECT count(*) FROM security_events WHERE details ? 'audit_order'")
            .fetch_one(&pool)
            .await
            .expect("count");
    assert_eq!(numbered, 0, "CALIBRATION");

    let output = fx::run_plan(&pool, &world, &scoped, plan, "reverting").await;
    assert_eq!(output["skipped"]["decided_later"], 1, "{output}");
    assert_eq!(fx::tenancy(&pool, later).await.0, "group");
    assert_eq!(fx::tenancy(&pool, earlier).await.0, "public");
}

/// A `restrict` revert that would publish a claim encrypted since the apply is
/// refused by the database, and the plan ends with the reason instead of being
/// tried again. Once the claim is unsealed the same plan reverts.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_that_meets_a_sealed_claim_ends_and_can_run_again(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let claim = viewer_fixture::seed_public_claim(&pool, world.actor, "sealed since").await;
    let (plan, _) = fx::create_plan(&pool, &world, &[claim]).await;
    fx::run_plan(&pool, &world, &scoped, plan, "applying").await;
    fx::encrypt_claim(&pool, claim, world.target_group).await;

    let correlation = fx::dispatch(&pool, &world, plan, "reverting").await;
    let refused = fx::run_revert(
        &scoped,
        &fx::revert_job(plan, world.actor, &correlation),
        50,
    )
    .await
    .expect_err("the sealed claim is not published");
    assert!(
        matches!(&refused, epigraph_jobs::JobError::PermanentFailure { message }
                 if message.contains("PRV02")),
        "{refused:?}"
    );
    assert_eq!(fx::plan_state(&pool, plan).await, "failed");
    assert_eq!(fx::tenancy(&pool, claim).await.0, "group");

    sqlx::query("DELETE FROM claim_encryption WHERE claim_id = $1")
        .bind(claim)
        .execute(&pool)
        .await
        .expect("unseal");
    fx::run_plan(&pool, &world, &scoped, plan, "reverting").await;
    assert_eq!(fx::plan_state(&pool, plan).await, "reverted");
    assert_eq!(fx::tenancy(&pool, claim).await.0, "public");
}

/// A revert gives back the links of an analysis that concludes on a moved claim,
/// also the one to a conclusion the plan never touched.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_gives_back_the_links_of_an_analysis_of_its_claims(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let moved = viewer_fixture::seed_public_claim(&pool, world.actor, "moved").await;
    let other = viewer_fixture::seed_public_claim(&pool, world.actor, "other").await;
    let analysis: Uuid = sqlx::query_scalar(
        "INSERT INTO analyses (analysis_type, method_description, agent_id, concluded_claim_ids) \
         VALUES ('t', 'x', $1, $2) RETURNING id",
    )
    .bind(world.actor)
    .bind(vec![moved, other])
    .fetch_one(&pool)
    .await
    .expect("seed the analysis");
    let edge: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'analysis', $2, 'claim', 'concludes') RETURNING id",
    )
    .bind(analysis)
    .bind(other)
    .fetch_one(&pool)
    .await
    .expect("seed the link");
    let of = || async {
        sqlx::query_as::<_, (String, Uuid)>(
            "SELECT visibility::text, owner_group_id FROM edges WHERE id = $1",
        )
        .bind(edge)
        .fetch_one(&pool)
        .await
        .expect("read the link")
    };
    let before = of().await;
    assert_eq!(before.0, "public", "CALIBRATION");

    let (plan, _) = fx::create_plan(&pool, &world, &[moved]).await;
    fx::run_plan(&pool, &world, &scoped, plan, "applying").await;
    assert_eq!(
        of().await,
        ("group".to_string(), world.target_group),
        "the analysis is private now, and so is its link"
    );
    fx::run_plan(&pool, &world, &scoped, plan, "reverting").await;
    assert_eq!(of().await, before);
}

async fn link(pool: &PgPool, source: Uuid, target: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'supports') RETURNING id",
    )
    .bind(source)
    .bind(target)
    .fetch_one(pool)
    .await
    .expect("write the link")
}

async fn link_pair(pool: &PgPool, edge: Uuid) -> (String, Uuid) {
    sqlx::query_as("SELECT visibility::text, owner_group_id FROM edges WHERE id = $1")
        .bind(edge)
        .fetch_one(pool)
        .await
        .expect("read the link")
}

/// A public claim of a team the plan's admin does not write for: `(claim, team)`.
async fn another_teams_claim(pool: &PgPool) -> (Uuid, Uuid) {
    let (admin, _) = viewer_fixture::seed_human_operator(pool, "546-another").await;
    let team = viewer_fixture::verb_team_group(pool, &format!("546 {admin}"), admin).await;
    let claim = viewer_fixture::seed_public_claim(pool, admin, "another team's claim").await;
    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
        .bind(claim)
        .bind(team)
        .execute(pool)
        .await
        .expect("give the claim to its team");
    (claim, team)
}

/// An apply that passes a claim over leaves its links as they are.
#[sqlx::test(migrations = "../../migrations")]
async fn an_apply_leaves_the_links_of_a_claim_it_passed_over(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let (source, _) = another_teams_claim(&pool).await;
    let draft =
        viewer_fixture::seed_group_claim(&pool, world.actor, world.target_group, "draft").await;
    let edge = link(&pool, source, draft).await;
    let held = ("group".to_string(), world.target_group);

    let (plan, _) = fx::create_plan(&pool, &world, &[draft]).await;
    fx::publicize(&pool, &world, draft).await;
    assert_eq!(link_pair(&pool, edge).await, held, "CALIBRATION");
    let output = fx::run_plan(&pool, &world, &scoped, plan, "applying").await;
    assert_eq!(output["skipped"]["changed_since_preview"], 1, "{output}");
    assert_eq!(fx::tenancy(&pool, draft).await.0, "public", "CALIBRATION");
    assert_eq!(link_pair(&pool, edge).await, held);
}

/// So does a revert.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_leaves_the_links_of_a_claim_it_passed_over(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let (source, _) = another_teams_claim(&pool).await;
    let claim = viewer_fixture::seed_public_claim(&pool, world.actor, "claim").await;
    // Public when the plan moved the claim, so the record is there: it is the
    // claim standing by a later decision that keeps the link.
    let edge = link(&pool, source, claim).await;
    let held = ("group".to_string(), world.target_group);

    let (plan, _) = fx::create_plan(&pool, &world, &[claim]).await;
    fx::run_plan(&pool, &world, &scoped, plan, "applying").await;
    fx::publicize(&pool, &world, claim).await;
    assert_eq!(link_pair(&pool, edge).await, held, "CALIBRATION");
    let output = fx::run_plan(&pool, &world, &scoped, plan, "reverting").await;
    assert_eq!(output["skipped"]["left_target"], 1, "{output}");
    assert_eq!(link_pair(&pool, edge).await, held);
}

/// A revert that puts a claim back makes public the links the plan found public,
/// and the links of its own team. Another team's link that was not public when
/// the plan ran, or was stated since, keeps the pair it has. The record is the
/// plan's: what an earlier plan found public says nothing for this one.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_gives_back_the_links_the_plan_found_public(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let (source, team) = another_teams_claim(&pool).await;
    let draft =
        viewer_fixture::seed_group_claim(&pool, world.actor, world.target_group, "draft").await;
    let own = viewer_fixture::seed_group_claim(&pool, world.actor, world.target_group, "own").await;
    let held = ("group".to_string(), world.target_group);
    let not_public = link(&pool, source, draft).await;
    fx::publicize(&pool, &world, own).await;
    fx::publicize(&pool, &world, draft).await;
    let public = link(&pool, source, draft).await;
    assert_eq!(link_pair(&pool, not_public).await, held, "CALIBRATION");
    let theirs = ("public".to_string(), team);
    assert_eq!(link_pair(&pool, public).await, theirs, "CALIBRATION");

    let (plan, _) = fx::create_plan(&pool, &world, &[draft]).await;
    fx::run_plan(&pool, &world, &scoped, plan, "applying").await;
    let since = link(&pool, source, draft).await;
    let own_since = link(&pool, own, draft).await;
    for e in [not_public, public, since, own_since] {
        assert_eq!(link_pair(&pool, e).await, held, "CALIBRATION");
    }
    fx::run_plan(&pool, &world, &scoped, plan, "reverting").await;
    assert_eq!(fx::tenancy(&pool, draft).await.0, "public", "CALIBRATION");
    assert_eq!(link_pair(&pool, public).await, theirs);
    assert_eq!(
        link_pair(&pool, own_since).await,
        ("public".to_string(), world.target_group)
    );
    for e in [not_public, since] {
        assert_eq!(link_pair(&pool, e).await, held);
    }
    assert_eq!(
        fx::audit_pairs(&pool, plan, public, "edge.apply").await,
        [(Some("public".to_string()), Some("group".to_string()))]
    );
    assert!(fx::audit_pairs(&pool, plan, not_public, "edge.apply")
        .await
        .is_empty());

    // The owner takes the claim back and publishes it: the link stays private,
    // and a second plan over the claim gives back no more than it found.
    let outcome = fx::visibility_act(
        &pool,
        &world,
        "SELECT outcome FROM public.epigraph_narrow_claims($1::uuid[], 'group', 'test')",
        draft,
    )
    .await;
    assert_eq!(outcome, "narrowed", "CALIBRATION");
    fx::publicize(&pool, &world, draft).await;
    assert_eq!(link_pair(&pool, public).await, held, "CALIBRATION");
    let (second, _) = fx::create_plan(&pool, &world, &[draft]).await;
    fx::run_plan(&pool, &world, &scoped, second, "applying").await;
    fx::run_plan(&pool, &world, &scoped, second, "reverting").await;
    assert_eq!(fx::tenancy(&pool, draft).await.0, "public", "CALIBRATION");
    assert_eq!(link_pair(&pool, public).await, held);
}

/// A team with the members of `home`'s group, so a share with it costs nobody
/// their access; and `home`'s actor working for it.
async fn team_beside(pool: &PgPool, home: &fx::World) -> fx::World {
    let team = Uuid::new_v4();
    let key: Vec<u8> = team.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind, created_at) \
         VALUES ($1, 'team ' || $1::text, 'did:epigraph:test-team:' || $1::text, $2, 'team', \
                 now() - interval '48 hours')",
    )
    .bind(team)
    .bind(&key)
    .execute(pool)
    .await
    .expect("seed the team");
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         SELECT $1, m.agent_id, ''::bytea, 0, 'admin' FROM group_memberships m \
          WHERE m.group_id = $2",
    )
    .bind(team)
    .bind(home.target_group)
    .execute(pool)
    .await
    .expect("seed the team's members");
    fx::World {
        actor: home.actor,
        target_group: team,
    }
}

/// Re-own `claim` to `home`'s group without a record, then share it with `team`.
async fn share_back(pool: &PgPool, home: &fx::World, team: Uuid, claim: Uuid) {
    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
        .bind(claim)
        .bind(home.target_group)
        .execute(pool)
        .await
        .expect("re-own without a record");
    let share = format!(
        "SELECT outcome FROM public.epigraph_share_claims_with_team($1::uuid[], '{team}', 'test')"
    );
    let outcome = fx::visibility_act(pool, home, &share, claim).await;
    assert_eq!(outcome, "shared", "CALIBRATION");
    assert_eq!(fx::tenancy(pool, claim).await.1, team, "CALIBRATION");
}

/// A public link between another team's claim and a claim of a team of its own,
/// and one plan for each end, each for a group of its own.
struct Held {
    edge: Uuid,
    source: Uuid,
    target: Uuid,
    public: (String, Uuid),
    /// Whoever keeps the source private, and the target; the target is theirs.
    worlds: [fx::World; 2],
}

async fn held_by_two(pool: &PgPool) -> Held {
    let worlds = [fx::World::seed(pool).await, fx::World::seed(pool).await];
    let (source, team) = another_teams_claim(pool).await;
    let target =
        viewer_fixture::seed_group_claim(pool, worlds[1].actor, worlds[1].target_group, "end")
            .await;
    fx::publicize(pool, &worlds[1], target).await;
    let edge = link(pool, source, target).await;
    let public = ("public".to_string(), team);
    assert_eq!(link_pair(pool, edge).await, public, "CALIBRATION");
    Held {
        edge,
        source,
        target,
        public,
        worlds,
    }
}

/// Apply a plan over `claim` for `world`'s group; the plan.
async fn hold(
    pool: &PgPool,
    scoped: &std::sync::Arc<epigraph_db::ScopedPool>,
    world: &fx::World,
    claim: Uuid,
) -> Uuid {
    let (plan, _) = fx::create_plan(pool, world, &[claim]).await;
    fx::run_plan(pool, world, scoped, plan, "applying").await;
    assert_eq!(
        fx::tenancy(pool, claim).await,
        ("group".to_string(), world.target_group),
        "CALIBRATION"
    );
    plan
}

/// Two plans each keep one end of a link private. The link stays private while
/// either stands and is public again with the last one, in every order of
/// applying and of reverting them.
#[sqlx::test(migrations = "../../migrations")]
async fn the_last_of_two_plans_gives_the_link_back(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    for apply_order in [[0, 1], [1, 0]] {
        for revert_order in [[0, 1], [1, 0]] {
            let case = format!("applied {apply_order:?}, reverted {revert_order:?}");
            let h = held_by_two(&pool).await;
            let ends = [h.source, h.target];
            let mut plans = [Uuid::nil(); 2];
            for i in apply_order {
                plans[i] = hold(&pool, &scoped, &h.worlds[i], ends[i]).await;
            }
            let [first, last] = revert_order;
            fx::run_plan(&pool, &h.worlds[first], &scoped, plans[first], "reverting").await;
            assert_eq!(fx::tenancy(&pool, ends[first]).await.0, "public", "{case}");
            assert_eq!(
                link_pair(&pool, h.edge).await,
                ("group".to_string(), h.worlds[last].target_group),
                "one plan still stands: {case}"
            );
            fx::run_plan(&pool, &h.worlds[last], &scoped, plans[last], "reverting").await;
            assert_eq!(fx::tenancy(&pool, ends[last]).await.0, "public", "{case}");
            assert_eq!(link_pair(&pool, h.edge).await, h.public, "{case}");
            for (plan, before) in [
                (plans[apply_order[0]], "public"),
                (plans[apply_order[1]], "group"),
            ] {
                assert_eq!(
                    fx::audit_pairs(&pool, plan, h.edge, "edge.apply").await,
                    [(Some(before.to_string()), Some("group".to_string()))],
                    "{case}"
                );
            }
        }
    }
}

/// The record goes on from plan to plan: a third one takes an end that the
/// first has given back, while the second still stands.
#[sqlx::test(migrations = "../../migrations")]
async fn the_last_of_three_plans_gives_the_link_back(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    for last in ["second", "third"] {
        let h = held_by_two(&pool).await;
        let first = hold(&pool, &scoped, &h.worlds[0], h.source).await;
        let second = hold(&pool, &scoped, &h.worlds[1], h.target).await;
        fx::run_plan(&pool, &h.worlds[0], &scoped, first, "reverting").await;
        let other = fx::World::seed(&pool).await;
        let third = hold(&pool, &scoped, &other, h.source).await;
        let mut left = [(&h.worlds[1], second), (&other, third)];
        if last == "second" {
            left.reverse();
        }
        for (i, (world, plan)) in left.into_iter().enumerate() {
            assert_eq!(link_pair(&pool, h.edge).await.0, "group", "{last}, {i}");
            fx::run_plan(&pool, world, &scoped, plan, "reverting").await;
        }
        assert_eq!(link_pair(&pool, h.edge).await, h.public, "{last}");
    }
}

/// The owner of one end takes it back and publishes it again while a plan keeps
/// the other end private. That was the owner's own decision about the link, so
/// neither that plan's revert nor a later plan's makes the link public.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_its_owner_took_back_between_two_plans_stays_private(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    for later_plan in [false, true] {
        let h = held_by_two(&pool).await;
        let first = hold(&pool, &scoped, &h.worlds[0], h.source).await;
        let outcome = fx::visibility_act(
            &pool,
            &h.worlds[1],
            "SELECT outcome FROM public.epigraph_narrow_claims($1::uuid[], 'group', 'test')",
            h.target,
        )
        .await;
        assert_eq!(outcome, "narrowed", "CALIBRATION");
        fx::publicize(&pool, &h.worlds[1], h.target).await;
        let second = if later_plan {
            Some(hold(&pool, &scoped, &h.worlds[1], h.target).await)
        } else {
            None
        };
        fx::run_plan(&pool, &h.worlds[0], &scoped, first, "reverting").await;
        if let Some(plan) = second {
            fx::run_plan(&pool, &h.worlds[1], &scoped, plan, "reverting").await;
        }
        for end in [h.source, h.target] {
            assert_eq!(fx::tenancy(&pool, end).await.0, "public", "CALIBRATION");
        }
        assert_eq!(link_pair(&pool, h.edge).await.0, "group", "{later_plan}");
    }
}

/// A plan that no longer keeps an end private hands its record to no later one:
/// not after a publish that left the link private, and not once it is reverted,
/// also when its end has since become private to the same group without it, and
/// not when an operator made the end public by hand.
#[sqlx::test(migrations = "../../migrations")]
async fn a_plan_records_only_what_another_plan_still_keeps_private(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    for ended in [
        "published",
        "published and hidden",
        "made public",
        "reverted",
    ] {
        let h = held_by_two(&pool).await;
        let first = hold(&pool, &scoped, &h.worlds[1], h.target).await;
        if ended.starts_with("published") {
            fx::publicize(&pool, &h.worlds[1], h.target).await;
        } else if ended == "made public" {
            let mut tx = pool.begin().await.expect("begin");
            sqlx::query("SELECT set_config('epigraph.allow_declassify', 'yes', true)")
                .execute(&mut *tx)
                .await
                .expect("allow it");
            sqlx::query("UPDATE claims SET visibility = 'public' WHERE id = $1")
                .bind(h.target)
                .execute(&mut *tx)
                .await
                .expect("make the end public by hand");
            tx.commit().await.expect("commit");
        } else {
            fx::run_plan(&pool, &h.worlds[1], &scoped, first, "reverting").await;
            assert_eq!(link_pair(&pool, h.edge).await, h.public, "CALIBRATION");
        }
        if ["published and hidden", "reverted"].contains(&ended) {
            sqlx::query(
                "UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = $1",
            )
            .bind(h.target)
            .bind(h.worlds[1].target_group)
            .execute(&pool)
            .await
            .expect("make the end private without a plan");
        }
        assert_eq!(link_pair(&pool, h.edge).await.0, "group", "CALIBRATION");
        let second = hold(&pool, &scoped, &h.worlds[0], h.source).await;
        let recorded = fx::audit_pairs(&pool, second, h.edge, "edge.apply").await;
        assert!(recorded.is_empty(), "{ended}: {recorded:?}");
        fx::run_plan(&pool, &h.worlds[0], &scoped, second, "reverting").await;
        let source = fx::tenancy(&pool, h.source).await;
        assert_eq!(source.0, "public", "CALIBRATION");
        assert_eq!(link_pair(&pool, h.edge).await.0, "group", "{ended}");
    }
}

/// A plan's move of an end stops holding the link once a later decision about
/// that end is made, also when the end is then private to the same group again:
/// the plans that come after found the link private and give back no more than
/// that. A plan that only found the end already in its group decides nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_later_decision_about_an_end_ends_an_older_plans_hold(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    let mut found = Vec::new();
    let mut wanted = Vec::new();
    for case in ["published", "shared", "reassigned", "unrecorded", "covered"] {
        for source_first in [false, true] {
            let h = held_by_two(&pool).await;
            let [other, home] = &h.worlds;
            let team = team_beside(&pool, home).await;
            let world = if case == "shared" { &team } else { home };
            let older = hold(&pool, &scoped, world, h.target).await;
            let mut plans = Vec::new();
            match case {
                "published" => {
                    fx::publicize(&pool, home, h.target).await;
                    plans.push(hold(&pool, &scoped, home, h.target).await);
                }
                "unrecorded" => {
                    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
                        .bind(h.target)
                        .bind(team.target_group)
                        .execute(&pool)
                        .await
                        .expect("re-own without a record");
                }
                "shared" => share_back(&pool, home, team.target_group, h.target).await,
                "reassigned" => {
                    hold_from_a_plan(&pool, &scoped, &team, h.target).await;
                    fx::publicize(&pool, &team, h.target).await;
                    plans.push(hold(&pool, &scoped, home, h.target).await);
                }
                _ => {
                    plans.push(hold(&pool, &scoped, home, h.target).await);
                    plans.push(older);
                }
            }
            let source = hold(&pool, &scoped, other, h.source).await;
            if source_first {
                fx::run_plan(&pool, other, &scoped, source, "reverting").await;
            }
            for plan in plans {
                fx::run_plan(&pool, home, &scoped, plan, "reverting").await;
            }
            if ["shared", "unrecorded"].contains(&case) {
                fx::publicize(&pool, &team, h.target).await;
            }
            if !source_first {
                fx::run_plan(&pool, other, &scoped, source, "reverting").await;
            }
            for end in [h.source, h.target] {
                let now = fx::tenancy(&pool, end).await;
                assert_eq!(now.0, "public", "CALIBRATION: {case}");
            }
            found.push((case, source_first, link_pair(&pool, h.edge).await.0));
            let end = if case == "covered" { "public" } else { "group" };
            wanted.push((case, source_first, end.to_string()));
        }
    }
    assert_eq!(found, wanted);
}

/// A claim that `world`'s group owns, and publishes with its own act.
async fn published_claim(pool: &PgPool, world: &fx::World, text: &str) -> Uuid {
    let claim = viewer_fixture::seed_group_claim(pool, world.actor, world.target_group, text).await;
    fx::publicize(pool, world, claim).await;
    claim
}

async fn take_back(pool: &PgPool, world: &fx::World, claim: Uuid) {
    let narrow = "SELECT outcome FROM public.epigraph_narrow_claims($1::uuid[], 'group', 'test')";
    let outcome = fx::visibility_act(pool, world, narrow, claim).await;
    assert_eq!(outcome, "narrowed", "CALIBRATION");
}

/// The team that owns a link takes its own claim back and publishes it again
/// around a third team's plan on the other end. Without the plan its publish
/// makes the link public, so with it the link is public once the plan is
/// reverted, wherever the two acts fall. The link the other way is the other
/// team's: this team's publish does not give it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_team_that_publishes_its_claim_again_gets_its_link_back(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    let team = fx::World::seed(&pool).await;
    let other = fx::World::seed(&pool).await;
    let holder = fx::World::seed(&pool).await;
    let mut found = Vec::new();
    for case in [
        "plan, take back, publish, revert",
        "take back, plan, publish, revert",
        "plan, take back, revert, publish",
        "take back, plan, revert, publish",
    ] {
        let source = published_claim(&pool, &team, &format!("source: {case}")).await;
        let target = published_claim(&pool, &other, &format!("target: {case}")).await;
        let theirs = link(&pool, source, target).await;
        let others = link(&pool, target, source).await;
        let mut plan = None;
        for step in case.split(", ") {
            match step {
                "plan" => plan = Some(hold(&pool, &scoped, &holder, target).await),
                "take back" => take_back(&pool, &team, source).await,
                "publish" => fx::publicize(&pool, &team, source).await,
                _ => {
                    let plan = plan.expect("the plan comes first");
                    fx::run_plan(&pool, &holder, &scoped, plan, "reverting").await;
                }
            }
        }
        found.push((
            case,
            link_pair(&pool, theirs).await,
            link_pair(&pool, others).await.0,
        ));
    }
    for (case, theirs, others) in found {
        let public = ("public".to_string(), team.target_group);
        assert_eq!((theirs, others), (public, "group".to_string()), "{case}");
    }
}

/// The same with a second plan, on the published claim: both plans give the
/// link back, so the one reverted last does, in either order. And for a team
/// that owns both claims, whichever of them it publishes again.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_published_under_a_plan_comes_back_in_any_order(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    let team = fx::World::seed(&pool).await;
    let holders = [fx::World::seed(&pool).await, fx::World::seed(&pool).await];
    let mut found = Vec::new();
    for own_target in [false, true] {
        for taken_first in [false, true] {
            for revert_order in [[0, 1], [1, 0]] {
                let case = (own_target, taken_first, revert_order);
                let source = published_claim(&pool, &team, &format!("source {case:?}")).await;
                let owner = if own_target { &team } else { &holders[0] };
                let target = published_claim(&pool, owner, &format!("target {case:?}")).await;
                let edge = link(&pool, source, target).await;
                // The team publishes `again` while the first plan holds `held`.
                let (again, held) = if own_target {
                    (target, source)
                } else {
                    (source, target)
                };
                if taken_first {
                    take_back(&pool, &team, again).await;
                }
                let first = hold(&pool, &scoped, &holders[0], held).await;
                if !taken_first {
                    take_back(&pool, &team, again).await;
                }
                fx::publicize(&pool, &team, again).await;
                let second = hold(&pool, &scoped, &holders[1], again).await;
                for i in revert_order {
                    let kept = link_pair(&pool, edge).await.0;
                    assert_eq!(kept, "group", "{case:?}");
                    let plan = [first, second][i];
                    fx::run_plan(&pool, &holders[i], &scoped, plan, "reverting").await;
                }
                found.push((case, link_pair(&pool, edge).await));
            }
        }
    }
    for (case, pair) in found {
        let public = ("public".to_string(), team.target_group);
        assert_eq!(pair, public, "{case:?}");
    }
}

/// [`hold`] for a claim another group already keeps private, which `world`'s
/// admin also administers.
async fn hold_from_a_plan(
    pool: &PgPool,
    scoped: &std::sync::Arc<epigraph_db::ScopedPool>,
    world: &fx::World,
    claim: Uuid,
) -> Uuid {
    let (plan, _) = fx::create_plan(pool, world, &[claim]).await;
    sqlx::query("UPDATE privatization_plans SET on_conflict = 'reassign' WHERE id = $1")
        .bind(plan)
        .execute(pool)
        .await
        .expect("let the plan move another group's claim");
    fx::run_plan(pool, world, scoped, plan, "applying").await;
    let now = fx::tenancy(pool, claim).await;
    assert_eq!(
        now,
        ("group".to_string(), world.target_group),
        "CALIBRATION"
    );
    plan
}

/// Two plans, one after the other, hold the source, and the target's team takes
/// the target back and publishes it again. That gives the link only when the
/// target's team is the one that owns the source once both plans are undone;
/// the group the first plan moved the source to has no say in it. In every
/// order of the reverts.
#[sqlx::test(migrations = "../../migrations")]
async fn a_publish_counts_only_for_the_team_that_gets_the_source_back(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    let owner = fx::World::seed(&pool).await;
    let first = fx::World::seed(&pool).await;
    let second = team_beside(&pool, &first).await;
    let third = fx::World::seed(&pool).await;
    let mut found = Vec::new();
    let mut wanted = Vec::new();
    for own_target in [false, true] {
        for back_before_second in [false, true] {
            for third_at in 0..3 {
                let case = (own_target, back_before_second, third_at);
                let teller = if own_target { &owner } else { &first };
                let source = published_claim(&pool, &owner, &format!("source {case:?}")).await;
                let target = published_claim(&pool, teller, &format!("target {case:?}")).await;
                let edge = link(&pool, source, target).await;
                assert_eq!(link_pair(&pool, edge).await.0, "public", "CALIBRATION");

                let one = hold(&pool, &scoped, &first, source).await;
                if back_before_second {
                    take_back(&pool, teller, target).await;
                }
                let two = hold_from_a_plan(&pool, &scoped, &second, source).await;
                if !back_before_second {
                    take_back(&pool, teller, target).await;
                }
                fx::publicize(&pool, teller, target).await;
                let three = hold(&pool, &scoped, &third, target).await;

                let mut reverts = vec![(&second, two), (&first, one)];
                reverts.insert(third_at, (&third, three));
                for (world, plan) in reverts {
                    fx::run_plan(&pool, world, &scoped, plan, "reverting").await;
                }
                for (end, team) in [(source, &owner), (target, teller)] {
                    let now = fx::tenancy(&pool, end).await;
                    let back = ("public".to_string(), team.target_group);
                    assert_eq!(now, back, "CALIBRATION: {case:?}");
                }
                found.push((case, link_pair(&pool, edge).await.0));
                let end = if own_target { "public" } else { "group" };
                wanted.push((case, end.to_string()));
            }
        }
    }
    assert_eq!(found, wanted);
}

/// The target's team publishes the target while a plan holds the source, and the
/// target then becomes the link's own team's by an operator's hand. That team did
/// not publish it, so the revert leaves the link as it was. When it did, the
/// revert gives the link, unless the act says for no team that it published.
#[sqlx::test(migrations = "../../migrations")]
async fn a_publish_counts_for_the_team_it_was_for(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    let team = fx::World::seed(&pool).await;
    let other = fx::World::seed(&pool).await;
    let holder = fx::World::seed(&pool).await;
    let mut found = Vec::new();
    for (case, publisher) in [
        ("another team's, then re-owned", &other),
        ("its own", &team),
        ("its own, and the act names no team", &team),
    ] {
        let source = published_claim(&pool, &team, &format!("source: {case}")).await;
        let target = published_claim(&pool, publisher, &format!("target: {case}")).await;
        let edge = link(&pool, source, target).await;
        take_back(&pool, publisher, target).await;
        let plan = hold(&pool, &scoped, &holder, source).await;
        fx::publicize(&pool, publisher, target).await;
        sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
            .bind(target)
            .bind(team.target_group)
            .execute(&pool)
            .await
            .expect("re-own without a record");
        if case.ends_with("no team") {
            let mut tx = pool.begin().await.expect("begin");
            sqlx::query("SET LOCAL session_replication_role = replica")
                .execute(&mut *tx)
                .await
                .expect("triggers off");
            sqlx::query("UPDATE security_events SET details = details - 'owner_group_ids'")
                .execute(&mut *tx)
                .await
                .expect("an act without its teams");
            tx.commit().await.expect("commit");
        }
        fx::run_plan(&pool, &holder, &scoped, plan, "reverting").await;
        for end in [source, target] {
            let public = ("public".to_string(), team.target_group);
            assert_eq!(fx::tenancy(&pool, end).await, public, "CALIBRATION: {case}");
        }
        found.push((case, link_pair(&pool, edge).await.0));
    }
    let ends: Vec<&str> = found.iter().map(|(_, end)| end.as_str()).collect();
    assert_eq!(ends, ["group", "public", "group"], "{found:?}");
}

/// The first plan's group publishes the source it holds, so the source is that
/// group's from then on, and a second plan takes it from there. Now a publish of
/// the target gives the link when it is that group's, and not when it is the
/// first owner's. In every order of the reverts.
#[sqlx::test(migrations = "../../migrations")]
async fn a_group_that_published_the_source_is_the_team_whose_publish_counts(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    let owner = fx::World::seed(&pool).await;
    let first = fx::World::seed(&pool).await;
    let second = team_beside(&pool, &first).await;
    let third = fx::World::seed(&pool).await;
    let mut found = Vec::new();
    let mut wanted = Vec::new();
    for new_owners_target in [false, true] {
        for third_at in 0..3 {
            let case = (new_owners_target, third_at);
            let teller = if new_owners_target { &first } else { &owner };
            let source = published_claim(&pool, &owner, &format!("source {case:?}")).await;
            let target = published_claim(&pool, teller, &format!("target {case:?}")).await;
            let edge = link(&pool, source, target).await;

            let one = hold(&pool, &scoped, &first, source).await;
            fx::publicize(&pool, &first, source).await;
            let two = hold(&pool, &scoped, &second, source).await;
            take_back(&pool, teller, target).await;
            fx::publicize(&pool, teller, target).await;
            let three = hold(&pool, &scoped, &third, target).await;

            let mut reverts = vec![(&second, two), (&first, one)];
            reverts.insert(third_at, (&third, three));
            for (world, plan) in reverts {
                fx::run_plan(&pool, world, &scoped, plan, "reverting").await;
            }
            for (end, team) in [(source, &first), (target, teller)] {
                let now = fx::tenancy(&pool, end).await;
                let back = ("public".to_string(), team.target_group);
                assert_eq!(now, back, "CALIBRATION: {case:?}");
            }
            found.push((case, link_pair(&pool, edge).await.0));
            let end = if new_owners_target { "public" } else { "group" };
            wanted.push((case, end.to_string()));
        }
    }
    assert_eq!(found, wanted);
}

/// The same for a target that plans hold: a plan of the link's own team that
/// takes the target does not turn the publish of the target's team into its own.
#[sqlx::test(migrations = "../../migrations")]
async fn a_plan_on_the_target_does_not_take_over_its_teams_publish(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    let owner = fx::World::seed(&pool).await;
    let beside = team_beside(&pool, &owner).await;
    let other = fx::World::seed(&pool).await;
    let holder = fx::World::seed(&pool).await;
    let source = published_claim(&pool, &owner, "source").await;
    let target = published_claim(&pool, &other, "target").await;
    let edge = link(&pool, source, target).await;

    let on_source = hold(&pool, &scoped, &holder, source).await;
    take_back(&pool, &other, target).await;
    fx::publicize(&pool, &other, target).await;
    let one = hold(&pool, &scoped, &owner, target).await;
    let two = hold_from_a_plan(&pool, &scoped, &beside, target).await;
    fx::run_plan(&pool, &holder, &scoped, on_source, "reverting").await;
    let again = hold(&pool, &scoped, &holder, source).await;
    for (world, plan) in [(&beside, two), (&owner, one), (&holder, again)] {
        fx::run_plan(&pool, world, &scoped, plan, "reverting").await;
    }
    for end in [source, target] {
        assert_eq!(fx::tenancy(&pool, end).await.0, "public", "CALIBRATION");
    }
    assert_eq!(link_pair(&pool, edge).await.0, "group");
}

/// A plan holds a target that its team had taken back before: the source's
/// publish in that time states no link, so a later plan does not give one,
/// also when the target's team publishes the target in the end.
#[sqlx::test(migrations = "../../migrations")]
async fn a_publish_beside_an_end_its_team_took_back_gives_no_link(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    let owner = fx::World::seed(&pool).await;
    let other = fx::World::seed(&pool).await;
    let holder = fx::World::seed(&pool).await;
    let source = published_claim(&pool, &owner, "source").await;
    let target = published_claim(&pool, &other, "target").await;
    let edge = link(&pool, source, target).await;

    let beside = team_beside(&pool, &other).await;
    take_back(&pool, &other, target).await;
    let on_target = hold_from_a_plan(&pool, &scoped, &beside, target).await;
    take_back(&pool, &owner, source).await;
    fx::publicize(&pool, &owner, source).await;
    let on_source = hold(&pool, &scoped, &holder, source).await;
    fx::run_plan(&pool, &beside, &scoped, on_target, "reverting").await;
    fx::publicize(&pool, &other, target).await;
    fx::run_plan(&pool, &holder, &scoped, on_source, "reverting").await;
    for end in [source, target] {
        assert_eq!(fx::tenancy(&pool, end).await.0, "public", "CALIBRATION");
    }
    assert_eq!(link_pair(&pool, edge).await.0, "group");
}

/// The audit page names a link only for the plan that found it public. A plan
/// that took the other end later has its own record of the link, by then private,
/// and its group's admins need not be able to read it.
#[sqlx::test(migrations = "../../migrations")]
async fn the_audit_page_names_no_link_that_a_plan_found_private(pool: PgPool) {
    use epigraph_db::repos::privatization::AuditQuery;
    let scoped = fx::scoped(&pool).await;
    let owner = fx::World::seed(&pool).await;
    let first = fx::World::seed(&pool).await;
    let second = fx::World::seed(&pool).await;
    let source = published_claim(&pool, &owner, "source").await;
    let target = published_claim(&pool, &owner, "target").await;
    let edge = link(&pool, source, target).await;
    let one = hold(&pool, &scoped, &first, source).await;
    let two = hold(&pool, &scoped, &second, target).await;

    let mut conn = pool.acquire().await.expect("a connection");
    for (plan, shown) in [(one, vec![edge]), (two, vec![])] {
        let recorded: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM privatization_audit WHERE plan_id = $1 AND entity_id = $2",
        )
        .bind(plan)
        .bind(edge)
        .fetch_one(&pool)
        .await
        .expect("count the plan's records of the link");
        assert_eq!(recorded, 1, "CALIBRATION");
        let query = AuditQuery {
            plan_id: Some(plan),
            entity_id: None,
            since: None,
            limit: 100,
        };
        let page = PrivatizationRepository::load_audit_conn(&mut conn, query)
            .await
            .expect("read the page");
        let links: Vec<Uuid> = page
            .iter()
            .filter(|row| row.kind.as_deref() == Some("edge"))
            .filter_map(|row| row.entity_id)
            .collect();
        assert_eq!(links, shown);
        let ends = page
            .iter()
            .filter(|row| row.kind.as_deref() == Some("claim"));
        assert_eq!(ends.count(), 1, "CALIBRATION: the move itself is shown");
    }
}

/// A publish that is still open when a plan takes the other end: the apply waits
/// for it and records the link as the publish left it, so the revert gives the
/// link back.
#[sqlx::test(migrations = "../../migrations")]
async fn an_apply_waits_for_an_open_publish_of_the_other_end(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    let team = fx::World::seed(&pool).await;
    let holder = fx::World::seed(&pool).await;
    let source = published_claim(&pool, &team, "source").await;
    let target = published_claim(&pool, &holder, "target").await;
    let edge = link(&pool, source, target).await;
    take_back(&pool, &team, source).await;

    let (plan, _) = fx::create_plan(&pool, &holder, &[target]).await;
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query(
        "SELECT set_config('epigraph.principal_id', $1, true), \
                set_config('epigraph.group_ids', $2, true), \
                set_config('epigraph.writable_group_ids', $2, true)",
    )
    .bind(team.actor.to_string())
    .bind(team.target_group.to_string())
    .execute(&mut *tx)
    .await
    .expect("stamp the session");
    let outcome: String = sqlx::query_scalar(
        "SELECT outcome FROM public.epigraph_publicize_claims($1::uuid[], 'test')",
    )
    .bind(vec![source])
    .fetch_one(&mut *tx)
    .await
    .expect("publish the source");
    assert_eq!(outcome, "publicized", "CALIBRATION");
    let release = async {
        let mut waiting = false;
        for _ in 0..200 {
            waiting = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                      WHERE datname = current_database() AND wait_event_type = 'Lock')",
            )
            .fetch_one(&pool)
            .await
            .expect("look for the waiting apply");
            if waiting {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        tx.commit().await.expect("commit the publish");
        assert!(
            waiting,
            "CALIBRATION: the apply did not meet the open publish"
        );
    };
    tokio::join!(
        fx::run_plan(&pool, &holder, &scoped, plan, "applying"),
        release
    );
    assert_eq!(link_pair(&pool, edge).await.0, "group", "CALIBRATION");
    fx::run_plan(&pool, &holder, &scoped, plan, "reverting").await;
    let public = ("public".to_string(), team.target_group);
    assert_eq!(link_pair(&pool, edge).await, public);
}

/// What a publish cannot give, it does not give through a plan either: a link
/// stated after the plan took its end was not there to be published, and a
/// publish from before the plan is not one the plan stood in the way of.
#[sqlx::test(migrations = "../../migrations")]
async fn a_publish_gives_only_the_links_the_plan_found(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    let team = fx::World::seed(&pool).await;
    let other = fx::World::seed(&pool).await;
    let source = published_claim(&pool, &team, "source").await;
    let target = published_claim(&pool, &other, "target").await;
    let plan = hold(&pool, &scoped, &other, target).await;
    take_back(&pool, &team, source).await;
    fx::publicize(&pool, &team, source).await;
    let since = link(&pool, source, target).await;
    fx::run_plan(&pool, &other, &scoped, plan, "reverting").await;
    for end in [source, target] {
        assert_eq!(fx::tenancy(&pool, end).await.0, "public", "CALIBRATION");
    }
    assert_eq!(link_pair(&pool, since).await.0, "group");

    let source = published_claim(&pool, &team, "earlier source").await;
    let target = published_claim(&pool, &other, "earlier target").await;
    let closed = link(&pool, source, target).await;
    take_back(&pool, &other, target).await;
    fx::publicize(&pool, &other, target).await;
    assert_eq!(link_pair(&pool, closed).await.0, "group", "CALIBRATION");
    let plan = hold(&pool, &scoped, &other, target).await;
    fx::run_plan(&pool, &other, &scoped, plan, "reverting").await;
    assert_eq!(fx::tenancy(&pool, target).await.0, "public", "CALIBRATION");
    assert_eq!(link_pair(&pool, closed).await.0, "group");
}

/// Rows of `security_events` this transaction has read.
async fn acts_read(conn: &mut sqlx::PgConnection) -> i64 {
    sqlx::query_scalar(
        "SELECT seq_tup_read + COALESCE(idx_tup_fetch, 0) FROM pg_stat_xact_user_tables \
          WHERE relid = 'public.security_events'::regclass",
    )
    .fetch_one(conn)
    .await
    .expect("read the transaction's counters")
}

/// A batch reads the past publishes, shares and take backs once per question,
/// however many links it moves.
#[sqlx::test(migrations = "../../migrations")]
async fn a_batch_reads_the_past_acts_once_not_per_link(pool: PgPool) {
    const ACTS: i64 = 400;
    const LINKS: i64 = 30;
    let scoped = fx::scoped(&pool).await;
    let h = held_by_two(&pool).await;
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         SELECT $1, 'claim', $2, 'claim', 'supports', jsonb_build_object('n', n) \
           FROM generate_series(1, $3) n",
    )
    .bind(h.source)
    .bind(h.target)
    .bind(LINKS)
    .execute(&pool)
    .await
    .expect("seed the links");
    sqlx::query(
        "INSERT INTO security_events (event_type, agent_id, success, details) \
         SELECT CASE WHEN n % 2 = 0 THEN 'claim.narrowed' ELSE 'claim.publicized' END, $1, true, \
                jsonb_build_object('claim_ids', jsonb_build_array(gen_random_uuid())) \
           FROM generate_series(1, $2) n",
    )
    .bind(h.worlds[0].actor)
    .bind(ACTS)
    .execute(&pool)
    .await
    .expect("seed the acts");
    let first = hold(&pool, &scoped, &h.worlds[0], h.source).await;
    let [_, world] = &h.worlds;
    let (second, _) = fx::create_plan(&pool, world, &[h.target]).await;

    let mut tx = pool.begin().await.expect("begin");
    let group = world.target_group;
    let moves = PrivatizationRepository::restrict_plan_items_conn(
        &mut tx,
        second,
        &[h.target],
        group,
        ConflictPolicy::Leave,
    )
    .await
    .expect("move the target");
    assert_eq!(moves.moved, [h.target], "CALIBRATION");
    let apply = acts_read(&mut tx).await;
    tx.rollback()
        .await
        .expect("leave the second plan unapplied");

    let mut tx = pool.begin().await.expect("begin");
    let group = h.worlds[0].target_group;
    PrivatizationRepository::restore_claims_conn(&mut tx, first, &[h.source], group)
        .await
        .expect("restore the source");
    let before = acts_read(&mut tx).await;
    let meet = PrivatizationRepository::give_back_boundary_meet_conn(
        &mut tx,
        &[h.source],
        &[first],
        group,
    )
    .await
    .expect("give the links back");
    let revert = acts_read(&mut tx).await - before;
    assert_eq!(meet.updated, LINKS as u64 + 1, "CALIBRATION");
    assert!(
        apply <= 2 * ACTS && revert <= 2 * ACTS,
        "{LINKS} links, {ACTS} acts: the apply read {apply} and the revert {revert}"
    );
}

/// A person's own link, stated while the claim was private, is public with it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_makes_public_a_link_its_writer_owns(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let claim = viewer_fixture::seed_public_claim(&pool, world.actor, "claim").await;
    let (person, own) = viewer_fixture::seed_human_operator(&pool, "546-person").await;
    let source = viewer_fixture::seed_owned_public_claim(&pool, person, own, "source").await;

    let (plan, _) = fx::create_plan(&pool, &world, &[claim]).await;
    fx::run_plan(&pool, &world, &scoped, plan, "applying").await;
    let edge = link(&pool, source, claim).await;
    let unstated = link(&pool, source, claim).await;
    sqlx::query("UPDATE edges SET writer_group_id = $2 WHERE id = $1")
        .bind(edge)
        .bind(own)
        .execute(&pool)
        .await
        .expect("record the writer");
    let held = ("group".to_string(), world.target_group);
    assert_eq!(link_pair(&pool, edge).await, held, "CALIBRATION");
    fx::run_plan(&pool, &world, &scoped, plan, "reverting").await;
    assert_eq!(link_pair(&pool, edge).await, ("public".to_string(), own));
    assert_eq!(link_pair(&pool, unstated).await, held);
}

/// The links of an experiment, and of its result, go private with the
/// hypothesis and come back with it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_gives_back_the_links_of_an_experiment_and_its_result(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let hypothesis = viewer_fixture::seed_public_claim(&pool, world.actor, "hypothesis").await;
    let other = viewer_fixture::seed_public_claim(&pool, world.actor, "other").await;
    let experiment: Uuid = sqlx::query_scalar(
        "INSERT INTO experiments (hypothesis_id, created_by, protocol) \
         VALUES ($1, $2, 'p') RETURNING id",
    )
    .bind(hypothesis)
    .bind(world.actor)
    .fetch_one(&pool)
    .await
    .expect("seed the experiment");
    let result: Uuid = sqlx::query_scalar(
        "INSERT INTO experiment_results (experiment_id, data_source) \
         VALUES ($1, 'manual') RETURNING id",
    )
    .bind(experiment)
    .fetch_one(&pool)
    .await
    .expect("seed the result");
    let mut links = Vec::new();
    for (source, kind) in [(experiment, "experiment"), (result, "experiment_result")] {
        let edge: Uuid = sqlx::query_scalar(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, $2, $3, 'claim', 'supports') RETURNING id",
        )
        .bind(source)
        .bind(kind)
        .bind(other)
        .fetch_one(&pool)
        .await
        .expect("seed the link");
        let before = link_pair(&pool, edge).await;
        assert_eq!(before.0, "public", "CALIBRATION");
        links.push((edge, before));
    }

    let (plan, _) = fx::create_plan(&pool, &world, &[hypothesis]).await;
    fx::run_plan(&pool, &world, &scoped, plan, "applying").await;
    for (edge, _) in &links {
        assert_eq!(
            link_pair(&pool, *edge).await,
            ("group".to_string(), world.target_group)
        );
    }
    fx::run_plan(&pool, &world, &scoped, plan, "reverting").await;
    for (edge, before) in &links {
        assert_eq!(&link_pair(&pool, *edge).await, before);
    }
}

/// `(visibility, owner, co-owner, declared owner)`.
type Whole = (String, Uuid, Option<Uuid>, Option<Uuid>);

async fn whole(pool: &PgPool, edge: Uuid) -> Whole {
    sqlx::query_as(
        "SELECT visibility::text, owner_group_id, co_owner_group_id, declared_owner_group_id \
           FROM edges WHERE id = $1",
    )
    .bind(edge)
    .fetch_one(pool)
    .await
    .expect("read the link")
}

/// The groups a reader needs, all of them.
fn needs(w: &Whole) -> Vec<Uuid> {
    assert_eq!(w.0, "group", "the link is private");
    let mut g: Vec<Uuid> = std::iter::once(w.1).chain(w.2).collect();
    g.sort();
    g
}

/// Private links with the tuple `pair` and no declaration, as older rows may
/// stand: between `claim`, its experiment, result and analysis and `far`, both
/// ways round, and between the last three and the claim's evidence.
async fn undeclared_links(
    pool: &PgPool,
    agent: Uuid,
    claim: Uuid,
    far: Uuid,
    pair: (Uuid, Option<Uuid>),
) -> Vec<(String, Uuid)> {
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "WITH x AS (INSERT INTO experiments (hypothesis_id, created_by, protocol) \
                    VALUES ($1, $2, 'p') RETURNING id), \
              a AS (INSERT INTO analyses (analysis_type, method_description, agent_id, \
                                          concluded_claim_ids) \
                    VALUES ('t', 'x', $2, ARRAY[$1]) RETURNING id), \
              v AS (INSERT INTO evidence (claim_id, evidence_type, content_hash) \
                    VALUES ($1, 'observation', \
                            sha256(convert_to(gen_random_uuid()::text, 'UTF8'))) RETURNING id) \
         SELECT id FROM x UNION ALL SELECT id FROM a UNION ALL SELECT id FROM v",
    )
    .bind(claim)
    .bind(agent)
    .fetch_all(pool)
    .await
    .expect("seed what follows the claim");
    let [x, a, v] = ids[..] else {
        panic!("three rows")
    };
    let r: Uuid = sqlx::query_scalar(
        "INSERT INTO experiment_results (experiment_id, data_source) \
         VALUES ($1, 'manual') RETURNING id",
    )
    .bind(x)
    .fetch_one(pool)
    .await
    .expect("seed the result");
    let mut pairs = vec![((claim, "claim"), (far, "claim"))];
    for near in [(x, "experiment"), (r, "experiment_result"), (a, "analysis")] {
        pairs.push((near, (far, "claim")));
        pairs.push((near, (v, "evidence")));
    }
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("triggers off");
    let mut links = Vec::new();
    for (one, two) in pairs {
        for (s, t) in [(one, two), (two, one)] {
            let id: Uuid = sqlx::query_scalar(
                "INSERT INTO edges (source_id, source_type, target_id, target_type, \
                                    relationship, visibility, owner_group_id, co_owner_group_id) \
                 VALUES ($1, $2, $3, $4, 'supports', 'group', $5, $6) RETURNING id",
            )
            .bind(s.0)
            .bind(s.1)
            .bind(t.0)
            .bind(t.1)
            .bind(pair.0)
            .bind(pair.1)
            .fetch_one(&mut *tx)
            .await
            .expect("write the link");
            links.push((format!("{} to {}", s.1, t.1), id));
        }
    }
    tx.commit().await.expect("commit");
    links
}

/// A plan narrows a claim, out of the public or out of another group. The
/// private links around it that belong to a third group, with no declaration,
/// are never opened to the plan's group, and its revert gives each of them back
/// exactly as it was. A link that stood on the meet of its ends goes with the
/// claim, and comes back with it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_plan_keeps_and_gives_back_a_third_groups_undeclared_links(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    let team = fx::World::seed(&pool).await;
    let world = team_beside(&pool, &team).await;
    let third = fx::World::seed(&pool).await.target_group;
    let fourth = fx::World::seed(&pool).await.target_group;
    let nobody = Uuid::from_u128(0xdead);
    let target = world.target_group;
    let (far, _) = another_teams_claim(&pool).await;
    for private in [false, true] {
        let claim =
            viewer_fixture::seed_group_claim(&pool, team.actor, team.target_group, "moves").await;
        if !private {
            fx::publicize(&pool, &team, claim).await;
        }
        let mut cases = Vec::new();
        for (pair, want) in [
            ((third, None), vec![third, target]),
            ((third, Some(fourth)), vec![third, nobody]),
        ] {
            cases.push((
                undeclared_links(&pool, team.actor, claim, far, pair).await,
                want,
            ));
        }
        if private {
            let own = (team.target_group, None);
            let links = undeclared_links(&pool, team.actor, claim, far, own).await;
            cases.push((links, vec![target]));
        }
        let mut before = Vec::new();
        for (links, _) in &cases {
            for (_, link) in links {
                before.push(whole(&pool, *link).await);
            }
        }

        let plan = hold_from_a_plan(&pool, &scoped, &world, claim).await;
        let mut wrong = Vec::new();
        for (links, want) in &cases {
            let mut want = want.clone();
            want.sort();
            for (kinds, link) in links {
                let now = needs(&whole(&pool, *link).await);
                if now != want {
                    wrong.push(format!("{kinds}: {now:?}, want {want:?}"));
                }
            }
        }
        assert!(wrong.is_empty(), "applied, private {private}: {wrong:#?}");
        let ids: Vec<Uuid> = cases.iter().flat_map(|c| &c.0).map(|l| l.1).collect();
        let named: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM privatization_audit \
              WHERE entity_id = ANY($1) AND action IN ('edge.hold', 'edge.unmet')",
        )
        .bind(&ids)
        .fetch_one(&pool)
        .await
        .expect("count the held links on the plan's trail");
        assert_eq!(named, 0, "the plan's trail names no group of theirs");

        fx::run_plan(&pool, &world, &scoped, plan, "reverting").await;
        let mut was = before.into_iter();
        for (links, _) in &cases {
            for (kinds, link) in links {
                let (now, was) = (whole(&pool, *link).await, was.next().expect("a tuple"));
                if now != was {
                    wrong.push(format!("{kinds}: {now:?}, was {was:?}"));
                }
            }
        }
        assert!(wrong.is_empty(), "reverted, private {private}: {wrong:#?}");
    }
}

/// A third group's undeclared link gets another group by an operator's hand while
/// a plan holds its end. The revert leaves it so, and the next plan gives back
/// that, not what the first plan found.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_decided_about_during_a_plan_is_not_given_back(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    let team = fx::World::seed(&pool).await;
    let third = fx::World::seed(&pool).await.target_group;
    let fourth = fx::World::seed(&pool).await.target_group;
    let (one, two) = (fx::World::seed(&pool).await, fx::World::seed(&pool).await);
    let claim = published_claim(&pool, &team, "moves twice").await;
    let far = published_claim(&pool, &team, "stays").await;
    let links = undeclared_links(&pool, team.actor, claim, far, (third, None)).await;

    let plan = hold(&pool, &scoped, &one, claim).await;
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("triggers off");
    for (kinds, link) in &links {
        let moved = sqlx::query(
            "UPDATE edges SET owner_group_id = $2, co_owner_group_id = NULL \
              WHERE id = $1 AND owner_group_id <> $2",
        )
        .bind(link)
        .bind(fourth)
        .execute(&mut *tx)
        .await
        .expect("decide about the link");
        assert_eq!(moved.rows_affected(), 1, "{kinds}");
    }
    tx.commit().await.expect("commit");
    fx::run_plan(&pool, &one, &scoped, plan, "reverting").await;
    let theirs = ("group".to_string(), fourth, None, None);
    for (kinds, link) in &links {
        assert_eq!(whole(&pool, *link).await, theirs, "reverted: {kinds}");
    }

    let plan = hold(&pool, &scoped, &two, claim).await;
    let mut want = vec![fourth, two.target_group];
    want.sort();
    for (kinds, link) in &links {
        assert_eq!(needs(&whole(&pool, *link).await), want, "held: {kinds}");
    }
    fx::run_plan(&pool, &two, &scoped, plan, "reverting").await;
    for (kinds, link) in &links {
        assert_eq!(whole(&pool, *link).await, theirs, "reverted again: {kinds}");
    }
}

/// Two plans hold the two ends of a third group's undeclared link. In every
/// order of the applies and the reverts the link is as it was once both ends are.
#[sqlx::test(migrations = "../../migrations")]
async fn two_plans_give_a_third_groups_undeclared_link_back(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    let team = fx::World::seed(&pool).await;
    let third = fx::World::seed(&pool).await.target_group;
    let worlds = [fx::World::seed(&pool).await, fx::World::seed(&pool).await];
    for order in [[0, 1], [1, 0]] {
        for back in [[0, 1], [1, 0]] {
            let ends = [
                published_claim(&pool, &team, "one end").await,
                published_claim(&pool, &team, "the other").await,
            ];
            let links = undeclared_links(&pool, team.actor, ends[0], ends[1], (third, None)).await;
            let mut before = Vec::new();
            for (_, link) in &links {
                before.push(whole(&pool, *link).await);
            }
            let mut plans = [Uuid::nil(); 2];
            for i in order {
                plans[i] = hold(&pool, &scoped, &worlds[i], ends[i]).await;
            }
            for i in back {
                for (kinds, link) in &links {
                    let now = needs(&whole(&pool, *link).await);
                    assert!(now.contains(&third), "{kinds}, {order:?}, {back:?}");
                }
                fx::run_plan(&pool, &worlds[i], &scoped, plans[i], "reverting").await;
            }
            for ((kinds, link), was) in links.iter().zip(before) {
                assert_eq!(
                    whole(&pool, *link).await,
                    was,
                    "{kinds}, applied {order:?}, reverted {back:?}"
                );
            }
        }
    }
}

/// Evidence written for a stored link holds the link until its transaction ends. A
/// plan and its revert do not wait for it at a link they leave as it is.
#[sqlx::test(migrations = "../../migrations")]
async fn a_plan_and_its_revert_pass_evidence_open_on_a_link_they_leave(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    let team = fx::World::seed(&pool).await;
    let world = fx::World::seed(&pool).await;
    let third = fx::World::seed(&pool).await.target_group;
    let target = world.target_group;
    let claim = published_claim(&pool, &team, "moves").await;
    let open_end = published_claim(&pool, &team, "stays public").await;
    let private_end =
        viewer_fixture::seed_group_claim(&pool, world.actor, target, "stays private").await;
    let mut links = undeclared_links(&pool, team.actor, claim, private_end, (target, None)).await;
    // Those between a follower and the claim's evidence are on neither private end.
    links.retain(|(kinds, _)| !kinds.contains("evidence"));

    let evidence_open = |links: Vec<Uuid>| {
        let pool = pool.clone();
        async move {
            let mut tx = pool.begin().await.expect("begin");
            for link in links {
                assert!(epigraph_db::EdgeRepository::lock_in_force(&mut tx, link)
                    .await
                    .expect("the evidence's lock"));
            }
            tx
        }
    };
    let ids = |links: &[(String, Uuid)]| links.iter().map(|l| l.1).collect::<Vec<_>>();

    let writer = evidence_open(ids(&links)).await;
    let plan = hold(&pool, &scoped, &world, claim).await;
    writer.commit().await.expect("commit the evidence");

    // Stated since the plan was applied: it noted none of them.
    // (Between claims: the job writes a follower's link on the way, and back.)
    let stated = undeclared_links(&pool, team.actor, claim, open_end, (third, None)).await;
    links.extend(stated.into_iter().filter(|(k, _)| k == "claim to claim"));
    let mut before = Vec::new();
    for (_, link) in &links {
        before.push(whole(&pool, *link).await);
    }
    let writer = evidence_open(ids(&links)).await;
    fx::run_plan(&pool, &world, &scoped, plan, "reverting").await;
    writer.commit().await.expect("commit the evidence");
    assert_eq!(fx::tenancy(&pool, claim).await.0, "public");
    for ((kinds, link), was) in links.iter().zip(before) {
        assert_eq!(whole(&pool, *link).await, was, "{kinds}");
    }
}

/// Until `n` sessions of this database wait for a lock.
async fn waiting(pool: &PgPool, n: i64) {
    for _ in 0..500 {
        let now: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
              WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(pool)
        .await
        .expect("count the waiting sessions");
        if now >= n {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    panic!("{n} sessions never waited");
}

/// Until a job waits for its claims. A revert waits for a row's lock; an apply asks in
/// short turns (migration 545) and sleeps between two tries.
async fn waiting_for_claims(pool: &PgPool) {
    for _ in 0..500 {
        let waits: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                             WHERE datname = current_database() \
                               AND (wait_event_type = 'Lock' OR wait_event = 'PgSleep'))",
        )
        .fetch_one(pool)
        .await
        .expect("look for the waiting session");
        if waits {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    panic!("no session waited for its claims");
}

/// Somebody restates, re-owns or retires private links while a plan's job runs, before
/// the job reads them or after. The job writes no pair over that decision and
/// gives no such link back.
#[sqlx::test(migrations = "../../migrations")]
async fn a_decision_about_a_link_beside_a_running_plan_stands(pool: PgPool) {
    const RESTATE: &str = "UPDATE edges SET visibility = 'group', owner_group_id = $2, \
        co_owner_group_id = NULL, declared_owner_group_id = $2, \
        declared_co_owner_group_id = NULL WHERE id = $1";
    const REOWN: &str = "UPDATE edges SET visibility = 'group', owner_group_id = $2, \
        co_owner_group_id = NULL WHERE id = $1";
    const RETIRE: &str =
        "UPDATE edges SET valid_to = now(), labels = ARRAY[$2::text] WHERE id = $1";
    let scoped = fx::scoped(&pool).await;
    let team = fx::World::seed(&pool).await;
    let world = team_beside(&pool, &team).await;
    let third = fx::World::seed(&pool).await.target_group;
    let fourth = fx::World::seed(&pool).await.target_group;
    let mut wrong = Vec::new();
    for reverting in [true, false] {
        for (what, act) in [("restate", RESTATE), ("re-own", REOWN), ("retire", RETIRE)] {
            for job_first in [false, true] {
                let claim =
                    viewer_fixture::seed_group_claim(&pool, team.actor, team.target_group, "moves")
                        .await;
                let far = published_claim(&pool, &team, "stays").await;
                let stated = |pair| undeclared_links(&pool, team.actor, claim, far, pair);
                // A plan notes these, and not the meet of the ends.
                let mut links = stated((third, None)).await;
                let mut plan = None;
                if reverting {
                    fx::publicize(&pool, &team, claim).await;
                    plan = Some(hold(&pool, &scoped, &world, claim).await);
                    links.extend(stated((third, None)).await);
                    links.extend(stated((world.target_group, None)).await);
                } else {
                    links.extend(stated((team.target_group, None)).await);
                }
                let mut ids: Vec<Uuid> = links.iter().map(|l| l.1).collect();
                ids.sort();

                let decide = async {
                    let mut tx = pool.begin().await.expect("begin");
                    // As an operator's own SQL: the tuple is written as it is given.
                    sqlx::query("SET LOCAL session_replication_role = replica")
                        .execute(&mut *tx)
                        .await
                        .expect("triggers off");
                    for id in &ids {
                        sqlx::query(act)
                            .bind(id)
                            .bind(fourth)
                            .execute(&mut *tx)
                            .await
                            .expect(what);
                    }
                    tx
                };
                let job = async {
                    match plan {
                        Some(plan) => {
                            fx::run_plan(&pool, &world, &scoped, plan, "reverting").await;
                        }
                        None => {
                            hold_from_a_plan(&pool, &scoped, &world, claim).await;
                        }
                    }
                };
                if job_first {
                    // The job has read the links when it comes to the claim's evidence.
                    let mut stop = pool.begin().await.expect("begin");
                    sqlx::query("SELECT id FROM evidence WHERE claim_id = $1 FOR UPDATE")
                        .bind(claim)
                        .execute(&mut *stop)
                        .await
                        .expect("hold the claim's evidence");
                    let decided = tokio::sync::Notify::new();
                    tokio::join!(
                        job,
                        async {
                            waiting(&pool, 1).await;
                            decide.await.commit().await.expect("commit");
                            decided.notify_one();
                        },
                        async {
                            // It waits for the job, or did not have to.
                            tokio::select! {
                                () = async {
                                    waiting(&pool, 1).await;
                                    waiting(&pool, 2).await;
                                } => {}
                                () = decided.notified() => {}
                            }
                            stop.commit().await.expect("let the job go on");
                        }
                    );
                } else {
                    let tx = decide.await;
                    tokio::join!(job, async {
                        waiting(&pool, 1).await;
                        tx.commit().await.expect("commit");
                    });
                }

                for (kinds, link) in &links {
                    let now = whole(&pool, *link).await;
                    let retired: bool =
                        sqlx::query_scalar("SELECT valid_to IS NOT NULL FROM edges WHERE id = $1")
                            .bind(link)
                            .fetch_one(&pool)
                            .await
                            .expect("read the link");
                    let stands = if act == RETIRE {
                        retired
                    } else {
                        now.0 == "group" && needs(&now).contains(&fourth)
                    };
                    if !stands {
                        wrong.push(format!(
                            "reverting {reverting}, {what}, job first {job_first}, {kinds}: {now:?}"
                        ));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Plans take the same claim one after the other. While they stand a third group's
/// undeclared link asks for its own groups and for the group that has the claim
/// now, not for one that had it in between, and it is as it was once the plans are
/// reverted. A plan for the third group itself asks for nothing more, and one after
/// it does not take the link from that group.
#[sqlx::test(migrations = "../../migrations")]
async fn plans_in_turn_on_one_claim_give_a_third_groups_undeclared_link_back(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    let team = fx::World::seed(&pool).await;
    let first = fx::World::seed(&pool).await;
    let second = team_beside(&pool, &first).await;
    let third = team_beside(&pool, &first).await;
    let fourth = fx::World::seed(&pool).await.target_group;
    let nobody = Uuid::from_u128(0xdead);
    let mut wrong = Vec::new();
    let turns = [
        [&first, &second, &third],
        [&third, &first, &second],
        [&first, &third, &second],
    ];
    let pairs = [None, Some(fourth)].map(|co| (third.target_group, co));
    for (turn, pair) in (0..turns.len()).flat_map(|t| pairs.map(|p| (t, p))) {
        let claim = published_claim(&pool, &team, "moves in turn").await;
        let far = published_claim(&pool, &team, "stays").await;
        let links = undeclared_links(&pool, team.actor, claim, far, pair).await;
        let mut before = Vec::new();
        for (_, link) in &links {
            before.push(whole(&pool, *link).await);
        }
        let mut plans = Vec::new();
        for (i, world) in turns[turn].into_iter().enumerate() {
            plans.push(if i == 0 {
                hold(&pool, &scoped, world, claim).await
            } else {
                hold_from_a_plan(&pool, &scoped, world, claim).await
            });
        }
        // While each plan is the last one standing, the newest first.
        for (world, plan) in turns[turn].into_iter().zip(plans).rev() {
            let holder = world.target_group;
            let mut want = match pair.1 {
                _ if holder == pair.0 => std::iter::once(pair.0).chain(pair.1).collect(),
                None => vec![pair.0, holder],
                Some(_) => vec![pair.0, nobody],
            };
            want.sort();
            for (kinds, link) in &links {
                let now = needs(&whole(&pool, *link).await);
                if now != want {
                    wrong.push(format!(
                        "held, turn {turn}, {pair:?}, {kinds}: {now:?}, want {want:?}"
                    ));
                }
            }
            fx::run_plan(&pool, world, &scoped, plan, "reverting").await;
        }
        for ((kinds, link), was) in links.iter().zip(before) {
            let now = whole(&pool, *link).await;
            if now != was {
                wrong.push(format!(
                    "reverted, turn {turn}, {pair:?}, {kinds}: {now:?}, was {was:?}"
                ));
            }
        }
        let ids: Vec<Uuid> = links.iter().map(|l| l.1).collect();
        let rows: i64 =
            sqlx::query_scalar("SELECT count(*) FROM plan_kept_links WHERE edge_id = ANY($1)")
                .bind(&ids)
                .fetch_one(&pool)
                .await
                .expect("count the records");
        if rows != 0 {
            wrong.push(format!("turn {turn}, {pair:?}: {rows} records left"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// An operator's command locks its claims, then `edges` against writers, then the links
/// it moves. A plan's job beside it takes those in the same order, so one waits for the
/// other and neither is ended: where the command is about the claim at a link's other
/// end, and where it is about the plan's own claim.
#[sqlx::test(migrations = "../../migrations")]
async fn a_plan_beside_a_command_that_locks_the_links_table_waits_its_turn(pool: PgPool) {
    const NO_WRITERS: &str = "LOCK TABLE edges IN SHARE ROW EXCLUSIVE MODE";
    let scoped = fx::scoped(&pool).await;
    let team = fx::World::seed(&pool).await;
    let world = team_beside(&pool, &team).await;
    let third = fx::World::seed(&pool).await.target_group;
    for reverting in [false, true] {
        for on_the_plans_claim in [false, true] {
            let claim = published_claim(&pool, &team, "moves").await;
            let far = published_claim(&pool, &team, "stays").await;
            let links = undeclared_links(&pool, team.actor, claim, far, (third, None)).await;
            let mut ids: Vec<Uuid> = links.iter().map(|l| l.1).collect();
            ids.sort();
            let plan = match reverting {
                true => Some(hold(&pool, &scoped, &world, claim).await),
                false => None,
            };
            let about = if on_the_plans_claim { claim } else { far };
            let mut command = pool.begin().await.expect("begin");
            sqlx::query("SELECT id FROM claims WHERE id = $1 FOR UPDATE")
                .bind(about)
                .execute(&mut *command)
                .await
                .expect("the command's claim");
            if !on_the_plans_claim {
                sqlx::query(NO_WRITERS)
                    .execute(&mut *command)
                    .await
                    .expect("no writer of links beside the command");
            }
            let job = async {
                match plan {
                    Some(plan) => {
                        fx::run_plan(&pool, &world, &scoped, plan, "reverting").await;
                    }
                    None => {
                        hold(&pool, &scoped, &world, claim).await;
                    }
                }
            };
            let rest = async {
                // The job waits for the plan's claim, or for `edges`.
                if on_the_plans_claim {
                    waiting_for_claims(&pool).await;
                    sqlx::query(NO_WRITERS)
                        .execute(&mut *command)
                        .await
                        .expect("no writer of links beside the command");
                } else {
                    waiting(&pool, 1).await;
                }
                sqlx::query("SELECT id FROM edges WHERE id = ANY($1) ORDER BY id FOR UPDATE")
                    .bind(&ids)
                    .execute(&mut *command)
                    .await
                    .expect("the command's links");
                command.commit().await.expect("the command ends");
            };
            tokio::join!(rest, job);
            let now = fx::tenancy(&pool, claim).await.0;
            let want = if reverting { "public" } else { "group" };
            assert_eq!(now, want, "about the plan's claim: {on_the_plans_claim}");
        }
    }
}

/// An apply moves only the rows that still stand where the preview froze them,
/// so the pre-image of every row it moved is where the row came from. Whether a
/// revert may still use that pre-image is a second question, which
/// `a_revert_leaves_a_claim_a_later_plan_moved` asks.
///
/// Two rows are frozen `public`. Between the preview and the apply another
/// decision takes one over (it is now private to another group) and re-owns the
/// other while it stays public. Neither pre-image describes its row any more, so
/// the apply must leave both alone and mark them `skipped`, and the revert,
/// which consumes `applied` items, must leave them alone too. The third row is
/// the control: it did not move, so the same plan applies and restores it.
#[sqlx::test(migrations = "../../migrations")]
async fn an_apply_leaves_a_row_that_changed_since_the_preview_alone(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;

    let taken = viewer_fixture::seed_public_claim(&pool, world.actor, "taken over").await;
    let reowned = viewer_fixture::seed_public_claim(&pool, world.actor, "re-owned public").await;
    let control = viewer_fixture::seed_public_claim(&pool, world.actor, "unchanged").await;
    let control_before = fx::tenancy(&pool, control).await;
    let (plan, _) = fx::create_plan(&pool, &world, &[taken, reowned, control]).await;

    let (_, other_group) = viewer_fixture::seed_agent_with_group(&pool, "h2-other").await;
    sqlx::query("UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(taken)
        .bind(other_group)
        .execute(&pool)
        .await
        .expect("hand one claim to another group");
    sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
        .bind(reowned)
        .bind(other_group)
        .execute(&pool)
        .await
        .expect("re-own the other while it stays public");
    let taken_now = ("group".to_string(), other_group);
    let reowned_now = ("public".to_string(), other_group);
    assert_eq!(fx::tenancy(&pool, taken).await, taken_now, "CALIBRATION");
    assert_eq!(
        fx::tenancy(&pool, reowned).await,
        reowned_now,
        "CALIBRATION"
    );

    let correlation = fx::dispatch(&pool, &world, plan, "applying").await;
    let result = fx::run_apply(&scoped, &fx::apply_job(plan, world.actor, &correlation), 50)
        .await
        .expect("apply");
    assert_eq!(fx::tenancy(&pool, taken).await, taken_now);
    assert_eq!(fx::tenancy(&pool, reowned).await, reowned_now);
    assert_eq!(
        fx::tenancy(&pool, control).await,
        ("group".to_string(), world.target_group),
        "CALIBRATION: the unchanged row must move, or the apply did nothing at all"
    );
    assert_eq!(
        result.output["skipped"]["changed_since_preview"], 2,
        "the job must report how many rows it left behind and why: {}",
        result.output
    );
    // The plan itself says so too, to whoever reads it: `applied` alone would
    // hide that one of its claims is still public.
    let axum::Json(summary) = epigraph_api::routes::privatization::get_plan(
        epigraph_api::middleware::bearer::ViewerExtractor(
            epigraph_db::visibility::Viewer::resolve(&pool, world.actor)
                .await
                .expect("resolve the actor's viewer"),
        ),
        axum::extract::State(fx::split_state(&pool).await),
        Some(axum::Extension(fx::auth_for(world.actor))),
        axum::extract::Path(plan),
    )
    .await
    .expect("read the plan");
    assert_eq!(summary.state, "applied");
    assert_eq!(
        summary.skipped_by_reason,
        Some([("changed_since_preview".to_string(), 2)].into())
    );
    assert_eq!(
        summary.skipped_still_public,
        Some(1),
        "the re-owned claim is public; the taken one is private to another group"
    );

    let states: std::collections::BTreeMap<Uuid, String> = fx::items(&pool, plan)
        .await
        .into_iter()
        .map(|(id, _, state)| (id, state))
        .collect();
    assert_eq!(states[&taken], "skipped");
    assert_eq!(states[&reowned], "skipped");
    assert_eq!(states[&control], "applied");
    for id in [taken, reowned] {
        assert!(
            fx::audit_pairs(&pool, plan, id, "item.apply")
                .await
                .is_empty(),
            "a row the plan did not move has no `item.apply` row"
        );
        assert_eq!(
            fx::audit_pairs(&pool, plan, id, "item.skip").await.len(),
            1,
            "and one `item.skip` row"
        );
    }

    let correlation = fx::dispatch(&pool, &world, plan, "reverting").await;
    fx::run_revert(
        &scoped,
        &fx::revert_job(plan, world.actor, &correlation),
        50,
    )
    .await
    .expect("revert");
    assert_eq!(fx::tenancy(&pool, taken).await, taken_now);
    assert_eq!(fx::tenancy(&pool, reowned).await, reowned_now);
    assert_eq!(fx::tenancy(&pool, control).await, control_before);
}

/// A `restrict` plan whose frozen set contains an already-encrypted claim is
/// still revertible.
///
/// # Why this is the regression that protects reversibility
///
/// `claim_encryption` is migration 060's table and belongs to the pre-existing
/// encrypted-subgraph feature; it is written from the ordinary claims surface
/// and has nothing to do with D4 seal mode. Nothing in the selection path
/// excludes such a claim — `resolve_seeds` accepts any id and the closure and
/// the content-lineage hull both run under the bypass viewer — so a `restrict`
/// plan can legitimately contain one. If the still-sealed count were not scoped
/// to `mode='seal'`, that plan could never be reverted, and full reversibility
/// is the property §6.5.4 rests the case for `restrict` on.
#[sqlx::test(migrations = "../../migrations")]
async fn a_restrict_plan_containing_an_encrypted_claim_is_still_revertible(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let state = fx::split_state(&pool).await;
    let auth = fx::auth_for(world.actor);

    let claim = viewer_fixture::seed_public_claim(&pool, world.actor, "encrypted subject").await;
    let (plan, digest) = fx::create_plan(&pool, &world, &[claim]).await;
    assert_eq!(
        fx::plan_shape(&pool, plan).await.1,
        "restrict",
        "CALIBRATION: this must be a restrict plan, or it is measuring the seal arm"
    );
    let correlation = fx::dispatch(&pool, &world, plan, "applying").await;
    fx::run_apply(&scoped, &fx::apply_job(plan, world.actor, &correlation), 50)
        .await
        .expect("apply");

    // Migration 081's `claim_encryption_no_public_sealed` refuses this row while
    // the claim is public, which is why it comes after the apply.
    fx::encrypt_claim(&pool, claim, world.target_group).await;

    let (status, _) = epigraph_api::routes::privatization::revert_plan(
        epigraph_api::middleware::bearer::ViewerExtractor(
            epigraph_db::visibility::Viewer::resolve(&pool, world.actor)
                .await
                .expect("resolve the actor's viewer"),
        ),
        axum::extract::State(state),
        Some(axum::Extension(auth)),
        axum::extract::Path(plan),
        axum::Json(epigraph_api::routes::privatization::RevertRequest {
            plan_digest: format!("b3:{}", hex::encode(digest)),
        }),
    )
    .await
    .expect("a restrict plan that sealed nothing must be revertible");
    assert_eq!(status, axum::http::StatusCode::ACCEPTED);
    assert_eq!(fx::plan_state(&pool, plan).await, "reverting");
}

/// `revert` is refused with `409` and the still-sealed count while any item of
/// the plan is sealed (ops F13).
///
/// The refusal exists because migration 074's `claims_block_widening` has a
/// sealed arm with NO GUC override (sec F11): a sealed claim made public would
/// be a permanently unreadable row whose `content` is a stub and whose
/// `content_hash` no longer agrees with it. So the route must refuse BEFORE
/// dispatch rather than letting a batch fail `42501` half-way.
#[sqlx::test(migrations = "../../migrations")]
async fn revert_is_refused_while_a_seal_plan_item_is_still_sealed(pool: PgPool) {
    let world = fx::World::seed(&pool).await;
    let scoped = fx::scoped(&pool).await;
    let state = fx::split_state(&pool).await;
    let auth = fx::auth_for(world.actor);

    // Migration 081's plan guard refuses `mode='seal'` against anything but a
    // KEYED group, and migration 060's `groups_public_key_shape` requires a
    // 32-byte key on one. The fixture's group is `personal`, so it is promoted
    // here rather than in `World::seed` — every other test in this slice is
    // about `restrict` and must keep exercising the ordinary shape.
    let claim = viewer_fixture::seed_public_claim(&pool, world.actor, "sealed subject").await;
    sqlx::query(
        "UPDATE groups SET kind = 'team', public_key = decode(repeat('ab', 32), 'hex') \
          WHERE id = $1",
    )
    .bind(world.target_group)
    .execute(&pool)
    .await
    .expect("promote the target group to a keyed one");
    // The same guard also requires an ACTIVE key epoch on a seal target.
    sqlx::query(
        "INSERT INTO group_key_epochs (group_id, epoch, status) VALUES ($1, 0, 'active') \
         ON CONFLICT DO NOTHING",
    )
    .bind(world.target_group)
    .execute(&pool)
    .await
    .expect("seed the active key epoch");
    let (plan, digest) = fx::create_plan_with_mode(&pool, &world, &[claim], "seal").await;
    assert_eq!(
        fx::plan_shape(&pool, plan).await.1,
        "seal",
        "CALIBRATION: the still-sealed count is scoped to seal-mode plans, so a restrict plan \
         here would assert the refusal against a mode that cannot produce it"
    );
    let correlation = fx::dispatch(&pool, &world, plan, "applying").await;
    fx::run_apply(&scoped, &fx::apply_job(plan, world.actor, &correlation), 50)
        .await
        .expect("apply");

    // The claim is now `group`, so migration 081's `claim_encryption_no_public_sealed`
    // permits the encryption row. Inserting it against a PUBLIC claim would
    // raise 42501, which is why this comes after the apply and not before it.
    fx::encrypt_claim(&pool, claim, world.target_group).await;

    let echoed = format!("b3:{}", hex::encode(digest));
    let err = epigraph_api::routes::privatization::revert_plan(
        epigraph_api::middleware::bearer::ViewerExtractor(
            epigraph_db::visibility::Viewer::resolve(&pool, world.actor)
                .await
                .expect("resolve the actor's viewer"),
        ),
        axum::extract::State(state.clone()),
        Some(axum::Extension(auth.clone())),
        axum::extract::Path(plan),
        axum::Json(epigraph_api::routes::privatization::RevertRequest {
            plan_digest: echoed.clone(),
        }),
    )
    .await
    .expect_err("a plan with a sealed item must not be revertible");
    assert!(
        matches!(&err, ApiError::Conflict { reason } if reason.contains('1')),
        "expected a 409 carrying the still-sealed count, got {err:?}"
    );
    assert_eq!(
        fx::plan_state(&pool, plan).await,
        "applied",
        "a refused revert must not move the plan"
    );

    // The positive direction, as far as this build can go: with the encryption
    // row gone the same request is accepted. This is what makes the assertion
    // above a measurement of the SEAL condition rather than of a revert that
    // never worked.
    sqlx::query("DELETE FROM claim_encryption WHERE claim_id = $1")
        .bind(claim)
        .execute(&pool)
        .await
        .expect("unseal");
    let (status, _) = epigraph_api::routes::privatization::revert_plan(
        epigraph_api::middleware::bearer::ViewerExtractor(
            epigraph_db::visibility::Viewer::resolve(&pool, world.actor)
                .await
                .expect("resolve the actor's viewer"),
        ),
        axum::extract::State(state.clone()),
        Some(axum::Extension(auth)),
        axum::extract::Path(plan),
        axum::Json(epigraph_api::routes::privatization::RevertRequest {
            plan_digest: echoed,
        }),
    )
    .await
    .expect("an unsealed plan must be revertible");
    assert_eq!(status, axum::http::StatusCode::ACCEPTED);
    assert_eq!(fx::plan_state(&pool, plan).await, "reverting");

    let queued: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jobs WHERE job_type = 'privatization_revert' AND state = 'pending'",
    )
    .fetch_one(&pool)
    .await
    .expect("count queued revert jobs");
    assert_eq!(
        queued, 1,
        "the dispatch must enqueue exactly one job. A dedup on `job_type` would have made a \
         second plan's job silently vanish, which is why the repo uses a plain enqueue"
    );

    let _ = Uuid::nil();
}
