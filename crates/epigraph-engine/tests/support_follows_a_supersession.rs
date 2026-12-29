//! Support counts on the successor after a supersession.
//!
//! A supersession re-points the retired claim's incoming support onto its
//! successor. The BBA of such a link used to stay on the retired claim, so the
//! successor showed live support and no belief, and what the successor
//! supports in turn lost its support. Now the link counts on the successor, worked
//! out from what the supporter believes when the cascade runs.
//!
//! The numbers. A claim's own evidence supports `h0` with mass 0.6. A
//! `supports` link passes on 0.56 of what its source believes. So with `S`
//! (belief 0.6) supporting `X`, and `X` supporting `T`, neither with evidence
//! of its own:
//!
//! * `X` counts 0.56 * 0.6 = 0.336 and shows 1 - 0.664 / 2 = 0.668;
//! * `T` counts 0.56 * 0.336 = 0.18816 and shows 1 - 0.81184 / 2 = 0.59408.
//!
//! After `X` is superseded, the old rule left the successor with no number and
//! `T` at 0.5. The new one gives 0.668 and 0.59408, the numbers from before.

#[path = "viewer_fixture.rs"]
mod fixture;

#[path = "../../epigraph-db/tests/support/retracted_bba_fixture.rs"]
mod retracted;

use epigraph_core::{ClaimId, TruthValue};
use epigraph_db::{ClaimRepository, MassFunctionRepository, PgPool, SupersedeActor, SupersedeTool};
use epigraph_engine::admin_cascade::{apply_after_supersede, CascadeCause, CascadeTrigger};
use epigraph_engine::edge_factor::{
    auto_wire_ds_for_edge, auto_wire_edge_if_epistemic, ensure_binary_frame,
    recompute_claim_cached_belief, EdgeFactorOutcome,
};
use epigraph_engine::retraction_cascade::CascadeReport;
use uuid::Uuid;

const OWN: f64 = 0.6;
const PASSED_ON: f64 = 0.56;
const X_SHOWS: f64 = 0.668;
const T_SHOWS: f64 = 0.59408;

struct World {
    pool: PgPool,
    /// The cascade runs here, as in production.
    maint: PgPool,
    _scoped: epigraph_db::ScopedPool,
    viewer: fixture::BypassViewer,
    agent: Uuid,
    group: Uuid,
    frame: Uuid,
}

async fn world(pool: PgPool) -> World {
    let maint = fixture::downgraded_pool(&pool, "epigraph_maintenance").await;
    let (scoped, viewer) = fixture::bypass(&pool).await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "moved-support").await;
    let frame = ensure_binary_frame(&mut pool.acquire().await.expect("acquire"), &viewer)
        .await
        .expect("binary frame");
    World {
        pool,
        maint,
        _scoped: scoped,
        viewer,
        agent,
        group,
        frame,
    }
}

/// A claim with no evidence of its own.
async fn bare(w: &World, tag: &str) -> Uuid {
    fixture::seed_public_claim(&w.pool, w.agent, tag).await
}

async fn evidence(w: &World, claim: Uuid, m: f64) {
    let ev = fixture::seed_evidence(&w.pool, claim, "testimony").await;
    MassFunctionRepository::store_for_evidence(
        &w.pool,
        claim,
        w.frame,
        Some(w.agent),
        Some(ev),
        &serde_json::json!({"0": m, "0,1": 1.0 - m}),
        None,
        Some("auto_wire"),
        Some(1.0),
        None,
        "unknown",
        Some(ev),
    )
    .await
    .expect("store a BBA");
    let mut conn = w.pool.acquire().await.expect("acquire");
    recompute_claim_cached_belief(&mut conn, &w.viewer, claim)
        .await
        .expect("fold");
}

async fn believed(w: &World, tag: &str) -> Uuid {
    let id = bare(w, tag).await;
    evidence(w, id, OWN).await;
    id
}

async fn link(w: &World, from: Uuid, to: Uuid, rel: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', $3) RETURNING id",
    )
    .bind(from)
    .bind(to)
    .bind(rel)
    .fetch_one(&w.pool)
    .await
    .expect("insert a link")
}

/// A wired `supports` link.
async fn supports(w: &World, from: Uuid, to: Uuid) -> Uuid {
    wired(w, from, to, "supports").await
}

async fn wired(w: &World, from: Uuid, to: Uuid, rel: &str) -> Uuid {
    let edge = link(w, from, to, rel).await;
    let mut conn = w.pool.acquire().await.expect("acquire");
    let wired = auto_wire_ds_for_edge(&mut conn, &w.viewer, edge, w.agent, from, to, rel)
        .await
        .expect("wire");
    assert_eq!(wired, EdgeFactorOutcome::Wired, "PREMISE");
    edge
}

/// The supersede act alone, as when its cascade is deferred.
async fn act(w: &World, old: Uuid) -> Uuid {
    let mut tx = w.pool.begin().await.expect("begin");
    let (new, _) = ClaimRepository::supersede_act_conn(
        &mut tx,
        None,
        ClaimId::from_uuid(old),
        &format!("a restatement of {old}"),
        TruthValue::clamped(0.5),
        "restated",
        SupersedeActor::new(w.agent, SupersedeTool::SupersedeClaim),
    )
    .await
    .expect("the supersede act");
    tx.commit().await.expect("commit the act");
    new
}

/// The cascade of that act, first run or replay, on the maintenance role.
async fn cascade(w: &World, old: Uuid, new: Uuid) -> CascadeReport {
    let trigger = CascadeTrigger::new(CascadeCause::Supersede, Some(w.agent), None, old, Some(new));
    let mut conn = w.maint.acquire().await.expect("acquire maintenance");
    let (_, report) =
        apply_after_supersede(&mut conn, &w.viewer, &w.viewer, &trigger, old, new).await;
    assert!(report.errors.is_empty(), "{report:?}");
    report
}

async fn betp(w: &World, claim: Uuid) -> Option<f64> {
    sqlx::query_scalar("SELECT pignistic_prob FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(&w.pool)
        .await
        .expect("read the pignistic probability")
}

async fn expect(w: &World, claim: Uuid, want: f64, what: &str) {
    let got = betp(w, claim).await;
    assert!(
        got.is_some_and(|g| (g - want).abs() < 1e-9),
        "{what}: expected {want}, got {got:?}"
    );
}

/// The claims that hold a live BBA of `edge`, one entry per BBA.
async fn holders(w: &World, edge: Uuid) -> Vec<Uuid> {
    sqlx::query_scalar(
        "SELECT claim_id FROM mass_functions \
          WHERE slot_kind = 'edge' AND slot_id = $1 AND retracted_at IS NULL",
    )
    .bind(edge)
    .fetch_all(&w.pool)
    .await
    .expect("read the holders")
}

/// S supports X, X supports T: the module's worked example.
#[sqlx::test(migrations = "../../migrations")]
async fn the_successor_counts_the_support_that_moved_to_it(pool: PgPool) {
    let w = world(pool).await;
    let (s, x, t) = (
        believed(&w, "S").await,
        bare(&w, "X").await,
        bare(&w, "T").await,
    );
    let into = supports(&w, s, x).await;
    let out = supports(&w, x, t).await;
    expect(&w, x, X_SHOWS, "PREMISE").await;
    expect(&w, t, T_SHOWS, "PREMISE").await;

    let new = act(&w, x).await;
    let report = cascade(&w, x, new).await;
    for (when, again) in [("the first run", false), ("a replay", true)] {
        if again {
            cascade(&w, x, new).await;
        }
        expect(&w, new, X_SHOWS, when).await;
        expect(&w, t, T_SHOWS, when).await;
        expect(&w, x, 0.5, "the retired claim holds nothing now").await;
        assert_eq!(holders(&w, into).await, vec![new], "{when}");
        assert_eq!(holders(&w, out).await, vec![t], "{when}");
    }
    for claim in [new, t] {
        assert!(report.recomputed.contains(&claim), "{claim}: {report:?}");
    }
    assert!(report.unbacked.contains(&x), "{report:?}");
}

/// The successor's number is what the supporter gives now, not a copy: the
/// supporter gained evidence after the link was wired and nothing re-derived
/// the link. Its belief is now 1 - 0.4 * 0.4 = 0.84.
#[sqlx::test(migrations = "../../migrations")]
async fn the_support_is_worked_out_from_what_the_supporter_believes_now(pool: PgPool) {
    let w = world(pool).await;
    let (s, x) = (believed(&w, "S").await, bare(&w, "X").await);
    supports(&w, s, x).await;
    evidence(&w, s, OWN).await;
    expect(&w, x, X_SHOWS, "PREMISE: X still counts the old belief").await;

    let new = act(&w, x).await;
    cascade(&w, x, new).await;
    expect(
        &w,
        new,
        1.0 - (1.0 - PASSED_ON * 0.84) / 2.0,
        "the successor",
    )
    .await;
}

/// The successor adds the moved support to evidence of its own, and the support
/// of a claim that was retired since does not count.
#[sqlx::test(migrations = "../../migrations")]
async fn only_a_current_supporter_counts_beside_the_successors_own_evidence(pool: PgPool) {
    let w = world(pool).await;
    let (s, gone, x) = (
        believed(&w, "S").await,
        believed(&w, "S, retired").await,
        bare(&w, "X").await,
    );
    supports(&w, s, x).await;
    let from_gone = supports(&w, gone, x).await;
    let new = act(&w, x).await;
    evidence(&w, new, OWN).await;
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(gone)
        .execute(&w.pool)
        .await
        .expect("retire a supporter");
    cascade(&w, x, new).await;
    expect(
        &w,
        new,
        1.0 - (1.0 - OWN) * (1.0 - PASSED_ON * OWN) / 2.0,
        "own evidence and one supporter",
    )
    .await;
    assert_eq!(holders(&w, from_gone).await, vec![x], "it was not moved");
}

/// A supporter that believes nothing now gives nothing, and the link is free to
/// be wired when it believes again.
#[sqlx::test(migrations = "../../migrations")]
async fn a_supporter_without_a_belief_leaves_its_link_free(pool: PgPool) {
    let w = world(pool).await;
    let (s, x) = (believed(&w, "S").await, bare(&w, "X").await);
    let edge = supports(&w, s, x).await;
    sqlx::query(
        "UPDATE claims SET belief = NULL, plausibility = NULL, pignistic_prob = NULL WHERE id = $1",
    )
    .bind(s)
    .execute(&w.pool)
    .await
    .expect("take the belief away");
    let new = act(&w, x).await;
    cascade(&w, x, new).await;
    assert_eq!(betp(&w, new).await, None);
    assert!(holders(&w, edge).await.is_empty());

    let mut conn = w.pool.acquire().await.expect("acquire");
    recompute_claim_cached_belief(&mut conn, &w.viewer, s)
        .await
        .expect("believe again");
    let woken = auto_wire_edge_if_epistemic(
        &mut conn, &w.viewer, false, edge, s, "claim", new, "claim", "supports", w.agent,
    )
    .await;
    assert_eq!(woken, Some(EdgeFactorOutcome::Wired));
    expect(&w, new, X_SHOWS, "woken").await;
}

/// A BBA someone retracted is not brought back on the successor, and a link of
/// a kind that carries no belief gives none.
#[sqlx::test(migrations = "../../migrations")]
async fn a_retracted_or_neutral_link_gives_the_successor_nothing(pool: PgPool) {
    let w = world(pool).await;
    let (s, x) = (
        believed(&w, "S").await,
        fixture::seed_owned_public_claim(&w.pool, w.agent, w.group, "X").await,
    );
    let edge = supports(&w, s, x).await;
    link(&w, s, x, "derives_from").await;
    let row: Uuid = sqlx::query_scalar("SELECT id FROM mass_functions WHERE slot_id = $1")
        .bind(edge)
        .fetch_one(&w.pool)
        .await
        .expect("its BBA");
    retracted::retract_through_definer(&w.pool, row).await;

    let new = act(&w, x).await;
    cascade(&w, x, new).await;
    assert_eq!(betp(&w, new).await, None);
    assert_eq!(
        retracted::row_state(&w.pool, row).await,
        Some((x, true)),
        "kept for audit where it was"
    );
}

/// A link that contradicts the retired claim stays with it: the edge migration
/// leaves it there, since it was made against the old wording. So the successor
/// of a claim with one supporter and one contradiction (0.4759) counts the
/// support alone, 0.668, until the contradiction is made against it as well.
#[sqlx::test(migrations = "../../migrations")]
async fn a_contradiction_stays_with_the_retired_claim(pool: PgPool) {
    let w = world(pool).await;
    let (s, c, x) = (
        believed(&w, "S").await,
        believed(&w, "C").await,
        bare(&w, "X").await,
    );
    let into = supports(&w, s, x).await;
    let against = wired(&w, c, x, "contradicts").await;
    expect(&w, x, 0.475_944_796_744_987, "PREMISE").await;

    let new = act(&w, x).await;
    for when in ["the first run", "a second one"] {
        cascade(&w, x, new).await;
        expect(&w, new, X_SHOWS, when).await;
        assert_eq!(holders(&w, into).await, vec![new], "{when}");
        assert_eq!(holders(&w, against).await, vec![x], "{when}");
    }
}

/// An observation that supports a claim stays on the retired version of a
/// workflow step, and follows any other claim. A private workflow the claim's
/// owner cannot read makes no step of it: the observation counts on the
/// successor, 0.668, where the old rule left it behind and the successor
/// without a number.
#[sqlx::test(migrations = "../../migrations")]
async fn an_observation_counts_on_the_successor_of_a_claim_that_is_no_step(pool: PgPool) {
    let w = world(pool).await;
    let (_, other) = fixture::seed_agent_with_group(&w.pool, "moved-support-other").await;
    for (workflow_group, is_step) in [(w.group, true), (other, false)] {
        let x = fixture::seed_owned_public_claim(&w.pool, w.agent, w.group, "X").await;
        let workflow: Uuid = sqlx::query_scalar(
            "INSERT INTO workflows (id, canonical_name, generation, goal, visibility, \
                                    owner_group_id) \
             VALUES (gen_random_uuid(), $1, 0, 'measure the yield', 'group', $2) RETURNING id",
        )
        .bind(format!("private-{x}"))
        .bind(workflow_group)
        .fetch_one(&w.pool)
        .await
        .expect("seed a private workflow");
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, 'workflow', $2, 'claim', 'executes')",
        )
        .bind(workflow)
        .bind(x)
        .execute(&w.pool)
        .await
        .expect("the workflow executes X");
        let seen = believed(&w, "an observation").await;
        sqlx::query("UPDATE claims SET labels = ARRAY['observation'] WHERE id = $1")
            .bind(seen)
            .execute(&w.pool)
            .await
            .expect("label the observation");
        let edge = supports(&w, seen, x).await;
        expect(&w, x, X_SHOWS, "PREMISE").await;

        let new = act(&w, x).await;
        for when in ["the first run", "a second one"] {
            cascade(&w, x, new).await;
            if is_step {
                assert_eq!(betp(&w, new).await, None, "{when}");
                expect(&w, x, X_SHOWS, when).await;
                assert_eq!(holders(&w, edge).await, vec![x], "{when}");
            } else {
                expect(&w, new, X_SHOWS, when).await;
                assert_eq!(holders(&w, edge).await, vec![new], "{when}");
            }
        }
    }
}

/// A supporter the successor's readers may not all read is stored and does not
/// move the successor's number, as when its link is first wired, and the report
/// does not name the successor.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_supporter_stays_out_of_a_public_successors_number(pool: PgPool) {
    let w = world(pool).await;
    let s = fixture::seed_group_claim(&w.pool, w.agent, w.group, "private S").await;
    evidence(&w, s, OWN).await;
    let x = bare(&w, "X").await;
    let edge = supports(&w, s, x).await;
    assert_eq!(betp(&w, x).await, None, "PREMISE");

    let new = act(&w, x).await;
    let report = cascade(&w, x, new).await;
    assert_eq!(betp(&w, new).await, None);
    assert_eq!(holders(&w, edge).await, vec![new]);
    assert!(
        !report.targets.contains(&new) && !report.unchanged.contains(&new),
        "{report:?}"
    );
}

/// A successor that is a compound keeps its cache; what it supports counts the
/// fold of the support that moved to it. The retired claim's cache stays too.
#[sqlx::test(migrations = "../../migrations")]
async fn a_compound_successor_passes_the_moved_support_on(pool: PgPool) {
    let w = world(pool).await;
    let (s, x, t) = (
        believed(&w, "S").await,
        bare(&w, "X").await,
        bare(&w, "T").await,
    );
    let into = supports(&w, s, x).await;
    supports(&w, x, t).await;
    for n in 0..2 {
        let atom = bare(&w, &format!("atom {n}")).await;
        link(&w, x, atom, "decomposes_to").await;
    }
    let new = act(&w, x).await;
    cascade(&w, x, new).await;
    assert_eq!(
        betp(&w, new).await,
        None,
        "a compound's cache is not written"
    );
    assert_eq!(holders(&w, into).await, vec![new]);
    expect(&w, x, X_SHOWS, "the retired compound keeps its cache").await;
    expect(&w, t, T_SHOWS, "what the successor supports").await;
}

/// Two supersessions in a row end the same whether each cascade ran at once or
/// both were deferred: the support goes to the last version.
#[sqlx::test(migrations = "../../migrations")]
async fn a_chain_ends_the_same_at_once_and_deferred(pool: PgPool) {
    let w = world(pool).await;
    for deferred in [false, true] {
        let (s, x, t) = (
            believed(&w, "S").await,
            bare(&w, "X").await,
            bare(&w, "T").await,
        );
        let edge = supports(&w, s, x).await;
        supports(&w, x, t).await;
        let mid = act(&w, x).await;
        if !deferred {
            cascade(&w, x, mid).await;
        }
        let last = act(&w, mid).await;
        if deferred {
            cascade(&w, x, mid).await;
        }
        cascade(&w, mid, last).await;
        let what = format!("deferred: {deferred}");
        expect(&w, last, X_SHOWS, &what).await;
        expect(&w, t, T_SHOWS, &what).await;
        assert_eq!(holders(&w, edge).await, vec![last], "{what}");
    }
}
