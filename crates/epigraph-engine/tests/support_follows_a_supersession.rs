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
use epigraph_engine::admin_cascade::{
    apply_after_supersede, replay_deferred, CascadeCause, CascadeState, CascadeStatus,
    CascadeTrigger,
};
use epigraph_engine::edge_factor::{
    auto_wire_ds_for_edge, auto_wire_edge_if_epistemic, ensure_binary_frame,
    recompute_claim_cached_belief, EdgeFactorOutcome,
};
use epigraph_engine::retraction_cascade::{cascade_after_supersede, CascadeReport};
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

/// The cascade with its errors handed back.
async fn try_cascade(w: &World, old: Uuid, new: Uuid) -> (CascadeStatus, CascadeReport) {
    let trigger = CascadeTrigger::new(CascadeCause::Supersede, Some(w.agent), None, old, Some(new));
    let mut conn = w.maint.acquire().await.expect("acquire maintenance");
    apply_after_supersede(&mut conn, &w.viewer, &w.viewer, &trigger, old, new).await
}

/// The supporters the report says were left out.
fn left_out(report: &CascadeReport) -> Vec<Uuid> {
    let report = serde_json::to_value(report).expect("a report");
    serde_json::from_value(report["support_left_out"].clone()).unwrap_or_default()
}

async fn exec(w: &World, sql: &str) {
    sqlx::raw_sql(sql).execute(&w.pool).await.expect("exec");
}

/// `X` and `S` support each other and only `X` has evidence. The successor does
/// not inherit it, so neither claim has any support left: what `X` gave `S`
/// does not come back through `S`. (Read from `S`'s belief as it was, the
/// successor showed 1 - (1 - 0.56 * 0.336) / 2 = 0.59408.)
#[sqlx::test(migrations = "../../migrations")]
async fn a_retired_claims_own_evidence_does_not_return_through_its_supporter(pool: PgPool) {
    let w = world(pool).await;
    let (x, s) = (believed(&w, "X").await, bare(&w, "S").await);
    supports(&w, x, s).await;
    let back = supports(&w, s, x).await;
    expect(&w, s, X_SHOWS, "PREMISE").await;

    let new = act(&w, x).await;
    for when in ["the first run", "a second one", "a third one"] {
        let report = cascade(&w, x, new).await;
        assert_eq!(betp(&w, new).await, None, "{when}");
        expect(&w, s, 0.5, when).await;
        assert!(holders(&w, back).await.is_empty(), "{when}");
        assert!(left_out(&report).is_empty(), "{when}: {report:?}");
    }
}

/// The same loop where `S` has evidence of its own, 0.6: the successor counts
/// that and nothing else, 0.668, and gives `S` 0.56 * 0.336 in turn.
#[sqlx::test(migrations = "../../migrations")]
async fn a_supporter_in_a_loop_counts_with_its_own_evidence(pool: PgPool) {
    let w = world(pool).await;
    let (x, s) = (believed(&w, "X").await, believed(&w, "S").await);
    supports(&w, x, s).await;
    let back = supports(&w, s, x).await;

    let new = act(&w, x).await;
    let s_shows = 1.0 - (1.0 - OWN) * (1.0 - PASSED_ON * PASSED_ON * OWN) / 2.0;
    for when in ["the first run", "a second one", "a third one"] {
        cascade(&w, x, new).await;
        expect(&w, new, X_SHOWS, when).await;
        expect(&w, s, s_shows, when).await;
        assert_eq!(holders(&w, back).await, vec![new], "{when}");
    }
}

/// `X` supports `T`, `T` supports `S`, `S` supports `X`, and only `X` has
/// evidence. `S` still holds what came from `X`, which one step cannot take out
/// of it, so it does not count on the successor: the report names it, and its
/// BBA stays where it was. An ordinary supporter beside it counts.
#[sqlx::test(migrations = "../../migrations")]
async fn a_supporter_further_down_the_loop_is_left_out_and_named(pool: PgPool) {
    let w = world(pool).await;
    for with_another in [false, true] {
        let (x, t, s) = (
            believed(&w, "X").await,
            bare(&w, "T").await,
            bare(&w, "S").await,
        );
        supports(&w, x, t).await;
        supports(&w, t, s).await;
        let back = supports(&w, s, x).await;
        if with_another {
            let other = believed(&w, "another supporter").await;
            supports(&w, other, x).await;
        }
        let new = act(&w, x).await;
        for when in ["the first run", "a second one"] {
            let report = cascade(&w, x, new).await;
            if with_another {
                expect(&w, new, X_SHOWS, when).await;
                expect(&w, t, T_SHOWS, when).await;
            } else {
                assert_eq!(betp(&w, new).await, None, "{when}");
                expect(&w, t, 0.5, when).await;
            }
            assert_eq!(left_out(&report), vec![s], "{when}: {report:?}");
            assert_eq!(holders(&w, back).await, vec![x], "{when}");
        }
    }
}

async fn make_compound(w: &World, claim: Uuid) {
    for n in 0..2 {
        let atom = bare(w, &format!("atom {n} of {claim}")).await;
        link(w, claim, atom, "decomposes_to").await;
    }
}

/// A run that finds nothing to move leaves what a compound successor passes on:
/// the second and third run, and a first one where the compound has evidence of
/// its own and nobody supported the retired claim.
#[sqlx::test(migrations = "../../migrations")]
async fn a_compound_successor_passes_the_same_on_in_every_run(pool: PgPool) {
    let w = world(pool).await;
    for supported in [true, false] {
        let (x, t) = (bare(&w, "X").await, bare(&w, "T").await);
        let s = believed(&w, "S").await;
        let into = supports(&w, s, x).await;
        supports(&w, x, t).await;
        make_compound(&w, x).await;
        let new = act(&w, x).await;
        if !supported {
            sqlx::query("UPDATE edges SET valid_to = now() - interval '1 hour' WHERE id = $1")
                .bind(into)
                .execute(&w.pool)
                .await
                .expect("retire the support");
            evidence(&w, new, PASSED_ON * OWN).await;
            // A compound's cache is its atoms' business, not this fold's.
            sqlx::query(
                "UPDATE claims SET belief = NULL, plausibility = NULL, pignistic_prob = NULL \
                  WHERE id = $1",
            )
            .bind(new)
            .execute(&w.pool)
            .await
            .expect("clear the cache");
        }
        for when in ["the first run", "a second one", "a third one"] {
            cascade(&w, x, new).await;
            expect(&w, t, T_SHOWS, &format!("supported: {supported}, {when}")).await;
        }
    }
}

/// Refuse, while a row stands in `test_block`, a write of a BBA held by the
/// claim it names (`insert`) or of that claim's cache (`fold`).
async fn install_block(w: &World) {
    exec(
        w,
        "CREATE TABLE public.test_block (id uuid, what text); \
         GRANT SELECT ON public.test_block TO PUBLIC; \
         CREATE FUNCTION public.test_block_bba() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
           IF EXISTS (SELECT 1 FROM public.test_block b \
                       WHERE b.id = NEW.claim_id AND b.what = 'insert') \
           THEN RAISE EXCEPTION 'blocked'; END IF; RETURN NEW; END $$; \
         CREATE TRIGGER test_block_bba BEFORE INSERT ON mass_functions \
           FOR EACH ROW EXECUTE FUNCTION public.test_block_bba(); \
         CREATE FUNCTION public.test_block_fold() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
           IF EXISTS (SELECT 1 FROM public.test_block b \
                       WHERE b.id = NEW.id AND b.what = 'fold') \
           THEN RAISE EXCEPTION 'blocked'; END IF; RETURN NEW; END $$; \
         CREATE TRIGGER test_block_fold BEFORE UPDATE OF belief ON claims \
           FOR EACH ROW EXECUTE FUNCTION public.test_block_fold();",
    )
    .await;
}

async fn block(w: &World, claim: Uuid, what: &str) {
    sqlx::query("INSERT INTO test_block VALUES ($1, $2)")
        .bind(claim)
        .bind(what)
        .execute(&w.pool)
        .await
        .expect("block");
}

/// When what a compound successor passes on cannot be read, its links stay as
/// they are and the report says so; the next run that can read it is right.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unreadable_compound_leaves_what_it_supports_alone(pool: PgPool) {
    let w = world(pool).await;
    install_block(&w).await;
    let (s, x, t) = (
        believed(&w, "S").await,
        bare(&w, "X").await,
        bare(&w, "T").await,
    );
    supports(&w, s, x).await;
    supports(&w, x, t).await;
    make_compound(&w, x).await;
    let new = act(&w, x).await;
    block(&w, new, "fold").await;
    let (_, report) = try_cascade(&w, x, new).await;
    assert!(!report.errors.is_empty(), "PREMISE: {report:?}");
    expect(&w, t, T_SHOWS, "unreadable").await;
    exec(&w, "DELETE FROM test_block").await;
    cascade(&w, x, new).await;
    expect(&w, t, T_SHOWS, "readable again").await;
}

/// Move the edges of a supersession, without its belief step.
async fn migrate(conn: &mut sqlx::PgConnection, w: &World, old: Uuid, new: Uuid) {
    ClaimRepository::migrate_superseded_edges_to_head_conn(conn, &w.viewer, old, new)
        .await
        .expect("move the edges");
}

/// Until a statement waits for a lock, two minutes at most.
async fn until_someone_waits(w: &World) {
    for _ in 0..1200 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted \
                             AND pid IN (SELECT pid FROM pg_stat_activity \
                                          WHERE datname = current_database()))",
        )
        .fetch_one(&w.pool)
        .await
        .expect("read the locks");
        if waiting {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("nobody waited for a lock");
}

/// The successor is replaced while its cascade waits for it. The support goes to
/// where the links point by then, not to the claim the cascade was started for.
#[sqlx::test(migrations = "../../migrations")]
async fn support_follows_a_successor_that_is_replaced_during_the_cascade(pool: PgPool) {
    let w = world(pool).await;
    let (s, x, t) = (
        believed(&w, "S").await,
        bare(&w, "X").await,
        bare(&w, "T").await,
    );
    let into = supports(&w, s, x).await;
    let out = supports(&w, x, t).await;
    let mid = act(&w, x).await;
    let mut maint = w.maint.acquire().await.expect("acquire maintenance");
    migrate(&mut maint, &w, x, mid).await;

    // The later supersession, act and edge migration, not yet committed.
    let mut later = w.pool.begin().await.expect("begin");
    let (last, _) = ClaimRepository::supersede_act_conn(
        &mut later,
        None,
        ClaimId::from_uuid(mid),
        "restated once more",
        TruthValue::clamped(0.5),
        "restated",
        SupersedeActor::new(w.agent, SupersedeTool::SupersedeClaim),
    )
    .await
    .expect("the later act");
    migrate(&mut later, &w, mid, last).await;

    let first = cascade_after_supersede(&mut maint, &w.viewer, x, mid);
    let commit = async {
        until_someone_waits(&w).await;
        later.commit().await.expect("commit the later supersession");
    };
    let (report, ()) = tokio::join!(first, commit);
    assert!(report.errors.is_empty(), "{report:?}");
    drop(maint);
    assert_eq!(holders(&w, into).await, vec![last], "after the first one");
    expect(&w, last, X_SHOWS, "after the first one").await;

    for when in ["its own cascade", "a replay of it"] {
        cascade(&w, mid, last).await;
        expect(&w, last, X_SHOWS, when).await;
        expect(&w, t, T_SHOWS, when).await;
        assert_eq!(holders(&w, into).await, vec![last], "{when}");
        assert_eq!(holders(&w, out).await, vec![t], "{when}");
        assert!(!betp(&w, mid).await.is_some_and(|b| b > 0.5), "{when}");
    }
}

/// The two supersessions of a chain cascading at the same time, started at
/// different moments: every link ends on the last claim, once.
#[sqlx::test(migrations = "../../migrations")]
async fn two_supersessions_in_a_row_leave_no_support_behind(pool: PgPool) {
    let w = world(pool).await;
    for wait in [0u64, 20, 60, 150] {
        let (x, t) = (bare(&w, "X").await, bare(&w, "T").await);
        let mut into = Vec::new();
        for n in 0..25 {
            let s = bare(&w, &format!("S{n}")).await;
            evidence(&w, s, 0.05).await;
            into.push(supports(&w, s, x).await);
        }
        supports(&w, x, t).await;
        let (x_was, t_was) = (betp(&w, x).await.unwrap(), betp(&w, t).await.unwrap());
        let mid = act(&w, x).await;
        let second = async {
            tokio::time::sleep(std::time::Duration::from_millis(wait)).await;
            let last = act(&w, mid).await;
            cascade(&w, mid, last).await;
            last
        };
        let (_, last) = tokio::join!(cascade(&w, x, mid), second);
        let what = format!("started after {wait} ms");
        for edge in into {
            assert_eq!(holders(&w, edge).await, vec![last], "{what}");
        }
        expect(&w, last, x_was, &what).await;
        expect(&w, t, t_was, &what).await;
    }
}

/// The later supersession cascades first (the earlier one failed, or is still
/// queued): it takes the support left on every earlier version, and what the
/// claim supports keeps its number. The late cascade then changes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_later_supersession_that_cascades_first_takes_all_the_support(pool: PgPool) {
    let w = world(pool).await;
    let (s, x, t) = (
        believed(&w, "S").await,
        bare(&w, "X").await,
        bare(&w, "T").await,
    );
    let into = supports(&w, s, x).await;
    let out = supports(&w, x, t).await;
    let (x_was, t_was) = (betp(&w, x).await.unwrap(), betp(&w, t).await.unwrap());
    // Each act's edge move is committed, and no belief step has run.
    let mut maint = w.maint.acquire().await.expect("acquire maintenance");
    let one = act(&w, x).await;
    migrate(&mut maint, &w, x, one).await;
    let two = act(&w, one).await;
    migrate(&mut maint, &w, one, two).await;
    let three = act(&w, two).await;
    drop(maint);

    for (old, new) in [(two, three), (x, one), (one, two), (two, three)] {
        cascade(&w, old, new).await;
        expect(&w, three, x_was, "the claim now current").await;
        expect(&w, t, t_was, "what it supports").await;
        assert_eq!(holders(&w, into).await, vec![three]);
        assert_eq!(holders(&w, out).await, vec![t]);
    }
}

/// The order of the locks: the claims a cascade writes come before the links it
/// moves. While it waits for the successor it holds no link, so a supersession
/// that has the claim and wants the link is not blocked by it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_cascade_that_waits_for_a_claim_holds_no_link(pool: PgPool) {
    let w = world(pool).await;
    let (s, x) = (believed(&w, "S").await, bare(&w, "X").await);
    let into = supports(&w, s, x).await;
    let new = act(&w, x).await;
    let mut maint = w.maint.acquire().await.expect("acquire maintenance");
    migrate(&mut maint, &w, x, new).await;

    let mut other = w.pool.begin().await.expect("begin");
    sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR UPDATE")
        .bind(new)
        .execute(&mut *other)
        .await
        .expect("hold the successor");
    let release = async {
        until_someone_waits(&w).await;
        let free = sqlx::query("SELECT 1 FROM edges WHERE id = $1 FOR UPDATE NOWAIT")
            .bind(into)
            .execute(&mut *other)
            .await;
        other.rollback().await.expect("let the cascade go on");
        free
    };
    let (report, free) = tokio::join!(
        cascade_after_supersede(&mut maint, &w.viewer, x, new),
        release
    );
    free.expect("the waiting cascade holds no link");
    assert!(report.errors.is_empty(), "{report:?}");
    expect(&w, new, X_SHOWS, "after the wait").await;
}

/// The cascade of one supersession run twice at the same time counts each
/// supporter once.
#[sqlx::test(migrations = "../../migrations")]
async fn two_runs_at_the_same_time_count_the_support_once(pool: PgPool) {
    let w = world(pool).await;
    for n in 0..8 {
        let (s, x, t) = (
            believed(&w, "S").await,
            bare(&w, &format!("X{n}")).await,
            bare(&w, &format!("T{n}")).await,
        );
        let into = supports(&w, s, x).await;
        let out = supports(&w, x, t).await;
        let new = act(&w, x).await;
        tokio::join!(cascade(&w, x, new), cascade(&w, x, new));
        assert_eq!(holders(&w, into).await, vec![new]);
        assert_eq!(holders(&w, out).await, vec![t]);
        expect(&w, new, X_SHOWS, "the successor").await;
        expect(&w, t, T_SHOWS, "what it supports").await;
    }
}

/// A link that was retired after its edge moved gives the successor nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_retired_link_moves_no_support(pool: PgPool) {
    let w = world(pool).await;
    let (s, x) = (believed(&w, "S").await, bare(&w, "X").await);
    let into = supports(&w, s, x).await;
    let new = act(&w, x).await;
    let mut maint = w.maint.acquire().await.expect("acquire maintenance");
    migrate(&mut maint, &w, x, new).await;
    drop(maint);
    sqlx::query("UPDATE edges SET valid_to = now() - interval '1 hour' WHERE id = $1")
        .bind(into)
        .execute(&w.pool)
        .await
        .expect("retire the link");
    cascade(&w, x, new).await;
    assert_eq!(betp(&w, new).await, None);
    assert_eq!(holders(&w, into).await, vec![x], "it was not moved");
}

/// The successor's number is written once, however many links move to it.
#[sqlx::test(migrations = "../../migrations")]
async fn the_successor_is_folded_once_for_all_its_supporters(pool: PgPool) {
    let w = world(pool).await;
    exec(
        &w,
        "CREATE TABLE public.test_folds (id uuid); \
         GRANT INSERT ON public.test_folds TO PUBLIC; \
         CREATE FUNCTION public.test_count_fold() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
           INSERT INTO public.test_folds VALUES (NEW.id); RETURN NEW; END $$; \
         CREATE TRIGGER test_count_fold BEFORE UPDATE OF belief ON claims \
           FOR EACH ROW EXECUTE FUNCTION public.test_count_fold();",
    )
    .await;
    let x = bare(&w, "X").await;
    for n in 0..5 {
        let s = believed(&w, &format!("S{n}")).await;
        supports(&w, s, x).await;
    }
    let new = act(&w, x).await;
    cascade(&w, x, new).await;
    let folds: i64 = sqlx::query_scalar("SELECT count(*) FROM test_folds WHERE id = $1")
        .bind(new)
        .fetch_one(&w.pool)
        .await
        .expect("count");
    assert_eq!(folds, 1);
    let want = 1.0 - (1.0 - PASSED_ON * OWN).powi(5) / 2.0;
    expect(&w, new, want, "five supporters").await;
}

/// The replay's view: how many it applied, how many failed, how many it holds
/// back after two failures.
async fn replay(w: &World) -> (usize, usize, usize) {
    let mut conn = w.maint.acquire().await.expect("acquire maintenance");
    let r = replay_deferred(&mut conn, &w.viewer, "test", 10, 2)
        .await
        .expect("replay");
    (r.applied, r.failed, r.stuck.len())
}

/// A link that could not be counted leaves the cascade pending although its
/// edges have moved: the replay counts it, and then has nothing left to do.
#[sqlx::test(migrations = "../../migrations")]
async fn a_replay_finishes_a_belief_step_that_failed(pool: PgPool) {
    let w = world(pool).await;
    install_block(&w).await;
    for blocked_successor in [true, false] {
        let (s, x, t) = (
            believed(&w, "S").await,
            bare(&w, "X").await,
            bare(&w, "T").await,
        );
        supports(&w, s, x).await;
        supports(&w, x, t).await;
        let new = act(&w, x).await;
        block(&w, if blocked_successor { new } else { t }, "insert").await;
        let (status, report) = try_cascade(&w, x, new).await;
        assert_eq!(status.status, CascadeState::Applied, "the edges moved");
        assert!(!report.errors.is_empty(), "PREMISE: {report:?}");

        exec(&w, "DELETE FROM test_block").await;
        assert_eq!(replay(&w).await, (1, 0, 0), "{blocked_successor}");
        expect(&w, new, X_SHOWS, "after the replay").await;
        expect(&w, t, T_SHOWS, "after the replay").await;
        assert_eq!(replay(&w).await, (0, 0, 0), "{blocked_successor}");
    }
}

/// A belief step that fails every time is held back for an operator like any
/// other cascade, not retried without end.
#[sqlx::test(migrations = "../../migrations")]
async fn a_belief_step_that_keeps_failing_is_held_back(pool: PgPool) {
    let w = world(pool).await;
    install_block(&w).await;
    let (s, x) = (believed(&w, "S").await, bare(&w, "X").await);
    supports(&w, s, x).await;
    let new = act(&w, x).await;
    block(&w, new, "insert").await;
    let (status, _) = try_cascade(&w, x, new).await;
    assert!(
        status
            .reason
            .is_some_and(|r| r.contains("replayable") && !r.contains("blocked")),
        "the caller is told, without the error's text"
    );
    assert_eq!(replay(&w).await, (0, 1, 1), "the second failure");
    assert_eq!(replay(&w).await, (0, 0, 1), "held back");
}

/// The successor held the same link already, and it counted nowhere: unwired,
/// or not accepted yet. The support counts on the successor all the same, once.
/// A candidate stays a candidate.
#[sqlx::test(migrations = "../../migrations")]
async fn a_twin_that_carries_nothing_does_not_block_the_support(pool: PgPool) {
    let w = world(pool).await;
    for (rel, state, matcher) in [
        ("supports", "committed", false),
        ("supports", "candidate", false),
        ("corroborates", "committed", true),
    ] {
        let what = format!("{rel} {state}");
        let (s, x) = (believed(&w, "S").await, bare(&w, "X").await);
        let into = wired(&w, s, x, rel).await;
        let x_was = betp(&w, x).await.expect("X counts it");
        let new = act(&w, x).await;
        let twin: Uuid = sqlx::query_scalar(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                                candidate_state) \
             VALUES ($1, 'claim', $2, 'claim', $3, $4::public.epigraph_candidate_state) \
             RETURNING id",
        )
        .bind(s)
        .bind(new)
        .bind(rel)
        .bind(state)
        .fetch_one(&w.pool)
        .await
        .expect("insert the twin");
        if matcher {
            sqlx::query(
                "UPDATE edges SET properties = '{\"source\": \"cross_source_matcher\"}' \
                  WHERE id = ANY($1)",
            )
            .bind([into, twin])
            .execute(&w.pool)
            .await
            .expect("the matcher wrote both");
        }
        let wired_edge = if state == "committed" { twin } else { into };
        for when in ["the first run", "a second one"] {
            cascade(&w, x, new).await;
            expect(&w, new, x_was, &format!("{what}, {when}")).await;
            assert_eq!(
                holders(&w, wired_edge).await,
                vec![new],
                "{what}, {when}: the one that counts"
            );
        }
        if state != "committed" {
            assert!(holders(&w, twin).await.is_empty(), "{what}");
        }
    }
}

/// Where a unique index allows the pair one link, an undecided twin keeps the
/// place and the cascade does not fail over it.
#[sqlx::test(migrations = "../../migrations")]
async fn an_undecided_twin_of_a_unique_link_does_not_stop_the_cascade(pool: PgPool) {
    let w = world(pool).await;
    for (rel, properties) in [
        ("corroborates", "{\"source\": \"cross_source_matcher\"}"),
        ("alternative_of", "{}"),
        ("shifted_to", "{}"),
    ] {
        let (s, x) = (believed(&w, "S").await, bare(&w, "X").await);
        let plain = believed(&w, "an ordinary supporter").await;
        supports(&w, plain, x).await;
        let new = act(&w, x).await;
        for (to, state) in [(x, "committed"), (new, "candidate")] {
            sqlx::query(
                "INSERT INTO edges (source_id, source_type, target_id, target_type, \
                                    relationship, candidate_state, properties) \
                 VALUES ($1, 'claim', $2, 'claim', $3, $4::public.epigraph_candidate_state, \
                         $5::jsonb)",
            )
            .bind(s)
            .bind(to)
            .bind(rel)
            .bind(state)
            .bind(properties)
            .execute(&w.pool)
            .await
            .expect("insert a link");
        }
        let (status, report) = try_cascade(&w, x, new).await;
        assert_eq!(status.status, CascadeState::Applied, "{rel}: {status:?}");
        assert!(report.errors.is_empty(), "{rel}: {report:?}");
        expect(&w, new, X_SHOWS, rel).await;
    }
}
