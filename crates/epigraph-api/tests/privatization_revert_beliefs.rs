//! The numbers a claim carries after the revert of a privatization plan, run
//! through the real revert job.
//!
//! While a plan holds a claim, the target group's members give it evidence that
//! stays theirs, and its cached belief folds that evidence. The revert gives
//! the claim back to the readers it had before, so it treats those numbers as
//! publicize and share do (`epigraph_engine::visibility_act`, "The revert of a
//! privatization plan").
//!
//! Each test runs worlds that differ only in the mass of that evidence. What
//! the claim shows once it is public again must be equal in all of them, and
//! equal to a world without such evidence where a refold is possible.

#[path = "privatization_fixture.rs"]
mod fx;

use std::sync::Arc;

use epigraph_db::repos::claim::ConsolidateMode;
use epigraph_db::{ClaimRepository, DbError, MassFunctionRepository, ScopedPool};
use epigraph_engine::edge_factor::{
    auto_wire_ds_for_edge, ensure_binary_frame, recompute_claim_cached_belief, EdgeFactorOutcome,
};
use fx::viewer_fixture;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

/// `(pignistic_prob, belief, plausibility, truth_value)` as stored.
type Numbers = (Option<f64>, Option<f64>, Option<f64>, f64);

async fn numbers(pool: &PgPool, claim: Uuid) -> Numbers {
    sqlx::query_as(
        "SELECT pignistic_prob, belief, plausibility, truth_value FROM claims WHERE id = $1",
    )
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("the claim's numbers")
}

fn close(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-9
}

fn same(a: &Numbers, b: &Numbers) -> bool {
    let eq = |x: Option<f64>, y: Option<f64>| match (x, y) {
        (Some(x), Some(y)) => close(x, y),
        (None, None) => true,
        _ => false,
    };
    eq(a.0, b.0) && eq(a.1, b.1) && eq(a.2, b.2) && close(a.3, b.3)
}

/// Full ignorance.
fn vacuous(n: &Numbers) -> bool {
    same(
        &(n.0, n.1, n.2, 0.0),
        &(Some(0.5), Some(0.0), Some(1.0), 0.0),
    )
}

async fn binary_frame(pool: &PgPool) -> Uuid {
    let (_scoped, bypass) = viewer_fixture::bypass(pool).await;
    ensure_binary_frame(&mut pool.acquire().await.expect("acquire"), &bypass)
        .await
        .expect("binary_truth")
}

/// Evidence on `claim` with a BBA of mass `t` on `hypothesis`; `hidden` pins
/// the evidence where it is written.
async fn evidence(pool: &PgPool, claim: Uuid, agent: Uuid, hypothesis: &str, t: f64, hidden: bool) {
    let frame = binary_frame(pool).await;
    let kind = if hidden { "reference" } else { "testimony" };
    let ev = viewer_fixture::seed_evidence(pool, claim, kind).await;
    if hidden {
        sqlx::query(
            "INSERT INTO evidence_visibility_pins (evidence_id, pinned_by, reason) \
             VALUES ($1, $2, 'test')",
        )
        .bind(ev)
        .bind(agent)
        .execute(pool)
        .await
        .expect("pin");
    }
    MassFunctionRepository::store_for_evidence(
        pool,
        claim,
        frame,
        Some(agent),
        Some(ev),
        &serde_json::json!({ hypothesis: t, "0,1": 1.0 - t }),
        None,
        Some("auto_wire"),
        Some(1.0),
        None,
        "unknown",
        Some(ev),
    )
    .await
    .expect("store a BBA");
}

/// Refold `claim`'s cache from all its BBAs and copy it into `truth_value`, as
/// `update_with_evidence` does.
async fn refold(pool: &PgPool, claim: Uuid) {
    let (_scoped, bypass) = viewer_fixture::bypass(pool).await;
    recompute_claim_cached_belief(&mut pool.acquire().await.expect("acquire"), &bypass, claim)
        .await
        .expect("refold");
    sqlx::query("UPDATE claims SET truth_value = pignistic_prob WHERE id = $1")
        .bind(claim)
        .execute(pool)
        .await
        .expect("mirror");
}

/// A `refutes` edge from `source` to `target` and its BBA, on `conn`.
async fn wire(
    conn: &mut PgConnection,
    pool: &PgPool,
    agent: Uuid,
    source: Uuid,
    target: Uuid,
) -> Uuid {
    let edge = refutes(conn, source, target).await;
    derive(conn, pool, agent, edge, source, target).await;
    edge
}

/// [`wire`] when only the BBA is on `conn`: an act on `source` waits for a link
/// that is being written, not for the BBA of one that is stored.
async fn wire_stored_link(
    conn: &mut PgConnection,
    pool: &PgPool,
    agent: Uuid,
    source: Uuid,
    target: Uuid,
) {
    let edge = refutes(&mut pool.acquire().await.expect("acquire"), source, target).await;
    derive(conn, pool, agent, edge, source, target).await;
}

/// Until a session of this database waits for a lock, or sleeps between two looks at a
/// row (an act, migration 545).
async fn someone_waits(pool: &PgPool) {
    for _ in 0..1500 {
        let waits: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
              WHERE datname = current_database() \
                AND (wait_event_type = 'Lock' OR wait_event = 'PgSleep'))",
        )
        .fetch_one(pool)
        .await
        .expect("waiters");
        if waits {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("nobody waits for a lock");
}

async fn refutes(conn: &mut PgConnection, source: Uuid, target: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'refutes') RETURNING id",
    )
    .bind(source)
    .bind(target)
    .fetch_one(conn)
    .await
    .expect("refutes")
}

/// Write the BBA `edge` gives `target` from what `source` holds now.
async fn derive(
    conn: &mut PgConnection,
    pool: &PgPool,
    agent: Uuid,
    edge: Uuid,
    source: Uuid,
    target: Uuid,
) {
    let (_scoped, bypass) = viewer_fixture::bypass(pool).await;
    let wired = auto_wire_ds_for_edge(conn, &bypass, edge, agent, source, target, "refutes")
        .await
        .expect("wire");
    assert_eq!(wired, EdgeFactorOutcome::Wired, "PREMISE");
}

async fn scoped_rows(pool: &PgPool, claim: Uuid) -> (Vec<(f64, f64)>, i64) {
    let folds = sqlx::query_as(
        "SELECT belief, plausibility FROM ds_combined_beliefs WHERE claim_id = $1 ORDER BY 1, 2",
    )
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("scoped folds");
    let divergence =
        sqlx::query_scalar("SELECT count(*) FROM ds_bayesian_divergence WHERE claim_id = $1")
            .bind(claim)
            .fetch_one(pool)
            .await
            .expect("divergence rows");
    (folds, divergence)
}

/// Make `claim` a compound; its cache stays as written.
async fn make_compound(pool: &PgPool, agent: Uuid, claim: Uuid, what: &str) {
    let part =
        viewer_fixture::seed_public_claim(pool, agent, &format!("part {claim} {what}")).await;
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'decomposes_to')",
    )
    .bind(claim)
    .bind(part)
    .execute(pool)
    .await
    .expect("decomposes_to");
}

/// Store the two scoped folds a read would have left on `claim`.
async fn store_scoped(pool: &PgPool, claim: Uuid) {
    store_global_fold(pool, claim).await;
    let frame = binary_frame(pool).await;
    viewer_fixture::seed_divergence(pool, claim, frame, 0.4).await;
}

async fn store_global_fold(pool: &PgPool, claim: Uuid) {
    let frame = binary_frame(pool).await;
    sqlx::query(
        "INSERT INTO ds_combined_beliefs (frame_id, claim_id, scope_type, belief, plausibility, \
                                          pignistic_prob) \
         SELECT $1, id, 'global', belief, plausibility, pignistic_prob FROM claims WHERE id = $2",
    )
    .bind(frame)
    .bind(claim)
    .execute(pool)
    .await
    .expect("seed ds_combined_beliefs");
}

/// A public claim with one public BBA, its cache and `truth_value` written.
async fn claim(pool: &PgPool, agent: Uuid, content: &str) -> Uuid {
    let id = viewer_fixture::seed_public_claim(pool, agent, content).await;
    evidence(pool, id, agent, "0", 0.6, false).await;
    refold(pool, id).await;
    id
}

/// Apply a plan over `claims`.
async fn hold(pool: &PgPool, world: &fx::World, scoped: &Arc<ScopedPool>, claims: &[Uuid]) -> Uuid {
    let (plan, _) = fx::create_plan(pool, world, claims).await;
    fx::run_plan(pool, world, scoped, plan, "applying").await;
    for &c in claims {
        assert_eq!(fx::tenancy(pool, c).await.0, "group", "PREMISE");
    }
    plan
}

/// Revert `plan` through the job, `batch` items at a time.
async fn revert(
    pool: &PgPool,
    world: &fx::World,
    scoped: &Arc<ScopedPool>,
    plan: Uuid,
    claims: &[Uuid],
    batch: i64,
) {
    let correlation = fx::dispatch(pool, world, plan, "reverting").await;
    fx::run_revert(
        scoped,
        &fx::revert_job(plan, world.actor, &correlation),
        batch,
    )
    .await
    .expect("revert");
    assert_eq!(fx::plan_state(pool, plan).await, "reverted", "PREMISE");
    for &c in claims {
        assert_eq!(fx::tenancy(pool, c).await.0, "public", "PREMISE");
    }
}

async fn replay(pool: &PgPool) -> epigraph_engine::admin_cascade::ReplayReport {
    let (_scoped, bypass) = viewer_fixture::bypass(pool).await;
    let report = epigraph_engine::admin_cascade::replay_deferred(
        &mut pool.acquire().await.expect("acquire"),
        &bypass,
        "test",
        1_000,
        5,
    )
    .await
    .expect("replay");
    assert_eq!(
        (report.failed, report.unreadable, report.stuck.len()),
        (0, 0, 0),
        "{report:?}"
    );
    report
}

/// The masses of the evidence that stays with the target group, one world
/// each; `None` is the world without it.
const WORLDS: [Option<f64>; 3] = [None, Some(0.5), Some(0.9)];

/// `n` public claims with one BBA each, in id order, which is the order a plan
/// takes them in; the reverse where `last_first`.
async fn claims(pool: &PgPool, agent: Uuid, what: &str, n: usize, last_first: bool) -> Vec<Uuid> {
    let mut ids = Vec::new();
    for i in 0..n {
        ids.push(claim(pool, agent, &format!("{what} {i}")).await);
    }
    ids.sort();
    if last_first {
        ids.reverse();
    }
    ids
}

/// The reverted claim, its scoped rows, and what it gives to a claim it bears
/// on, whether that one comes back too (`Y`) or was public all along (`Z`).
/// `Y` comes before the claim that feeds it where `fed_first`.
///
/// A claim downstream keeps its `truth_value`: it is its evidence writer's, as in
/// the other acts. One that comes back too gets it from its cache, whichever
/// batch each of the two is in.
async fn check_values(pool: &PgPool, scoped: Arc<ScopedPool>, batch: i64, fed_first: bool) {
    let label = format!("batch={batch} fed_first={fed_first}");
    let world = fx::World::seed(pool).await;
    let agent = world.actor;
    let mut seen = Vec::new();
    let mut kept = Vec::new();
    for t in WORLDS {
        let pair = claims(
            pool,
            agent,
            &format!("reverted {label} {t:?}"),
            2,
            fed_first,
        )
        .await;
        let (x, y) = (pair[0], pair[1]);
        let z = claim(pool, agent, &format!("public, fed {label} {t:?}")).await;
        let plain = claim(pool, agent, &format!("reverted, plain {label} {t:?}")).await;
        let mut edges = Vec::new();
        for to in [y, z] {
            let mut conn = pool.acquire().await.expect("acquire");
            edges.push((wire(&mut conn, pool, agent, x, to).await, to));
            refold(pool, to).await;
        }
        let bare =
            viewer_fixture::seed_public_claim(pool, agent, &format!("bare {label} {t:?}")).await;
        let plan = hold(pool, &world, &scoped, &[x, y, plain, bare]).await;
        if let Some(t) = t {
            evidence(pool, bare, agent, "1", t, true).await;
            refold(pool, bare).await;
            store_scoped(pool, bare).await;
            // A fold for a perspective of the plan's actor alone, which the
            // claim's readers may not read: it is not folded again.
            let private: Uuid = sqlx::query_scalar(
                "INSERT INTO perspectives (name, owner_agent_id, visibility, owner_group_id) \
                 VALUES ($1, $2, 'group', $3) RETURNING id",
            )
            .bind(format!("private {t:?}"))
            .bind(agent)
            .bind(world.target_group)
            .fetch_one(pool)
            .await
            .expect("a private perspective");
            sqlx::query(
                "INSERT INTO ds_combined_beliefs (frame_id, claim_id, scope_type, scope_id, \
                                                  belief, plausibility, pignistic_prob) \
                 VALUES ($1, $2, 'perspective', $3, 0.7, 0.9, 0.8)",
            )
            .bind(binary_frame(pool).await)
            .bind(bare)
            .bind(private)
            .execute(pool)
            .await
            .expect("a scoped fold for it");
            let before = numbers(pool, x).await;
            evidence(pool, x, agent, "1", t, true).await;
            refold(pool, x).await;
            assert!(!same(&before, &numbers(pool, x).await), "PREMISE: folded");
            // What it gives follows its value while the plan holds it.
            for &(edge, to) in &edges {
                let before = numbers(pool, to).await;
                let mut conn = pool.acquire().await.expect("acquire");
                derive(&mut conn, pool, agent, edge, x, to).await;
                refold(pool, to).await;
                if to == y {
                    assert!(!same(&before, &numbers(pool, to).await), "PREMISE: fed");
                }
            }
        }
        store_scoped(pool, x).await;
        let plain_before = numbers(pool, plain).await;
        let z_before = numbers(pool, z).await;

        revert(pool, &world, &scoped, plan, &[x, y, plain, bare], batch).await;

        let left = scoped_rows(pool, bare).await;
        let expected = if t.is_some() {
            vec![(0.0, 1.0)]
        } else {
            vec![]
        };
        assert_eq!(
            left,
            (expected, 0),
            "{t:?}: its readers may be served none of its evidence"
        );

        kept.push(
            same(&plain_before, &numbers(pool, plain).await)
                && close(z_before.3, numbers(pool, z).await.3),
        );
        seen.push((
            numbers(pool, x).await,
            scoped_rows(pool, x).await,
            numbers(pool, z).await,
            numbers(pool, y).await,
        ));
    }
    assert_eq!(
        kept, [true; 3],
        "a claim that folds nothing hidden keeps its numbers, and one outside the plan its \
         truth_value"
    );
    let mut wrong = Vec::new();
    for (i, s) in seen.iter().enumerate().skip(1) {
        if !same(&s.0, &seen[0].0) {
            wrong.push(format!(
                "{:?}: the claim {:?}, not {:?}",
                WORLDS[i], s.0, seen[0].0
            ));
        }
        if s.1 .1 != seen[0].1 .1
            || s.1 .0.len() != seen[0].1 .0.len()
            || s.1
                 .0
                .iter()
                .zip(&seen[0].1 .0)
                .any(|(a, b)| !close(a.0, b.0) || !close(a.1, b.1))
        {
            wrong.push(format!(
                "{:?}: scoped {:?}, not {:?}",
                WORLDS[i], s.1, seen[0].1
            ));
        }
        let cache = |n: &Numbers| (n.0, n.1, n.2, 0.0);
        if !same(&cache(&s.2), &cache(&seen[0].2)) {
            wrong.push(format!(
                "{:?}: public, fed {:?}, not {:?}",
                WORLDS[i], s.2, seen[0].2
            ));
        }
        if !same(&s.3, &seen[0].3) {
            wrong.push(format!(
                "{:?}: reverted, fed {:?}, not {:?}",
                WORLDS[i], s.3, seen[0].3
            ));
        }
    }
    assert_eq!(seen[0].1 .0.len(), 1, "the scoped fold is written afresh");
    assert_eq!(seen[0].1 .1, 0, "the divergence row is removed");
    assert!(wrong.is_empty(), "{label}: {wrong:#?}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_gives_the_claims_readers_the_numbers_they_may_be_served(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    for batch in [50, 1] {
        for fed_first in [true, false] {
            check_values(&pool, Arc::clone(&scoped), batch, fed_first).await;
        }
    }
}

/// The BBAs of `claims`, as stored.
async fn bbas(pool: &PgPool, claims: &[Uuid]) -> Vec<(Uuid, serde_json::Value)> {
    sqlx::query_as(
        "SELECT claim_id, masses FROM mass_functions WHERE claim_id = ANY($1) \
          ORDER BY claim_id, masses::text",
    )
    .bind(claims)
    .fetch_all(pool)
    .await
    .expect("the claims' BBAs")
}

/// A revert of claims nobody changed while the plan held them undoes the apply:
/// their numbers and BBAs, a public claim's they feed, and the scoped folds are
/// what they were, right after it and after the replay. Whatever batch each
/// claim is in and whichever comes first, for ordinary claims and compounds, for
/// a claim that feeds another and for claims that feed each other in a circle.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_of_claims_nobody_changed_is_exact(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    let world = fx::World::seed(&pool).await;
    let agent = world.actor;
    let mut wrong = Vec::new();
    for (n, circle) in [(2, false), (2, true), (3, true)] {
        for compound in [false, true] {
            for last_first in [true, false] {
                for batch in [50, 1] {
                    let what = format!(
                        "n={n} circle={circle} compound={compound} last_first={last_first} \
                         batch={batch}"
                    );
                    let held = claims(&pool, agent, &what, n, last_first).await;
                    let public = claim(&pool, agent, &format!("public {what}")).await;
                    let mut arcs: Vec<(Uuid, Uuid)> =
                        held.windows(2).map(|w| (w[0], w[1])).collect();
                    if circle {
                        arcs.push((held[n - 1], held[0]));
                    }
                    arcs.push((held[n - 1], public));
                    for (source, target) in arcs {
                        let mut conn = pool.acquire().await.expect("acquire");
                        wire(&mut conn, &pool, agent, source, target).await;
                        drop(conn);
                        refold(&pool, target).await;
                    }
                    for &c in &held {
                        store_global_fold(&pool, c).await;
                    }
                    let plan = hold(&pool, &world, &scoped, &held).await;
                    if compound {
                        for &c in &held {
                            make_compound(&pool, agent, c, &what).await;
                        }
                    }
                    let all: Vec<Uuid> = held.iter().copied().chain([public]).collect();
                    let mut before = Vec::new();
                    for &c in &all {
                        before.push((numbers(&pool, c).await, scoped_rows(&pool, c).await.0));
                    }
                    let given = bbas(&pool, &all).await;

                    revert(&pool, &world, &scoped, plan, &held, batch).await;
                    for after in ["revert", "replay"] {
                        if after == "replay" {
                            replay(&pool).await;
                        }
                        for (&c, (numbers_before, folds)) in all.iter().zip(&before) {
                            let now = numbers(&pool, c).await;
                            if !same(numbers_before, &now) {
                                wrong.push(format!(
                                    "{what}, after the {after}: {numbers_before:?}, then {now:?}"
                                ));
                            }
                            // Until the replay a scoped fold may lack a claim of
                            // a later batch, as downstream of any act.
                            let now = scoped_rows(&pool, c).await.0;
                            let kept = now.len() == folds.len()
                                && now
                                    .iter()
                                    .zip(folds)
                                    .all(|(a, b)| close(a.0, b.0) && close(a.1, b.1));
                            if !kept && (after == "replay" || batch > 1) {
                                wrong.push(format!(
                                    "{what}, after the {after}: scoped {folds:?}, then {now:?}"
                                ));
                            }
                        }
                        if bbas(&pool, &all).await != given {
                            wrong.push(format!("{what}, after the {after}: other BBAs"));
                        }
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Between two batches a claim that is back shows nothing of what was added
/// while the plan held it, to it or to a claim of the next batch that feeds it.
/// The next batch is stopped by a held claim; the plan is then aborted and
/// reverted again, and ends as if it had never stopped.
#[sqlx::test(migrations = "../../migrations")]
async fn a_stopped_revert_shows_nothing_added_and_can_be_finished(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    let world = fx::World::seed(&pool).await;
    let agent = world.actor;
    let mut between = Vec::new();
    let mut ended = Vec::new();
    for (t, authored) in WORLDS
        .into_iter()
        .map(|t| (t, false))
        .chain([(Some(0.9), true)])
    {
        // The fed claim comes back first.
        let what = format!("stopped {t:?} {authored}");
        let pair = claims(&pool, agent, &what, 2, true).await;
        let (x, y) = (pair[0], pair[1]);
        let mut conn = pool.acquire().await.expect("acquire");
        let edge = wire(&mut conn, &pool, agent, x, y).await;
        refold(&pool, y).await;
        let plan = hold(&pool, &world, &scoped, &[x, y]).await;
        // Both are changed in every world; what differs is the mass.
        for (c, t) in [(x, t.unwrap_or(0.2)), (y, t.unwrap_or(0.2))] {
            evidence(&pool, c, agent, "1", t, true).await;
            refold(&pool, c).await;
        }
        derive(&mut conn, &pool, agent, edge, x, y).await;
        refold(&pool, y).await;
        drop(conn);

        let mut holder = pool.begin().await.expect("begin");
        sqlx::query("SELECT id FROM claims WHERE id = $1 FOR UPDATE")
            .bind(x)
            .execute(&mut *holder)
            .await
            .expect("hold");
        let correlation = fx::dispatch(&pool, &world, plan, "reverting").await;
        let job = fx::revert_job(plan, world.actor, &correlation);
        let stopped = fx::run_revert(&scoped, &job, 1).await;
        assert!(stopped.is_err(), "PREMISE: the second batch cannot lock");
        holder.rollback().await.expect("rollback");
        assert_eq!(fx::tenancy(&pool, y).await.0, "public", "PREMISE");
        assert_eq!(fx::tenancy(&pool, x).await.0, "group", "PREMISE");
        between.push(numbers(&pool, y).await);
        if authored {
            sqlx::query("UPDATE claims SET truth_value = 0.91 WHERE id = $1")
                .bind(y)
                .execute(&pool)
                .await
                .expect("author");
        }

        sqlx::query("UPDATE privatization_plans SET state = 'failed' WHERE id = $1")
            .bind(plan)
            .execute(&pool)
            .await
            .expect("abort");
        revert(&pool, &world, &scoped, plan, &[x, y], 1).await;
        ended.push((numbers(&pool, x).await, numbers(&pool, y).await));
    }
    let authored = ended.pop().expect("the last world").1;
    assert!(
        close(authored.3, 0.91),
        "a truth_value set since the claim came back stays: {authored:?}"
    );
    for (i, t) in WORLDS.iter().enumerate().skip(1) {
        assert!(
            same(&between[i], &between[0]),
            "{t:?}, between the batches: {:?}, not {:?}",
            between[i],
            between[0]
        );
        assert!(
            same(&ended[i].0, &ended[0].0) && same(&ended[i].1, &ended[0].1),
            "{t:?}, at the end: {:?}, not {:?}",
            ended[i],
            ended[0]
        );
    }
}

/// A private claim of another team, fed by a claim of the plan, ends on what
/// that claim gives once it is back; its team and its `truth_value` stay.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_refolds_another_teams_claim_downstream(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    let world = fx::World::seed(&pool).await;
    let agent = world.actor;
    let (_, team) = viewer_fixture::seed_agent_with_group(&pool, "other-team").await;
    let mut ended = Vec::new();
    for t in WORLDS {
        let x = claim(&pool, agent, &format!("feeds a team {t:?}")).await;
        let theirs =
            viewer_fixture::seed_group_claim(&pool, agent, team, &format!("theirs {t:?}")).await;
        evidence(&pool, theirs, agent, "0", 0.6, false).await;
        let mut conn = pool.acquire().await.expect("acquire");
        let edge = wire(&mut conn, &pool, agent, x, theirs).await;
        refold(&pool, theirs).await;
        let before = numbers(&pool, theirs).await;
        let plan = hold(&pool, &world, &scoped, &[x]).await;
        if let Some(t) = t {
            evidence(&pool, x, agent, "1", t, true).await;
            refold(&pool, x).await;
            derive(&mut conn, &pool, agent, edge, x, theirs).await;
        }
        drop(conn);
        let given = bbas(&pool, &[theirs]).await;

        revert(&pool, &world, &scoped, plan, &[x], 50).await;

        assert_eq!(
            bbas(&pool, &[theirs]).await == given,
            t.is_none(),
            "{t:?}: what the claim gives is derived again where it was changed"
        );
        assert_eq!(
            fx::tenancy(&pool, theirs).await,
            ("group".to_string(), team),
            "{t:?}"
        );
        let after = numbers(&pool, theirs).await;
        assert!(same(&before, &after), "{t:?}: {before:?}, then {after:?}");
        ended.push(after);
    }
    for (t, n) in WORLDS.iter().zip(&ended).skip(1) {
        assert!(same(n, &ended[0]), "{t:?}: {n:?}, not {:?}", ended[0]);
    }
}

/// Evidence a claim gets between the batch that gave it back and the batch that
/// gives back a claim feeding it stays in its numbers.
#[sqlx::test(migrations = "../../migrations")]
async fn evidence_added_between_two_batches_is_kept(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    let world = fx::World::seed(&pool).await;
    let agent = world.actor;
    let mut ended = Vec::new();
    for t in WORLDS {
        // The fed claim comes back first.
        let pair = claims(&pool, agent, &format!("between {t:?}"), 2, true).await;
        let (x, y) = (pair[0], pair[1]);
        let mut conn = pool.acquire().await.expect("acquire");
        let edge = wire(&mut conn, &pool, agent, x, y).await;
        refold(&pool, y).await;
        let plan = hold(&pool, &world, &scoped, &[x, y]).await;
        // Changed in every world; what differs is the mass.
        evidence(&pool, x, agent, "1", t.unwrap_or(0.2), true).await;
        refold(&pool, x).await;
        derive(&mut conn, &pool, agent, edge, x, y).await;
        refold(&pool, y).await;
        drop(conn);

        let mut holder = pool.begin().await.expect("begin");
        sqlx::query("SELECT id FROM claims WHERE id = $1 FOR UPDATE")
            .bind(x)
            .execute(&mut *holder)
            .await
            .expect("hold");
        let correlation = fx::dispatch(&pool, &world, plan, "reverting").await;
        let job = fx::revert_job(plan, world.actor, &correlation);
        assert!(
            fx::run_revert(&scoped, &job, 1).await.is_err(),
            "PREMISE: the second batch cannot lock"
        );
        holder.rollback().await.expect("rollback");
        assert_eq!(fx::tenancy(&pool, y).await.0, "public", "PREMISE");
        let given_back = numbers(&pool, y).await;
        evidence(&pool, y, agent, "0", 0.5, false).await;
        refold(&pool, y).await;
        assert!(
            !same(&given_back, &numbers(&pool, y).await),
            "PREMISE: the new evidence counts"
        );

        sqlx::query("UPDATE privatization_plans SET state = 'failed' WHERE id = $1")
            .bind(plan)
            .execute(&pool)
            .await
            .expect("abort");
        revert(&pool, &world, &scoped, plan, &[x, y], 1).await;
        let after = numbers(&pool, y).await;
        // What a fold of all it holds now gives, the new evidence included.
        refold(&pool, y).await;
        let folded = numbers(&pool, y).await;
        assert!(same(&after, &folded), "{t:?}: {after:?}, not {folded:?}");
        assert!(!same(&after, &given_back), "{t:?}: {after:?}");
        ended.push(after);
    }
    for (t, n) in WORLDS.iter().zip(&ended).skip(1) {
        assert!(same(n, &ended[0]), "{t:?}: {n:?}, not {:?}", ended[0]);
    }
}

/// A claim of the plan that lies past what the act itself repairs downstream
/// gets its `truth_value` with its cache from the replay.
#[sqlx::test(migrations = "../../migrations")]
async fn the_replay_brings_a_far_claims_truth_value_up_to_date(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    let world = fx::World::seed(&pool).await;
    let agent = world.actor;
    let limit = epigraph_engine::retraction_cascade::MAX_ACT_DOWNSTREAM;
    // The claims an act repairs are the first by id; the source is the last, so
    // that the fed claim is back before it.
    let all = claims(&pool, agent, "far", limit + 2, false).await;
    let (x, y) = (all[limit + 1], all[limit]);
    let mut conn = pool.acquire().await.expect("acquire");
    let mut edge = None;
    for &to in &all[..=limit] {
        edge = Some(wire(&mut conn, &pool, agent, x, to).await);
    }
    refold(&pool, y).await;
    let before = numbers(&pool, y).await;
    let plan = hold(&pool, &world, &scoped, &[x, y]).await;
    evidence(&pool, x, agent, "1", 0.9, true).await;
    refold(&pool, x).await;
    derive(&mut conn, &pool, agent, edge.expect("wired"), x, y).await;
    refold(&pool, y).await;
    drop(conn);
    assert!(!same(&before, &numbers(&pool, y).await), "PREMISE: fed");

    revert(&pool, &world, &scoped, plan, &[x, y], 1).await;
    assert!(
        !same(&before, &numbers(&pool, y).await),
        "PREMISE: the act leaves it to the replay"
    );
    replay(&pool).await;
    let after = numbers(&pool, y).await;
    assert!(same(&before, &after), "{before:?}, then {after:?}");
}

/// A value that has nothing left on ignorance can stay while the mass on the
/// empty set moves, so it does not count as unchanged.
#[sqlx::test(migrations = "../../migrations")]
async fn only_a_cache_that_dates_itself_counts_as_unchanged(pool: PgPool) {
    use epigraph_db::repos::admin_cascade::unchanged_while_held;
    let scoped = fx::scoped(&pool).await;
    let world = fx::World::seed(&pool).await;
    let agent = world.actor;
    let kept = claim(&pool, agent, "kept").await;
    let changed = claim(&pool, agent, "changed").await;
    let bare = viewer_fixture::seed_public_claim(&pool, agent, "bare").await;
    let certain = viewer_fixture::seed_public_claim(&pool, agent, "certain").await;
    evidence(&pool, certain, agent, "0", 1.0, false).await;
    refold(&pool, certain).await;
    let split = viewer_fixture::seed_public_claim(&pool, agent, "split").await;
    evidence(&pool, split, agent, "0", 0.5, false).await;
    sqlx::query(
        "UPDATE claims SET belief = 0.5, plausibility = 0.5, pignistic_prob = 0.5 WHERE id = $1",
    )
    .bind(split)
    .execute(&pool)
    .await
    .expect("no mass on ignorance");
    let all = [kept, changed, bare, certain, split];
    let plan = hold(&pool, &world, &scoped, &all).await;
    evidence(&pool, changed, agent, "1", 0.5, true).await;
    refold(&pool, changed).await;
    assert_eq!(
        unchanged_while_held(&pool, plan, &all).await.expect("read"),
        [kept]
    );
    assert!(
        unchanged_while_held(&pool, Uuid::new_v4(), &all)
            .await
            .expect("read")
            .is_empty(),
        "a plan that never held it proves nothing"
    );
}

/// A `truth_value` written while the plan held the claim, its cached belief
/// not: the cached belief is what the claim goes back with.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unchanged_belief_replaces_a_truth_value_set_while_held(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    let world = fx::World::seed(&pool).await;
    let x = claim(&pool, world.actor, "set while held").await;
    let before = numbers(&pool, x).await;
    let plan = hold(&pool, &world, &scoped, &[x]).await;
    sqlx::query("UPDATE claims SET truth_value = 0.91 WHERE id = $1")
        .bind(x)
        .execute(&pool)
        .await
        .expect("set");
    assert!(!same(&numbers(&pool, x).await, &before), "PREMISE");
    revert(&pool, &world, &scoped, plan, &[x], 50).await;
    let after = numbers(&pool, x).await;
    assert!(same(&after, &before), "{after:?}, not {before:?}");
}

/// The same with the job on the maintenance role, as it is deployed, and the
/// claims in different batches: the refold needs no privilege that role lacks.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_refolds_on_the_maintenance_role(pool: PgPool) {
    let url = viewer_fixture::database_url_for(&pool).await;
    let scoped = ScopedPool::connect_downgraded_for_tests(
        &url,
        epigraph_db::SessionGucMode::Session,
        "epigraph_maintenance",
    )
    .await
    .expect("a pool on the maintenance role");
    check_values(&pool, Arc::new(scoped), 2, true).await;
}

/// A reverted compound cannot be refolded, so its cache is judged: one that
/// folds what stays with the target group goes back to full ignorance, one
/// that does not keeps its value.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_judges_a_compounds_cache(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    let world = fx::World::seed(&pool).await;
    let agent = world.actor;
    let mut wrong = Vec::new();
    for t in WORLDS {
        let x = claim(&pool, agent, &format!("compound {t:?}")).await;
        let plan = hold(&pool, &world, &scoped, &[x]).await;
        if let Some(t) = t {
            evidence(&pool, x, agent, "1", t, true).await;
            refold(&pool, x).await;
        }
        // It becomes a compound with its cache written.
        make_compound(&pool, agent, x, &format!("{t:?}")).await;
        let before = numbers(&pool, x).await;
        assert!(!vacuous(&before), "PREMISE");

        revert(&pool, &world, &scoped, plan, &[x], 50).await;

        let after = numbers(&pool, x).await;
        let right = match t {
            None => same(&before, &after),
            Some(_) => vacuous(&after) && close(after.3, 0.5),
        };
        if !right {
            wrong.push(format!("{t:?}: {before:?}, then {after:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The replay follows a revert up as it does a publicize: an edge wired before
/// it, whose writer the revert waits for, is public after it and gives its target
/// the value the claim has now, the recorded batches are answered once, and none
/// names a claim.
#[sqlx::test(migrations = "../../migrations")]
async fn the_replay_follows_a_revert_up(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    let world = fx::World::seed(&pool).await;
    let agent = world.actor;
    let mut read = Vec::new();
    let mut ran = Vec::new();
    for t in WORLDS {
        let x = claim(&pool, agent, &format!("reverted {t:?}")).await;
        let other = claim(&pool, agent, &format!("other batch {t:?}")).await;
        let late = claim(&pool, agent, &format!("late {t:?}")).await;
        let plan = hold(&pool, &world, &scoped, &[x, other]).await;
        if let Some(t) = t {
            evidence(&pool, x, agent, "1", t, true).await;
            refold(&pool, x).await;
        }
        let mut open = pool.begin().await.expect("begin");
        wire(&mut open, &pool, agent, x, late).await;
        let commit = async {
            someone_waits(&pool).await;
            open.commit().await.expect("commit the wire");
        };
        let batch = [x, other];
        tokio::join!(revert(&pool, &world, &scoped, plan, &batch, 1), commit);

        let rows: Vec<(Uuid, serde_json::Value)> = sqlx::query_as(
            "SELECT id, details FROM security_events \
              WHERE event_type = 'cascade.plan_reverted' AND details->>'plan_id' = $1::text",
        )
        .bind(plan)
        .fetch_all(&pool)
        .await
        .expect("the recorded batches");
        let mut moved = Vec::new();
        for (id, details) in &rows {
            assert_eq!(
                details,
                &serde_json::json!({ "plan_id": plan }),
                "the row names the plan and no claim"
            );
            let act = epigraph_db::repos::admin_cascade::widening_act(&pool, *id)
                .await
                .expect("the act")
                .expect("a row");
            moved.push(act.0);
        }
        moved.sort();
        let mut batches = vec![vec![x], vec![other]];
        batches.sort();
        assert_eq!(moved, batches, "each batch's own claims");
        let first = replay(&pool).await;
        ran.push((first.applied, replay(&pool).await.pending));
        let link: String = sqlx::query_scalar("SELECT visibility FROM edges WHERE source_id = $1")
            .bind(x)
            .fetch_one(&pool)
            .await
            .expect("the link");
        assert_eq!(link, "public", "{t:?}: the link follows its ends");
        if t.is_some() {
            let replayed = numbers(&pool, late).await;
            refold(&pool, late).await;
            let fresh = numbers(&pool, late).await;
            read.push((t, replayed, (fresh.0, fresh.1, fresh.2, replayed.3)));
        }
    }
    assert_eq!(ran, [(2, 0); 3], "each batch is answered once");
    for (t, replayed, fresh) in &read {
        assert!(same(replayed, fresh), "{t:?}: {replayed:?}, not {fresh:?}");
        assert!(same(replayed, &read[0].1), "{t:?}: {replayed:?} tells");
    }
}

/// The revert waits for a held claim downstream before it holds any claim of
/// its batch, so it and a writer that holds the one and wants the other both
/// finish.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_locks_what_it_will_refold_before_its_own_claims(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    let world = fx::World::seed(&pool).await;
    let agent = world.actor;
    // The lock order is by claim id: the held one must come first.
    let (mut a, mut b) = (
        claim(&pool, agent, "one").await,
        claim(&pool, agent, "two").await,
    );
    if a > b {
        std::mem::swap(&mut a, &mut b);
    }
    wire(
        &mut pool.acquire().await.expect("acquire"),
        &pool,
        agent,
        b,
        a,
    )
    .await;
    let plan = hold(&pool, &world, &scoped, &[b]).await;

    let mut holder = pool.begin().await.expect("begin");
    let lock = "SELECT id FROM claims WHERE id = $1 FOR UPDATE NOWAIT";
    sqlx::query(lock)
        .bind(a)
        .execute(&mut *holder)
        .await
        .expect("hold");
    let task = {
        let (pool, scoped) = (pool.clone(), Arc::clone(&scoped));
        tokio::spawn(async move { revert(&pool, &world, &scoped, plan, &[b], 50).await })
    };
    let mut waits = false;
    for _ in 0..200 {
        waits = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
              WHERE datname = current_database() \
                AND (wait_event_type = 'Lock' OR wait_event = 'PgSleep'))",
        )
        .fetch_one(&pool)
        .await
        .expect("waiters");
        if waits || task.is_finished() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(waits, "the revert waits for the claim downstream");
    sqlx::query(lock)
        .bind(b)
        .execute(&mut *holder)
        .await
        .expect("the revert holds no claim of its batch yet");
    holder.rollback().await.expect("rollback");
    task.await.expect("the revert finishes");
}

/// A revert and a consolidate that both want two claims downstream of the plan
/// (`down`: three claims it feeds, in id order), at the point where locks taken
/// in another order than by id close a cycle: the revert has the first claim
/// and waits for the second, which a third connection holds, while `other`,
/// which wants the first and the last, starts. On disk the last claim comes
/// before the first, which is the order an unsorted lock takes them in.
async fn beside_a_revert_waiting_between<F>(
    pool: &PgPool,
    revert: impl std::future::Future<Output = ()> + Send + 'static,
    down: &[Uuid],
    other: F,
) -> (Result<(), tokio::task::JoinError>, F::Output)
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    let mut reversed = false;
    for _ in 0..50 {
        reversed = sqlx::query_scalar(
            "SELECT (SELECT ctid FROM claims WHERE id = $1) > (SELECT ctid FROM claims WHERE id = $2)",
        )
        .bind(down[0])
        .bind(down[2])
        .fetch_one(pool)
        .await
        .expect("the order on disk");
        if reversed {
            break;
        }
        sqlx::query("UPDATE claims SET updated_at = now() WHERE id = $1")
            .bind(down[0])
            .execute(pool)
            .await
            .expect("write the first claim again");
    }
    assert!(reversed, "PREMISE: the last claim is first on disk");

    let mut holder = pool.begin().await.expect("begin");
    sqlx::query("SELECT id FROM claims WHERE id = $1 FOR UPDATE")
        .bind(down[1])
        .execute(&mut *holder)
        .await
        .expect("hold");
    let revert = tokio::spawn(revert);
    lock_waiters(pool, 1).await;
    let other = tokio::spawn(other);
    lock_waiters(pool, 2).await;
    holder.rollback().await.expect("release");
    (revert.await, other.await.expect("the other act"))
}

/// Wait until `n` sessions of this database wait for a lock or sleep between two looks.
async fn lock_waiters(pool: &PgPool, n: i64) {
    let mut found = 0;
    for _ in 0..200 {
        found = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
              WHERE datname = current_database() \
                AND (wait_event_type = 'Lock' OR wait_event = 'PgSleep')",
        )
        .fetch_one(pool)
        .await
        .expect("waiters");
        if found >= n {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("PREMISE: {n} sessions wait for a lock, not {found}");
}

/// A held claim, and three public claims it feeds, in id order.
async fn feeding_three(
    pool: &PgPool,
    world: &fx::World,
    scoped: &Arc<ScopedPool>,
) -> (Uuid, Uuid, Vec<Uuid>) {
    let agent = world.actor;
    let held = claim(pool, agent, "held").await;
    let down = claims(pool, agent, "downstream", 3, false).await;
    for &d in &down {
        let mut conn = pool.acquire().await.expect("acquire");
        wire(&mut conn, pool, agent, held, d).await;
        drop(conn);
        refold(pool, d).await;
    }
    let plan = hold(pool, world, scoped, &[held]).await;
    (plan, held, down)
}

/// Consolidate `sources` in a transaction of its own; the merged claim.
async fn consolidate(pool: &PgPool, agent: Uuid, sources: &[Uuid]) -> Result<Uuid, DbError> {
    let mut conn = pool.acquire().await.expect("acquire");
    ClaimRepository::consolidate_act_conn(
        &mut conn,
        None,
        sources,
        "merged",
        0.5,
        ConsolidateMode::Merge,
        "test",
        agent,
    )
    .await
    .map(|r| r.merged_id)
}

/// A consolidate locks its sources in id order, as the revert does, so the two
/// queue and both finish.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_and_a_consolidate_of_two_claims_downstream_both_finish(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    let world = fx::World::seed(&pool).await;
    let agent = world.actor;
    let (plan, held, down) = feeding_three(&pool, &world, &scoped).await;
    let act = {
        let (pool, on) = (pool.clone(), [down[0], down[2]]);
        async move { consolidate(&pool, agent, &on).await }
    };
    let job = {
        let pool = pool.clone();
        async move { revert(&pool, &world, &scoped, plan, &[held], 50).await }
    };
    let (reverted, merged) = beside_a_revert_waiting_between(&pool, job, &down, act).await;
    assert!(
        reverted.is_ok() && merged.is_ok(),
        "revert {reverted:?}, consolidate {merged:?}"
    );
}

/// The consolidation's edge migration, which runs after the act committed,
/// locks the sources in the same order.
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_and_a_consolidations_edge_migration_both_finish(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    let world = fx::World::seed(&pool).await;
    let agent = world.actor;
    let (plan, held, down) = feeding_three(&pool, &world, &scoped).await;
    let on = [down[0], down[2]];
    let merged = consolidate(&pool, agent, &on).await.expect("consolidate");
    let migration = {
        let pool = pool.clone();
        async move {
            let mut conn = pool.acquire().await.expect("acquire");
            ClaimRepository::migrate_consolidated_edges_conn(&mut conn, merged, &on).await
        }
    };
    let job = {
        let pool = pool.clone();
        async move { revert(&pool, &world, &scoped, plan, &[held], 50).await }
    };
    let (reverted, migrated) = beside_a_revert_waiting_between(&pool, job, &down, migration).await;
    assert!(
        reverted.is_ok() && migrated.is_ok(),
        "revert {reverted:?}, migration {migrated:?}"
    );
    let moved = migrated.expect("migrated");
    assert_eq!(
        moved.migrated.len() + moved.retracted.len(),
        2,
        "both sources' edges are dealt with: {moved:?}"
    );
}

/// How many `security_events` rows that spell one of `claims` an application
/// session stamped as `agent` reads, and how many rows it reads in all.
async fn events_read(app: &ScopedPool, pool: &PgPool, agent: Uuid, claims: &[Uuid]) -> (i64, i64) {
    let viewer = epigraph_db::visibility::Viewer::resolve(pool, agent)
        .await
        .expect("viewer");
    let mut conn = app.acquire_as(&viewer).await.expect("stamped connection");
    let spelled: Vec<String> = claims.iter().map(|c| format!("%{c}%")).collect();
    sqlx::query_as(
        "SELECT count(*) FILTER (WHERE details::text LIKE ANY ($1)), count(*) \
           FROM security_events",
    )
    .bind(spelled)
    .fetch_one(&mut *conn)
    .await
    .expect("read security events as the application role")
}

/// The replay's own records of the claims it repaired are read on the
/// maintenance connection only (migration 514), whether it follows a plan's
/// revert or a publicize: by no member or admin of the claims' group, by no
/// custodian, the plan's own actor included, and by no stranger. They read
/// what they read before otherwise. The end undoes 514: a custodian outside
/// the group then reads the records, and the others still none.
#[sqlx::test(migrations = "../../migrations")]
async fn no_application_session_reads_the_claims_a_repair_names(pool: PgPool) {
    use epigraph_db::repos::admin_cascade::{
        unwalked_widening_acts, EVENT_BELIEF_IDS, EVENT_CONTINUED,
    };
    use epigraph_engine::admin_cascade::{apply_after_widening, CascadeCause, CascadeTrigger};

    let scoped = fx::scoped(&pool).await;
    let world = fx::World::seed(&pool).await;
    let agent = world.actor;
    let (stranger, _) = viewer_fixture::seed_agent_with_group(&pool, "stranger").await;
    let (outside, _) = viewer_fixture::seed_agent_with_group(&pool, "outside custodian").await;
    viewer_fixture::make_custodian(&pool, outside).await;
    let (member, _) = viewer_fixture::seed_agent_with_group(&pool, "member").await;
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'writer')",
    )
    .bind(world.target_group)
    .bind(member)
    .execute(&pool)
    .await
    .expect("a member of the target group");
    let group_admin = fx::add_admin(&pool, world.target_group, "group admin").await;
    let readers = [
        ("stranger", stranger),
        ("member", member),
        ("group admin", group_admin),
        ("actor", agent),
        ("custodian outside the group", outside),
    ];

    let mut named = Vec::new();
    for by_revert in [true, false] {
        let x = claim(&pool, agent, &format!("moved {by_revert}")).await;
        let plan = hold(&pool, &world, &scoped, &[x]).await;
        evidence(&pool, x, agent, "1", 0.9, true).await;
        refold(&pool, x).await;
        let y = viewer_fixture::seed_group_claim(
            &pool,
            agent,
            world.target_group,
            &format!("downstream {by_revert}"),
        )
        .await;
        let z = viewer_fixture::seed_group_claim(
            &pool,
            agent,
            world.target_group,
            &format!("further down {by_revert}"),
        )
        .await;
        for c in [y, z] {
            evidence(&pool, c, agent, "0", 0.6, false).await;
            refold(&pool, c).await;
        }
        let mut conn = pool.acquire().await.expect("acquire");
        wire(&mut conn, &pool, agent, y, z).await;
        drop(conn);
        refold(&pool, z).await;
        let mut open = pool.begin().await.expect("begin");
        wire_stored_link(&mut open, &pool, agent, x, y).await;
        if by_revert {
            revert(&pool, &world, &scoped, plan, &[x], 50).await;
        } else {
            fx::publicize(&pool, &world, x).await;
            refold(&pool, x).await;
        }
        open.commit().await.expect("commit the wire");

        let (_scoped, bypass) = viewer_fixture::bypass(&pool).await;
        let mut conn = pool.acquire().await.expect("acquire");
        let acts = unwalked_widening_acts(&mut *conn, 10, &[])
            .await
            .expect("the act");
        assert_eq!(acts.len(), 1, "PREMISE");
        // One claim to a pass, so that the first leaves the rest to a next one.
        let trigger = CascadeTrigger::new(CascadeCause::Widening, None, None, acts[0].0, None);
        apply_after_widening(&mut conn, &bypass, &trigger, 1).await;
        drop(conn);
        replay(&pool).await;
        for event in [EVENT_CONTINUED, EVENT_BELIEF_IDS] {
            let rows: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM security_events \
                  WHERE event_type = $1 AND details::text LIKE ANY ($2)",
            )
            .bind(event)
            .bind(vec![format!("%{y}%"), format!("%{z}%")])
            .fetch_one(&pool)
            .await
            .expect("the records");
            assert!(rows > 0, "PREMISE: {event} names a claim downstream");
        }
        // The publicize's own audit row names the claim it made public.
        named.extend([y, z]);
        if by_revert {
            named.push(x);
        }
    }

    let app = ScopedPool::connect_downgraded_for_tests(
        &viewer_fixture::database_url_for(&pool).await,
        epigraph_db::SessionGucMode::Session,
        "epigraph_app",
    )
    .await
    .expect("a pool on the application role");
    let mut read = Vec::new();
    for (who, id) in readers {
        read.push((who, events_read(&app, &pool, id, &named).await));
    }
    assert!(
        read.iter().all(|(_, (naming, _))| *naming == 0),
        "no application session reads a claim the repair names: {read:?}"
    );
    assert!(
        read[3].1 .1 > 0 && read[4].1 .1 > 0,
        "CALIBRATION: a custodian reads the other events: {read:?}"
    );

    let undo = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/runbooks/514-undo.sql"
    ))
    .expect("the undo");
    for _ in 0..2 {
        sqlx::raw_sql(&undo).execute(&pool).await.expect("undo 514");
    }
    let mut read = Vec::new();
    for (who, id) in readers {
        read.push((who, events_read(&app, &pool, id, &named).await.0 > 0));
    }
    assert_eq!(
        read,
        [
            ("stranger", false),
            ("member", false),
            ("group admin", false),
            ("actor", true),
            ("custodian outside the group", true),
        ],
        "CALIBRATION: the policy is what keeps the records"
    );
}

/// `n` more claims like `first`, each fed by the source of `edge`, copied in SQL.
async fn copy_fed(pool: &PgPool, first: Uuid, edge: Uuid, n: i32) -> Vec<Uuid> {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query(
        "CREATE TEMP TABLE fanout AS SELECT gen_random_uuid() AS c, gen_random_uuid() AS e \
           FROM generate_series(1, $1)",
    )
    .bind(n)
    .execute(&mut *tx)
    .await
    .expect("fanout");
    for (table, over, on, key) in [
        (
            "claims",
            "jsonb_build_object('id', f.c, 'content', 'fed ' || f.c, \
                                'content_hash', sha256(f.c::text::bytea))",
            "t.id = $1",
            first,
        ),
        (
            "edges",
            "jsonb_build_object('id', f.e, 'target_id', f.c)",
            "t.id = $1",
            edge,
        ),
        (
            "mass_functions",
            "jsonb_build_object('id', gen_random_uuid(), 'claim_id', f.c, 'slot_id', f.e)",
            "t.slot_id = $1 AND t.slot_kind = 'edge'",
            edge,
        ),
    ] {
        let cols: Vec<String> = sqlx::query_scalar(
            "SELECT quote_ident(attname) FROM pg_attribute \
              WHERE attrelid = $1::text::regclass AND attnum > 0 AND NOT attisdropped \
                AND attgenerated = '' AND attidentity <> 'a' ORDER BY attnum",
        )
        .bind(table)
        .fetch_all(&mut *tx)
        .await
        .expect("columns");
        sqlx::query(&format!(
            "INSERT INTO {table} ({}) SELECT r.{} FROM {table} t, fanout f, \
             LATERAL jsonb_populate_record(NULL::{table}, to_jsonb(t) || {over}) r WHERE {on}",
            cols.join(","),
            cols.join(",r.")
        ))
        .bind(key)
        .execute(&mut *tx)
        .await
        .expect(table);
    }
    let ids = sqlx::query_scalar("SELECT c FROM fanout")
        .fetch_all(&mut *tx)
        .await
        .expect("the copies");
    sqlx::query("DROP TABLE fanout")
        .execute(&mut *tx)
        .await
        .expect("drop");
    tx.commit().await.expect("commit");
    ids
}

/// `x` supports `y` and more claims than one batch of a revert repairs. A plan
/// holds each of the two, and `x` gets evidence meanwhile that stays with the
/// target group. `x` comes back first, and `y` is one of the claims left to the
/// replay. When `y` comes back too, its readers must see it count what they may
/// read of `x`: 1 - 0.4 * (1 - 0.56 * 0.6) / 2 = 0.8672, not the 0.9075 it showed
/// the target group with all of `x` (0.96).
#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_does_not_count_what_an_earlier_one_has_yet_to_follow(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    let world = fx::World::seed(&pool).await;
    let agent = world.actor;
    let fed_by = |x: f64| 1.0 - 0.4 * (1.0 - 0.56 * x) / 2.0;

    let x = claim(&pool, agent, "feeds").await;
    let first = claim(&pool, agent, "fed").await;
    let edge: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'supports') RETURNING id",
    )
    .bind(x)
    .bind(first)
    .fetch_one(&pool)
    .await
    .expect("supports");
    let (_scoped, bypass) = viewer_fixture::bypass(&pool).await;
    let wire = |edge, fed| {
        let (pool, bypass) = (&pool, &bypass);
        async move {
            let mut conn = pool.acquire().await.expect("acquire");
            let wired =
                auto_wire_ds_for_edge(&mut conn, bypass, edge, agent, x, fed, "supports").await;
            assert_eq!(wired.expect("wire"), EdgeFactorOutcome::Wired, "PREMISE");
        }
    };
    wire(edge, first).await;
    // A batch takes the claims downstream in id order, up to its limit.
    let mut fed = copy_fed(
        &pool,
        first,
        edge,
        epigraph_engine::retraction_cascade::MAX_ACT_DOWNSTREAM as i32 + 1,
    )
    .await;
    fed.sort();
    let y = *fed.last().expect("a claim");
    evidence(&pool, y, agent, "0", 0.6, false).await;

    // `y` is held first, so that its revert gives the edge back to everyone.
    let of_y = hold(&pool, &world, &scoped, &[y]).await;
    let of_x = hold(&pool, &world, &scoped, &[x]).await;
    evidence(&pool, x, agent, "0", 0.9, true).await;
    refold(&pool, x).await;
    let to_y: Uuid = sqlx::query_scalar("SELECT id FROM edges WHERE target_id = $1")
        .bind(y)
        .fetch_one(&pool)
        .await
        .expect("the edge from `x`");
    wire(to_y, y).await;
    refold(&pool, y).await;
    let held = numbers(&pool, y).await;
    assert!(
        close(held.0.expect("BetP"), fed_by(0.96)),
        "PREMISE: {held:?}"
    );

    revert(&pool, &world, &scoped, of_x, &[x], 100).await;
    let shown = numbers(&pool, x).await;
    assert!(close(shown.0.expect("BetP"), 0.8), "PREMISE: {shown:?}");
    let left = numbers(&pool, y).await;
    assert!(same(&left, &held), "PREMISE: not repaired yet: {left:?}");

    revert(&pool, &world, &scoped, of_y, &[y], 100).await;
    for when in ["at once", "after the replay"] {
        if when != "at once" {
            replay(&pool).await;
        }
        let n = numbers(&pool, y).await;
        assert!(
            close(n.0.expect("BetP"), fed_by(0.6)) && close(n.3, fed_by(0.6)),
            "{when}: expected {}, got {n:?}",
            fed_by(0.6)
        );
    }
}
