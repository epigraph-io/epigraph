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

use epigraph_db::{MassFunctionRepository, ScopedPool};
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
    let edge: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'refutes') RETURNING id",
    )
    .bind(source)
    .bind(target)
    .fetch_one(&mut *conn)
    .await
    .expect("refutes");
    derive(conn, pool, agent, edge, source, target).await;
    edge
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

/// Store the two scoped folds a read would have left on `claim`.
async fn store_scoped(pool: &PgPool, claim: Uuid) {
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
    viewer_fixture::seed_divergence(pool, claim, frame, 0.4).await;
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

/// The reverted claim, its scoped rows, and what it gives to a claim it bears
/// on, whether that one comes back too (`Y`) or was public all along (`Z`).
///
/// A claim downstream keeps its `truth_value`: it is its evidence writer's, as in
/// the other acts. One that comes back in the same batch gets it from its cache.
async fn check_values(pool: &PgPool, scoped: Arc<ScopedPool>, batch: i64) {
    let world = fx::World::seed(pool).await;
    let agent = world.actor;
    let mut seen = Vec::new();
    let mut kept = Vec::new();
    for t in WORLDS {
        let x = claim(pool, agent, &format!("reverted {t:?}")).await;
        let y = claim(pool, agent, &format!("reverted, fed {t:?}")).await;
        let z = claim(pool, agent, &format!("public, fed {t:?}")).await;
        let plain = claim(pool, agent, &format!("reverted, plain {t:?}")).await;
        let mut edges = Vec::new();
        for to in [y, z] {
            let mut conn = pool.acquire().await.expect("acquire");
            edges.push((wire(&mut conn, pool, agent, x, to).await, to));
            refold(pool, to).await;
        }
        let bare = viewer_fixture::seed_public_claim(pool, agent, &format!("bare {t:?}")).await;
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

        kept.push(same(&plain_before, &numbers(pool, plain).await));
        seen.push((
            numbers(pool, x).await,
            scoped_rows(pool, x).await,
            numbers(pool, z).await,
            numbers(pool, y).await,
        ));
    }
    assert_eq!(
        kept, [true; 3],
        "a claim that folds nothing hidden keeps its numbers"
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
        let one_batch = batch >= 4;
        if !same(&cache(&s.3), &cache(&seen[0].3)) || (one_batch && !close(s.3 .3, seen[0].3 .3)) {
            wrong.push(format!(
                "{:?}: reverted, fed {:?}, not {:?}",
                WORLDS[i], s.3, seen[0].3
            ));
        }
    }
    assert_eq!(seen[0].1 .0.len(), 1, "the scoped fold is written afresh");
    assert_eq!(seen[0].1 .1, 0, "the divergence row is removed");
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_revert_gives_the_claims_readers_the_numbers_they_may_be_served(pool: PgPool) {
    let scoped = fx::scoped(&pool).await;
    check_values(&pool, scoped, 50).await;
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
    check_values(&pool, Arc::new(scoped), 2).await;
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
        let part = viewer_fixture::seed_public_claim(&pool, agent, &format!("part {t:?}")).await;
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, 'claim', $2, 'claim', 'decomposes_to')",
        )
        .bind(x)
        .bind(part)
        .execute(&pool)
        .await
        .expect("decomposes_to");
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
/// it and committed after it ends on the value the claim has now, the recorded
/// batches are answered once, and none names a claim.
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
        revert(&pool, &world, &scoped, plan, &[x, other], 1).await;
        open.commit().await.expect("commit the wire");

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
        read.push(numbers(&pool, late).await);
    }
    assert_eq!(ran, [(2, 0); 3], "each batch is answered once");
    for (t, n) in WORLDS.iter().zip(&read).skip(1) {
        assert!(same(n, &read[0]), "{t:?}: {n:?}, not {:?}", read[0]);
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
              WHERE datname = current_database() AND wait_event_type = 'Lock')",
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
/// maintenance connection only (migration 499), whether it follows a plan's
/// revert or a publicize: by no member or admin of the claims' group, by no
/// custodian, the plan's own actor included, and by no stranger. They read
/// what they read before otherwise. The end undoes 499: a custodian outside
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
        wire(&mut open, &pool, agent, x, y).await;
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
        "/../../docs/runbooks/499-undo.sql"
    ))
    .expect("the undo");
    for _ in 0..2 {
        sqlx::raw_sql(&undo).execute(&pool).await.expect("undo 499");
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
