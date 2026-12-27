//! The locks of the belief cascade (`retraction_cascade`, "Lock order"): every
//! claim a walk will repair, in id order, before its first edge; then the
//! edge's row before the edge's BBA. The claim's row before the BBA's in a BBA
//! retraction is pinned in
//! `epigraph-api/tests/evidence_submissions_serialize_per_claim.rs`.
//!
//! In each test connection A holds one row and the act under test waits for
//! it. What the act must not hold at that moment, A or a third connection then
//! takes.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::PgPool;
use epigraph_engine::edge_factor::{auto_wire_ds_for_edge, EdgeFactorOutcome};
use epigraph_engine::retraction_cascade::{
    cascade_after_retraction, mark_duplicate_with_cascade, CascadeReport,
};
use std::time::{Duration, Instant};
use uuid::Uuid;

async fn until_blocked<T>(pool: &PgPool, task: &tokio::task::JoinHandle<T>) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
              WHERE datname = current_database() AND wait_event_type = 'Lock' \
                AND pid <> pg_backend_pid()",
        )
        .fetch_one(pool)
        .await
        .expect("read pg_stat_activity");
        if waiting >= 1 {
            return;
        }
        assert!(!task.is_finished(), "finished while A held its row");
        assert!(Instant::now() < deadline, "never reached a lock");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn claim(pool: &PgPool, agent: Uuid, tag: &str) -> Uuid {
    let id = fixture::seed_public_claim(pool, agent, tag).await;
    sqlx::query("UPDATE claims SET belief = 0.9, plausibility = 0.95 WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .expect("plant an interval");
    id
}

/// A wired `source -supports-> target` edge with id `edge`.
async fn wire(pool: &PgPool, viewer: &Viewer, agent: Uuid, edge: Uuid, source: Uuid, target: Uuid) {
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, 'claim', $3, 'claim', 'supports')",
    )
    .bind(edge)
    .bind(source)
    .bind(target)
    .execute(pool)
    .await
    .expect("insert the edge");
    let mut conn = pool.acquire().await.expect("acquire");
    let out = auto_wire_ds_for_edge(&mut conn, viewer, edge, agent, source, target, "supports")
        .await
        .expect("wire");
    assert_eq!(out, EdgeFactorOutcome::Wired, "PREMISE");
}

/// What retires the source: a mark re-wires its edges from the canonical, a
/// retirement only empties them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Act {
    Mark,
    Retire,
}

fn run(
    pool: &PgPool,
    act: Act,
    source: Uuid,
    canonical: Uuid,
) -> tokio::task::JoinHandle<CascadeReport> {
    let pool = pool.clone();
    tokio::spawn(async move {
        let (_scoped, bypass) = fixture::bypass(&pool).await;
        let mut tx = pool.begin().await.expect("begin the act");
        let report = match act {
            Act::Mark => mark_duplicate_with_cascade(&mut tx, &bypass, source, canonical)
                .await
                .expect("mark"),
            Act::Retire => {
                sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
                    .bind(source)
                    .execute(&mut *tx)
                    .await
                    .expect("retire");
                cascade_after_retraction(&mut tx, &bypass, source).await
            }
        };
        tx.commit().await.expect("commit the act");
        report
    })
}

async fn finish(task: tokio::task::JoinHandle<CascadeReport>) -> CascadeReport {
    tokio::time::timeout(Duration::from_secs(60), task)
        .await
        .expect("the act hung")
        .expect("the act's task")
}

/// While the act waits for the first of its claims, it holds none of the
/// others: so two acts on the same claims cannot each hold what the other
/// needs. The edges' ids run against the claims', so the order is the claims'.
#[sqlx::test(migrations = "../../migrations")]
async fn a_cascade_takes_the_claims_it_repairs_in_id_order(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "cascade-order").await;
    for act in [Act::Mark, Act::Retire] {
        let source = claim(&pool, agent, "order source").await;
        let canonical = claim(&pool, agent, "order canonical").await;
        let mut targets = Vec::new();
        for i in 0..6 {
            targets.push(claim(&pool, agent, &format!("order target {i}")).await);
        }
        targets.sort_unstable();
        let mut edges: Vec<Uuid> = targets.iter().map(|_| Uuid::new_v4()).collect();
        edges.sort_unstable_by(|a, b| b.cmp(a));
        for (edge, target) in edges.iter().zip(&targets) {
            wire(&pool, &viewer, agent, *edge, source, *target).await;
        }

        let mut a = pool.begin().await.expect("begin A");
        sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR UPDATE")
            .bind(targets[0])
            .execute(&mut *a)
            .await
            .expect("A holds the first claim");
        let task = run(&pool, act, source, canonical);
        until_blocked(&pool, &task).await;
        for target in &targets[1..] {
            let mut third = pool.begin().await.expect("begin");
            sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR UPDATE NOWAIT")
                .bind(target)
                .execute(&mut *third)
                .await
                .unwrap_or_else(|e| panic!("{act:?}: a later claim is taken already: {e}"));
        }
        a.rollback().await.expect("release");
        let report = finish(task).await;
        assert!(report.errors.is_empty(), "{act:?}: {report:?}");
        assert_eq!(report.invalidated_bbas, 6, "{act:?}: {report:?}");
    }
}

/// A withdrawal holds the edge's row when the mark reaches that edge. The mark
/// waits for it before it touches the edge's BBA, so the withdrawal can delete
/// the BBA; and once it has, the mark derives none for the withdrawn edge.
#[sqlx::test(migrations = "../../migrations")]
async fn a_mark_waits_for_an_edges_row_before_it_touches_the_edges_bba(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "cascade-edge").await;
    let source = claim(&pool, agent, "edge source").await;
    let canonical = claim(&pool, agent, "edge canonical").await;
    let target = claim(&pool, agent, "edge target").await;
    let edge = Uuid::new_v4();
    wire(&pool, &viewer, agent, edge, source, target).await;
    let bbas = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM mass_functions WHERE slot_id = $1")
            .bind(edge)
            .fetch_one(&pool)
            .await
            .expect("count the edge's BBAs")
    };
    assert_eq!(bbas().await, 1, "PREMISE");

    // The mark's own repair moves the duplicate's edges onto the canonical, so
    // it is committed first; what meets the withdrawal is its cascade.
    let repair = epigraph_db::ClaimRepository::mark_duplicate_with_repair(
        &pool,
        epigraph_core::ClaimId::from_uuid(source),
        epigraph_core::ClaimId::from_uuid(canonical),
    )
    .await
    .expect("mark");

    let mut a = pool.begin().await.expect("begin A");
    sqlx::query("UPDATE edges SET valid_to = now() WHERE id = $1")
        .bind(edge)
        .execute(&mut *a)
        .await
        .expect("A withdraws the edge");
    let task = {
        let pool = pool.clone();
        tokio::spawn(async move {
            let (_scoped, bypass) = fixture::bypass(&pool).await;
            let mut tx = pool.begin().await.expect("begin the cascade");
            let report = epigraph_engine::retraction_cascade::cascade_after_dedup(
                &mut tx, &bypass, canonical, &repair,
            )
            .await;
            tx.commit().await.expect("commit the cascade");
            report
        })
    };
    until_blocked(&pool, &task).await;
    let gone = sqlx::query("DELETE FROM mass_functions WHERE slot_id = $1")
        .bind(edge)
        .execute(&mut *a)
        .await
        .expect("A deletes the edge's BBA while the cascade waits")
        .rows_affected();
    assert_eq!(gone, 1, "PREMISE: A reached the BBA the cascade replaces");
    a.commit().await.expect("commit A");
    let report = finish(task).await;
    assert!(report.errors.is_empty(), "{report:?}");
    assert_eq!(bbas().await, 0, "a withdrawn edge gives no BBA");
}
