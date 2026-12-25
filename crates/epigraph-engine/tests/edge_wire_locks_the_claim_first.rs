//! An edge wire takes its target's row before the target's `claim_frames` and
//! `mass_functions` rows (backlog a9fb90d0): the order of every other writer of
//! a claim's evidence (`MassFunctionRepository::lock_claim_for_refold`).
//!
//! Connection A is such a writer: it holds the claim's lock, and while the wire
//! waits it upserts the claim's frame assignment and moves the edge's BBA. A
//! wire that had upserted either row before it asked for the claim would hold
//! what A needs while it waits for what A holds, and one of the two would be
//! refused as a deadlock victim.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::{FrameRepository, MassFunctionRepository, PgPool};
use epigraph_engine::edge_factor::{auto_wire_ds_for_edge, ensure_binary_frame, EdgeFactorOutcome};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Wait until a backend of this database waits on a lock; panic when the task
/// finishes first (it never overlapped A) or the deadline passes.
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
        assert!(
            !task.is_finished(),
            "the wire finished while A held the claim: nothing overlapped"
        );
        assert!(Instant::now() < deadline, "the wire never reached a lock");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_rewire_holds_no_row_of_the_claim_while_it_waits_for_it(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "edge-wire-order").await;
    let source = fixture::seed_public_claim(&pool, agent, "ewo source").await;
    let target = fixture::seed_public_claim(&pool, agent, "ewo target").await;
    sqlx::query("UPDATE claims SET belief = 0.9, plausibility = 0.95 WHERE id = $1")
        .bind(source)
        .execute(&pool)
        .await
        .expect("plant the source's interval");
    let edge: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'supports') RETURNING id",
    )
    .bind(source)
    .bind(target)
    .fetch_one(&pool)
    .await
    .expect("insert the edge");
    let mut conn = pool.acquire().await.expect("acquire");
    let frame = ensure_binary_frame(&mut conn, &viewer)
        .await
        .expect("binary frame");
    let first = auto_wire_ds_for_edge(&mut conn, &viewer, edge, agent, source, target, "supports")
        .await
        .expect("the first wire");
    assert_eq!(first, EdgeFactorOutcome::Wired, "PREMISE: the edge wires");
    drop(conn);

    let mut a = pool.begin().await.expect("begin A");
    assert!(
        MassFunctionRepository::lock_claim_for_refold(&mut a, &viewer, target)
            .await
            .expect("A locks the claim"),
        "PREMISE: A holds the claim"
    );
    let b = {
        let pool = pool.clone();
        let viewer = fixture::public_viewer(&pool).await;
        tokio::spawn(async move {
            let mut tx = pool.begin().await.expect("begin B");
            let out =
                auto_wire_ds_for_edge(&mut tx, &viewer, edge, agent, source, target, "supports")
                    .await
                    .expect("the overlapping re-wire");
            tx.commit().await.expect("commit B");
            out
        })
    };
    until_blocked(&pool, &b).await;
    FrameRepository::assign_claim(&mut *a, target, frame, Some(0))
        .await
        .expect("A assigns the claim's frame while the wire waits");
    let moved = sqlx::query(
        "UPDATE mass_functions SET locality_tag = locality_tag \
          WHERE claim_id = $1 AND slot_kind = 'edge' AND slot_id = $2",
    )
    .bind(target)
    .bind(edge)
    .execute(&mut *a)
    .await
    .expect("A writes the edge's BBA while the wire waits")
    .rows_affected();
    assert_eq!(moved, 1, "PREMISE: A reached the row the wire rewrites");
    a.commit().await.expect("commit A");

    let out = tokio::time::timeout(Duration::from_secs(60), b)
        .await
        .expect("the wire hung")
        .expect("the wire's task");
    assert_eq!(out, EdgeFactorOutcome::Wired);
}
