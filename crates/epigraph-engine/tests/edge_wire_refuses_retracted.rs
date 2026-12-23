//! `auto_wire_ds_for_edge` stores no BBA for an edge that is not in force, and
//! decides it on a locked row, so it holds whichever caller asks and whatever
//! a concurrent retraction does.
//!
//! The wrapper `auto_wire_edge_if_epistemic` checks before it calls the wire,
//! without a lock; a caller that uses the wire directly had no check at all.
//! A retraction closes `edges.valid_to` and deletes the edge's BBAs, so a wire
//! that stores one afterwards puts the withdrawn edge's mass back on its
//! target.

#[path = "viewer_fixture.rs"]
mod fixture;

use std::time::Duration;

use epigraph_db::visibility::Viewer;
use epigraph_db::PgPool;
use epigraph_engine::edge_factor::{auto_wire_ds_for_edge, EdgeFactorOutcome};
use uuid::Uuid;

struct World {
    /// Held: dropping it closes the pool the bypass viewer was minted from.
    _scoped: epigraph_db::ScopedPool,
    viewer: Viewer,
    author: Uuid,
    source: Uuid,
    target: Uuid,
    edge: Uuid,
}

/// A believed source, a factorless target and an unwired `supports` edge.
async fn world(pool: &PgPool) -> World {
    let (author, _) = fixture::seed_agent_with_group(pool, "in-force-author").await;
    let source = fixture::seed_public_claim(pool, author, "in-force source").await;
    let target = fixture::seed_public_claim(pool, author, "in-force target").await;
    sqlx::query("UPDATE claims SET belief = 0.7, plausibility = 0.9 WHERE id = $1")
        .bind(source)
        .execute(pool)
        .await
        .expect("plant the source interval");
    let edge = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'supports') RETURNING id",
    )
    .bind(source)
    .bind(target)
    .fetch_one(pool)
    .await
    .expect("insert edge");
    let (scoped, viewer) = fixture::bypass(pool).await;
    World {
        _scoped: scoped,
        viewer,
        author,
        source,
        target,
        edge,
    }
}

impl World {
    async fn wire(&self, conn: &mut sqlx::PgConnection) -> EdgeFactorOutcome {
        auto_wire_ds_for_edge(
            conn,
            &self.viewer,
            self.edge,
            self.author,
            self.source,
            self.target,
            "supports",
        )
        .await
        .expect("the wire answers")
    }

    async fn stored(&self, pool: &PgPool) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM mass_functions WHERE slot_kind = 'edge' AND slot_id = $1",
        )
        .bind(self.edge)
        .fetch_one(pool)
        .await
        .expect("count the edge's BBAs")
    }
}

async fn set_valid_to(conn: &mut sqlx::PgConnection, edge: Uuid, offset: &str) {
    sqlx::query("UPDATE edges SET valid_to = now() + $2::interval WHERE id = $1")
        .bind(edge)
        .bind(offset)
        .execute(conn)
        .await
        .expect("set valid_to");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_wire_follows_the_edges_window(pool: PgPool) {
    let w = world(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");

    set_valid_to(&mut conn, w.edge, "-1 minute").await;
    let out = w.wire(&mut conn).await;
    assert_eq!(w.stored(&pool).await, 0, "a retracted edge stores no BBA");
    assert_ne!(out, EdgeFactorOutcome::Wired);

    // Control: the same edge, closing only in the future, is in force.
    set_valid_to(&mut conn, w.edge, "1 hour").await;
    assert_eq!(w.wire(&mut conn).await, EdgeFactorOutcome::Wired);
    assert_eq!(w.stored(&pool).await, 1);
}

/// The retraction is open when the wire starts: the wire waits for it, then
/// sees it. A plain read would see the edge in force and store.
#[sqlx::test(migrations = "../../migrations")]
async fn a_wire_waits_for_an_open_retraction(pool: PgPool) {
    let w = world(&pool).await;
    let mut retraction = pool.begin().await.expect("begin the retraction");
    set_valid_to(&mut retraction, w.edge, "0").await;

    let mut conn = pool.acquire().await.expect("acquire");
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *conn)
        .await
        .expect("the wire's backend");
    let release = async {
        // Commit once the wire's backend waits on a lock, or after the bound
        // (the wire then did not wait).
        for _ in 0..100 {
            let waiting: bool = sqlx::query_scalar("SELECT cardinality(pg_blocking_pids($1)) > 0")
                .bind(pid)
                .fetch_one(&pool)
                .await
                .expect("read the wire's blockers");
            if waiting {
                retraction.commit().await.expect("commit the retraction");
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        retraction.commit().await.expect("commit the retraction");
        false
    };
    let (out, waited) = tokio::join!(w.wire(&mut conn), release);
    assert_eq!(
        w.stored(&pool).await,
        0,
        "the edge was retracted before the wire could store (waited: {waited})"
    );
    assert!(waited, "the wire must wait for the open retraction");
    assert_ne!(out, EdgeFactorOutcome::Wired);
}

/// The wire's transaction is older than the retraction: `now()` in it is the
/// time it began, which an edge closed since still reads as "after now".
#[sqlx::test(migrations = "../../migrations")]
async fn a_wire_in_an_older_transaction_sees_a_later_retraction(pool: PgPool) {
    let w = world(&pool).await;
    let mut tx = pool.begin().await.expect("begin the wire's transaction");
    sqlx::query("SELECT now()")
        .execute(&mut *tx)
        .await
        .expect("start it on the server");
    let mut retraction = pool.acquire().await.expect("acquire");
    set_valid_to(&mut retraction, w.edge, "0").await;

    let out = w.wire(&mut tx).await;
    tx.commit().await.expect("commit the wire");
    assert_eq!(w.stored(&pool).await, 0, "the edge was already retracted");
    assert_ne!(out, EdgeFactorOutcome::Wired);
}

/// The wire is open when a retraction starts: the edge row is held until the
/// wire commits, so the retraction's cascade sees the BBA it must delete.
#[sqlx::test(migrations = "../../migrations")]
async fn an_open_wire_holds_the_edge_against_a_retraction(pool: PgPool) {
    let w = world(&pool).await;
    let mut tx = pool.begin().await.expect("begin the wire");
    assert_eq!(w.wire(&mut tx).await, EdgeFactorOutcome::Wired);

    let blocked = sqlx::query("SELECT 1 FROM edges WHERE id = $1 FOR NO KEY UPDATE NOWAIT")
        .bind(w.edge)
        .execute(&pool)
        .await
        .expect_err("a retraction's row lock must wait for the open wire");
    assert_eq!(
        blocked
            .as_database_error()
            .and_then(|e| e.code())
            .as_deref(),
        Some("55P03"),
        "{blocked}"
    );
    tx.commit().await.expect("commit the wire");
    assert_eq!(w.stored(&pool).await, 1);
}
