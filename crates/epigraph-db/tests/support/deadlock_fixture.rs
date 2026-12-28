//! Make an act the victim of a deadlock on claim rows.
//!
//! The visibility acts lock the claims they name in id order. A transaction
//! that already holds the larger id and then asks for the smaller one closes a
//! cycle with an act that holds the smaller and waits for the larger.

use sqlx::PgPool;
use std::future::Future;
use uuid::Uuid;

/// Give every LATER connection to this test database a deadlock check slow
/// enough for [`as_victim`] to close the cycle before it runs. Call it before
/// the application pool connects.
pub async fn slow_check(pool: &PgPool) {
    sqlx::query(
        "DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET deadlock_timeout = 5000', \
                                    current_database()); END $$",
    )
    .execute(pool)
    .await
    .expect("slow the deadlock check");
}

/// Run `act`, which names both claims, against a transaction that takes the
/// two in the opposite order. That transaction's own deadlock check never
/// runs, so PostgreSQL aborts the act. Returns the act's answer.
#[allow(dead_code)]
pub async fn as_victim<T>(pool: &PgPool, claims: [Uuid; 2], act: impl Future<Output = T>) -> T {
    in_a_circle(pool, claims, act).await
}

/// [`as_victim`]'s two transactions, for an act that gives way instead (545): the
/// other one gets both claims without either being aborted. Such an act looks at the
/// claims again and again, so it waits in `pg_sleep`, for nobody by name.
pub async fn in_a_circle<T>(pool: &PgPool, claims: [Uuid; 2], act: impl Future<Output = T>) -> T {
    const LOCK: &str = "SELECT id FROM claims WHERE id = $1 FOR UPDATE";
    let (low, high) = (claims[0].min(claims[1]), claims[0].max(claims[1]));
    let mut other = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL deadlock_timeout = '10min'")
        .execute(&mut *other)
        .await
        .expect("the other transaction is not the victim");
    let me: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *other)
        .await
        .expect("pid");
    sqlx::query(LOCK)
        .bind(high)
        .execute(&mut *other)
        .await
        .expect("hold the larger id");
    let close_the_cycle = async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity a \
                                 WHERE a.datname = current_database() \
                                   AND ($1 = ANY(pg_blocking_pids(a.pid)) \
                                        OR a.wait_event = 'PgSleep'))",
            )
            .bind(me)
            .fetch_one(pool)
            .await
            .expect("who waits for the other transaction");
            if waiting {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        sqlx::query(LOCK)
            .bind(low)
            .execute(&mut *other)
            .await
            .expect("granted once the act is aborted or gives way");
        other.rollback().await.expect("rollback");
    };
    let both = async { tokio::join!(act, close_the_cycle).0 };
    tokio::time::timeout(std::time::Duration::from_secs(60), both)
        .await
        .expect("the act waited for the other transaction and one of them was aborted")
}
