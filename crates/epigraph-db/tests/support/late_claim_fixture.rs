//! Join a claim that another change holds to a share that is already waiting.
//!
//! A share locks the claims it moves and those next to them in id order, and
//! reads that set again after it waited (migration 479). A claim that is new
//! in the set and held by another transaction is not waited for.
//!
//! The including test declares `viewer_fixture.rs` as `mod fixture`.

use super::fixture::seed_group_claim;
use sqlx::PgPool;
use std::future::Future;
use uuid::Uuid;

async fn edge(pool: &PgPool, from: Uuid, to: Uuid) {
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'supports')",
    )
    .bind(from)
    .bind(to)
    .execute(pool)
    .await
    .expect("edge");
}

async fn hold(pool: &PgPool, claim: Uuid) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR NO KEY UPDATE")
        .bind(claim)
        .execute(&mut *tx)
        .await
        .expect("hold a claim");
    tx
}

/// A draft in `home` with a claim joined to it that sorts BEFORE it: while a
/// share of the draft waits for that one, the draft is not locked yet and can
/// be joined to another. Returns `(joined, draft)`.
pub async fn draft(pool: &PgPool, agent: Uuid, home: Uuid) -> (Uuid, Uuid) {
    loop {
        let n = Uuid::new_v4();
        let joined = seed_group_claim(pool, agent, home, &format!("joined {n}")).await;
        let draft = seed_group_claim(pool, agent, home, &format!("draft {n}")).await;
        if joined < draft {
            edge(pool, draft, joined).await;
            return (joined, draft);
        }
    }
}

/// Run `share`, which names the draft of [`draft`]. While it waits for the
/// joined claim, the draft is joined to `late`, which another transaction
/// holds until the share has answered. Returns the share's answer.
pub async fn joined_meanwhile<T>(
    pool: &PgPool,
    (joined, draft): (Uuid, Uuid),
    late: Uuid,
    share: impl Future<Output = T>,
) -> T {
    let mut first = hold(pool, joined).await;
    let me: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *first)
        .await
        .expect("pid");
    let join_the_late_claim = async {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity a \
                             WHERE a.datname = current_database() \
                               AND ($1 = ANY(pg_blocking_pids(a.pid)) \
                                    OR a.wait_event = 'PgSleep'))",
        )
        .bind(me)
        .fetch_one(pool)
        .await
        .expect("who waits for the joined claim")
        {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        edge(pool, draft, late).await;
        let second = hold(pool, late).await;
        first.rollback().await.expect("release the joined claim");
        second
    };
    let both = async { tokio::join!(share, join_the_late_claim) };
    let (answer, second) = tokio::time::timeout(std::time::Duration::from_secs(60), both)
        .await
        .expect("the share waits for the joined claim, and not for the late one");
    second.rollback().await.expect("release the late claim");
    answer
}
