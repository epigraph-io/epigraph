//! `lower_local_statement_timeout` takes the smaller of the bound in force and
//! the one asked for, for one transaction. The value it is given comes from a
//! request (`timeout_ms` of the communities overview), so it must never raise
//! a bound the server set.

use epigraph_db::lower_local_statement_timeout;
use sqlx::{Connection, PgConnection, PgPool};
use std::time::Duration;

/// The bound in force, in milliseconds.
async fn bound(conn: &mut PgConnection) -> i64 {
    sqlx::query_scalar("SELECT setting::bigint FROM pg_settings WHERE name = 'statement_timeout'")
        .fetch_one(conn)
        .await
        .expect("read statement_timeout")
}

#[sqlx::test(migrations = false)]
async fn the_smaller_bound_wins_for_one_transaction(pool: PgPool) {
    let mut conn = pool.acquire().await.expect("acquire");
    for (session, session_ms, asked, expected) in [
        ("4s", 4_000, Duration::from_secs(60), 4_000),
        ("0", 0, Duration::from_secs(60), 60_000),
        ("1min", 60_000, Duration::from_secs(2), 2_000),
        // More than the setting can hold.
        ("0", 0, Duration::MAX, i64::from(i32::MAX)),
    ] {
        let what = format!("session {session}, asked {asked:?}");
        sqlx::query(&format!("SET statement_timeout = '{session}'"))
            .execute(&mut *conn)
            .await
            .expect("set the session's bound");
        for commit in [true, false] {
            let mut tx = conn.begin().await.expect("begin");
            lower_local_statement_timeout(&mut tx, asked)
                .await
                .expect("lower");
            assert_eq!(bound(&mut tx).await, expected, "{what}");
            if commit {
                tx.commit().await.expect("commit");
            } else {
                tx.rollback().await.expect("rollback");
            }
            assert_eq!(bound(&mut conn).await, session_ms, "{what}: restored");
        }
    }
}
