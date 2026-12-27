//! Give back sqlx's migration lock after a run that may have been refused.
//!
//! `Migrator::run` takes a session-level advisory lock and releases it only
//! when every migration applied: a refused migration returns early and the
//! session keeps the lock. Neither `ROLLBACK` nor `RESET ALL` releases it. If
//! the pool then hands that connection to something else, the next run waits for
//! ever on another one. (An idle connection of a `#[sqlx::test]` pool is closed
//! after a second, which frees the lock and hides the mistake.)

/// Release every session-level advisory lock `conn` holds. Call it after a
/// migration run that can fail, before the connection goes back to a pool, and
/// outside any failed transaction.
pub async fn release_migration_lock(conn: &mut sqlx::PgConnection) {
    sqlx::query("SELECT pg_advisory_unlock_all()")
        .execute(&mut *conn)
        .await
        .expect("release the migration lock");
    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_locks \
          WHERE locktype = 'advisory' AND pid = pg_backend_pid()",
    )
    .fetch_one(&mut *conn)
    .await
    .expect("pg_locks");
    assert_eq!(left, 0, "the connection still holds an advisory lock");
}
