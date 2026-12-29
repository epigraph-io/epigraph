//! Migration 569: a take-back runs only under READ COMMITTED.

use sqlx::{Executor, PgPool};
use uuid::Uuid;

/// Both take-backs refuse an older snapshot, before anything else.
#[sqlx::test(migrations = "../../migrations")]
async fn both_take_backs_run_only_under_read_committed(pool: PgPool) {
    for call in [
        "SELECT * FROM epigraph_narrow_claims($1, 'group', 'undo')",
        "SELECT * FROM epigraph_return_workflow_rows($1, 'undo')",
    ] {
        for level in ["REPEATABLE READ", "SERIALIZABLE", "READ COMMITTED"] {
            let mut tx = pool.begin().await.expect("tx");
            tx.execute(format!("SET TRANSACTION ISOLATION LEVEL {level}").as_str())
                .await
                .expect("level");
            let e = sqlx::query(call)
                .bind(vec![Uuid::new_v4()])
                .execute(&mut *tx)
                .await
                .expect_err("no principal")
                .to_string();
            let want = if level == "READ COMMITTED" {
                "VIS01"
            } else {
                "VIS03: a take-back runs only under READ COMMITTED"
            };
            assert!(e.contains(want), "{call} {level}: {e}");
        }
    }
}
