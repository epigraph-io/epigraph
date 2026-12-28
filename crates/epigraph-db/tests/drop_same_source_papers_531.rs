//! Migration 531 drops `same_source_papers(uuid, uuid)`, which nothing calls.
//!
//! * The function is gone from a migrated database, under any signature.
//! * `docs/runbooks/531-undo.sql`, applied twice, brings back 041's function
//!   (body, properties, comment, owner, privileges), and 531 then drops it again.
//! * 531 refuses while an object depends on the function.

use sqlx::PgPool;

const MIGRATION_041: &str = include_str!("../../../migrations/041_same_source_papers_function.sql");
const MIGRATION_531: &str = include_str!("../../../migrations/531_drop_same_source_papers.sql");
const UNDO_531: &str = include_str!("../../../docs/runbooks/531-undo.sql");

/// Definition, comment, owner and ACL of every function of that name.
async fn functions(pool: &PgPool) -> Vec<(String, Option<String>, String, Option<String>)> {
    sqlx::query_as(
        "SELECT pg_get_functiondef(p.oid), obj_description(p.oid, 'pg_proc'), \
                pg_get_userbyid(p.proowner)::text, p.proacl::text \
           FROM pg_proc p WHERE p.proname = 'same_source_papers' ORDER BY p.oid",
    )
    .fetch_all(pool)
    .await
    .expect("read pg_proc")
}

async fn run(pool: &PgPool, sql: &str) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(sql).execute(pool).await.map(|_| ())
}

#[sqlx::test(migrations = "../../migrations")]
async fn it_is_dropped_and_its_undo_restores_041s(pool: PgPool) {
    assert_eq!(functions(&pool).await, [], "a migrated database has none");

    run(&pool, MIGRATION_041).await.expect("041 again");
    let original = functions(&pool).await;
    assert_eq!(original.len(), 1, "CALIBRATION: 041 creates one");
    run(&pool, MIGRATION_531).await.expect("531 drops it");
    assert_eq!(functions(&pool).await, []);

    for time in ["first", "second"] {
        run(&pool, UNDO_531)
            .await
            .unwrap_or_else(|e| panic!("the undo, {time} time: {e}"));
        assert_eq!(functions(&pool).await, original, "the undo, {time} time");
    }
    for time in ["first", "second"] {
        run(&pool, MIGRATION_531)
            .await
            .unwrap_or_else(|e| panic!("531 after its undo, {time} time: {e}"));
        assert_eq!(functions(&pool).await, [], "531 again, {time} time");
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn it_refuses_while_an_object_depends_on_the_function(pool: PgPool) {
    run(&pool, UNDO_531).await.expect("the function is back");
    run(
        &pool,
        "CREATE VIEW uses_it AS SELECT public.same_source_papers(NULL, NULL) AS r",
    )
    .await
    .expect("a dependent view");
    let refused = run(&pool, MIGRATION_531)
        .await
        .expect_err("531 must refuse");
    let code = refused
        .as_database_error()
        .and_then(|e| e.code().map(|c| c.into_owned()));
    assert_eq!(code.as_deref(), Some("2BP01"));
    assert_eq!(functions(&pool).await.len(), 1, "nothing changed");
}
