//! Migration 487 refuses to apply where something its functions use is missing,
//! or where it cannot see the audit rows it asks about; and its undo script
//! takes it out so that it applies again.
//!
//! PL/pgSQL looks names up when a body runs, so without the check a missing
//! function would show as a failed share, not as a failed migration. The list
//! of functions is read from the migration's own text: one that a later edit
//! starts to call without checking for it fails here.

use sqlx::{Connection, PgPool};
use std::collections::BTreeSet;

const UP: &str = include_str!("../../../migrations/487_workflow_rows_follow_share.sql");
const UNDO: &str = include_str!("../../../docs/runbooks/487-undo.sql");
const OWN: [&str; 3] = [
    "epigraph_workflow_plan_claims",
    "epigraph_share_workflow_rows",
    "epigraph_return_workflow_rows",
];

/// Apply 487 in a transaction of its own after `break_it`, and roll it back.
/// `None` when it applied, else `(sqlstate, message)`.
async fn apply_after(pool: &PgPool, break_it: &str) -> Option<(String, String)> {
    let mut conn = pool.acquire().await.expect("conn");
    let mut tx = conn.begin().await.expect("tx");
    sqlx::raw_sql(break_it)
        .execute(&mut *tx)
        .await
        .expect("the preparation");
    let out = sqlx::raw_sql(UP).execute(&mut *tx).await.err().map(|e| {
        let db = e.as_database_error().expect("a database error");
        (
            db.code().unwrap_or_default().to_string(),
            db.message().to_string(),
        )
    });
    tx.rollback().await.expect("rollback");
    out
}

/// The `public.epigraph_*` functions the migration's live SQL names, its own aside.
fn functions_used() -> BTreeSet<String> {
    let live: String = UP
        .lines()
        .map(|l| l.split("--").next().unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n");
    live.split("public.epigraph_")
        .skip(1)
        .filter_map(|rest| {
            let end = rest.find(|c: char| !c.is_ascii_alphanumeric() && c != '_')?;
            rest[end..]
                .starts_with('(')
                .then(|| format!("epigraph_{}", &rest[..end]))
        })
        .filter(|f| !OWN.contains(&f.as_str()))
        .collect()
}

#[sqlx::test(migrations = "../../migrations")]
async fn it_refuses_where_something_it_uses_is_missing(pool: PgPool) {
    sqlx::raw_sql(UNDO).execute(&pool).await.expect("undo");
    assert_eq!(
        apply_after(&pool, "SELECT 1").await,
        None,
        "CONTROL: it applies"
    );

    let used = functions_used();
    assert!(used.len() >= 10, "PRECONDITION: {used:?}");
    for f in &used {
        let gone = format!(
            "DO $x$ DECLARE r record; BEGIN \
               FOR r IN SELECT oid::regprocedure AS sig FROM pg_proc \
                         WHERE proname = '{f}' AND pronamespace = 'public'::regnamespace LOOP \
                 EXECUTE format('ALTER FUNCTION %s RENAME TO gone_487', r.sig); \
               END LOOP; END $x$"
        );
        let (code, message) = apply_after(&pool, &gone)
            .await
            .unwrap_or_else(|| panic!("487 applied without {f}"));
        assert_eq!(code, "55000", "{f}: {message}");
        assert!(message.contains(&format!("{f}(")), "{f}: {message}");
    }
    for (table, column) in [
        ("workflow_outcome_reports", "created_at"),
        ("behavioral_executions", "reporter_owned"),
        ("share_settings", "undo_window"),
    ] {
        let gone = format!("ALTER TABLE public.{table} RENAME COLUMN {column} TO gone_487");
        let (code, message) = apply_after(&pool, &gone)
            .await
            .unwrap_or_else(|| panic!("487 applied without {table}.{column}"));
        assert_eq!(code, "55000", "{message}");
        assert!(message.contains(&format!("{table}.{column}")), "{message}");
    }

    // A role that row security filters cannot say that no such row exists.
    let (code, message) = apply_after(&pool, "SET LOCAL SESSION AUTHORIZATION epigraph_app")
        .await
        .expect("a filtered role is refused");
    assert_eq!(code, "42501", "{message}");
    assert!(message.contains("does not read every row"), "{message}");

    // Rows of its own event types that no definer wrote.
    let (code, message) = apply_after(
        &pool,
        "INSERT INTO security_events (event_type, success, details) \
         VALUES ('workflow.shared_with_team', true, '{}'::jsonb)",
    )
    .await
    .expect("rows of its event types are refused");
    assert_eq!(code, "55000", "{message}");
    assert!(message.contains("account for them first"), "{message}");
}
