//! Migration 394 (drop `edges_staging`, backlog b8f4cb10) and its rollback,
//! `docs/runbooks/394-undo.sql`.
//!
//! On a database migrated from empty the table is gone. 394 refuses (55000,
//! nothing changed) while the table holds a row or has row level security
//! enabled; once it is empty (and without RLS) 394 drops
//! the table and nothing else; the undo puts back exactly the catalog below
//! 394 (columns, defaults, constraints, indexes, the trigger, the grants, the
//! owner and the comment), a second run of the undo changes nothing, and 394
//! applies again afterwards.

use sqlx::PgPool;
use std::collections::BTreeSet;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

fn up_to(max: i64, locking: bool) -> sqlx::migrate::Migrator {
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version <= max)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking,
        no_tx: false,
    }
}

/// Run `migrator` on one connection and reset it: 001's pg_dump header leaves
/// session-level SETs behind.
async fn migrate(pool: &PgPool, max: i64) {
    let mut conn = pool.acquire().await.expect("acquire");
    up_to(max, true).run(&mut *conn).await.expect("migrate");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

/// Run a migrator that is expected to FAIL, without the advisory lock (a
/// failed run returns before releasing it), on a connection that is then
/// closed rather than returned to the pool.
async fn migrate_expecting_refusal(pool: &PgPool, max: i64) -> String {
    let mut conn = pool.acquire().await.expect("acquire").detach();
    let err = up_to(max, false)
        .run(&mut conn)
        .await
        .expect_err("394 must refuse");
    drop(conn);
    format!("{err:?}")
}

async fn has_table(pool: &PgPool) -> bool {
    sqlx::query_scalar::<_, Option<String>>("SELECT to_regclass('public.edges_staging')::text")
        .fetch_one(pool)
        .await
        .expect("to_regclass")
        .is_some()
}

async fn ledger_has(pool: &PgPool, version: i64) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM _sqlx_migrations WHERE version = $1)")
        .bind(version)
        .fetch_one(pool)
        .await
        .expect("ledger")
}

/// Every `public` relation, every `public` constraint, and the columns,
/// indexes, user triggers, grants, owner and comment of `edges_staging`.
async fn catalog(pool: &PgPool) -> BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "WITH t AS (SELECT c.* FROM pg_class c \
                     WHERE c.relnamespace = 'public'::regnamespace \
                       AND c.relname = 'edges_staging' AND c.relkind = 'r') \
         SELECT 'rel ' || c.relname || ' ' || c.relkind::text \
           FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'con ' || c.relname || '.' || k.conname || ' ' || pg_get_constraintdef(k.oid) \
           FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid \
          WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'col ' || a.attnum || ' ' || a.attname || ' ' \
                || format_type(a.atttypid, a.atttypmod) || ' ' || a.attnotnull::text || ' ' \
                || COALESCE(pg_get_expr(d.adbin, d.adrelid), '-') \
           FROM t JOIN pg_attribute a ON a.attrelid = t.oid \
           LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum \
          WHERE a.attnum > 0 AND NOT a.attisdropped \
         UNION ALL \
         SELECT 'idx ' || pg_get_indexdef(i.indexrelid) \
           FROM t JOIN pg_index i ON i.indrelid = t.oid \
         UNION ALL \
         SELECT 'trg ' || pg_get_triggerdef(g.oid) || ' enabled=' || g.tgenabled::text \
           FROM t JOIN pg_trigger g ON g.tgrelid = t.oid WHERE NOT g.tgisinternal \
         UNION ALL \
         SELECT 'acl ' || CASE WHEN x.grantee = 0 THEN 'PUBLIC' \
                               WHEN x.grantee = t.relowner THEN '<owner>' \
                               ELSE x.grantee::regrole::text END \
                || ' ' || x.privilege_type || ' grantable=' || x.is_grantable::text \
           FROM t, LATERAL aclexplode(t.relacl) x \
         UNION ALL \
         SELECT 'owner-is-edges-owner ' \
                || (t.relowner = (SELECT relowner FROM pg_class \
                                   WHERE oid = 'public.edges'::regclass))::text \
           FROM t \
         UNION ALL \
         SELECT 'rls ' || t.relrowsecurity::text || ' ' || t.relforcerowsecurity::text FROM t \
         UNION ALL \
         SELECT 'comment ' || COALESCE(obj_description(t.oid, 'pg_class'), '-') FROM t",
    )
    .fetch_all(pool)
    .await
    .expect("catalog");
    rows.into_iter().collect()
}

fn repo_file(rel: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(rel),
    )
    .unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// On the full migration chain `edges_staging` does not exist.
#[sqlx::test(migrations = "../../migrations")]
async fn a_database_migrated_from_empty_has_no_edges_staging(pool: PgPool) {
    assert!(
        !has_table(&pool).await,
        "migration 394 drops edges_staging: no code reads or writes it"
    );
}

/// 394 refuses over a staged row and changes nothing; on the emptied table
/// it drops exactly `edges_staging`; the undo returns the catalog to what it
/// was below 394, twice; and 394 applies again on the undone schema. The
/// baseline is 393, not the highest migration on the branch that added 394:
/// slots below it may land later and must not count as 394's change.
#[sqlx::test(migrations = false)]
async fn the_394_drop_refuses_a_staged_row_and_its_undo_restores_the_table(pool: PgPool) {
    migrate(&pool, 393).await;
    assert!(
        has_table(&pool).await,
        "CALIBRATION: below 394 the table exists"
    );
    let before = catalog(&pool).await;
    assert!(
        before.iter().any(|l| l.starts_with("trg "))
            && before.iter().any(|l| l.starts_with("acl ")),
        "CALIBRATION: the catalog reads the table's trigger and grants: {before:#?}"
    );

    // A staged row: 394 refuses and nothing changes.
    let staged = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO edges_staging (id, source_id, target_id, review_status) \
         VALUES ($1, gen_random_uuid(), gen_random_uuid(), 'approved')",
    )
    .bind(staged)
    .execute(&pool)
    .await
    .expect("a staged row below 394");
    let err = migrate_expecting_refusal(&pool, 394).await;
    assert!(
        err.contains("394: edges_staging holds 1 row(s)"),
        "394 names the row count it refused on: {err}"
    );
    assert!(has_table(&pool).await, "the refused 394 left the table");
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM edges_staging WHERE id = $1")
        .bind(staged)
        .fetch_one(&pool)
        .await
        .expect("count the staged row");
    assert_eq!(kept, 1, "the refused 394 left the staged row");
    assert!(
        !ledger_has(&pool, 394).await,
        "a refused 394 records no ledger row"
    );
    assert_eq!(
        catalog(&pool).await,
        before,
        "a refused 394 changes no catalog entry"
    );

    // Row level security on the (now empty) table: 394 refuses, because a
    // count under RLS may not see every row.
    sqlx::query("DELETE FROM edges_staging")
        .execute(&pool)
        .await
        .expect("empty the table");
    sqlx::query("ALTER TABLE edges_staging ENABLE ROW LEVEL SECURITY")
        .execute(&pool)
        .await
        .expect("enable RLS");
    let err = migrate_expecting_refusal(&pool, 394).await;
    assert!(
        err.contains("394: edges_staging has row level security enabled"),
        "394 refuses a table under row level security: {err}"
    );
    assert!(has_table(&pool).await, "the refused 394 left the table");
    sqlx::query("ALTER TABLE edges_staging DISABLE ROW LEVEL SECURITY")
        .execute(&pool)
        .await
        .expect("disable RLS");

    // Emptied: 394 drops the table and nothing else.
    sqlx::query("DELETE FROM edges_staging")
        .execute(&pool)
        .await
        .expect("empty the table");
    migrate(&pool, 394).await;
    assert!(!has_table(&pool).await, "394 drops the emptied table");
    let through = catalog(&pool).await;
    assert!(
        through.difference(&before).next().is_none(),
        "394 adds nothing: {:#?}",
        through.difference(&before).collect::<Vec<_>>()
    );
    let removed: Vec<&String> = before.difference(&through).collect();
    let foreign: Vec<&&String> = removed
        .iter()
        .filter(|l| {
            (l.starts_with("rel ") && !(l.contains("edges_staging") || l.contains("idx_staging_")))
                || (l.starts_with("con ") && !l.starts_with("con edges_staging."))
        })
        .collect();
    assert!(
        foreign.is_empty(),
        "394 removes only edges_staging and what hangs on it: {foreign:#?}"
    );

    let undo = repo_file("docs/runbooks/394-undo.sql");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        let after = catalog(&pool).await;
        assert_eq!(
            after.symmetric_difference(&before).collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "after the {run} run the catalog is exactly the one below 394"
        );
    }

    // 394 re-applies on the undone schema once its ledger row is gone (the
    // runbook names that DELETE).
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version = 394")
        .execute(&pool)
        .await
        .expect("drop 394's ledger row");
    migrate(&pool, 394).await;
    assert!(!has_table(&pool).await, "394 re-applies after its undo");
    assert_eq!(catalog(&pool).await, through);
}
