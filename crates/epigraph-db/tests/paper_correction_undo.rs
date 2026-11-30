//! `docs/runbooks/376-undo.sql`, the rollback of migration 376 (audited
//! operator corrections of a `papers` row, backlogs 8173292a and 3be6b9f1).
//!
//! [`the_376_undo_returns_the_catalog_below_376`]: on a database migrated
//! through 376, the undo leaves the `public` catalog it touches (functions
//! with their whole definition, owner and ACL; every relation with its kind
//! and ACL; every constraint; the `tenancy_exempt` rows) exactly as it was
//! below 376, and a second run changes nothing.
//!
//! [`the_376_undo_refuses_while_an_audit_row_exists`]: the undo would destroy
//! the audit trail, so it refuses, changing nothing, until the rows are gone.
//!
//! Verified to fail (measured): the undo's DROP of `paper_key_unresolved`
//! removed -> both tests (2BP01: the flag's foreign key holds the audit
//! table); its audit-row refusal removed -> the second test (the undo applies
//! over the row).

use sqlx::PgPool;
use std::collections::BTreeSet;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

fn up_to(max: i64) -> sqlx::migrate::Migrator {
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
        locking: true,
        no_tx: false,
    }
}

/// Run `migrator` on one connection and reset it: 001's pg_dump header leaves
/// session-level SETs behind.
async fn migrate(pool: &PgPool, migrator: &sqlx::migrate::Migrator) {
    let mut conn = pool.acquire().await.expect("acquire");
    migrator.run(&mut *conn).await.expect("migrate");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

async fn catalog(pool: &PgPool) -> BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT 'fn ' || p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ') ' \
                || CASE WHEN p.prokind IN ('f', 'p') THEN md5(pg_get_functiondef(p.oid)) \
                        ELSE md5(p.prosrc) END \
                || ' ' || p.proowner::regrole::text || ' ' \
                || COALESCE((SELECT string_agg(x::text, ',' ORDER BY x::text) \
                               FROM unnest(COALESCE(p.proacl, acldefault('f', p.proowner))) x), \
                            '-') \
           FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'rel ' || c.relname || ' ' || c.relkind::text || ' ' \
                || COALESCE((SELECT string_agg(x::text, ',' ORDER BY x::text) \
                               FROM unnest(c.relacl) x), '-') \
           FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'con ' || con.conrelid::regclass::text || '.' || con.conname || ' ' \
                || pg_get_constraintdef(con.oid) \
           FROM pg_constraint con WHERE con.connamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'exempt ' || e.table_name FROM tenancy_exempt e",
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

#[sqlx::test(migrations = false)]
async fn the_376_undo_returns_the_catalog_below_376(pool: PgPool) {
    migrate(&pool, &up_to(375)).await;
    let before = catalog(&pool).await;
    migrate(&pool, &up_to(376)).await;
    let through = catalog(&pool).await;
    let added: BTreeSet<&String> = through.difference(&before).collect();
    for calibration in [
        "fn epigraph_correct_paper_doi(",
        "fn epigraph_mark_paper_key_unresolved(",
        "fn epigraph_correct_paper_metadata(",
        "rel paper_correction_audit r ",
        "rel paper_key_unresolved r ",
        "con paper_key_unresolved.paper_key_unresolved_paper_id_fkey ",
    ] {
        assert!(
            added.iter().any(|e| e.starts_with(calibration)),
            "CALIBRATION: 376 adds {calibration}: {added:?}"
        );
    }

    let undo = repo_file("docs/runbooks/376-undo.sql");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        let after = catalog(&pool).await;
        assert_eq!(
            after.symmetric_difference(&before).collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "after the {run} run the catalog is exactly the one below 376"
        );
    }
}

#[sqlx::test(migrations = false)]
async fn the_376_undo_refuses_while_an_audit_row_exists(pool: PgPool) {
    migrate(&pool, &up_to(376)).await;
    let paper: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO papers (doi, title, visibility, owner_group_id) \
         SELECT '10.9999/pkc-undo', 't', 'public', id FROM groups WHERE kind = 'world' \
         RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("seed paper");
    sqlx::query("SELECT epigraph_mark_paper_key_unresolved($1, 'undo probe')")
        .bind(paper)
        .execute(&pool)
        .await
        .expect("mark");
    let through = catalog(&pool).await;

    let undo = repo_file("docs/runbooks/376-undo.sql");
    {
        // One connection: the refused script leaves its `BEGIN` aborted
        // there, and the operator's session would roll it back.
        let mut conn = pool.acquire().await.expect("acquire");
        let err = sqlx::raw_sql(&undo)
            .execute(&mut *conn)
            .await
            .expect_err("the undo refuses while an audit row exists");
        assert!(
            err.to_string()
                .contains("paper_correction_audit holds 1 audit rows"),
            "{err}"
        );
        sqlx::raw_sql("ROLLBACK")
            .execute(&mut *conn)
            .await
            .expect("rollback");
    }
    assert_eq!(
        catalog(&pool).await,
        through,
        "the refused undo changed nothing"
    );
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM paper_correction_audit")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 1);

    sqlx::raw_sql("DELETE FROM paper_key_unresolved; DELETE FROM paper_correction_audit;")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::raw_sql(&undo)
        .execute(&pool)
        .await
        .expect("the undo applies once the rows are gone");
    let gone: Option<String> =
        sqlx::query_scalar("SELECT to_regclass('public.paper_correction_audit')::text")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(gone, None);
}
