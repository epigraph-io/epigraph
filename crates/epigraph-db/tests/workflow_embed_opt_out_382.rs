//! Migration 382 (`workflows.embed_opt_out`, backlog 58b5433e) and its
//! rollback, `docs/runbooks/382-undo.sql`.
//!
//! On a database migrated through 382, the column is exactly a non-null
//! boolean defaulting to `false`, an existing row reads `false`, the undo
//! leaves the `public` catalog (relations, `workflows` columns with type,
//! nullability and default, and constraints) exactly as it was below 382, a
//! second run of the undo changes nothing, and 382 applies again afterwards.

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
        "SELECT 'rel ' || c.relname || ' ' || c.relkind::text \
           FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'col workflows.' || a.attname || ' ' || format_type(a.atttypid, a.atttypmod) \
                || ' ' || a.attnotnull::text || ' ' \
                || COALESCE(pg_get_expr(d.adbin, d.adrelid), '-') \
           FROM pg_attribute a \
           LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum \
          WHERE a.attrelid = 'public.workflows'::regclass AND a.attnum > 0 \
            AND NOT a.attisdropped \
         UNION ALL \
         SELECT 'con ' || c.relname || '.' || k.conname || ' ' || pg_get_constraintdef(k.oid) \
           FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid \
          WHERE c.relnamespace = 'public'::regnamespace",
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

/// 382 adds exactly its column; a row that existed before it reads `false`;
/// the undo returns the catalog to what it was below 382, twice; and 382
/// applies again on the undone schema. The baseline is 381, not the highest
/// migration on the branch that added 382: slots below it may land later, and
/// must not count as 382's change.
#[sqlx::test(migrations = false)]
async fn the_382_column_defaults_false_and_its_undo_returns_the_catalog_below_382(pool: PgPool) {
    migrate(&pool, &up_to(381)).await;
    let before = catalog(&pool).await;
    // A row from before the migration (the harness is a superuser, so the
    // seed role's escape hatch admits a tenancy-less insert).
    let existing = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, generation, goal, metadata) \
         VALUES ($1, 'embed-opt-out-382-existing', 0, 'g', '{}'::jsonb)",
    )
    .bind(existing)
    .execute(&pool)
    .await
    .expect("a pre-382 workflow row");

    migrate(&pool, &up_to(382)).await;
    let through = catalog(&pool).await;
    let added: BTreeSet<&String> = through.difference(&before).collect();
    assert_eq!(
        added,
        BTreeSet::from([&"col workflows.embed_opt_out boolean true false".to_string()]),
        "CALIBRATION: 382 adds exactly its non-null, false-defaulting column"
    );
    assert!(
        before.difference(&through).next().is_none(),
        "CALIBRATION: 382 removes nothing"
    );
    let flag: bool = sqlx::query_scalar("SELECT embed_opt_out FROM workflows WHERE id = $1")
        .bind(existing)
        .fetch_one(&pool)
        .await
        .expect("the existing row's flag");
    assert!(!flag, "a row from before 382 has not opted out");

    let undo = repo_file("docs/runbooks/382-undo.sql");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        let after = catalog(&pool).await;
        assert_eq!(
            after.symmetric_difference(&before).collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "after the {run} run the catalog is exactly the one below 382"
        );
    }

    // 382 re-applies on the undone schema once its ledger row is gone (the
    // runbook names that DELETE).
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version = 382")
        .execute(&pool)
        .await
        .expect("drop 382's ledger row");
    migrate(&pool, &up_to(382)).await;
    assert_eq!(
        catalog(&pool).await,
        through,
        "382 re-applies after its undo"
    );
}

/// `WorkflowRepository::embed_opt_out_any` FAILS CLOSED: an id that names no
/// row this connection reads (the same `count(w.id) < asked` arm a row hidden
/// by 183's `workflows_read` takes) answers "opted out", alone and next to
/// nothing else; an empty set answers "not opted out". The readable-row
/// answers (`false` for a default ingest, `true` for an opted-out one) are
/// pinned end to end by `epigraph-api`'s `workflow_embed_opt_out` tests.
#[sqlx::test(migrations = "../../migrations")]
async fn embed_opt_out_any_fails_closed_on_a_row_it_cannot_read(pool: PgPool) {
    let mut conn = pool.acquire().await.expect("acquire");
    assert!(
        !epigraph_db::WorkflowRepository::embed_opt_out_any(&mut *conn, &[])
            .await
            .expect("empty"),
        "no workflow asked: not opted out"
    );
    let unseen = uuid::Uuid::new_v4();
    assert!(
        epigraph_db::WorkflowRepository::embed_opt_out_any(&mut *conn, &[unseen, unseen])
            .await
            .expect("unseen"),
        "a workflow this connection cannot read counts as opted out"
    );
}
