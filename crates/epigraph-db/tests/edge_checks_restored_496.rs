//! Migration 496 and `docs/runbooks/496-undo.sql`: the two CHECK constraints
//! of migration 001 that an `edges` table older than 001 can lack
//! (`edges_no_self_loop`, `edges_relationship_not_empty`).
//!
//! Three starting states: both present (a database built from 001), absent,
//! and absent with rows that break them.

#[path = "support/migration_lock.rs"]
mod migration_lock;
use migration_lock::release_migration_lock;

use sqlx::PgPool;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

const LOOP: &str = "edges_no_self_loop";
const BLANK: &str = "edges_relationship_not_empty";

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

/// Run every migration up to `max` on one connection and reset it: 001's
/// pg_dump header leaves session-level SETs behind.
async fn migrate_to(pool: &PgPool, max: i64) -> Result<(), sqlx::migrate::MigrateError> {
    let mut conn = pool.acquire().await.expect("acquire");
    let ran = up_to(max).run(&mut *conn).await;
    release_migration_lock(&mut conn).await;
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    ran
}

async fn undo(pool: &PgPool) {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/496-undo.sql");
    let sql = std::fs::read_to_string(&path).expect("read 496-undo.sql");
    sqlx::raw_sql(&sql)
        .execute(pool)
        .await
        .expect("the undo applies");
}

/// Every constraint on `edges`: name, rule, validated, comment.
async fn constraints(pool: &PgPool) -> Vec<(String, String, bool, Option<String>)> {
    sqlx::query_as(
        "SELECT conname::text, \
                COALESCE(pg_get_expr(conbin, conrelid), pg_get_constraintdef(oid)), \
                convalidated, obj_description(oid, 'pg_constraint') \
           FROM pg_constraint WHERE conrelid = 'public.edges'::regclass ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("constraints of edges")
}

/// Migrated to 495, then shaped like an `edges` older than 001: without `names`.
async fn older_edges(pool: &PgPool, names: &[&str]) {
    migrate_to(pool, 495).await.expect("migrate to 495");
    for name in names {
        sqlx::query(&format!("ALTER TABLE edges DROP CONSTRAINT {name}"))
            .execute(pool)
            .await
            .expect("model the older table (this throwaway database only)");
    }
}

async fn agent(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    let mut key = id.as_bytes().to_vec();
    key.extend_from_slice(id.as_bytes());
    sqlx::query("INSERT INTO agents (id, public_key, agent_type) VALUES ($1, $2, 'system')")
        .bind(id)
        .bind(key)
        .execute(pool)
        .await
        .expect("seed agent");
    id
}

async fn edge(pool: &PgPool, from: Uuid, to: Uuid, relationship: &str) -> sqlx::Result<Uuid> {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'agent', $2, 'agent', $3) RETURNING id",
    )
    .bind(from)
    .bind(to)
    .bind(relationship)
    .fetch_one(pool)
    .await
}

/// `result` was refused by the CHECK constraint `name`.
fn refused_by<T: std::fmt::Debug>(result: sqlx::Result<T>, name: &str) {
    let err = result.expect_err("the constraint must refuse this");
    let db = err.as_database_error().expect("a database error");
    assert_eq!(
        (db.code().as_deref(), db.constraint()),
        (Some("23514"), Some(name)),
        "{err}"
    );
}

/// Present: 496 changes no constraint and needs no lock on `edges` (it applies
/// while a writer holds the table), and the undo leaves 001's constraints.
#[sqlx::test(migrations = false)]
async fn present_constraints_are_left_alone_by_496_and_its_undo(pool: PgPool) {
    migrate_to(&pool, 495).await.expect("migrate to 495");
    let before = constraints(&pool).await;
    for name in [LOOP, BLANK] {
        assert!(
            before.iter().any(|c| c.0 == name && c.2),
            "PREMISE: 001 created {name}, validated"
        );
    }

    let mut writer = pool.begin().await.expect("begin");
    sqlx::query("LOCK TABLE edges IN ROW EXCLUSIVE MODE")
        .execute(&mut *writer)
        .await
        .expect("a writer on edges");
    migrate_to(&pool, 496)
        .await
        .expect("496 waits for nothing on edges");
    writer.rollback().await.expect("rollback");
    assert_eq!(constraints(&pool).await, before, "496 is a no-op here");

    undo(&pool).await;
    assert_eq!(constraints(&pool).await, before, "so is its undo");
}

/// Absent: 496 adds 001's rules under 001's names, unvalidated; new rows are
/// checked; the old rows validate; the undo takes both out again, twice.
#[sqlx::test(migrations = false)]
async fn absent_constraints_are_restored_as_001_defines_them(pool: PgPool) {
    migrate_to(&pool, 495).await.expect("migrate to 495");
    let from_001 = constraints(&pool).await;
    older_edges(&pool, &[LOOP, BLANK]).await;
    let (a, b) = (agent(&pool).await, agent(&pool).await);
    edge(&pool, a, b, "KNOWS").await.expect("an old edge");
    let older = constraints(&pool).await;
    assert_eq!(older.len() + 2, from_001.len(), "PREMISE: both are gone");

    migrate_to(&pool, 496).await.expect("496 applies");
    let restored = constraints(&pool).await;
    let expected: Vec<_> = from_001
        .iter()
        .cloned()
        .map(|(name, rule, validated, comment)| {
            if name == LOOP || name == BLANK {
                (name, rule, false, Some("Restored by migration 496".into()))
            } else {
                (name, rule, validated, comment)
            }
        })
        .collect();
    assert_eq!(restored, expected);

    refused_by(edge(&pool, a, a, "KNOWS").await, LOOP);
    refused_by(edge(&pool, a, b, "  ").await, BLANK);
    edge(&pool, b, a, "KNOWS").await.expect("an ordinary edge");
    for name in [LOOP, BLANK] {
        sqlx::query(&format!("ALTER TABLE edges VALIDATE CONSTRAINT {name}"))
            .execute(&pool)
            .await
            .expect("no row breaks it");
    }

    for run in ["first", "second"] {
        undo(&pool).await;
        assert_eq!(constraints(&pool).await, older, "after the {run} undo");
    }
}

/// One absent: only that one is added, and only that one is undone.
#[sqlx::test(migrations = false)]
async fn only_the_missing_constraint_is_added(pool: PgPool) {
    older_edges(&pool, &[LOOP]).await;
    let older = constraints(&pool).await;

    migrate_to(&pool, 496).await.expect("496 applies");
    let added: Vec<_> = constraints(&pool)
        .await
        .into_iter()
        .filter(|c| !older.contains(c))
        .map(|c| c.0)
        .collect();
    assert_eq!(added, [LOOP]);

    undo(&pool).await;
    assert_eq!(constraints(&pool).await, older);
}

/// Absent, with rows that break both rules: 496 applies and changes no row.
/// New rows are refused. An old one can no longer be updated, not even to
/// retire it, but it can be deleted; until then the rule cannot be validated.
#[sqlx::test(migrations = false)]
async fn rows_that_break_a_rule_stay_and_new_ones_are_refused(pool: PgPool) {
    older_edges(&pool, &[LOOP, BLANK]).await;
    let (a, b) = (agent(&pool).await, agent(&pool).await);
    let self_edge = edge(&pool, a, a, "KNOWS").await.expect("no rule yet");
    let blank = edge(&pool, a, b, " ").await.expect("no rule yet");
    let rows = |pool: PgPool| async move {
        sqlx::query_scalar::<_, String>("SELECT e::text FROM edges e ORDER BY id")
            .fetch_all(&pool)
            .await
            .expect("rows")
    };
    let before = rows(pool.clone()).await;
    assert_eq!(before.len(), 2, "PREMISE: two rows break the rules");

    migrate_to(&pool, 496)
        .await
        .expect("old rows do not stop 496");
    assert_eq!(rows(pool.clone()).await, before, "496 changes no row");

    refused_by(edge(&pool, b, b, "KNOWS").await, LOOP);
    refused_by(edge(&pool, b, a, "").await, BLANK);
    for (id, name) in [(self_edge, LOOP), (blank, BLANK)] {
        let retire = sqlx::query("UPDATE edges SET valid_to = now() WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await;
        refused_by(retire, name);
        let validate = format!("ALTER TABLE edges VALIDATE CONSTRAINT {name}");
        refused_by(sqlx::query(&validate).execute(&pool).await, name);
        sqlx::query("DELETE FROM edges WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .expect("an old row can be deleted");
        sqlx::query(&validate)
            .execute(&pool)
            .await
            .expect("no row breaks the rule any more");
    }
}

/// `edges` is in use: 496 gives up after its 3 s `lock_timeout`, changes and
/// records nothing, and applies when the table is free.
#[sqlx::test(migrations = false)]
async fn a_busy_table_fails_496_cleanly(pool: PgPool) {
    older_edges(&pool, &[LOOP, BLANK]).await;
    let older = constraints(&pool).await;
    let mut reader = pool.begin().await.expect("begin");
    sqlx::query("LOCK TABLE edges IN ACCESS SHARE MODE")
        .execute(&mut *reader)
        .await
        .expect("a reader on edges");

    let err = migrate_to(&pool, 496).await.expect_err("the lock is taken");
    assert!(err.to_string().contains("lock timeout"), "{err}");
    assert_eq!(constraints(&pool).await, older);
    let recorded: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM _sqlx_migrations WHERE version = 496)")
            .fetch_one(&pool)
            .await
            .expect("ledger");
    assert!(!recorded, "a failed run leaves no ledger row");

    reader.rollback().await.expect("rollback");
    migrate_to(&pool, 496).await.expect("a free table");
    assert_eq!(constraints(&pool).await.len(), older.len() + 2);
}
