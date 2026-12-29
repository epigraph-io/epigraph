//! Migrations 569 (a take-back runs only under READ COMMITTED) and 570 (a document goes
//! back with its claims) as migrations: what they change, their guards and their undo.
//!
//! What a take-back does with a document is measured through the tool, on the
//! application role, in `epigraph-mcp/tests/author_widening_app_role.rs`.

use sqlx::{Executor, PgPool};
use std::collections::BTreeMap;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// The schema up to `max`.
async fn migrate(pool: &PgPool, max: i64) -> Result<(), String> {
    let some = sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version <= max)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: false,
        no_tx: false,
    };
    let mut conn = pool.acquire().await.expect("acquire");
    let done = some.run(&mut *conn).await.map_err(|e| e.to_string());
    conn.execute("RESET ALL").await.expect("RESET ALL");
    done
}

/// Every function of `public`, and what hangs on the two tables the migrations touch.
async fn schema(pool: &PgPool) -> BTreeMap<String, String> {
    sqlx::query_as::<_, (String, String)>(
        "SELECT p.oid::regprocedure::text, concat_ws(' ', md5(pg_get_functiondef(p.oid)), \
                p.proowner::regrole, p.proacl, obj_description(p.oid, 'pg_proc')) \
           FROM pg_proc p \
          WHERE p.pronamespace = 'public'::regnamespace AND p.prokind IN ('f', 'p') \
         UNION ALL \
         SELECT 'trigger ' || t.tgname || ' on ' || t.tgrelid::regclass, \
                pg_get_triggerdef(t.oid) \
           FROM pg_trigger t WHERE NOT t.tgisinternal \
         UNION ALL \
         SELECT 'policy ' || o.polname || ' on ' || o.polrelid::regclass, \
                concat_ws(' ', o.polcmd, o.polpermissive, \
                          pg_get_expr(o.polqual, o.polrelid), \
                          pg_get_expr(o.polwithcheck, o.polrelid)) \
           FROM pg_policy o \
         UNION ALL \
         SELECT 'column ' || a.attname, a.atttypid::regtype::text FROM pg_attribute a \
          WHERE a.attrelid = 'public.share_settings'::regclass \
            AND a.attnum > 0 AND NOT a.attisdropped",
    )
    .fetch_all(pool)
    .await
    .expect("schema")
    .into_iter()
    .collect()
}

async fn undo(pool: &PgPool, name: &str) -> Result<(), String> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/runbooks")
        .join(name);
    let script = std::fs::read_to_string(path).expect("the undo script");
    let mut conn = pool.acquire().await.expect("acquire").detach();
    sqlx::raw_sql(&script)
        .execute(&mut conn)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Each undo, run twice, gives back the schema below its migration; 569's refuses while
/// 570 stands.
#[sqlx::test(migrations = false)]
async fn both_migrations_are_undone(pool: PgPool) {
    migrate(&pool, 568).await.expect("below 569");
    let below_569 = schema(&pool).await;
    migrate(&pool, 569).await.expect("569");
    let below_570 = schema(&pool).await;
    assert_ne!(below_570, below_569, "CALIBRATION");
    migrate(&pool, 570).await.expect("570");
    assert_ne!(schema(&pool).await, below_570, "CALIBRATION");
    let e = undo(&pool, "569-undo.sql").await.expect_err("570 stands");
    assert!(e.contains("a later migration re-stated it"), "{e}");
    for (name, want) in [("570-undo.sql", &below_570), ("569-undo.sql", &below_569)] {
        for pass in 1..=2 {
            undo(&pool, name)
                .await
                .unwrap_or_else(|e| panic!("{name} pass {pass}: {e}"));
            assert_eq!(&schema(&pool).await, want, "{name} pass {pass}");
        }
    }
}

/// Over a body neither knows, both migrations and both undo scripts change nothing.
#[sqlx::test(migrations = false)]
async fn both_migrations_refuse_over_another_body(pool: PgPool) {
    migrate(&pool, 568).await.expect("below 569");
    for (version, name, signature) in [
        (
            569,
            "569-undo.sql",
            "epigraph_return_workflow_rows(uuid[], text)",
        ),
        (
            569,
            "569-undo.sql",
            "epigraph_narrow_claims(uuid[], text, text)",
        ),
        (
            570,
            "570-undo.sql",
            "epigraph_lock_claims_for_narrowing(uuid[], text, uuid[], uuid, boolean)",
        ),
        (
            570,
            "570-undo.sql",
            "epigraph_narrow_act_authors(uuid[], uuid[], uuid[], text, text, uuid[])",
        ),
    ] {
        migrate(&pool, version - 1).await.expect("the one before");
        let was: String =
            sqlx::query_scalar("SELECT pg_get_functiondef(('public.' || $1)::regprocedure)")
                .bind(signature)
                .fetch_one(&pool)
                .await
                .expect("body");
        let other = was.replacen("BEGIN\n", "BEGIN\n    -- another body\n", 1);
        assert_ne!(other, was, "CALIBRATION: {signature}");
        pool.execute(other.as_str()).await.expect("another body");
        let before = schema(&pool).await;
        let e = migrate(&pool, version).await.expect_err(signature);
        assert!(e.contains("othing was changed"), "{signature}: {e}");
        let e = undo(&pool, name).await.expect_err(signature);
        assert!(e.contains("nothing was changed"), "{signature}: {e}");
        assert_eq!(schema(&pool).await, before, "{signature}");
        pool.execute(was.as_str()).await.expect("the body again");
    }
}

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

/// A rehearsal's row about documents keeps its transaction from committing, as 516's row
/// about authors does.
#[sqlx::test(migrations = "../../migrations")]
async fn a_rehearsal_of_a_document_take_back_does_not_commit(pool: PgPool) {
    for (details, commits) in [(r#"{"rehearsal": true}"#, false), ("{}", true)] {
        let mut tx = pool.begin().await.expect("tx");
        sqlx::query(
            "INSERT INTO security_events (event_type, success, details) \
             VALUES ('paper.narrowed', true, $1::jsonb)",
        )
        .bind(details)
        .execute(&mut *tx)
        .await
        .expect("insert");
        let done = tx.commit().await.map_err(|e| e.to_string());
        assert_eq!(done.is_ok(), commits, "{details}: {done:?}");
        if let Err(e) = done {
            assert!(e.contains("AGM13"), "{e}");
        }
    }
}

/// An audit row that was there before 570, whatever date it bears, takes no document back.
#[sqlx::test(migrations = false)]
async fn an_act_logged_before_570_is_not_believed(pool: PgPool) {
    migrate(&pool, 569).await.expect("below 570");
    let ahead: Uuid = sqlx::query_scalar(
        "INSERT INTO security_events (event_type, success, details, created_at) \
         VALUES ('paper.widened', true, '{}', now() + interval '1 hour') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("a row dated ahead");
    migrate(&pool, 570).await.expect("570");
    let kept: Vec<Uuid> =
        sqlx::query_scalar("SELECT unnest(paper_events_untrusted) FROM share_settings")
            .fetch_all(&pool)
            .await
            .expect("settings");
    assert_eq!(kept, [ahead]);
}
