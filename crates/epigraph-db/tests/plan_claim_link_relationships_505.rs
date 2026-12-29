//! Migration 505 re-states 482's `epigraph_add_plan_claim_link` (what it writes
//! is `workflow_plan_claim_link_482.rs`). Here, the file itself:
//!
//! * on a database at the migration before it, it changes that one body and
//!   nothing else about the function;
//! * `docs/runbooks/505-undo.sql`, applied twice, restores 482's body byte for
//!   byte, and 505 re-applied is what it was;
//! * both refuse (55000) over a body they were not written for;
//! * 482's undo takes the function out in either state, and 505's then does
//!   nothing.

use sqlx::migrate::Migrator;
use sqlx::PgPool;
use std::borrow::Cow;

static MIGRATOR: Migrator = sqlx::migrate!("../../migrations");

const MIGRATION_505: i64 = 505;
/// `md5(prosrc)` of 482's body.
const BODY_482_MD5: &str = "91687eba71a62eeccb77bce8da9fe021";

const SIGNATURE: &str = "public.epigraph_add_plan_claim_link(uuid, uuid, uuid, text, jsonb, uuid, \
                         timestamptz, bytea, bytea, uuid, uuid, uuid, boolean)";

async fn migrate(pool: &PgPool, max: i64) -> Result<(), sqlx::migrate::MigrateError> {
    let migrator = Migrator {
        migrations: Cow::Owned(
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
    };
    // 001's pg_dump header leaves session-level SETs behind, and a refusal an
    // aborted session: the connection never goes back in the pool.
    let mut conn = pool.acquire().await.expect("acquire").detach();
    migrator.run(&mut conn).await
}

/// Every function of `public`: its body, and `settings, owner, ACL` of each.
async fn functions(pool: &PgPool) -> Vec<(String, String, String)> {
    sqlx::query_as(
        "SELECT p.oid::regprocedure::text, md5(p.prosrc), \
                concat_ws('|', p.prosecdef, p.provolatile, p.proconfig, p.proowner::regrole, \
                          p.proacl, pg_get_function_result(p.oid)) \
           FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("read pg_proc")
}

/// The body's md5, `None` where the function is absent.
async fn body(pool: &PgPool) -> Option<String> {
    sqlx::query_scalar("SELECT md5(prosrc) FROM pg_proc WHERE oid = to_regprocedure($1)")
        .bind(SIGNATURE)
        .fetch_optional(pool)
        .await
        .expect("read the body")
}

fn runbook(path: &str) -> String {
    std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path))
        .unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn undo_505() -> String {
    runbook("../../docs/runbooks/505-undo.sql")
}

async fn run(pool: &PgPool, sql: &str) -> Result<(), sqlx::Error> {
    // Detached: a refusal leaves the file's transaction open and aborted.
    let mut conn = pool.acquire().await.expect("acquire").detach();
    sqlx::raw_sql(sql).execute(&mut conn).await.map(|_| ())
}

async fn applied(pool: &PgPool) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM _sqlx_migrations WHERE version = $1)")
        .bind(MIGRATION_505)
        .fetch_one(pool)
        .await
        .expect("read _sqlx_migrations")
}

/// Any other body, as a later re-statement would leave.
const FOREIGN: &str = "DO $do$ BEGIN EXECUTE replace(pg_get_functiondef( \
     to_regprocedure('public.epigraph_add_plan_claim_link(uuid, uuid, uuid, text, jsonb, uuid, \
                      timestamptz, bytea, bytea, uuid, uuid, uuid, boolean)')), \
     'WFO01: an elevated', 'WFO01: any elevated'); END $do$";

#[sqlx::test(migrations = false)]
async fn it_changes_one_body_and_its_undo_restores_it(pool: PgPool) {
    migrate(&pool, MIGRATION_505 - 1).await.expect("below 505");
    assert_eq!(
        body(&pool).await.as_deref(),
        Some(BODY_482_MD5),
        "PREMISE: 482's body below 505"
    );
    let below = functions(&pool).await;

    migrate(&pool, MIGRATION_505).await.expect("505 applies");
    let at = functions(&pool).await;
    assert_eq!(below.len(), at.len(), "no function comes or goes");
    let changed: Vec<_> = below.iter().zip(&at).filter(|(a, b)| a != b).collect();
    let [(old, new)] = changed.as_slice() else {
        panic!("one function changes: {changed:#?}")
    };
    assert!(
        new.0.starts_with("epigraph_add_plan_claim_link("),
        "{new:?}"
    );
    assert_eq!((&old.0, &old.2), (&new.0, &new.2), "only its body");

    let undo = undo_505();
    for time in ["once", "twice"] {
        run(&pool, &undo)
            .await
            .unwrap_or_else(|e| panic!("the undo, {time}: {e}"));
        assert_eq!(functions(&pool).await, below, "the undo, {time}");
    }
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version = $1")
        .bind(MIGRATION_505)
        .execute(&pool)
        .await
        .expect("forget 505");
    migrate(&pool, MIGRATION_505).await.expect("505 again");
    assert_eq!(functions(&pool).await, at, "505 re-applied");
}

#[sqlx::test(migrations = false)]
async fn it_refuses_over_a_body_that_is_not_482s(pool: PgPool) {
    migrate(&pool, MIGRATION_505 - 1).await.expect("below 505");
    run(&pool, FOREIGN).await.expect("another body");
    let foreign = functions(&pool).await;
    assert_ne!(body(&pool).await.as_deref(), Some(BODY_482_MD5), "PREMISE");
    let e = migrate(&pool, MIGRATION_505)
        .await
        .expect_err("505 refuses");
    let (sqlx::migrate::MigrateError::Execute(err)
    | sqlx::migrate::MigrateError::ExecuteMigration(err, _)) = &e
    else {
        panic!("a database refusal: {e}")
    };
    let code = err.as_database_error().and_then(|d| d.code());
    assert_eq!(code.as_deref(), Some("55000"), "{e}");
    assert_eq!(functions(&pool).await, foreign, "nothing changed");
    assert!(!applied(&pool).await, "and 505 is not recorded");
}

#[sqlx::test(migrations = "../../migrations")]
async fn its_undo_refuses_a_later_body_and_follows_482s(pool: PgPool) {
    let head = functions(&pool).await;
    run(&pool, FOREIGN).await.expect("a later re-statement");
    let foreign = functions(&pool).await;
    assert_ne!(foreign, head, "PREMISE");
    let e = run(&pool, &undo_505()).await.expect_err("the undo refuses");
    let code = e.as_database_error().and_then(|d| d.code());
    assert_eq!(code.as_deref(), Some("55000"), "{e}");
    assert_eq!(functions(&pool).await, foreign, "nothing changed");

    // 482's undo drops the function whoever last stated it; nothing is left to
    // restore, and 505's undo does not bring it back.
    // 482's undo refuses while 546 stands.
    run(&pool, &runbook("../../docs/runbooks/546-undo.sql"))
        .await
        .expect("546's undo");
    run(&pool, &runbook("../../docs/runbooks/570-undo.sql"))
        .await
        .expect("570 edits a body of 569, so its undo runs first");
    run(&pool, &runbook("../../docs/runbooks/569-undo.sql"))
        .await
        .expect("569 edits a body of 545, so its undo runs first");
    run(&pool, &runbook("../../docs/runbooks/545-undo.sql"))
        .await
        .expect("545's undo, before 482's: it edits a body of 482");
    run(&pool, &runbook("../../docs/runbooks/544-undo.sql"))
        .await
        .expect("544's undo, before 482's: it re-states a body of 482");
    run(&pool, &runbook("../../docs/runbooks/482-undo.sql"))
        .await
        .expect("482's undo");
    assert_eq!(body(&pool).await, None);
    let without = functions(&pool).await;
    run(&pool, &undo_505()).await.expect("505's undo after it");
    assert_eq!(functions(&pool).await, without);
}
