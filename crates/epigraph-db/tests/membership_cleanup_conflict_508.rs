//! Migration 508 (backlog 8d720490, part 3): a community-membership removal
//! whose cleanup loses to a concurrent change is undone whole.
//!
//! * over a database where 488 ran as merged, it changes that one function's
//!   body and nothing else; a removal such an error passed over before is
//!   refused after, and any other error still does not keep the membership;
//! * `docs/runbooks/508-undo.sql`, run twice, gives back the schema below 508,
//!   508 applies again after it, and `488-undo.sql` runs from either state;
//! * both refuse 55000, changing nothing, over a body they do not know.
//!
//! The 409 a caller gets is `epigraph-api`'s `community_membership_scope_test`.

use sqlx::{Executor, PgPool};
use std::collections::BTreeMap;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");
const UNDO_508: &str = include_str!("../../../docs/runbooks/508-undo.sql");
const UNDO_488: &str = include_str!("../../../docs/runbooks/488-undo.sql");
const CLEANUP: &str = "epigraph_community_member_clear_folds()";

async fn migrate(pool: &PgPool, max: i64) -> Result<(), sqlx::migrate::MigrateError> {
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
        locking: true,
        no_tx: false,
    };
    let mut conn = pool.acquire().await.expect("acquire");
    let done = some.run(&mut *conn).await;
    conn.execute("RESET ALL").await.expect("RESET ALL");
    done
}

/// 508's own statements, in one transaction as the migrator runs them.
fn file_508() -> String {
    let m = MIGRATOR.migrations.iter().find(|m| m.version == 508);
    format!("BEGIN; {}\nCOMMIT;", m.expect("508").sql)
}

/// Every function of `public` (definition, owner, ACL, comment) and trigger.
async fn schema(pool: &PgPool) -> BTreeMap<String, String> {
    sqlx::query_as::<_, (String, String)>(
        "SELECT p.oid::regprocedure::text, concat_ws(' ', md5(pg_get_functiondef(p.oid)), \
                p.proowner::regrole, p.proacl, obj_description(p.oid, 'pg_proc')) \
           FROM pg_proc p \
          WHERE p.pronamespace = 'public'::regnamespace AND p.prokind IN ('f', 'p') \
         UNION ALL \
         SELECT 'trigger ' || t.tgname || ' on ' || t.tgrelid::regclass, \
                pg_get_triggerdef(t.oid) \
           FROM pg_trigger t WHERE NOT t.tgisinternal",
    )
    .fetch_all(pool)
    .await
    .expect("schema")
    .into_iter()
    .collect()
}

/// A new membership is ended while the cleanup's DELETE raises `code`: the
/// removal's SQLSTATE (`None` when it went through) and the memberships left.
async fn removal_meeting(pool: &PgPool, code: &str) -> (Option<String>, i64) {
    // A statement trigger fires on a DELETE that finds no row too, so the
    // community needs no stored belief.
    sqlx::raw_sql(&format!(
        "CREATE OR REPLACE FUNCTION fold_lost() RETURNS trigger LANGUAGE plpgsql AS \
           $$ BEGIN RAISE EXCEPTION 'injected' USING ERRCODE = '{code}'; END $$; \
         DROP TRIGGER IF EXISTS fold_lost ON ds_combined_beliefs; \
         CREATE TRIGGER fold_lost BEFORE DELETE ON ds_combined_beliefs \
           FOR EACH STATEMENT EXECUTE FUNCTION fold_lost();"
    ))
    .execute(pool)
    .await
    .expect("inject the failure");
    let community: Uuid =
        sqlx::query_scalar("INSERT INTO communities (name) VALUES ($1) RETURNING id")
            .bind(format!("community-{}", Uuid::new_v4()))
            .fetch_one(pool)
            .await
            .expect("community");
    sqlx::query(
        "WITH p AS (INSERT INTO perspectives (name) VALUES ($2) RETURNING id) \
         INSERT INTO community_members (community_id, perspective_id) SELECT $1, id FROM p",
    )
    .bind(community)
    .bind(format!("perspective-{}", Uuid::new_v4()))
    .execute(pool)
    .await
    .expect("membership");
    let removal = sqlx::query("DELETE FROM community_members WHERE community_id = $1")
        .bind(community)
        .execute(pool)
        .await;
    let left = sqlx::query_scalar("SELECT count(*) FROM community_members WHERE community_id = $1")
        .bind(community)
        .fetch_one(pool)
        .await
        .expect("members");
    pool.execute("DROP TRIGGER fold_lost ON ds_combined_beliefs; DROP FUNCTION fold_lost();")
        .await
        .expect("take the failure away");
    let code = removal.err().map(|e| sqlstate(&e));
    (code, left)
}

fn sqlstate(e: &sqlx::Error) -> String {
    e.as_database_error()
        .and_then(|d| d.code())
        .unwrap_or_else(|| panic!("a database error: {e}"))
        .into_owned()
}

#[sqlx::test(migrations = false)]
async fn over_488_a_lost_conflict_undoes_the_removal(pool: PgPool) {
    const RETRY: [&str; 3] = ["40P01", "40001", "55P03"];
    migrate(&pool, 507).await.expect("migrate below 508");
    let before = schema(&pool).await;
    for code in RETRY {
        let got = removal_meeting(&pool, code).await;
        assert_eq!(got, (None, 0), "CALIBRATION: 488 passes {code} over");
    }

    migrate(&pool, 508).await.expect("apply 508");
    let after = schema(&pool).await;
    let changed: Vec<&str> = after
        .iter()
        .filter(|(k, v)| before.get(*k) != Some(*v))
        .map(|(k, _)| k.as_str())
        .collect();
    assert_eq!(changed, [CLEANUP]);
    assert_eq!(before.len(), after.len());
    for code in RETRY {
        let got = removal_meeting(&pool, code).await;
        assert_eq!(got, (Some(code.to_string()), 1), "{code}");
    }
    for code in ["23514", "P0001", "42501"] {
        let got = removal_meeting(&pool, code).await;
        assert_eq!(got, (None, 0), "{code} does not keep the membership");
    }

    for pass in 1..=2 {
        sqlx::raw_sql(UNDO_508)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("undo pass {pass}: {e}"));
        assert_eq!(schema(&pool).await, before, "undo pass {pass}");
    }
    sqlx::raw_sql(&file_508())
        .execute(&pool)
        .await
        .expect("redo");
    assert_eq!(schema(&pool).await, after, "508 again after its undo");

    // 488's undo from 508's state; then there is nothing left to undo or redo.
    sqlx::raw_sql(UNDO_488)
        .execute(&pool)
        .await
        .expect("488-undo over 508's body");
    assert!(!schema(&pool).await.contains_key(CLEANUP));
    refused_both(&pool).await;
    assert!(!schema(&pool).await.contains_key(CLEANUP));
}

#[sqlx::test(migrations = false)]
async fn it_and_its_undo_refuse_over_another_body(pool: PgPool) {
    migrate(&pool, 507).await.expect("migrate below 508");
    let original: String =
        sqlx::query_scalar("SELECT pg_get_functiondef(to_regprocedure($1)::oid)")
            .bind(format!("public.{CLEANUP}"))
            .fetch_one(&pool)
            .await
            .expect("definition");
    let other = original.replace("AS $function$", "AS $function$-- another body\n");
    assert_ne!(other, original, "PREMISE");
    pool.execute(other.as_str()).await.expect("another body");
    let before = schema(&pool).await;
    refused_both(&pool).await;
    assert_eq!(schema(&pool).await, before);
}

/// 508 and its undo each refuse 55000.
async fn refused_both(pool: &PgPool) {
    for (what, sql) in [("508", file_508()), ("508-undo", UNDO_508.to_string())] {
        // A connection of its own: the refusal leaves its transaction open.
        let mut conn = pool.acquire().await.expect("acquire").detach();
        let e = sqlx::raw_sql(&sql)
            .execute(&mut conn)
            .await
            .expect_err(what);
        assert_eq!(sqlstate(&e), "55000", "{what}: {e}");
        assert!(e.to_string().contains(what), "{what}: {e}");
    }
}
