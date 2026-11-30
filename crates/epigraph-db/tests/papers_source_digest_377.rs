//! Migration 377 (backlog c9c19007, split 1/3 of 7c909c49):
//! `papers.source_digest`, the BLAKE3 hex of the exact `source_text` of the
//! first Tier-1 ingest that set it, set once.
//!
//! Every application write here runs on a pool whose connections are
//! `SET SESSION AUTHORIZATION epigraph_app` and stamped (session scope) as a
//! seeded agent reading and writing its own group, so row security and
//! 255's column privileges are both in force; fixtures are seeded and read
//! back on the superuser pool.
//!
//! * `the_app_role_sets_a_null_digest_once_on_a_paper_it_owns`: set on NULL
//!   works, the same value again is a no-op, another value is kept out and
//!   reported, all through `PaperRepository::set_source_digest_if_null`.
//! * `a_set_digest_cannot_be_moved_or_cleared_by_any_session`: a direct
//!   UPDATE to another value or to NULL is refused with `PSD01` (not 42501:
//!   the application role holds the column grant, so the refusal is the
//!   trigger's), for the superuser too; an UPDATE leaving it as it is passes.
//! * `the_column_admits_only_lowercase_blake3_hex`: the CHECK, and the repo's
//!   own check before the database.
//! * `the_377_undo_returns_the_catalog_below_377_and_377_reapplies`: the
//!   undo applied twice leaves exactly the catalog below 377, and 377 then
//!   applies again.
//!
//! # Verified to fail
//!
//! Each mutation of migration 377 applied alone (measured):
//!
//! * without 377: every test fails (the column does not exist).
//! * the trigger removed: fails
//!   `a_set_digest_cannot_be_moved_or_cleared_by_any_session` (the UPDATEs
//!   succeed).
//! * the CHECK removed: fails `the_column_admits_only_lowercase_blake3_hex`.
//! * the UPDATE grant removed: fails
//!   `the_app_role_sets_a_null_digest_once_on_a_paper_it_owns` (42501) and
//!   `a_set_digest_cannot_be_moved_or_cleared_by_any_session` (42501, not
//!   PSD01).
//! * the repo's `source_digest IS NULL` guard removed: fails
//!   `the_app_role_sets_a_null_digest_once_on_a_paper_it_owns` (PSD01
//!   instead of a reported mismatch).
//! * the undo without its DROP FUNCTION: fails the undo test.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::repos::SourceDigestSet;
use epigraph_db::{DbError, PaperRepository};
use sqlx::PgPool;
use std::collections::BTreeSet;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

fn digest_of(text: &str) -> String {
    blake3::hash(text.as_bytes()).to_hex().to_string()
}

/// An `epigraph_app` pool stamped, for the whole session, as a seeded agent
/// that reads and writes its own group (the five GUCs `ScopedPool` stamps).
async fn app_pool(pool: &PgPool) -> (PgPool, Uuid) {
    use sqlx::Executor;
    let (agent, group) = fixture::seed_agent_with_group(pool, "psd-app").await;
    let url = fixture::database_url_for(pool).await;
    let app = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .after_connect(move |conn, _meta| {
            Box::pin(async move {
                conn.execute("SET SESSION AUTHORIZATION epigraph_app")
                    .await?;
                sqlx::query(
                    "SELECT set_config('epigraph.group_ids', $1, false), \
                            set_config('epigraph.writable_group_ids', $1, false), \
                            set_config('epigraph.principal_id', $2, false), \
                            set_config('epigraph.elevation_id', '', false), \
                            set_config('epigraph.family_id', '', false)",
                )
                .bind(group.to_string())
                .bind(agent.to_string())
                .execute(&mut *conn)
                .await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .expect("stamped app pool");
    (app, group)
}

/// A group paper the application role itself creates, as the ingest walk
/// does: owned by its group.
async fn own_paper(app: &PgPool, group: Uuid, doi: &str) -> Uuid {
    PaperRepository::get_or_create(
        &mut app.acquire().await.expect("acquire"),
        doi,
        Some("Digest paper"),
        None,
        epigraph_core::TenancyDecl::group(group),
    )
    .await
    .expect("the application role creates its own group's paper")
}

async fn stored(pool: &PgPool, id: Uuid) -> Option<String> {
    sqlx::query_scalar("SELECT source_digest FROM papers WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read back")
}

fn sqlstate<T: std::fmt::Debug>(r: Result<T, sqlx::Error>) -> Option<String> {
    match r {
        Ok(v) => panic!("expected a database error, got Ok({v:?})"),
        Err(e) => e
            .as_database_error()
            .and_then(|d| d.code().map(|c| c.to_string())),
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_app_role_sets_a_null_digest_once_on_a_paper_it_owns(pool: PgPool) {
    let (app, group) = app_pool(&pool).await;
    let paper = own_paper(&app, group, "10.9999/psd-own").await;
    assert_eq!(
        stored(&pool, paper).await,
        None,
        "a new paper has no digest"
    );

    let first = digest_of("the first source text");
    let second = digest_of("another source text");
    let mut conn = app.acquire().await.expect("acquire");

    assert_eq!(
        PaperRepository::set_source_digest_if_null(&mut conn, paper, &first)
            .await
            .expect("set on NULL"),
        SourceDigestSet::Set
    );
    assert_eq!(stored(&pool, paper).await.as_deref(), Some(first.as_str()));

    assert_eq!(
        PaperRepository::set_source_digest_if_null(&mut conn, paper, &first)
            .await
            .expect("the same value again"),
        SourceDigestSet::Unchanged
    );
    assert_eq!(
        PaperRepository::set_source_digest_if_null(&mut conn, paper, &second)
            .await
            .expect("another value is reported, not refused"),
        SourceDigestSet::Mismatch {
            stored: first.clone()
        }
    );
    assert_eq!(
        stored(&pool, paper).await.as_deref(),
        Some(first.as_str()),
        "the first digest is kept"
    );
    assert_eq!(
        PaperRepository::source_digest(&mut *conn, paper)
            .await
            .expect("the reader"),
        Some(first)
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_set_digest_cannot_be_moved_or_cleared_by_any_session(pool: PgPool) {
    let (app, group) = app_pool(&pool).await;
    let paper = own_paper(&app, group, "10.9999/psd-immutable").await;
    let first = digest_of("immutable source");
    let second = digest_of("a different source");

    // NULL -> a value: admitted, directly, on the application role.
    sqlx::query("UPDATE papers SET source_digest = $2 WHERE id = $1")
        .bind(paper)
        .bind(&first)
        .execute(&app)
        .await
        .expect("set from NULL");

    for (what, value) in [("another value", Some(second.as_str())), ("NULL", None)] {
        let r = sqlx::query("UPDATE papers SET source_digest = $2 WHERE id = $1")
            .bind(paper)
            .bind(value)
            .execute(&app)
            .await;
        assert_eq!(
            sqlstate(r).as_deref(),
            Some("PSD01"),
            "the application role moving a set digest to {what} is the trigger's refusal"
        );
        let r = sqlx::query("UPDATE papers SET source_digest = $2 WHERE id = $1")
            .bind(paper)
            .bind(value)
            .execute(&pool)
            .await;
        assert_eq!(
            sqlstate(r).as_deref(),
            Some("PSD01"),
            "the superuser moving a set digest to {what} is refused as well"
        );
    }
    assert_eq!(stored(&pool, paper).await.as_deref(), Some(first.as_str()));

    // Leaving it as it is passes: the same value, and a write of another
    // column.
    sqlx::query("UPDATE papers SET source_digest = $2 WHERE id = $1")
        .bind(paper)
        .bind(&first)
        .execute(&app)
        .await
        .expect("the same value is no change");
    sqlx::query("UPDATE papers SET journal = 'J' WHERE id = $1")
        .bind(paper)
        .execute(&app)
        .await
        .expect("another column's write passes");

    // The refusal carries the paper in DETAIL, not in the message.
    let e = sqlx::query("UPDATE papers SET source_digest = $2 WHERE id = $1")
        .bind(paper)
        .bind(&second)
        .execute(&pool)
        .await
        .expect_err("refused");
    let pg = e
        .as_database_error()
        .and_then(|d| d.try_downcast_ref::<sqlx::postgres::PgDatabaseError>())
        .expect("a postgres error");
    assert!(pg.message().starts_with("PSD01: "), "{}", pg.message());
    assert!(!pg.message().contains(&paper.to_string()));
    assert_eq!(pg.detail(), Some(paper.to_string().as_str()));
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_column_admits_only_lowercase_blake3_hex(pool: PgPool) {
    let (app, group) = app_pool(&pool).await;
    let paper = own_paper(&app, group, "10.9999/psd-check").await;
    let good = digest_of("checked source");
    for bad in [
        good.to_uppercase(),
        good[..63].to_string(),
        format!("{good}0"),
        format!("{}g", &good[..63]),
        String::new(),
    ] {
        let r = sqlx::query("UPDATE papers SET source_digest = $2 WHERE id = $1")
            .bind(paper)
            .bind(&bad)
            .execute(&pool)
            .await;
        assert_eq!(sqlstate(r).as_deref(), Some("23514"), "{bad:?}");
        let mut conn = app.acquire().await.expect("acquire");
        let r = PaperRepository::set_source_digest_if_null(&mut conn, paper, &bad).await;
        assert!(
            matches!(r, Err(DbError::InvalidData { .. })),
            "{bad:?}: {r:?}"
        );
    }
    assert_eq!(stored(&pool, paper).await, None);
}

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

/// The last migration below 377 in this tree (computed, so one merged below
/// 377 later is part of "below").
fn below() -> i64 {
    MIGRATOR
        .migrations
        .iter()
        .map(|m| m.version)
        .filter(|v| *v < 377)
        .max()
        .expect("migrations below 377")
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

/// What 377 touches: `papers`' live columns with their ACLs, its
/// constraints, triggers and table ACL, and the guard function.
async fn catalog(pool: &PgPool) -> BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT 'col ' || a.attname || ' ' || format_type(a.atttypid, a.atttypmod) || ' ' \
                || COALESCE(array_to_string(a.attacl, ','), '') \
           FROM pg_attribute a \
          WHERE a.attrelid = 'public.papers'::regclass AND a.attnum > 0 \
            AND NOT a.attisdropped \
         UNION ALL \
         SELECT 'con ' || conname || ' ' || pg_get_constraintdef(oid) \
           FROM pg_constraint WHERE conrelid = 'public.papers'::regclass \
         UNION ALL \
         SELECT 'trg ' || tgname || ' ' || pg_get_triggerdef(oid) \
           FROM pg_trigger WHERE tgrelid = 'public.papers'::regclass AND NOT tgisinternal \
         UNION ALL \
         SELECT 'acl ' || COALESCE(array_to_string(relacl, ','), '') \
           FROM pg_class WHERE oid = 'public.papers'::regclass \
         UNION ALL \
         SELECT 'fn ' || p.proname FROM pg_proc p \
          WHERE p.pronamespace = 'public'::regnamespace \
            AND p.proname = 'epigraph_papers_source_digest_guard'",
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
async fn the_377_undo_returns_the_catalog_below_377_and_377_reapplies(pool: PgPool) {
    migrate(&pool, &up_to(below())).await;
    let before = catalog(&pool).await;
    migrate(&pool, &up_to(377)).await;
    let through = catalog(&pool).await;
    assert!(
        through
            .iter()
            .any(|e| e.starts_with("col source_digest text ")),
        "CALIBRATION: 377 adds the column: {through:?}"
    );
    assert!(
        through
            .iter()
            .any(|e| e == "fn epigraph_papers_source_digest_guard"),
        "CALIBRATION: 377 adds the guard"
    );

    let undo = repo_file("docs/runbooks/377-undo.sql");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        let after = catalog(&pool).await;
        assert_eq!(
            after.symmetric_difference(&before).collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "after the {run} run the catalog is exactly the one below 377"
        );
    }

    sqlx::query("DELETE FROM _sqlx_migrations WHERE version = 377")
        .execute(&pool)
        .await
        .expect("forget 377, as the runbook says");
    migrate(&pool, &up_to(377)).await;
    assert_eq!(
        catalog(&pool).await,
        through,
        "377 re-applies to the same catalog"
    );
}
