//! Migration 433: `claim_versions` is frozen history.
//!
//! No application session adds a row any more. A supersession's actor is
//! recorded by the act's `AUTHORED` edge (written from the act's
//! `SupersedeActor`) and by the predecessor's `retired_by` (398), so the
//! version row the HTTP supersede used to add is gone, and the table keeps the
//! rows it already has.
//!
//! Two layers, each pinned on its own:
//!
//! * the application role holds no INSERT privilege on the table
//!   (`the_app_role_holds_no_insert_privilege`);
//! * a `BEFORE INSERT` trigger refuses every non-privileged INSERT with
//!   `CVF01` (42501), so a later `GRANT ... ON ALL TABLES` that silently
//!   restores the privilege does not reopen the table
//!   (`an_application_session_insert_is_refused_cvf01` re-grants INSERT first,
//!   because the privilege check runs before any trigger fires).
//!
//! What stays: a privileged session (the maintenance role, the superuser, a
//! maintenance-owned definer frame) may still INSERT, so seeding fixtures
//! keep working; existing rows stay readable under row security; tenancy
//! propagation and the seal's content UPDATE are UPDATEs and are untouched.
//!
//! Every judged write runs on `SET SESSION AUTHORIZATION epigraph_app` (or
//! `epigraph_maintenance`): the harness pool is a superuser, which the
//! trigger admits like any privileged session, so a test on it proves
//! nothing about an application session.
//!
//! Red on the base (migration 433 absent): the app role holds INSERT, so
//! `the_app_role_holds_no_insert_privilege` reads `true` and
//! `an_application_session_insert_is_refused_cvf01`'s INSERT is written;
//! `the_433_undo_returns_the_catalog_below_433` finds no 433 objects to
//! calibrate on.

#[path = "viewer_fixture.rs"]
mod fixture;

use std::collections::BTreeSet;

use epigraph_db::{ClaimVersionRepository, Viewer};
use sqlx::{Acquire, Executor, PgPool};
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

const CVF01: &str = "CVF01";

fn code_of<T>(r: &Result<T, sqlx::Error>) -> Option<String> {
    r.as_ref().err().and_then(|e| {
        e.as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .map(|c| c.to_string())
    })
}

fn message_of<T>(r: &Result<T, sqlx::Error>) -> String {
    r.as_ref()
        .err()
        .map(|e| {
            e.as_database_error()
                .map_or_else(|| e.to_string(), |d| d.message().to_string())
        })
        .unwrap_or_default()
}

/// A connection whose `session_user` is `role`, stamped with `principal` as a
/// reader and writer of `groups` (or unstamped with `None` and no groups).
async fn session(
    pool: &PgPool,
    role: &str,
    principal: Option<Uuid>,
    groups: &[Uuid],
) -> sqlx::pool::PoolConnection<sqlx::Postgres> {
    let mut conn = pool.acquire().await.expect("acquire");
    // Role names are test-local literals.
    conn.execute(format!("SET SESSION AUTHORIZATION {role}").as_str())
        .await
        .expect("set session authorization");
    let csv = groups
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    sqlx::query(
        "SELECT set_config('epigraph.principal_id', $1, false), \
                set_config('epigraph.group_ids', $2, false), \
                set_config('epigraph.writable_group_ids', $2, false)",
    )
    .bind(principal.map(|p| p.to_string()).unwrap_or_default())
    .bind(csv)
    .execute(&mut *conn)
    .await
    .expect("stamp");
    conn
}

async fn release(mut conn: sqlx::pool::PoolConnection<sqlx::Postgres>) {
    conn.execute(
        "SELECT set_config('epigraph.principal_id', '', false), \
                set_config('epigraph.group_ids', '', false), \
                set_config('epigraph.writable_group_ids', '', false)",
    )
    .await
    .expect("unstamp");
    conn.execute("RESET SESSION AUTHORIZATION")
        .await
        .expect("reset session authorization");
}

/// INSERT one version row of `claim` in its own transaction, rolled back
/// either way, so a refusal does not poison the session and an admitted row
/// does not leak into the next assertion.
async fn insert_version(conn: &mut sqlx::PgConnection, claim: Uuid) -> Result<Uuid, sqlx::Error> {
    let mut tx = conn.begin().await.expect("begin");
    let r = sqlx::query_scalar(
        "INSERT INTO claim_versions (claim_id, version_number, content, truth_value) \
         VALUES ($1, 1, 'a version', 0.5) RETURNING id",
    )
    .bind(claim)
    .fetch_one(&mut *tx)
    .await;
    tx.rollback().await.expect("rollback");
    r
}

/// An agent, its personal group (a live admin membership, so a live writer),
/// and a group-visible claim owned by that group.
async fn writer_and_claim(pool: &PgPool, label: &str) -> (Uuid, Uuid, Uuid) {
    let (agent, group) = fixture::seed_agent_with_group(pool, label).await;
    let claim = fixture::seed_group_claim(pool, agent, group, &format!("{label}'s claim")).await;
    (agent, group, claim)
}

/// Seed one version row on the superuser pool (the trigger's privileged arm).
async fn seed_version(pool: &PgPool, claim: Uuid, content: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO claim_versions (claim_id, version_number, content, truth_value) \
         VALUES ($1, 1, $2, 0.5) RETURNING id",
    )
    .bind(claim)
    .bind(content)
    .fetch_one(pool)
    .await
    .expect("seed a version row on the superuser pool")
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_app_role_holds_no_insert_privilege(pool: PgPool) {
    let (insert, select, update): (bool, bool, bool) = sqlx::query_as(
        "SELECT has_table_privilege('epigraph_app', 'public.claim_versions', 'INSERT'), \
                has_table_privilege('epigraph_app', 'public.claim_versions', 'SELECT'), \
                has_table_privilege('epigraph_app', 'public.claim_versions', 'UPDATE')",
    )
    .fetch_one(&pool)
    .await
    .expect("privilege read");
    assert!(
        !insert,
        "epigraph_app must hold no INSERT on claim_versions: the table is frozen history"
    );
    // The freeze is INSERT only: reading the history, and the UPDATE grant
    // the row-security-scoped tenancy statements use, are unchanged.
    assert!(select, "epigraph_app still reads claim_versions");
    assert!(update, "the freeze revokes INSERT only, not UPDATE");

    // And the privilege is what an application session meets first: a live
    // writer of the claim's owner group is refused before any trigger runs.
    let (w, g, claim) = writer_and_claim(&pool, "cvf-no-grant").await;
    let mut conn = session(&pool, "epigraph_app", Some(w), &[g]).await;
    let r = insert_version(&mut conn, claim).await;
    release(conn).await;
    assert!(
        code_of(&r).as_deref() == Some("42501") && message_of(&r).contains("permission denied"),
        "an application INSERT is refused by the privilege check, got {r:?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_application_session_insert_is_refused_cvf01(pool: PgPool) {
    // A later migration re-issuing `GRANT ... ON ALL TABLES TO epigraph_app`
    // would restore the privilege silently (078 and 106 both warn about it).
    // The trigger is the durable guard, so re-grant and judge it alone.
    sqlx::query("GRANT INSERT ON public.claim_versions TO epigraph_app")
        .execute(&pool)
        .await
        .expect("re-grant INSERT, as a later blanket GRANT would");

    let (w, g, claim) = writer_and_claim(&pool, "cvf-regrant").await;

    // Stamped as a live writer of the row's owner group: row security admits
    // the row (claim_versions_tenancy's WITH CHECK), so only the freeze can
    // refuse it.
    let mut conn = session(&pool, "epigraph_app", Some(w), &[g]).await;
    let stamped = insert_version(&mut conn, claim).await;
    release(conn).await;
    let msg = message_of(&stamped);
    assert!(
        code_of(&stamped).as_deref() == Some("42501") && msg.starts_with(&format!("{CVF01}: ")),
        "a stamped writer's INSERT is refused CVF01 (42501), got {stamped:?}"
    );
    assert!(
        msg.contains("AUTHORED"),
        "the refusal names where a supersession's actor is recorded: {msg}"
    );

    // Unstamped: no principal, no groups. Also refused CVF01 (the trigger
    // fires before row security's WITH CHECK).
    let mut conn = session(&pool, "epigraph_app", None, &[]).await;
    let unstamped = insert_version(&mut conn, claim).await;
    release(conn).await;
    assert!(
        code_of(&unstamped).as_deref() == Some("42501")
            && message_of(&unstamped).starts_with(&format!("{CVF01}: ")),
        "an unstamped application INSERT is refused CVF01 as well, got {unstamped:?}"
    );

    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM claim_versions WHERE claim_id = $1")
        .bind(claim)
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(rows, 0, "nothing was written");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_maintenance_or_superuser_insert_is_admitted(pool: PgPool) {
    let (_w, _g, claim) = writer_and_claim(&pool, "cvf-privileged").await;

    // The superuser (every `#[sqlx::test]` seeding fixture of this table).
    let mut su = pool.acquire().await.expect("acquire");
    let r = insert_version(&mut su, claim).await;
    drop(su);
    assert!(r.is_ok(), "a superuser INSERT is admitted, got {r:?}");

    // A maintenance session (`epigraph_bypass()`), unstamped.
    let mut conn = session(&pool, "epigraph_maintenance", None, &[]).await;
    let r = insert_version(&mut conn, claim).await;
    release(conn).await;
    assert!(
        r.is_ok(),
        "a maintenance-session INSERT is admitted, got {r:?}"
    );

    // A maintenance-owned definer frame called from an application session
    // (`epigraph_definer_bypass()`): session_user is the application role,
    // current_user inside the frame is the maintenance role.
    for stmt in [
        "CREATE FUNCTION public.cvf_test_definer_insert(p_claim uuid) RETURNS uuid \
         LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$ \
           INSERT INTO public.claim_versions (claim_id, version_number, content, truth_value) \
           VALUES (p_claim, 1, 'a definer version', 0.5) RETURNING id $$",
        "ALTER FUNCTION public.cvf_test_definer_insert(uuid) OWNER TO epigraph_maintenance",
        "GRANT EXECUTE ON FUNCTION public.cvf_test_definer_insert(uuid) TO epigraph_app",
    ] {
        sqlx::query(stmt)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("{stmt}: {e}"));
    }
    let mut conn = session(&pool, "epigraph_app", None, &[]).await;
    let r: Result<Uuid, sqlx::Error> = {
        let mut tx = conn.begin().await.expect("begin");
        let r = sqlx::query_scalar("SELECT public.cvf_test_definer_insert($1)")
            .bind(claim)
            .fetch_one(&mut *tx)
            .await;
        tx.rollback().await.expect("rollback");
        r
    };
    release(conn).await;
    assert!(
        r.is_ok(),
        "an INSERT inside a maintenance-owned definer frame is admitted, got {r:?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn existing_rows_stay_readable(pool: PgPool) {
    let (reader, group, claim) = writer_and_claim(&pool, "cvf-reader").await;
    let (stranger, stranger_group) = fixture::seed_agent_with_group(&pool, "cvf-stranger").await;
    let version = seed_version(&pool, claim, "history before the freeze").await;

    // A member of the owner group reads the row through the repository.
    let v = Viewer::resolve(&pool, reader)
        .await
        .expect("resolve reader");
    let mut conn = session(&pool, "epigraph_app", Some(reader), &[group]).await;
    let rows = ClaimVersionRepository::list_by_claim(&mut *conn, &v, claim).await;
    release(conn).await;
    let rows = rows.expect("list_by_claim for a reader");
    assert_eq!(
        rows.iter()
            .map(|r| (r.id, r.content.as_str()))
            .collect::<Vec<_>>(),
        vec![(version, "history before the freeze")],
        "the frozen row is still read by a member of its owner group"
    );

    // A stranger reads none: not through the repository, and not through an
    // unfiltered SELECT (row security alone hides it).
    let v = Viewer::resolve(&pool, stranger)
        .await
        .expect("resolve stranger");
    let mut conn = session(&pool, "epigraph_app", Some(stranger), &[stranger_group]).await;
    let rows = ClaimVersionRepository::list_by_claim(&mut *conn, &v, claim).await;
    let raw: i64 = sqlx::query_scalar("SELECT count(*) FROM claim_versions WHERE claim_id = $1")
        .bind(claim)
        .fetch_one(&mut *conn)
        .await
        .expect("unfiltered count as the stranger");
    release(conn).await;
    assert!(
        rows.expect("list_by_claim for a stranger").is_empty(),
        "a stranger reads no version of a group claim"
    );
    assert_eq!(raw, 0, "row security hides the row from a stranger");
}

#[sqlx::test(migrations = "../../migrations")]
async fn tenancy_and_seal_updates_still_apply(pool: PgPool) {
    let (_a, group, claim) = writer_and_claim(&pool, "cvf-tenancy").await;
    let (_b, new_group) = fixture::seed_agent_with_group(&pool, "cvf-new-owner").await;
    let version = seed_version(&pool, claim, "plaintext before the seal").await;

    let mut conn = session(&pool, "epigraph_maintenance", None, &[]).await;
    // An owner move (the operator's re-own): the claim's UPDATE propagates
    // to its version row through the tenancy trigger.
    let moved = sqlx::query("UPDATE claims SET owner_group_id = $2 WHERE id = $1")
        .bind(claim)
        .bind(new_group)
        .execute(&mut *conn)
        .await;
    // The seal's shape: a maintenance UPDATE of the row's content.
    let sealed = sqlx::query("UPDATE claim_versions SET content = '[sealed]' WHERE id = $1")
        .bind(version)
        .execute(&mut *conn)
        .await;
    release(conn).await;
    assert!(moved.is_ok(), "the owner move applies, got {moved:?}");
    assert_eq!(
        sealed
            .expect("the seal's content UPDATE applies")
            .rows_affected(),
        1
    );

    let (owner, content): (Uuid, String) =
        sqlx::query_as("SELECT owner_group_id, content FROM claim_versions WHERE id = $1")
            .bind(version)
            .fetch_one(&pool)
            .await
            .expect("the version row");
    assert_ne!(new_group, group, "CALIBRATION: the move changes the owner");
    assert_eq!(
        owner, new_group,
        "the version row follows its claim's new owner"
    );
    assert_eq!(content, "[sealed]", "the content UPDATE landed");
}

// --- the undo ---------------------------------------------------------------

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

async fn migrate(pool: &PgPool, migrator: &sqlx::migrate::Migrator) {
    let mut conn = pool.acquire().await.expect("acquire");
    migrator.run(&mut *conn).await.expect("migrate");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

/// The `public` catalog 433 can touch: relations with their ACL, triggers,
/// and functions with their ACL.
async fn catalog(pool: &PgPool) -> BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT 'rel ' || c.relname || ' ' || c.relkind::text || ' ' \
                || COALESCE(c.relacl::text, '-') \
           FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'trg ' || c.relname || '.' || t.tgname \
           FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid \
          WHERE NOT t.tgisinternal AND c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'fn ' || p.oid::regprocedure::text || ' ' || COALESCE(p.proacl::text, '-') \
           FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace",
    )
    .fetch_all(pool)
    .await
    .expect("catalog");
    rows.into_iter().collect()
}

#[sqlx::test(migrations = false)]
async fn the_433_undo_returns_the_catalog_below_433(pool: PgPool) {
    migrate(&pool, &up_to(432)).await;
    let before = catalog(&pool).await;
    migrate(&pool, &up_to(433)).await;
    let through = catalog(&pool).await;
    let added: BTreeSet<&String> = through.difference(&before).collect();
    let removed: BTreeSet<&String> = before.difference(&through).collect();
    for name in [
        "trg claim_versions.claim_versions_frozen",
        "fn epigraph_claim_versions_frozen()",
        "rel claim_versions r",
    ] {
        assert!(
            added.iter().any(|e| e.starts_with(name)),
            "CALIBRATION: 433 adds or changes {name}: {added:?}"
        );
    }
    assert_eq!(
        removed
            .iter()
            .filter(|e| !e.starts_with("rel claim_versions r"))
            .collect::<Vec<_>>(),
        Vec::<&&String>::new(),
        "CALIBRATION: 433 changes only claim_versions' ACL among existing objects"
    );

    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/433-undo.sql"),
    )
    .expect("docs/runbooks/433-undo.sql");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        let after = catalog(&pool).await;
        assert_eq!(
            after.symmetric_difference(&before).collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "after the {run} run the catalog is exactly the one below 433"
        );
    }
}
