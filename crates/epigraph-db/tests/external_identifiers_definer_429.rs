//! Migration 429 (backlog 8d65c171): the external-identity crosswalk's sync
//! trigger refuses to run under an owner the crosswalk's row security does
//! not admit.
//!
//! On 423's body, a non-member owner (one that holds every grant the trigger
//! needs, but is not a member of `epigraph_maintenance`) made the trigger's
//! DELETE match no row and raise nothing, so a deleted paper, or one updated
//! to declare no identity, committed with its crosswalk rows left behind.
//!
//! What is pinned:
//!
//! * under such an owner, from a session that is not a maintenance session,
//!   the DELETE of a declared record and an UPDATE that removes its
//!   declaration are refused 42501 by the trigger (by message, so a
//!   permission error cannot satisfy it), and the crosswalk keeps its rows
//!   (the statement rolled back, not a partial delete);
//! * CALIBRATION: the same owner really is hidden from the rows (its own
//!   DELETE of them matches nothing and raises nothing), so the refusal is
//!   the guard's and not a missing grant;
//! * CONTROLS: from the same session, the head owner (`epigraph_maintenance`),
//!   a superuser owner (423's path when the maintenance role is absent) and a
//!   BYPASSRLS owner that is no maintenance member (row security inactive for
//!   both) still clear the rows; and under the non-member owner, a
//!   maintenance session (which the crosswalk's write policy admits through
//!   `session_user`) is not refused and clears them too;
//! * 429's precondition refuses a body it was not written from (55000), and
//!   `docs/runbooks/429-undo.sql` restores 423's body, is idempotent and
//!   refuses a later re-statement.

#[path = "support/migration_lock.rs"]
mod migration_lock;
use migration_lock::release_migration_lock;

#[path = "viewer_fixture.rs"]
mod fixture;

use serde_json::json;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

const SYNC_FN: &str = "public.epigraph_sync_external_identifiers()";
/// md5 of 423's prosrc (the snapshot's figure before 429).
const BODY_423: &str = "e54ca8aa5640f90503748884f4a35aad";

fn sqlstate(e: &sqlx::Error) -> Option<String> {
    e.as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .map(|c| c.to_string())
}

async fn exec(conn: &mut PgConnection, sql: &str) {
    sqlx::raw_sql(sql)
        .execute(&mut *conn)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
}

/// A group-private paper declaring one identity, on the superuser pool.
async fn declared_paper(pool: &PgPool, group: Uuid, doi: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO papers (doi, title, visibility, owner_group_id, properties) \
         VALUES ($1, 'A paper', 'group', $2, $3) RETURNING id",
    )
    .bind(doi)
    .bind(group)
    .bind(json!({"external": [{"scheme": "doi", "id": doi}]}))
    .fetch_one(pool)
    .await
    .expect("seed a declared paper")
}

/// Crosswalk rows of one record, counted as the superuser (no row security).
async fn crosswalk_rows(conn: &mut PgConnection, id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM public.external_identifiers WHERE record_id = $1")
        .bind(id)
        .fetch_one(&mut *conn)
        .await
        .expect("count crosswalk rows")
}

/// Run `stmt` (one bind: the paper id) as `session` inside a savepoint, and
/// return its error, if any, after rolling the savepoint back.
async fn as_session(
    conn: &mut PgConnection,
    session: &str,
    stmt: &str,
    paper: Uuid,
) -> Result<u64, sqlx::Error> {
    exec(conn, "SAVEPOINT s429").await;
    exec(conn, &format!("SET SESSION AUTHORIZATION {session}")).await;
    let r = sqlx::query(stmt).bind(paper).execute(&mut *conn).await;
    exec(conn, "ROLLBACK TO SAVEPOINT s429").await;
    exec(conn, "RESET SESSION AUTHORIZATION").await;
    r.map(|d| d.rows_affected())
}

/// Two throwaway roles, created inside `conn`'s transaction (roles are
/// cluster-global, so unique names, and the caller rolls back):
/// * `owner`: NOT a member of `epigraph_maintenance`, but holds every grant
///   423's body needs (the application role's SELECT on the record tables and
///   the crosswalk, EXECUTE on the two bypass helpers, plus INSERT and DELETE
///   on the crosswalk), so on 423's body nothing raises a permission error;
/// * `session`: an ordinary (not maintenance) session that may delete and
///   update papers (the application role's DELETE, plus UPDATE). BYPASSRLS so the papers write itself needs no stamped
///   viewer; it does not reach into the definer frame, where `current_user`
///   is the owner.
async fn probe_roles(conn: &mut PgConnection) -> (String, String, String) {
    let tag = Uuid::new_v4().simple().to_string()[..8].to_string();
    let owner = format!("t429_owner_{tag}");
    let session = format!("t429_session_{tag}");
    let bypass_owner = format!("t429_bypass_{tag}");
    for sql in [
        format!("CREATE ROLE {owner} NOLOGIN NOSUPERUSER NOBYPASSRLS INHERIT IN ROLE epigraph_app"),
        format!("GRANT INSERT, DELETE ON public.external_identifiers TO {owner}"),
        format!("GRANT EXECUTE ON FUNCTION public.epigraph_definer_bypass() TO {owner}"),
        format!("GRANT EXECUTE ON FUNCTION public.epigraph_bypass() TO {owner}"),
        format!("CREATE ROLE {session} NOLOGIN NOSUPERUSER BYPASSRLS INHERIT IN ROLE epigraph_app"),
        // The application role holds no UPDATE on `papers`; the operator
        // paths that rewrite a paper's properties do.
        format!("GRANT UPDATE ON public.papers TO {session}"),
        // A control owner: also no maintenance member, but BYPASSRLS, so row
        // security never hides the crosswalk from it and the guard must let
        // it through.
        format!(
            "CREATE ROLE {bypass_owner} NOLOGIN NOSUPERUSER BYPASSRLS INHERIT IN ROLE epigraph_app"
        ),
        format!("GRANT INSERT, DELETE ON public.external_identifiers TO {bypass_owner}"),
    ] {
        exec(conn, &sql).await;
    }
    let member: bool = sqlx::query_scalar(
        "SELECT pg_has_role($1, 'epigraph_maintenance', 'MEMBER') \
             OR pg_has_role($2, 'epigraph_maintenance', 'MEMBER') \
             OR pg_has_role($3, 'epigraph_maintenance', 'MEMBER')",
    )
    .bind(&owner)
    .bind(&session)
    .bind(&bypass_owner)
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    assert!(
        !member,
        "CALIBRATION: neither probe role is a maintenance member"
    );
    (owner, session, bypass_owner)
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_non_member_owner_refuses_instead_of_leaving_crosswalk_rows(pool: PgPool) {
    let (_agent, group) = fixture::seed_agent_with_group(&pool, "k9owner").await;
    let paper = declared_paper(&pool, group, "10.5555/t429-misowned").await;

    let mut tx = pool.begin().await.expect("begin");
    let (owner, session, bypass_owner) = probe_roles(&mut tx).await;
    assert_eq!(
        crosswalk_rows(&mut tx, paper).await,
        1,
        "CALIBRATION: seeded"
    );

    exec(
        &mut tx,
        &format!("ALTER FUNCTION {SYNC_FN} OWNER TO {owner}"),
    )
    .await;

    // CALIBRATION: the owner holds DELETE but row security hides every row
    // from it, which is what made 423's trigger DELETE silent. (SESSION
    // AUTHORIZATION, not SET ROLE: `epigraph_bypass()` asks `session_user`,
    // and the test's own superuser session would admit the rows.)
    exec(&mut tx, "SAVEPOINT cal").await;
    exec(&mut tx, &format!("SET SESSION AUTHORIZATION {owner}")).await;
    let hidden = sqlx::query("DELETE FROM public.external_identifiers WHERE record_id = $1")
        .bind(paper)
        .execute(&mut *tx)
        .await
        .expect("the owner's own DELETE raises nothing");
    assert_eq!(
        hidden.rows_affected(),
        0,
        "CALIBRATION: the non-member owner sees none of the rows"
    );
    exec(&mut tx, "ROLLBACK TO SAVEPOINT cal").await;
    exec(&mut tx, "RESET SESSION AUTHORIZATION").await;

    for (what, stmt) in [
        ("a DELETE", "DELETE FROM papers WHERE id = $1"),
        (
            "an UPDATE removing the declaration",
            "UPDATE papers SET properties = properties - 'external' WHERE id = $1",
        ),
        (
            "an UPDATE emptying the declaration",
            "UPDATE papers SET properties = jsonb_set(properties, '{external}', '[]') \
             WHERE id = $1",
        ),
    ] {
        let r = as_session(&mut tx, &session, stmt, paper).await;
        let err = r
            .as_ref()
            .expect_err(&format!("{what} under a non-member owner must be refused"));
        assert_eq!(sqlstate(err).as_deref(), Some("42501"), "{what}: {err}");
        let msg = err.to_string();
        assert!(
            msg.contains("epigraph_sync_external_identifiers") && msg.contains(&owner),
            "{what}: the trigger's guard refuses, naming its owner: {msg}"
        );
        assert!(
            !msg.contains(&paper.to_string()),
            "{what}: the refusal never names the record: {msg}"
        );
        assert_eq!(
            crosswalk_rows(&mut tx, paper).await,
            1,
            "{what}: the refused statement left the crosswalk as it was"
        );
    }

    // CONTROL, same non-member owner: a MAINTENANCE session is admitted by
    // the crosswalk's write policy (`epigraph_bypass()` asks `session_user`),
    // so the trigger's DELETE really clears the rows and the guard must not
    // refuse it. Pins the guard's `epigraph_bypass()` arm: without it, this
    // correct delete is refused 42501.
    let maint_session = format!("{session}_m");
    exec(
        &mut tx,
        &format!(
            "CREATE ROLE {maint_session} NOLOGIN NOSUPERUSER BYPASSRLS INHERIT \
             IN ROLE epigraph_maintenance, epigraph_app"
        ),
    )
    .await;
    exec(&mut tx, "SAVEPOINT mnt").await;
    exec(
        &mut tx,
        &format!("SET SESSION AUTHORIZATION {maint_session}"),
    )
    .await;
    let deleted = sqlx::query("DELETE FROM papers WHERE id = $1")
        .bind(paper)
        .execute(&mut *tx)
        .await
        .unwrap_or_else(|e| {
            panic!("a maintenance session under a non-member owner is admitted: {e}")
        });
    exec(&mut tx, "RESET SESSION AUTHORIZATION").await;
    assert_eq!(
        deleted.rows_affected(),
        1,
        "maintenance session: the paper went"
    );
    assert_eq!(
        crosswalk_rows(&mut tx, paper).await,
        0,
        "maintenance session: its crosswalk row went with it"
    );
    exec(&mut tx, "ROLLBACK TO SAVEPOINT mnt").await;
    assert_eq!(
        crosswalk_rows(&mut tx, paper).await,
        1,
        "CALIBRATION: rolled back for the controls below"
    );

    // CONTROLS, from the same non-maintenance session: the head owner, a
    // superuser owner, and a BYPASSRLS owner that is no maintenance member
    // (row security inactive for both) still clear the rows.
    let head_owner: String = sqlx::query_scalar(
        "SELECT r.rolname::text FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner \
          WHERE p.oid = to_regprocedure('public.epigraph_sync_external_identifiers()')",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(
        head_owner, owner,
        "CALIBRATION: re-owned in this transaction"
    );
    let superuser: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    for control in [
        "epigraph_maintenance",
        superuser.as_str(),
        bypass_owner.as_str(),
    ] {
        exec(
            &mut tx,
            &format!("ALTER FUNCTION {SYNC_FN} OWNER TO {control}"),
        )
        .await;
        exec(&mut tx, "SAVEPOINT ctl").await;
        exec(&mut tx, &format!("SET SESSION AUTHORIZATION {session}")).await;
        let deleted = sqlx::query("DELETE FROM papers WHERE id = $1")
            .bind(paper)
            .execute(&mut *tx)
            .await
            .unwrap_or_else(|e| panic!("owner {control}: the delete is admitted: {e}"));
        exec(&mut tx, "RESET SESSION AUTHORIZATION").await;
        assert_eq!(
            deleted.rows_affected(),
            1,
            "owner {control}: the paper went"
        );
        assert_eq!(
            crosswalk_rows(&mut tx, paper).await,
            0,
            "owner {control}: its crosswalk row went with it"
        );
        exec(&mut tx, "ROLLBACK TO SAVEPOINT ctl").await;
    }
    tx.rollback().await.expect("rollback");
}

// ─────────────────────────────────────────────────────────────────────────
// The migration's precondition and its undo
// ─────────────────────────────────────────────────────────────────────────

fn up_to_below(version: i64) -> sqlx::migrate::Migrator {
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version < version)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    }
}

fn up_to(version: i64) -> sqlx::migrate::Migrator {
    up_to_below(version + 1)
}

async fn migrate(pool: &PgPool, migrator: &sqlx::migrate::Migrator) -> Result<(), String> {
    let mut conn = pool.acquire().await.expect("acquire");
    let r = migrator.run(&mut *conn).await.map_err(|e| format!("{e:?}"));
    release_migration_lock(&mut conn).await;
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    r
}

/// `(md5(prosrc), owner, ACL)` of the sync function.
async fn sync_fn(pool: &PgPool) -> (String, String, Option<String>) {
    sqlx::query_as(
        "SELECT md5(p.prosrc), r.rolname::text, p.proacl::text \
           FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner \
          WHERE p.oid = to_regprocedure($1)",
    )
    .bind(SYNC_FN)
    .fetch_one(pool)
    .await
    .expect("the sync function")
}

async fn applied(pool: &PgPool, version: i64) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM _sqlx_migrations WHERE version = $1)")
        .bind(version)
        .fetch_one(pool)
        .await
        .expect("_sqlx_migrations")
}

/// Re-state the sync function with one comment line more (a stand-in for a
/// re-statement applied by another migration).
async fn restate(pool: &PgPool) {
    sqlx::raw_sql(&format!(
        "DO $$ BEGIN EXECUTE replace(pg_get_functiondef(to_regprocedure('{SYNC_FN}')), \
         'AS $function$', 'AS $function$-- a re-statement' || chr(10)); END $$"
    ))
    .execute(pool)
    .await
    .expect("re-state the sync function");
}

/// Over a body it was not written from, 429 refuses 55000 and applies
/// nothing. (The positive control, 429 applying over 423's exact body and
/// keeping the owner and ACL, is the undo test's first half.)
#[sqlx::test(migrations = false)]
async fn the_429_precondition_refuses_a_body_it_was_not_written_from(pool: PgPool) {
    migrate(&pool, &up_to_below(429))
        .await
        .expect("migrate below 429");
    let at_423 = sync_fn(&pool).await;
    assert_eq!(at_423.0, BODY_423, "CALIBRATION: 423's body");

    restate(&pool).await;
    let err = migrate(&pool, &up_to(429))
        .await
        .expect_err("429 refuses a body it was not written from");
    assert!(
        err.contains("55000") && err.contains("epigraph_sync_external_identifiers"),
        "the refusal names the function: {err}"
    );
    assert!(!applied(&pool, 429).await, "a refused 429 is not recorded");
    let refused = sync_fn(&pool).await;
    assert_ne!(refused.0, BODY_423, "a refused 429 changes nothing");
    assert_eq!(
        (&refused.1, &refused.2),
        (&at_423.1, &at_423.2),
        "CALIBRATION: the stand-in kept the owner and ACL"
    );
}

/// The undo restores 423's body (md5, owner and ACL); a second run changes
/// nothing; a later re-statement is refused 55000 and left alone.
#[sqlx::test(migrations = false)]
async fn the_429_undo_restores_423s_body(pool: PgPool) {
    const UNDO: &str = include_str!("../../../docs/runbooks/429-undo.sql");
    migrate(&pool, &up_to_below(429))
        .await
        .expect("migrate below 429");
    let before = sync_fn(&pool).await;
    migrate(&pool, &up_to(429)).await.expect("apply 429");
    let after = sync_fn(&pool).await;
    assert_ne!(after.0, before.0, "CALIBRATION: 429 re-states the body");
    assert_eq!(
        (&after.1, &after.2),
        (&before.1, &before.2),
        "429 keeps the function's owner and ACL"
    );
    for run in 1..=2 {
        sqlx::raw_sql(UNDO)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("undo run {run}: {e}"));
        assert_eq!(sync_fn(&pool).await, before, "run {run}: 423's body");
    }

    restate(&pool).await;
    let restated = sync_fn(&pool).await;
    assert_ne!(restated.0, before.0, "CALIBRATION: the body changed");
    let mut conn = pool.acquire().await.expect("a connection");
    let refused = sqlx::raw_sql(UNDO).execute(&mut *conn).await;
    sqlx::raw_sql("ROLLBACK")
        .execute(&mut *conn)
        .await
        .expect("end the refused undo's transaction");
    drop(conn);
    assert_eq!(
        refused.as_ref().err().and_then(sqlstate).as_deref(),
        Some("55000"),
        "the undo refuses a body it did not come from: {refused:?}"
    );
    assert_eq!(
        sync_fn(&pool).await,
        restated,
        "the refused undo changed nothing"
    );
}
