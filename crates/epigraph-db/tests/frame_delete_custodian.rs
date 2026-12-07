//! Deleting a `frames` row is a custodial act (migration 410, backlog
//! e5afc944).
//!
//! Migration 158 granted `epigraph_maintenance` DELETE on `frames`, so every
//! session on the maintenance DSN could delete any frame (and, through the
//! foreign keys' `ON DELETE CASCADE`, its BBAs, frame assignments and cached
//! beliefs) with no audit row and no named person. 410 takes the grant back
//! and moves it to `epigraph_frame_purger`, a NOLOGIN role no login can act
//! as, which owns exactly one definer,
//! `epigraph_custodial_delete_frames(actor, frames, reason, details)`. The
//! definer refuses unless `actor` holds a live `role:platform-custodian`
//! assignment, and writes one `platform.frames_deleted` row naming that
//! assignment in the delete's own transaction.
//!
//! Pinned here, on REAL NOSUPERUSER logins (`support/maintenance_login.rs`):
//!
//! * a maintenance login's bare `DELETE FROM frames` is refused (42501) and
//!   the frame survives. Before 410 it succeeded;
//! * the definer refuses a non-custodian, an ended assignment and a
//!   not-yet-begun one (CUS04), and a blank or over-long reason (22023),
//!   each with the frame kept and no audit row;
//! * a live custodian's call deletes exactly the listed frames, cascades
//!   their rows, and writes one audit row whose authoritative keys (the
//!   assignment, the actor, the reason) the caller's details cannot override;
//! * only the maintenance role may EXECUTE the definer; the application role
//!   may not, and no maintenance login can act as the owner role;
//! * 410 itself refuses a non-superuser migration login (42501) and an
//!   existing owner role that is not isolated (55000).
//!
//! Uses the non-macro `sqlx::query` forms so the offline `.sqlx/` cache is not
//! extended.

#[path = "viewer_fixture.rs"]
mod fixture;
#[path = "support/maintenance_login.rs"]
mod login;

use sqlx::PgPool;
use uuid::Uuid;

const DEFINER: &str = "public.epigraph_custodial_delete_frames(uuid, uuid[], text, jsonb)";
const OWNER: &str = "epigraph_frame_purger";
const EVENT: &str = "platform.frames_deleted";

async fn frame(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['h0','h1']::text[]) RETURNING id",
    )
    .bind(format!("frd-{}", Uuid::new_v4()))
    .fetch_one(pool)
    .await
    .expect("seed frame")
}

async fn frame_exists(pool: &PgPool, id: Uuid) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM frames WHERE id = $1)")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("frame exists")
}

async fn audit_rows(pool: &PgPool) -> Vec<(Option<Uuid>, serde_json::Value)> {
    sqlx::query_as(
        "SELECT agent_id, details FROM security_events WHERE event_type = $1 \
          ORDER BY created_at, id",
    )
    .bind(EVENT)
    .fetch_all(pool)
    .await
    .expect("audit rows")
}

/// The SQLSTATE and message of a refused statement.
fn refusal<T: std::fmt::Debug>(r: Result<T, sqlx::Error>, what: &str) -> (String, String) {
    match r {
        Ok(v) => panic!("{what}: expected a database refusal, got Ok({v:?})"),
        Err(e) => {
            let db = e
                .as_database_error()
                .unwrap_or_else(|| panic!("{what}: not a database error: {e:?}"));
            (
                db.code().map(|c| c.to_string()).unwrap_or_default(),
                db.message().to_string(),
            )
        }
    }
}

async fn call(
    on: &PgPool,
    actor: Uuid,
    frames: &[Uuid],
    reason: &str,
    details: serde_json::Value,
) -> Result<i32, sqlx::Error> {
    sqlx::query_scalar("SELECT public.epigraph_custodial_delete_frames($1, $2, $3, $4)")
        .bind(actor)
        .bind(frames)
        .bind(reason)
        .bind(details)
        .fetch_one(on)
        .await
}

/// THE DEFECT. A NOSUPERUSER maintenance login deleted a frame with a bare
/// statement under 158's grant: no custodian, no audit row. Since 410 the
/// privilege check refuses it (42501) and the frame survives.
#[sqlx::test(migrations = "../../migrations")]
async fn a_maintenance_login_cannot_delete_a_frame_directly(pool: PgPool) {
    let f = frame(&pool).await;
    let (role, m) = login::maintenance_login(&pool, "frd_direct").await;
    let r = sqlx::query("DELETE FROM frames WHERE id = $1")
        .bind(f)
        .execute(&m)
        .await
        .map(|d| d.rows_affected());
    login::drop_login(&pool, &role, m).await;
    let (code, message) = refusal(r, "a maintenance login's bare frame delete");
    assert_eq!(code, "42501", "{message}");
    assert!(
        message.contains("permission denied"),
        "the refusal is the privilege check's: {message}"
    );
    assert!(frame_exists(&pool, f).await, "the frame survives");
    let can: bool = sqlx::query_scalar(
        "SELECT has_table_privilege('epigraph_maintenance', 'public.frames', 'DELETE')",
    )
    .fetch_one(&pool)
    .await
    .expect("read the grant");
    assert!(
        !can,
        "epigraph_maintenance no longer holds DELETE on frames"
    );
}

/// Everything the definer refuses leaves the frame and writes no audit row:
/// an actor that is no custodian, a custodian whose assignment ended, one
/// whose assignment has not begun, a blank reason and a 2001-character one.
#[sqlx::test(migrations = "../../migrations")]
async fn the_custodial_delete_refuses_and_changes_nothing(pool: PgPool) {
    let f = frame(&pool).await;
    let (live, _) = fixture::seed_human_operator(&pool, "frd-live").await;
    fixture::make_custodian(&pool, live).await;
    let (plain, _) = fixture::seed_human_operator(&pool, "frd-plain").await;
    let (ended, _) = fixture::seed_human_operator(&pool, "frd-ended").await;
    let ended_assignment = fixture::make_custodian(&pool, ended).await;
    let ok: bool = sqlx::query_scalar("SELECT public.epigraph_end_role_assignment($1, 'frd end')")
        .bind(ended_assignment)
        .fetch_one(&pool)
        .await
        .expect("end the assignment");
    assert!(ok, "the assignment ended");
    let (future, _) = fixture::seed_human_operator(&pool, "frd-future").await;
    let _: Uuid = sqlx::query_scalar(
        "SELECT public.epigraph_grant_role('role:platform-custodian', $1, \
                now() + interval '1 day', NULL, $2, 'from tomorrow')",
    )
    .bind(future)
    .bind(live)
    .fetch_one(&pool)
    .await
    .expect("a future assignment");

    let (role, m) = login::maintenance_login(&pool, "frd_refuse").await;
    let mut got = Vec::new();
    for (what, actor) in [
        ("no custodian", plain),
        ("an unknown id", Uuid::new_v4()),
        ("an ended assignment", ended),
        ("an assignment not yet begun", future),
    ] {
        let r = call(&m, actor, &[f], "frd test", serde_json::json!({})).await;
        got.push((what, "CUS04", refusal(r, what)));
    }
    for (what, reason) in [
        ("a blank reason", "   ".to_string()),
        ("a 2001-character reason", "r".repeat(2001)),
    ] {
        let r = call(&m, live, &[f], &reason, serde_json::json!({})).await;
        got.push((what, "22023", refusal(r, what)));
    }
    let r = call(&m, live, &[], "frd test", serde_json::json!({})).await;
    got.push(("no frames", "22023", refusal(r, "no frames")));
    login::drop_login(&pool, &role, m).await;

    for (what, want, (code, message)) in &got {
        assert_eq!(code, want, "{what}: {message}");
    }
    assert!(
        frame_exists(&pool, f).await,
        "the frame survives every refusal"
    );
    assert!(
        audit_rows(&pool).await.is_empty(),
        "a refused delete wrote an audit row"
    );
}

/// A live custodian's call, on a NOSUPERUSER maintenance login: exactly the
/// listed frames go (an unlisted one stays), the frame's BBA goes with it
/// through the cascade, and one `platform.frames_deleted` row names the
/// assignment, the actor and the reason. Caller details are kept, but a
/// caller-supplied `assignment_id`, `actor` or `reason` is overwritten by the
/// definer's own.
#[sqlx::test(migrations = "../../migrations")]
async fn a_live_custodian_deletes_the_listed_frames_with_one_audit_row(pool: PgPool) {
    let (actor, group) = fixture::seed_human_operator(&pool, "frd-custodian").await;
    let assignment = fixture::make_custodian(&pool, actor).await;
    let f1 = frame(&pool).await;
    let f2 = frame(&pool).await;
    let keep = frame(&pool).await;
    let claim = fixture::seed_group_claim(&pool, actor, group, "frd companion claim").await;
    let bba: Uuid = sqlx::query_scalar(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses) \
         VALUES ($1, $2, $3, '{\"0\": 0.7, \"0,1\": 0.3}'::jsonb) RETURNING id",
    )
    .bind(claim)
    .bind(f1)
    .bind(actor)
    .fetch_one(&pool)
    .await
    .expect("seed a BBA on f1");

    let (role, m) = login::maintenance_login(&pool, "frd_apply").await;
    let forged = Uuid::new_v4();
    let r = call(
        &m,
        actor,
        &[f1, f2],
        "frd test reason",
        serde_json::json!({
            "tool": "frd-test",
            "assignment_id": forged,
            "actor": forged,
            "reason": "forged reason",
        }),
    )
    .await;
    login::drop_login(&pool, &role, m).await;
    let n = r.expect("a live custodian's delete");
    assert_eq!(n, 2, "both listed frames deleted");
    assert!(!frame_exists(&pool, f1).await && !frame_exists(&pool, f2).await);
    assert!(frame_exists(&pool, keep).await, "an unlisted frame stays");
    let bba_left: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM mass_functions WHERE id = $1)")
            .bind(bba)
            .fetch_one(&pool)
            .await
            .expect("read the BBA");
    assert!(!bba_left, "the frame's BBA cascades with it");

    let audit = audit_rows(&pool).await;
    assert_eq!(audit.len(), 1, "exactly one audit row: {audit:?}");
    let (agent, d) = &audit[0];
    assert_eq!(*agent, Some(actor), "the row's agent is the custodian");
    assert_eq!(d["assignment_id"], assignment.to_string(), "{d}");
    assert_eq!(d["actor"], actor.to_string(), "{d}");
    assert_eq!(d["role"], "role:platform-custodian", "{d}");
    assert_eq!(d["reason"], "frd test reason", "{d}");
    assert_eq!(d["deleted"], 2, "{d}");
    assert_eq!(d["tool"], "frd-test", "caller details are kept: {d}");
    assert!(
        d["recorded_by"]
            .as_str()
            .is_some_and(|s| s.starts_with("frd_apply")),
        "recorded_by is the login: {d}"
    );
    let mut ids: Vec<String> = d["deleted_frame_ids"]
        .as_array()
        .expect("deleted_frame_ids")
        .iter()
        .map(|v| v.as_str().expect("id").to_string())
        .collect();
    ids.sort();
    let mut want = vec![f1.to_string(), f2.to_string()];
    want.sort();
    assert_eq!(ids, want, "{d}");
}

/// Who may run the delete, and as whom. The definer is SECURITY DEFINER on
/// `pg_catalog, pg_temp`, owned by the NOLOGIN owner role, EXECUTE-able by the
/// maintenance role and not by PUBLIC or the application role. The owner role
/// alone holds DELETE on `frames` beside the application role (whose delete
/// row security keeps to its own groups, unchanged), and a maintenance login
/// cannot `SET ROLE` to it.
#[sqlx::test(migrations = "../../migrations")]
async fn the_definer_is_maintenance_only_and_its_owner_is_isolated(pool: PgPool) {
    let (owner, secdef, config): (String, bool, Vec<String>) = sqlx::query_as(
        "SELECT pg_get_userbyid(p.proowner)::text, p.prosecdef, \
                COALESCE(p.proconfig, '{}') \
           FROM pg_proc p WHERE p.oid = to_regprocedure($1)",
    )
    .bind(DEFINER)
    .fetch_one(&pool)
    .await
    .expect("the definer exists");
    assert_eq!(owner, OWNER);
    assert!(secdef, "SECURITY DEFINER");
    assert_eq!(config, vec!["search_path=pg_catalog, pg_temp".to_string()]);

    for (grantee, want) in [
        ("epigraph_maintenance", true),
        ("epigraph_app", false),
        ("public", false),
    ] {
        let can: bool = sqlx::query_scalar(
            "SELECT CASE WHEN $1 = 'public' \
                         THEN EXISTS (SELECT 1 FROM pg_proc p, aclexplode(p.proacl) a \
                                       WHERE p.oid = to_regprocedure($2) \
                                         AND a.grantee = 0 AND a.privilege_type = 'EXECUTE') \
                              OR (SELECT p.proacl IS NULL FROM pg_proc p \
                                   WHERE p.oid = to_regprocedure($2)) \
                         ELSE has_function_privilege($1, $2, 'EXECUTE') END",
        )
        .bind(grantee)
        .bind(DEFINER)
        .fetch_one(&pool)
        .await
        .expect("read EXECUTE");
        assert_eq!(can, want, "{grantee} EXECUTE on the definer");
    }

    let (login_ok, sup, bypass, member_of_maint): (bool, bool, bool, bool) = sqlx::query_as(
        "SELECT r.rolcanlogin, r.rolsuper, r.rolbypassrls, \
                pg_has_role(r.oid, 'epigraph_maintenance', 'USAGE') \
           FROM pg_roles r WHERE r.rolname = $1",
    )
    .bind(OWNER)
    .fetch_one(&pool)
    .await
    .expect("the owner role exists");
    assert!(
        !login_ok && !sup && !bypass,
        "NOLOGIN NOSUPERUSER NOBYPASSRLS"
    );
    assert!(member_of_maint, "a member of epigraph_maintenance");
    let owner_deletes: bool =
        sqlx::query_scalar("SELECT has_table_privilege($1, 'public.frames', 'DELETE')")
            .bind(OWNER)
            .fetch_one(&pool)
            .await
            .expect("read the owner's grant");
    assert!(owner_deletes, "the owner role holds DELETE on frames");

    let (role, m) = login::maintenance_login(&pool, "frd_setrole").await;
    let r = sqlx::query(&format!("SET ROLE {OWNER}")).execute(&m).await;
    login::drop_login(&pool, &role, m).await;
    let (code, message) = refusal(r, "a maintenance login's SET ROLE to the owner");
    assert_eq!(code, "42501", "{message}");

    let (role, a) = login::app_login(&pool, "frd_app").await;
    let r = call(
        &a,
        Uuid::new_v4(),
        &[Uuid::new_v4()],
        "x",
        serde_json::json!({}),
    )
    .await;
    login::drop_login(&pool, &role, a).await;
    let (code, message) = refusal(r, "an application login's call");
    assert_eq!(code, "42501", "{message}");
}

const MIGRATION_410: &str = include_str!("../../../migrations/410_custodial_frame_delete.sql");

/// Replays 410's file in a transaction on `pool` after `stage`, then rolls
/// back (roles are cluster-wide; nothing staged here is ever committed).
async fn replay_410_after(pool: &PgPool, stage: &[String]) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await.expect("begin");
    for s in stage {
        sqlx::query(s).execute(&mut *tx).await.expect("stage");
    }
    let r = sqlx::raw_sql(MIGRATION_410)
        .execute(&mut *tx)
        .await
        .map(|_| ());
    tx.rollback().await.expect("rollback: nothing is committed");
    r
}

/// 410's own refusals (review of backlog e5afc944): replayed over a
/// migration login that is not a superuser it refuses 42501 (it would
/// otherwise record 410 with 158's grant standing, or an owner it could not
/// isolate); over an existing owner role that a non-superuser is a member of,
/// or that can LOGIN, it refuses 55000 naming the fault. CONTROL: replayed
/// over the clean database it applies (the file is re-runnable).
#[sqlx::test(migrations = "../../migrations")]
async fn the_migration_refuses_a_non_superuser_migrator_or_an_unisolated_owner(pool: PgPool) {
    let tag = Uuid::new_v4().simple().to_string();

    replay_410_after(&pool, &[])
        .await
        .expect("CONTROL: 410 replays over the clean database");

    let migrator = format!("t_frd_mig_{tag}");
    let (code, message) = refusal(
        replay_410_after(
            &pool,
            &[
                format!("CREATE ROLE {migrator} NOLOGIN NOSUPERUSER CREATEROLE"),
                format!("SET LOCAL ROLE {migrator}"),
            ],
        )
        .await,
        "410 on a non-superuser migration login",
    );
    assert_eq!(code, "42501", "{message}");
    assert!(
        message.contains("410 refuses") && message.contains("is not a superuser"),
        "{message}"
    );

    let member = format!("t_frd_mem_{tag}");
    let (code, message) = refusal(
        replay_410_after(
            &pool,
            &[format!("CREATE ROLE {member} NOLOGIN IN ROLE {OWNER}")],
        )
        .await,
        "410 over an owner role a non-superuser is a member of",
    );
    assert_eq!(code, "55000", "{message}");
    assert!(
        message.contains("is not isolated")
            && message.contains(&format!("{member} is a member of {OWNER}")),
        "{message}"
    );

    let (code, message) = refusal(
        replay_410_after(&pool, &[format!("ALTER ROLE {OWNER} LOGIN")]).await,
        "410 over an owner role that can LOGIN",
    );
    assert_eq!(code, "55000", "{message}");
    assert!(message.contains(&format!("{OWNER} can LOGIN")), "{message}");
}
