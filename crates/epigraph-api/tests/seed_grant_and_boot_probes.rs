//! Migration 216 (backlog 0512ca33) on the API side: the two boot posture
//! probes, EXECUTED, and `epigraph-migrate`'s test-harness seed grant.
//!
//! # The probes
//!
//! `AppState::probe_rls_posture` and `AppState::warn_on_privileged_connection`
//! are composed at runtime around
//! `epigraph_db::repos::seed_posture::SESSION_IS_SEED_SQL`, and the only
//! caller of either at boot is `boot::check_db_posture` (through their
//! `*_on(pool)` forms), which `bin/server.rs` calls.
//! `seed_escape_explicit_membership.rs::the_boot_probe_asks_the_seed_question_the_triggers_ask`
//! tests the EXPRESSION; this runs the two statements that embed it (column
//! order, tuple decode, the `$1` bind). That matters in one direction:
//! `assert_rls_posture` treats a failure to READ the posture as a logged
//! error, not a refusal, so a statement that no longer parsed would silently
//! switch off the armed boot refusals.
//!
//! On the harness connection (a superuser with BYPASSRLS that holds the seed
//! grant) the old `pg_has_role` question and 216's explicit-grant question
//! both answer true, so that test cannot tell them apart. The two
//! `..._as_a_superuser_with_no_grant` tests run the same two methods on a
//! pool whose every connection is a throwaway SUPERUSER holding no grant,
//! where the questions differ: 074's says "seed", 216's says "not a seed".
//! Putting `pg_has_role(session_user, 'epigraph_seed', 'MEMBER')` back into
//! either probe turns its test red (checked by that revert).
//!
//! # The grant
//!
//! Since 216 the superuser harness needs an explicit grant of
//! `epigraph_seed`; `epigraph-migrate` issues it when
//! `EPIGRAPH_MIGRATE_GRANT_SEED_TO_SELF` is set. The test runs the grant as a
//! throwaway superuser created inside a transaction that is rolled back, so
//! the cluster is left exactly as it was (roles and grants are cluster-wide).

use epigraph_api::{ApiConfig, AppState};
use sqlx::{Executor, PgPool};
use tracing_test::traced_test;

#[sqlx::test(migrations = "../../migrations")]
async fn the_boot_posture_probes_execute_and_report_the_trigger_seed_answer(pool: PgPool) {
    let state = AppState::with_db(pool.clone(), ApiConfig::default()).with_dev_jwt_fallback();

    let posture = state.probe_rls_posture().await.expect(
        "probe_rls_posture must execute at head. A failure here at boot is logged, not \
         refused, so a malformed statement would silently disarm every armed boot refusal",
    );
    state
        .warn_on_privileged_connection()
        .await
        .expect("warn_on_privileged_connection must execute at head");

    let (current_user, is_super, bypass, is_seed): (String, bool, bool, bool) = sqlx::query_as(
        "SELECT current_user::text, \
                (SELECT rolsuper FROM pg_roles WHERE rolname = session_user), \
                (SELECT rolbypassrls FROM pg_roles WHERE rolname = session_user), \
                public.epigraph_session_is_seed()",
    )
    .fetch_one(&pool)
    .await
    .expect("read the session's own facts");

    assert_eq!(posture.current_user, current_user);
    assert_eq!(posture.is_superuser, is_super);
    assert_eq!(posture.has_bypassrls, bypass);
    assert_eq!(
        posture.is_seed_member, is_seed,
        "the boot probe's seed column must be what epigraph_session_is_seed() says, the \
         question the *_require_tenancy triggers ask since migration 216"
    );
    assert!(
        posture.protected_count > 0 && posture.forced_count == posture.protected_count,
        "at head every protected relation is FORCEd: {posture:?}"
    );
}

/// A superuser with no grant is not a seed (216); after
/// `grant_seed_to_session_user` it is, the grant names that role, and a
/// second call is a harmless no-op.
#[sqlx::test(migrations = "../../migrations")]
async fn the_harness_seed_grant_makes_the_migrating_role_an_explicit_seed(pool: PgPool) {
    const ROLE: &str = "seedg_harness_superuser";
    let mut tx = pool.begin().await.expect("begin");
    tx.execute(format!("CREATE ROLE {ROLE} NOLOGIN SUPERUSER").as_str())
        .await
        .unwrap_or_else(|e| {
            panic!(
                "CREATE ROLE {ROLE}: {e}. If it already exists it was committed by something \
                 else: DROP ROLE {ROLE}"
            )
        });
    tx.execute(format!("SET SESSION AUTHORIZATION {ROLE}").as_str())
        .await
        .expect("become the throwaway superuser");

    let before: bool = sqlx::query_scalar("SELECT public.epigraph_session_is_seed()")
        .fetch_one(&mut *tx)
        .await
        .expect("seed probe before");
    assert!(
        !before,
        "precondition: a superuser with no grant is not a seed since migration 216"
    );

    let who = epigraph_api::migrate::grant_seed_to_session_user(&mut tx)
        .await
        .expect("the grant must succeed for a superuser");
    assert_eq!(who.as_deref(), Some(ROLE));
    let after: bool = sqlx::query_scalar("SELECT public.epigraph_session_is_seed()")
        .fetch_one(&mut *tx)
        .await
        .expect("seed probe after");
    assert!(
        after,
        "after the grant {ROLE} must take the seed escape hatch"
    );

    let again = epigraph_api::migrate::grant_seed_to_session_user(&mut tx)
        .await
        .expect("granting a role already held is a NOTICE, not an error");
    assert_eq!(again.as_deref(), Some(ROLE));

    tx.execute("RESET SESSION AUTHORIZATION")
        .await
        .expect("reset");
    tx.rollback()
        .await
        .expect("rollback removes the role and its grant");
}

/// A committed throwaway `NOLOGIN SUPERUSER` role holding no grant of
/// `epigraph_seed`, and a pool whose every connection has become it.
///
/// The role has to be COMMITTED (the probes run on pool connections, not in
/// one transaction), and roles are cluster-wide, so the name is unique per
/// call and [`drop_superuser`] removes it. A panic before that leaves one
/// NOLOGIN role that owns nothing.
async fn ungranted_superuser_pool(pool: &PgPool) -> (String, PgPool) {
    let role = format!("seedp_{}", uuid::Uuid::new_v4().simple());
    pool.execute(format!("CREATE ROLE {role} NOLOGIN SUPERUSER").as_str())
        .await
        .expect("create the throwaway superuser");
    let set = format!("SET SESSION AUTHORIZATION {role}");
    let as_role = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .after_connect(move |conn, _meta| {
            let set = set.clone();
            Box::pin(async move {
                conn.execute(set.as_str()).await?;
                Ok(())
            })
        })
        .connect_with((*pool.connect_options()).clone())
        .await
        .expect("a pool whose connections are the throwaway superuser");
    (role, as_role)
}

async fn drop_superuser(pool: &PgPool, as_role: PgPool, role: &str) {
    as_role.close().await;
    pool.execute(format!("DROP ROLE {role}").as_str())
        .await
        .expect("drop the throwaway superuser");
}

/// `probe_rls_posture`, run as a superuser with no grant: since 216 that
/// session is NOT a seed, and the probe must say so. Before this test the
/// probe could ask 074's `pg_has_role` again and stay green.
#[sqlx::test(migrations = "../../migrations")]
async fn the_rls_posture_probe_reports_no_seed_as_a_superuser_with_no_grant(pool: PgPool) {
    let (role, as_role) = ungranted_superuser_pool(&pool).await;
    let state = AppState::with_db(as_role.clone(), ApiConfig::default()).with_dev_jwt_fallback();

    let facts: (String, bool, bool) = sqlx::query_as(
        "SELECT session_user::text, \
                (SELECT rolsuper FROM pg_roles WHERE rolname = session_user), \
                public.epigraph_session_is_seed()",
    )
    .fetch_one(&as_role)
    .await
    .expect("read the throwaway session's facts");
    let posture = state.probe_rls_posture().await;
    drop_superuser(&pool, as_role, &role).await;

    assert_eq!(
        facts,
        (role.clone(), true, false),
        "precondition: the pool's session is the throwaway superuser, and 216's question \
         says it is not a seed"
    );
    let posture = posture.expect("probe_rls_posture must execute as a superuser");
    assert!(posture.is_superuser, "{posture:?}");
    assert!(
        !posture.is_seed_member,
        "a superuser holding no grant of epigraph_seed does NOT take the escape hatch since \
         migration 216, so the boot probe must not report it as a seed member (074's \
         pg_has_role question would): {posture:?}"
    );
}

/// `warn_on_privileged_connection`, run as a superuser with no grant: it must
/// log the "no grant, undeclared writes raise 23502" warning, and NOT the
/// "can take the escape hatch, writes are STAMPED" one, which would be false.
/// The method's findings are observable only as tracing events.
#[traced_test]
#[sqlx::test(migrations = "../../migrations")]
async fn the_privileged_connection_warning_is_the_no_grant_one_as_a_superuser_with_no_grant(
    pool: PgPool,
) {
    let (role, as_role) = ungranted_superuser_pool(&pool).await;
    let state = AppState::with_db(as_role.clone(), ApiConfig::default()).with_dev_jwt_fallback();

    let result = state.warn_on_privileged_connection().await;
    drop_superuser(&pool, as_role, &role).await;

    result.expect("warn_on_privileged_connection must execute as a superuser");
    assert!(
        logs_contain("connected as a SUPERUSER that holds no grant of epigraph_seed"),
        "the no-grant superuser warning must be logged since migration 216"
    );
    assert!(
        !logs_contain("can take migration 074's epigraph_seed escape hatch"),
        "a superuser with no grant must not be told its undeclared writes are stamped onto \
         the seed group: since 216 they raise 23502"
    );
}
