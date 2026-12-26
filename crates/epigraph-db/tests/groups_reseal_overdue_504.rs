//! Migration 504's instance count, `public.epigraph_groups_reseal_overdue()`,
//! the number behind the `epigraph_groups_reseal_required` gauge.
//!
//! Pinned here:
//!
//! * the catalog shape: SECURITY DEFINER, STABLE, owned by
//!   `epigraph_maintenance`, path `pg_catalog, pg_temp`, `TimeZone` UTC,
//!   EXECUTE for the application role and not PUBLIC, one `bigint` out and NO
//!   argument;
//! * on the unstamped application role it counts the groups whose mark is
//!   more than seven days old, on each side of that boundary;
//! * the boundary is the same instant, to the microsecond, in every session
//!   time zone;
//! * the migration bounds its lock wait;
//! * the undo runbook drops it and is idempotent, and a re-apply restores the
//!   whole catalog contract.
//!
//! What the gauge shows, a failed or partial count included, is
//! `epigraph-api/tests/tenancy_gauge.rs`.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::GroupRepository;
use sqlx::PgPool;
use uuid::Uuid;

const DEFINER: &str = "public.epigraph_groups_reseal_overdue()";

async fn assert_catalog_shape(pool: &PgPool, when: &str) {
    let (secdef, owner, volatile, config, result, arguments): (
        bool,
        String,
        String,
        Option<Vec<String>>,
        String,
        String,
    ) = sqlx::query_as(
        "SELECT p.prosecdef, pg_get_userbyid(p.proowner)::text, p.provolatile::text, \
                p.proconfig, pg_get_function_result(p.oid), pg_get_function_arguments(p.oid) \
           FROM pg_proc p WHERE p.oid = $1::regprocedure",
    )
    .bind(DEFINER)
    .fetch_one(pool)
    .await
    .expect("the definer exists");
    assert!(secdef, "{when}: SECURITY DEFINER");
    assert_eq!(owner, "epigraph_maintenance", "{when}: owner");
    assert_eq!(volatile, "s", "{when}: STABLE");
    assert_eq!(
        config.unwrap_or_default(),
        vec![
            "search_path=pg_catalog, pg_temp".to_string(),
            "TimeZone=UTC".to_string()
        ],
        "{when}: pinned settings"
    );
    assert_eq!(
        (result.as_str(), arguments.as_str()),
        ("bigint", ""),
        "{when}: one number out, no argument in"
    );
    for (role, expected) in [("public", false), ("epigraph_app", true)] {
        let can: bool =
            sqlx::query_scalar("SELECT has_function_privilege($1, $2::regprocedure, 'EXECUTE')")
                .bind(role)
                .bind(DEFINER)
                .fetch_one(pool)
                .await
                .expect("has_function_privilege");
        assert_eq!(can, expected, "{when}: EXECUTE for {role}");
    }
}

/// Mark a new group `age` (an interval) ago.
async fn marked_group(pool: &PgPool, label: &str, age: &str) -> Uuid {
    let (_, group) = fixture::seed_agent_with_group(pool, label).await;
    sqlx::query("UPDATE groups SET reseal_required_at = now() - $2::interval WHERE id = $1")
        .bind(group)
        .bind(age)
        .execute(pool)
        .await
        .expect("mark the group");
    group
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_definer_is_maintenance_owned_pinned_and_takes_no_argument(pool: PgPool) {
    assert_catalog_shape(&pool, "after migrate").await;
}

/// The seven days, from both sides, over groups of different agents, asked by
/// the unstamped application role.
#[sqlx::test(migrations = "../../migrations")]
async fn it_counts_the_marks_of_every_group_older_than_seven_days(pool: PgPool) {
    let app = fixture::downgraded_pool(&pool, "epigraph_app").await;
    let who: String = sqlx::query_scalar("SELECT session_user::text")
        .fetch_one(&app)
        .await
        .expect("session_user");
    assert_eq!(who, "epigraph_app", "CALIBRATION: the application role");

    fixture::seed_agent_with_group(&pool, "unmarked").await;
    marked_group(&pool, "inside", "6 days 23 hours").await;
    assert_eq!(
        GroupRepository::count_reseal_overdue(&app)
            .await
            .expect("count"),
        Some(0),
        "a mark inside the seven days is not overdue; no mark is no debt"
    );

    marked_group(&pool, "just-outside", "7 days 1 hour").await;
    marked_group(&pool, "long-ago", "400 days").await;
    assert_eq!(
        GroupRepository::count_reseal_overdue(&app)
            .await
            .expect("count"),
        Some(2),
        "every group past the seven days is counted"
    );
}

/// The count, as the application role, with `zone` as the session's time zone.
async fn count_in_zone(tx: &mut sqlx::PgConnection, zone: &str) -> Option<i64> {
    sqlx::query("SELECT set_config('TimeZone', $1, true)")
        .bind(zone)
        .execute(&mut *tx)
        .await
        .unwrap_or_else(|e| panic!("set the time zone {zone}: {e}"));
    sqlx::raw_sql("SET LOCAL ROLE epigraph_app")
        .execute(&mut *tx)
        .await
        .expect("become the application role");
    let n = sqlx::query_scalar("SELECT public.epigraph_groups_reseal_overdue()")
        .fetch_one(&mut *tx)
        .await
        .expect("count");
    sqlx::raw_sql("RESET ROLE")
        .execute(&mut *tx)
        .await
        .expect("reset the role");
    n
}

/// The window is 168 elapsed hours whatever the session's settings: a mark of
/// exactly that age is not overdue and one a microsecond older is, in every
/// time zone, a zone whose clock changed during the week included.
///
/// One transaction, so `now()` is one instant for the marks and the counts.
#[sqlx::test(migrations = "../../migrations")]
async fn the_window_does_not_depend_on_session_settings(pool: PgPool) {
    let (_, group) = fixture::seed_agent_with_group(&pool, "boundary").await;
    let mut tx = pool.begin().await.expect("begin");

    // Two zones whose offset changed by a day three days ago, one each way.
    let changed: i32 = sqlx::query_scalar(
        "SELECT LEAST(365, extract(doy FROM (now() AT TIME ZONE 'UTC') - interval '3 days'))::int",
    )
    .fetch_one(&mut *tx)
    .await
    .expect("day of the change");
    let back = (changed + 181) % 365 + 1;
    let clock_changes = [
        format!("AAA0BBB24,J{changed}/0,J{back}/0"),
        format!("AAA0BBB-24,J{changed}/0,J{back}/0"),
    ];
    for zone in &clock_changes {
        sqlx::query("SELECT set_config('TimeZone', $1, true)")
            .bind(zone)
            .execute(&mut *tx)
            .await
            .expect("set the time zone");
        let differs: bool =
            sqlx::query_scalar("SELECT now() - interval '7 days' <> now() - interval '168 hours'")
                .fetch_one(&mut *tx)
                .await
                .expect("compare");
        assert!(
            differs,
            "CALIBRATION: the clock changed during the week in {zone}"
        );
    }

    let zones: Vec<&str> = [
        "UTC",
        "America/Los_Angeles",
        "Asia/Kathmandu",
        "Pacific/Kiritimati",
        "Etc/GMT+12",
    ]
    .into_iter()
    .chain(clock_changes.iter().map(String::as_str))
    .collect();
    for (age, expected) in [("168 hours", 0), ("168 hours 1 microsecond", 1)] {
        sqlx::query("UPDATE groups SET reseal_required_at = now() - $2::interval WHERE id = $1")
            .bind(group)
            .bind(age)
            .execute(&mut *tx)
            .await
            .expect("mark the group");
        for zone in &zones {
            assert_eq!(
                count_in_zone(&mut tx, zone).await,
                Some(expected),
                "a mark {age} old, session time zone {zone}"
            );
        }
    }
}

/// Applying 504 waits at most three seconds for a lock, in its own
/// transaction only.
#[sqlx::test(migrations = "../../migrations")]
async fn applying_498_bounds_its_lock_wait(pool: PgPool) {
    let setting = "SELECT current_setting('lock_timeout')";
    let mut conn = pool.acquire().await.expect("connection");
    let before: String = sqlx::query_scalar(setting)
        .fetch_one(&mut *conn)
        .await
        .expect("lock_timeout");
    assert_ne!(before, "3s", "CALIBRATION: not the connection's own value");

    let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
    sqlx::raw_sql(include_str!(
        "../../../migrations/504_groups_reseal_overdue_count.sql"
    ))
    .execute(&mut *tx)
    .await
    .expect("504 re-applies over itself");
    let during: String = sqlx::query_scalar(setting)
        .fetch_one(&mut *tx)
        .await
        .expect("lock_timeout");
    assert_eq!(during, "3s", "the migration bounds its lock wait");
    tx.commit().await.expect("commit");

    let after: String = sqlx::query_scalar(setting)
        .fetch_one(&mut *conn)
        .await
        .expect("lock_timeout");
    assert_eq!(after, before, "the bound ends with the migration");
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_undo_drops_the_definer_is_idempotent_and_498_re_applies(pool: PgPool) {
    const UNDO: &str = include_str!("../../../docs/runbooks/504-undo.sql");
    assert_catalog_shape(&pool, "CALIBRATION: 504 is applied").await;
    for run in 1..=2 {
        sqlx::raw_sql(UNDO)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("undo run {run}: {e}"));
        let exists: bool = sqlx::query_scalar("SELECT to_regprocedure($1) IS NOT NULL")
            .bind(DEFINER)
            .fetch_one(&pool)
            .await
            .expect("regprocedure");
        assert!(!exists, "run {run}: the definer is gone");
    }
    sqlx::raw_sql(include_str!(
        "../../../migrations/504_groups_reseal_overdue_count.sql"
    ))
    .execute(&pool)
    .await
    .expect("504 re-applies after the undo");
    assert_catalog_shape(&pool, "after undo and re-apply").await;
}
