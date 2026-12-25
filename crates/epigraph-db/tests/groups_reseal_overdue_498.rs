//! Migration 498's instance count, `public.epigraph_groups_reseal_overdue()`,
//! the number behind the `epigraph_groups_reseal_required` gauge.
//!
//! Pinned here:
//!
//! * the catalog shape: SECURITY DEFINER, STABLE, owned by
//!   `epigraph_maintenance`, path `pg_catalog, pg_temp`, EXECUTE for the
//!   application role and not PUBLIC, one `bigint` out and NO argument (a
//!   caller-chosen window would date a single group's mark);
//! * on the unstamped application role it counts the groups whose mark is
//!   more than seven days old, on each side of that boundary;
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
        vec!["search_path=pg_catalog, pg_temp".to_string()],
        "{when}: pinned path"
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

#[sqlx::test(migrations = "../../migrations")]
async fn the_undo_drops_the_definer_is_idempotent_and_498_re_applies(pool: PgPool) {
    const UNDO: &str = include_str!("../../../docs/runbooks/498-undo.sql");
    assert_catalog_shape(&pool, "CALIBRATION: 498 is applied").await;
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
        "../../../migrations/498_groups_reseal_overdue_count.sql"
    ))
    .execute(&pool)
    .await
    .expect("498 re-applies after the undo");
    assert_catalog_shape(&pool, "after undo and re-apply").await;
}
