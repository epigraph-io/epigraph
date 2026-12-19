//! Migration 427's `epigraph_group_member_roster(group)` (backlog a73da110):
//! the LIVE members of one group, direct and role-derived, with their roles,
//! answered only to a session whose principal is a live member of the group.
//!
//! Every gate arm is driven on the APPLICATION ROLE through the production
//! stamp (`Viewer::resolve`, then `ScopedPool::read_as` on a downgraded
//! `epigraph_app` pool). The harness superuser passes the gate through its
//! `rolsuper` arm, so a gate test on that pool would pass with no gate at all.
//!
//! The team most tests use (`team`) is a verb-made team group (164) with:
//!
//! * `owner`, its admin, a registered human (a direct member);
//! * `writer`, a registered human with a `writer` row;
//! * `lapsed`, a human with an unrevoked `writer` row whose registration has
//!   been revoked, so the row no longer counts (164);
//! * `derived`, a registered human with NO row, a `writer` only through a
//!   live assignment of a role bound to the group with `include_agents` (165);
//! * `derived_agent`, an agent live-linked to `derived`, so a `writer`
//!   through the same binding (165 arm 2);
//! * `owner_agent`, an agent live-linked to `owner`: it reads its human's
//!   team (234) but is no member of it.

#[path = "viewer_fixture.rs"]
mod fixture;

use chrono::{DateTime, Utc};
use epigraph_db::{AgentRepository, ScopedPool, SessionGucMode, Viewer};
use sqlx::PgPool;
use uuid::Uuid;

const ROLE: &str = "role:group-member-roster-test";

type Row = (Uuid, String, String, Option<DateTime<Utc>>);

struct Team {
    group: Uuid,
    owner: Uuid,
    writer: Uuid,
    lapsed: Uuid,
    derived: Uuid,
    derived_agent: Uuid,
    owner_agent: Uuid,
    binding: Uuid,
    assignment: Uuid,
}

/// An agent LIVE-linked to `operator` through 107's real link.
async fn operated(pool: &PgPool, operator: Uuid, label: &str) -> Uuid {
    let (agent, _) = fixture::seed_agent_with_group(pool, label).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let out = AgentRepository::link_operator(&mut conn, agent, operator)
        .await
        .expect("link the agent");
    assert!(out.link_live, "PREMISE: a live link: {out:?}");
    agent
}

async fn team(pool: &PgPool, name: &str) -> Team {
    let (owner, _) = fixture::seed_human_operator(pool, &format!("{name}-owner")).await;
    let (writer, _) = fixture::seed_human_operator(pool, &format!("{name}-writer")).await;
    let (lapsed, _) = fixture::seed_human_operator(pool, &format!("{name}-lapsed")).await;
    let (derived, _) = fixture::seed_human_operator(pool, &format!("{name}-derived")).await;
    let group = fixture::verb_team_group(pool, &format!("Synthetic {name} Team"), owner).await;
    fixture::verb_team_group_add(pool, group, writer, "writer").await;
    fixture::verb_team_group_add(pool, group, lapsed, "writer").await;
    let binding = fixture::bind_new_role_to_group(pool, ROLE, group, "writer", true).await;
    let assignment = fixture::grant_role_now(pool, ROLE, derived).await;
    let derived_agent = operated(pool, derived, &format!("{name}-derived-agent")).await;
    let owner_agent = operated(pool, owner, &format!("{name}-owner-agent")).await;
    fixture::revoke_human_operator(pool, lapsed).await;
    assert!(
        fixture::has_unrevoked_row(pool, group, lapsed).await,
        "PREMISE: the lapsed row is still unrevoked"
    );
    for (who, a) in [("derived", derived), ("derived agent", derived_agent)] {
        assert!(
            !fixture::has_unrevoked_row(pool, group, a).await,
            "PREMISE: the {who} member holds no row"
        );
    }
    Team {
        group,
        owner,
        writer,
        lapsed,
        derived,
        derived_agent,
        owner_agent,
        binding,
        assignment,
    }
}

async fn app_scoped(pool: &PgPool) -> ScopedPool {
    ScopedPool::connect_downgraded_for_tests(
        &fixture::database_url_for(pool).await,
        SessionGucMode::Session,
        "epigraph_app",
    )
    .await
    .expect("app-role ScopedPool")
}

const ROSTER_SQL: &str =
    "SELECT agent_id, role, source, since FROM public.epigraph_group_member_roster($1)";

/// The roster of `group` as `as_agent` reads it on the application role,
/// stamped from `as_agent`'s freshly resolved viewer.
async fn roster_as(pool: &PgPool, scoped: &ScopedPool, as_agent: Uuid, group: Uuid) -> Vec<Row> {
    let viewer = Viewer::resolve(pool, as_agent).await.expect("resolve");
    let mut read = scoped.read_as(&viewer).await.expect("read_as");
    sqlx::query_as(ROSTER_SQL)
        .bind(group)
        .fetch_all(&mut *read)
        .await
        .expect("the roster answers")
}

/// `(agent, role, source)` of each row, the `since` dropped.
fn shape(rows: &[Row]) -> Vec<(Uuid, String, String)> {
    rows.iter()
        .map(|(a, r, s, _)| (*a, r.clone(), s.clone()))
        .collect()
}

fn sorted(mut v: Vec<(Uuid, String, String)>) -> Vec<(Uuid, String, String)> {
    v.sort();
    v
}

fn want(t: &Team) -> Vec<(Uuid, String, String)> {
    sorted(vec![
        (t.owner, "admin".into(), "direct".into()),
        (t.writer, "writer".into(), "direct".into()),
        (t.derived, "writer".into(), "role-derived".into()),
        (t.derived_agent, "writer".into(), "role-derived".into()),
    ])
}

/// Every live member, direct or derived, reads the same roster: the two
/// direct rows with their stored roles and the two role-derived writers (the
/// holder and its live-linked agent), never the lapsed row. Each row carries
/// a `since`. Red before 427 (no such function) and red if the derived arm
/// is dropped (a derived member then sees only the direct rows) or if the
/// direct arm reads raw `revoked_at IS NULL` rows (the lapsed row appears).
#[sqlx::test(migrations = "../../migrations")]
async fn every_live_member_reads_the_direct_and_derived_roster(pool: PgPool) {
    let t = team(&pool, "member").await;
    let scoped = app_scoped(&pool).await;
    for (who, as_agent) in [
        ("the admin", t.owner),
        ("a direct writer", t.writer),
        ("a role-derived holder", t.derived),
        ("a role-derived agent", t.derived_agent),
    ] {
        let rows = roster_as(&pool, &scoped, as_agent, t.group).await;
        assert_eq!(sorted(shape(&rows)), want(&t), "{who}: the live roster");
        assert!(
            rows.iter().all(|r| r.3.is_some()),
            "{who}: every row has a since: {rows:?}"
        );
        assert!(
            rows.iter().all(|r| r.0 != t.lapsed),
            "{who}: the lapsed row is not listed"
        );
    }
}

/// Nobody but a live member reads the roster, and every refusal is the same
/// empty answer an id that names no group gets: a stranger, the lapsed member
/// (its row is unrevoked), a member of ANOTHER group, a member asking about
/// another group, an agent that only reads its human's team (234), a
/// principal-only stamp (even the admin's), and an unstamped application
/// session. A maintenance session reads it whole.
#[sqlx::test(migrations = "../../migrations")]
async fn anyone_but_a_live_member_reads_no_roster(pool: PgPool) {
    let t = team(&pool, "outside").await;
    let (other_owner, _) = fixture::seed_human_operator(&pool, "outside-other").await;
    let other = fixture::verb_team_group(&pool, "Synthetic Other Team", other_owner).await;
    let (stranger, _) = fixture::seed_human_operator(&pool, "outside-stranger").await;
    let scoped = app_scoped(&pool).await;

    assert_eq!(
        roster_as(&pool, &scoped, t.owner, t.group).await.len(),
        4,
        "POSITIVE CONTROL: the owner reads it"
    );

    // The linked agent's resolved stamp holds the team (234's operator arm),
    // so its refusal below is the live-membership conjunct's, not the stamp's.
    let owner_agent_viewer = Viewer::resolve(&pool, t.owner_agent)
        .await
        .expect("resolve");
    assert!(
        owner_agent_viewer
            .group_bind()
            .is_some_and(|g| g.contains(&t.group)),
        "PREMISE: the owner's linked agent's stamp holds the team"
    );

    for (who, as_agent, group) in [
        ("a stranger", stranger, t.group),
        ("the lapsed member", t.lapsed, t.group),
        ("a member of another group", other_owner, t.group),
        ("a member asking for another group", t.owner, other),
        (
            "an agent that reads its human's team",
            t.owner_agent,
            t.group,
        ),
        ("a member asking for no group", t.owner, Uuid::new_v4()),
    ] {
        let rows = roster_as(&pool, &scoped, as_agent, group).await;
        assert!(rows.is_empty(), "{who}: no roster, got {rows:?}");
    }

    let (group, owner) = (t.group, t.owner);
    let n: i64 = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        sqlx::query("SELECT set_config('epigraph.principal_id', $1, false)")
            .bind(owner.to_string())
            .execute(&mut *conn)
            .await
            .expect("stamp the principal only");
        let n: i64 =
            sqlx::query_scalar("SELECT count(*) FROM public.epigraph_group_member_roster($1)")
                .bind(group)
                .fetch_one(&mut *conn)
                .await
                .expect("the roster answers");
        sqlx::query("SELECT set_config('epigraph.principal_id', '', false)")
            .execute(&mut *conn)
            .await
            .expect("clear");
        (conn, n)
    })
    .await;
    assert_eq!(n, 0, "a principal-only stamp (the admin's) reads no roster");

    let n: i64 = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        let n: i64 =
            sqlx::query_scalar("SELECT count(*) FROM public.epigraph_group_member_roster($1)")
                .bind(group)
                .fetch_one(&mut *conn)
                .await
                .expect("the roster answers");
        (conn, n)
    })
    .await;
    assert_eq!(n, 0, "an unstamped application session reads no roster");

    let n: i64 = fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        let n: i64 =
            sqlx::query_scalar("SELECT count(*) FROM public.epigraph_group_member_roster($1)")
                .bind(group)
                .fetch_one(&mut *conn)
                .await
                .expect("the roster answers");
        (conn, n)
    })
    .await;
    assert_eq!(n, 4, "a maintenance session reads the live roster");
}

/// The stamp alone does not open the gate: an application session that stamps
/// the team into a STRANGER's group set (what a DSN holder can forge, and what
/// row security then accepts for the explicit rows) still reads no roster,
/// because the stamped principal is no live member. Red if the gate keys on
/// the stamp alone (273's gate).
#[sqlx::test(migrations = "../../migrations")]
async fn a_stamped_group_set_without_live_membership_reads_no_roster(pool: PgPool) {
    let t = team(&pool, "forged").await;
    let (stranger, _) = fixture::seed_human_operator(&pool, "forged-stranger").await;
    let group = t.group;
    let rows: (i64, i64) = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        sqlx::query(
            "SELECT set_config('epigraph.principal_id', $1, false), \
                    set_config('epigraph.group_ids', $2, false)",
        )
        .bind(stranger.to_string())
        .bind(group.to_string())
        .execute(&mut *conn)
        .await
        .expect("forge the stamp");
        let explicit: i64 =
            sqlx::query_scalar("SELECT count(*) FROM public.epigraph_group_live_roster($1)")
                .bind(group)
                .fetch_one(&mut *conn)
                .await
                .expect("273 answers");
        let n: i64 =
            sqlx::query_scalar("SELECT count(*) FROM public.epigraph_group_member_roster($1)")
                .bind(group)
                .fetch_one(&mut *conn)
                .await
                .expect("the roster answers");
        sqlx::query(
            "SELECT set_config('epigraph.principal_id', '', false), \
                    set_config('epigraph.group_ids', '', false)",
        )
        .execute(&mut *conn)
        .await
        .expect("clear");
        (conn, (explicit, n))
    })
    .await;
    assert_eq!(
        rows.0, 2,
        "CALIBRATION: the forged stamp opens 273's stamp-keyed gate (owner, writer)"
    );
    assert_eq!(rows.1, 0, "the forged stamp alone reads no member roster");
}

/// A derived membership lapses with its source and leaves the roster at once,
/// with no job: ending the holder's assignment drops the holder and its agent
/// (and the holder itself is then refused); a fresh holder whose binding is
/// ended drops out the same way.
#[sqlx::test(migrations = "../../migrations")]
async fn a_derived_member_leaves_with_its_assignment_or_binding(pool: PgPool) {
    let t = team(&pool, "lapse").await;
    let scoped = app_scoped(&pool).await;
    assert_eq!(
        sorted(shape(&roster_as(&pool, &scoped, t.owner, t.group).await)),
        want(&t),
        "PREMISE: the full roster"
    );

    fixture::end_role_assignment(&pool, t.assignment).await;
    let direct_only = sorted(vec![
        (t.owner, "admin".into(), "direct".into()),
        (t.writer, "writer".into(), "direct".into()),
    ]);
    assert_eq!(
        sorted(shape(&roster_as(&pool, &scoped, t.owner, t.group).await)),
        direct_only,
        "an ended assignment drops the holder and its agent"
    );
    assert!(
        roster_as(&pool, &scoped, t.derived, t.group)
            .await
            .is_empty(),
        "the former holder is refused"
    );

    let (fresh, _) = fixture::seed_human_operator(&pool, "lapse-fresh").await;
    fixture::grant_role_now(&pool, ROLE, fresh).await;
    let mut with_fresh = direct_only.clone();
    with_fresh.push((fresh, "writer".into(), "role-derived".into()));
    assert_eq!(
        sorted(shape(&roster_as(&pool, &scoped, t.owner, t.group).await)),
        sorted(with_fresh),
        "PREMISE: a fresh holder is listed"
    );
    let binding = t.binding;
    let ended: bool = fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        let r = sqlx::query_scalar("SELECT public.epigraph_end_group_role_binding($1, $2)")
            .bind(binding)
            .bind("fixture end")
            .fetch_one(&mut *conn)
            .await;
        (conn, r)
    })
    .await
    .expect("end the binding");
    assert!(ended, "PREMISE: the binding was live");
    assert_eq!(
        sorted(shape(&roster_as(&pool, &scoped, t.owner, t.group).await)),
        direct_only,
        "an ended binding drops every member it derived"
    );
}

/// A member that is both direct and derived has one row per source, each with
/// its own role.
#[sqlx::test(migrations = "../../migrations")]
async fn a_member_both_direct_and_derived_has_a_row_per_source(pool: PgPool) {
    let t = team(&pool, "both").await;
    let scoped = app_scoped(&pool).await;
    // The direct writer also takes the role (writer through the binding).
    fixture::grant_role_now(&pool, ROLE, t.writer).await;
    let rows = sorted(shape(&roster_as(&pool, &scoped, t.owner, t.group).await));
    let writer_rows: Vec<_> = rows.iter().filter(|r| r.0 == t.writer).cloned().collect();
    assert_eq!(
        writer_rows,
        vec![
            (t.writer, "writer".to_string(), "direct".to_string()),
            (t.writer, "writer".to_string(), "role-derived".to_string()),
        ],
        "one row per source"
    );
}

/// A personal group answers only the caller's own rows: its owner does not
/// read the acting rows of its linked agents, and a linked agent (a live
/// member of its human's personal group) reads only its own row.
#[sqlx::test(migrations = "../../migrations")]
async fn a_personal_group_answers_only_the_caller(pool: PgPool) {
    let (human, personal) = fixture::seed_human_operator(&pool, "personal-human").await;
    let agent = operated(&pool, human, "personal-agent").await;
    assert!(
        fixture::has_unrevoked_row(&pool, personal, agent).await,
        "PREMISE: the linked agent holds an acting row in the human's personal group"
    );
    let scoped = app_scoped(&pool).await;
    let mine = roster_as(&pool, &scoped, human, personal).await;
    assert!(
        !mine.is_empty() && mine.iter().all(|r| r.0 == human),
        "the owner reads only its own row: {mine:?}"
    );
    let theirs = roster_as(&pool, &scoped, agent, personal).await;
    assert!(
        !theirs.is_empty() && theirs.iter().all(|r| r.0 == agent),
        "the agent reads its own row and only that: {theirs:?}"
    );
    let n: i64 = fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        let n: i64 =
            sqlx::query_scalar("SELECT count(*) FROM public.epigraph_group_member_roster($1)")
                .bind(personal)
                .fetch_one(&mut *conn)
                .await
                .expect("the roster answers");
        (conn, n)
    })
    .await;
    assert!(
        n >= 2,
        "CALIBRATION: maintenance reads both rows of the personal group, got {n}"
    );
}

/// The function is a `SECURITY DEFINER` owned by `epigraph_maintenance`,
/// pins `pg_catalog, pg_temp`, carries 427's small row and cost estimates, and
/// is executable by the application role but not by PUBLIC. Pinned in the
/// catalog because the harness migrates as a superuser: a silently no-opped
/// `OWNER TO` or a missing grant would pass every behavioural test.
#[sqlx::test(migrations = "../../migrations")]
async fn the_roster_is_a_maintenance_definer_the_app_role_may_call(pool: PgPool) {
    let row: (bool, String, Option<Vec<String>>, f32, f32, bool, bool) = sqlx::query_as(
        "SELECT p.prosecdef, pg_get_userbyid(p.proowner)::text, p.proconfig, \
                p.prorows, p.procost, \
                has_function_privilege('epigraph_app', p.oid, 'EXECUTE'), \
                EXISTS (SELECT 1 FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) x \
                         WHERE x.grantee = 0 AND x.privilege_type = 'EXECUTE') \
           FROM pg_proc p \
          WHERE p.oid = to_regprocedure('public.epigraph_group_member_roster(uuid)')",
    )
    .fetch_one(&pool)
    .await
    .expect("the function exists");
    assert!(row.0, "SECURITY DEFINER");
    assert_eq!(row.1, "epigraph_maintenance", "owner");
    assert_eq!(
        row.2,
        Some(vec!["search_path=pg_catalog, pg_temp".to_string()]),
        "search path"
    );
    assert_eq!((row.3, row.4), (20.0, 100.0), "ROWS 20 COST 100");
    assert!(row.5, "the application role may EXECUTE");
    assert!(!row.6, "PUBLIC may not EXECUTE");
}

/// The plan with many UNRELATED holders: 40 people once held the bound role
/// (each assignment ended) and 40 hold a different role bound to another
/// group. The roster still derives only for the live holder, so it answers in
/// a bounded time; the EXPLAIN is printed for the record (backlog 2fd92c55).
#[sqlx::test(migrations = "../../migrations")]
async fn the_roster_plan_skips_unrelated_and_historical_holders(pool: PgPool) {
    let t = team(&pool, "plan").await;
    let (other_owner, _) = fixture::seed_human_operator(&pool, "plan-other").await;
    let other = fixture::verb_team_group(&pool, "Synthetic Plan Other Team", other_owner).await;
    fixture::bind_new_role_to_group(
        &pool,
        "role:group-member-roster-other",
        other,
        "reader",
        true,
    )
    .await;
    for i in 0..40 {
        let (h, _) = fixture::seed_human_operator(&pool, &format!("plan-past-{i}")).await;
        let a = fixture::grant_role_now(&pool, ROLE, h).await;
        fixture::end_role_assignment(&pool, a).await;
        let (o, _) = fixture::seed_human_operator(&pool, &format!("plan-other-{i}")).await;
        fixture::grant_role_now(&pool, "role:group-member-roster-other", o).await;
    }
    let scoped = app_scoped(&pool).await;
    let viewer = Viewer::resolve(&pool, t.owner).await.expect("resolve");
    let mut read = scoped.read_as(&viewer).await.expect("read_as");
    let rows: Vec<Row> = sqlx::query_as(ROSTER_SQL)
        .bind(t.group)
        .fetch_all(&mut *read)
        .await
        .expect("the roster answers");
    assert_eq!(sorted(shape(&rows)), want(&t), "the roster is unchanged");
    let started = std::time::Instant::now();
    let plan: Vec<String> = sqlx::query_scalar(
        "EXPLAIN (ANALYZE, BUFFERS) SELECT * FROM public.epigraph_group_member_roster($1)",
    )
    .bind(t.group)
    .fetch_all(&mut *read)
    .await
    .expect("explain");
    let elapsed = started.elapsed();
    drop(read);
    eprintln!(
        "427 roster, app role, EXPLAIN (ANALYZE, BUFFERS), {elapsed:?}:\n{}",
        plan.join("\n")
    );
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "the roster answered in {elapsed:?}"
    );

    // How many derivations the read runs: one per LIVE candidate (the holder
    // and its agent), not one per historical holder. Counted in the
    // transaction's own function statistics on the harness superuser (which
    // passes the gate through `rolsuper`, so the gate's own membership read
    // derives nothing for a principal: none is stamped). Red if the holder
    // scan drops its liveness test (40 ended assignments are then derived).
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL track_functions = 'all'")
        .execute(&mut *tx)
        .await
        .expect("track functions");
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM public.epigraph_group_member_roster($1)")
        .bind(t.group)
        .fetch_one(&mut *tx)
        .await
        .expect("the roster answers");
    assert_eq!(n, 4, "the superuser reads the same roster");
    let calls: i64 = sqlx::query_scalar(
        "SELECT COALESCE(sum(calls), 0)::bigint FROM pg_stat_xact_user_functions \
          WHERE schemaname = 'public' AND funcname = 'epigraph_role_derived_memberships'",
    )
    .fetch_one(&mut *tx)
    .await
    .expect("function statistics");
    tx.rollback().await.expect("rollback");
    eprintln!("derivations run by one 427 roster read: {calls}");
    assert!(
        (2..=3).contains(&calls),
        "one derivation per live candidate (2, plus at most the gate's own), got {calls}"
    );

    // For the record (backlog 2fd92c55): 165's maintenance roster on the same
    // data, which derives for every holder the bound role ever had.
    let group = t.group;
    let (elapsed_165, calls_165): (std::time::Duration, i64) =
        fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
            let started = std::time::Instant::now();
            let n: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM public.epigraph_group_role_roster($1, now())",
            )
            .bind(group)
            .fetch_one(&mut *conn)
            .await
            .expect("165's roster answers");
            let elapsed = started.elapsed();
            assert_eq!(n, 2, "165 lists the two derived members");
            (conn, (elapsed, n))
        })
        .await;
    eprintln!("165 roster (maintenance) on the same data: {elapsed_165:?}, {calls_165} rows");
}
