//! Migration 427's `epigraph_group_member_roster(group)` (backlog a73da110):
//! the LIVE members of one group, direct and role-derived, with their roles,
//! answered only to a session whose principal is a live member of the group,
//! or an agent live-linked to a person who is a live direct member of it
//! (`epigraph_reads_group_roster(group)` decides both).
//!
//! Every gate arm is driven on the APPLICATION ROLE through the production
//! stamp (`Viewer::resolve`, then `ScopedPool::read_as` on a downgraded
//! `epigraph_app` pool). The refusals of an agent acting for a person also
//! run on the harness superuser ([`ask`]): a STAMPED session is decided by its
//! principal whatever its login, and only an unstamped maintenance or
//! superuser session reads the roster whole.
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
//!   team (234), so it reads the roster, but is no member and is not listed.

#[path = "viewer_fixture.rs"]
mod fixture;

#[path = "support/delegation_fixture.rs"]
mod delegation;

use chrono::{DateTime, Utc};
use epigraph_db::{AgentRepository, GroupMembershipRepository, ScopedPool, SessionGucMode, Viewer};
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
/// another group, a principal-only stamp (even the admin's), and an unstamped
/// application session. A maintenance session reads it whole. The agents that
/// act for a person have their own tests below.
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

    for (who, as_agent, group) in [
        ("a stranger", stranger, t.group),
        ("the lapsed member", t.lapsed, t.group),
        ("a member of another group", other_owner, t.group),
        ("a member asking for another group", t.owner, other),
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

    let decision: (bool, String, Option<Vec<String>>, bool, bool) = sqlx::query_as(
        "SELECT p.prosecdef, pg_get_userbyid(p.proowner)::text, p.proconfig, \
                has_function_privilege('epigraph_app', p.oid, 'EXECUTE'), \
                EXISTS (SELECT 1 FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) x \
                         WHERE x.grantee = 0 AND x.privilege_type = 'EXECUTE') \
           FROM pg_proc p \
          WHERE p.oid = to_regprocedure('public.epigraph_reads_group_roster(uuid)')",
    )
    .fetch_one(&pool)
    .await
    .expect("the decision function exists");
    assert_eq!(
        decision,
        (
            true,
            "epigraph_maintenance".to_string(),
            Some(vec!["search_path=pg_catalog, pg_temp".to_string()]),
            true,
            false
        ),
        "the decision is the same kind of definer"
    );
}

/// The undo runbook removes both functions and nothing else calls them.
#[sqlx::test(migrations = "../../migrations")]
async fn the_undo_runbook_drops_both_functions(pool: PgPool) {
    const COUNT: &str = "SELECT count(*) FROM pg_proc \
         WHERE proname IN ('epigraph_group_member_roster', 'epigraph_reads_group_roster')";
    let before: i64 = sqlx::query_scalar(COUNT)
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(before, 2, "PREMISE: 427 created both");
    sqlx::raw_sql(include_str!("../../../docs/runbooks/427-undo.sql"))
        .execute(&pool)
        .await
        .expect("the undo runs");
    let after: i64 = sqlx::query_scalar(COUNT)
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(after, 0, "both are gone");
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

// ─── an agent acting for a live member ───────────────────────────────────

/// What one stamped session is answered: the raw roster's row count, and the
/// member list both surfaces serve (`None` = refused).
type Answer = (i64, Option<Vec<(Uuid, String, String)>>);

/// Ask for `group` as `agent`, in one transaction stamped `(agent, [group])`,
/// on the application role or (`app_role == false`) on the harness superuser.
/// The stamp is FORGED to hold the group whatever the agent's own viewer
/// holds, as any holder of the application DSN can, so a refusal is the
/// authority check's and never the stamp's.
async fn ask(pool: &PgPool, app_role: bool, agent: Uuid, group: Uuid) -> Answer {
    let viewer = Viewer::resolve(pool, agent).await.expect("resolve");
    let mut tx = pool.begin().await.expect("begin");
    if app_role {
        sqlx::query("SET LOCAL SESSION AUTHORIZATION epigraph_app")
            .execute(&mut *tx)
            .await
            .expect("downgrade");
    }
    sqlx::query(
        "SELECT set_config('epigraph.principal_id', $1, true), \
                set_config('epigraph.group_ids', $2, true)",
    )
    .bind(agent.to_string())
    .bind(group.to_string())
    .execute(&mut *tx)
    .await
    .expect("stamp");
    let raw: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.epigraph_group_member_roster($1)")
            .bind(group)
            .fetch_one(&mut *tx)
            .await
            .expect("the roster answers");
    let listed = GroupMembershipRepository::list_members_for_caller_conn(&mut tx, &viewer, group)
        .await
        .expect("the member list answers")
        .map(|rows| {
            sorted(
                rows.into_iter()
                    .map(|m| (m.agent_id, m.role, m.source))
                    .collect(),
            )
        });
    tx.rollback().await.expect("rollback");
    (raw, listed)
}

/// `agent` is refused the roster of `group` on both roles, exactly as an id
/// that names no group is.
async fn assert_refused(pool: &PgPool, who: &str, agent: Uuid, group: Uuid) {
    for app_role in [true, false] {
        let unknown = ask(pool, app_role, agent, Uuid::new_v4()).await;
        assert_eq!(unknown, (0, None), "{who}: an unknown id, app={app_role}");
        assert_eq!(
            ask(pool, app_role, agent, group).await,
            unknown,
            "{who}: refused as an unknown id is, app={app_role}"
        );
    }
}

async fn assert_reads(
    pool: &PgPool,
    who: &str,
    agent: Uuid,
    group: Uuid,
    want: &[(Uuid, String, String)],
) {
    for app_role in [true, false] {
        assert_eq!(
            ask(pool, app_role, agent, group).await,
            (want.len() as i64, Some(want.to_vec())),
            "{who} reads the roster, app={app_role}"
        );
    }
}

/// An agent live-linked to a live DIRECT member reads the same roster its
/// human reads, at any role of the human, through the production stamp; the
/// agent holds no membership, so it is not itself listed. Red while only a
/// live member is admitted.
#[sqlx::test(migrations = "../../migrations")]
async fn an_agent_linked_to_a_live_member_reads_the_roster(pool: PgPool) {
    let t = team(&pool, "acting").await;
    let (reader, _) = fixture::seed_human_operator(&pool, "acting-reader").await;
    fixture::verb_team_group_add(&pool, t.group, reader, "reader").await;
    let reader_agent = operated(&pool, reader, "acting-reader-agent").await;
    let mut expected = want(&t);
    expected.push((reader, "reader".into(), "direct".into()));
    let expected = sorted(expected);
    let scoped = app_scoped(&pool).await;
    for (who, agent) in [
        ("the admin's agent", t.owner_agent),
        ("a reader's agent", reader_agent),
    ] {
        let rows = sorted(shape(&roster_as(&pool, &scoped, agent, t.group).await));
        assert_eq!(rows, expected, "{who}: the roster its human reads");
        assert!(
            rows.iter().all(|r| r.0 != agent),
            "{who}: the agent is no member and is not listed"
        );
        assert_reads(&pool, who, agent, t.group, &expected).await;
    }

    // The stamp still narrows: with the group out of the stamped set the live
    // link opens nothing.
    let (agent, group) = (t.owner_agent, t.group);
    let n: i64 = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) \
               FROM (SELECT set_config('epigraph.principal_id', $1, true) AS p) s \
              CROSS JOIN LATERAL public.epigraph_group_member_roster( \
                    CASE WHEN s.p IS NOT NULL THEN $2::uuid END)",
        )
        .bind(agent.to_string())
        .bind(group)
        .fetch_one(&mut *conn)
        .await
        .expect("the roster answers");
        (conn, n)
    })
    .await;
    assert_eq!(n, 0, "a stamp without the group reads no roster");
}

/// Each way the agent's authority ends refuses its next read, on both roles,
/// with the group still in the stamp: the link retires, the human's row is
/// revoked, or the human's registration is revoked (its row then lapses,
/// unrevoked). Every case is first admitted.
#[sqlx::test(migrations = "../../migrations")]
async fn an_acting_agent_loses_the_roster_with_its_link_or_its_human(pool: PgPool) {
    let t = team(&pool, "ends").await;
    let mut humans = Vec::new();
    for i in 0..3 {
        let (h, _) = fixture::seed_human_operator(&pool, &format!("ends-human-{i}")).await;
        fixture::verb_team_group_add(&pool, t.group, h, "writer").await;
        let a = operated(&pool, h, &format!("ends-agent-{i}")).await;
        humans.push((h, a));
    }
    let mut full = want(&t);
    full.extend(
        humans
            .iter()
            .map(|(h, _)| (*h, "writer".to_string(), "direct".to_string())),
    );
    let full = sorted(full);
    for (_, a) in &humans {
        assert_reads(&pool, "PREMISE: before", *a, t.group, &full).await;
    }

    let (_, retired) = humans[0];
    delegation::retire_link(&pool, retired).await;
    assert_refused(&pool, "a retired link", retired, t.group).await;

    let (left, left_agent) = humans[1];
    delegation::revoke_membership(&pool, left, t.group).await;
    assert_refused(&pool, "a human who left the group", left_agent, t.group).await;

    let (unregistered, unregistered_agent) = humans[2];
    fixture::revoke_human_operator(&pool, unregistered).await;
    assert!(
        fixture::has_unrevoked_row(&pool, t.group, unregistered).await,
        "PREMISE: the lapsed human's row is still unrevoked"
    );
    assert_refused(
        &pool,
        "a human whose registration is revoked",
        unregistered_agent,
        t.group,
    )
    .await;

    // CALIBRATION: the refusals above are each agent's own; another live link
    // still reads.
    let still = ask(&pool, true, t.owner_agent, t.group).await;
    assert!(still.1.is_some(), "a live link still reads: {still:?}");
}

/// A stamp that holds the group admits no agent whose person is not a live
/// direct member: an agent of a stranger, an agent with no person at all, an
/// agent of a holder whose binding admits the holder only (234 follows direct
/// rows; whether a role reaches the holder's agents is the binding's rule),
/// and an agent bound to a member by a client allowance (149) but not LINKED,
/// although 234 puts the team in its read set.
#[sqlx::test(migrations = "../../migrations")]
async fn a_stamp_without_a_live_link_to_a_direct_member_reads_no_roster(pool: PgPool) {
    let t = team(&pool, "nolink").await;
    let (stranger, _) = fixture::seed_human_operator(&pool, "nolink-stranger").await;
    let stranger_agent = operated(&pool, stranger, "nolink-stranger-agent").await;
    assert_refused(&pool, "an agent of a non-member", stranger_agent, t.group).await;

    let (alone, _) = fixture::seed_agent_with_group(&pool, "nolink-alone").await;
    assert_refused(&pool, "an agent with no operator", alone, t.group).await;

    let (holder_team_owner, _) = fixture::seed_human_operator(&pool, "nolink-ho-owner").await;
    let holder_team =
        fixture::verb_team_group(&pool, "Synthetic Holder Team", holder_team_owner).await;
    let holder_role = "role:group-member-roster-holder-only";
    fixture::bind_new_role_to_group(&pool, holder_role, holder_team, "writer", false).await;
    let (holder, _) = fixture::seed_human_operator(&pool, "nolink-holder").await;
    fixture::grant_role_now(&pool, holder_role, holder).await;
    let holder_agent = operated(&pool, holder, "nolink-holder-agent").await;
    assert!(
        ask(&pool, true, holder, holder_team).await.1.is_some(),
        "PREMISE: the holder itself is a live member"
    );
    assert_refused(
        &pool,
        "an agent of a holder-only role holder",
        holder_agent,
        holder_team,
    )
    .await;

    let (_, allowed) = delegation::delegator(&pool, t.writer, t.group, None, true).await;
    assert!(
        Viewer::resolve(&pool, allowed)
            .await
            .expect("resolve")
            .group_bind()
            .is_some_and(|g| g.contains(&t.group)),
        "PREMISE: 234 puts the member's team in the allowlisted agent's read set"
    );
    assert_refused(&pool, "an allowlisted agent with no link", allowed, t.group).await;
}

/// Acting for a person never opens that person's PERSONAL group. A linked
/// agent normally holds its own row there and reads only that row; once the
/// row is revoked the live link alone reads nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn a_live_link_alone_never_opens_the_humans_personal_group(pool: PgPool) {
    let (human, personal) = fixture::seed_human_operator(&pool, "closed-human").await;
    let agent = operated(&pool, human, "closed-agent").await;
    for app_role in [true, false] {
        let (raw, listed) = ask(&pool, app_role, agent, personal).await;
        let listed = listed.expect("the agent holds its own row");
        assert!(
            raw >= 1 && !listed.is_empty() && listed.iter().all(|r| r.0 == agent),
            "app={app_role}: the agent reads its own row only: {listed:?}"
        );
    }
    delegation::revoke_membership(&pool, agent, personal).await;
    let live: bool =
        sqlx::query_scalar("SELECT NOT retired FROM operator_links WHERE agent_id = $1")
            .bind(agent)
            .fetch_one(&pool)
            .await
            .expect("the link");
    assert!(live, "PREMISE: the link is still live");
    assert_refused(&pool, "a live link without a row", agent, personal).await;
}

/// `operator_links` rows one roster read by `agent` touches, `(by sequential
/// scan, by index)`, with sequential scans priced out (a small table is
/// otherwise scanned whatever the query; a lookup without a usable key would
/// still scan and show here).
async fn links_touched(pool: &PgPool, agent: Uuid, group: Uuid) -> (i64, i64) {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query(
        "SELECT set_config('epigraph.principal_id', $1, true), \
                set_config('epigraph.group_ids', $2, true), \
                set_config('enable_seqscan', 'off', true)",
    )
    .bind(agent.to_string())
    .bind(group.to_string())
    .execute(&mut *tx)
    .await
    .expect("stamp");
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM public.epigraph_group_member_roster($1)")
        .bind(group)
        .fetch_one(&mut *tx)
        .await
        .expect("the roster answers");
    assert_eq!(n, 1, "the agent reads its human's team");
    let touched = sqlx::query_as(
        "SELECT seq_tup_read, COALESCE(idx_tup_fetch, 0) FROM pg_stat_xact_user_tables \
          WHERE schemaname = 'public' AND relname = 'operator_links'",
    )
    .fetch_one(&mut *tx)
    .await
    .expect("table statistics");
    tx.rollback().await.expect("rollback");
    touched
}

/// The acting arm looks up the caller's OWN link and never walks the link
/// table: adding 40 live links (half of them to the caller's own human) does
/// not change how many `operator_links` rows one read touches. Red if the arm
/// starts from the table or from the human's links.
#[sqlx::test(migrations = "../../migrations")]
async fn the_acting_arm_reads_only_the_callers_own_link(pool: PgPool) {
    let (owner, _) = fixture::seed_human_operator(&pool, "links-owner").await;
    let group = fixture::verb_team_group(&pool, "Synthetic Links Team", owner).await;
    let agent = operated(&pool, owner, "links-agent").await;
    let before = links_touched(&pool, agent, group).await;
    assert!(
        before.0 == 0 && before.1 > 0,
        "PREMISE: the read looks the link up by index: {before:?}"
    );
    let (busy, _) = fixture::seed_human_operator(&pool, "links-busy").await;
    for i in 0..20 {
        operated(&pool, busy, &format!("links-other-{i}")).await;
        operated(&pool, owner, &format!("links-sibling-{i}")).await;
    }
    assert_eq!(
        links_touched(&pool, agent, group).await,
        before,
        "the rows touched do not grow with the link table"
    );
}
