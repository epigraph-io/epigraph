//! Who counts as an admin, and as a member, of a privatization's target group
//! (migration 541): a stored membership that has lapsed counts as neither.
//!
//! * the approver guard, for every kind of person, on 081's body and on 541's:
//!   the lapsed admin is the only answer that changes, and the application role
//!   approves nothing on either;
//! * the plan guard's "two other admins", one case per condition;
//! * an author whose membership lapsed is counted as losing their own claim, so
//!   the plan asks for a second approver and an acknowledgement;
//! * two approvals at once, and a lapse that commits while an approval is open;
//! * `docs/runbooks/541-undo.sql` puts 081's bodies back exactly, and both files
//!   refuse a body they do not know.
//!
//! The lapsed admin is a real one: an unrevoked `admin` row in a verb-made team
//! group (164) whose human's registration was revoked.

#[path = "viewer_fixture.rs"]
mod fixture;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use epigraph_db::repos::privatization::{NewPlan, PlanTransition, PrivatizationRepository};
use epigraph_db::DbError;
use sqlx::pool::PoolConnection;
use sqlx::{Connection, PgConnection, PgPool, Postgres};
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

fn repo_file(rel: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(rel),
    )
    .unwrap_or_else(|e| panic!("{rel}: {e}"))
}

async fn human(pool: &PgPool, label: &str) -> Uuid {
    fixture::seed_human_operator(pool, label).await.0
}

/// A team group old enough to be a target, administered by `admins`.
async fn team(pool: &PgPool, name: &str, admins: &[Uuid]) -> Uuid {
    let group = fixture::verb_team_group(pool, name, admins[0]).await;
    for admin in &admins[1..] {
        fixture::verb_team_group_add(pool, group, *admin, "admin").await;
    }
    sqlx::query("UPDATE groups SET created_at = now() - interval '48 hours' WHERE id = $1")
        .bind(group)
        .execute(pool)
        .await
        .expect("age the group");
    group
}

/// The session every plan is written on: its `session_user` is
/// `epigraph_maintenance`.
async fn maintenance(pool: &PgPool) -> PoolConnection<Postgres> {
    fixture::grant_app_privileges(pool, "epigraph_maintenance").await;
    fixture::downgraded_pool(pool, "epigraph_maintenance")
        .await
        .acquire()
        .await
        .expect("maintenance connection")
}

async fn plan(conn: &mut PgConnection, author: Uuid, group: Uuid) -> Result<Uuid, DbError> {
    PrivatizationRepository::create_previewed_plan(
        conn,
        NewPlan {
            mode: "restrict",
            target_group_id: group,
            selector: &serde_json::json!({}),
            on_conflict: "abort",
            pad_to: 256,
            created_by: author,
            plan_digest: &[7u8; 32],
            item_count: 1,
            authors_losing_count: 0,
        },
    )
    .await
    .map(|(id, _)| id)
}

/// `Ok(rows)` or the refusal's SQLSTATE.
fn answer(got: Result<u64, DbError>) -> Result<u64, String> {
    match got {
        Ok(n) => Ok(n),
        Err(DbError::QueryFailed { source }) => Err(source
            .as_database_error()
            .and_then(|d| d.code())
            .map_or_else(|| source.to_string(), std::borrow::Cow::into_owned)),
        Err(other) => Err(other.to_string()),
    }
}

async fn approve(conn: &mut PgConnection, plan: Uuid, approver: Uuid) -> Result<u64, String> {
    answer(
        PrivatizationRepository::transition_plan_conn(
            conn,
            plan,
            PlanTransition::Approve { approver },
        )
        .await,
    )
}

type Answers = BTreeMap<&'static str, Result<u64, String>>;

/// What an approval by each of `people` answers; every one is rolled back.
async fn answers(conn: &mut PgConnection, plan: Uuid, people: &[(&'static str, Uuid)]) -> Answers {
    let mut out = BTreeMap::new();
    for (who, id) in people {
        let mut tx = conn.begin().await.expect("begin");
        out.insert(*who, approve(&mut tx, plan, *id).await);
        tx.rollback().await.expect("rollback");
    }
    out
}

#[sqlx::test(migrations = "../../migrations")]
async fn only_a_live_admin_of_the_target_group_approves(pool: PgPool) {
    let author = human(&pool, "la-author").await;
    let admin = human(&pool, "la-admin").await;
    let admin2 = human(&pool, "la-admin2").await;
    let lapsed = human(&pool, "la-lapsed").await;
    let left = human(&pool, "la-left").await;
    let member = human(&pool, "la-member").await;
    let elsewhere = human(&pool, "la-elsewhere").await;
    let outsider = human(&pool, "la-outsider").await;
    let (operated, _) = fixture::seed_agent_with_group(&pool, "la-operated").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        epigraph_db::AgentRepository::link_operator(&mut conn, operated, admin)
            .await
            .expect("the admin's operated agent");
    }
    let group = team(
        &pool,
        "Synthetic Target Team",
        &[author, admin, admin2, lapsed, left],
    )
    .await;
    fixture::verb_team_group_add(&pool, group, member, "writer").await;
    team(&pool, "Synthetic Other Team", &[elsewhere]).await;
    fixture::revoke_human_operator(&pool, lapsed).await;
    sqlx::query(
        "UPDATE group_memberships SET revoked_at = now() WHERE group_id = $1 AND agent_id = $2",
    )
    .bind(group)
    .bind(left)
    .execute(&pool)
    .await
    .expect("one admin leaves");
    assert!(
        fixture::has_unrevoked_row(&pool, group, lapsed).await,
        "PREMISE: the lapsed admin's row is still stored"
    );

    let people = [
        ("the plan's author", author),
        ("a live admin", admin),
        ("a lapsed admin", lapsed),
        ("an admin who left", left),
        ("a member", member),
        ("an admin of another team", elsewhere),
        ("an admin's operated agent", operated),
        ("an outsider", outsider),
    ];
    let mut conn = maintenance(&pool).await;
    let plan = plan(&mut conn, author, group).await.expect("the plan");
    let after = answers(&mut conn, plan, &people).await;

    let refused = || Err("42501".to_string());
    let mut want: Answers = people.iter().map(|(who, _)| (*who, refused())).collect();
    want.insert("a live admin", Ok(1));
    // `pp_four_eyes`, a CHECK, which runs after the guard.
    want.insert("the plan's author", Err("23514".to_string()));
    assert_eq!(after, want, "on 541's bodies");

    let undo = repo_file("docs/runbooks/541-undo.sql");
    sqlx::raw_sql(&undo).execute(&pool).await.expect("undo 541");
    let before = answers(&mut conn, plan, &people).await;
    want.insert("a lapsed admin", Ok(1));
    assert_eq!(
        before, want,
        "on 081's bodies: the lapsed admin is the only answer that differs"
    );

    // The application role changes no plan, whoever it is stamped as.
    for body in ["081", "541"] {
        if body == "541" {
            sqlx::raw_sql(&repo_file(
                "migrations/541_privatization_guards_count_live_admins.sql",
            ))
            .execute(&pool)
            .await
            .expect("541 applies again");
        }
        for (who, id) in people {
            let got = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
                sqlx::query("SELECT set_config('epigraph.principal_id', $1, false)")
                    .bind(id.to_string())
                    .execute(&mut *conn)
                    .await
                    .expect("stamp");
                let got = approve(&mut conn, plan, id).await;
                sqlx::query("SELECT set_config('epigraph.principal_id', '', false)")
                    .execute(&mut *conn)
                    .await
                    .expect("clear");
                (conn, got)
            })
            .await;
            assert_eq!(got, refused(), "{who} on the application role, {body}");
        }
    }
}

/// One group per condition of the count. Only the last has two live admins
/// besides the author.
#[sqlx::test(migrations = "../../migrations")]
async fn a_plan_needs_two_live_admins_besides_its_author(pool: PgPool) {
    let author = human(&pool, "lp-author").await;
    let one = human(&pool, "lp-one").await;
    let two = human(&pool, "lp-two").await;
    let lapsed = human(&pool, "lp-lapsed").await;

    let with_lapsed = team(&pool, "Synthetic Lapsed Team", &[author, one, lapsed]).await;
    let author_counted = team(&pool, "Synthetic Author Team", &[author, one]).await;
    let with_writer = team(&pool, "Synthetic Writer Team", &[author, one]).await;
    fixture::verb_team_group_add(&pool, with_writer, two, "writer").await;
    let enough = team(&pool, "Synthetic Full Team", &[author, one, two]).await;
    fixture::revoke_human_operator(&pool, lapsed).await;

    let mut conn = maintenance(&pool).await;
    for (what, group) in [
        ("a lapsed admin is not one of the two", with_lapsed),
        ("the author is not one of the two", author_counted),
        ("a writer is not one of the two", with_writer),
    ] {
        let got = answer(plan(&mut conn, author, group).await.map(|_| 1));
        assert_eq!(got, Err("42501".to_string()), "{what}");
    }
    plan(&mut conn, author, enough)
        .await
        .expect("POSITIVE CONTROL: two live admins besides the author");
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_author_whose_membership_lapsed_loses_their_own_claim(pool: PgPool) {
    let admin = human(&pool, "al-admin").await;
    let live = human(&pool, "al-live").await;
    let lapsed = human(&pool, "al-lapsed").await;
    let group = team(&pool, "Synthetic Authors Team", &[admin]).await;
    for who in [live, lapsed] {
        fixture::verb_team_group_add(&pool, group, who, "writer").await;
    }
    let mut selected = Vec::new();
    for who in [live, lapsed] {
        selected.push(fixture::seed_public_claim(&pool, who, "authored").await);
    }
    let (_scoped, bypass) = fixture::bypass(&pool).await;
    let mut conn = maintenance(&pool).await;
    let count =
        PrivatizationRepository::authors_losing_own_claims(&mut conn, &bypass, &selected, group)
            .await
            .expect("author loss");
    assert_eq!(count, 0, "CONTROL: both authors are live members");

    fixture::revoke_human_operator(&pool, lapsed).await;
    assert!(fixture::has_unrevoked_row(&pool, group, lapsed).await);
    let count =
        PrivatizationRepository::authors_losing_own_claims(&mut conn, &bypass, &selected, group)
            .await
            .expect("author loss");
    assert_eq!(
        count, 1,
        "the lapsed author cannot read the claim after the move"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn approvals_at_the_same_moment(pool: PgPool) {
    let author = human(&pool, "ar-author").await;
    let first = human(&pool, "ar-first").await;
    let second = human(&pool, "ar-second").await;
    let group = team(&pool, "Synthetic Race Team", &[author, first, second]).await;
    let mut a = maintenance(&pool).await;
    let mut b = maintenance(&pool).await;

    // Two approvers: the second waits for the first, then changes nothing.
    let raced = plan(&mut a, author, group).await.expect("a plan");
    let mut tx = a.begin().await.expect("begin");
    assert_eq!(approve(&mut tx, raced, first).await, Ok(1));
    {
        let mut later = std::pin::pin!(approve(&mut b, raced, second));
        let early = tokio::time::timeout(Duration::from_millis(500), &mut later).await;
        assert!(early.is_err(), "the second approval waits: {early:?}");
        tx.commit().await.expect("commit the first");
        assert_eq!(later.await, Ok(0), "and then approves nothing");
    }
    let kept: Option<Uuid> =
        sqlx::query_scalar("SELECT approved_by FROM privatization_plans WHERE id = $1")
            .bind(raced)
            .fetch_one(&pool)
            .await
            .expect("the approver");
    assert_eq!(kept, Some(first));

    // A lapse that commits after the approval's transaction read the approver as
    // live, and before it writes: the guard reads again.
    let open = plan(&mut a, author, group).await.expect("a second plan");
    let mut tx = a.begin().await.expect("begin");
    let live = PrivatizationRepository::is_live_group_admin_conn(&mut tx, group, second)
        .await
        .expect("the route's own check");
    assert!(live, "PREMISE: live when the transaction looked");
    fixture::revoke_human_operator(&pool, second).await;
    assert_eq!(
        approve(&mut tx, open, second).await,
        Err("42501".to_string())
    );
    tx.rollback().await.expect("rollback");

    // A lapse after the approval: the approval stands, and the check at dispatch
    // refuses it.
    assert!(
        !PrivatizationRepository::is_live_group_admin_conn(&mut b, group, second)
            .await
            .expect("the dispatch check")
    );
}

/// Every `public` function with its definition, owner, grants and comment.
async fn functions(pool: &PgPool) -> BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT p.oid::regprocedure::text || ' ' || md5(pg_get_functiondef(p.oid)) || ' ' || \
                p.proowner::regrole::text || ' ' || COALESCE(p.proacl::text, '-') || ' ' || \
                md5(COALESCE(obj_description(p.oid, 'pg_proc'), '')) \
           FROM pg_proc p \
          WHERE p.pronamespace = 'public'::regnamespace AND p.prokind = 'f'",
    )
    .fetch_all(pool)
    .await
    .expect("catalog");
    rows.into_iter().collect()
}

async fn migrate_to(pool: &PgPool, max: i64) {
    let migrator = sqlx::migrate::Migrator {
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
    migrator.run(&mut *conn).await.expect("migrate");
    // 001's pg_dump header leaves session-level SETs behind.
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

#[sqlx::test(migrations = false)]
async fn the_541_undo_and_redo(pool: PgPool) {
    let migration = repo_file("migrations/541_privatization_guards_count_live_admins.sql");
    let undo = repo_file("docs/runbooks/541-undo.sql");

    migrate_to(&pool, 540).await;
    let below = functions(&pool).await;
    migrate_to(&pool, 541).await;
    let at = functions(&pool).await;
    let changed: BTreeSet<&str> = at
        .symmetric_difference(&below)
        .filter_map(|f| f.split('(').next())
        .collect();
    assert_eq!(
        changed,
        BTreeSet::from([
            "epigraph_privatization_approver_guard",
            "epigraph_privatization_plan_guard"
        ]),
        "541 changes these two and nothing else"
    );
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        assert_eq!(
            functions(&pool).await,
            below,
            "after the {run} run: body, path, owner, grants and comment as below 541"
        );
    }
    sqlx::raw_sql(&migration)
        .execute(&pool)
        .await
        .expect("541 applies again");
    assert_eq!(functions(&pool).await, at, "the redo is 541");

    // A body neither file was written against, in each function in turn.
    for name in [
        "epigraph_privatization_plan_guard",
        "epigraph_privatization_approver_guard",
    ] {
        for (file, sql) in [("541", &migration), ("541-undo", &undo)] {
            let mut conn = pool.acquire().await.expect("acquire");
            // Each file starts from bodies it accepts.
            if file == "541" {
                sqlx::raw_sql(&undo).execute(&mut *conn).await.expect("081");
            }
            sqlx::raw_sql(&format!(
                "DO $x$ DECLARE d text; BEGIN \
                   SELECT replace(pg_get_functiondef(p.oid), 'privatization: ', 'other: ') INTO d \
                     FROM pg_proc p WHERE p.oid = 'public.{name}()'::regprocedure; \
                   EXECUTE d; END $x$"
            ))
            .execute(&mut *conn)
            .await
            .expect("re-state one body");
            let restated = functions(&pool).await;
            let e = sqlx::raw_sql(sql)
                .execute(&mut *conn)
                .await
                .expect_err("a body it does not know is refused");
            let code = e.as_database_error().and_then(|d| d.code());
            assert_eq!(code.as_deref(), Some("55000"), "{file}, {name}: {e}");
            sqlx::raw_sql("ROLLBACK")
                .execute(&mut *conn)
                .await
                .expect("rollback");
            assert_eq!(
                functions(&pool).await,
                restated,
                "{file}, {name}: unchanged"
            );
            sqlx::raw_sql(&format!(
                "DO $x$ DECLARE d text; BEGIN \
                   SELECT replace(pg_get_functiondef(p.oid), 'other: ', 'privatization: ') INTO d \
                     FROM pg_proc p WHERE p.oid = 'public.{name}()'::regprocedure; \
                   EXECUTE d; END $x$"
            ))
            .execute(&mut *conn)
            .await
            .expect("put the body back");
            if file == "541" {
                sqlx::raw_sql(&migration)
                    .execute(&mut *conn)
                    .await
                    .expect("541");
            }
        }
    }
}
