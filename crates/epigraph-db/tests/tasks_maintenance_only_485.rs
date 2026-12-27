//! Migration 485 (backlog f4d3d65f): `tasks` is maintenance-only, measured as
//! the application role and as the maintenance role (never as the harness
//! superuser, whom row security does not bind).
//!
//! * An application session, unstamped or stamped, reads no task, its own
//!   assignment included, although it holds SELECT; it holds no write, and the
//!   policy refuses one even if a later migration grants it.
//! * The maintenance role still reads, inserts and updates tasks.
//! * The two statements that still look at the table keep working: 475's
//!   definer counts an assignment, and the edge endpoint check answers "no such
//!   task" to an application session instead of failing on a privilege.
//! * A connection opened before 485 that runs the statements of a binary with
//!   the task routes is closed by it, with no reconnect.
//! * 485 refuses over another classification of the table, and
//!   `docs/runbooks/485-undo.sql` returns the catalog exactly to what it was.
//! * Migration 506: the application role creates and updates a workflow
//!   execution, and holds no DELETE on one. 506 changes that one grant, and
//!   `docs/runbooks/506-undo.sql` returns it.

#[path = "support/migration_lock.rs"]
mod migration_lock;
use migration_lock::release_migration_lock;

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use sqlx::PgPool;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

const COUNT: &str = "SELECT count(*) FROM tasks";

async fn seed_task(pool: &PgPool, assigned: Option<Uuid>) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO tasks (description, task_type, assigned_agent) \
         VALUES ('a task', 'check', $1) RETURNING id",
    )
    .bind(assigned)
    .fetch_one(pool)
    .await
    .expect("seed task")
}

fn sqlstate<T: std::fmt::Debug>(r: Result<T, sqlx::Error>) -> String {
    let e = r.expect_err("expected a database error");
    e.as_database_error()
        .and_then(|d| d.code().map(|c| c.to_string()))
        .unwrap_or_else(|| panic!("no SQLSTATE: {e}"))
}

async fn app_scoped(pool: &PgPool) -> ScopedPool {
    let url = fixture::database_url_for(pool).await;
    ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
        .await
        .expect("app-role ScopedPool")
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_application_session_reads_and_writes_no_task(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "task-member").await;
    seed_task(&pool, Some(agent)).await;
    let member = Viewer::resolve(&pool, agent).await.expect("member viewer");

    // CALIBRATION: the row is there, and the application role holds SELECT, so
    // a zero below is row security and not an empty table or a missing grant.
    let all: i64 = sqlx::query_scalar(COUNT)
        .fetch_one(&pool)
        .await
        .expect("superuser count");
    assert_eq!(all, 1, "CALIBRATION: one task is seeded");

    let plain = fixture::downgraded_pool(&pool, "epigraph_app").await;
    let unstamped: i64 = sqlx::query_scalar(COUNT)
        .fetch_one(&plain)
        .await
        .expect("the application role holds SELECT");
    assert_eq!(unstamped, 0, "an unstamped application session reads none");

    let scoped = app_scoped(&pool).await;
    let mut read = scoped.read_as(&member).await.expect("stamped read");
    let stamped: i64 = sqlx::query_scalar(COUNT)
        .fetch_one(&mut *read)
        .await
        .expect("stamped count");
    read.commit().await.expect("close read");
    assert_eq!(stamped, 0, "the agent the task is assigned to reads none");

    let insert = "INSERT INTO tasks (description, task_type) VALUES ('forged', 'check')";
    let update = "UPDATE tasks SET state = 'completed'";
    let delete = "DELETE FROM tasks";
    for sql in [insert, update, delete] {
        let mut tx = scoped.begin_as(&member).await.expect("stamped tx");
        assert_eq!(
            sqlstate(sqlx::query(sql).execute(&mut *tx).await),
            "42501",
            "the application role holds no write: {sql}"
        );
    }

    // The policy itself refuses a write, whatever a later grant says.
    sqlx::query("GRANT INSERT, UPDATE, DELETE ON tasks TO epigraph_app")
        .execute(&pool)
        .await
        .expect("grant");
    let mut tx = scoped.begin_as(&member).await.expect("stamped tx");
    assert_eq!(
        sqlstate(sqlx::query(insert).execute(&mut *tx).await),
        "42501",
        "a stamped application insert is refused by the policy"
    );
    drop(tx);
    for sql in [update, delete] {
        let mut tx = scoped.begin_as(&member).await.expect("stamped tx");
        let n = sqlx::query(sql)
            .execute(&mut *tx)
            .await
            .expect(sql)
            .rows_affected();
        drop(tx);
        assert_eq!(n, 0, "no row is reachable for: {sql}");
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_maintenance_role_keeps_the_table(pool: PgPool) {
    let flags: (bool, bool) = sqlx::query_as(
        "SELECT relrowsecurity, relforcerowsecurity FROM pg_class \
          WHERE oid = 'public.tasks'::regclass",
    )
    .fetch_one(&pool)
    .await
    .expect("pg_class");
    assert_eq!(flags, (true, true), "row security is ENABLEd and FORCEd");

    let maintenance = fixture::downgraded_pool(&pool, "epigraph_maintenance").await;
    let id = seed_task(&maintenance, None).await;
    let updated = sqlx::query("UPDATE tasks SET state = 'completed' WHERE id = $1")
        .bind(id)
        .execute(&maintenance)
        .await
        .expect("maintenance update")
        .rows_affected();
    assert_eq!(updated, 1);
    let state: String = sqlx::query_scalar("SELECT state FROM tasks WHERE id = $1")
        .bind(id)
        .fetch_one(&maintenance)
        .await
        .expect("maintenance read");
    assert_eq!(state, "completed");
}

/// Nothing deletes an execution, so the application role holds no DELETE there.
/// Its repository keeps every statement it has.
#[sqlx::test(migrations = "../../migrations")]
async fn the_application_role_deletes_no_workflow_execution(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "execution-owner").await;
    let app = fixture::downgraded_pool(&pool, "epigraph_app").await;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO workflow_executions (name, created_by) VALUES ('a run', $1) RETURNING id",
    )
    .bind(agent)
    .fetch_one(&app)
    .await
    .expect("the application role creates an execution");
    let updated = sqlx::query("UPDATE workflow_executions SET state = 'running' WHERE id = $1")
        .bind(id)
        .execute(&app)
        .await
        .expect("the application role updates an execution")
        .rows_affected();
    assert_eq!(updated, 1);
    assert_eq!(
        sqlstate(
            sqlx::query("DELETE FROM workflow_executions WHERE id = $1")
                .bind(id)
                .execute(&app)
                .await
        ),
        "42501"
    );
    let state: String = sqlx::query_scalar("SELECT state FROM workflow_executions WHERE id = $1")
        .bind(id)
        .fetch_one(&app)
        .await
        .expect("the execution is still there");
    assert_eq!(state, "running");
}

/// 475's rule runs as the maintenance role, which FORCE binds: without the
/// policy's definer arm it would stop seeing the assignment, and an agent that
/// is a principal only through a task could be scoped to a group. Asked from an
/// application session, because on a superuser or maintenance one the policy's
/// session arm admits the read and the definer arm is not measured.
#[sqlx::test(migrations = "../../migrations")]
async fn an_assignment_still_makes_its_agent_a_principal(pool: PgPool) {
    const REASON: &str = "SELECT epigraph_agent_principal_reason($1)";
    let agent: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (public_key, key_kind) \
         VALUES (decode(repeat('5a', 32), 'hex'), 'seed-derived') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("plain agent");
    // No application session holds EXECUTE; granted here to reach the frame.
    sqlx::query("GRANT EXECUTE ON FUNCTION epigraph_agent_principal_reason(uuid) TO epigraph_app")
        .execute(&pool)
        .await
        .expect("grant execute");
    let app = fixture::downgraded_pool(&pool, "epigraph_app").await;
    let session_arm: bool = sqlx::query_scalar("SELECT epigraph_bypass()")
        .fetch_one(&app)
        .await
        .expect("session arm");
    assert!(!session_arm, "CALIBRATION: only the definer arm can admit");
    let reason = || async {
        sqlx::query_scalar::<_, Option<String>>(REASON)
            .bind(agent)
            .fetch_one(&app)
            .await
            .expect("principal reason")
    };
    assert_eq!(reason().await, None, "CALIBRATION: not a principal yet");
    seed_task(&pool, Some(agent)).await;
    assert_eq!(
        reason().await.as_deref(),
        Some("the agent a task is assigned to")
    );
}

const LINK: &str = "INSERT INTO edges \
      (source_id, source_type, target_id, target_type, relationship) \
    VALUES ($1, 'task', $2, 'claim', 'RELATES_TO')";

async fn link_as(scoped: &ScopedPool, who: &Viewer, task: Uuid, claim: Uuid) -> Result<(), String> {
    let mut tx = scoped.begin_as(who).await.expect("stamped tx");
    let r = sqlx::query(LINK)
        .bind(task)
        .bind(claim)
        .execute(&mut *tx)
        .await;
    match r {
        Ok(_) => Ok(()),
        Err(e) => Err(sqlstate::<()>(Err(e))),
    }
}

/// A patch of one column that is not an endpoint, as an edge's owner sends it.
const PATCH: &str = "UPDATE edges SET properties = '{\"note\": 1}'::jsonb \
                     WHERE source_id = $1 AND source_type = 'task'";

async fn patch_as(scoped: &ScopedPool, who: &Viewer, task: Uuid) -> Result<u64, String> {
    let mut tx = scoped.begin_as(who).await.expect("stamped tx");
    let r = sqlx::query(PATCH).bind(task).execute(&mut *tx).await;
    match r {
        Ok(done) => Ok(done.rows_affected()),
        Err(e) => Err(sqlstate::<()>(Err(e))),
    }
}

/// The migrations up to and including `version`.
fn migrator_through(version: i64) -> sqlx::migrate::Migrator {
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version <= version)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    }
}

async fn try_migrate(pool: &PgPool, version: i64) -> Result<(), sqlx::migrate::MigrateError> {
    let mut conn = pool.acquire().await.expect("acquire");
    let ran = migrator_through(version).run(&mut *conn).await;
    release_migration_lock(&mut conn).await;
    // 001's dump header leaves session-level SETs behind.
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    ran
}

async fn migrate(pool: &PgPool, version: i64) {
    try_migrate(pool, version).await.expect("migrate");
}

/// The upgrade, with sessions of an older binary open across it.
#[sqlx::test(migrations = false)]
async fn sessions_opened_before_485_are_closed_by_it(pool: PgPool) {
    // The statements of the deleted task repository.
    const LIST: &str = "SELECT id FROM tasks WHERE state = $1 \
                        ORDER BY priority DESC, created_at ASC LIMIT $2";
    const COMPLETE: &str = "UPDATE tasks SET state = 'completed', completed_at = NOW(), \
                            updated_at = NOW() WHERE id = $1";
    const CREATE: &str = "INSERT INTO tasks (description, task_type) VALUES ($1, 'check')";

    migrate(&pool, 484).await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "task-upgrade").await;
    let claim = fixture::seed_group_claim(&pool, agent, group, "task upgrade claim").await;
    let task = seed_task(&pool, None).await;
    let member = Viewer::resolve(&pool, agent).await.expect("member viewer");
    let scoped = app_scoped(&pool).await;
    let app = fixture::downgraded_pool(&pool, "epigraph_app").await;
    let mut old = app.acquire().await.expect("the older binary's connection");

    // CALIBRATION: each statement works below 485, on the connection used again
    // after it (so its cached plans are the ones that must be re-made).
    let listed: Vec<Uuid> = sqlx::query_scalar(LIST)
        .bind("created")
        .bind(10_i64)
        .fetch_all(&mut *old)
        .await
        .expect("list below 485");
    assert_eq!(listed, vec![task]);
    sqlx::query(CREATE)
        .bind("from the older binary")
        .execute(&mut *old)
        .await
        .expect("create below 485");
    let n = sqlx::query(COMPLETE)
        .bind(task)
        .execute(&mut *old)
        .await
        .expect("complete below 485")
        .rows_affected();
    assert_eq!(n, 1);
    assert_eq!(link_as(&scoped, &member, task, claim).await, Ok(()));
    // An edge that exists before 485 (`link_as` rolls its own back).
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            owner_group_id, visibility) \
         VALUES ($1, 'task', $2, 'claim', 'RELATES_TO', $3, 'group')",
    )
    .bind(task)
    .bind(claim)
    .bind(group)
    .execute(&pool)
    .await
    .expect("an existing edge with a task end");
    assert_eq!(
        patch_as(&scoped, &member, task).await,
        Ok(1),
        "CALIBRATION: its owner patches it below 485"
    );

    migrate(&pool, 485).await;

    for state in ["created", "completed"] {
        let listed: Vec<Uuid> = sqlx::query_scalar(LIST)
            .bind(state)
            .bind(10_i64)
            .fetch_all(&mut *old)
            .await
            .expect("the older binary's list still answers");
        assert!(listed.is_empty(), "{state}: {listed:?}");
    }
    assert_eq!(
        sqlstate(sqlx::query(COMPLETE).bind(task).execute(&mut *old).await),
        "42501"
    );
    assert_eq!(
        sqlstate(sqlx::query(CREATE).bind("late").execute(&mut *old).await),
        "42501"
    );
    // The endpoint check runs as the caller: the same answer for a task that
    // exists and for one that does not, and not a permission error.
    for id in [task, Uuid::new_v4()] {
        assert_eq!(
            link_as(&scoped, &member, id, claim).await,
            Err("23503".to_string())
        );
    }
    // It runs on every UPDATE, so the owner of the existing edge is refused a
    // patch that leaves both ends alone.
    assert_eq!(
        patch_as(&scoped, &member, task).await,
        Err("23503".to_string())
    );
    let kept: i64 = sqlx::query_scalar(COUNT)
        .fetch_one(&pool)
        .await
        .expect("rows");
    assert_eq!(kept, 2, "485 changes no row");

    // A maintenance session still patches that edge, and still links a task.
    let maintenance = fixture::downgraded_pool(&pool, "epigraph_maintenance").await;
    let patched = sqlx::query(PATCH)
        .bind(task)
        .execute(&maintenance)
        .await
        .expect("maintenance patches the edge")
        .rows_affected();
    assert_eq!(patched, 1);
    sqlx::query(LINK)
        .bind(task)
        .bind(claim)
        .execute(&maintenance)
        .await
        .expect("maintenance links a task");
}

/// Every relation's row-security flags and ACL, and every policy, in `public`.
async fn catalog(pool: &PgPool) -> std::collections::BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT 'rel ' || c.relname || ' ' || c.relrowsecurity::text || ' ' \
                || c.relforcerowsecurity::text || ' ' || COALESCE(c.relacl::text, '-') \
           FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'pol ' || c.relname || '.' || p.polname || ' ' || p.polcmd::text || ' ' \
                || COALESCE(pg_get_expr(p.polqual, p.polrelid), '-') || ' ' \
                || COALESCE(pg_get_expr(p.polwithcheck, p.polrelid), '-') \
           FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid \
          WHERE c.relnamespace = 'public'::regnamespace",
    )
    .fetch_all(pool)
    .await
    .expect("catalog");
    rows.into_iter().collect()
}

fn repo_file(path: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(path),
    )
    .unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn undo_script() -> String {
    repo_file("docs/runbooks/485-undo.sql")
}

#[sqlx::test(migrations = false)]
async fn the_485_undo_returns_the_catalog_below_485(pool: PgPool) {
    migrate(&pool, 484).await;
    let task = seed_task(&pool, None).await;
    let before = catalog(&pool).await;
    migrate(&pool, 485).await;
    let through = catalog(&pool).await;
    // 485 touches this one table: its flags and grants, and its one policy.
    let changed: Vec<&String> = through.difference(&before).collect();
    assert_eq!(
        changed.len(),
        2,
        "485 changes only its own table: {changed:?}"
    );
    assert!(
        changed[0].starts_with("pol tasks.tasks_bypass_only * "),
        "{changed:?}"
    );
    assert!(
        changed[1].starts_with("rel tasks true true "),
        "{changed:?}"
    );

    // Under a later classification the undo changes nothing.
    sqlx::query("CREATE POLICY tasks_later ON tasks FOR SELECT USING (false)")
        .execute(&pool)
        .await
        .expect("a later policy");
    let later = catalog(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    assert_eq!(
        sqlstate(sqlx::raw_sql(&undo_script()).execute(&mut *conn).await),
        "55000"
    );
    sqlx::raw_sql("ROLLBACK")
        .execute(&mut *conn)
        .await
        .expect("leave the refused transaction");
    drop(conn);
    assert_eq!(catalog(&pool).await, later, "the refused undo");
    sqlx::query("DROP POLICY tasks_later ON tasks")
        .execute(&pool)
        .await
        .expect("drop the later policy");

    for run in ["first", "second"] {
        sqlx::raw_sql(&undo_script())
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        assert_eq!(catalog(&pool).await, before, "after the {run} run");
    }
    // The way back (`docs/deploy.md`, 485's row): the migrator skips the
    // recorded version, and the file applied by hand restores 485.
    migrate(&pool, 485).await;
    assert_eq!(catalog(&pool).await, before, "485 stays recorded");
    sqlx::raw_sql(&repo_file("migrations/485_tasks_maintenance_only.sql"))
        .execute(&pool)
        .await
        .expect("485 applies again by hand");
    assert_eq!(catalog(&pool).await, through, "485 is back");
    let kept: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM tasks")
        .fetch_all(&pool)
        .await
        .expect("rows");
    assert_eq!(kept, vec![task], "the row survives both ways");
}

/// 506 takes one grant from the application role and nothing else; its undo gives
/// back exactly that, and the file applied by hand takes it again.
#[sqlx::test(migrations = false)]
async fn migration_506_changes_one_grant_and_its_undo_returns_it(pool: PgPool) {
    migrate(&pool, 505).await;
    let before = catalog(&pool).await;
    migrate(&pool, 506).await;
    let through = catalog(&pool).await;
    let row = |set: &std::collections::BTreeSet<String>| {
        set.iter()
            .find(|r| r.starts_with("rel workflow_executions "))
            .cloned()
            .expect("the table's row")
    };
    assert_eq!(
        row(&before).replace("epigraph_app=arwd/", "epigraph_app=arw/"),
        row(&through),
        "DELETE goes, and no other privilege of any role"
    );
    let changed: Vec<&String> = through.difference(&before).collect();
    assert_eq!(changed, [&row(&through)], "506 changes only that row");

    for run in ["first", "second"] {
        sqlx::raw_sql(&repo_file("docs/runbooks/506-undo.sql"))
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        assert_eq!(catalog(&pool).await, before, "after the {run} run");
    }
    migrate(&pool, 506).await;
    assert_eq!(catalog(&pool).await, before, "506 stays recorded");
    sqlx::raw_sql(&repo_file(
        "migrations/506_workflow_executions_no_app_delete.sql",
    ))
    .execute(&pool)
    .await
    .expect("506 applies again by hand");
    assert_eq!(catalog(&pool).await, through, "506 is back");
}

/// The API binary refuses a database where a table of this list is not FORCEd,
/// so the entry is what makes that binary require 485.
#[test]
fn the_boot_check_protects_tasks() {
    let state = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../epigraph-api/src/state.rs"),
    )
    .expect("state.rs");
    let list = state
        .split_once("pub const FORCE_PROTECTED_SET: &[&str] = &[")
        .and_then(|(_, rest)| rest.split_once("];"))
        .expect("FORCE_PROTECTED_SET in state.rs")
        .0;
    assert!(
        list.lines().any(|l| l.trim() == "\"tasks\","),
        "state.rs FORCE_PROTECTED_SET lacks tasks"
    );
}

/// A permissive policy already on the table would widen 485's, and a tenancy
/// column means another file classified it.
#[sqlx::test(migrations = false)]
async fn it_refuses_over_another_classification(pool: PgPool) {
    migrate(&pool, 484).await;
    for (add, remove, names) in [
        (
            "CREATE POLICY tasks_open ON tasks FOR SELECT USING (true)",
            "DROP POLICY tasks_open ON tasks",
            "policy tasks_open",
        ),
        (
            "ALTER TABLE tasks ADD COLUMN owner_group_id uuid",
            "ALTER TABLE tasks DROP COLUMN owner_group_id",
            "column owner_group_id",
        ),
        (
            "ALTER TABLE tasks ADD COLUMN visibility text",
            "ALTER TABLE tasks DROP COLUMN visibility",
            "column visibility",
        ),
    ] {
        sqlx::query(add).execute(&pool).await.expect(add);
        let before = catalog(&pool).await;
        let refused = format!("{:?}", try_migrate(&pool, 485).await.expect_err(add));
        assert!(
            refused.contains("55000") && refused.contains(names),
            "{refused}"
        );
        assert_eq!(catalog(&pool).await, before, "nothing changed: {add}");
        sqlx::query(remove).execute(&pool).await.expect(remove);
    }
    migrate(&pool, 485).await;
}
