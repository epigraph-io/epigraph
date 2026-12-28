//! Migration 537 (backlog 75d6dd3c), measured as the application role and as the
//! maintenance role (never as the harness superuser, whom row security does not
//! bind).
//!
//! * `source_artifacts`: an application session reads no row although it holds
//!   SELECT, and writes none even if a later migration grants it. The maintenance
//!   role and 494's definer still read the table.
//! * An application session makes no new edge onto an artifact; the owner of an
//!   existing one still reads, ends, edits and re-points it.
//! * `activities`: the application role completes an activity, and holds no
//!   DELETE and no UPDATE of another column.
//! * 537 gives up behind an open reader, refuses over another classification,
//!   classifies the other table shape (478), and `docs/runbooks/537-undo.sql`
//!   returns the catalog.

#[path = "support/migration_lock.rs"]
mod migration_lock;
use migration_lock::release_migration_lock;

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::ActivityRepository;
use epigraph_db::{ScopedPool, SessionGucMode};
use sqlx::PgPool;
use std::collections::BTreeSet;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

const FILE: &str = "migrations/537_source_artifacts_maintenance_activity_grants.sql";
const UNDO: &str = "docs/runbooks/537-undo.sql";
const COUNT: &str = "SELECT count(*) FROM source_artifacts";
/// Every UPDATE the application role holds on a column of `activities`.
const UPDATABLE: &str = "SELECT a.attname::text FROM pg_attribute a \
     WHERE a.attrelid = 'public.activities'::regclass AND a.attnum > 0 AND NOT a.attisdropped \
       AND has_column_privilege('epigraph_app', a.attrelid, a.attnum, 'UPDATE') ORDER BY 1";

async fn seed_artifact(pool: &PgPool, agent: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO source_artifacts (agent_id, name) VALUES ($1, 'a file') RETURNING id",
    )
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("seed artifact")
}

/// The SQLSTATE of a refusal, `None` when the statement ran.
fn code<T>(r: &Result<T, sqlx::Error>) -> Option<String> {
    r.as_ref().err().map(|e| {
        e.as_database_error()
            .and_then(|d| d.code())
            .unwrap_or_else(|| panic!("not a database error: {e}"))
            .into_owned()
    })
}

const DENIED: Option<&str> = Some("42501");
const NO_SUCH_END: Option<&str> = Some("23503");

async fn app_scoped(pool: &PgPool) -> ScopedPool {
    let url = fixture::database_url_for(pool).await;
    ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
        .await
        .expect("app-role ScopedPool")
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_application_session_reads_and_writes_no_artifact(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "artifact-agent").await;
    seed_artifact(&pool, agent).await;
    let member = Viewer::resolve(&pool, agent).await.expect("viewer");
    let all: i64 = sqlx::query_scalar(COUNT).fetch_one(&pool).await.unwrap();
    assert_eq!(all, 1, "CALIBRATION: one artifact is seeded");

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
    assert_eq!(stamped, 0, "the agent the artifact names reads none");

    let insert = format!("INSERT INTO source_artifacts (agent_id, name) VALUES ('{agent}', 'x')");
    let update = "UPDATE source_artifacts SET name = 'x'";
    let delete = "DELETE FROM source_artifacts";
    for sql in [insert.as_str(), update, delete] {
        let mut tx = scoped.begin_as(&member).await.expect("stamped tx");
        let ran = sqlx::query(sql).execute(&mut *tx).await;
        assert_eq!(code(&ran).as_deref(), DENIED, "no write is granted: {sql}");
    }

    // The policy itself refuses a write, whatever a later grant says.
    sqlx::query("GRANT INSERT, UPDATE, DELETE ON source_artifacts TO epigraph_app")
        .execute(&pool)
        .await
        .expect("grant");
    let mut tx = scoped.begin_as(&member).await.expect("stamped tx");
    let ran = sqlx::query(&insert).execute(&mut *tx).await;
    assert_eq!(code(&ran).as_deref(), DENIED, "the policy refuses a row");
    drop(tx);
    for sql in [update, delete] {
        let mut tx = scoped.begin_as(&member).await.expect("stamped tx");
        let done = sqlx::query(sql).execute(&mut *tx).await.expect(sql);
        assert_eq!(done.rows_affected(), 0, "no row is reachable for: {sql}");
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_maintenance_role_keeps_the_table(pool: PgPool) {
    let flags: (bool, bool) = sqlx::query_as(
        "SELECT relrowsecurity, relforcerowsecurity FROM pg_class \
          WHERE oid = 'public.source_artifacts'::regclass",
    )
    .fetch_one(&pool)
    .await
    .expect("pg_class");
    assert_eq!(flags, (true, true), "row security is ENABLEd and FORCEd");

    let (agent, _) = fixture::seed_agent_with_group(&pool, "artifact-maintenance").await;
    let maintenance = fixture::downgraded_pool(&pool, "epigraph_maintenance").await;
    let id = seed_artifact(&maintenance, agent).await;
    let done = sqlx::query("UPDATE source_artifacts SET name = 'renamed' WHERE id = $1")
        .bind(id)
        .execute(&maintenance)
        .await
        .expect("maintenance update");
    assert_eq!(done.rows_affected(), 1);
    let name: String = sqlx::query_scalar("SELECT name FROM source_artifacts WHERE id = $1")
        .bind(id)
        .fetch_one(&maintenance)
        .await
        .expect("maintenance read");
    assert_eq!(name, "renamed");
}

/// 494's rule runs as the maintenance role, which FORCE binds. Asked from an
/// application session, so only the policy's definer arm can admit the read.
#[sqlx::test(migrations = "../../migrations")]
async fn an_artifact_still_makes_its_agent_a_principal(pool: PgPool) {
    let agent: Uuid = sqlx::query_scalar(
        "INSERT INTO agents (public_key, key_kind) \
         VALUES (decode(repeat('5b', 32), 'hex'), 'seed-derived') RETURNING id",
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
        sqlx::query_scalar::<_, Option<String>>("SELECT epigraph_agent_principal_reason($1)")
            .bind(agent)
            .fetch_one(&app)
            .await
            .expect("principal reason")
    };
    assert_eq!(reason().await, None, "CALIBRATION: not a principal yet");
    seed_artifact(&pool, agent).await;
    let found = reason().await.expect("the artifact makes it one");
    assert!(found.contains("artifact"), "{found}");
}

/// What an application session gets on an edge with an artifact end: no new one,
/// with one answer for an artifact that exists and one that does not, and every
/// change of its own existing edge that leaves the artifact end and the audience
/// alone.
#[sqlx::test(migrations = "../../migrations")]
async fn existing_artifact_edges_stay_usable_and_new_ones_are_refused(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "artifact-edges").await;
    let claim = fixture::seed_group_claim(&pool, agent, group, "drawn from a file").await;
    let sibling = fixture::seed_group_claim(&pool, agent, group, "its restatement").await;
    let (_, second) = fixture::seed_agent_with_group(&pool, "artifact-second").await;
    fixture::seed_membership(&pool, agent, second, "writer").await;
    let elsewhere = fixture::seed_group_claim(&pool, agent, second, "another group's").await;
    let artifact = seed_artifact(&pool, agent).await;
    let other = seed_artifact(&pool, agent).await;
    let edge: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'source_artifact', 'derived_from') RETURNING id",
    )
    .bind(claim)
    .bind(artifact)
    .fetch_one(&pool)
    .await
    .expect("an existing edge");
    let member = Viewer::resolve(&pool, agent).await.expect("viewer");
    let app = app_scoped(&pool).await;

    for id in [artifact, Uuid::new_v4()] {
        let mut tx = app.begin_as(&member).await.expect("stamped tx");
        // `routes/edges.rs::entity_exists` asks this first.
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM source_artifacts WHERE id = $1)")
                .bind(id)
                .fetch_one(&mut *tx)
                .await
                .expect("the existence check answers");
        assert!(!exists);
        let ran = sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, 'claim', $2, 'source_artifact', 'derived_from')",
        )
        .bind(claim)
        .bind(id)
        .execute(&mut *tx)
        .await;
        assert_eq!(code(&ran).as_deref(), NO_SUCH_END, "a new edge");
    }

    let mut read = app.read_as(&member).await.expect("stamped read");
    let seen: i64 = sqlx::query_scalar("SELECT count(*) FROM edges WHERE id = $1")
        .bind(edge)
        .fetch_one(&mut *read)
        .await
        .expect("read the edge");
    read.commit().await.expect("close read");
    assert_eq!(seen, 1, "the edge keeps its reader");

    for (set, arg, expected) in [
        ("properties = '{\"note\": 1}'::jsonb", claim, None),
        ("source_id = $2", sibling, None),
        ("target_id = $2", other, NO_SUCH_END),
        // Another group's claim changes who reads the edge: both ends are checked.
        ("source_id = $2", elsewhere, NO_SUCH_END),
        ("valid_to = now()", claim, None),
    ] {
        let mut tx = app.begin_as(&member).await.expect("stamped tx");
        let ran = sqlx::query(&format!(
            "UPDATE edges SET {set} WHERE id = $1 AND $2::uuid IS NOT NULL"
        ))
        .bind(edge)
        .bind(arg)
        .execute(&mut *tx)
        .await;
        if let Ok(done) = &ran {
            assert_eq!(done.rows_affected(), 1, "{set}: the caller's own edge");
        }
        assert_eq!(code(&ran).as_deref(), expected, "{set}");
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_application_role_completes_an_activity_and_changes_nothing_else(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "activity-agent").await;
    let member = Viewer::resolve(&pool, agent).await.expect("viewer");
    let app = app_scoped(&pool).await;

    for extra in [None, Some(serde_json::json!({"rows": 3}))] {
        let mut tx = app.begin_as(&member).await.expect("stamped tx");
        let id = ActivityRepository::create(
            &mut *tx,
            "ingestion",
            chrono::Utc::now(),
            Some(agent),
            Some("a run"),
            serde_json::json!({"kept": true}),
        )
        .await
        .expect("the application role records an activity");
        ActivityRepository::complete(&mut *tx, id, chrono::Utc::now(), extra.clone())
            .await
            .expect("and completes it");
        let done = ActivityRepository::get_by_id(&mut *tx, id)
            .await
            .expect("read")
            .expect("the activity");
        tx.commit().await.expect("commit");
        assert!(done.ended_at.is_some());
        assert_eq!(done.properties["kept"], true);
        assert_eq!(done.properties.get("rows").is_some(), extra.is_some());
    }

    let columns: Vec<String> = sqlx::query_scalar(UPDATABLE)
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(columns, ["ended_at", "properties"]);
    for sql in [
        "DELETE FROM activities",
        "UPDATE activities SET agent_id = NULL",
        "UPDATE activities SET activity_type = 'other'",
        "UPDATE activities SET started_at = now(), ended_at = now()",
        "UPDATE activities SET description = 'other'",
    ] {
        let mut tx = app.begin_as(&member).await.expect("stamped tx");
        let ran = sqlx::query(sql).execute(&mut *tx).await;
        assert_eq!(code(&ran).as_deref(), DENIED, "{sql}");
    }
}

/// The migrations up to and including `version`.
async fn try_migrate(pool: &PgPool, version: i64) -> Result<(), sqlx::migrate::MigrateError> {
    let migrator = sqlx::migrate::Migrator {
        migrations: MIGRATOR
            .migrations
            .iter()
            .filter(|m| m.version <= version)
            .cloned()
            .collect::<Vec<_>>()
            .into(),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    };
    let mut conn = pool.acquire().await.expect("acquire");
    let ran = migrator.run(&mut *conn).await;
    release_migration_lock(&mut conn).await;
    // 001's dump header leaves session-level SETs behind.
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    ran
}

async fn exec(pool: &PgPool, sql: &str) {
    sqlx::raw_sql(sql)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
}

/// A file of this repository, in one transaction (an undo brings its own).
async fn apply(pool: &PgPool, path: &str) -> Result<(), sqlx::Error> {
    let sql = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(path),
    )
    .unwrap_or_else(|e| panic!("{path}: {e}"));
    let mut conn = pool.acquire().await.expect("acquire");
    let ran = sqlx::raw_sql(&sql).execute(&mut *conn).await;
    sqlx::raw_sql("ROLLBACK; RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("leave a refused transaction");
    ran.map(|_| ())
}

/// Every relation's row-security flags and grants, every column grant, and every
/// policy, in `public`.
async fn catalog(pool: &PgPool) -> BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT 'rel ' || c.relname || ' ' || c.relrowsecurity::text || ' ' \
                || c.relforcerowsecurity::text || ' ' || COALESCE(c.relacl::text, '-') \
           FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'col ' || c.relname || '.' || a.attname || ' ' || a.attacl::text \
           FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid \
          WHERE c.relnamespace = 'public'::regnamespace AND a.attacl IS NOT NULL \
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

#[sqlx::test(migrations = false)]
async fn the_537_undo_returns_the_catalog_below_537(pool: PgPool) {
    try_migrate(&pool, 536).await.expect("migrate");
    let (agent, _) = fixture::seed_agent_with_group(&pool, "artifact-undo").await;
    let artifact = seed_artifact(&pool, agent).await;
    let before = catalog(&pool).await;
    try_migrate(&pool, 537).await.expect("migrate");
    let through = catalog(&pool).await;
    let changed: Vec<String> = through
        .difference(&before)
        .map(|r| r.split(' ').take(2).collect::<Vec<_>>().join(" "))
        .collect();
    assert_eq!(
        changed,
        [
            "col activities.ended_at",
            "col activities.properties",
            "pol source_artifacts.source_artifacts_bypass_only",
            "rel activities",
            "rel source_artifacts",
        ],
        "537 changes only these"
    );

    // Under a later classification of either table the undo changes nothing.
    for table in ["source_artifacts", "activities"] {
        exec(
            &pool,
            &format!("CREATE POLICY later ON {table} FOR SELECT USING (false)"),
        )
        .await;
        let later = catalog(&pool).await;
        let refused = apply(&pool, UNDO).await;
        assert_eq!(code(&refused).as_deref(), Some("55000"), "{table}");
        assert_eq!(catalog(&pool).await, later, "the refused undo: {table}");
        exec(&pool, &format!("DROP POLICY later ON {table}")).await;
    }

    for run in ["first", "second"] {
        apply(&pool, UNDO).await.expect(run);
        assert_eq!(catalog(&pool).await, before, "after the {run} run");
    }
    for run in ["first", "second"] {
        apply(&pool, FILE).await.expect(run);
        assert_eq!(catalog(&pool).await, through, "537 by hand, {run} run");
    }
    let kept: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM source_artifacts")
        .fetch_all(&pool)
        .await
        .expect("rows");
    assert_eq!(kept, [artifact], "the row survives both ways");
}

/// 537 gives up behind an open reader of the table instead of queueing, which
/// would block every later reader, and changes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn it_gives_up_behind_an_open_reader_and_changes_nothing(pool: PgPool) {
    apply(&pool, UNDO).await.expect("below 537");
    let before = catalog(&pool).await;
    let mut reader = pool.begin().await.expect("tx");
    sqlx::query(COUNT)
        .execute(&mut *reader)
        .await
        .expect("read and stay open");
    // Without a timeout of its own the file would wait for the reader for ever.
    let ran = tokio::time::timeout(std::time::Duration::from_secs(30), apply(&pool, FILE))
        .await
        .expect("537 gives up by itself");
    assert_eq!(code(&ran).as_deref(), Some("55P03"), "lock_not_available");
    assert_eq!(catalog(&pool).await, before);
    reader.rollback().await.expect("close the reader");
    apply(&pool, FILE).await.expect("537 after the reader left");
}

/// A permissive policy already on the table would widen 537's, and a tenancy
/// column means another file classified it. The other shape of the table (478)
/// is classified like this one.
#[sqlx::test(migrations = false)]
async fn it_refuses_another_classification_and_takes_the_other_shape(pool: PgPool) {
    try_migrate(&pool, 536).await.expect("migrate");
    exec(
        &pool,
        "DROP TABLE source_artifacts; \
         CREATE TABLE source_artifacts ( \
             id uuid PRIMARY KEY DEFAULT gen_random_uuid(), \
             kind character varying NOT NULL, \
             source_type character varying NOT NULL, \
             source_id uuid, \
             tier character varying NOT NULL DEFAULT 'hot'); \
         GRANT SELECT, INSERT, UPDATE ON source_artifacts TO epigraph_maintenance; \
         GRANT SELECT, INSERT, UPDATE, DELETE ON source_artifacts TO epigraph_app; \
         INSERT INTO source_artifacts (kind, source_type) VALUES ('file', 'paper')",
    )
    .await;
    for (add, remove, names) in [
        (
            "CREATE POLICY artifacts_open ON source_artifacts FOR SELECT USING (true)",
            "DROP POLICY artifacts_open ON source_artifacts",
            "policy artifacts_open",
        ),
        (
            "ALTER TABLE source_artifacts ADD COLUMN owner_group_id uuid",
            "ALTER TABLE source_artifacts DROP COLUMN owner_group_id",
            "column owner_group_id",
        ),
        (
            "ALTER TABLE source_artifacts ADD COLUMN visibility text",
            "ALTER TABLE source_artifacts DROP COLUMN visibility",
            "column visibility",
        ),
    ] {
        exec(&pool, add).await;
        let before = catalog(&pool).await;
        let refused = format!("{:?}", try_migrate(&pool, 537).await.expect_err(add));
        assert!(
            refused.contains("55000") && refused.contains(names),
            "{refused}"
        );
        assert_eq!(catalog(&pool).await, before, "nothing changed: {add}");
        exec(&pool, remove).await;
    }

    try_migrate(&pool, 537).await.expect("the other shape");
    let app = fixture::downgraded_pool(&pool, "epigraph_app").await;
    let maintenance = fixture::downgraded_pool(&pool, "epigraph_maintenance").await;
    for (who, expected) in [(&app, 0_i64), (&maintenance, 1)] {
        let n: i64 = sqlx::query_scalar(COUNT).fetch_one(who).await.unwrap();
        assert_eq!(n, expected);
    }
    let ran = sqlx::query("DELETE FROM source_artifacts")
        .execute(&app)
        .await;
    assert_eq!(code(&ran).as_deref(), DENIED, "537 repeats 118's revoke");
}

/// The API binary refuses a database where a table of this list is not FORCEd,
/// so the entry is what makes that binary require 537.
#[test]
fn the_boot_check_protects_source_artifacts() {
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
        list.lines().any(|l| l.trim() == "\"source_artifacts\","),
        "state.rs FORCE_PROTECTED_SET lacks source_artifacts"
    );
}
