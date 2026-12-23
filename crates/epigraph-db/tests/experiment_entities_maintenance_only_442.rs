//! Migration 442 (backlog 15fc940e): `experiment_entities` is maintenance-only,
//! measured as the application role and as the maintenance role (never as the
//! harness superuser, whom row security does not bind).
//!
//! * An application session, unstamped or stamped as a team member, reads no
//!   row of it although it holds SELECT, and writes none even if a later
//!   migration grants it the privilege.
//! * The maintenance role still reads, inserts and updates it.
//! * A member still stores a mention and a triple naming an entity it cannot
//!   read: the foreign-key check does not consult row security.
//! * `docs/runbooks/442-undo.sql` returns the table exactly to what it was.
//!
//! # Verified to fail
//!
//! With the row-security statements of 442 removed,
//! `an_application_session_reads_and_writes_no_row` fails on the unstamped
//! read. With only the policy removed, `the_maintenance_role_keeps_the_table`
//! fails on its insert. With only FORCE removed, the flags assertion fails.
//! The mention-and-triple test is a control: it passes with and without 442,
//! and would fail if the foreign-key checks started to obey the policy.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use sqlx::PgPool;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

const COUNT: &str = "SELECT count(*) FROM experiment_entities";

async fn seed_entity(pool: &PgPool, name: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO experiment_entities (canonical_name, entity_type) \
         VALUES ($1, 'reagent') RETURNING id",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("seed entity")
}

fn sqlstate<T: std::fmt::Debug>(r: Result<T, sqlx::Error>) -> String {
    let e = r.expect_err("expected a database error");
    e.as_database_error()
        .and_then(|d| d.code().map(|c| c.to_string()))
        .unwrap_or_else(|| e.to_string())
}

async fn app_scoped(pool: &PgPool) -> ScopedPool {
    let url = fixture::database_url_for(pool).await;
    ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
        .await
        .expect("app-role ScopedPool")
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_application_session_reads_and_writes_no_row(pool: PgPool) {
    seed_entity(&pool, "hidden reagent").await;
    let (agent, _) = fixture::seed_agent_with_group(&pool, "ee-member").await;
    let member = Viewer::resolve(&pool, agent).await.expect("member viewer");

    // CALIBRATION: the row is there, and the application role holds SELECT, so
    // a zero below is row security and not an empty table or a missing grant.
    let all: i64 = sqlx::query_scalar(COUNT)
        .fetch_one(&pool)
        .await
        .expect("superuser count");
    assert_eq!(all, 1, "CALIBRATION: one entity is seeded");
    let can_select: bool = sqlx::query_scalar(
        "SELECT has_table_privilege('epigraph_app', 'public.experiment_entities', 'SELECT')",
    )
    .fetch_one(&pool)
    .await
    .expect("privilege");
    assert!(can_select, "CALIBRATION: the application role holds SELECT");

    let plain = fixture::downgraded_pool(&pool, "epigraph_app").await;
    let unstamped: i64 = sqlx::query_scalar(COUNT)
        .fetch_one(&plain)
        .await
        .expect("unstamped read");
    assert_eq!(unstamped, 0, "an unstamped application session reads none");

    let scoped = app_scoped(&pool).await;
    let mut read = scoped.read_as(&member).await.expect("stamped read");
    let stamped: i64 = sqlx::query_scalar(COUNT)
        .fetch_one(&mut *read)
        .await
        .expect("stamped count");
    read.commit().await.expect("close read");
    assert_eq!(stamped, 0, "a stamped team member reads none");

    // The policy itself refuses a write, whatever a later grant says (118
    // revoked the privilege, which would mask the policy here).
    sqlx::query("GRANT INSERT, UPDATE, DELETE ON experiment_entities TO epigraph_app")
        .execute(&pool)
        .await
        .expect("grant");
    let insert = "INSERT INTO experiment_entities (canonical_name, entity_type) \
                  VALUES ('forged', 'reagent')";
    let mut tx = scoped.begin_as(&member).await.expect("stamped tx");
    assert_eq!(
        sqlstate(sqlx::query(insert).execute(&mut *tx).await),
        "42501",
        "a stamped application insert is refused by the policy"
    );
    drop(tx);
    for sql in [
        "UPDATE experiment_entities SET canonical_name = 'renamed'",
        "DELETE FROM experiment_entities",
    ] {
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
          WHERE oid = 'public.experiment_entities'::regclass",
    )
    .fetch_one(&pool)
    .await
    .expect("pg_class");
    assert_eq!(flags, (true, true), "row security is ENABLEd and FORCEd");

    let maintenance = fixture::downgraded_pool(&pool, "epigraph_maintenance").await;
    let id = seed_entity(&maintenance, "maintained reagent").await;
    let updated =
        sqlx::query("UPDATE experiment_entities SET aliases = ARRAY['alias'] WHERE id = $1")
            .bind(id)
            .execute(&maintenance)
            .await
            .expect("maintenance update")
            .rows_affected();
    assert_eq!(updated, 1);
    let aliases: Vec<String> =
        sqlx::query_scalar("SELECT aliases FROM experiment_entities WHERE id = $1")
            .bind(id)
            .fetch_one(&maintenance)
            .await
            .expect("maintenance read");
    assert_eq!(aliases, vec!["alias".to_string()]);
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_member_still_stores_a_mention_and_a_triple_of_a_hidden_entity(pool: PgPool) {
    let entity = seed_entity(&pool, "referenced reagent").await;
    let (agent, group) = fixture::seed_agent_with_group(&pool, "ee-writer").await;
    let claim = fixture::seed_group_claim(&pool, agent, group, "ee claim").await;
    let member = Viewer::resolve(&pool, agent).await.expect("member viewer");
    let scoped = app_scoped(&pool).await;

    const MENTION: &str = "INSERT INTO experiment_entity_mentions \
                             (claim_id, entity_id, surface_form, mention_role, confidence) \
                           VALUES ($1, $2, 'x', 'subject', 0.9)";
    const TRIPLE: &str = "INSERT INTO experiment_triples \
                            (claim_id, subject_entity_id, predicate, object_entity_id) \
                          VALUES ($1, $2, 'reacts_with', $2)";
    for sql in [MENTION, TRIPLE] {
        let mut tx = scoped.begin_as(&member).await.expect("stamped tx");
        let n = sqlx::query(sql)
            .bind(claim)
            .bind(entity)
            .execute(&mut *tx)
            .await
            .unwrap_or_else(|e| panic!("{sql}: {e}"))
            .rows_affected();
        assert_eq!(n, 1, "{sql}");
        tx.commit().await.expect("commit");

        // The key is still enforced: an entity that does not exist is refused.
        let mut tx = scoped.begin_as(&member).await.expect("stamped tx");
        assert_eq!(
            sqlstate(
                sqlx::query(sql)
                    .bind(claim)
                    .bind(Uuid::new_v4())
                    .execute(&mut *tx)
                    .await
            ),
            "23503",
            "{sql}"
        );
        drop(tx);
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

async fn migrate(pool: &PgPool, version: i64) {
    let mut conn = pool.acquire().await.expect("acquire");
    migrator_through(version)
        .run(&mut *conn)
        .await
        .expect("migrate");
    // 001's dump header leaves session-level SETs behind.
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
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

#[sqlx::test(migrations = false)]
async fn the_442_undo_returns_the_catalog_below_442(pool: PgPool) {
    migrate(&pool, 441).await;
    let entity = seed_entity(&pool, "older reagent").await;
    let before = catalog(&pool).await;
    migrate(&pool, 442).await;
    let through = catalog(&pool).await;
    // 442 touches this one table: its flags and its one policy, no grant.
    let changed: Vec<&String> = through.difference(&before).collect();
    assert_eq!(
        changed.len(),
        2,
        "442 changes only its own table: {changed:?}"
    );
    assert!(
        changed[0].starts_with("pol experiment_entities.experiment_entities_bypass_only * "),
        "{changed:?}"
    );
    assert!(
        changed[1].starts_with("rel experiment_entities true true "),
        "{changed:?}"
    );

    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/442-undo.sql"),
    )
    .expect("442-undo.sql");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        assert_eq!(catalog(&pool).await, before, "after the {run} run");
    }
    let kept: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM experiment_entities")
        .fetch_all(&pool)
        .await
        .expect("rows");
    assert_eq!(kept, vec![entity], "the row survives both ways");
}
