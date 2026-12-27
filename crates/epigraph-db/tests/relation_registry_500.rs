//! Migration 500 and `docs/runbooks/500-undo.sql`: `OPERATED_BY` and
//! `MANUFACTURED_BY` in `relation_registry`, `associated_with` and
//! `tests_hypothesis` enforced (backlog 0bd0d926).
//!
//! Each case starts from a database migrated to the version before 500 that
//! already holds edges, and runs 500 through the migrator.

#[path = "support/migration_lock.rs"]
mod migration_lock;
use migration_lock::release_migration_lock;

#[path = "viewer_fixture.rs"]
mod fixture;

use sqlx::PgPool;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// Run every migration up to `max` on one connection and reset it: 001's
/// pg_dump header leaves session-level SETs behind.
async fn migrate_to(pool: &PgPool, max: i64) -> Result<(), sqlx::migrate::MigrateError> {
    let up_to = sqlx::migrate::Migrator {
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
    let ran = up_to.run(&mut *conn).await;
    release_migration_lock(&mut conn).await;
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    ran
}

/// (relationship, enforced) of the four relations 500 touches.
async fn rows_of_500(pool: &PgPool) -> Vec<(String, bool)> {
    sqlx::query_as(
        "SELECT relationship, enforced_on_write FROM relation_registry \
          WHERE relationship IN ('OPERATED_BY', 'MANUFACTURED_BY', 'associated_with', \
                                 'tests_hypothesis') \
          ORDER BY relationship COLLATE \"C\"",
    )
    .fetch_all(pool)
    .await
    .expect("read relation_registry")
}

fn before() -> Vec<(String, bool)> {
    ["associated_with", "tests_hypothesis"]
        .map(|r| (r.to_string(), false))
        .to_vec()
}

fn after() -> Vec<(String, bool)> {
    [
        "MANUFACTURED_BY",
        "OPERATED_BY",
        "associated_with",
        "tests_hypothesis",
    ]
    .map(|r| (r.to_string(), true))
    .to_vec()
}

async fn insert_edge(pool: &PgPool, source: (Uuid, &str), target: (Uuid, &str), rel: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(source.0)
    .bind(source.1)
    .bind(target.0)
    .bind(target.1)
    .bind(rel)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("{} -{rel}-> {}: {e}", source.1, target.1))
}

struct Seeded {
    agent: Uuid,
    claim: Uuid,
    edges: i64,
}

/// A database at the version before 500 that holds an edge of each relation
/// between each pair of types it admits, and relations 500 leaves alone.
async fn a_database_with_edges(pool: &PgPool) -> Seeded {
    migrate_to(pool, 499).await.expect("migrate to before 500");
    let (agent, _) = fixture::seed_agent_with_group(pool, "registry-500-agent").await;
    let (person, _) = fixture::seed_agent_with_group(pool, "registry-500-person").await;
    let claim = fixture::seed_public_claim(pool, agent, "registry 500: claim").await;
    let other = fixture::seed_public_claim(pool, agent, "registry 500: other claim").await;
    let activity: Uuid = sqlx::query_scalar(
        "INSERT INTO activities (activity_type, started_at) VALUES ('registry-test', now()) \
         RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("seed activity");
    let experiment: Uuid = sqlx::query_scalar(
        "INSERT INTO experiments (hypothesis_id, created_by, protocol) \
         VALUES ($1, $2, 'registry-test') RETURNING id",
    )
    .bind(claim)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("seed experiment");
    for (source, target, rel) in [
        ((agent, "agent"), (person, "agent"), "OPERATED_BY"),
        ((agent, "agent"), (person, "agent"), "MANUFACTURED_BY"),
        ((activity, "activity"), (agent, "agent"), "associated_with"),
        (
            (experiment, "experiment"),
            (agent, "agent"),
            "associated_with",
        ),
        (
            (experiment, "experiment"),
            (claim, "claim"),
            "tests_hypothesis",
        ),
        ((claim, "claim"), (other, "claim"), "refines"),
        ((claim, "claim"), (other, "claim"), "supports"),
    ] {
        insert_edge(pool, source, target, rel).await;
    }
    assert_eq!(rows_of_500(pool).await, before(), "CALIBRATION: before 500");
    Seeded {
        agent,
        claim,
        edges: count(pool).await,
    }
}

async fn count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM edges")
        .fetch_one(pool)
        .await
        .expect("count edges")
}

#[sqlx::test(migrations = false)]
async fn it_applies_where_every_edge_has_its_own_ends_and_the_undo_reverts_it(pool: PgPool) {
    let seeded = a_database_with_edges(&pool).await;
    migrate_to(&pool, 500).await.expect("500 applies");
    assert_eq!(rows_of_500(&pool).await, after());
    assert_eq!(count(&pool).await, seeded.edges, "500 changed edges");

    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/500-undo.sql");
    let undo = std::fs::read_to_string(path).expect("read 500-undo.sql");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo: {e}"));
        assert_eq!(rows_of_500(&pool).await, before(), "{run} run");
    }
    assert_eq!(count(&pool).await, seeded.edges, "the undo changed edges");
}

/// One wrong-ended edge of any of the four relations, retired ones included,
/// stops the migration, which names it and changes nothing. Without that edge
/// the same database migrates.
#[sqlx::test(migrations = false)]
async fn it_refuses_an_edge_with_other_ends_and_changes_nothing(pool: PgPool) {
    let s = a_database_with_edges(&pool).await;
    for (source, target, rel) in [
        ((s.agent, "agent"), (s.claim, "claim"), "OPERATED_BY"),
        ((s.claim, "claim"), (s.agent, "agent"), "MANUFACTURED_BY"),
        ((s.claim, "claim"), (s.agent, "agent"), "associated_with"),
        ((s.agent, "agent"), (s.claim, "claim"), "tests_hypothesis"),
    ] {
        let edge = insert_edge(&pool, source, target, rel).await;
        sqlx::query("UPDATE edges SET valid_to = now() WHERE id = $1")
            .bind(edge)
            .execute(&pool)
            .await
            .expect("retire the edge");
        let refused = format!(
            "{:?}",
            migrate_to(&pool, 500).await.expect_err("500 must refuse")
        );
        assert!(
            refused.contains(&format!("{} -{rel}-> {}: 1", source.1, target.1))
                && refused.contains("nothing was changed"),
            "{rel}: {refused}"
        );
        assert_eq!(rows_of_500(&pool).await, before(), "{rel}: changed rows");
        sqlx::query("DELETE FROM edges WHERE id = $1")
            .bind(edge)
            .execute(&pool)
            .await
            .expect("delete the edge");
    }
    migrate_to(&pool, 500)
        .await
        .expect("500 applies once clean");
    assert_eq!(rows_of_500(&pool).await, after());
}

/// 500 enforces the types 416 gave the two relations. Where a row holds other
/// types it stops and changes nothing; with 416's types back it applies.
#[sqlx::test(migrations = false)]
async fn it_refuses_rows_whose_types_are_not_those_of_416(pool: PgPool) {
    a_database_with_edges(&pool).await;
    for (rel, altered, original) in [
        ("associated_with", "{activity}", "{activity,experiment}"),
        ("tests_hypothesis", "{experiment,claim}", "{experiment}"),
    ] {
        let set_domain = |types: &'static str| {
            sqlx::query(
                "UPDATE relation_registry SET domain_types = $2::text[] WHERE relationship = $1",
            )
            .bind(rel)
            .bind(types)
            .execute(&pool)
        };
        assert_eq!(
            set_domain(altered)
                .await
                .expect("alter the row")
                .rows_affected(),
            1
        );
        let refused = format!(
            "{:?}",
            migrate_to(&pool, 500).await.expect_err("500 must refuse")
        );
        assert!(
            refused.contains("with the types 416 gave them")
                && refused.contains("nothing was changed"),
            "{rel}: {refused}"
        );
        assert_eq!(rows_of_500(&pool).await, before(), "{rel}: changed rows");
        set_domain(original).await.expect("restore the row");
    }
    migrate_to(&pool, 500).await.expect("500 applies on 416's");
    assert_eq!(rows_of_500(&pool).await, after());
}

/// A role that row security filters cannot say that no edge is wrong-ended.
#[sqlx::test(migrations = false)]
async fn it_refuses_a_role_that_does_not_read_every_edge(pool: PgPool) {
    a_database_with_edges(&pool).await;
    let sql = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../migrations/500_relation_registry_agent_links.sql"),
    )
    .expect("read 500");
    let mut tx = pool.begin().await.expect("begin");
    sqlx::raw_sql("SET LOCAL SESSION AUTHORIZATION epigraph_app")
        .execute(&mut *tx)
        .await
        .expect("become the application role");
    let refused = sqlx::raw_sql(&sql)
        .execute(&mut *tx)
        .await
        .expect_err("a filtered role must be refused")
        .to_string();
    assert!(
        refused.contains("does not read every row of edges"),
        "{refused}"
    );
    tx.rollback().await.expect("rollback");
    assert_eq!(rows_of_500(&pool).await, before());
}
