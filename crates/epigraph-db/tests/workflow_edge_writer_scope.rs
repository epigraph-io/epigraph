//! Migration 409 (backlog 0239f852): `epigraph_edge_writer_scope` admits a
//! WORKFLOW end, so a both-public workflow reference or `executes` edge is
//! its writer's rather than the world group's.
//!
//! What these pin, on a fresh database:
//! * a stamped writer's both-public `workflow -> workflow` and
//!   `workflow -> claim` edges are owned by its writer group, and a
//!   principal-less INSERT still lands world-owned (120's rule, unchanged);
//! * the re-statement keeps the function's signature, language, volatility,
//!   security mode, search path, owner and ACL;
//! * 409 refuses (55000, nothing changed, not recorded) over a body that is
//!   not 120's, so it never silently reverts a re-statement made before it;
//! * `docs/runbooks/409-undo.sql`, applied twice, restores 120's body with the
//!   same attributes, and refuses over a foreign body.
//!
//! The MCP tool behaviour that rides on it (references touching group-private
//! workflows, the writer's patch and retract on the application role) is in
//! `crates/epigraph-mcp/tests/workflow_reference_writer_owned.rs`.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use sqlx::migrate::Migrator;
use sqlx::{PgConnection, PgPool};
use std::borrow::Cow;
use uuid::Uuid;

static MIGRATOR: Migrator = sqlx::migrate!("../../migrations");

const MIGRATION_409: i64 = 409;
const WORLD: Uuid = Uuid::nil();

/// `md5(prosrc)` of 120's body (`migrations/120_writer_owned_edges.sql`).
const BODY_120_MD5: &str = "0b969be2cba076e02f352d0613a20260";

fn up_to(max: i64) -> Migrator {
    Migrator {
        migrations: Cow::Owned(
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
    }
}

/// Run `migrator` on one connection and reset it: 001's pg_dump header leaves
/// session-level SETs behind.
async fn migrate(pool: &PgPool, migrator: &Migrator) {
    let mut conn = pool.acquire().await.expect("acquire");
    migrator.run(&mut *conn).await.expect("migrate");
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
}

/// `(md5(prosrc), every other attribute CREATE OR REPLACE must keep)`.
async fn facts(pool: &PgPool) -> (String, String) {
    sqlx::query_as(
        "SELECT md5(p.prosrc), \
                concat_ws(' | ', pg_get_function_identity_arguments(p.oid), \
                          pg_get_function_result(p.oid), l.lanname, p.provolatile::text, \
                          p.prosecdef::text, array_to_string(p.proconfig, ','), \
                          pg_get_userbyid(p.proowner), coalesce(p.proacl::text, '<default>')) \
           FROM pg_proc p JOIN pg_language l ON l.oid = p.prolang \
          WHERE p.oid = 'public.epigraph_edge_writer_scope(text, text)'::regprocedure",
    )
    .fetch_one(pool)
    .await
    .expect("read the scope's catalog row")
}

async fn scope(pool: &PgPool, s: &str, t: &str) -> bool {
    sqlx::query_scalar("SELECT public.epigraph_edge_writer_scope($1, $2)")
        .bind(s)
        .bind(t)
        .fetch_one(pool)
        .await
        .expect("scope")
}

fn undo_sql() -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/409-undo.sql"),
    )
    .expect("the 409 undo runbook")
}

fn sqlstate(e: &sqlx::Error) -> Option<String> {
    e.as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .map(|c| c.into_owned())
}

/// Stamp `conn` for `agent` exactly as `ScopedPool::begin_as` would, or clear
/// the stamp (`None`).
async fn stamp(conn: &mut PgConnection, pool: &PgPool, agent: Option<Uuid>) {
    let (groups, writable, principal) = match agent {
        Some(agent) => {
            let v = Viewer::resolve(pool, agent).await.expect("resolve viewer");
            (
                csv(v.group_bind().expect("scoped viewer")),
                csv(v.writable_groups()),
                agent.to_string(),
            )
        }
        None => (String::new(), String::new(), String::new()),
    };
    sqlx::query(
        "SELECT set_config('epigraph.group_ids', $1, false), \
                set_config('epigraph.writable_group_ids', $2, false), \
                set_config('epigraph.principal_id', $3, false)",
    )
    .bind(groups)
    .bind(writable)
    .bind(principal)
    .execute(&mut *conn)
    .await
    .expect("stamp session gucs");
}

fn csv(ids: &[Uuid]) -> String {
    ids.iter()
        .map(Uuid::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

async fn public_workflow(pool: &PgPool, owner: Uuid, name: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, goal, visibility, owner_group_id) \
         VALUES ($1, $2, 'a goal', 'public', $3)",
    )
    .bind(id)
    .bind(format!("{name}-{id}"))
    .bind(owner)
    .execute(pool)
    .await
    .expect("seed a public workflow");
    id
}

/// `(owner_group_id, visibility, writer_group_id)` of an edge.
type Owned = (Uuid, String, Option<Uuid>);

/// An edge INSERT on `conn` as it is stamped, returning its [`Owned`].
async fn insert_edge(
    conn: &mut PgConnection,
    source: (Uuid, &str),
    target: (Uuid, &str),
    relationship: &str,
) -> Owned {
    sqlx::query_as(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, $3, $4, $5) \
         RETURNING owner_group_id, visibility::text, writer_group_id",
    )
    .bind(source.0)
    .bind(source.1)
    .bind(target.0)
    .bind(target.1)
    .bind(relationship)
    .fetch_one(&mut *conn)
    .await
    .unwrap_or_else(|e| panic!("insert the {relationship} edge: {e}"))
}

/// A stamped privileged-harness INSERT of a `workflow -> workflow` `invokes`.
async fn stamped_invokes(pool: &PgPool, agent: Uuid, w1: Uuid, w2: Uuid) -> Owned {
    let mut conn = pool.acquire().await.expect("acquire");
    stamp(&mut conn, pool, Some(agent)).await;
    let owned = insert_edge(&mut conn, (w1, "workflow"), (w2, "workflow"), "invokes").await;
    stamp(&mut conn, pool, None).await;
    owned
}

/// The write-time stamp reads the widened scope: a stamped writer's
/// both-public workflow edges are its writer group's; a principal-less
/// INSERT (a maintenance login, a backfill) still lands world-owned, and an
/// agent end (AUTHORED) stays out of scope.
#[sqlx::test(migrations = "../../migrations")]
async fn a_stamped_writers_public_workflow_edges_are_its_own(pool: PgPool) {
    let (author, _) = fixture::seed_agent_with_group(&pool, "409-author").await;
    let (w, w_g) = fixture::seed_agent_with_group(&pool, "409-writer").await;
    let w1 = public_workflow(&pool, w_g, "409-w1").await;
    let w2 = public_workflow(&pool, w_g, "409-w2").await;
    let step = fixture::seed_public_claim(&pool, author, "409 public step").await;
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(&pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: the arm is vacuous"
    );

    let p = pool.clone();
    let (stamped, authored) = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, &p, Some(w)).await;
        let mut stamped = Vec::new();
        for (source, target, rel) in [
            ((w1, "workflow"), (w2, "workflow"), "invokes"),
            ((w1, "workflow"), (w2, "workflow"), "depends_on"),
            ((w1, "workflow"), (step, "claim"), "executes"),
            ((step, "claim"), (w2, "workflow"), "invokes"),
        ] {
            let owned = insert_edge(&mut conn, source, target, rel).await;
            stamped.push((rel, source.1, target.1, owned));
        }
        let authored = insert_edge(&mut conn, (w, "agent"), (w1, "workflow"), "AUTHORED").await;
        stamp(&mut conn, &p, None).await;
        (conn, (stamped, authored))
    })
    .await;
    for (rel, s, t, owned) in stamped {
        assert_eq!(
            owned,
            (w_g, "public".to_string(), Some(w_g)),
            "{rel} {s} -> {t}: a stamped writer's both-public workflow edge is its own"
        );
    }
    assert_eq!(
        authored,
        (WORLD, "public".to_string(), Some(w_g)),
        "an agent end is still structural, its author recorded"
    );

    // A principal-less INSERT (a maintenance login, a backfill) is world's.
    let mut conn = pool.acquire().await.expect("acquire");
    let owned = insert_edge(&mut conn, (w2, "workflow"), (w1, "workflow"), "depends_on").await;
    assert_eq!(
        owned,
        (WORLD, "public".to_string(), None),
        "no principal: world-owned"
    );
}

/// 409 keeps every attribute but the body, and the undo, run twice, puts
/// 120's body back with the same attributes; a stamped writer's both-public
/// workflow edge is then world-owned again.
#[sqlx::test(migrations = false)]
async fn the_381_undo_restores_120s_scope(pool: PgPool) {
    migrate(&pool, &up_to(MIGRATION_409 - 1)).await;
    let (md5_before, attrs_before) = facts(&pool).await;
    assert_eq!(
        md5_before, BODY_120_MD5,
        "CALIBRATION: 120's body below 409"
    );
    assert!(!scope(&pool, "workflow", "claim").await, "CALIBRATION");

    migrate(&pool, &up_to(MIGRATION_409)).await;
    let (md5_at, attrs_at) = facts(&pool).await;
    assert_ne!(md5_at, BODY_120_MD5, "409 re-stated the body");
    assert_eq!(attrs_at, attrs_before, "409 keeps every other attribute");
    assert!(scope(&pool, "workflow", "claim").await);
    assert!(scope(&pool, "workflow", "workflow").await);
    assert!(scope(&pool, "claim", "workflow").await);

    let undo = undo_sql();
    for run in 1..=2 {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the undo applies (run {run}): {e}"));
    }
    assert_eq!(
        facts(&pool).await,
        (md5_before, attrs_before),
        "120's body and attributes"
    );
    for (s, t) in [
        ("workflow", "claim"),
        ("workflow", "workflow"),
        ("claim", "workflow"),
    ] {
        assert!(!scope(&pool, s, t).await, "undone: ({s}, {t})");
    }
    assert!(scope(&pool, "claim", "claim").await, "120's scope intact");

    let (agent, group) = fixture::seed_agent_with_group(&pool, "409-undo-writer").await;
    let w1 = public_workflow(&pool, group, "409-undo-w1").await;
    let w2 = public_workflow(&pool, group, "409-undo-w2").await;
    let (owner, _, writer) = stamped_invokes(&pool, agent, w1, w2).await;
    assert_eq!(writer, Some(group), "CALIBRATION: the author record");
    assert_eq!(owner, WORLD, "below 409 the edge is world-owned again");
}

/// The undo refuses over a body that is neither 409's nor 120's, and changes
/// nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn the_381_undo_refuses_a_foreign_body(pool: PgPool) {
    sqlx::raw_sql(
        "CREATE OR REPLACE FUNCTION public.epigraph_edge_writer_scope(src_type text, tgt_type text) \
         RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp \
         AS $$ SELECT false $$",
    )
    .execute(&pool)
    .await
    .expect("a re-statement made after 409");
    let at = facts(&pool).await;
    let e = sqlx::raw_sql(&undo_sql())
        .execute(&pool)
        .await
        .expect_err("the undo refuses a foreign body");
    assert_eq!(sqlstate(&e).as_deref(), Some("55000"), "{e}");
    assert_eq!(facts(&pool).await, at, "nothing changed");
}

/// 409 refuses (55000) over a body that is not 120's: nothing is changed and
/// 409 is not recorded as applied.
#[sqlx::test(migrations = false)]
async fn migration_381_refuses_over_a_body_that_is_not_120s(pool: PgPool) {
    migrate(&pool, &up_to(MIGRATION_409 - 1)).await;
    sqlx::raw_sql(
        "CREATE OR REPLACE FUNCTION public.epigraph_edge_writer_scope(src_type text, tgt_type text) \
         RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp \
         AS $$ SELECT COALESCE(src_type = 'claim' AND tgt_type = 'claim', false) $$",
    )
    .execute(&pool)
    .await
    .expect("a re-statement made outside 120");
    let at = facts(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let e = up_to(MIGRATION_409)
        .run(&mut *conn)
        .await
        .expect_err("409 refuses over a body that is not 120's");
    drop(conn.detach());
    let code = match &e {
        sqlx::migrate::MigrateError::Execute(err)
        | sqlx::migrate::MigrateError::ExecuteMigration(err, _) => sqlstate(err),
        _ => None,
    };
    assert_eq!(code.as_deref(), Some("55000"), "{e}");
    assert_eq!(facts(&pool).await, at, "nothing was changed");
    let applied: Option<i64> =
        sqlx::query_scalar("SELECT version FROM _sqlx_migrations WHERE version = $1")
            .bind(MIGRATION_409)
            .fetch_optional(&pool)
            .await
            .expect("read _sqlx_migrations");
    assert_eq!(applied, None, "409 is not recorded as applied");
}
