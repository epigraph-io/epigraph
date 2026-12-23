//! Migration 413 (backlog 0239f852; operator ruling 2026-12-06, option 1): a
//! both-public edge with a WORKFLOW end is owned by the owning group of its
//! SOURCE end (`epigraph_edge_source_owned`): a plan's `executes` edge by the
//! plan's group, a reference between workflows by the source workflow's, a
//! step claim's `invokes` of a workflow by the step claim's. Never by its
//! writer, never by its target.
//!
//! What these pin, on a fresh database:
//! * on the application role, a stamped writer whose own (default) group is
//!   neither end's: each of those edges lands in its SOURCE end's group, with
//!   the writer recorded as provenance only; a claim -> workflow edge from a
//!   claim the writer cannot write is refused with nothing written; an agent
//!   end (`AUTHORED`) stays world-owned;
//! * 413 refuses (55000, nothing changed, not recorded) over a trigger body
//!   that is not 284's, so it never silently reverts a re-statement made
//!   before it;
//! * `docs/runbooks/413-undo.sql`, applied twice, restores 284's trigger and
//!   406's publicize bodies and drops the predicate, and refuses over a
//!   foreign body.
//!
//! The MCP tool behaviour that rides on it is in
//! `crates/epigraph-mcp/tests/workflow_reference_writer_owned.rs`.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use sqlx::migrate::Migrator;
use sqlx::{PgConnection, PgPool};
use std::borrow::Cow;
use uuid::Uuid;

static MIGRATOR: Migrator = sqlx::migrate!("../../migrations");

const MIGRATION_413: i64 = 413;
const WORLD: Uuid = Uuid::nil();

/// `md5(prosrc)` of 284's `epigraph_edges_tenancy` and 406's
/// `epigraph_publicize_claims`, the bodies 413 re-states.
const BODY_284_MD5: &str = "83dbb7a19239ba6ec80d7b9094612e29";
const BODY_406_MD5: &str = "b21e95d0e341c121bd0cb68a1f41311d";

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

/// `(md5 of the trigger body, md5 of the publicize body, whether 413's
/// predicate exists)`.
async fn facts(pool: &PgPool) -> (String, String, bool) {
    sqlx::query_as(
        "SELECT (SELECT md5(prosrc) FROM pg_proc \
                  WHERE oid = 'public.epigraph_edges_tenancy()'::regprocedure), \
                (SELECT md5(prosrc) FROM pg_proc \
                  WHERE oid = 'public.epigraph_publicize_claims(uuid[], text)'::regprocedure), \
                to_regprocedure('public.epigraph_edge_source_owned(text, text)') IS NOT NULL",
    )
    .fetch_one(pool)
    .await
    .expect("read the catalog")
}

fn undo_sql() -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/413-undo.sql"),
    )
    .expect("the 413 undo runbook")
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

/// A verb-made team group (164) that `writer` writes.
async fn team(pool: &PgPool, label: &str, admin: Uuid, writer: Uuid) -> Uuid {
    let g = fixture::verb_team_group(pool, label, admin).await;
    fixture::verb_team_group_add(pool, g, writer, "writer").await;
    g
}

async fn public_claim_in(pool: &PgPool, author: Uuid, group: Uuid, content: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.7, $4, true, 'public', $5)",
    )
    .bind(id)
    .bind(content)
    .bind(
        id.as_bytes()
            .iter()
            .copied()
            .cycle()
            .take(32)
            .collect::<Vec<u8>>(),
    )
    .bind(author)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed a public claim");
    id
}

/// The write-time stamp: on the application role, a writer whose own group
/// is neither end's writes each both-public edge with a workflow end into its
/// SOURCE end's group (its own group is only the author record); a
/// claim -> workflow edge whose source claim's group it cannot write is
/// refused; an agent end stays world-owned. A principal-less INSERT follows
/// the same rule (no writer is read).
#[sqlx::test(migrations = "../../migrations")]
async fn a_public_workflow_edge_is_owned_by_its_source_ends_group(pool: PgPool) {
    let (author, author_g) = fixture::seed_agent_with_group(&pool, "413-author").await;
    // A registered human: a team member must be bound to a live human (164).
    let (w, w_g) = fixture::seed_human_operator(&pool, "413-writer").await;
    let (_, other_g) = fixture::seed_agent_with_group(&pool, "413-other").await;
    let (human, _) = fixture::seed_human_operator(&pool, "413-team-admin").await;
    let plan_team = team(&pool, "413 plan team", human, w).await;
    let ref_team = team(&pool, "413 reference team", human, w).await;
    let v = Viewer::resolve(&pool, w).await.expect("resolve the writer");
    assert!(
        v.writable_groups().contains(&plan_team) && v.writable_groups().contains(&ref_team),
        "PREMISE: the writer writes both teams"
    );
    let w1 = public_workflow(&pool, plan_team, "413-w1").await;
    let w2 = public_workflow(&pool, other_g, "413-w2").await;
    let w3 = public_workflow(&pool, ref_team, "413-w3").await;
    let step = public_claim_in(&pool, author, author_g, "413 public step").await;
    let team_step = public_claim_in(&pool, author, ref_team, "413 team step").await;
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
    let (stamped, refused, authored) =
        fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
            stamp(&mut conn, &p, Some(w)).await;
            let mut stamped = Vec::new();
            for (source, target, rel, want) in [
                // A plan's executes: the plan's group, not the step's author's.
                ((w1, "workflow"), (step, "claim"), "executes", plan_team),
                // A reference: the SOURCE workflow's group, not the target's.
                ((w1, "workflow"), (w2, "workflow"), "invokes", plan_team),
                ((w3, "workflow"), (w1, "workflow"), "depends_on", ref_team),
                // A step claim's invokes: the step claim's group.
                ((team_step, "claim"), (w2, "workflow"), "invokes", ref_team),
            ] {
                let owned = insert_edge(&mut conn, source, target, rel).await;
                stamped.push((rel, source.1, target.1, want, owned));
            }
            // A step claim of a group the writer cannot write: refused.
            let refused = sqlx::query(
                "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
                 VALUES ($1, 'claim', $2, 'workflow', 'invokes')",
            )
            .bind(step)
            .bind(w1)
            .execute(&mut *conn)
            .await
            .err()
            .and_then(|e| sqlstate(&e));
            let authored = insert_edge(&mut conn, (w, "agent"), (w1, "workflow"), "AUTHORED").await;
            stamp(&mut conn, &p, None).await;
            (conn, (stamped, refused, authored))
        })
        .await;
    for (rel, s, t, want, owned) in stamped {
        assert_ne!(
            want, w_g,
            "PREMISE: the writer's own group is not the source's"
        );
        assert_eq!(
            owned,
            (want, "public".to_string(), Some(w_g)),
            "{rel} {s} -> {t}: the source end's group owns it; the writer is provenance"
        );
    }
    assert_eq!(
        refused.as_deref(),
        Some("42501"),
        "a claim -> workflow edge from a claim of a group the writer cannot write is refused"
    );
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM edges WHERE source_id = $1 AND target_id = $2")
            .bind(step)
            .bind(w1)
            .fetch_one(&pool)
            .await
            .expect("count");
    assert_eq!(n, 0, "nothing was written");
    assert_eq!(
        authored,
        (WORLD, "public".to_string(), Some(w_g)),
        "an agent end is outside the rule, its author recorded"
    );

    // A principal-less INSERT (a maintenance login, a backfill) follows the
    // same rule: no writer is read for the owner.
    let mut conn = pool.acquire().await.expect("acquire");
    let owned = insert_edge(&mut conn, (w2, "workflow"), (w1, "workflow"), "depends_on").await;
    assert_eq!(
        owned,
        (other_g, "public".to_string(), None),
        "the source's group"
    );
}

/// The undo, run twice, puts 284's trigger and 406's publicize bodies back
/// and drops the predicate; a both-public workflow edge is then world-owned
/// again.
#[sqlx::test(migrations = false)]
async fn the_413_undo_restores_284s_and_406s_bodies(pool: PgPool) {
    migrate(&pool, &up_to(MIGRATION_413 - 1)).await;
    let before = facts(&pool).await;
    assert_eq!(
        before,
        (BODY_284_MD5.to_string(), BODY_406_MD5.to_string(), false),
        "CALIBRATION: 284's and 406's bodies, no predicate, below 413"
    );

    migrate(&pool, &up_to(MIGRATION_413)).await;
    let at = facts(&pool).await;
    assert_ne!(at.0, BODY_284_MD5, "413 re-stated the trigger");
    assert_ne!(at.1, BODY_406_MD5, "413 re-stated publicize");
    assert!(at.2, "413 created the predicate");

    let undo = undo_sql();
    for run in 1..=2 {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the undo applies (run {run}): {e}"));
    }
    assert_eq!(
        facts(&pool).await,
        before,
        "284's and 406's bodies, no predicate"
    );

    let (agent, group) = fixture::seed_agent_with_group(&pool, "413-undo-writer").await;
    let w1 = public_workflow(&pool, group, "413-undo-w1").await;
    let w2 = public_workflow(&pool, group, "413-undo-w2").await;
    let (owner, _, writer) = stamped_invokes(&pool, agent, w1, w2).await;
    assert_eq!(writer, Some(group), "CALIBRATION: the author record");
    assert_eq!(owner, WORLD, "below 413 the edge is world-owned again");
}

const FOREIGN_TRIGGER: &str = "CREATE OR REPLACE FUNCTION public.epigraph_edges_tenancy() \
     RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp \
     AS $$ BEGIN RETURN NEW; END $$";

/// The undo refuses over a body that is neither 413's nor 284's / 406's, and
/// changes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn the_413_undo_refuses_a_foreign_body(pool: PgPool) {
    sqlx::raw_sql(FOREIGN_TRIGGER)
        .execute(&pool)
        .await
        .expect("a re-statement made after 413");
    let at = facts(&pool).await;
    // On a connection of its own, never back in the pool: the refusal leaves
    // the file's transaction open and aborted.
    let mut conn = pool.acquire().await.expect("acquire");
    let e = sqlx::raw_sql(&undo_sql())
        .execute(&mut *conn)
        .await
        .expect_err("the undo refuses a foreign body");
    drop(conn.detach());
    assert_eq!(sqlstate(&e).as_deref(), Some("55000"), "{e}");
    assert_eq!(facts(&pool).await, at, "nothing changed");
}

/// 413 refuses (55000) over a trigger body that is not 284's: nothing is
/// changed and 413 is not recorded as applied.
#[sqlx::test(migrations = false)]
async fn migration_413_refuses_over_a_body_that_is_not_284s(pool: PgPool) {
    migrate(&pool, &up_to(MIGRATION_413 - 1)).await;
    sqlx::raw_sql(FOREIGN_TRIGGER)
        .execute(&pool)
        .await
        .expect("a re-statement made outside 284");
    let at = facts(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let e = up_to(MIGRATION_413)
        .run(&mut *conn)
        .await
        .expect_err("413 refuses over a body that is not 284's");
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
            .bind(MIGRATION_413)
            .fetch_optional(&pool)
            .await
            .expect("read _sqlx_migrations");
    assert_eq!(applied, None, "413 is not recorded as applied");
}
