//! Migration 438 (backlog 99569e93): a stamped session writes a
//! `CORROBORATED` edge only as `its own principal -CORROBORATED-> claim`, in
//! the canonical spelling; an unstamped session writes one only when it is a
//! privileged (maintenance) session. Anything else is refused `COR02` (42501).
//!
//! The stamp is judged BEFORE the login, so every refusal that has a
//! principal is measured on three sessions: the application role, the
//! maintenance role and the harness's own superuser login. A guard that asked
//! `epigraph_bypass()` first (391's order) passes the application-role half
//! and fails the other two.
//!
//! What the guard does not prove is pinned too:
//! `the_principals_own_edge_is_admitted_without_a_re_assertion`.

#[path = "viewer_fixture.rs"]
mod fixture;

use std::collections::BTreeSet;

use epigraph_db::AgentRepository;
use sqlx::{Acquire, Executor, PgPool};
use uuid::Uuid;

const COR02: &str = "COR02";
const CANONICAL: &str = "CORROBORATED";
const SPELLINGS: [&str; 4] = [
    "CORROBORATED",
    "Corroborated",
    "corroborated",
    "cOrRoBoRaTeD",
];

/// The sessions a stamped refusal must hold on. `None` is the harness login
/// (a superuser).
const SESSIONS: [Option<&str>; 3] = [Some("epigraph_app"), Some("epigraph_maintenance"), None];

#[track_caller]
fn assert_cor02<T: std::fmt::Debug>(r: &Result<T, sqlx::Error>, what: &str) {
    let (code, msg) = match r {
        Err(sqlx::Error::Database(d)) => (d.code().map(|c| c.to_string()), d.message()),
        other => panic!("{what}: expected a COR02 refusal, got {other:?}"),
    };
    assert!(
        code.as_deref() == Some("42501") && msg.starts_with(&format!("{COR02}: ")),
        "{what}: expected a COR02 refusal (42501), got {code:?} {msg}"
    );
}

/// A connection logged in as `role` (`None`: the harness superuser), stamped
/// with `principal` and writable `groups`, or unstamped.
async fn session(
    pool: &PgPool,
    role: Option<&str>,
    principal: Option<Uuid>,
    groups: &[Uuid],
) -> sqlx::pool::PoolConnection<sqlx::Postgres> {
    let mut conn = pool.acquire().await.expect("acquire");
    if let Some(role) = role {
        // Role names are test-local literals.
        conn.execute(format!("SET SESSION AUTHORIZATION {role}").as_str())
            .await
            .expect("set session authorization");
    }
    let csv = groups
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    stamp(&mut conn, principal, &csv).await;
    conn
}

async fn stamp(conn: &mut sqlx::PgConnection, principal: Option<Uuid>, groups: &str) {
    sqlx::query(
        "SELECT set_config('epigraph.principal_id', $1, false), \
                set_config('epigraph.group_ids', $2, false), \
                set_config('epigraph.writable_group_ids', $2, false)",
    )
    .bind(principal.map(|p| p.to_string()).unwrap_or_default())
    .bind(groups)
    .execute(conn)
    .await
    .expect("stamp");
}

async fn release(mut conn: sqlx::pool::PoolConnection<sqlx::Postgres>) {
    stamp(&mut conn, None, "").await;
    conn.execute("RESET SESSION AUTHORIZATION")
        .await
        .expect("reset session authorization");
}

/// INSERT the edge in its own transaction, rolled back either way, so a
/// refusal does not poison the session.
async fn insert(
    conn: &mut sqlx::PgConnection,
    (source, source_type): (Uuid, &str),
    (target, target_type): (Uuid, &str),
    relationship: &str,
) -> Result<Uuid, sqlx::Error> {
    let mut tx = conn.begin().await.expect("begin");
    let r = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, $2, $3, $4, $5, \
                 '{\"tool\": \"submit_claim\", \"was_created\": false}'::jsonb) \
         RETURNING id",
    )
    .bind(source)
    .bind(source_type)
    .bind(target)
    .bind(target_type)
    .bind(relationship)
    .fetch_one(&mut *tx)
    .await;
    tx.rollback().await.expect("rollback");
    r
}

/// Run an UPDATE of one edge (`$1`, with `$2` a node id) in its own
/// transaction, rolled back either way; the rows it changed.
async fn update(
    conn: &mut sqlx::PgConnection,
    sql: &str,
    edge: Uuid,
    to: Uuid,
) -> Result<u64, sqlx::Error> {
    let mut tx = conn.begin().await.expect("begin");
    let r = sqlx::query(sql)
        .bind(edge)
        .bind(to)
        .execute(&mut *tx)
        .await
        .map(|d| d.rows_affected());
    tx.rollback().await.expect("rollback");
    r
}

/// Seed `agent -relationship-> claim` on the unstamped harness pool.
async fn seed_edge(pool: &PgPool, source: Uuid, target: Uuid, relationship: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'agent', $2, 'claim', $3) RETURNING id",
    )
    .bind(source)
    .bind(target)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .expect("seed edge")
}

/// A stamped principal names another agent (or the claim's own author, which
/// 391 admits for `AUTHORED` and no re-assertion act ever writes) as the
/// source: refused in every spelling, on every login.
#[sqlx::test(migrations = "../../migrations")]
async fn an_insert_naming_another_agent_is_refused_on_every_login(pool: PgPool) {
    let (p, pg) = fixture::seed_agent_with_group(&pool, "cor-principal").await;
    let (victim, _) = fixture::seed_agent_with_group(&pool, "cor-victim").await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "cor-author").await;
    let claim = fixture::seed_public_claim(&pool, author, "a public claim by another agent").await;

    for role in SESSIONS {
        let mut conn = session(&pool, role, Some(p), &[pg]).await;
        for relationship in SPELLINGS {
            for (source, who) in [(victim, "another agent"), (author, "the claim's author")] {
                let what = format!("{role:?}: {relationship} from {who}");
                let r = insert(&mut conn, (source, "agent"), (claim, "claim"), relationship).await;
                assert_cor02(&r, &what);
                let msg = r.unwrap_err().to_string();
                assert!(
                    msg.contains(&p.to_string()) && msg.contains(&source.to_string()),
                    "{what}: the refusal names the principal and the source: {msg}"
                );
            }
        }
        // CONTROL: the shape every re-assertion act writes, and the evidence
        // relationship whose name differs by its last letters.
        insert(&mut conn, (p, "agent"), (claim, "claim"), CANONICAL)
            .await
            .unwrap_or_else(|e| panic!("{role:?}: the principal's own edge: {e}"));
        let own = fixture::seed_group_claim(&pool, p, pg, &format!("own {role:?}")).await;
        insert(&mut conn, (own, "claim"), (claim, "claim"), "corroborates")
            .await
            .unwrap_or_else(|e| panic!("{role:?}: corroborates is not judged: {e}"));
        release(conn).await;
    }
}

/// The principal's own identity is not enough: the edge is refused in a
/// spelling no act writes, from a non-agent source, and onto a non-claim.
#[sqlx::test(migrations = "../../migrations")]
async fn a_shape_no_act_writes_is_refused_on_every_login(pool: PgPool) {
    let (p, pg) = fixture::seed_agent_with_group(&pool, "cor-shape").await;
    let (other, _) = fixture::seed_agent_with_group(&pool, "cor-shape-other").await;
    let claim = fixture::seed_public_claim(&pool, other, "a shape target").await;
    let own = fixture::seed_group_claim(&pool, p, pg, "a claim the principal writes").await;

    for role in SESSIONS {
        let mut conn = session(&pool, role, Some(p), &[pg]).await;
        for relationship in &SPELLINGS[1..] {
            let r = insert(&mut conn, (p, "agent"), (claim, "claim"), relationship).await;
            assert_cor02(&r, &format!("{role:?}: the principal's own {relationship}"));
        }
        let r = insert(&mut conn, (own, "claim"), (claim, "claim"), CANONICAL).await;
        assert_cor02(&r, &format!("{role:?}: a claim source"));
        let r = insert(&mut conn, (p, "agent"), (other, "agent"), CANONICAL).await;
        assert_cor02(&r, &format!("{role:?}: an agent target"));
        release(conn).await;
    }
}

/// Unlike 391's `AUTHORED`, the live operator link admits nothing: every
/// re-assertion act stamps the agent it credits.
#[sqlx::test(migrations = "../../migrations")]
async fn an_operated_agent_is_not_a_source_its_human_may_name(pool: PgPool) {
    let (human, hg) = fixture::seed_human_operator(&pool, "cor-human").await;
    let (bot, _) = fixture::seed_agent_with_group(&pool, "cor-bot").await;
    let claim = fixture::seed_public_claim(&pool, bot, "a claim of the operated agent").await;
    let live = fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        let r = AgentRepository::link_operator(&mut conn, bot, human).await;
        (conn, r)
    })
    .await
    .expect("link")
    .link_live;
    assert!(live, "PREMISE: the link is live");

    for role in SESSIONS {
        let mut conn = session(&pool, role, Some(human), &[hg]).await;
        let r = insert(&mut conn, (bot, "agent"), (claim, "claim"), CANONICAL).await;
        assert_cor02(
            &r,
            &format!("{role:?}: the human, from the agent it operates"),
        );
        insert(&mut conn, (bot, "agent"), (claim, "claim"), "AUTHORED")
            .await
            .unwrap_or_else(|e| panic!("{role:?}: CONTROL: 391 admits AUTHORED there: {e}"));
        release(conn).await;
    }
}

/// With no principal, only a privileged session (a maintenance runbook, an
/// operator backfill) writes the edge.
#[sqlx::test(migrations = "../../migrations")]
async fn without_a_principal_only_a_privileged_session_writes_it(pool: PgPool) {
    let (author, _) = fixture::seed_agent_with_group(&pool, "cor-unstamped").await;
    let claim = fixture::seed_public_claim(&pool, author, "an unstamped target").await;

    let mut app = session(&pool, Some("epigraph_app"), None, &[]).await;
    let r = insert(&mut app, (author, "agent"), (claim, "claim"), CANONICAL).await;
    assert_cor02(&r, "an unstamped application session");
    release(app).await;

    for role in [Some("epigraph_maintenance"), None] {
        let mut conn = session(&pool, role, None, &[]).await;
        insert(&mut conn, (author, "agent"), (claim, "claim"), CANONICAL)
            .await
            .unwrap_or_else(|e| panic!("{role:?}: an unstamped privileged session: {e}"));
        release(conn).await;
    }
}

/// The residual the migration header states: the guard binds WHO, not
/// whether a re-assertion happened. A principal can write its own
/// `CORROBORATED` edge by raw SQL with no submission beside it.
/// (Re-targeting its own edge, the other half, is an admitted case of
/// `a_re_label_or_re_point_is_judged_and_maintenance_of_an_edge_is_not`.)
#[sqlx::test(migrations = "../../migrations")]
async fn the_principals_own_edge_is_admitted_without_a_re_assertion(pool: PgPool) {
    let (p, pg) = fixture::seed_agent_with_group(&pool, "cor-residual").await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "cor-residual-author").await;
    let claim = fixture::seed_public_claim(&pool, author, "a claim nobody re-asserted").await;
    let mut app = session(&pool, Some("epigraph_app"), Some(p), &[pg]).await;
    insert(&mut app, (p, "agent"), (claim, "claim"), CANONICAL)
        .await
        .expect("the residual: the principal's own raw edge is written");
    release(app).await;
}

/// The update half, on every login: turning an edge into another agent's
/// `CORROBORATED`, or moving one, is refused; the updates the application and
/// the maintenance paths make to an existing one are not judged.
#[sqlx::test(migrations = "../../migrations")]
async fn a_re_label_or_re_point_is_judged_and_maintenance_of_an_edge_is_not(pool: PgPool) {
    let (p, pg) = fixture::seed_agent_with_group(&pool, "cor-update").await;
    let (victim, _) = fixture::seed_agent_with_group(&pool, "cor-update-victim").await;
    // Edges onto a GROUP claim are owned by its writers, so row security lets
    // the principal update them and the refusals are the guard's.
    let claim = fixture::seed_group_claim(&pool, p, pg, "a claim the principal writes").await;
    let other = fixture::seed_group_claim(&pool, p, pg, "another such claim").await;
    let own = seed_edge(&pool, p, claim, CANONICAL).await;
    let own_asserts = seed_edge(&pool, p, claim, "asserts").await;
    let victims = seed_edge(&pool, victim, claim, CANONICAL).await;
    let victims_asserts = seed_edge(&pool, victim, claim, "asserts").await;

    for role in SESSIONS {
        let mut conn = session(&pool, role, Some(p), &[pg]).await;
        for (sql, edge, to, what) in [
            (
                "UPDATE edges SET source_id = $2 WHERE id = $1",
                own,
                victim,
                "re-sourcing the principal's edge to another agent",
            ),
            (
                "UPDATE edges SET relationship = 'CORROBORATED' WHERE id = $1 AND $2::uuid IS NOT NULL",
                victims_asserts,
                victim,
                "re-labelling another agent's asserts edge",
            ),
            (
                "UPDATE edges SET relationship = 'corroborated' WHERE id = $1 AND $2::uuid IS NOT NULL",
                victims_asserts,
                victim,
                "re-labelling it in another spelling",
            ),
            (
                "UPDATE edges SET relationship = 'CORROBORATED', source_id = $2 WHERE id = $1",
                own_asserts,
                victim,
                "turning the principal's asserts edge into another agent's CORROBORATED",
            ),
            (
                "UPDATE edges SET target_id = $2 WHERE id = $1",
                victims,
                other,
                "moving another agent's edge onto another claim",
            ),
            (
                "UPDATE edges SET source_type = 'claim', source_id = $2 WHERE id = $1",
                own,
                other,
                "re-sourcing the principal's edge to a claim",
            ),
        ] {
            let r = update(&mut conn, sql, edge, to).await;
            assert_cor02(&r, &format!("{role:?}: {what}"));
        }
        for (sql, edge, to, what) in [
            (
                "UPDATE edges SET valid_to = now() WHERE id = $1 AND $2::uuid IS NOT NULL",
                victims,
                victim,
                "retracting another agent's edge",
            ),
            (
                "UPDATE edges SET valid_to = NULL WHERE id = $1 AND $2::uuid IS NOT NULL",
                victims,
                victim,
                "putting it back in force",
            ),
            (
                "UPDATE edges SET properties = properties || jsonb_build_object('note', $2::text) \
                  WHERE id = $1",
                victims,
                victim,
                "a properties key",
            ),
            (
                "UPDATE edges SET content_hash = decode(repeat('ab', 32), 'hex'), \
                        signature = decode(repeat('cd', 64), 'hex'), signer_id = $2 WHERE id = $1",
                victims,
                p,
                "the signature columns",
            ),
            (
                "UPDATE edges SET source_id = source_id, target_id = target_id, \
                        relationship = relationship WHERE id = $1 AND $2::uuid IS NOT NULL",
                victims,
                victim,
                "a no-op touch (the tenancy re-derivation idiom)",
            ),
            (
                "UPDATE edges SET relationship = 'CORROBORATED' WHERE id = $1 AND $2::uuid IS NOT NULL",
                own_asserts,
                p,
                "the principal's own asserts edge into its own CORROBORATED",
            ),
            // The residual the migration header states, on the update half.
            (
                "UPDATE edges SET target_id = $2 WHERE id = $1",
                own,
                other,
                "the principal moving its own edge onto another claim",
            ),
        ] {
            let r = update(&mut conn, sql, edge, to).await;
            assert!(
                matches!(r, Ok(1)),
                "{role:?}: {what}: expected 1 row updated, got {r:?}"
            );
        }
        release(conn).await;
    }

    // An unstamped maintenance session re-points any of them.
    let mut maint = session(&pool, Some("epigraph_maintenance"), None, &[]).await;
    let r = update(
        &mut maint,
        "UPDATE edges SET target_id = $2 WHERE id = $1",
        victims,
        other,
    )
    .await;
    assert!(
        matches!(r, Ok(1)),
        "an unstamped maintenance re-point: {r:?}"
    );
    release(maint).await;
}

/// Each endpoint-type column is judged on its own. One id names both an agent
/// and a claim here, so an UPDATE can change a type and nothing else and still
/// pass the reference check; only the guard refuses it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_change_of_one_endpoint_type_alone_is_judged(pool: PgPool) {
    let (p, pg) = fixture::seed_agent_with_group(&pool, "cor-type").await;
    let claim = fixture::seed_group_claim(&pool, p, pg, "a type target").await;
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, visibility, \
                             owner_group_id) \
         SELECT $1, 'a claim sharing the agent id', decode(repeat('ab', 32), 'hex'), 0.5, \
                agent_id, visibility, owner_group_id \
           FROM claims WHERE id = $2",
    )
    .bind(p)
    .bind(claim)
    .execute(&pool)
    .await
    .expect("a claim with the agent's id");
    sqlx::query(
        "INSERT INTO agents (id, public_key, display_name) \
         VALUES ($1, decode(repeat('cd', 32), 'hex'), 'an agent sharing the claim id')",
    )
    .bind(claim)
    .execute(&pool)
    .await
    .expect("an agent with the claim's id");
    let own = seed_edge(&pool, p, claim, CANONICAL).await;

    for role in SESSIONS {
        let mut conn = session(&pool, role, Some(p), &[pg]).await;
        for (sql, what) in [
            (
                "UPDATE edges SET source_type = 'claim' WHERE id = $1 AND $2::uuid IS NOT NULL",
                "source_type alone",
            ),
            (
                "UPDATE edges SET target_type = 'agent' WHERE id = $1 AND $2::uuid IS NOT NULL",
                "target_type alone",
            ),
        ] {
            let r = update(&mut conn, sql, own, p).await;
            assert_cor02(&r, &format!("{role:?}: {what}"));
        }
        release(conn).await;
    }
}

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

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
    conn.execute("RESET ALL").await.expect("RESET ALL");
}

fn repo_file(rel: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(rel),
    )
    .unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// Every function (body, settings, ACL) and trigger of `public`, and the
/// relation registry's rows.
async fn state(pool: &PgPool) -> BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT 'fn ' || p.oid::regprocedure::text || ' ' || md5(p.prosrc) || ' ' \
                || COALESCE(p.proconfig::text, '-') || ' ' || COALESCE(p.proacl::text, '-') \
           FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'trg ' || pg_get_triggerdef(t.oid) \
           FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid \
          WHERE NOT t.tgisinternal AND c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'reg ' || to_jsonb(r)::text FROM public.relation_registry r",
    )
    .fetch_all(pool)
    .await
    .expect("read the catalog");
    rows.into_iter().collect()
}

/// `docs/runbooks/438-undo.sql`, run twice, leaves the functions, triggers
/// and registry rows exactly as they were below 438 (391's guard included),
/// and 438 re-applies to the same state.
#[sqlx::test(migrations = false)]
async fn the_438_undo_restores_the_state_below_438(pool: PgPool) {
    migrate_to(&pool, 437).await;
    let before = state(&pool).await;
    migrate_to(&pool, 438).await;
    let through = state(&pool).await;
    let added: Vec<&String> = through.difference(&before).collect();
    assert_eq!(
        added.len(),
        4,
        "CALIBRATION: 438 adds one function, two triggers and one registry row: {added:?}"
    );
    assert!(
        before.is_subset(&through),
        "438 changes nothing that existed"
    );

    let undo = &repo_file("docs/runbooks/438-undo.sql");
    for run in ["first", "second"] {
        sqlx::raw_sql(undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
        assert_eq!(state(&pool).await, before, "after the {run} run");
    }
    let mut tx = pool.begin().await.expect("begin");
    let up = &repo_file("migrations/438_corroborated_source_guard.sql");
    sqlx::raw_sql(up)
        .execute(&mut *tx)
        .await
        .expect("438 re-applies after its undo");
    tx.commit().await.expect("commit");
    assert_eq!(state(&pool).await, through, "438 re-applied");
    // The undo also applies where 416's table is already gone.
    sqlx::raw_sql(&repo_file("docs/runbooks/416-undo.sql"))
        .execute(&pool)
        .await
        .expect("416's undo");
    sqlx::raw_sql(undo)
        .execute(&pool)
        .await
        .expect("438's undo applies with 416 already undone");
}
