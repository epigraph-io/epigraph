//! Migration 452 (the kernel table of readable-set epochs, backlog f5b980b5)
//! as a change to a LIVE database, and `docs/runbooks/452-undo.sql`.
//!
//! What must hold across it: a run that was servable stays servable, a run
//! that was withheld stays withheld, no change of readers is lost while the
//! counters move house, and neither schema serves the other's binary. That a
//! change of readers withholds a run at all is
//! `epigraph-api/tests/atlas_maps_route_test.rs`'s job, through the routes.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::repos::atlas_map::AtlasMap;
use epigraph_db::{AtlasLayoutRepository, AtlasMapRepository, AtlasServeRepository, DbError};
use sqlx::PgPool;
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

const WORLD: Uuid = Uuid::nil();

fn up_to(max: i64) -> sqlx::migrate::Migrator {
    sqlx::migrate::Migrator {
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
    }
}

/// Run `migrator` on a connection of its own, closed afterwards: 001's
/// pg_dump header leaves session-level SETs behind, and a failed run its
/// advisory lock.
async fn try_migrate(pool: &PgPool, max: i64) -> Result<(), sqlx::migrate::MigrateError> {
    use sqlx::Connection;
    let url = fixture::database_url_for(pool).await;
    let mut conn = sqlx::PgConnection::connect(&url).await.expect("connect");
    let r = up_to(max).run(&mut conn).await;
    conn.close().await.expect("close");
    r
}

async fn migrate(pool: &PgPool, max: i64) {
    try_migrate(pool, max)
        .await
        .unwrap_or_else(|e| panic!("migrate to {max}: {e}"));
}

async fn undo_452(pool: &PgPool) {
    let sql = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/452-undo.sql"),
    )
    .expect("452-undo.sql");
    sqlx::raw_sql(&sql)
        .execute(pool)
        .await
        .expect("the 452 undo applies");
}

async fn exec(pool: &PgPool, sql: &str) {
    sqlx::raw_sql(sql)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
}

async fn has_table(pool: &PgPool, name: &str) -> bool {
    sqlx::query_scalar("SELECT to_regclass('public.' || $1) IS NOT NULL")
        .bind(name)
        .fetch_one(pool)
        .await
        .expect("to_regclass")
}

fn code(e: &sqlx::Error) -> String {
    e.as_database_error()
        .and_then(|d| d.code().map(|c| c.to_string()))
        .unwrap_or_else(|| panic!("not a database error: {e}"))
}

async fn team(pool: &PgPool, label: &str) -> Uuid {
    let id = Uuid::new_v4();
    let key: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO groups (id, display_name, did_key, public_key, kind) \
         VALUES ($1, $2, 'did:epigraph:test-team:' || $1::text, $3, 'team')",
    )
    .bind(id)
    .bind(label)
    .bind(&key)
    .execute(pool)
    .await
    .expect("seed team");
    id
}

async fn narrow<'e>(
    ex: impl sqlx::PgExecutor<'e>,
    claim: Uuid,
    group: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(claim)
        .bind(group)
        .execute(ex)
        .await
        .map(|_| ())
}

/// A finished layout run at `epoch`, by SQL (this binary's builder reads the
/// new table).
async fn layout_run(pool: &PgPool, epoch: i64) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO atlas_layout_runs (algo, visibility_epoch, theme_count, region_count, \
             public_claim_count, public_link_count, theme_set_digest) \
         VALUES ('t', $1, 0, 0, 0, 0, repeat('0', 64)) RETURNING id",
    )
    .bind(epoch)
    .fetch_one(pool)
    .await
    .expect("layout run")
}

/// A finished run of `group`'s map (the public one for [`WORLD`]) at the
/// given `left_n` counters, with one level.
async fn map_run(pool: &PgPool, group: Uuid, map_left: i64, public_left: i64) -> Uuid {
    let vis = if group == WORLD { "public" } else { "group" };
    let run: Uuid = sqlx::query_scalar(
        "INSERT INTO atlas_map_runs (owner_group_id, visibility, finished_at, algo, map_epoch, \
             public_epoch, map_left_epoch, public_left_epoch, level_count) \
         VALUES ($1, $2, now(), 't', 50, 50, $3, $4, 1) RETURNING id",
    )
    .bind(group)
    .bind(vis)
    .bind(map_left)
    .bind(public_left)
    .fetch_one(pool)
    .await
    .expect("map run");
    sqlx::query(
        "WITH t AS (INSERT INTO claim_themes (label) VALUES ('t') RETURNING id) \
         INSERT INTO atlas_map_levels (run_id, owner_group_id, visibility, hierarchy, group_id, \
             theme_id, level, schema_version, payload) \
         SELECT $1, $2, $3, 'meaning', gen_random_uuid(), t.id, 0, 1, '{}' FROM t",
    )
    .bind(run)
    .bind(group)
    .bind(vis)
    .execute(pool)
    .await
    .expect("map level");
    run
}

async fn narrowed_n(pool: &PgPool) -> Option<i64> {
    sqlx::query_scalar("SELECT narrowed_n FROM readable_set_epochs WHERE visibility = 'public'")
        .fetch_one(pool)
        .await
        .expect("the public row")
}

async fn layout_current(pool: &PgPool, run: Uuid) -> bool {
    AtlasLayoutRepository::run(pool, Some(run))
        .await
        .expect("run")
        .expect("the run exists")
        .current
}

/// Every map's latest run by owner, and whether the routes may serve it.
async fn maps_served(pool: &PgPool) -> BTreeMap<Uuid, bool> {
    let (_scoped, system) = fixture::bypass(pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    AtlasServeRepository::served_runs(&mut conn, &system)
        .await
        .expect("served_runs")
        .into_iter()
        .map(|r| {
            let owner = match r.map {
                AtlasMap::Public => WORLD,
                AtlasMap::Team(g) => g,
            };
            (owner, r.nothing_left)
        })
        .collect()
}

// ===========================================================================
// The counters carry over
// ===========================================================================

/// (group, visibility, n, left_n, narrowed_n, n_xact, left_xact).
type EpochRow = (Uuid, String, i64, i64, Option<i64>, String, Option<String>);

/// Different values in every counter, so a column copied into the wrong one
/// shows; for each kind of run, one the old schema would serve and one it
/// would withhold.
///
/// Mutations: any counter written as 0 or taken from another column.
#[sqlx::test(migrations = false)]
async fn every_counter_carries_over_and_so_does_each_runs_validity(pool: PgPool) {
    migrate(&pool, 451).await;
    let (ok, stale) = (team(&pool, "ok").await, team(&pool, "stale").await);
    exec(
        &pool,
        &format!(
            "UPDATE atlas_layout_epoch SET n = 7; \
             DELETE FROM atlas_map_epochs; \
             INSERT INTO atlas_map_epochs \
                 (owner_group_id, visibility, n, left_n, n_xact, left_xact) VALUES \
                 ('{WORLD}', 'public', 19, 4, '101', '102'), \
                 ('{ok}', 'group', 13, 5, '103', NULL), \
                 ('{stale}', 'group', 11, 6, '104', '105')"
        ),
    )
    .await;
    let (l_ok, l_stale) = (layout_run(&pool, 7).await, layout_run(&pool, 6).await);
    map_run(&pool, WORLD, 4, 4).await;
    map_run(&pool, ok, 5, 4).await;
    map_run(&pool, stale, 5, 4).await;

    migrate(&pool, 452).await;

    let rows: Vec<EpochRow> = sqlx::query_as(
        "SELECT owner_group_id, visibility::text, n, left_n, narrowed_n, n_xact::text, \
                left_xact::text FROM readable_set_epochs ORDER BY n DESC",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let s = |x: &str| x.to_string();
    assert_eq!(
        rows,
        vec![
            (WORLD, s("public"), 19, 4, Some(7), s("101"), Some(s("102"))),
            (ok, s("group"), 13, 5, None, s("103"), None),
            (stale, s("group"), 11, 6, None, s("104"), Some(s("105"))),
        ]
    );
    assert!(layout_current(&pool, l_ok).await);
    assert!(!layout_current(&pool, l_stale).await);
    assert_eq!(
        maps_served(&pool).await,
        BTreeMap::from([(WORLD, true), (ok, true), (stale, false)])
    );

    // And the counters go on from there.
    let (agent, home) = fixture::seed_agent_with_group(&pool, "carry").await;
    let c = fixture::seed_public_claim(&pool, agent, "c").await;
    narrow(&pool, c, home).await.expect("narrow");
    assert_eq!(narrowed_n(&pool).await, Some(8));
    assert!(!layout_current(&pool, l_ok).await);
    assert_eq!(
        maps_served(&pool).await,
        BTreeMap::from([(WORLD, false), (ok, false), (stale, false)]),
        "every map draws public rows, and one left"
    );
}

/// A database on which no public row has moved since 210 has no public row in
/// `atlas_map_epochs`; its counters read as 0. 452 makes the row, so the runs
/// recorded at 0 stay servable, and a run is never compared with nothing.
#[sqlx::test(migrations = false)]
async fn an_absent_public_row_carries_over_as_zero(pool: PgPool) {
    migrate(&pool, 451).await;
    exec(
        &pool,
        "DELETE FROM atlas_map_epochs; UPDATE atlas_layout_epoch SET n = 3",
    )
    .await;
    let l = layout_run(&pool, 3).await;
    map_run(&pool, WORLD, 0, 0).await;
    migrate(&pool, 452).await;
    let row: (i64, i64, Option<i64>) =
        sqlx::query_as("SELECT n, left_n, narrowed_n FROM readable_set_epochs")
            .fetch_one(&pool)
            .await
            .expect("exactly the public row");
    assert_eq!(row, (0, 0, Some(3)));
    assert!(layout_current(&pool, l).await);
    assert_eq!(maps_served(&pool).await, BTreeMap::from([(WORLD, true)]));
}

/// 452 refuses to guess: with 197's one row gone, it changes nothing.
#[sqlx::test(migrations = false)]
async fn a_missing_layout_counter_refuses_the_migration(pool: PgPool) {
    migrate(&pool, 451).await;
    exec(&pool, "DELETE FROM atlas_layout_epoch").await;
    let e = try_migrate(&pool, 452).await.expect_err("must refuse");
    assert!(e.to_string().contains("atlas_layout_epoch"), "{e}");
    assert!(!has_table(&pool, "readable_set_epochs").await);
    assert!(has_table(&pool, "atlas_map_epochs").await);
}

// ===========================================================================
// No change of readers is lost while 452 runs
// ===========================================================================

/// Commit `tx` once something waits for an ACCESS EXCLUSIVE lock it holds off.
async fn commit_once_blocked(pool: &PgPool, tx: sqlx::Transaction<'_, sqlx::Postgres>, what: &str) {
    let mut blocked = false;
    for _ in 0..100 {
        blocked = sqlx::query_scalar(
            // `groups` in practice: the narrowing's foreign key check holds
            // it, and 452 and its undo ask for it first.
            "SELECT EXISTS (SELECT 1 FROM pg_locks \
              WHERE relation IN ('public.groups'::regclass, 'public.claims'::regclass) \
                AND NOT granted AND mode = 'AccessExclusiveLock' \
                AND database = (SELECT oid FROM pg_database WHERE datname = current_database()))",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        if blocked {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(blocked, "{what}");
    tx.commit().await.unwrap();
}

/// A narrowing in flight when 452 starts: 452 waits for it. If it commits, its
/// bump is in the copy; if it outlasts the lock timeout, 452 fails having
/// changed nothing, and the next run carries it.
///
/// Mutation: 452's LOCK statements removed -> the copy is taken before
/// anything waits, and the carried counter lacks the bump.
#[sqlx::test(migrations = false)]
async fn a_change_in_flight_is_waited_for_and_carried(pool: PgPool) {
    migrate(&pool, 451).await;
    let (agent, home) = fixture::seed_agent_with_group(&pool, "flight").await;
    let c1 = fixture::seed_public_claim(&pool, agent, "c1").await;
    let c2 = fixture::seed_public_claim(&pool, agent, "c2").await;
    let before: i64 = sqlx::query_scalar("SELECT n FROM atlas_layout_epoch")
        .fetch_one(&pool)
        .await
        .unwrap();
    let run = layout_run(&pool, before).await;

    // Outlasts the timeout: 55P03, nothing changed.
    let mut a = pool.begin().await.unwrap();
    narrow(&mut *a, c1, home).await.expect("narrow c1");
    let e = try_migrate(&pool, 452)
        .await
        .expect_err("452 must not run past a change in flight");
    assert!(e.to_string().contains("lock timeout"), "{e}");
    assert!(!has_table(&pool, "readable_set_epochs").await);
    a.commit().await.unwrap();

    // Commits while 452 waits: carried.
    let mut b = pool.begin().await.unwrap();
    narrow(&mut *b, c2, home).await.expect("narrow c2");
    let (applied, ()) = tokio::join!(
        try_migrate(&pool, 452),
        commit_once_blocked(&pool, b, "452 waits for the narrowing")
    );
    applied.expect("452 applies");
    assert_eq!(
        narrowed_n(&pool).await,
        Some(before + 2),
        "both narrowings are counted"
    );
    assert!(!layout_current(&pool, run).await);
}

/// The undo waits for a narrowing in flight too, and carries its bump back.
///
/// Mutation: the undo's LOCK statements removed -> the counter is copied before
/// anything waits, and a layout that counts the claim is current again for a
/// binary from before 452.
#[sqlx::test(migrations = "../../migrations")]
async fn the_undo_waits_for_a_change_in_flight_and_carries_it(pool: PgPool) {
    let (agent, home) = fixture::seed_agent_with_group(&pool, "undo-flight").await;
    let c = fixture::seed_public_claim(&pool, agent, "c").await;
    let before = narrowed_n(&pool).await.expect("a counter");
    let run = layout_run(&pool, before).await;
    let mut tx = pool.begin().await.unwrap();
    narrow(&mut *tx, c, home).await.expect("narrow");
    let ((), ()) = tokio::join!(
        undo_452(&pool),
        commit_once_blocked(&pool, tx, "the undo waits for the narrowing")
    );
    let (n, current): (i64, bool) = sqlx::query_as(
        "SELECT e.n, r.visibility_epoch = e.n \
           FROM atlas_layout_epoch e CROSS JOIN atlas_layout_runs r WHERE r.id = $1",
    )
    .bind(run)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(n, before + 1, "the narrowing is counted");
    assert!(!current, "the run stays withheld");
}

/// A group edge re-co-owned from C to D leaves the set C's members may read.
///
/// Mutation: `old_co` dropped from `old_keys` in
/// `epigraph_readable_set_shifted_row` -> C's `left_n` does not move, and a map
/// of C that counts the edge stays servable.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_leaving_its_co_owner_counts_as_a_departure_there(pool: PgPool) {
    let (a, c, d) = (
        team(&pool, "a").await,
        team(&pool, "c").await,
        team(&pool, "d").await,
    );
    let (agent, _) = fixture::seed_agent_with_group(&pool, "co-owner").await;
    let s = fixture::seed_group_claim(&pool, agent, a, "s").await;
    let t = fixture::seed_public_claim(&pool, agent, "t").await;
    let edge = fixture::seed_edge(&pool, s, t).await;
    let co_own = |g: Uuid| {
        sqlx::query("UPDATE edges SET co_owner_group_id = $2 WHERE id = $1")
            .bind(edge)
            .bind(g)
            .execute(&pool)
    };
    let left_n = |g: Uuid| {
        sqlx::query_scalar::<_, i64>(
            "SELECT left_n FROM readable_set_epochs WHERE owner_group_id = $1",
        )
        .bind(g)
        .fetch_one(&pool)
    };
    co_own(c).await.expect("C co-owns");
    let before = left_n(c).await.expect("C's row");
    co_own(d).await.expect("D co-owns instead");
    assert_eq!(left_n(c).await.unwrap(), before + 1, "C lost the edge");
}

/// A REPEATABLE READ writer whose snapshot predates 452 cannot see the carried
/// row. Its change is refused (40001) by the upsert of the shifted triggers,
/// not committed without a bump. A narrowing of a claim also fires the
/// narrowing trigger, whose plain UPDATE matches no row and says nothing.
///
/// Mutation: `claims_audience_shifted` not created -> the claims arm commits,
/// and a layout that counts the claim stays servable.
#[sqlx::test(migrations = false)]
async fn a_snapshot_older_than_452_cannot_change_readers_unrecorded(pool: PgPool) {
    migrate(&pool, 451).await;
    let (agent, home) = fixture::seed_agent_with_group(&pool, "old-snap").await;
    let c = fixture::seed_public_claim(&pool, agent, "c").await;
    let d = fixture::seed_public_claim(&pool, agent, "d").await;
    let ev = fixture::seed_evidence(&pool, d, "document").await;
    let (mut a, mut b) = (pool.begin().await.unwrap(), pool.begin().await.unwrap());
    for tx in [&mut a, &mut b] {
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut **tx)
            .await
            .unwrap();
        // The snapshot, with no lock on a table 452 takes.
        let _: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_class")
            .fetch_one(&mut **tx)
            .await
            .unwrap();
    }
    migrate(&pool, 452).await;
    let e = narrow(&mut *a, c, home).await.expect_err("claims");
    assert_eq!(code(&e), "40001", "{e}");
    let e =
        sqlx::query("UPDATE evidence SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
            .bind(ev)
            .bind(home)
            .execute(&mut *b)
            .await
            .expect_err("evidence");
    assert_eq!(code(&e), "40001", "{e}");
    a.rollback().await.unwrap();
    b.rollback().await.unwrap();

    // The undo's side of the same question.
    let mut u = pool.begin().await.unwrap();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *u)
        .await
        .unwrap();
    let _: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_class")
        .fetch_one(&mut *u)
        .await
        .unwrap();
    undo_452(&pool).await;
    let e = narrow(&mut *u, c, home).await.expect_err("after the undo");
    assert_eq!(code(&e), "40001", "{e}");
}

// ===========================================================================
// Neither schema serves the other's binary
// ===========================================================================

/// A binary from before 452 names the old tables: every statement it reads a
/// run with is an error here, so it serves nothing. This binary below 452 the
/// same, through its own reads and its builders' first reads.
#[sqlx::test(migrations = false)]
async fn either_binary_on_the_other_schema_errors_instead_of_serving(pool: PgPool) {
    migrate(&pool, 451).await;
    layout_run(&pool, 0).await;
    map_run(&pool, WORLD, 0, 0).await;
    let undefined = |e: DbError, what: &str| {
        let s = format!("{e:?}");
        assert!(s.contains("readable_set_epochs"), "{what}: {s}");
    };
    undefined(
        AtlasLayoutRepository::run(&pool, None)
            .await
            .expect_err("layout"),
        "layout",
    );
    let (_scoped, system) = fixture::bypass(&pool).await;
    let mut conn = pool.acquire().await.unwrap();
    undefined(
        AtlasServeRepository::served_runs(&mut conn, &system)
            .await
            .expect_err("maps"),
        "maps",
    );
    drop(conn);
    let mut tx = pool.begin().await.unwrap();
    undefined(
        AtlasLayoutRepository::read_public_inputs(&mut tx, &system)
            .await
            .expect_err("layout build"),
        "layout build",
    );
    drop(tx);
    let mut tx = pool.begin().await.unwrap();
    undefined(
        AtlasMapRepository::begin_build_snapshot(&mut tx, &system, AtlasMap::Public)
            .await
            .expect_err("map build"),
        "map build",
    );
    drop(tx);

    migrate(&pool, 452).await;
    for old in [
        "SELECT (r.visibility_epoch = e.n) FROM atlas_layout_runs r \
           CROSS JOIN atlas_layout_epoch e",
        "SELECT r.map_left_epoch = COALESCE(e.left_n, 0) FROM atlas_map_runs r \
           LEFT JOIN atlas_map_epochs e ON e.owner_group_id = r.owner_group_id",
    ] {
        let e = sqlx::query(old).execute(&pool).await.expect_err(old);
        assert_eq!(code(&e), "42P01", "{old}: {e}");
    }
}

// ===========================================================================
// The triggers fire as 197's and 210's did
// ===========================================================================

/// The catalog's own text of the five triggers (event, level, transition
/// tables, WHEN) is what 197 and 210 created, but for the names.
#[sqlx::test(migrations = false)]
async fn the_firing_rules_are_the_old_ones(pool: PgPool) {
    async fn defs(pool: &PgPool, like: &[&str]) -> BTreeSet<String> {
        sqlx::query_scalar::<_, String>(
            "SELECT pg_get_triggerdef(oid) FROM pg_trigger \
              WHERE NOT tgisinternal AND tgname LIKE ANY ($1)",
        )
        .bind(like.iter().map(|s| (*s).to_string()).collect::<Vec<_>>())
        .fetch_all(pool)
        .await
        .unwrap()
        .into_iter()
        .collect()
    }
    migrate(&pool, 451).await;
    let old = defs(
        &pool,
        &["%\\_atlas\\_layout\\_narrowed", "%\\_atlas\\_map\\_stale"],
    )
    .await;
    assert_eq!(old.len(), 5, "{old:?}");
    migrate(&pool, 452).await;
    let new = defs(
        &pool,
        &["%\\_audience\\_narrowed", "%\\_audience\\_shifted"],
    )
    .await;
    let renamed: BTreeSet<String> = old
        .iter()
        .map(|d| {
            d.replace(
                "epigraph_atlas_layout_narrowed",
                "epigraph_readable_set_narrowed",
            )
            .replace("epigraph_atlas_map_stale", "epigraph_readable_set_shifted")
            .replace("_atlas_layout_narrowed", "_audience_narrowed")
            .replace("_atlas_map_stale", "_audience_shifted")
        })
        .collect();
    assert_eq!(new, renamed);
}

// ===========================================================================
// What a deleted group takes with it
// ===========================================================================

/// Rows per table of `public`.
async fn row_counts(pool: &PgPool) -> BTreeMap<String, i64> {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_class c \
          WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r'",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let mut out = BTreeMap::new();
    for t in tables {
        let n: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM public.\"{t}\""))
            .fetch_one(pool)
            .await
            .unwrap();
        out.insert(t, n);
    }
    out
}

async fn force_delete(pool: &PgPool, group: Uuid) -> Result<u64, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL epigraph.allow_group_delete = 'yes'")
        .execute(&mut *tx)
        .await?;
    let n = sqlx::query("DELETE FROM groups WHERE id = $1")
        .bind(group)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    tx.commit().await?;
    Ok(n)
}

/// A forced delete of a team removes its epoch row, its map's run and level,
/// and no other row of any table. It is still refused while the team owns a
/// claim, for the world group, and without the escape setting.
#[sqlx::test(migrations = "../../migrations")]
async fn a_deleted_group_takes_only_its_own_epoch_runs_and_levels(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "cascade").await;
    fixture::seed_public_claim(&pool, agent, "a public claim").await;
    let (gone, owns, stays) = (
        team(&pool, "gone").await,
        team(&pool, "owns").await,
        team(&pool, "stays").await,
    );
    fixture::seed_group_claim(&pool, agent, owns, "a team claim").await;
    exec(
        &pool,
        &format!(
            "INSERT INTO readable_set_epochs (owner_group_id, visibility, n, left_n, n_xact) \
             VALUES ('{gone}', 'group', 3, 1, '9'), ('{owns}', 'group', 3, 1, '9'), \
                    ('{stays}', 'group', 3, 1, '9')"
        ),
    )
    .await;
    for g in [gone, owns, stays, WORLD] {
        map_run(&pool, g, 1, 0).await;
    }
    let before = row_counts(&pool).await;

    let e = sqlx::query("DELETE FROM groups WHERE id = $1")
        .bind(gone)
        .execute(&pool)
        .await
        .expect_err("060 refuses an ordinary delete");
    assert!(e.to_string().contains("refusing DELETE FROM groups"), "{e}");
    for (g, why) in [(owns, "it owns a claim"), (WORLD, "it owns public rows")] {
        let e = force_delete(&pool, g).await.expect_err(why);
        assert_eq!(code(&e), "23503", "{why}: {e}");
    }
    assert_eq!(row_counts(&pool).await, before, "a refusal changes nothing");

    assert_eq!(force_delete(&pool, gone).await.expect("forced delete"), 1);
    let after = row_counts(&pool).await;
    let fell: BTreeMap<&str, i64> = before
        .iter()
        .filter(|(t, n)| after[*t] != **n)
        .map(|(t, n)| (t.as_str(), after[t] - n))
        .collect();
    assert_eq!(
        fell,
        BTreeMap::from([
            ("groups", -1),
            ("readable_set_epochs", -1),
            ("atlas_map_runs", -1),
            ("atlas_map_levels", -1),
        ])
    );
    let left: BTreeSet<Uuid> = sqlx::query_scalar("SELECT owner_group_id FROM atlas_map_runs")
        .fetch_all(&pool)
        .await
        .unwrap()
        .into_iter()
        .collect();
    assert_eq!(left, BTreeSet::from([owns, stays, WORLD]));
}

// ===========================================================================
// The undo
// ===========================================================================

/// The `public` catalog by definition: columns, functions (body, owner, ACL),
/// policies with their expressions, triggers, constraints, indexes, table ACLs,
/// row security flags and comments.
async fn catalog(pool: &PgPool) -> BTreeSet<String> {
    sqlx::query_scalar::<_, String>(
        "SELECT 'rel ' || c.relname || ' ' || c.relkind::text || ' ' || c.relrowsecurity::text \
                || c.relforcerowsecurity::text || ' ' \
                || COALESCE((SELECT string_agg(a::text, ',' ORDER BY a::text) \
                               FROM unnest(c.relacl) a), '-') \
                || ' ' || COALESCE(obj_description(c.oid, 'pg_class'), '-') \
           FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'col ' || c.relname || '.' || a.attnum || ' ' || a.attname || ' ' \
                || format_type(a.atttypid, a.atttypmod) || ' ' || a.attnotnull::text || ' ' \
                || COALESCE(pg_get_expr(d.adbin, d.adrelid), '-') \
           FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid \
           LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum \
          WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r' \
            AND a.attnum > 0 AND NOT a.attisdropped \
         UNION ALL \
         SELECT 'fn ' || p.oid::regprocedure::text || ' ' \
                || CASE WHEN p.prokind IN ('f', 'p') THEN pg_get_functiondef(p.oid) \
                        ELSE p.prosrc END \
                || ' ' || p.proowner::regrole::text || ' ' || COALESCE(p.proacl::text, '-') \
           FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'pol ' || tablename || '.' || policyname || ' ' || permissive || ' ' \
                || roles::text || ' ' || cmd || ' ' || COALESCE(qual, '-') || ' ' \
                || COALESCE(with_check, '-') \
           FROM pg_policies WHERE schemaname = 'public' \
         UNION ALL \
         SELECT 'trg ' || t.tgenabled::text || ' ' || pg_get_triggerdef(t.oid) \
           FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid \
          WHERE NOT t.tgisinternal AND c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'con ' || c.relname || '.' || k.conname || ' ' || k.convalidated::text || ' ' \
                || pg_get_constraintdef(k.oid) \
           FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid \
          WHERE c.relnamespace = 'public'::regnamespace \
         UNION ALL \
         SELECT 'idx ' || pg_get_indexdef(i.indexrelid) \
           FROM pg_index i JOIN pg_class c ON c.oid = i.indrelid \
          WHERE c.relnamespace = 'public'::regnamespace",
    )
    .fetch_all(pool)
    .await
    .expect("catalog")
    .into_iter()
    .collect()
}

/// The undo gives back the exact catalog below 452, with the counters as they
/// stand NOW (a counter that went back would make a withheld run servable), and
/// the old triggers bump them on. A second run changes nothing.
#[sqlx::test(migrations = false)]
async fn the_452_undo_returns_the_catalog_and_the_current_counters(pool: PgPool) {
    migrate(&pool, 451).await;
    exec(&pool, "UPDATE atlas_layout_epoch SET n = 7").await;
    let before = catalog(&pool).await;
    migrate(&pool, 452).await;
    assert_ne!(catalog(&pool).await, before, "CALIBRATION: 452 changes it");

    let (agent, home) = fixture::seed_agent_with_group(&pool, "undo").await;
    let t = team(&pool, "undo-team").await;
    let c1 = fixture::seed_public_claim(&pool, agent, "c1").await;
    let c2 = fixture::seed_public_claim(&pool, agent, "c2").await;
    let c3 = fixture::seed_group_claim(&pool, agent, t, "c3").await;
    narrow(&pool, c1, home).await.expect("under 452");
    narrow(&pool, c3, home).await.expect("under 452");
    type Row = (Uuid, String, i64, i64, String, Option<String>);
    let rows = |table: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, Row>(&format!(
                "SELECT owner_group_id, visibility::text, n, left_n, n_xact::text, \
                        left_xact::text FROM {table} ORDER BY 1"
            ))
            .fetch_all(&pool)
            .await
            .unwrap()
        }
    };
    let live = rows("readable_set_epochs").await;
    assert_eq!(live.len(), 2, "the public row and the team's: {live:?}");

    for run in ["first", "second"] {
        undo_452(&pool).await;
        let after = catalog(&pool).await;
        assert_eq!(
            after.symmetric_difference(&before).collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "after the {run} run the catalog is the one below 452"
        );
        assert_eq!(rows("atlas_map_epochs").await, live, "{run} run");
        let n: i64 = sqlx::query_scalar("SELECT n FROM atlas_layout_epoch")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(n, 8, "{run} run: 7 carried in, one narrowing under 452");
    }

    narrow(&pool, c2, home).await.expect("after the undo");
    let n: i64 = sqlx::query_scalar("SELECT n FROM atlas_layout_epoch")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 9, "197's restored trigger bumps the carried counter");
}
