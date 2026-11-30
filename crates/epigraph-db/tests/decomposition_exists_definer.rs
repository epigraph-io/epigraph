//! Migration 379's existence-only decomposition definer,
//! `public.epigraph_decomposition_exists(parent, child)` (backlog 7200fafd,
//! split 1/2 of d3c48874).
//!
//! `decompose_claims --as-agent` runs on the application login, where row
//! security hides a `decomposes_to` edge private to a group the acting agent
//! is not in, so its "already decomposed" probe and its edge dedup missed
//! such an edge. The definer answers for a parent the session WRITES,
//! whatever the edge's visibility, and answers nothing (NULL) for the rest.
//!
//! Pinned here, every caller-dependent call on an `epigraph_app` transaction
//! stamped for the caller (`ScopedPool::begin_as`, as the run stamps it):
//!
//! * the catalog shape: SECURITY DEFINER, STABLE, owned by
//!   `epigraph_maintenance`, path `pg_catalog, pg_temp`, no PUBLIC EXECUTE,
//!   EXECUTE for the application role;
//! * a writer of the parent learns a hidden in-force edge exists, to any
//!   child and to that child; a visible one too; not a retracted one, nor
//!   one to another child; and `false` (not NULL) for a parent with none;
//! * a session that only READS the parent (world-owned public, or another
//!   group's) gets NULL, as does an id that names no claim;
//! * the repo probes (`EdgeRepository::decomposition_exists`,
//!   `decomposed_parents_by_definer`) return exactly those answers;
//! * the undo runbook drops the function and is idempotent, and a re-apply
//!   restores the whole catalog contract (owner, definer, grants).

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::{EdgeRepository, ScopedPool, SessionGucMode};
use sqlx::PgPool;
use uuid::Uuid;

const DEFINER: &str = "public.epigraph_decomposition_exists(uuid, uuid)";

/// A claim with explicit tenancy.
async fn claim(pool: &PgPool, author: Uuid, group: Uuid, visibility: &str, what: &str) -> Uuid {
    let content = format!("7200fafd {what} {}", Uuid::new_v4());
    sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, sha256($1::bytea), 0.5, $2, true, $3, $4) RETURNING id",
    )
    .bind(&content)
    .bind(author)
    .bind(visibility)
    .bind(group)
    .fetch_one(pool)
    .await
    .expect("seed claim")
}

/// A `parent -decomposes_to-> child` edge, its tenancy forced to
/// `(visibility, group)` and its `valid_to` to `valid_to` (the tenancy
/// trigger fires only on endpoint changes, so the UPDATE sticks).
async fn decomposes_to(
    pool: &PgPool,
    parent: Uuid,
    child: Uuid,
    visibility: &str,
    group: Uuid,
    retracted: bool,
) {
    let edge: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship, \
                            valid_from) \
         VALUES (gen_random_uuid(), $1, 'claim', $2, 'claim', 'decomposes_to', \
                 now() - interval '1 day') RETURNING id",
    )
    .bind(parent)
    .bind(child)
    .fetch_one(pool)
    .await
    .expect("seed decomposes_to");
    sqlx::query(
        "UPDATE edges SET visibility = $2, owner_group_id = $3, co_owner_group_id = NULL, \
                          valid_to = CASE WHEN $4 THEN now() - interval '1 hour' END \
         WHERE id = $1",
    )
    .bind(edge)
    .bind(visibility)
    .bind(group)
    .bind(retracted)
    .execute(pool)
    .await
    .expect("force edge tenancy");
}

async fn app_pool(pool: &PgPool) -> ScopedPool {
    let url = fixture::database_url_for(pool).await;
    ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
        .await
        .expect("app-role ScopedPool")
}

/// `(definer answer, visible decomposes_to out-edges, writes_node)` for each
/// `(parent, child)` on one app transaction stamped for `viewer`.
async fn answers(
    scoped: &ScopedPool,
    viewer: &Viewer,
    asks: &[(Uuid, Option<Uuid>)],
) -> Vec<(Option<bool>, i64, bool)> {
    let mut tx = scoped.begin_as(viewer).await.expect("stamped transaction");
    let who: String = sqlx::query_scalar("SELECT session_user::text")
        .fetch_one(&mut *tx)
        .await
        .expect("session_user");
    assert_eq!(
        who, "epigraph_app",
        "the session must be the application role"
    );
    let mut out = Vec::new();
    for &(parent, child) in asks {
        let got = EdgeRepository::decomposition_exists(&mut *tx, parent, child)
            .await
            .expect("the definer is EXECUTE-able by the app role");
        let visible: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM edges WHERE source_id = $1 AND relationship = 'decomposes_to'",
        )
        .bind(parent)
        .fetch_one(&mut *tx)
        .await
        .expect("visible edges");
        let writes: bool =
            sqlx::query_scalar("SELECT public.epigraph_session_writes_node($1, 'claim')")
                .bind(parent)
                .fetch_one(&mut *tx)
                .await
                .expect("writes_node");
        out.push((got, visible, writes));
    }
    tx.rollback().await.expect("rollback");
    out
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_definer_is_maintenance_owned_pinned_and_executable_by_the_app_role(pool: PgPool) {
    assert_catalog_shape(&pool, "after migrate").await;
}

/// 379's catalog contract: SECURITY DEFINER, maintenance-owned, STABLE,
/// path pinned, EXECUTE for the application role and not PUBLIC, one
/// boolean out. `when` names the state checked (after migrate, after a
/// re-apply following the undo).
async fn assert_catalog_shape(pool: &PgPool, when: &str) {
    let (secdef, owner, volatile, config): (bool, String, String, Option<Vec<String>>) =
        sqlx::query_as(
            "SELECT p.prosecdef, pg_get_userbyid(p.proowner)::text, p.provolatile::text, \
                    p.proconfig \
               FROM pg_proc p WHERE p.oid = $1::regprocedure",
        )
        .bind(DEFINER)
        .fetch_one(pool)
        .await
        .expect("the definer exists");
    assert!(secdef, "{when}: {DEFINER} must be SECURITY DEFINER");
    assert_eq!(owner, "epigraph_maintenance", "{when}: {DEFINER} owner");
    assert_eq!(volatile, "s", "{when}: {DEFINER} is STABLE");
    assert_eq!(
        config.unwrap_or_default(),
        vec!["search_path=pg_catalog, pg_temp".to_string()],
        "{when}: {DEFINER} pins 172's path"
    );
    for (role, expected) in [("public", false), ("epigraph_app", true)] {
        let can: bool =
            sqlx::query_scalar("SELECT has_function_privilege($1, $2::regprocedure, 'EXECUTE')")
                .bind(role)
                .bind(DEFINER)
                .fetch_one(pool)
                .await
                .expect("has_function_privilege");
        assert_eq!(can, expected, "{when}: EXECUTE on {DEFINER} for {role}");
    }
    let result: String = sqlx::query_scalar(
        "SELECT pg_get_function_result($1::regprocedure) || ' / ' \
                || pg_get_function_arguments($1::regprocedure)",
    )
    .bind(DEFINER)
    .fetch_one(pool)
    .await
    .expect("signature");
    assert_eq!(
        result, "boolean / p_parent uuid, p_child uuid DEFAULT NULL::uuid",
        "{when}: one boolean out; the child is optional"
    );
}

/// A writer of the parent gets the existence bit whatever the edge's
/// visibility; a reader gets NULL. Calibrated on the same session: the
/// hidden edge really is invisible to it, and the writable set is what the
/// answer turns on.
#[sqlx::test(migrations = "../../migrations")]
async fn a_writer_of_the_parent_learns_a_hidden_decomposition_and_a_reader_learns_nothing(
    pool: PgPool,
) {
    let (caller, mine) = fixture::seed_agent_with_group(&pool, "7200fafd-caller").await;
    let (other, theirs) = fixture::seed_agent_with_group(&pool, "7200fafd-other").await;
    let world = fixture::world_group(&pool).await;

    // P: public, written by the caller, its only decomposition private to
    // another group.
    let p = claim(&pool, caller, mine, "public", "writable parent P").await;
    let p_atom = claim(&pool, other, theirs, "group", "P private atom").await;
    decomposes_to(&pool, p, p_atom, "group", theirs, false).await;
    // V: public, written by the caller, a visible public decomposition.
    let v = claim(&pool, caller, mine, "public", "writable parent V").await;
    let v_atom = claim(&pool, caller, mine, "public", "V public atom").await;
    decomposes_to(&pool, v, v_atom, "public", mine, false).await;
    // R: public, written by the caller, its only (hidden) edge retracted.
    let r = claim(&pool, caller, mine, "public", "writable parent R").await;
    let r_atom = claim(&pool, other, theirs, "group", "R private atom").await;
    decomposes_to(&pool, r, r_atom, "group", theirs, true).await;
    // N: public, written by the caller, no decomposition.
    let n = claim(&pool, caller, mine, "public", "writable parent N").await;
    // W: public and world-owned; O: public and another group's. Both hidden
    // decompositions; the caller only reads either parent.
    let w = claim(&pool, other, world, "public", "world parent W").await;
    let w_atom = claim(&pool, other, theirs, "group", "W private atom").await;
    decomposes_to(&pool, w, w_atom, "group", theirs, false).await;
    let o = claim(&pool, other, theirs, "public", "other group's parent O").await;
    let o_atom = claim(&pool, other, theirs, "group", "O private atom").await;
    decomposes_to(&pool, o, o_atom, "group", theirs, false).await;
    let missing = Uuid::new_v4();

    let viewer = Viewer::resolve(&pool, caller)
        .await
        .expect("resolve caller");
    let scoped = app_pool(&pool).await;
    let got = answers(
        &scoped,
        &viewer,
        &[
            (p, None),
            (p, Some(p_atom)),
            (p, Some(v_atom)),
            (v, None),
            (v, Some(v_atom)),
            (r, None),
            (r, Some(r_atom)),
            (n, None),
            (w, None),
            (w, Some(w_atom)),
            (o, None),
            (missing, None),
        ],
    )
    .await;

    // Calibration: the session hides P's, R's, W's and O's edges, sees V's,
    // and writes exactly the caller's group's parents.
    for (i, what) in [(0, "P"), (5, "R"), (8, "W"), (10, "O")] {
        assert_eq!(
            got[i].1, 0,
            "CALIBRATION: {what}'s edge is hidden from the caller"
        );
    }
    assert_eq!(got[3].1, 1, "CALIBRATION: V's public edge is visible");
    for (i, what, writes) in [
        (0, "P", true),
        (3, "V", true),
        (5, "R", true),
        (7, "N", true),
        (8, "W", false),
        (10, "O", false),
        (11, "a missing id", false),
    ] {
        assert_eq!(got[i].2, writes, "CALIBRATION: writes_node({what})");
    }

    let want: [(usize, &str, Option<bool>); 12] = [
        (0, "P, any child: a hidden in-force edge", Some(true)),
        (1, "P -> its hidden atom", Some(true)),
        (2, "P -> a claim it has no edge to", Some(false)),
        (3, "V, any child: a visible edge", Some(true)),
        (4, "V -> its atom", Some(true)),
        (5, "R, any child: only a retracted edge", Some(false)),
        (6, "R -> its retracted atom", Some(false)),
        (7, "N: no decomposition", Some(false)),
        (8, "W: world-owned, read-only for the caller", None),
        (9, "W -> its atom: read-only parent", None),
        (10, "O: another group's parent", None),
        (11, "an id naming no claim", None),
    ];
    for (i, what, expected) in want {
        assert_eq!(got[i].0, expected, "{what}");
    }

    // The batched probe: exactly the writable parents with an in-force edge.
    let mut tx = scoped.begin_as(&viewer).await.expect("stamped transaction");
    let set = EdgeRepository::decomposed_parents_by_definer(&mut *tx, &[p, v, r, n, w, o, missing])
        .await
        .expect("batched probe");
    tx.rollback().await.expect("rollback");
    let mut set: Vec<Uuid> = set.into_iter().collect();
    set.sort();
    let mut want = vec![p, v];
    want.sort();
    assert_eq!(set, want, "decomposed_parents_by_definer: P and V only");
}

/// The undo runbook drops the definer, and a second run changes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn the_undo_drops_the_definer_and_is_idempotent(pool: PgPool) {
    const UNDO: &str = include_str!("../../../docs/runbooks/379-undo.sql");
    let exists = || {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, bool>("SELECT to_regprocedure($1) IS NOT NULL")
                .bind(DEFINER)
                .fetch_one(&pool)
                .await
                .expect("regprocedure")
        }
    };
    assert!(exists().await, "CALIBRATION: 379 is applied");
    for run in 1..=2 {
        sqlx::raw_sql(UNDO)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("undo run {run}: {e}"));
        assert!(!exists().await, "run {run}: 379's definer is gone");
    }
    // 115's helper it called stays.
    let helper: bool = sqlx::query_scalar(
        "SELECT to_regprocedure('public.epigraph_session_writes_node(uuid, text)') IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("regprocedure");
    assert!(helper, "the undo leaves 115's epigraph_session_writes_node");
    // Re-applying 379's body after the undo works (the migration is
    // re-runnable as a new migration would restate it).
    sqlx::raw_sql(include_str!(
        "../../../migrations/379_decomposition_exists_definer.sql"
    ))
    .execute(&pool)
    .await
    .expect("379 re-applies after the undo");
    assert!(exists().await, "379 re-applied");
    // A re-apply that lost the maintenance owner (fail-open, see
    // DEFERRED_DEFINER_FUNCTIONS) or the app grant (42501 on every run)
    // would still pass the existence check above.
    assert_catalog_shape(&pool, "after undo and re-apply").await;
}
