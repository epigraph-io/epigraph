//! Migration 368 (backlog 67befd57): re-tenanting a `workflows` row re-meets
//! that row's own edges, by the claim propagation's rule, measured AS the
//! application role under real stamps.
//!
//! Since 219 a workflow endpoint contributes its own row's tenancy to an
//! edge's meet, but only the claim-side propagation and the write-time stamp
//! applied that meet: nothing re-met an edge when only its WORKFLOW row
//! changed. The privatization batch and `reown-workflows` re-meet the rows
//! they move themselves; any other maintenance re-tenant of a `workflows` row
//! (183's immutability triggers admit only a privileged session) left the
//! row's `executes` and `variant_of` edges on the old tuple:
//!
//! * moved from group A to group B, the edges stayed A's: a member of A who
//!   is no longer the plan's reader still listed them (and so the plan's step
//!   links and lineage), and a member of B, the plan's new reader, did not;
//! * narrowed from public to a group, the edges stayed public: every reader
//!   listing the edges into a public step or a public parent generation saw
//!   the now-private plan.
//!
//! What is pinned:
//!
//! * a move between groups takes the row's edges to the new group (read as
//!   the old group's member, the new group's member and a stranger);
//! * a narrowing hides the edges from a stranger and an unstamped session;
//! * a DECLARED edge (260) is narrowed to the intersection of its
//!   declaration and the meet (284's rule), never handed to the meet's group;
//! * calibration: a WIDENING never makes an edge public (the claim rule
//!   writes only a `group` meet; the privatization restore and
//!   `reown-workflows`' reversal widen their own edges), but an edge between
//!   the workflow and another group's claim moves to that group, the meet
//!   arm (d) gives it;
//! * the opt-out a caller that re-meets its own edges arms (`reown-workflows`)
//!   holds for the transaction whose id it names only (not for a constant,
//!   nor for a session-level setting a later transaction inherits), and never
//!   for an application session, even through a maintenance-owned definer;
//! * `docs/runbooks/368-measure.sql` counts an edge left in the OLD group by
//!   a move made with the trigger off, and nothing after a move made with it;
//! * the undo runbook takes the trigger and its function out, idempotently.
//!
//! # Verified to fail
//!
//! With `migrations/368_workflow_edges_follow_tenancy.sql` moved out of the
//! directory, `a_workflow_moved_to_another_group_takes_its_edges_with_it`
//! fails on the edges' unchanged `('group', A)` tuple,
//! `narrowing_a_public_workflow_hides_its_edges_from_a_stranger` on the
//! stranger reading both edges, `a_declared_edge_is_narrowed_to_its_
//! declaration_and_the_meet` on the declared edge's unchanged `(B, no
//! co-owner)` tuple, and the undo test on its presence probe; the widening
//! calibration passes either way. (The opt-out test was added after that run;
//! its second half asserts the trigger's re-meet.) The review-round tests are
//! recorded on each test.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use sqlx::PgPool;
use uuid::Uuid;

/// The undo runbook itself, so the test cannot drift from it.
const UNDO_368: &str = include_str!("../../../docs/runbooks/368-undo.sql");
/// 475 re-states 368's function, so its undo runs first.
const UNDO_475: &str = include_str!("../../../docs/runbooks/475-undo.sql");
/// 476's acts ask 475's principal rule, so its undo runs before that.
const UNDO_476: &str = include_str!("../../../docs/runbooks/476-undo.sql");
/// The stale-edge measure the README sends an operator to, verbatim.
const MEASURE_368: &str = include_str!("../../../docs/runbooks/368-measure.sql");

struct World {
    scoped: ScopedPool,
    /// An UNSTAMPED `epigraph_app` session: the raw application DSN.
    plain: PgPool,
    /// A member of group A only.
    a_member: Viewer,
    /// A member of group B only.
    b_member: Viewer,
    /// A member of neither.
    stranger: Viewer,
    author: Uuid,
    a: Uuid,
    b: Uuid,
}

async fn world(pool: &PgPool) -> World {
    let (am, a) = fixture::seed_agent_with_group(pool, "wre-a-member").await;
    let (bm, b) = fixture::seed_agent_with_group(pool, "wre-b-member").await;
    let (s, _) = fixture::seed_agent_with_group(pool, "wre-stranger").await;
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    World {
        scoped,
        plain: fixture::downgraded_pool(pool, "epigraph_app").await,
        a_member: Viewer::resolve(pool, am).await.expect("A member viewer"),
        b_member: Viewer::resolve(pool, bm).await.expect("B member viewer"),
        stranger: Viewer::resolve(pool, s).await.expect("stranger viewer"),
        author: am,
        a,
        b,
    }
}

/// A `workflows` row with the given tenancy (harness superuser).
async fn workflow_row(pool: &PgPool, name: &str, visibility: &str, owner: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workflows (id, canonical_name, goal, generation, metadata, visibility, \
                                owner_group_id) \
         VALUES ($1, $2, $3, 0, '{}'::jsonb, $4, $5)",
    )
    .bind(id)
    .bind(format!("{name}-{id}"))
    .bind(format!("goal of {name}"))
    .bind(visibility)
    .bind(owner)
    .execute(pool)
    .await
    .expect("seed the workflows row");
    id
}

/// An UNDECLARED edge (062's defaults): the write-time stamp derives it.
async fn edge(
    pool: &PgPool,
    source: (Uuid, &str),
    target: (Uuid, &str),
    relationship: &str,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(source.0)
    .bind(source.1)
    .bind(target.0)
    .bind(target.1)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("insert {relationship} edge: {e}"))
}

async fn edge_tenancy(pool: &PgPool, id: Uuid) -> (String, Uuid, Option<Uuid>) {
    sqlx::query_as(
        "SELECT visibility::text, owner_group_id, co_owner_group_id FROM edges WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("read edge tenancy")
}

/// A maintenance re-tenant of one `workflows` row (the harness superuser is
/// a privileged session, the only kind 183's immutability triggers admit).
async fn retenant(pool: &PgPool, workflow: Uuid, visibility: &str, owner: Uuid) {
    sqlx::query("UPDATE workflows SET visibility = $2, owner_group_id = $3 WHERE id = $1")
        .bind(workflow)
        .bind(visibility)
        .bind(owner)
        .execute(pool)
        .await
        .expect("re-tenant the workflows row");
}

/// The ids among `ids` that `viewer`'s stamped session reads, sorted.
async fn edges_as(w: &World, viewer: &Viewer, ids: &[Uuid]) -> Vec<Uuid> {
    let mut read = w.scoped.read_as(viewer).await.expect("stamped read");
    let rows: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM edges WHERE id = ANY($1) ORDER BY id")
        .bind(ids)
        .fetch_all(&mut *read)
        .await
        .expect("stamped read of edges");
    read.commit().await.expect("close read");
    rows
}

/// The ids among `ids` an UNSTAMPED application session reads, sorted.
async fn edges_unstamped(w: &World, ids: &[Uuid]) -> Vec<Uuid> {
    sqlx::query_scalar("SELECT id FROM edges WHERE id = ANY($1) ORDER BY id")
        .bind(ids)
        .fetch_all(&w.plain)
        .await
        .expect("unstamped read of edges")
}

fn sorted(mut v: Vec<Uuid>) -> Vec<Uuid> {
    v.sort();
    v
}

/// A plan generation `wf` (tenancy `visibility`, `owner`) that executes a
/// PUBLIC step and descends from a PUBLIC parent generation: its `executes`
/// and `variant_of` edges, whose only non-public endpoint (if any) is `wf`.
async fn plan(w: &World, pool: &PgPool, visibility: &str, owner: Uuid) -> (Uuid, Vec<Uuid>) {
    let step = fixture::seed_public_claim(pool, w.author, "wre public step").await;
    let parent = workflow_row(pool, "wre-parent", "public", w.a).await;
    let wf = workflow_row(pool, "wre-plan", visibility, owner).await;
    let executes = edge(pool, (wf, "workflow"), (step, "claim"), "executes").await;
    let variant = edge(pool, (wf, "workflow"), (parent, "workflow"), "variant_of").await;
    (wf, sorted(vec![executes, variant]))
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_workflow_moved_to_another_group_takes_its_edges_with_it(pool: PgPool) {
    let w = world(&pool).await;
    let (wf, edges) = plan(&w, &pool, "group", w.a).await;
    for e in &edges {
        assert_eq!(
            edge_tenancy(&pool, *e).await,
            ("group".to_string(), w.a, None),
            "calibration: the write-time stamp meets the plan's edges with group A"
        );
    }
    assert_eq!(
        edges_as(&w, &w.a_member, &edges).await,
        edges,
        "A reads them before"
    );
    assert!(
        edges_as(&w, &w.b_member, &edges).await.is_empty(),
        "B does not, before"
    );

    retenant(&pool, wf, "group", w.b).await;

    for e in &edges {
        assert_eq!(
            edge_tenancy(&pool, *e).await,
            ("group".to_string(), w.b, None),
            "an edge of a workflow moved into group B must be met with group B"
        );
    }
    assert!(
        edges_as(&w, &w.a_member, &edges).await.is_empty(),
        "a member of the OLD group must not keep reading the edges of a workflow moved \
         out of it (its step links and lineage)"
    );
    assert_eq!(
        edges_as(&w, &w.b_member, &edges).await,
        edges,
        "a member of the NEW group reads the edges of the workflow it now reads"
    );
    assert!(
        edges_as(&w, &w.stranger, &edges).await.is_empty(),
        "a stranger reads neither, before or after"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn narrowing_a_public_workflow_hides_its_edges_from_a_stranger(pool: PgPool) {
    let w = world(&pool).await;
    let (wf, edges) = plan(&w, &pool, "public", w.a).await;
    assert_eq!(
        edges_as(&w, &w.stranger, &edges).await,
        edges,
        "calibration: a public plan's edges are public"
    );

    retenant(&pool, wf, "group", w.a).await;

    assert!(
        edges_as(&w, &w.stranger, &edges).await.is_empty(),
        "after its workflow is narrowed, an edge naming it must not stay readable to a \
         non-member"
    );
    assert!(
        edges_unstamped(&w, &edges).await.is_empty(),
        "nor to an unstamped application session"
    );
    assert_eq!(
        edges_as(&w, &w.a_member, &edges).await,
        edges,
        "the owner group's member still reads them"
    );
    for e in &edges {
        assert_eq!(
            edge_tenancy(&pool, *e).await,
            ("group".to_string(), w.a, None)
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_declared_edge_is_narrowed_to_its_declaration_and_the_meet(pool: PgPool) {
    let w = world(&pool).await;
    let step = fixture::seed_public_claim(&pool, w.author, "wre declared step").await;
    let wf = workflow_row(&pool, "wre-declared", "public", w.a).await;
    // Declared ('group', B) between two public endpoints (260 records it; 072's
    // no-widening arm keeps it).
    let declared: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            visibility, owner_group_id) \
         VALUES ($1, 'workflow', $2, 'claim', 'executes', 'group', $3) RETURNING id",
    )
    .bind(wf)
    .bind(step)
    .bind(w.b)
    .fetch_one(&pool)
    .await
    .expect("insert the declared edge");
    let recorded: Option<Uuid> =
        sqlx::query_scalar("SELECT declared_owner_group_id FROM edges WHERE id = $1")
            .bind(declared)
            .fetch_one(&pool)
            .await
            .expect("read the declaration");
    assert_eq!(
        recorded,
        Some(w.b),
        "calibration: 260 recorded the declaration"
    );
    assert_eq!(
        edges_as(&w, &w.b_member, &[declared]).await,
        vec![declared],
        "calibration: B reads its declared edge"
    );

    retenant(&pool, wf, "group", w.a).await;

    assert_eq!(
        edge_tenancy(&pool, declared).await,
        ("group".to_string(), w.b, Some(w.a)),
        "a declared edge whose workflow narrows into A keeps its declared owner B and takes \
         A as co-owner (the intersection, 284's rule), never A alone"
    );
    assert!(
        edges_as(&w, &w.b_member, &[declared]).await.is_empty(),
        "a member of the declaring group alone cannot read an edge naming a plan private to \
         another group"
    );
    assert!(
        edges_as(&w, &w.a_member, &[declared]).await.is_empty(),
        "nor a member of the plan's group alone: the edge is readable only by a member of both"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn widening_a_workflow_leaves_its_edges_where_they_are(pool: PgPool) {
    let w = world(&pool).await;
    let (wf, edges) = plan(&w, &pool, "group", w.a).await;

    retenant(&pool, wf, "public", w.a).await;

    for e in &edges {
        assert_eq!(
            edge_tenancy(&pool, *e).await,
            ("group".to_string(), w.a, None),
            "the claim rule never makes an edge public: the act that widens a workflow (the \
             privatization restore, reown-workflows' reversal) widens its edges itself"
        );
    }
    assert!(edges_as(&w, &w.stranger, &edges).await.is_empty());
}

/// Widening is not a no-op when the OTHER endpoint is in another group: arm
/// (d)'s meet hands the edge to that group, as it does for a claim widened
/// outside publicize. Never public, and B's members read both endpoints by
/// then.
///
/// Verified to fail with the trigger's WHEN narrowed to `NEW.visibility =
/// 'group'` (it no longer fires on a widening): the edge keeps its `(A, co
/// B)` tuple.
#[sqlx::test(migrations = "../../migrations")]
async fn widening_a_workflow_moves_an_edge_into_another_group_to_that_group(pool: PgPool) {
    let w = world(&pool).await;
    let wf = workflow_row(&pool, "wre-widen-cross", "group", w.a).await;
    let claim = fixture::seed_public_claim(&pool, w.author, "wre B's step").await;
    sqlx::query("UPDATE claims SET visibility = 'group', owner_group_id = $2 WHERE id = $1")
        .bind(claim)
        .bind(w.b)
        .execute(&pool)
        .await
        .expect("make the step B's");
    let e = edge(&pool, (wf, "workflow"), (claim, "claim"), "executes").await;
    assert_eq!(
        edge_tenancy(&pool, e).await,
        ("group".to_string(), w.a, Some(w.b)),
        "calibration: an edge between A's workflow and B's claim is met (A, co B)"
    );
    assert!(
        edges_as(&w, &w.b_member, &[e]).await.is_empty(),
        "calibration: a member of B alone does not read it"
    );

    retenant(&pool, wf, "public", w.a).await;

    assert_eq!(
        edge_tenancy(&pool, e).await,
        ("group".to_string(), w.b, None),
        "a public workflow's edge into B's claim is met with B, never made public"
    );
    assert_eq!(edges_as(&w, &w.b_member, &[e]).await, vec![e], "B reads it");
    assert!(
        edges_as(&w, &w.a_member, &[e]).await.is_empty(),
        "a member of A alone, who cannot read B's claim, does not"
    );
    assert!(edges_as(&w, &w.stranger, &[e]).await.is_empty());
    assert!(edges_unstamped(&w, &[e]).await.is_empty());
}

/// The opt-out's value: this transaction's id, computed on the server, as
/// `reown-workflows` sets it.
const ARM_OPT_OUT: &str = "SELECT set_config('epigraph.workflow_edges_remeet_xact', \
                           pg_current_xact_id()::text, true)";

/// `reown-workflows` re-meets (and counts) its own edges, so it arms 368's
/// opt-out around its `workflows` UPDATE: the trigger then leaves the row's
/// edges to it. The marker names one transaction, so neither a constant nor
/// a session-level setting (as `SET`, `ALTER ROLE ... SET` or a connection
/// option would leave) opts a later transaction out.
///
/// Verified to fail with the function's comparison mutated to "any non-empty
/// value" (the constant half keeps the edges in A) and to "any number" (the
/// session-level half keeps them in B).
#[sqlx::test(migrations = "../../migrations")]
async fn a_privileged_caller_that_re_meets_itself_opts_out(pool: PgPool) {
    let w = world(&pool).await;
    let (wf, edges) = plan(&w, &pool, "group", w.a).await;
    let moved = |to: Uuid| ("group".to_string(), to, None::<Uuid>);

    let mut tx = pool.begin().await.expect("begin");
    sqlx::query(ARM_OPT_OUT)
        .execute(&mut *tx)
        .await
        .expect("arm the opt-out");
    sqlx::query("UPDATE workflows SET owner_group_id = $2 WHERE id = $1")
        .bind(wf)
        .bind(w.b)
        .execute(&mut *tx)
        .await
        .expect("re-tenant under the opt-out");
    tx.commit().await.expect("commit");
    for e in &edges {
        assert_eq!(
            edge_tenancy(&pool, *e).await,
            moved(w.a),
            "under the opt-out the caller, not the trigger, re-meets the edges"
        );
    }

    // A constant is no opt-out.
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT set_config('epigraph.workflow_edges_remeet_xact', 'caller', true)")
        .execute(&mut *tx)
        .await
        .expect("set a constant");
    sqlx::query("UPDATE workflows SET owner_group_id = $2 WHERE id = $1")
        .bind(wf)
        .bind(w.a)
        .execute(&mut *tx)
        .await
        .expect("re-tenant back to A");
    sqlx::query("UPDATE workflows SET owner_group_id = $2 WHERE id = $1")
        .bind(wf)
        .bind(w.b)
        .execute(&mut *tx)
        .await
        .expect("re-tenant to B again");
    tx.commit().await.expect("commit");
    for e in &edges {
        assert_eq!(
            edge_tenancy(&pool, *e).await,
            moved(w.b),
            "a constant marker does not opt out: the trigger re-meets the edges"
        );
    }

    // A SESSION-level marker, armed in one transaction, outlives it on the
    // connection; the next transaction's re-tenant is not opted out.
    let mut conn = pool.acquire().await.expect("one connection");
    sqlx::query("BEGIN")
        .execute(&mut *conn)
        .await
        .expect("tx 1");
    sqlx::query(
        "SELECT set_config('epigraph.workflow_edges_remeet_xact', \
                pg_current_xact_id()::text, false)",
    )
    .execute(&mut *conn)
    .await
    .expect("arm at session level");
    sqlx::query("COMMIT")
        .execute(&mut *conn)
        .await
        .expect("tx 1 commit");
    let held: String =
        sqlx::query_scalar("SELECT current_setting('epigraph.workflow_edges_remeet_xact')")
            .fetch_one(&mut *conn)
            .await
            .expect("read the marker");
    assert!(
        !held.is_empty(),
        "calibration: the session still holds the marker"
    );
    sqlx::query("UPDATE workflows SET owner_group_id = $2 WHERE id = $1")
        .bind(wf)
        .bind(w.a)
        .execute(&mut *conn)
        .await
        .expect("re-tenant to A in a later transaction");
    drop(conn);
    for e in &edges {
        assert_eq!(
            edge_tenancy(&pool, *e).await,
            moved(w.a),
            "a marker naming an earlier transaction does not opt a later one out"
        );
    }
}

/// The opt-out is honoured for a privileged SESSION only (`epigraph_bypass()`,
/// keyed on session_user). An application session that reaches a re-tenant
/// through a maintenance-owned definer (183's guards admit it: the definer's
/// current_user is maintenance) and arms the marker there is still re-met.
/// The definer is test-local: no shipped definer re-tenants a workflow.
///
/// Verified to fail with `public.epigraph_bypass() AND` deleted from the
/// function (run together with the comparison mutated to "any non-empty
/// value"; the application caller's marker is its own transaction id, so the
/// deletion alone opts it out): the application caller's edges stay in A.
#[sqlx::test(migrations = "../../migrations")]
async fn an_application_session_cannot_opt_out_through_a_definer(pool: PgPool) {
    let w = world(&pool).await;
    sqlx::raw_sql(
        "CREATE FUNCTION public.wre_test_retenant_opted_out(wf uuid, g uuid) RETURNS void \
         LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ \
         BEGIN \
             PERFORM pg_catalog.set_config('epigraph.workflow_edges_remeet_xact', \
                                           pg_catalog.pg_current_xact_id()::text, true); \
             UPDATE public.workflows SET owner_group_id = g WHERE id = wf; \
         END $$; \
         ALTER FUNCTION public.wre_test_retenant_opted_out(uuid, uuid) \
             OWNER TO epigraph_maintenance; \
         REVOKE EXECUTE ON FUNCTION public.wre_test_retenant_opted_out(uuid, uuid) FROM PUBLIC; \
         GRANT EXECUTE ON FUNCTION public.wre_test_retenant_opted_out(uuid, uuid) \
             TO epigraph_app;",
    )
    .execute(&pool)
    .await
    .expect("test-local maintenance-owned definer");
    let call = "SELECT public.wre_test_retenant_opted_out($1, $2)";

    // Calibration: a privileged session through the same definer opts out.
    let (wf1, edges1) = plan(&w, &pool, "group", w.a).await;
    sqlx::query(call)
        .bind(wf1)
        .bind(w.b)
        .execute(&pool)
        .await
        .expect("privileged call");
    for e in &edges1 {
        assert_eq!(
            edge_tenancy(&pool, *e).await,
            ("group".to_string(), w.a, None),
            "calibration: a privileged session's marker opts out"
        );
    }

    let (wf2, edges2) = plan(&w, &pool, "group", w.a).await;
    sqlx::query(call)
        .bind(wf2)
        .bind(w.b)
        .execute(&w.plain)
        .await
        .expect("the application session's call is admitted (183's guards see the definer)");
    let moved: Uuid = sqlx::query_scalar("SELECT owner_group_id FROM workflows WHERE id = $1")
        .bind(wf2)
        .fetch_one(&pool)
        .await
        .expect("read the row");
    assert_eq!(moved, w.b, "calibration: the definer moved the row");
    for e in &edges2 {
        assert_eq!(
            edge_tenancy(&pool, *e).await,
            ("group".to_string(), w.b, None),
            "an application session's marker is ignored: the trigger re-meets the edges"
        );
    }
    assert!(edges_as(&w, &w.a_member, &edges2).await.is_empty());
}

async fn measure(pool: &PgPool) -> i64 {
    sqlx::query_scalar(MEASURE_368.trim().trim_end_matches(';'))
        .fetch_one(pool)
        .await
        .expect("run 368-measure.sql")
}

/// The README's measure finds an edge left in the OLD group by a group to
/// group move made without the trigger (a re-tenant before 368), the case no
/// backfill settles, and nothing after a move the trigger re-met.
///
/// Verified to fail with the measure's predicate put back to the first
/// draft's `w.owner_group_id IN (e.owner_group_id, e.co_owner_group_id)`: it
/// reads 0 for the stale move (the NULL co-owner turns the test NULL).
#[sqlx::test(migrations = "../../migrations")]
async fn the_368_measure_counts_an_edge_left_in_the_old_group(pool: PgPool) {
    let w = world(&pool).await;
    let base = measure(&pool).await;
    let (wf, _edges) = plan(&w, &pool, "group", w.a).await;
    assert_eq!(measure(&pool).await, base, "calibration: freshly met edges");

    sqlx::raw_sql("ALTER TABLE workflows DISABLE TRIGGER workflows_edges_inherit_tenancy")
        .execute(&pool)
        .await
        .expect("disable");
    retenant(&pool, wf, "group", w.b).await;
    sqlx::raw_sql("ALTER TABLE workflows ENABLE TRIGGER workflows_edges_inherit_tenancy")
        .execute(&pool)
        .await
        .expect("enable");
    assert_eq!(
        measure(&pool).await,
        base + 2,
        "both edges left in group A are counted (executes and variant_of)"
    );

    retenant(&pool, wf, "group", w.a).await;
    let (wf2, _) = plan(&w, &pool, "group", w.a).await;
    retenant(&pool, wf2, "group", w.b).await;
    assert_eq!(
        measure(&pool).await,
        base,
        "nothing is counted once the trigger has re-met each move"
    );
}

/// On a database at 476, the newest of the migrations it undoes: a later one's
/// undo would have to run before 476's.
#[sqlx::test(migrations = false)]
async fn the_368_undo_takes_the_trigger_and_its_function_out(pool: PgPool) {
    let mut to_476 = sqlx::migrate!("../../migrations");
    to_476.migrations.to_mut().retain(|m| m.version <= 476);
    let mut conn = pool.acquire().await.expect("acquire");
    to_476.run(&mut *conn).await.expect("migrate");
    // 001's pg_dump header leaves session-level SETs behind.
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    drop(conn);
    let present = |pool: PgPool| async move {
        let tg: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid \
                             WHERE c.relname = 'workflows' \
                               AND t.tgname = 'workflows_edges_inherit_tenancy')",
        )
        .fetch_one(&pool)
        .await
        .expect("trigger probe");
        let f: bool = sqlx::query_scalar(
            "SELECT to_regprocedure('public.epigraph_workflow_edges_follow()') IS NOT NULL",
        )
        .fetch_one(&pool)
        .await
        .expect("function probe");
        (tg, f)
    };
    assert_eq!(
        present(pool.clone()).await,
        (true, true),
        "368 installs both"
    );
    let owner: String = sqlx::query_scalar(
        "SELECT pg_get_userbyid(p.proowner)::text FROM pg_proc p \
          WHERE p.oid = 'public.epigraph_workflow_edges_follow()'::regprocedure",
    )
    .fetch_one(&pool)
    .await
    .expect("owner probe");
    assert_eq!(
        owner, "epigraph_maintenance",
        "the definer is maintenance-owned"
    );

    sqlx::raw_sql(UNDO_476)
        .execute(&pool)
        .await
        .expect("476's undo first of all");
    sqlx::raw_sql(UNDO_475)
        .execute(&pool)
        .await
        .expect("475's undo first");
    sqlx::raw_sql(UNDO_368).execute(&pool).await.expect("undo");
    assert_eq!(
        present(pool.clone()).await,
        (false, false),
        "the undo drops both"
    );
    sqlx::raw_sql(UNDO_368)
        .execute(&pool)
        .await
        .expect("the undo is idempotent");

    // Below 368 a re-tenant leaves the edges alone again (219's posture).
    let w = world(&pool).await;
    let (wf, edges) = plan(&w, &pool, "group", w.a).await;
    retenant(&pool, wf, "group", w.b).await;
    for e in &edges {
        assert_eq!(
            edge_tenancy(&pool, *e).await,
            ("group".to_string(), w.a, None)
        );
    }
}
