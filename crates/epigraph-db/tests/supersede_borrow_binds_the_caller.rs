//! Backlog 199f9c76 (migration 389): a supersession written on a BORROWED
//! stamp is bound on the agent that called, not on the stamp it borrows.
//!
//! The MCP server's `claims:admin` borrow runs the supersede act on a
//! transaction stamped as the server's own agent (its write authority over a
//! group the caller does not write). 185's claims trigger bound the writer it
//! read from the session principal, so on the borrow it checked the SERVER
//! agent's operator binding and scope, never the caller's: a caller bound to
//! no human, or whose human does not write the group, superseded there as
//! long as the server agent passed. 389 has the borrow name its caller in
//! `epigraph.borrow_actor_id` (transaction-local, set by
//! `epigraph_db::stamp_borrow_actor`) and the trigger bind THAT agent in place
//! of the principal.
//!
//! Every write is on the APPLICATION ROLE with real stamps, armed. The stamp
//! is the "server" agent V (bound to human S, a writer of S's group G) and
//! lists G as writable, so row security admits every row and the trigger
//! alone decides. The predecessors are claims in G by X, S's live agent.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::AgentRepository;
use sqlx::PgPool;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

fn sqlstate(e: &sqlx::Error) -> Option<String> {
    e.as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .map(|c| c.to_string())
}

/// A `('public', group)` claim by `agent`, on whatever connection `exec` is.
async fn insert_claim<'e, E>(exec: E, agent: Uuid, group: Uuid) -> Result<Uuid, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let id = Uuid::new_v4();
    let hash = id.as_bytes().repeat(2);
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5)",
    )
    .bind(id)
    .bind(format!("borrowed supersede probe {id}"))
    .bind(hash)
    .bind(agent)
    .bind(group)
    .execute(exec)
    .await?;
    Ok(id)
}

async fn arm(pool: &PgPool) {
    let armed: bool = fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let armed_now: bool =
            sqlx::query_scalar("SELECT armed_now FROM public.epigraph_arm_operator_binding()")
                .fetch_one(&mut *conn)
                .await
                .expect("the maintenance role arms");
        (conn, armed_now)
    })
    .await;
    assert!(armed, "the database arms");
}

async fn link_live(pool: &PgPool, agent: Uuid, operator: Uuid) {
    let mut conn = pool.acquire().await.expect("acquire");
    AgentRepository::link_operator(&mut conn, agent, operator)
        .await
        .expect("live link");
}

async fn add_writer(pool: &PgPool, group: Uuid, agent: Uuid) {
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'writer')",
    )
    .bind(group)
    .bind(agent)
    .execute(pool)
    .await
    .expect("writer membership");
}

/// Run `f` on an `epigraph_app` connection stamped as `principal` (`None`:
/// unstamped), with `group` readable AND writable, then unstamp.
async fn as_app_stamped<F, Fut, T>(pool: &PgPool, principal: Option<Uuid>, group: Uuid, f: F) -> T
where
    F: FnOnce(sqlx::pool::PoolConnection<sqlx::Postgres>) -> Fut,
    Fut: std::future::Future<Output = (sqlx::pool::PoolConnection<sqlx::Postgres>, T)>,
{
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        sqlx::query(
            "SELECT set_config('epigraph.principal_id', $1, false), \
                    set_config('epigraph.group_ids', $2, false), \
                    set_config('epigraph.writable_group_ids', $2, false)",
        )
        .bind(principal.map(|p| p.to_string()).unwrap_or_default())
        .bind(group.to_string())
        .execute(&mut *conn)
        .await
        .expect("stamp");
        let (mut conn, out) = f(conn).await;
        sqlx::query(
            "SELECT set_config('epigraph.principal_id', '', false), \
                    set_config('epigraph.group_ids', '', false), \
                    set_config('epigraph.writable_group_ids', '', false)",
        )
        .execute(&mut *conn)
        .await
        .expect("unstamp");
        (conn, out)
    })
    .await
}

/// The supersede act on `old`, on an application transaction stamped as
/// `stamp` with `group`, recording `caller` as the act edge; `borrow` names
/// the caller in `epigraph.borrow_actor_id` through the real setter, as the
/// MCP borrow does. Committed on success.
async fn supersede_on_stamp(
    pool: &PgPool,
    stamp: Option<Uuid>,
    group: Uuid,
    caller: Uuid,
    borrow: bool,
    old: Uuid,
) -> Result<Uuid, epigraph_db::DbError> {
    as_app_stamped(pool, stamp, group, |mut conn| async move {
        let r = {
            let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
            if borrow {
                epigraph_db::stamp_borrow_actor(&mut tx, caller)
                    .await
                    .expect("the borrow names its caller");
            }
            let r = epigraph_db::ClaimRepository::supersede_act_conn(
                &mut tx,
                None,
                epigraph_core::ClaimId::from_uuid(old),
                &format!("a restatement of {old} for {caller}"),
                epigraph_core::TruthValue::new(0.6).expect("truth"),
                "borrow probe",
                epigraph_db::SupersedeActor::new(
                    caller,
                    epigraph_db::SupersedeTool::SupersedeClaim,
                ),
            )
            .await;
            if r.is_ok() {
                tx.commit().await.expect("commit");
            }
            r.map(|(new, _)| new)
        };
        (conn, r)
    })
    .await
}

async fn author_of(pool: &PgPool, claim: Uuid) -> Uuid {
    sqlx::query_scalar("SELECT agent_id FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("the claim")
}

async fn is_current(pool: &PgPool, claim: Uuid) -> bool {
    sqlx::query_scalar("SELECT is_current FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("the claim")
}

async fn successors(pool: &PgPool, claim: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM claims WHERE supersedes = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("count")
}

/// The sources of the act edges (`properties ? 'supersede_act'`) into `claim`.
async fn act_edge_sources(pool: &PgPool, claim: Uuid) -> Vec<Uuid> {
    sqlx::query_scalar(
        "SELECT source_id FROM edges \
          WHERE relationship = 'AUTHORED' AND source_type = 'agent' \
            AND target_id = $1 AND target_type = 'claim' AND properties ? 'supersede_act' \
          ORDER BY source_id",
    )
    .bind(claim)
    .fetch_all(pool)
    .await
    .expect("act edges")
}

struct World {
    /// S's personal group, which S and the stamp V write.
    g: Uuid,
    /// The borrowed stamp: bound to S, a writer of G.
    v: Uuid,
    /// S's live agent, the author of every predecessor.
    x: Uuid,
    /// Bound to no human, no member of G.
    u: Uuid,
    /// C's live agent; C does not write G. Z is no member of G.
    z: Uuid,
    /// B's live agent; B writes G, Y itself is no member of G (so a viewer of
    /// Y does not write G, which is when the MCP server borrows).
    y: Uuid,
}

/// The cast above, armed.
async fn world(pool: &PgPool) -> World {
    let (s, g) = fixture::seed_human_operator(pool, "human-s").await;
    let (b, _) = fixture::seed_human_operator(pool, "human-b").await;
    let (c, _) = fixture::seed_human_operator(pool, "human-c").await;
    let (v, _) = fixture::seed_agent_with_group(pool, "server-v").await;
    let (x, _) = fixture::seed_agent_with_group(pool, "s-agent-x").await;
    let (u, _) = fixture::seed_agent_with_group(pool, "unbound-u").await;
    let (z, _) = fixture::seed_agent_with_group(pool, "c-agent-z").await;
    let (y, _) = fixture::seed_agent_with_group(pool, "b-agent-y").await;
    link_live(pool, v, s).await;
    link_live(pool, x, s).await;
    link_live(pool, z, c).await;
    link_live(pool, y, b).await;
    // The live link enrolls V in its human's group G; B writes G too.
    add_writer(pool, g, b).await;
    World { g, v, x, u, z, y }
}

/// THE DEFECT, closed. On the stamp of V (bound, a writer of G), a borrow
/// naming a caller the binding would refuse is refused, and nothing is
/// written:
/// * U, bound to no human: `OPL01`;
/// * Z, whose human C does not write G: `OPL02`. The borrow here is the
///   setting alone, with no `admin_borrow_acts` record, so migration 436's
///   recorded arm does not apply and the caller's writer scope still binds.
///
/// Red before 389 (185's trigger binds the principal V): both land.
#[sqlx::test(migrations = "../../migrations")]
async fn a_borrow_is_refused_when_its_caller_would_be(pool: PgPool) {
    let w = world(&pool).await;
    let for_u = insert_claim(&pool, w.x, w.g).await.expect("claim");
    let for_z = insert_claim(&pool, w.x, w.g).await.expect("claim");
    arm(&pool).await;

    let r = supersede_on_stamp(&pool, Some(w.v), w.g, w.u, true, for_u).await;
    assert!(
        matches!(r, Err(epigraph_db::DbError::OperatorLinkRequired { .. })),
        "a borrow naming an unbound caller: {r:?}"
    );
    assert!(is_current(&pool, for_u).await, "nothing retired");
    assert_eq!(successors(&pool, for_u).await, 0, "no successor");

    let r = supersede_on_stamp(&pool, Some(w.v), w.g, w.z, true, for_z).await;
    assert!(
        matches!(r, Err(epigraph_db::DbError::OperatorScopeRefused { .. })),
        "a borrow naming a caller whose human does not write the group: {r:?}"
    );
    assert!(is_current(&pool, for_z).await, "nothing retired");
    assert_eq!(successors(&pool, for_z).await, 0, "no successor");
}

/// A caller INSIDE the scope still supersedes on the borrow: Y is bound to B,
/// who writes G (Y itself is no member). The successor is credited to Y, the
/// caller that wrote it (ownership P3; a borrow credits the caller, never the
/// stamp), it stays in G, the act edge names Y, and the predecessor is
/// retired with its own author X.
#[sqlx::test(migrations = "../../migrations")]
async fn a_borrow_whose_caller_is_in_scope_lands(pool: PgPool) {
    let w = world(&pool).await;
    let old = insert_claim(&pool, w.x, w.g).await.expect("claim");
    arm(&pool).await;

    let new = supersede_on_stamp(&pool, Some(w.v), w.g, w.y, true, old)
        .await
        .unwrap_or_else(|e| panic!("Y's human writes the group: {e:?}"));
    assert_eq!(
        author_of(&pool, new).await,
        w.y,
        "the successor is credited to the borrowing caller, not the stamp V"
    );
    assert_eq!(author_of(&pool, old).await, w.x, "the predecessor keeps X");
    assert_eq!(
        act_edge_sources(&pool, new).await,
        vec![w.y],
        "the act edge names the caller"
    );
    assert!(!is_current(&pool, old).await, "the predecessor is retired");
}

/// With no borrow named, the trigger binds the principal exactly as 185
/// does: on V's stamp, V's own act lands, credited to V (ownership P3: the
/// writer is the author). An act that credits an agent which is neither the
/// stamp nor a named borrow (the unbound U) is a successor attributed to an
/// unrelated agent, and the trigger binds that author: `OPL01`, nothing
/// written. (Before P3 the successor inherited X, so that act passed the
/// binding, and migration 432 refused its act edge `AUT02`; the binding now
/// refuses it first, at the successor's INSERT. 432's own refusal is pinned
/// by `authored_source_guard.rs`.)
#[sqlx::test(migrations = "../../migrations")]
async fn with_no_borrow_named_the_stamp_is_bound_as_before(pool: PgPool) {
    let w = world(&pool).await;
    let old = insert_claim(&pool, w.x, w.g).await.expect("claim");
    let other = insert_claim(&pool, w.x, w.g).await.expect("claim");
    arm(&pool).await;

    let new = supersede_on_stamp(&pool, Some(w.v), w.g, w.v, false, old)
        .await
        .unwrap_or_else(|e| panic!("V is bound and writes the group: {e:?}"));
    assert_eq!(author_of(&pool, new).await, w.v, "credited to the stamp V");
    assert!(!is_current(&pool, old).await, "the predecessor is retired");

    let r = supersede_on_stamp(&pool, Some(w.v), w.g, w.u, false, other).await;
    assert!(
        matches!(r, Err(epigraph_db::DbError::OperatorLinkRequired { .. })),
        "a successor credited to an unbound agent the stamp did not borrow: {r:?}"
    );
    assert!(is_current(&pool, other).await, "nothing retired");
    assert_eq!(successors(&pool, other).await, 0, "no successor");
}

/// The borrow never stands in for a missing stamp: unstamped, a borrow naming
/// the in-scope caller Y is still the no-principal refusal (`OPL01`), and
/// nothing is written.
#[sqlx::test(migrations = "../../migrations")]
async fn a_borrow_never_stands_in_for_a_missing_stamp(pool: PgPool) {
    let w = world(&pool).await;
    let old = insert_claim(&pool, w.x, w.g).await.expect("claim");
    arm(&pool).await;

    let r = supersede_on_stamp(&pool, None, w.g, w.y, true, old).await;
    assert!(
        matches!(r, Err(epigraph_db::DbError::OperatorLinkRequired { .. })),
        "an unstamped session naming a borrow: {r:?}"
    );
    assert!(is_current(&pool, old).await, "nothing retired");
}

/// A malformed borrow fails closed: text that is no uuid fails the trigger's
/// cast (`22P02`) and the claim is not written. CONTROL: the same INSERT
/// with the setting cleared lands.
///
/// Red before 389: the trigger never reads the setting, so the first INSERT
/// lands.
#[sqlx::test(migrations = "../../migrations")]
async fn a_malformed_borrow_fails_closed(pool: PgPool) {
    let w = world(&pool).await;
    arm(&pool).await;
    let (bad, good) = as_app_stamped(&pool, Some(w.v), w.g, |mut conn| async move {
        let bad = {
            let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
            sqlx::query("SELECT set_config('epigraph.borrow_actor_id', 'not-a-uuid', true)")
                .execute(&mut *tx)
                .await
                .expect("set");
            insert_claim(&mut *tx, w.v, w.g).await
        };
        let good = {
            let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
            let r = insert_claim(&mut *tx, w.v, w.g).await;
            tx.commit().await.expect("commit");
            r
        };
        (conn, (bad, good))
    })
    .await;
    assert_eq!(
        bad.as_ref().err().and_then(sqlstate).as_deref(),
        Some("22P02"),
        "a malformed borrow: {bad:?}"
    );
    good.expect("CONTROL: the stamp writes its own claim with no borrow named");
}

/// The setter fails closed outside a transaction: `set_config(…, true)` there
/// lasts one statement, so a borrow whose caller the database would never see
/// is an error before anything is written. Inside one, the value is visible
/// to the next statement and gone after ROLLBACK.
#[sqlx::test(migrations = "../../migrations")]
async fn the_borrow_setter_requires_a_transaction_and_ends_with_it(pool: PgPool) {
    let caller = Uuid::new_v4();
    let mut conn = pool.acquire().await.expect("acquire");
    let err = epigraph_db::stamp_borrow_actor(&mut conn, caller)
        .await
        .expect_err("outside a transaction the setting does not survive");
    assert!(
        err.to_string().contains("not in a transaction"),
        "the error names the reason: {err}"
    );

    let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
    epigraph_db::stamp_borrow_actor(&mut tx, caller)
        .await
        .expect("inside a transaction");
    let seen: Option<String> =
        sqlx::query_scalar("SELECT current_setting('epigraph.borrow_actor_id', true)")
            .fetch_one(&mut *tx)
            .await
            .expect("read");
    assert_eq!(seen, Some(caller.to_string()));
    tx.rollback().await.expect("rollback");
    let after: Option<String> =
        sqlx::query_scalar("SELECT current_setting('epigraph.borrow_actor_id', true)")
            .fetch_one(&mut *conn)
            .await
            .expect("read");
    assert_eq!(
        after.as_deref().unwrap_or(""),
        "",
        "the borrow ends with its transaction"
    );
}

// =====================================================================
// Migration 389's precondition and its rollback.
// =====================================================================

fn up_to_below(version: i64) -> sqlx::migrate::Migrator {
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version < version)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    }
}

async fn migrate(pool: &PgPool, migrator: &sqlx::migrate::Migrator) -> Result<(), String> {
    let mut conn = pool.acquire().await.expect("acquire");
    let r = migrator.run(&mut *conn).await.map_err(|e| e.to_string());
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    r
}

/// The definition, owner and ACL of the function 389 re-bodies.
async fn trigger_function(pool: &PgPool) -> (String, String, Option<String>) {
    sqlx::query_as(
        "SELECT pg_get_functiondef(p.oid), p.proowner::regrole::text, p.proacl::text \
           FROM pg_proc p \
          WHERE p.oid = 'public.epigraph_claims_require_operator_binding()'::regprocedure",
    )
    .fetch_one(pool)
    .await
    .expect("the claims binding trigger function")
}

/// `docs/runbooks/389-undo.sql`, applied twice to a database that went
/// pre-389 -> 389, restores the pre-389 (185) definition of the claims binding
/// trigger function byte for byte, with its owner and ACL; at 389 the
/// function is owned by the maintenance role and carries the 389 delta.
#[sqlx::test(migrations = false)]
async fn the_389_rollback_restores_the_pre_389_trigger_body(pool: PgPool) {
    migrate(&pool, &up_to_below(389))
        .await
        .expect("migrate below 389");
    let before = trigger_function(&pool).await;
    migrate(&pool, &up_to_below(390))
        .await
        .expect("migrate to 389");
    let at_389 = trigger_function(&pool).await;
    assert_ne!(
        at_389.0, before.0,
        "CALIBRATION: 389 re-bodied the function"
    );
    assert!(
        at_389.0.contains("389 (backlog 199f9c76)"),
        "the body at 389 is 389's"
    );
    assert_eq!(
        at_389.1, "epigraph_maintenance",
        "389 keeps the function maintenance-owned"
    );
    assert_eq!(at_389.2, before.2, "389 keeps the function's ACL");

    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/389-undo.sql"),
    )
    .expect("389-undo.sql");
    for run in 1..=2 {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the undo script applies (run {run}): {e}"));
    }
    assert_eq!(
        trigger_function(&pool).await,
        before,
        "the function is not its pre-389 self after the undo"
    );
}

/// 389 re-states 185's body whole, so it refuses to apply over any other body
/// (another migration's re-body would otherwise be silently dropped), and
/// changes nothing. POSITIVE CONTROL: restored to 185's exact body, 389
/// applies (which also proves the md5 it pins is 185's).
#[sqlx::test(migrations = false)]
async fn migration_389_refuses_to_apply_over_another_body(pool: PgPool) {
    migrate(&pool, &up_to_below(389))
        .await
        .expect("migrate below 389");
    let original: String = sqlx::query_scalar(
        "SELECT prosrc FROM pg_proc \
          WHERE oid = 'public.epigraph_claims_require_operator_binding()'::regprocedure",
    )
    .fetch_one(&pool)
    .await
    .expect("185's body");
    let set_body = |src: String| {
        let pool = pool.clone();
        async move {
            sqlx::raw_sql(&format!(
                "CREATE OR REPLACE FUNCTION public.epigraph_claims_require_operator_binding() \
                 RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER \
                 SET search_path = public, pg_temp AS $body${src}$body$"
            ))
            .execute(&pool)
            .await
            .expect("re-body");
        }
    };
    set_body(format!("{original}-- a later migration's delta\n")).await;
    let err = migrate(&pool, &up_to_below(390))
        .await
        .expect_err("389 over another body");
    assert!(
        err.contains("is not the body 389 re-states"),
        "the refusal names the reason: {err}"
    );
    let applied: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM _sqlx_migrations WHERE version = 389)")
            .fetch_one(&pool)
            .await
            .expect("probe");
    assert!(!applied, "a refused 389 is not recorded");

    set_body(original).await;
    migrate(&pool, &up_to_below(390))
        .await
        .expect("POSITIVE CONTROL: over 185's body, 389 applies");
}

/// IN PLACE OF, not in addition to: on a borrow the trigger binds the caller
/// INSTEAD of the stamp, so the stamp's own operator binding is not what
/// decides. An UNBOUND stamp W (a member of G, bound to no human) borrowed by
/// the in-scope caller Y lands; only row security (W's membership of G) and
/// Y's binding are checked. Pinned so a change to "both" is a visible
/// decision, not a drift. CONTROL: W unborrowed is refused `OPL01`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_borrow_binds_the_caller_in_place_of_the_stamp(pool: PgPool) {
    let w = world(&pool).await;
    let (stamp, _) = fixture::seed_agent_with_group(&pool, "unbound-stamp-w").await;
    add_writer(&pool, w.g, stamp).await;
    let for_w = insert_claim(&pool, w.x, w.g).await.expect("claim");
    let for_y = insert_claim(&pool, w.x, w.g).await.expect("claim");
    arm(&pool).await;

    let r = supersede_on_stamp(&pool, Some(stamp), w.g, stamp, false, for_w).await;
    assert!(
        matches!(r, Err(epigraph_db::DbError::OperatorLinkRequired { .. })),
        "CONTROL: the unbound stamp, unborrowed: {r:?}"
    );
    assert!(is_current(&pool, for_w).await, "nothing retired");

    let new = supersede_on_stamp(&pool, Some(stamp), w.g, w.y, true, for_y)
        .await
        .unwrap_or_else(|e| panic!("the in-scope caller on an unbound stamp: {e:?}"));
    assert_eq!(
        act_edge_sources(&pool, new).await,
        vec![w.y],
        "the act edge names the caller"
    );
}
