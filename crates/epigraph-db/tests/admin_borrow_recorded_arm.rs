//! Ownership P5, first half (migration 439; backlog 96c04e99 part, 09c2f9d0
//! part 1): the MCP server's `claims:admin` borrow is RECORDED by a definer,
//! the recorded borrow credits the calling admin across humans, nothing
//! unrecorded does, and 185's inherited-successor relief is gone.
//!
//! The borrow runs the supersede act on a transaction stamped as the server
//! agent V (a writer of the owner group G through its human S) and names the
//! calling admin. Since 389 the claims trigger binds that caller: bound to a
//! human (`OPL01`) and a writer of G through its own human (`OPL02`), so an
//! admin of ANOTHER human was refused. 439 has `epigraph_record_admin_borrow`
//! (maintenance-owned; it re-checks that the session principal is the
//! registered 'mcp-server' system agent and that the caller's OAuth client
//! still grants `claims:admin`, and audits the borrow) write one
//! `admin_borrow_acts` row on the borrowed transaction; the trigger takes that
//! record's caller as the writer and, for a successor credited to it, keeps
//! `OPL01` and skips `OPL02`.
//!
//! Since 440 the record is the only thing that names the caller: the
//! `epigraph.borrow_actor_id` setting 389 introduced has no reader. The refused
//! acts below still set it by hand, as a hostile session would, so that each
//! refusal also shows the setting admits nothing
//! (`borrow_is_only_the_record.rs` holds 440's own tests).
//!
//! Every act runs on the APPLICATION ROLE with real stamps, armed, through
//! the real repository calls (`SecurityEventRepository::record_admin_borrow`,
//! `ClaimRepository::supersede_act_conn`). The stamp lists G as writable, so
//! row security admits every row and the trigger alone decides. Each new
//! refusal in the recorder is also proved on the SUPERUSER harness (the test
//! pool), where `epigraph_bypass()` is true.

#[path = "support/migration_lock.rs"]
mod migration_lock;
use migration_lock::release_migration_lock;

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::{AgentRepository, DbError, SecurityEventRepository};
use sqlx::PgPool;
use uuid::Uuid;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

fn sqlstate(e: &sqlx::Error) -> Option<String> {
    e.as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .map(|c| c.to_string())
}

/// The SQLSTATE and message of a repository error the central conversion
/// left unclassified (a definer's own refusal), or of a coded refusal.
fn db_code(e: &DbError) -> (Option<String>, String) {
    (
        e.unclassified_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .map(|c| c.to_string()),
        e.to_string(),
    )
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
    .bind(format!("recorded borrow probe {id}"))
    .bind(hash)
    .bind(agent)
    .bind(group)
    .execute(exec)
    .await?;
    Ok(id)
}

/// The inherited shape 185's relief admitted: a CURRENT successor of the
/// retired `old`, under `old`'s author and owner group.
async fn insert_inherited<'e, E>(
    exec: E,
    old: Uuid,
    author: Uuid,
    group: Uuid,
) -> Result<Uuid, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let id = Uuid::new_v4();
    let hash = id.as_bytes().repeat(2);
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, supersedes, \
                             is_current, visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.5, $4, $5, true, 'public', $6)",
    )
    .bind(id)
    .bind(format!("inherited successor probe {id}"))
    .bind(hash)
    .bind(author)
    .bind(old)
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

/// Register `agent` as the 'mcp-server' system agent through 148's definer,
/// downgraded to the maintenance role, as the operator CLI does.
async fn register_mcp_server(pool: &PgPool, agent: Uuid) {
    fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        sqlx::query("SELECT registered_now FROM public.epigraph_register_system_agent($1, $2, $3)")
            .bind("mcp-server")
            .bind(agent)
            .bind("test fixture")
            .fetch_one(&mut *conn)
            .await
            .expect("the maintenance role registers the mcp-server system agent");
        (conn, ())
    })
    .await;
}

/// An OAuth client of `agent` granting `scopes`, in `status`; returns its id.
async fn seed_client(pool: &PgPool, agent: Uuid, scopes: &[&str], status: &str) -> Uuid {
    let client = Uuid::new_v4();
    let scopes: Vec<String> = scopes.iter().map(|s| (*s).to_string()).collect();
    sqlx::query(
        "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, agent_id) \
         VALUES ($1, $2, 'admin client', 'human', $3, $3, $4, $5)",
    )
    .bind(client)
    .bind(format!("admin-{client}"))
    .bind(&scopes)
    .bind(status)
    .bind(agent)
    .execute(pool)
    .await
    .expect("seed the oauth client");
    client
}

/// Run `f` on an `epigraph_app` connection stamped as `principal` (`None`:
/// unstamped), with `group` readable AND writable, then unstamp.
async fn as_app_stamped<F, Fut, T>(pool: &PgPool, principal: Option<Uuid>, group: Uuid, f: F) -> T
where
    F: FnOnce(sqlx::pool::PoolConnection<sqlx::Postgres>) -> Fut,
    Fut: std::future::Future<Output = (sqlx::pool::PoolConnection<sqlx::Postgres>, T)>,
{
    fixture::as_role(pool, "epigraph_app", |conn| async move {
        stamped(conn, principal, group, f).await
    })
    .await
}

/// Stamp `conn` (whatever role it is) as `principal` with `group`, run `f`,
/// then unstamp.
async fn stamped<F, Fut, T>(
    mut conn: sqlx::pool::PoolConnection<sqlx::Postgres>,
    principal: Option<Uuid>,
    group: Uuid,
    f: F,
) -> (sqlx::pool::PoolConnection<sqlx::Postgres>, T)
where
    F: FnOnce(sqlx::pool::PoolConnection<sqlx::Postgres>) -> Fut,
    Fut: std::future::Future<Output = (sqlx::pool::PoolConnection<sqlx::Postgres>, T)>,
{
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
}

/// Set the setting 389 read and 440 retired, by hand, for the rest of the
/// transaction. Any session can; since 440 nothing reads it.
async fn set_old_setting(tx: &mut sqlx::PgConnection, value: Uuid) {
    sqlx::query("SELECT set_config('epigraph.borrow_actor_id', $1, true)")
        .bind(value.to_string())
        .execute(&mut *tx)
        .await
        .expect("any session can set a custom setting");
}

/// How the act's transaction is prepared before the supersede. Every variant
/// but the first is a hostile one, and also sets the retired setting to the
/// agent the act credits: it must admit nothing.
#[derive(Clone, Copy)]
enum Borrow {
    /// The production borrow: `caller`'s borrow of the claim being
    /// superseded, recorded through `client`. The setting is not touched.
    Recorded { client: Uuid },
    /// Nothing recorded.
    SettingOnly,
    /// The record is for ANOTHER claim.
    RecordedFor { client: Uuid, claim: Uuid },
    /// The record names `recorded` (not the caller the act credits).
    RecordedCaller { client: Uuid, recorded: Uuid },
    /// Recorded as in `Recorded`, then the SAME transaction is re-stamped as
    /// `to` before the supersede: the session principal is no longer the
    /// server agent that recorded the borrow.
    RecordedThenRestamped { client: Uuid, to: Uuid },
}

/// The supersede act on `old`, credited to `caller` (ownership P3), on an
/// application transaction stamped as `stamp` with `group`, prepared as
/// `borrow` says. Committed on success.
async fn borrowed_supersede(
    pool: &PgPool,
    stamp: Uuid,
    group: Uuid,
    caller: Uuid,
    borrow: Borrow,
    old: Uuid,
) -> Result<Uuid, DbError> {
    as_app_stamped(pool, Some(stamp), group, |mut conn| async move {
        let r = {
            let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
            if !matches!(borrow, Borrow::Recorded { .. }) {
                set_old_setting(&mut tx, caller).await;
            }
            match borrow {
                Borrow::Recorded { client } => {
                    SecurityEventRepository::record_admin_borrow(&mut tx, caller, client, old)
                        .await
                        .expect("the server agent records the admin's borrow");
                }
                Borrow::SettingOnly => {}
                Borrow::RecordedFor { client, claim } => {
                    SecurityEventRepository::record_admin_borrow(&mut tx, caller, client, claim)
                        .await
                        .expect("the server agent records a borrow of another claim");
                }
                Borrow::RecordedCaller { client, recorded } => {
                    SecurityEventRepository::record_admin_borrow(&mut tx, recorded, client, old)
                        .await
                        .expect("the server agent records another caller's borrow");
                }
                Borrow::RecordedThenRestamped { client, to } => {
                    SecurityEventRepository::record_admin_borrow(&mut tx, caller, client, old)
                        .await
                        .expect("the server agent records the admin's borrow");
                    sqlx::query("SELECT set_config('epigraph.principal_id', $1, true)")
                        .bind(to.to_string())
                        .execute(&mut *tx)
                        .await
                        .expect("re-stamp the transaction");
                }
            }
            let r = epigraph_db::ClaimRepository::supersede_act_conn(
                &mut tx,
                None,
                epigraph_core::ClaimId::from_uuid(old),
                &format!("a restatement of {old} for {caller}"),
                epigraph_core::TruthValue::new(0.6).expect("truth"),
                "recorded borrow probe",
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

/// The audit rows of the borrow of `claim` by `caller`.
async fn borrow_events(pool: &PgPool, caller: Uuid, claim: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM security_events \
          WHERE event_type = 'claims.admin_borrow' AND agent_id = $1 \
            AND details->>'claim_id' = $2::text",
    )
    .bind(caller)
    .bind(claim)
    .fetch_one(pool)
    .await
    .expect("audit rows")
}

async fn borrow_records(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM admin_borrow_acts")
        .fetch_one(pool)
        .await
        .expect("records")
}

/// Retire `claim` on the superuser harness (no successor), so an INSERT
/// restating it is of the inherited shape.
async fn retire_bare(pool: &PgPool, claim: Uuid) {
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(claim)
        .execute(pool)
        .await
        .expect("retire");
}

struct World {
    /// S's personal group: S and the server agent V write it.
    g: Uuid,
    /// The MCP server agent: bound to S (so a writer of G), registered as
    /// the 'mcp-server' system agent.
    v: Uuid,
    /// S's live agent, the author of every predecessor.
    x: Uuid,
    /// The calling admin: C's live agent, holding an active `claims:admin`
    /// client. C does not write G, and A is no member of G.
    a: Uuid,
    a_client: Uuid,
    /// An admin bound to NO human, holding an active `claims:admin` client.
    u: Uuid,
    u_client: Uuid,
    /// D's live agent; D does not write G.
    b: Uuid,
    /// E's live agent; E writes G (Y itself is no member).
    y: Uuid,
}

/// The cast above, armed.
async fn world(pool: &PgPool) -> World {
    let (s, g) = fixture::seed_human_operator(pool, "human-s").await;
    let (c, _) = fixture::seed_human_operator(pool, "human-c").await;
    let (d, _) = fixture::seed_human_operator(pool, "human-d").await;
    let (e, _) = fixture::seed_human_operator(pool, "human-e").await;
    let (v, _) = fixture::seed_agent_with_group(pool, "server-v").await;
    let (x, _) = fixture::seed_agent_with_group(pool, "s-agent-x").await;
    let (a, _) = fixture::seed_agent_with_group(pool, "c-admin-a").await;
    let (u, _) = fixture::seed_agent_with_group(pool, "unbound-admin-u").await;
    let (b, _) = fixture::seed_agent_with_group(pool, "d-agent-b").await;
    let (y, _) = fixture::seed_agent_with_group(pool, "e-agent-y").await;
    register_mcp_server(pool, v).await;
    link_live(pool, v, s).await;
    link_live(pool, x, s).await;
    link_live(pool, a, c).await;
    link_live(pool, b, d).await;
    link_live(pool, y, e).await;
    add_writer(pool, g, e).await;
    let a_client = seed_client(pool, a, &["claims:admin"], "active").await;
    let u_client = seed_client(pool, u, &["claims:admin"], "active").await;
    World {
        g,
        v,
        x,
        a,
        a_client,
        u,
        u_client,
        b,
        y,
    }
}

// =====================================================================
// 1-4. The recorded arm.
// =====================================================================

/// THE RULING, delivered. A `claims:admin` caller A of ANOTHER human (C does
/// not write G) supersedes on the server agent's recorded borrow: the
/// successor is credited to A, stays in G, the act edge names A, the
/// predecessor is retired with its own author X, and the borrow is audited
/// exactly once.
///
/// Red before 439: the trigger binds the caller's writer scope (`OPL02`).
#[sqlx::test(migrations = "../../migrations")]
async fn a_recorded_admin_borrow_credits_the_caller_across_humans(pool: PgPool) {
    let w = world(&pool).await;
    let old = insert_claim(&pool, w.x, w.g).await.expect("claim");
    arm(&pool).await;

    let new = borrowed_supersede(
        &pool,
        w.v,
        w.g,
        w.a,
        Borrow::Recorded { client: w.a_client },
        old,
    )
    .await
    .unwrap_or_else(|e| panic!("the recorded admin borrow lands: {e:?}"));
    assert_eq!(author_of(&pool, new).await, w.a, "credited to the admin");
    assert_eq!(author_of(&pool, old).await, w.x, "the predecessor keeps X");
    assert!(!is_current(&pool, old).await, "the predecessor is retired");
    assert_eq!(
        act_edge_sources(&pool, new).await,
        vec![w.a],
        "one act edge, naming the admin"
    );
    assert_eq!(
        borrow_events(&pool, w.a, old).await,
        1,
        "exactly one audit row for the borrow"
    );
    let (server, client): (Uuid, Uuid) = sqlx::query_as(
        "SELECT (details->>'server_agent_id')::uuid, (details->>'client_id')::uuid \
           FROM security_events WHERE event_type = 'claims.admin_borrow' AND agent_id = $1",
    )
    .bind(w.a)
    .fetch_one(&pool)
    .await
    .expect("the audit row");
    assert_eq!(
        (server, client),
        (w.v, w.a_client),
        "the audit row names the server agent and the admin's client"
    );
}

/// NOTHING UNRECORDED: the same admin on the same stamp, with no record and the
/// retired setting naming it by hand, is refused `OPL02`, and nothing is
/// written.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unrecorded_borrow_is_still_bound_on_the_caller(pool: PgPool) {
    let w = world(&pool).await;
    let old = insert_claim(&pool, w.x, w.g).await.expect("claim");
    arm(&pool).await;

    let r = borrowed_supersede(&pool, w.v, w.g, w.a, Borrow::SettingOnly, old).await;
    assert!(
        matches!(r, Err(DbError::OperatorScopeRefused { .. })),
        "a setting-only borrow by an admin of another human: {r:?}"
    );
    assert!(is_current(&pool, old).await, "nothing retired");
    assert_eq!(successors(&pool, old).await, 0, "no successor");
}

/// A record admits ONLY its own act:
/// * a record of ANOTHER claim, on the same transaction, does not admit the
///   supersede of this one (`OPL02`);
/// * a record of THIS claim from an EARLIER, committed transaction does not
///   admit a later, unrecorded one (`OPL02`);
/// * a record naming caller A does not admit a successor credited to B (D's
///   agent, not the recorded caller): the writer branch binds the recorded
///   A, who does not write G (`OPL02`).
#[sqlx::test(migrations = "../../migrations")]
async fn a_record_admits_only_its_own_act(pool: PgPool) {
    let w = world(&pool).await;
    let old = insert_claim(&pool, w.x, w.g).await.expect("claim");
    let elsewhere = insert_claim(&pool, w.x, w.g).await.expect("claim");
    let b_client = seed_client(&pool, w.b, &["claims:admin"], "active").await;
    arm(&pool).await;

    let r = borrowed_supersede(
        &pool,
        w.v,
        w.g,
        w.a,
        Borrow::RecordedFor {
            client: w.a_client,
            claim: elsewhere,
        },
        old,
    )
    .await;
    assert!(
        matches!(r, Err(DbError::OperatorScopeRefused { .. })),
        "a record of another claim: {r:?}"
    );
    assert!(is_current(&pool, old).await, "nothing retired");

    // An earlier transaction records the borrow of `old` and commits.
    as_app_stamped(&pool, Some(w.v), w.g, |mut conn| async move {
        let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
        SecurityEventRepository::record_admin_borrow(&mut tx, w.a, w.a_client, old)
            .await
            .expect("record");
        tx.commit().await.expect("commit");
        (conn, ())
    })
    .await;
    let r = borrowed_supersede(&pool, w.v, w.g, w.a, Borrow::SettingOnly, old).await;
    assert!(
        matches!(r, Err(DbError::OperatorScopeRefused { .. })),
        "a record from an earlier transaction: {r:?}"
    );
    assert!(is_current(&pool, old).await, "nothing retired");

    let r = borrowed_supersede(
        &pool,
        w.v,
        w.g,
        w.b,
        Borrow::RecordedCaller {
            client: w.a_client,
            recorded: w.a,
        },
        old,
    )
    .await;
    assert!(
        matches!(r, Err(DbError::OperatorScopeRefused { .. })),
        "a record of A crediting B: {r:?}"
    );
    assert!(is_current(&pool, old).await, "nothing retired");
    assert_eq!(successors(&pool, old).await, 0, "no successor");

    // CONTROL: B's own recorded borrow of the same claim lands, so each
    // refusal above is the record's, not the claim's or the stamp's.
    let new = borrowed_supersede(
        &pool,
        w.v,
        w.g,
        w.b,
        Borrow::Recorded { client: b_client },
        old,
    )
    .await
    .unwrap_or_else(|e| panic!("CONTROL: B's own recorded borrow: {e:?}"));
    assert_eq!(author_of(&pool, new).await, w.b);
}

/// THE RECORD, NOT THE SETTING, names the writer. A's borrow is recorded, with
/// the retired `epigraph.borrow_actor_id` naming Y, whose human E writes G. The
/// trigger binds the recorded A, who does not write G: a successor credited to
/// Y is refused `OPL02`, nothing written. The setting with NO record is refused
/// the same way (until 440 it landed, credited to Y).
///
/// CONTROL: Y's own RECORDED borrow lands, so neither refusal is Y's authority.
#[sqlx::test(migrations = "../../migrations")]
async fn a_record_overrides_a_setting_that_names_another_writer(pool: PgPool) {
    let w = world(&pool).await;
    let old = insert_claim(&pool, w.x, w.g).await.expect("claim");
    let y_client = seed_client(&pool, w.y, &["claims:admin"], "active").await;
    arm(&pool).await;

    let r = borrowed_supersede(
        &pool,
        w.v,
        w.g,
        w.y,
        Borrow::RecordedCaller {
            client: w.a_client,
            recorded: w.a,
        },
        old,
    )
    .await;
    assert!(
        matches!(r, Err(DbError::OperatorScopeRefused { .. })),
        "a record of A, the setting and the credit naming Y: {r:?}"
    );
    assert!(is_current(&pool, old).await, "nothing retired");
    assert_eq!(successors(&pool, old).await, 0, "no successor");
    assert_eq!(borrow_events(&pool, w.a, old).await, 0, "no audit row");

    let r = borrowed_supersede(&pool, w.v, w.g, w.y, Borrow::SettingOnly, old).await;
    assert!(
        matches!(r, Err(DbError::OperatorScopeRefused { .. })),
        "the setting naming Y, nothing recorded: {r:?}"
    );
    assert!(is_current(&pool, old).await, "nothing retired");
    assert_eq!(successors(&pool, old).await, 0, "no successor");

    let new = borrowed_supersede(
        &pool,
        w.v,
        w.g,
        w.y,
        Borrow::Recorded { client: y_client },
        old,
    )
    .await
    .unwrap_or_else(|e| panic!("CONTROL: Y's own recorded borrow: {e:?}"));
    assert_eq!(author_of(&pool, new).await, w.y);
}

/// Record a dedup deferral for `dup` onto `canonical` on a
/// V-stamped application transaction, attributed to `named`, after marking the
/// pair and recording `records` (each a `(caller, client, claim)`). Returns
/// the deferral row's agent, or the refusal; commits only on success.
async fn deferral_naming(
    pool: &PgPool,
    w: &World,
    named: Uuid,
    records: &[(Uuid, Uuid, Uuid)],
    restamp: Option<Uuid>,
    dup: Uuid,
    canonical: Uuid,
) -> Result<Option<Uuid>, DbError> {
    let records = records.to_vec();
    let id = as_app_stamped(pool, Some(w.v), w.g, |mut conn| async move {
        let r = {
            let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
            // The retired setting always names the agent asked for: it must
            // admit nothing.
            set_old_setting(&mut tx, named).await;
            for (caller, client, claim) in records {
                SecurityEventRepository::record_admin_borrow(&mut tx, caller, client, claim)
                    .await
                    .expect("record");
            }
            epigraph_db::ClaimRepository::mark_duplicate_act_attributed_conn(
                &mut tx,
                None,
                epigraph_core::ClaimId::from_uuid(dup),
                epigraph_core::ClaimId::from_uuid(canonical),
                &epigraph_db::DuplicateProvenance::new(
                    "mark_duplicate",
                    epigraph_db::DuplicateProvenance::RULE_CALLER_ASSERTED,
                ),
            )
            .await
            .expect("the act lands on V's stamp");
            if let Some(to) = restamp {
                sqlx::query("SELECT set_config('epigraph.principal_id', $1, true)")
                    .bind(to.to_string())
                    .execute(&mut *tx)
                    .await
                    .expect("re-stamp");
            }
            let r = epigraph_db::repos::admin_cascade::record_deferral(
                &mut *tx,
                "dedup",
                Some(named),
                dup,
                Some(canonical),
                &[],
                None,
                "test",
            )
            .await;
            if r.is_ok() {
                tx.commit().await.expect("commit");
            }
            r
        };
        (conn, r)
    })
    .await?;
    Ok(
        sqlx::query_scalar("SELECT agent_id FROM security_events WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("the deferral row"),
    )
}

/// 439's delta to the cascade deferral definer (`CX02`): on the server agent's
/// stamp, a deferral may name the caller of a borrow RECORDED for its own
/// subject on its own transaction, and nobody else. Refused: no record (the
/// retired setting names the caller all the same), a record of another
/// claim, a record of another caller, a record made under another session
/// principal, and a record from an earlier, committed transaction. The session
/// principal itself is still admitted.
///
/// Red before: the recorded caller is refused `CX02` too.
#[sqlx::test(migrations = "../../migrations")]
async fn a_deferral_names_only_the_recorded_caller_of_its_own_borrow(pool: PgPool) {
    let w = world(&pool).await;
    let canonical = insert_claim(&pool, w.x, w.g).await.expect("claim");
    let dup = insert_claim(&pool, w.x, w.g).await.expect("claim");
    let elsewhere = insert_claim(&pool, w.x, w.g).await.expect("claim");
    let b_client = seed_client(&pool, w.b, &["claims:admin"], "active").await;
    as_app_stamped(&pool, Some(w.v), w.g, |mut conn| async move {
        let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
        SecurityEventRepository::record_admin_borrow(&mut tx, w.a, w.a_client, dup)
            .await
            .expect("record");
        tx.commit().await.expect("commit");
        (conn, ())
    })
    .await;

    for (what, records, restamp) in [
        ("a record from an earlier transaction only", vec![], None),
        (
            "a record of another claim",
            vec![(w.a, w.a_client, elsewhere)],
            None,
        ),
        (
            "a record of another caller",
            vec![(w.b, b_client, dup)],
            None,
        ),
        (
            "a record of another principal",
            vec![(w.a, w.a_client, dup)],
            Some(w.x),
        ),
    ] {
        let e = deferral_naming(&pool, &w, w.a, &records, restamp, dup, canonical)
            .await
            .expect_err(what);
        let (code, message) = db_code(&e);
        assert_eq!(code.as_deref(), Some("42501"), "{what}: {message}");
        assert!(message.contains("CX02"), "{what}: {message}");
        assert!(is_current(&pool, dup).await, "{what}: nothing committed");
    }

    let who = deferral_naming(
        &pool,
        &w,
        w.a,
        &[(w.a, w.a_client, dup)],
        None,
        dup,
        canonical,
    )
    .await
    .unwrap_or_else(|e| panic!("the recorded caller is named: {e:?}"));
    assert_eq!(who, Some(w.a), "the row names the recorded caller");
    let who = deferral_naming(&pool, &w, w.v, &[], None, elsewhere, canonical)
        .await
        .unwrap_or_else(|e| panic!("the session principal is still named: {e:?}"));
    assert_eq!(who, Some(w.v));
}

/// The audit row an un-mark's own transaction writes for the borrow its gate
/// rested on (`SecurityEventRepository::audit_admin_borrowed_unmark`). As the
/// MAINTENANCE role: one row, shaped as the recorder's, and no
/// `admin_borrow_acts` record. Written only while the lending agent is the
/// registered server agent and the client is the caller's own active grant;
/// each of the others answers `false` with no row. An application session is
/// refused by 439's policy, whoever its principal is (the registered server
/// agent, the admin), though the same arguments are the ones just admitted.
#[sqlx::test(migrations = "../../migrations")]
async fn the_unmark_audit_is_written_by_the_maintenance_role_alone(pool: PgPool) {
    let w = world(&pool).await;
    let claim = insert_claim(&pool, w.x, w.g).await.expect("claim");
    let revoked = seed_client(&pool, w.b, &["claims:admin"], "revoked").await;
    let ungranted = seed_client(&pool, w.y, &["claims:write"], "active").await;
    let maintenance = fixture::downgraded_pool(&pool, "epigraph_maintenance").await;
    let mut conn = maintenance.acquire().await.expect("maintenance");
    for (what, caller, client, server) in [
        ("an unregistered lender", w.a, w.a_client, w.x),
        ("another agent's client", w.b, w.a_client, w.v),
        ("a revoked client", w.b, revoked, w.v),
        ("a client without claims:admin", w.y, ungranted, w.v),
    ] {
        assert!(
            !SecurityEventRepository::audit_admin_borrowed_unmark(
                &mut conn, caller, client, claim, server,
            )
            .await
            .unwrap_or_else(|e| panic!("{what}: {e:?}")),
            "{what}: not written"
        );
        assert_eq!(borrow_events(&pool, caller, claim).await, 0, "{what}");
    }
    assert!(SecurityEventRepository::audit_admin_borrowed_unmark(
        &mut conn, w.a, w.a_client, claim, w.v,
    )
    .await
    .expect("the maintenance role writes it"));
    assert_eq!(borrow_events(&pool, w.a, claim).await, 1);
    assert_eq!(
        borrow_records(&pool).await,
        0,
        "no record: no authority lent"
    );

    for principal in [w.v, w.a] {
        let r = as_app_stamped(&pool, Some(principal), w.g, |mut conn| async move {
            let r = SecurityEventRepository::audit_admin_borrowed_unmark(
                &mut conn, w.a, w.a_client, claim, w.v,
            )
            .await;
            (conn, r)
        })
        .await;
        let (code, message) = db_code(&r.expect_err("an application session is refused"));
        assert_eq!(code.as_deref(), Some("42501"), "{message}");
        assert_eq!(borrow_events(&pool, w.a, claim).await, 1, "no row added");
    }
}

/// Arm 370's agent-scope switch (the superuser moves it, as
/// `agent_scope_write_doors.rs` does).
async fn arm_agent_scopes(pool: &PgPool) {
    sqlx::query(
        "UPDATE public.agent_scope_arming \
            SET armed = true, changed_at = now(), changed_by = session_user, \
                reason = 'admin borrow recorded arm test'",
    )
    .execute(pool)
    .await
    .expect("the superuser arms agent scopes");
}

/// A declared scope of `agent` in `group`, granted by the maintenance verb.
async fn grant_scope(pool: &PgPool, agent: Uuid, group: Uuid, class: &str) {
    let class = class.to_string();
    fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let _: Uuid = sqlx::query_scalar(
            "SELECT public.epigraph_agent_scope_grant($1, $2, $3, 'test', NULL, NULL, NULL)",
        )
        .bind(agent)
        .bind(group)
        .bind(&class)
        .fetch_one(&mut *conn)
        .await
        .expect("grant a scope");
        (conn, ())
    })
    .await;
}

/// A synthetic catalog role with its role node (166's fixture shape).
async fn seed_role(pool: &PgPool, key: &str) {
    let node = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO agents (id, public_key, display_name, agent_type, role, labels) \
         VALUES ($1, uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid()), $2, 'role', \
                 'custom', ARRAY['role'])",
    )
    .bind(node)
    .bind(key)
    .execute(pool)
    .await
    .expect("role node");
    sqlx::query(
        "INSERT INTO platform_roles (key, elevates, reads_audit, role_node_id, description) \
         VALUES ($1, false, false, $2, 'test role')",
    )
    .bind(key)
    .bind(node)
    .execute(pool)
    .await
    .expect("platform role");
}

/// Attach `agent` to `role` through the maintenance definer.
async fn attach_to_role(pool: &PgPool, role: &str, agent: Uuid) {
    let role = role.to_string();
    fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let _: Uuid = sqlx::query_scalar(
            "SELECT public.epigraph_attach_agent_to_role($1, $2, now() - interval '5 seconds', \
                                                         NULL, 'test attach')",
        )
        .bind(&role)
        .bind(agent)
        .fetch_one(&mut *conn)
        .await
        .expect("the maintenance role attaches");
        (conn, ())
    })
    .await;
}

/// THE RECORDED ARM RELIEVES ONLY THE MEMBERSHIP TEST (OPL02), not 370's
/// agent-scope door. With agent scopes armed and the server agent V holding
/// every write class in G, the admin A's recorded borrow is refused `AGS01`
/// on A (A declares no `claim_write` scope in G) and nothing is written; once
/// an operator grants A `claim_write` in G, the same recorded borrow lands,
/// credited to A.
///
/// Only the application role is measured: 370's `epigraph_require_agent_scope`
/// returns early on `epigraph_bypass()` (a privileged session's custodial
/// write, which takes the first branch whatever its record), a rule this
/// migration does not touch; nothing here keys on the login.
///
/// Red on 439 as first built (the recorded arm skipped the whole writer
/// scope, AGS01 included): the first borrow landed.
#[sqlx::test(migrations = "../../migrations")]
async fn a_recorded_borrow_still_needs_the_callers_agent_scope(pool: PgPool) {
    let w = world(&pool).await;
    let old = insert_claim(&pool, w.x, w.g).await.expect("claim");
    arm(&pool).await;
    arm_agent_scopes(&pool).await;
    for class in ["claim_write", "edge_write", "label_write", "evidence_write"] {
        grant_scope(&pool, w.v, w.g, class).await;
    }

    let r = borrowed_supersede(
        &pool,
        w.v,
        w.g,
        w.a,
        Borrow::Recorded { client: w.a_client },
        old,
    )
    .await;
    let err = r.expect_err("a recorded borrow by an admin with no claim_write scope in G");
    assert!(
        err.is_agent_scope_refusal(),
        "refused AGS01 on the admin: {err:?}"
    );
    assert!(
        err.to_string().contains(&w.a.to_string()),
        "the refusal names the admin, not the server agent: {err}"
    );
    assert!(is_current(&pool, old).await, "nothing retired");
    assert_eq!(successors(&pool, old).await, 0, "no successor");
    assert_eq!(borrow_records(&pool).await, 0, "the record rolled back");

    grant_scope(&pool, w.a, w.g, "claim_write").await;
    let new = borrowed_supersede(
        &pool,
        w.v,
        w.g,
        w.a,
        Borrow::Recorded { client: w.a_client },
        old,
    )
    .await
    .unwrap_or_else(|e| panic!("CONTROL: with its scope declared the admin's borrow lands: {e:?}"));
    assert_eq!(author_of(&pool, new).await, w.a, "credited to the admin");
}

/// THE RECORDED ARM KEEPS 166's ROLE-HOLDER RULE. An admin agent A attached
/// to a role nobody holds is refused `ROL01` on its recorded borrow, and
/// nothing is written; once A's linked human C holds the role, the same
/// recorded borrow lands, credited to A.
///
/// Only the application role is measured: 166's `epigraph_require_role_holder`
/// returns early on `epigraph_bypass()` by design (a custodial write), a rule
/// this migration does not touch; nothing here keys on the login.
///
/// Red on 439 as first built (the recorded arm skipped the whole writer
/// scope, ROL01 included): the first borrow landed.
#[sqlx::test(migrations = "../../migrations")]
async fn a_recorded_borrow_still_needs_a_role_holder(pool: PgPool) {
    const ROLE: &str = "role:test-borrowing-curator";
    let w = world(&pool).await;
    let old = insert_claim(&pool, w.x, w.g).await.expect("claim");
    seed_role(&pool, ROLE).await;
    attach_to_role(&pool, ROLE, w.a).await;
    arm(&pool).await;

    let r = borrowed_supersede(
        &pool,
        w.v,
        w.g,
        w.a,
        Borrow::Recorded { client: w.a_client },
        old,
    )
    .await;
    assert!(
        matches!(r, Err(DbError::RoleHolderRequired { .. })),
        "a recorded borrow by an attached admin in a gap: {r:?}"
    );
    assert!(is_current(&pool, old).await, "nothing retired");
    assert_eq!(successors(&pool, old).await, 0, "no successor");

    let c: Uuid = sqlx::query_scalar(
        "SELECT operator_id FROM operator_links WHERE agent_id = $1 AND NOT retired",
    )
    .bind(w.a)
    .fetch_one(&pool)
    .await
    .expect("A's human");
    let _: Uuid = sqlx::query_scalar(
        "SELECT public.epigraph_grant_role($1, $2, now() - interval '5 seconds', \
                NULL::timestamptz, NULL, 'test grant')",
    )
    .bind(ROLE)
    .bind(c)
    .fetch_one(&pool)
    .await
    .expect("grant the role to A's human");
    let new = borrowed_supersede(
        &pool,
        w.v,
        w.g,
        w.a,
        Borrow::Recorded { client: w.a_client },
        old,
    )
    .await
    .unwrap_or_else(|e| panic!("CONTROL: with the role held the admin's borrow lands: {e:?}"));
    assert_eq!(author_of(&pool, new).await, w.a, "credited to the admin");
}

/// THE RECORD IS KEYED ON THE SERVER AGENT THAT WROTE IT. The server agent V
/// records A's borrow, then the SAME transaction is re-stamped as X (S's
/// agent, a writer of G): the record no longer matches, the stamp X is the
/// writer, and X crediting A (another human's agent) is refused `OPL02`;
/// nothing is written. CONTROL: the same record without the re-stamp lands.
///
/// Red with `AND b.server_agent = public.epigraph_principal_id()` removed
/// from the trigger's record lookup.
#[sqlx::test(migrations = "../../migrations")]
async fn a_record_does_not_survive_a_restamp(pool: PgPool) {
    let w = world(&pool).await;
    let old = insert_claim(&pool, w.x, w.g).await.expect("claim");
    arm(&pool).await;

    let r = borrowed_supersede(
        &pool,
        w.v,
        w.g,
        w.a,
        Borrow::RecordedThenRestamped {
            client: w.a_client,
            to: w.x,
        },
        old,
    )
    .await;
    assert!(
        matches!(r, Err(DbError::OperatorScopeRefused { .. })),
        "a record read under another session principal: {r:?}"
    );
    assert!(is_current(&pool, old).await, "nothing retired");
    assert_eq!(successors(&pool, old).await, 0, "no successor");

    let new = borrowed_supersede(
        &pool,
        w.v,
        w.g,
        w.a,
        Borrow::Recorded { client: w.a_client },
        old,
    )
    .await
    .unwrap_or_else(|e| panic!("CONTROL: the same record, not re-stamped: {e:?}"));
    assert_eq!(author_of(&pool, new).await, w.a, "credited to the admin");
}

/// The recorded arm keeps the binding: an admin bound to NO human is refused
/// `OPL01` even on its recorded borrow, and nothing is written (the record is
/// rolled back with it).
#[sqlx::test(migrations = "../../migrations")]
async fn a_recorded_borrow_by_an_unbound_admin_is_refused(pool: PgPool) {
    let w = world(&pool).await;
    let old = insert_claim(&pool, w.x, w.g).await.expect("claim");
    arm(&pool).await;

    let r = borrowed_supersede(
        &pool,
        w.v,
        w.g,
        w.u,
        Borrow::Recorded { client: w.u_client },
        old,
    )
    .await;
    assert!(
        matches!(r, Err(DbError::OperatorLinkRequired { .. })),
        "a recorded borrow by an unbound admin: {r:?}"
    );
    assert!(is_current(&pool, old).await, "nothing retired");
    assert_eq!(successors(&pool, old).await, 0, "no successor");
    assert_eq!(borrow_records(&pool).await, 0, "the record rolled back");
    assert_eq!(borrow_events(&pool, w.u, old).await, 0, "no audit row kept");
}

// =====================================================================
// 5-6. The inherited-successor relief, removed (backlog 09c2f9d0).
// =====================================================================

/// 09c2f9d0's DONE LINE. A writer of G (Y, through its human E) INSERTs on
/// the application role a successor of X's retired claim, under X and G (the
/// inherited shape), crediting S's agent X with it: refused `OPL02` (E is not
/// S), nothing written.
///
/// Red before 439: 185's relief checked the inherited INSERT on its writer
/// alone (bound, in scope) and the row landed.
#[sqlx::test(migrations = "../../migrations")]
async fn an_inherited_successor_by_another_humans_writer_is_refused(pool: PgPool) {
    let w = world(&pool).await;
    let old = insert_claim(&pool, w.x, w.g).await.expect("claim");
    retire_bare(&pool, old).await;
    arm(&pool).await;

    let r = as_app_stamped(&pool, Some(w.y), w.g, |mut conn| async move {
        let r = insert_inherited(&mut *conn, old, w.x, w.g).await;
        (conn, r)
    })
    .await;
    assert_eq!(
        r.as_ref().err().and_then(sqlstate).as_deref(),
        Some("OPL02"),
        "an inherited successor credited to another human's agent: {r:?}"
    );
    assert_eq!(successors(&pool, old).await, 0, "no successor");
}

/// What the relief removal leaves standing:
/// * the AUTHOR restating its own claim through the act lands (the first
///   branch: writer = author);
/// * the same inherited INSERT on a PRIVILEGED session (the maintenance
///   role) lands: the custodial revision of a canonical claim, untouched;
/// * on the superuser harness it lands too, by design: `epigraph_bypass()`
///   is the custodial exemption 122 defines (not a login arm 439 adds).
#[sqlx::test(migrations = "../../migrations")]
async fn the_author_and_a_custodial_revision_still_supersede(pool: PgPool) {
    let w = world(&pool).await;
    let own = insert_claim(&pool, w.x, w.g).await.expect("claim");
    let custodial = insert_claim(&pool, w.x, w.g).await.expect("claim");
    let harness = insert_claim(&pool, w.x, w.g).await.expect("claim");
    retire_bare(&pool, custodial).await;
    retire_bare(&pool, harness).await;
    arm(&pool).await;

    let new = as_app_stamped(&pool, Some(w.x), w.g, |mut conn| async move {
        let r = {
            let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
            let r = epigraph_db::ClaimRepository::supersede_act_conn(
                &mut tx,
                None,
                epigraph_core::ClaimId::from_uuid(own),
                "the author restates its own claim",
                epigraph_core::TruthValue::new(0.6).expect("truth"),
                "self supersede",
                epigraph_db::SupersedeActor::new(w.x, epigraph_db::SupersedeTool::SupersedeClaim),
            )
            .await;
            if r.is_ok() {
                tx.commit().await.expect("commit");
            }
            r
        };
        (conn, r)
    })
    .await
    .unwrap_or_else(|e| panic!("the author supersedes its own claim: {e:?}"))
    .0;
    assert_eq!(author_of(&pool, new).await, w.x);

    let r = fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        let r = insert_inherited(&mut *conn, custodial, w.x, w.g).await;
        (conn, r)
    })
    .await;
    r.unwrap_or_else(|e| panic!("the maintenance role's custodial revision: {e}"));

    insert_inherited(&pool, harness, w.x, w.g)
        .await
        .unwrap_or_else(|e| panic!("the superuser harness's custodial revision: {e}"));
}

// =====================================================================
// 8. The record and the recorder.
// =====================================================================

/// The application role holds no privilege on the record: it can neither
/// read, insert, update nor delete it (`42501`), and it cannot forge the
/// borrow's audit row (the restrictive policy, `42501`). CONTROL: the same
/// session writes an event of another type attributed to itself.
#[sqlx::test(migrations = "../../migrations")]
async fn the_application_role_cannot_touch_the_record_or_forge_its_audit(pool: PgPool) {
    let w = world(&pool).await;
    let old = insert_claim(&pool, w.x, w.g).await.expect("claim");
    // One real record, so UPDATE and DELETE have a row to aim at.
    as_app_stamped(&pool, Some(w.v), w.g, |mut conn| async move {
        let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
        SecurityEventRepository::record_admin_borrow(&mut tx, w.a, w.a_client, old)
            .await
            .expect("record");
        tx.commit().await.expect("commit");
        (conn, ())
    })
    .await;

    let outcomes = as_app_stamped(&pool, Some(w.a), w.g, |mut conn| async move {
        let mut out = Vec::new();
        for sql in [
            "SELECT count(*) FROM admin_borrow_acts",
            "INSERT INTO admin_borrow_acts (txid, claim, caller, server_agent, client_id) \
             VALUES (txid_current(), gen_random_uuid(), gen_random_uuid(), \
                     gen_random_uuid(), gen_random_uuid())",
            "UPDATE admin_borrow_acts SET caller = gen_random_uuid()",
            "DELETE FROM admin_borrow_acts",
        ] {
            let r = sqlx::query(sql).execute(&mut *conn).await;
            out.push((sql, r.err().as_ref().and_then(sqlstate)));
        }
        let forged = sqlx::query(
            "INSERT INTO security_events (event_type, agent_id, success, details) \
             VALUES ('claims.admin_borrow', $1, true, '{}'::jsonb)",
        )
        .bind(w.a)
        .execute(&mut *conn)
        .await;
        let control = sqlx::query(
            "INSERT INTO security_events (event_type, agent_id, success, details) \
             VALUES ('test.control', $1, true, '{}'::jsonb)",
        )
        .bind(w.a)
        .execute(&mut *conn)
        .await;
        (conn, (out, forged, control))
    })
    .await;
    let (dml, forged, control) = outcomes;
    for (sql, code) in dml {
        assert_eq!(code.as_deref(), Some("42501"), "the app role: {sql}");
    }
    assert_eq!(
        forged.as_ref().err().and_then(sqlstate).as_deref(),
        Some("42501"),
        "a forged borrow audit row: {forged:?}"
    );
    control.expect("CONTROL: the app role writes another event type for itself");
    assert_eq!(borrow_records(&pool).await, 1, "the record is intact");
}

/// The recorder's own refusals, each on BOTH the application role and the
/// superuser harness (no login arm), nothing written:
/// * ABR02: the session principal is not the registered server agent (the
///   admin stamped as itself; an unstamped session);
/// * ADM02: on the server agent's stamp, a caller whose client is revoked,
///   or a client that is not the caller's, or one that grants no
///   `claims:admin`;
/// * 23505: a second record of the same claim on the same transaction.
///
/// POSITIVE CONTROL on each role: the server agent's record of a live grant
/// is written.
#[sqlx::test(migrations = "../../migrations")]
async fn the_recorder_refuses_on_the_app_role_and_the_superuser_harness(pool: PgPool) {
    let w = world(&pool).await;
    let old = insert_claim(&pool, w.x, w.g).await.expect("claim");
    let revoked = seed_client(&pool, w.b, &["claims:admin"], "revoked").await;
    let unscoped = seed_client(&pool, w.b, &["claims:read"], "active").await;
    // A registered system agent of ANOTHER role: only 'mcp-server' records.
    let (ingest, _) = fixture::seed_agent_with_group(&pool, "workflow-ingest-w").await;
    fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        sqlx::query("SELECT registered_now FROM public.epigraph_register_system_agent($1, $2, $3)")
            .bind("workflow-ingest")
            .bind(ingest)
            .bind("test fixture")
            .fetch_one(&mut *conn)
            .await
            .expect("the maintenance role registers a workflow-ingest system agent");
        (conn, ())
    })
    .await;

    /// One recorder call on `conn` stamped as `principal`, in its own
    /// transaction, rolled back.
    async fn call(
        conn: sqlx::pool::PoolConnection<sqlx::Postgres>,
        principal: Option<Uuid>,
        group: Uuid,
        calls: Vec<(Uuid, Uuid, Uuid)>,
    ) -> (
        sqlx::pool::PoolConnection<sqlx::Postgres>,
        Vec<Result<(), DbError>>,
    ) {
        stamped(conn, principal, group, |mut conn| async move {
            let mut out = Vec::new();
            let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
            for (caller, client, claim) in calls {
                out.push(
                    SecurityEventRepository::record_admin_borrow(&mut tx, caller, client, claim)
                        .await,
                );
            }
            tx.rollback().await.expect("rollback");
            (conn, out)
        })
        .await
    }

    // (what, principal, (caller, client, claim) calls in one tx, code).
    type Case = (
        &'static str,
        Option<Uuid>,
        Vec<(Uuid, Uuid, Uuid)>,
        &'static str,
    );
    let cases: Vec<Case> = vec![
        (
            "ABR02: the admin stamped as itself",
            Some(w.a),
            vec![(w.a, w.a_client, old)],
            "ABR02",
        ),
        (
            "ABR02: a registered workflow-ingest agent's stamp",
            Some(ingest),
            vec![(w.a, w.a_client, old)],
            "ABR02",
        ),
        (
            "ABR02: unstamped",
            None,
            vec![(w.a, w.a_client, old)],
            "ABR02",
        ),
        (
            "ADM02: a revoked client",
            Some(w.v),
            vec![(w.b, revoked, old)],
            "ADM02",
        ),
        (
            "ADM02: another agent's client",
            Some(w.v),
            vec![(w.b, w.a_client, old)],
            "ADM02",
        ),
        (
            "ADM02: a client without claims:admin",
            Some(w.v),
            vec![(w.b, unscoped, old)],
            "ADM02",
        ),
    ];

    for superuser in [false, true] {
        for (what, principal, calls, code) in cases.clone() {
            let out = if superuser {
                let conn = pool.acquire().await.expect("acquire");
                call(conn, principal, w.g, calls).await.1
            } else {
                fixture::as_role(&pool, "epigraph_app", |conn| async move {
                    call(conn, principal, w.g, calls).await
                })
                .await
            };
            let r = out.into_iter().next().expect("one call");
            let (state, message) = r
                .as_ref()
                .err()
                .map(db_code)
                .unwrap_or_else(|| panic!("{what} (superuser={superuser}): admitted"));
            assert_eq!(
                state.as_deref(),
                Some("42501"),
                "{what} (superuser={superuser}): {message}"
            );
            assert!(
                message.contains(code),
                "{what} (superuser={superuser}) names {code}: {message}"
            );
        }

        // A second record of the same claim on the same transaction.
        let calls = vec![(w.a, w.a_client, old), (w.a, w.a_client, old)];
        let out = if superuser {
            let conn = pool.acquire().await.expect("acquire");
            call(conn, Some(w.v), w.g, calls).await.1
        } else {
            fixture::as_role(&pool, "epigraph_app", |conn| async move {
                call(conn, Some(w.v), w.g, calls).await
            })
            .await
        };
        out[0]
            .as_ref()
            .unwrap_or_else(|e| panic!("POSITIVE CONTROL (superuser={superuser}): {e:?}"));
        assert!(
            matches!(out[1], Err(DbError::DuplicateKey { .. })),
            "a second record of one claim on one transaction (superuser={superuser}): {:?}",
            out[1]
        );
    }
    assert_eq!(borrow_records(&pool).await, 0, "every call rolled back");
}

// =====================================================================
// 7. Migration 439's precondition and its rollback.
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
    release_migration_lock(&mut conn).await;
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    r
}

/// The definition, owner and ACL of the deferral definer 439 re-bodies.
async fn the_deferral_definer(pool: &PgPool) -> (String, String, Option<String>) {
    sqlx::query_as(
        "SELECT pg_get_functiondef(p.oid), p.proowner::regrole::text, p.proacl::text \
           FROM pg_proc p \
          WHERE p.oid = 'public.epigraph_record_cascade_deferral(text, uuid, uuid, uuid, \
                         uuid[], jsonb, text)'::regprocedure",
    )
    .fetch_one(pool)
    .await
    .expect("the deferral definer")
}

/// The definition, owner and ACL of the trigger function 439 re-bodies, and
/// the role CHECK it re-states.
async fn what_439_changes(pool: &PgPool) -> (String, String, Option<String>, String) {
    sqlx::query_as(
        "SELECT pg_get_functiondef(p.oid), p.proowner::regrole::text, p.proacl::text, \
                (SELECT pg_get_constraintdef(c.oid) FROM pg_constraint c \
                  WHERE c.conrelid = 'public.system_agents'::regclass \
                    AND c.conname = 'system_agents_role_known') \
           FROM pg_proc p \
          WHERE p.oid = 'public.epigraph_claims_require_operator_binding()'::regprocedure",
    )
    .fetch_one(pool)
    .await
    .expect("the claims binding trigger function")
}

/// The objects 439 adds: the table, the recorder, the audit policy.
async fn added_by_439(pool: &PgPool) -> (bool, bool, bool) {
    sqlx::query_as(
        "SELECT to_regclass('public.admin_borrow_acts') IS NOT NULL, \
                to_regprocedure('public.epigraph_record_admin_borrow(uuid, uuid, uuid)') \
                    IS NOT NULL, \
                EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' \
                          AND tablename = 'security_events' \
                          AND policyname = 'security_events_admin_borrow_privileged')",
    )
    .fetch_one(pool)
    .await
    .expect("probe")
}

/// `docs/runbooks/439-undo.sql`, applied twice to a database that went
/// pre-439 -> 439, restores 389's definition of the claims binding trigger
/// function and 398's of the deferral definer byte for byte with their owners
/// and ACLs, and 208's role CHECK, and drops what 439 added; at 439 both
/// functions are maintenance-owned and carry the 439 delta.
#[sqlx::test(migrations = false)]
async fn the_439_rollback_restores_389(pool: PgPool) {
    migrate(&pool, &up_to_below(439))
        .await
        .expect("migrate below 439");
    let before = what_439_changes(&pool).await;
    let deferral_before = the_deferral_definer(&pool).await;
    assert_eq!(added_by_439(&pool).await, (false, false, false));
    migrate(&pool, &up_to_below(440))
        .await
        .expect("migrate to 439");
    let at_439 = what_439_changes(&pool).await;
    assert_ne!(
        at_439.0, before.0,
        "CALIBRATION: 439 re-bodied the function"
    );
    assert!(at_439.0.contains("439 (ownership P5"), "the body is 439's");
    assert!(at_439.3.contains("mcp-server"), "439 widened the CHECK");
    assert_eq!(at_439.1, "epigraph_maintenance", "maintenance-owned");
    assert_eq!(at_439.2, before.2, "439 keeps the function's ACL");
    let deferral = the_deferral_definer(&pool).await;
    assert!(deferral
        .0
        .contains("439 (ownership P5): THE RECORDED CALLER"));
    assert!(
        !deferral_before.0.contains("439"),
        "CALIBRATION: 398's body"
    );
    assert_eq!(deferral.1, "epigraph_maintenance", "maintenance-owned");
    assert_eq!(deferral.2, deferral_before.2, "439 keeps the definer's ACL");
    assert_eq!(added_by_439(&pool).await, (true, true, true));

    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/439-undo.sql"),
    )
    .expect("439-undo.sql");
    for run in 1..=2 {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the undo script applies (run {run}): {e}"));
    }
    assert_eq!(
        what_439_changes(&pool).await,
        before,
        "the function and CHECK are not their pre-439 selves after the undo"
    );
    assert_eq!(
        the_deferral_definer(&pool).await,
        deferral_before,
        "the deferral definer is not its pre-439 self after the undo"
    );
    assert_eq!(
        added_by_439(&pool).await,
        (false, false, false),
        "the undo drops the table, the recorder and the policy"
    );
}

/// `docs/runbooks/439-undo.sql` re-states BOTH functions 439 re-bodied, so a
/// later body of either is refused (55000, the function named) with nothing
/// changed: neither body, nor the recorder, the table, the policy or the role
/// CHECK. POSITIVE CONTROL: with 439's bodies back it applies.
///
/// Red with the undo's check of the deferral definer removed (it then drops
/// the later body and everything 439 added).
#[sqlx::test(migrations = false)]
async fn the_439_rollback_refuses_over_a_later_body_of_either_function(pool: PgPool) {
    migrate(&pool, &up_to_below(440))
        .await
        .expect("migrate to 439");
    let trigger = what_439_changes(&pool).await;
    let deferral = the_deferral_definer(&pool).await;
    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/439-undo.sql"),
    )
    .expect("439-undo.sql");

    for (name, original) in [
        ("epigraph_claims_require_operator_binding", &trigger.0),
        ("epigraph_record_cascade_deferral", &deferral.0),
    ] {
        let later = original.replacen(
            "\nBEGIN\n",
            "\nBEGIN\n    -- a later migration's delta\n",
            1,
        );
        assert_ne!(&later, original, "CALIBRATION: {name} was altered");
        sqlx::raw_sql(&later).execute(&pool).await.expect("re-body");
        let at_later = (
            what_439_changes(&pool).await,
            the_deferral_definer(&pool).await,
        );

        // One connection: a refusal leaves the script's own BEGIN open.
        let mut conn = pool.acquire().await.expect("acquire");
        let refused = sqlx::raw_sql(&undo).execute(&mut *conn).await;
        sqlx::query("ROLLBACK")
            .execute(&mut *conn)
            .await
            .expect("ROLLBACK");
        drop(conn);
        let err = refused.expect_err("439-undo over a later body");
        assert_eq!(
            err.as_database_error()
                .and_then(|e| e.code())
                .as_deref()
                .map(str::to_owned),
            Some("55000".to_owned()),
            "{name}: {err}"
        );
        let err = err.to_string();
        assert!(
            err.contains("439-undo: ") && err.contains(name),
            "the refusal names {name}: {err}"
        );
        assert_eq!(
            (
                what_439_changes(&pool).await,
                the_deferral_definer(&pool).await
            ),
            at_later,
            "{name}: neither function nor the CHECK was changed"
        );
        assert_eq!(
            added_by_439(&pool).await,
            (true, true, true),
            "{name}: what 439 added is kept"
        );
        sqlx::raw_sql(original)
            .execute(&pool)
            .await
            .expect("restore 439's body");
    }

    sqlx::raw_sql(&undo)
        .execute(&pool)
        .await
        .expect("POSITIVE CONTROL: over 439's bodies the undo applies");
    assert_eq!(added_by_439(&pool).await, (false, false, false));
}

/// 439 re-states 389's body whole, so it refuses to apply over any other body
/// and changes nothing. POSITIVE CONTROL: restored to 389's exact body, 439
/// applies (which also proves the md5 and the CHECK text it pins are 389's
/// and 208's).
#[sqlx::test(migrations = false)]
async fn migration_439_refuses_to_apply_over_another_body(pool: PgPool) {
    migrate(&pool, &up_to_below(439))
        .await
        .expect("migrate below 439");
    let original: String = sqlx::query_scalar(
        "SELECT prosrc FROM pg_proc \
          WHERE oid = 'public.epigraph_claims_require_operator_binding()'::regprocedure",
    )
    .fetch_one(&pool)
    .await
    .expect("389's body");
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
    let err = migrate(&pool, &up_to_below(440))
        .await
        .expect_err("439 over another body");
    assert!(
        err.contains("is not the body 439 re-states"),
        "the refusal names the reason: {err}"
    );
    let applied: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM _sqlx_migrations WHERE version = 439)")
            .fetch_one(&pool)
            .await
            .expect("probe");
    assert!(!applied, "a refused 439 is not recorded");
    assert_eq!(added_by_439(&pool).await, (false, false, false));

    set_body(original).await;
    migrate(&pool, &up_to_below(440))
        .await
        .expect("POSITIVE CONTROL: over 389's body, 439 applies");
}

/// 439 re-states 398's deferral definer whole, so it refuses to apply over any
/// other body and changes nothing. POSITIVE CONTROL: restored to 398's exact
/// body, 439 applies (so the md5 it pins is 398's).
#[sqlx::test(migrations = false)]
async fn migration_439_refuses_to_apply_over_another_deferral_definer(pool: PgPool) {
    migrate(&pool, &up_to_below(439))
        .await
        .expect("migrate below 439");
    let original = the_deferral_definer(&pool).await.0;
    let altered = original.replacen(
        "\nBEGIN\n",
        "\nBEGIN\n    -- a later migration's delta\n",
        1,
    );
    assert_ne!(altered, original, "CALIBRATION: the body was altered");
    sqlx::raw_sql(&altered)
        .execute(&pool)
        .await
        .expect("re-body");
    let err = migrate(&pool, &up_to_below(440))
        .await
        .expect_err("439 over another deferral definer");
    assert!(
        err.contains("epigraph_record_cascade_deferral is not the body 439"),
        "the refusal names the function: {err}"
    );
    assert_eq!(added_by_439(&pool).await, (false, false, false));

    sqlx::raw_sql(&original)
        .execute(&pool)
        .await
        .expect("restore 398's body");
    migrate(&pool, &up_to_below(440))
        .await
        .expect("POSITIVE CONTROL: over 398's body, 439 applies");
}

/// 439 re-states 208's role CHECK whole, so it refuses to apply over any other
/// CHECK and changes nothing: a CHECK another migration widened keeps its
/// role. POSITIVE CONTROL: restored to 208's CHECK, 439 applies.
///
/// Red with 439's CHECK comparison disabled (439 silently drops the widened
/// CHECK and the extra role with it).
#[sqlx::test(migrations = false)]
async fn migration_439_refuses_to_apply_over_another_role_check(pool: PgPool) {
    migrate(&pool, &up_to_below(439))
        .await
        .expect("migrate below 439");
    let set_check = |roles: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::raw_sql(&format!(
                "ALTER TABLE public.system_agents \
                     DROP CONSTRAINT system_agents_role_known, \
                     ADD CONSTRAINT system_agents_role_known CHECK (role IN ({roles}))"
            ))
            .execute(&pool)
            .await
            .expect("re-state the CHECK");
        }
    };
    set_check("'workflow-ingest', 'legacy-ingest', 'another-role'").await;
    let err = migrate(&pool, &up_to_below(440))
        .await
        .expect_err("439 over another CHECK");
    assert!(
        err.contains("is not the CHECK 439 re-states"),
        "the refusal names the reason: {err}"
    );
    let applied: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM _sqlx_migrations WHERE version = 439)")
            .fetch_one(&pool)
            .await
            .expect("probe");
    assert!(!applied, "a refused 439 is not recorded");
    assert_eq!(added_by_439(&pool).await, (false, false, false));
    let check = what_439_changes(&pool).await.3;
    assert!(
        check.contains("another-role") && !check.contains("mcp-server"),
        "the widened CHECK is untouched: {check}"
    );

    set_check("'workflow-ingest', 'legacy-ingest'").await;
    migrate(&pool, &up_to_below(440))
        .await
        .expect("POSITIVE CONTROL: over 208's CHECK, 439 applies");
}

/// A registration is immutable (148), so with an 'mcp-server' row registered
/// `docs/runbooks/439-undo.sql` keeps the CHECK widened (and NOTICEs) while
/// still restoring 389's trigger body and dropping what 439 added; it applies
/// twice.
#[sqlx::test(migrations = false)]
async fn the_439_rollback_keeps_the_role_while_a_server_agent_is_registered(pool: PgPool) {
    migrate(&pool, &up_to_below(439))
        .await
        .expect("migrate below 439");
    let before = what_439_changes(&pool).await;
    migrate(&pool, &up_to_below(440))
        .await
        .expect("migrate to 439");
    let (server, _) = fixture::seed_agent_with_group(&pool, "server-v").await;
    register_mcp_server(&pool, server).await;

    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/439-undo.sql"),
    )
    .expect("439-undo.sql");
    for run in 1..=2 {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the undo script applies (run {run}): {e}"));
    }
    let after = what_439_changes(&pool).await;
    assert_eq!(
        (&after.0, &after.1, &after.2),
        (&before.0, &before.1, &before.2),
        "the trigger function is its pre-439 self after the undo"
    );
    assert!(
        after.3.contains("mcp-server"),
        "the CHECK stays widened while a registration needs it: {}",
        after.3
    );
    assert_eq!(
        added_by_439(&pool).await,
        (false, false, false),
        "the undo drops the table, the recorder and the policy"
    );
    let kept: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM system_agents WHERE agent_id = $1 AND role = 'mcp-server')",
    )
    .bind(server)
    .fetch_one(&pool)
    .await
    .expect("probe");
    assert!(kept, "the registration is kept");
}

/// Every object 439 adds is registered where the repo's ratchets and the
/// backfill's `verify` look: each definer 439 creates is on a
/// `tenancy_backfill.rs` ownership list (a definer silently left with a
/// non-maintenance owner fails every borrow), the undo drops the recorder,
/// and `admin_borrow_acts` is in `state.rs`'s FORCE set and `079-undo.sql`.
#[test]
fn every_439_object_is_registered() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |rel: &str| {
        std::fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
    };
    let migration = read("migrations/439_admin_borrow_recorded_arm.sql");
    let backfill = read("crates/epigraph-cli/src/bin/tenancy_backfill.rs");
    let state = read("crates/epigraph-api/src/state.rs");
    let undo = read("docs/runbooks/439-undo.sql");
    let undo_079 = read("docs/runbooks/079-undo.sql");

    let mut definers = Vec::new();
    let mut rest = migration.as_str();
    while let Some(i) = rest.find("CREATE OR REPLACE FUNCTION public.") {
        let after = &rest[i + "CREATE OR REPLACE FUNCTION public.".len()..];
        let name: String = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        let body_end = after.find("$$;").unwrap_or(after.len());
        let header_end = after.find(" AS $$").unwrap_or(body_end);
        if after[..header_end].contains("SECURITY DEFINER") {
            definers.push(name);
        }
        rest = &after[body_end..];
    }
    definers.sort();
    assert_eq!(
        definers,
        [
            "epigraph_claims_require_operator_binding",
            "epigraph_record_admin_borrow",
            "epigraph_record_cascade_deferral"
        ],
        "CALIBRATION: the scan finds 439's three definers"
    );
    assert!(
        backfill.contains("(\"epigraph_record_admin_borrow\", 439)"),
        "the recorder is registered at 439 in tenancy_backfill.rs"
    );
    assert!(
        backfill.contains("(\"epigraph_claims_require_operator_binding\", "),
        "the claims trigger function stays registered in tenancy_backfill.rs"
    );
    assert!(
        backfill.contains("(\"epigraph_record_cascade_deferral\", "),
        "the deferral definer stays registered in tenancy_backfill.rs"
    );
    assert!(
        undo.contains(
            "DROP FUNCTION IF EXISTS public.epigraph_record_admin_borrow(uuid, uuid, uuid)"
        ),
        "439-undo.sql drops the recorder"
    );
    assert!(
        state.contains("\"admin_borrow_acts\""),
        "state.rs FORCE_PROTECTED_SET lacks admin_borrow_acts"
    );
    assert!(
        undo_079.contains("'admin_borrow_acts'"),
        "079-undo.sql lacks admin_borrow_acts"
    );
}
