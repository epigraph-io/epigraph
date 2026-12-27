//! Ownership P5, second half (migration 440; backlog 96c04e99, 5fb527c4, and
//! the borrow half of 29e5a7dc): NO VALUE A SESSION CAN SET FOR ITSELF NAMES
//! THE CALLER OF A `claims:admin` BORROW.
//!
//! Since 389 the borrow named its caller in a transaction-local custom
//! setting, which any holder of the application DSN can set. Three functions
//! and two application statements read it: the claims trigger (who the
//! operator binding checks), 398's guard (`claims.retired_by`), arm (e) of the
//! `AUTHORED` source guard (through `retired_by`), and the two retiring
//! statements in `epigraph-db`. 439 gave the borrow a definer-written record,
//! `admin_borrow_acts`; 440 has every one of them read that record and none
//! of them the setting.
//!
//! The hostile acts here set the OLD setting by its literal name with a raw
//! `set_config`, on the application role and on two privileged logins (the
//! maintenance role and the superuser harness), so they keep testing the
//! property whatever the application exports. Each one was RED on 439: the
//! doc comment of each test says what landed.

#[path = "support/migration_lock.rs"]
mod migration_lock;
use migration_lock::release_migration_lock;

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_core::{ClaimId, TruthValue};
use epigraph_db::{
    AgentRepository, ClaimRepository, DbError, DuplicateProvenance, SecurityEventRepository,
    SupersedeActor, SupersedeTool,
};
use sqlx::{Acquire, PgConnection, PgPool};
use uuid::Uuid;

/// 389's setting, by its literal name. Nothing may read it.
const OLD_SETTING: &str = "epigraph.borrow_actor_id";

fn sqlstate(e: &sqlx::Error) -> Option<String> {
    e.as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .map(|c| c.to_string())
}

#[track_caller]
fn assert_aut02(r: &Result<Uuid, sqlx::Error>, what: &str) {
    let message = r
        .as_ref()
        .err()
        .and_then(sqlx::Error::as_database_error)
        .map(|d| d.message().to_string())
        .unwrap_or_default();
    assert!(
        r.as_ref().err().and_then(sqlstate).as_deref() == Some("42501")
            && message.starts_with("AUT02: "),
        "{what}: expected AUT02, got {r:?}"
    );
}

/// Set the old setting by hand for the rest of the transaction (`""` clears).
async fn set_by_hand(tx: &mut PgConnection, value: &str) {
    sqlx::query("SELECT set_config($1, $2, true)")
        .bind(OLD_SETTING)
        .bind(value)
        .execute(&mut *tx)
        .await
        .expect("any session can set a custom setting");
}

async fn restamp(tx: &mut PgConnection, principal: Uuid) {
    sqlx::query("SELECT set_config('epigraph.principal_id', $1, true)")
        .bind(principal.to_string())
        .execute(&mut *tx)
        .await
        .expect("re-stamp");
}

/// A `('public', group)` claim by `agent`, on whatever connection `exec` is.
async fn insert_claim<'e, E>(exec: E, agent: Uuid, group: Uuid) -> Result<Uuid, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    insert_successor(exec, agent, group, None).await
}

/// [`insert_claim`] naming `supersedes`.
async fn insert_successor<'e, E>(
    exec: E,
    agent: Uuid,
    group: Uuid,
    supersedes: Option<Uuid>,
) -> Result<Uuid, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, supersedes) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5, $6)",
    )
    .bind(id)
    .bind(format!("borrow record probe {id}"))
    .bind(id.as_bytes().repeat(2))
    .bind(agent)
    .bind(group)
    .bind(supersedes)
    .execute(exec)
    .await?;
    Ok(id)
}

/// The act-marked `AUTHORED` edge `source -> successor`, by raw SQL, after
/// 399's (self-settable) declaration, inside a savepoint.
async fn act_edge(
    tx: &mut PgConnection,
    source: Uuid,
    successor: Uuid,
) -> Result<Uuid, sqlx::Error> {
    sqlx::query("SELECT set_config($1, 'on', true)")
        .bind(epigraph_db::SUPERSEDE_ACT_SETTING)
        .execute(&mut *tx)
        .await
        .expect("declare the supersede act");
    let mut sp = tx.begin().await.expect("savepoint");
    let r = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'agent', $2, 'claim', 'AUTHORED', \
                 '{\"tool\": \"supersede_claim\", \"was_created\": true, \
                   \"supersede_act\": \"supersede_claim\"}'::jsonb) RETURNING id",
    )
    .bind(source)
    .bind(successor)
    .fetch_one(&mut *sp)
    .await;
    match r {
        Ok(id) => {
            sp.commit().await.expect("release");
            Ok(id)
        }
        Err(e) => {
            sp.rollback().await.expect("rollback to savepoint");
            Err(e)
        }
    }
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

/// Which login the act runs on. None of them may make the setting count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Login {
    App,
    Maintenance,
    /// The harness pool's own superuser.
    Superuser,
}

/// Run `f` on a connection of `login` stamped as `principal` (`None`:
/// unstamped), with `group` readable AND writable, then unstamp.
async fn on<F, Fut, T>(pool: &PgPool, login: Login, principal: Option<Uuid>, group: Uuid, f: F) -> T
where
    F: FnOnce(sqlx::pool::PoolConnection<sqlx::Postgres>) -> Fut,
    Fut: std::future::Future<Output = (sqlx::pool::PoolConnection<sqlx::Postgres>, T)>,
{
    let stamped = |mut conn: sqlx::pool::PoolConnection<sqlx::Postgres>| async move {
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
    };
    match login {
        Login::App => fixture::as_role(pool, "epigraph_app", stamped).await,
        Login::Maintenance => fixture::as_role(pool, "epigraph_maintenance", stamped).await,
        Login::Superuser => stamped(pool.acquire().await.expect("acquire")).await.1,
    }
}

async fn retired_by(pool: &PgPool, claim: Uuid) -> Option<Uuid> {
    let (current, by): (bool, Option<Uuid>) =
        sqlx::query_as("SELECT is_current, retired_by FROM claims WHERE id = $1")
            .bind(claim)
            .fetch_one(pool)
            .await
            .expect("the claim");
    assert!(!current, "PREMISE: the claim was retired");
    by
}

async fn is_current(pool: &PgPool, claim: Uuid) -> bool {
    sqlx::query_scalar("SELECT is_current FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("the claim")
}

struct World {
    /// S's personal group: S, V and X write it, and so does E.
    g: Uuid,
    /// The MCP server agent: bound to S, registered as 'mcp-server'.
    v: Uuid,
    /// S's live agent, a writer of G and the author of every claim.
    x: Uuid,
    /// The calling admin: C's live agent with an active `claims:admin` client.
    /// Neither A nor C writes G.
    a: Uuid,
    a_client: Uuid,
    /// E's live agent. E writes G, so on 439 the setting alone credited Y.
    y: Uuid,
    /// Bound to no human, a member of nothing: whom a forger would name.
    q: Uuid,
}

async fn world(pool: &PgPool) -> World {
    let (s, g) = fixture::seed_human_operator(pool, "human-s").await;
    let (c, _) = fixture::seed_human_operator(pool, "human-c").await;
    let (e, _) = fixture::seed_human_operator(pool, "human-e").await;
    let (v, _) = fixture::seed_agent_with_group(pool, "server-v").await;
    let (x, _) = fixture::seed_agent_with_group(pool, "s-agent-x").await;
    let (a, _) = fixture::seed_agent_with_group(pool, "c-admin-a").await;
    let (y, _) = fixture::seed_agent_with_group(pool, "e-agent-y").await;
    let (q, _) = fixture::seed_agent_with_group(pool, "bystander-q").await;
    fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        sqlx::query("SELECT registered_now FROM public.epigraph_register_system_agent($1, $2, $3)")
            .bind("mcp-server")
            .bind(v)
            .bind("test fixture")
            .fetch_one(&mut *conn)
            .await
            .expect("the maintenance role registers the mcp-server system agent");
        (conn, ())
    })
    .await;
    link_live(pool, v, s).await;
    link_live(pool, x, s).await;
    link_live(pool, a, c).await;
    link_live(pool, y, e).await;
    add_writer(pool, g, e).await;
    let a_client = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, agent_id) \
         VALUES ($1, $2, 'admin client', 'human', '{claims:admin}', '{claims:admin}', 'active', \
                 $3)",
    )
    .bind(a_client)
    .bind(format!("admin-{a_client}"))
    .bind(a)
    .execute(pool)
    .await
    .expect("seed the oauth client");
    World {
        g,
        v,
        x,
        a,
        a_client,
        y,
        q,
    }
}

/// The retiring acts of the repository layer that take no actor from their
/// caller, or whose actor the database overrides.
#[derive(Clone, Copy, Debug)]
enum Act {
    Deprecate,
    DeprecateIfCurrent,
    Retract,
    MarkDuplicate,
}

const ACTS: [Act; 4] = [
    Act::Deprecate,
    Act::DeprecateIfCurrent,
    Act::Retract,
    Act::MarkDuplicate,
];

/// `act` retiring `claim` (into `other` where the act names one).
async fn retire(tx: &mut PgConnection, act: Act, claim: Uuid, other: Uuid) -> Result<(), DbError> {
    let id = ClaimId::from_uuid(claim);
    let into = ClaimId::from_uuid(other);
    match act {
        Act::Deprecate => ClaimRepository::deprecate_claim(&mut *tx, id)
            .await
            .map(|n| assert_eq!(n, 1, "PREMISE: retired")),
        Act::DeprecateIfCurrent => ClaimRepository::deprecate_claim_if_current(&mut *tx, id)
            .await
            .map(|n| assert_eq!(n, 1, "PREMISE: retired")),
        Act::Retract => {
            ClaimRepository::retract_act_conn(tx, None, id, into, "retract_claim", "probe")
                .await
                .map(|_| ())
        }
        Act::MarkDuplicate => ClaimRepository::mark_duplicate_act_attributed_conn(
            tx,
            None,
            id,
            into,
            // `marked_by` unset: the statement supplies no actor.
            &DuplicateProvenance::new("probe", DuplicateProvenance::RULE_CALLER_ASSERTED),
        )
        .await
        .map(|_| ()),
    }
}

// =====================================================================
// 1. The setting, by hand, changes nothing.
// =====================================================================

/// `retired_by` is the session principal on every retiring act, on the
/// application role, the maintenance role and the superuser, whatever the old
/// setting names. On the two privileged logins 398's guard does not run, so
/// this is the application statements' own expression.
///
/// Red on 439: every one of the twelve recorded Q.
#[sqlx::test(migrations = "../../migrations")]
async fn a_setting_by_hand_never_names_the_retirer(pool: PgPool) {
    let w = world(&pool).await;
    let other = insert_claim(&pool, w.x, w.g).await.expect("claim");
    let mut wrong = Vec::new();
    for login in [Login::App, Login::Maintenance, Login::Superuser] {
        for act in ACTS {
            let claim = insert_claim(&pool, w.x, w.g).await.expect("claim");
            on(&pool, login, Some(w.x), w.g, |mut conn| async move {
                let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
                set_by_hand(&mut tx, &w.q.to_string()).await;
                retire(&mut tx, act, claim, other)
                    .await
                    .unwrap_or_else(|e| panic!("{act:?} on {login:?}: {e:?}"));
                tx.commit().await.expect("commit");
                (conn, ())
            })
            .await;
            let by = retired_by(&pool, claim).await;
            if by != Some(w.x) {
                wrong.push(format!("{act:?} on {login:?}: {by:?}"));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "retired_by is not the session principal {} (the setting named {}): {wrong:#?}",
        w.x,
        w.q
    );
}

/// With no principal stamped there is nobody to name: the setting does not
/// stand in for one. A privileged login's unstamped retirement records no
/// retirer.
///
/// Red on 439: both recorded Q.
#[sqlx::test(migrations = "../../migrations")]
async fn a_setting_by_hand_does_not_stand_in_for_a_principal(pool: PgPool) {
    let w = world(&pool).await;
    for login in [Login::Maintenance, Login::Superuser] {
        let claim = insert_claim(&pool, w.x, w.g).await.expect("claim");
        on(&pool, login, None, w.g, |mut conn| async move {
            let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
            set_by_hand(&mut tx, &w.q.to_string()).await;
            retire(&mut tx, Act::Deprecate, claim, claim)
                .await
                .expect("retire");
            tx.commit().await.expect("commit");
            (conn, ())
        })
        .await;
        assert_eq!(retired_by(&pool, claim).await, None, "{login:?}");
    }
}

/// The claims trigger binds the stamp, whatever the setting says. Armed, on
/// the application role stamped as the bound writer X, a plain claim and a
/// successor credited to X land with the setting naming the unbound Q or
/// holding text that is no uuid at all.
///
/// This replaces `a_malformed_borrow_fails_closed` (389): a malformed caller
/// could only matter while the setting was read. The record's own caller is a
/// `uuid` column written by a definer that refuses NULL (`ABR01`, pinned in
/// `admin_borrow_recorded_arm.rs`).
///
/// Red on 439: `OPL01` with Q, `22P02` with the malformed text.
#[sqlx::test(migrations = "../../migrations")]
async fn a_setting_by_hand_is_not_the_writer(pool: PgPool) {
    let w = world(&pool).await;
    arm(&pool).await;
    for value in [w.q.to_string(), "not-a-uuid".to_string()] {
        let value = value.as_str();
        let old = insert_claim(&pool, w.x, w.g).await.expect("claim");
        let r = on(&pool, Login::App, Some(w.x), w.g, |mut conn| async move {
            let r = async {
                let mut tx = sqlx::Connection::begin(&mut *conn).await?;
                set_by_hand(&mut tx, value).await;
                insert_claim(&mut *tx, w.x, w.g).await?;
                sqlx::query(
                    "UPDATE claims SET is_current = false, retired_kind = 'revision' \
                      WHERE id = $1",
                )
                .bind(old)
                .execute(&mut *tx)
                .await?;
                insert_successor(&mut *tx, w.x, w.g, Some(old)).await?;
                tx.commit().await
            }
            .await;
            (conn, r)
        })
        .await;
        r.unwrap_or_else(|e| panic!("the setting {value:?} decided a write: {e:?}"));
        assert_eq!(retired_by(&pool, old).await, Some(w.x));
    }
}

/// The setting admits nobody either. Y's human writes G, so on 439 V's stamp
/// with the setting naming Y wrote a successor credited to Y with no record of
/// any borrow. Now V is the writer and may not credit another human's agent:
/// `OPL02`, nothing written. The same on a privileged login would be a
/// custodial revision, which is not judged here (its author check is 166's).
///
/// Red on 439: the successor landed, credited to Y.
#[sqlx::test(migrations = "../../migrations")]
async fn a_setting_by_hand_credits_nobody(pool: PgPool) {
    let w = world(&pool).await;
    let old = insert_claim(&pool, w.x, w.g).await.expect("claim");
    arm(&pool).await;
    let r = on(&pool, Login::App, Some(w.v), w.g, |mut conn| async move {
        let r = {
            let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
            set_by_hand(&mut tx, &w.y.to_string()).await;
            let r = supersede(&mut tx, old, w.y).await;
            if r.is_ok() {
                tx.commit().await.expect("commit");
            }
            r
        };
        (conn, r)
    })
    .await;
    assert!(
        matches!(r, Err(DbError::OperatorScopeRefused { .. })),
        "a successor credited to an agent only the setting names: {r:?}"
    );
    assert!(is_current(&pool, old).await, "nothing retired");
}

async fn supersede(tx: &mut PgConnection, old: Uuid, actor: Uuid) -> Result<Uuid, DbError> {
    ClaimRepository::supersede_act_conn(
        tx,
        None,
        ClaimId::from_uuid(old),
        &format!("a restatement of {old}"),
        TruthValue::clamped(0.6),
        "borrow record probe",
        SupersedeActor::new(actor, SupersedeTool::SupersedeClaim),
    )
    .await
    .map(|(new, _)| new)
}

/// THE TOGGLE FORGE (432's KNOWN LIMIT; backlog 29e5a7dc). X retires its own
/// claim with the setting naming the bystander Q, clears it, inserts the
/// successor as itself, then writes the act edge from Q: Q, who is bound to
/// nobody and writes nothing, was credited with a restatement it never made.
/// Refused `AUT02`. CONTROL: the edge from X, the recorded retirer, lands in
/// the same transaction.
///
/// Red on 439: Q's act edge was written, and X's was the one refused.
#[sqlx::test(migrations = "../../migrations")]
async fn the_toggle_forge_is_refused(pool: PgPool) {
    let w = world(&pool).await;
    let old = insert_claim(&pool, w.x, w.g).await.expect("claim");
    arm(&pool).await;
    let (forged, own) = on(&pool, Login::App, Some(w.x), w.g, |mut conn| async move {
        let out = {
            let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
            set_by_hand(&mut tx, &w.q.to_string()).await;
            sqlx::query(
                "UPDATE claims SET is_current = false, retired_kind = 'revision', \
                                   retired_by = $2 WHERE id = $1",
            )
            .bind(old)
            .bind(w.q)
            .execute(&mut *tx)
            .await
            .expect("retire");
            set_by_hand(&mut tx, "").await;
            let successor = insert_successor(&mut *tx, w.x, w.g, Some(old))
                .await
                .expect("X's own successor");
            let forged = act_edge(&mut tx, w.q, successor).await;
            let own = act_edge(&mut tx, w.x, successor).await;
            tx.rollback().await.expect("rollback");
            (forged, own)
        };
        (conn, out)
    })
    .await;
    assert_aut02(&forged, "an act edge from the agent only the setting named");
    own.expect("CONTROL: the act edge from the recorded retirer");
}

// =====================================================================
// 2. The record names the caller, on its own act alone.
// =====================================================================

async fn record(tx: &mut PgConnection, w: &World, claim: Uuid) {
    SecurityEventRepository::record_admin_borrow(tx, w.a, w.a_client, claim)
        .await
        .expect("the server agent records the admin's borrow");
}

/// A RECORDED borrow names the calling admin as the retirer on every retiring
/// act, with the setting never touched: on the application role (398's guard)
/// and on both privileged logins (the statements' own expression; the
/// recorder admits a privileged session stamped as the server agent exactly
/// as it admits the application's). The retraction's edge names the admin
/// too.
///
/// Red on 439: `retired_by` was the lending server agent V.
#[sqlx::test(migrations = "../../migrations")]
async fn a_recorded_borrow_names_the_caller_as_the_retirer(pool: PgPool) {
    let w = world(&pool).await;
    let w = &w;
    let other = insert_claim(&pool, w.x, w.g).await.expect("claim");
    let mut wrong = Vec::new();
    for login in [Login::App, Login::Maintenance, Login::Superuser] {
        for act in ACTS {
            let claim = insert_claim(&pool, w.x, w.g).await.expect("claim");
            on(&pool, login, Some(w.v), w.g, |mut conn| async move {
                let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
                record(&mut tx, w, claim).await;
                retire(&mut tx, act, claim, other)
                    .await
                    .unwrap_or_else(|e| panic!("{act:?} on {login:?}: {e:?}"));
                tx.commit().await.expect("commit");
                (conn, ())
            })
            .await;
            let by = retired_by(&pool, claim).await;
            if by != Some(w.a) {
                wrong.push(format!("{act:?} on {login:?}: {by:?}"));
            }
            if matches!(act, Act::Retract) {
                let named: Option<String> = sqlx::query_scalar(
                    "SELECT properties #>> '{retraction,retracted_by_agent}' FROM edges \
                      WHERE source_id = $1 AND relationship = 'retracted_by'",
                )
                .bind(claim)
                .fetch_one(&pool)
                .await
                .expect("the retraction edge");
                if named != Some(w.a.to_string()) {
                    wrong.push(format!("the retraction edge on {login:?}: {named:?}"));
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "retired_by is not the recorded caller {} (the lending agent is {}): {wrong:#?}",
        w.a,
        w.v
    );
}

/// The whole supersede act on a recorded borrow, setting untouched, armed and
/// on the application role: credited to A, retired by A, the act edge from A.
/// The lending agent V cannot hang its own act edge on it (`AUT02`).
///
/// Red on 439: the act was refused `AUT02` (V was the recorded retirer).
#[sqlx::test(migrations = "../../migrations")]
async fn a_recorded_supersede_lands_whole(pool: PgPool) {
    let w = world(&pool).await;
    let w = &w;
    let old = insert_claim(&pool, w.x, w.g).await.expect("claim");
    arm(&pool).await;
    let (new, lender) = on(&pool, Login::App, Some(w.v), w.g, |mut conn| async move {
        let out = {
            let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
            record(&mut tx, w, old).await;
            let new = supersede(&mut tx, old, w.a)
                .await
                .unwrap_or_else(|e| panic!("the recorded borrow lands: {e:?}"));
            let lender = act_edge(&mut tx, w.v, new).await;
            tx.commit().await.expect("commit");
            (new, lender)
        };
        (conn, out)
    })
    .await;
    assert_aut02(&lender, "the lending agent's own act edge");
    assert_eq!(retired_by(&pool, old).await, Some(w.a));
    let (author, sources): (Uuid, Vec<Uuid>) = sqlx::query_as(
        "SELECT c.agent_id, ARRAY(SELECT e.source_id FROM edges e \
                                   WHERE e.target_id = c.id AND e.relationship = 'AUTHORED') \
           FROM claims c WHERE c.id = $1",
    )
    .bind(new)
    .fetch_one(&pool)
    .await
    .expect("the successor");
    assert_eq!((author, sources), (w.a, vec![w.a]));
}

/// A record counts for its own claim, in its own transaction, under the
/// server agent that wrote it, and nowhere else: each of the three leaves
/// `retired_by` the session principal.
///
/// This replaces `the_borrow_setter_requires_a_transaction_and_ends_with_it`
/// (389), which pinned that the caller's name neither outlives its
/// transaction nor is silently lost outside one: a record written in
/// autocommit is a committed transaction of its own, so the next statement
/// does not see it as its borrow.
#[sqlx::test(migrations = "../../migrations")]
async fn a_record_ends_with_its_transaction_and_covers_only_its_claim(pool: PgPool) {
    let w = world(&pool).await;
    let w = &w;
    let claims = [
        insert_claim(&pool, w.x, w.g).await.expect("claim"),
        insert_claim(&pool, w.x, w.g).await.expect("claim"),
        insert_claim(&pool, w.x, w.g).await.expect("claim"),
    ];
    let elsewhere = insert_claim(&pool, w.x, w.g).await.expect("claim");
    on(&pool, Login::App, Some(w.v), w.g, |mut conn| async move {
        // Autocommit: the record's transaction is over before the retirement.
        record(&mut conn, w, claims[0]).await;
        retire(&mut conn, Act::DeprecateIfCurrent, claims[0], claims[0])
            .await
            .expect("retire in autocommit");
        // Another claim's record.
        let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
        record(&mut tx, w, elsewhere).await;
        retire(&mut tx, Act::DeprecateIfCurrent, claims[1], claims[1])
            .await
            .expect("retire another claim");
        tx.commit().await.expect("commit");
        // Another principal than the one that recorded it.
        let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
        record(&mut tx, w, claims[2]).await;
        restamp(&mut tx, w.x).await;
        retire(&mut tx, Act::DeprecateIfCurrent, claims[2], claims[2])
            .await
            .expect("retire re-stamped");
        tx.commit().await.expect("commit");
        (conn, ())
    })
    .await;
    assert_eq!(
        retired_by(&pool, claims[0]).await,
        Some(w.v),
        "a record from an earlier transaction"
    );
    assert_eq!(
        retired_by(&pool, claims[1]).await,
        Some(w.v),
        "a record of another claim"
    );
    assert_eq!(
        retired_by(&pool, claims[2]).await,
        Some(w.x),
        "a record made under another principal"
    );
}

/// Arm (e) checks the act edge against the borrow the session is IN, not only
/// against the stored retirer: a session that records A's borrow, retires as
/// the server agent (so `retired_by` is A), then re-stamps itself as X and
/// inserts X's own successor, cannot credit A with it. `AUT02`. CONTROL:
/// without the re-stamp the same edge is admitted.
///
/// Red with arm (e) comparing `retired_by` alone (432's rule).
#[sqlx::test(migrations = "../../migrations")]
async fn an_act_edge_needs_the_borrow_it_names(pool: PgPool) {
    let w = world(&pool).await;
    let w = &w;
    // Unarmed: the binding would refuse the control's hand-made successor's
    // credit first, and arm (e) is what is under test.
    let old = insert_claim(&pool, w.x, w.g).await.expect("claim");
    let (restamped, control) = on(&pool, Login::App, Some(w.v), w.g, |mut conn| async move {
        let mut out = Vec::new();
        for to in [Some(w.x), None] {
            let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
            record(&mut tx, w, old).await;
            sqlx::query(
                "UPDATE claims SET is_current = false, retired_kind = 'revision' WHERE id = $1",
            )
            .bind(old)
            .execute(&mut *tx)
            .await
            .expect("retire");
            if let Some(to) = to {
                restamp(&mut tx, to).await;
            }
            let successor = insert_successor(&mut *tx, w.x, w.g, Some(old))
                .await
                .expect("a successor credited to X");
            out.push(act_edge(&mut tx, w.a, successor).await);
            tx.rollback().await.expect("rollback");
        }
        let control = out.pop().expect("two runs");
        (conn, (out.pop().expect("two runs"), control))
    })
    .await;
    assert_aut02(&restamped, "an act edge from a borrow the session left");
    control.expect("CONTROL: the edge from the recorded caller, under the borrow");
}

// =====================================================================
// 3. Nothing reads the setting.
// =====================================================================

/// No function in the migrated database names the old setting outside a
/// comment (439's deferral definer has one, saying it does not read it), and no
/// source file of any crate names it at all. The first is the direct check of "no live reader";
/// a new reader anywhere fails it.
///
/// Red on 439: `epigraph_claims_require_operator_binding`, and
/// `epigraph_claims_retirement_record_guard`, and three files of `epigraph-db`.
#[sqlx::test(migrations = "../../migrations")]
async fn nothing_reads_the_old_setting(pool: PgPool) {
    let needle = OLD_SETTING.rsplit('.').next().expect("a dotted name");
    let functions: Vec<String> = sqlx::query_scalar(
        "SELECT p.oid::regprocedure::text FROM pg_catalog.pg_proc p \
          WHERE strpos(regexp_replace(p.prosrc, '--[^\n]*', '', 'g'), $1) > 0 ORDER BY 1",
    )
    .bind(needle)
    .fetch_all(&pool)
    .await
    .expect("catalog");
    assert_eq!(functions, Vec::<String>::new(), "functions naming it");

    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut stack: Vec<std::path::PathBuf> = std::fs::read_dir(&crates)
        .expect("crates/")
        .map(|e| e.expect("entry").path().join("src"))
        .filter(|p| p.is_dir())
        .collect();
    let mut seen = 0;
    let mut files = Vec::new();
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read_dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                seen += 1;
                if std::fs::read_to_string(&path)
                    .expect("utf-8")
                    .contains(needle)
                {
                    files.push(path.display().to_string());
                }
            }
        }
    }
    assert!(seen > 100, "CALIBRATION: the walk saw {seen} source files");
    assert_eq!(files, Vec::<String>::new(), "source files naming it");
}

// =====================================================================
// 4. The reader's own boundary.
// =====================================================================

/// `epigraph_admin_borrow_caller` is the maintenance role's `SECURITY DEFINER`
/// with a pinned path; the application role may call it, PUBLIC may not, and
/// the application role still cannot read the table behind it. It answers only
/// for the recorded claim, in the recording transaction, under the recording
/// principal.
#[sqlx::test(migrations = "../../migrations")]
async fn the_reader_answers_only_the_recording_transaction(pool: PgPool) {
    const READER: &str = "public.epigraph_admin_borrow_caller(uuid)";
    let (definer, owner, config, app, table): (bool, String, Vec<String>, bool, bool) =
        sqlx::query_as(
            "SELECT p.prosecdef, p.proowner::regrole::text, p.proconfig, \
                    has_function_privilege('epigraph_app', p.oid, 'EXECUTE'), \
                    has_table_privilege('epigraph_app', 'public.admin_borrow_acts', 'SELECT') \
               FROM pg_proc p WHERE p.oid = $1::regprocedure",
        )
        .bind(READER)
        .fetch_one(&pool)
        .await
        .expect("the reader");
    assert!(definer, "SECURITY DEFINER");
    assert_eq!(owner, "epigraph_maintenance");
    assert_eq!(config, ["search_path=pg_catalog, pg_temp"]);
    assert!(app, "the invoker guards call it as the application role");
    assert!(
        !table,
        "the application role does not read the table itself"
    );
    let public: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_proc p, aclexplode(p.proacl) a \
                         WHERE p.oid = $1::regprocedure AND a.grantee = 0) \
             OR (SELECT proacl IS NULL FROM pg_proc WHERE oid = $1::regprocedure)",
    )
    .bind(READER)
    .fetch_one(&pool)
    .await
    .expect("acl");
    assert!(!public, "PUBLIC may not call it");

    let w = world(&pool).await;
    let w = &w;
    let claim = insert_claim(&pool, w.x, w.g).await.expect("claim");
    let other = insert_claim(&pool, w.x, w.g).await.expect("claim");
    let answers = on(&pool, Login::App, Some(w.v), w.g, |mut conn| async move {
        let mut out = Vec::new();
        let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
        set_by_hand(&mut tx, &w.q.to_string()).await;
        out.push(("before the record", caller_of(&mut tx, claim).await, None));
        record(&mut tx, w, claim).await;
        out.push(("recorded", caller_of(&mut tx, claim).await, Some(w.a)));
        out.push(("another claim", caller_of(&mut tx, other).await, None));
        restamp(&mut tx, w.x).await;
        out.push(("another principal", caller_of(&mut tx, claim).await, None));
        restamp(&mut tx, w.v).await;
        out.push((
            "the recorder again",
            caller_of(&mut tx, claim).await,
            Some(w.a),
        ));
        tx.commit().await.expect("commit");
        out.push((
            "a later transaction",
            caller_of(&mut conn, claim).await,
            None,
        ));
        (conn, out)
    })
    .await;
    for (what, got, want) in answers {
        assert_eq!(got, want, "{what}");
    }
}

async fn caller_of(conn: &mut PgConnection, claim: Uuid) -> Option<Uuid> {
    sqlx::query_scalar("SELECT public.epigraph_admin_borrow_caller($1)")
        .bind(claim)
        .fetch_one(&mut *conn)
        .await
        .expect("the reader")
}

// =====================================================================
// 5. Migration 440's preconditions and its undo.
// =====================================================================

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");
const UNDO_440: &str = include_str!("../../../docs/runbooks/440-undo.sql");
const UNDO_439: &str = include_str!("../../../docs/runbooks/439-undo.sql");

/// The three functions 440 re-bodies.
const REBODIED: [&str; 3] = [
    "public.epigraph_claims_require_operator_binding()",
    "public.epigraph_claims_retirement_record_guard()",
    "public.epigraph_edges_authored_source_guard()",
];

async fn migrate_below(pool: &PgPool, version: i64) -> Result<(), String> {
    let migrator = sqlx::migrate::Migrator {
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
    };
    let mut conn = pool.acquire().await.expect("acquire");
    let r = migrator.run(&mut *conn).await.map_err(|e| e.to_string());
    release_migration_lock(&mut conn).await;
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    r
}

/// Definition, owner, ACL and comment of each function 440 re-bodies.
async fn rebodied(pool: &PgPool) -> Vec<(String, String, Option<String>, Option<String>)> {
    let mut out = Vec::new();
    for f in REBODIED {
        out.push(
            sqlx::query_as(
                "SELECT pg_get_functiondef(p.oid), p.proowner::regrole::text, p.proacl::text, \
                        obj_description(p.oid, 'pg_proc') \
                   FROM pg_proc p WHERE p.oid = $1::regprocedure",
            )
            .bind(f)
            .fetch_one(pool)
            .await
            .expect("catalog"),
        );
    }
    out
}

async fn reader_exists(pool: &PgPool) -> bool {
    sqlx::query_scalar(
        "SELECT to_regprocedure('public.epigraph_admin_borrow_caller(uuid)') IS NOT NULL",
    )
    .fetch_one(pool)
    .await
    .expect("catalog")
}

/// Run an undo script on one connection; on a refusal end the transaction its
/// own BEGIN left open.
async fn run_undo(pool: &PgPool, script: &'static str) -> Result<(), String> {
    let mut conn = pool.acquire().await.expect("acquire");
    let r = sqlx::raw_sql(script).execute(&mut *conn).await;
    if r.is_err() {
        sqlx::query("ROLLBACK")
            .execute(&mut *conn)
            .await
            .expect("ROLLBACK");
    }
    r.map(|_| ()).map_err(|e| e.to_string())
}

/// `def` with a comment added to its body, so only its md5 differs.
fn altered(def: &str) -> String {
    let out = def.replacen(
        "\nBEGIN\n",
        "\nBEGIN\n    -- a later migration's delta\n",
        1,
    );
    assert_ne!(out, def, "CALIBRATION: the body was altered");
    out
}

/// 440 re-states three bodies whole, so over any other body of ANY of them it
/// refuses and changes nothing. POSITIVE CONTROL: with the three restored it
/// applies, which proves the md5s it pins are the bodies a database migrated
/// through 439 carries.
#[sqlx::test(migrations = false)]
async fn migration_440_refuses_over_another_body_of_any_of_the_three(pool: PgPool) {
    migrate_below(&pool, 440).await.expect("migrate below 440");
    let before = rebodied(&pool).await;
    for (i, name) in REBODIED.iter().enumerate() {
        let original = before[i].0.clone();
        sqlx::raw_sql(&altered(&original))
            .execute(&pool)
            .await
            .expect("re-body");
        let err = migrate_below(&pool, 441)
            .await
            .expect_err("440 over another body");
        assert!(
            err.contains(&format!("440: {name} is not the body")),
            "the refusal names {name}: {err}"
        );
        assert!(!reader_exists(&pool).await, "{name}: nothing was created");
        sqlx::raw_sql(&original)
            .execute(&pool)
            .await
            .expect("restore");
        assert_eq!(rebodied(&pool).await, before, "{name}: nothing else moved");
    }
    migrate_below(&pool, 441)
        .await
        .expect("POSITIVE CONTROL: over the three bodies it names, 440 applies");
}

/// `docs/runbooks/440-undo.sql`, twice, restores the three functions byte for
/// byte with their owners, ACLs and comments, and drops the reader.
/// `439-undo.sql` refuses while 440 is in place (it would drop the table the
/// reader reads), and applies once 440 is undone.
#[sqlx::test(migrations = false)]
async fn the_440_undo_restores_the_three_bodies_and_goes_before_439s(pool: PgPool) {
    migrate_below(&pool, 440).await.expect("migrate below 440");
    let before = rebodied(&pool).await;
    migrate_below(&pool, 441).await.expect("migrate to 440");
    let at_440 = rebodied(&pool).await;
    for ((b, a), name) in before.iter().zip(&at_440).zip(REBODIED) {
        assert_ne!(a.0, b.0, "CALIBRATION: 440 re-bodied {name}");
        assert_eq!((&a.1, &a.2), (&b.1, &b.2), "{name}: owner and ACL kept");
    }

    let err = run_undo(&pool, UNDO_439)
        .await
        .expect_err("439-undo while 440 is in place");
    assert!(err.contains("439-undo: "), "its own refusal: {err}");
    assert_eq!(rebodied(&pool).await, at_440, "nothing was changed");
    let table: bool =
        sqlx::query_scalar("SELECT to_regclass('public.admin_borrow_acts') IS NOT NULL")
            .fetch_one(&pool)
            .await
            .expect("catalog");
    assert!(table, "the record table is kept");

    for run in 1..=2 {
        run_undo(&pool, UNDO_440)
            .await
            .unwrap_or_else(|e| panic!("440-undo (run {run}): {e}"));
        assert_eq!(rebodied(&pool).await, before, "run {run}");
        assert!(!reader_exists(&pool).await, "run {run}: the reader is gone");
    }
    run_undo(&pool, UNDO_439)
        .await
        .expect("439-undo after 440-undo");
}

/// The undo refuses over a later body of any of the three, and leaves it.
#[sqlx::test(migrations = false)]
async fn the_440_undo_refuses_over_a_later_body_of_any_of_the_three(pool: PgPool) {
    migrate_below(&pool, 441).await.expect("migrate to 440");
    let at_440 = rebodied(&pool).await;
    for (i, name) in REBODIED.iter().enumerate() {
        sqlx::raw_sql(&altered(&at_440[i].0))
            .execute(&pool)
            .await
            .expect("re-body");
        let later = rebodied(&pool).await;
        let err = run_undo(&pool, UNDO_440)
            .await
            .expect_err("440-undo over a later body");
        assert!(
            err.contains(&format!("440-undo: {name} has md5")),
            "the refusal names {name}: {err}"
        );
        assert_eq!(rebodied(&pool).await, later, "{name}: nothing was changed");
        assert!(reader_exists(&pool).await, "{name}: the reader is kept");
        sqlx::raw_sql(&at_440[i].0)
            .execute(&pool)
            .await
            .expect("restore");
    }
}

/// The reader is on `tenancy_backfill.rs`'s ownership and grant registers: a
/// reader left with another owner silently records the server agent on a
/// borrowed retraction, and `verify` is what reports it.
#[test]
fn the_reader_is_registered_with_verify() {
    let backfill = include_str!("../../epigraph-cli/src/bin/tenancy_backfill.rs");
    assert!(backfill.contains("(\"epigraph_admin_borrow_caller\", 440)"));
    assert!(backfill.contains("\"public.epigraph_admin_borrow_caller(uuid)\""));
}
