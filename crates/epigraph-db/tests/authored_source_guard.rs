//! Migration 391 (backlog 5fb527c4): an application session inserts an
//! `AUTHORED` edge only from the agent it writes as.
//!
//! `edges_authored_source_guard` admits an `AUTHORED` insert on an
//! application session when the source is the stamped principal, an agent the
//! principal operates through a live binding, the target claim's own recorded
//! author (on a claim that is no successor), or a supersession's actor in the
//! act that wrote the successor, which since migration 432 (backlog 29e5a7dc)
//! must be the predecessor's retirer as the database recorded it in that
//! transaction (`retired_by`, `retired_at`); anything else is refused `AUT02`
//! (42501). A
//! privileged session is not judged. The lower-case `authored` (an author's
//! edge into a paper) is a different relationship and is never judged.
//!
//! Every write here runs on `SET SESSION AUTHORIZATION epigraph_app` (or
//! `epigraph_maintenance` for the privileged arm): the harness pool is a
//! superuser, which the guard admits like any privileged session, so a test on
//! it would prove nothing.
//!
//! Red without the migration (`391_authored_source_is_the_writer.sql` held
//! out): `a_forged_source_is_refused_on_an_application_session` and
//! `without_a_principal_only_the_claims_own_author_is_admitted` write the
//! forged edges they must refuse. Each admission arm removed alone from the
//! guard fails its control: (b) the principal's own edge, (c)
//! `an_agent_the_principal_operates_is_admitted_while_the_link_is_live`, (d)
//! the unstamped author's edge, (e)
//! `a_supersede_act_lands_on_a_borrowed_stamp_inside_a_savepoint`.
//!
//! Red without 432 (`432_supersede_act_source_is_the_retirer.sql` held out):
//! `an_act_edge_from_an_agent_the_retire_did_not_record_is_refused`,
//! `a_third_agents_act_edge_in_a_legitimate_supersede_is_refused` and
//! `an_act_edge_from_an_earlier_retirer_is_refused` write the act edges they
//! must refuse; the last stays red with the retirer comparison alone (no
//! `retired_at` check). Red with arms (b) and (c) admitting an act edge (432's
//! first delta held out): `the_stamped_principals_act_edge_on_a_borrow_is_refused`,
//! `a_principals_act_edge_onto_another_agents_successor_is_refused`,
//! `an_operated_agents_act_edge_on_its_humans_supersede_is_refused` and the
//! principal-sourced control of
//! `a_supersede_act_lands_on_a_borrowed_stamp_inside_a_savepoint`.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_core::{ClaimId, TruthValue};
use epigraph_db::{
    AgentRepository, ClaimRepository, SecurityEventRepository, SupersedeActor, SupersedeTool,
};
use sqlx::{Acquire, Executor, PgPool};
use uuid::Uuid;

const AUT02: &str = "AUT02";

fn code_of<T>(r: &Result<T, sqlx::Error>) -> Option<String> {
    r.as_ref().err().and_then(|e| {
        e.as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .map(|c| c.to_string())
    })
}

fn message_of<T>(r: &Result<T, sqlx::Error>) -> String {
    r.as_ref()
        .err()
        .map(|e| {
            e.as_database_error()
                .map_or_else(|| e.to_string(), |d| d.message().to_string())
        })
        .unwrap_or_default()
}

#[track_caller]
fn assert_aut02<T: std::fmt::Debug>(r: &Result<T, sqlx::Error>, what: &str) {
    let msg = message_of(r);
    assert!(
        code_of(r).as_deref() == Some("42501") && msg.starts_with(&format!("{AUT02}: ")),
        "{what}: expected an AUT02 refusal (42501), got {r:?}"
    );
}

#[track_caller]
fn assert_written<T: std::fmt::Debug>(r: &Result<T, sqlx::Error>, what: &str) {
    assert!(r.is_ok(), "{what}: expected the edge written, got {r:?}");
}

/// A connection whose `session_user` is `role`, stamped with `principal` and
/// writable `groups` (or unstamped with `None`).
async fn session(
    pool: &PgPool,
    role: &str,
    principal: Option<Uuid>,
    groups: &[Uuid],
) -> sqlx::pool::PoolConnection<sqlx::Postgres> {
    let mut conn = pool.acquire().await.expect("acquire");
    // Role names are test-local literals.
    conn.execute(format!("SET SESSION AUTHORIZATION {role}").as_str())
        .await
        .expect("set session authorization");
    let csv = groups
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    sqlx::query(
        "SELECT set_config('epigraph.principal_id', $1, false), \
                set_config('epigraph.group_ids', $2, false), \
                set_config('epigraph.writable_group_ids', $2, false)",
    )
    .bind(principal.map(|p| p.to_string()).unwrap_or_default())
    .bind(csv)
    .execute(&mut *conn)
    .await
    .expect("stamp");
    conn
}

async fn release(mut conn: sqlx::pool::PoolConnection<sqlx::Postgres>) {
    conn.execute(
        "SELECT set_config('epigraph.principal_id', '', false), \
                set_config('epigraph.group_ids', '', false), \
                set_config('epigraph.writable_group_ids', '', false)",
    )
    .await
    .expect("unstamp");
    conn.execute("RESET SESSION AUTHORIZATION")
        .await
        .expect("reset session authorization");
}

/// INSERT `source -relationship-> target` (an agent source onto a claim
/// unless `source_type` says otherwise) in its own transaction, rolled back
/// either way, so a refusal does not poison the session.
async fn insert(
    conn: &mut sqlx::PgConnection,
    (source, source_type): (Uuid, &str),
    target: Uuid,
    relationship: &str,
    properties: serde_json::Value,
) -> Result<Uuid, sqlx::Error> {
    let mut tx = conn.begin().await.expect("begin");
    let r = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, $2, $3, 'claim', $4, $5) RETURNING id",
    )
    .bind(source)
    .bind(source_type)
    .bind(target)
    .bind(relationship)
    .bind(properties)
    .fetch_one(&mut *tx)
    .await;
    tx.rollback().await.expect("rollback");
    r
}

fn none() -> serde_json::Value {
    serde_json::json!({})
}

fn act_marker() -> serde_json::Value {
    serde_json::json!({
        "tool": "supersede_claim",
        "was_created": true,
        "supersede_act": "supersede_claim",
    })
}

async fn link(pool: &PgPool, agent: Uuid, operator: Uuid) {
    let out = fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let r = AgentRepository::link_operator(&mut conn, agent, operator).await;
        (conn, r)
    })
    .await
    .expect("link");
    assert!(out.link_live, "PREMISE: the link is live");
}

async fn retire(pool: &PgPool, agent: Uuid) {
    let outcome: String = fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        let r: String = sqlx::query_scalar(
            "SELECT outcome FROM public.epigraph_retire_operator_link($1, 'guard test', true)",
        )
        .bind(agent)
        .fetch_one(&mut *conn)
        .await
        .expect("retire the link");
        (conn, r)
    })
    .await;
    assert_eq!(outcome, "retired", "PREMISE: the link was live");
}

/// Set up the MCP `claims:admin` borrow: `server` registered as the
/// 'mcp-server' system agent, and `admin` holding an active `claims:admin`
/// client, whose id is returned. [`SecurityEventRepository::record_admin_borrow`]
/// refuses a borrow without either.
async fn borrowable(pool: &PgPool, server: Uuid, admin: Uuid) -> Uuid {
    fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        sqlx::query("SELECT registered_now FROM public.epigraph_register_system_agent($1, $2, $3)")
            .bind("mcp-server")
            .bind(server)
            .bind("test fixture")
            .fetch_one(&mut *conn)
            .await
            .expect("register the server agent");
        (conn, ())
    })
    .await;
    let client = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO oauth_clients (id, client_id, client_name, client_type, allowed_scopes, \
                                    granted_scopes, status, agent_id) \
         VALUES ($1, $2, 'admin client', 'human', '{claims:admin}', '{claims:admin}', 'active', \
                 $3)",
    )
    .bind(client)
    .bind(format!("admin-{client}"))
    .bind(admin)
    .execute(pool)
    .await
    .expect("seed the admin's client");
    client
}

/// (c) on the application role: a principal names an agent it neither is nor
/// operates as an `AUTHORED` source, and is refused AUT02 with nothing
/// written, in every spelling the guard covers and with the act marker on a
/// claim that is no successor. CONTROLS: the principal's own edge, the
/// claim's own author, the lower-case `authored` (another relationship), an
/// `AUTHORED` edge from a non-agent node (it credits nobody) and a
/// maintenance session are admitted.
#[sqlx::test(migrations = "../../migrations")]
async fn a_forged_source_is_refused_on_an_application_session(pool: PgPool) {
    let (p, pg) = fixture::seed_agent_with_group(&pool, "aut-principal").await;
    let (q, _) = fixture::seed_agent_with_group(&pool, "aut-victim").await;
    let (s, _) = fixture::seed_agent_with_group(&pool, "aut-author").await;
    let claim = fixture::seed_public_claim(&pool, s, "a public claim by another agent").await;
    let other_claim = fixture::seed_public_claim(&pool, s, "another public claim").await;
    let before: i64 = sqlx::query_scalar("SELECT count(*) FROM edges WHERE target_id = $1")
        .bind(claim)
        .fetch_one(&pool)
        .await
        .expect("count");

    let mut app = session(&pool, "epigraph_app", Some(p), &[pg]).await;
    for relationship in ["AUTHORED", "Authored", "aUtHoReD"] {
        let r = insert(&mut app, (q, "agent"), claim, relationship, none()).await;
        assert_aut02(
            &r,
            &format!("{relationship} from an agent the principal is not"),
        );
        assert!(
            message_of(&r).contains(&p.to_string()) && message_of(&r).contains(&q.to_string()),
            "the refusal names the principal and the source: {r:?}"
        );
    }
    let r = insert(&mut app, (q, "agent"), claim, "AUTHORED", act_marker()).await;
    assert_aut02(&r, "the act marker on a claim that is no successor");

    // CONTROLS.
    let r = insert(&mut app, (p, "agent"), claim, "AUTHORED", none()).await;
    assert_written(&r, "(b) the principal's own edge");
    let r = insert(&mut app, (s, "agent"), claim, "AUTHORED", none()).await;
    assert_written(&r, "(d) the claim's own recorded author");
    let r = insert(&mut app, (q, "agent"), claim, "authored", none()).await;
    assert_written(&r, "the lower-case authored is another relationship");
    let r = insert(&mut app, (other_claim, "claim"), claim, "AUTHORED", none()).await;
    assert_written(&r, "a non-agent source credits nobody and is not judged");
    release(app).await;

    let mut maint = session(&pool, "epigraph_maintenance", Some(p), &[pg]).await;
    let r = insert(&mut maint, (q, "agent"), claim, "AUTHORED", none()).await;
    assert_written(&r, "(a) a maintenance session is not judged");
    release(maint).await;

    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM edges WHERE target_id = $1")
        .bind(claim)
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(after, before, "every attempt was rolled back");
}

/// (c) the operator arm is `speaks_for`'s: a human writes `AUTHORED` from an
/// agent it operates while the link is live, and not after it is retired; an
/// agent never writes it from its human.
#[sqlx::test(migrations = "../../migrations")]
async fn an_agent_the_principal_operates_is_admitted_while_the_link_is_live(pool: PgPool) {
    let (human, hg) = fixture::seed_human_operator(&pool, "aut-human").await;
    let (bot, bg) = fixture::seed_agent_with_group(&pool, "aut-bot").await;
    let (s, _) = fixture::seed_agent_with_group(&pool, "aut-op-author").await;
    let claim = fixture::seed_public_claim(&pool, s, "a claim the human's agent credits").await;
    link(&pool, bot, human).await;

    let mut as_human = session(&pool, "epigraph_app", Some(human), &[hg]).await;
    let r = insert(&mut as_human, (bot, "agent"), claim, "AUTHORED", none()).await;
    assert_written(&r, "the human, from the agent it operates");
    release(as_human).await;

    let mut as_bot = session(&pool, "epigraph_app", Some(bot), &[bg, hg]).await;
    let r = insert(&mut as_bot, (human, "agent"), claim, "AUTHORED", none()).await;
    assert_aut02(&r, "the agent, from its human");
    release(as_bot).await;

    retire(&pool, bot).await;
    let mut as_human = session(&pool, "epigraph_app", Some(human), &[hg]).await;
    let r = insert(&mut as_human, (bot, "agent"), claim, "AUTHORED", none()).await;
    assert_aut02(&r, "the human, after the binding is retired");
    release(as_human).await;
}

/// The unstamped application session (REST `POST /api/v1/claims` writes a
/// public claim's structural edges there after its commit): only the claim's
/// own recorded author is admitted, and not on a successor, whose author is
/// inherited from the claim it retired.
#[sqlx::test(migrations = "../../migrations")]
async fn without_a_principal_only_the_claims_own_author_is_admitted(pool: PgPool) {
    let (s, _) = fixture::seed_agent_with_group(&pool, "aut-unstamped-author").await;
    let (q, _) = fixture::seed_agent_with_group(&pool, "aut-unstamped-other").await;
    let claim = fixture::seed_public_claim(&pool, s, "a public claim, no principal").await;
    let predecessor = fixture::seed_public_claim(&pool, s, "a retired predecessor").await;
    let successor = fixture::seed_public_claim(&pool, s, "its successor").await;
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(predecessor)
        .execute(&pool)
        .await
        .expect("retire the predecessor");
    sqlx::query("UPDATE claims SET supersedes = $1 WHERE id = $2")
        .bind(predecessor)
        .bind(successor)
        .execute(&pool)
        .await
        .expect("the successor names it");

    let mut app = session(&pool, "epigraph_app", None, &[]).await;
    let r = insert(&mut app, (s, "agent"), claim, "AUTHORED", none()).await;
    assert_written(&r, "(d) the claim's own author, no principal");
    let r = insert(&mut app, (q, "agent"), claim, "AUTHORED", none()).await;
    assert_aut02(&r, "another agent, no principal");
    assert!(
        message_of(&r).contains("no principal"),
        "the refusal says the session carries no principal: {r:?}"
    );
    let r = insert(&mut app, (s, "agent"), successor, "AUTHORED", none()).await;
    assert_aut02(&r, "the inherited author of a successor, no principal");
    release(app).await;
}

/// (e) the supersede act's own edge still lands on the application role when
/// the transaction is stamped with ANOTHER agent than the actor (the MCP
/// `claims:admin` borrow: the server agent's stamp, the calling admin as the
/// actor, whose borrow is recorded on the transaction as the borrow does it),
/// and inside a savepoint. The predecessor's recorded retirer is the admin,
/// and the act edge is from it. CONTROL: the same act-marked edge onto that
/// successor from a LATER transaction is refused: the arm admits only the act
/// that wrote the successor.
#[sqlx::test(migrations = "../../migrations")]
async fn a_supersede_act_lands_on_a_borrowed_stamp_inside_a_savepoint(pool: PgPool) {
    let (server, g) = fixture::seed_agent_with_group(&pool, "aut-server").await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "aut-act-author").await;
    let (admin, _) = fixture::seed_agent_with_group(&pool, "aut-borrowing-admin").await;
    let old = fixture::seed_group_claim(&pool, author, g, "the claim the admin restates").await;
    let client = borrowable(&pool, server, admin).await;

    let mut app = session(&pool, "epigraph_app", Some(server), &[g]).await;
    let new_id = {
        let mut tx = app.begin().await.expect("begin");
        SecurityEventRepository::record_admin_borrow(&mut tx, admin, client, old)
            .await
            .expect("the borrow is recorded");
        let mut sp = tx.begin().await.expect("savepoint");
        let (new_id, retired) = ClaimRepository::supersede_act_conn(
            &mut sp,
            None,
            ClaimId::from_uuid(old),
            "the claim, restated by the admin",
            TruthValue::clamped(0.6),
            "restated",
            SupersedeActor::new(admin, SupersedeTool::SupersedeClaim),
        )
        .await
        .expect("the act lands with the admin as its actor on the server's stamp");
        assert_eq!(retired, old);
        sp.commit().await.expect("release savepoint");
        tx.commit().await.expect("commit");
        new_id
    };
    let act: Vec<(Uuid, serde_json::Value)> = sqlx::query_as(
        "SELECT source_id, properties FROM edges \
          WHERE target_id = $1 AND relationship = 'AUTHORED'",
    )
    .bind(new_id)
    .fetch_all(&pool)
    .await
    .expect("act edge");
    assert_eq!(act.len(), 1, "one act edge: {act:?}");
    assert_eq!(
        act[0].0, admin,
        "the act edge records the actor, not the stamp"
    );
    assert_eq!(act[0].1["supersede_act"], "supersede_claim");
    assert_eq!(
        retired_by(&pool, old).await,
        Some(admin),
        "the database recorded the borrow's caller as the retirer"
    );

    // CONTROL: a later transaction cannot hang another act edge on it, from a
    // third agent or from the session's own principal (the stamped server,
    // which 391's arm (b) admitted before 432 sent every act edge to arm e).
    let (q, _) = fixture::seed_agent_with_group(&pool, "aut-late-actor").await;
    let r = insert(&mut app, (q, "agent"), new_id, "AUTHORED", act_marker()).await;
    assert_aut02(
        &r,
        "an act edge onto a successor an earlier transaction wrote",
    );
    let r = insert(
        &mut app,
        (server, "agent"),
        new_id,
        "AUTHORED",
        act_marker(),
    )
    .await;
    assert_aut02(
        &r,
        "the principal's own act edge onto a successor an earlier transaction wrote",
    );
    // CONTROL: nor onto a fresh claim that supersedes nothing.
    let r = {
        let mut tx = app.begin().await.expect("begin");
        let fresh: Uuid = sqlx::query_scalar(
            "INSERT INTO claims (content, content_hash, truth_value, agent_id, \
                                 owner_group_id, visibility) \
             VALUES ('a fresh claim', sha256(gen_random_uuid()::text::bytea), 0.5, $1, $2, \
                     'group') RETURNING id",
        )
        .bind(server)
        .bind(g)
        .fetch_one(&mut *tx)
        .await
        .expect("a fresh claim on the server's stamp");
        let r = insert(&mut tx, (q, "agent"), fresh, "AUTHORED", act_marker()).await;
        tx.rollback().await.expect("rollback");
        r
    };
    assert_aut02(&r, "an act edge onto a fresh claim that supersedes nothing");
    release(app).await;
}

/// The predecessor's recorded retirer (`claims.retired_by`, stamped by the
/// database on an application session), read on the privileged pool.
async fn retired_by(pool: &PgPool, claim: Uuid) -> Option<Uuid> {
    sqlx::query_scalar("SELECT retired_by FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("read the retirement record")
}

/// The supersede act's error is the guard's AUT02 refusal of its act edge
/// (a guard refusal, `DbError::Refused`, carrying the coded message).
#[track_caller]
fn assert_act_refused_aut02<T: std::fmt::Debug>(r: &Result<T, epigraph_db::DbError>, what: &str) {
    assert!(
        matches!(r, Err(epigraph_db::DbError::Refused { message, .. })
                 if message.starts_with(&format!("{AUT02}: "))),
        "{what}: expected the act refused AUT02, got {r:?}"
    );
}

/// Declare the supersede act to migration 399's guard on `conn`'s transaction,
/// as the act does before it writes its act edge, so a hand-written act edge
/// is judged by 391's guard alone (the setting is self-settable).
async fn declare_act(conn: &mut sqlx::PgConnection) {
    sqlx::query("SELECT pg_catalog.set_config($1, 'on', true)")
        .bind(epigraph_db::SUPERSEDE_ACT_SETTING)
        .execute(&mut *conn)
        .await
        .expect("declare the supersede act");
}

/// Backlog 29e5a7dc: on a NON-borrowed transaction stamped as the server, an
/// act naming another agent as its actor is refused AUT02 and nothing lands,
/// because the database recorded the stamp as the predecessor's retirer and
/// the act edge is from someone else. This is the borrow test's shape minus
/// the record: the database never saw the claimed caller.
///
/// Red on 391's body (arm e never compared the source): the act landed with
/// the act edge from the unnamed agent.
#[sqlx::test(migrations = "../../migrations")]
async fn an_act_edge_from_an_agent_the_retire_did_not_record_is_refused(pool: PgPool) {
    let (server, g) = fixture::seed_agent_with_group(&pool, "aut-unborrowed-server").await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "aut-unborrowed-author").await;
    let (other, _) = fixture::seed_agent_with_group(&pool, "aut-unborrowed-other").await;
    let old = fixture::seed_group_claim(&pool, author, g, "a claim restated unborrowed").await;

    let mut app = session(&pool, "epigraph_app", Some(server), &[g]).await;
    let r = {
        let mut tx = app.begin().await.expect("begin");
        let r = ClaimRepository::supersede_act_conn(
            &mut tx,
            None,
            ClaimId::from_uuid(old),
            "the claim, restated by an agent the database never saw",
            TruthValue::clamped(0.6),
            "restated",
            SupersedeActor::new(other, SupersedeTool::SupersedeClaim),
        )
        .await;
        // Commit what the act wrote if it landed, so the read-back below
        // sees the result; a refused act aborted the transaction.
        if r.is_ok() {
            tx.commit().await.expect("commit");
        } else {
            tx.rollback().await.expect("rollback");
        }
        r
    };
    assert_act_refused_aut02(
        &r,
        "an act edge from an agent other than the recorded retirer",
    );
    release(app).await;
    let current: bool = sqlx::query_scalar("SELECT is_current FROM claims WHERE id = $1")
        .bind(old)
        .fetch_one(&pool)
        .await
        .expect("read back");
    assert!(current, "nothing landed: the predecessor is still current");
}

/// On the `claims:admin` borrow (the server's stamp, the admin's borrow
/// recorded, so the admin is the recorded retirer), a SECOND act-marked
/// `AUTHORED` edge onto the successor from the stamped server itself, in the
/// act's own transaction, is refused AUT02: the server is the principal but
/// not the recorded retirer, so it restated nothing.
///
/// Red on 432's first body: arm (b) (source = principal) admitted the edge
/// before arm (e) compared it with the recorded retirer.
#[sqlx::test(migrations = "../../migrations")]
async fn the_stamped_principals_act_edge_on_a_borrow_is_refused(pool: PgPool) {
    let (server, g) = fixture::seed_agent_with_group(&pool, "aut-b-server").await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "aut-b-author").await;
    let (admin, _) = fixture::seed_agent_with_group(&pool, "aut-b-admin").await;
    let old = fixture::seed_group_claim(&pool, author, g, "a claim the admin restates").await;
    let client = borrowable(&pool, server, admin).await;

    let mut app = session(&pool, "epigraph_app", Some(server), &[g]).await;
    let (forged, recorded, own) = {
        let mut tx = app.begin().await.expect("begin");
        SecurityEventRepository::record_admin_borrow(&mut tx, admin, client, old)
            .await
            .expect("the borrow is recorded");
        let (new_id, _) = ClaimRepository::supersede_act_conn(
            &mut tx,
            None,
            ClaimId::from_uuid(old),
            "the claim, restated by the admin",
            TruthValue::clamped(0.6),
            "restated",
            SupersedeActor::new(admin, SupersedeTool::SupersedeClaim),
        )
        .await
        .expect("PREMISE: the borrowed act lands");
        let recorded: Option<Uuid> =
            sqlx::query_scalar("SELECT retired_by FROM claims WHERE id = $1")
                .bind(old)
                .fetch_one(&mut *tx)
                .await
                .expect("read the retirement record");
        let own: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM edges WHERE target_id = $1 AND source_id = $2 \
                AND relationship = 'AUTHORED' AND properties ? 'supersede_act'",
        )
        .bind(new_id)
        .bind(admin)
        .fetch_one(&mut *tx)
        .await
        .expect("count the act's edge");
        declare_act(&mut tx).await;
        let forged = insert(&mut tx, (server, "agent"), new_id, "AUTHORED", act_marker()).await;
        tx.rollback().await.expect("rollback");
        (forged, recorded, own)
    };
    release(app).await;
    assert_eq!(
        recorded,
        Some(admin),
        "PREMISE: the admin is the recorded retirer"
    );
    assert_eq!(own, 1, "PREMISE: the act's own edge is from the admin");
    assert_aut02(
        &forged,
        "an act edge from the stamped principal, not the recorded retirer",
    );
}

/// After Q's committed supersede (Q is the recorded retirer), a group writer
/// P hangs an act-marked `AUTHORED` edge from ITSELF onto Q's successor in a
/// later transaction: refused AUT02. CONTROL: P's plain `AUTHORED` edge onto
/// a claim it is no author of stays what arm (b) has always admitted.
///
/// Red on 432's first body: arm (b) admitted the principal's act edge.
#[sqlx::test(migrations = "../../migrations")]
async fn a_principals_act_edge_onto_another_agents_successor_is_refused(pool: PgPool) {
    let (q, g) = fixture::seed_agent_with_group(&pool, "aut-own-q").await;
    let (p, _) = fixture::seed_agent_with_group(&pool, "aut-own-p").await;
    let old = fixture::seed_group_claim(&pool, q, g, "a claim Q restates").await;

    let mut as_q = session(&pool, "epigraph_app", Some(q), &[g]).await;
    let successor = {
        let mut tx = as_q.begin().await.expect("begin");
        let (successor, _) = ClaimRepository::supersede_act_conn(
            &mut tx,
            None,
            ClaimId::from_uuid(old),
            "the claim, restated by Q",
            TruthValue::clamped(0.6),
            "restated",
            SupersedeActor::new(q, SupersedeTool::SupersedeClaim),
        )
        .await
        .expect("PREMISE: Q's act lands");
        tx.commit().await.expect("commit");
        successor
    };
    release(as_q).await;
    assert_eq!(
        retired_by(&pool, old).await,
        Some(q),
        "PREMISE: Q retired it"
    );

    let mut as_p = session(&pool, "epigraph_app", Some(p), &[g]).await;
    let forged = {
        let mut tx = as_p.begin().await.expect("begin");
        declare_act(&mut tx).await;
        let r = insert(&mut tx, (p, "agent"), successor, "AUTHORED", act_marker()).await;
        tx.rollback().await.expect("rollback");
        r
    };
    let plain = insert(&mut as_p, (p, "agent"), successor, "AUTHORED", none()).await;
    release(as_p).await;
    assert_aut02(&forged, "the principal's act edge onto Q's successor");
    assert_written(&plain, "CONTROL: the principal's own plain AUTHORED edge");
}

/// A human principal supersedes a claim (it is the recorded retirer), then,
/// in the act's own transaction, writes a second act-marked `AUTHORED` edge
/// onto the successor from the agent it operates through a live binding:
/// refused AUT02, since that agent restated nothing. CONTROL: the same agent's
/// plain `AUTHORED` edge is admitted by arm (c), as before.
///
/// Red on 432's first body: arm (c) admitted the operated agent's act edge.
#[sqlx::test(migrations = "../../migrations")]
async fn an_operated_agents_act_edge_on_its_humans_supersede_is_refused(pool: PgPool) {
    let (human, hg) = fixture::seed_human_operator(&pool, "aut-op-human").await;
    let (bot, _) = fixture::seed_agent_with_group(&pool, "aut-op-bot").await;
    let old = fixture::seed_group_claim(&pool, human, hg, "a claim the human restates").await;
    link(&pool, bot, human).await;

    let mut as_human = session(&pool, "epigraph_app", Some(human), &[hg]).await;
    let (forged, plain, recorded) = {
        let mut tx = as_human.begin().await.expect("begin");
        let (successor, _) = ClaimRepository::supersede_act_conn(
            &mut tx,
            None,
            ClaimId::from_uuid(old),
            "the claim, restated by the human",
            TruthValue::clamped(0.6),
            "restated",
            SupersedeActor::new(human, SupersedeTool::SupersedeClaim),
        )
        .await
        .expect("PREMISE: the human's act lands");
        let recorded: Option<Uuid> =
            sqlx::query_scalar("SELECT retired_by FROM claims WHERE id = $1")
                .bind(old)
                .fetch_one(&mut *tx)
                .await
                .expect("read the retirement record");
        declare_act(&mut tx).await;
        let forged = insert(&mut tx, (bot, "agent"), successor, "AUTHORED", act_marker()).await;
        let plain = insert(&mut tx, (bot, "agent"), successor, "AUTHORED", none()).await;
        tx.rollback().await.expect("rollback");
        (forged, plain, recorded)
    };
    release(as_human).await;
    assert_eq!(
        recorded,
        Some(human),
        "PREMISE: the human is the recorded retirer"
    );
    assert_aut02(
        &forged,
        "the operated agent's act edge on the human's supersede",
    );
    assert_written(
        &plain,
        "CONTROL: the operated agent's plain AUTHORED edge (arm c)",
    );
}

/// Backlog 29e5a7dc, the reproduction (rolled back): on fresh agents, a
/// principal supersedes a claim it writes through the real act, then writes a
/// SECOND act-marked `AUTHORED` edge onto the successor from a third agent in
/// the same transaction (raw SQL, with the self-settable 399 declaration).
/// Returns that forged insert's result and the count of the act's own edges
/// from the principal.
async fn third_agent_act_edge(pool: &PgPool, tag: &str) -> (Result<Uuid, sqlx::Error>, i64) {
    let (p, g) = fixture::seed_agent_with_group(pool, &format!("aut-{tag}-principal")).await;
    let (third, _) = fixture::seed_agent_with_group(pool, &format!("aut-{tag}-third")).await;
    let old = fixture::seed_group_claim(pool, p, g, "a claim its writer restates").await;

    let mut app = session(pool, "epigraph_app", Some(p), &[g]).await;
    let out = {
        let mut tx = app.begin().await.expect("begin");
        let (new_id, _) = ClaimRepository::supersede_act_conn(
            &mut tx,
            None,
            ClaimId::from_uuid(old),
            "the claim, restated by its writer",
            TruthValue::clamped(0.6),
            "restated",
            SupersedeActor::new(p, SupersedeTool::SupersedeClaim),
        )
        .await
        .expect("CONTROL: the principal's own supersede lands");
        let recorded: Option<Uuid> =
            sqlx::query_scalar("SELECT retired_by FROM claims WHERE id = $1")
                .bind(old)
                .fetch_one(&mut *tx)
                .await
                .expect("read the retirement record");
        assert_eq!(
            recorded,
            Some(p),
            "PREMISE: the retire recorded the principal"
        );
        declare_act(&mut tx).await;
        let forged = insert(&mut tx, (third, "agent"), new_id, "AUTHORED", act_marker()).await;
        let own: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM edges WHERE target_id = $1 AND relationship = 'AUTHORED' \
                AND source_id = $2 AND properties->>'supersede_act' = 'supersede_claim'",
        )
        .bind(new_id)
        .bind(p)
        .fetch_one(&mut *tx)
        .await
        .expect("count");
        tx.rollback().await.expect("rollback");
        (forged, own)
    };
    release(app).await;
    out
}

/// Backlog 29e5a7dc: the third agent's act edge, written in the same
/// transaction as a legitimate supersede, is refused AUT02; the principal's
/// own act (its edge from the principal, the recorded retirer) landed.
///
/// Red on 391's body: the third agent's edge was written.
#[sqlx::test(migrations = "../../migrations")]
async fn a_third_agents_act_edge_in_a_legitimate_supersede_is_refused(pool: PgPool) {
    let (forged, own) = third_agent_act_edge(&pool, "repro").await;
    assert_aut02(
        &forged,
        "a third agent's act edge in the act's own transaction",
    );
    assert_eq!(own, 1, "CONTROL: the act's own edge is from the principal");
}

/// The recorded retirer must be THIS transaction's: a predecessor retired in
/// an EARLIER transaction by Q (the real act, so `retired_by = Q`) is touched
/// by P now (`updated_at = now()`), and P inserts a second successor of it.
/// An act edge from Q onto that successor names the predecessor's recorded
/// retirer, yet Q restated nothing here, so it is refused AUT02: the arm
/// also requires the retire record to be this transaction's
/// (`retired_at = now()`).
///
/// Red on 391's body (no source check), and red with the retirer comparison
/// alone (Q is the recorded retirer).
#[sqlx::test(migrations = "../../migrations")]
async fn an_act_edge_from_an_earlier_retirer_is_refused(pool: PgPool) {
    let (q, g) = fixture::seed_agent_with_group(&pool, "aut-earlier-retirer").await;
    let (p, _) = fixture::seed_agent_with_group(&pool, "aut-later-principal").await;
    let old = fixture::seed_group_claim(&pool, q, g, "a claim Q restated long ago").await;

    let mut app = session(&pool, "epigraph_app", Some(q), &[g]).await;
    {
        let mut tx = app.begin().await.expect("begin");
        ClaimRepository::supersede_act_conn(
            &mut tx,
            None,
            ClaimId::from_uuid(old),
            "Q's own restatement",
            TruthValue::clamped(0.6),
            "restated",
            SupersedeActor::new(q, SupersedeTool::SupersedeClaim),
        )
        .await
        .expect("PREMISE: Q's own supersede lands");
        tx.commit().await.expect("commit");
    }
    release(app).await;
    assert_eq!(
        retired_by(&pool, old).await,
        Some(q),
        "PREMISE: Q is the recorded retirer"
    );

    let mut app = session(&pool, "epigraph_app", Some(p), &[g]).await;
    let r = {
        let mut tx = app.begin().await.expect("begin");
        let n = sqlx::query("UPDATE claims SET updated_at = now() WHERE id = $1")
            .bind(old)
            .execute(&mut *tx)
            .await
            .expect("PREMISE: P writes the group and touches the retired predecessor")
            .rows_affected();
        assert_eq!(n, 1, "PREMISE: the touch matched the predecessor");
        let successor: Uuid = sqlx::query_scalar(
            "INSERT INTO claims (content, content_hash, truth_value, agent_id, \
                                 owner_group_id, visibility, supersedes) \
             VALUES ('a second successor', sha256(gen_random_uuid()::text::bytea), 0.5, \
                     $1, $2, 'group', $3) RETURNING id",
        )
        .bind(p)
        .bind(g)
        .bind(old)
        .fetch_one(&mut *tx)
        .await
        .expect("PREMISE: the claims triggers admit the second successor");
        declare_act(&mut tx).await;
        let r = insert(&mut tx, (q, "agent"), successor, "AUTHORED", act_marker()).await;
        tx.rollback().await.expect("rollback");
        r
    };
    release(app).await;
    assert_aut02(
        &r,
        "an act edge from a retirer an earlier transaction recorded",
    );
}

/// In one transaction on `conn` (rolled back): retire `predecessor` first
/// when `retire_here` (writing the typed retirement record, as the supersede
/// act's retiring statement does, so 398 records the principal as the
/// retirer), INSERT a successor of it authored by `principal` in
/// `group`, then an `AUTHORED` edge from `source` onto it carrying the act
/// `marker`.
async fn act_onto_a_fresh_successor(
    conn: &mut sqlx::PgConnection,
    (principal, group): (Uuid, Uuid),
    (predecessor, retire_here): (Uuid, bool),
    source: Uuid,
    marker: &str,
) -> Result<Uuid, sqlx::Error> {
    let mut tx = conn.begin().await.expect("begin");
    if retire_here {
        let n = sqlx::query(
            "UPDATE claims SET is_current = false, retired_kind = 'revision' \
              WHERE id = $1 AND is_current",
        )
        .bind(predecessor)
        .execute(&mut *tx)
        .await
        .expect("retire the predecessor in this transaction")
        .rows_affected();
        assert_eq!(n, 1, "PREMISE: the principal retires its own claim");
    }
    let successor: Uuid = sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, \
                             owner_group_id, visibility, supersedes) \
         VALUES ('a successor of an old retire', \
                 sha256(gen_random_uuid()::text::bytea), 0.5, $1, $2, 'group', $3) \
         RETURNING id",
    )
    .bind(principal)
    .bind(group)
    .bind(predecessor)
    .fetch_one(&mut *tx)
    .await
    .expect("PREMISE: the claims triggers admit the successor");
    // The supersede act declares itself before it writes its act edge, and
    // migration 399 refuses the `supersede_act` key otherwise: declared here
    // as the act does, so every case is judged by 391's guard alone.
    sqlx::query("SELECT pg_catalog.set_config($1, 'on', true)")
        .bind(epigraph_db::SUPERSEDE_ACT_SETTING)
        .execute(&mut *tx)
        .await
        .expect("declare the supersede act");
    let r = insert(
        &mut tx,
        (source, "agent"),
        successor,
        "AUTHORED",
        serde_json::json!({"tool": marker, "was_created": true, "supersede_act": marker}),
    )
    .await;
    tx.rollback().await.expect("rollback");
    r
}

/// Arm (e) is bound to the act that retired the predecessor: a principal that
/// inserts a successor naming a claim retired in an EARLIER transaction (any
/// earlier supersede leaves one) cannot hang an act-marked `AUTHORED` edge
/// from another agent on it, and the custodial marker (written only on the
/// maintenance session) is not admitted on an application session, even in
/// the transaction that retired the predecessor. Nor can it hang its OWN
/// act edge on the stale successor: since 432 an act edge is judged by arm
/// (e) alone, never by arm (b). CONTROL: a successor of the claim retired in
/// this transaction gets the principal's own act edge (arm e, the principal
/// being the recorded retirer).
///
/// Red on the first 391 (arm e checked only that the predecessor is not
/// current, and any `supersede_act` value): the forged act edge was written.
/// Each new condition removed alone turns its own assertion red.
#[sqlx::test(migrations = "../../migrations")]
async fn an_act_edge_onto_a_successor_of_an_earlier_retire_is_refused(pool: PgPool) {
    let (p, pg) = fixture::seed_agent_with_group(&pool, "aut-probe-principal").await;
    let (v, _) = fixture::seed_agent_with_group(&pool, "aut-probe-victim").await;
    let retired = fixture::seed_group_claim(&pool, p, pg, "a claim retired long ago").await;
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(retired)
        .execute(&pool)
        .await
        .expect("retire it in an earlier transaction");
    let current = fixture::seed_group_claim(&pool, p, pg, "a claim the principal retires").await;

    let mut app = session(&pool, "epigraph_app", Some(p), &[pg]).await;
    let r =
        act_onto_a_fresh_successor(&mut app, (p, pg), (retired, false), v, "supersede_claim").await;
    assert_aut02(
        &r,
        "an act edge from another agent onto a successor of an old retire",
    );
    // The custodial marker, on a successor of a claim retired in this very
    // transaction (so only the marker value decides).
    let r =
        act_onto_a_fresh_successor(&mut app, (p, pg), (current, true), v, "custodial-supersede")
            .await;
    assert_aut02(&r, "the custodial marker on an application session");
    let r =
        act_onto_a_fresh_successor(&mut app, (p, pg), (retired, false), p, "supersede_claim").await;
    assert_aut02(
        &r,
        "the principal's own act edge onto a successor of an old retire",
    );
    let r =
        act_onto_a_fresh_successor(&mut app, (p, pg), (current, true), p, "supersede_claim").await;
    assert_written(
        &r,
        "(e) the principal's own act edge in the act that retired it",
    );
    release(app).await;
}

/// The guard reads the target as the caller: on a claim the session cannot
/// read, an edge from the claim's real author and one from a stranger get the
/// same AUT02 text (the source id masked), so the guard discloses nothing
/// about who wrote a claim the caller cannot see.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_the_session_cannot_read_is_answered_alike_whoever_wrote_it(pool: PgPool) {
    let (p, pg) = fixture::seed_agent_with_group(&pool, "aut-blind-principal").await;
    let (author, ag) = fixture::seed_agent_with_group(&pool, "aut-hidden-author").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "aut-blind-stranger").await;
    let hidden = fixture::seed_group_claim(&pool, author, ag, "a claim only its group reads").await;

    let mut app = session(&pool, "epigraph_app", Some(p), &[pg]).await;
    let from_author = insert(&mut app, (author, "agent"), hidden, "AUTHORED", none()).await;
    let from_stranger = insert(&mut app, (stranger, "agent"), hidden, "AUTHORED", none()).await;
    release(app).await;
    assert_aut02(&from_author, "the hidden claim's real author");
    assert_aut02(&from_stranger, "a stranger");
    assert_eq!(
        message_of(&from_author).replace(&author.to_string(), "<source>"),
        message_of(&from_stranger).replace(&stranger.to_string(), "<source>"),
        "the same answer whoever wrote the claim"
    );
}

/// UPDATE `edges` on `conn` in its own transaction, rolled back either way.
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

/// Seed `source -relationship-> target` on the privileged harness pool.
async fn seed_edge(
    pool: &PgPool,
    source: Uuid,
    target: Uuid,
    relationship: &str,
    properties: serde_json::Value,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'agent', $2, 'claim', $3, $4) RETURNING id",
    )
    .bind(source)
    .bind(target)
    .bind(relationship)
    .bind(properties)
    .fetch_one(pool)
    .await
    .expect("seed edge")
}

/// The re-point half: on a GROUP claim the principal writes, an `AUTHORED`
/// edge is owned by the principal's group, so an UPDATE could otherwise move
/// credit the INSERT guard refused. Each of the three shapes is refused
/// AUT02 on the application role: re-sourcing the principal's own `AUTHORED`
/// edge to another agent, turning its `asserts` edge into another agent's
/// `AUTHORED`, and adding the act marker to another agent's `AUTHORED`; and
/// re-sourcing an (unjudged) claim-sourced `AUTHORED` edge to another agent.
/// CONTROLS (the updates the application makes): retiring that edge
/// (`valid_to`), another `properties` key, and re-sourcing to the principal
/// itself are admitted; a maintenance session is not judged.
///
/// Red with the UPDATE trigger held out: every refused shape updates 1 row.
#[sqlx::test(migrations = "../../migrations")]
async fn a_re_point_onto_another_agent_is_refused_on_an_application_session(pool: PgPool) {
    let (p, pg) = fixture::seed_agent_with_group(&pool, "aut-repoint-principal").await;
    let (v, _) = fixture::seed_agent_with_group(&pool, "aut-repoint-victim").await;
    let claim = fixture::seed_group_claim(&pool, p, pg, "a group claim the principal writes").await;
    let own_authored = seed_edge(&pool, p, claim, "AUTHORED", none()).await;
    let own_asserts = seed_edge(&pool, p, claim, "asserts", none()).await;
    let victims = seed_edge(&pool, v, claim, "AUTHORED", none()).await;

    let mut app = session(&pool, "epigraph_app", Some(p), &[pg]).await;
    let r = update(
        &mut app,
        "UPDATE edges SET source_id = $2 WHERE id = $1",
        own_authored,
        v,
    )
    .await;
    assert_aut02(
        &r,
        "re-sourcing the principal's AUTHORED edge to another agent",
    );
    let r = update(
        &mut app,
        "UPDATE edges SET relationship = 'AUTHORED', source_id = $2 WHERE id = $1",
        own_asserts,
        v,
    )
    .await;
    assert_aut02(&r, "turning an asserts edge into another agent's AUTHORED");
    let r = update(
        &mut app,
        "UPDATE edges SET properties = properties || \
             jsonb_build_object('supersede_act', 'supersede_claim', 'by', $2::text) \
          WHERE id = $1",
        victims,
        v,
    )
    .await;
    assert_aut02(&r, "adding the act marker to another agent's AUTHORED edge");
    let claim_sourced: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'AUTHORED') RETURNING id",
    )
    .bind(fixture::seed_group_claim(&pool, p, pg, "a claim as an edge source").await)
    .bind(claim)
    .fetch_one(&pool)
    .await
    .expect("seed a claim-sourced AUTHORED edge");
    let r = update(
        &mut app,
        "UPDATE edges SET source_type = 'agent', source_id = $2 WHERE id = $1",
        claim_sourced,
        v,
    )
    .await;
    assert_aut02(
        &r,
        "a claim-sourced AUTHORED edge re-sourced to another agent",
    );

    // CONTROLS: each updates the one row (the premise that row security lets
    // the principal write these edges at all, so the refusals are the guard's).
    for (sql, edge, to, what) in [
        (
            "UPDATE edges SET valid_to = now() WHERE id = $1 AND $2::uuid IS NOT NULL",
            victims,
            v,
            "retiring another agent's AUTHORED edge",
        ),
        (
            "UPDATE edges SET properties = properties || \
                 jsonb_build_object('note', $2::text) WHERE id = $1",
            victims,
            v,
            "another properties key",
        ),
        (
            "UPDATE edges SET source_id = $2 WHERE id = $1",
            own_asserts,
            p,
            "an asserts edge re-sourced to the principal (not AUTHORED)",
        ),
        (
            "UPDATE edges SET relationship = 'AUTHORED', source_id = $2 WHERE id = $1",
            own_asserts,
            p,
            "(b) an edge turned into the principal's own AUTHORED",
        ),
    ] {
        let r = update(&mut app, sql, edge, to).await;
        assert!(
            matches!(r, Ok(1)),
            "{what}: expected 1 row updated, got {r:?}"
        );
    }
    release(app).await;

    let mut maint = session(&pool, "epigraph_maintenance", Some(p), &[pg]).await;
    let r = update(
        &mut maint,
        "UPDATE edges SET source_id = $2 WHERE id = $1",
        own_authored,
        v,
    )
    .await;
    assert!(matches!(r, Ok(1)), "(a) a maintenance re-point: {r:?}");
    release(maint).await;

    let sources: Vec<Uuid> =
        sqlx::query_scalar("SELECT source_id FROM edges WHERE id = ANY($1) ORDER BY source_id")
            .bind(vec![own_authored, own_asserts])
            .fetch_all(&pool)
            .await
            .expect("read back");
    assert!(
        sources.iter().all(|s| *s == p),
        "every update was rolled back"
    );
}

/// The undo runbook drops the guard (twice is a no-op), after which the
/// forged edge of the first test is written.
#[sqlx::test(migrations = "../../migrations")]
async fn the_undo_drops_the_guard_and_is_idempotent(pool: PgPool) {
    let (p, pg) = fixture::seed_agent_with_group(&pool, "aut-undo-principal").await;
    let (q, _) = fixture::seed_agent_with_group(&pool, "aut-undo-victim").await;
    let claim = fixture::seed_public_claim(&pool, q, "an undo target").await;
    let (other, _) = fixture::seed_agent_with_group(&pool, "aut-undo-other").await;

    let mut app = session(&pool, "epigraph_app", Some(p), &[pg]).await;
    let r = insert(&mut app, (other, "agent"), claim, "AUTHORED", none()).await;
    assert_aut02(&r, "PREMISE: the guard refuses");
    release(app).await;

    let undo = include_str!("../../../docs/runbooks/391-undo.sql");
    for _ in 0..2 {
        sqlx::raw_sql(undo).execute(&pool).await.expect("undo");
    }
    let present: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_trigger \
                         WHERE tgname IN ('edges_authored_source_guard', \
                                          'edges_authored_source_guard_update')) \
             OR to_regprocedure('public.epigraph_edges_authored_source_guard()') IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("catalog");
    assert!(!present, "both triggers and their function are gone");

    let mut app = session(&pool, "epigraph_app", Some(p), &[pg]).await;
    let r = insert(&mut app, (other, "agent"), claim, "AUTHORED", none()).await;
    assert_written(&r, "without the guard the forged edge is written");
    release(app).await;
}

/// `md5(prosrc)` of the guard function, or `None` when it is absent.
async fn guard_md5(pool: &PgPool) -> Option<String> {
    sqlx::query_scalar(
        "SELECT md5(p.prosrc) FROM pg_catalog.pg_proc p \
          WHERE p.oid = to_regprocedure('public.epigraph_edges_authored_source_guard()')",
    )
    .fetch_optional(pool)
    .await
    .expect("catalog")
}

/// 391's body of the guard (`prosrc` md5), the one migration 432 re-states.
const MD5_391: &str = "761d5fdc1b78f6018c709ff587b60940";
/// 432's body of the guard (`prosrc` md5): what a later re-body gates on, and
/// one of the two bodies the 432 undo accepts.
const MD5_432: &str = "411aa3196f72ea6ba991de0db94ea8c2";
const MIGRATION_432: &str =
    include_str!("../../../migrations/432_supersede_act_source_is_the_retirer.sql");
const UNDO_432: &str = include_str!("../../../docs/runbooks/432-undo.sql");
const UNDO_440: &str = include_str!("../../../docs/runbooks/440-undo.sql");
const UNDO_489: &str = include_str!("../../../docs/runbooks/489-undo.sql");

/// Take the migrated head back below 440, which re-bodied the guard over
/// 432's: 440's undo runs before 432's, and 489's, which re-stated another of
/// 440's three bodies, before 440's.
async fn undo_440(pool: &PgPool) {
    sqlx::raw_sql(UNDO_489)
        .execute(pool)
        .await
        .expect("489's undo");
    sqlx::raw_sql(UNDO_440)
        .execute(pool)
        .await
        .expect("440's undo");
}

/// Migration 432's precondition: applied over any body but 391's (432's own on
/// a re-run, or a foreign re-body) it refuses 55000 with the body left as it
/// was; over 391's body (restored by the 432 undo) it applies. PREMISE: with 440 undone the guard is
/// 432's body (`MD5_432`).
#[sqlx::test(migrations = "../../migrations")]
async fn migration_432_refuses_to_run_over_a_body_other_than_391s(pool: PgPool) {
    undo_440(&pool).await;
    let head = guard_md5(&pool).await.expect("the guard exists");
    assert_eq!(head, MD5_432, "PREMISE: 432's body, with 440 undone");

    // Over its own body (a re-run): refused, unchanged.
    let r = sqlx::raw_sql(MIGRATION_432).execute(&pool).await;
    assert_eq!(code_of(&r).as_deref(), Some("55000"), "a re-run: {r:?}");
    assert!(
        message_of(&r).starts_with("432: "),
        "the refusal is 432's: {r:?}"
    );
    assert_eq!(guard_md5(&pool).await.as_deref(), Some(head.as_str()));

    // Over 391's body (restored by the undo): applied, back to the head body.
    sqlx::raw_sql(UNDO_432)
        .execute(&pool)
        .await
        .expect("restore 391's body");
    assert_eq!(guard_md5(&pool).await.as_deref(), Some(MD5_391));
    sqlx::raw_sql(MIGRATION_432)
        .execute(&pool)
        .await
        .expect("432 applies over 391's body");
    assert_eq!(guard_md5(&pool).await.as_deref(), Some(head.as_str()));

    // Over a foreign body: refused, the foreign body kept.
    sqlx::raw_sql(
        "CREATE OR REPLACE FUNCTION public.epigraph_edges_authored_source_guard() \
         RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER \
         SET search_path = pg_catalog, pg_temp AS $$ BEGIN RETURN NEW; END $$",
    )
    .execute(&pool)
    .await
    .expect("install a foreign body");
    let foreign = guard_md5(&pool).await.expect("the foreign body");
    let r = sqlx::raw_sql(MIGRATION_432).execute(&pool).await;
    assert_eq!(
        code_of(&r).as_deref(),
        Some("55000"),
        "a foreign body: {r:?}"
    );
    assert_eq!(
        guard_md5(&pool).await.as_deref(),
        Some(foreign.as_str()),
        "nothing was changed"
    );
}

/// The 432 undo restores 391's body byte for byte (twice is a no-op), after
/// which the 29e5a7dc reproduction's forged edge is written again; the guard's
/// triggers are untouched by either direction.
#[sqlx::test(migrations = "../../migrations")]
async fn the_432_undo_restores_391s_body_and_is_idempotent(pool: PgPool) {
    let (forged, _) = third_agent_act_edge(&pool, "undo432-before").await;
    assert_aut02(&forged, "PREMISE: the head refuses the third agent's edge");
    undo_440(&pool).await;
    // The current binary's supersede act calls 440's reader, which its undo
    // drops, and names the cause 489's undo drops (the binary goes back first
    // in a real rollback). These stand in for both: nobody borrows in this
    // test, and it reads no cause.
    sqlx::raw_sql(
        "CREATE FUNCTION public.epigraph_admin_borrow_caller(p_claim uuid) RETURNS uuid \
         LANGUAGE sql STABLE AS $$ SELECT NULL::uuid $$; \
         ALTER TABLE public.claims ADD COLUMN retired_cause text",
    )
    .execute(&pool)
    .await
    .expect("stand in for 440's reader and 489's column");
    let (forged, _) = third_agent_act_edge(&pool, "undo440").await;
    assert_aut02(&forged, "PREMISE: 432's own body refuses it");

    for _ in 0..2 {
        sqlx::raw_sql(UNDO_432).execute(&pool).await.expect("undo");
    }
    assert_eq!(
        guard_md5(&pool).await.as_deref(),
        Some(MD5_391),
        "391's body, byte for byte"
    );
    let triggers: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_trigger \
          WHERE tgname IN ('edges_authored_source_guard', 'edges_authored_source_guard_update')",
    )
    .fetch_one(&pool)
    .await
    .expect("catalog");
    assert_eq!(triggers, 2, "both of 391's triggers remain");

    let (forged, own) = third_agent_act_edge(&pool, "undo432-after").await;
    assert_written(&forged, "391's arm (e) admits the third agent's edge again");
    assert_eq!(own, 1, "the act's own edge still lands");
}

/// The 432 undo's precondition: over a body that is neither 432's nor 391's
/// (a later re-body of the guard) it refuses 55000 and leaves that body as it
/// was, so it never silently drops a later migration's delta.
///
/// Red on the first 432-undo, which re-bodied the guard unconditionally.
#[sqlx::test(migrations = "../../migrations")]
async fn the_432_undo_refuses_over_a_later_body(pool: PgPool) {
    sqlx::raw_sql(
        "CREATE OR REPLACE FUNCTION public.epigraph_edges_authored_source_guard() \
         RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER \
         SET search_path = pg_catalog, pg_temp AS $$ BEGIN RETURN NEW; END $$",
    )
    .execute(&pool)
    .await
    .expect("install a later body");
    let later = guard_md5(&pool).await.expect("the later body");
    let r = {
        let mut conn = pool.acquire().await.expect("acquire");
        let r = sqlx::raw_sql(UNDO_432).execute(&mut *conn).await;
        if r.is_err() {
            // The script's own BEGIN is left open by the refusal, as psql
            // would leave it; end it so the pooled connection is usable.
            sqlx::query("ROLLBACK")
                .execute(&mut *conn)
                .await
                .expect("ROLLBACK");
        }
        r
    };
    assert_eq!(code_of(&r).as_deref(), Some("55000"), "a later body: {r:?}");
    assert!(
        message_of(&r).starts_with("432-undo: "),
        "the refusal is the undo's: {r:?}"
    );
    assert_eq!(
        guard_md5(&pool).await.as_deref(),
        Some(later.as_str()),
        "nothing was changed"
    );
}
