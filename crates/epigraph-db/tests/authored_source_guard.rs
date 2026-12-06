//! Migration 391 (backlog 5fb527c4): an application session inserts an
//! `AUTHORED` edge only from the agent it writes as.
//!
//! `edges_authored_source_guard` admits an `AUTHORED` insert on an
//! application session when the source is the stamped principal, an agent the
//! principal operates through a live binding, the target claim's own recorded
//! author (on a claim that is no successor), or a supersession's actor in the
//! act that wrote the successor; anything else is refused `AUT02` (42501). A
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

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_core::{ClaimId, TruthValue};
use epigraph_db::{AgentRepository, ClaimRepository, SupersedeActor, SupersedeTool};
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

/// (d) the supersede act's own edge still lands on the application role when
/// the transaction is stamped with ANOTHER agent than the actor (the MCP
/// `claims:admin` borrow: the server agent's stamp, the calling admin as the
/// actor), and inside a savepoint. CONTROL: the same act-marked edge onto that
/// successor from a LATER transaction is refused: the arm admits only the act
/// that wrote the successor.
#[sqlx::test(migrations = "../../migrations")]
async fn a_supersede_act_lands_on_a_borrowed_stamp_inside_a_savepoint(pool: PgPool) {
    let (server, g) = fixture::seed_agent_with_group(&pool, "aut-server").await;
    let (author, _) = fixture::seed_agent_with_group(&pool, "aut-act-author").await;
    let (admin, _) = fixture::seed_agent_with_group(&pool, "aut-borrowing-admin").await;
    let old = fixture::seed_group_claim(&pool, author, g, "the claim the admin restates").await;

    let mut app = session(&pool, "epigraph_app", Some(server), &[g]).await;
    let new_id = {
        let mut tx = app.begin().await.expect("begin");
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

    // CONTROL: a later transaction cannot hang another act edge on it.
    let (q, _) = fixture::seed_agent_with_group(&pool, "aut-late-actor").await;
    let r = insert(&mut app, (q, "agent"), new_id, "AUTHORED", act_marker()).await;
    assert_aut02(
        &r,
        "an act edge onto a successor an earlier transaction wrote",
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

/// In one transaction on `conn` (rolled back): retire `predecessor` first
/// when `retire_here`, INSERT a successor of it authored by `principal` in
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
        let n = sqlx::query("UPDATE claims SET is_current = false WHERE id = $1 AND is_current")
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
/// the transaction that retired the predecessor. CONTROL:
/// the same successor gets the principal's own act edge (arm b).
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
    assert_written(&r, "(b) the principal's own act edge");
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
