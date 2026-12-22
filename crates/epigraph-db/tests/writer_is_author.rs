//! The writer of a new claim is its author (ownership P3, backlog 3d02368f,
//! replacing the inherited author): when the supersede act creates a successor, the
//! successor's author (`claims.agent_id`) is the agent that PERFORMED the act,
//! and the predecessor keeps its own author, so the original authorship stays
//! recorded through the `supersedes` chain.
//!
//! Every write here is on the APPLICATION ROLE with real stamps (or on the
//! maintenance role for the custodial shape), with the operator binding ARMED,
//! so the claims trigger (122/123/153/166/185/389) decides exactly as it does on a
//! live armed database. Two humans share a group: A owns it, B writes it.
//! Ownership is not credit: every successor stays in its predecessor's
//! owning group, whoever wrote it.
//!
//! * (a)/(e) a writer's supersede: B's agent Y restates A's agent X's claim.
//!   The successor is authored by Y; X's claim is still authored by X; the act
//!   edge names Y (it now agrees with the author).
//! * (c) the custodial shape: a privileged session restates the claim with
//!   human A as the actor. The successor is authored by A.
//! * (f) the guard: the act's new shape (successor authored by its stamped
//!   writer) is admitted, and a successor attributed to an UNRELATED agent
//!   (another human's agent Z) by the same writer is still refused OPL02, with
//!   nothing written.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::AgentRepository;
use sqlx::PgPool;
use uuid::Uuid;

fn sqlstate(e: &sqlx::Error) -> Option<String> {
    e.as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .map(|c| c.to_string())
}

async fn insert_claim<'e, E>(exec: E, agent: Uuid, group: Uuid) -> Result<Uuid, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5)",
    )
    .bind(id)
    .bind(format!("writer-is-author probe {id}"))
    .bind(id.as_bytes().repeat(2))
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

/// Run `f` on an `epigraph_app` connection stamped as `principal`, with
/// `groups` readable AND writable, then unstamp.
async fn as_app_stamped<F, Fut, T>(pool: &PgPool, principal: Uuid, groups: &[Uuid], f: F) -> T
where
    F: FnOnce(sqlx::pool::PoolConnection<sqlx::Postgres>) -> Fut,
    Fut: std::future::Future<Output = (sqlx::pool::PoolConnection<sqlx::Postgres>, T)>,
{
    let set = groups
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        sqlx::query(
            "SELECT set_config('epigraph.principal_id', $1, false), \
                    set_config('epigraph.group_ids', $2, false), \
                    set_config('epigraph.writable_group_ids', $2, false)",
        )
        .bind(principal.to_string())
        .bind(&set)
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

async fn author_of(pool: &PgPool, claim: Uuid) -> Uuid {
    sqlx::query_scalar("SELECT agent_id FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("the claim")
}

async fn owner_of(pool: &PgPool, claim: Uuid) -> Uuid {
    sqlx::query_scalar("SELECT owner_group_id FROM claims WHERE id = $1")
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

/// Humans A and B; A's live agent X; B's live agent Y, a writer of A's group
/// (as B is); human C's live agent Z, who has nothing to do with A's group;
/// one claim in A's group by X. Armed. Returns `(a, a_group, x, y, z, x_claim)`.
async fn world(pool: &PgPool) -> (Uuid, Uuid, Uuid, Uuid, Uuid, Uuid) {
    let (a, a_group) = fixture::seed_human_operator(pool, "wia-human-a").await;
    let (b, _) = fixture::seed_human_operator(pool, "wia-human-b").await;
    let (c, _) = fixture::seed_human_operator(pool, "wia-human-c").await;
    let (x, _) = fixture::seed_agent_with_group(pool, "wia-a-agent-x").await;
    let (y, _) = fixture::seed_agent_with_group(pool, "wia-b-agent-y").await;
    let (z, _) = fixture::seed_agent_with_group(pool, "wia-c-agent-z").await;
    {
        let mut conn = pool.acquire().await.expect("acquire");
        AgentRepository::link_operator(&mut conn, x, a)
            .await
            .expect("X's live link to A");
        AgentRepository::link_operator(&mut conn, y, b)
            .await
            .expect("Y's live link to B");
        AgentRepository::link_operator(&mut conn, z, c)
            .await
            .expect("Z's live link to C");
    }
    add_writer(pool, a_group, b).await;
    add_writer(pool, a_group, y).await;
    let x_claim = insert_claim(pool, x, a_group).await.expect("X's claim");
    arm(pool).await;
    (a, a_group, x, y, z, x_claim)
}

/// (a)/(e): B's agent Y, a writer of A's group, supersedes A's agent X's claim
/// through the real act on its own stamped application session. The successor
/// is authored by Y, the writer; X's claim keeps X; the one act edge names Y.
///
/// Red at the pre-P3 contract: the successor is authored by X (inherited).
#[sqlx::test(migrations = "../../migrations")]
async fn a_writers_supersede_successor_is_authored_by_the_writer(pool: PgPool) {
    let (_, a_group, x, y, _, x_claim) = world(&pool).await;

    let new = as_app_stamped(&pool, y, &[a_group], |mut conn| async move {
        let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
        let (new, _) = epigraph_db::ClaimRepository::supersede_act_conn(
            &mut tx,
            None,
            epigraph_core::ClaimId::from_uuid(x_claim),
            "Y's restatement of X's claim",
            epigraph_core::TruthValue::new(0.6).expect("truth"),
            "writer-is-author probe",
            epigraph_db::SupersedeActor::new(y, epigraph_db::SupersedeTool::SupersedeClaim),
        )
        .await
        .unwrap_or_else(|e| panic!("Y is bound and writes A's group: {e:?}"));
        tx.commit().await.expect("commit");
        (conn, new)
    })
    .await;

    assert_eq!(
        author_of(&pool, new).await,
        y,
        "the successor is authored by the agent that wrote it, not by X"
    );
    assert_eq!(
        author_of(&pool, x_claim).await,
        x,
        "the predecessor keeps its own author"
    );
    assert_eq!(
        act_edge_sources(&pool, new).await,
        vec![y],
        "the act edge still records the act, and names the author"
    );
    assert_eq!(
        owner_of(&pool, new).await,
        a_group,
        "the successor stays in the predecessor's owning group, not the writer's"
    );
    assert!(!is_current(&pool, x_claim).await, "the predecessor retired");
}

/// (c): the custodial shape. A PRIVILEGED (maintenance) session restates X's
/// claim with human A as the actor (what `custodial-supersede` does). The
/// successor is authored by A; X's claim keeps X.
///
/// Red at the pre-P3 contract: the successor is authored by X (inherited).
#[sqlx::test(migrations = "../../migrations")]
async fn a_custodial_restatement_is_authored_by_the_custodian(pool: PgPool) {
    let (a, a_group, x, _, _, x_claim) = world(&pool).await;

    let new = fixture::as_role(&pool, "epigraph_maintenance", |mut conn| async move {
        let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
        let (new, _) = epigraph_db::ClaimRepository::supersede_act_conn(
            &mut tx,
            None,
            epigraph_core::ClaimId::from_uuid(x_claim),
            "A's custodial restatement",
            epigraph_core::TruthValue::new(0.6).expect("truth"),
            "writer-is-author custodial probe",
            epigraph_db::SupersedeActor::new(a, epigraph_db::SupersedeTool::CustodialSupersede),
        )
        .await
        .unwrap_or_else(|e| panic!("a privileged session restates with A as the actor: {e:?}"));
        tx.commit().await.expect("commit");
        (conn, new)
    })
    .await;

    assert_eq!(author_of(&pool, new).await, a, "the custodian authors it");
    assert_eq!(author_of(&pool, x_claim).await, x, "X keeps its claim");
    assert_eq!(act_edge_sources(&pool, new).await, vec![a]);
    assert_eq!(owner_of(&pool, new).await, a_group, "the owner is kept");
}

/// (f): the guard, armed, on the writer Y's stamped application session. Y
/// retires X's claim; a successor attributed to Z (human C's agent, with no
/// tie to A's group or to Y's human) is refused OPL02 and nothing is written.
/// CONTROL, same session shape: the successor attributed to Y itself (the
/// shape the act now writes) is admitted. So the refusal is the attribution of
/// an unrelated author, not the successor shape or Y's authority.
#[sqlx::test(migrations = "../../migrations")]
async fn the_guard_refuses_a_successor_attributed_to_an_unrelated_agent(pool: PgPool) {
    let (_, a_group, _, y, z, x_claim) = world(&pool).await;

    let pose = |author: Uuid| {
        let pool = pool.clone();
        async move {
            as_app_stamped(&pool, y, &[a_group], |mut conn| async move {
                let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
                let retired = sqlx::query(
                    "UPDATE claims SET is_current = false, embedding = NULL, \
                            embedding_3072 = NULL WHERE id = $1 AND is_current",
                )
                .bind(x_claim)
                .execute(&mut *tx)
                .await
                .expect("Y, a writer of the group, retires X's claim")
                .rows_affected();
                assert_eq!(retired, 1, "calibration: the predecessor was current");
                let id = Uuid::new_v4();
                let r = sqlx::query(
                    "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, \
                                         supersedes, is_current) \
                     VALUES ($1, $2, $3, 0.5, $4, $5, true)",
                )
                .bind(id)
                .bind(format!("a posed successor {id}"))
                .bind(id.as_bytes().repeat(2))
                .bind(author)
                .bind(x_claim)
                .execute(&mut *tx)
                .await;
                match r {
                    Ok(_) => {
                        tx.commit().await.expect("commit");
                        (conn, Ok(id))
                    }
                    Err(e) => {
                        tx.rollback().await.expect("rollback");
                        (conn, Err(e))
                    }
                }
            })
            .await
        }
    };

    let refused = pose(z).await;
    assert_eq!(
        refused.as_ref().err().and_then(sqlstate).as_deref(),
        Some("OPL02"),
        "a successor attributed to another human's unrelated agent: {refused:?}"
    );
    assert!(is_current(&pool, x_claim).await, "nothing retired");
    assert_eq!(successors(&pool, x_claim).await, 0, "no successor");

    let admitted = pose(y)
        .await
        .unwrap_or_else(|e| panic!("CONTROL: a successor authored by its writer: {e:?}"));
    assert_eq!(author_of(&pool, admitted).await, y);
    assert_eq!(
        owner_of(&pool, admitted).await,
        a_group,
        "the owner is kept"
    );
    assert!(!is_current(&pool, x_claim).await);
}

/// C7 pin (372's `mass_functions_one_live_unslotted_per_source`): a BBA
/// re-derived on a successor under the successor's AUTHOR (as the
/// `truth_value_seed` does: its source is `claims.agent_id`) now lands under
/// the writer, and when the writer already holds a live unslotted BBA on that
/// claim and frame the re-derivation upserts onto that row through
/// `store_keyed`'s `ON CONFLICT` (267's `mass_functions_unique_per_key` is
/// NULLS NOT DISTINCT over the full key), so 372's partial index is never
/// reached: one live unslotted row of the writer, and no 23505.
///
/// Red at the pre-P3 contract: the re-derivation's source was the predecessor's
/// author, so the claim carried TWO live unslotted rows (the writer's and the
/// author's), not one under the writer. Mutation: drop `unique_per_key` and
/// the second write inserts a row that 372's index refuses 23505.
///
/// This test STANDS IN for the real seed writer: it reads `claims.agent_id`
/// itself and stores the `truth_value_seed` row through
/// `MassFunctionRepository::store_with_perspective`, the way
/// `epigraph_service::ds_auto::auto_wire_ds_update_filed_on`'s seed arm
/// (`TRUTH_VALUE_SEED_METHOD`) derives its source. A change to how that
/// function picks the seed's source is not caught here; review it against
/// this pin.
#[sqlx::test(migrations = "../../migrations")]
async fn a_bba_re_derived_under_the_author_upserts_onto_the_writers_own_row(pool: PgPool) {
    let (x, x_group) = fixture::seed_agent_with_group(&pool, "c7-author").await;
    let (y, _) = fixture::seed_agent_with_group(&pool, "c7-writer").await;
    let old = insert_claim(&pool, x, x_group).await.expect("X's claim");
    let mut tx = pool.begin().await.expect("begin");
    let (s, _) = epigraph_db::ClaimRepository::supersede_act_conn(
        &mut tx,
        None,
        epigraph_core::ClaimId::from_uuid(old),
        "Y's restatement of X's claim",
        epigraph_core::TruthValue::clamped(0.6),
        "C7 pin",
        epigraph_db::SupersedeActor::new(y, epigraph_db::SupersedeTool::SupersedeClaim),
    )
    .await
    .expect("Y's supersession lands");
    tx.commit().await.expect("commit");
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['h0','h1']::text[]) RETURNING id",
    )
    .bind(format!("c7-frame-{}", Uuid::new_v4()))
    .fetch_one(&pool)
    .await
    .expect("seed frame");
    let masses = serde_json::json!({"0": 0.7, "0,1": 0.3});

    // Y's own live unslotted BBA on its successor.
    let first = epigraph_db::MassFunctionRepository::store_with_perspective(
        &pool,
        s,
        frame,
        Some(y),
        None,
        &masses,
        None,
        Some("auto_wire"),
        Some(1.0),
        None,
        "unknown",
        None,
    )
    .await
    .expect("Y's unslotted BBA");
    // The re-derivation, sourced from the successor's author as the seed is.
    let author: Uuid = sqlx::query_scalar("SELECT agent_id FROM claims WHERE id = $1")
        .bind(s)
        .fetch_one(&pool)
        .await
        .expect("the successor's author");
    let seed = serde_json::json!({"0": 0.6, "0,1": 0.4});
    let second = epigraph_db::MassFunctionRepository::store_with_perspective(
        &pool,
        s,
        frame,
        Some(author),
        None,
        &seed,
        None,
        Some("truth_value_seed"),
        Some(1.0),
        None,
        "unknown",
        None,
    )
    .await
    .expect("the re-derivation is not refused by 372's index");

    let live: Vec<(Uuid, Option<Uuid>)> = sqlx::query_as(
        "SELECT id, source_agent_id FROM mass_functions \
          WHERE claim_id = $1 AND frame_id = $2 AND retracted_at IS NULL \
            AND perspective_id IS NULL AND slot_kind IS NULL",
    )
    .bind(s)
    .bind(frame)
    .fetch_all(&pool)
    .await
    .expect("live unslotted rows");
    assert_eq!(
        live,
        vec![(first, Some(y))],
        "one live unslotted row, the writer's, which the re-derivation upserted"
    );
    assert_eq!(
        second, first,
        "the re-derivation wrote onto the writer's row"
    );
}
