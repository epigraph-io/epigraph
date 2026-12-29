//! Migration 450, the declaration half: a private declaration on an edge is
//! recorded whatever the scope of its endpoints, and no later write makes the
//! edge more visible than it was declared.
//!
//! Migration 260 recorded a declaration only between two PUBLIC endpoints. An
//! edge declared `('group', G)` whose endpoint was itself private to G was
//! stored with no record of the declaration, so the re-meets (which narrow
//! only a DECLARED edge, 284) followed the endpoint and made the edge public
//! when it was widened.
//!
//! Reads are made as `epigraph_app` with a stamped session, so the real
//! policies decide. The controls are the undeclared edges: they follow their
//! endpoints exactly as before.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::repos::privatization::PrivatizationRepository;
use epigraph_db::visibility::Viewer;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

const WORLD: Uuid = Uuid::nil();

/// `(owner_group_id, visibility, co_owner_group_id)`.
type Tuple = (Uuid, String, Option<Uuid>);

fn t(owner: Uuid, vis: &str, co: Option<Uuid>) -> Tuple {
    (owner, vis.to_string(), co)
}

fn csv(ids: &[Uuid]) -> String {
    ids.iter()
        .map(Uuid::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

async fn set_gucs(conn: &mut PgConnection, groups: &str, writable: &str, principal: &str) {
    sqlx::query(
        "SELECT set_config('epigraph.group_ids', $1, false), \
                set_config('epigraph.writable_group_ids', $2, false), \
                set_config('epigraph.principal_id', $3, false)",
    )
    .bind(groups)
    .bind(writable)
    .bind(principal)
    .execute(&mut *conn)
    .await
    .expect("stamp session gucs");
}

/// Stamp `conn` for `agent` exactly as `ScopedPool::begin_as` would.
async fn stamp(conn: &mut PgConnection, pool: &PgPool, agent: Uuid) {
    let v = Viewer::resolve(pool, agent).await.expect("resolve viewer");
    let groups = csv(v.group_bind().expect("scoped viewer"));
    let writable = csv(v.writable_groups());
    set_gucs(conn, &groups, &writable, &agent.to_string()).await;
}

const INSERT_DECLARED: &str =
    "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship, \
                        visibility, owner_group_id, co_owner_group_id) \
     VALUES ($1, $2, 'claim', $3, 'claim', 'supports', 'group', $4, $5)";

/// `writer` declares `source -> target` private to `owner` (and `co`), on the
/// application role.
async fn declare_as(
    pool: &PgPool,
    writer: Uuid,
    (source, target): (Uuid, Uuid),
    owner: Uuid,
    co: Option<Uuid>,
) -> Result<Uuid, sqlx::Error> {
    let p = pool.clone();
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, &p, writer).await;
        let id = Uuid::new_v4();
        let r = sqlx::query(INSERT_DECLARED)
            .bind(id)
            .bind(source)
            .bind(target)
            .bind(owner)
            .bind(co)
            .execute(&mut *conn)
            .await
            .map(|_| id);
        (conn, r)
    })
    .await
}

/// The same declaration on the privileged connection.
async fn declare(
    pool: &PgPool,
    (source, target): (Uuid, Uuid),
    owner: Uuid,
    co: Option<Uuid>,
) -> Result<Uuid, sqlx::Error> {
    let id = Uuid::new_v4();
    sqlx::query(INSERT_DECLARED)
        .bind(id)
        .bind(source)
        .bind(target)
        .bind(owner)
        .bind(co)
        .execute(pool)
        .await
        .map(|_| id)
}

async fn tuple(pool: &PgPool, edge: Uuid) -> Tuple {
    sqlx::query_as(
        "SELECT owner_group_id, visibility::text, co_owner_group_id FROM edges WHERE id = $1",
    )
    .bind(edge)
    .fetch_one(pool)
    .await
    .expect("edge tuple")
}

async fn declaration(pool: &PgPool, edge: Uuid) -> (Option<Uuid>, Option<Uuid>) {
    sqlx::query_as(
        "SELECT declared_owner_group_id, declared_co_owner_group_id FROM edges WHERE id = $1",
    )
    .bind(edge)
    .fetch_one(pool)
    .await
    .expect("edge declaration")
}

/// Whether an `epigraph_app` session whose READ set is `groups` reads `edge`.
async fn reads(pool: &PgPool, groups: &[Uuid], edge: Uuid) -> bool {
    let groups = csv(groups);
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        set_gucs(&mut conn, &groups, "", "").await;
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM edges WHERE id = $1")
            .bind(edge)
            .fetch_one(&mut *conn)
            .await
            .expect("read the edge on the app role");
        (conn, n == 1)
    })
    .await
}

/// Move `claims` into `group` (the claims UPDATE and its propagation).
async fn re_tenant(pool: &PgPool, claims: &[Uuid], group: Uuid) {
    let mut tx = pool.begin().await.expect("begin");
    let moved = PrivatizationRepository::restrict_claims_conn(&mut tx, claims, group)
        .await
        .expect("re-tenant");
    assert_eq!(moved.len(), claims.len(), "fixture: every claim moved");
    tx.commit().await.expect("commit");
}

/// `agent` publicizes `claim` on the application role.
async fn publicize(pool: &PgPool, agent: Uuid, claim: Uuid) {
    let p = pool.clone();
    let out: Vec<(Uuid, String)> = fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, &p, agent).await;
        let out = sqlx::query_as(
            "SELECT claim_id, outcome \
                   FROM public.epigraph_publicize_claims(ARRAY[$1]::uuid[], 'open it up')",
        )
        .bind(claim)
        .fetch_all(&mut *conn)
        .await
        .expect("publicize on the app role");
        (conn, out)
    })
    .await;
    let vis: String = sqlx::query_scalar("SELECT visibility::text FROM claims WHERE id = $1")
        .bind(claim)
        .fetch_one(pool)
        .await
        .expect("claim visibility");
    assert_eq!(vis, "public", "fixture: the claim was widened ({out:?})");
}

fn refusal(r: Result<impl std::fmt::Debug, sqlx::Error>) -> (String, String) {
    let e = r.expect_err("the write must be refused");
    let db = e.as_database_error().expect("a database refusal");
    (
        db.code().map(|c| c.to_string()).unwrap_or_default(),
        db.message().to_string(),
    )
}

/// Two agents, each with a personal group, and one public claim.
struct World {
    a: Uuid,
    g: Uuid,
    b: Uuid,
    h: Uuid,
    /// Public.
    p: Uuid,
}

async fn world(pool: &PgPool) -> World {
    let (a, g) = fixture::seed_agent_with_group(pool, "agent-g").await;
    // Only a registered person publicizes (migration 455).
    fixture::make_human_operator(pool, a).await;
    let (b, h) = fixture::seed_agent_with_group(pool, "agent-h").await;
    let p = fixture::seed_public_claim(pool, a, "the public end").await;
    World { a, g, b, h, p }
}

/// THE GAP. Declared private to G on an endpoint private to G; the endpoint is
/// then widened by its owner. The edge stays private to G.
#[sqlx::test(migrations = "../../migrations")]
async fn widening_the_endpoint_does_not_widen_a_declared_edge(pool: PgPool) {
    let w = world(&pool).await;
    let c = fixture::seed_group_claim(&pool, w.a, w.g, "private to G").await;
    let edge = declare_as(&pool, w.a, (c, w.p), w.g, None)
        .await
        .expect("a member declares");
    assert_eq!(tuple(&pool, edge).await, t(w.g, "group", None));

    publicize(&pool, w.a, c).await;

    assert_eq!(
        tuple(&pool, edge).await,
        t(w.g, "group", None),
        "a declared edge stays on its declaration when its endpoint is widened"
    );
    assert!(!reads(&pool, &[], edge).await, "not the public's to read");
    assert!(!reads(&pool, &[w.h], edge).await, "nor a stranger's");
    assert!(reads(&pool, &[w.g], edge).await, "a member still reads it");
}

/// The record itself, for every shape of endpoint pair, and the stored tuple:
/// the meet when it already names the declared groups, the declared group
/// added as the co-owner when it does not.
#[sqlx::test(migrations = "../../migrations")]
async fn a_declaration_is_recorded_whatever_the_endpoints(pool: PgPool) {
    let w = world(&pool).await;
    let p2 = fixture::seed_public_claim(&pool, w.a, "another public end").await;
    let cg = fixture::seed_group_claim(&pool, w.a, w.g, "private to G").await;
    let ch = fixture::seed_group_claim(&pool, w.b, w.h, "private to H").await;
    let (g, h) = (w.g, w.h);
    for (label, ends, owner, co, want) in [
        ("both public", (w.p, p2), g, None, t(g, "group", None)),
        ("G end, G", (cg, w.p), g, None, t(g, "group", None)),
        ("G target end, G", (w.p, cg), g, None, t(g, "group", None)),
        ("G end, H", (cg, w.p), h, None, t(g, "group", Some(h))),
        (
            "G end, H and G",
            (cg, w.p),
            h,
            Some(g),
            t(g, "group", Some(h)),
        ),
        ("G and H ends, H", (cg, ch), h, None, t(g, "group", Some(h))),
    ] {
        let e = declare(&pool, ends, owner, co).await.expect(label);
        assert_eq!(declaration(&pool, e).await, (Some(owner), co), "{label}");
        assert_eq!(tuple(&pool, e).await, want, "{label}");
    }
}

/// Declared to H on an endpoint private to G: neither group alone reads it
/// (G would gain an edge its author kept from it, H an edge on a claim it may
/// not read). Widening the endpoint leaves the declaration, alone.
#[sqlx::test(migrations = "../../migrations")]
async fn a_declaration_to_another_group_is_an_intersection(pool: PgPool) {
    let w = world(&pool).await;
    let c = fixture::seed_group_claim(&pool, w.a, w.g, "private to G").await;
    let edge = declare(&pool, (c, w.p), w.h, None).await.expect("declare");
    assert!(!reads(&pool, &[w.g], edge).await, "G alone");
    assert!(!reads(&pool, &[w.h], edge).await, "H alone");
    assert!(reads(&pool, &[w.g, w.h], edge).await, "both");

    publicize(&pool, w.a, c).await;

    assert_eq!(tuple(&pool, edge).await, t(w.h, "group", None));
    assert!(!reads(&pool, &[], edge).await);
    assert!(!reads(&pool, &[w.g], edge).await);
    assert!(reads(&pool, &[w.h], edge).await);
}

/// The write gate is not loosened: 077's policy admits a row by its OWNER, so
/// the endpoints' group stays the owner and a writer of H alone still cannot
/// attach an edge to a claim private to G by declaring it H's. The writer here
/// READS G, so the endpoint check passes and the policy is what refuses.
#[sqlx::test(migrations = "../../migrations")]
async fn declaring_to_ones_own_group_does_not_admit_a_foreign_endpoint(pool: PgPool) {
    let w = world(&pool).await;
    let c = fixture::seed_group_claim(&pool, w.a, w.g, "private to G").await;
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'reader')",
    )
    .bind(w.g)
    .bind(w.b)
    .execute(&pool)
    .await
    .expect("the writer reads G");
    let (code, _) = refusal(declare_as(&pool, w.b, (c, w.p), w.h, None).await);
    assert_eq!(code, "42501");
}

/// `agent` joins `group` with `role`.
async fn join(pool: &PgPool, group: Uuid, agent: Uuid, role: &str) {
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, $3)",
    )
    .bind(group)
    .bind(agent)
    .bind(role)
    .execute(pool)
    .await
    .expect("seed membership");
}

/// Run one statement on `edge` (`$1`) and `arg` (`$2`) as `agent`, on the
/// application role; the rows it changed.
async fn app_exec(
    pool: &PgPool,
    agent: Uuid,
    sql: &str,
    edge: Uuid,
    arg: Uuid,
) -> Result<u64, sqlx::Error> {
    let p = pool.clone();
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, &p, agent).await;
        let r = sqlx::query(sql)
            .bind(edge)
            .bind(arg)
            .execute(&mut *conn)
            .await
            .map(|d| d.rows_affected());
        (conn, r)
    })
    .await
}

/// A declared owner must be a group the writer can write, on a private
/// endpoint as between public ones; reading the group is not enough. A writer
/// of both groups declares, and still owns the edge once its endpoint is
/// public.
#[sqlx::test(migrations = "../../migrations")]
async fn a_declared_owner_is_a_group_the_writer_can_write(pool: PgPool) {
    let w = world(&pool).await;
    let p2 = fixture::seed_public_claim(&pool, w.a, "another public end").await;
    let c = fixture::seed_group_claim(&pool, w.a, w.g, "private to G").await;
    let count = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM edges")
            .fetch_one(&pool)
            .await
            .expect("count")
    };
    let before = count().await;
    for role in [None, Some("reader")] {
        if let Some(role) = role {
            join(&pool, w.h, w.a, role).await;
        }
        for (ends, co) in [((c, w.p), None), ((c, w.p), Some(w.g)), ((w.p, p2), None)] {
            let (code, msg) = refusal(declare_as(&pool, w.a, ends, w.h, co).await);
            assert_eq!(code, "42501", "{role:?} {co:?}: {msg}");
            assert!(msg.contains("row-level security"), "{role:?} {co:?}: {msg}");
        }
    }
    assert_eq!(count().await, before, "nothing was written");

    // The writer's own group, naming another as the co-owner, is its own.
    let own = declare_as(&pool, w.a, (c, w.p), w.g, Some(w.h))
        .await
        .expect("a declaration to the writer's own group");
    assert_eq!(declaration(&pool, own).await, (Some(w.g), Some(w.h)));

    let (both, _) = fixture::seed_agent_with_group(&pool, "agent-both").await;
    join(&pool, w.g, both, "writer").await;
    join(&pool, w.h, both, "writer").await;
    let edge = declare_as(&pool, both, (c, p2), w.h, None)
        .await
        .expect("a writer of both groups declares");
    assert_eq!(tuple(&pool, edge).await, t(w.g, "group", Some(w.h)));
    publicize(&pool, w.a, c).await;
    assert_eq!(tuple(&pool, edge).await, t(w.h, "group", None));
    let retired = app_exec(
        &pool,
        both,
        "UPDATE edges SET valid_to = now() WHERE id = $1 AND $2::uuid IS NOT NULL",
        edge,
        edge,
    )
    .await
    .expect("retire");
    assert_eq!(retired, 1, "its writer can still retire it");
}

/// A maintenance-owned definer that an application session calls declares for a
/// group that session cannot write, as 077 lets it store such an owner: a
/// report filed for a triage group is one. The same INSERT made by the session
/// itself is refused.
#[sqlx::test(migrations = "../../migrations")]
async fn a_maintenance_definer_declares_for_a_group_its_caller_cannot_write(pool: PgPool) {
    let w = world(&pool).await;
    let p2 = fixture::seed_public_claim(&pool, w.a, "another public end").await;
    sqlx::raw_sql(
        "CREATE FUNCTION public.probe_450_declare(p_source uuid, p_target uuid, p_owner uuid) \
         RETURNS uuid LANGUAGE sql SECURITY DEFINER \
         SET search_path = pg_catalog, public, pg_temp AS $$ \
             INSERT INTO public.edges (source_id, source_type, target_id, target_type, \
                                       relationship, visibility, owner_group_id) \
             VALUES (p_source, 'claim', p_target, 'claim', 'supports', 'group', p_owner) \
             RETURNING id $$; \
         ALTER FUNCTION public.probe_450_declare(uuid, uuid, uuid) OWNER TO epigraph_maintenance; \
         GRANT EXECUTE ON FUNCTION public.probe_450_declare(uuid, uuid, uuid) TO epigraph_app;",
    )
    .execute(&pool)
    .await
    .expect("create the probe definer");

    let (code, msg) = refusal(declare_as(&pool, w.a, (w.p, p2), w.h, None).await);
    assert_eq!(code, "42501", "CALIBRATION: the session itself: {msg}");

    let edge: Uuid = fixture::as_role(&pool, "epigraph_app", |mut conn| {
        let pool = pool.clone();
        async move {
            stamp(&mut conn, &pool, w.a).await;
            let id = sqlx::query_scalar("SELECT public.probe_450_declare($1, $2, $3)")
                .bind(w.p)
                .bind(p2)
                .bind(w.h)
                .fetch_one(&mut *conn)
                .await
                .expect("the definer declares for its caller");
            (conn, id)
        }
    })
    .await;
    assert_eq!(tuple(&pool, edge).await, t(w.h, "group", None));
    assert_eq!(declaration(&pool, edge).await, (Some(w.h), None));
}

/// No UPDATE of an application session reaches what the INSERT is refused: an
/// owner or a declaration named outright is refused, with or without a
/// re-point, and a plain re-point keeps the declaration.
#[sqlx::test(migrations = "../../migrations")]
async fn an_update_cannot_declare_to_another_group(pool: PgPool) {
    let w = world(&pool).await;
    let p2 = fixture::seed_public_claim(&pool, w.a, "another public end").await;
    let c = fixture::seed_group_claim(&pool, w.a, w.g, "private to G").await;
    let declared = declare_as(&pool, w.a, (c, w.p), w.g, None)
        .await
        .expect("declare");
    let derived = fixture::seed_edge(&pool, c, p2).await;
    for (edge, record) in [(declared, (Some(w.g), None)), (derived, (None, None))] {
        for sql in [
            "UPDATE edges SET owner_group_id = $2 WHERE id = $1",
            "UPDATE edges SET co_owner_group_id = $2 WHERE id = $1",
            "UPDATE edges SET declared_owner_group_id = $2 WHERE id = $1",
            "UPDATE edges SET declared_owner_group_id = $2, owner_group_id = $2 WHERE id = $1",
            "UPDATE edges SET declared_owner_group_id = $2, source_id = target_id, \
                    target_id = source_id WHERE id = $1",
        ] {
            let (code, msg) = refusal(app_exec(&pool, w.a, sql, edge, w.h).await);
            assert_eq!(code, "42501", "{sql}: {msg}");
            assert!(msg.starts_with("TEN01: "), "{sql}: {msg}");
        }
        assert_eq!(declaration(&pool, edge).await, record);
        assert_eq!(tuple(&pool, edge).await, t(w.g, "group", None));
    }
    let p3 = fixture::seed_public_claim(&pool, w.a, "a third public end").await;
    let sql = "UPDATE edges SET source_id = $2 WHERE id = $1";
    let n = app_exec(&pool, w.a, sql, declared, p3)
        .await
        .expect("a plain re-point");
    assert_eq!(n, 1);
    assert_eq!(declaration(&pool, declared).await, (Some(w.g), None));
    assert_eq!(tuple(&pool, declared).await, t(w.g, "group", None));
}

/// Two owners are what a row can name. A declaration that needs three is
/// refused rather than stored more visible than it was declared.
#[sqlx::test(migrations = "../../migrations")]
async fn a_declaration_one_row_cannot_hold_is_refused(pool: PgPool) {
    let w = world(&pool).await;
    let (k_agent, k) = fixture::seed_agent_with_group(&pool, "agent-k").await;
    let cg = fixture::seed_group_claim(&pool, w.a, w.g, "private to G").await;
    let ch = fixture::seed_group_claim(&pool, w.b, w.h, "private to H").await;
    let _ = k_agent;
    for (label, ends, owner, co) in [
        ("two foreign ends", (cg, ch), k, None),
        (
            "a co-owned declaration, a third group's end",
            (cg, w.p),
            w.h,
            Some(k),
        ),
    ] {
        let (code, msg) = refusal(declare(&pool, ends, owner, co).await);
        assert_eq!(code, "23514", "{label}: {msg}");
        assert!(msg.starts_with("TEN07: "), "{label}: {msg}");
        assert!(!msg.contains(&k.to_string()), "no id in the message: {msg}");
    }
}

/// A plain UPDATE of the visibility, by a member who may write the row, is
/// refused; so is a privileged one that keeps the declaration.
#[sqlx::test(migrations = "../../migrations")]
async fn a_plain_update_does_not_widen_a_declared_edge(pool: PgPool) {
    let w = world(&pool).await;
    let p2 = fixture::seed_public_claim(&pool, w.a, "another public end").await;
    let c = fixture::seed_group_claim(&pool, w.a, w.g, "private to G").await;
    for ends in [(w.p, p2), (c, w.p)] {
        let edge = declare_as(&pool, w.a, ends, w.g, None)
            .await
            .expect("declare");
        let pl = pool.clone();
        let r = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
            stamp(&mut conn, &pl, w.a).await;
            let r = sqlx::query("UPDATE edges SET visibility = 'public' WHERE id = $1")
                .bind(edge)
                .execute(&mut *conn)
                .await;
            (conn, r)
        })
        .await;
        let (code, msg) = refusal(r);
        assert_eq!(code, "42501", "{msg}");
        assert!(msg.starts_with("TEN08: "), "{msg}");

        for (owner, vis, co) in [
            (w.g, "public", None::<Uuid>),
            (WORLD, "public", None),
            (w.h, "group", None),
        ] {
            let (_, msg) = refusal(
                sqlx::query(
                    "UPDATE edges SET owner_group_id = $2, visibility = $3, \
                            co_owner_group_id = $4 WHERE id = $1",
                )
                .bind(edge)
                .bind(owner)
                .bind(vis)
                .bind(co)
                .execute(&pool)
                .await,
            );
            assert!(msg.starts_with("TEN08: "), "{vis} {owner}: {msg}");
        }
        assert_eq!(tuple(&pool, edge).await, t(w.g, "group", None));

        // An UPDATE that touches nothing of the tenancy, and one that NARROWS
        // the edge and declares it (470 asks for that), both pass.
        sqlx::query("UPDATE edges SET properties = '{\"n\": 1}' WHERE id = $1")
            .bind(edge)
            .execute(&pool)
            .await
            .expect("an unrelated update");
        sqlx::query(
            "UPDATE edges SET co_owner_group_id = $2, declared_co_owner_group_id = $2 \
              WHERE id = $1",
        )
        .bind(edge)
        .bind(w.h)
        .execute(&pool)
        .await
        .expect("a narrowing update");
        assert_eq!(tuple(&pool, edge).await, t(w.g, "group", Some(w.h)));
    }
}

/// A declared co-owned edge narrowed by a second endpoint group cannot be put
/// on the endpoint's group alone.
#[sqlx::test(migrations = "../../migrations")]
async fn an_update_cannot_drop_the_declared_group(pool: PgPool) {
    let w = world(&pool).await;
    let c = fixture::seed_group_claim(&pool, w.a, w.g, "private to G").await;
    let edge = declare(&pool, (c, w.p), w.h, None).await.expect("declare");
    assert_eq!(tuple(&pool, edge).await, t(w.g, "group", Some(w.h)));
    let r = sqlx::query("UPDATE edges SET co_owner_group_id = NULL WHERE id = $1")
        .bind(edge)
        .execute(&pool)
        .await;
    let (_, msg) = refusal(r);
    assert!(msg.starts_with("TEN08: "), "{msg}");
}

/// A declaration of two groups needs both: dropping its co-owner is refused.
/// The two owners are compared as a set, so naming them the other way round is
/// not a widening.
#[sqlx::test(migrations = "../../migrations")]
async fn an_update_keeps_both_declared_groups_in_either_order(pool: PgPool) {
    let w = world(&pool).await;
    let (_, k) = fixture::seed_agent_with_group(&pool, "agent-k").await;
    let p2 = fixture::seed_public_claim(&pool, w.a, "another public end").await;
    let edge = declare(&pool, (w.p, p2), w.h, Some(k))
        .await
        .expect("declare");
    let both = t(w.h, "group", Some(k));
    assert_eq!(tuple(&pool, edge).await, both);
    let (code, msg) = refusal(
        sqlx::query("UPDATE edges SET co_owner_group_id = NULL WHERE id = $1")
            .bind(edge)
            .execute(&pool)
            .await,
    );
    assert_eq!(code, "42501", "{msg}");
    assert!(msg.starts_with("TEN08: "), "{msg}");
    assert_eq!(tuple(&pool, edge).await, both);

    for (owner, co) in [(k, w.h), (w.h, k)] {
        sqlx::query("UPDATE edges SET owner_group_id = $2, co_owner_group_id = $3 WHERE id = $1")
            .bind(edge)
            .bind(owner)
            .bind(co)
            .execute(&pool)
            .await
            .expect("the same two groups");
        assert_eq!(tuple(&pool, edge).await, t(owner, "group", Some(co)));
    }
}

/// The record is not a column to write, even on a privileged session: a
/// re-point that binds one keeps the INSERT's, and a declaration changed under
/// a tuple that does not name it is refused.
#[sqlx::test(migrations = "../../migrations")]
async fn a_privileged_update_does_not_rewrite_the_record(pool: PgPool) {
    let w = world(&pool).await;
    let p2 = fixture::seed_public_claim(&pool, w.a, "another public end").await;
    let c = fixture::seed_group_claim(&pool, w.a, w.g, "private to G").await;
    let edge = declare(&pool, (c, w.p), w.g, None).await.expect("declare");
    for column in ["declared_owner_group_id", "declared_co_owner_group_id"] {
        let (_, msg) = refusal(
            sqlx::query(&format!("UPDATE edges SET {column} = $2 WHERE id = $1"))
                .bind(edge)
                .bind(w.h)
                .execute(&pool)
                .await,
        );
        assert!(msg.starts_with("TEN08: "), "{column}: {msg}");
        for source in [p2, c] {
            for value in [Some(w.h), None] {
                sqlx::query(&format!(
                    "UPDATE edges SET source_id = $3, {column} = $2 WHERE id = $1"
                ))
                .bind(edge)
                .bind(value)
                .bind(source)
                .execute(&pool)
                .await
                .expect("a re-point");
                assert_eq!(declaration(&pool, edge).await, (Some(w.g), None));
                assert_eq!(tuple(&pool, edge).await, t(w.g, "group", None));
            }
        }
    }
}

/// The re-meets keep honouring a declaration made on a private endpoint: a
/// re-tenant, the privatization re-meet, and a re-point.
#[sqlx::test(migrations = "../../migrations")]
async fn every_re_meet_keeps_the_declaration(pool: PgPool) {
    let w = world(&pool).await;
    let c = fixture::seed_group_claim(&pool, w.a, w.g, "private to G").await;
    let edge = declare(&pool, (c, w.p), w.g, None).await.expect("declare");

    re_tenant(&pool, &[c], w.h).await;
    assert_eq!(tuple(&pool, edge).await, t(w.g, "group", Some(w.h)));
    let mut tx = pool.begin().await.expect("begin");
    PrivatizationRepository::recompute_boundary_meet_conn(&mut tx, &[c])
        .await
        .expect("re-meet");
    tx.commit().await.expect("commit");
    assert_eq!(tuple(&pool, edge).await, t(w.g, "group", Some(w.h)));

    let p2 = fixture::seed_public_claim(&pool, w.a, "another public end").await;
    sqlx::query("UPDATE edges SET source_id = $2 WHERE id = $1")
        .bind(edge)
        .bind(p2)
        .execute(&pool)
        .await
        .expect("re-point onto a public claim");
    assert_eq!(declaration(&pool, edge).await, (Some(w.g), None));
    assert!(!reads(&pool, &[], edge).await);
    assert!(!reads(&pool, &[w.h], edge).await);
}

/// CONTROL: an edge nobody declared has no record and follows its endpoint in
/// both directions, and a plain UPDATE of it is not this guard's business.
#[sqlx::test(migrations = "../../migrations")]
async fn an_undeclared_edge_follows_its_endpoints(pool: PgPool) {
    let w = world(&pool).await;
    let c = fixture::seed_group_claim(&pool, w.a, w.g, "private to G").await;
    let edge = fixture::seed_edge(&pool, c, w.p).await;
    assert_eq!(declaration(&pool, edge).await, (None, None));
    assert_eq!(tuple(&pool, edge).await, t(w.g, "group", None));

    publicize(&pool, w.a, c).await;
    assert_eq!(tuple(&pool, edge).await.1, "public", "widened with its end");
    assert!(reads(&pool, &[], edge).await);

    re_tenant(&pool, &[c], w.h).await;
    assert_eq!(tuple(&pool, edge).await, t(w.h, "group", None));
    sqlx::query("UPDATE edges SET visibility = 'public' WHERE id = $1")
        .bind(edge)
        .execute(&pool)
        .await
        .expect("an undeclared edge is not guarded");
}

/// The recorded columns are the trigger's, never the caller's: bound without a
/// private tuple they record nothing, and beside one they are overwritten.
#[sqlx::test(migrations = "../../migrations")]
async fn a_caller_cannot_forge_the_record(pool: PgPool) {
    let w = world(&pool).await;
    let c = fixture::seed_group_claim(&pool, w.a, w.g, "private to G").await;
    for source in [c, w.p] {
        let p2 = fixture::seed_public_claim(&pool, w.a, &format!("end for {source}")).await;
        let e: Uuid = sqlx::query_scalar(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                                declared_owner_group_id, declared_co_owner_group_id) \
             VALUES ($1, 'claim', $2, 'claim', 'supports', $3, $4) RETURNING id",
        )
        .bind(source)
        .bind(p2)
        .bind(w.h)
        .bind(w.g)
        .fetch_one(&pool)
        .await
        .expect("insert");
        assert_eq!(declaration(&pool, e).await, (None, None));
        let e: Uuid = sqlx::query_scalar(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                                visibility, owner_group_id, \
                                declared_owner_group_id, declared_co_owner_group_id) \
             VALUES ($1, 'claim', $2, 'claim', 'refines', 'group', $3, $4, NULL) RETURNING id",
        )
        .bind(source)
        .bind(p2)
        .bind(w.g)
        .bind(w.h)
        .fetch_one(&pool)
        .await
        .expect("insert");
        assert_eq!(declaration(&pool, e).await, (Some(w.g), None));
    }
}

/// A 'group' tuple naming the world names no group: nothing is declared, and
/// the endpoints decide.
#[sqlx::test(migrations = "../../migrations")]
async fn the_world_is_not_a_declared_owner(pool: PgPool) {
    let w = world(&pool).await;
    let c = fixture::seed_group_claim(&pool, w.a, w.g, "private to G").await;
    let edge = declare(&pool, (c, w.p), WORLD, None).await.expect("insert");
    assert_eq!(declaration(&pool, edge).await, (None, None));
    assert_eq!(tuple(&pool, edge).await, t(w.g, "group", None));
}

fn repo_file(path: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(path),
    )
    .unwrap_or_else(|e| panic!("read {path}: {e}"))
}

/// The md5 of 260's body, and the triggers, functions and policies of 450.
async fn objects(pool: &PgPool) -> (String, Vec<String>, Vec<String>, Vec<String>) {
    let md5 = sqlx::query_scalar(
        "SELECT md5(prosrc) || ' ' || pg_get_userbyid(proowner) || ' ' \
                || has_function_privilege('public', oid, 'EXECUTE') \
           FROM pg_proc WHERE oid = 'public.epigraph_edges_record_declaration()'::regprocedure",
    )
    .fetch_one(pool)
    .await
    .expect("the record function");
    let triggers = sqlx::query_scalar(
        "SELECT tgname::text FROM pg_trigger \
          WHERE tgrelid = 'public.edges'::regclass AND NOT tgisinternal ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("triggers");
    let functions = sqlx::query_scalar(
        "SELECT proname::text FROM pg_proc WHERE proname IN ('epigraph_edge_tenancy_by_ids', \
            'epigraph_edges_capture_declaration', 'epigraph_edges_declared_guard') ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("functions");
    let policies: Vec<String> = sqlx::query_scalar(
        "SELECT policyname::text FROM pg_policies \
          WHERE schemaname = 'public' AND tablename = 'edges' ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("policies");
    (md5, triggers, functions, policies)
}

/// `docs/runbooks/450-undo.sql` puts 260's body back and drops what 450 added,
/// twice over; recorded declarations stay, and 450 re-applies. It is refused
/// while 470, whose triggers rely on 450's guard, is applied, and while 538 is
/// (`event_log_row_security_538.rs`).
#[sqlx::test(migrations = "../../migrations")]
async fn the_450_undo_restores_260s_record_and_450_re_applies(pool: PgPool) {
    let w = world(&pool).await;
    let c = fixture::seed_group_claim(&pool, w.a, w.g, "private to G").await;
    let edge = declare(&pool, (c, w.p), w.g, None).await.expect("declare");
    let undo = repo_file("docs/runbooks/450-undo.sql");
    sqlx::raw_sql(&repo_file("docs/runbooks/538-undo.sql"))
        .execute(&pool)
        .await
        .expect("538's undo");
    let mut conn = pool.acquire().await.expect("acquire");
    let e = sqlx::raw_sql(&undo)
        .execute(&mut *conn)
        .await
        .expect_err("470 first");
    assert!(e.to_string().contains("470-undo.sql first"), "{e}");
    sqlx::raw_sql("ROLLBACK")
        .execute(&mut *conn)
        .await
        .expect("rollback");
    drop(conn);
    for later in [
        "570", "569", "546", "545", "544", "517", "516", "503", "494", "554", "484", "479", "476",
        "475", "472", "470",
    ] {
        sqlx::raw_sql(&repo_file(&format!("docs/runbooks/{later}-undo.sql")))
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("{later}'s undo: {e}"));
    }
    let at_450 = objects(&pool).await;
    assert_eq!(at_450.2.len(), 3, "CALIBRATION: {at_450:?}");

    for _ in 0..2 {
        sqlx::raw_sql(&undo).execute(&pool).await.expect("the undo");
        let (md5, triggers, functions, policies) = objects(&pool).await;
        assert!(
            md5.starts_with("8310ef58797fcf7412743ba9aa61fb0b epigraph_maintenance f"),
            "260's body, owner and ACL: {md5}"
        );
        assert!(functions.is_empty(), "{functions:?}");
        let gone: Vec<_> = at_450.1.iter().filter(|x| !triggers.contains(x)).collect();
        assert_eq!(
            gone,
            ["edges_declaration_capture", "edges_tenancy_declared_guard"]
        );
        let gone: Vec<_> = at_450.3.iter().filter(|x| !policies.contains(x)).collect();
        assert_eq!(gone, ["edges_declared_by_a_writer"]);
    }
    assert_eq!(declaration(&pool, edge).await, (Some(w.g), None));

    let mut tx = pool.begin().await.expect("begin");
    sqlx::raw_sql(&repo_file(
        "migrations/450_edge_event_and_declaration_privacy.sql",
    ))
    .execute(&mut *tx)
    .await
    .expect("450 re-applies");
    tx.commit().await.expect("commit");
    assert_eq!(objects(&pool).await, at_450);
}
