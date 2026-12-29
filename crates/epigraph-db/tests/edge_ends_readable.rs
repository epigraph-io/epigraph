//! An edge is read only by a viewer who can read the edge AND both of its
//! ends, whatever tenancy the edge row itself carries.
//!
//! # The instrument
//!
//! `#[sqlx::test]` hands out a SUPERUSER pool, which bypasses row security, so
//! the predicate `Viewer::splice` renders is the only control here. Every edge
//! is public and written with triggers off, so nothing but the end checks can
//! hide it. One test repeats the reads on the application role, and
//! `epigraph-api/tests/edge_ends_readable_http.rs` covers the handlers.
//!
//! # One type at a time
//!
//! Each entity type is read from its own table, so each gets its own row the
//! viewer cannot read, one private to the viewer's own group and one public,
//! at either end of the edge.

mod viewer_fixture;

use std::collections::BTreeSet;

use epigraph_db::visibility::Viewer;
use epigraph_db::{EdgeEnd, EdgeRepository, EdgeRow, IncidentEdges, ScopedPool, SessionGucMode};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;
use viewer_fixture::{
    bypass, database_url_for, seed_agent_with_group, seed_public_claim, world_group,
};

/// `(type, insert)`: `$1` the row's id, `$2` a claim, `$3` an agent, `$4` and
/// `$5` the row's visibility and owner group.
const NODES: &[(&str, &str)] = &[
    (
        "claim",
        "INSERT INTO claims (id, content, content_hash, agent_id, visibility, owner_group_id) \
         SELECT $1, $1::text, sha256($1::text::bytea), $3, $4, $5 WHERE $2::uuid IS NOT NULL",
    ),
    (
        "evidence",
        "INSERT INTO evidence (id, claim_id, evidence_type, content_hash, visibility, owner_group_id) \
         SELECT $1, $2, 'document', sha256($1::text::bytea), $4, $5 WHERE $3::uuid IS NOT NULL",
    ),
    (
        "trace",
        "INSERT INTO reasoning_traces (id, claim_id, reasoning_type, confidence, explanation, visibility, owner_group_id) \
         SELECT $1, $2, 'deductive', 0.5, 'x', $4, $5 WHERE $3::uuid IS NOT NULL",
    ),
    (
        "paper",
        "INSERT INTO papers (id, doi, visibility, owner_group_id) \
         SELECT $1, $1::text, $4, $5 WHERE num_nulls($2::uuid, $3::uuid) = 0",
    ),
    (
        "workflow",
        "INSERT INTO workflows (id, canonical_name, goal, visibility, owner_group_id) \
         SELECT $1, $1::text, 'g', $4, $5 WHERE num_nulls($2::uuid, $3::uuid) = 0",
    ),
    (
        "frame",
        "INSERT INTO frames (id, name, hypotheses, visibility, owner_group_id) \
         SELECT $1, $1::text, ARRAY['a','b'], $4, $5 WHERE num_nulls($2::uuid, $3::uuid) = 0",
    ),
    (
        "context",
        "INSERT INTO contexts (id, name, context_type, visibility, owner_group_id) \
         SELECT $1, $1::text, 'domain', $4, $5 WHERE num_nulls($2::uuid, $3::uuid) = 0",
    ),
    (
        "perspective",
        "INSERT INTO perspectives (id, name, visibility, owner_group_id) \
         SELECT $1, $1::text, $4, $5 WHERE num_nulls($2::uuid, $3::uuid) = 0",
    ),
    (
        "community",
        "INSERT INTO communities (id, name, visibility, owner_group_id) \
         SELECT $1, $1::text, $4, $5 WHERE num_nulls($2::uuid, $3::uuid) = 0",
    ),
    (
        "experiment",
        "INSERT INTO experiments (id, hypothesis_id, created_by, visibility, owner_group_id) VALUES ($1, $2, $3, $4, $5)",
    ),
    (
        "experiment_result",
        "INSERT INTO experiment_results (id, experiment_id, data_source, visibility, owner_group_id) \
         SELECT $1, $2, 'manual', $4, $5 WHERE $3::uuid IS NOT NULL",
    ),
    (
        "analysis",
        "INSERT INTO analyses (id, analysis_type, method_description, agent_id, visibility, owner_group_id) \
         SELECT $1, 't', 'm', $3, $4, $5 WHERE $2::uuid IS NOT NULL",
    ),
    (
        "agent",
        "INSERT INTO agents (id, public_key, key_kind) \
         SELECT $1, sha256($1::text::bytea), 'seed-derived' WHERE num_nulls($2::uuid, $3::uuid, $4::text, $5::uuid) = 0",
    ),
];

struct Cast {
    viewer: Viewer,
    agent: Uuid,
    mine: Uuid,
    theirs: Uuid,
    world: Uuid,
    hub: Uuid,
}

async fn cast(pool: &PgPool) -> Cast {
    let (agent, mine) = seed_agent_with_group(pool, "eer-mine").await;
    let (_, theirs) = seed_agent_with_group(pool, "eer-theirs").await;
    Cast {
        viewer: Viewer::resolve(pool, agent).await.expect("resolve"),
        agent,
        mine,
        theirs,
        world: world_group(pool).await,
        hub: seed_public_claim(pool, agent, "eer hub").await,
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Who {
    Public,
    Mine,
    Theirs,
}

impl Cast {
    /// A `kind` row readable by `who`, written with triggers off so that no
    /// inheritance rule restamps it, and read back.
    async fn node(&self, pool: &PgPool, kind: &str, who: Who) -> Uuid {
        let (_, insert) = NODES
            .iter()
            .find(|(k, _)| *k == kind)
            .unwrap_or_else(|| panic!("no fixture row for entity type {kind}"));
        let id = Uuid::new_v4();
        let mut tx = pool.begin().await.expect("begin");
        sqlx::query("SET LOCAL session_replication_role = replica")
            .execute(&mut *tx)
            .await
            .expect("triggers off");
        let (visibility, group) = match who {
            Who::Public => ("public", self.world),
            Who::Mine => ("group", self.mine),
            Who::Theirs => ("group", self.theirs),
        };
        let made = sqlx::query(insert)
            .bind(id)
            .bind(self.hub)
            .bind(self.agent)
            .bind(visibility)
            .bind(group)
            .execute(&mut *tx)
            .await
            .unwrap_or_else(|e| panic!("seed {kind}: {e}"));
        assert_eq!(made.rows_affected(), 1, "seed {kind}");
        // An agent has no visibility of its own: a scope, or none.
        if kind == "agent" && who != Who::Public {
            sqlx::query(
                "UPDATE agents SET scope_group_id = $2, \
                        scoped_name_key = sha256($1::text::bytea) WHERE id = $1",
            )
            .bind(id)
            .bind(group)
            .execute(&mut *tx)
            .await
            .expect("scope the agent");
        }
        tx.commit().await.expect("commit");
        id
    }

    /// A public edge, written with triggers off; `retired` closes its window.
    async fn edge(
        &self,
        pool: &PgPool,
        source: (Uuid, &str),
        target: (Uuid, &str),
        retired: bool,
    ) -> Uuid {
        let id = Uuid::new_v4();
        let mut tx = pool.begin().await.expect("begin");
        sqlx::query("SET LOCAL session_replication_role = replica")
            .execute(&mut *tx)
            .await
            .expect("triggers off");
        sqlx::query(
            "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship, \
                                visibility, owner_group_id, valid_to) \
             VALUES ($1, $2, $3, $4, $5, 'relates_to', 'public', $6, \
                     CASE WHEN $7 THEN now() - interval '1 hour' END)",
        )
        .bind(id)
        .bind(source.0)
        .bind(source.1)
        .bind(target.0)
        .bind(target.1)
        .bind(self.world)
        .bind(retired)
        .execute(&mut *tx)
        .await
        .expect("seed edge");
        tx.commit().await.expect("commit");
        id
    }
}

fn ids(rows: Vec<EdgeRow>) -> BTreeSet<Uuid> {
    rows.into_iter().map(|r| r.id).collect()
}

/// Which of the edge reads show `edge` between `(source, target)`, by name.
/// Each is asked in the way that can only miss the edge if it hides it.
async fn shown_by(
    conn: &mut PgConnection,
    viewer: &Viewer,
    edge: Uuid,
    source: (Uuid, &str),
    target: (Uuid, &str),
) -> Vec<&'static str> {
    let mut by = Vec::new();
    let listed = EdgeRepository::list_filtered(
        &mut *conn,
        viewer,
        Some(source.0),
        Some(target.0),
        None,
        None,
        None,
        10,
    )
    .await
    .expect("list_filtered");
    if ids(listed).contains(&edge) {
        by.push("list_filtered");
    }
    if ids(EdgeRepository::list_all(&mut *conn, viewer, 10_000)
        .await
        .expect("list_all"))
    .contains(&edge)
    {
        by.push("list_all");
    }
    if EdgeRepository::get_visible(&mut *conn, viewer, edge)
        .await
        .expect("get_visible")
        .is_some()
    {
        by.push("get_visible");
    }
    if EdgeRepository::visible_to(&mut *conn, viewer, edge)
        .await
        .expect("visible_to")
    {
        by.push("visible_to");
    }
    if EdgeRepository::refusal_for(&mut *conn, viewer, edge)
        .await
        .expect("refusal_for")
        .is_some()
    {
        by.push("refusal_for");
    }
    for (name, node, end) in [
        ("incident_page(source)", source, EdgeEnd::Source),
        ("incident_page(target)", target, EdgeEnd::Target),
    ] {
        let of = IncidentEdges {
            node_id: node.0,
            node_type: node.1,
            end,
            relationship: None,
        };
        let page = EdgeRepository::incident_page(&mut *conn, viewer, &of, None, 1000)
            .await
            .expect("incident_page");
        if ids(page).contains(&edge) {
            by.push(name);
        }
    }
    by
}

const EVERY_READ: [&str; 7] = [
    "list_filtered",
    "list_all",
    "get_visible",
    "visible_to",
    "refusal_for",
    "incident_page(source)",
    "incident_page(target)",
];

/// For every entity type with a tenancy of its own, at either end: a public
/// edge onto a row of another group is read by nobody outside it, and one onto
/// a public row or a row of the viewer's group is read as before. `conn` reads.
async fn check_every_type(pool: &PgPool, c: &Cast, conn: &mut PgConnection) {
    let hub = (c.hub, "claim");
    let mut wrong = Vec::new();
    for (kind, _) in NODES {
        for who in [Who::Theirs, Who::Mine, Who::Public] {
            let node = (c.node(pool, kind, who).await, *kind);
            for (source, target) in [(node, hub), (hub, node)] {
                let edge = c.edge(pool, source, target, false).await;
                let by = shown_by(&mut *conn, &c.viewer, edge, source, target).await;
                let want: &[&str] = if who == Who::Theirs { &[] } else { &EVERY_READ };
                if by != want {
                    wrong.push(format!(
                        "{} -> {} ({who:?} {kind}): shown by {by:?}",
                        source.1, target.1
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// On the harness's superuser, where only the reads' own checks can hide.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_is_shown_only_when_both_ends_are_readable(pool: PgPool) {
    let c = cast(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    check_every_type(&pool, &c, &mut conn).await;
}

/// On the application role, whose grants and row policies the end checks read
/// through: no type's readable row is lost to them.
#[sqlx::test(migrations = "../../migrations")]
async fn the_application_role_is_shown_the_same_edges(pool: PgPool) {
    let c = cast(&pool).await;
    let url = database_url_for(&pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let mut read = scoped.read_as(&c.viewer).await.expect("read_as");
    check_every_type(&pool, &c, &mut read).await;
}

/// A page of edges is not JIT-compiled: its estimated cost counts every arm of
/// the end checks and says nothing about the time it takes. A `ScopedPool`
/// session keeps JIT off, also after its connection was released and reused.
#[sqlx::test(migrations = "../../migrations")]
async fn a_scoped_pool_session_runs_with_jit_off(pool: PgPool) {
    sqlx::query(
        "DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET jit = on', current_database()); END $$",
    )
    .execute(&pool)
    .await
    .expect("JIT on by default in this database");
    let url = database_url_for(&pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let c = cast(&pool).await;
    for checkout in 0..2 {
        let mut conn = scoped.read_as(&c.viewer).await.expect("read_as");
        let jit: String = sqlx::query_scalar("SHOW jit")
            .fetch_one(&mut *conn)
            .await
            .expect("SHOW jit");
        assert_eq!(jit, "off", "checkout {checkout}");
    }
}

/// The types above are the ones the database gives a tenancy: every type
/// `epigraph_node_tenancy` reads, and `trace`, whose table carries the columns.
/// A type added there needs an arm in the edge reads and a row in `NODES`.
#[sqlx::test(migrations = "../../migrations")]
async fn every_type_with_a_tenancy_has_a_row_here(pool: PgPool) {
    let body: String = sqlx::query_scalar(
        "SELECT prosrc FROM pg_proc WHERE oid = 'public.epigraph_node_tenancy(uuid,text)'::regprocedure",
    )
    .fetch_one(&pool)
    .await
    .expect("read the function");
    let mut want: BTreeSet<String> = body
        .split("p_type = '")
        .skip(1)
        .filter_map(|s| s.split('\'').next().map(str::to_string))
        .collect();
    assert!(want.contains("claim"), "CALIBRATION: parsed {want:?}");
    want.insert("trace".to_string());
    let have: BTreeSet<String> = NODES.iter().map(|(k, _)| (*k).to_string()).collect();
    assert_eq!(have, want);
}

/// A type with no tenancy of its own hides nothing, and an edge onto a row
/// that is gone is not shown: nobody can read that end.
#[sqlx::test(migrations = "../../migrations")]
async fn an_untenanted_end_is_readable_and_a_missing_one_is_not(pool: PgPool) {
    let c = cast(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let hub = (c.hub, "claim");
    let span = (Uuid::new_v4(), "span");
    let e = c.edge(&pool, hub, span, false).await;
    assert_eq!(
        shown_by(&mut conn, &c.viewer, e, hub, span).await,
        EVERY_READ,
        "an end of an untenanted type"
    );
    let gone = (Uuid::new_v4(), "claim");
    let e = c.edge(&pool, hub, gone, false).await;
    assert_eq!(
        shown_by(&mut conn, &c.viewer, e, hub, gone).await,
        Vec::<&str>::new(),
        "an end with no row"
    );
}

/// Every entity type an edge may name is accounted for: it has a rule (a row in
/// `NODES`, or `event`), or its ends are readable by everyone for the reason
/// here. A type that is registered later fails this until it is placed.
#[sqlx::test(migrations = "../../migrations")]
async fn every_registered_type_has_a_rule_or_a_reason(pool: PgPool) {
    const NO_RULE: &[(&str, &str)] = &[
        ("activity", "no owner in its table"),
        ("entity", "no owner in its table"),
        ("method", "no owner in its table"),
        ("source_artifact", "no owner in its table"),
        ("span", "no owner in its table"),
        ("task", "no owner in its table"),
        ("node", "no table"),
        ("coalition", "no table in this schema"),
        ("propaganda_technique", "no table in this schema"),
        ("synthesis", "no table in this schema"),
    ];
    let registered: BTreeSet<String> = sqlx::query_scalar("SELECT type_name FROM entity_types")
        .fetch_all(&pool)
        .await
        .expect("entity_types")
        .into_iter()
        .collect();
    let placed: BTreeSet<String> = NODES
        .iter()
        .map(|(kind, _)| *kind)
        .chain(NO_RULE.iter().map(|(kind, _)| *kind))
        .map(str::to_string)
        .chain(["event".to_string()])
        .collect();
    assert_eq!(registered, placed);
}

/// An event has no tenancy columns: the application role reads it by its row
/// policy (migration 538), and an edge onto it follows.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_onto_an_event_follows_the_events_own_policy(pool: PgPool) {
    let c = cast(&pool).await;
    let theirs = c.node(&pool, "claim", Who::Theirs).await;
    let url = database_url_for(&pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let mut read = scoped.read_as(&c.viewer).await.expect("read_as");
    let hub = (c.hub, "claim");
    for (about, want) in [(c.hub, EVERY_READ.to_vec()), (theirs, vec![])] {
        let event: Uuid = sqlx::query_scalar(
            "INSERT INTO events (event_type, payload, graph_version) \
             VALUES ('eer.test', jsonb_build_object('claim_id', $1::uuid), \
                     (SELECT COALESCE(max(graph_version), 0) + 1 FROM events)) RETURNING id",
        )
        .bind(about)
        .fetch_one(&pool)
        .await
        .expect("seed event");
        let event = (event, "event");
        for (source, target) in [(event, hub), (hub, event)] {
            let e = c.edge(&pool, source, target, false).await;
            assert_eq!(
                shown_by(&mut read, &c.viewer, e, source, target).await,
                want,
                "{} -> {}",
                source.1,
                target.1
            );
        }
        let types = EdgeRepository::endpoint_types(&mut *read, &c.viewer, event.0)
            .await
            .expect("types");
        assert_eq!(types.is_empty(), want.is_empty(), "{types:?}");
    }
}

/// `n` public edges between the hub and new claims, `hidden(i)` of them onto
/// another group's claim. Edge `i` is the `i`-th newest by `created_at` and the
/// `i`-th oldest by `valid_from`, three to an instant of each. Returns
/// `(edge, readable)` by `i`.
async fn fan(
    pool: &PgPool,
    c: &Cast,
    end: EdgeEnd,
    n: usize,
    hidden: impl Fn(usize) -> bool,
) -> Vec<(Uuid, bool)> {
    let edges: Vec<(Uuid, bool)> = (0..n).map(|i| (Uuid::new_v4(), !hidden(i))).collect();
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("triggers off");
    sqlx::query(
        "WITH far AS ( \
             INSERT INTO claims (id, content, content_hash, agent_id, visibility, owner_group_id) \
             SELECT id, id::text, sha256(id::text::bytea), $3, \
                    CASE WHEN readable THEN 'public' ELSE 'group' END, \
                    CASE WHEN readable THEN $4::uuid ELSE $5 END \
               FROM unnest($1::uuid[], $2::bool[]) AS x(id, readable)) \
         INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship, \
                            visibility, owner_group_id, created_at, valid_from) \
         SELECT id, CASE WHEN $6 THEN $7 ELSE id END, 'claim', \
                CASE WHEN $6 THEN id ELSE $7 END, 'claim', 'relates_to', 'public', $4, \
                now() - (i - 1) / 3 * interval '1 second', \
                now() - interval '1 day' + (i - 1) / 3 * interval '1 second' \
           FROM unnest($1::uuid[]) WITH ORDINALITY AS x(id, i)",
    )
    .bind(edges.iter().map(|e| e.0).collect::<Vec<_>>())
    .bind(edges.iter().map(|e| e.1).collect::<Vec<_>>())
    .bind(c.agent)
    .bind(c.world)
    .bind(c.theirs)
    .bind(matches!(end, EdgeEnd::Source))
    .bind(c.hub)
    .execute(&mut *tx)
    .await
    .expect("seed fan");
    tx.commit().await.expect("commit");
    edges
}

/// Makes the edge `id` private to the other group, whatever its ends are; with
/// triggers off. With `beside` it also takes that edge's place in either order.
async fn make_theirs(pool: &PgPool, c: &Cast, id: Uuid, beside: Option<Uuid>) {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("triggers off");
    let made = sqlx::query(
        "UPDATE edges e SET visibility = 'group', owner_group_id = $2, \
                created_at = b.created_at, valid_from = b.valid_from \
           FROM edges b WHERE e.id = $1 AND b.id = COALESCE($3, $1)",
    )
    .bind(id)
    .bind(c.theirs)
    .bind(beside)
    .execute(&mut *tx)
    .await
    .expect("make the edge private");
    assert_eq!(made.rows_affected(), 1);
    tx.commit().await.expect("commit");
}

/// The readable edges of a [`fan`] in the order `instant` gives them, ties by id.
fn in_order(edges: &[(Uuid, bool)], instant: impl Fn(usize) -> usize) -> Vec<Uuid> {
    let mut keyed: Vec<(usize, Uuid)> = edges
        .iter()
        .enumerate()
        .filter(|(_, (_, readable))| *readable)
        .map(|(i, (id, _))| (instant(i / 3), *id))
        .collect();
    keyed.sort();
    keyed.into_iter().map(|(_, id)| id).collect()
}

/// A page is full and in order whatever share of the edges the viewer may not
/// be shown: an unreadable end takes no place on it. In the first fan the first
/// 200 edges of either order are hidden, so nothing near the start of a read can
/// fill a page; in the second one edge in ten is. Among the readable edges of
/// each is another group's private edge between two public claims: no page has it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_page_is_full_and_in_order_past_edges_that_are_not_shown(pool: PgPool) {
    for (n, most) in [(460, true), (300, false)] {
        for end in [EdgeEnd::Source, EdgeEnd::Target] {
            // A hub, and a graph, of its own.
            sqlx::query("DELETE FROM edges")
                .execute(&pool)
                .await
                .expect("clear");
            let mut c = cast(&pool).await;
            c.hub = seed_public_claim(&pool, c.agent, &format!("eer fan {n} {end:?}")).await;
            let edges = fan(&pool, &c, end, n, |i| {
                if most {
                    !(200..260).contains(&i) || i % 3 == 1
                } else {
                    i % 10 == 0
                }
            })
            .await;
            let open = c.node(&pool, "claim", Who::Public).await;
            let (from, to) = match end {
                EdgeEnd::Source => (c.hub, open),
                EdgeEnd::Target => (open, c.hub),
            };
            let private = c.edge(&pool, (from, "claim"), (to, "claim"), false).await;
            let beside = edges.iter().filter(|(_, readable)| *readable).nth(20);
            make_theirs(&pool, &c, private, beside.map(|(id, _)| *id)).await;
            let newest_created = in_order(&edges, |k| k);
            let newest_valid = in_order(&edges, |k| n - k);
            let mut conn = pool.acquire().await.expect("acquire");
            let (source, target) = match end {
                EdgeEnd::Source => (Some(c.hub), None),
                EdgeEnd::Target => (None, Some(c.hub)),
            };
            for limit in [1, 10, 39, 40, 41, 270, 1000] {
                let cut = |all: &[Uuid]| all[..limit.min(all.len())].to_vec();
                let ids = |rows: Vec<EdgeRow>| rows.iter().map(|r| r.id).collect::<Vec<_>>();
                let of = IncidentEdges {
                    node_id: c.hub,
                    node_type: "claim",
                    end,
                    relationship: None,
                };
                let limit_sql = limit as i64;
                let page =
                    EdgeRepository::incident_page(&mut conn, &c.viewer, &of, None, limit_sql)
                        .await
                        .expect("incident_page");
                assert_eq!(ids(page), cut(&newest_created), "incident_page {n} {limit}");
                let page = EdgeRepository::list_filtered(
                    &mut conn, &c.viewer, source, target, None, None, None, limit_sql,
                )
                .await
                .expect("list_filtered");
                assert_eq!(ids(page), cut(&newest_valid), "list_filtered {n} {limit}");
                let page = EdgeRepository::list_all(&mut conn, &c.viewer, limit_sql)
                    .await
                    .expect("list_all");
                assert_eq!(ids(page), cut(&newest_created), "list_all {n} {limit}");
            }
        }
    }
}

/// Gives the edge `id` an owner, and with a `co_owner` makes it private to the
/// two groups; with triggers off, so that an end may be gone.
async fn own_edge(pool: &PgPool, id: Uuid, owner: Uuid, co_owner: Option<Uuid>) {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .expect("triggers off");
    sqlx::query(
        "UPDATE edges SET owner_group_id = $2, co_owner_group_id = $3, \
                visibility = CASE WHEN $3::uuid IS NULL THEN 'public' ELSE 'group' END \
         WHERE id = $1",
    )
    .bind(id)
    .bind(owner)
    .bind(co_owner)
    .execute(&mut *tx)
    .await
    .expect("give the edge an owner");
    tx.commit().await.expect("commit");
}

/// An owner may name its own edge in a change also when it cannot read an end:
/// one that is gone and one that is hidden alike. Nobody else may: not a reader
/// of the owner's group, and not another writer.
#[sqlx::test(migrations = "../../migrations")]
async fn an_edge_with_an_unreadable_end_may_be_changed_by_its_owner_only(pool: PgPool) {
    let c = cast(&pool).await;
    let (stranger, _) = seed_agent_with_group(&pool, "eer-stranger").await;
    let stranger = Viewer::resolve(&pool, stranger).await.expect("resolve");
    let reader = seed_agent_with_group(&pool, "eer-reader").await.0;
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'reader')",
    )
    .bind(c.mine)
    .bind(reader)
    .execute(&pool)
    .await
    .expect("a reader of the owner's group");
    let reader = Viewer::resolve(&pool, reader).await.expect("resolve");
    let mut conn = pool.acquire().await.expect("acquire");
    let hub = (c.hub, "claim");
    let hidden = (c.node(&pool, "claim", Who::Theirs).await, "claim");
    let public = (c.node(&pool, "claim", Who::Public).await, "claim");
    let gone = (Uuid::new_v4(), "claim");
    for (far, everyone) in [(hidden, false), (gone, false), (public, true)] {
        for owner in [c.mine, c.world] {
            let e = c.edge(&pool, hub, far, false).await;
            own_edge(&pool, e, owner, None).await;
            let own = owner == c.mine;
            for (who, viewer, want) in [
                ("owner", &c.viewer, own || everyone),
                ("reader", &reader, everyone),
                ("stranger", &stranger, everyone),
            ] {
                assert_eq!(
                    EdgeRepository::may_be_changed_by(&mut conn, viewer, e)
                        .await
                        .expect("may_be_changed_by"),
                    want,
                    "{who}, {far:?}, {owner}"
                );
            }
        }
    }
    // The edge's own tenancy still decides first: one of two groups is readable
    // to a member of both only. Such a member writes for either.
    let e = c.edge(&pool, hub, gone, false).await;
    own_edge(&pool, e, c.theirs, Some(c.mine)).await;
    let may = EdgeRepository::may_be_changed_by(&mut conn, &c.viewer, e).await;
    assert!(!may.expect("one group"), "a member of one");
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'reader')",
    )
    .bind(c.theirs)
    .bind(c.agent)
    .execute(&pool)
    .await
    .expect("the co-owner's writer also reads the owner's group");
    let both = Viewer::resolve(&pool, c.agent).await.expect("resolve");
    let may = EdgeRepository::may_be_changed_by(&mut conn, &both, e).await;
    assert!(may.expect("both groups"), "a writer of the co-owner");
}

/// The two answers `get_neighborhood` gives beside its page follow the same
/// rule: the count of retired edges, and the node's types.
#[sqlx::test(migrations = "../../migrations")]
async fn the_retired_count_and_the_node_types_follow_the_ends(pool: PgPool) {
    let c = cast(&pool).await;
    let hub = (c.hub, "claim");
    let theirs = (c.node(&pool, "paper", Who::Theirs).await, "paper");
    let mine = (c.node(&pool, "paper", Who::Mine).await, "paper");
    let now = EdgeRepository::db_now(&pool).await.expect("db_now");
    for (end, edges) in [
        (EdgeEnd::Source, [(hub, theirs), (hub, mine)]),
        (EdgeEnd::Target, [(theirs, hub), (mine, hub)]),
    ] {
        for (source, target) in edges {
            c.edge(&pool, source, target, true).await;
        }
        let of = IncidentEdges {
            node_id: c.hub,
            node_type: "claim",
            end,
            relationship: None,
        };
        assert_eq!(
            EdgeRepository::count_retired_incident(&pool, &c.viewer, &of, now)
                .await
                .expect("count_retired_incident"),
            1,
            "{end:?}: only the edge whose other end is readable"
        );
        // Asked about the far node: its edges onto the hub count only when the
        // viewer can read that node itself.
        let end = match end {
            EdgeEnd::Source => EdgeEnd::Target,
            EdgeEnd::Target => EdgeEnd::Source,
        };
        for (node, want) in [(theirs, 0), (mine, 1)] {
            let of = IncidentEdges {
                node_id: node.0,
                node_type: node.1,
                end,
                relationship: None,
            };
            assert_eq!(
                EdgeRepository::count_retired_incident(&pool, &c.viewer, &of, now)
                    .await
                    .expect("count_retired_incident"),
                want,
                "{end:?}: the node's own end"
            );
        }
    }
    let types = |id| EdgeRepository::endpoint_types(&pool, &c.viewer, id);
    assert_eq!(types(mine.0).await.expect("types"), ["paper"]);
    assert!(types(theirs.0).await.expect("types").is_empty());
    // One id under several types: each is named only through an edge of that
    // type whose other end is readable.
    c.edge(&pool, (c.hub, "span"), mine, false).await;
    c.edge(&pool, theirs, (c.hub, "node"), false).await;
    assert_eq!(types(c.hub).await.expect("types"), ["claim", "span"]);
    // Nor does another group's private edge name a type, though both of its ends
    // are readable: "node" and "task" have no other edge with two such ends.
    let open = (c.node(&pool, "paper", Who::Public).await, "paper");
    c.edge(&pool, (c.hub, "task"), theirs, false).await;
    for (source, target) in [(open, (c.hub, "node")), ((c.hub, "task"), open)] {
        let private = c.edge(&pool, source, target, false).await;
        make_theirs(&pool, &c, private, None).await;
    }
    assert_eq!(types(c.hub).await.expect("types"), ["claim", "span"]);
    c.edge(&pool, mine, (c.hub, "node"), false).await;
    assert_eq!(
        types(c.hub).await.expect("types"),
        ["claim", "node", "span"]
    );
}

/// A maintenance read is not narrowed.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unrestricted_viewer_reads_every_edge(pool: PgPool) {
    let c = cast(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    let (_scoped, unrestricted) = bypass(&pool).await;
    let hub = (c.hub, "claim");
    for far in [
        (c.node(&pool, "claim", Who::Theirs).await, "claim"),
        (Uuid::new_v4(), "claim"),
    ] {
        let e = c.edge(&pool, hub, far, false).await;
        assert_eq!(
            shown_by(&mut conn, &unrestricted, e, hub, far).await,
            EVERY_READ
        );
    }
}
