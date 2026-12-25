//! Backlog 54ae8f50, race (a) of c7b9d39f: a supersession cascade never leaves
//! two in-force edges stating one fact on the replacement.
//!
//! Two ways it could. Two edges on the RETIRED claim state one fact, and the
//! check against the replacement's edges sees neither: exactly one moves (the
//! committed one, then the public one, then the oldest), and only when it says
//! everything the one left behind says, to the same readers. Or a link is filed against the
//! replacement while the cascade runs, and neither transaction sees the
//! other's row: both take the replacement's link lock (the link in share
//! mode, the cascade exclusively), so the second waits and sees the first's.
//! Both orders are driven here on two connections, for a directional
//! relationship and for every create-or-get of a symmetric one.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_core::{ClaimId, TruthValue};
use epigraph_db::{ClaimRepository, EdgeRepository, SupersedeActor, SupersedeTool};
use serde_json::{json, Value};
use sqlx::{PgConnection, PgPool};
use std::time::Duration;
use uuid::Uuid;

const DEADLINE: Duration = Duration::from_secs(30);

/// A public claim authored by `agent`, owned by `group`.
async fn claim_of(pool: &PgPool, agent: Uuid, group: Uuid, content: &str) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5)",
    )
    .bind(id)
    .bind(format!("{content} {id}"))
    .bind(&hash)
    .bind(agent)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

/// A claim-to-claim edge written on the harness, stored byte-exact.
async fn edge(pool: &PgPool, source: Uuid, target: Uuid, relationship: &str) -> Uuid {
    saying(pool, source, target, relationship, json!({})).await
}

/// [`edge`] with `properties`.
async fn saying(
    pool: &PgPool,
    source: Uuid,
    target: Uuid,
    relationship: &str,
    properties: Value,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'claim', $2, 'claim', $3, $4) RETURNING id",
    )
    .bind(source)
    .bind(target)
    .bind(relationship)
    .bind(properties)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("seed {relationship} edge: {e}"))
}

/// `(source_id, target_id)` of each edge in `ids`, in that order.
async fn ends(pool: &PgPool, ids: &[Uuid]) -> Vec<(Uuid, Uuid)> {
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        out.push(
            sqlx::query_as("SELECT source_id, target_id FROM edges WHERE id = $1")
                .bind(id)
                .fetch_one(pool)
                .await
                .expect("edge"),
        );
    }
    out
}

/// How many IN-FORCE edges `source -> target` carry `relationship`, in any
/// ASCII case.
async fn live_count(pool: &PgPool, source: Uuid, target: Uuid, relationship: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM edges \
          WHERE source_id = $1 AND target_id = $2 AND lower(relationship) = lower($3) \
            AND (valid_to IS NULL OR valid_to > now())",
    )
    .bind(source)
    .bind(target)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .expect("count")
}

/// The supersede act on the application role, stamped as `author`, committed.
async fn supersede_act(pool: &PgPool, author: Uuid, group: Uuid, old: Uuid) -> Uuid {
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        sqlx::query(
            "SELECT set_config('epigraph.principal_id', $1, false), \
                    set_config('epigraph.group_ids', $2, false), \
                    set_config('epigraph.writable_group_ids', $2, false)",
        )
        .bind(author.to_string())
        .bind(group.to_string())
        .execute(&mut *conn)
        .await
        .expect("stamp");
        let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
        let (new_id, _) = ClaimRepository::supersede_act_conn(
            &mut tx,
            None,
            ClaimId::from_uuid(old),
            &format!("a restatement of {old}"),
            TruthValue::clamped(0.6),
            "restated",
            SupersedeActor::new(author, SupersedeTool::SupersedeClaim),
        )
        .await
        .expect("the author's supersede act on the application role");
        tx.commit().await.expect("commit");
        sqlx::query(
            "SELECT set_config('epigraph.principal_id', '', false), \
                    set_config('epigraph.group_ids', '', false), \
                    set_config('epigraph.writable_group_ids', '', false)",
        )
        .execute(&mut *conn)
        .await
        .expect("unstamp");
        (conn, new_id)
    })
    .await
}

/// A claim-to-claim edge declared private to `group` (`visibility = 'group'`):
/// the tenancy trigger keeps a declared narrowing on two public endpoints.
async fn private_edge(
    pool: &PgPool,
    source: Uuid,
    target: Uuid,
    relationship: &str,
    group: Uuid,
) -> Uuid {
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            visibility, owner_group_id) \
         VALUES ($1, 'claim', $2, 'claim', $3, 'group', $4) RETURNING id",
    )
    .bind(source)
    .bind(target)
    .bind(relationship)
    .bind(group)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("seed private {relationship} edge: {e}"));
    let stored: (String, Uuid) =
        sqlx::query_as("SELECT visibility::text, owner_group_id FROM edges WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("read the seeded edge");
    assert_eq!(
        stored,
        ("group".to_string(), group),
        "fixture: the edge is private"
    );
    id
}

/// The Supersede cascade's edge half, on the maintenance role, committed.
async fn cascade(pool: &PgPool, old: Uuid, new: Uuid) {
    fixture::as_role(pool, "epigraph_maintenance", |mut conn| async move {
        ClaimRepository::migrate_superseded_edges_conn(&mut conn, old, new)
            .await
            .expect("supersede edge migration on the maintenance role");
        (conn, ())
    })
    .await;
}

/// Make a committed edge a candidate: the state machine only goes the other
/// way (417).
async fn as_candidate(pool: &PgPool, edge: Uuid) {
    set_column(pool, edge, "candidate_state = 'candidate'").await;
}

/// Set one column the table's triggers derive or guard, with them off for
/// this one statement.
async fn set_column(pool: &PgPool, edge: Uuid, assignment: &str) {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(&format!("UPDATE edges SET {assignment} WHERE id = $1"))
        .bind(edge)
        .execute(&mut *tx)
        .await
        .expect("set the column");
    tx.commit().await.unwrap();
}

#[sqlx::test(migrations = "../../migrations")]
async fn of_two_edges_stating_one_fact_the_oldest_moves(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "one-fact").await;
    let a = claim_of(&pool, author, group, "A").await;
    let b = claim_of(&pool, author, group, "B").await;
    let c = claim_of(&pool, author, group, "C").await;
    let x = claim_of(&pool, author, group, "X").await;
    let y = claim_of(&pool, author, group, "Y").await;
    let out = [
        edge(&pool, a, b, "qualifies").await,
        edge(&pool, a, b, "qualifies").await,
        edge(&pool, a, b, "qualifies").await,
    ];
    let folded = [
        edge(&pool, a, c, "SUPPORTS").await,
        edge(&pool, a, c, "supports").await,
    ];
    let incoming = [
        edge(&pool, x, a, "elaborates").await,
        edge(&pool, x, a, "elaborates").await,
    ];
    // Not case-folded: two relationships, two facts.
    let two_facts = [
        edge(&pool, y, a, "REFINES").await,
        edge(&pool, y, a, "refines").await,
    ];
    // One fact over the unordered pair, one row in each direction.
    let both_ways = [
        edge(&pool, y, a, "corroborates").await,
        edge(&pool, a, y, "corroborates").await,
    ];

    let a2 = supersede_act(&pool, author, group, a).await;
    cascade(&pool, a, a2).await;
    cascade(&pool, a, a2).await;

    assert_eq!(ends(&pool, &out).await, vec![(a2, b), (a, b), (a, b)]);
    assert_eq!(ends(&pool, &folded).await, vec![(a2, c), (a, c)]);
    assert_eq!(ends(&pool, &incoming).await, vec![(x, a2), (x, a)]);
    assert_eq!(ends(&pool, &two_facts).await, vec![(y, a2), (y, a2)]);
    assert_eq!(ends(&pool, &both_ways).await, vec![(y, a2), (a, y)]);
    assert_eq!(live_count(&pool, a2, b, "qualifies").await, 1);
}

/// Whoever read the fact on the retired claim reads it on the replacement.
#[sqlx::test(migrations = "../../migrations")]
async fn the_edge_that_moves_is_read_by_every_reader_of_the_ones_that_stay(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "one-fact-ten").await;
    let (_, g1) = fixture::seed_agent_with_group(&pool, "one-fact-g1").await;
    let (_, g2) = fixture::seed_agent_with_group(&pool, "one-fact-g2").await;
    let a = claim_of(&pool, author, group, "A").await;
    let b = claim_of(&pool, author, group, "B").await;
    let public_newer = [
        private_edge(&pool, a, b, "qualifies", g1).await,
        edge(&pool, a, b, "qualifies").await,
    ];
    let three = [
        private_edge(&pool, a, b, "refines", g1).await,
        private_edge(&pool, a, b, "refines", g2).await,
        private_edge(&pool, a, b, "refines", g1).await,
    ];
    let state = [
        edge(&pool, a, b, "elaborates").await,
        edge(&pool, a, b, "elaborates").await,
    ];
    as_candidate(&pool, state[0]).await;
    // The committed one is private: it cannot stand in for the public
    // candidate, nor the candidate for it.
    let crossed = [
        edge(&pool, a, b, "specializes").await,
        private_edge(&pool, a, b, "specializes", g1).await,
    ];
    as_candidate(&pool, crossed[0]).await;

    let a2 = supersede_act(&pool, author, group, a).await;
    cascade(&pool, a, a2).await;

    assert_eq!(
        ends(&pool, &public_newer).await,
        vec![(a, b), (a2, b)],
        "the public edge moves though the private one is older"
    );
    assert_eq!(
        ends(&pool, &three).await,
        vec![(a2, b), (a2, b), (a, b)],
        "one per group"
    );
    assert_eq!(
        ends(&pool, &state).await,
        vec![(a, b), (a2, b)],
        "the committed edge moves though the candidate is older"
    );
    assert_eq!(ends(&pool, &crossed).await, vec![(a2, b), (a2, b)]);
}

/// Two private edges with one owner and different co-owners have different
/// readers: neither stands in for the other.
#[sqlx::test(migrations = "../../migrations")]
async fn edges_with_different_co_owners_both_move(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "co-owner-author").await;
    let (_, g1) = fixture::seed_agent_with_group(&pool, "co-owner-g1").await;
    let (_, g2) = fixture::seed_agent_with_group(&pool, "co-owner-g2").await;
    let a = claim_of(&pool, author, group, "A").await;
    let b = claim_of(&pool, author, group, "B").await;
    let mut edges = Vec::new();
    for co_owner in [None, Some(g2), Some(g2)] {
        let e = private_edge(&pool, a, b, "refines", g1).await;
        if let Some(g) = co_owner {
            set_column(&pool, e, &format!("co_owner_group_id = '{g}'")).await;
        }
        edges.push(e);
    }

    let a2 = supersede_act(&pool, author, group, a).await;
    cascade(&pool, a, a2).await;

    assert_eq!(
        ends(&pool, &edges).await,
        vec![(a2, b), (a2, b), (a, b)],
        "one per audience"
    );
}

/// An edge stays behind only when the one that moves says everything it says.
/// Each group is one relationship over one pair, oldest first.
#[sqlx::test(migrations = "../../migrations")]
async fn edges_that_say_different_things_all_move(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "different-content").await;
    let a = claim_of(&pool, author, group, "A").await;
    let b = claim_of(&pool, author, group, "B").await;
    let x = claim_of(&pool, author, group, "X").await;
    let (r1, r2) = (json!({"rationale": "r1"}), json!({"rationale": "r2"}));
    let supports = [
        saying(&pool, a, b, "supports", r1.clone()).await,
        saying(&pool, a, b, "supports", r2.clone()).await,
        saying(&pool, a, b, "SUPPORTS", r2.clone()).await,
        edge(&pool, a, b, "supports").await,
    ];
    let cites = [
        saying(&pool, x, a, "cites", json!({"locator": "p. 1"})).await,
        saying(&pool, x, a, "cites", json!({"locator": "p. 2"})).await,
        saying(&pool, x, a, "cites", json!({"locator": "p. 1"})).await,
    ];
    let bare_first = [
        edge(&pool, a, b, "elaborates").await,
        saying(&pool, a, b, "elaborates", r1).await,
    ];
    // The older edge has every label of the newer one and one more.
    let more_labels = [
        edge(&pool, x, a, "elaborates").await,
        edge(&pool, x, a, "elaborates").await,
    ];
    set_column(&pool, more_labels[0], "labels = ARRAY['one', 'two']").await;
    set_column(&pool, more_labels[1], "labels = ARRAY['one']").await;
    let columns = [
        ("specializes", "labels = ARRAY['reviewed']"),
        ("generalizes", "prov_type = 'wasDerivedFrom'"),
        ("refines", "dimension_score = 0.5"),
        ("qualifies", "valid_from = now()"),
    ];
    let mut by_column = Vec::new();
    for (rel, assignment) in columns {
        let pair = [edge(&pool, a, b, rel).await, edge(&pool, a, b, rel).await];
        set_column(&pool, pair[1], assignment).await;
        by_column.push((assignment, pair));
    }

    let a2 = supersede_act(&pool, author, group, a).await;
    cascade(&pool, a, a2).await;

    assert_eq!(
        ends(&pool, &supports).await,
        vec![(a2, b), (a2, b), (a, b), (a, b)],
        "both rationales move; the exact repeat and the bare row add nothing"
    );
    assert_eq!(
        ends(&pool, &cites).await,
        vec![(x, a2), (x, a2), (x, a)],
        "both locators move; the exact repeat stays"
    );
    assert_eq!(
        ends(&pool, &bare_first).await,
        vec![(a2, b), (a2, b)],
        "an older edge without the rationale does not state it"
    );
    assert_eq!(
        ends(&pool, &more_labels).await,
        vec![(x, a2), (x, a2)],
        "labels are compared as equal sets"
    );
    for (what, pair) in by_column {
        assert_eq!(ends(&pool, &pair).await, vec![(a2, b), (a2, b)], "{what}");
    }
}

/// A BBA is keyed on its edge. Of two identical edges the one that keys a live
/// BBA moves, the newer one too, so the belief stays with the edge in force; a
/// retracted BBA does not count. Outgoing and incoming.
#[sqlx::test(migrations = "../../migrations")]
async fn of_two_identical_edges_the_one_keying_a_live_bba_moves(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "bba-order").await;
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ('bba-order', ARRAY['h0','h1']::text[]) \
         RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("frame");
    let a = claim_of(&pool, author, group, "A").await;
    let mut pairs = Vec::new();
    // `(outgoing, the edge that keys the BBA, the BBA is live)`.
    for (out, keyed, live) in [
        (true, 1, true),
        (false, 1, true),
        (true, 0, true),
        (true, 1, false),
    ] {
        let b = claim_of(&pool, author, group, "B").await;
        let (s, t) = if out { (a, b) } else { (b, a) };
        let pair = [
            edge(&pool, s, t, "supports").await,
            edge(&pool, s, t, "supports").await,
        ];
        sqlx::query(
            "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, slot_kind, \
                                         slot_id, masses, combination_method) \
             VALUES ($1, $2, $3, 'edge', $4, '{\"0\": 0.6, \"0,1\": 0.4}'::jsonb, 'edge_factor')",
        )
        .bind(t)
        .bind(frame)
        .bind(author)
        .bind(pair[keyed])
        .execute(&pool)
        .await
        .expect("edge BBA");
        if !live {
            sqlx::query(
                "UPDATE mass_functions SET retracted_at = now(), \
                        retracted_by = source_agent_id, retract_reason = 'test' \
                  WHERE slot_id = $1",
            )
            .bind(pair[keyed])
            .execute(&pool)
            .await
            .expect("retract the BBA");
        }
        pairs.push((out, b, if live { keyed } else { 0 }, pair));
    }

    let a2 = supersede_act(&pool, author, group, a).await;
    cascade(&pool, a, a2).await;

    for (out, b, moves, pair) in pairs {
        let at = |end: Uuid| if out { (end, b) } else { (b, end) };
        let mut want = vec![at(a), at(a)];
        want[moves] = at(a2);
        assert_eq!(ends(&pool, &pair).await, want, "out={out}, moves={moves}");
    }
}

/// Every `executes` edge is a place in its workflow's plan: none is treated as
/// a repeat of another, an exact copy included.
#[sqlx::test(migrations = "../../migrations")]
async fn every_executes_edge_moves(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "executes-moves").await;
    let step = claim_of(&pool, author, group, "step").await;
    let workflow = Uuid::new_v4();
    sqlx::query("INSERT INTO workflows (id, canonical_name, goal) VALUES ($1, $2, 'plan')")
        .bind(workflow)
        .bind(format!("plan-{workflow}"))
        .execute(&pool)
        .await
        .expect("workflow");
    let mut edges = Vec::new();
    for plan_index in [0, 1, 1] {
        edges.push(
            sqlx::query_scalar::<_, Uuid>(
                "INSERT INTO edges (source_id, source_type, target_id, target_type, \
                                    relationship, properties) \
                 VALUES ($1, 'workflow', $2, 'claim', 'executes', $3) RETURNING id",
            )
            .bind(workflow)
            .bind(step)
            .bind(json!({"plan_index": plan_index}))
            .fetch_one(&pool)
            .await
            .expect("executes"),
        );
    }
    let next = supersede_act(&pool, author, group, step).await;
    cascade(&pool, step, next).await;
    assert_eq!(ends(&pool, &edges).await, vec![(workflow, next); 3]);
}

/// A unique index holds one matcher `corroborates` per unordered pair in
/// force. The second row a retired claim can hold beside it is an authored
/// one: with a rationale of its own it moves too, in either direction, and the
/// cascade does not fail on the index.
#[sqlx::test(migrations = "../../migrations")]
async fn a_differing_symmetric_row_moves_beside_the_matchers(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "symmetric-content").await;
    let matcher = json!({"source": "cross_source_matcher", "score": 0.9});
    let authored = json!({"rationale": "read both"});
    // The end of each edge that is the retired claim: true = its source.
    for (first, second) in [(true, true), (false, false), (false, true), (true, false)] {
        for (p1, p2) in [(&matcher, &authored), (&authored, &matcher)] {
            let a = claim_of(&pool, author, group, "A").await;
            let b = claim_of(&pool, author, group, "B").await;
            let at = |out: bool, end: Uuid| if out { (end, b) } else { (b, end) };
            let (s, t) = at(first, a);
            let e1 = saying(&pool, s, t, "corroborates", p1.clone()).await;
            let (s, t) = at(second, a);
            let e2 = saying(&pool, s, t, "corroborates", p2.clone()).await;
            let third = sqlx::query(
                "INSERT INTO edges (source_id, source_type, target_id, target_type, \
                                    relationship, properties) \
                 VALUES ($1, 'claim', $2, 'claim', 'corroborates', $3)",
            )
            .bind(b)
            .bind(a)
            .bind(&matcher)
            .execute(&pool)
            .await;
            assert!(
                matches!(&third, Err(sqlx::Error::Database(e)) if e.is_unique_violation()),
                "PREMISE: the pair holds one matcher edge: {third:?}"
            );

            let a2 = supersede_act(&pool, author, group, a).await;
            cascade(&pool, a, a2).await;
            assert_eq!(
                ends(&pool, &[e1, e2]).await,
                vec![at(first, a2), at(second, a2)],
                "out={first},{second}: {p1} then {p2}"
            );
        }
    }
}

async fn advisory_waiters(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() \
         AND wait_event_type = 'Lock' AND wait_event = 'advisory'",
    )
    .fetch_one(pool)
    .await
    .expect("read pg_stat_activity")
}

/// `task` must stop on an advisory lock, not finish.
async fn assert_queues<T>(pool: &PgPool, task: &tokio::task::JoinHandle<T>, what: &str) {
    for _ in 0..200 {
        assert!(!task.is_finished(), "{what} did not wait");
        if advisory_waiters(pool).await > 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("{what} never queued on the link lock");
}

async fn finish<T>(task: tokio::task::JoinHandle<T>, what: &str) -> T {
    tokio::time::timeout(DEADLINE, task)
        .await
        .unwrap_or_else(|_| panic!("{what} finishes once the other commits"))
        .unwrap()
}

/// One create-or-get of a link: the directional one, and each symmetric one.
#[derive(Debug, Clone, Copy)]
enum Form {
    Directional,
    Row,
    Oriented,
    Returning,
    /// The matcher's promotion write.
    Matcher,
}

/// `(form, the edge the retired claim holds is the matcher's)`.
const FORMS: [(Form, bool); 6] = [
    (Form::Directional, false),
    (Form::Row, false),
    (Form::Oriented, false),
    (Form::Returning, false),
    (Form::Matcher, false),
    (Form::Matcher, true),
];

impl Form {
    const fn relationship(self) -> &'static str {
        match self {
            Self::Directional => "qualifies",
            _ => "corroborates",
        }
    }

    async fn link(self, conn: &mut PgConnection, from: Uuid, to: Uuid) -> (Uuid, bool) {
        let rel = self.relationship();
        match self {
            Self::Directional => {
                let (row, created) = EdgeRepository::create_if_not_exists_conn(
                    conn, from, "claim", to, "claim", rel, None, None, None,
                )
                .await
                .expect("link");
                (row.id, created)
            }
            Self::Row => {
                let (row, created) = EdgeRepository::create_symmetric_if_absent_row_conn(
                    conn, from, to, rel, None, None, None,
                )
                .await
                .expect("link");
                (row.id, created)
            }
            Self::Oriented => {
                let r = EdgeRepository::create_symmetric_if_absent_oriented_conn(
                    conn,
                    from,
                    to,
                    rel,
                    json!({}),
                )
                .await
                .expect("link");
                (r.edge_id, r.was_created)
            }
            Self::Returning => EdgeRepository::create_symmetric_if_absent_returning_conn(
                conn,
                from,
                to,
                rel,
                json!({}),
            )
            .await
            .expect("link"),
            Self::Matcher => {
                let created = EdgeRepository::create_symmetric_if_absent_conn(
                    conn,
                    from,
                    to,
                    rel,
                    json!({"source": "cross_source_matcher"}),
                )
                .await
                .expect("link");
                let id = sqlx::query_scalar(
                    "SELECT id FROM edges WHERE source_id = $1 AND target_id = $2 \
                        AND relationship = $3",
                )
                .bind(from)
                .bind(to)
                .bind(rel)
                .fetch_one(conn)
                .await
                .expect("the pair's one edge");
                (id, created)
            }
        }
    }
}

/// The edge the retired claim holds before the race.
async fn held(pool: &PgPool, a: Uuid, b: Uuid, rel: &str, matchers: bool) -> Uuid {
    let properties = if matchers {
        json!({"source": "cross_source_matcher"})
    } else {
        json!({})
    };
    saying(pool, a, b, rel, properties).await
}

/// Order one: the link is written and not committed when the cascade starts.
#[sqlx::test(migrations = "../../migrations")]
async fn a_cascade_waits_for_a_link_in_flight_and_leaves_its_twin(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "link-first").await;
    for (form, matchers) in FORMS {
        let rel = form.relationship();
        let a = claim_of(&pool, author, group, "A").await;
        let b = claim_of(&pool, author, group, "B").await;
        let old_edge = held(&pool, a, b, rel, matchers).await;
        let a2 = supersede_act(&pool, author, group, a).await;

        let mut linker = pool.begin().await.unwrap();
        let (filed, created) = form.link(&mut linker, a2, b).await;
        assert!(created, "PREMISE: nothing on A2 yet");
        let p = pool.clone();
        let task = tokio::spawn(async move { cascade(&p, a, a2).await });
        assert_queues(&pool, &task, "the cascade").await;
        linker.commit().await.unwrap();
        finish(task, "the cascade").await;

        assert_eq!(
            ends(&pool, &[old_edge, filed]).await,
            vec![(a, b), (a2, b)],
            "{form:?}: the cascade saw the committed link and left the twin on A"
        );
    }
}

/// Order two: the cascade has moved the edge and not committed when the link
/// is filed. A link that names another claim does not wait.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_waits_for_a_cascade_in_flight_and_returns_the_moved_edge(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "cascade-first").await;
    for (form, matchers) in FORMS {
        let rel = form.relationship();
        let a = claim_of(&pool, author, group, "A").await;
        let b = claim_of(&pool, author, group, "B").await;
        let c = claim_of(&pool, author, group, "C").await;
        let old_edge = held(&pool, a, b, rel, matchers).await;
        let a2 = supersede_act(&pool, author, group, a).await;

        let mut open = pool.begin().await.unwrap();
        ClaimRepository::migrate_superseded_edges_conn(&mut open, a, a2)
            .await
            .expect("cascade");
        let mut elsewhere = pool.begin().await.unwrap();
        let free = form.link(&mut elsewhere, b, c);
        assert!(
            tokio::time::timeout(DEADLINE, free)
                .await
                .expect("no wait")
                .1,
            "a link between two other claims is written while the cascade is open"
        );
        elsewhere.commit().await.unwrap();

        let p = pool.clone();
        let task = tokio::spawn(async move {
            let mut tx = p.begin().await.unwrap();
            let r = form.link(&mut tx, a2, b).await;
            tx.commit().await.unwrap();
            r
        });
        assert_queues(&pool, &task, "the link").await;
        open.commit().await.unwrap();
        assert_eq!(
            finish(task, "the link").await,
            (old_edge, false),
            "{form:?}: the link returns the edge the cascade moved"
        );
        assert_eq!(live_count(&pool, a2, b, rel).await, 1);
    }
}

/// The deferred replay re-points onto the chain's head under row locks on the
/// chain. A link transaction writes the head's belief after its edge, so the
/// replay must hold no row lock while it waits for the link lock.
#[sqlx::test(migrations = "../../migrations")]
async fn a_replay_waiting_for_a_link_does_not_block_that_links_belief_write(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "replay-link").await;
    let a = claim_of(&pool, author, group, "A").await;
    let b = claim_of(&pool, author, group, "B").await;
    let old_edge = edge(&pool, a, b, "qualifies").await;
    let next = supersede_act(&pool, author, group, a).await;
    let head = supersede_act(&pool, author, group, next).await;

    let mut linker = pool.begin().await.unwrap();
    let (filed, _) = Form::Directional.link(&mut linker, head, b).await;
    let p = pool.clone();
    let task = tokio::spawn(async move {
        let (_scoped, v) = fixture::bypass(&p).await;
        let v = &v;
        fixture::as_role(&p, "epigraph_maintenance", |mut conn| async move {
            ClaimRepository::migrate_superseded_edges_to_head_conn(&mut conn, v, a, next)
                .await
                .expect("the replay onto the head");
            (conn, ())
        })
        .await;
    });
    assert_queues(&pool, &task, "the replay").await;
    sqlx::query("UPDATE claims SET truth_value = 0.7 WHERE id = $1")
        .bind(head)
        .execute(&mut *linker)
        .await
        .expect("the link's own belief write is not deadlocked");
    linker.commit().await.unwrap();
    finish(task, "the replay").await;
    assert_eq!(
        ends(&pool, &[old_edge, filed]).await,
        vec![(a, b), (head, b)]
    );
}

/// The ingest's create-or-get counts a retired row as present. Beside a
/// retired repeat it returns the row in force, whichever is older, so a caller
/// that writes onto the row it got back never writes onto the retired one.
#[sqlx::test(migrations = "../../migrations")]
async fn create_or_get_with_a_retired_repeat_returns_the_edge_in_force(pool: PgPool) {
    let (author, group) = fixture::seed_agent_with_group(&pool, "any-state").await;
    let a = claim_of(&pool, author, group, "A").await;
    let b = claim_of(&pool, author, group, "B").await;
    let retired = edge(&pool, a, b, "cites").await;
    let kept = edge(&pool, a, b, "cites").await;
    sqlx::query("UPDATE edges SET valid_to = now() - interval '1 hour' WHERE id = $1")
        .bind(retired)
        .execute(&pool)
        .await
        .expect("retire the repeat");
    // Rewrite the kept row, so the retired one comes first in the table.
    sqlx::query("UPDATE edges SET properties = '{\"why\": \"x\"}' WHERE id = $1")
        .bind(kept)
        .execute(&pool)
        .await
        .expect("rewrite the kept row");
    let mut conn = pool.acquire().await.unwrap();
    let (row, created) = EdgeRepository::create_if_absent_including_retracted_conn(
        &mut conn, a, "claim", b, "claim", "cites", None, None, None,
    )
    .await
    .expect("create or get");
    assert_eq!((row.id, created), (kept, false));
}
