//! Migration 486: a restatement link (`decomposes_to`, `derived_from`) written
//! between a public claim and a group's claim is recorded in
//! `public_restatement_log`, for a maintenance session only.
//!
//! * what is recorded, on the application role, and what is not;
//! * a re-point is recorded, an UPDATE that moves no end is not;
//! * recording refuses nothing: the link is written, the caller gets the answer
//!   it always got, and the transaction goes on, whichever record fails and
//!   why, and the client is told nothing;
//! * a recorded row takes one subtransaction, any other link none;
//! * the application role reaches neither the table nor the function;
//! * the triggers' types are `RESTATEMENT_EDGE_TYPES`;
//! * `docs/runbooks/486-undo.sql`;
//! * migration 507, which re-states 486's function, on a database where 486 ran,
//!   and `docs/runbooks/507-undo.sql`. Every other test here runs at the head,
//!   so on 507's body.

#[path = "viewer_fixture.rs"]
mod fixture;

/// The server's notices as this client receives them. sqlx reports each on the
/// `tracing` target `sqlx::postgres::notice`; one process-wide subscriber keeps
/// them by thread (a `#[sqlx::test]` polls its connections on its own thread).
mod notices {
    use std::sync::{Mutex, Once};
    use std::thread::{self, ThreadId};
    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Metadata, Subscriber};

    const TARGET: &str = "sqlx::postgres::notice";
    static SEEN: Mutex<Vec<(ThreadId, String, String)>> = Mutex::new(Vec::new());

    struct Keep;

    struct Message(String);

    impl Visit for Message {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                self.0 = format!("{value:?}").trim_matches('"').to_string();
            }
        }
    }

    impl Subscriber for Keep {
        fn enabled(&self, metadata: &Metadata<'_>) -> bool {
            metadata.target() == TARGET
        }
        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, event: &Event<'_>) {
            let mut message = Message(String::new());
            event.record(&mut message);
            let level = event.metadata().level().to_string();
            SEEN.lock()
                .expect("notices")
                .push((thread::current().id(), level, message.0));
        }
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }

    pub fn listen() {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            tracing::subscriber::set_global_default(Keep).expect("the only subscriber");
            tracing::callsite::rebuild_interest_cache();
        });
        take();
    }

    /// `(level, message)` of this thread's notices since the last call.
    pub fn take() -> Vec<(String, String)> {
        let me = thread::current().id();
        let mut seen = SEEN.lock().expect("notices");
        let (mine, rest) = std::mem::take(&mut *seen)
            .into_iter()
            .partition(|n| n.0 == me);
        *seen = rest;
        mine.into_iter().map(|(_, l, m)| (l, m)).collect()
    }
}

use epigraph_db::repos::privatization::{PrivatizationRepository, RESTATEMENT_EDGE_TYPES};
use epigraph_db::visibility::Viewer;
use epigraph_db::EdgeRepository;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

fn csv(ids: &[Uuid]) -> String {
    ids.iter()
        .map(Uuid::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// Stamp `conn` for `agent` exactly as `ScopedPool::begin_as` would.
async fn stamp(conn: &mut PgConnection, pool: &PgPool, agent: Uuid) {
    let v = Viewer::resolve(pool, agent).await.expect("resolve viewer");
    sqlx::query(
        "SELECT set_config('epigraph.group_ids', $1, false), \
                set_config('epigraph.writable_group_ids', $2, false), \
                set_config('epigraph.principal_id', $3, false)",
    )
    .bind(csv(v.group_bind().expect("scoped viewer")))
    .bind(csv(v.writable_groups()))
    .bind(agent.to_string())
    .execute(&mut *conn)
    .await
    .expect("stamp session gucs");
}

/// `writer` links two claims on the application role, through the repository.
async fn link(pool: &PgPool, writer: Uuid, source: Uuid, relationship: &str, target: Uuid) -> Uuid {
    let p = pool.clone();
    let relationship = relationship.to_string();
    fixture::as_role(pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, &p, writer).await;
        sqlx::query("SELECT set_config('application_name', 'writer-486', false)")
            .execute(&mut *conn)
            .await
            .expect("name the client");
        let id = EdgeRepository::create(
            &mut *conn,
            source,
            "claim",
            target,
            "claim",
            &relationship,
            None,
            None,
            None,
        )
        .await
        .expect("a member links the two claims");
        (conn, id)
    })
    .await
}

#[derive(Debug, PartialEq, sqlx::FromRow)]
struct Row {
    operation: String,
    edge_id: Uuid,
    relationship: String,
    source_claim: Uuid,
    target_claim: Uuid,
    private_end: String,
    private_owner_group_id: Uuid,
    public_owner_group_id: Uuid,
    writer_agent: Option<Uuid>,
    db_role: String,
    application_name: Option<String>,
}

async fn log(pool: &PgPool) -> Vec<Row> {
    sqlx::query_as(
        "SELECT operation, edge_id, relationship, source_claim, target_claim, private_end, \
                private_owner_group_id, public_owner_group_id, writer_agent, db_role, \
                application_name \
           FROM public_restatement_log ORDER BY recorded_at, id",
    )
    .fetch_all(pool)
    .await
    .expect("read the log on the privileged connection")
}

/// Agent `a` of group `g`, agent `b` of group `h`, two public claims of `a`'s
/// making and two of `g`'s.
struct World {
    a: Uuid,
    g: Uuid,
    b: Uuid,
    h: Uuid,
    public: Uuid,
    public2: Uuid,
    private: Uuid,
    private2: Uuid,
    /// The owner of the public claims.
    public_owner: Uuid,
}

async fn world(pool: &PgPool) -> World {
    let (a, g) = fixture::seed_agent_with_group(pool, "agent-g").await;
    let (b, h) = fixture::seed_agent_with_group(pool, "agent-h").await;
    let public = fixture::seed_public_claim(pool, a, "public one").await;
    let public2 = fixture::seed_public_claim(pool, a, "public two").await;
    let private = fixture::seed_group_claim(pool, a, g, "g's one").await;
    let private2 = fixture::seed_group_claim(pool, a, g, "g's two").await;
    let public_owner = sqlx::query_scalar("SELECT owner_group_id FROM claims WHERE id = $1")
        .bind(public)
        .fetch_one(pool)
        .await
        .expect("owner");
    World {
        a,
        g,
        b,
        h,
        public,
        public2,
        private,
        private2,
        public_owner,
    }
}

/// Both types, both directions, written by a member on the application role:
/// one row each, naming the group's end and the writer.
#[sqlx::test(migrations = "../../migrations")]
async fn a_link_between_a_public_claim_and_a_groups_claim_is_recorded(pool: PgPool) {
    let w = world(&pool).await;
    // 407 lets a member who does not write the public claim's group decompose
    // onto it only when it is no root: give it a public parent.
    insert(&pool, w.public2, "decomposes_to", w.public).await;
    for (relationship, source, target, private_end) in [
        ("derived_from", w.public, w.private, "target"),
        ("derived_from", w.private, w.public2, "source"),
        ("decomposes_to", w.private2, w.public, "source"),
        ("decomposes_to", w.public2, w.private2, "target"),
    ] {
        let before = log(&pool).await.len();
        let edge = link(&pool, w.a, source, relationship, target).await;
        let rows = log(&pool).await;
        assert_eq!(rows.len(), before + 1, "{relationship} {private_end}");
        let row = rows.into_iter().find(|r| r.edge_id == edge).expect("a row");
        // The repository stores its canonical spelling.
        assert!(row.relationship.eq_ignore_ascii_case(relationship));
        let expected = Row {
            operation: "insert".into(),
            edge_id: edge,
            relationship: row.relationship.clone(),
            source_claim: source,
            target_claim: target,
            private_end: private_end.into(),
            private_owner_group_id: w.g,
            public_owner_group_id: w.public_owner,
            writer_agent: Some(w.a),
            db_role: "epigraph_app".into(),
            application_name: Some("writer-486".into()),
        };
        assert_eq!(row, expected);
    }
}

async fn insert(pool: &PgPool, source: Uuid, relationship: &str, target: Uuid) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', $3) RETURNING id",
    )
    .bind(source)
    .bind(target)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .expect("insert an edge")
}

/// Every pair that is not one public and one group end, every other
/// relationship, and an end that is no claim: no row.
#[sqlx::test(migrations = "../../migrations")]
async fn other_links_are_not_recorded(pool: PgPool) {
    let w = world(&pool).await;
    let foreign = fixture::seed_group_claim(&pool, w.b, w.h, "h's").await;
    for relationship in RESTATEMENT_EDGE_TYPES {
        insert(&pool, w.public, relationship, w.public2).await;
        insert(&pool, w.private, relationship, w.private2).await;
        insert(&pool, w.private, relationship, foreign).await;
    }
    for relationship in ["supports", "contradicts", "refines"] {
        insert(&pool, w.public, relationship, w.private).await;
    }
    let evidence = fixture::seed_evidence(&pool, w.private, "observation").await;
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'evidence', 'derived_from')",
    )
    .bind(w.public)
    .bind(evidence)
    .execute(&pool)
    .await
    .expect("a link onto evidence");
    assert_eq!(log(&pool).await, []);

    // CALIBRATION: the same helper, on a pair that is recorded.
    insert(&pool, w.public, "derived_from", w.private).await;
    assert_eq!(log(&pool).await.len(), 1);
}

/// The claims' owners and their standing do not matter, only their audience: a
/// public and a group claim of one owner, and two retired claims.
#[sqlx::test(migrations = "../../migrations")]
async fn one_owner_and_retired_claims_are_recorded_too(pool: PgPool) {
    let w = world(&pool).await;
    let public_of_g = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, 'g''s public one', $2, 0.8, $3, true, 'public', $4)",
    )
    .bind(public_of_g)
    .bind(vec![7u8; 32])
    .bind(w.a)
    .bind(w.g)
    .execute(&pool)
    .await
    .expect("a public claim of the group's");
    insert(&pool, public_of_g, "derived_from", w.private).await;
    let rows = log(&pool).await;
    assert_eq!(rows.len(), 1, "one owner: {rows:?}");
    assert_eq!(
        (
            rows[0].private_owner_group_id,
            rows[0].public_owner_group_id
        ),
        (w.g, w.g)
    );

    let retired = sqlx::query("UPDATE claims SET is_current = false WHERE id = ANY($1)")
        .bind(vec![w.public2, w.private2])
        .execute(&pool)
        .await
        .expect("retire both");
    assert_eq!(retired.rows_affected(), 2, "CALIBRATION");
    insert(&pool, w.public2, "derived_from", w.private2).await;
    assert_eq!(log(&pool).await.len(), 2, "retired claims");
}

/// Each way a re-point makes a mixed restatement link: the source moves, the
/// type changes, and several edges move in one statement. Several links written
/// in one statement leave a row each as well.
#[sqlx::test(migrations = "../../migrations")]
async fn every_repoint_and_every_row_of_a_statement_is_recorded(pool: PgPool) {
    let w = world(&pool).await;
    let ops = |rows: Vec<Row>| -> Vec<(String, Uuid, String)> {
        let mut v: Vec<_> = rows
            .into_iter()
            .map(|r| (r.operation, r.edge_id, r.private_end))
            .collect();
        v.sort();
        v
    };

    let source = insert(&pool, w.public, "derived_from", w.public2).await;
    sqlx::query("UPDATE edges SET source_id = $2 WHERE id = $1")
        .bind(source)
        .bind(w.private)
        .execute(&pool)
        .await
        .expect("move the source");
    let mut expected = vec![("repoint".to_string(), source, "source".to_string())];
    assert_eq!(ops(log(&pool).await), expected, "the source moved");

    let typed = insert(&pool, w.public, "supports", w.private).await;
    assert_eq!(log(&pool).await.len(), 1, "CALIBRATION: supports");
    sqlx::query("UPDATE edges SET relationship = 'derived_from' WHERE id = $1")
        .bind(typed)
        .execute(&pool)
        .await
        .expect("change the type");
    expected.push(("repoint".into(), typed, "target".into()));
    expected.sort();
    assert_eq!(ops(log(&pool).await), expected, "the type changed");

    let pair: Vec<Uuid> = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         SELECT s, 'claim', $2, 'claim', 'derived_from' FROM unnest($1::uuid[]) s RETURNING id",
    )
    .bind(vec![w.public, w.public2])
    .bind(w.private2)
    .fetch_all(&pool)
    .await
    .expect("two links in one statement");
    expected.extend(pair.iter().map(|e| ("insert".into(), *e, "target".into())));
    expected.sort();
    assert_eq!(ops(log(&pool).await), expected, "two inserted");

    sqlx::query("UPDATE edges SET target_id = $2 WHERE id = ANY($1)")
        .bind(&pair)
        .bind(w.private)
        .execute(&pool)
        .await
        .expect("two re-pointed in one statement");
    expected.extend(pair.iter().map(|e| ("repoint".into(), *e, "target".into())));
    expected.sort();
    assert_eq!(ops(log(&pool).await), expected, "two re-pointed");
}

/// Moving an end writes a new link; anything else about an edge does not, and
/// neither does re-tenanting a claim (the post-apply rescan answers for that).
#[sqlx::test(migrations = "../../migrations")]
async fn a_repoint_is_recorded_and_a_plain_update_is_not(pool: PgPool) {
    let w = world(&pool).await;
    let edge = insert(&pool, w.public, "derived_from", w.public2).await;
    assert_eq!(log(&pool).await, []);

    sqlx::query("UPDATE edges SET target_id = $2 WHERE id = $1")
        .bind(edge)
        .bind(w.private)
        .execute(&pool)
        .await
        .expect("re-point");
    let rows = log(&pool).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].operation, "repoint");
    assert_eq!(rows[0].private_end, "target");
    assert_eq!((rows[0].edge_id, rows[0].target_claim), (edge, w.private));

    sqlx::query(
        "UPDATE edges SET properties = '{\"note\": 1}', source_id = source_id WHERE id = $1",
    )
    .bind(edge)
    .execute(&pool)
    .await
    .expect("a plain update");
    assert_eq!(log(&pool).await.len(), 1, "no end moved");

    let old = insert(&pool, w.public2, "derived_from", w.public).await;
    let mut tx = pool.begin().await.expect("begin");
    PrivatizationRepository::restrict_claims_conn(&mut tx, &[w.public], w.g)
        .await
        .expect("re-tenant one end");
    tx.commit().await.expect("commit");
    let visibility: String = sqlx::query_scalar("SELECT visibility::text FROM edges WHERE id = $1")
        .bind(old)
        .fetch_one(&pool)
        .await
        .expect("edge");
    assert_eq!(visibility, "group", "CALIBRATION: the edge was re-met");
    assert_eq!(
        log(&pool).await.len(),
        1,
        "the link is older than the change"
    );
}

/// The record fails (its owner may not write the table). The link is written,
/// the statement answers its id, and the same transaction goes on and commits.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_record_refuses_nothing(pool: PgPool) {
    let w = world(&pool).await;
    sqlx::query("REVOKE INSERT ON public_restatement_log FROM epigraph_maintenance")
        .execute(&pool)
        .await
        .expect("break the recorder");
    let p = pool.clone();
    let (first, second) = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, &p, w.a).await;
        let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
        let mut ids = Vec::new();
        for source in [w.public, w.public2] {
            let id = EdgeRepository::create(
                &mut *tx,
                source,
                "claim",
                w.private,
                "claim",
                "derived_from",
                None,
                None,
                None,
            )
            .await
            .expect("the link is written all the same");
            ids.push(id);
        }
        tx.commit().await.expect("commit");
        (conn, (ids[0], ids[1]))
    })
    .await;
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM edges WHERE id = ANY($1)")
        .bind(vec![first, second])
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(kept, 2);
    assert_eq!(log(&pool).await, [], "CALIBRATION: the record did fail");
}

/// Five links in one transaction, of which one's record fails: the 1st, the
/// 2nd, a middle one or the last, for a constraint, a full disk or a lock
/// timeout. Every link is written, and only that record is missing. The same
/// holds when the five are one statement.
#[sqlx::test(migrations = "../../migrations")]
async fn whichever_record_fails_every_link_stands(pool: PgPool) {
    let w = world(&pool).await;
    let mut sources = Vec::new();
    for i in 0..5 {
        sources.push(fixture::seed_public_claim(&pool, w.a, &format!("source {i}")).await);
    }
    // Fails the record of the one source named in `break_486`, with its code.
    sqlx::raw_sql(
        "CREATE TABLE break_486 (source uuid, code text); \
         GRANT SELECT ON break_486 TO epigraph_maintenance; \
         CREATE FUNCTION break_486() RETURNS trigger LANGUAGE plpgsql AS $$ \
         DECLARE c text; BEGIN \
           SELECT code INTO c FROM public.break_486 WHERE source = NEW.source_claim; \
           IF FOUND THEN RAISE EXCEPTION 'broken' USING ERRCODE = c; END IF; \
           RETURN NEW; END $$; \
         CREATE TRIGGER break_486 BEFORE INSERT ON public_restatement_log \
           FOR EACH ROW EXECUTE FUNCTION break_486();",
    )
    .execute(&pool)
    .await
    .expect("a trigger that fails one record");

    let one = "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
               SELECT s, 'claim', $2, 'claim', 'derived_from' \
                 FROM unnest($1::uuid[]) WITH ORDINALITY u(s, n) ORDER BY n RETURNING id";
    for (bad, code) in [(0, "23514"), (1, "53100"), (2, "55P03"), (4, "23514")] {
        for in_one_statement in [false, true] {
            let case = format!("record {bad} fails with {code}, one statement: {in_one_statement}");
            sqlx::raw_sql("TRUNCATE public_restatement_log; TRUNCATE break_486")
                .execute(&pool)
                .await
                .expect("reset");
            sqlx::query("INSERT INTO break_486 VALUES ($1, $2)")
                .bind(sources[bad])
                .bind(code)
                .execute(&pool)
                .await
                .expect("choose the record");
            let p = pool.clone();
            let s = sources.clone();
            let named = case.clone();
            let edges = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
                stamp(&mut conn, &p, w.a).await;
                let mut tx = sqlx::Connection::begin(&mut *conn).await.expect("begin");
                let mut edges: Vec<Uuid> = Vec::new();
                for part in s.chunks(if in_one_statement { 5 } else { 1 }) {
                    edges.extend(
                        sqlx::query_scalar::<_, Uuid>(one)
                            .bind(part.to_vec())
                            .bind(w.private)
                            .fetch_all(&mut *tx)
                            .await
                            .unwrap_or_else(|e| panic!("{named}: the link is refused: {e}")),
                    );
                }
                tx.commit().await.expect("commit");
                (conn, edges)
            })
            .await;
            let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM edges WHERE id = ANY($1)")
                .bind(&edges)
                .fetch_one(&pool)
                .await
                .expect("count");
            assert_eq!(kept, 5, "{case}: every link stands");
            let mut recorded: Vec<Uuid> = log(&pool).await.iter().map(|r| r.source_claim).collect();
            let mut expected = sources.clone();
            expected.remove(bad);
            recorded.sort();
            expected.sort();
            assert_eq!(recorded, expected, "{case}: only that record is missing");
        }
    }
}

/// The grant goes away and the table is locked while a transaction that has
/// already recorded a row is open: its next links stand, without a row, and
/// recording resumes when it can.
#[sqlx::test(migrations = "../../migrations")]
async fn a_record_that_starts_to_fail_mid_transaction_refuses_nothing(pool: PgPool) {
    async fn derived(conn: &mut PgConnection, source: Uuid, target: Uuid) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, 'claim', $2, 'claim', 'derived_from') RETURNING id",
        )
        .bind(source)
        .bind(target)
        .fetch_one(conn)
        .await
        .expect("the link is written")
    }
    async fn run(conn: &mut PgConnection, sql: &str) {
        sqlx::raw_sql(sql).execute(conn).await.expect(sql);
    }
    let w = world(&pool).await;
    let mut other = pool.acquire().await.expect("a second session");
    let mut tx = pool.begin().await.expect("begin");
    let first = derived(&mut tx, w.public, w.private).await;
    run(
        &mut other,
        "REVOKE INSERT ON public_restatement_log FROM epigraph_maintenance",
    )
    .await;
    let second = derived(&mut tx, w.public2, w.private).await;
    run(
        &mut other,
        "GRANT INSERT ON public_restatement_log TO epigraph_maintenance",
    )
    .await;
    let third = derived(&mut tx, w.public, w.private2).await;
    tx.commit().await.expect("commit");

    // A rolled-back savepoint gives back the lock its record took on the table.
    let mut tx = pool.begin().await.expect("begin");
    run(&mut tx, "SET LOCAL lock_timeout = '200ms'; SAVEPOINT s").await;
    let undone = derived(&mut tx, w.public2, w.private2).await;
    run(&mut tx, "ROLLBACK TO SAVEPOINT s").await;
    run(
        &mut other,
        "BEGIN; LOCK TABLE public_restatement_log IN ACCESS EXCLUSIVE MODE",
    )
    .await;
    let locked = derived(&mut tx, w.public2, w.private2).await;
    run(&mut other, "ROLLBACK").await;
    let last = derived(&mut tx, w.public2, w.private2).await;
    tx.commit().await.expect("commit");

    let mut kept: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM edges WHERE id = ANY($1)")
        .bind(vec![first, second, third, undone, locked, last])
        .fetch_all(&pool)
        .await
        .expect("edges");
    let mut links = vec![first, second, third, locked, last];
    kept.sort();
    links.sort();
    assert_eq!(kept, links, "every link but the rolled-back one");
    let recorded: Vec<Uuid> = log(&pool).await.iter().map(|r| r.edge_id).collect();
    for (edge, has_row) in [
        (first, true),
        (second, false),
        (third, true),
        (undone, false),
        (locked, false),
        (last, true),
    ] {
        assert_eq!(recorded.contains(&edge), has_row, "{recorded:?}");
    }
}

/// A failed record tells the client nothing, however much it asks for. What the
/// server log gets is a WARNING (below `log_min_error_statement`, so without
/// the statement's text) that names the SQLSTATE and nothing else.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_record_tells_the_client_nothing(pool: PgPool) {
    notices::listen();
    let w = world(&pool).await;
    sqlx::query("REVOKE INSERT ON public_restatement_log FROM epigraph_maintenance")
        .execute(&pool)
        .await
        .expect("break the recorder");
    let mut conn = pool.acquire().await.expect("acquire");
    let mut received = Vec::new();
    for setting in ["pinned", "unpinned"] {
        if setting == "unpinned" {
            sqlx::query(
                "ALTER FUNCTION public.epigraph_edges_record_public_restatement() \
                 RESET client_min_messages",
            )
            .execute(&mut *conn)
            .await
            .expect("let the message through");
        }
        sqlx::query("SET client_min_messages = log")
            .execute(&mut *conn)
            .await
            .expect("ask for everything");
        sqlx::raw_sql("DO $$ BEGIN RAISE LOG 'calibration'; END $$")
            .execute(&mut *conn)
            .await
            .expect("a LOG");
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, 'claim', $2, 'claim', 'derived_from')",
        )
        .bind(w.public)
        .bind(w.private)
        .execute(&mut *conn)
        .await
        .expect("the link is written");
        sqlx::query("RESET client_min_messages")
            .execute(&mut *conn)
            .await
            .expect("reset");
        received.push(notices::take());
    }
    assert_eq!(log(&pool).await, [], "CALIBRATION: both records failed");
    let calibration = ("TRACE".to_string(), "calibration".to_string());
    let warning = (
        "WARN".to_string(),
        "epigraph: public_restatement_log: one row was not recorded (SQLSTATE 42501)".to_string(),
    );
    assert_eq!(
        received[0],
        std::slice::from_ref(&calibration),
        "as migrated"
    );
    assert_eq!(
        received[1],
        [calibration, warning],
        "what the server log gets"
    );
}

/// One subtransaction for each recorded row, none for any other link.
#[sqlx::test(migrations = "../../migrations")]
async fn only_a_recorded_row_takes_a_subtransaction(pool: PgPool) {
    async fn used(conn: &mut PgConnection) -> i32 {
        sqlx::query("SELECT pg_stat_clear_snapshot()")
            .execute(&mut *conn)
            .await
            .expect("fresh numbers");
        sqlx::query_scalar(
            "SELECT s.subxact_count FROM pg_stat_get_backend_idset() b, \
                    LATERAL pg_stat_get_backend_subxact(b) s \
              WHERE pg_stat_get_backend_pid(b) = pg_backend_pid()",
        )
        .fetch_one(conn)
        .await
        .expect("this backend")
    }
    let w = world(&pool).await;
    let mut tx = pool.begin().await.expect("begin");
    for (source, relationship, target, total) in [
        (w.public, "derived_from", w.public2, 0),
        (w.private, "derived_from", w.private2, 0),
        (w.public, "supports", w.private, 0),
        (w.public, "derived_from", w.private, 1),
        (w.public2, "derived_from", w.private, 2),
        (w.private, "decomposes_to", w.private2, 2),
    ] {
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, 'claim', $2, 'claim', $3)",
        )
        .bind(source)
        .bind(target)
        .bind(relationship)
        .execute(&mut *tx)
        .await
        .expect("insert");
        assert_eq!(used(&mut tx).await, total, "{relationship}");
    }
}

/// A row is there exactly when its link is.
#[sqlx::test(migrations = "../../migrations")]
async fn a_rolled_back_link_leaves_no_record(pool: PgPool) {
    let w = world(&pool).await;
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'derived_from')",
    )
    .bind(w.public)
    .bind(w.private)
    .execute(&mut *tx)
    .await
    .expect("insert");
    let inside: i64 = sqlx::query_scalar("SELECT count(*) FROM public_restatement_log")
        .fetch_one(&mut *tx)
        .await
        .expect("count");
    assert_eq!(inside, 1, "CALIBRATION");
    tx.rollback().await.expect("rollback");
    assert_eq!(log(&pool).await, []);
}

/// The application role, stamped as the member who wrote the link, can neither
/// read, write nor clear the log, nor call the function.
#[sqlx::test(migrations = "../../migrations")]
async fn the_application_role_does_not_reach_the_log(pool: PgPool) {
    let w = world(&pool).await;
    link(&pool, w.a, w.public, "derived_from", w.private).await;
    let p = pool.clone();
    let codes: Vec<String> = fixture::as_role(&pool, "epigraph_app", |mut conn| async move {
        stamp(&mut conn, &p, w.a).await;
        let mut codes = Vec::new();
        for sql in [
            "SELECT count(*) FROM public_restatement_log",
            "INSERT INTO public_restatement_log DEFAULT VALUES",
            "UPDATE public_restatement_log SET relationship = 'x'",
            "DELETE FROM public_restatement_log",
        ] {
            let e = sqlx::query(sql)
                .execute(&mut *conn)
                .await
                .expect_err("refused");
            let db = e.as_database_error().expect("a database error");
            codes.push(db.code().unwrap_or_default().to_string());
        }
        (conn, codes)
    })
    .await;
    assert_eq!(codes, ["42501"; 4]);

    let (owner, definer, app, public): (String, bool, bool, bool) = sqlx::query_as(
        "SELECT pg_get_userbyid(proowner)::text, prosecdef, \
                has_function_privilege('epigraph_app', oid, 'EXECUTE'), \
                has_function_privilege('public', oid, 'EXECUTE') \
           FROM pg_proc \
          WHERE oid = 'public.epigraph_edges_record_public_restatement()'::regprocedure",
    )
    .fetch_one(&pool)
    .await
    .expect("the function");
    assert_eq!(
        (owner.as_str(), definer, app, public),
        ("epigraph_maintenance", true, false, false)
    );
    assert_eq!(log(&pool).await.len(), 1, "the row is still there");
}

/// The triggers follow exactly the types the rescan follows, in any case.
#[sqlx::test(migrations = "../../migrations")]
async fn the_triggers_name_the_rescans_types(pool: PgPool) {
    let defs: Vec<String> = sqlx::query_scalar(
        "SELECT pg_get_triggerdef(oid) FROM pg_trigger \
          WHERE tgfoid = 'public.epigraph_edges_record_public_restatement()'::regprocedure",
    )
    .fetch_all(&pool)
    .await
    .expect("triggers");
    assert_eq!(defs.len(), 2, "{defs:?}");
    let mut expected: Vec<&str> = RESTATEMENT_EDGE_TYPES.to_vec();
    expected.sort_unstable();
    for def in &defs {
        let list = def
            .split("ARRAY[")
            .nth(1)
            .and_then(|s| s.split(']').next())
            .unwrap_or_else(|| panic!("no type list in {def}"));
        let mut named: Vec<&str> = list.split('\'').skip(1).step_by(2).collect();
        named.sort_unstable();
        assert_eq!(named, expected, "{def}");
    }

    let w = world(&pool).await;
    for relationship in RESTATEMENT_EDGE_TYPES {
        let before = log(&pool).await.len();
        insert(&pool, w.public, &relationship.to_uppercase(), w.private).await;
        assert_eq!(
            log(&pool).await.len(),
            before + 1,
            "upper-case {relationship}"
        );
    }
}

fn repo_file(path: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(path),
    )
    .unwrap_or_else(|e| panic!("{path}: {e}"))
}

const UNDO_486: &str = "docs/runbooks/486-undo.sql";
const UNDO_507: &str = "docs/runbooks/507-undo.sql";
const FILE_507: &str = "migrations/507_restatement_log_quiet_failure.sql";

/// A file of this repository in one transaction (an undo brings its own).
async fn apply(pool: &PgPool, path: &str) -> Result<(), sqlx::Error> {
    let mut conn = pool.acquire().await.expect("acquire");
    let ran = sqlx::raw_sql(&repo_file(path)).execute(&mut *conn).await;
    sqlx::raw_sql("ROLLBACK; RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("leave a refused transaction");
    ran.map(|_| ())
}

/// The recorder as the catalog has it (body, settings, owner, grants, comment),
/// its triggers, and the log table's grants and column comments.
async fn recorder(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT concat_ws(' | ', 'function', md5(prosrc), proconfig::text, prosecdef::text, \
                          pg_get_userbyid(proowner), proacl::text, obj_description(oid, 'pg_proc')) \
           FROM pg_proc WHERE proname = 'epigraph_edges_record_public_restatement' \
         UNION ALL \
         SELECT 'trigger | ' || pg_get_triggerdef(oid) FROM pg_trigger \
          WHERE tgname LIKE 'edges_record_public_restatement%' \
         UNION ALL \
         SELECT 'table | ' || relacl::text FROM pg_class WHERE relname = 'public_restatement_log' \
         UNION ALL \
         SELECT concat_ws(' | ', 'column', attname, col_description(attrelid, attnum)) \
           FROM pg_attribute \
          WHERE attrelid = 'public.public_restatement_log'::regclass AND attnum > 0 \
          ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("catalog")
}

/// Run the embedded migrations up to and including `version`.
async fn migrate(pool: &PgPool, version: i64) -> Result<(), sqlx::migrate::MigrateError> {
    static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");
    let through = sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version <= version)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    };
    let mut conn = pool.acquire().await.expect("acquire");
    let ran = through.run(&mut *conn).await;
    // 001's dump header leaves session-level SETs behind.
    sqlx::query("RESET ALL")
        .execute(&mut *conn)
        .await
        .expect("RESET ALL");
    ran
}

/// The undo runs twice, stops the recording and keeps the rows. 507 and its
/// undo then leave the recorder out, and 507 says so with a WARNING: at the
/// default settings the server logs that and not a NOTICE.
#[sqlx::test(migrations = "../../migrations")]
async fn the_486_undo_stops_the_record_and_keeps_the_rows(pool: PgPool) {
    let w = world(&pool).await;
    insert(&pool, w.public, "derived_from", w.private).await;
    notices::listen();
    for file in [UNDO_486, UNDO_486, UNDO_507, FILE_507] {
        notices::take();
        apply(&pool, file).await.expect(file);
        let left: Vec<String> = recorder(&pool).await;
        assert!(
            !left
                .iter()
                .any(|l| l.starts_with("function") || l.starts_with("trigger")),
            "after {file}: {left:?}"
        );
    }
    let said = notices::take();
    assert!(
        said.iter()
            .any(|(level, m)| level == "WARN" && m.starts_with("507: ") && m.contains("is absent")),
        "507 on a database without the recorder: {said:?}"
    );
    insert(&pool, w.public2, "derived_from", w.private).await;
    assert_eq!(log(&pool).await.len(), 1, "the old row, and no new one");
}

/// 507 on a database where 486 ran and recorded: only the function's body and
/// settings and one column comment change, the undo returns them exactly, and
/// the file applied by hand puts them back.
#[sqlx::test(migrations = false)]
async fn migration_507_replaces_the_recorder_and_its_undo_returns_it(pool: PgPool) {
    migrate(&pool, 506).await.expect("below 507");
    let w = world(&pool).await;
    insert(&pool, w.public, "derived_from", w.private).await;
    let before = recorder(&pool).await;
    migrate(&pool, 507).await.expect("507");
    let through = recorder(&pool).await;
    let changed: Vec<&String> = through.iter().filter(|l| !before.contains(l)).collect();
    assert_eq!(changed.len(), 2, "{changed:?}");
    assert!(
        changed[0].starts_with("column | application_name | "),
        "{changed:?}"
    );
    assert!(
        changed[1].starts_with("function | ") && changed[1].contains("client_min_messages=error"),
        "{changed:?}"
    );
    // The rest of the function's row is as 486 left it.
    let tail = |rows: &[String]| {
        rows.iter()
            .find(|l| l.starts_with("function"))
            .map(|l| l.split(" | ").skip(3).map(String::from).collect::<Vec<_>>())
            .expect("the function")
    };
    assert_eq!(
        tail(&through),
        tail(&before),
        "definer, owner, grants, comment"
    );
    insert(&pool, w.public2, "derived_from", w.private).await;
    assert_eq!(
        log(&pool).await.len(),
        2,
        "the row from before and a new one"
    );

    for run in ["first", "second"] {
        apply(&pool, UNDO_507).await.expect(run);
        assert_eq!(recorder(&pool).await, before, "after the {run} run");
    }
    migrate(&pool, 507).await.expect("nothing to do");
    assert_eq!(recorder(&pool).await, before, "507 stays recorded");
    for run in ["first", "second"] {
        apply(&pool, FILE_507).await.expect(run);
        assert_eq!(recorder(&pool).await, through, "by hand, the {run} run");
    }
    assert_eq!(log(&pool).await.len(), 2, "no row is changed");
}

/// Neither 507 nor its undo replaces a body that is not one of the two it knows.
#[sqlx::test(migrations = "../../migrations")]
async fn migration_507_and_its_undo_refuse_another_body(pool: PgPool) {
    sqlx::raw_sql(
        "DO $x$ BEGIN EXECUTE replace(pg_get_functiondef( \
           'public.epigraph_edges_record_public_restatement()'::regprocedure), \
           'RETURN NULL;', 'RETURN NULL; -- later'); END $x$",
    )
    .execute(&pool)
    .await
    .expect("a later body");
    let later = recorder(&pool).await;
    for file in [FILE_507, UNDO_507] {
        let e = apply(&pool, file).await.expect_err(file);
        let code = e.as_database_error().and_then(|d| d.code());
        assert_eq!(code.as_deref(), Some("55000"), "{file}: {e}");
        assert_eq!(recorder(&pool).await, later, "{file} changed something");
    }
}
