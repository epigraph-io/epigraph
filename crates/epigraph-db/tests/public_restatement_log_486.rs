//! Migration 486: a restatement link (`decomposes_to`, `derived_from`) written
//! between a public claim and a group's claim is recorded in
//! `public_restatement_log`, for a maintenance session only.
//!
//! * what is recorded, on the application role, and what is not;
//! * a re-point is recorded, an UPDATE that moves no end is not;
//! * recording refuses nothing: the link is written, the caller gets the answer
//!   it always got, and the transaction goes on, even when the record fails;
//! * the application role reaches neither the table nor the function;
//! * the triggers' types are `RESTATEMENT_EDGE_TYPES`;
//! * `docs/runbooks/486-undo.sql`.

#[path = "viewer_fixture.rs"]
mod fixture;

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
}

async fn log(pool: &PgPool) -> Vec<Row> {
    sqlx::query_as(
        "SELECT operation, edge_id, relationship, source_claim, target_claim, private_end, \
                private_owner_group_id, public_owner_group_id, writer_agent, db_role \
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

/// The undo runs twice, stops the recording and keeps the rows.
#[sqlx::test(migrations = "../../migrations")]
async fn the_486_undo_stops_the_record_and_keeps_the_rows(pool: PgPool) {
    let w = world(&pool).await;
    insert(&pool, w.public, "derived_from", w.private).await;
    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/486-undo.sql"),
    )
    .expect("486-undo.sql");
    for _ in 0..2 {
        sqlx::raw_sql(&undo).execute(&pool).await.expect("the undo");
        let left: i64 = sqlx::query_scalar(
            "SELECT (SELECT count(*) FROM pg_trigger \
                      WHERE tgname LIKE 'edges_record_public_restatement%') \
                  + (SELECT count(*) FROM pg_proc \
                      WHERE proname = 'epigraph_edges_record_public_restatement')",
        )
        .fetch_one(&pool)
        .await
        .expect("catalog");
        assert_eq!(left, 0);
    }
    insert(&pool, w.public2, "derived_from", w.private).await;
    assert_eq!(log(&pool).await.len(), 1, "the old row, and no new one");
}
