//! Migration 555: which claims feeding others a widening act has yet to follow up
//! (`epigraph_unfollowed_feeders`), and who is told.
//!
//! The rows a repair would write are put in place here directly. What the acts do
//! with the answer is tested with them (`claim_visibility_cascade_app_role.rs`,
//! `privatization_revert_beliefs.rs`, `operator_move_beliefs.rs`), the claims of a
//! plan's revert too.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::repos::admin_cascade::{
    unfollowed_feeders, unfollowed_feeders_if_defined, EVENT_APPLIED, EVENT_CONTINUED,
    EVENT_OPERATOR_MOVED, EVENT_PLAN_REVERTED, WIDENING_ACTS_FROM,
};
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

/// `source` supports `holder`, which holds the BBA of that edge.
async fn feeds(pool: &PgPool, source: Uuid, holder: Uuid) -> Uuid {
    let edge = fixture::seed_edge(pool, source, holder).await;
    let frame: Uuid = sqlx::query_scalar("SELECT id FROM frames ORDER BY name LIMIT 1")
        .fetch_one(pool)
        .await
        .expect("a seeded frame");
    sqlx::query(
        "INSERT INTO mass_functions (claim_id, frame_id, masses, slot_kind, slot_id) \
         VALUES ($1, $2, '{\"0\": 0.5, \"0,1\": 0.5}'::jsonb, 'edge', $3)",
    )
    .bind(holder)
    .bind(frame)
    .bind(edge)
    .execute(pool)
    .await
    .expect("the edge's BBA");
    edge
}

/// The application role's sessions, stamped with a viewer.
async fn app_sessions(pool: &PgPool) -> ScopedPool {
    let url = fixture::database_url_for(pool).await;
    ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
        .await
        .expect("app-role ScopedPool")
}

async fn event(pool: &PgPool, kind: &str, success: bool, details: Value) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO security_events (event_type, success, details) VALUES ($1, $2, $3) \
         RETURNING id",
    )
    .bind(kind)
    .bind(success)
    .bind(details)
    .fetch_one(pool)
    .await
    .expect("record an event")
}

/// What the maintenance side is told of `holder`.
async fn all(pool: &PgPool, holder: Uuid, except: &[Uuid]) -> Vec<(Uuid, Uuid)> {
    let mut conn = pool.acquire().await.expect("acquire");
    unfollowed_feeders(&mut conn, &[holder], except)
        .await
        .expect("feeders")
}

async fn told(scoped: &ScopedPool, viewer: &Viewer, holder: Uuid) -> Vec<(Uuid, Uuid)> {
    let mut tx = scoped.begin_as(viewer).await.expect("stamped tx");
    unfollowed_feeders(&mut tx, &[holder], &[])
        .await
        .expect("an application session may ask")
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_session_is_told_only_of_what_it_writes_and_reads(pool: PgPool) {
    let (writer, team) = fixture::seed_agent_with_group(&pool, "w555-writer").await;
    let (reader, _) = fixture::seed_agent_with_group(&pool, "w555-reader").await;
    let (stranger, elsewhere) = fixture::seed_agent_with_group(&pool, "w555-stranger").await;
    fixture::seed_membership(&pool, reader, team, "reader").await;
    let scoped = app_sessions(&pool).await;
    let as_agent = |a| {
        let pool = &pool;
        async move { Viewer::resolve(pool, a).await.expect("viewer") }
    };

    let open_source = fixture::seed_public_claim(&pool, stranger, "a public source").await;
    let hidden_source =
        fixture::seed_group_claim(&pool, stranger, elsewhere, "a hidden source").await;
    let holder = |what: &'static str| fixture::seed_group_claim(&pool, writer, team, what);
    let plain = holder("fed by a public claim").await;
    feeds(&pool, open_source, plain).await;
    let by_hidden = holder("fed by a hidden claim").await;
    feeds(&pool, hidden_source, by_hidden).await;
    // The edge itself in the open, so that the source alone decides.
    let by_hidden_openly = holder("fed by a hidden claim over a public edge").await;
    let open_edge = feeds(&pool, hidden_source, by_hidden_openly).await;
    sqlx::query(
        "UPDATE edges SET visibility = 'public', owner_group_id = $2, co_owner_group_id = NULL \
          WHERE id = $1",
    )
    .bind(open_edge)
    .bind(team)
    .execute(&pool)
    .await
    .expect("open the edge");
    let over_hidden_edge = holder("fed over a hidden edge").await;
    let edge = feeds(&pool, open_source, over_hidden_edge).await;
    let over_shared_edge = holder("fed over an edge two groups own").await;
    let shared = feeds(&pool, open_source, over_shared_edge).await;
    let with_hidden_bba = holder("fed, by a BBA that is hidden").await;
    let bba_edge = feeds(&pool, open_source, with_hidden_bba).await;
    for (sql, row) in [
        (
            "UPDATE edges SET visibility = 'group', owner_group_id = $2, co_owner_group_id = NULL \
              WHERE id = $1",
            edge,
        ),
        (
            "UPDATE edges SET co_owner_group_id = $2 WHERE id = $1",
            shared,
        ),
        (
            "UPDATE mass_functions SET visibility = 'group', owner_group_id = $2 \
              WHERE slot_id = $1",
            bba_edge,
        ),
    ] {
        let changed = sqlx::query(sql)
            .bind(row)
            .bind(elsewhere)
            .execute(&pool)
            .await
            .expect("hide the row");
        assert_eq!(changed.rows_affected(), 1, "{sql}");
    }
    let held_elsewhere = fixture::seed_public_claim(&pool, stranger, "another's public one").await;
    feeds(&pool, open_source, held_elsewhere).await;
    event(
        &pool,
        "claim.publicized",
        true,
        json!({ "claim_ids": [open_source, hidden_source] }),
    )
    .await;

    let (writer, reader, stranger) = (
        as_agent(writer).await,
        as_agent(reader).await,
        as_agent(stranger).await,
    );
    let holders = [
        (plain, open_source, true),
        (by_hidden, hidden_source, false),
        (by_hidden_openly, hidden_source, false),
        (over_hidden_edge, open_source, false),
        (over_shared_edge, open_source, false),
        (with_hidden_bba, open_source, false),
        (held_elsewhere, open_source, false),
    ];
    for (n, (holder, source, writers)) in holders.into_iter().enumerate() {
        let pair = vec![(source, holder)];
        assert_eq!(all(&pool, holder, &[]).await, pair, "{n}: maintenance");
        assert!(
            all(&pool, holder, &[source]).await.is_empty(),
            "{n}: left out"
        );
        let want = if writers { pair } else { vec![] };
        assert_eq!(told(&scoped, &writer, holder).await, want, "{n}: writer");
        assert!(
            told(&scoped, &reader, holder).await.is_empty(),
            "{n}: reader"
        );
        if holder != held_elsewhere {
            assert!(
                told(&scoped, &stranger, holder).await.is_empty(),
                "{n}: stranger"
            );
        }
    }
    let unstamped = fixture::downgraded_pool(&pool, "epigraph_app").await;
    let mut conn = unstamped.acquire().await.expect("acquire");
    let none = unfollowed_feeders(&mut conn, &holders.map(|(h, _, _)| h), &[])
        .await
        .expect("asked");
    assert!(none.is_empty(), "a session of nobody: {none:?}");
}

/// The repair's own record names claims, and stays the maintenance session's.
#[sqlx::test(migrations = "../../migrations")]
async fn no_application_session_reads_the_progress_rows(pool: PgPool) {
    let (writer, team) = fixture::seed_agent_with_group(&pool, "w555-writer").await;
    let custodian = fixture::make_custodian(&pool, writer).await;
    let source = fixture::seed_public_claim(&pool, writer, "source").await;
    let holder = fixture::seed_group_claim(&pool, writer, team, "holder").await;
    feeds(&pool, source, holder).await;
    let act = event(
        &pool,
        EVENT_OPERATOR_MOVED,
        true,
        json!({ "claim_ids": [] }),
    )
    .await;
    event(
        &pool,
        EVENT_CONTINUED,
        true,
        json!({ "trigger": { "subject_id": act }, "progress": { "next": [source] } }),
    )
    .await;
    let scoped = app_sessions(&pool).await;
    let viewer = Viewer::resolve(&pool, writer).await.expect("viewer");
    assert_eq!(
        told(&scoped, &viewer, holder).await,
        vec![(source, holder)],
        "PREMISE ({custodian}): the function reads the row"
    );
    let mut tx = scoped.begin_as(&viewer).await.expect("stamped tx");
    let seen: i64 =
        sqlx::query_scalar("SELECT count(*) FROM security_events WHERE event_type = $1")
            .bind(EVENT_CONTINUED)
            .fetch_one(&mut *tx)
            .await
            .expect("count");
    assert_eq!(seen, 0);
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_act_counts_until_its_repair_is_applied(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "w555-acts").await;
    let seed = |what: String| {
        let pool = &pool;
        async move { fixture::seed_public_claim(pool, agent, &what).await }
    };
    for (kind, counts) in [
        ("claim.publicized", true),
        ("claim.shared_with_team", true),
        (EVENT_OPERATOR_MOVED, true),
        ("claim.narrowed", false),
    ] {
        let source = seed(format!("source {kind}")).await;
        let later = seed(format!("named by the progress {kind}")).await;
        let holder = seed(format!("holder {kind}")).await;
        feeds(&pool, source, holder).await;
        feeds(&pool, later, holder).await;
        assert!(all(&pool, holder, &[]).await.is_empty(), "{kind}: no act");
        event(&pool, kind, false, json!({ "claim_ids": [source] })).await;
        assert!(all(&pool, holder, &[]).await.is_empty(), "{kind}: refused");

        // One from before the replay followed any, then one from the first moment.
        let acted = |earlier: &'static str| {
            sqlx::query_scalar::<_, Uuid>(
                "INSERT INTO security_events (event_type, success, details, created_at) \
                 VALUES ($1, true, $2, $3::text::timestamptz - $4::text::interval) RETURNING id",
            )
            .bind(kind)
            .bind(json!({ "claim_ids": [source] }))
            .bind(WIDENING_ACTS_FROM)
            .bind(earlier)
            .fetch_one(&pool)
        };
        acted("1 second").await.expect("record");
        assert!(
            all(&pool, holder, &[]).await.is_empty(),
            "{kind}: historical"
        );
        let act = acted("0 seconds").await.expect("record");
        let first = if counts {
            vec![(source, holder)]
        } else {
            vec![]
        };
        assert_eq!(all(&pool, holder, &[]).await, first, "{kind}: from then on");

        let of_the_act = |cause: &str, more: Value| {
            let mut d = json!({ "cause": cause, "trigger": { "subject_id": act } });
            d["progress"] = more;
            d
        };
        let next = of_the_act("widening", json!({ "next": [later] }));
        event(&pool, EVENT_CONTINUED, true, next).await;
        let mut both = vec![(source, holder), (later, holder)];
        both.sort();
        let second = if counts { both } else { vec![] };
        assert_eq!(all(&pool, holder, &[]).await, second, "{kind}: in passes");
        event(&pool, EVENT_APPLIED, true, of_the_act("retract", json!({}))).await;
        assert_eq!(
            all(&pool, holder, &[]).await,
            second,
            "{kind}: another cause"
        );
        event(
            &pool,
            EVENT_APPLIED,
            true,
            of_the_act("widening", json!({})),
        )
        .await;
        assert!(all(&pool, holder, &[]).await.is_empty(), "{kind}: followed");
    }
}

/// What a function owned by a role outside `epigraph_maintenance` answers: an
/// application session is told of no act but its own, and of no progress row, with
/// no error. The maintenance session, whose own right the policies ask for, still
/// gets the whole answer. `epigraph-tenancy-backfill verify` reports the owner.
#[sqlx::test(migrations = "../../migrations")]
async fn under_a_non_member_owner_an_application_session_misses_what_is_open(pool: PgPool) {
    let (writer, team) = fixture::seed_agent_with_group(&pool, "w555-writer").await;
    let (other, _) = fixture::seed_agent_with_group(&pool, "w555-other").await;
    let mut asked = Vec::new();
    for (what, by) in [
        ("own act", Some(writer)),
        ("another's act", Some(other)),
        ("progress", None),
    ] {
        let source = fixture::seed_public_claim(&pool, other, &format!("source, {what}")).await;
        let holder = fixture::seed_group_claim(&pool, writer, team, what).await;
        feeds(&pool, source, holder).await;
        if let Some(by) = by {
            sqlx::query(
                "INSERT INTO security_events (event_type, success, details, agent_id) \
                 VALUES ('claim.publicized', true, $1, $2)",
            )
            .bind(json!({ "claim_ids": [source] }))
            .bind(by)
            .execute(&pool)
            .await
            .expect("record the act");
        } else {
            let act = event(
                &pool,
                EVENT_OPERATOR_MOVED,
                true,
                json!({ "claim_ids": [] }),
            )
            .await;
            let next =
                json!({ "trigger": { "subject_id": act }, "progress": { "next": [source] } });
            event(&pool, EVENT_CONTINUED, true, next).await;
        }
        asked.push((what, source, holder));
    }
    let scoped = app_sessions(&pool).await;
    let viewer = Viewer::resolve(&pool, writer).await.expect("viewer");
    let answers = || async {
        let mut out = Vec::new();
        for (what, source, holder) in &asked {
            let pair = vec![(*source, *holder)];
            out.push((
                *what,
                told(&scoped, &viewer, *holder).await == pair,
                all(&pool, *holder, &[]).await == pair,
            ));
        }
        out
    };
    assert_eq!(
        answers().await,
        [
            ("own act", true, true),
            ("another's act", true, true),
            ("progress", true, true)
        ],
        "PREMISE: owned by epigraph_maintenance"
    );
    sqlx::query("ALTER FUNCTION epigraph_unfollowed_feeders(uuid[], uuid[]) OWNER TO epigraph_app")
        .execute(&pool)
        .await
        .expect("hand the function over");
    assert_eq!(
        answers().await,
        [
            ("own act", true, true),
            ("another's act", false, true),
            ("progress", false, true)
        ],
        "owned by a role outside it"
    );
}

/// Without 555 an operator's batch and the replay are told of no source, and an act
/// of a caller's session fails. A login that may not execute the function is not
/// taken for a database without it.
#[sqlx::test(migrations = "../../migrations")]
async fn only_the_operators_side_goes_on_without_the_function(pool: PgPool) {
    fn sqlstate(r: Result<Vec<(Uuid, Uuid)>, epigraph_db::DbError>) -> String {
        match r {
            Ok(pairs) => format!("{} pair(s)", pairs.len()),
            Err(epigraph_db::DbError::QueryFailed { source }) => code(Err(source)),
            Err(e) => e.to_string(),
        }
    }
    let (writer, _) = fixture::seed_agent_with_group(&pool, "w555-absent").await;
    let source = fixture::seed_public_claim(&pool, writer, "source").await;
    let holder = fixture::seed_public_claim(&pool, writer, "holder").await;
    feeds(&pool, source, holder).await;
    let act = json!({ "claim_ids": [source] });
    event(&pool, EVENT_OPERATOR_MOVED, true, act).await;
    let mut conn = pool.acquire().await.expect("acquire");
    assert_eq!(
        unfollowed_feeders_if_defined(&mut conn, &[holder], &[])
            .await
            .expect("defined"),
        [(source, holder)]
    );

    sqlx::query(
        "REVOKE EXECUTE ON FUNCTION epigraph_unfollowed_feeders(uuid[], uuid[]) FROM epigraph_app",
    )
    .execute(&pool)
    .await
    .expect("revoke");
    let scoped = app_sessions(&pool).await;
    let viewer = Viewer::resolve(&pool, writer).await.expect("viewer");
    let mut tx = scoped.begin_as(&viewer).await.expect("stamped tx");
    let asked = unfollowed_feeders_if_defined(&mut tx, &[holder], &[]).await;
    assert_eq!(sqlstate(asked), "42501");
    drop(tx);

    sqlx::raw_sql(&repo_file("docs/runbooks/555-undo.sql"))
        .execute(&mut *conn)
        .await
        .expect("undo 555");
    let asked = unfollowed_feeders_if_defined(&mut conn, &[holder], &[]).await;
    assert_eq!(sqlstate(asked), "0 pair(s)");
    let asked = unfollowed_feeders(&mut conn, &[holder], &[]).await;
    assert_eq!(sqlstate(asked), "42883");
}

/// The function is found by its own argument types. A session that has a type of
/// the same name in its temporary schema is not taken for a database without it.
#[sqlx::test(migrations = "../../migrations")]
async fn a_sessions_own_type_named_uuid_does_not_hide_the_function(pool: PgPool) {
    let (writer, _) = fixture::seed_agent_with_group(&pool, "w555-shadow").await;
    let source = fixture::seed_public_claim(&pool, writer, "source").await;
    let holder = fixture::seed_public_claim(&pool, writer, "holder").await;
    feeds(&pool, source, holder).await;
    let act = json!({ "claim_ids": [source] });
    event(&pool, EVENT_OPERATOR_MOVED, true, act).await;
    // Never handed back to the pool: the type stays with this session.
    let mut conn = pool.acquire().await.expect("acquire").detach();
    // The statements that bind ids are prepared before the type exists.
    let before = unfollowed_feeders_if_defined(&mut conn, &[holder], &[]).await;
    assert_eq!(before.expect("PREMISE"), [(source, holder)]);
    sqlx::query("CREATE TYPE pg_temp.uuid AS (x int)")
        .execute(&mut conn)
        .await
        .expect("a type of the same name");
    let after = unfollowed_feeders_if_defined(&mut conn, &[holder], &[]).await;
    assert_eq!(after.expect("defined"), [(source, holder)]);
}

/// The names and the date the function writes out are the ones the Rust side has.
#[test]
fn the_function_writes_the_same_names_and_date_as_the_rust_side() {
    let sql = repo_file("migrations/555_widening_feeders_definer.sql");
    let body = sql.split("AS $$").nth(1).expect("the function's body");
    for name in [
        "claim.publicized",
        "claim.shared_with_team",
        EVENT_PLAN_REVERTED,
        EVENT_OPERATOR_MOVED,
        EVENT_APPLIED,
        EVENT_CONTINUED,
        WIDENING_ACTS_FROM,
    ] {
        assert!(body.contains(&format!("'{name}'")), "{name}");
    }
}

// ── The undo ──

fn repo_file(rel: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(rel),
    )
    .unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// Every policy of `security_events` and the function, its owner and grants.
async fn catalog(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT p::text FROM pg_policies p \
          WHERE schemaname = 'public' AND tablename = 'security_events' \
         UNION ALL \
         SELECT concat_ws(' ', p.proname, md5(p.prosrc), pg_get_userbyid(p.proowner), p.proacl, \
                          p.prosecdef, p.provolatile, p.proconfig) \
           FROM pg_proc p WHERE p.proname = 'epigraph_unfollowed_feeders' \
         ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("catalog")
}

fn code(r: Result<sqlx::postgres::PgQueryResult, sqlx::Error>) -> String {
    match r {
        Ok(_) => "ok".into(),
        Err(e) => e
            .as_database_error()
            .and_then(|d| d.code().map(|c| c.to_string()))
            .unwrap_or_else(|| e.to_string()),
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_undo_restores_514s_policy_and_both_files_refuse_over_another(pool: PgPool) {
    let undo = repo_file("docs/runbooks/555-undo.sql");
    let redo = format!(
        "BEGIN;\n{}\nCOMMIT;",
        repo_file("migrations/555_widening_feeders_definer.sql")
    );
    let as_514 = repo_file("migrations/514_widening_repair_record_maintenance_only.sql");
    let start = catalog(&pool).await;
    let mut conn = pool.acquire().await.expect("acquire");
    for _ in 0..2 {
        assert_eq!(code(sqlx::raw_sql(&undo).execute(&mut *conn).await), "ok");
    }
    let undone = catalog(&pool).await;
    assert_eq!(undone.len(), start.len() - 1, "the function is gone");
    sqlx::raw_sql("DROP POLICY security_events_widening_repair_read ON security_events")
        .execute(&mut *conn)
        .await
        .expect("drop");
    assert_eq!(
        code(sqlx::raw_sql(&redo).execute(&mut *conn).await),
        "55000"
    );
    sqlx::raw_sql("ROLLBACK")
        .execute(&mut *conn)
        .await
        .expect("close");
    assert_eq!(code(sqlx::raw_sql(&undo).execute(&mut *conn).await), "ok");
    sqlx::raw_sql(&as_514)
        .execute(&mut *conn)
        .await
        .expect("514");
    assert_eq!(
        catalog(&pool).await,
        undone,
        "the undo left 514's own policy"
    );
    assert_eq!(code(sqlx::raw_sql(&redo).execute(&mut *conn).await), "ok");
    assert_eq!(catalog(&pool).await, start, "and 555 applies on it again");

    for change in [
        "ALTER POLICY security_events_widening_repair_read ON security_events USING (false)",
        "CREATE OR REPLACE FUNCTION epigraph_unfollowed_feeders(p_holders uuid[], p_except uuid[]) \
         RETURNS TABLE (source_id uuid, holder_id uuid) LANGUAGE sql STABLE SECURITY DEFINER \
         SET search_path = pg_catalog, pg_temp AS 'SELECT NULL::uuid, NULL::uuid WHERE false'",
    ] {
        sqlx::raw_sql(change).execute(&mut *conn).await.expect(change);
        let theirs = catalog(&pool).await;
        assert_eq!(code(sqlx::raw_sql(&undo).execute(&mut *conn).await), "55000");
        sqlx::raw_sql("ROLLBACK").execute(&mut *conn).await.expect("close");
        assert_eq!(catalog(&pool).await, theirs, "{change}");
    }
}
