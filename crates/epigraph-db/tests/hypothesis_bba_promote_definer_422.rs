//! Migration 422 (backlog 4146768d): a promotion MOVES every BBA of the
//! hypothesis from `hypothesis_assessment` to `research_validity` through
//! `epigraph_promote_hypothesis_bbas`, and an analysis's BBA has its own slot
//! kind, `analysis`.
//!
//! Every definer call under test runs on a pool whose connections are
//! `SET SESSION AUTHORIZATION epigraph_app`, stamped as `ScopedPool::begin_as`
//! stamps a request; fixtures are seeded and read back on the superuser pool.
//!
//! * `the_writer_moves_every_bba_of_its_promoted_hypothesis_in_place`: the
//!   writer's own row, ANOTHER agent's row owned by that agent's group, and a
//!   retracted row all move, each keeping its id, owner group and author; a
//!   row of another claim and a row of the hypothesis on a third frame stay.
//! * [`a_session_that_does_not_write_the_claim_is_refused`]: BPB01 (42501),
//!   nothing moves. [`an_unpromoted_hypothesis_keeps_its_bbas`]: BPB02.
//! * `a_key_research_validity_already_holds_is_refused_not_merged`: BPB04
//!   (23505), nothing moves.
//! * [`the_analysis_slot_kind_is_admitted_and_others_are_not`].
//! * [`the_definer_is_a_pinned_maintenance_owned_app_executable_function`].
//! * [`the_422_undo_refuses_an_analysis_row_then_removes_422`].
//!
//! # Verified to fail
//!
//! * Without migration 422 every definer call is 42883 and the `analysis`
//!   insert is 23514, so each test fails on its first call.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use sqlx::{Executor, PgPool};
use uuid::Uuid;

fn csv(ids: &[Uuid]) -> String {
    ids.iter()
        .map(Uuid::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// A pool of `epigraph_app` connections stamped for `agent`.
async fn stamped_app_pool(pool: &PgPool, agent: Uuid) -> PgPool {
    let v = Viewer::resolve(pool, agent).await.expect("resolve viewer");
    let groups = csv(v.group_bind().expect("scoped viewer"));
    let writable = csv(v.writable_groups());
    let url = fixture::database_url_for(pool).await;
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .after_connect(move |conn, _meta| {
            let (groups, writable) = (groups.clone(), writable.clone());
            Box::pin(async move {
                conn.execute("SET SESSION AUTHORIZATION epigraph_app")
                    .await?;
                sqlx::query(
                    "SELECT set_config('epigraph.group_ids', $1, false), \
                            set_config('epigraph.writable_group_ids', $2, false), \
                            set_config('epigraph.principal_id', $3, false)",
                )
                .bind(groups)
                .bind(writable)
                .bind(agent.to_string())
                .execute(&mut *conn)
                .await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .expect("stamped app pool")
}

async fn ensure_frame(pool: &PgPool, name: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) VALUES ($1, ARRAY['true','false']::text[]) \
         ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name RETURNING id",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|e| panic!("seed {name} frame: {e}"))
}

async fn set_status(pool: &PgPool, claim: Uuid, status: &str) {
    sqlx::query(
        "UPDATE claims SET properties = properties || jsonb_build_object('hypothesis_status', $2::text) \
          WHERE id = $1",
    )
    .bind(claim)
    .bind(status)
    .execute(pool)
    .await
    .expect("set hypothesis status");
}

/// Seed one BBA row on the superuser pool; `slot` is `(kind, id)`.
async fn seed_bba(
    pool: &PgPool,
    claim: Uuid,
    frame: Uuid,
    agent: Uuid,
    slot: Option<(&str, Uuid)>,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses, \
                                     combination_method, slot_kind, slot_id) \
         VALUES ($1, $2, $3, '{\"0\": 0.6, \"0,1\": 0.4}'::jsonb, 'error_derived', $4, $5) \
         RETURNING id",
    )
    .bind(claim)
    .bind(frame)
    .bind(agent)
    .bind(slot.map(|(k, _)| k.to_string()))
    .bind(slot.map(|(_, id)| id))
    .fetch_one(pool)
    .await
    .expect("seed BBA")
}

/// `(frame, owner group, author)` of a row.
async fn row_of(pool: &PgPool, id: Uuid) -> (Uuid, Option<Uuid>, Option<Uuid>) {
    sqlx::query_as(
        "SELECT frame_id, owner_group_id, source_agent_id FROM mass_functions WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("read BBA row")
}

async fn refused(app: &PgPool, claim: Option<Uuid>, what: &str) -> (String, String) {
    match sqlx::query_scalar::<_, i64>("SELECT public.epigraph_promote_hypothesis_bbas($1)")
        .bind(claim)
        .fetch_one(app)
        .await
    {
        Ok(n) => panic!("{what}: the definer moved {n} BBA(s)"),
        Err(e) => {
            let d = e
                .as_database_error()
                .unwrap_or_else(|| panic!("{what}: not a database error: {e}"));
            (
                d.code().map(|c| c.to_string()).unwrap_or_default(),
                d.message().to_string(),
            )
        }
    }
}

struct World {
    writer: Uuid,
    other_agent: Uuid,
    stranger: Uuid,
    hyp: Uuid,
    rv: Uuid,
    third: Uuid,
    claim: Uuid,
    bystander: Uuid,
}

async fn world(pool: &PgPool, label: &str) -> World {
    let hyp = ensure_frame(pool, "hypothesis_assessment").await;
    let rv = ensure_frame(pool, "research_validity").await;
    let third = ensure_frame(pool, &format!("f422 third {}", Uuid::new_v4())).await;
    let (writer, group) = fixture::seed_agent_with_group(pool, &format!("{label}-writer")).await;
    let (other_agent, _) = fixture::seed_agent_with_group(pool, &format!("{label}-other")).await;
    let (stranger, _) = fixture::seed_agent_with_group(pool, &format!("{label}-stranger")).await;
    // PUBLIC, owned by the writer's group, so another agent may attach a
    // (writer-owned) BBA to it.
    let claim = Uuid::new_v4();
    let hash: Vec<u8> = claim.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5)",
    )
    .bind(claim)
    .bind(format!("f422 claim {claim}"))
    .bind(&hash)
    .bind(writer)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed the public hypothesis");
    let bystander =
        fixture::seed_group_claim(pool, writer, group, &format!("f422 by {}", Uuid::new_v4()))
            .await;
    set_status(pool, claim, "promoted").await;
    set_status(pool, bystander, "promoted").await;
    World {
        writer,
        other_agent,
        stranger,
        hyp,
        rv,
        third,
        claim,
        bystander,
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_writer_moves_every_bba_of_its_promoted_hypothesis_in_place(pool: PgPool) {
    let w = world(&pool, "f422-move").await;
    let own = seed_bba(
        &pool,
        w.claim,
        w.hyp,
        w.writer,
        Some(("analysis", Uuid::new_v4())),
    )
    .await;
    let own2 = seed_bba(
        &pool,
        w.claim,
        w.hyp,
        w.writer,
        Some(("analysis", Uuid::new_v4())),
    )
    .await;
    // Another agent's row, written by that agent on the application role
    // onto the (public) hypothesis it cannot write: 114 makes it owned by
    // the WRITER's group, outside the promoter's writable set.
    let other_app = stamped_app_pool(&pool, w.other_agent).await;
    let theirs: Uuid = sqlx::query_scalar(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses, \
                                     combination_method, slot_kind, slot_id) \
         VALUES ($1, $2, $3, '{\"0\": 0.7, \"0,1\": 0.3}'::jsonb, 'edge_factor', 'edge', $4) \
         RETURNING id",
    )
    .bind(w.claim)
    .bind(w.hyp)
    .bind(w.other_agent)
    .bind(Uuid::new_v4())
    .fetch_one(&other_app)
    .await
    .expect("the other agent attaches its BBA to the public hypothesis");
    let other_group: Uuid =
        sqlx::query_scalar("SELECT owner_group_id FROM mass_functions WHERE id = $1")
            .bind(theirs)
            .fetch_one(&pool)
            .await
            .unwrap();
    let retracted = seed_bba(&pool, w.claim, w.hyp, w.other_agent, None).await;
    sqlx::query(
        "UPDATE mass_functions SET retracted_at = now(), retracted_by = $2, \
                retract_reason = 'fixture' WHERE id = $1",
    )
    .bind(retracted)
    .bind(w.other_agent)
    .execute(&pool)
    .await
    .expect("retract");
    let elsewhere = seed_bba(&pool, w.claim, w.third, w.writer, None).await;
    let bystander = seed_bba(&pool, w.bystander, w.hyp, w.writer, None).await;

    let before: Vec<_> = futures_rows(&pool, &[own, own2, theirs, retracted]).await;
    let writer_groups = Viewer::resolve(&pool, w.writer)
        .await
        .expect("writer viewer")
        .writable_groups()
        .to_vec();
    assert!(
        !writer_groups.contains(&other_group),
        "CALIBRATION: the other agent's row is owned outside the writer's groups"
    );
    assert_eq!(before[2].1, Some(other_group));

    let app = stamped_app_pool(&pool, w.writer).await;
    let moved: i64 = sqlx::query_scalar("SELECT public.epigraph_promote_hypothesis_bbas($1)")
        .bind(w.claim)
        .fetch_one(&app)
        .await
        .expect("the definer runs for the claim's writer");
    assert_eq!(
        moved, 4,
        "every row of the claim on hypothesis_assessment moves"
    );

    let after = futures_rows(&pool, &[own, own2, theirs, retracted]).await;
    for ((b, a), id) in before
        .iter()
        .zip(&after)
        .zip([own, own2, theirs, retracted])
    {
        assert_eq!(a.0, w.rv, "row {id} is on research_validity");
        assert_eq!(
            (a.1, a.2),
            (b.1, b.2),
            "row {id} keeps its owner group and author"
        );
    }
    let still_retracted: bool =
        sqlx::query_scalar("SELECT retracted_at IS NOT NULL FROM mass_functions WHERE id = $1")
            .bind(retracted)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(still_retracted, "a retracted row moves retracted");
    assert_eq!(
        row_of(&pool, elsewhere).await.0,
        w.third,
        "a third frame's row stays"
    );
    assert_eq!(
        row_of(&pool, bystander).await.0,
        w.hyp,
        "another claim's row stays"
    );
}

async fn futures_rows(pool: &PgPool, ids: &[Uuid]) -> Vec<(Uuid, Option<Uuid>, Option<Uuid>)> {
    let mut out = Vec::new();
    for id in ids {
        out.push(row_of(pool, *id).await);
    }
    out
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_session_that_does_not_write_the_claim_is_refused(pool: PgPool) {
    let w = world(&pool, "f422-stranger").await;
    let row = seed_bba(&pool, w.claim, w.hyp, w.writer, None).await;
    let app = stamped_app_pool(&pool, w.stranger).await;
    let (code, msg) = refused(&app, Some(w.claim), "stranger").await;
    assert_eq!(code, "42501", "{msg}");
    assert!(msg.starts_with("BPB01"), "{msg}");
    assert_eq!(row_of(&pool, row).await.0, w.hyp, "nothing moved");
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_unpromoted_hypothesis_keeps_its_bbas(pool: PgPool) {
    let w = world(&pool, "f422-active").await;
    set_status(&pool, w.claim, "active").await;
    let row = seed_bba(&pool, w.claim, w.hyp, w.writer, None).await;
    let app = stamped_app_pool(&pool, w.writer).await;
    let (code, msg) = refused(&app, Some(w.claim), "unpromoted").await;
    assert_eq!(code, "55000", "{msg}");
    assert!(msg.starts_with("BPB02"), "{msg}");
    assert_eq!(row_of(&pool, row).await.0, w.hyp, "nothing moved");
    let (code, _) = refused(&app, None, "NULL claim").await;
    assert_eq!(code, "22004");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_key_research_validity_already_holds_is_refused_not_merged(pool: PgPool) {
    let w = world(&pool, "f422-collide").await;
    let slot = Uuid::new_v4();
    let fine = seed_bba(
        &pool,
        w.claim,
        w.hyp,
        w.writer,
        Some(("analysis", Uuid::new_v4())),
    )
    .await;
    let source = seed_bba(&pool, w.claim, w.hyp, w.writer, Some(("edge", slot))).await;
    let held = seed_bba(&pool, w.claim, w.rv, w.writer, Some(("edge", slot))).await;
    let app = stamped_app_pool(&pool, w.writer).await;
    let (code, msg) = refused(&app, Some(w.claim), "collision").await;
    assert_eq!(code, "23505", "{msg}");
    assert!(msg.starts_with("BPB04"), "{msg}");
    // The definer counts with its own rights, across rows the caller may not
    // read, and the route returns this text in its 409: it names no count.
    assert!(
        msg.starts_with(&format!("BPB04: a BBA row of claim {} on", w.claim)),
        "the refusal names the claim, not a row count: {msg}"
    );
    assert_eq!(
        row_of(&pool, fine).await.0,
        w.hyp,
        "nothing moved, not even a free row"
    );
    assert_eq!(
        row_of(&pool, source).await.0,
        w.hyp,
        "the colliding row stays"
    );
    assert_eq!(
        row_of(&pool, held).await.0,
        w.rv,
        "the held row is untouched"
    );

    // The repository answers it as a state refusal, with the definer's text.
    let mut conn = app.acquire().await.unwrap();
    match epigraph_db::MassFunctionRepository::promote_hypothesis_bbas(&mut conn, w.claim).await {
        Err(epigraph_db::DbError::Refused { kind, message }) => {
            assert_eq!(kind, epigraph_db::RefusalKind::State);
            assert!(message.starts_with("BPB04"), "{message}");
        }
        other => panic!("expected a state refusal, got {other:?}"),
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_analysis_slot_kind_is_admitted_and_others_are_not(pool: PgPool) {
    let w = world(&pool, "f422-kind").await;
    let a1 = seed_bba(
        &pool,
        w.claim,
        w.hyp,
        w.writer,
        Some(("analysis", Uuid::new_v4())),
    )
    .await;
    let a2 = seed_bba(
        &pool,
        w.claim,
        w.hyp,
        w.writer,
        Some(("analysis", Uuid::new_v4())),
    )
    .await;
    assert_ne!(a1, a2, "two analyses by one agent are two rows");
    let bogus = sqlx::query(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses, slot_kind, slot_id) \
         VALUES ($1, $2, $3, '{\"0,1\": 1.0}'::jsonb, 'observation', $4)",
    )
    .bind(w.claim)
    .bind(w.hyp)
    .bind(w.writer)
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await
    .expect_err("an unknown slot kind is refused");
    assert_eq!(
        bogus.as_database_error().and_then(|d| d.code()).as_deref(),
        Some("23514")
    );
    let row: epigraph_db::MassFunctionRow =
        sqlx::query_as("SELECT * FROM mass_functions WHERE id = $1")
            .bind(a1)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        matches!(row.slot(), Some(epigraph_db::BbaSlot::Analysis(_))),
        "the reader names the analysis slot: {:?}",
        row.slot()
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_definer_is_a_pinned_maintenance_owned_app_executable_function(pool: PgPool) {
    let (secdef, owner, config, public_exec, app_exec, maint_exec): (
        bool,
        String,
        Vec<String>,
        bool,
        bool,
        bool,
    ) = sqlx::query_as(
        "SELECT p.prosecdef, p.proowner::regrole::text, COALESCE(p.proconfig, '{}'), \
                EXISTS (SELECT 1 FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a \
                         WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE'), \
                has_function_privilege('epigraph_app', p.oid, 'EXECUTE'), \
                has_function_privilege('epigraph_maintenance', p.oid, 'EXECUTE') \
           FROM pg_proc p \
          WHERE p.oid = 'public.epigraph_promote_hypothesis_bbas(uuid)'::regprocedure",
    )
    .fetch_one(&pool)
    .await
    .expect("catalog");
    assert!(secdef, "SECURITY DEFINER");
    assert_eq!(owner, "epigraph_maintenance");
    assert_eq!(config, vec!["search_path=pg_catalog, pg_temp".to_string()]);
    assert!(!public_exec, "no PUBLIC EXECUTE");
    assert!(app_exec, "the request DSN calls it");
    assert!(maint_exec);
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_422_undo_refuses_an_analysis_row_then_removes_422(pool: PgPool) {
    let undo = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/runbooks/422-undo.sql"),
    )
    .expect("read the 422 undo runbook");
    let w = world(&pool, "f422-undo").await;
    let row = seed_bba(
        &pool,
        w.claim,
        w.hyp,
        w.writer,
        Some(("analysis", Uuid::new_v4())),
    )
    .await;
    let mut conn = pool.acquire().await.expect("acquire");
    let err = sqlx::raw_sql(&undo)
        .execute(&mut *conn)
        .await
        .expect_err("the undo refuses while an analysis row exists");
    // The runbook's own BEGIN is left open and aborted on this connection.
    sqlx::raw_sql("ROLLBACK")
        .execute(&mut *conn)
        .await
        .expect("roll the refused undo back");
    drop(conn);
    assert_eq!(
        err.as_database_error().and_then(|d| d.code()).as_deref(),
        Some("55000"),
        "{err}"
    );
    // The definer is still there.
    let still: bool = sqlx::query_scalar(
        "SELECT to_regprocedure('public.epigraph_promote_hypothesis_bbas(uuid)') IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(still, "a refused undo changes nothing");

    sqlx::query("DELETE FROM mass_functions WHERE id = $1")
        .bind(row)
        .execute(&pool)
        .await
        .expect("clear the analysis row");
    for run in ["first", "second"] {
        sqlx::raw_sql(&undo)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("the {run} run of the undo applies: {e}"));
    }
    let gone: bool = sqlx::query_scalar(
        "SELECT to_regprocedure('public.epigraph_promote_hypothesis_bbas(uuid)') IS NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(gone, "the definer is dropped");
    let refused = sqlx::query(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses, slot_kind, slot_id) \
         VALUES ($1, $2, $3, '{\"0,1\": 1.0}'::jsonb, 'analysis', $4)",
    )
    .bind(w.claim)
    .bind(w.hyp)
    .bind(w.writer)
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await
    .expect_err("372's kind list is back");
    assert_eq!(
        refused
            .as_database_error()
            .and_then(|d| d.code())
            .as_deref(),
        Some("23514")
    );
    let dedup_moved_ok = sqlx::query(
        "INSERT INTO mass_functions (claim_id, frame_id, source_agent_id, masses, slot_kind, slot_id) \
         VALUES ($1, $2, $3, '{\"0,1\": 1.0}'::jsonb, 'dedup_moved', $4)",
    )
    .bind(w.claim)
    .bind(w.rv)
    .bind(w.writer)
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await;
    assert!(
        dedup_moved_ok.is_ok(),
        "372's kinds still admitted: {dedup_moved_ok:?}"
    );
}
