//! Overlapping evidence writes on ONE claim end with every one of them in the
//! claim's cached belief, over MCP (backlog a9fb90d0; the HTTP twin, with the
//! full account of the race, is
//! `epigraph-api/tests/evidence_submissions_serialize_per_claim.rs`).
//!
//! Connection A stores a BBA on the claim and refolds it (what the HTTP
//! evidence route does) and stays open; the real tool then runs in a task until
//! it is seen waiting on a lock; A commits. A TWIN claim is given the same two
//! writes one after the other, and the two caches must be equal.
//!
//! A fold locks the claim's row itself, so equal caches do not show that a tool
//! took it FIRST. Three tests do, each through something else the order
//! decides: what the tool read ([`report_workflow_outcome_reads_the_claim_after_an_overlapping_write`]),
//! which rows it holds while it waits
//! ([`submit_ds_evidence_holds_no_bba_row_while_it_waits_for_the_claim`]), and
//! what a caller who lost the claim meanwhile is told
//! ([`submit_ds_evidence_answers_not_found_when_the_claim_was_narrowed_meanwhile`]).

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;
use common::*;

use epigraph_auth::{AuthContext, ClientType};
use epigraph_db::visibility::Viewer;
use epigraph_db::{MassFunctionRepository, ScopedPool, SessionGucMode};
use epigraph_mcp::errors::McpError;
use epigraph_mcp::server::EpiGraphMcpFull;
use epigraph_mcp::types::{
    ReportWorkflowOutcomeParams, SubmitDsEvidenceParams, UpdateWithEvidenceParams,
};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::time::{Duration, Instant};
use uuid::Uuid;

/// belief, plausibility, pignistic, the frame the cache records.
type Cache = (Option<f64>, Option<f64>, Option<f64>, Option<Uuid>);

#[derive(Clone, Copy, Debug)]
enum Tool {
    UpdateWithEvidence,
    SubmitDsEvidence,
    ReportWorkflowOutcome,
}

#[derive(Clone)]
struct World {
    pool: PgPool,
    scoped: ScopedPool,
    server: EpiGraphMcpFull,
    /// Two writers of the claims' owner group.
    first: Uuid,
    second: Uuid,
    /// An agent outside it.
    stranger: Uuid,
    frame: Uuid,
    claim: Uuid,
    twin: Uuid,
}

fn human(agent: Uuid) -> AuthContext {
    AuthContext {
        client_id: Uuid::new_v4(),
        agent_id: Some(agent),
        owner_id: Some(Uuid::new_v4()),
        client_type: ClientType::Human,
        scopes: vec!["claims:write".to_string()],
        jti: Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

async fn seed_claim(pool: &PgPool, owner: Uuid, group: Uuid, tag: &str) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.5, $4, true, 'public', $5)",
    )
    .bind(id)
    .bind(format!("serialized evidence {tag} {id}"))
    .bind(&hash)
    .bind(owner)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

async fn world(pool_opts: PgPoolOptions, conn_opts: PgConnectOptions) -> World {
    let pool = pool_opts
        .max_connections(12)
        .connect_with(conn_opts)
        .await
        .expect("test pool");
    let url = fixture::database_url_for(&pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(&pool, "epigraph_app").await;
    let server = build_scoped_test_server(plain, scoped.clone());
    server.server_agent_id().await.expect("server agent");

    let (first, group) = fixture::seed_agent_with_group(&pool, "mcp-serial-first").await;
    let (second, _) = fixture::seed_agent_with_group(&pool, "mcp-serial-second").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "mcp-serial-stranger").await;
    sqlx::query(
        "INSERT INTO group_memberships (group_id, agent_id, wrapped_key_share, epoch, role) \
         VALUES ($1, $2, ''::bytea, 0, 'writer')",
    )
    .bind(group)
    .bind(second)
    .execute(&pool)
    .await
    .expect("seed membership");
    let public = fixture::public_viewer(&pool).await;
    let frame = epigraph_engine::edge_factor::ensure_binary_frame(
        &mut pool.acquire().await.expect("acquire"),
        &public,
    )
    .await
    .expect("binary frame");
    let claim = seed_claim(&pool, first, group, "claim").await;
    let twin = seed_claim(&pool, first, group, "twin").await;
    World {
        pool,
        scoped,
        server,
        first,
        second,
        stranger,
        frame,
        claim,
        twin,
    }
}

/// `w.first`'s BBA stored and the claim refolded, on an open transaction.
async fn open_submission<'a>(
    w: &'a World,
    viewer: &Viewer,
    claim: Uuid,
) -> epigraph_db::ScopedTx<'a> {
    let mut tx = w.scoped.begin_as(viewer).await.expect("begin A");
    MassFunctionRepository::store_with_perspective(
        &mut *tx,
        claim,
        w.frame,
        Some(w.first),
        None,
        &serde_json::json!({"0": 0.6, "0,1": 0.4}),
        None,
        Some("discount"),
        Some(1.0),
        None,
        "unknown",
        None,
    )
    .await
    .expect("A stores its BBA");
    epigraph_engine::edge_factor::recompute_claim_belief_on_frame(&mut tx, viewer, claim, w.frame)
        .await
        .expect("A refolds");
    tx
}

/// The real tool, called by `w.second` over HTTP auth; insist it succeeds.
async fn call(w: World, tool: Tool, claim: Uuid) -> serde_json::Value {
    let caller = w.second;
    call_as(w, caller, tool, claim)
        .await
        .unwrap_or_else(|e| panic!("{tool:?}: {e:?}"))
}

/// The real tool, called by `caller` over HTTP auth.
async fn call_as(
    w: World,
    caller: Uuid,
    tool: Tool,
    claim: Uuid,
) -> Result<serde_json::Value, McpError> {
    let viewer = Viewer::resolve(&w.pool, caller).await.expect("resolve B");
    let auth = human(caller);
    match tool {
        Tool::UpdateWithEvidence => {
            epigraph_mcp::tools::claims::update_with_evidence(
                &w.server,
                &viewer,
                UpdateWithEvidenceParams {
                    submission_id: None,
                    claim_id: claim.to_string(),
                    canonical_name: None,
                    step_index: None,
                    evidence_data: "an overlapping observation".into(),
                    evidence_type: "empirical".into(),
                    supports: true,
                    strength: 0.8,
                    source_url: None,
                    labels: Vec::new(),
                },
                Some(&auth),
            )
            .await
        }
        Tool::SubmitDsEvidence => {
            let params: SubmitDsEvidenceParams = serde_json::from_value(serde_json::json!({
                "claim_id": claim, "frame_id": w.frame, "hypothesis_index": 0,
                "masses": {"0": 0.5, "0,1": 0.5}, "reliability": 1.0,
            }))
            .expect("SubmitDsEvidenceParams");
            epigraph_mcp::tools::ds::submit_ds_evidence(&w.server, &viewer, params, Some(&auth))
                .await
        }
        Tool::ReportWorkflowOutcome => {
            let params: ReportWorkflowOutcomeParams = serde_json::from_value(serde_json::json!({
                "workflow_id": claim, "success": true, "execution_log": [],
                "outcome_details": "an overlapping run",
            }))
            .expect("ReportWorkflowOutcomeParams");
            epigraph_mcp::tools::workflows::report_workflow_outcome(
                &w.server,
                &viewer,
                params,
                Some(&auth),
            )
            .await
        }
    }
    .map(|r| first_text(&r))
}

async fn cache(w: &World, claim: Uuid) -> Cache {
    sqlx::query_as(
        "SELECT belief, plausibility, pignistic_prob, belief_frame_id FROM claims WHERE id = $1",
    )
    .bind(claim)
    .fetch_one(&w.pool)
    .await
    .expect("read the cache")
}

/// Wait until a backend of this database waits on a lock; panic when the task
/// finishes first (it never overlapped A) or the deadline passes.
async fn until_blocked<T>(pool: &PgPool, task: &tokio::task::JoinHandle<T>) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
              WHERE datname = current_database() AND wait_event_type = 'Lock' \
                AND pid <> pg_backend_pid()",
        )
        .fetch_one(pool)
        .await
        .expect("read pg_stat_activity");
        if waiting >= 1 {
            return;
        }
        assert!(
            !task.is_finished(),
            "the tool finished while the first write was still open: nothing overlapped"
        );
        assert!(Instant::now() < deadline, "the tool never reached a lock");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn overlap(w: World, tool: Tool) {
    let viewer = Viewer::resolve(&w.pool, w.first).await.expect("resolve A");
    open_submission(&w, &viewer, w.twin)
        .await
        .commit()
        .await
        .expect("the twin's first");
    let first_only = cache(&w, w.twin).await;
    call(w.clone(), tool, w.twin).await;
    let both = cache(&w, w.twin).await;
    assert_ne!(
        first_only.0, both.0,
        "CALIBRATION: the tool's submission moves the belief"
    );

    let a = open_submission(&w, &viewer, w.claim).await;
    let b = tokio::spawn(call(w.clone(), tool, w.claim));
    until_blocked(&w.pool, &b).await;
    a.commit().await.expect("commit A");
    tokio::time::timeout(Duration::from_secs(60), b)
        .await
        .expect("the tool hung")
        .expect("the tool's submission");

    assert_eq!(
        cache(&w, w.claim).await,
        both,
        "{tool:?}: the overlapping submissions must end where the sequential ones did"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn update_with_evidence_folds_an_overlapping_submission(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    overlap(world(pool_opts, conn_opts).await, Tool::UpdateWithEvidence).await;
}

/// A guard, not a red-first proof: the tool already took the claim's row before
/// its fold, by the Beta track's UPDATE (`ds_divergence::apply_beta_update`).
/// That is after its BBA store and skipped for an identical resubmission; the
/// lock is now taken before both.
#[sqlx::test(migrations = "../../migrations")]
async fn submit_ds_evidence_folds_an_overlapping_submission(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    overlap(world(pool_opts, conn_opts).await, Tool::SubmitDsEvidence).await;
}

/// The outcome's answer and its truth update start from the claim as the
/// overlapping write left it, not as it was when the report arrived.
#[sqlx::test(migrations = "../../migrations")]
async fn report_workflow_outcome_reads_the_claim_after_an_overlapping_write(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    const LEFT_BY_A: f64 = 0.8;
    let w = world(pool_opts, conn_opts).await;
    let viewer = Viewer::resolve(&w.pool, w.first).await.expect("resolve A");
    // A's write: its BBA, the refold, and a new truth value.
    let open = |claim: Uuid| {
        let (w, viewer) = (&w, &viewer);
        async move {
            let mut tx = open_submission(w, viewer, claim).await;
            sqlx::query("UPDATE claims SET truth_value = $2 WHERE id = $1")
                .bind(claim)
                .bind(LEFT_BY_A)
                .execute(&mut *tx)
                .await
                .expect("A sets the truth value");
            tx
        }
    };
    let truth = |claim: Uuid| {
        let pool = w.pool.clone();
        async move {
            sqlx::query_scalar::<_, f64>("SELECT truth_value FROM claims WHERE id = $1")
                .bind(claim)
                .fetch_one(&pool)
                .await
                .expect("read the truth value")
        }
    };

    open(w.twin).await.commit().await.expect("the twin's first");
    let sequential = call(w.clone(), Tool::ReportWorkflowOutcome, w.twin).await;
    assert_eq!(
        sequential["truth_before"].as_f64(),
        Some(LEFT_BY_A),
        "CALIBRATION: {sequential}"
    );

    let a = open(w.claim).await;
    let b = tokio::spawn(call(w.clone(), Tool::ReportWorkflowOutcome, w.claim));
    until_blocked(&w.pool, &b).await;
    a.commit().await.expect("commit A");
    let overlapped = tokio::time::timeout(Duration::from_secs(60), b)
        .await
        .expect("the tool hung")
        .expect("the tool's report");

    for field in ["truth_before", "truth_after"] {
        assert_eq!(
            overlapped[field], sequential[field],
            "{field}: {overlapped} against {sequential}"
        );
    }
    assert_eq!(cache(&w, w.claim).await, cache(&w, w.twin).await);
    assert_eq!(truth(w.claim).await, truth(w.twin).await);
}

/// No deadlock with a writer that locks the claim row and then its BBAs (a
/// visibility change): the tool waits for the claim holding no BBA row. The
/// caller RESUBMITS, so its store updates a row the other writer also needs.
#[sqlx::test(migrations = "../../migrations")]
async fn submit_ds_evidence_holds_no_bba_row_while_it_waits_for_the_claim(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    call(w.clone(), Tool::SubmitDsEvidence, w.claim).await;
    // The caller's row as an earlier, different submission left it, so the
    // resubmission writes it.
    let changed = sqlx::query(
        "UPDATE mass_functions SET masses = '{\"0\": 0.2, \"0,1\": 0.8}' WHERE claim_id = $1",
    )
    .bind(w.claim)
    .execute(&w.pool)
    .await
    .expect("seed the earlier submission");
    assert_eq!(changed.rows_affected(), 1, "CALIBRATION: one BBA");

    let mut a = w.pool.begin().await.expect("begin A");
    sqlx::query("SELECT 1 FROM claims WHERE id = $1 FOR UPDATE")
        .bind(w.claim)
        .execute(&mut *a)
        .await
        .expect("A locks the claim");
    let b = tokio::spawn(call(w.clone(), Tool::SubmitDsEvidence, w.claim));
    until_blocked(&w.pool, &b).await;
    sqlx::query("UPDATE claims SET visibility = 'group' WHERE id = $1")
        .bind(w.claim)
        .execute(&mut *a)
        .await
        .expect("A changes the claim and its BBAs while the tool waits");
    a.commit().await.expect("commit A");
    tokio::time::timeout(Duration::from_secs(60), b)
        .await
        .expect("the tool hung")
        .expect("the tool's resubmission");

    let rows: Vec<(String, f64)> = sqlx::query_as(
        "SELECT visibility::text, (masses->>'0')::float8 FROM mass_functions WHERE claim_id = $1",
    )
    .bind(w.claim)
    .fetch_all(&w.pool)
    .await
    .expect("read the BBAs");
    assert_eq!(
        rows,
        vec![("group".to_string(), 0.5)],
        "both writes landed: the visibility reached the BBA and the resubmission replaced it"
    );
}

/// A claim narrowed out of the caller's audience while the call waited is
/// "not found", word for word what a call made afterwards is told, and
/// nothing is stored.
#[sqlx::test(migrations = "../../migrations")]
async fn submit_ds_evidence_answers_not_found_when_the_claim_was_narrowed_meanwhile(
    pool_opts: PgPoolOptions,
    conn_opts: PgConnectOptions,
) {
    let w = world(pool_opts, conn_opts).await;
    let submit = || call_as(w.clone(), w.stranger, Tool::SubmitDsEvidence, w.claim);

    let mut a = w.pool.begin().await.expect("begin A");
    sqlx::query("UPDATE claims SET visibility = 'group' WHERE id = $1")
        .bind(w.claim)
        .execute(&mut *a)
        .await
        .expect("A narrows the claim");
    let b = tokio::spawn(submit());
    until_blocked(&w.pool, &b).await;
    a.commit().await.expect("commit A");
    let overlapped = tokio::time::timeout(Duration::from_secs(60), b)
        .await
        .expect("the tool hung")
        .expect("the task")
        .expect_err("the caller no longer reads the claim");
    let afterwards = submit().await.expect_err("nor afterwards");

    assert_eq!(
        (overlapped.code, &overlapped.message),
        (afterwards.code, &afterwards.message),
    );
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM mass_functions WHERE claim_id = $1")
        .bind(w.claim)
        .fetch_one(&w.pool)
        .await
        .expect("count the BBAs");
    assert_eq!(stored, 0, "nothing was stored");
}
