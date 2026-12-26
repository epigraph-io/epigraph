//! Recall audit-log WIRING (backlog 8cbffa0e / design F5).
//!
//! The repo contract is pinned in `epigraph-db/tests/recall_event_test.rs`.
//! What those cannot see is whether the recall handler actually logs — and
//! whether it logs the ids it really returned. A recall that silently writes
//! nothing would pass every repo test.

#[path = "viewer_fixture.rs"]
mod fixture;

use chrono::TimeZone;
use epigraph_mcp::tools::memory::recall;
use epigraph_mcp::tools::recall::__test_only::recall_with_context_with_pgvec;
use epigraph_mcp::tools::recall::RecallWithContextParams;
use epigraph_mcp::types::RecallParams;
use sqlx::PgPool;
use uuid::Uuid;

/// A server WITH a `ScopedPool`, the shape `main` builds on both transports.
///
/// Required, not incidental: the audit owner is now read on a transaction
/// stamped from the request principal's own viewer, never minted on the
/// unstamped pool (#493, `tools/recall.rs::recall_audit_owner_group`). A server
/// with no `ScopedPool` has no such transaction and DROPS the audit row.
async fn build_test_server(pool: PgPool) -> epigraph_mcp::EpiGraphMcpFull {
    use epigraph_crypto::AgentSigner;
    use epigraph_mcp::embed::McpEmbedder;
    use epigraph_mcp::EpiGraphMcpFull;
    let scoped = fixture::scoped_pool(&pool).await;
    let signer = AgentSigner::from_bytes(&[0u8; 32]).expect("signer");
    let embedder = McpEmbedder::new(pool.clone(), None);
    EpiGraphMcpFull::new(pool, signer, embedder, /*read_only=*/ false).with_scoped_pool(scoped)
}

/// A viewer for a REAL principal — an agent row with a personal group.
///
/// `fixture::public_viewer` resolves the NIL uuid, which is not an agent and
/// therefore has no group that could own an audit row. That was harmless while
/// the row's owner came from the MCP process identity; it is not harmless now
/// that the owner comes from the request principal, and the audit write
/// correctly DROPS rather than widening when the principal cannot own anything.
/// `tools/viewer.rs::request_viewer` never produces a nil principal on either
/// transport, so this fixture is the realistic one and the nil viewer was
/// modelling an unreachable state.
async fn principal_viewer(pool: &PgPool) -> epigraph_db::Viewer {
    let (principal, _group) = fixture::seed_agent_with_group(pool, "audit-wiring").await;
    epigraph_db::Viewer::resolve(pool, principal)
        .await
        .expect("resolve the request principal")
}

async fn seed_agent(pool: &PgPool) -> Uuid {
    sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO agents (public_key, display_name, agent_type, labels)
         VALUES (sha256(gen_random_uuid()::text::bytea), 'test-audit-wiring', 'system', ARRAY['test'])
         RETURNING id",
    )
    .fetch_one(pool).await.expect("seed agent")
}

async fn seed_claim(pool: &PgPool, agent: Uuid, content: &str) -> Uuid {
    sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current, labels)
         VALUES ($1, sha256($1::bytea), 0.8, $2, true, ARRAY['auditfixture']) RETURNING id",
    )
    .bind(content)
    .bind(agent)
    .fetch_one(pool)
    .await
    .expect("seed claim")
}

fn params(query: &str) -> RecallParams {
    RecallParams {
        space: None,
        query: query.to_string(),
        min_truth: Some(0.0),
        limit: Some(10),
        tags: vec!["auditfixture".to_string()],
        agent_id: None,
        frame_id: None,
        perspective_id: None,
        viewer_lens: None,
        include_workflows: false,
        exclude_contested: false,
        since: None,
        // Theme scope / paging (backlog c95a2509) default to unscoped here: this
        // fixture pins a different axis, and None/None/None is byte-identical to
        // the pre-theme behaviour.
        theme_id: None,
        theme_label: None,
        offset: None,
        epistemic_partition: false,
        diversity_radius: None,
        route: None,
        include_superseded: None,
        recency_weight: None,
        half_life_days: None,
        retention_diagnostics: None,
    }
}

/// A recall writes an audit row containing exactly the claim ids it returned.
/// Polls briefly because the write is intentionally spawned, not awaited.
#[sqlx::test(migrations = "../../migrations")]
async fn recall_logs_the_claim_ids_it_returned(pool: PgPool) {
    let viewer = principal_viewer(&pool).await;
    let agent = seed_agent(&pool).await;
    let hit = seed_claim(&pool, agent, "wextonium audit fixture").await;

    let server = build_test_server(pool.clone()).await;
    let out = recall(&server, &viewer, params("wextonium"))
        .await
        .expect("recall ok");

    // Confirm recall itself returned the claim.
    let text = out
        .content
        .iter()
        .find_map(|c| c.as_text().map(|t| t.text.clone()))
        .unwrap();
    let env: serde_json::Value = serde_json::from_str(&text).unwrap();
    let returned: Vec<String> = env["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["claim_id"].as_str().unwrap().to_string())
        .collect();
    assert!(
        returned.contains(&hit.to_string()),
        "fixture must be retrieved"
    );

    // The audit write is fire-and-forget: poll rather than assume it landed.
    let mut logged: Option<(String, Vec<Uuid>)> = None;
    for _ in 0..50 {
        let rows = sqlx::query!(
            "SELECT tool, query_text, returned_claim_ids FROM recall_events ORDER BY created_at DESC LIMIT 1"
        )
        .fetch_optional(&pool).await.unwrap();
        if let Some(r) = rows {
            logged = Some((r.query_text, r.returned_claim_ids));
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let (query_text, ids) = logged.expect("recall must write an audit row");
    assert_eq!(query_text, "wextonium");
    assert!(
        ids.contains(&hit),
        "the audit row must record the ids actually returned, not an empty set"
    );
}

/// The audit write must not be able to break a recall. With the table
/// dropped the log write fails, and recall must still serve its results.
#[sqlx::test(migrations = "../../migrations")]
async fn recall_survives_a_failing_audit_write(pool: PgPool) {
    let viewer = principal_viewer(&pool).await;
    let agent = seed_agent(&pool).await;
    let hit = seed_claim(&pool, agent, "brentalix resilience fixture").await;

    // Break the audit path underneath the handler.
    sqlx::query("DROP TABLE recall_events")
        .execute(&pool)
        .await
        .expect("drop");

    let server = build_test_server(pool.clone()).await;
    let out = recall(&server, &viewer, params("brentalix"))
        .await
        .expect("recall must succeed even when the audit log is unwritable");

    let text = out
        .content
        .iter()
        .find_map(|c| c.as_text().map(|t| t.text.clone()))
        .unwrap();
    let env: serde_json::Value = serde_json::from_str(&text).unwrap();
    let returned: Vec<String> = env["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["claim_id"].as_str().unwrap().to_string())
        .collect();
    assert!(
        returned.contains(&hit.to_string()),
        "results are served despite the audit failure — best-effort, never blocking"
    );
}

/// A windowed retrieval must be RECONSTRUCTABLE from its audit row.
///
/// `since` changes which claims a query can return, so an audit row that
/// records the query but not the window cannot settle "what did this agent
/// actually see?" — the same `query_text` with and without a window are
/// different retrievals.
///
/// Scope: this pins the `recall` tool only — its `WHERE tool = 'recall'`
/// filter cannot see `recall_with_context` rows. The other half of G8.2 is
/// pinned by `since_is_recorded_in_recall_with_context_audit_params` and
/// `since_is_recorded_on_the_empty_recall_with_context_audit_row` below.
#[sqlx::test(migrations = "../../migrations")]
async fn since_is_recorded_in_recall_audit_params(pool: PgPool) {
    let viewer = principal_viewer(&pool).await;
    let agent = seed_agent(&pool).await;
    seed_claim(&pool, agent, "quorbiline audit window fixture").await;

    let since = chrono::Utc
        .with_ymd_and_hms(2025, 6, 1, 0, 0, 0)
        .unwrap()
        .to_rfc3339();

    let server = build_test_server(pool.clone()).await;
    let mut p = params("quorbiline");
    p.since = Some(since.parse::<chrono::DateTime<chrono::Utc>>().unwrap());
    recall(&server, &viewer, p).await.expect("recall ok");

    // Fire-and-forget write: poll rather than assume.
    let mut logged: Option<serde_json::Value> = None;
    for _ in 0..50 {
        // Runtime query, not the `sqlx::query!` macro: this assertion needs
        // no compile-time schema check and the macro would add an `.sqlx`
        // cache entry for a test-only read.
        if let Some(v) = sqlx::query_scalar::<_, serde_json::Value>(
            "SELECT params FROM recall_events WHERE tool = 'recall' \
             ORDER BY created_at DESC LIMIT 1",
        )
        .fetch_optional(&pool)
        .await
        .unwrap()
        {
            logged = Some(v);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let params_json = logged.expect("recall must write an audit row with params");
    let recorded = params_json["since"]
        .as_str()
        .expect("the audit row must record `since`; without it the retrieval is unauditable");
    assert_eq!(
        recorded
            .parse::<chrono::DateTime<chrono::Utc>>()
            .expect("recorded since parses"),
        since.parse::<chrono::DateTime<chrono::Utc>>().unwrap(),
        "the audit row must record the window that was actually applied"
    );
}

// ── G8.2, the `recall_with_context` half ──────────────────────────────────
//
// The test above filters `WHERE tool = 'recall'`, so it says nothing about
// `recall_with_context`'s two `"since": params.since` audit literals. Deleting
// BOTH of them left the entire suite green. The two tests below cover the two
// literals separately: the main path and the empty-result early return.

/// Poll for the most recent audit row written by `tool`, returning its
/// `params` JSON. The write is spawned, not awaited, so polling is the
/// contract, not a workaround.
async fn poll_audit_params(pool: &PgPool, tool: &str) -> serde_json::Value {
    for _ in 0..50 {
        if let Some(v) = sqlx::query_scalar::<_, serde_json::Value>(
            "SELECT params FROM recall_events WHERE tool = $1 ORDER BY created_at DESC LIMIT 1",
        )
        .bind(tool)
        .fetch_optional(pool)
        .await
        .unwrap()
        {
            return v;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("{tool} must write an audit row with params");
}

fn since_fixture() -> chrono::DateTime<chrono::Utc> {
    chrono::Utc.with_ymd_and_hms(2025, 6, 1, 0, 0, 0).unwrap()
}

/// 1536-d vector concentrated in the first eighth — the shape
/// `recall_with_context`'s level=2 ANN leg matches against.
fn pgvec_bucket0() -> String {
    let mut v = vec!["0.0"; 1536];
    for slot in v.iter_mut().take(192) {
        *slot = "1.0";
    }
    format!("[{}]", v.join(","))
}

async fn seed_paragraph(pool: &PgPool, agent: Uuid, content: &str, pgvec: &str) -> Uuid {
    let paper: Uuid = sqlx::query_scalar(
        "INSERT INTO papers (id, doi, title) \
         VALUES (gen_random_uuid(), '10.audit/' || gen_random_uuid()::text, 'audit fixture') \
         RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("seed paper");
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current, \
                             properties, embedding) \
         VALUES ($1, sha256($1::bytea), 0.8, $2, true, \
                 jsonb_build_object('level', 2::int), $3::vector) RETURNING id",
    )
    .bind(content)
    .bind(agent)
    .bind(pgvec)
    .fetch_one(pool)
    .await
    .expect("seed paragraph");
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
         VALUES (gen_random_uuid(), $1, 'paper', $2, 'claim', 'asserts')",
    )
    .bind(paper)
    .bind(id)
    .execute(pool)
    .await
    .expect("seed paper edge");
    id
}

fn context_params(since: chrono::DateTime<chrono::Utc>) -> RecallWithContextParams {
    serde_json::from_value(serde_json::json!({
        "query": "quorbiline",
        "min_truth": 0.0,
        "limit": 10,
        "centroid_dim": 1536,
        "since": since.to_rfc3339(),
    }))
    .expect("RecallWithContextParams")
}

/// The `recall_with_context` main-path audit literal records the window.
#[sqlx::test(migrations = "../../migrations")]
async fn since_is_recorded_in_recall_with_context_audit_params(pool: PgPool) {
    let viewer = principal_viewer(&pool).await;
    let agent = seed_agent(&pool).await;
    let pgvec = pgvec_bucket0();
    // Created now, so it is comfortably inside the 2025-06-01 window and the
    // call takes the PAGE path rather than the empty early return.
    seed_paragraph(&pool, agent, "quorbiline context window fixture", &pgvec).await;

    let server = build_test_server(pool.clone()).await;
    let out = recall_with_context_with_pgvec(
        &server,
        &viewer,
        context_params(since_fixture()),
        1536,
        &pgvec,
    )
    .await
    .expect("recall_with_context ok");
    let text = out
        .content
        .iter()
        .find_map(|c| c.as_text().map(|t| t.text.clone()))
        .unwrap();
    let env: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert!(
        !env["results"].as_array().unwrap().is_empty(),
        "fixture precondition: this must be the non-empty PAGE path, or the \
         assertion below would be testing the early-return literal instead"
    );

    let recorded = poll_audit_params(&pool, "recall_with_context").await;
    assert_eq!(
        recorded["since"]
            .as_str()
            .expect("recall_with_context must record `since` in its audit params")
            .parse::<chrono::DateTime<chrono::Utc>>()
            .expect("recorded since parses"),
        since_fixture(),
        "the audit row must record the window that was actually applied"
    );
}

/// The empty-result early return is the path whose auditability matters most:
/// "this window returned nothing at that time" is unsettleable without the
/// window that produced it. It has its OWN `json!` literal in
/// `recall_with_context_post_embed`, so the main-path test above does not
/// cover it.
#[sqlx::test(migrations = "../../migrations")]
async fn since_is_recorded_on_the_empty_recall_with_context_audit_row(pool: PgPool) {
    let viewer = principal_viewer(&pool).await;
    let agent = seed_agent(&pool).await;
    let pgvec = pgvec_bucket0();
    // Seeded, but OUTSIDE the window — so the window itself is what empties
    // the page, which is exactly the situation the audit row has to explain.
    let id = seed_paragraph(&pool, agent, "quorbiline archival paragraph", &pgvec).await;
    sqlx::query("UPDATE claims SET created_at = $2 WHERE id = $1")
        .bind(id)
        .bind(chrono::Utc.with_ymd_and_hms(2024, 1, 15, 12, 0, 0).unwrap())
        .execute(&pool)
        .await
        .expect("backdate");

    let server = build_test_server(pool.clone()).await;
    let out = recall_with_context_with_pgvec(
        &server,
        &viewer,
        context_params(since_fixture()),
        1536,
        &pgvec,
    )
    .await
    .expect("recall_with_context ok");
    let text = out
        .content
        .iter()
        .find_map(|c| c.as_text().map(|t| t.text.clone()))
        .unwrap();
    let env: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert!(
        env["results"].as_array().unwrap().is_empty(),
        "fixture precondition: the window must empty the page so the \
         early-return audit literal is the one under test; got {env}"
    );

    let recorded = poll_audit_params(&pool, "recall_with_context").await;
    assert_eq!(
        recorded["empty"],
        serde_json::json!(true),
        "precondition: this must be the early-return audit row"
    );
    assert_eq!(
        recorded["since"]
            .as_str()
            .expect(
                "the empty-result audit row must still record `since` — an empty \
                 page with no window recorded is indistinguishable from \"the \
                 corpus had nothing\""
            )
            .parse::<chrono::DateTime<chrono::Utc>>()
            .expect("recorded since parses"),
        since_fixture(),
        "the audit row must record the window that produced the empty result"
    );
}

// ── WHOSE identity does the audit row carry? ──────────────────────────────
//
// Every test above drives the handler with a viewer and then asserts something
// about the row's CONTENT — the ids, the window — so all of them pass whether
// the row is stamped with the request principal or with the process's own
// agent. `epigraph-db/tests/recall_event_test.rs` cannot see the difference
// either: it hand-builds the declaration by calling `personal_group_of_pool`
// directly, which is the identity the production path did not construct. The
// test below is the one that discriminates, and it drives the real handler.

/// The audit row is owned by the REQUEST PRINCIPAL, not by the MCP process.
///
/// `EpiGraphMcpFull::agent_id` resolves the agent for the signer's public key —
/// one agent per process — while `get_recall_events` reads through the viewer
/// built from the per-request auth context. Those are the same value on stdio
/// and different values on the HTTP transport, so an owner taken from the
/// process identity both misattributes the row and hides it from the agent that
/// authored it. The precondition assertion below is what keeps this test honest
/// on a tree where the two identities happen to coincide.
#[sqlx::test(migrations = "../../migrations")]
async fn recall_audit_row_is_owned_by_the_request_principal_not_the_process(pool: PgPool) {
    let (principal, principal_group) =
        fixture::seed_agent_with_group(&pool, "audit-request-principal").await;
    let viewer = epigraph_db::Viewer::resolve(&pool, principal)
        .await
        .expect("resolve the request principal");
    let hit = seed_claim(&pool, principal, "zelmaraq principal fixture").await;

    let server = build_test_server(pool.clone()).await;
    let process_agent = server
        .server_agent_id()
        .await
        .expect("the process resolves its own agent");
    assert_ne!(
        process_agent, principal,
        "precondition: the process identity and the request principal must differ, \
         or this test cannot tell them apart"
    );

    recall(&server, &viewer, params("zelmaraq"))
        .await
        .expect("recall ok");

    // Fire-and-forget: poll rather than assume.
    let mut row: Option<(Option<Uuid>, Option<Uuid>, String)> = None;
    for _ in 0..50 {
        if let Some(r) = sqlx::query_as::<_, (Option<Uuid>, Option<Uuid>, String)>(
            "SELECT agent_id, owner_group_id, visibility FROM recall_events \
             WHERE tool = 'recall' ORDER BY created_at DESC LIMIT 1",
        )
        .fetch_optional(&pool)
        .await
        .unwrap()
        {
            row = Some(r);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let (agent_id, owner_group_id, visibility) = row.expect("recall must write an audit row");

    assert_eq!(
        agent_id,
        Some(principal),
        "the row records WHO ASKED, and that is the request principal"
    );
    assert_eq!(
        owner_group_id,
        Some(principal_group),
        "the row must be owned by the request principal's personal group; owning it \
         from the process agent's group is what suppressed the author's own history"
    );
    assert_eq!(
        visibility, "group",
        "the visibility is the load-bearing half — a 'public' row satisfies the read \
         predicate's middle disjunct whatever it is owned by"
    );

    // Positive direction, on the same plant: the principal can read the row
    // back through the same predicate `get_recall_events` uses.
    let mine =
        epigraph_db::RecallEventRepository::list(&pool, &viewer, None, None, None, None, 10, 0)
            .await
            .expect("list");
    assert!(
        mine.iter().any(|e| e.query_text == "zelmaraq"),
        "over-suppression is silent and permanent: the author must still read its own row"
    );
    let _ = hit;
}

/// The audit row is written on the principal-stamped transaction, NOT on the
/// server's unstamped pool (batch F review, #493-adjacent).
///
/// `recall_events_tenancy`'s WITH CHECK admits an `epigraph_app` insert only
/// when `agent_id = epigraph_principal_id()`, so on the unstamped pool every
/// audit row was refused. The e2e harness measured zero rows on both configs.
/// This server's `pool` is `SET SESSION AUTHORIZATION epigraph_app` and
/// UNSTAMPED, the production shape of that pool. Its `ScopedPool` cannot be
/// downgraded in-process (`viewer_fixture::downgraded_pool`'s header says why),
/// so the arm pins WHICH connection writes the row: on the unstamped app pool
/// the insert is refused and no row appears.
#[sqlx::test(migrations = "../../migrations")]
async fn the_audit_row_is_not_written_on_the_unstamped_pool(pool: PgPool) {
    use epigraph_crypto::AgentSigner;
    use epigraph_mcp::embed::McpEmbedder;
    use epigraph_mcp::EpiGraphMcpFull;
    let viewer = principal_viewer(&pool).await;
    let agent = seed_agent(&pool).await;
    seed_claim(&pool, agent, "quorvantine audit fixture").await;

    let app = fixture::downgraded_pool(&pool, "epigraph_app").await;
    let scoped = fixture::scoped_pool(&pool).await;
    let signer = AgentSigner::from_bytes(&[0u8; 32]).expect("signer");
    let embedder = McpEmbedder::new(app.clone(), None);
    let server = EpiGraphMcpFull::new(app, signer, embedder, false).with_scoped_pool(scoped);

    recall(&server, &viewer, params("quorvantine"))
        .await
        .expect("recall ok");

    let mut logged = 0i64;
    for _ in 0..100 {
        logged = sqlx::query_scalar(
            "SELECT count(*) FROM recall_events WHERE query_text = 'quorvantine' AND agent_id = $1",
        )
        .bind(viewer.principal())
        .fetch_one(&pool)
        .await
        .unwrap();
        if logged > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    }
    assert_eq!(
        logged, 1,
        "the audit row must be written on the principal-stamped transaction; on the unstamped \
         epigraph_app pool recall_events_tenancy refuses it"
    );
}

// ── Tracked for the stdio drain (backlog 8a23217d) ──────────────────────────
//
// The audit write is detached so it never delays a recall, but a stdio
// session exits once its client closes and the runtime then drops every task
// still running on it: a session that recalls and closes at once lost its
// last `recall_events` row. The stdio entry point waits for the server's
// `BackgroundTasks` before it exits (pinned by `stdio_drains_background_tasks.rs`,
// which also pins that `main` drains that set); these pin that both audit
// writes run ON that set, so the drain covers them.
//
// Scheduler-independent: an EXCLUSIVE lock on `recall_events` (it conflicts
// with an INSERT's ROW EXCLUSIVE, not with reads) holds the audit write open
// while the test looks at the set. Before the fix the write was a bare
// `tokio::spawn`, so the set read 0 while the write was still pending, and
// the drain had nothing to wait for.

/// Hold an EXCLUSIVE lock on `recall_events` until the returned transaction
/// ends, so an audit INSERT blocks.
async fn block_audit_inserts(pool: &PgPool) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut tx = pool.begin().await.expect("begin the lock holder");
    sqlx::query("LOCK TABLE recall_events IN EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await
        .expect("lock recall_events");
    tx
}

async fn audit_rows(pool: &PgPool, tool: &str, query: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM recall_events WHERE tool = $1 AND query_text = $2")
        .bind(tool)
        .bind(query)
        .fetch_one(pool)
        .await
        .expect("count audit rows")
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_recall_audit_write_is_tracked_for_the_stdio_drain(pool: PgPool) {
    let viewer = principal_viewer(&pool).await;
    let agent = seed_agent(&pool).await;
    seed_claim(&pool, agent, "draintrack recall fixture").await;
    let server = build_test_server(pool.clone()).await;
    let background = server.background_tasks();

    let lock = block_audit_inserts(&pool).await;
    recall(&server, &viewer, params("draintrack"))
        .await
        .expect("recall ok");
    assert_eq!(
        background.active(),
        1,
        "the pending audit write must be on the server's tracked set, or the stdio drain \
         exits without it"
    );

    lock.commit().await.expect("release the lock");
    assert!(
        background
            .wait_idle(std::time::Duration::from_secs(10))
            .await,
        "the audit write finishes once the lock is released"
    );
    // No polling: when the drain returns, the row is there.
    assert_eq!(audit_rows(&pool, "recall", "draintrack").await, 1);
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_recall_with_context_audit_write_is_tracked_for_the_stdio_drain(pool: PgPool) {
    let viewer = principal_viewer(&pool).await;
    let agent = seed_agent(&pool).await;
    let pgvec = pgvec_bucket0();
    seed_paragraph(&pool, agent, "draintrack context fixture", &pgvec).await;
    let server = build_test_server(pool.clone()).await;
    let background = server.background_tasks();
    let params: RecallWithContextParams = serde_json::from_value(serde_json::json!({
        "query": "draintrack-context",
        "min_truth": 0.0,
        "limit": 10,
        "centroid_dim": 1536,
    }))
    .expect("RecallWithContextParams");

    let lock = block_audit_inserts(&pool).await;
    let out = recall_with_context_with_pgvec(&server, &viewer, params, 1536, &pgvec)
        .await
        .expect("recall_with_context ok");
    let text = out
        .content
        .iter()
        .find_map(|c| c.as_text().map(|t| t.text.clone()))
        .unwrap();
    let env: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert!(
        !env["results"].as_array().unwrap().is_empty(),
        "fixture precondition: the page path, not the empty early return"
    );
    assert_eq!(
        background.active(),
        1,
        "the pending audit write must be on the server's tracked set, or the stdio drain \
         exits without it"
    );

    lock.commit().await.expect("release the lock");
    assert!(
        background
            .wait_idle(std::time::Duration::from_secs(10))
            .await,
        "the audit write finishes once the lock is released"
    );
    assert_eq!(
        audit_rows(&pool, "recall_with_context", "draintrack-context").await,
        1
    );
}
