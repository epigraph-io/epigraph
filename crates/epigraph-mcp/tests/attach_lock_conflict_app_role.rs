//! A tool that attaches a row to a claim and loses a lock conflict tells its
//! caller to retry.
//!
//! An attach takes the claim's lock, as a publish, a share and a narrowing do,
//! so PostgreSQL may end it to let the other act through (`40P01`), or end its
//! wait in a session that sets a `lock_timeout` (`55P03`). Every tool of
//! `ATTACH_TOOLS` answers that as `publicize_claims` and
//! `share_claims_with_team` do: `LOCK_CONFLICT_RETRY`, kind `conflict`, code
//! `lock_conflict`, and nothing written.
//!
//! The table raises each SQLSTATE from a trigger on the attached tables (and,
//! for the two tools that decide candidates, on the decision), then sends the same calls with the trigger gone and expects each to succeed, so
//! a call that never reaches its insert cannot pass. Every call goes through
//! the real dispatcher, on the application role.

#[path = "viewer_fixture.rs"]
mod fixture;

#[path = "../../epigraph-db/tests/support/deadlock_fixture.rs"]
mod deadlock_fixture;

#[path = "../../epigraph-db/tests/support/attach_lock_fault.rs"]
mod attach_lock_fault;

mod common;
use common::*;

use epigraph_db::{ScopedPool, SessionGucMode, DEADLOCK_RETRY, LOCK_CONFLICT_RETRY};
use epigraph_mcp::errors::{ATTACH_TOOLS, LINK_TOOLS};
use epigraph_mcp::EpiGraphMcpFull;
use rmcp::model::{CallToolRequestParams, ErrorCode, ErrorData};
use rmcp::service::RunningService;
use rmcp::{RoleClient, ServiceExt};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

type Client = RunningService<RoleClient, ()>;

const ATTACHED: [&str; 5] = [
    "evidence",
    "mass_functions",
    "claim_frames",
    "reasoning_traces",
    "challenges",
];

/// A client of an app-role server over the stdio transport, the server's own
/// agent and that agent's personal group.
async fn connect(pool: &PgPool) -> (Client, Uuid, Uuid) {
    connect_with(pool, false).await
}

/// [`connect`], with the administrative connection an un-mark commits on when `admin`.
async fn connect_with(pool: &PgPool, admin: bool) -> (Client, Uuid, Uuid) {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(
        !bypassrls,
        "epigraph_app holds BYPASSRLS: every arm here is vacuous"
    );
    fixture::papers_default_to_an_open_licence(pool).await;
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let scoped = if admin {
        scoped.with_maintenance_pool(fixture::downgraded_pool(pool, "epigraph_maintenance").await)
    } else {
        scoped
    };
    let plain = fixture::downgraded_pool(pool, "epigraph_app").await;
    let server: EpiGraphMcpFull = build_scoped_test_server(plain, scoped);
    let agent = server.server_agent_id().await.expect("server agent");
    let group = personal_group_of(pool, agent).await;
    let (server_io, client_io) = tokio::io::duplex(1 << 20);
    tokio::spawn(async move {
        if let Ok(running) = server.serve(server_io).await {
            let _ = running.waiting().await;
        }
    });
    let client = ().serve(client_io).await.expect("stdio-shaped client");
    (client, agent, group)
}

async fn call(client: &Client, tool: &str, args: &Value) -> Result<Value, ErrorData> {
    let mut params = CallToolRequestParams::new(tool.to_string());
    params.arguments = args.as_object().cloned();
    match client.peer().call_tool(params).await {
        Ok(result) => {
            // A batch whose every entry failed says so in `is_error`.
            assert!(
                tool == "batch_submit_claims" || result.is_error != Some(true),
                "{tool}: {result:?}"
            );
            Ok(first_text(&result))
        }
        Err(rmcp::ServiceError::McpError(e)) => Err(e),
        Err(other) => panic!("{tool}: not a JSON-RPC answer: {other:?}"),
    }
}

/// Every insert into (or update of) `tables` ends as `sqlstate` / `message`.
async fn fault(pool: &PgPool, tables: &[&str], sqlstate: &str, message: &str) {
    sqlx::query(&format!(
        "CREATE OR REPLACE FUNCTION test_attach_fault() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN RAISE EXCEPTION USING ERRCODE = '{sqlstate}', MESSAGE = '{message}'; END $$"
    ))
    .execute(pool)
    .await
    .expect("fault function");
    for table in tables {
        sqlx::query(&format!(
            "CREATE OR REPLACE TRIGGER zz_test_attach_fault BEFORE INSERT OR UPDATE ON {table} \
             FOR EACH ROW EXECUTE FUNCTION test_attach_fault()"
        ))
        .execute(pool)
        .await
        .expect("fault trigger");
    }
}

async fn no_fault(pool: &PgPool) {
    sqlx::query("DROP FUNCTION test_attach_fault() CASCADE")
        .execute(pool)
        .await
        .expect("drop the fault");
}

/// Every decision on a candidate ends the same way (after [`fault`]).
async fn decision_fault(pool: &PgPool) {
    for table in ["claims", "edges"] {
        sqlx::query(&format!(
            "CREATE OR REPLACE TRIGGER zz_test_decision_fault \
             BEFORE UPDATE OF candidate_state ON {table} \
             FOR EACH ROW EXECUTE FUNCTION test_attach_fault()"
        ))
        .execute(pool)
        .await
        .expect("decision fault trigger");
    }
}

/// A claim and a link that wait for the review of `group`.
async fn candidates(pool: &PgPool, agent: Uuid, group: Uuid, link: (Uuid, Uuid)) -> (Uuid, Uuid) {
    let claim = sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, candidate_state) \
         VALUES ('attach candidate', sha256('attach candidate'::bytea), 0.6, $1, true, \
                 'public', $2, 'candidate') RETURNING id",
    )
    .bind(agent)
    .bind(group)
    .fetch_one(pool)
    .await
    .expect("seed a waiting claim");
    let edge = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            owner_group_id, candidate_state) \
         VALUES ($1, 'claim', $2, 'claim', 'supports', $3, 'candidate') RETURNING id",
    )
    .bind(link.0)
    .bind(link.1)
    .bind(group)
    .fetch_one(pool)
    .await
    .expect("seed a waiting link");
    (claim, edge)
}

async fn rows(pool: &PgPool) -> Vec<(String, i64)> {
    let mut out = Vec::new();
    for table in ATTACHED.iter().chain(&["claims", "edges"]) {
        let n: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
            .fetch_one(pool)
            .await
            .expect("count");
        out.push(((*table).to_string(), n));
    }
    out
}

/// A file removed on drop.
struct TempFile(std::path::PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn extraction(doi: &str, atoms: bool) -> Value {
    json!({
        "source": { "title": format!("Attach {doi}"), "doi": doi,
                    "source_type": "Paper", "authors": [] },
        "thesis": format!("Attach thesis {doi}"),
        "thesis_derivation": "TopDown",
        "sections": [{ "title": "S", "paragraphs": [{
            "text": format!("Attach paragraph {doi}"),
            "atoms": if atoms { json!([format!("Attach atom {doi}")]) } else { json!([]) },
            "generality": if atoms { json!([3]) } else { json!([]) },
            "confidence": 0.8
        }]}],
        "relationships": []
    })
}

fn submission(content: &str) -> Value {
    json!({ "content": content, "methodology": "deductive", "evidence_data": "seen in a test",
            "evidence_type": "empirical", "confidence": 0.7 })
}

/// A public claim the server's agent controls.
async fn own_claim(pool: &PgPool, agent: Uuid, group: Uuid, content: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id) \
         VALUES ($1, $2, $3, 0.6, $4, true, 'public', $5)",
    )
    .bind(id)
    .bind(content)
    .bind(blake3::hash(content.as_bytes()).as_bytes().as_slice())
    .bind(agent)
    .bind(group)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

/// One call per attach tool, each on claims of its own.
async fn calls(
    pool: &PgPool,
    client: &Client,
    agent: Uuid,
    group: Uuid,
    file: &TempFile,
) -> Vec<(&'static str, Value)> {
    let mut c = Vec::new();
    for n in 0..7 {
        c.push(own_claim(pool, agent, group, &format!("attach target {n}")).await);
    }
    let challenge = call(
        client,
        "challenge_claim",
        &json!({ "claim_id": c[0], "challenge_type": "factual_error",
                 "explanation": "to be settled" }),
    )
    .await
    .expect("seed a challenge")["challenge_id"]
        .clone();
    sqlx::query("UPDATE claims SET labels = ARRAY['backlog'] WHERE id = $1")
        .bind(c[1])
        .execute(pool)
        .await
        .expect("a backlog item");
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) \
         VALUES ('attach_test_frame', ARRAY['true','false']::text[]) RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("frame");
    let workflow = seed_workflow_claim(pool, "attach plan goal", &["attach plan step"]).await;
    sqlx::query("UPDATE claims SET agent_id = $2, owner_group_id = $3 WHERE id = $1")
        .bind(workflow)
        .bind(agent)
        .bind(group)
        .execute(pool)
        .await
        .expect("the server agent's plan");

    let (waiting, waiting_link) = candidates(pool, agent, group, (c[5], c[6])).await;

    std::fs::write(&file.0, extraction("10.5555/attach-file", true).to_string())
        .expect("write the extraction");
    vec![
        (
            "batch_submit_claims",
            json!({ "claims": [submission("attach batch claim")] }),
        ),
        (
            "challenge_claim",
            json!({ "claim_id": c[2], "challenge_type": "factual_error",
                    "explanation": "the figure is wrong" }),
        ),
        (
            "decide_candidate_claims",
            json!({ "ids": [waiting], "decision": "commit", "reason": "reviewed" }),
        ),
        (
            "decide_candidate_edges",
            json!({ "ids": [waiting_link], "decision": "commit", "reason": "reviewed" }),
        ),
        (
            "ingest_document",
            json!({ "file_path": file.0.display().to_string(), "wait": true,
                    "visibility": "public" }),
        ),
        (
            "ingest_document_inline",
            json!({ "extraction": extraction("10.5555/attach-inline", true),
                    "visibility": "public" }),
        ),
        (
            "ingest_document_spine",
            json!({ "extraction": extraction("10.5555/attach-spine", false),
                    "visibility": "public" }),
        ),
        (
            "memorize",
            json!({ "content": "attach memory", "confidence": 0.7 }),
        ),
        (
            "report_workflow_outcome",
            json!({ "workflow_id": workflow, "success": true, "outcome_details": "it ran",
                    "execution_log": [{ "step_index": 0, "planned": "attach plan step",
                                        "actual": "attach plan step", "deviated": false }] }),
        ),
        (
            "resolve_backlog_item",
            json!({ "original_id": c[1], "resolution_content": "done in a test" }),
        ),
        (
            "resolve_challenge",
            json!({ "challenge_id": challenge, "state": "rejected" }),
        ),
        ("submit_claim", submission("attach single claim")),
        (
            "submit_ds_evidence",
            json!({ "claim_id": c[3], "frame_id": frame, "hypothesis_index": 0,
                    "masses": { "0": 0.6, "0,1": 0.4 } }),
        ),
        (
            "update_with_evidence",
            json!({ "claim_id": c[4], "evidence_data": "a second reading",
                    "evidence_type": "empirical", "supports": true, "strength": 0.6 }),
        ),
    ]
}

fn is_retry(e: &ErrorData) -> bool {
    e.code == ErrorCode::INVALID_REQUEST
        && e.message == LOCK_CONFLICT_RETRY
        && e.data == Some(json!({ "kind": "conflict", "code": "lock_conflict", "retryable": true }))
}

/// Whether `got` is the answer `tool` owes for a fault of `sqlstate`.
fn right_answer(tool: &str, sqlstate: &str, got: &Result<Value, ErrorData>) -> bool {
    // A batch answers per entry.
    if tool == "batch_submit_claims" {
        let Ok(batch) = got else { return false };
        let text = batch.to_string();
        return if sqlstate == "XX000" {
            text.contains("\"internal\"")
                && !text.contains(LOCK_CONFLICT_RETRY)
                && !text.contains("lock_conflict")
                && !text.contains("retryable")
        } else {
            batch["error_details"]
                == json!([{ "index": 0, "error": LOCK_CONFLICT_RETRY, "kind": "conflict",
                            "code": "lock_conflict", "retryable": true }])
        };
    }
    let Err(e) = got else { return false };
    match (tool, sqlstate) {
        (_, "XX000") => {
            e.code == ErrorCode::INTERNAL_ERROR
                && e.data.as_ref().is_some_and(|d| {
                    d["kind"] == "internal"
                        && d["code"].is_null()
                        && d.get("retryable").is_none()
                        && d.get("lock_conflict").is_none()
                })
        }
        // It had its own words for a deadlock; the kind, code and flag are the same.
        ("resolve_challenge", "40P01") => {
            e.message == DEADLOCK_RETRY
                && e.data.as_ref().is_some_and(|d| {
                    d["kind"] == "conflict"
                        && d["code"] == "lock_conflict"
                        && d["retryable"] == true
                })
        }
        _ => is_retry(e),
    }
}

/// Every attach tool answers a lost lock conflict with the retryable refusal
/// and writes nothing; another fault of the same write stays an internal
/// error; and with no fault each of these calls succeeds.
#[sqlx::test(migrations = "../../migrations")]
async fn every_attach_tool_answers_a_lost_lock_conflict_as_a_retry(pool: PgPool) {
    let (client, agent, group) = connect(&pool).await;
    let file = TempFile(
        std::env::current_dir()
            .expect("current dir")
            .join(format!("attach-lock-{}.json", Uuid::new_v4())),
    );
    let calls = calls(&pool, &client, agent, group, &file).await;
    assert_eq!(
        calls.iter().map(|c| c.0).collect::<Vec<_>>(),
        ATTACH_TOOLS,
        "one call per attach tool"
    );

    let before = rows(&pool).await;
    let mut wrong = Vec::new();
    for (sqlstate, message) in [
        ("40P01", "deadlock detected"),
        ("55P03", "canceling statement due to lock timeout"),
        ("XX000", "attach fault marker"),
    ] {
        fault(&pool, &ATTACHED, sqlstate, message).await;
        decision_fault(&pool).await;
        for (tool, args) in &calls {
            let got = call(&client, tool, args).await;
            if !right_answer(tool, sqlstate, &got) {
                wrong.push(format!("{sqlstate} {tool}: {got:?}"));
            }
        }
        no_fault(&pool).await;
        let after = rows(&pool).await;
        if after != before {
            wrong.push(format!("{sqlstate} wrote rows: {before:?} -> {after:?}"));
        }
    }
    for (tool, args) in &calls {
        match call(&client, tool, args).await {
            Ok(out) if *tool == "batch_submit_claims" && out.to_string().contains("\"kind\"") => {
                wrong.push(format!("CALIBRATION {tool}: {out}"));
            }
            Ok(_) => {}
            Err(e) => wrong.push(format!("CALIBRATION {tool}: {e:?}")),
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    let _ = client.cancel().await;
}

/// The same answer when the attach loses at its lock step, before the row is
/// written; nothing is written, and with the lock step back each call succeeds.
#[sqlx::test(migrations = "../../migrations")]
async fn an_attach_tool_that_loses_at_its_lock_step_is_told_to_retry(pool: PgPool) {
    let (client, agent, group) = connect(&pool).await;
    let file = TempFile(
        std::env::current_dir()
            .expect("current dir")
            .join(format!("attach-lock-step-{}.json", Uuid::new_v4())),
    );
    let calls = calls(&pool, &client, agent, group, &file).await;
    let before = rows(&pool).await;
    let lock_step = attach_lock_fault::LockStep::read(&pool).await;
    let mut wrong = Vec::new();
    for (sqlstate, message) in [
        ("40P01", "deadlock detected"),
        ("55P03", "canceling statement due to lock timeout"),
    ] {
        lock_step.fail(&pool, sqlstate, message).await;
        // A decision locks its rows itself, not at the attach's lock step.
        for (tool, args) in calls.iter().filter(|c| !c.0.starts_with("decide_")) {
            let got = call(&client, tool, args).await;
            if !right_answer(tool, sqlstate, &got) {
                wrong.push(format!("{sqlstate} {tool}: {got:?}"));
            }
        }
        let after = rows(&pool).await;
        if after != before {
            wrong.push(format!("{sqlstate} wrote rows: {before:?} -> {after:?}"));
        }
    }
    lock_step.restore(&pool).await;
    for (tool, args) in &calls {
        match call(&client, tool, args).await {
            Ok(out) if *tool == "batch_submit_claims" && out.to_string().contains("\"kind\"") => {
                wrong.push(format!("CALIBRATION {tool}: {out}"));
            }
            Ok(_) => {}
            Err(e) => wrong.push(format!("CALIBRATION {tool}: {e:?}")),
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    let _ = client.cancel().await;
}

/// Every tool of `LINK_TOOLS` answers a lost lock conflict in the same way, and with
/// nothing written: a link, a mark, an un-mark, a consolidation in its two modes that
/// retire and a supersession, the last three acts of a claim that has a link to move. A batch that writes entry by entry says it in the entry's row.
#[sqlx::test(migrations = "../../migrations")]
async fn every_link_tool_answers_a_lost_lock_conflict_as_a_retry(pool: PgPool) {
    let (client, agent, group) = connect_with(&pool, true).await;
    let mut c = Vec::new();
    for n in 0..21 {
        c.push(own_claim(&pool, agent, group, &format!("link end {n}")).await);
    }
    for (from, to) in [(c[0], c[14]), (c[2], c[14]), (c[15], c[14])] {
        sqlx::query(
            "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
             VALUES ($1, 'claim', $2, 'claim', 'supports')",
        )
        .bind(from)
        .bind(to)
        .execute(&pool)
        .await
        .expect("a link to move");
    }
    call(
        &client,
        "mark_duplicate",
        &json!({ "claim_id": c[15], "canonical_id": c[16], "reason": "the same claim" }),
    )
    .await
    .expect("a mark to undo");
    let batch = |a: Uuid, b: Uuid, mode: &str| {
        json!({ "mode": mode, "edges": [{ "source_claim_id": a, "target_claim_id": b,
                                          "relationship": "supports" }] })
    };
    let calls = [
        ("batch_link_epistemic", batch(c[3], c[4], "all_or_nothing")),
        (
            "consolidate_claims",
            json!({ "source_claim_ids": [c[17], c[18]], "merged_content": "one link end",
                    "mode": "merge", "reason": "one claim", "confidence": 0.6 }),
        ),
        (
            "link_alternative",
            json!({ "claim_a": c[5], "claim_b": c[6], "target_claim_id": c[13] }),
        ),
        (
            "link_epistemic",
            json!({ "source_claim_id": c[7], "target_claim_id": c[8], "relationship": "supports" }),
        ),
        (
            "link_hierarchical",
            json!({ "source_claim_id": c[9], "target_claim_id": c[10],
                    "relationship": "decomposes_to" }),
        ),
        (
            "mark_duplicate",
            json!({ "claim_id": c[0], "canonical_id": c[1], "reason": "the same claim" }),
        ),
        (
            "supersede_claim",
            json!({ "claim_id": c[2], "content": "a better link end", "truth_value": 0.6,
                    "reason": "wording" }),
        ),
        ("unmark_duplicate", json!({ "claim_id": c[15] })),
    ];
    assert_eq!(
        calls.iter().map(|c| c.0).collect::<Vec<_>>(),
        LINK_TOOLS,
        "one call per link tool"
    );
    let single = batch(c[11], c[12], "per_edge");
    let identity = (
        "consolidate_claims",
        json!({ "source_claim_ids": [c[19], c[20]], "survivor_claim_id": c[20],
                "mode": "identity", "reason": "the same claim" }),
    );
    let before = rows(&pool).await;
    let mut wrong = Vec::new();
    for (sqlstate, message) in [
        ("40P01", "deadlock detected"),
        ("55P03", "canceling statement due to lock timeout"),
        ("XX000", "link fault marker"),
    ] {
        fault(&pool, &["edges"], sqlstate, message).await;
        for (tool, args) in calls.iter().chain([&identity]) {
            let got = call(&client, tool, args).await;
            if !right_answer(tool, sqlstate, &got) {
                wrong.push(format!("{sqlstate} {tool}: {got:?}"));
            }
        }
        let got = call(&client, "batch_link_epistemic", &single).await;
        let row = got.as_ref().map(|b| b["results"][0].clone());
        let ok = row.as_ref().is_ok_and(|r| {
            r["status"] == "failed"
                && if sqlstate == "XX000" {
                    r["error_data"]["code"].is_null() && !r.to_string().contains("lock_conflict")
                } else {
                    r["error"] == LOCK_CONFLICT_RETRY
                        && r["error_data"]
                            == json!({ "kind": "conflict", "code": "lock_conflict",
                                       "retryable": true })
                }
        });
        if !ok {
            wrong.push(format!("{sqlstate} per_edge: {got:?}"));
        }
        no_fault(&pool).await;
        let after = rows(&pool).await;
        if after != before {
            wrong.push(format!("{sqlstate} wrote rows: {before:?} -> {after:?}"));
        }
    }
    let single = ("batch_link_epistemic", single);
    for (tool, args) in calls.iter().chain([&identity, &single]) {
        match call(&client, tool, args).await {
            Ok(out) if out["totals"]["created"] == 0 => {
                wrong.push(format!("CALIBRATION {tool}: {out}"));
            }
            Ok(_) => {}
            Err(e) => wrong.push(format!("CALIBRATION {tool}: {e:?}")),
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    let _ = client.cancel().await;
}

/// A promote or reject of a match candidate that loses a lock conflict is told to retry,
/// and the candidate still waits. The tool is on neither list: it reads the candidate
/// again after its commit. Mutation: `decide_match_candidate` without `undecided`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_decision_on_a_match_that_loses_a_lock_conflict_is_told_to_retry(pool: PgPool) {
    const TOOL: &str = "decide_match_candidate";
    let (client, agent, group) = connect(&pool).await;
    assert!(!ATTACH_TOOLS.contains(&TOOL) && !LINK_TOOLS.contains(&TOOL));
    let mut wrong = Vec::new();
    for verdict in ["promote", "reject"] {
        let (a, b) = (
            own_claim(&pool, agent, group, &format!("match a {verdict}")).await,
            own_claim(&pool, agent, group, &format!("match b {verdict}")).await,
        );
        let candidate: Uuid = sqlx::query_scalar(
            "INSERT INTO match_candidates (claim_a, claim_b, score, features, status, \
                                           verifier_verdict) \
             VALUES (LEAST($1, $2), GREATEST($1, $2), 0.9, '{}', 'pending', 'same') \
             RETURNING id",
        )
        .bind(a)
        .bind(b)
        .fetch_one(&pool)
        .await
        .expect("candidate");
        let status = || async {
            sqlx::query_scalar::<_, String>("SELECT status FROM match_candidates WHERE id = $1")
                .bind(candidate)
                .fetch_one(&pool)
                .await
                .expect("status")
        };
        let args = json!({ "candidate_id": candidate, "verdict": verdict });
        // The promote loses at its link, after the row says `promoted`.
        let table = if verdict == "promote" {
            "edges"
        } else {
            "match_candidates"
        };
        for (sqlstate, message) in [
            ("40P01", "deadlock detected"),
            ("55P03", "canceling statement due to lock timeout"),
            ("XX000", "decision fault marker"),
        ] {
            fault(&pool, &[table], sqlstate, message).await;
            let got = call(&client, TOOL, &args).await;
            no_fault(&pool).await;
            if !right_answer(TOOL, sqlstate, &got) || status().await != "pending" {
                wrong.push(format!("{sqlstate} {verdict}: {got:?}"));
            }
        }
        call(&client, TOOL, &args)
            .await
            .expect("CALIBRATION: the same call decides");
        assert_ne!(status().await, "pending", "{verdict}");
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    let _ = client.cancel().await;
}

/// A tool that is not an attach keeps its answer: an internal error whose data
/// does not say why.
#[sqlx::test(migrations = "../../migrations")]
async fn another_tools_lock_conflict_keeps_its_answer(pool: PgPool) {
    let (client, agent, group) = connect(&pool).await;
    let claim = own_claim(&pool, agent, group, "labelled claim").await;
    let args = json!({ "claim_id": claim, "add": ["attach-test"] });
    fault(&pool, &["claims"], "40P01", "deadlock detected").await;
    let e = call(&client, "update_labels", &args)
        .await
        .expect_err("the label write failed");
    assert_eq!(e.code, ErrorCode::INTERNAL_ERROR, "{e:?}");
    assert!(
        !e.data
            .clone()
            .unwrap_or_default()
            .to_string()
            .contains("lock_conflict"),
        "{e:?}"
    );
    no_fault(&pool).await;
    call(&client, "update_labels", &args)
        .await
        .expect("CALIBRATION: the label write reaches the row");
    let _ = client.cancel().await;
}

/// A real deadlock: the attach holds its claim and asks for a second one that
/// another transaction holds, and that transaction asks for the first.
#[sqlx::test(migrations = "../../migrations")]
async fn a_challenge_that_loses_a_deadlock_is_told_to_retry(pool: PgPool) {
    deadlock_fixture::slow_check(&pool).await;
    let (client, agent, group) = connect(&pool).await;
    let one = own_claim(&pool, agent, group, "deadlock one").await;
    let two = own_claim(&pool, agent, group, "deadlock two").await;
    let (low, high) = (one.min(two), one.max(two));
    // After the attach's own claim lock (triggers run in name order), take a
    // second claim's in the same statement.
    sqlx::query(&format!(
        "CREATE FUNCTION test_second_claim() RETURNS trigger LANGUAGE plpgsql \
         SECURITY DEFINER AS $$ BEGIN \
           PERFORM 1 FROM public.claims WHERE id = '{high}' FOR UPDATE; RETURN NEW; END $$"
    ))
    .execute(&pool)
    .await
    .expect("function");
    sqlx::query(
        "CREATE TRIGGER zz_test_second_claim BEFORE INSERT ON challenges \
         FOR EACH ROW EXECUTE FUNCTION test_second_claim()",
    )
    .execute(&pool)
    .await
    .expect("trigger");
    let args = json!({ "claim_id": low, "challenge_type": "factual_error",
                       "explanation": "the figure is wrong" });
    let filed = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM challenges WHERE claim_id = $1")
            .bind(low)
            .fetch_one(&pool)
            .await
            .expect("challenges")
    };

    let e =
        deadlock_fixture::as_victim(&pool, [low, high], call(&client, "challenge_claim", &args))
            .await
            .expect_err("the attach lost the deadlock");
    assert!(is_retry(&e), "{e:?}");
    assert_eq!(filed().await, 0);
    call(&client, "challenge_claim", &args)
        .await
        .expect("the retry");
    assert_eq!(filed().await, 1);
    let _ = client.cancel().await;
}

/// A decision that loses the conflict while its link is wired is told the same,
/// writes nothing, and succeeds when called again; any other fault there stays
/// an internal error.
#[sqlx::test(migrations = "../../migrations")]
async fn a_decision_that_loses_while_wiring_is_told_to_retry(pool: PgPool) {
    let (client, agent, group) = connect(&pool).await;
    let a = own_claim(&pool, agent, group, "wire source").await;
    let b = own_claim(&pool, agent, group, "wire target").await;
    sqlx::query("UPDATE claims SET belief = 0.7, plausibility = 0.9 WHERE id = $1")
        .bind(a)
        .execute(&pool)
        .await
        .expect("the source's interval");
    let (_, link) = candidates(&pool, agent, group, (a, b)).await;
    let args = json!({ "ids": [link], "decision": "commit", "reason": "reviewed" });
    let tool = "decide_candidate_edges";
    for (sqlstate, message) in [
        ("40P01", "deadlock detected"),
        ("55P03", "canceling statement due to lock timeout"),
        ("XX000", "attach fault marker"),
    ] {
        fault(&pool, &["mass_functions"], sqlstate, message).await;
        let got = call(&client, tool, &args).await;
        assert!(right_answer(tool, sqlstate, &got), "{sqlstate}: {got:?}");
        if sqlstate == "XX000" {
            // The caller learns which link to leave out, not the fault's text.
            let said = &got.as_ref().expect_err("refused").message;
            assert!(said.contains(&link.to_string()), "{said}");
            assert!(!said.contains(message), "{said}");
        }
        no_fault(&pool).await;
        let state: String =
            sqlx::query_scalar("SELECT candidate_state::text FROM edges WHERE id = $1")
                .bind(link)
                .fetch_one(&pool)
                .await
                .expect("read the state");
        assert_eq!(state, "candidate", "{sqlstate}");
    }
    let got = call(&client, tool, &args).await.expect("the replay");
    assert_eq!(got["wired_edges"], json!([link]), "{got}");
    let _ = client.cancel().await;
}
