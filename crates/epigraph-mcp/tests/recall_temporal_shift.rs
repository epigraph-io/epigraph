//! `shifted_to`, the temporal-succession edge (backlog 3e52ecff): MCP
//! `link_epistemic` admits it as a structural, belief-neutral relation, and
//! `recall` moves the SOURCE end of an in-force `shifted_to` below its current
//! successor.
//!
//! `A shifted_to B` says B's value replaced A's: "the throughput ceiling
//! shifted from 400/s to 900/s" is `400/s -shifted_to-> 900/s`. It is not
//! evidence that 400/s was ever false, so it must move no belief; what it
//! licenses is a retrieval preference, the successor first.
//!
//! Recall runs on a server built from an `epigraph_app` `ScopedPool`, so row
//! security filters every read. `RecallParams` is built with
//! `serde_json::from_value`, so this file compiles on a tree without the
//! feature and each failure there is behavioural.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use common::build_scoped_test_server;
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::tools::link_epistemic::do_link_epistemic;
use epigraph_mcp::tools::memory::recall;
use epigraph_mcp::types::LinkEpistemicParams;
use epigraph_mcp::EpiGraphMcpFull;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

/// The server production runs: one `ScopedPool` on the application role, its
/// inner pool as the plain pool. Refuses to run vacuously on a role that can
/// bypass row security.
async fn app_role_server(pool: &PgPool) -> EpiGraphMcpFull {
    app_role_server_in(pool, SessionGucMode::Session).await
}

/// [`app_role_server`] in either GUC mode: `Transaction` is the pooler
/// fallback, where the recall page's one stamped read is a transaction.
async fn app_role_server_in(pool: &PgPool, mode: SessionGucMode) -> EpiGraphMcpFull {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(!bypassrls, "epigraph_app holds BYPASSRLS");
    let url = fixture::database_url_for(pool).await;
    let scoped = ScopedPool::connect_downgraded_for_tests(&url, mode, "epigraph_app")
        .await
        .expect("app-role ScopedPool");
    let plain = scoped.inner().clone();
    build_scoped_test_server(plain, scoped)
}

/// A public claim carrying a populated belief interval, so a belief move
/// would be observable.
async fn seed_claim(pool: &PgPool, agent: Uuid, content: &str) -> Uuid {
    let id = fixture::seed_public_claim(pool, agent, content).await;
    sqlx::query(
        "UPDATE claims SET belief = 0.9, plausibility = 0.9, pignistic_prob = 0.9 WHERE id = $1",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("give the claim a belief interval");
    id
}

/// A raw edge, bypassing every application allow-list, so the recall tests
/// isolate the re-rank from the write path. The tenancy trigger derives the
/// edge's visibility from its (public) endpoints.
async fn seed_edge_raw(pool: &PgPool, source: Uuid, target: Uuid, relationship: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO edges (source_id, target_id, source_type, target_type, relationship)
         VALUES ($1, $2, 'claim', 'claim', $3) RETURNING id",
    )
    .bind(source)
    .bind(target)
    .bind(relationship)
    .fetch_one(pool)
    .await
    .expect("seed edge")
}

fn recall_params(query: &str) -> epigraph_mcp::types::RecallParams {
    serde_json::from_value(json!({
        "query": query,
        "min_truth": 0.0,
        "limit": 10,
    }))
    .expect("RecallParams")
}

fn envelope(result: &rmcp::model::CallToolResult) -> Value {
    let text = result
        .content
        .iter()
        .find_map(|c| c.as_text().map(|t| t.text.clone()))
        .expect("text content");
    serde_json::from_str(&text).expect("recall envelope")
}

/// The page's claim ids, best-ranked first.
fn ranked_ids(env: &Value) -> Vec<String> {
    env["results"]
        .as_array()
        .expect("results array")
        .iter()
        .map(|r| r["claim_id"].as_str().expect("claim_id").to_string())
        .collect()
}

fn row(env: &Value, id: Uuid) -> &Value {
    env["results"]
        .as_array()
        .expect("results array")
        .iter()
        .find(|r| r["claim_id"] == id.to_string())
        .unwrap_or_else(|| panic!("claim {id} missing from {env}"))
}

fn position(ids: &[String], id: Uuid) -> usize {
    ids.iter()
        .position(|s| *s == id.to_string())
        .unwrap_or_else(|| panic!("claim {id} missing from recall page {ids:?}"))
}

/// Both contents carry every query term, so both clear
/// `websearch_to_tsquery`'s implicit AND; `prior` carries them twice and in a
/// tighter cover, so it out-ranks `successor` under `ts_rank_cd`. A page that
/// puts `successor` first can only be the re-rank's doing.
async fn seed_pair(pool: &PgPool, agent: Uuid) -> (Uuid, Uuid) {
    let prior = seed_claim(
        pool,
        agent,
        "quorbulator throughput ceiling: the quorbulator throughput ceiling is 400 units per second",
    )
    .await;
    let successor = seed_claim(
        pool,
        agent,
        "after the redesign the quorbulator sustained a remeasured throughput ceiling of 900 units per second",
    )
    .await;
    (prior, successor)
}

const QUERY: &str = "quorbulator throughput ceiling";

fn link(source: Uuid, target: Uuid, relationship: &str) -> LinkEpistemicParams {
    LinkEpistemicParams {
        source_claim_id: source.to_string(),
        target_claim_id: target.to_string(),
        relationship: relationship.to_string(),
        properties: None,
    }
}

fn link_body(result: &rmcp::model::CallToolResult) -> Value {
    let text = result
        .content
        .first()
        .and_then(|c| c.as_text())
        .expect("text content")
        .text
        .clone();
    serde_json::from_str(&text).expect("LinkEpistemicResponse")
}

/// The edge carries a verifying v1 attestation over the row as stored: the
/// signed edge writer wrote it, not an unsigned insert.
async fn assert_signed(pool: &PgPool, edge: Uuid) {
    let (_scoped, bypass) = fixture::bypass(pool).await;
    let mut conn = pool.acquire().await.expect("conn");
    let check = epigraph_db::repos::EdgeSignatureRepository::verify_conn(&mut conn, &bypass, edge)
        .await
        .expect("verify")
        .unwrap_or_else(|| panic!("edge {edge} not readable"));
    assert!(check.signed && check.signature_valid, "{check:?}");
    assert_eq!(
        check.signature_scheme,
        Some(epigraph_crypto::SignatureScheme::V1),
        "{check:?}"
    );
    assert_eq!(check.content_matches, Some(true), "{check:?}");
}

/// The interval and truth value a belief move would change.
async fn belief_of(pool: &PgPool, id: Uuid) -> (Option<f64>, Option<f64>, Option<f64>, f64) {
    sqlx::query_as(
        "SELECT belief, plausibility, pignistic_prob, truth_value FROM claims WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("read belief interval")
}

/// `link_epistemic` admits `shifted_to` and writes one durable edge in the
/// caller's direction, signed by the edge writer.
#[sqlx::test(migrations = "../../migrations")]
async fn link_epistemic_accepts_shifted_to(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let (agent, _) = fixture::seed_agent_with_group(&pool, "shift-link").await;
    let (prior, successor) = seed_pair(&pool, agent).await;

    let out = do_link_epistemic(&server, &viewer, link(prior, successor, "shifted_to"), None).await;
    let out = out.unwrap_or_else(|e| panic!("link_epistemic must admit shifted_to: {e:?}"));
    let body = link_body(&out);
    assert_eq!(body["was_created"], json!(true), "{body}");
    assert_eq!(body["relationship"], json!("shifted_to"), "{body}");
    let edge: Uuid = body["edge_id"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .expect("edge_id");
    assert_signed(&pool, edge).await;

    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM edges WHERE source_id = $1 AND target_id = $2 \
           AND relationship = 'shifted_to' AND valid_to IS NULL",
    )
    .bind(prior)
    .bind(successor)
    .fetch_one(&pool)
    .await
    .expect("count shifted_to edges");
    assert_eq!(
        n, 1,
        "exactly one durable shifted_to edge, prior -> successor"
    );
}

/// With an in-force `shifted_to` edge, the source end falls below its
/// successor although it out-ranks it lexically, stays on the page, and is
/// marked `deranked_by_shift`. The pre-edge call is the control: it proves the
/// base ranking puts `prior` first.
#[sqlx::test(migrations = "../../migrations")]
async fn recall_deranks_the_shifted_from_source(pool: PgPool) {
    deranks_the_shifted_from_source(&pool, SessionGucMode::Session).await;
}

/// The same in the pooler-fallback GUC mode, where the page's one stamped
/// read is a transaction and the succession read runs under its own
/// savepoint: the re-rank still lands and the rest of the page still reads.
#[sqlx::test(migrations = "../../migrations")]
async fn recall_deranks_the_shifted_from_source_in_transaction_mode(pool: PgPool) {
    deranks_the_shifted_from_source(&pool, SessionGucMode::Transaction).await;
}

async fn deranks_the_shifted_from_source(pool: &PgPool, mode: SessionGucMode) {
    let pool = pool.clone();
    let (agent, _) = fixture::seed_agent_with_group(&pool, "shift-derank").await;
    let (prior, successor) = seed_pair(&pool, agent).await;
    let server = app_role_server_in(&pool, mode).await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");

    let before = envelope(
        &recall(&server, &viewer, recall_params(QUERY))
            .await
            .expect("recall"),
    );
    let ids = ranked_ids(&before);
    assert!(
        position(&ids, prior) < position(&ids, successor),
        "precondition: prior out-ranks successor without the edge, got {ids:?}"
    );
    assert!(
        row(&before, prior).get("deranked_by_shift").is_none(),
        "no edge, no marker: {before}"
    );

    seed_edge_raw(&pool, prior, successor, "shifted_to").await;

    let after = envelope(
        &recall(&server, &viewer, recall_params(QUERY))
            .await
            .expect("recall"),
    );
    let ids = ranked_ids(&after);
    assert!(
        position(&ids, successor) < position(&ids, prior),
        "the source end of shifted_to must sit below its successor, got {ids:?}"
    );
    assert_eq!(
        row(&after, prior)["deranked_by_shift"],
        json!(true),
        "the moved hit says why it moved: {after}"
    );
    assert!(
        row(&after, successor).get("deranked_by_shift").is_none(),
        "the successor was not moved and carries no marker: {after}"
    );
}

/// `shifted_to` moves no belief on either end: `belief_wired` is false with
/// reason `structural_relationship`, both claims keep their whole belief
/// interval, and no mass function or legacy BP factor is written for the
/// edge. The `supports` edge over a parallel pair is the control that the
/// fixture can move belief at all.
#[sqlx::test(migrations = "../../migrations")]
async fn shifted_to_moves_no_belief(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let (agent, _) = fixture::seed_agent_with_group(&pool, "shift-belief").await;
    let (prior, successor) = seed_pair(&pool, agent).await;
    let control_source = seed_claim(&pool, agent, "control source").await;
    let control_target = seed_claim(&pool, agent, "control target").await;
    sqlx::query(
        "UPDATE claims SET belief = 0.2, plausibility = 0.6, pignistic_prob = 0.4 WHERE id = $1",
    )
    .bind(control_target)
    .execute(&pool)
    .await
    .expect("control target interval");

    let interval = |id: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, (Option<f64>, Option<f64>, Option<f64>, f64)>(
                "SELECT belief, plausibility, pignistic_prob, truth_value FROM claims WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("read belief interval")
        }
    };

    let control = do_link_epistemic(
        &server,
        &viewer,
        link(control_source, control_target, "supports"),
        None,
    )
    .await
    .expect("control supports edge");
    assert_eq!(
        link_body(&control)["belief_wired"],
        json!(true),
        "control: a supports edge from a 0.9 source wires belief on this fixture"
    );

    let prior_before = interval(prior).await;
    let successor_before = interval(successor).await;

    let out = do_link_epistemic(&server, &viewer, link(prior, successor, "shifted_to"), None)
        .await
        .expect("link_epistemic must admit shifted_to");
    let body = link_body(&out);
    assert_eq!(body["belief_wired"], json!(false), "{body}");
    assert_eq!(
        body["belief_wired_reason"],
        json!("structural_relationship"),
        "{body}"
    );
    let edge: Uuid = body["edge_id"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .expect("edge_id");

    assert_eq!(
        interval(prior).await,
        prior_before,
        "the prior value keeps its belief: it was true of its own era"
    );
    assert_eq!(
        interval(successor).await,
        successor_before,
        "the successor is not strengthened: succession is not corroboration"
    );
    let bbas: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mass_functions WHERE slot_kind = 'edge' AND slot_id = $1",
    )
    .bind(edge)
    .fetch_one(&pool)
    .await
    .expect("count edge BBAs");
    assert_eq!(bbas, 0, "no mass function for a shifted_to edge");
    let factors: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM factors WHERE properties->>'source_edge_id' = $1::text",
    )
    .bind(edge)
    .fetch_one(&pool)
    .await
    .expect("count factors");
    assert_eq!(factors, 0, "no BP factor for a shifted_to edge");
}

/// The `shifted_to` pair is unique and anti-symmetric through the tool: a
/// repeat is an idempotent re-hit, and the reversal is refused with the
/// designed text, not an opaque internal error, and writes nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn shifted_to_pair_is_unique_and_antisymmetric(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    let server = build_scoped_test_server(pool.clone(), fixture::scoped_pool(&pool).await);
    let (agent, _) = fixture::seed_agent_with_group(&pool, "shift-pair").await;
    let (prior, successor) = seed_pair(&pool, agent).await;

    let first = do_link_epistemic(&server, &viewer, link(prior, successor, "shifted_to"), None)
        .await
        .expect("first shifted_to");
    let again = do_link_epistemic(&server, &viewer, link(prior, successor, "shifted_to"), None)
        .await
        .expect("a repeat is an idempotent re-hit");
    assert_eq!(link_body(&again)["was_created"], json!(false));
    assert_eq!(link_body(&again)["edge_id"], link_body(&first)["edge_id"]);

    let reversed =
        do_link_epistemic(&server, &viewer, link(successor, prior, "shifted_to"), None).await;
    let err = reversed.expect_err("the reversal says each value succeeded the other");
    assert_eq!(
        err.message,
        epigraph_db::SHIFTED_TO_PAIR_REFUSAL,
        "the designed refusal text reaches the caller"
    );

    let rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM edges WHERE relationship = 'shifted_to' \
           AND ((source_id = $1 AND target_id = $2) OR (source_id = $2 AND target_id = $1))",
    )
    .bind(prior)
    .bind(successor)
    .fetch_one(&pool)
    .await
    .expect("count shifted_to rows");
    assert_eq!(rows, 1, "one shifted_to row over the pair");
}

/// A retracted `shifted_to` edge is out of force and moves nothing: the prior
/// value keeps its lexical rank and carries no marker.
#[sqlx::test(migrations = "../../migrations")]
async fn a_retracted_shift_does_not_derank(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "shift-retracted").await;
    let (prior, successor) = seed_pair(&pool, agent).await;
    let edge = seed_edge_raw(&pool, prior, successor, "shifted_to").await;
    sqlx::query("UPDATE edges SET valid_to = now() - interval '1 second' WHERE id = $1")
        .bind(edge)
        .execute(&pool)
        .await
        .expect("retract the edge");
    let server = app_role_server(&pool).await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");

    let env = envelope(
        &recall(&server, &viewer, recall_params(QUERY))
            .await
            .expect("recall"),
    );
    let ids = ranked_ids(&env);
    assert!(
        position(&ids, prior) < position(&ids, successor),
        "a retracted shift must not re-rank, got {ids:?}"
    );
    assert!(row(&env, prior).get("deranked_by_shift").is_none(), "{env}");
}

/// A chain `a -> b -> c` of on-page claims comes back newest first, every
/// moved hit below its own successor.
#[sqlx::test(migrations = "../../migrations")]
async fn a_shift_chain_orders_each_value_below_its_successor(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "shift-chain").await;
    // Lexical strength falls a > b > c: each repeats the terms less.
    let a = seed_claim(
        &pool,
        agent,
        "zentrifold gauge reading: zentrifold gauge reading zentrifold gauge reading is 1",
    )
    .await;
    let b = seed_claim(
        &pool,
        agent,
        "zentrifold gauge reading: the zentrifold gauge reading is now 2",
    )
    .await;
    let c = seed_claim(
        &pool,
        agent,
        "after recalibration the zentrifold showed a gauge value, reading 3",
    )
    .await;
    let server = app_role_server(&pool).await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");
    let q = "zentrifold gauge reading";

    let before = ranked_ids(&envelope(
        &recall(&server, &viewer, recall_params(q))
            .await
            .expect("recall"),
    ));
    assert!(
        position(&before, a) < position(&before, b) && position(&before, b) < position(&before, c),
        "precondition: a > b > c lexically, got {before:?}"
    );

    seed_edge_raw(&pool, a, b, "shifted_to").await;
    seed_edge_raw(&pool, b, c, "shifted_to").await;

    let env = envelope(
        &recall(&server, &viewer, recall_params(q))
            .await
            .expect("recall"),
    );
    let ids = ranked_ids(&env);
    assert!(
        position(&ids, c) < position(&ids, b) && position(&ids, b) < position(&ids, a),
        "each value must sit below its successor: c, b, a; got {ids:?}"
    );
    assert_eq!(row(&env, a)["deranked_by_shift"], json!(true));
    assert_eq!(row(&env, b)["deranked_by_shift"], json!(true));
    assert!(row(&env, c).get("deranked_by_shift").is_none());
}

/// A `shifted_to` edge private to a group, between two public claims: a member
/// of the group gets the re-rank, an outsider gets the RRF order and no
/// marker, so the re-rank never discloses an edge the caller cannot read.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_shift_edge_moves_nothing_for_an_outsider(pool: PgPool) {
    let (member, group) = fixture::seed_agent_with_group(&pool, "shift-member").await;
    let (outsider, _) = fixture::seed_agent_with_group(&pool, "shift-outsider").await;
    let (prior, successor) = seed_pair(&pool, member).await;
    let edge = seed_edge_raw(&pool, prior, successor, "shifted_to").await;
    sqlx::query(
        "UPDATE edges SET visibility = 'group', owner_group_id = $2, co_owner_group_id = NULL \
         WHERE id = $1",
    )
    .bind(edge)
    .bind(group)
    .execute(&pool)
    .await
    .expect("narrow the edge to the member's group");
    let server = app_role_server(&pool).await;

    let member_viewer = Viewer::resolve(&pool, member).await.expect("member viewer");
    let mine = envelope(
        &recall(&server, &member_viewer, recall_params(QUERY))
            .await
            .expect("recall"),
    );
    let ids = ranked_ids(&mine);
    assert!(
        position(&ids, successor) < position(&ids, prior),
        "control: the member reads the edge and gets the re-rank, got {ids:?}"
    );

    let outsider_viewer = Viewer::resolve(&pool, outsider)
        .await
        .expect("outsider viewer");
    let theirs = envelope(
        &recall(&server, &outsider_viewer, recall_params(QUERY))
            .await
            .expect("recall"),
    );
    let ids = ranked_ids(&theirs);
    assert!(
        position(&ids, prior) < position(&ids, successor),
        "an edge the outsider cannot read must not re-rank its page, got {ids:?}"
    );
    assert!(
        row(&theirs, prior).get("deranked_by_shift").is_none(),
        "{theirs}"
    );
}

/// The write path on the application role, the role production runs: the
/// server's own principal links two shared claims with `shifted_to`, the edge
/// is written once and signed, neither claim's belief moves, and the reversal
/// is refused with the designed text, all under row security.
#[sqlx::test(migrations = "../../migrations")]
async fn shifted_to_on_the_app_role_writes_once_signed_and_moves_no_belief(pool: PgPool) {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(&pool)
            .await
            .expect("read epigraph_app");
    assert!(!bypassrls, "epigraph_app holds BYPASSRLS");
    let url = fixture::database_url_for(&pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = fixture::downgraded_pool(&pool, "epigraph_app").await;
    let who: String = sqlx::query_scalar("SELECT session_user::text")
        .fetch_one(&plain)
        .await
        .expect("session_user");
    assert_eq!(
        who, "epigraph_app",
        "the unstamped pool is the app role too"
    );
    let server = build_scoped_test_server(plain, scoped);
    let principal = server.server_agent_id().await.expect("server agent");
    let viewer = Viewer::resolve(&pool, principal).await.expect("viewer");

    let (author, _) = fixture::seed_agent_with_group(&pool, "shift-app-role").await;
    let (prior, successor) = seed_pair(&pool, author).await;
    let prior_before = belief_of(&pool, prior).await;
    let successor_before = belief_of(&pool, successor).await;

    let out = do_link_epistemic(&server, &viewer, link(prior, successor, "shifted_to"), None)
        .await
        .unwrap_or_else(|e| panic!("shifted_to on the app role: {e:?}"));
    let body = link_body(&out);
    assert_eq!(body["was_created"], json!(true), "{body}");
    assert_eq!(body["belief_wired"], json!(false), "{body}");
    let edge: Uuid = body["edge_id"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .expect("edge_id");
    assert_signed(&pool, edge).await;
    assert_eq!(belief_of(&pool, prior).await, prior_before);
    assert_eq!(belief_of(&pool, successor).await, successor_before);

    let err = do_link_epistemic(&server, &viewer, link(successor, prior, "shifted_to"), None)
        .await
        .expect_err("the reversal is refused on the app role too");
    assert_eq!(err.message, epigraph_db::SHIFTED_TO_PAIR_REFUSAL);
    let rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM edges WHERE relationship = 'shifted_to' \
           AND ((source_id = $1 AND target_id = $2) OR (source_id = $2 AND target_id = $1))",
    )
    .bind(prior)
    .bind(successor)
    .fetch_one(&pool)
    .await
    .expect("count shifted_to rows");
    assert_eq!(rows, 1, "one shifted_to row over the pair");
}
