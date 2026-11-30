//! `recall(include_superseded: true)` (backlog 3ea542cf, split 2/3 of
//! 28a2f938): retired claims come back in a separate, capped `historical`
//! array, never in `results`, and only when asked for.
//!
//! The two historical legs are the viewer-scoped reads split 1/3 added
//! (`ClaimRepository::predecessors_of`, `search_retired_lexical`); this file
//! pins their wiring into the MCP response:
//!
//! - a superseded claim appears only in `historical`, and only with the flag;
//! - every historical score sits below the lowest current hit's score;
//! - the default response is byte-identical to the one before the flag
//!   existed (a normalised snapshot captured on the tree without it);
//! - a group-private predecessor is invisible to an outsider and visible to
//!   a member, on the application role, so row security filters every read.
//!
//! `RecallParams` is built with `serde_json::from_value`, so the file compiles
//! on a tree without the flag and each failure there is behavioural.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use common::build_scoped_test_server;
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::tools::memory::recall;
use epigraph_mcp::EpiGraphMcpFull;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

/// The server production runs: one `ScopedPool` on the application role, its
/// inner pool as the plain pool. Refuses to run vacuously on a role that can
/// bypass row security.
async fn app_role_server(pool: &PgPool) -> EpiGraphMcpFull {
    let bypassrls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'epigraph_app'")
            .fetch_one(pool)
            .await
            .expect("read epigraph_app");
    assert!(!bypassrls, "epigraph_app holds BYPASSRLS");
    let url = fixture::database_url_for(pool).await;
    let scoped =
        ScopedPool::connect_downgraded_for_tests(&url, SessionGucMode::Session, "epigraph_app")
            .await
            .expect("app-role ScopedPool");
    let plain = scoped.inner().clone();
    build_scoped_test_server(plain, scoped)
}

/// A current claim with explicit tenancy and labels.
async fn claim(
    pool: &PgPool,
    agent: Uuid,
    content: &str,
    visibility: &str,
    group: Uuid,
    labels: &[&str],
) -> Uuid {
    let labels: Vec<String> = labels.iter().map(|s| (*s).to_string()).collect();
    sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, labels) \
         VALUES ($1, sha256($1::bytea), 0.8, $2, true, $3, $4, $5) RETURNING id",
    )
    .bind(content)
    .bind(agent)
    .bind(visibility)
    .bind(group)
    .bind(labels)
    .fetch_one(pool)
    .await
    .expect("seed claim")
}

async fn public_claim(pool: &PgPool, agent: Uuid, content: &str, labels: &[&str]) -> Uuid {
    let world = fixture::world_group(pool).await;
    claim(pool, agent, content, "public", world, labels).await
}

async fn retire(pool: &PgPool, id: Uuid) {
    sqlx::query("UPDATE claims SET is_current = false, updated_at = now() WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .expect("retire claim");
}

/// `successor.supersedes = predecessor`, the column the supersede act writes.
async fn link_supersedes(pool: &PgPool, successor: Uuid, predecessor: Uuid) {
    sqlx::query("UPDATE claims SET supersedes = $2 WHERE id = $1")
        .bind(successor)
        .bind(predecessor)
        .execute(pool)
        .await
        .expect("set supersedes");
}

fn params(v: Value) -> epigraph_mcp::types::RecallParams {
    serde_json::from_value(v).expect("RecallParams")
}

fn envelope(result: &rmcp::model::CallToolResult) -> Value {
    let text = result
        .content
        .iter()
        .find_map(|c| c.as_text().map(|t| t.text.clone()))
        .expect("text content");
    serde_json::from_str(&text).expect("recall envelope")
}

fn ids(arr: &Value) -> Vec<String> {
    arr.as_array()
        .expect("array")
        .iter()
        .map(|r| r["claim_id"].as_str().expect("claim_id").to_string())
        .collect()
}

fn entry(env: &Value, id: Uuid) -> Option<&Value> {
    env["historical"]
        .as_array()?
        .iter()
        .find(|h| h["claim_id"] == id.to_string())
}

async fn all_current(pool: &PgPool, ids: &[String]) -> bool {
    let ids: Vec<Uuid> = ids.iter().map(|s| s.parse().expect("uuid")).collect();
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM claims WHERE id = ANY($1) AND COALESCE(is_current, true)",
    )
    .bind(&ids)
    .fetch_one(pool)
    .await
    .expect("count current");
    n == ids.len() as i64
}

/// The audit row's `params` for the recall whose response named `event`. The
/// write is spawned, not awaited, so polling is the contract.
async fn poll_audit_params(pool: &PgPool, event: &str) -> Value {
    let event: Uuid = event.parse().expect("recall_event_id");
    for _ in 0..100 {
        if let Some(v) =
            sqlx::query_scalar::<_, Value>("SELECT params FROM recall_events WHERE id = $1")
                .bind(event)
                .fetch_optional(pool)
                .await
                .expect("read recall_events")
        {
            return v;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("recall must write an audit row");
}

struct World {
    successor: Uuid,
    predecessor: Uuid,
    withdrawn: Uuid,
}

/// A current successor and its retired predecessor, both matching the query,
/// plus a retired claim withdrawn with no successor that only the lexical leg
/// can reach.
async fn world(pool: &PgPool, agent: Uuid) -> World {
    let predecessor = public_claim(
        pool,
        agent,
        "the vorpelline flux limit is 30 kelvin per vorpelline flux cycle",
        &["histfixture"],
    )
    .await;
    let successor = public_claim(
        pool,
        agent,
        "remeasured: the vorpelline flux limit is 45 kelvin",
        &["histfixture"],
    )
    .await;
    link_supersedes(pool, successor, predecessor).await;
    retire(pool, predecessor).await;
    let withdrawn = public_claim(
        pool,
        agent,
        "withdrawn note: vorpelline flux limit unknown",
        &["histfixture"],
    )
    .await;
    retire(pool, withdrawn).await;
    World {
        successor,
        predecessor,
        withdrawn,
    }
}

const QUERY: &str = "vorpelline flux limit";

/// The superseded predecessor and the withdrawn claim come back only in
/// `historical`, only with the flag; `results` holds current claims only and
/// is the same page with and without the flag; every historical score is
/// below the lowest current score; the audit row records the flag.
#[sqlx::test(migrations = "../../migrations")]
async fn a_superseded_claim_appears_only_in_historical_and_only_with_the_flag(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "hist-flag").await;
    let w = world(&pool, agent).await;
    let server = app_role_server(&pool).await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");

    let default = envelope(
        &recall(
            &server,
            &viewer,
            params(json!({"query": QUERY, "min_truth": 0.0})),
        )
        .await
        .expect("recall"),
    );
    let default_ids = ids(&default["results"]);
    assert!(default_ids.contains(&w.successor.to_string()), "{default}");
    assert!(
        !default_ids.contains(&w.predecessor.to_string()),
        "{default}"
    );
    assert!(!default_ids.contains(&w.withdrawn.to_string()), "{default}");
    assert!(
        default.get("historical").is_none(),
        "no flag, no historical key: {default}"
    );

    let off = envelope(
        &recall(
            &server,
            &viewer,
            params(json!({"query": QUERY, "min_truth": 0.0, "include_superseded": false})),
        )
        .await
        .expect("recall"),
    );
    assert!(
        off.get("historical").is_none(),
        "false is the default: {off}"
    );

    let on = envelope(
        &recall(
            &server,
            &viewer,
            params(json!({"query": QUERY, "min_truth": 0.0, "include_superseded": true})),
        )
        .await
        .expect("recall"),
    );
    let on_ids = ids(&on["results"]);
    assert_eq!(on_ids, default_ids, "the flag does not change `results`");
    assert!(
        all_current(&pool, &on_ids).await,
        "results holds current claims only: {on}"
    );

    let pred =
        entry(&on, w.predecessor).unwrap_or_else(|| panic!("predecessor in historical: {on}"));
    assert_eq!(pred["retired"], json!(true), "{pred}");
    assert_eq!(pred["leg"], json!("lineage"), "{pred}");
    assert_eq!(
        pred["successor_id"],
        json!(w.successor.to_string()),
        "{pred}"
    );
    assert!(pred["content"].as_str().unwrap().contains("30 kelvin"));

    let gone = entry(&on, w.withdrawn).unwrap_or_else(|| panic!("withdrawn in historical: {on}"));
    assert_eq!(gone["retired"], json!(true), "{gone}");
    assert_eq!(gone["leg"], json!("lexical"), "{gone}");
    assert!(
        gone.get("successor_id").is_none(),
        "a withdrawn claim has no successor: {gone}"
    );

    let historical = on["historical"].as_array().expect("historical array");
    let hist_ids = ids(&on["historical"]);
    let mut dedup = hist_ids.clone();
    dedup.sort();
    dedup.dedup();
    assert_eq!(
        dedup.len(),
        hist_ids.len(),
        "historical is de-duplicated: {on}"
    );
    assert!(
        hist_ids.iter().all(|h| !on_ids.contains(h)),
        "no claim is in both arrays: {on}"
    );
    let lowest_current = on["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["rrf_score"].as_f64().expect("rrf_score"))
        .fold(f64::INFINITY, f64::min);
    for h in historical {
        let s = h["score"].as_f64().expect("score");
        assert!(
            s > 0.0 && s < lowest_current,
            "historical score {s} must sit below the lowest current hit {lowest_current}: {h}"
        );
    }

    let audit = poll_audit_params(&pool, on["recall_event_id"].as_str().expect("event id")).await;
    assert_eq!(
        audit["include_superseded"],
        json!(true),
        "the audit row records the flag: {audit}"
    );
    let mut audited: Vec<String> = audit["historical_claim_ids"]
        .as_array()
        .expect("the disclosed retired ids are recorded")
        .iter()
        .map(|v| v.as_str().expect("id").to_string())
        .collect();
    audited.sort();
    let mut served = hist_ids.clone();
    served.sort();
    assert_eq!(
        audited, served,
        "the audit row names what historical served"
    );
}

/// `historical` carries at most ten rows however many retired claims match.
#[sqlx::test(migrations = "../../migrations")]
async fn historical_is_capped_at_ten(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "hist-cap").await;
    let current = public_claim(&pool, agent, "glorbex anchor current value", &[]).await;
    for i in 0..12 {
        let id = public_claim(&pool, agent, &format!("glorbex anchor old value {i}"), &[]).await;
        retire(&pool, id).await;
    }
    let server = app_role_server(&pool).await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");

    let on = envelope(
        &recall(
            &server,
            &viewer,
            params(
                json!({"query": "glorbex anchor", "min_truth": 0.0, "include_superseded": true}),
            ),
        )
        .await
        .expect("recall"),
    );
    assert_eq!(ids(&on["results"]), vec![current.to_string()], "{on}");
    assert_eq!(
        on["historical"].as_array().map(Vec::len),
        Some(10),
        "capped at ten: {on}"
    );
}

/// The lineage leg ranks by the page: with 25 page hits each superseding one
/// retired predecessor (whose own text does not match, so only the lineage
/// leg reaches it), `historical` is the direct predecessors of the top ten
/// hits, in page order. A lineage read cut in SQL before that ranking (it
/// orders by depth and id) keeps an arbitrary subset of the 25 and drops some
/// of the top hits' predecessors.
#[sqlx::test(migrations = "../../migrations")]
async fn the_lineage_leg_follows_page_order_past_twenty_predecessors(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "hist-order").await;
    let mut predecessor_of = std::collections::HashMap::new();
    for i in 0..25 {
        let old = public_claim(&pool, agent, &format!("obsolete figure number {i}"), &[]).await;
        let current =
            public_claim(&pool, agent, &format!("plinthavox gauge reading {i}"), &[]).await;
        link_supersedes(&pool, current, old).await;
        retire(&pool, old).await;
        predecessor_of.insert(current.to_string(), old.to_string());
    }
    let server = app_role_server(&pool).await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");

    let on = envelope(
        &recall(
            &server,
            &viewer,
            params(json!({
                "query": "plinthavox gauge reading",
                "min_truth": 0.0,
                "limit": 25,
                "include_superseded": true,
            })),
        )
        .await
        .expect("recall"),
    );
    let page = ids(&on["results"]);
    assert_eq!(
        page.len(),
        25,
        "precondition: every current hit is on the page: {on}"
    );
    let want: Vec<String> = page[..10]
        .iter()
        .map(|c| predecessor_of[c].clone())
        .collect();
    let got = ids(&on["historical"]);
    assert_eq!(
        got, want,
        "historical must be the top ten hits' predecessors, in page order"
    );
    assert!(on["historical"]
        .as_array()
        .expect("historical")
        .iter()
        .all(|h| h["leg"] == "lineage"));
}

/// The lexical leg keeps the page's scope: with `tags`, a retired claim
/// without them is not served, whereas one carrying them is.
#[sqlx::test(migrations = "../../migrations")]
async fn the_lexical_leg_keeps_the_tag_scope(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "hist-scope").await;
    public_claim(&pool, agent, "prendolith quota current", &["histscope"]).await;
    let in_scope = public_claim(
        &pool,
        agent,
        "prendolith quota retired in scope",
        &["histscope"],
    )
    .await;
    retire(&pool, in_scope).await;
    let out_of_scope = public_claim(&pool, agent, "prendolith quota retired elsewhere", &[]).await;
    retire(&pool, out_of_scope).await;
    let server = app_role_server(&pool).await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");

    let on = envelope(
        &recall(
            &server,
            &viewer,
            params(json!({
                "query": "prendolith quota",
                "min_truth": 0.0,
                "tags": ["histscope"],
                "include_superseded": true,
            })),
        )
        .await
        .expect("recall"),
    );
    assert!(
        entry(&on, in_scope).is_some(),
        "in-scope retired claim served: {on}"
    );
    assert!(
        entry(&on, out_of_scope).is_none(),
        "a scoped recall must not widen through the historical leg: {on}"
    );
}

/// A group-private predecessor of a public successor, reachable by both legs
/// (its successor is on the page and its own text matches): a member of the
/// group sees it, an outsider does not, and the outsider still gets the
/// public successor.
#[sqlx::test(migrations = "../../migrations")]
async fn a_private_predecessor_is_invisible_to_an_outsider(pool: PgPool) {
    let (member, group) = fixture::seed_agent_with_group(&pool, "hist-member").await;
    let (outsider, _) = fixture::seed_agent_with_group(&pool, "hist-outsider").await;
    let predecessor = claim(
        &pool,
        member,
        "the dravenite yield ceiling was 12 tonnes",
        "group",
        group,
        &[],
    )
    .await;
    let successor = public_claim(
        &pool,
        member,
        "the dravenite yield ceiling is 19 tonnes",
        &[],
    )
    .await;
    link_supersedes(&pool, successor, predecessor).await;
    retire(&pool, predecessor).await;
    let server = app_role_server(&pool).await;
    let p = || {
        params(json!({
            "query": "dravenite yield ceiling",
            "min_truth": 0.0,
            "include_superseded": true,
        }))
    };

    let member_viewer = Viewer::resolve(&pool, member).await.expect("member viewer");
    let mine = envelope(&recall(&server, &member_viewer, p()).await.expect("recall"));
    assert!(
        entry(&mine, predecessor).is_some(),
        "control: the member reads its own group's predecessor: {mine}"
    );

    let outsider_viewer = Viewer::resolve(&pool, outsider)
        .await
        .expect("outsider viewer");
    let theirs = envelope(
        &recall(&server, &outsider_viewer, p())
            .await
            .expect("recall"),
    );
    assert!(
        ids(&theirs["results"]).contains(&successor.to_string()),
        "the public successor is still served: {theirs}"
    );
    assert!(
        entry(&theirs, predecessor).is_none(),
        "a private predecessor must not reach an outsider: {theirs}"
    );
    assert!(
        !theirs.to_string().contains(&predecessor.to_string()),
        "the private predecessor's id appears nowhere in the outsider's response: {theirs}"
    );
}

/// Replace every volatile value in the response TEXT (claim ids by name, the
/// event id, timestamps) and nothing else, so key order, spacing and every
/// other byte are compared as served.
fn normalise(text: &str, names: &[(Uuid, &str)]) -> String {
    let v: Value = serde_json::from_str(text).expect("recall envelope");
    let mut s = text.to_string();
    if let Some(e) = v["recall_event_id"].as_str() {
        s = s.replace(e, "<event>");
    }
    for r in v["results"].as_array().into_iter().flatten() {
        if let Some(t) = r["created_at"].as_str() {
            s = s.replace(t, "<ts>");
        }
    }
    for (id, name) in names {
        s = s.replace(&id.to_string(), name);
    }
    s
}

/// Captured from the response of the tree without `include_superseded`, on
/// this fixture, normalised by [`normalise`]. The text `recall` returns by
/// default (flag omitted, or false) must stay byte-identical to it.
const DEFAULT_SNAPSHOT: &str = r#"{
  "results": [
    {
      "claim_id": "<successor>",
      "content": "remeasured: the vorpelline flux limit is 45 kelvin",
      "truth_value": 0.8,
      "belief_score": 0.8,
      "similarity": 0.0,
      "rrf_score": 0.01639344262295082,
      "matched_via": [
        "lexical"
      ],
      "created_at": "<ts>"
    }
  ],
  "recall_event_id": "<event>"
}"#;

#[sqlx::test(migrations = "../../migrations")]
async fn the_default_response_is_byte_identical(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "hist-snapshot").await;
    let w = world(&pool, agent).await;
    let server = app_role_server(&pool).await;
    let viewer = Viewer::resolve(&pool, agent).await.expect("viewer");
    let names = [
        (w.successor, "<successor>"),
        (w.predecessor, "<predecessor>"),
        (w.withdrawn, "<withdrawn>"),
    ];

    for p in [
        json!({"query": QUERY, "min_truth": 0.0, "tags": ["histfixture"]}),
        json!({"query": QUERY, "min_truth": 0.0, "tags": ["histfixture"], "include_superseded": false}),
    ] {
        let out = recall(&server, &viewer, params(p.clone()))
            .await
            .expect("recall");
        let text = out
            .content
            .iter()
            .find_map(|c| c.as_text().map(|t| t.text.clone()))
            .expect("text content");
        let got = normalise(&text, &names);
        assert_eq!(
            got, DEFAULT_SNAPSHOT,
            "default recall response drifted for {p}; got:\n{got}"
        );
    }
}
