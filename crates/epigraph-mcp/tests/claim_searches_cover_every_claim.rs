//! `query_claims_by_evidence` and `query_claims_by_methodology` search every
//! claim the caller can read: a match older than any number of newer
//! non-matching claims is found, `limit` caps the matches, each documented
//! filter narrows, and an unknown filter value is refused rather than answered
//! with an empty list.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use common::build_test_server;
use epigraph_db::visibility::Viewer;
use epigraph_mcp::errors::McpError;
use epigraph_mcp::tools::paper_queries::{query_claims_by_evidence, query_claims_by_methodology};
use epigraph_mcp::EpiGraphMcpFull;
use sqlx::PgPool;
use uuid::Uuid;

/// A public claim created `age` hours ago.
async fn claim(pool: &PgPool, agent: Uuid, content: &str, truth: f64, age: i32) -> Uuid {
    let id = fixture::seed_public_claim(pool, agent, content).await;
    sqlx::query(
        "UPDATE claims SET truth_value = $2, created_at = now() - make_interval(hours => $3) \
         WHERE id = $1",
    )
    .bind(id)
    .bind(truth)
    .bind(age)
    .execute(pool)
    .await
    .expect("age the claim");
    id
}

async fn evidence(pool: &PgPool, claim: Uuid, kind: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO evidence (id, content_hash, evidence_type, claim_id) VALUES ($1, $2, $3, $4)",
    )
    .bind(id)
    .bind(id.as_bytes().repeat(2))
    .bind(kind)
    .bind(claim)
    .execute(pool)
    .await
    .expect("evidence");
    id
}

/// Link `evidence` to `claim` with the raw JSON `strength`.
async fn link(pool: &PgPool, evidence: Uuid, claim: Uuid, strength: serde_json::Value) {
    sqlx::query(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship, \
                            properties) \
         VALUES ($1, 'evidence', $2, 'claim', 'supports', jsonb_build_object('strength', $3))",
    )
    .bind(evidence)
    .bind(claim)
    .bind(strength)
    .execute(pool)
    .await
    .expect("edge");
}

async fn trace(pool: &PgPool, claim: Uuid, kind: &str) {
    sqlx::query(
        "INSERT INTO reasoning_traces (claim_id, reasoning_type, explanation) \
         VALUES ($1, $2, 'why')",
    )
    .bind(claim)
    .bind(kind)
    .execute(pool)
    .await
    .expect("trace");
    sqlx::query(
        "UPDATE claims SET trace_id = (SELECT id FROM reasoning_traces WHERE claim_id = $1) \
         WHERE id = $1",
    )
    .bind(claim)
    .execute(pool)
    .await
    .expect("link the trace");
}

fn ids(r: Result<rmcp::model::CallToolResult, McpError>) -> Vec<Uuid> {
    let v = common::first_text(&r.expect("search"));
    v.as_array()
        .expect("an array")
        .iter()
        .map(|c| c["id"].as_str().expect("id").parse().expect("uuid"))
        .collect()
}

async fn by_evidence(s: &EpiGraphMcpFull, v: &Viewer, args: serde_json::Value) -> Vec<Uuid> {
    ids(query_claims_by_evidence(s, v, serde_json::from_value(args).expect("params")).await)
}

async fn by_methodology(s: &EpiGraphMcpFull, v: &Viewer, args: serde_json::Value) -> Vec<Uuid> {
    ids(query_claims_by_methodology(s, v, serde_json::from_value(args).expect("params")).await)
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_old_match_is_found_behind_newer_claims_that_do_not_match(pool: PgPool) {
    let (agent, group) = fixture::seed_agent_with_group(&pool, "search-owner").await;
    let (reader, _) = fixture::seed_agent_with_group(&pool, "search-reader").await;
    let older = claim(&pool, agent, "older match", 0.4, 900).await;
    let newer = claim(&pool, agent, "newer match", 0.9, 800).await;
    let private = fixture::seed_group_claim(&pool, agent, group, "private match").await;
    for id in [older, newer, private] {
        evidence(&pool, id, "testimony").await;
        trace(&pool, id, "statistical").await;
    }
    for i in 0..12 {
        let other = claim(&pool, agent, &format!("filler {i}"), 0.9, i).await;
        evidence(&pool, other, "document").await;
        trace(&pool, other, "deductive").await;
    }
    let server = build_test_server(pool.clone());
    let v = Viewer::resolve(&pool, reader).await.expect("viewer");
    let owner = Viewer::resolve(&pool, agent).await.expect("viewer");

    // `limit` 5 used to examine the 10 newest claims only.
    let q = serde_json::json!({"evidence_type": "testimony", "limit": 5});
    assert_eq!(by_evidence(&server, &v, q.clone()).await, [newer, older]);
    assert_eq!(
        by_evidence(&server, &owner, q).await,
        [private, newer, older],
        "the owner also finds its own private claim"
    );
    let q = serde_json::json!({"evidence_type": "testimony", "limit": 1});
    assert_eq!(by_evidence(&server, &v, q).await, [newer]);
    let q = serde_json::json!({"evidence_type": "testimony", "min_truth": 0.5});
    assert_eq!(by_evidence(&server, &v, q).await, [newer]);

    let q = serde_json::json!({"methodology": "statistical", "limit": 5});
    assert_eq!(by_methodology(&server, &v, q).await, [newer, older]);
    let q = serde_json::json!({"methodology": "Bayesian", "min_truth": 0.5});
    assert_eq!(by_methodology(&server, &v, q).await, [newer]);
}

#[sqlx::test(migrations = "../../migrations")]
async fn min_strength_reads_the_strength_recorded_on_the_evidence_link(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "strength-owner").await;
    let mut made = Vec::new();
    // Newest last. A strength stored as text never matches and must not fail
    // the search.
    for (i, strength) in [
        Some(serde_json::json!(0.9)),
        Some(serde_json::json!(0.2)),
        Some(serde_json::json!("strong")),
        None,
    ]
    .into_iter()
    .enumerate()
    {
        let id = claim(&pool, agent, &format!("strength {i}"), 0.5, 10 - i as i32).await;
        let ev = evidence(&pool, id, "observation").await;
        if let Some(s) = strength {
            link(&pool, ev, id, s).await;
        }
        made.push(id);
    }
    // A strong link from evidence of ANOTHER type does not count.
    let doc = evidence(&pool, made[1], "document").await;
    link(&pool, doc, made[1], serde_json::json!(1.0)).await;

    let server = build_test_server(pool.clone());
    let v = Viewer::resolve(&pool, agent).await.expect("viewer");
    let q = |s: f64| serde_json::json!({"evidence_type": "observation", "min_strength": s});
    assert_eq!(by_evidence(&server, &v, q(0.0)).await.len(), 4);
    assert_eq!(by_evidence(&server, &v, q(0.1)).await, [made[1], made[0]]);
    assert_eq!(by_evidence(&server, &v, q(0.9)).await, [made[0]]);
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_unknown_filter_value_is_refused(pool: PgPool) {
    let server = build_test_server(pool.clone());
    let v = fixture::public_viewer(&pool).await;
    for args in [
        serde_json::json!({"evidence_type": "hearsay"}),
        serde_json::json!({"evidence_type": "document", "min_strength": 1.5}),
        serde_json::json!({"evidence_type": "document", "min_truth": -0.1}),
    ] {
        let r = query_claims_by_evidence(
            &server,
            &v,
            serde_json::from_value(args.clone()).expect("params"),
        )
        .await;
        assert_eq!(
            r.expect_err("refused").code,
            rmcp::model::ErrorCode::INVALID_PARAMS,
            "{args}"
        );
    }
    for methodology in ["astrology", " "] {
        let args = serde_json::json!({ "methodology": methodology });
        let r =
            query_claims_by_methodology(&server, &v, serde_json::from_value(args).expect("params"))
                .await;
        assert_eq!(
            r.expect_err("refused").code,
            rmcp::model::ErrorCode::INVALID_PARAMS,
            "{methodology:?}"
        );
    }
}

/// A `min_truth` above 0 leaves out a compound (its own `truth_value` is not
/// its belief), as the other truth-gated listings do; without one it is found.
#[sqlx::test(migrations = "../../migrations")]
async fn a_truth_gate_leaves_out_a_compound(pool: PgPool) {
    let (agent, _) = fixture::seed_agent_with_group(&pool, "compound-owner").await;
    let compound = claim(&pool, agent, "a compound", 0.9, 1).await;
    let atom = claim(&pool, agent, "its atom", 0.9, 2).await;
    for id in [compound, atom] {
        evidence(&pool, id, "testimony").await;
        trace(&pool, id, "statistical").await;
    }
    common::insert_claim_edge(&pool, compound, atom, "decomposes_to").await;
    let server = build_test_server(pool.clone());
    let v = Viewer::resolve(&pool, agent).await.expect("viewer");
    for (gate, want) in [(0.0, vec![compound, atom]), (0.5, vec![atom])] {
        let q = serde_json::json!({"evidence_type": "testimony", "min_truth": gate});
        assert_eq!(by_evidence(&server, &v, q).await, want, "evidence, {gate}");
        let q = serde_json::json!({"methodology": "statistical", "min_truth": gate});
        assert_eq!(by_methodology(&server, &v, q).await, want, "method, {gate}");
    }
}

/// Make one row private to `group`, leaving its claim public.
async fn narrow(pool: &PgPool, table: &str, id: Uuid, group: Uuid) {
    let done = sqlx::query(&format!(
        "UPDATE {table} SET visibility = 'group', owner_group_id = $2 WHERE id = $1"
    ))
    .bind(id)
    .bind(group)
    .execute(pool)
    .await
    .expect("narrow the row");
    assert_eq!(done.rows_affected(), 1);
    let stands: bool = sqlx::query_scalar(&format!(
        "SELECT visibility = 'group' AND owner_group_id = $2 FROM {table} WHERE id = $1"
    ))
    .bind(id)
    .bind(group)
    .fetch_one(pool)
    .await
    .expect("the row's tenancy");
    assert!(stands, "{table}: the row is private to the group");
}

/// A public claim matches only by evidence, an evidence link and a trace the
/// caller can read. One claim for each: its member finds it, a stranger to the
/// group does not, and an untouched public claim is found by both.
#[sqlx::test(migrations = "../../migrations")]
async fn a_claim_does_not_match_by_a_row_the_caller_cannot_read(pool: PgPool) {
    let (member, group) = fixture::seed_agent_with_group(&pool, "filter-member").await;
    let (stranger, _) = fixture::seed_agent_with_group(&pool, "filter-stranger").await;
    let mut made = Vec::new();
    for (i, private) in [
        None,
        Some("evidence"),
        Some("edges"),
        Some("reasoning_traces"),
    ]
    .into_iter()
    .enumerate()
    {
        let id = claim(&pool, member, &format!("filter {i}"), 0.5, 10 - i as i32).await;
        let ev = evidence(&pool, id, "testimony").await;
        link(&pool, ev, id, serde_json::json!(0.9)).await;
        trace(&pool, id, "statistical").await;
        if let Some(table) = private {
            let row: Uuid = match table {
                "evidence" => ev,
                "edges" => sqlx::query_scalar("SELECT id FROM edges WHERE source_id = $1")
                    .bind(ev)
                    .fetch_one(&pool)
                    .await
                    .expect("the link"),
                _ => sqlx::query_scalar("SELECT trace_id FROM claims WHERE id = $1")
                    .bind(id)
                    .fetch_one(&pool)
                    .await
                    .expect("the trace"),
            };
            narrow(&pool, table, row, group).await;
        }
        made.push(id);
    }
    let [open, by_evidence_row, by_link, by_trace] = made[..] else {
        panic!("four claims");
    };
    let server = build_test_server(pool.clone());
    let v = Viewer::resolve(&pool, stranger).await.expect("viewer");
    let m = Viewer::resolve(&pool, member).await.expect("viewer");
    let every = [by_trace, by_link, by_evidence_row, open];

    let q = serde_json::json!({"evidence_type": "testimony"});
    assert_eq!(by_evidence(&server, &m, q.clone()).await, every);
    assert_eq!(
        by_evidence(&server, &v, q).await,
        [by_trace, by_link, open],
        "private evidence matches nothing for a stranger"
    );
    let q = serde_json::json!({"evidence_type": "testimony", "min_strength": 0.5});
    assert_eq!(by_evidence(&server, &m, q.clone()).await, every);
    assert_eq!(
        by_evidence(&server, &v, q).await,
        [by_trace, open],
        "nor does a private link's strength"
    );
    let q = serde_json::json!({"methodology": "statistical"});
    assert_eq!(by_methodology(&server, &m, q.clone()).await, every);
    assert_eq!(
        by_methodology(&server, &v, q).await,
        [by_link, by_evidence_row, open],
        "nor a private trace"
    );
}
