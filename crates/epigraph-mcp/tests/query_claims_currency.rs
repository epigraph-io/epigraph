//! Backlog `5179afe6`: `query_claims` and `query_claims_by_label` used opposite
//! names AND opposite defaults for the same retirement filter
//! (`is_current: Option<bool>`, default current only, versus
//! `current_only: bool`, default both populations), and neither offered all
//! three populations.
//!
//! Both tools now take one `currency` parameter, `current | superseded | all`,
//! defaulting to `current`. The old names stay as deprecated aliases:
//! `is_current` (`true` = current, `false` = superseded) and `current_only`
//! (`true` = current, `false` = all, its old meaning). An alias that contradicts
//! `currency` is refused rather than silently resolved.
//!
//! The params are built from JSON, as an MCP client sends them, so this file
//! compiles against the pre-fix types too (an unknown `currency` key was
//! ignored there) and fails on its assertions.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_mcp::tools::claims::query_claims;
use epigraph_mcp::tools::paper_queries::query_claims_by_label;
use epigraph_mcp::types::{QueryClaimsByLabelParams, QueryClaimsParams};
use rmcp::model::CallToolResult;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

mod common;
use common::build_test_server;

/// Seeds one current and one superseded claim under a label unique to the
/// test, both at truth 0.5. Returns `(label, current, superseded)`.
async fn seed_pair(pool: &PgPool) -> (String, Uuid, Uuid) {
    let agent = Uuid::new_v4();
    sqlx::query("INSERT INTO agents (id, public_key) VALUES ($1, decode($2, 'hex'))")
        .bind(agent)
        .bind("c7".repeat(32))
        .execute(pool)
        .await
        .expect("seed agent");
    let label = format!("currency-{}", Uuid::new_v4().simple());
    let current = seed_claim(pool, agent, &label, true, None).await;
    let superseded = seed_claim(pool, agent, &label, false, Some(current)).await;
    (label, current, superseded)
}

async fn seed_claim(
    pool: &PgPool,
    agent: Uuid,
    label: &str,
    is_current: bool,
    supersedes: Option<Uuid>,
) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id
        .as_bytes()
        .iter()
        .copied()
        .chain(std::iter::repeat_n(0, 16))
        .take(32)
        .collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, \
                             labels, is_current, supersedes) \
         VALUES ($1, $2, $3, 0.5, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(format!("currency test claim {id}"))
    .bind(hash)
    .bind(agent)
    .bind(vec![label.to_string()])
    .bind(is_current)
    .bind(supersedes)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

fn ids(result: &CallToolResult) -> Vec<Uuid> {
    let text = result
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("text content block");
    let parsed: Value = serde_json::from_str(&text).expect("response is JSON");
    let mut out: Vec<Uuid> = parsed
        .as_array()
        .expect("response is a bare JSON array (shape unchanged)")
        .iter()
        .map(|c| c["id"].as_str().expect("id").parse().expect("uuid"))
        .collect();
    out.sort();
    out
}

fn sorted(mut v: Vec<Uuid>) -> Vec<Uuid> {
    v.sort();
    v
}

fn label_params(v: Value) -> QueryClaimsByLabelParams {
    serde_json::from_value(v).expect("query_claims_by_label params deserialize")
}

fn claims_params(v: Value) -> QueryClaimsParams {
    serde_json::from_value(v).expect("query_claims params deserialize")
}

#[sqlx::test(migrations = "../../migrations")]
async fn query_claims_by_label_takes_one_currency_parameter_defaulting_to_current(pool: PgPool) {
    let (label, current, superseded) = seed_pair(&pool).await;
    let viewer = fixture::public_viewer(&pool).await;
    let server = build_test_server(pool.clone());
    let run = |extra: Value| {
        let mut p = json!({ "labels": [label], "limit": 10 });
        p.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        label_params(p)
    };

    // Omitted: current only (this tool used to return both populations).
    let got = ids(&query_claims_by_label(&server, &viewer, run(json!({})))
        .await
        .expect("default"));
    assert_eq!(
        got,
        vec![current],
        "query_claims_by_label must default to current claims, like query_claims"
    );

    let got =
        ids(
            &query_claims_by_label(&server, &viewer, run(json!({ "currency": "superseded" })))
                .await
                .expect("superseded"),
        );
    assert_eq!(
        got,
        vec![superseded],
        "currency=superseded: retired rows only"
    );

    let got = ids(
        &query_claims_by_label(&server, &viewer, run(json!({ "currency": "all" })))
            .await
            .expect("all"),
    );
    assert_eq!(got, sorted(vec![current, superseded]), "currency=all: both");

    // Deprecated alias keeps its documented meaning: false = no filter.
    let got = ids(
        &query_claims_by_label(&server, &viewer, run(json!({ "current_only": false })))
            .await
            .expect("current_only=false"),
    );
    assert_eq!(
        got,
        sorted(vec![current, superseded]),
        "current_only=false is all"
    );

    let got = ids(
        &query_claims_by_label(&server, &viewer, run(json!({ "current_only": true })))
            .await
            .expect("current_only=true"),
    );
    assert_eq!(got, vec![current], "current_only=true is current");

    // An alias that contradicts `currency` is refused, not silently resolved.
    let err = query_claims_by_label(
        &server,
        &viewer,
        run(json!({ "current_only": true, "currency": "superseded" })),
    )
    .await
    .expect_err("contradictory current_only + currency must be refused");
    assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
}

#[sqlx::test(migrations = "../../migrations")]
async fn query_claims_takes_the_same_currency_parameter(pool: PgPool) {
    let (_label, current, superseded) = seed_pair(&pool).await;
    let viewer = fixture::public_viewer(&pool).await;
    let server = build_test_server(pool.clone());
    // Narrow the window to the seeded pair: both sit at truth 0.5.
    let run = |extra: Value| {
        let mut p = json!({ "min_truth": 0.49, "max_truth": 0.51, "limit": 100 });
        p.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        claims_params(p)
    };
    let mine = |v: Vec<Uuid>| -> Vec<Uuid> {
        v.into_iter()
            .filter(|id| *id == current || *id == superseded)
            .collect()
    };

    let got = mine(ids(&query_claims(&server, &viewer, run(json!({})))
        .await
        .expect("default")));
    assert_eq!(got, vec![current], "omitted: current only");

    // Unreachable before: no is_current value returned both populations.
    let got = mine(ids(&query_claims(
        &server,
        &viewer,
        run(json!({ "currency": "all" })),
    )
    .await
    .expect("all")));
    assert_eq!(got, sorted(vec![current, superseded]), "currency=all: both");

    let got = mine(ids(&query_claims(
        &server,
        &viewer,
        run(json!({ "currency": "superseded" })),
    )
    .await
    .expect("superseded")));
    assert_eq!(
        got,
        vec![superseded],
        "currency=superseded: retired rows only"
    );

    // Deprecated alias: is_current=false keeps meaning superseded only.
    let got = mine(ids(&query_claims(
        &server,
        &viewer,
        run(json!({ "is_current": false })),
    )
    .await
    .expect("is_current=false")));
    assert_eq!(got, vec![superseded], "is_current=false is superseded");

    let err = query_claims(
        &server,
        &viewer,
        run(json!({ "is_current": true, "currency": "all" })),
    )
    .await
    .expect_err("contradictory is_current + currency must be refused");
    assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
}

/// A value outside the three is a deserialization error, not a silent default.
#[test]
fn currency_rejects_an_unknown_population() {
    assert!(
        serde_json::from_value::<QueryClaimsByLabelParams>(
            json!({ "labels": ["x"], "currency": "both" })
        )
        .is_err(),
        "currency=both must be refused (the name is `all`)"
    );
    assert!(
        serde_json::from_value::<QueryClaimsParams>(json!({ "currency": "both" })).is_err(),
        "currency=both must be refused (the name is `all`)"
    );
}
