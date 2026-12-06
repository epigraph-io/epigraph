//! `recall`'s opt-in recency weighting (backlog 86516894): `recency_weight`
//! in [0, 1] (default 0) and `half_life_days` (default 365) multiply each
//! fused score by `(1 - w) + w * 0.5^(age_days / half_life_days)`, keyed on
//! `created_at`, after the RRF fusion and BEFORE the cut to `limit`.
//!
//! Pinned here:
//!
//! - `recency_weight: 0` serves the same `results` as a call without it;
//! - two hits of equal similarity and different ages swap when it is > 0;
//! - a newer claim ranked below a one-row page enters it (the decay runs
//!   before the cut, on both the hybrid page and the embedder-down lexical
//!   fallback), which an in-page re-sort could never do;
//! - out-of-range inputs, and a positive weight beside `offset`, are refused.
//!
//! `RecallParams` is built with `serde_json::from_value`, so this file
//! compiles on a tree without the parameters and each failure there is
//! behavioural.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use epigraph_db::visibility::Viewer;
use epigraph_mcp::tools::memory::__test_only::recall_with_pgvec;
use epigraph_mcp::EpiGraphMcpFull;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

/// A unit vector at `deg` degrees in the dim-0/dim-1 plane. The query is the
/// 0-degree vector, so a row's dense similarity is `cos(deg)`.
fn vec_angle(deg: f64) -> String {
    let (s, c) = deg.to_radians().sin_cos();
    let mut v: Vec<String> = vec!["0.0".to_string(); 1536];
    v[0] = format!("{c:.6}");
    v[1] = format!("{s:.6}");
    format!("[{}]", v.join(","))
}

/// A current public claim with an optional embedding.
async fn claim(pool: &PgPool, agent: Uuid, content: &str, embedding: Option<&str>) -> Uuid {
    let world = fixture::world_group(pool).await;
    sqlx::query_scalar(
        "INSERT INTO claims (content, content_hash, truth_value, agent_id, is_current, \
                             visibility, owner_group_id, embedding) \
         VALUES ($1, sha256($1::bytea), 0.8, $2, true, 'public', $3, $4::vector) RETURNING id",
    )
    .bind(content)
    .bind(agent)
    .bind(world)
    .bind(embedding)
    .fetch_one(pool)
    .await
    .expect("seed claim")
}

async fn age_by_days(pool: &PgPool, id: Uuid, days: i32) {
    sqlx::query("UPDATE claims SET created_at = now() - make_interval(days => $2) WHERE id = $1")
        .bind(id)
        .bind(days)
        .execute(pool)
        .await
        .expect("backdate claim");
}

async fn call(
    server: &EpiGraphMcpFull,
    viewer: &Viewer,
    p: Value,
    pgvec: Option<String>,
) -> Result<Value, String> {
    let params = serde_json::from_value(p).expect("RecallParams");
    match recall_with_pgvec(server, viewer, params, pgvec).await {
        Ok(out) => {
            let text = out
                .content
                .iter()
                .find_map(|c| c.as_text().map(|t| t.text.clone()))
                .expect("text content");
            Ok(serde_json::from_str(&text).expect("recall envelope"))
        }
        Err(e) => Err(format!("{e:?}")),
    }
}

async fn ok(server: &EpiGraphMcpFull, viewer: &Viewer, p: Value, pgvec: Option<String>) -> Value {
    call(server, viewer, p.clone(), pgvec)
        .await
        .unwrap_or_else(|e| panic!("recall {p} failed: {e}"))
}

fn ids(env: &Value) -> Vec<String> {
    env["results"]
        .as_array()
        .expect("results")
        .iter()
        .map(|r| r["claim_id"].as_str().expect("claim_id").to_string())
        .collect()
}

async fn setup(pool: &PgPool, label: &str) -> (EpiGraphMcpFull, Viewer, Uuid) {
    let (agent, _) = fixture::seed_agent_with_group(pool, label).await;
    let server = common::build_test_server(pool.clone());
    let viewer = Viewer::resolve(pool, agent).await.expect("viewer");
    (server, viewer, agent)
}

/// Two claims at the SAME dense similarity: the order between them is the
/// fused page's id tiebreak. Backdating whichever came first leaves the
/// unweighted order (and `results`) unchanged, and puts it second once
/// `recency_weight` is positive.
#[sqlx::test(migrations = "../../migrations")]
async fn a_positive_weight_reorders_equal_hits_and_zero_changes_nothing(pool: PgPool) {
    let (server, viewer, agent) = setup(&pool, "recency-order").await;
    let e = vec_angle(0.0);
    let a = claim(&pool, agent, "first equal reading", Some(&e)).await;
    let b = claim(&pool, agent, "second equal reading", Some(&e)).await;
    let q = || Some(vec_angle(0.0));
    let base = json!({"query": "xqzv", "min_truth": 0.0});

    let before = ids(&ok(&server, &viewer, base.clone(), q()).await);
    assert_eq!(before.len(), 2, "both claims are on the page: {before:?}");
    let first: Uuid = before[0].parse().unwrap();
    let second: Uuid = before[1].parse().unwrap();
    assert!([a, b].contains(&first) && [a, b].contains(&second));

    age_by_days(&pool, first, 3 * 365).await;
    let omitted = ok(&server, &viewer, base.clone(), q()).await;
    assert_eq!(
        ids(&omitted),
        before,
        "precondition: age alone does not move the unweighted page"
    );
    assert!(
        omitted.get("recency").is_none(),
        "no parameter, no echo: {omitted}"
    );

    let zero = ok(
        &server,
        &viewer,
        json!({"query": "xqzv", "min_truth": 0.0, "recency_weight": 0.0}),
        q(),
    )
    .await;
    assert_eq!(
        zero["results"], omitted["results"],
        "recency_weight 0 serves the same results, byte for byte"
    );

    let weighted = ok(
        &server,
        &viewer,
        json!({"query": "xqzv", "min_truth": 0.0, "recency_weight": 1.0}),
        q(),
    )
    .await;
    assert_eq!(
        ids(&weighted),
        vec![second.to_string(), first.to_string()],
        "the older of two equal hits ranks second: {weighted}"
    );
    assert_eq!(
        weighted["recency"],
        json!({"recency_weight": 1.0, "half_life_days": 365.0}),
        "both values are echoed, the half-life at its default: {weighted}"
    );

    // The half-life is honoured: at w = 0.5 a three-year-old hit keeps
    // 0.5 + 0.5 * 0.5^3 = 0.5625 of its score under the default 365-day
    // half-life (it drops below the 1/62 of the hit after it), but about
    // 0.99 under a 100-year one (it stays above it).
    let fast = ok(
        &server,
        &viewer,
        json!({"query": "xqzv", "min_truth": 0.0, "recency_weight": 0.5}),
        q(),
    )
    .await;
    assert_eq!(
        ids(&fast),
        vec![second.to_string(), first.to_string()],
        "{fast}"
    );
    let slow = ok(
        &server,
        &viewer,
        json!({"query": "xqzv", "min_truth": 0.0, "recency_weight": 0.5, "half_life_days": 36500.0}),
        q(),
    )
    .await;
    assert_eq!(
        ids(&slow),
        before,
        "a slow decay does not overturn the fused rank: {slow}"
    );
    assert_eq!(
        slow["recency"],
        json!({"recency_weight": 0.5, "half_life_days": 36500.0})
    );
}

/// `limit: 1`. The old claim outranks the new one on both legs, so it holds
/// the page without weighting; with `recency_weight: 1` the newer claim,
/// ranked below the cut, takes the page. Run on the hybrid page and on the
/// embedder-down lexical fallback.
#[sqlx::test(migrations = "../../migrations")]
async fn a_newer_claim_below_the_cut_enters_the_page(pool: PgPool) {
    let (server, viewer, agent) = setup(&pool, "recency-cut").await;
    let old = claim(
        &pool,
        agent,
        "zentrofax beacon zentrofax beacon reading",
        Some(&vec_angle(0.0)),
    )
    .await;
    let new = claim(
        &pool,
        agent,
        "zentrofax beacon later note",
        Some(&vec_angle(20.0)),
    )
    .await;
    age_by_days(&pool, old, 3 * 365).await;

    for (path, pgvec) in [("hybrid", Some(vec_angle(0.0))), ("lexical", None)] {
        let unweighted = ok(
            &server,
            &viewer,
            json!({"query": "zentrofax beacon", "min_truth": 0.0, "limit": 1}),
            pgvec.clone(),
        )
        .await;
        assert_eq!(
            ids(&unweighted),
            vec![old.to_string()],
            "{path}: precondition, the old claim holds the one-row page"
        );
        let weighted = ok(
            &server,
            &viewer,
            json!({"query": "zentrofax beacon", "min_truth": 0.0, "limit": 1, "recency_weight": 1.0}),
            pgvec,
        )
        .await;
        assert_eq!(
            ids(&weighted),
            vec![new.to_string()],
            "{path}: the decay runs before the cut, so the newer claim enters: {weighted}"
        );
    }
}

/// Out-of-range values are refused, not clamped; a positive weight with an
/// offset is refused (a re-ranked window has no page continuity), while a
/// zero weight with an offset is the unweighted page and is served.
#[sqlx::test(migrations = "../../migrations")]
async fn out_of_range_inputs_and_offset_are_refused(pool: PgPool) {
    let (server, viewer, _) = setup(&pool, "recency-refuse").await;
    for bad in [
        json!({"query": "q", "recency_weight": 1.5}),
        json!({"query": "q", "recency_weight": -0.1}),
        json!({"query": "q", "recency_weight": 0.5, "half_life_days": 0.0}),
        json!({"query": "q", "half_life_days": -3.0}),
        json!({"query": "q", "recency_weight": 0.5, "offset": 10}),
    ] {
        let got = call(&server, &viewer, bad.clone(), None).await;
        assert!(got.is_err(), "{bad} must be refused, got {got:?}");
    }
    let fine = call(
        &server,
        &viewer,
        json!({"query": "q", "recency_weight": 0.0, "offset": 10}),
        None,
    )
    .await;
    assert!(fine.is_ok(), "a zero weight pages as before: {fine:?}");
}

/// A theme-scoped recall carries `paging`. With a positive weight the page is
/// one re-ranked window and following `next_offset` is refused, so
/// `more_available` is false; at weight 0 the same full page reports more.
#[sqlx::test(migrations = "../../migrations")]
async fn a_weighted_theme_page_does_not_offer_a_next_page(pool: PgPool) {
    let (server, viewer, agent) = setup(&pool, "recency-paging").await;
    let theme: Uuid = sqlx::query_scalar(
        "INSERT INTO claim_themes (label, description) VALUES ('recency paging', 'test') \
         RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("insert theme");
    for tail in ["one", "two", "three"] {
        let id = claim(
            &pool,
            agent,
            &format!("plarnith ledger {tail}"),
            Some(&vec_angle(0.0)),
        )
        .await;
        sqlx::query("UPDATE claims SET theme_id = $2 WHERE id = $1")
            .bind(id)
            .bind(theme)
            .execute(&pool)
            .await
            .expect("assign theme");
    }
    let p = |w: f64| {
        json!({"query": "plarnith ledger", "min_truth": 0.0, "limit": 2,
               "theme_id": theme.to_string(), "recency_weight": w})
    };
    for (path, pgvec) in [("hybrid", Some(vec_angle(0.0))), ("lexical", None)] {
        let unweighted = ok(&server, &viewer, p(0.0), pgvec.clone()).await;
        assert_eq!(
            unweighted["paging"]["more_available"],
            json!(true),
            "{path}: precondition, a full theme page offers the next one: {unweighted}"
        );
        let weighted = ok(&server, &viewer, p(0.5), pgvec).await;
        assert_eq!(ids(&weighted).len(), 2, "{path}: {weighted}");
        assert_eq!(
            weighted["paging"]["more_available"],
            json!(false),
            "{path}: a weighted page cannot be paged on (offset is refused): {weighted}"
        );
    }
}
