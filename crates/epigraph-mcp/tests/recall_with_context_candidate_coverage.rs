//! `recall_with_context` reports how much of its well-matched candidate pool
//! the response covers (backlog 8c511f13): `n_total_candidates`,
//! `coverage_rate` and `candidate_pool_saturated`, as `recall` does
//! (`recall_candidate_coverage.rs`).
//!
//! The pool here is the flat kNN's alone. A candidate is well matched when its
//! similarity is at least 0.40; a text-only match can never be returned by
//! this tool and does not count.
//!
//! Params are built with `serde_json::from_value` and the response is read as
//! `Value`, so this file compiles on the code before the change and fails there
//! on an assertion.

#[path = "viewer_fixture.rs"]
mod fixture;

use epigraph_db::visibility::Viewer;
use epigraph_mcp::tools::recall::__test_only::recall_with_context_with_pgvec;
use epigraph_mcp::tools::recall::RecallWithContextParams;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

fn build_test_server(pool: PgPool) -> epigraph_mcp::EpiGraphMcpFull {
    use epigraph_crypto::AgentSigner;
    use epigraph_mcp::embed::McpEmbedder;
    use epigraph_mcp::EpiGraphMcpFull;
    let signer = AgentSigner::from_bytes(&[0u8; 32]).expect("signer");
    let embedder = McpEmbedder::new(pool.clone(), None);
    let scoped = epigraph_db::ScopedPool::connect_lazy_for_tests(
        (*pool.connect_options()).clone(),
        epigraph_db::SessionGucMode::Session,
    );
    EpiGraphMcpFull::new(pool, signer, embedder, /*read_only=*/ false).with_scoped_pool(scoped)
}

/// A unit vector at `deg` degrees in the dim-0/dim-1 plane. The query is the
/// 0-degree vector, so a row's similarity is `cos(deg)`.
fn vec_angle(deg: f64) -> String {
    let (s, c) = deg.to_radians().sin_cos();
    let mut v: Vec<String> = vec!["0.0".to_string(); 1536];
    v[0] = format!("{c:.6}");
    v[1] = format!("{s:.6}");
    format!("[{}]", v.join(","))
}

async fn seed_agent(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO agents (id, public_key) VALUES ($1, decode($2, 'hex'))")
        .bind(id)
        .bind("aa".repeat(32))
        .execute(pool)
        .await
        .expect("seed agent");
    id
}

/// A current claim at `deg` degrees from the query; `None` leaves it
/// unembedded.
async fn seed(pool: &PgPool, agent: Uuid, content: &str, deg: Option<f64>, truth: f64) -> Uuid {
    let id = Uuid::new_v4();
    let mut hash = vec![0u8; 32];
    hash[..16].copy_from_slice(id.as_bytes());
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, agent_id, truth_value, is_current, \
                             embedding) \
         VALUES ($1, $2, $3, $4, $5, true, $6::vector)",
    )
    .bind(id)
    .bind(content)
    .bind(hash)
    .bind(agent)
    .bind(truth)
    .bind(deg.map(vec_angle))
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

/// `n` believed claims at `from`, `from + step`, ... degrees.
async fn seed_fan(pool: &PgPool, agent: Uuid, tag: &str, n: u32, from: f64, step: f64) {
    for i in 0..n {
        let deg = from + step * f64::from(i);
        seed(pool, agent, &format!("{tag} {i}"), Some(deg), 0.8).await;
    }
}

async fn edge(pool: &PgPool, source: (Uuid, &str), target: Uuid, relationship: &str) {
    sqlx::query(
        "INSERT INTO edges (id, source_id, source_type, target_id, target_type, relationship) \
         VALUES (gen_random_uuid(), $1, $2, $3, 'claim', $4)",
    )
    .bind(source.0)
    .bind(source.1)
    .bind(target)
    .bind(relationship)
    .execute(pool)
    .await
    .expect("seed edge");
}

async fn recall_as(pool: &PgPool, viewer: &Viewer, extra: Value) -> Value {
    let mut body = json!({ "query": "quokkanite lattice", "limit": 10 });
    body.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    let params: RecallWithContextParams = serde_json::from_value(body).expect("params");
    let server = build_test_server(pool.clone());
    let out = recall_with_context_with_pgvec(&server, viewer, params, 1536, &vec_angle(0.0))
        .await
        .expect("recall_with_context ok");
    let text = out
        .content
        .iter()
        .find_map(|c| c.as_text().map(|t| t.text.clone()))
        .expect("text content");
    serde_json::from_str(&text).expect("response JSON")
}

async fn recall(pool: &PgPool, extra: Value) -> Value {
    let viewer = fixture::public_viewer(pool).await;
    recall_as(pool, &viewer, extra).await
}

fn n_results(body: &Value) -> usize {
    body["results"].as_array().expect("results").len()
}

#[track_caller]
fn assert_coverage(body: &Value, total: i64, rate: f64, saturated: bool) {
    assert_eq!(body["n_total_candidates"], json!(total), "{body}");
    let got = body["coverage_rate"]
        .as_f64()
        .unwrap_or_else(|| panic!("coverage_rate missing: {body}"));
    assert!(
        (got - rate).abs() < 1e-9,
        "coverage_rate {got}, want {rate}"
    );
    assert_eq!(body["candidate_pool_saturated"], json!(saturated), "{body}");
}

#[track_caller]
fn assert_no_coverage(body: &Value) {
    for field in [
        "n_total_candidates",
        "coverage_rate",
        "candidate_pool_saturated",
    ] {
        assert!(body.get(field).is_none(), "{field} must be absent: {body}");
    }
}

/// 20 rows above the floor, 10 below it, and 5 unembedded rows whose text
/// matches the query. The two nearest rows fail `min_truth`, so 8 of the 20
/// come back.
///
/// The floor's own count covers the 10 retrieved candidates, and the page is
/// not back-filled from the counted rows past them.
#[sqlx::test(migrations = "../../migrations")]
async fn the_dense_pool_and_the_share_returned_are_reported(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    for i in 0..2 {
        let deg = f64::from(i);
        seed(&pool, agent, &format!("doubted {i}"), Some(deg), 0.1).await;
    }
    seed_fan(&pool, agent, "near", 17, 4.0, 2.0).await;
    // Past the retrieved ten, and doubted: counted, never floored.
    seed(&pool, agent, "doubted and far down", Some(40.0), 0.1).await;
    seed_fan(&pool, agent, "far", 10, 70.0, 1.5).await;
    for i in 0..5 {
        let text = format!("quokkanite lattice note {i}");
        seed(&pool, agent, &text, None, 0.8).await;
    }

    let body = recall(&pool, json!({})).await;
    assert_eq!(n_results(&body), 8, "{body}");
    assert_eq!(body["below_confidence_floor"], json!(2), "{body}");
    assert_coverage(&body, 20, 0.4, false);

    // The filters after the floor lower the numerator too: every row is
    // within the radius of the best one, so one hit is left.
    let body = recall(&pool, json!({ "diversity_radius": 1.0 })).await;
    assert_eq!(n_results(&body), 1, "{body}");
    assert_coverage(&body, 20, 0.05, false);

    // The partitioned shape carries the same numbers.
    let body = recall(&pool, json!({ "epistemic_partition": true })).await;
    assert!(body.get("results").is_none(), "{body}");
    assert_coverage(&body, 20, 0.4, false);
}

/// A full pool is saturated only when its farthest row still clears the floor.
#[sqlx::test(migrations = "../../migrations")]
async fn a_full_pool_saturates_only_above_the_floor(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    seed_fan(&pool, agent, "near", 20, 0.0, 2.0).await;
    seed_fan(&pool, agent, "far", 40, 70.0, 0.5).await;
    let body = recall(&pool, json!({})).await;
    assert_coverage(&body, 20, 0.5, false);

    // 40 more near rows: 60 clear the floor and the pool holds 50.
    seed_fan(&pool, agent, "nearer", 40, 0.5, 0.5).await;
    let body = recall(&pool, json!({})).await;
    assert_coverage(&body, 50, 0.2, true);
}

/// A rerank pool above 50 is read, and counted, at its own depth: all 60 near
/// rows are candidates, so the five nearest, which fail `min_truth`, are
/// back-filled from past the 50th.
#[sqlx::test(migrations = "../../migrations")]
async fn a_rerank_pool_above_fifty_is_read_in_full(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    for i in 0..5 {
        let deg = 0.1 * f64::from(i);
        seed(&pool, agent, &format!("doubted {i}"), Some(deg), 0.1).await;
    }
    seed_fan(&pool, agent, "near", 55, 1.0, 0.5).await;

    let body = recall(&pool, json!({ "limit": 50, "rerank": true })).await;
    assert_eq!(n_results(&body), 50, "{body}");
    assert_eq!(body["below_confidence_floor"], json!(5), "{body}");
    assert_coverage(&body, 60, 50.0 / 60.0, false);

    // Control: without the rerank pool, 50 rows are read and none back-filled.
    let body = recall(&pool, json!({ "limit": 50 })).await;
    assert_eq!(n_results(&body), 45, "{body}");
    assert_coverage(&body, 50, 0.9, true);
}

/// The count is taken inside `paper_doi_filter`, as the hits are.
#[sqlx::test(migrations = "../../migrations")]
async fn the_count_is_scoped_to_the_paper_filter(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    let paper = Uuid::new_v4();
    sqlx::query("INSERT INTO papers (id, doi, title) VALUES ($1, '10.1/coverage', 'Coverage')")
        .bind(paper)
        .execute(&pool)
        .await
        .expect("seed paper");
    for i in 0..4 {
        let deg = 10.0 + f64::from(i);
        let id = seed(&pool, agent, &format!("in paper {i}"), Some(deg), 0.8).await;
        edge(&pool, (paper, "paper"), id, "asserts").await;
    }
    seed_fan(&pool, agent, "elsewhere", 6, 0.0, 1.0).await;

    let body = recall(&pool, json!({ "limit": 2 })).await;
    assert_coverage(&body, 10, 0.2, false);
    let scoped = json!({ "limit": 2, "paper_doi_filter": "10.1/coverage" });
    let body = recall(&pool, scoped).await;
    assert_coverage(&body, 4, 0.5, false);
}

/// The count covers only rows the viewer can read. The member arm is the
/// control: the private row does match.
#[sqlx::test(migrations = "../../migrations")]
async fn the_count_excludes_rows_the_viewer_cannot_read(pool: PgPool) {
    let (member, group) = fixture::seed_agent_with_group(&pool, "coverage-member").await;
    let agent = seed_agent(&pool).await;
    seed_fan(&pool, agent, "public", 3, 10.0, 5.0).await;
    let private = fixture::seed_group_claim(&pool, member, group, "private near row").await;
    fixture::set_claim_embedding(&pool, private, &vec_angle(1.0)).await;

    let viewer = Viewer::resolve(&pool, member).await.expect("member viewer");
    let as_member = recall_as(&pool, &viewer, json!({})).await;
    assert_eq!(as_member["n_total_candidates"], json!(4), "{as_member}");
    let as_public = recall(&pool, json!({})).await;
    assert_eq!(as_public["n_total_candidates"], json!(3), "{as_public}");
}

/// Graph expansion returns a claim that is no candidate of the pool (it lies
/// below the floor). It is a hit, but not a covered candidate: one of the two
/// well-matched rows came back, not two.
#[sqlx::test(migrations = "../../migrations")]
async fn a_graph_expanded_hit_does_not_count_as_covered(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    let nearest = seed(&pool, agent, "nearest", Some(0.0), 0.8).await;
    seed(&pool, agent, "second", Some(5.0), 0.8).await;
    let reached = seed(&pool, agent, "reached by an edge", Some(89.0), 0.8).await;
    edge(&pool, (nearest, "claim"), reached, "supports").await;

    // limit = 1: `nearest` alone, one of two.
    let body = recall(&pool, json!({ "limit": 1, "graph_expansion_depth": 1 })).await;
    assert_coverage(&body, 2, 0.5, false);

    // limit = 2 seeds both near rows. `nearest` is doubted by the floor, so
    // the expanded claim takes its slot: two hits, one of them covered.
    sqlx::query("UPDATE claims SET truth_value = 0.1 WHERE id = $1")
        .bind(nearest)
        .execute(&pool)
        .await
        .expect("doubt the nearest claim");
    let body = recall(&pool, json!({ "limit": 2, "graph_expansion_depth": 1 })).await;
    let ids: Vec<&str> = body["results"]
        .as_array()
        .expect("results")
        .iter()
        .filter_map(|h| h["paragraph_id"].as_str())
        .collect();
    assert_eq!(ids.len(), 2, "{body}");
    assert!(
        ids.contains(&reached.to_string().as_str()),
        "calibration: the expanded claim is on the page: {body}"
    );
    assert_coverage(&body, 2, 0.5, false);
}

/// `diverse=true` draws from themes, so it reports no coverage: neither with a
/// theme that covers the query nor on the flat fallback, whose response is
/// documented to look the same.
#[sqlx::test(migrations = "../../migrations")]
async fn a_diverse_recall_reports_no_coverage(pool: PgPool) {
    let agent = seed_agent(&pool).await;
    seed_fan(&pool, agent, "near", 5, 0.0, 2.0).await;

    let fallback = recall(&pool, json!({ "diverse": true })).await;
    assert_eq!(n_results(&fallback), 5, "no themes: flat fallback");
    assert_no_coverage(&fallback);

    let theme: Uuid = sqlx::query_scalar(
        "INSERT INTO claim_themes (label, description, centroid) \
         VALUES ('coverage theme', 'test', $1::vector) RETURNING id",
    )
    .bind(vec_angle(0.0))
    .fetch_one(&pool)
    .await
    .expect("seed theme");
    sqlx::query("UPDATE claims SET theme_id = $1")
        .bind(theme)
        .execute(&pool)
        .await
        .expect("assign theme");
    let themed = recall(&pool, json!({ "diverse": true })).await;
    assert!(n_results(&themed) > 0, "{themed}");
    assert_no_coverage(&themed);

    // Control: the same corpus on the flat path does report it.
    assert_coverage(&recall(&pool, json!({})).await, 5, 1.0, false);
}

/// No candidates at all: nothing was left out.
#[sqlx::test(migrations = "../../migrations")]
async fn an_empty_corpus_is_fully_covered(pool: PgPool) {
    let body = recall(&pool, json!({})).await;
    assert_eq!(n_results(&body), 0, "{body}");
    assert_coverage(&body, 0, 1.0, false);
}
