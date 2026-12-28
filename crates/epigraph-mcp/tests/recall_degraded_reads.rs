//! A failed optional read of `recall` is named in `degraded` and does not take
//! the rest of the page with it; a read the page needs fails the call
//! (backlog d6d73a05).
//!
//! The pages run in `SessionGucMode::Transaction`, where the one stamped read
//! is a transaction: an unbracketed failed statement aborts every later read,
//! and the per-hit reads used to drop their errors, so a failed belief read
//! came back as an EMPTY page. A read is made to fail by renaming one column
//! only it uses, on this test's own database.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use common::build_scoped_test_server;
use epigraph_db::visibility::Viewer;
use epigraph_db::{ScopedPool, SessionGucMode};
use epigraph_mcp::tools::memory::{__test_only::recall_with_pgvec, recall};
use epigraph_mcp::tools::recall::{__test_only::recall_with_context_with_pgvec, claim_context};
use epigraph_mcp::EpiGraphMcpFull;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

struct Page {
    server: EpiGraphMcpFull,
    viewer: Viewer,
    pool: PgPool,
}

impl Page {
    /// Two public claims matching the query, on an app-role transaction-mode
    /// server.
    async fn new(pool: &PgPool) -> Self {
        let (agent, _) = fixture::seed_agent_with_group(pool, "degraded-reads").await;
        for content in [
            "quorbulator throughput ceiling is 400 units per second",
            "the quorbulator throughput ceiling was remeasured",
        ] {
            fixture::seed_public_claim(pool, agent, content).await;
        }
        let url = fixture::database_url_for(pool).await;
        let scoped = ScopedPool::connect_downgraded_for_tests(
            &url,
            SessionGucMode::Transaction,
            "epigraph_app",
        )
        .await
        .expect("app-role ScopedPool");
        Self {
            server: build_scoped_test_server(scoped.inner().clone(), scoped),
            viewer: Viewer::resolve(pool, agent).await.expect("viewer"),
            pool: pool.clone(),
        }
    }

    async fn recall(&self, extra: &Value, pgvec: Option<String>) -> Result<Value, String> {
        let mut params = json!({
            "query": "quorbulator throughput ceiling", "min_truth": 0.0, "limit": 10,
        });
        params
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let params = serde_json::from_value(params).expect("RecallParams");
        match pgvec {
            None => recall(&self.server, &self.viewer, params).await,
            some => recall_with_pgvec(&self.server, &self.viewer, params, some).await,
        }
        .map(|r| common::first_text(&r))
        .map_err(|e| e.message.to_string())
    }

    /// The healthy page, then the page with `table.column` renamed away.
    async fn healthy_then_broken(
        &self,
        table: &str,
        column: &str,
        extra: &Value,
        pgvec: Option<String>,
    ) -> Result<Value, String> {
        let healthy = self
            .recall(extra, pgvec.clone())
            .await
            .expect("healthy recall");
        assert_eq!(hits(&healthy), 2, "{healthy}");
        assert!(
            healthy.get("degraded").is_none(),
            "a complete page carries no `degraded` key: {healthy}"
        );
        self.rename(table, column, "broken_by_test").await;
        let broken = self.recall(extra, pgvec).await;
        self.rename(table, "broken_by_test", column).await;
        broken
    }

    async fn rename(&self, table: &str, from: &str, to: &str) {
        sqlx::query(&format!("ALTER TABLE {table} RENAME COLUMN {from} TO {to}"))
            .execute(&self.pool)
            .await
            .expect("rename column");
    }
}

fn hits(env: &Value) -> usize {
    env["results"].as_array().expect("results array").len()
}

fn assert_degraded(env: &Value, names: &Value) {
    assert_eq!(&env["degraded"], names, "{env}");
    assert_eq!(hits(env), 2, "the page is still served: {env}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_belief_read_keeps_the_page_and_is_named(pool: PgPool) {
    let page = Page::new(&pool).await;
    let env = page
        .healthy_then_broken("claims", "pignistic_prob", &json!({}), None)
        .await
        .expect("degrades, does not fail");
    assert_degraded(&env, &json!(["belief"]));
}

/// Two failures on one page: both are named, in the order they were read.
#[sqlx::test(migrations = "../../migrations")]
async fn failed_succession_and_dispute_reads_are_named(pool: PgPool) {
    let page = Page::new(&pool).await;
    let env = page
        .healthy_then_broken("edges", "relationship", &json!({}), None)
        .await
        .expect("degrades, does not fail");
    assert_degraded(&env, &json!(["succession", "dispute"]));
}

/// A per-claim lens failure is an `Err` inside an `Ok` batch, and still aborts
/// the transaction it ran in: the dispute read after it must succeed.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_lens_read_is_named_and_later_reads_succeed(pool: PgPool) {
    let page = Page::new(&pool).await;
    let frame: Uuid = sqlx::query_scalar(
        "INSERT INTO frames (name, hypotheses) \
         VALUES ('degraded-reads', ARRAY['h0','h1']::text[]) RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("frame");
    let perspective: Uuid = sqlx::query_scalar(
        "INSERT INTO perspectives (name) VALUES ('degraded-reads') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("perspective");
    let env = page
        .healthy_then_broken(
            "claim_frames",
            "hypothesis_index",
            &json!({ "frame_id": frame, "perspective_id": perspective }),
            None,
        )
        .await
        .expect("degrades, does not fail");
    assert_degraded(&env, &json!(["lens"]));
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_diversity_read_is_named(pool: PgPool) {
    let page = Page::new(&pool).await;
    let env = page
        .healthy_then_broken(
            "claims",
            "embedding",
            &json!({ "diversity_radius": 0.15 }),
            None,
        )
        .await
        .expect("degrades, does not fail");
    assert_degraded(&env, &json!(["diversity"]));
}

/// The open-challenge count is the last optional read of a page: its failure is
/// named, and the retired-claim legs after it still run in the same
/// transaction.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_open_challenge_count_is_named_and_later_reads_succeed(pool: PgPool) {
    let page = Page::new(&pool).await;
    let env = page
        .healthy_then_broken(
            "challenges",
            "state",
            &json!({ "include_superseded": true }),
            None,
        )
        .await
        .expect("degrades, does not fail");
    assert_degraded(&env, &json!(["open_challenges"]));
    assert!(env["historical"].is_array(), "{env}");
}

/// Both routes that run the theme leg: the page is the similarity page, and
/// says why.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_theme_leg_is_named(pool: PgPool) {
    let page = Page::new(&pool).await;
    let vector = format!("[{}]", vec!["0.1"; 1536].join(","));
    for route in ["auto", "hierarchical"] {
        page.rename("claim_themes", "centroid", "broken_by_test")
            .await;
        let env = page
            .recall(&json!({ "route": route }), Some(vector.clone()))
            .await;
        page.rename("claim_themes", "broken_by_test", "centroid")
            .await;
        let env = env.expect("degrades, does not fail");
        assert_eq!(env["route_used"], "similarity", "{route}: {env}");
        assert_degraded(&env, &json!(["theme_leg"]));
    }
}

/// The per-hit claim read has nothing to degrade to: its failure is an error,
/// not a hit silently missing from the page.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_claim_read_fails_the_call(pool: PgPool) {
    let page = Page::new(&pool).await;
    let broken = page
        .healthy_then_broken("claims", "content", &json!({}), None)
        .await;
    let message = broken.expect_err("a failed claim read must fail the call");
    assert!(!message.contains("broken_by_test"), "{message}");
}

/// A failed read of the review states (migration 417) serves the page without
/// marks and is named, by `recall` and by `recall_with_context`, whose corpus
/// scope is read after it in the same transaction. The read is the only one of
/// either page that compares an enum with `<>`.
#[sqlx::test(migrations = "../../migrations")]
async fn a_failed_candidate_state_read_keeps_the_page_and_is_named(pool: PgPool) {
    let page = Page::new(&pool).await;
    let vector = format!("[{}]", vec!["0.1"; 1536].join(","));
    sqlx::query("UPDATE claims SET embedding = $1::vector")
        .bind(&vector)
        .execute(&pool)
        .await
        .expect("embed the claims");
    let context = || async {
        let params = json!({ "query": "quorbulator", "min_truth": 0.0, "limit": 10 });
        let params = serde_json::from_value(params).expect("params");
        let out =
            recall_with_context_with_pgvec(&page.server, &page.viewer, params, 1536, &vector).await;
        common::first_text(&out.expect("recall_with_context"))
    };
    for env in [
        page.recall(&json!({}), None).await.expect("recall"),
        context().await,
    ] {
        assert_eq!(hits(&env), 2, "{env}");
        assert!(env.get("degraded").is_none(), "{env}");
    }
    sqlx::query("REVOKE EXECUTE ON FUNCTION enum_ne(anyenum, anyenum) FROM PUBLIC")
        .execute(&pool)
        .await
        .expect("refuse the comparison");
    let recalled = page.recall(&json!({}), None).await;
    assert_degraded(
        &recalled.expect("degrades, does not fail"),
        &json!(["candidate_state"]),
    );
    let env = context().await;
    assert_degraded(&env, &json!(["candidate_state"]));
    assert!(env["corpus_scope"].is_object(), "{env}");
    let params = json!({ "claim_id": env["results"][0]["paragraph_id"] });
    let params = serde_json::from_value(params).expect("params");
    let one = claim_context(&page.server, &page.viewer, params).await;
    let one = common::first_text(&one.expect("claim_context"));
    assert_eq!(one["degraded"], json!(["candidate_state"]), "{one}");
}
