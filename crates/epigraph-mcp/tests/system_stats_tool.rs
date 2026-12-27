//! MCP `system_stats` after its SQL moved into
//! `epigraph_db::CorpusStatsRepository` (shared with `GET /api/v1/stats`).
//!
//! Nothing pinned this tool's output before, so the move had no regression
//! guard. These tests are that guard: the exact key set in each mode, and the
//! counts tracking seeded rows. Both key sets are asserted VERBATIM — the
//! output contract did not change when the counts became viewer-scoped.
//!
//! The counts themselves did: they are "rows this viewer can read" now, so the
//! tool takes a `&Viewer` and the delta assertions depend on the seeded claim
//! being visible to it. `viewer_fixture::public_viewer` resolves a real viewer
//! with an empty group set, and `seed_claim` below writes the migration-062
//! default `visibility = 'public'`, so it is.

use epigraph_mcp::tools::batch::system_stats;
use epigraph_mcp::types::SystemStatsParams;
use rmcp::model::{CallToolResult, ContentBlock};
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

mod common;
use common::{build_test_server, seed_agent};

#[path = "viewer_fixture.rs"]
mod viewer_fixture;

fn parse(result: &CallToolResult) -> Value {
    let content = result.content.first().expect("one content block");
    match content {
        ContentBlock::Text(text) => {
            serde_json::from_str(&text.text).expect("system_stats emits JSON text")
        }
        other => panic!("expected text content, got {other:?}"),
    }
}

fn count(body: &Value, key: &str) -> i64 {
    body[key]
        .as_i64()
        .unwrap_or_else(|| panic!("{key} missing or not an integer in {body}"))
}

fn keys(body: &Value) -> Vec<String> {
    let mut k: Vec<String> = body.as_object().expect("object").keys().cloned().collect();
    k.sort();
    k
}

async fn seed_claim(pool: &PgPool, agent: Uuid, labels: &[&str]) -> Uuid {
    let id = Uuid::new_v4();
    let hash: Vec<u8> = id.as_bytes().iter().copied().cycle().take(32).collect();
    let labels: Vec<String> = labels.iter().map(|s| (*s).to_string()).collect();
    sqlx::query(
        "INSERT INTO claims (id, content, content_hash, truth_value, agent_id, is_current, labels) \
         VALUES ($1, 'system-stats fixture', $2, 0.5, $3, true, $4)",
    )
    .bind(id)
    .bind(&hash)
    .bind(agent)
    .bind(&labels)
    .execute(pool)
    .await
    .expect("seed claim");
    id
}

#[sqlx::test(migrations = "../../migrations")]
async fn default_mode_reports_the_five_corpus_counts_and_the_belief_mode_report(pool: PgPool) {
    let server = build_test_server(pool.clone());
    let viewer = viewer_fixture::public_viewer(&pool).await;

    let before = parse(
        &system_stats(&server, &viewer, SystemStatsParams { detailed: None })
            .await
            .expect("system_stats"),
    );
    assert_eq!(
        keys(&before),
        vec![
            "agents",
            "belief_modes",
            "belief_modes_served",
            "claims",
            "edges",
            "evidence",
            "frames"
        ],
        "the un-detailed key set is part of this tool's contract"
    );

    let agent = seed_agent(&pool).await;
    seed_claim(&pool, agent, &[]).await;

    let after = parse(
        &system_stats(
            &server,
            &viewer,
            SystemStatsParams {
                detailed: Some(false),
            },
        )
        .await
        .expect("system_stats"),
    );
    assert_eq!(keys(&after), keys(&before));
    assert_eq!(count(&after, "claims") - count(&before, "claims"), 1);
    assert_eq!(count(&after, "agents") - count(&before, "agents"), 1);
}

#[sqlx::test(migrations = "../../migrations")]
async fn detailed_mode_adds_the_extra_counts_beside_the_same_mode_report(pool: PgPool) {
    let server = build_test_server(pool.clone());
    let viewer = viewer_fixture::public_viewer(&pool).await;

    let before = parse(
        &system_stats(
            &server,
            &viewer,
            SystemStatsParams {
                detailed: Some(true),
            },
        )
        .await
        .expect("system_stats detailed"),
    );
    assert_eq!(
        keys(&before),
        vec![
            "agents",
            "belief_modes",
            "belief_modes_served",
            "challenges",
            "claims",
            "claims_signed",
            "claims_unsigned",
            "cross_source_last_scan_at",
            "cross_source_never_scanned",
            "edges",
            "edges_signed",
            "edges_unsigned",
            "embeddings",
            "entities",
            "entity_mentions",
            "evidence",
            "frames",
            "triples",
            "workflows",
        ],
        "the detailed key set is part of this tool's contract"
    );

    // A `workflow` is a claim carrying the `workflow` label, not a `workflows`
    // row — the definition this tool has always reported.
    let agent = seed_agent(&pool).await;
    seed_claim(&pool, agent, &["method"]).await;
    seed_claim(&pool, agent, &["workflow"]).await;

    let after = parse(
        &system_stats(
            &server,
            &viewer,
            SystemStatsParams {
                detailed: Some(true),
            },
        )
        .await
        .expect("system_stats detailed"),
    );
    assert_eq!(count(&after, "claims") - count(&before, "claims"), 2);
    assert_eq!(count(&after, "workflows") - count(&before, "workflows"), 1);
    assert_eq!(count(&after, "embeddings"), count(&before, "embeddings"));
}

/// A claim or link that waits for review, or was rejected (migration 417), is
/// in no count: the numbers are of what the graph asserts.
#[sqlx::test(migrations = "../../migrations")]
async fn what_is_not_committed_is_not_counted(pool: PgPool) {
    let server = build_test_server(pool.clone());
    let viewer = viewer_fixture::public_viewer(&pool).await;
    let agent = seed_agent(&pool).await;
    let source = seed_claim(&pool, agent, &[]).await;
    let target = seed_claim(&pool, agent, &[]).await;
    let stats = || async {
        let mut body = parse(
            &system_stats(
                &server,
                &viewer,
                SystemStatsParams {
                    detailed: Some(true),
                },
            )
            .await
            .expect("system_stats detailed"),
        );
        body.as_object_mut().expect("object").remove("belief_modes");
        body
    };

    let before = stats().await;
    let waiting = seed_claim(&pool, agent, &["workflow"]).await;
    let rejected = seed_claim(&pool, agent, &["workflow"]).await;
    let edge: Uuid = sqlx::query_scalar(
        "INSERT INTO edges (source_id, source_type, target_id, target_type, relationship) \
         VALUES ($1, 'claim', $2, 'claim', 'relates_to') RETURNING id",
    )
    .bind(source)
    .bind(target)
    .fetch_one(&pool)
    .await
    .expect("edge");
    sqlx::query("UPDATE claims SET embedding = $2::vector WHERE id = ANY($1)")
        .bind(vec![waiting, rejected])
        .bind(format!("[{}]", vec!["0.5"; 1536].join(",")))
        .execute(&pool)
        .await
        .expect("embed");
    let live = stats().await;
    for key in ["claims", "workflows", "embeddings", "claims_unsigned"] {
        assert_eq!(count(&live, key), count(&before, key) + 2, "PREMISE: {key}");
    }
    for key in ["edges", "edges_unsigned"] {
        assert_eq!(count(&live, key), count(&before, key) + 1, "PREMISE: {key}");
    }
    assert_eq!(
        count(&live, "cross_source_never_scanned"),
        count(&before, "cross_source_never_scanned") + 2,
        "PREMISE"
    );

    // Planted: a committed row does not become a candidate.
    sqlx::raw_sql(&format!(
        "SET session_replication_role = replica; \
         UPDATE claims SET candidate_state = 'candidate' WHERE id = '{waiting}'; \
         UPDATE claims SET candidate_state = 'rejected', candidate_decided_by = agent_id, \
                candidate_decided_at = now(), candidate_reason = 'no' WHERE id = '{rejected}'; \
         UPDATE edges SET candidate_state = 'candidate' WHERE id = '{edge}'; \
         RESET session_replication_role;"
    ))
    .execute(&pool)
    .await
    .expect("plant the states");
    assert_eq!(stats().await, before);
}

/// The sweep status counts what the sweep can take and has not: a claim
/// of each kind it never takes (unembedded, superseded, structural) leaves the
/// count alone, and stamping a claim moves it out of the count and sets the
/// time. A group-private claim is in neither number for a caller that cannot
/// read it, and in both for its owner.
#[sqlx::test(migrations = "../../migrations")]
async fn detailed_mode_reports_the_cross_source_sweep(pool: PgPool) {
    async fn sweep(
        server: &epigraph_mcp::server::EpiGraphMcpFull,
        viewer: &epigraph_db::visibility::Viewer,
    ) -> (Option<chrono::DateTime<chrono::Utc>>, i64) {
        let body = parse(
            &system_stats(
                server,
                viewer,
                SystemStatsParams {
                    detailed: Some(true),
                },
            )
            .await
            .expect("system_stats detailed"),
        );
        let at = body["cross_source_last_scan_at"]
            .as_str()
            .map(|t| t.parse().expect("an RFC 3339 time"));
        (at, count(&body, "cross_source_never_scanned"))
    }
    async fn embed(pool: &PgPool, id: Uuid) {
        sqlx::query("UPDATE claims SET embedding = $2::vector WHERE id = $1")
            .bind(id)
            .bind(format!("[{}]", vec!["0.5"; 1536].join(",")))
            .execute(pool)
            .await
            .expect("embed");
    }
    async fn stamp(pool: &PgPool, id: Uuid, at: &str) {
        sqlx::query("UPDATE claims SET last_match_scan_at = $2::timestamptz WHERE id = $1")
            .bind(id)
            .bind(at)
            .execute(pool)
            .await
            .expect("stamp");
    }

    let server = build_test_server(pool.clone());
    let public = viewer_fixture::public_viewer(&pool).await;
    let (owner, group) = viewer_fixture::seed_agent_with_group(&pool, "sweep-owner").await;
    let owner_viewer = epigraph_db::visibility::Viewer::resolve(&pool, owner)
        .await
        .expect("owner viewer");
    let (at, base) = sweep(&server, &public).await;
    assert_eq!(at, None, "calibration: nothing was ever scanned");
    assert_eq!(sweep(&server, &owner_viewer).await, (None, base));

    // Never taken by the sweep, so never "waiting" for it.
    let _unembedded = seed_claim(&pool, owner, &[]).await;
    let superseded = seed_claim(&pool, owner, &[]).await;
    sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
        .bind(superseded)
        .execute(&pool)
        .await
        .expect("supersede");
    for level in ["0", "1", "\"2\""] {
        let structural = seed_claim(&pool, owner, &[]).await;
        embed(&pool, structural).await;
        sqlx::query(
            "UPDATE claims SET properties = jsonb_build_object('level', $2::jsonb) WHERE id = $1",
        )
        .bind(structural)
        .bind(level)
        .execute(&pool)
        .await
        .expect("level");
    }
    assert_eq!(sweep(&server, &public).await, (None, base));

    let first = seed_claim(&pool, owner, &[]).await;
    let second = seed_claim(&pool, owner, &[]).await;
    let private =
        viewer_fixture::seed_group_claim(&pool, owner, group, "a private claim to sweep").await;
    for id in [first, second, private] {
        embed(&pool, id).await;
    }
    assert_eq!(sweep(&server, &public).await, (None, base + 2));
    assert_eq!(sweep(&server, &owner_viewer).await, (None, base + 3));

    let time = |t: &str| Some(t.parse::<chrono::DateTime<chrono::Utc>>().expect("time"));
    let (early, late, latest) = (
        "2026-01-02T03:04:05Z",
        "2026-02-02T03:04:05Z",
        "2026-03-02T03:04:05Z",
    );
    stamp(&pool, first, late).await;
    stamp(&pool, second, early).await;
    assert_eq!(sweep(&server, &public).await, (time(late), base));
    assert_eq!(sweep(&server, &owner_viewer).await, (time(late), base + 1));
    stamp(&pool, private, latest).await;
    assert_eq!(sweep(&server, &public).await, (time(late), base));
    assert_eq!(sweep(&server, &owner_viewer).await, (time(latest), base));
}
