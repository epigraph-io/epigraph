//! Tier-2 integration tests for the trickiest two MCP tools post-S3a.

#[path = "viewer_fixture.rs"]
mod fixture;

mod common;

use common::*;
use epigraph_crypto::{AgentSigner, ContentHasher};
use epigraph_mcp::types::SubmitClaimParams;
use epigraph_mcp::{embed::McpEmbedder, tools, EpiGraphMcpFull};
use sqlx::PgPool;
use uuid::Uuid;

/// Scoped, because the canonical write path requires it: `submit_claim` /
/// `memorize` run their claim + trace + evidence + `update_trace_id` in ONE
/// transaction stamped from the author's viewer, and `ScopedPool::begin_as` is
/// the only thing that can open one. A server with no `ScopedPool` REFUSES those
/// tools rather than falling back to the unstamped pool, which is how a `42501`
/// on `reasoning_traces` used to become a committed claim with no provenance.
async fn build_test_server(pool: PgPool, signer_seed: [u8; 32]) -> EpiGraphMcpFull {
    let signer = AgentSigner::from_bytes(&signer_seed).expect("signer");
    let embedder = McpEmbedder::new(pool.clone(), None); // mock — no API key
    let scoped = fixture::scoped_pool(&pool).await;
    EpiGraphMcpFull::new(pool, signer, embedder, false).with_scoped_pool(scoped)
}

async fn server_agent_uuid(pool: &PgPool, signer_seed: [u8; 32]) -> Uuid {
    let signer = AgentSigner::from_bytes(&signer_seed).expect("signer");
    let pub_key = signer.public_key();
    sqlx::query_scalar::<_, Uuid>("SELECT id FROM agents WHERE public_key = $1")
        .bind(pub_key.as_slice())
        .fetch_one(pool)
        .await
        .expect("server agent must exist (set by submit_claim's agent_id())")
}

#[sqlx::test(migrations = "../../migrations")]
async fn submit_claim_resubmit_creates_evidence_trace_via_edges(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    drop_unique_constraint(&pool).await;

    let signer_seed = [0x42u8; 32];
    let server = build_test_server(pool.clone(), signer_seed).await;

    let content = format!("submit-claim test {}", Uuid::new_v4());
    let params1 = SubmitClaimParams {
        content: content.clone(),
        evidence_data: "evidence-1".to_string(),
        evidence_type: "empirical".to_string(),
        methodology: "bayesian".to_string(),
        confidence: 0.8,
        source_url: None,
        reasoning: None,
        labels: vec![],
        novelty_threshold: None,
        visibility: Some("public".to_string()),
        group_id: None,
        dataset: None,
    };
    let params2 = SubmitClaimParams {
        content: content.clone(),
        evidence_data: "evidence-2-different-text".to_string(),
        evidence_type: "empirical".to_string(),
        methodology: "bayesian".to_string(),
        confidence: 0.9,
        source_url: None,
        reasoning: None,
        labels: vec![],
        novelty_threshold: None,
        visibility: Some("public".to_string()),
        group_id: None,
        dataset: None,
    };

    tools::claims::submit_claim(&server, &viewer, params1, None)
        .await
        .expect("first submit_claim");
    tools::claims::submit_claim(&server, &viewer, params2, None)
        .await
        .expect("second submit_claim");

    let agent_id = server_agent_uuid(&pool, signer_seed).await;
    let content_hash = ContentHasher::hash(content.as_bytes());

    // Exactly one canonical claims row for this (content_hash, agent_id)
    let claim_count: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM claims WHERE content_hash = $1 AND agent_id = $2")
            .bind(content_hash.as_slice())
            .bind(agent_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(claim_count.0, 1, "exactly one canonical claims row");

    let canonical: (Uuid, Option<Uuid>, f64) = sqlx::query_as(
        "SELECT id, trace_id, truth_value FROM claims
         WHERE content_hash = $1 AND agent_id = $2",
    )
    .bind(content_hash.as_slice())
    .bind(agent_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let (claim_id, canonical_trace_id, canonical_truth) = canonical;

    // Two evidence rows (one per call)
    let evidence_count: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM evidence WHERE claim_id = $1")
            .bind(claim_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(evidence_count.0, 2, "two evidence rows");

    // Two reasoning_traces rows (one per call)
    let trace_count: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM reasoning_traces WHERE claim_id = $1")
            .bind(claim_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(trace_count.0, 2, "two reasoning_traces rows");

    // Canonical claim's trace_id is the FIRST trace (immutable post-creation)
    let first_trace_id: (Uuid,) = sqlx::query_as(
        "SELECT id FROM reasoning_traces WHERE claim_id = $1 ORDER BY created_at ASC LIMIT 1",
    )
    .bind(claim_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        canonical_trace_id,
        Some(first_trace_id.0),
        "canonical trace_id unchanged"
    );

    // Two HAS_TRACE + two DERIVED_FROM edges (hoisted on every submission).
    // was_created marker partitions them 1+1: first-create + resubmit.
    let has_trace_count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM edges WHERE source_id = $1 AND relationship = 'HAS_TRACE'",
    )
    .bind(claim_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(has_trace_count.0, 2, "two HAS_TRACE edges");

    let has_trace_first: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM edges WHERE source_id = $1 AND relationship = 'HAS_TRACE'
         AND properties->>'was_created' = 'true'",
    )
    .bind(claim_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(has_trace_first.0, 1, "one HAS_TRACE with was_created=true");

    let derived_from_count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM edges WHERE source_id = $1 AND relationship = 'DERIVED_FROM'",
    )
    .bind(claim_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(derived_from_count.0, 2, "two DERIVED_FROM edges");

    // One verb-edge per submission: AUTHORED for the creation, CORROBORATED
    // for the resubmit (ownership spec P4: a repeat is not authorship).
    assert_one_authored_one_corroborated(&pool, agent_id, claim_id).await;

    // Sanity: response.truth_value reading is asserted indirectly — if the
    // migration writes the wrong truth_value back to claims, canonical_truth
    // would diverge between calls. Just check it's finite and in range.
    assert!(canonical_truth.is_finite() && (0.0..=1.0).contains(&canonical_truth));
}

/// `batch_submit_claims` runs `submit_claim` per entry, so a batch entry that
/// repeats content the server's agent already asserted is a dedup hit: it
/// adds one `CORROBORATED` edge, not a second `AUTHORED` (ownership spec P4).
///
/// A fresh migrated database per run (`#[sqlx::test]`), so a missing database
/// fails the test instead of skipping it.
#[sqlx::test(migrations = "../../migrations")]
async fn batch_submit_claims_resubmit_adds_corroborated_not_authored(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    drop_unique_constraint(&pool).await;

    let signer_seed = [0x45u8; 32];
    let server = build_test_server(pool.clone(), signer_seed).await;

    let content = format!("batch-resubmit test {}", Uuid::new_v4());
    for evidence in ["batch evidence 1", "batch evidence 2"] {
        let params: epigraph_mcp::types::BatchSubmitClaimsParams =
            serde_json::from_value(serde_json::json!({
                "claims": [{
                    "content": content,
                    "visibility": "public",
                    "methodology": "bayesian",
                    "evidence_data": evidence,
                    "evidence_type": "empirical",
                    "confidence": 0.8,
                }]
            }))
            .expect("batch params");
        let result = tools::batch::batch_submit_claims(&server, &viewer, params, None)
            .await
            .expect("batch_submit_claims");
        let body = first_text(&result);
        assert!(
            body.to_string().contains("claim_id"),
            "the entry was submitted: {body}"
        );
    }

    let agent_id = server_agent_uuid(&pool, signer_seed).await;
    let content_hash = ContentHasher::hash(content.as_bytes());
    let claim_ids: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM claims WHERE content_hash = $1 AND agent_id = $2")
            .bind(content_hash.as_slice())
            .bind(agent_id)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        claim_ids.len(),
        1,
        "one canonical claims row: {claim_ids:?}"
    );
    assert_one_authored_one_corroborated(&pool, agent_id, claim_ids[0]).await;
}

// ────────────────────────────────────────────────────────────────────────────
// Shared Option-A skip assertion — used by memorize / store_workflow /
// improve_workflow tests in this file. After two identical submissions of the
// same content, expect: one canonical claim row, one Evidence row, one
// reasoning_traces row, zero DERIVED_FROM/HAS_TRACE edges, one AUTHORED edge
// (the creation) and one CORROBORATED edge (the resubmit).
// ────────────────────────────────────────────────────────────────────────────

/// The creation's `AUTHORED` edge (`was_created: true`) and the resubmit's
/// `CORROBORATED` edge (`was_created: false`, `novelty_band:
/// 'exact_resubmit'`), and nothing else from the agent to the claim.
async fn assert_one_authored_one_corroborated(pool: &PgPool, agent_id: Uuid, claim_id: Uuid) {
    let rows: Vec<(String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT relationship, properties->>'was_created', properties->>'novelty_band'
           FROM edges WHERE source_id = $1 AND target_id = $2
          ORDER BY created_at, relationship",
    )
    .bind(agent_id)
    .bind(claim_id)
    .fetch_all(pool)
    .await
    .unwrap();
    let authored: Vec<_> = rows.iter().filter(|r| r.0 == "AUTHORED").collect();
    let corroborated: Vec<_> = rows.iter().filter(|r| r.0 == "CORROBORATED").collect();
    assert_eq!(
        authored.len(),
        1,
        "only the creation is authorship; a resubmit adds no AUTHORED edge: {rows:?}"
    );
    assert_eq!(authored[0].1.as_deref(), Some("true"), "{rows:?}");
    assert_eq!(
        corroborated.len(),
        1,
        "the resubmit is recorded as one CORROBORATED edge: {rows:?}"
    );
    assert_eq!(corroborated[0].1.as_deref(), Some("false"), "{rows:?}");
    assert_eq!(
        corroborated[0].2.as_deref(),
        Some("exact_resubmit"),
        "{rows:?}"
    );
    assert_eq!(rows.len(), 2, "no other agent -> claim edge: {rows:?}");
}

async fn assert_option_a_skip(pool: &PgPool, agent_id: Uuid, content_hash: &[u8]) {
    let claim_count: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM claims WHERE content_hash = $1 AND agent_id = $2")
            .bind(content_hash)
            .bind(agent_id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(
        claim_count.0, 1,
        "Option A: exactly one canonical claim row"
    );

    let claim_id: (Uuid,) =
        sqlx::query_as("SELECT id FROM claims WHERE content_hash = $1 AND agent_id = $2")
            .bind(content_hash)
            .bind(agent_id)
            .fetch_one(pool)
            .await
            .unwrap();
    let claim_id = claim_id.0;

    let evidence_count: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM evidence WHERE claim_id = $1")
            .bind(claim_id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(
        evidence_count.0, 1,
        "Option A: only the first-create's Evidence row"
    );

    let trace_count: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM reasoning_traces WHERE claim_id = $1")
            .bind(claim_id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(
        trace_count.0, 1,
        "Option A: only the first-create's reasoning_traces row"
    );

    let derived_count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM edges WHERE source_id = $1 AND relationship = 'DERIVED_FROM'",
    )
    .bind(claim_id)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        derived_count.0, 0,
        "Option A: no DERIVED_FROM edge on resubmit"
    );

    let has_trace_count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM edges WHERE source_id = $1 AND relationship = 'HAS_TRACE'",
    )
    .bind(claim_id)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        has_trace_count.0, 0,
        "Option A: no HAS_TRACE edge on resubmit"
    );

    assert_one_authored_one_corroborated(pool, agent_id, claim_id).await;
}

// ────────────────────────────────────────────────────────────────────────────
// memorize_resubmit_option_a_skip
// ────────────────────────────────────────────────────────────────────────────

use epigraph_mcp::types::MemorizeParams;

#[sqlx::test(migrations = "../../migrations")]
async fn memorize_resubmit_option_a_skip(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    drop_unique_constraint(&pool).await;

    let signer_seed = [0x33u8; 32];
    let server = build_test_server(pool.clone(), signer_seed).await;

    let content = format!("memorize test {}", Uuid::new_v4());
    let make_params = || MemorizeParams {
        content: content.clone(),
        confidence: Some(0.7),
        tags: Some(vec!["s3a-test".to_string()]),
        novelty_threshold: None,
        visibility: Some("public".to_string()),
        group_id: None,
    };

    tools::memory::memorize(&server, &viewer, make_params(), None)
        .await
        .expect("first memorize");
    tools::memory::memorize(&server, &viewer, make_params(), None)
        .await
        .expect("second memorize");

    let agent_id = server_agent_uuid(&pool, signer_seed).await;
    let content_hash = ContentHasher::hash(content.as_bytes());

    assert_option_a_skip(&pool, agent_id, content_hash.as_slice()).await;
}

// ────────────────────────────────────────────────────────────────────────────
// store_workflow_resubmit_option_a_skip
// ────────────────────────────────────────────────────────────────────────────

use epigraph_mcp::types::StoreWorkflowParams;

/// `store_workflow` now emits a hierarchical workflow row in the `workflows`
/// table (deterministic id from `(canonical_name, generation)`). The
/// idempotency invariant is at that row level, not at the flat-claim level
/// the legacy `assert_option_a_skip` checks. Two back-to-back calls with the
/// same `goal` (which slugifies to the same `canonical_name`) must produce
/// exactly one workflows row and a no-op on the second call.
#[sqlx::test(migrations = "../../migrations")]
async fn store_workflow_resubmit_is_idempotent_at_workflow_row(pool: PgPool) {
    let viewer = fixture::public_viewer(&pool).await;
    drop_unique_constraint(&pool).await;

    let signer_seed = [0x44u8; 32];
    let server = build_test_server(pool.clone(), signer_seed).await;

    // Goal is slugified to the canonical_name; using a unique suffix keeps
    // each test run from colliding with leftover rows in the shared test DB.
    let goal = format!("resubmit idempotent {}", Uuid::new_v4());
    let make_params = || StoreWorkflowParams {
        force_new: None,
        tenancy: None,
        goal: goal.clone(),
        steps: vec!["step1".to_string(), "step2".to_string()],
        prerequisites: Some(vec!["prereq1".to_string()]),
        expected_outcome: Some("outcome".to_string()),
        confidence: Some(0.5),
        tags: Some(vec!["s3a-test".to_string()]),
    };

    tools::workflows::store_workflow(&server, &viewer, make_params(), None)
        .await
        .expect("first store_workflow");
    tools::workflows::store_workflow(&server, &viewer, make_params(), None)
        .await
        .expect("second store_workflow");

    // Recompute the slug the same way `store_workflow` does (lowercase ASCII
    // alnum, non-alnum -> '-', collapse runs, trim).
    let canonical_name: String = goal
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .split('-')
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("-");

    let row_count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM workflows WHERE canonical_name = $1 AND generation = 0",
    )
    .bind(&canonical_name)
    .fetch_one(&pool)
    .await
    .expect("count workflows rows");
    assert_eq!(
        row_count.0, 1,
        "two store_workflow calls must produce exactly one workflows row \
         (canonical_name={canonical_name:?})"
    );
}
