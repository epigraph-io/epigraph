//! T16: end-to-end pipeline test.
//!
//! A pair with identical embeddings and different paper_dois scores 0.40
//! (only embed_cosine contributes; default weight 0.40). Clearing `bands.mid`
//! routes the pair through the verifier; on a Same/`supports` verdict a
//! `match_candidates` row with `status='promoted'` is written and a
//! `CORROBORATES` edge is emitted. High-band pairs are NO LONGER auto-promoted
//! without verification — see `high_band_pair_is_verified_not_blindly_corroborated`.

use async_trait::async_trait;
use epigraph_db::repos::match_candidate::MatchCandidateRepo;
use epigraph_engine::matching::calibration::MatcherConfig;
use epigraph_engine::matching::pipeline::{run_pipeline, RunInputs, RunReport};
use epigraph_engine::matching::verifier::{
    Verdict, VerifierClient, VerifyReport, REJECTED_RELATIONSHIP,
};
use sqlx::PgPool;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

#[path = "viewer_fixture.rs"]
mod viewer_fixture;

/// `run_pipeline` the way the sweep runs it: the pair scorer on a maintenance
/// session (its connection and bypass viewer together).
async fn run_bypass(pool: &PgPool, inputs: RunInputs) -> anyhow::Result<RunReport> {
    let scoped = viewer_fixture::scoped_pool(pool).await;
    let mut session = scoped
        .maintenance_session(epigraph_db::visibility::SystemReason::SchemaContractTest)
        .await
        .expect("maintenance session");
    run_pipeline(pool, &mut session, inputs).await
}

async fn insert_agent(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO agents (id, public_key, created_at, updated_at)
         VALUES ($1, sha256($1::text::bytea), NOW(), NOW())",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("agent");
    id
}

async fn insert_claim(
    pool: &PgPool,
    agent: Uuid,
    properties: serde_json::Value,
    embedding: &[f32],
) -> Uuid {
    let id = Uuid::new_v4();
    let content = format!("claim {id}");
    let lit = format!(
        "[{}]",
        embedding
            .iter()
            .map(|x| x.to_string())
            .collect::<Vec<_>>()
            .join(",")
    );
    sqlx::query(&format!(
        "INSERT INTO claims
           (id, content, content_hash, truth_value, agent_id, properties, embedding)
         VALUES ($1, $2, sha256($2::bytea), 0.5, $3, $4, '{lit}'::vector)"
    ))
    .bind(id)
    .bind(&content)
    .bind(agent)
    .bind(properties)
    .execute(pool)
    .await
    .expect("claim");
    id
}

/// Always claims "supports" (→ `MatchVerdict::Same` → corroborate).
struct AlwaysSameVerifier;

#[async_trait]
impl VerifierClient for AlwaysSameVerifier {
    async fn verify(&self, pairs: &[(Uuid, Uuid)]) -> anyhow::Result<Vec<Option<Verdict>>> {
        Ok(pairs
            .iter()
            .map(|(a, b)| {
                Some(Verdict {
                    source_id: *a,
                    target_id: *b,
                    relationship: "supports".to_string(),
                    strength: 0.9,
                    rationale: "test".to_string(),
                })
            })
            .collect())
    }
}

struct AlwaysContradictsVerifier;

#[async_trait]
impl VerifierClient for AlwaysContradictsVerifier {
    async fn verify(&self, pairs: &[(Uuid, Uuid)]) -> anyhow::Result<Vec<Option<Verdict>>> {
        Ok(pairs
            .iter()
            .map(|(a, b)| {
                Some(Verdict {
                    source_id: *a,
                    target_id: *b,
                    relationship: "contradicts".to_string(),
                    strength: 0.85,
                    rationale: "negation".to_string(),
                })
            })
            .collect())
    }
}

/// The model was asked and said NO — `valid: false`, carried by
/// `REJECTED_RELATIONSHIP`, which maps to `MatchVerdict::Distinct` → Reject.
/// This is an ANSWER, as distinct from `NoAnswerVerifier`'s silence below.
///
/// Spelled with the `derives_from` literal until issue #388: that string
/// reached `Distinct` only because it was a vocabulary member with no
/// `map_relationship` arm, and it now maps to `Overlapping`, so it no longer
/// expresses a rejection at all.
struct AlwaysRejectsVerifier;

#[async_trait]
impl VerifierClient for AlwaysRejectsVerifier {
    async fn verify(&self, pairs: &[(Uuid, Uuid)]) -> anyhow::Result<Vec<Option<Verdict>>> {
        Ok(pairs
            .iter()
            .map(|(a, b)| {
                Some(Verdict {
                    source_id: *a,
                    target_id: *b,
                    relationship: REJECTED_RELATIONSHIP.to_string(),
                    strength: 0.7,
                    rationale: "related not same".to_string(),
                })
            })
            .collect())
    }
}

/// Records whether `verify` was invoked and returns a configurable
/// relationship — lets a test PROVE the verifier was (or was not) consulted.
struct SpyVerifier {
    called: std::sync::Arc<std::sync::atomic::AtomicBool>,
    relationship: &'static str,
}

#[async_trait]
impl VerifierClient for SpyVerifier {
    async fn verify(&self, pairs: &[(Uuid, Uuid)]) -> anyhow::Result<Vec<Option<Verdict>>> {
        self.called.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(pairs
            .iter()
            .map(|(a, b)| {
                Some(Verdict {
                    source_id: *a,
                    target_id: *b,
                    relationship: self.relationship.to_string(),
                    strength: 0.9,
                    rationale: "spy".to_string(),
                })
            })
            .collect())
    }
}

/// LOAD-BEARING (B2): a high-band pair MUST be sent to the verifier before it
/// can become a CORROBORATES edge. Before this fix, `score >= bands.high`
/// auto-promoted with NO verification, so a strongly-cosine but opposite-stance
/// pair (or a missing-mass pair whose `belief_alignment` fell back to the
/// neutral 0.5) silently corroborated. The `SpyVerifier` proves the verifier is
/// now consulted on the high band; returning `contradicts` proves the pair does
/// NOT corroborate.
#[sqlx::test(migrations = "../../migrations")]
async fn high_band_pair_is_verified_not_blindly_corroborated(pool: PgPool) {
    let agent_x = insert_agent(&pool).await;
    let agent_y = insert_agent(&pool).await;
    let v = vec![1.0_f32; 1536];
    let seed = insert_claim(
        &pool,
        agent_x,
        serde_json::json!({"paper_doi": "10.1/G"}),
        &v,
    )
    .await;
    let peer = insert_claim(
        &pool,
        agent_y,
        serde_json::json!({"paper_doi": "10.1/H"}),
        &v,
    )
    .await;

    let called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let inputs = RunInputs {
        seeds: vec![seed],
        cfg: test_config(), // high=0.30, so the 0.40 pair is high-band
        verifier: Box::new(SpyVerifier {
            called: called.clone(),
            relationship: "contradicts",
        }),
        auto_promote: true,
        probe_embedder: None,
        max_model_calls: usize::MAX,
    };
    run_bypass(&pool, inputs).await.expect("pipeline");

    // THE load-bearing assertion: the high-band pair was sent to the verifier.
    assert!(
        called.load(std::sync::atomic::Ordering::SeqCst),
        "high-band pair MUST be routed through the verifier before corroborating \
         (the unverified fast-path was the bug)"
    );

    // The verifier said `contradicts`, so NO CORROBORATES edge may exist...
    let corrob: (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::bigint FROM edges
         WHERE lower(relationship) = 'corroborates'
           AND ((source_id = $1 AND target_id = $2)
             OR (source_id = $2 AND target_id = $1))",
    )
    .bind(seed)
    .bind(peer)
    .fetch_one(&pool)
    .await
    .expect("corroborates count");
    assert_eq!(
        corrob.0, 0,
        "a verifier-rejected high-band pair must NOT auto-corroborate"
    );

    // ...and a `contradicts` edge IS written (auto_promote=true → WriteContradicts).
    let contra: (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::bigint FROM edges
         WHERE relationship = 'contradicts'
           AND ((source_id = $1 AND target_id = $2)
             OR (source_id = $2 AND target_id = $1))",
    )
    .bind(seed)
    .bind(peer)
    .fetch_one(&pool)
    .await
    .expect("contradicts count");
    assert_eq!(
        contra.0, 1,
        "verifier `contradicts` verdict must write a contradicts edge"
    );
}

/// Move bands so the canonical 0.40-score pair lands in the mid band, where
/// the verifier is invoked.
fn mid_band_config() -> MatcherConfig {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../calibration.toml");
    let mut cfg = MatcherConfig::load_from(&p).expect("load calibration.toml");
    cfg.bands.high = 0.50; // above the 0.40 single-feature ceiling
    cfg.bands.mid = 0.30;
    cfg
}

fn test_config() -> MatcherConfig {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../calibration.toml");
    let mut cfg = MatcherConfig::load_from(&p).expect("load calibration.toml");
    // Default bands (high=0.85, mid=0.60) sit above the 0.40 a single-feature
    // pair can achieve. Lower them so the test exercises the auto-promote path
    // deterministically — this is exactly the "calibration override" use case.
    cfg.bands.high = 0.30;
    cfg.bands.mid = 0.20;
    cfg
}

#[sqlx::test(migrations = "../../migrations")]
async fn high_band_pair_verified_then_promotes_and_corroborates(pool: PgPool) {
    let agent_x = insert_agent(&pool).await;
    let agent_y = insert_agent(&pool).await;
    let v = vec![1.0_f32; 1536];
    let seed = insert_claim(
        &pool,
        agent_x,
        serde_json::json!({"paper_doi": "10.1/A"}),
        &v,
    )
    .await;
    let peer = insert_claim(
        &pool,
        agent_y,
        serde_json::json!({"paper_doi": "10.1/B"}),
        &v,
    )
    .await;

    let inputs = RunInputs {
        seeds: vec![seed],
        cfg: test_config(),
        verifier: Box::new(AlwaysSameVerifier),
        auto_promote: true,
        probe_embedder: None,
        max_model_calls: usize::MAX,
    };
    let report = run_bypass(&pool, inputs).await.expect("pipeline");

    assert!(
        report.promoted >= 1,
        "expected ≥1 promotion, got {report:?}"
    );
    // High-band pairs are now routed THROUGH the verifier (the unverified
    // fast-path was removed); on a `supports`→Same verdict they still promote.
    assert_eq!(
        report.mid_band, 1,
        "high-band pair must be verified before promotion, got {report:?}"
    );

    // CORROBORATES edge in either direction (write_edge sends the seed→peer
    // order, but assert symmetrically).
    let edge_count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::bigint FROM edges
         WHERE lower(relationship) = 'corroborates'
           AND ((source_id = $1 AND target_id = $2)
             OR (source_id = $2 AND target_id = $1))",
    )
    .bind(seed)
    .bind(peer)
    .fetch_one(&pool)
    .await
    .expect("edge count");
    assert_eq!(edge_count.0, 1, "expected exactly one CORROBORATES edge");

    // match_candidates row with status=promoted (canonical order: min < max).
    let (lo, hi) = if seed < peer {
        (seed, peer)
    } else {
        (peer, seed)
    };
    let (status, run_id): (String, Option<Uuid>) = sqlx::query_as(
        "SELECT status, matcher_run_id FROM match_candidates
         WHERE claim_a = $1 AND claim_b = $2",
    )
    .bind(lo)
    .bind(hi)
    .fetch_one(&pool)
    .await
    .expect("candidate row");
    assert_eq!(status, "promoted");
    assert_eq!(run_id, Some(report.run_id));
}

#[sqlx::test(migrations = "../../migrations")]
async fn auto_promote_false_stages_pending_for_review_and_skips_edge(pool: PgPool) {
    let agent_x = insert_agent(&pool).await;
    let agent_y = insert_agent(&pool).await;
    let v = vec![1.0_f32; 1536];
    let seed = insert_claim(
        &pool,
        agent_x,
        serde_json::json!({"paper_doi": "10.1/C"}),
        &v,
    )
    .await;
    let peer = insert_claim(
        &pool,
        agent_y,
        serde_json::json!({"paper_doi": "10.1/D"}),
        &v,
    )
    .await;

    let inputs = RunInputs {
        seeds: vec![seed],
        cfg: test_config(),
        verifier: Box::new(AlwaysSameVerifier),
        auto_promote: false,
        probe_embedder: None,
        max_model_calls: usize::MAX,
    };
    let report = run_bypass(&pool, inputs).await.expect("pipeline");
    assert!(
        report.staged >= 1,
        "auto_promote=false must STAGE for human review, got {report:?}"
    );
    assert_eq!(
        report.promoted, 0,
        "nothing is promoted when auto_promote=false, got {report:?}"
    );

    let edge_count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::bigint FROM edges
         WHERE lower(relationship) = 'corroborates'
           AND ((source_id = $1 AND target_id = $2)
             OR (source_id = $2 AND target_id = $1))",
    )
    .bind(seed)
    .bind(peer)
    .fetch_one(&pool)
    .await
    .expect("edge count");
    assert_eq!(
        edge_count.0, 0,
        "auto_promote=false must not write the edge"
    );

    let (lo, hi) = if seed < peer {
        (seed, peer)
    } else {
        (peer, seed)
    };
    let exists: (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::bigint FROM match_candidates
         WHERE claim_a = $1 AND claim_b = $2 AND status = 'pending'",
    )
    .bind(lo)
    .bind(hi)
    .fetch_one(&pool)
    .await
    .expect("candidate count");
    assert_eq!(
        exists.0, 1,
        "auto_promote=false must STAGE the candidate as 'pending' for human review, not silently 'promoted'"
    );
}

/// LOAD-BEARING (B1): the human-review queue must now have a PRODUCER.
/// Before this fix `Policy::act` only ever wrote `promoted`/`rejected`, so
/// `MatchCandidateRepo::list_pending` — the reader behind the MCP
/// `list_match_candidates`/`decide_match_candidate` tools and the API
/// `pending[]` array — always returned empty in normal operation. With
/// `auto_promote=false`, a high-band pair must now surface through
/// `list_pending`, proving the producer→consumer path end-to-end (the real
/// consumer API, not just a raw status check).
#[sqlx::test(migrations = "../../migrations")]
async fn auto_promote_false_populates_pending_review_queue(pool: PgPool) {
    let agent_x = insert_agent(&pool).await;
    let agent_y = insert_agent(&pool).await;
    let v = vec![1.0_f32; 1536];
    let seed = insert_claim(
        &pool,
        agent_x,
        serde_json::json!({"paper_doi": "10.1/E"}),
        &v,
    )
    .await;
    let peer = insert_claim(
        &pool,
        agent_y,
        serde_json::json!({"paper_doi": "10.1/F"}),
        &v,
    )
    .await;

    // The fresh per-test DB starts with an empty review queue.
    let repo = MatchCandidateRepo::new(pool.clone());
    assert!(
        repo.list_pending(50)
            .await
            .expect("list_pending")
            .is_empty(),
        "review queue must start empty before the pipeline runs"
    );

    let inputs = RunInputs {
        seeds: vec![seed],
        cfg: test_config(),
        verifier: Box::new(AlwaysSameVerifier),
        auto_promote: false,
        probe_embedder: None,
        max_model_calls: usize::MAX,
    };
    run_bypass(&pool, inputs).await.expect("pipeline");

    let pending = repo.list_pending(50).await.expect("list_pending");
    assert!(
        pending
            .iter()
            .any(|r| (r.claim_a == seed && r.claim_b == peer)
                || (r.claim_a == peer && r.claim_b == seed)),
        "high-band pair must surface in the pending review queue under auto_promote=false"
    );
    assert!(
        pending.iter().all(|r| r.status == "pending"),
        "list_pending must return only pending rows"
    );
}

/// Drive the same 0.40-score pair into the mid band and verify the
/// AlwaysSame → AutoPromote branch writes both the row + edge and that the
/// verifier_verdict column persists the mapped `MatchVerdict` vocabulary.
#[sqlx::test(migrations = "../../migrations")]
async fn mid_band_same_verdict_promotes_and_writes_mapped_column(pool: PgPool) {
    let agent_x = insert_agent(&pool).await;
    let agent_y = insert_agent(&pool).await;
    let v = vec![1.0_f32; 1536];
    let seed = insert_claim(
        &pool,
        agent_x,
        serde_json::json!({"paper_doi": "10.1/E"}),
        &v,
    )
    .await;
    let peer = insert_claim(
        &pool,
        agent_y,
        serde_json::json!({"paper_doi": "10.1/F"}),
        &v,
    )
    .await;

    let inputs = RunInputs {
        seeds: vec![seed],
        cfg: mid_band_config(),
        verifier: Box::new(AlwaysSameVerifier),
        auto_promote: true,
        probe_embedder: None,
        max_model_calls: usize::MAX,
    };
    let report = run_bypass(&pool, inputs).await.expect("pipeline");
    assert!(
        report.mid_band >= 1,
        "expected verifier invocation: {report:?}"
    );
    assert!(report.promoted >= 1);

    let (lo, hi) = if seed < peer {
        (seed, peer)
    } else {
        (peer, seed)
    };
    let (verdict_col, rationale_col): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT verifier_verdict, verifier_rationale FROM match_candidates
         WHERE claim_a = $1 AND claim_b = $2",
    )
    .bind(lo)
    .bind(hi)
    .fetch_one(&pool)
    .await
    .expect("row");
    // Critical: store the mapped vocabulary, NOT the raw 'supports' string.
    assert_eq!(verdict_col.as_deref(), Some("same"));
    assert_eq!(rationale_col.as_deref(), Some("test"));

    let edge_count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::bigint FROM edges
         WHERE lower(relationship) = 'corroborates'
           AND ((source_id = $1 AND target_id = $2)
             OR (source_id = $2 AND target_id = $1))",
    )
    .bind(seed)
    .bind(peer)
    .fetch_one(&pool)
    .await
    .expect("edge count");
    assert_eq!(edge_count.0, 1);
}

#[sqlx::test(migrations = "../../migrations")]
async fn mid_band_contradicts_writes_contradicts_edge(pool: PgPool) {
    let agent_x = insert_agent(&pool).await;
    let agent_y = insert_agent(&pool).await;
    let v = vec![1.0_f32; 1536];
    let seed = insert_claim(
        &pool,
        agent_x,
        serde_json::json!({"paper_doi": "10.1/G"}),
        &v,
    )
    .await;
    let peer = insert_claim(
        &pool,
        agent_y,
        serde_json::json!({"paper_doi": "10.1/H"}),
        &v,
    )
    .await;

    let inputs = RunInputs {
        seeds: vec![seed],
        cfg: mid_band_config(),
        verifier: Box::new(AlwaysContradictsVerifier),
        auto_promote: true,
        probe_embedder: None,
        max_model_calls: usize::MAX,
    };
    let report = run_bypass(&pool, inputs).await.expect("pipeline");
    assert!(report.mid_band >= 1);
    assert!(report.promoted >= 1);

    // No CORROBORATES — only contradicts.
    let corrob: (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::bigint FROM edges
         WHERE lower(relationship) = 'corroborates'
           AND ((source_id = $1 AND target_id = $2)
             OR (source_id = $2 AND target_id = $1))",
    )
    .bind(seed)
    .bind(peer)
    .fetch_one(&pool)
    .await
    .expect("corrob count");
    assert_eq!(corrob.0, 0, "contradicts path must NOT emit CORROBORATES");

    let contradict: (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::bigint FROM edges
         WHERE relationship = 'contradicts'
           AND ((source_id = $1 AND target_id = $2)
             OR (source_id = $2 AND target_id = $1))",
    )
    .bind(seed)
    .bind(peer)
    .fetch_one(&pool)
    .await
    .expect("contradicts count");
    assert_eq!(contradict.0, 1);

    let (lo, hi) = if seed < peer {
        (seed, peer)
    } else {
        (peer, seed)
    };
    let verdict_col: (Option<String>,) = sqlx::query_as(
        "SELECT verifier_verdict FROM match_candidates
         WHERE claim_a = $1 AND claim_b = $2",
    )
    .bind(lo)
    .bind(hi)
    .fetch_one(&pool)
    .await
    .expect("row");
    assert_eq!(verdict_col.0.as_deref(), Some("contradicts"));
}

#[sqlx::test(migrations = "../../migrations")]
async fn mid_band_distinct_verdict_records_rejected_row_and_no_edge(pool: PgPool) {
    let agent_x = insert_agent(&pool).await;
    let agent_y = insert_agent(&pool).await;
    let v = vec![1.0_f32; 1536];
    let seed = insert_claim(
        &pool,
        agent_x,
        serde_json::json!({"paper_doi": "10.1/I"}),
        &v,
    )
    .await;
    let peer = insert_claim(
        &pool,
        agent_y,
        serde_json::json!({"paper_doi": "10.1/J"}),
        &v,
    )
    .await;

    let inputs = RunInputs {
        seeds: vec![seed],
        cfg: mid_band_config(),
        verifier: Box::new(AlwaysRejectsVerifier),
        auto_promote: true,
        probe_embedder: None,
        max_model_calls: usize::MAX,
    };
    let report = run_bypass(&pool, inputs).await.expect("pipeline");
    assert!(report.mid_band >= 1);
    assert!(report.rejected >= 1);

    let edge_count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::bigint FROM edges
         WHERE ((source_id = $1 AND target_id = $2)
             OR (source_id = $2 AND target_id = $1))
           AND lower(relationship) IN ('corroborates', 'contradicts')",
    )
    .bind(seed)
    .bind(peer)
    .fetch_one(&pool)
    .await
    .expect("edge count");
    assert_eq!(edge_count.0, 0, "distinct verdict must not write any edge");

    let (lo, hi) = if seed < peer {
        (seed, peer)
    } else {
        (peer, seed)
    };
    let (status, verdict_col): (String, Option<String>) = sqlx::query_as(
        "SELECT status, verifier_verdict FROM match_candidates
         WHERE claim_a = $1 AND claim_b = $2",
    )
    .bind(lo)
    .bind(hi)
    .fetch_one(&pool)
    .await
    .expect("row");
    assert_eq!(status, "rejected");
    assert_eq!(verdict_col.as_deref(), Some("distinct"));
}

/// A verifier with NO answer for any pair — what
/// `epigraph_cli::matching_client::align_verdicts` now returns when the
/// reranker produced no row for a pair (model omitted it from the batch, the
/// batch's LLM call failed, or the pair was filtered out before it was sent).
///
/// This slot used to be filled by a fabricated
/// `relationship: "derives_from", strength: 0.0` verdict carrying the rationale
/// `"verifier returned no verdict for this pair"` — the literal borne by all
/// 123 corrupted `match_candidates` rows measured in prod. That is what this
/// test watched destroy a stored `same` before the fix.
struct NoAnswerVerifier;

#[async_trait]
impl VerifierClient for NoAnswerVerifier {
    async fn verify(&self, pairs: &[(Uuid, Uuid)]) -> anyhow::Result<Vec<Option<Verdict>>> {
        Ok(pairs.iter().map(|_| None).collect())
    }
}

/// LOAD-BEARING (Defect B): a pair the verifier did NOT answer on must leave
/// the stored verdict untouched.
///
/// The verifier's silence is not a finding. Today it is laundered into one: the
/// fabricated `derives_from` placeholder mapped to `MatchVerdict::Distinct` →
/// `PolicyAction::Reject` → `patch_verdict`, which destructively overwrites a
/// prior `same` with `distinct` — and under the promotion rules from #382 a
/// `distinct` row is permanently un-promotable, so the real verdict is not just
/// lost, the pair is retired.
#[sqlx::test(migrations = "../../migrations")]
async fn verifier_no_answer_must_not_overwrite_stored_verdict(pool: PgPool) {
    let agent_x = insert_agent(&pool).await;
    let agent_y = insert_agent(&pool).await;
    let v = vec![1.0_f32; 1536];
    let seed = insert_claim(
        &pool,
        agent_x,
        serde_json::json!({"paper_doi": "10.1/K"}),
        &v,
    )
    .await;
    let peer = insert_claim(
        &pool,
        agent_y,
        serde_json::json!({"paper_doi": "10.1/L"}),
        &v,
    )
    .await;

    // A prior run already got a real verdict for this pair. `decided_at` stays
    // NULL so the #380 status guard and the #384 verdict freeze are BOTH out of
    // the picture — this test isolates the verifier's own write path.
    let (lo, hi) = if seed < peer {
        (seed, peer)
    } else {
        (peer, seed)
    };
    sqlx::query(
        "INSERT INTO match_candidates
           (claim_a, claim_b, score, features, status, verifier_verdict, verifier_rationale)
         VALUES ($1, $2, 0.40, '{}'::jsonb, 'pending', 'same', 'earlier run: same underlying claim')",
    )
    .bind(lo)
    .bind(hi)
    .execute(&pool)
    .await
    .expect("seed prior verdict");

    let inputs = RunInputs {
        seeds: vec![seed],
        cfg: mid_band_config(),
        verifier: Box::new(NoAnswerVerifier),
        auto_promote: true,
        probe_embedder: None,
        max_model_calls: usize::MAX,
    };
    let report = run_bypass(&pool, inputs).await.expect("pipeline");

    // Anti-vacuity: the skip path never re-writes score/features either, so an
    // untouched row would ALSO be the result of the pair never reaching the
    // verifier (blocked out, or scored below `bands.mid`). Pin that it did.
    assert_eq!(
        report.skipped_no_verdict, 1,
        "the pair must actually have reached the verifier and been skipped, \
         otherwise the assertions below pass for the wrong reason: {report:?}"
    );

    let (verdict_col, rationale_col, status): (Option<String>, Option<String>, String) =
        sqlx::query_as(
            "SELECT verifier_verdict, verifier_rationale, status FROM match_candidates
             WHERE claim_a = $1 AND claim_b = $2",
        )
        .bind(lo)
        .bind(hi)
        .fetch_one(&pool)
        .await
        .expect("row");

    assert_eq!(
        verdict_col.as_deref(),
        Some("same"),
        "a pair the verifier never answered on must not overwrite the stored \
         verdict — the verifier's silence is not a finding"
    );
    assert_eq!(
        rationale_col.as_deref(),
        Some("earlier run: same underlying claim"),
        "the stored rationale must survive a no-answer too"
    );
    assert_eq!(
        status, "pending",
        "a no-answer must not reject the candidate"
    );
}

/// The same skip on a pair with no history: nothing is written at all, and the
/// skip is COUNTED rather than folded into `rejected`. Without the separate
/// counter a verifier outage is indistinguishable from a corpus that stopped
/// matching — the run log would show `rejected` climbing and look healthy.
#[sqlx::test(migrations = "../../migrations")]
async fn verifier_no_answer_writes_nothing_and_is_counted_separately(pool: PgPool) {
    let agent_x = insert_agent(&pool).await;
    let agent_y = insert_agent(&pool).await;
    let v = vec![1.0_f32; 1536];
    let seed = insert_claim(
        &pool,
        agent_x,
        serde_json::json!({"paper_doi": "10.1/M"}),
        &v,
    )
    .await;
    let peer = insert_claim(
        &pool,
        agent_y,
        serde_json::json!({"paper_doi": "10.1/N"}),
        &v,
    )
    .await;

    let inputs = RunInputs {
        seeds: vec![seed],
        cfg: mid_band_config(),
        verifier: Box::new(NoAnswerVerifier),
        auto_promote: true,
        probe_embedder: None,
        max_model_calls: usize::MAX,
    };
    let report = run_bypass(&pool, inputs).await.expect("pipeline");

    assert_eq!(
        report.mid_band, 1,
        "the pair WAS routed to the verifier — band telemetry must still see it: {report:?}"
    );
    assert_eq!(
        report.skipped_no_verdict, 1,
        "a no-answer must be counted so an outage is visible: {report:?}"
    );
    assert_eq!(report.rejected, 0, "a skip is not a rejection: {report:?}");
    assert_eq!(report.promoted, 0, "a skip is not a promotion: {report:?}");

    let (lo, hi) = if seed < peer {
        (seed, peer)
    } else {
        (peer, seed)
    };
    let rows: (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::bigint FROM match_candidates
         WHERE claim_a = $1 AND claim_b = $2",
    )
    .bind(lo)
    .bind(hi)
    .fetch_one(&pool)
    .await
    .expect("candidate count");
    assert_eq!(
        rows.0, 0,
        "a pair the verifier never answered on must leave no candidate row — \
         a 'rejected' row here is a fabricated finding"
    );

    let edges: (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::bigint FROM edges
         WHERE (source_id = $1 AND target_id = $2) OR (source_id = $2 AND target_id = $1)",
    )
    .bind(seed)
    .bind(peer)
    .fetch_one(&pool)
    .await
    .expect("edge count");
    assert_eq!(edges.0, 0, "a skip must not write an edge");
}

/// A pair a person has decided is not sent to the verifier again: the verdict
/// could change nothing, because the decision is frozen. The pair still counts
/// in `mid_band`, and `already_decided` says why it got no fresh answer.
#[sqlx::test(migrations = "../../migrations")]
async fn a_decided_pair_is_not_sent_to_the_verifier(pool: PgPool) {
    let agent_x = insert_agent(&pool).await;
    let agent_y = insert_agent(&pool).await;
    let v = vec![1.0_f32; 1536];
    let seed = insert_claim(
        &pool,
        agent_x,
        serde_json::json!({"paper_doi": "10.1/decided-a"}),
        &v,
    )
    .await;
    let peer = insert_claim(
        &pool,
        agent_y,
        serde_json::json!({"paper_doi": "10.1/decided-b"}),
        &v,
    )
    .await;
    let (lo, hi) = if seed < peer {
        (seed, peer)
    } else {
        (peer, seed)
    };
    let repo = MatchCandidateRepo::new(pool.clone());
    let staged = repo
        .upsert(
            lo,
            hi,
            0.4,
            serde_json::json!({}),
            "pending",
            None,
            Some("same"),
            Some("staged"),
        )
        .await
        .expect("stage");
    repo.set_status(staged.id, "rejected", Some(agent_x))
        .await
        .expect("reject");

    let called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let report = run_bypass(
        &pool,
        RunInputs {
            seeds: vec![seed],
            cfg: mid_band_config(),
            verifier: Box::new(SpyVerifier {
                called: called.clone(),
                relationship: "supports",
            }),
            auto_promote: true,
            probe_embedder: None,
            max_model_calls: usize::MAX,
        },
    )
    .await
    .expect("pipeline");

    assert_eq!(
        report.mid_band, 1,
        "the pair must have reached the verifier's band: {report:?}"
    );
    assert!(
        !called.load(std::sync::atomic::Ordering::SeqCst),
        "a decided pair must not cost a verifier call: {report:?}"
    );
    assert_eq!(report.already_decided, 1, "{report:?}");
    assert_eq!(report.promoted, 0, "nothing was promoted: {report:?}");
}

/// What a [`Scripted`] verifier does with one pair.
#[derive(Clone, Copy)]
enum Answer {
    Same,
    /// Asked, and the reply says nothing about the pair.
    Silent,
    /// Asked, and the model declined.
    Refused,
    /// Asked, and the reply could not be read.
    Unreadable,
    /// Asked, and no answer came back at all.
    CallFailed,
    /// The verifier itself fails.
    Error,
}

/// One pair per batch and one model call per batch, answered from a script
/// ([`Answer::Same`] once it runs out). Keeps the pairs it was asked about.
struct Scripted {
    script: Vec<Answer>,
    id: Option<&'static str>,
    asked: Arc<Mutex<Vec<(Uuid, Uuid)>>>,
}

#[async_trait]
impl VerifierClient for Scripted {
    async fn verify(&self, _: &[(Uuid, Uuid)]) -> anyhow::Result<Vec<Option<Verdict>>> {
        unreachable!("the pipeline calls verify_reporting")
    }

    async fn verify_reporting(&self, pairs: &[(Uuid, Uuid)]) -> anyhow::Result<VerifyReport> {
        assert_eq!(pairs.len(), 1, "one batch at a time");
        let call = {
            let mut asked = self.asked.lock().unwrap();
            asked.push(pairs[0]);
            asked.len() - 1
        };
        let answer = self.script.get(call).unwrap_or(&Answer::Same);
        let (slots, unanswered) = match answer {
            Answer::Same => (AlwaysSameVerifier.verify(pairs).await?, vec![]),
            Answer::Silent | Answer::Refused | Answer::Unreadable | Answer::CallFailed => {
                (vec![None], pairs.to_vec())
            }
            Answer::Error => anyhow::bail!("scripted error"),
        };
        Ok(VerifyReport {
            slots,
            silent: match answer {
                Answer::Silent => unanswered.clone(),
                _ => vec![],
            },
            unanswered,
            unreadable: matches!(answer, Answer::Unreadable),
            model_calls: 1,
            call_failed: matches!(answer, Answer::CallFailed),
        })
    }

    fn verifier_id(&self) -> Option<String> {
        self.id.map(str::to_string)
    }

    async fn batches(&self, pairs: &[(Uuid, Uuid)]) -> anyhow::Result<Vec<Vec<usize>>> {
        Ok((0..pairs.len()).map(|i| vec![i]).collect())
    }
}

/// `n` seeds, each matched by one peer of its own, in the reverse of the order
/// in which the blockers list their pairs.
async fn seeds_with_a_peer_each(pool: &PgPool, n: usize) -> Vec<(Uuid, Uuid)> {
    let mut out = Vec::new();
    for axis in 0..n {
        let mut v = vec![0.0_f32; 1536];
        v[axis] = 1.0;
        let mut ends = Vec::new();
        for side in ["seed", "peer"] {
            let agent = insert_agent(pool).await;
            let doi = serde_json::json!({ "paper_doi": format!("10.1/{side}{axis}") });
            ends.push(insert_claim(pool, agent, doi, &v).await);
        }
        out.push((ends[0], ends[1]));
    }
    out.sort_by_key(|&(a, b)| std::cmp::Reverse(a.min(b)));
    out
}

/// Run `script` over `pairs`' seeds; the outcome, and the index in `pairs` of
/// each pair asked about.
async fn run_scripted(
    pool: &PgPool,
    pairs: &[(Uuid, Uuid)],
    script: &[Answer],
    max_model_calls: usize,
) -> (anyhow::Result<RunReport>, Vec<usize>) {
    run_as(pool, pairs, script, max_model_calls, None, true).await
}

/// [`run_scripted`] with the verifier's id and the choice between writing edges
/// and staging.
async fn run_as(
    pool: &PgPool,
    pairs: &[(Uuid, Uuid)],
    script: &[Answer],
    max_model_calls: usize,
    id: Option<&'static str>,
    auto_promote: bool,
) -> (anyhow::Result<RunReport>, Vec<usize>) {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let inputs = RunInputs {
        seeds: pairs.iter().map(|p| p.0).collect(),
        cfg: mid_band_config(),
        verifier: Box::new(Scripted {
            script: script.to_vec(),
            id,
            asked: asked.clone(),
        }),
        auto_promote,
        probe_embedder: None,
        max_model_calls,
    };
    let outcome = run_bypass(pool, inputs).await;
    let asked = asked.lock().unwrap();
    (outcome, asked.iter().map(|p| index_of(pairs, p)).collect())
}

fn index_of(pairs: &[(Uuid, Uuid)], asked: &(Uuid, Uuid)) -> usize {
    pairs
        .iter()
        .position(|&(a, b)| (a, b) == *asked || (b, a) == *asked)
        .expect("a pair of the fixture")
}

/// The indices in `pairs` of the pairs with a stored verdict.
async fn stored(pool: &PgPool, pairs: &[(Uuid, Uuid)]) -> Vec<usize> {
    let rows: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT claim_a, claim_b FROM match_candidates WHERE verifier_verdict IS NOT NULL",
    )
    .fetch_all(pool)
    .await
    .expect("candidates");
    let mut out: Vec<usize> = rows.iter().map(|p| index_of(pairs, p)).collect();
    out.sort_unstable();
    out
}

/// The verdicts of a batch are in the database before the next batch is asked
/// about, so a run that ends there keeps them.
#[sqlx::test(migrations = "../../migrations")]
async fn a_run_that_stops_part_way_keeps_the_verdicts_it_has(pool: PgPool) {
    let pairs = seeds_with_a_peer_each(&pool, 3).await;
    let script = [Answer::Same, Answer::Same, Answer::Error];
    let (outcome, asked) = run_scripted(&pool, &pairs, &script, usize::MAX).await;
    let err = outcome.expect_err("the third call fails").to_string();
    assert!(err.contains("scripted error"), "{err}");
    assert_eq!(asked, vec![0, 1, 2], "seed by seed, in the order given");
    assert_eq!(stored(&pool, &pairs).await, vec![0, 1]);
}

/// At its cap a run ends normally, with its first seeds finished and the pairs
/// it did not get to listed apart from every other outcome.
#[sqlx::test(migrations = "../../migrations")]
async fn a_run_stops_at_its_cap_on_model_calls(pool: PgPool) {
    let pairs = seeds_with_a_peer_each(&pool, 3).await;
    let (outcome, asked) = run_scripted(&pool, &pairs, &[], 2).await;
    let report = outcome.expect("reaching the cap is not an error");
    assert_eq!(asked, vec![0, 1]);
    assert_eq!(stored(&pool, &pairs).await, vec![0, 1]);
    assert_eq!(report.unasked_pairs.len(), 1, "{report:?}");
    assert_eq!(index_of(&pairs, &report.unasked_pairs[0]), 2);
    assert_eq!(
        (report.model_calls, report.mid_band, report.promoted),
        (2, 3, 2),
        "{report:?}"
    );
    assert_eq!(report.skipped_no_verdict, 0, "{report:?}");
    assert!(report.unanswered_pairs.is_empty(), "{report:?}");
    assert!(report.model_call_cap_reached, "{report:?}");

    // The run that finishes on its last allowed call left nothing.
    let (outcome, _) = run_scripted(&pool, &pairs, &[], 3).await;
    let report = outcome.expect("pipeline");
    assert_eq!(report.model_calls, 3, "{report:?}");
    assert!(report.model_call_cap_reached, "{report:?}");
    assert!(report.unasked_pairs.is_empty(), "{report:?}");

    let (outcome, _) = run_scripted(&pool, &pairs, &[], 4).await;
    let report = outcome.expect("pipeline");
    assert!(!report.model_call_cap_reached, "{report:?}");
}

/// Whether the model answered at all is a question about the run, not about a
/// batch: one answer among silent batches is a result, none is an outage.
#[sqlx::test(migrations = "../../migrations")]
async fn silent_batches_are_an_outage_only_when_the_whole_run_is_silent(pool: PgPool) {
    let pairs = seeds_with_a_peer_each(&pool, 3).await;
    let silent = [Answer::Silent; 3];
    let (outcome, asked) = run_scripted(&pool, &pairs, &silent, usize::MAX).await;
    let err = outcome.expect_err("no answer at all").to_string();
    assert!(err.contains("sent 3 candidate pair(s)"), "{err}");
    assert_eq!(asked.len(), 3);
    assert!(stored(&pool, &pairs).await.is_empty());

    let one = [Answer::Silent, Answer::Same, Answer::Silent];
    let (outcome, _) = run_scripted(&pool, &pairs, &one, usize::MAX).await;
    let report = outcome.expect("one answer is a result");
    assert_eq!(report.promoted, 1, "{report:?}");
    assert_eq!(report.unanswered_pairs.len(), 2, "{report:?}");
    assert_eq!(report.skipped_no_verdict, 2, "{report:?}");
}

/// The model answered about the only pair of a run without a usable verdict:
/// the run succeeds and reports the pair. When the call itself failed, the run
/// does too.
#[sqlx::test(migrations = "../../migrations")]
async fn one_unanswered_pair_does_not_fail_the_run_unless_its_call_failed(pool: PgPool) {
    let pairs = seeds_with_a_peer_each(&pool, 1).await;
    let (outcome, _) = run_scripted(&pool, &pairs, &[Answer::Silent], usize::MAX).await;
    let report = outcome.expect("one pair left out is not an outage");
    assert_eq!(report.unanswered_pairs.len(), 1, "{report:?}");
    assert_eq!(report.skipped_no_verdict, 1, "{report:?}");
    assert!(stored(&pool, &pairs).await.is_empty());

    let (outcome, _) = run_scripted(&pool, &pairs, &[Answer::CallFailed], usize::MAX).await;
    let err = outcome.expect_err("the call failed").to_string();
    assert!(err.contains("verifier outage"), "{err}");
}

/// A refusal is an answer about the pairs it was given: they are reported
/// without a verdict, and a run of refusals succeeds.
#[sqlx::test(migrations = "../../migrations")]
async fn a_run_of_refusals_is_not_an_outage(pool: PgPool) {
    let pairs = seeds_with_a_peer_each(&pool, 3).await;
    let (outcome, asked) = run_scripted(&pool, &pairs, &[Answer::Refused; 3], usize::MAX).await;
    let report = outcome.expect("the model was reached");
    assert_eq!(asked.len(), 3);
    assert_eq!(report.unanswered_pairs.len(), 3, "{report:?}");
    assert_eq!(report.given_up_pairs.len(), 3, "{report:?}");
    assert_eq!(report.skipped_no_verdict, 3, "{report:?}");
    assert!(stored(&pool, &pairs).await.is_empty());
}

/// A reply that cannot be read settles its pair only in a run in which another
/// answer could be. A failed call settles nothing.
#[sqlx::test(migrations = "../../migrations")]
async fn an_unreadable_reply_settles_a_pair_only_beside_a_readable_one(pool: PgPool) {
    let pairs = seeds_with_a_peer_each(&pool, 3).await;
    let nothing_else = [Answer::Unreadable; 3];
    let beside = [Answer::Unreadable, Answer::Same, Answer::CallFailed];
    for (script, unanswered, given_up) in [(nothing_else, 3, vec![]), (beside, 2, vec![0])] {
        let (outcome, _) = run_scripted(&pool, &pairs, &script, usize::MAX).await;
        let report = outcome.expect("not an outage");
        assert_eq!(report.unanswered_pairs.len(), unanswered, "{report:?}");
        let settled: Vec<usize> = report
            .given_up_pairs
            .iter()
            .map(|p| index_of(&pairs, p))
            .collect();
        assert_eq!(settled, given_up, "{report:?}");
    }
}

/// A pair is asked about once per verifier and text: a run goes on where the
/// one before it stopped, and acts on the stored verdicts as if it had asked.
#[sqlx::test(migrations = "../../migrations")]
async fn a_stored_verdict_is_used_again_until_the_text_or_the_verifier_changes(pool: PgPool) {
    let pairs = seeds_with_a_peer_each(&pool, 3).await;
    let run = |id, apply, cap| run_as(&pool, &pairs, &[], cap, id, apply);

    let (outcome, asked) = run(Some("v1"), false, 2).await;
    let report = outcome.expect("first run");
    assert_eq!(asked, vec![0, 1]);
    assert_eq!(
        (report.staged, report.verdicts_reused),
        (2, 0),
        "{report:?}"
    );

    let (outcome, asked) = run(Some("v1"), false, 2).await;
    let report = outcome.expect("second run");
    assert_eq!(asked, vec![2], "only the pair the first run did not reach");
    assert_eq!(
        (report.staged, report.verdicts_reused),
        (3, 2),
        "{report:?}"
    );
    assert!(report.unasked_pairs.is_empty(), "{report:?}");

    // What the matcher keeps with the verdict is not one of the features.
    let noted: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM match_candidates WHERE features ? 'verdict_basis'",
    )
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(noted, 3);
    let (id,): (Uuid,) = sqlx::query_as("SELECT id FROM match_candidates LIMIT 1")
        .fetch_one(&pool)
        .await
        .expect("candidate");
    let row = epigraph_db::repos::match_candidate::MatchCandidateRepo::new(pool.clone())
        .get(id)
        .await
        .expect("row");
    assert!(row.features["score"].is_number(), "{}", row.features);
    assert!(row.features.get("verdict_basis").is_none());

    // Reworded, one pair is asked about again.
    sqlx::query("UPDATE claims SET content = content || ' (reworded)' WHERE id = $1")
        .bind(pairs[1].1)
        .execute(&pool)
        .await
        .expect("reword");
    let (outcome, asked) = run(Some("v1"), false, 9).await;
    outcome.expect("third run");
    assert_eq!(asked, vec![1]);

    // Another verifier has not been asked yet, and one without an id always is.
    for id in [Some("v2"), None] {
        let (outcome, asked) = run(id, false, 9).await;
        outcome.expect("other verifier");
        assert_eq!(asked, vec![0, 1, 2], "{id:?}");
    }

    // A verdict stored by a run that only staged gets its edge from one that
    // writes them.
    let (outcome, _) = run(Some("v2"), false, 9).await;
    outcome.expect("stage");
    let (outcome, asked) = run(Some("v2"), true, 9).await;
    let report = outcome.expect("apply");
    assert!(asked.is_empty(), "{asked:?}");
    assert_eq!((report.promoted, report.model_calls), (3, 0), "{report:?}");
    let edges: i64 =
        sqlx::query_scalar("SELECT count(*) FROM edges WHERE relationship = 'corroborates'")
            .fetch_one(&pool)
            .await
            .expect("count");
    assert_eq!(edges, 3);
}

/// The pairs of one seed do not always come in the same order, so a run that
/// stops early does not always stop at the same one.
#[sqlx::test(migrations = "../../migrations")]
async fn the_order_within_a_seed_changes_from_run_to_run(pool: PgPool) {
    let mut v = vec![0.0_f32; 1536];
    v[0] = 1.0;
    let mut ends = Vec::new();
    for n in 0..4 {
        let agent = insert_agent(&pool).await;
        let doi = serde_json::json!({ "paper_doi": format!("10.1/{n}") });
        ends.push(insert_claim(&pool, agent, doi, &v).await);
    }
    let pairs: Vec<(Uuid, Uuid)> = ends[1..].iter().map(|&peer| (ends[0], peer)).collect();
    let mut first = std::collections::HashSet::new();
    for _ in 0..40 {
        let (outcome, asked) = run_scripted(&pool, &pairs, &[Answer::Refused], 1).await;
        outcome.expect("pipeline");
        first.extend(asked);
    }
    assert_eq!(first.len(), 3, "each pair came first at least once");
}

/// Sends the first of its pairs only, as the production verifier does when an
/// edge already joins the others.
struct SendsTheFirst;

#[async_trait]
impl VerifierClient for SendsTheFirst {
    async fn verify(&self, pairs: &[(Uuid, Uuid)]) -> anyhow::Result<Vec<Option<Verdict>>> {
        assert_eq!(pairs.len(), 1, "a pair in no batch is not asked about");
        AlwaysSameVerifier.verify(pairs).await
    }

    async fn batches(&self, pairs: &[(Uuid, Uuid)]) -> anyhow::Result<Vec<Vec<usize>>> {
        assert_eq!(pairs.len(), 3);
        Ok(vec![vec![0]])
    }
}

/// A pair the verifier puts in no batch is counted in `skipped_no_verdict`, and
/// is neither unanswered nor unasked: asking again soon would not help.
#[sqlx::test(migrations = "../../migrations")]
async fn a_pair_in_no_batch_is_skipped_and_leaves_nothing_due(pool: PgPool) {
    let pairs = seeds_with_a_peer_each(&pool, 3).await;
    let inputs = RunInputs {
        seeds: pairs.iter().map(|p| p.0).collect(),
        cfg: mid_band_config(),
        verifier: Box::new(SendsTheFirst),
        auto_promote: true,
        probe_embedder: None,
        max_model_calls: usize::MAX,
    };
    let report = run_bypass(&pool, inputs).await.expect("pipeline");
    assert_eq!(
        (report.mid_band, report.promoted, report.skipped_no_verdict),
        (3, 1, 2),
        "{report:?}"
    );
    assert!(report.unanswered_pairs.is_empty(), "{report:?}");
    assert!(report.unasked_pairs.is_empty(), "{report:?}");
    assert_eq!(stored(&pool, &pairs).await, vec![0]);
}
