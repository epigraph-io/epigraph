//! Embedding-based bridge detection for cross-component relationship discovery.
//!
//! This binary performs a second enrichment pass using vector similarity
//! to find semantically related claims that the sliding-window LLM enricher
//! missed. It queries pgvector for high-similarity cross-component pairs,
//! sends them to the LLM for relationship classification, and submits
//! confirmed edges to the API.
//!
//! Only claims that are public and current are read: their text is sent to the
//! model, and an edge between two public claims is one any caller holding
//! `edges:write` may create. Each batch is checked against the database again
//! before every model call, one repeated after a rate limit included, and once
//! more before its edges are submitted, because a run can outlast a retirement.
//!
//! Environment: `EPIGRAPH_TOKEN` (required unless `--dry-run`; a Bearer token
//! with `edges:write`, checked for presence before the corpus read and the
//! first model call), `API_ENDPOINT` (default `http://localhost:8080`), and
//! `DATABASE_URL` / `MAINTENANCE_DATABASE_URL`.
//!
//! Exit status: 1 when a model call failed or an edge was refused, after the
//! report. A batch whose every edge is refused ends the run, before another
//! model call is paid for.
//!
//! Supports multiple LLM providers via `--provider`:
//! - `anthropic` (default) — direct API, requires `ANTHROPIC_API_KEY` or OAuth token
//! - `mock` — returns empty results (for testing)

use epigraph_cli::enrichment::api_token::ApiToken;
use epigraph_cli::enrichment::llm_client::{
    create_llm_client, typed_answer, LlmError, LlmProvider,
};
use epigraph_cli::enrichment::rate_limit::RateLimitBudget;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

// =============================================================================
// CONFIGURATION
// =============================================================================

/// Minimum cosine similarity to consider a pair as a bridge candidate
const MIN_SIMILARITY: f64 = 0.80;

/// Maximum candidates per claim (top-K nearest cross-component neighbors)
const TOP_K_PER_CLAIM: i32 = 3;

/// Number of candidate pairs to send to the LLM in each batch
const LLM_BATCH_SIZE: usize = 15;

/// API endpoint (default)
const DEFAULT_ENDPOINT: &str = "http://localhost:8080";

// =============================================================================
// DATA TYPES
// =============================================================================

#[derive(Debug, Clone)]
struct CandidatePair {
    source_id: Uuid,
    target_id: Uuid,
    source_content: String,
    target_content: String,
    similarity: f64,
}

#[derive(Debug, Serialize)]
struct CreateEdgeRequest {
    source_id: Uuid,
    target_id: Uuid,
    source_type: String,
    target_type: String,
    relationship: String,
    properties: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct LlmRelationship {
    source_index: usize,
    target_index: usize,
    relationship: String,
    strength: f64,
    rationale: String,
}

const VALID_RELATIONSHIPS: &[&str] = &[
    "supports",
    "refutes",
    "elaborates",
    "specializes",
    "generalizes",
    "challenges",
];

// =============================================================================
// DATABASE QUERIES
// =============================================================================

/// Find cross-component bridge candidates using pgvector cosine similarity.
///
/// Uses iterative label propagation to detect connected components, then
/// finds high-similarity pairs across different components that don't
/// already have edges. Both ends of a pair are public, current claims; the
/// components are computed over the whole graph, by the edges in force. A
/// retired edge between two claims still keeps that pair out.
async fn find_bridge_candidates(
    pool: &sqlx::PgPool,
) -> Result<Vec<CandidatePair>, Box<dyn std::error::Error>> {
    // Acquire a single connection so temp tables persist across queries
    let mut conn = pool.acquire().await?;

    // Step 1: Build component labels using iterative propagation
    sqlx::query("DROP TABLE IF EXISTS _eb_edges, _eb_labels")
        .execute(&mut *conn)
        .await?;

    sqlx::query(
        "CREATE TEMP TABLE _eb_edges AS
         SELECT DISTINCT source_id AS a, target_id AS b FROM edges
         WHERE source_type = 'claim' AND target_type = 'claim'
           AND (valid_to IS NULL OR valid_to > now())
         UNION
         SELECT DISTINCT target_id AS a, source_id AS b FROM edges
         WHERE source_type = 'claim' AND target_type = 'claim'
           AND (valid_to IS NULL OR valid_to > now())",
    )
    .execute(&mut *conn)
    .await?;

    sqlx::query(
        "CREATE TEMP TABLE _eb_labels AS
         SELECT id AS node_id, id::text AS label FROM claims",
    )
    .execute(&mut *conn)
    .await?;

    // Iterative label propagation (up to 30 rounds)
    for round in 1..=30 {
        let result = sqlx::query(
            "WITH new_labels AS (
                SELECT l.node_id,
                       LEAST(l.label, MIN(nl.label)) AS new_label
                FROM _eb_labels l
                LEFT JOIN _eb_edges e ON e.a = l.node_id
                LEFT JOIN _eb_labels nl ON nl.node_id = e.b
                GROUP BY l.node_id, l.label
            )
            UPDATE _eb_labels
            SET label = new_labels.new_label
            FROM new_labels
            WHERE _eb_labels.node_id = new_labels.node_id
              AND _eb_labels.label <> new_labels.new_label",
        )
        .execute(&mut *conn)
        .await?;

        let changed = result.rows_affected();
        if changed == 0 {
            println!("  Component detection converged after {round} rounds");
            break;
        }
    }

    // Step 2: Find cross-component pairs with high similarity and no existing edge
    let rows: Vec<(Uuid, Uuid, String, String, f64)> =
        sqlx::query_as::<_, (Uuid, Uuid, String, String, f64)>(
            "WITH comp AS (
            SELECT node_id, label FROM _eb_labels
        )
        SELECT
            c1.id,
            c2.id,
            c1.content,
            c2.content,
            (1 - (c1.embedding <=> c2.embedding))::float8 AS similarity
        FROM claims c1
        JOIN comp l1 ON l1.node_id = c1.id
        CROSS JOIN LATERAL (
            SELECT c2x.id, c2x.content, c2x.embedding
            FROM claims c2x
            JOIN comp l2 ON l2.node_id = c2x.id AND l2.label <> l1.label
            WHERE c2x.embedding IS NOT NULL
              AND c2x.is_current
              AND c2x.candidate_state = 'committed'
              AND c2x.visibility = 'public'
              AND c2x.id > c1.id
              AND NOT EXISTS (
                  SELECT 1 FROM edges e
                  WHERE (e.source_id = c1.id AND e.target_id = c2x.id)
                     OR (e.source_id = c2x.id AND e.target_id = c1.id)
              )
            ORDER BY c1.embedding <=> c2x.embedding
            LIMIT $1
        ) c2
        WHERE c1.embedding IS NOT NULL
          AND c1.is_current
          AND c1.candidate_state = 'committed'
          AND c1.visibility = 'public'
          AND (1 - (c1.embedding <=> c2.embedding)) >= $2
        ORDER BY similarity DESC",
        )
        .bind(TOP_K_PER_CLAIM)
        .bind(MIN_SIMILARITY)
        .fetch_all(&mut *conn)
        .await?;

    // Cleanup
    sqlx::query("DROP TABLE IF EXISTS _eb_edges, _eb_labels")
        .execute(&mut *conn)
        .await?;

    let candidates: Vec<CandidatePair> = rows
        .into_iter()
        .map(
            |(source_id, target_id, source_content, target_content, similarity)| CandidatePair {
                source_id,
                target_id,
                source_content,
                target_content,
                similarity,
            },
        )
        .collect();

    Ok(candidates)
}

/// The claims of `batch` that are still public, current and committed.
async fn eligible_claims(
    pool: &sqlx::PgPool,
    batch: &[CandidatePair],
) -> Result<std::collections::HashSet<Uuid>, sqlx::Error> {
    let ids: Vec<Uuid> = batch
        .iter()
        .flat_map(|p| [p.source_id, p.target_id])
        .collect();
    Ok(sqlx::query_scalar(
        "SELECT id FROM claims WHERE id = ANY($1) AND is_current AND visibility = 'public' \
            AND candidate_state = 'committed'",
    )
    .bind(&ids)
    .fetch_all(pool)
    .await?
    .into_iter()
    .collect())
}

/// The pairs of `batch` whose two claims are still public, current and committed.
async fn still_eligible(
    pool: &sqlx::PgPool,
    batch: &[CandidatePair],
) -> Result<Vec<CandidatePair>, sqlx::Error> {
    let eligible = eligible_claims(pool, batch).await?;
    Ok(batch
        .iter()
        .filter(|p| eligible.contains(&p.source_id) && eligible.contains(&p.target_id))
        .cloned()
        .collect())
}

// =============================================================================
// LLM INTERACTION
// =============================================================================

/// Build a prompt for the LLM to classify relationships between candidate pairs
fn build_bridge_prompt(pairs: &[CandidatePair]) -> String {
    let mut commits_text = String::new();
    // Present each claim with an index, interleaving source and target
    let mut claim_list: Vec<(usize, &str)> = Vec::new();
    for (i, pair) in pairs.iter().enumerate() {
        let src_idx = i * 2;
        let tgt_idx = i * 2 + 1;
        claim_list.push((src_idx, &pair.source_content));
        claim_list.push((tgt_idx, &pair.target_content));
    }

    for (idx, content) in &claim_list {
        commits_text.push_str(&format!("{idx}. {content}\n\n"));
    }

    // Build candidate pair descriptions
    let mut pairs_text = String::new();
    for (i, pair) in pairs.iter().enumerate() {
        pairs_text.push_str(&format!(
            "- Pair {}: commits {} and {} (cosine similarity: {:.3})\n",
            i,
            i * 2,
            i * 2 + 1,
            pair.similarity
        ));
    }

    format!(
        r#"You are an epistemic graph analyst. These commit pairs were identified as semantically similar by vector embeddings but are NOT currently connected in the knowledge graph.

For each candidate pair, determine if a real semantic relationship exists.

## Commits

{commits_text}
## Candidate Pairs (by embedding similarity)

{pairs_text}
## Relationship Types

- **supports**: A provides evidence or foundation for B
- **refutes**: A contradicts or undermines B
- **elaborates**: A adds detail to B
- **specializes**: A is a specific case of B
- **generalizes**: A is a broader version of B
- **challenges**: A raises questions about B's validity

## Rules

1. Only include relationships with strength >= 0.3
2. High embedding similarity does NOT guarantee a real relationship — only confirm genuine semantic links
3. Prefer fewer, confident relationships over many speculative ones
4. The rationale must explain WHY the relationship exists, not just repeat that they are similar
5. Use the source_index and target_index from the commit list above (0-based)

## Output

Return a JSON array of objects:
- source_index: integer (from the commit list)
- target_index: integer (from the commit list)
- relationship: string (one of: supports, refutes, elaborates, specializes, generalizes, challenges)
- strength: number (0.0 to 1.0)
- rationale: string

Return ONLY the JSON array. If no genuine relationships exist, return []."#
    )
}

/// Ask the model about the pairs of `batch` that are still eligible, again after
/// each wait `budget` allows while it is rate limited. Returns the pairs of the
/// last prompt, which the indices of the answer refer to, and the answer: `None`
/// when no pair is left to ask about.
///
/// # Errors
/// A database failure of the check. A failed call is in the answer.
async fn ask(
    pool: &sqlx::PgPool,
    llm: &dyn LlmProvider,
    budget: &RateLimitBudget,
    batch: &[CandidatePair],
) -> Result<
    (
        Vec<CandidatePair>,
        Option<Result<Vec<LlmRelationship>, String>>,
    ),
    sqlx::Error,
> {
    let mut stated = 0;
    while !budget.is_used_up() {
        let pairs = still_eligible(pool, batch).await?;
        if pairs.is_empty() {
            return Ok((pairs, None));
        }
        println!("  Calling {}...", llm.model_name());
        let answer = llm.complete_json(&build_bridge_prompt(&pairs)).await;
        if let Err(LlmError::RateLimited { retry_after_secs }) = answer {
            stated = retry_after_secs;
            budget.wait(stated).await;
            continue;
        }
        budget.answered();
        let answer = answer
            .map_err(|e| format!("LLM error: {e}"))
            .and_then(|json| {
                typed_answer(json).map_err(|e| format!("Failed to parse LLM JSON: {e}"))
            });
        return Ok((pairs, Some(answer)));
    }
    let limited = LlmError::RateLimited {
        retry_after_secs: stated,
    };
    Ok((Vec::new(), Some(Err(format!("LLM error: {limited}")))))
}

// =============================================================================
// EDGE SUBMISSION
// =============================================================================

/// Where confirmed edges go, and as whom.
struct EdgeApi {
    client: reqwest::Client,
    endpoint: String,
    token: String,
}

/// The waits of a run that submits to `api`: none lasts beyond its token.
fn rate_limit_budget(api: Option<&EdgeApi>) -> RateLimitBudget {
    let token = api.map(|api| ApiToken::fixed(api.token.clone()));
    RateLimitBudget::default().ending_by(token.and_then(|token| token.wait_until()))
}

/// Submit a confirmed edge to the API
async fn submit_edge(
    api: &EdgeApi,
    source_id: Uuid,
    target_id: Uuid,
    relationship: &str,
    strength: f64,
    rationale: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let request = CreateEdgeRequest {
        source_id,
        target_id,
        source_type: "claim".to_string(),
        target_type: "claim".to_string(),
        relationship: relationship.to_string(),
        properties: Some(serde_json::json!({
            "strength": strength,
            "rationale": rationale,
            "source": "embedding_bridge_pass"
        })),
    };

    let url = format!("{}/api/v1/edges", api.endpoint);
    let response = api
        .client
        .post(&url)
        .bearer_auth(&api.token)
        .json(&request)
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await?;

    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        return Err(format!("Edge submission failed (HTTP {status}): {body}").into());
    }

    Ok(())
}

// =============================================================================
// CLASSIFY AND SUBMIT
// =============================================================================

/// What a run did, for the report and the exit status.
#[derive(Debug, Default, PartialEq, Eq)]
struct Outcome {
    /// Relationships the model confirmed.
    discovered: usize,
    submitted: usize,
    /// Edges the API refused or never answered.
    failed: usize,
    /// Batches whose model call failed: their pairs were not evaluated.
    failed_batches: usize,
    /// The run ended early because every edge of one batch was refused.
    stopped: bool,
}

impl Outcome {
    fn is_complete(&self) -> bool {
        self.failed == 0 && self.failed_batches == 0
    }
}

/// Ask the model about each batch of candidates and submit what it confirms.
/// `api` is `None` on a dry run, which calls the model and submits nothing.
/// Rate limits are waited out within `budget`.
///
/// # Errors
/// A database failure of the checks of a batch. A failed model call or a
/// refused edge is counted in the [`Outcome`] instead.
async fn classify_and_submit(
    pool: &sqlx::PgPool,
    llm: &dyn LlmProvider,
    budget: &RateLimitBudget,
    api: Option<&EdgeApi>,
    candidates: &[CandidatePair],
) -> Result<Outcome, sqlx::Error> {
    let num_batches = candidates.len().div_ceil(LLM_BATCH_SIZE);
    let mut outcome = Outcome::default();

    for (batch_idx, batch) in candidates.chunks(LLM_BATCH_SIZE).enumerate() {
        println!(
            "--- Batch {}/{} ({} pairs) ---",
            batch_idx + 1,
            num_batches,
            batch.len()
        );

        // From here on `batch` is what the last prompt described.
        let (batch, answer) = ask(pool, llm, budget, batch).await?;
        let relationships = match answer {
            None => {
                println!("  no pair is still public and current; skipped");
                continue;
            }
            Some(Ok(rels)) => {
                println!("  got {} relationships", rels.len());
                rels
            }
            Some(Err(e)) => {
                println!("  ERROR: {e}");
                outcome.failed_batches += 1;
                continue;
            }
        };
        let eligible = eligible_claims(pool, &batch).await?;
        let (submitted_before, failed_before) = (outcome.submitted, outcome.failed);

        // Validate and submit edges
        for rel in &relationships {
            // Map LLM indices back to claim IDs
            let pair_idx = rel.source_index / 2;
            let is_source_first = rel.source_index % 2 == 0;

            if pair_idx >= batch.len() || rel.target_index / 2 >= batch.len() {
                eprintln!(
                    "  SKIP: indices out of bounds ({}, {})",
                    rel.source_index, rel.target_index
                );
                continue;
            }

            if !VALID_RELATIONSHIPS.contains(&rel.relationship.as_str()) {
                eprintln!(
                    "  SKIP: invalid relationship type ({} bytes, not shown)",
                    rel.relationship.len()
                );
                continue;
            }

            if !(0.0..=1.0).contains(&rel.strength) || rel.strength < 0.3 {
                eprintln!("  SKIP: strength {:.2} out of valid range", rel.strength);
                continue;
            }

            // Resolve the actual claim pair
            let source_pair = &batch[rel.source_index / 2];
            let target_pair = &batch[rel.target_index / 2];

            let (source_id, target_id): (Uuid, Uuid) =
                if rel.source_index / 2 == rel.target_index / 2 {
                    // Same pair — source and target are the two claims in this pair
                    if is_source_first {
                        (source_pair.source_id, source_pair.target_id)
                    } else {
                        (source_pair.target_id, source_pair.source_id)
                    }
                } else {
                    // Cross-pair relationship (less common but possible)
                    let src = if is_source_first {
                        source_pair.source_id
                    } else {
                        source_pair.target_id
                    };
                    let tgt = if rel.target_index % 2 == 0 {
                        target_pair.source_id
                    } else {
                        target_pair.target_id
                    };
                    (src, tgt)
                };

            if !eligible.contains(&source_id) || !eligible.contains(&target_id) {
                eprintln!("  SKIP: a claim of this pair is no longer public and current");
                continue;
            }

            outcome.discovered += 1;
            let src_str = source_id.to_string();
            let tgt_str = target_id.to_string();
            println!(
                "  EDGE: {} --[{}({:.2})]--> {} | {}",
                &src_str[..8],
                rel.relationship,
                rel.strength,
                &tgt_str[..8],
                rel.rationale.chars().take(60).collect::<String>()
            );

            if let Some(api) = api {
                match submit_edge(
                    api,
                    source_id,
                    target_id,
                    &rel.relationship,
                    rel.strength,
                    &rel.rationale,
                )
                .await
                {
                    Ok(()) => outcome.submitted += 1,
                    Err(e) => {
                        eprintln!("  FAIL: {e}");
                        outcome.failed += 1;
                    }
                }
            }
        }

        if outcome.failed > failed_before && outcome.submitted == submitted_before {
            eprintln!(
                "  every edge of this batch was refused; stopping before the next model call"
            );
            outcome.stopped = true;
            break;
        }
    }

    Ok(outcome)
}

// =============================================================================
// MAIN
// =============================================================================

#[tokio::main]
async fn main() {
    dotenvy::dotenv().ok();

    let endpoint = std::env::var("API_ENDPOINT").unwrap_or_else(|_| DEFAULT_ENDPOINT.to_string());
    let dry_run = std::env::args().any(|a| a == "--dry-run");

    // Parse --provider (default: epigraph auto-detect)
    let args: Vec<String> = std::env::args().collect();
    let provider = args
        .windows(2)
        .find(|w| w[0] == "--provider")
        .map(|w| w[1].as_str())
        .unwrap_or("epigraph");

    // Before the corpus read and the first model call: without a token every
    // edge would be refused after the calls are paid for.
    let api = if dry_run {
        None
    } else {
        match std::env::var("EPIGRAPH_TOKEN") {
            Ok(token) if !token.trim().is_empty() => Some(EdgeApi {
                client: reqwest::Client::new(),
                endpoint: endpoint.clone(),
                token: token.trim().to_string(),
            }),
            _ => {
                eprintln!(
                    "ERROR: EPIGRAPH_TOKEN is not set: submitting edges needs a Bearer token \
                     with edges:write (or pass --dry-run)"
                );
                std::process::exit(1);
            }
        }
    };

    let budget = rate_limit_budget(api.as_ref());
    // Resolve LLM provider via the kernel registry (interfaces). Built-ins
    // are installed once from `register_builtin_llm_providers`; private
    // extensions register themselves earlier in `main`.
    let llm: std::sync::Arc<dyn LlmProvider> = match create_llm_client(provider) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ERROR: Failed to resolve LLM provider: {e}");
            std::process::exit(1);
        }
    };

    println!("=== Embedding Bridge Detection ===");
    println!("Endpoint:   {endpoint}");
    println!("Provider:   {provider}");
    println!("Model:      {}", llm.model_name());
    println!("Min sim:    {MIN_SIMILARITY}");
    println!("Top-K:      {TOP_K_PER_CLAIM}");
    println!("Batch size: {LLM_BATCH_SIZE}");
    println!("Dry run:    {dry_run}");
    println!();

    // Connect to database. Corpus-wide, and it writes bridge edges.
    // See `epigraph_cli::MaintenancePool`.
    println!("Connecting to PostgreSQL...");
    let maint = epigraph_cli::MaintenancePool::connect("embed_bridge")
        .await
        .expect("Failed to connect to PostgreSQL");
    let pool = maint.pool().clone();

    // Step 1: Find bridge candidates
    println!("Finding cross-component bridge candidates...");
    let candidates = find_bridge_candidates(&pool)
        .await
        .expect("Failed to find candidates");

    println!(
        "Found {} candidate pairs (similarity >= {MIN_SIMILARITY})",
        candidates.len()
    );
    if candidates.is_empty() {
        println!("No bridge candidates found. Graph may already be fully connected.");
        return;
    }

    // Show similarity distribution
    let avg_sim: f64 =
        candidates.iter().map(|c| c.similarity).sum::<f64>() / candidates.len() as f64;
    let max_sim = candidates
        .iter()
        .map(|c| c.similarity)
        .fold(0.0_f64, f64::max);
    let min_sim = candidates
        .iter()
        .map(|c| c.similarity)
        .fold(1.0_f64, f64::min);
    println!("Similarity range: {min_sim:.4} — {max_sim:.4} (avg: {avg_sim:.4})");
    println!();

    // Step 2: Process in LLM batches
    let outcome = classify_and_submit(&pool, llm.as_ref(), &budget, api.as_ref(), &candidates)
        .await
        .expect("Failed to re-check candidates");

    println!();
    println!("=== Bridge Detection Complete ===");
    println!("Candidates evaluated: {}", candidates.len());
    println!("Edges discovered:     {}", outcome.discovered);
    if dry_run {
        println!("Dry run — no edges submitted");
    } else {
        println!("Edges submitted:      {}", outcome.submitted);
        println!("Edges failed:         {}", outcome.failed);
    }
    if outcome.failed_batches > 0 {
        println!("Model calls failed:   {}", outcome.failed_batches);
    }
    if outcome.stopped {
        println!("Stopped early: every edge of one batch was refused");
    }
    if !outcome.is_complete() {
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use epigraph_cli::enrichment::llm_client::MockLlmClient;
    use sqlx::PgPool;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn api_answering(status: u16) -> (MockServer, EdgeApi) {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/edges"))
            .and(header("authorization", "Bearer test-token"))
            .respond_with(ResponseTemplate::new(status).set_body_string("stub"))
            .mount(&server)
            .await;
        let api = EdgeApi {
            client: reqwest::Client::new(),
            endpoint: server.uri(),
            token: "test-token".to_string(),
        };
        (server, api)
    }

    async fn claim(pool: &PgPool, content: &str) -> Uuid {
        sqlx::query_scalar(
            "WITH a AS (INSERT INTO agents (public_key, display_name) \
                        VALUES (sha256(gen_random_uuid()::text::bytea), 'embed-bridge') \
                        RETURNING id) \
             INSERT INTO claims (content, content_hash, truth_value, agent_id) \
             SELECT $1, sha256($1::bytea), 0.5, a.id FROM a RETURNING id",
        )
        .bind(content)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    /// A claim with the one embedding every such claim has.
    async fn similar(pool: &PgPool, content: &str) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO claims (content, content_hash, truth_value, agent_id, embedding) \
             SELECT content, content_hash, truth_value, agent_id, $2::vector \
               FROM claims WHERE id = $1 RETURNING id",
        )
        .bind(claim(pool, content).await)
        .bind(format!("[{}]", vec!["0.2"; 1536].join(",")))
        .fetch_one(pool)
        .await
        .unwrap()
    }

    /// `n` pairs of seeded claims.
    async fn pairs(pool: &PgPool, n: usize) -> Vec<CandidatePair> {
        let mut out = Vec::new();
        for i in 0..n {
            let (source_content, target_content) = (format!("left {i}"), format!("right {i}"));
            out.push(CandidatePair {
                source_id: claim(pool, &source_content).await,
                target_id: claim(pool, &target_content).await,
                source_content,
                target_content,
                similarity: 0.9,
            });
        }
        out
    }

    /// The model confirms the first pair of the batch.
    fn confirms_first_pair() -> serde_json::Value {
        serde_json::json!([{
            "source_index": 0, "target_index": 1, "relationship": "supports",
            "strength": 0.8, "rationale": "one restates the other",
        }])
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn a_confirmed_pair_is_submitted_with_the_token(pool: PgPool) {
        let candidates = pairs(&pool, 1).await;
        let (server, api) = api_answering(201).await;
        let llm = MockLlmClient::with_responses(vec![confirms_first_pair()]);
        let outcome = classify_and_submit(
            &pool,
            &llm,
            &RateLimitBudget::default(),
            Some(&api),
            &candidates,
        )
        .await
        .unwrap();
        // The stub answers 201 only to a request carrying the token.
        assert_eq!((outcome.submitted, outcome.failed), (1, 0));
        assert!(outcome.is_complete());
        let sent = server.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&sent[0].body).unwrap();
        assert_eq!(body["source_id"], candidates[0].source_id.to_string());
        assert_eq!(body["target_id"], candidates[0].target_id.to_string());
    }

    /// Two batches, both confirmed by the model: the refusal of the first
    /// batch's only edge ends the run before the second call.
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_wholly_refused_batch_ends_the_run_as_failed(pool: PgPool) {
        let candidates = pairs(&pool, LLM_BATCH_SIZE + 1).await;
        let (server, api) = api_answering(403).await;
        let llm = MockLlmClient::with_responses(vec![confirms_first_pair(), confirms_first_pair()]);
        let outcome = classify_and_submit(
            &pool,
            &llm,
            &RateLimitBudget::default(),
            Some(&api),
            &candidates,
        )
        .await
        .unwrap();
        assert_eq!(
            outcome,
            Outcome {
                discovered: 1,
                failed: 1,
                stopped: true,
                ..Outcome::default()
            }
        );
        assert!(!outcome.is_complete());
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    /// Retired or restricted after the candidate read: the pair is left out,
    /// and a batch with none left makes no model call.
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_pair_that_no_longer_qualifies_is_not_sent(pool: PgPool) {
        let candidates = pairs(&pool, 2).await;
        sqlx::query("UPDATE claims SET is_current = false WHERE id = $1")
            .bind(candidates[0].target_id)
            .execute(&pool)
            .await
            .unwrap();
        let left = still_eligible(&pool, &candidates).await.unwrap();
        assert_eq!(
            left.iter().map(|p| p.source_id).collect::<Vec<_>>(),
            vec![candidates[1].source_id]
        );

        let llm = MockLlmClient::with_responses(vec![confirms_first_pair()]);
        let budget = RateLimitBudget::default();
        let outcome = classify_and_submit(&pool, &llm, &budget, None, &candidates[..1])
            .await
            .unwrap();
        assert_eq!(outcome, Outcome::default());
    }

    /// A claim that waits for review, or was rejected, is not sent to the model,
    /// and one put back into review while the model answers gets no edge.
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_claim_that_is_not_committed_is_neither_sent_nor_linked(pool: PgPool) {
        let candidates = pairs(&pool, 3).await;
        let (server, api) = api_answering(201).await;
        set_review_state(&pool, candidates[0].source_id, "candidate").await;
        set_review_state(&pool, candidates[1].target_id, "rejected").await;
        let budget = RateLimitBudget::default();
        let llm = Script {
            changes: Some((pool.clone(), candidates[2].target_id, Change::Uncommit)),
            ..Script::default()
        };
        let outcome = classify_and_submit(&pool, &llm, &budget, Some(&api), &candidates)
            .await
            .unwrap();
        let prompts = llm.prompts.lock().unwrap().clone();
        assert_eq!(prompts.len(), 1);
        for (text, sent) in [("left 0", false), ("right 1", false), ("left 2", true)] {
            assert_eq!(prompts[0].contains(text), sent, "{text}");
        }
        assert_eq!(outcome, Outcome::default());
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    /// Two similar claims joined only through a third: a path in force makes
    /// them one component, and a pair of one component is not proposed. With a
    /// link of the path retired they are two. A retired link between the two
    /// themselves still keeps the pair out: someone took that link back.
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_retired_link_does_not_join_two_components(pool: PgPool) {
        for (through, direct, proposed) in [
            (None, None, false),
            (Some("1 hour"), None, false),
            (Some("-1 second"), None, true),
            (Some("-1 second"), Some("-1 second"), false),
        ] {
            sqlx::query("UPDATE claims SET embedding = NULL")
                .execute(&pool)
                .await
                .unwrap();
            let (left, right) = (similar(&pool, "left").await, similar(&pool, "right").await);
            let middle = claim(&pool, "the middle").await;
            let mut links = vec![(left, middle, None), (middle, right, through)];
            if direct.is_some() {
                links.push((left, right, direct));
            }
            for (source, target, offset) in links {
                sqlx::query(
                    "INSERT INTO edges (source_id, source_type, target_id, target_type, \
                                        relationship, valid_to) \
                     VALUES ($1, 'claim', $2, 'claim', 'supports', now() + $3::interval)",
                )
                .bind(source)
                .bind(target)
                .bind(offset)
                .execute(&pool)
                .await
                .unwrap();
            }
            let found = find_bridge_candidates(&pool).await.unwrap();
            assert_eq!(found.len(), usize::from(proposed), "{through:?} {direct:?}");
        }
    }

    /// Put `claim` in the review state `state`, as a stage or a decision leaves it.
    async fn set_review_state(pool: &PgPool, claim: Uuid, state: &str) {
        sqlx::raw_sql(&format!(
            "SET session_replication_role = replica; \
             UPDATE claims SET candidate_state = '{state}', \
                    candidate_decided_by = CASE WHEN '{state}' = 'rejected' THEN agent_id END, \
                    candidate_decided_at = CASE WHEN '{state}' = 'rejected' THEN now() END, \
                    candidate_reason = CASE WHEN '{state}' = 'rejected' THEN 'no' END \
              WHERE id = '{claim}'; \
             RESET session_replication_role;"
        ))
        .execute(pool)
        .await
        .unwrap();
    }

    async fn retire(pool: &PgPool, claim: Uuid) {
        sqlx::query("UPDATE claims SET is_current = false, embedding = NULL WHERE id = $1")
            .bind(claim)
            .execute(pool)
            .await
            .unwrap();
    }

    enum Change {
        Retire,
        Uncommit,
    }

    /// Confirms the first pair of every batch, after `limited` rate limits, and
    /// changes a claim while it answers its last call.
    #[derive(Default)]
    struct Script {
        limited: usize,
        changes: Option<(PgPool, Uuid, Change)>,
        prompts: std::sync::Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl LlmProvider for Script {
        fn name(&self) -> &str {
            "script"
        }
        fn model_name(&self) -> &str {
            "script"
        }
        fn is_active(&self) -> bool {
            true
        }
        async fn complete_json(&self, prompt: &str) -> Result<serde_json::Value, LlmError> {
            let calls = {
                let mut prompts = self.prompts.lock().unwrap();
                prompts.push(prompt.to_string());
                prompts.len()
            };
            if calls <= self.limited {
                return Err(LlmError::RateLimited {
                    retry_after_secs: 60,
                });
            }
            match &self.changes {
                Some((pool, claim, Change::Retire)) => retire(pool, *claim).await,
                Some((pool, claim, Change::Uncommit)) => {
                    set_review_state(pool, *claim, "candidate").await;
                }
                None => {}
            }
            Ok(confirms_first_pair())
        }
    }

    /// A budget whose every wait is over at once, `then` having been done.
    fn waits(
        total_secs: u64,
        then: impl Fn() -> futures::future::BoxFuture<'static, ()> + Send + Sync + 'static,
    ) -> RateLimitBudget {
        RateLimitBudget::with_sleep(std::time::Duration::from_secs(total_secs), move |_| then())
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn a_batch_is_sent_again_after_a_rate_limit(pool: PgPool) {
        let candidates = pairs(&pool, 1).await;
        let (server, api) = api_answering(201).await;
        let llm = Script {
            limited: 2,
            ..Script::default()
        };
        let budget = waits(600, || Box::pin(std::future::ready(())));
        let outcome = classify_and_submit(&pool, &llm, &budget, Some(&api), &candidates)
            .await
            .unwrap();
        assert_eq!((outcome.submitted, outcome.failed_batches), (1, 0));
        assert_eq!(llm.prompts.lock().unwrap().len(), 3);
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    /// Every batch is then lost, and only the first one was sent.
    #[sqlx::test(migrations = "../../migrations")]
    async fn no_batch_is_sent_once_the_waiting_time_is_used_up(pool: PgPool) {
        let candidates = pairs(&pool, LLM_BATCH_SIZE + 1).await;
        let llm = Script {
            limited: usize::MAX,
            ..Script::default()
        };
        let budget = waits(59, || Box::pin(std::future::ready(())));
        let outcome = classify_and_submit(&pool, &llm, &budget, None, &candidates)
            .await
            .unwrap();
        assert_eq!((outcome.failed_batches, outcome.discovered), (2, 0));
        assert!(!outcome.is_complete());
        assert_eq!(llm.prompts.lock().unwrap().len(), 1);
    }

    /// Of two pairs one is retired during the wait: the prompt after it holds the
    /// other alone, and the answer about "pair 0" is about that one.
    #[sqlx::test(migrations = "../../migrations")]
    async fn a_claim_retired_during_the_wait_is_not_sent_again(pool: PgPool) {
        let candidates = pairs(&pool, 2).await;
        let (server, api) = api_answering(201).await;
        let (db, gone) = (pool.clone(), candidates[0].source_id);
        let budget = waits(600, move || {
            let db = db.clone();
            Box::pin(async move { retire(&db, gone).await })
        });
        let llm = Script {
            limited: 1,
            ..Script::default()
        };
        let outcome = classify_and_submit(&pool, &llm, &budget, Some(&api), &candidates)
            .await
            .unwrap();
        assert_eq!((outcome.submitted, outcome.failed), (1, 0));
        let prompts = llm.prompts.lock().unwrap().clone();
        assert!(prompts[0].contains("left 0") && !prompts[1].contains("left 0"));
        let sent = server.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&sent[0].body).unwrap();
        assert_eq!(body["source_id"], candidates[1].source_id.to_string());
    }

    #[sqlx::test(migrations = "../../migrations")]
    async fn a_claim_retired_during_the_call_gets_no_edge(pool: PgPool) {
        let candidates = pairs(&pool, 1).await;
        let (server, api) = api_answering(201).await;
        let llm = Script {
            changes: Some((pool.clone(), candidates[0].target_id, Change::Retire)),
            ..Script::default()
        };
        let budget = RateLimitBudget::default();
        let outcome = classify_and_submit(&pool, &llm, &budget, Some(&api), &candidates)
            .await
            .unwrap();
        assert_eq!(outcome, Outcome::default());
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    /// 11 minutes are more than a token of 15 minutes leaves for waiting.
    #[tokio::test(start_paused = true)]
    async fn a_wait_ends_before_the_token_does() {
        let api = EdgeApi {
            client: reqwest::Client::new(),
            endpoint: String::new(),
            token: "of unknown age".into(),
        };
        assert!(!rate_limit_budget(Some(&api)).wait(11 * 60).await);
        assert!(rate_limit_budget(None).wait(11 * 60).await);
    }
}
