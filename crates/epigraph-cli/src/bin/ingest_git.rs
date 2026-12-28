//! Git History Ingestion CLI
//!
//! Parses EpiGraph's own git log (which follows the Epistemic Commit Protocol)
//! and submits each commit as a signed Epistemic Packet to the EpiGraph API.
//!
//! # Usage
//!
//! ```bash
//! cargo run --bin ingest_git -- \
//!   --repo /workspaces/EpiGraphV2 \
//!   --endpoint http://localhost:8080 \
//!   --agent-key generate \
//!   --dry-run \
//!   --since "2026-01-01" \
//!   --limit 50
//! ```
//!
//! # Mapping
//!
//! | Git Concept          | EpiGraph Primitive |
//! |----------------------|--------------------|
//! | Commit claim line    | Claim              |
//! | Evidence: bullets    | Evidence (Digital) |
//! | Reasoning: section   | ReasoningTrace     |
//! | Verification: bullets| Evidence (Digital) |
//! | Author email         | Agent (an outside contributor's: a property, in PR mode) |
//! | Commit hash          | Content hash       |
//! | `Refs:` line         | `cites` edge from the commit's claim to each claim it names |

use async_trait::async_trait;
use epigraph_cli::text::prefix_on_char_boundary;
use epigraph_crypto::{AgentSigner, ContentHasher, SignedEntity};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::process::Command;
use uuid::Uuid;

// =============================================================================
// CLI ARGUMENTS
// =============================================================================

struct Args {
    /// Path to git repository
    repo: PathBuf,
    /// API endpoint base URL
    endpoint: String,
    /// Agent private key (base64-encoded 32 bytes), or "generate"
    agent_key: String,
    /// Dry run mode — parse and display without submitting
    dry_run: bool,
    /// Only process commits after this date (YYYY-MM-DD)
    since: Option<String>,
    /// Maximum number of commits to process
    limit: Option<usize>,
    /// Enricher mode: noop (default) or llm
    enricher: EnricherMode,
    /// Bearer token for agent registration (required for /agents endpoint)
    token: Option<String>,
    /// PR-hierarchical ingestion mode (repo → PR → commit hierarchy)
    pr_mode: bool,
    /// Repository slug `owner/name` (PR mode)
    repo_slug: Option<String>,
    /// Pull-request number (PR mode)
    pr_number: Option<u64>,
    /// Pull-request title (PR mode)
    pr_title: Option<String>,
    /// Pull-request body / description (PR mode)
    pr_body: Option<String>,
    /// Merge commit SHA of the PR (PR mode)
    merge_sha: Option<String>,
    /// ISO-8601 merge timestamp (PR mode)
    merged_at: Option<String>,
    /// GitHub login of the PR author (PR mode)
    pr_author: Option<String>,
    /// Git revision range `A..B` for the PR's commits (PR mode)
    rev_range: Option<String>,
    /// Explicit orchestrator agent id, overriding trailer/env resolution (PR mode)
    orchestrator_id: Option<Uuid>,
    /// File holding the host secret that keys the author and repo-root agent
    /// keys (`--author-key-file`, else `EPIGRAPH_GIT_AUTHOR_KEY_FILE`)
    author_key_file: Option<PathBuf>,
    /// File holding the orchestrator agent's own Ed25519 seed, which signs the
    /// PR node (`--orchestrator-key-file`, else `EPIGRAPH_ORCHESTRATOR_KEY_FILE`)
    orchestrator_key_file: Option<PathBuf>,
    /// The claims an operator confirms as those of commits (`--commit-claim`)
    commit_claims: Vec<(String, Uuid)>,
    /// The commits whose confirmed claim may have another text than the commit
    /// (`--commit-claim-differs`)
    commit_claims_differ: Vec<String>,
}

impl Args {
    fn parse() -> Result<Self, String> {
        let args: Vec<String> = std::env::args().collect();

        let mut repo = PathBuf::from(".");
        let mut endpoint = "http://localhost:8080".to_string();
        let mut agent_key = "generate".to_string();
        let mut dry_run = false;
        let mut commit_claims = Vec::new();
        let mut commit_claims_differ = Vec::new();
        let mut since = None;
        let mut limit = None;
        let mut enricher = EnricherMode::Noop;
        let mut token = None;
        let mut pr_mode = false;
        let mut repo_slug = None;
        let mut pr_number = None;
        let mut pr_title = None;
        let mut pr_body = None;
        let mut merge_sha = None;
        let mut merged_at = None;
        let mut pr_author = None;
        let mut rev_range = None;
        let mut orchestrator_id = None;
        let mut author_key_file = None;
        let mut orchestrator_key_file = None;

        let mut i = 1;
        while i < args.len() {
            match args[i].as_str() {
                "--repo" | "-r" => {
                    i += 1;
                    repo = PathBuf::from(args.get(i).ok_or("--repo requires a path argument")?);
                }
                "--endpoint" | "-e" => {
                    i += 1;
                    endpoint = args
                        .get(i)
                        .ok_or("--endpoint requires a URL argument")?
                        .clone();
                }
                "--agent-key" | "-k" => {
                    i += 1;
                    agent_key = args
                        .get(i)
                        .ok_or("--agent-key requires a base64 key or 'generate'")?
                        .clone();
                }
                "--dry-run" | "-n" => {
                    dry_run = true;
                }
                "--since" | "-s" => {
                    i += 1;
                    since = Some(
                        args.get(i)
                            .ok_or("--since requires a date argument (YYYY-MM-DD)")?
                            .clone(),
                    );
                }
                "--limit" | "-l" => {
                    i += 1;
                    let val = args.get(i).ok_or("--limit requires a number")?;
                    limit = Some(
                        val.parse::<usize>()
                            .map_err(|_| format!("--limit must be a number, got: {val}"))?,
                    );
                }
                "--enricher" => {
                    i += 1;
                    let val = args
                        .get(i)
                        .ok_or("--enricher requires a mode: noop or llm")?;
                    enricher = EnricherMode::from_str(val)?;
                }
                "--embed" => {
                    // The server's PUT /api/v1/{claims,evidence}/:id/embedding
                    // routes are gone (backlog 9bef22f3): any bearer could
                    // overwrite any row's vector from caller-supplied text.
                    return Err(
                        "--embed was removed: the server embeds each claim when the \
                                packet is submitted, and `epigraph-cli reembed` backfills \
                                claim and evidence vectors"
                            .into(),
                    );
                }
                "--token" | "-t" => {
                    i += 1;
                    token = Some(
                        args.get(i)
                            .ok_or("--token requires a bearer token argument")?
                            .clone(),
                    );
                }
                "--pr-ingest" => {
                    pr_mode = true;
                }
                "--repo-slug" => {
                    i += 1;
                    repo_slug = Some(
                        args.get(i)
                            .ok_or("--repo-slug requires an owner/name argument")?
                            .clone(),
                    );
                }
                "--pr-number" => {
                    i += 1;
                    let val = args.get(i).ok_or("--pr-number requires a number")?;
                    pr_number = Some(
                        val.parse::<u64>()
                            .map_err(|_| format!("--pr-number must be a number, got: {val}"))?,
                    );
                }
                "--pr-title" => {
                    i += 1;
                    pr_title = Some(
                        args.get(i)
                            .ok_or("--pr-title requires a string argument")?
                            .clone(),
                    );
                }
                "--pr-body" => {
                    i += 1;
                    pr_body = Some(
                        args.get(i)
                            .ok_or("--pr-body requires a string argument")?
                            .clone(),
                    );
                }
                "--merge-sha" => {
                    i += 1;
                    merge_sha = Some(
                        args.get(i)
                            .ok_or("--merge-sha requires a SHA argument")?
                            .clone(),
                    );
                }
                "--merged-at" => {
                    i += 1;
                    merged_at = Some(
                        args.get(i)
                            .ok_or("--merged-at requires an ISO-8601 timestamp argument")?
                            .clone(),
                    );
                }
                "--pr-author" => {
                    i += 1;
                    pr_author = Some(
                        args.get(i)
                            .ok_or("--pr-author requires a login argument")?
                            .clone(),
                    );
                }
                "--rev-range" => {
                    i += 1;
                    rev_range = Some(
                        args.get(i)
                            .ok_or("--rev-range requires an A..B revision range")?
                            .clone(),
                    );
                }
                "--orchestrator-id" => {
                    i += 1;
                    let val = args.get(i).ok_or("--orchestrator-id requires a UUID")?;
                    orchestrator_id =
                        Some(val.parse::<Uuid>().map_err(|_| {
                            format!("--orchestrator-id must be a UUID, got: {val}")
                        })?);
                }
                "--author-key-file" => {
                    i += 1;
                    author_key_file = Some(PathBuf::from(
                        args.get(i)
                            .ok_or("--author-key-file requires a path argument")?,
                    ));
                }
                "--orchestrator-key-file" => {
                    i += 1;
                    orchestrator_key_file = Some(PathBuf::from(
                        args.get(i)
                            .ok_or("--orchestrator-key-file requires a path argument")?,
                    ));
                }
                "--commit-claim" => {
                    i += 1;
                    let (sha, claim) = parse_commit_claim(
                        args.get(i)
                            .ok_or("--commit-claim requires <sha>=<claim UUID>")?,
                    )?;
                    // A refusal lists every claim that names a commit: passing
                    // the whole list back must not settle it by its order.
                    if let Some((_, other)) = commit_claims
                        .iter()
                        .find(|(named, other)| *named == sha && *other != claim)
                    {
                        return Err(format!(
                            "--commit-claim gives commit {sha} two claims, {other} and {claim}: \
                             a commit keeps one, so read both and confirm one"
                        ));
                    }
                    commit_claims.push((sha, claim));
                }
                "--commit-claim-differs" => {
                    i += 1;
                    let sha = args
                        .get(i)
                        .ok_or("--commit-claim-differs requires a commit sha")?;
                    commit_claims_differ.push(full_commit_sha(sha).ok_or_else(|| {
                        format!("--commit-claim-differs must be a full commit sha, got: {sha}")
                    })?);
                }
                "--help" | "-h" => {
                    return Err(USAGE.to_string());
                }
                other => {
                    return Err(format!("Unknown argument: {other}\n{USAGE}"));
                }
            }
            i += 1;
        }

        let token = token_or_env(token, std::env::var("EPIGRAPH_TOKEN").ok());
        let author_key_file = author_key_file.or_else(|| {
            std::env::var_os("EPIGRAPH_GIT_AUTHOR_KEY_FILE")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        });
        let orchestrator_key_file = orchestrator_key_file.or_else(|| {
            std::env::var_os("EPIGRAPH_ORCHESTRATOR_KEY_FILE")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        });

        Ok(Self {
            repo,
            endpoint,
            agent_key,
            dry_run,
            since,
            limit,
            enricher,
            token,
            pr_mode,
            repo_slug,
            pr_number,
            pr_title,
            pr_body,
            merge_sha,
            merged_at,
            pr_author,
            rev_range,
            orchestrator_id,
            author_key_file,
            orchestrator_key_file,
            commit_claims,
            commit_claims_differ,
        })
    }
}

/// The Bearer token: `--token` when given, else a non-empty `EPIGRAPH_TOKEN`.
/// The variable keeps the token off the command line (and out of
/// `/proc/<pid>/cmdline`), which is how the reconciler hands it over.
fn token_or_env(flag: Option<String>, env: Option<String>) -> Option<String> {
    flag.or_else(|| env.map(|t| t.trim().to_string()).filter(|t| !t.is_empty()))
}

const USAGE: &str = "\
Usage: ingest_git [OPTIONS]

Options:
  -r, --repo <PATH>      Path to git repository [default: .]
  -e, --endpoint <URL>    API endpoint [default: http://localhost:8080]
  -k, --agent-key <KEY>   Base64-encoded 32-byte agent key, 'generate', or 'per-author' [default: generate]
                          A live per-author run asks the server about every
                          git author first and writes nothing if it would
                          refuse one
  -n, --dry-run           Parse and display without submitting
  -s, --since <DATE>      Only process commits after this date (YYYY-MM-DD)
  -l, --limit <N>         Maximum number of commits to process
      --enricher <MODE>   Enrichment mode: noop (default) or llm
  -t, --token <TOKEN>     Bearer token [default: $EPIGRAPH_TOKEN]
      --author-key-file <PATH>  File holding the 32-byte host secret (64 hex
                              characters) that keys every author and repo-root
                              agent key; required for a live --pr-ingest or
                              per-author run [default: $EPIGRAPH_GIT_AUTHOR_KEY_FILE]
  -h, --help              Show this help message

PR-hierarchical mode (build a repo -> PR -> commit claim hierarchy; a commit by
an author with no linked agent is credited to the repository's system agent,
with the git author as a property; --dry-run with the author key file prints
each author's public key):
      --pr-ingest             Enable PR-hierarchical ingestion mode
      --repo-slug <OWNER/NAME>  Repository slug (e.g. epigraph-io/epigraph)
      --pr-number <N>         Pull-request number
      --pr-title <TITLE>      Pull-request title
      --pr-body <BODY>        Pull-request body / description
      --merge-sha <SHA>       Merge commit SHA
      --merged-at <ISO8601>   Merge timestamp (ISO-8601)
      --pr-author <LOGIN>     GitHub login of the PR author
      --rev-range <A..B>      Git revision range covering the PR's commits
      --orchestrator-id <UUID>  Explicit orchestrator agent id (overrides the
                              Epigraph-Orchestrator-Id trailer and
                              $EPIGRAPH_DEFAULT_ORCHESTRATOR_ID)
      --orchestrator-key-file <PATH>  File holding the orchestrator agent's
                              Ed25519 seed (64 hex characters); signs the PR
                              node when the PR's orchestrator is that agent,
                              as EPIGRAPH_REQUIRE_SIGNATURES needs. Without
                              it the PR node is unsigned
                              [default: $EPIGRAPH_ORCHESTRATOR_KEY_FILE]
      --commit-claim <SHA>=<CLAIM>  Take this claim for the commit, after a run
                              was refused because it names the commit; read the
                              claim first, never script this (repeatable)
      --commit-claim-differs <SHA>  With --commit-claim for the same commit: the
                              claim is the commit's although its text is not
                              (repeatable)";

// =============================================================================
// COMMIT TYPES & PARSING
// =============================================================================

/// Commit types from the Epistemic Commit Protocol
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommitType {
    Feat,
    Fix,
    Refactor,
    Security,
    Test,
    Perf,
    Docs,
    Chore,
    /// Formatting only (rustfmt, whitespace): a one-line body, no sections.
    Style,
    Unknown,
}

impl CommitType {
    fn from_str(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "feat" => Self::Feat,
            "fix" => Self::Fix,
            "refactor" => Self::Refactor,
            "security" => Self::Security,
            "test" => Self::Test,
            "perf" => Self::Perf,
            "docs" => Self::Docs,
            "chore" => Self::Chore,
            "style" => Self::Style,
            _ => Self::Unknown,
        }
    }

    /// Map commit type to API methodology string
    fn methodology(&self) -> &'static str {
        match self {
            Self::Feat => "extraction",
            Self::Fix | Self::Refactor | Self::Security => "deductive",
            Self::Test | Self::Perf => "instrumental",
            Self::Docs | Self::Style | Self::Chore | Self::Unknown => "heuristic",
        }
    }

    /// Initial truth value based on commit type and whether verification exists
    fn initial_truth(&self, has_verification: bool) -> f64 {
        match self {
            Self::Feat => {
                if has_verification {
                    0.6
                } else {
                    0.4
                }
            }
            Self::Fix | Self::Security => 0.7,
            Self::Test => 0.8,
            Self::Refactor => 0.5,
            Self::Docs | Self::Style => 0.4,
            Self::Chore => 0.3,
            Self::Perf => {
                if has_verification {
                    0.6
                } else {
                    0.4
                }
            }
            Self::Unknown => 0.2,
        }
    }
}

impl std::fmt::Display for CommitType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Feat => "feat",
            Self::Fix => "fix",
            Self::Refactor => "refactor",
            Self::Security => "security",
            Self::Test => "test",
            Self::Perf => "perf",
            Self::Docs => "docs",
            Self::Chore => "chore",
            Self::Style => "style",
            Self::Unknown => "unknown",
        };
        write!(f, "{s}")
    }
}

/// A parsed git commit following the Epistemic Commit Protocol
#[derive(Debug, Clone)]
#[allow(dead_code)]
struct ParsedCommit {
    hash: String,
    author_name: String,
    author_email: String,
    date: String,
    commit_type: CommitType,
    scope: String,
    claim_text: String,
    evidence: Vec<String>,
    reasoning: Vec<String>,
    verification: Vec<String>,
    parent_hashes: Vec<String>,
    files_changed: Vec<String>,
    /// The message's trailer block (`Key: value` lines), e.g.
    /// `Epigraph-Orchestrator-Id: <uuid>`; never part of a section. Also every
    /// `Refs:` line outside that block ([`commit_trailers`]).
    trailers: Vec<String>,
}

// =============================================================================
// COMMIT ENRICHMENT
// =============================================================================

/// A semantic edge between two commits discovered by enrichment
#[derive(Debug, Clone)]
#[allow(dead_code)]
struct SemanticEdge {
    /// Git hash of the target commit
    target_hash: String,
    /// Relationship type: supports, refutes, elaborates, specializes, generalizes, challenges
    relationship: String,
    /// Strength of the relationship [0.0, 1.0]
    strength: f64,
    /// LLM explanation for why this edge exists
    rationale: String,
}

impl SemanticEdge {
    #[cfg(test)]
    fn new(
        target_hash: String,
        relationship: String,
        strength: f64,
        rationale: String,
    ) -> Result<Self, String> {
        if !(0.0..=1.0).contains(&strength) {
            return Err(format!(
                "SemanticEdge strength must be in [0.0, 1.0], got: {strength}"
            ));
        }
        Ok(Self {
            target_hash,
            relationship,
            strength,
            rationale,
        })
    }
}

/// An additional implicit claim extracted from diff context by LLM enrichment
#[derive(Debug, Clone)]
#[allow(dead_code)]
struct ImplicitClaim {
    content: String,
    evidence_text: String,
    confidence: f64,
}

/// Additional data produced by LLM enrichment for a single commit
#[derive(Debug, Clone, Default)]
#[allow(dead_code)]
struct EnrichedData {
    /// Semantic edges to other commits (by git hash)
    semantic_edges: Vec<SemanticEdge>,
    /// Adjusted confidence (if LLM assessment differs from heuristic).
    /// Must be <= the parser's heuristic confidence (LLM can only lower, not raise).
    adjusted_confidence: Option<f64>,
    /// Real embedding vector for the claim content
    embedding: Option<Vec<f32>>,
    /// Additional implicit claims extracted from diff context
    implicit_claims: Vec<ImplicitClaim>,
}

/// Abstraction for commit enrichment strategies.
/// The enricher processes parsed commits and produces additional semantic data.
#[allow(clippy::double_must_use)] // async_trait's generated #[must_use] on an already-must-use boxed future
#[async_trait]
#[allow(dead_code)]
trait CommitEnricher: Send + Sync {
    /// Enrich a batch of parsed commits with semantic analysis.
    /// Receives the full batch so cross-commit relationships can be detected.
    async fn enrich(&self, commits: &[ParsedCommit]) -> Result<Vec<EnrichedData>, String>;

    /// Generate embedding for a single text string
    async fn embed(&self, text: &str) -> Result<Option<Vec<f32>>, String>;

    /// Name of this enricher (for logging/audit)
    fn name(&self) -> &str;
}

/// Deterministic passthrough enricher — returns empty EnrichedData for every commit.
/// This preserves the existing behavior exactly.
struct NoopEnricher;

#[async_trait]
impl CommitEnricher for NoopEnricher {
    async fn enrich(&self, commits: &[ParsedCommit]) -> Result<Vec<EnrichedData>, String> {
        Ok(vec![EnrichedData::default(); commits.len()])
    }

    async fn embed(&self, _text: &str) -> Result<Option<Vec<f32>>, String> {
        Ok(None)
    }

    fn name(&self) -> &str {
        "noop"
    }
}

/// LLM-based enricher that uses sliding windows to extract cross-commit relationships.
///
/// Processes commits in windows of `window_size` with `overlap` overlapping commits
/// between consecutive windows, so that relationships spanning window boundaries
/// are still detected.
struct LlmEnricher {
    client: std::sync::Arc<dyn epigraph_cli::enrichment::llm_client::LlmProvider>,
    window_size: usize,
    overlap: usize,
}

impl LlmEnricher {
    fn new(client: std::sync::Arc<dyn epigraph_cli::enrichment::llm_client::LlmProvider>) -> Self {
        let window_size = std::env::var("ENRICHMENT_WINDOW_SIZE")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(20);
        let overlap = std::env::var("ENRICHMENT_WINDOW_OVERLAP")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(5);

        Self {
            client,
            window_size,
            overlap,
        }
    }

    #[cfg(test)]
    fn with_config(
        client: std::sync::Arc<dyn epigraph_cli::enrichment::llm_client::LlmProvider>,
        window_size: usize,
        overlap: usize,
    ) -> Self {
        Self {
            client,
            window_size,
            overlap,
        }
    }

    /// Process a single window of commits and extract relationships
    async fn process_window(
        &self,
        commits: &[ParsedCommit],
    ) -> Result<Vec<epigraph_cli::enrichment::prompts::ExtractedRelationship>, String> {
        use epigraph_cli::enrichment::prompts;

        if commits.is_empty() {
            return Ok(Vec::new());
        }

        // Format commits for the prompt
        let descriptions: Vec<String> = commits
            .iter()
            .enumerate()
            .map(|(i, c)| {
                prompts::format_commit_for_prompt(
                    i,
                    &c.commit_type.to_string(),
                    &c.scope,
                    &c.claim_text,
                    &c.evidence,
                    &c.reasoning,
                )
            })
            .collect();

        let prompt = prompts::build_relationship_prompt(&descriptions);

        // Call LLM
        let response = self
            .client
            .complete_json(&prompt)
            .await
            .map_err(|e| format!("LLM enrichment failed: {e}"))?;

        // Parse response as Vec<ExtractedRelationship>
        let relationships: Vec<prompts::ExtractedRelationship> =
            epigraph_cli::enrichment::llm_client::typed_answer(response)
                .map_err(|e| format!("Failed to parse LLM relationship response: {e}"))?;

        // Validate and filter
        Ok(prompts::validate_relationships(
            relationships,
            commits.len(),
        ))
    }
}

#[async_trait]
impl CommitEnricher for LlmEnricher {
    async fn enrich(&self, commits: &[ParsedCommit]) -> Result<Vec<EnrichedData>, String> {
        if commits.is_empty() {
            return Ok(Vec::new());
        }

        // Initialize enrichment data for all commits
        let mut enrichments: Vec<EnrichedData> = vec![EnrichedData::default(); commits.len()];

        // Process commits in sliding windows
        let step = if self.window_size > self.overlap {
            self.window_size - self.overlap
        } else {
            1
        };

        let mut window_start = 0;
        while window_start < commits.len() {
            let window_end = (window_start + self.window_size).min(commits.len());
            let window = &commits[window_start..window_end];

            match self.process_window(window).await {
                Ok(relationships) => {
                    for rel in relationships {
                        // Map window-local indices to global indices
                        let global_source = window_start + rel.source_index;
                        let global_target = window_start + rel.target_index;

                        if global_source < commits.len() && global_target < commits.len() {
                            enrichments[global_source]
                                .semantic_edges
                                .push(SemanticEdge {
                                    target_hash: commits[global_target].hash.clone(),
                                    relationship: rel.relationship.clone(),
                                    strength: rel.strength,
                                    rationale: rel.rationale.clone(),
                                });
                        }
                    }
                }
                Err(e) => {
                    // Log but don't fail the entire enrichment
                    eprintln!(
                        "Warning: LLM enrichment failed for window [{window_start}..{window_end}]: {e}"
                    );
                }
            }

            window_start += step;
        }

        Ok(enrichments)
    }

    async fn embed(&self, _text: &str) -> Result<Option<Vec<f32>>, String> {
        // Embedding will be implemented in Phase 2
        Ok(None)
    }

    fn name(&self) -> &str {
        self.client.model_name()
    }
}

/// The model client of an enriching run. It waits out rate limits, but not beyond
/// the end of the token the commits are then submitted with.
fn enrichment_client(
    provider: &str,
    args: &Args,
) -> Result<
    std::sync::Arc<dyn epigraph_cli::enrichment::llm_client::LlmProvider>,
    epigraph_cli::enrichment::llm_client::LlmError,
> {
    use epigraph_cli::enrichment::{api_token::ApiToken, rate_limit::create_patient_llm_client};
    let token = args.token.clone().filter(|_| !args.dry_run);
    let until = token.and_then(|token| ApiToken::fixed(token).wait_until());
    create_patient_llm_client(provider, until)
}

/// Which enricher to use (selected via CLI flag)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnricherMode {
    Noop,
    Llm,
}

impl EnricherMode {
    fn from_str(s: &str) -> Result<Self, String> {
        match s.to_lowercase().as_str() {
            "noop" => Ok(Self::Noop),
            "llm" => Ok(Self::Llm),
            other => Err(format!(
                "Unknown enricher mode: {other}. Must be 'noop' or 'llm'"
            )),
        }
    }
}

// =============================================================================
// COMMIT MESSAGE PARSING
// =============================================================================

/// The active section of a commit message being parsed
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    None,
    Evidence,
    Reasoning,
    Verification,
}

/// Parse the first line of a commit: `type(scope): claim text` or `type: claim text`
fn parse_header(line: &str) -> (CommitType, String, String) {
    // Try `type(scope): claim` first — regex-equivalent: ^(\w+)\(([^)]+)\):\s*(.+)$
    if let Some(paren_start) = line.find('(') {
        if let Some(paren_end) = line[paren_start..].find(')') {
            let paren_end = paren_start + paren_end;
            let type_str = &line[..paren_start];
            let scope = &line[paren_start + 1..paren_end];

            // Find the colon after the closing paren
            let rest = &line[paren_end + 1..];
            if let Some(colon_pos) = rest.find(':') {
                let claim = rest[colon_pos + 1..].trim();
                return (
                    CommitType::from_str(type_str),
                    scope.to_string(),
                    claim.to_string(),
                );
            }
        }
    }

    // Try `type: claim` (no scope) — regex-equivalent: ^(\w+):\s*(.+)$
    if let Some(colon_pos) = line.find(':') {
        let type_str = line[..colon_pos].trim();
        // Only match if the type part is a single word (no spaces)
        if !type_str.is_empty() && !type_str.contains(' ') {
            let ct = CommitType::from_str(type_str);
            if ct != CommitType::Unknown {
                let claim = line[colon_pos + 1..].trim();
                return (ct, String::new(), claim.to_string());
            }
        }
    }

    // Doesn't match any protocol format
    (CommitType::Unknown, String::new(), line.to_string())
}

/// Detect which section header a line represents
fn detect_section(line: &str) -> Option<Section> {
    let trimmed = line.trim();
    // Match both **Evidence:** and Evidence: formats
    let normalized = trimmed.trim_start_matches("**").trim_end_matches("**");
    let normalized = normalized.trim_end_matches(':').trim();

    match normalized.to_lowercase().as_str() {
        "evidence" => Some(Section::Evidence),
        "reasoning" => Some(Section::Reasoning),
        "verification" => Some(Section::Verification),
        _ => None,
    }
}

/// Single-word keys that are trailers by convention. Any other trailer key
/// must be hyphenated (`Co-Authored-By`, `Signed-off-by`, `Claude-Session`,
/// `Epigraph-Orchestrator-Id`), so a closing one-line paragraph such as
/// `Verification: cargo test passes` or `Note: see #12` stays message text.
const SINGLE_WORD_TRAILER_KEYS: &[&str] = &[
    "Fixes",
    "Closes",
    "Resolves",
    "Refs",
    "References",
    "Cc",
    "Link",
    "Bug",
];

/// Is `line` a git trailer line (`Key: value`, the key one token of letters,
/// digits and `-`, hyphenated or a conventional single-word key)? Section
/// headers (`Verification:`) carry no value and are not trailers; neither is a
/// bullet (`- cargo test: ok`), whose key holds a space or starts with a marker.
fn is_trailer_line(line: &str) -> bool {
    let Some((key, value)) = line.split_once(':') else {
        return false;
    };
    !key.is_empty()
        && key.starts_with(|c: char| c.is_ascii_alphanumeric())
        && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        && (key.contains('-')
            || SINGLE_WORD_TRAILER_KEYS
                .iter()
                .any(|k| k.eq_ignore_ascii_case(key)))
        && value.starts_with(char::is_whitespace)
        && !value.trim().is_empty()
}

/// Split a commit message into its body and its trailer block, as git does:
/// the trailer block is the LAST paragraph (after the last blank line), and only
/// when every line of it is a trailer line and it is not the header paragraph.
/// `Co-Authored-By:`, `Claude-Session:` and `Epigraph-Orchestrator-Id:` live
/// there, so they are kept out of the Evidence/Reasoning/Verification sections
/// and handed to the trailer readers instead.
fn split_trailers(message: &str) -> (String, Vec<String>) {
    let lines: Vec<&str> = message.trim_end().lines().collect();
    let Some(last_blank) = lines.iter().rposition(|l| l.trim().is_empty()) else {
        return (message.trim_end().to_string(), Vec::new());
    };
    let block = &lines[last_blank + 1..];
    let first_content = lines.iter().position(|l| !l.trim().is_empty());
    if block.is_empty()
        || first_content.is_some_and(|i| i > last_blank)
        || !block.iter().all(|l| is_trailer_line(l.trim()))
    {
        return (message.trim_end().to_string(), Vec::new());
    }
    let body = lines[..last_blank].join("\n").trim_end().to_string();
    let trailers = block.iter().map(|l| l.trim().to_string()).collect();
    (body, trailers)
}

/// The value of a `Refs:` line, the key in any case and at the start of the
/// line, as the commit lint reads one (`REFS_RE` in commit-message-lint.py).
fn refs_value(line: &str) -> Option<&str> {
    let (key, value) = line.split_once(':')?;
    key.eq_ignore_ascii_case("Refs").then_some(value)
}

/// The trailer block of `message`, and after it the `Refs:` lines that stand
/// elsewhere in the message: most commits put theirs in a paragraph of its own
/// above the block, and the commit lint accepts it anywhere.
fn commit_trailers(message: &str) -> Vec<String> {
    let (body, mut trailers) = split_trailers(message);
    trailers.extend(
        body.lines()
            .filter(|l| refs_value(l).is_some())
            .map(|l| l.trim_end().to_string()),
    );
    trailers
}

/// Strip a list marker (`- `, `* `, `+ `, `1. `, `1) `) from a trimmed line.
/// Returns `None` when the line does not start a list item.
fn strip_bullet(trimmed: &str) -> Option<&str> {
    for m in ["- ", "* ", "+ "] {
        if let Some(rest) = trimmed.strip_prefix(m) {
            return Some(rest.trim_start());
        }
    }
    let digits = trimmed.chars().take_while(char::is_ascii_digit).count();
    if digits > 0 {
        let rest = &trimmed[digits..];
        if let Some(r) = rest.strip_prefix(". ").or_else(|| rest.strip_prefix(") ")) {
            return Some(r.trim_start());
        }
    }
    None
}

/// Parse a raw commit message into structured form.
///
/// Each list item under a section is one entry: a line that starts with a list
/// marker opens an item, and a following line with no blank line between (a
/// wrapped bullet) continues it. The trailer block (`split_trailers`) is not part
/// of any section.
fn parse_commit_message(
    message: &str,
) -> (
    CommitType,
    String,
    String,
    Vec<String>,
    Vec<String>,
    Vec<String>,
) {
    let (body, _trailers) = split_trailers(message);
    let mut lines = body.lines();

    // First line is the header
    let first_line = lines.next().unwrap_or("");
    let (commit_type, scope, claim_text) = parse_header(first_line);

    let mut evidence: Vec<String> = Vec::new();
    let mut reasoning: Vec<String> = Vec::new();
    let mut verification: Vec<String> = Vec::new();
    let mut current_section = Section::None;
    // Whether the previous line belonged to an item that a wrapped line extends.
    let mut item_open = false;

    for line in lines {
        let trimmed = line.trim();

        // Check for section header
        if let Some(section) = detect_section(trimmed) {
            current_section = section;
            item_open = false;
            continue;
        }

        // A blank line closes the open item.
        if trimmed.is_empty() {
            item_open = false;
            continue;
        }

        let items = match current_section {
            Section::Evidence => &mut evidence,
            Section::Reasoning => &mut reasoning,
            Section::Verification => &mut verification,
            Section::None => continue, // Skip lines outside sections
        };

        match (strip_bullet(trimmed), items.last_mut()) {
            (None, Some(last)) if item_open => {
                last.push(' ');
                last.push_str(trimmed);
            }
            (bullet, _) => items.push(bullet.unwrap_or(trimmed).to_string()),
        }
        item_open = true;
    }

    (
        commit_type,
        scope,
        claim_text,
        evidence,
        reasoning,
        verification,
    )
}

// Record separator for git log output (ASCII RS character)
const RECORD_SEP: &str = "\x1e";
const FIELD_SEP: &str = "\x1f";

/// Hash, author name, author email, date, parent hashes and message, each
/// closed by [`FIELD_SEP`]; what follows the last one is the `--name-only`
/// file list. The list has to be marked off: a commit without one (a merge, an
/// empty commit) would otherwise lose its last paragraph to it.
fn git_log_format() -> String {
    format!(
        "{RECORD_SEP}%H{FIELD_SEP}%an{FIELD_SEP}%ae{FIELD_SEP}%aI{FIELD_SEP}%P{FIELD_SEP}\
         %B{FIELD_SEP}"
    )
}

/// Run `git log` and parse the output into ParsedCommits
fn parse_git_log(
    repo: &std::path::Path,
    since: Option<&str>,
    limit: Option<usize>,
) -> Result<Vec<ParsedCommit>, String> {
    let format = git_log_format();

    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(repo)
        .arg("log")
        .arg(format!("--format={format}"))
        .arg("--name-only"); // List changed files

    if let Some(since) = since {
        cmd.arg(format!("--since={since}"));
    }

    if let Some(limit) = limit {
        cmd.arg(format!("-n{limit}"));
    }

    let output = cmd
        .output()
        .map_err(|e| format!("Failed to run git log: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("git log failed: {stderr}"));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_git_log_output(&stdout)
}

/// Run `git log <rev_range> --no-merges` and parse the output into ParsedCommits.
///
/// PR mode supplies an explicit revision range (e.g. `base..head`) instead of a
/// `--since` date so exactly the PR's own commits are ingested. `--no-merges`
/// keeps merge commits out of the claim hierarchy (design §4.2: only real work
/// commits become claims). Reuses the same format string and `parse_git_log_output`
/// as `parse_git_log` so both paths produce identical `ParsedCommit`s.
#[allow(dead_code)]
fn parse_git_log_range(
    repo: &std::path::Path,
    rev_range: &str,
) -> Result<Vec<ParsedCommit>, String> {
    let format = git_log_format();

    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .arg("log")
        .arg(format!("--format={format}"))
        .arg("--name-only")
        .arg("--no-merges")
        .arg(rev_range)
        .output()
        .map_err(|e| format!("Failed to run git log: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("git log {rev_range} failed: {stderr}"));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_git_log_output(&stdout)
}

/// Parse the raw git log output string into ParsedCommits
fn parse_git_log_output(output: &str) -> Result<Vec<ParsedCommit>, String> {
    let mut commits = Vec::new();

    // Split by record separator, skip the first empty entry
    for record in output.split(RECORD_SEP) {
        let record = record.trim();
        if record.is_empty() {
            continue;
        }

        // Split into fields
        let fields: Vec<&str> = record.splitn(6, FIELD_SEP).collect();
        if fields.len() < 6 {
            continue; // Malformed record
        }

        let hash = fields[0].trim().to_string();
        let author_name = fields[1].trim().to_string();
        let author_email = fields[2].trim().to_string();
        let date = fields[3].trim().to_string();
        let parent_str = fields[4].trim();
        // From the right: a message may hold the separator, a file name (which
        // git quotes) may not.
        let Some((message, files_str)) = fields[5].rsplit_once(FIELD_SEP) else {
            continue; // Malformed record
        };
        let message = message.trim();

        let parent_hashes: Vec<String> = if parent_str.is_empty() {
            Vec::new()
        } else {
            parent_str.split_whitespace().map(String::from).collect()
        };

        let files_changed: Vec<String> = files_str
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();

        let (commit_type, scope, claim_text, evidence, reasoning, verification) =
            parse_commit_message(message);
        let trailers = commit_trailers(message);

        commits.push(ParsedCommit {
            hash,
            author_name,
            author_email,
            date,
            commit_type,
            scope,
            claim_text,
            evidence,
            reasoning,
            verification,
            parent_hashes,
            files_changed,
            trailers,
        });
    }

    // Reverse so oldest commits come first (chronological order)
    commits.reverse();
    Ok(commits)
}

// =============================================================================
// API SUBMISSION TYPES (mirrors submit.rs)
// =============================================================================

#[derive(Debug, Serialize)]
struct EpistemicPacket {
    claim: ClaimSubmission,
    evidence: Vec<EvidenceSubmission>,
    reasoning_trace: ReasoningTraceSubmission,
    signature: String,
}

/// The wire shape of the server's `routes::submit::ClaimSubmission`, field for
/// field as the server RE-serializes it, because the packet signature covers
/// the server's canonical bytes (`EpistemicPacket::signable_bytes`): an absent
/// `initial_truth` is skipped (the server refuses `null`), and `properties` /
/// `labels` are always present (`null` / `[]`), as the server writes them.
#[derive(Debug, Serialize)]
struct ClaimSubmission {
    content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    initial_truth: Option<f64>,
    agent_id: Uuid,
    idempotency_key: Option<String>,
    pub properties: Option<serde_json::Value>,
    /// Labels set on the claim AT CREATION by the server (creator-owned), so a
    /// multi-principal writer needs no ownership-gated label PATCH / claims:admin.
    /// Signed like every other claim field, so a packet is (re-)signed after
    /// its labels are set ([`labelled_and_signed`]).
    pub labels: Vec<String>,
}

/// The bytes the submit route verifies a packet signature over: the canonical
/// JSON of `(claim, evidence, reasoning_trace)`, signature excluded — the same
/// construction as the server's `EpistemicPacket::signable_bytes`.
#[derive(Serialize)]
struct PacketSignable<'a> {
    claim: &'a ClaimSubmission,
    evidence: &'a [EvidenceSubmission],
    reasoning_trace: &'a ReasoningTraceSubmission,
}

/// Sign `packet` as its claim's agent, over [`PacketSignable`]. The server
/// checks this signature (raw Ed25519 over the canonical bytes, not a
/// domain-separated entity signature) when `EPIGRAPH_REQUIRE_SIGNATURES` is on.
///
/// The canonical bytes are taken from the packet as the server will PARSE it:
/// serialized to JSON text and read back, so every float is the f64 the
/// server's parser produces from the text the request carries, not the
/// client's in-memory value (serde_json's default float parse is not
/// guaranteed to round-trip every f64).
fn sign_packet(packet: &mut EpistemicPacket, signer: &AgentSigner) {
    let wire = serde_json::to_vec(&PacketSignable {
        claim: &packet.claim,
        evidence: &packet.evidence,
        reasoning_trace: &packet.reasoning_trace,
    })
    .expect("a packet of strings, numbers and JSON values always serializes");
    let as_parsed: serde_json::Value =
        serde_json::from_slice(&wire).expect("serde_json reads back its own output");
    let canonical =
        epigraph_crypto::to_canonical_bytes(&as_parsed).expect("a JSON value always serializes");
    packet.signature = hex::encode(signer.sign(&canonical));
}

/// Set the creation labels on `packet`, then sign it when the ingester holds
/// the claim agent's key. Labels are inside the signed bytes, so signing must
/// come after they are set; a packet whose agent key the ingester does not
/// hold (`signer = None`: a PR node whose orchestrator's key this run does
/// not hold, see [`pr_node_signer`]) keeps whatever signature it carries.
fn labelled_and_signed(
    mut packet: EpistemicPacket,
    labels: &[&str],
    signer: Option<&AgentSigner>,
) -> EpistemicPacket {
    packet.claim.labels = labels.iter().map(|s| s.to_string()).collect();
    if let Some(signer) = signer {
        sign_packet(&mut packet, signer);
    }
    packet
}

#[derive(Debug, Serialize)]
struct EvidenceSubmission {
    content_hash: String,
    evidence_type: EvidenceTypeSubmission,
    raw_content: Option<String>,
    signature: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum EvidenceTypeSubmission {
    Document {
        source_url: Option<String>,
        mime_type: String,
    },
}

#[derive(Debug, Serialize)]
struct ReasoningTraceSubmission {
    methodology: String,
    inputs: Vec<TraceInputSubmission>,
    confidence: f64,
    explanation: String,
    signature: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum TraceInputSubmission {
    Evidence { index: usize },
}

#[derive(Debug, Deserialize)]
struct SubmitResponse {
    claim_id: Uuid,
    truth_value: f64,
    #[allow(dead_code)]
    was_duplicate: bool,
}

/// Response from POST /agents
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct AgentResponse {
    id: Uuid,
    public_key: String,
}

/// Request body for POST /agents
#[derive(Debug, Serialize)]
#[allow(dead_code)]
struct CreateAgentRequest {
    public_key: String,
    display_name: Option<String>,
}

// =============================================================================
// AGENT MANAGEMENT
// =============================================================================

/// The host secret that keys every git-author and repo-root signing key.
///
/// The key for an author is `blake3::keyed_hash(secret, "epigraph-git-author-v2:" +
/// normalized email)`. Without the secret, that key would be a function of the
/// email alone, which is public in `git log`. An agent client accepts any
/// assertion that verifies under its agent's key, so once such a key has a
/// login (servers before backlog 2f87eb08 gave every newly registered agent an
/// active client; current ones only on an admin-approved `login` request) a key
/// anyone can compute is a login anyone can use. The secret makes the key
/// stable on the host that holds it and unguessable everywhere else, the same
/// pattern as the keyed LLM-agent identity (`keypair_from_llm_agent_keyed`).
struct GitAuthorKeys {
    secret: [u8; 32],
}

/// Domain-separation prefixes for the keyed derivation. Changing one changes
/// every derived agent, so they are versioned.
const GIT_AUTHOR_KEY_CONTEXT: &str = "epigraph-git-author-v2:";
const GIT_REPO_ROOT_KEY_CONTEXT: &str = "epigraph-git-repo-root-v2";

impl GitAuthorKeys {
    /// Parse a key file: exactly 64 hex characters (32 bytes) after trimming,
    /// not all zero. `openssl rand -hex 32` makes one. The error never echoes
    /// the content.
    fn parse(text: &str) -> Result<Self, String> {
        let t = text.trim();
        let mut secret = [0u8; 32];
        if t.len() != 64 || hex::decode_to_slice(t, &mut secret).is_err() {
            return Err("the author key file must hold exactly 64 hex characters \
                        (32 bytes), e.g. from `openssl rand -hex 32`"
                .to_string());
        }
        if secret == [0u8; 32] {
            return Err("the author key file holds an all-zero key".to_string());
        }
        Ok(Self { secret })
    }

    fn load(path: &std::path::Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read author key file {}: {e}", path.display()))?;
        Self::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// A random secret for a dry run with no key file. Nothing is registered in
    /// a dry run, so the keys only need to be distinct per author within it.
    fn ephemeral() -> Self {
        use rand::RngCore;
        let mut secret = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut secret);
        Self { secret }
    }

    fn signer_for(&self, input: &str) -> AgentSigner {
        let seed = blake3::keyed_hash(&self.secret, input.as_bytes());
        AgentSigner::from_bytes(seed.as_bytes())
            .expect("32-byte blake3 hash is a valid Ed25519 seed")
    }

    /// The signer for a git author. The email is normalized (trimmed and
    /// lowercased) and the display name is not an input, so one human maps to
    /// one agent across runs and repos on this host. This is the interim
    /// author-DID scheme pending the project's real DID system (spec §6.3).
    fn author(&self, email: &str) -> AgentSigner {
        let normalized = email.trim().to_ascii_lowercase();
        self.signer_for(&format!("{GIT_AUTHOR_KEY_CONTEXT}{normalized}"))
    }

    /// The signer for the single repo-root *system* agent. Every repo-root node
    /// is authored by it, so `(content_hash, agent_id)` is constant across every
    /// PR and orchestrator and the server's find-or-create collapses it to one
    /// node. Its input is not an email, so no git author can collide with it.
    fn repo_root(&self) -> AgentSigner {
        self.signer_for(GIT_REPO_ROOT_KEY_CONTEXT)
    }
}

/// The author keys for a run that derives author keys (`--pr-ingest`, or
/// `--agent-key per-author`): the key file when one is given; with none, a live
/// run is refused before any network call and a dry run gets an ephemeral
/// secret.
fn author_keys_for_run(
    key_file: Option<&std::path::Path>,
    dry_run: bool,
) -> Result<GitAuthorKeys, String> {
    match key_file {
        Some(path) => GitAuthorKeys::load(path),
        None if dry_run => Ok(GitAuthorKeys::ephemeral()),
        None => Err(
            "a live run needs --author-key-file (or EPIGRAPH_GIT_AUTHOR_KEY_FILE): \
             without the host secret every author key is computable from the public \
             git log, so any login that key ever holds is usable by anyone"
                .to_string(),
        ),
    }
}

/// Parse an `Epigraph-Orchestrator-Id: <uuid>` trailer from a PR body or commit message.
/// Case-insensitive key match; last occurrence wins (trailers live at the bottom).
fn parse_orchestrator_trailer(text: &str) -> Option<Uuid> {
    text.lines()
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("Epigraph-Orchestrator-Id") {
                v.trim().parse::<Uuid>().ok()
            } else {
                None
            }
        })
        .next_back()
}

/// Resolve the implementing orchestrator agent id for a PR, first match wins:
/// 1) `explicit` (`--orchestrator-id`);
/// 2) an `Epigraph-Orchestrator-Id:` trailer in the PR body;
/// 3) that trailer in a commit message's trailer block, oldest commit first;
/// 4) `env_default` (`EPIGRAPH_DEFAULT_ORCHESTRATOR_ID`), a fallback only.
///
/// Returns an error if none is present (the PR claim MUST have an author), or if
/// the fallback is set but is not a UUID. The resolver only determines the id,
/// never mints one; a bogus id surfaces at submit time.
fn resolve_orchestrator_agent(
    explicit: Option<Uuid>,
    pr_body: &str,
    commits: &[ParsedCommit],
    env_default: Option<&str>,
) -> Result<Uuid, String> {
    if let Some(id) = explicit {
        return Ok(id);
    }
    if let Some(id) = parse_orchestrator_trailer(pr_body) {
        return Ok(id);
    }
    for c in commits {
        if let Some(id) = parse_orchestrator_trailer(&c.trailers.join("\n")) {
            return Ok(id);
        }
    }
    match env_default.map(str::trim).filter(|s| !s.is_empty()) {
        Some(v) => v
            .parse::<Uuid>()
            .map_err(|_| format!("EPIGRAPH_DEFAULT_ORCHESTRATOR_ID must be a UUID, got: {v}")),
        None => Err(
            "no --orchestrator-id, no Epigraph-Orchestrator-Id trailer in the PR body or a \
             commit, and EPIGRAPH_DEFAULT_ORCHESTRATOR_ID unset"
                .to_string(),
        ),
    }
}

/// The claims and pull requests a text says it resolves.
#[derive(Debug, Default, PartialEq)]
struct References {
    claim_uuids: Vec<Uuid>,
    pr_numbers: Vec<u64>,
}

/// The words that say a change settles what is named right after them.
fn is_resolving_word(word: &str) -> bool {
    matches!(
        word,
        "close"
            | "closes"
            | "closed"
            | "fix"
            | "fixes"
            | "fixed"
            | "resolve"
            | "resolves"
            | "resolved"
            | "resolves-claim"
    )
}

/// Words that turn the resolving word after them around ("does not fix #1",
/// "partly resolves #1").
fn is_cancelling_word(word: &str) -> bool {
    matches!(
        word,
        "not" | "never" | "cannot" | "without" | "partly" | "partially" | "no"
    ) || word.ends_with("n't")
        || word.ends_with("n\u{2019}t")
}

/// Words that may stand between a resolving word and a reference, or between
/// two references of one list, without ending the list.
fn is_list_filler(word: &str) -> bool {
    matches!(
        word,
        "and"
            | "&"
            | "claim"
            | "claims"
            | "backlog"
            | "item"
            | "items"
            | "issue"
            | "issues"
            | "pr"
            | "prs"
            | "bug"
            | "bugs"
    )
}

/// The claims (UUIDs) and pull requests (`#<n>`) that `text` explicitly says
/// it resolves: those listed directly after a resolving word
/// ([`is_resolving_word`]), as in `Fixes #12`, `Resolves claim <uuid>, #7 and
/// #8` or `Resolves-Claim: <uuid>`.
///
/// Any other mention ("see also #12", "follow-up to <uuid>", "not fixed here:
/// #12") names nothing resolved, because each reference found here becomes a
/// `RESOLVED_BY` edge. The rule is strict on purpose, since a missed link can
/// be added later:
///
/// - a word that is neither a reference nor a filler ([`is_list_filler`]), the
///   end of the sentence, or a bracket after the first reference ends the list;
/// - a negation or "partly" earlier in the sentence cancels the resolving word;
/// - the list goes on into the next line only after a comma, an "and" or a
///   colon; a line ending in a colon ("Resolves:") may also head a bullet list,
///   whose items each start with the reference.
#[allow(dead_code)]
fn extract_references(text: &str) -> References {
    let mut r = References::default();
    // The current sentence holds a cancelling word.
    let mut cancelled = false;
    // The bullets below belong to a "Resolves:" line.
    let mut heads_bullets = false;
    // The previous line ended in the middle of its list.
    let mut carries = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            cancelled = false;
            carries = false;
            continue;
        }
        let bullet = strip_bullet(trimmed);
        if bullet.is_some() {
            cancelled = false;
        } else if !carries {
            heads_bullets = false;
        }
        // A resolving word's list is open: the next token may be a reference.
        let mut listing = carries || (heads_bullets && bullet.is_some());
        // The open list already named something on this line.
        let mut named = false;
        let mut open_end = false;
        let mut ends_in_colon = false;

        for token in bullet.unwrap_or(trimmed).split_whitespace() {
            if token.starts_with('(') && named {
                listing = false;
            }
            for piece in token.split_inclusive([',', ';', ':']) {
                let separator = piece.chars().next_back().filter(|c| ",;:".contains(*c));
                let ends_sentence = piece
                    .trim_end_matches(['*', '_', '`', ')', ']', '"', '\''])
                    .ends_with(['.', '!', '?']);
                let word = piece
                    .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '#' && c != '&')
                    .to_ascii_lowercase();
                open_end = false;
                ends_in_colon = separator == Some(':');
                if word.is_empty() {
                    // Emphasis or a stray separator; a dash opens a remark.
                    if piece.contains(['-', '\u{2013}', '\u{2014}']) {
                        listing = false;
                    }
                } else if is_resolving_word(&word) {
                    listing = !cancelled && matches!(separator, None | Some(':'));
                    named = false;
                    open_end = ends_in_colon;
                } else if is_cancelling_word(&word) {
                    cancelled = true;
                    listing = false;
                } else if !listing {
                    // Not in a list: a mention, or plain text.
                } else if let Ok(id) = word.parse::<Uuid>() {
                    if !r.claim_uuids.contains(&id) {
                        r.claim_uuids.push(id);
                    }
                    named = true;
                    open_end = separator == Some(',');
                } else if let Some(n) = word.strip_prefix('#').and_then(|n| n.parse().ok()) {
                    if !r.pr_numbers.contains(&n) {
                        r.pr_numbers.push(n);
                    }
                    named = true;
                    open_end = separator == Some(',');
                } else if is_list_filler(&word) {
                    open_end = true;
                } else {
                    listing = false;
                }
                if ends_sentence {
                    listing = false;
                    cancelled = false;
                }
            }
        }
        if listing && !named && ends_in_colon {
            heads_bullets = true;
        }
        carries = listing && open_end;
    }
    r
}

/// The idempotency key of a commit's packet.
fn commit_key(hash: &str) -> String {
    format!("git:{hash}")
}

/// The idempotency key of a repository node's packet.
fn repo_key(repo_slug: &str) -> String {
    format!("repo:{repo_slug}")
}

/// The idempotency key of a PR node's packet.
fn pr_key(meta: &PrMeta) -> String {
    format!("pr:{}#{}", meta.repo_slug, meta.number)
}

/// The server's answer to "may this token write as that agent".
#[derive(Debug, Deserialize)]
struct AuthorNaming {
    agent_id: Option<Uuid>,
    verdict: String,
    caller_bound: bool,
    /// Whether this token's agent has stored the packet asked about, whose
    /// repeat is then answered from its record whatever the verdict.
    stored: bool,
    /// The claims that name the commits asked about, by hash. Not optional: a
    /// server that does not send it cannot say that a commit has one already.
    commit_claims: HashMap<String, Vec<NamingClaim>>,
}

/// A claim that names a commit. That does not make it the commit's: any writer
/// of its group can have it name one.
#[derive(Debug, Deserialize)]
struct NamingClaim {
    #[serde(flatten)]
    claim: ClaimBrief,
    is_current: bool,
    /// The current claim that replaced it, when it is not current.
    replaced_by: Option<ClaimBrief>,
    /// Whether it was replaced at all. The server does not say by what when
    /// this token does not write that claim.
    replaced: bool,
}

#[derive(Debug, Deserialize)]
struct ClaimBrief {
    claim_id: Uuid,
    agent_id: Uuid,
    content_hash: String,
    first_line: String,
    /// `candidate` or `rejected`; the server sends none for a committed claim.
    #[serde(default)]
    candidate_state: Option<String>,
}

impl NamingClaim {
    /// This claim, or the current one that replaced it. A retracted claim has
    /// none.
    fn current(&self) -> Option<&ClaimBrief> {
        if self.is_current {
            Some(&self.claim)
        } else {
            self.replaced_by.as_ref()
        }
    }

    /// Whether it was replaced, but by no current claim this token writes.
    fn replaced_elsewhere(&self) -> bool {
        self.replaced && self.replaced_by.is_none()
    }

    /// The current claim to ask an operator about, when it is committed.
    fn standing(&self) -> Option<&ClaimBrief> {
        self.current().filter(|c| c.candidate_state.is_none())
    }

    /// The current claim when it is not committed: it waits for review or was
    /// rejected, so it stands for no commit.
    fn uncommitted(&self) -> Option<&ClaimBrief> {
        self.current().filter(|c| c.candidate_state.is_some())
    }
}

impl ClaimBrief {
    /// Why a claim that is not committed stops the run, and what to do.
    fn review_reason(&self) -> &'static str {
        if self.candidate_state.as_deref() == Some("rejected") {
            "was rejected in review, so the run does not store the commit; take `commit_hash` out \
             of its properties to store the commit all the same"
        } else {
            "waits for review; commit or reject it first"
        }
    }
}

impl std::fmt::Display for ClaimBrief {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "claim {} by agent {}", self.claim_id, self.agent_id)
    }
}

impl AuthorNaming {
    /// Whether a git author is an outside contributor: the server knows no
    /// agent for its key, whatever verdict it gives a new one, or it knows one
    /// that is linked to no human. An unbound token is no sign of either, since
    /// it may write as nobody.
    fn is_outside_author(&self) -> bool {
        self.agent_id.is_none() || (self.verdict == "unbound" && self.caller_bound)
    }
}

/// One agent a run writes as.
struct RunAgent {
    /// How a refusal names it.
    who: String,
    /// The query parameter that names it to the server, `public_key` or
    /// `agent_id`, and its value.
    param: &'static str,
    value: String,
    /// The idempotency keys of the packets the run submits in its name.
    packets: Vec<String>,
}

impl RunAgent {
    fn keyed(who: String, signer: &AgentSigner, packets: Vec<String>) -> Self {
        Self {
            who,
            param: "public_key",
            value: hex::encode(signer.public_key()),
            packets,
        }
    }

    /// Ask the server whether this token may write as the agent, and whether
    /// it has stored `packet`. The server writes nothing, and answers for a
    /// key it has not registered too.
    async fn ask(
        &self,
        client: &reqwest::Client,
        endpoint: &str,
        packet: Option<&str>,
    ) -> Result<AuthorNaming, String> {
        let packet = packet.map(|key| ("idempotency_key", key));
        self.ask_with(client, endpoint, packet).await
    }

    /// Ask the server about the agent, with one more query parameter.
    async fn ask_with(
        &self,
        client: &reqwest::Client,
        endpoint: &str,
        more: Option<(&str, &str)>,
    ) -> Result<AuthorNaming, String> {
        let mut query = vec![(self.param, self.value.as_str())];
        query.extend(more);
        let resp = client
            .get(format!("{endpoint}/api/v1/agents/author-naming"))
            .query(&query)
            // Asked about commits, the server reads all the claims the token
            // may write.
            .timeout(std::time::Duration::from_secs(60))
            .send()
            .await
            .map_err(|e| format!("author check failed, nothing was written: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!(
                "author check {status}, nothing was written (the server must have \
                 GET /api/v1/agents/author-naming): {}",
                resp.text().await.unwrap_or_default()
            ));
        }
        resp.json().await.map_err(|e| {
            format!(
                "decode author check, nothing was written (the server must be at least as new \
                     as this ingest_git): {e}"
            )
        })
    }

    /// Whether every packet of the agent is stored already, so that the run
    /// only repeats them.
    async fn only_repeats(&self, client: &reqwest::Client, endpoint: &str) -> Result<bool, String> {
        for packet in &self.packets {
            if !self.ask(client, endpoint, Some(packet)).await?.stored {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// Ask the server about each of `agents`, in order. `labels`: whether the run's
/// packets carry labels.
async fn ask_all(
    client: &reqwest::Client,
    endpoint: &str,
    agents: Vec<RunAgent>,
    labels: bool,
) -> Result<Vec<(RunAgent, AuthorNaming)>, String> {
    let mut asked = Vec::with_capacity(agents.len());
    for agent in agents {
        let labels = labels.then_some(("labels", "true"));
        let answer = agent.ask_with(client, endpoint, labels).await?;
        asked.push((agent, answer));
    }
    Ok(asked)
}

/// The claims that name `commits`, by commit hash. `asking` is any agent of the
/// run: the answer is about the token.
async fn claims_naming(
    client: &reqwest::Client,
    endpoint: &str,
    asking: &RunAgent,
    commits: &[ParsedCommit],
) -> Result<HashMap<String, Vec<NamingClaim>>, String> {
    let mut claims = HashMap::new();
    // The server takes 100 at a time.
    for some in commits.chunks(100) {
        let hashes: Vec<&str> = some.iter().map(|c| c.hash.as_str()).collect();
        let answer = asking
            .ask_with(client, endpoint, Some(("commit_hashes", &hashes.join(","))))
            .await?;
        claims.extend(answer.commit_claims);
    }
    Ok(claims)
}

/// `sha` in lower case, when it is a full commit hash.
fn full_commit_sha(sha: &str) -> Option<String> {
    (matches!(sha.len(), 40 | 64) && sha.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| sha.to_ascii_lowercase())
}

/// `<commit sha>=<claim id>`, the value of `--commit-claim`.
fn parse_commit_claim(value: &str) -> Result<(String, Uuid), String> {
    value
        .split_once('=')
        .and_then(|(sha, id)| Some((full_commit_sha(sha)?, Uuid::parse_str(id).ok()?)))
        .ok_or_else(|| {
            format!("--commit-claim must be <full commit sha>=<claim UUID>, got: {value}")
        })
}

/// A git author with the address, for the two outputs that say whose key is
/// whose: a dry run's, and that of a run without `--pr-ingest`.
fn name_and_address(c: &ParsedCommit) -> String {
    format!("{} <{}>", c.author_name, c.author_email)
}

/// The git authors of `commits`, each with the packets of its commits, and
/// named by `name`.
fn commit_authors(
    keys: &GitAuthorKeys,
    commits: &[ParsedCommit],
    name: impl Fn(&ParsedCommit) -> String,
) -> Vec<RunAgent> {
    let mut authors: Vec<RunAgent> = Vec::new();
    let mut seen: HashMap<String, usize> = HashMap::new();
    for c in commits {
        let at = *seen
            .entry(c.author_email.trim().to_ascii_lowercase())
            .or_insert_with(|| {
                authors.push(RunAgent::keyed(
                    format!("git author {}", name(c)),
                    &keys.author(&c.author_email),
                    Vec::new(),
                ));
                authors.len() - 1
            });
        authors[at].packets.push(commit_key(&c.hash));
    }
    authors
}

/// Why the server refuses an agent, for the operator who reads the refusal.
fn refusal_reason(verdict: &str) -> &str {
    match verdict {
        "no_such_agent" => "no such agent",
        "unbound" => "linked to no live human operator",
        "retired" => "its operator link was retired, which is permanent",
        "other_human" => "belongs to another human than this token's agent",
        "author_revoked" => "its membership of its own group was revoked",
        "not_writable" => {
            "its claims would go to a group this token's agent does not write (its default, or \
             its human's, is private or another team, or it is linked to no human)"
        }
        "no_role_holder" => "acts for a role that has no live holder",
        other => other,
    }
}

/// Check every agent a run writes as before the run's first write, and refuse
/// the run naming all of those the server would refuse (backlog 95e46610).
/// Without it a run stopped at the first such packet, with the nodes before it
/// already written. A refused agent does not stop a run that only repeats
/// packets already stored in its name.
///
/// Takes the server's answers from [`ask_all`], where a check that gets no
/// answer refuses the run too, since the answer is what the run needs in order
/// to start. Registers nobody: an agent the server does not know is listed with
/// the public key to register.
async fn check_run_authors(
    client: &reqwest::Client,
    endpoint: &str,
    agents: &[(RunAgent, AuthorNaming)],
) -> Result<(), String> {
    let mut refused = Vec::new();
    let mut retired = false;
    for (agent, answer) in agents {
        if answer.verdict == "admitted" || agent.only_repeats(client, endpoint).await? {
            continue;
        }
        if answer.verdict == "unbound" && !answer.caller_bound {
            return Err(
                "nothing was written: the agent this token acts as is bound to no human \
                 operator, so it can write as no author. Set it up as the \"Non-interactive \
                 service filer\" of docs/tenancy.md first"
                    .to_string(),
            );
        }
        retired |= answer.verdict == "retired";
        let id = match answer.agent_id {
            Some(id) if agent.param == "agent_id" => format!("agent {id}"),
            Some(id) => format!("agent {id}, {} {}", agent.param, agent.value),
            None => format!("not registered, {} {}", agent.param, agent.value),
        };
        refused.push(format!(
            "  - {}: {id}: {}",
            agent.who,
            refusal_reason(&answer.verdict)
        ));
    }
    if refused.is_empty() {
        return Ok(());
    }
    let retired = if retired {
        "\nA retired link cannot be restored, and `epigraph-operator link` leaves it retired. \
         Name another orchestrator if it is the orchestrator's. Otherwise only a new author key \
         file helps: it gives the system agent and every git author a new agent. Link them all \
         before the next run, which credits an author without a link to the system agent."
    } else {
        ""
    };
    Err(format!(
        "nothing was written: {} of the {} agents this run writes as would be refused:\n{}\n\
         What to do for each is in docs/intro/03-walkthroughs.md (\"Before the first live run\"); \
         a dry run with the author key file shows the address behind each public key. \
         Link an agent only to the human who runs it, never an outside contributor's: a pull \
         request's commits by those are credited to the system agent. A `notice:` line above names \
         each commit that would be: if its author is one of your people, link that agent too \
         before the next run.{retired}",
        refused.len(),
        agents.len(),
        refused.join("\n")
    ))
}

/// How many claims a message to the operator lists. The reconciler's log keeps
/// 8,000 characters of a refusal, and an entry has up to 500.
const LISTED_CLAIMS: usize = 10;

/// The first [`LISTED_CLAIMS`] of `lines`, and a line that counts the rest.
fn shortened(lines: &[String]) -> Vec<String> {
    let mut shown: Vec<String> = lines.iter().take(LISTED_CLAIMS).cloned().collect();
    if lines.len() > shown.len() {
        shown.push(format!(
            "and {} more of {}",
            lines.len() - shown.len(),
            lines.len()
        ));
    }
    shown
}

/// What a run does with the commits that a claim names. A claim is the commit's
/// only by the rule of `ClaimRepository::claims_naming_commits` or by the
/// operator's word, and only while it is committed: one that waits for review or
/// was rejected refuses the run.
struct Settling<'a> {
    filter: &'a EmailFilter,
    /// The claims the operator confirms, by commit hash (`--commit-claim`), and
    /// the commits whose claim may have another text
    /// (`--commit-claim-differs`). Each is removed once it settles a commit.
    confirmed: HashMap<String, Uuid>,
    differs: HashSet<String>,
    /// The confirmed claims, by the packet they stand for.
    taken: HashMap<String, Uuid>,
    /// What the operator has to decide, one entry per claim.
    unsettled: Vec<String>,
    /// The other claims that name a commit which has its own.
    beside: Vec<String>,
}

impl Settling<'_> {
    /// `commit` has its own current claim: the others that name it are only
    /// reported.
    fn leave(&mut self, commit: &ParsedCommit, others: &[&NamingClaim]) {
        for claim in others.iter().filter_map(|c| c.standing()) {
            self.beside.push(format!(
                "commit {} is also named by {claim}, which is not used",
                prefix_on_char_boundary(&commit.hash, 12)
            ));
        }
    }

    /// Report the claims that name `commit` and were replaced by none that this
    /// token writes. The operator cannot confirm one, so they do not stop the
    /// run.
    fn pass_over(&mut self, commit: &ParsedCommit, others: &[&NamingClaim]) {
        for named in others.iter().filter(|c| c.replaced_elsewhere()) {
            self.beside.push(format!(
                "commit {} is also named by {}, which was replaced, but not by a current claim \
                 that this token writes: it is not used and does not stop the run",
                prefix_on_char_boundary(&commit.hash, 12),
                named.claim
            ));
        }
    }

    /// `commit` has neither a record nor a current committed claim of its own:
    /// it takes the claim the operator confirmed, or the run is to be refused.
    /// `own` are its own claims, none of them both current and committed.
    fn settle(&mut self, commit: &ParsedCommit, own: &[&NamingClaim], others: &[&NamingClaim]) {
        let sha = &commit.hash;
        // The text this tool writes for the commit: for a linked author, before
        // addresses were taken out of every text, and for an outside
        // contributor.
        let content = commit_content(&self.filter.commit(commit));
        let texts = [
            content.clone(),
            commit_content(commit),
            outside_content(commit, self.filter),
        ]
        .map(|text| hex::encode(ContentHasher::hash(text.as_bytes())));
        let mut listed = HashSet::new();
        let mut entries = Vec::new();
        for (of, named) in own
            .iter()
            .map(|c| ("the commit's own claim", c))
            .chain(others.iter().map(|c| ("claim", c)))
        {
            if let Some(claim) = named.uncommitted() {
                if listed.insert(claim.claim_id) {
                    entries.push(format!("  - {sha}: {claim} {}", claim.review_reason()));
                }
                continue;
            }
            let Some(claim) = named.standing() else {
                continue;
            };
            if !listed.insert(claim.claim_id) {
                continue;
            }
            let same = texts.contains(&claim.content_hash);
            let confirmed = self.confirmed.get(sha) == Some(&claim.claim_id);
            if confirmed {
                self.confirmed.remove(sha);
                if same || self.differs.remove(sha) {
                    self.taken.insert(commit_key(sha), claim.claim_id);
                    return;
                }
            }
            let replaced = if named.is_current {
                String::new()
            } else {
                format!(", which replaced {of} {}", named.claim.claim_id)
            };
            let text = if same {
                "it has the commit's text".to_string()
            } else {
                format!(
                    "its text is {}, the commit's is {}",
                    self.filter.shown(&claim.first_line),
                    self.filter.shown(&content)
                )
            };
            let entry = format!("  - {sha}={}: {claim}{replaced}: {text}", claim.claim_id);
            // What the operator has just confirmed comes first.
            if confirmed {
                entries.insert(0, entry);
            } else {
                entries.push(entry);
            }
        }
        if entries.is_empty() {
            for named in own {
                entries.push(format!(
                    "  - {sha}: its own {} was retracted, or replaced by a claim this token does \
                     not write",
                    named.claim
                ));
            }
        }
        self.unsettled.append(&mut entries);
    }

    /// Refuse the run while a commit is unsettled, or an option settles none.
    /// The instruction comes before the list, which a log may cut off.
    fn check(&self) -> Result<(), String> {
        if !self.unsettled.is_empty() {
            return Err(format!(
                "nothing was written: {} claims name commits of this run that neither a submit \
                 record of this token nor a current claim with the commit's author and text \
                 stands for. One that waits for review or was rejected cannot be confirmed: its \
                 line says what to do. Read each claim yourself, never confirm from a script.\n\
                 If it is the commit's: run again with --commit-claim <sha>=<claim> as listed, \
                 and with --commit-claim-differs <sha> too when its text is not the commit's.\n\
                 If it is not: take `commit_hash` out of the properties of the claim, or of the \
                 one it replaced unless that is the commit's own (this run's token may: PATCH \
                 /api/v1/claims/<claim> with {{\"properties\": {{\"commit_hash\": null}}}}), or \
                 have an admin of its group retract it.\n\
                 If only the commit's own claim is listed, which is not current: give another \
                 current claim the properties `source` = `git-history` and `commit_hash`, and \
                 confirm that one.\n\
                 See \"Re-runs\" in docs/intro/03-walkthroughs.md. The claims:\n{}",
                self.unsettled.len(),
                shortened(&self.unsettled).join("\n")
            ));
        }
        let unused = self
            .confirmed
            .iter()
            .map(|(sha, claim)| format!("--commit-claim {sha}={claim}"))
            .chain(
                self.differs
                    .iter()
                    .map(|sha| format!("--commit-claim-differs {sha}")),
            )
            .next();
        match unused {
            None => Ok(()),
            Some(option) => Err(format!(
                "nothing was written: {option} settles nothing: the commit is not in the range or \
                 needs no confirmation, the claim does not name it, or its text is the commit's"
            )),
        }
    }
}

/// Per-author agent state: each unique git author gets their own signer and agent ID
struct AuthorAgent {
    signer: AgentSigner,
    agent_id: Uuid,
}

/// Registry mapping author emails to their agent state
struct AgentRegistry {
    keys: GitAuthorKeys,
    agents: HashMap<String, AuthorAgent>,
}

impl AgentRegistry {
    fn new(keys: GitAuthorKeys) -> Self {
        Self {
            keys,
            agents: HashMap::new(),
        }
    }

    /// Get or create an agent for the given author email. The key is derived
    /// from the host secret and the normalized email (`GitAuthorKeys::author`),
    /// so the same author maps to the same agent on every run, as in PR mode;
    /// the id is a placeholder until registration returns the server's id (live
    /// mode).
    fn get_or_create(&mut self, email: &str, display_name: &str) -> &AuthorAgent {
        let key = email.trim().to_ascii_lowercase();
        let keys = &self.keys;
        self.agents.entry(key).or_insert_with(|| {
            let signer = keys.author(email);
            let agent_id = Uuid::new_v4();
            println!(
                "  New agent for {email} ({display_name}): {}",
                hex::encode(signer.public_key())
            );
            AuthorAgent { signer, agent_id }
        })
    }

    /// Register an agent via the API (for live mode). Returns the server-assigned agent ID.
    #[allow(dead_code)]
    async fn register_agent(
        client: &reqwest::Client,
        endpoint: &str,
        signer: &AgentSigner,
        display_name: &str,
    ) -> Result<Uuid, String> {
        let req = CreateAgentRequest {
            public_key: hex::encode(signer.public_key()),
            display_name: Some(display_name.to_string()),
        };

        let url = format!("{endpoint}/agents");
        let resp = client
            .post(&url)
            .json(&req)
            .timeout(std::time::Duration::from_secs(10))
            .send()
            .await
            .map_err(|e| format!("Failed to register agent: {e}"))?;

        if resp.status().is_success() {
            let agent: AgentResponse = resp
                .json()
                .await
                .map_err(|e| format!("Failed to parse agent response: {e}"))?;
            Ok(agent.id)
        } else {
            let body = resp.text().await.unwrap_or_default();
            Err(format!("Failed to register agent: {body}"))
        }
    }

    fn len(&self) -> usize {
        self.agents.len()
    }
}

// =============================================================================
// RELATIONSHIP DETECTION
// =============================================================================

/// Tracks submitted claim IDs to detect relationships between commits
struct RelationshipTracker {
    /// Maps scope → most recent feat claim_id (for fix→feat challenge detection)
    scope_feats: HashMap<String, Uuid>,
    /// Maps git hash → claim_id (for parent→child refinement)
    hash_to_claim: HashMap<String, Uuid>,
}

impl RelationshipTracker {
    fn new() -> Self {
        Self {
            scope_feats: HashMap::new(),
            hash_to_claim: HashMap::new(),
        }
    }

    /// Record a submitted claim for relationship tracking
    fn record(&mut self, commit: &ParsedCommit, claim_id: Uuid) {
        self.hash_to_claim.insert(commit.hash.clone(), claim_id);
        if commit.commit_type == CommitType::Feat && !commit.scope.is_empty() {
            self.scope_feats.insert(commit.scope.clone(), claim_id);
        }
    }

    /// Detect if a fix commit challenges a previous feat in the same scope
    fn find_challenged_feat(&self, commit: &ParsedCommit) -> Option<Uuid> {
        if commit.commit_type == CommitType::Fix && !commit.scope.is_empty() {
            self.scope_feats.get(&commit.scope).copied()
        } else {
            None
        }
    }

    /// Find the claim ID of the parent commit (for refinement links)
    fn find_parent_claim(&self, commit: &ParsedCommit) -> Option<Uuid> {
        commit
            .parent_hashes
            .first()
            .and_then(|hash| self.hash_to_claim.get(hash))
            .copied()
    }
}

// =============================================================================
// PACKET BUILDER
// =============================================================================

/// Build an epistemic packet from a parsed commit, optionally incorporating enrichment data.
///
/// The enrichment data can adjust confidence downward (never upward) and provides
/// additional semantic information. If no enrichment is provided, the packet is built
/// identically to the pre-enrichment behavior.
fn build_packet(
    commit: &ParsedCommit,
    signer: &AgentSigner,
    agent_id: Uuid,
    enrichment: Option<&EnrichedData>,
) -> EpistemicPacket {
    let mut evidence_items = Vec::new();

    // Create evidence from Evidence: bullets
    for bullet in &commit.evidence {
        let content_hash = ContentHasher::hash(bullet.as_bytes());
        let sig = hex::encode(signer.sign_entity(SignedEntity::Evidence, &content_hash));
        evidence_items.push(EvidenceSubmission {
            content_hash: hex::encode(content_hash),
            evidence_type: EvidenceTypeSubmission::Document {
                source_url: Some(format!("git://{}", commit.hash)),
                mime_type: "text/plain".to_string(),
            },
            raw_content: Some(bullet.clone()),
            signature: Some(sig),
        });
    }

    // Create evidence from Verification: bullets
    for bullet in &commit.verification {
        let content_hash = ContentHasher::hash(bullet.as_bytes());
        let sig = hex::encode(signer.sign_entity(SignedEntity::Evidence, &content_hash));
        evidence_items.push(EvidenceSubmission {
            content_hash: hex::encode(content_hash),
            evidence_type: EvidenceTypeSubmission::Document {
                source_url: Some(format!("git://{}#verification", commit.hash)),
                mime_type: "text/plain".to_string(),
            },
            raw_content: Some(bullet.clone()),
            signature: Some(sig),
        });
    }

    // Build trace inputs referencing all evidence items
    let trace_inputs: Vec<TraceInputSubmission> = (0..evidence_items.len())
        .map(|i| TraceInputSubmission::Evidence { index: i })
        .collect();

    // Reasoning explanation from Reasoning: bullets, or generate from claim
    let explanation = if commit.reasoning.is_empty() {
        commit_content(commit)
    } else {
        commit.reasoning.join("; ")
    };

    let has_verification = !commit.verification.is_empty();

    // Confidence based on how complete the epistemic metadata is (parser heuristic)
    let parser_confidence = match (
        commit.evidence.is_empty(),
        commit.reasoning.is_empty(),
        has_verification,
    ) {
        (false, false, true) => 0.85, // Full metadata
        (false, false, false) => 0.7, // Evidence + reasoning but no verification
        (false, true, _) => 0.5,      // Evidence only
        (true, false, _) => 0.4,      // Reasoning only
        (true, true, _) => 0.3,       // No structured metadata
    };

    // Apply enrichment: LLM can lower confidence but NEVER raise it above the parser ceiling
    let confidence = match enrichment.and_then(|e| e.adjusted_confidence) {
        Some(adjusted) => adjusted.min(parser_confidence),
        None => parser_confidence,
    };

    let trace = ReasoningTraceSubmission {
        methodology: commit.commit_type.methodology().to_string(),
        inputs: trace_inputs,
        confidence,
        explanation,
        signature: None,
    };

    let properties = serde_json::json!({
        "source": "git-history",
        "commit_hash": commit.hash,
        "files_changed": commit.files_changed,
        "commit_date": commit.date,
        "commit_type": commit.commit_type.to_string(),
        "scope": commit.scope,
    });

    let claim_submission = ClaimSubmission {
        content: commit_content(commit),
        initial_truth: Some(commit.commit_type.initial_truth(has_verification)),
        agent_id,
        idempotency_key: Some(commit_key(&commit.hash)),
        properties: Some(properties),
        labels: Vec::new(), // set by submit_find_or_create at creation
    };

    // Signed over the submit route's canonical bytes, so the packet passes
    // with EPIGRAPH_REQUIRE_SIGNATURES on. `submit_find_or_create` re-signs it
    // after setting its labels (PR mode).
    let mut packet = EpistemicPacket {
        claim: claim_submission,
        evidence: evidence_items,
        reasoning_trace: trace,
        signature: String::new(),
    };
    sign_packet(&mut packet, signer);
    packet
}

/// What stands in stored text where an [`EmailFilter`] took an address out.
const EMAIL_WITHHELD: &str = "(email withheld)";

/// Takes email addresses out of what a pull request run stores and prints. It
/// knows these spellings and no others:
///
/// - anyone's address in running text: `user@host.tld`, also with `%40`,
///   `&#64;`, `&commat;`, `\@`, a full-width `＠` or a bracketed `[at]` for the
///   `@`, and with `[dot]` for a dot. `git@host` stays, because it is how a
///   repository is addressed, and so do a file and a unit name (`icon@2x.png`,
///   `api@blue.service`);
/// - anyone's address alone in angle brackets, also when its host has no dot;
/// - the addresses of the run's own git authors, in any case, also with spaces
///   or a line break around the `@`, with ` at ` for it, with `%2B` and the
///   like for a character of the user name, and a GitHub no-reply address with
///   or without its number. What precedes one in the same word goes with it.
///
/// Other text with an `@` (`actions/checkout@v4`) is kept.
struct EmailFilter {
    /// The addresses of the run's git authors, if it has any.
    own: Option<regex::Regex>,
    angled: regex::Regex,
    anyone: regex::Regex,
}

/// One character of an address, as itself or written as a URL or HTML escape.
fn spelled(c: char) -> String {
    let itself = regex::escape(&c.to_string());
    if c.is_alphanumeric() || !c.is_ascii() {
        return itself;
    }
    let n = u32::from(c);
    format!("(?:{itself}|%{n:02x}|&#0*{n};|&#x0*{n:x};)")
}

/// An `@` without space around it, and a bracketed one with or without.
const AT_SIGN: &str = r"(?:\\?[@＠﹫]|%40|&#0*64;|&#x0*40;|&commat;)";
const AT_WORD: &str = r"\s*(?:\[\s*(?:at|@)\s*\]|\(\s*(?:at|@)\s*\)|\{\s*(?:at|@)\s*\})\s*";
const DOT: &str =
    r"(?:\.|\s*(?:\[\s*(?:dot|\.)\s*\]|\(\s*(?:dot|\.)\s*\)|\{\s*(?:dot|\.)\s*\})\s*)";
/// What follows the dot in `name@word.ending` that is a file or a unit.
const NO_HOST_ENDINGS: [&str; 9] = [
    "png", "jpg", "jpeg", "gif", "webp", "svg", "service", "socket", "timer",
];

impl EmailFilter {
    /// The filter of a run whose git authors have the addresses `own`.
    fn new(own: &[&str]) -> Result<Self, String> {
        let compile = |pattern: &str| {
            regex::RegexBuilder::new(pattern)
                .case_insensitive(true)
                .size_limit(100 << 20)
                .build()
                .map_err(|e| {
                    format!(
                        "nothing was written: the email addresses cannot be taken out of the \
                         text: {e}"
                    )
                })
        };
        // A git email need not be an address: without text on both sides of the
        // `@` there is none to hide. The longest goes first, so that one that
        // begins like another is taken out whole.
        let mut own: Vec<(&str, &str)> = own
            .iter()
            .filter_map(|e| e.trim().rsplit_once('@'))
            .filter(|(user, host)| !user.is_empty() && !host.is_empty())
            .collect();
        own.sort_by_key(|(user, host)| std::cmp::Reverse((user.len() + host.len(), *user, *host)));
        own.dedup();
        let own: Vec<String> = own
            .iter()
            .map(|(user, host)| {
                let numbered = user
                    .split_once('+')
                    .filter(|(id, _)| id.bytes().all(|b| b.is_ascii_digit()));
                let user = if host.eq_ignore_ascii_case("users.noreply.github.com") {
                    let login = numbered.map_or(*user, |(_, login)| login);
                    format!(
                        r"(?:\d+{})?{}",
                        spelled('+'),
                        login.chars().map(spelled).collect::<String>()
                    )
                } else {
                    user.chars().map(spelled).collect()
                };
                let at_host: String = host
                    .chars()
                    .map(|c| if c == '.' { DOT.into() } else { spelled(c) })
                    .collect();
                let mut spellings = format!(r"{user}(?:\s*{AT_SIGN}\s*|{AT_WORD}){at_host}");
                // "look at home" is no address.
                if host.contains('.') {
                    spellings.push_str(&format!(r"|\b{user}\s+at\s+{at_host}\b"));
                }
                spellings
            })
            .collect();
        Ok(Self {
            own: match own.as_slice() {
                [] => None,
                // With what stands before it in the same word: a longer address
                // may end like an author's (`e@host` in `janedoe@host`), and its
                // beginning is most of a name. As little as possible, so that
                // the longest of the addresses still goes first.
                own => Some(compile(&format!(
                    r"[\p{{L}}\p{{N}}._%+'-]*?(?:{})",
                    own.join("|")
                ))?),
            },
            angled: compile(r"<\s*(?:mailto:)?[^\s<>:/@]+@[^\s<>:/]+\s*>")?,
            anyone: compile(&format!(
                r#"(?P<user>"[^"\s]+"|[\p{{L}}\p{{N}}_%+][\p{{L}}\p{{N}}._%+-]*)(?:{AT_SIGN}|{AT_WORD})(?P<host>[\p{{L}}\p{{N}}-]+(?:{DOT}[\p{{L}}\p{{N}}-]+)*){DOT}(?P<ending>xn--[a-z0-9-]+|\p{{L}}{{2,}})"#
            ))?,
        })
    }

    fn text(&self, text: &str) -> String {
        let text = match &self.own {
            Some(own) => own.replace_all(text, EMAIL_WITHHELD),
            None => text.into(),
        };
        let text = self
            .angled
            .replace_all(&text, format!("<{EMAIL_WITHHELD}>").as_str());
        self.anyone
            .replace_all(&text, |found: &regex::Captures<'_>| {
                let whole = found.get(0).map_or(0..0, |m| m.range());
                // `pkg@1.rc1`: the ending goes on, so it is a version.
                let version = text[whole.end..].starts_with(|c: char| c.is_ascii_digit());
                let file = !found["host"].contains('.')
                    && NO_HOST_ENDINGS.contains(&found["ending"].to_ascii_lowercase().as_str());
                if version || file || &found["user"] == "git" {
                    found[0].to_string()
                } else {
                    EMAIL_WITHHELD.to_string()
                }
            })
            .into_owned()
    }

    /// The first line of `text` for a message to an operator: without an
    /// address or a control character, and short.
    fn shown(&self, text: &str) -> String {
        let line: String = self
            .text(text.lines().next().unwrap_or_default())
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        match prefix_on_char_boundary(&line, 80) {
            all if all.len() == line.len() => format!("{line:?}"),
            start => format!("{:?}", format!("{start}...")),
        }
    }

    /// `commit` with every text of it that [`build_packet`] stores filtered.
    fn commit(&self, commit: &ParsedCommit) -> ParsedCommit {
        let all = |texts: &[String]| texts.iter().map(|t| self.text(t)).collect::<Vec<_>>();
        ParsedCommit {
            scope: self.text(&commit.scope),
            claim_text: self.text(&commit.claim_text),
            evidence: all(&commit.evidence),
            reasoning: all(&commit.reasoning),
            verification: all(&commit.verification),
            files_changed: all(&commit.files_changed),
            ..commit.clone()
        }
    }

    /// A git author's name for a message.
    fn shown_name<'a>(&self, commit: &'a ParsedCommit) -> &'a str {
        self.name(&commit.author_name).unwrap_or("(name withheld)")
    }

    /// A git author's name as it may be stored or logged: `None` when it is
    /// empty, holds an `@` or spells one of the addresses, because some git
    /// setups put the email address there.
    fn name<'a>(&self, name: &'a str) -> Option<&'a str> {
        Some(name.trim()).filter(|n| !n.is_empty() && !n.contains('@') && self.text(n) == *n)
    }
}

/// The content of a commit's claim: `[type][scope] header`.
fn commit_content(commit: &ParsedCommit) -> String {
    format!(
        "[{}][{}] {}",
        commit.commit_type, commit.scope, commit.claim_text
    )
}

/// The content of an outside contributor's commit claim, see
/// [`build_outside_packet`].
fn outside_content(commit: &ParsedCommit, filter: &EmailFilter) -> String {
    format!(
        "{} (commit {})",
        commit_content(&filter.commit(commit)),
        prefix_on_char_boundary(&commit.hash, 12)
    )
}

/// The packet of an outside contributor's commit, credited to (and signed by)
/// the system agent. It differs from an ordinary commit packet in three ways:
///
/// - `properties.git_author` names who wrote the commit: the git name and the
///   public key that `keys` derives from the email. The key is the same for
///   every commit by that author. It cannot be computed from an address
///   without the host secret, as a plain hash could, nor turned back into one.
///   The claim names the commit, though, so whoever has the repository can read
///   the address there.
/// - The content ends with the short commit hash. The claim store keeps one
///   claim per content and agent, so two contributors' commits with the same
///   header would otherwise become one claim with one of the two authors.
/// - Its text went through `filter`, before it is hashed and signed.
fn build_outside_packet(
    commit: &ParsedCommit,
    filter: &EmailFilter,
    keys: &GitAuthorKeys,
    system_agent_id: Uuid,
) -> EpistemicPacket {
    let signer = keys.repo_root();
    let mut packet = build_packet(&filter.commit(commit), &signer, system_agent_id, None);
    packet.claim.content = outside_content(commit, filter);
    if let Some(properties) = packet.claim.properties.as_mut() {
        properties["git_author"] = serde_json::json!({
            "name": filter.name(&commit.author_name),
            "key": hex::encode(keys.author(&commit.author_email).public_key()),
        });
    }
    sign_packet(&mut packet, &signer);
    packet
}

/// Build packets for all commits, using a shared signer and agent ID
#[cfg(test)]
fn build_all_packets(
    commits: &[ParsedCommit],
    signer: &AgentSigner,
    agent_id: Uuid,
) -> Vec<EpistemicPacket> {
    commits
        .iter()
        .map(|c| build_packet(c, signer, agent_id, None))
        .collect()
}

/// Build the find-or-create packet for a repository's root node.
///
/// Keyed on a stable `repo:{slug}` idempotency_key so re-runs across every PR
/// resolve to the same persistent root claim (the hierarchy's anchor). The
/// `node`/`repo` properties let downstream queries find the root by repository.
fn build_repo_packet(repo_slug: &str, agent_id: Uuid, signer: &AgentSigner) -> EpistemicPacket {
    let content = format!("Repository {repo_slug} — development history (commits and PRs).");
    let evidence_text = format!("Repository slug: {repo_slug}");
    let ev = EvidenceSubmission {
        content_hash: hex::encode(ContentHasher::hash(evidence_text.as_bytes())),
        evidence_type: EvidenceTypeSubmission::Document {
            source_url: Some(format!("repo://{repo_slug}")),
            mime_type: "text/plain".into(),
        },
        raw_content: Some(evidence_text.clone()),
        signature: Some(hex::encode(signer.sign_entity(
            SignedEntity::Evidence,
            &ContentHasher::hash(evidence_text.as_bytes()),
        ))),
    };
    let mut packet = EpistemicPacket {
        claim: ClaimSubmission {
            content,
            initial_truth: Some(0.95),
            agent_id,
            idempotency_key: Some(repo_key(repo_slug)),
            properties: Some(serde_json::json!({
                "source": "git-history", "node": "repo", "repo": repo_slug
            })),
            labels: Vec::new(), // set by submit_find_or_create at creation
        },
        evidence: vec![ev],
        reasoning_trace: ReasoningTraceSubmission {
            methodology: "heuristic".into(),
            inputs: vec![TraceInputSubmission::Evidence { index: 0 }],
            confidence: 0.95,
            explanation: format!("Root node for repository {repo_slug}"),
            signature: None,
        },
        signature: String::new(),
    };
    sign_packet(&mut packet, signer);
    packet
}

/// Metadata describing a single merged pull request, supplied by the CI caller.
#[derive(Debug, Clone)]
#[allow(dead_code)]
struct PrMeta {
    repo_slug: String,
    number: u64,
    title: String,
    body: String,
    merge_sha: String,
    merged_at: String, // ISO-8601
    author_login: String,
}

/// Build the find-or-create packet for a PR node. `orchestrator_id` is the
/// implementing orchestrator agent (resolved upstream), which authors the PR
/// claim per the design's attribution rule (§6.1).
///
/// Keyed on a stable `pr:{slug}#{number}` idempotency_key so re-runs of the same
/// PR resolve to one claim. The PR body is carried as evidence; the merge sha,
/// merge time, url, and number live in `properties` for downstream datestamped
/// edge linking and resolution lookup.
#[allow(dead_code)]
fn build_pr_packet(meta: &PrMeta, orchestrator_id: Uuid) -> EpistemicPacket {
    let content = format!("[PR #{}] {}", meta.number, meta.title);
    let body = if meta.body.trim().is_empty() {
        meta.title.clone()
    } else {
        meta.body.clone()
    };
    let url = format!("https://github.com/{}/pull/{}", meta.repo_slug, meta.number);
    let ev = EvidenceSubmission {
        content_hash: hex::encode(ContentHasher::hash(body.as_bytes())),
        evidence_type: EvidenceTypeSubmission::Document {
            source_url: Some(url.clone()),
            mime_type: "text/markdown".into(),
        },
        raw_content: Some(body),
        signature: None,
    };
    EpistemicPacket {
        claim: ClaimSubmission {
            content,
            initial_truth: Some(0.8),
            agent_id: orchestrator_id,
            idempotency_key: Some(pr_key(meta)),
            properties: Some(serde_json::json!({
                "source": "git-history", "node": "pr",
                "repo": meta.repo_slug, "pr_number": meta.number,
                "merge_sha": meta.merge_sha, "merged_at": meta.merged_at,
                "url": url,
                "author_login": meta.author_login, "orchestrator_agent_id": orchestrator_id,
            })),
            labels: Vec::new(), // set by submit_find_or_create at creation
        },
        evidence: vec![ev],
        reasoning_trace: ReasoningTraceSubmission {
            methodology: "heuristic".into(),
            inputs: vec![TraceInputSubmission::Evidence { index: 0 }],
            confidence: 0.8,
            explanation: format!("PR #{} merged at {}", meta.number, meta.merged_at),
            signature: None,
        },
        // Unsigned as built: the PR node is authored by the orchestrator
        // agent, and the submit route verifies the signature against
        // `claim.agent_id`'s key. [`pr_node_packet`] signs it when the
        // ingester holds that agent's key (`--orchestrator-key-file`); with
        // no such key this placeholder stays, which the server accepts only
        // while EPIGRAPH_REQUIRE_SIGNATURES is off.
        signature: "0".repeat(128),
    }
}

/// The labels every PR node is created with.
fn pr_node_labels(repo_slug: &str) -> [String; 3] {
    [
        "source:git-history".to_string(),
        "node:pr".to_string(),
        format!("repo:{repo_slug}"),
    ]
}

/// The orchestrator key this run holds: the agent's own Ed25519 seed from
/// `--orchestrator-key-file`, and the id of the agent the server has
/// registered for its public key.
struct OrchestratorKey {
    agent_id: Uuid,
    signer: AgentSigner,
}

impl OrchestratorKey {
    /// Parse a key file: exactly 64 hex characters (32 bytes) after trimming,
    /// not all zero. Unlike the author key file this IS an agent's Ed25519
    /// seed, not a secret keys are derived from. The error never echoes the
    /// content.
    fn parse_seed(text: &str) -> Result<AgentSigner, String> {
        let t = text.trim();
        let mut seed = [0u8; 32];
        if t.len() != 64 || hex::decode_to_slice(t, &mut seed).is_err() {
            return Err(
                "the orchestrator key file must hold exactly 64 hex characters \
                        (the agent's 32-byte Ed25519 seed)"
                    .to_string(),
            );
        }
        if seed == [0u8; 32] {
            return Err("the orchestrator key file holds an all-zero key".to_string());
        }
        AgentSigner::from_bytes(&seed)
            .map_err(|_| "the orchestrator key file holds an invalid Ed25519 seed".to_string())
    }

    fn load_signer(path: &std::path::Path) -> Result<AgentSigner, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read orchestrator key file {}: {e}", path.display()))?;
        Self::parse_seed(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Bind the key to the agent the server registered for it, through
    /// `GET /api/v1/agents?public_key=` (a read; `POST /agents` would
    /// register a stray agent for a wrong key).
    ///
    /// A misconfiguration stops the run before its first write: a key no
    /// agent holds, a refused lookup (any other 4xx), or an answer that does
    /// not parse. A TRANSIENT failure (no answer, a 5xx, 408 or 429) does not:
    /// it warns and returns `Ok(None)`, so the run goes on with an unsigned PR
    /// node, exactly as a run without the key file would. Where the server
    /// requires packet signatures the PR node is then refused at submit and
    /// the reconciler retries the PR; where it does not, the PR still ingests.
    async fn resolve(
        client: &reqwest::Client,
        endpoint: &str,
        signer: AgentSigner,
    ) -> Result<Option<Self>, String> {
        let url = format!(
            "{endpoint}/api/v1/agents?public_key={}",
            hex::encode(signer.public_key())
        );
        let resp = match client
            .get(&url)
            .timeout(std::time::Duration::from_secs(10))
            .send()
            .await
        {
            Ok(resp) => resp,
            Err(e) => {
                eprintln!(
                    "warning: orchestrator key lookup failed ({e}): the PR node is unsigned \
                     this run"
                );
                return Ok(None);
            }
        };
        let status = resp.status();
        if key_lookup_failure_is_transient(status) {
            eprintln!(
                "warning: orchestrator key lookup answered {status}: the PR node is unsigned \
                 this run"
            );
            return Ok(None);
        }
        if !status.is_success() {
            return Err(format!(
                "orchestrator key lookup {status}: {}",
                resp.text().await.unwrap_or_default()
            ));
        }
        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| format!("decode orchestrator key lookup: {e}"))?;
        let agent_id = agent_id_from_key_lookup(&body)?;
        Ok(Some(Self { agent_id, signer }))
    }
}

/// A lookup status that says nothing about the key file: the server is
/// down, overloaded or slow, so the run degrades to an unsigned PR node
/// instead of stopping ([`OrchestratorKey::resolve`]).
fn key_lookup_failure_is_transient(status: reqwest::StatusCode) -> bool {
    status.is_server_error()
        || status == reqwest::StatusCode::REQUEST_TIMEOUT
        || status == reqwest::StatusCode::TOO_MANY_REQUESTS
}

/// The agent id in a `GET /api/v1/agents?public_key=` answer (one item or
/// none).
fn agent_id_from_key_lookup(body: &serde_json::Value) -> Result<Uuid, String> {
    let items = body
        .get("items")
        .and_then(|v| v.as_array())
        .ok_or("the agent lookup answer has no items")?;
    let Some(first) = items.first() else {
        return Err(
            "the orchestrator key file's public key belongs to no registered agent".to_string(),
        );
    };
    first
        .get("id")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<Uuid>().ok())
        .ok_or_else(|| "the agent lookup answer has no agent id".to_string())
}

/// The signer for the PR node: the held orchestrator key, but only when it
/// is the key of the orchestrator this PR resolved to. A key of any other
/// agent would not verify under `claim.agent_id`'s key.
fn pr_node_signer(orchestrator_id: Uuid, held: Option<&OrchestratorKey>) -> Option<&AgentSigner> {
    held.filter(|k| k.agent_id == orchestrator_id)
        .map(|k| &k.signer)
}

/// The PR-node packet as it is submitted: labelled at creation, and signed
/// by the orchestrator over the submit route's canonical bytes when this run
/// holds the orchestrator's key ([`pr_node_signer`]).
fn pr_node_packet(
    meta: &PrMeta,
    orchestrator_id: Uuid,
    held: Option<&OrchestratorKey>,
) -> EpistemicPacket {
    let labels = pr_node_labels(&meta.repo_slug);
    let labels: Vec<&str> = labels.iter().map(String::as_str).collect();
    labelled_and_signed(
        build_pr_packet(meta, orchestrator_id),
        &labels,
        pr_node_signer(orchestrator_id, held),
    )
}

/// Submit a packet and return its claim id. Because the packet carries a stable
/// `idempotency_key`, a second call returns the same `claim_id` (`was_duplicate=true`),
/// making this the find-or-create primitive for the hierarchy's nodes.
///
/// Labels are baked into the packet's claim so the SERVER sets them AT CREATION
/// (as the creating principal), instead of a separate ownership-gated
/// `PATCH /claims/{id}/labels` that would require `claims:admin` — the ingester
/// creates claims under system/author/orchestrator agents it does not "own", so
/// a post-hoc relabel would be rejected. Labels are applied only on the create
/// path server-side; a duplicate submit leaves the existing claim's labels intact.
#[allow(dead_code)]
async fn submit_find_or_create(
    client: &reqwest::Client,
    endpoint: &str,
    packet: EpistemicPacket,
    labels: &[&str],
    signer: Option<&AgentSigner>,
) -> Result<Uuid, String> {
    submit_packet(
        client,
        endpoint,
        &labelled_and_signed(packet, labels, signer),
    )
    .await
}

/// POST a finished (labelled and, where possible, signed) packet and return
/// its claim id.
async fn submit_packet(
    client: &reqwest::Client,
    endpoint: &str,
    packet: &EpistemicPacket,
) -> Result<Uuid, String> {
    let url = format!("{endpoint}/api/v1/submit/packet");
    let resp = client
        .post(&url)
        .json(packet)
        .timeout(std::time::Duration::from_secs(30))
        .send()
        .await
        .map_err(|e| format!("submit failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "submit {}: {}",
            resp.status(),
            resp.text().await.unwrap_or_default()
        ));
    }
    let parsed: SubmitResponse = resp
        .json()
        .await
        .map_err(|e| format!("decode submit resp: {e}"))?;
    Ok(parsed.claim_id)
}

/// Find-or-create the repository's root node and return its claim id, labelled
/// `source:git-history` / `node:repo` / `repo:<slug>`.
#[allow(dead_code)]
async fn ensure_repo_node(
    client: &reqwest::Client,
    endpoint: &str,
    repo_slug: &str,
    agent_id: Uuid,
    signer: &AgentSigner,
) -> Result<Uuid, String> {
    let packet = build_repo_packet(repo_slug, agent_id, signer);
    let label = format!("repo:{repo_slug}");
    submit_find_or_create(
        client,
        endpoint,
        packet,
        &["source:git-history", "node:repo", &label],
        Some(signer),
    )
    .await
}

// =============================================================================
// EDGE SUBMISSION
// =============================================================================

/// Request body for POST /api/v1/edges
#[derive(Debug, Serialize)]
struct CreateEdgeRequest {
    source_id: Uuid,
    target_id: Uuid,
    source_type: String,
    target_type: String,
    relationship: String,
    properties: Option<serde_json::Value>,
}

/// Build a generic POST /api/v1/edges body. Uses the generic endpoint (not
/// /edges/hierarchical) because only this one accepts `valid_from` +
/// `if_not_exists`, which the hierarchy needs for datestamping and re-run safety.
#[allow(dead_code)]
fn edge_body(
    source_id: Uuid,
    target_id: Uuid,
    relationship: &str,
    valid_from: Option<&str>,
) -> serde_json::Value {
    let mut b = serde_json::json!({
        "source_id": source_id,
        "target_id": target_id,
        "source_type": "claim",
        "target_type": "claim",
        "relationship": relationship,
        "if_not_exists": true,
        "properties": { "source": "git-history" },
    });
    if let Some(ts) = valid_from {
        b["valid_from"] = serde_json::json!(ts);
    }
    b
}

/// Create an idempotent, datestamped edge via POST /api/v1/edges. Both 200 and
/// 201 mean success (existing edge returned vs newly created).
#[allow(dead_code)]
async fn link_edge(
    client: &reqwest::Client,
    endpoint: &str,
    source_id: Uuid,
    target_id: Uuid,
    relationship: &str,
    valid_from: Option<&str>,
) -> Result<(), String> {
    let url = format!("{endpoint}/api/v1/edges");
    let resp = client
        .post(&url)
        .json(&edge_body(source_id, target_id, relationship, valid_from))
        .timeout(std::time::Duration::from_secs(30))
        .send()
        .await
        .map_err(|e| format!("edge POST failed: {e}"))?;
    let status = resp.status();
    if status.is_success() {
        Ok(())
    } else {
        Err(format!(
            "edge {}: {}",
            status,
            resp.text().await.unwrap_or_default()
        ))
    }
}

// =============================================================================
// RESOLUTION LINKING
// =============================================================================

/// Does a claim with this id exist, as far as the caller can see? `properties`
/// are not exposed by the read endpoint, but existence is all we need before
/// creating a resolution edge.
///
/// # Errors
/// The question was not answered: a network failure, or any status other than
/// success and 404.
#[allow(dead_code)]
async fn claim_exists(client: &reqwest::Client, endpoint: &str, id: Uuid) -> Result<bool, String> {
    let url = format!("{endpoint}/api/v1/claims/{id}");
    let resp = client
        .get(&url)
        .timeout(std::time::Duration::from_secs(15))
        .send()
        .await
        .map_err(|e| format!("look up claim {id}: {e}"))?;
    match resp.status() {
        s if s.is_success() => Ok(true),
        reqwest::StatusCode::NOT_FOUND => Ok(false),
        s => Err(format!(
            "look up claim {id}: {s}: {}",
            resp.text().await.unwrap_or_default()
        )),
    }
}

/// Does `content` cite exactly `PR #<n>`? The server's `content_contains` is a
/// case-insensitive substring match, so `PR #8` also returns claims citing
/// `PR #80`, `PR #812` or `SPR #8`; a digit right after the number, or a letter
/// or digit right before `PR`, rules those out.
fn content_cites_pr(content: &str, n: u64) -> bool {
    let haystack = content.to_ascii_lowercase();
    let needle = format!("pr #{n}");
    haystack.match_indices(&needle).any(|(i, _)| {
        // `apr #8` or `SPR #8` is not `PR #8`: no letter or digit right before.
        let starts_a_word = !haystack[..i]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphanumeric());
        starts_a_word
            && !haystack[i + needle.len()..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_digit())
    })
}

/// The ids in a `GET /api/v1/claims` response whose content cites exactly
/// `PR #<n>` (see `content_cites_pr`). `None` when the body is not such a
/// response.
fn claim_ids_citing_pr(v: &serde_json::Value, n: u64) -> Option<Vec<Uuid>> {
    Some(
        v["claims"]
            .as_array()?
            .iter()
            .filter(|c| {
                c["content"]
                    .as_str()
                    .is_some_and(|t| content_cites_pr(t, n))
            })
            .filter_map(|c| c["id"].as_str()?.parse::<Uuid>().ok())
            .collect(),
    )
}

/// Find the current claims whose CONTENT cites "PR #<n>", reading every page.
///
/// # Errors
/// A page could not be read, so the answer would be incomplete.
#[allow(dead_code)]
async fn find_claims_citing_pr(
    client: &reqwest::Client,
    endpoint: &str,
    n: u64,
) -> Result<Vec<Uuid>, String> {
    let needle = format!("PR #{n}");
    let url = format!("{endpoint}/api/v1/claims");
    let mut found = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let mut query = vec![
            ("content_contains", needle.as_str()),
            ("is_current", "true"),
            ("limit", "100"),
        ];
        if let Some(cursor) = &after {
            query.push(("after", cursor));
        }
        let resp = client
            .get(&url)
            .query(&query)
            .timeout(std::time::Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| format!("look up claims citing {needle}: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!(
                "look up claims citing {needle}: {status}: {}",
                resp.text().await.unwrap_or_default()
            ));
        }
        let page: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| format!("decode claims citing {needle}: {e}"))?;
        found
            .extend(claim_ids_citing_pr(&page, n).ok_or_else(|| {
                format!("claims citing {needle}: no `claims` list in the answer")
            })?);
        let next = page["next_cursor"].as_str().map(str::to_string);
        if next.is_none() || next == after {
            return Ok(found);
        }
        after = next;
    }
}

/// For each resolved target, create `target --RESOLVED_BY--> PR`, datestamped at
/// merge time. Direction reads "X was resolved by this PR". `RESOLVED_BY` is in
/// `VALID_RELATIONSHIPS` and non-evidential (no DS recompute). Self-references and
/// the PR's own claim are skipped; UUID refs are validated for existence first, so
/// an id that names no claim is dropped. A lookup that fails is an error: the
/// run says so and can be repeated, every write before it being idempotent.
#[allow(dead_code)]
async fn link_resolutions(
    client: &reqwest::Client,
    endpoint: &str,
    pr_claim_id: Uuid,
    refs: &References,
    merged_at: &str,
) -> Result<usize, String> {
    let mut linked = 0;
    for uuid in &refs.claim_uuids {
        if *uuid != pr_claim_id && claim_exists(client, endpoint, *uuid).await? {
            link_edge(
                client,
                endpoint,
                *uuid,
                pr_claim_id,
                "RESOLVED_BY",
                Some(merged_at),
            )
            .await?;
            linked += 1;
        }
    }
    for n in &refs.pr_numbers {
        for target in find_claims_citing_pr(client, endpoint, *n).await? {
            if target != pr_claim_id {
                link_edge(
                    client,
                    endpoint,
                    target,
                    pr_claim_id,
                    "RESOLVED_BY",
                    Some(merged_at),
                )
                .await?;
                linked += 1;
            }
        }
    }
    Ok(linked)
}

// =============================================================================
// REFS LINKING
// =============================================================================

/// The claim ids that the `Refs:` lines among `trailers` name, lower-cased and
/// without repeats: a UUID, or its first 8 hex digits. The other forms the
/// protocol allows (a numbered ruling, an issue or pull request number) and any
/// other word ("backlog", "and") name no claim id and are left out.
fn refs_claim_ids(trailers: &[String]) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    for word in trailers
        .iter()
        .filter_map(|line| refs_value(line))
        .flat_map(|v| v.split(|c: char| c.is_whitespace() || c == ',' || c == ';'))
        .filter(|w| !w.contains('#'))
        .flat_map(|w| w.split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_'))
    {
        let short = word.len() == 8 && word.chars().all(|c| c.is_ascii_hexdigit());
        let full = word.len() == 36 && word.parse::<Uuid>().is_ok();
        let id = word.to_ascii_lowercase();
        if (short || full) && !ids.contains(&id) {
            ids.push(id);
        }
    }
    ids
}

/// The one claim that `id` ([`refs_claim_ids`]) names among those the caller
/// may read. `None` when there is none, or when a short id fits more than one:
/// the server gives a claim the caller cannot read the answer it gives an id
/// that does not exist, and so does this.
///
/// # Errors
/// The question was not answered (network, or a status that is no answer).
async fn resolve_ref(
    client: &reqwest::Client,
    endpoint: &str,
    id: &str,
) -> Result<Option<Uuid>, String> {
    if let Ok(uuid) = id.parse::<Uuid>() {
        return Ok(claim_exists(client, endpoint, uuid).await?.then_some(uuid));
    }
    let resp = client
        .get(format!("{endpoint}/api/v1/resolve/prefix"))
        .query(&[("prefix", id), ("kind", "claim"), ("limit", "2")])
        .timeout(std::time::Duration::from_secs(15))
        .send()
        .await
        .map_err(|e| format!("look up id {id}: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!(
            "look up id {id}: {status}: {}",
            resp.text().await.unwrap_or_default()
        ));
    }
    let answer: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("decode the answer for id {id}: {e}"))?;
    let matches = answer["matches"]
        .as_array()
        .ok_or_else(|| format!("look up id {id}: no `matches` list in the answer"))?;
    match matches.as_slice() {
        [one] => one["id"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .map(Some)
            .ok_or_else(|| format!("look up id {id}: a match without an id")),
        _ => Ok(None),
    }
}

/// Create `commit --cites--> claim` for every claim the commit's `Refs:` lines
/// name, datestamped at commit time, and return how many there are. `cites` is
/// belief-neutral, and says no more than the line does: only a resolving word
/// makes a `RESOLVED_BY` edge ([`extract_references`]). An id that names no
/// claim the caller may read is reported on stderr and is not an error.
///
/// # Errors
/// A lookup or an edge failed. Both are safe to repeat.
async fn link_refs(
    client: &reqwest::Client,
    endpoint: &str,
    commit: &ParsedCommit,
    commit_claim_id: Uuid,
) -> Result<usize, String> {
    let mut linked = 0;
    for id in refs_claim_ids(&commit.trailers) {
        let Some(target) = resolve_ref(client, endpoint, &id).await? else {
            eprintln!(
                "{}: Refs {id}: names no single claim this caller can read; not linked",
                prefix_on_char_boundary(&commit.hash, 12)
            );
            continue;
        };
        if target != commit_claim_id {
            link_edge(
                client,
                endpoint,
                commit_claim_id,
                target,
                "cites",
                Some(&commit.date),
            )
            .await?;
            linked += 1;
        }
    }
    Ok(linked)
}

/// Resolve semantic edges from enrichment data and submit them as API edges.
///
/// For each commit's enrichment, maps `target_hash` → `claim_id` via the
/// relationship tracker, then POSTs the edge to the API endpoint.
///
/// Returns (submitted, skipped, failed) counts.
async fn submit_edges(
    commits: &[ParsedCommit],
    enrichments: &[EnrichedData],
    tracker: &RelationshipTracker,
    endpoint: &str,
    client: &reqwest::Client,
) -> (usize, usize, usize) {
    let mut submitted = 0;
    let mut skipped = 0;
    let mut failed = 0;

    for (commit, enrichment) in commits.iter().zip(enrichments.iter()) {
        if enrichment.semantic_edges.is_empty() {
            continue;
        }

        // Look up the source claim ID for this commit
        let source_id = match tracker.hash_to_claim.get(&commit.hash) {
            Some(id) => *id,
            None => {
                // Source commit wasn't submitted (e.g., it was a duplicate)
                skipped += enrichment.semantic_edges.len();
                continue;
            }
        };

        for edge in &enrichment.semantic_edges {
            // Resolve target hash to claim ID
            let target_id = match tracker.hash_to_claim.get(&edge.target_hash) {
                Some(id) => *id,
                None => {
                    // Target commit not found — might not be in this batch
                    skipped += 1;
                    continue;
                }
            };

            let request = CreateEdgeRequest {
                source_id,
                target_id,
                source_type: "claim".to_string(),
                target_type: "claim".to_string(),
                relationship: edge.relationship.clone(),
                properties: Some(serde_json::json!({
                    "strength": edge.strength,
                    "rationale": edge.rationale,
                    "source": "llm_enrichment"
                })),
            };

            let url = format!("{endpoint}/api/v1/edges");
            match client
                .post(&url)
                .json(&request)
                .timeout(std::time::Duration::from_secs(10))
                .send()
                .await
            {
                Ok(response) if response.status().is_success() => {
                    submitted += 1;
                }
                Ok(response) => {
                    let status = response.status();
                    let body = response.text().await.unwrap_or_default();
                    eprintln!(
                        "Edge submission failed (HTTP {status}): {source_id} --[{}]--> {target_id}: {body}",
                        edge.relationship
                    );
                    failed += 1;
                }
                Err(e) => {
                    eprintln!(
                        "Edge submission error: {source_id} --[{}]--> {target_id}: {e}",
                        edge.relationship
                    );
                    failed += 1;
                }
            }
        }
    }

    (submitted, skipped, failed)
}

/// Count the total number of semantic edges across all enrichments
fn count_semantic_edges(enrichments: &[EnrichedData]) -> usize {
    enrichments.iter().map(|e| e.semantic_edges.len()).sum()
}

// =============================================================================
// PR-HIERARCHICAL INGESTION
// =============================================================================

/// Build a reqwest client, attaching `Authorization: Bearer <token>` when a
/// token is configured. Required because the label PATCH route
/// (`PATCH /api/v1/claims/{id}/labels`) demands `claims:write`; a tokenless
/// client would 401 on every label application.
fn build_http_client(token: Option<&str>) -> reqwest::Client {
    if let Some(tok) = token {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            reqwest::header::AUTHORIZATION,
            reqwest::header::HeaderValue::from_str(&format!("Bearer {tok}"))
                .expect("bearer token is a valid header value"),
        );
        reqwest::Client::builder()
            .default_headers(headers)
            .build()
            .expect("client builder with bearer header")
    } else {
        reqwest::Client::new()
    }
}

/// Assemble the `repo → PR → commit` claim hierarchy for one merged PR:
/// find-or-create the repo root + PR node, attribute the PR to the orchestrator
/// agent and each commit to its git author's agent (an outside contributor's to
/// the system agent, [`build_outside_packet`]), stamp the `decomposes_to` edges
/// at merge/commit time, and link the PR to any backlog / resolution claims it
/// resolves via `RESOLVED_BY` (design §4, §6, §7).
async fn run_pr_ingest(args: &Args) -> Result<(), String> {
    let client = build_http_client(args.token.as_deref());
    let repo_slug = args.repo_slug.clone().ok_or("--repo-slug required")?;
    let mut meta = PrMeta {
        repo_slug: repo_slug.clone(),
        number: args.pr_number.ok_or("--pr-number required")?,
        title: args.pr_title.clone().ok_or("--pr-title required")?,
        body: args.pr_body.clone().unwrap_or_default(),
        merge_sha: args.merge_sha.clone().ok_or("--merge-sha required")?,
        merged_at: args.merged_at.clone().ok_or("--merged-at required")?,
        author_login: args.pr_author.clone().unwrap_or_default(),
    };
    let rev_range = args.rev_range.clone().ok_or("--rev-range required")?;
    let commits = parse_git_log_range(&args.repo, &rev_range)?;

    // Resolution references (PR-level): the claims and PR numbers that the PR
    // body and the commit claims say they resolve. Computed up front so --dry-run can show the
    // planned resolution targets, and reused by section 5 below.
    let mut ref_text = meta.body.clone();
    for c in &commits {
        ref_text.push_str("\n\n");
        ref_text.push_str(&c.claim_text);
    }
    let refs = extract_references(&ref_text);

    // --dry-run: parse + print the planned hierarchy and resolution targets, then
    // return BEFORE any POST (the first write is register_agent in section 2).
    // Safe to run on untrusted/unmerged PRs since it makes no network calls.
    if args.dry_run {
        println!(
            "[dry-run] repo={} pr=#{} commits={} refs={:?}",
            meta.repo_slug,
            meta.number,
            commits.len(),
            refs
        );
        for c in &commits {
            let ids = refs_claim_ids(&c.trailers);
            if !ids.is_empty() {
                println!(
                    "[dry-run] {} cites {}",
                    prefix_on_char_boundary(&c.hash, 12),
                    ids.join(", ")
                );
            }
        }
        // The keys an operator registers for the people of its own team, which
        // only the real key file gives. This is the place to read them: a live
        // run credits an author without a linked agent to the system agent.
        match args.author_key_file.as_deref().map(GitAuthorKeys::load) {
            Some(Ok(keys)) => {
                for author in commit_authors(&keys, &commits, name_and_address) {
                    println!(
                        "[dry-run] {}: {} {}",
                        author.who, author.param, author.value
                    );
                }
            }
            Some(Err(e)) => eprintln!("warning: the authors' keys are not shown: {e}"),
            None => {}
        }
        return Ok(());
    }

    // The host secret for the author and repo-root keys, checked before any
    // network call: a live run without it is refused.
    let author_keys = author_keys_for_run(args.author_key_file.as_deref(), false)?;
    // The orchestrator's own key, when this host holds it, is read before any
    // network call too; it is bound to its agent below, before any write.
    let orchestrator_signer = args
        .orchestrator_key_file
        .as_deref()
        .map(OrchestratorKey::load_signer)
        .transpose()?;

    // 1) Resolve the implementing orchestrator agent: explicit flag, then trailer
    //    (PR body, then each commit's trailer block), then
    //    EPIGRAPH_DEFAULT_ORCHESTRATOR_ID as the fallback.
    let orchestrator_id = resolve_orchestrator_agent(
        args.orchestrator_id,
        &meta.body,
        &commits,
        std::env::var("EPIGRAPH_DEFAULT_ORCHESTRATOR_ID")
            .ok()
            .as_deref(),
    )?;
    let held_orchestrator = match orchestrator_signer {
        Some(signer) => OrchestratorKey::resolve(&client, &args.endpoint, signer).await?,
        None => {
            eprintln!(
                "warning: no --orchestrator-key-file: the PR node is unsigned and is \
                 refused where EPIGRAPH_REQUIRE_SIGNATURES is on"
            );
            None
        }
    };
    if let Some(k) = held_orchestrator
        .as_ref()
        .filter(|k| k.agent_id != orchestrator_id)
    {
        eprintln!(
            "warning: the PR's orchestrator {orchestrator_id} is not the key file's agent {}: \
             the PR node is unsigned and is refused where EPIGRAPH_REQUIRE_SIGNATURES is on",
            k.agent_id
        );
    }

    // What the run stores or prints goes through this filter, whoever wrote it:
    // a caller may keep the output in a log.
    let own_emails: Vec<&str> = commits.iter().map(|c| c.author_email.as_str()).collect();
    let filter = EmailFilter::new(&own_emails)?;
    meta.title = filter.text(&meta.title);
    meta.body = filter.text(&meta.body);

    let mut system_agent = RunAgent::keyed(
        "the repository's system agent".to_string(),
        &author_keys.repo_root(),
        vec![repo_key(&repo_slug)],
    );
    // The git authors first: the commits of outside contributors are written
    // as the system agent, so they are among the packets it is checked for.
    let mut authors = Vec::new();
    // Each other author's agent, by public key.
    let mut author_ids: HashMap<String, Uuid> = HashMap::new();
    // The packets this run credits to the system agent for the first time.
    let mut credited: HashSet<String> = HashSet::new();
    for (agent, answer) in ask_all(
        &client,
        &args.endpoint,
        commit_authors(&author_keys, &commits, |c| filter.shown_name(c).to_string()),
        true,
    )
    .await?
    {
        match answer.agent_id.filter(|_| !answer.is_outside_author()) {
            Some(id) => {
                author_ids.insert(agent.value.clone(), id);
                authors.push((agent, answer));
            }
            None => {
                for packet in &agent.packets {
                    let answer = agent.ask(&client, &args.endpoint, Some(packet)).await?;
                    if !answer.stored {
                        credited.insert(packet.clone());
                    }
                }
                system_agent.packets.extend(agent.packets);
            }
        }
    }
    let author_id_of = |commit: &ParsedCommit| {
        let key = author_keys.author(&commit.author_email).public_key();
        author_ids.get(&hex::encode(key)).copied()
    };

    // Every agent the run writes as, checked before the first write.
    let run_agents = vec![
        system_agent,
        RunAgent {
            who: "the PR's orchestrator".to_string(),
            param: "agent_id",
            value: orchestrator_id.to_string(),
            packets: vec![pr_key(&meta)],
        },
    ];
    let mut run_agents = ask_all(&client, &args.endpoint, run_agents, true).await?;
    let system_agent_id = run_agents[0].1.agent_id;
    run_agents.extend(authors);

    // A commit keeps one claim and one credit when its author was linked, or
    // the token or the key file changed, since it was stored. Its submit is
    // answered with the claim it has when this token has a record of it, or
    // when a current claim has the packet's author and content. Another claim
    // that names it may be its import under another agent, or not be about it
    // at all: that is the operator's to say, never this run's. A claim that
    // waits for review would make the submit fail part-way, and a rejected one
    // is a reviewer's no, so both stop the run here.
    let naming = claims_naming(&client, &args.endpoint, &run_agents[0].0, &commits).await?;
    let mut settling = Settling {
        filter: &filter,
        confirmed: args.commit_claims.iter().cloned().collect(),
        differs: args.commit_claims_differ.iter().cloned().collect(),
        taken: HashMap::new(),
        unsettled: Vec::new(),
        beside: Vec::new(),
    };
    for commit in &commits {
        let Some(claims) = naming.get(&commit.hash) else {
            continue;
        };
        let packet = commit_key(&commit.hash);
        let (author, content) = match author_id_of(commit) {
            Some(id) => (Some(id), commit_content(&filter.commit(commit))),
            None => (system_agent_id, outside_content(commit, &filter)),
        };
        let content_hash = hex::encode(ContentHasher::hash(content.as_bytes()));
        let (own, others): (Vec<&NamingClaim>, Vec<&NamingClaim>) = claims.iter().partition(|c| {
            Some(c.claim.agent_id) == author && c.claim.content_hash == content_hash
        });
        if own.iter().any(|c| c.is_current && c.standing().is_some()) {
            credited.remove(&packet);
            settling.leave(commit, &others);
            settling.pass_over(commit, &others);
            continue;
        }
        // Whatever its state: one that waits for review or was rejected stops
        // the run here, before its first write.
        let to_settle = !own.is_empty() || others.iter().any(|c| c.current().is_some());
        if (to_settle || others.iter().any(|c| c.replaced_elsewhere()))
            && !run_agents[0]
                .0
                .ask(&client, &args.endpoint, Some(&packet))
                .await?
                .stored
        {
            settling.pass_over(commit, &others);
            if to_settle {
                credited.remove(&packet);
                settling.settle(commit, &own, &others);
            }
        }
    }
    let settling = settling;
    for (agent, _) in &mut run_agents {
        agent
            .packets
            .retain(|packet| !settling.taken.contains_key(packet));
    }
    for line in shortened(&settling.beside) {
        eprintln!("notice: {line}");
    }
    // Before the check, which may refuse the run: an operator who has just
    // changed the author key file sees here which of its own people to link.
    for commit in commits
        .iter()
        .filter(|c| credited.contains(&commit_key(&c.hash)))
    {
        eprintln!(
            "notice: commit {} is new and goes to the system agent for good once a run succeeds: \
             its git author {} (public_key {}) has no linked agent",
            prefix_on_char_boundary(&commit.hash, 12),
            filter.shown_name(commit),
            hex::encode(author_keys.author(&commit.author_email).public_key()),
        );
    }
    if let Err(refused) = check_run_authors(&client, &args.endpoint, &run_agents).await {
        return Err(match settling.unsettled.len() {
            0 => refused,
            n => format!(
                "{refused}\n{n} claims that name commits of this run need a decision too; the \
                 next run lists them once it may write as every agent."
            ),
        });
    }
    settling.check()?;
    let taken = settling.taken;

    // 2) Repo root node, attributed to a fixed system agent (NOT the per-PR
    //    orchestrator). Keying on the orchestrator made the repo node's
    //    (content_hash, agent_id) vary per PR, defeating the server's find-or-create
    //    and re-creating the repo node every run. We register the system agent and
    //    use its returned id as the node's author. Registration is now `.await?`
    //    (not best-effort) because create_agent is idempotent on public_key
    //    (Plan 2.5 Tasks 1-2): a re-run returns the same id instead of a 400.
    let repo_root_signer = author_keys.repo_root();
    let repo_root_id = AgentRegistry::register_agent(
        &client,
        &args.endpoint,
        &repo_root_signer,
        "git-ingester-system",
    )
    .await?;
    let repo_id = ensure_repo_node(
        &client,
        &args.endpoint,
        &repo_slug,
        repo_root_id,
        &repo_root_signer,
    )
    .await?;

    // 3) PR node, attributed to (and, with its key, signed by) the orchestrator.
    let pr_packet = pr_node_packet(&meta, orchestrator_id, held_orchestrator.as_ref());
    let pr_id = submit_packet(&client, &args.endpoint, &pr_packet).await?;
    // repo --decomposes_to--> PR, stamped at merge time.
    link_edge(
        &client,
        &args.endpoint,
        repo_id,
        pr_id,
        "decomposes_to",
        Some(&meta.merged_at),
    )
    .await?;

    // 4) Commit children, each attributed to its git author's agent, or to the
    //    system agent when the author is an outside contributor. No agent is
    //    registered for a git author. A commit whose claim the operator
    //    confirmed keeps it.
    let mut commit_ids = Vec::with_capacity(commits.len());
    for commit in &commits {
        let commit_id = if let Some(id) = taken.get(&commit_key(&commit.hash)) {
            *id
        } else {
            let (signer, packet) = match author_id_of(commit) {
                Some(author_id) => {
                    let signer = author_keys.author(&commit.author_email);
                    let packet = build_packet(&filter.commit(commit), &signer, author_id, None);
                    (signer, packet)
                }
                None => (
                    author_keys.repo_root(),
                    build_outside_packet(commit, &filter, &author_keys, repo_root_id),
                ),
            };
            let commit_label = format!("repo:{repo_slug}");
            submit_find_or_create(
                &client,
                &args.endpoint,
                packet,
                &["source:git-history", "node:commit", &commit_label],
                Some(&signer),
            )
            .await
            .map_err(|e| format!("commit {}: {e}", commit.hash))?
        };
        // PR --decomposes_to--> commit, stamped at commit time.
        link_edge(
            &client,
            &args.endpoint,
            pr_id,
            commit_id,
            "decomposes_to",
            Some(&commit.date),
        )
        .await?;
        commit_ids.push(commit_id);
    }

    // 5) Resolution links (PR-level): create the RESOLVED_BY edges for the
    //    references gathered above (UUID refs + PR-number citations).
    let linked = link_resolutions(&client, &args.endpoint, pr_id, &refs, &meta.merged_at).await?;

    // 6) Refs links (commit-level): each commit cites the claims its `Refs:`
    //    lines name. Last, so that a failure here leaves the rest written.
    let mut cited = 0;
    for (commit, id) in commits.iter().zip(commit_ids) {
        cited += link_refs(&client, &args.endpoint, commit, id).await?;
    }
    println!(
        "PR #{}: repo={repo_id} pr={pr_id} commits={} resolved_links={linked} refs_links={cited}",
        meta.number,
        commits.len()
    );
    Ok(())
}

// =============================================================================
// MAIN
// =============================================================================

#[tokio::main]
async fn main() {
    dotenvy::dotenv().ok();

    let args = match Args::parse() {
        Ok(args) => args,
        Err(msg) => {
            eprintln!("{msg}");
            std::process::exit(1);
        }
    };

    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into()))
        .init();

    // PR-hierarchical ingestion is a distinct mode: it builds a repo -> PR ->
    // commit hierarchy from the supplied PR metadata + rev-range and returns.
    if args.pr_mode {
        if let Err(e) = run_pr_ingest(&args).await {
            eprintln!("pr-ingest failed: {e}");
            std::process::exit(1);
        }
        return;
    }

    // Parse git log
    println!("Parsing git log from: {}", args.repo.display());
    let commits = match parse_git_log(&args.repo, args.since.as_deref(), args.limit) {
        Ok(commits) => commits,
        Err(e) => {
            eprintln!("Error parsing git log: {e}");
            std::process::exit(1);
        }
    };

    if commits.is_empty() {
        println!("No commits found.");
        return;
    }

    println!("Parsed {} commits", commits.len());

    // Summarize commit types
    let mut type_counts: HashMap<String, usize> = HashMap::new();
    for c in &commits {
        *type_counts.entry(c.commit_type.to_string()).or_default() += 1;
    }
    for (t, count) in &type_counts {
        println!("  {t}: {count}");
    }

    // Create or load primary agent signer
    let primary_signer = if args.agent_key == "generate" {
        let signer = AgentSigner::generate();
        println!(
            "Generated primary agent key (public): {}",
            hex::encode(signer.public_key())
        );
        Some(signer)
    } else if args.agent_key == "per-author" {
        // Per-author mode: each unique email gets its own agent
        println!("Using per-author agent mode");
        None
    } else {
        use base64::{engine::general_purpose::STANDARD, Engine};

        let key_bytes: Vec<u8> = match STANDARD.decode(&args.agent_key) {
            Ok(bytes) => bytes,
            Err(e) => {
                eprintln!("Invalid base64 agent key: {e}");
                std::process::exit(1);
            }
        };
        let key_array: [u8; 32] = match key_bytes.try_into() {
            Ok(arr) => arr,
            Err(_) => {
                eprintln!("Agent key must be exactly 32 bytes (got different length)");
                std::process::exit(1);
            }
        };
        match AgentSigner::from_bytes(&key_array) {
            Ok(signer) => Some(signer),
            Err(e) => {
                eprintln!("Invalid agent key: {e}");
                std::process::exit(1);
            }
        }
    };

    // Per-author keys need the host secret; a live per-author run without it is
    // refused here, before enrichment or registration makes a network call. The
    // other modes never derive an author key.
    let author_keys = if primary_signer.is_none() {
        match author_keys_for_run(args.author_key_file.as_deref(), args.dry_run) {
            Ok(keys) => keys,
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
    } else {
        GitAuthorKeys::ephemeral()
    };

    // Per-author mode writes as every git author, so all of them are checked
    // before the run registers or submits anything, as in PR mode.
    if primary_signer.is_none() && !args.dry_run {
        let client = build_http_client(args.token.as_deref());
        let check = async {
            let authors = commit_authors(&author_keys, &commits, name_and_address);
            let asked = ask_all(&client, &args.endpoint, authors, false).await?;
            check_run_authors(&client, &args.endpoint, &asked).await
        };
        if let Err(e) = check.await {
            eprintln!("per-author ingest failed: {e}");
            std::process::exit(1);
        }
    }

    // Agent management: single shared agent or per-author agents
    let mut registry = AgentRegistry::new(author_keys);
    let mut shared_agent_id = primary_signer.as_ref().map(|_| Uuid::new_v4());

    if let Some(id) = shared_agent_id {
        println!("Agent ID: {id}");
    }

    // Run enrichment
    let enricher: Box<dyn CommitEnricher> = match args.enricher {
        EnricherMode::Noop => Box::new(NoopEnricher),
        EnricherMode::Llm => {
            let client = enrichment_client(
                &std::env::var("ENRICHMENT_LLM_PROVIDER").unwrap_or_else(|_| "epigraph".into()),
                &args,
            )
            .unwrap_or_else(|e| {
                eprintln!("Failed to create LLM client: {e}");
                std::process::exit(1);
            });
            Box::new(LlmEnricher::new(client))
        }
    };

    println!("Using enricher: {}", enricher.name());
    let enrichments = match enricher.enrich(&commits).await {
        Ok(e) => e,
        Err(e) => {
            eprintln!("Enrichment failed: {e}");
            std::process::exit(1);
        }
    };

    // Pre-populate agents for all unique authors (needed for per-author mode)
    if primary_signer.is_none() {
        for commit in &commits {
            registry.get_or_create(&commit.author_email, &commit.author_name);
        }
        println!(
            "Created {} agents for {} unique authors",
            registry.len(),
            registry.len()
        );
    }

    // Build HTTP client with optional bearer token for auth
    let build_client = || -> reqwest::Client {
        if let Some(ref tok) = args.token {
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert(
                reqwest::header::AUTHORIZATION,
                reqwest::header::HeaderValue::from_str(&format!("Bearer {tok}")).unwrap(),
            );
            reqwest::Client::builder()
                .default_headers(headers)
                .build()
                .unwrap()
        } else {
            reqwest::Client::new()
        }
    };

    // Register agents with the API server (only in live mode)
    if !args.dry_run {
        let client = build_client();
        if let Some(ref signer) = primary_signer {
            let display_name = commits
                .first()
                .map(|c| c.author_name.as_str())
                .unwrap_or("ingester");
            match AgentRegistry::register_agent(&client, &args.endpoint, signer, display_name).await
            {
                Ok(id) => {
                    shared_agent_id = Some(id);
                    println!("Registered shared agent: {id}");
                }
                Err(e) => {
                    eprintln!("Failed to register shared agent: {e}");
                    std::process::exit(1);
                }
            }
        } else {
            // Register all per-author agents
            for (email, author) in registry.agents.iter_mut() {
                match AgentRegistry::register_agent(&client, &args.endpoint, &author.signer, email)
                    .await
                {
                    Ok(id) => {
                        author.agent_id = id;
                        println!("  Registered agent for {email}: {id}");
                    }
                    Err(e) => {
                        eprintln!("Failed to register agent for {email}: {e}");
                        std::process::exit(1);
                    }
                }
            }
        }
    }

    // Build packets with per-author agent support and enrichment data
    let packets: Vec<EpistemicPacket> = commits
        .iter()
        .zip(enrichments.iter())
        .map(|(commit, enrichment)| {
            if let Some(ref signer) = primary_signer {
                build_packet(commit, signer, shared_agent_id.unwrap(), Some(enrichment))
            } else {
                let author = registry.get_or_create(&commit.author_email, &commit.author_name);
                build_packet(commit, &author.signer, author.agent_id, Some(enrichment))
            }
        })
        .collect();

    println!("Built {} epistemic packets", packets.len());

    // Relationship detection: track challenges and refinements
    let mut tracker = RelationshipTracker::new();

    if args.dry_run {
        println!("\n--- DRY RUN MODE ---");
        for (i, (packet, commit)) in packets.iter().zip(commits.iter()).enumerate() {
            let claim_preview = if packet.claim.content.len() > 80 {
                format!("{}...", prefix_on_char_boundary(&packet.claim.content, 77))
            } else {
                packet.claim.content.clone()
            };
            println!("\nPacket {}: \"{}\"", i + 1, claim_preview);
            println!("  Hash: {}", &commit.hash[..12]);
            println!("  Author: {} <{}>", commit.author_name, commit.author_email);
            println!("  Date: {}", commit.date);
            println!(
                "  Evidence: {} item(s), Verification: {} item(s)",
                commit.evidence.len(),
                commit.verification.len(),
            );
            println!(
                "  Methodology: {}, confidence: {:.0}%, initial_truth: {:.1}",
                packet.reasoning_trace.methodology,
                packet.reasoning_trace.confidence * 100.0,
                packet.claim.initial_truth.unwrap_or(0.0),
            );
            println!("  Files changed: {}", commit.files_changed.len());
            let refs = refs_claim_ids(&commit.trailers);
            if !refs.is_empty() {
                println!("  Cites: {}", refs.join(", "));
            }

            // Show detected relationships
            if let Some(challenged) = tracker.find_challenged_feat(commit) {
                println!("  Challenges: feat claim {challenged}");
            }
            if let Some(parent) = tracker.find_parent_claim(commit) {
                println!("  Refines: parent claim {parent}");
            }

            // Show LLM-discovered semantic edges
            for edge in &enrichments[i].semantic_edges {
                println!(
                    "  Edge: --[{}]--> {} (strength: {:.2})",
                    edge.relationship,
                    prefix_on_char_boundary(&edge.target_hash, 12),
                    edge.strength,
                );
            }

            // Simulate recording for relationship tracking
            let fake_id = Uuid::new_v4();
            tracker.record(commit, fake_id);
        }

        let total_edges = count_semantic_edges(&enrichments);
        if total_edges > 0 {
            println!("\nEnrichment discovered {total_edges} semantic edges");
        }
        println!("\nDry run complete. Use without --dry-run to submit.");
        return;
    }

    // Submit packets
    let client = build_client();
    let mut submitted = 0;
    let mut skipped = 0;
    let mut failed = 0;

    // Create PROV-O Activity record for this ingestion run
    let activity_agent_id = shared_agent_id.unwrap_or_else(Uuid::new_v4);
    let activity_id = create_activity(
        &client,
        &args.endpoint,
        "ingestion",
        activity_agent_id,
        &format!("Git history ingestion: {} commits", commits.len()),
        serde_json::json!({
            "repo": args.repo.display().to_string(),
            "commits_count": commits.len(),
            "since": args.since,
        }),
    )
    .await;

    // `cites` edges of the commits' `Refs:` lines.
    let mut refs_linked = 0;
    let mut refs_failed = 0;

    // Provenance the run could not record: the claims are stored all the same.
    let mut provenance_failed = 0;
    if let Some(ref id) = activity_id {
        println!("Created activity: {id}");
    } else {
        provenance_failed += 1;
    }

    for (i, (packet, commit)) in packets.iter().zip(commits.iter()).enumerate() {
        let url = format!("{}/api/v1/submit/packet", args.endpoint);

        // Log any detected relationships
        if let Some(challenged) = tracker.find_challenged_feat(commit) {
            println!(
                "  [{}/{}] fix({}) challenges feat claim {challenged}",
                i + 1,
                packets.len(),
                commit.scope
            );
        }

        let progress = format!("[{}/{}]", i + 1, packets.len());
        match submit_with_retry(&client, &url, packet, &progress).await {
            Submission::Stored(result) => {
                println!(
                    "{progress} Submitted: {} (truth={:.3})",
                    result.claim_id, result.truth_value,
                );
                tracker.record(commit, result.claim_id);
                submitted += 1;

                match link_refs(&client, &args.endpoint, commit, result.claim_id).await {
                    Ok(n) => refs_linked += n,
                    Err(e) => {
                        eprintln!("{progress} Refs not linked: {e}");
                        refs_failed += 1;
                    }
                }

                // Create edge: Activity --generated--> Claim
                if let Some(act_id) = activity_id {
                    if let Err(e) = create_prov_edge(
                        &client,
                        &args.endpoint,
                        act_id,
                        "activity",
                        result.claim_id,
                        "claim",
                        "generated",
                    )
                    .await
                    {
                        eprintln!("{progress} Provenance edge not created: {e}");
                        provenance_failed += 1;
                    }
                }
            }
            Submission::Invalid(body) => {
                eprintln!("{progress} Validation error (skipping): {body}");
                skipped += 1;
            }
            Submission::Failed(e) => {
                eprintln!("{progress} Failed: {e}");
                failed += 1;
            }
        }

        // Rate limiting: ~10 claims/second
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }

    println!(
        "\nClaim ingestion: {submitted} submitted, {skipped} skipped, {failed} failed, {} total",
        packets.len()
    );

    if refs_linked > 0 || refs_failed > 0 {
        println!("Refs links: {refs_linked} linked, {refs_failed} commit(s) failed");
    }

    // Submit semantic edges discovered by enrichment
    let total_edges = count_semantic_edges(&enrichments);
    if total_edges > 0 {
        println!("\nSubmitting {total_edges} semantic edges from enrichment...");
        let (edges_submitted, edges_skipped, edges_failed) =
            submit_edges(&commits, &enrichments, &tracker, &args.endpoint, &client).await;
        println!(
            "Edge submission: {edges_submitted} submitted, {edges_skipped} skipped, {edges_failed} failed"
        );
        if edges_failed > 0 {
            failed += edges_failed;
        }
    }

    // Complete the activity record
    if let Some(ref act_id) = activity_id {
        let completed = complete_activity(
            &client,
            &args.endpoint,
            *act_id,
            serde_json::json!({
                "claims_submitted": submitted,
                "claims_skipped": skipped,
                "claims_failed": failed,
            }),
        )
        .await;
        if let Err(e) = completed {
            eprintln!("Warning: failed to complete activity: {e}");
            provenance_failed += 1;
        }
    }

    if provenance_failed > 0 {
        println!("\nProvenance records failed: {provenance_failed}");
    }
    println!("\nIngestion complete.");

    if failed > 0 || refs_failed > 0 || provenance_failed > 0 {
        std::process::exit(1);
    }
}

// =============================================================================
// PACKET SUBMISSION
// =============================================================================

/// How the submission of one packet ended.
enum Submission {
    Stored(SubmitResponse),
    /// Refused as invalid (400): sending it again would not help.
    Invalid(String),
    Failed(String),
}

/// Whether an answer to `POST /api/v1/submit/packet` is worth sending the
/// packet again: a 429, a 5xx, or the 409 whose `details.code` says the
/// database stopped the submission over a lock and kept nothing of it
/// ([`epigraph_core::lock_conflict`]). No other 409, whatever its words.
fn packet_answer_is_retryable(status: reqwest::StatusCode, body: &str) -> bool {
    status == reqwest::StatusCode::TOO_MANY_REQUESTS
        || status.is_server_error()
        || (status == reqwest::StatusCode::CONFLICT
            && serde_json::from_str::<serde_json::Value>(body).is_ok_and(|answer| {
                answer["details"]["code"] == epigraph_core::lock_conflict::LOCK_CONFLICT_CODE
            }))
}

/// Submit one packet. An answer worth another try
/// ([`packet_answer_is_retryable`]) gets one after 1, 2 and 4 seconds; a
/// packet still refused then is a failed one.
async fn submit_with_retry(
    client: &reqwest::Client,
    url: &str,
    packet: &EpistemicPacket,
    progress: &str,
) -> Submission {
    let mut delays = [1, 2, 4].into_iter();
    loop {
        let sent = client
            .post(url)
            .json(packet)
            .timeout(std::time::Duration::from_secs(30))
            .send()
            .await;
        let response = match sent {
            Ok(response) => response,
            Err(e) => return Submission::Failed(format!("connection error: {e}")),
        };
        let status = response.status();
        if status.is_success() {
            return match response.json().await {
                Ok(result) => Submission::Stored(result),
                Err(e) => Submission::Failed(format!("response parse error: {e}")),
            };
        }
        let body = response.text().await.unwrap_or_default();
        if status == reqwest::StatusCode::BAD_REQUEST {
            return Submission::Invalid(body);
        }
        let error = format!("HTTP {status}: {body}");
        let retryable = packet_answer_is_retryable(status, &body);
        match delays.next().filter(|_| retryable) {
            Some(delay) => {
                eprintln!("{progress} {error}; trying again in {delay} s");
                tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
            }
            None => return Submission::Failed(error),
        }
    }
}

// =============================================================================
// PROV-O ACTIVITY HELPERS
// =============================================================================

/// Send a provenance request whose answer body is not needed.
///
/// # Errors
/// No answer, or any status other than success.
async fn send_prov(request: reqwest::RequestBuilder) -> Result<(), String> {
    let resp = request
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = resp.status();
    if status.is_success() {
        return Ok(());
    }
    let body = resp.text().await.unwrap_or_default();
    Err(format!("HTTP {status}: {body}"))
}

/// Create a PROV-O Activity record via the API. Returns the activity ID on success.
async fn create_activity(
    client: &reqwest::Client,
    endpoint: &str,
    activity_type: &str,
    agent_id: Uuid,
    description: &str,
    properties: serde_json::Value,
) -> Option<Uuid> {
    let url = format!("{endpoint}/api/v1/activities");
    let body = serde_json::json!({
        "activity_type": activity_type,
        "agent_id": agent_id,
        "description": description,
        "properties": properties,
    });

    match client
        .post(&url)
        .json(&body)
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            #[derive(Deserialize)]
            struct ActivityResp {
                id: Uuid,
            }
            match resp.json::<ActivityResp>().await {
                Ok(r) => Some(r.id),
                Err(e) => {
                    eprintln!("Warning: activity created, but its answer was not read: {e}");
                    None
                }
            }
        }
        Ok(resp) => {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            eprintln!("Warning: failed to create activity (HTTP {status}): {body}");
            None
        }
        Err(e) => {
            eprintln!("Warning: failed to create activity: {e}");
            None
        }
    }
}

/// Mark a PROV-O Activity as completed via the API.
async fn complete_activity(
    client: &reqwest::Client,
    endpoint: &str,
    activity_id: Uuid,
    properties: serde_json::Value,
) -> Result<(), String> {
    let url = format!("{endpoint}/api/v1/activities/{activity_id}/complete");
    let body = serde_json::json!({ "properties": properties });
    send_prov(client.put(&url).json(&body)).await
}

/// Create a provenance edge (Activity --> Entity) via the API.
async fn create_prov_edge(
    client: &reqwest::Client,
    endpoint: &str,
    source_id: Uuid,
    source_type: &str,
    target_id: Uuid,
    target_type: &str,
    relationship: &str,
) -> Result<(), String> {
    let url = format!("{endpoint}/api/v1/edges");
    let body = serde_json::json!({
        "source_id": source_id,
        "target_id": target_id,
        "source_type": source_type,
        "target_type": target_type,
        "relationship": relationship,
        "properties": { "prov_type": format!("prov:{relationship}") },
    });
    send_prov(client.post(&url).json(&body)).await
}

// =============================================================================
// TESTS
// =============================================================================

// The one canonical viewer fixture, at the crate root as `protocol_gen` has it.
#[cfg(all(test, feature = "db"))]
#[path = "../../../epigraph-db/tests/viewer_fixture.rs"]
mod viewer_fixture;

#[cfg(test)]
#[path = "ingest_git/tests.rs"]
mod tests;
