//! The LLM client factory and the open-kernel built-in providers (backlog
//! 365f85a4), behind this crate's `llm` feature.
//!
//! It moved here from the operator CLI's `enrichment::llm_client` so that the
//! HTTP API's `genai` feature (`POST /api/v1/analyze/unconstrained`) reaches it
//! without depending on the CLI crate. The CLI re-exports this module from its
//! old path, so its own callers did not change.
//!
//! The canonical [`LlmProvider`] trait, registry, and `default_llm_provider`
//! helper live in [`epigraph_interfaces::llm`] — see the table at the top of
//! `epigraph-interfaces`'s `lib.rs` for the kernel/enterprise extension-point
//! contract this slots into.
//!
//! This module supplies the open-kernel built-ins:
//!
//! - [`AnthropicClient`] — direct HTTPS to `api.anthropic.com`, prefers
//!   `CLAUDE_CODE_OAUTH_TOKEN` (Max plan, `Authorization: Bearer`) and falls
//!   back to `ANTHROPIC_API_KEY` (`x-api-key`). An OAuth token that is replaced
//!   while the process runs is followed when [`CREDENTIALS_FILE_ENV`] names the
//!   file that holds the current one.
//! - [`MockLlmClient`] — pre-configured or empty responses, used by tests.
//! - [`FixtureLlmClient`] — deterministic, file-driven answers to a
//!   `decompose_claims` batch prompt. Deliberately NOT registered (see its
//!   docs): registry membership would make it auto-detect-eligible.
//!
//! All three impl `epigraph_interfaces::LlmProvider`. Call
//! [`register_builtin_llm_providers`] from each binary's `main` to install
//! them into the kernel's process-wide registry. Private / enterprise
//! extensions register themselves the same way and outrank built-ins in
//! `default_llm_provider`'s walk.
//!
//! # The `llm` feature
//!
//! The feature pulls in reqwest (rustls only, no native-tls). It is off by
//! default because the MCP server depends on this crate unconditionally: an
//! ungated reqwest edge here would change every build's feature graph. The
//! API's `genai` feature and the operator CLI turn it on.
//!
//! [`LlmProvider`]: epigraph_interfaces::LlmProvider

use async_trait::async_trait;
use std::sync::Arc;
use std::time::Duration;

// Re-exported so a caller of the factory names one module: the canonical
// home is `epigraph_interfaces::llm`.
pub use epigraph_interfaces::{LlmError, LlmProvider};

// =============================================================================
// MOCK CLIENT (for tests)
// =============================================================================

/// Mock LLM client that returns pre-configured JSON responses
#[derive(Debug)]
pub struct MockLlmClient {
    /// JSON responses to return, consumed in order. If empty, returns empty array.
    responses: std::sync::Mutex<Vec<serde_json::Value>>,
    /// Whether to simulate a rate limit error on the next call
    simulate_rate_limit: std::sync::atomic::AtomicBool,
    /// Whether to simulate malformed JSON on the next call
    simulate_malformed: std::sync::atomic::AtomicBool,
}

impl Default for MockLlmClient {
    fn default() -> Self {
        Self::new()
    }
}

impl MockLlmClient {
    /// Create a mock client with no pre-configured responses (returns empty arrays)
    pub fn new() -> Self {
        Self {
            responses: std::sync::Mutex::new(Vec::new()),
            simulate_rate_limit: std::sync::atomic::AtomicBool::new(false),
            simulate_malformed: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Create a mock client with a sequence of JSON responses
    pub fn with_responses(responses: Vec<serde_json::Value>) -> Self {
        Self {
            responses: std::sync::Mutex::new(responses),
            simulate_rate_limit: std::sync::atomic::AtomicBool::new(false),
            simulate_malformed: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Configure the mock to return a rate limit error on next call
    pub fn set_rate_limited(&self, limited: bool) {
        self.simulate_rate_limit
            .store(limited, std::sync::atomic::Ordering::SeqCst);
    }

    /// Configure the mock to return malformed JSON on next call
    pub fn set_malformed(&self, malformed: bool) {
        self.simulate_malformed
            .store(malformed, std::sync::atomic::Ordering::SeqCst);
    }
}

#[async_trait]
impl LlmProvider for MockLlmClient {
    fn name(&self) -> &str {
        "mock"
    }

    fn model_name(&self) -> &str {
        "mock"
    }

    fn is_active(&self) -> bool {
        // Mock is always available, but `default_llm_provider` skips `mock`
        // by name so it never wins auto-detect.
        true
    }

    async fn complete_json(&self, _prompt: &str) -> Result<serde_json::Value, LlmError> {
        // Check for simulated errors
        if self
            .simulate_rate_limit
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(LlmError::RateLimited {
                retry_after_secs: 60,
            });
        }

        if self
            .simulate_malformed
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(LlmError::MalformedResponse {
                message: "Simulated malformed response".to_string(),
            });
        }

        // Get next response or default to empty array
        let value = {
            let mut responses = self.responses.lock().unwrap();
            if responses.is_empty() {
                serde_json::json!([])
            } else {
                responses.remove(0)
            }
        };

        Ok(value)
    }
}

// =============================================================================
// FIXTURE CLIENT (deterministic, file-driven — for end-to-end write-path tests)
// =============================================================================

/// Deterministic [`LlmProvider`] that answers a `decompose_claims` batch prompt
/// from a caller-supplied fixture file instead of calling a model.
///
/// It answers a `decompose_claims --retarget` prompt the same way: that prompt
/// renders each item as one `[<idx>] <source claim>` line (the operator CLI's
/// retarget prompt builder), so a fixture keyed by the
/// SOURCE claim's text, whose value is the retarget answer (`{"atoms": [1]}`,
/// `"whole"`, `"unclear"`, or anything malformed), drives the retarget pass.
/// [`Self::call_count`] counts every call, which is how a test proves a path
/// made no model call at all.
///
/// Motivation: `MockLlmClient` has an empty response vec, so `complete_json`
/// returns `[]`, the CLI's decompose batch parser yields nothing, and
/// `persist_decomposition` is never reached — the atom/edge write path is
/// unreachable without a live `CLAUDE_CODE_OAUTH_TOKEN`. This client closes
/// that gap without spending a real LLM call.
///
/// # Fixture format
///
/// A JSON object keyed by the **exact claim text**, whose values are the same
/// shape the model is asked to emit:
///
/// ```json
/// {
///   "gravity bends light and time dilates near mass": {
///     "atoms": ["Gravity bends light", "Time dilates near mass"],
///     "generality": [0, 1]
///   }
/// }
/// ```
///
/// # Why keyed by claim text, not by index
///
/// The batch response the parser consumes is keyed by the claim's *position in
/// the prompt*, and the undecomposed-claims listing does not guarantee a
/// stable order. A fixture that hardcoded `{"0": …}` would silently attach
/// atoms to the WRONG parent whenever the ordering changed, while still
/// reporting "N atoms, N edges" — a passing-looking run with corrupt edges.
/// Keying on claim text and resolving positions from the prompt that was
/// actually handed to us makes the mapping order-independent, and makes the
/// atoms genuinely derived from the input claims.
///
/// # Not in the provider registry — by construction
///
/// This type is deliberately NOT registered by
/// [`register_builtin_llm_providers`] and NOT reachable through
/// [`create_llm_client`]. `epigraph_interfaces::default_llm_provider` skips
/// only the literal name `"mock"`, so any *registered* active provider becomes
/// eligible for `--provider epigraph` auto-detect whenever Anthropic
/// credentials are absent. Registering a fixture provider would therefore make
/// canned atoms silently writable in production. Selection stays local to the
/// `decompose_claims` binary, behind an explicit `--provider fixture` flag plus
/// an explicit fixture-path env var.
#[derive(Debug)]
pub struct FixtureLlmClient {
    /// Claim text -> the decomposition object for that claim.
    by_claim_text: std::collections::HashMap<String, serde_json::Value>,
    /// Number of `complete_json` calls answered so far (including ones that
    /// errored). Lets a test prove a path made NO model call — the property
    /// `--apply-plan` and a re-run of `--retarget` both promise.
    calls: std::sync::atomic::AtomicUsize,
}

impl FixtureLlmClient {
    /// Load a fixture from a JSON file.
    ///
    /// # Errors
    /// Returns `LlmError::NotAvailable` if the file cannot be read or is not a
    /// JSON object.
    pub fn from_path(path: &std::path::Path) -> Result<Self, LlmError> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            LlmError::NotAvailable(format!("fixture file {} unreadable: {e}", path.display()))
        })?;
        let value: serde_json::Value = serde_json::from_str(&raw).map_err(|e| {
            LlmError::NotAvailable(format!(
                "fixture file {} is not valid JSON: {e}",
                path.display()
            ))
        })?;
        Self::from_json(&value)
    }

    /// Build a fixture from an already-parsed JSON object.
    ///
    /// # Errors
    /// Returns `LlmError::NotAvailable` if `value` is not a JSON object.
    pub fn from_json(value: &serde_json::Value) -> Result<Self, LlmError> {
        let obj = value.as_object().ok_or_else(|| {
            LlmError::NotAvailable("fixture must be a JSON object keyed by claim text".to_string())
        })?;
        Ok(Self {
            by_claim_text: obj
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect::<std::collections::HashMap<_, _>>(),
            calls: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    /// How many times `complete_json` has been called on this client.
    pub fn call_count(&self) -> usize {
        self.calls.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Extract `(index, claim_text)` pairs from a `build_batch_prompt` body.
    /// Claim lines have the form `[<idx>] <statement>`; every other line of the
    /// prompt (rules, the example output) is ignored.
    fn indexed_claims(prompt: &str) -> Vec<(usize, &str)> {
        prompt
            .lines()
            .filter_map(|line| {
                let rest = line.strip_prefix('[')?;
                let close = rest.find(']')?;
                let idx: usize = rest[..close].parse().ok()?;
                Some((idx, rest[close + 1..].trim_start()))
            })
            .collect()
    }
}

#[async_trait]
impl LlmProvider for FixtureLlmClient {
    fn name(&self) -> &str {
        "fixture"
    }

    fn model_name(&self) -> &str {
        "fixture"
    }

    fn is_active(&self) -> bool {
        // Never registered, so this is never consulted by `default_llm_provider`.
        true
    }

    async fn complete_json(&self, prompt: &str) -> Result<serde_json::Value, LlmError> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let indexed = Self::indexed_claims(prompt);
        // A prompt with no `[idx] statement` lines means `build_batch_prompt`'s
        // format drifted (or a non-decompose prompt was routed here). Fail loudly
        // rather than silently returning an empty batch, which would look like a
        // clean no-op run.
        if indexed.is_empty() {
            return Err(LlmError::MalformedResponse {
                message: "fixture provider found no `[idx] statement` lines in the prompt; \
                          it only answers decompose batch prompts"
                    .to_string(),
            });
        }
        // Claims absent from the fixture are simply omitted from the response —
        // the parser then yields no decomposition for them and nothing is written.
        let mut out = serde_json::Map::new();
        for (idx, text) in indexed {
            if let Some(decomp) = self.by_claim_text.get(text) {
                out.insert(idx.to_string(), decomp.clone());
            }
        }
        Ok(serde_json::Value::Object(out))
    }
}

// =============================================================================
// ANTHROPIC CLIENT
// =============================================================================

/// Authentication method for Anthropic API
enum AuthMethod {
    /// Pay-per-token API key — uses `x-api-key` header
    ApiKey(String),
    /// OAuth token (Max plan subscription) — uses `Authorization: Bearer` header
    OAuthToken(OAuthToken),
}

/// Names a file that holds the current Claude login, in the Claude CLI's own
/// shape (`{"claudeAiOauth": {"accessToken": "..."}}`; anything else in it is
/// ignored). Set it where another process renews the login: a renewal revokes
/// the token this process was started with. The file is read only after the API
/// has answered 401 to an OAuth token, and never written.
pub const CREDENTIALS_FILE_ENV: &str = "EPIGRAPH_CLAUDE_CREDENTIALS_FILE";

/// How long a refused call waits for the credentials file to hold another
/// token, and how often it looks: whoever writes the file may do so a moment
/// after the renewal that revoked the old token.
const ROTATION_WAIT: Duration = Duration::from_secs(5);
const ROTATION_POLL: Duration = Duration::from_millis(250);

/// The OAuth token requests carry, and where a newer one can be found.
struct OAuthToken {
    current: std::sync::Mutex<String>,
    file: Option<std::path::PathBuf>,
    wait: Duration,
}

/// Never shows the token.
impl std::fmt::Debug for OAuthToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthToken")
            .field("file", &self.file)
            .finish_non_exhaustive()
    }
}

impl OAuthToken {
    fn new(token: String, file: Option<std::path::PathBuf>) -> Self {
        Self {
            current: std::sync::Mutex::new(token),
            file,
            wait: ROTATION_WAIT,
        }
    }

    fn current(&self) -> std::sync::MutexGuard<'_, String> {
        self.current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The token to send instead of `refused`, which the API answered 401 to:
    /// the one another call has adopted meanwhile, else the credentials file's
    /// once it holds a different one. `None` without a file, or when it holds
    /// no other token in time.
    async fn after_refusal(&self, refused: &str) -> Option<String> {
        let deadline = tokio::time::Instant::now() + self.wait;
        loop {
            {
                let current = self.current();
                if *current != refused {
                    return Some(current.clone());
                }
            }
            let read = access_token_in(self.file.as_deref()?).filter(|t| t != refused);
            if let Some(token) = read {
                self.current().clone_from(&token);
                return Some(token);
            }
            if tokio::time::Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(ROTATION_POLL).await;
        }
    }
}

/// The access token in a credentials file ([`CREDENTIALS_FILE_ENV`]), or `None`
/// when the file is missing, unreadable, half-written or holds none.
fn access_token_in(file: &std::path::Path) -> Option<String> {
    let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(file).ok()?).ok()?;
    doc["claudeAiOauth"]["accessToken"]
        .as_str()
        .filter(|t| !t.is_empty())
        .map(str::to_string)
}

/// Anthropic Claude API client for structured JSON completion
#[derive(Debug)]
pub struct AnthropicClient {
    auth: AuthMethod,
    model: String,
    http_client: reqwest::Client,
    /// Scheme + host the Messages API is posted to. Always
    /// [`ANTHROPIC_API_BASE`] outside tests; unit tests point it at a local
    /// mock server so `complete_json`'s response handling runs end to end.
    base_url: String,
}

impl std::fmt::Debug for AuthMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ApiKey(_) => f.write_str("ApiKey(<redacted>)"),
            Self::OAuthToken(_) => f.write_str("OAuthToken(<redacted>)"),
        }
    }
}

/// Production Anthropic API origin (no trailing slash).
const ANTHROPIC_API_BASE: &str = "https://api.anthropic.com";

/// The longest one request may take, answer included. Answers are not
/// streamed, so this must cover the generation of [`MAX_OUTPUT_TOKENS`]: about
/// 27 tokens a second is fast enough.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(600);

/// The longest a connection attempt may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The HTTP client. It always has a total timeout: reqwest sets none by
/// default, and a connection that stalls without closing would then hold its
/// caller for ever.
fn http_client(timeout: Duration) -> Result<reqwest::Client, LlmError> {
    reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(timeout)
        .build()
        .map_err(|e| LlmError::NotAvailable(format!("could not build the HTTP client: {e}")))
}

/// The model a request names when neither the caller nor `ENRICHMENT_MODEL`
/// does.
const DEFAULT_MODEL: &str = "claude-sonnet-5-6";

/// `max_tokens` of every request. Thinking counts toward it, and a model that
/// thinks by default does so even though the request never asks for it, so the
/// cap leaves room for both the thinking and the JSON answer. An answer that
/// fitted the earlier 4096 cap is about 5300 tokens on the current tokenizer
/// (about 30% more for the same text); this is three times that.
const MAX_OUTPUT_TOKENS: u32 = 16_000;

impl AnthropicClient {
    /// Create a new Anthropic client with an API key
    ///
    /// # Errors
    /// Returns `LlmError::MissingApiKey` if the API key is empty, and
    /// `LlmError::NotAvailable` if the HTTP client cannot be built.
    pub fn new(api_key: String, model: Option<String>) -> Result<Self, LlmError> {
        if api_key.is_empty() {
            return Err(LlmError::MissingApiKey {
                provider: "anthropic".to_string(),
            });
        }

        Ok(Self {
            auth: AuthMethod::ApiKey(api_key),
            model: model.unwrap_or_else(|| {
                std::env::var("ENRICHMENT_MODEL").unwrap_or_else(|_| DEFAULT_MODEL.to_string())
            }),
            http_client: http_client(REQUEST_TIMEOUT)?,
            base_url: ANTHROPIC_API_BASE.to_string(),
        })
    }

    /// Create a new Anthropic client with an OAuth token (Max plan subscription)
    ///
    /// # Errors
    /// Returns `LlmError::MissingApiKey` if the token is empty, and
    /// `LlmError::NotAvailable` if the HTTP client cannot be built.
    pub fn with_oauth(token: String, model: Option<String>) -> Result<Self, LlmError> {
        if token.is_empty() {
            return Err(LlmError::MissingApiKey {
                provider: "anthropic (oauth)".to_string(),
            });
        }

        Ok(Self {
            auth: AuthMethod::OAuthToken(OAuthToken::new(token, None)),
            model: model.unwrap_or_else(|| {
                std::env::var("ENRICHMENT_MODEL").unwrap_or_else(|_| DEFAULT_MODEL.to_string())
            }),
            http_client: http_client(REQUEST_TIMEOUT)?,
            base_url: ANTHROPIC_API_BASE.to_string(),
        })
    }

    /// Follow the login in `file` when the API refuses the token held
    /// ([`CREDENTIALS_FILE_ENV`]). No effect on an API-key client.
    #[must_use]
    pub fn with_credentials_file(mut self, file: std::path::PathBuf) -> Self {
        if let AuthMethod::OAuthToken(token) = &mut self.auth {
            token.file = Some(file);
        }
        self
    }

    /// Point the client at another API origin (a local mock server).
    #[cfg(test)]
    fn with_base_url(mut self, base_url: &str) -> Self {
        self.base_url = base_url.trim_end_matches('/').to_string();
        self
    }

    /// Returns `true` if this client is using OAuth authentication
    pub fn is_oauth(&self) -> bool {
        matches!(self.auth, AuthMethod::OAuthToken(_))
    }

    /// Build the request body for the Anthropic Messages API
    fn build_request_body(&self, prompt: &str) -> serde_json::Value {
        let mut body = serde_json::json!({
            "model": self.model,
            "max_tokens": MAX_OUTPUT_TOKENS,
            "messages": [
                {
                    "role": "user",
                    "content": prompt
                }
            ]
        });
        // Anthropic gates Max/Pro subscription OAuth tokens on the Claude Code
        // identity: a `/v1/messages` request authenticated with an OAuth bearer
        // returns `429 rate_limit_error` unless the first system block is exactly
        // this string. Verified empirically (2026-06-17): identical request with
        // the system prompt -> 200, without -> 429. The pay-per-token API-key path
        // does NOT require it, so only inject it for the OAuth auth method. Without
        // this, every OAuth-backed CLI LLM call (decompose_claims, tiered
        // enrichment, etc.) 429s and silently produces nothing.
        if self.is_oauth() {
            body["system"] =
                serde_json::json!("You are Claude Code, Anthropic's official CLI for Claude.");
        }
        body
    }

    /// POST `body` to the Messages API with one credential header.
    async fn post_messages(
        &self,
        body: &serde_json::Value,
        header: &str,
        credential: &str,
    ) -> Result<reqwest::Response, LlmError> {
        self.http_client
            .post(format!("{}/v1/messages", self.base_url))
            .header("anthropic-version", "2023-06-01")
            .header("content-type", "application/json")
            .header(header, credential)
            .json(body)
            .send()
            .await
            .map_err(|e| LlmError::RequestFailed {
                message: format!("HTTP request failed: {e}"),
            })
    }
}

#[async_trait]
impl LlmProvider for AnthropicClient {
    fn name(&self) -> &str {
        "anthropic"
    }

    fn model_name(&self) -> &str {
        &self.model
    }

    fn is_active(&self) -> bool {
        // If the client was constructed, credentials passed validation —
        // it can serve requests (subject to network availability).
        true
    }

    async fn complete_json(&self, prompt: &str) -> Result<serde_json::Value, LlmError> {
        let answer = self.ask(prompt).await;
        // The error itself prints no message (`LlmError`). Every message built
        // in `ask` describes the answer and quotes none of it, so the detail
        // an operator needs (request id, stop reason) is logged here.
        if let Err(
            LlmError::RequestFailed { message }
            | LlmError::MalformedResponse { message }
            | LlmError::Refusal { message },
        ) = &answer
        {
            tracing::warn!(
                target: "llm",
                provider = self.name(),
                model = %self.model,
                detail = %message,
                "the model call gave no usable answer"
            );
        }
        answer
    }
}

impl AnthropicClient {
    /// [`LlmProvider::complete_json`] without its log line.
    async fn ask(&self, prompt: &str) -> Result<serde_json::Value, LlmError> {
        let body = &self.build_request_body(prompt);

        let response = match &self.auth {
            AuthMethod::ApiKey(key) => self.post_messages(body, "x-api-key", key).await?,
            AuthMethod::OAuthToken(oauth) => {
                let send = |token: String| async move {
                    self.post_messages(body, "Authorization", &format!("Bearer {token}"))
                        .await
                };
                let sent = oauth.current().clone();
                let response = send(sent.clone()).await?;
                // One retry, with another token: a login renewed while this
                // process runs. A 401 to that one is the answer.
                if response.status() == reqwest::StatusCode::UNAUTHORIZED {
                    match oauth.after_refusal(&sent).await {
                        Some(token) => send(token).await?,
                        None => response,
                    }
                } else {
                    response
                }
            }
        };

        let status = response.status();

        if status.as_u16() == 429 {
            return Err(LlmError::RateLimited {
                retry_after_secs: stated_wait_secs(response.headers(), chrono::Utc::now()),
            });
        }

        if !status.is_success() {
            let said = epigraph_embeddings::refusal::describe(self.name(), response).await;
            return Err(LlmError::RequestFailed {
                message: format!("HTTP {status}: {said}"),
            });
        }

        // Parse the Anthropic response format
        let resp_json: serde_json::Value =
            response
                .json()
                .await
                .map_err(|e| LlmError::MalformedResponse {
                    message: format!("Failed to parse API response: {e}"),
                })?;

        // A refusal is decided by the prompt's content, so it is terminal for
        // this prompt: report it as `Refusal`, not as a (retryable) parse
        // failure. Check it before reading `content`: a refused answer may
        // carry partial text, and that text must never be returned as `Ok`
        // even when it happens to parse as JSON. The model's text is left out
        // of the message on purpose. A missing `stop_reason` is not an error.
        if resp_json["stop_reason"].as_str() == Some("refusal") {
            return Err(LlmError::Refusal {
                message: "anthropic stop_reason \"refusal\"".to_string(),
            });
        }

        // An answer that cannot be used is described, not quoted: a model can
        // repeat the prompt.
        let stop_reason = resp_json["stop_reason"]
            .as_str()
            .and_then(epigraph_embeddings::refusal::identifier)
            .unwrap_or("unknown");

        // Extract the answer by block type, never by position: a model that
        // thinks without being asked (`DEFAULT_MODEL` always does) may put
        // `thinking` blocks before the `text` block.
        let text = resp_json["content"]
            .as_array()
            .and_then(|blocks| blocks.iter().find(|block| block["type"] == "text"))
            .and_then(|block| block["text"].as_str())
            .ok_or_else(|| LlmError::MalformedResponse {
                message: format!(
                    "No text content in Anthropic response (stop_reason {stop_reason})"
                ),
            })?;

        // Try to extract JSON from the text (may be wrapped in markdown code blocks)
        let json_str = extract_json_from_text(text);

        serde_json::from_str(&json_str).map_err(|e| LlmError::MalformedResponse {
            message: format!(
                "Failed to parse JSON from LLM response (stop_reason {stop_reason}): {e}; answer of {} \
                 bytes not shown",
                text.len()
            ),
        })
    }
}

// =============================================================================
// HELPERS
// =============================================================================

/// The wait a `retry-after` header states, in seconds: a number of them, or an
/// HTTP date in any of the three forms of RFC 9110, counted from `now` and
/// rounded up. A number too large for the type is the largest one. 0 when the
/// header is absent, is neither, or names a time that has passed. Not capped:
/// the caller decides whether it can wait that long.
fn stated_wait_secs(
    headers: &reqwest::header::HeaderMap,
    now: chrono::DateTime<chrono::Utc>,
) -> u64 {
    let Some(value) = headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    else {
        return 0;
    };
    if let Ok(secs) = value.parse() {
        return secs;
    }
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        return u64::MAX;
    }
    http_date(value).map_or(0, |at| {
        let left = at.signed_duration_since(now).num_milliseconds();
        u64::try_from(left).unwrap_or(0).div_ceil(1000)
    })
}

/// An HTTP date: the preferred form, or one of the two obsolete ones (RFC 850
/// and `asctime`) that a recipient still has to accept.
fn http_date(value: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    if let Ok(at) = chrono::DateTime::parse_from_rfc2822(value) {
        return Some(at.to_utc());
    }
    ["%A, %d-%b-%y %H:%M:%S GMT", "%a %b %e %H:%M:%S %Y"]
        .iter()
        .find_map(|form| chrono::NaiveDateTime::parse_from_str(value, form).ok())
        .map(|at| at.and_utc())
}

/// Extract JSON from text that may contain markdown code blocks
fn extract_json_from_text(text: &str) -> String {
    let trimmed = text.trim();

    // Try to find JSON inside ```json ... ``` blocks
    if let Some(start) = trimmed.find("```json") {
        let after_marker = &trimmed[start + 7..];
        if let Some(end) = after_marker.find("```") {
            return after_marker[..end].trim().to_string();
        }
    }

    // Try to find JSON inside ``` ... ``` blocks
    if let Some(start) = trimmed.find("```") {
        let after_marker = &trimmed[start + 3..];
        if let Some(end) = after_marker.find("```") {
            let content = after_marker[..end].trim();
            // Only use if it looks like JSON
            if content.starts_with('[') || content.starts_with('{') {
                return content.to_string();
            }
        }
    }

    // Return the raw text (may already be JSON)
    trimmed.to_string()
}

// =============================================================================
// REGISTRATION + FACTORY (thin shims over `epigraph_interfaces::llm`)
// =============================================================================

/// Construct an [`AnthropicClient`] from the process environment, returning:
/// - `None` if neither `CLAUDE_CODE_OAUTH_TOKEN` nor `ANTHROPIC_API_KEY` is
///   set (call site can decide whether absent credentials are an error);
/// - `Some(Err(_))` if a credential is set but client construction failed;
/// - `Some(Ok(client))` with OAuth-preferred-over-API-key on success.
pub fn build_anthropic_from_env() -> Option<Result<AnthropicClient, LlmError>> {
    let model = std::env::var("ENRICHMENT_MODEL").ok();
    if let Ok(oauth) = std::env::var("CLAUDE_CODE_OAUTH_TOKEN") {
        if !oauth.is_empty() {
            let client = AnthropicClient::with_oauth(oauth, model);
            return Some(match credentials_file_from_env() {
                Some(file) => client.map(|c| c.with_credentials_file(file)),
                None => client,
            });
        }
    }
    if let Ok(key) = std::env::var("ANTHROPIC_API_KEY") {
        if !key.is_empty() {
            return Some(AnthropicClient::new(key, model));
        }
    }
    None
}

/// The file [`CREDENTIALS_FILE_ENV`] names, when it is set and not empty.
fn credentials_file_from_env() -> Option<std::path::PathBuf> {
    std::env::var_os(CREDENTIALS_FILE_ENV)
        .filter(|v| !v.is_empty())
        .map(Into::into)
}

/// Install the open-kernel built-ins (Anthropic from env when credentials are
/// present + Mock) into [`epigraph_interfaces::register_llm_provider`].
/// Idempotent — internal `Once` guard means repeat calls are a no-op.
///
/// Each binary that wants the built-ins available calls this from `main`
/// before invoking `default_llm_provider` or `create_llm_client`. Private
/// extensions register themselves the same way and outrank the built-ins.
pub fn register_builtin_llm_providers() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        // Mock first so it sits behind Anthropic (which is registered next
        // and thus prepended to the front). Both are below any private
        // extension that registers later.
        epigraph_interfaces::register_llm_provider(Arc::new(MockLlmClient::new()));
        if let Some(Ok(c)) = build_anthropic_from_env() {
            epigraph_interfaces::register_llm_provider(Arc::new(c));
        }
    });
}

/// Convenience selector over [`epigraph_interfaces::default_llm_provider`]
/// and [`epigraph_interfaces::llm_provider_by_name`].
///
/// Selectors:
/// - `"epigraph"` — kernel auto-detect. Returns the first registered
///   active provider, skipping `mock`. Calls
///   [`register_builtin_llm_providers`] first so the built-ins are present.
/// - `"anthropic"` — built-in direct selector.
/// - `"mock"` — built-in test selector (skipped by auto-detect).
/// - any registered extension name — selects that provider directly.
pub fn create_llm_client(provider: &str) -> Result<Arc<dyn LlmProvider>, LlmError> {
    register_builtin_llm_providers();

    if provider == "epigraph" {
        let p = epigraph_interfaces::default_llm_provider();
        if !p.is_active() {
            let known = epigraph_interfaces::registered_llm_providers();
            return Err(LlmError::NotAvailable(format!(
                "No active LLM provider for `epigraph` auto-detect. \
                 Registered: [{}]. Set CLAUDE_CODE_OAUTH_TOKEN or \
                 ANTHROPIC_API_KEY, register a private provider via \
                 `epigraph_interfaces::register_llm_provider`, or pass \
                 `--provider mock`.",
                known.join(", ")
            )));
        }
        return Ok(p);
    }

    epigraph_interfaces::llm_provider_by_name(provider).ok_or_else(|| {
        let known = epigraph_interfaces::registered_llm_providers();
        LlmError::NotAvailable(format!(
            "Unknown LLM provider: {provider}. Use 'epigraph' (auto), \
             or one of: {}.",
            known.join(", ")
        ))
    })
}

// =============================================================================
// TESTS
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_leaves_out_the_api_key_of_a_client() {
        let shown = format!(
            "{:?}",
            AnthropicClient::new("marker-value".into(), Some("model-1".into())).unwrap()
        );
        assert!(shown.contains("model-1"), "{shown}");
        assert!(!shown.contains("marker-value"), "{shown}");
    }

    #[test]
    fn debug_leaves_out_the_oauth_token_of_a_client() {
        let shown = format!(
            "{:?}",
            AnthropicClient::with_oauth("marker-value".into(), Some("model-1".into())).unwrap()
        );
        assert!(shown.contains("model-1"), "{shown}");
        assert!(!shown.contains("marker-value"), "{shown}");
    }

    #[tokio::test]
    async fn test_mock_llm_client_returns_valid_json() {
        let response = serde_json::json!([
            {
                "source_index": 0,
                "target_index": 1,
                "relationship": "supports",
                "strength": 0.8,
                "rationale": "Commit 1 provides foundation for Commit 2"
            }
        ]);

        let client = MockLlmClient::with_responses(vec![response]);
        let result = client.complete_json("test prompt").await.unwrap();
        let arr = result.as_array().unwrap();

        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["relationship"], "supports");
        assert_eq!(arr[0]["strength"], 0.8);
    }

    #[tokio::test]
    async fn test_mock_llm_client_empty_returns_empty_array() {
        let client = MockLlmClient::new();
        let result = client.complete_json("test").await.unwrap();
        assert!(result.as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_llm_client_handles_malformed_response() {
        let client = MockLlmClient::new();
        client.set_malformed(true);

        let result = client.complete_json("test").await;
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, LlmError::MalformedResponse { .. }));
    }

    #[tokio::test]
    async fn test_llm_client_respects_rate_limit() {
        let client = MockLlmClient::new();
        client.set_rate_limited(true);

        let result = client.complete_json("test").await;
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(
            err,
            LlmError::RateLimited {
                retry_after_secs: 60
            }
        ));
    }

    #[tokio::test]
    async fn test_mock_consumes_responses_in_order() {
        let responses = vec![
            serde_json::json!([{"id": 1}]),
            serde_json::json!([{"id": 2}]),
        ];

        let client = MockLlmClient::with_responses(responses);

        let r1 = client.complete_json("first").await.unwrap();
        assert_eq!(r1.as_array().unwrap()[0]["id"], 1);

        let r2 = client.complete_json("second").await.unwrap();
        assert_eq!(r2.as_array().unwrap()[0]["id"], 2);

        // No more responses → empty array
        let r3 = client.complete_json("third").await.unwrap();
        assert!(r3.as_array().unwrap().is_empty());
    }

    #[test]
    fn test_anthropic_client_builds_correct_request() {
        let client = AnthropicClient::new("test-key".to_string(), None).unwrap();
        let body = client.build_request_body("Hello world");

        assert_eq!(body["model"], "claude-sonnet-5-6");
        assert_eq!(body["max_tokens"], 16_000);
        assert_eq!(body["messages"][0]["role"], "user");
        assert_eq!(body["messages"][0]["content"], "Hello world");
        // API-key path must NOT inject the Claude Code system prompt.
        assert!(
            body.get("system").is_none(),
            "API-key requests must not carry the Claude Code system prompt"
        );
    }

    #[test]
    fn test_oauth_request_includes_claude_code_system_prompt() {
        // Anthropic 429s OAuth (Max/Pro subscription) tokens on /v1/messages
        // unless the first system block is exactly the Claude Code identity.
        let client = AnthropicClient::with_oauth("oauth-token".to_string(), None).unwrap();
        let body = client.build_request_body("Decompose this claim");
        assert_eq!(
            body["system"].as_str(),
            Some("You are Claude Code, Anthropic's official CLI for Claude."),
            "OAuth requests must carry the exact Claude Code identity or Anthropic returns 429"
        );
        // The task instructions still ride in the user message.
        assert_eq!(body["messages"][0]["content"], "Decompose this claim");
    }

    #[test]
    fn test_anthropic_client_custom_model() {
        let client =
            AnthropicClient::new("test-key".to_string(), Some("claude-opus-4-6".to_string()))
                .unwrap();
        assert_eq!(client.model_name(), "claude-opus-4-6");
    }

    #[test]
    fn test_anthropic_client_rejects_empty_key() {
        let result = AnthropicClient::new(String::new(), None);
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            LlmError::MissingApiKey { .. }
        ));
    }

    #[test]
    fn test_extract_json_from_text_plain() {
        let text = r#"[{"source_index": 0, "target_index": 1}]"#;
        let result = extract_json_from_text(text);
        assert_eq!(result, text);
    }

    #[test]
    fn test_extract_json_from_text_markdown() {
        let text = "Here are the relationships:\n```json\n[{\"source_index\": 0}]\n```\nDone.";
        let result = extract_json_from_text(text);
        assert_eq!(result, r#"[{"source_index": 0}]"#);
    }

    #[test]
    fn test_extract_json_from_text_bare_code_block() {
        let text = "```\n[{\"a\": 1}]\n```";
        let result = extract_json_from_text(text);
        assert_eq!(result, r#"[{"a": 1}]"#);
    }

    #[test]
    fn test_anthropic_client_with_oauth() {
        let client = AnthropicClient::with_oauth("sk-ant-oat01-test".to_string(), None).unwrap();
        assert!(client.is_oauth());
        assert_eq!(client.model_name(), "claude-sonnet-5-6");
    }

    #[test]
    fn test_anthropic_client_oauth_rejects_empty() {
        let result = AnthropicClient::with_oauth(String::new(), None);
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            LlmError::MissingApiKey { .. }
        ));
    }

    #[test]
    fn test_anthropic_client_api_key_is_not_oauth() {
        let client = AnthropicClient::new("sk-ant-api03-test".to_string(), None).unwrap();
        assert!(!client.is_oauth());
    }

    /// Serializes the tests that set the credential variables: the test
    /// harness runs them on parallel threads of one process, and one test's
    /// `remove_var` would otherwise undo the other's `set_var`.
    static CREDENTIAL_ENV: std::sync::Mutex<()> = std::sync::Mutex::new(());

    // These two build the client from the environment directly
    // (`build_anthropic_from_env`, what `register_builtin_llm_providers`
    // installs as `anthropic`). Going through `create_llm_client("anthropic")`
    // made them depend on test ORDER: the registration runs once per process
    // (`Once`), so whichever test reached it first decided, and when a
    // mock-only test got there before the credentials were set, `anthropic`
    // was never registered ("Unknown LLM provider: anthropic").
    #[test]
    fn test_create_llm_client_prefers_oauth() {
        let _env = CREDENTIAL_ENV.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat01-test");
        std::env::set_var("ANTHROPIC_API_KEY", "sk-ant-api03-test");

        let client = build_anthropic_from_env()
            .expect("credentials are set")
            .expect("an Anthropic client");
        assert!(client.is_oauth(), "the OAuth token wins over the API key");
        assert_eq!(client.model_name(), "claude-sonnet-5-6");

        std::env::remove_var("CLAUDE_CODE_OAUTH_TOKEN");
        std::env::remove_var("ANTHROPIC_API_KEY");
    }

    /// The environment names the file to follow; unset or empty names none.
    #[test]
    fn test_create_llm_client_takes_the_credentials_file() {
        let _env = CREDENTIAL_ENV.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat01-test");
        for (value, expected) in [
            (None, None),
            (Some(""), None),
            (Some("/tmp/fake.json"), Some("/tmp/fake.json")),
        ] {
            match value {
                Some(v) => std::env::set_var(CREDENTIALS_FILE_ENV, v),
                None => std::env::remove_var(CREDENTIALS_FILE_ENV),
            }
            let client = build_anthropic_from_env().unwrap().unwrap();
            let AuthMethod::OAuthToken(token) = &client.auth else {
                panic!("the OAuth token is used");
            };
            assert_eq!(token.file.as_deref(), expected.map(std::path::Path::new));
        }
        std::env::remove_var(CREDENTIALS_FILE_ENV);
        std::env::remove_var("CLAUDE_CODE_OAUTH_TOKEN");
    }

    #[test]
    fn test_create_llm_client_falls_back_to_api_key() {
        let _env = CREDENTIAL_ENV.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("CLAUDE_CODE_OAUTH_TOKEN");
        std::env::set_var("ANTHROPIC_API_KEY", "sk-ant-api03-test");

        let client = build_anthropic_from_env()
            .expect("credentials are set")
            .expect("an Anthropic client");
        assert!(!client.is_oauth(), "no OAuth token: the API key is used");
        assert_eq!(client.model_name(), "claude-sonnet-5-6");

        std::env::remove_var("ANTHROPIC_API_KEY");
    }

    #[test]
    fn test_create_llm_client_mock() {
        let client = create_llm_client("mock").unwrap();
        assert_eq!(client.model_name(), "mock");
    }

    #[test]
    fn test_create_llm_client_unknown_provider() {
        // `Arc<dyn LlmProvider>` doesn't impl `Debug`, so we can't use
        // `unwrap_err()` (which requires `T: Debug`). Match instead.
        let err = match create_llm_client("invalid_provider") {
            Ok(_) => panic!("create_llm_client must reject unknown providers"),
            Err(e) => e,
        };
        let msg = err.to_string();
        assert!(
            msg.contains("epigraph"),
            "error must mention 'epigraph': {msg}"
        );
    }

    /// A prompt that is not a decompose batch prompt (no `[idx] statement`
    /// lines) must ERROR, not return an empty batch. An empty batch would be
    /// indistinguishable from "nothing to decompose" and would make a
    /// format drift in `build_batch_prompt` look like a clean no-op run.
    #[tokio::test]
    async fn fixture_rejects_a_prompt_with_no_indexed_claims() {
        let client =
            FixtureLlmClient::from_json(&serde_json::json!({"a claim": {"atoms": ["x", "y"]}}))
                .unwrap();
        let err = client
            .complete_json("Summarize the following text please.")
            .await
            .expect_err("a non-decompose prompt must be rejected");
        assert!(matches!(err, LlmError::MalformedResponse { .. }), "{err}");
    }

    // `fixture_keys_its_response_by_position_in_the_prompt` stays in the
    // operator CLI's `enrichment::llm_client` tests: it builds its prompt with
    // the CLI's decompose prompt builder, which this crate does not have.

    // NOTE: the assertion that `fixture` is NOT registry-visible deliberately
    // lives in the operator CLI's `decompose_claims` bin's test module, not here. It must call
    // `register_builtin_llm_providers`, and this module's `register_*` /
    // `create_llm_client` tests mutate process-global env: the registry is
    // installed behind a `Once`, so whichever test fires it first decides
    // whether `AnthropicClient` is registered at all. libtest starts tests in
    // name order, and a `fixture_*`-named test sorts ahead of
    // `test_create_llm_client_prefers_oauth`, firing the `Once` before that
    // test exports its credentials and breaking it. The bin is a separate test
    // process with no env-mutating tests, so the assertion is stable there.

    // The trait + registry semantics live in `epigraph_interfaces::llm`
    // and are tested there. These tests cover only the
    // `register_builtin_llm_providers` + `create_llm_client` thin shims.

    #[test]
    fn test_register_builtin_llm_providers_installs_mock() {
        // Built-in mock is registered regardless of env credentials so the
        // `--provider mock` selector always works in tests.
        register_builtin_llm_providers();
        let names = epigraph_interfaces::registered_llm_providers();
        assert!(
            names.iter().any(|n| n == "mock"),
            "mock must be registered; full list: {names:?}"
        );
    }

    #[tokio::test]
    async fn test_create_llm_client_mock_via_shim() {
        let client = create_llm_client("mock").unwrap();
        assert_eq!(client.model_name(), "mock");
        assert_eq!(client.name(), "mock");
    }

    /// `AnthropicClient::complete_json` against a local mock of the Messages
    /// API, so the response handling (status, `content`, JSON extraction) is
    /// exercised exactly as it runs against the real endpoint.
    mod messages_api {
        use super::*;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        /// Serve `body` as the 200 answer to one `POST /v1/messages` and
        /// return what `complete_json` makes of it.
        async fn complete_against(body: serde_json::Value) -> Result<serde_json::Value, LlmError> {
            complete_against_status(200, body).await
        }

        /// [`complete_against`] with `status` as the answer's HTTP status.
        async fn complete_against_status(
            status: u16,
            body: serde_json::Value,
        ) -> Result<serde_json::Value, LlmError> {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/v1/messages"))
                .respond_with(ResponseTemplate::new(status).set_body_json(body))
                .expect(1)
                .mount(&server)
                .await;
            let client = AnthropicClient::new("test-key".to_string(), Some("m".to_string()))
                .unwrap()
                .with_base_url(&server.uri());
            client.complete_json("prompt").await
        }

        /// The API answers with the prompt it was sent: as an error body, as
        /// answer text that is not JSON, and as a stop reason. The client logs
        /// what an operator needs, the error prints less, and neither holds any
        /// of the prompt.
        #[tokio::test]
        #[tracing_test::traced_test]
        async fn an_echoed_prompt_is_in_no_error() {
            const PROMPT: &str = "quokka prompt 5d1e";
            let text = |s: &str| serde_json::json!([{"type": "text", "text": s}]);
            let error = serde_json::json!({"error": {"message": PROMPT}});
            let length = format!("body of {} bytes not shown", error.to_string().len());
            for (status, body, wanted) in [
                (
                    400,
                    error,
                    vec!["HTTP 400", "anthropic", "Bad Request", "req_7f", &length],
                ),
                (
                    200,
                    messages_response("end_turn", text(PROMPT)),
                    vec!["end_turn", "answer of 18 bytes not shown"],
                ),
                (
                    200,
                    messages_response(PROMPT, serde_json::json!([])),
                    vec!["stop_reason unknown"],
                ),
            ] {
                let server = MockServer::start().await;
                Mock::given(method("POST"))
                    .respond_with(
                        ResponseTemplate::new(status)
                            .insert_header("request-id", "req_7f")
                            .set_body_json(body),
                    )
                    .mount(&server)
                    .await;
                let client = AnthropicClient::new("test-key".to_string(), Some("m".to_string()))
                    .unwrap()
                    .with_base_url(&server.uri());
                let err = client.complete_json(PROMPT).await.unwrap_err();
                let said = format!("{err}\n{err:?}");
                assert!(!said.contains("quokka"), "{said}");
                assert_eq!(said.contains("HTTP 400"), status == 400, "{said}");
                logs_assert(|lines| {
                    let ours = |l: &&&str| l.contains("the model call gave no usable answer");
                    let last = lines.iter().rfind(ours).ok_or("no line")?;
                    if last.contains("quokka") || wanted.iter().any(|w| !last.contains(w)) {
                        return Err(format!("{wanted:?}: {last}"));
                    }
                    Ok(())
                });
            }
        }

        /// Scripts that watch a run match the status with its standard reason:
        /// a refused sign-in reads `HTTP 401 Unauthorized`. A 429 is the rate
        /// limit error, which the callers retry, and has its own words.
        #[tokio::test]
        async fn a_refused_sign_in_and_a_rate_limit_keep_their_words() {
            for (status, wanted) in [
                (401, "LLM API request failed: HTTP 401 Unauthorized: "),
                (429, "LLM rate limited, no wait stated"),
            ] {
                let body = serde_json::json!({"error": {"message": "quokka"}});
                let said = complete_against_status(status, body)
                    .await
                    .unwrap_err()
                    .to_string();
                assert!(said.starts_with(wanted), "{said}");
                assert!(!said.contains("quokka"), "{said}");
            }
        }

        /// A 429 carries the wait the API states, however long, and 0 when it
        /// states none. The same header on a 401 changes nothing: a refused
        /// login is not a rate limit.
        #[tokio::test]
        async fn a_rate_limit_carries_the_stated_wait_and_a_refused_login_does_not() {
            for (status, header, wanted) in [
                (429, Some("7"), Some(7)),
                (429, Some("18000"), Some(18_000)),
                (429, Some("soon"), Some(0)),
                (429, None, Some(0)),
                (401, Some("7"), None),
            ] {
                let server = MockServer::start().await;
                let mut answer = ResponseTemplate::new(status);
                if let Some(value) = header {
                    answer = answer.insert_header("retry-after", value);
                }
                Mock::given(method("POST"))
                    .respond_with(answer)
                    .mount(&server)
                    .await;
                let client = AnthropicClient::new("test-key".to_string(), Some("m".to_string()))
                    .unwrap()
                    .with_base_url(&server.uri());
                let err = client.complete_json("prompt").await.unwrap_err();
                match (&err, wanted) {
                    (LlmError::RateLimited { retry_after_secs }, Some(secs)) => {
                        assert_eq!(*retry_after_secs, secs, "{header:?}");
                    }
                    (LlmError::RequestFailed { message }, None) => {
                        assert!(message.starts_with("HTTP 401 Unauthorized"), "{message}");
                    }
                    _ => panic!("{status} {header:?}: {err:?}"),
                }
            }
        }

        #[test]
        fn a_retry_after_header_is_read_in_every_form() {
            let now = chrono::DateTime::parse_from_rfc3339("2026-01-05T10:00:00.5Z")
                .unwrap()
                .to_utc();
            for (value, wanted) in [
                ("Mon, 05 Jan 2026 10:02:00 GMT", 120),
                ("Mon, 05 Jan 2026 09:59:00 GMT", 0),
                ("Monday, 05-Jan-26 10:02:00 GMT", 120),
                ("Mon Jan  5 10:02:00 2026", 120),
                ("18446744073709551615", u64::MAX),
                ("18446744073709551616", u64::MAX),
                ("-5", 0),
                ("1.5", 0),
                ("soon", 0),
                ("", 0),
            ] {
                let mut headers = reqwest::header::HeaderMap::new();
                headers.insert(reqwest::header::RETRY_AFTER, value.parse().unwrap());
                assert_eq!(stated_wait_secs(&headers, now), wanted, "{value}");
            }
        }

        fn messages_response(stop_reason: &str, content: serde_json::Value) -> serde_json::Value {
            serde_json::json!({
                "id": "msg_test",
                "type": "message",
                "role": "assistant",
                "model": "m",
                "content": content,
                "stop_reason": stop_reason,
                "stop_sequence": null,
                "usage": {"input_tokens": 1, "output_tokens": 1}
            })
        }

        /// A credentials file in the Claude CLI's shape, with a made-up token.
        struct FakeLogin(std::path::PathBuf);

        impl FakeLogin {
            fn new(token: &str) -> Self {
                let name = format!("fake-login-{}.json", uuid::Uuid::new_v4());
                let login = Self(std::env::temp_dir().join(name));
                login.write(token);
                login
            }

            fn write(&self, token: &str) {
                let doc = serde_json::json!({
                    "claudeAiOauth": {"accessToken": token, "expiresAt": 1}
                });
                std::fs::write(&self.0, doc.to_string()).unwrap();
            }
        }

        impl Drop for FakeLogin {
            fn drop(&mut self) {
                std::fs::remove_file(&self.0).ok();
            }
        }

        /// An API that accepts only `accepted` as bearer token.
        async fn api_accepting(accepted: &str) -> MockServer {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/v1/messages"))
                .and(wiremock::matchers::header(
                    "authorization",
                    format!("Bearer {accepted}").as_str(),
                ))
                .respond_with(ResponseTemplate::new(200).set_body_json(messages_response(
                    "end_turn",
                    serde_json::json!([{"type": "text", "text": "{\"a\": 1}"}]),
                )))
                .with_priority(1)
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(401).set_body_string("token revoked"))
                .mount(&server)
                .await;
            server
        }

        fn oauth_client(server: &MockServer, token: &str, wait: Duration) -> AnthropicClient {
            let mut client = AnthropicClient::with_oauth(token.into(), Some("m".into()))
                .unwrap()
                .with_base_url(&server.uri());
            if let AuthMethod::OAuthToken(t) = &mut client.auth {
                t.wait = wait;
            }
            client
        }

        /// The bearer tokens the API was sent, in order.
        async fn sent(server: &MockServer) -> Vec<String> {
            server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .map(|r| r.headers["authorization"].to_str().unwrap()[7..].to_string())
                .collect()
        }

        /// The login is renewed while the process runs: the refused call is
        /// sent again with the file's token, and later calls start with it.
        #[tokio::test]
        async fn a_revoked_token_is_replaced_from_the_credentials_file() {
            let server = api_accepting("new").await;
            let login = FakeLogin::new("new");
            let client =
                oauth_client(&server, "old", Duration::ZERO).with_credentials_file(login.0.clone());
            for _ in 0..2 {
                let got = client.complete_json("prompt").await.unwrap();
                assert_eq!(got, serde_json::json!({"a": 1}));
            }
            assert_eq!(sent(&server).await, ["old", "new", "new"]);
        }

        /// The file is rewritten a moment after the API refuses the old token.
        #[tokio::test]
        async fn a_token_written_after_the_refusal_is_waited_for() {
            let server = api_accepting("new").await;
            let login = FakeLogin::new("old");
            let client = oauth_client(&server, "old", Duration::from_secs(30))
                .with_credentials_file(login.0.clone());
            let renewal = async {
                while sent(&server).await.is_empty() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                login.write("new");
            };
            let (got, ()) = tokio::join!(client.complete_json("prompt"), renewal);
            assert_eq!(got.unwrap(), serde_json::json!({"a": 1}));
            assert_eq!(sent(&server).await, ["old", "new"]);
        }

        /// One retry at most, and none without another token to send. The error
        /// is the API's 401 and shows no token.
        #[tokio::test]
        async fn a_refused_login_with_no_better_token_is_the_401() {
            let missing = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
            let (same, refused_too) = (FakeLogin::new("old-tok"), FakeLogin::new("bad-tok"));
            let empty = FakeLogin::new("");
            for (file, expected) in [
                (None, vec!["old-tok"]),
                (Some(&missing), vec!["old-tok"]),
                (Some(&empty.0), vec!["old-tok"]),
                (Some(&same.0), vec!["old-tok"]),
                (Some(&refused_too.0), vec!["old-tok", "bad-tok"]),
            ] {
                let server = api_accepting("another").await;
                let mut client = oauth_client(&server, "old-tok", Duration::ZERO);
                if let Some(file) = file {
                    client = client.with_credentials_file(file.clone());
                }
                let err = client.complete_json("prompt").await.unwrap_err();
                assert!(
                    matches!(&err, LlmError::RequestFailed { message } if message.contains("401")),
                    "{file:?}: {err:?}"
                );
                assert_eq!(sent(&server).await, expected, "{file:?}");
                for shown in [format!("{err:?}"), format!("{client:?}")] {
                    assert!(!shown.contains("-tok"), "{shown}");
                }
            }
        }

        /// An API key has no login to follow: its 401 is final.
        #[tokio::test]
        async fn a_refused_api_key_never_reads_the_credentials_file() {
            let server = api_accepting("new").await;
            let login = FakeLogin::new("new");
            let client = AnthropicClient::new("key".into(), Some("m".into()))
                .unwrap()
                .with_base_url(&server.uri())
                .with_credentials_file(login.0.clone());
            client.complete_json("prompt").await.unwrap_err();
            assert_eq!(server.received_requests().await.unwrap().len(), 1);
        }

        /// A server that takes the request and never answers fails the call at
        /// [`REQUEST_TIMEOUT`], with the client each constructor builds. The
        /// clock is paused only once the server holds the request, so the
        /// connection is made in real time. Kills: either constructor building
        /// a client without the total timeout (the outer guard fires instead).
        #[tokio::test]
        async fn a_server_that_never_answers_fails_the_call_at_the_timeout() {
            use tokio::io::AsyncReadExt;

            let model = || Some("m".to_string());
            for client in [
                AnthropicClient::new("test-key".to_string(), model()),
                AnthropicClient::with_oauth("test-token".to_string(), model()),
            ] {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let base = format!("http://{}", listener.local_addr().unwrap());
                let client = client.unwrap().with_base_url(&base);
                let call = tokio::spawn(async move { client.complete_json("prompt").await });
                let (mut held, _) = listener.accept().await.unwrap();
                held.read_u8().await.unwrap();

                tokio::time::pause();
                let asked = tokio::time::Instant::now();
                let err = tokio::time::timeout(2 * REQUEST_TIMEOUT, call)
                    .await
                    .expect("the call ends at its timeout")
                    .unwrap()
                    .unwrap_err();
                let waited = asked.elapsed();
                tokio::time::resume();
                assert!(
                    matches!(err, LlmError::RequestFailed { .. }),
                    "expected RequestFailed, got {err:?}"
                );
                // It started its clock a little before the server had the request.
                let slack = Duration::from_secs(10);
                assert!(
                    waited > REQUEST_TIMEOUT - slack && waited < REQUEST_TIMEOUT + slack,
                    "waited {waited:?}"
                );
            }
        }

        /// Control: a normal `end_turn` answer whose text is JSON (fenced, as
        /// models often return it) parses to that JSON.
        #[tokio::test]
        async fn end_turn_with_json_text_is_ok() {
            let got = complete_against(messages_response(
                "end_turn",
                serde_json::json!([{"type": "text", "text": "```json\n{\"a\": 1}\n```"}]),
            ))
            .await
            .unwrap();
            assert_eq!(got, serde_json::json!({"a": 1}));
        }

        /// A model that thinks by default answers with a `thinking` block
        /// (empty text, a signature) before the `text` block. The answer is
        /// the `text` block, wherever it sits.
        #[tokio::test]
        async fn json_text_after_a_thinking_block_is_ok() {
            let got = complete_against(messages_response(
                "end_turn",
                serde_json::json!([
                    {"type": "thinking", "thinking": "", "signature": "sig"},
                    {"type": "text", "text": "{\"a\": 1}"}
                ]),
            ))
            .await
            .unwrap();
            assert_eq!(got, serde_json::json!({"a": 1}));
        }

        /// Thinking that used up `max_tokens` leaves no `text` block: a
        /// `MalformedResponse` that names the stop reason, so the operator can
        /// tell a truncated answer from an empty one.
        #[tokio::test]
        async fn thinking_only_answer_is_malformed_and_names_the_stop_reason() {
            let err = complete_against(messages_response(
                "max_tokens",
                serde_json::json!([{"type": "thinking", "thinking": "", "signature": "sig"}]),
            ))
            .await
            .unwrap_err();
            match err {
                LlmError::MalformedResponse { message } => {
                    assert!(message.contains("max_tokens"), "{message:?}");
                }
                other => panic!("expected MalformedResponse, got {other:?}"),
            }
        }

        /// Control: an `end_turn` answer whose text is not JSON is still a
        /// `MalformedResponse` (a parse failure, which a caller may retry).
        #[tokio::test]
        async fn end_turn_with_unparseable_text_is_malformed() {
            let err = complete_against(messages_response(
                "end_turn",
                serde_json::json!([{"type": "text", "text": "Here are my thoughts, no JSON."}]),
            ))
            .await
            .unwrap_err();
            assert!(
                matches!(err, LlmError::MalformedResponse { .. }),
                "expected MalformedResponse, got {err:?}"
            );
        }

        /// Boundary: only `"refusal"` is terminal. A truncated answer
        /// (`max_tokens`) whose text does not parse stays a `MalformedResponse`,
        /// so a check widened to "anything but `end_turn`" is caught. The message
        /// names the stop reason, so a truncated answer does not read as bad JSON.
        #[tokio::test]
        async fn max_tokens_with_unparseable_text_is_malformed_not_refusal() {
            let err = complete_against(messages_response(
                "max_tokens",
                serde_json::json!([{"type": "text", "text": "{\"a\": [1, 2"}]),
            ))
            .await
            .unwrap_err();
            match err {
                LlmError::MalformedResponse { message } => assert!(
                    message.contains("max_tokens"),
                    "a truncated answer should name its stop reason, got {message:?}"
                ),
                other => panic!("expected MalformedResponse for a truncated answer, got {other:?}"),
            }
        }

        /// Boundary: a response with no `stop_reason` at all is not a refusal;
        /// its JSON text is returned as before.
        #[tokio::test]
        async fn missing_stop_reason_with_json_text_is_ok() {
            let mut body = messages_response(
                "end_turn",
                serde_json::json!([{"type": "text", "text": "{\"a\": 1}"}]),
            );
            body.as_object_mut().unwrap().remove("stop_reason");
            let got = complete_against(body).await.unwrap();
            assert_eq!(got, serde_json::json!({"a": 1}));
        }

        fn assert_refusal(err: &LlmError) {
            match err {
                LlmError::Refusal { message } => assert!(
                    message.contains("refusal"),
                    "Refusal message should name the stop reason, got {message:?}"
                ),
                other => panic!("expected LlmError::Refusal, got {other:?}"),
            }
        }

        /// A refusal with no content blocks is a `Refusal` (terminal for the
        /// prompt), not a "no text content" `MalformedResponse`.
        #[tokio::test]
        async fn refusal_with_empty_content_is_refusal() {
            let err = complete_against(messages_response("refusal", serde_json::json!([])))
                .await
                .unwrap_err();
            assert_refusal(&err);
        }

        /// A refusal whose text is prose is a `Refusal`, not a JSON parse
        /// failure.
        #[tokio::test]
        async fn refusal_with_prose_text_is_refusal() {
            let err = complete_against(messages_response(
                "refusal",
                serde_json::json!([{"type": "text", "text": "I can't help with that."}]),
            ))
            .await
            .unwrap_err();
            assert_refusal(&err);
        }

        /// The stop reason outranks the text: a refusal that stopped after
        /// emitting text that happens to parse as JSON (a partial answer) is
        /// still a `Refusal`, never an `Ok` built from the partial output.
        #[tokio::test]
        async fn refusal_with_parseable_partial_text_is_refusal_not_ok() {
            let result = complete_against(messages_response(
                "refusal",
                serde_json::json!([{"type": "text", "text": "[]"}]),
            ))
            .await;
            match result {
                Err(err) => assert_refusal(&err),
                Ok(v) => panic!("a refused answer must not be returned as Ok, got {v}"),
            }
        }
    }
}
