//! `LlmProvider` — pluggable language-model backend for the `EpiGraph` kernel.
//!
//! The kernel ships with [`NoOpLlmProvider`], which fails every request with
//! [`LlmError::NotAvailable`]. Concrete built-ins (Anthropic API, mock) plus
//! any private/enterprise extensions register themselves at process startup
//! via [`register_llm_provider`]; the [`default_llm_provider`] helper walks
//! the registry and returns the first provider whose
//! [`LlmProvider::is_active`] returns `true`.
//!
//! # Extension point contract
//!
//! - [`LlmProvider::is_active`] must be cheap (env-var check, file existence,
//!   etc.) and may return different answers across calls if the environment
//!   changes. The `default_llm_provider` walk skips inactive providers but
//!   does not unregister them.
//! - [`LlmProvider::complete_json`] is the canonical inference call. Errors
//!   are wrapped in [`LlmError`]; HTTP-like rate limits get
//!   [`LlmError::RateLimited`] so callers can implement backoff; a model or
//!   safety-classifier refusal gets [`LlmError::Refusal`], which depends on
//!   the prompt and should not be retried with the same prompt.
//! - [`LlmProvider::complete_json_schema`] passes a JSON Schema for the
//!   answer. Its default ignores the schema and calls `complete_json`;
//!   providers that can enforce a schema override it. Callers validate the
//!   answer either way.
//! - Names are unique. Registering a second provider with the same `name()`
//!   replaces the existing entry (last write wins).
//! - Insertion order matters: the most-recently-registered provider is
//!   preferred by [`default_llm_provider`], so private/enterprise extensions
//!   always outrank built-ins.

use async_trait::async_trait;
use std::sync::{Arc, OnceLock, RwLock};
use thiserror::Error;

/// Errors returned by [`LlmProvider`] implementations.
///
/// `Display` and `Debug` never show the `message` of a request that was made
/// ([`RequestFailed`](Self::RequestFailed),
/// [`MalformedResponse`](Self::MalformedResponse), [`Refusal`](Self::Refusal)):
/// a provider's or model's answer can repeat the prompt, and callers print,
/// store and log these errors. Both name the kind of failure, the HTTP status
/// when `message` starts with one (`HTTP 503 ...`), and the message's length. A
/// provider that has something safe to tell the operator logs it itself.
///
/// [`NotAvailable`](Self::NotAvailable) and
/// [`MissingApiKey`](Self::MissingApiKey) are shown in full. They are for what
/// is decided before a prompt is sent, and must not hold any of it.
#[derive(Error)]
pub enum LlmError {
    /// No active provider is registered (typical when callers forgot to
    /// install built-ins or extensions, or when env credentials are absent).
    #[error("no active LLM provider: {0}")]
    NotAvailable(String),

    /// The provider was reachable but the request failed. A `message` that
    /// starts with `HTTP <status>` has that status shown.
    #[error("LLM API request failed: {}", Unshown(message))]
    RequestFailed { message: String },

    /// The provider returned a response that did not parse as expected JSON.
    #[error("LLM returned malformed JSON: {}", Unshown(message))]
    MalformedResponse { message: String },

    /// The provider rate-limited the request. `retry_after_secs` is the wait it
    /// stated, and 0 when it stated none: the caller then chooses its own.
    /// A refused login is never this error.
    #[error("LLM rate limited, {}", stated_wait(*retry_after_secs))]
    RateLimited { retry_after_secs: u64 },

    /// The provider was selected but its credentials are missing.
    #[error("LLM API key not configured for provider: {provider}")]
    MissingApiKey { provider: String },

    /// The model (or a safety classifier in front of it) declined to answer.
    ///
    /// A refusal depends on the prompt's content, not on transport or
    /// parsing, so callers should treat it as terminal for that prompt:
    /// retrying the same prompt spends budget and gets the same answer.
    /// `message` says what stopped the request (e.g. a stop reason).
    #[error("LLM refused the request: {}", Unshown(message))]
    Refusal { message: String },
}

fn stated_wait(retry_after_secs: u64) -> String {
    match retry_after_secs {
        0 => "no wait stated".to_string(),
        secs => format!("retry after {secs}s"),
    }
}

impl std::fmt::Debug for LlmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (name, message) = match self {
            Self::NotAvailable(why) => return f.debug_tuple("NotAvailable").field(why).finish(),
            Self::RateLimited { retry_after_secs } => {
                return f
                    .debug_struct("RateLimited")
                    .field("retry_after_secs", retry_after_secs)
                    .finish()
            }
            Self::MissingApiKey { provider } => {
                return f
                    .debug_struct("MissingApiKey")
                    .field("provider", provider)
                    .finish()
            }
            Self::RequestFailed { message } => ("RequestFailed", message),
            Self::MalformedResponse { message } => ("MalformedResponse", message),
            Self::Refusal { message } => ("Refusal", message),
        };
        f.debug_struct(name)
            .field("message", &format_args!("<{}>", Unshown(message)))
            .finish()
    }
}

/// What is shown in place of an [`LlmError`] message: the HTTP status it starts
/// with, if any, and its length.
struct Unshown<'a>(&'a str);

impl std::fmt::Display for Unshown<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(status) = http_status(self.0) {
            write!(f, "HTTP {status}{}: ", reason_phrase(status))?;
        }
        write!(f, "message of {} bytes not shown", self.0.len())
    }
}

/// The status a message of the form `HTTP <three digits>` starts with.
fn http_status(message: &str) -> Option<u16> {
    let rest = message.strip_prefix("HTTP ")?;
    let digits = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    let status = rest[..digits].parse().ok()?;
    (digits == 3 && (100..600).contains(&status)).then_some(status)
}

/// The standard reason of the statuses an operator meets, with a leading space:
/// scripts that watch a run match `HTTP 401 Unauthorized`. It is looked up, as
/// the words after the status in a message can be the provider's own.
const fn reason_phrase(status: u16) -> &'static str {
    match status {
        400 => " Bad Request",
        401 => " Unauthorized",
        403 => " Forbidden",
        404 => " Not Found",
        408 => " Request Timeout",
        413 => " Payload Too Large",
        500 => " Internal Server Error",
        502 => " Bad Gateway",
        503 => " Service Unavailable",
        504 => " Gateway Timeout",
        _ => "",
    }
}

/// Pluggable language-model backend.
///
/// Implementors live in built-in crates (Anthropic, Mock) or in private /
/// enterprise extension crates. Each kernel-side caller resolves an
/// [`Arc<dyn LlmProvider>`] via [`default_llm_provider`] or
/// [`llm_provider_by_name`] and uses the same async API regardless of
/// backend.
#[allow(clippy::double_must_use)] // async_trait's generated #[must_use] on an already-must-use boxed future
#[async_trait]
pub trait LlmProvider: Send + Sync + 'static {
    /// Stable selector name. Must be unique within the registry. The
    /// `--provider <NAME>` CLI flag matches against this.
    fn name(&self) -> &str;

    /// Human-readable model identifier (e.g. `"claude-sonnet-5-6"`).
    /// Surfaced in logs / status output. May be `"<provider>-not-configured"`
    /// when [`is_active`](Self::is_active) is `false`.
    fn model_name(&self) -> &str;

    /// Returns `true` if this provider can serve a request right now.
    ///
    /// Implementations check for credentials, external binaries, network
    /// reachability, etc. The result may change across calls (e.g. an env
    /// var becomes set), so callers should not cache it.
    ///
    /// `default_llm_provider` skips providers whose `is_active` is `false`.
    fn is_active(&self) -> bool;

    /// Send a prompt; receive a parsed JSON value.
    ///
    /// The JSON shape is caller-defined; providers extract it from the
    /// model's text output (typically by stripping markdown code fences and
    /// running `serde_json::from_str`).
    async fn complete_json(&self, prompt: &str) -> Result<serde_json::Value, LlmError>;

    /// Like [`complete_json`](Self::complete_json), with `schema` (a JSON
    /// Schema object) describing the answer's shape.
    ///
    /// A provider that can constrain its output to a schema (structured
    /// output, a CLI `--json-schema` flag, ...) should override this and
    /// enforce it. The default ignores `schema` and calls `complete_json`
    /// with the same prompt, so existing implementors need no change.
    /// Because a provider may ignore the schema, callers must still validate
    /// every field of the answer.
    ///
    /// A forwarding wrapper (an implementor that delegates to an inner
    /// provider, such as an `Arc` newtype or a recording decorator) must
    /// override this method and forward it to the inner provider's
    /// `complete_json_schema`. Without that override the wrapper gets this
    /// default, and the schema is dropped with no error even when the inner
    /// provider enforces it.
    ///
    /// A downstream subtrait of `LlmProvider` that declares its own method
    /// named `complete_json_schema` makes method-call syntax ambiguous
    /// (E0034) wherever both traits are in scope; such a subtrait should be
    /// removed in favour of this method.
    async fn complete_json_schema(
        &self,
        prompt: &str,
        schema: &serde_json::Value,
    ) -> Result<serde_json::Value, LlmError> {
        let _ = schema;
        self.complete_json(prompt).await
    }
}

// =============================================================================
// KERNEL-DEFAULT NO-OP PROVIDER
// =============================================================================

/// Kernel-default no-op LLM provider.
///
/// Every call returns [`LlmError::NotAvailable`]. Use it when a caller wants
/// a non-`Option<Arc<dyn LlmProvider>>` API but no real backend has been
/// configured — the resulting error message tells the operator what to fix.
#[derive(Debug, Default, Clone)]
pub struct NoOpLlmProvider;

impl NoOpLlmProvider {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

#[async_trait]
impl LlmProvider for NoOpLlmProvider {
    fn name(&self) -> &str {
        "noop"
    }

    fn model_name(&self) -> &str {
        "noop"
    }

    fn is_active(&self) -> bool {
        false
    }

    async fn complete_json(&self, _prompt: &str) -> Result<serde_json::Value, LlmError> {
        Err(LlmError::NotAvailable(
            "no LLM provider registered. Call \
             `epigraph_service::llm::register_builtin_llm_providers()` \
             from `main`, or register a private provider via \
             `epigraph_interfaces::register_llm_provider`."
                .into(),
        ))
    }
}

// =============================================================================
// PROCESS-WIDE REGISTRY
// =============================================================================

type ProviderList = RwLock<Vec<Arc<dyn LlmProvider>>>;
static REGISTRY: OnceLock<ProviderList> = OnceLock::new();

fn registry() -> &'static ProviderList {
    REGISTRY.get_or_init(|| RwLock::new(Vec::new()))
}

/// Register a provider. New registrations are tried FIRST by
/// [`default_llm_provider`], so private extensions outrank built-ins.
/// Re-registering a provider with the same `name()` replaces the existing
/// entry (last write wins).
pub fn register_llm_provider(provider: Arc<dyn LlmProvider>) {
    let r = registry();
    let mut w = r.write().expect("LLM provider registry poisoned");
    let name = provider.name().to_string();
    w.retain(|p| p.name() != name);
    w.insert(0, provider);
}

/// Names of currently registered providers, in priority (newest-first) order.
pub fn registered_llm_providers() -> Vec<String> {
    let r = registry();
    let g = r.read().expect("LLM provider registry poisoned");
    g.iter().map(|p| p.name().to_string()).collect()
}

/// Look up a registered provider by exact name.
pub fn llm_provider_by_name(name: &str) -> Option<Arc<dyn LlmProvider>> {
    let r = registry();
    let g = r.read().expect("LLM provider registry poisoned");
    g.iter().find(|p| p.name() == name).map(Arc::clone)
}

/// Return the first registered provider whose [`LlmProvider::is_active`] is
/// `true`. Falls back to a fresh [`NoOpLlmProvider`] when no provider is
/// active — call sites using the returned `Arc` will surface a clear
/// `NotAvailable` error on first request, rather than panicking at lookup.
///
/// The `mock` built-in (registered by callers that opt into testing) is
/// intentionally skipped by auto-detect; use [`llm_provider_by_name`] for
/// explicit selection of `mock`.
pub fn default_llm_provider() -> Arc<dyn LlmProvider> {
    let r = registry();
    let g = r.read().expect("LLM provider registry poisoned");
    for p in g.iter() {
        if p.name() == "mock" {
            continue;
        }
        if p.is_active() {
            return Arc::clone(p);
        }
    }
    Arc::new(NoOpLlmProvider::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test provider that reports a configurable `is_active` and returns a
    /// fixed JSON value from `complete_json`. Used to exercise registry
    /// semantics without env-var coupling.
    #[derive(Debug)]
    struct TestProvider {
        name: &'static str,
        active: bool,
    }

    #[async_trait]
    impl LlmProvider for TestProvider {
        fn name(&self) -> &str {
            self.name
        }
        fn model_name(&self) -> &str {
            "test"
        }
        fn is_active(&self) -> bool {
            self.active
        }
        async fn complete_json(&self, _prompt: &str) -> Result<serde_json::Value, LlmError> {
            Ok(serde_json::json!({ "from": self.name }))
        }
    }

    /// Test provider whose `complete_json` refuses every prompt, as a
    /// provider does when a safety classifier stops the answer.
    #[derive(Debug)]
    struct RefusingProvider;

    #[async_trait]
    impl LlmProvider for RefusingProvider {
        fn name(&self) -> &str {
            "iface_test_refusing"
        }
        fn model_name(&self) -> &str {
            "test"
        }
        fn is_active(&self) -> bool {
            true
        }
        async fn complete_json(&self, prompt: &str) -> Result<serde_json::Value, LlmError> {
            Err(LlmError::Refusal {
                message: format!("stopped on prompt {prompt:?}"),
            })
        }
    }

    /// A refusal reaches a caller holding `Arc<dyn LlmProvider>` as
    /// `Refusal`, with the provider's reason, and not as one of the
    /// retryable or transport variants, so the caller can stop retrying. What
    /// it prints names the refusal and leaves the reason out.
    #[tokio::test]
    async fn refusal_reaches_dyn_caller_as_refusal_with_reason() {
        let p: Arc<dyn LlmProvider> = Arc::new(RefusingProvider);
        let err = p.complete_json("q1").await.unwrap_err();
        match &err {
            LlmError::Refusal { message } => assert_eq!(message, "stopped on prompt \"q1\""),
            other => panic!("expected Refusal, got {other:?}"),
        }
        let shown = err.to_string();
        assert!(
            shown.contains("refused") && !shown.contains("stopped on prompt"),
            "Display must name the refusal and not the reason: {shown}"
        );
    }

    /// No kind of failed request shows its message, whatever the provider put
    /// in it, in `Display` or `Debug`: the status and the length are shown.
    #[test]
    fn a_failed_request_shows_its_kind_status_and_length_only() {
        type Build = fn(String) -> LlmError;
        let kinds: [(&str, &str, Build); 3] = [
            ("LLM API request failed: ", "RequestFailed", |message| {
                LlmError::RequestFailed { message }
            }),
            (
                "LLM returned malformed JSON: ",
                "MalformedResponse",
                |message| LlmError::MalformedResponse { message },
            ),
            ("LLM refused the request: ", "Refusal", |message| {
                LlmError::Refusal { message }
            }),
        ];
        for (message, wanted) in [
            ("quokka", "message of 6 bytes not shown"),
            ("", "message of 0 bytes not shown"),
            (
                "HTTP 401 quokka",
                "HTTP 401 Unauthorized: message of 15 bytes not shown",
            ),
            ("HTTP 529", "HTTP 529: message of 8 bytes not shown"),
            // Not a status, so nothing of it is shown.
            ("HTTP 4012 quokka", "message of 16 bytes not shown"),
            ("HTTP 777: quokka", "message of 16 bytes not shown"),
            ("HTTP \u{e9}quokka", "message of 13 bytes not shown"),
        ] {
            for (prefix, name, build) in kinds {
                let err = build(message.to_string());
                assert_eq!(err.to_string(), format!("{prefix}{wanted}"));
                assert_eq!(
                    format!("{err:?}"),
                    format!("{name} {{ message: <{wanted}> }}")
                );
            }
        }
    }

    /// What is decided before a prompt is sent keeps its words: they say what
    /// to configure.
    #[test]
    fn a_missing_provider_or_key_keeps_its_words() {
        for (err, wanted) in [
            (LlmError::NotAvailable("set X".into()), "set X"),
            (
                LlmError::MissingApiKey {
                    provider: "acme".into(),
                },
                "acme",
            ),
        ] {
            assert!(err.to_string().contains(wanted), "{err}");
            assert!(format!("{err:?}").contains(wanted), "{err:?}");
        }
    }

    /// Test provider that does NOT override `complete_json_schema` and whose
    /// `complete_json` echoes the prompt it received, so a test can see
    /// exactly what the default forwarded.
    #[derive(Debug)]
    struct EchoProvider;

    #[async_trait]
    impl LlmProvider for EchoProvider {
        fn name(&self) -> &str {
            "iface_test_echo"
        }
        fn model_name(&self) -> &str {
            "test"
        }
        fn is_active(&self) -> bool {
            true
        }
        async fn complete_json(&self, prompt: &str) -> Result<serde_json::Value, LlmError> {
            Ok(serde_json::json!({ "path": "complete_json", "prompt": prompt }))
        }
    }

    /// Test provider that overrides `complete_json_schema` and reports the
    /// schema it was handed, as a schema-enforcing provider would use it.
    #[derive(Debug)]
    struct SchemaAwareProvider;

    #[async_trait]
    impl LlmProvider for SchemaAwareProvider {
        fn name(&self) -> &str {
            "iface_test_schema_aware"
        }
        fn model_name(&self) -> &str {
            "test"
        }
        fn is_active(&self) -> bool {
            true
        }
        async fn complete_json(&self, prompt: &str) -> Result<serde_json::Value, LlmError> {
            Ok(serde_json::json!({ "path": "complete_json", "prompt": prompt }))
        }
        async fn complete_json_schema(
            &self,
            prompt: &str,
            schema: &serde_json::Value,
        ) -> Result<serde_json::Value, LlmError> {
            Ok(serde_json::json!({
                "path": "complete_json_schema",
                "prompt": prompt,
                "schema": schema,
            }))
        }
    }

    fn title_schema() -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": { "title": { "type": "string", "maxLength": 200 } },
            "required": ["title"]
        })
    }

    /// A provider that does not override `complete_json_schema` answers it
    /// exactly as `complete_json` answers the same prompt: same value, prompt
    /// forwarded unchanged, schema not leaked into the prompt.
    #[tokio::test]
    async fn complete_json_schema_default_forwards_prompt_to_complete_json() {
        let p: Arc<dyn LlmProvider> = Arc::new(EchoProvider);
        let prompt = "narrate cluster 7";
        let via_schema = p
            .complete_json_schema(prompt, &title_schema())
            .await
            .expect("default must succeed when complete_json does");
        let direct = p.complete_json(prompt).await.expect("complete_json");
        assert_eq!(via_schema, direct);
        assert_eq!(
            via_schema,
            serde_json::json!({ "path": "complete_json", "prompt": prompt })
        );
    }

    /// An override is reached through `Arc<dyn LlmProvider>` (the form every
    /// kernel caller holds) and receives the caller's schema intact.
    #[tokio::test]
    async fn complete_json_schema_override_receives_schema_via_dyn() {
        let p: Arc<dyn LlmProvider> = Arc::new(SchemaAwareProvider);
        let schema = title_schema();
        let got = p
            .complete_json_schema("compose", &schema)
            .await
            .expect("override succeeds");
        assert_eq!(got["path"], "complete_json_schema");
        assert_eq!(got["prompt"], "compose");
        assert_eq!(got["schema"], schema);
    }

    /// The default propagates `complete_json`'s error unchanged: a refusal
    /// stays `Refusal` (terminal) and a missing backend stays `NotAvailable`,
    /// rather than being flattened into another variant.
    #[tokio::test]
    async fn complete_json_schema_default_propagates_errors_unchanged() {
        let refusing: Arc<dyn LlmProvider> = Arc::new(RefusingProvider);
        match refusing
            .complete_json_schema("q2", &title_schema())
            .await
            .unwrap_err()
        {
            LlmError::Refusal { message } => assert_eq!(message, "stopped on prompt \"q2\""),
            other => panic!("expected Refusal, got {other:?}"),
        }

        let noop: Arc<dyn LlmProvider> = Arc::new(NoOpLlmProvider::new());
        let err = noop
            .complete_json_schema("q3", &title_schema())
            .await
            .unwrap_err();
        assert!(matches!(err, LlmError::NotAvailable(_)), "got {err:?}");
    }

    #[test]
    fn noop_provider_is_inactive_and_errors_clearly() {
        let p = NoOpLlmProvider::new();
        assert_eq!(p.name(), "noop");
        assert!(!p.is_active());
    }

    #[tokio::test]
    async fn noop_complete_json_errors_with_not_available() {
        let p = NoOpLlmProvider::new();
        let err = p.complete_json("prompt").await.unwrap_err();
        assert!(matches!(err, LlmError::NotAvailable(_)));
    }

    #[test]
    fn register_provider_appears_in_registry() {
        register_llm_provider(Arc::new(TestProvider {
            name: "iface_test_appears",
            active: true,
        }));
        assert!(registered_llm_providers()
            .iter()
            .any(|n| n == "iface_test_appears"));
    }

    #[test]
    fn register_provider_dedups_by_name() {
        register_llm_provider(Arc::new(TestProvider {
            name: "iface_test_dedup",
            active: false,
        }));
        register_llm_provider(Arc::new(TestProvider {
            name: "iface_test_dedup",
            active: false,
        }));
        let count = registered_llm_providers()
            .into_iter()
            .filter(|n| n == "iface_test_dedup")
            .count();
        assert_eq!(count, 1);
    }

    #[test]
    fn register_provider_outranks_earlier_registrations() {
        register_llm_provider(Arc::new(TestProvider {
            name: "iface_test_first",
            active: false,
        }));
        register_llm_provider(Arc::new(TestProvider {
            name: "iface_test_second",
            active: false,
        }));
        let names = registered_llm_providers();
        let first = names.iter().position(|n| n == "iface_test_first");
        let second = names.iter().position(|n| n == "iface_test_second");
        if let (Some(f), Some(s)) = (first, second) {
            assert!(
                s < f,
                "later registration must come first; full list: {names:?}"
            );
        } else {
            panic!("both names must be present; full list: {names:?}");
        }
    }

    #[tokio::test]
    async fn default_llm_provider_returns_first_active() {
        register_llm_provider(Arc::new(TestProvider {
            name: "iface_test_default_active",
            active: true,
        }));
        let p = default_llm_provider();
        // We can't assert `p.name() == "iface_test_default_active"` because
        // other tests register their own active providers in parallel. Verify
        // the contract behaviorally instead: the returned provider must be
        // active.
        assert!(
            p.is_active(),
            "default_llm_provider must return an active provider when one is registered"
        );
    }

    #[tokio::test]
    async fn default_llm_provider_skips_mock() {
        // mock should NEVER be auto-selected (it's opt-in via name lookup).
        register_llm_provider(Arc::new(TestProvider {
            name: "mock",
            active: true,
        }));
        let p = default_llm_provider();
        assert_ne!(
            p.name(),
            "mock",
            "default_llm_provider must skip the `mock` provider"
        );
    }

    #[test]
    fn llm_provider_by_name_finds_registered() {
        register_llm_provider(Arc::new(TestProvider {
            name: "iface_test_by_name",
            active: true,
        }));
        let p = llm_provider_by_name("iface_test_by_name").expect("present");
        assert_eq!(p.name(), "iface_test_by_name");
    }

    #[test]
    fn llm_provider_by_name_misses_return_none() {
        assert!(llm_provider_by_name("iface_test_nonexistent_provider").is_none());
    }
}
