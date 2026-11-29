//! Unconstrained analysis endpoint: answer a question using an LLM.
//!
//! `POST /api/v1/analyze/unconstrained` takes a question and returns structured
//! factual claims produced by an LLM — no graph constraints. This output is
//! paired with graph-constrained analysis for gap detection.
//!
//! The handler routes through the `LlmClient` trait
//! (`epigraph_cli::enrichment::llm_client::create_llm_client`), which currently
//! supports `"anthropic"` (HTTP, OAuth or API key) and `"mock"`. Downstream
//! distributions can extend the factory with additional providers.
//!
//! This route is feature-gated behind `genai`. With the feature off the handler
//! returns 501.
//!
//! # `claims:admin`, before the body is parsed (backlog f2973ec9)
//!
//! Every call spends the server's LLM credential on a prompt the caller
//! writes. The handler took `State` and `Json` and nothing else, so any valid
//! bearer, a read-only or a public OAuth client's included, could drive paid
//! provider calls. Both definitions (the `genai` handler and the stub) now take
//! [`RequireScopeAdmin`](crate::middleware::bearer::RequireScopeAdmin), the
//! gate `POST /api/v1/ingest/paper` uses for the same reason (it runs LLM
//! extraction on the host). The `analysis:*` scopes were not used: they are
//! READ scopes, held by every read-only role and by every public client.

use axum::{extract::State, http::StatusCode, Json};
use serde::{Deserialize, Serialize};

use crate::errors::ApiError;
use crate::state::AppState;

/// Request body for unconstrained analysis
#[derive(Debug, Deserialize)]
pub struct UnconstrainedAnalysisRequest {
    /// The question to analyze
    pub question: String,
    /// Optional additional search queries to run
    pub search_queries: Option<Vec<String>>,
}

/// A single factual claim from the unconstrained analysis
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct UnconstrainedClaim {
    pub claim: String,
    pub confidence: f64,
    pub source_type: String,
    #[serde(default)]
    pub method_name: Option<String>,
}

/// Response from unconstrained analysis
#[derive(Debug, Serialize)]
pub struct UnconstrainedAnalysisResponse {
    pub question: String,
    pub claims: Vec<UnconstrainedClaim>,
    pub model_used: String,
    pub raw_response_length: usize,
}

#[cfg(feature = "genai")]
fn build_prompt(question: &str) -> String {
    format!(
        r#"Answer this question using your full knowledge:

Question: {question}

Structure your answer as a JSON array of factual claims. Each claim should be an object with:
- "claim": a single factual statement (one sentence)
- "confidence": your confidence in this claim (0.0 to 1.0)
- "source_type": one of "textbook", "paper", "general_knowledge", "web"
- "method_name": if the claim mentions a specific method or technique, name it (null otherwise)

Return ONLY the JSON array, no other text. Include 5-20 claims covering the most important facts."#
    )
}

/// POST /api/v1/analyze/unconstrained
///
/// Run an unconstrained analysis using an LLM provider. Returns structured
/// factual claims that can be compared with graph-constrained analysis for gap
/// detection.
///
/// Requires the `genai` feature; returns 501 otherwise.
#[cfg(feature = "genai")]
pub async fn unconstrained_analysis(
    // `claims:admin`, checked before the body is parsed (backlog f2973ec9).
    _scope: crate::middleware::bearer::RequireScopeAdmin,
    State(state): State<AppState>,
    Json(request): Json<UnconstrainedAnalysisRequest>,
) -> Result<(StatusCode, Json<UnconstrainedAnalysisResponse>), ApiError> {
    use epigraph_cli::enrichment::llm_client::{create_llm_client, LlmError};

    let question = request.question.trim().to_string();
    if question.is_empty() {
        return Err(ApiError::ValidationError {
            field: "question".to_string(),
            reason: "Question must not be empty".to_string(),
        });
    }

    // Read once at boot (`crate::llm_provider`, backlog e8e14178), not from
    // the environment on every request.
    let provider = state.llm_provider.as_str();
    let client = create_llm_client(provider).map_err(|e| llm_unavailable("client init", e))?;
    let model_used = client.model_name().to_string();

    let prompt = build_prompt(&question);

    let raw_value = tokio::time::timeout(
        std::time::Duration::from_secs(120),
        client.complete_json(&prompt),
    )
    .await
    .map_err(|_| ApiError::ServiceUnavailable {
        service: "LLM request timed out after 120 seconds".into(),
    })?
    .map_err(|e: LlmError| llm_unavailable("request", e))?;

    let raw_response = match raw_value {
        serde_json::Value::String(s) => s,
        other => other.to_string(),
    };
    let raw_len = raw_response.len();

    let claims = parse_claims_from_response(&raw_response);

    Ok((
        StatusCode::OK,
        Json(UnconstrainedAnalysisResponse {
            question,
            claims,
            model_used,
            raw_response_length: raw_len,
        }),
    ))
}

/// Stub when the `genai` feature is disabled.
#[cfg(not(feature = "genai"))]
pub async fn unconstrained_analysis(
    // Gated like the `genai` handler, so a build's feature set does not
    // change who is refused.
    _scope: crate::middleware::bearer::RequireScopeAdmin,
    State(_state): State<AppState>,
    Json(_request): Json<UnconstrainedAnalysisRequest>,
) -> Result<(StatusCode, Json<UnconstrainedAnalysisResponse>), ApiError> {
    Err(ApiError::ServiceUnavailable {
        service:
            "Unconstrained analysis requires the 'genai' feature; rebuild with --features genai"
                .into(),
    })
}

/// The 503 for an LLM provider failure at `stage`, with the provider's error
/// kept on the server.
///
/// The error is logged (`tracing::warn!`, target `api.analyze`) and the
/// response names only the stage: a provider error can name the provider's
/// endpoint or echo its response body, and the client-init error names the
/// server's configured provider (backlog 49863d2c). Compiled under `test` as
/// well as `genai`, so its unit test runs in the default-feature test builds
/// too; the `genai` handler that calls it is compiled and linted by CI's
/// lint-job step "Genai feature build check".
#[cfg(any(feature = "genai", test))]
fn llm_unavailable(stage: &'static str, e: impl std::fmt::Display) -> ApiError {
    tracing::warn!(target: "api.analyze", stage, error = %e, "LLM provider failure");
    ApiError::ServiceUnavailable {
        service: format!("LLM {stage} failed; the detail is in the server log"),
    }
}

/// Parse structured claims from the LLM response.
/// Tries JSON array parsing first, then falls back to a single-claim wrap.
#[cfg(any(feature = "genai", test))]
fn parse_claims_from_response(response: &str) -> Vec<UnconstrainedClaim> {
    let trimmed = response.trim();

    if let Ok(claims) = serde_json::from_str::<Vec<UnconstrainedClaim>>(trimmed) {
        return claims;
    }

    if let Some(start) = trimmed.find('[') {
        if let Some(end) = trimmed.rfind(']') {
            let json_slice = &trimmed[start..=end];
            if let Ok(claims) = serde_json::from_str::<Vec<UnconstrainedClaim>>(json_slice) {
                return claims;
            }
        }
    }

    if !trimmed.is_empty() {
        vec![UnconstrainedClaim {
            claim: trimmed.chars().take(500).collect(),
            confidence: 0.5,
            source_type: "general_knowledge".into(),
            method_name: None,
        }]
    } else {
        vec![]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An LLM provider's error text stays on the server (backlog 49863d2c):
    /// the 503's `service` and its rendered message carry a fixed reason
    /// naming the stage, not the provider's error, which can name the
    /// provider's endpoint or echo its response body.
    #[test]
    #[tracing_test::traced_test]
    fn llm_unavailable_withholds_the_provider_error_text() {
        const MARKER: &str = "529 overloaded from https://llm-gateway-6e2a.internal/v1";
        let e = llm_unavailable("request", MARKER);
        let ApiError::ServiceUnavailable { service } = &e else {
            panic!("an LLM failure is a 503: {e:?}");
        };
        assert!(
            !service.contains("llm-gateway-6e2a") && !e.to_string().contains("llm-gateway-6e2a"),
            "the provider's error text reached the response: {e}"
        );
        assert!(
            service.contains("LLM request failed"),
            "the fixed reason names the stage: {service}"
        );
        assert!(
            logs_contain("llm-gateway-6e2a"),
            "the withheld detail must reach the server log"
        );

        // The client-init stage: its error names the server's configured
        // provider, which is the server's to read.
        let init = llm_unavailable("client init", "unknown provider 'llm-provider-6e2a'");
        let ApiError::ServiceUnavailable { service } = &init else {
            panic!("an LLM failure is a 503: {init:?}");
        };
        assert!(
            service.contains("LLM client init failed") && !service.contains("llm-provider-6e2a"),
            "{service}"
        );
        assert!(logs_contain("llm-provider-6e2a"));
    }

    /// Compiling the `genai` handler (CI's "Genai feature build check") does
    /// not stop a provider error being interpolated with `format!`, so the
    /// no-interpolation rule is pinned on the source: both LLM failure sites go
    /// through `llm_unavailable`, and the only `service: format!(` outside
    /// these tests is the helper's own fixed reason, so no provider error
    /// reaches a 503 (backlog 49863d2c).
    #[test]
    fn the_genai_handler_routes_every_provider_error_through_llm_unavailable() {
        let src = include_str!("analyze.rs");
        let code = &src[..src
            .find("#[cfg(test)]\nmod tests")
            .expect("the test module marker")];
        for site in [
            "create_llm_client(provider).map_err(|e| llm_unavailable(\"client init\", e))",
            ".map_err(|e: LlmError| llm_unavailable(\"request\", e))",
        ] {
            assert!(code.contains(site), "the handler no longer has: {site}");
        }
        let interpolated: Vec<_> = code.match_indices("service: format!(").collect();
        assert_eq!(
            interpolated.len(),
            1,
            "a 503 body is built with format! outside llm_unavailable: {interpolated:?}"
        );
        assert!(
            code[interpolated[0].0..].starts_with(
                "service: format!(\"LLM {stage} failed; the detail is in the server log\")"
            ),
            "the one format! must be llm_unavailable's fixed reason"
        );
    }

    #[test]
    fn test_parse_claims_valid_json() {
        let json = r#"[
            {"claim": "Water boils at 100°C", "confidence": 0.99, "source_type": "textbook", "method_name": null},
            {"claim": "Ice melts at 0°C", "confidence": 0.99, "source_type": "textbook", "method_name": null}
        ]"#;
        let claims = parse_claims_from_response(json);
        assert_eq!(claims.len(), 2);
        assert_eq!(claims[0].source_type, "textbook");
    }

    #[test]
    fn test_parse_claims_json_in_markdown() {
        let response = "Here are the claims:\n```json\n[{\"claim\": \"test\", \"confidence\": 0.8, \"source_type\": \"web\"}]\n```";
        let claims = parse_claims_from_response(response);
        assert_eq!(claims.len(), 1);
        assert_eq!(claims[0].claim, "test");
    }

    #[test]
    fn test_parse_claims_fallback() {
        let response = "This is not JSON at all";
        let claims = parse_claims_from_response(response);
        assert_eq!(claims.len(), 1);
        assert_eq!(claims[0].source_type, "general_knowledge");
    }

    #[test]
    fn test_empty_response() {
        let claims = parse_claims_from_response("");
        assert!(claims.is_empty());
    }

    #[test]
    fn test_empty_question_validation() {
        let req = UnconstrainedAnalysisRequest {
            question: "   ".to_string(),
            search_queries: None,
        };
        assert!(req.question.trim().is_empty());
    }
}

/// The `genai` handler asks the provider `AppState` carries (backlog
/// e8e14178). Run by CI's "Genai API handler tests" step
/// (`cargo test -p epigraph-api --features genai --lib routes::analyze`); no
/// other step runs it (the genai clippy step only lints it).
#[cfg(all(test, feature = "genai"))]
mod genai_handler_tests {
    use super::*;
    use crate::llm_provider::LlmProviderSetting;
    use crate::middleware::bearer::RequireScopeAdmin;

    fn admin() -> RequireScopeAdmin {
        RequireScopeAdmin(epigraph_auth::AuthContext {
            client_id: uuid::Uuid::nil(),
            agent_id: None,
            owner_id: None,
            client_type: epigraph_auth::ClientType::Service,
            scopes: vec![epigraph_core::canonical_scopes::CLAIMS_ADMIN.to_string()],
            jti: uuid::Uuid::nil(),
            family_id: None,
            elevation_claim: None,
            elevation: None,
            delegated_by: None,
            admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
        })
    }

    /// `mock` on `AppState`, with the provider variable left unset: the
    /// handler answers 200 from the mock provider. The old per-request read
    /// fell back to `anthropic` here, a 503 without credentials or a real
    /// model's name with them; either fails the `model_used` assertion.
    #[tokio::test]
    async fn the_handler_asks_the_provider_on_app_state_not_the_environment() {
        // Never connected: the handler does not touch the database.
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://unused@localhost/unused")
            .expect("lazy pool");
        let state = AppState::with_db(pool, crate::state::ApiConfig::default())
            .with_llm_provider(LlmProviderSetting::parse(Some("mock")));
        let (status, Json(body)) = unconstrained_analysis(
            admin(),
            State(state),
            Json(UnconstrainedAnalysisRequest {
                question: "At what temperature does water boil?".to_string(),
                search_queries: None,
            }),
        )
        .await
        .expect("the mock provider answers");
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.model_used, "mock");
    }
}
