//! The LLM client factory and the built-in providers, re-exported from
//! [`epigraph_service::llm`], where they moved (backlog 365f85a4) so the HTTP
//! API's `genai` feature no longer depends on this crate.
//!
//! Every path under `enrichment::llm_client` (`create_llm_client`,
//! `AnthropicClient`, `MockLlmClient`, `FixtureLlmClient`, `LlmError`,
//! `LlmProvider`, ...) keeps resolving, so this crate's callers did not change.
//! The canonical trait and registry stay in [`epigraph_interfaces::llm`].

pub use epigraph_service::llm::*;

#[cfg(test)]
mod tests {
    use super::*;

    // Stays here rather than moving with the other tests: it builds the prompt
    // with this crate's decompose prompt builder.
    //
    /// The fixture resolves batch positions from the prompt it is handed, so
    /// the same fixture answers the same claim at whatever index it appears.
    #[tokio::test]
    async fn fixture_keys_its_response_by_position_in_the_prompt() {
        let client = FixtureLlmClient::from_json(&serde_json::json!({
            "beta claim": {"atoms": ["b1", "b2"], "generality": [0, 1]}
        }))
        .unwrap();
        let prompt = crate::decompose::build_batch_prompt(&[(0, "alpha claim"), (1, "beta claim")]);
        let out = client.complete_json(&prompt).await.unwrap();
        // "beta claim" sat at index 1, so the response is keyed "1"; the
        // uncovered "alpha claim" is absent rather than fabricated.
        assert_eq!(out["1"]["atoms"], serde_json::json!(["b1", "b2"]));
        assert!(
            out.get("0").is_none(),
            "claims absent from the fixture must not be answered: {out}"
        );
    }
}
