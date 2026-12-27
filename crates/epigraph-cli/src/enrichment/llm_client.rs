//! The LLM client factory and the built-in providers, re-exported from
//! [`epigraph_service::llm`], where they moved (backlog 365f85a4) so the HTTP
//! API's `genai` feature no longer depends on this crate.
//!
//! Every path under `enrichment::llm_client` (`create_llm_client`,
//! `AnthropicClient`, `MockLlmClient`, `FixtureLlmClient`, `LlmError`,
//! `LlmProvider`, ...) keeps resolving, so this crate's callers did not change.
//! The canonical trait and registry stay in [`epigraph_interfaces::llm`].

pub use epigraph_service::llm::*;

/// A model's `answer` as a `T`. The error gives the answer's size and not its
/// text, which serde's own message quotes and which can repeat the prompt.
///
/// # Errors
/// The answer does not have `T`'s fields.
pub fn typed_answer<T: serde::de::DeserializeOwned>(
    answer: serde_json::Value,
) -> Result<T, String> {
    let bytes = answer.to_string().len();
    serde_json::from_value(answer).map_err(|_| {
        format!("the answer does not have the expected fields ({bytes} bytes, not shown)")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_of_the_wrong_shape_is_sized_and_not_quoted() {
        assert_eq!(typed_answer(serde_json::json!([1, 2])), Ok(vec![1, 2]));
        let err = typed_answer::<Vec<u32>>(serde_json::json!(["quokka"])).unwrap_err();
        assert!(err.contains("(10 bytes, not shown)"), "{err}");
        assert!(!err.contains("quokka"), "{err}");
    }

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
