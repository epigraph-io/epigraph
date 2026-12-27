//! What is said of a provider's answer that is not a success.
//!
//! A provider's error body can quote the request, and the errors built here are
//! logged, stored and sent to clients. So they say which provider answered, its
//! status, the request id it sent and how long the body was, and never the body.

use crate::errors::EmbeddingError;

/// The headers a provider puts its request id in.
const REQUEST_ID_HEADERS: [&str; 2] = ["x-request-id", "request-id"];

/// `value` if it can be an identifier: at most 128 letters, digits, `-`, `_`
/// or `.`. Anything else a provider sends in an identifier's place may be text.
#[must_use]
pub fn identifier(value: &str) -> Option<&str> {
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    (!value.is_empty() && value.len() <= 128 && value.chars().all(plain)).then_some(value)
}

/// `provider`'s non-success `response` in words, without its body or its status
/// code, which the caller's error carries.
pub async fn describe(provider: &str, response: reqwest::Response) -> String {
    let reason = response
        .status()
        .canonical_reason()
        .unwrap_or("non-standard status");
    let request_id = REQUEST_ID_HEADERS
        .iter()
        .find_map(|name| response.headers().get(*name)?.to_str().ok())
        .and_then(identifier)
        .map_or_else(
            || "no request id".to_string(),
            |id| format!("request id {id}"),
        );
    let body = response.bytes().await.map_or_else(
        |_| "body unreadable".to_string(),
        |b| format!("body of {} bytes not shown", b.len()),
    );
    format!("{provider}: {reason}; {request_id}; {body}")
}

/// [`describe`] as the error an embedding provider returns.
pub(crate) async fn refused(provider: &str, response: reqwest::Response) -> EmbeddingError {
    let status_code = Some(response.status().as_u16());
    EmbeddingError::ApiError {
        message: describe(provider, response).await,
        status_code,
    }
}

#[cfg(test)]
mod tests {
    use super::identifier;

    #[test]
    fn only_an_identifier_is_shown_as_one() {
        assert_eq!(identifier("req_01-a.B"), Some("req_01-a.B"));
        for text in ["", "two words", "a\nb", "\u{e9}", &"a".repeat(129)] {
            assert_eq!(identifier(text), None, "{text:?}");
        }
    }
}
