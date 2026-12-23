//! Recording an operator ruling on a docket item (backlog f717ae8c ruling
//! form; operator ruling 2026-12-07). The Explorer's only other upstream
//! writes are the three claim actions in [`super::claim_write`].
//!
//! `POST /api/v1/rulings/docket/{item_id}/ruling` with `{group_id, choice,
//! note}`, carrying the viewer's own step-up `claims:write` token
//! ([`WriteGrant`]), so the operator is the ruling's author and the
//! configured team its owner. The path is built here and nowhere else, and
//! which code may send a write grant's bearer is pinned by
//! `tests/rulings_write.rs`.
//!
//! The call is the bare [`Api::exchange`], not [`Api::post`]: `Api`'s 401
//! policy refreshes the session's READ token and retries with it, which must
//! never happen to a write. A 401 here means the write grant is dead (expired
//! or revoked); the caller drops it and the viewer steps up again. The read
//! session is untouched.

use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::rulings::Ruling;
use super::{api_error_body, status_error, truncate_chars, Api, Exchange, UpstreamError};
use crate::auth::{RequestAuth, WriteGrant};
use crate::state::AppState;

/// Longest refusal reason kept for the page.
const MAX_REASON_CHARS: usize = 1_000;

/// The ruling route's body (`RecordRulingRequest`, `deny_unknown_fields`
/// upstream: exactly these keys). `ruled_at` is left to the server (now).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RecordRuling {
    /// The TEAM group that owns the ruling (`EPIGRAPH_EXPLORER_RULINGS_GROUP_ID`).
    pub group_id: Uuid,
    /// The chosen dossier option's key, or `moot`.
    pub choice: String,
    pub note: String,
}

/// The route's 201/200 answer.
#[derive(Debug, Clone, Deserialize)]
pub struct RecordedRuling {
    pub ruling: Ruling,
    /// False for an identical re-submit (the existing ruling, 200).
    #[serde(default)]
    pub was_created: bool,
}

/// A coded 4xx refusal from a write route: the API's `error` kind and the
/// `details.reason` (or `details.field`) it gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub status: u16,
    /// `ValidationError`, `Forbidden`, `not_owner`, `Conflict`, `NotFound`, …
    pub code: Option<String>,
    /// `details.field` of a validation error.
    pub field: Option<String>,
    pub reason: String,
}

/// What one ruling POST came to.
#[derive(Debug)]
pub enum RulingOutcome {
    Recorded(RecordedRuling),
    Refused(Refusal),
    /// 401: the write grant is no longer accepted upstream.
    GrantRejected,
}

/// The ruling route for `item`.
pub fn ruling_path(item: Uuid) -> String {
    format!("/api/v1/rulings/docket/{item}/ruling")
}

/// POST one ruling with the viewer's write grant. 5xx, timeouts and
/// transport failures are `Err` (the page reports the API unavailable);
/// every 4xx is an outcome the page shows.
pub async fn record_ruling(
    state: &AppState,
    grant: &WriteGrant,
    item: Uuid,
    body: &RecordRuling,
) -> Result<RulingOutcome, UpstreamError> {
    let bytes = serde_json::to_vec(body)
        .map_err(|e| UpstreamError::Decode(format!("encoding the ruling: {e}")))?;
    // Anonymous: this client must hold no session it could refresh.
    let api = Api::new(state, &RequestAuth::Anonymous);
    let x = api
        .exchange::<()>(
            &Method::POST,
            &ruling_path(item),
            None,
            Some(&bytes),
            Some(grant.write_bearer()),
        )
        .await?;
    outcome(x)
}

fn outcome(x: Exchange) -> Result<RulingOutcome, UpstreamError> {
    match x.status {
        s if s.is_success() => serde_json::from_slice(&x.body)
            .map(RulingOutcome::Recorded)
            .map_err(|e| UpstreamError::Decode(e.to_string())),
        StatusCode::UNAUTHORIZED => Ok(RulingOutcome::GrantRejected),
        s if s.is_client_error() => Ok(RulingOutcome::Refused(refusal(&x))),
        _ => Err(status_error(&x)),
    }
}

pub(super) fn refusal(x: &Exchange) -> Refusal {
    let body = api_error_body(x);
    let details = body.as_ref().and_then(|b| b.details.as_ref());
    let detail = |k: &str| {
        details
            .and_then(|d| d.get(k))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    };
    let reason = detail("reason")
        .or_else(|| detail("message"))
        .or_else(|| body.as_ref().and_then(|b| b.message.clone()))
        .unwrap_or_else(|| x.status.canonical_reason().unwrap_or("refused").to_string());
    Refusal {
        status: x.status.as_u16(),
        code: body.as_ref().and_then(|b| b.error.clone()),
        field: detail("field").map(|f| truncate_chars(&f, 100)),
        reason: truncate_chars(&reason, MAX_REASON_CHARS),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ex(status: u16, body: &str) -> Exchange {
        Exchange {
            status: StatusCode::from_u16(status).unwrap(),
            content_type: "application/json".into(),
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn the_body_has_exactly_the_routes_keys() {
        let b = RecordRuling {
            group_id: Uuid::nil(),
            choice: "alpha".into(),
            note: "n".into(),
        };
        let v = serde_json::to_value(&b).unwrap();
        let mut keys: Vec<&String> = v.as_object().unwrap().keys().collect();
        keys.sort();
        assert_eq!(keys, ["choice", "group_id", "note"]);
    }

    #[test]
    fn refusals_carry_the_api_code_and_reason() {
        let r = match outcome(ex(
            403,
            r#"{"error":"Forbidden","message":"Forbidden: x","details":{"reason":"you are not a writer of team group"}}"#,
        ))
        .unwrap()
        {
            RulingOutcome::Refused(r) => r,
            other => panic!("{other:?}"),
        };
        assert_eq!(r.status, 403);
        assert_eq!(r.code.as_deref(), Some("Forbidden"));
        assert_eq!(r.reason, "you are not a writer of team group");

        let r = match outcome(ex(
            400,
            r#"{"error":"ValidationError","message":"m","details":{"field":"choice","reason":"choice must be 1..=200 characters"}}"#,
        ))
        .unwrap()
        {
            RulingOutcome::Refused(r) => r,
            other => panic!("{other:?}"),
        };
        assert_eq!(r.field.as_deref(), Some("choice"));

        assert!(matches!(
            outcome(ex(401, "{}")).unwrap(),
            RulingOutcome::GrantRejected
        ));
        assert!(matches!(
            outcome(ex(503, "{}")),
            Err(UpstreamError::Server { status: 503, .. })
        ));
    }
}
