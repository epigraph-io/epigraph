//! The three claim actions a signed-in person can take from the Explorer:
//! challenge, label, supersede (backlog d1b2a385, operator answer
//! 2026-12-22, widening the 2026-12-07 ruling that allowed the docket route
//! alone).
//!
//! [`ClaimAction`] is the whole list and [`ClaimWrite::route`] the only place
//! their upstream method and path are built: an action that is not a variant
//! has no route here. Every call carries the viewer's own step-up
//! `claims:write` token ([`WriteGrant`]), so the kernel decides what this
//! person may do to this claim. The Explorer never decides ownership; it
//! shows the kernel's refusal.
//!
//! Like [`super::ruling_write`], the call is the bare [`Api::exchange`]: the
//! 401 policy of `Api` (refresh the READ token, retry) must never apply to a
//! write.

use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::ruling_write::{refusal, Refusal};
use super::{status_error, Api, Exchange, UpstreamError};
use crate::auth::{RequestAuth, WriteGrant};
use crate::state::AppState;

/// The claim actions, by name. Adding one is a policy change, not a
/// refactor: `tests/rulings_write.rs` and `tests/claim_write.rs` pin the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClaimAction {
    Challenge,
    Label,
    Supersede,
}

impl ClaimAction {
    pub const ALL: [Self; 3] = [Self::Challenge, Self::Label, Self::Supersede];

    /// The last segment of the action's page and of its upstream route.
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Challenge => "challenge",
            Self::Label => "labels",
            Self::Supersede => "supersede",
        }
    }
}

/// One write, exactly as it is sent. Each variant serializes to its route's
/// request body.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(untagged)]
pub enum ClaimWrite {
    /// No `challenger_id`: the API then files it as the token's own agent.
    Challenge {
        challenge_type: String,
        explanation: String,
    },
    Label {
        add: Vec<String>,
        remove: Vec<String>,
    },
    Supersede {
        content: String,
        truth_value: f64,
        reason: String,
    },
}

impl ClaimWrite {
    pub const fn action(&self) -> ClaimAction {
        match self {
            Self::Challenge { .. } => ClaimAction::Challenge,
            Self::Label { .. } => ClaimAction::Label,
            Self::Supersede { .. } => ClaimAction::Supersede,
        }
    }

    fn route(&self, claim: Uuid) -> (Method, String) {
        let action = self.action();
        let method = match action {
            ClaimAction::Label => Method::PATCH,
            ClaimAction::Challenge | ClaimAction::Supersede => Method::POST,
        };
        (method, format!("/api/v1/claims/{claim}/{}", action.slug()))
    }
}

/// What the page shows from a 2xx answer. All optional: a 2xx is a committed
/// write whatever its body says, and must never be reported as a failure.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Written {
    /// Supersede: the successor.
    #[serde(default)]
    pub new_claim_id: Option<Uuid>,
    /// Label: the claim's labels after the change.
    #[serde(default)]
    pub labels: Option<Vec<String>>,
}

#[derive(Debug)]
pub enum ClaimWriteOutcome {
    Done(Written),
    Refused(Refusal),
    /// 401: the write grant is no longer accepted upstream.
    GrantRejected,
}

/// Send one confirmed write with the viewer's write grant, once. 5xx,
/// timeouts and transport failures are `Err`: the write may or may not have
/// been made, and the page says so.
pub async fn send(
    state: &AppState,
    grant: &WriteGrant,
    claim: Uuid,
    write: &ClaimWrite,
) -> Result<ClaimWriteOutcome, UpstreamError> {
    let bytes = serde_json::to_vec(write)
        .map_err(|e| UpstreamError::Decode(format!("encoding the claim action: {e}")))?;
    let (verb, path) = write.route(claim);
    // Anonymous: this client must hold no session it could refresh.
    let api = Api::new(state, &RequestAuth::Anonymous);
    let x = api
        .exchange::<()>(&verb, &path, None, Some(&bytes), Some(grant.write_bearer()))
        .await?;
    outcome(&x)
}

fn outcome(x: &Exchange) -> Result<ClaimWriteOutcome, UpstreamError> {
    match x.status {
        s if s.is_success() => Ok(ClaimWriteOutcome::Done(
            serde_json::from_slice(&x.body).unwrap_or_default(),
        )),
        StatusCode::UNAUTHORIZED => Ok(ClaimWriteOutcome::GrantRejected),
        s if s.is_client_error() => Ok(ClaimWriteOutcome::Refused(refusal(x))),
        _ => Err(status_error(x)),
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

    /// The write is committed upstream; an unreadable body must not turn it
    /// into an error the person would retry.
    #[test]
    fn a_2xx_is_done_whatever_its_body_says() {
        for body in ["", "not json", "[]", r#"{"new_claim_id": 7}"#] {
            match outcome(&ex(201, body)).unwrap() {
                ClaimWriteOutcome::Done(w) => assert_eq!(w, Written::default(), "{body}"),
                other => panic!("{body}: {other:?}"),
            }
        }
    }

    /// The kernel's ownership refusal carries its reason in `message`.
    #[test]
    fn an_ownership_refusal_keeps_its_code_and_message() {
        let r = match outcome(&ex(
            403,
            r#"{"error":"not_owner","message":"only a writer of the owning group","rule":"not_claim_writer","retryable":false}"#,
        ))
        .unwrap()
        {
            ClaimWriteOutcome::Refused(r) => r,
            other => panic!("{other:?}"),
        };
        assert_eq!(r.status, 403);
        assert_eq!(r.code.as_deref(), Some("not_owner"));
        assert_eq!(r.reason, "only a writer of the owning group");
    }

    #[test]
    fn a_401_is_the_grant_and_a_5xx_is_unknown() {
        assert!(matches!(
            outcome(&ex(401, "{}")).unwrap(),
            ClaimWriteOutcome::GrantRejected
        ));
        assert!(outcome(&ex(503, "{}")).is_err());
    }
}
