//! How a session ends: it stops serving requests at once, its tokens are
//! revoked upstream, and only then is it forgotten.
//!
//! Every path that ends a session goes through [`end_session`]: sign-out, a
//! sign-in that replaces it, in page mode or in an embed, a refused refresh, and
//! a second upstream 401. Housekeeping ends sessions past the age limit and
//! popup sessions whose cookie never came back, and [`settle_sessions`] revokes
//! their tokens.

use std::time::Duration;

use futures::StreamExt;
use tokio::task::JoinHandle;
use tracing::Instrument;

use super::oauth;
use super::refresh::{refresh_session, RefreshError};
use super::session::SessionId;
use crate::state::AppState;

/// How long housekeeping goes on trying to revoke an ended session's tokens
/// while upstream does not answer.
const REVOKE_RETRY_FOR: Duration = Duration::from_secs(24 * 60 * 60);

/// Sessions housekeeping talks to upstream about at once.
const HOUSEKEEPING_CONCURRENCY: usize = 8;

/// End `id` now and revoke its tokens on a task of its own, so that a caller
/// that goes away cannot leave them live. Await the handle to wait for the
/// revocation. `None` if there was no live session.
///
/// The revocation takes the session's refresh lock: a refresh in flight
/// finishes first, and the pair revoked is the one it stored.
pub fn end_session(state: &AppState, id: &SessionId) -> Option<JoinHandle<()>> {
    if !state.sessions.end(id) {
        return None;
    }
    let (state, id) = (state.clone(), id.clone());
    Some(tokio::spawn(
        async move { revoke_ended(&state, &id).await }.in_current_span(),
    ))
}

/// Revoke an ended session's tokens and forget it. If upstream did not
/// answer, the session stays (ended) and housekeeping tries again, for up to
/// [`REVOKE_RETRY_FOR`].
async fn revoke_ended(state: &AppState, id: &SessionId) {
    let Some(lock) = state.sessions.refresh_lock(id) else {
        return;
    };
    let _guard = lock.lock().await;
    // Read under the lock: these are the latest tokens.
    let Some((session, ended_at)) = state.sessions.ended(id) else {
        return;
    };
    let mut settled = true;
    if let Some(grant) = session.write.as_ref() {
        settled &= is_settled(oauth::revoke_access_token(state, grant).await);
    }
    if !session.refresh_token.is_empty() {
        settled &= is_settled(oauth::revoke_refresh_token(state, &session.refresh_token).await);
    }
    settled &= is_settled(oauth::revoke_read_token(state, &session.access_token).await);
    if !settled {
        if ended_at.elapsed() < REVOKE_RETRY_FOR {
            return;
        }
        tracing::warn!("giving up on revoking an ended session's tokens");
    }
    state.sessions.forget_ended(id);
}

/// Whether a revocation needs no further try: it succeeded, or upstream
/// refused it for good.
fn is_settled(result: Result<(), oauth::TokenError>) -> bool {
    match result {
        Ok(()) => true,
        Err(e) => {
            let transient = e.is_transient();
            tracing::warn!(error = %e, transient, "ending a session: token revocation failed");
            !transient
        }
    }
}

/// Housekeeping: settle what needs an answer from upstream.
///
/// - A session whose last refresh got no usable answer may hold a refresh
///   token upstream has already spent. Refresh it again: a new pair keeps the
///   session, a refusal ends it, and no answer leaves it for the next round
///   (an API outage signs nobody out).
/// - A session whose refresh token upstream refused ends once its access token
///   has expired, without asking again.
/// - An ended session whose tokens could not be revoked is tried again.
pub async fn settle_sessions(state: &AppState) {
    futures::stream::iter(state.sessions.refresh_unsettled())
        .for_each_concurrent(HOUSEKEEPING_CONCURRENCY, |id| async move {
            settle_refresh(state, &id).await;
        })
        .await;
    settle_revocations(state).await;
}

/// Revoke the tokens of every session that has ended, waiting for a
/// revocation already under way (it holds the session's lock).
pub async fn settle_revocations(state: &AppState) {
    futures::stream::iter(state.sessions.awaiting_revocation())
        .for_each_concurrent(HOUSEKEEPING_CONCURRENCY, |id| async move {
            revoke_ended(state, &id).await;
        })
        .await;
}

async fn settle_refresh(state: &AppState, id: &SessionId) {
    let Some(session) = state.sessions.get(id) else {
        return;
    };
    match refresh_session(state, id, &session.access_token).await {
        Err(e @ RefreshError::Rejected(_)) => {
            tracing::info!(error = %e, "the session's refresh token was refused; ending session");
            end_session(state, id);
        }
        Err(e) => tracing::debug!(error = %e, "an unanswered refresh is still unanswered"),
        Ok(_) => tracing::debug!("an unanswered refresh was repeated; session kept"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, ENV_API_URL, ENV_PUBLIC_BASE_URL};
    use chrono::Utc;
    use std::collections::HashMap;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// Upstream never answers: the tokens are kept for a repeat up to the
    /// limit, and forgotten after it.
    #[tokio::test]
    async fn an_unanswered_revocation_is_given_up_after_the_limit() {
        let upstream = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(503))
            .mount(&upstream)
            .await;
        let env = HashMap::from([
            (ENV_PUBLIC_BASE_URL, "https://explorer.example.com".into()),
            (ENV_API_URL, upstream.uri()),
        ]);
        let state = AppState::new(Config::from_lookup(|k| env.get(k).cloned()).unwrap()).unwrap();
        let hour = Utc::now() + chrono::Duration::hours(1);
        let id = state.sessions.create("a1".into(), "r1".into(), hour);
        end_session(&state, &id).unwrap().await.unwrap();

        let minute = Duration::from_secs(60);
        state.sessions.backdate_end(&id, REVOKE_RETRY_FOR - minute);
        settle_sessions(&state).await;
        assert!(state.sessions.ended(&id).is_some(), "kept within the limit");
        state.sessions.backdate_end(&id, minute);
        settle_sessions(&state).await;
        assert!(state.sessions.ended(&id).is_none(), "given up after it");
        let calls = upstream.received_requests().await.unwrap().len();
        assert_eq!(calls, 6, "both tokens, once more before they are given up");
    }
}
