//! The refresh hook the upstream client calls on a 401 (and the extractor
//! calls shortly before expiry).
//!
//! Signature and single-flight semantics are fixed; the network exchange is
//! [`super::oauth::refresh_grant`].

use thiserror::Error;
use tracing::Instrument;

use super::oauth;
use super::session::{RefreshToken, SessionId};
use crate::state::AppState;

#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum RefreshError {
    /// Refresh is not configured. The refresh grant needs no client id
    /// upstream, so [`oauth::refresh_grant`] does not return this today.
    #[error("token refresh unavailable")]
    Unavailable,
    /// The session is gone (logged out, expired, or never existed).
    #[error("no such session")]
    NoSession,
    /// Upstream refused the refresh token (`invalid_grant`, revoked, …).
    #[error("refresh rejected: {0}")]
    Rejected(String),
    /// Transport/timeout/5xx talking to `/oauth/token`.
    #[error("refresh failed: {0}")]
    Upstream(String),
}

/// Obtain a usable access token for `id`, given the token that just failed
/// (or is about to expire).
///
/// Contract:
/// - **Single-flight per session.** Holds the session's refresh lock; if the
///   stored access token no longer equals `stale_access_token`, another task
///   already refreshed and that token is returned without calling upstream.
/// - Otherwise calls [`oauth::refresh_grant`] with the stored refresh token
///   and stores the rotated pair (upstream rotates on every use).
/// - **Survives its caller.** The exchange and the store run on their own
///   task, which holds the lock until both are done. A request dropped
///   mid-refresh (the browser went away) cannot lose the rotated pair, and
///   the next caller waits for it. The upstream timeout bounds the wait.
/// - **An unanswered exchange is remembered.** Upstream may have rotated the
///   token and the answer may be lost, so the session is marked until a new
///   pair is stored, and housekeeping settles it (`super::settle_sessions`).
/// - **A refused token is not presented again.** Later calls report
///   [`RefreshError::Rejected`] without calling upstream.
/// - Never ends the session; the caller decides (the upstream client ends it
///   and reports `SessionExpired`).
pub async fn refresh_session(
    state: &AppState,
    id: &SessionId,
    stale_access_token: &str,
) -> Result<String, RefreshError> {
    let lock = state
        .sessions
        .refresh_lock(id)
        .ok_or(RefreshError::NoSession)?;
    let guard = lock.lock_owned().await;

    let session = state.sessions.get(id).ok_or(RefreshError::NoSession)?;
    if session.access_token != stale_access_token {
        return Ok(session.access_token);
    }
    if state.sessions.refresh_token_state(id) == Some(RefreshToken::Refused) {
        return Err(RefreshError::Rejected("already refused".into()));
    }

    let task_state = state.clone();
    let task_id = id.clone();
    let exchange = async move {
        // Moved in here on purpose: the lock must outlive the caller.
        let _guard = guard;
        let sessions = &task_state.sessions;
        sessions.set_refresh_token_state(&task_id, RefreshToken::Unconfirmed);
        let tokens = match oauth::refresh_grant(&task_state, &session.refresh_token).await {
            Ok(tokens) => tokens,
            Err(e) => {
                if matches!(e, RefreshError::Rejected(_)) {
                    sessions.set_refresh_token_state(&task_id, RefreshToken::Refused);
                }
                return Err(e);
            }
        };
        if !sessions.update_tokens(
            &task_id,
            tokens.access_token.clone(),
            tokens.refresh_token,
            tokens.expires_at,
        ) {
            return Err(RefreshError::NoSession);
        }
        Ok(tokens.access_token)
    };
    match tokio::spawn(exchange.in_current_span()).await {
        Ok(result) => result,
        // The task panicked or the runtime is stopping. Neither says the
        // credential is dead, so do not report it as refused.
        Err(e) => Err(RefreshError::Upstream(format!("refresh task failed: {e}"))),
    }
}
