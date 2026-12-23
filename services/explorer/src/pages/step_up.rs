//! What every page that writes shares: the live step-up grant, the redirect
//! that asks for one, and the headers of a page that carries its CSRF token.
//!
//! The pages that write are the ruling form (`pages::rulings`) and the three
//! claim actions (`pages::claim_write`), and nothing else (pinned by
//! `tests/rulings_write.rs`).

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};

use crate::auth::{SignedIn, WriteGrant};
use crate::error::AppError;
use crate::state::AppState;

/// `frame-ancestors 'none'` and `no-store`: a page that carries a CSRF token
/// or a write button must never be framed or cached.
pub(crate) fn unframeable(html: Html<String>, status: StatusCode) -> Response {
    let mut resp = (status, html).into_response();
    if let Ok(v) = crate::security::content_security_policy("'none'") {
        resp.headers_mut()
            .insert(header::CONTENT_SECURITY_POLICY, v);
    }
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// The viewer's live write grant, if any. The dev bearer has no session, so
/// it can never hold one: it is refused with `needs_session`.
pub(crate) fn live_grant(
    state: &AppState,
    user: &SignedIn,
    needs_session: &'static str,
) -> Result<Option<WriteGrant>, AppError> {
    let id = user
        .auth
        .session_id()
        .ok_or_else(|| AppError::Forbidden(needs_session.into()))?;
    let session = state.sessions.get(id).ok_or(AppError::Unauthorized)?;
    Ok(session.live_write_grant().cloned())
}

/// 303 to the step-up, which asks for `claims:write` for this session and
/// comes back to `return_to` (one of our own links).
pub(crate) fn ask_for_grant(state: &AppState, return_to: &str) -> Result<Response, AppError> {
    let to = state.links.step_up(return_to);
    let mut resp = StatusCode::SEE_OTHER.into_response();
    let loc = HeaderValue::from_str(&to)
        .map_err(|_| AppError::Internal("step-up URL is not a header value".into()))?;
    resp.headers_mut().insert(header::LOCATION, loc);
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

/// Upstream no longer accepts the write grant: drop and revoke it. The read
/// session is untouched.
pub(crate) async fn drop_grant(state: &AppState, user: &SignedIn) {
    if let Some(sid) = user.auth.session_id() {
        if let Some(g) = state.sessions.take_write_grant(sid) {
            crate::auth::oauth::revoke_write_grant_quietly(state, &g).await;
        }
    }
}
