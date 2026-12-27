//! Sign-in, sessions and per-request auth (plan §3.3).
//!
//! Shared seams (do not restructure): `session.rs` (store + cookies),
//! `extract.rs` (extractors + `PageCtx`), and the `refresh_session`
//! signature in `refresh.rs`. The route handlers below, `oauth.rs` and
//! `flow.rs` belong to the auth area.
//!
//! The flow, against the API's own OAuth AS (oauth-auth.md §8):
//!
//! - `GET /auth/login?return_to=&mode=page|popup` stores a pending login
//!   (PKCE verifier, `return_to`, mode) under a random `state`, binds it to
//!   this browser with a freshly minted `epx_login` cookie, and 303s to
//!   `{oauth_base}/oauth/authorize`. A navigation inside an iframe
//!   (`Sec-Fetch-Dest: iframe`, i.e. the Notion embed) gets a page with a
//!   button that opens the popup instead, because the AS cannot be framed.
//! - `GET /auth/callback` checks `state` and the binding, redeems the code at
//!   once (upstream codes live 60 s), and creates the session. Page mode ends
//!   the session the browser presented, whose tokens are then revoked, sets
//!   the first-party cookie and 303s to `return_to`; popup mode renders a page
//!   that hands a single-use code to the opening iframe (`static/embed.js`).
//! - `POST /auth/redeem` (Origin-checked) swaps that code for the
//!   `SameSite=None; Partitioned` cookie the iframe can hold, and ends the
//!   session the iframe presented, if that was another one. The popup's
//!   callback ends none: the cookie it sees may be in use in another tab.
//!   Housekeeping ends a popup session whose cookie no request presents.
//! - `POST /auth/logout` (Origin-checked) ends the session, revokes its tokens
//!   upstream (`end.rs`) and clears both cookies. It waits at most
//!   [`SIGN_OUT_WAIT`] for the revocation, which goes on without it.
//! - `GET /auth/step-up?return_to=` (the ruling form, operator ruling
//!   2026-12-07, and the claim actions, operator answer 2026-12-22) runs the
//!   same code flow for an EXISTING session, asking for `claims:write` alone ([`oauth::STEP_UP_SCOPE`]). Its callback
//!   creates no session and sets no cookie: it checks that the browser still
//!   presents the session that asked, that upstream granted `claims:write`,
//!   and that the new token names the same principal (`agent_id`) as the
//!   session's; revokes the new refresh token at once; and attaches the
//!   access token beside the read pair as a [`WriteGrant`] with a fresh CSRF
//!   token. Browsing keeps using the read pair.

use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use serde::Deserialize;
use subtle::ConstantTimeEq;

use crate::error::AppError;
use crate::state::AppState;
use crate::view::render;

pub mod end;
pub mod extract;
pub mod flow;
pub mod oauth;
pub mod refresh;
pub mod session;

pub use end::{end_session, settle_revocations, settle_sessions};
pub use extract::{resolve_auth, Caller, PageCtx, RequestAuth, SignedIn, PRODUCT_NAME};
pub use refresh::{refresh_session, RefreshError};
pub use session::{
    clear_embed_session_cookie, clear_session_cookie, embed_session_cookie, random_token,
    read_session_cookie, session_cookie, Session, SessionId, SessionStore, WriteGrant,
    SESSION_COOKIE, SESSION_COOKIE_HOST_PREFIXED,
};

use flow::{Handoff, PendingLogin, HANDOFF_TTL, MAX_PENDING_LOGINS, PENDING_LOGIN_TTL};

/// The longest a sign-out waits for its tokens to be revoked before it answers
/// the browser. The session has ended by then, and the revocation continues.
const SIGN_OUT_WAIT: Duration = Duration::from_secs(2);

/// `/auth/*`. Merged into the app router by `app::build_app`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/auth/login", get(login))
        .route("/auth/callback", get(callback))
        .route("/auth/logout", post(logout))
        .route("/auth/redeem", post(redeem))
        .route("/auth/step-up", get(step_up))
}

// ---- templates ----------------------------------------------------------------

/// Shown instead of the authorize redirect when the login navigation happens
/// inside an iframe: the button (wired by `static/embed.js`) opens the popup.
#[derive(askama::Template)]
#[template(path = "auth/embed_signin.html")]
struct EmbedSignInPage {
    ctx: PageCtx,
    popup_login_url: String,
    redeem_url: String,
    return_to: String,
    /// The destination as an absolute URL, for the "open in a new tab" link.
    open_url: String,
}

/// Rendered in the popup by `/auth/callback?mode=popup`. `status` is `ok`
/// (with a handoff code) or `error`; `static/embed.js` posts either to the
/// opener and closes the window.
#[derive(askama::Template)]
#[template(path = "auth/popup.html")]
struct PopupPage {
    ctx: PageCtx,
    status: &'static str,
    handoff: Option<String>,
    title: &'static str,
    message: String,
}

/// A page-mode sign-in (or step-up) that could not finish.
#[derive(askama::Template)]
#[template(path = "auth/failed.html")]
struct FailedPage {
    ctx: PageCtx,
    status: u16,
    title: &'static str,
    message: String,
    retry_url: String,
    retry_text: &'static str,
}

/// A step-up navigation inside an iframe: the AS cannot be framed, and the
/// embed's partitioned cookie is a different session anyway.
#[derive(askama::Template)]
#[template(path = "auth/step_up_framed.html")]
struct StepUpFramedPage {
    ctx: PageCtx,
    open_url: String,
}

// ---- helpers ------------------------------------------------------------------

/// Every auth response carries credentials or single-use state.
const NO_STORE: HeaderValue = HeaderValue::from_static("no-store");

/// Context for an auth page. `current_path` is the page the sign-in is
/// for (`return_to`), never this request's URL: callback URLs carry `code`
/// and `state`, which must not be reflected into `og:url` or the header's
/// sign-in link.
fn page_ctx(state: &AppState, headers: &HeaderMap, current_path: String) -> PageCtx {
    let signed_in = read_session_cookie(&state.config, headers)
        .is_some_and(|id| state.sessions.present(&id).is_some());
    PageCtx::new(state.links.clone(), current_path, signed_in)
}

fn html(status: StatusCode, body: Html<String>) -> Response {
    let mut resp = (status, body).into_response();
    resp.headers_mut().insert(header::CACHE_CONTROL, NO_STORE);
    resp
}

/// 303 to a URL we built or validated (never raw input), with cookies.
fn see_other(location: &str, cookies: &[HeaderValue]) -> Result<Response, AppError> {
    let location = HeaderValue::from_str(location)
        .map_err(|_| AppError::Internal("redirect target is not a valid header value".into()))?;
    let mut resp = StatusCode::SEE_OTHER.into_response();
    let h = resp.headers_mut();
    h.insert(header::LOCATION, location);
    h.insert(header::CACHE_CONTROL, NO_STORE);
    for c in cookies {
        h.append(header::SET_COOKIE, c.clone());
    }
    Ok(resp)
}

/// State-changing POSTs must come from our own pages: `Origin` must equal
/// the public origin exactly. A missing or `null` Origin is refused too;
/// browsers send it on every POST.
pub(crate) fn require_same_origin(state: &AppState, headers: &HeaderMap) -> Result<(), AppError> {
    let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    if origin == Some(state.config.public_origin.as_str()) {
        Ok(())
    } else {
        tracing::warn!(
            origin = origin.unwrap_or("<none>"),
            "cross-origin auth POST refused"
        );
        Err(AppError::Forbidden(
            "This request did not come from EpiGraph Explorer.".into(),
        ))
    }
}

/// Whether the browser says this navigation is loading an iframe (Fetch
/// Metadata; sent by current Chromium, Firefox and Safari).
fn is_iframe_navigation(headers: &HeaderMap) -> bool {
    headers
        .get("sec-fetch-dest")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|d| d.eq_ignore_ascii_case("iframe") || d.eq_ignore_ascii_case("frame"))
}

// ---- GET /auth/login ----------------------------------------------------------

#[derive(Deserialize)]
struct LoginQuery {
    return_to: Option<String>,
    mode: Option<String>,
}

async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LoginQuery>,
) -> Result<Response, AppError> {
    let Some(client_id) = state.config.client_id.clone() else {
        return Err(AppError::Degraded(
            "Sign-in is not configured on this server.".into(),
        ));
    };
    let return_to = flow::safe_return_to(&state.links, q.return_to.as_deref());
    let popup = q.mode.as_deref() == Some("popup");

    if !popup && is_iframe_navigation(&headers) {
        // The page stands in for `return_to`: its header links and og:url
        // point there, not back at this login URL.
        let ctx = page_ctx(&state, &headers, return_to.clone());
        let page = EmbedSignInPage {
            popup_login_url: state.links.login_popup(Some(&return_to)),
            redeem_url: state.links.redeem(),
            open_url: state.links.absolute(&return_to),
            return_to,
            ctx,
        };
        return Ok(html(StatusCode::OK, render(&page)?));
    }

    make_room_for_a_pending_login(&state);
    let pending = &state.auth_flow.pending;

    // ALWAYS a freshly minted binding, never the one the request presented.
    // Adopting a presented value is a login-CSRF primitive: a page that can
    // write this cookie (a sibling subdomain under a wildcard-DNS parent
    // that is not on the Public Suffix List, where the `__Host-` prefix is
    // unavailable — see `Config::host_prefixed_cookies`) could plant a
    // binding it knows, start a login in its own browser with that same
    // binding, and hand the victim a callback URL that now passes the
    // binding check. The victim ends up signed in as the attacker.
    //
    // The cost is that a second tab's `/auth/login` replaces the first
    // tab's binding, so the first tab's callback is refused and it has to
    // start again. A refused sign-in that retries is the cheaper failure.
    let binding = random_token(32);
    let pkce_verifier = random_token(32);
    let code_challenge = oauth::pkce_challenge_s256(&pkce_verifier);
    let oauth_state = random_token(32);
    let authorize = oauth::authorize_url(&state.config, &client_id, &oauth_state, &code_challenge);

    pending.insert(
        oauth_state,
        PendingLogin {
            pkce_verifier,
            return_to,
            popup,
            binding: binding.clone(),
            created_at: std::time::Instant::now(),
            step_up: None,
        },
        PENDING_LOGIN_TTL,
    );
    see_other(
        authorize.as_str(),
        &[flow::pre_auth_cookie(&state.config, &binding)],
    )
}

/// The cap bounds memory; it must never bound *sign-in*. Anyone can start
/// a pending login without a session, so refusing at the cap let one
/// flooder lock every user out of `/auth/login` — and every page but
/// `/claim/:id` sends a signed-out viewer here. Evict instead: purge what
/// has expired, then drop the entries nearest their deadline until there
/// is room for this one. The map still holds at most MAX_PENDING_LOGINS.
fn make_room_for_a_pending_login(state: &AppState) {
    let pending = &state.auth_flow.pending;
    if pending.len() >= MAX_PENDING_LOGINS {
        pending.purge_expired();
        let evicted = pending.evict_oldest_beyond(MAX_PENDING_LOGINS - 1);
        if evicted > 0 {
            tracing::warn!(
                evicted,
                held = pending.len(),
                "pending-login cap reached; evicted the oldest in-flight sign-ins"
            );
        }
    }
}

// ---- GET /auth/step-up --------------------------------------------------------

#[derive(Deserialize)]
struct StepUpQuery {
    return_to: Option<String>,
}

/// Ask the signed-in viewer to grant `claims:write` for this session (the
/// ruling form's "Rule", or a claim action). A viewer without a session signs
/// in first and lands back on `return_to`, which sends them here again.
async fn step_up(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<StepUpQuery>,
) -> Result<Response, AppError> {
    let Some(client_id) = state.config.client_id.clone() else {
        return Err(AppError::Degraded(
            "Sign-in is not configured on this server.".into(),
        ));
    };
    let return_to = flow::safe_return_to(&state.links, q.return_to.as_deref());
    let session_id = read_session_cookie(&state.config, &headers)
        .filter(|id| state.sessions.present(id).is_some());
    let Some(session_id) = session_id else {
        return see_other(&state.links.login(Some(&return_to)), &[]);
    };
    if is_iframe_navigation(&headers) {
        let page = StepUpFramedPage {
            open_url: state.links.absolute(&return_to),
            ctx: page_ctx(&state, &headers, return_to),
        };
        return Ok(html(StatusCode::OK, render(&page)?));
    }

    make_room_for_a_pending_login(&state);
    // A fresh binding, exactly as `login` mints one (never a presented value).
    let binding = random_token(32);
    let pkce_verifier = random_token(32);
    let code_challenge = oauth::pkce_challenge_s256(&pkce_verifier);
    let oauth_state = random_token(32);
    let authorize = oauth::authorize_url_for(
        &state.config,
        &client_id,
        &oauth_state,
        &code_challenge,
        oauth::STEP_UP_SCOPE,
    );
    state.auth_flow.pending.insert(
        oauth_state,
        PendingLogin {
            pkce_verifier,
            return_to,
            popup: false,
            binding: binding.clone(),
            created_at: std::time::Instant::now(),
            step_up: Some(session_id),
        },
        PENDING_LOGIN_TTL,
    );
    tracing::info!("step-up to claims:write requested");
    see_other(
        authorize.as_str(),
        &[flow::pre_auth_cookie(&state.config, &binding)],
    )
}

/// The step-up half of `/auth/callback`: attach a write grant to the
/// session that asked, or refuse and revoke what upstream issued.
async fn finish_step_up(
    state: &AppState,
    headers: &HeaderMap,
    pending: &PendingLogin,
    asked: &SessionId,
    tokens: oauth::TokenSet,
) -> Result<Response, AppError> {
    // Write authority is never refreshed: the step-up's refresh token goes
    // at once, whatever happens next.
    if !tokens.refresh_token.is_empty() {
        if let Err(e) = oauth::revoke_refresh_token(state, &tokens.refresh_token).await {
            tracing::warn!(error = %e, "step-up refresh-token revocation failed");
        }
    }
    let granted = tokens.grants(oauth::WRITE_SCOPE);
    let principal = oauth::token_agent_id(&tokens.access_token);
    let grant = WriteGrant::new(tokens.access_token, tokens.expires_at);

    // The browser must still present the session that asked.
    let session = read_session_cookie(&state.config, headers)
        .filter(|id| id == asked)
        .and_then(|id| state.sessions.present(&id));
    let refusal = match &session {
        None => Some((
            StatusCode::BAD_REQUEST,
            "This permission request does not belong to the session signed in here. \
             Go back to the page you came from and try again.",
        )),
        Some(_) if !granted => Some((
            StatusCode::FORBIDDEN,
            "EpiGraph did not grant this account permission to write \
             (claims:write). Nothing was changed; browsing is unaffected.",
        )),
        Some(s) => match (principal, oauth::token_agent_id(&s.access_token)) {
            (Some(a), Some(b)) if a == b => None,
            _ => Some((
                StatusCode::FORBIDDEN,
                "The permission was granted by a different account than the one signed \
                 in here, so it was discarded. Sign in again with one account.",
            )),
        },
    };
    if let Some((status, message)) = refusal {
        tracing::warn!(
            status = status.as_u16(),
            "step-up refused; revoking the issued write token"
        );
        oauth::revoke_write_grant_quietly(state, &grant).await;
        return failed(state, headers, Some(pending), status, message.into());
    }

    match state.sessions.set_write_grant(asked, grant) {
        Ok(replaced) => {
            if let Some(old) = replaced {
                oauth::revoke_write_grant_quietly(state, &old).await;
            }
        }
        // Logged out between the check above and now.
        Err(grant) => {
            oauth::revoke_write_grant_quietly(state, &grant).await;
            return failed(
                state,
                headers,
                Some(pending),
                StatusCode::BAD_REQUEST,
                "Your session ended before the permission arrived. Sign in again.".into(),
            );
        }
    }
    tracing::info!("step-up granted: claims:write attached to the session");
    see_other(&pending.return_to, &[])
}

// ---- GET /auth/callback -------------------------------------------------------

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

async fn callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Result<Response, AppError> {
    // Single use: the pending login is gone after this, whatever happens.
    let pending = q
        .state
        .as_deref()
        .filter(|s| flow::is_token_shaped(s))
        .and_then(|s| state.auth_flow.pending.take(&s.to_string()));
    let Some(pending) = pending else {
        return failed(
            &state,
            &headers,
            None,
            StatusCode::BAD_REQUEST,
            "This sign-in link has expired or was already used.".into(),
        );
    };

    let bound = flow::read_pre_auth_cookie(&state.config, &headers)
        .is_some_and(|c| bool::from(c.as_bytes().ct_eq(pending.binding.as_bytes())));
    if !bound {
        tracing::warn!(
            "sign-in callback without its pre-auth cookie; refused (possible login CSRF)"
        );
        return failed(
            &state,
            &headers,
            Some(&pending),
            StatusCode::BAD_REQUEST,
            "We could not confirm this sign-in started in this browser. Please sign in again."
                .into(),
        );
    }

    if let Some(error) = q.error.as_deref() {
        // The AS redirects here only for a denied consent (`access_denied`);
        // its other failures dead-end on its own origin. The value is
        // attacker-controllable, so it is logged, never shown.
        tracing::info!(%error, "sign-in ended with an error from the authorization server");
        let (status, message) = if error == "access_denied" {
            (StatusCode::FORBIDDEN, "Sign-in was cancelled.")
        } else {
            (
                StatusCode::BAD_REQUEST,
                "EpiGraph could not complete the sign-in.",
            )
        };
        return failed(&state, &headers, Some(&pending), status, message.into());
    }

    let Some(code) = q.code.filter(|c| !c.is_empty() && c.len() <= 512) else {
        return failed(
            &state,
            &headers,
            Some(&pending),
            StatusCode::BAD_REQUEST,
            "The sign-in response was incomplete. Please sign in again.".into(),
        );
    };

    let tokens = match oauth::exchange_code(&state, &code, &pending.pkce_verifier).await {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(error = %e, "authorization code redemption failed");
            let status = StatusCode::from_u16(e.page_status()).unwrap_or(StatusCode::BAD_GATEWAY);
            return failed(
                &state,
                &headers,
                Some(&pending),
                status,
                e.user_message().into(),
            );
        }
    };
    if let Some(asked) = pending.step_up.as_ref() {
        return finish_step_up(&state, &headers, &pending, asked, tokens).await;
    }

    let session_id =
        state
            .sessions
            .create(tokens.access_token, tokens.refresh_token, tokens.expires_at);
    tracing::info!(
        popup = pending.popup,
        took_ms = pending.created_at.elapsed().as_millis() as u64,
        "signed in"
    );

    if pending.popup {
        // No cookie names this session until the code is redeemed.
        state.sessions.await_cookie(&session_id);
        let code = random_token(32);
        state.auth_flow.handoffs.insert(
            code.clone(),
            Handoff {
                session_id: session_id.clone(),
            },
            HANDOFF_TTL,
        );
        let page = PopupPage {
            ctx: page_ctx(&state, &headers, pending.return_to.clone()),
            status: "ok",
            handoff: Some(code),
            title: "Signed in",
            message: "You are signed in. This window closes by itself.".into(),
        };
        return Ok(html(StatusCode::OK, render(&page)?));
    }

    // A fresh id on every sign-in (no fixation); the browser's previous
    // session, if any, is replaced rather than left in the store.
    if let Some(old) = read_session_cookie(&state.config, &headers) {
        // Revoked in the background: the sign-in does not wait for it.
        end_session(&state, &old);
    }
    see_other(
        &pending.return_to,
        &[session_cookie(&state.config, &session_id)],
    )
}

/// Report a callback failure: to the opener in popup mode (the popup page
/// posts an error message), else as a page with a "Sign in again" link.
fn failed(
    state: &AppState,
    headers: &HeaderMap,
    pending: Option<&PendingLogin>,
    status: StatusCode,
    message: String,
) -> Result<Response, AppError> {
    let step_up = pending.is_some_and(|p| p.step_up.is_some());
    let title = match (step_up, status == StatusCode::FORBIDDEN) {
        (true, _) => "Permission not granted",
        (false, true) => "Not signed in",
        (false, false) => "Sign-in failed",
    };
    let return_to = pending.map_or_else(|| state.links.home(), |p| p.return_to.clone());
    let ctx = page_ctx(state, headers, return_to.clone());
    if pending.is_some_and(|p| p.popup) {
        let page = PopupPage {
            ctx,
            status: "error",
            handoff: None,
            title,
            message,
        };
        return Ok(html(status, render(&page)?));
    }
    let (retry_url, retry_text) = if step_up {
        (state.links.step_up(&return_to), "Ask again")
    } else {
        (state.links.login(Some(&return_to)), "Sign in again")
    };
    let page = FailedPage {
        retry_url,
        retry_text,
        ctx,
        status: status.as_u16(),
        title,
        message,
    };
    Ok(html(status, render(&page)?))
}

// ---- POST /auth/redeem --------------------------------------------------------

async fn redeem(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AppError> {
    require_same_origin(&state, &headers)?;

    let code = url::form_urlencoded::parse(&body)
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned());
    let handoff = code
        .filter(|c| flow::is_token_shaped(c))
        .and_then(|c| state.auth_flow.handoffs.take(&c))
        // The browser may refuse the cookie: the wait for it starts again.
        .filter(|h| state.sessions.await_cookie(&h.session_id));
    let Some(handoff) = handoff else {
        return Err(AppError::BadRequest(
            "This sign-in code has expired or was already used. Sign in again.".into(),
        ));
    };

    // As at a page-mode sign-in, the session this cookie replaces ends, and is
    // revoked in the background.
    let replaced = read_session_cookie(&state.config, &headers);
    if let Some(old) = replaced.filter(|id| *id != handoff.session_id) {
        end_session(&state, &old);
    }

    let mut resp = StatusCode::NO_CONTENT.into_response();
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, NO_STORE);
    h.append(
        header::SET_COOKIE,
        embed_session_cookie(&state.config, &handoff.session_id),
    );
    Ok(resp)
}

// ---- POST /auth/logout --------------------------------------------------------

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, AppError> {
    require_same_origin(&state, &headers)?;

    if let Some(id) = read_session_cookie(&state.config, &headers) {
        if let Some(revoked) = end_session(&state, &id) {
            // Best effort: the browser is signed out either way. Dropping the
            // handle does not stop the revocation, and housekeeping repeats
            // one upstream did not answer.
            match tokio::time::timeout(SIGN_OUT_WAIT, revoked).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => tracing::warn!(error = %e, "token revocation failed at logout"),
                Err(_) => tracing::warn!("token revocation goes on after the logout answered"),
            }
        }
    }

    see_other(
        &state.links.home(),
        &[
            clear_session_cookie(&state.config),
            clear_embed_session_cookie(&state.config),
        ],
    )
}
