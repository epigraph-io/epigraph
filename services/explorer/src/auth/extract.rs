//! Per-request auth and page context.
//!
//! Handlers take one of two extractors:
//!
//! - [`Caller`] never rejects: anonymous, session, or dev-bearer. Use it for
//!   the few pages that render for anonymous viewers (`/claim/:id` returns 200
//!   with a sign-in prompt and OG tags, plan §3.3) and for auth routes.
//! - [`SignedIn`] rejects anonymous viewers with [`AppError::Unauthorized`],
//!   which the error layer turns into a 303 to `/auth/login?return_to=…` for
//!   pages and a JSON 401 for `/bff/*`.
//!
//! Both carry a [`PageCtx`] for templates.

use axum::extract::{FromRequestParts, OriginalUri};
use axum::http::request::Parts;
use axum::http::HeaderMap;
use chrono::Utc;
use sha2::{Digest, Sha256};

use super::refresh::RefreshError;
use super::session::{read_session_cookie, SessionId};
use crate::error::AppError;
use crate::links::Links;
use crate::state::AppState;
use crate::upstream::{Api, UpstreamError};

/// The product name shown in the header and OG `site_name`.
pub const PRODUCT_NAME: &str = "EpiGraph Explorer";

/// Refresh this long before the access token expires (plan §3.3).
pub const PROACTIVE_REFRESH_WINDOW: chrono::Duration = chrono::Duration::seconds(60);

/// Whose bearer, if any, upstream calls carry.
#[derive(Clone, PartialEq, Eq)]
pub enum RequestAuth {
    /// No bearer: upstream sees an anonymous caller.
    Anonymous,
    /// A signed-in browser. `access_token` is the token current when the
    /// request started; [`Api`] swaps in a refreshed one if needed.
    Session { id: SessionId, access_token: String },
    /// `EPIGRAPH_EXPLORER_DEV_BEARER` (localhost only).
    DevBearer(String),
}

impl std::fmt::Debug for RequestAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RequestAuth::Anonymous => f.write_str("Anonymous"),
            RequestAuth::Session { .. } => f.write_str("Session(<redacted>)"),
            RequestAuth::DevBearer(_) => f.write_str("DevBearer(<redacted>)"),
        }
    }
}

impl RequestAuth {
    /// The bearer to send upstream.
    pub fn bearer(&self) -> Option<&str> {
        match self {
            RequestAuth::Anonymous => None,
            RequestAuth::Session { access_token, .. } => Some(access_token),
            RequestAuth::DevBearer(t) => Some(t),
        }
    }

    pub fn is_signed_in(&self) -> bool {
        !matches!(self, RequestAuth::Anonymous)
    }

    pub fn session_id(&self) -> Option<&SessionId> {
        match self {
            RequestAuth::Session { id, .. } => Some(id),
            _ => None,
        }
    }

    /// A stable, non-secret key for per-viewer caches (plan §3.4 "60 s
    /// cache, keyed per user"): `anon`, `dev`, or `s:<16 hex of
    /// sha256(session id)>`. Upstream visibility differs per viewer — two
    /// viewers get different result sets from the same URL — so any cached
    /// upstream data must be keyed by this. It names the viewer only; cache
    /// keys use [`SignedIn::cache_scope`], which adds the viewer's group
    /// memberships, since visibility also changes when those do.
    pub fn cache_key(&self) -> String {
        match self {
            RequestAuth::Anonymous => "anon".into(),
            RequestAuth::DevBearer(_) => "dev".into(),
            RequestAuth::Session { id, .. } => {
                let digest = Sha256::digest(id.as_str().as_bytes());
                let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
                format!("s:{hex}")
            }
        }
    }
}

/// Everything `templates/base.html` needs. Every page template struct has a
/// `ctx: PageCtx` field.
#[derive(Clone, Debug)]
pub struct PageCtx {
    pub links: Links,
    /// `""` or `"/explorer"`.
    pub base_path: String,
    pub signed_in: bool,
    /// Browser-visible path + query of this request, base path included.
    pub current_path: String,
    /// Prefill for the header search box; the search page sets it.
    pub search_query: String,
}

impl PageCtx {
    pub fn new(links: Links, current_path: String, signed_in: bool) -> Self {
        Self {
            base_path: links.base_path().to_string(),
            links,
            signed_in,
            current_path,
            search_query: String::new(),
        }
    }

    pub fn product_name(&self) -> &'static str {
        PRODUCT_NAME
    }

    pub fn home_url(&self) -> String {
        self.links.home()
    }

    /// Sign-in link that comes back to this page.
    pub fn login_url(&self) -> String {
        self.links.login(Some(&self.current_path))
    }

    /// The signed-in caller's own recall history.
    pub fn recalls_url(&self) -> String {
        self.links.recalls()
    }

    /// The Rulings Docket.
    pub fn rulings_url(&self) -> String {
        self.links.rulings_home()
    }

    /// Action of the sign-out `<form method="post">`.
    pub fn logout_url(&self) -> String {
        self.links.logout()
    }

    /// Action of the header search `<form method="get">`.
    pub fn search_url(&self) -> String {
        self.links.search_page()
    }

    pub fn static_url(&self, name: &str) -> String {
        self.links.static_asset(name)
    }

    /// Absolute URL of this page, for `og:url` / canonical links.
    pub fn absolute_url(&self) -> String {
        self.links.absolute(&self.current_path)
    }
}

/// Resolve the viewer from the `epx_session` cookie, refreshing the access
/// token when it is within [`PROACTIVE_REFRESH_WINDOW`] of expiry.
///
/// A session is dropped only when upstream *refuses* the refresh
/// ([`RefreshError::Rejected`], `NoSession`). If `/oauth/token` could not be
/// reached at all, the session is kept with its existing token — a restart of
/// the API is transient and must not sign every user out. Falls back to the
/// dev bearer, then to anonymous.
pub async fn resolve_auth(state: &AppState, headers: &HeaderMap) -> RequestAuth {
    if let Some(id) = read_session_cookie(&state.config, headers) {
        if let Some(session) = state.sessions.present(&id) {
            let now = Utc::now();
            if session.expires_at - now > PROACTIVE_REFRESH_WINDOW {
                return RequestAuth::Session {
                    id,
                    access_token: session.access_token,
                };
            }
            match super::refresh_session(state, &id, &session.access_token).await {
                Ok(access_token) => return RequestAuth::Session { id, access_token },
                Err(e) if session.expires_at > now => {
                    tracing::debug!(error = %e, "proactive refresh failed; token still valid");
                    return RequestAuth::Session {
                        id,
                        access_token: session.access_token,
                    };
                }
                // The token has expired and the refresh was *refused*: the
                // credential is dead, so end the session.
                Err(e @ (RefreshError::Rejected(_) | RefreshError::NoSession)) => {
                    tracing::info!(error = %e, "session token expired and refresh was rejected; ending session");
                    super::end_session(state, &id);
                }
                // The refresh could not reach `/oauth/token` (transport,
                // timeout, 5xx). An API restart must not sign everyone out,
                // so keep the session and carry the stale token: upstream
                // answers 401, `Api::send` refreshes once more, and if that
                // is refused *then* the session ends.
                Err(e) => {
                    tracing::warn!(error = %e, "proactive refresh could not reach upstream; keeping the session with its stale token");
                    return RequestAuth::Session {
                        id,
                        access_token: session.access_token,
                    };
                }
            }
        }
    }
    match &state.config.dev_bearer {
        Some(t) if dev_bearer_allowed(headers) => RequestAuth::DevBearer(t.clone()),
        Some(_) => {
            tracing::warn!(
                "dev bearer withheld: this request is not a direct, unproxied call to a \
                 loopback host"
            );
            RequestAuth::Anonymous
        }
        None => RequestAuth::Anonymous,
    }
}

/// Whether *this request* may be signed in with the dev bearer.
///
/// `Config::from_lookup` already refuses `EPIGRAPH_EXPLORER_DEV_BEARER`
/// unless the configured public base URL is loopback, but that is a
/// statement about configuration, not about the request in hand. An
/// operator slip — a public base URL left at `http://localhost:8096` while
/// a proxy fronts the port, or a page that DNS-rebinds its own name to
/// 127.0.0.1 — would hand a real bearer, with the signing-in user's full
/// granted scopes, to every anonymous visitor. So the request has to earn
/// it too:
///
/// - its `Host` must be a loopback name: `localhost`, an IPv4 loopback
///   address or `[::1]`, in any case and with any port. A rebinding or
///   proxied request carries the public name instead. A request with no
///   `Host` at all is in-process (the integration tests) or a non-browser
///   client; every browser sends one.
/// - it must carry neither `X-Forwarded-For` nor `Forwarded`. Their
///   presence means a proxy relayed the request, so the TCP peer being
///   loopback says nothing about who sent it — and a proxy that rewrites
///   `Host` to a loopback name would otherwise pass the check above.
///
/// Withholding the bearer rather than refusing the request keeps anonymous
/// pages and `/health` working for any `Host`. This applies to the dev
/// bearer alone, on purpose: a session cookie is bound to the origin that
/// set it, so a rebinding page never holds one.
pub fn dev_bearer_allowed(headers: &HeaderMap) -> bool {
    for proxied in ["x-forwarded-for", "forwarded"] {
        if headers.contains_key(proxied) {
            return false;
        }
    }
    let Some(raw) = headers.get(axum::http::header::HOST) else {
        return true;
    };
    let Ok(host) = raw.to_str() else {
        return false;
    };
    let name = if let Some(rest) = host.strip_prefix('[') {
        // `[v6]` or `[v6]:port`.
        let Some((v6, _)) = rest.split_once(']') else {
            return false;
        };
        return v6
            .parse::<std::net::Ipv6Addr>()
            .is_ok_and(|a| a.is_loopback());
    } else {
        host.rsplit_once(':').map_or(host, |(name, _port)| name)
    };
    name.eq_ignore_ascii_case("localhost")
        || name
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|a| a.is_loopback())
}

/// Browser-visible path + query of the request (works whether or not a
/// proxy stripped the base path, and inside nested routers).
pub fn browser_path(state: &AppState, parts: &Parts) -> String {
    let uri = parts
        .extensions
        .get::<OriginalUri>()
        .map(|o| &o.0)
        .unwrap_or(&parts.uri);
    let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    state.links.browser_path(pq)
}

/// Resolved once per request and cached in the request extensions, so
/// several extractors never trigger several refreshes.
#[derive(Clone)]
struct Resolved(RequestAuth);

async fn resolve_cached(parts: &mut Parts, state: &AppState) -> RequestAuth {
    if let Some(Resolved(a)) = parts.extensions.get::<Resolved>() {
        return a.clone();
    }
    let auth = resolve_auth(state, &parts.headers).await;
    parts.extensions.insert(Resolved(auth.clone()));
    auth
}

/// Any viewer. Never rejects.
pub struct Caller {
    pub auth: RequestAuth,
    pub ctx: PageCtx,
}

impl Caller {
    /// An upstream client bound to this viewer.
    pub fn api<'a>(&self, state: &'a AppState) -> Api<'a> {
        Api::new(state, &self.auth)
    }
}

impl FromRequestParts<AppState> for Caller {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let auth = resolve_cached(parts, state).await;
        let ctx = PageCtx::new(
            state.links.clone(),
            browser_path(state, parts),
            auth.is_signed_in(),
        );
        Ok(Caller { auth, ctx })
    }
}

/// A signed-in viewer (session or dev bearer). Anonymous → `AppError::Unauthorized`.
pub struct SignedIn {
    pub auth: RequestAuth,
    pub ctx: PageCtx,
    /// [`SignedIn::cache_scope`], read at most once per request.
    cache_scope: tokio::sync::OnceCell<Result<Option<String>, UpstreamError>>,
}

impl SignedIn {
    /// An upstream client bound to this viewer.
    pub fn api<'a>(&self, state: &'a AppState) -> Api<'a> {
        Api::new(state, &self.auth)
    }

    /// This viewer's part of every [`AppState::cache`] key, `Ok(None)` when
    /// the cache must be bypassed, or the error the request must fail with
    /// ([`crate::upstream::groups::cache_scope`]: the viewer plus a
    /// fingerprint of their live group memberships). Read once per request,
    /// on first use, so concurrent cached lookups in one handler share a
    /// single upstream call and a single failure; `api` should be the
    /// handler's own client, so a token refresh it triggers is shared too.
    pub async fn cache_scope(&self, api: &Api<'_>) -> Result<Option<String>, UpstreamError> {
        self.cache_scope
            .get_or_init(|| crate::upstream::groups::cache_scope(api))
            .await
            .clone()
    }
}

impl FromRequestParts<AppState> for SignedIn {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let Caller { auth, ctx } = Caller::from_request_parts(parts, state).await?;
        if !auth.is_signed_in() {
            return Err(AppError::Unauthorized);
        }
        Ok(SignedIn {
            auth,
            ctx,
            cache_scope: tokio::sync::OnceCell::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_keys_are_stable_and_opaque() {
        let id = SessionId::generate();
        let a = RequestAuth::Session {
            id: id.clone(),
            access_token: "t".into(),
        };
        let k = a.cache_key();
        assert!(k.starts_with("s:") && k.len() == 18, "{k}");
        assert!(!k.contains(id.as_str()));
        assert_eq!(k, a.cache_key());
        assert_eq!(RequestAuth::Anonymous.cache_key(), "anon");
        assert_eq!(RequestAuth::DevBearer("x".into()).cache_key(), "dev");
    }

    /// The dev bearer is judged by the request, not only by the configured
    /// public URL: a non-loopback `Host`, or any sign that a proxy relayed
    /// the request, withholds it.
    #[test]
    fn only_a_direct_unproxied_loopback_request_may_carry_the_dev_bearer() {
        let with = |pairs: &[(&str, &str)]| {
            let mut h = HeaderMap::new();
            for (k, v) in pairs {
                h.insert(
                    axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                    v.parse().unwrap(),
                );
            }
            dev_bearer_allowed(&h)
        };
        for ok in [
            "localhost",
            "localhost:8096",
            "LocalHost:8096",
            "127.0.0.1",
            "127.0.0.1:8096",
            "127.1.2.3:80",
            "[::1]",
            "[::1]:8096",
        ] {
            assert!(with(&[("host", ok)]), "{ok}");
        }
        for refused in [
            "explorer.example.com",
            "explorer.example.com:8096",
            "localhost.example.com:8096",
            "127.0.0.1.example.com",
            "10.0.0.1:8096",
            "[::2]:8096",
            "[::1",
            "",
        ] {
            assert!(!with(&[("host", refused)]), "{refused}");
        }
        // An in-process or non-browser request has no `Host`.
        assert!(dev_bearer_allowed(&HeaderMap::new()));

        // A forwarding header withholds the bearer even from a loopback
        // `Host`: a proxy relayed this, so the peer says nothing about the
        // sender, and a proxy may well have rewritten `Host` itself.
        for proxied in [
            &[
                ("host", "localhost:8096"),
                ("x-forwarded-for", "203.0.113.7"),
            ][..],
            &[("host", "localhost:8096"), ("forwarded", "for=203.0.113.7")][..],
            &[("x-forwarded-for", "203.0.113.7")][..],
            &[("forwarded", "proto=https")][..],
        ] {
            assert!(!with(proxied), "{proxied:?}");
        }
    }

    #[test]
    fn debug_hides_tokens() {
        let a = RequestAuth::Session {
            id: SessionId::generate(),
            access_token: "secret-token".into(),
        };
        assert!(!format!("{a:?}").contains("secret"));
        assert!(!format!("{:?}", RequestAuth::DevBearer("secret".into())).contains("secret"));
    }
}
