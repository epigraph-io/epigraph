//! Router assembly, `/health`, and background housekeeping.

use std::future::Future;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Request};
use axum::middleware::from_fn_with_state;
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use tokio::time::Instant;
use tower::{service_fn, ServiceExt};
use tower_http::trace::TraceLayer;

use crate::error::{self, AppError};
use crate::state::AppState;
use crate::{assets, auth, bff, pages, security};

/// Forms and redeem bodies are tiny; nothing legitimate comes near this.
pub const MAX_REQUEST_BODY: usize = 64 * 1024;
/// First path segment of every route [`build_app_with`] mounts at the root.
///
/// The app is mounted twice — nested under the base path *and* at the root —
/// so a base path whose first segment is one of these makes `nest` and
/// `merge` claim the same path and axum panics while building the router
/// ("Overlapping method route"). [`crate::config::Config::from_lookup`]
/// refuses such a base path so the process exits 2 with a clear message
/// instead, which is what the systemd unit's `RestartPreventExitStatus=2`
/// needs to stop restart-looping on a config typo.
///
/// KEEP IN SYNC with the `.route(..)` / `.merge(..)` calls below and in
/// `auth::routes`, `pages::{claim_write,core,entities,graph,recalls,rulings,atlas}::routes` and
/// `bff::{core,graph,atlas,atlas_nested,atlas_sources,atlas_timeline,atlas_lanes}::routes`. Adding a top-level route whose first
/// segment is new means adding it here too.
pub const RESERVED_BASE_PATH_SEGMENTS: &[&str] = &[
    "agent",
    "atlas",
    "auth",
    "bff",
    "claim",
    "community",
    "evidence",
    "frame",
    "health",
    "neighborhood",
    "recalls",
    "rulings",
    "search",
    "static",
    "theme",
];
/// Sessions older than the upstream refresh-token lifetime are ended.
pub const SESSION_MAX_AGE: chrono::Duration = chrono::Duration::days(30);
/// How long a popup sign-in's session waits for a request with its cookie, from
/// the sign-in and again from the redeem. Longer than its handoff code is good.
const COOKIE_MAX_WAIT: Duration = auth::flow::HANDOFF_TTL.saturating_add(Duration::from_secs(30));
/// How long after the shutdown signal [`serve`] may still be revoking tokens.
/// Below the service unit's `TimeoutStopSec`, after which the process is killed.
const STOP_WITHIN: Duration = Duration::from_secs(12);
/// Global bound on the per-viewer response cache, enforced by housekeeping.
pub const RESPONSE_CACHE_MAX_ENTRIES: usize = 10_000;

/// The whole app, ready to serve.
///
/// Routes are mounted twice: at the root, for a proxy that strips the base
/// path (Caddy `handle_path /explorer*`, plan §3.7), and under the base
/// path, for one that does not (or direct local access). Links always use
/// the base path (`crate::links`).
pub fn build_app(state: AppState) -> Router {
    build_app_with(state, Router::new())
}

/// [`build_app`] plus `extra` routes, which get the same base-path mounting,
/// error rendering and security headers. Used by integration tests to mount
/// probe handlers; production passes nothing extra.
pub fn build_app_with(state: AppState, extra: Router<AppState>) -> Router {
    let routes: Router<AppState> = Router::new()
        .route("/health", get(health))
        .route("/static/{*path}", get(assets::serve))
        .merge(auth::routes())
        .merge(pages::core::routes())
        .merge(pages::entities::routes())
        .merge(pages::graph::routes())
        .merge(pages::recalls::routes())
        .merge(pages::rulings::routes())
        .merge(pages::claim_write::routes())
        .merge(bff::core::routes())
        .merge(bff::graph::routes())
        .merge(pages::atlas::routes())
        .merge(bff::atlas::routes())
        .merge(bff::atlas_nested::routes())
        .merge(bff::atlas_sources::routes())
        .merge(bff::atlas_timeline::routes())
        .merge(bff::atlas_lanes::routes())
        .merge(extra);

    let base = state.config.base_path.clone();
    let router = if base.is_empty() {
        routes
    } else {
        // axum 0.8 `nest` maps the nested "/" to exactly `{base}`, not
        // `{base}/` — but `{base}/` is the canonical home link. Route it to
        // the same table as "/". `OriginalUri` (set by the outer router)
        // still carries the browser's path.
        let slash_home = routes.clone().with_state(state.clone());
        Router::new()
            .nest(&base, routes.clone())
            .merge(routes)
            .route_service(
                &format!("{base}/"),
                service_fn(move |mut req: Request| {
                    let svc = slash_home.clone();
                    async move {
                        let target = match req.uri().query() {
                            Some(q) => format!("/?{q}"),
                            None => "/".to_string(),
                        };
                        *req.uri_mut() = target.parse().expect("'/' plus a valid query parses");
                        svc.oneshot(req).await
                    }
                }),
            )
    };

    router
        .fallback(fallback)
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY))
        .layer(from_fn_with_state(state.clone(), error::render_errors))
        .layer(from_fn_with_state(
            state.clone(),
            security::security_headers,
        ))
        .layer(TraceLayer::new_for_http().make_span_with(request_span))
        .with_state(state)
}

/// The trace span for one request: method and path. Not the query string, which
/// on `/auth/callback` is the authorization code and state.
pub(crate) fn request_span<B>(request: &axum::http::Request<B>) -> tracing::Span {
    tracing::debug_span!(
        "request",
        method = %request.method(),
        path = %request.uri().path(),
        version = ?request.version(),
    )
}

#[derive(Serialize)]
struct Health {
    status: &'static str,
    version: &'static str,
}

async fn health() -> Json<Health> {
    Json(Health {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
    })
}

async fn fallback() -> AppError {
    AppError::NotFound("page".into())
}

/// The first path segment of every route the app router claims at the root.
///
/// Test-only: `Router` cannot be enumerated, so this walks the same route
/// tables `build_app_with` merges. It is what keeps
/// [`RESERVED_BASE_PATH_SEGMENTS`] honest.
#[cfg(test)]
fn top_level_segments() -> Vec<String> {
    // Every `.route(path, _)` literal mounted at the root, in one place.
    const ROUTE_PATHS: &[&str] = &[
        "/",
        "/health",
        "/static/{*path}",
        "/auth/login",
        "/auth/callback",
        "/auth/logout",
        "/auth/redeem",
        "/auth/step-up",
        "/search",
        "/claim/{id}",
        "/claim/{id}/history",
        "/claim/{id}/provenance",
        "/claim/{id}/graph",
        "/claim/{id}/challenge",
        "/claim/{id}/labels",
        "/claim/{id}/supersede",
        "/agent/{id}",
        "/frame/{id}",
        "/evidence/{id}",
        "/theme/{id}",
        "/community/{id}",
        "/neighborhood/{id}",
        "/recalls",
        "/rulings",
        "/rulings/item/{id}",
        "/rulings/item/{id}/rule",
        "/rulings/clusters",
        "/bff/claim/{id}",
        "/bff/search",
        "/bff/graph/ego/{id}",
        "/bff/themes",
        "/bff/communities",
        "/bff/neighborhood/{id}",
        "/atlas",
        "/bff/atlas/layout",
        "/bff/atlas/theme/{id}/claims",
        "/bff/atlas/claim/{id}",
        "/bff/atlas/links",
        "/bff/atlas/search",
        "/bff/atlas/resolve/{key}",
        "/bff/atlas/maps/{key}/{hierarchy}/{id}",
        "/bff/atlas/claim-leaf/{key}/{hierarchy}/{claim}",
        "/bff/atlas/sources",
        "/bff/atlas/timeline",
    ];
    let mut segments: Vec<String> = ROUTE_PATHS
        .iter()
        .filter_map(|p| p.split('/').nth(1).filter(|s| !s.is_empty()))
        .map(str::to_string)
        .collect();
    segments.sort();
    segments.dedup();
    segments
}

/// Serve the app until `shutdown` resolves and the requests in flight are
/// answered, then revoke the tokens of the sessions that have ended, for up to
/// [`STOP_WITHIN`] after the signal. A sign-out does not wait for its
/// revocation, and nothing can repeat one after the process is gone.
pub async fn serve(
    listener: tokio::net::TcpListener,
    state: AppState,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let signalled = Arc::new(OnceLock::new());
    let signal = Arc::clone(&signalled);
    axum::serve(listener, build_app(state.clone()))
        .with_graceful_shutdown(async move {
            shutdown.await;
            let _ = signal.set(Instant::now());
        })
        .await?;
    let deadline = *signalled.get_or_init(Instant::now) + STOP_WITHIN;
    let settled = tokio::time::timeout_at(deadline, auth::settle_revocations(&state)).await;
    if settled.is_err() {
        tracing::warn!("stopping before every ended session's tokens were revoked");
    }
    Ok(())
}

/// Once a minute: end sessions past [`SESSION_MAX_AGE`] and popup sessions
/// whose cookie no request presented within [`COOKIE_MAX_WAIT`], purge expired
/// pending logins, handoff codes and cache entries, and settle the sessions
/// that need an answer from upstream (`auth::settle_sessions`). The last runs
/// beside the purges, which must not wait for a slow upstream.
pub fn spawn_housekeeping(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        tokio::join!(purge_every_minute(&state), settle_every_minute(&state));
    })
}

async fn settle_every_minute(state: &AppState) {
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    // A round that waited on a slow upstream is not followed by a burst.
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        auth::settle_sessions(state).await;
    }
}

async fn purge_every_minute(state: &AppState) {
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    loop {
        tick.tick().await;
        let sessions = state.sessions.end_older_than(SESSION_MAX_AGE)
            + state.sessions.end_awaiting_cookie(COOKIE_MAX_WAIT);
        let flow = state.auth_flow.purge_expired();
        let unconfirmed = state.claim_writes.purge_expired();
        let cached = state.cache.purge_expired();
        let evicted = state.cache.evict_oldest_beyond(RESPONSE_CACHE_MAX_ENTRIES);
        if sessions + flow + unconfirmed + cached + evicted > 0 {
            tracing::debug!(
                sessions,
                flow,
                unconfirmed,
                cached,
                evicted,
                "housekeeping purged entries"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, ENV_API_URL, ENV_PUBLIC_BASE_URL};

    /// An API that never answers does not hold the stop past [`STOP_WITHIN`],
    /// and the service unit allows that long.
    #[tokio::test(start_paused = true)]
    async fn a_stop_does_not_wait_for_an_api_that_never_answers() {
        // Accepts connections and never reads them.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", silent.local_addr().unwrap());
        let env = std::collections::HashMap::from([
            (ENV_PUBLIC_BASE_URL, "https://explorer.example.com"),
            (ENV_API_URL, api.as_str()),
        ]);
        let config = Config::from_lookup(|k| env.get(k).map(|v| (*v).to_string())).unwrap();
        let state = AppState::new(config).unwrap();
        let hour = chrono::Utc::now() + chrono::Duration::hours(1);
        let id = state.sessions.create("a".into(), "r".into(), hour);
        assert!(state.sessions.end(&id));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let started = Instant::now();
        serve(listener, state, std::future::ready(()))
            .await
            .unwrap();
        // The two revocations would take 16 s, at 8 s each.
        let took = started.elapsed();
        assert!(took >= STOP_WITHIN, "it does try: {took:?}");
        assert!(took < STOP_WITHIN + Duration::from_secs(1), "{took:?}");

        let unit = include_str!("../epigraph-explorer.service.example");
        let stop = unit.lines().find_map(|l| l.strip_prefix("TimeoutStopSec="));
        let stop = Duration::from_secs(stop.unwrap().parse().unwrap());
        assert!(STOP_WITHIN + Duration::from_secs(2) <= stop, "{stop:?}");
    }

    /// Housekeeping ends a popup session whose cookie never came, some time
    /// after its handoff code expired, and no other session of that age.
    #[tokio::test]
    async fn housekeeping_ends_a_popup_session_whose_cookie_never_came() {
        let env = std::collections::HashMap::from([
            (ENV_PUBLIC_BASE_URL, "https://explorer.example.com"),
            (ENV_API_URL, "http://127.0.0.1:9"),
        ]);
        let config = Config::from_lookup(|k| env.get(k).map(|v| (*v).to_string())).unwrap();
        let state = AppState::new(config).unwrap();
        let session = |popup: bool, age: Duration| {
            let hour = chrono::Utc::now() + chrono::Duration::hours(1);
            let id = state.sessions.create("a".into(), "r".into(), hour);
            if popup {
                assert!(state.sessions.await_cookie(&id));
                state.sessions.backdate_await_cookie(&id, age);
            }
            id
        };
        let ttl = auth::flow::HANDOFF_TTL;
        let old = ttl + Duration::from_secs(30);
        let expired = session(true, old);
        let code_just_expired = session(true, ttl + Duration::from_secs(10));
        let redeemed = session(true, old);
        assert!(state.sessions.await_cookie(&redeemed));
        let in_use = session(true, old);
        assert!(state.sessions.present(&in_use).is_some());
        let page_mode = session(false, old);

        // The first tick runs immediately.
        let task = spawn_housekeeping(state.clone());
        tokio::time::sleep(Duration::from_millis(100)).await;
        task.abort();
        assert!(state.sessions.get(&expired).is_none(), "ended");
        for (id, what) in [
            (code_just_expired, "a margin over its code's life"),
            (redeemed, "redeemed just now"),
            (in_use, "its cookie was presented"),
            (page_mode, "page mode"),
        ] {
            assert!(state.sessions.get(&id).is_some(), "{what}");
        }
    }

    /// `RESERVED_BASE_PATH_SEGMENTS` is what stops a colliding base path from
    /// panicking the router build, so it must list exactly the segments the
    /// root-mounted routes claim — no more (which would refuse a usable base
    /// path) and no fewer (which would let the panic back in).
    #[test]
    fn reserved_segments_match_the_routers_top_level() {
        let mut reserved: Vec<String> = RESERVED_BASE_PATH_SEGMENTS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        reserved.sort();
        assert_eq!(
            reserved,
            top_level_segments(),
            "RESERVED_BASE_PATH_SEGMENTS has drifted from the app's routes"
        );
    }
}
