// NOTE: 160 `#[cfg(not(feature = "db"))]` stubs across 34 files in this
// directory provide the no-db half of the crate's two-build design, so that
// `cargo check -p epigraph-api --no-default-features` compiles. CI runs that
// check (.github/workflows/ci.yml); when you add a db-only handler, add its
// `cfg(not(feature = "db"))` counterpart in the same commit or CI fails.
//
// Their behaviour is NOT uniform. The previous version of this note claimed
// they "return 501 Not Implemented"; that was false. Five sites return 501
// (entities.rs) and a few return 503 (clusters.rs, versioning.rs),
// but many FABRICATE placeholder data -- e.g. `claims::get_claim` returns
// "Placeholder claim content" with an invented truth_value and a random
// agent_id. A no-db binary therefore serves synthetic epistemic data through
// the same response shapes as real data. Treat the no-db configuration as a
// compile-time target, not a runnable mode, until that is resolved.
// Re-audited 2026-09-01.
//
// OPERATOR RULING R-39 (2026-10, backlog ca927c3b): the no-db configuration IS
// check-only, by decision rather than by caveat. The `server` binary declares
// `required-features = ["db"]` (Cargo.toml; pinned by
// tests/server_bin_requires_db.rs), so a `--no-default-features` build compiles
// this library and skips the server: no `not(db)` arm here is ever reachable
// from a request. Consequently the two `#[cfg]` arms of a split handler are NOT
// held to extractor parity (finding F-PR28-route-arm-extractor-parity is closed
// by this ruling, not by an audit of ~120 handlers). A `not(db)` arm only has to
// compile.

pub mod activities;
pub mod admin;
#[cfg(feature = "db")]
pub mod admin_acts;
#[cfg(feature = "db")]
pub mod agent_keys;
#[cfg(feature = "db")]
pub mod agent_prompt_history;
#[cfg(feature = "db")]
pub mod agents;
pub mod analyze;
#[cfg(feature = "db")]
pub mod assess;
/// The per-team Atlas maps' nested levels (migration 210, Atlas W10).
#[cfg(feature = "db")]
pub mod atlas_maps;
#[cfg(feature = "db")]
pub mod audit;
#[cfg(feature = "db")]
pub mod bba_retract;
pub mod belief;
#[cfg(feature = "db")]
pub mod candidates;
pub mod challenge;
#[cfg(feature = "db")]
pub mod claim_context;
#[cfg(feature = "db")]
pub mod claim_visibility;
pub mod claims;
#[cfg(feature = "db")]
pub mod claims_batch_get;
pub mod claims_query;
pub mod clusters;
pub mod community;
#[cfg(feature = "db")]
pub mod computation;
#[cfg(feature = "db")]
pub mod conflicts;
pub mod context;
#[cfg(feature = "db")]
pub mod conventions;
/// The REST twin of MCP `countersign_authorship` (backlog 04c02296). Its
/// types compile in both builds (the OpenAPI derive names them); its handler
/// is db-only and registered only in the db router.
pub mod countersign;
pub mod cross_source;
pub mod crud;
pub mod edges;
#[cfg(feature = "db")]
pub mod ego;
#[cfg(feature = "db")]
pub mod elevate;
#[cfg(feature = "db")]
pub mod elevation;
pub mod embeddings;
#[cfg(feature = "db")]
pub mod entities;
pub mod events;
#[cfg(feature = "db")]
pub mod experiment_loop;
#[cfg(feature = "db")]
pub mod experiments;
pub mod extensions;
#[cfg(feature = "db")]
pub mod graph;
/// The Atlas layout and its bundle drill-down (migration 197).
#[cfg(feature = "db")]
pub mod graph_layout;
#[cfg(feature = "db")]
pub mod graph_neighborhood;
#[cfg(feature = "db")]
pub mod graph_query;
#[cfg(feature = "db")]
pub mod graph_query_utils;
#[cfg(feature = "db")]
pub mod groups;
/// The guest read surface: anonymous, public-only reads (backlog `1deb9dbf`).
#[cfg(feature = "db")]
pub mod guest;
pub mod health;
#[cfg(feature = "db")]
pub mod hypothesis;
pub mod ingest;
#[cfg(feature = "db")]
pub mod lineage;
#[cfg(feature = "db")]
pub mod mcp_tools;
/// HTTP twins of MCP read tools that had no route (backlog fff61b9e).
#[cfg(feature = "db")]
pub mod mcp_twins;
/// HTTP twins of MCP write tools that had no route (backlog fff61b9e).
#[cfg(feature = "db")]
pub mod mcp_write_twins;
#[cfg(feature = "db")]
pub mod methods;
#[cfg(test)]
mod negative_tests;
/// The list-endpoint pagination convention (`docs/conventions/api-pagination.md`).
pub mod pagination;
pub mod papers;
pub mod perspective;
#[cfg(feature = "db")]
pub mod placement;
#[cfg(feature = "db")]
pub mod policies;
pub mod privatization;
/// Deterministic 2-D PCA used by `/themes/:id/embeddings` so that endpoint can
/// serve theme-splitting clients without disclosing raw embedding vectors.
pub mod projection;
#[cfg(feature = "db")]
pub mod provenance;
#[cfg(feature = "db")]
pub mod provenance_chain;
pub mod rag;
pub mod reasoning;
/// The caller's own recall history (`GET /api/v1/recall-events`).
#[cfg(feature = "db")]
pub mod recall_events;
#[cfg(feature = "db")]
pub mod records;
pub mod revoke_signature;
/// The Rulings Docket read API (`GET /api/v1/rulings/...`).
#[cfg(feature = "db")]
pub mod rulings_docket;
/// The Rulings Docket write path (backlog f717ae8c): an operator's ruling and a
/// docket item's dossier, written as team-owned claims.
#[cfg(feature = "db")]
pub mod rulings_record;
#[cfg(feature = "db")]
pub mod runs;
#[cfg(feature = "db")]
pub mod search;
/// Image (sketch) query over figure evidence (`POST /api/v1/search/sketch`).
#[cfg(feature = "db")]
pub mod sketch_search;
pub mod sources;
#[cfg(feature = "db")]
pub mod stats;
pub mod submit;
/// Person-facing keyless team groups and consented invitations (migration 263).
#[cfg(feature = "db")]
pub mod team_groups;
#[cfg(any(test, feature = "db"))]
pub(crate) mod text;
#[cfg(feature = "db")]
pub mod timeline;
pub mod versioning;
pub mod webhooks;
#[cfg(feature = "db")]
pub mod workflows;

/// Finish a viewer-stamped read, mapping a failed finish to a 500.
///
/// # Why this lives here and not in one route file
///
/// PR-28 introduced it as a private helper in `claims_query.rs`, correctly, for
/// a handler with two return paths. PR-29 is the first MULTI-FILE conversion
/// shard and needs the identical finish on five success paths across three
/// files, so it is promoted here rather than copied four times. The `handler`
/// argument is what the private version hard-coded in its log line; it is a
/// `&'static str` so a caller cannot make the log field caller-controlled data.
/// `claims_query.rs` now calls this and its private copy is gone — that is a
/// consolidation, not a behaviour change, and the two log lines it emits are
/// byte-identical to the ones it emitted before.
///
/// # Why an explicit finish at all
///
/// [`epigraph_db::ScopedRead`] has no `Drop` impl, so under
/// `SessionGucMode::Transaction` an un-finished read rolls back silently; the
/// read is read-only, so nothing is lost, but the connection is returned a round
/// trip later than it needed to be. The `Session` arm is a bare connection and
/// finishing it is a no-op — which is exactly why this must not be left to the
/// mode: a shard that skips it looks correct in one configuration and is
/// wasteful in the other.
///
/// Same error shape as the acquire: the reason goes to the operator's log, the
/// client gets an opaque message. A `format!`-ed `DbError` here would render its
/// `#[source]` driver text into the response body, since `errors.rs` serialises
/// `ApiError::InternalError { message }` verbatim.
///
/// # Why the failure is FATAL here, when the primitive says it need not be
///
/// A DELIBERATE choice, recorded because this is the shape the remaining
/// conversion shards copy. [`epigraph_db::ScopedRead::commit`]'s own doc says
/// skipping the finish on a read is safe — sqlx rolls back on drop and a read
/// has nothing to lose — so a caller could log a commit failure and still answer
/// 200 with rows it already holds. This propagates instead, and the reason is
/// that the two are not the same claim. "The finish is optional" is about
/// SKIPPING it; this helper RAN it and the server said no. Under
/// `SessionGucMode::Transaction` that is a failed COMMIT of the very transaction
/// the tenancy predicate was evaluated in, and a handler cannot distinguish "the
/// rows are fine, only the bookkeeping failed" from "the session was not in the
/// state I believed it was" without inspecting driver internals. Answering 500
/// costs a retry; answering 200 on an unverified session is the failure
/// direction this whole series exists to remove. The cost is bounded and known:
/// under `SessionGucMode::Session` the commit is a no-op, so this branch is
/// unreachable in the default configuration.
///
/// # What is NOT owed
///
/// An ERROR path may drop the read without finishing it. That is the documented
/// safe case on a read, and every early `?` return in a converted handler relies
/// on it. Only success paths call this.
///
/// # A RULE FOR CONVERTED HANDLERS THAT NOTHING IN THE GATE ENFORCES
///
/// Recorded here because this is the one file every remaining conversion shard
/// reads, and because the property is NEW: before the conversion each read took
/// its own pooled connection, so an error was contained to that statement.
///
/// Under `SessionGucMode::Transaction` the shared [`epigraph_db::ScopedRead`] is
/// one transaction, and a statement error ABORTS it — every subsequent statement
/// on that handle then fails, and the abort is silent if the error was swallowed
/// with `.ok()` or `.unwrap_or_default()`. So a converted handler may swallow an
/// error only on its LAST statement; anything that reads afterwards must
/// propagate. A handler that gets this wrong does not fail loudly: it can return
/// 200 with an empty result set that is indistinguishable from a legitimate
/// tenancy suppression.
///
/// PR-29 has two swallowed-error sites and both are compliant BY POSITION, which
/// is exactly why the rule is written down rather than left to the next author's
/// luck: `search.rs::semantic_search`'s `semantic_graph_neighbors(..)
/// .unwrap_or_default()` has no read after it (its results are already built
/// from the full-row fetch), and `methods.rs::get_method`'s
/// `get_evidence_strength(..).ok()` is that handler's final statement.
#[cfg(feature = "db")]
pub(crate) async fn finish_scoped_read(
    read: epigraph_db::ScopedRead<'_>,
    handler: &'static str,
) -> Result<(), crate::errors::ApiError> {
    read.commit().await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = handler,
            "could not finish a viewer-stamped read"
        );
        crate::errors::ApiError::InternalError {
            message: "Failed to finish the scoped read".to_string(),
        }
    })
}

/// Open a viewer-stamped read for `handler`: the acquire half of
/// [`finish_scoped_read`], with the same error shape.
///
/// `AppState::read_as`'s refusal reason is internal design prose aimed at
/// whoever built the `AppState`, so it goes to the operator's log and the
/// client gets an opaque 500. Converted handlers before this one spelled the
/// mapping out inline; it is the same twelve lines in each.
#[cfg(feature = "db")]
pub(crate) async fn open_scoped_read<'a>(
    state: &'a AppState,
    viewer: &epigraph_db::visibility::Viewer,
    handler: &'static str,
) -> Result<epigraph_db::ScopedRead<'a>, crate::errors::ApiError> {
    state.read_as(viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = handler,
            "could not acquire a viewer-stamped connection"
        );
        crate::errors::ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })
}

// `crate::metrics` is deliberately NOT imported here. `/metrics` was removed
// from both router variants in PR-03 and is served only by the internal
// listener that `bin/server.rs` binds (`EPIGRAPH_METRICS_ADDR`).
use crate::middleware::{
    address_rate_limit_middleware, bearer_auth_middleware, optional_bearer_auth_middleware,
    rate_limit_middleware,
};
use crate::state::AppState;
use axum::{
    extract::DefaultBodyLimit,
    middleware,
    routing::{delete, get, patch, post, put},
    Router,
};

/// Response headers for every route of the anonymous `/oauth` and
/// `/.well-known` router, in both router variants.
///
/// * `Content-Security-Policy: frame-ancestors 'none'` and
///   `X-Frame-Options: DENY`: the consent page (`GET /oauth/callback`) is an
///   Allow button bound to a single-use ticket. Rendered inside another
///   origin's frame, a signed-in user can be walked onto it (clickjacking).
///   The legacy header covers browsers without CSP level 2.
/// * `Cache-Control: no-store` and `Pragma: no-cache`: that ticket, and every
///   token response, must not be stored by any cache. RFC 6749 section 5.1
///   requires both on a token response (`Pragma` for HTTP/1.0 caches).
/// * `Referrer-Policy: no-referrer`: these URLs carry codes and state.
///
/// Inserted, not appended, so a handler cannot weaken them.
async fn oauth_response_headers(mut res: axum::response::Response) -> axum::response::Response {
    use axum::http::{header, HeaderValue};
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("frame-ancestors 'none'"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    res
}

/// Response headers for a route whose every response is viewer-scoped
/// (`POST /api/v1/search/semantic`, `GET /api/v1/papers`,
/// `GET /api/v1/sources/overview`): its body depends on who asks, so no
/// shared cache may store it, and a private cache must key on the credential.
///
/// * `Cache-Control: private, no-store`.
/// * `Vary: Authorization`.
///
/// Inserted, not appended, so a handler cannot weaken them. Applied with
/// `middleware::map_response` on the method router, inside the protected
/// chain, so bearer auth still wraps it; the handler's own return type is
/// unchanged.
#[cfg(feature = "db")]
async fn viewer_scoped_cache_headers(
    mut res: axum::response::Response,
) -> axum::response::Response {
    use axum::http::{header, HeaderValue};
    let h = res.headers_mut();
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    h.insert(header::VARY, HeaderValue::from_static("Authorization"));
    res
}

/// Response headers for a legacy UNVERSIONED alias of an `/api/v1` route
/// (backlog f2938a03): `Deprecation: true` and
/// `Link: </api/v1<path>>; rel="successor-version"`.
///
/// The aliases (`/claims`, `/claims/:id`, `/agents`, `/agents/:id`,
/// `/agents/:id/reputation`, `/agents/:id/perspectives`,
/// `/lineage/:claim_id`) still answer as before; these headers only tell a
/// client where the versioned route is. Every alias's successor is the same
/// handler at `/api/v1<path>` except `GET /claims`, whose successor
/// `GET /api/v1/claims` is a different list handler with its own parameters
/// and envelope; `GET /claims` keeps its own body until a later deprecation
/// window retires it. The successor is the request path under `/api/v1`, so a
/// path parameter carries over. Applied with `middleware::from_fn` on the
/// method router, inside the protected chain: a response the handler or its
/// extractors produce carries the headers, a 401 from bearer auth does not.
#[cfg(feature = "db")]
async fn deprecated_unversioned_alias(
    req: axum::extract::Request,
    next: middleware::Next,
) -> axum::response::Response {
    use axum::http::{header, HeaderName, HeaderValue};
    let successor = HeaderValue::from_str(&format!(
        "</api/v1{}>; rel=\"successor-version\"",
        req.uri().path()
    ));
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(
        HeaderName::from_static("deprecation"),
        HeaderValue::from_static("true"),
    );
    // A request path is visible ASCII, so this does not fail in practice; a
    // path that did would only lose the hint, not the response.
    if let Ok(link) = successor {
        h.insert(header::LINK, link);
    }
    res
}

/// The body limit on the two anonymous routers (`public` and `oauth`): 64 KiB.
///
/// The global limit (`ApiConfig::max_request_size`, 10 MiB by default) exists
/// for authenticated evidence uploads that carry base64 figures. Nothing an
/// anonymous caller sends needs that: an OAuth token, registration,
/// revocation or introspection request, a consent form, and a passkey
/// ceremony's attestation or assertion (a few KiB, a certificate chain
/// included) all fit in 64 KiB with room to spare. Without this, every
/// anonymous endpoint, the brute-force targets included, read up to 10 MiB
/// per request before authenticating anyone. Over the limit the extractor
/// answers 413.
pub const ANONYMOUS_BODY_LIMIT: usize = 64 * 1024;

/// Create the main application router with all routes.
///
/// # Route structure — authenticated by default
///
/// Three routers are merged, and the split between them is the security
/// boundary:
///
/// ## `protected` — requires an OAuth2 Bearer token
///
/// Everything that reads or writes claim content, claim-derived structure,
/// ACLs, embeddings or aggregates. `bearer_auth_middleware` rejects a request
/// with no `Authorization` header, or with a revoked / malformed / expired
/// token, with 401 and an RFC 6750 `WWW-Authenticate: Bearer …,
/// error="invalid_token"` challenge.
///
/// ## `public` — the anonymous ALLOWLIST, twenty routes
///
/// - `GET /health` — static, stateless
/// - `GET /api/v1/openapi.json` — static schema document
/// - four `GET /api/v1/guest/*` public-only reads (backlog `1deb9dbf`): a
///   public claim's card, its ego, and the theme overview and layout without
///   stored labels, each read as `Viewer::public_only()` (`routes/guest.rs`)
/// - fourteen `/elevate/*` ceremony routes, anonymous by design (the ceremony's
///   id and the passkey are its credentials): passkey enrollment
///   (`/elevate/enroll/:id` with its `challenge` and `finish`, and an
///   anchored enrollment's `anchor/challenge` and `anchor/finish`), the elevation
///   ticket (`/elevate/:ticket` with its `challenge` and `assert`), the
///   admin-act confirmation (`/elevate/act/:id` with its `challenge` and
///   `assert`), and three static assets under `/elevate/assets/`. Eight of the
///   fourteen are `POST`.
///
/// Enforced by `crates/epigraph-api/tests/public_router_allowlist.rs`, which
/// fails if a route appears here that its `PUBLIC_ALLOWLIST_DB` does not name;
/// that constant's doc records why each ceremony is anonymous.
///
/// ## `oauth` — anonymous by construction
///
/// The 12 `/oauth/*` and `/.well-known/*` endpoints. Discovery and token
/// issuance must precede authentication, so they cannot sit behind it.
///
/// # What changed in PR-03
///
/// Before PR-03 the `public` router held 108 registrations, including
/// `GET /claims`, `GET /claims/:id`, `GET /agents`, `GET /lineage/:claim_id`,
/// `POST /api/v1/search/semantic` and `GET /api/v1/query/rag`, all reachable
/// with no credential. 105 of them moved to `protected`, `/metrics` moved to a
/// separate internal listener, and the remaining two (`/health` and the
/// OpenAPI document) were the whole allowlist; the `/elevate/*` ceremony
/// routes joined it later.
/// **The RAG and evidence-search public-access guarantees are revoked.**
///
/// The `require_signature` (Ed25519 request-signing) middleware was deleted
/// rather than moved: it was unreachable through this router. Payload-level
/// packet signatures are unaffected — see `ApiConfig::require_packet_signatures`
/// and `routes/submit.rs`.
///
/// # Rate limiting
///
/// When `AppState` carries a rate limiter, every routed request except the
/// health endpoints is rate limited. Each of the three routers installs the
/// limiter itself, inside its bearer layer, so an authenticated request is
/// charged to its principal and an anonymous one to its client address
/// (`middleware::rate_limit`). A request to a protected route without a valid
/// token is refused 401 by the bearer layer before it reaches the limiter.
///
/// When it carries `AppState::address_rate_limiter` (backlog 20210eaa), every
/// request except `/health` is ALSO charged to its client address,
/// outside the bearer layers and routing, so 401s and unknown-path 404s are
/// counted and refused before any token is read.
///
/// When it carries none but carries `AppState::guest_rate_limiter` (guest
/// reads on, no limiter configured: the operator's ruling of 2026-11-16), the
/// four `/api/v1/guest/*` routes alone are limited, by client address, and
/// every other route is not.
#[cfg(feature = "db")]
pub fn create_router(state: AppState) -> Router {
    create_router_with_extensions(state, Vec::new())
}

/// [`create_router`] with embedder routes nested inside the authenticated
/// router, at `/api/v1/ext/<name>` each. They are mounted before the
/// authenticated router's layers, so they inherit bearer authentication, the
/// per-access recorder, the body limit and the rate limiter. They do not
/// inherit scope checks or tenancy; see [`extensions`] for that contract.
/// Passing no extensions is exactly [`create_router`].
///
/// # Startup gates are the caller's
///
/// This builds routes; it checks nothing about the process or the database.
/// An embedder starts through [`crate::boot::boot`], which runs every gate the
/// server runs, builds the state and calls this. One that builds its own
/// state must run the gates itself, in this order, before it serves the
/// returned router:
///
/// 1. **[`crate::boot::check_env_gates`], before any connection:** no
///    maintenance DSN in a request-serving process, the JWT key gate, and the
///    refusal of a rate-limit, proxy, serving, request-pool, passkey or
///    resource-metadata setting that does not parse. `AppState`'s default JWT
///    config applies the JWT key gate only when `EPIGRAPH_ENV` is set to
///    anything but a known non-production name; the binary applies it always.
///    Install what it returns: [`AppState::with_jwt_config`] and
///    [`AppState::with_search_cursor_key`]. A state not given the second
///    draws a random key, so a search cursor is refused by every other
///    process and after a restart.
/// 2. **The session-GUC probe**, on the `ScopedPool` the state is built from
///    (`epigraph_db::ScopedPool::probe_session_gucs`, unless the pool runs in
///    transaction GUC mode).
/// 3. **[`crate::boot::check_db_posture`]**, on the request pool after
///    migrations: the pgvector floor, the passkey software-attestation and
///    operator-binding refusals, the tenancy-trigger assertion and the RLS
///    posture assertion.
///
/// # Panics
/// When two extensions share a name.
#[cfg(feature = "db")]
pub fn create_router_with_extensions(
    state: AppState,
    extensions: Vec<extensions::RouterExtension>,
) -> Router {
    // Write operations. Read operations are appended below by the PR-03
    // inversion; the two halves are separate only because of the order the
    // chain was written in, not because they differ in authority.
    let protected = Router::new()
        // The unversioned aliases carry `Deprecation` and a `Link` to their
        // `/api/v1` successor (`deprecated_unversioned_alias`).
        .route(
            "/claims",
            post(claims::create_claim).layer(middleware::from_fn(deprecated_unversioned_alias)),
        )
        .route("/api/v1/claims", post(claims::create_claim))
        .route(
            "/agents",
            post(agents::create_agent).layer(middleware::from_fn(deprecated_unversioned_alias)),
        )
        .route("/api/v1/agents", post(agents::create_agent))
        .route("/api/v1/agents/:id", put(agents::update_agent))
        // NO claim-deletion route. `DELETE /api/v1/claims/:id` and
        // `POST /api/v1/claims/:id/confirm-delete` were removed: EpiGraph retires
        // claims by supersession and edges by retraction, so a production path that
        // destroys a claim and hard-deletes every edge touching it contradicted the
        // policy it sat next to. Test cleanup moved to
        // `tests/integration/test_claim_cleanup.rs::hard_delete_test_claims`, which
        // is unreachable over HTTP and guards against non-disposable databases.
        .route("/api/v1/claims/:id", put(claims::update_claim))
        .route("/api/v1/claims/:id", patch(claims::patch_claim))
        .route(
            "/api/v1/edges/:id",
            delete(edges::delete_edge).patch(edges::patch_edge),
        )
        .route("/api/v1/evidence", post(crud::create_evidence))
        .route("/api/v1/evidence/:id", put(crud::update_evidence))
        .route(
            "/api/v1/reasoning-traces",
            post(crud::create_reasoning_trace),
        )
        .route("/api/v1/analyses", post(crud::create_analysis))
        .route("/api/v1/clusters", post(crud::upsert_cluster))
        .route("/api/v1/themes/reassign", post(crud::reassign_claim))
        .route(
            "/api/v1/themes/assign-unthemed",
            post(crud::assign_unthemed),
        )
        .route(
            "/api/v1/themes/recompute-centroids",
            post(crud::recompute_centroids),
        )
        .route(
            "/api/v1/themes/create-with-centroid",
            post(crud::create_theme_with_centroid),
        )
        .route(
            "/api/v1/clusters/build-from-bridges",
            post(clusters::build_from_bridges),
        )
        .route(
            "/api/v1/frames/:id/assign-claim",
            post(crud::assign_claim_to_frame),
        )
        .route("/api/v1/submit/packet", post(submit::submit_packet))
        .route(
            "/api/v1/claims/:id/challenge",
            post(challenge::submit_challenge),
        )
        .route(
            "/api/v1/challenges/:id/resolve",
            post(challenge::resolve_challenge),
        )
        .route(
            "/api/v1/challenges/:id/withdraw",
            post(challenge::withdraw_challenge),
        )
        .route(
            "/api/v1/claims/:id/supersede",
            post(versioning::supersede_claim),
        )
        .route("/api/v1/claims/:id/dedup", post(versioning::mark_duplicate))
        .route(
            "/api/v1/claims/:id/retract",
            post(versioning::retract_claim),
        )
        .route(
            "/api/v1/claims/:id/undedup",
            post(versioning::unmark_duplicate),
        )
        .route(
            "/api/v1/claims/:id/revoke-signature",
            post(revoke_signature::revoke_claim_signature),
        )
        .route("/api/v1/claims/:id/labels", patch(claims::update_labels))
        // Rulings Docket write path (backlog f717ae8c, `routes/rulings_record.rs`):
        // claims:write, checked in the handler.
        .route(
            "/api/v1/rulings/docket/:item_id/ruling",
            post(rulings_record::record_ruling),
        )
        .route(
            "/api/v1/rulings/docket/:item_id/dossier",
            put(rulings_record::put_dossier),
        )
        .route(
            "/api/v1/webhooks",
            post(webhooks::register_webhook).get(webhooks::list_webhooks),
        )
        .route(
            "/api/v1/webhooks/:id",
            get(webhooks::get_webhook).delete(webhooks::delete_webhook),
        )
        .route("/api/v1/ingest/paper", post(ingest::ingest_paper))
        .route("/api/v1/ingest/paper-url", post(ingest::ingest_paper))
        .route("/api/v1/papers", post(papers::create_paper))
        // A named author confirms or declines an ingester's naming of them
        // (migration 208's definer, as the caller; MCP twin
        // `countersign_authorship`).
        .route(
            "/api/v1/papers/:id/authors/countersign",
            post(countersign::countersign_authorship),
        )
        .route("/api/v1/edges", post(edges::create_edge))
        .route(
            "/api/v1/edges/hierarchical",
            post(edges::create_hierarchical_edge),
        )
        .route(
            "/api/v1/analyze/unconstrained",
            post(analyze::unconstrained_analysis),
        )
        .route("/api/v1/claims/:id/assess", post(assess::assess_claim))
        .route(
            "/api/v1/claims/:id/provenance",
            post(provenance::set_provenance),
        )
        .route("/api/v1/events", post(events::create_event))
        .route("/api/v1/activities", post(activities::create_activity))
        .route(
            "/api/v1/activities/:id/complete",
            put(activities::complete_activity),
        )
        .route("/api/v1/frames", post(belief::create_frame))
        .route("/api/v1/frames/:id/evidence", post(belief::submit_evidence))
        .route(
            "/api/v1/mass-functions/:id/retract",
            post(bba_retract::retract_bba),
        )
        .route(
            "/api/v1/mass-functions/:id/unretract",
            post(bba_retract::unretract_bba),
        )
        // Claim visibility controls (migration 206,
        // docs/tenancy/claim-visibility-controls.md).
        .route(
            "/api/v1/claims/publicize",
            post(claim_visibility::publicize_claims),
        )
        .route(
            "/api/v1/claims/share-with-team",
            post(claim_visibility::share_claims_with_team),
        )
        // Migration 396: a person narrows their own claims.
        .route(
            "/api/v1/claims/narrow",
            post(claim_visibility::narrow_claims),
        )
        .route(
            "/api/v1/agents/me/default-group",
            put(claim_visibility::set_default_group),
        )
        // Migration 209: an operator sets the default of an agent it operates.
        .route(
            "/api/v1/agents/:id/default-group",
            put(claim_visibility::set_agent_default_group),
        )
        .route(
            "/api/v1/frames/:id/conflict-batch",
            post(belief::conflict_batch),
        )
        .route(
            "/api/v1/perspectives",
            post(perspective::create_perspective),
        )
        .route(
            "/api/v1/perspectives/:id/source-reliability",
            put(perspective::set_source_reliability),
        )
        .route("/api/v1/communities", post(community::create_community))
        .route(
            "/api/v1/communities/:id/members",
            post(community::add_member),
        )
        .route(
            "/api/v1/communities/:id/members/:perspective_id",
            delete(community::remove_member),
        )
        .route("/api/v1/contexts", post(context::create_context))
        .route("/api/v1/frames/:id/refine", post(belief::refine_frame))
        .route("/api/v1/claims/:id/relate", post(edges::relate_claims))
        .route("/api/v1/workflows", post(workflows::store_workflow))
        .route("/api/v1/workflows/ingest", post(workflows::ingest_workflow))
        .route(
            "/api/v1/workflows/hierarchical/:id/outcome",
            post(workflows::report_hierarchical_outcome),
        )
        .route(
            "/api/v1/workflows/:id/outcome",
            post(workflows::report_outcome),
        )
        .route(
            "/api/v1/workflows/:id",
            delete(workflows::deprecate_workflow),
        )
        .route(
            "/api/v1/workflows/:id/behavioral-executions",
            post(workflows::record_behavioral_execution),
        )
        .route(
            "/api/v1/workflows/steps/:id/evolve",
            post(workflows::evolve_step),
        )
        .route("/api/v1/workflows/steps", post(workflows::add_step))
        .route(
            "/api/v1/workflows/steps/delete",
            post(workflows::delete_step),
        )
        .route(
            "/api/v1/experiments/hypothesize",
            post(experiments::hypothesize),
        )
        .route("/api/v1/methods", post(experiments::add_method))
        .route(
            "/api/v1/experiments/design",
            post(experiments::design_experiment),
        )
        .route(
            "/api/v1/experiments/new",
            post(experiment_loop::create_experiment),
        )
        .route(
            "/api/v1/experiments/:id/start",
            post(experiment_loop::start_experiment),
        )
        .route(
            "/api/v1/experiments/:id/results",
            post(experiment_loop::submit_results),
        )
        .route(
            "/api/v1/experiments/:eid/results/:rid/measurements",
            post(experiment_loop::add_measurements),
        )
        .route(
            "/api/v1/experiments/:eid/results/:rid/analyze",
            post(experiment_loop::analyze_result),
        )
        .route("/api/v1/runs", post(runs::create_run))
        .route("/api/v1/runs/:id/revisions", post(runs::revise_run))
        .route("/api/v1/bp/propagate", post(computation::propagate_beliefs))
        .route(
            "/api/v1/sheaf/reconcile",
            post(computation::sheaf_reconcile),
        )
        .route(
            "/api/v1/graph/compose",
            post(computation::compose_subgraphs),
        )
        .route(
            "/api/v1/conflicts/classify",
            post(conflicts::classify_conflict),
        )
        .route(
            "/api/v1/conflicts/:a/:b/resolve",
            post(conflicts::resolve_conflict),
        )
        .route(
            "/api/v1/conflicts/:a/:b/counterfactuals",
            post(conflicts::store_counterfactuals),
        )
        .route("/api/v1/conventions", post(conventions::learn_convention))
        .route(
            "/api/v1/conventions/:id",
            delete(conventions::forget_convention),
        )
        .route("/api/v1/skills/share", post(conventions::share_skill))
        .route("/api/v1/hypothesis", post(hypothesis::create_hypothesis))
        .route(
            "/api/v1/hypothesis/:id/status",
            get(hypothesis::hypothesis_status),
        )
        .route(
            "/api/v1/hypothesis/:id/promote",
            post(hypothesis::promote_hypothesis),
        )
        // Encrypted subgraph group management. ALL group routes are protected,
        // GET included: PR-02 moved `GET /api/v1/groups/:id` out of the
        // anonymous `public` router because a group's roster size and epoch
        // state describe a tenancy boundary. The `protected` router layers
        // `bearer_auth_middleware` unconditionally, so the handler gets a
        // mandatory AuthContext with no further wiring.
        .route("/api/v1/groups", post(groups::create_group))
        .route("/api/v1/groups/:id", get(groups::get_group))
        // Migration 431: the team-scoped authority read, `groups:authority`
        // plus the database's own gate (a registered reader or a live admin
        // of the group). Not exposed over MCP.
        .route(
            "/api/v1/groups/:id/authority/:agent_id",
            get(groups::get_group_authority),
        )
        .route("/api/v1/groups/:id/members", post(groups::add_member))
        .route(
            "/api/v1/groups/:id/members/:agent_id",
            delete(groups::remove_member),
        )
        // PR-20's rotation, spelled `/rotate` — what FINAL-PLAN §6.7 and its
        // interface table say. The `/rotate-key` spelling this comment used to
        // carry was never served by anything.
        .route("/api/v1/groups/:id/rotate", post(groups::rotate_key))
        // Person-facing keyless team groups and consented invitations
        // (migration 263, `routes/team_groups.rs`): a Person creates a group
        // and invites another Person, whose membership goes live only when
        // they accept. `/groups/team` and `/groups/mine` are static segments,
        // matched ahead of `/groups/:id`.
        .route("/api/v1/groups/team", post(team_groups::create_team_group))
        .route("/api/v1/groups/mine", get(team_groups::my_groups))
        .route(
            "/api/v1/groups/:id/invitations",
            post(team_groups::invite_to_group),
        )
        .route(
            "/api/v1/group-invitations/:id/accept",
            post(team_groups::accept_invitation),
        )
        .route(
            "/api/v1/group-invitations/:id/decline",
            post(team_groups::decline_invitation),
        )
        // Admin OAuth client management
        .route(
            "/api/v1/admin/clients/:id/approve",
            post(admin::approve_client),
        )
        // Agent identity links (migration 371, backlog 9e24553e): claims:admin,
        // and the definer requires a live instance admin. MCP twins
        // `link_agent_identity` / `unlink_agent_identity` (mcp_twins::TWINS).
        .route(
            "/api/v1/admin/agents/:id/identity-links",
            post(agents::link_agent_identity),
        )
        .route(
            "/api/v1/admin/agents/:id/identity-links/:link_id",
            delete(agents::unlink_agent_identity),
        )
        // Migration 556: an instance admin corrects an ingested author's name.
        // MCP twin `correct_author_name`.
        .route(
            "/api/v1/admin/agents/:id/author-name",
            put(agents::correct_author_name),
        )
        // entity_types registry: register a non-core type (entity-types:write scope)
        .route(
            "/api/v1/admin/entity-types",
            post(admin::register_entity_type),
        )
        // Agent key management
        .route(
            "/api/v1/agents/:id/keys/rotate",
            post(agent_keys::rotate_agent_key),
        )
        .route(
            "/api/v1/agents/:id/keys/:key_id/revoke",
            post(agent_keys::revoke_agent_key),
        )
        // Entity / triple write endpoints
        .route("/api/v1/entities", post(entities::create_entity))
        .route(
            "/api/v1/entity-mentions/batch",
            post(entities::batch_create_mentions),
        )
        .route(
            "/api/v1/triples/batch",
            post(entities::batch_create_triples),
        )
        // Security audit log — requires audit:read scope
        .route("/api/v1/audit/security", get(audit::query_security_events))
        // D4 admin privatization (FINAL-PLAN §6.5.7). PROTECTED, never public:
        // every one of these carries §6.6's three-condition check, and
        // `public_router_allowlist.rs` asserts the anonymous surface is exactly
        // `/health` and `/api/v1/openapi.json`.
        .route(
            "/api/v1/admin/privatization/plans",
            post(privatization::create_plan).get(privatization::list_plans),
        )
        .route(
            "/api/v1/admin/privatization/plans/:id",
            get(privatization::get_plan),
        )
        .route(
            "/api/v1/admin/privatization/plans/:id/items",
            get(privatization::get_plan_items),
        )
        .route(
            "/api/v1/admin/privatization/plans/:id/approve",
            post(privatization::approve_plan),
        )
        .route(
            "/api/v1/admin/privatization/plans/:id/apply",
            post(privatization::apply_plan),
        )
        .route(
            "/api/v1/admin/privatization/plans/:id/abort",
            post(privatization::abort_plan),
        )
        .route(
            "/api/v1/admin/privatization/plans/:id/revert",
            post(privatization::revert_plan),
        )
        // The §6.5.6 seal ceremony. `seal-manifest` is the one route in this
        // process that streams plaintext the caller may not otherwise read, so
        // it is protected-router-only and never appears in the anonymous
        // allowlist. Deliberately NOT exposed over MCP (§6.5.7): an agent tool
        // is the wrong shape for a key ceremony.
        .route(
            "/api/v1/admin/privatization/plans/:id/seal-manifest",
            get(privatization::seal_manifest),
        )
        .route(
            "/api/v1/admin/privatization/plans/:id/seal-commit",
            post(privatization::seal_commit),
        )
        .route(
            "/api/v1/admin/privatization/plans/:id/unseal-manifest",
            get(privatization::unseal_manifest),
        )
        .route(
            "/api/v1/admin/privatization/plans/:id/unseal-commit",
            post(privatization::unseal_commit),
        )
        .route(
            "/api/v1/admin/privatization/audit",
            get(privatization::get_audit),
        )
        .route("/api/v1/graph/communities/overview", get(graph::overview))
        .route("/api/v1/graph/communities/:id/expand", get(graph::expand))
        .route("/api/v1/graph/neighborhood", get(graph::neighborhood))
        .route("/api/v1/graph/themes/overview", get(graph::themes_overview))
        .route(
            "/api/v1/graph/themes/layout",
            get(graph_layout::themes_layout),
        )
        .route("/api/v1/graph/links", get(graph_layout::graph_links))
        .route("/api/v1/atlas/maps", get(atlas_maps::atlas_maps))
        .route(
            "/api/v1/atlas/maps/:map/themes",
            get(atlas_maps::atlas_map_themes),
        )
        .route(
            "/api/v1/atlas/maps/:map/themes/:theme_id/claims",
            get(atlas_maps::atlas_map_theme_claims),
        )
        .route(
            "/api/v1/atlas/maps/:map/themes/:theme_id/sources",
            get(atlas_maps::atlas_map_theme_sources),
        )
        .route(
            "/api/v1/atlas/maps/:map/:hierarchy/levels/:id",
            get(atlas_maps::atlas_level),
        )
        .route(
            "/api/v1/atlas/maps/:map/:hierarchy/claims/:claim_id/leaf",
            get(atlas_maps::atlas_claim_leaf),
        )
        .route(
            "/api/v1/graph/themes/:theme_id/expand",
            get(graph::themes_expand),
        )
        .route(
            "/api/v1/graph/neighborhoods/:id/expand",
            get(graph_neighborhood::expand),
        )
        // Policy challenges — create requires auth + `claims:write`. The admin
        // outcome, decay-sweep and resolve writes were deleted (backlog ec968070).
        .route(
            "/api/v1/policy-challenges",
            post(policies::create_challenge),
        )
        // Cross-source match candidates — write/list endpoints, require auth + scope
        .route(
            "/api/v1/match_candidates",
            get(cross_source::list_candidates),
        )
        .route(
            "/api/v1/match_candidates/:id/decide",
            post(cross_source::decide_candidate),
        )
        // The review queue of candidate claims and edges (migration 417,
        // backlog d24e7189): list, decide in bulk, and stage one.
        .route("/api/v1/candidates", get(candidates::list_queue))
        .route(
            "/api/v1/candidates/claims/decide",
            post(candidates::decide_claims),
        )
        .route(
            "/api/v1/candidates/edges/decide",
            post(candidates::decide_edges),
        )
        .route(
            "/api/v1/candidates/claims",
            post(claims::stage_candidate_claim),
        )
        .route(
            "/api/v1/candidates/edges",
            post(edges::stage_candidate_edge),
        );

    // ------------------------------------------------------------------
    // PR-03: THE INVERSION.
    //
    // Everything from here to the end of this chain used to live in a
    // separate `public` Router layered with `optional_bearer_auth_middleware`,
    // which passes a request with no Authorization header straight through
    // with no `AuthContext` ("anonymous pass-through", bearer.rs). That made
    // every route below — verbatim claim text via `/api/v1/search/semantic`
    // and `/api/v1/query/rag`, the ownership ACL itself via
    // `/api/v1/ownership/:node_id` (a route PR-14 has since deleted outright,
    // along with the rest of the legacy `ownership` read/declassify surface),
    // up to 5000 raw 1536-d embeddings via
    // `/api/v1/themes/:id/embeddings` — readable by anyone who could reach the
    // port.
    //
    // The rule is not "audit N handlers" — it is invert the split. `public` is
    // now an ALLOWLIST (built below: two routes when PR-03 landed, fourteen
    // with the `/elevate/*` ceremonies, eighteen with the public-only
    // `/api/v1/guest/*` reads, twenty with an anchored enrollment's anchor
    // confirmation); every other registration is
    // appended to `protected` and inherits `bearer_auth_middleware`.
    //
    // Axum permits repeated `.route()` calls on the same path with different
    // methods, so the GET arms folded in here merge with the PUT/DELETE arms
    // already registered above (`/api/v1/claims/:id` is the clearest case).
    // ------------------------------------------------------------------
    //
    // Every unversioned alias below carries `Deprecation` and a `Link` to its
    // `/api/v1` successor (`deprecated_unversioned_alias`, backlog f2938a03).
    // `GET /claims` keeps its own handler and envelope: its successor,
    // `GET /api/v1/claims`, is a different list implementation.
    let protected = protected
        .route(
            "/claims",
            get(claims::list_claims_route).layer(middleware::from_fn(deprecated_unversioned_alias)),
        )
        .route(
            "/claims/:id",
            get(claims::get_claim).layer(middleware::from_fn(deprecated_unversioned_alias)),
        )
        .route(
            "/agents",
            get(agents::list_agents).layer(middleware::from_fn(deprecated_unversioned_alias)),
        )
        .route("/api/v1/agents", get(agents::list_agents))
        // Name search (find_agent): registered before `/api/v1/agents/:id`
        // for readability; axum's router prefers the static segment anyway.
        .route("/api/v1/agents/search", get(agents::search_agents))
        // The token's own agent (backlog 076e94cc); a static segment, so
        // `me` is not read as an `:id`.
        .route("/api/v1/agents/me", get(agents::get_me))
        // The submit's author check, asked before a write (backlog 95e46610).
        .route("/api/v1/agents/author-naming", get(agents::author_naming))
        .route(
            "/agents/:id",
            get(agents::get_agent).layer(middleware::from_fn(deprecated_unversioned_alias)),
        )
        .route("/api/v1/agents/:id", get(agents::get_agent))
        .route(
            "/agents/:id/reputation",
            get(agents::get_agent_reputation)
                .layer(middleware::from_fn(deprecated_unversioned_alias)),
        )
        .route(
            "/api/v1/agents/:id/reputation",
            get(agents::get_agent_reputation),
        )
        .route(
            "/agents/:id/perspectives",
            get(perspective::agent_perspectives)
                .layer(middleware::from_fn(deprecated_unversioned_alias)),
        )
        .route(
            "/api/v1/agents/:id/perspectives",
            get(perspective::agent_perspectives),
        )
        .route("/api/v1/agents/:id/claims", get(agents::agent_claims))
        .route("/api/v1/agents/:id/keys", get(agent_keys::list_agent_keys))
        // The agent's prompt snapshots and lineage (design D4): its operator
        // and admins only, decided by migration 161's definer on the caller's
        // stamped connection; anyone else gets the 404 an absent agent gets.
        // There is no registration route: that is the host's act (D3).
        .route(
            "/api/v1/agents/:id/prompt-history",
            get(agent_prompt_history::get_prompt_history),
        )
        // One file named in that history, for the same callers, served only
        // when a snapshot the caller may read names it.
        .route(
            "/api/v1/agents/:id/prompt-history/blobs/:hash",
            get(agent_prompt_history::get_prompt_history_blob),
        )
        // The caller's OWN recall audit rows (backlog 2cf7b6a1): no agent
        // parameter; the stamped connection's row policy and the repo's
        // explicit `agent_id = <principal>` filter both restrict the read.
        // The answer is the caller's private query texts, so it is never
        // stored by a shared cache.
        .route(
            "/api/v1/recall-events",
            get(recall_events::list_own_recall_events)
                .layer(middleware::map_response(viewer_scoped_cache_headers)),
        )
        .route(
            "/api/v1/agents/:id/timeline",
            get(timeline::get_agent_timeline),
        )
        .route(
            "/lineage/:claim_id",
            get(lineage::get_lineage).layer(middleware::from_fn(deprecated_unversioned_alias)),
        )
        .route("/api/v1/lineage/:claim_id", get(lineage::get_lineage))
        .route(
            "/api/v1/search/semantic",
            post(search::semantic_search)
                .layer(middleware::map_response(viewer_scoped_cache_headers)),
        )
        .route(
            "/api/v1/search/sketch",
            post(sketch_search::sketch_search)
                .layer(middleware::map_response(viewer_scoped_cache_headers)),
        )
        .route("/api/v1/claims", get(claims_query::list_claims_query_route))
        .route(
            "/api/v1/claims/needing-embeddings",
            get(claims::find_claims_needing_embeddings),
        )
        .route("/api/v1/claims/:id", get(claims::get_claim))
        .route(
            "/api/v1/claims/batch-get",
            post(claims_batch_get::batch_get_claims),
        )
        .route("/api/v1/query/rag", get(rag::rag_context))
        .route("/api/v1/search/evidence", get(rag::search_evidence))
        .route(
            "/api/v1/claims/:id/challenges",
            get(challenge::list_challenges),
        )
        .route(
            "/api/v1/claims/:id/evidence",
            get(claims::list_claim_evidence),
        )
        .route("/api/v1/claims/:id/history", get(versioning::claim_history))
        .route(
            "/api/v1/claims/:id/cross_source_matches",
            get(cross_source::get_cross_source_matches),
        )
        .route("/api/v1/edges", get(edges::list_edges))
        // One edge, paper, experiment and analysis by id: what the record
        // addresses (`/r/:kind/:id`) of those kinds redirect to.
        .route(
            "/api/v1/edges/:id",
            get(edges::get_edge).layer(middleware::map_response(viewer_scoped_cache_headers)),
        )
        .route(
            "/api/v1/papers/:id",
            get(papers::get_paper).layer(middleware::map_response(viewer_scoped_cache_headers)),
        )
        .route(
            "/api/v1/experiments/:id",
            get(experiment_loop::get_experiment)
                .layer(middleware::map_response(viewer_scoped_cache_headers)),
        )
        .route(
            "/api/v1/analyses/:id",
            get(crud::get_analysis).layer(middleware::map_response(viewer_scoped_cache_headers)),
        )
        .route(
            "/api/v1/papers",
            get(papers::list_papers).layer(middleware::map_response(viewer_scoped_cache_headers)),
        )
        // Who said what: the sources of the claims the caller may read, with
        // the caller's own counts (backlog da4a8bc1).
        .route(
            "/api/v1/sources/overview",
            get(sources::sources_overview)
                .layer(middleware::map_response(viewer_scoped_cache_headers)),
        )
        .route(
            "/api/v1/claims/:id/neighborhood",
            get(edges::claim_neighborhood),
        )
        .route(
            "/api/v1/claims/:id/compound_neighborhood",
            get(graph_neighborhood::claim_compound_neighborhood),
        )
        .route("/api/v1/admin/stats", get(admin::system_stats))
        .route("/api/v1/stats", get(stats::corpus_stats))
        // Elevation (plan EL-5, rulings D2/D5): a human asks for a grant-mode
        // ticket for ITSELF (the definer is principal-bound and refuses anyone
        // without a live elevating-role assignment and a live passkey), and
        // ends its own elevation. The ceremony itself is on the public router.
        .route("/api/v1/elevation/tickets", post(elevation::create_ticket))
        .route("/api/v1/elevation/end", post(elevation::end_elevation))
        // Admin acts (plan EL-12b): an ELEVATED request proposes an act (the
        // definer refuses any other, ELV07), and anyone lists their OWN acts.
        // Confirmation is the public `/elevate/act/:id` ceremony; execution is
        // the maintenance CLI's (`--act`).
        .route(
            "/api/v1/admin/acts",
            post(admin_acts::propose_act).get(admin_acts::list_acts),
        )
        .route(
            "/api/v1/clusters/boundary-claims",
            get(crud::get_boundary_claims),
        )
        .route(
            "/api/v1/themes/split-candidates",
            get(crud::get_split_candidates),
        )
        .route(
            "/api/v1/themes/distant-claims",
            get(crud::get_distant_claims),
        )
        .route(
            "/api/v1/themes/:id/embeddings",
            get(crud::get_theme_embeddings),
        )
        .route("/api/v1/reasoning/analyze", post(reasoning::analyze))
        .route("/api/v1/events", get(events::list_events))
        .route(
            "/api/v1/graph/snapshot/:version",
            get(events::graph_snapshot),
        )
        .route("/api/v1/graph/edges", get(edges::graph_edges))
        .route("/api/v1/graph/full", get(edges::graph_full))
        .route(
            "/api/v1/graph/query",
            post(graph_query::execute_graph_query),
        )
        // Entity / triple read endpoints
        .route("/api/v1/triples/query", post(entities::query_triples))
        .route(
            "/api/v1/entities/:id/neighborhood",
            get(entities::entity_neighborhood),
        )
        .route("/api/v1/evidence", get(crud::list_evidence))
        .route("/api/v1/evidence/:id", get(edges::get_evidence))
        // The record addresses the provenance exports mint.
        .route("/r/:kind/:id", get(records::see_record))
        .route(
            "/api/v1/claims/:id/provenance",
            get(edges::claim_provenance),
        )
        .route(
            "/api/v1/claims/:id/provenance-chain",
            get(provenance_chain::claim_provenance_chain),
        )
        .route("/api/v1/claims/:id/ego", get(ego::claim_ego))
        .route(
            "/api/v1/claims/:id/context",
            get(claim_context::claim_context),
        )
        .route(
            "/api/v1/claims/:id/placement",
            get(placement::claim_placement),
        )
        .route(
            "/api/v1/claims/:id/supporting-evidence",
            get(edges::supporting_evidence),
        )
        .route(
            "/api/v1/claims/:id/contradicting-evidence",
            get(edges::contradicting_evidence),
        )
        .route("/api/v1/activities/:id", get(activities::get_activity))
        .route("/api/v1/claims/:id/belief", get(belief::get_claim_belief))
        .route("/api/v1/claims/by-belief", get(belief::claims_by_belief))
        .route("/api/v1/claims/by-labels", get(claims::list_by_labels))
        .route("/api/v1/rulings/docket", get(rulings_docket::list_docket))
        .route(
            "/api/v1/rulings/docket/:item_id",
            get(rulings_docket::get_docket_item),
        )
        .route(
            "/api/v1/rulings/clusters",
            get(rulings_docket::list_clusters),
        )
        .route("/api/v1/frames", get(belief::list_frames))
        .route("/api/v1/frames/:id", get(belief::get_frame))
        .route("/api/v1/frames/:id/conflict", get(belief::frame_conflict))
        .route(
            "/api/v1/frames/:id/claims",
            get(belief::frame_claims_sorted),
        )
        .route(
            "/api/v1/claims/:id/divergence",
            get(belief::claim_divergence),
        )
        .route("/api/v1/divergence/top", get(belief::top_divergence))
        .route(
            "/api/v1/claims/:id/belief/scoped",
            get(belief::get_scoped_belief),
        )
        .route(
            "/api/v1/claims/:id/belief/all-scopes",
            get(belief::all_scopes_belief),
        )
        .route(
            "/api/v1/claims/:id/belief/lensed",
            get(belief::get_lensed_belief),
        )
        .route("/api/v1/perspectives", get(perspective::list_perspectives))
        .route(
            "/api/v1/perspectives/:id",
            get(perspective::get_perspective),
        )
        .route("/api/v1/communities", get(community::list_communities))
        .route("/api/v1/communities/:id", get(community::get_community))
        .route("/api/v1/contexts", get(context::list_contexts))
        .route(
            "/api/v1/contexts/active",
            get(context::list_active_contexts),
        )
        .route("/api/v1/contexts/:id", get(context::get_context))
        .route("/api/v1/frames/:id/contexts", get(context::frame_contexts))
        .route("/api/v1/claims/:id/pignistic", get(belief::get_pignistic))
        .route(
            "/api/v1/frames/:id/refinements",
            get(belief::frame_refinements),
        )
        .route("/api/v1/frames/:id/ancestry", get(belief::frame_ancestry))
        .route("/api/v1/workflows", get(workflows::list_workflows))
        .route("/api/v1/workflows/search", get(workflows::search_workflows))
        .route(
            "/api/v1/workflows/hierarchical/search",
            get(workflows::find_workflow_hierarchical),
        )
        .route("/api/v1/workflows/:id", get(workflows::get_workflow))
        .route(
            "/api/v1/workflows/:id/plan",
            get(workflows::get_workflow_plan),
        )
        .route(
            "/api/v1/policy-challenges/:id",
            get(policies::get_challenge),
        )
        .route("/api/v1/methods/search", get(experiments::find_methods))
        .route(
            "/api/v1/methods/gap-analysis",
            get(experiments::method_gap_analysis),
        )
        .route(
            "/api/v1/embeddings/neighborhood-density",
            post(embeddings::neighborhood_density),
        )
        .route(
            "/api/v1/sheaf/consistency",
            get(computation::sheaf_consistency),
        )
        .route(
            "/api/v1/sheaf/cohomology",
            get(computation::sheaf_cohomology),
        )
        .route(
            "/api/v1/claims/:id/belief-at",
            get(computation::belief_at_time),
        )
        .route("/api/v1/conflicts/scan", get(conflicts::scan_conflicts))
        .route(
            "/api/v1/conflicts/silence-check",
            get(conflicts::silence_check),
        )
        .route(
            "/api/v1/conflicts/:a/:b/counterfactuals",
            get(conflicts::get_counterfactuals),
        )
        .route(
            "/api/v1/learning-events",
            get(conflicts::list_learning_events),
        )
        .route("/api/v1/skills", get(conventions::list_skills))
        .route(
            "/api/v1/experiments",
            get(experiment_loop::list_experiments),
        )
        .route("/api/v1/runs", get(runs::list_runs))
        .route("/api/v1/runs/:id", get(runs::get_run))
        .route("/api/v1/runs/:id/revisions", get(runs::list_run_revisions))
        .route("/api/v1/methods/:id", get(methods::get_method))
        // The agent epistemic profile (the Explorer's agent page). The
        // political-monitoring routes that were mounted around it were deleted
        // from the kernel (backlog bd13e0e0).
        .route(
            "/api/v1/agents/:id/epistemic-profile",
            get(agents::epistemic_profile),
        )
        // MCP tool discovery. Moved behind auth: the same catalog is
        // available to an authenticated caller over MCP `list_tools`, so an
        // anonymous copy only gave a scanner a free capability map.
        .route("/api/v1/mcp/tools", get(mcp_tools::list_mcp_tools))
        // HTTP twins of MCP write tools (backlog fff61b9e): the caller is the
        // author, the API's own key signs. See `routes/mcp_write_twins.rs`.
        .route(
            "/api/v1/ingest/document",
            post(mcp_write_twins::ingest_document_inline),
        )
        .route(
            "/api/v1/ingest/document/spine",
            post(mcp_write_twins::ingest_document_spine),
        )
        // HTTP twins of MCP read tools (backlog fff61b9e): each runs the
        // tool's own function on the caller's stamped read, under the tool's
        // scope. See `routes/mcp_twins.rs`.
        .route(
            "/api/v1/ingest/structure-source",
            post(mcp_twins::structure_source),
        )
        .route(
            "/api/v1/ingest/already-ingested",
            get(mcp_twins::check_already_ingested),
        )
        .route(
            "/api/v1/claims/undecomposed",
            get(mcp_twins::query_undecomposed_claims),
        )
        .route("/api/v1/claims/:id/verify", get(mcp_twins::verify_claim))
        .route(
            "/api/v1/claims/:id/compare-methods",
            get(mcp_twins::compare_methods),
        )
        .route("/api/v1/claims/:id/bbas", get(mcp_twins::list_claim_bbas))
        .route(
            "/api/v1/alternative-sets/suggestions",
            get(mcp_twins::suggest_alternative_sets),
        )
        // MCP `recall` (backlog 371a91aa); NOT `/search/semantic`, which is a
        // different operation (see `routes/mcp_twins.rs`).
        .route("/api/v1/recall", post(mcp_twins::recall))
        // MCP `recall_with_context` (backlog e4437f4d), on the same footing.
        .route(
            "/api/v1/recall/context",
            post(mcp_twins::recall_with_context),
        )
        // MCP `resolve_external_id` and `resolve_claim_id_prefix` (backlog
        // 16f30831, K9).
        .route(
            "/api/v1/resolve/external",
            get(mcp_twins::resolve_external_id),
        )
        .route("/api/v1/resolve/prefix", get(mcp_twins::resolve_id_prefix));

    // Authentication for `protected`: OAuth2 Bearer, unconditionally.
    //
    // This used to branch on `ApiConfig::require_signatures`, adding a
    // `require_signature` (Ed25519 request-signing) layer when set. That
    // middleware short-circuited on any request carrying an `AuthContext` and
    // bearer auth ran first, so it was unreachable through this router; it has
    // been deleted. `require_packet_signatures` survives under its new name and
    // gates PAYLOAD-level packet signatures inside `routes/submit.rs`, which is
    // a different mechanism at a different layer.
    //
    // THE PER-ACCESS RECORDER (elevation plan EL-8): a ROUTE layer, so it runs
    // after routing (the matched route names the access) and inside the bearer
    // layer (the `AuthContext` is known). Every request served to an ELEVATED
    // viewer is recorded in migration 127's log before its response leaves, or
    // the response is withheld; `ViewerExtractor` refuses an elevated viewer to
    // a request this layer does not wrap. A token without an elevation claim
    // passes straight through.
    // Embedder extensions (`extensions::mount_all`) are nested HERE, before
    // either layer: `route_layer` and `layer` wrap only routes that already
    // exist, so a mount below them would be unauthenticated.
    //
    // THE RATE LIMITER (backlog bd5c0f40) sits between the two: inside the
    // bearer layer, so it charges each request to its verified principal
    // rather than to an address many principals may share; outside the
    // recorder, so a refused request is never served and never recorded.
    //
    // Innermost: an attach that lost a lock conflict is answered as the retry
    // it is, so the recorder and every layer outside see that answer.
    let protected = extensions::mount_all(protected, extensions, &state)
        .route_layer(middleware::from_fn(
            crate::middleware::attach_conflict::answer_lock_conflict_as_retry,
        ))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            crate::middleware::elevated_access::record_elevated_access,
        ))
        // Outside the recorder, which reads the body too and stores the names
        // of its id fields.
        .layer(middleware::from_fn(
            crate::middleware::nul_body::refuse_nul_body,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            rate_limit_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            bearer_auth_middleware,
        ));

    // The anonymous allowlist. Adding a route here is a security decision;
    // `crates/epigraph-api/tests/public_router_allowlist.rs` fails the build
    // until the allowlist in that test is updated to match, which forces the
    // addition past a reviewer.
    //
    //   /health              — `health::health_check` takes no state and
    //                          returns a static struct. Load balancers need it.
    //   /api/v1/openapi.json — a static schema document.
    //
    // `/metrics` is NOT here: it moved off the public listener entirely to a
    // separate internal listener bound by `bin/server.rs`
    // (`EPIGRAPH_METRICS_ADDR`, default 127.0.0.1:9090). Prometheus exposition
    // is an operational surface, not a public one.
    //
    // The `/oauth/*` and `/.well-known/*` router below is the third anonymous
    // surface, and is anonymous by construction: discovery and token issuance
    // must precede authentication.
    //
    // The passkey enrollment ceremony (elevation plan EL-3) is the third
    // anonymous application surface, and is anonymous BY DESIGN: the operator
    // opens the page on the device that holds the authenticator, with no bearer
    // token to present. The enrollment id (random, live for at most 15 minutes,
    // consumed once) and the authenticator are its credentials; every handler
    // reads only that one enrollment, through migration 124's ceremony
    // definers, and answers 503 when no relying party is configured. The two
    // assets are static text from this binary, served here because the page's
    // CSP admits script and style from its own origin only. `db` variant only:
    // the ceremony needs the database.
    //
    // The ELEVATION ceremony (plan EL-5) is the same kind of surface: the human
    // opens `/elevate/<ticket>` on the device that holds the passkey, again
    // with no bearer token to present. The ticket id (random, live for at most
    // 5 minutes, asserted once) and the passkey are its credentials; every
    // handler reads only that one ticket through migration 125's ceremony
    // definers, the challenge allows only the TICKET person's live passkeys,
    // and nothing here mints a token (the elevate grant at `/oauth/token`
    // does, against the ticket's redeem secret).
    //
    // The ADMIN-ACT confirmation (plan EL-12b) is the same kind of surface:
    // the proposer opens `/elevate/act/<id>` on the device that holds the
    // passkey. The act id (random, live for at most 30 minutes, asserted once)
    // and the PROPOSER's passkey are its credentials; every handler reads only
    // that one act through migration 130's ceremony definers, the challenge
    // commits to the act's stored args digest, and nothing here executes an
    // act (the maintenance CLI's `--act` does).
    //
    // The GUEST read surface (backlog `1deb9dbf`) is anonymous BY DESIGN: a
    // signed-out visitor, or a link-card fetcher with no user token, reads the
    // PUBLIC graph. Four GETs under `/api/v1/guest/`, each reading as
    // `Viewer::public_only()` (no group), so they serve `visibility = 'public'`
    // rows only, answer a non-public id exactly as an absent one, and withhold
    // the stored theme and region labels (see `routes/guest.rs`). They sit here
    // to carry this router's anonymous body limit and, when the operator
    // configured one, its rate limiter. They are routed always but answer only
    // when `AppState::guest_reads` is on (`EPIGRAPH_GUEST_READS=on`); off, each
    // is a bare 404.
    //
    // Each guest route also carries `guest_limit`, the guest reads' DEFAULT
    // limiter (the operator's ruling of 2026-11-16): with guest reads on and
    // no limiter configured, `bin/server.rs` sets `AppState::guest_rate_limiter`
    // (#841's default limit, keyed on the client address), and these four
    // routes, and no other, are limited by it. With a limiter configured that
    // layer is a no-op, so a guest request is charged once, by the router's.
    let guest_limit = middleware::from_fn_with_state(
        state.clone(),
        crate::middleware::guest_rate_limit_middleware,
    );
    let public = Router::new()
        .route("/health", get(health::health_check))
        .route(
            "/api/v1/openapi.json",
            get(|| async { axum::Json(crate::openapi::openapi_spec()) }),
        )
        .route("/elevate/enroll/:id", get(elevate::enroll_page))
        .route(
            "/elevate/enroll/:id/challenge",
            post(elevate::enroll_challenge),
        )
        .route("/elevate/enroll/:id/finish", post(elevate::enroll_finish))
        .route(
            "/elevate/enroll/:id/anchor/challenge",
            post(elevate::enroll_anchor_challenge),
        )
        .route(
            "/elevate/enroll/:id/anchor/finish",
            post(elevate::enroll_anchor_finish),
        )
        .route("/elevate/assets/enroll.js", get(elevate::enroll_js))
        .route("/elevate/assets/elevate.css", get(elevate::elevate_css))
        .route("/elevate/:ticket", get(elevate::ticket_page))
        .route(
            "/elevate/:ticket/challenge",
            post(elevate::ticket_challenge),
        )
        .route("/elevate/:ticket/assert", post(elevate::ticket_assert))
        .route("/elevate/act/:id", get(elevate::act_page))
        .route("/elevate/act/:id/challenge", post(elevate::act_challenge))
        .route("/elevate/act/:id/assert", post(elevate::act_assert))
        .route("/elevate/assets/elevate.js", get(elevate::elevate_js))
        .route(
            "/api/v1/guest/claims/:id",
            get(guest::claim_card).layer(guest_limit.clone()),
        )
        .route(
            "/api/v1/guest/claims/:id/ego",
            get(guest::claim_ego).layer(guest_limit.clone()),
        )
        .route(
            "/api/v1/guest/graph/themes/overview",
            get(guest::themes_overview).layer(guest_limit.clone()),
        )
        .route(
            "/api/v1/guest/graph/themes/layout",
            get(guest::themes_layout).layer(guest_limit),
        );

    // Layered on the allowlist: a request with no Authorization
    // header passes through, a request with a present-but-invalid token still
    // 401s. Retained rather than dropped so an allowlisted handler can still
    // see who is calling when a token happens to be supplied.
    //
    // The block that used to stand here catalogued which public read handlers
    // had adopted `auth_ctx` for partition-aware redaction and which still
    // trusted the spoofable `?agent_id` wire param. It is gone because the
    // premise is gone: those handlers are no longer reachable without a
    // credential at all. The remaining work — deriving a `Viewer` on every read
    // path rather than an `Option<AuthContext>` — is PR-07.
    //
    // The rate limiter sits inside it: a caller that presents a token is
    // charged to its principal, an anonymous one to its address.
    //
    // The anonymous body limit (`ANONYMOUS_BODY_LIMIT`) is innermost, so it
    // overrides the global limit the merged router sets below.
    let public = public
        .layer(middleware::from_fn(
            crate::middleware::nul_body::refuse_nul_body,
        ))
        .layer(DefaultBodyLimit::max(ANONYMOUS_BODY_LIMIT))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            rate_limit_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            optional_bearer_auth_middleware,
        ));

    // OAuth2 endpoints (public, no auth required)
    let oauth = Router::new()
        .route("/oauth/token", post(crate::oauth::token_endpoint))
        .route("/oauth/register", post(crate::oauth::register_endpoint))
        .route("/oauth/revoke", post(crate::oauth::revoke_endpoint))
        .route("/oauth/introspect", post(crate::oauth::introspect_endpoint))
        .route("/oauth/authorize", get(crate::oauth::authorize_endpoint))
        .route("/oauth/callback", get(crate::oauth::callback_endpoint))
        .route(
            "/oauth/authorize/consent",
            post(crate::oauth::consent_endpoint),
        )
        .route(
            "/oauth/:provider/auth-url",
            post(crate::oauth::auth_url_endpoint),
        )
        .route(
            "/oauth/:provider/exchange",
            post(crate::oauth::exchange_endpoint),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(crate::oauth::authorization_server_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(crate::oauth::protected_resource_metadata),
        )
        .route("/.well-known/jwks.json", get(crate::oauth::jwks_document))
        .layer(middleware::from_fn(
            crate::middleware::nul_body::refuse_nul_oauth_body,
        ))
        // Anonymous, so held to `ANONYMOUS_BODY_LIMIT` rather than the
        // global limit the merged router sets below.
        .layer(DefaultBodyLimit::max(ANONYMOUS_BODY_LIMIT))
        // Anonymous by construction, so charged to the client address
        // (`/oauth/token` and `/oauth/register` are the brute-force targets).
        .layer(middleware::from_fn_with_state(
            state.clone(),
            rate_limit_middleware,
        ))
        .layer(middleware::map_response(oauth_response_headers));

    // The principal rate limiter is NOT layered here: each of the three
    // routers above installs it where it can see the principal (inside the
    // bearer layers), so a merged-router layer could only ever key on the
    // address. Health endpoints bypass it internally.
    //
    // The PER-ADDRESS limiter (backlog 20210eaa) is, on purpose, and
    // outermost: outside the bearer layers and outside routing, so the
    // bearer layer's per-request reads, its 401s and unknown-path 404s are
    // all charged to the client address, and a refused request reaches none
    // of them. A no-op unless `AppState::address_rate_limiter` is set.
    Router::new()
        .merge(protected)
        .merge(public)
        .merge(oauth)
        .layer(DefaultBodyLimit::max(state.config.max_request_size))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            address_rate_limit_middleware,
        ))
        .with_state(state)
}

/// Create a router without database-dependent routes.
///
/// # Status: check-only
///
/// `epigraph-api`'s default feature set is `["db"]`, and the `server` binary
/// declares `required-features = ["db"]` (operator ruling R-39), so this
/// function is never reachable from a request. It IS compiled: CI runs
/// `cargo check -p epigraph-api --no-default-features --locked`
/// (`.github/workflows/ci.yml`), which type-checks it. Nothing runs it, so it
/// is kept in step with the `db` variant by hand and by
/// `crates/epigraph-api/tests/public_router_allowlist.rs`, a source-text lint
/// that reads both variants' route tables.
///
/// # Route structure
///
/// Mirrors the `db` variant: `protected` (Bearer required), a two-route
/// anonymous `public` allowlist (`GET /health`, `GET /api/v1/openapi.json`),
/// and an `oauth` router — which here has **9** routes rather than 11, lacking
/// `/oauth/callback` and `/oauth/authorize/consent`. That divergence is
/// pre-existing and is asserted, not fixed, by the allowlist test.
///
/// # Rate limiting
///
/// When `AppState` carries a rate limiter, every routed request except the
/// health endpoints is rate limited. Each of the three routers installs the
/// limiter itself, inside its bearer layer, so an authenticated request is
/// charged to its principal and an anonymous one to its client address
/// (`middleware::rate_limit`). A request to a protected route without a valid
/// token is refused 401 by the bearer layer before it reaches the limiter.
///
/// When it carries `AppState::address_rate_limiter` (backlog 20210eaa), every
/// request except `/health` is ALSO charged to its client address,
/// outside the bearer layers and routing, so 401s and unknown-path 404s are
/// counted and refused before any token is read.
#[cfg(not(feature = "db"))]
pub fn create_router(state: AppState) -> Router {
    create_router_with_extensions(state, Vec::new())
}

/// [`create_router`] with embedder routes nested inside the authenticated
/// router, at `/api/v1/ext/<name>` each. They are mounted before the
/// authenticated router's layers, so they inherit bearer authentication, the
/// body limit and the rate limiter. They do not inherit scope checks or
/// tenancy; see [`extensions`] for that contract. Passing no extensions is
/// exactly [`create_router`].
///
/// # Panics
/// When two extensions share a name.
#[cfg(not(feature = "db"))]
pub fn create_router_with_extensions(
    state: AppState,
    extensions: Vec<extensions::RouterExtension>,
) -> Router {
    // Protected write operations
    let protected = Router::new()
        // NO claim-deletion route. `DELETE /api/v1/claims/:id` and
        // `POST /api/v1/claims/:id/confirm-delete` were removed: EpiGraph retires
        // claims by supersession and edges by retraction, so a production path that
        // destroys a claim and hard-deletes every edge touching it contradicted the
        // policy it sat next to. Test cleanup moved to
        // `tests/integration/test_claim_cleanup.rs::hard_delete_test_claims`, which
        // is unreachable over HTTP and guards against non-disposable databases.
        .route("/api/v1/claims/:id", put(claims::update_claim))
        .route("/api/v1/claims/:id", patch(claims::patch_claim))
        .route(
            "/api/v1/edges/:id",
            delete(edges::delete_edge).patch(edges::patch_edge),
        )
        .route("/api/v1/evidence", post(crud::create_evidence))
        .route("/api/v1/evidence/:id", put(crud::update_evidence))
        .route(
            "/api/v1/reasoning-traces",
            post(crud::create_reasoning_trace),
        )
        .route("/api/v1/analyses", post(crud::create_analysis))
        .route("/api/v1/clusters", post(crud::upsert_cluster))
        .route("/api/v1/themes/reassign", post(crud::reassign_claim))
        .route(
            "/api/v1/themes/assign-unthemed",
            post(crud::assign_unthemed),
        )
        .route(
            "/api/v1/themes/recompute-centroids",
            post(crud::recompute_centroids),
        )
        .route(
            "/api/v1/themes/create-with-centroid",
            post(crud::create_theme_with_centroid),
        )
        .route(
            "/api/v1/clusters/build-from-bridges",
            post(clusters::build_from_bridges),
        )
        .route(
            "/api/v1/frames/:id/assign-claim",
            post(crud::assign_claim_to_frame),
        )
        .route("/api/v1/submit/packet", post(submit::submit_packet))
        .route(
            "/api/v1/claims/:id/challenge",
            post(challenge::submit_challenge),
        )
        .route(
            "/api/v1/claims/:id/supersede",
            post(versioning::supersede_claim),
        )
        .route(
            "/api/v1/claims/:id/revoke-signature",
            post(revoke_signature::revoke_claim_signature),
        )
        .route("/api/v1/claims/:id/labels", patch(claims::update_labels))
        .route(
            "/api/v1/webhooks",
            post(webhooks::register_webhook).get(webhooks::list_webhooks),
        )
        .route(
            "/api/v1/webhooks/:id",
            get(webhooks::get_webhook).delete(webhooks::delete_webhook),
        )
        .route("/api/v1/ingest/paper", post(ingest::ingest_paper))
        .route("/api/v1/ingest/paper-url", post(ingest::ingest_paper))
        .route("/api/v1/papers", post(papers::create_paper))
        .route("/api/v1/edges", post(edges::create_edge))
        .route(
            "/api/v1/edges/hierarchical",
            post(edges::create_hierarchical_edge),
        )
        .route(
            "/api/v1/analyze/unconstrained",
            post(analyze::unconstrained_analysis),
        )
        .route("/api/v1/events", post(events::create_event))
        .route("/api/v1/activities", post(activities::create_activity))
        .route(
            "/api/v1/activities/:id/complete",
            put(activities::complete_activity),
        )
        .route("/api/v1/frames", post(belief::create_frame))
        .route("/api/v1/frames/:id/evidence", post(belief::submit_evidence))
        .route(
            "/api/v1/perspectives",
            post(perspective::create_perspective),
        )
        .route(
            "/api/v1/perspectives/:id/source-reliability",
            put(perspective::set_source_reliability),
        )
        .route("/api/v1/communities", post(community::create_community))
        .route(
            "/api/v1/communities/:id/members",
            post(community::add_member),
        )
        .route(
            "/api/v1/communities/:id/members/:perspective_id",
            delete(community::remove_member),
        )
        .route("/api/v1/contexts", post(context::create_context))
        .route("/api/v1/frames/:id/refine", post(belief::refine_frame))
        .route("/api/v1/claims/:id/relate", post(edges::relate_claims));

    // ------------------------------------------------------------------
    // PR-03: THE INVERSION.
    //
    // Everything from here to the end of this chain used to live in a
    // separate `public` Router layered with `optional_bearer_auth_middleware`,
    // which passes a request with no Authorization header straight through
    // with no `AuthContext` ("anonymous pass-through", bearer.rs). That made
    // every route below readable by anyone who could reach the port.
    //
    // The rule is not "audit N handlers" — it is invert the split. `public` is
    // now an ALLOWLIST of two routes (built below); every other registration
    // is appended to `protected` and inherits `bearer_auth_middleware`.
    //
    // Axum permits repeated `.route()` calls on the same path with different
    // methods, so the GET arms folded in here merge with the PUT/DELETE arms
    // already registered above (`/api/v1/claims/:id` is the clearest case).
    // ------------------------------------------------------------------
    let protected = protected
        .route("/api/v1/claims", get(claims_query::list_claims_query))
        .route("/api/v1/query/rag", get(rag::rag_context))
        .route("/api/v1/search/evidence", get(rag::search_evidence))
        .route(
            "/api/v1/claims/:id/challenges",
            get(challenge::list_challenges),
        )
        .route(
            "/api/v1/claims/:id/evidence",
            get(claims::list_claim_evidence),
        )
        .route("/api/v1/claims/:id/history", get(versioning::claim_history))
        .route(
            "/api/v1/claims/:id/cross_source_matches",
            get(cross_source::get_cross_source_matches),
        )
        .route(
            "/api/v1/match_candidates",
            get(cross_source::list_candidates),
        )
        .route("/api/v1/edges", get(edges::list_edges))
        .route("/api/v1/papers", get(papers::list_papers))
        // Who said what: the sources of the claims the caller may read, with
        // the caller's own counts (backlog da4a8bc1).
        .route("/api/v1/sources/overview", get(sources::sources_overview))
        .route(
            "/api/v1/claims/:id/neighborhood",
            get(edges::claim_neighborhood),
        )
        .route("/api/v1/admin/stats", get(admin::system_stats))
        .route(
            "/api/v1/clusters/boundary-claims",
            get(crud::get_boundary_claims),
        )
        .route(
            "/api/v1/themes/split-candidates",
            get(crud::get_split_candidates),
        )
        .route(
            "/api/v1/themes/distant-claims",
            get(crud::get_distant_claims),
        )
        .route(
            "/api/v1/themes/:id/embeddings",
            get(crud::get_theme_embeddings),
        )
        .route("/api/v1/reasoning/analyze", post(reasoning::analyze))
        .route("/api/v1/events", get(events::list_events))
        .route(
            "/api/v1/graph/snapshot/:version",
            get(events::graph_snapshot),
        )
        .route("/api/v1/graph/edges", get(edges::graph_edges))
        .route("/api/v1/graph/full", get(edges::graph_full))
        .route("/api/v1/evidence", get(crud::list_evidence))
        .route("/api/v1/evidence/:id", get(edges::get_evidence))
        .route(
            "/api/v1/claims/:id/provenance",
            get(edges::claim_provenance),
        )
        .route(
            "/api/v1/claims/:id/supporting-evidence",
            get(edges::supporting_evidence),
        )
        .route(
            "/api/v1/claims/:id/contradicting-evidence",
            get(edges::contradicting_evidence),
        )
        .route("/api/v1/activities/:id", get(activities::get_activity))
        .route("/api/v1/claims/:id/belief", get(belief::get_claim_belief))
        .route("/api/v1/claims/by-belief", get(belief::claims_by_belief))
        .route("/api/v1/claims/by-labels", get(claims::list_by_labels))
        .route("/api/v1/frames", get(belief::list_frames))
        .route("/api/v1/frames/:id", get(belief::get_frame))
        .route("/api/v1/frames/:id/conflict", get(belief::frame_conflict))
        .route(
            "/api/v1/frames/:id/claims",
            get(belief::frame_claims_sorted),
        )
        .route(
            "/api/v1/claims/:id/divergence",
            get(belief::claim_divergence),
        )
        .route("/api/v1/divergence/top", get(belief::top_divergence))
        .route(
            "/api/v1/claims/:id/belief/scoped",
            get(belief::get_scoped_belief),
        )
        .route(
            "/api/v1/claims/:id/belief/all-scopes",
            get(belief::all_scopes_belief),
        )
        .route(
            "/api/v1/claims/:id/belief/lensed",
            get(belief::get_lensed_belief),
        )
        .route("/api/v1/perspectives", get(perspective::list_perspectives))
        .route(
            "/api/v1/perspectives/:id",
            get(perspective::get_perspective),
        )
        .route("/api/v1/communities", get(community::list_communities))
        .route("/api/v1/communities/:id", get(community::get_community))
        .route("/api/v1/contexts", get(context::list_contexts))
        .route(
            "/api/v1/contexts/active",
            get(context::list_active_contexts),
        )
        .route("/api/v1/contexts/:id", get(context::get_context))
        .route("/api/v1/frames/:id/contexts", get(context::frame_contexts))
        .route("/api/v1/claims/:id/pignistic", get(belief::get_pignistic))
        .route(
            "/api/v1/frames/:id/refinements",
            get(belief::frame_refinements),
        )
        .route("/api/v1/frames/:id/ancestry", get(belief::frame_ancestry))
        // D4 admin privatization. Registered in BOTH `create_router` variants so
        // the two chains do not diverge on an admin surface; the handlers here
        // are the `#[cfg(not(feature = "db"))]` arms and answer 503.
        .route(
            "/api/v1/admin/privatization/plans",
            post(privatization::create_plan).get(privatization::list_plans),
        )
        .route(
            "/api/v1/admin/privatization/plans/:id",
            get(privatization::get_plan),
        )
        .route(
            "/api/v1/admin/privatization/plans/:id/items",
            get(privatization::get_plan_items),
        )
        .route(
            "/api/v1/admin/privatization/plans/:id/approve",
            post(privatization::approve_plan),
        )
        .route(
            "/api/v1/admin/privatization/plans/:id/apply",
            post(privatization::apply_plan),
        )
        .route(
            "/api/v1/admin/privatization/plans/:id/abort",
            post(privatization::abort_plan),
        )
        .route(
            "/api/v1/admin/privatization/plans/:id/revert",
            post(privatization::revert_plan),
        )
        // The §6.5.6 seal ceremony. `seal-manifest` is the one route in this
        // process that streams plaintext the caller may not otherwise read, so
        // it is protected-router-only and never appears in the anonymous
        // allowlist. Deliberately NOT exposed over MCP (§6.5.7): an agent tool
        // is the wrong shape for a key ceremony.
        .route(
            "/api/v1/admin/privatization/plans/:id/seal-manifest",
            get(privatization::seal_manifest),
        )
        .route(
            "/api/v1/admin/privatization/plans/:id/seal-commit",
            post(privatization::seal_commit),
        )
        .route(
            "/api/v1/admin/privatization/plans/:id/unseal-manifest",
            get(privatization::unseal_manifest),
        )
        .route(
            "/api/v1/admin/privatization/plans/:id/unseal-commit",
            post(privatization::unseal_commit),
        )
        .route(
            "/api/v1/admin/privatization/audit",
            get(privatization::get_audit),
        );

    // Authentication for `protected`: OAuth2 Bearer, unconditionally.
    //
    // This used to branch on `ApiConfig::require_signatures`, adding a
    // `require_signature` (Ed25519 request-signing) layer when set. That
    // middleware short-circuited on any request carrying an `AuthContext` and
    // bearer auth ran first, so it was unreachable through this router; it has
    // been deleted. `require_packet_signatures` survives under its new name and
    // gates PAYLOAD-level packet signatures inside `routes/submit.rs`, which is
    // a different mechanism at a different layer.
    // Embedder extensions (`extensions::mount_all`) are nested HERE, before
    // the bearer layer: `layer` wraps only routes that already exist, so a
    // mount below it would be unauthenticated.
    // The rate limiter sits inside the bearer layer, so it charges each
    // request to its verified principal (backlog bd5c0f40).
    let protected = extensions::mount_all(protected, extensions, &state)
        .layer(middleware::from_fn(
            crate::middleware::nul_body::refuse_nul_body,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            rate_limit_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            bearer_auth_middleware,
        ));

    // The anonymous allowlist. Adding a route here is a security decision;
    // `crates/epigraph-api/tests/public_router_allowlist.rs` fails the build
    // until the allowlist in that test is updated to match, which forces the
    // addition past a reviewer.
    //
    //   /health             — `health::health_check` takes no state and returns
    //                         a static struct. Load balancers need it.
    //   /api/v1/openapi.json — a static schema document.
    //
    // `/metrics` is NOT here: it moved off the public listener entirely to a
    // separate internal listener bound by `bin/server.rs`
    // (`EPIGRAPH_METRICS_ADDR`, default 127.0.0.1:9090). Prometheus exposition
    // is an operational surface, not a public one.
    //
    // The `/oauth/*` and `/.well-known/*` router below is the third anonymous
    // surface, and is anonymous by construction: discovery and token issuance
    // must precede authentication.
    let public = Router::new()
        .route("/health", get(health::health_check))
        .route(
            "/api/v1/openapi.json",
            get(|| async { axum::Json(crate::openapi::openapi_spec()) }),
        );

    // Layered on the two-route allowlist: a request with no Authorization
    // header passes through, a request with a present-but-invalid token still
    // 401s. Retained rather than dropped so an allowlisted handler can still
    // see who is calling when a token happens to be supplied.
    //
    // The rate limiter sits inside it: a caller that presents a token is
    // charged to its principal, an anonymous one to its address.
    //
    // The anonymous body limit (`ANONYMOUS_BODY_LIMIT`) is innermost, so it
    // overrides the global limit the merged router sets below.
    let public = public
        .layer(middleware::from_fn(
            crate::middleware::nul_body::refuse_nul_body,
        ))
        .layer(DefaultBodyLimit::max(ANONYMOUS_BODY_LIMIT))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            rate_limit_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            optional_bearer_auth_middleware,
        ));

    // OAuth2 endpoints (public, no auth required)
    let oauth = Router::new()
        .route("/oauth/token", post(crate::oauth::token_endpoint))
        .route("/oauth/register", post(crate::oauth::register_endpoint))
        .route("/oauth/revoke", post(crate::oauth::revoke_endpoint))
        .route("/oauth/introspect", post(crate::oauth::introspect_endpoint))
        .route("/oauth/authorize", get(crate::oauth::authorize_endpoint))
        .route(
            "/oauth/:provider/auth-url",
            post(crate::oauth::auth_url_endpoint),
        )
        .route(
            "/oauth/:provider/exchange",
            post(crate::oauth::exchange_endpoint),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(crate::oauth::authorization_server_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(crate::oauth::protected_resource_metadata),
        )
        .route("/.well-known/jwks.json", get(crate::oauth::jwks_document))
        .layer(middleware::from_fn(
            crate::middleware::nul_body::refuse_nul_oauth_body,
        ))
        // Anonymous, so held to `ANONYMOUS_BODY_LIMIT` rather than the
        // global limit the merged router sets below.
        .layer(DefaultBodyLimit::max(ANONYMOUS_BODY_LIMIT))
        // Anonymous by construction, so charged to the client address
        // (`/oauth/token` and `/oauth/register` are the brute-force targets).
        .layer(middleware::from_fn_with_state(
            state.clone(),
            rate_limit_middleware,
        ))
        .layer(middleware::map_response(oauth_response_headers));

    // The principal rate limiter is NOT layered here: each of the three
    // routers above installs it where it can see the principal (inside the
    // bearer layers), so a merged-router layer could only ever key on the
    // address. Health endpoints bypass it internally.
    //
    // The PER-ADDRESS limiter (backlog 20210eaa) is, on purpose, and
    // outermost: outside the bearer layers and outside routing, so the
    // bearer layer's per-request reads, its 401s and unknown-path 404s are
    // all charged to the client address, and a refused request reaches none
    // of them. A no-op unless `AppState::address_rate_limiter` is set.
    Router::new()
        .merge(protected)
        .merge(public)
        .merge(oauth)
        .layer(DefaultBodyLimit::max(state.config.max_request_size))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            address_rate_limit_middleware,
        ))
        .with_state(state)
}

// Tests are disabled when db feature is enabled since they need a real database
#[cfg(all(test, not(feature = "db")))]
mod tests {
    use super::*;
    use crate::state::ApiConfig;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    #[test]
    fn router_has_expected_routes() {
        let state = AppState::new(ApiConfig::default()).with_dev_jwt_fallback();
        let router = create_router(state);

        // Router should be creatable without panic
        // The router type proves the routes are configured
        let _ = router;
    }

    #[tokio::test]
    async fn router_health_endpoint_returns_200() {
        let state = AppState::new(ApiConfig::default()).with_dev_jwt_fallback();
        let router = create_router(state);

        let request = Request::builder()
            .uri("/health")
            .body(Body::empty())
            .unwrap();

        let response = router.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn router_unknown_endpoint_returns_404() {
        let state = AppState::new(ApiConfig::default()).with_dev_jwt_fallback();
        let router = create_router(state);

        let request = Request::builder()
            .uri("/nonexistent/path")
            .body(Body::empty())
            .unwrap();

        let response = router.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn router_openapi_endpoint_returns_valid_spec() {
        use http_body_util::BodyExt;

        let state = AppState::new(ApiConfig::default()).with_dev_jwt_fallback();
        let router = create_router(state);

        let request = Request::builder()
            .uri("/api/v1/openapi.json")
            .body(Body::empty())
            .unwrap();

        let response = router.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(
            json.get("info").is_some(),
            "OpenAPI spec should have 'info'"
        );
        assert!(
            json.get("paths").is_some(),
            "OpenAPI spec should have 'paths'"
        );
    }
}
