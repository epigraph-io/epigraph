//! The answer of a request that attached a row to a claim and lost a lock
//! conflict.
//!
//! An attach (evidence, a reasoning trace, a challenge, a frame membership or
//! a BBA) takes the claim's lock, as the acts that publish, share or narrow the
//! claim do. When PostgreSQL ends one of the two (`40P01`, or `55P03` in a
//! session with a `lock_timeout`), the request that lost is told so in the
//! words those acts use: a `409` that says to send it again, not a server
//! fault. Its `details` carry the code a client knows it by
//! ([`epigraph_core::lock_conflict`]).
//!
//! A decision of the review queue takes the same locks (it wires what it
//! commits), so its two routes answer the same.
//!
//! [`ATTACH_ROUTES`] is the list of those routes. Each writes everything it
//! answers a failure for on one transaction, so the refusal's "nothing was
//! changed" is true of all of them.
//!
//! `/ingest/document` has a second transaction: once its document is
//! committed it wires belief (edge factors, a BBA per atom) best-effort. A
//! lock conflict lost there is never this refusal: the document is stored and
//! the request succeeds, with the atoms left without a BBA counted in
//! `claims_missing_bba` and the edges left without a factor in
//! `edges_missing_factor`.
//! `/ingest/document/spine` has no such step.
//!
//! [`LINK_ROUTES`] write a link, or retire a claim in favour of another or undo that. The
//! database locks what such a write names (migration 544), so it can lose the
//! same conflict. Each answers a failure only for what it does before its one
//! commit; the belief wiring of `/edges` and the cascade of a retirement come
//! after it, are best-effort, and never end the request.

use axum::{
    extract::{MatchedPath, Request},
    http::Method,
    middleware::Next,
    response::{IntoResponse, Response},
};

use crate::errors::{ApiError, LockConflict};

/// Every route that attaches a row to a claim, or commits or rejects one that
/// waits for review, and answers a failed write as its own failure, by method
/// and route pattern.
pub const ATTACH_ROUTES: &[(Method, &str)] = &[
    (Method::POST, "/api/v1/candidates/claims/decide"),
    (Method::POST, "/api/v1/candidates/edges/decide"),
    (Method::POST, "/api/v1/challenges/:id/resolve"),
    (Method::POST, "/api/v1/claims/:id/assess"),
    (Method::POST, "/api/v1/claims/:id/challenge"),
    (Method::POST, "/api/v1/clusters"),
    (Method::POST, "/api/v1/conflicts/:a/:b/resolve"),
    (Method::POST, "/api/v1/conventions"),
    (Method::DELETE, "/api/v1/conventions/:id"),
    (Method::POST, "/api/v1/evidence"),
    (
        Method::POST,
        "/api/v1/experiments/:eid/results/:rid/analyze",
    ),
    (Method::POST, "/api/v1/frames/:id/assign-claim"),
    (Method::POST, "/api/v1/frames/:id/evidence"),
    (Method::POST, "/api/v1/hypothesis"),
    (Method::POST, "/api/v1/hypothesis/:id/promote"),
    (Method::POST, "/api/v1/ingest/document"),
    (Method::POST, "/api/v1/ingest/document/spine"),
    (Method::POST, "/api/v1/reasoning-traces"),
    (Method::POST, "/api/v1/submit/packet"),
];

/// Every route that writes a link, or retires a claim in favour of another or
/// undoes that, by method and route pattern.
pub const LINK_ROUTES: &[(Method, &str)] = &[
    (Method::POST, "/api/v1/claims/:id/dedup"),
    (Method::POST, "/api/v1/claims/:id/supersede"),
    (Method::POST, "/api/v1/claims/:id/undedup"),
    (Method::POST, "/api/v1/edges"),
    (Method::POST, "/api/v1/edges/hierarchical"),
];

/// Answers a fault whose cause was a lost lock conflict ([`LockConflict`]) as
/// the retryable refusal, on [`ATTACH_ROUTES`] and [`LINK_ROUTES`] only. Any other
/// response, and any other route's, passes through.
pub async fn answer_lock_conflict_as_retry(request: Request, next: Next) -> Response {
    let attaches = request
        .extensions()
        .get::<MatchedPath>()
        .is_some_and(|path| {
            ATTACH_ROUTES
                .iter()
                .chain(LINK_ROUTES)
                .any(|(method, route)| method == request.method() && *route == path.as_str())
        });
    let response = next.run(request).await;
    if attaches && response.extensions().get::<LockConflict>().is_some() {
        return ApiError::from(epigraph_db::lock_conflict_refusal()).into_response();
    }
    response
}
