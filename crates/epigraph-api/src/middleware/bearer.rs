//! Bearer token extraction and JWT validation middleware.
//!
//! Extracts JWT from `Authorization: Bearer <token>` header,
//! validates it, checks revocation, and injects AuthContext
//! into request extensions.

// UNSCOPED-POOL-EXEMPT: STRUCTURALLY non-exemptable, not merely unconverted. The single site is
// `Viewer::resolve`, which BUILDS the viewer every scoped acquire needs; `ScopedPool::acquire_as`
// takes the very Viewer this call constructs, so stamping the connection first is circular.
// Recorded as `D-PR17-live-memberships-is-parameterised-not-principal-bound`. This entry must
// never be "converted" — a shard that tries will deadlock the bootstrap, not fix a leak.
// The revocation lookup (`access_token_is_revoked`, migration 141) is pre-authentication for the
// same reason: it decides whether the verified token yields a principal at all. So is a delegated
// run token's delegation check (`admit_delegated`), which runs right after it.

use axum::{extract::State, http::Request, middleware::Next, response::Response};

use crate::errors::ApiError;
use crate::state::AppState;

pub use epigraph_auth::{AdminScopePosture, AuthContext, ClientType, ElevationRef};

/// Whether the access token `jti` has been revoked (RFC 7009, migration 141's
/// durable denylist, which `/oauth/revoke` writes and the MCP transport also
/// reads).
///
/// Called by both middlewares here and by `/oauth/introspect`, always AFTER
/// the token's signature has been verified, so the `jti` is the issuer's and a
/// forged token never reaches the database. The lookup runs on the raw pool
/// for this file's reason: it runs BEFORE any principal or viewer exists
/// (whether there will be one is what it decides), and it reads one
/// non-tenant credential table by primary key.
///
/// `Err` means the answer is unknown; every caller refuses the token (fails
/// CLOSED). No cache: a negative cache would delay a revocation by its TTL.
#[cfg(feature = "db")]
pub(crate) async fn access_token_is_revoked(
    state: &AppState,
    jti: uuid::Uuid,
) -> Result<bool, epigraph_db::DbError> {
    epigraph_db::RevokedAccessTokenRepository::is_revoked(&state.db_pool, jti).await
}

/// KNOWN LIMITATION: the non-`db` build has no pool and therefore NO
/// revocation store. `/oauth/revoke` records nothing there and answers 200, and
/// a REVOKED but signature-valid, unexpired token is admitted until its `exp`.
/// This is a regression for that build: before migration 141 it kept an
/// in-process set, which at least refused the token on the revoking process
/// until a restart. The non-`db` build is unsupported in production (prod runs
/// the default features, which include `db`); do not serve OAuth from it.
///
/// A function rather than a `cfg` at each call site, so the callers read the
/// same in both builds.
#[cfg(not(feature = "db"))]
pub(crate) async fn access_token_is_revoked(
    _state: &AppState,
    _jti: uuid::Uuid,
) -> Result<bool, std::convert::Infallible> {
    Ok(false)
}

/// Refuse a signature-verified token whose `jti` is on the durable revocation
/// denylist ([`access_token_is_revoked`]): 401 when revoked, 503 when the
/// lookup cannot answer. Fails CLOSED: an unknown answer never admits the
/// token.
pub(crate) async fn refuse_revoked(state: &AppState, jti: uuid::Uuid) -> Result<(), ApiError> {
    match access_token_is_revoked(state, jti).await {
        Ok(false) => Ok(()),
        Ok(true) => Err(ApiError::Unauthorized {
            reason: "Token has been revoked".to_string(),
        }),
        Err(e) => {
            tracing::error!(
                reason = "revocation_unavailable",
                error = %e,
                "bearer token refused: the revocation lookup failed"
            );
            Err(ApiError::ServiceUnavailable {
                service: "token revocation".to_string(),
            })
        }
    }
}

/// A DELEGATED run token's delegation, found live by the bearer middleware
/// for THIS request ([`admit_delegated`]) and left in the request's
/// extensions. [`extract_viewer`] admits the token's operated principal on it
/// and reads nothing again; a `dlg` context without it gets no viewer.
#[cfg(feature = "db")]
#[derive(Debug, Clone, Copy)]
pub(crate) struct AdmittedDelegation {
    delegator: uuid::Uuid,
    principal: uuid::Uuid,
}

/// The refusal text of a delegated run token whose delegation is not live
/// (one wording on every transport, so a client sees one answer).
fn delegation_not_live(principal: Option<uuid::Uuid>, delegator: uuid::Uuid) -> ApiError {
    let principal = principal.map_or_else(|| "(none)".to_string(), |p| p.to_string());
    ApiError::Forbidden {
        reason: format!(
            "this token was delegated to agent {principal} by agent {delegator}, and that \
             delegation is not live: delegated run tokens are refused, or the delegator's \
             allowance, client, or writer membership, or the agent's operator link, has ended"
        ),
    }
}

/// The scope ceiling of a DELEGATED run token, checked before its delegation
/// is (no read): a token carrying any scope outside
/// `epigraph_auth::DELEGATED_SCOPE_CEILING` is refused whatever its
/// delegation says.
fn refuse_outside_ceiling(
    auth: &AuthContext,
    delegator: uuid::Uuid,
    route: &str,
) -> Result<(), ApiError> {
    let outside = epigraph_auth::outside_delegated_ceiling(&auth.scopes);
    if outside.is_empty() {
        return Ok(());
    }
    tracing::warn!(
        target: "auth.delegation.rejected",
        reason = "scope_outside_ceiling",
        route = %route,
        principal = ?auth.agent_id,
        delegator = %delegator,
        jti = %auth.jti,
        scopes = ?outside,
        "delegated run token refused: it carries scopes outside the delegated ceiling"
    );
    Err(ApiError::Forbidden {
        reason: format!(
            "a delegated run token may carry only the delegated scope ceiling ({}); this one \
             also carries {}",
            epigraph_auth::DELEGATED_SCOPE_CEILING.join(" "),
            outside.join(" ")
        ),
    })
}

/// THE per-request check of a DELEGATED run token (a token carrying `dlg`),
/// run by both bearer middlewares on EVERY request that carries one, before
/// any route, extractor or handler: a route that never resolves a viewer is
/// covered exactly like one that does. A token without `dlg` reads nothing
/// here.
///
/// First the scope ceiling ([`refuse_outside_ceiling`], no read). Then one
/// read, `AgentRepository::delegated_principal_pool` (no read at all while
/// the process's `EPIGRAPH_RUN_TOKENS` switch is off, which refuses every such
/// token). A live delegation is recorded in `extensions` as
/// [`AdmittedDelegation`] for [`extract_viewer`]. Fails CLOSED: an answer the
/// database could not give refuses the token (503).
///
/// The read runs on the raw pool for this file's reason: it decides, BEFORE
/// any viewer exists, whether the verified token yields a principal at all,
/// and every function it composes is an app-executable `SECURITY DEFINER`
/// read that does not depend on the session's stamp.
///
/// `POST /oauth/introspect` asks the same question through this function
/// (backlog 8d6c886f), so an RFC 7662 consumer and the API itself cannot
/// disagree about a delegated token: a refusal here is `active: false` there,
/// and a 503 here is a 503 there.
#[cfg(feature = "db")]
pub(crate) async fn admit_delegated(
    state: &AppState,
    auth: &AuthContext,
    extensions: &mut axum::http::Extensions,
    route: &str,
) -> Result<(), ApiError> {
    let Some(delegator) = auth.delegated_by else {
        return Ok(());
    };
    refuse_outside_ceiling(auth, delegator, route)?;
    let Some(principal) = auth.agent_id else {
        tracing::warn!(
            target: "auth.delegation.rejected",
            reason = "no_principal",
            route = %route,
            delegator = %delegator,
            jti = %auth.jti,
            "delegated run token refused: it names no principal"
        );
        return Err(delegation_not_live(None, delegator));
    };
    match epigraph_db::AgentRepository::delegated_principal_pool(
        &state.db_pool,
        state.run_tokens,
        delegator,
        principal,
    )
    .await
    {
        Ok(Some(_)) => {
            extensions.insert(AdmittedDelegation {
                delegator,
                principal,
            });
            Ok(())
        }
        Ok(None) => {
            tracing::warn!(
                target: "auth.delegation.rejected",
                reason = "delegation_not_live",
                route = %route,
                principal = %principal,
                delegator = %delegator,
                jti = %auth.jti,
                "delegated run token refused: its delegation is not live"
            );
            Err(delegation_not_live(Some(principal), delegator))
        }
        Err(e) => {
            tracing::error!(
                reason = "delegation_check_unavailable",
                route = %route,
                principal = %principal,
                delegator = %delegator,
                error = %e,
                "delegated run token refused: the delegation check failed"
            );
            Err(ApiError::ServiceUnavailable {
                service: "delegated token check".to_string(),
            })
        }
    }
}

/// The non-`db` build has no store to check a delegation against, so it
/// refuses every delegated run token (fails closed) and admits every other
/// token unchanged.
#[cfg(not(feature = "db"))]
pub(crate) async fn admit_delegated(
    _state: &AppState,
    auth: &AuthContext,
    _extensions: &mut axum::http::Extensions,
    route: &str,
) -> Result<(), ApiError> {
    match auth.delegated_by {
        None => Ok(()),
        Some(delegator) => {
            refuse_outside_ceiling(auth, delegator, route)?;
            Err(delegation_not_live(auth.agent_id, delegator))
        }
    }
}

/// Middleware: extract Bearer token, validate JWT, inject AuthContext.
///
/// Requests without a valid Bearer token are rejected with 401 Unauthorized,
/// and so are tokens revoked through `/oauth/revoke` ([`refuse_revoked`]).
pub async fn bearer_auth_middleware(
    State(state): State<AppState>,
    mut request: Request<axum::body::Body>,
    next: Next,
) -> Result<Response, ApiError> {
    let auth_header = request
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    match auth_header.as_deref() {
        Some(header) if header.starts_with("Bearer ") => {
            let token = &header[7..];

            // Validate JWT
            let claims =
                state
                    .jwt_config
                    .validate_token(token)
                    .map_err(|e| ApiError::Unauthorized {
                        reason: format!("Invalid token: {e}"),
                    })?;

            // Revocation, by the now-verified jti (fails closed).
            refuse_revoked(&state, claims.jti).await?;

            // Build AuthContext. The admin-scope switch decides whether its
            // admin-only scopes count (`AuthContext::has_scope`, elevation
            // plan EL-10); `From` leaves it armed (fail closed) until read,
            // and it is read only for a token it can change an answer for.
            let mut auth_ctx: AuthContext = claims.into();
            if auth_ctx.carries_switch_decided_scope() {
                auth_ctx.admin_scopes = state.admin_scope_posture().await;
            }

            // A delegated run token's delegation, per request ([`admit_delegated`]).
            let route = request.uri().path().to_string();
            admit_delegated(&state, &auth_ctx, request.extensions_mut(), &route).await?;

            request.extensions_mut().insert(auth_ctx);
            Ok(next.run(request).await)
        }
        _ => Err(ApiError::Unauthorized {
            reason: "Missing Authorization header".to_string(),
        }),
    }
}

/// Middleware: extract Bearer token if present, validate, inject AuthContext.
///
/// Unlike [`bearer_auth_middleware`], a request WITHOUT an Authorization header
/// is allowed through with no `AuthContext` and no 401. A request WITH a
/// `Bearer` token that is revoked, malformed, or expired is rejected 401.
///
/// Since PR-03 this layers on the **anonymous allowlist router only**: the
/// routes legitimately reachable without a credential (`/health`,
/// `/api/v1/openapi.json`, the `/elevate/*` ceremonies, and the four
/// public-only `/api/v1/guest/*` reads of backlog `1deb9dbf`). The
/// OAuth/discovery router, which must precede authentication by construction,
/// carries no bearer layer at all. Every other route that returns claim
/// content, claim-derived structure, ACLs, embeddings or aggregates sits
/// behind [`bearer_auth_middleware`] instead.
///
/// The guest reads never take a viewer from this layer: they read as
/// `Viewer::public_only()` (`routes/guest.rs`) whether or not a token is
/// present, so a guest answer is the public graph for every caller. They
/// answer only while `EPIGRAPH_GUEST_READS=on` (a bare 404 otherwise).
///
/// It is still `optional` rather than absent because an allowlisted route may
/// legitimately want to know *who* is calling when a token happens to be
/// present, and because a present-but-invalid token should 401 even on an
/// allowlisted route rather than being silently ignored.
pub async fn optional_bearer_auth_middleware(
    State(state): State<AppState>,
    mut request: Request<axum::body::Body>,
    next: Next,
) -> Result<Response, ApiError> {
    let auth_header = request
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    match auth_header.as_deref() {
        Some(header) if header.starts_with("Bearer ") => {
            let token = &header[7..];

            // Present token must validate: invalid/expired → 401.
            let claims =
                state
                    .jwt_config
                    .validate_token(token)
                    .map_err(|e| ApiError::Unauthorized {
                        reason: format!("Invalid token: {e}"),
                    })?;

            // Present token must not be revoked: revoked → 401.
            refuse_revoked(&state, claims.jti).await?;

            let mut auth_ctx: AuthContext = claims.into();
            if auth_ctx.carries_switch_decided_scope() {
                auth_ctx.admin_scopes = state.admin_scope_posture().await;
            }
            // A present delegated run token is checked as on every other
            // route ([`admit_delegated`]).
            let route = request.uri().path().to_string();
            admit_delegated(&state, &auth_ctx, request.extensions_mut(), &route).await?;
            request.extensions_mut().insert(auth_ctx);
            Ok(next.run(request).await)
        }
        // No Authorization header (or a non-Bearer scheme) → anonymous pass-through.
        _ => Ok(next.run(request).await),
    }
}

/// Scope-aware `FromRequestParts` extractors.
///
/// These run BEFORE any `FromRequest` body-consuming extractor (e.g., `Json`),
/// so a wrong-scope request is rejected with 403 *before* the body is parsed.
/// This prevents the 422-instead-of-403 bug described in issue #128.
///
/// In axum, all `FromRequestParts` extractors run before any `FromRequest`
/// extractor regardless of their order in the handler signature. So a handler
/// that uses one of these extractors gets the scope check enforced at extractor
/// time, ahead of `Json<...>` parsing the body.
macro_rules! require_scope_extractor {
    ($name:ident, $scope:expr) => {
        /// Extracts `AuthContext` from request extensions and verifies the
        /// caller has the required scope. Returns 401 if no `AuthContext` is
        /// present (i.e., bearer middleware did not run / inject one), 403 if
        /// the context is present but lacks the scope.
        ///
        /// The field is public so a handler can destructure it. To build one
        /// outside a request, call [`Self::check`]: the bare constructor
        /// checks nothing.
        pub struct $name(pub AuthContext);

        impl $name {
            /// The extractor for `auth`, if it holds the required scope.
            ///
            /// # Errors
            /// [`ApiError::Forbidden`] naming the scope, the refusal a request
            /// gets.
            pub fn check(auth: AuthContext) -> Result<Self, ApiError> {
                if !auth.has_scope($scope) {
                    return Err(ApiError::Forbidden {
                        reason: format!("Missing required scope: {}", $scope),
                    });
                }
                Ok(Self(auth))
            }
        }

        #[axum::async_trait]
        impl<S: Send + Sync> axum::extract::FromRequestParts<S> for $name {
            type Rejection = ApiError;

            async fn from_request_parts(
                parts: &mut axum::http::request::Parts,
                _state: &S,
            ) -> Result<Self, Self::Rejection> {
                let auth = parts.extensions.get::<AuthContext>().cloned().ok_or(
                    ApiError::Unauthorized {
                        reason: "authentication required".into(),
                    },
                )?;
                Self::check(auth)
            }
        }
    };
}

require_scope_extractor!(RequireScopeAdmin, "claims:admin");
require_scope_extractor!(RequireScopeRead, "claims:read");
require_scope_extractor!(RequireScopeWrite, "claims:write");
require_scope_extractor!(RequireScopeEdgesWrite, "edges:write");
// Belief evidence: filing, retracting and restoring a mass function, as the MCP
// evidence tools ask.
require_scope_extractor!(RequireScopeEvidenceWrite, "evidence:write");
require_scope_extractor!(RequireScopeWebhooksWrite, "webhooks:write");
require_scope_extractor!(RequireScopeAgentsRead, "agents:read");
require_scope_extractor!(RequireScopeAgentsWrite, "agents:write");
require_scope_extractor!(RequireScopeAuditRead, "audit:read");
// Group management. `groups:write` creates a group (the creator becomes its sole
// admin); `groups:admin` manages an EXISTING keyed or community group's
// membership and is checked alongside a live `role='admin'` membership in that
// group (`middleware::group_authz::require_group_admin_conn`) — scope AND
// membership. One exception: the consented invitations of a Person-made
// keyless team group (`routes::team_groups`, migration 263) take
// `groups:write` for invite, accept and decline, because an invitation places
// no one (the invitee's own accept does) and the definer re-checks the
// inviter's live admin row itself.
// Using the extractor rather than `check_scopes` inside the handler matters
// here: these routes take a `Json` body, and an extractor rejection runs before
// body parsing, so a scope failure is 403 rather than 422 (issue #128).
require_scope_extractor!(RequireScopeGroupsWrite, "groups:write");
require_scope_extractor!(RequireScopeGroupsAdmin, "groups:admin");
// The team-scoped authority read (migration 431). The scope only opens the
// route; the database admits a registered reader or a live admin of the group.
require_scope_extractor!(
    RequireScopeGroupsAuthority,
    epigraph_auth::GROUPS_AUTHORITY_SCOPE
);

/// An authenticated caller whose token names an `agents.id`. **No scope check.**
///
/// PR-10. `list_webhooks` and `get_webhook` took `State` (and `Path`) and
/// nothing else: any authenticated principal received every subscription in the
/// process. They need two things this extractor supplies and
/// [`ViewerExtractor`] does not: a **principal id** to compare against
/// `WebhookSubscription.agent_id`, and availability in the
/// `not(feature = "db")` build.
///
/// # Why not `ViewerExtractor`
///
/// The plan's *Files* line says these handlers "gain auth extractors", and the
/// reflex is to reach for the viewer. That would be wrong here. A subscription
/// row is not claim content and carries no `owner_group_id`; there is no
/// visibility predicate to spend a `Viewer` on. A handler that took a `Viewer`
/// and filtered on `agent_id` instead would be holding an unspent viewer — the
/// exact shape `epigraph-db`'s `visibility_lint.rs` and `Viewer::splice`'s
/// missing-marker panic exist to catch, passed off as diligence because the
/// parameter is present. `Viewer` is genuinely used for webhooks, one level
/// away, in `routes/webhooks.rs::deliver_event`, where there IS claim content
/// to filter.
///
/// # When it 401s
///
/// The same two branches as [`ViewerExtractor`], in the same order and for the
/// same reasons: no `AuthContext` in extensions, then `AuthContext.agent_id`
/// is `None`. Deliberately **not** `Option<RequirePrincipal>` — an optional
/// principal is the `if let Some(auth) = auth_ctx` fall-through this PR removes
/// from `delete_webhook` two files over.
pub struct RequirePrincipal {
    /// The full auth context, for scope checks the handler still wants to make.
    pub auth: AuthContext,
    /// `auth.agent_id`, unwrapped. Present by construction.
    pub principal: uuid::Uuid,
}

#[axum::async_trait]
impl<S: Send + Sync> axum::extract::FromRequestParts<S> for RequirePrincipal {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        let route = parts.uri.path().to_string();

        let Some(auth) = parts.extensions.get::<AuthContext>().cloned() else {
            tracing::warn!(
                target: "visibility.viewer.rejected",
                reason = "no_auth_context",
                route = %route,
                "principal rejected: request carried no AuthContext"
            );
            return Err(ApiError::Unauthorized {
                reason: "authentication required".into(),
            });
        };

        let Some(principal) = auth.agent_id else {
            tracing::warn!(
                target: "visibility.viewer.rejected",
                reason = "no_agent_id",
                route = %route,
                client_id = %auth.client_id,
                "principal rejected: token carries no agent_id; re-mint the token"
            );
            return Err(ApiError::Unauthorized {
                reason: "token carries no agent_id; re-authenticate to obtain \
                         a token bound to a principal"
                    .into(),
            });
        };

        Ok(Self { auth, principal })
    }
}

/// The ONLY way an HTTP handler obtains a [`Viewer`](epigraph_db::Viewer).
///
/// Handlers take `ViewerExtractor(viewer): ViewerExtractor`, never
/// `Option<ViewerExtractor>` — an optional viewer reintroduces exactly the
/// fail-open idiom (`if let Some(auth) = auth_ctx { check() }`) that PR-03
/// exists to remove.
///
/// # When it 401s (RFC 6750 `invalid_token`)
///
/// * **No `AuthContext` in extensions** — no credential reached the handler.
///   On the protected router this should be unreachable, because
///   [`bearer_auth_middleware`] rejects first; it stays here so that a handler
///   accidentally registered on the allowlist router still fails closed.
/// * **`AuthContext.agent_id` is `None`** — a credential with no principal.
///   `Viewer::resolve` needs an `agents.id`; there is no defensible reading
///   authority to synthesise without one, and D3 removes the anonymous shape
///   that would otherwise absorb this case.
///
/// The second case is **401, not 403**. A 403 would say "you are known and the
/// answer is no", inviting the client to retry with different parameters
/// forever. The token is structurally deficient: the remedy is to re-mint it,
/// which is precisely what `invalid_token` tells the client. (An OAuth client
/// registered before PR-02 populated `oauth_clients.agent_id` mints exactly
/// this token, and re-minting after PR-02 is the fix.)
///
/// # Ordering
///
/// `FromRequestParts` runs before any `FromRequest` body extractor regardless
/// of parameter order in the handler signature (see the note on
/// [`require_scope_extractor`] above), so the 401 lands before body parse —
/// no 422-instead-of-401.
///
/// # Elevation (elevation plan EL-6)
///
/// A token carrying an elevation claim (`elv`, minted only by the elevate
/// grant) AND its refresh family (`fam`) resolves through
/// `Viewer::resolve_elevated`: ELEVATED only when migration 125's
/// principal-bound `epigraph_elevation_live` answers for a live session of
/// this principal on this family, the plain scoped viewer otherwise (a forged,
/// ended or expired claim, or a liveness check that fails). A READ is never
/// refused for it: it is served unelevated. (Since EL-10 every non-GET request
/// whose token carries an elevation claim, live or not, is refused before it
/// reaches a handler, by `middleware::elevated_access::elevated_write_refusal`,
/// except the allowlisted routes.) The CLAIM is not
/// authority; the viewer's [`epigraph_db::Viewer::elevation`] is. Connector
/// mode (a session found by family alone) is the MCP server's, not this one's.
///
/// An elevated viewer reads with the always-true fragment on the application
/// role (the row policies decide), and writes nothing: `AppState::write_as`
/// answers 403 for it.
///
/// # Cost
///
/// One indexed round trip per request (`Viewer::resolve` →
/// `GroupMembershipRepository::list_live_for_agent`, served index-only by
/// `idx_group_memberships_agent_live`), plus one stamped liveness check for a
/// token that claims an elevation. PR-03 defined the extractor; PR-06 and
/// PR-07 wired it to the read paths.
#[cfg(feature = "db")]
pub struct ViewerExtractor(pub epigraph_db::Viewer);

/// [`ViewerExtractor`] for a route that never reads AS an elevated viewer:
/// it resolves the principal's plain scoped viewer whatever the token's
/// elevation claim, so the request is not an elevated access and is not
/// recorded. For the elevation routes themselves (open a ticket, end an
/// elevation): their definers are principal-bound and act as the person, not
/// as the elevation, and an end must not be recorded by a session it has just
/// ended (the recorder would refuse it, and the response would be withheld).
#[cfg(feature = "db")]
pub struct UnelevatedViewer(pub epigraph_db::Viewer);

#[cfg(feature = "db")]
#[axum::async_trait]
impl axum::extract::FromRequestParts<AppState> for ViewerExtractor {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        extract_viewer(parts, state, true).await.map(Self)
    }
}

#[cfg(feature = "db")]
#[axum::async_trait]
impl axum::extract::FromRequestParts<AppState> for UnelevatedViewer {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        extract_viewer(parts, state, false).await.map(Self)
    }
}

/// The two extractors' one body. `elevate`: resolve the token's elevation
/// claim (ViewerExtractor) or ignore it (UnelevatedViewer).
///
/// An ELEVATED viewer is handed out only to a request the per-access
/// recorder wraps (`middleware::elevated_access`, elevation plan EL-8): the
/// recorder's slot must be in the request's extensions, and is marked here so
/// the recorder records the response before it is sent. A request without the
/// slot is refused (500): no route can serve an elevated read the recorder
/// does not see.
#[cfg(feature = "db")]
async fn extract_viewer(
    parts: &mut axum::http::request::Parts,
    state: &AppState,
    elevate: bool,
) -> Result<epigraph_db::Viewer, ApiError> {
    {
        // `visibility.viewer.rejected{reason, route}` is emitted as a
        // structured tracing event rather than a Prometheus counter:
        // `metrics::Metrics` is a fixed struct of unlabeled counter handles
        // reached through an `Extension` that only `bin/server.rs` installs, so
        // a labeled counter family here would be both a new metrics-shape
        // change and unavailable in every test router.
        let route = parts.uri.path().to_string();

        let Some(auth) = parts.extensions.get::<AuthContext>().cloned() else {
            tracing::warn!(
                target: "visibility.viewer.rejected",
                reason = "no_auth_context",
                route = %route,
                "viewer rejected: request carried no AuthContext"
            );
            return Err(ApiError::Unauthorized {
                reason: "authentication required".into(),
            });
        };

        let Some(principal) = auth.agent_id else {
            tracing::warn!(
                target: "visibility.viewer.rejected",
                reason = "no_agent_id",
                route = %route,
                client_id = %auth.client_id,
                "viewer rejected: token carries no agent_id; re-mint the token"
            );
            return Err(ApiError::Unauthorized {
                reason: "token carries no agent_id; re-authenticate to obtain \
                         a token bound to a principal"
                    .into(),
            });
        };

        // An OPERATED principal gets no viewer (migration 107). Operated agents
        // are stdio-only and token issuance refuses them, but a token minted
        // BEFORE the link would otherwise carry the operator's personal group
        // in this viewer's WRITABLE set until it expired (15 min for an agent
        // token, 1 h for a human or service one). Keyed on the link RECORD
        // (any state, retired included), not on the acting read: the acting
        // read can say "not acting" while the agent's writer row in the
        // operator's group is live (see `oauth::token::principal_agent_id`).
        // Read concurrently with the resolve, so it adds no latency.
        // An elevation claim WITH its family, on a process that can stamp a
        // connection, is checked against the database; every other token
        // resolves the plain scoped viewer exactly as before.
        let resolve = async {
            match (
                auth.elevation_claim.filter(|_| elevate),
                auth.family_id,
                state.scoped.as_ref(),
            ) {
                (Some(elv), Some(family), Some(scoped)) => {
                    let v =
                        epigraph_db::Viewer::resolve_elevated(scoped, principal, Some(elv), family)
                            .await;
                    if let Ok(v) = &v {
                        if !v.is_elevated() {
                            tracing::info!(
                                target: "elevation",
                                route = %route,
                                principal = %principal,
                                "the token's elevation claim is not a live session; serving \
                                 the request unelevated"
                            );
                        }
                    }
                    v
                }
                _ => epigraph_db::Viewer::resolve(&state.db_pool, principal).await,
            }
        };
        // A DELEGATED run token (`dlg`) reaches here only after the bearer
        // middleware found its delegation live for THIS request
        // ([`admit_delegated`], the one read), which left an
        // [`AdmittedDelegation`] for exactly this delegator and principal.
        // A `dlg` context without it (no middleware ran) gets no viewer: this
        // extractor never admits a delegation it did not see checked.
        let delegated = match auth.delegated_by {
            None => false,
            Some(delegator) => match parts.extensions.get::<AdmittedDelegation>() {
                Some(a) if a.delegator == delegator && a.principal == principal => true,
                _ => {
                    tracing::warn!(
                        target: "visibility.viewer.rejected",
                        reason = "delegation_not_checked",
                        route = %route,
                        principal = %principal,
                        delegator = %delegator,
                        "viewer rejected: a delegated run token whose delegation the bearer \
                         middleware did not find live"
                    );
                    return Err(delegation_not_live(Some(principal), delegator));
                }
            },
        };
        let (viewer, actor) = tokio::join!(
            resolve,
            epigraph_db::AgentRepository::operator_of_author_pool(&state.db_pool, principal),
        );
        match actor {
            Ok(None) => {}
            // The carve-out of the refusal below: a live delegation names this
            // operated principal's own operator. The viewer is the principal's
            // own membership set, exactly as on stdio; what it may WRITE is
            // bounded by the database's operator-scope rule (migration 122,
            // `OPL02`) to groups its operator writes.
            Ok(Some(_)) if delegated => {}
            Ok(Some(link)) => {
                tracing::warn!(
                    target: "visibility.viewer.rejected",
                    reason = "operated_principal",
                    route = %route,
                    principal = %principal,
                    operator = %link.operator_id,
                    "viewer rejected: the principal is an operated agent, and operated agents \
                     are stdio-only"
                );
                return Err(ApiError::Forbidden {
                    reason: format!(
                        "agent {principal} is operated by {} and operated agents are \
                         stdio-only: this token predates the link and carries no HTTP \
                         authority",
                        link.operator_id
                    ),
                });
            }
            Err(e) => {
                tracing::error!(
                    route = %route,
                    principal = %principal,
                    error = %e,
                    "failed to check whether the principal is an operated agent"
                );
                return Err(ApiError::from(e));
            }
        }
        let viewer = viewer.map_err(|e| {
            tracing::error!(
                route = %route,
                principal = %principal,
                error = %e,
                "failed to resolve viewer group membership"
            );
            ApiError::from(e)
        })?;

        if let Some(elevation) = viewer.elevation() {
            let Some(slot) = parts
                .extensions
                .get::<crate::middleware::elevated_access::ElevatedAccessSlot>()
            else {
                tracing::error!(
                    target: "elevation",
                    route = %route,
                    principal = %principal,
                    "an elevated viewer was resolved for a route the per-access recorder does \
                     not wrap; refused"
                );
                return Err(ApiError::InternalErrorStatic {
                    message: "ELEVATED ACCESS NOT RECORDED: this route is not recorded; the \
                              request is refused",
                });
            };
            slot.mark(crate::middleware::elevated_access::ElevatedMark {
                principal,
                session_id: elevation.session_id,
                family_id: elevation.family_id,
            });
        }

        Ok(viewer)
    }
}

/// The `not(feature = "db")` stand-in for [`Viewer`](epigraph_db::Viewer).
///
/// Without the `db` feature there is no `epigraph_db`, hence no `Viewer`, no
/// pool to resolve group membership against, and no corpus to filter — the
/// in-memory services that back the `not(db)` router hold no tenancy state at
/// all. This type exists so that the *shape* of a read handler is identical in
/// both configurations: one `ViewerExtractor` parameter, one authentication
/// precondition, no `#[cfg]` fork in the signature.
///
/// It deliberately carries no authority and exposes no accessor. Anything that
/// would consume a real `Viewer` is inside a `#[cfg(feature = "db")]` block by
/// construction, because the repo layer it would call only exists there.
///
/// # Check-only (operator ruling R-39)
///
/// The `not(db)` build is a COMPILE target, never a runnable one: the `server`
/// binary declares `required-features = ["db"]`, so no request ever reaches a
/// handler built with this type. It keeps the two builds' handler signatures
/// identical so the `not(db)` check compiles; it is not a security boundary,
/// and the `not(db)` arms of split handlers are not held to extractor parity
/// with their `db` arms (see the header of `routes/mod.rs`).
#[cfg(not(feature = "db"))]
#[derive(Debug, Clone, Copy)]
pub struct NoDbViewer;

/// The ONLY way an HTTP handler obtains a viewer under `not(feature = "db")`.
///
/// See the `db` variant above for the full contract. This one enforces the
/// **same two 401 branches in the same order** — no `AuthContext`, then
/// `agent_id == None` — and emits the same `visibility.viewer.rejected`
/// tracing events, so a handler fails closed identically in both builds. The
/// only step it omits is `Viewer::resolve`, which has no meaning without a
/// pool.
///
/// Keeping the authentication precondition here rather than degrading to an
/// infallible extractor is the point: if the two builds disagreed about when a
/// read is refused, the `not(db)` configuration would be a strictly weaker
/// second implementation of the same route table, and CI checks it
/// (`.github/workflows/ci.yml`, `cargo check -p epigraph-api
/// --no-default-features --locked`).
///
/// # There is exactly ONE `not(db)` counterpart, and this is it
///
/// PR-07 briefly shipped two. An earlier commit on this branch added a
/// `ViewerExtractor(pub ())` whose impl checked only the `AuthContext` branch;
/// a later one added this stricter pair a hundred lines further down without
/// deleting it, leaving `ViewerExtractor` defined twice and
/// `FromRequestParts<AppState>` implemented twice under the same `cfg`
/// (`E0428` + `E0119` + `E0308`). All three are invisible to `cargo clippy
/// --workspace --all-targets`, which only ever compiles the `db`
/// configuration — the no-db check is the only gate that sees this file's other
/// half, and it had not been run (open finding `F-not-db-build-unverified`).
///
/// The weaker `()` variant was the one deleted, on the merits and not merely
/// because it was older: it accepted a token carrying no `agent_id`, which the
/// `db` variant refuses, so keeping it would have made the no-db build a
/// strictly weaker second implementation — exactly what the paragraph above
/// says must not happen.
///
/// The handlers themselves are NOT `#[cfg]`-gated on their signatures (only
/// their bodies branch on the feature, per this crate's convention), so this
/// type must exist under `not(db)` or the whole build fails to resolve — which
/// is why "just delete the no-db counterpart" is not an available fix.
#[cfg(not(feature = "db"))]
pub struct ViewerExtractor(pub NoDbViewer);

#[cfg(not(feature = "db"))]
#[axum::async_trait]
impl axum::extract::FromRequestParts<AppState> for ViewerExtractor {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let route = parts.uri.path().to_string();

        let Some(auth) = parts.extensions.get::<AuthContext>().cloned() else {
            tracing::warn!(
                target: "visibility.viewer.rejected",
                reason = "no_auth_context",
                route = %route,
                "viewer rejected: request carried no AuthContext"
            );
            return Err(ApiError::Unauthorized {
                reason: "authentication required".into(),
            });
        };

        if auth.agent_id.is_none() {
            tracing::warn!(
                target: "visibility.viewer.rejected",
                reason = "no_agent_id",
                route = %route,
                client_id = %auth.client_id,
                "viewer rejected: token carries no agent_id; re-mint the token"
            );
            return Err(ApiError::Unauthorized {
                reason: "token carries no agent_id; re-authenticate to obtain \
                         a token bound to a principal"
                    .into(),
            });
        }

        Ok(Self(NoDbViewer))
    }
}

/// The `AuthContext` that [`bearer_auth_middleware`] installs for a service
/// principal holding exactly `scopes`, for unit-test routers.
///
/// A test router built from a bare `Router::new()` has no bearer middleware,
/// so a handler that takes [`ViewerExtractor`] (or refuses an absent
/// `AuthContext`) answers 401 before its own logic runs. Layer this with
/// `.layer(axum::Extension(test_auth_with_scopes(&[..])))` to reach the
/// handler. Build it ONCE per router: `client_id`, `agent_id` and `owner_id`
/// are one fresh uuid, and handlers that check ownership (webhooks) compare
/// it across requests.
///
/// The scopes only matter where the handler under test checks one. In the
/// `not(db)` build that is webhook registration and deletion
/// (`webhooks:write`); the `not(db)` rag, challenge and submit handlers check
/// no scope, so for those routers the list documents intent and a changed
/// scope list does not change a test's outcome.
#[cfg(test)]
pub(crate) fn test_auth_with_scopes(scopes: &[&str]) -> AuthContext {
    let principal = uuid::Uuid::new_v4();
    AuthContext {
        client_id: principal,
        agent_id: Some(principal),
        owner_id: Some(principal),
        client_type: ClientType::Service,
        scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
        jti: uuid::Uuid::new_v4(),
        family_id: None,
        elevation_claim: None,
        elevation: None,
        admin_scopes: AdminScopePosture::Unarmed,
        delegated_by: None,
    }
}

#[cfg(test)]
mod delegated_ceiling_tests {
    use super::*;

    fn delegated(scopes: &[&str]) -> AuthContext {
        AuthContext {
            delegated_by: Some(uuid::Uuid::new_v4()),
            ..test_auth_with_scopes(scopes)
        }
    }

    /// A delegated run token minted before a scope was retired still carries
    /// it; the ceiling check ignores it (it authorizes nothing) instead of
    /// refusing the token. Every retired scope, including the three that were
    /// never inside the ceiling.
    #[test]
    fn a_delegated_token_carrying_a_retired_scope_passes_the_ceiling() {
        for retired in epigraph_auth::RETIRED_SCOPES {
            let auth = delegated(&["claims:read", "claims:write", retired]);
            let delegator = auth.delegated_by.expect("delegated");
            assert!(
                refuse_outside_ceiling(&auth, delegator, "/api/v1/claims").is_ok(),
                "a delegated token carrying {retired} was refused"
            );
        }
    }

    /// Calibration: the ceiling still refuses a live scope outside it.
    #[test]
    fn a_delegated_token_carrying_a_live_scope_outside_the_ceiling_is_refused() {
        let auth = delegated(&["claims:read", "claims:delete", "groups:write"]);
        let delegator = auth.delegated_by.expect("delegated");
        match refuse_outside_ceiling(&auth, delegator, "/api/v1/claims") {
            Err(ApiError::Forbidden { reason }) => {
                assert!(
                    reason.ends_with("also carries groups:write"),
                    "only the live scope is named, not the retired one: {reason}"
                );
            }
            other => panic!("expected Forbidden, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod require_scope_tests {
    use super::*;
    use axum::extract::FromRequestParts;
    use axum::http::Request;

    fn parts_with_scopes(scopes: &[&str]) -> axum::http::request::Parts {
        let req = Request::builder().body(()).unwrap();
        let (mut parts, _) = req.into_parts();
        parts.extensions.insert(AuthContext {
            client_id: uuid::Uuid::nil(),
            agent_id: None,
            owner_id: None,
            client_type: ClientType::Service,
            scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
            jti: uuid::Uuid::nil(),
            family_id: None,
            elevation_claim: None,
            elevation: None,
            admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
            delegated_by: None,
        });
        parts
    }

    #[tokio::test]
    async fn require_scope_admin_missing_context_returns_401() {
        let req = Request::builder().body(()).unwrap();
        let (mut parts, _) = req.into_parts();
        let r: Result<RequireScopeAdmin, _> =
            RequireScopeAdmin::from_request_parts(&mut parts, &()).await;
        assert!(matches!(r, Err(ApiError::Unauthorized { .. })));
    }

    #[tokio::test]
    async fn require_scope_admin_wrong_scope_returns_403() {
        let mut parts = parts_with_scopes(&["claims:read"]);
        let r: Result<RequireScopeAdmin, _> =
            RequireScopeAdmin::from_request_parts(&mut parts, &()).await;
        assert!(matches!(r, Err(ApiError::Forbidden { .. })));
    }

    #[tokio::test]
    async fn require_scope_admin_with_scope_succeeds() {
        let mut parts = parts_with_scopes(&["claims:admin"]);
        let r = RequireScopeAdmin::from_request_parts(&mut parts, &())
            .await
            .expect("should succeed");
        assert!(r.0.has_scope("claims:admin"));
    }

    #[test]
    fn check_refuses_a_context_without_the_scope() {
        let without = parts_with_scopes(&["claims:read", "edges:write"]);
        let auth = without.extensions.get::<AuthContext>().cloned().unwrap();
        assert!(matches!(
            RequireScopeWrite::check(auth),
            Err(ApiError::Forbidden { reason }) if reason == "Missing required scope: claims:write"
        ));
        let with = parts_with_scopes(&["claims:write"]);
        let auth = with.extensions.get::<AuthContext>().cloned().unwrap();
        assert!(RequireScopeWrite::check(auth).is_ok());
    }

    #[tokio::test]
    async fn require_scope_write_wrong_scope_returns_403() {
        let mut parts = parts_with_scopes(&["claims:read"]);
        let r: Result<RequireScopeWrite, _> =
            RequireScopeWrite::from_request_parts(&mut parts, &()).await;
        assert!(matches!(r, Err(ApiError::Forbidden { .. })));
    }

    #[tokio::test]
    async fn require_scope_webhooks_write_wrong_scope_returns_403() {
        let mut parts = parts_with_scopes(&["claims:read"]);
        let r: Result<RequireScopeWebhooksWrite, _> =
            RequireScopeWebhooksWrite::from_request_parts(&mut parts, &()).await;
        assert!(matches!(r, Err(ApiError::Forbidden { .. })));
    }
}

/// `ViewerExtractor`'s two rejection paths.
///
/// Both are reached before `Viewer::resolve` is called, so neither test needs a
/// database. The success path (`agent_id: Some(_)` → a `Scoped` viewer) does
/// need one and lives in `crates/epigraph-api/tests/` alongside the other
/// pool-backed tests; asserting it here would mean standing up a pool inside a
/// `--lib` unit test, which nothing else in this crate does.
///
/// These two tests are, in PR-03, the ONLY thing that exercises
/// `ViewerExtractor` at all — it is defined here and attached to no handler
/// until PR-07.
#[cfg(all(test, feature = "db"))]
mod viewer_extractor_tests {
    use super::*;
    use axum::extract::FromRequestParts;
    use axum::http::Request;
    use axum::response::IntoResponse;
    use uuid::Uuid;

    fn parts_with_auth(auth: Option<AuthContext>) -> axum::http::request::Parts {
        let req = Request::builder()
            .uri("/api/v1/claims/00000000-0000-0000-0000-000000000000")
            .body(())
            .unwrap();
        let (mut parts, _) = req.into_parts();
        if let Some(auth) = auth {
            parts.extensions.insert(auth);
        }
        parts
    }

    fn auth_ctx(agent_id: Option<Uuid>) -> AuthContext {
        AuthContext {
            client_id: Uuid::new_v4(),
            agent_id,
            owner_id: None,
            client_type: ClientType::Service,
            scopes: vec!["claims:read".to_string()],
            jti: Uuid::new_v4(),
            family_id: None,
            elevation_claim: None,
            elevation: None,
            admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
            delegated_by: None,
        }
    }

    /// A pool that is never connected to. Both rejection paths return before
    /// `Viewer::resolve` touches it, so lazy connection is never triggered.
    fn unconnected_state() -> AppState {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .expect("lazy pool construction does not connect");
        AppState::with_db(pool, crate::state::ApiConfig::default()).with_dev_jwt_fallback()
    }

    #[tokio::test]
    async fn missing_auth_context_is_401() {
        let state = unconnected_state();
        let mut parts = parts_with_auth(None);
        let r: Result<ViewerExtractor, _> =
            ViewerExtractor::from_request_parts(&mut parts, &state).await;
        assert!(
            matches!(r, Err(ApiError::Unauthorized { .. })),
            "no credential must be 401, never a viewer"
        );
    }

    #[tokio::test]
    async fn auth_context_without_agent_id_is_401_invalid_token() {
        let state = unconnected_state();
        let mut parts = parts_with_auth(Some(auth_ctx(None)));
        let r: Result<ViewerExtractor, _> =
            ViewerExtractor::from_request_parts(&mut parts, &state).await;

        let err = match r {
            Err(e) => e,
            Ok(_) => panic!("a token with no agent_id must not yield a Viewer"),
        };
        assert!(
            matches!(err, ApiError::Unauthorized { .. }),
            "a principal-less token is 401 (re-mint), not 403 (you are known \
             and the answer is no)"
        );

        // The client has to be able to *tell* that re-minting is the fix, which
        // is what the RFC 6750 challenge says.
        let response = err.into_response();
        assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);
        let challenge = response
            .headers()
            .get(axum::http::header::WWW_AUTHENTICATE)
            .expect("401 carries a WWW-Authenticate challenge")
            .to_str()
            .unwrap()
            .to_string();
        assert!(
            challenge.contains(r#"error="invalid_token""#),
            "got: {challenge}"
        );
    }
}
