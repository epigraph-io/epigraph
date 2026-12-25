//! POST /oauth/token — OAuth2 token issuance.
//!
//! Supports:
//! - client_credentials with Ed25519 proof (agents) or client_secret (services),
//!   with NO refresh token (RFC 6749 section 4.4.3): the client mints again
//! - refresh_token (all client types; agents and services authenticate on it too).
//!   An agent or service chain is a legacy one, minted by `client_credentials`
//!   before it stopped issuing refresh tokens
//! - external provider grant types (registered via providers.toml; e.g. google_id_token, cloudflare_access_jwt)
//! - `urn:epigraph:grant:elevate`: a confirmed grant-mode elevation ticket, redeemed once
//!   for a short, refreshless, elevated access token (elevation plan EL-5)
//! - `urn:epigraph:grant:run-token`: a host delegator's short, refreshless, delegated token
//!   for an operated LLM agent (`oauth::run_token`)
//! - `urn:ietf:params:oauth:grant-type:token-exchange` (RFC 8693): a kernel token exchanged
//!   for a short, refreshless token whose audience is a federation extension
//!   (`oauth::token_exchange`)
//!
//! A confidential client that fails to authenticate (on `client_credentials`
//! or the refresh grant) is answered RFC 6749 section 5.2's `invalid_client`
//! ([`crate::errors::ApiError::OAuthInvalidClient`]), with one generic
//! description whichever check failed.

// UNSCOPED-POOL-EXEMPT: Pre-authentication by definition, and the largest such site. Token issuance is
// the step that MINTS the principal; a Viewer cannot precede it.

use axum::{
    body::Bytes,
    extract::State,
    http::{header::CONTENT_TYPE, HeaderMap, StatusCode},
    Json,
};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::errors::ApiError;
use crate::state::AppState;

/// Parse a token request from either `application/x-www-form-urlencoded` — the OAuth 2.0
/// standard body for the token endpoint (RFC 6749 §4.1.3), sent by claude.ai and other
/// RFC 6749 / remote-MCP clients — or `application/json`, used by EpiGraph's own agents.
/// Defaults to form-encoded when the Content-Type is absent, per the spec.
#[cfg(feature = "db")]
fn parse_token_request(headers: &HeaderMap, body: &[u8]) -> Result<TokenRequest, ApiError> {
    let ct = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if ct.starts_with("application/json") {
        serde_json::from_slice(body).map_err(|e| ApiError::BadRequest {
            message: format!("invalid JSON token request: {e}"),
        })
    } else {
        serde_urlencoded::from_bytes(body).map_err(|e| ApiError::BadRequest {
            message: format!("invalid form-encoded token request: {e}"),
        })
    }
}

#[derive(Deserialize)]
pub struct TokenRequest {
    pub grant_type: String,
    /// Public client identifier (hex-encoded public key for agents)
    pub client_id: Option<String>,
    /// For services: client secret
    pub client_secret: Option<String>,
    /// For agents: "urn:epigraph:ed25519"
    pub client_assertion_type: Option<String>,
    /// For agents: base64(timestamp || nonce || signature)
    pub client_assertion: Option<String>,
    /// For refresh: the refresh token
    pub refresh_token: Option<String>,
    /// Requested scopes (space-separated)
    pub scope: Option<String>,
    /// For google_id_token grant: the Google ID token JWT
    pub id_token: Option<String>,
    /// Generic external-provider assertion (preferred over id_token for non-Google).
    pub assertion: Option<String>,
    /// For authorization_code grant: the code returned to the client.
    pub code: Option<String>,
    /// For authorization_code grant: PKCE verifier.
    pub code_verifier: Option<String>,
    /// For authorization_code grant: must equal the redirect_uri used at /authorize.
    pub redirect_uri: Option<String>,
    /// For the elevate grant: the ticket `POST /api/v1/elevation/tickets` opened.
    pub ticket_id: Option<String>,
    /// For the elevate grant: the redeem secret shown once with that ticket (hex).
    pub redeem_secret: Option<String>,
    /// For the run-token grant: the principal's identity public key (64 hex).
    pub agent_public_key: Option<String>,
    /// For the run-token grant: free text naming the schedule or run (audit
    /// only, at most 64 characters).
    pub run_label: Option<String>,
    /// For the token-exchange grant (RFC 8693): the caller's kernel access token.
    pub subject_token: Option<String>,
    /// For the token-exchange grant: must be
    /// `urn:ietf:params:oauth:token-type:access_token`.
    pub subject_token_type: Option<String>,
    /// For the token-exchange grant: the federation extension the new token is for.
    pub audience: Option<String>,
    /// For the token-exchange grant: if present, must be
    /// `urn:ietf:params:oauth:token-type:access_token`.
    pub requested_token_type: Option<String>,
}

impl std::fmt::Debug for TokenRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenRequest")
            .field("grant_type", &self.grant_type)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("client_assertion_type", &self.client_assertion_type)
            .field(
                "client_assertion",
                &self.client_assertion.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field("scope", &self.scope)
            .field("id_token", &self.id_token.as_ref().map(|_| "<redacted>"))
            .field("assertion", &self.assertion.as_ref().map(|_| "<redacted>"))
            .field("code", &self.code.as_ref().map(|_| "<redacted>"))
            .field(
                "code_verifier",
                &self.code_verifier.as_ref().map(|_| "<redacted>"),
            )
            .field("redirect_uri", &self.redirect_uri)
            .field("ticket_id", &self.ticket_id)
            .field(
                "redeem_secret",
                &self.redeem_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("agent_public_key", &self.agent_public_key)
            .field("run_label", &self.run_label)
            .field(
                "subject_token",
                &self.subject_token.as_ref().map(|_| "<redacted>"),
            )
            .field("subject_token_type", &self.subject_token_type)
            .field("audience", &self.audience)
            .field("requested_token_type", &self.requested_token_type)
            .finish_non_exhaustive()
    }
}

/// The grant that redeems a confirmed grant-mode elevation ticket.
pub const ELEVATE_GRANT_TYPE: &str = "urn:epigraph:grant:elevate";

/// The longest an elevated access token lives (migration 125: a session lasts
/// at most 15 minutes; the token never outlives its session).
pub const ELEVATED_TOKEN_MAX_SECS: i64 = 900;

#[derive(Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: i64,
    /// Absent (not `null`) when the grant issues none: `client_credentials`
    /// (RFC 6749 section 4.4.3), the elevate, run-token and token-exchange
    /// grants never do. The refresh grant, the authorization-code exchange
    /// and the external-provider grants issue one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    pub scope: String,
    /// RFC 8693 section 2.2.1 `issued_token_type`: REQUIRED on a
    /// token-exchange response, absent on every other grant's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issued_token_type: Option<String>,
}

impl std::fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenResponse")
            .field("access_token", &"<redacted>")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field("scope", &self.scope)
            .field("issued_token_type", &self.issued_token_type)
            .finish_non_exhaustive()
    }
}

/// Pure allowlist decision for the `refresh_token` grant — re-evaluates the
/// provider's email allowlist against the persisted identity at refresh time.
///
/// This closes the revocation hole: the provision gate
/// ([`crate::oauth::providers::provision::provision_external_user_client`]) only
/// runs on a full ID-token / authorization grant, but `handle_refresh_token`
/// rotates a fresh 30-day refresh token on every call keyed solely on possession
/// of a valid refresh token. Without re-checking here, an identity removed from
/// the allowlist would keep renewing access indefinitely (status flip is the only
/// other stop). Re-running the SAME `email_is_allowed` predicate makes the gate
/// comment's "removed identities stop authenticating" guarantee true for refresh.
///
/// Returns `true` (issue tokens normally — SKIP the gate) when:
/// * `client_id` has no `':'` (not a `{provider}:{subject}` external client —
///   agent client_ids are hex pubkeys, service / DCR are `epigraph_{hex}`; gating
///   these would lock agents/services out of refresh), OR
/// * the prefix resolves to no registered provider via [`ProviderRegistry::by_name`]
///   (unknown / removed provider — there is no allowlist left to consult here; whole-
///   provider de-authorization is an operational `status='suspended'` action), OR
/// * the resolved provider configures no allowlist (both lists empty) **AND**
///   `allow_all_identities` is explicitly true. PR-02 inverted this arm: with an
///   empty allowlist and the flag false it now returns `false` (DENY), matching
///   [`crate::oauth::providers::provision::provision_external_user_client`].
///   Leaving it allow-all would have meant every already-provisioned client kept
///   refreshing forever on an instance that had just been locked down — the
///   provision gate never runs again for a client that already exists.
///
/// Returns `false` (DENY) only when an external client's provider HAS a configured
/// allowlist and `persisted_email` (from `oauth_clients.legal_contact_email`, `""`
/// when NULL) is not on it. `email_verified` is deliberately NOT consulted: it lives
/// only on the original assertion (not on `OAuthClientRow`), verification was already
/// enforced at provision time and does not lapse, and defaulting a missing flag to
/// `false` would lock out every external client on rotation.
///
/// Gated on `feature = "db"` to match its only production caller
/// (`handle_refresh_token` / `handle_authorization_code`); without the gate it is
/// dead code under `--no-default-features` and trips `clippy -D warnings`.
#[cfg(feature = "db")]
fn refresh_allowed(
    registry: &crate::oauth::providers::ProviderRegistry,
    client_id: &str,
    persisted_email: &str,
    allow_all_identities: bool,
) -> bool {
    // Provider names are validated to `[a-z0-9-]+` (cannot contain ':'), so the
    // FIRST ':' is the correct prefix splitter even when a subject embeds colons.
    let Some((prefix, _)) = client_id.split_once(':') else {
        return true; // non-external client (agent / service / DCR) — skip the gate.
    };
    let Some(provider) = registry.by_name(prefix) else {
        return true; // unknown / removed provider — no allowlist to consult.
    };
    let allowed_emails = provider.allowed_emails();
    let allowed_domains = provider.allowed_domains();
    if allowed_emails.is_empty() && allowed_domains.is_empty() {
        // No allowlist. Fail closed unless the operator opted out explicitly —
        // otherwise de-allowlisting an instance would leave every existing
        // external client refreshing indefinitely.
        return allow_all_identities;
    }
    crate::oauth::providers::config::email_is_allowed(
        persisted_email,
        allowed_emails,
        allowed_domains,
    )
}

/// Resolve (materialising if necessary) the `agents.id` that this OAuth client
/// speaks as, and link the client to it.
///
/// Called from all four production token-mint sites — `handle_client_credentials`,
/// `handle_refresh_token`, `handle_authorization_code` here, and
/// `providers::provision::provision_external_user` — so that
/// `AuthContext.agent_id` is non-null on every authenticated request. Before
/// PR-02 these passed `client.agent_id` straight through, and nothing ever
/// populated it for a client created by `/oauth/register` or by external
/// provisioning, so `require_group_admin` rejected every caller in practice.
///
/// The COLD path runs in one transaction: the `SELECT ... FOR UPDATE` on
/// `oauth_clients`, the `agents` upsert, the write-once link and the
/// personal-group bootstrap either all land or none do.
///
/// The WARM path does no transaction. `client_agent_id` is
/// `oauth_clients.agent_id` from the row the caller already loaded to
/// authenticate this request, which is exactly the value the transaction would
/// re-read; taking it as an argument avoids `BEGIN; SELECT … FOR UPDATE;
/// COMMIT;` — three round-trips plus a row-level lock that serialises
/// concurrent mints for one client — on every refresh, forever, for a value the
/// caller is holding. It does ONE read: the operated-agent refusal below.
///
/// # Operated agents are stdio-only (migration 107)
///
/// Both paths end in [`refuse_operated_agent`]: an agent with ANY operator
/// link record (`epigraph_operator_of_author`: acting, retired, or with its
/// membership revoked) gets no token, in every grant arm, because this
/// function is the one choke point all four mint sites share. An operated
/// agent's writer membership puts its operator's personal group in the
/// `Viewer` of any token minted for it, so an OAuth token would carry the
/// operator's write authority onto the HTTP surface. A link-time "has no OAuth
/// client" check would not be enough — a client can be approved after the
/// link — so the refusal is at issuance, re-read on every mint.
///
/// The refusal keys on the link RECORD, not on the acting read
/// (`epigraph_operator_actor`), because what reaches the HTTP surface is the
/// agent's MEMBERSHIP, and the acting read can answer "not acting" while that
/// membership is live: a retired link over a writer row that predates it, or
/// (migration 107 section 5) an acting link whose operator's own row was
/// revoked. Keying on the acting read handed both a token that carried the
/// operator group's write authority. A linked agent is stdio-only whatever the
/// state of its link.
///
/// This is on the write path of every token mint, so a failure here is an
/// authentication failure — it is deliberately NOT best-effort.
///
/// # Errors
/// Returns `ApiError::Forbidden` for an operated agent, and when the
/// principal's personal-group membership is revoked (migration 105: the
/// provisioning step refuses to restore it). Returns `ApiError::InternalError`
/// if the transaction cannot be opened or committed, if the principal cannot be
/// materialised, or if the operated-agent check fails.
#[cfg(feature = "db")]
pub(crate) async fn principal_agent_id(
    state: &AppState,
    client_row_id: uuid::Uuid,
    client_agent_id: Option<uuid::Uuid>,
) -> Result<uuid::Uuid, ApiError> {
    let agent_id = match client_agent_id {
        Some(agent_id) => agent_id,
        None => materialise_principal_agent(state, client_row_id).await?,
    };
    refuse_operated_agent(state, agent_id).await?;
    Ok(agent_id)
}

/// Whether an access token minted with a refresh token carries that refresh
/// token's family (`fam`). Only for a HUMAN client: the family is what a
/// later elevation session binds to, an agent never elevates, and a family on
/// an agent or service token could only cost that resolution a database round
/// trip that answers "no". A grant that issues no refresh token binds nothing.
///
/// The rule holds at every mint site, so a token's binding never depends on
/// which grant minted it: `handle_authorization_code` and the external grant
/// (`provision_external_user`, human by construction) bind to the refresh row
/// they insert, `handle_refresh_token` to the chain it rotates, and
/// `handle_client_credentials` (agent and service clients only) binds nothing.
pub(crate) fn binds_refresh_family(client_type: &str) -> bool {
    client_type == "human"
}

/// Refuse to mint a token for an agent with any operator link record. See
/// [`principal_agent_id`]. A RETIRED link refuses too: `epigraph_link_retired_agent`
/// creates no membership, but a writer row that predates the retire, or one a
/// concurrent roster write added, would otherwise ride the token onto HTTP.
///
/// The author-binding allowlist (migration 149) is deliberately NOT consulted
/// here: an allowlisted client's agent is bound to a human, not operated, so
/// it keeps minting; and an allowlisted agent that also holds a link record is
/// refused here like any other. The registry IS read on the request path, for
/// one kind of token only: a delegated run token's `dlg` delegator, through
/// `AgentRepository::delegated_principal_pool` (the REST bearer middlewares
/// and the MCP dispatch, on every request that carries one), and at mint by
/// the run-token grant (`oauth::run_token`), which asks the same question
/// before it issues one. This function stays the refusal for every other
/// grant.
///
/// # Errors
/// `ApiError::Forbidden` naming the operator; `ApiError::InternalError` if the
/// check itself fails (fail closed — no token on an unanswered question).
#[cfg(feature = "db")]
async fn refuse_operated_agent(state: &AppState, agent_id: uuid::Uuid) -> Result<(), ApiError> {
    use epigraph_db::repos::agent::AgentRepository;

    match AgentRepository::operator_of_author_pool(&state.db_pool, agent_id).await {
        Ok(None) => Ok(()),
        Ok(Some(link)) => {
            tracing::warn!(
                agent_id = %agent_id,
                operator_id = %link.operator_id,
                retired = link.retired,
                "token refused: the agent is operated (migration 107) and operated agents are \
                 stdio-only"
            );
            Err(ApiError::Forbidden {
                reason: format!(
                    "agent {agent_id} is operated by {} and operated agents are stdio-only: a \
                     token for it would carry the operator's write authority onto the HTTP \
                     surface",
                    link.operator_id
                ),
            })
        }
        Err(e) => Err(ApiError::InternalError {
            message: format!("Failed to check whether agent {agent_id} is operated: {e}"),
        }),
    }
}

/// The COLD path of [`principal_agent_id`]: materialise the client's agent and
/// link it, in one transaction.
#[cfg(feature = "db")]
async fn materialise_principal_agent(
    state: &AppState,
    client_row_id: uuid::Uuid,
) -> Result<uuid::Uuid, ApiError> {
    use epigraph_db::repos::agent::AgentRepository;

    let mut tx = state
        .db_pool
        .begin()
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("Failed to open principal transaction: {e}"),
        })?;

    // `client_type` is read from the locked row inside `ensure_for_client`
    // rather than passed in: a caller cannot then pass one inconsistent with
    // what is stored (`providers::provision` used to hardcode "human").
    // A revoked personal membership is a REFUSAL (migration 105), not a server
    // fault: `ensure_for_client`'s last step is `ensure_personal_group`, which
    // no longer restores a revoked row. The transaction is aborted by the RAISE,
    // so the client stays UNLINKED and every later mint refuses the same way
    // until an operator restores the membership — loud, and reversible.
    //
    // A refusal to ADOPT an agent row whose key is computable from public
    // inputs (an LLM identity or a name-derived author node, backlog 55fba366)
    // is a designed denial too: `DbError::Refused`, answered 403 by kind.
    let agent_id = AgentRepository::ensure_for_client(&mut tx, client_row_id)
        .await
        .map_err(|e| match e {
            e if e.is_personal_group_refusal() => ApiError::from(e),
            e @ epigraph_db::DbError::Refused { .. } => ApiError::from(e),
            other => ApiError::InternalError {
                message: format!("Failed to resolve principal agent: {other}"),
            },
        })?;

    tx.commit().await.map_err(|e| ApiError::InternalError {
        message: format!("Failed to commit principal transaction: {e}"),
    })?;

    Ok(agent_id.as_uuid())
}

/// POST /oauth/token
#[cfg(feature = "db")]
pub async fn token_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<TokenResponse>), ApiError> {
    let req = parse_token_request(&headers, &body)?;
    let basic_attempted = attempted_basic_auth(&headers);
    dispatch_grant(&state, &req)
        .await
        .map_err(|e| with_basic_attempt(e, basic_attempted))
}

/// Whether the request carried `Authorization: Basic ...` (RFC 6749 section
/// 2.3.1's `client_secret_basic`). This server does not accept it (its
/// metadata advertises `client_secret_post` and `none`), but RFC 6749 section
/// 5.2 still requires an `invalid_client` answered to such a client to be a
/// 401 with a `WWW-Authenticate` challenge for the scheme it tried.
#[cfg(feature = "db")]
fn attempted_basic_auth(headers: &HeaderMap) -> bool {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_whitespace().next())
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("basic"))
}

/// `e`, with an `invalid_client` refusal marked as answered to a client that
/// tried HTTP Basic (see [`attempted_basic_auth`]), and its description
/// saying where the credential goes instead. Every other error is unchanged.
#[cfg(feature = "db")]
fn with_basic_attempt(e: ApiError, basic_attempted: bool) -> ApiError {
    match e {
        ApiError::OAuthInvalidClient { .. } if basic_attempted => ApiError::OAuthInvalidClient {
            description: format!(
                "{CLIENT_AUTH_FAILED}; HTTP Basic client authentication is not accepted, send \
                 the client credential in the request body (client_secret_post)"
            ),
            basic_attempted: true,
        },
        other => other,
    }
}

/// The grant handler for `req.grant_type`.
#[cfg(feature = "db")]
async fn dispatch_grant(
    state: &AppState,
    req: &TokenRequest,
) -> Result<(StatusCode, Json<TokenResponse>), ApiError> {
    match req.grant_type.as_str() {
        "client_credentials" => handle_client_credentials(state, req).await,
        "refresh_token" => handle_refresh_token(state, req).await,
        "authorization_code" => handle_authorization_code(state, req).await,
        ELEVATE_GRANT_TYPE => handle_elevate_grant(state, req).await,
        crate::oauth::run_token::RUN_TOKEN_GRANT_TYPE => {
            crate::oauth::run_token::handle_run_token_grant(state, req).await
        }
        epigraph_auth::TOKEN_EXCHANGE_GRANT_TYPE => {
            crate::oauth::token_exchange::handle_token_exchange_grant(state, req).await
        }
        other => {
            // Look up an external provider by grant_type.
            if let Some(provider) = state.providers.by_grant_type(other) {
                handle_external_grant(state, provider, req).await
            } else {
                Err(ApiError::BadRequest {
                    message: format!("Unsupported grant_type: {other}"),
                })
            }
        }
    }
}

#[cfg(not(feature = "db"))]
pub async fn token_endpoint(
    State(_state): State<AppState>,
    _headers: HeaderMap,
    _body: Bytes,
) -> Result<(StatusCode, Json<TokenResponse>), ApiError> {
    Err(ApiError::ServiceUnavailable {
        service: "database required for OAuth2".to_string(),
    })
}

#[cfg(feature = "db")]
async fn handle_external_grant(
    state: &AppState,
    provider: std::sync::Arc<dyn crate::oauth::providers::ExternalIdentityProvider>,
    req: &TokenRequest,
) -> Result<(StatusCode, Json<TokenResponse>), ApiError> {
    use crate::oauth::providers::{provision_external_user, ProviderError};

    let assertion =
        req.assertion
            .as_deref()
            .or(req.id_token.as_deref())
            .ok_or(ApiError::BadRequest {
                message: "assertion required".into(),
            })?;

    let identity = match provider.validate(assertion).await {
        Ok(id) => id,
        Err(e) => {
            crate::oauth::providers::provision::emit_oauth_audit(
                &state.db_pool,
                "oauth_assertion_rejected",
                false,
                serde_json::json!({
                    "provider": provider.name(),
                    "grant_type": req.grant_type,
                    "reason": format!("{e}"),
                }),
            );
            return Err(match e {
                ProviderError::InvalidAssertion(msg) => ApiError::Unauthorized { reason: msg },
                ProviderError::JwksFetch(msg) => {
                    crate::oauth::providers::jwks_unavailable("external_grant", &msg)
                }
                ProviderError::Upstream(msg) => {
                    crate::oauth::providers::upstream_bad_gateway("external_grant", &msg)
                }
                ProviderError::Config(msg) => ApiError::InternalError { message: msg },
            });
        }
    };

    provision_external_user(
        state,
        provider.as_ref(),
        &identity,
        req.scope.as_deref(),
        crate::oauth::scopes::MintGrant::ExternalAssertion,
    )
    .await
}

// ── Agent assertion verification ─────────────────────────────────────────

/// Maximum age of an assertion timestamp (past). Assertions older than this are rejected.
const ASSERTION_MAX_AGE_SECS: u64 = 300; // 5 minutes
/// Maximum clock skew into the future. Assertions timestamped further ahead are rejected.
const ASSERTION_MAX_FUTURE_SECS: u64 = 30;

/// How long past an assertion's timestamp its nonce is kept (migration 213):
/// the freshness window plus a margin for clock skew between this host, which
/// enforces the window, and the database, which prunes on its own clock.
const ASSERTION_NONCE_RETENTION_SECS: u64 = ASSERTION_MAX_AGE_SECS + 60;
// A nonce must outlive the window in which its assertion is accepted, and stay
// under the definer's one-hour bound (AN03) even for a timestamp at the
// future-skew limit.
const _: () = assert!(
    ASSERTION_NONCE_RETENTION_SECS > ASSERTION_MAX_AGE_SECS
        && ASSERTION_NONCE_RETENTION_SECS + ASSERTION_MAX_FUTURE_SECS < 3600
);

/// The parts of an assertion that [`verify_agent_assertion`] has verified.
/// (Its only non-test reader, the nonce record, needs the database.)
#[cfg_attr(not(feature = "db"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VerifiedAssertion {
    /// Seconds since the Unix epoch, as signed.
    timestamp: u64,
    /// The signed 16-byte nonce.
    nonce: [u8; 16],
    /// The 32-byte Ed25519 public key the signature verified under: the key
    /// the nonce is spent under (migration 213), whatever spelling of it the
    /// client row's `client_id` carries.
    public_key: [u8; 32],
    /// Which message the signature verified over (version 2 is bound to this
    /// issuer; version 1 is not).
    version: crate::oauth::assertion::AssertionVersion,
}

/// Verify an Ed25519 agent assertion for the client_credentials grant.
///
/// Assertion format: `timestamp(8B big-endian) || nonce(16B) || Ed25519_signature(64B)`.
/// The signature covers, tried in this order:
/// 1. version 2: `epigraph_crypto::oauth_assertion_message(issuer, timestamp, nonce)`,
///    where `issuer` is this server's published issuer
///    ([`crate::oauth::metadata::issuer`]), so the assertion is good here only;
/// 2. version 1 (deprecated): the bare `timestamp || nonce` (24 bytes).
///
/// The version that verified is returned; whether version 1 is still
/// accepted is the caller's decision (`EPIGRAPH_ASSERTION_V1`, see
/// [`crate::oauth::assertion`]).
///
/// Security properties:
/// - Real Ed25519 verification via `verify_strict` (rejects small-subgroup attacks)
/// - Timestamp freshness: max 5 minutes old, max 30 seconds into the future
///
/// This check is stateless. SINGLE USE is enforced by the caller,
/// [`authenticate_confidential_client`], which records the returned nonce
/// under the returned public key (migration 213) and refuses a
/// `(public key, nonce)` already recorded, so a
/// captured assertion cannot be replayed inside its window.
fn verify_agent_assertion(
    assertion_bytes: &[u8],
    pub_key_bytes: &[u8],
    client_id_str: &str,
    issuer: &str,
) -> Result<VerifiedAssertion, ApiError> {
    use crate::oauth::assertion::AssertionVersion;

    if assertion_bytes.len() != 88 {
        return Err(ApiError::BadRequest {
            message: format!(
                "client_assertion must be exactly 88 bytes (got {})",
                assertion_bytes.len()
            ),
        });
    }

    let pub_key: [u8; 32] = pub_key_bytes.try_into().map_err(|_| ApiError::BadRequest {
        message: "agent public key must be exactly 32 bytes".to_string(),
    })?;

    // Check timestamp freshness (asymmetric: 30s future, 5min past)
    let timestamp_bytes: [u8; 8] = assertion_bytes[..8]
        .try_into()
        .expect("slice is exactly 8 bytes");
    let assertion_ts = u64::from_be_bytes(timestamp_bytes);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    if assertion_ts > now + ASSERTION_MAX_FUTURE_SECS {
        tracing::warn!(
            client_id = %client_id_str,
            "Agent assertion rejected: timestamp {assertion_ts} is too far in the future (now={now})"
        );
        return Err(ApiError::Unauthorized {
            reason: "client_assertion timestamp is in the future".to_string(),
        });
    }
    if now.saturating_sub(assertion_ts) > ASSERTION_MAX_AGE_SECS {
        tracing::warn!(
            client_id = %client_id_str,
            "Agent assertion rejected: timestamp {assertion_ts} is too old (now={now})"
        );
        return Err(ApiError::Unauthorized {
            reason: format!(
                "client_assertion timestamp too old ({}s), max {}s",
                now - assertion_ts,
                ASSERTION_MAX_AGE_SECS
            ),
        });
    }

    let nonce: [u8; 16] = assertion_bytes[8..24]
        .try_into()
        .expect("slice is exactly 16 bytes");
    let sig_bytes: [u8; 64] = assertion_bytes[24..88]
        .try_into()
        .expect("slice is exactly 64 bytes");

    let verifying_key =
        ed25519_dalek::VerifyingKey::from_bytes(&pub_key).map_err(|e| ApiError::BadRequest {
            message: format!("Invalid Ed25519 public key: {e}"),
        })?;
    let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);

    // Version 2 (bound to this issuer) first, then the deprecated bare
    // `timestamp || nonce` (24 bytes).
    let v2_message = epigraph_crypto::oauth_assertion_message(issuer, assertion_ts, &nonce);
    let version = if verifying_key.verify_strict(&v2_message, &signature).is_ok() {
        AssertionVersion::V2
    } else if verifying_key
        .verify_strict(&assertion_bytes[..24], &signature)
        .is_ok()
    {
        AssertionVersion::V1
    } else {
        tracing::warn!(
            client_id = %client_id_str,
            "Agent assertion rejected: Ed25519 signature verification failed (neither the \
             version-2 message for this issuer nor the version-1 message)"
        );
        return Err(ApiError::Unauthorized {
            reason: "Ed25519 signature verification failed".to_string(),
        });
    };

    Ok(VerifiedAssertion {
        timestamp: assertion_ts,
        nonce,
        public_key: verifying_key.to_bytes(),
        version,
    })
}

/// Log and count one ACCEPTED version-1 agent assertion (its nonce already
/// spent, so a replay never counts): a warning naming the client and one
/// `security_events` row ([`crate::oauth::assertion::V1_ACCEPTED_EVENT`]),
/// the measurement an operator reads before setting
/// `EPIGRAPH_ASSERTION_V1=refuse`. Unattributed (`agent_id` NULL, which the
/// append policy always admits); the client is in `details`. A failure to
/// write the row only warns: the count is not authority.
#[cfg(feature = "db")]
async fn record_v1_assertion(
    state: &AppState,
    client: &epigraph_db::repos::oauth_client::OAuthClientRow,
    grant_type: &str,
) {
    use epigraph_db::repos::security_event::{SecurityEventRepository, SecurityEventRow};
    tracing::warn!(
        client_id = %client.client_id,
        grant_type,
        "Agent assertion accepted as VERSION 1 (signed over the bare timestamp and nonce, \
         bound to no issuer): the client must sign the version-2 message before \
         EPIGRAPH_ASSERTION_V1=refuse"
    );
    let row = SecurityEventRow {
        id: uuid::Uuid::new_v4(),
        event_type: crate::oauth::assertion::V1_ACCEPTED_EVENT.to_string(),
        agent_id: None,
        success: Some(true),
        details: serde_json::json!({
            "client_id": client.client_id,
            "client_row": client.id,
            "agent_id": client.agent_id,
            "grant_type": grant_type,
        }),
        ip_address: None,
        user_agent: None,
        correlation_id: None,
        created_at: Utc::now(),
    };
    if let Err(e) = SecurityEventRepository::log(&state.db_pool, row).await {
        tracing::warn!(
            client_id = %client.client_id,
            error = %e,
            "could not record the version-1 agent assertion measurement"
        );
    }
}

/// Record a VERIFIED assertion's nonce under the public key it verified with
/// and refuse a replay (migration 213). Keyed by the key, not by `client`'s
/// row, so a second client row spelling the same key in another hex case
/// cannot re-spend it. Runs only after
/// [`verify_agent_assertion`] has passed, so an unauthenticated request never
/// writes a row. Fails CLOSED: a database error refuses the assertion.
#[cfg(feature = "db")]
async fn consume_assertion_nonce(
    state: &AppState,
    client: &epigraph_db::repos::oauth_client::OAuthClientRow,
    verified: VerifiedAssertion,
) -> Result<(), ApiError> {
    let keep_until = verified
        .timestamp
        .saturating_add(ASSERTION_NONCE_RETENTION_SECS);
    let expires_at =
        chrono::DateTime::<Utc>::from_timestamp(i64::try_from(keep_until).unwrap_or(i64::MAX), 0)
            .ok_or(ApiError::BadRequest {
            message: "client_assertion timestamp out of range".to_string(),
        })?;
    let outcome = epigraph_db::AssertionNonceRepository::consume(
        &state.db_pool,
        &verified.public_key,
        &verified.nonce,
        expires_at,
    )
    .await
    .map_err(|e| ApiError::InternalError {
        message: format!("recording the assertion nonce failed: {e}"),
    })?;
    match outcome {
        epigraph_db::NonceConsumption::Recorded => Ok(()),
        epigraph_db::NonceConsumption::Replay => {
            tracing::warn!(
                client_id = %client.client_id,
                "Agent assertion rejected: nonce already used (replay)"
            );
            Err(ApiError::Unauthorized {
                reason: "client_assertion has already been used".to_string(),
            })
        }
        // Fresh on this host's clock, but its retention has already passed
        // on the database clock: the clocks disagree by more than the
        // retention margin. Refused (the nonce could not be recorded), and
        // reported as skew so an operator is not sent hunting a replay.
        epigraph_db::NonceConsumption::Expired => {
            tracing::error!(
                client_id = %client.client_id,
                assertion_ts = verified.timestamp,
                "Agent assertion rejected: its nonce retention has already passed on the \
                 database clock; the API host and database clocks are skewed by more than \
                 the retention margin"
            );
            Err(ApiError::Unauthorized {
                reason: "client_assertion expired (server clock skew)".to_string(),
            })
        }
    }
}

/// Refuse an agent assertion whose key is held by an agent that is NOT a
/// signature verifier (backlog 57943a39): any `key_kind` but `ed25519`, the
/// rule the claim and edge verifiers apply to a bare key and
/// `AgentRepository::public_key_if_signer` applies by id.
///
/// * `seed-derived` (migration 230): `BLAKE3(<public seed>)`, such as an
///   ingested author's name key, so anyone who knows the seed can sign.
/// * `derived`: the unkeyed LLM identity (`BLAKE3("llm-agent:{model}:{prompt
///   hash}")`, migration 161 section 7), equally computable, which 230 could
///   not re-mark; a host-registered identity, whose key never signs (D1:
///   its signatures bind through a separate `signing` key, and the host
///   authenticates with secret-based clients, not assertions); and the keyless
///   OAuth principal's placeholder. None of these is a credential.
///
/// A key no agent holds is NOT refused: an `/oauth/register` agent client
/// presents a key of its own and is linked to a separate `derived` principal
/// (`blake3::derive_key` over the client row id) at mint time
/// (`AgentRepository::ensure_for_client`), so its own key has no agents row.
/// Runs after the signature verifies (an unauthenticated request learns
/// nothing) and before the nonce is recorded. Shared by the
/// `client_credentials` and refresh grants through
/// [`authenticate_confidential_client`]. Fails CLOSED on a database error.
#[cfg(feature = "db")]
async fn refuse_non_verifier_agent_key(
    state: &AppState,
    client: &epigraph_db::repos::oauth_client::OAuthClientRow,
    public_key: &[u8; 32],
) -> Result<(), ApiError> {
    let kind =
        epigraph_db::AgentRepository::key_kind_of_public_key(&state.db_pool, public_key.as_slice())
            .await
            .map_err(|e| ApiError::InternalError {
                message: format!("reading the assertion key's kind failed: {e}"),
            })?;
    match kind.as_deref() {
        None | Some("ed25519") => Ok(()),
        Some(other) => {
            tracing::warn!(
                client_id = %client.client_id,
                key_kind = other,
                "Agent assertion rejected: the key is not a signature verifier"
            );
            Err(ApiError::Unauthorized {
                reason: format!(
                    "the client's key is a '{other}' agent key, which is not a signature \
                     verifier, so it authenticates nothing; register a random Ed25519 key"
                ),
            })
        }
    }
}

/// Access-token lifetime by client type: agent 15 min, human 1 h, service 1 h;
/// an unknown type gets the shortest. The ONE table, used by the
/// `client_credentials`, `refresh_token` and `authorization_code` grants, which
/// each used to carry their own copy.
#[cfg(feature = "db")]
fn access_token_ttl(client_type: &str) -> Duration {
    match client_type {
        "agent" => Duration::minutes(15),
        "human" => Duration::hours(1),
        "service" => Duration::hours(1),
        _ => Duration::minutes(15),
    }
}

/// Refresh-token lifetime by client type: agent 24 h, human 30 d, service
/// 90 d; an unknown type gets the shortest. Used by the `refresh_token` and
/// `authorization_code` grants (`client_credentials` issues no refresh token;
/// the agent and service rows cap the rotation of legacy chains it minted
/// before). The refresh rotation's database-side expiry cap
/// mirrors this table (`rotation_caps_each_client_types_successor_at_its_refresh_ttl`
/// in `epigraph-db/tests/app_role_table_lockdown.rs`); change both together.
#[cfg(feature = "db")]
fn refresh_token_ttl(client_type: &str) -> Duration {
    match client_type {
        "agent" => Duration::hours(24),
        "human" => Duration::days(30),
        "service" => Duration::days(90),
        _ => Duration::hours(24),
    }
}

/// Whether `client_type` is a CONFIDENTIAL client: one that holds a credential
/// of its own (an agent's Ed25519 key, a service's secret) and so must present
/// it on the `client_credentials` grant and on the refresh grant (RFC 6749
/// section 6). Human clients are public: their chains come from a consent.
#[cfg(feature = "db")]
fn is_confidential_client(client_type: &str) -> bool {
    matches!(client_type, "agent" | "service")
}

/// Verify the credential a confidential client presents on `req`: a fresh
/// Ed25519 assertion under the agent's key (its `client_id` is the hex public
/// key), or the service's secret, compared in constant time against the
/// stored hash. The ONE credential check, shared by the `client_credentials`
/// grant and the refresh grant, so a later secret rotation or key change cuts
/// both. An agent assertion is single use across both grants: its nonce is
/// recorded once it verifies (migration 213), so a replay is refused.
///
/// # Errors
/// [`invalid_client`] (RFC 6749 section 5.2) for a missing, malformed or
/// wrong credential, an agent assertion already used, or a client that is not
/// confidential (see [`is_confidential_client`]); the specific reason is
/// logged, never answered. `ApiError::InternalError` when the nonce cannot be
/// recorded or a service has no stored hash (fail closed; not the client's
/// fault, so not `invalid_client`).
#[cfg(feature = "db")]
async fn authenticate_confidential_client(
    state: &AppState,
    client: &epigraph_db::repos::oauth_client::OAuthClientRow,
    req: &TokenRequest,
) -> Result<(), ApiError> {
    match verify_client_credential(state, client, req).await {
        Err(refused @ (ApiError::BadRequest { .. } | ApiError::Unauthorized { .. })) => {
            tracing::warn!(
                client_id = %client.client_id,
                client_type = %client.client_type,
                grant_type = %req.grant_type,
                reason = %refused,
                "confidential client authentication failed"
            );
            Err(invalid_client())
        }
        other => other,
    }
}

/// The description every `invalid_client` refusal carries: generic, so the
/// answer does not say which check failed (unknown client, missing, malformed
/// or wrong credential, replayed assertion). The reason is in the log.
#[cfg(feature = "db")]
const CLIENT_AUTH_FAILED: &str = "client authentication failed";

/// RFC 6749 section 5.2 `invalid_client` for a confidential client that did
/// not authenticate (see [`ApiError::OAuthInvalidClient`]).
#[cfg(feature = "db")]
fn invalid_client() -> ApiError {
    ApiError::OAuthInvalidClient {
        description: CLIENT_AUTH_FAILED.to_string(),
        basic_attempted: false,
    }
}

/// The credential check itself, for [`authenticate_confidential_client`],
/// which turns its client-side refusals (`BadRequest`, `Unauthorized`, each
/// naming its reason) into one `invalid_client`.
#[cfg(feature = "db")]
async fn verify_client_credential(
    state: &AppState,
    client: &epigraph_db::repos::oauth_client::OAuthClientRow,
    req: &TokenRequest,
) -> Result<(), ApiError> {
    match client.client_type.as_str() {
        "agent" => {
            let assertion_type =
                req.client_assertion_type
                    .as_deref()
                    .ok_or(ApiError::BadRequest {
                        message: "client_assertion_type required for agents".to_string(),
                    })?;
            if assertion_type != "urn:epigraph:ed25519" {
                return Err(ApiError::BadRequest {
                    message: "Agents must use urn:epigraph:ed25519 assertion type".to_string(),
                });
            }
            let assertion = req
                .client_assertion
                .as_deref()
                .ok_or(ApiError::BadRequest {
                    message: "client_assertion required for agents".to_string(),
                })?;
            let assertion_bytes =
                base64::Engine::decode(&base64::engine::general_purpose::STANDARD, assertion)
                    .map_err(|_| ApiError::BadRequest {
                        message: "Invalid base64 in client_assertion".to_string(),
                    })?;
            let pub_key_bytes =
                hex::decode(&client.client_id).map_err(|_| ApiError::BadRequest {
                    message: "client_id must be hex-encoded public key for agents".to_string(),
                })?;
            let verified = verify_agent_assertion(
                &assertion_bytes,
                &pub_key_bytes,
                &client.client_id,
                crate::oauth::metadata::issuer(state),
            )?;
            let v1 = verified.version == crate::oauth::assertion::AssertionVersion::V1;
            if v1 && state.assertion_v1 == crate::oauth::assertion::AssertionV1Policy::Refuse {
                // Before the nonce is spent: a refused assertion writes nothing.
                tracing::warn!(
                    client_id = %client.client_id,
                    "Agent assertion rejected: a version-1 assertion (bound to no issuer) \
                     while EPIGRAPH_ASSERTION_V1=refuse"
                );
                return Err(ApiError::Unauthorized {
                    reason: "client_assertion is version 1 (bound to no issuer); sign the \
                             version-2 message"
                        .to_string(),
                });
            }
            refuse_non_verifier_agent_key(state, client, &verified.public_key).await?;
            consume_assertion_nonce(state, client, verified).await?;
            if v1 {
                record_v1_assertion(state, client, &req.grant_type).await;
            }
        }
        "service" => {
            let secret = req.client_secret.as_deref().ok_or(ApiError::BadRequest {
                message: "client_secret required for service clients".to_string(),
            })?;
            let secret_bytes = hex::decode(secret).map_err(|_| ApiError::BadRequest {
                message: "client_secret must be hex-encoded".to_string(),
            })?;
            let hash = blake3::hash(&secret_bytes);
            let stored_hash =
                client
                    .client_secret_hash
                    .as_deref()
                    .ok_or(ApiError::InternalError {
                        message: "Service client has no stored secret hash".to_string(),
                    })?;
            let ct_eq: bool =
                subtle::ConstantTimeEq::ct_eq(hash.as_bytes().as_slice(), stored_hash).into();
            if !ct_eq {
                return Err(ApiError::Unauthorized {
                    reason: "Invalid client_secret".to_string(),
                });
            }
        }
        _ => {
            return Err(ApiError::Unauthorized {
                reason: "not a confidential client".to_string(),
            });
        }
    }
    Ok(())
}

#[cfg(feature = "db")]
async fn handle_client_credentials(
    state: &AppState,
    req: &TokenRequest,
) -> Result<(StatusCode, Json<TokenResponse>), ApiError> {
    use epigraph_db::repos::oauth_client::OAuthClientRepository;

    // RFC 6749 section 5.2: no client identification and an unknown client
    // are `invalid_client`, with the same generic description as a wrong
    // credential. This does NOT hide which client ids exist: a known client
    // that is not active (403 below) or not confidential (400 `BadRequest`
    // below) still answers differently, as it did before this grant answered
    // `invalid_client`. It only stops the answer saying which credential check
    // failed for a confidential client.
    //
    // The two refusals before the client lookup are anonymous and cheap to
    // provoke, so they log at info, and never the presented id itself (a
    // caller-chosen string, sometimes a pasted secret): only its length.
    let Some(client_id_str) = req.client_id.as_deref() else {
        tracing::info!(
            grant_type = %req.grant_type,
            reason = "no client_id",
            "confidential client authentication failed"
        );
        return Err(invalid_client());
    };

    let Some(client) = OAuthClientRepository::get_by_client_id(&state.db_pool, client_id_str)
        .await
        .map_err(|e| ApiError::InternalError {
            message: e.to_string(),
        })?
    else {
        tracing::info!(
            client_id_len = client_id_str.len(),
            grant_type = %req.grant_type,
            reason = "unknown or not active client_id",
            "confidential client authentication failed"
        );
        return Err(invalid_client());
    };

    if client.status != "active" {
        return Err(ApiError::Forbidden {
            reason: format!("Client status is '{}', must be 'active'", client.status),
        });
    }

    // Credential verification based on client type (the same check the
    // refresh grant runs for these two types).
    if !is_confidential_client(&client.client_type) {
        return Err(ApiError::BadRequest {
            message: "client_credentials grant not supported for this client type".to_string(),
        });
    }
    authenticate_confidential_client(state, &client, req).await?;

    let ttl = access_token_ttl(&client.client_type);

    // Effective scopes = intersection of requested and granted, through the
    // mint chokepoint (never the elevation scope; the admin-only scopes per
    // migration 128's switch).
    // A retired scope in the request is dropped (`epigraph_auth::requested_scopes`);
    // a request naming nothing else means "as granted".
    let requested_scopes = {
        let granted = &client.granted_scopes;
        match epigraph_auth::requested_scopes(req.scope.as_deref()) {
            Some(requested) => requested
                .into_iter()
                .filter(|s| granted.contains(s))
                .collect::<Vec<_>>(),
            None => granted.clone(),
        }
    };
    let effective_scopes = crate::oauth::scopes::grantable(
        state,
        client.id,
        requested_scopes,
        crate::oauth::scopes::MintGrant::ClientCredentials,
    )
    .await;

    // Every authenticated principal gets an `agents.id`. Materialised at MINT
    // time (not at registration) so clients that predate PR-02 acquire theirs on
    // their next token, and so all four mint sites share one code path.
    let agent_id = principal_agent_id(state, client.id, client.agent_id).await?;
    // No `fam`: this grant serves agent and service clients only (every other
    // type is refused above), [`binds_refresh_family`] binds humans only, and
    // this grant issues no refresh token.
    let binding = epigraph_auth::AccessTokenBinding::NONE;
    let (access_token, _jti) = state
        .jwt_config
        .issue_access_token(
            client.id,
            effective_scopes.clone(),
            &client.client_type,
            client.owner_id,
            Some(agent_id),
            ttl,
            binding,
        )
        .map_err(|e| ApiError::InternalError {
            message: format!("JWT signing failed: {e}"),
        })?;

    // No refresh token (RFC 6749 section 4.4.3, backlog f78376c5): the client
    // holds its own credential and mints again with it, so a refresh token adds
    // no capability, only a long-lived bearer credential nothing presents.
    // Nothing is persisted either: a client that re-mints per call used to
    // leave one live, never-used `refresh_tokens` row behind per call. Chains
    // minted here before this change still refresh (the refresh grant is
    // unchanged) until they lapse or are revoked.
    Ok((
        StatusCode::OK,
        Json(TokenResponse {
            access_token,
            token_type: "Bearer".to_string(),
            expires_in: ttl.num_seconds(),
            refresh_token: None,
            scope: effective_scopes.join(" "),
            issued_token_type: None,
        }),
    ))
}

/// Burn a refresh token on a DENIED refresh (migration 118's revoke definer,
/// reason `denied`). Rotation does not come through here: it is the atomic
/// [`RefreshTokenRepository::rotate`](epigraph_db::repos::refresh_token::RefreshTokenRepository::rotate).
#[cfg(feature = "db")]
async fn burn_refresh_token(state: &AppState, id: uuid::Uuid) -> Result<(), ApiError> {
    epigraph_db::repos::refresh_token::RefreshTokenRepository::revoke(
        &state.db_pool,
        id,
        epigraph_db::repos::refresh_token::RefreshRevokeReason::Denied,
    )
    .await
    .map(|_| ())
    .map_err(|e| ApiError::InternalError {
        message: e.to_string(),
    })
}

#[cfg(feature = "db")]
async fn handle_refresh_token(
    state: &AppState,
    req: &TokenRequest,
) -> Result<(StatusCode, Json<TokenResponse>), ApiError> {
    use epigraph_db::repos::oauth_client::OAuthClientRepository;
    use epigraph_db::repos::refresh_token::{
        RefreshCheck, RefreshRotateOutcome, RefreshTokenRepository,
    };

    let refresh_token_str = req.refresh_token.as_deref().ok_or(ApiError::BadRequest {
        message: "refresh_token required".to_string(),
    })?;

    let raw = hex::decode(refresh_token_str).map_err(|_| ApiError::BadRequest {
        message: "Invalid refresh token format".to_string(),
    })?;
    let hash = blake3::hash(&raw);

    // Migration 118: the first read goes through the check definer. A token
    // spent by its own ROTATION less than 30 seconds ago is `Grace` (the loser
    // of a benign concurrent refresh: refused, family left live); spent longer
    // ago than that, it is reuse and the definer revokes its whole family
    // (OAuth 2.0 Security BCP) before answering. Grace, reuse and an unknown or
    // expired token all get the same 401: the response must not tell a
    // replayer which one it hit.
    let stored = match RefreshTokenRepository::check(&state.db_pool, hash.as_bytes())
        .await
        .map_err(|e| ApiError::InternalError {
            message: e.to_string(),
        })? {
        RefreshCheck::Valid {
            id,
            client_id,
            scopes,
            issued_to_client_id,
        } => StoredRefresh {
            id,
            client_id,
            scopes,
            issued_to_client_id,
        },
        RefreshCheck::Grace => {
            tracing::info!(
                "refresh token presented again inside its rotation's grace window: \
                 refused, family left live"
            );
            return Err(invalid_refresh());
        }
        RefreshCheck::Reuse => {
            tracing::warn!("refresh token reuse: its rotation family has been revoked");
            return Err(invalid_refresh());
        }
        RefreshCheck::Invalid => return Err(invalid_refresh()),
    };

    // WHEN THE OLD TOKEN IS BURNED (rotation). A DENIAL burns it on purpose --
    // a suspended client, an identity no longer allowlisted, an operated agent
    // keeps no reusable token -- but a FAILURE to answer must not: before
    // migration 107 nothing between the revoke and the mint could fail on a
    // warm client, and `principal_agent_id` now reads the operator link on
    // every refresh. An `InternalError` there (e.g. a missing EXECUTE grant on
    // `epigraph_operator_of_author`, which 107 section 6 names an outage) used to
    // outlive the outage: the token was already revoked, so every refreshing
    // client lost its chain. So the client is loaded and every check runs
    // FIRST, and the token is revoked only once the refresh is either denied or
    // about to mint.
    let client = OAuthClientRepository::get_by_id(&state.db_pool, stored.client_id)
        .await
        .map_err(|e| ApiError::InternalError {
            message: e.to_string(),
        })?
        .ok_or(ApiError::InternalError {
            message: "Client not found for refresh token".to_string(),
        })?;

    // RFC 6749 section 6: a CONFIDENTIAL client (agent, service) authenticates
    // on the refresh grant, with the same credential `client_credentials`
    // verifies; possession of the refresh token alone is not enough. A
    // `client_id` on the request must be the chain's own. Both run first, so a
    // presenter that cannot authenticate changes nothing: no burn, no
    // rotation, and the chain stays usable by its client. A public (human)
    // chain has no credential to check, and its request's `client_id` names
    // the connector app, not the chain's per-user client.
    if is_confidential_client(&client.client_type) {
        if req
            .client_id
            .as_deref()
            .is_some_and(|presented| presented != client.client_id)
        {
            return Err(invalid_refresh());
        }
        authenticate_confidential_client(state, &client, req).await?;
    }

    if client.status != "active" {
        burn_refresh_token(state, stored.id).await?;
        return Err(ApiError::Forbidden {
            reason: "Client has been suspended or revoked".to_string(),
        });
    }

    // Migration 174: a chain from the authorization-code exchange is bound to
    // the connector app that obtained it. Suspending (or deleting) that app
    // cuts its chains, and only its chains: the same person's chains through
    // another app are untouched. A DENIAL, so the token is burned; an app row
    // that cannot be found reads as not active (fail closed). A failure to
    // READ the app is not a denial and leaves the token intact.
    if let Some(app_id) = stored.issued_to_client_id.filter(|app| *app != client.id) {
        let app_active = OAuthClientRepository::get_by_id(&state.db_pool, app_id)
            .await
            .map_err(|e| ApiError::InternalError {
                message: e.to_string(),
            })?
            .is_some_and(|app| app.status == "active");
        if !app_active {
            burn_refresh_token(state, stored.id).await?;
            return Err(ApiError::Forbidden {
                reason: "The client application this refresh token was issued to has been \
                         suspended or revoked"
                    .to_string(),
            });
        }
    }

    // Re-run the provider email allowlist for external (`{provider}:{subject}`)
    // clients BEFORE minting. The provision gate only fires on a full ID-token /
    // authorization grant; refresh rotation re-issues a fresh 30d refresh on every
    // call, so without this an identity removed from the allowlist keeps renewing
    // access indefinitely. A denied refresh burns the old token here, so a
    // deauthorized identity keeps no reusable token. SKIP (issue normally) for
    // non-external clients and unconfigured allowlists; see [`refresh_allowed`].
    if !refresh_allowed(
        &state.providers,
        &client.client_id,
        client.legal_contact_email.as_deref().unwrap_or(""),
        state.config.allow_all_identities,
    ) {
        tracing::warn!(
            client_id = %client.client_id,
            "Denied token refresh: identity no longer in provider email allowlist"
        );
        crate::oauth::providers::provision::emit_oauth_audit(
            &state.db_pool,
            "oauth_refresh_denied",
            false,
            serde_json::json!({
                "client_id": client.client_id,
                "email": client.legal_contact_email,
                "reason": "email_not_in_allowlist",
            }),
        );
        burn_refresh_token(state, stored.id).await?;
        return Err(ApiError::Forbidden {
            reason: "email no longer authorized for this provider".into(),
        });
    }

    let ttl = access_token_ttl(&client.client_type);

    // RFC 6749 section 6: a refreshed token "MUST NOT include any scope not
    // originally granted by the resource owner". The ceiling is the presented
    // token's own scopes (the consent it was minted from, carried through every
    // rotation), narrowed to what the client is STILL granted, so a revocation
    // takes effect at the next refresh and a grant never widens a narrowed
    // consent. A `scope` on the request may narrow the access token further,
    // never add to it; the successor refresh token keeps the presented token's
    // scopes (narrowed to the grant by the rotation definer, migration 140).
    //
    // A `scope` that names nothing this token can issue is `invalid_scope`
    // (RFC 6749 section 5.2, in its `{"error":"invalid_scope"}` shape),
    // answered BEFORE the chain is spent: a 200 with an empty-scope access
    // token would rotate the chain and authorize nothing. "Nothing it can
    // issue" is decided twice: against the stored and granted sets here, and
    // again after the mint chokepoint below, which can strip what a request
    // named (an admin-only scope while migration 128's switch is armed, or
    // when the switch cannot be read).
    //
    // A retired scope (`epigraph_auth::RETIRED_SCOPES`) in the request is
    // dropped first, so naming one narrows it away (alone, the request means
    // "as originally granted") instead of failing `invalid_scope`; one the
    // chain still holds is dropped by the chokepoint.
    let requested = epigraph_auth::requested_scopes(req.scope.as_deref()).map(|r| r.join(" "));
    let consented = refresh_scopes(&stored.scopes, &client.granted_scopes, requested.as_deref())
        .ok_or_else(refresh_invalid_scope)?;
    // Then through the mint chokepoint (never the elevation scope; the
    // admin-only scopes per migration 128's switch), which only ever removes.
    let effective_scopes = crate::oauth::scopes::grantable(
        state,
        client.id,
        consented,
        crate::oauth::scopes::MintGrant::RefreshToken,
    )
    .await;
    if effective_scopes.is_empty() && names_a_scope(requested.as_deref()) {
        return Err(refresh_invalid_scope());
    }

    // Every authenticated principal gets an `agents.id`. Materialised at MINT
    // time (not at registration) so clients that predate PR-02 acquire theirs on
    // their next token, and so all four mint sites share one code path.
    //
    // A `Forbidden` (an operated agent) is a DENIAL and burns the token; any
    // other error is a failure to answer and leaves it intact (see above).
    let agent_id = match principal_agent_id(state, client.id, client.agent_id).await {
        Ok(agent_id) => agent_id,
        Err(denied @ ApiError::Forbidden { .. }) => {
            burn_refresh_token(state, stored.id).await?;
            return Err(denied);
        }
        Err(unanswered) => return Err(unanswered),
    };

    // The family the rotation below keeps (118 inserts the successor in the
    // presented token's family), read BEFORE the rotation so that it, too,
    // is something that can fail to answer without spending the token. A
    // human client's token names it; see [`binds_refresh_family`].
    let binding = if binds_refresh_family(&client.client_type) {
        match RefreshTokenRepository::family_of(&state.db_pool, stored.id)
            .await
            .map_err(|e| ApiError::InternalError {
                message: e.to_string(),
            })? {
            Some(family) => epigraph_auth::AccessTokenBinding::family(family),
            // Valid a moment ago and gone now (expired-row cleanup): the
            // same answer as any refresh that cannot proceed.
            None => return Err(invalid_refresh()),
        }
    } else {
        epigraph_auth::AccessTokenBinding::NONE
    };

    // Everything that can fail to ANSWER (the checks above, the signing below)
    // runs before the old token is spent, so an outage never burns a chain.
    // The access token is signed first and simply dropped if the rotation
    // below does not happen.
    let (access_token, _jti) = state
        .jwt_config
        .issue_access_token(
            client.id,
            effective_scopes.clone(),
            &client.client_type,
            client.owner_id,
            Some(agent_id),
            ttl,
            binding,
        )
        .map_err(|e| ApiError::InternalError {
            message: format!("JWT signing failed: {e}"),
        })?;

    // Rotation, ATOMIC (migration 118): one definer call claims the presented
    // token (`UPDATE ... WHERE revoked_at IS NULL AND expires_at > now()
    // RETURNING`) and inserts its successor in the same family. Of concurrent
    // refreshes presenting one token exactly one gets here with `Rotated`; the
    // others find it spent inside the grace window and get a 401 while the
    // winner's successor stays live. The definer derives the successor's scopes
    // (migration 140: the presented token's scopes narrowed to the client's
    // `granted_scopes`, which is `effective_scopes` before any request
    // narrowing) and caps its expiry at the same TTL table as below. It reads
    // `granted_scopes` a moment after this handler did, so a grant changed in
    // between can make the successor differ from `effective_scopes` (narrower,
    // or holding a scope re-granted in between), but never beyond the presented
    // token's stored scopes.
    let new_refresh = {
        use rand::Rng;
        let raw: [u8; 32] = rand::thread_rng().gen();
        let token_str = hex::encode(raw);
        let new_hash = blake3::hash(&raw);
        let refresh_ttl = refresh_token_ttl(&client.client_type);
        match RefreshTokenRepository::rotate(
            &state.db_pool,
            hash.as_bytes(),
            new_hash.as_bytes(),
            Utc::now() + refresh_ttl,
        )
        .await
        .map_err(|e| ApiError::InternalError {
            message: e.to_string(),
        })? {
            RefreshRotateOutcome::Rotated { .. } => token_str,
            RefreshRotateOutcome::Grace => {
                tracing::info!(
                    client_id = %client.client_id,
                    "refresh token presented again while its rotation was in flight: \
                     refused inside the grace window, family left live"
                );
                return Err(invalid_refresh());
            }
            RefreshRotateOutcome::Reuse => {
                tracing::warn!(
                    client_id = %client.client_id,
                    "refresh token reuse at rotation: family revoked"
                );
                return Err(invalid_refresh());
            }
            RefreshRotateOutcome::Invalid => return Err(invalid_refresh()),
        }
    };

    Ok((
        StatusCode::OK,
        Json(TokenResponse {
            access_token,
            token_type: "Bearer".to_string(),
            expires_in: ttl.num_seconds(),
            refresh_token: Some(new_refresh),
            scope: effective_scopes.join(" "),
            issued_token_type: None,
        }),
    ))
}

/// The presented refresh token row the grant proceeds with.
#[cfg(feature = "db")]
struct StoredRefresh {
    id: uuid::Uuid,
    client_id: uuid::Uuid,
    /// The scopes the presented token was minted with.
    scopes: Vec<String>,
    /// The connector app the chain was issued to (migration 174), if any.
    issued_to_client_id: Option<uuid::Uuid>,
}

/// The scopes a refresh issues: the presented token's `stored` scopes that the
/// client is still `granted`, in stored order, further narrowed to `requested`
/// (whitespace-separated) when the request names any. An absent or blank
/// `scope` means "as originally granted" (RFC 6749 section 6). Never a scope
/// outside `stored`.
///
/// `None` when the request names scopes but none of them can be issued
/// (`invalid_scope`); a requested scope outside the set is otherwise dropped,
/// the same leniency as the `client_credentials` grant.
#[cfg(feature = "db")]
fn refresh_scopes(
    stored: &[String],
    granted: &[String],
    requested: Option<&str>,
) -> Option<Vec<String>> {
    let requested: Vec<&str> = requested.map_or_else(Vec::new, |r| r.split_whitespace().collect());
    let issued: Vec<String> = stored
        .iter()
        .filter(|s| granted.contains(s))
        .filter(|s| requested.is_empty() || requested.contains(&s.as_str()))
        .cloned()
        .collect();
    if issued.is_empty() && !requested.is_empty() {
        return None;
    }
    Some(issued)
}

/// Whether a request's `scope` parameter names any scope (an absent or blank
/// one means "as originally granted", RFC 6749 section 6).
#[cfg(feature = "db")]
fn names_a_scope(requested: Option<&str>) -> bool {
    requested.is_some_and(|r| r.split_whitespace().next().is_some())
}

/// The refresh grant's refusal of a `scope` that names nothing the presented
/// token can issue: RFC 6749 section 5.2's `invalid_scope`, in that section's
/// body shape. The chain is left untouched.
#[cfg(feature = "db")]
fn refresh_invalid_scope() -> ApiError {
    ApiError::OAuthGrantError {
        error: "invalid_scope",
        description: "the requested scope names none of the scopes this refresh token can \
                      issue"
            .to_string(),
    }
}

/// One 401 for every refresh that cannot proceed (unknown, expired, revoked,
/// reused, or refused inside the grace window): the response does not
/// distinguish them.
#[cfg(feature = "db")]
fn invalid_refresh() -> ApiError {
    ApiError::Unauthorized {
        reason: "Invalid or expired refresh token".to_string(),
    }
}

#[cfg(feature = "db")]
async fn handle_authorization_code(
    state: &AppState,
    req: &TokenRequest,
) -> Result<(StatusCode, Json<TokenResponse>), ApiError> {
    use base64::Engine;
    use epigraph_db::repos::authorization_code::AuthorizationCodeRepository;
    use epigraph_db::repos::oauth_client::OAuthClientRepository;
    use sha2::Digest;

    let code = req.code.as_deref().ok_or(ApiError::BadRequest {
        message: "missing code".into(),
    })?;
    let verifier = req.code_verifier.as_deref().ok_or(ApiError::BadRequest {
        message: "missing code_verifier".into(),
    })?;
    let redirect_uri = req.redirect_uri.as_deref().ok_or(ApiError::BadRequest {
        message: "missing redirect_uri".into(),
    })?;
    // RFC 9700 §4.1.3 / OAuth 2.1: client_id validation in the authorization_code
    // grant is a MUST. Extract presence here, alongside the other required-param
    // checks and BEFORE consume(), so an omitted client_id is rejected without
    // burning the single-use code. The value-vs-row binding check is below (needs
    // the consumed row). Making this unconditional closes the binding-bypass where
    // a captured/replayed code could be redeemed by any caller that simply leaves
    // client_id out of the token request.
    let req_client_id = req.client_id.as_deref().ok_or(ApiError::BadRequest {
        message: "missing client_id".into(),
    })?;

    // Single-use consume (atomic; rejects used/expired).
    let raw = code.as_bytes();
    let code_hash = blake3::hash(raw);
    let row = AuthorizationCodeRepository::consume(&state.db_pool, code_hash.as_bytes())
        .await
        .map_err(|e| ApiError::InternalError {
            message: e.to_string(),
        })?
        .ok_or(ApiError::BadRequest {
            message: "invalid_grant: code invalid, used, or expired".into(),
        })?;

    // PKCE S256: base64url(SHA256(verifier)) == stored challenge.
    // We assume S256 (we never compute the "plain" transform). That assumption is
    // safe by construction: oauth_authorization_codes.code_challenge_method defaults
    // to 'S256' (migration 049), AuthorizationCodeRepository::create never sets a
    // different value, and Task 7's /authorize will reject any method != "S256"
    // before a code is ever minted. consume() therefore omits the method column
    // rather than carrying an always-'S256' field through this hot path.
    let computed = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha256::digest(verifier.as_bytes()));
    if computed != row.code_challenge {
        return Err(ApiError::BadRequest {
            message: "invalid_grant: PKCE mismatch".into(),
        });
    }
    // Binding checks.
    if redirect_uri != row.redirect_uri {
        return Err(ApiError::BadRequest {
            message: "invalid_grant: redirect_uri mismatch".into(),
        });
    }
    if req_client_id != row.client_id {
        return Err(ApiError::BadRequest {
            message: "invalid_grant: client mismatch".into(),
        });
    }

    // Load the per-user client to populate token claims (type/owner/agent).
    let client = OAuthClientRepository::get_by_id(&state.db_pool, row.oauth_client_id)
        .await
        .map_err(|e| ApiError::InternalError {
            message: e.to_string(),
        })?
        .ok_or(ApiError::BadRequest {
            message: "invalid_grant: unknown user".into(),
        })?;

    // get_by_id returns suspended/revoked clients, so gate on status here — same as
    // handle_client_credentials and handle_refresh_token. Without this, a user whose
    // client was suspended/revoked could still redeem a valid code for a fresh 1h
    // access token + 30d refresh token (a 30-day blast radius).
    if client.status != "active" {
        return Err(ApiError::Forbidden {
            reason: format!("Client status is '{}', must be 'active'", client.status),
        });
    }

    // The connector app that obtained the code (`row.client_id`, checked
    // against the request above). The chain is bound to it (migration 174), so
    // suspending the app cuts this chain at its next refresh; an app that is
    // already not active, or cannot be found, gets no chain at all (fail
    // closed). Checked after the per-user client's own status, which answers
    // first when the two are one row.
    let issuing_app =
        OAuthClientRepository::get_by_client_id_any_status(&state.db_pool, &row.client_id)
            .await
            .map_err(|e| ApiError::InternalError {
                message: e.to_string(),
            })?
            .filter(|app| app.status == "active")
            .ok_or(ApiError::Forbidden {
                reason: "The client application that obtained this code is not active".to_string(),
            })?;

    // Re-run the provider email allowlist before issuing tokens, mirroring
    // handle_refresh_token, so the SAME invariant holds on every token-issuance
    // path: an identity de-listed between consent (when the provision gate ran and
    // minted this code) and code exchange is refused here rather than handed a 1h
    // access token + 30d refresh. The single-use code was already consumed above,
    // so a denied exchange burns it. SKIP for non-external clients / unconfigured
    // allowlists; see [`refresh_allowed`].
    if !refresh_allowed(
        &state.providers,
        &client.client_id,
        client.legal_contact_email.as_deref().unwrap_or(""),
        state.config.allow_all_identities,
    ) {
        tracing::warn!(
            client_id = %client.client_id,
            "Denied authorization_code exchange: identity no longer in provider email allowlist"
        );
        crate::oauth::providers::provision::emit_oauth_audit(
            &state.db_pool,
            "oauth_authcode_denied",
            false,
            serde_json::json!({
                "client_id": client.client_id,
                "email": client.legal_contact_email,
                "reason": "email_not_in_allowlist",
            }),
        );
        return Err(ApiError::Forbidden {
            reason: "email no longer authorized for this provider".into(),
        });
    }

    // TTLs by client type, from the one table every grant handler uses. Per-user
    // clients are always client_type="human" (1h access / 30d refresh); keying off
    // client_type keeps the values coupled to type rather than hardcoded.
    let ttl = access_token_ttl(&client.client_type);
    // The code's consented scopes, through the mint chokepoint (never the
    // elevation scope; the admin-only scopes per migration 128's switch). The
    // refresh chain stores the consent itself; see
    // [`crate::oauth::scopes::chain_scopes`].
    let chain_scopes = crate::oauth::scopes::chain_scopes(row.scopes.clone());
    let effective_scopes = crate::oauth::scopes::grantable(
        state,
        client.id,
        row.scopes.clone(),
        crate::oauth::scopes::MintGrant::AuthorizationCode,
    )
    .await;
    // Every authenticated principal gets an `agents.id`. Materialised at MINT
    // time (not at registration) so clients that predate PR-02 acquire theirs on
    // their next token, and so all four mint sites share one code path.
    let agent_id = principal_agent_id(state, client.id, client.agent_id).await?;

    // Refresh token (reuse the existing rotation pattern). Inserted BEFORE the
    // access token is signed, so the access token can name its family: a new
    // row opens its own family (`family_id` NULL reads as its id, migration
    // 118). If the signing below fails, the row is left unreturned; nobody
    // holds its raw token, so it can never be presented.
    let (refresh_token, refresh_id) = {
        use rand::Rng;
        let raw: [u8; 32] = rand::thread_rng().gen();
        let token_str = hex::encode(raw);
        let hash = blake3::hash(&raw);
        let refresh_ttl = refresh_token_ttl(&client.client_type);
        let refresh_id =
            epigraph_db::repos::refresh_token::RefreshTokenRepository::create_issued_to(
                &state.db_pool,
                hash.as_bytes(),
                client.id,
                &chain_scopes,
                Utc::now() + refresh_ttl,
                Some(issuing_app.id),
            )
            .await
            .map_err(|e| ApiError::InternalError {
                message: e.to_string(),
            })?;
        (token_str, refresh_id)
    };

    let binding = if binds_refresh_family(&client.client_type) {
        epigraph_auth::AccessTokenBinding::family(refresh_id)
    } else {
        epigraph_auth::AccessTokenBinding::NONE
    };
    let (access_token, _jti) = state
        .jwt_config
        .issue_access_token(
            client.id,
            effective_scopes.clone(),
            &client.client_type,
            client.owner_id,
            Some(agent_id),
            ttl,
            binding,
        )
        .map_err(|e| ApiError::InternalError {
            message: format!("JWT signing failed: {e}"),
        })?;

    Ok((
        StatusCode::OK,
        Json(TokenResponse {
            access_token,
            token_type: "Bearer".to_string(),
            expires_in: ttl.num_seconds(),
            refresh_token: Some(refresh_token),
            scope: effective_scopes.join(" "),
            issued_token_type: None,
        }),
    ))
}

// ── The elevate grant (elevation plan EL-5) ─────────────────────────────────

/// The scopes of an ELEVATED access token: the client's own `granted_scopes`
/// narrowed to its READ scopes ([`READ_SCOPES`], an allowlist), plus
/// [`PLATFORM_ADMIN_SCOPE`] once. Elevation replaces the standing admin
/// scopes ([`ADMIN_ONLY_SCOPES`] are never read scopes); it does not stack on
/// them.
///
/// Read only, because elevation is sudo READ (operator ruling D2) and the
/// elevated viewer is read-only (plan §1.4). `begin_as` and migration 126
/// refuse an elevated viewer's writes on the stamped paths, but a route that
/// authorizes a write on the token's SCOPES alone and writes on the unscoped
/// pool (`POST /api/v1/agents` under `agents:write`, for one) never meets
/// either, so a write scope kept here would make a leaked elevated token a
/// 15-minute write credential as well as a read-everything one.
///
/// [`READ_SCOPES`]: epigraph_core::canonical_scopes::READ_SCOPES
/// [`ADMIN_ONLY_SCOPES`]: epigraph_core::canonical_scopes::ADMIN_ONLY_SCOPES
/// [`PLATFORM_ADMIN_SCOPE`]: epigraph_core::canonical_scopes::PLATFORM_ADMIN_SCOPE
#[cfg(feature = "db")]
pub(crate) fn elevated_scopes(granted: &[String]) -> Vec<String> {
    use epigraph_core::canonical_scopes::{PLATFORM_ADMIN_SCOPE, READ_SCOPES};
    let mut out: Vec<String> = Vec::with_capacity(granted.len() + 1);
    for s in granted {
        if !READ_SCOPES.contains(&s.as_str()) {
            continue;
        }
        if !out.contains(s) {
            out.push(s.clone());
        }
    }
    out.push(PLATFORM_ADMIN_SCOPE.to_string());
    out
}

/// An RFC 6749 §5.2 error for the elevate grant.
#[cfg(feature = "db")]
fn elevate_error(error: &'static str, description: &str) -> ApiError {
    ApiError::OAuthGrantError {
        error,
        description: description.to_string(),
    }
}

/// `grant_type=urn:epigraph:grant:elevate`: redeem a confirmed grant-mode
/// elevation ticket, ONCE, for an elevated access token.
///
/// The request names the ticket (`ticket_id`), presents the secret shown once
/// when it was opened (`redeem_secret`) and the ticket's client (`client_id`,
/// returned with the ticket; a per-user human client is a public client, so
/// the secret is the credential and the client binding is that the two
/// match). Migration 125's `epigraph_redeem_elevation_ticket` answers:
///
/// * `pending` while no ceremony has landed: `authorization_pending` (RFC 8628
///   §3.5 style; the caller polls);
/// * `invalid` for everything else (unknown ticket, wrong secret, another
///   client, a connector-mode ticket, refused, expired before its assertion,
///   already redeemed, or a session no longer live): one `invalid_grant`, so
///   the endpoint is no oracle;
/// * `issued` ONCE, with the session.
///
/// The token: the session's person as principal, `elv` = the session, `fam` =
/// its refresh family, scopes per [`elevated_scopes`], expiry the session's
/// (at most [`ELEVATED_TOKEN_MAX_SECS`], and never past the assignment's own
/// window: the session's expiry already is LEAST of the two), and NO refresh
/// token: an elevation is never renewed, it is asked for again.
///
/// Everything that can fail to answer (the client, its principal) runs BEFORE
/// the redemption, which is the irreversible step; a failure after it (the
/// signing) spends the ticket with no token, which fails closed.
///
/// The principal is the client's EXISTING agent, checked only for an operator
/// link: unlike the other grants this one never goes through
/// [`principal_agent_id`], so it can never provision an agent or reach the
/// personal-group mint (`personal_group_mint_ratchet`). An unlinked client is
/// `invalid_grant`: it can hold no redeemable ticket.
#[cfg(feature = "db")]
async fn handle_elevate_grant(
    state: &AppState,
    req: &TokenRequest,
) -> Result<(StatusCode, Json<TokenResponse>), ApiError> {
    use epigraph_db::repos::oauth_client::OAuthClientRepository;
    use sha2::Digest;

    const INVALID: &str = "the elevation ticket is unknown, not yours, refused, expired or \
                           already redeemed";

    let ticket: uuid::Uuid = req
        .ticket_id
        .as_deref()
        .ok_or_else(|| elevate_error("invalid_request", "ticket_id is required"))?
        .parse()
        .map_err(|_| elevate_error("invalid_grant", INVALID))?;
    let secret = req
        .redeem_secret
        .as_deref()
        .ok_or_else(|| elevate_error("invalid_request", "redeem_secret is required"))?;
    let client_id = req
        .client_id
        .as_deref()
        .ok_or_else(|| elevate_error("invalid_request", "client_id is required"))?;
    let secret_hash: [u8; 32] = match hex::decode(secret) {
        Ok(bytes) if bytes.len() == 32 => sha2::Sha256::digest(&bytes).into(),
        _ => return Err(elevate_error("invalid_grant", INVALID)),
    };

    let client = OAuthClientRepository::get_by_client_id(&state.db_pool, client_id)
        .await
        .map_err(|e| ApiError::InternalError {
            message: e.to_string(),
        })?
        .ok_or_else(|| elevate_error("invalid_grant", INVALID))?;
    if client.status != "active" || client.client_type != "human" {
        return Err(elevate_error("invalid_grant", INVALID));
    }
    // The principal is the client's EXISTING agent; this grant never provisions
    // one (no `principal_agent_id`, whose cold path mints an agent and its
    // personal group). A redeemable ticket names a family of a client already
    // linked to the ticket's person (migration 125's family-liveness helper
    // requires the client's agent to be the person), so an unlinked client
    // holds no ticket and is answered here, before anything is written.
    let Some(agent_id) = client.agent_id else {
        return Err(elevate_error("invalid_grant", INVALID));
    };
    match refuse_operated_agent(state, agent_id).await {
        Ok(()) => {}
        Err(ApiError::Forbidden { .. }) => return Err(elevate_error("invalid_grant", INVALID)),
        Err(other) => return Err(other),
    }

    let mut conn = state
        .db_pool
        .acquire()
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("Failed to acquire a connection: {e}"),
        })?;
    let r = epigraph_db::ElevationCeremony::redeem(&mut conn, ticket, &secret_hash, client.id)
        .await
        .map_err(|e| ApiError::InternalError {
            message: e.to_string(),
        })?;
    drop(conn);
    match r.status.as_str() {
        "pending" => {
            return Err(elevate_error(
                "authorization_pending",
                "the elevation has not been confirmed yet: complete the passkey ceremony at the \
                 ticket's page, then retry",
            ))
        }
        "issued" => {}
        _ => return Err(elevate_error("invalid_grant", INVALID)),
    }
    let (Some(session), Some(person), Some(family), Some(expires_at)) =
        (r.session_id, r.person_agent_id, r.family_id, r.expires_at)
    else {
        return Err(ApiError::InternalError {
            message: "the redemption issued no session".into(),
        });
    };
    if person != agent_id {
        tracing::error!(
            target: "elevation",
            ticket = %ticket,
            session = %session,
            "elevate grant: the session's person is not the client's principal; refused"
        );
        return Err(elevate_error("invalid_grant", INVALID));
    }
    let secs = (expires_at - Utc::now())
        .num_seconds()
        .min(ELEVATED_TOKEN_MAX_SECS);
    if secs <= 0 {
        return Err(elevate_error("invalid_grant", INVALID));
    }
    let ttl = Duration::seconds(secs);
    let scopes = crate::oauth::scopes::grantable(
        state,
        client.id,
        client.granted_scopes.clone(),
        crate::oauth::scopes::MintGrant::Elevate,
    )
    .await;
    let binding = epigraph_auth::AccessTokenBinding {
        family_id: Some(family),
        elevation_id: Some(session),
        delegated_by: None,
    };
    let (access_token, _jti) = state
        .jwt_config
        .issue_access_token(
            client.id,
            scopes.clone(),
            &client.client_type,
            client.owner_id,
            Some(agent_id),
            ttl,
            binding,
        )
        .map_err(|e| ApiError::InternalError {
            message: format!("JWT signing failed: {e}"),
        })?;
    tracing::info!(
        target: "elevation",
        ticket = %ticket,
        session = %session,
        client = %client.id,
        expires_in = secs,
        "elevated access token issued"
    );
    Ok((
        StatusCode::OK,
        Json(TokenResponse {
            access_token,
            token_type: "Bearer".to_string(),
            expires_in: secs,
            refresh_token: None,
            scope: scopes.join(" "),
            issued_token_type: None,
        }),
    ))
}

// ── Tests ────────────────────────────────────────────────────────────────

#[cfg(all(test, feature = "db"))]
mod elevate_scope_tests {
    use super::elevated_scopes;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| (*x).to_string()).collect()
    }

    /// Elevation is sudo READ (operator ruling D2): only the client's READ
    /// scopes survive, every standing admin scope AND every write scope is
    /// removed, `platform:admin` is added once (even when the client already
    /// carries it), and the kept scopes keep their order. An unknown scope is
    /// dropped (an allowlist). Mutations: the ADMIN_ONLY filter dropped ->
    /// `claims:admin` survives; the read allowlist dropped -> `claims:write`,
    /// `agents:write` and the unknown scope survive; the dedup of a granted
    /// `platform:admin` dropped -> twice.
    #[test]
    fn elevation_replaces_the_standing_admin_scopes() {
        assert_eq!(
            elevated_scopes(&v(&[
                "claims:read",
                "claims:admin",
                "platform:admin",
                "groups:admin",
                "claims:write",
                "agents:write",
                "edges:read",
                "instance:admin",
                "clients:admin",
                "entity-types:write",
                "not-a-known:scope",
            ])),
            v(&["claims:read", "edges:read", "platform:admin"])
        );
        assert_eq!(elevated_scopes(&[]), v(&["platform:admin"]));
    }
}

#[cfg(test)]
mod assertion_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    use crate::oauth::assertion::AssertionVersion;

    /// The issuer the version-2 assertions below are signed for and checked
    /// against.
    const ISSUER: &str = "https://epigraph.example";

    /// Build a VERSION-1 agent assertion: timestamp(8B) || nonce(16B) ||
    /// sig(64B), the signature over the bare timestamp || nonce.
    fn build_assertion(signing_key: &SigningKey, timestamp_secs: u64) -> Vec<u8> {
        let timestamp = timestamp_secs.to_be_bytes();
        let nonce: [u8; 16] = rand::random();
        let message = [&timestamp[..], &nonce[..]].concat();
        let signature = signing_key.sign(&message);
        [&timestamp[..], &nonce[..], signature.to_bytes().as_slice()].concat()
    }

    /// Build a VERSION-2 agent assertion for `issuer`: the same 88-byte wire
    /// format, the signature over `oauth_assertion_message(issuer, ts, nonce)`.
    fn build_v2_assertion(signing_key: &SigningKey, timestamp_secs: u64, issuer: &str) -> Vec<u8> {
        let nonce: [u8; 16] = rand::random();
        let message = epigraph_crypto::oauth_assertion_message(issuer, timestamp_secs, &nonce);
        let signature = signing_key.sign(&message);
        [
            &timestamp_secs.to_be_bytes()[..],
            &nonce[..],
            signature.to_bytes().as_slice(),
        ]
        .concat()
    }

    /// A version-2 assertion signed for this issuer verifies, as version 2.
    #[test]
    fn a_v2_assertion_for_this_issuer_passes_as_v2() {
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let pk = sk.verifying_key().to_bytes();
        let ts = now_secs();
        let assertion = build_v2_assertion(&sk, ts, ISSUER);
        let client_id = hex::encode(pk);

        let verified =
            verify_agent_assertion(&assertion, &pk, &client_id, ISSUER).expect("verifies");
        assert_eq!(verified.version, AssertionVersion::V2);
        assert_eq!(verified.timestamp, ts);
        assert_eq!(&verified.nonce[..], &assertion[8..24]);
    }

    /// The audience binding: a version-2 assertion signed for ANOTHER issuer
    /// (a captured assertion presented to the wrong server) does not verify
    /// here under either version.
    #[test]
    fn a_v2_assertion_for_another_issuer_is_refused() {
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let pk = sk.verifying_key().to_bytes();
        let assertion = build_v2_assertion(&sk, now_secs(), "https://other.example");
        let client_id = hex::encode(pk);

        let err = verify_agent_assertion(&assertion, &pk, &client_id, ISSUER).unwrap_err();
        match err {
            ApiError::Unauthorized { reason } => {
                assert!(reason.contains("signature verification failed"), "{reason}");
            }
            other => panic!("Expected Unauthorized, got {other:?}"),
        }
        // A trailing slash is another issuer too: the bytes are compared.
        let slash = build_v2_assertion(&sk, now_secs(), &format!("{ISSUER}/"));
        assert!(verify_agent_assertion(&slash, &pk, &client_id, ISSUER).is_err());
    }

    /// A version-1 assertion still verifies, and says it is version 1 (the
    /// caller decides whether to accept it).
    #[test]
    fn a_v1_assertion_passes_as_v1() {
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let pk = sk.verifying_key().to_bytes();
        let assertion = build_assertion(&sk, now_secs());
        let client_id = hex::encode(pk);

        let verified =
            verify_agent_assertion(&assertion, &pk, &client_id, ISSUER).expect("verifies");
        assert_eq!(verified.version, AssertionVersion::V1);
    }

    fn now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    #[test]
    fn valid_assertion_passes() {
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let pk = sk.verifying_key().to_bytes();
        let assertion = build_assertion(&sk, now_secs());
        let client_id = hex::encode(pk);

        assert!(verify_agent_assertion(&assertion, &pk, &client_id, ISSUER).is_ok());
    }

    /// The nonce recorded for single use (migration 213) is the SIGNED one,
    /// bytes 8..24, and the retention is measured from the signed timestamp:
    /// keyed on any other bytes, a replay could vary them without re-signing.
    #[test]
    fn verified_assertion_carries_the_signed_nonce_and_timestamp() {
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let pk = sk.verifying_key().to_bytes();
        let ts = now_secs() - 7;
        let assertion = build_assertion(&sk, ts);
        let client_id = hex::encode(pk);

        let verified =
            verify_agent_assertion(&assertion, &pk, &client_id, ISSUER).expect("verifies");
        assert_eq!(verified.timestamp, ts);
        assert_eq!(&verified.nonce[..], &assertion[8..24]);
        assert_eq!(
            verified.public_key, pk,
            "the nonce is spent under the key the signature verified with"
        );
    }

    #[test]
    fn wrong_key_rejected() {
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let wrong_sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let wrong_pk = wrong_sk.verifying_key().to_bytes();
        let assertion = build_assertion(&sk, now_secs());
        let client_id = hex::encode(wrong_pk);

        let err = verify_agent_assertion(&assertion, &wrong_pk, &client_id, ISSUER).unwrap_err();
        match err {
            ApiError::Unauthorized { reason } => {
                assert!(reason.contains("signature verification failed"), "{reason}");
            }
            other => panic!("Expected Unauthorized, got {other:?}"),
        }
    }

    #[test]
    fn tampered_nonce_rejected() {
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let pk = sk.verifying_key().to_bytes();
        let mut assertion = build_assertion(&sk, now_secs());
        let client_id = hex::encode(pk);

        // Flip a bit in the nonce region
        assertion[12] ^= 0xFF;

        let err = verify_agent_assertion(&assertion, &pk, &client_id, ISSUER).unwrap_err();
        match err {
            ApiError::Unauthorized { reason } => {
                assert!(reason.contains("signature verification failed"), "{reason}");
            }
            other => panic!("Expected Unauthorized, got {other:?}"),
        }
    }

    #[test]
    fn stale_timestamp_rejected() {
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let pk = sk.verifying_key().to_bytes();
        // 10 minutes ago
        let assertion = build_assertion(&sk, now_secs() - 600);
        let client_id = hex::encode(pk);

        let err = verify_agent_assertion(&assertion, &pk, &client_id, ISSUER).unwrap_err();
        match err {
            ApiError::Unauthorized { reason } => {
                assert!(reason.contains("too old"), "{reason}");
            }
            other => panic!("Expected Unauthorized, got {other:?}"),
        }
    }

    #[test]
    fn future_timestamp_rejected() {
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let pk = sk.verifying_key().to_bytes();
        // 5 minutes in the future
        let assertion = build_assertion(&sk, now_secs() + 300);
        let client_id = hex::encode(pk);

        let err = verify_agent_assertion(&assertion, &pk, &client_id, ISSUER).unwrap_err();
        match err {
            ApiError::Unauthorized { reason } => {
                assert!(reason.contains("future"), "{reason}");
            }
            other => panic!("Expected Unauthorized, got {other:?}"),
        }
    }

    #[test]
    fn wrong_length_rejected() {
        let pk = [0u8; 32];
        let short = vec![0u8; 50];
        let client_id = hex::encode(pk);

        let err = verify_agent_assertion(&short, &pk, &client_id, ISSUER).unwrap_err();
        match err {
            ApiError::BadRequest { message } => {
                assert!(message.contains("exactly 88 bytes"), "{message}");
            }
            other => panic!("Expected BadRequest, got {other:?}"),
        }
    }

    #[test]
    fn slight_clock_skew_allowed() {
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let pk = sk.verifying_key().to_bytes();
        // 20 seconds in the future — within 30s tolerance
        let assertion = build_assertion(&sk, now_secs() + 20);
        let client_id = hex::encode(pk);

        assert!(verify_agent_assertion(&assertion, &pk, &client_id, ISSUER).is_ok());
    }
}

/// Unit tests for the pure `refresh_allowed` decision. DB-free: they build an
/// in-memory `ProviderRegistry` with a stub provider whose allowlist is
/// configurable, mirroring the `email_is_allowed` and registry tests. These cover
/// the four branches the refresh re-gate must get right WITHOUT touching the DB.
#[cfg(all(test, feature = "db"))]
mod refresh_gate_tests {
    use super::refresh_allowed;
    use crate::oauth::providers::{
        ExternalIdentity, ExternalIdentityProvider, ProviderError, ProviderRegistry,
    };
    use async_trait::async_trait;
    use std::sync::Arc;

    /// A provider whose allowlist is supplied by the test, so we can exercise both
    /// the configured-allowlist (deny/allow) and the empty-allowlist (allow-all)
    /// branches — the default trait impls only give the allow-all path.
    struct AllowlistProvider {
        name: String,
        grant: String,
        allowed_emails: Vec<String>,
        allowed_domains: Vec<String>,
    }

    #[async_trait]
    impl ExternalIdentityProvider for AllowlistProvider {
        fn name(&self) -> &str {
            &self.name
        }
        fn grant_type(&self) -> &str {
            &self.grant
        }
        async fn validate(&self, _: &str) -> Result<ExternalIdentity, ProviderError> {
            unimplemented!("not exercised by the pure refresh_allowed decision")
        }
        fn auto_provision(&self) -> bool {
            true
        }
        fn default_scopes(&self) -> &[String] {
            &[]
        }
        fn allowed_emails(&self) -> &[String] {
            &self.allowed_emails
        }
        fn allowed_domains(&self) -> &[String] {
            &self.allowed_domains
        }
    }

    fn registry_with(
        name: &str,
        grant: &str,
        allowed_emails: Vec<String>,
        allowed_domains: Vec<String>,
    ) -> ProviderRegistry {
        let mut r = ProviderRegistry::empty();
        r.register(
            Arc::new(AllowlistProvider {
                name: name.into(),
                grant: grant.into(),
                allowed_emails,
                allowed_domains,
            }) as Arc<dyn ExternalIdentityProvider>,
            None,
        )
        .unwrap();
        r
    }

    #[test]
    fn allowlisted_external_client_is_allowed() {
        // (a) External client whose persisted email IS on the provider allowlist.
        let r = registry_with(
            "google",
            "google_id_token",
            vec!["owner@example.com".into()],
            vec![],
        );
        assert!(refresh_allowed(
            &r,
            "google:<subject-id>",
            "owner@example.com",
            false
        ));
    }

    #[test]
    fn delisted_external_client_is_denied() {
        // (b) External client whose persisted email is NOT on the allowlist (the
        // revocation case): an identity removed from the allowlist must be denied.
        let r = registry_with(
            "google",
            "google_id_token",
            vec!["owner@example.com".into()],
            vec![],
        );
        assert!(!refresh_allowed(
            &r,
            "google:999999999999999999999",
            "evil@attacker.com",
            false
        ));
    }

    #[test]
    fn non_external_client_skips_gate() {
        // (c) Non-external clients must NOT be affected by the gate. Agent client_ids
        // are hex pubkeys and service/DCR are `epigraph_{hex}` — neither contains a
        // ':' — so the gate skips (returns allowed) regardless of registry contents.
        let r = registry_with(
            "google",
            "google_id_token",
            vec!["owner@example.com".into()],
            vec![],
        );
        // hex pubkey (agent): no ':' → skip.
        assert!(refresh_allowed(
            &r,
            "a1b2c3d4e5f6071829aabbccddeeff00112233445566778899aabbccddeeff00",
            "",
            false
        ));
        // service / DCR: no ':' → skip.
        assert!(refresh_allowed(&r, "epigraph_deadbeefcafef00d", "", false));
        // unrecognized provider prefix (e.g. legacy underscore `google_<sub>` has no
        // ':'; a colon-bearing id for an UNregistered provider also skips).
        assert!(refresh_allowed(
            &r,
            "google_000000000000000000000",
            "evil@attacker.com",
            false
        ));
        assert!(refresh_allowed(
            &r,
            "removed-provider:subject",
            "evil@attacker.com",
            false
        ));
    }

    #[test]
    fn empty_allowlist_provider_denies_unless_allow_all_identities() {
        // (d) PR-02 INVERTED this case. A registered provider that configures NO
        // allowlist used to be allow-all on refresh, which meant closing only the
        // provision gate left every already-provisioned client renewing forever
        // on an instance that had just been locked down — the provision gate
        // never runs again for a client that already exists.
        let r = registry_with("google", "google_id_token", vec![], vec![]);

        // allow_all_identities = false (the default): DENY.
        assert!(!refresh_allowed(
            &r,
            "google:any-subject",
            "anyone@example.com",
            false
        ));
        assert!(!refresh_allowed(&r, "google:any-subject", "", false));

        // The explicit operator opt-out still works.
        assert!(refresh_allowed(
            &r,
            "google:any-subject",
            "anyone@example.com",
            true
        ));
        assert!(refresh_allowed(&r, "google:any-subject", "", true));
    }

    #[test]
    fn domain_allowlist_external_client() {
        // Belt-and-braces: the domain branch of the allowlist also gates refresh.
        let r = registry_with(
            "google",
            "google_id_token",
            vec![],
            vec!["baros.associates".into()],
        );
        assert!(refresh_allowed(
            &r,
            "google:sub",
            "anyone@baros.associates",
            false
        ));
        assert!(!refresh_allowed(
            &r,
            "google:sub",
            "anyone@gmail.com",
            false
        ));
        // A configured allowlist is NOT widened by allow_all_identities: the flag
        // only governs the no-allowlist-at-all case.
        assert!(!refresh_allowed(&r, "google:sub", "anyone@gmail.com", true));
    }
}

/// [`refresh_scopes`], the refresh grant's ceiling (RFC 6749 section 6), at the
/// edges the DB-backed tests in `tests/oauth_app_role_lockdown.rs` do not reach.
#[cfg(all(test, feature = "db"))]
mod refresh_scope_tests {
    use super::refresh_scopes;

    fn v(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn a_blank_scope_parameter_means_as_originally_granted() {
        // stored != granted, so "as originally granted" (stored ∩ granted) is
        // told apart from "the client's grant" and from "the stored set".
        let stored = v(&["claims:read", "edges:read"]);
        let granted = v(&["claims:read", "claims:write"]);
        for blank in [None, Some(""), Some("   ")] {
            assert_eq!(
                refresh_scopes(&stored, &granted, blank),
                Some(v(&["claims:read"])),
                "{blank:?}: the stored scopes still granted, not the grant and not nothing"
            );
        }
    }

    #[test]
    fn a_requested_scope_outside_the_stored_set_is_never_added() {
        let stored = v(&["claims:read", "edges:read"]);
        let granted = v(&["claims:read", "claims:write", "agents:write", "edges:read"]);
        assert_eq!(
            refresh_scopes(
                &stored,
                &granted,
                Some("claims:read claims:write agents:write")
            ),
            Some(v(&["claims:read"])),
            "only a narrowing of the stored scopes; the client's wider grant is not a source"
        );
    }

    #[test]
    fn a_requested_scope_that_names_nothing_issuable_is_invalid_scope() {
        let stored = v(&["claims:read"]);
        let granted = v(&["claims:read", "claims:write", "agents:write"]);
        for nothing in ["claims:write agents:write", "offline_access"] {
            assert_eq!(
                refresh_scopes(&stored, &granted, Some(nothing)),
                None,
                "{nothing:?} must be refused, not answered with an empty-scope token"
            );
        }
        // Blank still means "as originally granted", even when that is empty.
        assert_eq!(refresh_scopes(&stored, &[], None), Some(Vec::new()));
    }

    #[test]
    fn the_stored_order_is_kept_and_a_lost_grant_is_dropped() {
        let stored = v(&["claims:write", "edges:read", "claims:read"]);
        let granted = v(&["claims:read", "claims:write"]);
        assert_eq!(
            refresh_scopes(&stored, &granted, None),
            Some(v(&["claims:write", "claims:read"]))
        );
        assert_eq!(
            refresh_scopes(&stored, &granted, Some("claims:read\tclaims:write")),
            Some(v(&["claims:write", "claims:read"])),
            "any whitespace separates requested scopes"
        );
    }
}

#[cfg(all(test, feature = "db"))]
mod token_ttl_tests {
    use super::*;

    /// The lifetimes the three grant handlers each carried a copy of, pinned on
    /// the one table they now share.
    #[test]
    fn the_ttl_table_is_unchanged_by_client_type() {
        for (client_type, access, refresh) in [
            ("agent", Duration::minutes(15), Duration::hours(24)),
            ("human", Duration::hours(1), Duration::days(30)),
            ("service", Duration::hours(1), Duration::days(90)),
            ("unknown", Duration::minutes(15), Duration::hours(24)),
        ] {
            assert_eq!(access_token_ttl(client_type), access, "{client_type}");
            assert_eq!(refresh_token_ttl(client_type), refresh, "{client_type}");
        }
    }
}

#[cfg(test)]
mod debug_tests {
    use super::{TokenRequest, TokenResponse};

    /// Each credential alone, so a failure names the one shown.
    #[test]
    fn debug_leaves_out_every_credential_of_a_token_request() {
        for field in [
            "client_secret",
            "client_assertion",
            "refresh_token",
            "id_token",
            "assertion",
            "code",
            "code_verifier",
            "redeem_secret",
            "subject_token",
        ] {
            let req: TokenRequest = serde_json::from_value(serde_json::json!({
                "grant_type": "a-grant",
                "client_id": "client-1",
                field: "marker-value",
            }))
            .unwrap();
            let shown = format!("{req:?}");
            assert!(shown.contains("a-grant"), "{shown}");
            assert!(shown.contains("client-1"), "{shown}");
            assert!(!shown.contains("marker-value"), "{field}: {shown}");
        }
    }

    #[test]
    fn debug_leaves_out_the_issued_tokens() {
        let shown = format!(
            "{:?}",
            TokenResponse {
                access_token: "marker-value".into(),
                token_type: "Bearer".into(),
                expires_in: 900,
                refresh_token: Some("marker-value".into()),
                scope: "claims:read".into(),
                issued_token_type: None
            }
        );
        assert!(shown.contains("claims:read"), "{shown}");
        assert!(!shown.contains("marker-value"), "{shown}");
    }
}
