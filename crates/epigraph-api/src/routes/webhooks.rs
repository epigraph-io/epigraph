//! Webhook subscription management endpoints
//!
//! POST   /api/v1/webhooks     - Register a new webhook subscription (protected)
//! GET    /api/v1/webhooks     - List the CALLER'S webhook subscriptions (protected)
//! GET    /api/v1/webhooks/:id - Get one of the caller's subscriptions (protected)
//! DELETE /api/v1/webhooks/:id - Remove a webhook subscription (protected)
//!
//! Webhooks enable external systems to receive real-time notifications when
//! epistemic events occur (claims submitted, truth updated, etc.). Payload
//! integrity is ensured via HMAC-SHA256 signing with a per-subscription secret.
//!
//! # Tenancy (PR-10)
//!
//! Two separate properties, both of which were absent:
//!
//! 1. **Subscription visibility.** `list_webhooks` and `get_webhook` took no
//!    auth extractor at all and returned every subscription in the process —
//!    id, url, event-type filter, created_at — to any authenticated caller.
//!    Both now take
//!    [`RequirePrincipal`](crate::middleware::bearer::RequirePrincipal) and
//!    answer only for rows whose `agent_id` is the caller's. (Anonymity was
//!    never the vector: both routes have always sat on the `protected` chain
//!    behind `bearer_auth_middleware`. Cross-tenant disclosure to an
//!    authenticated stranger was.)
//!
//! 2. **Fan-out.** [`deliver_event`] filtered on `sub.active` and
//!    `sub.event_types` and nothing else, so a `ClaimSubmitted` for a
//!    group-private claim was POSTed, in full, to every subscriber in the
//!    instance. It now resolves each subscription's `agent_id` into an
//!    [`epigraph_db::Viewer`] and drops any event whose payload names a claim
//!    that viewer cannot read.
//!
//! ## Why the event payload, and not a group on the event
//!
//! The plan's *Files* line says `owner_group_id` is "added to
//! `EpiGraphEvent`". `EpiGraphEvent` is an **enum of 11 variants** (not the
//! ~20 the scope recon estimated, and not a struct), so that literally means
//! editing eleven variants and every construction site, where one missed
//! variant is a silent fail-open. Worse, it is not derivable: four variants
//! (`ReputationChanged`, `AgentCreated`, `AgentSuspended`,
//! `WorkflowCompleted`) carry no `claim_id`, so the field would be `None` for
//! them and `None` would have to mean something.
//!
//! PR-09 already shipped the mechanism that answers the same question without
//! a schema change: scan the serialised payload for uuid-shaped tokens
//! (`routes/events.rs::payload_uuids`) and ask
//! `ClaimRepository::hidden_claim_ids` which of them name claims that exist and
//! are invisible (since migration 450, `EdgeRepository::hidden_edge_ids` the
//! same for edges). Over-collecting is safe in that direction — a token naming
//! no such row cannot suppress anything. PR-09's commit body makes the
//! argument in the other direction verbatim ("any key allowlist is a rule the
//! next emitter escapes"), and a per-variant `owner_group_id` is a key
//! allowlist with extra steps.
//!
//! `epigraph-events` is therefore untouched by this PR.
//!
//! ## What this filter does NOT decide — stated, not glossed
//!
//! The predicate implemented here is exactly "the payload names no claim and no
//! edge this subscriber cannot read". Two things follow that an earlier draft of this
//! doc asserted its way past, and both are recorded in
//! `docs/tenancy/progress.json` under `open_findings` with owner PRs rather
//! than fixed here:
//!
//! * **A uuid naming no `claims` row does not suppress.** That is
//!   `hidden_claim_ids`' documented contract ("an id that names no row at all
//!   is not returned"), and it remains permissive here. The two available
//!   in-scope fixes to the FILTER are both wrong. Suppressing on
//!   named-but-absent would suppress nearly everything, because `payload_uuids`
//!   also collects agent, frame and workflow ids, none of which name a `claims`
//!   row. Narrowing the scan to the ids an event *declares* as claim ids is the
//!   key allowlist rejected three paragraphs up. So the branch is named here and
//!   in [`agent_may_receive`] instead of being left out of a "fails closed" list
//!   it contradicts. It is not a PR-10 regression: before this PR every event
//!   went to every subscriber unconditionally.
//!
//!   What has changed is the CALLER that exercised it.
//!   `routes/batch.rs::batch_create_claims` (since removed with its route,
//!   backlog b8f4cb10) inserted only into
//!   `AppState::claim_store` — never into `claims` — and published a
//!   `ClaimSubmitted` per item, so every batch import sent a claim id, a
//!   synthetic agent id and a truth value to every active subscription with no
//!   tenancy decision possible. That handler stopped publishing, and is now
//!   gone. The filter is unchanged, so this bullet stands as a
//!   statement about the filter. It is no longer reachable from a request path
//!   that manufactures unknown claim ids on purpose.
//! * **"No claim uuid" is not the same as "no cross-tenant content."** Four
//!   variants (`ReputationChanged`, `AgentCreated`, `AgentSuspended`,
//!   `WorkflowCompleted`) carry no `claim_id`, so this filter has nothing to
//!   act on and they are delivered. For `AgentCreated` and `WorkflowCompleted`
//!   that is harmless — `AgentRole` and `WorkflowState` are unit-only enums.
//!   For `AgentSuspended` it is not: `SuspensionReason::{PolicyViolation,
//!   SecurityConcern, Administrative}` each carry a `details: String` of
//!   operator-authored free text, and `ReputationChanged` carries per-agent
//!   scores. Nothing in production publishes either — every construction site
//!   of both is inside `epigraph-events`' own tests and its `event_type()`
//!   round-trip fixture, measured by grep over `crates/` — so this is latent,
//!   not live, and inventing a delivery policy for a variant no code emits
//!   would be policy without a requirement. The obligation is filed; the
//!   claim "they carry no claim content to leak" is withdrawn, because the
//!   property the fan-out needs is *no cross-tenant content*, which is a
//!   strictly stronger one.

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use chrono::Utc;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;
use uuid::Uuid;

use crate::errors::ApiError;
use crate::state::{AppState, SealedWebhookSecret, WebhookSubscription};

// =============================================================================
// REQUEST TYPES
// =============================================================================

/// Request body for registering a new webhook subscription
#[derive(Deserialize)]
pub struct WebhookRegistration {
    /// Target URL for webhook delivery
    pub url: String,
    /// Filter: which event types to send (empty = all)
    pub event_types: Vec<String>,
    /// HMAC-SHA256 secret for payload signing (minimum 32 characters)
    pub secret: String,
}

impl std::fmt::Debug for WebhookRegistration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookRegistration")
            .field("url", &epigraph_jobs::egress::url_for_log(&self.url))
            .field("event_types", &self.event_types)
            .field("secret", &"<redacted>")
            .finish_non_exhaustive()
    }
}

// =============================================================================
// SECURITY CONSTANTS
// =============================================================================

/// Minimum length of the webhook secret in characters.
/// A 32-character secret provides adequate entropy for HMAC-SHA256 signing.
const MIN_SECRET_LENGTH: usize = 32;

/// Most active subscriptions one principal may hold. Registration beyond it is
/// refused (409); deleting one makes room.
pub const MAX_SUBSCRIPTIONS_PER_AGENT: usize = 20;

/// The 409 at [`MAX_SUBSCRIPTIONS_PER_AGENT`].
fn subscription_limit_reached() -> ApiError {
    ApiError::Conflict {
        reason: format!(
            "this principal already has {MAX_SUBSCRIPTIONS_PER_AGENT} active webhook \
             subscriptions, the most one principal may hold; delete one first"
        ),
    }
}

// =============================================================================
// DELIVERY-TARGET POLICY
// =============================================================================

/// Is this URL an acceptable webhook delivery target **on its face**?
///
/// Returns `Ok(())` when it is, or `Err(reason)` with a message safe to return
/// to the caller (it repeats back only what the caller already supplied).
///
/// This is the no-DNS half of the policy, and it is
/// `epigraph_jobs::egress::parse_and_classify` — the ONE shared egress module
/// every outbound webhook path uses, so the API and `epigraph-jobs` cannot hold
/// two definitions of "internal". It checks, in order:
///
/// 1. The string parses as an absolute URL (after trimming).
/// 2. The scheme is `http` or `https`.
/// 3. There is a host.
/// 4. An **IP literal** host is outside the egress table: loopback, private,
///    link-local (metadata), CGNAT, multicast, broadcast, documentation and the
///    other non-global special-purpose ranges, and every IPv6 spelling that
///    embeds one of those (IPv4-mapped, IPv4-compatible, NAT64, 6to4).
/// 5. A **name** host is not one RFC 6761 reserves to loopback (`localhost`,
///    `*.localhost`, case-insensitive, trailing dot ignored).
///
/// # A name that passes here is NOT yet accepted
///
/// A name is only as safe as what it resolves to. The second half of the
/// policy is `EgressGuard::vet`, which resolves the name ONCE and refuses it if
/// ANY answer is internal (or if it does not resolve). It runs:
///
/// * at **registration**, in [`register_webhook`], through
///   `AppState::webhook_egress`, after the cheap checks; and
/// * at **every delivery**, in `deliver_while_owed`, which then dials
///   ONLY the vetted addresses (see [`pinned_client`]). That is the DNS
///   rebinding defence: the client never resolves the name itself, so a
///   record that changes between the check and the send changes nothing.
///
/// Because delivery re-vets, rows grandfathered in `webhook_subscriptions`
/// (re-armed by boot hydration without passing through registration) are held
/// to the same policy every time they are delivered to.
///
/// # What this still does NOT cover — stated, not implied
///
/// * **It is not an allowlist.** Any public host is accepted.
/// * **Migration 085's constraint is unchanged.** `CHECK (btrim(url) <> '')`
///   still mirrors only the non-empty check; the policy lives in code.
fn validate_webhook_url(raw: &str) -> Result<(), String> {
    epigraph_jobs::egress::parse_and_classify(raw)
        .map(|_| ())
        .map_err(|denied| denied.to_string())
}

// =============================================================================
// HMAC-SHA256 PAYLOAD SIGNING
// =============================================================================

/// Sign a webhook payload using HMAC-SHA256
///
/// Returns the hex-encoded signature string that recipients can use
/// to verify payload integrity and authenticity.
///
/// # Arguments
/// * `secret` - The shared secret for this webhook subscription
/// * `payload` - The raw payload bytes to sign
pub fn sign_webhook_payload(secret: &str, payload: &[u8]) -> String {
    type HmacSha256 = Hmac<Sha256>;

    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(payload);
    let result = mac.finalize();
    hex::encode(result.into_bytes())
}

// =============================================================================
// SIGNING SECRETS AT REST (migration 408, backlog ec302794)
// =============================================================================

/// Environment variable holding the AES-256 key that seals webhook signing
/// secrets: exactly 32 bytes, standard base64 (`openssl rand -base64 32`).
pub const WEBHOOK_SECRET_KEY_ENV: &str = "EPIGRAPH_WEBHOOK_SECRET_KEY";

/// Environment variable naming that key. Stored beside every ciphertext
/// (`webhook_subscriptions.secret_key_id`) and bound into its AAD.
pub const WEBHOOK_SECRET_KEY_ID_ENV: &str = "EPIGRAPH_WEBHOOK_SECRET_KEY_ID";

/// Domain separator for the AES-GCM additional authenticated data.
const SECRET_AAD_DOMAIN: &[u8] = b"epigraph.webhook_subscriptions.secret.v1\0";

/// The server key that seals webhook signing secrets before they are stored
/// and opens them for the duration of one delivery's signature.
///
/// # Where it comes from and where it goes
///
/// `bin/server.rs` builds it once with [`Self::from_env`] and hands it to
/// `register_webhook` (an `axum::Extension`, read as an `Option` so its
/// absence is a 503 and never a 500) and to the dispatcher
/// ([`WebhookDeliveryConfig::secret_key`]). Nothing reads the environment at
/// request time.
///
/// # What it binds
///
/// The AAD is a domain tag, the subscription id and the key id, so a
/// ciphertext copied onto another row, or relabelled with another key id,
/// does not open. [`Self::open`] also compares the stored key id with this
/// key's before decrypting, so a key-id mismatch is reported as one rather
/// than as a generic decryption failure.
///
/// One key at a time. There is no keyring: changing the key bytes or the key
/// id makes every stored subscription undeliverable until it is re-registered
/// (`docs/deploy.md`).
///
/// `Debug` is written by hand and prints the key id only. No error this type
/// produces carries key material, a secret, or a variable's value.
#[derive(Clone)]
pub struct WebhookSecretKey {
    key: [u8; 32],
    key_id: String,
}

impl std::fmt::Debug for WebhookSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookSecretKey")
            .field("key", &"<redacted>")
            .field("key_id", &self.key_id)
            .finish()
    }
}

/// Why the webhook secret key could not be configured. Names the variable,
/// never its value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WebhookSecretKeyError {
    /// One of the two variables is set and the other is not.
    #[error("{missing} is not set but {present} is; set both or neither")]
    Partial {
        missing: &'static str,
        present: &'static str,
    },
    /// The key is not standard base64.
    #[error("{WEBHOOK_SECRET_KEY_ENV} is not valid base64")]
    NotBase64,
    /// The key decodes to the wrong number of bytes.
    #[error("{WEBHOOK_SECRET_KEY_ENV} must decode to 32 bytes, got {len}")]
    WrongLength { len: usize },
    /// The key id is empty or whitespace.
    #[error("{WEBHOOK_SECRET_KEY_ID_ENV} must not be blank")]
    BlankKeyId,
    /// This variable is set to something that is not valid Unicode.
    #[error("{0} is not valid Unicode")]
    NotUnicode(&'static str),
}

/// Why a signing secret could not be sealed or opened. Carries no secret and
/// no key bytes, only the class of failure (and key ids, which are names).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WebhookSecretError {
    /// The secret was sealed under a different key id than the one configured.
    #[error("sealed under key id `{stored}`, but the configured key id is `{configured}`")]
    KeyIdMismatch { stored: String, configured: String },
    /// The stored nonce is not 12 bytes.
    #[error("stored nonce is {len} bytes, not 12")]
    MalformedNonce { len: usize },
    /// AES-GCM refused: wrong key bytes, or a tampered ciphertext or AAD.
    #[error("the sealed secret did not open under the configured key")]
    DecryptFailed,
    /// The opened bytes are not UTF-8 (the registration secret is a string).
    #[error("the opened secret is not UTF-8")]
    NotUtf8,
    /// AES-GCM could not seal.
    #[error("the secret could not be sealed")]
    EncryptFailed,
}

impl WebhookSecretKey {
    /// A key from its 32 bytes and its id.
    ///
    /// # Errors
    /// [`WebhookSecretKeyError::BlankKeyId`] when `key_id` is blank.
    pub fn new(key: [u8; 32], key_id: &str) -> Result<Self, WebhookSecretKeyError> {
        let key_id = key_id.trim();
        if key_id.is_empty() {
            return Err(WebhookSecretKeyError::BlankKeyId);
        }
        Ok(Self {
            key,
            key_id: key_id.to_string(),
        })
    }

    /// A key from the two variables' values.
    ///
    /// # Errors
    /// The key is not standard base64, does not decode to 32 bytes, or the id
    /// is blank.
    pub fn from_base64(key_b64: &str, key_id: &str) -> Result<Self, WebhookSecretKeyError> {
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(key_b64.trim())
            .map_err(|_| WebhookSecretKeyError::NotBase64)?;
        let key: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| WebhookSecretKeyError::WrongLength { len: bytes.len() })?;
        Self::new(key, key_id)
    }

    /// The key from [`WEBHOOK_SECRET_KEY_ENV`] and [`WEBHOOK_SECRET_KEY_ID_ENV`].
    ///
    /// `Ok(None)` when neither is set (or both are empty): webhooks are then
    /// unavailable, which the caller logs.
    ///
    /// # Errors
    /// One is set without the other, one is not Unicode, or
    /// [`Self::from_base64`] refuses them.
    pub fn from_env() -> Result<Option<Self>, WebhookSecretKeyError> {
        let read = |name: &'static str| {
            crate::unicode_value(name, std::env::var_os(name))
                .map(|v| v.filter(|v| !v.trim().is_empty()))
                .map_err(|_| WebhookSecretKeyError::NotUnicode(name))
        };
        Self::from_values(
            read(WEBHOOK_SECRET_KEY_ENV)?.as_deref(),
            read(WEBHOOK_SECRET_KEY_ID_ENV)?.as_deref(),
        )
    }

    /// [`Self::from_env`] over given values, so the rule is testable without
    /// touching the process environment.
    ///
    /// # Errors
    /// As [`Self::from_env`].
    pub fn from_values(
        key_b64: Option<&str>,
        key_id: Option<&str>,
    ) -> Result<Option<Self>, WebhookSecretKeyError> {
        match (key_b64, key_id) {
            (None, None) => Ok(None),
            (Some(_), None) => Err(WebhookSecretKeyError::Partial {
                missing: WEBHOOK_SECRET_KEY_ID_ENV,
                present: WEBHOOK_SECRET_KEY_ENV,
            }),
            (None, Some(_)) => Err(WebhookSecretKeyError::Partial {
                missing: WEBHOOK_SECRET_KEY_ENV,
                present: WEBHOOK_SECRET_KEY_ID_ENV,
            }),
            (Some(k), Some(id)) => Self::from_base64(k, id).map(Some),
        }
    }

    /// This key's id, as stored beside every ciphertext it seals.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    fn aad(subscription_id: Uuid, key_id: &str) -> Vec<u8> {
        let mut aad = Vec::with_capacity(SECRET_AAD_DOMAIN.len() + 16 + key_id.len());
        aad.extend_from_slice(SECRET_AAD_DOMAIN);
        aad.extend_from_slice(subscription_id.as_bytes());
        aad.extend_from_slice(key_id.as_bytes());
        aad
    }

    /// Seal `secret` for the subscription `subscription_id`.
    ///
    /// # Errors
    /// [`WebhookSecretError::EncryptFailed`] if AES-GCM refuses.
    pub fn seal(
        &self,
        subscription_id: Uuid,
        secret: &str,
    ) -> Result<SealedWebhookSecret, WebhookSecretError> {
        let payload = epigraph_crypto::encryption::encrypt(
            secret.as_bytes(),
            &self.key,
            &Self::aad(subscription_id, &self.key_id),
        )
        .map_err(|_| WebhookSecretError::EncryptFailed)?;
        Ok(SealedWebhookSecret {
            ciphertext: payload.ciphertext,
            nonce: payload.nonce.to_vec(),
            key_id: self.key_id.clone(),
        })
    }

    /// Open the secret sealed for `subscription_id`. Fails closed: any
    /// mismatch is an error, never a fallback.
    ///
    /// # Errors
    /// The key id differs, the nonce is malformed, AES-GCM refuses (wrong key
    /// bytes, tampering, another row's ciphertext), or the plaintext is not
    /// UTF-8.
    pub fn open(
        &self,
        subscription_id: Uuid,
        sealed: &SealedWebhookSecret,
    ) -> Result<String, WebhookSecretError> {
        if sealed.key_id != self.key_id {
            return Err(WebhookSecretError::KeyIdMismatch {
                stored: sealed.key_id.clone(),
                configured: self.key_id.clone(),
            });
        }
        let nonce: [u8; 12] =
            sealed
                .nonce
                .as_slice()
                .try_into()
                .map_err(|_| WebhookSecretError::MalformedNonce {
                    len: sealed.nonce.len(),
                })?;
        let payload = epigraph_crypto::encryption::EncryptedPayload {
            nonce,
            ciphertext: sealed.ciphertext.clone(),
        };
        let bytes = epigraph_crypto::encryption::decrypt(
            &payload,
            &self.key,
            &Self::aad(subscription_id, &sealed.key_id),
        )
        .map_err(|_| WebhookSecretError::DecryptFailed)?;
        String::from_utf8(bytes).map_err(|_| WebhookSecretError::NotUtf8)
    }
}

// =============================================================================
// HANDLERS
// =============================================================================

/// Register a new webhook subscription
///
/// POST /api/v1/webhooks
///
/// Requires `webhooks:write` scope. The caller must provide a valid URL,
/// event type filters, and a secret of at least 32 characters for
/// HMAC-SHA256 payload signing.
///
/// # What a subscription receives
///
/// Only what the API's in-memory event bus carries, which today is three
/// publishers: `submit::submit_packet` and `versioning::supersede_claim`
/// (`ClaimSubmitted`) and `challenge::submit_challenge` (`ClaimChallenged`).
/// `POST /api/v1/claims`, every other route and
/// every MCP tool publish nothing, so a subscriber never hears of those
/// writes. Delivery is in-process and best-effort: lost on restart, publish
/// errors discarded, no durable retry. `docs/deploy.md` ("What webhooks see",
/// backlog 5902eed5) has the full list.
///
/// # Delivery-target policy
///
/// The URL is checked twice. First against [`validate_webhook_url`] (shape,
/// scheme, IP literals, reserved loopback names — no DNS), early, next to the
/// other cheap checks. Then, after the principal check and just before
/// anything is persisted, its host is RESOLVED through
/// `AppState::webhook_egress` and refused if any answer is internal or if it
/// does not resolve. Resolution runs last so a request that fails a cheap
/// check never costs a DNS lookup. Delivery re-vets on every send and dials
/// only the vetted addresses; see [`validate_webhook_url`]'s doc.
///
/// The check sits in the handler BODY, not in an extractor and not in the
/// schema. Body, because it is a validation of the parsed payload and belongs
/// next to the existing non-empty and secret-length checks — and because
/// `negative_tests.rs::register_webhook_wrong_scope_with_malformed_body_returns_403_not_422`
/// runs this handler against a deliberately dead pool, so the scope rejection
/// must still precede anything that touches the database (this check touches
/// nothing). Not the schema, because migration 085 is applied and unchanged.
///
/// # Write path — disclosed deliberately
///
/// PR-10 makes this handler write to the database (`webhook_subscriptions`,
/// migration 085) where it previously only touched an in-memory map. It adds
/// **no** write-side tenancy predicate: no `writable_bind()`, no `WITH CHECK`,
/// no policy. PR-16 owns that mechanism and it does not exist yet. What this
/// handler does is authenticate, check scope, and record the principal — which
/// is authentication, not the PR-16 control.
///
/// The scope gate stays in the **extractor** (`RequireScopeWebhooksWrite`) and
/// must not move into the body: `FromRequestParts` runs before `Json`, so a
/// wrong-scope request is 403 rather than 422 (issue #128), and
/// `negative_tests.rs::register_webhook_wrong_scope_with_malformed_body_returns_403_not_422`
/// pins it against a deliberately dead pool that a body-side check would try to
/// use.
///
/// # Errors
///
/// - 400 Bad Request: empty URL; a URL that is unparseable, non-`http(s)`, or
///   aimed at an internal/loopback/link-local host (see
///   [`validate_webhook_url`]); a host NAME that resolves to any internal
///   address or does not resolve at all; or a secret shorter than 32
///   characters
/// - 401 Unauthorized: Missing or invalid Bearer token, or a token that names
///   no `agents.id`
/// - 403 Forbidden: Missing `webhooks:write` scope
/// - 409 Conflict: the caller already holds [`MAX_SUBSCRIPTIONS_PER_AGENT`]
///   active subscriptions
/// - 500 Internal: the subscription could not be persisted (including a token
///   naming an agent that no longer exists — an FK violation)
/// - 503 Service Unavailable: the server has no webhook secret key
///   (`EPIGRAPH_WEBHOOK_SECRET_KEY` / `EPIGRAPH_WEBHOOK_SECRET_KEY_ID`), so it
///   cannot store a signing secret without storing it in plaintext
/// - 201 Created: Webhook subscription registered successfully
///
/// # The secret is sealed before anything is stored (migration 408)
///
/// The registered secret is sealed with [`WebhookSecretKey::seal`] under the
/// server's key, bound to the new subscription's id, and only the sealed form
/// reaches the table and the in-process store. With no key configured the
/// handler refuses (503) rather than store plaintext. The key arrives as an
/// `Option<Extension<_>>`: an absent layer is that same 503, never a 500, and
/// the extractor reads no body and touches no pool, so the scope gate still
/// runs first (403 before 422).
pub async fn register_webhook(
    State(state): State<AppState>,
    scope: crate::middleware::bearer::RequireScopeWebhooksWrite,
    secret_key: Option<axum::Extension<std::sync::Arc<WebhookSecretKey>>>,
    Json(registration): Json<WebhookRegistration>,
) -> Result<(StatusCode, Json<WebhookSubscription>), ApiError> {
    // Scope gate ran in the extractor; if we reach the body, the caller has
    // `webhooks:write`. See `RequireScopeWebhooksWrite` in `middleware::bearer`.
    let auth = &scope.0;

    // 1. Validate URL is not empty
    if registration.url.trim().is_empty() {
        return Err(ApiError::BadRequest {
            message: "Webhook URL must not be empty".to_string(),
        });
    }

    // 1b. Reject SSRF targets (internal hosts, non-http schemes) before the
    //     subscription is ever stored: validate against the scheme allowlist and the
    //     internal-address denylist. Kept as a separate step from the
    //     non-emptiness check above because that one, and only that one, is
    //     mirrored by migration 085's `CHECK (btrim(url) <> '')`; this policy
    //     lives here and nowhere else.
    validate_webhook_url(registration.url.trim())
        .map_err(|message| ApiError::BadRequest { message })?;

    // 2. Validate secret length (minimum 32 characters for adequate entropy)
    if registration.secret.len() < MIN_SECRET_LENGTH {
        return Err(ApiError::BadRequest {
            message: format!(
                "Webhook secret must be at least {} characters, got {}",
                MIN_SECRET_LENGTH,
                registration.secret.len()
            ),
        });
    }

    // 3. Determine the owning principal.
    //
    // `auth.agent_id`, NOT the old `auth.owner_id.unwrap_or(auth.client_id)`.
    // That was an `oauth_clients.id`: adequate as an equality token for the
    // delete check and useless for anything else, because
    // `Viewer::resolve` takes an `agents.id`. Refusing here rather than
    // storing `None` is what lets `deliver_event` treat a principal-less
    // subscription as unreachable-and-therefore-a-bug instead of a case it has
    // to have a policy for.
    let Some(agent_id) = auth.agent_id else {
        return Err(ApiError::Unauthorized {
            reason: "token carries no agent_id; re-authenticate to obtain \
                     a token bound to a principal"
                .into(),
        });
    };

    // 3a. No key, no registration. Storing the secret needs the key that
    //     seals it (migration 408 has no plaintext column, and the in-process
    //     store holds only the sealed form), so without one this server cannot
    //     accept any subscription. 503 and not 500: it is a configuration the
    //     operator supplies, named in the body (the variable NAMES only).
    //     After the cheap 400s and the principal check, so a caller still
    //     learns about its own mistakes; before the DNS lookup and the write.
    //     (Unwrapped with `.map`, not a destructuring `Some(Extension(..))`:
    //     `viewer_route_table_lint.rs` censuses that spelling as the AuthContext
    //     idiom, and this extension is not one.)
    let Some(secret_key) = secret_key.map(|axum::Extension(key)| key) else {
        tracing::warn!(
            agent_id = %agent_id,
            "Refusing webhook registration: no webhook secret key is configured \
             ({WEBHOOK_SECRET_KEY_ENV} / {WEBHOOK_SECRET_KEY_ID_ENV})"
        );
        // A literal (the two variable names, never a value): a 503's text is
        // rendered verbatim (`error_text_ratchet.rs`).
        return Err(ApiError::ServiceUnavailable {
            service: "webhook registration: the server has no webhook secret key \
                      (EPIGRAPH_WEBHOOK_SECRET_KEY and EPIGRAPH_WEBHOOK_SECRET_KEY_ID are not \
                      configured)"
                .to_string(),
        });
    };

    // 3b. Resolve the host ONCE and refuse it if ANY answer is internal, or if
    //     it does not resolve (backlog c89b65b0: a public name with a record
    //     pointing at loopback or the metadata address passed step 1b on its
    //     face). Last of the checks, so every cheaper refusal above costs no
    //     DNS lookup. Nothing is pinned here — registration never dials — and
    //     delivery re-vets every send, so this is the early, caller-visible
    //     verdict rather than the only one.
    //
    //     THE 400 BODY IS `public_message()`, NOT `to_string()`. The full
    //     verdict can name what the SERVER's resolver answered for a name
    //     (an internal address and its range) or the resolver's error text;
    //     echoing that would let any `webhooks:write` holder map internal DNS.
    //     The full verdict goes to the server log instead.
    state
        .webhook_egress
        .vet(registration.url.trim())
        .await
        .map_err(|denied| {
            tracing::warn!(
                agent_id = %agent_id,
                denied = %denied,
                "Refusing webhook registration: target host failed egress vetting"
            );
            ApiError::BadRequest {
                message: denied.public_message(),
            }
        })?;

    // 4. Create the subscription
    //
    // THE STORED URL IS THE ONE THAT WAS JUDGED. Steps 1 and 1b validate
    // `registration.url.trim()`; storing the untrimmed string would leave the
    // row differing from the value the policy actually inspected. The difference
    // is only surrounding whitespace and `reqwest` would normalise or reject it
    // at delivery time, so this is not a bypass being closed — it is the
    // validated-versus-persisted divergence being removed before it can become
    // one.
    //
    // THE SECRET IS SEALED HERE, after the id exists (the AAD binds it), and
    // the plaintext goes no further than this function: the row and the store
    // entry both carry only `sealed_secret`.
    let id = Uuid::new_v4();
    let sealed_secret = secret_key.seal(id, &registration.secret).map_err(|e| {
        tracing::error!(agent_id = %agent_id, error = %e, "webhook secret sealing failed");
        ApiError::InternalError {
            message: "Failed to seal webhook secret".to_string(),
        }
    })?;
    let subscription = WebhookSubscription {
        id,
        url: registration.url.trim().to_string(),
        event_types: registration.event_types,
        created_at: Utc::now(),
        active: true,
        sealed_secret,
        agent_id: Some(agent_id),
    };

    // 5. Persist FIRST, then cache. This is a choice between two torn states,
    //    not an elimination of them, and both are named here so the next
    //    reader does not have to rediscover the one that was left out:
    //
    //      * store-but-no-row (cache first): the caller gets a 201, deliveries
    //        work until the next restart, and then the subscription vanishes
    //        with no error anywhere. That is the failure migration 085 exists
    //        to end.
    //      * row-but-no-store (this order): the caller gets a 201 and receives
    //        nothing until the process restarts and hydration picks the row up.
    //
    //    The second is strictly recoverable and the first is not, so the write
    //    goes to the table first. Neither is atomic; making it so would mean a
    //    transaction spanning a `RwLock`, which is not a thing.
    #[cfg(feature = "db")]
    {
        let row = epigraph_db::WebhookSubscriptionRow {
            id: subscription.id,
            agent_id,
            url: subscription.url.clone(),
            event_types: subscription.event_types.clone(),
            secret_ciphertext: subscription.sealed_secret.ciphertext.clone(),
            secret_nonce: subscription.sealed_secret.nonce.clone(),
            secret_key_id: subscription.sealed_secret.key_id.clone(),
            active: subscription.active,
            created_at: subscription.created_at,
        };
        let stored = epigraph_db::WebhookSubscriptionRepository::insert_within_limit(
            &state.db_pool,
            &row,
            MAX_SUBSCRIPTIONS_PER_AGENT as i64,
        )
        .await
        .map_err(|e| {
            tracing::error!(error = %e, agent_id = %agent_id, "webhook persistence failed");
            // The driver text stays in the log and out of the body. This is
            // a NEW 500 surface — `register_webhook` could not fail on I/O
            // before PR-10 — and `errors.rs`'s `IntoResponse` serialises
            // `message` verbatim, so `{e}` would hand an API client
            // constraint names, relation names and driver internals
            // (`violates foreign key constraint
            // "webhook_subscriptions_agent_id_fkey"`). The `tracing::error!`
            // one line up already carries everything an operator needs.
            ApiError::InternalError {
                message: "Failed to persist webhook subscription".to_string(),
            }
        })?;
        if !stored {
            return Err(subscription_limit_reached());
        }
    }

    // 6. Store the subscription
    {
        let mut store = state.webhook_store.write().await;
        // Without a database the store is the only record to count.
        #[cfg(not(feature = "db"))]
        if store
            .values()
            .filter(|s| s.active && s.agent_id == Some(agent_id))
            .count()
            >= MAX_SUBSCRIPTIONS_PER_AGENT
        {
            return Err(subscription_limit_reached());
        }
        store.insert(subscription.id, subscription.clone());
    }

    Ok((StatusCode::CREATED, Json(subscription)))
}

/// List the caller's active webhook subscriptions
///
/// GET /api/v1/webhooks
///
/// **Changed in PR-10.** This used to take `State` alone and return every
/// active subscription in the process to any authenticated caller. That is a
/// cross-tenant disclosure of the instance's delivery topology — every
/// subscriber's endpoint URL and event-type filter. (The signing secret, sealed
/// since migration 408, and `agent_id` are skipped by serde, so neither ever
/// left the process.)
///
/// It now requires a principal and returns only that principal's rows.
/// Operator tooling that enumerated all subscriptions through this endpoint
/// stops working, deliberately; there is no admin-wide variant, and adding one
/// is a new route, a new allowlist entry and a new scope, not a fall-through.
///
/// No scope gate is added. `webhooks:write` would make a read require a write
/// scope, and a `webhooks:read` scope would mean editing
/// `epigraph-core::canonical_scopes` and the role vocabulary — outside this
/// PR's ledgered scope. The ownership filter, not a scope, is the control.
///
/// Webhooks are principal-only; a delegate acting under a delegated run token
/// gets no webhook authority (backlog 9cd4592b): a delegated request is
/// refused before the store is read ([`refuse_delegated`]).
///
/// # Errors
///
/// - 401 Unauthorized: no `AuthContext`, or a token that names no `agents.id`
/// - 403 Forbidden: a delegated run token
pub async fn list_webhooks(
    State(state): State<AppState>,
    caller: crate::middleware::bearer::RequirePrincipal,
) -> Result<Json<Vec<WebhookSubscription>>, ApiError> {
    refuse_delegated(&caller.auth)?;
    let store = state.webhook_store.read().await;
    let subscriptions: Vec<WebhookSubscription> = store
        .values()
        .filter(|sub| sub.active)
        // `== Some(principal)` and not a match on `Some`/`None`: a subscription
        // with no principal matches nobody. Fail closed.
        .filter(|sub| sub.agent_id == Some(caller.principal))
        .cloned()
        .collect();
    Ok(Json(subscriptions))
}

/// The refusal [`refuse_delegated`] answers.
const WEBHOOKS_PRINCIPAL_ONLY: &str =
    "webhooks are principal-only: a delegate acting under a delegated run token has no \
     webhook authority";

/// Webhooks are principal-only (backlog 9cd4592b): refuse a request that
/// carries a delegated run token (`dlg`), whatever it asks for and whoever
/// owns the subscription, the token's own operated principal included.
///
/// No database read: a `dlg` context reaches a handler only after the bearer
/// middleware found its delegation live for this request (`admit_delegated`;
/// the non-`db` build refuses every one there), so its presence alone decides.
/// The delegated scope ceiling already keeps `webhooks:write` off such a
/// token; this refusal is what keeps list and get, which take no scope, and
/// delete, whose scope refusal would name the scope rather than the rule,
/// closed to a delegate.
fn refuse_delegated(auth: &crate::middleware::bearer::AuthContext) -> Result<(), ApiError> {
    if auth.delegated_by.is_some() {
        return Err(ApiError::Forbidden {
            reason: WEBHOOKS_PRINCIPAL_ONLY.into(),
        });
    }
    Ok(())
}

/// Get one of the caller's webhook subscriptions by ID
///
/// GET /api/v1/webhooks/:id
///
/// **Changed in PR-10.** This used to take `State` + `Path` alone: a
/// straightforward IDOR — any authenticated caller could fetch any
/// subscription by uuid.
///
/// A subscription owned by someone else answers **403**, not 404. That is the
/// same answer `delete_webhook` gives for the same condition on the same
/// resource pair, and `delete_webhook_by_different_caller_returns_403` pins it;
/// two different answers to "you do not own this" on one route pair is a thing
/// the next reader has to reconstruct. The existence-disclosure this trades
/// away is bounded: the id is an unguessable v4 uuid and the caller is already
/// authenticated.
///
/// Webhooks are principal-only; a delegate acting under a delegated run token
/// gets no webhook authority (backlog 9cd4592b): a delegated request is
/// refused before the store is read, for every subscription, its own
/// principal's included ([`refuse_delegated`]).
///
/// # Errors
///
/// - 401 Unauthorized: no `AuthContext`, or a token that names no `agents.id`
/// - 403 Forbidden: the subscription belongs to another principal, or the
///   request carries a delegated run token
/// - 404 Not Found: No subscription with the given ID
pub async fn get_webhook(
    State(state): State<AppState>,
    caller: crate::middleware::bearer::RequirePrincipal,
    Path(id): Path<Uuid>,
) -> Result<Json<WebhookSubscription>, ApiError> {
    refuse_delegated(&caller.auth)?;
    let store = state.webhook_store.read().await;
    let sub = store.get(&id).cloned().ok_or(ApiError::NotFound {
        entity: "Webhook".to_string(),
        id: id.to_string(),
    })?;
    if sub.agent_id != Some(caller.principal) {
        return Err(ApiError::Forbidden {
            reason: "webhook is owned by another principal".into(),
        });
    }
    Ok(Json(sub))
}

/// Remove a webhook subscription
///
/// DELETE /api/v1/webhooks/:id
///
/// Requires `webhooks:write` scope. The caller must own the webhook
/// or have `claims:admin` scope.
///
/// # PR-10: this handler used to perform no authorization at all
///
/// Both guards were an `if let Some(Extension(ref auth))` over `auth_ctx`
/// with **no `else`**. (Spelled without the `axum::` path segment on purpose:
/// `viewer_route_table_lint.rs::measure_fail_open_scope_sites` is a raw
/// `str::matches` over the file's bytes with no comment stripping, so quoting
/// the fixed idiom verbatim in this doc comment would re-register the site the
/// commit just removed.) With no `AuthContext` in extensions the scope check was
/// skipped, the ownership check was skipped, and `store.remove(&id)` ran
/// unconditionally and returned 204. The only thing standing between that and
/// an unauthenticated delete was `bearer_auth_middleware` 401ing first — an
/// authz control that depends on axum parameter order, which is the exact
/// indictment in `viewer_route_table_lint.rs`'s
/// `fail_open_scope_check_sites_do_not_increase`, and the same shape PR-09
/// removed from `request_viewer`. `docs/tenancy/progress.json`
/// (`decisions_taken.Q7_failopen_scope_site_ownership`) assigns these two sites
/// to PR-10.
///
/// The `("webhooks.rs", 2)` row is REMOVED from that lint's
/// `FAIL_OPEN_SCOPE_SITES` in the same commit — not lowered to 0.
/// `measure_fail_open_scope_sites` only inserts keys with a non-zero count
/// while `expected()` maps every tuple unconditionally, and the assertion
/// compares whole maps, so a zeroed row is a key the measurement cannot
/// produce.
///
/// Ownership is compared on `agent_id` (an `agents.id`) rather than the old
/// `owner_id.unwrap_or(client_id)` (an `oauth_clients.id`). Those coincided for
/// tokens minted by `test_bearer_token_with_scopes`, which uses one uuid for
/// all three fields — a coincidence, not an invariant.
///
/// Webhooks are principal-only; a delegate acting under a delegated run token
/// gets no webhook authority (backlog 9cd4592b). Such a token cannot carry
/// `webhooks:write` (it lies outside the delegated scope ceiling), and it is
/// refused here as well, BEFORE the scope check, so the refusal names the rule
/// rather than a missing scope ([`refuse_delegated`]).
///
/// # Errors
///
/// - 401 Unauthorized: Missing or invalid Bearer token, or a token naming no
///   `agents.id`
/// - 403 Forbidden: Missing scope, caller is not the webhook owner, or the
///   request carries a delegated run token
/// - 404 Not Found: No subscription with the given ID
/// - 500 Internal: the row could not be removed from the table
pub async fn delete_webhook(
    State(state): State<AppState>,
    auth_ctx: Option<axum::Extension<crate::middleware::bearer::AuthContext>>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    // REFUSE when absent. The prescribed shape, from the lint's own message and
    // from `crud.rs::get_theme_embeddings`.
    let axum::Extension(auth) = auth_ctx.ok_or(ApiError::Unauthorized {
        reason: "authentication required".into(),
    })?;

    // Principal-only (backlog 9cd4592b), before the scope check: a delegated
    // run token never holds `webhooks:write`, so after it the refusal would
    // name the scope and hide the rule.
    refuse_delegated(&auth)?;

    // Unconditional, not conditional on the context being present.
    crate::middleware::scopes::check_scopes(&auth, &["webhooks:write"])?;

    let is_admin = auth.has_scope("claims:admin");
    let Some(principal) = auth.agent_id else {
        // A token with `webhooks:write` and no principal cannot be shown to own
        // anything, and `claims:admin` is not a substitute for a principal on a
        // path that has to identify the deleter.
        return Err(ApiError::Unauthorized {
            reason: "token carries no agent_id; re-authenticate to obtain \
                     a token bound to a principal"
                .into(),
        });
    };

    // NO GUARD IS HELD ACROSS THE DATABASE AWAIT.
    //
    // The obvious spelling — take `write()`, look the row up, delete it, then
    // `remove()` — holds the store's write guard for the whole duration of the
    // DB round trip. tokio's `RwLock` is FAIR, so a pending writer blocks new
    // readers: while that guard is held, `deliver_event`'s per-event read lock,
    // `list_webhooks`, `get_webhook` and `register_webhook` all block. A wedged
    // Postgres would therefore stall the very fan-out this PR exists to make
    // correct, and on this host a wedged Postgres is not hypothetical. Clippy
    // does not catch it: `clippy::await_holding_lock` fires only on
    // `std::sync::MutexGuard`, never on a tokio guard.
    //
    // So: copy the one field the decision needs out under a READ guard, drop
    // the guard at the end of the block, decide, hit the database unlocked,
    // and take the write guard solely for the `remove`. `register_webhook`
    // above already persists before taking its lock; this is the same
    // discipline, and the observable 401/403/404 ordering is unchanged.
    let owner = {
        let store = state.webhook_store.read().await;
        store
            .get(&id)
            .ok_or_else(|| ApiError::NotFound {
                entity: "Webhook".to_string(),
                id: id.to_string(),
            })?
            .agent_id
    };

    // Ownership check: caller must be the owner OR have claims:admin.
    if !is_admin && owner != Some(principal) {
        return Err(ApiError::Forbidden {
            reason: "webhook is owned by another principal".into(),
        });
    }

    // Remove from the table before the cache, so a failed delete leaves the
    // subscription live in both rather than resurrecting it at the next boot.
    #[cfg(feature = "db")]
    {
        let deleted = if is_admin {
            epigraph_db::WebhookSubscriptionRepository::delete_as_admin(&state.db_pool, id).await
        } else {
            epigraph_db::WebhookSubscriptionRepository::delete_owned(&state.db_pool, id, principal)
                .await
        };
        let rows = deleted.map_err(|e| {
            tracing::error!(error = %e, webhook_id = %id, "webhook delete failed");
            ApiError::InternalError {
                message: "Failed to delete webhook subscription".to_string(),
            }
        })?;
        // `delete_owned`'s whole argument for putting ownership in the `WHERE`
        // clause is that a caller comparing two values can forget to. Dropping
        // its return value makes that guard unobservable. Zero rows is not an
        // error — the cache is authoritative for 404 and the row may legitimately
        // be gone (an `agents` cascade, or a delete served by another process) —
        // but it means the cache and the table disagreed, and that is worth a
        // line in the log rather than a silent 204.
        if rows == 0 {
            tracing::warn!(
                webhook_id = %id,
                principal = %principal,
                is_admin,
                "webhook delete removed no row: the in-process store held a \
                 subscription the table does not (cascade, or another process \
                 already deleted it); evicting the cache entry anyway"
            );
        }
    }

    state.webhook_store.write().await.remove(&id);
    Ok(StatusCode::NO_CONTENT)
}

// =============================================================================
// WEBHOOK DELIVERY
// =============================================================================

/// Configuration for webhook delivery behavior
#[derive(Debug, Clone)]
pub struct WebhookDeliveryConfig {
    /// Request timeout for webhook delivery
    pub timeout: std::time::Duration,
    /// Maximum number of retry attempts for failed deliveries
    pub max_retries: u32,
    /// The key that opens each subscription's sealed signing secret
    /// (migration 408). `None` (the default) delivers NOTHING: a secret that
    /// cannot be opened cannot sign, and an unsigned or wrongly signed POST is
    /// not a delivery. `bin/server.rs` sets it from the environment.
    pub secret_key: Option<std::sync::Arc<WebhookSecretKey>>,
}

impl Default for WebhookDeliveryConfig {
    fn default() -> Self {
        Self {
            timeout: std::time::Duration::from_secs(10),
            max_retries: 3,
            secret_key: None,
        }
    }
}

/// Attempts sent at once, over all subscribers. A delivery holds a slot for
/// one attempt at a time and gives it back before it waits to retry.
#[cfg(feature = "db")]
const MAX_CONCURRENT_SENDS: usize = 32;
/// Attempts sent at once for one principal, so one with slow endpoints
/// cannot hold every slot of [`MAX_CONCURRENT_SENDS`].
#[cfg(feature = "db")]
const MAX_CONCURRENT_SENDS_PER_AGENT: usize = 4;
/// Deliveries queued or running for one principal. One more is dropped (and
/// logged). Above [`MAX_SUBSCRIPTIONS_PER_AGENT`], so one event always fits.
#[cfg(feature = "db")]
const MAX_PENDING_PER_AGENT: usize = 100;
/// Visibility checks run at once. Well under the request pool's size, which
/// they share.
#[cfg(feature = "db")]
const MAX_CONCURRENT_CHECKS: usize = 4;
/// Events whose recipients are being worked out. One more is dropped (and
/// logged).
#[cfg(feature = "db")]
const MAX_EVENTS_IN_PREPARATION: usize = 256;

#[cfg(feature = "db")]
struct AgentSlots {
    pending: tokio::sync::Semaphore,
    sends: tokio::sync::Semaphore,
}

/// The bounds every delivery of one dispatcher shares. Delivery is in-process
/// and best-effort, so what does not fit is dropped and logged, never queued
/// without a limit.
#[cfg(feature = "db")]
struct DeliveryLimits {
    events: std::sync::Arc<tokio::sync::Semaphore>,
    checks: tokio::sync::Semaphore,
    sends: tokio::sync::Semaphore,
    /// One small entry per principal that was ever owed a delivery.
    agents: std::sync::Mutex<std::collections::HashMap<Uuid, std::sync::Arc<AgentSlots>>>,
}

#[cfg(feature = "db")]
impl DeliveryLimits {
    fn new() -> Self {
        Self {
            events: std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_EVENTS_IN_PREPARATION)),
            checks: tokio::sync::Semaphore::new(MAX_CONCURRENT_CHECKS),
            sends: tokio::sync::Semaphore::new(MAX_CONCURRENT_SENDS),
            agents: std::sync::Mutex::default(),
        }
    }

    fn agent(&self, agent_id: Uuid) -> std::sync::Arc<AgentSlots> {
        let mut agents = self
            .agents
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::sync::Arc::clone(agents.entry(agent_id).or_insert_with(|| {
            std::sync::Arc::new(AgentSlots {
                pending: tokio::sync::Semaphore::new(MAX_PENDING_PER_AGENT),
                sends: tokio::sync::Semaphore::new(MAX_CONCURRENT_SENDS_PER_AGENT),
            })
        }))
    }
}

/// Open `sub`'s signing secret for one delivery, or say why not.
///
/// Fails closed. On any failure (no key configured, a key-id mismatch, a key
/// that does not open the ciphertext, a malformed row) it returns the
/// delivery result to record instead (`attempts: 0`, nothing dialled) and
/// logs the subscription id and the failure class. Never the secret, never
/// the key: [`WebhookSecretError`]'s messages carry key ids and lengths only.
#[cfg(feature = "db")]
fn open_signing_secret(
    key: Option<&WebhookSecretKey>,
    sub: &WebhookSubscription,
) -> Result<String, WebhookDeliveryResult> {
    let refused = |reason: String| {
        tracing::error!(
            target: "webhook.delivery.secret",
            subscription_id = %sub.id,
            reason = %reason,
            "webhook delivery refused: the signing secret could not be opened"
        );
        WebhookDeliveryResult {
            subscription_id: sub.id,
            success: false,
            status_code: None,
            attempts: 0,
            error: Some(format!("signing secret unavailable: {reason}")),
        }
    };
    let Some(key) = key else {
        return Err(refused(format!(
            "no webhook secret key is configured ({WEBHOOK_SECRET_KEY_ENV})"
        )));
    };
    key.open(sub.id, &sub.sealed_secret)
        .map_err(|e| refused(e.to_string()))
}

/// The subscriptions an event's TYPE selects, before any tenancy decision.
///
/// Split out of [`deliver_event`] in PR-10 so the type-filter rule stays unit
/// testable without a database, and so the tenancy filter that follows it is a
/// visibly separate step rather than a fourth clause in a `.filter()` chain
/// that a future edit can quietly drop.
///
/// This function deliberately does NOT look at `agent_id`: "who may see this"
/// is [`retain_visible_subscriptions`]'s question, and answering half of it
/// here would leave two places to check.
pub fn subscriptions_matching(
    store: &std::collections::HashMap<Uuid, crate::state::WebhookSubscription>,
    event_type: &str,
) -> Vec<crate::state::WebhookSubscription> {
    store
        .values()
        .filter(|sub| sub.active)
        .filter(|sub| sub.event_types.is_empty() || sub.event_types.iter().any(|t| t == event_type))
        .cloned()
        .collect()
}

/// Drop every subscription whose owner cannot read a claim or an edge the
/// payload names.
///
/// The webhook half of PR-09's event-visibility rule, applied per subscriber
/// instead of per request:
///
/// 1. `routes/events::payload_uuids` collects every uuid-shaped token in the
///    serialised payload. Blunt on purpose — over-collecting is the safe
///    direction, because `hidden_claim_ids` reports only ids that name a
///    `claims` row **and** are invisible, so an agent id or a workflow id in
///    the payload can never suppress anything.
/// 2. Each surviving subscription's `agent_id` is resolved to a real
///    [`epigraph_db::Viewer`] — the subscriber's own reading authority, from
///    their own group memberships. One resolve per distinct agent per event,
///    not per subscription.
/// 3. If any payload uuid names a claim or an edge (migration 450) that viewer
///    cannot read, the subscription does not receive the event.
///
/// # Cost
///
/// Per DISTINCT AGENT per event, not per subscription (`ids` is fixed within a
/// call, so both verdicts are memoised on `agent_id`):
///
/// * one round trip always — the principal-existence probe, which runs whether
///   or not the payload names a uuid;
/// * three more when the payload names at least one uuid (`Viewer::resolve`,
///   then one batched `hidden_claim_ids` and one batched `hidden_edge_ids`
///   over every uuid in the payload).
///
/// An earlier revision said "and zero when the payload names no uuid at all".
/// That early-out is still here and still skips the *visibility* work, but it no
/// longer skips the *authority* work. In practice the distinction costs nothing:
/// every `EpiGraphEvent` variant serialises at least one uuid, so no real event
/// takes the early-out and the per-agent cost is four round trips either way.
///
/// # Everything here fails closed
///
/// * `agent_id == None` → **dropped**. There is no principal, so there is no
///   authority, so there is no defensible delivery. Migration 085 makes the
///   column `NOT NULL`, so this is unreachable for a persisted row; it is
///   reachable for a row deserialised from somewhere else, and that is exactly
///   when a fall-through would hurt.
/// * `agent_id` names no `agents` row → **dropped**. Same category as the
///   bullet above and therefore checked in the same place: a principal that does
///   not exist has no reading authority to resolve, and that fact does not depend
///   on what the payload happens to name. (What that placement does and does not
///   buy is measured in a comment at the site; today it is a robustness choice,
///   not an observable difference.) `Viewer::resolve` cannot make this distinction on
///   its own — `GroupMembershipRepository::list_live_for_agent` returns an empty
///   `Vec` for a non-existent agent, which is indistinguishable from a real
///   agent with no memberships, and "an empty membership set is not an error" is
///   `Viewer::resolve`'s documented and correct contract for every other caller.
///   So the distinction is made here, by [`agent_principal_exists`], and
///   `visibility.rs` is untouched. Why it matters: `agent_id` is `NOT NULL
///   REFERENCES agents(id) ON DELETE CASCADE`, so deleting an agent removes the
///   subscription from the TABLE — but nothing evicts it from
///   `AppState::webhook_store`, so before this check a running process kept
///   delivering to a deleted agent's endpoint, as a public-only subscriber,
///   until it restarted.
/// * `Viewer::resolve` errors → **dropped**, logged at error.
/// * `hidden_claim_ids` or `hidden_edge_ids` errors → **dropped**, logged at error.
/// * the existence probe errors → **dropped**, logged at error, and
///   distinguished in the log from "the principal does not exist". A database
///   outage is not evidence that an agent was deleted.
///
/// # One branch that does NOT fail closed, and is not an oversight
///
/// The heading above is about the branches this function controls. One
/// condition still resolves permissively and is named here so the list is
/// honest:
///
/// * **A payload uuid that names no `claims` row.** `hidden_claim_ids` returns
///   only existing-but-invisible ids, by documented contract, so an unknown id
///   contributes nothing and the event is delivered. See this module's
///   "What this filter does NOT decide" for why both available fixes are
///   worse than the condition. The branch is unchanged: what changed is that
///   `routes/batch.rs::batch_create_claims` no longer exercises it, having
///   stopped publishing events for claims it never persisted (and since been
///   removed with its route, backlog b8f4cb10). The permissive
///   contract itself is still permissive, and this bullet stays because of it.
///
/// A database outage therefore stops webhook delivery rather than flooding
/// every subscriber with every tenant's claims. That is the intended trade and
/// it is worth stating: the failure mode of this function is silence, and
/// silence is what a suppressed webhook already looks like. The `warn!` on
/// every suppression is the only thing that distinguishes them in a log.
///
/// # Why this is not `Viewer::system`
///
/// `no_bypass_in_handlers.rs` bans `Viewer::system(` and `MaintenanceLease`
/// anywhere under `epigraph-api/src/routes/`, and this file is under it. That
/// ban is right even though this is background code: the dispatcher's job is
/// precisely to decide what a *caller* may see, and a bypass viewer answers
/// "everything". `viewer_ratchet.rs` independently bounds `SystemReason::ALL`
/// at ≤10 and monotone-decreasing, so there is no `WebhookFanOut` reason to add
/// either. Both controls point the same way.
#[cfg(feature = "db")]
async fn retain_visible_subscriptions(
    pool: &sqlx::PgPool,
    payload: &serde_json::Value,
    subscriptions: Vec<crate::state::WebhookSubscription>,
) -> Vec<crate::state::WebhookSubscription> {
    // Principal-less subscriptions are dropped whether or not the payload names
    // a claim: an unattributable delivery endpoint is not a tenancy question
    // with a "no claims involved" exemption.
    let (attributed, orphaned): (Vec<_>, Vec<_>) = subscriptions
        .into_iter()
        .partition(|s| s.agent_id.is_some());
    for sub in &orphaned {
        tracing::warn!(
            target: "webhook.delivery.suppressed",
            subscription_id = %sub.id,
            reason = "no_agent_id",
            "webhook suppressed: subscription carries no principal, so no reading \
             authority can be resolved for it"
        );
    }

    // A principal that does not EXIST is the same category as no principal at
    // all, so it is filtered here, alongside the `agent_id == None` partition and
    // above the "payload names no uuid" early-out, rather than inside
    // `agent_may_receive`.
    //
    // BE PRECISE ABOUT WHAT THAT PLACEMENT BUYS, because it is less than it
    // looks. Measured: every one of `EpiGraphEvent`'s variants carries at least
    // one uuid in its serialised form, so `payload_uuids` never returns an empty
    // set for a real event and the early-out below is not reachable from any
    // current publisher. Relocating this filter under the early-out therefore
    // changes no observable behaviour today — verified by doing it and watching
    // `webhook_tenancy.rs` stay green. It is placed here because the rule it
    // implements ("no resolvable principal, no delivery") does not depend on what
    // the payload names, and the alternative is correct only by the accident that
    // no variant is uuid-free. A new variant that was would silently reopen it.
    //
    // Memoised per distinct agent for the same reason the visibility verdict is:
    // an instance with N subscribers must not cost N round trips per event.
    let mut exists: std::collections::HashMap<Uuid, bool> = std::collections::HashMap::new();
    let mut resolvable = Vec::with_capacity(attributed.len());
    for sub in attributed {
        let agent_id = sub.agent_id.expect("partitioned on is_some");
        if let std::collections::hash_map::Entry::Vacant(slot) = exists.entry(agent_id) {
            slot.insert(
                agent_principal_exists(pool, agent_id).await
                    && agent_is_not_operated(pool, agent_id).await,
            );
        }
        if exists.get(&agent_id).copied().unwrap_or(false) {
            resolvable.push(sub);
        } else {
            // `reason` discriminates this from the visibility suppression at the
            // bottom of this function, which logs the same message string at the
            // same target. The subscription-level line is the one an operator
            // greps when a specific endpoint goes quiet, so it is the line that
            // must name the cause; `agent_principal_exists` splits it further,
            // per agent, into deleted-principal vs probe-failed.
            tracing::warn!(
                target: "webhook.delivery.suppressed",
                subscription_id = %sub.id,
                agent_id = %agent_id,
                reason = "principal_unresolvable",
                "webhook suppressed for this subscription"
            );
        }
    }
    let attributed = resolvable;

    let ids = crate::routes::events::payload_uuids(payload);
    if ids.is_empty() {
        // No uuid-shaped token anywhere in the document, so no claim can be
        // named by it and there is nothing for a viewer to decide. Same
        // early-out, for the same reason, as
        // `routes/events::retain_visible_events`. Note what it no longer skips:
        // the principal-existence filter above runs first, unconditionally.
        return attributed;
    }

    // The verdict is a pure function of (agent, ids), and `ids` is fixed for
    // this call — so it is computed ONCE PER DISTINCT AGENT, not once per
    // subscription. Without this an instance with N subscribers costs N
    // `Viewer::resolve` + N `hidden_claim_ids` round trips **per published
    // event**, on a live path (`bin/server.rs` wires the dispatcher at
    // startup). PR-09's `retain_visible_events` batches for the same reason.
    let mut verdicts: std::collections::HashMap<Uuid, bool> = std::collections::HashMap::new();
    let mut keep = Vec::with_capacity(attributed.len());

    for sub in attributed {
        let agent_id = sub.agent_id.expect("partitioned on is_some");

        // `Entry` rather than `contains_key` + `insert` (clippy::map_entry).
        // The `await`s sit inside the vacant arm, which is sound: nothing else
        // borrows `verdicts` across them.
        if let std::collections::hash_map::Entry::Vacant(slot) = verdicts.entry(agent_id) {
            slot.insert(agent_may_receive(pool, agent_id, &ids).await);
        }

        if verdicts.get(&agent_id).copied().unwrap_or(false) {
            keep.push(sub);
        } else {
            // Logged per subscription as well as per agent: the agent-level
            // log above says WHY, this one says WHICH endpoint went silent,
            // which is what an operator is actually looking for.
            tracing::warn!(
                target: "webhook.delivery.suppressed",
                subscription_id = %sub.id,
                agent_id = %agent_id,
                "webhook suppressed for this subscription"
            );
        }
    }

    keep
}

/// Does `agent_id` name a live `agents` row?
///
/// `false` when it does not, and `false` when the probe cannot answer. The two
/// cases are logged with different `reason`s, because they are different facts:
/// one says a principal was deleted, the other says the database is unreachable,
/// and an operator staring at silent webhooks needs to know which.
///
/// # Why this is a separate probe rather than a change to `Viewer::resolve`
///
/// `Viewer::resolve` reads `group_memberships` and documents that "an empty
/// membership set is not an error: it yields a `Scoped` viewer over zero groups,
/// which can still read public rows". That contract is correct for its other
/// callers — an agent inserted by a fixture or a CLI bin has no personal group
/// and therefore no membership, and that is a correct empty `Scoped` viewer, not
/// an error. It is also relied on by the nil principal, which is resolved from
/// the shared viewer fixture in five test crates and is certainly not in
/// `agents`. So the existence question is asked here, at the one caller for whom
/// "this principal does not exist" must mean "refuse", instead of being pushed
/// into a shared constructor where it would change every scoped read in the
/// tree and add a round trip to `middleware/bearer.rs` on every request.
///
/// # Existence, not content
///
/// `AgentRepository::get_by_id` takes no `Viewer` and this function discloses
/// nothing from the row it fetches — only whether the fetch found one. It is an
/// identity probe on the *subscriber*, on behalf of the subscriber, not a read
/// of another principal's data, which is why it is not a `visibility_lint`
/// exemption and needs none.
#[cfg(feature = "db")]
async fn agent_principal_exists(pool: &sqlx::PgPool, agent_id: Uuid) -> bool {
    match epigraph_db::AgentRepository::get_by_id(pool, epigraph_core::AgentId::from(agent_id))
        .await
    {
        Ok(Some(_)) => true,
        Ok(None) => {
            tracing::warn!(
                target: "webhook.delivery.suppressed",
                agent_id = %agent_id,
                reason = "principal_does_not_exist",
                "webhook suppressed: the subscription's principal names no agent, so no \
                 reading authority can be resolved for it"
            );
            false
        }
        Err(e) => {
            tracing::error!(
                target: "webhook.delivery.suppressed",
                agent_id = %agent_id,
                error = %e,
                reason = "principal_probe_failed",
                "webhook suppressed: could not determine whether the subscription's \
                 principal still exists"
            );
            false
        }
    }
}

/// Is `agent_id` free of any operator link (migration 107)?
///
/// An OPERATED agent is stdio-only: token issuance and both viewer extractors
/// refuse it, because its `writer` membership puts its operator's personal
/// group in any `Viewer` resolved for it. Delivery resolves a `Viewer` for the
/// subscription's principal directly ([`agent_may_receive`]), so without this
/// check a subscription registered before the link (or with a token minted
/// before it) kept delivering events about the operator group's claims over
/// HTTP for as long as it existed. Keyed on the link RECORD (any state,
/// retired included), as the token refusal is. Fails closed: an unanswered
/// question suppresses.
#[cfg(feature = "db")]
async fn agent_is_not_operated(pool: &sqlx::PgPool, agent_id: Uuid) -> bool {
    match epigraph_db::AgentRepository::operator_of_author_pool(pool, agent_id).await {
        Ok(None) => true,
        Ok(Some(link)) => {
            tracing::warn!(
                target: "webhook.delivery.suppressed",
                agent_id = %agent_id,
                operator_id = %link.operator_id,
                reason = "operated_principal",
                "webhook suppressed: the subscription's principal is an operated agent, and \
                 operated agents are stdio-only"
            );
            false
        }
        Err(e) => {
            tracing::error!(
                target: "webhook.delivery.suppressed",
                agent_id = %agent_id,
                error = %e,
                reason = "operator_probe_failed",
                "webhook suppressed: could not determine whether the subscription's \
                 principal is an operated agent"
            );
            false
        }
    }
}

/// May `agent_id` be told about an event whose payload names `ids`?
///
/// `true` only when a `Viewer` resolves AND the visibility probe succeeds AND
/// it reports nothing hidden. Every branch this function *decides* returns
/// `false` on failure — see [`retain_visible_subscriptions`]'s doc for why each
/// one fails closed, and, in the same doc, for the one condition that resolves
/// permissively before this function can see it (a uuid naming no `claims`
/// row). That one is named there rather than silently absent from a "fails
/// closed" list.
///
/// This function is reached only for a principal [`agent_principal_exists`] has
/// already confirmed, so the empty group set it may resolve means "a real agent
/// with no memberships" and nothing else.
///
/// Split out so the three failure branches are one function's worth of code
/// that a reviewer reads together, rather than three arms interleaved with the
/// per-subscription loop.
#[cfg(feature = "db")]
async fn agent_may_receive(pool: &sqlx::PgPool, agent_id: Uuid, ids: &[Uuid]) -> bool {
    let viewer = match epigraph_db::Viewer::resolve(pool, agent_id).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(
                target: "webhook.delivery.suppressed",
                agent_id = %agent_id,
                error = %e,
                reason = "viewer_resolve_failed",
                "webhook suppressed: could not resolve the subscriber's reading authority"
            );
            return false;
        }
    };

    // Two probes, one rule: an edge is the other thing a payload can name that
    // has readers of its own (migration 450). No `EpiGraphEvent` variant is an
    // edge event, so `EventRepository::list_query`'s rule for an `edge.*` event
    // whose edge is gone has no counterpart to apply here.
    let hidden = async {
        let claims = epigraph_db::ClaimRepository::hidden_claim_ids(pool, &viewer, ids).await?;
        let edges = epigraph_db::EdgeRepository::hidden_edge_ids(pool, &viewer, ids).await?;
        Ok::<_, epigraph_db::DbError>((claims.len(), edges.len()))
    }
    .await;
    match hidden {
        Ok((0, 0)) => true,
        Ok((claims, edges)) => {
            tracing::warn!(
                target: "webhook.delivery.suppressed",
                agent_id = %agent_id,
                hidden = claims,
                hidden_edges = edges,
                reason = if claims > 0 {
                    "payload_names_invisible_claim"
                } else {
                    "payload_names_invisible_edge"
                },
                "webhook suppressed: event payload names a claim or an edge this subscriber \
                 cannot read"
            );
            false
        }
        Err(e) => {
            tracing::error!(
                target: "webhook.delivery.suppressed",
                agent_id = %agent_id,
                error = %e,
                reason = "visibility_probe_failed",
                "webhook suppressed: could not determine payload visibility"
            );
            false
        }
    }
}

/// Deliver a single event to every matching webhook subscription whose owner
/// may see it.
///
/// For each active subscription whose event-type filter matches the event AND
/// whose owning principal can read every claim the payload names, this
/// function:
/// 1. Serializes the event payload as JSON
/// 2. Opens the subscription's sealed secret with
///    [`WebhookDeliveryConfig::secret_key`] and signs the payload with it
///    (HMAC-SHA256). If it does not open (no key, another key id, another
///    key's bytes), that subscription gets a failed result with
///    `attempts: 0` and nothing is sent
/// 3. POSTs the payload to the subscription's URL
///
/// Delivery failures are logged but do not block the caller. The deliveries
/// run concurrently within [`DeliveryLimits`], so a slow subscriber does not
/// hold up another principal's.
///
/// Who may see the event is decided twice: once here, before anything is
/// queued, and again immediately before every POST, retries included
/// ([`still_owed`]). A subscription deleted, or a reader who lost access, while
/// a delivery waited is not sent to.
///
/// The returned `Vec` contains one entry per delivery OWED: every attempted
/// delivery, plus one with `attempts: 0` for each owed delivery refused
/// before dialling (an egress refusal, a signing secret that does not open, or
/// a principal at [`MAX_PENDING_PER_AGENT`]). A subscription suppressed on tenancy grounds produces no entry — it is not a
/// failed delivery, it is a delivery that was never owed. The suppression is
/// visible only in the `webhook.delivery.suppressed` tracing target.
///
/// # Arguments
/// * `egress` - the egress guard every delivery is vetted and pinned through
/// * `pool` - the pool the per-subscriber visibility probe runs on
/// * `webhook_store` - The shared webhook subscription store
/// * `event` - The event to deliver
/// * `config` - Delivery configuration (timeout, retries)
#[cfg(feature = "db")]
pub async fn deliver_event(
    egress: &epigraph_jobs::egress::EgressGuard,
    pool: &sqlx::PgPool,
    webhook_store: &crate::state::WebhookStore,
    event: &epigraph_events::EpiGraphEvent,
    config: &WebhookDeliveryConfig,
) -> Vec<WebhookDeliveryResult> {
    let limits = DeliveryLimits::new();
    let Some(owed) = prepare_event(&limits, pool, webhook_store, event).await else {
        return Vec::new();
    };
    send_owed(&limits, egress, pool, webhook_store, &owed, config).await
}

/// One event's payload and the subscriptions it is owed to.
#[cfg(feature = "db")]
struct OwedEvent {
    subscriptions: Vec<crate::state::WebhookSubscription>,
    payload: serde_json::Value,
    bytes: Vec<u8>,
}

/// Work out who `event` is owed to. `None` when no subscription selects it.
#[cfg(feature = "db")]
async fn prepare_event(
    limits: &DeliveryLimits,
    pool: &sqlx::PgPool,
    webhook_store: &crate::state::WebhookStore,
    event: &epigraph_events::EpiGraphEvent,
) -> Option<OwedEvent> {
    let event_type = event.event_type();

    // Read subscriptions snapshot
    let candidates = {
        let store = webhook_store.read().await;
        subscriptions_matching(&store, &event_type)
    };
    if candidates.is_empty() {
        return None;
    }

    let payload = serde_json::json!({
        "event_type": event_type,
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "data": event,
    });

    // The semaphores are never closed, so `ok()?` never drops an event.
    let check = limits.checks.acquire().await.ok()?;
    let subscriptions = retain_visible_subscriptions(pool, &payload, candidates).await;
    drop(check);

    Some(OwedEvent {
        subscriptions,
        bytes: serde_json::to_vec(&payload).unwrap_or_default(),
        payload,
    })
}

/// Send one prepared event to each of its subscriptions, concurrently.
#[cfg(feature = "db")]
async fn send_owed(
    limits: &DeliveryLimits,
    egress: &epigraph_jobs::egress::EgressGuard,
    pool: &sqlx::PgPool,
    webhook_store: &crate::state::WebhookStore,
    owed: &OwedEvent,
    config: &WebhookDeliveryConfig,
) -> Vec<WebhookDeliveryResult> {
    let sends = owed.subscriptions.iter().map(|sub| async move {
        // `retain_visible_subscriptions` keeps no principal-less subscription.
        let slots = limits.agent(sub.agent_id?);
        let Ok(_pending) = slots.pending.try_acquire() else {
            return Some(WebhookDeliveryResult {
                subscription_id: sub.id,
                success: false,
                status_code: None,
                attempts: 0,
                error: Some(format!(
                    "dropped: the principal already has {MAX_PENDING_PER_AGENT} deliveries pending"
                )),
            });
        };
        // Opened only now: after the tenancy filter (a suppressed subscription
        // never decrypts) and only for as long as one signature takes.
        let signature = match open_signing_secret(config.secret_key.as_deref(), sub) {
            Ok(secret) => sign_webhook_payload(&secret, &owed.bytes),
            Err(refused) => return Some(refused),
        };
        let slots = &slots;
        // The principal's slot first: waiting for it must not hold a shared one.
        let send_slot = || async move {
            let agent_slot = slots.sends.acquire().await.ok()?;
            Some((agent_slot, limits.sends.acquire().await.ok()?))
        };
        deliver_while_owed(
            egress,
            sub,
            &owed.bytes,
            &signature,
            config,
            send_slot,
            || still_owed(limits, pool, webhook_store, sub, &owed.payload),
        )
        .await
    });
    futures::future::join_all(sends)
        .await
        .into_iter()
        .flatten()
        .collect()
}

/// Is `sub` still registered, and may its principal still see `payload`? Asked
/// immediately before each POST. Fails closed, as
/// [`retain_visible_subscriptions`] does (and logs what it suppresses).
#[cfg(feature = "db")]
async fn still_owed(
    limits: &DeliveryLimits,
    pool: &sqlx::PgPool,
    webhook_store: &crate::state::WebhookStore,
    sub: &crate::state::WebhookSubscription,
    payload: &serde_json::Value,
) -> bool {
    let Ok(_check) = limits.checks.acquire().await else {
        return false;
    };
    let visible = retain_visible_subscriptions(pool, payload, vec![sub.clone()]).await;
    // The store last: it is the cheap half, so it is the freshest answer.
    !visible.is_empty()
        && webhook_store
            .read()
            .await
            .get(&sub.id)
            .is_some_and(|current| current.active)
}

/// The `not(feature = "db")` fan-out: **delivers nothing**.
///
/// There is no `epigraph_db` in this build, hence no `Viewer`, hence no way to
/// decide whether a subscriber may see a claim the payload names. The two
/// available answers are "deliver to everyone" and "deliver to no one"; PR-10
/// exists because the first one is a leak. `list_webhooks` still authenticates
/// and still filters on ownership in this build, because that needs no
/// database — only the fan-out is disabled.
///
/// This configuration is not built by any CI job or deployment (`epigraph-api`'s
/// default features are `["db"]`); it is kept compiling by
/// `cargo check -p epigraph-api --no-default-features`.
#[cfg(not(feature = "db"))]
pub async fn deliver_event(
    _egress: &epigraph_jobs::egress::EgressGuard,
    webhook_store: &crate::state::WebhookStore,
    event: &epigraph_events::EpiGraphEvent,
    _config: &WebhookDeliveryConfig,
) -> Vec<WebhookDeliveryResult> {
    let event_type = event.event_type();
    let candidates = {
        let store = webhook_store.read().await;
        subscriptions_matching(&store, &event_type)
    };
    if !candidates.is_empty() {
        tracing::warn!(
            target: "webhook.delivery.suppressed",
            suppressed = candidates.len(),
            reason = "no_db_feature",
            "webhook fan-out suppressed: this build has no epigraph-db, so no \
             subscriber's reading authority can be resolved"
        );
    }
    Vec::new()
}

/// Result of attempting to deliver a webhook to a single subscription
#[derive(Debug)]
pub struct WebhookDeliveryResult {
    /// The subscription ID this delivery was for
    pub subscription_id: Uuid,
    /// Whether the delivery succeeded
    pub success: bool,
    /// HTTP status code if a response was received
    pub status_code: Option<u16>,
    /// Number of attempts made
    pub attempts: u32,
    /// Error message if delivery failed
    pub error: Option<String>,
}

/// Deliver a payload to a single webhook subscription with retry logic
///
/// # Vet once, pin, then send — the SSRF and DNS-rebinding guard
///
/// 1. `egress.vet(url)`: parse, classify, resolve the host ONCE, refuse if any
///    answer is internal. The registration gate is not sufficient on its own:
///    the store is an in-memory map other code paths insert into, boot
///    hydration re-arms rows that never passed the current gate, and a name's
///    records can change after registration.
/// 2. [`pinned_client`]: a client that can reach ONLY the vetted addresses.
///    The URL is sent unchanged (so `Host` and TLS SNI are the registered
///    host's), but the client never resolves the name itself — a rebinding
///    answer arriving after step 1 is never consulted.
/// 3. Every retry reuses the same pinned client. Nothing is re-resolved
///    between attempts.
///
/// A resolution FAILURE is transient: it is retried with the same backoff as a
/// connection failure, and nothing is dialled until a resolution is vetted. A
/// refusal (internal address, bad URL) is terminal with `attempts: 0` — no
/// connection was opened.
///
/// # One slot per attempt
///
/// `send_slot` is awaited before each attempt, and what it yields is dropped
/// as soon as the attempt is over, so a delivery waiting to retry holds no
/// slot. `None` (no slot will ever come) ends the delivery without a result.
///
/// # Asked again before every send
///
/// `still_owed` runs after the target is vetted and immediately before each
/// POST. When it answers `false` nothing more is sent: `None` if nothing had
/// been sent (the delivery was not owed, so there is no result), otherwise a
/// failure naming the attempts already made.
async fn deliver_while_owed<S, SlotFut, Slot, F, Fut>(
    egress: &epigraph_jobs::egress::EgressGuard,
    subscription: &crate::state::WebhookSubscription,
    payload: &[u8],
    signature: &str,
    config: &WebhookDeliveryConfig,
    send_slot: S,
    still_owed: F,
) -> Option<WebhookDeliveryResult>
where
    S: Fn() -> SlotFut,
    SlotFut: std::future::Future<Output = Option<Slot>>,
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let blocked = |reason: String| {
        tracing::warn!(
            subscription_id = %subscription.id,
            reason = %reason,
            "Refusing webhook delivery to disallowed target URL"
        );
        WebhookDeliveryResult {
            subscription_id: subscription.id,
            success: false,
            status_code: None,
            attempts: 0,
            error: Some(format!("blocked by SSRF guard: {reason}")),
        }
    };

    let mut last_error = None;
    // (vetted target, client pinned to it) — built once, reused by every retry.
    let mut pinned: Option<(epigraph_jobs::egress::VettedTarget, reqwest::Client)> = None;
    let mut dialled = 0u32;

    for attempt in 0..=config.max_retries {
        let slot = send_slot().await?;
        if pinned.is_none() {
            match egress.vet(&subscription.url).await {
                Ok(target) => match pinned_client(&target, config.timeout) {
                    Ok(client) => pinned = Some((target, client)),
                    Err(e) => {
                        return Some(WebhookDeliveryResult {
                            subscription_id: subscription.id,
                            success: false,
                            status_code: None,
                            attempts: 0,
                            error: Some(format!("could not build pinned HTTP client: {e}")),
                        });
                    }
                },
                Err(denied) if denied.is_transient() => {
                    last_error = Some(denied.to_string());
                }
                Err(denied) => return Some(blocked(denied.to_string())),
            }
        }

        if let Some((target, client)) = &pinned {
            if !still_owed().await {
                if dialled == 0 {
                    return None;
                }
                last_error = Some("stopped before a retry: no longer owed".to_string());
                break;
            }
            dialled += 1;
            match client
                .post(target.url().clone())
                .header("Content-Type", "application/json")
                .header("X-EpiGraph-Signature", signature)
                .header("X-EpiGraph-Event", "webhook")
                .timeout(config.timeout)
                .body(payload.to_vec())
                .send()
                .await
            {
                Ok(response) => {
                    let status = response.status().as_u16();
                    if response.status().is_success() {
                        return Some(WebhookDeliveryResult {
                            subscription_id: subscription.id,
                            success: true,
                            status_code: Some(status),
                            attempts: dialled,
                            error: None,
                        });
                    }

                    // A 3xx is a redirect the client refused to follow (see
                    // `dispatcher_client_builder`). Surface it as its own
                    // terminal failure rather than a generic `HTTP 307` that
                    // retries: the hop target was never vetted, retrying just
                    // re-asks the same attacker-controlled endpoint, and naming
                    // it is what makes the attempt visible in the logs at all.
                    if response.status().is_redirection() {
                        // The host only: the rest is the receiver's text and
                        // can repeat what the registered URL carries.
                        let location_host = response
                            .headers()
                            .get(reqwest::header::LOCATION)
                            .and_then(|v| v.to_str().ok())
                            .and_then(|l| target.url().join(l).ok())
                            .and_then(|u| u.host_str().map(str::to_string))
                            .unwrap_or_else(|| "<none>".to_string());
                        tracing::warn!(
                            subscription_id = %subscription.id,
                            status,
                            location_host = %location_host,
                            "Refusing to follow webhook redirect; target was never validated"
                        );
                        return Some(WebhookDeliveryResult {
                            subscription_id: subscription.id,
                            success: false,
                            status_code: Some(status),
                            attempts: dialled,
                            error: Some(format!(
                                "refused to follow redirect (HTTP {status}) to host `{location_host}`: \
                                 only the registered URL is SSRF-validated"
                            )),
                        });
                    }

                    last_error = Some(format!("HTTP {status}"));
                }
                Err(e) => {
                    // Without the URL: its path and query are the receiver's
                    // own and may carry a credential.
                    last_error = Some(e.without_url().to_string());
                }
            }
        }

        // Not held through the wait below: another delivery can use it.
        drop(slot);

        // Exponential backoff before retry (skip on last attempt)
        if attempt < config.max_retries {
            let delay = std::time::Duration::from_millis(100 * 2u64.pow(attempt));
            tokio::time::sleep(delay).await;
        }
    }

    Some(WebhookDeliveryResult {
        subscription_id: subscription.id,
        success: false,
        status_code: None,
        // Only attempts that actually dialled count; a delivery whose host
        // never resolved opened no connection.
        attempts: dialled,
        error: last_error,
    })
}

/// The dispatcher's HTTP client construction lives in `epigraph_jobs::egress`,
/// beside the egress guard, so every webhook client is built in ONE place and
/// the no-redirect / no-proxy / pinned-resolution / fail-closed properties
/// cannot be held by one caller and forgotten by another.
///
/// * [`dispatcher_client_builder`] (`egress::delivery_client_builder`): no
///   redirects, no proxy.
/// * [`pinned_client`]: that builder, pinned to a `VettedTarget`'s addresses,
///   with a fallback resolver that refuses every other name.
pub use epigraph_jobs::egress::{
    delivery_client_builder as dispatcher_client_builder, pinned_client,
};

/// Start the webhook dispatcher background task
///
/// This function subscribes to the event bus and spawns a background
/// task that delivers events to registered webhook subscriptions.
/// The task runs until the event bus is dropped.
///
/// The `vec![]` filter means "every event type". That stays: narrowing the
/// SUBSCRIPTION would be a filter on event types, and the property PR-10 needs
/// is a filter on tenancy, which is applied per-subscriber inside
/// [`deliver_event`]. A dispatcher that subscribed to a subset would silently
/// stop delivering event types nobody remembered to list.
///
/// Deliveries are vetted and pinned through `EgressGuard::system()` — the
/// operating system's resolver. It is constructed HERE, not read from
/// `AppState`, so a fixture's stub resolver can never become the one
/// production deliveries dial by.
///
/// # Arguments
/// * `event_bus` - The shared event bus to subscribe to
/// * `pool` - the pool [`deliver_event`]'s visibility probe runs on. Cloned
///   into a `'static` background closure and held for the process lifetime; a
///   `PgPool` is an `Arc` internally, so this is a handle, not a connection.
/// * `webhook_store` - The shared webhook subscription store
/// * `config` - Delivery configuration
///
/// # Returns
/// The subscription ID for the webhook dispatcher (can be used to unsubscribe)
#[cfg(feature = "db")]
pub fn start_webhook_dispatcher(
    event_bus: &crate::state::SharedEventBus,
    pool: sqlx::PgPool,
    webhook_store: crate::state::WebhookStore,
    config: WebhookDeliveryConfig,
) -> epigraph_events::SubscriptionId {
    // Fail loudly at startup if the TLS backend cannot initialise, rather than
    // discovering it as a failed delivery on the first event. Every delivery
    // builds its own pinned client from the same builder.
    let _ = dispatcher_client_builder(config.timeout)
        .build()
        .expect("webhook dispatcher HTTP client must build");
    start_webhook_dispatcher_with_egress(
        event_bus,
        pool,
        webhook_store,
        config,
        epigraph_jobs::egress::EgressGuard::system(),
    )
}

/// [`start_webhook_dispatcher`] over a caller-supplied egress guard.
///
/// # The seam is a GUARD, never a client
///
/// This used to accept a finished `reqwest::Client`, so a behavioural test
/// could point an RFC 2606 `.example` name at a local listener with
/// `ClientBuilder::resolve`. Now that every delivery resolves, vets and pins
/// its own client, a caller-supplied client carrying `.resolve()` overrides
/// would be precisely the bypass pinning exists to close — so the seam takes
/// the guard (its resolver) instead. A test supplies a `StubResolver`; the
/// stub's answers are still judged by the egress table, so pointing a name at
/// `127.0.0.1` is refused unless the test ALSO exempts that exact socket with
/// `exempt_socket_for_tests`, which exists only under `epigraph-jobs`'s
/// `test-support` feature (a dev-dependency of this crate, absent from release
/// builds).
#[cfg(feature = "db")]
pub fn start_webhook_dispatcher_with_egress(
    event_bus: &crate::state::SharedEventBus,
    pool: sqlx::PgPool,
    webhook_store: crate::state::WebhookStore,
    config: WebhookDeliveryConfig,
    egress: epigraph_jobs::egress::EgressGuard,
) -> epigraph_events::SubscriptionId {
    let store = webhook_store;
    let cfg = std::sync::Arc::new(config);
    let egress = std::sync::Arc::new(egress);
    let limits = std::sync::Arc::new(DeliveryLimits::new());

    event_bus.subscribe(vec![], move |event| {
        // Bounded: an event that arrives while this many are still being
        // prepared (a stalled database, say) is dropped, not queued.
        let Ok(preparing) = std::sync::Arc::clone(&limits.events).try_acquire_owned() else {
            tracing::warn!(
                event_type = %event.event_type(),
                "Webhook event dropped: too many events are waiting to be prepared"
            );
            return;
        };
        let limits = std::sync::Arc::clone(&limits);
        let egress = std::sync::Arc::clone(&egress);
        let pool = pool.clone();
        let store = store.clone();
        let cfg = std::sync::Arc::clone(&cfg);

        tokio::spawn(async move {
            let owed = prepare_event(&limits, &pool, &store, &event).await;
            drop(preparing);
            let Some(owed) = owed else { return };
            let results = send_owed(&limits, &egress, &pool, &store, &owed, &cfg).await;
            log_failed_deliveries(&results);
        });
    })
}

/// One WARN per delivery that failed.
#[cfg(feature = "db")]
fn log_failed_deliveries(results: &[WebhookDeliveryResult]) {
    for result in results.iter().filter(|r| !r.success) {
        tracing::warn!(
            subscription_id = %result.subscription_id,
            attempts = result.attempts,
            error = result.error.as_deref().unwrap_or("unknown"),
            "Webhook delivery failed"
        );
    }
}

/// The `not(feature = "db")` dispatcher. See the `db` variant for the contract.
///
/// It still subscribes, so the wiring in `bin/server.rs` is identical in both
/// builds and the "webhook dispatcher started" log line does not lie about
/// whether anything is listening. What it delivers is nothing — see the
/// `not(feature = "db")` [`deliver_event`].
#[cfg(not(feature = "db"))]
pub fn start_webhook_dispatcher(
    event_bus: &crate::state::SharedEventBus,
    webhook_store: crate::state::WebhookStore,
    config: WebhookDeliveryConfig,
) -> epigraph_events::SubscriptionId {
    let egress = std::sync::Arc::new(epigraph_jobs::egress::EgressGuard::system());
    let store = webhook_store;
    let cfg = std::sync::Arc::new(config);

    event_bus.subscribe(vec![], move |event| {
        let egress = std::sync::Arc::clone(&egress);
        let store = store.clone();
        let cfg = std::sync::Arc::clone(&cfg);

        tokio::spawn(async move {
            let _ = deliver_event(&egress, &store, &event, &cfg).await;
        });
    })
}

// =============================================================================
// TESTS
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    // ---- Unit tests (no AppState needed, always run) ----

    #[test]
    fn test_sign_webhook_payload_produces_hex_string() {
        let secret = "Xk9mP2qL7vN8wBjH5cT0yDrF3gU6eA1s";
        let payload = b"test payload";

        let signature = sign_webhook_payload(secret, payload);

        // HMAC-SHA256 produces a 32-byte hash, hex-encoded to 64 characters
        assert_eq!(signature.len(), 64, "Signature should be 64 hex characters");
        assert!(
            signature.chars().all(|c| c.is_ascii_hexdigit()),
            "Signature should contain only hex characters"
        );
    }

    #[test]
    fn test_sign_webhook_payload_deterministic() {
        let secret = "Xk9mP2qL7vN8wBjH5cT0yDrF3gU6eA1s";
        let payload = b"deterministic test";

        let sig1 = sign_webhook_payload(secret, payload);
        let sig2 = sign_webhook_payload(secret, payload);

        assert_eq!(
            sig1, sig2,
            "Same secret + payload should produce same signature"
        );
    }

    #[test]
    fn test_sign_webhook_payload_different_secrets_differ() {
        let payload = b"same payload";
        let sig1 = sign_webhook_payload("Xk9mP2qL7vN8wBjH5cT0yDrF3gU6eA1s", payload);
        let sig2 = sign_webhook_payload("Ym8nQ3rK6wL9xCjG4dS1zBfH7eT0pA2u", payload);

        assert_ne!(
            sig1, sig2,
            "Different secrets should produce different signatures"
        );
    }

    #[test]
    fn test_sign_webhook_payload_different_payloads_differ() {
        let secret = "Xk9mP2qL7vN8wBjH5cT0yDrF3gU6eA1s";
        let sig1 = sign_webhook_payload(secret, b"payload one");
        let sig2 = sign_webhook_payload(secret, b"payload two");

        assert_ne!(
            sig1, sig2,
            "Different payloads should produce different signatures"
        );
    }

    #[test]
    fn test_webhook_subscription_secret_not_serialized() {
        let sub = WebhookSubscription {
            id: Uuid::new_v4(),
            url: "https://example.com/hook".to_string(),
            event_types: vec!["ClaimSubmitted".to_string()],
            created_at: Utc::now(),
            active: true,
            sealed_secret: crate::state::SealedWebhookSecret::default(),
            agent_id: None,
        };
        let sub = WebhookSubscription {
            sealed_secret: crate::test_webhook_secret_key()
                .seal(sub.id, "this-should-not-appear-in-json-output-ever")
                .unwrap(),
            ..sub
        };

        let json = serde_json::to_string(&sub).unwrap();
        assert!(
            !json.contains("this-should-not-appear"),
            "Secret must not appear in serialized JSON output"
        );
        assert!(
            !json.contains("sealed_secret") && !json.contains(crate::TEST_WEBHOOK_SECRET_KEY_ID),
            "Neither the sealed secret nor its key id is serialized: {json}"
        );
    }

    // ---- Signing secrets at rest (migration 408, backlog ec302794) ----

    /// The standard-base64 spelling of the bytes 0..32: a fixed test vector,
    /// built at run time so no key-shaped literal sits in the source.
    fn key_b64() -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode((0u8..32).collect::<Vec<u8>>())
    }

    #[test]
    fn a_sealed_secret_opens_under_its_key_and_holds_no_plaintext() {
        let key = WebhookSecretKey::from_base64(&key_b64(), "k1").unwrap();
        let id = Uuid::new_v4();
        let secret = "Xk9mP2qL7vN8wBjH5cT0yDrF3gU6eA1s";
        let sealed = key.seal(id, secret).unwrap();
        assert_eq!(sealed.key_id, "k1");
        assert_eq!(sealed.nonce.len(), 12);
        assert_eq!(
            sealed.ciphertext.len(),
            secret.len() + 16,
            "ciphertext plus tag"
        );
        assert!(
            !sealed
                .ciphertext
                .windows(secret.len())
                .any(|w| w == secret.as_bytes()),
            "the ciphertext does not contain the plaintext"
        );
        assert_eq!(key.open(id, &sealed).unwrap(), secret);
    }

    #[test]
    fn a_sealed_secret_does_not_open_under_another_key_id_key_or_row() {
        let key = WebhookSecretKey::from_base64(&key_b64(), "k1").unwrap();
        let id = Uuid::new_v4();
        let sealed = key.seal(id, &"s".repeat(32)).unwrap();

        let other_id = WebhookSecretKey::from_base64(&key_b64(), "k2").unwrap();
        assert!(matches!(
            other_id.open(id, &sealed),
            Err(WebhookSecretError::KeyIdMismatch { .. })
        ));
        let other_bytes = WebhookSecretKey::new([7u8; 32], "k1").unwrap();
        assert_eq!(
            other_bytes.open(id, &sealed),
            Err(WebhookSecretError::DecryptFailed)
        );
        assert_eq!(
            key.open(Uuid::new_v4(), &sealed),
            Err(WebhookSecretError::DecryptFailed),
            "a ciphertext copied onto another subscription does not open"
        );
        let relabelled = SealedWebhookSecret {
            key_id: "k2".into(),
            ..sealed.clone()
        };
        assert_eq!(
            other_id.open(id, &relabelled),
            Err(WebhookSecretError::DecryptFailed),
            "relabelling the key id does not open it either: the AAD binds it"
        );
        let short_nonce = SealedWebhookSecret {
            nonce: vec![0u8; 11],
            ..sealed
        };
        assert_eq!(
            key.open(id, &short_nonce),
            Err(WebhookSecretError::MalformedNonce { len: 11 })
        );
    }

    #[test]
    fn the_key_configuration_rule() {
        assert!(matches!(
            WebhookSecretKey::from_values(None, None),
            Ok(None)
        ));
        assert!(matches!(
            WebhookSecretKey::from_values(Some(key_b64().as_str()), None),
            Err(WebhookSecretKeyError::Partial { .. })
        ));
        assert!(matches!(
            WebhookSecretKey::from_values(None, Some("k1")),
            Err(WebhookSecretKeyError::Partial { .. })
        ));
        assert_eq!(
            WebhookSecretKey::from_values(Some("not base64!"), Some("k1")).unwrap_err(),
            WebhookSecretKeyError::NotBase64
        );
        assert_eq!(
            WebhookSecretKey::from_values(Some("AAECAw=="), Some("k1")).unwrap_err(),
            WebhookSecretKeyError::WrongLength { len: 4 }
        );
        assert_eq!(
            WebhookSecretKey::from_values(Some(key_b64().as_str()), Some("  ")).unwrap_err(),
            WebhookSecretKeyError::BlankKeyId
        );
        let key = WebhookSecretKey::from_values(Some(key_b64().as_str()), Some(" k1 "))
            .unwrap()
            .unwrap();
        assert_eq!(key.key_id(), "k1");
    }

    #[test]
    fn debug_leaves_out_the_secret_and_url_path_of_a_registration() {
        let shown = format!(
            "{:?}",
            WebhookRegistration {
                url: "https://hook.example/marker-value?t=marker-value".into(),
                event_types: vec![],
                secret: "marker-value".into()
            }
        );
        assert!(shown.contains("https://hook.example/"), "{shown}");
        assert!(!shown.contains("marker-value"), "{shown}");
    }

    #[test]
    fn debug_leaves_out_the_url_path_of_a_subscription() {
        let shown = format!(
            "{:?}",
            ssrf_sub("https://hook.example/marker-value?t=marker-value".into())
        );
        assert!(shown.contains("https://hook.example/"), "{shown}");
        assert!(!shown.contains("marker-value"), "{shown}");
    }

    #[test]
    fn neither_the_key_nor_a_sealed_secret_debug_prints_bytes() {
        let key = WebhookSecretKey::new([0xAB; 32], "k1").unwrap();
        let shown = format!("{key:?}");
        assert!(
            shown.contains("k1") && shown.contains("redacted"),
            "{shown}"
        );
        assert!(
            !shown.contains("171") && !shown.to_lowercase().contains("ab, "),
            "{shown}"
        );
        let sealed = key.seal(Uuid::new_v4(), &"s".repeat(32)).unwrap();
        let shown = format!("{sealed:?}");
        assert!(shown.contains("ciphertext_len: 48"), "{shown}");
        assert!(!shown.contains('['), "no byte arrays: {shown}");
        let err = WebhookSecretKey::from_values(Some("not base64!"), Some("k1")).unwrap_err();
        assert!(!err.to_string().contains("not base64!"), "{err}");
    }

    #[test]
    fn test_webhook_registration_deserializes() {
        let json = serde_json::json!({
            "url": "https://example.com/hook",
            "event_types": ["ClaimSubmitted", "TruthUpdated"],
            "secret": "Xk9mP2qL7vN8wBjH5cT0yDrF3gU6eA1s"
        });

        let reg: WebhookRegistration = serde_json::from_value(json).unwrap();
        assert_eq!(reg.url, "https://example.com/hook");
        assert_eq!(reg.event_types.len(), 2);
        assert_eq!(reg.secret.len(), 32);
    }

    #[test]
    fn test_webhook_payload_format() {
        // Verify that a JSON payload can be signed and the signature is valid hex
        let payload = serde_json::json!({
            "event_type": "ClaimSubmitted",
            "claim_id": Uuid::new_v4(),
            "timestamp": Utc::now().to_rfc3339()
        });
        let payload_bytes = serde_json::to_vec(&payload).unwrap();
        let secret = "Xk9mP2qL7vN8wBjH5cT0yDrF3gU6eA1s";

        let signature = sign_webhook_payload(secret, &payload_bytes);
        assert_eq!(signature.len(), 64);

        // Verify the signature can be decoded back to bytes
        let decoded = hex::decode(&signature).unwrap();
        assert_eq!(decoded.len(), 32, "HMAC-SHA256 should produce 32 bytes");
    }

    #[test]
    fn test_event_type_filtering_logic() {
        // Verify the event type filtering concept:
        // empty event_types means "all events", non-empty means "only these"
        let sub_all = WebhookSubscription {
            id: Uuid::new_v4(),
            url: "https://example.com/all".to_string(),
            event_types: vec![],
            created_at: Utc::now(),
            active: true,
            sealed_secret: crate::state::SealedWebhookSecret::default(),
            agent_id: None,
        };

        let sub_filtered = WebhookSubscription {
            id: Uuid::new_v4(),
            url: "https://example.com/filtered".to_string(),
            event_types: vec!["ClaimSubmitted".to_string()],
            created_at: Utc::now(),
            active: true,
            sealed_secret: crate::state::SealedWebhookSecret::default(),
            agent_id: None,
        };

        // Empty event_types matches all
        assert!(
            sub_all.event_types.is_empty(),
            "Subscription with no filters should match all events"
        );

        // Non-empty event_types matches only specific ones
        assert!(
            sub_filtered
                .event_types
                .contains(&"ClaimSubmitted".to_string()),
            "Subscription should match configured event type"
        );
        assert!(
            !sub_filtered
                .event_types
                .contains(&"TruthUpdated".to_string()),
            "Subscription should not match unconfigured event type"
        );
    }

    // ---- Webhook delivery unit tests ----

    #[test]
    fn test_default_delivery_config() {
        let config = WebhookDeliveryConfig::default();
        assert_eq!(config.timeout, std::time::Duration::from_secs(10));
        assert_eq!(config.max_retries, 3);
    }

    #[test]
    fn test_delivery_result_debug() {
        let result = WebhookDeliveryResult {
            subscription_id: Uuid::new_v4(),
            success: true,
            status_code: Some(200),
            attempts: 1,
            error: None,
        };
        let debug = format!("{result:?}");
        assert!(debug.contains("success: true"));
    }

    #[test]
    fn test_delivery_result_failure() {
        let result = WebhookDeliveryResult {
            subscription_id: Uuid::new_v4(),
            success: false,
            status_code: None,
            attempts: 4,
            error: Some("connection refused".to_string()),
        };
        assert!(!result.success);
        assert_eq!(result.attempts, 4);
        assert!(result
            .error
            .as_ref()
            .unwrap()
            .contains("connection refused"));
    }

    // ---- Event-type selection (PR-10) ----
    //
    // These four used to call `deliver_event` against a bare `WebhookStore`.
    // PR-10 gives `deliver_event` a `&PgPool` (it resolves a real Viewer per
    // subscriber), so a no-database unit test can no longer reach the *whole*
    // function without either a live DB or a fake authority — and a fake
    // authority in a unit test is how a fan-out filter gets asserted into
    // existence without existing.
    //
    // The type-filter rule they actually assert is now
    // `subscriptions_matching`, tested here directly and exactly. The delivery
    // ATTEMPT they asserted as a side effect, and the tenancy rule they never
    // asserted at all, moved to `tests/webhook_tenancy.rs`, which has a real
    // database and can therefore make both a hiding assertion and its positive
    // control.

    fn test_sub(active: bool, event_types: &[&str]) -> WebhookSubscription {
        WebhookSubscription {
            id: Uuid::new_v4(),
            url: "http://127.0.0.1:1/nonexistent".to_string(),
            event_types: event_types.iter().map(|s| (*s).to_string()).collect(),
            created_at: Utc::now(),
            active,
            sealed_secret: crate::state::SealedWebhookSecret::default(),
            agent_id: Some(Uuid::new_v4()),
        }
    }

    fn store_of(
        subs: Vec<WebhookSubscription>,
    ) -> std::collections::HashMap<Uuid, WebhookSubscription> {
        subs.into_iter().map(|s| (s.id, s)).collect()
    }

    #[test]
    fn subscriptions_matching_returns_nothing_for_an_empty_store() {
        let store = store_of(vec![]);
        assert!(subscriptions_matching(&store, "ClaimSubmitted").is_empty());
    }

    #[test]
    fn subscriptions_matching_filters_by_event_type() {
        let store = store_of(vec![test_sub(true, &["TruthUpdated"])]);
        assert!(
            subscriptions_matching(&store, "ClaimSubmitted").is_empty(),
            "ClaimSubmitted must not match a TruthUpdated filter"
        );
        assert_eq!(
            subscriptions_matching(&store, "TruthUpdated").len(),
            1,
            "…and the positive control: TruthUpdated must match it"
        );
    }

    #[test]
    fn subscriptions_matching_treats_an_empty_filter_as_all() {
        let sub = test_sub(true, &[]);
        let id = sub.id;
        let store = store_of(vec![sub]);
        for event_type in ["ClaimSubmitted", "TruthUpdated", "AgentSuspended"] {
            let hit = subscriptions_matching(&store, event_type);
            assert_eq!(hit.len(), 1, "empty filter should match {event_type}");
            assert_eq!(hit[0].id, id);
        }
    }

    #[test]
    fn subscriptions_matching_skips_inactive_subscriptions() {
        let store = store_of(vec![test_sub(false, &[])]);
        assert!(
            subscriptions_matching(&store, "ClaimSubmitted").is_empty(),
            "inactive subscriptions are not candidates"
        );
    }

    /// `deliver_event` short-circuits before it touches the pool when no
    /// subscription matches. Asserted against a pool that can never connect, so
    /// a regression that queries first shows up as a failure here rather than as
    /// a round trip per event in production.
    #[cfg(feature = "db")]
    #[tokio::test]
    async fn test_deliver_event_with_no_subscriptions_does_not_touch_the_pool() {
        let egress = stub_egress(StubResolver::new());
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_lazy("postgres://nobody:nobody@127.0.0.1:1/nobody")
            .expect("lazy pool construction must succeed");
        let store: crate::state::WebhookStore =
            std::sync::Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new()));
        let event = epigraph_events::EpiGraphEvent::ClaimSubmitted {
            claim_id: epigraph_core::ClaimId::new(),
            agent_id: epigraph_core::AgentId::new(),
            initial_truth: epigraph_core::TruthValue::new(0.5).unwrap(),
        };
        let config = WebhookDeliveryConfig::default();

        let results = deliver_event(&egress, &pool, &store, &event, &config).await;
        assert!(
            results.is_empty(),
            "No subscriptions means no delivery results"
        );
    }

    // ---- SSRF guard (backlogs cf05eb0d, c89b65b0, 3289b067) ----

    use epigraph_jobs::egress::{EgressGuard, StubResolver};

    /// [`deliver_while_owed`] for a delivery that stays owed: these tests are
    /// about the target, not about who may see the event.
    async fn deliver_to_subscription(
        egress: &EgressGuard,
        subscription: &WebhookSubscription,
        payload: &[u8],
        signature: &str,
        config: &WebhookDeliveryConfig,
    ) -> WebhookDeliveryResult {
        deliver_while_owed(
            egress,
            subscription,
            payload,
            signature,
            config,
            || async { Some(()) },
            || async { true },
        )
        .await
        .expect("a delivery that stays owed yields a result")
    }

    /// A guard over a stub resolver: no test in this module touches real DNS.
    fn stub_egress(stub: StubResolver) -> EgressGuard {
        EgressGuard::with_resolver(std::sync::Arc::new(stub))
    }

    /// A loopback listener that counts accepted connections and answers each
    /// request with `response`. Returns (addr, counter, task).
    async fn counting_listener(
        bind: &str,
        response: &'static [u8],
    ) -> (
        std::net::SocketAddr,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind(bind)
            .await
            .expect("bind loopback listener");
        let addr = listener.local_addr().expect("listener addr");
        let connections = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&connections);
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(response).await;
                let _ = stream.flush().await;
            }
        });
        (addr, connections, task)
    }

    const OK_200: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    const ERR_500: &[u8] =
        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    /// A subscription that never passed through `register_webhook` — inserted
    /// straight into the store, which is exactly the case the delivery-side
    /// re-check exists for.
    fn ssrf_sub(url: String) -> WebhookSubscription {
        WebhookSubscription {
            id: Uuid::new_v4(),
            url,
            event_types: vec![],
            created_at: Utc::now(),
            active: true,
            sealed_secret: crate::state::SealedWebhookSecret::default(),
            agent_id: None,
        }
    }

    // THESE THREE DRIVE `deliver_to_subscription`, NOT `deliver_event`, AND
    // THAT IS NOT A WEAKENING.
    //
    // They were written against `deliver_event` before PR-10 gave it a `pool`
    // and a per-subscriber tenancy filter. That filter drops an `agent_id ==
    // None` subscription BEFORE any delivery is attempted, so the same tests
    // re-pointed at `deliver_event` would return an empty result vec and pass
    // for a reason that has nothing to do with SSRF — the worst kind of green.
    // Giving them a real principal instead would make each one a database
    // integration test of the tenancy filter, which `webhook_tenancy.rs`
    // already is.
    //
    // `deliver_to_subscription` is the function that owns the guard and the
    // only function on the path that opens a socket, so the assertions below —
    // zero accepted TCP connections, `attempts: 0`, an error naming the guard —
    // are unchanged in meaning and are now stated against the unit that decides
    // them. The fan-out's own behaviour is `webhook_tenancy.rs`'s subject.

    /// The dispatcher must not open a TCP connection to an internal target.
    ///
    /// This binds a REAL listener on loopback and counts accepted connections,
    /// rather than asserting `success == false` on an unreachable port — an
    /// unguarded dispatcher also reports failure there (connection refused),
    /// so that assertion would pass over the unfixed code and prove nothing.
    /// Zero accepted connections can only happen if the request was never
    /// made.
    #[tokio::test]
    async fn test_deliver_event_does_not_dial_internal_target() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let addr = listener.local_addr().expect("listener addr");

        let connections = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&connections);
        let accept_task = tokio::spawn(async move {
            while let Ok((_stream, _peer)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
            }
        });

        let egress = stub_egress(StubResolver::new());
        let subscription = ssrf_sub(format!("http://{addr}/hook"));
        let config = WebhookDeliveryConfig {
            timeout: std::time::Duration::from_millis(500),
            max_retries: 0,
            secret_key: None,
        };

        let results =
            [deliver_to_subscription(&egress, &subscription, b"{}", "deadbeef", &config).await];

        // Give any in-flight connection a chance to be accepted before we
        // read the counter, so a pre-fix run is definitely observed.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        accept_task.abort();

        assert_eq!(
            connections.load(Ordering::SeqCst),
            0,
            "no TCP connection may reach an internal target"
        );
        assert_eq!(results.len(), 1, "subscription should still yield a result");
        assert!(!results[0].success, "delivery must not be reported as sent");
        assert_eq!(
            results[0].attempts, 0,
            "guard must refuse before any HTTP attempt is counted"
        );
        assert!(
            results[0]
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("SSRF guard"),
            "failure must be attributed to the guard, not to a network error: {:?}",
            results[0].error
        );
    }

    /// The fully-qualified spelling of loopback must not be dialled either.
    ///
    /// `localhost.` resolves to 127.0.0.1 exactly like `localhost`, but it
    /// survives WHATWG normalisation as a domain, so before the trailing-dot
    /// strip in the guard's reserved-name check the guard allowed it and this
    /// harness recorded one real TCP connection to loopback — the very outcome
    /// `test_deliver_event_does_not_dial_internal_target` asserts is
    /// impossible, defeated by appending one character.
    #[tokio::test]
    async fn test_deliver_event_does_not_dial_trailing_dot_localhost() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let port = listener.local_addr().expect("listener addr").port();

        let connections = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&connections);
        let accept_task = tokio::spawn(async move {
            while let Ok((_stream, _peer)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
            }
        });

        // The stub would happily resolve `localhost.` to the listener — the
        // name must be refused BEFORE any resolver is consulted.
        let egress =
            stub_egress(StubResolver::new().with("localhost.", ["127.0.0.1".parse().unwrap()]));
        let subscription = ssrf_sub(format!("http://localhost.:{port}/hook"));
        let config = WebhookDeliveryConfig {
            timeout: std::time::Duration::from_millis(500),
            max_retries: 0,
            secret_key: None,
        };

        let results =
            [deliver_to_subscription(&egress, &subscription, b"{}", "deadbeef", &config).await];

        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        accept_task.abort();

        assert_eq!(
            connections.load(Ordering::SeqCst),
            0,
            "`localhost.` must not be dialled any more than `localhost`"
        );
        assert_eq!(results.len(), 1, "subscription should still yield a result");
        assert_eq!(
            results[0].attempts, 0,
            "guard must refuse before any HTTP attempt is counted"
        );
        assert!(
            results[0]
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("SSRF guard"),
            "failure must be attributed to the guard: {:?}",
            results[0].error
        );
    }

    /// A registered target must not be able to *redirect* the dispatcher onto
    /// an internal host.
    ///
    /// `validate_webhook_url` only ever sees `subscription.url`. If the client
    /// follows redirects, an attacker registers a perfectly legitimate public
    /// endpoint — one that passes both gates — and answers the delivery with
    /// `307 Location: http://169.254.169.254/…`; the HMAC-signed payload then
    /// reaches a host the guard had just rejected by name, reported as a
    /// success. This test is that attack, with the metadata endpoint stood in
    /// for by a loopback listener that counts connections.
    ///
    /// The entry host is a *domain* the stub resolver points at the local
    /// entry listener, whose exact socket the test guard exempts, so the
    /// request genuinely leaves the dispatcher (asserted) and the hop is
    /// refused by the redirect policy rather than by the URL guard or by DNS
    /// failure. The hop listener is NOT exempt: even a followed hop by name
    /// would be refused.
    #[tokio::test]
    async fn test_delivery_does_not_follow_redirect_to_internal_target() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // --- hop listener: the internal target the redirect points at. It
        // answers 200 OK, so a dispatcher that follows the hop reports
        // `success: true` and only the connection counter reveals the breach.
        let hop = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind hop listener");
        let hop_addr = hop.local_addr().expect("hop addr");
        let hop_connections = std::sync::Arc::new(AtomicUsize::new(0));
        let hop_counter = std::sync::Arc::clone(&hop_connections);
        let hop_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = hop.accept().await {
                hop_counter.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = stream.flush().await;
            }
        });

        // --- entry listener: the attacker's "public" endpoint, which 307s to
        // the hop.
        let entry = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind entry listener");
        let entry_addr = entry.local_addr().expect("entry addr");
        let entry_connections = std::sync::Arc::new(AtomicUsize::new(0));
        let entry_counter = std::sync::Arc::clone(&entry_connections);
        let redirect_to = format!("http://{hop_addr}/latest/meta-data/");
        let entry_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = entry.accept().await {
                entry_counter.fetch_add(1, Ordering::SeqCst);
                // Drain the request before answering; writing a response over
                // an unread request can surface as a connection reset.
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let response = format!(
                    "HTTP/1.1 307 Temporary Redirect\r\nLocation: {redirect_to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.flush().await;
            }
        });

        // The stub resolves the entry domain to the local entry listener, and
        // the guard exempts exactly that socket; the URL carries the port.
        let entry_host = "webhook-entry.example.com";
        let config = WebhookDeliveryConfig {
            timeout: std::time::Duration::from_millis(1000),
            max_retries: 0,
            secret_key: None,
        };
        let egress = stub_egress(StubResolver::new().with(entry_host, [entry_addr.ip()]))
            .exempt_socket_for_tests(entry_addr);

        let subscription = ssrf_sub(format!("http://{entry_host}:{}/hook", entry_addr.port()));

        let results =
            [deliver_to_subscription(&egress, &subscription, b"{}", "deadbeef", &config).await];

        // Give a followed redirect time to land before reading the counter, so
        // an unguarded run is definitely observed.
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        entry_task.abort();
        hop_task.abort();

        assert_eq!(
            hop_connections.load(Ordering::SeqCst),
            0,
            "no TCP connection may reach the redirect's internal target"
        );
        assert_eq!(
            entry_connections.load(Ordering::SeqCst),
            1,
            "the registered entry host must actually have been dialled — \
             otherwise this test proves nothing about redirects"
        );
        assert_eq!(results.len(), 1, "subscription should yield a result");
        assert!(
            !results[0].success,
            "a 3xx must not be reported as a successful delivery"
        );
        assert_eq!(
            results[0].status_code,
            Some(307),
            "the redirect status itself must be recorded"
        );
        assert_eq!(
            results[0].attempts, 1,
            "the entry attempt counts; the hop must not be retried"
        );
        assert!(
            results[0]
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("redirect"),
            "failure must be attributed to the refused redirect: {:?}",
            results[0].error
        );
    }

    /// A delivery to `/marker-value?t=marker-value` at `addr`, once.
    #[cfg(feature = "db")]
    async fn deliver_marker_url(addr: std::net::SocketAddr) -> WebhookDeliveryResult {
        let host = "webhook-entry.example.com";
        let egress =
            stub_egress(StubResolver::new().with(host, [addr.ip()])).exempt_socket_for_tests(addr);
        let subscription = ssrf_sub(format!(
            "http://{host}:{}/marker-value?t=marker-value",
            addr.port()
        ));
        let config = WebhookDeliveryConfig {
            timeout: std::time::Duration::from_millis(1000),
            max_retries: 0,
            secret_key: None,
        };
        deliver_to_subscription(&egress, &subscription, b"{}", "deadbeef", &config).await
    }

    /// A delivery of the marker URL to a port nothing listens on any more.
    #[cfg(feature = "db")]
    async fn refused_marker_delivery() -> WebhookDeliveryResult {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let result = deliver_marker_url(addr).await;
        assert_eq!(result.attempts, 1, "the request was sent");
        result
    }

    /// A delivery of the marker URL that is answered with a redirect to a
    /// marker path on another host.
    #[cfg(feature = "db")]
    async fn redirected_marker_delivery() -> WebhookDeliveryResult {
        let (addr, _, task) = counting_listener(
            "127.0.0.1:0",
            b"HTTP/1.1 307 Temporary Redirect\r\nLocation: https://hop.example/marker-value?t=marker-value\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        let result = deliver_marker_url(addr).await;
        task.abort();
        assert_eq!(result.status_code, Some(307));
        result
    }

    #[cfg(feature = "db")]
    #[tokio::test]
    async fn a_transport_error_names_no_webhook_path() {
        let error = refused_marker_delivery().await.error.unwrap();
        assert!(!error.is_empty());
        assert!(!error.contains("marker-value"), "{error}");
    }

    #[cfg(feature = "db")]
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn the_log_of_a_transport_failure_names_no_webhook_path() {
        log_failed_deliveries(&[refused_marker_delivery().await]);
        assert!(logs_contain("Webhook delivery failed"));
        assert!(!logs_contain("marker-value"));
    }

    #[cfg(feature = "db")]
    #[tokio::test]
    async fn a_refused_redirect_is_reported_by_its_host_only() {
        let error = redirected_marker_delivery().await.error.unwrap();
        assert!(error.contains("hop.example"), "{error}");
        assert!(!error.contains("marker-value"), "{error}");
    }

    #[cfg(feature = "db")]
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn the_log_of_a_refused_redirect_has_its_host_only() {
        // The line the delivery itself writes; its result is not logged here.
        redirected_marker_delivery().await;
        assert!(logs_contain("Refusing to follow webhook redirect"));
        assert!(logs_contain("hop.example"));
        assert!(!logs_contain("marker-value"));
    }

    /// Backlog c89b65b0 at delivery: a NAME whose record points at loopback
    /// must not be dialled. Before resolution existed the delivery re-check
    /// judged only the literal host, so this harness recorded one real TCP
    /// connection to the listener.
    #[tokio::test]
    async fn test_delivery_does_not_dial_a_name_that_resolves_internal() {
        let (addr, connections, task) = counting_listener("127.0.0.1:0", OK_200).await;
        let host = "loopback-alias.example";
        let egress = stub_egress(StubResolver::new().with(host, [addr.ip()]));
        let subscription = ssrf_sub(format!("http://{host}:{}/hook", addr.port()));
        let config = WebhookDeliveryConfig {
            timeout: std::time::Duration::from_millis(500),
            max_retries: 1,
            secret_key: None,
        };

        let result =
            deliver_to_subscription(&egress, &subscription, b"{}", "deadbeef", &config).await;

        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        task.abort();
        assert_eq!(
            connections.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a name resolving to loopback must not be dialled"
        );
        assert!(!result.success);
        assert_eq!(result.attempts, 0, "refused before any connection");
        let error = result.error.unwrap_or_default();
        assert!(
            error.contains("SSRF guard") && error.contains("127.0.0.1"),
            "refusal must be the guard's and name the resolved address: {error}"
        );
    }

    /// Backlog 3289b067: DNS rebinding. The hostile resolver answers the FIRST
    /// lookup with the vetted listener and every later lookup with an internal
    /// one on the same port (127.0.0.2 — all of 127/8 is loopback on Linux).
    /// Delivery must resolve ONCE and send every attempt, retries included, to
    /// the vetted address: the rebinding answer must never be consulted.
    ///
    /// The vetted listener answers 500 so the dispatcher retries; with
    /// `max_retries: 2` that is three attempts on one pinned resolution.
    #[tokio::test]
    async fn test_delivery_is_pinned_to_the_vetted_resolution() {
        // Same port on two loopback addresses. Bind the rebind target first on
        // an ephemeral port, then try to take the same port on 127.0.0.1.
        let (rebind_addr, rebind_hits, rebind_task, vetted_addr, vetted_hits, vetted_task) = loop {
            let (r_addr, r_hits, r_task) = counting_listener("127.0.0.2:0", OK_200).await;
            match tokio::net::TcpListener::bind(("127.0.0.1", r_addr.port())).await {
                Ok(probe) => {
                    drop(probe);
                    let (v_addr, v_hits, v_task) =
                        counting_listener(&format!("127.0.0.1:{}", r_addr.port()), ERR_500).await;
                    break (r_addr, r_hits, r_task, v_addr, v_hits, v_task);
                }
                Err(_) => r_task.abort(),
            }
        };
        assert_eq!(rebind_addr.port(), vetted_addr.port());

        let host = "rebind.example";
        let stub = std::sync::Arc::new(
            StubResolver::new()
                .with_sequence(host, vec![vec![vetted_addr.ip()], vec![rebind_addr.ip()]]),
        );
        // Exempt ONLY the vetted socket: 127.0.0.2 is refused if it is ever
        // vetted, so a guard that re-resolved per attempt would fail loudly
        // instead of silently succeeding.
        let egress = EgressGuard::with_resolver(stub.clone()).exempt_socket_for_tests(vetted_addr);
        let subscription = ssrf_sub(format!("http://{host}:{}/hook", vetted_addr.port()));
        let config = WebhookDeliveryConfig {
            timeout: std::time::Duration::from_millis(1000),
            max_retries: 2,
            secret_key: None,
        };

        let result =
            deliver_to_subscription(&egress, &subscription, b"{}", "deadbeef", &config).await;

        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        rebind_task.abort();
        vetted_task.abort();

        assert_eq!(
            rebind_hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the rebinding answer must never be dialled"
        );
        assert_eq!(
            vetted_hits.load(std::sync::atomic::Ordering::SeqCst),
            3,
            "every attempt, retries included, must reach the vetted address: {result:?}"
        );
        assert_eq!(
            stub.calls(host),
            1,
            "the host must be resolved exactly once"
        );
        assert_eq!(result.attempts, 3);
        assert_eq!(result.error.as_deref(), Some("HTTP 500"));
    }

    /// A resolution FAILURE is transient at delivery: the first lookup finds
    /// nothing, so nothing is dialled and the attempt is retried with the
    /// normal backoff; the second lookup vets, and the delivery goes through.
    ///
    /// Pins three things the retry loop claims and nothing else tested: the
    /// transient arm retries instead of returning `blocked` (which would give
    /// `success: false`, zero hits); `attempts` counts only attempts that
    /// DIALLED (1, not 2); and the name is looked up again after a failure
    /// (2 calls) but not after a vetted answer.
    #[tokio::test]
    async fn test_delivery_retries_after_a_failed_resolution() {
        let (addr, hits, task) = counting_listener("127.0.0.1:0", OK_200).await;
        let host = "late-dns.example";
        let stub = std::sync::Arc::new(
            StubResolver::new().with_sequence(host, vec![vec![], vec![addr.ip()]]),
        );
        let egress = EgressGuard::with_resolver(stub.clone()).exempt_socket_for_tests(addr);
        let subscription = ssrf_sub(format!("http://{host}:{}/hook", addr.port()));
        let config = WebhookDeliveryConfig {
            timeout: std::time::Duration::from_millis(1000),
            max_retries: 1,
            secret_key: None,
        };

        let result =
            deliver_to_subscription(&egress, &subscription, b"{}", "deadbeef", &config).await;
        task.abort();

        assert!(
            result.success,
            "a resolution failure must be retried, not treated as a refusal: {result:?}"
        );
        assert_eq!(
            result.attempts, 1,
            "only the attempt that dialled counts: {result:?}"
        );
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            stub.calls(host),
            2,
            "one failed lookup, one vetted lookup, and no lookup after that"
        );
    }

    /// The pinned client fails CLOSED: a name that is not the pinned one is not
    /// handed to system DNS. Without `RefuseUnpinnedNames`, reqwest falls back
    /// to its default resolver for any name missing from the overrides.
    #[tokio::test]
    async fn test_pinned_client_refuses_to_resolve_other_names() {
        let egress = stub_egress(
            StubResolver::new().with("pinned.example", ["93.184.216.34".parse().unwrap()]),
        );
        let target = egress
            .vet("http://pinned.example/hook")
            .await
            .expect("public name vets");
        let client = super::pinned_client(&target, std::time::Duration::from_secs(2))
            .expect("pinned client builds");

        let err = client
            .post("http://unpinned.example/hook")
            .send()
            .await
            .expect_err("an unpinned name must not resolve");
        let chain = {
            let mut msgs = vec![err.to_string()];
            let mut src = std::error::Error::source(&err);
            while let Some(e) = src {
                msgs.push(e.to_string());
                src = e.source();
            }
            msgs.join(" | ")
        };
        assert!(
            chain.contains("only the vetted, pinned addresses may be dialled"),
            "the failure must be the fail-closed resolver, not a DNS lookup: {chain}"
        );
    }

    /// Positive control for pinning a fully-qualified name: `hooks.example.`
    /// (trailing root dot) must still reach its vetted address, i.e. the pin
    /// key and reqwest's lookup key agree on the dotted spelling.
    #[tokio::test]
    async fn test_pinned_delivery_reaches_a_trailing_dot_name() {
        let (addr, hits, task) = counting_listener("127.0.0.1:0", OK_200).await;
        let egress = stub_egress(StubResolver::new().with("fqdn.example.", [addr.ip()]))
            .exempt_socket_for_tests(addr);
        let subscription = ssrf_sub(format!("http://fqdn.example.:{}/hook", addr.port()));
        let config = WebhookDeliveryConfig {
            timeout: std::time::Duration::from_millis(1000),
            max_retries: 0,
            secret_key: None,
        };

        let result =
            deliver_to_subscription(&egress, &subscription, b"{}", "deadbeef", &config).await;
        task.abort();

        assert!(result.success, "FQDN delivery must succeed: {result:?}");
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn test_validate_webhook_url_accepts_public_https() {
        assert!(validate_webhook_url("https://example.com/webhook").is_ok());
        assert!(validate_webhook_url("http://93.184.216.34:8080/hook").is_ok());
        assert!(validate_webhook_url("  https://hooks.example.org/x  ").is_ok());
        // Positive control for the trailing-dot strip: a fully-qualified
        // PUBLIC name must stay deliverable, so the strip is a classifier and
        // not a blanket deny on FQDNs.
        assert!(validate_webhook_url("https://hooks.example.org./x").is_ok());
    }

    #[test]
    fn test_validate_webhook_url_rejects_internal_hosts() {
        for url in [
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:9000/admin",
            "http://localhost/hook",
            "http://sub.localhost/hook",
            // Fully-qualified spellings. WHATWG normalisation strips the
            // trailing dot only on the numeric path, so these arrive here as
            // `Host::Domain("localhost.")` and must be classified by name.
            "http://localhost./hook",
            "http://sub.localhost./hook",
            "http://localhost.:9000/admin",
            "http://10.0.0.5/hook",
            "http://172.16.0.1/hook",
            "http://192.168.1.1/hook",
            "http://0.0.0.0/hook",
        ] {
            assert!(
                validate_webhook_url(url).is_err(),
                "{url} must be rejected as an internal target"
            );
        }
    }

    /// Obfuscated spellings of loopback must be rejected too.
    ///
    /// These are the cases a naive `strip_prefix("http://")` + substring host
    /// extractor lets through: WHATWG URL parsing canonicalises `127.1` and
    /// the 32-bit decimal form to `127.0.0.1`, and resolves the authority
    /// correctly when a userinfo component is present.
    #[test]
    fn test_validate_webhook_url_rejects_obfuscated_loopback() {
        for url in [
            "http://127.1/hook",
            "http://2130706433/hook",
            "http://example.com@127.0.0.1/hook",
            "http://user:pass@169.254.169.254/hook",
            "http://[::1]:8080/hook",
            "http://[::ffff:127.0.0.1]/hook",
        ] {
            assert!(
                validate_webhook_url(url).is_err(),
                "{url} must be rejected as an internal target"
            );
        }
    }

    #[test]
    fn test_validate_webhook_url_rejects_non_http_schemes() {
        for url in [
            "file:///etc/passwd",
            "gopher://example.com/x",
            "ftp://example.com/x",
        ] {
            assert!(
                validate_webhook_url(url).is_err(),
                "{url} must be rejected: only http/https are deliverable"
            );
        }
    }

    #[test]
    fn test_validate_webhook_url_rejects_unparseable() {
        assert!(validate_webhook_url("").is_err());
        assert!(validate_webhook_url("not a url").is_err());
        assert!(validate_webhook_url("/relative/path").is_err());
    }

    // ---- Handler integration tests (need AppState without DB) ----

    // not(db) arm only. CI builds AND runs these: `lint-features`, step
    // "No-db lib-test build check" (`cargo test -p epigraph-api
    // --no-default-features --lib`). A bare test router has no bearer
    // middleware, so routes that read an `AuthContext` get the one it would
    // install via `crate::middleware::bearer::test_auth_with_scopes`; the
    // tests asserting a 401 go through `create_router` with no credential.
    #[cfg(not(feature = "db"))]
    mod handler_tests {
        use super::super::*;
        use crate::state::{ApiConfig, AppState, WebhookSubscription};
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use axum::routing::{delete, get, post};
        use axum::Router;
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        /// Create a test router with webhook endpoints (no auth middleware for unit tests)
        fn test_router() -> Router {
            let state = AppState::new(ApiConfig {
                require_packet_signatures: false,
                ..ApiConfig::default()
            });
            test_router_with_state(state)
        }

        /// Create a test router with shared state for multi-request tests
        fn test_router_with_state(state: AppState) -> Router {
            test_router_with_stub(state).0
        }

        /// The router plus the stub resolver its egress guard answers from.
        ///
        /// `register_webhook` vets the URL's host through
        /// `AppState::webhook_egress`, and `AppState::new` builds that guard on
        /// the operating-system resolver. These tests run in CI
        /// (lint-features), so a real lookup of `example.com` would make them
        /// depend on the runner's DNS: no resolver, or one that sinkholes the
        /// name, turns every 201 below into a 400. The stub answers
        /// `example.com` with a public documentation-range address and fails
        /// every other name, so no test here touches the network.
        fn test_router_with_stub(
            state: AppState,
        ) -> (Router, std::sync::Arc<epigraph_jobs::egress::StubResolver>) {
            let stub = std::sync::Arc::new(
                epigraph_jobs::egress::StubResolver::new()
                    .with("example.com", ["93.184.216.34".parse().unwrap()]),
            );
            let state = state.with_webhook_egress(
                epigraph_jobs::egress::EgressGuard::with_resolver(stub.clone()),
            );
            let router = Router::new()
                .route("/api/v1/webhooks", post(register_webhook))
                .route("/api/v1/webhooks", get(list_webhooks))
                .route("/api/v1/webhooks/:id", get(get_webhook))
                .route("/api/v1/webhooks/:id", delete(delete_webhook))
                .layer(axum::Extension(
                    crate::middleware::bearer::test_auth_with_scopes(&["webhooks:write"]),
                ))
                .layer(axum::Extension(crate::test_webhook_secret_key()))
                .with_state(state);
            (router, stub)
        }

        /// Registration resolves the host through the router's stub, never the
        /// system resolver, so this module's CI run makes no DNS query.
        #[tokio::test]
        async fn registration_resolves_through_the_stub_resolver() {
            let (router, stub) = test_router_with_stub(AppState::new(ApiConfig {
                require_packet_signatures: false,
                ..ApiConfig::default()
            }));
            let response = router
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/webhooks")
                        .header("content-type", "application/json")
                        .body(Body::from(valid_registration_json().to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::CREATED);
            assert_eq!(
                stub.calls("example.com"),
                1,
                "registration must vet example.com through the stub, exactly once"
            );
        }

        /// Helper to parse JSON response body
        async fn parse_body<T: serde::de::DeserializeOwned>(
            response: axum::http::Response<Body>,
        ) -> T {
            let body = response.into_body().collect().await.unwrap().to_bytes();
            serde_json::from_slice(&body).unwrap()
        }

        fn valid_registration_json() -> serde_json::Value {
            serde_json::json!({
                "url": "https://example.com/webhook",
                "event_types": ["ClaimSubmitted"],
                "secret": "Xk9mP2qL7vN8wBjH5cT0yDrF3gU6eA1s"
            })
        }

        #[tokio::test]
        async fn test_register_webhook_valid() {
            let router = test_router();

            let body = valid_registration_json();

            let request = Request::builder()
                .method("POST")
                .uri("/api/v1/webhooks")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::CREATED);

            let sub: WebhookSubscription = parse_body(response).await;
            assert_eq!(sub.url, "https://example.com/webhook");
            assert_eq!(sub.event_types, vec!["ClaimSubmitted"]);
            assert!(sub.active);
        }

        #[tokio::test]
        async fn test_register_webhook_rejects_empty_url() {
            let router = test_router();

            let body = serde_json::json!({
                "url": "",
                "event_types": [],
                "secret": "Xk9mP2qL7vN8wBjH5cT0yDrF3gU6eA1s"
            });

            let request = Request::builder()
                .method("POST")
                .uri("/api/v1/webhooks")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }

        #[tokio::test]
        async fn test_register_webhook_rejects_whitespace_url() {
            let router = test_router();

            let body = serde_json::json!({
                "url": "   ",
                "event_types": [],
                "secret": "Xk9mP2qL7vN8wBjH5cT0yDrF3gU6eA1s"
            });

            let request = Request::builder()
                .method("POST")
                .uri("/api/v1/webhooks")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }

        #[tokio::test]
        async fn test_register_webhook_rejects_short_secret() {
            let router = test_router();

            let body = serde_json::json!({
                "url": "https://example.com/webhook",
                "event_types": [],
                "secret": "too-short"
            });

            let request = Request::builder()
                .method("POST")
                .uri("/api/v1/webhooks")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }

        #[tokio::test]
        async fn test_list_webhooks_returns_registered() {
            let state = AppState::new(ApiConfig {
                require_packet_signatures: false,
                ..ApiConfig::default()
            });
            let router = test_router_with_state(state);

            // Register a webhook first
            let body = valid_registration_json();

            let request = Request::builder()
                .method("POST")
                .uri("/api/v1/webhooks")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap();

            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::CREATED);

            // Now list webhooks
            let request = Request::builder()
                .method("GET")
                .uri("/api/v1/webhooks")
                .body(Body::empty())
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);

            let subs: Vec<WebhookSubscription> = parse_body(response).await;
            assert_eq!(subs.len(), 1);
            assert_eq!(subs[0].url, "https://example.com/webhook");
        }

        #[tokio::test]
        async fn test_list_webhooks_empty() {
            let router = test_router();

            let request = Request::builder()
                .method("GET")
                .uri("/api/v1/webhooks")
                .body(Body::empty())
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);

            let subs: Vec<WebhookSubscription> = parse_body(response).await;
            assert!(subs.is_empty());
        }

        #[tokio::test]
        async fn test_get_webhook_by_id() {
            let state = AppState::new(ApiConfig {
                require_packet_signatures: false,
                ..ApiConfig::default()
            });
            let router = test_router_with_state(state);

            // Register a webhook
            let body = valid_registration_json();

            let request = Request::builder()
                .method("POST")
                .uri("/api/v1/webhooks")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap();

            let response = router.clone().oneshot(request).await.unwrap();
            let created: WebhookSubscription = parse_body(response).await;

            // Get by ID
            let request = Request::builder()
                .method("GET")
                .uri(format!("/api/v1/webhooks/{}", created.id))
                .body(Body::empty())
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);

            let fetched: WebhookSubscription = parse_body(response).await;
            assert_eq!(fetched.id, created.id);
            assert_eq!(fetched.url, "https://example.com/webhook");
        }

        #[tokio::test]
        async fn test_get_nonexistent_webhook_returns_404() {
            let router = test_router();
            let fake_id = Uuid::new_v4();

            let request = Request::builder()
                .method("GET")
                .uri(format!("/api/v1/webhooks/{fake_id}"))
                .body(Body::empty())
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        }

        #[tokio::test]
        async fn test_delete_webhook_removes_it() {
            let state = AppState::new(ApiConfig {
                require_packet_signatures: false,
                ..ApiConfig::default()
            });
            let router = test_router_with_state(state);

            // Register a webhook
            let body = valid_registration_json();

            let request = Request::builder()
                .method("POST")
                .uri("/api/v1/webhooks")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap();

            let response = router.clone().oneshot(request).await.unwrap();
            let created: WebhookSubscription = parse_body(response).await;

            // Delete it
            let request = Request::builder()
                .method("DELETE")
                .uri(format!("/api/v1/webhooks/{}", created.id))
                .body(Body::empty())
                .unwrap();

            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::NO_CONTENT);

            // Verify it's gone
            let request = Request::builder()
                .method("GET")
                .uri(format!("/api/v1/webhooks/{}", created.id))
                .body(Body::empty())
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        }

        #[tokio::test]
        async fn test_delete_nonexistent_webhook_returns_404() {
            let router = test_router();
            let fake_id = Uuid::new_v4();

            let request = Request::builder()
                .method("DELETE")
                .uri(format!("/api/v1/webhooks/{fake_id}"))
                .body(Body::empty())
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        }

        // ---- Full CRUD lifecycle test ----

        #[tokio::test]
        async fn test_full_crud_lifecycle() {
            // Single end-to-end test: register -> list -> get -> delete -> verify gone
            let state = AppState::new(ApiConfig {
                require_packet_signatures: false,
                ..ApiConfig::default()
            });
            let router = test_router_with_state(state);

            // 1. Register a webhook
            let body = valid_registration_json();
            let request = Request::builder()
                .method("POST")
                .uri("/api/v1/webhooks")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap();

            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::CREATED,
                "Register should return 201"
            );
            let created: WebhookSubscription = parse_body(response).await;
            assert_eq!(created.url, "https://example.com/webhook");
            assert!(created.active, "Newly created webhook should be active");

            // 2. List webhooks - should contain exactly the one we created
            let request = Request::builder()
                .method("GET")
                .uri("/api/v1/webhooks")
                .body(Body::empty())
                .unwrap();

            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let listed: Vec<WebhookSubscription> = parse_body(response).await;
            assert_eq!(listed.len(), 1, "List should return exactly 1 webhook");
            assert_eq!(
                listed[0].id, created.id,
                "Listed webhook ID should match created ID"
            );

            // 3. Get webhook by ID
            let request = Request::builder()
                .method("GET")
                .uri(format!("/api/v1/webhooks/{}", created.id))
                .body(Body::empty())
                .unwrap();

            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let fetched: WebhookSubscription = parse_body(response).await;
            assert_eq!(fetched.id, created.id);
            assert_eq!(fetched.url, created.url);
            assert_eq!(fetched.event_types, created.event_types);

            // 4. Delete the webhook
            let request = Request::builder()
                .method("DELETE")
                .uri(format!("/api/v1/webhooks/{}", created.id))
                .body(Body::empty())
                .unwrap();

            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::NO_CONTENT,
                "Delete should return 204"
            );

            // 5. Verify it's gone - GET returns 404
            let request = Request::builder()
                .method("GET")
                .uri(format!("/api/v1/webhooks/{}", created.id))
                .body(Body::empty())
                .unwrap();

            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::NOT_FOUND,
                "Deleted webhook should return 404"
            );

            // 6. Verify list is now empty
            let request = Request::builder()
                .method("GET")
                .uri("/api/v1/webhooks")
                .body(Body::empty())
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let listed: Vec<WebhookSubscription> = parse_body(response).await;
            assert!(listed.is_empty(), "List should be empty after deletion");
        }

        // ---- Auth / 401 tests (using full router with signature middleware) ----

        #[tokio::test]
        async fn test_register_webhook_without_signature_returns_401() {
            // Use the full router, which applies bearer_auth_middleware
            let state = AppState::new(ApiConfig {
                require_packet_signatures: true,
                ..ApiConfig::default()
            });
            let router = crate::routes::create_router(state);

            let body = valid_registration_json();
            let request = Request::builder()
                .method("POST")
                .uri("/api/v1/webhooks")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "POST without signature headers should return 401"
            );
        }

        #[tokio::test]
        async fn test_list_webhooks_without_signature_returns_401() {
            let state = AppState::new(ApiConfig {
                require_packet_signatures: true,
                ..ApiConfig::default()
            });
            let router = crate::routes::create_router(state);

            let request = Request::builder()
                .method("GET")
                .uri("/api/v1/webhooks")
                .body(Body::empty())
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "GET list without signature headers should return 401"
            );
        }

        #[tokio::test]
        async fn test_get_webhook_without_signature_returns_401() {
            let state = AppState::new(ApiConfig {
                require_packet_signatures: true,
                ..ApiConfig::default()
            });
            let router = crate::routes::create_router(state);

            let fake_id = Uuid::new_v4();
            let request = Request::builder()
                .method("GET")
                .uri(format!("/api/v1/webhooks/{fake_id}"))
                .body(Body::empty())
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "GET single webhook without signature headers should return 401"
            );
        }

        #[tokio::test]
        async fn test_delete_webhook_without_signature_returns_401() {
            let state = AppState::new(ApiConfig {
                require_packet_signatures: true,
                ..ApiConfig::default()
            });
            let router = crate::routes::create_router(state);

            let fake_id = Uuid::new_v4();
            let request = Request::builder()
                .method("DELETE")
                .uri(format!("/api/v1/webhooks/{fake_id}"))
                .body(Body::empty())
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "DELETE without signature headers should return 401"
            );
        }

        // ---- Additional edge case tests ----

        #[tokio::test]
        async fn test_register_webhook_secret_at_boundary_length() {
            let router = test_router();

            // 31 characters - one below minimum, should be rejected
            let body = serde_json::json!({
                "url": "https://example.com/webhook",
                "event_types": [],
                "secret": "a]9bK2mN5pQ8rT1wX4yZ7cE0fH3jL6o"  // 31 chars
            });

            let request = Request::builder()
                .method("POST")
                .uri("/api/v1/webhooks")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "Secret with 31 characters should be rejected"
            );
        }

        #[tokio::test]
        async fn test_register_webhook_secret_exactly_at_minimum() {
            let router = test_router();

            // Exactly 32 characters - should be accepted
            let body = serde_json::json!({
                "url": "https://example.com/webhook",
                "event_types": [],
                "secret": "a]9bK2mN5pQ8rT1wX4yZ7cE0fH3jL6oV"  // 32 chars
            });

            let request = Request::builder()
                .method("POST")
                .uri("/api/v1/webhooks")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::CREATED,
                "Secret with exactly 32 characters should be accepted"
            );
        }

        #[tokio::test]
        async fn test_register_multiple_webhooks_then_list_all() {
            let state = AppState::new(ApiConfig {
                require_packet_signatures: false,
                ..ApiConfig::default()
            });
            let router = test_router_with_state(state);

            let urls = [
                "https://example.com/hook1",
                "https://example.com/hook2",
                "https://example.com/hook3",
            ];

            // Register 3 webhooks
            for url in &urls {
                let body = serde_json::json!({
                    "url": url,
                    "event_types": [],
                    "secret": "Xk9mP2qL7vN8wBjH5cT0yDrF3gU6eA1s"
                });

                let request = Request::builder()
                    .method("POST")
                    .uri("/api/v1/webhooks")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_string(&body).unwrap()))
                    .unwrap();

                let response = router.clone().oneshot(request).await.unwrap();
                assert_eq!(response.status(), StatusCode::CREATED);
            }

            // List all webhooks
            let request = Request::builder()
                .method("GET")
                .uri("/api/v1/webhooks")
                .body(Body::empty())
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);

            let listed: Vec<WebhookSubscription> = parse_body(response).await;
            assert_eq!(listed.len(), 3, "Should list all 3 registered webhooks");

            // Verify all URLs are present (order may vary due to HashMap)
            let listed_urls: Vec<&str> = listed.iter().map(|s| s.url.as_str()).collect();
            for url in &urls {
                assert!(
                    listed_urls.contains(url),
                    "Listed webhooks should contain URL: {url}"
                );
            }
        }

        #[tokio::test]
        async fn test_register_webhook_with_empty_event_types() {
            let router = test_router();

            // Empty event_types means "subscribe to all events"
            let body = serde_json::json!({
                "url": "https://example.com/all-events",
                "event_types": [],
                "secret": "Xk9mP2qL7vN8wBjH5cT0yDrF3gU6eA1s"
            });

            let request = Request::builder()
                .method("POST")
                .uri("/api/v1/webhooks")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::CREATED);

            let sub: WebhookSubscription = parse_body(response).await;
            assert!(
                sub.event_types.is_empty(),
                "Empty event_types should be preserved (wildcard subscription)"
            );
        }

        #[tokio::test]
        async fn test_register_webhook_missing_content_type_returns_415() {
            let router = test_router();

            let body = valid_registration_json();

            // Send POST without content-type header
            let request = Request::builder()
                .method("POST")
                .uri("/api/v1/webhooks")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            // Axum rejects JSON body without proper content-type with 415
            assert_eq!(
                response.status(),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "Missing content-type should return 415"
            );
        }

        #[tokio::test]
        async fn test_register_webhook_malformed_json_returns_400() {
            let router = test_router();

            let request = Request::builder()
                .method("POST")
                .uri("/api/v1/webhooks")
                .header("content-type", "application/json")
                .body(Body::from("{not valid json"))
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "Malformed JSON body should return 400"
            );
        }

        #[tokio::test]
        async fn test_register_webhook_missing_required_fields_returns_422() {
            let router = test_router();

            // JSON object missing the 'secret' field
            let body = serde_json::json!({
                "url": "https://example.com/webhook",
                "event_types": ["ClaimSubmitted"]
            });

            let request = Request::builder()
                .method("POST")
                .uri("/api/v1/webhooks")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            // Axum returns 422 Unprocessable Entity when JSON structure doesn't match
            assert_eq!(
                response.status(),
                StatusCode::UNPROCESSABLE_ENTITY,
                "Missing required field should return 422"
            );
        }

        #[tokio::test]
        async fn test_delete_webhook_is_idempotent_returns_404_on_second_delete() {
            let state = AppState::new(ApiConfig {
                require_packet_signatures: false,
                ..ApiConfig::default()
            });
            let router = test_router_with_state(state);

            // Register a webhook
            let body = valid_registration_json();
            let request = Request::builder()
                .method("POST")
                .uri("/api/v1/webhooks")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap();

            let response = router.clone().oneshot(request).await.unwrap();
            let created: WebhookSubscription = parse_body(response).await;

            // First delete succeeds
            let request = Request::builder()
                .method("DELETE")
                .uri(format!("/api/v1/webhooks/{}", created.id))
                .body(Body::empty())
                .unwrap();

            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::NO_CONTENT);

            // Second delete returns 404
            let request = Request::builder()
                .method("DELETE")
                .uri(format!("/api/v1/webhooks/{}", created.id))
                .body(Body::empty())
                .unwrap();

            let response = router.oneshot(request).await.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::NOT_FOUND,
                "Second delete of same webhook should return 404"
            );
        }
    }
}

// =============================================================================
// SSRF REGISTRATION GATE — HANDLER-LEVEL TESTS (backlog cf05eb0d)
// =============================================================================
//
// The `handler_tests` module above is `#[cfg(not(feature = "db"))]`, and `db`
// is a DEFAULT feature — so none of it is compiled by `cargo test -p
// epigraph-api`. These tests are gated the other way so the registration gate
// is actually exercised under the default build.
//
// They call `register_webhook` directly (the scope extractor is a public
// newtype over `AuthContext`), with a lazy pg pool that never connects: the
// handler issues no query.

#[cfg(all(test, feature = "db"))]
mod ssrf_registration_tests {
    use super::{register_webhook, WebhookRegistration};
    use crate::errors::ApiError;
    use crate::middleware::bearer::{AuthContext, ClientType, RequireScopeWebhooksWrite};
    use crate::state::{ApiConfig, AppState};
    use axum::extract::State;
    use axum::Json;
    use sqlx::postgres::PgPoolOptions;
    use uuid::Uuid;

    fn webhooks_write_auth() -> AuthContext {
        AuthContext {
            client_id: Uuid::new_v4(),
            agent_id: None,
            owner_id: None,
            client_type: ClientType::Service,
            scopes: vec!["webhooks:write".to_string()],
            jti: Uuid::new_v4(),
            family_id: None,
            elevation_claim: None,
            elevation: None,
            admin_scopes: epigraph_auth::AdminScopePosture::Unarmed,
            delegated_by: None,
        }
    }

    /// Lazy pg pool that never connects — `register_webhook` issues no query.
    fn test_state() -> AppState {
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect_lazy("postgres://nobody:nobody@127.0.0.1:1/nobody")
            .expect("lazy pool construction must succeed");
        AppState::with_db(pool, ApiConfig::default())
    }

    fn registration(url: &str) -> WebhookRegistration {
        WebhookRegistration {
            url: url.to_string(),
            event_types: vec!["ClaimSubmitted".to_string()],
            secret: "Xk9mP2qL7vN8wBjH5cT0yDrF3gU6eA1s".to_string(),
        }
    }

    /// Positive control: a legitimate public target gets PAST the URL gate.
    ///
    /// # It used to assert 201 + stored, and cannot any more
    ///
    /// PR-10 gave `register_webhook` two steps this fixture cannot satisfy: it
    /// refuses a token carrying no `agents.id` (step 3) and it INSERTs into
    /// `webhook_subscriptions` before caching (step 5). The fixture's auth has
    /// `agent_id: None` and its pool is a lazy handle to `127.0.0.1:1` that
    /// never connects, so the old assertion now fails on the principal check —
    /// a failure that says nothing about SSRF.
    ///
    /// Satisfying it would mean seeding an agent and a real database, which is
    /// a different test in a different file, and it already exists:
    /// `tests/webhook_url_policy_test.rs::a_conventional_https_target_is_still_accepted`
    /// asserts 201 AND that the row stores the target verbatim, over HTTP,
    /// against a migrated database. That is a STRONGER control than this one
    /// ever was.
    ///
    /// What is left here is the non-vacuity this module needs and that one
    /// cannot give it: the three cases below assert `BadRequest`, and without a
    /// positive arm a gate that refused EVERY url would pass all of them. The
    /// assertion is therefore `Unauthorized`, NOT `BadRequest` — the URL gate at
    /// step 1b runs BEFORE the principal check at step 3, so reaching step 3 is
    /// proof the url was accepted. An `Err(BadRequest)` here would mean the gate
    /// rejected a public https target; an `Ok` would mean the fixture had
    /// silently acquired a principal and this arm had stopped discriminating.
    #[tokio::test]
    async fn register_webhook_accepts_public_https_target() {
        let state = test_state();
        let result = register_webhook(
            State(state.clone()),
            RequireScopeWebhooksWrite(webhooks_write_auth()),
            axum::Extension(crate::test_webhook_secret_key()).into(),
            Json(registration("https://example.com/webhook")),
        )
        .await;

        match result {
            Err(ApiError::Unauthorized { .. }) => {}
            Err(ApiError::BadRequest { message }) => {
                panic!("the URL gate must not refuse a public https target: {message}")
            }
            Err(other) => {
                panic!("expected the principal check to be the first refusal, got {other:?}")
            }
            Ok(_) => panic!(
                "the fixture carries no agent_id, so a 201 here means the principal \
                 check stopped running and this arm no longer discriminates"
            ),
        }

        assert!(
            state.webhook_store.read().await.is_empty(),
            "nothing is cached before the principal check passes"
        );
    }

    /// The cloud instance-metadata endpoint is the canonical SSRF target named
    /// in backlog cf05eb0d. Registration must 400 and store nothing.
    #[tokio::test]
    async fn register_webhook_rejects_cloud_metadata_endpoint() {
        let state = test_state();
        let result = register_webhook(
            State(state.clone()),
            RequireScopeWebhooksWrite(webhooks_write_auth()),
            axum::Extension(crate::test_webhook_secret_key()).into(),
            Json(registration("http://169.254.169.254/latest/meta-data/")),
        )
        .await;

        match result {
            Err(ApiError::BadRequest { message }) => {
                assert!(
                    message.contains("169.254.169.254"),
                    "rejection must name the offending host: {message}"
                );
            }
            Err(other) => panic!("expected 400 BadRequest, got {other:?}"),
            Ok(_) => panic!("link-local metadata endpoint must not be registrable"),
        }

        assert!(
            state.webhook_store.read().await.is_empty(),
            "rejected subscription must not be stored"
        );
    }

    #[tokio::test]
    async fn register_webhook_rejects_loopback_and_non_http_targets() {
        for url in [
            "http://127.0.0.1:9000/admin",
            "http://localhost/hook",
            "http://localhost./hook",
            "http://sub.localhost./hook",
            "http://10.0.0.5/hook",
            "http://127.1/hook",
            "http://example.com@127.0.0.1/hook",
            "file:///etc/passwd",
        ] {
            let state = test_state();
            let result = register_webhook(
                State(state.clone()),
                RequireScopeWebhooksWrite(webhooks_write_auth()),
                axum::Extension(crate::test_webhook_secret_key()).into(),
                Json(registration(url)),
            )
            .await;

            assert!(
                matches!(result, Err(ApiError::BadRequest { .. })),
                "{url} must be rejected with 400"
            );
            assert!(
                state.webhook_store.read().await.is_empty(),
                "{url} must not be stored"
            );
        }
    }

    /// A registration refusal about a NAME must not tell the caller what the
    /// server's resolver answered for it.
    ///
    /// Before this, the 400 body for a name that resolved internally named the
    /// resolved address and its range, and a name that did not resolve got a
    /// different message carrying the resolver's error text — so a
    /// `webhooks:write` holder could learn what internal-only names resolve to,
    /// and which exist. Now both get the same host-only message.
    ///
    /// The fixture carries an `agent_id`, so the handler reaches the resolution
    /// step (3b); it refuses there, before any query, so the lazy pool never
    /// connects.
    #[tokio::test]
    async fn register_webhook_refusal_does_not_disclose_the_resolver_answer() {
        use epigraph_jobs::egress::{EgressGuard, StubResolver};
        let stub = StubResolver::new()
            .with("loopback-alias.example", ["127.0.0.1".parse().unwrap()])
            .with(
                "metadata-alias.example",
                ["169.254.169.254".parse().unwrap()],
            )
            .with(
                "mixed.example",
                [
                    "93.184.216.34".parse().unwrap(),
                    "10.0.0.9".parse().unwrap(),
                ],
            );
        let state =
            test_state().with_webhook_egress(EgressGuard::with_resolver(std::sync::Arc::new(stub)));
        let mut auth = webhooks_write_auth();
        auth.agent_id = Some(Uuid::new_v4());

        let mut normalised = Vec::new();
        for host in [
            "loopback-alias.example",
            "metadata-alias.example",
            "mixed.example",
            "nxdomain.example",
        ] {
            let result = register_webhook(
                State(state.clone()),
                RequireScopeWebhooksWrite(auth.clone()),
                axum::Extension(crate::test_webhook_secret_key()).into(),
                Json(registration(&format!("https://{host}/hook"))),
            )
            .await;
            let message = match result {
                Err(ApiError::BadRequest { message }) => message,
                Err(other) => panic!("{host}: expected 400, got {other:?}"),
                Ok(_) => panic!("{host}: must not be registrable"),
            };
            assert!(
                message.contains(host),
                "{host}: the refusal must still name the caller's host: {message}"
            );
            let rest = message.replace(host, "<host>");
            for leak in [
                "127.0.0.1",
                "169.254.169.254",
                "10.0.0.9",
                "loopback",
                "link-local",
                "private",
                "resolve",
                "stub resolver",
            ] {
                assert!(
                    !rest.contains(leak),
                    "{host}: the 400 body discloses {leak:?}: {message}"
                );
            }
            normalised.push(rest);
        }
        assert!(
            normalised.windows(2).all(|w| w[0] == w[1]),
            "internal and nonexistent names must be refused with the same text: {normalised:?}"
        );
        assert!(state.webhook_store.read().await.is_empty());
    }

    /// No key configured: registration is refused with 503, names both
    /// variables (never a value), and stores nothing. The fixture carries an
    /// `agent_id` and a URL that passes every cheap check, so the refusal can
    /// only be the missing key; it comes before the DNS lookup and the write,
    /// so the lazy pool never connects.
    #[tokio::test]
    async fn register_webhook_without_a_secret_key_is_refused_503_and_stores_nothing() {
        let state = test_state();
        let mut auth = webhooks_write_auth();
        auth.agent_id = Some(Uuid::new_v4());
        let result = register_webhook(
            State(state.clone()),
            RequireScopeWebhooksWrite(auth),
            None,
            Json(registration("https://example.com/webhook")),
        )
        .await;
        // Unwrapped in two steps so the variant is matched as a bare pattern:
        // `error_text_ratchet.rs` reads `ServiceUnavailable { .. }` followed by
        // anything but `=>` as a construction, and does not skip this
        // `cfg(all(test, ..))` module.
        let err = match result {
            Ok(ok) => panic!("expected 503 ServiceUnavailable without a key, got {ok:?}"),
            Err(err) => err,
        };
        let service = match err {
            ApiError::ServiceUnavailable { service } => service,
            other => panic!("expected 503 ServiceUnavailable without a key, got {other:?}"),
        };
        assert!(
            service.contains(super::WEBHOOK_SECRET_KEY_ENV)
                && service.contains(super::WEBHOOK_SECRET_KEY_ID_ENV),
            "the 503 names both variables: {service}"
        );
        assert!(
            !service.contains("Xk9mP2qL7vN8wBjH5cT0yDrF3gU6eA1s"),
            "the 503 never echoes the secret: {service}"
        );
        assert!(state.webhook_store.read().await.is_empty());
    }
}
