use axum::{
    http::{
        header::{RETRY_AFTER, WWW_AUTHENTICATE},
        HeaderValue, StatusCode,
    },
    response::{IntoResponse, Response},
    Json,
};
#[cfg(feature = "db")]
use epigraph_db::DbError;
use serde::Serialize;
use std::sync::OnceLock;
use thiserror::Error;

/// RFC 6750 §3.1 error code. Every 401 this crate emits is `invalid_token`:
/// the credential is missing, malformed, expired, or structurally deficient
/// (e.g. a JWT carrying no `agent_id`), and in every one of those cases the
/// remedy is the same — re-mint the token. `insufficient_scope` belongs on 403
/// responses, which this crate raises as `ApiError::Forbidden`.
///
/// # A deliberate deviation from RFC 6750 §3.1
///
/// The RFC says a server *SHOULD NOT* include an `error` code when the request
/// carried no authentication information at all — a bare `Bearer` (optionally
/// with `realm`) is the conforming challenge for "you sent nothing". This crate
/// emits `error="invalid_token"` there too.
///
/// That is a choice, not an oversight. The alternative makes the challenge
/// depend on whether an `Authorization` header was present, and a client
/// looking at two different challenge strings has to decide which of two code
/// paths produced it before it can act — while the action is identical in both
/// cases (obtain a token, retry). PR-03 turned 105 routes into 401s at once;
/// one challenge shape across all of them is what makes
/// `public_router_allowlist.rs`'s exhaustive probe a single assertion instead
/// of a case analysis, and what lets an operator grep one string out of a
/// client's logs. The parameter is advisory in RFC 6750's own terms
/// ("SHOULD NOT", not "MUST NOT"), and no interoperability failure follows: a
/// conforming client treats an unrecognised or unexpected `error` on a 401 the
/// same way it treats its absence.
const INVALID_TOKEN: &str = "invalid_token";

/// The RFC 9728 protected-resource-metadata URL advertised in the
/// `WWW-Authenticate` challenge.
///
/// # Why a process-global
///
/// `IntoResponse::into_response(self)` takes only `self`. There is no
/// `AppState`, no `ApiConfig`, and no request in scope, so the URL cannot be
/// read from configuration at response time. The two alternatives are (a) widen
/// `ApiError::Unauthorized`, `::InvalidSignature` and `::SignatureError` to
/// carry the URL at every one of their ~100 construction sites, or (b) attach
/// the challenge in a response-mapping middleware, which then has to
/// re-classify status codes it did not produce. A `OnceLock` written once
/// during boot is the smaller mechanism.
///
/// Unset means the challenge degrades to the bare `Bearer error="invalid_token"`
/// form, which is RFC 6750-valid — just not RFC 9728-discoverable. That is the
/// shape every integration test sees, because tests build routers through
/// `build_app_for_tests` / `spawn_app` and never boot `bin/server.rs`.
static RESOURCE_METADATA_URL: OnceLock<Option<String>> = OnceLock::new();

/// Install the resource-metadata URL advertised on 401s. Called once from
/// `bin/server.rs`, before the listener binds.
///
/// Idempotent-by-ignoring: a second call is a no-op rather than a panic, so a
/// test binary that initialises it cannot poison a later one. Validate the URL
/// with [`validate_resource_metadata_url`] first — this function does not.
pub fn init_resource_metadata_url(url: Option<String>) {
    let _ = RESOURCE_METADATA_URL.set(url);
}

/// The configured resource-metadata URL, if any.
fn resource_metadata_url() -> Option<&'static str> {
    RESOURCE_METADATA_URL.get().and_then(|opt| opt.as_deref())
}

/// Build the RFC 9728 `WWW-Authenticate` challenge value.
///
/// Ported verbatim from `crates/epigraph-mcp/src/auth.rs:132-140` so the HTTP
/// API and the MCP server emit byte-identical challenges. It is not *shared*
/// with that module because `epigraph-mcp` is an optional dependency of this
/// crate and `challenge_header` there is private; a shared copy belongs in
/// `epigraph-auth` (a hard dependency of both) if a third caller appears.
///
/// Returns `None` when the interpolated URL produces a value `HeaderValue`
/// rejects (control characters / non-ASCII). This is the single source of the
/// challenge format, shared by [`IntoResponse`] (per-request) and
/// [`validate_resource_metadata_url`] (boot-time fail-fast) so the two cannot
/// drift.
fn challenge_header(resource_metadata_url: Option<&str>, error: &str) -> Option<HeaderValue> {
    let challenge = match resource_metadata_url {
        Some(url) => format!("Bearer resource_metadata=\"{url}\", error=\"{error}\""),
        None => format!("Bearer error=\"{error}\""),
    };
    challenge.parse().ok()
}

/// Validate an operator-supplied resource-metadata URL at startup.
///
/// A URL that cannot be embedded in a header would otherwise make every 401
/// silently drop the challenge; failing fast at boot surfaces the
/// misconfiguration before the listener accepts traffic. The MCP server's
/// `auth::validate_resource_metadata_url` applies the same rules.
///
/// # Why this is not just a `challenge_header` round trip
///
/// It used to be, and the round trip does not check what this function claims
/// to check: `HeaderValue` accepts every byte >= 0x80, an empty value and a
/// TAB. The four rules (empty, non-ASCII, TAB, http(s) scheme) are
/// [`epigraph_auth::resource_metadata::resource_metadata_url_rule`], shared
/// with the MCP server, whose module doc gives the detail; this function only
/// words each refusal with this server's knob. They run before the round
/// trip, which is retained as the backstop for control characters and CR/LF
/// header injection.
///
/// # Errors
/// Returns a human-readable message naming which rule the URL broke.
pub fn validate_resource_metadata_url(url: &str) -> Result<(), String> {
    use epigraph_auth::resource_metadata::{resource_metadata_url_rule, ResourceMetadataUrlRule};
    if let Some(rule) = resource_metadata_url_rule(url) {
        return Err(match rule {
            ResourceMetadataUrlRule::Empty => {
                "EPIGRAPH_RESOURCE_METADATA_URL is set but empty; unset it \
                 to fall back to EPIGRAPH_PUBLIC_BASE_URL, or give it a URL"
                    .to_string()
            }
            ResourceMetadataUrlRule::NonAscii => format!(
                "EPIGRAPH_RESOURCE_METADATA_URL contains non-ASCII bytes ({url:?}). \
                 HeaderValue accepts them but the resulting WWW-Authenticate value \
                 is not decodable as a str and strict clients reject it; percent-encode \
                 the host and path (IDNA/punycode for the host)"
            ),
            ResourceMetadataUrlRule::Tab => {
                "EPIGRAPH_RESOURCE_METADATA_URL contains a TAB, which is a \
                 legal header byte but not a legal URL character"
                    .to_string()
            }
            ResourceMetadataUrlRule::NotHttp => format!(
                "EPIGRAPH_RESOURCE_METADATA_URL must be an absolute http(s) URL; got {url:?}. \
                 A client reads it out of the challenge and fetches it directly, so a \
                 relative or scheme-less value is unfetchable"
            ),
        });
    }
    challenge_header(Some(url), INVALID_TOKEN)
        .map(|_| ())
        .ok_or_else(|| {
            "EPIGRAPH_RESOURCE_METADATA_URL is not a valid HTTP header value \
             (control characters, or an embedded CR/LF?)"
                .to_string()
        })
}

/// API error types with HTTP status code mapping
#[derive(Error, Debug)]
pub enum ApiError {
    #[error("Bad request: {message}")]
    BadRequest { message: String },

    #[error("{entity} with ID {id} not found")]
    NotFound { entity: String, id: String },

    #[error("Unauthorized: {reason}")]
    Unauthorized { reason: String },

    #[error("Invalid signature")]
    InvalidSignature,

    #[error("Signature error: {reason}")]
    SignatureError { reason: String },

    /// A server fault. `message` is the SERVER-SIDE detail: it is logged
    /// (`tracing::error!`, target `api.internal_error`) and is never put in
    /// the response, which carries [`INTERNAL_ERROR_BODY`] instead. Route sites
    /// build this with the driver's error interpolated (`format!("...: {e}")`,
    /// `e.to_string()`), so the body cannot be trusted to whatever the
    /// constructor wrote (docs/tenancy/progress.json,
    /// F-route-error-text-remainder). A 500 whose text the CALLER must read is
    /// [`ApiError::InternalErrorStatic`].
    #[error("Internal error: {message}")]
    InternalError { message: String },

    /// A server fault whose message is DESIGNED, caller-facing text: an
    /// operator remedy or a fail-closed notice (e.g. "ELEVATED ACCESS NOT
    /// RECORDED"). `&'static str` on purpose: the compiler, not a review
    /// convention, keeps a driver error out of it. Answered 500 with error key
    /// `InternalError` (the same contract as [`ApiError::InternalError`]) and
    /// `message` verbatim.
    #[error("Internal error: {message}")]
    InternalErrorStatic { message: &'static str },

    /// A review commit that could not wire the link `link` into belief: nothing
    /// was written. Answered 500 with error key `InternalError`; the caller
    /// reads which link, and `cause` goes to the server log only.
    #[error("{}", epigraph_engine::candidate_review::unwired_link_message(*.link))]
    LinkNotWired { link: uuid::Uuid, cause: String },

    #[error("Validation error on field '{field}': {reason}")]
    ValidationError { field: String, reason: String },

    #[error("Integrity error on field '{field}': expected {expected}, got {actual}")]
    IntegrityError {
        field: String,
        expected: String,
        actual: String,
    },

    /// A database fault. Like [`ApiError::InternalError`], `message` is logged
    /// and never sent; the response carries [`DATABASE_ERROR_BODY`].
    #[error("Database error: {message}")]
    DatabaseError { message: String },

    #[error("Service unavailable: {service}")]
    ServiceUnavailable { service: String },

    /// A 503 that says when to come back: the server is at a limit of its own
    /// (`Retry-After`, in seconds), and the same request can succeed later.
    /// The text is `&'static`, so it is always designed text.
    #[error("Service unavailable: {service}")]
    Busy {
        service: &'static str,
        retry_after_secs: u32,
    },

    #[error("Forbidden: {reason}")]
    Forbidden { reason: String },

    #[error("Conflict: {reason}")]
    Conflict { reason: String },

    #[error("Bad gateway: {reason}")]
    BadGateway { reason: String },

    /// A surface whose SCHEMA SLOT exists and whose SEMANTICS deliberately do
    /// not.
    ///
    /// Distinct from `ServiceUnavailable` (503, "try again"), from `BadRequest`
    /// (400, "you asked wrongly") and from `NotFound` (404, "no such thing").
    /// It means the request was well-formed and names a documented capability
    /// this build does not implement, so a client must not retry and must not
    /// conclude the field is a typo. FINAL-PLAN §6.5.1 requires exactly this for
    /// a `saved_query` privatization selector: "Ship the schema slot; do not
    /// ship the semantics."
    #[error("Not implemented: {feature}")]
    NotImplemented { feature: String },

    /// `428 Precondition Required` — the request is well-formed and authorized,
    /// and a precondition the SERVER requires has not been met yet.
    ///
    /// Distinct from `Conflict` (409, "the state you named is not the state
    /// there is") and from `Forbidden` (403, "you may not do this at all"). It
    /// means: do this other thing first, then repeat this request unchanged.
    ///
    /// FINAL-PLAN §6.5.7 gives `POST /admin/privatization/plans/:id/apply` a
    /// `428` for a plan that needs a second approver, and the distinction is
    /// operationally real: a 403 tells an operator they lack authority, a 409
    /// tells them the plan moved, and only a 428 tells them to go and get an
    /// approval. Collapsing it into 409 was considered and refused — the three
    /// refusals on that one route would then be indistinguishable by status.
    #[error("Precondition required: {reason}")]
    PreconditionRequired { reason: String },

    /// `410 Gone` — the resource existed, still exists as a record, and has
    /// aged out of the window in which it may be acted on.
    ///
    /// FINAL-PLAN §6.5.5's refusal thresholds: "Plan older than 4 h → `410
    /// Gone`". Not a `404`, because the plan is still readable and its audit
    /// trail still matters; not a `409`, because no state changed and re-reading
    /// will not help. The client's next action is to re-run the preview, and
    /// only a status that says "this specific thing has expired" carries that.
    #[error("Gone: {reason}")]
    Gone { reason: String },

    /// `501 Not Implemented`, MOVED (operator decision D9, batch W12a): the
    /// route is a MAINTENANCE surface, and a request-serving process holds no
    /// maintenance connection. Structured and non-retryable; nothing was
    /// written. `runs_on` names where the work runs instead (an operator CLI),
    /// or `kind: "none"` when nothing serves it yet.
    ///
    /// Not 503 (transient, which invites retries) and not 403 (the caller's
    /// authority is not in question).
    #[error("Not served on this unit (operator decision D9): {surface} runs on {runs_on_kind} `{runs_on_name}`")]
    MaintenanceSurfaceNotServed {
        surface: String,
        runs_on_kind: &'static str,
        runs_on_name: String,
    },

    /// `403`, `not_owner` (migrations 115/117/120, operator decision D8): the
    /// caller can READ the edge but may not patch, retract or delete it,
    /// because it is another writer's (`rule = "owned_by_another_writer"`) or
    /// administrative (`rule = "administrative_edge"`: world-owned, admin-only).
    /// Nothing was written. An edge the caller cannot read answers `404`
    /// instead, so this is no existence oracle.
    #[error("{message}")]
    EdgeNotOwned {
        edge_id: uuid::Uuid,
        rule: &'static str,
        message: String,
    },

    /// `403`, `not_owner` with `rule = "not_claim_writer"` (batch OA1,
    /// operator decision D1): the caller can READ the claim but may not
    /// supersede it or mark it a duplicate, because it holds no
    /// `admin`/`writer` membership in the group that owns it (authorship alone
    /// is not write authority) and lacks `claims:admin`
    /// (`epigraph_auth::claim_act`). Nothing was
    /// written. A claim the caller cannot read answers `404` instead, exactly
    /// like a missing one, so this is no existence oracle.
    #[error("{message}")]
    ClaimNotWritable {
        claim_id: uuid::Uuid,
        message: String,
    },

    /// `403`, `not_owner` with `rule = "not_claim_admin"` (ownership P1): the
    /// act RETIRES the claim (`POST /api/v1/claims/:id/retract`), which needs
    /// an ADMIN of the group that owns it, and the caller writes that group
    /// but is not an admin there (and lacks `claims:admin`). Nothing was
    /// written. A caller holding no write membership at all is
    /// [`ApiError::ClaimNotWritable`] instead.
    #[error("{message}")]
    ClaimNotAdmin {
        claim_id: uuid::Uuid,
        message: String,
    },

    /// `400` with an RFC 6749 §5.2 token-endpoint error body,
    /// `{"error": <code>, "error_description": <text>}`, for a client that
    /// must act on the code: the elevate grant's device-flow-style polling
    /// (`authorization_pending`, then `invalid_grant`), the run-token and
    /// token-exchange grants, the refresh grant's `invalid_scope`, and
    /// `POST /oauth/revoke`'s `invalid_request` (RFC 7009 §2.2.1). Other
    /// token-endpoint refusals keep their historical `BadRequest` shape.
    #[error("{error}: {description}")]
    OAuthGrantError {
        error: &'static str,
        description: String,
    },

    /// RFC 6749 §5.2 `invalid_client` from the token endpoint: a confidential
    /// client failed to authenticate (unknown or missing `client_id`, a
    /// missing, malformed or wrong secret or assertion, a replayed assertion).
    /// Body `{"error":"invalid_client","error_description":<text>}`, with a
    /// generic description that does not say which check failed.
    ///
    /// `400` when the client authenticated in the request body
    /// (`client_secret_post`, the one method this server accepts), which owes
    /// no challenge. `401` with `WWW-Authenticate: Basic` when the request
    /// carried `Authorization: Basic`, as §5.2 requires for a client that
    /// tried the header.
    #[error("invalid_client: {description}")]
    OAuthInvalidClient {
        description: String,
        basic_attempted: bool,
    },

    /// `422`, `compound_target` (`EPIGRAPH_COMPOUND_WRITE_GUARD=refuse`,
    /// backlog 7435772c, SPEC §4.1 W3): a textless BBA write
    /// (`POST /api/v1/frames/:id/evidence`, `POST /api/v1/claims/:id/assess`)
    /// named a COMPOUND, whose belief is derived from its atoms. Nothing was
    /// written. `data` is the machine-keyed body MCP `submit_ds_evidence`
    /// carries in its refusal's `data`
    /// (`epigraph_engine::compound_write_guard::CompoundTarget::refusal_data`):
    /// `error`, `claim_id`, `visible_atoms` (the atoms the caller can see,
    /// `{id, content}`), `visible_atom_count`, `flag`, `retryable: false`.
    #[error("{message}")]
    CompoundTarget {
        message: String,
        data: serde_json::Value,
    },

    /// A 4xx refusal whose body the route DESIGNS: `{"error": <error>,
    /// "message": <message>, "details": <details>}`, with `message` verbatim
    /// (no `"Bad request: "`-style prefix) and `details` omitted when `None`.
    ///
    /// This is the carrier for a route whose error keys and structured
    /// details are a client contract older than the central variants
    /// (`POST /api/v1/submit/packet`: `ValidationError` with
    /// `details.field`, `SignatureError`, `DuplicateNotCurrent`, ...). The
    /// route used to keep its own `(StatusCode, ErrorResponse)` envelope and
    /// its own 500 redaction (backlog 23db186a); its 5xx now go through
    /// [`ApiError::InternalError`] / [`ApiError::DatabaseError`] and its 4xx
    /// through this variant, so the redaction lives here once.
    ///
    /// The status is a [`RefusalStatus`], so a 5xx cannot be carried: a
    /// server fault's text is the server's (see [`ApiError::InternalError`]),
    /// and this variant sends `message` to the caller as written.
    ///
    /// A `401` here carries NO `WWW-Authenticate` challenge. The packet
    /// route's 401s refuse the Ed25519 signature over the PAYLOAD after the
    /// bearer credential was accepted; a bearer challenge would tell the
    /// client to re-mint a token that is not the problem (RFC 6750 §3 scopes
    /// the challenge to bearer-token failures).
    #[error("{message}")]
    Refused {
        status: RefusalStatus,
        error: &'static str,
        message: String,
        details: Option<serde_json::Value>,
    },
}

/// The statuses an [`ApiError::Refused`] may answer. 4xx only, so a server
/// fault cannot reach the caller through the verbatim-message carrier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalStatus {
    /// `400`
    BadRequest,
    /// `401`, without a `WWW-Authenticate` challenge (see [`ApiError::Refused`]).
    Unauthorized,
    /// `403`
    Forbidden,
    /// `409`
    Conflict,
    /// `422`
    UnprocessableEntity,
}

impl RefusalStatus {
    /// The HTTP status this refusal answers.
    #[must_use]
    pub const fn status_code(self) -> StatusCode {
        match self {
            Self::BadRequest => StatusCode::BAD_REQUEST,
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::Conflict => StatusCode::CONFLICT,
            Self::UnprocessableEntity => StatusCode::UNPROCESSABLE_ENTITY,
        }
    }
}

impl ApiError {
    /// The MOVED answer for a maintenance route whose work an operator CLI runs
    /// on the maintenance DSN (operator decision D9).
    #[must_use]
    pub fn moved_to_cli(surface: &str, cli: &str) -> Self {
        Self::MaintenanceSurfaceNotServed {
            surface: surface.to_string(),
            runs_on_kind: "cli",
            runs_on_name: cli.to_string(),
        }
    }

    /// The `not_owner` refusal for a write on a visible edge (see
    /// [`ApiError::EdgeNotOwned`]).
    #[cfg(feature = "db")]
    #[must_use]
    pub fn edge_not_owned(
        refusal: epigraph_db::EdgeRefusal,
        edge_id: uuid::Uuid,
        action: &str,
    ) -> Self {
        Self::EdgeNotOwned {
            edge_id,
            rule: refusal.rule(),
            message: refusal.message(edge_id, action),
        }
    }

    /// The MOVED answer for every privatization lifecycle route (operator
    /// decision D9): the lifecycle has no serving unit until it has its own
    /// design (an authenticated two-person approval without a DB-holding
    /// request process).
    #[must_use]
    pub fn privatization_lifecycle_not_served(surface: &str) -> Self {
        Self::MaintenanceSurfaceNotServed {
            surface: surface.to_string(),
            runs_on_kind: "none",
            runs_on_name: PRIVATIZATION_LIFECYCLE_NOT_SERVED.to_string(),
        }
    }

    /// A designed 4xx refusal with no `details` (see [`ApiError::Refused`]).
    #[must_use]
    pub fn refused(status: RefusalStatus, error: &'static str, message: impl Into<String>) -> Self {
        Self::Refused {
            status,
            error,
            message: message.into(),
            details: None,
        }
    }

    /// A designed 4xx refusal carrying structured `details` (see
    /// [`ApiError::Refused`]).
    #[must_use]
    pub fn refused_with(
        status: RefusalStatus,
        error: &'static str,
        message: impl Into<String>,
        details: serde_json::Value,
    ) -> Self {
        Self::Refused {
            status,
            error,
            message: message.into(),
            details: Some(details),
        }
    }
}

/// `runs_on.name` for the privatization lifecycle routes under D9.
pub const PRIVATIZATION_LIFECYCLE_NOT_SERVED: &str =
    "privatization lifecycle unavailable under D9: see operator";

/// The whole of what a 500 `InternalError` body says, whatever the variant
/// carried. The carried message goes to the server log (target
/// `api.internal_error`), not to the caller.
pub const INTERNAL_ERROR_BODY: &str = "an internal error occurred; the detail is in the server log";

/// The whole of what a 500 `DatabaseError` body says. See
/// [`INTERNAL_ERROR_BODY`].
pub const DATABASE_ERROR_BODY: &str = "a database error occurred; the detail is in the server log";

/// JSON error response structure
#[derive(Serialize)]
struct ErrorResponse {
    error: String,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<serde_json::Value>,
}

impl ApiError {
    /// The text a CALLER may read for this error: exactly the top-level
    /// `message` of its rendered response body.
    ///
    /// `Display` (`to_string()`) renders the carried message, which for
    /// [`ApiError::InternalError`] and [`ApiError::DatabaseError`] is the
    /// server-side detail, often with a driver error interpolated. A route that
    /// puts an error's text into a SUCCESS body (a per-item result in a batch
    /// answered 200) must take it from here, never from `to_string()`, or the
    /// detail the 500 body withholds reaches the caller through the 200
    /// (backlog f9acb220). The redacted variants answer their fixed literals;
    /// every other variant's text is designed for the caller and is unchanged.
    #[must_use]
    pub fn caller_message(&self) -> String {
        match self {
            ApiError::InternalError { .. } => format!("Internal error: {INTERNAL_ERROR_BODY}"),
            ApiError::DatabaseError { .. } => format!("Database error: {DATABASE_ERROR_BODY}"),
            other => other.to_string(),
        }
    }
}

/// On a fault's response, the note that its redacted cause was a lost lock
/// conflict (`epigraph_db::names_lock_conflict`). A response extension: it
/// never reaches the caller. `middleware::attach_conflict` reads it.
#[cfg(feature = "db")]
#[derive(Debug, Clone, Copy)]
pub struct LockConflict;

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        #[cfg(feature = "db")]
        if let ApiError::InternalError { message }
        | ApiError::DatabaseError { message }
        | ApiError::LinkNotWired { cause: message, .. } = &self
        {
            if epigraph_db::names_lock_conflict(message) {
                let mut response = self.fault_response();
                response.extensions_mut().insert(LockConflict);
                return response;
            }
        }
        self.fault_response()
    }
}

impl ApiError {
    /// The response of every variant, before [`LockConflict`] is noted on it.
    fn fault_response(self) -> Response {
        // The MOVED contract (operator decision D9) has its own body, keyed for
        // machines: `error`, `runs_on`, `retryable`, `decision`.
        if let ApiError::MaintenanceSurfaceNotServed {
            surface,
            runs_on_kind,
            runs_on_name,
        } = &self
        {
            return (
                StatusCode::NOT_IMPLEMENTED,
                Json(serde_json::json!({
                    "error": "maintenance_surface_not_served",
                    "message": self.to_string(),
                    "surface": surface,
                    "runs_on": {"kind": runs_on_kind, "name": runs_on_name},
                    "retryable": false,
                    "decision": "D9",
                })),
            )
                .into_response();
        }
        // The `not_owner` contract (migration 120, D8): machine-keyed like MOVED.
        if let ApiError::EdgeNotOwned {
            edge_id,
            rule,
            message,
        } = &self
        {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": "not_owner",
                    "message": message,
                    "edge_id": edge_id,
                    "rule": rule,
                    "retryable": false,
                })),
            )
                .into_response();
        }
        // RFC 6749 §5.2: the token endpoint's own error body.
        if let ApiError::OAuthInvalidClient {
            description,
            basic_attempted,
        } = &self
        {
            let status = if *basic_attempted {
                StatusCode::UNAUTHORIZED
            } else {
                StatusCode::BAD_REQUEST
            };
            let mut response = (
                status,
                Json(serde_json::json!({
                    "error": "invalid_client",
                    "error_description": description,
                })),
            )
                .into_response();
            if *basic_attempted {
                response.headers_mut().insert(
                    WWW_AUTHENTICATE,
                    HeaderValue::from_static("Basic realm=\"oauth\", charset=\"UTF-8\""),
                );
            }
            return response;
        }
        if let ApiError::OAuthGrantError { error, description } = &self {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": error,
                    "error_description": description,
                })),
            )
                .into_response();
        }
        // The claim-act refusal (batch OA1): the same machine keys as the edge
        // contract above, with the claim's id and its own rule.
        if let ApiError::ClaimNotWritable { claim_id, message } = &self {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": "not_owner",
                    "message": message,
                    "claim_id": claim_id,
                    "rule": epigraph_auth::claim_act::NOT_CLAIM_WRITER_RULE,
                    "retryable": false,
                })),
            )
                .into_response();
        }
        if let ApiError::ClaimNotAdmin { claim_id, message } = &self {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": "not_owner",
                    "message": message,
                    "claim_id": claim_id,
                    "rule": epigraph_auth::claim_act::NOT_CLAIM_ADMIN_RULE,
                    "retryable": false,
                })),
            )
                .into_response();
        }
        // The compound write guard's refusal (backlog 7435772c): the shared
        // machine-keyed body, with the message beside it.
        if let ApiError::CompoundTarget { message, data } = &self {
            let mut body = data.clone();
            if let Some(map) = body.as_object_mut() {
                map.insert("message".to_string(), serde_json::json!(message));
            }
            return (StatusCode::UNPROCESSABLE_ENTITY, Json(body)).into_response();
        }
        let (status, error_type, details) = match &self {
            ApiError::BadRequest { message } => (
                StatusCode::BAD_REQUEST,
                "BadRequest",
                Some(serde_json::json!({ "message": message })),
            ),
            ApiError::NotFound { entity, id } => (
                StatusCode::NOT_FOUND,
                "NotFound",
                Some(serde_json::json!({ "entity": entity, "id": id })),
            ),
            ApiError::Unauthorized { reason } => (
                StatusCode::UNAUTHORIZED,
                "Unauthorized",
                Some(serde_json::json!({ "reason": reason })),
            ),
            ApiError::InvalidSignature => (StatusCode::UNAUTHORIZED, "InvalidSignature", None),
            ApiError::SignatureError { reason } => (
                StatusCode::UNAUTHORIZED,
                "SignatureError",
                Some(serde_json::json!({ "reason": reason })),
            ),
            // REDACTED (F-route-error-text-remainder): the carried message is
            // the server's to read, so it is logged here, once, for every
            // route, and the body is a fixed literal.
            ApiError::InternalError { message } => {
                tracing::error!(target: "api.internal_error", detail = %message, "internal error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalError",
                    Some(serde_json::json!({ "message": INTERNAL_ERROR_BODY })),
                )
            }
            ApiError::LinkNotWired { link, cause } => {
                tracing::error!(target: "api.internal_error", %link, detail = %cause, "link not wired");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalError",
                    Some(serde_json::json!({ "link_id": link })),
                )
            }
            ApiError::InternalErrorStatic { message } => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalError",
                Some(serde_json::json!({ "message": message })),
            ),
            ApiError::ValidationError { field, reason } => (
                StatusCode::BAD_REQUEST,
                "ValidationError",
                Some(serde_json::json!({ "field": field, "reason": reason })),
            ),
            ApiError::IntegrityError {
                field,
                expected,
                actual,
            } => (
                StatusCode::BAD_REQUEST,
                "IntegrityError",
                Some(serde_json::json!({
                    "field": field,
                    "expected": expected,
                    "actual": actual
                })),
            ),
            ApiError::DatabaseError { message } => {
                tracing::error!(target: "api.internal_error", detail = %message, "database error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "DatabaseError",
                    Some(serde_json::json!({ "message": DATABASE_ERROR_BODY })),
                )
            }
            ApiError::ServiceUnavailable { service } => (
                StatusCode::SERVICE_UNAVAILABLE,
                "ServiceUnavailable",
                Some(serde_json::json!({ "service": service })),
            ),
            ApiError::Busy {
                service,
                retry_after_secs,
            } => (
                StatusCode::SERVICE_UNAVAILABLE,
                "ServiceUnavailable",
                Some(serde_json::json!({
                    "service": service,
                    "retry_after_seconds": retry_after_secs,
                })),
            ),
            ApiError::Forbidden { reason } => (
                StatusCode::FORBIDDEN,
                "Forbidden",
                Some(serde_json::json!({ "reason": reason })),
            ),
            // A lost lock conflict also says so in `code` and `retryable`, and
            // a refused in-place edit of a sealed claim in `code`.
            ApiError::Conflict { reason } => {
                let mut details = serde_json::Map::new();
                epigraph_core::lock_conflict::mark(reason, &mut details);
                #[cfg(feature = "db")]
                if let Some(code) = epigraph_db::claim_sealed_code(reason) {
                    details.insert("code".into(), code.into());
                }
                details.insert("reason".into(), reason.as_str().into());
                (
                    StatusCode::CONFLICT,
                    "Conflict",
                    Some(serde_json::Value::Object(details)),
                )
            }
            ApiError::BadGateway { reason } => (
                StatusCode::BAD_GATEWAY,
                "BadGateway",
                Some(serde_json::json!({ "reason": reason })),
            ),
            ApiError::NotImplemented { feature } => (
                StatusCode::NOT_IMPLEMENTED,
                "NotImplemented",
                Some(serde_json::json!({ "feature": feature })),
            ),
            ApiError::PreconditionRequired { reason } => (
                StatusCode::PRECONDITION_REQUIRED,
                "PreconditionRequired",
                Some(serde_json::json!({ "reason": reason })),
            ),
            ApiError::Gone { reason } => (
                StatusCode::GONE,
                "Gone",
                Some(serde_json::json!({ "reason": reason })),
            ),
            // Answered above with its own body; kept here so the match stays
            // exhaustive.
            ApiError::MaintenanceSurfaceNotServed { .. } => (
                StatusCode::NOT_IMPLEMENTED,
                "maintenance_surface_not_served",
                None,
            ),
            ApiError::EdgeNotOwned { .. }
            | ApiError::ClaimNotWritable { .. }
            | ApiError::ClaimNotAdmin { .. } => (StatusCode::FORBIDDEN, "not_owner", None),
            // Answered above with its own body; kept here so the match stays
            // exhaustive.
            ApiError::OAuthGrantError { error, .. } => (StatusCode::BAD_REQUEST, *error, None),
            ApiError::OAuthInvalidClient {
                basic_attempted, ..
            } => (
                if *basic_attempted {
                    StatusCode::UNAUTHORIZED
                } else {
                    StatusCode::BAD_REQUEST
                },
                "invalid_client",
                None,
            ),
            ApiError::CompoundTarget { .. } => {
                (StatusCode::UNPROCESSABLE_ENTITY, "compound_target", None)
            }
            // The route's designed body: its own key, its message verbatim
            // (`caller_message` renders `Refused` as `message`), its details.
            ApiError::Refused {
                status,
                error,
                details,
                ..
            } => (status.status_code(), *error, details.clone()),
        };

        // RFC 6750 §3 REQUIRES a `WWW-Authenticate` challenge on a 401 from a
        // protected resource. Without it, a client that gets a 401 has no
        // machine-readable way to learn *which* authorization server to talk to
        // — the failure is undiscoverable. That was tolerable while almost
        // nothing returned 401; it is not tolerable now that the router
        // defaults to authenticated.
        //
        // Attached to the three variants that mean "your credential did not
        // work": Unauthorized, InvalidSignature, SignatureError. Deliberately
        // NOT attached to Forbidden — a 403 means the credential was accepted
        // and the answer is still no, and a challenge there tells the client to
        // retry an authentication that already succeeded.
        let needs_challenge = matches!(
            self,
            ApiError::Unauthorized { .. }
                | ApiError::InvalidSignature
                | ApiError::SignatureError { .. }
        );

        let message = self.caller_message();
        let body = ErrorResponse {
            error: error_type.to_string(),
            message,
            details,
        };

        let mut response = (status, Json(body)).into_response();

        if let ApiError::Busy {
            retry_after_secs, ..
        } = &self
        {
            response
                .headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from(*retry_after_secs));
        }

        if needs_challenge {
            // The `Some` URL is validated at boot
            // (`validate_resource_metadata_url`) and the `None` branch is a
            // static valid string, so this is expected to succeed. If it
            // somehow does not, drop the header rather than panicking on every
            // request.
            if let Some(value) = challenge_header(resource_metadata_url(), INVALID_TOKEN) {
                response.headers_mut().insert(WWW_AUTHENTICATE, value);
            }
        }

        response
    }
}

/// Is `err` PostgreSQL's `insufficient_privilege` (SQLSTATE `42501`)?
///
/// On a viewer-stamped write this is what a `*_tenancy` policy's `WITH CHECK`
/// raises when the stamp's writable set does not hold the row's owner group:
/// the database refused the write, and the transaction it ran in is aborted, so
/// nothing was written. Handlers that stamp a write answer it
/// [`write_refused`] (403) instead of letting it surface as an opaque 500.
///
/// Deliberately a helper a handler opts into, NOT an arm of
/// `From<DbError> for ApiError`: changing the global mapping would change the
/// error contract of every route at once, including ones whose `42501` means
/// something else (a missing GRANT is also `42501`).
#[cfg(feature = "db")]
#[must_use]
pub fn is_insufficient_privilege(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .as_deref()
        == Some("42501")
}

/// [`is_insufficient_privilege`] for the repo layer's error type.
#[cfg(feature = "db")]
#[must_use]
pub fn db_is_insufficient_privilege(err: &DbError) -> bool {
    matches!(err, DbError::QueryFailed { source } if is_insufficient_privilege(source))
}

/// A caller's confidence, strength, truth value or `min_truth` outside
/// `[0.0, 1.0]` (`epigraph_core::validate_unit_interval`): a 400 naming the
/// field, never a clamp (backlog f489f694). The MCP twins refuse
/// the same values with INVALID_PARAMS.
impl From<epigraph_core::UnitIntervalError> for ApiError {
    fn from(e: epigraph_core::UnitIntervalError) -> Self {
        ApiError::ValidationError {
            reason: e.to_string(),
            field: e.field,
        }
    }
}

/// The 403 a stamped write answers when the database refused it (`42501`).
/// The body says nothing was written, which is true because the refusal aborts
/// the transaction and it is never committed.
#[cfg(feature = "db")]
#[must_use]
pub fn write_refused(what: &str) -> ApiError {
    ApiError::Forbidden {
        reason: format!(
            "no write authority over the group that owns this {what}; nothing was written"
        ),
    }
}

#[cfg(feature = "db")]
impl From<DbError> for ApiError {
    fn from(err: DbError) -> Self {
        match err {
            DbError::NotFound { entity, id } => ApiError::NotFound {
                entity,
                id: id.to_string(),
            },
            // 23505. The constraint name (backlog 9122935f) is LOGGED, not
            // put in the body: the body stays what it was before the name was
            // carried, so a caller sees no schema identifier it did not see
            // already, and the log can still say which key collided.
            DbError::DuplicateKey { entity, constraint } => {
                tracing::warn!(
                    entity = %entity,
                    constraint = constraint.as_deref().unwrap_or("<unnamed>"),
                    "duplicate key"
                );
                ApiError::BadRequest {
                    message: format!("{} already exists", entity),
                }
            }
            DbError::Conflict { reason } => ApiError::Conflict { reason },
            // Row security let the caller read the row but not change it
            // (migrations 115/117): a denial, not a fault and not a 404.
            e @ DbError::WriteRefused { .. } => ApiError::Forbidden {
                reason: e.to_string(),
            },
            // An elevated request asked to write (elevation plan EL-6): a
            // denial the caller fixes by writing unelevated.
            e @ DbError::ElevatedReadOnly => ApiError::Forbidden {
                reason: e.to_string(),
            },
            // Migration 105's refusal to restore a revoked personal-group
            // membership. A denial, not a fault: 403 on the EXISTING variant
            // (a new `ApiError` variant would land in the no-db build with no
            // arm constructing it). The function's text names the agent and
            // the group, so it is logged rather than put in the body.
            DbError::MembershipRevoked { message } => {
                tracing::warn!(detail = %message, "personal-group membership is revoked");
                ApiError::Forbidden {
                    reason: "the principal's personal-group membership is revoked; restoring \
                             it is an operator action"
                        .to_string(),
                }
            }
            // Its sibling (RVK02): the group under the principal's personal
            // did_key was created by somebody else. Same class, same reason
            // for keeping the function's text out of the body.
            DbError::PersonalGroupNotOwned { message } => {
                tracing::warn!(detail = %message, "personal group is not the principal's own");
                ApiError::Forbidden {
                    reason: "the principal's personal group is not usable; clearing it is an \
                             operator action"
                        .to_string(),
                }
            }
            // Migration 122 (OPL01): the author is not bound to a human
            // operator. A denial; the code and the fix are the useful part of
            // the body, and the agent id stays in the log, as for the two above.
            DbError::OperatorLinkRequired { message } => {
                tracing::warn!(detail = %message, "claim author is not bound to a human operator");
                ApiError::Forbidden {
                    reason: format!(
                        "OPL01: the author agent, or the authenticated caller writing it, is \
                         not bound to a human operator (neither a human operator nor the holder \
                         of a live operator link); nothing was written. Fix: {}",
                        epigraph_db::OPERATOR_LINK_FIX
                    ),
                }
            }
            // Migration 122 section 1b (OPL02): a linked agent outside its
            // operator's groups. The group and operator ids stay in the log.
            DbError::OperatorScopeRefused { message } => {
                tracing::warn!(detail = %message, "linked agent outside its operator's groups");
                ApiError::Forbidden {
                    reason: "OPL02: the write is outside the groups its human operator holds \
                             writer/admin membership in, or names an author that belongs to \
                             another human than the caller's; an agent writes only where its own \
                             operator writes, and only in its own human's name. Nothing was \
                             written."
                        .to_string(),
                }
            }
            // Migration 166 (ROL01): a role's agent wrote while no human holds
            // the role, or while its linked human is not the holder. The agent
            // and role stay in the log.
            DbError::RoleHolderRequired { message } => {
                tracing::warn!(detail = %message, "role-attached agent without its live holder");
                ApiError::Forbidden {
                    reason: "ROL01: the writing or named agent is attached to a role that no \
                             human holds now, or whose holder is not the agent's linked human; a \
                             role's agents write only while a human holds the role, and only for \
                             that holder. Nothing was written."
                        .to_string(),
                }
            }
            DbError::InvalidData { reason } => ApiError::ValidationError {
                field: "data".to_string(),
                reason,
            },
            // 23503 — the request named a parent row that does not exist. A
            // client error; the default 500 hid it. Routes that can say
            // something more specific (e.g. `create_group` → 403 when the
            // token's agent principal is unknown) match on it before this.
            DbError::ForeignKeyViolation { constraint } => ApiError::BadRequest {
                message: format!(
                    "request references a row that does not exist (constraint {constraint})"
                ),
            },
            // 23514 — the row the request asked for is not one this schema can
            // hold. A client error, mapped to 400 (PR-13). Before this arm it
            // fell through to `QueryFailed` and surfaced as a bare 500 reading
            // "A database error occurred", which is what migration 070's own
            // comment predicted and asked PR-13 to fix.
            //
            // The constraint NAME is included for the same reason the FK arm
            // includes it — it is the only thing that tells a caller which of
            // several CHECKs it tripped — and it is safe to disclose: these are
            // schema identifiers, not row contents.
            //
            // Mapped onto the EXISTING `BadRequest` variant on purpose. Adding
            // an `ApiError` variant would be a wider change than the mapping
            // needs: `ApiError` itself is compiled without the `db` feature
            // while this `impl` is `#[cfg(feature = "db")]`, so a new variant
            // lands in the no-db build with no arm that constructs it.
            // LOGGED, like the `QueryFailed` arm beside it. The response body
            // deliberately carries the constraint NAME only, but the driver's
            // message must not vanish from the server too: a plpgsql
            // `RAISE ... USING ERRCODE = '23514'` reports no constraint name,
            // so for migration 071's memberless-group refusal the name alone is
            // `<unnamed>` and the log line is the entire diagnostic.
            //
            // Except a message that opens with a reviewed code
            // (`epigraph_db::CALLER_REFUSAL_CODES`: the edges triggers' TEN07,
            // TEN09 and TEN10), which is the caller's to read, as in the
            // `QueryFailed` arm below: these are 23514 too and reach here.
            DbError::CheckViolation { message, .. }
                if epigraph_db::caller_refusal_code(&message).is_some() =>
            {
                tracing::warn!(detail = %message, "the database refused the request");
                ApiError::BadRequest { message }
            }
            DbError::CheckViolation {
                constraint,
                message,
            } => {
                tracing::warn!(
                    constraint = %constraint,
                    detail = %message,
                    "CHECK constraint violated"
                );
                ApiError::BadRequest {
                    message: format!(
                        "request violates a database constraint (constraint {constraint})"
                    ),
                }
            }
            // Migration 370 (AGS01): once the declared agent scopes are armed,
            // an agent wrote where it holds no live declared scope of the
            // door's class. A denial. The text names the caller's own agent,
            // the class and the group (never an operator), and the remedy is
            // a declared scope, so the body carries it.
            DbError::QueryFailed {
                source: sqlx::Error::Database(db),
            } if epigraph_db::refusal_codes::lookup(&*db).map(|c| c.code)
                == Some(epigraph_db::refusal_codes::AGENT_SCOPE_REFUSED) =>
            {
                let message = db.message().to_string();
                tracing::warn!(detail = %message, "agent outside its declared write scopes");
                ApiError::Forbidden { reason: message }
            }
            // Migration 176 (backlog e2c22c7c): a designed refusal whose
            // message opens with a code 176 introduced
            // (`epigraph_db::CALLER_REFUSAL_CODES`) or a later slot's reviewed
            // supersede code (`epigraph_db::SUPERSEDE_REFUSAL_CODES`, e.g.
            // migration 194's SR09); `caller_refusal_code` consults both
            // lists. Each of those messages was
            // reviewed for what it discloses, so it is the caller's to read;
            // the class follows the SQLSTATE, which 176 kept. Keyed on the
            // listed codes, not on the code SHAPE: an older coded refusal, and
            // any uncoded database text, still takes the redacted `QueryFailed`
            // arm below.
            DbError::QueryFailed {
                source: sqlx::Error::Database(db),
            } if epigraph_db::caller_refusal_code(db.message()).is_some() => {
                let message = db.message().to_string();
                // DETAIL is what the reply withholds (AGK01 moved the system
                // agent's role there), so the server log keeps it.
                let db_detail = db
                    .try_downcast_ref::<sqlx::postgres::PgDatabaseError>()
                    .and_then(sqlx::postgres::PgDatabaseError::detail);
                tracing::warn!(
                    detail = %message,
                    db_detail = ?db_detail,
                    "the database refused the request"
                );
                match db.code().as_deref() {
                    Some("42501") => ApiError::Forbidden { reason: message },
                    Some("55000") => ApiError::Conflict { reason: message },
                    _ => ApiError::BadRequest { message },
                }
            }
            DbError::ConnectionFailed { source } => {
                tracing::error!(error = %source, "Database connection failed");
                ApiError::DatabaseError {
                    message: "Database connection error".to_string(),
                }
            }
            // The driver's text names a lock conflict and nothing else, and
            // the body is redacted either way: kept so that `into_response`
            // can note it ([`LockConflict`]).
            e @ DbError::QueryFailed { .. } if e.is_lock_conflict() => {
                tracing::warn!(error = %e, "a write lost a lock conflict");
                ApiError::DatabaseError {
                    message: epigraph_db::LOCK_CONFLICT_DETAIL.to_string(),
                }
            }
            DbError::QueryFailed { source } => {
                tracing::error!(error = %source, "Database query failed");
                ApiError::DatabaseError {
                    message: "A database error occurred".to_string(),
                }
            }
            // A repo-authored refusal (backlog e0f0cb68), answered by its
            // kind (operator ruling R-55). Its message is text the repo layer
            // wrote for the caller (MCP sends it as written), so it is the
            // body's reason. A refusal that must not confirm its target
            // exists is never a `Refused`: such a site returns `NotFound`.
            DbError::Refused { kind, message } => {
                tracing::warn!(?kind, detail = %message, "the repository refused the request");
                match kind {
                    epigraph_db::RefusalKind::Input => ApiError::BadRequest { message },
                    epigraph_db::RefusalKind::Authority => ApiError::Forbidden { reason: message },
                    epigraph_db::RefusalKind::State => ApiError::Conflict { reason: message },
                }
            }
            // Fail-closed (elevation plan EL-8): an elevated read that could
            // not be recorded is withheld. A server-side failure, never the
            // caller's; the reason is logged, not sent.
            DbError::ElevatedAccessUnrecorded { reason } => {
                tracing::error!(target: "elevation", reason = %reason, "elevated access not recorded");
                ApiError::InternalErrorStatic {
                    message: "ELEVATED ACCESS NOT RECORDED: the response is withheld",
                }
            }
            // Fail-closed (backlog e27ad9b6): maintenance work asked of a pool
            // with no maintenance pool attached. A server-side fault; logged,
            // not sent.
            DbError::MaintenancePoolNotAttached { reason } => {
                tracing::error!(
                    target: "tenancy.maintenance",
                    reason,
                    "maintenance connection refused: no maintenance pool is attached"
                );
                ApiError::InternalErrorStatic {
                    message: "this server holds no maintenance connection for this operation",
                }
            }
            DbError::MigrationFailed { source } => {
                tracing::error!(error = %source, "Database migration failed");
                ApiError::DatabaseError {
                    message: "Database migration error".to_string(),
                }
            }
            DbError::JsonError { source } => {
                tracing::error!(error = %source, "JSON serialization failed");
                ApiError::DatabaseError {
                    message: "Data serialization error".to_string(),
                }
            }
            DbError::CoreError { source } => ApiError::ValidationError {
                field: "value".to_string(),
                reason: source.to_string(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bad_request_status_code() {
        let error = ApiError::BadRequest {
            message: "Invalid input".to_string(),
        };
        let response = error.into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    /// A CHECK violation reaches the client as **400**, not 500 (PR-13).
    ///
    /// Migration 070 asked for this in its own comment — it raises
    /// `ERRCODE = '23514'` "so the API/MCP layer can map it to a 4xx instead of
    /// surfacing a bare 500" — and before PR-13 nothing did the mapping:
    /// `From<sqlx::Error> for DbError` classified only 23505 and 23503, so
    /// 23514 became `QueryFailed` → `ApiError::DatabaseError` → 500.
    ///
    /// `#[cfg(feature = "db")]`, because `DbError` is only nameable when
    /// `epigraph-db` is compiled in. Without the gate this test breaks
    /// `cargo check -p epigraph-api --no-default-features`, which
    /// `--workspace --all-targets` never exercises.
    ///
    /// The constraint NAME must survive into the message: it is the only thing
    /// that tells a caller which of several CHECKs it tripped.
    #[cfg(feature = "db")]
    #[test]
    fn a_check_violation_is_a_client_error_carrying_its_constraint_name() {
        let api = ApiError::from(DbError::CheckViolation {
            constraint: "edges_co_owner_shape".to_string(),
            message: "new row for relation \"edges\" violates check constraint".to_string(),
        });
        match &api {
            ApiError::BadRequest { message } => {
                assert!(
                    message.contains("edges_co_owner_shape"),
                    "the constraint name must reach the caller: {message}"
                );
                // And the driver's message must NOT. It is server state — for
                // migration 071's 23514 it names a group and its membership —
                // so it goes to `tracing::warn!` and not to the HTTP body. The
                // `DbError` `Display` still carries it, which is what
                // `epigraph-mcp`'s operator-facing surface renders.
                assert!(
                    !message.contains("violates check constraint"),
                    "the driver message must stay server-side: {message}"
                );
            }
            other => panic!("23514 must not be a DatabaseError: {other:?}"),
        }
        assert_eq!(api.into_response().status(), StatusCode::BAD_REQUEST);
    }

    /// A 23514 that opens with a reviewed caller code answers its own message.
    #[cfg(feature = "db")]
    #[test]
    fn a_check_violation_with_a_listed_code_answers_its_message() {
        for code in ["TEN07", "TEN09", "TEN10", "TEN12"] {
            let text = format!("{code}: epigraph tenancy: the edge names a third group");
            let api = ApiError::from(DbError::CheckViolation {
                constraint: "<unnamed>".to_string(),
                message: text.clone(),
            });
            assert!(
                matches!(&api, ApiError::BadRequest { message } if *message == text),
                "{api:?}"
            );
        }
    }

    /// A duplicate key (backlog 9122935f) is the 400 it always was, with the
    /// same body: the unique constraint's name `DuplicateKey` now carries is
    /// in the server log, never in the body.
    #[cfg(feature = "db")]
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn a_duplicate_key_logs_its_constraint_and_keeps_it_out_of_the_body() {
        const CONSTRAINT: &str = "workflows_content_hash_owner_key";
        let (status, body) = rendered(ApiError::from(DbError::DuplicateKey {
            entity: "Workflow".to_string(),
            constraint: Some(CONSTRAINT.to_string()),
        }))
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.contains("Workflow already exists"), "{body}");
        assert!(
            !body.contains(CONSTRAINT),
            "the constraint name stays in the log: {body}"
        );
        logs_assert(|lines: &[&str]| {
            lines
                .iter()
                .any(|l| l.contains("duplicate key") && l.contains(CONSTRAINT))
                .then_some(())
                .ok_or_else(|| "no warn line names the duplicate's constraint".to_string())
        });
    }

    /// A repo-authored refusal (`DbError::Refused`, backlog e0f0cb68) is
    /// answered by its kind (operator ruling R-55): input 400, authority 403,
    /// state 409, each with the refusal's own words in the body (the repo
    /// layer authored them for the caller; MCP sends them as written too),
    /// and each still logged. Before R-55 every kind was the redacted 500.
    #[cfg(feature = "db")]
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn a_repo_refusal_is_answered_by_its_kind_with_its_words() {
        use epigraph_db::RefusalKind;
        const ID: &str = "00000000-0000-0000-0000-00000000e0f0";
        let cases = [
            (
                RefusalKind::Input,
                StatusCode::BAD_REQUEST,
                "consolidate: duplicate source ids",
            ),
            (
                RefusalKind::Authority,
                StatusCode::FORBIDDEN,
                "FA07: canonical 00000000-0000-0000-0000-00000000e0f0 (which this session cannot write) has no binding",
            ),
            (
                RefusalKind::State,
                StatusCode::CONFLICT,
                "consolidate: source 00000000-0000-0000-0000-00000000e0f0 is not current",
            ),
        ];
        for (kind, want, message) in cases {
            let (status, body) = rendered(ApiError::from(DbError::Refused {
                kind,
                message: message.to_string(),
            }))
            .await;
            assert_eq!(status, want, "{kind:?}: {body}");
            assert!(
                body.contains(message),
                "{kind:?}: the refusal's words reach the caller: {body}"
            );
            assert!(
                !body.contains("database error occurred"),
                "{kind:?}: not the redacted database-error body: {body}"
            );
        }
        logs_assert(|lines: &[&str]| {
            lines
                .iter()
                .any(|l| l.contains("the repository refused the request") && l.contains(ID))
                .then_some(())
                .ok_or_else(|| "no refusal warn line carries the refusal's text".to_string())
        });
    }

    /// A 409 for a lost lock conflict carries a code and `retryable`, for both
    /// sentences that say nothing was changed; any other 409 carries neither.
    #[tokio::test]
    async fn only_a_lost_lock_conflict_carries_the_retry_code() {
        use epigraph_core::lock_conflict::{DEADLOCK_RETRY, LOCK_CONFLICT_RETRY};
        for (reason, code) in [
            (LOCK_CONFLICT_RETRY, true),
            (DEADLOCK_RETRY, true),
            ("the claim is not current", false),
        ] {
            let (status, body) = rendered(ApiError::Conflict {
                reason: reason.to_string(),
            })
            .await;
            assert_eq!(status, StatusCode::CONFLICT, "{body}");
            let body: serde_json::Value = serde_json::from_str(&body).expect("a JSON body");
            assert_eq!(body["error"], "Conflict");
            let want = if code {
                serde_json::json!({
                    "reason": reason, "code": "lock_conflict", "retryable": true
                })
            } else {
                serde_json::json!({ "reason": reason })
            };
            assert_eq!(body["details"], want);
        }
    }

    /// The 409 of an in-place edit of a sealed claim carries its code, and no
    /// `retryable`: the same call is refused until the claim is unsealed.
    #[cfg(feature = "db")]
    #[tokio::test]
    async fn a_refused_edit_of_a_sealed_claim_carries_its_code() {
        let reason = "claim_sealed: claim x is sealed";
        let (status, body) = rendered(
            epigraph_db::DbError::Refused {
                kind: epigraph_db::RefusalKind::State,
                message: reason.to_string(),
            }
            .into(),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        let body: serde_json::Value = serde_json::from_str(&body).expect("a JSON body");
        assert_eq!(
            body["details"],
            serde_json::json!({ "reason": reason, "code": "claim_sealed" })
        );
    }

    /// A maintenance lease refused for want of a maintenance pool (backlog
    /// e27ad9b6) is a server fault: a 500 with a fixed body that names no
    /// maintenance reason, and an error line on the `tenancy.maintenance`
    /// target that does, so an operator can find the unwired path.
    #[cfg(feature = "db")]
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn a_missing_maintenance_pool_is_a_logged_500_naming_no_reason() {
        let (status, body) = rendered(ApiError::from(DbError::MaintenancePoolNotAttached {
            reason: "belief_recomputation",
        }))
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert!(
            body.contains("holds no maintenance connection"),
            "the fixed body reaches the caller: {body}"
        );
        assert!(
            !body.contains("belief_recomputation"),
            "the maintenance reason stays in the log: {body}"
        );
        logs_assert(|lines: &[&str]| {
            lines
                .iter()
                .any(|l| {
                    l.contains("ERROR")
                        && l.contains("tenancy.maintenance")
                        && l.contains("maintenance connection refused")
                        && l.contains("belief_recomputation")
                })
                .then_some(())
                .ok_or_else(|| "no error line names the refused maintenance reason".to_string())
        });
    }

    /// Migration 122's OPL01 is a DENIAL (403), not a server fault, and its
    /// body carries the stable code and the fix; the database's text (which
    /// names the agent) stays in the log.
    #[cfg(feature = "db")]
    #[test]
    fn an_unbound_author_is_forbidden_with_the_code_and_the_fix() {
        let api = ApiError::from(DbError::OperatorLinkRequired {
            message: "OPL01: agent 00000000-0000-0000-0000-00000000abcd is not bound".to_string(),
        });
        match &api {
            ApiError::Forbidden { reason } => {
                assert!(reason.contains("OPL01"), "the code: {reason}");
                assert!(
                    reason.contains("epigraph-operator link"),
                    "the fix: {reason}"
                );
                assert!(
                    !reason.contains("00000000-0000-0000-0000-00000000abcd"),
                    "the database text must stay server-side: {reason}"
                );
            }
            other => panic!("OPL01 must be Forbidden: {other:?}"),
        }
        assert_eq!(api.into_response().status(), StatusCode::FORBIDDEN);

        let scope = ApiError::from(DbError::OperatorScopeRefused {
            message: "OPL02: agent a is linked to operator o ... group g".to_string(),
        });
        match &scope {
            ApiError::Forbidden { reason } => assert!(reason.starts_with("OPL02"), "{reason}"),
            other => panic!("OPL02 must be Forbidden: {other:?}"),
        }
    }

    /// Migration 166's ROL01 is a DENIAL (403) carrying its code; the
    /// database's text (agent and role) stays in the log. Mutation caught: the
    /// arm removed (it falls to the fault arm).
    #[cfg(feature = "db")]
    #[test]
    fn a_role_agent_without_its_holder_is_forbidden_with_the_code() {
        let api = ApiError::from(DbError::RoleHolderRequired {
            message: "ROL01: agent 00000000-0000-0000-0000-00000000abcd is attached to role r"
                .to_string(),
        });
        match &api {
            ApiError::Forbidden { reason } => {
                assert!(reason.starts_with("ROL01"), "the code: {reason}");
                assert!(
                    !reason.contains("00000000-0000-0000-0000-00000000abcd"),
                    "the database text must stay server-side: {reason}"
                );
            }
            other => panic!("ROL01 must be Forbidden: {other:?}"),
        }
        assert_eq!(api.into_response().status(), StatusCode::FORBIDDEN);
    }

    /// Migration 370's AGS01 (an armed agent outside its declared write
    /// scopes), raised as 42501 from a trigger on any write path, is a 403
    /// carrying the database's coded text; a plain 42501 (a privilege
    /// refusal) is not taken by that arm. Mutation caught: the arm removed
    /// (AGS01 falls to the redacted 500).
    #[cfg(feature = "db")]
    #[test]
    fn an_agent_outside_its_declared_scopes_is_forbidden_with_the_code() {
        #[derive(Debug)]
        struct FakeDbError(&'static str);
        impl std::fmt::Display for FakeDbError {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.0)
            }
        }
        impl std::error::Error for FakeDbError {}
        impl sqlx::error::DatabaseError for FakeDbError {
            fn message(&self) -> &str {
                self.0
            }
            fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
                Some(std::borrow::Cow::Borrowed("42501"))
            }
            fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
                self
            }
            fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
                self
            }
            fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
                self
            }
            fn kind(&self) -> sqlx::error::ErrorKind {
                sqlx::error::ErrorKind::Other
            }
        }
        let refused = |m: &'static str| DbError::QueryFailed {
            source: sqlx::Error::Database(Box::new(FakeDbError(m))),
        };
        let text = "AGS01: agent a holds no live declared evidence_write scope in group g; \
                    an agent writes only where its declared scopes admit it; nothing was written";
        let api = ApiError::from(refused(text));
        match &api {
            ApiError::Forbidden { reason } => assert_eq!(reason, text),
            other => panic!("AGS01 must be Forbidden: {other:?}"),
        }
        assert_eq!(api.into_response().status(), StatusCode::FORBIDDEN);
        let plain = ApiError::from(refused("permission denied for function f"));
        assert!(
            !matches!(&plain, ApiError::Forbidden { reason } if reason.contains("permission")),
            "a plain privilege refusal keeps its redacted answer: {plain:?}"
        );
    }

    /// An elevated request asking to write is a 403 denial naming the remedy,
    /// not a 500. Mutation caught: the arm removed (it falls to the fault arm).
    #[cfg(feature = "db")]
    #[test]
    fn an_elevated_write_is_a_403_denial() {
        let api = ApiError::from(DbError::ElevatedReadOnly);
        match &api {
            ApiError::Forbidden { reason } => {
                assert!(reason.contains("ELEVATED READ-ONLY"), "{reason}");
                assert!(reason.contains("end the elevation"), "{reason}");
            }
            other => panic!("an elevated write must be Forbidden: {other:?}"),
        }
        assert_eq!(api.into_response().status(), StatusCode::FORBIDDEN);
        assert!(
            DbError::ElevatedReadOnly.is_write_authority_refusal(),
            "every write surface maps this set to a denial"
        );
    }

    #[test]
    fn test_not_found_status_code() {
        let error = ApiError::NotFound {
            entity: "Claim".to_string(),
            id: "123".to_string(),
        };
        let response = error.into_response();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn test_unauthorized_status_code() {
        let error = ApiError::Unauthorized {
            reason: "Invalid token".to_string(),
        };
        let response = error.into_response();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn test_invalid_signature_status_code() {
        let error = ApiError::InvalidSignature;
        let response = error.into_response();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn test_internal_error_status_code() {
        let error = ApiError::InternalError {
            message: "Database connection failed".to_string(),
        };
        let response = error.into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn test_validation_error_status_code() {
        let error = ApiError::ValidationError {
            field: "truth_value".to_string(),
            reason: "Must be between 0 and 1".to_string(),
        };
        let response = error.into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_forbidden_status_code() {
        let error = ApiError::Forbidden {
            reason: "Admin role required".to_string(),
        };
        let response = error.into_response();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn test_database_error_does_not_leak_details() {
        let error = ApiError::DatabaseError {
            message: "A database error occurred".to_string(),
        };
        let response = error.into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// The status and the whole body of `error`'s response, body as text.
    async fn rendered(error: ApiError) -> (StatusCode, String) {
        use http_body_util::BodyExt;
        let response = error.into_response();
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("an in-memory body")
            .to_bytes();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    /// A route builds `InternalError` / `DatabaseError` with the driver's
    /// error interpolated (`format!("...: {e}")`, `e.to_string()`): hundreds
    /// of sites under `routes/` (`docs/tenancy/progress.json`,
    /// F-route-error-text-remainder). The response must not carry that text,
    /// in either the top-level `message` or `details`, whatever the
    /// constructor put in the variant.
    #[tokio::test]
    async fn internal_error_body_never_carries_the_constructed_message() {
        let driver = "relation \"claims\" does not exist";
        for error in [
            ApiError::InternalError {
                message: format!("query failed: {driver}"),
            },
            ApiError::DatabaseError {
                message: format!("Failed to look up existing challenge: {driver}"),
            },
        ] {
            let kind = if matches!(error, ApiError::InternalError { .. }) {
                "InternalError"
            } else {
                "DatabaseError"
            };
            let (status, body) = rendered(error).await;
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
            for leaked in [
                "relation",
                "claims",
                "does not exist",
                "query failed",
                "look up",
            ] {
                assert!(
                    !body.contains(leaked),
                    "{kind}: the 500 body carries the constructed message ({leaked:?}): {body}"
                );
            }
            // The machine key is unchanged: a client still learns WHICH kind
            // of server fault it hit, only not the driver's words.
            let v: serde_json::Value = serde_json::from_str(&body).expect("a JSON body");
            assert_eq!(v["error"], kind, "{body}");
            assert!(
                v["message"].as_str().is_some_and(|m| !m.is_empty()),
                "{kind}: the body still says something: {body}"
            );
        }
    }

    /// `caller_message` is the text a per-item result in a 200 may carry
    /// (backlog f9acb220), so it must be what the rendered body's top-level
    /// `message` says, for a redacted variant and a designed one alike, and
    /// never the server-side detail a redacted variant was built with.
    #[tokio::test]
    async fn caller_message_is_the_rendered_message_and_withholds_the_detail() {
        let canary = "relation canary_7f3a_internal does not exist";
        for error in [
            ApiError::InternalError {
                message: format!("query failed: {canary}"),
            },
            ApiError::DatabaseError {
                message: format!("Failed to commit transaction: {canary}"),
            },
            ApiError::BadRequest {
                message: "content must not be empty".to_string(),
            },
            ApiError::Forbidden {
                reason: "no write authority".to_string(),
            },
        ] {
            let said = error.caller_message();
            let redacted = matches!(
                error,
                ApiError::InternalError { .. } | ApiError::DatabaseError { .. }
            );
            let (_status, body) = rendered(error).await;
            let v: serde_json::Value = serde_json::from_str(&body).expect("a JSON body");
            assert_eq!(
                v["message"].as_str(),
                Some(said.as_str()),
                "caller_message drifted from the rendered message: {body}"
            );
            if redacted {
                assert!(
                    !said.contains("canary_7f3a"),
                    "caller_message carries the server-side detail: {said}"
                );
            }
        }
    }

    /// The designed-text variant is NOT redacted: its `&'static str` is the
    /// whole point of it (an operator remedy, a fail-closed notice), and the
    /// error key is the same `InternalError` contract.
    #[tokio::test]
    async fn internal_error_static_body_carries_its_literal() {
        let (status, body) = rendered(ApiError::InternalErrorStatic {
            message: "ELEVATED ACCESS NOT RECORDED: the response is withheld",
        })
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).expect("a JSON body");
        assert_eq!(v["error"], "InternalError", "{body}");
        assert_eq!(
            v["details"]["message"], "ELEVATED ACCESS NOT RECORDED: the response is withheld",
            "{body}"
        );
        assert!(
            v["message"]
                .as_str()
                .is_some_and(|m| m.contains("ELEVATED ACCESS NOT RECORDED")),
            "{body}"
        );
    }

    // ---- RFC 6750 / RFC 9728 challenge -----------------------------------
    //
    // These assert on the `error="invalid_token"` parameter only, never on
    // `resource_metadata=`. RESOURCE_METADATA_URL is a process-global OnceLock:
    // whether it is set depends on whether some *other* test in this same
    // binary happened to set it first, which would make any assertion about the
    // URL order-dependent. The URL's own formatting is covered by
    // `challenge_header_shapes` below, which calls the pure function directly.

    fn challenge_of(error: ApiError) -> String {
        let response = error.into_response();
        response
            .headers()
            .get(WWW_AUTHENTICATE)
            .unwrap_or_else(|| panic!("401 response carries no WWW-Authenticate header"))
            .to_str()
            .expect("challenge is ASCII")
            .to_string()
    }

    #[test]
    fn unauthorized_carries_the_bearer_challenge() {
        let challenge = challenge_of(ApiError::Unauthorized {
            reason: "no credential".to_string(),
        });
        assert!(challenge.starts_with("Bearer "), "got: {challenge}");
        assert!(
            challenge.contains(r#"error="invalid_token""#),
            "got: {challenge}"
        );
    }

    #[test]
    fn invalid_signature_carries_the_bearer_challenge() {
        let challenge = challenge_of(ApiError::InvalidSignature);
        assert!(
            challenge.contains(r#"error="invalid_token""#),
            "got: {challenge}"
        );
    }

    #[test]
    fn signature_error_carries_the_bearer_challenge() {
        let challenge = challenge_of(ApiError::SignatureError {
            reason: "malformed".to_string(),
        });
        assert!(
            challenge.contains(r#"error="invalid_token""#),
            "got: {challenge}"
        );
    }

    /// `ApiError::Refused` renders the route's designed body exactly: its own
    /// error key, its message VERBATIM (no `Display` prefix), its details
    /// (omitted when `None`), and the status its `RefusalStatus` names. The
    /// packet route's clients read these fields (`details.field`, the
    /// `SignatureError` message, the `DuplicateNotCurrent` key), so the whole
    /// body is pinned, not a substring of it (backlog 23db186a).
    #[tokio::test]
    async fn refused_renders_the_designed_body_verbatim() {
        let (status, body) = rendered(ApiError::refused_with(
            RefusalStatus::BadRequest,
            "ValidationError",
            "Claim content cannot be empty or whitespace",
            serde_json::json!({ "field": "claim.content" }),
        ))
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let body: serde_json::Value = serde_json::from_str(&body).expect("json");
        assert_eq!(
            body,
            serde_json::json!({
                "error": "ValidationError",
                "message": "Claim content cannot be empty or whitespace",
                "details": { "field": "claim.content" },
            })
        );

        let (status, body) = rendered(ApiError::refused(
            RefusalStatus::Conflict,
            "DuplicateNotCurrent",
            "the existing claim is not current",
        ))
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        let body: serde_json::Value = serde_json::from_str(&body).expect("json");
        assert_eq!(
            body,
            serde_json::json!({
                "error": "DuplicateNotCurrent",
                "message": "the existing claim is not current",
            }),
            "no details key when None"
        );

        for (s, want) in [
            (RefusalStatus::BadRequest, StatusCode::BAD_REQUEST),
            (RefusalStatus::Unauthorized, StatusCode::UNAUTHORIZED),
            (RefusalStatus::Forbidden, StatusCode::FORBIDDEN),
            (RefusalStatus::Conflict, StatusCode::CONFLICT),
            (
                RefusalStatus::UnprocessableEntity,
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
        ] {
            assert_eq!(s.status_code(), want);
            assert!(want.is_client_error(), "a Refused is never a server fault");
        }
    }

    /// A `Refused` 401 is a PAYLOAD-signature refusal after the bearer
    /// credential was accepted: no `WWW-Authenticate`, unlike every bearer
    /// 401 (`Unauthorized`, `InvalidSignature`, `SignatureError`).
    #[test]
    fn a_refused_401_carries_no_bearer_challenge() {
        let response = ApiError::refused_with(
            RefusalStatus::Unauthorized,
            "SignatureError",
            "Signature verification failed",
            serde_json::json!({ "field": "signature" }),
        )
        .into_response();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(
            response.headers().get(WWW_AUTHENTICATE).is_none(),
            "a payload-signature 401 must not tell the client to re-mint its token"
        );
    }

    /// `caller_message` (what batch routes copy into a 200 body) is the
    /// rendered top-level `message`, verbatim, for a `Refused`.
    #[test]
    fn refused_caller_message_is_the_message_verbatim() {
        let e = ApiError::refused(
            RefusalStatus::Forbidden,
            "Forbidden",
            "OPL02: nothing was written.",
        );
        assert_eq!(e.caller_message(), "OPL02: nothing was written.");
    }

    #[test]
    fn non_401_errors_carry_no_challenge() {
        // A 403 in particular: the credential was accepted and the answer is
        // still no. Challenging there tells the client to retry an
        // authentication that already worked.
        for error in [
            ApiError::Forbidden {
                reason: "scope".to_string(),
            },
            ApiError::NotFound {
                entity: "Claim".to_string(),
                id: "x".to_string(),
            },
            ApiError::BadRequest {
                message: "nope".to_string(),
            },
        ] {
            let rendered = format!("{error}");
            let response = error.into_response();
            assert!(
                response.headers().get(WWW_AUTHENTICATE).is_none(),
                "unexpected challenge on non-401: {rendered}"
            );
        }
    }

    #[test]
    fn challenge_header_shapes() {
        let with_url = challenge_header(Some("https://api.example/.well-known/x"), INVALID_TOKEN)
            .expect("valid url builds a header");
        assert_eq!(
            with_url.to_str().unwrap(),
            r#"Bearer resource_metadata="https://api.example/.well-known/x", error="invalid_token""#
        );

        let without_url = challenge_header(None, INVALID_TOKEN).expect("bare form is always valid");
        assert_eq!(
            without_url.to_str().unwrap(),
            r#"Bearer error="invalid_token""#
        );
    }

    #[test]
    fn validate_resource_metadata_url_rejects_unheaderable_values() {
        assert!(validate_resource_metadata_url("https://api.example/.well-known/x").is_ok());
        assert!(validate_resource_metadata_url("http://127.0.0.1:8080/.well-known/x").is_ok());
        // A newline would let an operator inject a second header.
        assert!(validate_resource_metadata_url("https://api.example/\r\nX-Evil: 1").is_err());
        assert!(validate_resource_metadata_url("https://api.example/\u{7f}").is_err());
    }

    /// The cases `HeaderValue::from_str` alone lets through. Each of these
    /// booted successfully before the explicit checks were added, and each
    /// produced a challenge a client cannot use.
    #[test]
    fn validate_resource_metadata_url_rejects_what_headervalue_accepts() {
        // Every byte >= 0x80 satisfies HeaderValue's predicate, so an IDN host
        // built a header that `.to_str()` cannot decode.
        assert!(
            validate_resource_metadata_url("https://exämple.test/.well-known/x").is_err(),
            "non-ASCII must be refused at boot, not turned into an undecodable header"
        );
        // Set-but-empty produced `Bearer resource_metadata="", error="..."`.
        assert!(validate_resource_metadata_url("").is_err());
        // TAB is a legal header byte and an illegal URL character.
        assert!(validate_resource_metadata_url("https://api.example/\tx").is_err());
        // Scheme-less and relative values are unfetchable by the client that
        // reads them out of the challenge.
        assert!(validate_resource_metadata_url("api.example/.well-known/x").is_err());
        assert!(validate_resource_metadata_url("/.well-known/x").is_err());
        assert!(validate_resource_metadata_url("ftp://api.example/x").is_err());
    }

    /// Each rule's refusal, byte for byte, naming this server's knob. The
    /// rules are `epigraph_auth::resource_metadata`'s, shared with the MCP
    /// server; the words are this server's.
    #[test]
    fn validate_resource_metadata_url_names_each_rule_in_its_own_words() {
        for (url, want) in [
            (
                "",
                "EPIGRAPH_RESOURCE_METADATA_URL is set but empty; unset it to fall back to \
                 EPIGRAPH_PUBLIC_BASE_URL, or give it a URL"
                    .to_string(),
            ),
            (
                "https://exämple.test/x",
                "EPIGRAPH_RESOURCE_METADATA_URL contains non-ASCII bytes \
                 (\"https://exämple.test/x\"). HeaderValue accepts them but the resulting \
                 WWW-Authenticate value is not decodable as a str and strict clients reject \
                 it; percent-encode the host and path (IDNA/punycode for the host)"
                    .to_string(),
            ),
            (
                "https://api.example/\tx",
                "EPIGRAPH_RESOURCE_METADATA_URL contains a TAB, which is a legal header byte \
                 but not a legal URL character"
                    .to_string(),
            ),
            (
                "api.example/x",
                "EPIGRAPH_RESOURCE_METADATA_URL must be an absolute http(s) URL; got \
                 \"api.example/x\". A client reads it out of the challenge and fetches it \
                 directly, so a relative or scheme-less value is unfetchable"
                    .to_string(),
            ),
            (
                "https://api.example/\r\nX-Evil: 1",
                "EPIGRAPH_RESOURCE_METADATA_URL is not a valid HTTP header value (control \
                 characters, or an embedded CR/LF?)"
                    .to_string(),
            ),
        ] {
            assert_eq!(validate_resource_metadata_url(url), Err(want), "{url:?}");
        }
    }
}
