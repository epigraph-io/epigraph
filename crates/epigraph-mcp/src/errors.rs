#![allow(clippy::wildcard_imports)]

use std::borrow::Cow;

use rmcp::model::*;

pub type McpError = ErrorData;

/// What kind of failure a tool error reports (backlog 63e7fa8d), carried in
/// its `data` as `{"kind": "<kind>", "code": <refusal code or null>}`. A lost
/// lock conflict has the code `lock_conflict` and `"retryable": true` beside it
/// ([`error_data`]).
///
/// The JSON-RPC code alone cannot say it: this crate answers a denial of
/// authority and a routing failure both as `INVALID_REQUEST`, and a missing
/// row as `INVALID_PARAMS` ("claim <id> not found"), so a client used to parse
/// the message's prefix. The kind is additive: every error keeps its code and
/// its message.
///
/// Set by the helpers in this module ([`invalid_params`], [`denied`],
/// [`refused`], [`mcp_error`], the `internal_error*` family) and, for an error
/// built anywhere else (rmcp's own constructors, a tool's designed `data`
/// body), by [`with_kind`] in the dispatcher. It is derived only from what the
/// caller already reads (the code and the message), or, for a refusal the
/// codebase authored, from the refusal's own class (the one the HTTP layer
/// already answers as 400 / 403 / 409), so a row the caller cannot see and a
/// row that does not exist get the same kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum McpErrorKind {
    /// The caller may not do this: a missing or insufficient credential, a
    /// denied write, an elevated request asked to write.
    Forbidden,
    /// The named thing does not exist, or this caller cannot see it (the two
    /// are never told apart).
    NotFound,
    /// The request is well formed and permitted, but the target's current
    /// state does not admit it (already superseded, held by a row the caller
    /// cannot read).
    Conflict,
    /// The request itself is malformed or out of bounds.
    Invalid,
    /// A dependency (a federated extension) could not be reached, so the call
    /// was not run; the same call may succeed later. A call that was sent
    /// but not answered in time is `internal`: it may have run, so a retry
    /// is not safe to make blindly.
    Unavailable,
    /// A server fault.
    Internal,
}

impl McpErrorKind {
    /// The wire name, as `data.kind` carries it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Forbidden => "forbidden",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::Invalid => "invalid",
            Self::Unavailable => "unavailable",
            Self::Internal => "internal",
        }
    }

    /// The kind of an error that does not name one, from its JSON-RPC code and
    /// its message: the one place the crate's message conventions are read.
    ///
    /// * `INTERNAL_ERROR` is `internal`, whatever the text.
    /// * A message opening `Forbidden:`, `Unauthorized:` or
    ///   `ELEVATED READ-ONLY` (the dispatcher's gates) is `forbidden`.
    /// * A message saying ` not found` (`claim <id> not found`, the answer
    ///   for a missing row and for one the caller cannot read alike) is
    ///   `not_found`.
    /// * Otherwise `INVALID_PARAMS` and `PARSE_ERROR` are `invalid`,
    ///   `INVALID_REQUEST` (this crate's class for a denial of authority; see
    ///   [`to_service`]) is `forbidden`, `METHOD_NOT_FOUND` and
    ///   `RESOURCE_NOT_FOUND` are `not_found`, and anything else `internal`.
    #[must_use]
    pub fn classify(code: ErrorCode, message: &str) -> Self {
        if code == ErrorCode::INTERNAL_ERROR {
            return Self::Internal;
        }
        if ["Forbidden:", "Unauthorized:", "ELEVATED READ-ONLY"]
            .iter()
            .any(|p| message.starts_with(p))
        {
            return Self::Forbidden;
        }
        if message.contains(" not found") {
            return Self::NotFound;
        }
        if code == ErrorCode::INVALID_PARAMS || code == ErrorCode::PARSE_ERROR {
            Self::Invalid
        } else if code == ErrorCode::INVALID_REQUEST {
            Self::Forbidden
        } else if code == ErrorCode::METHOD_NOT_FOUND || code == ErrorCode::RESOURCE_NOT_FOUND {
            Self::NotFound
        } else {
            Self::Internal
        }
    }

    /// The kind of a repository refusal (`DbError::Refused`): `Input` is
    /// `invalid`, `Authority` `forbidden`, `State` `conflict` (the HTTP
    /// layer's 400 / 403 / 409).
    #[must_use]
    pub const fn of_refusal(kind: epigraph_db::errors::RefusalKind) -> Self {
        use epigraph_db::errors::RefusalKind as K;
        match kind {
            K::Input => Self::Invalid,
            K::Authority => Self::Forbidden,
            K::State => Self::Conflict,
        }
    }
}

/// The refusal code `message` opens with (`OPL02` of `"OPL02: ..."`), in the
/// grammar [`coded`] admits, or the `claim_sealed` of a refused in-place edit
/// of a sealed claim, or `None`.
#[must_use]
pub fn refusal_code(message: &str) -> Option<&str> {
    if let Some(code) = epigraph_db::claim_sealed_code(message) {
        return Some(code);
    }
    if !coded(message) {
        return None;
    }
    message.split_once(':').map(|(code, _)| code)
}

/// The `data` an error of `kind` with `message` carries:
/// `{"kind": "<kind>", "code": <refusal code or null>}`. For a write that lost
/// a lock conflict and changed nothing, the code is `lock_conflict` and
/// `"retryable": true` is beside it, as in the REST answer's `details`
/// ([`epigraph_core::lock_conflict::mark`]).
#[must_use]
pub fn error_data(kind: McpErrorKind, message: &str) -> serde_json::Value {
    let mut data = serde_json::Map::new();
    data.insert("kind".into(), kind.as_str().into());
    data.insert("code".into(), refusal_code(message).into());
    epigraph_core::lock_conflict::mark(message, &mut data);
    data.into()
}

/// An error with JSON-RPC `code`, caller-facing `message`, and `data` naming
/// `kind` ([`error_data`]). The constructor every other helper here builds
/// on; a site whose kind is not what [`McpErrorKind::classify`] would read
/// from its code (an ownership denial sent as `INVALID_PARAMS`) uses it
/// directly.
pub fn mcp_error(
    code: ErrorCode,
    kind: McpErrorKind,
    message: impl Into<Cow<'static, str>>,
) -> McpError {
    let message = message.into();
    McpError {
        code,
        data: Some(error_data(kind, &message)),
        message,
    }
}

/// An `INVALID_PARAMS` error: `not_found` when the message reports a missing
/// row, `invalid` otherwise ([`McpErrorKind::classify`]).
pub fn invalid_params(msg: impl Into<String>) -> McpError {
    let msg = msg.into();
    let kind = McpErrorKind::classify(ErrorCode::INVALID_PARAMS, &msg);
    mcp_error(ErrorCode::INVALID_PARAMS, kind, msg)
}

/// A denial of authority: `INVALID_REQUEST`, this crate's class for one
/// ([`to_service`]), with designed text. Its kind is `forbidden` (or
/// `not_found` for a message reporting a missing row).
pub fn denied(msg: impl Into<Cow<'static, str>>) -> McpError {
    let msg = msg.into();
    let kind = McpErrorKind::classify(ErrorCode::INVALID_REQUEST, &msg);
    mcp_error(ErrorCode::INVALID_REQUEST, kind, msg)
}

/// A repository refusal (`DbError::Refused`) sent as `INVALID_REQUEST` with
/// its own text, its kind from its [`RefusalKind`](epigraph_db::errors::RefusalKind)
/// ([`McpErrorKind::of_refusal`]). A site that answers an `Input` refusal as
/// `INVALID_PARAMS` matches that arm first ([`invalid_params`]).
pub fn refused(kind: epigraph_db::errors::RefusalKind, message: impl Into<String>) -> McpError {
    mcp_error(
        ErrorCode::INVALID_REQUEST,
        McpErrorKind::of_refusal(kind),
        message.into(),
    )
}

/// The answer for a write PostgreSQL ended because it and another transaction
/// waited for each other (`DbError::is_deadlock`): nothing was written and the
/// same call can be sent again. `INVALID_REQUEST` with
/// [`epigraph_db::DEADLOCK_RETRY`] and `data: {"error": "deadlock",
/// "retryable": true}`, the shape `challenge_claim`'s tools answer with; it
/// names no row. REST answers 409.
#[must_use]
pub fn deadlock_retry() -> McpError {
    McpError {
        code: ErrorCode::INVALID_REQUEST,
        message: Cow::from(epigraph_db::DEADLOCK_RETRY),
        data: Some(serde_json::json!({
            "error": "deadlock",
            "kind": McpErrorKind::Conflict.as_str(),
            "retryable": true,
        })),
    }
}

/// The text of the refusal of an ingest when as many run as may.
pub const TOO_MANY_WALKS: &str =
    "as many documents are being ingested as this server runs at once; nothing was written, send \
     the same call again later";

/// The text of the refusal of an ingest while another of the same author's runs.
pub const AUTHOR_WALK_RUNNING: &str =
    "a document you sent is still being ingested, and this server runs one at a time for each \
     author; nothing was written, send the same call again later";

/// The answer to an ingest that may not start now, HTTP's 503: the kind is
/// `unavailable`, with `"retryable": true` beside it. Its code is not
/// `lock_conflict`: a client that knows that one sends the call again within
/// seconds, and an ingest takes longer.
#[must_use]
pub fn walk_refused(refused: epigraph_service::ingest_walks::WalkRefused) -> McpError {
    use epigraph_service::ingest_walks::WalkRefused;
    McpError {
        code: ErrorCode::INTERNAL_ERROR,
        message: Cow::from(match refused {
            WalkRefused::AuthorBusy => AUTHOR_WALK_RUNNING,
            WalkRefused::Full => TOO_MANY_WALKS,
        }),
        data: Some(serde_json::json!({
            "kind": McpErrorKind::Unavailable.as_str(),
            "code": null,
            "retryable": true,
        })),
    }
}

/// `e` with its kind in `data` (backlog 63e7fa8d): the dispatcher's last step
/// for every kernel tool error, so an error built outside this module's
/// helpers (rmcp's own constructors, a tool's designed `data` body) still
/// names its kind on the wire.
///
/// * no `data`: [`error_data`] of the [`McpErrorKind::classify`] kind;
/// * an object without `kind`: `kind` added, and `code` when it has none
///   (a body's own `code` is kept);
/// * an object that names its kind, or a non-object `data`: unchanged.
#[must_use]
pub fn with_kind(mut e: McpError) -> McpError {
    let kind = McpErrorKind::classify(e.code, &e.message);
    match e.data.as_mut() {
        None => e.data = Some(error_data(kind, &e.message)),
        Some(serde_json::Value::Object(map)) if !map.contains_key("kind") => {
            map.insert("kind".into(), kind.as_str().into());
            if !map.contains_key("code") {
                map.insert("code".into(), refusal_code(&e.message).into());
            }
        }
        Some(_) => {}
    }
    e
}

/// The prefix of rmcp's answer to tool arguments that do not deserialize.
/// rmcp sends that answer as an `is_error` tool result, not as a JSON-RPC
/// error (`ToolRouter::call`), so it never reaches [`with_kind`].
pub const ARGUMENT_REFUSAL_PREFIX: &str = "failed to deserialize parameters:";

/// A hint for a tool call whose other parameters appear to have been sent
/// INSIDE one of its string arguments (backlog 3883e9e7): a client that lost
/// the parameter boundary sends `{"content": "...\", \"methodology\": ..."}`,
/// and rmcp's accurate "missing field `methodology`" alone reads like a
/// quoting problem.
///
/// `None` unless a parameter `schema` requires is missing from `arguments`
/// (so a call that deserializes pays for no scan) and some string argument
/// holds the quoted JSON key (`"name":`, whitespace allowed before the colon)
/// of a parameter the call did not send. A parameter the call sent beside the
/// string is never named, nor is a name the text merely mentions.
#[must_use]
pub fn embedded_parameters_hint(
    schema: &serde_json::Map<String, serde_json::Value>,
    arguments: Option<&serde_json::Map<String, serde_json::Value>>,
) -> Option<String> {
    let sent = |name: &str| arguments.is_some_and(|a| a.contains_key(name));
    let required_missing = schema
        .get("required")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|req| {
            req.iter()
                .filter_map(serde_json::Value::as_str)
                .any(|name| !sent(name))
        });
    if !required_missing {
        return None;
    }
    let unsent: Vec<&str> = schema
        .get("properties")
        .and_then(serde_json::Value::as_object)?
        .keys()
        .map(String::as_str)
        .filter(|name| !sent(name))
        .collect();
    arguments?.iter().find_map(|(carrier, value)| {
        let text = value.as_str()?;
        let embedded: Vec<String> = unsent
            .iter()
            .filter(|name| holds_json_key(text, name))
            .map(|name| format!("`{name}`"))
            .collect();
        (!embedded.is_empty()).then(|| {
            format!(
                "Hint: the parameters {} appear to be embedded inside `{carrier}` as JSON \
                 text. Send each as its own argument beside `{carrier}`, not inside it.",
                embedded.join(", ")
            )
        })
    })
}

/// Whether `text` holds `"name"` followed (after optional whitespace) by `:`.
fn holds_json_key(text: &str, name: &str) -> bool {
    let quoted = format!("\"{name}\"");
    text.match_indices(&quoted)
        .any(|(at, _)| text[at + quoted.len()..].trim_start().starts_with(':'))
}

/// `result` with `hint` appended to its text when it is rmcp's argument
/// refusal ([`ARGUMENT_REFUSAL_PREFIX`]); any other result is unchanged.
/// rmcp's own text is kept as it was: clients match on its prefix.
pub fn hint_argument_refusal(result: &mut CallToolResult, hint: &str) {
    if result.is_error != Some(true) {
        return;
    }
    if let Some(ContentBlock::Text(text)) = result.content.first_mut() {
        if text.text.starts_with(ARGUMENT_REFUSAL_PREFIX) {
            text.text.push('\n');
            text.text.push_str(hint);
        }
    }
}

/// The caller's `v` for parameter `name` when it is in `[0.0, 1.0]`, else
/// INVALID_PARAMS naming both: a confidence, strength, reliability or truth
/// value the caller sent is refused, never clamped (backlog 41cd11dd). The
/// check is `epigraph_core::validate_unit_interval`, the one the REST routes
/// answer 400 with.
pub fn unit_interval(name: &str, v: f64) -> Result<f64, McpError> {
    epigraph_core::validate_unit_interval(name, v).map_err(|e| invalid_params(e.to_string()))
}

/// The message every redacted [`internal_error`] carries in place of the
/// error it was given.
pub const INTERNAL_ERROR_MESSAGE: &str = epigraph_service::errors::INTERNAL_ERROR_MESSAGE;

// The text of a refusal the codebase authored, and its log line, are the
// service crate's (backlog ac09c8d7), so the operator CLI prints what a tool
// answers without this crate.
pub(crate) use epigraph_service::errors::coded;
use epigraph_service::errors::{
    designed_refusal, log_designed_refusal, write_authority_refusal_text,
};

/// A server fault whose detail stays on the server.
///
/// `e` is logged (`tracing::error!`, target `mcp.internal_error`) and the
/// JSON-RPC message is [`INTERNAL_ERROR_MESSAGE`]: call sites hand this a
/// driver, upstream or provider error (`.map_err(internal_error)`), whose
/// text can name SQL, internal hosts or another tenant's rows, so it never
/// reaches the caller. A site with context to add uses
/// [`internal_error_logged`] instead: `internal_error(format!("ctx: {e}"))`
/// would discard the context too (tests/internal_error_format_ratchet.rs
/// refuses new ones). The MCP
/// twin of the HTTP layer's `ApiError::InternalError` redaction (PR #667).
///
/// One exception: a refusal the codebase itself authored
/// ([`designed_refusal`]) is sent as it was written, because it is the
/// caller's remedy, and logged at `warn` ([`log_designed_refusal`]) the way
/// the HTTP mapper logs it. It is recognised from the error's type, never from the
/// rendered `Display` of `e`, so it only applies where `e` reaches this call
/// unwrapped (`.map_err(internal_error)`): a coded refusal formatted into a
/// `String` first (`internal_error(format!("ctx: {e}"))`) is redacted. It
/// keeps `INTERNAL_ERROR` on the wire, but its `data.kind` is the refusal's
/// class ([`designed_refusal_kind`]), not `internal`: a client keyed on the
/// kind must not retry a refusal that cannot succeed.
///
/// Text the CALLER must read (an operator remedy, "Nothing was written") is
/// [`internal_error_text`], or [`internal_error_logged`] when there is also an
/// error to keep server-side.
pub fn internal_error<E: std::fmt::Display + 'static>(e: E) -> McpError {
    if let Some(text) = designed_refusal(&e) {
        log_designed_refusal(&e, &text);
        // Not a fault, whichever helper the tool answers its errors with: the
        // same call can be sent again.
        if epigraph_core::lock_conflict::is_answer(&text) {
            return refused(epigraph_db::errors::RefusalKind::State, text);
        }
        return mcp_error(ErrorCode::INTERNAL_ERROR, designed_refusal_kind(&e), text);
    }
    tracing::error!(target: "mcp.internal_error", detail = %e, "internal error");
    let lost_a_lock = lock_conflict(&e);
    let error = mcp_error(
        ErrorCode::INTERNAL_ERROR,
        McpErrorKind::Internal,
        INTERNAL_ERROR_MESSAGE,
    );
    if lost_a_lock {
        note_lock_conflict(error)
    } else {
        error
    }
}

/// The key [`internal_error`] and [`internal_error_logged`] leave in `data`
/// when the cause they redact is a lost lock conflict. It is for
/// [`lock_conflict_answer`] only, which takes it off again: no caller sees it.
const LOCK_CONFLICT_NOTE: &str = "lock_conflict";

/// Whether the cause of a fault is a lost lock conflict: by SQLSTATE while the
/// error is still typed, by its text once a step has formatted it.
fn lock_conflict<E: std::fmt::Display + 'static>(e: &E) -> bool {
    let any = e as &dyn std::any::Any;
    if let Some(db) = any.downcast_ref::<epigraph_db::DbError>() {
        return db.is_lock_conflict();
    }
    if let Some(db) = any.downcast_ref::<sqlx::Error>() {
        return epigraph_db::is_lock_conflict(db);
    }
    epigraph_db::names_lock_conflict(&e.to_string())
}

fn note_lock_conflict(mut e: McpError) -> McpError {
    if let Some(serde_json::Value::Object(map)) = e.data.as_mut() {
        map.insert(LOCK_CONFLICT_NOTE.into(), true.into());
    }
    e
}

/// The tools that attach a row to a claim (evidence, a reasoning trace, a
/// challenge, a frame membership or a BBA), or commit or reject one waiting
/// for review, and answer a failed write as their own failure. Each writes
/// everything it answers a failure for on ONE transaction, so a lock conflict
/// that ends the call left nothing behind.
/// (`ingest_document` and `ingest_document_inline` wire belief best-effort
/// after that commit: a failure there never ends the call, and the atoms left
/// without a BBA are counted in the answer's `claims_missing_bba`.)
/// `batch_submit_claims` does so per entry, and answers per entry: a refused
/// entry left nothing, and the entries that landed are reported beside it.
///
/// Not here: a tool whose wiring is best-effort and answers success without it
/// (`ingest_workflow`), one that reads again after its commit and so can fail with
/// its decision made (`decide_match_candidate`: it says so itself, [`undecided`], for
/// the writes before the commit), and [`LINK_TOOLS`].
pub const ATTACH_TOOLS: &[&str] = &[
    "batch_submit_claims",
    "challenge_claim",
    "decide_candidate_claims",
    "decide_candidate_edges",
    "ingest_document",
    "ingest_document_inline",
    "ingest_document_spine",
    "memorize",
    "report_workflow_outcome",
    "resolve_backlog_item",
    "resolve_challenge",
    "submit_claim",
    "submit_ds_evidence",
    "update_with_evidence",
];

/// The tools that write a link, or retire a claim in favour of another or undo that: the
/// database locks the claims, and a workflow, such a write names (migration
/// 544), so an act on one of them can end it. Each answers a failure only for
/// what it does before its one commit. What follows (the cascade of `consolidate_claims`,
/// `mark_duplicate`, `unmark_duplicate` and `supersede_claim`) never ends the call, and a belief that
/// is not wired is said in the answer, not here. An entry of
/// `batch_link_epistemic` in mode `per_edge` is answered in its own row, in the
/// same words.
pub const LINK_TOOLS: &[&str] = &[
    "batch_link_epistemic",
    "consolidate_claims",
    "link_alternative",
    "link_epistemic",
    "link_hierarchical",
    "mark_duplicate",
    "supersede_claim",
    "unmark_duplicate",
];

/// `e`, the failure of the write that decides a match candidate, as the retryable
/// refusal of [`LINK_TOOLS`] when its cause was a lost lock conflict, and as `other`
/// answers it when not. For a write that nothing was committed before.
pub fn undecided(e: epigraph_db::DbError, other: fn(epigraph_db::DbError) -> McpError) -> McpError {
    if e.is_lock_conflict() {
        tracing::warn!(error = %e, "a decision lost a lock conflict");
        return refused(
            epigraph_db::errors::RefusalKind::State,
            epigraph_db::LOCK_CONFLICT_RETRY,
        );
    }
    other(e)
}

/// `e` as `tool` answers it when its cause was a lost lock conflict: the
/// retryable refusal the publish and share tools answer
/// ([`epigraph_db::LOCK_CONFLICT_RETRY`], kind `conflict`, code
/// `lock_conflict`) for one of [`ATTACH_TOOLS`] and [`LINK_TOOLS`], and the fault
/// it is, without the private note, for any other tool. Every other error is
/// returned as it came.
pub fn lock_conflict_answer(tool: &str, mut e: McpError) -> McpError {
    let noted = match e.data.as_mut() {
        Some(serde_json::Value::Object(map)) => map.remove(LOCK_CONFLICT_NOTE).is_some(),
        _ => false,
    };
    if noted && (ATTACH_TOOLS.contains(&tool) || LINK_TOOLS.contains(&tool)) {
        return refused(
            epigraph_db::errors::RefusalKind::State,
            epigraph_db::LOCK_CONFLICT_RETRY,
        );
    }
    e
}

/// Run `fut` under an `error`-level tracing span carrying a fresh correlation
/// id, and name that id on the INTERNAL error it returns.
///
/// Every line `fut` logs carries the span, so the redacted cause an
/// [`internal_error`] logs inside it shares the id with the reply: the
/// caller quotes the id, the operator finds the cause. The span is
/// `error`-level so it is enabled wherever the cause's own `error` line is
/// (a production `RUST_LOG=warn` included).
///
/// An INTERNAL error gets the id appended to its message and set as
/// `data.correlation_id` (`data`, when already an object, keeps its other
/// keys; a non-object `data` is left as it is and only the message names the
/// id). Every other result is returned unchanged: a caller error is the
/// caller's to fix and names its own cause.
pub async fn with_correlation_id<T, F>(operation: &'static str, fut: F) -> Result<T, McpError>
where
    F: std::future::Future<Output = Result<T, McpError>>,
{
    use tracing::Instrument;
    let id = uuid::Uuid::new_v4();
    let span = tracing::error_span!("mcp_call", operation, correlation_id = %id);
    match fut.instrument(span).await {
        Err(mut e) if e.code == ErrorCode::INTERNAL_ERROR => {
            e.message = Cow::from(format!(
                "{} (correlation id {id}: quote it to the operator; the server log records the \
                 cause under it)",
                e.message
            ));
            match e.data.take() {
                None => {
                    e.data = Some(serde_json::json!({ "correlation_id": id.to_string() }));
                }
                Some(serde_json::Value::Object(mut map)) => {
                    map.insert(
                        "correlation_id".to_string(),
                        serde_json::Value::String(id.to_string()),
                    );
                    e.data = Some(serde_json::Value::Object(map));
                }
                Some(other) => e.data = Some(other),
            }
            Err(e)
        }
        other => other,
    }
}

/// The caller's answer when a federated `tools/call` fails (backlog 7ea4bd74).
///
/// `extension` is the configured extension name and `tool` the name the
/// caller used (the gateway's, prefix included).
///
/// - The downstream ANSWERED with a JSON-RPC error: that error is returned
///   unchanged, code and message. It is the extension's own tool error (an
///   invalid-params refusal, say) and the federation spec's "surfaced as a
///   normal MCP tool error"; redacting it left the caller unable to correct
///   the call.
/// - Except an INTERNAL error (`-32603`): a downstream's internal error is
///   where its own driver and provider text lands when it does not redact
///   (the reference extension's `internal_error` formats `e` into the
///   message), and this server keeps that text from every caller
///   ([`internal_error`]). The caller is told which extension failed; the
///   server log has the downstream's code and the message's length
///   ([`internal_error_logged`]), and the message is in the extension's log.
///   The operator ruled redaction over pass-through on 2026-11-16.
/// - The extension could not be reached, or did not answer in time: a designed
///   message naming the extension and what happened, so "the tool is down"
///   is told apart from "the gateway is broken".
/// - Anything else on the session: named as a failed request to that
///   extension.
///
/// The transport detail (the dialled URI, the driver's error text) is
/// deployment topology and stays in the server log, as for
/// [`internal_error`].
pub fn federated_call_error(
    extension: &str,
    tool: &str,
    e: crate::federation::client::FederationError,
) -> McpError {
    use crate::federation::client::FederationError as F;
    // Under this crate's name, which the default filter keeps: some of the
    // messages below send the caller's operator to the server log.
    const TARGET: &str = "epigraph_mcp::federation";
    let (kind, message) = match e {
        F::Downstream(downstream) if downstream.code == ErrorCode::INTERNAL_ERROR => {
            return internal_error_logged(
                format!(
                    "`{tool}` failed with an internal error in extension `{extension}`; the \
                     detail is in the extension's log"
                ),
                format_args!(
                    "`{extension}`, called for `{tool}`: {}",
                    crate::federation::client::described_answer(&downstream)
                ),
            );
        }
        F::Downstream(downstream) => {
            tracing::info!(
                target: TARGET,
                extension,
                tool,
                code = downstream.code.0,
                "federated call refused by the extension"
            );
            return downstream;
        }
        F::CallTimeout { timeout, .. } => {
            tracing::warn!(target: TARGET, extension, tool, ?timeout, "federated call timed out");
            let message = format!(
                "extension `{extension}` did not answer `{tool}` within {}s; the gateway \
                 abandoned the call. It may still have run in the extension, so check before \
                 retrying a write.",
                timeout.as_secs()
            );
            // Not `unavailable`: the call may have run in the extension, and
            // a client keyed on the kind must not retry a write blindly.
            (McpErrorKind::Internal, message)
        }
        ref unreachable @ (F::Timeout(..) | F::Connect { .. }) => {
            tracing::warn!(target: TARGET, extension, tool, detail = %unreachable, "federated call could not reach the extension");
            (
                McpErrorKind::Unavailable,
                format!(
                    "extension `{extension}` is unavailable; `{tool}` was not run. The gateway \
                     re-dials it on a timer and its tools return when it answers."
                ),
            )
        }
        F::Exchange(ref detail) => {
            tracing::warn!(target: TARGET, extension, tool, detail = %detail, "federated call refused: no extension token");
            (
                McpErrorKind::Internal,
                format!(
                    "the gateway could not obtain a token for extension `{extension}` \
                     ({detail}); `{tool}` was not run"
                ),
            )
        }
        F::Request(ref detail) => {
            tracing::error!(target: TARGET, extension, tool, detail = %detail, "federated call failed");
            (
                McpErrorKind::Internal,
                format!(
                    "the request to extension `{extension}` for `{tool}` failed; the detail is \
                     in the server log"
                ),
            )
        }
    };
    mcp_error(ErrorCode::INTERNAL_ERROR, kind, message)
}

/// The kind of a refusal [`designed_refusal`] relays: its class, the one the
/// HTTP layer answers as 400 / 403 / 409 (backlog 63e7fa8d).
///
/// * `DbError::Refused { kind, .. }`: [`McpErrorKind::of_refusal`] of `kind`
///   (`mark_duplicate`'s "canonical ... is not current" is `conflict`);
/// * a classified write-authority refusal (RVK01/RVK02, OPL01/OPL02, ROL01):
///   `forbidden`, as [`db_caller_error`] answers it;
/// * a coded database refusal: the class its registry entry names
///   (`epigraph_db::refusal_codes::Answer::kind`);
/// * anything else (an unregistered code, a code a route answers itself):
///   `internal`, which tells no client the refusal is the caller's to fix.
fn designed_refusal_kind(e: &dyn std::any::Any) -> McpErrorKind {
    use epigraph_db::DbError as D;
    let database = |s: &sqlx::Error| match s {
        sqlx::Error::Database(d) => {
            epigraph_db::refusal_codes::lookup(&**d).and_then(|c| c.answer.kind())
        }
        _ => None,
    };
    let kind = match e.downcast_ref::<D>() {
        Some(D::Refused { kind, .. }) => Some(*kind),
        Some(D::QueryFailed { source }) => database(source),
        // 23514 is the caller's input: HTTP's 400.
        Some(D::CheckViolation { message, .. }) => {
            epigraph_db::caller_refusal_code(message).map(|_| epigraph_db::RefusalKind::Input)
        }
        Some(db) if write_authority_refusal_text(db).is_some() => {
            Some(epigraph_db::RefusalKind::Authority)
        }
        Some(_) => None,
        None => e.downcast_ref::<sqlx::Error>().and_then(database),
    };
    kind.map_or(McpErrorKind::Internal, McpErrorKind::of_refusal)
}

/// A coded write-authority refusal ([`write_authority_refusal_text`]) as the
/// caller's `INVALID_REQUEST`, logged at `warn` with the database's own words
/// (OPL02's human id included, which the reply withholds); `None` for any
/// other error. For a mapper generic over its error (`deprecate_workflow`'s)
/// that cannot hand the error to [`db_caller_error`] by value.
pub(crate) fn write_authority_caller_error(e: &epigraph_db::DbError) -> Option<McpError> {
    let text = write_authority_refusal_text(e)?;
    tracing::warn!(detail = %e, "the database refused the writer's authority");
    Some(mcp_error(
        ErrorCode::INVALID_REQUEST,
        McpErrorKind::Forbidden,
        text,
    ))
}

/// A server fault whose message is DESIGNED, caller-facing text, sent
/// verbatim.
///
/// Never interpolate an error's `Display` (a driver, upstream or provider
/// error) into `message`: that is what [`internal_error`] and
/// [`internal_error_logged`] exist to keep out of a response. Identifiers the
/// caller already holds (its tool name, its agent id) are fine.
pub fn internal_error_text(message: impl Into<String>) -> McpError {
    mcp_error(
        ErrorCode::INTERNAL_ERROR,
        McpErrorKind::Internal,
        message.into(),
    )
}

/// [`internal_error_text`] for a site that also holds the error that caused
/// it: `message` (designed text, no error interpolated) goes to the caller,
/// `cause` to the server log (target `mcp.internal_error`).
pub fn internal_error_logged(
    message: impl Into<String>,
    cause: impl std::fmt::Display,
) -> McpError {
    let message = message.into();
    tracing::error!(
        target: "mcp.internal_error",
        reply = %message,
        detail = %cause,
        "internal error"
    );
    let error = internal_error_text(message);
    if epigraph_db::names_lock_conflict(&cause.to_string()) {
        note_lock_conflict(error)
    } else {
        error
    }
}

/// The explicit refusal for a patch, retract or delete of an edge the caller
/// can READ but may not write (migrations 115/117/120; operator decision D8).
///
/// Caller-error class (`INVALID_REQUEST`): a denial of authority, not a server
/// fault and not something a parameter change fixes. The message names the
/// rule ("owned by another writer", or "an administrative (world-owned) edge;
/// admin-only"), and `data` carries it for machines:
/// `{"error": "not_owner", "rule": "owned_by_another_writer" |
/// "administrative_edge", "edge_id": "<id>"}`. An edge the caller cannot read
/// keeps the not-found answer instead (no existence oracle).
pub fn edge_not_owner(
    refusal: epigraph_db::EdgeRefusal,
    edge_id: uuid::Uuid,
    action: &str,
) -> McpError {
    McpError {
        code: ErrorCode::INVALID_REQUEST,
        message: Cow::from(refusal.message(edge_id, action)),
        data: Some(serde_json::json!({
            "kind": McpErrorKind::Forbidden.as_str(),
            "code": null,
            "error": "not_owner",
            "rule": refusal.rule(),
            "edge_id": edge_id,
            "retryable": false,
        })),
    }
}

/// The explicit refusal for a claim act (`supersede_claim`, `mark_duplicate`)
/// on a claim the caller can READ but may not retire (batch OA1, operator
/// decision D1; the rule is `epigraph_auth::claim_act`).
///
/// `INVALID_REQUEST`, like [`edge_not_owner`]: a denial of authority. `data`
/// carries `{"error": "not_owner", "rule": "not_claim_writer", "claim_id":
/// "<id>", "retryable": false}`, the HTTP route's body keys. A claim the caller
/// cannot read keeps the not-found answer instead (no existence oracle).
pub fn claim_not_writer(claim_id: uuid::Uuid, action: &str) -> McpError {
    McpError {
        code: ErrorCode::INVALID_REQUEST,
        message: Cow::from(epigraph_auth::claim_act::not_claim_writer_message(
            claim_id, action,
        )),
        data: Some(serde_json::json!({
            "kind": McpErrorKind::Forbidden.as_str(),
            "code": null,
            "error": "not_owner",
            "rule": epigraph_auth::claim_act::NOT_CLAIM_WRITER_RULE,
            "claim_id": claim_id,
            "retryable": false,
        })),
    }
}

/// The named refusal of a claim act that needs an ADMIN of the claim's owning
/// group, asked by a caller that is at most a writer there and lacks
/// `claims:admin`: `INVALID_REQUEST` with `{"error": "not_owner", "rule":
/// "not_claim_admin", "claim_id": "<id>", "retryable": false}`. As for
/// [`claim_not_writer`], a claim the caller cannot read keeps the not-found
/// answer instead.
pub fn claim_not_admin(claim_id: uuid::Uuid, action: &str) -> McpError {
    McpError {
        code: ErrorCode::INVALID_REQUEST,
        message: Cow::from(epigraph_auth::claim_act::not_claim_admin_message(
            claim_id, action,
        )),
        data: Some(serde_json::json!({
            "kind": McpErrorKind::Forbidden.as_str(),
            "code": null,
            "error": "not_owner",
            "rule": epigraph_auth::claim_act::NOT_CLAIM_ADMIN_RULE,
            "claim_id": claim_id,
            "retryable": false,
        })),
    }
}

/// `deprecate_workflow`'s refusal of a caller that is no live admin of an
/// owner group a flat deprecation retires (`message` says which: the workflow
/// claim's, or the hierarchical row's sharing its id). The same coded shape as
/// [`claim_not_admin`], in words of its own: that helper's text offers
/// `claims:admin`, which retires no workflow (operator ruling 99bf36ee).
/// `workflow_id` names the workflow the caller does not administer, never one
/// it cannot read.
pub fn flat_workflow_not_admin(workflow_id: uuid::Uuid, message: String) -> McpError {
    McpError {
        code: ErrorCode::INVALID_REQUEST,
        message: Cow::from(message),
        data: Some(serde_json::json!({
            "kind": McpErrorKind::Forbidden.as_str(),
            "code": null,
            "error": "not_owner",
            "rule": epigraph_auth::claim_act::NOT_CLAIM_ADMIN_RULE,
            "claim_id": workflow_id,
            "retryable": false,
        })),
    }
}

/// Parse a caller-supplied UUID: `invalid_params` `invalid UUID: <reason>`
/// for a malformed one. The text is `epigraph_service::errors::parse_uuid`'s,
/// which the service-crate cores and the HTTP twins parse with.
pub fn parse_uuid(s: &str) -> Result<uuid::Uuid, McpError> {
    epigraph_service::errors::parse_uuid(s).map_err(from_service)
}

/// Map a repository error onto the right JSON-RPC code, keeping
/// `DbError::InvalidData` on the CALLER's side of the line.
///
/// `internal_error` is wrong for `InvalidData`: it reports a rejection the
/// caller caused (e.g. a label carrying unexpanded shell syntax, refused by
/// `epigraph_db::reject_unexpanded_labels`) as a server fault, which tells an
/// agent to retry a request that can never succeed. Mirrors the HTTP layer,
/// where `From<DbError> for ApiError` maps `InvalidData` to a 400
/// `ValidationError`, and `map_edge_err` in `crate::tools::edge_mutation`,
/// which does the same for `NotFound`.
///
/// `DbError::MembershipRevoked` (migration 105's refusal to restore a revoked
/// personal-group membership) and its sibling `DbError::PersonalGroupNotOwned`
/// (105's refusal to join a group squatting the agent's personal did_key) are
/// `INVALID_REQUEST`: a denial of authority, not
/// a server fault, and not something the caller can fix by changing a
/// parameter either — the same classification `tools::viewer::request_viewer`
/// uses for a missing principal.
///
/// Every other `DbError` variant stays `INTERNAL_ERROR` — a connection fault or
/// a failed query is not the caller's fault and must not read as one.
pub fn db_caller_error(e: epigraph_db::DbError) -> McpError {
    // Migration 105's RVK01/RVK02, 122's OPL01 (it names only the unbound
    // agent, never a human) and OPL02 (the fixed text: the database's words
    // name the human operator, which stays in the log), and 166's ROL01 (a
    // role's agent without its live holder): one mapping,
    // `write_authority_refusal_text`, which `internal_error` relays too.
    if let Some(denial) = write_authority_caller_error(&e) {
        return denial;
    }
    match e {
        epigraph_db::DbError::InvalidData { reason } => invalid_params(reason),
        // Row security let the caller read the row but not change it
        // (migrations 115/117): the same class of denial.
        e @ epigraph_db::DbError::WriteRefused { .. } => denied(e.to_string()),
        // An elevated request asked to write (elevation plan EL-6).
        e @ epigraph_db::DbError::ElevatedReadOnly => denied(e.to_string()),
        // A supersede-architecture refusal (SPEC section 7.2; migration 194's
        // SR09): the database's coded MESSAGE, reviewed for the caller (row ids
        // are in DETAIL), as a caller error. `internal_error` would send the
        // same text as -32603.
        epigraph_db::DbError::QueryFailed {
            source: sqlx::Error::Database(db),
        } if epigraph_db::supersede_refusal_code(db.message()).is_some() => {
            denied(db.message().to_string())
        }
        // Migration 370's AGS01 (an armed agent outside its declared write
        // scopes): the database's coded text names the caller's own agent,
        // the class and the group, never an operator; a caller error.
        epigraph_db::DbError::QueryFailed {
            source: sqlx::Error::Database(db),
        } if epigraph_db::refusal_codes::lookup(&*db).map(|c| c.code)
            == Some(epigraph_db::refusal_codes::AGENT_SCOPE_REFUSED) =>
        {
            denied(db.message().to_string())
        }
        // Migration 482's LNK01 (a link from a public claim whose owning group
        // the session does not write for): a denial, in the database's own
        // coded words, which name no group.
        e if e.is_source_claim_link_refusal() => match e {
            epigraph_db::DbError::Refused { kind, message } => refused(kind, message),
            other => internal_error(other),
        },
        // WFO08: the caller's payload asks for a plan write the definers do not
        // make; the text names what they take.
        e if e.is_plan_shape_refusal() => invalid_params(e.to_string()),
        // An `alternative_of` or `shifted_to` a pair index refuses: a conflict
        // with what is stored, in the repository's text.
        e if e.is_pair_link_refusal() => match e {
            epigraph_db::DbError::Refused { kind, message } => refused(kind, message),
            other => internal_error(other),
        },
        // A sealed claim is not edited in place (`claim_sealed`): the caller's
        // error, answered as a sealed claim's refused supersession is.
        epigraph_db::DbError::Refused { kind, message }
            if epigraph_db::claim_sealed_code(&message).is_some() =>
        {
            refused(kind, message)
        }
        other => internal_error(other),
    }
}

/// Map an ingest-executor error for the caller: migration 105's two
/// personal-group refusals (`DbError::is_personal_group_refusal`), carried as
/// `IngestExecutorError::Repository`, take [`db_caller_error`]'s
/// `INVALID_REQUEST`, as they do on every other tool, and so do 370's `AGS01`
/// and 482's `LNK01`; `WFO08` (what the plan definers do not write) is its
/// `INVALID_PARAMS`, and an `alternative_of` or `shifted_to` that a pair index
/// refuses an `INVALID_REQUEST` conflict. Everything else stays
/// `INTERNAL_ERROR`, prefixed with `context`.
///
/// The executor reaches the definer through `default_decl_for_author` (the
/// workflow ingest's one undeclared owner, `add_step`'s step claim): for a
/// caller-authored write, the caller's own default declaration (`OPL01` /
/// `OPL02` and migration 105's refusals are all the caller's to act on).
pub fn executor_caller_error(
    context: &str,
    e: epigraph_ingest_executor::IngestExecutorError,
) -> McpError {
    match e {
        epigraph_ingest_executor::IngestExecutorError::Repository(db)
            if db.is_write_authority_refusal()
                || db.is_agent_scope_refusal()
                || db.is_source_claim_link_refusal()
                || db.is_plan_shape_refusal() =>
        {
            db_caller_error(db)
        }
        // A wait for a lock that took too long: retryable, in its own words.
        epigraph_ingest_executor::IngestExecutorError::Repository(db)
            if db.is_lock_conflict_refusal() =>
        {
            internal_error(db)
        }
        epigraph_ingest_executor::IngestExecutorError::Repository(db)
            if db.is_pair_link_refusal() =>
        {
            match db {
                epigraph_db::DbError::Refused { kind, message } => {
                    refused(kind, format!("{context}: {message}"))
                }
                other => internal_error(other),
            }
        }
        // U032: the caller's payload plans a content-less generation. A caller
        // error, so an agent stops retrying (the retry loop minted the stubs).
        e @ epigraph_ingest_executor::IngestExecutorError::EmptyGeneration { .. } => {
            invalid_params(format!("{context}: {e}"))
        }
        // The pre-flight refused blank claim content (a blank thesis, phase,
        // step or operation): the caller's payload error, naming the field.
        e @ epigraph_ingest_executor::IngestExecutorError::InvalidContent { .. } => {
            invalid_params(format!("{context}: {e}"))
        }
        // A step confidence outside [0.0, 1.0], refused by the pre-flight:
        // the caller's payload error, naming the field.
        e @ epigraph_ingest_executor::IngestExecutorError::ConfidenceOutOfRange(_) => {
            invalid_params(format!("{context}: {e}"))
        }
        // Two items with the same text where an edge would join them: the
        // caller's payload error, naming the items.
        e @ epigraph_ingest_executor::IngestExecutorError::RepeatedItem { .. } => {
            invalid_params(format!("{context}: {e}"))
        }
        // A generation-0 payload naming a parent it could never link
        // (backlog 26a436c6): the caller's payload error.
        e @ epigraph_ingest_executor::IngestExecutorError::GenerationZeroNamesParent { .. } => {
            invalid_params(format!("{context}: {e}"))
        }
        // A tenancy refusal (the caller does not write the declared or
        // inherited group, or names no principal): a denial, as OPL02 is.
        e if e.is_declared_tenancy_refusal() => denied(format!("{context}: {e}")),
        // The plan's (canonical_name, generation) is held by a `workflows` row
        // the ingest cannot read (migration 183), or the lineage it writes has
        // generations the caller cannot read (migration 202): a caller
        // conflict, so an agent reads the reason instead of a logged internal
        // error.
        //
        e @ (epigraph_ingest_executor::IngestExecutorError::WorkflowOutsideView { .. }
        | epigraph_ingest_executor::IngestExecutorError::LineageOutsideView { .. }) => mcp_error(
            ErrorCode::INVALID_REQUEST,
            McpErrorKind::Conflict,
            format!("{context}: {e}"),
        ),
        // A walk stopped at an existing row it was not admitted over
        // (`ExistingWorkflowNeedsAuthority`): an entry point checks its
        // authority and retries, so it reaches here only unhandled. Its text
        // names the workflow by name and generation, never by id. A denial.
        e @ epigraph_ingest_executor::IngestExecutorError::ExistingWorkflowNeedsAuthority {
            ..
        } => denied(format!("{context}: {e}")),
        // Migration 148's armed-and-unregistered refusal: its text is the
        // operator's remedy (no driver error in it), so the caller reads it.
        e @ epigraph_ingest_executor::IngestExecutorError::SystemAgentUnregistered { .. } => {
            internal_error_text(format!("{context}: {e}"))
        }
        other => internal_error_logged(format!("{context}: {INTERNAL_ERROR_MESSAGE}"), other),
    }
}

/// How an HTTP twin of a tool answers one of its errors (`epigraph-api`'s
/// `routes::mcp_twins`, backlog fff61b9e). Defined in the service crate
/// (`epigraph_service::errors`), so a front end that is not this server can
/// classify a service error without depending on it; re-exported here for the
/// callers that classify an [`McpError`].
pub use epigraph_service::errors::{HttpClass, ServiceError};

/// The [`ServiceError`] an [`McpError`] is, decided by the JSON-RPC code alone:
/// `INVALID_PARAMS` is [`ServiceError::InvalidParams`], `INVALID_REQUEST` (this
/// codebase's class for a denial of authority: [`edge_not_owner`],
/// [`claim_not_writer`], a missing principal) is [`ServiceError::Denied`], and
/// every other code, `INTERNAL_ERROR` included, is [`ServiceError::Internal`].
/// The message is kept; `data` is not (a service error carries none).
#[must_use]
pub fn to_service(e: &McpError) -> ServiceError {
    let message = e.message.to_string();
    if e.code == ErrorCode::INVALID_PARAMS {
        ServiceError::InvalidParams(message)
    } else if e.code == ErrorCode::INVALID_REQUEST {
        ServiceError::Denied(message)
    } else {
        ServiceError::Internal(message)
    }
}

/// The [`McpError`] a [`ServiceError`] is answered with.
///
/// * [`ServiceError::InvalidParams`], [`ServiceError::Denied`] and
///   [`ServiceError::Internal`] carry designed, caller-facing text (the service
///   crate's contract), sent as written: [`invalid_params`], [`denied`], or
///   [`internal_error_text`]. These three
///   are the inverse of [`to_service`].
/// * [`ServiceError::NoWriteAuthority`]: [`internal_error_text`], the code these
///   refusals had before they were told apart from a fault for HTTP's 403.
/// * [`ServiceError::InternalLogged`]: [`internal_error_logged`], its message
///   to the caller and its cause to the server log.
/// * [`ServiceError::Repository`]: classified from the repository error's type
///   by [`crate::claim_helper::visibility_caller_error`] (a repository refusal
///   keeps its text and class, a row the caller cannot see answers as missing,
///   and everything else takes [`db_caller_error`]).
/// * [`ServiceError::Write`]: [`db_caller_error`], as when the call site
///   mapped the write's error itself.
/// * [`ServiceError::Fault`]: [`internal_error`] on the typed cause, so a coded
///   refusal is forwarded as written and anything else is redacted, exactly
///   as when the call site mapped the error itself. A pair index's refusal
///   of a link is [`db_caller_error`]'s conflict.
///
/// A free function rather than a `From` impl: both types are foreign to this
/// crate (`McpError` is rmcp's `ErrorData`), so the orphan rule allows no impl
/// between them here, and the service crate does not depend on rmcp.
#[must_use]
pub fn from_service(e: ServiceError) -> McpError {
    match e {
        ServiceError::InvalidParams(m) => invalid_params(m),
        ServiceError::Denied(m) => denied(m),
        ServiceError::NoWriteAuthority(m) | ServiceError::Internal(m) => internal_error_text(m),
        ServiceError::InternalLogged { message, cause } => internal_error_logged(message, cause),
        ServiceError::Repository(e) => crate::claim_helper::visibility_caller_error(e),
        ServiceError::Write(e) => db_caller_error(e),
        ServiceError::Fault(epigraph_service::errors::Fault::Db(e)) if e.is_pair_link_refusal() => {
            db_caller_error(e)
        }
        ServiceError::Fault(epigraph_service::errors::Fault::Db(e)) => internal_error(e),
        ServiceError::Fault(epigraph_service::errors::Fault::Sqlx(e)) => internal_error(e),
    }
}

/// The [`HttpClass`] of `e`: the class of the [`ServiceError`] it is
/// ([`to_service`]), so the two surfaces classify a refusal the same way.
#[must_use]
pub fn http_class(e: &McpError) -> HttpClass {
    to_service(e).http_class()
}

#[cfg(test)]
mod tests {
    use super::*;
    use epigraph_service::errors::OPERATOR_SCOPE_REFUSED_TEXT;

    /// The refusal of a lost lock conflict carries a code and `retryable`; any
    /// other conflict carries neither.
    #[test]
    fn only_a_lost_lock_conflict_carries_the_retry_code() {
        let state = |message: &str| {
            with_kind(refused(epigraph_db::errors::RefusalKind::State, message)).data
        };
        for message in [
            epigraph_db::LOCK_CONFLICT_RETRY,
            epigraph_db::DEADLOCK_RETRY,
        ] {
            assert_eq!(
                state(message),
                Some(serde_json::json!({
                    "kind": "conflict", "code": "lock_conflict", "retryable": true
                }))
            );
        }
        assert_eq!(
            state("the claim is not current"),
            Some(serde_json::json!({ "kind": "conflict", "code": null }))
        );
    }

    /// `epigraph_service::errors::caller_text`, what the operator CLI prints
    /// for a failed ingest, is the message [`from_service`] answers, for every
    /// class of service error (backlog ac09c8d7): the CLI took its text from
    /// here until it stopped depending on this crate.
    #[test]
    fn the_service_text_of_an_error_is_the_message_a_tool_answers() {
        use epigraph_db::errors::RefusalKind;
        use epigraph_db::DbError as D;
        use epigraph_service::errors::{caller_text, Fault};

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
            fn code(&self) -> Option<Cow<'_, str>> {
                Some("42501".into())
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
        let database = |m: &'static str| sqlx::Error::Database(Box::new(FakeDbError(m)));
        let raw = |m: &'static str| D::QueryFailed {
            source: database(m),
        };
        let repository = || {
            let refused = |kind| D::Refused {
                kind,
                message: "FA04: canonical c is not public".into(),
            };
            vec![
                refused(RefusalKind::Input),
                refused(RefusalKind::Authority),
                refused(RefusalKind::State),
                D::NotFound {
                    entity: "claim".into(),
                    id: uuid::Uuid::nil(),
                },
                D::InvalidData {
                    reason: "bad label".into(),
                },
                D::WriteRefused {
                    entity: "claim".into(),
                    id: uuid::Uuid::nil(),
                    action: "update".into(),
                },
                D::ElevatedReadOnly,
                D::MembershipRevoked {
                    message: "RVK01: agent a holds only REVOKED memberships".into(),
                },
                D::PersonalGroupNotOwned {
                    message: "RVK02: group g is not agent a's personal group".into(),
                },
                D::OperatorLinkRequired {
                    message: "OPL01: agent b is not bound to a human operator".into(),
                },
                D::RoleHolderRequired {
                    message: "ROL01: agent r is attached to role q".into(),
                },
                D::OperatorScopeRefused {
                    message: "OPL02: ... belongs to human operator h-71c3".into(),
                },
                D::Conflict {
                    reason: "secret state".into(),
                },
                D::CheckViolation {
                    constraint: "chk_secret_7a1".into(),
                    message: "violated".into(),
                },
                D::QueryFailed {
                    source: sqlx::Error::PoolTimedOut,
                },
                raw("SR09: the claim is already superseded"),
                raw("AGS01: agent a is outside its declared write scopes"),
                raw("FA07: a designed database refusal"),
                raw("relation \"secret_7a1\" does not exist"),
            ]
        };
        let samples = || {
            let mut all = vec![
                ServiceError::InvalidParams("bad input".into()),
                ServiceError::Denied("not yours".into()),
                ServiceError::NoWriteAuthority("no live membership".into()),
                ServiceError::Internal("designed fault text".into()),
                ServiceError::InternalLogged {
                    message: "designed".into(),
                    cause: "secret driver text".into(),
                },
                ServiceError::Fault(Fault::Sqlx(sqlx::Error::PoolTimedOut)),
                ServiceError::Fault(Fault::Sqlx(database("FA07: a designed database refusal"))),
                ServiceError::Fault(Fault::Sqlx(database("secret_7a1 is broken"))),
            ];
            all.extend(repository().into_iter().map(ServiceError::Repository));
            all.extend(repository().into_iter().map(ServiceError::Write));
            all.extend(
                repository()
                    .into_iter()
                    .map(|e| ServiceError::Fault(Fault::Db(e))),
            );
            all
        };
        let mut texts = std::collections::BTreeSet::new();
        for (e, again) in samples().into_iter().zip(samples()) {
            let shown = format!("{e:?}");
            let text = caller_text(e);
            assert_eq!(text, from_service(again).message, "{shown}");
            assert!(!text.contains("secret"), "{shown}: {text}");
            assert!(!text.contains("h-71c3"), "{shown}: {text}");
            texts.insert(text);
        }
        assert!(
            texts.contains(INTERNAL_ERROR_MESSAGE)
                && texts.contains(OPERATOR_SCOPE_REFUSED_TEXT)
                && texts.contains("FA07: a designed database refusal"),
            "calibration: the samples reach the redacted, fixed and coded texts: {texts:?}"
        );
    }

    /// The boundaries of the refusal-code grammar (two to five ASCII capitals,
    /// exactly two digits, a colon, at the very start) that `internal_error`
    /// relays a database refusal by and the supersede mapper splits `42501`
    /// on (one predicate since backlog 86a26e69; the mapper had a private
    /// byte-for-byte copy).
    #[test]
    fn coded_admits_exactly_the_code_grammar() {
        for msg in [
            "CX03: the act",
            "OPL01: unbound",
            "ABCDE12: five capitals",
            "AB12:",
        ] {
            assert!(coded(msg), "{msg:?} is coded");
        }
        for msg in [
            "A12: one capital",
            "ABCDEF12: six capitals",
            "FA4: one digit",
            "FA123: three digits",
            "FA04 no colon",
            "FA04",
            " CX03: leading space",
            "cx03: lower case",
            "new row violates row-level security policy for table \"claims\"",
            "permission denied for function epigraph_record_cascade_deferral",
            "",
        ] {
            assert!(!coded(msg), "{msg:?} is not coded");
        }
    }

    /// A caller-caused rejection must be INVALID_PARAMS and must carry the
    /// repo's reason text through, and everything else must stay
    /// INTERNAL_ERROR. Both directions matter: collapsing the second arm into
    /// INVALID_PARAMS would tell an agent a transient DB fault is its fault
    /// and stop it retrying.
    #[test]
    fn invalid_data_is_invalid_params_other_variants_are_internal() {
        let caller = db_caller_error(epigraph_db::DbError::InvalidData {
            reason: "label \"group:$EPICLAW_GROUP_ID\" contains an unexpanded shell variable"
                .to_string(),
        });
        assert_eq!(caller.code, ErrorCode::INVALID_PARAMS);
        assert!(
            caller.message.contains("group:$EPICLAW_GROUP_ID"),
            "the offending value must survive the mapping, got: {}",
            caller.message
        );

        let server = db_caller_error(epigraph_db::DbError::NotFound {
            entity: "Claim".to_string(),
            id: uuid::Uuid::nil(),
        });
        assert_eq!(server.code, ErrorCode::INTERNAL_ERROR);

        let revoked = db_caller_error(epigraph_db::DbError::MembershipRevoked {
            message: "agent a holds only REVOKED membership(s) of its personal group g".to_string(),
        });
        assert_eq!(
            revoked.code,
            ErrorCode::INVALID_REQUEST,
            "a revoked membership is a denial, not a server fault"
        );
        assert!(revoked.message.contains("REVOKED"));

        let squatted = db_caller_error(epigraph_db::DbError::PersonalGroupNotOwned {
            message: "group g carries agent a's personal did_key but is not its personal group"
                .to_string(),
        });
        assert_eq!(
            squatted.code,
            ErrorCode::INVALID_REQUEST,
            "a squatted personal group is a denial, not a server fault"
        );

        let unbound = db_caller_error(epigraph_db::DbError::OperatorLinkRequired {
            message: "OPL01: agent a is not bound to a human operator".to_string(),
        });
        assert_eq!(
            unbound.code,
            ErrorCode::INVALID_REQUEST,
            "an unbound author is a denial, not a server fault"
        );
        assert!(
            unbound.message.contains("OPL01") && unbound.message.contains("epigraph-operator link"),
            "the denial must carry the code and name the fix: {}",
            unbound.message
        );
        let human = "5d1b1f2e-0000-4000-8000-00000000abcd";
        let scope = db_caller_error(epigraph_db::DbError::OperatorScopeRefused {
            message: format!(
                "OPL02: agent a writes a claim attributed to b, which belongs to human \
                 operator {human}"
            ),
        });
        assert_eq!(scope.code, ErrorCode::INVALID_REQUEST);
        assert!(scope.message.starts_with("OPL02"), "{}", scope.message);
        assert!(
            !scope.message.contains(human),
            "the human's id must stay in the log (spec I3): {}",
            scope.message
        );

        let role = db_caller_error(epigraph_db::DbError::RoleHolderRequired {
            message: "ROL01: agent a is attached to role r".to_string(),
        });
        assert_eq!(
            role.code,
            ErrorCode::INVALID_REQUEST,
            "a role's agent without its holder is a denial, not a server fault"
        );
        assert!(role.message.contains("ROL01"), "{}", role.message);

        // An elevated request asking to write (EL-6): a denial, not a fault.
        let elevated = db_caller_error(epigraph_db::DbError::ElevatedReadOnly);
        assert_eq!(elevated.code, ErrorCode::INVALID_REQUEST);
        assert!(
            elevated.message.contains("ELEVATED READ-ONLY"),
            "{}",
            elevated.message
        );
    }

    /// Migration 370's AGS01 (raised as 42501 from a trigger on any write
    /// path) is a caller error carrying the database's coded text; a plain
    /// 42501 privilege refusal is not taken by that arm. Mutation caught: the
    /// arm removed (AGS01 falls to `internal_error`'s -32603).
    #[test]
    fn an_agent_outside_its_declared_scopes_is_a_coded_caller_error() {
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
            fn code(&self) -> Option<Cow<'_, str>> {
                Some(Cow::Borrowed("42501"))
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
        let refused = |m: &'static str| epigraph_db::DbError::QueryFailed {
            source: sqlx::Error::Database(Box::new(FakeDbError(m))),
        };
        let text = "AGS01: agent a holds no live declared edge_write scope in group g; an \
                    agent writes only where its declared scopes admit it; nothing was written";
        let e = db_caller_error(refused(text));
        assert_eq!(e.code, ErrorCode::INVALID_REQUEST, "a denial, not a fault");
        assert_eq!(e.message, text);
        let plain = db_caller_error(refused("permission denied for function f"));
        assert_ne!(
            plain.code,
            ErrorCode::INVALID_REQUEST,
            "a plain privilege refusal is not this arm's"
        );
    }

    /// U032: a step-less new generation (or an empty plan) is the CALLER's
    /// payload error. As INTERNAL_ERROR it invited the very retry loop that
    /// minted 7 empty generations in ~90 s; it must be INVALID_PARAMS and keep
    /// the executor's reason text.
    #[test]
    fn an_empty_generation_is_invalid_params() {
        let e = executor_caller_error(
            "workflow ingest",
            epigraph_ingest_executor::IngestExecutorError::EmptyGeneration {
                canonical_name: "weekly-capability-audit".to_string(),
                generation: 3,
                level2: 0,
                claims: 1,
            },
        );
        assert_eq!(e.code, ErrorCode::INVALID_PARAMS);
        assert!(
            e.message.contains("empty workflow generation")
                && e.message.contains("weekly-capability-audit")
                && e.message.contains("Nothing was written"),
            "{}",
            e.message
        );
    }

    /// Backlog 26a436c6: a generation-0 payload naming a parent is the
    /// caller's error, INVALID_PARAMS with the executor's text.
    #[test]
    fn a_generation_zero_parent_is_invalid_params() {
        let e = executor_caller_error(
            "workflow ingest",
            epigraph_ingest_executor::IngestExecutorError::GenerationZeroNamesParent {
                canonical_name: "weekly-capability-audit-fork".to_string(),
                parent_canonical_name: "weekly-capability-audit".to_string(),
            },
        );
        assert_eq!(e.code, ErrorCode::INVALID_PARAMS);
        assert!(
            e.message.contains("generation 0 starts a lineage")
                && e.message.contains("Nothing was written"),
            "{}",
            e.message
        );
    }

    /// The executor's pre-flight refusal of blank claim content (a blank
    /// thesis, phase, step or operation in the caller's payload) is the
    /// caller's error: INVALID_PARAMS with the executor's text, which names the
    /// field. As INTERNAL_ERROR it told an agent to retry a payload that can
    /// never succeed.
    #[test]
    fn blank_claim_content_is_invalid_params() {
        let e = executor_caller_error(
            "workflow ingest",
            epigraph_ingest_executor::IngestExecutorError::InvalidContent {
                path: "phases[0].steps[1]".to_string(),
            },
        );
        assert_eq!(e.code, ErrorCode::INVALID_PARAMS);
        assert!(
            e.message.starts_with("workflow ingest: ")
                && e.message
                    .contains("blank claim content at phases[0].steps[1]"),
            "{}",
            e.message
        );
    }

    /// The executor wraps the refusal in `IngestExecutorError::Repository`; the
    /// workflow-ingest and add_step tools must still surface it as the denial,
    /// and must keep every other executor failure a server fault.
    #[test]
    fn executor_errors_surface_the_personal_group_refusal_as_a_denial() {
        use epigraph_ingest_executor::IngestExecutorError as X;
        let refused = executor_caller_error(
            "workflow ingest",
            X::Repository(epigraph_db::DbError::MembershipRevoked {
                message: "agent a holds only REVOKED membership(s) of its personal group g"
                    .to_string(),
            }),
        );
        assert_eq!(refused.code, ErrorCode::INVALID_REQUEST);
        assert!(refused.message.contains("REVOKED"));

        let other = executor_caller_error(
            "workflow ingest",
            X::Repository(epigraph_db::DbError::NotFound {
                entity: "Claim".to_string(),
                id: uuid::Uuid::nil(),
            }),
        );
        assert_eq!(other.code, ErrorCode::INTERNAL_ERROR);
        assert!(other.message.starts_with("workflow ingest: "));

        let preflight = executor_caller_error("store_workflow", X::AgentCreation("x".into()));
        assert_eq!(
            preflight.code,
            ErrorCode::INTERNAL_ERROR,
            "#498's system-agent preflight refusal keeps its classification"
        );

        let busy = executor_caller_error(
            "workflow ingest",
            X::Repository(epigraph_db::bulk_claims_refusal()),
        );
        assert_eq!(busy.message, epigraph_db::BULK_CLAIMS_RETRY);
        let data = busy.data.expect("marked");
        assert_eq!(
            (&data["code"], &data["retryable"]),
            (&"lock_conflict".into(), &true.into())
        );
    }
    /// A driver or upstream error handed to `internal_error` stays on the
    /// server: the JSON-RPC message the caller reads does not carry its text,
    /// and the server log does (backlog 49863d2c).
    #[test]
    #[tracing_test::traced_test]
    fn internal_error_withholds_the_error_text_and_logs_it() {
        const MARKER: &str = "relation \"secret_table_7f3a\" does not exist at db-host-7f3a";
        let e = internal_error(format!("could not read: {MARKER}"));
        assert_eq!(e.code, ErrorCode::INTERNAL_ERROR);
        assert_eq!(
            e.message, INTERNAL_ERROR_MESSAGE,
            "the fixed message is sent"
        );
        assert!(
            !e.message.contains("secret_table_7f3a") && !e.message.contains("db-host-7f3a"),
            "the error text reached the caller: {}",
            e.message
        );
        assert_eq!(
            e.data,
            Some(serde_json::json!({ "kind": "internal", "code": null })),
            "no detail in data either, only the kind"
        );
        assert!(
            logs_contain("secret_table_7f3a"),
            "the withheld detail must reach the server log"
        );
    }
    /// Designed caller-facing text survives verbatim, and the cause handed to
    /// `internal_error_logged` stays on the server.
    #[test]
    #[tracing_test::traced_test]
    fn designed_internal_error_text_reaches_the_caller_and_its_cause_does_not() {
        let text = internal_error_text("tool_x: nothing was written; register the agent first");
        assert_eq!(text.code, ErrorCode::INTERNAL_ERROR);
        assert_eq!(
            text.message, "tool_x: nothing was written; register the agent first",
            "designed text must reach the caller unchanged"
        );

        let logged = internal_error_logged(
            "tool_x: could not commit. Nothing was written.",
            "connection to db-host-91c2 refused",
        );
        assert_eq!(logged.code, ErrorCode::INTERNAL_ERROR);
        assert_eq!(
            logged.message,
            "tool_x: could not commit. Nothing was written."
        );
        assert!(
            !logged.message.contains("db-host-91c2"),
            "{}",
            logged.message
        );
        assert!(
            logs_contain("db-host-91c2"),
            "the withheld cause must reach the server log"
        );
    }

    /// The executor's fall-through arm keeps its context prefix and withholds
    /// the executor error; migration 148's unregistered-system-agent refusal is
    /// the operator's remedy and is kept verbatim.
    #[test]
    fn executor_fall_through_withholds_the_error_and_keeps_the_remedy() {
        use epigraph_ingest_executor::IngestExecutorError as X;
        let other = executor_caller_error(
            "workflow ingest",
            X::AgentCreation("create: duplicate key value violates \"agents_pkey_7d1e\"".into()),
        );
        assert_eq!(other.code, ErrorCode::INTERNAL_ERROR);
        assert!(
            other.message.starts_with("workflow ingest: "),
            "{}",
            other.message
        );
        assert!(
            !other.message.contains("agents_pkey_7d1e"),
            "{}",
            other.message
        );

        let unregistered = executor_caller_error(
            "workflow ingest",
            X::SystemAgentUnregistered {
                role: "workflow-ingest",
            },
        );
        assert_eq!(unregistered.code, ErrorCode::INTERNAL_ERROR);
        assert!(
            unregistered.message.contains("register-system-agent"),
            "the operator remedy must reach the caller: {}",
            unregistered.message
        );
    }

    /// A `Protocol` error that `?` converted into `DbError::QueryFailed` is
    /// NOT a designed refusal (backlog e0f0cb68 (1)): `From<sqlx::Error> for
    /// DbError` wraps sqlx's own protocol errors and an engine
    /// stringification of any other error into exactly this shape, so its
    /// text is the server's to read. Only `DbError::Refused`, the variant
    /// the repo layer builds for its own refusals, is sent as written.
    #[test]
    fn a_protocol_error_converted_into_query_failed_is_redacted() {
        let converted = internal_error(epigraph_db::DbError::from(sqlx::Error::Protocol(
            "louvain: worker at db-host-5d2e panicked".to_string(),
        )));
        assert_eq!(converted.code, ErrorCode::INTERNAL_ERROR);
        assert_eq!(
            converted.message, INTERNAL_ERROR_MESSAGE,
            "a converted protocol error reached the caller: {}",
            converted.message
        );
    }

    /// A refusal the repo layer authored (`DbError::Refused`) is the caller's
    /// remedy and is sent as written; a bare `sqlx::Error::Protocol` handed
    /// over unconverted (engine code stringifies other errors into it) is
    /// not, and neither is its `?`-converted form (the test above).
    #[test]
    fn a_repo_authored_refusal_passes_and_a_bare_protocol_error_does_not() {
        // Every kind passes as written (operator ruling R-55 keeps the #686
        // passthrough for a refusal of any kind; the kind is not appended).
        for (kind, message) in [
            (
                epigraph_db::RefusalKind::Input,
                "mark_duplicate: dup == canonical",
            ),
            (
                epigraph_db::RefusalKind::Authority,
                "FA04: canonical c is not public and this session cannot write it",
            ),
            (
                epigraph_db::RefusalKind::State,
                "mark_duplicate: canonical c is not current; refusing",
            ),
        ] {
            let designed = internal_error(epigraph_db::DbError::Refused {
                kind,
                message: message.to_string(),
            });
            assert_eq!(designed.code, ErrorCode::INTERNAL_ERROR, "{kind:?}");
            assert_eq!(designed.message, message, "{kind:?}");
        }

        let bare = internal_error(sqlx::Error::Protocol(
            "Check constraint chk_secret_7a1 violated".to_string(),
        ));
        assert_eq!(bare.message, INTERNAL_ERROR_MESSAGE, "{}", bare.message);

        let other = internal_error(epigraph_db::DbError::CheckViolation {
            constraint: "chk_secret_7a1".to_string(),
            message: "violated".to_string(),
        });
        assert_eq!(other.message, INTERNAL_ERROR_MESSAGE, "{}", other.message);
    }

    /// A 23514 that opens with a reviewed caller code keeps its message and is
    /// the caller's input, through either mapper.
    #[test]
    fn a_check_violation_with_a_listed_code_reaches_the_caller() {
        for code in ["TEN07", "TEN09", "TEN10", "TEN12"] {
            let text = format!("{code}: epigraph tenancy: the edge names a third group");
            for map in [
                db_caller_error as fn(epigraph_db::DbError) -> McpError,
                internal_error,
            ] {
                let answer = map(epigraph_db::DbError::CheckViolation {
                    constraint: "<unnamed>".to_string(),
                    message: text.clone(),
                });
                assert_eq!(answer.message, text);
                assert!(
                    format!("{:?}", answer.data).contains("\"invalid\""),
                    "{:?}",
                    answer.data
                );
            }
        }
    }

    /// A designed refusal is sent as written AND logged (backlog 365e0749):
    /// before, `internal_error` returned it before its log line, so the MCP
    /// journal never showed it while the HTTP mapper logs the same refusal at
    /// `warn`. The fields match the HTTP `Refused` arm (`?kind`, `detail`).
    /// The uncoded path keeps its own `internal error` line (calibration).
    #[test]
    #[tracing_test::traced_test]
    fn a_designed_refusal_reaches_the_caller_as_written_and_is_logged() {
        const MESSAGE: &str = "mark_duplicate: canonical c-5b17 is not current; refusing";
        let designed = internal_error(epigraph_db::DbError::Refused {
            kind: epigraph_db::RefusalKind::State,
            message: MESSAGE.to_string(),
        });
        assert_eq!(designed.message, MESSAGE, "the caller's text is unchanged");
        assert!(
            logs_contain("the repository refused the request"),
            "a repo-authored refusal leaves a log line"
        );
        assert!(
            logs_contain("c-5b17"),
            "the line carries the refusal's text"
        );
        assert!(logs_contain("State"), "the line carries the refusal's kind");
        assert!(
            logs_contain("WARN"),
            "logged at warn, the HTTP mapper's level"
        );
        // By field NAME, on the refusal's own line, under the MCP target.
        logs_assert(|lines: &[&str]| {
            let line = lines
                .iter()
                .find(|l| l.contains("the repository refused the request"))
                .ok_or("no repository-refusal line")?;
            for field in [
                "WARN",
                "mcp.internal_error",
                "kind=State",
                "detail=mark_duplicate: canonical c-5b17",
            ] {
                if !line.contains(field) {
                    return Err(format!("the refusal's line lacks `{field}`: {line}"));
                }
            }
            Ok(())
        });

        let uncoded = internal_error(epigraph_db::DbError::from(sqlx::Error::Protocol(
            "worker at db-host-a91e failed".to_string(),
        )));
        assert_eq!(uncoded.message, INTERNAL_ERROR_MESSAGE);
        logs_assert(|lines: &[&str]| {
            lines
                .iter()
                .any(|l| {
                    l.contains("db-host-a91e")
                        && l.contains("mcp.internal_error")
                        && l.contains("ERROR")
                })
                .then_some(())
                .ok_or_else(|| {
                    "calibration: the redacted path logs its detail at error under \
                     mcp.internal_error, on one line"
                        .to_string()
                })
        });
    }

    /// A coded write-authority refusal that `From<sqlx::Error> for DbError`
    /// classified reaches the caller through `internal_error` as the same
    /// refusal did raw (backlog 9122935f): ten repositories that returned
    /// `sqlx::Error` now return `DbError`, and every `.map_err(internal_error)`
    /// site behind them would otherwise answer ROL01/OPL01/RVK0x with the
    /// redacted fault. OPL02 is the fixed text, its human id only in the log.
    /// The other classified variants stay redacted (calibration).
    #[test]
    #[tracing_test::traced_test]
    fn a_classified_write_authority_refusal_is_relayed_by_internal_error() {
        use epigraph_db::DbError as D;
        for (e, code) in [
            (
                D::MembershipRevoked {
                    message: "RVK01: agent a-71c3 holds only REVOKED memberships".into(),
                },
                "RVK01",
            ),
            (
                D::PersonalGroupNotOwned {
                    message: "RVK02: group g-71c3 is not agent a's personal group".into(),
                },
                "RVK02",
            ),
            (
                D::OperatorLinkRequired {
                    message: "OPL01: agent b-71c3 is not bound to a human operator".into(),
                },
                "OPL01",
            ),
            (
                D::RoleHolderRequired {
                    message: "ROL01: agent r-71c3 is attached to role q".into(),
                },
                "ROL01",
            ),
        ] {
            let relayed = internal_error(e);
            assert_eq!(relayed.code, ErrorCode::INTERNAL_ERROR, "{relayed:?}");
            assert!(
                relayed.message.contains(code) && relayed.message.contains("-71c3"),
                "{code} reaches the caller with the database's words: {relayed:?}"
            );
        }

        let human = "5d1b1f2e-0000-4000-8000-0000000071c3";
        let scope = internal_error(D::OperatorScopeRefused {
            message: format!(
                "OPL02: agent a writes for b, which belongs to human operator {human}"
            ),
        });
        assert_eq!(scope.message, OPERATOR_SCOPE_REFUSED_TEXT, "{scope:?}");
        assert!(
            logs_contain(human),
            "the human's id is kept in the server log"
        );

        for redacted in [
            D::DuplicateKey {
                entity: "analysis".into(),
                constraint: Some("analyses_pkey".into()),
            },
            D::ForeignKeyViolation {
                constraint: "analyses_agent_id_fkey".into(),
            },
            D::ElevatedReadOnly,
        ] {
            assert_eq!(
                internal_error(redacted).message,
                INTERNAL_ERROR_MESSAGE,
                "calibration: only the write-authority refusals are relayed"
            );
        }
    }

    /// `deprecate_workflow`'s mapper (and any other generic one) answers the
    /// same classified denials as `db_caller_error`: `INVALID_REQUEST`, one
    /// text per variant.
    #[test]
    fn write_authority_caller_error_matches_db_caller_error() {
        use epigraph_db::DbError as D;
        let samples = || {
            vec![
                D::RoleHolderRequired {
                    message: "ROL01: agent r is attached to role q".into(),
                },
                D::OperatorScopeRefused {
                    message: "OPL02: human operator 71c3".into(),
                },
            ]
        };
        for (e, again) in samples().into_iter().zip(samples()) {
            let generic = write_authority_caller_error(&e).expect("a write-authority refusal");
            let by_value = db_caller_error(again);
            assert_eq!(generic.code, ErrorCode::INVALID_REQUEST);
            assert_eq!(generic.code, by_value.code);
            assert_eq!(generic.message, by_value.message);
        }
        assert!(write_authority_caller_error(&D::ElevatedReadOnly).is_none());
    }

    /// The schema-code gate decides which database text reaches the caller,
    /// so both of its edges are pinned: two to five capitals, exactly two
    /// digits, a colon, at the start of the message.
    #[test]
    fn a_schema_refusal_code_is_recognised_only_in_its_exact_shape() {
        for accepted in [
            "FA07: writer-owned attach refused",
            "CX02: x",
            "ABCDE12: five capitals",
        ] {
            assert!(coded(accepted), "{accepted:?} must be recognised");
        }
        for rejected in [
            "A07: one capital",
            "ABCDEF07: six capitals",
            "FA7: one digit",
            "FA071: three digits",
            "fa07: lowercase",
            "x FA07: not at the start",
            "FA07 no colon",
            "duplicate key value violates unique constraint \"agents_pkey\"",
            "",
        ] {
            assert!(!coded(rejected), "{rejected:?} must not be recognised");
        }
    }

    /// Each code an HTTP twin can see maps to its own class, and an unknown
    /// code is a server fault, never a caller error.
    #[test]
    fn http_class_follows_the_json_rpc_code() {
        assert_eq!(http_class(&invalid_params("bad")), HttpClass::BadRequest);
        assert_eq!(
            http_class(&claim_not_writer(uuid::Uuid::nil(), "supersede")),
            HttpClass::Forbidden
        );
        assert_eq!(http_class(&internal_error_text("x")), HttpClass::Internal);
        assert_eq!(
            http_class(&McpError::new(
                ErrorCode::METHOD_NOT_FOUND,
                "no such method",
                None
            )),
            HttpClass::Internal
        );
    }

    /// Every service error survives the trip into an `McpError` and back with
    /// its class and message, and its MCP code classifies to the same
    /// [`HttpClass`] the service crate gives it.
    #[test]
    fn service_errors_round_trip_through_mcp_errors() {
        let designed = || {
            [
                ServiceError::InvalidParams("bad input".into()),
                ServiceError::Denied("not yours".into()),
                ServiceError::Internal("designed fault text".into()),
            ]
        };
        for (e, again) in designed().into_iter().zip(designed()) {
            let class = e.http_class();
            let mcp = from_service(e);
            assert_eq!(http_class(&mcp), class, "{again:?}");
            assert!(
                mcp.data.as_ref().is_some_and(|d| d.get("kind").is_some()),
                "{again:?}: {mcp:?}"
            );
            let back = to_service(&mcp);
            assert_eq!(back.http_class(), class, "{again:?}");
            assert_eq!(back.message(), again.message());
        }
        assert_eq!(
            from_service(ServiceError::InvalidParams("x".into())).code,
            ErrorCode::INVALID_PARAMS
        );
        assert_eq!(
            from_service(ServiceError::Denied("x".into())).code,
            ErrorCode::INVALID_REQUEST
        );
        assert_eq!(
            from_service(ServiceError::Internal("x".into())).code,
            ErrorCode::INTERNAL_ERROR
        );
    }

    /// The typed variants are answered as the call sites that used to map the
    /// error themselves answered it: a logged fault sends its designed message
    /// and keeps the cause out of the reply, a driver fault is redacted, and a
    /// repository error is classified from its type, so the MCP class and the
    /// service crate's HTTP class agree.
    #[test]
    fn typed_service_errors_keep_their_mcp_answer() {
        use epigraph_db::errors::RefusalKind;
        use epigraph_db::DbError;
        use epigraph_service::errors::Fault;

        let logged = from_service(ServiceError::InternalLogged {
            message: "tool: could not acquire a viewer-stamped connection".into(),
            cause: "secret driver text".into(),
        });
        assert_eq!(logged.code, ErrorCode::INTERNAL_ERROR);
        assert_eq!(
            logged.message,
            "tool: could not acquire a viewer-stamped connection"
        );

        let fault = from_service(ServiceError::Fault(Fault::Sqlx(sqlx::Error::PoolTimedOut)));
        assert_eq!(fault.code, ErrorCode::INTERNAL_ERROR);
        assert_eq!(fault.message, INTERNAL_ERROR_MESSAGE);
        let fault = from_service(ServiceError::Fault(Fault::Db(DbError::QueryFailed {
            source: sqlx::Error::PoolTimedOut,
        })));
        assert_eq!(fault.message, INTERNAL_ERROR_MESSAGE);
        let pair = from_service(ServiceError::Fault(Fault::Db(DbError::Refused {
            kind: RefusalKind::State,
            message: epigraph_db::PAIR_LINK_REFUSAL.into(),
        })));
        assert_eq!(pair.code, ErrorCode::INVALID_REQUEST);
        assert_eq!(pair.message, epigraph_db::PAIR_LINK_REFUSAL);

        let samples = || {
            vec![
                DbError::ElevatedReadOnly,
                DbError::Refused {
                    kind: RefusalKind::Input,
                    message: "malformed".into(),
                },
                DbError::Refused {
                    kind: RefusalKind::Authority,
                    message: "not yours".into(),
                },
                DbError::Refused {
                    kind: RefusalKind::State,
                    message: "already superseded".into(),
                },
                DbError::NotFound {
                    entity: "group".into(),
                    id: uuid::Uuid::nil(),
                },
                DbError::InvalidData {
                    reason: "bad label".into(),
                },
                DbError::QueryFailed {
                    source: sqlx::Error::PoolTimedOut,
                },
            ]
        };
        for (e, again) in samples().into_iter().zip(samples()) {
            let service_class = ServiceError::Repository(e).http_class();
            let mcp = from_service(ServiceError::Repository(again));
            assert_eq!(http_class(&mcp), service_class, "{mcp:?}");
        }
        assert_eq!(
            from_service(ServiceError::Repository(DbError::ElevatedReadOnly)).message,
            DbError::ElevatedReadOnly.to_string()
        );
    }

    /// A refusal the codebase authored, relayed by [`internal_error`], keeps
    /// its `INTERNAL_ERROR` code and its text but names its class in
    /// `data.kind` (backlog 63e7fa8d): a state refusal is
    /// `conflict` and a write-authority refusal `forbidden`, as
    /// [`db_caller_error`] and [`refused`] answer the same refusals, so a
    /// client keyed on the kind does not retry it. A coded refusal the
    /// registry does not classify stays `internal`.
    ///
    /// Red before: every relayed refusal was `{"kind": "internal"}`.
    #[test]
    fn a_relayed_designed_refusal_names_its_class_not_internal() {
        use epigraph_db::errors::RefusalKind;
        use epigraph_db::DbError;
        use serde_json::json;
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
            fn code(&self) -> Option<Cow<'_, str>> {
                Some(Cow::Borrowed("P0001"))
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
        let raw = |m: &'static str| sqlx::Error::Database(Box::new(FakeDbError(m)));
        const NOT_CURRENT: &str = "mark_duplicate: canonical c is not current; refusing";
        const FA04: &str = "FA04: canonical c is not public and this session cannot write it";
        const VIS04: &str = "VIS04: a probe state refusal";
        const ZZ99: &str = "ZZ99: a probe refusal no registry entry names";

        let cases: Vec<(&str, McpError, &str, serde_json::Value)> = vec![
            (
                "a repo state refusal",
                internal_error(DbError::Refused {
                    kind: RefusalKind::State,
                    message: NOT_CURRENT.into(),
                }),
                NOT_CURRENT,
                json!({ "kind": "conflict", "code": null }),
            ),
            (
                "a repo authority refusal",
                internal_error(DbError::Refused {
                    kind: RefusalKind::Authority,
                    message: FA04.into(),
                }),
                FA04,
                json!({ "kind": "forbidden", "code": "FA04" }),
            ),
            (
                "a repo input refusal",
                internal_error(DbError::Refused {
                    kind: RefusalKind::Input,
                    message: "pair: a claim cannot duplicate itself".into(),
                }),
                "pair: a claim cannot duplicate itself",
                json!({ "kind": "invalid", "code": null }),
            ),
            (
                "a write-authority refusal (OPL02's fixed text)",
                internal_error(DbError::OperatorScopeRefused {
                    message: "OPL02: agent a writes for b".into(),
                }),
                OPERATOR_SCOPE_REFUSED_TEXT,
                json!({ "kind": "forbidden", "code": "OPL02" }),
            ),
            (
                "a registered coded database refusal, raw",
                internal_error(raw(VIS04)),
                VIS04,
                json!({ "kind": "conflict", "code": "VIS04" }),
            ),
            (
                "the same refusal inside QueryFailed",
                internal_error(DbError::QueryFailed { source: raw(VIS04) }),
                VIS04,
                json!({ "kind": "conflict", "code": "VIS04" }),
            ),
            (
                "an unregistered code: no class to name",
                internal_error(raw(ZZ99)),
                ZZ99,
                json!({ "kind": "internal", "code": "ZZ99" }),
            ),
        ];
        for (row, e, message, want) in cases {
            assert_eq!(e.code, ErrorCode::INTERNAL_ERROR, "{row}: the code is kept");
            assert_eq!(e.message, message, "{row}: the text is kept");
            assert_eq!(wire_data(&e), want, "{row}");
            assert_eq!(with_kind(e.clone()), e, "{row}: the dispatcher keeps it");
        }
    }

    /// The kind a client reads from `data` (backlog 63e7fa8d), read as JSON
    /// so a test pins the wire shape, not the enum.
    fn wire_data(e: &McpError) -> serde_json::Value {
        e.data.clone().unwrap_or(serde_json::Value::Null)
    }

    /// Every helper names the failure's kind, and the message's refusal code
    /// when it opens with one, in `data: {kind, code}` (backlog 63e7fa8d). The
    /// JSON-RPC code and the message are what they were: the field is
    /// additive.
    ///
    /// Red on the old code: every helper below answered `data: None`.
    #[test]
    fn every_helper_names_its_error_kind_in_data() {
        use epigraph_db::errors::RefusalKind;
        use epigraph_db::DbError;
        use serde_json::json;
        let missing = format!("claim {} not found", uuid::Uuid::nil());
        let cases: Vec<(&str, McpError, ErrorCode, serde_json::Value)> = vec![
            (
                "a malformed parameter",
                invalid_params("`limit` must be positive"),
                ErrorCode::INVALID_PARAMS,
                json!({ "kind": "invalid", "code": null }),
            ),
            (
                "a missing row, still INVALID_PARAMS on the wire",
                invalid_params(missing.clone()),
                ErrorCode::INVALID_PARAMS,
                json!({ "kind": "not_found", "code": null }),
            ),
            (
                "a redacted fault",
                internal_error("driver text"),
                ErrorCode::INTERNAL_ERROR,
                json!({ "kind": "internal", "code": null }),
            ),
            (
                "a designed fault",
                internal_error_text("the operator must register the agent"),
                ErrorCode::INTERNAL_ERROR,
                json!({ "kind": "internal", "code": null }),
            ),
            (
                "a logged fault",
                internal_error_logged("tool: could not commit", "driver text"),
                ErrorCode::INTERNAL_ERROR,
                json!({ "kind": "internal", "code": null }),
            ),
            (
                "a rejected value",
                db_caller_error(DbError::InvalidData {
                    reason: "bad label".into(),
                }),
                ErrorCode::INVALID_PARAMS,
                json!({ "kind": "invalid", "code": null }),
            ),
            (
                "a row-security write refusal",
                db_caller_error(DbError::WriteRefused {
                    entity: "claim".into(),
                    id: uuid::Uuid::nil(),
                    action: "update".into(),
                }),
                ErrorCode::INVALID_REQUEST,
                json!({ "kind": "forbidden", "code": null }),
            ),
            (
                "a coded write-authority refusal carries its code",
                db_caller_error(DbError::OperatorScopeRefused {
                    message: "OPL02: agent a writes for human h".into(),
                }),
                ErrorCode::INVALID_REQUEST,
                json!({ "kind": "forbidden", "code": "OPL02" }),
            ),
            (
                "an elevated write",
                db_caller_error(DbError::ElevatedReadOnly),
                ErrorCode::INVALID_REQUEST,
                json!({ "kind": "forbidden", "code": null }),
            ),
            (
                "a service denial",
                from_service(ServiceError::Denied("not yours".into())),
                ErrorCode::INVALID_REQUEST,
                json!({ "kind": "forbidden", "code": null }),
            ),
            (
                "a repository input refusal",
                crate::claim_helper::visibility_caller_error(DbError::Refused {
                    kind: RefusalKind::Input,
                    message: "malformed".into(),
                }),
                ErrorCode::INVALID_PARAMS,
                json!({ "kind": "invalid", "code": null }),
            ),
            (
                "a repository authority refusal",
                crate::claim_helper::visibility_caller_error(DbError::Refused {
                    kind: RefusalKind::Authority,
                    message: "FA07: not yours".into(),
                }),
                ErrorCode::INVALID_REQUEST,
                json!({ "kind": "forbidden", "code": "FA07" }),
            ),
            (
                "a repository state refusal is a conflict",
                crate::claim_helper::visibility_caller_error(DbError::Refused {
                    kind: RefusalKind::State,
                    message: "already superseded".into(),
                }),
                ErrorCode::INVALID_REQUEST,
                json!({ "kind": "conflict", "code": null }),
            ),
            (
                "a row the caller cannot see answers as missing",
                crate::claim_helper::visibility_caller_error(DbError::NotFound {
                    entity: "claim".into(),
                    id: uuid::Uuid::nil(),
                }),
                ErrorCode::INVALID_PARAMS,
                json!({ "kind": "not_found", "code": null }),
            ),
        ];
        for (row, e, code, data) in cases {
            assert_eq!(e.code, code, "{row}: the JSON-RPC code is unchanged");
            assert_eq!(wire_data(&e), data, "{row}: {e:?}");
        }
    }

    /// A refusal that already carries machine-keyed `data` keeps every key and
    /// gains the kind (backlog 63e7fa8d).
    #[test]
    fn a_designed_refusal_body_gains_its_kind_and_keeps_its_keys() {
        let claim = uuid::Uuid::new_v4();
        let data = wire_data(&claim_not_writer(claim, "supersede"));
        assert_eq!(data["kind"], "forbidden", "{data}");
        assert_eq!(data["error"], "not_owner", "{data}");
        assert_eq!(data["claim_id"], claim.to_string(), "{data}");

        let edge = uuid::Uuid::new_v4();
        let data = wire_data(&edge_not_owner(
            epigraph_db::EdgeRefusal::Administrative,
            edge,
            "delete",
        ));
        assert_eq!(data["kind"], "forbidden", "{data}");
        assert_eq!(data["error"], "not_owner", "{data}");
        assert_eq!(data["edge_id"], edge.to_string(), "{data}");
    }

    /// The dispatcher's classification of an error no helper built (backlog
    /// 63e7fa8d): rmcp's constructors, a tool's designed `data` body.
    #[test]
    fn with_kind_names_the_kind_of_an_error_no_helper_built() {
        use serde_json::json;
        let rows: Vec<(&str, McpError, serde_json::Value)> = vec![
            (
                "rmcp's invalid_request: a denial",
                McpError::invalid_request("token carries no agent principal", None),
                json!({ "kind": "forbidden", "code": null }),
            ),
            (
                "a missing row sent as invalid_request",
                McpError::invalid_request("claim 00000000 not found", None),
                json!({ "kind": "not_found", "code": null }),
            ),
            (
                "rmcp's argument refusal",
                McpError::invalid_params("failed to deserialize parameters", None),
                json!({ "kind": "invalid", "code": null }),
            ),
            (
                "rmcp's internal_error",
                McpError::internal_error("could not check the delegation", None),
                json!({ "kind": "internal", "code": null }),
            ),
            (
                "a coded refusal keeps its code",
                McpError::invalid_request("SR09: a reviewed refusal", None),
                json!({ "kind": "forbidden", "code": "SR09" }),
            ),
            (
                "an unknown method",
                McpError::new(ErrorCode::METHOD_NOT_FOUND, "no such method", None),
                json!({ "kind": "not_found", "code": null }),
            ),
            (
                "a body with its own code keeps it",
                McpError::invalid_params(
                    "RESOURCE_CAP: too many pairs",
                    Some(json!({ "code": "RESOURCE_CAP" })),
                ),
                json!({ "kind": "invalid", "code": "RESOURCE_CAP" }),
            ),
            (
                "a designed body gains the kind and keeps its keys",
                McpError::invalid_request(
                    "refused",
                    Some(json!({ "error": "not_owner", "retryable": false })),
                ),
                json!({
                    "kind": "forbidden",
                    "code": null,
                    "error": "not_owner",
                    "retryable": false,
                }),
            ),
            (
                "a body that names its kind is left alone",
                McpError::invalid_request("x", Some(json!({ "kind": "conflict" }))),
                json!({ "kind": "conflict" }),
            ),
            (
                "a non-object body is left alone",
                McpError::invalid_request("x", Some(json!("opaque"))),
                json!("opaque"),
            ),
        ];
        for (row, e, want) in rows {
            let (code, message) = (e.code, e.message.clone());
            let got = with_kind(e);
            assert_eq!(got.code, code, "{row}");
            assert_eq!(got.message, message, "{row}");
            assert_eq!(wire_data(&got), want, "{row}");
            assert_eq!(with_kind(got.clone()), got, "{row}: idempotent");
        }
    }

    /// Only a leading code in the [`coded`] grammar is a refusal code.
    #[test]
    fn refusal_code_reads_only_a_leading_code() {
        assert_eq!(refusal_code("OPL02: the write is outside"), Some("OPL02"));
        assert_eq!(refusal_code("FA07: x"), Some("FA07"));
        assert_eq!(
            refusal_code("claim_sealed: claim x is sealed"),
            Some("claim_sealed")
        );
        assert_eq!(refusal_code("claim abc: not found"), None);
        assert_eq!(refusal_code("supersede: SR09: nested"), None);
        assert_eq!(refusal_code("Forbidden: tool"), None);
        assert_eq!(refusal_code(""), None);
    }

    /// A federated failure names the extension as unavailable only when it
    /// could not be reached (the call was not run), so a client may retry
    /// it; a call abandoned after it was sent (it may have run) and every
    /// other failure is internal.
    #[test]
    fn a_federated_failure_is_unavailable_only_when_the_extension_is_down() {
        use crate::federation::client::FederationError as F;
        let kind = |e: F| wire_data(&federated_call_error("ext", "ext_tool", e))["kind"].clone();
        assert_eq!(
            kind(F::CallTimeout {
                timeout: std::time::Duration::from_secs(3),
                tool: "ext_tool".into(),
            }),
            "internal",
            "an abandoned call may have run: not a retry signal"
        );
        assert_eq!(
            kind(F::Connect {
                uri: "http://127.0.0.1:9/mcp".into(),
                cause: "connection refused".into(),
            }),
            "unavailable"
        );
        assert_eq!(kind(F::Request("bad frame".into())), "internal");
        assert_eq!(
            kind(F::Downstream(McpError::internal_error("driver text", None))),
            "internal"
        );
        let refusal =
            McpError::invalid_params("a downstream refusal", Some(serde_json::json!({ "x": 1 })));
        assert_eq!(
            federated_call_error("ext", "ext_tool", F::Downstream(refusal.clone())),
            refusal,
            "a downstream's own refusal is returned unchanged, data included"
        );
    }
}
