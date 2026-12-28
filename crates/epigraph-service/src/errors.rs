//! The error a service operation returns, and how a front end classifies it.
//!
//! A service operation does not know which transport will answer it, so it
//! returns a [`ServiceError`] naming the CLASS of failure, and each front end
//! maps it onto its own error type:
//!
//! | [`ServiceError`]                     | MCP (JSON-RPC code) | HTTP ([`HttpClass`]) |
//! |--------------------------------------|---------------------|----------------------|
//! | [`InvalidParams`](ServiceError::InvalidParams) | `INVALID_PARAMS` | 400 |
//! | [`Denied`](ServiceError::Denied)     | `INVALID_REQUEST`   | 403                  |
//! | [`NoWriteAuthority`](ServiceError::NoWriteAuthority) | `INTERNAL_ERROR` | 403 |
//! | [`Internal`](ServiceError::Internal), [`InternalLogged`](ServiceError::InternalLogged), [`Fault`](ServiceError::Fault) | `INTERNAL_ERROR` | 500 |
//! | [`Repository`](ServiceError::Repository) | by the repository error | by [`repository_class`] |
//! | [`Write`](ServiceError::Write)    | by the write's error (`db_caller_error`) | by [`write_class`] |
//!
//! The mapping was the MCP crate's `errors::http_class` (backlog fff61b9e), which
//! classified a JSON-RPC error by its code so the MCP tools and their HTTP
//! twins (`epigraph-api`'s `routes::mcp_twins`) answer a refusal alike. It
//! lives here now so a front end that is not the MCP server can classify a
//! service error without depending on `epigraph-mcp`; `epigraph-mcp` re-exports
//! [`HttpClass`] and keeps classifying its own errors through it.
//!
//! # Why two variants carry the typed cause
//!
//! A front end decides what a caller may read of a fault, and how a repository
//! error is classified, from the error's TYPE (the MCP server's
//! `internal_error` forwards a coded database refusal and redacts everything
//! else; its `db_caller_error` turns an authority refusal into a denial). A
//! service operation that rendered the error into a string first would turn a
//! designed refusal into "internal error", so [`ServiceError::Repository`] and
//! [`ServiceError::Fault`] hand the error itself to the front end.

/// The failure of a service operation, by class.
///
/// The `String` of [`InvalidParams`](Self::InvalidParams),
/// [`Denied`](Self::Denied), [`Internal`](Self::Internal) and
/// [`InternalLogged`](Self::InternalLogged)'s `message` is the text the caller
/// reads: designed, caller-facing text, never a driver or provider error's
/// `Display` (which can name SQL, internal hosts or another tenant's rows).
/// The `Display` of [`Repository`](Self::Repository) and [`Fault`](Self::Fault)
/// IS the underlying error's, and is for the server log only: a front end maps
/// those two by type, never by forwarding their text.
#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    /// The caller's input is wrong; a different request can succeed.
    #[error("{0}")]
    InvalidParams(String),
    /// A denial of authority: the request is well formed, but this caller may
    /// not do it. Not a server fault, and not something a parameter change
    /// fixes.
    #[error("{0}")]
    Denied(String),
    /// The author holds no live write authority over the group its rows would
    /// belong to (its membership was revoked, or is read-only). Designed text,
    /// sent as written. A denial, so an HTTP front end answers a 403; the MCP
    /// server has always answered it `INTERNAL_ERROR`, and keeps that code.
    #[error("{0}")]
    NoWriteAuthority(String),
    /// A server fault whose message is designed text, sent as written.
    #[error("{0}")]
    Internal(String),
    /// A server fault whose `message` (designed text) goes to the caller and
    /// whose `cause` (an error's rendering) goes to the server log only.
    #[error("{message}")]
    InternalLogged {
        /// What the caller reads.
        message: String,
        /// What the server log keeps.
        cause: String,
    },
    /// A repository error that may be the CALLER's (a repository refusal, a
    /// row the caller cannot see, an authority refusal), classified by the
    /// front end from its type; [`repository_class`] is the HTTP class.
    #[error(transparent)]
    Repository(epigraph_db::DbError),
    /// A repository error from a write the caller asked for, classified as
    /// the MCP server's `db_caller_error` classifies one (the document walk
    /// moved here with backlog 15f37caf, its call sites unchanged): a refusal
    /// of the writer's authority, a write row security refused, an elevated
    /// request's write, a coded supersede refusal and migration 370's `AGS01`
    /// are denials, invalid data is the caller's input, and anything else is
    /// a server fault whose coded refusal, if any, is forwarded as written.
    /// Unlike [`Repository`](Self::Repository), a repository refusal and a
    /// missing row are NOT the caller's input here: the write paths that map
    /// with it answered them as faults before the move, and still do.
    #[error(transparent)]
    Write(epigraph_db::DbError),
    /// A repository or driver fault. The front end keeps its detail in the
    /// server log and answers a server fault, except for a refusal the
    /// codebase itself authored, which it may forward as written.
    #[error(transparent)]
    Fault(Fault),
}

impl ServiceError {
    /// Whether this is the refusal of a write that waited too long for a lock
    /// ([`epigraph_db::DbError::is_lock_conflict_refusal`]): nothing was
    /// written, and the same call can be sent again.
    #[must_use]
    pub fn is_lock_conflict_refusal(&self) -> bool {
        matches!(self, Self::Repository(e) | Self::Write(e) | Self::Fault(Fault::Db(e))
            if e.is_lock_conflict_refusal())
    }

    /// Whether PostgreSQL ended the call's transaction because it and another
    /// one waited for each other (`40P01`,
    /// [`epigraph_db::DbError::is_deadlock`]): nothing was written, and the
    /// same call can be sent again.
    #[must_use]
    pub fn is_deadlock(&self) -> bool {
        match self {
            Self::Repository(e) | Self::Write(e) | Self::Fault(Fault::Db(e)) => e.is_deadlock(),
            Self::Fault(Fault::Sqlx(e)) => e
                .as_database_error()
                .and_then(sqlx::error::DatabaseError::code)
                .is_some_and(|c| c == "40P01"),
            _ => false,
        }
    }
}

/// The typed cause of a [`ServiceError::Fault`].
#[derive(Debug, thiserror::Error)]
pub enum Fault {
    /// A repository error.
    #[error(transparent)]
    Db(epigraph_db::DbError),
    /// A driver error (a pool that could not hand out a connection, say).
    #[error(transparent)]
    Sqlx(sqlx::Error),
}

impl ServiceError {
    /// The designed, caller-facing message, for the five variants that carry
    /// one; `None` for [`Repository`](Self::Repository) and
    /// [`Fault`](Self::Fault), whose text is the server log's.
    #[must_use]
    pub fn message(&self) -> Option<&str> {
        match self {
            Self::InvalidParams(m)
            | Self::Denied(m)
            | Self::NoWriteAuthority(m)
            | Self::Internal(m) => Some(m),
            Self::InternalLogged { message, .. } => Some(message),
            Self::Repository(_) | Self::Write(_) | Self::Fault(_) => None,
        }
    }

    /// The error for a server log line, with its cause and without the caller's
    /// input: the message of an [`InvalidParams`](Self::InvalidParams) may quote
    /// the document or name it refuses, and a driver error's `Debug` a row.
    #[must_use]
    pub fn log_text(&self) -> String {
        match self {
            Self::InvalidParams(_) => {
                "the input was refused as invalid (its message, which may quote the input, goes \
                 to a caller that waits for the answer)"
                    .to_string()
            }
            Self::InternalLogged { message, cause } => format!("{message}: {cause}"),
            e => e.to_string(),
        }
    }

    /// The [`HttpClass`] an HTTP front end answers this error with.
    #[must_use]
    pub fn http_class(&self) -> HttpClass {
        match self {
            Self::InvalidParams(_) => HttpClass::BadRequest,
            Self::Denied(_) | Self::NoWriteAuthority(_) => HttpClass::Forbidden,
            Self::Internal(_) | Self::InternalLogged { .. } | Self::Fault(_) => HttpClass::Internal,
            Self::Repository(e) => repository_class(e),
            Self::Write(e) => write_class(e),
        }
    }
}

/// The [`HttpClass`] of a repository error a caller may have caused
/// ([`ServiceError::Repository`]): the classification the MCP server's
/// `visibility_caller_error` / `db_caller_error` make by JSON-RPC code, which
/// the MCP tools' HTTP twins answer with.
///
/// It is NOT `epigraph-api`'s `From<DbError> for ApiError`, which answers
/// `NotFound` with 404, `Conflict` with 409 and `DuplicateKey` with 400, where
/// this answers 400, 500 and 500 ([`HttpClass`] has no 404 or 409).
/// `epigraph-api`'s `routes::mcp_twins::from_service` reaches it through
/// [`ServiceError::http_class`], but answers every `Repository` error as a 500
/// (it carries no designed text, [`ServiceError::message`] is `None`), so its
/// 400 and 403 classes are not surfaced over HTTP today. A route that starts
/// to surface them must choose its status per variant rather than inherit
/// this one, or a missing row moves from 404 to 400.
///
/// * a repository refusal of the caller's input, a row the caller cannot see
///   (answered as missing), and invalid data: the caller's input, a 400;
/// * every other repository refusal, an authority refusal
///   ([`DbError::is_write_authority_refusal`](epigraph_db::DbError::is_write_authority_refusal)),
///   a write row security refused, and a coded supersede refusal: a denial,
///   a 403;
/// * anything else: a server fault, a 500.
#[must_use]
pub fn repository_class(e: &epigraph_db::DbError) -> HttpClass {
    use epigraph_db::errors::RefusalKind;
    use epigraph_db::DbError;
    match e {
        DbError::Refused {
            kind: RefusalKind::Input,
            ..
        }
        | DbError::NotFound { .. }
        | DbError::InvalidData { .. } => HttpClass::BadRequest,
        DbError::Refused { .. } | DbError::WriteRefused { .. } => HttpClass::Forbidden,
        e if e.is_write_authority_refusal() => HttpClass::Forbidden,
        DbError::QueryFailed {
            source: sqlx::Error::Database(db),
        } if epigraph_db::supersede_refusal_code(db.message()).is_some() => HttpClass::Forbidden,
        _ => HttpClass::Internal,
    }
}

/// The [`HttpClass`] of a write's repository error ([`ServiceError::Write`]):
/// the class the MCP server's `db_caller_error` answers it with, by JSON-RPC
/// code. A refusal of the writer's authority, a write row security refused,
/// a coded supersede refusal and an agent-scope refusal (`AGS01`) are a 403;
/// invalid data a 400; everything else, a repository refusal and a missing
/// row included, a 500.
#[must_use]
pub fn write_class(e: &epigraph_db::DbError) -> HttpClass {
    use epigraph_db::DbError;
    match e {
        DbError::InvalidData { .. } => HttpClass::BadRequest,
        DbError::WriteRefused { .. } | DbError::ElevatedReadOnly => HttpClass::Forbidden,
        e if e.is_write_authority_refusal() || e.is_agent_scope_refusal() => HttpClass::Forbidden,
        DbError::QueryFailed {
            source: sqlx::Error::Database(db),
        } if epigraph_db::supersede_refusal_code(db.message()).is_some() => HttpClass::Forbidden,
        _ => HttpClass::Internal,
    }
}

/// How an HTTP front end answers a [`ServiceError`] (and, through
/// the MCP crate's `errors::http_class`, an MCP tool's error in an HTTP twin).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpClass {
    /// [`ServiceError::InvalidParams`] (`INVALID_PARAMS`): the caller's input
    /// is wrong; a 400.
    BadRequest,
    /// [`ServiceError::Denied`] (`INVALID_REQUEST`) or
    /// [`ServiceError::NoWriteAuthority`]: a denial of authority; a 403.
    Forbidden,
    /// A server fault, and every code a front end does not classify; a 500.
    Internal,
}

/// The [`HttpClass`] of `e`.
#[must_use]
pub fn http_class(e: &ServiceError) -> HttpClass {
    e.http_class()
}

/// A repository error on a read the caller could not have caused, as the
/// [`ServiceError::Fault`] it is: the MCP server answers it with its redacted
/// internal error (forwarding a coded refusal), an HTTP front end with a 500
/// whose detail stays in the server log.
#[must_use]
pub fn db_fault(e: epigraph_db::DbError) -> ServiceError {
    ServiceError::Fault(Fault::Db(e))
}

/// The message every redacted fault carries in place of the error it was
/// given: the MCP server's `errors::INTERNAL_ERROR_MESSAGE`, which is this.
pub const INTERNAL_ERROR_MESSAGE: &str = "internal error; the detail is in the server log";

/// A server fault whose detail stays on the server: the service twin of the
/// MCP server's `errors::internal_error`, for the code that moved here from
/// its tools with its call sites unchanged (the document walk, backlog
/// 15f37caf).
///
/// A repository or driver error is handed over by type
/// ([`ServiceError::Fault`]), so the front end forwards a refusal the codebase
/// authored and redacts anything else, exactly as when the call site mapped
/// it itself. Any other error becomes [`ServiceError::InternalLogged`]: the
/// caller reads [`INTERNAL_ERROR_MESSAGE`], and the error goes to the server
/// log only.
#[must_use]
pub fn internal_error<E: std::fmt::Display + 'static>(e: E) -> ServiceError {
    let mut slot = Some(e);
    let any = &mut slot as &mut dyn std::any::Any;
    if let Some(db) = any.downcast_mut::<Option<epigraph_db::DbError>>() {
        if let Some(db) = db.take() {
            return ServiceError::Fault(Fault::Db(db));
        }
    }
    if let Some(sql) = any.downcast_mut::<Option<sqlx::Error>>() {
        if let Some(sql) = sql.take() {
            return ServiceError::Fault(Fault::Sqlx(sql));
        }
    }
    ServiceError::InternalLogged {
        message: INTERNAL_ERROR_MESSAGE.to_string(),
        cause: slot.map_or_else(String::new, |e| e.to_string()),
    }
}

/// A server fault whose `message` is designed text the caller reads
/// ([`ServiceError::Internal`]); never an error's `Display`.
#[must_use]
pub fn internal_error_text(message: impl Into<String>) -> ServiceError {
    ServiceError::Internal(message.into())
}

/// [`internal_error_text`] for a site that also holds the error that caused
/// it: `message` (designed text, no error interpolated) goes to the caller,
/// `cause` to the server log ([`ServiceError::InternalLogged`]).
#[must_use]
pub fn internal_error_logged(
    message: impl Into<String>,
    cause: impl std::fmt::Display,
) -> ServiceError {
    ServiceError::InternalLogged {
        message: message.into(),
        cause: cause.to_string(),
    }
}

/// The caller's input is wrong ([`ServiceError::InvalidParams`]).
#[must_use]
pub fn invalid_params(message: impl Into<String>) -> ServiceError {
    ServiceError::InvalidParams(message.into())
}

/// A write's repository error, classified by the front end as the MCP
/// server's `db_caller_error` classifies it ([`ServiceError::Write`]).
#[must_use]
pub fn db_caller_error(e: epigraph_db::DbError) -> ServiceError {
    ServiceError::Write(e)
}

/// The caller-facing text of a refusal the codebase authored, or `None`.
///
/// Four shapes qualify:
///
/// * a `sqlx::Error::Database` (bare or inside `DbError::QueryFailed`) whose
///   own message opens with a schema refusal code ([`coded`]: `FA07: ...`,
///   `CX02: ...`), the convention the migrations' `RAISE EXCEPTION` refusals
///   follow. This arm reads the database's MESSAGE (not the driver's
///   wrapping of it), and only that message is returned.
/// * `DbError::Refused { message, .. }`, the variant the repo layer builds for
///   its own refusals (`mark_duplicate: canonical ... is not current`); every
///   such site in `epigraph-db` writes literal text and ids, no error. A
///   `sqlx::Error::Protocol`, bare or `?`-converted into
///   `DbError::QueryFailed`, does not qualify: `epigraph-engine` stringifies
///   other errors into that variant and sqlx raises its own protocol errors
///   through it (backlog e0f0cb68).
/// * a coded write-authority refusal the central conversion classified
///   ([`write_authority_refusal_text`]: RVK01/RVK02, OPL01/OPL02, ROL01).
///   The same database refusal raw (`sqlx::Error`) is the first shape, so a
///   repository that returns `DbError` must not turn the caller's remedy into
///   the redacted fault (backlog 9122935f); OPL02 is the fixed text, so the
///   human operator's id stays in the log.
/// * `DbError::CheckViolation` (a 23514) whose message opens with a reviewed
///   caller code (`epigraph_db::caller_refusal_code`: TEN07, TEN09, TEN10).
///   Any other CHECK failure is redacted.
///
/// A designed refusal without a code (a `RAISE` that names no code) is
/// redacted like any other error: that fails closed.
#[must_use]
pub fn designed_refusal(e: &dyn std::any::Any) -> Option<String> {
    let database = |s: &sqlx::Error| match s {
        sqlx::Error::Database(d) if coded(d.message()) => Some(d.message().to_string()),
        _ => None,
    };
    if let Some(db) = e.downcast_ref::<epigraph_db::DbError>() {
        return match db {
            epigraph_db::DbError::Refused { message, .. } => Some(message.clone()),
            epigraph_db::DbError::QueryFailed { source } => database(source),
            epigraph_db::DbError::CheckViolation { message, .. } => {
                epigraph_db::caller_refusal_code(message).map(|_| message.clone())
            }
            other => write_authority_refusal_text(other),
        };
    }
    e.downcast_ref::<sqlx::Error>().and_then(database)
}

/// The OPL02 text every MCP surface answers in place of the database's words,
/// which name the agent's human operator ("... belongs to human operator
/// <id>"): a human's id is a disclosure the human-identity rule keeps to
/// readers it admits (spec 2026-11-24, row I3; finding L8). The REST surface
/// answers the same fixed text (`epigraph-api/src/errors.rs`); the ids stay in
/// the server log.
pub const OPERATOR_SCOPE_REFUSED_TEXT: &str = "OPL02: the write is outside the groups its human \
     operator holds writer/admin membership in, or names an author that belongs to another \
     human than the caller's; an agent writes only where its own operator writes, and only in \
     its own human's name. Nothing was written.";

/// The caller-facing text of a coded write-authority refusal that
/// `From<sqlx::Error> for DbError` classified from the refusal registry, or
/// `None`. One mapping for the MCP server's `db_caller_error`
/// (`INVALID_REQUEST`), [`designed_refusal`] (what its `internal_error`
/// relays) and its `write_authority_caller_error`, and for [`caller_text`]:
///
/// * migration 105's RVK01/RVK02: the database's message, as written;
/// * migration 122's OPL01 and 166's ROL01: the variant's rendering, the
///   database's message with its code and the fix;
/// * OPL02: [`OPERATOR_SCOPE_REFUSED_TEXT`], never the database's words.
///
/// `ElevatedReadOnly` is not here: it is the scoped pool's own refusal, never
/// a database refusal, and only the MCP server's `db_caller_error` (and
/// [`caller_text`], as it does) answers it.
#[must_use]
pub fn write_authority_refusal_text(e: &epigraph_db::DbError) -> Option<String> {
    use epigraph_db::DbError as D;
    match e {
        D::MembershipRevoked { message } | D::PersonalGroupNotOwned { message } => {
            Some(message.clone())
        }
        D::OperatorLinkRequired { .. } | D::RoleHolderRequired { .. } => Some(e.to_string()),
        D::OperatorScopeRefused { .. } => Some(OPERATOR_SCOPE_REFUSED_TEXT.to_string()),
        _ => None,
    }
}

/// Log a designed refusal a front end is about to send as written
/// (backlog 365e0749): `warn`, target `mcp.internal_error`, with the fields
/// and message the HTTP mapper (`From<DbError> for ApiError`) logs for the
/// same refusal, so an operator finds it in the MCP journal too.
///
/// * a coded database refusal: `detail` (its message) and `db_detail`, the
///   database's DETAIL, which the reply withholds (migration 176 moved
///   disclosure-sensitive text there), so the log is the only place it is
///   kept;
/// * a repo-authored `DbError::Refused`: `?kind` and `detail`.
pub fn log_designed_refusal(e: &dyn std::any::Any, text: &str) {
    let source = match e.downcast_ref::<epigraph_db::DbError>() {
        Some(epigraph_db::DbError::Refused { kind, .. }) => {
            tracing::warn!(
                target: "mcp.internal_error",
                ?kind,
                detail = %text,
                "the repository refused the request"
            );
            return;
        }
        Some(epigraph_db::DbError::QueryFailed { source }) => Some(source),
        // A classified write-authority refusal: the database's own words
        // (OPL02's human id included, which `text` withholds).
        Some(db) if write_authority_refusal_text(db).is_some() => {
            tracing::warn!(
                target: "mcp.internal_error",
                detail = %db,
                "the database refused the writer's authority"
            );
            return;
        }
        Some(_) => None,
        None => e.downcast_ref::<sqlx::Error>(),
    };
    let db_detail = source
        .and_then(sqlx::Error::as_database_error)
        .and_then(|d| d.try_downcast_ref::<sqlx::postgres::PgDatabaseError>())
        .and_then(sqlx::postgres::PgDatabaseError::detail);
    tracing::warn!(
        target: "mcp.internal_error",
        detail = %text,
        db_detail = ?db_detail,
        "the database refused the request"
    );
}

/// Whether a database message opens with a schema refusal code: two to five
/// ASCII capitals, two digits, a colon (`FA07: ...`), at the very start. The
/// grammar is [`epigraph_auth::claim_act::is_coded_refusal`], the one the
/// claim-act refusal kinds are classified by, so a code reads as a code on
/// every path.
#[must_use]
pub fn coded(message: &str) -> bool {
    epigraph_auth::claim_act::is_coded_refusal(message)
}

/// The text a caller reads of `e`: the message the MCP server's
/// `errors::from_service` answers it with, for a front end that prints text
/// and has no JSON-RPC code to carry (the `ingest-document` CLI, backlog
/// ac09c8d7). It logs what that mapping logs, under the same targets
/// (`mcp.internal_error` for a redacted cause). `epigraph-mcp`'s
/// `the_service_text_of_an_error_is_the_message_a_tool_answers` holds the two
/// to one text for every class of error.
#[must_use]
pub fn caller_text(e: ServiceError) -> String {
    match e {
        ServiceError::InvalidParams(m)
        | ServiceError::Denied(m)
        | ServiceError::NoWriteAuthority(m)
        | ServiceError::Internal(m) => m,
        ServiceError::InternalLogged { message, cause } => {
            tracing::error!(
                target: "mcp.internal_error",
                reply = %message,
                detail = %cause,
                "internal error"
            );
            message
        }
        ServiceError::Repository(epigraph_db::DbError::Refused { message, .. }) => message,
        ServiceError::Repository(epigraph_db::DbError::NotFound { entity, id }) => {
            format!("{entity} {id} not found")
        }
        ServiceError::Repository(e) | ServiceError::Write(e) => write_text(e),
        ServiceError::Fault(Fault::Db(e)) => fault_text(e),
        ServiceError::Fault(Fault::Sqlx(e)) => fault_text(e),
    }
}

/// [`caller_text`] of a write's repository error: the text of the MCP
/// server's `db_caller_error`.
fn write_text(e: epigraph_db::DbError) -> String {
    use epigraph_db::DbError;
    if let Some(text) = write_authority_refusal_text(&e) {
        tracing::warn!(detail = %e, "the database refused the writer's authority");
        return text;
    }
    match e {
        DbError::InvalidData { reason } => reason,
        e @ (DbError::WriteRefused { .. } | DbError::ElevatedReadOnly) => e.to_string(),
        // A supersede refusal or AGS01 is coded, so `fault_text` relays the
        // same words; answered here because `db_caller_error` logs neither.
        DbError::QueryFailed {
            source: sqlx::Error::Database(db),
        } if epigraph_db::supersede_refusal_code(db.message()).is_some()
            || epigraph_db::refusal_codes::lookup(&*db).map(|c| c.code)
                == Some(epigraph_db::refusal_codes::AGENT_SCOPE_REFUSED) =>
        {
            db.message().to_string()
        }
        other => fault_text(other),
    }
}

/// [`caller_text`] of a fault: the text of the MCP server's `internal_error`,
/// a refusal the codebase authored as written and anything else redacted.
fn fault_text<E: std::fmt::Display + 'static>(e: E) -> String {
    if let Some(text) = designed_refusal(&e) {
        log_designed_refusal(&e, &text);
        return text;
    }
    tracing::error!(target: "mcp.internal_error", detail = %e, "internal error");
    INTERNAL_ERROR_MESSAGE.to_string()
}

/// Parse a caller-supplied UUID; a malformed one is the caller's input,
/// [`ServiceError::InvalidParams`] `invalid UUID: <reason>`. The MCP crate's
/// `errors::parse_uuid` answers with this text.
///
/// # Errors
/// [`ServiceError::InvalidParams`] when `s` is not a UUID.
pub fn parse_uuid(s: &str) -> Result<uuid::Uuid, ServiceError> {
    uuid::Uuid::parse_str(s).map_err(|e| ServiceError::InvalidParams(format!("invalid UUID: {e}")))
}

/// A caller's `v` for parameter `name` when it is in `[0.0, 1.0]`, else
/// [`ServiceError::InvalidParams`] naming both: a strength or confidence the
/// caller sent is refused, never clamped (backlog 41cd11dd). The text is
/// `epigraph_core::validate_unit_interval`'s, which the MCP crate's
/// `errors::unit_interval` and the REST routes answer with too.
///
/// # Errors
/// [`ServiceError::InvalidParams`] when `v` is outside `[0.0, 1.0]`, `NaN` or
/// infinite.
pub fn unit_interval(name: &str, v: f64) -> Result<f64, ServiceError> {
    epigraph_core::validate_unit_interval(name, v)
        .map_err(|e| ServiceError::InvalidParams(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each class of service error maps to its own HTTP class: a caller error
    /// is a 400, a denial a 403, and a fault a 500, never a caller error.
    #[test]
    fn each_service_error_maps_to_its_own_http_class() {
        assert_eq!(
            http_class(&ServiceError::InvalidParams("bad".into())),
            HttpClass::BadRequest
        );
        assert_eq!(
            http_class(&ServiceError::Denied("not yours".into())),
            HttpClass::Forbidden
        );
        assert_eq!(
            http_class(&ServiceError::Internal("fault".into())),
            HttpClass::Internal
        );
        assert_eq!(
            http_class(&ServiceError::InternalLogged {
                message: "fault".into(),
                cause: "driver text".into()
            }),
            HttpClass::Internal
        );
        assert_eq!(
            http_class(&ServiceError::Fault(Fault::Sqlx(sqlx::Error::PoolTimedOut))),
            HttpClass::Internal
        );
    }

    /// A repository error is classified by what it is: an authority refusal is
    /// a denial, a missing row the caller's input, and a connection fault a
    /// server fault.
    #[test]
    fn a_repository_error_is_classified_by_its_type() {
        use epigraph_db::errors::RefusalKind;
        use epigraph_db::DbError;
        let class = |e| ServiceError::Repository(e).http_class();
        assert_eq!(class(DbError::ElevatedReadOnly), HttpClass::Forbidden);
        assert_eq!(
            class(DbError::Refused {
                kind: RefusalKind::Input,
                message: "x".into()
            }),
            HttpClass::BadRequest
        );
        assert_eq!(
            class(DbError::Refused {
                kind: RefusalKind::Authority,
                message: "x".into()
            }),
            HttpClass::Forbidden
        );
        assert_eq!(
            class(DbError::NotFound {
                entity: "claim".into(),
                id: uuid::Uuid::nil()
            }),
            HttpClass::BadRequest
        );
        assert_eq!(
            class(DbError::QueryFailed {
                source: sqlx::Error::PoolTimedOut
            }),
            HttpClass::Internal
        );
    }

    /// The three variants where this classification and the HTTP API's own
    /// `From<DbError> for ApiError` (404, 409, 400) part ways, as the doc of
    /// [`repository_class`] says. A change to either side must update that doc.
    #[test]
    fn where_the_classification_differs_from_the_api_status() {
        use epigraph_db::DbError;
        let class = |e| ServiceError::Repository(e).http_class();
        assert_eq!(
            class(DbError::NotFound {
                entity: "claim".into(),
                id: uuid::Uuid::nil()
            }),
            HttpClass::BadRequest
        );
        assert_eq!(
            class(DbError::Conflict { reason: "x".into() }),
            HttpClass::Internal
        );
        assert_eq!(
            class(DbError::DuplicateKey {
                entity: "x".into(),
                constraint: Some("x_key".into()),
            }),
            HttpClass::Internal
        );
    }

    /// A malformed UUID is the caller's input, with the text both transports
    /// answer.
    #[test]
    fn a_bad_uuid_is_invalid_params() {
        let e = parse_uuid("not-a-uuid").expect_err("not a UUID");
        assert!(matches!(e, ServiceError::InvalidParams(_)), "{e:?}");
        assert!(
            e.message().is_some_and(|m| m.starts_with("invalid UUID: ")),
            "{e:?}"
        );
        assert_eq!(
            parse_uuid(&uuid::Uuid::nil().to_string()).ok(),
            Some(uuid::Uuid::nil())
        );
    }

    /// A repository fault on a read is a fault, never a caller error.
    #[test]
    fn a_read_fault_is_a_fault() {
        let fault = db_fault(epigraph_db::DbError::QueryFailed {
            source: sqlx::Error::PoolTimedOut,
        });
        assert!(
            matches!(fault, ServiceError::Fault(Fault::Db(_))),
            "{fault:?}"
        );
        assert_eq!(fault.message(), None);
    }

    /// The designed message is the caller-facing text, unchanged, in `Display`
    /// too; a fault's text is not a caller message.
    #[test]
    fn the_message_is_the_text_the_caller_reads() {
        for e in [
            ServiceError::InvalidParams("a".into()),
            ServiceError::Denied("b".into()),
            ServiceError::NoWriteAuthority("n".into()),
            ServiceError::Internal("c".into()),
            ServiceError::InternalLogged {
                message: "d".into(),
                cause: "secret driver text".into(),
            },
        ] {
            assert_eq!(Some(e.to_string().as_str()), e.message());
        }
        assert_eq!(
            ServiceError::Fault(Fault::Sqlx(sqlx::Error::PoolTimedOut)).message(),
            None
        );
    }
}
