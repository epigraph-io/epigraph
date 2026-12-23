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
