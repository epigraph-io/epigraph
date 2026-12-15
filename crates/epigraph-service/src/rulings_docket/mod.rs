//! The Rulings Docket core, shared by the HTTP docket routes (`epigraph-api`
//! `routes/rulings_docket.rs` and `routes/rulings_record.rs`) and the MCP
//! docket tools (`epigraph-mcp` `tools/docket.rs`).
//!
//! * [`read`]: the docket list, one item with its history, and the conflict
//!   clusters (wave W01's read API). It writes nothing.
//! * [`record`]: an operator ruling and a dossier on a docket item, each a
//!   team-owned, caller-authored claim linked to its item (wave W03's write
//!   API), and the decision item an agent files with its dossier.
//!
//! Every function runs on a connection the front end opened: a viewer-stamped
//! read, or a transaction stamped from the caller. A front end never builds a
//! companion claim, label or edge by hand: the docket counts a ruling or a
//! dossier only when it is exactly the claim [`record`] writes.
//!
//! Errors are [`DocketError`], whose classes are the HTTP statuses the routes
//! answer (400, 401, 403, 404, 409, 500), so moving the core here changed no
//! route's answer.

pub mod read;
pub mod record;

pub use epigraph_db::repos::rulings_docket::{CONFLICT_LABEL, DOCKET_LABELS};

/// The failure of a docket operation, by the class the routes answer it
/// with. Every `String` is designed, caller-facing text; [`Self::Db`] is a
/// repository error the front end classifies by type.
#[derive(Debug, thiserror::Error)]
pub enum DocketError {
    /// The request is malformed (HTTP 400 `ValidationError` on `field`).
    #[error("{field}: {reason}")]
    Invalid {
        /// The offending field.
        field: String,
        /// Why it is refused.
        reason: String,
    },
    /// The token names no principal (HTTP 401).
    #[error("{0}")]
    Unauthorized(String),
    /// The caller may not do this (HTTP 403).
    #[error("{0}")]
    Forbidden(String),
    /// A stamped write the database refused with `42501` (HTTP 403); the
    /// value names what was being written.
    #[error("no write authority over the group that owns this {0}; nothing was written")]
    WriteRefused(&'static str),
    /// The entity is absent or not visible to the caller (HTTP 404).
    #[error("{entity} {id} not found")]
    NotFound {
        /// What was looked up.
        entity: String,
        /// Its id.
        id: String,
    },
    /// The request conflicts with a record the caller already made (HTTP
    /// 409).
    #[error("{0}")]
    Conflict(String),
    /// A server fault whose text is designed (HTTP 500).
    #[error("{0}")]
    Internal(String),
    /// A repository error; the front end classifies it by type.
    #[error(transparent)]
    Db(#[from] epigraph_db::DbError),
}

impl DocketError {
    pub(crate) fn invalid(field: &str, reason: impl Into<String>) -> Self {
        Self::Invalid {
            field: field.to_string(),
            reason: reason.into(),
        }
    }
}
