//! The ONE reading of "which transport is this tool call on, and what does
//! that change about who may touch a row" (backlog c1fc8d8c).
//!
//! # Where the transport is decided, and what this type is not yet
//!
//! `server.rs::call_tool` decides the transport per request: an HTTP request
//! carries `http::request::Parts` (`is_http_call`), and only an HTTP request
//! can hand a tool an `AuthContext` (copied out of those `Parts` into the
//! tool's extensions). An HTTP request WITHOUT one never reaches a tool: the
//! `is_http_call` gate's `enforce_tool_scope` refuses it before dispatch
//! (`tests/http_calls_cannot_reach_a_tool_without_an_auth_context.rs` pins
//! that). So the `Option<&AuthContext>` a tool receives carries that decision:
//!
//! * `Some(auth)`: the authenticated (HTTP) transport, the caller named by its
//!   token;
//! * `None`: stdio, where the process that spawned the server is the trust
//!   boundary, and the operator CLIs that drive the tool functions directly.
//!
//! [`CallerAuthority`] names that answer, so every transport-dependent rule
//! that moved onto it asks one predicate ([`CallerAuthority::is_http`] /
//! [`CallerAuthority::is_stdio`]) or one gate ([`CallerAuthority::must_own`])
//! instead of an ad hoc `auth.is_some()`. `tests/caller_authority_ratchet.rs`
//! keeps those ad hoc tests from coming back.
//!
//! It is NOT yet resolved once: each site rebuilds it with
//! [`CallerAuthority::of`] from the `Option` it was handed, and `call_tool`
//! still builds its own, parallel `server::ToolCaller` (`Stdio` /
//! `Http(Option<&AuthContext>)`) for the `tool.invoked` events. Resolving one
//! value in `call_tool`, folding the two types together, and moving the
//! remaining `let Some(..) = auth else` transport branches onto it is the open
//! half of backlog c1fc8d8c.
//!
//! # The rules it carries
//!
//! * **Over HTTP the caller must own the row** it mutates where a tool asks
//!   (`patch_claim`, `update_labels`, a label merge through
//!   `update_with_evidence`, `set_source_reliability`, `plan_label_dedup`'s
//!   prediction): [`CallerAuthority::must_own`] runs
//!   `tools::claims::require_owner_or_admin`. On stdio those gates are open
//!   (batch H-b left stdio unchanged); the retirement label is gated on every
//!   transport by its own gate, which does not go through this type.
//! * **Over HTTP a row is attributed to its caller**: a caller-named owner or
//!   actor that is not the caller is refused (`create_perspective`,
//!   `publish_event`); stdio keeps the parameter as given.
//!
//! The type changes no decision: every site it replaced tested
//! `auth.is_some()` / `auth.is_none()` (or matched on `auth`) and now asks the
//! same question by name.

use epigraph_auth::AuthContext;
use rmcp::ErrorData as McpError;

use crate::server::EpiGraphMcpFull;
use crate::tools::claims::OwnershipGrant;
use crate::write_identity::WriteIdentity;

/// The transport a tool call runs on, read off the `Option<&AuthContext>`
/// `call_tool` handed the tool (see the module doc), with the caller's token
/// on the authenticated one.
#[derive(Debug, Clone, Copy)]
pub enum CallerAuthority<'a> {
    /// No `AuthContext`: stdio, or an operator CLI driving a tool function.
    Stdio,
    /// The authenticated transport, with the request's `AuthContext`.
    Http(&'a AuthContext),
}

impl<'a> CallerAuthority<'a> {
    /// The authority of a tool call handed `auth` by `call_tool`.
    #[must_use]
    pub fn of(auth: Option<&'a AuthContext>) -> Self {
        match auth {
            Some(auth) => Self::Http(auth),
            None => Self::Stdio,
        }
    }

    /// Whether the call came over stdio (no `AuthContext`).
    #[must_use]
    pub fn is_stdio(self) -> bool {
        matches!(self, Self::Stdio)
    }

    /// Whether the call came over the authenticated transport.
    #[must_use]
    pub fn is_http(self) -> bool {
        matches!(self, Self::Http(_))
    }

    /// The caller's token, on the authenticated transport.
    #[must_use]
    pub fn auth(self) -> Option<&'a AuthContext> {
        match self {
            Self::Http(auth) => Some(auth),
            Self::Stdio => None,
        }
    }

    /// The transport's name as audit records persist it (`"http"` /
    /// `"stdio"`, e.g. the `transport` field of a workflow caller-write
    /// security event). Stable: stored rows are read back by it.
    #[must_use]
    pub fn transport_label(self) -> &'static str {
        match self {
            Self::Http(_) => "http",
            Self::Stdio => "stdio",
        }
    }

    /// "Over HTTP the caller must own the row; stdio is ungated."
    ///
    /// Over HTTP: `tools::claims::require_owner_or_admin` for `row_author`
    /// (its admin, author, operator and delegate arms), answered as
    /// `Some(grant)`, and its refusal as the error. On stdio: `None`, no
    /// question asked and nothing read (a gate that must also hold on stdio,
    /// such as the retirement label's, calls `require_owner_or_admin`
    /// itself).
    ///
    /// `conn` is the act's own transaction, as `require_owner_or_admin`
    /// requires (its link arms lock on it).
    ///
    /// # Errors
    ///
    /// Whatever `require_owner_or_admin` returns over HTTP: its ownership
    /// refusal, or an internal error when an arm's read fails.
    pub(crate) async fn must_own(
        self,
        server: &EpiGraphMcpFull,
        conn: &mut sqlx::PgConnection,
        caller: WriteIdentity,
        row_author: uuid::Uuid,
    ) -> Result<Option<OwnershipGrant>, McpError> {
        match self {
            Self::Http(auth) => crate::tools::claims::require_owner_or_admin(
                server,
                conn,
                Some(auth),
                caller,
                row_author,
            )
            .await
            .map(Some),
            Self::Stdio => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use epigraph_auth::{AdminScopePosture, ClientType};
    use uuid::Uuid;

    fn token() -> AuthContext {
        AuthContext {
            client_id: Uuid::new_v4(),
            agent_id: Some(Uuid::new_v4()),
            owner_id: None,
            client_type: ClientType::Agent,
            scopes: vec!["claims:write".to_string()],
            jti: Uuid::new_v4(),
            family_id: None,
            elevation_claim: None,
            elevation: None,
            admin_scopes: AdminScopePosture::Unarmed,
            delegated_by: None,
        }
    }

    #[test]
    fn no_auth_context_is_stdio() {
        let authority = CallerAuthority::of(None);
        assert!(authority.is_stdio());
        assert!(!authority.is_http());
        assert!(authority.auth().is_none());
        assert_eq!(authority.transport_label(), "stdio");
    }

    #[test]
    fn an_auth_context_is_the_authenticated_transport_and_carries_that_token() {
        let auth = token();
        let authority = CallerAuthority::of(Some(&auth));
        assert!(authority.is_http());
        assert!(!authority.is_stdio());
        assert_eq!(authority.auth().map(|a| a.jti), Some(auth.jti));
        assert_eq!(authority.transport_label(), "http");
    }
}
