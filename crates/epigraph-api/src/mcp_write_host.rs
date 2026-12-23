//! What the HTTP API lends the service crate's WRITE operations (backlog
//! fff61b9e): the context an MCP write tool's core runs in, built from the
//! request's [`AppState`] instead of an MCP server.
//!
//! # Who authors, who signs
//!
//! The AUTHOR is the caller: a core resolves it from the request's verified
//! token (`Ctx::write_identity`), stamps its transaction with that agent and
//! writes only where that agent may. The SIGNER is the API's own key
//! ([`crate::edge_signer`]), which attests the row and its edges and is never
//! the author. An API signature is therefore never an MCP one, and a claim
//! authored over HTTP verifies against the agent its `signer_id` names.
//!
//! # No key, no write
//!
//! The older HTTP writers write UNSIGNED edges when no key is configured. The
//! cores this host runs always sign, so an API with no key refuses them with a
//! 503 before anything is read or written ([`McpWriteHost::from_state`]).
//!
//! # Its own file
//!
//! This is the one place in this crate that builds a [`Ctx`] (the
//! `ingest-document` CLI, which authors as its own signer, has the only other
//! outside the service and MCP crates);
//! `epigraph-mcp/tests/write_identity_ratchet.rs` holds it to that.
//! A handler passes `Some(&auth)`, which it takes from the scope extractor (a
//! request with no token is already refused there). One that passed none would
//! be refused too: the context only attests, so it never authors as itself.

// UNSCOPED-POOL-EXEMPT: The bootstrap of the author's stamp, circular as in `middleware/bearer.rs`.
// The pool handed to the `Ctx` resolves the author's viewer, and the owner group with its team write
// grant, that the write transaction is then stamped from. No tenancy statement runs on it.

use epigraph_service::claims::EmbeddingSource;
use epigraph_service::ingest::IngestHost;
use epigraph_service::{Ctx, ServiceError, ServiceHost};
use uuid::Uuid;

use crate::errors::ApiError;
use crate::state::AppState;

/// The `service` a write twin's 503 names when the API holds no signing key.
pub const NO_SIGNING_KEY: &str =
    "entity signing (this API has no signing key configured, and this operation signs what it \
     writes; nothing was written)";

/// The `service` a write twin's 503 names when the API has no tenancy-aware
/// pool.
pub const NO_SCOPED_POOL: &str =
    "tenancy-scoped writes (this API has no scoped pool; nothing was written)";

/// [`AppState`] as a host of the service crate's write operations.
#[derive(Clone)]
pub struct McpWriteHost {
    ctx: Ctx,
    state: AppState,
}

impl McpWriteHost {
    /// The host for `state`, one per request (its parts are shared handles).
    ///
    /// # Errors
    /// [`ApiError::ServiceUnavailable`] when the API has no signing key
    /// ([`NO_SIGNING_KEY`]) or no `ScopedPool` ([`NO_SCOPED_POOL`]).
    pub fn from_state(state: &AppState) -> Result<Self, ApiError> {
        let signer = state
            .edge_signer
            .as_ref()
            .ok_or_else(|| ApiError::ServiceUnavailable {
                service: NO_SIGNING_KEY.to_string(),
            })?;
        let scoped = state
            .scoped
            .clone()
            .ok_or_else(|| ApiError::ServiceUnavailable {
                service: NO_SCOPED_POOL.to_string(),
            })?;
        Ok(Self {
            ctx: Ctx::for_attesting_signer(
                state.db_pool.clone(),
                scoped,
                signer.shared_key(),
                signer.signer_id(),
            ),
            state: state.clone(),
        })
    }
}

impl ServiceHost for McpWriteHost {
    type Error = ServiceError;

    fn ctx(&self) -> &Ctx {
        &self.ctx
    }

    fn service_error(e: ServiceError) -> ServiceError {
        e
    }
}

/// The vector is STORED, so it comes from the storing accessor: a process
/// whose provider does not own the column (Jina, the mock) embeds nothing.
impl EmbeddingSource for McpWriteHost {
    async fn generate_embedding(&self, text: &str) -> Result<Vec<f32>, String> {
        let Some(embedder) = self.state.storing_embedding_service() else {
            return Err("this API has no embedding service that may store claim vectors".into());
        };
        embedder.generate(text).await.map_err(|e| e.to_string())
    }
}

impl IngestHost for McpWriteHost {
    fn embeddings_disabled(&self) -> bool {
        self.state.storing_embedding_service().is_none()
    }

    /// The walk's store path on a DECLARED privileged pool. This host always
    /// has a `ScopedPool` and never declares one, so the walk stores through
    /// the author's stamp instead; nothing is stored here.
    async fn embed_and_store(&self, claim_id: Uuid, _text: &str) -> bool {
        tracing::error!(%claim_id, "the API has no privileged embedding store; no vector stored");
        false
    }
}
