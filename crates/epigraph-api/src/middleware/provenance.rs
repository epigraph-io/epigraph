//! Provenance recording for write operations.
//!
//! Called by handlers after a successful write to record
//! the chain of custody in the provenance log.

use uuid::Uuid;

use crate::errors::ApiError;
use crate::middleware::bearer::AuthContext;

/// The session a provenance row is written on (see [`record_provenance`]).
#[cfg(feature = "db")]
#[derive(Clone, Copy, Debug)]
pub enum ProvenanceSession<'a> {
    /// The caller's viewer: the row is written on its own transaction stamped
    /// from it (`AppState::write_as`).
    Viewer(&'a epigraph_db::visibility::Viewer),
    /// The raw pool, ONLY for a kind migration 421 stamps public whatever the
    /// record ([`PUBLIC_ONLY_KIND`], `analysis`: `analyses` carries no
    /// tenancy), whose handler has no viewer. Any other kind is refused here
    /// rather than silently dropped by the database.
    PublicKindPool(&'a sqlx::PgPool),
}

/// Records provenance for a mutation. Pass `Some(&diff)` for PATCH operations.
///
/// The row is written after the record's write has committed, on `session`:
/// since migration 421 (backlog 95c3f4fc) `provenance_log` is FORCEd row
/// security, its stamp gives the row the record's pair, and its INSERT policy
/// admits the row only when the session reads that record, so on the
/// unstamped pool every row about a group record would be refused. A refusal
/// here never undoes the record's write: callers log it, as before.
#[cfg(feature = "db")]
#[allow(clippy::too_many_arguments)]
pub async fn record_provenance(
    state: &crate::state::AppState,
    session: ProvenanceSession<'_>,
    auth: &AuthContext,
    record_type: &str,
    record_id: Uuid,
    action: &str,
    content_hash: &[u8],
    provenance_sig: &[u8],
    patch_payload: Option<&serde_json::Value>,
) -> Result<Uuid, ApiError> {
    use epigraph_db::repos::provenance::{ProvenanceRepository, AUTO_POLICY_AUTHORIZER_ID};

    let principal_id = auth.owner_id.unwrap_or(auth.client_id);
    let scopes_used: Vec<String> = auth.scopes.clone();
    let failed = |e: epigraph_db::DbError| ApiError::InternalError {
        message: format!("Failed to record provenance: {e}"),
    };

    match session {
        ProvenanceSession::Viewer(viewer) => {
            let mut tx = state.write_as(viewer, "record_provenance").await?;
            let id = ProvenanceRepository::append_conn(
                &mut tx,
                record_type,
                record_id,
                action,
                auth.client_id,
                principal_id,
                &[AUTO_POLICY_AUTHORIZER_ID],
                "auto_policy",
                content_hash,
                provenance_sig,
                auth.jti,
                &scopes_used,
                patch_payload,
            )
            .await
            .map_err(failed)?;
            tx.commit().await.map_err(failed)?;
            Ok(id)
        }
        ProvenanceSession::PublicKindPool(pool) => {
            if record_type != PUBLIC_ONLY_KIND {
                return Err(ApiError::InternalError {
                    message: format!(
                        "Failed to record provenance: a {record_type} row needs the caller's \
                         viewer"
                    ),
                });
            }
            ProvenanceRepository::append(
                pool,
                record_type,
                record_id,
                action,
                auth.client_id,
                principal_id,
                &[AUTO_POLICY_AUTHORIZER_ID],
                "auto_policy",
                content_hash,
                provenance_sig,
                auth.jti,
                &scopes_used,
                patch_payload,
            )
            .await
            .map_err(failed)
        }
    }
}

/// The one record kind migration 421 stamps public whatever the record, so
/// its row may be written on the raw pool.
#[cfg(feature = "db")]
pub const PUBLIC_ONLY_KIND: &str = "analysis";
