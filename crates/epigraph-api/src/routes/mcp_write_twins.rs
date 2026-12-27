//! HTTP twins of MCP WRITE tools that had no `/api/v1` route (backlog
//! fff61b9e; the Explorer spec, 2026-09-15, section 8.2):
//!
//! | route | MCP tool |
//! |---|---|
//! | `POST /api/v1/ingest/document` | `ingest_document_inline` |
//! | `POST /api/v1/ingest/document/spine` | `ingest_document_spine` |
//!
//! # One implementation, two surfaces
//!
//! Each handler deserializes the tool's own parameter type, runs the request
//! the tool runs (`epigraph_service::ingest::{prepare_ingest,
//! ingest_document_spine_request}`) and serializes the tool's own answer. No
//! query, validation or tenancy decision is made in this file.
//!
//! The caller is the author; the API's own key signs
//! ([`crate::mcp_write_host`]). Each route takes the scope of its tool's entry
//! in `epigraph_service::catalog::SCOPE_MAP` through the scope extractor, so a
//! token without it is a 403 before the body is parsed. A token carrying an
//! elevation claim is refused by the elevated-access layer, as the tools
//! refuse one: elevation is read-only.
//!
//! # `/api/v1/ingest/document` is not `/ingest/paper`
//!
//! `POST /api/v1/ingest/paper` takes a PDF and queues an extraction job for an
//! administrator. This takes an extraction that is already structured.
//!
//! # Waited for, or queued
//!
//! As for the tool, the walk runs in the request unless `wait` is `false`:
//! then the answer is a 202 with the tool's `queued` body. A waited walk runs in
//! a task of its own, so a request dropped while it runs does not cut it short.
//! Both kinds count against [`AppState::ingest_walks`], which allows a fixed
//! number at once and one per author; a walk past either limit is a 503 with
//! `Retry-After`. The embeddings a walk leaves behind do not count: they take a
//! connection only to store each vector.
//!
//! # When the process stops
//!
//! A request whose client is still connected gets the server's grace period to
//! finish. The API waits for no other walk, so a queued one, or one whose client
//! has gone, is cut at exit. Before the walk's commit nothing is written and the
//! document must be sent again. After it the claims stay, and their vectors with
//! them (the database queued an embedding job for each), but the belief rows,
//! which a second transaction writes, are lost.
//!
//! # Not routed
//!
//! `ingest_document` reads a path on the serving process's own disk, and
//! `sweep_semantic_duplicates` runs on a privileged maintenance session as the
//! server's own agent. Neither has a route; the spec's section 8.2 proposes that
//! neither gets one.

use axum::{extract::State, http::StatusCode, Json};
use tracing::Instrument;
use uuid::Uuid;

use crate::errors::ApiError;
use crate::ingest_walks::{IngestWalks, WalkPermit, WalkRefused};
use crate::mcp_write_host::McpWriteHost;
use crate::middleware::bearer::{RequireScopeWrite, ViewerExtractor};
use crate::state::AppState;
use epigraph_db::DbError;
use epigraph_service::errors::{Fault, ServiceError};
use epigraph_service::ingest::{
    IngestDocumentInlineParams, IngestDocumentSpineParams, IngestDocumentSpineResponse,
};

/// Every twin here: its route, and the MCP tool it answers for. Each handler
/// takes [`RequireScopeWrite`], which must be the tool's scope (unit test
/// `every_write_twin_requires_its_tools_scope`).
pub const TWINS: &[(&str, &str)] = &[
    ("POST /api/v1/ingest/document", "ingest_document_inline"),
    (
        "POST /api/v1/ingest/document/spine",
        "ingest_document_spine",
    ),
];

/// A write core's error over HTTP. A refusal with designed text is a 400 or a
/// 403 carrying it verbatim, as the tool answers it. A repository error is
/// answered as every HTTP write route answers one (`ApiError::from`: a coded
/// refusal by its class, anything else redacted), except for the two whose MCP
/// answer that mapping would change:
///
/// * `InvalidData` keeps the tool's text, as a plain 400;
/// * `NotFound` is a fault, not a 404: a write core answers a row the CALLER
///   named and cannot read with designed text of its own, so one that reaches
///   here is a row the server expected, and its id stays in the log.
fn from_service(e: ServiceError) -> ApiError {
    match e {
        ServiceError::InvalidParams(message) => ApiError::BadRequest { message },
        ServiceError::Denied(reason) | ServiceError::NoWriteAuthority(reason) => {
            ApiError::Forbidden { reason }
        }
        ServiceError::Internal(message) => ApiError::InternalError { message },
        ServiceError::InternalLogged { message, cause } => ApiError::InternalError {
            message: format!("{message}: {cause}"),
        },
        ServiceError::Repository(e)
        | ServiceError::Write(e)
        | ServiceError::Fault(Fault::Db(e)) => match e {
            DbError::InvalidData { reason } => ApiError::BadRequest { message: reason },
            e @ DbError::NotFound { .. } => ApiError::InternalError {
                message: e.to_string(),
            },
            e => ApiError::from(e),
        },
        ServiceError::Fault(Fault::Sqlx(e)) => ApiError::from(DbError::from(e)),
    }
}

/// `e` with `note` appended to the text its body carries; a redacted fault has
/// a fixed body and is returned unchanged.
fn with_note(e: ApiError, note: &str) -> ApiError {
    match e {
        ApiError::BadRequest { message } => ApiError::BadRequest {
            message: format!("{message}. {note}"),
        },
        ApiError::Forbidden { reason } => ApiError::Forbidden {
            reason: format!("{reason}. {note}"),
        },
        // A lost lock conflict says itself that nothing was written, and a
        // client knows it by its whole text.
        ApiError::Conflict { reason } if !epigraph_core::lock_conflict::is_answer(&reason) => {
            ApiError::Conflict {
                reason: format!("{reason}. {note}"),
            }
        }
        other => other,
    }
}

/// The text of the 503 a walk gets when as many run as may.
pub const TOO_MANY_WALKS: &str =
    "document ingest (as many documents are being ingested as this API runs at once; nothing was \
     written, send the request again later)";

/// The text of the 503 a walk gets while another of the same author's runs.
pub const AUTHOR_WALK_RUNNING: &str =
    "document ingest (a document you sent is still being ingested, even if its request was \
     dropped, and this API runs one at a time for each author; nothing was written, send the \
     request again later)";

/// The `Retry-After` of both 503s, in seconds. A walk's length depends on its
/// document, so this is a polling interval, not an estimate.
pub const WALK_RETRY_AFTER_SECS: u32 = 15;

/// `author`'s permit for one walk from [`AppState::ingest_walks`], or a 503 at
/// once: a walk that waited for its turn would keep its caller, and its
/// document in memory, waiting too.
///
/// `author` is the token's agent, which is who the walk writes as. The viewer
/// extractor has already refused a token that names none.
fn walk_permit(walks: &IngestWalks, author: Option<Uuid>) -> Result<WalkPermit, ApiError> {
    let author = author.ok_or_else(|| ApiError::Unauthorized {
        reason: "the token names no agent to author the document".to_string(),
    })?;
    walks.try_start(author).map_err(|refused| {
        tracing::warn!(%author, ?refused, "document ingest refused");
        ApiError::Busy {
            service: match refused {
                WalkRefused::AuthorBusy => AUTHOR_WALK_RUNNING,
                WalkRefused::Full => TOO_MANY_WALKS,
            },
            retry_after_secs: WALK_RETRY_AFTER_SECS,
        }
    })
}

/// Run a waited walk in a task of its own, in the request's span, and wait for
/// its answer.
///
/// A client that disconnects, or the serving layer's request timeout, drops
/// the handler's future. A walk awaited in it would stop at whatever point it
/// had reached, and past the commit that leaves claims whose belief rows and
/// embeddings were never written. Dropping a `JoinHandle` detaches the task
/// instead, so the walk goes on without its client, as the tool's does. Only the
/// process stopping cuts it (module docs).
///
/// The task keeps `permit`, so a walk whose request is gone still counts
/// against the limit while it runs.
async fn to_completion<T: Send + 'static>(
    permit: WalkPermit,
    walk: impl std::future::Future<Output = Result<T, ApiError>> + Send + 'static,
) -> Result<T, ApiError> {
    let task = async move {
        let answer = walk.await;
        drop(permit);
        answer
    };
    tokio::spawn(task.instrument(tracing::Span::current()))
        .await
        .map_err(|e| ApiError::InternalError {
            message: format!("the document-ingest task: {e}"),
        })?
}

/// `POST /api/v1/ingest/document`: MCP `ingest_document_inline`.
pub async fn ingest_document_inline(
    RequireScopeWrite(auth): RequireScopeWrite,
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Json(params): Json<IngestDocumentInlineParams>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let host = McpWriteHost::from_state(&state)?;
    let (extraction, options) = params.into_parts();
    let (prepared, viewer) = epigraph_service::ingest::prepare_ingest(
        &host,
        &viewer,
        "ingest_document_inline",
        extraction,
        options,
        Some(&auth),
    )
    .await
    .map_err(from_service)?;
    // After every refusal the preflight makes, so a 503 never hides one.
    let permit = walk_permit(&state.ingest_walks, auth.agent_id)?;
    if !prepared.waits() {
        return Ok((
            StatusCode::ACCEPTED,
            Json(prepared.queue(&host, viewer, Some(&auth), permit)),
        ));
    }
    let answer = to_completion(permit, async move {
        prepared
            .run(&host, &viewer, Some(&auth))
            .await
            .map_err(|e| with_note(from_service(e), &prepared.nothing_written_note()))
    })
    .await?;
    let answer = serde_json::to_value(answer).map_err(|e| ApiError::InternalError {
        message: format!("serialize the ingest answer: {e}"),
    })?;
    Ok((StatusCode::OK, Json(answer)))
}

/// `POST /api/v1/ingest/document/spine`: MCP `ingest_document_spine`.
pub async fn ingest_document_spine(
    RequireScopeWrite(auth): RequireScopeWrite,
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Json(params): Json<IngestDocumentSpineParams>,
) -> Result<Json<IngestDocumentSpineResponse>, ApiError> {
    let host = McpWriteHost::from_state(&state)?;
    // Its preflight is part of the walk, so a 503 can come before a 400 here.
    let permit = walk_permit(&state.ingest_walks, auth.agent_id)?;
    to_completion(permit, async move {
        epigraph_service::ingest::ingest_document_spine_request(&host, &viewer, params, Some(&auth))
            .await
            .map(Json)
            .map_err(from_service)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_write_twin_requires_its_tools_scope() {
        for (route, tool) in TWINS {
            assert_eq!(
                epigraph_service::catalog::required_scope(tool),
                Some("claims:write"),
                "{route} takes RequireScopeWrite, which must be `{tool}`'s scope"
            );
        }
    }

    /// A row the server expected and did not find is a redacted fault, and a
    /// driver error never reaches a body.
    #[test]
    fn a_fault_is_redacted_and_a_refusal_is_not() {
        let missing = from_service(ServiceError::Write(DbError::NotFound {
            entity: "claim".into(),
            id: uuid::Uuid::nil(),
        }));
        assert!(
            matches!(missing, ApiError::InternalError { .. }),
            "{missing:?}"
        );
        let invalid = with_note(
            from_service(ServiceError::Write(DbError::InvalidData {
                reason: "bad axis".into(),
            })),
            "Nothing was written.",
        );
        assert!(
            matches!(&invalid, ApiError::BadRequest { message }
                if message == "bad axis. Nothing was written."),
            "{invalid:?}"
        );
        let busy = with_note(
            from_service(epigraph_service::errors::internal_error(
                epigraph_db::bulk_claims_refusal(),
            )),
            "Nothing was written.",
        );
        assert!(
            matches!(&busy, ApiError::Conflict { reason }
                if reason == epigraph_db::BULK_CLAIMS_RETRY),
            "{busy:?}"
        );
        let denied = from_service(ServiceError::Write(DbError::Refused {
            kind: epigraph_db::RefusalKind::Authority,
            message: "not yours".into(),
        }));
        assert!(
            matches!(&denied, ApiError::Forbidden { reason } if reason == "not yours"),
            "{denied:?}"
        );
    }
}
