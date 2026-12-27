//! `POST /api/v1/search/sketch`: an image (a drawn sketch, a cropped plot)
//! as the query, answered with the readable claims whose FIGURE evidence is
//! nearest to it by embedding similarity (backlog c5f3bf83).
//!
//! # The query vector comes from the multimodal provider, or not at all
//!
//! The image is embedded with `MultimodalEmbeddingService::generate_from_image`,
//! the call `submit_packet` uses for a figure's image, reached through the
//! QUERY accessor `AppState::embedding_service()`. A process whose provider is
//! text-only (OpenAI, the text mock) has no image embedder, and this route
//! answers 503 naming that, rather than embedding the base64 text or falling
//! back to a mock vector: either would rank figures against a vector from a
//! different space and return confident nonsense.
//!
//! A process whose DECLARED provider does not own the stored vector columns
//! (`AppState::may_store_embeddings` is false: Jina today) answers 503 too,
//! before any embed call, as `routes/mcp_twins.rs::claims_space_embedding_service`
//! does for recall. Such a process stores no evidence vector, so every figure
//! vector it could rank was written by another provider, and its own image
//! vector, though the same dimension, is from a different space. So in the
//! deployments that exist today (OpenAI or Jina declared) the route answers
//! 503; a 200 needs a provider that both embeds images and owns the stored
//! figure vectors, which no provider is yet.
//!
//! # What a match means
//!
//! The search ranks `evidence.embedding` of `evidence_type = 'figure'` rows.
//! Those vectors are image-space only where the process that stored them had
//! a multimodal provider; a figure stored by a text provider carries a
//! CAPTION vector (`submit_packet`, step 8a). Nothing on the row records which,
//! so the answer is only as meaningful as the deployment's figure vectors.
//!
//! # Reads
//!
//! One viewer-scoped statement, `EvidenceRepository::search_figure_claims_by_embedding`,
//! which filters the evidence row AND its claim by the caller's `Viewer` and
//! folds the figures to one row per claim. The figure's image bytes are not
//! returned.

use axum::{extract::State, Json};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::errors::ApiError;
use crate::middleware::bearer::ViewerExtractor;
use crate::state::AppState;

/// Default number of claims returned.
pub const DEFAULT_SKETCH_LIMIT: u32 = 10;
/// Most claims one request may ask for.
pub const MAX_SKETCH_LIMIT: u32 = 50;
/// Longest accepted `image_base64`, in bytes of base64 text (about 6 MiB of
/// image). The router's body limit is larger; this keeps one request from
/// shipping a payload the provider will refuse anyway.
pub const MAX_SKETCH_BASE64_BYTES: usize = 8 * 1024 * 1024;
/// `evidence.embedding` is `vector(1536)` (migration 016).
const FIGURE_VECTOR_DIM: usize = 1536;

/// Request body.
#[derive(Debug, Deserialize)]
pub struct SketchSearchRequest {
    /// The image, base64-encoded, optionally as a `data:<mime>;base64,` URI.
    /// Only the base64 payload is forwarded, so the provider sees the image
    /// under its own default media type (Jina labels a bare payload
    /// `image/png`), not the URI's.
    pub image_base64: String,
    /// Claims to return, 1..=[`MAX_SKETCH_LIMIT`]; default
    /// [`DEFAULT_SKETCH_LIMIT`].
    pub limit: Option<u32>,
}

/// One answered claim and the figure that matched it best.
#[derive(Debug, Serialize, Deserialize)]
pub struct SketchSearchResult {
    pub claim_id: Uuid,
    pub content: String,
    pub evidence_id: Uuid,
    pub figure_id: Option<String>,
    pub caption: Option<String>,
    pub similarity: f64,
    /// `candidate` (waiting for review) or `rejected` (migration 417); absent
    /// on a committed claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_state: Option<String>,
}

/// Response body, best match first.
#[derive(Debug, Serialize, Deserialize)]
pub struct SketchSearchResponse {
    pub results: Vec<SketchSearchResult>,
    pub count: usize,
}

fn invalid(field: &str, reason: &str) -> ApiError {
    ApiError::ValidationError {
        field: field.to_string(),
        reason: reason.to_string(),
    }
}

/// The base64 payload of `image` (the part after a `data:...;base64,`
/// prefix), refused when it is empty, too long or not base64.
fn validated_payload(image: &str) -> Result<&str, ApiError> {
    if image.len() > MAX_SKETCH_BASE64_BYTES {
        return Err(invalid(
            "image_base64",
            "image too large: at most 8 MiB of base64 text",
        ));
    }
    let payload = match image.strip_prefix("data:") {
        Some(rest) => rest
            .split_once(";base64,")
            .map(|(_, data)| data)
            .ok_or_else(|| invalid("image_base64", "a data URI must be ';base64,' encoded"))?,
        None => image,
    }
    .trim();
    if payload.is_empty() {
        return Err(invalid("image_base64", "image cannot be empty"));
    }
    base64::engine::general_purpose::STANDARD
        .decode(payload)
        .map_err(|_| invalid("image_base64", "image is not valid base64"))?;
    Ok(payload)
}

/// `POST /api/v1/search/sketch`.
///
/// Requires a Bearer token (it is on the protected router). Answers 400 for a
/// bad image or limit, before any provider call; 503 when the declared
/// provider does not own the stored vectors, when no multimodal embedding
/// provider is configured, or when it fails.
pub async fn sketch_search(
    ViewerExtractor(viewer): ViewerExtractor,
    State(state): State<AppState>,
    Json(request): Json<SketchSearchRequest>,
) -> Result<Json<SketchSearchResponse>, ApiError> {
    let limit = request.limit.unwrap_or(DEFAULT_SKETCH_LIMIT);
    if limit == 0 || limit > MAX_SKETCH_LIMIT {
        return Err(invalid("limit", "limit must be between 1 and 50"));
    }
    let payload = validated_payload(&request.image_base64)?;

    if !state.may_store_embeddings() {
        return Err(ApiError::ServiceUnavailable {
            service: "multimodal embedding: this server's embedding provider does not own the \
                      stored figure vector space, so an image query cannot be ranked against it"
                .to_string(),
        });
    }
    let Some(multimodal) = state.embedding_service().and_then(|s| s.as_multimodal()) else {
        return Err(ApiError::ServiceUnavailable {
            service: "multimodal embedding: no image-capable embedding provider is configured \
                      on this server, so an image query cannot be embedded"
                .to_string(),
        });
    };
    let embedding = multimodal.generate_from_image(payload).await.map_err(|e| {
        tracing::warn!(error = %e, "sketch_search: image embedding failed");
        ApiError::ServiceUnavailable {
            service: "multimodal embedding".to_string(),
        }
    })?;
    if embedding.len() != FIGURE_VECTOR_DIM {
        tracing::warn!(
            dim = embedding.len(),
            expected = FIGURE_VECTOR_DIM,
            "sketch_search: the multimodal provider's dimension does not match evidence.embedding"
        );
        return Err(ApiError::ServiceUnavailable {
            service: "multimodal embedding: the provider's vector dimension does not match the \
                      stored figure vectors"
                .to_string(),
        });
    }
    let embedding_str = epigraph_db::pgvector_literal(&embedding);

    // Acquired after the provider call, as `search_evidence` does: one
    // statement follows, and a connection held across the wait buys nothing.
    let mut read = state.read_as(&viewer).await.map_err(|e| {
        tracing::error!(
            target: "tenancy.scoped_read",
            error = %e,
            handler = "sketch_search",
            "could not acquire a viewer-stamped connection"
        );
        ApiError::InternalError {
            message: "Failed to acquire a scoped connection".to_string(),
        }
    })?;
    let rows = epigraph_db::EvidenceRepository::search_figure_claims_by_embedding(
        &mut read,
        &viewer,
        &embedding_str,
        i64::from(limit),
    )
    .await
    .map_err(|e| ApiError::InternalError {
        message: format!("sketch_search: figure search failed: {e}"),
    })?;

    let ids: Vec<Uuid> = rows.iter().map(|r| r.claim_id).collect();
    let uncommitted =
        epigraph_db::CandidateStateRepository::uncommitted_among(&mut read, &viewer, &ids, &[])
            .await?;

    let results: Vec<SketchSearchResult> = rows
        .into_iter()
        .map(|r| SketchSearchResult {
            claim_id: r.claim_id,
            content: r.content,
            evidence_id: r.evidence_id,
            figure_id: r.figure_id,
            caption: r.caption,
            similarity: r.similarity,
            candidate_state: uncommitted.state_of(r.claim_id),
        })
        .collect();
    let count = results.len();
    Ok(Json(SketchSearchResponse { results, count }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_validation() {
        assert_eq!(validated_payload("aGVsbG8=").unwrap(), "aGVsbG8=");
        assert_eq!(
            validated_payload("data:image/png;base64,aGVsbG8=").unwrap(),
            "aGVsbG8="
        );
        for bad in [
            "",
            "  ",
            "not base64!",
            "data:image/png;base64,",
            "data:image/png,aGVsbG8=",
        ] {
            assert!(validated_payload(bad).is_err(), "{bad:?} must be refused");
        }
        let huge = "A".repeat(MAX_SKETCH_BASE64_BYTES + 4);
        assert!(validated_payload(&huge).is_err(), "oversized is refused");
    }
}
