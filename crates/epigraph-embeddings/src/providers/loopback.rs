//! A local embedding model behind a loopback inference server.
//!
//! [`LoopbackProvider`] embeds with an open-weights model served by a
//! Text-Embeddings-Inference (TEI) server on this host. No text leaves the
//! machine, which the constructor enforces rather than assumes:
//!
//! 1. the endpoint must be `http://` on a loopback IP literal. A hostname,
//!    `localhost` included, is refused, because what it resolves to is decided
//!    outside this process;
//! 2. the HTTP client ignores proxy settings (`HTTP_PROXY` would otherwise
//!    carry the text to another host) and follows no redirect.
//!
//! It is bound to ONE embedding space (`embedding_spaces`, migration 420).
//! [`LoopbackProvider::connect`] refuses to build a provider unless the weights
//! file hashes to the space's `weights_hash`, the server says it serves the
//! space's model, and a probe vector has the space's dimension. The model is asked
//! for again after every embedding request, before its vectors are returned, in
//! case the server was restarted with another one. There is no
//! fallback to another provider: a failed check is an error for the caller.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::errors::EmbeddingError;
use crate::normalizer::Normalizer;
use crate::service::{EmbeddingService, TokenUsage};

/// CPU inference of a full batch is slow, so this is longer than an API call's.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// The local embedding space a provider is bound to: the columns of its
/// `embedding_spaces` row that a server can be checked against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSpace {
    /// `embedding_spaces.name`.
    pub name: String,
    /// `embedding_spaces.model`: the `model_id` the server must report.
    pub model: String,
    /// `embedding_spaces.dimension`.
    pub dimension: usize,
    /// `embedding_spaces.weights_hash`: `sha256:<64 lowercase hex digits>` of
    /// the weights file.
    pub weights_hash: String,
}

/// Where the local model is on this host.
#[derive(Debug, Clone)]
pub struct LoopbackSettings {
    /// The TEI server, e.g. `http://127.0.0.1:8080`.
    pub base_url: String,
    /// The weights file that server loaded (e.g. its `model.safetensors`).
    pub weights_path: PathBuf,
}

/// The fields of TEI's `GET /info` this provider reads.
#[derive(Deserialize)]
struct ServerInfo {
    model_id: String,
    max_client_batch_size: usize,
}

#[derive(Serialize)]
struct EmbedRequest<'a> {
    inputs: &'a [&'a str],
    /// Over-limit input is clipped, as `OpenAiProvider` clips it.
    truncate: bool,
    normalize: bool,
}

/// Embeds with a local model over a loopback connection. See the module docs.
#[derive(Debug)]
pub struct LoopbackProvider {
    space: LocalSpace,
    base_url: String,
    client: reqwest::Client,
    max_batch: usize,
}

impl LoopbackProvider {
    /// Check the server and the weights against `space`, and bind to it.
    ///
    /// # Errors
    /// `ConfigError` when the endpoint is not a loopback address, the weights
    /// file is unreadable or hashes to another value, or the server serves
    /// another model; `DimensionMismatch` when its vectors are not the space's
    /// dimension; `NetworkError` / `ApiError` when it does not answer.
    pub async fn connect(
        space: LocalSpace,
        settings: &LoopbackSettings,
    ) -> Result<Self, EmbeddingError> {
        let base_url = loopback_origin(&settings.base_url)?;

        let path = settings.weights_path.clone();
        let actual = tokio::task::spawn_blocking(move || hash_weights(&path))
            .await
            .map_err(|e| EmbeddingError::ConfigError(format!("hashing the weights: {e}")))??;
        if actual != space.weights_hash {
            return Err(EmbeddingError::ConfigError(format!(
                "weights file {} hashes to {actual}, but embedding space {} is pinned to {}",
                settings.weights_path.display(),
                space.name,
                space.weights_hash
            )));
        }

        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .connect_timeout(CONNECT_TIMEOUT)
            .build()
            .map_err(|e| {
                EmbeddingError::ConfigError(format!("Failed to build HTTP client: {e}"))
            })?;
        let info = checked_info(&client, &base_url, &space).await?;
        let provider = Self {
            space,
            base_url,
            client,
            max_batch: info.max_client_batch_size.max(1),
        };
        provider.health_check().await?;
        Ok(provider)
    }

    /// The space every vector of this provider belongs to.
    #[must_use]
    pub const fn space(&self) -> &LocalSpace {
        &self.space
    }

    async fn embed(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>, EmbeddingError> {
        let response = self
            .client
            .post(format!("{}/embed", self.base_url))
            .json(&EmbedRequest {
                inputs: texts,
                truncate: true,
                normalize: true,
            })
            .send()
            .await?;
        let mut vectors: Vec<Vec<f32>> = success(response).await?.json().await?;
        if vectors.len() != texts.len() {
            return Err(EmbeddingError::ApiError {
                message: format!(
                    "the local embedding server returned {} vectors for {} inputs",
                    vectors.len(),
                    texts.len()
                ),
                status_code: None,
            });
        }
        for vector in &mut vectors {
            if vector.len() != self.space.dimension {
                return Err(EmbeddingError::DimensionMismatch {
                    expected: self.space.dimension,
                    actual: vector.len(),
                });
            }
            Normalizer::normalize_in_place(vector)?;
        }
        // Asked after the vectors, so a server restarted with another model of
        // the same dimension at any time before them is caught.
        checked_info(&self.client, &self.base_url, &self.space).await?;
        Ok(vectors)
    }
}

/// The server's `/info`, or a refusal if it serves another model than `space`'s.
async fn checked_info(
    client: &reqwest::Client,
    base_url: &str,
    space: &LocalSpace,
) -> Result<ServerInfo, EmbeddingError> {
    let response = client.get(format!("{base_url}/info")).send().await?;
    let info: ServerInfo = success(response).await?.json().await?;
    if info.model_id != space.model {
        return Err(EmbeddingError::ConfigError(format!(
            "the local embedding server serves model {:?}, but embedding space {} is \
             pinned to {:?}",
            info.model_id, space.name, space.model
        )));
    }
    Ok(info)
}

/// `response`, or an `ApiError` for any non-2xx status. A redirect is one:
/// the client follows none.
async fn success(response: reqwest::Response) -> Result<reqwest::Response, EmbeddingError> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    Err(EmbeddingError::ApiError {
        message: response.text().await.unwrap_or_default(),
        status_code: Some(status.as_u16()),
    })
}

/// `raw` as `http://<loopback ip>[:port]`, or a refusal.
fn loopback_origin(raw: &str) -> Result<String, EmbeddingError> {
    let refuse = |why: &str| {
        EmbeddingError::ConfigError(format!(
            "the local embedding endpoint {why}; use http://127.0.0.1:<port> or \
             http://[::1]:<port>"
        ))
    };
    let url = reqwest::Url::parse(raw).map_err(|e| refuse(&format!("is not a URL ({e})")))?;
    if url.scheme() != "http" {
        return Err(refuse("is not http"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(refuse("carries credentials"));
    }
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        return Err(refuse("has a path, query or fragment"));
    }
    let loopback = url
        .host_str()
        .map(|h| h.trim_start_matches('[').trim_end_matches(']'))
        .and_then(|h| h.parse::<IpAddr>().ok())
        .is_some_and(|ip| ip.is_loopback());
    if !loopback {
        return Err(refuse("is not a loopback IP address"));
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

/// `sha256:<hex>` of the file at `path`, read in chunks: weights files run to
/// gigabytes.
fn hash_weights(path: &Path) -> Result<String, EmbeddingError> {
    let unreadable = |e: std::io::Error| {
        EmbeddingError::ConfigError(format!("weights file {}: {e}", path.display()))
    };
    let mut file = std::fs::File::open(path).map_err(unreadable)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = file.read(&mut buf).map_err(unreadable)?;
        if n == 0 {
            return Ok(format!("sha256:{:x}", hasher.finalize()));
        }
        hasher.update(&buf[..n]);
    }
}

#[async_trait]
impl EmbeddingService for LoopbackProvider {
    async fn generate(&self, text: &str) -> Result<Vec<f32>, EmbeddingError> {
        self.batch_generate(&[text])
            .await?
            .pop()
            .ok_or_else(|| EmbeddingError::ApiError {
                message: "No embedding returned".to_string(),
                status_code: None,
            })
    }

    async fn batch_generate(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>, EmbeddingError> {
        if texts.iter().any(|t| t.is_empty()) {
            return Err(EmbeddingError::EmptyText);
        }
        let mut out = Vec::with_capacity(texts.len());
        for batch in texts.chunks(self.max_batch) {
            out.extend(self.embed(batch).await?);
        }
        Ok(out)
    }

    fn dimension(&self) -> usize {
        self.space.dimension
    }

    /// Always zero: `/embed` reports no token count, and a local model has no
    /// token bill.
    fn token_usage(&self) -> TokenUsage {
        TokenUsage::default()
    }

    fn reset_token_usage(&self) {}

    /// One probe embedding, which also checks the dimension.
    async fn health_check(&self) -> Result<(), EmbeddingError> {
        self.generate("health check").await.map(|_| ())
    }
}
