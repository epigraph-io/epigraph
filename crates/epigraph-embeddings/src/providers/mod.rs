//! Embedding provider implementations
//!
//! This module contains various embedding provider backends:
//! - `MockProvider`: For testing
//! - `OpenAiProvider`: `OpenAI` API (requires `openai` feature)
//! - `JinaProvider`: Jina multimodal API (requires `jina` feature)
//! - `LoopbackProvider`: a local model on a loopback server (requires `local` feature)

mod jina;
#[cfg(feature = "local")]
mod loopback;
mod mock;
mod openai;

pub use jina::JinaProvider;
#[cfg(feature = "local")]
pub use loopback::{LocalSpace, LoopbackProvider, LoopbackSettings};
pub use mock::MockMultimodalProvider;
pub use mock::MockProvider;
pub use mock::MockProviderWithFallback;
pub use openai::{OpenAiProvider, RetryPolicy};
