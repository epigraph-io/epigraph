//! Extension point traits for the `EpiGraph` kernel.
//!
//! This crate defines the interface boundaries that separate the open kernel
//! from private / downstream implementations:
//!
//! | Trait | Kernel default | Replacement |
//! |---|---|---|
//! | [`LlmProvider`] | [`NoOpLlmProvider`] — error on use | Anthropic API, `OpenAI`, vLLM, private extensions, … |
//!
//! The kernel holds each as `Arc<dyn Trait>`. For [`LlmProvider`], multiple
//! concrete impls can be registered simultaneously via
//! [`register_llm_provider`]; the kernel-side [`default_llm_provider`] helper
//! walks the registry and returns the first provider whose `is_active()` is
//! `true`. Newer registrations outrank built-ins, so a private extension always
//! wins auto-detect when present.
//!
//! # Design principles
//!
//! - **The no-op is correct and complete.** The `LlmProvider` no-op errors on
//!   use, which is the right behaviour for a deployment with no model
//!   configured.
//! - **No downstream code in the kernel.** The trait definitions live here.
//!
//! # PR-11 removed two of the original four
//!
//! `EncryptionProvider` and `OrchestrationBackend` are gone, with their no-ops
//! and their `AppState` fields. Both were declared, defaulted, stored and never
//! consulted: a workspace grep for `.encryption_provider` / `.orchestration_backend`
//! outside `epigraph-api/src/state.rs` returned nothing. They were the two
//! remaining halves of the enterprise seam whose other parts (`routes/mpc.rs`,
//! the `enterprise` cargo feature, `repos/embedding_share.rs`,
//! `repos/re_encryption_key.rs`, `epigraph-crypto/src/proxy_re.rs`) PR-01
//! already deleted. A dead trait in a struct field is indistinguishable, in a
//! grep or a threat model, from a live control.
//!
//! # Backlog c7571618 removed the third
//!
//! The write-authorization trait PR-11 added here went the same way. PR-14
//! deleted its only callers, and the write gate that shipped is SQL
//! (`Viewer::splice_write` plus row security), so the trait object on
//! `AppState` and `EpiGraphMcpFull` was installed by every constructor and
//! consulted by no handler. The trait, its deny-all and allow-all
//! implementations, the `insecure-allow-all` feature and the crate that
//! implemented it are gone. `epigraph-db/tests/locked_decisions.rs` pins that
//! they stay gone unless a replacement ships with its call sites.

pub mod llm;

pub use llm::{
    default_llm_provider, llm_provider_by_name, register_llm_provider, registered_llm_providers,
    LlmError, LlmProvider, NoOpLlmProvider,
};

/// A generic, opaque backend error for wrapping provider-specific failures.
///
/// No error type in this crate converts from it: [`LlmError`] has no
/// `#[from] InterfaceError` arm, and the one enum that had one was deleted
/// with the write-authorization trait (backlog c7571618). It stays public, and
/// is re-exported as `epigraph_core::InterfaceError`, for downstream
/// implementations that wrap arbitrary internal errors in their own types.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct InterfaceError(pub String);

impl InterfaceError {
    /// Wrap any display-able error as an [`InterfaceError`].
    pub fn new(msg: impl std::fmt::Display) -> Self {
        Self(msg.to_string())
    }
}
