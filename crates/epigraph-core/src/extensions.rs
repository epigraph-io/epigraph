//! Re-exports from [`epigraph_interfaces`].
//!
//! Prefer importing directly from `epigraph-interfaces` in new code.
//!
//! # PR-11
//!
//! Two of the original four extension points are gone. `EncryptionProvider` and
//! `OrchestrationBackend` were declared, defaulted into `AppState` and never
//! consulted anywhere in the workspace, so their legacy aliases
//! (`NoOpEncryption`, `NoOpOrchestration`) went with them.
//!
//! # Backlog c7571618
//!
//! The write-authorization trait and the types it decided over (the action,
//! principal, resource and verdict) were re-exported here too. They were
//! deleted with the trait: nothing on the request path consulted it, and the
//! write gate that shipped is SQL (`Viewer::splice_write` plus row security).

pub use epigraph_interfaces::InterfaceError;
