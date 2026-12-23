//! The Atlas map pipeline's computation over the kernel (backlog f5b980b5).
//!
//! The Atlas is a feature built on the kernel, not part of it: this crate uses
//! `epigraph-engine` and `epigraph-db`, and no kernel crate may depend on it or
//! on its payload contract (`epigraph-atlas-contract`). Its only dependents are
//! the HTTP routes that serve the maps and the operator binaries that build
//! them. `crates/epigraph-api/tests/crate_layering_ratchet.rs` enforces both.
//!
//! It issues no SQL of its own; the reads live in `epigraph_db::repos::atlas_*`
//! (`tests/viewer_calls_register.rs` pins that, and that each read is handed
//! its caller's viewer).

pub mod atlas_flow;
