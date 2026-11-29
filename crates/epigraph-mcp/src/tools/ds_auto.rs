//! Auto-wiring of CDST (Calibrated Dempster-Shafer) evidence for claims.
//!
//! The module lives in the service crate, `epigraph_service::ds_auto`
//! (backlog 9a826a1a): the HTTP API, this server and the operator CLI all
//! wire DS evidence, and a front end must not reach another front end for a
//! shared operation. Everything it exports is re-exported here, so the MCP
//! call sites (`tools::claims`, `tools::memory`, `tools::ingestion`,
//! `tools::workflows`, `tools::workflow_ingest`) and the integration tests
//! that import `epigraph_mcp::tools::ds_auto::*` are unchanged.
//!
//! Its operations return `Result<_, String>` (the `"<step>: <cause>"` text
//! the callers map into their own error), so the move needs no new error
//! type; a service operation that does return
//! [`ServiceError`](epigraph_service::ServiceError) reaches a client through
//! [`crate::errors::from_service`].

pub use epigraph_service::ds_auto::*;
