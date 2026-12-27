//! The transport-neutral service layer of EpiGraph.
//!
//! # Why this crate exists (backlog 93e01896, 6ffcb138)
//!
//! The three front ends, the HTTP API (`epigraph-api`), the MCP server
//! (`epigraph-mcp`) and the operator CLI (`epigraph-cli`), were not peers over
//! a shared layer: shared operations lived inside the MCP crate and the other
//! two imported them from it (`epigraph-api`'s `db` feature pulls in
//! `epigraph-mcp`, its `genai` feature pulls in `epigraph-cli`, and
//! `epigraph-cli` depends on `epigraph-mcp`). The layering rule adopted for
//! that finding is:
//!
//! * an operation more than one front end needs lives HERE, in terms of
//!   kernel types (`epigraph-core`, `epigraph-db`, `epigraph-crypto`,
//!   `epigraph-embeddings`, `epigraph-engine`, ...);
//! * the front ends depend on this crate and, eventually, not on each other;
//! * this crate never depends on a front end.
//!
//! The move is a wave of small steps (93e01896's work items), each moving one
//! module here and re-exporting it from where it was, so no caller changes in
//! the same step. `crates/epigraph-api/tests/crate_layering_ratchet.rs` holds
//! the front-end edges and each file's references to another front end's
//! crate at their current values (this crate's at zero); each step lowers them, and the
//! last one takes them to zero.
//!
//! # What is here so far
//!
//! * [`errors`]: [`ServiceError`](errors::ServiceError), the error a service
//!   operation returns, and [`HttpClass`](errors::HttpClass), the HTTP status
//!   class a front end answers it with. Each front end converts it into its
//!   own error type (the MCP server's JSON-RPC error, the API's `ApiError`).
//! * [`ctx`]: [`Ctx`](ctx::Ctx), the context a shared operation runs in (the
//!   pools, the signer, the process's own agent), with the tenancy entry
//!   points: the stamped read, the author-stamped write transaction, the write
//!   identity resolver and the write-time visibility resolution.
//! * [`write_identity`]: [`WriteIdentity`](write_identity::WriteIdentity), the
//!   agent a write authors and stamps as, constructible only by `Ctx`.
//! * [`background`]: the detached tasks a `Ctx` tracks.
//! * [`resolutions`]: resolving a challenge or a conflict, which writes a
//!   claim (backlog 915dc064); both transports' resolve routes run it.
//! * [`claims`]: the claim write path's best-effort verb-edge emit and its
//!   post-commit, author-stamped embedding store (backlog 371bd58a). The
//!   claim INSERT and `submit_claim`'s write core are still in `epigraph-mcp`.
//! * [`dedup_sweep`]: the semantic-duplicate sweep the MCP tool and the
//!   operator CLI of the same name run on a maintenance session (backlog
//!   ac09c8d7).
//! * [`operator_link`]: the stdio startup's operator link
//!   ([`self_link`](operator_link::self_link)) and its refusal texts, which
//!   the operator CLI's `link` command mirrors (backlog ac09c8d7).
//! * [`ds_auto`]: the auto-wiring of DS evidence for a claim every
//!   claim-creating or claim-updating path runs (backlog 9a826a1a), moved
//!   from `epigraph-mcp`'s `tools::ds_auto`, which re-exports it.
//! * [`embed`]: [`McpEmbedder`](embed::McpEmbedder), the embedder with its
//!   declared store path (backlog 30133ca8), which the MCP server and the
//!   `ingest-document` CLI lend to the operations here.
//! * [`workflow_outcome`]: the warning and log text both transports of a
//!   hierarchical outcome report give for step rows they could not attribute
//!   (backlog c30363a8).
//! * [`ingest`]: the cores of the MCP tools `structure_source` and
//!   `check_already_ingested`, which their HTTP twins (`epigraph-api`'s
//!   `routes::mcp_twins`) run too, with their parameter and response types
//!   (backlog 22c9321e); the document walk; and the request around it, which
//!   MCP `ingest_document_inline` and `ingest_document_spine` share with
//!   their HTTP twins (`routes::mcp_write_twins`, backlog fff61b9e).
//! * [`claims_read`]: the cores of `query_undecomposed_claims` and
//!   `verify_claim` with their types (and `ClaimResponse`, the claim row every
//!   MCP claim read answers with), and [`key_binding`], the claim-signature
//!   binder `verify_claim` reports (backlog 36c354e5).
//! * [`claim_bbas`]: the core of `list_claim_bbas` with its types, and the
//!   record of a replaced BBA both evidence-submission surfaces answer with
//!   (backlog 5d0f3d49).
//! * [`alternative_sets`]: the core of `suggest_alternative_sets` with its
//!   types (backlog 36c354e5). With [`ingest`] and [`claims_read`], every core
//!   the MCP read twins run is here, so `routes::mcp_twins` names no MCP item.
//! * [`catalog`]: the per-operation OAuth scope table
//!   ([`SCOPE_MAP`](catalog::SCOPE_MAP), [`required_scope`](catalog::required_scope))
//!   and the listing rule a caller's tool catalog is filtered by
//!   ([`catalog_for`](catalog::catalog_for)), over a tool list the caller supplies.
//! * [`recall`]: the `recall` core with its parameter and answer types, the
//!   theme, lens, partition and diversity post-passes and the audit write,
//!   run by the MCP tool and by `POST /api/v1/recall` (backlog 6c79d2df),
//!   with the read-lens ([`lens`]) and theme-selector ([`themes`]) checks it
//!   shares with other read tools.
//! * [`spaces`]: the embedding readers' `space` parameter, resolved against the
//!   registry (backlog e54da21d).
//! * [`recall_context`]: the `recall_with_context` core, its batched structural
//!   context and its parameter and answer types, run by the MCP
//!   `recall_with_context` and `claim_context` tools and by
//!   `POST /api/v1/recall/context` (backlog e4437f4d).
//! * [`rulings_docket`]: the Rulings Docket's read core (the docket list, one
//!   item, the conflict clusters) and write core (an operator ruling, a
//!   dossier), run by `epigraph-api`'s docket routes and the MCP docket tools
//!   (backlog 3ed8be55).
//! * [`llm`] (feature `llm`): the LLM client factory (`create_llm_client`)
//!   and the built-in providers, which the API's `genai` route and the
//!   operator CLI share (backlog 365f85a4).
//!
//! # Plan ownership (backlog 854d6d78)
//!
//! `epigraph-ingest` builds ingest plans for documents and for workflows;
//! they are executed in two places, and new code follows the same split:
//!
//! * **Document ingest orchestration belongs HERE.** The walk that executes a
//!   document plan (full and spine levels) and the DS auto-wiring it runs
//!   ([`ds_auto`], already here) are shared by the MCP tools and the operator
//!   CLI. The walk itself is [`ingest`]'s, on [`Ctx`] (backlog 15f37caf):
//!   its host ([`ingest::IngestHost`]) supplies only the embedder and the
//!   background tasks, and the MCP tools and the CLI are thin wrappers over it.
//! * **Workflow plans belong to `epigraph-ingest-executor`**, which owns
//!   their persistence (`execute_workflow_ingest_plan`, `add_step`,
//!   `delete_step`). This crate does not re-implement it.
//! * **New shared logic goes here.** An operation that more than one front
//!   end needs is written in this crate, in terms of the kernel crates, not
//!   in `epigraph-mcp` for the others to import (ruling d50fa04d; the rule
//!   and its ratchet are in `docs/architecture/crate-layering.md`).

pub mod alternative_sets;
pub mod background;
pub mod catalog;
pub mod claim_bbas;
pub mod claims;
pub mod claims_read;
pub mod ctx;
pub mod dedup_sweep;
pub mod ds_auto;
pub mod embed;
pub mod errors;
pub mod identifiers;
pub mod ingest;
pub mod ingest_walks;
pub mod key_binding;
pub mod lens;
#[cfg(feature = "llm")]
pub mod llm;
pub mod operator_link;
pub mod recall;
pub mod recall_context;
pub mod resolutions;
pub mod rulings_docket;
pub mod spaces;
pub mod themes;
pub mod workflow_outcome;
pub mod write_identity;

pub use ctx::{Ctx, ServiceHost};
pub use errors::{HttpClass, ServiceError};
