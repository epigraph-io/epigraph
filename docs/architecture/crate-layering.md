# Crate layering: front ends over one service crate

**Status:** Canonical (backlog 6ffcb138 and 93e01896; 2026-11-27)

## 1. The rule

EpiGraph has three front ends: the HTTP API, the MCP server and the operator
CLI. They are peers over one transport-neutral service crate:

- an operation that more than one front end needs lives in **`epigraph-service`**,
  written in terms of the kernel crates (`epigraph-core`, `epigraph-db`,
  `epigraph-crypto`, `epigraph-embeddings`, `epigraph-engine`, ...);
- every front end calls `epigraph-service`, and **no front end depends on
  another**;
- `epigraph-service` never depends on a front end.

Exception: the Atlas feature crates of section 2 hold computation that the API
and the CLI both use, outside `epigraph-service` (backlog f5b980b5).

This is the option the operator chose for two backlog findings, which have one
ruling: 6ffcb138 (one surface-ownership rule, so that MCP and HTTP share one
implementation and one authorization model) and 93e01896 (no
transport-neutral service layer, with `epigraph-mcp` and `epigraph-cli`
doubling as the shared business-logic crates).

The 93e01896 wave moved the shared operations one module at a time, and each
module is re-exported from where it was. No binary of one front end links
another since its last step (backlog 2c0d2ea9); the edges that are left are
dev-dependencies (section 3), and may only shrink (section 5).

Which OAuth scope each operation requires on each transport is a separate
question, decided under backlog 8d5c8d50. This rule settles where the code
lives, not which scopes guard it; section 4 names the test that keeps the two
transports' scopes in step.

## 2. Which crate is which

| Crate | Role |
|---|---|
| `epigraph-api` | Front end: the HTTP API (`/api/v1/...`, OAuth endpoints) and its server binary. |
| `epigraph-mcp` | Front end: the MCP server (`#[tool_router]` tools; `SCOPE_MAP` is re-exported from `epigraph_service::catalog`). |
| `epigraph-cli` | Front end: the operator binaries under `src/bin/` and the library code only they use. |
| `epigraph-service` | The service crate. The first steps of the 93e01896 wave create it, with the shared error type (`ServiceError`, `HttpClass`) and the tenancy context (`Ctx`). Later steps move the shared operations into it. |
| `epigraph-atlas` | Feature crate: the Atlas map pipeline's computation (`atlas_flow`), over `epigraph-engine` and `epigraph-db`. |
| `epigraph-atlas-contract` | Feature crate: the Atlas level payload contract (serde types and checker). |

Every other crate (`epigraph-core`, `epigraph-db`, `epigraph-engine`,
`epigraph-events`, `epigraph-jobs`, ...) is a kernel crate. Any crate may
depend on a kernel crate, and a kernel crate depends on no front end and not
on `epigraph-service`.

The Atlas crates are a feature over the kernel, not part of it (backlog
f5b980b5). Only `epigraph-api` (the routes that serve the maps) and
`epigraph-cli` (the binaries that build them) may depend on them, besides
`epigraph-atlas` on its own contract; a kernel crate never does. The Atlas
repositories (`epigraph-db/src/repos/atlas_*.rs`) are still in `epigraph-db`.

Today's front-end edges, all the test-only exception of section 3:

- `epigraph-api` -> `epigraph-mcp` (dev-dependency only);
- `epigraph-cli` -> `epigraph-mcp` (dev-dependency only);
- `epigraph-cli` -> `epigraph-api` (dev-dependency only).

Removed so far: `epigraph-api` -> `epigraph-cli` (the `genai` feature's LLM
client factory, now `epigraph_service::llm` behind the service crate's `llm`
feature; backlog 365f85a4), the CLI's normal dependency on `epigraph-mcp`
(`ingest-document` hosts the document walk over `epigraph_service::{Ctx, embed}`;
backlog ac09c8d7), and the API's (`GET /api/v1/mcp/tools` serves a checked-in
copy of the MCP tool list, `epigraph_service::catalog::mcp_tools`; backlog
2c0d2ea9).

**The checked-in tool list.** `crates/epigraph-service/catalog/mcp_tools.json`
is what the MCP server's router lists. A change to a tool's name, description
or parameters must write it again, and so must a merge that conflicts in it:

```
EPIGRAPH_UPDATE_GOLDEN=1 cargo test -p epigraph-mcp --test checked_in_tool_list
```

Without the variable, the same test fails when the file and the router differ.

## 3. Composition targets

A **composition target** is a `[[bin]]` (or a test crate) that links more than
one front end only to wire their servers into one process. It contains no
operation logic of its own. Such a target is the only place where two front
ends may meet, and each one must be named here, with the front ends it links
and why.

There are **none today**. `epigraph-api`'s `server` binary does not name
`epigraph_mcp`, and the MCP server ships as its own binary
(`epigraph-mcp-full`). No CLI binary imports `epigraph_mcp`.

The one test-only exception is composition in tests. A front end's
`tests/` may build another front end beside its own (the API's tests start an
MCP server beside the router, and the CLI's tests drive the real API
handlers and MCP tools), and the ratchet does not count files under `tests/`.
Each of these edges is a dev-dependency, listed in the ratchet's allowed edges.

## 4. Where new shared logic goes

- Logic that more than one front end needs goes into **`epigraph-service`**,
  or into a kernel crate when it has no transport-facing shape (a repository
  method, an engine computation).
- It **never** goes into `epigraph-mcp`, and never into `epigraph-api` or
  `epigraph-cli` for another front end to import. "The MCP tool already has it"
  is the reason the old layering grew. Move the core to `epigraph-service`
  and have both front ends call it.
- A front end keeps only its own transport concerns: request parsing, scope
  checks, the mapping from `ServiceError` to its own error type
  (`HttpClass` for HTTP, a JSON-RPC error for MCP), and output formatting.
- A new HTTP twin of an MCP tool (or the reverse) calls the same
  `epigraph-service` function on a viewer-stamped connection. It does not
  call the other front end's handler or tool.
- Both sides of a twin ask for the same scope (backlogs c2dbcf27, 1393e60b).
  Every tool of `epigraph_service::catalog::SCOPE_MAP` has a row in
  `crates/epigraph-mcp/tests/support/scope_twins.rs`: its HTTP route and the
  scopes that route accepts, or, with no route, its own scope and the reason. A new shared
  operation adds a row. `crates/epigraph-mcp/tests/scope_parity.rs` fails when
  a tool has none or asks for another scope, and
  `every_mcp_twin_row_matches_its_route` in
  `crates/epigraph-api/tests/mutating_route_scope_lint.rs` fails when the
  route's handler checks something else. A tool whose scope differs from its
  route's on purpose is a `Tool::Set` row with the reason.

## 5. How it is enforced

`crates/epigraph-api/tests/crate_layering_ratchet.rs` arrives in the same
change as the service crate (the first step of the wave, backlog 6ffcb138).
In a tree that has no `crates/epigraph-service` yet, that step has not landed:
the rule still holds, and shared logic goes into a kernel crate or waits for
the service crate, never into a front end. Once it has landed, the ratchet
fails when:

1. **A new dependency edge appears among the three front ends**, or from
   `epigraph-service` to any of them. Every dependency table is read (normal,
   dev, build and `[target.<cfg>]` tables). An allowed edge is keyed on (from,
   to, table, optional), so turning an optional edge into an unconditional
   one, or moving a dev edge into `[dependencies]`, also fails.
2. **A front end's source names another front end's crate more often than its
   per-file ceiling.** Occurrences of `epigraph_mcp::`, `epigraph_cli::` and
   `epigraph_api::` are counted in each `.rs` file under a front end's `src/`
   (comments and `#[cfg(test)]` modules included, files under `tests/`
   excluded). `epigraph-service/src` has a ceiling of zero.
3. **A front-end dependency is renamed, or a front end's crate is aliased in
   source**, which would hide references from the count.
4. **A crate other than the ones section 2 names depends on an Atlas crate**,
   in any dependency table, dev-dependencies included.

A count below its ceiling prints "lower the ceiling", so the step that removes
a reference lowers the number in the same change. The allowed edges and the
ceilings that are left are the test-only exception in section 3 (a unit test
inside a CLI binary counts, because the scan reads all of `src/`).

A pull request that adds shared logic says so in the PR template's checklist
(`.github/pull_request_template.md`).
