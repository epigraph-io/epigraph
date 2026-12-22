# Plugin integration: kernel data over REST and MCP only

**Status:** Canonical (backlog 6c4a5a5b; 2026-12-19)

## 1. The rule

A plugin is a product built on EpiGraph that runs beside it: EpiScience today,
and any component split out of the kernel later.

- **Kernel data goes through the public APIs.** A plugin reads and writes
  claims, edges, events, beliefs and recall results through the REST and MCP
  APIs, under an OAuth client of its own or its caller's token.
- **A new plugin links no kernel crate**, at a git rev or by path. That
  includes the small ones: a plugin that verifies EdDSA access tokens does so
  with any JOSE library and `/.well-known/jwks.json`, not with
  `epigraph-auth`.
- **Direct database access is for the plugin's own tables.** A plugin that
  keeps tables beside the kernel's, under row security, may rely only on its
  tenancy contract: a versioned list of the kernel functions, roles and
  session settings its policies use. It checks the contract at boot and
  refuses to start when it does not hold. Kernel tables are not part of it.
- **The kernel does not wait for a plugin.** No kernel change is gated on, or
  shaped by, what a plugin has or has not migrated.

## 2. Why

Linking a kernel crate compiles that revision's view of the schema, viewer
resolution and row-security stamping into the plugin. When the kernel moves on,
the plugin keeps the old view, and the failure can be silent: on a newer schema,
an EpiScience build with a stale pin would have answered every request with
public data only. Over the APIs, a kernel release can break a plugin only through a
published route or tool, or through the versioned contract, which fails at boot.

The cost is accepted: a query that joined kernel claims with a plugin's rows
becomes API calls.

## 3. How a plugin reaches the kernel

| Need | Use |
|---|---|
| Offer MCP tools through the kernel's endpoint | A separate MCP server mounted with `EPIGRAPH_MCP_EXTENSIONS` (`CLAUDE.md`, "Adding MCP tools") |
| Read or write kernel data | The REST API or the MCP tools, as an OAuth client |
| Keep its own data | Its own tables and its own migration ledger, under the tenancy contract |
| Serve its own HTTP routes | Its own process |

`RouterExtension` (`CLAUDE.md`, "Adding HTTP routes from a downstream product")
mounts routes inside an `epigraph-api` that an embedder builds as a library, so
using it links kernel crates. It is not an integration path for a new plugin.

## 4. EpiScience, until it has moved

EpiScience predates the rule and links kernel crates at a pinned rev. It moves
in this order:

1. its kernel writes (claims, edges, events) go to REST first, because they
   carry authorship and tenancy;
2. then its recall and belief reads;
3. splicing the kernel's `Viewer` predicate into SQL stays only for its own
   tables, until the kernel exposes visibility as a SQL function the contract
   lists.

Its links are an exception that shrinks, not a pattern to copy.

## 5. Enforcement

Nothing in this repository checks the rule: a plugin's dependencies are in the
plugin's repository, and a check belongs in that repository's CI.
