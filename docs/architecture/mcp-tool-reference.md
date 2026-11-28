# MCP tool reference: the mechanics behind the long descriptions

Every client that lists this server's tools pays for every tool description,
in every session, before it asks anything. So a description carries only the
caller-visible contract: the inputs and their defaults, what the call writes,
what it refuses, the response fields, and the wait/queued semantics. The
mechanics, the edge cases and the history live here, one section per tool.
Each description that has a section names it at its end
(`Details: docs/architecture/mcp-tool-reference.md#<tool>`).

The served description is the contract. Where this page and the description
differ, the description wins and this page is stale.
`crates/epigraph-mcp/tests/mcp_tool_reference_doc.rs` checks that every
description pointing here has a section of its name.
`crates/epigraph-mcp/tests/tool_description_budget.rs` is the size ratchet
the descriptions are held to.

## resolve_backlog_item

Retires a backlog claim in one call.

**What it writes.**

- A resolution claim, through the canonical `submit_claim` pipeline:
  idempotent create, Evidence, ReasoningTrace, DERIVED_FROM / HAS_TRACE /
  AUTHORED edges, DS auto-wire and an embedding. Its content is prefixed
  `Resolves <original_id>: ` and it is labelled `resolved`. It takes the
  original's visibility: a public item gets a public resolution, and a
  group-private item gets a resolution in that group.
- One `basis -justifies-> resolution` edge for each id in `basis_claim_ids`.
  A basis you cannot read is refused, never silently dropped, and the item
  itself cannot be its own basis. The direction lets a retraction of a basis
  be reverse-queried to find the closures resting on it. It does not reopen
  anything by itself.
- The labels `resolved` and `scan-pending` on the original, which keeps
  `backlog`. The original stays `is_current = true` with `supersedes = None`:
  retirement is label-side, not lineage-side.

**Atomicity.** The resolution claim, its `justifies` edges and the original's
labels commit together on one transaction stamped with the calling agent's
write authority, or nothing is written and the call fails (a retry is safe).
Only the resolution claim's embedding runs after the commit, best-effort.

**Authority.** The original must be owned by a group the calling agent can
write. A token with a live `claims:admin` grant on its own client record may
retire another group's item: the resolution claim and its edges are still the
admin's own, in the admin's own group, and only the original's labels are
written through the audited admin path. That path records the admin as
principal and writes a `claims.admin_write` row to `security_events`. On an
`--allow-unauthenticated-http` listener the injected context carries
`claims:admin` but no client record, so a claim owned by a group this server
cannot write is refused there (`ADM02`) with nothing written.

**The observation lifecycle (backlog fdee7d79).** A resolution says a fix was
made; it does not show that the fix took effect. So the original moves
through three states:

```
resolved  ->  scan-pending  ->  observed:yes | observed:partial | observed:no
```

- `scan-pending` is written by this tool, in the same transaction as
  `resolved`. It means the fix has not yet been checked against the running
  system.
- A later check, outside this server, replaces `scan-pending` with one
  `observed:*` label through `update_labels`: `observed:yes` (the fix took
  effect), `observed:partial` (some of it did), or `observed:no` (it did not).
  The check that writes `observed:no` also files a new backlog item.
- `resolved` stays on the item in every state, so the open-backlog query
  (`labels = ["backlog"]`, `exclude_labels = ["resolved"]`) is unchanged. The
  items awaiting a check are `labels = ["resolved", "scan-pending"]`.
- Only the backlog item is labelled `scan-pending`, never the resolution
  claim, so that query never returns resolutions.
