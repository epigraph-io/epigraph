# Next steps

You've completed the EpiGraph onboarding. Where to from here depends on what you want to do.

## Extending the kernel

If you want to add features to EpiGraph itself, start with [`CLAUDE.md`](../../CLAUDE.md) — it documents the agent conventions (backlog retirement, schema/migrations, claim mechanics, the test database recipe, the `cargo sqlx prepare` workflow). The architecture pattern that governs how new writers should behave is [`docs/architecture/noun-claims-and-verb-edges.md`](../architecture/noun-claims-and-verb-edges.md).

## Adding science-specific tooling

The hypothesis and experiment loop belongs to the kernel: a hypothesis is a claim, experiments and their results are kernel tables, and the `analyze` step stores the belief update as a mass function on the hypothesis. [The hypothesis and experiment loop](02-concepts.md#7--the-hypothesis-and-experiment-loop) names its HTTP routes, CLIs and tables. It is not exposed as MCP tools: no tool on the kernel's MCP server creates a hypothesis or an experiment, so an MCP-only client cannot drive the loop, and the routes and CLIs are the kernel's surface for it.

If your use case needs samples, structured protocols, blobs, countersignatures or synthesis claims on top of that loop, you want the **episcience** layer, which builds on the kernel's loop. See https://github.com/epigraph-io/episcience.

## Deploying in production

See [`docs/deploy.md`](../deploy.md), the install and operations runbook. Start with [section 2, a production install from an empty cluster](../deploy.md#2-a-production-install-from-an-empty-cluster). A database provisioned outside the public migration series needs [section 13, the legacy one-time procedures](../deploy.md#13-legacy-one-time-procedures), first.

## Building a downstream application

Build on the REST and MCP APIs, as an OAuth client. Do not link the epigraph crates from another project: a pinned crate carries one revision's view of the schema and goes stale silently when the kernel moves on. [Plugin integration](../architecture/plugin-integration.md) gives the rule, how to mount your own MCP tools, and what a plugin with its own tables may rely on. episcience still pins epigraph crates in its `Cargo.toml`; it predates the rule and is moving off them, so do not copy that part.

If you run several development sessions (for example, several Claude Code sessions) against one clone, give each its own `git worktree`. Sessions that share a single working tree collide on branch state.

## Change log

Newest first. Where a commit reached `main` through a merge, the PR is given
as "via #N".

- 2026-12-22 (backlog 6c4a5a5b): "Building a downstream application" points at
  the REST and MCP APIs instead of at pinned kernel crates.
- 2026-11-29 (backlog f4af78cb): said the hypothesis and experiment loop
  belongs to the kernel and that episcience builds on it, and moved the loop's
  route, CLI and table list into
  [`02-concepts.md` §7](02-concepts.md#7--the-hypothesis-and-experiment-loop).
- 2026-11-04 (PR #764): pointed the deploy link at the production install
  (section 2) and the legacy procedures (section 13) of the rewritten
  `docs/deploy.md`, in place of the 2026-05-05 reconcile alone. Replaced a
  reference to a private note with the `git worktree` advice itself. Added
  this change log.
- 2026-05-19 5b735ab82 (via #168) and 8cbab1248 (via #175): first version,
  with contributor, deploy and downstream pointers.
