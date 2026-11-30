-- 382_workflow_embed_opt_out.sql
-- A workflow remembers that its ingest opted out of embedding:
-- `workflows.embed_opt_out` (backlog 58b5433e).
--
-- ===================================================================
-- 1. WHY
--
-- `ingest_workflow` (MCP and HTTP) takes `embed: false` (OD-6): the call
-- sends no text to the embedding provider and stores no claim or goal
-- vector. That choice was a property of the ONE call. Nothing recorded it,
-- so the next write to the same plan embedded as if no one had opted out:
-- `add_step` and `evolve_step` (MCP and HTTP) embed the step they write
-- post-commit, and a new generation of the lineage embedded its claims and
-- goal by default.
--
-- After this migration:
--   * an ingest with `embed: false` that writes the plan sets
--     `embed_opt_out = true` on the `workflows` row, on the ingest's own
--     transaction (the flag lands with the plan or not at all);
--   * a new generation inherits its parent's value when its row is created
--     (`WorkflowRepository::insert_root`, the one writer of a `workflows`
--     row, reads the parent row on the same statement);
--   * `add_step` reads the flag of the workflow it extends, and
--     `evolve_step` the flags of every workflow executing the step's lineage.
--     When it is set, neither calls the embedder, and both report
--     `embedded: false`.
--   * the flag is sticky: no server path clears it. An explicit
--     `embed: true` on a later write does not undo it.
--
-- ===================================================================
-- 2. THE COLUMN
--
-- `ADD COLUMN ... boolean NOT NULL DEFAULT false` is a catalog-only change on
-- PostgreSQL 11 and later: the constant default is stored in the catalog, so
-- there is no table rewrite and no scan. Every existing row reads `false`,
-- which is what every one of them did before (no stored opt-out).
--
-- No new function, trigger, policy or grant: `workflows` keeps its table-level
-- privileges, 183's row security (`workflows_read`, `workflows_update`) and
-- 237's owner-scoped UPDATE (`workflows_update_owner`), which bound the new
-- column exactly as they bound the others. The setter runs on the ingest's
-- caller-stamped transaction, on the row that transaction just wrote.
--
-- ===================================================================
-- 3. DEPLOY ORDER
--
-- Migrate, then deploy the binary: the new binary reads the column on every
-- `add_step`, `evolve_step` and ingest. An old binary keeps working on the
-- migrated schema (it never names the column; every row it creates reads
-- `false`), so the window only means an `embed: false` ingest made by the old
-- binary records no opt-out.
--
-- Undo: docs/runbooks/382-undo.sql (roll the binary back FIRST).
-- ===================================================================

SET LOCAL lock_timeout = '3s';

ALTER TABLE public.workflows
    ADD COLUMN IF NOT EXISTS embed_opt_out boolean NOT NULL DEFAULT false;

COMMENT ON COLUMN public.workflows.embed_opt_out IS
    'The workflow opted out of embedding (an ingest with embed:false, or a parent generation that did): add_step and evolve_step call no embedder for it. Inherited by a new generation at insert; never cleared by the server. Migration 382.';
