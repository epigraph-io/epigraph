-- no-transaction
--
-- Migration 534: an index on `neighborhood_edges (neighborhood_a)`.
--
-- Deleting a neighbourhood deletes its links through the foreign key, one
-- lookup by `neighborhood_a` per neighbourhood (535 serves the other end). The
-- primary key `(run_id, neighborhood_a, neighborhood_b)` starts with the run,
-- so each lookup read all of the table or of that index.
--
-- INVALID-INDEX TRAP: a cancelled or failed CONCURRENTLY build leaves an
-- INVALID index of this name. IF NOT EXISTS then skips it, and a re-run records
-- this migration as applied without a usable index. Recovery, BEFORE a re-run:
--   DROP INDEX CONCURRENTLY idx_neighborhood_edges_a;
--
-- Exactly one statement (migrations/README.md, "THE RULE").
-- Undo: `docs/runbooks/534-undo.sql`.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_neighborhood_edges_a
    ON public.neighborhood_edges (neighborhood_a);
