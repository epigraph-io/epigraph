-- no-transaction
--
-- Migration 535: an index on `neighborhood_edges (neighborhood_b)`.
--
-- The other end of 534: deleting a neighbourhood looks its links up by
-- `neighborhood_b` too, which the primary key
-- `(run_id, neighborhood_a, neighborhood_b)` does not serve.
--
-- INVALID-INDEX TRAP: a cancelled or failed CONCURRENTLY build leaves an
-- INVALID index of this name, and IF NOT EXISTS then skips it on a re-run.
-- Recovery: DROP INDEX CONCURRENTLY idx_neighborhood_edges_b, re-apply.
--
-- Exactly one statement (migrations/README.md, "THE RULE").
-- Undo: `docs/runbooks/535-undo.sql`.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_neighborhood_edges_b
    ON public.neighborhood_edges (neighborhood_b);
