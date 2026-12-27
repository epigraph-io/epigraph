-- no-transaction
--
-- Migration 532: an index on `claim_neighborhood_membership (neighborhood_id)`.
--
-- Deleting a neighbourhood (with its theme or its run) deletes its memberships
-- through the foreign key, one lookup by `neighborhood_id` per neighbourhood.
-- 026's index is `(run_id, neighborhood_id)` and the primary key
-- `(run_id, claim_id)`, so each lookup read all of the table or of that index.
--
-- INVALID-INDEX TRAP: a cancelled or failed CONCURRENTLY build leaves an
-- INVALID index of this name, and IF NOT EXISTS then skips it on a re-run.
-- Recovery: DROP INDEX CONCURRENTLY idx_claim_neighborhood_membership_neighborhood, re-apply.
--
-- Exactly one statement (migrations/README.md, "THE RULE").
-- Undo: `docs/runbooks/532-undo.sql`.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_claim_neighborhood_membership_neighborhood
    ON public.claim_neighborhood_membership (neighborhood_id);
