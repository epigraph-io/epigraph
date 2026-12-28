-- no-transaction
--
-- Migration 533: an index on `claim_neighborhood_membership (claim_id)`.
--
-- A seal removes the claim's memberships and resets the names of its
-- neighbourhoods; a change of a claim's owner or visibility is copied to its
-- memberships; a deleted claim's memberships go through the foreign key:
-- each looks rows up by `claim_id` alone. The primary key is
-- `(run_id, claim_id)`, so each read all of the table.
--
-- INVALID-INDEX TRAP: a cancelled or failed CONCURRENTLY build leaves an
-- INVALID index of this name. IF NOT EXISTS then skips it, and a re-run records
-- this migration as applied without a usable index. Recovery, BEFORE a re-run:
--   DROP INDEX CONCURRENTLY idx_claim_neighborhood_membership_claim;
--
-- Exactly one statement (migrations/README.md, "THE RULE").
-- Undo: `docs/runbooks/533-undo.sql`.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_claim_neighborhood_membership_claim
    ON public.claim_neighborhood_membership (claim_id);
