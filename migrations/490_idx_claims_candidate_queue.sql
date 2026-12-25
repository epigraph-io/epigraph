-- no-transaction
--
-- Migration 490 (backlog d24e7189): the review queue's index on `claims`, the
-- twin of 492's on `edges`. `CandidateStateRepository::list_queue` pages the
-- candidate claims (417) oldest first by `(created_at, id)`; without an index
-- each page reads the whole table to find the few claims still waiting. This
-- partial index holds only the candidates, in the queue's order, so a page
-- reads the rows it returns (and those the reader may not see), and a
-- committed write never touches it.
--
-- The predicate is written exactly as the query writes it (partial-index
-- implication is proved syntactically).
--
-- INVALID-INDEX TRAP: a cancelled or failed CONCURRENTLY build leaves an
-- INVALID index of this name, and IF NOT EXISTS then skips it on a re-run.
-- Recovery: DROP INDEX CONCURRENTLY idx_claims_candidate_queue, re-apply.
--
-- UNDO: `docs/runbooks/490-undo.sql`.
-- **Applied to throwaway databases only, NOT to any deployed database.**
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_claims_candidate_queue
    ON public.claims (created_at, id)
    WHERE candidate_state = 'candidate';
