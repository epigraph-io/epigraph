-- no-transaction
--
-- Migration 526 (backlog d24e7189): the review queue's index on `edges`.
-- `CandidateStateRepository::list_queue` pages the candidate rows (417) oldest
-- first by `(created_at, id)`; without an index each page reads the whole
-- table to find the few rows still waiting. This partial index holds only the
-- candidate edges, in the queue's order, so a page reads the rows it returns
-- (and those the reader may not see), and a committed write never touches it.
--
-- The predicate is written exactly as the query writes it (partial-index
-- implication is proved syntactically).
--
-- The claims arm's twin is migration 525's index on `claims`, in a file of its
-- own because a `-- no-transaction` file holds exactly one statement (see 312).
--
-- INVALID-INDEX TRAP: a cancelled or failed CONCURRENTLY build leaves an
-- INVALID index of this name, and IF NOT EXISTS then skips it on a re-run.
-- Recovery: DROP INDEX CONCURRENTLY idx_edges_candidate_queue, re-apply.
--
-- UNDO: `docs/runbooks/526-undo.sql`.
-- **Applied to throwaway databases only, NOT to any deployed database.**
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_edges_candidate_queue
    ON public.edges (created_at, id)
    WHERE candidate_state = 'candidate';
