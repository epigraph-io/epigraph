-- ===================================================================
-- 386-undo.sql: take migration 386 (the belief recompute queue) back out, in
-- ONE transaction, on the migration (superuser) DSN.
--
-- READ FIRST: stop and disable the drain's timer FIRST
-- (`systemctl disable --now epigraph-recompute-belief.timer`). A
-- `recompute_claim_belief --from-queue` run against a database without the
-- queue fails at its first read (exit 1); the list mode (`--input`,
-- `--stdin`) does not read the queue and keeps working.
--
-- WHAT IT DOES:
--   1. Drops the six enqueue triggers on `mass_functions` and `edges`.
--   2. Drops their two trigger functions and
--      `epigraph_relationship_moves_belief(text)`.
--   3. Drops `belief_recompute_queue` with every row in it (and its identity
--      sequence), and its `tenancy_exempt` row.
--
-- WHAT IT LOSES:
--   * Every queued claim: their caches stay as they are until an operator
--     recomputes them by list. Export the list first if it matters:
--       \copy (SELECT DISTINCT claim_id FROM public.belief_recompute_queue) TO 'queued.txt'
--     (`recompute_claim_belief --input queued.txt` takes that file as is).
--
-- WHAT IT LEAVES:
--   * 386's `_sqlx_migrations` row; delete it as well if 386 is to be
--     re-applied by `epigraph-migrate`:
--       DELETE FROM _sqlx_migrations WHERE version = 386;
--   * Every wave file a drain run wrote (they still restore their runs with
--     `restore_belief_cache --from <file>`).
--
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DROP TRIGGER IF EXISTS mass_functions_enqueue_belief_recompute_ins ON public.mass_functions;
DROP TRIGGER IF EXISTS mass_functions_enqueue_belief_recompute_upd ON public.mass_functions;
DROP TRIGGER IF EXISTS mass_functions_enqueue_belief_recompute_del ON public.mass_functions;
DROP TRIGGER IF EXISTS edges_enqueue_belief_recompute_ins ON public.edges;
DROP TRIGGER IF EXISTS edges_enqueue_belief_recompute_upd ON public.edges;
DROP TRIGGER IF EXISTS edges_enqueue_belief_recompute_del ON public.edges;

DROP FUNCTION IF EXISTS public.epigraph_enqueue_belief_recompute_bbas();
DROP FUNCTION IF EXISTS public.epigraph_enqueue_belief_recompute_edges();
DROP FUNCTION IF EXISTS public.epigraph_relationship_moves_belief(text);

DROP TABLE IF EXISTS public.belief_recompute_queue;
DELETE FROM public.tenancy_exempt WHERE table_name = 'belief_recompute_queue';

COMMIT;
