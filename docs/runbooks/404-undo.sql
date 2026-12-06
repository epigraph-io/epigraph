-- ===================================================================
-- 404-undo.sql: take migration 404 (the database check on belief-profile
-- overrides and the frame-tier enqueue) back out, in ONE transaction, on the
-- migration (superuser) DSN.
--
-- WHAT IT DOES:
--   1. Drops the guard triggers on `frames` and `perspectives` and the
--      enqueue trigger on `frames`.
--   2. Drops the five functions 404 created.
--   3. Deletes the queue rows of reason `frame_profile` and narrows 386's
--      reason check back to its three reasons.
--
-- WHAT IT LOSES:
--   * Every queued `frame_profile` row: those caches stay as they are until
--     an operator recomputes them by list. Export the list first if it
--     matters:
--       \copy (SELECT DISTINCT claim_id FROM public.belief_recompute_queue WHERE reason = 'frame_profile') TO 'frame-profile-queued.txt'
--     (`recompute_claim_belief --input frame-profile-queued.txt` takes it).
--   * The database check: a raw SQL write can store an override the read
--     path ignores again. `epigraph-operator frame-belief-profile` still
--     validates in Rust, but its scheduled-recompute check then refuses every
--     write to a frame that has claims (nothing queues them): roll the binary
--     back with the migration, or recompute those claims by list.
--
-- WHAT IT LEAVES:
--   * Every stored `belief_profile` object, valid or not.
--   * 404's `_sqlx_migrations` row; delete it as well if 404 is to be
--     re-applied by `epigraph-migrate`:
--       DELETE FROM _sqlx_migrations WHERE version = 404;
--
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DROP TRIGGER IF EXISTS frames_belief_profile_override_guard ON public.frames;
DROP TRIGGER IF EXISTS perspectives_belief_profile_override_guard ON public.perspectives;
DROP TRIGGER IF EXISTS frames_enqueue_belief_recompute_profile ON public.frames;

DROP FUNCTION IF EXISTS public.epigraph_enqueue_belief_recompute_frame();
DROP FUNCTION IF EXISTS public.epigraph_belief_profile_override_guard();
DROP FUNCTION IF EXISTS public.epigraph_belief_profile_override_problem(jsonb);
DROP FUNCTION IF EXISTS public.epigraph_belief_profile_node_problem(jsonb, jsonb, text);
DROP FUNCTION IF EXISTS public.epigraph_belief_profile_shape();

DELETE FROM public.belief_recompute_queue WHERE reason = 'frame_profile';
ALTER TABLE public.belief_recompute_queue
    DROP CONSTRAINT IF EXISTS belief_recompute_queue_reason_known,
    ADD CONSTRAINT belief_recompute_queue_reason_known
        CHECK (reason IN ('mass_function', 'edge', 'operator'));

COMMIT;
