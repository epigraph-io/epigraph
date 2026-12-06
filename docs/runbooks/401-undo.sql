-- ===================================================================
-- 401-undo.sql: take migration 401 (the database check on belief-profile
-- overrides) back out, in ONE transaction, on the migration (superuser) DSN.
--
-- WHAT IT DOES:
--   1. Drops the guard triggers on `frames` and `perspectives`.
--   2. Drops the four functions 401 created.
--
-- WHAT IT LOSES:
--   * The database check: a raw SQL write can store an override the read
--     path ignores again.
--
-- WHAT IT LEAVES:
--   * Every stored `belief_profile` object, valid or not.
--   * 401's `_sqlx_migrations` row; delete it as well if 401 is to be
--     re-applied by `epigraph-migrate`:
--       DELETE FROM _sqlx_migrations WHERE version = 401;
--
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DROP TRIGGER IF EXISTS frames_belief_profile_override_guard ON public.frames;
DROP TRIGGER IF EXISTS perspectives_belief_profile_override_guard ON public.perspectives;

DROP FUNCTION IF EXISTS public.epigraph_belief_profile_override_guard();
DROP FUNCTION IF EXISTS public.epigraph_belief_profile_override_problem(jsonb);
DROP FUNCTION IF EXISTS public.epigraph_belief_profile_node_problem(jsonb, jsonb, text);
DROP FUNCTION IF EXISTS public.epigraph_belief_profile_shape();

COMMIT;
