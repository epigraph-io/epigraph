-- ===================================================================
-- 375-undo.sql: take migration 375 (`claims_enqueue_embedding`, the
-- embedding outbox on `claims`) back out, in ONE transaction, on the
-- migration (superuser) DSN.
--
-- READ FIRST: after this runs, a new claim no longer enqueues an
-- `embedding_generation` job at COMMIT. A claim whose inline embed does not
-- land waits for the maintenance backfill's next sweep again, as before 375.
-- No binary needs rolling back first: no code reads or writes the trigger.
--
-- WHAT IT DOES: drops the trigger `claims_enqueue_embedding` on
-- `public.claims` and the function `public.epigraph_enqueue_claim_embedding()`.
-- Nothing else in 375 exists to undo: the migration created no table, policy,
-- grant or row of its own.
--
-- WHAT IT LEAVES: the jobs 375 already enqueued (ordinary embedding jobs the
-- drain carries out; cancel the pending ones with
-- `drain_jobs --cancel-pending embedding_generation` if they are not wanted),
-- and 375's `_sqlx_migrations` row. Re-introducing the trigger is a NEW
-- migration, never a re-run of 375. Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DROP TRIGGER IF EXISTS claims_enqueue_embedding ON public.claims;
DROP FUNCTION IF EXISTS public.epigraph_enqueue_claim_embedding();

COMMIT;
