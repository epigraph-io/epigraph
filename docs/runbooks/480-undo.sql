-- ===================================================================
-- 480-undo.sql: take migration 480 (`claims_enqueue_embedding_on_return`, the
-- embedding outbox for a claim that comes back) back out, in ONE transaction,
-- on the migration (superuser) DSN.
--
-- READ FIRST: after this runs, a claim an UPDATE makes embeddable again no
-- longer enqueues an `embedding_generation` job. Where its path embeds inline
-- and that does not land, and where the path embeds nothing, the claim waits
-- for `embed_backfill`. No binary needs rolling back first.
--
-- WHAT IT DOES: drops the trigger `claims_enqueue_embedding_on_return` on
-- `public.claims`, the function
-- `public.epigraph_enqueue_claim_embedding_on_return()`, the index
-- `jobs_pending_claim_embedding_idx` and the function it indexes,
-- `public.epigraph_embedding_job_claim_id(jsonb)`. 375's trigger is not touched, and the two
-- undos run in either order.
--
-- WHAT IT LEAVES: the jobs 480 already enqueued (ordinary embedding jobs the
-- drain carries out), and 480's `_sqlx_migrations` row. Re-introducing the
-- trigger is a NEW migration, never a re-run of 480. Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DROP TRIGGER IF EXISTS claims_enqueue_embedding_on_return ON public.claims;
DROP FUNCTION IF EXISTS public.epigraph_enqueue_claim_embedding_on_return();
DROP INDEX IF EXISTS public.jobs_pending_claim_embedding_idx;
DROP FUNCTION IF EXISTS public.epigraph_embedding_job_claim_id(jsonb);

COMMIT;
