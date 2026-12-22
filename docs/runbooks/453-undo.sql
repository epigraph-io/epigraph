-- ===================================================================
-- 453-undo.sql: take migration 453 (`claim_resolutions` and its functions and
-- triggers; backlog 915dc064) back out, in ONE transaction, on the migration
-- (superuser) DSN.
--
-- ORDER: the binary FIRST. A binary built with 453 calls
-- `epigraph_resolution_begin` and reads `claim_resolutions`; without them it
-- cannot settle a challenge or list challenges. Roll it back, then run this.
--
-- EXPORT FIRST. This DROPS the record of what each resolution claim settled,
-- which nothing else holds:
--   \copy (SELECT * FROM public.claim_resolutions) TO 'claim_resolutions.csv' CSV HEADER
--
-- WHAT IT LEAVES: the resolution claims (ordinary claims labelled `resolution`),
-- the challenges filed on them, each settled challenge's state, the
-- `security_events` rows, and 453's `_sqlx_migrations` row. From then on a
-- resolution claim NO LONGER FOLLOWS the claims it is about: a claim that is
-- narrowed later leaves its resolutions where they are. Idempotent.
-- Re-introducing the table is a NEW migration.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';
DROP TRIGGER IF EXISTS claims_resolutions_follow ON public.claims;
DROP TRIGGER IF EXISTS claims_resolution_width_guard ON public.claims;
DROP FUNCTION IF EXISTS public.epigraph_claim_resolutions_follow();
DROP FUNCTION IF EXISTS public.epigraph_claim_resolution_width_guard();
DROP FUNCTION IF EXISTS public.epigraph_resolution_record(
    uuid, uuid, uuid, uuid, uuid, text, uuid, jsonb);
DROP FUNCTION IF EXISTS public.epigraph_resolution_project(uuid);
DROP FUNCTION IF EXISTS public.epigraph_resolution_begin(uuid, uuid, uuid, uuid, text);
DROP FUNCTION IF EXISTS public.epigraph_resolution_status(uuid);
DROP FUNCTION IF EXISTS public.epigraph_resolution_tenancy(uuid);
DROP FUNCTION IF EXISTS public.epigraph_resolution_home(uuid, uuid, uuid);
DROP FUNCTION IF EXISTS public.epigraph_resolution_in_force(text);
DROP FUNCTION IF EXISTS public.epigraph_resolution_challenge_state(uuid);
DROP TABLE IF EXISTS public.claim_resolutions;
COMMIT;
