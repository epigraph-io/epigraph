-- ===================================================================
-- 396-undo.sql: take migration 396 (a person narrows their own claims from
-- the app) back out, in ONE transaction, on the migration (superuser) DSN.
--
-- READ FIRST: roll the API and MCP binaries back FIRST. A binary built with
-- 396 calls `epigraph_narrow_claims` from the MCP tool `narrow_claims` and
-- from `POST /api/v1/claims/narrow`, and gets 42883 once it is dropped.
--
-- WHAT IT DOES:
--   * drops `epigraph_narrow_claims(uuid[], text, text)` and its three
--     helpers (`epigraph_narrowing_built_on(uuid, uuid, timestamptz)`,
--     `epigraph_narrowing_readers_losing(boolean, uuid, uuid)`,
--     `epigraph_reads_group(uuid, uuid)`);
--   * drops the restrictive policy `security_events_visibility_act_privileged`:
--     from then on an application session may again append its own
--     attributed `claim.publicized`, `claim.shared_with_team` and
--     `claim.narrowed` rows (077's append policy), which opens nothing once
--     the act that read them is gone;
--   * drops `share_settings` (the undo window).
-- From then on every narrowing is maintenance-only again (R2 as before 396).
--
-- WHAT IT LEAVES: every claim a person narrowed stays narrowed (with its
-- derived rows and re-met edges), and every `claim.narrowed` audit row stays.
-- 396's `_sqlx_migrations` row stays. Re-introducing the change is a NEW
-- migration, never a re-run of 396. Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DROP FUNCTION IF EXISTS public.epigraph_narrow_claims(uuid[], text, text);
DROP FUNCTION IF EXISTS public.epigraph_narrowing_built_on(uuid, uuid, timestamptz);
DROP FUNCTION IF EXISTS public.epigraph_narrowing_readers_losing(boolean, uuid, uuid);
DROP FUNCTION IF EXISTS public.epigraph_reads_group(uuid, uuid);
DROP POLICY IF EXISTS security_events_visibility_act_privileged ON public.security_events;
DROP TABLE IF EXISTS public.share_settings;

COMMIT;
