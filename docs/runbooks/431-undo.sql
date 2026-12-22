-- ===================================================================
-- 431-undo.sql: take migration 431 (the team-scoped authority read and its
-- reader registry) back out, in ONE transaction, on the migration
-- (superuser) DSN.
--
-- READ FIRST. Roll back first any binary built against 431: its route
-- `GET /api/v1/groups/:id/authority/:agent_id` calls
-- `epigraph_team_authority`, and the operator CLI's
-- `register-team-authority-reader` / `revoke-team-authority-reader` call the
-- registry definers. After this runs, a host resolver that relies on the
-- route fails closed (every writer is unverified).
--
-- WHAT IT DOES
--   1. Records ONE `platform.team_authority_readers_dropped` event naming
--      how many live registrations (and rows) it ends: an undo must not
--      silently end a reader.
--   2. Drops the read first (nothing else calls it), then the two registry
--      definers, the table (its four triggers with it; DROP TABLE fires no
--      DELETE trigger) and the trigger functions.
--   3. Drops the `security_events_team_authority_privileged` INSERT policy.
--
-- WHAT IT LEAVES: every `team_authority.read` and
-- `platform.team_authority_reader_*` event (history) and 431's
-- `_sqlx_migrations` row. Re-introducing the read is a NEW migration, never a
-- re-run of 431. Idempotent: a second run records and drops nothing.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$ BEGIN
    IF to_regclass('public.team_authority_readers') IS NOT NULL THEN
        INSERT INTO public.security_events (event_type, agent_id, success, details)
        SELECT 'platform.team_authority_readers_dropped', NULL, true,
               jsonb_build_object('live_readers', count(*) FILTER (WHERE revoked_at IS NULL),
                                  'rows', count(*),
                                  'reason', '431-undo',
                                  'recorded_by', session_user)
          FROM public.team_authority_readers;
    END IF;
END $$;

DROP FUNCTION IF EXISTS public.epigraph_team_authority(uuid, uuid);
DROP FUNCTION IF EXISTS public.epigraph_register_team_authority_reader(uuid, text);
DROP FUNCTION IF EXISTS public.epigraph_revoke_team_authority_reader(uuid, text);
DROP TABLE IF EXISTS public.team_authority_readers;
DROP FUNCTION IF EXISTS public.epigraph_team_authority_readers_audit();
DROP FUNCTION IF EXISTS public.epigraph_team_authority_readers_refuse_delete();
DROP FUNCTION IF EXISTS public.epigraph_team_authority_readers_guard_update();
DROP FUNCTION IF EXISTS public.epigraph_team_authority_readers_guard_insert();
DROP POLICY IF EXISTS security_events_team_authority_privileged ON public.security_events;

COMMIT;
