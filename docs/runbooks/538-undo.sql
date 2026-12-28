-- ===================================================================
-- 538-undo.sql: take migration 538 (row security for `events` and
-- `learning_events`, column grants on `workflow_executions`) back out, in ONE
-- transaction, on the migration (superuser or table-owner) DSN, with
-- `psql -v ON_ERROR_STOP=1`.
--
-- ROLL THE BINARIES BACK FIRST. A binary built with 538 calls
-- `epigraph_events_latest_version()` and `epigraph_event_log_bounds(...)`, and
-- the API lists both tables in `FORCE_PROTECTED_SET` and refuses to serve where
-- one is not FORCEd.
--
-- WHAT GOES: the policies and row-security flags of both tables, the four
-- functions, and the column grants (the application role gets its table-wide
-- UPDATE on `workflow_executions` back). Who may read an event or a learning
-- event is then decided by the reading statement alone, as before 538.
--
-- WHAT IT LEAVES: every row; 538's `_sqlx_migrations` row, so `epigraph-migrate`
-- does not run 538 again. To put it back, apply the file by hand:
--   psql -v ON_ERROR_STOP=1 -1 -f migrations/538_event_log_row_security.sql
-- Also the two names in `docs/runbooks/079-undo.sql`, where `NO FORCE` on a
-- table that is not FORCEd is a no-op.
--
-- ORDER: before `125-undo.sql`, `250-undo.sql`, `450-undo.sql`, `499-undo.sql`
-- and `530-undo.sql`. Each takes away something 538 uses, and each is refused
-- while 538 is applied.
--
-- Refuses (55000, nothing changed) when either table carries a policy that is
-- not 538's: undo the later migration first.
--
-- LOCKS: ACCESS EXCLUSIVE on both tables for an instant. Every write path
-- inserts an event, so on a busy instance the 3s `lock_timeout` can fail it with
-- nothing changed: run it again.
--
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';
LOCK TABLE public.learning_events IN ACCESS EXCLUSIVE MODE;
LOCK TABLE public.events IN ACCESS EXCLUSIVE MODE;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_policy
                WHERE polrelid IN ('public.events'::regclass, 'public.learning_events'::regclass)
                  AND polname <> ALL (ARRAY[
                   'events_bypass', 'events_insert', 'events_read', 'events_elevated_read',
                   'events_session_kind', 'learning_events_bypass', 'learning_events_insert',
                   'learning_events_read', 'learning_events_elevated_no_insert',
                   'learning_events_elevated_no_update', 'learning_events_elevated_no_delete'])) THEN
        RAISE EXCEPTION '538-undo: events or learning_events carries a policy that is not '
                        '538''s. Undo the later migration first; nothing was changed'
              USING ERRCODE = '55000';
    END IF;
END $$;
DROP POLICY IF EXISTS events_bypass ON public.events;
DROP POLICY IF EXISTS events_insert ON public.events;
DROP POLICY IF EXISTS events_read ON public.events;
DROP POLICY IF EXISTS events_elevated_read ON public.events;
DROP POLICY IF EXISTS events_session_kind ON public.events;
ALTER TABLE public.events NO FORCE ROW LEVEL SECURITY;
ALTER TABLE public.events DISABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS learning_events_bypass ON public.learning_events;
DROP POLICY IF EXISTS learning_events_insert ON public.learning_events;
DROP POLICY IF EXISTS learning_events_read ON public.learning_events;
DROP POLICY IF EXISTS learning_events_elevated_no_insert ON public.learning_events;
DROP POLICY IF EXISTS learning_events_elevated_no_update ON public.learning_events;
DROP POLICY IF EXISTS learning_events_elevated_no_delete ON public.learning_events;
ALTER TABLE public.learning_events NO FORCE ROW LEVEL SECURITY;
ALTER TABLE public.learning_events DISABLE ROW LEVEL SECURITY;
DROP FUNCTION IF EXISTS public.epigraph_event_subjects_readable(jsonb, uuid[]);
DROP FUNCTION IF EXISTS public.epigraph_event_edge_exists(jsonb);
DROP FUNCTION IF EXISTS public.epigraph_events_latest_version();
DROP FUNCTION IF EXISTS public.epigraph_event_log_bounds(xid8, bigint, uuid);
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
        -- The table-level REVOKE takes 538's column grants with it.
        EXECUTE 'REVOKE UPDATE ON public.workflow_executions FROM epigraph_app';
        EXECUTE 'GRANT UPDATE ON public.workflow_executions TO epigraph_app';
    END IF;
END $$;
COMMIT;
