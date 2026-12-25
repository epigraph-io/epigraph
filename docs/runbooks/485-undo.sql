-- ===================================================================
-- 485-undo.sql: take migration 485 (`tasks` is maintenance-only; backlog
-- f4d3d65f) back out, in ONE transaction, on the migration (superuser or
-- table-owner) DSN.
--
-- ROLL THE BINARY BACK FIRST. A binary built with 485 lists `tasks` in
-- `FORCE_PROTECTED_SET` and refuses to serve where the table exists un-FORCEd.
-- `epigraph-migrate` does NOT bring 485 back afterwards: its `_sqlx_migrations`
-- row stays, so the version is skipped. To put it back for such a binary, apply
-- the file again by hand on the migration DSN:
--   psql -v ON_ERROR_STOP=1 -1 -f migrations/485_tasks_maintenance_only.sql
-- Do not run `079-undo.sql` for this: it takes FORCE off every table.
--
-- Run this file with `psql -v ON_ERROR_STOP=1`: without it psql prints a
-- refusal and still exits 0.
--
-- WHAT GOES: the one policy and both row-security flags; and the application
-- role gets INSERT, UPDATE and DELETE on it back, and DELETE on
-- `workflow_executions`. EVERY application session can then read and write
-- every task again, as before 485, including any row a maintenance session wrote
-- while 485 was in force. If the table holds rows (`SELECT count(*) FROM tasks`
-- on the maintenance DSN), decide that deliberately first.
--
-- WHAT IT LEAVES: every row; 485's `_sqlx_migrations` row; the table's name in
-- `docs/runbooks/079-undo.sql`, where `NO FORCE` on a table that is not FORCEd
-- is a no-op.
--
-- Refuses (55000, nothing changed) when the table carries a policy that is not
-- 485's: a later migration reclassified it, and its undo runs first.
--
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';
LOCK TABLE public.tasks IN ACCESS EXCLUSIVE MODE;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_policy
                WHERE polrelid = 'public.tasks'::regclass
                  AND polname <> 'tasks_bypass_only') THEN
        RAISE EXCEPTION '485-undo: public.tasks carries a policy that is not 485''s. Undo the '
                        'later migration first; nothing was changed'
              USING ERRCODE = '55000';
    END IF;
END $$;
DROP POLICY IF EXISTS tasks_bypass_only ON public.tasks;
ALTER TABLE public.tasks NO FORCE ROW LEVEL SECURITY;
ALTER TABLE public.tasks DISABLE ROW LEVEL SECURITY;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT INSERT, UPDATE, DELETE ON public.tasks TO epigraph_app';
        EXECUTE 'GRANT DELETE ON public.workflow_executions TO epigraph_app';
    END IF;
END $$;
COMMIT;
