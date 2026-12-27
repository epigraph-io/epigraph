-- Undo migration 506 (backlog f4d3d65f): the application role gets DELETE on
-- `workflow_executions` back.
--
-- WHAT IT LEAVES: every row; 506's `_sqlx_migrations` row, so `epigraph-migrate`
-- does not run 506 again. To put it back, apply the file by hand:
--   psql -v ON_ERROR_STOP=1 -1 -f migrations/506_workflow_executions_no_app_delete.sql
--
-- ORDER: none. No binary depends on 506, and `485-undo.sql` shares no object
-- with it.
--
-- Run on the migration (superuser or table-owner) DSN, with
-- `psql -v ON_ERROR_STOP=1`. One transaction, idempotent.
BEGIN;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT DELETE ON public.workflow_executions TO epigraph_app';
    END IF;
END $$;
COMMIT;
