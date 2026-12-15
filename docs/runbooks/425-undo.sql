-- ===================================================================
-- 425-undo.sql: take migration 425 (workflow runs that lock a generation)
-- back out, in ONE transaction, on the migration (superuser) DSN.
--
-- READ FIRST: roll the MCP binary back to one from before 425 FIRST. A binary
-- from 425 on writes `run_id` on every hierarchical outcome report and step
-- row and reads it in `get_workflow_executions`, so once the columns are gone
-- every such report and read fails. The binary from before 425 reads and
-- writes nothing 425 adds.
--
-- Undoing 425 DISCARDS every recorded run (`workflow_runs`) and every
-- report's and step row's `run_id`. The reports and step rows themselves are
-- kept; after it, nothing records which run (and so which locked generation
-- check) a report was made under.
--
-- WHAT IT DOES: drops the table (its policies, trigger, index and
-- constraints go with it), the unique index on the reports' run ids, and both
-- `run_id` columns.
--
-- WHAT IT LEAVES: 425's `_sqlx_migrations` row; delete it as well if 425 is
-- to be re-applied by `epigraph-migrate`:
--   DELETE FROM _sqlx_migrations WHERE version = 425;
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DROP INDEX IF EXISTS public.workflow_outcome_reports_run_once;
ALTER TABLE public.workflow_outcome_reports DROP COLUMN IF EXISTS run_id;
ALTER TABLE public.behavioral_executions DROP COLUMN IF EXISTS run_id;
DROP TABLE IF EXISTS public.workflow_runs;

COMMIT;
