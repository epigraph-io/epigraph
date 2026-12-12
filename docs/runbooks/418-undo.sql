-- ===================================================================
-- 418-undo.sql: take migration 418 (`workflow_outcome_reports.metrics`,
-- optional per-run numeric metrics on hierarchical outcome reports) back
-- out, in ONE transaction, on the migration (superuser) DSN.
--
-- WHAT IT DOES:
--   1. Drops `workflow_outcome_reports.metrics` and, with it, its CHECK
--      `workflow_outcome_reports_metrics_shape`.
--
-- WHAT IT LOSES:
--   * Every metric a report carried. The reports themselves (success,
--     outcome_details, run_label, tenancy) are untouched.
--
-- ROLL THE BINARY BACK FIRST: a binary built with 418 writes the column on
-- every hierarchical outcome report and reads it in the run_label summary
-- and the cohort comparison, so those paths fail without it.
--
-- WHAT IT LEAVES:
--   * 418's `_sqlx_migrations` row; delete it as well if 418 is to be
--     re-applied by `epigraph-migrate` (418's drift guard refuses to run
--     while the column still exists, so drop the column first):
--       DELETE FROM _sqlx_migrations WHERE version = 418;
--
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

ALTER TABLE public.workflow_outcome_reports DROP COLUMN IF EXISTS metrics;

COMMIT;
