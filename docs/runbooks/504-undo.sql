-- ===================================================================
-- 504-undo.sql: take migration 504 (`epigraph_groups_reseal_overdue`, the
-- instance count behind the `epigraph_groups_reseal_required` gauge) back
-- out, in ONE transaction, on the migration (superuser or maintenance) DSN.
--
-- WHAT IT DOES: drops `public.epigraph_groups_reseal_overdue()`. Nothing
-- else: 504 created no table, column, policy or grant on anything but its own
-- function, and changed no row.
--
-- EFFECT ON THE API: none on any request. An API built with 504 keeps serving
-- and exports the gauge as -1 ("not measured") with a warning on each sample
-- until 504 is applied again. No binary has to be rolled back first.
--
-- WHAT IT LEAVES: 504's `_sqlx_migrations` row; delete it as well if 504 is to
-- be re-applied by `epigraph-migrate`:
--       DELETE FROM _sqlx_migrations WHERE version = 504;
--
-- Idempotent: a second run changes nothing.
-- ===================================================================

BEGIN;
SET LOCAL lock_timeout = '3s';

DROP FUNCTION IF EXISTS public.epigraph_groups_reseal_overdue();

COMMIT;
