-- ===================================================================
-- 413-undo.sql: take migration 413 (`epigraph_add_plan_member`, the plan
-- membership definer `add_step` calls when the caller does not write a
-- public plan's group) back out, in ONE transaction, on the migration
-- (superuser) DSN.
--
-- READ FIRST: roll the binaries back to a build before 413 FIRST. A 413
-- binary calls the function for every identity-arm `add_step` on a public
-- plan in a group the caller does not write; without it that call fails
-- (42883) instead of writing.
--
-- WHAT IT DOES: drops the function.
--
-- WHAT IT LEAVES:
--   * The `executes` edges the function wrote: public, owned by their plan's
--     group (409's rule), exactly as a writer of that group would have
--     written them. Nothing distinguishes them but their
--     `workflows.plan_member_write` `security_events` rows, which stay.
--   * 413's `_sqlx_migrations` row; delete it as well if 413 is to be
--     re-applied by `epigraph-migrate`:
--       DELETE FROM _sqlx_migrations WHERE version = 413;
--
-- **Applied to throwaway databases only, NOT to any deployed database.**
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DROP FUNCTION IF EXISTS public.epigraph_add_plan_member(
    uuid, uuid[], jsonb[], uuid[], timestamptz[], bytea[], bytea[], uuid, uuid, uuid, boolean);

COMMIT;
