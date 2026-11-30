-- ===================================================================
-- 379-undo.sql: take migration 379 (`epigraph_decomposition_exists`, the
-- existence-only decomposition definer; backlog 7200fafd) back out, in ONE
-- transaction, on the migration (superuser or maintenance) DSN.
--
-- READ FIRST: roll `decompose_claims` back to a build that does not call the
-- definer FIRST. A 379 build calls it on every `--as-agent` selection, plan
-- check and edge write, and errors (42883) once it is gone. The maintenance
-- path never calls it.
--
-- WHAT IT DOES: drops `public.epigraph_decomposition_exists(uuid, uuid)`.
-- Nothing else: 379 created no table, column, policy or grant on anything
-- but its own function.
--
-- WHAT IT LEAVES:
--   * every edge and atom a 379 run wrote (it wrote nothing 379-specific);
--   * 379's `_sqlx_migrations` row; delete it as well if 379 is to be
--     re-applied by `epigraph-migrate`:
--       DELETE FROM _sqlx_migrations WHERE version = 379;
--
-- WHAT UNDOING RE-OPENS: an `--as-agent` run decomposes a public parent it
-- writes again when that parent's only decomposition edges are hidden from it,
-- and writes a second edge next to a hidden one onto the same public atom.
--
-- Idempotent: a second run changes nothing.
-- ===================================================================

BEGIN;
SET LOCAL lock_timeout = '3s';

DROP FUNCTION IF EXISTS public.epigraph_decomposition_exists(uuid, uuid);

COMMIT;
