-- ===================================================================
-- 416-undo.sql: take migration 416 (`public.relation_registry`, the SQL
-- mirror of the Rust relation registry) back out, in ONE transaction, on the
-- migration (superuser) DSN.
--
-- WHAT IT DOES:
--   1. Drops `public.relation_registry`.
--
-- WHAT IT LOSES:
--   * Nothing that is not also in the binary: the rows are a copy of
--     `epigraph_core::relation_registry::REGISTRY`, and only migration 416
--     writes them. No binary reads the table; the binary's writers and
--     readers use the Rust registry.
--
-- WHAT IT LEAVES:
--   * 416's `_sqlx_migrations` row; delete it as well if 416 is to be
--     re-applied by `epigraph-migrate`:
--       DELETE FROM _sqlx_migrations WHERE version = 416;
--
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DROP TABLE IF EXISTS public.relation_registry;

COMMIT;
