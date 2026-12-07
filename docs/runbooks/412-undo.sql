-- ===================================================================
-- 412-undo.sql: take migration 412 (the `mass_functions.class_weight_baked`
-- flag) back out, in ONE transaction, on the migration (superuser) DSN.
--
-- WHAT IT DOES:
--   1. Drops `mass_functions.class_weight_baked`.
--
-- WHAT IT LOSES:
--   * Which rows carry a baked class weight. Every row 412 flagged was
--     untyped when 412 ran, so a row still untyped reads the same without
--     the flag. A flagged row typed since (by a backfill or an operator)
--     would be weighted a second time by the fold once the flag is gone.
--     List those first if it matters:
--       \copy (SELECT id, claim_id, evidence_type FROM public.mass_functions WHERE class_weight_baked AND evidence_type IS NOT NULL) TO 'class-weight-baked-typed.csv' CSV
--
-- ROLL THE BINARY BACK FIRST: every BBA reader of a binary built with 412
-- selects the column, so that binary fails every fold without it. The older
-- binary also builds assess masses with the class weight in them again;
-- assess rows written by the 412 binary (raw masses, typed) stay correct
-- under it, because it applies the class weight at the fold for a typed row.
--
-- WHAT IT LEAVES:
--   * 412's `_sqlx_migrations` row; delete it as well if 412 is to be
--     re-applied by `epigraph-migrate`:
--       DELETE FROM _sqlx_migrations WHERE version = 412;
--
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

ALTER TABLE public.mass_functions DROP COLUMN IF EXISTS class_weight_baked;

COMMIT;
