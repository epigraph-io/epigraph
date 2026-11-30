-- ===================================================================
-- 382-undo.sql: take migration 382 (`workflows.embed_opt_out`) back out, in
-- ONE transaction, on the migration (superuser) DSN.
--
-- READ FIRST: roll the binaries back to a build before 382 FIRST. A 382
-- binary reads the column on every workflow ingest, `add_step` and
-- `evolve_step`; once it is dropped those calls fail.
--
-- WHAT IT DOES:
--   1. Drops `workflows.embed_opt_out` (and its comment with it).
--
-- WHAT IT LOSES:
--   * Every stored opt-out. A pre-382 binary embeds the steps `add_step` and
--     `evolve_step` write to a workflow whose ingest said `embed: false`, as
--     it did before 382. Measure first if that matters:
--       SELECT count(*) FROM workflows WHERE embed_opt_out;
--
-- WHAT IT LEAVES:
--   * 382's `_sqlx_migrations` row; delete it as well if 382 is to be
--     re-applied by `epigraph-migrate`:
--       DELETE FROM _sqlx_migrations WHERE version = 382;
--
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

ALTER TABLE public.workflows DROP COLUMN IF EXISTS embed_opt_out;

COMMIT;
