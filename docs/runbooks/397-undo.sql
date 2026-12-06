-- ===================================================================
-- 397-undo.sql: take migration 397 (`evidence.blob_hash`) back out, in ONE
-- transaction, on the migration (superuser) DSN.
--
-- READ FIRST: no binary of the change that added 397 reads or writes the
-- column, so no binary rollback is needed for it. A LATER binary that writes
-- or reads `evidence.blob_hash` must be rolled back first; once the column
-- is dropped its statements fail.
--
-- WHAT IT DOES:
--   1. Drops `evidence.blob_hash`, and with it its CHECK
--      (`evidence_blob_hash_is_blake3`) and its comment.
--
-- WHAT IT LOSES:
--   * Every stored blob digest. Measure first if that matters:
--       SELECT count(*) FROM evidence WHERE blob_hash IS NOT NULL;
--
-- WHAT IT LEAVES:
--   * 397's `_sqlx_migrations` row; delete it as well if 397 is to be
--     re-applied by `epigraph-migrate`:
--       DELETE FROM _sqlx_migrations WHERE version = 397;
--
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '5s';

ALTER TABLE public.evidence DROP COLUMN IF EXISTS blob_hash;

COMMIT;
