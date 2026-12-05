-- ===================================================================
-- 395-undo.sql: take migration 395 (the operator withdrawal records) back
-- out, in ONE transaction, on the migration (superuser) DSN.
--
-- READ FIRST: roll the `epigraph-operator` binary back to one from before
-- 395 FIRST. A binary from 395 on writes `claim_withdrawals` on every
-- `withdraw-claims --apply` and reads it on every `withdraw-claims-reverse`;
-- once the table is gone both fail (42P01) and write nothing. Nothing else
-- reads the table.
--
-- Undoing 395 DISCARDS every withdrawal record. The claims those runs
-- withdrew STAY retired (this file touches no claim), and their manifests
-- still list them, but `withdraw-claims-reverse` can no longer revive them
-- (it revives only a claim with a live record of the manifest's run), and
-- the typed-retirement backfill can no longer tell a withdrawal from any
-- other retirement without a successor. Export the rows first if either may
-- be needed:
--   \copy (SELECT * FROM public.claim_withdrawals) TO 'claim_withdrawals.csv' CSV HEADER
--
-- WHAT IT DOES: drops the table (its indexes and constraints go with it) and
-- its `tenancy_exempt` row.
--
-- WHAT IT LEAVES: 395's `_sqlx_migrations` row; delete it as well if 395 is
-- to be re-applied by `epigraph-migrate`:
--   DELETE FROM _sqlx_migrations WHERE version = 395;
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DROP TABLE IF EXISTS public.claim_withdrawals;
DELETE FROM public.tenancy_exempt WHERE table_name = 'claim_withdrawals';

COMMIT;
