-- ===================================================================
-- 415-undo.sql: take migration 415 (the R-80 fold provenance marker:
-- `claims.belief_folded_at`, `mass_functions.first_stored_at` and their
-- triggers) back out, in ONE transaction, on the migration (superuser) DSN.
--
-- WHAT IT DOES:
--   1. Drops the four triggers and the two trigger functions.
--   2. Drops `claims.belief_folded_at` and `mass_functions.first_stored_at`.
--
-- WHAT IT LOSES:
--   * When each cache was written and when each BBA was first stored. The
--     older binary does not read them: its R-80 vacate takes any cached
--     belief for one that could have folded every input, so a cache written
--     before an inadmissible input existed is blanked again by the next
--     claim-wide recompute.
--
-- ROLL THE BINARY BACK FIRST: a binary built with 415 reads both columns in
-- every R-80 vacate decision (and the factor backfill returns
-- `first_stored_at` from its delete), so it fails those paths without them.
--
-- WHAT IT LEAVES:
--   * 415's body of `epigraph_operator_team_claim_guard()`, which admits
--     `belief_folded_at` beside 392's columns. With the column dropped the
--     extra name matches nothing, so the guard behaves as 392's; re-run 392's
--     `CREATE OR REPLACE FUNCTION` for it if the snapshot must match 414.
--   * 415's `_sqlx_migrations` row; delete it as well if 415 is to be
--     re-applied by `epigraph-migrate`:
--       DELETE FROM _sqlx_migrations WHERE version = 415;
--
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DROP TRIGGER IF EXISTS claims_stamp_belief_folded_at_ins ON public.claims;
DROP TRIGGER IF EXISTS claims_stamp_belief_folded_at_upd ON public.claims;
DROP TRIGGER IF EXISTS mass_functions_keep_first_stored_at_ins ON public.mass_functions;
DROP TRIGGER IF EXISTS mass_functions_keep_first_stored_at_upd ON public.mass_functions;
DROP FUNCTION IF EXISTS public.epigraph_stamp_belief_folded_at();
DROP FUNCTION IF EXISTS public.epigraph_keep_first_stored_at();

ALTER TABLE public.claims DROP COLUMN IF EXISTS belief_folded_at;
ALTER TABLE public.mass_functions DROP COLUMN IF EXISTS first_stored_at;

COMMIT;
