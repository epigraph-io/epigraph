-- ===================================================================
-- 423-undo.sql: take migration 423 (the external-identity crosswalk,
-- backlog 16f30831, K9 part 1) back out, in ONE transaction, on the
-- migration (superuser) DSN.
--
-- READ FIRST: ROLL THE BINARIES BACK BEFORE THIS RUNS. A 423 binary's
-- `resolve_external_id` tool, its REST twin `GET /api/v1/resolve/external`
-- and the claim import path read and write `external_identifiers`; they fail
-- once it is gone. (`resolve_claim_id_prefix` with `kind` and
-- `GET /api/v1/resolve/prefix` read no 423 object and keep working.)
--
-- WHAT IT DOES:
--   * drops the nine sync triggers 423 put on `claims`, `edges` and `papers`
--     (`<table>_external_identifiers_{ins,upd,del}`);
--   * drops `public.epigraph_sync_external_identifiers()`;
--   * drops `public.external_identifiers` (its indexes, policies and grants
--     go with it).
--
-- WHAT IT LOSES: the crosswalk rows only. They are derived: every one is
-- re-derivable from the `properties.external` its record still carries,
-- which this undo does not touch, and re-applying 423 backfills them again.
-- The uniqueness the index enforced is not enforced while 423 is out, so a
-- write in that window can leave two current records of one owner group
-- declaring one identity, and a re-apply of 423 then refuses (23505) until
-- one of them is corrected.
--
-- WHAT IT LEAVES: 423's `_sqlx_migrations` row; delete it as well if 423 is
-- to be re-applied by `epigraph-migrate`:
--     DELETE FROM _sqlx_migrations WHERE version = 423;
--
-- Idempotent: a second run changes nothing.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DROP TRIGGER IF EXISTS claims_external_identifiers_ins ON public.claims;
DROP TRIGGER IF EXISTS claims_external_identifiers_upd ON public.claims;
DROP TRIGGER IF EXISTS claims_external_identifiers_del ON public.claims;
DROP TRIGGER IF EXISTS edges_external_identifiers_ins ON public.edges;
DROP TRIGGER IF EXISTS edges_external_identifiers_upd ON public.edges;
DROP TRIGGER IF EXISTS edges_external_identifiers_del ON public.edges;
DROP TRIGGER IF EXISTS papers_external_identifiers_ins ON public.papers;
DROP TRIGGER IF EXISTS papers_external_identifiers_upd ON public.papers;
DROP TRIGGER IF EXISTS papers_external_identifiers_del ON public.papers;

DROP FUNCTION IF EXISTS public.epigraph_sync_external_identifiers();
DROP TABLE IF EXISTS public.external_identifiers;

COMMIT;
