-- ===================================================================
-- 427-undo.sql: take migration 427 (`epigraph_group_member_roster`,
-- `epigraph_reads_group_roster`) back out, in ONE transaction, on the migration (superuser) DSN.
--
-- READ FIRST: roll the API and MCP binaries back to a build WITHOUT 427
-- before running this. A binary built with 427 calls both functions from
-- `GET /api/v1/groups/:id/members` and MCP `list_group_members`, and answers
-- both 42883 (a 500) once they are gone. Nothing else calls them.
--
-- WHAT IT DOES: drops the two functions. 427 changes nothing else (no table, no
-- other body, no grant on anything else).
--
-- WHAT IT LEAVES: 427's `_sqlx_migrations` row. Delete it as well if 427 is
-- to be re-applied by `epigraph-migrate`:
--   DELETE FROM _sqlx_migrations WHERE version = 427;
-- ===================================================================

BEGIN;
SET LOCAL lock_timeout = '3s';
DROP FUNCTION IF EXISTS public.epigraph_group_member_roster(uuid);
DROP FUNCTION IF EXISTS public.epigraph_reads_group_roster(uuid);
COMMIT;
