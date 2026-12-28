-- Undo migration 234 (operated_agent_reads_human_teams): drop the read definer.
-- Run on a maintenance connection. Idempotent. Afterwards an operated agent's read set is its own
-- memberships again: binaries that know 234 treat the missing function (SQLSTATE 42883) as "no team".
--
-- WHAT IT LEAVES: 234's `_sqlx_migrations` row, so `epigraph-migrate` does not run 234
-- again: bringing the change back is a NEW migration.
-- While the row stays, `epigraph-tenancy-backfill verify` fails and names the dropped
-- function.
DROP FUNCTION IF EXISTS public.epigraph_readable_teams(uuid);
