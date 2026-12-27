-- Undo migration 310 (profile_visibility_setter): drop the self-service setter.
-- Run on a maintenance connection, AFTER rolling back any binary built against 310: the MCP
-- tool set_profile_visibility and PUT /api/v1/agents/:id's profile_visibility field call it
-- and fail (SQLSTATE 42883) without it. Values already set stay as they are. Idempotent.
--
-- WHAT IT LEAVES: 310's `_sqlx_migrations` row, so `epigraph-migrate` does not run 310
-- again: bringing the change back is a NEW migration.
-- While the row stays, `epigraph-tenancy-backfill verify` fails and names the dropped
-- function.
DROP FUNCTION IF EXISTS public.epigraph_set_profile_visibility(text);
