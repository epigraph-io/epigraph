-- Undo migration 269 (agent_card_disclosure_readers): drop the card's read definers.
-- Run on a maintenance connection, AFTER rolling back any binary built against 269:
-- such a binary calls these functions on every find_agent / get_agent card and fails
-- (SQLSTATE 42883) without them. Idempotent. No rows, tables or policies change.
--
-- WHAT IT LEAVES: 269's `_sqlx_migrations` row, so `epigraph-migrate` does not run 269
-- again: bringing the change back is a NEW migration.
-- While the row stays, `epigraph-tenancy-backfill verify` fails and names the dropped
-- functions.
DROP FUNCTION IF EXISTS public.epigraph_agents_linked_to_operator(uuid);
DROP FUNCTION IF EXISTS public.epigraph_disclosed_role_attachments(uuid[]);
