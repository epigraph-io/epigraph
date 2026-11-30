-- ===================================================================
-- 371-undo.sql: take migration 371 (the agent identity links, their two
-- admin verbs and their reader) back out, in ONE transaction, on the
-- migration (superuser) DSN.
--
-- READ FIRST: roll the binary of 371 back FIRST. Its agent card and
-- `find_agent` call `epigraph_agent_identity_links_of`, and its link routes
-- and tools call the two verbs; against a database without them those reads
-- fail (42883). Undoing 371 DISCARDS every link row, live and revoked;
-- `security_events` keeps the `platform.custodial_act` rows of each link and
-- unlink (it is immutable, 082), which are the record of what was linked.
-- Export the table first if the links are to be re-made after a re-apply:
--   \copy (SELECT * FROM agent_identity_links) TO 'agent_identity_links.csv' CSV HEADER
--
-- WHAT IT DOES: drops the table (its triggers, policies and indexes go with
-- it), then the five functions. No other object changes: 371 writes no edge,
-- claim, signature or policy of another table.
--
-- WHAT IT LEAVES: 371's `_sqlx_migrations` row; delete it as well if 371 is
-- to be re-applied by `epigraph-migrate`:
--   DELETE FROM _sqlx_migrations WHERE version = 371;
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DROP TABLE IF EXISTS public.agent_identity_links;

DROP FUNCTION IF EXISTS public.epigraph_link_agent_identity(uuid, uuid, text);
DROP FUNCTION IF EXISTS public.epigraph_unlink_agent_identity(uuid, text);
DROP FUNCTION IF EXISTS public.epigraph_agent_identity_links_of(uuid[]);
DROP FUNCTION IF EXISTS public.epigraph_agent_identity_link_admin();
DROP FUNCTION IF EXISTS public.epigraph_agent_identity_links_guard();

COMMIT;
