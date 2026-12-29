-- Undo migration 556 (correct_ingested_author_name): drop its function.
--
-- READ FIRST: roll the binaries of 556 back first, or accept that their route
-- `PUT /api/v1/admin/agents/:id/author-name` and MCP tool `correct_author_name`
-- fail (42883) until then. Nothing else calls the function.
--
-- No row is changed: a corrected name stays, and so does its audit row
-- (`platform.custodial_act`, act `agent.name_correct`), which holds the old one.
--
-- Run on the migration (superuser) DSN, in one transaction. Idempotent. 556's
-- `_sqlx_migrations` row stays; to apply 556 again, delete that row first.
BEGIN;
SET LOCAL lock_timeout = '3s';

DROP FUNCTION IF EXISTS public.epigraph_correct_author_name(uuid, text, text);

COMMIT;
