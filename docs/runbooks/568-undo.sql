-- ===================================================================
-- 568-undo.sql: take migration 568 (a person may publish a workflow's rows
-- with its claims) back out, in ONE transaction, on the migration (superuser)
-- DSN.
--
-- READ FIRST: roll the API and MCP binaries back FIRST. A binary built with
-- 568 calls the function when `publicize_claims` (REST
-- `POST /api/v1/claims/publicize`) names a workflow in `workflow_ids`, and that
-- call then fails (42883), nothing changed. A call that names none goes on.
-- An older binary IGNORES `workflow_ids`: it publishes the claims and leaves
-- the workflow in its group.
--
-- WHAT IT DOES: drops `epigraph_publicize_workflow_rows(uuid[], text)` and the
-- restrictive policy `security_events_workflow_publicize_privileged`. From then
-- on an application session may again append its own attributed rows of the
-- event type (077's append policy); nothing in the database reads them.
--
-- WHAT IT LEAVES: every workflow a person published stays public, with its
-- edges and records, and every audit row stays. 568's `_sqlx_migrations` row
-- stays. Re-introducing the change is a NEW migration, never a re-run of 568.
--
-- ORDER: BEFORE 524's undo (which drops the plan function this one reads),
-- 363's and 240's. It does not refuse; while 568 stands without them every
-- publish of a workflow fails (42883 or 42703, nothing changed). Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DROP FUNCTION IF EXISTS public.epigraph_publicize_workflow_rows(uuid[], text);
DROP POLICY IF EXISTS security_events_workflow_publicize_privileged ON public.security_events;

COMMIT;
