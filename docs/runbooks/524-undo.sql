-- ===================================================================
-- 524-undo.sql: take migration 524 (a workflow's rows move with its plan
-- claims when they are shared with a team) back out, in ONE transaction, on
-- the migration (superuser) DSN.
--
-- READ FIRST: roll the API and MCP binaries back FIRST. A binary built with
-- 524 calls these functions from `share_claims_with_team` and `narrow_claims`
-- (REST `POST /api/v1/claims/share-with-team` and `/claims/narrow`) whenever a
-- claim they are given is part of a workflow's plan, and that call then fails
-- (42883), nothing changed.
--
-- WHAT IT DOES:
--   * drops `epigraph_share_workflow_rows(uuid[], uuid, text)`,
--     `epigraph_return_workflow_rows(uuid[], text)` and
--     `epigraph_workflow_plan_claims(uuid[])`;
--   * drops the restrictive policy `security_events_workflow_share_privileged`:
--     from then on an application session may again append its own attributed
--     rows of the two event types (077's append policy), which opens nothing
--     once the function that reads them is gone. 524 refuses to apply again
--     while such rows exist: account for them first.
-- From then on a workflow's row is moved by `epigraph-operator
-- reown-workflows` only.
--
-- WHAT IT LEAVES: every workflow a person shared or took back stays where it
-- is, with its claims, edges and records, and every audit row stays. To take a
-- share back, use `narrow_claims` before this file. 524's `_sqlx_migrations`
-- row stays. Re-introducing the change is a NEW migration, never a re-run of
-- 524.
--
-- ORDER: BEFORE 396's undo (which drops `share_settings` and the reader tests
-- the return reads); it does not refuse, and while 524 stands every return
-- then fails (42P01 or 42883, nothing changed). Also before 363's, 240's and
-- 183's, whose columns and table the two functions read. AFTER 568's undo:
-- 568's `epigraph_publicize_workflow_rows` reads the plan function dropped
-- here, and while it stands without it every publish of a workflow fails
-- (42883, nothing changed). Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DROP FUNCTION IF EXISTS public.epigraph_return_workflow_rows(uuid[], text);
DROP FUNCTION IF EXISTS public.epigraph_share_workflow_rows(uuid[], uuid, text);
DROP FUNCTION IF EXISTS public.epigraph_workflow_plan_claims(uuid[]);
DROP POLICY IF EXISTS security_events_workflow_share_privileged ON public.security_events;

COMMIT;
