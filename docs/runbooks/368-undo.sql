-- ===================================================================
-- 368-undo.sql: take migration 368 (a `workflows` row's re-tenant re-meets
-- its own edges) back out, in ONE transaction, on the migration (superuser)
-- DSN.
--
-- READ FIRST: after this runs, re-tenanting a `workflows` row outside the
-- privatization batch and `reown-workflows` leaves that row's edges on their
-- old tuple again (219's posture): a plan moved between groups keeps its
-- edges readable to the old group, and a plan narrowed from public keeps
-- public edges that name it. No binary needs rolling back first: a
-- `reown-workflows` built with 368 writes its edges before the `workflows`
-- UPDATE either way.
--
-- WHAT IT DOES: drops the trigger `workflows_edges_inherit_tenancy` and its
-- body `public.epigraph_workflow_edges_follow()`. Nothing else in 368 exists
-- to undo: it created no table, policy or row.
--
-- WHAT IT LEAVES: every edge the trigger re-met stays as it was re-met
-- (narrowed or moved into the workflow's group: fail-closed), and 368's
-- `_sqlx_migrations` row. Re-introducing the trigger is a NEW migration,
-- never a re-run of 368. Run 475's undo before it (it REFUSES, 55000, while
-- 475 stands, which re-states this body). Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
BEGIN
    IF to_regprocedure('public.epigraph_agents_narrowing_guard()') IS NOT NULL THEN
        RAISE EXCEPTION '368-undo: migration 475 is in place. Run 475-undo.sql first; nothing '
                        'was changed'
              USING ERRCODE = '55000';
    END IF;
END $$;

DROP TRIGGER IF EXISTS workflows_edges_inherit_tenancy ON public.workflows;
DROP FUNCTION IF EXISTS public.epigraph_workflow_edges_follow();

COMMIT;
