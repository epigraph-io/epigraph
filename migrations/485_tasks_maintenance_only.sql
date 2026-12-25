-- 485: `tasks` is maintenance-only (backlog f4d3d65f; the `tasks` part of the
-- "every table carries tenancy" umbrella, backlog 75d6dd3c).
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- `tasks` (001) holds units of work: a description, an input, a state, a
-- result. A row names no owner. `assigned_agent` is who works on it and may be
-- NULL. `workflow_id` (a foreign key to `workflow_executions`) names the
-- execution the task belongs to, may be NULL too, and says who started that
-- execution, not whose the task is. Nothing records who created the task. So
-- no owner can be derived for every existing row.
--
-- The routes that read and wrote it are deleted, with their repository, and no
-- statement in the binaries or scripts of this repository writes it. Three
-- readers name it by id or by agent, and none returns a row's content:
--   * `validate_edge_reference` (055, SECURITY INVOKER): does the task an edge
--     names exist;
--   * `epigraph-api/src/routes/edges.rs::entity_exists`, on the caller's own
--     session: the same question, asked before an edge is created. Its query is
--     built from the `entity_types` registry, so it does not spell the table;
--   * `epigraph_agent_principal_reason` (475, a maintenance-owned definer): is
--     a task assigned to this agent.
-- (The agent reference scan that builds its query from the catalog's foreign
-- keys also counts `assigned_agent`, as a maintenance-owned definer.)
-- The table is kept (operator decision). Until a writer that declares an owner
-- exists, its class is MAINTENANCE-ONLY, as 442 made `experiment_entities`.
--
-- ===================================================================
-- 2. WHAT THIS FILE DOES
-- ===================================================================
--
--   1. ENABLEs and FORCEs row security with ONE policy, `tasks_bypass_only`, in
--      442's shape: a maintenance session or a maintenance-owned definer
--      passes, everything else reads no row and writes none. The policy has to
--      exist: the maintenance role is not BYPASSRLS.
--   2. Revokes INSERT, UPDATE and DELETE from the application role, as 118
--      section 6 did for the other tables without a writer. It keeps SELECT and
--      reads zero rows: without SELECT, `validate_edge_reference` would fail
--      with a permission error instead of answering "no such task".
--   3. Revokes DELETE on `workflow_executions` from the application role. No
--      code deletes an execution, so the role needs no DELETE there. It keeps
--      SELECT, INSERT and UPDATE, which `WorkflowExecutionRepository` uses.
--
-- WHAT FOLLOWS FOR EDGES: an application session can no longer insert, or
-- update, an edge with a `task` end. The endpoint check answers as it does for
-- any endpoint the session cannot read, 23503, and it runs on every UPDATE of
-- an edge, whichever column changes: the owner of an existing edge with a `task`
-- end can no longer retract or patch it. The maintenance role still can.
-- Existing edges, and who reads them, do not change: `epigraph_node_tenancy`
-- still meets a task end as public.
--
-- NOT changed: rows, columns, indexes, foreign keys (`assigned_agent`,
-- `workflow_id` and `parent_task_id` keep theirs), the
-- maintenance role's SELECT, INSERT and UPDATE, `entity_types`, and the rows
-- and other grants of `workflow_executions`. No `tenancy_exempt` row: row
-- security covers the table.
--
-- If the table gets a use, a new migration reclassifies it with an owner
-- declared at write, and grants what that writer needs.
--
-- ===================================================================
-- 3. DEPLOY AND UNDO
-- ===================================================================
--
-- No row changes, whatever the table holds. ACCESS EXCLUSIVE on `tasks` alone,
-- for an instant; the 3s `lock_timeout` fails the file with nothing changed on
-- a busy table (re-run it).
--
-- Apply BEFORE, or with, the API binary built with it: that binary lists the
-- table in `FORCE_PROTECTED_SET` and refuses to serve where it is not FORCEd.
-- An older binary keeps serving. One old enough to have the task routes lists no
-- task and is refused every write to one (42501); nothing else it serves
-- changes. Undo: `docs/runbooks/485-undo.sql`, after rolling the binary back.

SET LOCAL lock_timeout = '3s';

LOCK TABLE public.tasks IN ACCESS EXCLUSIVE MODE;

-- Another classification of the table is not this file's to override: a
-- permissive policy already on it would widen this one's.
DO $$
DECLARE v_other text;
BEGIN
    SELECT string_agg(o.what, ', ' ORDER BY o.what) INTO v_other
      FROM (SELECT 'policy ' || p.polname::text AS what
              FROM pg_catalog.pg_policy p
             WHERE p.polrelid = 'public.tasks'::regclass
               AND p.polname <> 'tasks_bypass_only'
            UNION ALL
            SELECT 'column ' || a.attname::text
              FROM pg_catalog.pg_attribute a
             WHERE a.attrelid = 'public.tasks'::regclass AND NOT a.attisdropped
               AND a.attname IN ('owner_group_id', 'visibility')) o;
    IF v_other IS NOT NULL THEN
        RAISE EXCEPTION '485: public.tasks already carries tenancy this file did not create (%). '
                        'Nothing was changed', v_other
              USING ERRCODE = '55000',
                    HINT = 'Reconcile by hand, then re-run.';
    END IF;
END $$;

ALTER TABLE public.tasks ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tasks FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tasks_bypass_only ON public.tasks;
CREATE POLICY tasks_bypass_only ON public.tasks
    FOR ALL TO PUBLIC
    USING (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass()))
    WITH CHECK (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass()));

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'REVOKE INSERT, UPDATE, DELETE ON public.tasks FROM epigraph_app';
        EXECUTE 'REVOKE DELETE ON public.workflow_executions FROM epigraph_app';
    END IF;
END $$;
