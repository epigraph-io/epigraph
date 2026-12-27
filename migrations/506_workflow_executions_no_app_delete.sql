-- 506: the application role holds no DELETE on `workflow_executions` (backlog
-- f4d3d65f, a follow-up of 485).
--
-- WHY: no code deletes an execution, so the role needs no DELETE there, as 118
-- section 6 and 485 ruled for other tables. It keeps SELECT, INSERT and UPDATE,
-- which `WorkflowExecutionRepository` uses. The maintenance role's grants do
-- not change.
--
-- No row, column, policy or function changes. REVOKE takes no lock that a
-- reader or a writer of the table waits for.
--
-- ORDER: none, against the binaries or against 485. Undo:
-- `docs/runbooks/506-undo.sql`.

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'REVOKE DELETE ON public.workflow_executions FROM epigraph_app';
    END IF;
END $$;
