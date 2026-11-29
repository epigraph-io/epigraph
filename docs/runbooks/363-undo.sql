-- ===================================================================
-- 363-undo.sql: take migration 363 (reporter-owned outcome reports and run
-- rows; promotion counts only authority reports; backlog 1b2a760b) back out,
-- in ONE transaction, on the migration (superuser or maintenance) DSN.
--
-- ROLL THE BINARY BACK FIRST. A binary built with 363 binds
-- `reporter_owned` and `counts_for_promotion` on every hierarchical report and
-- reads `counts_for_promotion` for promotion; both columns are dropped here.
--
-- REFUSES (55000, nothing changed) while any reporter-owned row exists,
-- unless the session sets `epigraph.undo_363_widen = 'on'` first:
--   * 221's report policies admit a report to every session that reads its
--     workflow, so a reporter's private report (and its `outcome_details`)
--     becomes readable to every reader of the plan;
--   * 240's follow functions re-stamp every run of a workflow whose pair
--     changes, so a reporter's private runs take the plan's pair at the plan's
--     next re-tenant.
-- Setting the flag is the operator's decision to widen those rows.
--
-- WHAT IT DOES:
--   * drops 363's two report triggers, its report owner guard and its two
--     functions;
--   * restores 240's three function bodies verbatim and 240's INSERT policy
--     on `behavioral_executions`;
--   * restores 221's two report policies verbatim, drops 363's maintenance
--     UPDATE and restrictive DELETE policies on the reports (221's three
--     elevated refusals were never touched) and revokes the maintenance role's
--     SELECT and UPDATE on the reports, which 363 granted;
--   * drops 363's constraints, index and columns on both tables.
--
-- WHAT IT LEAVES: every report and run row, with 363's columns gone; 363's
-- `_sqlx_migrations` row (re-introducing the posture is a NEW migration,
-- never a re-run of 363).
-- ===================================================================

BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE n bigint;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                    WHERE table_schema = 'public' AND table_name = 'workflow_outcome_reports'
                      AND column_name = 'reporter_owned') THEN
        RETURN;
    END IF;
    EXECUTE 'SELECT (SELECT count(*) FROM public.workflow_outcome_reports WHERE reporter_owned)'
         || ' + (SELECT count(*) FROM public.behavioral_executions WHERE reporter_owned)'
       INTO n;
    IF n > 0 AND COALESCE(current_setting('epigraph.undo_363_widen', true), '') <> 'on' THEN
        RAISE EXCEPTION '363-undo: % reporter-owned row(s) exist; undoing 363 makes them '
                        'readable to every reader of their workflow. Nothing was changed. Set '
                        'epigraph.undo_363_widen = ''on'' in this session to widen them.', n
            USING ERRCODE = '55000';
    END IF;
END $$;

DROP TRIGGER IF EXISTS workflow_outcome_reports_inherit_tenancy ON public.workflow_outcome_reports;
DROP TRIGGER IF EXISTS workflows_workflow_outcome_reports_inherit_tenancy ON public.workflows;
DROP TRIGGER IF EXISTS workflow_outcome_reports_owner_immutable ON public.workflow_outcome_reports;
DROP FUNCTION IF EXISTS public.epigraph_workflow_outcome_report_inherit_tenancy();
DROP FUNCTION IF EXISTS public.epigraph_workflow_outcome_reports_follow();

-- 240's bodies, verbatim (CREATE OR REPLACE keeps owner, ACL and settings).
CREATE OR REPLACE FUNCTION public.epigraph_behavioral_execution_inherit_tenancy()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE g uuid; v character varying(16);
BEGIN
    SELECT w.owner_group_id, w.visibility INTO g, v
      FROM public.workflows w WHERE w.id = NEW.workflow_id
       FOR SHARE;
    IF NOT FOUND THEN
        SELECT c.owner_group_id, c.visibility INTO g, v
          FROM public.claims c WHERE c.id = NEW.workflow_id
           FOR SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'epigraph tenancy: behavioral_executions.workflow_id=% names '
                            'neither a workflows row nor a workflow claim', NEW.workflow_id
                USING ERRCODE = '23503';
        END IF;
    END IF;
    NEW.owner_group_id := g;
    NEW.visibility     := v;
    RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION public.epigraph_workflow_behavioral_executions_follow()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    UPDATE public.behavioral_executions be
       SET owner_group_id = NEW.owner_group_id,
           visibility     = NEW.visibility
     WHERE be.workflow_id = NEW.id
       AND (be.owner_group_id, be.visibility)
           IS DISTINCT FROM (NEW.owner_group_id, NEW.visibility);
    RETURN NULL;
END $$;

CREATE OR REPLACE FUNCTION public.epigraph_claim_behavioral_executions_follow()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.workflows w WHERE w.id = NEW.id) THEN
        RETURN NULL;
    END IF;
    UPDATE public.behavioral_executions be
       SET owner_group_id = NEW.owner_group_id,
           visibility     = NEW.visibility
     WHERE be.workflow_id = NEW.id
       AND (be.owner_group_id, be.visibility)
           IS DISTINCT FROM (NEW.owner_group_id, NEW.visibility);
    RETURN NULL;
END $$;

DROP POLICY IF EXISTS behavioral_executions_insert ON public.behavioral_executions;
CREATE POLICY behavioral_executions_insert ON public.behavioral_executions
    FOR INSERT TO PUBLIC
    WITH CHECK (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR visibility = 'public'
        OR owner_group_id = ANY ((SELECT public.epigraph_session_groups())::uuid[]));

DROP POLICY IF EXISTS workflow_outcome_reports_read ON public.workflow_outcome_reports;
CREATE POLICY workflow_outcome_reports_read ON public.workflow_outcome_reports
    FOR SELECT TO PUBLIC
    USING (EXISTS (SELECT 1 FROM public.workflows w
                    WHERE w.id = workflow_outcome_reports.workflow_id));
DROP POLICY IF EXISTS workflow_outcome_reports_insert ON public.workflow_outcome_reports;
CREATE POLICY workflow_outcome_reports_insert ON public.workflow_outcome_reports
    FOR INSERT TO PUBLIC
    WITH CHECK (EXISTS (SELECT 1 FROM public.workflows w
                         WHERE w.id = workflow_outcome_reports.workflow_id));
DROP POLICY IF EXISTS workflow_outcome_reports_maintenance_update ON public.workflow_outcome_reports;
DROP POLICY IF EXISTS workflow_outcome_reports_delete_owner ON public.workflow_outcome_reports;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'REVOKE SELECT, UPDATE ON public.workflow_outcome_reports FROM epigraph_maintenance';
    END IF;
END $$;

DROP INDEX IF EXISTS public.workflow_outcome_reports_group_owner_idx;
ALTER TABLE public.workflow_outcome_reports
    DROP CONSTRAINT IF EXISTS workflow_outcome_reports_reporter_rows_are_group,
    DROP CONSTRAINT IF EXISTS workflow_outcome_reports_reporter_rows_do_not_promote,
    DROP CONSTRAINT IF EXISTS workflow_outcome_reports_group_needs_real_group,
    DROP CONSTRAINT IF EXISTS workflow_outcome_reports_owner_group_fkey,
    DROP CONSTRAINT IF EXISTS workflow_outcome_reports_visibility_check,
    DROP COLUMN IF EXISTS counts_for_promotion,
    DROP COLUMN IF EXISTS reporter_owned,
    DROP COLUMN IF EXISTS visibility,
    DROP COLUMN IF EXISTS owner_group_id;

ALTER TABLE public.behavioral_executions
    DROP CONSTRAINT IF EXISTS behavioral_executions_reporter_rows_are_group,
    DROP CONSTRAINT IF EXISTS behavioral_executions_reporter_rows_do_not_promote,
    DROP COLUMN IF EXISTS counts_for_promotion,
    DROP COLUMN IF EXISTS reporter_owned;

COMMENT ON TABLE public.workflow_outcome_reports IS
    'One row per hierarchical workflow outcome report (migration 221): what the report said '
    '(success, quality, run_label, outcome_details), its optional idempotency key, unique per '
    '(workflow, reporter), and the result a retry with that key is answered with. Read and '
    'written only by sessions that read the workflow row.';

COMMIT;
