-- 363: an outcome report, and the run rows it writes, belong to the REPORTER
-- when the reporter has no authority over the workflow; promotion statistics
-- count only reports from the workflow's submitter, its operator or an admin
-- (backlog 1b2a760b, with 6b864266, 8a6d11e3 and cbfd49bf).
--
-- ===================================================================
-- 0. WHY THIS FILE EXISTS
-- ===================================================================
--
-- Any reader of a hierarchical plan may report an outcome on it
-- (`report_hierarchical_outcome`, the hierarchical branch of
-- `report_workflow_outcome`, `POST /api/v1/workflows/hierarchical/:id/outcome`).
-- Before this file every row such a report wrote took the PLAN's tenancy:
--   * its `workflow_outcome_reports` row (221) had no tenancy of its own and
--     was read by every session that reads the plan, `outcome_details`
--     included, so a reporter from group G that ran a PUBLIC plan published
--     what it wrote about its run to every reader of that plan;
--   * its per-step `behavioral_executions` rows (240) were stamped with the
--     plan's pair, so the goal text, embedding and deviation reasons of G's
--     run were public too;
--   * every run row counted toward the plan's promotion statistics
--     (`evaluate_workflow_promotion` / `refresh_workflow_promotion` read
--     `behavioral_executions`), so any reader could move a variant's
--     promotion verdict by reporting on it.
--
-- ===================================================================
-- 1. THE RULE
-- ===================================================================
--
-- The application decides, on the report's own transaction, what the
-- reporter's standing over the workflow is, using the same authority rule
-- every workflow mutation uses (the submitter, its operator, an agent acting
-- for either through a live operator link, a live writer of the workflow's
-- owner group, or the audited admin path). The database constrains the
-- result:
--   * a reporter WITH that authority may already write rows in the plan's
--     group, so its rows keep the PLAN's pair (and follow it, below);
--   * a reporter WITHOUT it writes `reporter_owned` rows: the trigger stamps
--     them `('group', epigraph_writer_group())`, the reporter's own default
--     write group (its operator's personal group for an operated agent, else
--     its own personal group: 114's rule), and refuses (42501) a reporter
--     that has none. A reporter-owned row is never public and never in a
--     group the reporter does not write;
--   * `counts_for_promotion` is true only for a report from the submitter,
--     its operator or an admin, a NARROWER set than the tenancy one (a
--     delegate or an owner-group writer reports in the plan's tenancy but
--     does not move promotion). A reporter-owned row never counts
--     (`*_reporter_rows_do_not_promote` CHECK).
--
-- The plan's own counters (`workflows.metadata` use_count, success_count,
-- failure_count, avg_variance) keep aggregating EVERY report: they are
-- written by 237's counter definer, which this file does not touch.
--
-- ===================================================================
-- 2. WHAT THIS FILE CHANGES
-- ===================================================================
--
-- `workflow_outcome_reports`:
--   * `owner_group_id uuid`, `visibility varchar(16)` (062's tier-A shape and
--     constraint names, NOT NULL, no default), `reporter_owned boolean NOT
--     NULL DEFAULT false`, `counts_for_promotion boolean NOT NULL` (no
--     default; the stamp fills a NULL with false).
--   * BACKFILL (nothing widens, nothing narrows): every existing row takes
--     its workflow's CURRENT pair, which is exactly who read it under 221's
--     EXISTS policy; `reporter_owned` false; `counts_for_promotion` true only
--     where the row's reporter is the workflow's recorded submitter
--     (`metadata.epigraph_submitted_by`). Operator and admin reports made
--     before this file cannot be told apart from an outsider's after the
--     fact and do not count.
--   * `workflow_outcome_reports_inherit_tenancy` (BEFORE INSERT): the
--     workflow's pair, or the reporter's for a reporter-owned row, over any
--     declaration. A report on no workflow is refused (23503).
--   * `workflows_workflow_outcome_reports_inherit_tenancy` (AFTER UPDATE of
--     the pair on `workflows`): a plan-tenanted report FOLLOWS its plan, as
--     240's runs do, so privatizing a plan still hides its reports; a
--     reporter-owned report stays where it is.
--   * Row security, on the row's own columns: READ is public or owned by a
--     group in the session's read set (240's predicate); INSERT is that same
--     predicate for a plan-tenanted row and, for a reporter-owned row, a
--     group row owned by a group the session WRITES on a workflow the session
--     READS (the `EXISTS` on `workflows` is filtered by `workflows_read`, so
--     an id the session cannot read is refused whatever it declares). A
--     maintenance-only UPDATE policy (the follow trigger, whose definer gets
--     SELECT and UPDATE on the table here: 221 granted the maintenance role
--     nothing), 115's restrictive DELETE rule and owner guard. 221's three
--     elevated refusals are KEPT.
-- `behavioral_executions`:
--   * `reporter_owned boolean NOT NULL DEFAULT false` and
--     `counts_for_promotion boolean NOT NULL`. Existing rows count (they are
--     added with DEFAULT true, then the default is dropped): a run row
--     records no reporter, so a past run cannot be attributed, and dropping
--     every past run from the promotion statistics would reset every verdict.
--     A new row that declares nothing counts when its workflow is a flat
--     workflow CLAIM (legacy flat workflows have no workflow authority; they
--     keep 240's behaviour) and does NOT count when it is a `workflows` row:
--     the hierarchical report paths declare their standing, so an undeclared
--     hierarchical run (an older binary during a deploy) fails closed.
--   * 240's stamp re-stated with the reporter-owned arm (a reporter-owned run
--     must name a `workflows` row) and the `counts_for_promotion` default.
--   * 240's two follow functions re-stated to skip reporter-owned runs: a
--     plan narrowed or published leaves a reporter's private runs alone.
--   * `behavioral_executions_insert` re-stated with the same reporter-owned
--     arm as the reports'. READ is unchanged (already the row's own columns).
--
-- NOT changed: grants (the application role keeps SELECT and INSERT on both
-- tables), 221's unique key and its replay lookup, 237's definers, the flat
-- `report_workflow_outcome` path and `POST /api/v1/workflows/:id/behavioral-
-- executions` (flat workflow claims: their runs keep the claim's tenancy and
-- count, as before).
--
-- ===================================================================
-- 3. PRECONDITION, DEPLOY AND UNDO
-- ===================================================================
--
-- PRECONDITION (55000, nothing changed): 240's three functions must still be
-- 240's bodies (md5 of `prosrc`), because CREATE OR REPLACE replaces a body
-- whole and would silently drop another migration's re-statement.
--
-- Apply as the maintenance role or a superuser when `workflow_outcome_reports`
-- holds rows: the backfill reads FORCEd `workflows` (BEX01 below, 240's
-- section 0).
--
-- DEPLOY ORDER: migrate BEFORE, or with, the binary built with this change.
-- That binary declares each hierarchical report's standing. An OLDER binary on
-- a migrated database keeps working: its report rows and runs take the plan's
-- pair exactly as before, and its hierarchical runs and reports do not count
-- toward promotion until the new binary is out.
--
-- Undo (roll the binary back first): `docs/runbooks/363-undo.sql`. It
-- REFUSES while any reporter-owned row exists unless the operator sets
-- `epigraph.undo_363_widen = 'on'` in the session: 221's policy and 240's
-- follow functions would make those private rows readable to every reader of
-- their plan (an operator decision, not a default).

SET LOCAL lock_timeout = '3s';

-- ===================================================================
-- 0. A BACKFILL NEEDS A MIGRATOR THAT READS EVERY WORKFLOW ROW
-- (240 section 0's three admissions, inlined.)
-- ===================================================================
DO $$
DECLARE reads_all boolean;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.workflow_outcome_reports) THEN
        RETURN;
    END IF;
    SELECT r.rolsuper OR r.rolbypassrls INTO reads_all
      FROM pg_catalog.pg_roles r WHERE r.rolname = current_user;
    reads_all := COALESCE(reads_all, false)
        OR public.epigraph_bypass()
        OR COALESCE((SELECT pg_catalog.pg_has_role(current_user, 'epigraph_maintenance', 'MEMBER')
                      WHERE EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                                     WHERE rolname = 'epigraph_maintenance')), false);
    IF NOT reads_all THEN
        RAISE EXCEPTION 'BEX01: migration 363 derives workflow_outcome_reports tenancy from '
                        'workflows, which is FORCEd, and role % cannot read every row of it '
                        '(not a superuser, no BYPASSRLS, not a member of epigraph_maintenance); '
                        'nothing was changed. Run as a superuser or maintenance login.',
                        current_user
            USING ERRCODE = '42501';
    END IF;
END $$;

-- ===================================================================
-- 0b. PRECONDITION: 240's three bodies, by md5 of prosrc.
-- ===================================================================
DO $$
DECLARE
    expected constant text[][] := ARRAY[
        ARRAY['public.epigraph_behavioral_execution_inherit_tenancy()',
              '3e2db9e044b152f09280dcc9f6f8089a'],
        ARRAY['public.epigraph_workflow_behavioral_executions_follow()',
              'dfac745633133faad18269afd279913d'],
        ARRAY['public.epigraph_claim_behavioral_executions_follow()',
              '323a0eaec9773d7a3057e6e0962c70f3']];
    v_found text;
BEGIN
    FOR i IN 1 .. array_length(expected, 1) LOOP
        SELECT pg_catalog.md5(p.prosrc) INTO v_found FROM pg_catalog.pg_proc p
         WHERE p.oid = pg_catalog.to_regprocedure(expected[i][1]);
        IF v_found IS DISTINCT FROM expected[i][2] THEN
            RAISE EXCEPTION '363: % is not the body 363 re-states (240''s, md5 %); found md5 %. '
                            'Another migration re-bodied it, or 240 is not applied; nothing was '
                            'changed', expected[i][1], expected[i][2], COALESCE(v_found, '(absent)')
                USING ERRCODE = '55000',
                      HINT = 'Apply a reconciling migration that re-states the function with '
                             'every delta instead of this one.';
        END IF;
    END LOOP;
END $$;

-- ===================================================================
-- 1. workflow_outcome_reports: THE COLUMNS
--
-- DRIFT GUARD (062's, 240's): a column of one of these names in another
-- shape is not this file's, and ADD COLUMN IF NOT EXISTS would pass it.
-- ===================================================================
DO $$
DECLARE r record;
BEGIN
    FOR r IN SELECT table_name, column_name, data_type
               FROM information_schema.columns
              WHERE table_schema = 'public'
                AND ((table_name = 'workflow_outcome_reports'
                      AND column_name IN ('owner_group_id', 'visibility', 'reporter_owned',
                                          'counts_for_promotion'))
                  OR (table_name = 'behavioral_executions'
                      AND column_name IN ('reporter_owned', 'counts_for_promotion')))
    LOOP
        IF (r.column_name = 'owner_group_id' AND r.data_type <> 'uuid')
        OR (r.column_name = 'visibility' AND r.data_type <> 'character varying')
        OR (r.column_name IN ('reporter_owned', 'counts_for_promotion')
            AND r.data_type <> 'boolean') THEN
            RAISE EXCEPTION 'public.%.% already exists as %, a shape 363 did not create. '
                            'Reconcile by hand, then re-run.',
                r.table_name, r.column_name, r.data_type;
        END IF;
    END LOOP;
END $$;

ALTER TABLE public.workflow_outcome_reports
    ADD COLUMN IF NOT EXISTS owner_group_id uuid,
    ADD COLUMN IF NOT EXISTS visibility character varying(16),
    ADD COLUMN IF NOT EXISTS reporter_owned boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS counts_for_promotion boolean;

-- The follow trigger's definer runs as the maintenance role, which 221 never
-- granted this table (it was written only by the application role). SELECT
-- and UPDATE only: the follow re-stamps, it never inserts or deletes.
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'GRANT SELECT, UPDATE ON public.workflow_outcome_reports TO epigraph_maintenance';
    END IF;
END $$;

-- The follow trigger's write path, created before the backfill so a
-- maintenance migrator without BYPASSRLS can run the UPDATE below.
DROP POLICY IF EXISTS workflow_outcome_reports_maintenance_update
    ON public.workflow_outcome_reports;
CREATE POLICY workflow_outcome_reports_maintenance_update ON public.workflow_outcome_reports
    FOR UPDATE TO PUBLIC
    USING ((SELECT public.epigraph_bypass()) OR (SELECT public.epigraph_definer_bypass()))
    WITH CHECK ((SELECT public.epigraph_bypass()) OR (SELECT public.epigraph_definer_bypass()));

-- The backfill: each row's workflow's CURRENT pair (who read it under 221),
-- and promotion only for the recorded submitter's own reports.
UPDATE public.workflow_outcome_reports r
   SET owner_group_id       = w.owner_group_id,
       visibility           = w.visibility,
       counts_for_promotion = (r.reporter_id IS NOT NULL
                               AND jsonb_typeof(w.metadata) = 'object'
                               AND w.metadata->>'epigraph_submitted_by' = r.reporter_id::text)
  FROM public.workflows w
 WHERE w.id = r.workflow_id
   AND (r.owner_group_id IS NULL OR r.visibility IS NULL OR r.counts_for_promotion IS NULL);

ALTER TABLE public.workflow_outcome_reports
    ALTER COLUMN owner_group_id SET NOT NULL,
    ALTER COLUMN visibility SET NOT NULL,
    ALTER COLUMN counts_for_promotion SET NOT NULL;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.workflow_outcome_reports'::regclass
                      AND conname = 'workflow_outcome_reports_visibility_check') THEN
        ALTER TABLE public.workflow_outcome_reports
            ADD CONSTRAINT workflow_outcome_reports_visibility_check
            CHECK (visibility IN ('public', 'group'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.workflow_outcome_reports'::regclass
                      AND conname = 'workflow_outcome_reports_owner_group_fkey') THEN
        ALTER TABLE public.workflow_outcome_reports
            ADD CONSTRAINT workflow_outcome_reports_owner_group_fkey
            FOREIGN KEY (owner_group_id) REFERENCES public.groups(id) ON DELETE RESTRICT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.workflow_outcome_reports'::regclass
                      AND conname = 'workflow_outcome_reports_group_needs_real_group') THEN
        ALTER TABLE public.workflow_outcome_reports
            ADD CONSTRAINT workflow_outcome_reports_group_needs_real_group CHECK (
                visibility <> 'group'
                OR owner_group_id NOT IN (
                     '00000000-0000-0000-0000-000000000000'::uuid,
                     '00000000-0000-0000-0000-00000000dead'::uuid));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.workflow_outcome_reports'::regclass
                      AND conname = 'workflow_outcome_reports_reporter_rows_do_not_promote') THEN
        ALTER TABLE public.workflow_outcome_reports
            ADD CONSTRAINT workflow_outcome_reports_reporter_rows_do_not_promote
            CHECK (NOT (reporter_owned AND counts_for_promotion));
    END IF;
    -- A reporter-owned row is always a group row.
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.workflow_outcome_reports'::regclass
                      AND conname = 'workflow_outcome_reports_reporter_rows_are_group') THEN
        ALTER TABLE public.workflow_outcome_reports
            ADD CONSTRAINT workflow_outcome_reports_reporter_rows_are_group
            CHECK (NOT reporter_owned OR visibility = 'group');
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS workflow_outcome_reports_group_owner_idx
    ON public.workflow_outcome_reports (owner_group_id) WHERE visibility = 'group';

-- ===================================================================
-- 2. behavioral_executions: THE COLUMNS
--
-- `counts_for_promotion` is added with DEFAULT true (every existing run
-- counts, section 2 of the header), then the default is dropped so the stamp
-- decides for every new row.
-- ===================================================================
ALTER TABLE public.behavioral_executions
    ADD COLUMN IF NOT EXISTS reporter_owned boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS counts_for_promotion boolean NOT NULL DEFAULT true;
ALTER TABLE public.behavioral_executions
    ALTER COLUMN counts_for_promotion DROP DEFAULT;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.behavioral_executions'::regclass
                      AND conname = 'behavioral_executions_reporter_rows_do_not_promote') THEN
        ALTER TABLE public.behavioral_executions
            ADD CONSTRAINT behavioral_executions_reporter_rows_do_not_promote
            CHECK (NOT (reporter_owned AND counts_for_promotion));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.behavioral_executions'::regclass
                      AND conname = 'behavioral_executions_reporter_rows_are_group') THEN
        ALTER TABLE public.behavioral_executions
            ADD CONSTRAINT behavioral_executions_reporter_rows_are_group
            CHECK (NOT reporter_owned OR visibility = 'group');
    END IF;
END $$;

-- ===================================================================
-- 3. THE WRITE SIDE OF workflow_outcome_reports
-- ===================================================================
-- The stamp: a maintenance-owned definer, so the read of the FORCEd
-- `workflows` row finds it for any writer (240's reason). It returns nothing
-- to the caller but the row it stamps; the INSERT policy then decides.
CREATE OR REPLACE FUNCTION public.epigraph_workflow_outcome_report_inherit_tenancy()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE g uuid; v character varying(16);
BEGIN
    SELECT w.owner_group_id, w.visibility INTO g, v
      FROM public.workflows w WHERE w.id = NEW.workflow_id
       FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'epigraph tenancy: workflow_outcome_reports.workflow_id names no '
                        'workflows row'
            USING ERRCODE = '23503';
    END IF;
    IF NEW.reporter_owned THEN
        g := public.epigraph_writer_group();
        v := 'group';
        IF g IS NULL THEN
            RAISE EXCEPTION 'epigraph tenancy: a report from a caller without authority over the '
                            'workflow is owned by the caller''s own group, and this session '
                            'writes no default group (no live personal or operator group); '
                            'nothing was written'
                USING ERRCODE = '42501';
        END IF;
    END IF;
    NEW.owner_group_id := g;
    NEW.visibility     := v;
    NEW.counts_for_promotion := COALESCE(NEW.counts_for_promotion, false);
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_workflow_outcome_report_inherit_tenancy() FROM PUBLIC;
DROP TRIGGER IF EXISTS workflow_outcome_reports_inherit_tenancy
    ON public.workflow_outcome_reports;
CREATE TRIGGER workflow_outcome_reports_inherit_tenancy
    BEFORE INSERT ON public.workflow_outcome_reports
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_workflow_outcome_report_inherit_tenancy();

-- A plan-tenanted report follows its plan (240's follow, for reports). A
-- reporter-owned report is the reporter's and stays where it is.
CREATE OR REPLACE FUNCTION public.epigraph_workflow_outcome_reports_follow()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    UPDATE public.workflow_outcome_reports r
       SET owner_group_id = NEW.owner_group_id,
           visibility     = NEW.visibility
     WHERE r.workflow_id = NEW.id
       AND NOT r.reporter_owned
       AND (r.owner_group_id, r.visibility)
           IS DISTINCT FROM (NEW.owner_group_id, NEW.visibility);
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_workflow_outcome_reports_follow() FROM PUBLIC;
DROP TRIGGER IF EXISTS workflows_workflow_outcome_reports_inherit_tenancy ON public.workflows;
CREATE TRIGGER workflows_workflow_outcome_reports_inherit_tenancy
    AFTER UPDATE OF owner_group_id, visibility ON public.workflows
    FOR EACH ROW
    WHEN ((OLD.owner_group_id, OLD.visibility)
          IS DISTINCT FROM (NEW.owner_group_id, NEW.visibility))
    EXECUTE FUNCTION public.epigraph_workflow_outcome_reports_follow();

DROP TRIGGER IF EXISTS workflow_outcome_reports_owner_immutable
    ON public.workflow_outcome_reports;
CREATE TRIGGER workflow_outcome_reports_owner_immutable
    BEFORE UPDATE OF owner_group_id ON public.workflow_outcome_reports
    FOR EACH ROW
    WHEN (OLD.owner_group_id IS DISTINCT FROM NEW.owner_group_id)
    EXECUTE FUNCTION public.epigraph_owner_immutable_guard();

-- ===================================================================
-- 4. 240's THREE FUNCTIONS, RE-STATED
-- ===================================================================
-- 240's stamp; deltas: the reporter-owned arm, and the counts_for_promotion
-- default (a `workflows` parent: false; a flat workflow claim: true).
CREATE OR REPLACE FUNCTION public.epigraph_behavioral_execution_inherit_tenancy()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE g uuid; v character varying(16); hierarchical boolean := true;
BEGIN
    SELECT w.owner_group_id, w.visibility INTO g, v
      FROM public.workflows w WHERE w.id = NEW.workflow_id
       FOR SHARE;
    IF NOT FOUND THEN
        IF NEW.reporter_owned THEN
            -- Worded as for a missing id: whether a claim with this id exists
            -- is not this caller's to learn here.
            RAISE EXCEPTION 'epigraph tenancy: a reporter-owned behavioral_executions row '
                            'must name a workflows row'
                USING ERRCODE = '23503';
        END IF;
        hierarchical := false;
        SELECT c.owner_group_id, c.visibility INTO g, v
          FROM public.claims c WHERE c.id = NEW.workflow_id
           FOR SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'epigraph tenancy: behavioral_executions.workflow_id=% names '
                            'neither a workflows row nor a workflow claim', NEW.workflow_id
                USING ERRCODE = '23503';
        END IF;
    END IF;
    IF NEW.reporter_owned THEN
        g := public.epigraph_writer_group();
        v := 'group';
        IF g IS NULL THEN
            RAISE EXCEPTION 'epigraph tenancy: a run reported by a caller without authority over the '
                            'workflow is owned by the caller''s own group, and this session '
                            'writes no default group (no live personal or operator group); '
                            'nothing was written'
                USING ERRCODE = '42501';
        END IF;
    END IF;
    NEW.owner_group_id := g;
    NEW.visibility     := v;
    NEW.counts_for_promotion := COALESCE(NEW.counts_for_promotion, NOT hierarchical);
    RETURN NEW;
END $$;

-- 240's follows; delta: `AND NOT be.reporter_owned`.
CREATE OR REPLACE FUNCTION public.epigraph_workflow_behavioral_executions_follow()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    UPDATE public.behavioral_executions be
       SET owner_group_id = NEW.owner_group_id,
           visibility     = NEW.visibility
     WHERE be.workflow_id = NEW.id
       AND NOT be.reporter_owned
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
       AND NOT be.reporter_owned
       AND (be.owner_group_id, be.visibility)
           IS DISTINCT FROM (NEW.owner_group_id, NEW.visibility);
    RETURN NULL;
END $$;

-- ===================================================================
-- 5. ROW SECURITY
-- ===================================================================
-- Reports: 221's EXISTS policies go; the row's own columns decide.
DROP POLICY IF EXISTS workflow_outcome_reports_read ON public.workflow_outcome_reports;
CREATE POLICY workflow_outcome_reports_read ON public.workflow_outcome_reports
    FOR SELECT TO PUBLIC
    USING (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR visibility = 'public'
        OR owner_group_id = ANY ((SELECT public.epigraph_session_groups())::uuid[]));

-- A plan-tenanted row: the READ predicate (the stamp gave it the plan's pair,
-- so this admits it exactly when the session reads the plan, as 221 did). A
-- reporter-owned row: a group the session writes, on a workflow the session
-- reads (the EXISTS runs under `workflows_read`).
DROP POLICY IF EXISTS workflow_outcome_reports_insert ON public.workflow_outcome_reports;
CREATE POLICY workflow_outcome_reports_insert ON public.workflow_outcome_reports
    FOR INSERT TO PUBLIC
    WITH CHECK (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR (NOT reporter_owned
            AND (visibility = 'public'
                 OR owner_group_id = ANY ((SELECT public.epigraph_session_groups())::uuid[])))
        OR (reporter_owned
            AND visibility = 'group'
            AND owner_group_id = ANY ((SELECT public.epigraph_writable_groups())::uuid[])
            AND EXISTS (SELECT 1 FROM public.workflows w
                         WHERE w.id = workflow_outcome_reports.workflow_id)));

-- 115's DELETE rule. There is no permissive DELETE policy and the application
-- role holds no DELETE, so this binds a maintenance delete only if one is
-- ever added (240's reason).
DROP POLICY IF EXISTS workflow_outcome_reports_delete_owner ON public.workflow_outcome_reports;
CREATE POLICY workflow_outcome_reports_delete_owner ON public.workflow_outcome_reports
    AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR owner_group_id = ANY ((SELECT public.epigraph_writable_groups())::uuid[]));

-- Runs: 240's INSERT policy with the same reporter-owned arm.
DROP POLICY IF EXISTS behavioral_executions_insert ON public.behavioral_executions;
CREATE POLICY behavioral_executions_insert ON public.behavioral_executions
    FOR INSERT TO PUBLIC
    WITH CHECK (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR (NOT reporter_owned
            AND (visibility = 'public'
                 OR owner_group_id = ANY ((SELECT public.epigraph_session_groups())::uuid[])))
        OR (reporter_owned
            AND visibility = 'group'
            AND owner_group_id = ANY ((SELECT public.epigraph_writable_groups())::uuid[])
            AND EXISTS (SELECT 1 FROM public.workflows w
                         WHERE w.id = behavioral_executions.workflow_id)));

-- ===================================================================
-- 6. OWNERSHIP. Guarded on the role, as 240's section 7. The three 240
-- functions keep their owner through CREATE OR REPLACE.
-- ===================================================================
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_workflow_outcome_report_inherit_tenancy() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_workflow_outcome_reports_follow() '
                'OWNER TO epigraph_maintenance';
    END IF;
END $$;

COMMENT ON COLUMN public.workflow_outcome_reports.owner_group_id IS
    'The report''s owner group: its workflow''s (and following it) when the reporter had '
    'authority over the workflow, else the reporter''s own default write group '
    '(reporter_owned). Stamped at INSERT, never declared by a writer (migration 363).';
COMMENT ON COLUMN public.workflow_outcome_reports.visibility IS
    'The report''s visibility; see owner_group_id (migration 363).';
COMMENT ON COLUMN public.workflow_outcome_reports.reporter_owned IS
    'True when the reporter had no authority over the workflow: the row is private to the '
    'reporter''s own group and does not follow the workflow''s tenancy (migration 363).';
COMMENT ON COLUMN public.workflow_outcome_reports.counts_for_promotion IS
    'True only for a report from the workflow''s submitter, its operator or an admin '
    '(migration 363). Informational on this table; promotion reads the run rows.';
COMMENT ON COLUMN public.behavioral_executions.reporter_owned IS
    'True for a run reported by a caller without authority over its workflows row: owned by '
    'the reporter''s own group, never re-stamped by the workflow''s follow trigger '
    '(migration 363).';
COMMENT ON COLUMN public.behavioral_executions.counts_for_promotion IS
    'Whether the run counts toward evaluate_workflow_promotion / refresh_workflow_promotion: '
    'a hierarchical run only when reported by the workflow''s submitter, its operator or an '
    'admin; a flat workflow claim''s run always; runs recorded before migration 363 always.';
COMMENT ON TABLE public.workflow_outcome_reports IS
    'One row per hierarchical workflow outcome report (migration 221): what the report said '
    '(success, quality, run_label, outcome_details), its optional idempotency key, unique per '
    '(workflow, reporter), and the result a retry with that key is answered with. Since '
    'migration 363 it carries its own tenancy: the workflow''s for a reporter with authority '
    'over it, else the reporter''s own group.';
