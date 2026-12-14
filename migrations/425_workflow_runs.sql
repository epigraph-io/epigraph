-- 425_workflow_runs.sql
-- A run of a hierarchical workflow locks ONE generation, and an outcome
-- report that names the run is held to it (backlog e85a6d5f).
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- An agent harness outside the host that pins workflow generations has to
-- chain `find_workflow_hierarchical(resolve_to_latest)` and
-- `get_workflow_plan`, then report with `report_hierarchical_outcome`. Nothing
-- ties the report to the plan the agent read: the report names a
-- `workflows` row id, and which generation the run actually followed is the
-- reporter's say-so. A lineage that gained a generation between the read and
-- the report (or a harness that cached an id) reports against the wrong plan
-- with nothing to catch it.
--
-- ===================================================================
-- 2. WHAT THIS FILE ADDS
-- ===================================================================
--
-- `public.workflow_runs`, one row per started run (MCP `start_workflow_run`),
-- written on the caller-stamped transaction that read the plan:
--   principal_id    the principal that started the run (the session's
--                   `epigraph_principal_id()`); NOT NULL, as 380's: a
--                   principal-less session starts no run
--   workflow_id     the locked generation's `workflows` row (FK; a run goes
--                   with its workflow row)
--   canonical_name, generation   the locked generation, copied from that row
--   wfd1            the plan digest the caller was shown (`digest_echo`), or
--                   NULL when the plan's integrity counts were not all zero
--   created_at
--
-- `run_id uuid NULL` on `workflow_outcome_reports` and on
-- `behavioral_executions`: the run an outcome report (and each of its step
-- rows) was made under. The report path writes it only after reading the run
-- on the report's own transaction and refusing a report whose `workflow_id`
-- is not the run's locked generation. No FK on either column: the id is a
-- record of what the report path checked, and an FK would make a run row's
-- removal (with its workflow row) cascade an UPDATE into tenanted tables
-- whose follow and owner triggers police UPDATE. `ADD COLUMN ... NULL` with
-- no default is catalog-only (no rewrite).
--
-- `workflow_outcome_reports_run_once`: a UNIQUE partial index on
-- `workflow_outcome_reports (run_id)`. A run has ONE outcome: a second report
-- under the same run id is refused by the index (an idempotent replay of the
-- first report, same key, is answered before any write and never reaches
-- it). Built on a column this file just added, so every row is NULL and the
-- build reads no row into the index.
--
-- ===================================================================
-- 3. ROW SECURITY: THE PRINCIPAL'S OWN RUNS (380's shape)
-- ===================================================================
--
-- A run row is its starter's control record, not graph content: it is read
-- only by the principal that started it. SELECT admits exactly the rows whose
-- `principal_id` is the session principal (`=`, so an unstamped session reads
-- and writes none). INSERT admits the same, AND only for a `workflow_id` the
-- session READS (the `EXISTS` on `workflows` is filtered by 183's
-- `workflows_read`), so no one locks a run on a plan they cannot read. A run
-- id that leaks is useless to anyone else: the report path reads the run on
-- the reporter's stamp, and another principal's run answers like an unknown
-- id. Only its starter reads the run row itself (who started it, when, the
-- digest it was shown), which mirrors 380's per-principal records. The run
-- id is not secret once reported: the report and its step rows carry it, so
-- whoever reads those rows (every reader of a public workflow's step rows,
-- through get_workflow_executions) sees it. It is an opaque id that only the
-- starter can report under, and one run has one report, so it links no
-- report to another.
--
-- The application role gets SELECT and INSERT only: a run is never edited or
-- deleted by the request path, and no UPDATE or DELETE policy exists. An
-- elevated session writes none (126's census, refusal-only, the same three
-- policies as 221's reports and 380's records; class T-RUN). 166's
-- `role_agent_write_check` is installed, as on every table the application
-- writes.
--
-- No tenancy columns, no claim_id column and no FK to claims, so
-- tenancy_coverage.rs's generators do not reach this table and it needs no
-- `tenancy_exempt` row. No function is added.
--
-- ===================================================================
-- 4. RETENTION, DEPLOY AND UNDO
-- ===================================================================
--
-- Nothing prunes this table. A row is a few ids, a name and a digest per
-- started run. A later migration may add a retention window; deleting old
-- rows by hand is safe (a report under a deleted run is refused as an
-- unknown run, and stored `run_id`s keep naming it).
--
-- DEPLOY ORDER: migrate BEFORE, or with, the binary built with this change.
-- That binary writes `run_id` on every hierarchical report row (NULL for a
-- report without a run) and reads it in `get_workflow_executions`; on a
-- database without this file both fail. An OLDER binary on a migrated
-- database writes NULL `run_id`s and never reads the new table.
--
-- Undo (roll the binary back first): `docs/runbooks/425-undo.sql`. It drops
-- the table, the index and both columns, and with them every recorded run
-- and every report's run id.
SET LOCAL lock_timeout = '3s';

-- Drift guard (418's): a column of one of these names that this file did not
-- create is a shape it must not silently adopt.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns
                WHERE table_schema = 'public'
                  AND table_name IN ('workflow_outcome_reports', 'behavioral_executions')
                  AND column_name = 'run_id') THEN
        RAISE EXCEPTION '425: a run_id column already exists on workflow_outcome_reports or '
                        'behavioral_executions, a shape 425 did not create; nothing was changed';
    END IF;
END $$;

CREATE TABLE public.workflow_runs (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    principal_id    uuid NOT NULL,
    workflow_id     uuid NOT NULL REFERENCES public.workflows(id) ON DELETE CASCADE,
    canonical_name  text NOT NULL,
    generation      integer NOT NULL CHECK (generation >= 0),
    wfd1            text CHECK (wfd1 IS NULL OR wfd1 ~ '^wfd1:[0-9a-f]{64}$'),
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX workflow_runs_principal_idx
    ON public.workflow_runs (principal_id, created_at DESC);

ALTER TABLE public.workflow_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.workflow_runs FORCE ROW LEVEL SECURITY;

CREATE POLICY workflow_runs_read ON public.workflow_runs
    FOR SELECT TO PUBLIC
    USING (principal_id = (SELECT public.epigraph_principal_id()));
CREATE POLICY workflow_runs_insert ON public.workflow_runs
    FOR INSERT TO PUBLIC
    WITH CHECK (principal_id = (SELECT public.epigraph_principal_id())
                AND EXISTS (SELECT 1 FROM public.workflows w
                             WHERE w.id = workflow_runs.workflow_id));

-- 126's census, refusal-only (class T-RUN), as 221's reports and 380's records.
CREATE POLICY workflow_runs_elevated_no_insert ON public.workflow_runs
    AS RESTRICTIVE FOR INSERT TO epigraph_app
    WITH CHECK (NOT (SELECT public.epigraph_is_elevated()));
CREATE POLICY workflow_runs_elevated_no_update ON public.workflow_runs
    AS RESTRICTIVE FOR UPDATE TO epigraph_app
    USING (NOT (SELECT public.epigraph_is_elevated()));
CREATE POLICY workflow_runs_elevated_no_delete ON public.workflow_runs
    AS RESTRICTIVE FOR DELETE TO epigraph_app
    USING (NOT (SELECT public.epigraph_is_elevated()));

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'REVOKE ALL ON public.workflow_runs FROM epigraph_app';
        EXECUTE 'GRANT SELECT, INSERT ON public.workflow_runs TO epigraph_app';
    END IF;
END
$$;

-- 166's role-holder write check (see 221's and 380's note).
CREATE TRIGGER role_agent_write_check
    BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON public.workflow_runs
    FOR EACH STATEMENT EXECUTE FUNCTION public.epigraph_role_agent_write_check();

COMMENT ON TABLE public.workflow_runs IS
    'One row per started hierarchical workflow run (migration 425): the generation it locked '
    '(workflow_id, canonical_name, generation) and the plan digest it was shown. Read and '
    'written only by the principal that started it; never updated or deleted by the application.';

ALTER TABLE public.workflow_outcome_reports ADD COLUMN run_id uuid NULL;
ALTER TABLE public.behavioral_executions ADD COLUMN run_id uuid NULL;

CREATE UNIQUE INDEX workflow_outcome_reports_run_once
    ON public.workflow_outcome_reports (run_id)
    WHERE run_id IS NOT NULL;

COMMENT ON COLUMN public.workflow_outcome_reports.run_id IS
    'The workflow_runs row this report was made under (migration 425), or NULL. Written only '
    'after the report path read the run as the reporter and checked the report names the '
    'run''s locked generation. Unique: a run has one outcome report.';
COMMENT ON COLUMN public.behavioral_executions.run_id IS
    'The workflow_runs row the report that wrote this step row was made under (migration 425), '
    'or NULL. The row''s workflow_id is then the run''s locked generation.';
