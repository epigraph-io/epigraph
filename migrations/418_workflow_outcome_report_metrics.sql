-- Migration 418: optional per-run numeric metrics on hierarchical outcome
-- reports (backlog 4a338576).
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- A hierarchical outcome report (migration 221's `workflow_outcome_reports`,
-- tenanted by 363) records what a run SAID (`outcome_details`, prose) and
-- whether it succeeded. What it COST (tokens, wall time, turns) could only be
-- written into the prose, so no reader could compare two run cohorts of one
-- workflow on cost, and the promotion gate compares success only.
--
-- ===================================================================
-- 2. WHAT
-- ===================================================================
--
-- `workflow_outcome_reports.metrics jsonb NULL`: a flat object of
-- non-negative numbers, e.g. {"weighted_tokens": 81234, "wall_s": 412.5}.
-- The CHECK refuses anything else regardless of the writer (the transports
-- also validate key names and a value ceiling before writing):
--   * a non-object (array, string, number, null literal);
--   * a value that is not a number (string, null, object, array);
--   * a negative value;
--   * an encoding longer than 4096 bytes.
-- The jsonpath is STRICT: in lax mode a filter unwraps arrays, so `{"a":[1]}`
-- would bind `@` to the `1` and pass. The path is only evaluated for an
-- object (the CASE), because a strict wildcard member accessor raises on a
-- non-object instead of answering false, and AND does not order evaluation.
--
-- jsonb, not typed columns: the metric names are open-ended (callers compare
-- cohorts by a metric name they choose), and typed columns would need a
-- migration per metric. `ADD COLUMN ... NULL` with no default is
-- catalog-only (no table rewrite).
--
-- No grant or policy change: 221 grants SELECT, INSERT on the table to the
-- application role, which covers a new column, and row security is per row,
-- so a report's metrics have exactly the report's tenancy (363: the plan's
-- pair, or the reporter's own group for an outsider). The application role
-- has no UPDATE, so metrics are immutable once written. No index: reads are
-- per workflow on the existing (workflow_id, created_at) index.
--
-- Undo: docs/runbooks/418-undo.sql.
SET LOCAL lock_timeout = '3s';

-- Drift guard: a `metrics` column this file did not create is a shape it
-- must not silently adopt (ADD COLUMN IF NOT EXISTS would).
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns
                WHERE table_schema = 'public'
                  AND table_name = 'workflow_outcome_reports'
                  AND column_name = 'metrics') THEN
        RAISE EXCEPTION '418: public.workflow_outcome_reports.metrics already exists, a shape 418 did not create';
    END IF;
END $$;

ALTER TABLE public.workflow_outcome_reports
    ADD COLUMN metrics jsonb NULL
    CONSTRAINT workflow_outcome_reports_metrics_shape CHECK (
        metrics IS NULL OR CASE
            WHEN jsonb_typeof(metrics) = 'object' THEN
                octet_length(metrics::text) <= 4096
                AND NOT jsonb_path_exists(metrics, 'strict $.* ? (@.type() != "number")')
                AND NOT jsonb_path_exists(metrics, 'strict $.* ? (@ < 0)')
            ELSE false
        END
    );

COMMENT ON COLUMN public.workflow_outcome_reports.metrics IS
  'Optional per-run numeric metrics (migration 418, backlog 4a338576): a flat object of '
  'non-negative numbers, e.g. weighted_tokens, output_tokens, wall_s, compactions, turns. '
  'Self-reported, like success. NULL when the report carried none.';
