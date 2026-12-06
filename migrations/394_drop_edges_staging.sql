-- 394_drop_edges_staging.sql
-- Drop `edges_staging` (backlog b8f4cb10).
--
-- ===================================================================
-- 1. WHY
--
-- `edges_staging` (001) held proposed edges for human review. An external
-- matching script wrote it and another external script copied approved rows
-- into `edges`; neither is in this repository. The one in-tree reader was
-- `POST /api/v1/edges-staging/promote` (`routes/crud.rs::promote_staged_edges`),
-- removed by the same change as this file: it copied each staged row's
-- relationship and `properties` into a real edge, so it needed its own
-- reserved-key and provenance refusals (backlog 69c78f9a) to keep a staged row
-- from forging an act's edge. No code in this repository writes the table.
--
-- (The cross-source verifier's `matcher_verify_<uuid>` tables are TEMP
-- tables, created and dropped by `epigraph-cli/src/matching_client.rs` on its
-- own connection; this file does not touch them.)
--
-- ===================================================================
-- 2. WHAT IT DOES
--
--   1. GUARDS (nothing changes on a refusal; SQLSTATE 55000):
--      a. the table has no row level security. 001 created it without RLS,
--         so every session that may read it counts every row; with RLS on,
--         guard (b) could count only the rows the session sees and pass
--         over rows it does not;
--      b. the table is EMPTY, counted under an ACCESS EXCLUSIVE lock held to
--         commit, so no row can arrive between the count and the drop. This
--         file archives nothing: a database that holds a staged row needs a
--         decision first (export the rows, or rule them disposable and
--         delete them, then re-run).
--   2. DROP TABLE ... RESTRICT, no CASCADE. That removes its columns,
--      constraints, indexes, 166's `role_agent_write_check` trigger, its
--      comment and its grants. Nothing else references it (measured on a
--      database migrated from empty: no foreign key, view, policy, function
--      body or `tenancy_exempt` row), so RESTRICT refuses anything
--      unexpected instead of removing it.
--
-- A database without the table (dropped by hand) passes both guards and
-- the DROP is a no-op.
--
-- ===================================================================
-- 3. DEPLOY AND UNDO
--
-- Measure first, on the deployed database, as a role that reads the table:
--   SELECT count(*) FROM edges_staging;
-- Guard (b) refuses on any row.
--
-- Binary: the API binary of this change no longer names the table. An
-- older binary keeps booting on a migrated database; its
-- `POST /api/v1/edges-staging/promote` answers 500 (42P01) until the new
-- binary runs. Migrate, then deploy (the unit's ExecStartPre runs
-- `epigraph-migrate` before the server).
--
-- Undo: docs/runbooks/394-undo.sql re-creates the table EMPTY in its 001
-- shape, with 166's trigger and the grants a database migrated from empty
-- gives it.
-- ===================================================================

SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_rls  boolean;
    v_rows bigint;
BEGIN
    SELECT c.relrowsecurity INTO v_rls
      FROM pg_catalog.pg_class c
     WHERE c.oid = to_regclass('public.edges_staging');
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF v_rls THEN
        RAISE EXCEPTION '394: edges_staging has row level security enabled, which 001 '
                        'did not give it, so a count here may not see every row; '
                        'nothing was changed'
              USING ERRCODE = '55000',
                    HINT = 'Count the rows as a superuser, decide what to do with them, '
                           'disable row level security on the table, then re-run.';
    END IF;
    LOCK TABLE public.edges_staging IN ACCESS EXCLUSIVE MODE;
    SELECT count(*) INTO v_rows FROM public.edges_staging;
    IF v_rows > 0 THEN
        RAISE EXCEPTION '394: edges_staging holds % row(s); this migration archives '
                        'nothing, so nothing was changed', v_rows
              USING ERRCODE = '55000',
                    HINT = 'Export the rows (or rule them disposable), empty the table, '
                           'then re-run.';
    END IF;
END $$;

DROP TABLE IF EXISTS public.edges_staging RESTRICT;
