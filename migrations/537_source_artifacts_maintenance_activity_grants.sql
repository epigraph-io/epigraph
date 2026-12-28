-- 537: `source_artifacts` is maintenance-only, and the application role changes
-- an activity only the way the code completes one (backlog 75d6dd3c, a part of
-- it).
--
-- ===================================================================
-- 1. `source_artifacts`
-- ===================================================================
--
-- A row records a file or another input a claim was drawn from. It names no
-- owner, none can be derived for a row, and no statement in the binaries or
-- scripts of this repository writes the table (118 revoked the writes). Its
-- readers ask only whether an id exists: `validate_edge_reference` (055) and
-- `epigraph-api/src/routes/edges.rs::entity_exists`, both as the caller, and
-- `epigraph_agent_principal_reason` (494), a maintenance-owned definer.
--
-- So it gets 485's class: row security ENABLEd and FORCEd with ONE policy, for
-- a maintenance session or a maintenance-owned definer. The policy has to
-- exist: the maintenance role is not BYPASSRLS. The application role keeps
-- SELECT and reads no row; without SELECT the two checks would fail with a
-- permission error instead of answering "no such artifact". The revoke of its
-- writes repeats 118's, for a database where they came back.
--
-- A store that writes artifacts needs a new migration that gives a row an owner.
--
-- WHAT FOLLOWS FOR EDGES with a `source_artifact` end, for an application
-- session:
--   * a new one, or a re-point onto an artifact, is refused as for any end the
--     session does not read (23503; the edge route answers "does not exist");
--   * an existing one keeps its readers, and its owner can still end it, edit it
--     or move its other end, because 530 checks only an end that changes. A move
--     that also changes who reads the edge, by more than adding a co-owner, is
--     refused.
-- `epigraph_node_tenancy` still counts an artifact end as public, and the ego
-- view still shows it as a bare node: neither reads the row.
--
-- ===================================================================
-- 2. `activities`
-- ===================================================================
--
-- The application role loses DELETE and the table-wide UPDATE, and gets UPDATE
-- on `ended_at` and `properties`, the two columns `ActivityRepository::complete`
-- sets. No code deletes an activity or changes another column, so who acted,
-- what it did and when it started stay as recorded. SELECT and INSERT stay.
--
-- This gives the table no row security: a row has no owner yet.
--
-- ===================================================================
-- 3. DEPLOY AND UNDO
-- ===================================================================
--
-- No row changes, and no column is named but the two above, so a
-- `source_artifacts` with other columns (478) is classified too. ACCESS
-- EXCLUSIVE on `source_artifacts` alone, for an instant whatever its size; the
-- 3 s `lock_timeout` fails the file with nothing changed on a busy table
-- (re-run it).
--
-- After 530. Apply BEFORE, or with, the API binary built with it: that binary
-- lists the table in `FORCE_PROTECTED_SET` and refuses to serve where it is not
-- FORCEd. An older binary keeps serving. Undo: `docs/runbooks/537-undo.sql`,
-- after rolling the binary back.

SET LOCAL lock_timeout = '3s';

LOCK TABLE public.source_artifacts IN ACCESS EXCLUSIVE MODE;

-- Another classification of the table is not this file's to override: a
-- permissive policy already on it would widen this one's.
DO $$
DECLARE v_other text;
BEGIN
    SELECT string_agg(o.what, ', ' ORDER BY o.what) INTO v_other
      FROM (SELECT 'policy ' || p.polname::text AS what
              FROM pg_catalog.pg_policy p
             WHERE p.polrelid = 'public.source_artifacts'::regclass
               AND p.polname <> 'source_artifacts_bypass_only'
            UNION ALL
            SELECT 'column ' || a.attname::text
              FROM pg_catalog.pg_attribute a
             WHERE a.attrelid = 'public.source_artifacts'::regclass AND NOT a.attisdropped
               AND a.attname IN ('owner_group_id', 'visibility')) o;
    IF v_other IS NOT NULL THEN
        RAISE EXCEPTION '537: public.source_artifacts already carries tenancy this file did not '
                        'create (%). Nothing was changed', v_other
              USING ERRCODE = '55000',
                    HINT = 'Reconcile by hand, then re-run.';
    END IF;
END $$;

ALTER TABLE public.source_artifacts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.source_artifacts FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS source_artifacts_bypass_only ON public.source_artifacts;
CREATE POLICY source_artifacts_bypass_only ON public.source_artifacts
    FOR ALL TO PUBLIC
    USING (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass()))
    WITH CHECK (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass()));

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'REVOKE INSERT, UPDATE, DELETE ON public.source_artifacts FROM epigraph_app';
        EXECUTE 'REVOKE UPDATE, DELETE ON public.activities FROM epigraph_app';
        EXECUTE 'GRANT UPDATE (ended_at, properties) ON public.activities TO epigraph_app';
    END IF;
END $$;
