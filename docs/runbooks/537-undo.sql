-- ===================================================================
-- 537-undo.sql: take migration 537 (backlog 75d6dd3c) back out, in ONE
-- transaction, on the migration (superuser or table-owner) DSN.
--
-- ROLL THE BINARY BACK FIRST. A binary built with 537 lists `source_artifacts`
-- in `FORCE_PROTECTED_SET` and refuses to serve where the table is not FORCEd.
--
-- WHAT GOES: `source_artifacts_bypass_only` and both row-security flags, so
-- EVERY application session reads every artifact row again; and the application
-- role gets DELETE and the table-wide UPDATE on `activities` back. If
-- `source_artifacts` holds rows (count them on the maintenance DSN), decide that
-- deliberately first.
--
-- WHAT IT LEAVES: every row; the application role without a write on
-- `source_artifacts`, as 118 left it (INSERT, UPDATE and DELETE, where a database
-- still granted them before 537, are not given back); 537's `_sqlx_migrations`
-- row; the table's name in `docs/runbooks/079-undo.sql`, where `NO FORCE` on a
-- table that is not FORCEd is a no-op. To put 537 back, apply the file by hand:
--   psql -v ON_ERROR_STOP=1 -1 -f migrations/537_source_artifacts_maintenance_activity_grants.sql
--
-- ORDER: before `530-undo.sql`. Under 001's edge check, an edge with an artifact
-- its owner does not read cannot be ended.
--
-- Refuses (55000, nothing changed) when `source_artifacts` carries a policy that
-- is not 537's, or `activities` carries any: a later migration reclassified the
-- table, and its undo runs first.
--
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';
LOCK TABLE public.source_artifacts IN ACCESS EXCLUSIVE MODE;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_policy
                WHERE (polrelid = 'public.source_artifacts'::regclass
                       AND polname <> 'source_artifacts_bypass_only')
                   OR polrelid = 'public.activities'::regclass) THEN
        RAISE EXCEPTION '537-undo: public.source_artifacts or public.activities carries a policy '
                        'that is not 537''s. Undo the later migration first; nothing was changed'
              USING ERRCODE = '55000';
    END IF;
END $$;
DROP POLICY IF EXISTS source_artifacts_bypass_only ON public.source_artifacts;
ALTER TABLE public.source_artifacts NO FORCE ROW LEVEL SECURITY;
ALTER TABLE public.source_artifacts DISABLE ROW LEVEL SECURITY;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
        -- The column grant goes with the table-level revoke.
        EXECUTE 'REVOKE UPDATE ON public.activities FROM epigraph_app';
        EXECUTE 'GRANT UPDATE, DELETE ON public.activities TO epigraph_app';
    END IF;
END $$;
COMMIT;
