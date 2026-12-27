-- ===================================================================
-- 421-undo.sql: take migration 421 (`provenance_log` carries its record's
-- tenancy under FORCEd row security; backlog 95c3f4fc) back out, in ONE
-- transaction, on the migration (superuser or maintenance) DSN.
--
-- ROLL THE BINARY BACK FIRST. A binary built with 421 lists `provenance_log`
-- in `FORCE_PROTECTED_SET` and refuses to serve where the table exists
-- un-FORCEd; it requires 421's triggers only while one of 421's functions
-- exists, and this file drops all four functions.
--
-- WHAT IT DOES:
--   * drops the six follow triggers (on `claims`, `evidence`,
--     `reasoning_traces`, `frames`, `edges`, `agents`), the INSERT stamp and
--     the owner guard on `provenance_log`;
--   * restores 001's `provenance_log_immutable` trigger on the shared
--     `raise_immutable_error()` (every UPDATE and DELETE refused), verbatim;
--   * drops the four functions 421 created;
--   * drops every policy 421 created, then NO FORCE and DISABLE row security;
--   * drops the index, the six constraints and the four columns.
--
-- WHAT IT LEAVES:
--   * every ledger row, with its tenancy columns gone: the table is readable
--     to every application session again, the posture it had before 421;
--   * 421's `_sqlx_migrations` row. Re-introducing the posture is a NEW
--     migration, never a re-run of 421;
--   * `provenance_log` in `docs/runbooks/079-undo.sql`'s list: `NO FORCE` on a
--     table that is not FORCEd is a no-op.
--
-- ORDER: run docs/runbooks/457-undo.sql FIRST where migration 457 has run. 457
-- re-states `epigraph_provenance_log_follow()` and adds an INSERT trigger that
-- reads `tenancy_basis`, so this file refuses there (2BP01) and changes
-- nothing. The same holds for docs/runbooks/519-undo.sql where migration 519 has
-- run: it re-states `epigraph_provenance_log_append_only()` and adds a trigger
-- that calls it on INSERT. Run this file before any older undo it shares an object with (405's
-- undo drops `agents.scope_group_id`, which 421's `agents` follow trigger names).
-- ===================================================================

BEGIN;
SET LOCAL lock_timeout = '3s';

DROP TRIGGER IF EXISTS claims_provenance_log_inherit_tenancy ON public.claims;
DROP TRIGGER IF EXISTS evidence_provenance_log_inherit_tenancy ON public.evidence;
DROP TRIGGER IF EXISTS reasoning_traces_provenance_log_inherit_tenancy ON public.reasoning_traces;
DROP TRIGGER IF EXISTS frames_provenance_log_inherit_tenancy ON public.frames;
DROP TRIGGER IF EXISTS edges_provenance_log_inherit_tenancy ON public.edges;
DROP TRIGGER IF EXISTS agents_provenance_log_inherit_tenancy ON public.agents;
DROP TRIGGER IF EXISTS provenance_log_inherit_tenancy ON public.provenance_log;
DROP TRIGGER IF EXISTS provenance_log_owner_immutable ON public.provenance_log;

DROP TRIGGER IF EXISTS provenance_log_immutable ON public.provenance_log;
CREATE TRIGGER provenance_log_immutable BEFORE DELETE OR UPDATE ON public.provenance_log
    FOR EACH ROW EXECUTE FUNCTION public.raise_immutable_error();

DROP FUNCTION IF EXISTS public.epigraph_provenance_log_follow();
DROP FUNCTION IF EXISTS public.epigraph_provenance_log_inherit_tenancy();
DROP FUNCTION IF EXISTS public.epigraph_provenance_record_tenancy(text, uuid);
DROP FUNCTION IF EXISTS public.epigraph_provenance_log_append_only();

DROP POLICY IF EXISTS provenance_log_read ON public.provenance_log;
DROP POLICY IF EXISTS provenance_log_insert ON public.provenance_log;
DROP POLICY IF EXISTS provenance_log_maintenance_update ON public.provenance_log;
DROP POLICY IF EXISTS provenance_log_delete_owner ON public.provenance_log;
DROP POLICY IF EXISTS provenance_log_elevated_no_insert ON public.provenance_log;
DROP POLICY IF EXISTS provenance_log_elevated_no_update ON public.provenance_log;
DROP POLICY IF EXISTS provenance_log_elevated_no_delete ON public.provenance_log;

ALTER TABLE public.provenance_log NO FORCE ROW LEVEL SECURITY;
ALTER TABLE public.provenance_log DISABLE ROW LEVEL SECURITY;

DROP INDEX IF EXISTS public.provenance_log_group_owner_idx;
ALTER TABLE public.provenance_log
    DROP CONSTRAINT IF EXISTS provenance_log_co_owner_shape,
    DROP CONSTRAINT IF EXISTS provenance_log_co_owner_fkey,
    DROP CONSTRAINT IF EXISTS provenance_log_tenancy_basis_check,
    DROP CONSTRAINT IF EXISTS provenance_log_group_needs_real_group,
    DROP CONSTRAINT IF EXISTS provenance_log_owner_group_fkey,
    DROP CONSTRAINT IF EXISTS provenance_log_visibility_check,
    DROP COLUMN IF EXISTS owner_group_id,
    DROP COLUMN IF EXISTS visibility,
    DROP COLUMN IF EXISTS co_owner_group_id,
    DROP COLUMN IF EXISTS tenancy_basis;

COMMIT;
