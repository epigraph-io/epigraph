-- ===================================================================
-- 434-undo.sql: take migration 434 (drop 166's claims row arm of the
-- role-holder write check) back out, in ONE transaction, on the migration
-- (superuser) DSN.
--
-- READ FIRST. Once undone, a claim credited to a role-attached agent is
-- frozen again for EVERY application principal while the role has no live
-- holder: the owner group's writers cannot correct, relabel, retire or
-- delete it until someone holds the role. No binary depends on 434, so no
-- binary rollback is needed in either direction.
--
-- WHAT IT DOES: re-creates 166's `claims_role_agent_author` trigger verbatim
-- (BEFORE UPDATE OR DELETE ... FOR EACH ROW, executing the unchanged
-- `epigraph_role_agent_write_check()`). Refuses (55000, nothing changed)
-- when that function is missing, i.e. 166 is not in place.
--
-- ORDER: newest first. Run this BEFORE `166-undo.sql` (which drops the
-- function and every trigger that executes it, this one included).
--
-- WHAT IT LEAVES: 434's `_sqlx_migrations` row; delete it as well if 434 is
-- to be re-applied by `epigraph-migrate`:
--   DELETE FROM _sqlx_migrations WHERE version = 434;
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
BEGIN
    IF to_regprocedure('public.epigraph_role_agent_write_check()') IS NULL THEN
        RAISE EXCEPTION '434-undo: epigraph_role_agent_write_check() is missing (166 is not '
                        'in place); nothing to restore the row arm onto'
              USING ERRCODE = '55000';
    END IF;
END $$;

DROP TRIGGER IF EXISTS claims_role_agent_author ON public.claims;
CREATE TRIGGER claims_role_agent_author
    BEFORE UPDATE OR DELETE ON public.claims
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_role_agent_write_check();

COMMIT;
