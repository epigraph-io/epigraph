-- Undo migration 468 (group_role_roster_set_based): put 165's body of
-- `epigraph_group_role_roster(uuid, timestamptz)` back, on 447's path.
--
-- EFFECT: the same rows, derived once per candidate again, so the roster of a
-- group with a role binding is slow again. Rows equal on agent and role lose
-- their stated order. Nothing else changes; no binary depends on 468.
--
-- ORDER: run this BEFORE `459-undo.sql` (468's body reads the column 459
-- renamed, and fails 42703 once the old name is back) and before
-- `447-undo.sql` (which leaves a body it did not pin on its own path).
--
-- PRECONDITION: the body must be 468's (or already 165's), else 55000 and
-- nothing is changed: a later migration that re-stated it is undone first.
-- Run on the migration (superuser) DSN, in one transaction. Idempotent. 468's
-- `_sqlx_migrations` row stays; re-introducing the change is a NEW migration.
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_found text;
BEGIN
    SELECT md5(p.prosrc) INTO v_found FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_group_role_roster(uuid, timestamptz)');
    IF v_found IS NULL
       OR v_found NOT IN ('6108e6d99267481560bedb948f8a88a0',
                          '0888bf7d36bda2e4f49463e6b6de271d') THEN
        RAISE EXCEPTION '468-undo: public.epigraph_group_role_roster(uuid, timestamptz) is neither 468''s body nor 165''s '
                        '(found md5 %): a later migration re-stated it. Undo that migration '
                        'first; nothing was changed', COALESCE(v_found, '(absent)')
            USING ERRCODE = '55000';
    END IF;
END $$;

CREATE OR REPLACE FUNCTION public.epigraph_group_role_roster(p_group uuid, p_at timestamptz)
RETURNS TABLE (out_agent_id uuid, out_role text, out_holder uuid)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT (public.epigraph_bypass()
            OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles r
                        WHERE r.rolname = session_user AND r.rolsuper)) THEN
        RAISE EXCEPTION 'epigraph_group_role_roster: only a maintenance session reads a role '
                        'roster' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY
    WITH holders AS (
        SELECT DISTINCT ra.holder_person_id AS h
          FROM public.role_assignments ra
          JOIN public.group_role_bindings b ON b.role = ra.role AND b.group_id = p_group
         WHERE ra.holder_person_id IS NOT NULL
    ), candidates AS (
        SELECT hs.h AS agent, hs.h AS holder FROM holders hs
        UNION
        SELECT l.agent_id, l.operator_id
          FROM public.operator_links l JOIN holders hs ON hs.h = l.operator_id
        UNION
        SELECT r.agent_id, r.operator_id
          FROM public.author_binding_clients r JOIN holders hs ON hs.h = r.operator_id
    )
    SELECT DISTINCT c.agent, d.role, c.holder
      FROM candidates c
     CROSS JOIN LATERAL public.epigraph_role_derived_memberships(c.agent, p_at) d
     WHERE d.group_id = p_group
     ORDER BY 1, 2;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_group_role_roster(uuid, timestamptz) FROM PUBLIC;

COMMIT;
