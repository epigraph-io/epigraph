-- Undo migration 508 (membership_cleanup_conflict_undoes_removal, backlog
-- 8d720490): restore 488's `epigraph_community_member_clear_folds()` byte for
-- byte. Any error of the cleanup but a cancelled statement is then a WARNING
-- again, and the membership ends.
--
-- ORDER: BEFORE docs/runbooks/488-undo.sql, which drops the function whichever
-- body it has; once that has run there is nothing here to undo and this file
-- refuses. No order against the binaries.
--
-- WHAT IT LEAVES: every row, and 508's `_sqlx_migrations` row (re-introducing
-- the change is a NEW migration).
--
-- Run on the migration (superuser) DSN. One transaction, idempotent. CREATE OR
-- REPLACE keeps the owner and the ACL.
--
-- PRECONDITION: the live body is 508's (or already 488's), else this refuses
-- 55000 and changes nothing: a later migration re-stated the function, and it
-- is undone first.
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_got text;
BEGIN
    SELECT md5(p.prosrc) INTO v_got FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_community_member_clear_folds()');
    IF v_got IS NULL
       OR v_got NOT IN ('58bd34b71f4f88a471d3ceffc687d70c', '45d1de9bc2a9b33605e701c5fa448c48') THEN
        RAISE EXCEPTION '508-undo: epigraph_community_member_clear_folds (prosrc md5 %) is '
                        'neither 508''s body nor 488''s; nothing was changed',
                        COALESCE(v_got, '(absent)')
              USING ERRCODE = '55000';
    END IF;
END $$;

CREATE OR REPLACE FUNCTION public.epigraph_community_member_clear_folds()
RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    DELETE FROM public.ds_combined_beliefs d
     WHERE d.scope_type = 'community'
       AND d.scope_id = OLD.community_id
       AND COALESCE(d.strategy_used, '') <> 'override'
       AND EXISTS (
           SELECT 1 FROM public.mass_functions mf
            WHERE mf.claim_id = d.claim_id
              AND mf.frame_id = d.frame_id
              AND mf.perspective_id = OLD.perspective_id
              AND mf.retracted_at IS NULL);
    RETURN NULL;
EXCEPTION WHEN OTHERS THEN
    RAISE WARNING 'community % member %: stored community beliefs not cleared: % (%)',
        OLD.community_id, OLD.perspective_id, SQLERRM, SQLSTATE;
    RETURN NULL;
END $$;

COMMENT ON FUNCTION public.epigraph_community_member_clear_folds() IS
    'Migration 488: trigger body. When a community membership ends, deletes the community''s '
    'stored scoped beliefs that counted the perspective, whichever group owns the claim. Never '
    'fails the removal.';

COMMIT;
