-- 508_membership_cleanup_conflict_undoes_removal.sql
-- A community-membership removal whose cleanup loses to a concurrent change is
-- undone whole, so it can be repeated (backlog 8d720490, part 3).
--
-- WHY
-- When a membership ends, 488's trigger deletes the community's stored beliefs
-- that counted it. 488 turns every error of that cleanup but a cancelled
-- statement into a WARNING, so that a fault in the upkeep of a cache does not
-- keep a membership. A deadlock, a serialization failure and a lock not
-- available in time are no fault: they say "try again", and only the caller
-- can. Passed over, they leave a row that nothing later clears.
--
-- CHANGE
-- Re-states 488's trigger body with one arm more: 40P01, 40001 and 55P03 are
-- raised again. The removal is then undone whole, as 57014 already undoes it.
-- Every other error is still a WARNING and the membership still ends. What the
-- cleanup deletes is unchanged, and so are the trigger, the function's owner
-- and its ACL (CREATE OR REPLACE keeps them). No row is changed.
--
-- PRECONDITION (55000, nothing changed): the live body is 488's.
--
-- LOCKS: none on any table.
--
-- DEPLOY: after 488; no order against the binaries. The binary of this change
-- answers such a removal with 409 (`code: lock_conflict`); an older one answers
-- it with 500, and the membership is there to be removed again in both.
--
-- UNDO: `docs/runbooks/508-undo.sql`, before `488-undo.sql`.

SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_got text;
BEGIN
    SELECT md5(p.prosrc) INTO v_got FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_community_member_clear_folds()');
    IF v_got IS DISTINCT FROM '45d1de9bc2a9b33605e701c5fa448c48' THEN
        RAISE EXCEPTION '508: epigraph_community_member_clear_folds (prosrc md5 %) is not '
                        '488''s body; re-derive 508 from the live body. Nothing was changed',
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
EXCEPTION
WHEN deadlock_detected OR serialization_failure OR lock_not_available THEN
    RAISE;
WHEN OTHERS THEN
    RAISE WARNING 'community % member %: stored community beliefs not cleared: % (%)',
        OLD.community_id, OLD.perspective_id, SQLERRM, SQLSTATE;
    RETURN NULL;
END $$;

COMMENT ON FUNCTION public.epigraph_community_member_clear_folds() IS
    'Migrations 488 and 508: trigger body. When a community membership ends, deletes the community''s '
    'stored scoped beliefs that counted the perspective, whichever group owns the claim. Fails '
    'the removal only on an error a repeat can clear (40P01, 40001, 55P03, 57014).';
