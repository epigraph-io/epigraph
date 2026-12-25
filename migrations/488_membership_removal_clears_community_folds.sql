-- 488_membership_removal_clears_community_folds.sql
-- Ending a community membership clears the stored community beliefs that
-- counted it, whichever group owns the claim (backlog 8d720490, part 3).
--
-- WHY
-- A `ds_combined_beliefs` row with `scope_type = 'community'` is the fold of
-- the BBAs of the community's member perspectives on one (claim, frame). The
-- evidence route writes it for the communities of the SUBMITTING perspective,
-- so once a member is gone nothing need ever rewrite a row that counted it.
-- `DELETE /api/v1/communities/:id/members/:perspective_id` cleared those rows
-- as the caller, and row security keeps a DELETE to the groups the caller
-- writes: a row on another group's claim stayed.
--
-- CHANGE
-- One AFTER DELETE row trigger on `community_members`,
-- `community_members_clear_folds`, and its function. For the membership that
-- ended it deletes the community's rows on every (claim, frame) where that
-- perspective holds a live (unretracted) BBA: the keys the row can have
-- folded it on, and the set 184's retract definer clears for one BBA. Kept:
--   * a community's mass override (`strategy_used = 'override'`), which folds
--     no member row;
--   * a key where only other members hold a BBA;
--   * the perspective's own row, and every other community's.
-- The rows are derived caches: the next submission by a remaining member
-- writes the key afresh.
--
-- AUTHORITY
-- The function is SECURITY DEFINER, owned by `epigraph_maintenance` (which
-- holds DELETE on the table since 184), and runs only as this trigger: it takes
-- no argument, nobody but its owner may EXECUTE it, and it reports nothing to
-- the session. So the one way to it is a membership row's deletion, decided by
-- 106's `epigraph_community_remove_member` as before, and it reaches only the
-- rows of the community and perspective that row named.
--
-- A FAULTY CLEANUP DOES NOT KEEP A MEMBERSHIP. Ending one withdraws read
-- access; the cleanup is upkeep of a cache. An error inside it is rolled back
-- to the function's own subtransaction and raised as a WARNING. Except the
-- errors that say "try again": a deadlock (40P01), a serialization failure
-- (40001), a lock not available in time (55P03) and a cancelled statement
-- (57014) are not kept from the caller. The whole removal is then undone and
-- can be repeated whole; the route answers the first three with 409.
--
-- LOCKS: CREATE TRIGGER takes SHARE ROW EXCLUSIVE on `community_members` for
-- the length of this file; no table is scanned. No row is changed: a row that
-- went stale before this file is not looked for, as nothing records which
-- perspectives once were members.
--
-- DEPLOY: before the binary of this change, which leaves the cleanup to this
-- trigger and clears nothing without it. An older binary keeps working on the
-- migrated database: its own DELETE after the removal finds nothing left.
--
-- UNDO: `docs/runbooks/488-undo.sql`.

SET LOCAL lock_timeout = '3s';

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
    'Migration 488: trigger body. When a community membership ends, deletes the community''s '
    'stored scoped beliefs that counted the perspective, whichever group owns the claim. Fails '
    'the removal only on an error a repeat can clear (40P01, 40001, 55P03, 57014).';

REVOKE EXECUTE ON FUNCTION public.epigraph_community_member_clear_folds() FROM PUBLIC;

DROP TRIGGER IF EXISTS community_members_clear_folds ON public.community_members;
CREATE TRIGGER community_members_clear_folds
    AFTER DELETE ON public.community_members
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_community_member_clear_folds();

-- The owner is what lets the body reach every group's rows
-- (`epigraph_definer_bypass()`), as for 184's definers.
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_community_member_clear_folds() '
                'OWNER TO epigraph_maintenance';
    END IF;
END $$;
