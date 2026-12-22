-- 441: widening a claim to public leaves its earlier patch rows with the group
-- that wrote them (backlog 4e88eb1c; the open question of 95c3f4fc).
--
-- ===================================================================
-- 0. WHY THIS FILE EXISTS
-- ===================================================================
--
-- 421 gives a `provenance_log` row its record's tenancy and re-stamps it
-- whenever the record's pair changes, in BOTH directions. A patch row's
-- `patch_payload` holds the before and after values of the patch, so when a
-- group claim was published, values its group had replaced or removed while
-- the claim was private became world-readable with it. Publishing a claim
-- publishes what it says now, not what it used to say.
--
-- ===================================================================
-- 1. WHAT THIS FILE DOES
-- ===================================================================
--
-- Re-states 421's follow function, `epigraph_provenance_log_follow()`, with
-- one more condition on its UPDATE. A row
--
--   * about a claim,
--   * that is group-visible, and
--   * that carries a `patch_payload`
--
-- is not re-stamped while its claim is public. It keeps the pair it has, and
-- the members of that group keep reading it. So:
--
--   * publish: the claim's rows without a payload (create, update, ...) turn
--     public as before; its payload rows stay the group's. The history a
--     reader outside the group sees is therefore PARTIAL;
--   * a patch made AFTER the publish is stamped public at INSERT, as before
--     (421's `provenance_log_inherit_tenancy`, not changed);
--   * narrow, or move between groups: every row follows the claim, as before,
--     a kept row included;
--   * a public claim that only changes owner moves its public rows; a kept
--     row stays with the group it has.
--
-- KEYED ON THE PAYLOAD, NOT ON `action = 'patch'`: a `mark_duplicate` row
-- about a claim carries a free-text reason in the same column.
--
-- FAILS CLOSED: the ledger records a row's current pair, not the one it was
-- written with. A row written while the claim was public, narrowed with it and
-- then widened again (an operator's reversal of a restrict included) stays the
-- group's, although its text was once public.
--
-- NOT changed: evidence, trace, frame, edge and agent rows follow their record
-- both ways (the ruling is about a claim's rows; an edge's patch rows are the
-- only other ones written with a payload); the seven 421 triggers, policies,
-- grants, the append-only guard, and every signed column. No row is rewritten.
--
-- ===================================================================
-- 2. DEPLOY AND UNDO
-- ===================================================================
--
-- Not retroactive: a payload row already public stays public. Measure before
-- migrating, and judge any row whose claim was once a group's:
--   SELECT count(*) FROM provenance_log
--    WHERE record_type = 'claim' AND visibility = 'public'
--      AND patch_payload IS NOT NULL;
--
-- Precondition: the live body is 421's (md5 of prosrc), else this refuses
-- 55000 and changes nothing, so a re-statement applied in between is never
-- silently reverted. CREATE OR REPLACE keeps the function's owner and ACL.
--
-- DEPLOY ORDER: any order for the servers. The operator CLI's re-tenanting
-- batches check that every ledger row followed its claim; a CLI from before
-- this change refuses (and rolls back) a reversal that widens a claim with a
-- payload row, so install the CLI built with this change alongside it.
--
-- Undo: `docs/runbooks/441-undo.sql`.

SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_got text;
BEGIN
    SELECT md5(p.prosrc) INTO v_got FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_provenance_log_follow()');
    IF v_got IS DISTINCT FROM '3c5dd9c7235bb6cfc14e20adacf6d961' THEN
        RAISE EXCEPTION '441: epigraph_provenance_log_follow (prosrc md5 %) is not '
                        '421''s body: a re-statement was applied in between. Re-base 441 '
                        'on it; nothing was changed', v_got
              USING ERRCODE = '55000';
    END IF;
END $$;

CREATE OR REPLACE FUNCTION public.epigraph_provenance_log_follow() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE g uuid; v character varying(16); co uuid;
BEGIN
    IF TG_TABLE_NAME = 'agents' THEN
        g  := COALESCE(NEW.scope_group_id, '00000000-0000-0000-0000-000000000000'::uuid);
        v  := CASE WHEN NEW.scope_group_id IS NULL THEN 'public' ELSE 'group' END;
        co := NULL;
    ELSIF TG_TABLE_NAME = 'edges' THEN
        g := NEW.owner_group_id; v := NEW.visibility; co := NEW.co_owner_group_id;
    ELSE
        g := NEW.owner_group_id; v := NEW.visibility; co := NULL;
    END IF;
    UPDATE public.provenance_log p
       SET owner_group_id = g, visibility = v, co_owner_group_id = co
     WHERE p.record_type = TG_ARGV[0]
       AND p.record_id = NEW.id
       AND p.tenancy_basis = 'record'
       AND (p.owner_group_id, p.visibility, p.co_owner_group_id) IS DISTINCT FROM (g, v, co)
       -- 441: a claim's group-visible row that carries a payload is never
       -- widened. Keyed on where the claim now is, not on OLD, so a public
       -- claim that only changes owner does not widen it either.
       AND NOT (TG_ARGV[0] = 'claim' AND v = 'public'
                AND p.visibility = 'group' AND p.patch_payload IS NOT NULL);
    RETURN NULL;
END $$;

COMMENT ON FUNCTION public.epigraph_provenance_log_follow() IS
    'Migrations 421 and 441: re-stamps a record''s provenance_log rows when its tenancy pair '
    'changes. A claim''s group-visible row that carries a patch_payload is never widened to '
    'public (441).';
COMMENT ON COLUMN public.provenance_log.visibility IS
    'The visibility of the row''s record; see owner_group_id (migration 421). A claim''s row '
    'with a patch_payload stays with its group when the claim is widened (migration 441).';
