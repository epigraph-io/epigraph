-- 441: widening a record leaves its earlier patch rows with the group that
-- wrote them (backlog 4e88eb1c; the open question of 95c3f4fc).
--
-- ===================================================================
-- 0. WHY THIS FILE EXISTS
-- ===================================================================
--
-- 421 gives a `provenance_log` row its record's tenancy and re-stamps it
-- whenever the record's pair changes, in BOTH directions. A patch row's
-- `patch_payload` holds the before and after values of the patch, so when a
-- group claim was published, values its group had replaced or removed while
-- the claim was private became world-readable with it, and so did those of
-- the edges that turned public with it. Publishing a record publishes what it
-- says now, not what it used to say.
--
-- ===================================================================
-- 1. WHAT THIS FILE DOES
-- ===================================================================
--
-- Re-states 421's follow function, `epigraph_provenance_log_follow()`, with
-- one more condition on its UPDATE. A group-visible row that carries a
-- `patch_payload` keeps the pair it has, and so its readers, when
--
--   (a) its record is now public; or
--   (b) its record was co-owned by two groups and is now one of them's alone
--       (the other endpoint of a cross-group edge was published), so members
--       of that one group would read what members of BOTH could read; or
--   (c) it had already stayed behind: its pair is not the one its record had
--       before this UPDATE. Without (c) a claim that goes from group A to
--       public to group B would carry A's patches to B.
--
-- So:
--   * publish: the record's rows without a payload (create, update, ...) turn
--     public as before; its payload rows stay the group's. The history a
--     reader outside the group sees is therefore PARTIAL;
--   * a patch made AFTER the publish is stamped public at INSERT, as before
--     (421's `provenance_log_inherit_tenancy`, not changed);
--   * narrow: every PUBLIC row follows the record, payload or not, as before.
--     A row that stayed behind is already group-visible, and stays;
--   * a move between groups that was never published: every row follows, as
--     before.
--
-- KEYED ON THE PAYLOAD, NOT ON THE KIND OR ON `action = 'patch'`: claims and
-- edges are the kinds written with a payload today (a claim's
-- `mark_duplicate` row carries a free-text reason in the same column), and a
-- kind that gains one later is covered.
--
-- FAILS CLOSED: the ledger records a row's current pair, not the one it was
-- written with. A row written while the record was public, narrowed with it
-- and then widened again (an operator's reversal of a restrict included) stays
-- the group's, although its text was once public.
--
-- NOT changed: the 421 triggers, policies, grants, the append-only guard, and
-- every signed column. No row is rewritten.
--
-- ===================================================================
-- 2. DEPLOY AND UNDO
-- ===================================================================
--
-- Not retroactive: a payload row already public stays public. Measure before
-- migrating, and judge any row whose record was once a group's:
--   SELECT count(*) FROM provenance_log
--    WHERE visibility = 'public' AND patch_payload IS NOT NULL;
--
-- Precondition: the live body is 421's (md5 of prosrc), else this refuses
-- 55000 and changes nothing, so a re-statement applied in between is never
-- silently reverted. CREATE OR REPLACE keeps the function's owner and ACL.
--
-- DEPLOY ORDER: any order for the servers. The operator CLI's re-tenanting
-- batches check that every ledger row followed its claim; a CLI from before
-- this change refuses (and rolls back) a reversal that widens a record with a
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
DECLARE
    g  uuid; v  character varying(16); co  uuid;  -- the record's pair now
    og uuid; ov character varying(16); oco uuid;  -- and before this UPDATE
BEGIN
    IF TG_TABLE_NAME = 'agents' THEN
        g  := COALESCE(NEW.scope_group_id, '00000000-0000-0000-0000-000000000000'::uuid);
        v  := CASE WHEN NEW.scope_group_id IS NULL THEN 'public' ELSE 'group' END;
        co := NULL;
        og  := COALESCE(OLD.scope_group_id, '00000000-0000-0000-0000-000000000000'::uuid);
        ov  := CASE WHEN OLD.scope_group_id IS NULL THEN 'public' ELSE 'group' END;
        oco := NULL;
    ELSIF TG_TABLE_NAME = 'edges' THEN
        g := NEW.owner_group_id; v := NEW.visibility; co := NEW.co_owner_group_id;
        og := OLD.owner_group_id; ov := OLD.visibility; oco := OLD.co_owner_group_id;
    ELSE
        g := NEW.owner_group_id; v := NEW.visibility; co := NULL;
        og := OLD.owner_group_id; ov := OLD.visibility; oco := NULL;
    END IF;
    UPDATE public.provenance_log p
       SET owner_group_id = g, visibility = v, co_owner_group_id = co
     WHERE p.record_type = TG_ARGV[0]
       AND p.record_id = NEW.id
       AND p.tenancy_basis = 'record'
       AND (p.owner_group_id, p.visibility, p.co_owner_group_id) IS DISTINCT FROM (g, v, co)
       -- 441: a group-visible row that carries a payload stays where it is when
       AND NOT (p.patch_payload IS NOT NULL AND p.visibility = 'group' AND (
                -- its record is public (keyed on NEW alone, so an owner change
                -- of an already public record does not widen it either),
                v = 'public'
                -- or a co-owned record became one co-owner's alone,
                OR (p.co_owner_group_id IS NOT NULL AND co IS NULL
                    AND g IN (p.owner_group_id, p.co_owner_group_id))
                -- or it had already stayed behind once: it is not where its
                -- record was, so it is not its record's new group's to read.
                OR (p.owner_group_id, p.visibility, p.co_owner_group_id)
                   IS DISTINCT FROM (og, ov, oco)));
    RETURN NULL;
END $$;

COMMENT ON FUNCTION public.epigraph_provenance_log_follow() IS
    'Migrations 421 and 441: re-stamps a record''s provenance_log rows when its tenancy pair '
    'changes. A group-visible row that carries a patch_payload is never widened, and one that '
    'stayed behind its record does not follow its later moves (441).';
COMMENT ON COLUMN public.provenance_log.visibility IS
    'The visibility of the row''s record; see owner_group_id (migration 421). A row with a '
    'patch_payload stays with its group when its record is widened (migration 441).';
