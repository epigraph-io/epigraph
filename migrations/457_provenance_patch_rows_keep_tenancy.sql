-- 457: widening a record leaves its earlier patch rows with the group that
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
-- A. RECORDS THE PAIR A PAYLOAD ROW WAS WRITTEN UNDER. A new table,
--    `provenance_log_written_tenancy`, holds one row per `provenance_log` row
--    that carries a `patch_payload` and is about an existing record: the owner,
--    visibility and co-owner the ledger row had at INSERT. An AFTER INSERT
--    trigger on `provenance_log` copies them from the final row, after 421's
--    BEFORE INSERT stamp has set them from the record (locked FOR SHARE), so a
--    writer cannot declare them. Nothing updates a row of it.
--
--    A SEPARATE TABLE, NOT COLUMNS ON `provenance_log`: a payload row can come
--    to be read by another group (a record shared with a team takes its rows
--    along), and every reader of a ledger row reads all its columns. The written
--    pair names the group that owned the record before; the application role
--    holds no privilege on this table, so no session learns it.
--
--    A payload row written before this migration has no written pair: it is
--    "unknown", never guessed, and only the rules in B apply to it.
--
-- B. RE-STATES 421's follow function, `epigraph_provenance_log_follow()`, with
--    one more condition on its UPDATE. A group-visible row that carries a
--    `patch_payload` keeps the pair it has, and so its readers, when
--
--      (a) its record is now public; or
--      (b) its record was co-owned by two groups and is now one of them's
--          alone, so members of that one group would read what members of BOTH
--          could read; or
--      (c) it had already stayed behind: its pair is not the one its record had
--          before this UPDATE. Without (c) a claim that goes from group A to
--          public to group B would carry A's patches to B;
--
--    UNLESS the record is now exactly at the pair the row was written under.
--    Then the row follows, wherever it was: its readers are again the ones it
--    was written for.
--
-- So:
--   * publish: the record's rows without a payload (create, update, ...) turn
--     public as before; its payload rows stay the group's. The history a
--     reader outside the group sees is therefore PARTIAL;
--   * a patch made AFTER the publish is stamped public at INSERT, as before
--     (421's `provenance_log_inherit_tenancy`, not changed);
--   * narrow: every PUBLIC row follows the record, payload or not, as before.
--     A row that stayed behind is already group-visible, and stays, unless the
--     record is back where the row was written;
--   * widen again: a payload row written while the record was public is public
--     again with it; one written under a group stays that group's;
--   * a move between groups that was never published: every row follows, as
--     before. The two ends of an edge moved in ONE statement are such a move
--     for the edge. Moved in two, the edge is co-owned by both groups in
--     between, and its payload rows stay with members of both when the second
--     end moves (rule b);
--   * moved and moved back (a share undone, a restrict or regroup reversed,
--     whatever the batch size): every row whose written pair is known is back
--     with the group that wrote it.
--
-- KEYED ON THE PAYLOAD, NOT ON THE KIND OR ON `action = 'patch'`: claims and
-- edges are the kinds written with a payload today (a claim's
-- `mark_duplicate` row carries a free-text reason in the same column), and a
-- kind that gains one later is covered.
--
-- "EXACTLY" IS LITERAL, owner included. A row written on a public record of one
-- owner stays with the group it was narrowed to when the record is published
-- again under ANOTHER owner, although its text was once public.
--
-- NOT changed: the 421 triggers, policies, grants, the append-only guard, and
-- every signed column. No `provenance_log` row is rewritten or gains a column.
--
-- ===================================================================
-- 2. DEPLOY AND UNDO
-- ===================================================================
--
-- Not retroactive: a payload row already public stays public. Measure before
-- migrating, and judge any row whose record was once a group's:
--   SELECT count(*) FROM provenance_log
--    WHERE visibility = 'public' AND patch_payload IS NOT NULL;
-- COUNT AGAIN AFTER applying: a publish that was in flight may have run 421's
-- body. A higher count is patches made on public records meanwhile, or that.
--
-- Precondition: the live body is 421's (md5 of prosrc), else this refuses
-- 55000 and changes nothing, so a re-statement applied in between is never
-- silently reverted. CREATE OR REPLACE keeps the function's owner and ACL.
--
-- LOCKS: CREATE TRIGGER takes SHARE ROW EXCLUSIVE on `provenance_log`, which
-- waits for open transactions that wrote to it and blocks new ones until this
-- commits (nothing here scans a table). `lock_timeout` is 3 s: on 55P03 re-run.
--
-- DEPLOY ORDER: the operator CLI built with this change FIRST, then this
-- migration. The CLI's re-tenanting batches check that every ledger row
-- followed its claim; one from before this change refuses (and rolls back) a
-- reversal that widens a record with a payload row. The new one works on a
-- database without this migration. Any order for the servers.
--
-- Undo: `docs/runbooks/457-undo.sql`, BEFORE `docs/runbooks/421-undo.sql`.

SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_got text;
BEGIN
    SELECT md5(p.prosrc) INTO v_got FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_provenance_log_follow()');
    IF v_got IS DISTINCT FROM '3c5dd9c7235bb6cfc14e20adacf6d961' THEN
        RAISE EXCEPTION '457: epigraph_provenance_log_follow (prosrc md5 %) is not '
                        '421''s body: a re-statement was applied in between. Re-base 457 '
                        'on it; nothing was changed', v_got
              USING ERRCODE = '55000';
    END IF;
END $$;

-- ===================================================================
-- A. The pair a payload row was written under
-- ===================================================================
CREATE TABLE public.provenance_log_written_tenancy (
    provenance_id             uuid PRIMARY KEY,
    written_owner_group_id    uuid NOT NULL,
    written_visibility        character varying(16) NOT NULL,
    written_co_owner_group_id uuid
);

COMMENT ON TABLE public.provenance_log_written_tenancy IS
    'Migration 457: the tenancy pair each provenance_log row with a patch_payload had at INSERT, '
    'recorded by the trigger provenance_log_record_written_tenancy and read by '
    'epigraph_provenance_log_follow(), so the row returns to the group that wrote it when its '
    'record does. No row: written before 457 (unknown), no payload, or an orphan. Maintenance '
    'only: it names a record''s former group. No foreign key: a provenance_log row is never '
    'deleted.';

-- 077's default privileges hand the application role DML on a new table: taken
-- back here, all of it.
REVOKE ALL ON public.provenance_log_written_tenancy FROM PUBLIC;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'REVOKE ALL ON public.provenance_log_written_tenancy FROM epigraph_maintenance';
        EXECUTE 'GRANT SELECT, INSERT ON public.provenance_log_written_tenancy '
                'TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; 457''s '
                     'provenance_log_written_tenancy is reachable by its owner only.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'REVOKE ALL ON public.provenance_log_written_tenancy FROM epigraph_app';
    END IF;
END $$;

-- AFTER INSERT, so NEW is the row as 421's BEFORE trigger stamped it. A definer
-- because the writing session holds no privilege on the table.
CREATE OR REPLACE FUNCTION public.epigraph_provenance_log_record_written_tenancy()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    INSERT INTO public.provenance_log_written_tenancy
        (provenance_id, written_owner_group_id, written_visibility, written_co_owner_group_id)
    VALUES (NEW.id, NEW.owner_group_id, NEW.visibility, NEW.co_owner_group_id);
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_provenance_log_record_written_tenancy() FROM PUBLIC;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_provenance_log_record_written_tenancy() '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 457 definer '
                     'body stays owned by the migration runner.';
    END IF;
END $$;
COMMENT ON FUNCTION public.epigraph_provenance_log_record_written_tenancy() IS
    'Migration 457: records the pair a provenance_log row with a patch_payload was written '
    'under, in provenance_log_written_tenancy.';

CREATE TRIGGER provenance_log_record_written_tenancy
    AFTER INSERT ON public.provenance_log
    FOR EACH ROW
    WHEN (NEW.patch_payload IS NOT NULL AND NEW.tenancy_basis = 'record')
    EXECUTE FUNCTION public.epigraph_provenance_log_record_written_tenancy();

-- ===================================================================
-- B. The follow function
-- ===================================================================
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
       -- 457: a group-visible row that carries a payload stays where it is when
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
                   IS DISTINCT FROM (og, ov, oco))
                -- unless its record is back at the pair the row was written
                -- under (no written pair: unknown, so it stays).
                AND NOT EXISTS (
                    SELECT 1 FROM public.provenance_log_written_tenancy w
                     WHERE w.provenance_id = p.id
                       AND (w.written_owner_group_id, w.written_visibility,
                            w.written_co_owner_group_id) IS NOT DISTINCT FROM (g, v, co)));
    RETURN NULL;
END $$;

COMMENT ON FUNCTION public.epigraph_provenance_log_follow() IS
    'Migrations 421 and 457: re-stamps a record''s provenance_log rows when its tenancy pair '
    'changes. A group-visible row that carries a patch_payload is not widened, and one that '
    'stayed behind its record does not follow its later moves, until the record is back at the '
    'pair the row was written under (457).';
COMMENT ON COLUMN public.provenance_log.visibility IS
    'The visibility of the row''s record; see owner_group_id (migration 421). A row with a '
    'patch_payload stays with its group when its record is widened, unless it was written under '
    'the pair the record then has (migration 457).';
