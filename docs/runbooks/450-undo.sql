-- ===================================================================
-- 450-undo.sql: take migration 450 (edge events shown to the edge's readers
-- only; an edge's private declaration always recorded and never widened) back
-- out, in ONE transaction, on the migration (superuser) DSN.
--
-- Roll every binary built with 450 back FIRST: its event list, graph snapshot
-- and webhook fan-out call `epigraph_edge_tenancy_by_ids(uuid[])` and answer an
-- error (42883) on a database without it.
--
-- WHAT IT DOES:
--   * drops the policy `edges_declared_by_a_writer`;
--   * drops the triggers `edges_declaration_capture` and
--     `edges_tenancy_declared_guard` and their functions (TEN08 with them);
--   * puts 260's `epigraph_edges_record_declaration()` body back (TEN07 goes);
--     refused (55000) over any body but 450's or 260's own;
--   * puts 260's comment on `edges.declared_owner_group_id` back;
--   * drops `epigraph_edge_tenancy_by_ids(uuid[])`.
--
-- WHAT COMES BACK: an event about a private edge with no claim end is listed to
-- every reader; an edge declared private on a private endpoint is stored with
-- no record and follows that endpoint; a member who may write a declared edge
-- may set it public.
--
-- WHAT IT LEAVES: every `edges` row. A declaration 450 recorded stays recorded,
-- and 284's re-meets keep honouring it. 450's `_sqlx_migrations` row.
-- Re-introducing any of it is a NEW migration, never a re-run of 450. Run this
-- BEFORE `284-undo.sql` and `260-undo.sql`, and AFTER `470-undo.sql` where 470
-- was applied (refused otherwise, 55000). Also AFTER `538-undo.sql` where 538 is
-- applied (refused otherwise, 55000): the read policy on `events` calls
-- `epigraph_edge_tenancy_by_ids(uuid[])`. Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE v_src text;
BEGIN
    -- 538's functions call `epigraph_edge_tenancy_by_ids`. A function body is
    -- text, so the DROP below would succeed and every read of an event would fail.
    IF pg_catalog.to_regprocedure('public.epigraph_event_subjects_readable(jsonb, uuid[])')
       IS NOT NULL THEN
        RAISE EXCEPTION '450-undo: migration 538 is applied; run 538-undo.sql first; nothing was '
                        'changed' USING ERRCODE = '55000';
    END IF;
    SELECT p.prosrc INTO v_src
      FROM pg_catalog.pg_proc p
     WHERE p.oid = pg_catalog.to_regprocedure('public.epigraph_edges_record_declaration()');
    IF v_src IS NULL OR pg_catalog.md5(v_src) NOT IN (
            '9e83ebc1663aa111669ee9a14656716b', '8310ef58797fcf7412743ba9aa61fb0b') THEN
        RAISE EXCEPTION '450-undo: epigraph_edges_record_declaration() is absent or its body is '
                        'neither 450''s nor 260''s; undo the later migration first; nothing was '
                        'changed' USING ERRCODE = '55000';
    END IF;
    -- 470's triggers rely on the guard this file drops.
    IF pg_catalog.to_regprocedure('public.epigraph_declared_edges_follow()') IS NOT NULL THEN
        RAISE EXCEPTION '450-undo: migration 470 is applied; run 470-undo.sql first; nothing was '
                        'changed' USING ERRCODE = '55000';
    END IF;
END $$;

DROP POLICY IF EXISTS edges_declared_by_a_writer ON public.edges;
DROP TRIGGER IF EXISTS edges_tenancy_declared_guard ON public.edges;
DROP FUNCTION IF EXISTS public.epigraph_edges_declared_guard();
DROP TRIGGER IF EXISTS edges_declaration_capture ON public.edges;
DROP FUNCTION IF EXISTS public.epigraph_edges_capture_declaration();

-- 260's body, verbatim. CREATE OR REPLACE keeps the owner and the ACL.
CREATE OR REPLACE FUNCTION public.epigraph_edges_record_declaration() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE sv character varying(16); tv character varying(16);
BEGIN
    IF TG_OP = 'UPDATE' THEN
        -- A re-point neither discards nor creates a declaration: the record
        -- is the one the INSERT made (NULL for a derived edge). A derived
        -- edge that 072's no-widening arm keeps narrow across a re-point onto
        -- public endpoints (e.g. a dedup re-point) is still derived, and a
        -- caller-bound value never survives.
        NEW.declared_owner_group_id := OLD.declared_owner_group_id;
        NEW.declared_co_owner_group_id := OLD.declared_co_owner_group_id;
        RETURN NEW;
    END IF;
    IF NEW.visibility = 'group' THEN
        SELECT n.v INTO sv FROM public.epigraph_node_tenancy(NEW.source_id, NEW.source_type) n;
        SELECT n.v INTO tv FROM public.epigraph_node_tenancy(NEW.target_id, NEW.target_type) n;
    END IF;
    IF NEW.visibility = 'group' AND sv = 'public' AND tv = 'public' THEN
        -- `edges_tenancy` kept a group tuple between two public endpoints:
        -- that is its no-widening arm, i.e. a declaration.
        NEW.declared_owner_group_id := NEW.owner_group_id;
        NEW.declared_co_owner_group_id := NEW.co_owner_group_id;
    ELSE
        NEW.declared_owner_group_id := NULL;
        NEW.declared_co_owner_group_id := NULL;
    END IF;
    RETURN NEW;
END $$;

COMMENT ON COLUMN public.edges.declared_owner_group_id IS
    'Migration 260: the owner of the edge''s DECLARED (''group'', owner, co-owner) tuple: '
    'an explicit group declaration that 072''s no-widening arm kept on an edge between two '
    'public endpoints. NULL when the edge''s tenancy is derived (the meet). Set only by '
    'epigraph_edges_record_declaration(); immutable to a non-privileged session '
    '(edges_owner_immutable). Read by the privatization re-meet, which keeps a declared '
    'edge within both its declaration and its endpoints'' meet where one tuple can say so, '
    'and within the meet always.';

DROP FUNCTION IF EXISTS public.epigraph_edge_tenancy_by_ids(uuid[]);
COMMIT;
