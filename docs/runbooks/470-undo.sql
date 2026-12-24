-- ===================================================================
-- 470-undo.sql: take migration 470 (a declared edge its endpoints leave no
-- room for is held; a re-point into that state is refused) back out, in ONE
-- transaction, on the migration (superuser) DSN. No order against the binaries.
--
-- WHAT IT DOES:
--   * drops 470's eleven `<table>_declared_edges_follow` triggers and their
--     function; refused (55000) while 472's trigger on `analyses` calls it;
--   * puts 450's `epigraph_edges_declared_guard()` body and trigger back (TEN09
--     and TEN10 go); refused (55000) over any body but 470's or 450's own;
--   * puts 450's comment on `edges.declared_owner_group_id` back.
--
-- WHAT COMES BACK: 284's `unmet` rule. A declared edge whose endpoints leave no
-- room for its groups takes its endpoints' tuple. And an UPDATE may again narrow
-- one by its tuple alone.
--
-- WHAT IT LEAVES: every `edges` row. An edge held now STAYS held (readable by
-- maintenance only) until a re-meet writes it; the NOTICE counts them. 470's
-- `_sqlx_migrations` row. Re-introducing any of it is a NEW migration, never a
-- re-run of 470. Run this AFTER `475-undo.sql` and `472-undo.sql` where those are
-- applied (it REFUSES while either stands), and BEFORE `450-undo.sql`,
-- `426-undo.sql` and `405-undo.sql`. Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
BEGIN
    IF to_regprocedure('public.epigraph_agents_narrowing_guard()') IS NOT NULL THEN
        RAISE EXCEPTION '470-undo: migration 475 is in place. Run 475-undo.sql first; nothing '
                        'was changed'
              USING ERRCODE = '55000';
    END IF;
END $$;

DO $$
DECLARE v_src text;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_trigger
                WHERE tgname = 'analyses_declared_edges_follow'
                  AND tgrelid = 'public.analyses'::regclass) THEN
        RAISE EXCEPTION '470-undo: migration 472 is in place, and its trigger on analyses calls '
                        'the function this file drops. Run 472-undo.sql first; nothing was changed'
              USING ERRCODE = '55000';
    END IF;
    SELECT p.prosrc INTO v_src
      FROM pg_catalog.pg_proc p
     WHERE p.oid = pg_catalog.to_regprocedure('public.epigraph_edges_declared_guard()');
    IF v_src IS NULL OR pg_catalog.md5(v_src) NOT IN (
            '68623b3ddf863b32a68940e66b7409b3', '2d0e2952661e087ab42eea7654ebcdfe') THEN
        RAISE EXCEPTION '470-undo: epigraph_edges_declared_guard() is absent or its body is '
                        'neither 470''s nor 450''s; undo the later migration first; nothing was '
                        'changed' USING ERRCODE = '55000';
    END IF;
END $$;

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['claims', 'evidence', 'workflows', 'papers', 'frames', 'contexts',
                             'perspectives', 'communities', 'experiments', 'experiment_results',
                             'agents'] LOOP
        EXECUTE pg_catalog.format('DROP TRIGGER IF EXISTS %I ON public.%I',
                                  t || '_declared_edges_follow', t);
    END LOOP;
END $$;
DROP FUNCTION IF EXISTS public.epigraph_declared_edges_follow();

-- 450's body and trigger, verbatim. CREATE OR REPLACE keeps the owner and the ACL.
CREATE OR REPLACE FUNCTION public.epigraph_edges_declared_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE d record;
BEGIN
    SELECT m.g, m.co INTO d
      FROM public.epigraph_edge_declared_meet(NEW.declared_owner_group_id,
                                              NEW.declared_co_owner_group_id,
                                              NEW.visibility, NEW.owner_group_id,
                                              NEW.co_owner_group_id) m;
    -- The two owners are compared as a set: a co-owned edge is read by the
    -- members of both, whichever is named first.
    IF NEW.visibility = 'group'
       AND ((d.g = NEW.owner_group_id AND d.co IS NOT DISTINCT FROM NEW.co_owner_group_id)
            OR (d.g = NEW.co_owner_group_id AND d.co = NEW.owner_group_id)) THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'TEN08: epigraph tenancy: this edge was declared private, and the update '
                    'would make it readable beyond that declaration; nothing was changed'
        USING ERRCODE = '42501';
END $$;

DROP TRIGGER IF EXISTS edges_tenancy_declared_guard ON public.edges;
CREATE TRIGGER edges_tenancy_declared_guard
    BEFORE UPDATE ON public.edges
    FOR EACH ROW
    WHEN (NEW.declared_owner_group_id IS NOT NULL
          AND (OLD.visibility, OLD.owner_group_id, OLD.co_owner_group_id,
               OLD.declared_owner_group_id, OLD.declared_co_owner_group_id)
              IS DISTINCT FROM
              (NEW.visibility, NEW.owner_group_id, NEW.co_owner_group_id,
               NEW.declared_owner_group_id, NEW.declared_co_owner_group_id))
    EXECUTE FUNCTION public.epigraph_edges_declared_guard();

COMMENT ON COLUMN public.edges.declared_owner_group_id IS
    'Migrations 260 and 450: the owner of the tuple the edge''s INSERT DECLARED, when it bound '
    'an explicit private one, whatever the scope of its endpoints (260 recorded it only between '
    'two public ones, and an older row says nothing). NULL when the edge''s tenancy is derived '
    '(the meet). Set only by the edges triggers; immutable to a non-privileged session '
    '(edges_owner_immutable). Every re-meet keeps a declared edge within its declaration where '
    'one owner and one co-owner can say so, and edges_tenancy_declared_guard refuses an UPDATE '
    'that would widen it.';

DO $$
BEGIN
    RAISE NOTICE '470-undo: % edge(s) stay held', (
        SELECT pg_catalog.count(*) FROM public.edges e
         WHERE e.declared_owner_group_id IS NOT NULL
           AND e.co_owner_group_id = '00000000-0000-0000-0000-00000000dead'::uuid);
END $$;
COMMIT;
