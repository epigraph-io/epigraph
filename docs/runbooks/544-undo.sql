-- Undo migration 544 (link_ends_are_locked): restore 482's `epigraph_edges_tenancy()`
-- byte for byte and the row lock of 237's `epigraph_workflow_lock_readable` and
-- `epigraph_workflow_record_outcome`, and drop the triggers and the three functions
-- 544 added.
--
-- ORDER: AFTER 545-undo.sql (this refuses while 545's lock functions stand), BEFORE
-- 482-undo.sql, which refuses 544's body, and 237-undo.sql. None against the binaries.
--
-- RUN IT WITH THE SERVERS STOPPED. It takes a lock on every table that had one of 544's
-- triggers, in one transaction. Beside requests it can wait longer than the 3 s below, or
-- it or a request can be ended as a deadlock's victim (40P01). A run that is ended changes
-- nothing: run it again.
--
-- WHAT IT LEAVES: every row, and 544's `_sqlx_migrations` row (re-introducing the rule
-- is a NEW migration). From here a link written while the audience of one of its ends
-- changes can keep the audience it had before; `epigraph-tenancy-backfill verify`
-- counts such links.
--
-- Run on the migration (superuser) DSN. One transaction, idempotent. PRECONDITION: the
-- live bodies are 544's or the ones it edited, else it refuses (55000) and changes
-- nothing.
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE v_edges text;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_proc p
                WHERE p.pronamespace = 'public'::regnamespace
                  AND p.proname = 'epigraph_lock_claims_for_audience_change') THEN
        RAISE EXCEPTION '544-undo: run 545-undo.sql first; nothing was changed'
            USING ERRCODE = '55000';
    END IF;
    SELECT md5(p.prosrc) INTO v_edges FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_edges_tenancy()');
    IF v_edges IS NULL OR v_edges NOT IN ('8d6e3c62a545bef8c91a73ba54ed48b4', '7026f184b9f9fe1be462d7cb96479d54') THEN
        RAISE EXCEPTION '544-undo: epigraph_edges_tenancy (prosrc md5 %) is neither 544''s body '
                        'nor 482''s: a later migration re-stated it. Undo that one first; '
                        'nothing was changed', COALESCE(v_edges, '(absent)')
            USING ERRCODE = '55000';
    END IF;
END $$;

DO $do$
DECLARE
    r record;
    v_md5 text;
BEGIN
    FOR r IN SELECT * FROM (VALUES
        ('public.epigraph_workflow_lock_readable(uuid)',
         '8bcb714cdc158cf2a7103fe24be57947', '415e6b8e6452faa072144f2f7cba64fb'),
        ('public.epigraph_workflow_record_outcome(uuid, boolean, double precision)',
         '66269c7bd39485eec7575dea31f7536d', '36c3a3aaccebd979f64d5d24d75526c9')) x(fn, was, becomes)
    LOOP
        SELECT md5(p.prosrc) INTO v_md5 FROM pg_catalog.pg_proc p
         WHERE p.oid = to_regprocedure(r.fn);
        IF v_md5 IS NOT DISTINCT FROM r.becomes THEN
            CONTINUE;
        ELSIF v_md5 IS DISTINCT FROM r.was THEN
            RAISE EXCEPTION '544-undo: % (prosrc md5 %) is neither 544''s body nor 237''s: a later '
                            'migration re-stated it. Undo that one first; nothing was changed',
                r.fn, COALESCE(v_md5, '(absent)')
                USING ERRCODE = '55000';
        END IF;
        EXECUTE replace(pg_catalog.pg_get_functiondef(to_regprocedure(r.fn)),
                        'FOR NO KEY UPDATE OF w;', 'FOR UPDATE OF w;');
        IF (SELECT md5(p.prosrc) FROM pg_catalog.pg_proc p
             WHERE p.oid = to_regprocedure(r.fn)) IS DISTINCT FROM r.becomes THEN
            RAISE EXCEPTION '544-undo: the restored % is not the expected one; nothing was changed',
                r.fn USING ERRCODE = '55000';
        END IF;
    END LOOP;
END $do$;

-- 482's body.
CREATE OR REPLACE FUNCTION public.epigraph_edges_tenancy() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE sg uuid; sv varchar(16); tg uuid; tv varchar(16);
        dg uuid; dv varchar(16); dco uuid;
BEGIN
    SELECT g, v INTO sg, sv FROM public.epigraph_node_tenancy(NEW.source_id, NEW.source_type);
    SELECT g, v INTO tg, tv FROM public.epigraph_node_tenancy(NEW.target_id, NEW.target_type);

    -- 120: the author record, from the SESSION, never from the caller.
    IF TG_OP = 'INSERT' THEN
        NEW.writer_group_id := CASE WHEN public.epigraph_principal_id() IS NOT NULL
                                    THEN public.epigraph_writer_group() END;
    END IF;

    -- No-widening. Explicitly declared private, endpoints both public: the meet
    -- would WIDEN it. Keep the declaration, co-ownership included.
    IF NEW.visibility = 'group'
       AND NEW.owner_group_id <> '00000000-0000-0000-0000-000000000000'::uuid
       AND NOT (sv = 'group' OR tv = 'group') THEN
        RETURN NEW;
    END IF;

    IF sv = 'public' AND tv = 'public' THEN
        NEW.visibility := 'public';
        NEW.co_owner_group_id := NULL;
        IF TG_OP = 'UPDATE' AND OLD.visibility = 'public' THEN
            -- (u) a re-point keeps the owner it had.
            NEW.owner_group_id := OLD.owner_group_id;
        ELSIF public.epigraph_edge_source_owned(NEW.source_type, NEW.target_type) THEN
            -- (w) 413: an edge with a workflow end is owned by the owning group
            -- of its SOURCE end (operator ruling 2026-12-06, option 1); the
            -- world when that end has no real group (world or seed).
            NEW.owner_group_id := COALESCE(
                NULLIF(NULLIF(sg, '00000000-0000-0000-0000-000000000000'::uuid),
                       '00000000-0000-0000-0000-00000000dead'::uuid),
                '00000000-0000-0000-0000-000000000000'::uuid);
        ELSIF public.epigraph_edge_claim_source_owner(NEW.source_type, NEW.target_type, sg)
              IS NOT NULL THEN
            -- (c) 482: a claim -> claim edge is owned by the owning group of its
            -- SOURCE claim (ruling 88a74b48, option b). A source the world or the
            -- seed group owns has no team: arm (i) decides.
            NEW.owner_group_id := public.epigraph_edge_claim_source_owner(
                NEW.source_type, NEW.target_type, sg);
        ELSIF public.epigraph_edge_writer_scope(NEW.source_type, NEW.target_type) THEN
            -- (i) D8: the writer owns it; world when there is no writer.
            NEW.owner_group_id := COALESCE(NEW.writer_group_id,
                                           '00000000-0000-0000-0000-000000000000'::uuid);
        ELSE
            -- A structural edge (an agent, paper, workflow ... endpoint): as before.
            NEW.owner_group_id := '00000000-0000-0000-0000-000000000000'::uuid;
        END IF;
    ELSIF sv = 'public' THEN
        NEW.owner_group_id := tg; NEW.visibility := 'group';
        NEW.co_owner_group_id := NULL;
    ELSIF tv = 'public' THEN
        NEW.owner_group_id := sg; NEW.visibility := 'group';
        NEW.co_owner_group_id := NULL;
    ELSIF sg = tg THEN
        NEW.owner_group_id := sg; NEW.visibility := 'group';
        NEW.co_owner_group_id := NULL;
    ELSE
        -- Expressible now. The edge is owned by BOTH groups and, under the
        -- INTERSECTION read fragment, visible to neither group alone.
        NEW.owner_group_id := sg; NEW.visibility := 'group';
        NEW.co_owner_group_id := tg;
    END IF;

    -- 284: a re-point of a DECLARED edge only narrows it. The declaration is
    -- the row's RECORD (OLD; 260's trigger, which fires after this one, puts
    -- back any value the UPDATE bound), and the tuple is the meet just
    -- computed intersected with it, the privatization re-meet's rule
    -- (`epigraph_edge_declared_meet`). An INSERT has no record yet: 260's
    -- trigger records the declaration from the no-widening arm above.
    IF TG_OP = 'UPDATE' AND OLD.declared_owner_group_id IS NOT NULL THEN
        SELECT d.g, d.v, d.co INTO dg, dv, dco
          FROM public.epigraph_edge_declared_meet(OLD.declared_owner_group_id,
                                                  OLD.declared_co_owner_group_id,
                                                  NEW.visibility, NEW.owner_group_id,
                                                  NEW.co_owner_group_id) d;
        NEW.owner_group_id := dg;
        NEW.visibility := dv;
        NEW.co_owner_group_id := dco;
    END IF;
    RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS edges_tenancy_no_widening ON public.edges;
DROP TRIGGER IF EXISTS edges_ends_exist ON public.edges;
DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['claims', 'evidence', 'papers', 'workflows', 'frames', 'contexts',
                             'perspectives', 'communities', 'experiments', 'experiment_results',
                             'analyses', 'agents'] LOOP
        EXECUTE pg_catalog.format('DROP TRIGGER IF EXISTS zz_waits_for_links ON public.%I', t);
    END LOOP;
END $$;
DROP FUNCTION IF EXISTS public.epigraph_edges_no_widening();
DROP FUNCTION IF EXISTS public.epigraph_audience_change_waits_for_links();
DROP FUNCTION IF EXISTS public.epigraph_lock_edge_ends(uuid, text, uuid, text);
COMMIT;
