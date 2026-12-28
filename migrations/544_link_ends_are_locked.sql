-- 544_link_ends_are_locked.sql: a link's tenancy is decided on ends that cannot
-- change their audience until the link is committed, and a private link is not made
-- public by an application session.
--
-- ===================================================================
-- 1. THE LOCK ON THE ENDS
-- ===================================================================
--
-- `epigraph_edges_tenancy` stamps a link with the meet of its two ends. From here it
-- first locks them (`epigraph_lock_edge_ends`), and whatever changes the owner or the
-- visibility of a row that can be an end waits for that lock. So of a link and a
-- change of its end that run at once, the second always sees what the first did: a
-- link that comes second is stamped with the new audience, a change that comes second
-- finds the link and recomputes it.
--
-- WHICH LOCK. The link takes `FOR KEY SHARE` on the rows, the weakest row lock, and
-- the change `FOR UPDATE`, the only one that waits for it. Measured against the
-- alternatives on a test database:
--   * `FOR SHARE` on the ends deadlocks two writers of links to one claim as soon as
--     each then writes that claim's belief, which is what a link writer does;
--   * a shared advisory lock per end takes an entry of the lock table for every end:
--     thousands for one document;
--   * `FOR KEY SHARE` conflicts neither with another link's nor with an ordinary
--     update of the claim, and takes no entry of the lock table at all.
--
-- WHAT IS LOCKED. For each end the row `epigraph_node_tenancy` reads. For an evidence
-- end also the claim it belongs to, because the evidence follows that claim. The
-- claims first, in one statement and in id order (the order of 479, and of every act
-- on several claims), then the other rows. An end with no row, or of a type without a
-- tenancy, takes no lock.
--
-- THE OTHER SIDE. A BEFORE UPDATE trigger on each of those twelve tables takes the row
-- `FOR UPDATE` when, and only when, its owner or visibility changes (for an agent its
-- scope). It is the backstop: by then the UPDATE holds the row, and a link writer that
-- next writes the same row would be waited for while it waits. The acts on claims
-- therefore take the strong lock before anything else; 545 and the binaries see to
-- that.
-- A document's ingest can hold a paper for minutes. A session with no `lock_timeout`
-- of its own therefore waits 5 s here and then fails (55P03, which the callers report
-- as a conflict to retry). An author's record is waited for earlier, by 475's guard,
-- for as long as the session lets it, as before.
--
-- LOCK ORDER. A writer's advisory locks (link ends, then the link or its pair), then
-- this lock, then the claim rows it writes. Two transactions of several links can
-- never wait for each other here.
--
-- A re-point locks both ends the link has afterwards.
--
-- ===================================================================
-- 2. TWO REFUSALS
-- ===================================================================
--
--   TEN11 (42501)  an UPDATE by an application session that would make a private link
--                  public. The acts that publish claims open the links that may be read
--                  then; they run as the maintenance role and are not asked. 450's
--                  TEN08 says the same of a link that was declared private.
--   TEN12 (23514)  an INSERT of a link stated private, between two public ends, that
--                  names no owning group. The table's default is the world, so nothing
--                  recorded for whom it was meant.
--
-- ===================================================================
-- 3. DEPLOY AND UNDO
-- ===================================================================
--
-- With 545, in one run. No order against the binaries: an older one takes the weaker
-- lock before a privatization batch, and the trigger then upgrades it. No row is
-- changed. `CREATE TRIGGER` on thirteen tables waits at most 3 s for the transactions
-- that write them (`lock_timeout`; re-run on a timeout).
--
-- Undo: `docs/runbooks/544-undo.sql`, after `545-undo.sql` and before `482-undo.sql`.
--
-- GUARD: re-states 482's `epigraph_edges_tenancy` and refuses (55000) over any other
-- body.
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE v_edges text;
BEGIN
    SELECT md5(p.prosrc) INTO v_edges FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_edges_tenancy()');
    IF v_edges IS DISTINCT FROM '7026f184b9f9fe1be462d7cb96479d54' THEN
        RAISE EXCEPTION '544: epigraph_edges_tenancy (prosrc md5 %) is not the body this file '
                        'was written from (482''s); re-state the merged body in a later '
                        'migration instead. Nothing was changed', COALESCE(v_edges, '(absent)')
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===================================================================
-- A. THE LOCK ON THE ENDS OF A LINK
-- ===================================================================
CREATE FUNCTION public.epigraph_lock_edge_ends(
    p_source uuid, p_source_type text, p_target uuid, p_target_type text)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_claims uuid[] := ARRAY[]::uuid[];
    v_ids CONSTANT uuid[] := ARRAY[p_source, p_target];
    v_types CONSTANT text[] := ARRAY[p_source_type, p_target_type];
    v_id uuid;
BEGIN
    FOR i IN 1..2 LOOP
        IF v_types[i] = 'claim' THEN
            v_claims := v_claims || v_ids[i];
        ELSIF v_types[i] = 'evidence' THEN
            v_claims := v_claims
                || ARRAY(SELECT e.claim_id FROM public.evidence e WHERE e.id = v_ids[i]);
        END IF;
    END LOOP;
    IF v_claims <> ARRAY[]::uuid[] THEN
        PERFORM 1 FROM public.claims c
          WHERE c.id = ANY (v_claims) ORDER BY c.id FOR KEY SHARE;
    END IF;
    FOR i IN 1..2 LOOP
        v_id := v_ids[i];
        CASE v_types[i]
            WHEN 'evidence' THEN
                PERFORM 1 FROM public.evidence x WHERE x.id = v_id FOR KEY SHARE;
            WHEN 'agent' THEN
                PERFORM 1 FROM public.agents x WHERE x.id = v_id FOR KEY SHARE;
            WHEN 'paper' THEN
                PERFORM 1 FROM public.papers x WHERE x.id = v_id FOR KEY SHARE;
            WHEN 'workflow' THEN
                PERFORM 1 FROM public.workflows x WHERE x.id = v_id FOR KEY SHARE;
            WHEN 'frame' THEN
                PERFORM 1 FROM public.frames x WHERE x.id = v_id FOR KEY SHARE;
            WHEN 'context' THEN
                PERFORM 1 FROM public.contexts x WHERE x.id = v_id FOR KEY SHARE;
            WHEN 'perspective' THEN
                PERFORM 1 FROM public.perspectives x WHERE x.id = v_id FOR KEY SHARE;
            WHEN 'community' THEN
                PERFORM 1 FROM public.communities x WHERE x.id = v_id FOR KEY SHARE;
            WHEN 'experiment' THEN
                PERFORM 1 FROM public.experiments x WHERE x.id = v_id FOR KEY SHARE;
            WHEN 'experiment_result' THEN
                PERFORM 1 FROM public.experiment_results x WHERE x.id = v_id FOR KEY SHARE;
            WHEN 'analysis' THEN
                PERFORM 1 FROM public.analyses x WHERE x.id = v_id FOR KEY SHARE;
            ELSE
                NULL;
        END CASE;
    END LOOP;
END $$;
COMMENT ON FUNCTION public.epigraph_lock_edge_ends(uuid, text, uuid, text) IS
    'Migration 544: FOR KEY SHARE on the rows that decide a link''s tenancy: the claims in id '
    'order, then the others. epigraph_node_tenancy''s types, no more and no fewer.';

-- 482's body; delta = the lock before the first read, and TEN12.
CREATE OR REPLACE FUNCTION public.epigraph_edges_tenancy() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE sg uuid; sv varchar(16); tg uuid; tv varchar(16);
        dg uuid; dv varchar(16); dco uuid;
BEGIN
    -- 544: the ends keep their audience from here to the end of the transaction. A
    -- statement of its own, so the reads below see what it waited for.
    PERFORM public.epigraph_lock_edge_ends(NEW.source_id, NEW.source_type,
                                           NEW.target_id, NEW.target_type);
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
        IF TG_OP = 'INSERT' AND NEW.visibility = 'group' THEN
            RAISE EXCEPTION 'TEN12: epigraph tenancy: this link is stated private but names no '
                            'group it is private to, and both its ends are public; give '
                            'owner_group_id, or leave visibility out; nothing was changed'
                USING ERRCODE = '23514';
        END IF;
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

-- ===================================================================
-- B. A CHANGE OF AUDIENCE WAITS FOR THE LINKS BEING WRITTEN
-- ===================================================================
CREATE FUNCTION public.epigraph_audience_change_waits_for_links() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_was text := pg_catalog.current_setting('lock_timeout');
BEGIN
    IF v_was = '0' THEN
        PERFORM pg_catalog.set_config('lock_timeout', '5s', true);
    END IF;
    EXECUTE pg_catalog.format('SELECT 1 FROM %I.%I x WHERE x.id = $1 FOR UPDATE',
                              TG_TABLE_SCHEMA, TG_TABLE_NAME) USING OLD.id;
    IF v_was = '0' THEN
        PERFORM pg_catalog.set_config('lock_timeout', v_was, true);
    END IF;
    RETURN NEW;
END $$;
COMMENT ON FUNCTION public.epigraph_audience_change_waits_for_links() IS
    'Migration 544: the other side of epigraph_lock_edge_ends.';

-- Named to run last, on what the row's other triggers decided.
DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['claims', 'evidence', 'papers', 'workflows', 'frames', 'contexts',
                             'perspectives', 'communities', 'experiments', 'experiment_results',
                             'analyses'] LOOP
        EXECUTE pg_catalog.format(
            'CREATE TRIGGER zz_waits_for_links BEFORE UPDATE ON public.%I FOR EACH ROW '
            'WHEN ((OLD.owner_group_id, OLD.visibility) '
            'IS DISTINCT FROM (NEW.owner_group_id, NEW.visibility)) '
            'EXECUTE FUNCTION public.epigraph_audience_change_waits_for_links()',
            t);
    END LOOP;
END $$;
CREATE TRIGGER zz_waits_for_links
    BEFORE UPDATE ON public.agents
    FOR EACH ROW WHEN (OLD.scope_group_id IS DISTINCT FROM NEW.scope_group_id)
    EXECUTE FUNCTION public.epigraph_audience_change_waits_for_links();

-- ===================================================================
-- C. A PRIVATE LINK STAYS PRIVATE
-- ===================================================================
-- INVOKER: it asks who runs the statement. Inside an act that is the maintenance role.
CREATE FUNCTION public.epigraph_edges_no_widening() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT public.epigraph_session_is_privileged_writer() THEN
        RAISE EXCEPTION 'TEN11: epigraph tenancy: this link is private, and the update would make '
                        'it public; publish the claims it joins instead; nothing was changed'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END $$;
-- After `edges_tenancy` and 470's guard, which decide what the update stores.
CREATE TRIGGER edges_tenancy_no_widening
    BEFORE UPDATE ON public.edges
    FOR EACH ROW WHEN (OLD.visibility = 'group' AND NEW.visibility = 'public')
    EXECUTE FUNCTION public.epigraph_edges_no_widening();

-- ===================================================================
-- D. OWNERSHIP AND GRANTS
-- ===================================================================
DO $$
DECLARE f text;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        FOREACH f IN ARRAY ARRAY[
        'public.epigraph_lock_edge_ends(uuid, text, uuid, text)',
        'public.epigraph_audience_change_waits_for_links()',
        'public.epigraph_edges_no_widening()'] LOOP
            EXECUTE format('ALTER FUNCTION %s OWNER TO epigraph_maintenance', f);
        END LOOP;
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the new functions '
                     'stay owned by the migration runner.';
    END IF;
    FOREACH f IN ARRAY ARRAY[
        'public.epigraph_lock_edge_ends(uuid, text, uuid, text)',
        'public.epigraph_audience_change_waits_for_links()',
        'public.epigraph_edges_no_widening()'] LOOP
        EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', f);
    END LOOP;
END $$;
