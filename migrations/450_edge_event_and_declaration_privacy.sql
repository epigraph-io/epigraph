-- 450: an edge event is shown only to a reader of its edge, and a private
-- declaration on an edge is always recorded and is not widened by its endpoint
-- or by a plain UPDATE (one re-meet shape is left open: see LIMITS)
-- (no backlog item: both gaps are described in PR #1408).
--
-- ===================================================================
-- 1. THE EVENT LOG (section A)
-- ===================================================================
--
-- `EventRepository::list_query` hides an event whose payload names a CLAIM the
-- viewer cannot read, through 086's `epigraph_claim_tenancy_by_ids`. It never
-- asked about an EDGE, so an `edge.*` event about a private edge with no claim
-- end was returned to every reader. NEW
-- `epigraph_edge_tenancy_by_ids(uuid[])` is 086's function for `edges`: the
-- tenancy label (id, visibility, owner, co-owner) of caller-named edge ids,
-- never content. The filter itself is in the binary, over this output, with
-- the viewer's own edge predicate (072: a co-owned edge is read by a member of
-- BOTH groups).
--
-- A definer because the event readers run on connections nothing stamps, and
-- `edges` is under FORCEd row security: read directly, a hidden edge and a
-- missing one are the same empty answer. EXECUTE is the application role's
-- only (REVOKEd from PUBLIC), and it is a STABLE sql body on
-- `pg_catalog, pg_temp`.
--
-- DEPLOY ORDER: migrate BEFORE rolling out a binary built with 450. Its event
-- list calls this function unconditionally and answers an error (42883), never
-- an unfiltered page, on a database without it.
--
-- ===================================================================
-- 2. THE DECLARATION (sections B to E)
-- ===================================================================
--
-- 260 records an edge's declared tenancy only when BOTH endpoints are public.
-- Declared private to G on an endpoint itself private to G, an edge was stored
-- ('group', G) with NO record, so the re-meets, which narrow only a DECLARED
-- edge (284), followed the endpoint: widening it made the edge public.
--
-- a. NEW `epigraph_edges_capture_declaration()` on `edges_declaration_capture`
--    (BEFORE INSERT, and by name before `edges_tenancy`, which overwrites the
--    caller's tuple with the endpoints' meet): the tuple the INSERT itself
--    bound, when it is ('group', a group other than the world), is put in the
--    two `declared_*` columns; otherwise they are cleared, WHATEVER the caller
--    bound in them. The predicate is the one `edges_tenancy`'s no-widening arm
--    already used for "explicitly declared private", so an INSERT that names
--    no tenancy (every production edge writer) records nothing, as before.
-- b. `epigraph_edges_record_declaration()` (260's, re-stated under an md5
--    guard; same trigger, same UPDATE arm). Its INSERT arm no longer asks
--    whether the endpoints are public: it keeps the captured declaration and
--    makes the stored tuple honour it beside the meet `edges_tenancy` computed:
--      * the tuple already names every declared group (both endpoints public,
--        or an endpoint of the same group): left exactly as it is;
--      * one declared group is missing beside a one-group meet: it is added as
--        the CO-OWNER. The endpoints' group stays the owner on purpose: 077's
--        write policy admits a row by its owner, so a writer of the declared
--        group alone still cannot attach an edge to an endpoint it may not
--        write;
--      * more than two groups would be needed: refused (`TEN07`, 23514). A row
--        names two owners, and storing fewer would show the edge to readers it
--        was declared private from.
--    `epigraph_edges_tenancy` (413) is NOT re-stated.
-- c. NEW `epigraph_edges_declared_guard()` on `edges_tenancy_declared_guard`
--    (BEFORE UPDATE, by name after the two above; only when the row carries a
--    declaration and its tuple or declaration changes): refused (`TEN08`,
--    42501) unless the new tuple is one `epigraph_edge_declared_meet` (284)
--    leaves alone, i.e. private, and naming the declared groups. It REFUSES
--    rather than corrects: putting a plain `visibility = 'public'` back on the
--    declaration would drop an endpoint's group and widen the row another way.
--    The declaration compared is the NEW row's, because a role projection's
--    re-bind (318) moves the tuple and the declaration together; who may
--    change a declaration at all is `edges_owner_immutable`'s (260). A
--    re-meet, a re-point and a narrowing all pass.
-- d. NEW restrictive INSERT policy `edges_declared_by_a_writer`: a declared
--    owner must be a group the writer can write (`epigraph_writable_groups()`,
--    077's write set). 077 asks that of the STORED owner alone, and the two
--    differ when an endpoint is private. INSERT only: no later write of an
--    application session changes a recorded declaration (260's trigger keeps
--    OLD's on a re-point, `edges_owner_immutable` refuses the rest, `TEN01`),
--    and the owner a re-meet stores is the declared one or an endpoint's.
--
-- An edge nobody declared has a NULL record, meets neither rule and follows
-- its endpoints exactly as before, in both directions.
--
-- LIMITS
--   * EXISTING ROWS ARE NOT REPAIRED. A row 260 stored without a record does
--     not say whether its tuple was declared or derived, and nothing else in
--     the database does. No backfill is made by guess: an edge declared on a
--     private endpoint before 450 still follows that endpoint. Declare it
--     again (retire it and write it anew) to protect it.
--   * An INSERT that copies a DERIVED private edge's tuple into a new row now
--     records it as a declaration: the database cannot tell the two apart.
--     The new row then stays private when its endpoint is widened (fail
--     closed). No production writer copies a tuple.
--   * STILL OPEN: 284's rule for a declared edge RE-MET between two groups it
--     was not declared to is unchanged, whether its endpoints were re-tenanted
--     or it was re-pointed. A row names two owners, the meet wins, the declared
--     group is no longer required to read the edge, and the edge is reported
--     `unmet`. (An INSERT of that shape is refused, above.)
--   * A privileged session may still move a declared edge onto two groups in
--     that same `unmet` shape, as the re-meets must; an application session
--     cannot change either owner column (`TEN01`).
--
-- UNDO: `docs/runbooks/450-undo.sql`, after every binary built with 450 is
-- rolled back.
SET LOCAL lock_timeout = '3s';

-- ===================================================================
-- A. THE TENANCY LABEL OF CALLER-NAMED EDGES
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_edge_tenancy_by_ids(p_ids uuid[])
RETURNS TABLE (id uuid, visibility text, owner_group_id uuid, co_owner_group_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER ROWS 1
SET search_path = pg_catalog, pg_temp AS $$
    SELECT e.id, e.visibility::text, e.owner_group_id, e.co_owner_group_id
      FROM public.edges e
     WHERE e.id = ANY(p_ids)
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_edge_tenancy_by_ids(uuid[]) FROM PUBLIC;

COMMENT ON FUNCTION public.epigraph_edge_tenancy_by_ids(uuid[]) IS
    'Migration 450: the tenancy label (id, visibility, owner_group_id, co_owner_group_id) of '
    'caller-named edge ids. Never content. Backs EventRepository::list_query and '
    'EdgeRepository::hidden_edge_ids, whose difference between "exists" and "readable" is '
    'uninformative when both arms are filtered by the same row policy (086''s reason). Owner '
    'must satisfy epigraph_definer_bypass().';

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_edge_tenancy_by_ids(uuid[]) '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; '
                     'epigraph_edge_tenancy_by_ids stays owned by the migration runner.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_edge_tenancy_by_ids(uuid[]) '
                'TO epigraph_app';
    END IF;
END $$;

-- ===================================================================
-- B. WHAT THE INSERT DECLARED
-- ===================================================================
-- 450 re-states 260's body and relies on 284's rule: refuse over any other.
DO $$
DECLARE r record; v_src text;
BEGIN
    FOR r IN SELECT * FROM (VALUES
        ('public.epigraph_edges_record_declaration()',
         ARRAY['8310ef58797fcf7412743ba9aa61fb0b', '9e83ebc1663aa111669ee9a14656716b']),
        ('public.epigraph_edge_declared_meet(uuid, uuid, character varying, uuid, uuid)',
         ARRAY['896adc06993258dc5ced92c77bf46196'])) AS x(sig, md5s)
    LOOP
        SELECT p.prosrc INTO v_src
          FROM pg_catalog.pg_proc p
         WHERE p.oid = pg_catalog.to_regprocedure(r.sig);
        IF v_src IS NULL OR pg_catalog.md5(v_src) <> ALL (r.md5s) THEN
            RAISE EXCEPTION '450: % is absent or its body is not the one this migration was '
                            'written over; nothing was changed', r.sig
                USING ERRCODE = '55000';
        END IF;
    END LOOP;
END $$;

-- Reads the row alone, so SECURITY INVOKER.
CREATE OR REPLACE FUNCTION public.epigraph_edges_capture_declaration() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NEW.visibility = 'group'
       AND NEW.owner_group_id <> '00000000-0000-0000-0000-000000000000'::uuid THEN
        NEW.declared_owner_group_id := NEW.owner_group_id;
        NEW.declared_co_owner_group_id := NEW.co_owner_group_id;
    ELSE
        -- Never the caller's: a declaration is made by the tuple alone.
        NEW.declared_owner_group_id := NULL;
        NEW.declared_co_owner_group_id := NULL;
    END IF;
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_edges_capture_declaration() FROM PUBLIC;

-- ===================================================================
-- C. THE RECORD, AND THE STORED TUPLE THAT HONOURS IT
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_edges_record_declaration() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE missing uuid[];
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
    -- 450: `edges_declaration_capture` holds what the INSERT declared, taken
    -- before `edges_tenancy` stamped the endpoints' meet.
    IF NEW.declared_owner_group_id IS NULL THEN
        RETURN NEW;
    END IF;
    -- `edges_tenancy` never makes a declared private row public (its
    -- no-widening arm), so the tuple here is a group one.
    SELECT pg_catalog.array_agg(DISTINCT u.g) INTO missing
      FROM pg_catalog.unnest(ARRAY[NEW.declared_owner_group_id,
                                   NEW.declared_co_owner_group_id]) AS u(g)
     WHERE u.g IS NOT NULL
       AND u.g <> NEW.owner_group_id
       AND u.g IS DISTINCT FROM NEW.co_owner_group_id;
    IF missing IS NULL THEN
        RETURN NEW;
    END IF;
    IF NEW.co_owner_group_id IS NOT NULL OR pg_catalog.cardinality(missing) > 1 THEN
        RAISE EXCEPTION 'TEN07: epigraph tenancy: this edge is declared private to a group its '
                        'endpoints'' own groups leave no room for: an edge names at most two '
                        'owning groups, and storing fewer would show it to readers it was '
                        'declared private from; nothing was written'
            USING ERRCODE = '23514';
    END IF;
    -- The endpoints' group stays the OWNER (077 admits a write by the owner).
    NEW.co_owner_group_id := missing[1];
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_edges_record_declaration() FROM PUBLIC;

DROP TRIGGER IF EXISTS edges_declaration_capture ON public.edges;
CREATE TRIGGER edges_declaration_capture
    BEFORE INSERT ON public.edges
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_edges_capture_declaration();

-- ===================================================================
-- D. A LATER UPDATE CANNOT WIDEN A DECLARED EDGE
-- ===================================================================
-- A definer because `epigraph_edge_declared_meet` is revoked from PUBLIC.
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
REVOKE EXECUTE ON FUNCTION public.epigraph_edges_declared_guard() FROM PUBLIC;

-- No column list: it would match the columns an UPDATE names, not those a
-- BEFORE trigger rewrites. The WHEN clause compares the row itself, so an
-- update that leaves the tenancy alone never calls the function.
DROP TRIGGER IF EXISTS edges_tenancy_declared_guard ON public.edges;
CREATE TRIGGER edges_tenancy_declared_guard
    BEFORE UPDATE ON public.edges
    FOR EACH ROW
    WHEN (NEW.declared_owner_group_id IS NOT NULL
-- ===================================================================
-- E. A DECLARED OWNER IS A GROUP THE WRITER CAN WRITE
-- ===================================================================
-- Checked after the BEFORE triggers, so on the captured declaration. The
-- co-owner is not asked about: naming a second group only narrows the edge
-- (077's rule for a stored co-owner, unchanged).
DROP POLICY IF EXISTS edges_declared_by_a_writer ON public.edges;
CREATE POLICY edges_declared_by_a_writer ON public.edges AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR declared_owner_group_id IS NULL
        OR declared_owner_group_id = ANY ((SELECT public.epigraph_writable_groups())::uuid[]));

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
DECLARE f text;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        FOREACH f IN ARRAY ARRAY[
            'public.epigraph_edges_capture_declaration()',
            'public.epigraph_edges_record_declaration()',
            'public.epigraph_edges_declared_guard()'] LOOP
            EXECUTE pg_catalog.format('ALTER FUNCTION %s OWNER TO epigraph_maintenance', f);
        END LOOP;
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 450 functions stay '
                     'owned by the migration runner.';
    END IF;
END $$;
