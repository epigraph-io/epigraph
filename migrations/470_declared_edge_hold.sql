-- 470: a declared edge whose endpoints leave no room for its declared groups is
-- HELD until they do, and re-pointing one into that state is refused.
-- (no backlog item: the follow-up 450's LIMITS names)
--
-- ===================================================================
-- 1. THE RULE
-- ===================================================================
--
-- A row names at most two owning groups. When an edge's declaration (260, 450)
-- and its endpoints' own groups name more, `epigraph_edge_declared_meet` (284)
-- answers `unmet`, and until 470 its answer was the endpoints' tuple: a
-- declared group was dropped. 470 decides that case by what caused it:
--
--   * the edge is RE-POINTED (its source or target changes): REFUSED (`TEN09`,
--     23514). The caller chose the new end and can choose another. The refusal
--     is the table's, so every path that re-points an edge meets it.
--   * an ENDPOINT's own tenancy changes (narrow, share, publicize, seal,
--     re-own): never refused. The edge is HELD instead: its declaration stays
--     recorded, and its tuple becomes ('group', declared owner, co-owner the
--     reserved group 00000000-0000-0000-0000-00000000dead). A co-owned edge is
--     read by a member of BOTH groups (072), and that group is memberless by
--     design (062), so only a maintenance session (and an audited elevated
--     read, 126, which reads every row) reads a held edge, or an event about it
--     (450).
--   * the hold ENDS by itself, in the statement that makes room: the tuple is
--     then the one 284 gives for the endpoints as they are, which is the exact
--     declaration when both are public.
--
-- An edge nobody declared is untouched, in both directions. So is a role
-- projection edge (123, 319: the marker only a maintenance frame writes): its
-- writer moves its tuple and its declaration together (318), and it keeps
-- exactly 450's rule.
--
-- WHY A TUPLE AND NOT A NEW COLUMN. Every reader already applies the co-owner
-- rule (the row policies, the binary's edge predicate, 450's event filter), so
-- the hold needs no new predicate and no binary, and an older binary honours it.
--
-- ===================================================================
-- 2. HOW
-- ===================================================================
--
-- a. `epigraph_edges_declared_guard()` (450's, re-stated under an md5 guard),
--    the last trigger to decide an UPDATE's tuple, reads the endpoints itself.
--    It is one place for every writer: the SQL re-meets (413, 420, 406, 368,
--    396, 430), the privatization re-meet in the binary, the operator tools and
--    a plain UPDATE. The re-meets are NOT re-stated, and neither is
--    `epigraph_edge_declared_meet`: 396 passes it an UNDECLARED edge's tuple,
--    which must not be held.
--    Its reads are fresh (a VOLATILE body) and made under the edge's row lock,
--    so of two transactions each changing one endpoint the later one decides
--    from both.
--    The tuple is always the one the declaration and the endpoints give: a
--    group the UPDATE leaves out is put back, and a tuple naming a group that
--    is neither declared nor an endpoint's is REFUSED (`TEN10`, 23514). Such
--    an extra group would be recorded nowhere, so the next endpoint change
--    would drop it. To narrow an edge on purpose, set `co_owner_group_id` and
--    `declared_co_owner_group_id` to the group together, in one statement: it
--    then survives every endpoint change. A re-point may still carry the group of an end the
--    edge has just left; it is dropped. A write that leaves the row as it was
--    is skipped (NULL).
-- b. `edges_tenancy_declared_guard` is re-created to fire on a re-point too (a
--    held edge re-pointed onto ends that make room is restored, although the
--    UPDATE itself changes no tenancy column), and on any update of a held one.
-- c. NEW `epigraph_declared_edges_follow()`, one AFTER UPDATE row trigger on
--    each table `epigraph_node_tenancy` reads: it asks the guard to settle the
--    declared edges of a row whose tenancy changed, found by the endpoint
--    indexes. The re-meets do not write an edge whose endpoints became public
--    (they never widen), and four registries have none.
--    LOCKS: PER ENDPOINT ROW, that row and then its declared edges in id order.
--    Nothing waits for an endpoint's row while deciding an edge, so two
--    statements that change one endpoint each do not deadlock over an edge.
--    There is no order ACROSS endpoint rows: a statement that changes two
--    endpoints holds the first one's edges while it waits for the second one's,
--    and can deadlock (40P01) with a change of an endpoint they share.
--    PostgreSQL rolls one side back, which can be retried; the other settles
--    the edges, so none is left wider than its rule.
--    The privatization re-meet in the binary, which computes a tuple before it
--    writes it, locks the declared edges first, in id order too.
--
-- LIMITS
--   * No row is changed here. A declared edge 284 had already put on its
--     endpoints' tuple is settled at its next tenancy write. Measure:
--       SELECT count(*) FROM edges e
--        WHERE e.declared_owner_group_id IS NOT NULL
--          AND NOT e.properties @> '{"source":"role_assignments","projection":true}'
--          AND NOT (e.visibility = 'group'
--               AND e.declared_owner_group_id IN (e.owner_group_id, e.co_owner_group_id)
--               AND (e.declared_co_owner_group_id IS NULL OR
--                    e.declared_co_owner_group_id IN (e.owner_group_id, e.co_owner_group_id)));
--   * Nor is an edge narrowed before 470 by its tuple alone (an extra group no
--     column records): its next endpoint change drops the group. Measure before
--     applying, on a maintenance session:
--       SELECT e.id, e.relationship, x.g AS extra_group,
--              e.declared_owner_group_id, e.declared_co_owner_group_id
--         FROM edges e
--         CROSS JOIN LATERAL public.epigraph_node_tenancy(e.source_id, e.source_type) s
--         CROSS JOIN LATERAL public.epigraph_node_tenancy(e.target_id, e.target_type) t
--         CROSS JOIN LATERAL (VALUES (e.owner_group_id), (e.co_owner_group_id)) x(g)
--        WHERE e.visibility = 'group' AND e.declared_owner_group_id IS NOT NULL
--          AND NOT COALESCE(e.properties @>
--                           '{"source":"role_assignments","projection":true}', false)
--          AND x.g IS NOT NULL
--          AND x.g <> '00000000-0000-0000-0000-00000000dead'
--          AND x.g IS DISTINCT FROM e.declared_owner_group_id
--          AND x.g IS DISTINCT FROM e.declared_co_owner_group_id
--          AND NOT (s.v = 'group' AND x.g IS NOT DISTINCT FROM s.g)
--          AND NOT (t.v = 'group' AND x.g IS NOT DISTINCT FROM t.g);
--     Settle each row, one way or the other: record a narrowing that must stay
--     (`UPDATE edges SET declared_co_owner_group_id = <extra_group>`; the column
--     is NULL on such a row), or clear the group from the tuple (one an endpoint
--     had and has left, for example). A row left as it is makes an un-mark or a
--     `reown-reverse` of that edge refuse.
--   * Under REPEATABLE READ or SERIALIZABLE the guard reads the endpoints from
--     the transaction's snapshot, so an endpoint change committed after it is
--     not seen, and a held edge the guard leaves as it was raises no
--     serialization failure. The rule is READ COMMITTED's, the level every
--     product path runs at. Change an endpoint's tenancy at that level.
--   * A held edge is invisible to its declarer too, who may write the same edge
--     again.
--   * An edge written or re-pointed while its new endpoint's tenancy is being
--     changed by an uncommitted transaction is decided from the committed one,
--     as every edge write is. The endpoint's next change settles it.
--
-- DEPLOY ORDER: none against the binaries. After 450.
-- UNDO: `docs/runbooks/470-undo.sql`, before 450's.
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE r record; v_src text;
BEGIN
    FOR r IN SELECT * FROM (VALUES
        ('public.epigraph_edges_declared_guard()',
         ARRAY['2d0e2952661e087ab42eea7654ebcdfe', '68623b3ddf863b32a68940e66b7409b3']),
        ('public.epigraph_edge_declared_meet(uuid, uuid, character varying, uuid, uuid)',
         ARRAY['896adc06993258dc5ced92c77bf46196'])) AS x(sig, md5s)
    LOOP
        SELECT p.prosrc INTO v_src
          FROM pg_catalog.pg_proc p
         WHERE p.oid = pg_catalog.to_regprocedure(r.sig);
        IF v_src IS NULL OR pg_catalog.md5(v_src) <> ALL (r.md5s) THEN
            RAISE EXCEPTION '470: % is absent or its body is not the one this migration was '
                            'written over; nothing was changed', r.sig
                USING ERRCODE = '55000';
        END IF;
    END LOOP;
END $$;

-- ===================================================================
-- A. THE GUARD: REFUSE A RE-POINT, HOLD FOR AN ENDPOINT
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_edges_declared_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    -- The reserved memberless group (062) that marks a hold.
    c_nobody CONSTANT uuid := '00000000-0000-0000-0000-00000000dead';
    v_repointed CONSTANT boolean :=
        (OLD.source_id, OLD.source_type, OLD.target_id, OLD.target_type)
        IS DISTINCT FROM (NEW.source_id, NEW.source_type, NEW.target_id, NEW.target_type);
    v_held CONSTANT boolean :=
        OLD.declared_owner_group_id IS NOT NULL
        AND OLD.co_owner_group_id IS NOT DISTINCT FROM c_nobody;
    v_ruled CONSTANT boolean := NEW.visibility = 'group'
        AND NOT COALESCE(NEW.properties
                         @> '{"source": "role_assignments", "projection": true}'::jsonb, false);
    s record;
    t record;
    w record;
    d record;
    v_known uuid[];
    v_extra boolean := false;
BEGIN
    IF v_ruled THEN
        -- What the declaration and the endpoints, as they are NOW, give.
        -- Three statements, not one join: each function is estimated at 1000
        -- rows, and the product makes the planner compile every call (JIT).
        SELECT x.v, x.g INTO s
          FROM public.epigraph_node_tenancy(NEW.source_id, NEW.source_type) x;
        SELECT x.v, x.g INTO t
          FROM public.epigraph_node_tenancy(NEW.target_id, NEW.target_type) x;
        SELECT x.g, x.co, x.unmet INTO w
          FROM public.epigraph_edge_declared_meet(
                NEW.declared_owner_group_id, NEW.declared_co_owner_group_id,
                (CASE WHEN s.v = 'public' AND t.v = 'public' THEN 'public'
                      ELSE 'group' END)::character varying,
                CASE WHEN s.v = 'public' THEN t.g ELSE s.g END,
                CASE WHEN s.v = 'group' AND t.v = 'group' AND s.g <> t.g THEN t.g END) x;
        IF w.unmet AND v_repointed AND NOT v_held THEN
            RAISE EXCEPTION 'TEN09: epigraph tenancy: this edge is declared private to a group '
                            'that its new endpoints'' own groups leave no room for: an edge names '
                            'at most two owning groups; nothing was changed'
                USING ERRCODE = '23514';
        END IF;
        -- A group of the tuple that nothing records.
        v_known := ARRAY[c_nobody, NEW.declared_owner_group_id, NEW.declared_co_owner_group_id,
                         CASE WHEN s.v = 'group' THEN s.g END,
                         CASE WHEN t.v = 'group' THEN t.g END];
        v_extra := (NEW.owner_group_id = ANY (v_known)) IS NOT TRUE
                   OR (NEW.co_owner_group_id IS NOT NULL
                       AND (NEW.co_owner_group_id = ANY (v_known)) IS NOT TRUE);
        IF v_extra AND v_repointed THEN
            -- Between public ends `edges_tenancy` keeps the tuple the edge had,
            -- with the group of an end it has just left.
            SELECT x.v, x.g INTO s
              FROM public.epigraph_node_tenancy(OLD.source_id, OLD.source_type) x;
            SELECT x.v, x.g INTO t
              FROM public.epigraph_node_tenancy(OLD.target_id, OLD.target_type) x;
            v_known := v_known || CASE WHEN s.v = 'group' THEN s.g END
                               || CASE WHEN t.v = 'group' THEN t.g END;
            v_extra := (NEW.owner_group_id = ANY (v_known)) IS NOT TRUE
                       OR (NEW.co_owner_group_id IS NOT NULL
                           AND (NEW.co_owner_group_id = ANY (v_known)) IS NOT TRUE);
        END IF;
        -- A write that names the reserved group asks for this too (section B).
        IF NOT v_extra
           AND (w.unmet OR v_held OR NEW.co_owner_group_id IS NOT DISTINCT FROM c_nobody) THEN
            -- 072's shape: the hold's two owners differ, for no edge is
            -- declared to the reserved group as its owner (062).
            NEW.owner_group_id := CASE WHEN w.unmet THEN NEW.declared_owner_group_id ELSE w.g END;
            NEW.co_owner_group_id := CASE WHEN w.unmet THEN c_nobody ELSE w.co END;
            IF NEW IS NOT DISTINCT FROM OLD THEN
                RETURN NULL;
            END IF;
            RETURN NEW;
        END IF;
    END IF;

    -- 450's rule, for an update that changes the tenancy.
    IF (OLD.visibility, OLD.owner_group_id, OLD.co_owner_group_id,
        OLD.declared_owner_group_id, OLD.declared_co_owner_group_id)
       IS NOT DISTINCT FROM
       (NEW.visibility, NEW.owner_group_id, NEW.co_owner_group_id,
        NEW.declared_owner_group_id, NEW.declared_co_owner_group_id) THEN
        -- Between public ends a re-point leaves the tuple as it was: the group
        -- of the end it left goes. One that nothing explains is kept.
        IF v_ruled AND v_repointed AND NOT v_extra THEN
            NEW.owner_group_id := w.g;
            NEW.co_owner_group_id := w.co;
        END IF;
        RETURN NEW;
    END IF;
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
        -- Within the declaration.
        IF v_extra THEN
            RAISE EXCEPTION 'TEN10: epigraph tenancy: the update names a group that is neither '
                            'declared for this edge nor the group of one of its endpoints; to '
                            'narrow the edge, set co_owner_group_id and declared_co_owner_group_id '
                            'to that group together, in one statement; nothing was changed'
                USING ERRCODE = '23514';
        END IF;
        -- The endpoints' own groups are kept, and one of a former end is not.
        IF v_ruled THEN
            IF ((w.g = NEW.owner_group_id AND w.co IS NOT DISTINCT FROM NEW.co_owner_group_id)
                OR (w.g = NEW.co_owner_group_id AND w.co = NEW.owner_group_id)) IS NOT TRUE THEN
                NEW.owner_group_id := w.g;
                NEW.co_owner_group_id := w.co;
            END IF;
        END IF;
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'TEN08: epigraph tenancy: this edge was declared private, and the update '
                    'would make it readable beyond that declaration; to narrow a declared edge, '
                    'set co_owner_group_id and declared_co_owner_group_id together, in one '
                    'statement; nothing was changed'
        USING ERRCODE = '42501';
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_edges_declared_guard() FROM PUBLIC;

DROP TRIGGER IF EXISTS edges_tenancy_declared_guard ON public.edges;
CREATE TRIGGER edges_tenancy_declared_guard
    BEFORE UPDATE ON public.edges
    FOR EACH ROW
    WHEN (NEW.declared_owner_group_id IS NOT NULL
          AND (NEW.co_owner_group_id = '00000000-0000-0000-0000-00000000dead'::uuid
               OR (OLD.visibility, OLD.owner_group_id, OLD.co_owner_group_id,
                   OLD.declared_owner_group_id, OLD.declared_co_owner_group_id,
                   OLD.source_id, OLD.source_type, OLD.target_id, OLD.target_type)
                  IS DISTINCT FROM
                  (NEW.visibility, NEW.owner_group_id, NEW.co_owner_group_id,
                   NEW.declared_owner_group_id, NEW.declared_co_owner_group_id,
                   NEW.source_id, NEW.source_type, NEW.target_id, NEW.target_type)))
    EXECUTE FUNCTION public.epigraph_edges_declared_guard();

-- ===================================================================
-- B. A DECLARED EDGE FOLLOWS ITS ENDPOINTS
-- ===================================================================
-- Asks for the hold on every declared edge of the changed row. The guard
-- answers with what the declaration and both endpoints allow, read after the
-- edge's lock is taken, whatever state another transaction left the edge in.
-- TG_ARGV[0] is the endpoint type.
-- One edge at a time: an edge whose other endpoint no longer exists refuses
-- every UPDATE (`edges_validate_refs`, 23503). It keeps its tuple, and refuses
-- neither the endpoint's change nor the other edges.
CREATE OR REPLACE FUNCTION public.epigraph_declared_edges_follow() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_edge uuid;
BEGIN
    FOR v_edge IN
        SELECT x.id FROM public.edges x
         WHERE ((x.source_id = NEW.id AND x.source_type = TG_ARGV[0])
             OR (x.target_id = NEW.id AND x.target_type = TG_ARGV[0]))
           AND x.declared_owner_group_id IS NOT NULL
         ORDER BY x.id
    LOOP
        BEGIN
            UPDATE public.edges e
               SET owner_group_id = e.declared_owner_group_id,
                   co_owner_group_id = '00000000-0000-0000-0000-00000000dead'::uuid
             WHERE e.id = v_edge
               AND e.visibility = 'group'
               AND e.declared_owner_group_id IS NOT NULL
               AND NOT COALESCE(e.properties
                                @> '{"source": "role_assignments", "projection": true}'::jsonb,
                                false);
        EXCEPTION WHEN foreign_key_violation THEN
            NULL;
        END;
    END LOOP;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_declared_edges_follow() FROM PUBLIC;
COMMENT ON FUNCTION public.epigraph_declared_edges_follow() IS
    'Migration 470: settles the declared edges of an endpoint row whose tenancy changed (the edges '
    'guard computes the tuple). Trigger body of <table>_declared_edges_follow; TG_ARGV[0] is the '
    'endpoint type.';

DO $$
DECLARE r record;
BEGIN
    FOR r IN SELECT * FROM (VALUES
        ('claims', 'claim'), ('evidence', 'evidence'), ('workflows', 'workflow'),
        ('papers', 'paper'), ('frames', 'frame'), ('contexts', 'context'),
        ('perspectives', 'perspective'), ('communities', 'community'),
        ('experiments', 'experiment'), ('experiment_results', 'experiment_result')) AS x(tbl, ty)
    LOOP
        EXECUTE pg_catalog.format('DROP TRIGGER IF EXISTS %I ON public.%I',
                                  r.tbl || '_declared_edges_follow', r.tbl);
        EXECUTE pg_catalog.format(
            'CREATE TRIGGER %I AFTER UPDATE OF owner_group_id, visibility ON public.%I '
            'FOR EACH ROW WHEN ((OLD.owner_group_id, OLD.visibility) '
            'IS DISTINCT FROM (NEW.owner_group_id, NEW.visibility)) '
            'EXECUTE FUNCTION public.epigraph_declared_edges_follow(%L)',
            r.tbl || '_declared_edges_follow', r.tbl, r.ty);
    END LOOP;
END $$;
-- 405: an author node's group is `agents.scope_group_id`.
DROP TRIGGER IF EXISTS agents_declared_edges_follow ON public.agents;
CREATE TRIGGER agents_declared_edges_follow
    AFTER UPDATE OF scope_group_id ON public.agents
    FOR EACH ROW WHEN (OLD.scope_group_id IS DISTINCT FROM NEW.scope_group_id)
    EXECUTE FUNCTION public.epigraph_declared_edges_follow('agent');

COMMENT ON COLUMN public.edges.declared_owner_group_id IS
    'Migrations 260, 450 and 470: the owner of the tuple the edge''s INSERT DECLARED, when it '
    'bound an explicit private one, whatever the scope of its endpoints (260 recorded it only '
    'between two public ones, and an older row says nothing). NULL when the edge''s tenancy is '
    'derived (the meet). Set only by the edges triggers; immutable to a non-privileged session '
    '(edges_owner_immutable). edges_tenancy_declared_guard keeps a declared edge within its '
    'declaration: it refuses an UPDATE that would widen it, one that names a group recorded '
    'nowhere, or a re-point that leaves no room for it, and holds it (co-owner the reserved memberless group) while its endpoints'' own groups '
    'leave none.';

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_edges_declared_guard() OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_declared_edges_follow() OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 470 functions stay '
                     'owned by the migration runner.';
    END IF;
END $$;
