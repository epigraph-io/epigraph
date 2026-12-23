-- 460: a declared edge whose endpoints leave no room for its declared groups is
-- HELD until they do, and re-pointing one into that state is refused.
-- (no backlog item: the follow-up 450's LIMITS names)
--
-- ===================================================================
-- 1. THE RULE
-- ===================================================================
--
-- A row names at most two owning groups. When an edge's declaration (260, 450)
-- and its endpoints' own groups name more, `epigraph_edge_declared_meet` (284)
-- answers `unmet`, and until 460 its answer was the endpoints' tuple: a
-- declared group was dropped. 460 decides that case by what caused it:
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
--    Its reads are fresh (a VOLATILE body), and an UPDATE holds the edge's row
--    lock, so of two transactions each moving one end the second sees both.
--    A write that leaves a held row as it was is skipped (NULL), so repeating a
--    re-meet writes nothing.
-- b. `edges_tenancy_declared_guard` is re-created to fire on a re-point too: a
--    held edge re-pointed onto ends that make room is restored, although the
--    UPDATE itself changes no tenancy column.
-- c. NEW `epigraph_held_edges_follow()`, one AFTER UPDATE row trigger on each
--    table `epigraph_node_tenancy` reads. The re-meets do not write an edge
--    whose endpoints became public (they never widen), and four registries have
--    none, so without it a hold could outlive its cause. It touches HELD edges
--    of the changed row only, found by the endpoint indexes, and runs only when
--    the row's tenancy changed.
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
--   * A held edge is invisible to its declarer too, who may write the same edge
--     again.
--   * With one endpoint still private the hold ends on the declaration beside
--     that endpoint's group. The edge is then an ordinary declared one: it gets
--     its exact declaration back when an act that re-meets edges (publicize, a
--     privatization revert) opens that endpoint too. A bare UPDATE of the
--     endpoint leaves it narrower than declared, as before 460.
--
-- DEPLOY ORDER: none against the binaries. After 450.
-- UNDO: `docs/runbooks/460-undo.sql`, before 450's.
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE r record; v_src text;
BEGIN
    FOR r IN SELECT * FROM (VALUES
        ('public.epigraph_edges_declared_guard()',
         ARRAY['2d0e2952661e087ab42eea7654ebcdfe', '7993c12a5bb5fbf888cf8c68b04b4cc6']),
        ('public.epigraph_edge_declared_meet(uuid, uuid, character varying, uuid, uuid)',
         ARRAY['896adc06993258dc5ced92c77bf46196'])) AS x(sig, md5s)
    LOOP
        SELECT p.prosrc INTO v_src
          FROM pg_catalog.pg_proc p
         WHERE p.oid = pg_catalog.to_regprocedure(r.sig);
        IF v_src IS NULL OR pg_catalog.md5(v_src) <> ALL (r.md5s) THEN
            RAISE EXCEPTION '460: % is absent or its body is not the one this migration was '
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
    d record;
BEGIN
    IF NEW.visibility = 'group'
       AND NOT COALESCE(NEW.properties
                        @> '{"source": "role_assignments", "projection": true}'::jsonb, false) THEN
        -- What the declaration and the endpoints, as they are NOW, give.
        SELECT m.g, m.co, m.unmet INTO d
          FROM public.epigraph_node_tenancy(NEW.source_id, NEW.source_type) s
         CROSS JOIN public.epigraph_node_tenancy(NEW.target_id, NEW.target_type) t
         CROSS JOIN LATERAL public.epigraph_edge_declared_meet(
                NEW.declared_owner_group_id, NEW.declared_co_owner_group_id,
                (CASE WHEN s.v = 'public' AND t.v = 'public' THEN 'public'
                      ELSE 'group' END)::character varying,
                CASE WHEN s.v = 'public' THEN t.g ELSE s.g END,
                CASE WHEN s.v = 'group' AND t.v = 'group' AND s.g <> t.g THEN t.g END) m;
        IF d.unmet AND v_repointed AND NOT v_held THEN
            RAISE EXCEPTION 'TEN09: epigraph tenancy: this edge is declared private to a group '
                            'that its new endpoints'' own groups leave no room for: an edge names '
                            'at most two owning groups; nothing was changed'
                USING ERRCODE = '23514';
        END IF;
        IF d.unmet OR v_held THEN
            NEW.owner_group_id := CASE WHEN d.unmet THEN NEW.declared_owner_group_id ELSE d.g END;
            NEW.co_owner_group_id := CASE
                WHEN NOT d.unmet THEN d.co
                -- Never the declared owner itself (062 refuses that INSERT).
                ELSE c_nobody END;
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
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'TEN08: epigraph tenancy: this edge was declared private, and the update '
                    'would make it readable beyond that declaration; nothing was changed'
        USING ERRCODE = '42501';
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_edges_declared_guard() FROM PUBLIC;

DROP TRIGGER IF EXISTS edges_tenancy_declared_guard ON public.edges;
CREATE TRIGGER edges_tenancy_declared_guard
    BEFORE UPDATE ON public.edges
    FOR EACH ROW
    WHEN (NEW.declared_owner_group_id IS NOT NULL
          AND (OLD.visibility, OLD.owner_group_id, OLD.co_owner_group_id,
               OLD.declared_owner_group_id, OLD.declared_co_owner_group_id,
               OLD.source_id, OLD.source_type, OLD.target_id, OLD.target_type)
              IS DISTINCT FROM
              (NEW.visibility, NEW.owner_group_id, NEW.co_owner_group_id,
               NEW.declared_owner_group_id, NEW.declared_co_owner_group_id,
               NEW.source_id, NEW.source_type, NEW.target_id, NEW.target_type))
    EXECUTE FUNCTION public.epigraph_edges_declared_guard();

-- ===================================================================
-- B. A HOLD ENDS WITH ITS CAUSE
-- ===================================================================
-- Asks for the declaration; the guard answers with what the endpoints allow
-- (the hold again when they still do not). TG_ARGV[0] is the endpoint type.
-- One edge at a time: an edge whose other endpoint no longer exists refuses
-- every UPDATE (`edges_validate_refs`, 23503). It stays held, and refuses
-- neither the endpoint's change nor the other edges.
CREATE OR REPLACE FUNCTION public.epigraph_held_edges_follow() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_edge uuid;
BEGIN
    FOR v_edge IN
        SELECT x.id FROM public.edges x
         WHERE ((x.source_id = NEW.id AND x.source_type = TG_ARGV[0])
             OR (x.target_id = NEW.id AND x.target_type = TG_ARGV[0]))
           AND x.co_owner_group_id = '00000000-0000-0000-0000-00000000dead'::uuid
           AND x.declared_owner_group_id IS NOT NULL
           AND NOT COALESCE(x.properties
                            @> '{"source": "role_assignments", "projection": true}'::jsonb, false)
         ORDER BY x.id
    LOOP
        BEGIN
            UPDATE public.edges e
               SET owner_group_id = e.declared_owner_group_id,
                   co_owner_group_id = e.declared_co_owner_group_id
             WHERE e.id = v_edge;
        EXCEPTION WHEN foreign_key_violation THEN
            NULL;
        END;
    END LOOP;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_held_edges_follow() FROM PUBLIC;
COMMENT ON FUNCTION public.epigraph_held_edges_follow() IS
    'Migration 460: re-settles the HELD edges (co-owner the reserved memberless group) of an '
    'endpoint row whose tenancy changed. Trigger body of <table>_held_edges_follow; TG_ARGV[0] is '
    'the endpoint type.';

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
                                  r.tbl || '_held_edges_follow', r.tbl);
        EXECUTE pg_catalog.format(
            'CREATE TRIGGER %I AFTER UPDATE OF owner_group_id, visibility ON public.%I '
            'FOR EACH ROW WHEN ((OLD.owner_group_id, OLD.visibility) '
            'IS DISTINCT FROM (NEW.owner_group_id, NEW.visibility)) '
            'EXECUTE FUNCTION public.epigraph_held_edges_follow(%L)',
            r.tbl || '_held_edges_follow', r.tbl, r.ty);
    END LOOP;
END $$;
-- 405: an author node's group is `agents.scope_group_id`.
DROP TRIGGER IF EXISTS agents_held_edges_follow ON public.agents;
CREATE TRIGGER agents_held_edges_follow
    AFTER UPDATE OF scope_group_id ON public.agents
    FOR EACH ROW WHEN (OLD.scope_group_id IS DISTINCT FROM NEW.scope_group_id)
    EXECUTE FUNCTION public.epigraph_held_edges_follow('agent');

COMMENT ON COLUMN public.edges.declared_owner_group_id IS
    'Migrations 260, 450 and 460: the owner of the tuple the edge''s INSERT DECLARED, when it '
    'bound an explicit private one, whatever the scope of its endpoints (260 recorded it only '
    'between two public ones, and an older row says nothing). NULL when the edge''s tenancy is '
    'derived (the meet). Set only by the edges triggers; immutable to a non-privileged session '
    '(edges_owner_immutable). edges_tenancy_declared_guard keeps a declared edge within its '
    'declaration: it refuses an UPDATE that would widen it or a re-point that leaves no room for '
    'it, and holds it (co-owner the reserved memberless group) while its endpoints'' own groups '
    'leave none.';

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_edges_declared_guard() OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_held_edges_follow() OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 460 functions stay '
                     'owned by the migration runner.';
    END IF;
END $$;
