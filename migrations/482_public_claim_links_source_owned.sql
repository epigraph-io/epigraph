-- 482: a both-public claim -> claim edge is owned by the owning group of its
-- SOURCE claim (backlog 63018764; ruling 88a74b48, option b).
--
-- ===================================================================
-- 0. WHY
-- ===================================================================
--
-- 120 (D8) made an edge between two public claims its WRITER's. 413 moved an
-- edge with a workflow end to its source end's group: ownership belongs to the
-- owning team, not to the author. This file applies the same rule to a claim
-- -> claim edge: a link stated from a claim is part of what that claim's owner
-- says, so its owner's writers create, patch and retire it, whoever of them
-- wrote it.
--
-- ===================================================================
-- 1. WHAT THIS FILE CHANGES
-- ===================================================================
--
--   1. `epigraph_edge_claim_source_owner(src_type, tgt_type, source_group)`,
--      a new IMMUTABLE SQL function (SECURITY INVOKER, search path
--      `pg_catalog, pg_temp`, owned by `epigraph_maintenance`, EXECUTE revoked
--      from PUBLIC, as 413's predicate): the source's group for `claim` ->
--      `claim` when that group is a real one, NULL otherwise. The ONE place
--      the rule is stated.
--   2. 413's `epigraph_edges_tenancy`, re-stated with one new arm (c) between
--      413's arm (w) and 120's arm (i), and with the `pg_catalog, pg_temp`
--      search path 447 gave it.
--   3. `epigraph_edges_source_claim_guard()` on the BEFORE INSERT trigger
--      `edges_tenancy_source_claim_guard`: a session that does not write the
--      source claim's group is refused with a coded message (`LNK01`, 42501)
--      and nothing is written. It decides nothing of its own: it asks what
--      the two policies that admit an INSERT (077's `edges_tenancy`, and 392's
--      `edges_operator_team_insert` for an agent whose human operator writes
--      the team) ask a moment later, on the tuple the `edges_tenancy` trigger
--      just stamped (triggers of one timing fire by name), so a caller reads a
--      reason instead of a bare row-security error.
--   4. 455's `epigraph_publicize_claims`, re-stated with its two `wg` reads
--      taking the source claim's group first, so a publicize that re-meets
--      such an edge to both-public gives it to the same group. The
--      application's privatization re-meet
--      (`PrivatizationRepository::recompute_boundary_meet_conn`) reads it the
--      same way, in the same change.
--
-- `writer_group_id` stays the author record and is no longer read for these
-- edges, except in the case below.
--
-- A SOURCE CLAIM WITH NO TEAM. A source claim owned by the world group (or the
-- seed group) has no team that could own the link, and the ruling does not
-- speak of it. 120's rule stands there: the writer's group owns the link, so
-- everybody can still patch and retire a link of their own from such a claim.
--
-- Two-way relations: an edge is stored once, and its STORED source decides.
-- Nothing re-orders a pair.
--
-- ===================================================================
-- 2. WHAT IT DOES NOT CHANGE (stated)
-- ===================================================================
--
--   * Existing edges. No row is rewritten and there is NO BACKFILL. A re-point
--     of a public edge still keeps the owner it had (arm (u)).
--   * Evidence and challenges: an edge with an `evidence` or `synthesis` end
--     stays its writer's (120), and every other type pair keeps its rule.
--     `epigraph_narrow_claims` and the evidence edges of a publicize read only
--     such edges, so narrow is not re-stated.
--   * `epigraph_edge_source_owned` (413) and `epigraph_edge_writer_scope`
--     (120), so `epigraph-operator reown-workflow-edges` selects what it did.
--   * Visibility: the rule decides only WHO owns a both-public edge. A group
--     or co-owned meet and a declared edge (284, 450, 470) are untouched.
--   * A privileged (maintenance) session: it passes the guard as it passes the
--     policy, and the edge it writes is still the source claim's team's.
--
-- ===================================================================
-- 3. DEPLOY AND UNDO
-- ===================================================================
--
-- Order: migrate, then the binary. A binary built with 482 calls the new
-- function when it applies or reverts a privatization plan, and that act fails
-- without it (nothing is written). A binary built before 482 keeps working on
-- a 482 database, but answers `LNK01` with a generic error, and a document
-- ingest that links from another team's public claim fails as a whole instead
-- of leaving out that link and naming it.
--
-- Undo (roll the binary back first): `docs/runbooks/482-undo.sql`, before
-- `455-undo.sql` and `413-undo.sql`.
--
-- GUARD: re-state only over 413's trigger body and 455's publicize body (by
-- md5 of `prosrc`); anything else fails loudly (55000), nothing changed. A
-- later file that re-states either must start from this file's body.

SET LOCAL lock_timeout = '3s';

DO $$
DECLARE v_edges text; v_pub text;
BEGIN
    SELECT md5(p.prosrc) INTO v_edges FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_edges_tenancy()');
    SELECT md5(p.prosrc) INTO v_pub FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_publicize_claims(uuid[], text)');
    IF v_edges IS DISTINCT FROM 'aab630ac54ca790bd6609a088ba5e572'
       OR v_pub IS DISTINCT FROM 'e3a6c51fe83deecafe08e774fe401b8d' THEN
        RAISE EXCEPTION '482: epigraph_edges_tenancy (prosrc md5 %) or epigraph_publicize_claims '
                        '(prosrc md5 %) is not the body this file was written from (413''s, '
                        '455''s); re-state the merged bodies in a later migration instead',
                        COALESCE(v_edges, '(absent)'), COALESCE(v_pub, '(absent)')
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===================================================================
-- 1. THE RULE: epigraph_edge_claim_source_owner
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_edge_claim_source_owner(
    src_type text, tgt_type text, source_group uuid)
RETURNS uuid
LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog, pg_temp AS $$
    SELECT CASE WHEN src_type = 'claim' AND tgt_type = 'claim'
                THEN NULLIF(NULLIF(source_group, '00000000-0000-0000-0000-000000000000'::uuid),
                            '00000000-0000-0000-0000-00000000dead'::uuid) END
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_edge_claim_source_owner(text, text, uuid) FROM PUBLIC;

-- ===================================================================
-- 2. THE WRITE-TIME STAMP: 413's epigraph_edges_tenancy plus arm (c)
-- ===================================================================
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
REVOKE EXECUTE ON FUNCTION public.epigraph_edges_tenancy() FROM PUBLIC;

-- ===================================================================
-- 3. PUBLICIZE: 455's epigraph_publicize_claims, its `wg` reads by the rule
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_publicize_claims(p_claim_ids uuid[], p_reason text)
RETURNS TABLE (claim_id uuid, outcome text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_principal uuid := public.epigraph_principal_id();
    v_readable uuid[] := public.epigraph_session_groups();
    v_ids uuid[];
    v_cls_ids uuid[];
    v_cls_out text[];
    v_cls_own uuid[];
    v_todo uuid[];
    v_evidence uuid[];
    v_meet_edges uuid[];
    v_bad boolean;
    v_edges bigint := 0;
    v_ev_edges bigint := 0;
    v_scoped bigint := 0;
    v_divergence bigint := 0;
    v_pinned bigint := 0;
    v_owners uuid[];
    v_moved bigint := 0;
    v_person boolean;
    v_decl_held bigint := 0;
BEGIN
    IF v_principal IS NULL THEN
        RAISE EXCEPTION 'VIS01: publicize needs an authenticated principal; nothing was changed'
            USING ERRCODE = '42501';
    END IF;
    IF p_reason IS NULL OR length(btrim(p_reason)) = 0 THEN
        RAISE EXCEPTION 'VIS03: publicize needs a non-empty reason; nothing was changed'
            USING ERRCODE = '22023';
    END IF;
    SELECT array_agg(DISTINCT x) INTO v_ids FROM unnest(p_claim_ids) x WHERE x IS NOT NULL;
    IF v_ids IS NULL OR cardinality(v_ids) > 500 THEN
        RAISE EXCEPTION 'VIS03: publicize takes 1 to 500 claim ids; nothing was changed'
            USING ERRCODE = '22023';
    END IF;

    -- 455 section 1: a registered person acts, and nobody else.
    v_person := public.epigraph_is_human_operator(v_principal);

    -- Lock what may be acted on before classifying it (206's header: DECIDED
    -- ON THE ROWS IT WRITES).
    PERFORM 1 FROM public.claims c
      WHERE c.id = ANY(v_ids) AND c.visibility::text = 'group'
        AND c.owner_group_id = ANY(COALESCE(v_readable, ARRAY[]::uuid[]))
      ORDER BY c.id FOR NO KEY UPDATE;
    -- 455 section 2: their evidence too, so that a seal in flight on it is
    -- waited for and then seen (`FOR UPDATE` conflicts with the seal row's
    -- foreign-key check; `FOR NO KEY UPDATE` does not).
    PERFORM 1 FROM public.evidence ev
      WHERE ev.claim_id IN (SELECT c.id FROM public.claims c
                             WHERE c.id = ANY(v_ids) AND c.visibility::text = 'group'
                               AND c.owner_group_id = ANY(COALESCE(v_readable, ARRAY[]::uuid[])))
      ORDER BY ev.id FOR UPDATE;

    SELECT array_agg(i.id ORDER BY i.id),
           array_agg(CASE
             WHEN c.id IS NULL
                  OR NOT (c.visibility::text = 'public'
                          OR c.owner_group_id = ANY(COALESCE(v_readable, ARRAY[]::uuid[])))
               THEN 'not_found'
             WHEN NOT v_person THEN 'refused_not_human'
             WHEN c.visibility::text = 'public' THEN 'already_public'
             WHEN NOT EXISTS (SELECT 1 FROM public.epigraph_live_memberships(v_principal) m
                               WHERE m.group_id = c.owner_group_id AND m.role = 'admin')
               THEN 'refused_not_admin'
             WHEN public.epigraph_visibility_act_block(c.id, true) IS NOT NULL
               THEN public.epigraph_visibility_act_block(c.id, true)
             ELSE 'publicize'
           END ORDER BY i.id),
           array_agg(c.owner_group_id ORDER BY i.id)
      INTO v_cls_ids, v_cls_out, v_cls_own
      FROM unnest(v_ids) AS i(id)
      LEFT JOIN public.claims c ON c.id = i.id;

    SELECT COALESCE(bool_or(u.o NOT IN ('publicize', 'already_public')), false),
           array_agg(u.id ORDER BY u.id) FILTER (WHERE u.o = 'publicize'),
           array_agg(DISTINCT u.g) FILTER (WHERE u.o = 'publicize')
      INTO v_bad, v_todo, v_owners
      FROM unnest(v_cls_ids, v_cls_out, v_cls_own) AS u(id, o, g);
    IF v_bad OR v_todo IS NULL THEN
        RETURN QUERY SELECT u.id, u.o FROM unnest(v_cls_ids, v_cls_out) AS u(id, o) ORDER BY u.id;
        RETURN;
    END IF;

    -- 370: once armed, an agent widens only a group it holds a live declared
    -- share_publicize scope in (a no-op disarmed).
    PERFORM public.epigraph_require_agent_scope(v_principal, o.g, 'share_publicize')
       FROM unnest(v_owners) AS o(g) ORDER BY o.g;

    -- The moved claims' evidence, read before the claims UPDATE moves it
    -- (section 1).
    SELECT COALESCE(array_agg(ev.id ORDER BY ev.id), ARRAY[]::uuid[]) INTO v_evidence
      FROM public.evidence ev WHERE ev.claim_id = ANY(v_todo);

    -- The edges whose tuple is their endpoint meet NOW, before anything moves:
    -- those incident to a moved claim (206) and those incident to its
    -- evidence (section 1). 284: and every DECLARED edge incident to them
    -- (260's record), on or off its meet; it is recomputed below by the
    -- privatization re-meet's rule, never widened to the meet.
    SELECT array_agg(m.id) INTO v_meet_edges
      FROM (
        SELECT e.id, e.visibility, e.owner_group_id, e.co_owner_group_id,
               e.declared_owner_group_id AS dg,
               COALESCE(s.v, 'public')::text AS sv,
               COALESCE(s.g, '00000000-0000-0000-0000-000000000000'::uuid) AS sg,
               COALESCE(t.v, 'public')::text AS tv,
               COALESCE(t.g, '00000000-0000-0000-0000-000000000000'::uuid) AS tg,
               CASE WHEN public.epigraph_edge_source_owned(e.source_type, e.target_type)
                    THEN NULLIF(NULLIF(s.g, '00000000-0000-0000-0000-000000000000'::uuid),
                                '00000000-0000-0000-0000-00000000dead'::uuid)
                    WHEN public.epigraph_edge_claim_source_owner(e.source_type, e.target_type, s.g)
                         IS NOT NULL
                    THEN public.epigraph_edge_claim_source_owner(e.source_type, e.target_type, s.g)
                    WHEN public.epigraph_edge_writer_scope(e.source_type, e.target_type)
                         AND EXISTS (SELECT 1 FROM public.groups wg WHERE wg.id = e.writer_group_id)
                    THEN e.writer_group_id END AS wg
          FROM public.edges e
          CROSS JOIN LATERAL public.epigraph_node_tenancy(e.source_id, e.source_type) s
          CROSS JOIN LATERAL public.epigraph_node_tenancy(e.target_id, e.target_type) t
         WHERE e.source_id = ANY(v_todo) OR e.target_id = ANY(v_todo)
            OR (e.source_type = 'evidence' AND e.source_id = ANY(v_evidence))
            OR (e.target_type = 'evidence' AND e.target_id = ANY(v_evidence))
      ) m
     WHERE m.dg IS NOT NULL
        OR (m.visibility::text, m.owner_group_id, m.co_owner_group_id) IS NOT DISTINCT FROM (
             CASE WHEN m.sv = 'public' AND m.tv = 'public' THEN 'public' ELSE 'group' END,
             CASE WHEN m.sv = 'public' AND m.tv = 'public'
                       THEN COALESCE(m.wg, '00000000-0000-0000-0000-000000000000'::uuid)
                  WHEN m.sv = 'public' THEN m.tg
                  ELSE m.sg END,
             CASE WHEN m.sv = 'group' AND m.tv = 'group' AND m.sg <> m.tg
                       THEN m.tg ELSE NULL END);

    SELECT count(*) INTO v_pinned
      FROM public.evidence ev
      JOIN public.evidence_visibility_pins vp ON vp.evidence_id = ev.id
     WHERE ev.claim_id = ANY(v_todo);

    PERFORM pg_catalog.set_config('search_path', 'public, pg_temp', true);  -- see 206's header
    -- THE widening statement, and the only one the GUC is armed around.
    PERFORM set_config('epigraph.allow_declassify', 'yes', true);
    UPDATE public.claims c
       SET visibility = 'public', updated_at = now()
      FROM unnest(v_cls_ids, v_cls_out, v_cls_own) AS u(id, o, g)
     WHERE c.id = u.id AND u.o = 'publicize'
       AND c.visibility::text = 'group' AND c.owner_group_id = u.g;
    GET DIAGNOSTICS v_moved = ROW_COUNT;
    PERFORM set_config('epigraph.allow_declassify', '', true);
    IF v_moved <> cardinality(v_todo) THEN
        RAISE EXCEPTION 'VIS04: % of % claim(s) changed owner or visibility while publicize ran; '
                        'nothing was changed, retry', cardinality(v_todo) - v_moved,
                        cardinality(v_todo) USING ERRCODE = '40001';
    END IF;

    IF v_meet_edges IS NOT NULL THEN
        WITH ep AS (
          SELECT e.id,
                 e.declared_owner_group_id AS dg, e.declared_co_owner_group_id AS dco,
                 COALESCE(s.v, 'public')::text AS sv,
                 COALESCE(s.g, '00000000-0000-0000-0000-000000000000'::uuid) AS sg,
                 COALESCE(t.v, 'public')::text AS tv,
                 COALESCE(t.g, '00000000-0000-0000-0000-000000000000'::uuid) AS tg,
                 CASE WHEN public.epigraph_edge_source_owned(e.source_type, e.target_type)
                      THEN NULLIF(NULLIF(s.g, '00000000-0000-0000-0000-000000000000'::uuid),
                                  '00000000-0000-0000-0000-00000000dead'::uuid)
                      WHEN public.epigraph_edge_claim_source_owner(e.source_type, e.target_type, s.g)
                           IS NOT NULL
                      THEN public.epigraph_edge_claim_source_owner(e.source_type, e.target_type, s.g)
                      WHEN public.epigraph_edge_writer_scope(e.source_type, e.target_type)
                           AND EXISTS (SELECT 1 FROM public.groups wg
                                        WHERE wg.id = e.writer_group_id)
                      THEN e.writer_group_id END AS wg
            FROM public.edges e
            CROSS JOIN LATERAL public.epigraph_node_tenancy(e.source_id, e.source_type) s
            CROSS JOIN LATERAL public.epigraph_node_tenancy(e.target_id, e.target_type) t
           WHERE e.id = ANY(v_meet_edges)
           ORDER BY e.id
        ), meet AS (
          SELECT ep.id, ep.dg, ep.dco,
                 (CASE WHEN ep.sv = 'public' AND ep.tv = 'public'
                       THEN 'public' ELSE 'group' END)::varchar(16) AS v,
                 CASE WHEN ep.sv = 'public' AND ep.tv = 'public'
                           THEN COALESCE(ep.wg, '00000000-0000-0000-0000-000000000000'::uuid)
                      WHEN ep.sv = 'public' THEN ep.tg
                      ELSE ep.sg END AS g,
                 CASE WHEN ep.sv = 'group' AND ep.tv = 'group' AND ep.sg <> ep.tg
                           THEN ep.tg ELSE NULL END AS co
            FROM ep
        ), decided AS (
          -- 284: a derived edge takes the meet; a DECLARED one the meet
          -- intersected with its declaration (`epigraph_edge_declared_meet`,
          -- the privatization re-meet's rule): its exact declaration when
          -- the meet is public, so publicize never widens it.
          SELECT m.id, m.dg, m.v AS mv, m.g AS mg, m.co AS mco,
                 d.v, d.g, d.co, d.unmet
            FROM meet m
            CROSS JOIN LATERAL public.epigraph_edge_declared_meet(m.dg, m.dco, m.v, m.g, m.co) d
        ), held AS (
          -- The declared edges kept off their meet (or `unmet`), for the
          -- audit row.
          SELECT count(*) AS n FROM decided h
           WHERE h.dg IS NOT NULL
             AND (h.unmet OR (h.v, h.g, h.co) IS DISTINCT FROM (h.mv, h.mg, h.mco))
        ), upd AS (
          UPDATE public.edges e
             SET visibility = m.v, owner_group_id = m.g, co_owner_group_id = m.co
            FROM decided m
           WHERE m.id = e.id
             AND m.g IS NOT NULL
             AND (e.visibility, e.owner_group_id, e.co_owner_group_id)
                 IS DISTINCT FROM (m.v, m.g, m.co)
          RETURNING e.source_id, e.source_type, e.target_id, e.target_type
        )
        -- `evidence_edges_rewritten` counts the edges reached ONLY through a
        -- moved claim's evidence (section 1), as share's count does: an edge
        -- between a moved claim and its own evidence is a 206 edge.
        SELECT count(*),
               count(*) FILTER (WHERE (upd.source_type = 'evidence'
                                       OR upd.target_type = 'evidence')
                                  AND NOT (upd.source_id = ANY(v_todo)
                                           OR upd.target_id = ANY(v_todo))),
               (SELECT h.n FROM held h)
          INTO v_edges, v_ev_edges, v_decl_held
          FROM upd;
    END IF;

    -- 406: the act's group papers follow their claims (section 4).
    PERFORM public.epigraph_widen_act_papers(v_todo, v_owners, NULL, 'publicize', p_reason);

    -- 215 section 3: the moved claims' stored scoped folds are stale.
    DELETE FROM public.ds_combined_beliefs d WHERE d.claim_id = ANY(v_todo);
    GET DIAGNOSTICS v_scoped = ROW_COUNT;
    DELETE FROM public.ds_bayesian_divergence dv WHERE dv.claim_id = ANY(v_todo);
    GET DIAGNOSTICS v_divergence = ROW_COUNT;

    INSERT INTO public.security_events (event_type, agent_id, success, details)
    VALUES ('claim.publicized', v_principal, true,
            jsonb_build_object('claim_ids', to_jsonb(v_todo),
                               'owner_group_ids', to_jsonb(v_owners),
                               'reason', p_reason,
                               'edges_widened', v_edges,
                               'declared_edges_held', v_decl_held,
                               'evidence_edges_rewritten', v_ev_edges,
                               'scoped_beliefs_cleared', v_scoped,
                               'divergence_rows_cleared', v_divergence,
                               'evidence_kept_private', v_pinned,
                               'migration', 354,
                               'session_user', session_user::text));
    PERFORM pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true);

    RETURN QUERY
        SELECT u.id, CASE WHEN u.o = 'publicize' THEN 'publicized' ELSE u.o END
          FROM unnest(v_cls_ids, v_cls_out) AS u(id, o) ORDER BY u.id;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_publicize_claims(uuid[], text) FROM PUBLIC;

-- ===================================================================
-- 4. THE REFUSAL, IN WORDS: edges_tenancy_source_claim_guard
-- ===================================================================
-- SECURITY INVOKER: it reads only the new row and the groups the session (or
-- its human operator) writes. INSERT only: an UPDATE of a public edge keeps its owner.
CREATE OR REPLACE FUNCTION public.epigraph_edges_source_claim_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NEW.owner_group_id = '00000000-0000-0000-0000-000000000000'::uuid
       OR NEW.owner_group_id = ANY (public.epigraph_writable_groups())
       OR public.epigraph_bypass()
       OR public.epigraph_definer_bypass() THEN
        RETURN NEW;
    END IF;
    -- 392's `edges_operator_team_insert`: an agent whose live human operator
    -- writes the source claim's team (370's edges door still asks the scope).
    -- An IF of its own: only a role holding EXECUTE may even name the function.
    IF pg_catalog.has_function_privilege(
           to_regprocedure('public.epigraph_session_operator_teams(text[])'), 'EXECUTE') THEN
        IF NEW.owner_group_id = ANY (public.epigraph_session_operator_teams(NULL::text[])) THEN
            RETURN NEW;
        END IF;
    END IF;
    RAISE EXCEPTION 'LNK01: a link from a public claim is written by the team or person that owns '
                    'that claim, and this session does not write for the source claim''s owner; '
                    'nothing was written. A link from a claim you own is open to you'
        USING ERRCODE = '42501';
END $$;
REVOKE ALL ON FUNCTION public.epigraph_edges_source_claim_guard() FROM PUBLIC;
COMMENT ON FUNCTION public.epigraph_edges_source_claim_guard() IS
    'Migration 482 (backlog 63018764): a both-public claim -> claim edge is inserted only by a session that writes '
    'its owner group, the source claim''s (or by a privileged one, or an agent whose human operator writes it, 392); '
    'LNK01 (42501) otherwise. The same question as the INSERT policies'' WITH CHECK, asked first so that the refusal says why.';

DROP TRIGGER IF EXISTS edges_tenancy_source_claim_guard ON public.edges;
CREATE TRIGGER edges_tenancy_source_claim_guard
    BEFORE INSERT ON public.edges
    FOR EACH ROW
    WHEN (NEW.source_type = 'claim' AND NEW.target_type = 'claim' AND NEW.visibility = 'public')
    EXECUTE FUNCTION public.epigraph_edges_source_claim_guard();

-- ===================================================================
-- 5. OWNERSHIP AND GRANTS (CREATE OR REPLACE keeps them; re-asserted)
-- ===================================================================
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_edge_claim_source_owner(text, text, uuid) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_edge_claim_source_owner(text, text, uuid) '
                'TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_edges_tenancy() OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_publicize_claims(uuid[], text) '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 482 bodies stay '
                     'owned by the migration runner. Run `epigraph-tenancy-backfill verify` '
                     'before deploying.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_publicize_claims(uuid[], text) '
                'TO epigraph_app';
    END IF;
END $$;
