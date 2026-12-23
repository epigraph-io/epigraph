-- 456: a share takes the claims' saved revisions with them, unless the
-- caller opts out (share-with-team P1, `docs/tenancy/share-with-team.md`
-- ruling R9 and section 3.1).
--
-- ===================================================================
-- 0. WHY
-- ===================================================================
--
-- A claim is edited by superseding it: the new row names the old one in
-- `claims.supersedes`, and a workflow step's revisions share a
-- `step_lineage_id`. A share moved exactly the ids it was given. Sharing the
-- current revision left the earlier ones private, so every team member read
-- a `supersedes` id that resolves to nothing: the history was lost to them,
-- and the id told them a private row exists.
--
-- ===================================================================
-- WHAT THIS FILE CHANGES
-- ===================================================================
--
--   1. `epigraph_share_claims_with_team(ids, group, reason, p_hull)`, 455's
--      body with the lineage step. With `p_hull` the act moves the named
--      claims AND their saved revisions (the `supersedes` chain both ways
--      and the step-lineage siblings, to a fixed point) that are private to
--      the same home group, all or nothing, at most 500 rows in all. Not
--      080's `epigraph_content_lineage_hull`: that reads every group's rows,
--      so its answer and its size would tell the caller about revisions they
--      may not read, and it takes no lock. This walk reads home rows only,
--      and locks each round before reading the next; the rounds are not in id
--      order, so one such share runs at a time per home group (an advisory
--      lock held to the end of the transaction). A rejected proposal
--      (417) is left behind; a revision that may not move (sealed) refuses
--      the call under its own id.
--   2. `refused_lineage_elsewhere`: with `p_hull`, a claim is refused while
--      a revision next to it is a THIRD group's and the caller reads it. The
--      target would read an id it cannot resolve; the caller decides (opt
--      out, or move that revision). A revision the caller cannot read is
--      never hinted at: the act proceeds and says nothing about it.
--   3. The answer carries `reached_from`: NULL for a named claim, else the
--      claim whose revision this row is. The audit row lists every moved id
--      in `claim_ids` (396's undo window matches on it) and adds
--      `named_claim_ids` and `hull`.
--   4. The three-argument form is the same act without revisions, for a
--      binary built before this file.
--
-- ===================================================================
-- PRECONDITION, DEPLOY AND UNDO
-- ===================================================================
--
-- GUARD: applies only over 455's three-argument body (md5 of `prosrc`);
-- anything else fails it loudly (55000, nothing changed).
--
-- Deploy: this file BEFORE the binary built with it (that binary calls the
-- four-argument form); an older binary keeps working on the wrapper. Undo:
-- `docs/runbooks/456-undo.sql`, after rolling the binary back and before
-- `docs/runbooks/455-undo.sql`.

SET LOCAL lock_timeout = '3s';

DO $$
DECLARE v_share text;
BEGIN
    SELECT md5(p.prosrc) INTO v_share FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_share_claims_with_team(uuid[], uuid, text)');
    IF v_share IS DISTINCT FROM '74d6a15866322bb3ff1a5c3fbacdfba5' THEN
        RAISE EXCEPTION '456: epigraph_share_claims_with_team (prosrc md5 %) is not the body '
                        'this file was written from (455''s); re-state the merged body in a '
                        'later migration instead; nothing was changed',
                        COALESCE(v_share, '(absent)')
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===================================================================
-- 1. THE ACT: 455's body; delta = sections 1 to 3 of the header
-- ===================================================================

CREATE FUNCTION public.epigraph_share_claims_with_team(
    p_claim_ids uuid[], p_group_id uuid, p_reason text, p_hull boolean)
RETURNS TABLE (claim_id uuid, outcome text, reached_from uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_principal uuid := public.epigraph_principal_id();
    v_readable uuid[] := public.epigraph_session_groups();
    v_home uuid;
    v_home_writer boolean;
    v_home_linked boolean;
    v_losing bigint := 0;
    v_team_ok boolean;
    v_ids uuid[];
    v_cls_ids uuid[];
    v_cls_out text[];
    v_bad boolean;
    v_moved bigint := 0;
    v_evidence uuid[];
    v_meet_edges uuid[];
    v_ev_edges bigint := 0;
    v_scoped bigint := 0;
    v_divergence bigint := 0;
    v_person boolean;
    v_decl_held bigint := 0;
    v_named uuid[];
    v_front uuid[];
    v_new uuid[];
    v_new_from uuid[];
    v_line uuid[] := ARRAY[]::uuid[];
    v_line_from uuid[] := ARRAY[]::uuid[];
    v_locked bigint;
BEGIN
    IF v_principal IS NULL THEN
        RAISE EXCEPTION 'VIS01: sharing with a team needs an authenticated principal; '
                        'nothing was changed' USING ERRCODE = '42501';
    END IF;
    IF p_reason IS NULL OR length(btrim(p_reason)) = 0 OR p_group_id IS NULL
       OR p_hull IS NULL THEN
        RAISE EXCEPTION 'VIS03: share_claims_with_team needs a group, a non-empty reason and a '
                        'choice about saved revisions; '
                        'nothing was changed' USING ERRCODE = '22023';
    END IF;
    SELECT array_agg(DISTINCT x) INTO v_ids FROM unnest(p_claim_ids) x WHERE x IS NOT NULL;
    IF v_ids IS NULL OR cardinality(v_ids) > 500 THEN
        RAISE EXCEPTION 'VIS03: share_claims_with_team takes 1 to 500 claim ids; nothing was '
                        'changed' USING ERRCODE = '22023';
    END IF;

    -- 455 section 1: a registered person acts, and nobody else.
    v_person := public.epigraph_is_human_operator(v_principal);

    SELECT a.operator_group_id INTO v_home FROM public.epigraph_operator_actor(v_principal) a;
    IF v_home IS NULL THEN
        SELECT g.id INTO v_home FROM public.groups g
         WHERE g.did_key = 'did:epigraph:personal:' || v_principal::text
           AND g.kind = 'personal';
    END IF;
    -- 455 section 3: a registered person who still carries an operator link
    -- acts from the OPERATOR's personal group. That group is another
    -- person's, so only what the caller wrote there is theirs to share.
    v_home_linked := v_home IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM public.groups g
         WHERE g.id = v_home AND g.did_key = 'did:epigraph:personal:' || v_principal::text);
    -- 430: control follows the owner group, which `refused_not_private`
    -- below requires to be `v_home`: a live writer or admin of it shares any
    -- of its private claims, whoever wrote them, and authorship alone
    -- admits nothing.
    v_home_writer := v_home IS NOT NULL AND EXISTS (
        SELECT 1 FROM public.epigraph_live_memberships(v_principal) m
         WHERE m.group_id = v_home AND m.role IN ('writer', 'admin'));
    v_team_ok := p_group_id IS DISTINCT FROM v_home AND EXISTS (
        SELECT 1 FROM public.epigraph_writable_teams(v_principal) t
         WHERE t.group_id = p_group_id AND t.via = 'own');

    -- 455 section 4 (spec R2): who reads the home group and not the target.
    IF v_person AND v_home_writer AND v_team_ok THEN
        v_losing := public.epigraph_share_readers_losing(v_principal, v_home, p_group_id);
    END IF;

    -- 456 section 1: the named claims' saved revisions, private to the same
    -- home group. Each round LOCKS the frontier and only then reads what it
    -- leads to: a supersede updates the row it supersedes, so once a row is
    -- locked no new revision of it can commit unseen. The walk reads and
    -- passes through home rows alone: another group's or a public revision
    -- is neither named nor crossed, and a rejected proposal is left behind.
    -- The NAMED claims are locked before the walk starts from them, so one a
    -- concurrent change took out of the home group is refused as that below,
    -- and VIS04 (retry) is left for a revision that changes under the walk.
    v_named := v_ids;
    IF p_hull AND v_person AND v_home_writer AND v_team_ok
       AND v_home = ANY(COALESCE(v_readable, ARRAY[]::uuid[])) THEN
        -- One walk at a time per home group: two that start from different
        -- revisions of one chain would each hold what the other locks next.
        PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
            'epigraph.share_hull:' || v_home::text, 0));
        PERFORM 1 FROM public.claims c
          WHERE c.id = ANY(v_named) AND c.visibility::text = 'group' AND c.owner_group_id = v_home
          ORDER BY c.id FOR NO KEY UPDATE;
        SELECT array_agg(c.id ORDER BY c.id) INTO v_front FROM public.claims c
         WHERE c.id = ANY(v_named) AND c.visibility::text = 'group'
           AND c.owner_group_id = v_home AND c.candidate_state IS DISTINCT FROM 'rejected';
        WHILE v_front IS NOT NULL LOOP
            SELECT count(*) INTO v_locked FROM (
                SELECT 1 FROM public.claims c
                 WHERE c.id = ANY(v_front) AND c.visibility::text = 'group'
                   AND c.owner_group_id = v_home
                 ORDER BY c.id FOR NO KEY UPDATE) l;
            IF v_locked <> cardinality(v_front) THEN
                RAISE EXCEPTION 'VIS04: a claim or a saved revision of it changed owner or '
                                'visibility while share_claims_with_team ran; nothing was '
                                'changed, retry' USING ERRCODE = '40001';
            END IF;
            SELECT array_agg(x.id ORDER BY x.id), array_agg(x.src ORDER BY x.id)
              INTO v_new, v_new_from
              FROM (
                SELECT DISTINCT ON (c.id) c.id, n.src
                  FROM (
                    SELECT f.supersedes AS id, f.id AS src FROM public.claims f
                     WHERE f.id = ANY(v_front) AND f.supersedes IS NOT NULL
                    UNION ALL
                    SELECT s.id, s.supersedes FROM public.claims s
                     WHERE s.supersedes = ANY(v_front)
                    UNION ALL
                    SELECT b.id, f.id FROM public.claims f
                      JOIN public.claims b ON b.step_lineage_id = f.step_lineage_id
                     WHERE f.id = ANY(v_front) AND f.step_lineage_id IS NOT NULL
                  ) n
                  JOIN public.claims c ON c.id = n.id
                 WHERE c.visibility::text = 'group' AND c.owner_group_id = v_home
                   AND c.candidate_state IS DISTINCT FROM 'rejected'
                   AND NOT c.id = ANY(v_ids)
                 ORDER BY c.id, n.src
              ) x;
            EXIT WHEN v_new IS NULL;
            v_line := v_line || v_new;
            v_line_from := v_line_from || v_new_from;
            v_ids := v_ids || v_new;
            v_front := v_new;
            IF (SELECT count(*) FROM public.claims c WHERE c.id = ANY(v_ids)) > 500 THEN
                RAISE EXCEPTION 'VIS03: these claims and their saved revisions are more than '
                                '500 in all; nothing was changed. Share fewer claims in one '
                                'call' USING ERRCODE = '22023';
            END IF;
        END LOOP;
    END IF;

    -- Lock, then classify (206 section 4, and its header).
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
             WHEN c.visibility::text <> 'group' OR c.owner_group_id IS DISTINCT FROM v_home
               THEN 'refused_not_private'
             WHEN NOT v_home_writer THEN 'refused_not_writer'
             WHEN v_home_linked AND c.agent_id IS DISTINCT FROM v_principal
               THEN 'refused_not_author'
             WHEN public.epigraph_visibility_act_block(c.id, false) IS NOT NULL
               THEN public.epigraph_visibility_act_block(c.id, false)
             WHEN NOT v_team_ok THEN 'refused_not_team_writer'
             WHEN v_losing > 0 THEN 'refused_share_readers_losing'
             -- 456 section 2: a revision the caller reads in a THIRD group.
             WHEN p_hull AND EXISTS (
                    SELECT 1 FROM public.claims o
                     WHERE (o.id = c.supersedes OR o.supersedes = c.id
                            OR o.step_lineage_id = c.step_lineage_id)
                       AND o.visibility::text = 'group'
                       AND o.owner_group_id IS DISTINCT FROM v_home
                       AND o.owner_group_id IS DISTINCT FROM p_group_id
                       AND o.candidate_state IS DISTINCT FROM 'rejected'
                       AND o.owner_group_id = ANY(COALESCE(v_readable, ARRAY[]::uuid[])))
               THEN 'refused_lineage_elsewhere'
             ELSE 'share'
           END ORDER BY i.id)
      INTO v_cls_ids, v_cls_out
      FROM unnest(v_ids) AS i(id)
      LEFT JOIN public.claims c ON c.id = i.id;

    SELECT COALESCE(bool_or(u.o <> 'share'), false) INTO v_bad FROM unnest(v_cls_out) AS u(o);
    IF v_bad THEN
        RETURN QUERY SELECT u.id, u.o,
               (SELECT l.src FROM unnest(v_line, v_line_from) AS l(id, src) WHERE l.id = u.id)
          FROM unnest(v_cls_ids, v_cls_out) AS u(id, o) ORDER BY u.id;
        RETURN;
    END IF;

    -- 370: once armed, an agent shares only out of a group it holds a live
    -- declared share_publicize scope in (a no-op disarmed).
    PERFORM public.epigraph_require_agent_scope(v_principal, v_home, 'share_publicize');

    -- The moved claims' evidence, and the edges on it whose tuple is their
    -- endpoint meet, read before the claims UPDATE moves the evidence
    -- (section 1). Never both-public here, so no writer scope. 284: and every
    -- DECLARED edge on it (260's record), on or off its meet; it is
    -- recomputed below by the privatization re-meet's rule, so it is never
    -- re-owned to the team. (The moved claims' own edges are re-met by the
    -- propagation, which applies the same rule since 284.)
    SELECT COALESCE(array_agg(ev.id ORDER BY ev.id), ARRAY[]::uuid[]) INTO v_evidence
      FROM public.evidence ev WHERE ev.claim_id = ANY(v_cls_ids);
    SELECT array_agg(m.id) INTO v_meet_edges
      FROM (
        SELECT e.id, e.visibility, e.owner_group_id, e.co_owner_group_id,
               e.declared_owner_group_id AS dg,
               COALESCE(s.v, 'public')::text AS sv,
               COALESCE(s.g, '00000000-0000-0000-0000-000000000000'::uuid) AS sg,
               COALESCE(t.v, 'public')::text AS tv,
               COALESCE(t.g, '00000000-0000-0000-0000-000000000000'::uuid) AS tg
          FROM public.edges e
          CROSS JOIN LATERAL public.epigraph_node_tenancy(e.source_id, e.source_type) s
          CROSS JOIN LATERAL public.epigraph_node_tenancy(e.target_id, e.target_type) t
         WHERE (e.source_type = 'evidence' AND e.source_id = ANY(v_evidence))
            OR (e.target_type = 'evidence' AND e.target_id = ANY(v_evidence))
      ) m
     WHERE m.dg IS NOT NULL
        OR (NOT (m.sv = 'public' AND m.tv = 'public')
            AND (m.visibility::text, m.owner_group_id, m.co_owner_group_id) IS NOT DISTINCT FROM (
             'group',
             CASE WHEN m.sv = 'public' THEN m.tg ELSE m.sg END,
             CASE WHEN m.sv = 'group' AND m.tv = 'group' AND m.sg <> m.tg
                       THEN m.tg ELSE NULL END));

    PERFORM pg_catalog.set_config('search_path', 'public, pg_temp', true);  -- see 206's header
    UPDATE public.claims c
       SET owner_group_id = p_group_id, updated_at = now()
     WHERE c.id = ANY(v_cls_ids) AND c.owner_group_id = v_home AND c.visibility::text = 'group';
    GET DIAGNOSTICS v_moved = ROW_COUNT;
    IF v_moved <> cardinality(v_cls_ids) THEN
        RAISE EXCEPTION 'VIS04: % of % claim(s) changed owner or visibility while '
                        'share_claims_with_team ran; nothing was changed, retry',
                        cardinality(v_cls_ids) - v_moved, cardinality(v_cls_ids)
            USING ERRCODE = '40001';
    END IF;

    IF v_meet_edges IS NOT NULL THEN
        WITH ep AS (
          SELECT e.id,
                 e.declared_owner_group_id AS dg, e.declared_co_owner_group_id AS dco,
                 COALESCE(s.v, 'public')::text AS sv,
                 COALESCE(s.g, '00000000-0000-0000-0000-000000000000'::uuid) AS sg,
                 COALESCE(t.v, 'public')::text AS tv,
                 COALESCE(t.g, '00000000-0000-0000-0000-000000000000'::uuid) AS tg
            FROM public.edges e
            CROSS JOIN LATERAL public.epigraph_node_tenancy(e.source_id, e.source_type) s
            CROSS JOIN LATERAL public.epigraph_node_tenancy(e.target_id, e.target_type) t
           WHERE e.id = ANY(v_meet_edges)
           ORDER BY e.id
        ), meet AS (
          SELECT ep.id, ep.dg, ep.dco,
                 'group'::varchar(16) AS v,
                 CASE WHEN ep.sv = 'public' THEN ep.tg ELSE ep.sg END AS g,
                 CASE WHEN ep.sv = 'group' AND ep.tv = 'group' AND ep.sg <> ep.tg
                           THEN ep.tg ELSE NULL END AS co
            FROM ep
           WHERE NOT (ep.sv = 'public' AND ep.tv = 'public')
        ), decided AS (
          -- 284: a derived edge takes the meet; a DECLARED one the meet
          -- intersected with its declaration (`epigraph_edge_declared_meet`,
          -- the privatization re-meet's rule), never the team alone.
          SELECT m.id, m.dg, m.v AS mv, m.g AS mg, m.co AS mco,
                 d.v, d.g, d.co, d.unmet
            FROM meet m
            CROSS JOIN LATERAL public.epigraph_edge_declared_meet(m.dg, m.dco, m.v, m.g, m.co) d
        ), upd AS (
          UPDATE public.edges e
             SET visibility = m.v, owner_group_id = m.g, co_owner_group_id = m.co
            FROM decided m
           WHERE m.id = e.id
             AND m.g IS NOT NULL
             AND (e.visibility, e.owner_group_id, e.co_owner_group_id)
                 IS DISTINCT FROM (m.v, m.g, m.co)
          RETURNING e.id
        )
        -- The declared edges kept off their meet (or `unmet`), for the audit
        -- row.
        SELECT (SELECT count(*) FROM upd),
               (SELECT count(*) FROM decided h
                 WHERE h.dg IS NOT NULL
                   AND (h.unmet OR (h.v, h.g, h.co) IS DISTINCT FROM (h.mv, h.mg, h.mco)))
          INTO v_ev_edges, v_decl_held;
    END IF;

    -- 406: the act's group papers follow their claims (section 4).
    PERFORM public.epigraph_widen_act_papers(v_cls_ids, ARRAY[v_home], p_group_id, 'share',
                                             p_reason);

    -- 215 section 3: the moved claims' stored scoped folds are stale.
    DELETE FROM public.ds_combined_beliefs d WHERE d.claim_id = ANY(v_cls_ids);
    GET DIAGNOSTICS v_scoped = ROW_COUNT;
    DELETE FROM public.ds_bayesian_divergence dv WHERE dv.claim_id = ANY(v_cls_ids);
    GET DIAGNOSTICS v_divergence = ROW_COUNT;

    INSERT INTO public.security_events (event_type, agent_id, success, details)
    VALUES ('claim.shared_with_team', v_principal, true,
            jsonb_build_object('claim_ids', to_jsonb(v_cls_ids),
                               'named_claim_ids', to_jsonb(v_named), 'hull', p_hull,
                               'from_group_id', v_home,
                               'to_group_id', p_group_id, 'reason', p_reason,
                               'evidence_edges_rewritten', v_ev_edges,
                               'declared_evidence_edges_held', v_decl_held,
                               'scoped_beliefs_cleared', v_scoped,
                               'divergence_rows_cleared', v_divergence,
                               'migration', 354, 'session_user', session_user::text));
    PERFORM pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true);

    RETURN QUERY SELECT u.id, 'shared'::text,
           (SELECT l.src FROM unnest(v_line, v_line_from) AS l(id, src) WHERE l.id = u.id)
      FROM unnest(v_cls_ids) AS u(id) ORDER BY u.id;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_share_claims_with_team(uuid[], uuid, text, boolean) FROM PUBLIC;

-- ===================================================================
-- 2. THE THREE-ARGUMENT FORM (header section 4)
-- ===================================================================

CREATE OR REPLACE FUNCTION public.epigraph_share_claims_with_team(
    p_claim_ids uuid[], p_group_id uuid, p_reason text)
RETURNS TABLE (claim_id uuid, outcome text)
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT s.claim_id, s.outcome
      FROM public.epigraph_share_claims_with_team(p_claim_ids, p_group_id, p_reason, false) s
     ORDER BY s.claim_id
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_share_claims_with_team(uuid[], uuid, text) FROM PUBLIC;

-- ===================================================================
-- 3. OWNERSHIP AND GRANTS
-- ===================================================================

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_share_claims_with_team(uuid[], uuid, text, '
                'boolean) OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_share_claims_with_team(uuid[], uuid, text) '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 456 bodies stay '
                     'owned by the migrating role. Run `epigraph-tenancy-backfill verify` '
                     'before deploying.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_share_claims_with_team(uuid[], uuid, '
                'text, boolean) TO epigraph_app';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_share_claims_with_team(uuid[], uuid, '
                'text) TO epigraph_app';
    END IF;
END $$;
