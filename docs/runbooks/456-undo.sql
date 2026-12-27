-- ===================================================================
-- 456-undo.sql: take migration 456 (a share takes the claims' saved
-- revisions with them) back out, in ONE transaction, on the migration
-- (superuser) DSN.
--
-- WHAT IT DOES: re-states 455's three-argument
-- `epigraph_share_claims_with_team`, byte for byte, and drops the
-- four-argument form. CREATE OR REPLACE keeps owner and ACL.
--
-- GUARD: it refuses (55000, nothing changed) unless each body is 456's or
-- the state is already 455's, so it never reverts a later re-statement.
-- Idempotent.
--
-- ORDER: roll the binary back FIRST (a binary built with 456 calls the
-- four-argument form), and run `docs/runbooks/479-undo.sql` (479 re-states
-- this body); then this file, BEFORE
-- `docs/runbooks/455-undo.sql`.
--
-- WHAT IT LEAVES: revisions shared while 456 was applied, with their audit
-- rows (`claim_ids` names them, so `narrow_claims` still undoes them inside
-- the window); and 456's `_sqlx_migrations` row (delete it as well if 456 is
-- to be re-applied by `epigraph-migrate`):
--   DELETE FROM _sqlx_migrations WHERE version = 456;
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE v_three text; v_four text;
BEGIN
    SELECT md5(p.prosrc) INTO v_three FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_share_claims_with_team(uuid[], uuid, text)');
    SELECT md5(p.prosrc) INTO v_four FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure(
           'public.epigraph_share_claims_with_team(uuid[], uuid, text, boolean)');
    IF NOT COALESCE((v_three = '53473ec59fbd9da6a78907b9012490ce'
                     AND v_four = '70eca50dbb3eea0accd0fc683c73fef7')
                    OR (v_three = '74d6a15866322bb3ff1a5c3fbacdfba5' AND v_four IS NULL), false) THEN
        RAISE EXCEPTION '456-undo: epigraph_share_claims_with_team (prosrc md5 %, with revisions '
                        '%) is neither 456''s nor 455''s; a later migration re-stated it, undo '
                        'that first; nothing was changed',
                        COALESCE(v_three, '(absent)'), COALESCE(v_four, '(absent)')
            USING ERRCODE = '55000';
    END IF;
END $$;

-- 455's body, byte for byte.
CREATE OR REPLACE FUNCTION public.epigraph_share_claims_with_team(
    p_claim_ids uuid[], p_group_id uuid, p_reason text)
RETURNS TABLE (claim_id uuid, outcome text)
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
BEGIN
    IF v_principal IS NULL THEN
        RAISE EXCEPTION 'VIS01: sharing with a team needs an authenticated principal; '
                        'nothing was changed' USING ERRCODE = '42501';
    END IF;
    IF p_reason IS NULL OR length(btrim(p_reason)) = 0 OR p_group_id IS NULL THEN
        RAISE EXCEPTION 'VIS03: share_claims_with_team needs a group and a non-empty reason; '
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
             ELSE 'share'
           END ORDER BY i.id)
      INTO v_cls_ids, v_cls_out
      FROM unnest(v_ids) AS i(id)
      LEFT JOIN public.claims c ON c.id = i.id;

    SELECT COALESCE(bool_or(u.o <> 'share'), false) INTO v_bad FROM unnest(v_cls_out) AS u(o);
    IF v_bad THEN
        RETURN QUERY SELECT u.id, u.o FROM unnest(v_cls_ids, v_cls_out) AS u(id, o) ORDER BY u.id;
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
            jsonb_build_object('claim_ids', to_jsonb(v_cls_ids), 'from_group_id', v_home,
                               'to_group_id', p_group_id, 'reason', p_reason,
                               'evidence_edges_rewritten', v_ev_edges,
                               'declared_evidence_edges_held', v_decl_held,
                               'scoped_beliefs_cleared', v_scoped,
                               'divergence_rows_cleared', v_divergence,
                               'migration', 354, 'session_user', session_user::text));
    PERFORM pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true);

    RETURN QUERY SELECT u.id, 'shared'::text FROM unnest(v_cls_ids) AS u(id) ORDER BY u.id;
END $$;

DROP FUNCTION IF EXISTS public.epigraph_share_claims_with_team(uuid[], uuid, text, boolean);

COMMIT;
