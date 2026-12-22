-- 455: only a registered person shares or publicizes existing claims, and
-- neither act moves a sealed or rejected row or takes a reader away
-- (share-with-team P1, `docs/tenancy/share-with-team.md` rulings R1, R2, R11
-- and R12).
--
-- ===================================================================
-- 0. WHY
-- ===================================================================
--
-- Measured on the application role over the head below this file:
--
--   * an agent that belongs to no person (no operator link, no allowance)
--     shares its claims and, as a team admin, publishes them to the world;
--     so does a person whose OAuth client is suspended. 242 refuses only a
--     principal that `epigraph_human_of` resolves to ANOTHER agent, and both
--     of these resolve to NULL;
--   * a claim whose evidence, saved version or incident edge is sealed moves
--     with it: the row follows the claim to the new owner while its
--     ciphertext and key epoch stay with the old group;
--   * a REJECTED candidate (417) is shared and published, and a candidate
--     nobody has reviewed is published;
--   * a share removes a reader of the home group who does not read the
--     target, although R2 leaves every such act to maintenance;
--   * a registered person who also carries an operator link acts from the
--     operator's personal group: under 430's writer arm they share claims
--     the operator wrote, and `narrow_claims` to `private` moves a claim out
--     of their own personal group into the operator's.
--
-- ===================================================================
-- WHAT THIS FILE CHANGES (the numbers are the ones the bodies cite)
-- ===================================================================
--
--   1. WHO (share, publicize): the principal is a registered human operator
--      (`epigraph_is_human_operator`, 122: a live registry row whose own
--      OAuth client is a human one and active), else every readable claim is
--      `refused_not_human`. This contains 242's operated-agent arm. The 370
--      agent-scope door is kept and never refuses a registered person, so a
--      declared `share_publicize` scope admits no agent to these two acts.
--      Not 309's `epigraph_is_human_principal`: a self-registered client may
--      call itself human.
--   2. WHAT MOVES (`epigraph_visibility_act_block`): a claim with a sealed
--      version, sealed evidence that would move (a pinned row stays) or a
--      sealed edge on it or its evidence is refused (`refused_sealed_version`,
--      `refused_sealed_evidence`, `refused_sealed_edge`), as a sealed claim
--      already is; a rejected candidate is refused by both acts
--      (`refused_rejected`), an unreviewed one by publicize only
--      (`refused_not_committed`): a team may be its reviewer. The evidence is
--      locked with the claims, so a seal in flight is waited for and seen.
--      `narrow_claims` refuses the same sealed rows, by the same names: a
--      seal's key epoch belongs to the group the row was sealed for.
--   3. WHOSE HOME: while the caller's home group is another person's (an
--      operator link they still carry), they share from it only what they
--      wrote (`refused_not_author`); and `narrow_claims` to `private`
--      answers `refused_not_narrowable` for a claim already in the caller's
--      own personal group.
--   4. READERS (share; `epigraph_share_readers_losing`): refused
--      (`refused_share_readers_losing`) while a live member of the home group
--      does not read the target. The caller's own operated agents, linked or
--      retired, are not counted. A personal group carries no role binding
--      (164), so its members are all its readers.
--   5. UNDO OF ONE'S OWN ACT (`narrow_claims`; ruling R12, an
--      exception to 396's own-claims rule): a claim someone else wrote is
--      admitted through the caller's own `claim.publicized` or
--      `claim.shared_with_team` row inside the undo window, matched as 396
--      matches it. The act must be the one the claim's audience still comes
--      from: a later share, publicize or narrowing of the same kind, by
--      anyone, spends it, so nobody reverses an act that is not theirs. A
--      claim built on since is refused (`refused_built_on`), whether or not a
--      reader loses it. Without such a row it stays `refused_not_own`; no
--      reader losing it admits only the caller's own claims.
--   6. WHO UNDOES (`narrow_claims`): taking back a share or a publicize asks
--      for the person section 1 asks for, else `refused_undo_not_human`.
--      Leaving public is always such an undo; leaving a team is one when any
--      `claim.shared_with_team` row, of any age and by anyone, moved the
--      claim into the group that owns it. A claim no act shared (written into
--      the team) keeps 396's rule: its author takes it private when no reader
--      loses it (`no_reader_loses`). An undo no reader loses is admitted as
--      `undo_no_reader_loses`, so a front end, which alone knows how the
--      caller signed in, can hold every undo to the person's own token.
--
-- Unchanged: the classification order around the new arms, all or nothing,
-- the moves, the edge re-meets, 406's paper widening, the scoped-row
-- deletes and the audit rows (whose `migration` stays 354).
--
-- ===================================================================
-- PRECONDITION, DEPLOY AND UNDO
-- ===================================================================
--
-- GUARD: re-state only over 430's share, 413's publicize and 396's narrow
-- (md5 of `prosrc`); anything else fails it loudly (55000, nothing changed).
--
-- BEFORE the deploy, on the target database: register every person who
-- shares (`epigraph-operator register-human-operator`), and read
-- `security_events` for callers of these acts who are not registered. They
-- are refused afterwards.
--
-- Deploy: either order. An older binary answers the new outcomes through its
-- generic refusal text. Undo: `docs/runbooks/455-undo.sql`, before
-- `docs/runbooks/430-undo.sql`.

SET LOCAL lock_timeout = '3s';

DO $$
DECLARE v_share text; v_pub text; v_nar text;
BEGIN
    SELECT md5(p.prosrc) INTO v_share FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_share_claims_with_team(uuid[], uuid, text)');
    SELECT md5(p.prosrc) INTO v_pub FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_publicize_claims(uuid[], text)');
    SELECT md5(p.prosrc) INTO v_nar FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_narrow_claims(uuid[], text, text)');
    IF v_share IS DISTINCT FROM '6429264d66a3639b738ea09a7532109c'
       OR v_pub IS DISTINCT FROM 'a6b211023c1fde20494d75aa92f51879'
       OR v_nar IS DISTINCT FROM 'c181aea8c6c1ec508265a2f48d540fbf' THEN
        RAISE EXCEPTION '455: epigraph_share_claims_with_team (prosrc md5 %), '
                        'epigraph_publicize_claims (%) or epigraph_narrow_claims (%) is not the '
                        'body this file was written from (430''s, 413''s, 396''s); re-state the '
                        'merged bodies in a later migration instead; nothing was changed',
                        COALESCE(v_share, '(absent)'), COALESCE(v_pub, '(absent)'),
                        COALESCE(v_nar, '(absent)')
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===================================================================
-- 1. HELPERS (called only inside the definers below, so SECURITY INVOKER)
-- ===================================================================

CREATE FUNCTION public.epigraph_visibility_act_block(p_claim uuid, p_to_public boolean)
RETURNS text
LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT CASE
      WHEN EXISTS (SELECT 1 FROM public.claim_encryption x WHERE x.claim_id = p_claim)
        THEN 'refused_sealed'
      WHEN EXISTS (SELECT 1 FROM public.claim_version_encryption x WHERE x.claim_id = p_claim)
        THEN 'refused_sealed_version'
      WHEN EXISTS (SELECT 1 FROM public.evidence ev
                     JOIN public.evidence_encryption x ON x.evidence_id = ev.id
                    WHERE ev.claim_id = p_claim
                      AND NOT EXISTS (SELECT 1 FROM public.evidence_visibility_pins p
                                       WHERE p.evidence_id = ev.id))
        THEN 'refused_sealed_evidence'
      WHEN EXISTS (SELECT 1 FROM public.edge_encryption x
                     JOIN public.edges e ON e.id = x.edge_id
                    WHERE (e.source_type = 'claim' AND e.source_id = p_claim)
                       OR (e.target_type = 'claim' AND e.target_id = p_claim)
                       OR (e.source_type = 'evidence' AND e.source_id IN (
                             SELECT ev.id FROM public.evidence ev WHERE ev.claim_id = p_claim))
                       OR (e.target_type = 'evidence' AND e.target_id IN (
                             SELECT ev.id FROM public.evidence ev WHERE ev.claim_id = p_claim)))
        THEN 'refused_sealed_edge'
      WHEN EXISTS (SELECT 1 FROM public.claims c
                    WHERE c.id = p_claim AND c.candidate_state = 'rejected')
        THEN 'refused_rejected'
      WHEN p_to_public AND EXISTS (SELECT 1 FROM public.claims c
                    WHERE c.id = p_claim AND c.candidate_state = 'candidate')
        THEN 'refused_not_committed'
    END
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_visibility_act_block(uuid, boolean) FROM PUBLIC;

CREATE FUNCTION public.epigraph_share_readers_losing(
    p_person uuid, p_home uuid, p_team uuid)
RETURNS bigint
LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT count(DISTINCT m.agent_id)
      FROM public.group_memberships m
     WHERE m.group_id = p_home AND m.revoked_at IS NULL
       AND m.agent_id <> p_person
       AND NOT EXISTS (SELECT 1 FROM public.operator_links l
                        WHERE l.agent_id = m.agent_id AND l.operator_id = p_person)
       AND public.epigraph_reads_group(m.agent_id, p_home)
       AND NOT public.epigraph_reads_group(m.agent_id, p_team)
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_share_readers_losing(uuid, uuid, uuid) FROM PUBLIC;

-- ===================================================================
-- 2. SHARE: 430's body; delta = sections 1 to 4 of the header
-- ===================================================================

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
REVOKE EXECUTE ON FUNCTION public.epigraph_share_claims_with_team(uuid[], uuid, text) FROM PUBLIC;

-- ===================================================================
-- 3. PUBLICIZE: 413's body; delta = sections 1 and 2 of the header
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
-- 4. NARROW: 396's body; deltas = the sealed rows (section 2), the
--    own-personal-group arm (section 3), the undo of the caller's own act
--    (section 5) and who undoes (section 6)
-- ===================================================================

CREATE OR REPLACE FUNCTION public.epigraph_narrow_claims(
    p_claim_ids uuid[], p_to text, p_reason text)
RETURNS TABLE (claim_id uuid, outcome text, readers_losing bigint, admitted_by text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE
    v_principal uuid := public.epigraph_principal_id();
    v_readable uuid[] := COALESCE(public.epigraph_session_groups(), ARRAY[]::uuid[]);
    v_human uuid;
    v_person boolean;
    v_registered boolean;
    v_home uuid;
    v_own_personal uuid;
    v_window interval;
    v_trusted_from timestamptz;
    v_ids uuid[];
    v_cls_ids uuid[];
    v_cls_out text[];
    v_cls_own uuid[];
    v_cls_tgt uuid[];
    v_cls_rl bigint[];
    v_cls_by text[];
    v_cls_ev uuid[];
    v_bad boolean;
    v_todo uuid[];
    v_moved bigint := 0;
    v_evidence uuid[];
    v_at_meet uuid[];
    v_ev_edges bigint := 0;
    v_decl_held bigint := 0;
BEGIN
    IF v_principal IS NULL THEN
        RAISE EXCEPTION 'VIS01: narrowing needs an authenticated principal; nothing was changed'
            USING ERRCODE = '42501';
    END IF;
    IF p_to IS NULL OR p_to NOT IN ('group', 'private') THEN
        RAISE EXCEPTION 'VIS03: narrow_claims takes to = ''group'' (leave public) or '
                        '''private'' (leave a team); nothing was changed' USING ERRCODE = '22023';
    END IF;
    IF p_reason IS NULL OR length(btrim(p_reason)) = 0 THEN
        RAISE EXCEPTION 'VIS03: narrow_claims needs a non-empty reason; nothing was changed'
            USING ERRCODE = '22023';
    END IF;
    SELECT array_agg(DISTINCT x) INTO v_ids FROM unnest(p_claim_ids) x WHERE x IS NOT NULL;
    IF v_ids IS NULL OR cardinality(v_ids) > 500 THEN
        RAISE EXCEPTION 'VIS03: narrow_claims takes 1 to 500 claim ids; nothing was changed'
            USING ERRCODE = '22023';
    END IF;

    -- A person, not an operated agent (section 2, WHO).
    v_human := public.epigraph_human_of(v_principal, false);
    v_person := public.epigraph_is_human_principal(v_principal)
                AND (v_human IS NULL OR v_human = v_principal);
    -- 455 section 6: who may take back a share or a publicize.
    v_registered := public.epigraph_is_human_operator(v_principal);

    -- The caller's home group, as share computes it.
    SELECT a.operator_group_id INTO v_home FROM public.epigraph_operator_actor(v_principal) a;
    IF v_home IS NULL THEN
        SELECT g.id INTO v_home FROM public.groups g
         WHERE g.did_key = 'did:epigraph:personal:' || v_principal::text
           AND g.kind = 'personal';
    END IF;

    -- 455 section 3: a claim in the caller's OWN personal group is already
    -- private, whatever group an operator link they carry calls home.
    SELECT g.id INTO v_own_personal FROM public.groups g
     WHERE g.did_key = 'did:epigraph:personal:' || v_principal::text AND g.kind = 'personal';

    -- The window, read live; no row is no window.
    SELECT s.undo_window, s.audit_trusted_from INTO v_window, v_trusted_from
      FROM public.share_settings s WHERE s.singleton;
    v_window := COALESCE(v_window, interval '0');
    -- Only rows written since 396 vetted who may write them, and none from
    -- the future (section 2, THE UNDO WINDOW).
    v_trusted_from := GREATEST(pg_catalog.now() - v_window,
                               COALESCE(v_trusted_from, 'infinity'::timestamptz));

    -- Lock what may be acted on before classifying it (206's header).
    PERFORM 1 FROM public.claims c
      WHERE c.id = ANY(v_ids)
        AND (c.visibility::text = 'public' OR c.owner_group_id = ANY(v_readable))
      ORDER BY c.id FOR NO KEY UPDATE;

    WITH c0 AS (
        SELECT i.id,
               c.visibility::text AS vis,
               c.owner_group_id AS own,
               c.agent_id AS author,
               CASE WHEN p_to = 'group' THEN c.owner_group_id ELSE v_home END AS tgt,
               (c.id IS NOT NULL
                AND (c.visibility::text = 'public' OR c.owner_group_id = ANY(v_readable)))
                 AS readable
          FROM unnest(v_ids) AS i(id)
          LEFT JOIN public.claims c ON c.id = i.id
    ), shares AS MATERIALIZED (
        -- 455 section 6: every share that named one of these claims.
        SELECT s.details -> 'claim_ids' AS ids, s.details ->> 'to_group_id' AS tg
          FROM public.security_events s
         WHERE p_to = 'private'
           AND s.event_type = 'claim.shared_with_team'
           AND s.success
           AND (s.details -> 'claim_ids') ?| v_ids::text[]
    ), act AS (
        -- The caller's latest act in the window that this narrowing reverses.
        SELECT c0.*, w.id AS ev, w.created_at AS ev_at,
               (c0.author IS NOT DISTINCT FROM v_principal
                OR public.epigraph_human_of(c0.author, false) IS NOT DISTINCT FROM v_principal)
                 AS mine,
               (p_to = 'group' OR EXISTS (
                    SELECT 1 FROM shares s
                     WHERE s.tg = c0.own::text
                       AND s.ids @> pg_catalog.jsonb_build_array(c0.id))) AS undo
          FROM c0
          LEFT JOIN LATERAL (
               SELECT e.id, e.created_at FROM public.security_events e
                WHERE c0.readable AND v_person
                  AND e.agent_id = v_principal
                  AND e.success
                  AND e.created_at >= v_trusted_from
                  AND e.created_at <= pg_catalog.now()
                  AND (e.details -> 'claim_ids') @> pg_catalog.jsonb_build_array(c0.id)
                  AND CASE WHEN p_to = 'group' THEN
                             e.event_type = 'claim.publicized'
                             AND (e.details -> 'owner_group_ids')
                                 @> pg_catalog.jsonb_build_array(c0.own)
                           ELSE
                             e.event_type = 'claim.shared_with_team'
                             AND (e.details ->> 'to_group_id') = c0.own::text
                             AND (e.details ->> 'from_group_id') = v_home::text
                      END
                ORDER BY e.created_at DESC, e.id
                LIMIT 1) w ON true
    ), c1 AS (
        SELECT c0.id, c0.vis, c0.own, c0.tgt, c0.mine, c0.undo, c0.ev, c0.ev_at,
               CASE
                 WHEN NOT c0.readable THEN 'not_found'
                 WHEN NOT v_person THEN 'refused_not_person'
                 -- 455 section 5: someone else's claim, only by undoing the
                 -- caller's own act, while no later act of that kind (or its
                 -- undo) has replaced it.
                 WHEN NOT c0.mine
                      AND (c0.ev IS NULL OR EXISTS (
                           SELECT 1 FROM public.security_events l
                            WHERE l.id <> c0.ev
                              AND l.success
                              AND l.created_at >= c0.ev_at
                              AND l.event_type IN ('claim.publicized', 'claim.shared_with_team',
                                                   'claim.narrowed')
                              AND (l.details -> 'claim_ids')
                                  @> pg_catalog.jsonb_build_array(c0.id)
                              AND CASE l.event_type
                                    WHEN 'claim.narrowed' THEN (l.details ->> 'to') = p_to
                                    WHEN 'claim.publicized' THEN p_to = 'group'
                                    ELSE p_to = 'private' END))
                   THEN 'refused_not_own'
                 WHEN p_to = 'private' AND v_home IS NULL THEN 'refused_no_home'
                 WHEN p_to = 'group' AND c0.vis <> 'public' THEN 'refused_not_narrowable'
                 WHEN p_to = 'private' AND (c0.vis <> 'group' OR c0.own = v_home
                                            OR c0.own = v_own_personal)
                   THEN 'refused_not_narrowable'
                 WHEN p_to = 'group' AND NOT EXISTS (
                        SELECT 1 FROM public.epigraph_live_memberships(v_principal) m
                         WHERE m.group_id = c0.own)
                   THEN 'refused_not_member'
                 -- 455 section 2: what is sealed for the group stays with it.
                 -- (A proposal's state holds no narrowing.)
                 WHEN public.epigraph_visibility_act_block(c0.id, false) LIKE 'refused_sealed%'
                   THEN public.epigraph_visibility_act_block(c0.id, false)
                 ELSE 'candidate'
               END AS o
          FROM act c0
    ), rl AS MATERIALIZED (
        -- Once per distinct (from, to), not once per claim.
        SELECT k.fp, k.own, k.tgt,
               public.epigraph_narrowing_readers_losing(k.fp, k.own, k.tgt) AS n
          FROM (SELECT DISTINCT c1.vis = 'public' AS fp, c1.own, c1.tgt
                  FROM c1 WHERE c1.o = 'candidate') k
    ), c2 AS (
        SELECT c1.*,
               r.n AS rl,
               -- Admitted without the window: the caller's own claim only.
               (r.n = 0 AND c1.mine) AS free
          FROM c1
          LEFT JOIN rl r
            ON c1.o = 'candidate' AND r.fp = (c1.vis = 'public')
           AND r.own = c1.own AND r.tgt = c1.tgt
    ), c3 AS (
        SELECT c2.*,
               CASE
                 WHEN c2.o <> 'candidate' THEN c2.o
                 WHEN NOT c2.free AND c2.ev IS NULL THEN 'refused_readers_losing'
                 WHEN NOT c2.free
                      AND public.epigraph_narrowing_built_on(c2.id, c2.tgt, c2.ev_at)
                   THEN 'refused_built_on'
                 -- 455 section 6.
                 WHEN c2.undo AND v_registered IS NOT TRUE THEN 'refused_undo_not_human'
                 ELSE 'narrow'
               END AS fo,
               CASE
                 WHEN c2.o <> 'candidate' THEN NULL
                 WHEN c2.free AND c2.undo THEN 'undo_no_reader_loses'
                 WHEN c2.free THEN 'no_reader_loses'
                 WHEN c2.ev IS NULL THEN NULL
                 ELSE 'undo_window'
               END AS adm
          FROM c2
    )
    SELECT array_agg(c3.id ORDER BY c3.id),
           array_agg(c3.fo ORDER BY c3.id),
           array_agg(c3.own ORDER BY c3.id),
           array_agg(c3.tgt ORDER BY c3.id),
           array_agg(c3.rl ORDER BY c3.id),
           array_agg(CASE WHEN c3.fo = 'narrow' THEN c3.adm END ORDER BY c3.id),
           array_agg(CASE WHEN c3.fo = 'narrow' AND c3.adm = 'undo_window' THEN c3.ev END
                     ORDER BY c3.id)
      INTO v_cls_ids, v_cls_out, v_cls_own, v_cls_tgt, v_cls_rl, v_cls_by, v_cls_ev
      FROM c3;

    SELECT COALESCE(bool_or(u.o <> 'narrow'), false),
           array_agg(u.id ORDER BY u.id) FILTER (WHERE u.o = 'narrow')
      INTO v_bad, v_todo
      FROM unnest(v_cls_ids, v_cls_out) AS u(id, o);
    IF v_bad OR v_todo IS NULL THEN
        RETURN QUERY
            SELECT u.id, u.o, u.rl, u.b
              FROM unnest(v_cls_ids, v_cls_out, v_cls_rl, v_cls_by) AS u(id, o, rl, b)
             ORDER BY u.id;
        RETURN;
    END IF;

    -- The narrowed claims' evidence, and the edges on it that sit on their
    -- endpoint meet or are DECLARED, read before anything moves (section 2,
    -- WHAT MOVES).
    SELECT COALESCE(array_agg(ev.id ORDER BY ev.id), ARRAY[]::uuid[]) INTO v_evidence
      FROM public.evidence ev WHERE ev.claim_id = ANY(v_todo);
    SELECT COALESCE(array_agg(m.id), ARRAY[]::uuid[]) INTO v_at_meet
      FROM (
        SELECT e.id, e.visibility, e.owner_group_id, e.co_owner_group_id,
               e.declared_owner_group_id AS dg,
               COALESCE(s.v, 'public')::text AS sv,
               COALESCE(s.g, '00000000-0000-0000-0000-000000000000'::uuid) AS sg,
               COALESCE(t.v, 'public')::text AS tv,
               COALESCE(t.g, '00000000-0000-0000-0000-000000000000'::uuid) AS tg,
               CASE WHEN public.epigraph_edge_writer_scope(e.source_type, e.target_type)
                         AND EXISTS (SELECT 1 FROM public.groups wg WHERE wg.id = e.writer_group_id)
                    THEN e.writer_group_id END AS wg
          FROM public.edges e
          CROSS JOIN LATERAL public.epigraph_node_tenancy(e.source_id, e.source_type) s
          CROSS JOIN LATERAL public.epigraph_node_tenancy(e.target_id, e.target_type) t
         WHERE (e.source_type = 'evidence' AND e.source_id = ANY(v_evidence))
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

    PERFORM pg_catalog.set_config('search_path', 'public, pg_temp', true);  -- see 206's header
    -- THE narrowing statement. The propagation trigger narrows every derived
    -- row with it.
    IF p_to = 'group' THEN
        UPDATE public.claims c
           SET visibility = 'group', updated_at = now()
          FROM unnest(v_cls_ids, v_cls_out, v_cls_own) AS u(id, o, g)
         WHERE c.id = u.id AND u.o = 'narrow'
           AND c.visibility::text = 'public' AND c.owner_group_id = u.g;
    ELSE
        UPDATE public.claims c
           SET owner_group_id = v_home, updated_at = now()
          FROM unnest(v_cls_ids, v_cls_out, v_cls_own) AS u(id, o, g)
         WHERE c.id = u.id AND u.o = 'narrow'
           AND c.visibility::text = 'group' AND c.owner_group_id = u.g;
    END IF;
    GET DIAGNOSTICS v_moved = ROW_COUNT;
    IF v_moved <> cardinality(v_todo) THEN
        RAISE EXCEPTION 'VIS04: % of % claim(s) changed owner or visibility while narrow_claims '
                        'ran; nothing was changed, retry', cardinality(v_todo) - v_moved,
                        cardinality(v_todo) USING ERRCODE = '40001';
    END IF;

    -- The edges on the narrowed claims' evidence, re-met for the narrower
    -- tenancy: never widened (section 2, WHAT MOVES).
    IF cardinality(v_evidence) > 0 THEN
        WITH ep AS (
          SELECT e.id, e.visibility::text AS ev, e.owner_group_id AS eg,
                 e.co_owner_group_id AS eco,
                 e.declared_owner_group_id AS dg, e.declared_co_owner_group_id AS dco,
                 COALESCE(s.v, 'public')::text AS sv,
                 COALESCE(s.g, '00000000-0000-0000-0000-000000000000'::uuid) AS sg,
                 COALESCE(t.v, 'public')::text AS tv,
                 COALESCE(t.g, '00000000-0000-0000-0000-000000000000'::uuid) AS tg
            FROM public.edges e
            CROSS JOIN LATERAL public.epigraph_node_tenancy(e.source_id, e.source_type) s
            CROSS JOIN LATERAL public.epigraph_node_tenancy(e.target_id, e.target_type) t
           WHERE (e.source_type = 'evidence' AND e.source_id = ANY(v_evidence))
              OR (e.target_type = 'evidence' AND e.target_id = ANY(v_evidence))
           ORDER BY e.id
        ), meet AS (
          SELECT ep.id, ep.ev, ep.eg, ep.eco, ep.dg, ep.dco,
                 'group'::varchar(16) AS v,
                 CASE WHEN ep.sv = 'public' THEN ep.tg ELSE ep.sg END AS g,
                 CASE WHEN ep.sv = 'group' AND ep.tv = 'group' AND ep.sg <> ep.tg
                           THEN ep.tg ELSE NULL END AS co
            FROM ep
           WHERE NOT (ep.sv = 'public' AND ep.tv = 'public')
        ), decided AS (
          -- On its meet before (derived) or declared: the rule with its
          -- declaration. Off its meet and not declared: the rule with its
          -- CURRENT group tuple standing in for a declaration, so it is
          -- intersected with the meet, never widened to it.
          SELECT m.id, m.dg, d.v, d.g, d.co, d.unmet
            FROM meet m
            CROSS JOIN LATERAL public.epigraph_edge_declared_meet(
                 CASE WHEN m.id = ANY(v_at_meet) THEN m.dg
                      WHEN m.ev = 'group' THEN m.eg END,
                 CASE WHEN m.id = ANY(v_at_meet) THEN m.dco
                      WHEN m.ev = 'group' THEN m.eco END,
                 m.v, m.g, m.co) d
        ), upd AS (
          UPDATE public.edges e
             SET visibility = m.v, owner_group_id = m.g, co_owner_group_id = m.co
            FROM decided m
           WHERE m.id = e.id
             AND m.v = 'group'
             AND m.g IS NOT NULL
             AND (e.visibility, e.owner_group_id, e.co_owner_group_id)
                 IS DISTINCT FROM (m.v, m.g, m.co)
          RETURNING e.id
        )
        SELECT (SELECT count(*) FROM upd),
               (SELECT count(*) FROM decided h WHERE h.dg IS NOT NULL AND h.unmet)
          INTO v_ev_edges, v_decl_held;
    END IF;

    INSERT INTO public.security_events (event_type, agent_id, success, details)
    SELECT 'claim.narrowed', v_principal, true,
           jsonb_build_object(
             'claim_ids', to_jsonb(v_todo),
             'to', p_to,
             'from_group_ids', to_jsonb(ARRAY(SELECT DISTINCT u.g
                                               FROM unnest(v_cls_own) AS u(g) ORDER BY 1)),
             'to_group_ids', to_jsonb(ARRAY(SELECT DISTINCT u.g
                                             FROM unnest(v_cls_tgt) AS u(g) ORDER BY 1)),
             'readers_losing', (SELECT COALESCE(sum(u.rl), 0)
                                  FROM unnest(v_cls_rl) AS u(rl)),
             'admitted_no_reader_loses', (SELECT count(*) FROM unnest(v_cls_by) AS u(b)
                                           WHERE u.b IN ('no_reader_loses',
                                                         'undo_no_reader_loses')),
             'admitted_undo_window', (SELECT count(*) FROM unnest(v_cls_by) AS u(b)
                                       WHERE u.b = 'undo_window'),
             'undo_event_ids', to_jsonb(ARRAY(SELECT DISTINCT u.e FROM unnest(v_cls_ev) AS u(e)
                                               WHERE u.e IS NOT NULL ORDER BY 1)),
             'reason', p_reason,
             'evidence_edges_narrowed', v_ev_edges,
             'declared_evidence_edges_held', v_decl_held,
             'migration', 396,
             'session_user', session_user::text);
    PERFORM pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true);

    RETURN QUERY
        SELECT u.id, 'narrowed'::text, u.rl, u.b
          FROM unnest(v_cls_ids, v_cls_rl, v_cls_by) AS u(id, rl, b)
         ORDER BY u.id;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_narrow_claims(uuid[], text, text) FROM PUBLIC;

-- ===================================================================
-- 5. OWNERSHIP AND GRANTS (CREATE OR REPLACE keeps them; re-asserted)
-- ===================================================================
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_share_claims_with_team(uuid[], uuid, text) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_publicize_claims(uuid[], text) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_narrow_claims(uuid[], text, text) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_visibility_act_block(uuid, boolean) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_share_readers_losing(uuid, uuid, uuid) '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 455 bodies stay '
                     'owned by the migrating role. Run `epigraph-tenancy-backfill verify` '
                     'before deploying.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_share_claims_with_team(uuid[], uuid, '
                'text) TO epigraph_app';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_publicize_claims(uuid[], text) '
                'TO epigraph_app';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_narrow_claims(uuid[], text, text) '
                'TO epigraph_app';
    END IF;
END $$;
